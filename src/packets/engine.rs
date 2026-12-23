//! Packet engine: a thread that dissects, tracks conversations, filters and detects.
//! The capture thread only hands bytes over, the window only reads the result

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, Weak};
use std::time::{Duration, Instant};

use pcap::Linktype;

use crate::mmdb::asn::get_asn;
use crate::mmdb::country::get_country;
use crate::mmdb::types::mmdb_reader::MmdbReaders;
use crate::networking::types::ip_blacklist::IpBlacklist;
use crate::packets::detect::Detector;
use crate::packets::dissect::{self, Ctx, Ev, Out, apps};
use crate::packets::filter::{Facts, Filter, Marks};
use crate::packets::owners::Finder;
use crate::packets::proto::Proto;
use crate::packets::record::{Act, Activity, Packet, SocketOwner, Timeline};
use crate::packets::stream::{Flags, Owner, Stream, TlsInfo};
use crate::security::sockets::AddrScope;

/// Packets waiting for the engine. More than this means it cannot keep up
const MAX_PENDING: usize = 60_000;
const MAX_ACTIVITY: usize = 20_000;

/// Bytes as they came from the capture
pub struct Raw {
    pub us: i64,
    pub olen: u32,
    pub data: Box<[u8]>,
}

type Key = (Proto, (IpAddr, u16), (IpAddr, u16));

/// Everything known about the captured packets
pub struct Core {
    pub packets: VecDeque<Packet>,
    pub streams: HashMap<u32, Stream>,
    keys: HashMap<Key, u32>,
    next_no: u64,
    next_stream: u32,
    pub bytes: usize,
    pub limit: usize,
    /// Packets dropped from the front to stay under the limit
    pub evicted: u64,
    pub start_us: Option<i64>,
    pub link: Linktype,
    pub filter: Option<Arc<Filter>>,
    /// Numbers of the packets that match, in order (unused without a filter)
    view: VecDeque<u64>,
    /// First packet the filter has not seen yet
    scanned: u64,
    pub marks: Marks,
    pub protos: HashMap<Proto, (u64, u64)>,
    pub timeline: Timeline,
    pub activity: VecDeque<Activity>,
    activity_base: u64,
    /// Requests waiting for an answer: activity row by stream and id
    waiting: HashMap<(u32, u16), u64>,
    pub detector: Detector,
    /// Names the machine asked for, by the address it got back
    names: HashMap<IpAddr, Arc<str>>,
    places: HashMap<IpAddr, (Arc<str>, Arc<str>)>,
    owners: Vec<SocketOwner>,
    /// Local ports of new conversations nobody has claimed yet
    unowned: HashSet<(Proto, u16)>,
    pub local: HashSet<IpAddr>,
    readers: Option<MmdbReaders>,
    blacklist: IpBlacklist,
    last_sweep: i64,
    /// Changes whenever something visible did
    pub version: u64,
}

impl Core {
    pub fn new(
        link: Linktype,
        limit: usize,
        readers: Option<MmdbReaders>,
        blacklist: IpBlacklist,
    ) -> Self {
        Self {
            packets: VecDeque::new(),
            streams: HashMap::new(),
            keys: HashMap::new(),
            next_no: 1,
            next_stream: 0,
            bytes: 0,
            limit,
            evicted: 0,
            start_us: None,
            link,
            filter: None,
            view: VecDeque::new(),
            scanned: 1,
            marks: Marks::new(),
            protos: HashMap::new(),
            timeline: Timeline::default(),
            activity: VecDeque::new(),
            activity_base: 0,
            waiting: HashMap::new(),
            detector: Detector::default(),
            names: HashMap::new(),
            places: HashMap::new(),
            owners: Vec::new(),
            unowned: HashSet::new(),
            local: HashSet::new(),
            readers,
            blacklist,
            last_sweep: 0,
            version: 0,
        }
    }

    pub fn total(&self) -> u64 {
        self.next_no - 1
    }

    pub fn get(&self, no: u64) -> Option<&Packet> {
        let first = self.packets.front()?.no;
        self.packets
            .get(usize::try_from(no.checked_sub(first)?).ok()?)
    }

    /// Number of packets the list shows
    pub fn shown(&self) -> usize {
        if self.filter.is_some() {
            self.view.len()
        } else {
            self.packets.len()
        }
    }

    pub fn shown_at(&self, i: usize) -> Option<&Packet> {
        if self.filter.is_some() {
            self.get(*self.view.get(i)?)
        } else {
            self.packets.get(i)
        }
    }

    /// Position in the list of the first packet numbered `no` or later
    pub fn position(&self, no: u64) -> usize {
        if self.filter.is_some() {
            self.view.partition_point(|n| *n < no)
        } else {
            let first = self.packets.front().map_or(0, |p| p.no);
            usize::try_from(no.saturating_sub(first))
                .unwrap_or(0)
                .min(self.packets.len())
        }
    }

    /// Position of the first shown packet at or after a time
    pub fn position_at(&self, us: i64) -> usize {
        let i = self.packets.partition_point(|p| p.us < us);
        self.packets
            .get(i)
            .map_or(self.shown().saturating_sub(1), |p| self.position(p.no))
    }

    /// Share of packets the current filter has looked at
    pub fn progress(&self) -> Option<f32> {
        self.filter.as_ref()?;
        let left = self.next_no - self.scanned;
        let all = self.packets.len() as u64;
        (left > 0 && all > 0).then(|| 1.0 - (left as f32 / all as f32).min(1.0))
    }

    pub fn facts<'a>(&'a self, p: &'a Packet) -> Facts<'a> {
        Facts::new(
            p,
            p.stream.and_then(|s| self.streams.get(&s)),
            self.marks.get(&p.no),
            self.start_us.unwrap_or(0),
            self.link,
        )
    }

    pub fn set_filter(&mut self, f: Option<Arc<Filter>>) {
        self.filter = f;
        self.rescan();
    }

    /// Starts filtering from the first packet again (marks or names changed)
    pub fn rescan(&mut self) {
        self.view.clear();
        self.scanned = self.packets.front().map_or(self.next_no, |p| p.no);
        self.version += 1;
    }

    /// Runs the filter over up to `max` packets. Returns whether any are left
    pub fn scan(&mut self, max: usize) -> bool {
        let Some(filter) = self.filter.clone() else {
            self.scanned = self.next_no;
            return false;
        };
        let mut left = max;
        while left > 0 && self.scanned < self.next_no {
            let no = self.scanned;
            self.scanned += 1;
            left -= 1;
            if let Some(p) = self.get(no)
                && filter.matches(&self.facts(p))
            {
                self.view.push_back(no);
                self.version += 1;
            }
        }
        self.scanned < self.next_no
    }

    pub fn clear(&mut self) {
        let (filter, owners, local) = (
            self.filter.clone(),
            std::mem::take(&mut self.owners),
            std::mem::take(&mut self.local),
        );
        let (readers, version) = (self.readers.take(), self.version + 1);
        let blacklist = std::mem::take(&mut self.blacklist);
        *self = Self::new(self.link, self.limit, readers, blacklist);
        self.filter = filter;
        self.owners = owners;
        self.local = local;
        self.version = version;
    }

    /// Process behind a socket: the exact connection first, then whoever holds the local port
    fn owner_of(&self, l4: Proto, local: (IpAddr, u16), remote: (IpAddr, u16)) -> Option<Owner> {
        let mut by_port = None;
        for o in self
            .owners
            .iter()
            .filter(|o| o.l4 == l4 && o.local.1 == local.1)
        {
            if o.remote == Some(remote) {
                return Some(Owner {
                    pid: o.pid,
                    name: o.name.clone(),
                });
            }
            if o.remote.is_none()
                && o.local
                    .0
                    .is_none_or(|ip| ip.is_unspecified() || ip == local.0)
            {
                by_port = Some(Owner {
                    pid: o.pid,
                    name: o.name.clone(),
                });
            }
        }
        by_port
    }

    /// Takes the current socket table and names the conversations that had no owner yet
    pub fn set_owners(&mut self, owners: Vec<SocketOwner>) {
        self.owners = owners;
        self.attribute();
    }

    /// Adds sockets found by the quick lookup
    fn add_owners(&mut self, owners: Vec<SocketOwner>) {
        if !owners.is_empty() {
            self.owners.extend(owners);
            self.attribute();
        }
    }

    fn attribute(&mut self) {
        let open: Vec<u32> = self
            .streams
            .values()
            .filter(|s| s.owner.is_none() && s.local.is_some())
            .map(|s| s.id)
            .collect();
        for id in open {
            let Some(s) = self.streams.get(&id) else {
                continue;
            };
            let side = s.local.unwrap_or(0);
            let owner = self.owner_of(s.l4, s.ends[side], s.ends[1 - side]);
            if owner.is_some()
                && let Some(s) = self.streams.get_mut(&id)
            {
                s.owner = owner;
                self.version += 1;
            }
        }
    }

    /// One answer of the port lookup, faster than the full socket table for new connections
    pub fn hint_owner(&mut self, l4: Proto, port: u16, pid: u32, name: &str, since_us: i64) {
        let name: Arc<str> = Arc::from(name);
        for s in self.streams.values_mut() {
            if s.l4 == l4
                && s.owner.is_none()
                && s.last_us >= since_us
                && s.local.is_some_and(|side| s.ends[side].1 == port)
            {
                s.owner = Some(Owner {
                    pid,
                    name: name.clone(),
                });
                self.version += 1;
            }
        }
    }

    pub fn hint_name(&mut self, ip: IpAddr, name: &str) {
        if name.is_empty() || name.parse::<IpAddr>().is_ok() {
            return;
        }
        let name = self
            .names
            .entry(ip)
            .or_insert_with(|| Arc::from(name))
            .clone();
        for s in self
            .streams
            .values_mut()
            .filter(|s| s.host.is_none() && s.remote().0 == ip)
        {
            s.host = Some(name.clone());
        }
    }

    fn place(&mut self, ip: IpAddr) -> (Arc<str>, Arc<str>) {
        if let Some(p) = self.places.get(&ip) {
            return p.clone();
        }
        let mut place = (Arc::from(""), Arc::from(""));
        if AddrScope::of(ip) == AddrScope::Public
            && let Some(r) = &self.readers
        {
            let country = get_country(&ip, &r.country).to_string();
            if country.len() == 2 {
                place.0 = Arc::from(country);
            }
            place.1 = Arc::from(get_asn(&ip, &r.asn).name);
        }
        self.places.insert(ip, place.clone());
        place
    }

    fn open_stream(&mut self, key: Key, o: &Out, us: i64) -> u32 {
        let (src, dst) = (key.1, key.2);
        let id = self.next_stream;
        self.next_stream += 1;
        // a capture that starts in the middle of a conversation: the known port is the server
        let answer = o.tcp.is_some_and(|t| t.flags & 0x12 == 0x12)
            || (o.tcp.is_none_or(|t| t.flags & 2 == 0)
                && src.1 < dst.1
                && src.1 < 32_768
                && dst.1 >= 1024);
        let (a, b) = if answer { (dst, src) } else { (src, dst) };
        let mut s = Stream::new(id, key.0, a, b, us);
        s.local = [a, b].iter().position(|e| self.local.contains(&e.0));
        let remote = s.remote().0;
        (s.country, s.asn) = self.place(remote);
        s.host = self.names.get(&remote).cloned();
        if let Some(side) = s.local {
            s.owner = self.owner_of(s.l4, s.ends[side], s.ends[1 - side]);
            if s.owner.is_none() && self.unowned.len() < 4096 {
                self.unowned.insert((s.l4, s.ends[side].1));
            }
        }
        self.keys.insert(key, id);
        self.keys.insert((key.0, key.2, key.1), id);
        self.streams.insert(id, s);
        id
    }

    #[allow(clippy::too_many_lines)]
    pub fn ingest(&mut self, raw: Raw) {
        let no = self.next_no;
        let us = raw.us;
        self.start_us.get_or_insert(us);
        let link = self.link;
        let mut hit: Option<(u32, usize, Flags, Ctx, bool)> = None;
        let mut o = dissect::summarize(&raw.data, raw.olen as usize, link, &mut |o, payload| {
            let (Some(src), Some(dst), Some(l4)) = (o.src, o.dst, o.l4) else {
                return Ctx::default();
            };
            let key = (l4, (src, o.sport), (dst, o.dport));
            let mut id = self.keys.get(&key).copied();
            if let (Some(i), Some(m)) = (id, &o.tcp)
                && let Some(s) = self.streams.get(&i)
                && s.reused_by(m, s.side(src, o.sport))
            {
                id = None;
            }
            // UDP has no end: a long silence means a new exchange
            if l4 == Proto::Udp
                && let Some(i) = id
                && self
                    .streams
                    .get(&i)
                    .is_some_and(|s| us - s.last_us > 180_000_000)
            {
                id = None;
            }
            let reused = id.is_none() && self.keys.contains_key(&key) && l4 == Proto::Tcp;
            let new = id.is_none();
            let id = id.unwrap_or_else(|| self.open_stream(key, o, us));
            let Some(s) = self.streams.get_mut(&id) else {
                return Ctx::default();
            };
            let side = s.side(src, o.sport);
            s.last_us = s.last_us.max(us);
            s.packets[side] += 1;
            s.bytes[side] += u64::from(raw.olen);
            s.kept += 1;
            let mut flags = Flags::default();
            let mut ctx = Ctx {
                hint: s.app,
                dcid: s.dcid.clone(),
                ..Ctx::default()
            };
            if let Some(m) = &o.tcp {
                flags = s.analyze(side, m, us);
                if reused {
                    flags.add(Flags::PORT_REUSED);
                }
                let repeat = Flags(Flags::RETRANS.0 | Flags::FAST_RETRANS.0 | Flags::SPURIOUS.0);
                if !payload.is_empty() && !flags.has(repeat) {
                    let guess = apps::guess_tcp(payload, o.sport, o.dport, s.app);
                    // the first bytes decide, unless a message is still being collected
                    let app = s.app.or(guess);
                    ctx.sealed = s.sealed(side);
                    let (joined, skip) = s.reassemble(side, m.seq, payload, app);
                    ctx.reasm = joined;
                    ctx.skip = skip;
                    if skip > 0 {
                        ctx.hint = app;
                    }
                }
            }
            hit = Some((id, side, flags, ctx.clone(), new));
            ctx
        });
        let (stream, side, mut flags, mut ctx, new) = match hit {
            Some((a, b, c, d, e)) => (Some(a), b, c, d, e),
            None => (None, 0, Flags::default(), Ctx::default(), false),
        };
        if let Some(s) = stream.and_then(|i| self.streams.get_mut(&i)) {
            Self::learn(s, &o);
            // a QUIC client hello spread over several packets: parse it once it is whole
            if let Some(whole) = Self::quic_hello(s, &mut o) {
                ctx.reasm = Some(whole);
                ctx.dcid.clone_from(&s.dcid);
                o = dissect::dissect(&raw.data, raw.olen as usize, link, ctx.clone()).0;
            }
        }
        // numbers relative to the start of the connection are the ones people can follow
        if o.proto == Some(Proto::Tcp)
            && let (Some(m), Some(s)) = (&o.tcp, stream.and_then(|i| self.streams.get(&i)))
        {
            o.info = dissect::tcp_info(o.sport, o.dport, m, s.base(side), s.base(1 - side));
        }
        if o.malformed {
            flags.add(Flags::MALFORMED);
        }
        if o.bad_checksum {
            flags.add(Flags::BAD_CHECKSUM);
        }
        for e in &o.events {
            match e {
                Ev::DnsReply { rcode, .. } if *rcode != 0 => flags.add(Flags::DNS_ERROR),
                Ev::HttpResp { status, .. } if *status >= 400 => flags.add(Flags::HTTP_ERROR),
                Ev::TlsAlert(_) => flags.add(Flags::TLS_ALERT),
                Ev::Cred { secret: true, .. } => flags.add(Flags::CREDENTIALS),
                _ => {}
            }
        }
        let is_local = |ip: Option<IpAddr>| ip.is_some_and(|i| self.local.contains(&i));
        let out = match (is_local(o.src), is_local(o.dst)) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        };
        let p = Packet {
            no,
            us,
            olen: raw.olen,
            data: raw.data,
            proto: o.proto.unwrap_or(Proto::Data),
            protos: o.protos,
            info: std::mem::take(&mut o.info).into_boxed_str(),
            smac: o.smac,
            dmac: o.dmac,
            src: o.src,
            dst: o.dst,
            sport: o.sport,
            dport: o.dport,
            l4: o.l4,
            tcp: o.tcp,
            payload: (o.payload.0 as u32, o.payload.1 as u32),
            ttl: o.ttl,
            stream,
            side: side as u8,
            out,
            flags,
            ctx,
        };
        self.account(&p, &o, new);
        self.next_no += 1;
        self.bytes += p.cost();
        self.packets.push_back(p);
        self.version += 1;
        while self.bytes > self.limit && self.packets.len() > 1 {
            self.evict();
        }
    }

    /// Stores what the packet says about its conversation
    fn learn(s: &mut Stream, o: &Out) {
        if let Some(app) = o
            .proto
            .filter(|p| !matches!(p, Proto::Tcp | Proto::Udp | Proto::Data | Proto::Malformed))
            && (s.app.is_none() || matches!((s.app, app), (_, Proto::Tls | Proto::Http2)))
        {
            s.app = Some(app);
        }
        for e in &o.events {
            match e {
                Ev::TlsClient {
                    sni,
                    alpn,
                    version,
                    ja3,
                    ja4,
                    random,
                } => {
                    let t = s.tls.get_or_insert_with(Box::<TlsInfo>::default);
                    t.sni.clone_from(sni);
                    t.alpn.clone_from(alpn);
                    t.version = format!("up to {version}");
                    t.ja3.clone_from(ja3);
                    t.ja4.clone_from(ja4);
                    t.client_random = Some(*random);
                    if !sni.is_empty() {
                        s.host = Some(Arc::from(sni.as_str()));
                    }
                }
                Ev::TlsServer {
                    version,
                    cipher,
                    ja3s,
                    ..
                } => {
                    let t = s.tls.get_or_insert_with(Box::<TlsInfo>::default);
                    t.version.clone_from(version);
                    t.cipher.clone_from(cipher);
                    t.ja3s.clone_from(ja3s);
                }
                Ev::HttpReq { host, .. } if !host.is_empty() => {
                    s.host = Some(Arc::from(host.split(':').next().unwrap_or(host)));
                }
                Ev::HttpResp { status: 101, .. } => s.app = Some(Proto::Websocket),
                Ev::Cred {
                    user,
                    secret: false,
                    ..
                } => s.user.clone_from(user),
                _ => {}
            }
        }
    }

    fn quic_hello(s: &mut Stream, o: &mut Out) -> Option<Arc<[u8]>> {
        let mut new = false;
        for e in &o.events {
            if let Ev::QuicInitial {
                dcid,
                crypto,
                client: true,
            } = e
            {
                s.dcid.get_or_insert_with(|| Arc::from(dcid.as_slice()));
                if s.tls.is_none() && s.crypto.len() < 64 {
                    s.crypto.extend(crypto.iter().cloned());
                    new = true;
                }
            }
        }
        if !new || s.tls.is_some() {
            return None;
        }
        let joined = dissect::assemble_crypto(&s.crypto);
        let hello: Arc<[u8]> = Arc::from(dissect::quic_client_hello(&joined)?);
        s.crypto = Vec::new();
        Some(hello)
    }

    /// Statistics, activity rows and detectors
    fn account(&mut self, p: &Packet, o: &Out, new: bool) {
        for proto in p.protos.iter() {
            let e = self.protos.entry(proto).or_default();
            e.0 += 1;
            e.1 += u64::from(p.olen);
        }
        self.timeline.add(p);
        // a re-dissected QUIC hello was not learned yet
        if let Some(s) = p.stream.and_then(|i| self.streams.get_mut(&i)) {
            Self::learn(s, o);
        }
        for e in &o.events {
            self.log(p, e);
        }
        let s = p.stream.and_then(|i| self.streams.get(&i));
        for e in &o.events {
            self.detector.event(p, s, e);
        }
        if let Some(s) = s {
            if new {
                self.detector.opened(p, s);
                if !self.blacklist.is_invalid() && self.blacklist.contains(&s.remote().0) {
                    self.detector.blacklisted(p, s);
                }
            }
            if p.proto == Proto::Telnet && p.payload.1 > 0 {
                self.detector.telnet(p, s);
            }
        }
        if p.us - self.last_sweep > 5_000_000 {
            self.last_sweep = p.us;
            self.detector.sweep(p, &self.streams);
        }
    }

    fn row(&mut self, seq: u64) -> Option<&mut Activity> {
        self.activity
            .get_mut(usize::try_from(seq.checked_sub(self.activity_base)?).ok()?)
    }

    fn add_row(&mut self, p: &Packet, kind: Act, name: &str, detail: String, wait: Option<u16>) {
        if self.activity.len() >= MAX_ACTIVITY {
            self.activity.pop_front();
            self.activity_base += 1;
        }
        let seq = self.activity_base + self.activity.len() as u64;
        self.activity.push_back(Activity {
            no: p.no,
            us: p.us,
            kind,
            stream: p.stream,
            name: name.to_string(),
            detail,
            ms: None,
            bad: false,
        });
        if let (Some(s), Some(id)) = (p.stream, wait) {
            self.waiting.insert((s, id), seq);
        }
    }

    fn log(&mut self, p: &Packet, e: &Ev) {
        let answer = |c: &mut Self, id: u16| -> Option<u64> { c.waiting.remove(&(p.stream?, id)) };
        match e {
            Ev::DnsQuery { id, name, qtype } if !p.protos.has(Proto::Mdns) => {
                self.add_row(
                    p,
                    Act::Dns,
                    name,
                    format!("{qtype}, no answer yet"),
                    Some(*id),
                );
            }
            Ev::DnsReply {
                id,
                name,
                qtype,
                rcode,
                answers,
                ips,
            } => {
                // the name behind an address, as the program asked for it
                if *rcode == 0 && name.rsplit('.').next() != Some("arpa") {
                    if self.names.len() > 50_000 {
                        self.names.clear();
                    }
                    for ip in ips {
                        self.names.insert(*ip, Arc::from(name.as_str()));
                    }
                }
                if let Some(seq) = answer(self, *id)
                    && let Some(r) = self.row(seq)
                {
                    r.ms = Some((p.us - r.us) as f64 / 1000.0);
                    r.bad = *rcode != 0;
                    r.detail = if *rcode != 0 {
                        let f = p.info.rsplit(": ").next().unwrap_or("failed").to_string();
                        format!("{qtype}, {f}")
                    } else if answers.is_empty() {
                        format!("{qtype}, no records")
                    } else {
                        format!("{qtype} > {}", answers.join(", "))
                    };
                }
            }
            Ev::TlsClient {
                sni,
                alpn,
                version,
                ja4,
                ..
            } => {
                let name = if sni.is_empty() {
                    p.end(false)
                } else {
                    sni.clone()
                };
                self.add_row(
                    p,
                    Act::Tls,
                    &name,
                    format!("offers {version}, {alpn}, JA4 {ja4}"),
                    Some(0),
                );
            }
            Ev::TlsServer {
                version, cipher, ..
            } => {
                let ja4 = p
                    .stream
                    .and_then(|s| self.streams.get(&s))
                    .and_then(|s| s.tls.as_ref())
                    .map(|t| t.ja4.clone())
                    .unwrap_or_default();
                if let Some(seq) = answer(self, 0)
                    && let Some(r) = self.row(seq)
                {
                    r.ms = Some((p.us - r.us) as f64 / 1000.0);
                    r.detail = format!("{version}, {cipher}, JA4 {ja4}");
                    r.bad = matches!(version.as_str(), "TLS 1.0" | "TLS 1.1" | "SSL 3.0");
                }
            }
            Ev::HttpReq {
                method,
                host,
                uri,
                agent,
            } => {
                self.add_row(
                    p,
                    Act::Http,
                    &format!("{method} {host}{uri}"),
                    agent.clone(),
                    Some(1),
                );
            }
            Ev::HttpResp {
                status,
                ctype,
                length,
                magic,
            } => {
                if let Some(seq) = answer(self, 1)
                    && let Some(r) = self.row(seq)
                {
                    r.ms = Some((p.us - r.us) as f64 / 1000.0);
                    r.bad = *status >= 400;
                    let size = length.map_or_else(String::new, |l| format!(", {l} bytes"));
                    let kind = magic.map_or_else(String::new, |m| format!(", {m}"));
                    r.detail = format!("status {status}, {ctype}{size}{kind}");
                }
            }
            Ev::Ssh { banner } => self.add_row(p, Act::Ssh, &p.end(true), banner.clone(), None),
            _ => {}
        }
    }

    fn evict(&mut self) {
        let Some(p) = self.packets.pop_front() else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(p.cost());
        self.evicted += 1;
        while self.view.front().is_some_and(|n| *n <= p.no) {
            self.view.pop_front();
        }
        self.scanned = self.scanned.max(p.no + 1);
        self.marks.remove(&p.no);
        if let Some(id) = p.stream {
            let gone = self.streams.get_mut(&id).is_some_and(|s| {
                s.kept = s.kept.saturating_sub(1);
                s.kept == 0
            });
            if gone && let Some(s) = self.streams.remove(&id) {
                for k in [(s.l4, s.ends[0], s.ends[1]), (s.l4, s.ends[1], s.ends[0])] {
                    if self.keys.get(&k) == Some(&id) {
                        self.keys.remove(&k);
                    }
                }
            }
        }
    }

    /// Next or previous shown packet of the same conversation
    pub fn in_stream(&self, no: u64, forward: bool) -> Option<u64> {
        let stream = self.get(no)?.stream?;
        let first = self.packets.front()?.no;
        let at = usize::try_from(no - first).ok()?;
        if forward {
            self.packets
                .iter()
                .skip(at + 1)
                .find(|p| p.stream == Some(stream))
                .map(|p| p.no)
        } else {
            self.packets
                .iter()
                .take(at)
                .rev()
                .find(|p| p.stream == Some(stream))
                .map(|p| p.no)
        }
    }
}

/// Shared between the capture thread, the engine thread and the window
struct Shared {
    pending: Mutex<Vec<Raw>>,
    /// Signals that packets are pending
    arrived: Condvar,
    /// Local ports of new conversations without a program, and the signal for them
    unowned: Mutex<HashSet<(Proto, u16)>>,
    opened: Condvar,
    recording: AtomicBool,
    limit: AtomicUsize,
    /// Packets skipped because the engine could not keep up
    skipped: AtomicU64,
    core: RwLock<Core>,
}

/// Handle on a running engine. Dropping the last one ends its thread
#[derive(Clone)]
pub struct Engine {
    shared: Arc<Shared>,
}

/// The capture thread's end: takes packets while recording is on
#[derive(Clone)]
pub struct Tap {
    shared: Weak<Shared>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Tap {
    pub fn recording(&self) -> bool {
        self.shared
            .upgrade()
            .is_some_and(|s| s.recording.load(Ordering::Relaxed))
    }

    pub fn push(&self, us: i64, olen: u32, data: &[u8], wait: bool) {
        let Some(s) = self.shared.upgrade() else {
            return;
        };
        if !s.recording.load(Ordering::Relaxed) {
            return;
        }
        loop {
            let mut q = lock(&s.pending);
            if q.len() < MAX_PENDING {
                q.push(Raw {
                    us,
                    olen,
                    data: data.into(),
                });
                if q.len() == 1 {
                    s.arrived.notify_one();
                }
                return;
            }
            drop(q);
            if !wait {
                s.skipped.fetch_add(1, Ordering::Relaxed);
                return;
            }
            // a file can wait for the engine, live traffic cannot
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Engine {
    pub fn start(core: Core, recording: bool) -> Self {
        let shared = Arc::new(Shared {
            pending: Mutex::new(Vec::new()),
            arrived: Condvar::new(),
            unowned: Mutex::new(HashSet::new()),
            opened: Condvar::new(),
            recording: AtomicBool::new(recording),
            limit: AtomicUsize::new(core.limit),
            skipped: AtomicU64::new(0),
            core: RwLock::new(core),
        });
        let weak = Arc::downgrade(&shared);
        let _ = std::thread::Builder::new()
            .name("thread_packet_engine".to_string())
            .spawn(move || work(&weak));
        Self { shared }
    }

    /// Looks up the programs behind new connections while they are still open
    pub fn watch_owners(&self) {
        let weak = Arc::downgrade(&self.shared);
        let _ = std::thread::Builder::new()
            .name("thread_socket_owners".to_string())
            .spawn(move || {
                let mut finder = Finder::default();
                // time that may be spent searching: bursts are served at once, and in the long
                // run it stays under a tenth of one core
                let mut budget = Duration::from_secs(2);
                let mut last = Instant::now();
                // ports nobody held a moment ago: no need to search everything again
                let mut failed: HashMap<(Proto, u16), Instant> = HashMap::new();
                while let Some(s) = weak.upgrade() {
                    let mut wanted = {
                        let q = lock(&s.unowned);
                        let wait = Duration::from_millis(200);
                        let (mut q, _) = s
                            .opened
                            .wait_timeout_while(q, wait, |q| q.is_empty())
                            .unwrap_or_else(PoisonError::into_inner);
                        std::mem::take(&mut *q)
                    };
                    let start = Instant::now();
                    failed.retain(|_, t| start - *t < Duration::from_secs(3));
                    wanted.retain(|w| !failed.contains_key(w));
                    if !wanted.is_empty() {
                        let found = finder.find(Path::new("/proc"), &wanted);
                        for w in wanted {
                            if !found.iter().any(|o| (o.l4, o.local.1) == w) {
                                failed.insert(w, start);
                            }
                        }
                        s.core
                            .write()
                            .unwrap_or_else(PoisonError::into_inner)
                            .add_owners(found);
                    }
                    drop(s);
                    budget = (budget + (start - last) / 10).min(Duration::from_secs(2));
                    last = start;
                    let spent = start.elapsed();
                    if spent > budget {
                        std::thread::sleep(spent * 10);
                    }
                    budget = budget.saturating_sub(spent);
                }
            });
    }

    pub fn tap(&self) -> Tap {
        Tap {
            shared: Arc::downgrade(&self.shared),
        }
    }

    pub fn read(&self) -> RwLockReadGuard<'_, Core> {
        self.shared
            .core
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn edit<T>(&self, f: impl FnOnce(&mut Core) -> T) -> T {
        f(&mut self
            .shared
            .core
            .write()
            .unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set_recording(&self, on: bool) {
        self.shared.recording.store(on, Ordering::Relaxed);
    }

    pub fn set_limit(&self, bytes: usize) {
        self.shared.limit.store(bytes, Ordering::Relaxed);
    }

    pub fn skipped(&self) -> u64 {
        self.shared.skipped.load(Ordering::Relaxed)
    }
}

fn work(weak: &Weak<Shared>) {
    let mut idle = true;
    while let Some(s) = weak.upgrade() {
        let batch = {
            let q = lock(&s.pending);
            let wait = Duration::from_millis(if idle { 40 } else { 0 });
            let (mut q, _) = s
                .arrived
                .wait_timeout_while(q, wait, |q| q.is_empty())
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        idle = batch.is_empty();
        let mut batch = batch.into_iter().peekable();
        loop {
            // short turns with the lock, so the window can read in between
            let mut core = s.core.write().unwrap_or_else(PoisonError::into_inner);
            core.limit = s.limit.load(Ordering::Relaxed);
            let turn = Instant::now();
            while turn.elapsed() < Duration::from_millis(6) {
                let mut did = false;
                for raw in batch.by_ref().take(32) {
                    core.ingest(raw);
                    did = true;
                }
                let more = core.scan(256);
                idle &= !more;
                if !did && !more {
                    break;
                }
            }
            let more = core.progress().is_some();
            let unowned = std::mem::take(&mut core.unowned);
            drop(core);
            if !unowned.is_empty() {
                lock(&s.unowned).extend(unowned);
                s.opened.notify_one();
            }
            if batch.peek().is_none() && !more {
                break;
            }
            std::thread::yield_now();
        }
        drop(s);
        if !idle {
            // let a few packets gather: one wake-up per packet would be wasteful
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
