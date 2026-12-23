//! Conversations: who talks to whom, TCP sequence analysis, message reassembly

use std::net::IpAddr;
use std::sync::Arc;

use crate::packets::dissect::{ACK, FIN, RST, SYN, TcpMeta, incomplete, tls};
use crate::packets::proto::Proto;

/// Longest message put back together (a certificate chain fits several times)
const MAX_BUFFER: usize = 65_536;

/// Things worth pointing out about a packet, as a bit set
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flags(pub u32);

macro_rules! flags {
    ($($bit:literal $name:ident $field:literal $bad:literal $label:literal $why:literal;)*) => {
        impl Flags {
            $(pub const $name: Flags = Flags(1 << $bit);)*
            /// Bit, filter field, whether it is a problem, short label, explanation
            pub const TABLE: &'static [(Flags, &'static str, bool, &'static str, &'static str)] =
                &[$((Flags::$name, $field, $bad, $label, $why),)*];
        }
    };
}

flags! {
    0 RETRANS "tcp.analysis.retransmission" true "Retransmission" "The same data was sent again because no acknowledgment came back in time. A few are normal, many mean packets get lost on the way.";
    1 FAST_RETRANS "tcp.analysis.fast_retransmission" true "Fast retransmission" "The receiver reported a gap several times, so the sender repeated the missing data without waiting for the timeout.";
    2 SPURIOUS "tcp.analysis.spurious_retransmission" true "Needless retransmission" "This data had already been acknowledged, so sending it again was not needed. The acknowledgment probably got lost or was late.";
    3 OUT_OF_ORDER "tcp.analysis.out_of_order" true "Out of order" "This packet arrived after one that was sent later. Usually harmless, it happens when packets take different paths.";
    4 LOST "tcp.analysis.lost_segment" true "Earlier packet missing" "There is a gap before this packet: something was lost, or the capture missed it.";
    5 DUP_ACK "tcp.analysis.duplicate_ack" true "Duplicate acknowledgment" "The receiver repeats the last point it got everything up to, which tells the sender that something is missing.";
    6 ZERO_WINDOW "tcp.analysis.zero_window" true "Receiver is full" "The receiver has no buffer space left and asks the sender to stop. The program on that side is not reading fast enough.";
    7 WINDOW_FULL "tcp.analysis.window_full" true "Window full" "The sender has used all the space the receiver offered and must wait for it to catch up.";
    8 WINDOW_UPDATE "tcp.analysis.window_update" false "Window update" "The receiver has space again and tells the sender to go on.";
    9 KEEPALIVE "tcp.analysis.keep_alive" false "Keep-alive" "An empty check that the other side is still there.";
    10 KEEPALIVE_ACK "tcp.analysis.keep_alive_ack" false "Keep-alive answer" "The other side is still there.";
    11 PROBE "tcp.analysis.zero_window_probe" false "Zero window probe" "The sender checks whether the full receiver has space again.";
    12 PROBE_ACK "tcp.analysis.zero_window_probe_ack" false "Zero window probe answer" "The receiver answers the probe, still without space.";
    13 PORT_REUSED "tcp.analysis.reused_ports" false "Port reused" "A new connection with the same addresses and ports as an earlier one.";
    14 ACKED_UNSEEN "tcp.analysis.ack_lost_segment" true "Acknowledges unseen data" "This confirms data that is not in the capture: the capture missed packets.";
    15 RESET "tcp.analysis.reset" true "Connection reset" "One side cut the connection at once instead of closing it. Common for closed ports, firewalls and crashed programs.";
    16 MALFORMED "malformed_packet" true "Malformed" "The packet does not follow its protocol, or was cut during capture.";
    17 BAD_CHECKSUM "ip.checksum_bad" true "Wrong checksum" "The header checksum does not match: the packet was damaged or crafted.";
    18 DNS_ERROR "dns_error" true "Name lookup failed" "The DNS server answered with an error.";
    19 HTTP_ERROR "http_error" true "HTTP error" "The server answered with an error status (400 or above).";
    20 TLS_ALERT "tls_alert" true "TLS alert" "The encrypted connection failed or was refused.";
    21 CREDENTIALS "credentials" true "Password in clear text" "A user name or password crossed the network without encryption.";
}

impl Flags {
    pub fn has(self, f: Flags) -> bool {
        self.0 & f.0 != 0
    }
    pub fn add(&mut self, f: Flags) {
        self.0 |= f.0;
    }
    #[cfg(test)]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// Whether one of the flags is a problem
    pub fn bad(self) -> bool {
        Self::TABLE.iter().any(|t| t.2 && self.has(t.0))
    }
    pub fn iter(
        self,
    ) -> impl Iterator<Item = &'static (Flags, &'static str, bool, &'static str, &'static str)>
    {
        Self::TABLE.iter().filter(move |t| self.has(t.0))
    }
}

/// Process a conversation belongs to
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    pub pid: u32,
    pub name: Arc<str>,
}

/// State of one direction of a connection
#[derive(Debug, Clone, Default)]
pub struct Dir {
    /// Next sequence number expected
    next: Option<u32>,
    last_ack: Option<u32>,
    win: Option<u16>,
    wscale: Option<u8>,
    dup_acks: u32,
    /// Time of the packet that moved `next`
    next_us: i64,
    last_us: i64,
    keepalive: bool,
    probe: bool,
    first_seq: Option<u32>,
    /// Start of an unfinished message, with the sequence number that continues it
    buf: Vec<u8>,
    buf_next: Option<u32>,
    /// Payload bytes left in a record that is not worth keeping
    skip: usize,
    /// TLS: this side switched to encryption
    pub sealed: bool,
    /// Latest segments, to tell an exact repeat from a late arrival
    recent: [(u32, u32); 8],
    recent_at: usize,
}

#[derive(Debug, Clone, Default)]
pub struct TlsInfo {
    pub sni: String,
    pub alpn: String,
    pub version: String,
    pub cipher: String,
    pub ja3: String,
    pub ja3s: String,
    pub ja4: String,
    pub client_random: Option<[u8; 32]>,
}

/// One conversation. Side 0 opened it (or spoke first), side 1 answered
#[derive(Debug, Clone)]
pub struct Stream {
    pub id: u32,
    pub l4: Proto,
    pub ends: [(IpAddr, u16); 2],
    pub app: Option<Proto>,
    /// Name of the server: from the TLS or HTTP request, else from DNS
    pub host: Option<Arc<str>>,
    pub owner: Option<Owner>,
    /// Which side is this machine
    pub local: Option<usize>,
    pub country: Arc<str>,
    pub asn: Arc<str>,
    pub first_us: i64,
    pub last_us: i64,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    /// Packets still in the buffer
    pub kept: u32,
    /// Problems counted by kind
    pub retrans: u32,
    pub resets: u32,
    pub zero_windows: u32,
    /// Handshake round trip
    pub rtt_us: Option<i64>,
    syn_us: Option<i64>,
    synack_us: Option<i64>,
    /// 1 SYN, 2 SYN-ACK, 4 ACK, 8 data, 16 FIN, 32 RST
    pub stages: u8,
    pub tls: Option<Box<TlsInfo>>,
    pub dcid: Option<Arc<[u8]>>,
    pub crypto: Vec<(u64, Vec<u8>)>,
    /// Last user name seen before a password
    pub user: String,
    dirs: [Dir; 2],
}

/// a < b on the sequence number circle
fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl Stream {
    pub fn new(id: u32, l4: Proto, src: (IpAddr, u16), dst: (IpAddr, u16), us: i64) -> Self {
        Self {
            id,
            l4,
            ends: [src, dst],
            app: None,
            host: None,
            owner: None,
            local: None,
            country: Arc::from(""),
            asn: Arc::from(""),
            first_us: us,
            last_us: us,
            packets: [0; 2],
            bytes: [0; 2],
            kept: 0,
            retrans: 0,
            resets: 0,
            zero_windows: 0,
            rtt_us: None,
            syn_us: None,
            synack_us: None,
            stages: 0,
            tls: None,
            dcid: None,
            crypto: Vec::new(),
            user: String::new(),
            dirs: [Dir::default(), Dir::default()],
        }
    }

    pub fn side(&self, src: IpAddr, sport: u16) -> usize {
        usize::from(self.ends[0] != (src, sport))
    }

    /// The far end, seen from this machine (or the server when neither side is local)
    pub fn remote(&self) -> (IpAddr, u16) {
        self.ends[1 - self.local.unwrap_or(0)]
    }

    pub fn duration_us(&self) -> i64 {
        self.last_us - self.first_us
    }

    /// State in words, from the packets seen
    pub fn state(&self) -> &'static str {
        if self.l4 != Proto::Tcp {
            return "";
        }
        match self.stages {
            s if s & 32 != 0 && s & 8 == 0 && s & 1 != 0 => "refused",
            s if s & 32 != 0 => "reset",
            s if s & 16 != 0 => "closed",
            1 => "no answer",
            s if s & 2 != 0 && s & 4 == 0 => "opening",
            _ => "open",
        }
    }

    /// Whether a SYN with this sequence number starts a new connection on the same ports
    pub fn reused_by(&self, m: &TcpMeta, side: usize) -> bool {
        m.flags & (SYN | ACK) == SYN
            && self.stages & !1 != 0
            && self.dirs[side].first_seq.is_some_and(|s| s != m.seq)
    }

    /// TCP analysis, after the rules of the Wireshark user guide (section 7.5)
    #[allow(clippy::too_many_lines)]
    pub fn analyze(&mut self, side: usize, m: &TcpMeta, us: i64) -> Flags {
        let mut out = Flags::default();
        let is = |f: u16| m.flags & f != 0;
        let control = is(SYN | FIN | RST);
        self.stages |= match m.flags & (SYN | ACK) {
            SYN => 1,
            f if f == SYN | ACK => 2,
            _ if m.len == 0 && !is(FIN | RST) => 4,
            _ => 0,
        };
        self.stages |= u8::from(m.len > 0) << 3 | u8::from(is(FIN)) << 4 | u8::from(is(RST)) << 5;
        // round trip of the handshake
        match m.flags & (SYN | ACK) {
            SYN => self.syn_us = Some(us),
            f if f == SYN | ACK => self.synack_us = Some(us),
            ACK if self.rtt_us.is_none() && side == 0 => {
                if let (Some(a), Some(_)) = (self.syn_us, self.synack_us) {
                    self.rtt_us = Some(us - a);
                }
            }
            _ => {}
        }
        let near = self.rtt_us.unwrap_or(3000).max(1);
        let (a, b) = self.dirs.split_at_mut(1);
        let (f, r) = if side == 0 {
            (&mut a[0], &mut b[0])
        } else {
            (&mut b[0], &mut a[0])
        };
        let next = m
            .seq
            .wrapping_add(m.len)
            .wrapping_add(u32::from(is(SYN)))
            .wrapping_add(u32::from(is(FIN)));

        if is(RST) {
            out.add(Flags::RESET);
            self.resets += 1;
        }
        if m.win == 0 && !control && is(ACK) {
            out.add(Flags::ZERO_WINDOW);
            self.zero_windows += 1;
        }
        let expected = f.next;
        if m.len == 1 && expected == Some(m.seq) && r.win == Some(0) && !control {
            out.add(Flags::PROBE);
        }
        if m.len <= 1 && !control && expected == Some(m.seq.wrapping_add(1)) {
            out.add(Flags::KEEPALIVE);
        }
        if !is(RST | SYN) && expected.is_some_and(|n| lt(n, m.seq)) {
            out.add(Flags::LOST);
        }
        let same_ack = f.last_ack == Some(m.ack);
        if m.len == 0 && !control && is(ACK) && expected == Some(m.seq) && same_ack {
            let same_win = f.win == Some(m.win);
            if r.probe && m.win == 0 {
                out.add(Flags::PROBE_ACK);
            } else if r.keepalive && same_win && m.win != 0 {
                out.add(Flags::KEEPALIVE_ACK);
            } else if m.win != 0 && !same_win && !m.sack {
                out.add(Flags::WINDOW_UPDATE);
            } else if m.win != 0 && (same_win || m.sack) {
                out.add(Flags::DUP_ACK);
                f.dup_acks += 1;
            }
        } else if is(ACK) && !same_ack {
            f.dup_acks = 0;
        }
        if m.len > 0
            && !control
            && let (Some(ack), Some(win)) = (r.last_ack, r.win)
        {
            let shift = if f.wscale.is_some() {
                r.wscale.unwrap_or(0).min(14)
            } else {
                0
            };
            if win > 0 && next == ack.wrapping_add(u32::from(win) << shift) {
                out.add(Flags::WINDOW_FULL);
            }
        }
        if is(ACK) && !is(RST) && r.next.is_some_and(|n| lt(n, m.ack)) {
            out.add(Flags::ACKED_UNSEEN);
            r.next = Some(m.ack);
        }
        if (m.len > 0 || is(SYN | FIN))
            && !is(RST)
            && !out.has(Flags::KEEPALIVE)
            && expected.is_some_and(|n| lt(m.seq, n))
        {
            let acked = r.last_ack.is_some_and(|a| !lt(a, next));
            if m.len > 0 && !control && acked {
                out.add(Flags::SPURIOUS);
            } else if r.dup_acks >= 2 && r.last_ack == Some(m.seq) && us - r.last_us < 20_000 {
                out.add(Flags::FAST_RETRANS);
            } else if us - f.next_us <= near
                && expected != Some(next)
                && !f.recent.contains(&(m.seq, next))
            {
                out.add(Flags::OUT_OF_ORDER);
            } else {
                out.add(Flags::RETRANS);
            }
            if !out.has(Flags::OUT_OF_ORDER) {
                self.retrans += 1;
            }
        }
        if m.len > 0 {
            f.recent[f.recent_at % 8] = (m.seq, next);
            f.recent_at += 1;
        }
        f.keepalive = out.has(Flags::KEEPALIVE);
        f.probe = out.has(Flags::PROBE);
        if f.first_seq.is_none() || is(SYN) {
            f.first_seq = Some(m.seq);
        }
        if m.wscale.is_some() {
            f.wscale = m.wscale;
        }
        // a zero window probe does not count as sent data: it is dropped by the full receiver
        if !f.probe && expected.is_none_or(|n| lt(n, next)) {
            f.next = Some(next);
            f.next_us = us;
        }
        if is(ACK) {
            f.last_ack = Some(m.ack);
        }
        f.win = Some(m.win);
        f.last_us = us;
        out
    }

    pub fn sealed(&self, side: usize) -> bool {
        self.dirs[side].sealed
    }

    /// First sequence number of a side, to show relative numbers. A side that has not spoken
    /// yet is judged by what the other one acknowledged
    pub fn base(&self, side: usize) -> u32 {
        let other = &self.dirs[1 - side];
        self.dirs[side].first_seq.or(other.last_ack).unwrap_or(0)
    }

    /// Follows message boundaries. Returns the message this segment completes, if it was spread
    /// over several, and how many payload bytes belong to an earlier record
    pub fn reassemble(
        &mut self,
        side: usize,
        seq: u32,
        payload: &[u8],
        app: Option<Proto>,
    ) -> (Option<Arc<[u8]>>, usize) {
        let Some(app) = app.filter(|a| matches!(a, Proto::Tls | Proto::Http | Proto::Dns)) else {
            return (None, 0);
        };
        let d = &mut self.dirs[side];
        if payload.is_empty() {
            return (None, 0);
        }
        // only data in order can be joined: after a gap or a repeat, start over
        if d.buf_next.is_some_and(|n| n != seq) {
            if d.buf_next.is_some_and(|n| lt(seq, n)) {
                return (None, 0);
            }
            d.buf.clear();
            d.skip = 0;
        }
        d.buf_next = Some(seq.wrapping_add(payload.len() as u32));
        let mut skip = 0;
        let mut joined: Option<Arc<[u8]>> = None;
        if app == Proto::Tls && d.skip == 0 {
            let first = d.buf.is_empty();
            if !first {
                d.buf.extend_from_slice(payload);
            }
            let whole: &[u8] = if first { payload } else { &d.buf };
            let b = tls::boundary(whole, &mut d.sealed);
            if b.more && b.done == 0 && !first && whole.len() < MAX_BUFFER {
                return (None, payload.len());
            }
            let rest = if b.more {
                whole[b.done..].to_vec()
            } else {
                Vec::new()
            };
            let joined = (!first).then(|| Arc::from(whole));
            d.buf = rest;
            d.skip = b.skip;
            return (joined, 0);
        }
        if !d.buf.is_empty() {
            d.buf.extend_from_slice(payload);
            if incomplete(app, &d.buf) && d.buf.len() < MAX_BUFFER {
                return (None, payload.len());
            }
            joined = Some(Arc::from(std::mem::take(&mut d.buf)));
        } else if d.skip > 0 {
            skip = d.skip.min(payload.len());
            d.skip -= skip;
        }
        // what is left unfinished at the end of this segment
        let rest = &payload[skip..];
        if app == Proto::Tls {
            let b = tls::boundary(rest, &mut d.sealed);
            if b.more {
                d.buf = rest[b.done..].to_vec();
            }
            d.skip += b.skip;
        } else if joined.is_none() && !rest.is_empty() && incomplete(app, rest) {
            d.buf = rest.to_vec();
        }
        (joined, skip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> Stream {
        let ip = |n| IpAddr::from([10, 0, 0, n]);
        Stream::new(0, Proto::Tcp, (ip(1), 5000), (ip(2), 443), 0)
    }

    fn seg(flags: u16, seq: u32, ack: u32, len: u32) -> TcpMeta {
        TcpMeta {
            seq,
            ack,
            flags,
            win: 1000,
            len,
            ..TcpMeta::default()
        }
    }

    fn open(s: &mut Stream) {
        assert!(s.analyze(0, &seg(SYN, 99, 0, 0), 0).is_empty());
        assert!(
            s.analyze(1, &seg(SYN | ACK, 499, 100, 0), 20_000)
                .is_empty()
        );
        assert!(s.analyze(0, &seg(ACK, 100, 500, 0), 20_100).is_empty());
    }

    #[test]
    fn test_handshake_gives_the_round_trip_and_no_flags() {
        let mut s = stream();
        open(&mut s);
        assert_eq!(s.rtt_us, Some(20_100));
        assert_eq!(s.state(), "open");
        assert!(s.analyze(0, &seg(ACK, 100, 500, 50), 30_000).is_empty());
        assert!(s.analyze(1, &seg(ACK, 500, 150, 0), 31_000).is_empty());
    }

    #[test]
    fn test_retransmission_kinds() {
        let mut s = stream();
        open(&mut s);
        s.analyze(0, &seg(ACK, 100, 500, 50), 30_000);
        // sent again long after: a plain retransmission
        let f = s.analyze(0, &seg(ACK, 100, 500, 50), 400_000);
        assert_eq!(f, Flags::RETRANS);
        // acknowledged, then sent again: needless
        s.analyze(1, &seg(ACK, 500, 150, 0), 401_000);
        let f = s.analyze(0, &seg(ACK, 100, 500, 50), 700_000);
        assert_eq!(f, Flags::SPURIOUS);
        assert_eq!(s.retrans, 2);
    }

    #[test]
    fn test_gap_duplicate_acks_and_fast_retransmission() {
        let mut s = stream();
        open(&mut s);
        s.analyze(0, &seg(ACK, 100, 500, 50), 30_000);
        s.analyze(1, &seg(ACK, 500, 150, 0), 31_000);
        // 150..200 is missing
        let f = s.analyze(0, &seg(ACK, 200, 500, 50), 32_000);
        assert_eq!(f, Flags::LOST);
        for i in 0..3 {
            let f = s.analyze(1, &seg(ACK, 500, 150, 0), 33_000 + i);
            assert_eq!(f, Flags::DUP_ACK);
        }
        let f = s.analyze(0, &seg(ACK, 150, 500, 50), 34_000);
        assert_eq!(f, Flags::FAST_RETRANS);
    }

    #[test]
    fn test_swapped_packets_are_out_of_order_not_retransmitted() {
        let mut s = stream();
        open(&mut s);
        s.analyze(0, &seg(ACK, 100, 500, 50), 30_000);
        s.analyze(0, &seg(ACK, 200, 500, 50), 30_100);
        let f = s.analyze(0, &seg(ACK, 150, 500, 50), 30_200);
        assert_eq!(f, Flags::OUT_OF_ORDER);
        assert_eq!(s.retrans, 0);
    }

    #[test]
    fn test_keep_alive_and_zero_window() {
        let mut s = stream();
        open(&mut s);
        s.analyze(0, &seg(ACK, 100, 500, 50), 30_000);
        s.analyze(1, &seg(ACK, 500, 150, 0), 31_000);
        assert_eq!(
            s.analyze(0, &seg(ACK, 149, 500, 0), 9_000_000),
            Flags::KEEPALIVE
        );
        assert_eq!(
            s.analyze(1, &seg(ACK, 500, 150, 0), 9_001_000),
            Flags::KEEPALIVE_ACK
        );
        let mut full = seg(ACK, 500, 150, 0);
        full.win = 0;
        assert_eq!(s.analyze(1, &full, 9_002_000), Flags::ZERO_WINDOW);
        assert_eq!(
            s.analyze(0, &seg(ACK, 150, 500, 1), 9_100_000),
            Flags::PROBE
        );
        assert!(s.analyze(1, &full, 9_101_000).has(Flags::PROBE_ACK));
        assert_eq!(
            s.analyze(1, &seg(ACK, 500, 150, 0), 9_200_000),
            Flags::WINDOW_UPDATE
        );
    }

    #[test]
    fn test_sequence_numbers_wrap_around() {
        let mut s = stream();
        s.analyze(0, &seg(ACK, u32::MAX - 10, 500, 20), 0);
        // the next byte is number 9
        assert!(s.analyze(0, &seg(ACK, 9, 500, 20), 10).is_empty());
        assert_eq!(s.analyze(0, &seg(ACK, 50, 500, 20), 20), Flags::LOST);
    }

    #[test]
    fn test_refused_and_reused() {
        let mut s = stream();
        s.analyze(0, &seg(SYN, 99, 0, 0), 0);
        assert_eq!(s.state(), "no answer");
        assert!(!s.reused_by(&seg(SYN, 99, 0, 0), 0));
        assert_eq!(s.analyze(1, &seg(RST | ACK, 0, 100, 0), 10), Flags::RESET);
        assert_eq!(s.state(), "refused");
        assert!(s.reused_by(&seg(SYN, 7777, 0, 0), 0));
    }

    #[test]
    fn test_tls_message_over_three_segments() {
        let mut s = stream();
        let mut hello = vec![22, 3, 1, 0, 200];
        hello.extend(vec![1u8; 200]);
        let app = Some(Proto::Tls);
        hello[5..9].copy_from_slice(&[1, 0, 0, 196]);
        assert_eq!(s.reassemble(0, 0, &hello[..3], app), (None, 0));
        assert_eq!(s.reassemble(0, 3, &hello[3..100], app), (None, 97));
        let (joined, _) = s.reassemble(0, 100, &hello[100..], app);
        assert_eq!(joined.as_deref(), Some(&hello[..]));
        // encrypted data is not buffered, only its length is followed
        let mut data = vec![23, 3, 3, 0, 100];
        data.extend(vec![9u8; 40]);
        assert_eq!(s.reassemble(0, 205, &data, app), (None, 0));
        let mut rest = vec![9u8; 60];
        rest.extend([23, 3, 3, 0, 1, 7]);
        assert_eq!(s.reassemble(0, 250, &rest, app), (None, 60));
    }

    #[test]
    fn test_reassembly_starts_over_after_a_gap() {
        let mut s = stream();
        let app = Some(Proto::Http);
        assert_eq!(s.reassemble(0, 0, b"GET / HTTP/1.1\r\nHo", app), (None, 0));
        // bytes 18..30 are lost: nothing wrong may be joined
        assert_eq!(s.reassemble(0, 30, b"\r\n\r\n", app).0, None);
    }
}
