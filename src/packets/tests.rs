//! Tests of the engine as a whole, on frames built byte by byte

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use pcap::Linktype;

use crate::networking::types::ip_blacklist::IpBlacklist;
use crate::packets::dissect::{ACK, Ctx, FIN, PSH, RST, SYN, dissect};
use crate::packets::engine::{Core, Engine, Raw};
use crate::packets::filter::Filter;
use crate::packets::proto::Proto;
use crate::packets::record::SocketOwner;
use crate::packets::stream::Flags;
use crate::packets::tree::Val;
use crate::security::findings::Severity;

pub const ME: [u8; 4] = [192, 168, 1, 42];
pub const WEB: [u8; 4] = [93, 184, 216, 34];
const MAC_ME: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_GW: [u8; 6] = [2, 0, 0, 0, 0, 2];

fn eth(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut f = MAC_GW.to_vec();
    f.extend(MAC_ME);
    f.extend(ty.to_be_bytes());
    f.extend(body);
    f
}

pub fn ip4(src: [u8; 4], dst: [u8; 4], p: u8, body: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend(((20 + body.len()) as u16).to_be_bytes());
    h.extend([0, 1, 0x40, 0, 64, p, 0, 0]);
    h.extend(src);
    h.extend(dst);
    let sum = crate::packets::dissect::checksum(&h, 0);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h.extend(body);
    eth(0x0800, &h)
}

pub fn udp(src: ([u8; 4], u16), dst: ([u8; 4], u16), body: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(src.1.to_be_bytes());
    u.extend(dst.1.to_be_bytes());
    u.extend(((8 + body.len()) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(body);
    ip4(src.0, dst.0, 17, &u)
}

pub fn tcp(
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
    flags: u16,
    seq: u32,
    ack: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(src.1.to_be_bytes());
    t.extend(dst.1.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(ack.to_be_bytes());
    t.extend((0x5000 | flags).to_be_bytes());
    t.extend(64_000u16.to_be_bytes());
    t.extend([0, 0, 0, 0]);
    t.extend(body);
    ip4(src.0, dst.0, 6, &t)
}

fn qname(n: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in n.split('.') {
        v.push(l.len() as u8);
        v.extend(l.as_bytes());
    }
    v.push(0);
    v
}

pub fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    m.extend(qname(name));
    m.extend([0, 1, 0, 1]);
    m
}

pub fn dns_reply(id: u16, name: &str, rcode: u8, ip: Option<[u8; 4]>) -> Vec<u8> {
    let mut m = dns_query(id, name);
    m[2] = 0x81;
    m[3] = 0x80 | rcode;
    if let Some(ip) = ip {
        m[7] = 1;
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend(ip);
    }
    m
}

pub struct Net {
    pub core: Core,
    pub us: i64,
}

impl Net {
    pub fn new() -> Self {
        let mut core = Core::new(Linktype::ETHERNET, 64 << 20, None, IpBlacklist::default());
        core.local.insert(IpAddr::from(ME));
        Self {
            core,
            us: 1_700_000_000_000_000,
        }
    }

    pub fn put(&mut self, frame: Vec<u8>) -> u64 {
        self.after(1000, frame)
    }

    pub fn after(&mut self, us: i64, frame: Vec<u8>) -> u64 {
        self.us += us;
        self.core.ingest(Raw {
            us: self.us,
            olen: frame.len() as u32,
            data: frame.into(),
        });
        self.core.total()
    }

    pub fn filter(&mut self, text: &str) -> Vec<u64> {
        let f = Filter::parse(text)
            .unwrap_or_else(|e| panic!("{text}: {}", e.message))
            .unwrap();
        self.core.set_filter(Some(Arc::new(f)));
        while self.core.scan(1000) {}
        (0..self.core.shown())
            .map(|i| self.core.shown_at(i).unwrap().no)
            .collect()
    }

    fn finding(&self, start: &str) -> Option<&crate::packets::detect::WireFinding> {
        self.core
            .detector
            .found
            .iter()
            .find(|f| f.key.starts_with(start))
    }
}

/// A name lookup, then a web request over TCP: packets 1 to 9
pub fn browse(net: &mut Net) {
    let (me, web) = ((ME, 50_000), (WEB, 80));
    let dns = ([1, 1, 1, 1], 53);
    net.put(udp((ME, 40_000), dns, &dns_query(7, "example.com")));
    net.after(
        12_000,
        udp(
            dns,
            (ME, 40_000),
            &dns_reply(7, "example.com", 0, Some(WEB)),
        ),
    );
    net.put(tcp(me, web, SYN, 100, 0, b""));
    net.after(20_000, tcp(web, me, SYN | ACK, 900, 101, b""));
    net.put(tcp(me, web, ACK, 101, 901, b""));
    net.put(tcp(
        me,
        web,
        ACK | PSH,
        101,
        901,
        b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n",
    ));
    let len = b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".len() as u32;
    let body =
        b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
    net.after(30_000, tcp(web, me, ACK | PSH, 901, 101 + len, body));
    net.put(tcp(
        me,
        web,
        ACK | FIN,
        101 + len,
        901 + body.len() as u32,
        b"",
    ));
    net.put(tcp(
        web,
        me,
        ACK | FIN,
        901 + body.len() as u32,
        102 + len,
        b"",
    ));
}

#[test]
fn test_summary_of_a_web_visit() {
    let mut n = Net::new();
    browse(&mut n);
    let info: Vec<String> = (1..=9)
        .map(|i| n.core.get(i).unwrap().info.to_string())
        .collect();
    assert_eq!(info[0], "Query A example.com");
    assert_eq!(info[1], "Response A example.com > A 93.184.216.34");
    assert_eq!(info[2], "50000 > 80 [SYN] Seq=0 Win=64000 Len=0");
    assert_eq!(info[4], "50000 > 80 [ACK] Seq=1 Ack=1 Win=64000 Len=0");
    assert_eq!(info[5], "GET example.com/a?b=1");
    assert_eq!(info[6], "HTTP/1.1 404 Not Found (text/html)");
    assert_eq!(n.core.streams.len(), 2);
    let s = &n.core.streams[&1];
    assert_eq!(
        (s.app, s.host.as_deref()),
        (Some(Proto::Http), Some("example.com"))
    );
    assert_eq!(s.rtt_us, Some(21_000));
    assert_eq!(s.state(), "closed");
    assert_eq!(s.packets, [4, 3]);
    assert!(n.core.get(7).unwrap().flags.has(Flags::HTTP_ERROR));
    // the activity log pairs questions with answers
    let a: Vec<_> = n
        .core
        .activity
        .iter()
        .map(|a| (a.name.as_str(), a.detail.as_str(), a.ms))
        .collect();
    assert_eq!(a[0], ("example.com", "A > 93.184.216.34", Some(12.0)));
    assert_eq!(
        a[1],
        (
            "GET example.com/a?b=1",
            "status 404, text/html, 5 bytes",
            Some(30.0)
        )
    );
}

#[test]
fn test_filters_on_real_packets() {
    let mut n = Net::new();
    browse(&mut n);
    n.put(udp((ME, 5000), ([10, 0, 0, 5], 9999), b"\x01\x02payload"));
    for (text, want) in [
        ("dns", vec![1, 2]),
        ("tcp", (3..=9).collect()),
        ("http", vec![6, 7]),
        ("ip.addr == 93.184.216.34 && http", vec![6, 7]),
        ("ip.addr == 10.0.0.0/8", vec![10]),
        // hides the host, unlike old Wireshark versions
        ("ip.addr != 93.184.216.34", vec![1, 2, 10]),
        ("!(ip.addr == 93.184.216.34)", vec![1, 2, 10]),
        ("tcp.flags.syn == 1 && tcp.flags.ack == 0", vec![3]),
        ("tcp.flags.syn", vec![3, 4]),
        ("tcp.port in {80, 443}", (3..=9).collect()),
        ("port in {9000..10000}", vec![10]),
        ("http.request.method == \"GET\"", vec![6]),
        ("http.response.code >= 400", vec![7]),
        ("http.host contains \"example\"", vec![6]),
        ("dns.qry.name matches \"^ex.*com$\"", vec![1, 2]),
        ("dns.a == 93.184.216.34", vec![2]),
        ("host == example.com", (3..=9).collect()),
        ("dir == out", vec![1, 3, 5, 6, 8, 10]),
        ("frame.number > 8", vec![9, 10]),
        ("frame.len > 0.1k", vec![6, 7]),
        ("udp[8:2] == 01:02", vec![10]),
        ("data.data contains \"payload\"", vec![10]),
        ("frame contains 01:02:70", vec![10]),
        ("len(http.host) == 11", vec![6]),
        ("lower(http.user_agent) == test", vec![6]),
        ("count(ip.addr) == 2 and udp", vec![1, 2, 10]),
        ("ip.src == ip.dst", vec![]),
        ("tcp.srcport > tcp.dstport and http", vec![6]),
        ("eth.src == 02:00", (1..=10).collect()),
        ("tcp xor http", vec![3, 4, 5, 8, 9]),
        ("bad", vec![7]),
        ("http_error", vec![7]),
        ("HTTP OR DNS", vec![1, 2, 6, 7]),
        // plain words
        ("93.184.216.34", (3..=9).collect()),
        ("443", vec![]),
        (":80", (3..=9).collect()),
        ("example.com", (1..=9).collect()),
        ("404", vec![]),
        ("\"404\"", vec![7]),
        ("example.com dns", vec![1, 2]),
        ("outgoing udp", vec![1, 10]),
        ("errors", vec![7]),
        ("02:00:00:00:00:01 udp !dns", vec![10]),
    ] {
        assert_eq!(n.filter(text), want, "{text}");
    }
}

#[test]
fn test_filter_errors_explain_themselves() {
    let e = |t: &str| Filter::parse(t).unwrap_err();
    assert_eq!(e("tcp.prt == 80").fix.as_deref(), Some("tcp.port == 80"));
    assert_eq!(
        e("http && tcp.prt == 80").fix.as_deref(),
        Some("http && tcp.port == 80")
    );
    assert!(
        e("tcp.prt == 80")
            .message
            .contains("Did you mean tcp.port?")
    );
    for (text, want) in [
        ("ip.addr == 300.1.1.1", "is not an address"),
        ("tcp.port == abc", "is not a number"),
        ("(tcp", "not closed"),
        ("tcp &&", "missing at the end"),
        ("== 5", "missing before"),
        ("tcp.port in 80", "A list looks like"),
        ("dns.qry.name matches \"(\"", "not a valid pattern"),
        ("tcp )", "does not fit"),
        ("\"open", "not closed"),
    ] {
        assert!(
            e(text).message.contains(want),
            "{text}: {}",
            e(text).message
        );
    }
    assert!(Filter::parse("   ").unwrap().is_none());
    let f = Filter::parse("1.1.1.1 dns").unwrap().unwrap();
    assert_eq!(f.reading.as_deref(), Some("ip.addr == 1.1.1.1"));
}

#[test]
fn test_new_packets_are_filtered_as_they_arrive_and_old_ones_leave() {
    let mut n = Net::new();
    browse(&mut n);
    assert_eq!(n.filter("dns"), [1, 2]);
    n.put(udp(
        (ME, 40_001),
        ([1, 1, 1, 1], 53),
        &dns_query(8, "b.org"),
    ));
    assert!(!n.core.scan(100));
    assert_eq!(n.core.shown(), 3);
    n.core.limit = n.core.bytes - 1;
    n.put(udp((ME, 5000), ([10, 0, 0, 5], 9999), b"x"));
    n.core.scan(100);
    assert!(n.core.evicted >= 1);
    assert!(n.core.bytes <= n.core.limit);
    let first = n.core.packets.front().unwrap().no;
    assert!((0..n.core.shown()).all(|i| n.core.shown_at(i).unwrap().no >= first));
    assert_eq!(n.core.get(1).map(|p| p.no), None);
    // conversations disappear with their last packet
    let kept: u32 = n.core.streams.values().map(|s| s.kept).sum();
    assert_eq!(
        kept as usize,
        n.core.packets.iter().filter(|p| p.stream.is_some()).count()
    );
}

#[test]
fn test_details_highlight_the_right_bytes() {
    let mut n = Net::new();
    browse(&mut n);
    let p = n.core.get(1).unwrap();
    let (_, t) = dissect(&p.data, p.data.len(), Linktype::ETHERNET, p.ctx.clone());
    let node = t.nodes.iter().find(|x| x.field == "dns.qry.name").unwrap();
    assert_eq!(node.val, Val::S("example.com".into()));
    assert_eq!(
        &p.data[node.start..node.start + node.len],
        qname("example.com")
    );
    let node = t.nodes.iter().find(|x| x.field == "ip.src").unwrap();
    assert_eq!(&p.data[node.start..node.start + 4], ME);
    assert_eq!(node.val, Val::Ip(IpAddr::from(Ipv4Addr::from(ME))));
}

#[test]
fn test_no_input_can_crash_the_dissectors() {
    let mut n = Net::new();
    browse(&mut n);
    let quic: Vec<u8> = include_str!("../../resources/test/quic_client_initial.txt")
        .split_whitespace()
        .collect::<String>()
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect();
    let mut seeds: Vec<Vec<u8>> = n.core.packets.iter().map(|p| p.data.to_vec()).collect();
    seeds.push(udp((ME, 5000), (WEB, 443), &quic));
    // every UDP and TCP dissector, reached through its port
    for port in [
        21, 22, 23, 25, 53, 67, 69, 80, 88, 110, 123, 137, 143, 161, 389, 443, 445, 502, 514, 546,
        1194, 1812, 1883, 1900, 3306, 3389, 4789, 5004, 5060, 5353, 5355, 5432, 6379, 6667, 51820,
    ] {
        for fill in [0u8, 1, 3, 0x30, 0xff] {
            seeds.push(udp((ME, port), (WEB, port), &[fill; 80]));
            seeds.push(tcp((ME, 5000), (WEB, port), ACK, 1, 1, &[fill; 80]));
        }
    }
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for link in [
        Linktype::ETHERNET,
        Linktype::LINUX_SLL,
        Linktype::LINUX_SLL2,
        Linktype::NULL,
        Linktype(12),
    ] {
        for s in &seeds {
            for _ in 0..60 {
                let mut f = s.clone();
                for _ in 0..=rnd() % 6 {
                    let i = (rnd() % f.len() as u64) as usize;
                    f[i] = rnd() as u8;
                }
                f.truncate(1 + (rnd() % f.len() as u64) as usize);
                let ctx = Ctx {
                    hint: (rnd() % 2 == 0)
                        .then(|| Proto::ALL[(rnd() % Proto::ALL.len() as u64) as usize]),
                    skip: (rnd() % 50) as usize,
                    ..Ctx::default()
                };
                let (o, t) = dissect(&f, f.len(), link, ctx);
                assert!(o.payload.0 + o.payload.1 <= f.len());
                for node in &t.nodes {
                    let buf = if node.buf == 0 {
                        f.len()
                    } else {
                        t.bufs[node.buf - 1].1.len()
                    };
                    assert!(
                        node.start + node.len <= buf,
                        "{} {}+{} > {buf}",
                        node.label,
                        node.start,
                        node.len
                    );
                }
            }
        }
    }
}

#[test]
fn test_dns_compression_loop_ends() {
    let mut m = dns_query(1, "a.b");
    m[12] = 0xc0;
    m[13] = 12;
    let f = udp((ME, 40_000), ([1, 1, 1, 1], 53), &m);
    let (o, _) = dissect(&f, f.len(), Linktype::ETHERNET, Ctx::default());
    assert_eq!(o.proto, Some(Proto::Udp));
}

#[test]
fn test_owner_of_a_connection() {
    let mut n = Net::new();
    let own = |port, remote, pid, name: &str| SocketOwner {
        l4: Proto::Tcp,
        local: (Some(IpAddr::from(ME)), port),
        remote,
        pid,
        name: Arc::from(name),
    };
    browse(&mut n);
    assert!(n.filter("process == firefox").is_empty());
    n.core.set_owners(vec![
        own(50_000, Some((IpAddr::from([9, 9, 9, 9]), 80)), 1, "other"),
        own(50_000, Some((IpAddr::from(WEB), 80)), 77, "firefox"),
    ]);
    assert_eq!(n.filter("process == firefox"), (3..=9).collect::<Vec<_>>());
    assert_eq!(n.filter("pid == 77 && http"), [6, 7]);
    // a later owner of the same port does not take over the old connection
    n.core
        .set_owners(vec![own(50_000, Some((IpAddr::from(WEB), 80)), 99, "curl")]);
    assert_eq!(n.filter("pid == 99"), [0u64; 0]);
}

#[test]
fn test_finds_a_port_scan_but_not_a_browser() {
    let mut n = Net::new();
    let far = [203, 0, 113, 9];
    for port in 1..=60u16 {
        n.put(tcp((ME, 50_000 + port), (far, 443), SYN, 1, 0, b""));
    }
    assert!(n.finding("scan").is_none() && n.finding("sweep").is_none());
    for port in 1..=24u16 {
        n.put(tcp((far, 40_000), (ME, port), SYN, 1, 0, b""));
        n.put(tcp((ME, port), (far, 40_000), RST | ACK, 0, 2, b""));
    }
    assert!(n.finding("scan").is_none());
    n.put(tcp((far, 40_000), (ME, 25), SYN, 1, 0, b""));
    let f = n.finding("scan").unwrap();
    assert_eq!((f.severity, f.mitre), (Severity::Medium, "T1046"));
    let filter = f.filter.clone();
    assert_eq!(n.filter(&filter).len(), 25);
}

#[test]
fn test_finds_a_beacon() {
    let mut n = Net::new();
    let c2 = ([203, 0, 113, 66], 8443);
    for i in 0..12u16 {
        let me = (ME, 41_000 + i);
        n.after(
            30_000_000 + i64::from(i % 2) * 200_000,
            tcp(me, c2, SYN, 1, 0, b""),
        );
        n.put(tcp(c2, me, SYN | ACK, 1, 2, b""));
        n.put(tcp(me, c2, ACK, 2, 2, &[7; 200]));
    }
    let f = n.finding("beacon").unwrap();
    assert!(f.detail.contains("one every 30 seconds"), "{}", f.detail);
    assert!(f.count >= 8);
}

#[test]
fn test_finds_dns_tunnel_and_generated_domains() {
    let mut n = Net::new();
    let dns = ([1, 1, 1, 1], 53);
    let word = |i: u64| {
        let mut x = i.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..36)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                char::from(b"abcdefghijklmnopqrstuvwxyz234567"[(x % 32) as usize])
            })
            .collect::<String>()
    };
    for i in 1..=24 {
        n.put(udp(
            (ME, 40_000),
            dns,
            &dns_query(i as u16, &format!("{}.evil.example", word(i))),
        ));
    }
    assert!(n.finding("tunnel").is_none());
    n.put(udp(
        (ME, 40_000),
        dns,
        &dns_query(99, &format!("{}.evil.example", word(99))),
    ));
    assert_eq!(n.finding("tunnel").unwrap().mitre, "T1071.004");
    for i in 200..=220 {
        let name = format!("{}.com", &word(i)[..14]);
        n.put(udp((ME, 40_000), dns, &dns_query(i as u16, &name)));
        n.put(udp(dns, (ME, 40_000), &dns_reply(i as u16, &name, 3, None)));
    }
    assert!(n.finding("dga").is_some());
}

#[test]
fn test_finds_clear_text_logins_without_repeating_the_password() {
    let mut n = Net::new();
    let (me, ftp) = ((ME, 50_001), ([203, 0, 113, 5], 21));
    n.put(tcp(me, ftp, SYN, 1, 0, b""));
    n.put(tcp(me, ftp, ACK, 2, 1, b"USER alice\r\n"));
    n.put(tcp(me, ftp, ACK, 14, 1, b"PASS hunter2\r\n"));
    let f = n.finding("cred").unwrap();
    assert!(f.detail.contains("\"alice\"") && !f.detail.contains("hunter2"));
    assert_eq!(f.severity, Severity::High);
    assert!(!n.core.get(3).unwrap().info.contains("hunter2"));
    let web = (WEB, 80);
    n.put(tcp(
        (ME, 50_002),
        web,
        ACK,
        1,
        1,
        b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic Ym9iOnNlY3JldA==\r\n\r\n",
    ));
    n.put(tcp((ME, 50_003), web, ACK, 1, 1,
        b"POST /in HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=eve&password=abc"));
    assert_eq!(n.filter("credentials"), [3, 4, 5]);
    let all: String = n
        .core
        .detector
        .found
        .iter()
        .map(|f| f.detail.clone())
        .collect();
    assert!(!all.contains("secret") && !all.contains("abc\""));
}

#[test]
fn test_finds_arp_spoofing() {
    let arp = |op: u8, mac: [u8; 6], ip: [u8; 4], tip: [u8; 4]| {
        let mut b = vec![0, 1, 8, 0, 6, 4, 0, op];
        b.extend(mac);
        b.extend(ip);
        b.extend([0; 6]);
        b.extend(tip);
        eth(0x0806, &b)
    };
    let gw = [192, 168, 1, 1];
    let mut n = Net::new();
    n.put(arp(2, MAC_GW, gw, ME));
    n.put(arp(2, MAC_GW, gw, ME));
    assert!(n.finding("arp").is_none());
    n.put(arp(2, [6, 6, 6, 6, 6, 6], gw, ME));
    let f = n.finding("arp").unwrap();
    assert_eq!(f.mitre, "T1557.002");
    let filter = f.filter.clone();
    assert_eq!(n.filter(&filter), [1, 2, 3]);
}

#[test]
fn test_finds_a_program_over_plain_http() {
    let mut n = Net::new();
    let (me, web) = ((ME, 50_000), (WEB, 80));
    n.put(tcp(
        me,
        web,
        ACK,
        1,
        1,
        b"GET /x HTTP/1.1\r\nHost: files.test\r\n\r\n",
    ));
    n.put(tcp(
        web,
        me,
        ACK,
        1,
        37,
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n\x7fELF\x02\x01\x01\x00\x00",
    ));
    let f = n.finding("program").unwrap();
    assert!(f.detail.contains("Linux program") && f.detail.contains("files.test"));
}

#[test]
fn test_engine_thread_takes_packets_and_stops() {
    let core = Core::new(Linktype::ETHERNET, 1 << 20, None, IpBlacklist::default());
    let e = Engine::start(core, true);
    let tap = e.tap();
    for i in 0..500u32 {
        let f = udp((ME, 5000), (WEB, 9000), &i.to_be_bytes());
        tap.push(i64::from(i), f.len() as u32, &f, false);
    }
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while e.read().total() < 500 && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(e.read().total(), 500);
    e.set_recording(false);
    tap.push(0, 3, b"abc", false);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(e.read().total(), 500);
    drop(e);
    assert!(!tap.recording());
}

/// Loads a capture file through the engine
pub fn load(path: &std::path::Path) -> Option<Core> {
    let mut cap = pcap::Capture::from_file(path).ok()?;
    let mut core = Core::new(cap.get_datalink(), 1 << 30, None, IpBlacklist::default());
    while let Ok(p) = cap.next_packet() {
        #[allow(clippy::useless_conversion)]
        let us = i64::from(p.header.ts.tv_sec) * 1_000_000 + i64::from(p.header.ts.tv_usec);
        core.ingest(Raw {
            us,
            olen: p.header.len,
            data: p.data.into(),
        });
    }
    Some(core)
}

/// Writes the fields of every packet of the captures in `VS_CAPS` to `VS_OUT`, one JSON object
/// per packet, to compare them with another decoder
#[test]
#[ignore = "needs a folder of captures"]
fn dump_fields_for_comparison() {
    use std::io::Write;
    let (Ok(dir), Ok(out)) = (std::env::var("VS_CAPS"), std::env::var("VS_OUT")) else {
        return;
    };
    let mut out = std::io::BufWriter::new(std::fs::File::create(out).unwrap());
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
        if !matches!(ext, "pcap" | "pcapng") {
            continue;
        }
        let Some(core) = load(&path) else { continue };
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        for p in &core.packets {
            let (_, t) = dissect(&p.data, p.olen as usize, core.link, p.ctx.clone());
            let mut f: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            for n in t.nodes.iter().filter(|n| !n.field.is_empty()) {
                let v = match &n.val {
                    Val::None => "1".to_string(),
                    Val::U(v) => v.to_string(),
                    Val::F(v) => v.to_string(),
                    Val::B(v) => u8::from(*v).to_string(),
                    Val::S(v) => v.clone(),
                    Val::Ip(v) => v.to_string(),
                    Val::Mac(v) => crate::packets::tree::hex(v),
                    Val::Bytes(v) => crate::packets::tree::hex_plain(v),
                };
                f.entry(n.field.to_string()).or_default().push(v);
            }
            for x in p.flags.iter() {
                f.insert(x.1.to_string(), vec!["1".into()]);
            }
            if let Some(s) = p.stream {
                f.insert("stream".into(), vec![s.to_string()]);
            }
            let line = serde_json::json!({"file": name, "no": p.no, "proto": p.proto.filter(), "info": p.info, "f": f});
            writeln!(out, "{line}").unwrap();
        }
    }
}

/// Decrypts the captures in `VS_CAPS` with the key logs next to them
#[test]
#[ignore = "needs a folder of captures"]
fn decrypt_captures() {
    use crate::packets::follow::{all_objects, follow, h2_text, is_h2};
    let Ok(dir) = std::env::var("VS_CAPS") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    for (cap, keys) in [
        ("tls13-rfc8446.pcap", "tls13-rfc8446.keys"),
        (
            "tls13-20-chacha20poly1305.pcap",
            "tls13-20-chacha20poly1305.keys",
        ),
        ("tls12-chacha20poly1305.pcap", "tls12-chacha20poly1305.keys"),
        ("tls12-dsb.pcapng", "tls12-dsb-1.keys"),
        ("http2-data-reassembly.pcap", "http2-data-reassembly.keys"),
    ] {
        let log = crate::packets::tlsdec::KeyLog::parse(
            &std::fs::read_to_string(dir.join(keys)).unwrap(),
        );
        let core = load(&dir.join(cap)).unwrap();
        let mut ids: Vec<u32> = core.streams.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let f = follow(&core, id, Some(&log));
            let show = if is_h2(&f) {
                h2_text(&f)
            } else {
                f.chunks.clone()
            };
            println!(
                "== {cap} stream {id}: {} | {}",
                core.streams[&id].host.as_deref().unwrap_or("-"),
                f.note
            );
            for c in show.iter().take(6) {
                let t: String = String::from_utf8_lossy(&c.data).chars().take(150).collect();
                println!("  {} #{} {:?}", c.side, c.no, t);
            }
        }
        for o in all_objects(&core, Some(&log)) {
            println!(
                "  file {} {} {} {} bytes {}",
                o.host,
                o.path,
                o.ctype,
                o.data.len(),
                &o.sha256[..12]
            );
        }
    }
}

/// Speed of the engine on the captures in `VS_CAPS`, repeated until there are enough packets
#[test]
#[ignore = "measures speed, run it in release mode"]
fn measure_speed() {
    use std::time::Instant;
    let Ok(dir) = std::env::var("VS_CAPS") else {
        return;
    };
    let mut frames: Vec<(u32, Vec<u8>)> = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let Ok(mut cap) = pcap::Capture::from_file(e.path()) else {
            continue;
        };
        if cap.get_datalink() != Linktype::ETHERNET {
            continue;
        }
        while let Ok(p) = cap.next_packet() {
            frames.push((p.header.len, p.data.to_vec()));
        }
    }
    let mut core = Core::new(Linktype::ETHERNET, 2 << 30, None, IpBlacklist::default());
    let total = 400_000;
    let start = Instant::now();
    for i in 0..total {
        let (olen, data) = &frames[i % frames.len()];
        core.ingest(Raw {
            us: i as i64 * 50,
            olen: *olen,
            data: data.as_slice().into(),
        });
    }
    let t = start.elapsed().as_secs_f64();
    println!(
        "SPEED ingest {total} packets in {t:.2} s, {:.0} per second, {} MB",
        total as f64 / t,
        core.bytes / 1_000_000
    );
    for f in [
        "tcp",
        "ip.addr == 10.0.0.0/8 && tcp.port == 443",
        "bad",
        "firefox",
        "dns.qry.name contains \"a\"",
        "http.host contains \"a\"",
        "frame contains \"abc\"",
        "ip.id > 5",
    ] {
        core.set_filter(Some(Arc::new(Filter::parse(f).unwrap().unwrap())));
        let start = Instant::now();
        while core.scan(4096) {}
        println!(
            "SPEED filter {f}: {:.0} ms, {} hits",
            start.elapsed().as_secs_f64() * 1000.0,
            core.shown()
        );
    }
}

/// Exports a capture and checks that `tshark` sees the same packets, notes and programs
#[test]
#[ignore = "needs tshark"]
fn tshark_reads_our_exports() {
    let mut n = Net::new();
    browse(&mut n);
    n.core.marks.insert(
        6,
        crate::packets::filter::Mark {
            marked: true,
            note: "look here".into(),
        },
    );
    n.core.set_owners(vec![SocketOwner {
        l4: Proto::Tcp,
        local: (None, 50_000),
        remote: None,
        pid: 4242,
        name: Arc::from("curl"),
    }]);
    let dir = crate::packets::tshark::Scratch::new().unwrap();
    let path = dir.0.join("x.pcapng");
    let mut f = std::fs::File::create(&path).unwrap();
    crate::packets::export::pcapng(&mut f, &n.core, n.core.packets.iter()).unwrap();
    let out = std::process::Command::new("tshark")
        .arg("-r")
        .arg(&path)
        .args([
            "-n",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "frame.len",
            "-e",
            "frame.comment",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<&str> = text.lines().collect();
    assert_eq!(rows.len(), 9, "{text}");
    assert!(
        rows[5].contains("look here") && rows[5].contains("Program: curl (pid 4242)"),
        "{}",
        rows[5]
    );
    // the packet asked for is the packet decoded
    let p = n.core.get(6).unwrap();
    let nodes = crate::packets::tshark::decode(&path, 6, None, &p.data).unwrap();
    let uri = nodes
        .iter()
        .find(|n| n.field == "http.request.uri")
        .unwrap();
    assert_eq!(uri.val, Val::S("/a?b=1".into()));
    assert_eq!(&p.data[uri.start..uri.start + uri.len], b"/a?b=1");
}

/// How many very short connections are matched to the program that opened them. Captures on the
/// loopback interface, so the test binary needs `cap_net_raw`
#[test]
#[ignore = "needs capture permission and curl"]
fn measure_owner_coverage() {
    use std::io::{Read, Write};
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let delay = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let wait = delay.clone();
    std::thread::spawn(move || {
        for c in server.incoming().flatten() {
            let mut c = c;
            let _ = c.read(&mut [0; 500]);
            // as long as an answer from the internet takes
            std::thread::sleep(std::time::Duration::from_millis(
                wait.load(std::sync::atomic::Ordering::Relaxed),
            ));
            let _ =
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let mut core = Core::new(Linktype::ETHERNET, 1 << 28, None, IpBlacklist::default());
    core.local.insert(IpAddr::from([127, 0, 0, 1]));
    let e = Engine::start(core, true);
    e.watch_owners();
    let tap = e.tap();
    std::thread::spawn(move || {
        let mut cap = pcap::Capture::from_device("lo")
            .unwrap()
            .immediate_mode(true)
            .snaplen(65_535)
            .open()
            .unwrap();
        cap.filter(&format!("tcp port {port}"), true).unwrap();
        loop {
            let p = match cap.next_packet() {
                Ok(p) => p,
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(_) => break,
            };
            #[allow(clippy::useless_conversion)]
            let us = i64::from(p.header.ts.tv_sec) * 1_000_000 + i64::from(p.header.ts.tv_usec);
            tap.push(us, p.header.len, p.data, false);
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    for ms in [60, 25, 10] {
        delay.store(ms, std::sync::atomic::Ordering::Relaxed);
        for _ in 0..100 {
            let _ = std::process::Command::new("curl")
                .args([
                    "-s",
                    "-o",
                    "/dev/null",
                    &format!("http://127.0.0.1:{port}/"),
                ])
                .status();
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        let c = e.read();
        let known = c
            .streams
            .values()
            .filter(|s| s.owner.as_ref().is_some_and(|o| &*o.name == "curl"))
            .count();
        let life: Vec<i64> = c
            .streams
            .values()
            .map(crate::packets::stream::Stream::duration_us)
            .collect();
        println!(
            "OWNERS answer after {ms} ms: {known} of {} matched, median life {} us",
            c.streams.len(),
            {
                let mut l = life.clone();
                l.sort_unstable();
                l[l.len() / 2]
            }
        );
        drop(c);
        e.edit(Core::clear);
    }
}

/// Own capture of three connections (TLS 1.3 and two TLS 1.2 ciphers) with their key log
#[test]
fn test_decrypts_tls_with_a_key_log() {
    use crate::packets::follow::{all_objects, follow};
    let core = load(std::path::Path::new("resources/test/tls.cap")).unwrap();
    assert_eq!(core.streams.len(), 3);
    let blind = follow(&core, 0, None);
    assert!(!blind.decrypted && blind.note.contains("SSLKEYLOGFILE"));
    assert!(all_objects(&core, None).is_empty());

    let keys = std::fs::read_to_string("resources/test/tls.keys").unwrap();
    let log = crate::packets::tlsdec::KeyLog::parse(&keys);
    for (id, port, version) in [
        (0, 4433, "TLS 1.3"),
        (1, 4434, "TLS 1.2"),
        (2, 4435, "TLS 1.2"),
    ] {
        let s = &core.streams[&id];
        assert_eq!(s.host.as_deref(), Some("www.secret.example"));
        assert_eq!(s.tls.as_ref().unwrap().version, version);
        let f = follow(&core, id, Some(&log));
        assert!(f.decrypted, "{}", f.note);
        let text = |side: usize| -> String {
            f.chunks
                .iter()
                .filter(|c| c.side == side)
                .map(|c| String::from_utf8_lossy(&c.data).to_string())
                .collect()
        };
        assert!(text(0).starts_with(&format!("GET /page{port} HTTP/1.1")));
        assert!(text(1).ends_with("only readable with the keys\n"));
    }
    let files = all_objects(&core, Some(&log));
    let names: Vec<String> = files
        .iter()
        .map(crate::packets::follow::Object::file_name)
        .collect();
    assert_eq!(names, ["page4433", "page4434", "page4435"]);

    // the wrong secrets must not produce text
    let wrong: String = keys
        .lines()
        .map(|l| format!("{}{}\n", &l[..l.len() - 4], "0000"))
        .collect();
    let f = follow(
        &core,
        0,
        Some(&crate::packets::tlsdec::KeyLog::parse(&wrong)),
    );
    assert!(!f.decrypted);

    // TLS 1.2 shows its certificate
    let certs: Vec<_> = core
        .detector
        .found
        .iter()
        .filter(|f| f.key.starts_with("cert"))
        .collect();
    assert_eq!(certs.len(), 1);
    assert!(
        certs[0].detail.contains("secret.example") && certs[0].detail.contains("signed by itself")
    );
}

mod page {
    use super::*;
    use crate::packets::state::{Join, Key, PacketsMessage as M, PacketsState, Spot, Tab, visible};

    fn page() -> PacketsState {
        let mut n = Net::new();
        browse(&mut n);
        let mut s = PacketsState::new(true, 64, Vec::new(), "");
        s.begin(n.core);
        s.rows.set(4);
        s
    }

    fn send(s: &mut PacketsState, m: M) {
        let _ = s.update(m);
    }

    /// Waits until the engine has looked at every packet
    fn shown(s: &PacketsState) -> Vec<u64> {
        let e = s.engine.as_ref().unwrap();
        for _ in 0..2000 {
            if e.read().progress().is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let c = e.read();
        (0..c.shown()).map(|i| c.shown_at(i).unwrap().no).collect()
    }

    #[test]
    fn test_keys_walk_the_filtered_list() {
        let mut s = page();
        send(&mut s, M::SetFilter("http || dns".into()));
        assert_eq!(shown(&s), [1, 2, 6, 7]);
        send(&mut s, M::Key(Key::Home));
        assert_eq!(s.selected, Some(1));
        for want in [2, 6, 7, 7] {
            send(&mut s, M::Key(Key::Down));
            assert_eq!(s.selected, Some(want));
        }
        send(&mut s, M::Key(Key::Up));
        assert_eq!(s.selected, Some(6));
        send(&mut s, M::Key(Key::Back));
        assert_eq!(s.selected, Some(7));
        // within the conversation, hidden packets included
        send(&mut s, M::Key(Key::StreamDown));
        assert_eq!(s.selected, Some(8));
    }

    #[test]
    fn test_a_filter_that_hides_the_selection_clears_it() {
        let mut s = page();
        send(&mut s, M::Select(6));
        send(&mut s, M::SetFilter("tcp".into()));
        assert_eq!(s.selected, Some(6));
        send(&mut s, M::Combine(Join::Not, "http".into()));
        assert_eq!(s.applied, "tcp && !(http)");
        assert!(s.selected.is_none() && s.detail.is_none());
        assert_eq!(shown(&s), [3, 4, 5, 8, 9]);
        // a mistake keeps the old filter working
        send(&mut s, M::SetFilter("tcp.prt == 1".into()));
        assert!(s.error.is_some());
        assert_eq!(shown(&s), [3, 4, 5, 8, 9]);
        send(&mut s, M::Fix);
        assert_eq!(s.applied, "tcp.port == 1");
    }

    #[test]
    fn test_showing_a_hidden_packet_drops_the_filter() {
        let mut s = page();
        send(&mut s, M::SetFilter("dns".into()));
        shown(&s);
        send(&mut s, M::Show(7));
        assert_eq!(
            (s.selected, s.applied.as_str(), s.tab),
            (Some(7), "", Tab::List)
        );
    }

    #[test]
    fn test_double_click_follows() {
        let mut s = page();
        send(&mut s, M::Select(6));
        assert_eq!(s.tab, Tab::List);
        send(&mut s, M::Select(6));
        assert_eq!(s.tab, Tab::Stream);
        let v = s.stream.as_ref().unwrap();
        assert_eq!((v.id, v.steps.len()), (1, 7));
        send(&mut s, M::Key(Key::Escape));
        assert_eq!(s.tab, Tab::List);
    }

    #[test]
    fn test_clicking_a_byte_opens_its_field() {
        let mut s = page();
        send(&mut s, M::Select(6));
        let (at, i) = {
            let d = s.detail.as_ref().unwrap();
            let i = d.nodes.iter().position(|n| n.field == "ip.dst").unwrap();
            // folded at first: only the last protocol starts open
            assert!(!visible(&d.nodes, &s.open).iter().any(|v| v.0 == i));
            (d.nodes[i].start, i)
        };
        send(&mut s, M::Byte(0, at));
        let d = s.detail.as_ref().unwrap();
        assert_eq!(d.node, Some(i));
        assert!(visible(&d.nodes, &s.open).iter().any(|v| v.0 == i));
    }

    #[test]
    fn test_menu_offers_filters_that_parse() {
        let mut s = page();
        send(&mut s, M::Select(6));
        let count = s.detail.as_ref().unwrap().nodes.len();
        for spot in (0..count)
            .map(Spot::Node)
            .chain([Spot::Cell(6, "ip.addr == 1.2.3.4".into())])
        {
            send(&mut s, M::Menu(spot));
            let m = s.menu.as_ref().unwrap();
            assert!(!m.items.is_empty());
            for (_, action) in &m.items {
                if let M::Combine(_, f) | M::SetFilter(f) = action {
                    assert!(Filter::parse(f).is_ok(), "{f}");
                }
            }
        }
    }

    /// "Show only this" on any line of a packet has to keep that packet
    #[test]
    fn test_filter_from_any_line_finds_the_packet() {
        let mut s = page();
        for no in 1..=9 {
            send(&mut s, M::SetFilter(String::new()));
            shown(&s);
            send(&mut s, M::Select(no));
            let nodes = s.detail.as_ref().unwrap().nodes.clone();
            let e = s.engine.clone().unwrap();
            let core = e.read();
            let facts = core.facts(core.get(no).unwrap());
            for n in &nodes {
                if crate::packets::fields::find(&n.field).is_none()
                    && Proto::from_filter(&n.field).is_none()
                {
                    continue;
                }
                let Some(expr) = crate::packets::filter::expression(&n.field, &n.val) else {
                    continue;
                };
                let f = Filter::parse(&expr).unwrap().unwrap();
                assert!(f.matches(&facts), "packet {no}: {expr}");
            }
        }
    }

    #[test]
    fn test_notes_are_searchable() {
        let mut s = page();
        send(&mut s, M::NoteOpen(5));
        send(&mut s, M::NoteInput("odd one".into()));
        send(&mut s, M::NoteSave);
        send(&mut s, M::Mark(4));
        send(&mut s, M::SetFilter("note contains odd || marked".into()));
        assert_eq!(shown(&s), [4, 5]);
    }
}

#[test]
fn test_half_typed_field_gets_suggestions_not_an_error() {
    use crate::packets::state::{PacketsMessage, PacketsState};
    let mut st = PacketsState::new(true, 64, Vec::new(), "");
    let type_and_wait = |st: &mut PacketsState, text: &str| {
        let _ = st.update(PacketsMessage::Input(text.into()));
        std::thread::sleep(std::time::Duration::from_millis(400));
        let _ = st.update(PacketsMessage::Tick);
    };
    type_and_wait(&mut st, "tls.hand");
    assert!(st.error.is_some() && !st.suggestions.is_empty() && st.mistake().is_none());
    // Enter means it is finished
    let _ = st.update(PacketsMessage::Apply);
    assert!(st.mistake().is_some());
    type_and_wait(&mut st, "tcp.qqqq");
    assert!(st.suggestions.is_empty() && st.mistake().is_some());
}
