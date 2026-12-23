//! Packet dissection: turns raw bytes into a summary and, on request, a full field tree

pub mod apps;
mod l4;
mod names;
mod quic;
pub mod tls;

pub use apps::{h2_frame_name, incomplete, magic};
pub use l4::{flag_names, port_name, tcp_info};
pub use quic::{assemble as assemble_crypto, client_hello as quic_client_hello};

use std::net::IpAddr;
use std::sync::Arc;

use pcap::Linktype;

use crate::packets::proto::{Proto, ProtoSet};
use crate::packets::tree::{Mood, R, Tree, Val, hex};

/// TCP header values the stream analysis needs
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpMeta {
    pub seq: u32,
    pub ack: u32,
    pub flags: u16,
    pub win: u16,
    pub wscale: Option<u8>,
    pub mss: Option<u16>,
    pub sack: bool,
    /// Payload bytes on the wire (from the IP length, so right even for cut packets)
    pub len: u32,
}

pub const FIN: u16 = 1;
pub const SYN: u16 = 2;
pub const RST: u16 = 4;
pub const PSH: u16 = 8;
pub const ACK: u16 = 16;
pub const URG: u16 = 32;

/// Facts an application dissector hands to the stream table and the detectors
#[derive(Debug, Clone, PartialEq)]
pub enum Ev {
    DnsQuery {
        id: u16,
        name: String,
        qtype: String,
    },
    DnsReply {
        id: u16,
        name: String,
        qtype: String,
        rcode: u8,
        answers: Vec<String>,
        ips: Vec<IpAddr>,
    },
    TlsClient {
        sni: String,
        alpn: String,
        version: String,
        ja3: String,
        ja4: String,
        random: [u8; 32],
    },
    TlsServer {
        version: String,
        cipher: String,
        suite: u16,
        ja3s: String,
        random: [u8; 32],
    },
    TlsCert(tls::Cert),
    TlsAlert(String),
    HttpReq {
        method: String,
        host: String,
        uri: String,
        agent: String,
    },
    HttpResp {
        status: u16,
        ctype: String,
        length: Option<u64>,
        magic: Option<&'static str>,
    },
    Ssh {
        banner: String,
    },
    Hassh {
        hash: String,
    },
    /// User name and secret seen in clear text
    Cred {
        proto: Proto,
        user: String,
        secret: bool,
    },
    Arp {
        ip: IpAddr,
        mac: [u8; 6],
        reply: bool,
        gratuitous: bool,
    },
    DhcpServer {
        ip: IpAddr,
    },
    IcmpEcho {
        id: u16,
        seq: u16,
        reply: bool,
        len: usize,
    },
    /// Destination connection id of a client Initial packet
    QuicInitial {
        dcid: Vec<u8>,
        crypto: Vec<(u64, Vec<u8>)>,
        client: bool,
    },
}

/// What the caller already knows about the packet's stream
#[derive(Debug, Clone, Default)]
pub struct Ctx {
    /// Application protocol the stream was identified as
    pub hint: Option<Proto>,
    /// Message completed by this packet, put together from several ones
    pub reasm: Option<Arc<[u8]>>,
    /// Payload bytes that belong to a message started earlier
    pub skip: usize,
    /// Connection id the QUIC Initial keys derive from
    pub dcid: Option<Arc<[u8]>>,
    /// This direction of a TLS connection is already encrypted
    pub sealed: bool,
}

/// Called once the transport header is known, with the payload: finds the stream and returns
/// what is known about it
pub type Lookup<'c> = &'c mut dyn FnMut(&Out, &[u8]) -> Ctx;

/// Summary of a dissected packet
#[derive(Debug, Clone, Default)]
pub struct Out {
    pub proto: Option<Proto>,
    pub protos: ProtoSet,
    pub info: String,
    pub smac: Option<[u8; 6]>,
    pub dmac: Option<[u8; 6]>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub sport: u16,
    pub dport: u16,
    /// Transport protocol carrying ports
    pub l4: Option<Proto>,
    pub tcp: Option<TcpMeta>,
    /// Transport payload, as captured: offset and length in the frame
    pub payload: (usize, usize),
    pub ttl: u8,
    pub malformed: bool,
    pub bad_checksum: bool,
    pub events: Vec<Ev>,
}

/// State of one dissection
pub struct Dis<'c> {
    pub t: Tree,
    pub o: Out,
    pub c: Ctx,
    look: Option<Lookup<'c>>,
    nest: u8,
}

impl Dis<'_> {
    /// Fetches the stream context for the transport payload
    fn resolve(&mut self, payload: &[u8]) {
        if let Some(look) = self.look.take() {
            self.c = look(&self.o, payload);
        }
    }

    /// Records a protocol and opens its layer in the tree
    pub fn layer(&mut self, p: Proto, r: R, n: usize, label: impl FnOnce() -> String) {
        self.o.proto = Some(p);
        self.o.protos.add(p);
        self.t.proto(p, r, n, label);
    }

    /// Sets the text of the info column
    pub fn info(&mut self, text: impl Into<String>) {
        self.o.info = text.into();
    }

    fn data(&mut self, r: R) {
        if r.is_empty() {
            return;
        }
        self.o.protos.add(Proto::Data);
        self.t.proto(Proto::Data, r, r.len(), || {
            format!("Data ({} bytes)", r.len())
        });
        self.t.bytes("data.data", r, 0, r.len(), "Data");
        self.t.u("data.len", r, 0, 0, r.len() as u64, || {
            format!("Length: {}", r.len())
        });
        self.t.close();
    }
}

/// Dissects one captured frame, with its field tree for the details pane
pub fn dissect(frame: &[u8], orig_len: usize, link: Linktype, ctx: Ctx) -> (Out, Tree) {
    run(frame, orig_len, link, ctx, None, true)
}

/// Dissects one captured frame for the packet list: no tree, stream context looked up on the way
pub fn summarize(frame: &[u8], orig_len: usize, link: Linktype, look: Lookup) -> Out {
    run(frame, orig_len, link, Ctx::default(), Some(look), false).0
}

fn run(
    frame: &[u8],
    orig_len: usize,
    link: Linktype,
    ctx: Ctx,
    look: Option<Lookup>,
    tree: bool,
) -> (Out, Tree) {
    let mut d = Dis {
        t: Tree::new(tree),
        o: Out::default(),
        c: ctx,
        look,
        nest: 0,
    };
    let r = R::new(frame);
    if link_layer(&mut d, r, link).is_none() {
        d.o.malformed = true;
        d.t.set_depth(0);
        d.t.proto(Proto::Malformed, r, 0, || {
            if frame.len() < orig_len {
                format!(
                    "Cut packet: only {} of {orig_len} bytes were captured",
                    frame.len()
                )
            } else {
                "Malformed packet: a field points past the end".to_string()
            }
        });
        d.t.mood(if frame.len() < orig_len {
            Mood::Warn
        } else {
            Mood::Bad
        });
        d.t.close();
        d.o.protos.add(Proto::Malformed);
        if d.o.info.is_empty() {
            d.o.info = "Malformed packet".to_string();
        }
    }
    (d.o, d.t)
}

fn link_layer(d: &mut Dis, r: R, link: Linktype) -> Option<()> {
    match link {
        Linktype::LINUX_SLL => {
            let et = r.u16(14)?;
            d.layer(Proto::Sll, r, 16, || "Linux cooked capture".to_string());
            sll_fields(d, r, r.u16(0)?, r.u16(4)?, 6);
            d.t.u("sll.etype", r, 14, 2, et, || {
                format!("Protocol: {} (0x{et:04x})", ether_name(et))
            });
            d.t.close();
            ether_type(d, et, r.from(16))
        }
        Linktype::LINUX_SLL2 => {
            let et = r.u16(0)?;
            d.layer(Proto::Sll, r, 20, || "Linux cooked capture v2".to_string());
            d.t.u("sll.etype", r, 0, 2, et, || {
                format!("Protocol: {} (0x{et:04x})", ether_name(et))
            });
            let ifindex = r.u32(4)?;
            d.t.u("sll.ifindex", r, 4, 4, ifindex, || {
                format!("Interface index: {ifindex}")
            });
            sll_fields(d, r, u16::from(r.u8(10)?), u16::from(r.u8(11)?), 12);
            d.t.close();
            ether_type(d, et, r.from(20))
        }
        Linktype::NULL | Linktype::LOOP => {
            let family = if r.u32(0)? > 0xffff {
                r.u32le(0)?
            } else {
                r.u32(0)?
            };
            d.layer(Proto::Null, r, 4, || format!("Loopback, family {family}"));
            d.t.close();
            raw_ip(d, r.from(4))
        }
        Linktype(12 | 14 | 101) | Linktype::IPV4 | Linktype::IPV6 => raw_ip(d, r),
        Linktype::ETHERNET => ethernet(d, r),
        Linktype(n) => {
            d.info(format!("Link type {n}, use Deep decode to read it"));
            d.data(r);
            Some(())
        }
    }
}

/// PPP frame, with or without its address bytes
fn ppp(d: &mut Dis, r: R) -> Option<()> {
    let r = if r.u16(0) == Some(0xff03) {
        r.from(2)
    } else {
        r
    };
    // odd first byte: the protocol number was compressed to one byte
    let (proto, at) = if r.u8(0)? & 1 == 1 {
        (u16::from(r.u8(0)?), 1)
    } else {
        (r.u16(0)?, 2)
    };
    match proto {
        0x21 => ipv4(d, r.from(at)),
        0x57 => ipv6(d, r.from(at)),
        p => {
            d.info(format!(
                "PPP {}",
                match p {
                    0xc021 => "link setup (LCP)",
                    0xc023 => "login in clear text (PAP)",
                    0xc223 => "login (CHAP)",
                    0x8021 => "address setup (IPCP)",
                    0x8057 => "address setup (IPv6CP)",
                    _ => "data",
                }
            ));
            d.data(r.from(at));
            Some(())
        }
    }
}

fn sll_fields(d: &mut Dis, r: R, kind: u16, mac_len: u16, mac_at: usize) {
    let what = match kind {
        0 => "sent to us",
        1 => "broadcast",
        2 => "multicast",
        3 => "sent to someone else",
        4 => "sent by us",
        _ => "unknown",
    };
    d.t.u("sll.pkttype", r, 0, 2, kind, || {
        format!("Packet type: {what} ({kind})")
    });
    if mac_len == 6
        && let Some(mac) = r.arr::<6>(mac_at)
    {
        d.o.smac = Some(mac);
        d.t.mac("sll.src.eth", r, mac_at, mac, "Source MAC");
    }
}

fn raw_ip(d: &mut Dis, r: R) -> Option<()> {
    match r.u8(0)? >> 4 {
        4 => ipv4(d, r),
        6 => ipv6(d, r),
        _ => {
            d.data(r);
            None
        }
    }
}

pub fn ether_name(et: u16) -> &'static str {
    match et {
        0x0800 => "IPv4",
        0x86dd => "IPv6",
        0x0806 => "ARP",
        0x8100 | 0x88a8 | 0x9100 => "VLAN",
        0x888e => "EAPOL",
        0x88cc => "LLDP",
        0x8863 | 0x8864 => "PPPoE",
        0x8847 | 0x8848 => "MPLS",
        0x88e5 => "MACsec",
        0x8892 => "PROFINET",
        0x88f7 => "PTP",
        0x9000 => "Loopback test",
        _ => "Unknown",
    }
}

pub fn mac_note(m: [u8; 6]) -> &'static str {
    if m == [0xff; 6] {
        " (broadcast)"
    } else if m[0] & 1 == 1 {
        " (multicast)"
    } else if m[0] & 2 == 2 {
        " (randomised or virtual)"
    } else {
        ""
    }
}

fn ethernet(d: &mut Dis, r: R) -> Option<()> {
    let dst: [u8; 6] = r.arr(0)?;
    let src: [u8; 6] = r.arr(6)?;
    let et = r.u16(12)?;
    d.o.smac = Some(src);
    d.o.dmac = Some(dst);
    d.layer(Proto::Eth, r, 14, || {
        format!("Ethernet, {} > {}{}", hex(&src), hex(&dst), mac_note(dst))
    });
    d.t.mac("eth.dst", r, 0, dst, "Destination");
    d.t.mac("eth.src", r, 6, src, "Source");
    if et >= 0x0600 {
        d.t.u("eth.type", r, 12, 2, et, || {
            format!("Type: {} (0x{et:04x})", ether_name(et))
        });
        d.t.close();
        ether_type(d, et, r.from(14))
    } else {
        d.t.u("eth.len", r, 12, 2, et, || format!("Length: {et}"));
        d.t.close();
        llc(d, r.upto(14, usize::from(et)))
    }
}

fn llc(d: &mut Dis, r: R) -> Option<()> {
    let (dsap, ssap) = (r.u8(0)?, r.u8(1)?);
    d.layer(Proto::Llc, r, 3, || {
        format!("LLC, DSAP 0x{dsap:02x}, SSAP 0x{ssap:02x}")
    });
    d.t.u("llc.dsap", r, 0, 1, dsap, || format!("DSAP: 0x{dsap:02x}"));
    d.t.u("llc.ssap", r, 1, 1, ssap, || format!("SSAP: 0x{ssap:02x}"));
    d.t.close();
    d.info("LLC frame");
    if dsap == 0x42 {
        let s = r.from(3);
        let kind = s.u8(3)?;
        let what = match kind {
            0 => "Configuration",
            2 => "Rapid",
            0x80 => "Topology change",
            _ => "Unknown type",
        };
        d.layer(Proto::Stp, s, s.len(), || format!("Spanning tree, {what}"));
        d.t.u("stp.type", s, 3, 1, kind, || {
            format!("Type: {what} ({kind})")
        });
        if let (Some(prio), Some(mac)) = (s.u16(5), s.arr::<6>(7)) {
            d.t.mac("stp.root.hw", s, 7, mac, "Root bridge");
            d.info(format!("{what}, root {prio}/{}", hex(&mac)));
        } else {
            d.info(what);
        }
        d.t.close();
    } else if dsap == 0xaa && r.u8(2)? == 3 {
        let et = r.u16(6)?;
        return ether_type(d, et, r.from(8));
    }
    Some(())
}

fn ether_type(d: &mut Dis, et: u16, r: R) -> Option<()> {
    d.nest += 1;
    if d.nest > 12 {
        return None;
    }
    match et {
        0x0800 => ipv4(d, r),
        0x86dd => ipv6(d, r),
        0x0806 => arp(d, r),
        0x8100 | 0x88a8 | 0x9100 => {
            let tci = r.u16(0)?;
            let next = r.u16(2)?;
            let id = tci & 0xfff;
            d.layer(Proto::Vlan, r, 4, || format!("VLAN, id {id}"));
            d.t.u("vlan.id", r, 0, 2, id, || format!("ID: {id}"));
            d.t.u("vlan.priority", r, 0, 1, tci >> 13, || {
                format!("Priority: {}", tci >> 13)
            });
            d.t.u("vlan.etype", r, 2, 2, next, || {
                format!("Type: {} (0x{next:04x})", ether_name(next))
            });
            d.t.close();
            ether_type(d, next, r.from(4))
        }
        0x8847 | 0x8848 => {
            let mut at = 0;
            loop {
                let v = r.u32(at)?;
                let (label, bottom) = (v >> 12, v & 0x100 != 0);
                d.layer(Proto::Mpls, r.from(at), 4, || {
                    format!("MPLS, label {label}")
                });
                d.t.u("mpls.label", r, at, 3, label, || format!("Label: {label}"));
                d.t.u("mpls.ttl", r, at + 3, 1, v & 0xff, || {
                    format!("TTL: {}", v & 0xff)
                });
                d.t.close();
                at += 4;
                if bottom {
                    return raw_ip(d, r.from(at));
                }
            }
        }
        0x8863 | 0x8864 => {
            let code = r.u8(1)?;
            let session = r.u16(2)?;
            let what = match code {
                0 => "session data",
                0x09 => "discovery (PADI)",
                0x07 => "offer (PADO)",
                0x19 => "request (PADR)",
                0x65 => "confirmation (PADS)",
                0xa7 => "termination (PADT)",
                _ => "unknown",
            };
            d.layer(Proto::Pppoe, r, 6, || format!("PPPoE, {what}"));
            d.t.u("pppoe.code", r, 1, 1, code, || {
                format!("Code: {what} (0x{code:02x})")
            });
            d.t.u("pppoe.session_id", r, 2, 2, session, || {
                format!("Session: 0x{session:04x}")
            });
            d.t.close();
            d.info(format!("PPPoE {what}"));
            if et == 0x8864 {
                ppp(d, r.from(6))
            } else {
                Some(())
            }
        }
        0x888e => {
            let kind = r.u8(1)?;
            let what = match kind {
                0 => "EAP packet",
                1 => "Start",
                2 => "Logoff",
                3 => "Key (Wi-Fi handshake)",
                _ => "Unknown",
            };
            d.layer(Proto::Eapol, r, r.len(), || format!("802.1X, {what}"));
            d.t.u("eapol.type", r, 1, 1, kind, || {
                format!("Type: {what} ({kind})")
            });
            d.t.close();
            d.info(what);
            Some(())
        }
        0x88cc => lldp(d, r),
        _ => {
            d.data(r);
            d.info(format!("EtherType 0x{et:04x} ({})", ether_name(et)));
            Some(())
        }
    }
}

fn lldp(d: &mut Dis, r: R) -> Option<()> {
    d.layer(Proto::Lldp, r, r.len(), || {
        "Link Layer Discovery Protocol".to_string()
    });
    d.info("LLDP announcement");
    let mut at = 0;
    while let Some(h) = r.u16(at) {
        let (kind, len) = (h >> 9, usize::from(h & 0x1ff));
        if kind == 0 {
            break;
        }
        let v = r.sub(at + 2, len)?;
        let text = String::from_utf8_lossy(v.b).to_string();
        match kind {
            4 => {
                d.t.s("lldp.port.desc", v, 0, len, &text, "Port description")
            }
            5 => {
                d.t.s("lldp.tlv.system.name", v, 0, len, &text, "System name");
                d.info(format!("LLDP announcement from {text}"));
            }
            6 => d.t.s(
                "lldp.tlv.system.desc",
                v,
                0,
                len,
                &text,
                "System description",
            ),
            _ => d.t.text(v, 0, len, || format!("TLV {kind}, {len} bytes")),
        }
        at += 2 + len;
    }
    d.t.close();
    Some(())
}

fn arp(d: &mut Dis, r: R) -> Option<()> {
    let op = r.u16(6)?;
    let (hlen, plen) = (r.u8(4)?, r.u8(5)?);
    let what = match op {
        1 => "request",
        2 => "reply",
        3 => "reverse request",
        4 => "reverse reply",
        _ => "unknown",
    };
    d.layer(Proto::Arp, r, 28, || {
        format!("Address Resolution Protocol ({what})")
    });
    d.t.u("arp.opcode", r, 6, 2, op, || {
        format!("Operation: {what} ({op})")
    });
    if hlen != 6 || plen != 4 {
        d.t.close();
        d.info(format!("ARP {what}"));
        return Some(());
    }
    let smac: [u8; 6] = r.arr(8)?;
    let sip = r.v4(14)?;
    let tmac: [u8; 6] = r.arr(18)?;
    let tip = r.v4(24)?;
    d.o.src = Some(sip);
    d.o.dst = Some(tip);
    d.t.mac("arp.src.hw_mac", r, 8, smac, "Sender MAC");
    d.t.ip("arp.src.proto_ipv4", r, 14, 4, sip, "Sender IP");
    d.t.mac("arp.dst.hw_mac", r, 18, tmac, "Target MAC");
    d.t.ip("arp.dst.proto_ipv4", r, 24, 4, tip, "Target IP");
    let gratuitous = sip == tip;
    if gratuitous {
        d.t.b("arp.isgratuitous", r, 0, 28, true, "Gratuitous");
    }
    d.t.close();
    d.info(match (op, gratuitous) {
        (_, true) => format!("Gratuitous ARP: {sip} is at {}", hex(&smac)),
        (1, _) if sip.is_unspecified() => format!("Is anyone using {tip}?"),
        (1, _) => format!("Who has {tip}? Tell {sip}"),
        (2, _) => format!("{sip} is at {}", hex(&smac)),
        _ => format!("ARP {what}"),
    });
    if !sip.is_unspecified() {
        d.o.events.push(Ev::Arp {
            ip: sip,
            mac: smac,
            reply: op == 2,
            gratuitous,
        });
    }
    Some(())
}

pub fn ip_proto_name(p: u8) -> &'static str {
    match p {
        0 => "Hop-by-Hop",
        1 => "ICMP",
        2 => "IGMP",
        4 => "IPv4",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        59 => "No next header",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        132 => "SCTP",
        _ => "Unknown",
    }
}

fn dscp_name(v: u8) -> &'static str {
    match v {
        0 => "default",
        8 => "CS1, background",
        10 | 12 | 14 => "AF1x",
        18 | 20 | 22 => "AF2x",
        26 | 28 | 30 => "AF3x",
        34 | 36 | 38 => "AF4x",
        46 => "EF, voice",
        48 => "CS6, network control",
        _ => "custom",
    }
}

/// Internet checksum over a header; 0 when it is right
pub fn checksum(b: &[u8], mut sum: u32) -> u16 {
    for c in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(d: &mut Dis, r: R) -> Option<()> {
    let b0 = r.u8(0)?;
    if b0 >> 4 != 4 {
        return None;
    }
    let hl = usize::from(b0 & 0xf) * 4;
    let total = usize::from(r.u16(2)?);
    let (id, frag) = (r.u16(4)?, r.u16(6)?);
    let (ttl, p, sum) = (r.u8(8)?, r.u8(9)?, r.u16(10)?);
    let (src, dst) = (r.v4(12)?, r.v4(16)?);
    let header = r.get(0, hl.max(20))?;
    d.o.src = Some(src);
    d.o.dst = Some(dst);
    d.o.ttl = ttl;
    let good = checksum(header, 0) == 0;
    d.o.bad_checksum |= !good && sum != 0;
    d.layer(Proto::Ipv4, r, hl, || {
        format!("Internet Protocol Version 4, {src} > {dst}")
    });
    d.t.u("ip.version", r, 0, 1, 4u8, || "Version: 4".to_string());
    d.t.u("ip.hdr_len", r, 0, 1, hl as u64, || {
        format!("Header length: {hl} bytes")
    });
    let tos = r.u8(1)?;
    d.t.u("ip.dsfield.dscp", r, 1, 1, tos >> 2, || {
        format!("Priority (DSCP): {} ({})", dscp_name(tos >> 2), tos >> 2)
    });
    d.t.u("ip.dsfield.ecn", r, 1, 1, tos & 3, || {
        format!(
            "Congestion (ECN): {}",
            [
                "not capable",
                "capable (1)",
                "capable (0)",
                "congestion met"
            ][usize::from(tos & 3)]
        )
    });
    d.t.u("ip.len", r, 2, 2, total as u64, || {
        format!("Total length: {total}")
    });
    d.t.u("ip.id", r, 4, 2, id, || {
        format!("Identification: 0x{id:04x} ({id})")
    });
    let (df, mf, off) = (
        frag & 0x4000 != 0,
        frag & 0x2000 != 0,
        usize::from(frag & 0x1fff) * 8,
    );
    d.t.b("ip.flags.df", r, 6, 1, df, "Don't fragment");
    d.t.b("ip.flags.mf", r, 6, 1, mf, "More fragments");
    d.t.u("ip.frag_offset", r, 6, 2, frag & 0x1fff, || {
        format!("Fragment offset: {} ({off} bytes)", frag & 0x1fff)
    });
    d.t.u("ip.ttl", r, 8, 1, ttl, || {
        format!("Time to live: {ttl}{}", hops(ttl))
    });
    d.t.u("ip.proto", r, 9, 1, p, || {
        format!("Protocol: {} ({p})", ip_proto_name(p))
    });
    d.t.u("ip.checksum", r, 10, 2, sum, || {
        format!(
            "Header checksum: 0x{sum:04x} ({})",
            if good {
                "correct"
            } else if sum == 0 {
                "left to the network card"
            } else {
                "WRONG"
            }
        )
    });
    if !good && sum != 0 {
        d.t.mood(Mood::Bad);
    }
    d.t.ip("ip.src", r, 12, 4, src, "Source");
    d.t.ip("ip.dst", r, 16, 4, dst, "Destination");
    if hl > 20 {
        d.t.bytes("ip.options", r, 20, hl - 20, "Options");
    }
    d.t.close();
    // large packets handed over by the network card can carry length 0
    let end = if total == 0 { r.len() } else { total };
    let declared = end.checked_sub(hl)?;
    let body = r.upto(hl, declared);
    if off > 0 {
        d.info(format!(
            "Fragment of {} (id 0x{id:04x}, offset {off}{})",
            ip_proto_name(p),
            if mf { "" } else { ", last" }
        ));
        d.data(body);
        return Some(());
    }
    if mf {
        d.info(format!("First fragment, id 0x{id:04x}"));
    }
    ip_payload(d, p, body, declared)
}

/// Distance guess from the TTL: systems start at 64, 128 or 255
fn hops(ttl: u8) -> String {
    let start = match ttl {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    match start - u16::from(ttl) {
        0 => " (sent from this network)".to_string(),
        n => format!(" (about {n} hops from a start of {start})"),
    }
}

fn ipv6(d: &mut Dis, r: R) -> Option<()> {
    let v = r.u32(0)?;
    if v >> 28 != 6 {
        return None;
    }
    let plen = usize::from(r.u16(4)?);
    let (mut next, hlim) = (r.u8(6)?, r.u8(7)?);
    let (src, dst) = (r.v6(8)?, r.v6(24)?);
    d.o.src = Some(src);
    d.o.dst = Some(dst);
    d.o.ttl = hlim;
    d.layer(Proto::Ipv6, r, 40, || {
        format!("Internet Protocol Version 6, {src} > {dst}")
    });
    d.t.u("ipv6.version", r, 0, 1, 6u8, || "Version: 6".to_string());
    d.t.u("ipv6.tclass", r, 0, 2, (v >> 20) & 0xff, || {
        format!("Traffic class: 0x{:02x}", (v >> 20) & 0xff)
    });
    d.t.u("ipv6.flow", r, 1, 3, v & 0xf_ffff, || {
        format!("Flow label: 0x{:05x}", v & 0xf_ffff)
    });
    d.t.u("ipv6.plen", r, 4, 2, plen as u64, || {
        format!("Payload length: {plen}")
    });
    d.t.u("ipv6.nxt", r, 6, 1, next, || {
        format!("Next header: {} ({next})", ip_proto_name(next))
    });
    d.t.u("ipv6.hlim", r, 7, 1, hlim, || {
        format!("Hop limit: {hlim}{}", hops(hlim))
    });
    d.t.ip("ipv6.src", r, 8, 16, src, "Source");
    d.t.ip("ipv6.dst", r, 24, 16, dst, "Destination");
    let mut declared = if plen == 0 {
        r.len().checked_sub(40)?
    } else {
        plen
    };
    let mut body = r.upto(40, declared);
    // extension headers
    let mut fragment = false;
    while matches!(next, 0 | 43 | 44 | 60 | 135) {
        let (n, len) = (next, body.u8(1)?);
        let size = if n == 44 {
            8
        } else {
            (usize::from(len) + 1) * 8
        };
        let name = match n {
            0 => "Hop-by-hop options",
            43 => "Routing",
            44 => "Fragment",
            60 => "Destination options",
            _ => "Mobility",
        };
        d.t.text(body, 0, size, || format!("{name} header ({size} bytes)"));
        if n == 44 {
            let off = body.u16(2)?;
            fragment = off >> 3 > 0;
        }
        next = body.u8(0)?;
        declared = declared.checked_sub(size)?;
        body = body.upto(size, declared);
    }
    d.t.close();
    if fragment {
        d.info(format!("Fragment of {}", ip_proto_name(next)));
        d.data(body);
        return Some(());
    }
    ip_payload(d, next, body, declared)
}

/// `declared` is the payload length on the wire: larger than `r` when the packet was cut
fn ip_payload(d: &mut Dis, p: u8, r: R, declared: usize) -> Option<()> {
    d.nest += 1;
    if d.nest > 12 {
        return None;
    }
    match p {
        6 => l4::tcp(d, r, declared),
        17 => l4::udp(d, r),
        1 => l4::icmp(d, r),
        58 => l4::icmpv6(d, r),
        2 => l4::igmp(d, r),
        132 => l4::sctp(d, r),
        4 => ipv4(d, r),
        41 => ipv6(d, r),
        47 => {
            let (flags, et) = (r.u16(0)?, r.u16(2)?);
            let opt = |mask: u16| if flags & mask != 0 { 4 } else { 0 };
            // checksum and routing share four bytes; the last one only exists in PPTP
            let hl = 4
                + opt(0xc000)
                + opt(0x2000)
                + opt(0x1000)
                + if flags & 7 == 1 { opt(0x80) } else { 0 };
            d.layer(Proto::Gre, r, hl, || {
                format!("Generic Routing Encapsulation, carries {}", ether_name(et))
            });
            d.t.u("gre.proto", r, 2, 2, et, || {
                format!("Protocol: {} (0x{et:04x})", ether_name(et))
            });
            d.t.close();
            match et {
                0x6558 => ethernet(d, r.from(hl)),
                0x880b => ppp(d, r.from(hl)),
                _ => ether_type(d, et, r.from(hl)),
            }
        }
        50 => {
            let (spi, seq) = (r.u32(0)?, r.u32(4)?);
            d.layer(Proto::Esp, r, r.len(), || {
                "IPsec encrypted payload".to_string()
            });
            d.t.u("esp.spi", r, 0, 4, spi, || format!("SPI: 0x{spi:08x}"));
            d.t.u("esp.sequence", r, 4, 4, seq, || format!("Sequence: {seq}"));
            d.t.close();
            d.info(format!("IPsec data, SPI 0x{spi:08x}, sequence {seq}"));
            Some(())
        }
        51 => {
            let (next, len) = (r.u8(0)?, r.u8(1)?);
            let hl = (usize::from(len) + 2) * 4;
            d.layer(Proto::Ah, r, hl, || {
                "IPsec authentication header".to_string()
            });
            d.t.close();
            ip_payload(d, next, r.from(hl), declared.checked_sub(hl)?)
        }
        89 => {
            let kind = r.u8(1)?;
            let what = match kind {
                1 => "Hello",
                2 => "Database description",
                3 => "Link state request",
                4 => "Link state update",
                5 => "Link state acknowledgment",
                _ => "Unknown",
            };
            d.layer(Proto::Ospf, r, r.len(), || {
                format!("Open Shortest Path First, {what}")
            });
            d.t.u("ospf.msg", r, 1, 1, kind, || {
                format!("Message: {what} ({kind})")
            });
            d.t.close();
            d.info(what);
            Some(())
        }
        _ => {
            d.info(format!("IP protocol {} ({p})", ip_proto_name(p)));
            d.data(r);
            Some(())
        }
    }
}

/// Adds a group whose title is only known after its content is parsed
pub(crate) fn group(d: &mut Dis, r: R, i: usize, n: usize) -> usize {
    let idx = d.t.nodes.len();
    d.t.open("", r, i, n, || (Val::None, String::new()));
    idx
}
