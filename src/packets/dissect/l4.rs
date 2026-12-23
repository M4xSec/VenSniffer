//! Transport and control protocols

use crate::packets::dissect::{ACK, Dis, Ev, FIN, PSH, RST, SYN, TcpMeta, URG, apps, group};
use crate::packets::proto::Proto;
use crate::packets::tree::{R, hex};

/// `declared` is the segment length from the IP header, right even when the packet was cut
pub fn tcp(d: &mut Dis, r: R, declared: usize) -> Option<()> {
    let (sp, dp) = (r.u16(0)?, r.u16(2)?);
    d.o.sport = sp;
    d.o.dport = dp;
    let (seq, ack) = (r.u32(4)?, r.u32(8)?);
    let off = r.u16(12)?;
    let hl = usize::from(off >> 12) * 4;
    let flags = off & 0xfff;
    let (win, sum) = (r.u16(14)?, r.u16(16)?);
    let len = declared.checked_sub(hl)?;
    let mut m = TcpMeta {
        seq,
        ack,
        flags,
        win,
        len: len as u32,
        ..TcpMeta::default()
    };
    d.o.l4 = Some(Proto::Tcp);
    let names = flag_names(flags);
    d.layer(Proto::Tcp, r, hl, || {
        format!("Transmission Control Protocol, {sp} > {dp}, [{names}], {len} bytes of data")
    });
    d.t.u("tcp.srcport", r, 0, 2, sp, || {
        format!("Source port: {sp}{}", port_note(sp, true))
    });
    d.t.u("tcp.dstport", r, 2, 2, dp, || {
        format!("Destination port: {dp}{}", port_note(dp, true))
    });
    d.t.u("tcp.seq", r, 4, 4, seq, || {
        format!("Sequence number: {seq}")
    });
    d.t.u("tcp.ack", r, 8, 4, ack, || {
        format!("Acknowledgment number: {ack}")
    });
    d.t.u("tcp.hdr_len", r, 12, 1, hl as u64, || {
        format!("Header length: {hl} bytes")
    });
    d.t.open("tcp.flags", r, 12, 2, || {
        (
            crate::packets::tree::Val::U(u64::from(flags)),
            format!("Flags: 0x{flags:03x} ({names})"),
        )
    });
    for (bit, field, name) in [
        (128, "tcp.flags.cwr", "Congestion window reduced"),
        (64, "tcp.flags.ece", "Congestion echo"),
        (URG, "tcp.flags.urg", "Urgent"),
        (ACK, "tcp.flags.ack", "Acknowledgment"),
        (PSH, "tcp.flags.push", "Push"),
        (RST, "tcp.flags.reset", "Reset"),
        (SYN, "tcp.flags.syn", "Syn (open)"),
        (FIN, "tcp.flags.fin", "Fin (close)"),
    ] {
        d.t.b(field, r, 13, 1, flags & bit != 0, name);
    }
    d.t.close();
    d.t.u("tcp.window_size_value", r, 14, 2, win, || {
        format!("Window: {win}")
    });
    d.t.u("tcp.checksum", r, 16, 2, sum, || {
        format!("Checksum: 0x{sum:04x}")
    });
    if flags & URG != 0 {
        let urg = r.u16(18)?;
        d.t.u("tcp.urgent_pointer", r, 18, 2, urg, || {
            format!("Urgent pointer: {urg}")
        });
    }
    d.t.u("tcp.len", r, 0, 0, len as u64, || {
        format!("Payload: {len} bytes")
    });
    tcp_options(d, r.sub(20, hl.checked_sub(20)?)?, &mut m);
    d.t.close();
    d.o.tcp = Some(m);
    let info = tcp_info(sp, dp, &m, 0, 0);
    d.info(info);
    let body = r.upto(hl, len);
    d.o.payload = (body.o, body.len());
    d.resolve(body.b);
    if !body.is_empty() || d.c.reasm.is_some() {
        apps::over_tcp(d, body, sp, dp);
    }
    Some(())
}

/// Summary line of a TCP packet, with numbers relative to the given starts
pub fn tcp_info(sp: u16, dp: u16, m: &TcpMeta, seq_base: u32, ack_base: u32) -> String {
    use std::fmt::Write;
    let mut s = format!(
        "{sp} > {dp} [{}] Seq={}",
        flag_names(m.flags),
        m.seq.wrapping_sub(seq_base)
    );
    if m.flags & ACK != 0 {
        let _ = write!(s, " Ack={}", m.ack.wrapping_sub(ack_base));
    }
    let _ = write!(s, " Win={} Len={}", m.win, m.len);
    if let Some(v) = m.mss {
        let _ = write!(s, " MSS={v}");
    }
    if let Some(v) = m.wscale {
        let _ = write!(s, " WS={}", 1u32 << v.min(14));
    }
    s
}

pub fn flag_names(flags: u16) -> String {
    let mut v = Vec::new();
    for (bit, name) in [
        (SYN, "SYN"),
        (FIN, "FIN"),
        (RST, "RST"),
        (PSH, "PSH"),
        (ACK, "ACK"),
        (URG, "URG"),
        (64, "ECE"),
        (128, "CWR"),
    ] {
        if flags & bit != 0 {
            v.push(name);
        }
    }
    if v.is_empty() {
        "none".to_string()
    } else {
        v.join(", ")
    }
}

fn tcp_options(d: &mut Dis, r: R, m: &mut TcpMeta) {
    if r.is_empty() {
        return;
    }
    let g = group(d, r, 0, r.len());
    let mut names = Vec::new();
    let mut at = 0;
    while let Some(kind) = r.u8(at) {
        if kind == 0 {
            break;
        }
        if kind == 1 {
            at += 1;
            continue;
        }
        let Some(len) = r.u8(at + 1).map(usize::from).filter(|l| *l >= 2) else {
            break;
        };
        match kind {
            2 => {
                if let Some(v) = r.u16(at + 2) {
                    m.mss = Some(v);
                    names.push("MSS");
                    d.t.u("tcp.options.mss_val", r, at, len, v, || {
                        format!("Maximum segment size: {v}")
                    });
                }
            }
            3 => {
                if let Some(v) = r.u8(at + 2) {
                    m.wscale = Some(v);
                    names.push("window scale");
                    d.t.u("tcp.options.wscale.shift", r, at, len, v, || {
                        format!("Window scale: {v} (multiply by {})", 1u32 << v.min(14))
                    });
                }
            }
            4 => {
                names.push("SACK permitted");
                d.t.text(r, at, len, || {
                    "Selective acknowledgment permitted".to_string()
                });
            }
            5 => {
                m.sack = true;
                names.push("SACK");
                for i in 0..(len - 2) / 8 {
                    if let (Some(a), Some(b)) = (r.u32(at + 2 + i * 8), r.u32(at + 6 + i * 8)) {
                        d.t.u("tcp.options.sack_le", r, at + 2 + i * 8, 8, a, || {
                            format!("Received out of order: {a} to {b}")
                        });
                    }
                }
            }
            8 => {
                if let (Some(v), Some(e)) = (r.u32(at + 2), r.u32(at + 6)) {
                    names.push("timestamps");
                    d.t.u("tcp.options.timestamp.tsval", r, at, len, v, || {
                        format!("Timestamps: value {v}, echo {e}")
                    });
                }
            }
            34 => {
                names.push("Fast Open");
                d.t.text(r, at, len, || "TCP Fast Open cookie".to_string());
            }
            30 => {
                names.push("MPTCP");
                d.t.text(r, at, len, || "Multipath TCP".to_string());
            }
            _ => {
                d.t.text(r, at, len, || format!("Option {kind}, {len} bytes"))
            }
        }
        at += len;
    }
    d.t.relabel(g, || {
        format!("Options: {} bytes ({})", r.len(), names.join(", "))
    });
    d.t.close();
}

/// Name of the service usually found on a port
pub fn port_note(port: u16, tcp: bool) -> String {
    port_name(port, tcp).map_or_else(String::new, |n| format!(" ({n})"))
}

pub fn port_name(port: u16, tcp: bool) -> Option<&'static str> {
    Some(match (port, tcp) {
        (20, true) => "FTP data",
        (21, true) => "FTP",
        (22, true) => "SSH",
        (23, true) => "Telnet",
        (25, true) => "SMTP",
        (53, _) => "DNS",
        (67 | 68, false) => "DHCP",
        (69, false) => "TFTP",
        (80, true) => "HTTP",
        (88, _) => "Kerberos",
        (110, true) => "POP3",
        (123, false) => "NTP",
        (137, false) => "NetBIOS names",
        (138, false) => "NetBIOS datagrams",
        (139, true) => "NetBIOS session",
        (143, true) => "IMAP",
        (161 | 162, false) => "SNMP",
        (179, true) => "BGP",
        (389, _) => "LDAP",
        (443, true) => "HTTPS",
        (443, false) => "HTTP/3",
        (445, true) => "SMB",
        (465 | 587, true) => "mail submission",
        (514, false) => "Syslog",
        (546 | 547, false) => "DHCPv6",
        (554, true) => "RTSP",
        (631, _) => "printing",
        (636, true) => "LDAPS",
        (853, true) => "DNS over TLS",
        (853, false) => "DNS over QUIC",
        (993, true) => "IMAPS",
        (995, true) => "POP3S",
        (1194, _) => "OpenVPN",
        (1433, true) => "SQL Server",
        (1883, true) => "MQTT",
        (1900, false) => "SSDP",
        (2049, _) => "NFS",
        (3306, true) => "MySQL",
        (3389, _) => "RDP",
        (3478, _) => "STUN",
        (5060, _) => "SIP",
        (5353, false) => "mDNS",
        (5355, _) => "LLMNR",
        (5432, true) => "PostgreSQL",
        (5900..=5905, true) => "VNC",
        (6379, true) => "Redis",
        (8080 | 8000, true) => "HTTP alternate",
        (8443, true) => "HTTPS alternate",
        (9001 | 9030, true) => "Tor",
        (9100, true) => "printer",
        (27017, true) => "MongoDB",
        (51820, false) => "WireGuard",
        _ => return None,
    })
}

pub fn udp(d: &mut Dis, r: R) -> Option<()> {
    let (sp, dp, len, sum) = (r.u16(0)?, r.u16(2)?, usize::from(r.u16(4)?), r.u16(6)?);
    d.o.sport = sp;
    d.o.dport = dp;
    d.o.l4 = Some(Proto::Udp);
    d.layer(Proto::Udp, r, 8, || {
        format!("User Datagram Protocol, {sp} > {dp}")
    });
    d.t.u("udp.srcport", r, 0, 2, sp, || {
        format!("Source port: {sp}{}", port_note(sp, false))
    });
    d.t.u("udp.dstport", r, 2, 2, dp, || {
        format!("Destination port: {dp}{}", port_note(dp, false))
    });
    d.t.u("udp.length", r, 4, 2, len as u64, || {
        format!("Length: {len}")
    });
    d.t.u("udp.checksum", r, 6, 2, sum, || {
        format!("Checksum: 0x{sum:04x}")
    });
    d.t.close();
    let body = if len >= 8 {
        r.upto(8, len - 8)
    } else {
        r.from(8)
    };
    d.o.payload = (body.o, body.len());
    d.info(format!("{sp} > {dp} Len={}", len.saturating_sub(8)));
    d.resolve(body.b);
    if !body.is_empty() {
        apps::over_udp(d, body, sp, dp);
    }
    Some(())
}

pub fn sctp(d: &mut Dis, r: R) -> Option<()> {
    let (sp, dp, tag) = (r.u16(0)?, r.u16(2)?, r.u32(4)?);
    d.o.sport = sp;
    d.o.dport = dp;
    d.o.l4 = Some(Proto::Sctp);
    d.layer(Proto::Sctp, r, r.len(), || {
        format!("Stream Control Transmission Protocol, {sp} > {dp}")
    });
    d.t.u("sctp.srcport", r, 0, 2, sp, || format!("Source port: {sp}"));
    d.t.u("sctp.dstport", r, 2, 2, dp, || {
        format!("Destination port: {dp}")
    });
    d.t.u("sctp.verification_tag", r, 4, 4, tag, || {
        format!("Verification tag: 0x{tag:08x}")
    });
    let mut at = 12;
    let mut names = Vec::new();
    while let (Some(kind), Some(len)) = (r.u8(at), r.u16(at + 2)) {
        let name = match kind {
            0 => "DATA",
            1 => "INIT",
            2 => "INIT ACK",
            3 => "SACK",
            4 => "HEARTBEAT",
            5 => "HEARTBEAT ACK",
            6 => "ABORT",
            7 => "SHUTDOWN",
            8 => "SHUTDOWN ACK",
            9 => "ERROR",
            10 => "COOKIE ECHO",
            11 => "COOKIE ACK",
            14 => "SHUTDOWN COMPLETE",
            _ => "chunk",
        };
        names.push(name);
        let len = usize::from(len).max(4);
        d.t.u("sctp.chunk_type", r, at, len, kind, || {
            format!("{name}, {len} bytes")
        });
        at += len.div_ceil(4) * 4;
    }
    d.t.close();
    d.info(format!("{sp} > {dp} {}", names.join(", ")));
    Some(())
}

pub fn icmp(d: &mut Dis, r: R) -> Option<()> {
    let (kind, code) = (r.u8(0)?, r.u8(1)?);
    let what = match (kind, code) {
        (0, _) => "Echo reply (ping)",
        (3, 0) => "Network unreachable",
        (3, 1) => "Host unreachable",
        (3, 2) => "Protocol unreachable",
        (3, 3) => "Port unreachable",
        (3, 4) => "Fragmentation needed",
        (3, 9 | 10 | 13) => "Blocked by a firewall",
        (3, _) => "Destination unreachable",
        (4, _) => "Source quench",
        (5, _) => "Redirect",
        (8, _) => "Echo request (ping)",
        (9, _) => "Router advertisement",
        (10, _) => "Router solicitation",
        (11, 0) => "Time to live exceeded in transit",
        (11, _) => "Fragment reassembly time exceeded",
        (12, _) => "Parameter problem",
        (13, _) => "Timestamp request",
        (14, _) => "Timestamp reply",
        _ => "Unknown",
    };
    d.layer(Proto::Icmp, r, r.len(), || {
        format!("Internet Control Message Protocol, {what}")
    });
    d.t.u("icmp.type", r, 0, 1, kind, || {
        format!("Type: {kind} ({what})")
    });
    d.t.u("icmp.code", r, 1, 1, code, || format!("Code: {code}"));
    let sum = r.u16(2)?;
    d.t.u("icmp.checksum", r, 2, 2, sum, || {
        format!("Checksum: 0x{sum:04x}")
    });
    d.info(what);
    echo_or_quote(
        d,
        r,
        matches!(kind, 0 | 8),
        kind == 0,
        what,
        "icmp.ident",
        "icmp.seq",
    )?;
    if kind == 5 {
        let gw = r.v4(4)?;
        d.t.ip("icmp.redir_gw", r, 4, 4, gw, "Gateway");
        d.info(format!("Redirect, use gateway {gw}"));
    }
    d.t.close();
    Some(())
}

/// Ping id, sequence and payload, or the packet an error refers to
fn echo_or_quote(
    d: &mut Dis,
    r: R,
    echo: bool,
    reply: bool,
    what: &str,
    f_id: &'static str,
    f_seq: &'static str,
) -> Option<()> {
    if echo {
        let (id, seq) = (r.u16(4)?, r.u16(6)?);
        d.t.u(f_id, r, 4, 2, id, || {
            format!("Identifier: {id} (0x{id:04x})")
        });
        d.t.u(f_seq, r, 6, 2, seq, || format!("Sequence: {seq}"));
        let data = r.from(8);
        if !data.is_empty() {
            d.t.bytes("data.data", r, 8, data.len(), "Payload");
        }
        d.info(format!("{what} id={id} seq={seq} payload={}", data.len()));
        d.o.payload = (data.o, data.len());
        d.o.events.push(Ev::IcmpEcho {
            id,
            seq,
            reply,
            len: data.len(),
        });
    } else if r.len() >= 8 + 24
        && let Some(quoted) = quoted(r.from(8))
    {
        d.t.text(r, 8, r.len() - 8, || format!("About the packet: {quoted}"));
        d.info(format!("{what}, about {quoted}"));
    }
    Some(())
}

/// One-line description of the packet quoted by an ICMP error
fn quoted(r: R) -> Option<String> {
    let (src, dst, p, at) = match r.u8(0)? >> 4 {
        4 => (
            r.v4(12)?,
            r.v4(16)?,
            r.u8(9)?,
            usize::from(r.u8(0)? & 0xf) * 4,
        ),
        6 => (r.v6(8)?, r.v6(24)?, r.u8(6)?, 40),
        _ => return None,
    };
    let name = super::ip_proto_name(p);
    Some(match p {
        6 | 17 => format!("{name} {src}:{} > {dst}:{}", r.u16(at)?, r.u16(at + 2)?),
        _ => format!("{name} {src} > {dst}"),
    })
}

pub fn icmpv6(d: &mut Dis, r: R) -> Option<()> {
    let (kind, code) = (r.u8(0)?, r.u8(1)?);
    let what = match (kind, code) {
        (1, 0) => "No route to destination",
        (1, 1) => "Blocked by a firewall",
        (1, 3) => "Address unreachable",
        (1, 4) => "Port unreachable",
        (1, _) => "Destination unreachable",
        (2, _) => "Packet too big",
        (3, _) => "Hop limit exceeded",
        (4, _) => "Parameter problem",
        (128, _) => "Echo request (ping)",
        (129, _) => "Echo reply (ping)",
        (130, _) => "Multicast listener query",
        (131 | 143, _) => "Multicast listener report",
        (132, _) => "Multicast listener done",
        (133, _) => "Router solicitation",
        (134, _) => "Router advertisement",
        (135, _) => "Neighbour solicitation",
        (136, _) => "Neighbour advertisement",
        (137, _) => "Redirect",
        _ => "Unknown",
    };
    d.layer(Proto::Icmpv6, r, r.len(), || format!("ICMPv6, {what}"));
    d.t.u("icmpv6.type", r, 0, 1, kind, || {
        format!("Type: {kind} ({what})")
    });
    d.t.u("icmpv6.code", r, 1, 1, code, || format!("Code: {code}"));
    d.info(what);
    if matches!(kind, 135 | 136) {
        let target = r.v6(8)?;
        let field = if kind == 135 {
            "icmpv6.nd.ns.target_address"
        } else {
            "icmpv6.nd.na.target_address"
        };
        d.t.ip(field, r, 8, 16, target, "Target");
        let mac = r
            .arr::<6>(26)
            .filter(|_| matches!(r.u8(24), Some(1 | 2)) && r.u8(25) == Some(1));
        if let Some(mac) = mac {
            d.t.mac("icmpv6.opt.linkaddr", r, 26, mac, "Link address");
        }
        d.info(match (kind, mac) {
            (135, _) => format!("Who has {target}?"),
            (_, Some(mac)) => format!("{target} is at {}", hex(&mac)),
            _ => format!("{target} is reachable"),
        });
        if kind == 136
            && let Some(mac) = mac
        {
            d.o.events.push(Ev::Arp {
                ip: target,
                mac,
                reply: true,
                gratuitous: r.u8(4)? & 0x40 == 0,
            });
        }
    } else {
        echo_or_quote(
            d,
            r,
            matches!(kind, 128 | 129),
            kind == 129,
            what,
            "icmpv6.echo.identifier",
            "icmpv6.echo.sequence_number",
        )?;
    }
    d.t.close();
    Some(())
}

pub fn igmp(d: &mut Dis, r: R) -> Option<()> {
    let kind = r.u8(0)?;
    let what = match kind {
        0x11 => "Membership query",
        0x12 => "Membership report v1",
        0x16 => "Membership report v2",
        0x17 => "Leave group",
        0x22 => "Membership report v3",
        _ => "Unknown",
    };
    d.layer(Proto::Igmp, r, r.len(), || {
        format!("Internet Group Management Protocol, {what}")
    });
    d.t.u("igmp.type", r, 0, 1, kind, || {
        format!("Type: {what} (0x{kind:02x})")
    });
    d.info(what);
    let at = if kind == 0x22 { 12 } else { 4 };
    if what != "Unknown"
        && let Some(ip) = r.v4(at).filter(|ip| !ip.is_unspecified())
    {
        d.t.ip("igmp.maddr", r, at, 4, ip, "Group");
        d.info(format!("{what} {ip}"));
    }
    d.t.close();
    Some(())
}
