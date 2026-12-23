//! DNS and its local variants, `NetBIOS` names, DHCP

use std::net::IpAddr;

use crate::packets::dissect::{Dis, Ev, group};
use crate::packets::proto::Proto;
use crate::packets::tree::{Mood, R, Val, hex, hex_short, printable};

pub fn qtype(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        39 => "DNAME",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        52 => "TLSA",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => return format!("TYPE{t}"),
    }
    .to_string()
}

pub fn rcode(c: u8) -> &'static str {
    match c {
        0 => "No error",
        1 => "Format error",
        2 => "Server failure",
        3 => "No such name",
        4 => "Not implemented",
        5 => "Refused",
        9 => "Not authoritative",
        _ => "Error",
    }
}

/// Reads a possibly compressed name. Returns it with the offset after it
fn name(m: R, mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let l = m.u8(at)?;
        if l == 0 {
            at += 1;
            break;
        }
        if l & 0xc0 == 0xc0 {
            let to = usize::from(m.u16(at)? & 0x3fff);
            end.get_or_insert(at + 2);
            jumps += 1;
            // a pointer loop is a classic way to hang a parser
            if jumps > 32 {
                return None;
            }
            at = to;
            continue;
        }
        if l & 0xc0 != 0 {
            return None;
        }
        let label = m.get(at + 1, usize::from(l))?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&printable(label));
        if out.len() > 1024 {
            return None;
        }
        at += 1 + usize::from(l);
    }
    if out.is_empty() {
        out.push_str("<root>");
    }
    Some((out, end.unwrap_or(at)))
}

struct Record {
    name: String,
    kind: String,
    text: String,
    ip: Option<IpAddr>,
}

#[allow(clippy::too_many_lines)]
pub fn dns(d: &mut Dis, r: R, p: Proto) -> Option<()> {
    let (id, flags) = (r.u16(0)?, r.u16(2)?);
    let counts = [r.u16(4)?, r.u16(6)?, r.u16(8)?, r.u16(10)?];
    let resp = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    let rc = (flags & 0xf) as u8;
    let title = match p {
        Proto::Mdns => "Multicast DNS",
        Proto::Llmnr => "Link-local Multicast Name Resolution",
        Proto::Nbns => "NetBIOS Name Service",
        _ => "Domain Name System",
    };
    let word = if resp { "response" } else { "query" };
    d.layer(p, r, r.len(), || format!("{title} ({word})"));
    d.t.u("dns.id", r, 0, 2, id, || {
        format!("Transaction ID: 0x{id:04x}")
    });
    d.t.b("dns.flags.response", r, 2, 2, resp, "Response");
    d.t.u("dns.flags.opcode", r, 2, 1, opcode, || {
        format!(
            "Operation: {}",
            match opcode {
                0 => "standard query",
                4 => "notify",
                5 => "update",
                _ => "other",
            }
        )
    });
    if resp {
        d.t.b(
            "dns.flags.authoritative",
            r,
            2,
            1,
            flags & 0x400 != 0,
            "Authoritative",
        );
        d.t.b(
            "dns.flags.recavail",
            r,
            3,
            1,
            flags & 0x80 != 0,
            "Recursion available",
        );
        d.t.u("dns.flags.rcode", r, 3, 1, rc, || {
            format!("Result: {} ({rc})", rcode(rc))
        });
        if rc != 0 {
            d.t.mood(Mood::Warn);
        }
    }
    d.t.b(
        "dns.flags.truncated",
        r,
        2,
        1,
        flags & 0x200 != 0,
        "Truncated",
    );
    d.t.b(
        "dns.flags.recdesired",
        r,
        2,
        1,
        flags & 0x100 != 0,
        "Recursion wanted",
    );
    for (i, (field, what)) in [
        ("dns.count.queries", "Questions"),
        ("dns.count.answers", "Answers"),
        ("dns.count.auth_rr", "Authority records"),
        ("dns.count.add_rr", "Additional records"),
    ]
    .into_iter()
    .enumerate()
    {
        d.t.u(field, r, 4 + i * 2, 2, counts[i], || {
            format!("{what}: {}", counts[i])
        });
    }
    let mut at = 12;
    let mut first: Option<(String, String)> = None;
    if counts[0] > 0 {
        let g = group(d, r, at, 0);
        d.t.relabel(g, || "Questions".to_string());
        for _ in 0..counts[0] {
            let start = at;
            let (mut n, next) = name(r, at)?;
            if p == Proto::Nbns {
                n = netbios(&n);
            }
            let qt = qtype(r.u16(next)?);
            let class = r.u16(next + 2)?;
            at = next + 4;
            d.t.s("dns.qry.name", r, start, next - start, &n, "Name");
            d.t.s("dns.qry.type", r, next, 2, &qt, "Type");
            d.t.u("dns.qry.class", r, next + 2, 2, class & 0x7fff, || {
                format!(
                    "Class: {}",
                    if class & 0x7fff == 1 { "IN" } else { "other" }
                )
            });
            first.get_or_insert((n, qt));
        }
        d.t.close();
    }
    let mut answers = Vec::new();
    for (i, what) in ["Answers", "Authority", "Additional"]
        .into_iter()
        .enumerate()
    {
        let n = counts[i + 1];
        if n == 0 {
            continue;
        }
        let g = group(d, r, at, 0);
        d.t.relabel(g, || format!("{what} ({n})"));
        for _ in 0..n {
            let (rec, next) = record(d, r, at)?;
            at = next;
            if i == 0 || p == Proto::Mdns {
                answers.push(rec);
            }
        }
        d.t.close();
    }
    d.t.close();
    let (qn, qt) = first.unwrap_or_else(|| {
        answers
            .first()
            .map(|a| (a.name.clone(), a.kind.clone()))
            .unwrap_or_default()
    });
    let list: Vec<String> = answers
        .iter()
        .filter(|a| a.kind != "OPT")
        .take(4)
        .map(|a| format!("{} {}", a.kind, a.text))
        .collect();
    if resp {
        let more = answers.len().saturating_sub(4);
        let mut text = format!("Response {qt} {qn}");
        if rc != 0 {
            text = format!("{text}: {}", rcode(rc));
        } else if list.is_empty() {
            text.push_str(": no records");
        } else {
            text = format!("{text} > {}", list.join(", "));
            if more > 0 {
                text = format!("{text} and {more} more");
            }
        }
        d.info(text);
        d.o.events.push(Ev::DnsReply {
            id,
            name: qn,
            qtype: qt,
            rcode: rc,
            ips: answers.iter().filter_map(|a| a.ip).collect(),
            answers: answers.into_iter().map(|a| a.text).collect(),
        });
    } else {
        d.info(format!("Query {qt} {qn}"));
        d.o.events.push(Ev::DnsQuery {
            id,
            name: qn,
            qtype: qt,
        });
    }
    Some(())
}

fn record(d: &mut Dis, m: R, at: usize) -> Option<(Record, usize)> {
    let (n, p) = name(m, at)?;
    let (t, class, ttl, len) = (
        m.u16(p)?,
        m.u16(p + 2)?,
        m.u32(p + 4)?,
        usize::from(m.u16(p + 8)?),
    );
    let v = p + 10;
    let data = m.sub(v, len)?;
    let kind = qtype(t);
    let mut ip = None;
    let text = match t {
        1 => {
            ip = data.v4(0);
            ip?.to_string()
        }
        28 => {
            ip = data.v6(0);
            ip?.to_string()
        }
        2 | 5 | 12 | 39 => name(m, v)?.0,
        15 => format!("{} (priority {})", name(m, v + 2)?.0, data.u16(0)?),
        33 => format!("{}:{}", name(m, v + 6)?.0, data.u16(4)?),
        6 => {
            let (primary, a) = name(m, v)?;
            let (mail, _) = name(m, a)?;
            format!("{primary}, contact {mail}")
        }
        16 | 99 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while let Some(l) = data.u8(i) {
                parts.push(printable(data.get(i + 1, usize::from(l))?));
                i += 1 + usize::from(l);
            }
            format!("\"{}\"", parts.join("\" \""))
        }
        64 | 65 => {
            let prio = data.u16(0)?;
            let (target, mut i) = name(m, v + 2)?;
            let mut out = format!("priority {prio}, target {target}");
            while let (Some(k), Some(l)) = (m.u16(i), m.u16(i + 2)) {
                if i + 4 > v + len {
                    break;
                }
                let val = m.get(i + 4, usize::from(l))?;
                match k {
                    1 => {
                        let mut j = 0;
                        let mut alpn = Vec::new();
                        while let Some(l) = val.get(j) {
                            let e = j + 1 + usize::from(*l);
                            alpn.push(printable(val.get(j + 1..e)?));
                            j = e;
                        }
                        out = format!("{out}, alpn {}", alpn.join("+"));
                    }
                    5 => out.push_str(", encrypted hello (ECH) offered"),
                    _ => {}
                }
                i += 4 + usize::from(l);
            }
            out
        }
        257 => printable(data.b.get(2..).unwrap_or_default()),
        41 => "EDNS options".to_string(),
        _ => hex_short(data.b, 24),
    };
    let end = v + len;
    d.t.open("", m, at, end - at, || {
        (Val::None, format!("{n}: {kind} {text}"))
    });
    d.t.s("dns.resp.name", m, at, p - at, &n, "Name");
    d.t.s("dns.resp.type", m, p, 2, &kind, "Type");
    if t == 41 {
        d.t.u("dns.rr.udp_payload_size", m, p + 2, 2, class, || {
            format!("Largest UDP answer accepted: {class}")
        });
    } else {
        d.t.u("dns.resp.ttl", m, p + 4, 4, ttl, || {
            format!("Time to live: {ttl} seconds")
        });
        match ip {
            Some(a) if t == 1 => d.t.ip("dns.a", m, v, 4, a, "Address"),
            Some(a) => d.t.ip("dns.aaaa", m, v, 16, a, "Address"),
            None => {
                let field = match t {
                    5 => "dns.cname",
                    16 => "dns.txt",
                    12 => "dns.ptr.domain_name",
                    2 => "dns.ns",
                    15 => "dns.mx.mail_exchange",
                    _ => "dns.resp.data",
                };
                d.t.s(field, m, v, len, &text, "Data");
            }
        }
    }
    d.t.close();
    Some((
        Record {
            name: n,
            kind,
            text,
            ip,
        },
        end,
    ))
}

/// Decodes the half-ASCII encoding of `NetBIOS` names
fn netbios(n: &str) -> String {
    let b = n.split('.').next().unwrap_or(n).as_bytes();
    if b.len() != 32 {
        return n.to_string();
    }
    let v: Vec<u8> = b
        .chunks(2)
        .map(|c| (c[0].wrapping_sub(b'A') << 4) | (c[1].wrapping_sub(b'A') & 0xf))
        .collect();
    format!("{}<{:02x}>", printable(&v[..15]).trim_end(), v[15])
}

pub fn dhcp(d: &mut Dis, r: R) -> Option<()> {
    let (op, xid) = (r.u8(0)?, r.u32(4)?);
    if r.u32(236)? != 0x6382_5363 {
        return None;
    }
    d.layer(Proto::Dhcp, r, r.len(), || {
        "Dynamic Host Configuration Protocol".to_string()
    });
    d.t.u("dhcp.op", r, 0, 1, op, || {
        format!(
            "Direction: {}",
            if op == 1 {
                "client to server"
            } else {
                "server to client"
            }
        )
    });
    d.t.u("dhcp.id", r, 4, 4, xid, || {
        format!("Transaction ID: 0x{xid:08x}")
    });
    let yours = r.v4(16)?;
    for (field, at, label) in [
        ("dhcp.ip.client", 12, "Client address"),
        ("dhcp.ip.your", 16, "Offered address"),
        ("dhcp.ip.server", 20, "Next server"),
        ("dhcp.ip.relay", 24, "Relay"),
    ] {
        d.t.ip(field, r, at, 4, r.v4(at)?, label);
    }
    let mac: [u8; 6] = r.arr(28)?;
    d.t.mac("dhcp.hw.mac_addr", r, 28, mac, "Client MAC");
    let mut kind = "message";
    let mut at = 240;
    let mut host = String::new();
    let mut want = None;
    while let Some(o) = r.u8(at) {
        if o == 255 {
            break;
        }
        if o == 0 {
            at += 1;
            continue;
        }
        let len = usize::from(r.u8(at + 1)?);
        let v = r.sub(at + 2, len)?;
        match o {
            53 => {
                let t = v.u8(0)?;
                kind = match t {
                    1 => "Discover",
                    2 => "Offer",
                    3 => "Request",
                    4 => "Decline",
                    5 => "Ack",
                    6 => "Nak",
                    7 => "Release",
                    8 => "Inform",
                    _ => "message",
                };
                d.t.u("dhcp.option.dhcp", r, at, len + 2, t, || {
                    format!("Message: {kind}")
                });
                if matches!(t, 2 | 5)
                    && let Some(ip) = d.o.src
                {
                    d.o.events.push(Ev::DhcpServer { ip });
                }
            }
            12 => {
                host = printable(v.b);
                d.t.s("dhcp.option.hostname", r, at, len + 2, &host, "Host name");
            }
            60 => {
                let t = printable(v.b);
                d.t.s(
                    "dhcp.option.vendor_class_id",
                    r,
                    at,
                    len + 2,
                    &t,
                    "Client software",
                );
            }
            50 => {
                want = v.v4(0);
                d.t.ip(
                    "dhcp.option.requested_ip_address",
                    r,
                    at,
                    len + 2,
                    want?,
                    "Requested address",
                );
            }
            1 => d.t.ip(
                "dhcp.option.subnet_mask",
                r,
                at,
                len + 2,
                v.v4(0)?,
                "Subnet mask",
            ),
            3 => {
                d.t.ip("dhcp.option.router", r, at, len + 2, v.v4(0)?, "Router")
            }
            54 => d.t.ip(
                "dhcp.option.dhcp_server_id",
                r,
                at,
                len + 2,
                v.v4(0)?,
                "Server",
            ),
            6 => {
                for i in 0..len / 4 {
                    let ip = v.v4(i * 4)?;
                    d.t.ip(
                        "dhcp.option.domain_name_server",
                        v,
                        i * 4,
                        4,
                        ip,
                        "DNS server",
                    );
                }
            }
            51 => {
                let t = v.u32(0)?;
                d.t.u(
                    "dhcp.option.ip_address_lease_time",
                    r,
                    at,
                    len + 2,
                    t,
                    || format!("Lease time: {t} seconds"),
                );
            }
            _ => d.t.text(r, at, len + 2, || {
                format!("Option {o}: {}", hex_short(v.b, 20))
            }),
        }
        at += len + 2;
    }
    d.t.close();
    let who = if host.is_empty() {
        hex(&mac)
    } else {
        format!("{host} ({})", hex(&mac))
    };
    d.info(match kind {
        "Offer" | "Ack" => format!("{kind} {yours} to {who}"),
        "Request" => format!(
            "Request{} from {who}",
            want.map_or_else(String::new, |w| format!(" {w}"))
        ),
        _ => format!("{kind} from {who}"),
    });
    Some(())
}

pub fn dhcpv6(d: &mut Dis, r: R) -> Option<()> {
    let kind = r.u8(0)?;
    let what = match kind {
        1 => "Solicit",
        2 => "Advertise",
        3 => "Request",
        4 => "Confirm",
        5 => "Renew",
        6 => "Rebind",
        7 => "Reply",
        8 => "Release",
        9 => "Decline",
        11 => "Information request",
        12 | 13 => "Relay",
        _ => "message",
    };
    let xid = r.u24(1)?;
    d.layer(Proto::Dhcpv6, r, r.len(), || format!("DHCPv6 {what}"));
    d.t.u("dhcpv6.msgtype", r, 0, 1, kind, || {
        format!("Message: {what} ({kind})")
    });
    d.t.u("dhcpv6.xid", r, 1, 3, xid, || {
        format!("Transaction ID: 0x{xid:06x}")
    });
    d.t.close();
    d.info(what);
    Some(())
}
