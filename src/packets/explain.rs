//! What a packet means, in plain words

use crate::packets::dissect::{ACK, FIN, RST, SYN, port_name};
use crate::packets::proto::Proto;
use crate::packets::record::Packet;
use crate::packets::stream::Stream;

fn size(n: u64) -> String {
    match n {
        0..1000 => format!("{n} bytes"),
        1000..1_000_000 => format!("{:.1} KB", n as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", n as f64 / 1e6),
        _ => format!("{:.2} GB", n as f64 / 1e9),
    }
}

pub fn ms(us: i64) -> String {
    let v = us as f64 / 1000.0;
    if v < 10.0 {
        format!("{v:.2} ms")
    } else if v < 1000.0 {
        format!("{v:.0} ms")
    } else {
        format!("{:.1} s", v / 1000.0)
    }
}

/// Sentences about a packet: who, what it does, and what to watch out for
pub fn explain(p: &Packet, s: Option<&Stream>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(s) = s else {
        out.push(alone(p));
        return out;
    };
    let side = usize::from(p.side);
    let far = s.remote();
    let mut name = s
        .host
        .as_deref()
        .map_or_else(|| far.0.to_string(), ToString::to_string);
    let place: Vec<&str> = [&*s.asn, &*s.country]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect();
    if !place.is_empty() {
        name = format!("{name} ({})", place.join(", "));
    }
    let me = match (&s.owner, s.local) {
        (Some(o), _) => format!("{} (pid {})", o.name, o.pid),
        (None, Some(_)) => "This machine".to_string(),
        (None, None) => s.ends[0].0.to_string(),
    };
    let ours = side == s.local.unwrap_or(0);
    let (from, to) = if ours {
        (me.as_str(), name.as_str())
    } else {
        (name.as_str(), me.as_str())
    };
    let service = s
        .app
        .filter(|a| !matches!(a, Proto::Data))
        .map(|a| a.label().to_string())
        .or_else(|| port_name(s.ends[1].1, s.l4 == Proto::Tcp).map(ToString::to_string))
        .unwrap_or_else(|| format!("port {}", s.ends[1].1));

    let what = match &p.tcp {
        Some(t) if t.flags & (SYN | ACK) == SYN => {
            format!(
                "{from} asks {to} for a new {service} connection. This is the first of three steps that open it."
            )
        }
        Some(t) if t.flags & (SYN | ACK) == SYN | ACK => {
            format!(
                "{from} accepts the connection, step two of three.{}",
                s.rtt_us
                    .map_or_else(String::new, |r| format!(" The round trip takes {}.", ms(r)))
            )
        }
        Some(t) if t.flags & RST != 0 => {
            if s.stages & 8 == 0 {
                format!(
                    "{from} refuses the connection: nothing listens there, or a firewall blocks it."
                )
            } else {
                format!("{from} cuts the connection with {to} at once.")
            }
        }
        Some(t) if t.flags & FIN != 0 => {
            format!(
                "{from} is done sending and closes its side. The conversation moved {} in {}.",
                size(s.bytes[0] + s.bytes[1]),
                ms(s.duration_us())
            )
        }
        Some(t) if t.len == 0 => format!(
            "{from} confirms to {to} that everything up to here arrived. No data in this packet."
        ),
        _ => content(p, from, to, &service),
    };
    out.push(what);
    for f in p.flags.iter() {
        // a reset was already explained above
        if f.1 != "tcp.analysis.reset" {
            out.push(format!("{}: {}", f.3, f.4));
        }
    }
    out
}

fn content(p: &Packet, from: &str, to: &str, service: &str) -> String {
    let info = &*p.info;
    match p.proto {
        Proto::Dns | Proto::Mdns | Proto::Llmnr | Proto::Nbns => {
            if let Some(q) = info.strip_prefix("Query ") {
                let (kind, name) = q.split_once(' ').unwrap_or(("", q));
                if kind == "PTR"
                    && let Some(ip) = reverse(name)
                {
                    return format!("{from} asks which name belongs to {ip}.");
                }
                let want = match kind {
                    "A" => "the IPv4 address",
                    "AAAA" => "the IPv6 address",
                    "HTTPS" | "SVCB" => "the connection settings",
                    "PTR" => "the devices or names listed under",
                    "MX" => "the mail server",
                    "TXT" => "the text records",
                    _ => "a record",
                };
                let of = if kind == "PTR" { "" } else { " of" };
                format!("{from} asks for {want}{of} {name}.")
            } else {
                format!(
                    "{from} answers a name lookup: {}.",
                    info.trim_start_matches("Response ")
                )
            }
        }
        Proto::Tls | Proto::Quic if info.contains("lient hello") => {
            format!(
                "{from} starts an encrypted connection to {to}. The server name in this packet is still readable, what follows is not."
            )
        }
        Proto::Tls | Proto::Quic if info.contains("erver hello") => {
            format!(
                "{from} agrees on the encryption with {to}. From here on the content is protected."
            )
        }
        Proto::Tls
        | Proto::Dtls
        | Proto::Quic
        | Proto::Ssh
        | Proto::Wireguard
        | Proto::Openvpn
        | Proto::Esp => {
            format!(
                "{from} sends {} of encrypted {service} data to {to}.",
                size(p.payload.1.into())
            )
        }
        Proto::Http if info.starts_with("HTTP/") => {
            format!("{from} answers a web request without encryption: {info}.")
        }
        Proto::Http => format!("{from} makes a web request without encryption: {info}."),
        Proto::Dhcp => format!("Address handout on the local network: {info}."),
        Proto::Ntp => format!("{from} and {to} compare clocks ({info})."),
        Proto::Tcp | Proto::Udp | Proto::Data => {
            format!(
                "{from} sends {} of {service} data to {to}.",
                size(p.payload.1.into())
            )
        }
        _ => format!("{from} to {to}, {}: {info}.", p.proto.desc().to_lowercase()),
    }
}

/// Address behind a reverse lookup name such as `4.3.2.1.in-addr.arpa`
fn reverse(name: &str) -> Option<std::net::IpAddr> {
    if let Some(v4) = name.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = v4.split('.').rev().collect();
        return parts.join(".").parse().ok();
    }
    let digits: String = name.strip_suffix(".ip6.arpa")?.split('.').rev().collect();
    let groups: Vec<&str> = (0..digits.len())
        .step_by(4)
        .filter_map(|i| digits.get(i..i + 4))
        .collect();
    groups.join(":").parse().ok()
}

/// Packets that belong to no conversation
fn alone(p: &Packet) -> String {
    let info = &*p.info;
    match p.proto {
        Proto::Arp if info.starts_with("Who has") => {
            format!(
                "{} looks for the device that owns {} on the local network.",
                p.end(true),
                p.end(false)
            )
        }
        Proto::Arp => format!("A device announces its address: {info}."),
        Proto::Icmp | Proto::Icmpv6 if info.contains("request") => {
            format!(
                "{} checks whether {} is reachable (ping).",
                p.end(true),
                p.end(false)
            )
        }
        Proto::Icmp | Proto::Icmpv6 if info.contains("reply") => {
            format!(
                "{} is reachable and answers the ping of {}.",
                p.end(true),
                p.end(false)
            )
        }
        Proto::Icmp | Proto::Icmpv6 => {
            format!("{} reports to {}: {info}.", p.end(true), p.end(false))
        }
        Proto::Igmp => format!(
            "{} manages which group broadcasts it receives: {info}.",
            p.end(true)
        ),
        _ => format!(
            "{} to {}, {}: {info}.",
            p.end(true),
            p.end(false),
            p.proto.desc().to_lowercase()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::tests::{Net, browse};

    #[test]
    fn test_reverse_names() {
        assert_eq!(
            reverse("4.3.2.1.in-addr.arpa").unwrap().to_string(),
            "1.2.3.4"
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        assert_eq!(reverse(v6).unwrap().to_string(), "2001:db8::1");
        assert_eq!(reverse("_googlecast._tcp.local"), None);
    }

    #[test]
    fn test_a_web_visit_in_words() {
        let mut n = Net::new();
        browse(&mut n);
        let e = |i: u64| {
            let p = n.core.get(i).unwrap();
            explain(p, p.stream.and_then(|s| n.core.streams.get(&s)))
        };
        assert_eq!(
            e(1)[0],
            "This machine asks for the IPv4 address of example.com."
        );
        assert!(e(3)[0].starts_with("This machine asks example.com for a new HTTP connection."));
        assert!(e(4)[0].contains("The round trip takes 21 ms."));
        assert!(e(5)[0].contains("No data in this packet"));
        assert_eq!(
            e(6)[0],
            "This machine makes a web request without encryption: GET example.com/a?b=1."
        );
        assert!(e(7)[1].starts_with("HTTP error:"));
        assert!(e(8)[0].contains("closes its side"));
    }
}
