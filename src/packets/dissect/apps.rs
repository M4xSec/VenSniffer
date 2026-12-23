//! Application protocols

use md5::Digest;

use crate::packets::dissect::{Dis, Ev, names, quic, tls};
use crate::packets::proto::Proto;
use crate::packets::tree::{Mood, R, Val, clip, hex_plain, hex_short, printable};

const METHODS: [&str; 9] = [
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
];

fn is_http(b: &[u8]) -> bool {
    b.starts_with(b"HTTP/1.") || METHODS.iter().any(|m| b.starts_with(m.as_bytes()))
}

/// Names the protocol of a TCP payload: by its content first, then by what the stream was
/// before, then by port
pub fn guess_tcp(b: &[u8], sp: u16, dp: u16, hint: Option<Proto>) -> Option<Proto> {
    if tls::looks_like_tls(b) {
        return Some(Proto::Tls);
    }
    if is_http(b) {
        // cameras and phones speak protocols that look like HTTP
        let line = b.split(|c| *c == b'\n').next().unwrap_or_default();
        let has = |w: &[u8]| line.windows(w.len()).any(|x| x == w);
        return Some(if has(b"RTSP/1.") {
            Proto::Rtsp
        } else if has(b"SIP/2.0") {
            Proto::Sip
        } else {
            Proto::Http
        });
    }
    for (magic, p) in [
        (&b"SSH-"[..], Proto::Ssh),
        (b"PRI * HTTP/2", Proto::Http2),
        (b"\x13BitTorrent protocol", Proto::Bittorrent),
        (b"RFB 00", Proto::Vnc),
        (b"RTSP/1.", Proto::Rtsp),
        (b"SIP/2.0", Proto::Sip),
    ] {
        if b.starts_with(magic) {
            return Some(p);
        }
    }
    if b.first() == Some(&0) {
        match b.get(4..8) {
            Some(b"\xffSMB") => return Some(Proto::Smb),
            Some(b"\xfeSMB" | b"\xfdSMB") => return Some(Proto::Smb2),
            _ => {}
        }
    }
    if hint.is_some() {
        return hint;
    }
    let port = |p: u16| {
        Some(match p {
            21 => Proto::Ftp,
            22 => Proto::Ssh,
            23 => Proto::Telnet,
            25 | 587 => Proto::Smtp,
            53 => Proto::Dns,
            88 => Proto::Kerberos,
            110 => Proto::Pop,
            143 => Proto::Imap,
            389 => Proto::Ldap,
            502 => Proto::Modbus,
            1883 => Proto::Mqtt,
            3306 => Proto::Mysql,
            3389 => Proto::Rdp,
            5432 => Proto::Postgres,
            6379 => Proto::Redis,
            6667 | 6697 => Proto::Irc,
            _ => return None,
        })
    };
    port(dp).or_else(|| port(sp))
}

pub fn guess_udp(b: &[u8], sp: u16, dp: u16, hint: Option<Proto>) -> Option<Proto> {
    let r = R::new(b);
    let on = |p: u16| sp == p || dp == p;
    if quic::looks_like_quic(b) {
        return Some(Proto::Quic);
    }
    if b.len() >= 20 && b[0] < 4 && r.u32(4) == Some(0x2112_a442) {
        return Some(Proto::Stun);
    }
    if b.len() > 13 && matches!(b[0], 20..=23) && b[1] == 0xfe && matches!(b[2], 0xff | 0xfd) {
        return Some(Proto::Dtls);
    }
    let first = r.u32le(0);
    if (first == Some(1) && b.len() == 148)
        || (first == Some(2) && b.len() == 92)
        || (first == Some(3) && b.len() == 64)
        || (first == Some(4) && hint == Some(Proto::Wireguard))
        || (first == Some(4) && on(51820))
    {
        return Some(Proto::Wireguard);
    }
    if let Some(h) = hint {
        return Some(h);
    }
    Some(match (sp, dp) {
        _ if on(53) => Proto::Dns,
        _ if on(5353) => Proto::Mdns,
        _ if on(5355) => Proto::Llmnr,
        _ if on(137) => Proto::Nbns,
        (67 | 68, 67 | 68) => Proto::Dhcp,
        (546 | 547, 546 | 547) => Proto::Dhcpv6,
        _ if on(123) => Proto::Ntp,
        _ if on(1900) => Proto::Ssdp,
        _ if on(161) || on(162) => Proto::Snmp,
        (_, 514) => Proto::Syslog,
        (_, 69) => Proto::Tftp,
        _ if on(1812) || on(1813) => Proto::Radius,
        _ if on(88) => Proto::Kerberos,
        _ if on(389) => Proto::Ldap,
        _ if on(1194) => Proto::Openvpn,
        (_, 4789) => Proto::Vxlan,
        _ if on(5060) => Proto::Sip,
        _ if on(5004) => Proto::Rtp,
        _ => return None,
    })
}

/// Whether a message starting at `b` continues in later segments and is worth waiting for
pub fn incomplete(p: Proto, b: &[u8]) -> bool {
    match p {
        Proto::Http => is_http(b) && !b.windows(4).any(|w| w == b"\r\n\r\n"),
        Proto::Dns => b
            .get(..2)
            .is_none_or(|l| usize::from(u16::from_be_bytes([l[0], l[1]])) + 2 > b.len()),
        _ => false,
    }
}

pub fn over_tcp(d: &mut Dis, r: R, sp: u16, dp: u16) {
    if let Some(m) = d.c.reasm.clone() {
        let p = guess_tcp(&m, sp, dp, d.c.hint);
        let old = d.t.enter("Reassembled", &m);
        run(d, p, R::new(&m), 0, sp, dp);
        d.t.leave(old);
        return;
    }
    let skip = d.c.skip;
    let p = if skip > 0 {
        d.c.hint
    } else {
        guess_tcp(r.b, sp, dp, d.c.hint)
    };
    run(d, p, r, skip, sp, dp);
}

pub fn over_udp(d: &mut Dis, r: R, sp: u16, dp: u16) {
    let p = guess_udp(r.b, sp, dp, d.c.hint);
    run(d, p, r, 0, sp, dp);
}

fn run(d: &mut Dis, p: Option<Proto>, r: R, skip: usize, sp: u16, dp: u16) {
    let Some(p) = p else {
        d.data(r);
        return;
    };
    let (before, depth, protos, count) =
        (d.o.info.clone(), d.t.depth(), d.o.protos, d.t.nodes.len());
    let udp = d.o.l4 == Some(Proto::Udp);
    let done = match p {
        Proto::Tls => tls::tls(d, r, skip),
        Proto::Dtls => tls::dtls(d, r),
        Proto::Quic => quic::quic(d, r),
        Proto::Dns if !udp => {
            let mut at = 0;
            let mut done = None;
            while let Some(m) = r.u16(at).and_then(|l| r.sub(at + 2, usize::from(l))) {
                let first = d.o.info.clone();
                if m.is_empty() || names::dns(d, m, Proto::Dns).is_none() {
                    break;
                }
                if done.is_some() {
                    d.o.info = format!("{first} | {}", d.o.info);
                }
                done = Some(());
                at += 2 + m.len();
            }
            done
        }
        Proto::Dns | Proto::Mdns | Proto::Llmnr | Proto::Nbns => names::dns(d, r, p),
        Proto::Dhcp => names::dhcp(d, r),
        Proto::Dhcpv6 => names::dhcpv6(d, r),
        Proto::Http => http(d, r),
        Proto::Http2 => http2(d, r),
        Proto::Websocket => websocket(d, r),
        Proto::Ssh => ssh(d, r, sp > dp),
        Proto::Ftp | Proto::Smtp | Proto::Pop | Proto::Imap | Proto::Irc | Proto::Redis => {
            lines(d, r, p, sp > dp)
        }
        Proto::Ssdp | Proto::Sip | Proto::Rtsp => headers(d, r, p),
        Proto::Telnet => telnet(d, r),
        Proto::Ntp => ntp(d, r),
        Proto::Stun => stun(d, r),
        Proto::Snmp => snmp(d, r),
        Proto::Wireguard => wireguard(d, r),
        Proto::Vxlan => vxlan(d, r),
        Proto::Smb | Proto::Smb2 => smb(d, r, p),
        Proto::Tftp => tftp(d, r),
        Proto::Syslog => syslog(d, r),
        Proto::Mqtt => mqtt(d, r),
        Proto::Mysql => mysql(d, r, sp < dp),
        Proto::Postgres => postgres(d, r, sp > dp),
        Proto::Ldap => ldap(d, r),
        _ => simple(d, r, p),
    };
    if done.is_none() {
        // not that protocol after all, or the middle of a message: show it as data
        d.t.nodes.truncate(count);
        d.t.set_depth(depth);
        d.o.info = before;
        d.o.protos = protos;
        if d.c.hint == Some(p) {
            d.layer(p, r, r.len(), || format!("{} data continues", p.label()));
            d.t.close();
            let len = r.len();
            d.info(format!("{} data continues ({len} bytes)", p.label()));
        } else {
            d.o.proto = d.o.l4;
            d.data(r);
        }
    }
}

/// Kind of file a body starts with, when it is one worth knowing about
pub fn magic(b: &[u8]) -> Option<&'static str> {
    Some(match b {
        [0x7f, b'E', b'L', b'F', ..] => "Linux program (ELF)",
        [b'M', b'Z', ..] => "Windows program (EXE/DLL)",
        [b'#', b'!', b'/', ..] => "shell script",
        [0xcf | 0xce, 0xfa, 0xed, 0xfe, ..] => "macOS program",
        [b'P', b'K', 3, 4, ..] => "ZIP archive",
        [0x1f, 0x8b, ..] => "gzip data",
        [b'%', b'P', b'D', b'F', ..] => "PDF document",
        [0x89, b'P', b'N', b'G', ..] => "PNG image",
        [0xff, 0xd8, 0xff, ..] => "JPEG image",
        _ => return None,
    })
}

fn header_field(name: &str) -> &'static str {
    match name {
        "host" => "http.host",
        "user-agent" => "http.user_agent",
        "referer" => "http.referer",
        "cookie" => "http.cookie",
        "set-cookie" => "http.set_cookie",
        "authorization" => "http.authorization",
        "content-type" => "http.content_type",
        "content-length" => "http.content_length_header",
        "content-encoding" => "http.content_encoding",
        "server" => "http.server",
        "location" => "http.location",
        "x-forwarded-for" => "http.x_forwarded_for",
        _ => "http.header",
    }
}

fn http(d: &mut Dis, r: R) -> Option<()> {
    if !is_http(r.b) {
        return None;
    }
    let head = r.b.windows(4).position(|w| w == b"\r\n\r\n");
    let hlen = head.map_or(r.len(), |p| p + 4);
    d.layer(Proto::Http, r, hlen, || {
        "Hypertext Transfer Protocol".to_string()
    });
    let mut at = 0;
    let (mut host, mut agent, mut ctype, mut length) =
        (String::new(), String::new(), String::new(), None);
    let mut first = String::new();
    let mut status = None;
    let (mut method, mut uri) = (String::new(), String::new());
    for (i, raw) in r.b[..hlen].split(|c| *c == b'\n').enumerate() {
        let n = raw.len() + 1;
        let line = printable(raw.strip_suffix(b"\r").unwrap_or(raw));
        if line.is_empty() {
            at += n;
            continue;
        }
        if i == 0 {
            let mut w = line.splitn(3, ' ');
            let (a, b, c) = (
                w.next().unwrap_or(""),
                w.next().unwrap_or(""),
                w.next().unwrap_or(""),
            );
            if a.starts_with("HTTP/") {
                let code: u16 = b.parse().unwrap_or(0);
                status = Some(code);
                d.t.u("http.response.code", r, at, n, code, || {
                    format!("Status: {b} {c}")
                });
                d.t.mood(if code >= 500 {
                    Mood::Bad
                } else if code >= 400 {
                    Mood::Warn
                } else {
                    Mood::Plain
                });
                d.t.s("http.response.phrase", r, at, n, c, "Reason");
            } else {
                d.t.s("http.request.method", r, at, a.len(), a, "Method");
                d.t.s("http.request.uri", r, at + a.len() + 1, b.len(), b, "Path");
                method = a.to_string();
                uri = b.to_string();
            }
            first = line;
        } else if let Some((k, v)) = line.split_once(':') {
            let (low, v) = (k.to_ascii_lowercase(), v.trim());
            d.t.s(header_field(&low), r, at, n, v, k);
            match low.as_str() {
                "host" => host = v.to_string(),
                "user-agent" => agent = v.to_string(),
                "content-type" => ctype = v.to_string(),
                "content-length" => length = v.parse().ok(),
                "authorization" => {
                    if let Some(t) = v.strip_prefix("Basic ") {
                        let plain = printable(&base64(t));
                        let user = plain.split(':').next().unwrap_or("").to_string();
                        d.t.text(r, at, n, || {
                            format!("User name and password sent unencrypted, user \"{user}\"")
                        });
                        d.t.mood(Mood::Bad);
                        d.o.events.push(Ev::Cred {
                            proto: Proto::Http,
                            user,
                            secret: true,
                        });
                    }
                }
                _ => {}
            }
        }
        at += n;
    }
    let body = r.from(hlen);
    if !host.is_empty() && !uri.is_empty() {
        let full = if uri.starts_with("http") {
            uri.clone()
        } else {
            format!("http://{host}{uri}")
        };
        d.t.s("http.request.full_uri", r, 0, 0, &full, "Full address");
        d.t.mood(Mood::Derived);
    }
    let kind = magic(body.b);
    if !body.is_empty() {
        let text = body
            .b
            .iter()
            .take(512)
            .all(|c| *c >= 32 || matches!(c, 9 | 10 | 13));
        d.t.open("http.file_data", body, 0, body.len(), || {
            (
                Val::Bytes(body.b.to_vec()),
                format!(
                    "Body: {} bytes{}",
                    body.len(),
                    kind.map_or_else(String::new, |k| format!(", {k}"))
                ),
            )
        });
        if text {
            d.t.text(body, 0, body.len(), || clip(&printable(body.b), 600));
        }
        d.t.close();
        if method == "POST" && ctype.contains("form-urlencoded") {
            form_login(d, &printable(body.b));
        }
    }
    d.t.close();
    if let Some(status) = status {
        let mut info = first;
        if !ctype.is_empty() {
            info = format!("{info} ({})", ctype.split(';').next().unwrap_or(""));
        }
        d.info(info);
        d.o.events.push(Ev::HttpResp {
            status,
            ctype,
            length,
            magic: kind,
        });
    } else {
        d.info(if host.is_empty() {
            format!("{method} {uri}")
        } else {
            format!("{method} {host}{uri}")
        });
        d.o.events.push(Ev::HttpReq {
            method,
            host,
            uri,
            agent,
        });
    }
    Some(())
}

/// Login forms posted without encryption
fn form_login(d: &mut Dis, body: &str) {
    let mut user = String::new();
    let mut secret = false;
    for pair in body.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let k = k.to_ascii_lowercase();
        if v.is_empty() {
            continue;
        }
        if ["pass", "pwd", "passwd", "password"]
            .iter()
            .any(|p| k.contains(p))
        {
            secret = true;
        } else if user.is_empty()
            && ["user", "login", "email", "name"]
                .iter()
                .any(|p| k.contains(p))
        {
            user = v.replace("%40", "@");
        }
    }
    if secret {
        d.o.events.push(Ev::Cred {
            proto: Proto::Http,
            user,
            secret,
        });
    }
}

pub fn base64(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

pub fn h2_frame_name(t: u8) -> &'static str {
    match t {
        0 => "DATA",
        1 => "HEADERS",
        2 => "PRIORITY",
        3 => "RST_STREAM",
        4 => "SETTINGS",
        5 => "PUSH_PROMISE",
        6 => "PING",
        7 => "GOAWAY",
        8 => "WINDOW_UPDATE",
        9 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

fn http2(d: &mut Dis, r: R) -> Option<()> {
    let mut at = if r.b.starts_with(b"PRI * HTTP/2") {
        24
    } else {
        0
    };
    if at == 0 && (r.u24(0)? > 16_384 || r.u8(3)? > 9) {
        return None;
    }
    d.layer(Proto::Http2, r, r.len(), || "HTTP/2".to_string());
    let mut names = Vec::new();
    while let (Some(len), Some(t), Some(id)) = (r.u24(at), r.u8(at + 3), r.u32(at + 5)) {
        let id = id & 0x7fff_ffff;
        names.push(format!("{}[{id}]", h2_frame_name(t)));
        d.t.u("http2.type", r, at, len as usize + 9, t, || {
            format!("{}, stream {id}, {len} bytes", h2_frame_name(t))
        });
        at += len as usize + 9;
    }
    d.t.close();
    d.info(if names.is_empty() {
        "Connection preface".to_string()
    } else {
        names.join(", ")
    });
    Some(())
}

fn websocket(d: &mut Dis, r: R) -> Option<()> {
    let (b0, b1) = (r.u8(0)?, r.u8(1)?);
    let name = match b0 & 0xf {
        0 => "Continuation",
        1 => "Text",
        2 => "Binary",
        8 => "Close",
        9 => "Ping",
        10 => "Pong",
        _ => return None,
    };
    let (len, mut at) = match b1 & 0x7f {
        126 => (u64::from(r.u16(2)?), 4),
        127 => (r.u64(2)?, 10),
        n => (u64::from(n), 2),
    };
    let mask = if b1 & 0x80 != 0 {
        at += 4;
        Some(r.arr::<4>(at - 4)?)
    } else {
        None
    };
    let body = r.upto(at, usize::try_from(len).ok()?);
    let data: Vec<u8> = body
        .b
        .iter()
        .enumerate()
        .map(|(i, c)| mask.map_or(*c, |m| c ^ m[i % 4]))
        .collect();
    d.layer(Proto::Websocket, r, r.len(), || {
        format!("WebSocket, {name}")
    });
    d.t.u("websocket.opcode", r, 0, 1, b0 & 0xf, || {
        format!("Opcode: {name}")
    });
    d.t.u("websocket.payload_length", r, 1, at - 1, len, || {
        format!("Length: {len}")
    });
    let text = printable(&data);
    if b0 & 0xf == 1 {
        d.t.s("websocket.payload.text", body, 0, body.len(), &text, "Text");
    }
    d.t.close();
    d.info(if b0 & 0xf == 1 {
        format!("Text: {}", clip(&text, 120))
    } else {
        format!("{name}, {len} bytes")
    });
    Some(())
}

fn ssh(d: &mut Dis, r: R, client: bool) -> Option<()> {
    if r.b.starts_with(b"SSH-") {
        let line = printable(r.b.split(|c| *c == b'\n').next()?);
        let line = line.trim_end_matches('.').to_string();
        d.layer(Proto::Ssh, r, r.len(), || "Secure Shell".to_string());
        d.t.s("ssh.protocol", r, 0, line.len(), &line, "Software");
        d.t.close();
        d.info(line.clone());
        d.o.events.push(Ev::Ssh { banner: line });
        return Some(());
    }
    let (len, pad, kind) = (r.u32(0)? as usize, r.u8(4)?, r.u8(5)?);
    let plain = (12..=35_000).contains(&len) && usize::from(pad) < len;
    d.layer(Proto::Ssh, r, r.len(), || "Secure Shell".to_string());
    if plain && kind == 20 {
        d.t.u("ssh.message_code", r, 5, 1, kind, || {
            "Message: key exchange offer".to_string()
        });
        let mut at = 22;
        let mut lists = Vec::new();
        for (field, what) in [
            ("ssh.kex_algorithms", "Key exchange"),
            ("ssh.server_host_key_algorithms", "Host keys"),
            (
                "ssh.encryption_algorithms_client_to_server",
                "Encryption, client to server",
            ),
            (
                "ssh.encryption_algorithms_server_to_client",
                "Encryption, server to client",
            ),
            (
                "ssh.mac_algorithms_client_to_server",
                "Integrity, client to server",
            ),
            (
                "ssh.mac_algorithms_server_to_client",
                "Integrity, server to client",
            ),
            (
                "ssh.compression_algorithms_client_to_server",
                "Compression, client to server",
            ),
            (
                "ssh.compression_algorithms_server_to_client",
                "Compression, server to client",
            ),
        ] {
            let n = r.u32(at)? as usize;
            let v = printable(r.get(at + 4, n)?);
            d.t.s(field, r, at, n + 4, &v, what);
            lists.push(v);
            at += 4 + n;
        }
        // HASSH: MD5 of the four lists that apply to the sender
        let pick = if client { [0, 2, 4, 6] } else { [0, 3, 5, 7] };
        let text = pick.map(|i| lists[i].as_str()).join(";");
        let hash = hex_plain(&md5::Md5::digest(text.as_bytes()));
        let field = if client {
            "ssh.kex.hassh"
        } else {
            "ssh.kex.hasshserver"
        };
        d.t.s(field, r, 0, 0, &hash, "HASSH fingerprint");
        d.t.mood(Mood::Derived);
        d.info(format!(
            "Key exchange offer from the {}",
            if client { "client" } else { "server" }
        ));
        d.o.events.push(Ev::Hassh { hash });
    } else if plain && matches!(kind, 21 | 30..=34) {
        let what = if kind == 21 {
            "New keys"
        } else {
            "Key exchange"
        };
        d.t.u("ssh.message_code", r, 5, 1, kind, || {
            format!("Message: {what}")
        });
        d.info(what);
    } else {
        d.t.text(r, 0, r.len(), || {
            format!("Encrypted packet ({} bytes)", r.len())
        });
        d.info(format!("Encrypted packet ({} bytes)", r.len()));
    }
    d.t.close();
    Some(())
}

fn line_field(p: Proto) -> &'static str {
    match p {
        Proto::Ftp => "ftp.line",
        Proto::Smtp => "smtp.line",
        Proto::Pop => "pop.line",
        Proto::Imap => "imap.line",
        Proto::Irc => "irc.line",
        Proto::Redis => "redis.line",
        Proto::Ssdp => "ssdp.line",
        Proto::Sip => "sip.line",
        _ => "rtsp.line",
    }
}

fn is_text(b: &[u8]) -> bool {
    b.iter()
        .take(200)
        .all(|c| *c >= 9 && *c != 0x7f && !(14..32).contains(c))
}

/// Line-based protocols, with the credentials they expose
fn lines(d: &mut Dis, r: R, p: Proto, client: bool) -> Option<()> {
    if !is_text(r.b) {
        return None;
    }
    d.layer(p, r, r.len(), || format!("{} ({})", p.label(), p.desc()));
    let mut at = 0;
    let mut first = String::new();
    for raw in r.b.split(|c| *c == b'\n').take(200) {
        let text = printable(raw.strip_suffix(b"\r").unwrap_or(raw));
        if !text.is_empty() {
            d.t.s(line_field(p), r, at, raw.len(), &text, "Line");
            if first.is_empty() {
                first.clone_from(&text);
            }
            if client {
                creds(d, p, &text);
            }
        }
        at += raw.len() + 1;
    }
    d.t.close();
    // never put a password in the packet list
    let upper = first.to_ascii_uppercase();
    if upper.starts_with("PASS ") && client && p != Proto::Irc {
        first = "PASS (hidden, open the details to see it)".to_string();
    }
    d.info(clip(&first, 160));
    Some(())
}

fn creds(d: &mut Dis, p: Proto, line: &str) {
    let mut w = line.split_whitespace();
    let (a, b, c, e) = (
        w.next().unwrap_or("").to_ascii_uppercase(),
        w.next().unwrap_or(""),
        w.next().unwrap_or(""),
        w.next().unwrap_or(""),
    );
    let cred = match (p, a.as_str()) {
        (Proto::Ftp | Proto::Pop, "USER") => Some((b.to_string(), false)),
        (Proto::Ftp | Proto::Pop, "PASS") if !b.is_empty() => Some((String::new(), true)),
        (Proto::Smtp, "AUTH") if b.eq_ignore_ascii_case("PLAIN") && !c.is_empty() => {
            let v = base64(c);
            let user = v
                .split(|x| *x == 0)
                .nth(1)
                .map(printable)
                .unwrap_or_default();
            Some((user, true))
        }
        (Proto::Smtp, "AUTH") if b.eq_ignore_ascii_case("LOGIN") => Some((String::new(), true)),
        (Proto::Imap, _) if b.eq_ignore_ascii_case("LOGIN") && !e.is_empty() => {
            Some((c.trim_matches('"').to_string(), true))
        }
        (Proto::Redis, "AUTH") => Some((String::new(), true)),
        _ => None,
    };
    if let Some((user, secret)) = cred {
        d.o.events.push(Ev::Cred {
            proto: p,
            user,
            secret,
        });
    }
}

/// Protocols shaped like HTTP: a first line, then headers
fn headers(d: &mut Dis, r: R, p: Proto) -> Option<()> {
    if !is_text(r.b) {
        return None;
    }
    d.layer(p, r, r.len(), || format!("{} ({})", p.label(), p.desc()));
    let mut at = 0;
    let mut first = String::new();
    let mut extra = String::new();
    for raw in r.b.split(|c| *c == b'\n').take(100) {
        let text = printable(raw.strip_suffix(b"\r").unwrap_or(raw));
        if !text.is_empty() {
            d.t.s(line_field(p), r, at, raw.len(), &text, "Line");
            if first.is_empty() {
                first.clone_from(&text);
            }
            let low = text.to_ascii_lowercase();
            if p == Proto::Ssdp && (low.starts_with("st:") || low.starts_with("nt:")) {
                extra = format!(" ({})", text[3..].trim());
            }
        }
        at += raw.len() + 1;
    }
    d.t.close();
    d.info(format!("{}{extra}", clip(&first, 160)));
    Some(())
}

fn telnet(d: &mut Dis, r: R) -> Option<()> {
    d.layer(Proto::Telnet, r, r.len(), || {
        "Telnet, clear text".to_string()
    });
    let text: Vec<u8> = r.b.iter().copied().filter(|c| *c < 0x80).collect();
    let negotiation = r.b.first() == Some(&0xff);
    let text = printable(&text);
    d.t.s("telnet.data", r, 0, r.len(), &text, "Text");
    d.t.close();
    d.info(if negotiation {
        "Option negotiation".to_string()
    } else {
        format!("Text: {}", clip(&text, 120))
    });
    Some(())
}

fn ntp(d: &mut Dis, r: R) -> Option<()> {
    let (b0, stratum) = (r.u8(0)?, r.u8(1)?);
    let (version, mode) = ((b0 >> 3) & 7, b0 & 7);
    r.get(0, 48)?;
    let what = match mode {
        1 | 2 => "peer",
        3 => "client request",
        4 => "server answer",
        5 => "broadcast",
        6 => "control message",
        7 => "private message (monlist)",
        _ => "unknown",
    };
    d.layer(Proto::Ntp, r, r.len(), || {
        format!("Network Time Protocol, {what}")
    });
    d.t.u("ntp.flags.vn", r, 0, 1, version, || {
        format!("Version: {version}")
    });
    d.t.u("ntp.flags.mode", r, 0, 1, mode, || {
        format!("Mode: {what} ({mode})")
    });
    d.t.u("ntp.stratum", r, 1, 1, stratum, || {
        format!("Distance from a reference clock (stratum): {stratum}")
    });
    let secs = i64::from(r.u32(40)?) - 2_208_988_800;
    d.t.s("ntp.xmt", r, 40, 8, &tls::date(secs), "Transmit time");
    d.t.close();
    d.info(format!("NTP version {version}, {what}"));
    Some(())
}

fn stun(d: &mut Dis, r: R) -> Option<()> {
    let t = r.u16(0)?;
    let class = match t & 0x0110 {
        0 => "request",
        0x10 => "indication",
        0x100 => "answer",
        _ => "error",
    };
    let method = match t & 0xf {
        1 => "Binding",
        3 => "Allocate",
        4 => "Refresh",
        6 => "Send",
        7 => "Data",
        8 => "Create permission",
        9 => "Channel bind",
        _ => "Unknown",
    };
    d.layer(Proto::Stun, r, r.len(), || {
        format!("STUN, {method} {class}")
    });
    d.t.u("stun.type", r, 0, 2, t, || {
        format!("Type: {method} {class}")
    });
    let mut info = format!("{method} {class}");
    let mut at = 20;
    while let (Some(k), Some(l)) = (r.u16(at), r.u16(at + 2)) {
        let v = r.upto(at + 4, usize::from(l));
        if k == 0x20 && v.u8(1) == Some(1) {
            let port = v.u16(2)? ^ 0x2112;
            let ip = std::net::Ipv4Addr::from(v.u32(4)? ^ 0x2112_a442);
            d.t.ip(
                "stun.att.ipv4",
                r,
                at,
                usize::from(l) + 4,
                ip.into(),
                "Public address seen",
            );
            info = format!("{info}, public address {ip}:{port}");
        } else if k == 0x8022 {
            let s = printable(v.b);
            d.t.s(
                "stun.att.software",
                r,
                at,
                usize::from(l) + 4,
                &s,
                "Software",
            );
        } else {
            d.t.text(r, at, usize::from(l) + 4, || {
                format!("Attribute 0x{k:04x}, {l} bytes")
            });
        }
        at += 4 + usize::from(l).div_ceil(4) * 4;
    }
    d.t.close();
    d.info(info);
    Some(())
}

/// One BER element: tag, start of the content, length
fn ber(r: R, i: usize) -> Option<(u8, usize, usize)> {
    let (tag, l) = (r.u8(i)?, r.u8(i + 1)?);
    if l < 0x80 {
        return Some((tag, i + 2, usize::from(l)));
    }
    let n = usize::from(l & 0x7f);
    let len = r
        .get(i + 2, n)
        .filter(|_| n <= 4)?
        .iter()
        .fold(0usize, |a, x| (a << 8) | usize::from(*x));
    Some((tag, i + 2 + n, len))
}

fn snmp(d: &mut Dis, r: R) -> Option<()> {
    let (0x30, at, _) = ber(r, 0)? else {
        return None;
    };
    let (2, v, 1) = ber(r, at)? else { return None };
    let version = r.u8(v)?;
    let name = match version {
        0 => "1",
        1 => "2c",
        _ => "3",
    };
    d.layer(Proto::Snmp, r, r.len(), || format!("SNMP version {name}"));
    d.t.u("snmp.version", r, v, 1, version, || {
        format!("Version: {name}")
    });
    let mut info = format!("SNMP v{name}");
    if version < 3 {
        let (4, c, n) = ber(r, v + 1)? else {
            return None;
        };
        let community = printable(r.get(c, n)?);
        d.t.s(
            "snmp.community",
            r,
            c,
            n,
            &community,
            "Community (password in clear text)",
        );
        d.t.mood(Mood::Warn);
        let (tag, _, _) = ber(r, c + n)?;
        let op = match tag {
            0xa0 => "get",
            0xa1 => "get next",
            0xa2 => "answer",
            0xa3 => "set",
            0xa4 | 0xa7 => "trap",
            0xa5 => "get bulk",
            _ => "message",
        };
        info = format!("{info} {op}");
        d.o.events.push(Ev::Cred {
            proto: Proto::Snmp,
            user: String::new(),
            secret: true,
        });
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn wireguard(d: &mut Dis, r: R) -> Option<()> {
    let t = r.u8(0)?;
    let what = match t {
        1 => "Handshake start",
        2 => "Handshake answer",
        3 => "Cookie",
        4 => "Encrypted data",
        _ => return None,
    };
    d.layer(Proto::Wireguard, r, r.len(), || {
        format!("WireGuard, {what}")
    });
    d.t.u("wg.type", r, 0, 1, t, || format!("Type: {what} ({t})"));
    let mut info = what.to_string();
    if t == 4 {
        let n = u64::from(r.u32le(8)?);
        d.t.u("wg.counter", r, 8, 8, n, || format!("Counter: {n}"));
        info = if r.len() == 32 {
            "Keepalive".to_string()
        } else {
            format!("{what}, counter {n}")
        };
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn vxlan(d: &mut Dis, r: R) -> Option<()> {
    let vni = r.u24(4)?;
    d.layer(Proto::Vxlan, r, 8, || format!("Virtual network {vni}"));
    d.t.u("vxlan.vni", r, 4, 3, vni, || format!("Network ID: {vni}"));
    d.t.close();
    super::ethernet(d, r.from(8))
}

fn smb(d: &mut Dis, r: R, p: Proto) -> Option<()> {
    let b = r.from(4);
    if p == Proto::Smb2 && b.b.first() == Some(&0xfe) {
        // several commands can travel together, each pointing to the next
        let mut infos = Vec::new();
        let mut at = 0;
        loop {
            let m = b.from(at);
            if smb_command(d, m, p).is_none() {
                return if infos.is_empty() { None } else { Some(()) };
            }
            infos.push(d.o.info.clone());
            d.info(infos.join(", "));
            match m.u32le(20).map(|n| n as usize) {
                Some(n) if n >= 64 && at + n < b.len() => at += n,
                _ => return Some(()),
            }
        }
    }
    if p == Proto::Smb2 && b.b.first() == Some(&0xfd) {
        d.layer(p, r, r.len(), || "SMB3, encrypted".to_string());
        d.t.close();
        d.info("Encrypted SMB3 message");
        return Some(());
    }
    smb_command(d, b, p)
}

fn smb_command(d: &mut Dis, b: R, p: Proto) -> Option<()> {
    let (cmd, resp, status) = if p == Proto::Smb2 {
        (b.u16le(12)?, b.u8(16)? & 1 == 1, b.u32le(8)?)
    } else {
        (u16::from(b.u8(4)?), b.u8(9)? & 0x80 != 0, b.u32le(5)?)
    };
    let name = match (p, cmd) {
        (Proto::Smb2, 0) => "Negotiate",
        (Proto::Smb2, 1) => "Session setup (login)",
        (Proto::Smb2, 2) => "Logoff",
        (Proto::Smb2, 3) => "Connect to share",
        (Proto::Smb2, 4) => "Disconnect from share",
        (Proto::Smb2, 5) => "Open file",
        (Proto::Smb2, 6) => "Close file",
        (Proto::Smb2, 8) => "Read",
        (Proto::Smb2, 7) => "Flush",
        (Proto::Smb2, 9) => "Write",
        (Proto::Smb2, 10) => "Lock",
        (Proto::Smb2, 12) => "Cancel",
        (Proto::Smb2, 15) => "Watch directory",
        (Proto::Smb2, 18) => "Lease change",
        (Proto::Smb2, 11) => "Control",
        (Proto::Smb2, 13) => "Echo",
        (Proto::Smb2, 14) => "List directory",
        (Proto::Smb2, 16) => "Get info",
        (Proto::Smb2, 17) => "Set info",
        (Proto::Smb, 0x72) => "Negotiate",
        (Proto::Smb, 0x73) => "Session setup (login)",
        (Proto::Smb, 0x75) => "Connect to share",
        (Proto::Smb, 0x32) => "Transaction",
        _ => "Command",
    };
    d.layer(p, b, b.len(), || format!("{}, {name}", p.label()));
    let field = if p == Proto::Smb2 {
        "smb2.cmd"
    } else {
        "smb.cmd"
    };
    d.t.u(
        field,
        b,
        if p == Proto::Smb2 { 12 } else { 4 },
        1,
        cmd,
        || format!("Command: {name} ({cmd})"),
    );
    let mut info = format!("{name} {}", if resp { "answer" } else { "request" });
    if resp {
        let text = match status {
            0 => "success",
            0xc000_006d => "login failed",
            0xc000_0022 => "access denied",
            0xc000_0016 => "more steps needed",
            0xc000_0034 => "file not found",
            _ => "error",
        };
        d.t.u("smb2.nt_status", b, 8, 4, status, || {
            format!("Status: {text} (0x{status:08x})")
        });
        if !matches!(status, 0 | 0xc000_0016) {
            info = format!("{info}: {text}");
        }
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn tftp(d: &mut Dis, r: R) -> Option<()> {
    let op = r.u16(0)?;
    let what = match op {
        1 => "Read",
        2 => "Write",
        3 => "Data",
        4 => "Acknowledgment",
        5 => "Error",
        _ => return None,
    };
    d.layer(Proto::Tftp, r, r.len(), || format!("TFTP, {what}"));
    d.t.u("tftp.opcode", r, 0, 2, op, || {
        format!("Operation: {what} ({op})")
    });
    let mut info = what.to_string();
    if op < 3 {
        let name = printable(r.from(2).b.split(|c| *c == 0).next()?);
        d.t.s("tftp.source_file", r, 2, name.len(), &name, "File");
        info = format!("{what} {name}");
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn syslog(d: &mut Dis, r: R) -> Option<()> {
    if !is_text(r.b) || r.u8(0)? != b'<' {
        return None;
    }
    let text = printable(r.b);
    let (pri, msg) = text[1..].split_once('>')?;
    let pri: u8 = pri.parse().ok()?;
    let level = [
        "emergency",
        "alert",
        "critical",
        "error",
        "warning",
        "notice",
        "info",
        "debug",
    ][usize::from(pri & 7)];
    d.layer(Proto::Syslog, r, r.len(), || format!("Syslog, {level}"));
    d.t.u("syslog.level", r, 1, 1, pri & 7, || {
        format!("Level: {level}")
    });
    d.t.s("syslog.msg", r, 0, r.len(), msg, "Message");
    d.t.close();
    d.info(format!("{level}: {}", clip(msg, 160)));
    Some(())
}

fn mqtt(d: &mut Dis, r: R) -> Option<()> {
    let mut infos = Vec::new();
    let mut at = 0;
    while at < r.len() {
        // the length grows by seven bits per byte
        let (mut len, mut i) = (0usize, at + 1);
        loop {
            let b = r.u8(i)?;
            len |= usize::from(b & 0x7f) << (7 * (i - at - 1));
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
            if i > at + 4 {
                return None;
            }
        }
        let end = i + len;
        if let Err(e) = mqtt_message(d, r.upto(at, end - at), i - at) {
            if infos.is_empty() {
                return None;
            }
            infos.push(e.to_string());
            break;
        }
        infos.push(d.o.info.clone());
        at = end;
    }
    let text = infos.join(", ");
    d.info(text);
    Some(())
}

fn mqtt_message(d: &mut Dis, r: R, at: usize) -> Result<(), &'static str> {
    mqtt_fields(d, r, at).ok_or("cut message")
}

fn mqtt_fields(d: &mut Dis, r: R, at: usize) -> Option<()> {
    let t = r.u8(0)? >> 4;
    let what = match t {
        1 => "Connect",
        2 => "Connect answer",
        3 => "Publish",
        4 => "Publish acknowledged",
        5 => "Publish received",
        6 => "Publish release",
        7 => "Publish complete",
        8 => "Subscribe",
        9 => "Subscribe answer",
        10 => "Unsubscribe",
        11 => "Unsubscribe answer",
        12 => "Ping",
        13 => "Ping answer",
        14 => "Disconnect",
        15 => "Login",
        _ => return None,
    };
    d.layer(Proto::Mqtt, r, r.len(), || format!("MQTT, {what}"));
    d.t.u("mqtt.msgtype", r, 0, 1, t, || {
        format!("Message: {what} ({t})")
    });
    let mut info = what.to_string();
    let text = |i: usize| -> Option<(String, usize)> {
        let n = usize::from(r.u16(i)?);
        Some((printable(r.get(i + 2, n)?), i + 2 + n))
    };
    let mut parse = || -> Option<()> {
        if t == 1 {
            let (_, i) = text(at)?;
            let flags = r.u8(i + 1)?;
            // version 5 puts a list of properties first
            let props = if r.u8(i)? == 5 {
                1 + usize::from(r.u8(i + 4)?)
            } else {
                0
            };
            let (id, _) = text(i + 4 + props)?;
            d.t.s(
                "mqtt.clientid",
                r,
                i + 4 + props,
                id.len() + 2,
                &id,
                "Client",
            );
            info = format!("{what} from {id}");
            if flags & 0x40 != 0 {
                d.o.events.push(Ev::Cred {
                    proto: Proto::Mqtt,
                    user: String::new(),
                    secret: true,
                });
            }
        } else if t == 3 {
            let (topic, _) = text(at)?;
            d.t.s("mqtt.topic", r, at, topic.len() + 2, &topic, "Topic");
            info = format!("{what} to {topic}");
        } else if matches!(t, 8 | 10) {
            let mut i = at + 2;
            let mut list = Vec::new();
            while let Some((topic, next)) = text(i) {
                d.t.s("mqtt.topic", r, i, next - i, &topic, "Topic");
                list.push(topic);
                i = next + usize::from(t == 8);
            }
            info = format!("{what} {}", list.join(", "));
        }
        Some(())
    };
    let ok = parse();
    d.t.close();
    d.info(info);
    ok
}

fn mysql(d: &mut Dis, r: R, server: bool) -> Option<()> {
    let (len, seq) = (r.u32le(0)? & 0x00ff_ffff, r.u8(3)?);
    if len as usize + 4 > r.len() + 65_536 {
        return None;
    }
    let mut info = "Data".to_string();
    d.layer(Proto::Mysql, r, r.len(), || "MySQL".to_string());
    if server && seq == 0 && r.u8(4)? == 10 {
        let v = printable(r.from(5).b.split(|c| *c == 0).next()?);
        d.t.s("mysql.version", r, 5, v.len(), &v, "Server version");
        info = format!("Server greeting, version {v}");
    } else if !server && seq == 0 && r.u8(4)? == 3 {
        let q = printable(r.from(5).b);
        d.t.s("mysql.query", r, 5, q.len(), &q, "Query");
        info = format!("Query: {}", clip(&q, 160));
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn postgres(d: &mut Dis, r: R, client: bool) -> Option<()> {
    let mut info = "Data".to_string();
    d.layer(Proto::Postgres, r, r.len(), || "PostgreSQL".to_string());
    if client && r.u32(4) == Some(0x0003_0000) {
        let text = r
            .from(8)
            .b
            .split(|c| *c == 0)
            .map(printable)
            .collect::<Vec<_>>();
        info = format!("Login: {}", clip(&text.join(" "), 120));
        d.t.s(
            "pgsql.startup",
            r,
            8,
            r.len() - 8,
            &text.join(" "),
            "Startup",
        );
    } else if client && r.u8(0)? == b'Q' {
        let q = printable(r.from(5).b.strip_suffix(&[0]).unwrap_or(r.from(5).b));
        d.t.s("pgsql.query", r, 5, q.len(), &q, "Query");
        info = format!("Query: {}", clip(&q, 160));
    }
    d.t.close();
    d.info(info);
    Some(())
}

fn ldap(d: &mut Dis, r: R) -> Option<()> {
    let (0x30, at, _) = ber(r, 0)? else {
        return None;
    };
    let (2, v, n) = ber(r, at)? else { return None };
    let (op, body, _) = ber(r, v + n)?;
    let what = match op {
        0x60 => "Bind (login)",
        0x61 => "Bind answer",
        0x42 => "Unbind",
        0x63 => "Search",
        0x64 => "Search entry",
        0x65 => "Search done",
        0x66 => "Modify",
        0x77 => "Extended request",
        0x78 => "Extended answer",
        _ => "Message",
    };
    d.layer(Proto::Ldap, r, r.len(), || format!("LDAP, {what}"));
    d.t.u("ldap.protocolop", r, v + n, 1, op & 0x1f, || {
        format!("Operation: {what}")
    });
    let mut info = what.to_string();
    if op == 0x60 {
        let (_, a, l) = ber(r, body)?;
        let (_, b, m) = ber(r, a + l)?;
        let user = printable(r.get(b, m)?);
        d.t.s("ldap.name", r, b, m, &user, "User");
        info = format!("{what} as {user}");
        // context tag 0 is a simple bind: the password follows as is
        if let Some((0x80, _, p)) = ber(r, b + m)
            && p > 0
        {
            d.o.events.push(Ev::Cred {
                proto: Proto::Ldap,
                user,
                secret: true,
            });
        }
    }
    d.t.close();
    d.info(info);
    Some(())
}

/// Protocols where the interesting part is a type byte or a short banner
fn simple(d: &mut Dis, r: R, p: Proto) -> Option<()> {
    let info = match p {
        Proto::Kerberos => {
            let at = if d.o.l4 == Some(Proto::Tcp) { 4 } else { 0 };
            match r.u8(at)? {
                0x6a => "Login request (AS-REQ)",
                0x6b => "Login answer (AS-REP)",
                0x6c => "Service ticket request (TGS-REQ)",
                0x6d => "Service ticket answer (TGS-REP)",
                0x7e => "Error",
                _ => return None,
            }
            .to_string()
        }
        Proto::Rdp => {
            if r.u8(0)? != 3 {
                return None;
            }
            let text = printable(r.b);
            match text.find("mstshash=") {
                Some(i) => format!(
                    "Connection request, user {}",
                    text[i + 9..].split('.').next().unwrap_or("")
                ),
                None if r.u8(5)? == 0xe0 => "Connection request".to_string(),
                None if r.u8(5)? == 0xd0 => "Connection confirm".to_string(),
                None => "Data".to_string(),
            }
        }
        Proto::Vnc => clip(&printable(r.b), 40),
        Proto::Modbus => {
            let f = r.u8(7)?;
            let what = match f & 0x7f {
                1 => "Read coils",
                2 => "Read inputs",
                3 => "Read holding registers",
                4 => "Read input registers",
                5 => "Write coil",
                6 => "Write register",
                15 => "Write coils",
                16 => "Write registers",
                _ => "Function",
            };
            format!(
                "{what} (unit {}){}",
                r.u8(6)?,
                if f & 0x80 != 0 { ", error" } else { "" }
            )
        }
        Proto::Bittorrent => {
            if r.b.starts_with(b"\x13BitTorrent") {
                format!("Handshake, torrent {}", hex_plain(r.get(28, 20)?))
            } else {
                "Data".to_string()
            }
        }
        Proto::Radius => match r.u8(0)? {
            1 => "Access request",
            2 => "Access accepted",
            3 => "Access rejected",
            4 => "Accounting request",
            5 => "Accounting answer",
            11 => "Access challenge",
            _ => return None,
        }
        .to_string(),
        Proto::Openvpn => match r.u8(0)? >> 3 {
            1 | 7 => "Client reset",
            2 | 8 => "Server reset",
            3 => "Soft reset",
            4 => "Control",
            5 => "Acknowledgment",
            6 | 9 => "Encrypted data",
            _ => return None,
        }
        .to_string(),
        Proto::Rtp => format!("Payload type {}, sequence {}", r.u8(1)? & 0x7f, r.u16(2)?),
        _ => format!("{} bytes", r.len()),
    };
    d.layer(p, r, r.len(), || format!("{} ({})", p.label(), p.desc()));
    d.t.text(r, 0, r.len(), || info.clone());
    d.t.text(r, 0, r.len(), || hex_short(r.b, 32));
    d.t.close();
    d.info(info);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64() {
        assert_eq!(base64("dXNlcjpwYXNz"), b"user:pass");
        assert_eq!(base64("YQ=="), b"a");
    }

    #[test]
    fn test_guess_prefers_content_over_the_port() {
        // TLS on port 80 and HTTP on port 443 are both named after what they carry
        assert_eq!(
            guess_tcp(&[22, 3, 1, 1, 0], 5000, 80, None),
            Some(Proto::Tls)
        );
        assert_eq!(
            guess_tcp(b"GET / HTTP/1.1\r\n", 5000, 443, None),
            Some(Proto::Http)
        );
        assert_eq!(guess_tcp(b"SSH-2.0-x", 5000, 2222, None), Some(Proto::Ssh));
        assert_eq!(guess_tcp(b"whatever", 5000, 4242, None), None);
        assert_eq!(guess_udp(&[0; 30], 40000, 53, None), Some(Proto::Dns));
    }

    #[test]
    fn test_incomplete_messages() {
        assert!(incomplete(Proto::Http, b"GET / HTTP/1.1\r\nHost: a"));
        assert!(!incomplete(Proto::Http, b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!incomplete(Proto::Http, b"rest of a body"));
    }
}
