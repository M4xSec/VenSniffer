//! TLS records and handshakes, certificates, JA3 / JA3S / JA4 fingerprints

use std::fmt::Write;

use md5::Digest;

use crate::packets::dissect::{Dis, Ev, group};
use crate::packets::proto::Proto;
use crate::packets::tree::{Mood, R, Val, hex, hex_plain, printable};

/// What the list says about records nobody without the keys can read
const ENCRYPTED: &str = "Encrypted data";

/// Main facts of an X.509 certificate
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    /// Validity, Unix seconds
    pub from: i64,
    pub to: i64,
    pub serial: String,
}

impl Cert {
    pub fn self_signed(&self) -> bool {
        !self.subject.is_empty() && self.subject == self.issuer
    }
}

pub fn version_name(v: u16) -> &'static str {
    match v {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        0xfeff => "DTLS 1.0",
        0xfefd => "DTLS 1.2",
        0xfefc => "DTLS 1.3",
        v if is_grease(v) => "GREASE",
        _ => "unknown version",
    }
}

pub fn suite_name(s: u16) -> String {
    match s {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0xc02b => "ECDHE_ECDSA_AES_128_GCM_SHA256",
        0xc02c => "ECDHE_ECDSA_AES_256_GCM_SHA384",
        0xc02f => "ECDHE_RSA_AES_128_GCM_SHA256",
        0xc030 => "ECDHE_RSA_AES_256_GCM_SHA384",
        0xcca8 => "ECDHE_RSA_CHACHA20_POLY1305",
        0xcca9 => "ECDHE_ECDSA_CHACHA20_POLY1305",
        0xccaa => "DHE_RSA_CHACHA20_POLY1305",
        0xccab => "PSK_CHACHA20_POLY1305",
        0xccac => "ECDHE_PSK_CHACHA20_POLY1305",
        0xccad => "DHE_PSK_CHACHA20_POLY1305",
        0xccae => "RSA_PSK_CHACHA20_POLY1305",
        0xc009 => "ECDHE_ECDSA_AES_128_CBC_SHA",
        0xc00a => "ECDHE_ECDSA_AES_256_CBC_SHA",
        0xc013 => "ECDHE_RSA_AES_128_CBC_SHA",
        0xc014 => "ECDHE_RSA_AES_256_CBC_SHA",
        0xc023 => "ECDHE_ECDSA_AES_128_CBC_SHA256",
        0xc027 => "ECDHE_RSA_AES_128_CBC_SHA256",
        0xc028 => "ECDHE_RSA_AES_256_CBC_SHA384",
        0x009c => "RSA_AES_128_GCM_SHA256",
        0x009d => "RSA_AES_256_GCM_SHA384",
        0x009e => "DHE_RSA_AES_128_GCM_SHA256",
        0x009f => "DHE_RSA_AES_256_GCM_SHA384",
        0x002f => "RSA_AES_128_CBC_SHA",
        0x0035 => "RSA_AES_256_CBC_SHA",
        0x003c => "RSA_AES_128_CBC_SHA256",
        0x003d => "RSA_AES_256_CBC_SHA256",
        0x0033 => "DHE_RSA_AES_128_CBC_SHA",
        0x0039 => "DHE_RSA_AES_256_CBC_SHA",
        0x0004 => "RSA_RC4_128_MD5",
        0x0005 => "RSA_RC4_128_SHA",
        0x000a => "RSA_3DES_EDE_CBC_SHA",
        0xc012 => "ECDHE_RSA_3DES_EDE_CBC_SHA",
        0x00ff => "renegotiation info (SCSV)",
        0x5600 => "fallback (SCSV)",
        s if is_grease(s) => "GREASE",
        _ => return format!("0x{s:04x}"),
    }
    .to_string()
}

/// Suites with known practical weaknesses
pub fn weak_suite(s: u16) -> bool {
    matches!(
        s,
        0x0000..=0x001b | 0xc007 | 0xc008 | 0xc011 | 0xc012 | 0x0060..=0x0066
    )
}

fn ext_name(e: u16) -> &'static str {
    match e {
        0 => "server_name",
        1 => "max_fragment_length",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        14 => "use_srtp",
        15 => "heartbeat",
        16 => "alpn",
        17 => "status_request_v2",
        18 => "signed_certificate_timestamp",
        21 => "padding",
        22 => "encrypt_then_mac",
        23 => "extended_master_secret",
        27 => "compress_certificate",
        28 => "record_size_limit",
        34 => "delegated_credentials",
        35 => "session_ticket",
        41 => "pre_shared_key",
        42 => "early_data",
        43 => "supported_versions",
        44 => "cookie",
        45 => "psk_key_exchange_modes",
        49 => "post_handshake_auth",
        50 => "signature_algorithms_cert",
        51 => "key_share",
        57 => "quic_transport_parameters",
        0x4469 | 0x44cd => "application_settings",
        0xfe0d => "encrypted_client_hello",
        0xff01 => "renegotiation_info",
        e if is_grease(e) => "GREASE",
        _ => "unknown",
    }
}

fn group_name(g: u16) -> String {
    match g {
        23 => "secp256r1",
        24 => "secp384r1",
        25 => "secp521r1",
        29 => "x25519",
        30 => "x448",
        256 => "ffdhe2048",
        257 => "ffdhe3072",
        0x11eb => "secp256r1 + ML-KEM-768 (post-quantum)",
        0x11ec => "x25519 + ML-KEM-768 (post-quantum)",
        0x6399 => "x25519 + Kyber-768 (post-quantum)",
        g if is_grease(g) => "GREASE",
        _ => return format!("0x{g:04x}"),
    }
    .to_string()
}

pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Length of the TLS record starting at `b`, header included
pub fn record_len(b: &[u8]) -> Option<usize> {
    let h = b.get(..5)?;
    (matches!(h[0], 20..=24) && h[1] == 3 && h[2] <= 4)
        .then(|| 5 + usize::from(u16::from_be_bytes([h[3], h[4]])))
}

pub fn looks_like_tls(b: &[u8]) -> bool {
    b.len() >= 3 && matches!(b[0], 20..=23) && b[1] == 3 && b[2] <= 4 && {
        b.len() < 5 || u16::from_be_bytes([b[3], b[4]]) <= 16_640
    }
}

/// Whether handshake bytes can be a readable message rather than an encrypted one
fn plausible(b: &[u8], sealed: bool) -> bool {
    let Some(h) = b.get(..4) else {
        return !sealed;
    };
    let len = usize::from(h[1]) << 16 | usize::from(h[2]) << 8 | usize::from(h[3]);
    if sealed {
        // TLS 1.3 repeats its hellos in the clear after the dummy change of cipher
        return matches!(h[0], 1 | 2) && b.get(4..6) == Some(&[3, 3]) && len + 4 == b.len();
    }
    match h[0] {
        0 | 14 => len == 0,
        1 | 2 | 4 | 5 | 8 | 11..=13 | 15 | 16 | 20 | 22 | 24 => len > 0 && len <= 0x0002_0000,
        _ => false,
    }
}

/// Where the last complete message of a run of records ends
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Boundary {
    /// Everything before this offset can be shown
    pub done: usize,
    /// The bytes after `done` start a handshake message that continues in later segments
    pub more: bool,
    /// Bytes missing from an encrypted record: they need no keeping, only skipping
    pub skip: usize,
}

/// Walks the records of a segment. `sealed` turns true once the direction is encrypted
pub fn boundary(b: &[u8], sealed: &mut bool) -> Boundary {
    let mut at = 0;
    let mut out = Boundary::default();
    let mut hs: Vec<u8> = Vec::new();
    while at < b.len() {
        let rest = &b[at..];
        let Some(len) = record_len(rest) else {
            let start =
                rest.len() < 5 && matches!(rest[0], 20..=23) && rest.get(1).is_none_or(|v| *v == 3);
            if start {
                out.more = true;
            } else {
                out.done = b.len();
            }
            return out;
        };
        if rest.len() < len {
            if rest[0] == 22 && !*sealed {
                out.more = true;
            } else {
                out.done = b.len();
                out.skip = len - rest.len();
            }
            return out;
        }
        at += len;
        match rest[0] {
            20 => {
                *sealed = true;
                hs.clear();
            }
            22 if !*sealed => {
                hs.extend_from_slice(&rest[5..len]);
                while !hs.is_empty() && plausible(&hs, false) {
                    let Some(l) = hs.get(1..4) else { break };
                    let n =
                        4 + (usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]));
                    if n > hs.len() {
                        break;
                    }
                    hs.drain(..n);
                }
                if !plausible(&hs, false) {
                    hs.clear();
                }
            }
            _ => hs.clear(),
        }
        if hs.is_empty() {
            out.done = at;
        }
    }
    out.more = out.done < b.len();
    out
}

/// Parses every record in a segment. `skip` bytes at the start belong to an earlier record
pub fn tls(d: &mut Dis, r: R, skip: usize) -> Option<()> {
    let mut parts: Vec<String> = Vec::new();
    // handshake message continued in the next record
    let mut hs: Vec<u8> = Vec::new();
    d.layer(Proto::Tls, r, r.len(), || {
        "Transport Layer Security".to_string()
    });
    let mut at = skip.min(r.len());
    if at > 0 {
        d.t.text(r, 0, at, || {
            format!("Rest of an earlier record ({at} bytes)")
        });
        parts.push(ENCRYPTED.to_string());
    }
    while at < r.len() {
        let rest = r.from(at);
        let Some(len) = record_len(rest.b) else {
            if rest.len() >= 5 || !looks_like_tls(rest.b) {
                d.t.text(r, at, rest.len(), || {
                    format!("Encrypted or continued data ({} bytes)", rest.len())
                });
                parts.push(ENCRYPTED.to_string());
            }
            break;
        };
        let body = rest.upto(5, len - 5);
        record(d, rest, body, len, &mut hs, &mut parts);
        at += len;
    }
    d.t.close();
    parts.dedup();
    d.info(if parts.is_empty() {
        "TLS data".to_string()
    } else {
        parts.join(", ")
    });
    Some(())
}

fn record(d: &mut Dis, rec: R, body: R, len: usize, hs: &mut Vec<u8>, parts: &mut Vec<String>) {
    let kind = rec.b[0];
    let v = u16::from_be_bytes([rec.b[1], rec.b[2]]);
    let name = match kind {
        20 => "Change cipher",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application data",
        _ => "Heartbeat",
    };
    let cut = body.len() < len - 5;
    d.t.open("tls.record.content_type", rec, 0, len, || {
        (
            Val::U(u64::from(kind)),
            format!(
                "Record: {name}, {} bytes{}",
                len - 5,
                if cut {
                    " (continues in later packets)"
                } else {
                    ""
                }
            ),
        )
    });
    d.t.u("tls.record.version", rec, 1, 2, v, || {
        format!("Record version: {}", version_name(v))
    });
    d.t.u("tls.record.length", rec, 3, 2, (len - 5) as u64, || {
        format!("Length: {}", len - 5)
    });
    match kind {
        20 => {
            d.c.sealed = true;
            parts.push(name.to_string());
        }
        22 if hs.is_empty() => {
            let used = handshakes(d, body, parts);
            *hs = body.b[used..].to_vec();
        }
        22 => {
            hs.extend_from_slice(body.b);
            let joined = std::mem::take(hs);
            if plausible(&joined, d.c.sealed) {
                let old = d.t.enter("TLS handshake", &joined);
                let used = handshakes(d, R::new(&joined), parts);
                d.t.leave(old);
                *hs = joined[used..].to_vec();
            }
        }
        21 if body.len() == 2 => {
            let (level, code) = (body.b[0], body.b[1]);
            let what = alert_name(code);
            let level = if level == 2 { "fatal" } else { "warning" };
            d.t.u("tls.alert_message.desc", body, 1, 1, code, || {
                format!("Alert: {what} ({level})")
            });
            d.t.mood(if code == 0 { Mood::Plain } else { Mood::Bad });
            parts.push(format!("Alert: {what}"));
            if code != 0 {
                d.o.events.push(Ev::TlsAlert(what.to_string()));
            }
        }
        21 => parts.push("Encrypted alert".to_string()),
        23 => {
            d.t.bytes("tls.app_data", body, 0, body.len(), "Encrypted data");
            parts.push(ENCRYPTED.to_string());
        }
        _ => parts.push(name.to_string()),
    }
    d.t.close();
}

pub fn alert_name(c: u8) -> &'static str {
    match c {
        0 => "close notify",
        10 => "unexpected message",
        20 => "bad record MAC",
        40 => "handshake failure",
        42 => "bad certificate",
        43 => "unsupported certificate",
        44 => "certificate revoked",
        45 => "certificate expired",
        46 => "certificate unknown",
        47 => "illegal parameter",
        48 => "unknown certificate authority",
        49 => "access denied",
        50 => "decode error",
        51 => "decrypt error",
        70 => "protocol version not supported",
        71 => "insufficient security",
        80 => "internal error",
        86 => "inappropriate fallback",
        90 => "user cancelled",
        112 => "unrecognised name",
        116 => "certificate required",
        120 => "no application protocol",
        _ => "unknown alert",
    }
}

/// Shows the messages in `r` and returns how many bytes were complete
fn handshakes(d: &mut Dis, r: R, parts: &mut Vec<String>) -> usize {
    let mut at = 0;
    while at < r.len() {
        // after the key exchange handshake records are encrypted: do not read noise as messages
        if !plausible(&r.b[at..], d.c.sealed) {
            d.t.text(r, at, r.len() - at, || {
                "Encrypted handshake message".to_string()
            });
            parts.push("Encrypted handshake".to_string());
            return r.len();
        }
        let kind = r.b[at];
        let Some(len) = r.u24(at + 1).map(|l| l as usize) else {
            return at;
        };
        let name = match kind {
            0 => "Hello request",
            1 => "Client hello",
            2 => "Server hello",
            4 => "New session ticket",
            5 => "End of early data",
            8 => "Encrypted extensions",
            11 => "Certificate",
            12 => "Server key exchange",
            13 => "Certificate request",
            14 => "Server hello done",
            15 => "Certificate verify",
            16 => "Client key exchange",
            20 => "Finished",
            22 => "Certificate status",
            _ => "Key update",
        };
        let body = r.upto(at + 4, len);
        if body.len() < len {
            d.t.text(r, at, r.len() - at, || {
                format!("{name}, {len} bytes, continues in later packets")
            });
            parts.push(format!("{name} (first part)"));
            return at;
        }
        d.t.open("tls.handshake.type", r.from(at), 0, len + 4, || {
            (Val::U(u64::from(kind)), format!("{name}, {len} bytes"))
        });
        let mut label = name.to_string();
        let depth = d.t.depth();
        match kind {
            1 => {
                if let Some(sni) = client_hello(d, body, 't')
                    && !sni.is_empty()
                {
                    let _ = write!(label, " ({sni})");
                }
            }
            2 => {
                server_hello(d, body);
            }
            11 => {
                if let Some(subject) = certificate(d, body) {
                    let _ = write!(label, " ({subject})");
                }
            }
            _ => {}
        }
        // a broken message can stop halfway into a group
        d.t.set_depth(depth);
        parts.push(label);
        d.t.close();
        at += 4 + len;
    }
    at
}

/// Parses a client hello (without its 4-byte header) and returns the server name.
/// `transport` is the first letter of the JA4: `t` for TCP, `q` for QUIC, `d` for DTLS
#[allow(clippy::too_many_lines)]
pub fn client_hello(d: &mut Dis, r: R, transport: char) -> Option<String> {
    let v = r.u16(0)?;
    d.t.u("tls.handshake.version", r, 0, 2, v, || {
        format!("Legacy version: {}", version_name(v))
    });
    let random: [u8; 32] = r.arr(2)?;
    d.t.bytes("tls.handshake.random", r, 2, 32, "Random");
    let sid = usize::from(r.u8(34)?);
    d.t.bytes("tls.handshake.session_id", r, 35, sid, "Session ID");
    let mut at = 35 + sid;
    if transport == 'd' {
        at += 1 + usize::from(r.u8(at)?);
    }
    let clen = usize::from(r.u16(at)?);
    let suites: Vec<u16> = r
        .get(at + 2, clen)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    d.t.open("", r, at, clen + 2, || {
        (
            Val::None,
            format!("Cipher suites offered ({})", suites.len()),
        )
    });
    for (i, s) in suites.iter().enumerate() {
        d.t.u(
            "tls.handshake.ciphersuite",
            r,
            at + 2 + i * 2,
            2,
            *s,
            || format!("{} (0x{s:04x})", suite_name(*s)),
        );
        if weak_suite(*s) {
            d.t.mood(Mood::Warn);
        }
    }
    d.t.close();
    at += 2 + clen;
    at += 1 + usize::from(r.u8(at)?);
    let (mut sni, mut alpns) = (String::new(), Vec::<Vec<u8>>::new());
    let (mut exts, mut groups, mut points, mut sigs, mut versions) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    if let Some(elen) = r.u16(at) {
        at += 2;
        let end = (at + usize::from(elen)).min(r.len());
        while at + 4 <= end {
            let (e, len) = (r.u16(at)?, usize::from(r.u16(at + 2)?));
            let x = r.sub(at + 4, len)?;
            exts.push(e);
            let g = group(d, r, at, len + 4);
            let mut text = String::new();
            match e {
                0 => {
                    if let Some(n) = x.u16(3).and_then(|l| x.get(5, usize::from(l))) {
                        sni = printable(n);
                        d.t.s(
                            "tls.handshake.extensions_server_name",
                            x,
                            5,
                            n.len(),
                            &sni,
                            "Server name",
                        );
                        text.clone_from(&sni);
                    }
                }
                16 => {
                    let mut i = 2;
                    while let Some(l) = x.u8(i) {
                        let v = x.get(i + 1, usize::from(l))?;
                        let s = printable(v);
                        d.t.s(
                            "tls.handshake.extensions_alpn_str",
                            x,
                            i,
                            v.len() + 1,
                            &s,
                            "Protocol",
                        );
                        alpns.push(v.to_vec());
                        i += 1 + v.len();
                    }
                    text = alpns
                        .iter()
                        .map(|a| printable(a))
                        .collect::<Vec<_>>()
                        .join(", ");
                }
                43 => {
                    for c in x.b.get(1..).unwrap_or_default().as_chunks::<2>().0 {
                        versions.push(u16::from_be_bytes(*c));
                    }
                    for (i, v) in versions.iter().enumerate() {
                        d.t.u(
                            "tls.handshake.extensions.supported_version",
                            x,
                            1 + i * 2,
                            2,
                            *v,
                            || version_name(*v).to_string(),
                        );
                    }
                    text = versions
                        .iter()
                        .filter(|v| !is_grease(**v))
                        .map(|v| version_name(*v))
                        .collect::<Vec<_>>()
                        .join(", ");
                }
                10 => {
                    for c in x.b.get(2..).unwrap_or_default().as_chunks::<2>().0 {
                        groups.push(u16::from_be_bytes(*c));
                    }
                    for (i, g) in groups.iter().enumerate() {
                        d.t.u(
                            "tls.handshake.extensions_supported_group",
                            x,
                            2 + i * 2,
                            2,
                            *g,
                            || group_name(*g),
                        );
                    }
                }
                11 => points.extend_from_slice(x.b.get(1..).unwrap_or_default()),
                13 => {
                    for c in x.b.get(2..).unwrap_or_default().as_chunks::<2>().0 {
                        sigs.push(u16::from_be_bytes(*c));
                    }
                }
                51 => {
                    let mut i = 2;
                    while let (Some(g), Some(l)) = (x.u16(i), x.u16(i + 2)) {
                        d.t.u(
                            "tls.handshake.extensions_key_share_group",
                            x,
                            i,
                            usize::from(l) + 4,
                            g,
                            || format!("Key share: {}, {l} bytes", group_name(g)),
                        );
                        i += 4 + usize::from(l);
                    }
                }
                0xfe0d => "hides the real server name".clone_into(&mut text),
                _ => {}
            }
            d.t.relabel(g, || {
                let sep = if text.is_empty() { "" } else { ": " };
                format!("Extension {} ({e}), {len} bytes{sep}{text}", ext_name(e))
            });
            d.t.close();
            at += 4 + len;
        }
    }
    let ja3 = ja3(v, &suites, &exts, &groups, &points);
    let ja4 = ja4(
        transport,
        v,
        &versions,
        &suites,
        &exts,
        &sigs,
        !sni.is_empty(),
        alpns.first(),
    );
    d.t.s("tls.handshake.ja3", r, 0, 0, &ja3, "JA3 fingerprint");
    d.t.mood(Mood::Derived);
    d.t.s("tls.handshake.ja4", r, 0, 0, &ja4, "JA4 fingerprint");
    d.t.mood(Mood::Derived);
    let best = versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(v);
    d.o.events.push(Ev::TlsClient {
        sni: sni.clone(),
        alpn: alpns
            .iter()
            .map(|a| printable(a))
            .collect::<Vec<_>>()
            .join(","),
        version: version_name(best).to_string(),
        ja3,
        ja4,
        random,
    });
    Some(sni)
}

fn dash_list(v: &[u16]) -> String {
    v.iter()
        .filter(|x| !is_grease(**x))
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

/// JA3: MD5 of `version,ciphers,extensions,groups,point formats`
fn ja3(v: u16, suites: &[u16], exts: &[u16], groups: &[u16], points: &[u8]) -> String {
    let points: Vec<String> = points.iter().map(ToString::to_string).collect();
    let text = format!(
        "{v},{},{},{},{}",
        dash_list(suites),
        dash_list(exts),
        dash_list(groups),
        points.join("-")
    );
    hex_plain(&md5::Md5::digest(text.as_bytes()))
}

fn sha12(text: &str) -> String {
    hex_plain(&sha2::Sha256::digest(text.as_bytes()))[..12].to_string()
}

fn hex_list(v: &[u16]) -> String {
    v.iter()
        .map(|x| format!("{x:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// JA4 as specified by `FoxIO` (the TLS client part, BSD licensed)
#[allow(clippy::too_many_arguments)]
fn ja4(
    transport: char,
    legacy: u16,
    versions: &[u16],
    suites: &[u16],
    exts: &[u16],
    sigs: &[u16],
    sni: bool,
    alpn: Option<&Vec<u8>>,
) -> String {
    let clean = |v: &[u16]| -> Vec<u16> { v.iter().copied().filter(|x| !is_grease(*x)).collect() };
    let version = match clean(versions).into_iter().max().unwrap_or(legacy) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let mut suites = clean(suites);
    let exts = clean(exts);
    let alpn = match alpn.map(Vec::as_slice) {
        None | Some([]) => "00".to_string(),
        Some(a) => {
            let (first, last) = (a[0], a[a.len() - 1]);
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", char::from(first), char::from(last))
            } else {
                let h = hex_plain(a);
                format!("{}{}", &h[..1], &h[h.len() - 1..])
            }
        }
    };
    let a = format!(
        "{transport}{version}{}{:02}{:02}{alpn}",
        if sni { 'd' } else { 'i' },
        suites.len().min(99),
        exts.len().min(99)
    );
    suites.sort_unstable();
    let b = if suites.is_empty() {
        "0".repeat(12)
    } else {
        sha12(&hex_list(&suites))
    };
    let mut rest: Vec<u16> = exts.into_iter().filter(|e| !matches!(e, 0 | 16)).collect();
    rest.sort_unstable();
    let sigs = clean(sigs);
    let c = if rest.is_empty() {
        "0".repeat(12)
    } else if sigs.is_empty() {
        sha12(&hex_list(&rest))
    } else {
        sha12(&format!("{}_{}", hex_list(&rest), hex_list(&sigs)))
    };
    format!("{a}_{b}_{c}")
}

pub fn server_hello(d: &mut Dis, r: R) -> Option<()> {
    let v = r.u16(0)?;
    let random: [u8; 32] = r.arr(2)?;
    d.t.u("tls.handshake.version", r, 0, 2, v, || {
        format!("Legacy version: {}", version_name(v))
    });
    d.t.bytes("tls.handshake.random", r, 2, 32, "Random");
    let sid = usize::from(r.u8(34)?);
    let mut at = 35 + sid;
    let suite = r.u16(at)?;
    d.t.u("tls.handshake.ciphersuite", r, at, 2, suite, || {
        format!("Cipher suite chosen: {} (0x{suite:04x})", suite_name(suite))
    });
    if weak_suite(suite) {
        d.t.mood(Mood::Bad);
    }
    at += 3;
    let mut exts = Vec::new();
    let mut real = v;
    if let Some(elen) = r.u16(at) {
        at += 2;
        let end = (at + usize::from(elen)).min(r.len());
        while at + 4 <= end {
            let (e, len) = (r.u16(at)?, usize::from(r.u16(at + 2)?));
            let x = r.sub(at + 4, len)?;
            exts.push(e);
            if e == 43 {
                real = x.u16(0)?;
            }
            let extra = match e {
                43 => format!(": {}", version_name(real)),
                51 => format!(": {}", group_name(x.u16(0)?)),
                16 => format!(": {}", printable(x.b.get(3..).unwrap_or_default())),
                _ => String::new(),
            };
            d.t.text(r, at, len + 4, || {
                format!("Extension {} ({e}), {len} bytes{extra}", ext_name(e))
            });
            at += 4 + len;
        }
    }
    let list: Vec<String> = exts.iter().map(ToString::to_string).collect();
    let ja3s = hex_plain(&md5::Md5::digest(
        format!("{v},{suite},{}", list.join("-")).as_bytes(),
    ));
    d.t.s("tls.handshake.ja3s", r, 0, 0, &ja3s, "JA3S fingerprint");
    d.t.mood(Mood::Derived);
    d.t.s("tls.version", r, 0, 0, version_name(real), "Version agreed");
    d.t.mood(if real < 0x0303 {
        Mood::Bad
    } else {
        Mood::Derived
    });
    d.o.events.push(Ev::TlsServer {
        version: version_name(real).to_string(),
        cipher: suite_name(suite),
        suite,
        ja3s,
        random,
    });
    Some(())
}

/// Certificate message up to TLS 1.2 (later versions encrypt it)
fn certificate(d: &mut Dis, r: R) -> Option<String> {
    let total = r.u24(0)? as usize;
    let mut at = 3;
    let mut first = None;
    while at + 3 <= (3 + total).min(r.len()) {
        let len = r.u24(at)? as usize;
        let c = r.sub(at + 3, len)?;
        let g = group(d, r, at, len + 3);
        if let Some(cert) = parse_cert(c.b) {
            d.t.s("x509.subject", c, 0, len, &cert.subject, "Subject");
            d.t.s("x509.issuer", c, 0, len, &cert.issuer, "Issuer");
            d.t.s("x509.serial", c, 0, len, &cert.serial, "Serial number");
            for n in &cert.names {
                d.t.s("x509.dns_name", c, 0, len, n, "Valid for");
            }
            let (from, to) = (date(cert.from), date(cert.to));
            d.t.s("x509.not_before", c, 0, len, &from, "Valid from");
            d.t.s("x509.not_after", c, 0, len, &to, "Valid until");
            d.t.s(
                "x509.sha256",
                c,
                0,
                len,
                &hex(&sha2::Sha256::digest(c.b)),
                "SHA-256",
            );
            d.t.mood(Mood::Derived);
            d.t.relabel(g, || format!("Certificate: {}, {len} bytes", cert.subject));
            if first.is_none() {
                first = Some(cert.subject.clone());
                d.o.events.push(Ev::TlsCert(cert));
            }
        } else {
            d.t.relabel(g, || format!("Certificate, {len} bytes"));
        }
        d.t.close();
        at += 3 + len;
    }
    first
}

pub fn date(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

/// One DER element: tag, content, rest
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l = *b.get(1)?;
    let (len, at) = if l < 0x80 {
        (usize::from(l), 2)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |a, x| (a << 8) | usize::from(*x));
        (len, 2 + n)
    };
    Some((tag, b.get(at..at.checked_add(len)?)?, &b[at + len..]))
}

pub fn parse_cert(b: &[u8]) -> Option<Cert> {
    let (_, cert, _) = der(b)?;
    let (_, tbs, _) = der(cert)?;
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = der(rest)?.2;
    }
    let (_, serial, rest) = der(rest)?;
    let (_, _, rest) = der(rest)?;
    let (_, issuer, rest) = der(rest)?;
    let (_, validity, rest) = der(rest)?;
    let (_, subject, rest) = der(rest)?;
    let (_, _, mut rest) = der(rest)?;
    let (t1, from, v2) = der(validity)?;
    let (t2, to, _) = der(v2)?;
    let mut names = Vec::new();
    while let Some((tag, body, next)) = der(rest) {
        if tag == 0xa3 {
            let (_, mut list, _) = der(body)?;
            while let Some((_, ext, next)) = der(list) {
                list = next;
                let Some((6, oid, mut v)) = der(ext) else {
                    continue;
                };
                if oid != [0x55, 0x1d, 0x11] {
                    continue;
                }
                if v.first() == Some(&1) {
                    v = der(v)?.2;
                }
                let (_, octets, _) = der(v)?;
                let (_, mut alt, _) = der(octets)?;
                while let Some((tag, n, next)) = der(alt) {
                    alt = next;
                    if tag == 0x82 {
                        names.push(printable(n));
                    }
                }
            }
        }
        rest = next;
    }
    Some(Cert {
        subject: dn(subject),
        issuer: dn(issuer),
        names,
        from: asn1_time(t1, from)?,
        to: asn1_time(t2, to)?,
        serial: hex(serial),
    })
}

/// Common name, falling back to the organisation
fn dn(mut b: &[u8]) -> String {
    let (mut cn, mut org) = (String::new(), String::new());
    while let Some((_, set, next)) = der(b) {
        b = next;
        let Some((_, seq, _)) = der(set) else {
            continue;
        };
        let Some((6, oid, v)) = der(seq) else {
            continue;
        };
        let Some((_, text, _)) = der(v) else { continue };
        match oid {
            [0x55, 4, 3] => cn = printable(text),
            [0x55, 4, 10] => org = printable(text),
            _ => {}
        }
    }
    match (cn.is_empty(), org.is_empty()) {
        (false, false) => format!("{cn} ({org})"),
        (false, true) => cn,
        _ => org,
    }
}

fn asn1_time(tag: u8, b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?;
    let n = |a: usize, l: usize| s.get(a..a + l)?.parse::<i16>().ok();
    let (year, at) = if tag == 0x17 {
        let y = n(0, 2)?;
        (if y < 50 { 2000 + y } else { 1900 + y }, 2)
    } else {
        (n(0, 4)?, 4)
    };
    let dt = jiff::civil::DateTime::new(
        year,
        n(at, 2)? as i8,
        n(at + 2, 2)? as i8,
        n(at + 4, 2)? as i8,
        n(at + 6, 2)? as i8,
        n(at + 8, 2).unwrap_or(0) as i8,
        0,
    )
    .ok()?;
    Some(
        dt.to_zoned(jiff::tz::TimeZone::UTC)
            .ok()?
            .timestamp()
            .as_second(),
    )
}

/// DTLS record header and the hello messages
pub fn dtls(d: &mut Dis, r: R) -> Option<()> {
    let (kind, v, len) = (r.u8(0)?, r.u16(1)?, usize::from(r.u16(11)?));
    d.layer(Proto::Dtls, r, r.len(), || {
        "Datagram Transport Layer Security".to_string()
    });
    d.t.u("dtls.record.content_type", r, 0, 1, kind, || {
        format!("Content type: {kind}")
    });
    d.t.u("dtls.record.version", r, 1, 2, v, || {
        format!("Version: {}", version_name(v))
    });
    let body = r.upto(13, len);
    let mut info = match kind {
        20 => "Change cipher".to_string(),
        21 => "Alert".to_string(),
        22 => "Handshake".to_string(),
        _ => "Application data".to_string(),
    };
    if kind == 22 && body.len() > 12 {
        let hs = body.from(12);
        match body.u8(0)? {
            1 => {
                info = "Client hello".to_string();
                if let Some(sni) = client_hello(d, hs, 'd').filter(|s| !s.is_empty()) {
                    info = format!("Client hello ({sni})");
                }
            }
            2 => {
                info = "Server hello".to_string();
                server_hello(d, hs);
            }
            3 => info = "Hello verify request".to_string(),
            _ => {}
        }
    }
    d.t.close();
    d.info(info);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ja4_matches_the_official_example() {
        // values from technical_details/JA4.md
        let suites = [
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let exts = [
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
            0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let sigs = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let h2 = b"h2".to_vec();
        assert_eq!(
            ja4(
                't',
                0x0303,
                &[0x2a2a, 0x0304, 0x0303],
                &suites,
                &exts,
                &sigs,
                true,
                Some(&h2)
            ),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
        // no signature algorithms
        assert!(
            ja4('t', 0x0303, &[0x0304], &suites, &exts, &[], true, Some(&h2))
                .ends_with("_6d807ffa2a79")
        );
        assert_eq!(
            ja4('q', 0x0303, &[], &[], &[], &[], false, None),
            "q12i000000_000000000000_000000000000"
        );
    }

    #[test]
    fn test_ja4_alpn_edge_cases_from_the_specification() {
        let f = |a: &[u8]| {
            ja4('t', 0x0303, &[], &[], &[], &[], false, Some(&a.to_vec()))[8..10].to_string()
        };
        assert_eq!(f(b"http/1.1"), "h1");
        assert_eq!(f(&[0xab]), "ab");
        assert_eq!(f(&[0x20]), "20");
        assert_eq!(f(&[0xab, 0xcd]), "ad");
        assert_eq!(f(&[0x30, 0x31, 0xab, 0xcd]), "3d");
        assert_eq!(f(b""), "00");
    }

    #[test]
    fn test_grease() {
        for v in [0x0a0a, 0x1a1a, 0xfafa] {
            assert!(is_grease(v));
        }
        for v in [0x0a1a, 0x1301, 0xc02b] {
            assert!(!is_grease(v));
        }
    }

    #[test]
    fn test_boundary() {
        let rec = |kind: u8, body: &[u8]| {
            let mut v = vec![kind, 3, 3];
            v.extend((body.len() as u16).to_be_bytes());
            v.extend(body);
            v
        };
        let walk = |b: &[u8]| {
            let mut sealed = false;
            let x = boundary(b, &mut sealed);
            (x.done, x.more, x.skip, sealed)
        };
        let hello = [1u8, 0, 0, 6, 3, 3, 0, 0, 0, 0];
        let one = rec(22, &hello);
        assert_eq!(walk(&one), (15, false, 0, false));
        assert_eq!(walk(&one[..9]), (0, true, 0, false));
        assert_eq!(walk(&one[..2]), (0, true, 0, false));
        // one message over two records
        let mut two = rec(22, &hello[..4]);
        assert_eq!(walk(&two), (0, true, 0, false));
        two.extend(rec(22, &hello[4..]));
        assert_eq!(walk(&two), (two.len(), false, 0, false));
        // after the change of cipher the zeros of a nonce are not a message
        let mut end = rec(20, &[1]);
        end.extend(rec(22, &[0; 40]));
        assert_eq!(walk(&end), (end.len(), false, 0, true));
        // a cut data record only has to be skipped
        let data = rec(23, &[9; 100]);
        assert_eq!(walk(&data[..45]), (45, false, 60, false));
    }

    #[test]
    fn test_record_len_refuses_noise() {
        assert_eq!(record_len(&[22, 3, 1, 0, 10, 0]), Some(15));
        assert_eq!(record_len(&[99, 3, 1, 0, 10]), None);
        assert_eq!(record_len(&[22, 3]), None);
    }
}
