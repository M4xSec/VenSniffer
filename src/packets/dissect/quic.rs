//! QUIC long headers. Initial packets are protected with keys anyone can derive (RFC 9001,
//! section 5.2), so the server name inside them is readable without any secret

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::packets::dissect::{Dis, Ev, tls};
use crate::packets::proto::Proto;
use crate::packets::tree::{Mood, R, Val};

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// Drafts 29 to 32
const SALT_D29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
/// Drafts 23 to 28
const SALT_D23: [u8; 20] = [
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65,
    0xbe, 0xf9, 0xf5, 0x02,
];
const V2: u32 = 0x6b33_43cf;

/// QUIC variable-length integer: value and size
pub fn varint(r: R, i: usize) -> Option<(u64, usize)> {
    let b = r.u8(i)?;
    let n = 1usize << (b >> 6);
    let v = r
        .get(i + 1, n - 1)?
        .iter()
        .fold(u64::from(b & 0x3f), |a, x| (a << 8) | u64::from(*x));
    Some((v, n))
}

pub fn looks_like_quic(b: &[u8]) -> bool {
    let r = R::new(b);
    let (Some(first), Some(v)) = (r.u8(0), r.u32(1)) else {
        return false;
    };
    let known = v == 1 || v == V2 || v >> 8 == 0x00ff_0000 || (v == 0 && b.len() < 200);
    first & 0x80 != 0 && (first & 0x40 != 0 || v == 0) && known && r.u8(5).is_some_and(|l| l <= 20)
}

/// HKDF-Expand-Label of TLS 1.3 with an empty context
pub fn expand_label(h: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(full.len() + 4);
    info.extend_from_slice(&u16::try_from(out.len()).ok()?.to_be_bytes());
    info.push(u8::try_from(full.len()).ok()?);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    h.expand(&info, out).ok()
}

struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn initial_keys(version: u32, dcid: &[u8], client: bool) -> Option<Keys> {
    let v2 = version == V2;
    let salt = match version {
        V2 => SALT_V2,
        0xff00_001d..=0xff00_0020 => SALT_D29,
        0xff00_0017..=0xff00_001c => SALT_D23,
        _ => SALT_V1,
    };
    let initial = Hkdf::<Sha256>::new(Some(&salt), dcid);
    let mut secret = [0; 32];
    expand_label(
        &initial,
        if client { "client in" } else { "server in" },
        &mut secret,
    )?;
    let h = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let mut k = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    let p = if v2 { "quicv2" } else { "quic" };
    expand_label(&h, &format!("{p} key"), &mut k.key)?;
    expand_label(&h, &format!("{p} iv"), &mut k.iv)?;
    expand_label(&h, &format!("{p} hp"), &mut k.hp)?;
    Some(k)
}

/// Removes header protection and decrypts. `pkt` runs from the first byte to the end of this
/// packet, `pn_at` is the offset of the packet number
fn open_initial(pkt: &[u8], pn_at: usize, k: &Keys) -> Option<(u64, Vec<u8>)> {
    let sample: [u8; 16] = pkt.get(pn_at + 4..pn_at + 20)?.try_into().ok()?;
    let mut mask = sample.into();
    Aes128::new(&k.hp.into()).encrypt_block(&mut mask);
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let n = usize::from(first & 3) + 1;
    let mut header = pkt[..pn_at + n].to_vec();
    header[0] = first;
    let mut pn = 0u64;
    for i in 0..n {
        header[pn_at + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_at + i]);
    }
    let mut nonce = k.iv;
    for (a, b) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *a ^= b;
    }
    let mut body = pkt[pn_at + n..].to_vec();
    aes_gcm::Aes128Gcm::new(&k.key.into())
        .decrypt_in_place(&nonce.into(), &header, &mut body)
        .ok()?;
    Some((pn, body))
}

/// Joins CRYPTO fragments that cover the stream from its start without a gap
pub fn assemble(parts: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut parts: Vec<&(u64, Vec<u8>)> = parts.iter().collect();
    parts.sort_by_key(|p| p.0);
    let mut out: Vec<u8> = Vec::new();
    for (off, data) in parts {
        let Ok(off) = usize::try_from(*off) else {
            break;
        };
        if off > out.len() || out.len() > 65_536 {
            break;
        }
        if let Some(new) = data.get(out.len() - off..) {
            out.extend_from_slice(new);
        }
    }
    out
}

/// A complete client hello, or `None` while parts are missing
pub fn client_hello(crypto: &[u8]) -> Option<&[u8]> {
    let r = R::new(crypto);
    if r.u8(0)? != 1 {
        return None;
    }
    r.get(0, 4 + r.u24(1)? as usize)
}

pub fn quic(d: &mut Dis, r: R) -> Option<()> {
    let b0 = r.u8(0)?;
    if b0 & 0x80 == 0 {
        d.layer(Proto::Quic, r, r.len(), || "QUIC, short header".to_string());
        d.t.text(r, 1, r.len().saturating_sub(1), || {
            format!("Encrypted payload ({} bytes)", r.len().saturating_sub(1))
        });
        d.t.close();
        d.info("Encrypted data");
        return Some(());
    }
    let mut infos: Vec<String> = Vec::new();
    let mut at = 0;
    // several packets can share one datagram
    while at < r.len() && r.u8(at)? & 0x80 != 0 {
        let p = r.from(at);
        let Some(used) = long_header(d, p, &mut infos) else {
            break;
        };
        at += used;
    }
    if at == 0 {
        d.o.protos.add(Proto::Quic);
        return None;
    }
    infos.dedup();
    d.info(infos.join(", "));
    Some(())
}

fn long_header(d: &mut Dis, r: R, infos: &mut Vec<String>) -> Option<usize> {
    let (b0, version) = (r.u8(0)?, r.u32(1)?);
    let dl = usize::from(r.u8(5)?);
    let dcid = r.get(6, dl)?;
    let sl = usize::from(r.u8(6 + dl)?);
    r.get(7 + dl, sl)?;
    let mut at = 7 + dl + sl;
    let kind = (b0 >> 4) & 3;
    // version 2 shuffles the type numbers
    let kind = if version == V2 { (kind + 3) % 4 } else { kind };
    let name = match (version, kind) {
        (0, _) => "Version negotiation",
        (_, 0) => "Initial",
        (_, 1) => "0-RTT",
        (_, 2) => "Handshake",
        _ => "Retry",
    };
    let initial = version != 0 && kind == 0;
    let mut end = r.len();
    if initial {
        let (tl, n) = varint(r, at)?;
        at += n + usize::try_from(tl).ok()?;
    }
    if version != 0 && kind != 3 {
        let (len, n) = varint(r, at)?;
        at += n;
        end = at.checked_add(usize::try_from(len).ok()?)?;
    }
    d.layer(Proto::Quic, r, end, || {
        format!(
            "QUIC {name}, version {}",
            match version {
                0 => "negotiation".to_string(),
                1 => "1".to_string(),
                V2 => "2".to_string(),
                v => format!("0x{v:08x}"),
            }
        )
    });
    d.t.u("quic.version", r, 1, 4, version, || {
        format!("Version: 0x{version:08x}")
    });
    d.t.u("quic.long.packet_type", r, 0, 1, kind, || {
        format!("Packet type: {name}")
    });
    d.t.bytes("quic.dcid", r, 6, dl, "Destination connection ID");
    d.t.bytes("quic.scid", r, 7 + dl, sl, "Source connection ID");
    let mut label = name.to_string();
    if initial && let Some(pkt) = r.get(0, end) {
        // both sides use keys derived from the id the client chose in its first packet
        let known = d.c.dcid.clone();
        let known = known.as_deref().unwrap_or(dcid);
        let tries = [(known, true), (dcid, true), (known, false)];
        let opened = tries.into_iter().find_map(|(id, client)| {
            let k = initial_keys(version, id, client)?;
            open_initial(pkt, at, &k).map(|(pn, body)| (pn, body, client, id.to_vec()))
        });
        if let Some((pn, body, client, id)) = opened {
            d.t.u("quic.packet_number", r, at, 1, pn, || {
                format!("Packet number: {pn}")
            });
            let hello = frames(d, &body, client, id);
            if let Some(h) = hello {
                label = format!("{name}, {h}");
            }
        } else {
            d.t.text(r, at, end - at, || {
                "Encrypted (the packet that opened this connection was not captured)".to_string()
            });
            d.t.mood(Mood::Warn);
        }
    }
    d.t.close();
    infos.push(label);
    Some(end)
}

fn frames(d: &mut Dis, body: &[u8], client: bool, id: Vec<u8>) -> Option<String> {
    let old = d.t.enter("Decrypted QUIC", body);
    let r = R::new(body);
    let mut at = 0;
    let mut crypto = Vec::new();
    let mut padding = 0;
    while let Some(t) = r.u8(at) {
        match t {
            0 => {
                padding += 1;
                at += 1;
            }
            1 => {
                d.t.text(r, at, 1, || "Ping frame".to_string());
                at += 1;
            }
            2 | 3 => {
                let start = at;
                let Some(next) = ack_frame(r, at) else { break };
                at = next;
                d.t.text(r, start, at - start, || "Acknowledgment frame".to_string());
            }
            6 => {
                let Some((off, n1)) = varint(r, at + 1) else {
                    break;
                };
                let Some((len, n2)) = varint(r, at + 1 + n1) else {
                    break;
                };
                let from = at + 1 + n1 + n2;
                let Some(data) = r.get(from, len as usize) else {
                    break;
                };
                d.t.u(
                    "quic.crypto.offset",
                    r,
                    at,
                    1 + n1 + n2 + data.len(),
                    off,
                    || format!("Crypto frame: offset {off}, {len} bytes"),
                );
                crypto.push((off, data.to_vec()));
                at = from + data.len();
            }
            _ => {
                d.t.text(r, at, r.len() - at, || format!("Frame type 0x{t:02x}"));
                break;
            }
        }
    }
    if padding > 0 {
        d.t.text(r, 0, 0, || format!("Padding: {padding} bytes"));
    }
    d.t.leave(old);
    let mut label = None;
    let joined = assemble(&crypto);
    // the engine provides the whole message when it was spread over several packets
    let whole = d.c.reasm.as_deref().map(<[u8]>::to_vec).or_else(|| {
        if client {
            client_hello(&joined).map(<[u8]>::to_vec)
        } else {
            (joined.first() == Some(&2)).then(|| joined.clone())
        }
    });
    if let Some(m) = whole {
        let old = d.t.enter("TLS handshake", &m);
        let r = R::new(&m);
        d.o.protos.add(Proto::Tls);
        d.t.open("tls", r, 0, m.len(), || {
            (Val::None, "TLS handshake inside QUIC".to_string())
        });
        if m[0] == 1 {
            let sni = tls::client_hello(d, r.from(4), 'q').unwrap_or_default();
            label = Some(format!("client hello ({sni})"));
        } else {
            tls::server_hello(d, r.upto(4, r.u24(1)? as usize));
            label = Some("server hello".to_string());
        }
        d.t.close();
        d.t.leave(old);
    } else if client && !crypto.is_empty() {
        label = Some("part of a client hello".to_string());
    }
    d.o.events.push(Ev::QuicInitial {
        dcid: id,
        crypto,
        client,
    });
    label
}

fn ack_frame(r: R, at: usize) -> Option<usize> {
    let kind = r.u8(at)?;
    let mut i = at + 1;
    let mut next = || {
        let (v, n) = varint(r, i)?;
        i += n;
        Some(v)
    };
    next()?;
    next()?;
    let ranges = next()?;
    next()?;
    for _ in 0..ranges.min(256) {
        next()?;
        next()?;
    }
    if kind == 3 {
        next()?;
        next()?;
        next()?;
    }
    Some(i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::dissect::{Ctx, Out};
    use crate::packets::tree::{Tree, hex_plain};

    fn unhex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        s.chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn test_initial_keys_match_rfc_9001_appendix_a1() {
        let dcid = unhex("8394c8f03e515708");
        let k = initial_keys(1, &dcid, true).unwrap();
        assert_eq!(hex_plain(&k.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex_plain(&k.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex_plain(&k.hp), "9f50449e04a0e810283a1e9933adedd2");
        let k = initial_keys(1, &dcid, false).unwrap();
        assert_eq!(hex_plain(&k.key), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(hex_plain(&k.iv), "0ac1493ca1905853b0bba03e");
        assert_eq!(hex_plain(&k.hp), "c206b8d9b9f0f37644430b490eeaa314");
    }

    #[test]
    fn test_client_initial_of_rfc_9001_appendix_a2_reveals_the_server_name() {
        let pkt = unhex(include_str!(
            "../../../resources/test/quic_client_initial.txt"
        ));
        assert_eq!(pkt.len(), 1200);
        assert!(looks_like_quic(&pkt));
        let mut d = Dis {
            t: Tree::new(true),
            o: Out::default(),
            c: Ctx::default(),
            look: None,
            nest: 0,
        };
        quic(&mut d, R::new(&pkt)).unwrap();
        assert_eq!(d.o.info, "Initial, client hello (example.com)");
        assert!(d.o.events.iter().any(|e| matches!(
            e,
            Ev::TlsClient { sni, ja4, .. } if sni == "example.com" && ja4.starts_with("q13d")
        )));
        assert!(
            d.t.nodes
                .iter()
                .any(|n| n.field == "quic.packet_number" && n.val == Val::U(2))
        );
    }

    #[test]
    fn test_assemble_needs_every_byte_from_the_start() {
        let a = (0, vec![1, 2, 3]);
        let b = (3, vec![4, 5]);
        let c = (2, vec![3, 4]);
        assert_eq!(assemble(&[b.clone(), a.clone(), c]), [1, 2, 3, 4, 5]);
        assert_eq!(assemble(&[b]), [0u8; 0]);
        assert_eq!(assemble(&[a, (9, vec![9])]), [1, 2, 3]);
    }
}
