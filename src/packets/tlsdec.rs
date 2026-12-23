//! TLS decryption with a key log file, the one browsers and curl write when the variable
//! SSLKEYLOGFILE is set. Without those secrets nothing can be decrypted, here or anywhere

use std::collections::HashMap;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};

use crate::packets::dissect::tls::{record_len, suite_name};
use crate::packets::follow::Chunk;

/// Secrets by client random and label
#[derive(Debug, Clone, Default)]
pub struct KeyLog {
    map: HashMap<[u8; 32], HashMap<String, Vec<u8>>>,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl KeyLog {
    pub fn parse(text: &str) -> Self {
        let mut map: HashMap<[u8; 32], HashMap<String, Vec<u8>>> = HashMap::new();
        for line in text.lines() {
            let mut w = line.split_whitespace();
            let (Some(label), Some(random), Some(secret)) = (w.next(), w.next(), w.next()) else {
                continue;
            };
            if let (Some(r), Some(s)) =
                (unhex(random).and_then(|r| r.try_into().ok()), unhex(secret))
            {
                map.entry(r).or_default().insert(label.to_string(), s);
            }
        }
        Self { map }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn has(&self, random: &[u8; 32]) -> bool {
        self.map.contains_key(random)
    }
}

enum Cipher {
    A128(Box<Aes128Gcm>),
    A256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl Cipher {
    fn new(kind: Kind, key: &[u8]) -> Option<Self> {
        Some(match kind {
            Kind::A128 => Cipher::A128(Box::new(Aes128Gcm::new_from_slice(key).ok()?)),
            Kind::A256 => Cipher::A256(Box::new(Aes256Gcm::new_from_slice(key).ok()?)),
            Kind::ChaCha => Cipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(key).ok()?)),
        })
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut v = data.to_vec();
        match self {
            Cipher::A128(c) => c.decrypt_in_place(nonce.into(), aad, &mut v),
            Cipher::A256(c) => c.decrypt_in_place(nonce.into(), aad, &mut v),
            Cipher::ChaCha(c) => c.decrypt_in_place(nonce.into(), aad, &mut v),
        }
        .ok()?;
        Some(v)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    A128,
    A256,
    ChaCha,
}

impl Kind {
    fn key_len(self) -> usize {
        if self == Kind::A128 { 16 } else { 32 }
    }
}

/// Cipher and whether its hash is SHA-384
fn suite(s: u16) -> Option<(Kind, bool)> {
    Some(match s {
        0x1301 | 0xc02b | 0xc02f | 0x009c | 0x009e | 0x00a8 | 0x00aa | 0x00ac => {
            (Kind::A128, false)
        }
        0x1302 | 0xc02c | 0xc030 | 0x009d | 0x009f | 0x00a9 | 0x00ab | 0x00ad => (Kind::A256, true),
        0x1303 | 0xcca8..=0xccae => (Kind::ChaCha, false),
        _ => return None,
    })
}

/// HKDF-Expand-Label with an empty context
fn expand(secret: &[u8], label: &str, len: usize, sha384: bool) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(len).ok()?.to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).ok()?);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let mut out = vec![0; len];
    if sha384 {
        Hkdf::<Sha384>::from_prk(secret)
            .ok()?
            .expand(&info, &mut out)
            .ok()?;
    } else {
        Hkdf::<Sha256>::from_prk(secret)
            .ok()?
            .expand(&info, &mut out)
            .ok()?;
    }
    Some(out)
}

/// Pseudo random function of TLS 1.2
fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize, sha384: bool) -> Option<Vec<u8>> {
    let mac = |parts: &[&[u8]]| -> Option<Vec<u8>> {
        if sha384 {
            let mut m = <Hmac<Sha384> as Mac>::new_from_slice(secret).ok()?;
            for p in parts {
                m.update(p);
            }
            Some(m.finalize().into_bytes().to_vec())
        } else {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).ok()?;
            for p in parts {
                m.update(p);
            }
            Some(m.finalize().into_bytes().to_vec())
        }
    };
    let mut a = mac(&[label, seed])?;
    let mut out = Vec::new();
    while out.len() < len {
        out.extend(mac(&[&a, label, seed])?);
        a = mac(&[&a])?;
    }
    out.truncate(len);
    Some(out)
}

/// Keys of one direction
struct Side {
    cipher: Option<Cipher>,
    iv: Vec<u8>,
    seq: u64,
    secret: Vec<u8>,
    /// Handshake keys come first, application keys after the Finished message
    application: bool,
    buf: Vec<u8>,
    hs: Vec<u8>,
    failed: bool,
}

struct Session<'a> {
    keys: &'a HashMap<String, Vec<u8>>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    kind: Kind,
    sha384: bool,
    v13: bool,
}

impl Session<'_> {
    fn use_secret(&self, s: &mut Side, secret: &[u8]) -> Option<()> {
        let key = expand(secret, "key", self.kind.key_len(), self.sha384)?;
        s.iv = expand(secret, "iv", 12, self.sha384)?;
        s.cipher = Some(Cipher::new(self.kind, &key)?);
        s.secret = secret.to_vec();
        s.seq = 0;
        Some(())
    }

    fn start(&self, s: &mut Side, side: usize) -> Option<()> {
        if self.v13 {
            let label = [
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            ][side];
            return self.use_secret(s, self.keys.get(label)?);
        }
        let master = self.keys.get("CLIENT_RANDOM")?;
        let seed = [self.server_random, self.client_random].concat();
        let (k, i) = (
            self.kind.key_len(),
            if self.kind == Kind::ChaCha { 12 } else { 4 },
        );
        let block = prf(master, b"key expansion", &seed, 2 * (k + i), self.sha384)?;
        s.cipher = Some(Cipher::new(self.kind, &block[side * k..(side + 1) * k])?);
        s.iv = block[2 * k + side * i..2 * k + (side + 1) * i].to_vec();
        s.seq = 0;
        Some(())
    }

    /// Decrypts one record: content type and plain text
    fn open(&self, s: &mut Side, rec: &[u8]) -> Option<(u8, Vec<u8>)> {
        let cipher = s.cipher.as_ref()?;
        let mut nonce = [0u8; 12];
        let body = &rec[5..];
        let seq = s.seq.to_be_bytes();
        let out = if self.v13 || self.kind == Kind::ChaCha {
            nonce.copy_from_slice(&s.iv);
            for (n, q) in nonce[4..].iter_mut().zip(seq) {
                *n ^= q;
            }
            if self.v13 {
                cipher.open(&nonce, &rec[..5], body)?
            } else {
                let len = u16::try_from(body.len().checked_sub(16)?).ok()?;
                let aad = [&seq[..], &rec[..3], &len.to_be_bytes()].concat();
                cipher.open(&nonce, &aad, body)?
            }
        } else {
            nonce[..4].copy_from_slice(&s.iv);
            nonce[4..].copy_from_slice(body.get(..8)?);
            let len = u16::try_from(body.len().checked_sub(24)?).ok()?;
            let aad = [&seq[..], &rec[..3], &len.to_be_bytes()].concat();
            cipher.open(&nonce, &aad, &body[8..])?
        };
        s.seq += 1;
        if !self.v13 {
            return Some((rec[0], out));
        }
        // the real type follows the text, then zeros as padding
        let end = out.iter().rposition(|b| *b != 0)?;
        Some((out[end], out[..end].to_vec()))
    }

    /// Follows key changes announced inside encrypted handshake messages (TLS 1.3)
    fn handshake(&self, s: &mut Side, side: usize, data: &[u8]) -> Option<()> {
        s.hs.extend_from_slice(data);
        while let Some(h) = s.hs.get(..4) {
            let kind = h[0];
            let n = 4 + (usize::from(h[1]) << 16 | usize::from(h[2]) << 8 | usize::from(h[3]));
            if s.hs.len() < n {
                break;
            }
            s.hs.drain(..n);
            if kind == 20 && !s.application {
                let label = ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"][side];
                s.application = true;
                self.use_secret(s, self.keys.get(label)?)?;
            } else if kind == 24 {
                let len = if self.sha384 { 48 } else { 32 };
                let next = expand(&s.secret.clone(), "traffic upd", len, self.sha384)?;
                self.use_secret(s, &next)?;
            }
        }
        Some(())
    }
}

/// Decrypts a connection. `chunks` are its bytes in order, side 0 being the client
pub fn decrypt(chunks: &[Chunk], log: &KeyLog) -> Result<Vec<Chunk>, String> {
    let side = || Side {
        cipher: None,
        iv: Vec::new(),
        seq: 0,
        secret: Vec::new(),
        application: false,
        buf: Vec::new(),
        hs: Vec::new(),
        failed: false,
    };
    let mut sides = [side(), side()];
    let mut random: Option<[u8; 32]> = None;
    let mut session: Option<Session> = None;
    let mut out: Vec<Chunk> = Vec::new();
    let mut failed = 0;
    for c in chunks {
        let s = &mut sides[c.side];
        s.buf.extend_from_slice(&c.data);
        while let Some(len) = record_len(&s.buf).filter(|l| *l <= s.buf.len()) {
            let rec: Vec<u8> = s.buf.drain(..len).collect();
            let body = &rec[5..];
            match (rec[0], &session) {
                (22, _) if s.cipher.is_none() && body.len() > 38 => {
                    let r: Option<[u8; 32]> = body[6..38].try_into().ok();
                    if body[0] == 1 && c.side == 0 {
                        random = r;
                    } else if body[0] == 2 && c.side == 1 {
                        let (Some(cr), Some(sr)) = (random, r) else {
                            continue;
                        };
                        let sid = usize::from(body[38]);
                        let Some(code) = body.get(39 + sid..41 + sid) else {
                            continue;
                        };
                        let code = u16::from_be_bytes([code[0], code[1]]);
                        let keys = log.map.get(&cr).ok_or(
                            "The key log has no secrets for this connection. It was made by another program, or before the key log was switched on.",
                        )?;
                        let (kind, sha384) = suite(code).ok_or_else(|| {
                            format!(
                                "{} cannot be decrypted here. Deep decode may be able to.",
                                suite_name(code)
                            )
                        })?;
                        let ses = Session {
                            keys,
                            client_random: cr,
                            server_random: sr,
                            kind,
                            sha384,
                            v13: code >> 8 == 0x13,
                        };
                        // a retry request looks like a server hello with a fixed random
                        let retry = sr[..4] == [0xcf, 0x21, 0xad, 0x74];
                        if ses.v13 && !retry {
                            for (i, s) in sides.iter_mut().enumerate() {
                                ses.start(s, i).ok_or(
                                    "The key log lacks the TLS 1.3 secrets of this connection.",
                                )?;
                            }
                        }
                        session = Some(ses);
                        break;
                    }
                }
                (20, Some(ses)) if !ses.v13 => {
                    ses.start(s, c.side)
                        .ok_or("The key log lacks the master secret of this connection.")?;
                }
                (21..=23, Some(ses)) if s.cipher.is_some() && !s.failed => {
                    let Some((kind, text)) = ses.open(s, &rec) else {
                        // early data uses other keys: skip those records, they come first
                        if ses.v13 && c.side == 0 && s.seq == 0 && !s.application {
                            continue;
                        }
                        s.failed = true;
                        failed += 1;
                        continue;
                    };
                    match kind {
                        23 if !text.is_empty() => match out.last_mut() {
                            Some(l) if l.side == c.side && l.no == c.no => l.data.extend(text),
                            _ => out.push(Chunk {
                                side: c.side,
                                no: c.no,
                                us: c.us,
                                data: text,
                                gap: false,
                            }),
                        },
                        22 if ses.v13 => {
                            let _ = ses.handshake(s, c.side, &text);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        // records left behind by the break above
        if session.is_some()
            && !sides[c.side].buf.is_empty()
            && record_len(&sides[c.side].buf).is_some_and(|l| l <= sides[c.side].buf.len())
        {
            let rest = Chunk {
                side: c.side,
                no: c.no,
                us: c.us,
                data: Vec::new(),
                gap: false,
            };
            out.extend(drain(&mut sides, &rest, session.as_ref(), &mut failed));
        }
    }
    if session.is_none() {
        return Err(
            "The start of this connection was not captured, so its keys cannot be matched."
                .to_string(),
        );
    }
    if out.is_empty() && failed > 0 {
        return Err("The secrets do not fit this connection.".to_string());
    }
    Ok(out)
}

/// Works off records that were already buffered when the keys became known
fn drain(
    sides: &mut [Side; 2],
    at: &Chunk,
    session: Option<&Session>,
    failed: &mut u32,
) -> Vec<Chunk> {
    let mut out: Vec<Chunk> = Vec::new();
    let Some(ses) = session else { return out };
    let s = &mut sides[at.side];
    while let Some(len) = record_len(&s.buf).filter(|l| *l <= s.buf.len()) {
        let rec: Vec<u8> = s.buf.drain(..len).collect();
        if rec[0] == 20 && !ses.v13 {
            let _ = ses.start(s, at.side);
        } else if s.cipher.is_some() && !s.failed && matches!(rec[0], 21..=23) {
            match ses.open(s, &rec) {
                Some((23, text)) if !text.is_empty() => out.push(Chunk {
                    data: text,
                    ..at.clone()
                }),
                Some((22, text)) if ses.v13 => {
                    let _ = ses.handshake(s, at.side, &text);
                }
                Some(_) => {}
                None => {
                    s.failed = true;
                    *failed += 1;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::tree::hex_plain;

    #[test]
    fn test_key_schedule_of_rfc_8448() {
        // server handshake traffic secret of section 3, and the keys derived from it
        let secret =
            unhex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38").unwrap();
        assert_eq!(
            hex_plain(&expand(&secret, "key", 16, false).unwrap()),
            "3fce516009c21727d0f2e4e86ee403bc"
        );
        assert_eq!(
            hex_plain(&expand(&secret, "iv", 12, false).unwrap()),
            "5d313eb2671276ee13000b30"
        );
    }

    #[test]
    fn test_key_log_lines() {
        let r = "ab".repeat(32);
        let log = KeyLog::parse(&format!(
            "# comment\nCLIENT_RANDOM {r} 0102\nbroken line\nX {r} zz\n"
        ));
        assert_eq!(log.len(), 1);
        assert!(log.has(&[0xab; 32]));
        assert!(!log.has(&[0; 32]));
    }
}
