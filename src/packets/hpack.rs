//! HTTP/2 header decompression (RFC 7541) and readable frames

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use crate::packets::dissect::h2_frame_name;
use crate::packets::hpack_tables::{HUFFMAN, STATIC};
use crate::packets::tree::printable;

static CODES: LazyLock<HashMap<(u32, u8), u16>> = LazyLock::new(|| {
    HUFFMAN
        .iter()
        .enumerate()
        .map(|(i, c)| (*c, i as u16))
        .collect()
});

fn huffman(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len() * 2);
    let (mut code, mut len) = (0u32, 0u8);
    for byte in b {
        for i in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> i) & 1);
            len += 1;
            if let Some(s) = CODES.get(&(code, len)) {
                out.push(u8::try_from(*s).ok()?);
                (code, len) = (0, 0);
            } else if len >= 30 {
                return None;
            }
        }
    }
    // what is left must be padding: fewer than eight ones
    (len < 8 && code == (1u32 << len) - 1).then_some(out)
}

/// Decoder state of one direction
#[derive(Debug)]
pub struct Hpack {
    table: VecDeque<(String, String)>,
    size: usize,
    max: usize,
}

impl Default for Hpack {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            size: 0,
            max: 4096,
        }
    }
}

impl Hpack {
    fn int(b: &[u8], at: &mut usize, bits: u8) -> Option<usize> {
        let mask = (1u32 << bits) - 1;
        let mut v = u32::from(*b.get(*at)?) & mask;
        *at += 1;
        if v < mask {
            return Some(v as usize);
        }
        let mut shift = 0;
        loop {
            let x = *b.get(*at)?;
            *at += 1;
            v = v.checked_add(u32::from(x & 0x7f).checked_shl(shift)?)?;
            shift += 7;
            if x & 0x80 == 0 {
                return Some(v as usize);
            }
            if shift > 28 {
                return None;
            }
        }
    }

    fn text(b: &[u8], at: &mut usize) -> Option<String> {
        let coded = *b.get(*at)? & 0x80 != 0;
        let len = Self::int(b, at, 7)?;
        let raw = b.get(*at..at.checked_add(len)?)?;
        *at += len;
        Some(if coded {
            printable(&huffman(raw)?)
        } else {
            printable(raw)
        })
    }

    fn entry(&self, i: usize) -> Option<(String, String)> {
        if let Some(e) = STATIC.get(i.checked_sub(1)?) {
            return Some((e.0.to_string(), e.1.to_string()));
        }
        self.table.get(i - STATIC.len() - 1).cloned()
    }

    fn shrink(&mut self) {
        while self.size > self.max {
            let Some((n, v)) = self.table.pop_back() else {
                break;
            };
            self.size -= n.len() + v.len() + 32;
        }
    }

    pub fn decode(&mut self, b: &[u8]) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < b.len() {
            let x = b[at];
            if x & 0x80 != 0 {
                let i = Self::int(b, &mut at, 7)?;
                out.push(self.entry(i)?);
                continue;
            }
            if x & 0xe0 == 0x20 {
                self.max = Self::int(b, &mut at, 5)?.min(65_536);
                self.shrink();
                continue;
            }
            let store = x & 0x40 != 0;
            let i = Self::int(b, &mut at, if store { 6 } else { 4 })?;
            let name = if i == 0 {
                Self::text(b, &mut at)?
            } else {
                self.entry(i)?.0
            };
            let value = Self::text(b, &mut at)?;
            if store {
                self.size += name.len() + value.len() + 32;
                self.table.push_front((name.clone(), value.clone()));
                self.shrink();
            }
            out.push((name, value));
        }
        Some(out)
    }
}

/// One HTTP/2 frame, decoded
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub stream: u32,
    pub kind: u8,
    pub end: bool,
    pub headers: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// Splits one direction of an HTTP/2 connection into frames
#[derive(Debug, Default)]
pub struct Frames {
    buf: Vec<u8>,
    hpack: Hpack,
    /// Header block waiting for its continuation
    block: Vec<u8>,
}

impl Frames {
    pub fn push(&mut self, data: &[u8]) -> Vec<Frame> {
        self.buf.extend_from_slice(data);
        if self.buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
            self.buf.drain(..24);
        }
        let mut out = Vec::new();
        while let Some(h) = self.buf.get(..9) {
            let len = usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]);
            let (kind, flags) = (h[3], h[4]);
            let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
            if self.buf.len() < 9 + len {
                break;
            }
            let body: Vec<u8> = self.buf.drain(..9 + len).skip(9).collect();
            let mut body = &body[..];
            if matches!(kind, 0 | 1) && flags & 8 != 0 {
                let pad = usize::from(body.first().copied().unwrap_or(0));
                body = body
                    .get(1..body.len().saturating_sub(pad))
                    .unwrap_or_default();
            }
            if kind == 1 && flags & 0x20 != 0 {
                body = body.get(5..).unwrap_or_default();
            }
            let mut f = Frame {
                stream,
                kind,
                end: matches!(kind, 0 | 1) && flags & 1 != 0,
                headers: Vec::new(),
                data: Vec::new(),
            };
            if matches!(kind, 1 | 9) {
                self.block.extend_from_slice(body);
                if flags & 4 != 0 {
                    f.headers = self
                        .hpack
                        .decode(&std::mem::take(&mut self.block))
                        .unwrap_or_default();
                }
            } else {
                f.data = body.to_vec();
            }
            out.push(f);
        }
        out
    }
}

impl Frame {
    /// Text for the stream view. Bodies follow as raw bytes
    pub fn title(&self) -> String {
        let mut s = format!("[stream {}] {}\n", self.stream, h2_frame_name(self.kind));
        for (n, v) in &self.headers {
            s.push_str(n);
            s.push_str(": ");
            s.push_str(v);
            s.push('\n');
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        s.chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect()
    }

    #[test]
    fn test_requests_of_rfc_7541_appendix_c4() {
        let mut h = Hpack::default();
        let first = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ];
        assert_eq!(
            h.decode(&unhex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
                .unwrap(),
            pairs(&first)
        );
        let mut second = first.to_vec();
        second.push(("cache-control", "no-cache"));
        assert_eq!(
            h.decode(&unhex("8286 84be 5886 a8eb 1064 9cbf")).unwrap(),
            pairs(&second)
        );
        assert_eq!(
            h.decode(&unhex(
                "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"
            ))
            .unwrap(),
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ])
        );
        assert_eq!(h.size, 164);
    }

    #[test]
    fn test_broken_blocks_are_refused() {
        let mut h = Hpack::default();
        for b in [
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            &[0x80],
            &[0x40, 0x85, 1],
            &[0xfe],
        ] {
            assert_eq!(h.decode(b), None);
        }
    }

    #[test]
    fn test_frames_across_pushes() {
        let block = unhex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        let mut raw = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        raw.extend([0, 0, block.len() as u8, 1, 5, 0, 0, 0, 1]);
        raw.extend(&block);
        raw.extend([0, 0, 2, 0, 1, 0, 0, 0, 1, b'h', b'i']);
        let mut f = Frames::default();
        assert!(f.push(&raw[..30]).is_empty());
        let got = f.push(&raw[30..]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].headers[3].1, "www.example.com");
        assert_eq!((got[1].data.as_slice(), got[1].end), (&b"hi"[..], true));
    }
}
