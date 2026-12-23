//! Conversations put back together: the bytes both sides sent, and the files inside

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Read;
use std::sync::Arc;

use sha2::Digest;

use crate::packets::dissect::magic;
use crate::packets::engine::Core;
use crate::packets::hpack::Frames;
use crate::packets::proto::Proto;
use crate::packets::tlsdec::{KeyLog, decrypt};
use crate::packets::tree::hex_plain;

/// Bytes kept of one conversation
const MAX_FOLLOW: usize = 32 << 20;

/// Bytes one side sent, in order
#[derive(Debug, Clone, PartialEq)]
pub struct Chunk {
    /// 0 opened the conversation, 1 answered
    pub side: usize,
    pub no: u64,
    pub us: i64,
    pub data: Vec<u8>,
    /// Bytes before this chunk are missing from the capture
    pub gap: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Followed {
    pub chunks: Vec<Chunk>,
    /// What the bytes went through, or why they could not be decrypted
    pub note: String,
    pub decrypted: bool,
    pub cut: bool,
}

#[derive(Default)]
struct Joiner {
    next: Option<u32>,
    /// Segments that arrived early
    early: BTreeMap<u32, (u64, i64, Vec<u8>)>,
}

/// Payload of a conversation without repeats, in the order it could be read
pub fn raw(core: &Core, stream: u32) -> Followed {
    let mut out = Followed::default();
    let mut join = [Joiner::default(), Joiner::default()];
    let mut total = 0;
    let mut push = |out: &mut Followed, side: usize, no: u64, us: i64, data: Vec<u8>, gap: bool| {
        total += data.len();
        if total > MAX_FOLLOW {
            out.cut = true;
        } else if !data.is_empty() {
            out.chunks.push(Chunk {
                side,
                no,
                us,
                data,
                gap,
            });
        }
    };
    for p in core.packets.iter().filter(|p| p.stream == Some(stream)) {
        let side = usize::from(p.side);
        let Some(m) = &p.tcp else {
            push(&mut out, side, p.no, p.us, p.payload().to_vec(), false);
            continue;
        };
        let j = &mut join[side];
        if m.flags & 2 != 0 {
            j.next = Some(m.seq.wrapping_add(1));
            continue;
        }
        let data = p.payload();
        if data.is_empty() {
            continue;
        }
        let next = *j.next.get_or_insert(m.seq);
        let ahead = m.seq.wrapping_sub(next) as i32;
        if ahead > 0 {
            j.early
                .entry(m.seq)
                .or_insert_with(|| (p.no, p.us, data.to_vec()));
            // too much waiting: the missing part was never captured
            if j.early.len() > 256 {
                flush(j, side, &mut |s, n, u, d, g| push(&mut out, s, n, u, d, g));
            }
            continue;
        }
        let skip = ahead.unsigned_abs() as usize;
        if skip >= data.len() {
            continue;
        }
        j.next = Some(m.seq.wrapping_add(data.len() as u32));
        push(&mut out, side, p.no, p.us, data[skip..].to_vec(), false);
        ready(j, side, &mut |s, n, u, d, g| push(&mut out, s, n, u, d, g));
    }
    for (side, j) in join.iter_mut().enumerate() {
        while !j.early.is_empty() {
            flush(j, side, &mut |s, n, u, d, g| push(&mut out, s, n, u, d, g));
        }
    }
    out
}

type Push<'a> = &'a mut dyn FnMut(usize, u64, i64, Vec<u8>, bool);

/// Hands over early segments that now fit
fn ready(j: &mut Joiner, side: usize, push: Push) {
    while let Some(next) = j.next {
        let Some(seq) = j
            .early
            .keys()
            .copied()
            .find(|s| s.wrapping_sub(next) as i32 <= 0)
        else {
            break;
        };
        let Some((no, us, data)) = j.early.remove(&seq) else {
            break;
        };
        let skip = next.wrapping_sub(seq) as usize;
        if skip < data.len() {
            j.next = Some(seq.wrapping_add(data.len() as u32));
            push(side, no, us, data[skip..].to_vec(), false);
        }
    }
}

/// Gives up on a gap and goes on after it
fn flush(j: &mut Joiner, side: usize, push: Push) {
    let next = j.next.unwrap_or(0);
    let Some(seq) = j.early.keys().copied().min_by_key(|s| s.wrapping_sub(next)) else {
        return;
    };
    if let Some((no, us, data)) = j.early.remove(&seq) {
        j.next = Some(seq.wrapping_add(data.len() as u32));
        push(side, no, us, data, true);
    }
    ready(j, side, push);
}

/// Conversation as a person wants to read it: decrypted when the keys are known
pub fn follow(core: &Core, stream: u32, log: Option<&KeyLog>) -> Followed {
    let mut f = raw(core, stream);
    let Some(s) = core.streams.get(&stream) else {
        return f;
    };
    let tls = s.tls.is_some() && s.l4 == Proto::Tcp;
    if tls {
        match log {
            None => {
                f.note = "Encrypted. To read it, start the program with SSLKEYLOGFILE set and choose that file under Key log.".to_string();
            }
            Some(log) => match decrypt(&f.chunks, log) {
                Ok(chunks) => {
                    f.chunks = chunks;
                    f.decrypted = true;
                    f.note = "Decrypted with your key log".to_string();
                }
                Err(e) => f.note = e,
            },
        }
    }
    f
}

/// Whether the first client bytes are HTTP/2
pub fn is_h2(f: &Followed) -> bool {
    f.chunks
        .iter()
        .find(|c| c.side == 0)
        .is_some_and(|c| c.data.starts_with(b"PRI * HTTP/2"))
}

/// HTTP/2 frames as text, so headers can be read
pub fn h2_text(f: &Followed) -> Vec<Chunk> {
    let mut sides = [Frames::default(), Frames::default()];
    let mut out = Vec::new();
    for c in &f.chunks {
        let mut text = Vec::new();
        for frame in sides[c.side].push(&c.data) {
            if matches!(frame.kind, 0 | 1 | 5 | 7 | 9) {
                text.extend(frame.title().into_bytes());
                if frame.kind == 0 {
                    text.extend(&frame.data);
                }
                text.push(b'\n');
            }
        }
        if !text.is_empty() {
            out.push(Chunk {
                data: text,
                ..c.clone()
            });
        }
    }
    out
}

/// A file found in the traffic
#[derive(Debug, Clone)]
pub struct Object {
    pub no: u64,
    pub host: String,
    pub path: String,
    pub ctype: String,
    pub sha256: String,
    pub kind: Option<&'static str>,
    pub data: Arc<[u8]>,
    /// The body ended before its announced length
    pub partial: bool,
}

impl Object {
    /// Last part of the path, safe to use as a file name
    pub fn file_name(&self) -> String {
        let path = self.path.split(['?', '#']).next().unwrap_or("");
        let name: String = path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(80)
            .collect();
        let name = name.trim_matches('.').to_string();
        if name.is_empty() {
            "index".to_string()
        } else {
            name
        }
    }
}

fn unpack(encoding: &str, data: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    // a small body can unpack to gigabytes: stop at a sane size
    let ok = match encoding.trim() {
        "gzip" | "x-gzip" => flate2::read::GzDecoder::new(&data[..])
            .take(MAX_FOLLOW as u64)
            .read_to_end(&mut out)
            .is_ok(),
        "deflate" => {
            flate2::read::ZlibDecoder::new(&data[..])
                .take(MAX_FOLLOW as u64)
                .read_to_end(&mut out)
                .is_ok()
                || {
                    out.clear();
                    flate2::read::DeflateDecoder::new(&data[..])
                        .take(MAX_FOLLOW as u64)
                        .read_to_end(&mut out)
                        .is_ok()
                }
        }
        _ => false,
    };
    if ok || !out.is_empty() { out } else { data }
}

struct Head {
    first: String,
    fields: HashMap<String, String>,
    len: usize,
}

fn head(b: &[u8]) -> Option<Head> {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&b[..end]);
    let mut lines = text.split("\r\n");
    let first = lines.next()?.to_string();
    let fields = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Some(Head {
        first,
        fields,
        len: end,
    })
}

/// Body bytes and how much was used. `None` while it is not complete
fn body(h: &Head, b: &[u8], method: &str, status: u16) -> Option<(Vec<u8>, usize)> {
    if method == "HEAD" || matches!(status, 100..=199 | 204 | 304) {
        return Some((Vec::new(), 0));
    }
    if h.fields
        .get("transfer-encoding")
        .is_some_and(|t| t.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let nl = b.get(at..)?.windows(2).position(|w| w == b"\r\n")?;
            let size = String::from_utf8_lossy(&b[at..at + nl]);
            let n = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            at += nl + 2;
            if n == 0 {
                let rest = b.get(at..)?;
                let end = if rest.starts_with(b"\r\n") {
                    2
                } else {
                    rest.windows(4).position(|w| w == b"\r\n\r\n")? + 4
                };
                return Some((out, at + end));
            }
            out.extend_from_slice(b.get(at..at.checked_add(n)?)?);
            at += n + 2;
        }
    }
    let n: usize = h.fields.get("content-length")?.parse().ok()?;
    Some((b.get(..n)?.to_vec(), n))
}

/// Files transferred in a conversation, over HTTP/1 or HTTP/2
pub fn objects(f: &Followed) -> Vec<Object> {
    if is_h2(f) {
        return h2_objects(f);
    }
    let mut out = Vec::new();
    let mut asked: VecDeque<(String, String, String)> = VecDeque::new();
    let mut bufs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut start = 0;
    let mut close = |h: &Head,
                     data: Vec<u8>,
                     no: u64,
                     asked: &mut VecDeque<(String, String, String)>,
                     partial: bool| {
        let status: u16 = h
            .first
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&status) {
            return;
        }
        let (_, host, path) = asked.pop_front().unwrap_or_default();
        if data.is_empty() {
            return;
        }
        let get = |k: &str| h.fields.get(k).cloned().unwrap_or_default();
        let data = unpack(&get("content-encoding"), data);
        out.push(object(no, host, path, &get("content-type"), data, partial));
    };
    for c in &f.chunks {
        let b = &mut bufs[c.side];
        if c.gap {
            b.clear();
        }
        if b.is_empty() && c.side == 1 {
            start = c.no;
        }
        b.extend_from_slice(&c.data);
        while let Some(h) = head(b) {
            if c.side == 0 {
                let mut w = h.first.split(' ');
                let (m, path) = (
                    w.next().unwrap_or("").to_string(),
                    w.next().unwrap_or("").to_string(),
                );
                let host = h.fields.get("host").cloned().unwrap_or_default();
                let used = match body(&h, &b[h.len..], "", 0) {
                    Some((_, n)) => n,
                    None if h.fields.contains_key("content-length")
                        || h.fields.contains_key("transfer-encoding") =>
                    {
                        break;
                    }
                    None => 0,
                };
                b.drain(..h.len + used);
                asked.push_back((m, host, path));
            } else {
                if !h.first.starts_with("HTTP/") {
                    b.clear();
                    break;
                }
                let status = h
                    .first
                    .split(' ')
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let method = asked.front().map_or("", |a| a.0.as_str()).to_string();
                let Some((data, used)) = body(&h, &b[h.len..], &method, status) else {
                    break;
                };
                b.drain(..h.len + used);
                close(&h, data, start, &mut asked, false);
                start = c.no;
            }
        }
    }
    // a body without a length lasts until the connection closes
    if let Some(h) = head(&bufs[1]).filter(|h| h.first.starts_with("HTTP/")) {
        let partial =
            h.fields.contains_key("content-length") || h.fields.contains_key("transfer-encoding");
        let data = bufs[1][h.len..].to_vec();
        close(&h, data, start, &mut asked, partial);
    }
    out
}

fn object(
    no: u64,
    host: String,
    path: String,
    ctype: &str,
    data: Vec<u8>,
    partial: bool,
) -> Object {
    Object {
        no,
        host,
        path,
        ctype: ctype.split(';').next().unwrap_or("").trim().to_string(),
        sha256: hex_plain(&sha2::Sha256::digest(&data)),
        kind: magic(&data),
        data: data.into(),
        partial,
    }
}

#[derive(Default)]
struct H2Stream {
    host: String,
    path: String,
    ctype: String,
    encoding: String,
    data: Vec<u8>,
    no: u64,
}

fn h2_objects(f: &Followed) -> Vec<Object> {
    let mut sides = [Frames::default(), Frames::default()];
    let mut open: BTreeMap<u32, H2Stream> = BTreeMap::new();
    let mut out = Vec::new();
    let mut done = |s: H2Stream, partial: bool| {
        if !s.data.is_empty() {
            let data = unpack(&s.encoding, s.data);
            out.push(object(s.no, s.host, s.path, &s.ctype, data, partial));
        }
    };
    for c in &f.chunks {
        for frame in sides[c.side].push(&c.data) {
            let s = open.entry(frame.stream).or_default();
            for (n, v) in &frame.headers {
                match n.as_str() {
                    ":authority" => s.host.clone_from(v),
                    ":path" => s.path.clone_from(v),
                    ":status" => s.no = c.no,
                    "content-type" if c.side == 1 => s.ctype.clone_from(v),
                    "content-encoding" if c.side == 1 => s.encoding.clone_from(v),
                    _ => {}
                }
            }
            if frame.kind == 0 && c.side == 1 {
                s.data.extend_from_slice(&frame.data);
            }
            if frame.end
                && c.side == 1
                && let Some(s) = open.remove(&frame.stream)
            {
                done(s, false);
            }
        }
    }
    for s in std::mem::take(&mut open).into_values() {
        done(s, true);
    }
    out
}

/// Every file in the capture, from all readable conversations
pub fn all_objects(core: &Core, log: Option<&KeyLog>) -> Vec<Object> {
    let mut ids: Vec<u32> = core
        .streams
        .values()
        .filter(|s| {
            s.l4 == Proto::Tcp
                && (s.app == Some(Proto::Http)
                    || s.app == Some(Proto::Http2)
                    || log.is_some_and(|l| {
                        s.tls
                            .as_ref()
                            .and_then(|t| t.client_random)
                            .is_some_and(|r| l.has(&r))
                    }))
        })
        .map(|s| s.id)
        .collect();
    ids.sort_unstable();
    let mut out: Vec<Object> = ids
        .into_iter()
        .flat_map(|id| objects(&follow(core, id, log)))
        .collect();
    out.sort_by_key(|o| o.no);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::dissect::{ACK, SYN};
    use crate::packets::tests::{ME, Net, WEB, tcp};

    fn text(f: &Followed) -> Vec<(usize, String)> {
        f.chunks
            .iter()
            .map(|c| (c.side, String::from_utf8_lossy(&c.data).to_string()))
            .collect()
    }

    #[test]
    fn test_follow_orders_and_drops_repeats() {
        let mut n = Net::new();
        let (me, web) = ((ME, 50_000), (WEB, 80));
        n.put(tcp(me, web, SYN, 99, 0, b""));
        n.put(tcp(web, me, SYN | ACK, 499, 100, b""));
        n.put(tcp(me, web, ACK, 100, 500, b"one "));
        n.put(tcp(me, web, ACK, 108, 500, b"three"));
        n.put(tcp(me, web, ACK, 104, 500, b"two "));
        n.put(tcp(me, web, ACK, 104, 500, b"two "));
        // half of it is new
        n.put(tcp(me, web, ACK, 110, 500, b"ree four"));
        n.put(tcp(web, me, ACK, 500, 118, b"answer"));
        // 506..510 never arrives
        n.put(tcp(web, me, ACK, 510, 118, b"late"));
        let f = raw(&n.core, 0);
        let s = |x: &str| x.to_string();
        assert_eq!(
            text(&f),
            [
                (0, s("one ")),
                (0, s("two ")),
                (0, s("three")),
                (0, s(" four")),
                (1, s("answer")),
                (1, s("late"))
            ]
        );
        assert!(f.chunks[5].gap && !f.chunks[4].gap);
    }

    #[test]
    fn test_objects_with_length_chunks_and_gzip() {
        use std::io::Write;
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"unpacked").unwrap();
        let z = z.finish().unwrap();
        let mut n = Net::new();
        let (me, web) = ((ME, 50_000), (WEB, 80));
        let mut up = Vec::new();
        for p in ["/a.bin?x=1", "/b", "/c.gz"] {
            up.extend(format!("GET {p} HTTP/1.1\r\nHost: h.test\r\n\r\n").into_bytes());
        }
        n.put(tcp(me, web, ACK, 100, 500, &up));
        let mut down = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec();
        down.extend(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n3;x=y\r\nped\r\n0\r\n\r\n");
        down.extend(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=x\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", z.len()).into_bytes());
        down.extend(&z);
        // cut into small segments, so nothing lines up with a packet
        let mut seq = 500;
        for part in down.chunks(17) {
            n.put(tcp(web, me, ACK, seq, 100 + up.len() as u32, part));
            seq += part.len() as u32;
        }
        let o = all_objects(&n.core, None);
        let got: Vec<_> = o
            .iter()
            .map(|o| (o.file_name(), o.data.to_vec(), o.partial))
            .collect();
        assert_eq!(
            got,
            [
                ("a.bin".to_string(), b"abc".to_vec(), false),
                ("b".to_string(), b"wikiped".to_vec(), false),
                ("c.gz".to_string(), b"unpacked".to_vec(), false),
            ]
        );
        assert_eq!(o[2].ctype, "text/plain");
        assert_eq!(o[0].host, "h.test");
        assert_eq!(
            o[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_file_names_cannot_escape_the_folder() {
        let o = |p: &str| object(1, String::new(), p.to_string(), "", vec![1], false).file_name();
        assert_eq!(o("/../../etc/passwd"), "passwd");
        assert_eq!(o("/x/.."), "index");
        assert_eq!(o("/a b;c.sh"), "a_b_c.sh");
        assert_eq!(o("/"), "index");
    }
}
