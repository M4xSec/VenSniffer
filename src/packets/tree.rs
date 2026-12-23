//! Field tree of a dissected packet, and the bounds-checked reader the dissectors use

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::packets::proto::Proto;

/// Value of a field, as seen by filters
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    None,
    U(u64),
    F(f64),
    B(bool),
    S(String),
    Bytes(Vec<u8>),
    Ip(IpAddr),
    Mac([u8; 6]),
}

/// How much attention a node deserves in the details pane
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Mood {
    #[default]
    Plain,
    /// Computed by `VenSniffer` rather than read from the packet
    Derived,
    Warn,
    Bad,
}

/// One line of the details pane. Nodes are stored flat, in display order
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub label: String,
    /// Filter field, empty when the line has none
    pub field: Cow<'static, str>,
    pub val: Val,
    pub start: usize,
    pub len: usize,
    /// Buffer `start` refers to: 0 is the frame, others are in [`Tree::bufs`]
    pub buf: usize,
    pub depth: u8,
    pub mood: Mood,
}

/// Collects nodes while a packet is dissected. When off, every call is a no-op, so the same
/// dissectors serve the fast summary pass and the detailed view
#[derive(Debug, Default)]
pub struct Tree {
    pub on: bool,
    pub nodes: Vec<Node>,
    /// Extra byte buffers: reassembled or decrypted data
    pub bufs: Vec<(String, Vec<u8>)>,
    depth: u8,
    buf: usize,
}

impl Tree {
    pub fn new(on: bool) -> Self {
        Self {
            on,
            ..Self::default()
        }
    }

    fn push(&mut self, field: &'static str, r: R, i: usize, n: usize, val: Val, label: String) {
        let len = n.min(r.b.len().saturating_sub(i));
        self.nodes.push(Node {
            label,
            field: Cow::Borrowed(field),
            val,
            start: r.o + i,
            len,
            buf: self.buf,
            depth: self.depth,
            mood: Mood::Plain,
        });
    }

    /// Starts a protocol layer
    pub fn proto(&mut self, p: Proto, r: R, n: usize, label: impl FnOnce() -> String) {
        if self.on {
            self.push(p.filter(), r, 0, n, Val::None, label());
        }
        self.depth += 1;
    }

    /// Starts a group of fields
    pub fn open(
        &mut self,
        field: &'static str,
        r: R,
        i: usize,
        n: usize,
        val: impl FnOnce() -> (Val, String),
    ) {
        if self.on {
            let (val, label) = val();
            self.push(field, r, i, n, val, label);
        }
        self.depth += 1;
    }

    pub fn close(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub fn u(
        &mut self,
        field: &'static str,
        r: R,
        i: usize,
        n: usize,
        v: impl Into<u64>,
        label: impl FnOnce() -> String,
    ) {
        if self.on {
            self.push(field, r, i, n, Val::U(v.into()), label());
        }
    }

    pub fn s(&mut self, field: &'static str, r: R, i: usize, n: usize, v: &str, name: &str) {
        if self.on {
            let label = format!("{name}: {}", clip(v, 400));
            self.push(field, r, i, n, Val::S(v.to_string()), label);
        }
    }

    pub fn b(&mut self, field: &'static str, r: R, i: usize, n: usize, v: bool, name: &str) {
        if self.on {
            let label = format!("{name}: {}", if v { "Set" } else { "Not set" });
            self.push(field, r, i, n, Val::B(v), label);
        }
    }

    pub fn ip(&mut self, field: &'static str, r: R, i: usize, n: usize, v: IpAddr, name: &str) {
        if self.on {
            self.push(field, r, i, n, Val::Ip(v), format!("{name}: {v}"));
        }
    }

    pub fn mac(&mut self, field: &'static str, r: R, i: usize, v: [u8; 6], name: &str) {
        if self.on {
            self.push(field, r, i, 6, Val::Mac(v), format!("{name}: {}", hex(&v)));
        }
    }

    pub fn bytes(&mut self, field: &'static str, r: R, i: usize, n: usize, name: &str) {
        if self.on {
            let v = r.b.get(i..i + n).unwrap_or_default();
            let label = format!("{name}: {}", hex_short(v, 24));
            self.push(field, r, i, n, Val::Bytes(v.to_vec()), label);
        }
    }

    /// Line of plain text with no filter field
    pub fn text(&mut self, r: R, i: usize, n: usize, label: impl FnOnce() -> String) {
        if self.on {
            self.push("", r, i, n, Val::None, label());
        }
    }

    /// Changes how the last node is shown
    pub fn mood(&mut self, mood: Mood) {
        if self.on
            && let Some(n) = self.nodes.last_mut()
        {
            n.mood = mood;
        }
    }

    /// Rewrites the label of the node at `idx` (used once the content of a group is known)
    pub fn relabel(&mut self, idx: usize, label: impl FnOnce() -> String) {
        if self.on
            && let Some(n) = self.nodes.get_mut(idx)
        {
            n.label = label();
        }
    }

    /// Switches to a new buffer (reassembled or decrypted bytes) and returns the previous one
    pub fn enter(&mut self, name: &str, data: &[u8]) -> usize {
        let old = self.buf;
        if self.on {
            self.bufs.push((name.to_string(), data.to_vec()));
            self.buf = self.bufs.len();
        }
        old
    }

    pub fn leave(&mut self, old: usize) {
        self.buf = old;
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn set_depth(&mut self, depth: u8) {
        self.depth = depth;
    }
}

/// Bounds-checked big-endian reader over one layer of a packet
#[derive(Debug, Clone, Copy)]
pub struct R<'a> {
    pub b: &'a [u8],
    /// Offset of `b[0]` in the current buffer
    pub o: usize,
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, o: 0 }
    }
    pub fn len(&self) -> usize {
        self.b.len()
    }
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
    pub fn u8(&self, i: usize) -> Option<u8> {
        self.b.get(i).copied()
    }
    pub fn u16(&self, i: usize) -> Option<u16> {
        Some(u16::from_be_bytes(self.arr(i)?))
    }
    pub fn u24(&self, i: usize) -> Option<u32> {
        let [a, b, c] = self.arr(i)?;
        Some(u32::from_be_bytes([0, a, b, c]))
    }
    pub fn u32(&self, i: usize) -> Option<u32> {
        Some(u32::from_be_bytes(self.arr(i)?))
    }
    pub fn u64(&self, i: usize) -> Option<u64> {
        Some(u64::from_be_bytes(self.arr(i)?))
    }
    pub fn u16le(&self, i: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr(i)?))
    }
    pub fn u32le(&self, i: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr(i)?))
    }
    pub fn arr<const N: usize>(&self, i: usize) -> Option<[u8; N]> {
        self.b.get(i..i.checked_add(N)?)?.try_into().ok()
    }
    pub fn get(&self, i: usize, n: usize) -> Option<&'a [u8]> {
        self.b.get(i..i.checked_add(n)?)
    }
    /// The rest of the layer from `i` (empty when out of range)
    pub fn from(&self, i: usize) -> R<'a> {
        R {
            b: self.b.get(i..).unwrap_or_default(),
            o: self.o + i.min(self.b.len()),
        }
    }
    /// `n` bytes from `i`, or `None` when the layer is shorter
    pub fn sub(&self, i: usize, n: usize) -> Option<R<'a>> {
        Some(R {
            b: self.get(i, n)?,
            o: self.o + i,
        })
    }
    /// At most `n` bytes from `i`
    pub fn upto(&self, i: usize, n: usize) -> R<'a> {
        let r = self.from(i);
        R {
            b: &r.b[..n.min(r.b.len())],
            o: r.o,
        }
    }
    pub fn v4(&self, i: usize) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(self.arr::<4>(i)?)))
    }
    pub fn v6(&self, i: usize) -> Option<IpAddr> {
        Some(IpAddr::V6(Ipv6Addr::from(self.arr::<16>(i)?)))
    }
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 3);
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub fn hex_plain(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub fn hex_short(b: &[u8], max: usize) -> String {
    if b.len() <= max {
        hex_plain(b)
    } else {
        format!("{}… ({} bytes)", hex_plain(&b[..max]), b.len())
    }
}

pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// Text of possibly binary bytes: control characters become dots
pub fn printable(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{fffd}' {
                '.'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reader_never_reads_out_of_bounds() {
        let r = R::new(&[1, 2, 3, 4, 5]);
        assert_eq!(r.u16(0), Some(0x0102));
        assert_eq!(r.u24(2), Some(0x0003_0405));
        assert_eq!(r.u32(2), None);
        assert_eq!(r.u8(usize::MAX), None);
        assert_eq!(r.u32(usize::MAX), None);
        assert_eq!(r.from(99).len(), 0);
        assert_eq!(r.from(3).o, 3);
        assert!(r.sub(3, 3).is_none());
        assert_eq!(r.upto(3, 100).b, &[4, 5]);
    }

    #[test]
    fn test_a_tree_that_is_off_stores_nothing() {
        let r = R::new(&[1, 2]);
        let mut t = Tree::new(false);
        t.proto(Proto::Tcp, r, 2, || panic!("labels must not be built"));
        t.u("tcp.len", r, 0, 1, 1u8, || {
            panic!("labels must not be built")
        });
        t.close();
        assert!(t.nodes.is_empty());
    }
}
