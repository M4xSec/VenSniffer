//! Display filters: the Wireshark syntax, plus plain words for people who do not know it

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use pcap::Linktype;
use regex::{Regex, RegexBuilder};

use crate::packets::dissect::{ACK, FIN, PSH, RST, SYN, dissect};
use crate::packets::fields::{self, Ty};
use crate::packets::proto::Proto;
use crate::packets::record::Packet;
use crate::packets::stream::{Flags, Stream};
use crate::packets::tree::{Tree, Val};
use crate::security::sockets::AddrScope;

/// What the user attached to a packet
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mark {
    pub marked: bool,
    pub note: String,
}

pub type Marks = BTreeMap<u64, Mark>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    AllEq,
    Ne,
    AnyNe,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
    Matches,
    Bits,
}

#[derive(Debug, Clone)]
enum Lit {
    Num(f64),
    Net(IpNet),
    Mac(Vec<u8>),
    Str(String),
    Bool(bool),
    Bytes(Vec<u8>),
    Re(Box<Regex>),
    /// Another field of the same packet
    Field(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Func {
    None,
    Len,
    Lower,
    Upper,
    Count,
}

#[derive(Debug, Clone)]
struct Left {
    /// `None` stands for the whole packet or a whole protocol layer
    field: Option<&'static str>,
    proto: Option<Proto>,
    func: Func,
    slice: Option<(usize, Option<usize>)>,
}

#[derive(Debug, Clone)]
enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Proto(Proto),
    Has(Left),
    Cmp(Left, Op, Lit),
    In(Left, Vec<(Lit, Option<Lit>)>),
    Word(String),
}

/// A parsed filter
#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    /// How plain words were understood, when there were any
    pub reading: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError {
    pub message: String,
    /// A corrected filter to offer
    pub fix: Option<String>,
}

fn err<T>(message: impl Into<String>) -> Result<T, FilterError> {
    Err(FilterError {
        message: message.into(),
        fix: None,
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Op(&'static str),
}

fn lex(text: &str) -> Result<Vec<Tok>, FilterError> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        // typographic quotes come with copied text
        if matches!(c[i], '"' | '\u{201c}' | '\u{201d}') {
            let mut s = String::new();
            i += 1;
            loop {
                match c.get(i) {
                    None => return err("A quote is not closed"),
                    Some('"' | '\u{201c}' | '\u{201d}') => break,
                    Some('\\') if matches!(c.get(i + 1), Some('"')) => {
                        s.push('"');
                        i += 1;
                    }
                    Some(x) => s.push(*x),
                }
                i += 1;
            }
            i += 1;
            out.push(Tok::Str(s));
            continue;
        }
        let rest: String = c[i..(i + 3).min(c.len())].iter().collect();
        let op = [
            "===", "!==", "==", "!=", ">=", "<=", "&&", "||", "^^", "~=", ">", "<", "!", "(", ")",
            "{", "}", "[", "]", ",", "&", "=", "~",
        ]
        .into_iter()
        .find(|o| rest.starts_with(o));
        if let Some(op) = op {
            out.push(Tok::Op(op));
            i += op.len();
            continue;
        }
        let start = i;
        while i < c.len() && !c[i].is_whitespace() && !"()[]{},&|^!=<>~\"".contains(c[i]) {
            i += 1;
        }
        if start == i {
            return err(format!("Unexpected character {}", c[i]));
        }
        out.push(Tok::Word(c[start..i].iter().collect()));
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    at: usize,
    reading: Vec<String>,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn op(&mut self, names: &[&str]) -> bool {
        let hit = match self.peek() {
            Some(Tok::Op(o)) => names.contains(o),
            Some(Tok::Word(w)) => {
                let w = w.to_ascii_lowercase();
                names.contains(&w.as_str())
            }
            _ => false,
        };
        if hit {
            self.at += 1;
        }
        hit
    }

    fn or(&mut self) -> Result<Expr, FilterError> {
        let mut a = self.xor()?;
        while self.op(&["||", "or"]) {
            a = Expr::Or(Box::new(a), Box::new(self.xor()?));
        }
        Ok(a)
    }

    fn xor(&mut self) -> Result<Expr, FilterError> {
        let mut a = self.and()?;
        while self.op(&["^^", "xor"]) {
            a = Expr::Xor(Box::new(a), Box::new(self.and()?));
        }
        Ok(a)
    }

    fn and(&mut self) -> Result<Expr, FilterError> {
        let mut a = self.not()?;
        loop {
            let explicit = self.op(&["&&", "and"]);
            let more = match self.peek() {
                Some(Tok::Word(w)) => !matches!(w.to_ascii_lowercase().as_str(), "or" | "xor"),
                Some(Tok::Str(_) | Tok::Op("(" | "!")) => true,
                _ => false,
            };
            // words next to each other all have to match
            if !explicit && !more {
                return Ok(a);
            }
            a = Expr::And(Box::new(a), Box::new(self.not()?));
        }
    }

    fn not(&mut self) -> Result<Expr, FilterError> {
        if self.op(&["!", "not"]) {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.term()
    }

    fn term(&mut self) -> Result<Expr, FilterError> {
        if self.op(&["("]) {
            let e = self.or()?;
            if !self.op(&[")"]) {
                return err("A bracket is not closed");
            }
            return Ok(e);
        }
        let word = match self.peek().cloned() {
            Some(Tok::Word(w)) => w,
            Some(Tok::Str(s)) => {
                self.at += 1;
                self.reading.push(format!("anything with \"{s}\""));
                return Ok(Expr::Word(s.to_lowercase()));
            }
            Some(Tok::Op(o)) => return err(format!("Something is missing before {o}")),
            None => return err("Something is missing at the end"),
        };
        self.at += 1;
        let low = word.to_ascii_lowercase();
        let func = match low.as_str() {
            "len" | "length" => Func::Len,
            "lower" => Func::Lower,
            "upper" => Func::Upper,
            "count" => Func::Count,
            _ => Func::None,
        };
        let left = if func != Func::None && self.op(&["("]) {
            let Some(Tok::Word(f)) = self.peek().cloned() else {
                return err(format!("{low}() needs a field"));
            };
            self.at += 1;
            let mut l = Self::left(&f.to_ascii_lowercase()).ok_or_else(|| unknown(&f))?;
            l.func = func;
            if !self.op(&[")"]) {
                return err("A bracket is not closed");
            }
            Some(l)
        } else {
            Self::left(&low)
        };
        let compares = matches!(
            self.peek(),
            Some(Tok::Op(
                "==" | "==="
                    | "!="
                    | "!=="
                    | ">"
                    | "<"
                    | ">="
                    | "<="
                    | "="
                    | "~"
                    | "~="
                    | "&"
                    | "["
            ))
        ) || matches!(self.peek(), Some(Tok::Word(w)) if matches!(
            w.to_ascii_lowercase().as_str(),
            "eq" | "ne" | "gt" | "lt" | "ge" | "le" | "contains" | "matches" | "in"
        ));
        let Some(mut left) = left else {
            if compares {
                return Err(unknown(&word));
            }
            return self.plain(&word);
        };
        if !compares {
            // `ip` alone is the protocol, `ip ==` is the address
            if let Some(p) = Proto::from_filter(&low) {
                return Ok(Expr::Proto(p));
            }
            return Ok(Expr::Has(left));
        }
        if self.op(&["["]) {
            left.slice = Some(self.slice()?);
        }
        self.compare(left, &low)
    }

    fn left(name: &str) -> Option<Left> {
        let (field, proto) = if name == "frame" {
            (None, None)
        } else if let Some(f) = fields::find(name) {
            (Some(f.0), Proto::from_filter(name))
        } else {
            (None, Some(Proto::from_filter(name)?))
        };
        Some(Left {
            field,
            proto,
            func: Func::None,
            slice: None,
        })
    }

    /// `[start:length]`, `[start-end]` or `[index]`
    fn slice(&mut self) -> Result<(usize, Option<usize>), FilterError> {
        let bad = || err("A slice looks like [0:4] or [0-3]");
        let Some(Tok::Word(w)) = self.peek().cloned() else {
            return bad();
        };
        self.at += 1;
        if !self.op(&["]"]) {
            return bad();
        }
        let num = |s: &str| s.parse::<usize>().ok();
        let out = if let Some((a, b)) = w.split_once(':') {
            (
                num(a).or((a.is_empty()).then_some(0)),
                if b.is_empty() {
                    Some(None)
                } else {
                    num(b).map(Some)
                },
            )
        } else if let Some((a, b)) = w.split_once('-') {
            let (a, b) = (num(a), num(b));
            (a, a.zip(b).map(|(a, b)| Some((b + 1).saturating_sub(a))))
        } else {
            (num(&w), Some(Some(1)))
        };
        match out {
            (Some(a), Some(n)) => Ok((a, n)),
            _ => bad(),
        }
    }

    fn compare(&mut self, left: Left, name: &str) -> Result<Expr, FilterError> {
        if self.op(&["in"]) {
            return self.set(left);
        }
        let op = if self.op(&["==", "eq", "="]) {
            Op::Eq
        } else if self.op(&["==="]) {
            Op::AllEq
        } else if self.op(&["!=", "ne"]) {
            Op::Ne
        } else if self.op(&["!=="]) {
            Op::AnyNe
        } else if self.op(&[">=", "ge"]) {
            Op::Ge
        } else if self.op(&["<=", "le"]) {
            Op::Le
        } else if self.op(&[">", "gt"]) {
            Op::Gt
        } else if self.op(&["<", "lt"]) {
            Op::Lt
        } else if self.op(&["contains"]) {
            Op::Contains
        } else if self.op(&["matches", "~", "~="]) {
            Op::Matches
        } else if self.op(&["&"]) {
            Op::Bits
        } else {
            return Ok(Expr::Has(left));
        };
        let lit = self.literal(&left, op, name)?;
        Ok(Expr::Cmp(left, op, lit))
    }

    fn set(&mut self, left: Left) -> Result<Expr, FilterError> {
        if !self.op(&["{"]) {
            return err("A list looks like {80, 443} or {1..1024}");
        }
        let mut items = Vec::new();
        while !self.op(&["}"]) {
            if self.op(&[","]) {
                continue;
            }
            let (text, quoted) = match self.peek().cloned() {
                Some(Tok::Word(w)) => (w, false),
                Some(Tok::Str(s)) => (s, true),
                _ => return err("A list is not closed, add }"),
            };
            self.at += 1;
            let range = if quoted {
                None
            } else {
                text.split_once("..")
                    .map(|(a, b)| (a.to_string(), b.to_string()))
            };
            items.push(match range {
                Some((a, b)) => (lit(&left, &a)?, Some(lit(&left, &b)?)),
                None => (lit(&left, &text)?, None),
            });
        }
        if items.is_empty() {
            return err("The list is empty");
        }
        Ok(Expr::In(left, items))
    }

    fn literal(&mut self, left: &Left, op: Op, name: &str) -> Result<Lit, FilterError> {
        let (text, quoted) = match self.peek().cloned() {
            Some(Tok::Word(w)) => (w, false),
            Some(Tok::Str(s)) => (s, true),
            _ => return err(format!("What should {name} be compared with?")),
        };
        self.at += 1;
        match op {
            Op::Matches => {
                // like Wireshark: upper and lower case are the same unless asked otherwise
                let re = RegexBuilder::new(&text)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build();
                return match re {
                    Ok(r) => Ok(Lit::Re(Box::new(r))),
                    Err(_) => err(format!("\"{text}\" is not a valid pattern")),
                };
            }
            Op::Contains => {
                return Ok(
                    match bytes(&text).filter(|_| !quoted && text.contains(':')) {
                        Some(b) => Lit::Bytes(b),
                        None => Lit::Str(text),
                    },
                );
            }
            _ => {}
        }
        if !quoted
            && let Some(f) = fields::find(&text.to_ascii_lowercase()).filter(|_| text.contains('.'))
            && text.parse::<IpAddr>().is_err()
        {
            return Ok(Lit::Field(f.0));
        }
        lit(left, &text)
    }

    /// A word with no field: guess what was meant, and say so
    fn plain(&mut self, word: &str) -> Result<Expr, FilterError> {
        let left = |f: &'static str| Left {
            field: Some(f),
            proto: None,
            func: Func::None,
            slice: None,
        };
        if let Ok(net) = net(word) {
            self.reading.push(format!("ip.addr == {word}"));
            return Ok(Expr::Cmp(left("ip.addr"), Op::Eq, Lit::Net(net)));
        }
        if let Some(m) = bytes(word).filter(|m| m.len() == 6 && word.contains([':', '-'])) {
            self.reading.push(format!("eth.addr == {word}"));
            return Ok(Expr::Cmp(left("eth.addr"), Op::Eq, Lit::Mac(m)));
        }
        if let Some(p) = word
            .strip_prefix(':')
            .unwrap_or(word)
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
        {
            self.reading.push(format!("port == {p}"));
            return Ok(Expr::Cmp(left("port"), Op::Eq, Lit::Num(f64::from(p))));
        }
        let low = word.to_ascii_lowercase();
        if matches!(low.as_str(), "out" | "outgoing" | "outbound" | "sent") {
            self.reading.push("dir == out".to_string());
            return Ok(Expr::Cmp(left("dir"), Op::Eq, Lit::Str("out".into())));
        }
        if matches!(low.as_str(), "incoming" | "inbound" | "received") {
            self.reading.push("dir == in".to_string());
            return Ok(Expr::Cmp(left("dir"), Op::Eq, Lit::Str("in".into())));
        }
        if matches!(low.as_str(), "error" | "errors" | "problems") {
            self.reading.push("bad".to_string());
            return Ok(Expr::Has(left("bad")));
        }
        // `tcp.prt` is a typo, `github.com` is a name to look for
        if let Some((head, _)) = low.split_once('.')
            && (Proto::from_filter(head).is_some() || head == "frame")
        {
            return Err(unknown(word));
        }
        self.reading.push(format!("anything with \"{word}\""));
        Ok(Expr::Word(low))
    }
}

fn unknown(word: &str) -> FilterError {
    let fix = fields::closest(&word.to_ascii_lowercase());
    FilterError {
        message: match fix {
            Some(f) => format!("There is no field {word}. Did you mean {f}?"),
            None => format!("There is no field {word}"),
        },
        fix: fix.map(ToString::to_string),
    }
}

fn net(s: &str) -> Result<IpNet, ()> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    if s.contains('/') {
        return s.parse::<IpNet>().map_err(|_| ());
    }
    Err(())
}

/// `aa:bb:cc`, `aa-bb-cc` or `0xaabbcc`
fn bytes(s: &str) -> Option<Vec<u8>> {
    let plain: String = if let Some(h) = s.strip_prefix("0x") {
        h.to_string()
    } else {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.iter().any(|p| p.len() != 2) {
            return None;
        }
        parts.concat()
    };
    if plain.is_empty() || !plain.len().is_multiple_of(2) || !plain.is_ascii() {
        return None;
    }
    (0..plain.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&plain[i..i + 2], 16).ok())
        .collect()
}

fn number(s: &str) -> Option<f64> {
    if let Some(h) = s.strip_prefix("0x") {
        return u64::from_str_radix(h, 16).ok().map(|v| v as f64);
    }
    // sizes are easier to write as 10k or 2m
    let (n, mult) = match s.char_indices().last()? {
        (i, 'k' | 'K') => (&s[..i], 1000.0),
        (i, 'm' | 'M') => (&s[..i], 1e6),
        _ => (s, 1.0),
    };
    n.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(|v| v * mult)
}

fn lit(left: &Left, text: &str) -> Result<Lit, FilterError> {
    let ty = match (left.func, left.slice) {
        (Func::Len | Func::Count, _) => Ty::Num,
        (Func::Lower | Func::Upper, _) => Ty::Str,
        (_, Some(_)) => Ty::Bytes,
        _ => left.field.and_then(fields::find).map_or(Ty::Bytes, |f| f.1),
    };
    let bad = |what: &str| err(format!("{text} is not {what}"));
    match ty {
        Ty::Num => number(text)
            .map(Lit::Num)
            .map_or_else(|| bad("a number"), Ok),
        Ty::Ip => net(text)
            .map(Lit::Net)
            .or_else(|()| bad("an address, like 10.0.0.1 or 10.0.0.0/8")),
        Ty::Mac => bytes(text)
            .filter(|b| b.len() <= 6)
            .map(Lit::Mac)
            .map_or_else(|| bad("a MAC address, like aa:bb:cc:dd:ee:ff"), Ok),
        Ty::Bool => match text.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "set" => Ok(Lit::Bool(true)),
            "0" | "false" | "no" | "unset" => Ok(Lit::Bool(false)),
            _ => bad("true or false"),
        },
        Ty::Str => Ok(Lit::Str(text.to_string())),
        Ty::Bytes => Ok(bytes(text).map_or_else(|| Lit::Str(text.to_string()), Lit::Bytes)),
    }
}

/// Fields answered from the summary of a packet
const FAST: &[&str] = &[
    "ip.addr",
    "port",
    "process",
    "pid",
    "host",
    "country",
    "asn",
    "dir",
    "info",
    "stream",
    "bad",
    "marked",
    "note",
    "local",
    "broadcast",
    "frame.number",
    "frame.len",
    "frame.cap_len",
    "frame.time_relative",
    "eth.addr",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ip.ttl",
    "ipv6.addr",
    "ipv6.src",
    "ipv6.dst",
    "tcp.port",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
    "tcp.len",
    "tcp.seq",
    "tcp.ack",
    "tcp.flags",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
    "tcp.analysis.flags",
    "tcp.analysis.initial_rtt",
    "udp.port",
    "udp.srcport",
    "udp.dstport",
    "udp.stream",
];

fn is_fast(f: &str) -> bool {
    FAST.contains(&f) || Flags::TABLE.iter().any(|t| t.1 == f)
}

impl Filter {
    pub fn parse(text: &str) -> Result<Option<Filter>, FilterError> {
        let toks = lex(text)?;
        if toks.is_empty() {
            return Ok(None);
        }
        let mut p = Parser {
            toks,
            at: 0,
            reading: Vec::new(),
        };
        let expr = p.or().map_err(|mut e| {
            // offer the whole filter with the wrong name replaced
            if let Some(f) = &e.fix
                && let Some(Tok::Word(w)) = p.toks.get(p.at.saturating_sub(1))
            {
                e.fix = Some(text.replacen(w.as_str(), f, 1));
            }
            e
        })?;
        if let Some(t) = p.peek() {
            return err(match t {
                Tok::Op(o) => format!("{o} does not fit here"),
                Tok::Word(w) | Tok::Str(w) => format!("{w} does not fit here"),
            });
        }
        Ok(Some(Filter {
            expr,
            reading: (!p.reading.is_empty()).then(|| p.reading.join(" and ")),
        }))
    }

    pub fn matches(&self, f: &Facts) -> bool {
        eval(&self.expr, f)
    }
}

fn needs_tree(e: &Expr) -> bool {
    let left = |l: &Left| l.field.is_some_and(|f| !is_fast(f));
    match e {
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => needs_tree(a) || needs_tree(b),
        Expr::Not(a) => needs_tree(a),
        Expr::Proto(_) | Expr::Word(_) => false,
        Expr::Has(l) | Expr::In(l, _) => left(l),
        Expr::Cmp(l, _, r) => left(l) || matches!(r, Lit::Field(f) if !is_fast(f)),
    }
}

/// A packet and what is known around it
pub struct Facts<'a> {
    pub p: &'a Packet,
    pub s: Option<&'a Stream>,
    pub mark: Option<&'a Mark>,
    pub start_us: i64,
    pub link: Linktype,
    tree: OnceCell<Tree>,
}

impl<'a> Facts<'a> {
    pub fn new(
        p: &'a Packet,
        s: Option<&'a Stream>,
        mark: Option<&'a Mark>,
        start_us: i64,
        link: Linktype,
    ) -> Self {
        Self {
            p,
            s,
            mark,
            start_us,
            link,
            tree: OnceCell::new(),
        }
    }

    fn tree(&self) -> &Tree {
        self.tree.get_or_init(|| {
            dissect(
                &self.p.data,
                self.p.olen as usize,
                self.link,
                self.p.ctx.clone(),
            )
            .1
        })
    }

    fn values(&self, field: &str) -> Vec<Val> {
        if is_fast(field) {
            return self.fast(field);
        }
        // a packet without the protocol cannot have its fields: skip the dissection
        let head = field.split('.').next().unwrap_or("");
        if head != "x509"
            && let Some(p) = Proto::from_filter(head)
            && !self.p.protos.has(p)
            && !(p == Proto::Dns
                && [Proto::Mdns, Proto::Llmnr, Proto::Nbns]
                    .iter()
                    .any(|q| self.p.protos.has(*q)))
        {
            return Vec::new();
        }
        self.tree()
            .nodes
            .iter()
            .filter(|n| n.field == field)
            .map(|n| n.val.clone())
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn fast(&self, field: &str) -> Vec<Val> {
        let p = self.p;
        let ips = |v: [Option<IpAddr>; 2], v6: bool| -> Vec<Val> {
            v.into_iter()
                .flatten()
                .filter(|i| !v6 || i.is_ipv6())
                .map(Val::Ip)
                .collect()
        };
        let num = |v: u64| vec![Val::U(v)];
        let ports = |l4: Option<Proto>, src: bool, dst: bool| -> Vec<Val> {
            if p.l4.is_none() || l4.is_some_and(|l| p.l4 != Some(l)) {
                return Vec::new();
            }
            let mut v = Vec::new();
            if src {
                v.push(Val::U(p.sport.into()));
            }
            if dst {
                v.push(Val::U(p.dport.into()));
            }
            v
        };
        let flag = |b: u16| {
            p.tcp
                .map(|t| Val::B(t.flags & b != 0))
                .into_iter()
                .collect::<Vec<_>>()
        };
        let text = |s: Option<&str>| {
            s.filter(|s| !s.is_empty())
                .map(|s| Val::S(s.to_string()))
                .into_iter()
                .collect::<Vec<_>>()
        };
        let set = |b: bool| if b { vec![Val::B(true)] } else { Vec::new() };
        match field {
            "ip.addr" => ips([p.src, p.dst], false),
            "ip.src" => ips([p.src, None], false),
            "ip.dst" => ips([p.dst, None], false),
            "ipv6.addr" => ips([p.src, p.dst], true),
            "ipv6.src" => ips([p.src, None], true),
            "ipv6.dst" => ips([p.dst, None], true),
            "port" => ports(None, true, true),
            "tcp.port" => ports(Some(Proto::Tcp), true, true),
            "tcp.srcport" => ports(Some(Proto::Tcp), true, false),
            "tcp.dstport" => ports(Some(Proto::Tcp), false, true),
            "udp.port" => ports(Some(Proto::Udp), true, true),
            "udp.srcport" => ports(Some(Proto::Udp), true, false),
            "udp.dstport" => ports(Some(Proto::Udp), false, true),
            "process" => text(self.s.and_then(|s| s.owner.as_ref()).map(|o| &*o.name)),
            "pid" => self
                .s
                .and_then(|s| s.owner.as_ref())
                .map(|o| Val::U(o.pid.into()))
                .into_iter()
                .collect(),
            "host" => text(self.s.and_then(|s| s.host.as_deref())),
            "country" => text(self.s.map(|s| &*s.country)),
            "asn" => text(self.s.map(|s| &*s.asn)),
            "dir" => text(Some(match p.out {
                Some(true) => "out",
                Some(false) => "in",
                None => "other",
            })),
            "info" => text(Some(&p.info)),
            "stream" => p.stream.map(|s| Val::U(s.into())).into_iter().collect(),
            "tcp.stream" if p.l4 == Some(Proto::Tcp) => self.fast("stream"),
            "udp.stream" if p.l4 == Some(Proto::Udp) => self.fast("stream"),
            "bad" => set(p.flags.bad()),
            "marked" => set(self.mark.is_some_and(|m| m.marked)),
            "note" => text(self.mark.map(|m| m.note.as_str())),
            "local" => set([p.src, p.dst]
                .iter()
                .all(|i| i.is_none_or(|i| AddrScope::of(i) != AddrScope::Public))),
            "broadcast" => set(p.dmac.is_some_and(|m| m[0] & 1 == 1)
                || p.dst.is_some_and(|d| {
                    d.is_multicast() || matches!(d, IpAddr::V4(v) if v.is_broadcast())
                })),
            "frame.number" => num(p.no),
            "frame.len" => num(p.olen.into()),
            "frame.cap_len" => num(p.data.len() as u64),
            "frame.time_relative" => vec![Val::F((p.us - self.start_us) as f64 / 1e6)],
            "eth.addr" => [p.smac, p.dmac]
                .into_iter()
                .flatten()
                .map(Val::Mac)
                .collect(),
            "eth.src" => p.smac.map(Val::Mac).into_iter().collect(),
            "eth.dst" => p.dmac.map(Val::Mac).into_iter().collect(),
            "ip.ttl" => p.src.map(|_| Val::U(p.ttl.into())).into_iter().collect(),
            "tcp.len" => p.tcp.map(|t| Val::U(t.len.into())).into_iter().collect(),
            "tcp.seq" => p.tcp.map(|t| Val::U(t.seq.into())).into_iter().collect(),
            "tcp.ack" => p.tcp.map(|t| Val::U(t.ack.into())).into_iter().collect(),
            "tcp.flags" => p.tcp.map(|t| Val::U(t.flags.into())).into_iter().collect(),
            "tcp.flags.syn" => flag(SYN),
            "tcp.flags.ack" => flag(ACK),
            "tcp.flags.fin" => flag(FIN),
            "tcp.flags.reset" => flag(RST),
            "tcp.flags.push" => flag(PSH),
            "tcp.analysis.initial_rtt" => self
                .s
                .and_then(|s| s.rtt_us)
                .map(|r| Val::F(r as f64 / 1e6))
                .into_iter()
                .collect(),
            "tcp.analysis.flags" => set(Flags::TABLE
                .iter()
                .any(|t| t.2 && t.1.starts_with("tcp.") && p.flags.has(t.0))),
            f => Flags::TABLE
                .iter()
                .find(|t| t.1 == f)
                .map_or_else(Vec::new, |t| set(p.flags.has(t.0))),
        }
    }

    /// Words match whatever is visible in the list
    fn word(&self, w: &str) -> bool {
        let p = self.p;
        let has = |s: &str| s.to_lowercase().contains(w);
        has(&p.info)
            || has(p.proto.label())
            || p.src.is_some_and(|i| i.to_string().contains(w))
            || p.dst.is_some_and(|i| i.to_string().contains(w))
            || self.s.is_some_and(|s| {
                s.host.as_deref().is_some_and(has)
                    || s.owner.as_ref().is_some_and(|o| has(&o.name))
                    || has(&s.asn)
            })
            || self.mark.is_some_and(|m| has(&m.note))
    }
}

fn eval(e: &Expr, f: &Facts) -> bool {
    match e {
        // cheap side first, so a dissection only happens when it can matter
        Expr::And(a, b) => {
            let (a, b) = if needs_tree(a) && !needs_tree(b) {
                (b, a)
            } else {
                (a, b)
            };
            eval(a, f) && eval(b, f)
        }
        Expr::Or(a, b) => {
            let (a, b) = if needs_tree(a) && !needs_tree(b) {
                (b, a)
            } else {
                (a, b)
            };
            eval(a, f) || eval(b, f)
        }
        Expr::Xor(a, b) => eval(a, f) != eval(b, f),
        Expr::Not(a) => !eval(a, f),
        Expr::Proto(p) => f.p.protos.has(*p),
        Expr::Word(w) => f.word(w),
        Expr::Has(l) => match l.field.map(|x| f.values(x)) {
            // a flag that is present but not set does not count
            Some(v) => v.iter().any(|v| !matches!(v, Val::B(false))),
            None => l.proto.is_none_or(|p| f.p.protos.has(p)),
        },
        Expr::Cmp(l, op, r) => {
            let vals = left_values(l, f);
            if let Lit::Field(other) = r {
                let others = f.values(other);
                return vals.iter().any(|a| others.iter().any(|b| same(a, *op, b)));
            }
            match op {
                // every value has to differ: `ip.addr != x` hides host x, as people expect
                Op::Ne => !vals.is_empty() && vals.iter().all(|v| !test(v, Op::Eq, r)),
                Op::AllEq => !vals.is_empty() && vals.iter().all(|v| test(v, Op::Eq, r)),
                Op::AnyNe => vals.iter().any(|v| !test(v, Op::Eq, r)),
                _ => vals.iter().any(|v| test(v, *op, r)),
            }
        }
        Expr::In(l, items) => left_values(l, f).iter().any(|v| {
            items.iter().any(|(a, b)| match b {
                None => test(v, Op::Eq, a),
                Some(b) => test(v, Op::Ge, a) && test(v, Op::Le, b),
            })
        }),
    }
}

fn left_values(l: &Left, f: &Facts) -> Vec<Val> {
    let vals = match (l.field, l.proto) {
        (Some(x), _) => f.values(x),
        (None, None) => vec![Val::Bytes(f.p.data.to_vec())],
        (None, Some(p)) => {
            if !f.p.protos.has(p) {
                return Vec::new();
            }
            let t = f.tree();
            match t
                .nodes
                .iter()
                .find(|n| n.field == p.filter() && n.val == Val::None)
            {
                // everything from the start of the layer on
                Some(n) => {
                    let buf = if n.buf == 0 {
                        &f.p.data[..]
                    } else {
                        &t.bufs[n.buf - 1].1[..]
                    };
                    vec![Val::Bytes(buf.get(n.start..).unwrap_or_default().to_vec())]
                }
                None => vec![Val::Bytes(f.p.data.to_vec())],
            }
        }
    };
    if l.func == Func::Count {
        return vec![Val::U(vals.len() as u64)];
    }
    vals.into_iter()
        .map(|v| {
            let v = match l.slice {
                None => v,
                Some((at, n)) => {
                    let b = raw(&v);
                    let end = n.map_or(b.len(), |n| at.saturating_add(n)).min(b.len());
                    Val::Bytes(b.get(at..end).unwrap_or_default().to_vec())
                }
            };
            match (l.func, &v) {
                (Func::Len, Val::S(s)) => Val::U(s.chars().count() as u64),
                (Func::Len, _) => Val::U(raw(&v).len() as u64),
                (Func::Lower, Val::S(s)) => Val::S(s.to_lowercase()),
                (Func::Upper, Val::S(s)) => Val::S(s.to_uppercase()),
                _ => v,
            }
        })
        .collect()
}

fn raw(v: &Val) -> Vec<u8> {
    match v {
        Val::Bytes(b) => b.clone(),
        Val::S(s) => s.as_bytes().to_vec(),
        Val::Mac(m) => m.to_vec(),
        Val::Ip(IpAddr::V4(i)) => i.octets().to_vec(),
        Val::Ip(IpAddr::V6(i)) => i.octets().to_vec(),
        Val::U(n) => n.to_be_bytes().to_vec(),
        _ => Vec::new(),
    }
}

fn number_of(v: &Val) -> Option<f64> {
    match v {
        Val::U(n) => Some(*n as f64),
        Val::F(n) => Some(*n),
        Val::B(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

fn order<T: PartialOrd + ?Sized>(a: &T, op: Op, b: &T) -> bool {
    match op {
        Op::Gt => a > b,
        Op::Lt => a < b,
        Op::Ge => a >= b,
        Op::Le => a <= b,
        _ => a == b,
    }
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn test(v: &Val, op: Op, r: &Lit) -> bool {
    match (op, r) {
        (Op::Matches, Lit::Re(re)) => match v {
            Val::S(s) => re.is_match(s),
            Val::Bytes(b) => re.is_match(&String::from_utf8_lossy(b)),
            Val::Ip(i) => re.is_match(&i.to_string()),
            Val::Mac(m) => re.is_match(&crate::packets::tree::hex(m)),
            Val::U(n) => re.is_match(&n.to_string()),
            _ => false,
        },
        (Op::Contains, Lit::Str(s)) => match v {
            // names are the same in any case, and people type them in any case
            Val::S(t) => t.to_lowercase().contains(&s.to_lowercase()),
            Val::Ip(i) => i.to_string().contains(s),
            _ => find_bytes(&raw(v), s.as_bytes()),
        },
        (Op::Contains, Lit::Bytes(b)) => find_bytes(&raw(v), b),
        (Op::Bits, Lit::Num(n)) => number_of(v).is_some_and(|x| x as u64 & *n as u64 != 0),
        (_, Lit::Num(n)) => number_of(v).is_some_and(|x| order(&x, op, n)),
        (_, Lit::Bool(b)) => matches!(v, Val::B(x) if x == b),
        (Op::Eq, Lit::Net(n)) => matches!(v, Val::Ip(i) if n.contains(i)),
        (_, Lit::Net(n)) => {
            matches!(v, Val::Ip(i) if i.is_ipv4() == n.addr().is_ipv4() && order(i, op, &n.addr()))
        }
        (Op::Eq, Lit::Mac(m)) => matches!(v, Val::Mac(x) if x.starts_with(m)),
        (Op::Eq, Lit::Str(s)) => match v {
            Val::S(t) => t.eq_ignore_ascii_case(s),
            _ => raw(v) == s.as_bytes(),
        },
        (_, Lit::Str(s)) => matches!(v, Val::S(t) if order(t.as_str(), op, s.as_str())),
        (_, Lit::Bytes(b)) => order(&raw(v)[..], op, &b[..]),
        _ => false,
    }
}

fn same(a: &Val, op: Op, b: &Val) -> bool {
    if let (Some(x), Some(y)) = (number_of(a), number_of(b)) {
        return if matches!(op, Op::Ne | Op::AnyNe) {
            x != y
        } else {
            order(&x, op, &y)
        };
    }
    match op {
        Op::Ne | Op::AnyNe => a != b,
        Op::Contains => find_bytes(&raw(a), &raw(b)),
        _ => a == b,
    }
}

/// Text for a filter that selects one value of a field
pub fn expression(field: &str, v: &Val) -> Option<String> {
    Some(match v {
        Val::None if Proto::from_filter(field).is_some() => field.to_string(),
        Val::None => return None,
        Val::U(n) => format!("{field} == {n}"),
        Val::F(n) => format!("{field} == {n}"),
        Val::B(b) => format!("{field} == {}", u8::from(*b)),
        Val::S(s) => format!("{field} == \"{}\"", s.replace('"', "\\\"")),
        Val::Ip(i) => format!("{field} == {i}"),
        Val::Mac(m) => format!("{field} == {}", crate::packets::tree::hex(m)),
        Val::Bytes(b) if b.is_empty() || b.len() > 64 => return None,
        Val::Bytes(b) => format!("{field} == {}", crate::packets::tree::hex(b)),
    })
}
