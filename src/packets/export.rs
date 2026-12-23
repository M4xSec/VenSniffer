//! Packets written to files: pcapng, CSV, JSON

use std::io::{self, Write};

use crate::packets::engine::Core;
use crate::packets::record::Packet;
use crate::packets::stream::Stream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pcapng,
    Csv,
    Json,
}

impl Format {
    pub fn ext(self) -> &'static str {
        match self {
            Format::Pcapng => "pcapng",
            Format::Csv => "csv",
            Format::Json => "json",
        }
    }
}

fn option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    let len = value.len().min(65_535);
    out.extend(code.to_le_bytes());
    out.extend((len as u16).to_le_bytes());
    out.extend(&value[..len]);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn block(kind: u32, mut body: Vec<u8>) -> Vec<u8> {
    body.resize(body.len().next_multiple_of(4), 0);
    let len = (body.len() + 12) as u32;
    let mut out = kind.to_le_bytes().to_vec();
    out.extend(len.to_le_bytes());
    out.extend(body);
    out.extend(len.to_le_bytes());
    out
}

/// pcapng with your notes and the program of each packet as comments, which every version of
/// Wireshark shows, and the process ID where version 5 looks for it. Version 5 also knows
/// blocks that describe a process, but older versions list those as packets. Nothing else about
/// this computer is written
pub fn pcapng<'a>(
    out: &mut dyn Write,
    core: &'a Core,
    packets: impl Iterator<Item = &'a Packet>,
) -> io::Result<u64> {
    let mut b = 0x1A2B_3C4Du32.to_le_bytes().to_vec();
    b.extend(1u16.to_le_bytes());
    b.extend(0u16.to_le_bytes());
    b.extend((-1i64).to_le_bytes());
    option(&mut b, 4, b"VenSniffer");
    option(&mut b, 0, b"");
    out.write_all(&block(0x0A0D_0D0A, b))?;
    let mut b = (core.link.0 as u16).to_le_bytes().to_vec();
    b.extend([0, 0]);
    b.extend(0u32.to_le_bytes());
    out.write_all(&block(1, b))?;
    let mut count = 0;
    for p in packets {
        let owner = p
            .stream
            .and_then(|s| core.streams.get(&s))
            .and_then(|s| s.owner.as_ref());
        let us = p.us as u64;
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend(((us >> 32) as u32).to_le_bytes());
        b.extend((us as u32).to_le_bytes());
        b.extend((p.data.len() as u32).to_le_bytes());
        b.extend(p.olen.to_le_bytes());
        b.extend(&p.data[..]);
        b.resize(b.len().next_multiple_of(4), 0);
        let before = b.len();
        if let Some(m) = core.marks.get(&p.no).filter(|m| !m.note.is_empty()) {
            option(&mut b, 1, m.note.as_bytes());
        }
        if let Some(o) = owner {
            option(
                &mut b,
                1,
                format!("Program: {} (pid {})", o.name, o.pid).as_bytes(),
            );
            let mut v = o.pid.to_le_bytes().to_vec();
            v.extend([0; 4]);
            option(&mut b, 8, &v);
        }
        if b.len() > before {
            option(&mut b, 0, b"");
        }
        out.write_all(&block(6, b))?;
        count += 1;
    }
    Ok(count)
}

/// Columns of the packet list, as text
pub struct Row {
    pub no: u64,
    pub time: f64,
    pub src: String,
    pub dst: String,
    pub proto: &'static str,
    pub len: u32,
    pub process: String,
    pub pid: Option<u32>,
    pub host: String,
    pub info: String,
    pub note: String,
}

pub fn row(core: &Core, p: &Packet) -> Row {
    let s: Option<&Stream> = p.stream.and_then(|s| core.streams.get(&s));
    let owner = s.and_then(|s| s.owner.as_ref());
    Row {
        no: p.no,
        time: (p.us - core.start_us.unwrap_or(p.us)) as f64 / 1e6,
        src: p.end(true),
        dst: p.end(false),
        proto: p.proto.label(),
        len: p.olen,
        process: owner.map(|o| o.name.to_string()).unwrap_or_default(),
        pid: owner.map(|o| o.pid),
        host: s
            .and_then(|s| s.host.as_deref())
            .unwrap_or_default()
            .to_string(),
        info: p.info.to_string(),
        note: core
            .marks
            .get(&p.no)
            .map(|m| m.note.clone())
            .unwrap_or_default(),
    }
}

/// Quotes a cell. A leading formula character is defused, since captured text ends up in
/// spreadsheets and the other side of a connection chooses it
fn cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '@', '\t', '\r']) || (s.starts_with('-') && s.len() > 1) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn csv<'a>(
    out: &mut dyn Write,
    core: &'a Core,
    packets: impl Iterator<Item = &'a Packet>,
) -> io::Result<u64> {
    writeln!(
        out,
        "No,Time,Source,Destination,Protocol,Length,Process,PID,Host,Info,Note"
    )?;
    let mut n = 0;
    for p in packets {
        let r = row(core, p);
        writeln!(
            out,
            "{},{:.6},{},{},{},{},{},{},{},{},{}",
            r.no,
            r.time,
            cell(&r.src),
            cell(&r.dst),
            r.proto,
            r.len,
            cell(&r.process),
            r.pid.map(|p| p.to_string()).unwrap_or_default(),
            cell(&r.host),
            cell(&r.info),
            cell(&r.note)
        )?;
        n += 1;
    }
    Ok(n)
}

pub fn json<'a>(
    out: &mut dyn Write,
    core: &'a Core,
    packets: impl Iterator<Item = &'a Packet>,
) -> io::Result<u64> {
    let mut n = 0;
    write!(out, "[")?;
    for p in packets {
        let r = row(core, p);
        let v = serde_json::json!({
            "no": r.no, "time": r.time, "src": r.src, "dst": r.dst, "protocol": r.proto,
            "length": r.len, "process": r.process, "pid": r.pid, "host": r.host,
            "info": r.info, "note": r.note,
        });
        write!(out, "{}\n{v}", if n == 0 { "" } else { "," })?;
        n += 1;
    }
    writeln!(out, "\n]")?;
    Ok(n)
}

/// Offset, hex and text, like `hexdump -C`
pub fn hexdump(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for (i, line) in b.chunks(16).enumerate() {
        let hex: Vec<String> = line.iter().map(|x| format!("{x:02x}")).collect();
        let text: String = line
            .iter()
            .map(|x| {
                if x.is_ascii_graphic() || *x == b' ' {
                    char::from(*x)
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(s, "{:06x}  {:<47}  {text}", i * 16, hex.join(" "));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::filter::Mark;
    use crate::packets::tests::{Net, browse, load};

    #[test]
    fn test_pcapng_can_be_read_back() {
        let mut n = Net::new();
        browse(&mut n);
        n.core.marks.insert(
            3,
            Mark {
                marked: true,
                note: "first contact".into(),
            },
        );
        n.core.set_owners(vec![crate::packets::record::SocketOwner {
            l4: crate::packets::proto::Proto::Tcp,
            local: (None, 50_000),
            remote: None,
            pid: 4242,
            name: "curl".into(),
        }]);
        let mut v = Vec::new();
        assert_eq!(pcapng(&mut v, &n.core, n.core.packets.iter()).unwrap(), 9);
        assert!(v.windows(13).any(|w| w == b"first contact"));
        assert!(v.windows(24).any(|w| w == b"Program: curl (pid 4242)"));
        let path =
            std::env::temp_dir().join(format!("vensniffer-test-{}.pcapng", std::process::id()));
        std::fs::write(&path, &v).unwrap();
        let core = load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(core.packets.len(), 9);
        for (a, b) in core.packets.iter().zip(&n.core.packets) {
            assert_eq!(
                (a.us, a.olen, &a.data, &a.info),
                (b.us, b.olen, &b.data, &b.info)
            );
        }
    }

    #[test]
    fn test_csv_quotes_and_defuses_formulas() {
        assert_eq!(cell("a,b \"c\""), "\"a,b \"\"c\"\"\"");
        assert_eq!(cell("=cmd()"), "'=cmd()");
        assert_eq!(cell("-"), "-");
        let mut n = Net::new();
        browse(&mut n);
        let mut v = Vec::new();
        csv(&mut v, &n.core, n.core.packets.iter()).unwrap();
        let text = String::from_utf8(v).unwrap();
        assert_eq!(text.lines().count(), 10);
        assert!(
            text.lines()
                .nth(6)
                .unwrap()
                .contains("GET example.com/a?b=1")
        );
        let mut v = Vec::new();
        json(&mut v, &n.core, n.core.packets.iter()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&v).unwrap();
        assert_eq!(v[8]["no"], 9);
    }

    #[test]
    fn test_hexdump() {
        assert_eq!(
            hexdump(b"GET / HTTP/1.1\r\nX"),
            "000000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..\n\
             000010  58                                               X\n"
        );
    }
}
