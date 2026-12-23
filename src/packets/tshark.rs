//! Deep decode: hands a conversation to `tshark`, when installed, and shows its result.
//! That covers the thousands of protocols this program does not read itself

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::packets::tree::{Mood, Node, Val};

const TIMEOUT: Duration = Duration::from_secs(20);

/// How to get the program that does the deep decode
const INSTALL: &str = if cfg!(windows) {
    "tshark was not found. It comes with Wireshark, from wireshark.org"
} else {
    "tshark is not installed. Install it with: sudo apt install tshark"
};

/// Finds a program in the usual places
pub fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let (name, usual) = (
        format!("{name}.exe"),
        ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(|p| PathBuf::from(p).join("Wireshark")),
    );
    #[cfg(not(windows))]
    let name = name.to_string();
    #[cfg(not(windows))]
    let usual = ["/usr/bin", "/usr/local/bin"]
        .into_iter()
        .map(PathBuf::from);
    std::env::split_paths(&path)
        .chain(usual)
        .map(|d| d.join(&name))
        .find(|p| p.is_file())
}

/// Folder only this user can read, deleted when dropped
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> std::io::Result<Self> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("vensniffer-{}-{stamp:x}", std::process::id()));
        // the temporary folder of Windows is private to the user already
        #[cfg_attr(windows, allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        // fails when the name exists, so nobody can prepare it
        b.create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Decodes the last packet of a capture file. The earlier ones give it the context
pub fn decode(
    file: &Path,
    number: u64,
    keylog: Option<&Path>,
    frame: &[u8],
) -> Result<Vec<Node>, String> {
    let tshark = find("tshark").ok_or(INSTALL)?;
    let mut c = Command::new(tshark);
    #[cfg(windows)]
    {
        // no console window
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.arg("-r").arg(file).args([
        "-n",
        "-T",
        "pdml",
        "-Y",
        &format!("frame.number == {number}"),
    ]);
    if let Some(k) = keylog {
        c.arg("-o").arg(format!("tls.keylog_file:{}", k.display()));
    }
    let out = file.with_extension("pdml");
    let to = std::fs::File::create(&out).map_err(|e| e.to_string())?;
    let mut child = c
        .stdin(Stdio::null())
        .stdout(to)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("tshark did not start: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("tshark took too long".to_string());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let text = std::fs::read(&out).map_err(|e| e.to_string())?;
    let nodes = parse(&String::from_utf8_lossy(&text), frame);
    if nodes.is_empty() {
        return Err("tshark gave no result for this packet".to_string());
    }
    Ok(nodes)
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e < 12) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let name = &rest[1..end];
        let c = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            n => n
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| n.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => out.push(if c.is_control() { ' ' } else { c }),
            None => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    let key = format!("{name}=\"");
    loop {
        let i = tag[from..].find(&key)? + from;
        // `name=` must not match inside `showname=`
        if tag[..i].ends_with(' ') {
            let v = &tag[i + key.len()..];
            return v.split('"').next();
        }
        from = i + key.len();
    }
}

/// Reads the PDML of one packet into display lines
pub fn parse(xml: &str, frame: &[u8]) -> Vec<Node> {
    let mut nodes = Vec::new();
    let mut depth: u8 = 0;
    // subtrees left out: hidden fields and the frame summary
    let mut hidden: Option<u8> = None;
    let Some(start) = xml.find("<packet>") else {
        return nodes;
    };
    for tag in xml[start..].split('<').skip(2) {
        let tag = tag.split('>').next().unwrap_or("");
        if tag.starts_with("/packet") || nodes.len() > 20_000 {
            break;
        }
        if tag.starts_with('/') {
            depth = depth.saturating_sub(1);
            if hidden == Some(depth) {
                hidden = None;
            }
            continue;
        }
        if !(tag.starts_with("proto ") || tag.starts_with("field ")) {
            continue;
        }
        let name = attr(tag, "name").unwrap_or("");
        let skip = attr(tag, "hide") == Some("yes") || name == "geninfo";
        if hidden.is_none() && !skip {
            let label = attr(tag, "showname")
                .or_else(|| attr(tag, "show"))
                .unwrap_or(name);
            let show = attr(tag, "show").unwrap_or("");
            let num = |k: &str| {
                attr(tag, k)
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0)
            };
            let (pos, size) = (num("pos"), num("size"));
            // positions can refer to reassembled data: only trust them when the bytes agree
            let fits = pos + size <= frame.len()
                && attr(tag, "value").is_none_or(|v| {
                    frame.get(pos..pos + size).is_some_and(|b| {
                        v.len() != b.len() * 2
                            || v.eq_ignore_ascii_case(&crate::packets::tree::hex_plain(b))
                    })
                });
            let label = unescape(label);
            nodes.push(Node {
                label: if label.is_empty() {
                    name.to_string()
                } else {
                    label
                },
                field: Cow::Owned(name.to_string()),
                val: if show.is_empty() {
                    Val::None
                } else {
                    Val::S(unescape(show))
                },
                start: if fits { pos } else { 0 },
                len: if fits { size } else { 0 },
                buf: 0,
                depth,
                mood: if name.starts_with("_ws.malformed") {
                    Mood::Bad
                } else if name.starts_with("_ws.expert") {
                    Mood::Warn
                } else if size == 0 {
                    Mood::Derived
                } else {
                    Mood::Plain
                },
            });
        } else if hidden.is_none() {
            hidden = Some(depth);
        }
        if tag.ends_with('/') {
            if hidden == Some(depth) {
                hidden = None;
            }
        } else {
            depth = depth.saturating_add(1);
        }
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pdml() {
        let xml = r#"<?xml version="1.0"?><pdml><packet>
  <proto name="geninfo" pos="0" showname="General" size="4"><field name="num" pos="0" show="1" size="4"/></proto>
  <proto name="ip" showname="IP &lt;v4&gt; &amp; more" size="2" pos="1">
    <field name="ip.ttl" showname="TTL: 64" size="1" pos="1" show="64" value="40"/>
    <field name="ip.addr" showname="hidden" hide="yes" size="1" pos="1" show="x" value="40"/>
    <field name="tcp.x" showname="elsewhere" size="1" pos="1" show="1" value="99"/>
  </proto>
  <proto name="data" showname="Data" size="1" pos="2"/>
</packet></pdml>"#;
        let n = parse(xml, &[0, 0x40, 7]);
        let got: Vec<_> = n
            .iter()
            .map(|n| (n.depth, n.label.as_str(), n.start, n.len))
            .collect();
        assert_eq!(
            got,
            [
                (0, "IP <v4> & more", 1, 2),
                (1, "TTL: 64", 1, 1),
                (1, "elsewhere", 0, 0),
                (0, "Data", 2, 1)
            ]
        );
    }

    #[test]
    fn test_scratch_is_private_and_removed() {
        let s = Scratch::new().unwrap();
        let dir = s.0.clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::write(dir.join("x"), b"1").unwrap();
        drop(s);
        assert!(!dir.exists());
    }
}
