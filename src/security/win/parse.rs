//! Readers for the text and file formats of Windows that the deep scan goes through

/// One scheduled task, from `schtasks /query /xml`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Task {
    pub name: String,
    pub command: String,
    pub author: String,
    pub hidden: bool,
    pub enabled: bool,
    pub system: bool,
}

/// One event of the event log, from `wevtutil /f:xml`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub id: u32,
    pub time: String,
    pub data: Vec<(String, String)>,
}

impl Event {
    pub fn get(&self, name: &str) -> &str {
        self.data
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Text of the first `<tag>`, with or without attributes
fn tag<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let mut from = 0;
    loop {
        let at = from + s[from..].find(&open)? + open.len();
        let rest = &s[at..];
        if rest.starts_with(['>', ' ']) {
            let (head, body) = rest.split_once('>')?;
            if head.ends_with('/') {
                return Some("");
            }
            return body.split_once(&format!("</{name}>")).map(|(v, _)| v);
        }
        from = at;
    }
}

pub fn tasks(xml: &str) -> Vec<Task> {
    let mut out = Vec::new();
    for part in xml.split("<!--").skip(1) {
        let Some((name, body)) = part.split_once("-->") else {
            continue;
        };
        let value = |t: &str| tag(body, t).map_or_default(|v| unescape(v.trim()));
        let settings = tag(body, "Settings").unwrap_or_default();
        let is = |t: &str| tag(settings, t).map(str::trim);
        let user = value("UserId");
        for exec in body.split("<Exec").skip(1) {
            let exec = exec.split("</Exec>").next().unwrap_or_default();
            let command = tag(exec, "Command").map_or_default(|v| unescape(v.trim()));
            let arguments = tag(exec, "Arguments").map_or_default(|v| unescape(v.trim()));
            if command.is_empty() {
                continue;
            }
            let quoted = if command.contains(' ') && !command.starts_with('"') {
                format!("\"{command}\"")
            } else {
                command
            };
            out.push(Task {
                name: name.trim().to_string(),
                command: format!("{quoted} {arguments}").trim().to_string(),
                author: value("Author"),
                hidden: is("Hidden") == Some("true"),
                enabled: is("Enabled") != Some("false"),
                system: user == "S-1-5-18" || user.eq_ignore_ascii_case("system"),
            });
        }
    }
    out
}

pub fn events(xml: &str) -> Vec<Event> {
    xml.split("<Event ")
        .skip(1)
        .filter_map(|e| {
            let id = tag(e, "EventID")?.trim().parse().ok()?;
            let time = e
                .split_once("SystemTime=")
                .and_then(|(_, v)| v.get(1..20))
                .map_or_default(|t| t.replace('T', " "));
            let mut data = Vec::new();
            for d in e.split("<Data").skip(1) {
                let Some((head, body)) = d.split_once('>') else {
                    continue;
                };
                let name = head
                    .split_once("Name=")
                    .map_or_default(|(_, n)| n.trim_matches(['\'', '"', '/', ' ']).to_string());
                let value = if head.ends_with('/') {
                    ""
                } else {
                    body.split("</Data>").next().unwrap_or_default()
                };
                data.push((name, unescape(value)));
            }
            Some(Event { id, time, data })
        })
        .collect()
}

/// Names the hosts file sends somewhere, with the address
pub fn hosts(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default())
        .flat_map(|l| {
            let mut w = l.split_whitespace();
            let ip = w.next().unwrap_or_default().to_string();
            w.map(|n| (ip.clone(), n.to_lowercase()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Account name without the parts that say nothing: this computer and the ones Windows brings along
pub fn short_user(user: &str, computer: &str) -> String {
    match user.split_once('\\') {
        Some((domain, name))
            if domain.eq_ignore_ascii_case(computer)
                || domain.eq_ignore_ascii_case("NT AUTHORITY") =>
        {
            name.to_string()
        }
        _ => user.to_string(),
    }
}

/// Web address a downloaded file came from, out of its `Zone.Identifier` stream
pub fn origin(zone: &str) -> Option<String> {
    let value = |k: &str| {
        zone.lines()
            .find_map(|l| l.trim().strip_prefix(k))
            .map(str::trim)
            .filter(|v| v.starts_with("http"))
            .map(str::to_string)
    };
    value("HostUrl=")
        .or_else(|| value("ReferrerUrl="))
        .or_else(|| {
            zone.lines()
                .any(|l| matches!(l.trim(), "ZoneId=3" | "ZoneId=4"))
                .then(|| "the internet".to_string())
        })
}

/// Replaces `%NAME%` and the prefixes the kernel uses in driver paths
pub fn expand(s: &str, env: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s.trim();
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        if let Some((v, end)) = tail
            .find('%')
            .and_then(|end| Some((env(&tail[..end])?, end)))
        {
            out.push_str(&v);
            rest = &tail[end + 1..];
        } else {
            out.push('%');
            rest = tail;
        }
    }
    out.push_str(rest);
    let root = env("SystemRoot").unwrap_or_else(|| r"C:\Windows".to_string());
    let low = out.to_lowercase();
    if low.starts_with(r"\??\") {
        out = out[4..].to_string();
    } else if low.starts_with(r"\systemroot\") {
        out = format!("{root}{}", &out[11..]);
    } else if low.starts_with(r"system32\") || low.starts_with(r"syswow64\") {
        out = format!(r"{root}\{out}");
    }
    out
}

const PROGRAM_ENDS: &[&str] = &[
    ".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".msi", ".dll", ".sys", ".ocx", ".cpl", ".py", ".pyw", ".pl", ".rb", ".jar", ".lnk",
];

/// Splits a command line in its program and the rest. A path with spaces does not need quotes, so
/// the first known ending counts
pub fn split_command(cmd: &str) -> (String, String) {
    let c = cmd.trim();
    if let Some(rest) = c.strip_prefix('"') {
        let (p, r) = rest.split_once('"').unwrap_or((rest, ""));
        return (p.to_string(), r.trim().to_string());
    }
    // ASCII only, so positions stay the same in both
    let low = c.to_ascii_lowercase();
    let end = PROGRAM_ENDS
        .iter()
        .filter_map(|e| {
            low.match_indices(e)
                .map(|(i, _)| i + e.len())
                .find(|i| low[*i..].is_empty() || low[*i..].starts_with([' ', ',', '"', '\t']))
        })
        .min();
    if let Some(i) = end {
        (c[..i].to_string(), c[i..].trim().to_string())
    } else {
        let (p, r) = c.split_once(' ').unwrap_or((c, ""));
        (p.to_string(), r.trim().to_string())
    }
}

pub fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_lowercase()
}

/// Programs that only carry out what a file in their arguments says
const HOSTS: &[&str] = &[
    "rundll32",
    "regsvr32",
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "python",
    "pythonw",
    "java",
    "javaw",
    "node",
    "perl",
    "ruby",
    "msiexec",
    "conhost",
    "forfiles",
    "explorer",
];

/// The file that really gets to run: a script or library behind `rundll32` and its like, else the
/// program itself
pub fn payload(cmd: &str) -> String {
    let (program, args) = split_command(cmd);
    let name = file_name(&program);
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    if HOSTS.contains(&stem) {
        let mut rest = args.as_str();
        while !rest.is_empty() {
            // the piece from the first drive letter or quote on
            let at = rest
                .char_indices()
                .find(|(i, c)| {
                    *c == '"' || (rest[*i..].get(1..3) == Some(":\\") && c.is_ascii_alphabetic())
                })
                .map(|(i, _)| i);
            let Some(at) = at else { break };
            let (p, r) = split_command(&rest[at..]);
            let p = p.split(',').next().unwrap_or_default().to_string();
            let known = PROGRAM_ENDS
                .iter()
                .any(|e| p.to_ascii_lowercase().ends_with(e));
            if known && p.contains('\\') {
                return p;
            }
            if r.len() >= rest.len() {
                break;
            }
            rest = &args[args.len() - r.len()..];
        }
    }
    program
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Path out of a list of shell items: a drive, then folders and the file by their long names
fn item_list(b: &[u8]) -> String {
    let mut path = String::new();
    let mut at = 0;
    while let Some(size) = u16_at(b, at).filter(|s| *s > 2) {
        let Some(item) = b.get(at..at + size) else {
            break;
        };
        at += size;
        match item[2] & 0x70 {
            0x20 => {
                let name: Vec<u8> = item[3..].iter().copied().take_while(|c| *c != 0).collect();
                path = String::from_utf8_lossy(&name).into_owned();
            }
            0x30 => {
                // the long name is in an extra block that starts four bytes before its mark
                let block = item
                    .windows(4)
                    .position(|w| w == [4, 0, 0xef, 0xbe])
                    .and_then(|i| i.checked_sub(4));
                let long = block.and_then(|i| {
                    let from = match u16_at(item, i + 2)? {
                        0..=6 => 20,
                        7 => 38,
                        8 => 42,
                        _ => 46,
                    };
                    let units: Vec<u16> = item
                        .get(i + from..)?
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .take_while(|c| *c != 0)
                        .collect();
                    (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
                });
                let name = long.unwrap_or_else(|| {
                    let short: Vec<u8> = item
                        .iter()
                        .skip(14)
                        .copied()
                        .take_while(|c| *c != 0)
                        .collect();
                    String::from_utf8_lossy(&short).into_owned()
                });
                if !path.is_empty() && !path.ends_with('\\') {
                    path.push('\\');
                }
                path.push_str(&name);
            }
            _ => {}
        }
    }
    // without a drive it points to something that is not a file, such as a printer
    if path.get(1..2) == Some(":") {
        path
    } else {
        String::new()
    }
}

/// Program and arguments a shortcut starts (MS-SHLLINK)
pub fn shortcut(b: &[u8]) -> Option<String> {
    if u32_at(b, 0)? != 0x4c {
        return None;
    }
    let flags = u32_at(b, 0x14)?;
    let mut at = 0x4c;
    let mut items = String::new();
    if flags & 1 != 0 {
        let size = u16_at(b, at)?;
        items = item_list(b.get(at + 2..at + 2 + size)?);
        at += 2 + size;
    }
    let mut path = String::new();
    if flags & 2 != 0 {
        let size = u32_at(b, at)?;
        let info = b.get(at..at + size)?;
        // VolumeIDAndLocalBasePath
        if u32_at(info, 8)? & 1 != 0 {
            let head = u32_at(info, 4)?;
            path = if head >= 0x24 {
                let from = u32_at(info, 0x1c)?;
                let units: Vec<u16> = info
                    .get(from..)?
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|c| *c != 0)
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                let from = u32_at(info, 0x10)?;
                let text = info.get(from..)?;
                let n = text.iter().position(|c| *c == 0).unwrap_or(text.len());
                String::from_utf8_lossy(&text[..n]).into_owned()
            };
        }
        at += size;
    }
    let wide = flags & 0x80 != 0;
    let mut texts = [const { String::new() }; 4];
    // description, relative path, working folder, arguments
    for (i, bit) in [4, 8, 0x10, 0x20].into_iter().enumerate() {
        if flags & bit == 0 {
            continue;
        }
        let n = u16_at(b, at)?;
        at += 2;
        let len = if wide { n * 2 } else { n };
        let raw = b.get(at..at + len)?;
        texts[i] = if wide {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        at += len;
    }
    if path.is_empty() {
        path = if items.is_empty() {
            texts[1].clone()
        } else {
            items
        };
    }
    (!path.is_empty()).then(|| format!("\"{path}\" {}", texts[3]).trim().to_string())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::many_single_char_names,
    clippy::items_after_statements
)]
mod tests {
    use super::*;

    #[test]
    fn test_tasks_and_events() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
<!-- \Updater -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>PC\me</Author></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals>
  <Settings><Hidden>true</Hidden><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>C:\Program Files\A\a.exe</Command><Arguments>-x &quot;1&quot; &amp; 2</Arguments></Exec></Actions>
</Task>
<!-- \Off -->
<Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>b.exe</Command></Exec><ComHandler/></Actions></Task>
</Tasks>"#;
        let t = tasks(xml);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].name, r"\Updater");
        assert_eq!(t[0].command, r#""C:\Program Files\A\a.exe" -x "1" & 2"#);
        assert!(t[0].hidden && t[0].enabled && t[0].system);
        assert_eq!((t[1].command.as_str(), t[1].enabled), ("b.exe", false));

        let e = events(
            "<Event xmlns='http://x'><System><EventID Qualifiers='0'>4625</EventID><TimeCreated SystemTime='2026-12-20T10:11:12.1234567Z'/></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>203.0.113.5</Data><Data Name='Empty'/></EventData></Event>",
        );
        assert_eq!((e[0].id, e[0].time.as_str()), (4625, "2026-12-20 10:11:12"));
        assert_eq!(
            (
                e[0].get("TargetUserName"),
                e[0].get("IpAddress"),
                e[0].get("Empty")
            ),
            ("admin", "203.0.113.5", "")
        );
    }

    #[test]
    fn test_command_lines() {
        let env = |n: &str| match n.to_lowercase().as_str() {
            "systemroot" => Some(r"C:\Windows".to_string()),
            "appdata" => Some(r"C:\Users\me\AppData\Roaming".to_string()),
            _ => None,
        };
        assert_eq!(
            expand(r"%SystemRoot%\system32\svchost.exe -k x", env),
            r"C:\Windows\system32\svchost.exe -k x"
        );
        assert_eq!(
            expand(r"\SystemRoot\System32\drivers\a.sys", env),
            r"C:\Windows\System32\drivers\a.sys"
        );
        assert_eq!(
            expand(r"System32\drivers\a.sys", env),
            r"C:\Windows\System32\drivers\a.sys"
        );
        assert_eq!(expand(r"\??\C:\x\a.sys", env), r"C:\x\a.sys");
        assert_eq!(expand("100% %nope% x", env), "100% %nope% x");
        let s = |c| split_command(c).0;
        assert_eq!(
            s(r#""C:\Program Files\A B\a.exe" /q"#),
            r"C:\Program Files\A B\a.exe"
        );
        assert_eq!(
            s(r"C:\Program Files\A B\a.exe /q x.exe"),
            r"C:\Program Files\A B\a.exe"
        );
        assert_eq!(s("notepad"), "notepad");
        for (c, want) in [
            (
                r"rundll32.exe C:\Users\me\x y\z.dll,Start",
                r"C:\Users\me\x y\z.dll",
            ),
            (
                r#"C:\Windows\System32\wscript.exe //B "C:\Users\me\a.vbs" 1"#,
                r"C:\Users\me\a.vbs",
            ),
            (
                r#"powershell.exe -ep bypass -w hidden -File "C:\ProgramData\u.ps1""#,
                r"C:\ProgramData\u.ps1",
            ),
            (r#"cmd.exe /c "echo hi" & C:\t\run.bat"#, r"C:\t\run.bat"),
            (r"C:\a\b.exe C:\c.dll", r"C:\a\b.exe"),
            ("powershell -nop", "powershell"),
        ] {
            assert_eq!(payload(c), want, "{c}");
        }
    }

    #[test]
    fn test_hosts_and_origin() {
        let h = hosts("# comment\n127.0.0.1 localhost\n0.0.0.0 a.example B.example # x\n\n");
        assert_eq!(h.len(), 3);
        assert_eq!(h[2], ("0.0.0.0".to_string(), "b.example".to_string()));
        assert_eq!(short_user(r"MY-PC\eve", "my-pc"), "eve");
        assert_eq!(short_user(r"NT AUTHORITY\SYSTEM", "MY-PC"), "SYSTEM");
        assert_eq!(short_user(r"CORP\eve", "MY-PC"), r"CORP\eve");
        assert_eq!(origin("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a/\r\nHostUrl=https://b/x.exe\r\n").as_deref(), Some("https://b/x.exe"));
        assert_eq!(
            origin("[ZoneTransfer]\nZoneId=3\nHostUrl=about:internet").as_deref(),
            Some("the internet")
        );
        assert_eq!(origin("[ZoneTransfer]\nZoneId=1"), None);
    }

    #[test]
    fn test_shortcut() {
        // header, link info with a local path, then arguments
        let mut b = vec![0u8; 0x4c];
        b[0] = 0x4c;
        b[0x14] = 2 | 0x20 | 0x80;
        let path = b"C:\\Users\\me\\a.exe\0";
        let size = 0x1c + path.len();
        let mut info = vec![0u8; 0x1c];
        info[0] = u8::try_from(size).unwrap();
        info[4] = 0x1c;
        info[8] = 1;
        info[0x10] = 0x1c;
        info.extend(path);
        b.extend(info);
        b.extend([2, 0, b'-', 0, b'x', 0]);
        assert_eq!(shortcut(&b).as_deref(), Some(r#""C:\Users\me\a.exe" -x"#));
        // cut anywhere it must not panic
        for n in 0..b.len() {
            let _ = shortcut(&b[..n]);
        }
        assert_eq!(shortcut(b"not a link"), None);

        // the way installers write them: no path, only shell items
        let item = |kind: u8, name: &str| {
            let mut i = vec![0, 0, kind];
            i.resize(14, 0);
            i.extend(b"SHORT~1\0");
            let start = i.len();
            i.extend([0, 0, 9, 0, 4, 0, 0xef, 0xbe]);
            i.resize(start + 46, 0);
            i.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            i[0] = u8::try_from(i.len()).unwrap();
            i
        };
        let mut list = vec![0x19, 0, 0x2f];
        list.extend(b"C:\\");
        list.resize(0x19, 0);
        list.extend(item(0x31, "Program Files"));
        list.extend(item(0x32, "My App.exe"));
        list.extend([0, 0]);
        let mut b = vec![0u8; 0x4c];
        b[0] = 0x4c;
        b[0x14] = 1 | 0x20 | 0x80;
        b.extend(u16::try_from(list.len()).unwrap().to_le_bytes());
        b.extend(&list);
        b.extend([2, 0, b'-', 0, b't', 0]);
        assert_eq!(
            shortcut(&b).as_deref(),
            Some(r#""C:\Program Files\My App.exe" -t"#)
        );
        for n in 0..b.len() {
            let _ = shortcut(&b[..n]);
        }
    }
}
