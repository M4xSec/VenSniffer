//! Live indicators on Windows, evaluated on every process and socket snapshot.
//!
//! The rules follow how Windows itself starts its core programs (path, parent, arguments), who
//! signed a program and where it runs from, and what attackers do with the tools that are already
//! there. They only read the snapshot, so they are tested on every system

use std::collections::HashMap;

use crate::security::findings::{Category, Finding, Severity};
use crate::security::procfs::ProcessInfo;
use crate::security::rules::{HOT_CPU_PERCENT, HOT_CPU_SCANS, describe, network_rules, pid_id};
use crate::security::snapshot::SystemSnapshot;
use crate::security::sockets::{AddrScope, SockState};
use crate::security::win::commands;

/// Core program of Windows: name, folders it lives in, and the programs that start it. Empty when
/// many do
struct Core {
    name: &'static str,
    dirs: &'static [&'static str],
    parents: &'static [&'static str],
}

const SYS: &[&str] = &[r"\windows\system32\", r"\windows\syswow64\"];
const SYS_ONLY: &[&str] = &[r"\windows\system32\"];

const CORE: &[Core] = &[
    Core {
        name: "smss.exe",
        dirs: SYS_ONLY,
        parents: &["system", "smss.exe"],
    },
    Core {
        name: "csrss.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "wininit.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "winlogon.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "services.exe",
        dirs: SYS_ONLY,
        parents: &["wininit.exe"],
    },
    Core {
        name: "lsass.exe",
        dirs: SYS_ONLY,
        parents: &["wininit.exe"],
    },
    Core {
        name: "lsaiso.exe",
        dirs: SYS_ONLY,
        parents: &["wininit.exe"],
    },
    Core {
        name: "svchost.exe",
        dirs: SYS,
        parents: &[
            "services.exe",
            "msmpeng.exe",
            "mrt.exe",
            "svchost.exe",
            "ngen.exe",
            "tiworker.exe",
        ],
    },
    Core {
        name: "spoolsv.exe",
        dirs: SYS_ONLY,
        parents: &["services.exe"],
    },
    Core {
        name: "taskhostw.exe",
        dirs: SYS_ONLY,
        parents: &["svchost.exe"],
    },
    Core {
        name: "sihost.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "dwm.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "fontdrvhost.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "conhost.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "dllhost.exe",
        dirs: SYS,
        parents: &[],
    },
    Core {
        name: "rundll32.exe",
        dirs: SYS,
        parents: &[],
    },
    Core {
        name: "regsvr32.exe",
        dirs: SYS,
        parents: &[],
    },
    Core {
        name: "runtimebroker.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "audiodg.exe",
        dirs: SYS_ONLY,
        parents: &[],
    },
    Core {
        name: "wmiprvse.exe",
        dirs: &[r"\windows\system32\wbem\", r"\windows\syswow64\wbem\"],
        parents: &[],
    },
    Core {
        name: "explorer.exe",
        dirs: &[r"\windows\", r"\windows\syswow64\"],
        parents: &[],
    },
];

/// Programs that run commands or scripts
const SHELLS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];
/// Windows tools that load or fetch code for somebody else
const HELPERS: &[&str] = &[
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "certutil.exe",
    "msbuild.exe",
    "installutil.exe",
    "cmstp.exe",
    "wmic.exe",
    "hh.exe",
];
/// Programs that open documents from strangers
const DOCUMENT_APPS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "mspub.exe",
    "msaccess.exe",
    "visio.exe",
    "eqnedt32.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitpdfreader.exe",
];
/// Services that answer requests from the network
const SERVERS: &[&str] = &[
    "w3wp.exe",
    "httpd.exe",
    "nginx.exe",
    "php-cgi.exe",
    "tomcat8.exe",
    "tomcat9.exe",
    "tomcat10.exe",
    "sqlservr.exe",
    "mysqld.exe",
    "mariadbd.exe",
    "postgres.exe",
    "redis-server.exe",
    "mongod.exe",
    "umworkerprocess.exe",
    "beasvc.exe",
];
/// Attack tools and miners by their usual names
const BAD_NAMES: &[(&str, &str)] = &[
    ("mimikatz", "T1003.001"),
    ("lazagne", "T1555"),
    ("sharphound", "T1087.002"),
    ("rubeus", "T1558"),
    ("psexesvc", "T1569.002"),
    ("paexec", "T1569.002"),
    ("nanodump", "T1003.001"),
    ("winpeas", "T1082"),
    ("xmrig", "T1496"),
    ("xmr-stak", "T1496"),
    ("nbminer", "T1496"),
    ("lolminer", "T1496"),
    ("t-rex", "T1496"),
    ("phoenixminer", "T1496"),
    ("nanominer", "T1496"),
    ("srbminer", "T1496"),
    ("ngrok", "T1572"),
];

pub fn lower(s: &str) -> String {
    s.trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_lowercase()
}

/// Path without its drive letter
fn no_drive(p: &str) -> &str {
    p.get(2..)
        .filter(|_| p.as_bytes().get(1) == Some(&b':'))
        .unwrap_or(p)
}

/// Folders anybody can write to and nobody installs programs in
pub fn odd_folder(path: &str) -> Option<&'static str> {
    let l = lower(path);
    let p = no_drive(&l);
    for (dir, what) in [
        (r"\appdata\local\temp\", "the temporary folder"),
        (r"\windows\temp\", "the temporary folder of Windows"),
        (r"\users\public\", "the public user folder"),
        (r"\$recycle.bin\", "the recycle bin"),
        (r"\perflogs\", "a log folder"),
        (r"\windows\tasks\", "the folder for scheduled tasks"),
        (r"\windows\debug\", "a log folder"),
        (
            r"\windows\system32\spool\drivers\color\",
            "a folder for colour profiles",
        ),
        (r"\windows\tracing\", "a log folder"),
    ] {
        if p.contains(dir) {
            return Some(what);
        }
    }
    None
}

/// Folders a program can be written to without administrator rights
pub fn user_writable(path: &str) -> bool {
    let l = lower(path);
    let p = no_drive(&l);
    odd_folder(path).is_some() || p.starts_with(r"\users\") || p.starts_with(r"\programdata\")
}

/// The name a reader takes it for: `svch0st.exe` and `Isass.exe` turn into the real ones
fn looks_like(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'I' | '|' => 'l',
            '5' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect::<String>()
        .replace("rn", "m")
        .replace("vv", "w")
}

/// Same letters in a slightly different order, or one letter off
#[allow(clippy::many_single_char_names)]
fn nearly(a: &str, b: &str) -> bool {
    let (x, y): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if x.len().abs_diff(y.len()) > 1 || x == y {
        return false;
    }
    let start = x.iter().zip(&y).take_while(|(a, b)| a == b).count();
    let end = x
        .iter()
        .rev()
        .zip(y.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (n, m) = (x.len(), y.len());
    match n.cmp(&m) {
        // one changed letter, or two neighbours swapped
        std::cmp::Ordering::Equal => {
            start + end + 1 >= n
                || (start + end + 2 >= n
                    && x.get(start) == y.get(start + 1)
                    && x.get(start + 1) == y.get(start))
        }
        std::cmp::Ordering::Less => start + end >= n,
        std::cmp::Ordering::Greater => start + end >= m,
    }
}

/// Parent that really started the process: ids are reused, so the parent has to be older
fn parent<'a>(snap: &'a SystemSnapshot, p: &ProcessInfo) -> Option<&'a ProcessInfo> {
    snap.processes
        .get(&p.ppid)
        .filter(|q| q.pid != p.pid && q.start_ticks <= p.start_ticks)
}

pub fn evaluate(snap: &SystemSnapshot, hot_scans: &HashMap<u32, u32>) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in snap
        .processes
        .values()
        .filter(|p| !p.kernel_thread && p.pid != std::process::id())
    {
        process_rules(snap, p, &mut out);
        if hot_scans.get(&p.pid).copied().unwrap_or(0) >= HOT_CPU_SCANS && !p.trust.is_signed() {
            out.push(Finding::new(
                format!("hot-cpu:{}", p.exe.as_deref().unwrap_or(&p.name)),
                Severity::Low,
                Category::Process,
                "Sustained high CPU usage",
                format!(
                    "{} has used more than {HOT_CPU_PERCENT:.0}% of a core for {}+ seconds; cryptominers behave like this",
                    describe(p),
                    HOT_CPU_SCANS * 2
                ),
                "T1496",
                Some(p.pid),
            ));
        }
    }
    socket_rules(snap, &mut out);
    capture_rules(snap, &mut out);
    network_rules(snap, &mut out);
    for s in snap.sessions.iter().filter(|s| s.is_remote()) {
        out.push(Finding::new(
            format!("remote-session:{}:{}:{}", s.user, s.line, s.since),
            Severity::Info,
            Category::Network,
            "Remote Desktop session open",
            format!(
                "{} is logged in on {} from {} - check it is you or someone you expect",
                s.user,
                s.line,
                s.addr.map_or_else(|| s.host.clone(), |a| a.to_string())
            ),
            "T1021.001",
            None,
        ));
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    out
}

#[allow(clippy::too_many_lines)]
fn process_rules(snap: &SystemSnapshot, p: &ProcessInfo, out: &mut Vec<Finding>) {
    let name = p.name.to_lowercase();
    let exe = p.exe.as_deref().map_or_default(lower);
    let path = no_drive(&exe);
    let cmd = p.cmdline_str();
    let par = parent(snap, p);
    let par_name = par.map_or_default(|q| q.name.to_lowercase());
    let mut add = |rule: &str,
                   sev: Severity,
                   cat: Category,
                   title: String,
                   detail: String,
                   mitre: &'static str| {
        out.push(Finding::new(
            pid_id(rule, p.pid),
            sev,
            cat,
            title,
            detail,
            mitre,
            Some(p.pid),
        ));
    };

    if let Some(c) = CORE.iter().find(|c| c.name == name) {
        let dir = path.rfind('\\').map_or("", |i| &path[..=i]);
        if !exe.is_empty() && !c.dirs.contains(&dir) && !path.starts_with(r"\windows\winsxs\") {
            add(
                "fake-core",
                Severity::Critical,
                Category::Process,
                format!("Fake {}", p.name),
                format!(
                    "{} carries the name of a core Windows program but runs from {exe}",
                    describe(p)
                ),
                "T1036.005",
            );
        } else if !c.parents.is_empty()
            && !par_name.is_empty()
            && !c.parents.contains(&par_name.as_str())
        {
            add(
                "wrong-parent",
                Severity::High,
                Category::Process,
                format!("{} started by the wrong program", p.name),
                format!(
                    "{} was started by {} (pid {}), but Windows starts it from {}. Malware starts real Windows programs to hide inside them",
                    describe(p),
                    par_name,
                    p.ppid,
                    c.parents[0]
                ),
                "T1055.012",
            );
        } else if name == "svchost.exe"
            && !p.cmdline.is_empty()
            && !cmd.to_lowercase().contains("-k")
        {
            add(
                "bare-svchost",
                Severity::High,
                Category::Process,
                "svchost.exe without a service".to_string(),
                format!(
                    "{} runs no service group, which Windows never does. Malware uses it as a shell to hide in",
                    describe(p)
                ),
                "T1055.012",
            );
        }
    } else if !p.trust.is_signed() {
        let seen = looks_like(&p.name);
        let twin = CORE
            .iter()
            .filter(|c| c.name.len() >= 9)
            .find(|c| seen == c.name || nearly(&name, c.name));
        if let Some(c) = twin {
            add(
                "look-alike",
                Severity::High,
                Category::Process,
                format!("Name made to look like {}", c.name),
                format!(
                    "{} is one letter away from {}, a core Windows program",
                    describe(p),
                    c.name
                ),
                "T1036.005",
            );
        }
    }

    if p.name.contains('\u{202e}') {
        add(
            "rtlo",
            Severity::Critical,
            Category::Process,
            "File name written backwards to hide its type".to_string(),
            format!(
                "{} contains a hidden character that reverses the text after it",
                describe(p)
            ),
            "T1036.002",
        );
    }
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".scr"))
        .unwrap_or(&name);
    if [
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip", ".mp4",
    ]
    .iter()
    .any(|e| stem.ends_with(e))
        && stem != name
    {
        add(
            "double-extension",
            Severity::High,
            Category::Process,
            "Program dressed up as a document".to_string(),
            format!(
                "{} hides its real type behind a second extension",
                describe(p)
            ),
            "T1036.007",
        );
    }
    if let Some((bad, mitre)) = BAD_NAMES
        .iter()
        .find(|b| stem == b.0 || stem.starts_with(&format!("{}-", b.0)))
    {
        let service = matches!(*bad, "psexesvc" | "paexec" | "ngrok");
        add(
            "bad-name",
            if service {
                Severity::Medium
            } else {
                Severity::Critical
            },
            Category::Process,
            if service {
                "Remote control tool running".to_string()
            } else if *mitre == "T1496" {
                "Cryptominer running".to_string()
            } else {
                "Attack tool running".to_string()
            },
            format!("{} has the name of {bad}", describe(p)),
            mitre,
        );
    }

    // where it runs from, and who signed it
    if let Some(what) = p.exe.as_deref().and_then(odd_folder) {
        let temp = what.starts_with("the temporary");
        let sev = match (p.trust.is_signed(), temp, p.trust.is_bad()) {
            // installers unpack themselves there
            (true, true, _) => None,
            (true, false, _) => Some(Severity::Low),
            (_, true, false) => Some(Severity::Medium),
            _ => Some(Severity::High),
        };
        if let Some(sev) = sev {
            add(
                "odd-folder",
                sev,
                Category::Process,
                format!("Program running from {what}"),
                format!("{} runs {exe}. Signature: {}", describe(p), p.trust.label()),
                "T1036.005",
            );
        }
    } else if p.trust.is_bad()
        && (path.starts_with(r"\windows\system32\") || path.starts_with(r"\windows\syswow64\"))
    {
        add(
            "unsigned-system",
            Severity::High,
            Category::Integrity,
            "Unsigned program in the system folder".to_string(),
            format!(
                "{} runs {exe}. Signature: {}. Everything Windows puts there is signed",
                describe(p),
                p.trust.label()
            ),
            "T1036.005",
        );
    } else if let crate::security::trust::Trust::Invalid(why) = &p.trust {
        let changed = why.contains("changed");
        add(
            "bad-signature",
            if changed {
                Severity::High
            } else {
                Severity::Low
            },
            Category::Integrity,
            if changed {
                "Signed program was changed"
            } else {
                "Signature does not hold"
            }
            .to_string(),
            format!("{} runs {exe}: {why}", describe(p)),
            "T1553.002",
        );
    }
    if p.uid == 18
        && p.exe.as_deref().is_some_and(user_writable)
        && !p.trust.is_signed()
        && odd_folder(&exe).is_none()
    {
        add(
            "system-from-user",
            Severity::High,
            Category::Process,
            "Runs as SYSTEM from a folder users can write to".to_string(),
            format!(
                "{} has full control of the computer, but any program of the user can replace {exe}",
                describe(p)
            ),
            "T1574",
        );
    }

    // who started a shell
    let shell = SHELLS.contains(&name.as_str());
    if shell || HELPERS.contains(&name.as_str()) {
        if DOCUMENT_APPS.contains(&par_name.as_str()) {
            add(
                "document-shell",
                Severity::High,
                Category::Process,
                "A document started a program".to_string(),
                format!(
                    "{par_name} started {}. That is how malicious attachments begin",
                    describe(p)
                ),
                "T1566.001",
            );
        } else if SERVERS.contains(&par_name.as_str()) {
            add(
                "server-shell",
                Severity::High,
                Category::Process,
                "A server started a shell".to_string(),
                format!(
                    "{par_name} started {}. Web shells and database attacks look like this",
                    describe(p)
                ),
                "T1505.003",
            );
        } else if shell && par_name == "wmiprvse.exe" {
            add(
                "wmi-shell",
                Severity::Medium,
                Category::Process,
                "Shell started through WMI".to_string(),
                format!(
                    "{} was started from another program or computer through WMI",
                    describe(p)
                ),
                "T1047",
            );
        } else if shell && par_name == "services.exe" {
            add(
                "service-shell",
                Severity::High,
                Category::Process,
                "Shell started as a service".to_string(),
                format!(
                    "{} runs as a service. Remote attack tools start their commands this way",
                    describe(p)
                ),
                "T1569.002",
            );
        }
    }
    if let Some(v) = commands::judge(&cmd) {
        // what an encoded command does is all that matters about it
        let decoded = commands::encoded_command(&cmd).map_or_default(|t| {
            let t: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
            format!(". Decoded: {}", t.chars().take(300).collect::<String>())
        });
        add(
            "command",
            v.severity,
            Category::Process,
            format!("Command that {}", v.reason),
            format!("{}{decoded}", describe(p)),
            v.mitre,
        );
    }
}

/// Programs that have no business on the internet, and unsigned ones that are
fn socket_rules(snap: &SystemSnapshot, out: &mut Vec<Finding>) {
    for s in &snap.sockets {
        let Some(p) = snap.owner(s) else { continue };
        let name = p.name.to_lowercase();
        let quiet = matches!(
            name.as_str(),
            "rundll32.exe"
                | "regsvr32.exe"
                | "notepad.exe"
                | "calc.exe"
                | "calculatorapp.exe"
                | "mshta.exe"
                | "wscript.exe"
                | "cscript.exe"
                | "cmd.exe"
                | "installutil.exe"
                | "regasm.exe"
                | "msbuild.exe"
                | "wmic.exe"
                | "certutil.exe"
                | "dllhost.exe"
                | "conhost.exe"
        );
        let shell = matches!(name.as_str(), "powershell.exe" | "pwsh.exe");
        if s.state != SockState::Established
            || s.remote_scope() != AddrScope::Public
            || !(quiet || shell)
        {
            continue;
        }
        out.push(Finding::new(
            pid_id("odd-online", p.pid),
            if quiet {
                Severity::High
            } else {
                Severity::Medium
            },
            Category::Network,
            format!("{} talks to the internet", p.name),
            format!(
                "{} is connected to {}. Normally it has no reason to be online",
                describe(p),
                s.remote
            ),
            "T1071",
            Some(p.pid),
        ));
    }
    out.dedup_by(|a, b| a.id == b.id);
}

/// Known users of capture libraries
const CAPTURE_TOOLS: &[&str] = &[
    "vensniffer.exe",
    "wireshark.exe",
    "dumpcap.exe",
    "tshark.exe",
    "rawshark.exe",
    "windump.exe",
    "nmap.exe",
    "zenmap.exe",
    "npcapwatchdog.exe",
    "goodbyedpi.exe",
    "clumsy.exe",
];

fn capture_rules(snap: &SystemSnapshot, out: &mut Vec<Finding>) {
    for p in snap.link_sockets.iter().filter_map(|l| snap.link_owner(l)) {
        if CAPTURE_TOOLS.contains(&p.name.to_lowercase().as_str()) {
            continue;
        }
        out.push(Finding::new(
            format!("capture:{}", p.exe.as_deref().map_or_default(lower)),
            if p.trust.is_signed() {
                Severity::Low
            } else {
                Severity::High
            },
            Category::Network,
            "Unexpected program can read network traffic",
            format!(
                "{} loaded a packet capture library. Fine for a network tool you use",
                describe(p)
            ),
            "T1040",
            Some(p.pid),
        ));
    }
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
    use crate::security::sockets::{Direction, Proto, SocketEntry};
    use crate::security::trust::Trust;

    fn ms() -> Trust {
        Trust::Signed("Microsoft Windows".into())
    }

    fn proc_(pid: u32, ppid: u32, exe: &str, cmd: &str, trust: Trust) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            name: exe.rsplit('\\').next().unwrap().to_string(),
            exe: Some(exe.to_string()),
            cmdline: vec![cmd.to_string()],
            user: r"PC\me".to_string(),
            uid: 1001,
            euid: 1001,
            start_ticks: u64::from(pid),
            trust,
            ..ProcessInfo::default()
        }
    }

    fn system() -> Vec<ProcessInfo> {
        let s = |f: &str| format!(r"C:\Windows\System32\{f}");
        vec![
            proc_(500, 400, &s("wininit.exe"), "wininit.exe", ms()),
            proc_(600, 500, &s("services.exe"), &s("services.exe"), ms()),
            proc_(610, 500, &s("lsass.exe"), &s("lsass.exe"), ms()),
            proc_(
                700,
                600,
                &s("svchost.exe"),
                &format!("{} -k netsvcs -p", s("svchost.exe")),
                ms(),
            ),
            proc_(
                900,
                890,
                r"C:\Windows\explorer.exe",
                r"C:\Windows\Explorer.EXE",
                ms(),
            ),
            proc_(
                910,
                900,
                r"C:\Program Files\Mozilla Firefox\firefox.exe",
                "firefox.exe",
                Trust::Signed("Mozilla Corporation".into()),
            ),
            proc_(920, 900, &s("cmd.exe"), "cmd.exe", ms()),
            proc_(
                930,
                920,
                r"C:\Users\me\dev\tool.exe",
                "tool.exe",
                Trust::Unsigned,
            ),
            // the service is not readable without rights: no path is no reason for an alarm
            ProcessInfo {
                exe: None,
                cmdline: vec![],
                ..proc_(710, 600, &s("svchost.exe"), "", Trust::Unknown)
            },
        ]
    }

    fn snap(extra: Vec<ProcessInfo>, sockets: Vec<(u32, &str)>) -> SystemSnapshot {
        let mut all = system();
        all.extend(extra);
        let mut s = SystemSnapshot {
            processes: all.into_iter().map(|p| (p.pid, p)).collect(),
            ..SystemSnapshot::default()
        };
        for (i, (pid, remote)) in sockets.into_iter().enumerate() {
            let inode = i as u64 + 1;
            s.sockets.push(SocketEntry {
                proto: Proto::Tcp,
                local: "192.168.1.5:50000".parse().unwrap(),
                remote: remote.parse().unwrap(),
                state: SockState::Established,
                uid: 0,
                inode,
                direction: Direction::Outbound,
            });
            s.socket_owner.insert(inode, pid);
        }
        s
    }

    fn found(
        extra: Vec<ProcessInfo>,
        sockets: Vec<(u32, &str)>,
    ) -> Vec<(String, Severity, &'static str)> {
        evaluate(&snap(extra, sockets), &HashMap::new())
            .into_iter()
            .map(|f| {
                (
                    f.id.split(':').next().unwrap().to_string(),
                    f.severity,
                    f.mitre,
                )
            })
            .collect()
    }

    #[test]
    fn test_a_normal_desktop_raises_nothing() {
        assert_eq!(
            found(
                vec![],
                vec![(910, "93.184.216.34:443"), (700, "93.184.216.34:443")]
            ),
            []
        );
    }

    #[test]
    fn test_fake_and_misused_system_programs() {
        let one = |p: ProcessInfo| {
            found(vec![p], vec![])
                .into_iter()
                .map(|f| f.0)
                .collect::<Vec<_>>()
        };
        let sys = r"C:\Windows\System32\";
        assert_eq!(
            one(proc_(
                1000,
                900,
                r"C:\Users\me\AppData\Roaming\svchost.exe",
                "svchost.exe",
                Trust::Unsigned
            )),
            ["fake-core"]
        );
        assert_eq!(
            one(proc_(
                1000,
                900,
                &format!("{sys}svchost.exe"),
                "svchost.exe -k x",
                ms()
            )),
            ["wrong-parent"]
        );
        assert_eq!(
            one(proc_(
                1000,
                600,
                &format!("{sys}svchost.exe"),
                "svchost.exe",
                ms()
            )),
            ["bare-svchost"]
        );
        for n in [
            "svch0st.exe",
            "scvhost.exe",
            "svchosts.exe",
            "Isass.exe",
            "expiorer.exe",
            "csrsss.exe",
        ] {
            assert_eq!(
                one(proc_(
                    1000,
                    900,
                    &format!(r"C:\Program Files\x\{n}"),
                    n,
                    Trust::Unsigned
                )),
                ["look-alike"],
                "{n}"
            );
        }
        // an older process that reused the id of the parent proves nothing
        let mut reused = proc_(
            1000,
            900,
            &format!("{sys}svchost.exe"),
            "svchost.exe -k x",
            ms(),
        );
        reused.start_ticks = 5;
        assert!(one(reused).is_empty());
    }

    #[test]
    fn test_folders_and_signatures() {
        let one = |exe: &str, t: Trust| {
            let name = exe.rsplit('\\').next().unwrap();
            found(vec![proc_(1000, 900, exe, name, t)], vec![])
                .into_iter()
                .map(|f| (f.0, f.1))
                .collect::<Vec<_>>()
        };
        let temp = r"C:\Users\me\AppData\Local\Temp\a\setup.exe";
        assert_eq!(one(temp, Trust::Signed("Vendor".into())), []);
        assert_eq!(
            one(temp, Trust::Unsigned),
            [("odd-folder".into(), Severity::High)]
        );
        assert_eq!(
            one(temp, Trust::Unknown),
            [("odd-folder".into(), Severity::Medium)]
        );
        assert_eq!(
            one(r"C:\Users\Public\x.exe", Trust::Unsigned)[0].1,
            Severity::High
        );
        assert_eq!(
            one(r"C:\Windows\System32\winhlp64.exe", Trust::Unsigned)[0].0,
            "unsigned-system"
        );
        let changed = Trust::Invalid("the file was changed after it was signed".into());
        assert_eq!(
            one(r"C:\Program Files\App\app.exe", changed),
            [("bad-signature".into(), Severity::High)]
        );
        assert_eq!(
            one(r"C:\Users\me\Downloads\invoice.pdf.exe", Trust::Unsigned)[0].0,
            "double-extension"
        );
        assert_eq!(
            one(r"C:\tools\mimikatz.exe", Trust::Unsigned)[0],
            ("bad-name".into(), Severity::Critical)
        );
    }

    #[test]
    fn test_who_starts_a_shell() {
        let sys = r"C:\Windows\System32\";
        let word = proc_(
            1000,
            900,
            r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "WINWORD.EXE a.docm",
            Trust::Signed("Microsoft Corporation".into()),
        );
        let ps = proc_(
            1001,
            1000,
            &format!(r"{sys}WindowsPowerShell\v1.0\powershell.exe"),
            "powershell",
            ms(),
        );
        assert_eq!(
            found(vec![word, ps], vec![]),
            [("document-shell".into(), Severity::High, "T1566.001")]
        );
        let iis = proc_(
            1000,
            700,
            &format!(r"{sys}inetsrv\w3wp.exe"),
            "w3wp.exe",
            ms(),
        );
        let cmd = proc_(
            1001,
            1000,
            &format!("{sys}cmd.exe"),
            "cmd.exe /c whoami",
            ms(),
        );
        assert_eq!(found(vec![iis, cmd], vec![])[0].2, "T1505.003");
        let cmd = proc_(1001, 600, &format!("{sys}cmd.exe"), "cmd.exe /c x", ms());
        assert_eq!(found(vec![cmd], vec![])[0].0, "service-shell");
    }

    #[test]
    fn test_encoded_command_is_shown_in_clear() {
        // "whoami /all" in base64 of UTF-16
        let cmd = "powershell -nop -w hidden -enc dwBoAG8AYQBtAGkAIAAvAGEAbABsAA==";
        let exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let f = evaluate(
            &snap(vec![proc_(1000, 900, exe, cmd, ms())], vec![]),
            &HashMap::new(),
        );
        assert_eq!(f.len(), 1);
        assert!(
            f[0].detail.ends_with("Decoded: whoami /all"),
            "{}",
            f[0].detail
        );
    }

    #[test]
    fn test_quiet_programs_online() {
        let run = proc_(
            1000,
            900,
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe x.dll,Start",
            ms(),
        );
        assert_eq!(
            found(vec![run.clone()], vec![(1000, "203.0.113.5:443")]),
            [("odd-online".into(), Severity::High, "T1071")]
        );
        assert_eq!(found(vec![run], vec![(1000, "192.168.1.9:443")]), []);
    }
}
