//! Deep scan on Windows: everything that starts by itself, security settings, event logs,
//! signatures of running programs, hidden processes and injected code

use std::collections::{BTreeMap, HashMap};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use vensniffer_windows as win;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RegType,
};
use winreg::{RegKey, RegValue};

use crate::security::findings::{Category, Finding, Severity};
use crate::security::report::{DeepScanReport, InventoryItem};
use crate::security::trust::Trust;
use crate::security::win::collect::{snapshot, trust};
use crate::security::win::parse::{self, Event, expand, file_name, payload};
use crate::security::win::persistence::{self as judge, Entry, Settings};
use crate::security::win::rules::lower;

/// Do not flash a console window
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Longest wait for one of the tools of Windows
const TOOL_TIMEOUT: Duration = Duration::from_secs(60);
/// Process ids tried when looking for hidden ones
const PROBE_MAX_PID: u32 = 131_072;

const HKLM: &RegKey = &RegKey::predef(HKEY_LOCAL_MACHINE);
const HKCU: &RegKey = &RegKey::predef(HKEY_CURRENT_USER);

const CV: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CONTROL: &str = r"SYSTEM\CurrentControlSet\Control";
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn windows_dir() -> PathBuf {
    env("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
}

/// Text of a registry value of any type, lists with one item per line
fn text(v: &RegValue) -> String {
    let wide = |b: &[u8]| {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match v.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ | RegType::REG_LINK => wide(&v.bytes)
            .split('\0')
            .next()
            .unwrap_or_default()
            .to_string(),
        RegType::REG_MULTI_SZ => wide(&v.bytes)
            .split('\0')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        RegType::REG_DWORD => v
            .bytes
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map_or_else(String::new, |b| u32::from_le_bytes(b).to_string()),
        _ => String::new(),
    }
}

fn value(key: &RegKey, name: &str) -> Option<String> {
    key.get_raw_value(name).ok().map(|v| text(&v))
}

/// Output of a tool of Windows, always by its full path so nothing else can take its place
fn run(tool: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(windows_dir().join("System32").join(tool))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let mut pipe = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut pipe, &mut b);
        let _ = tx.send(b);
    });
    let out = rx.recv_timeout(TOOL_TIMEOUT).ok();
    let _ = child.kill();
    let ok = child.wait().is_ok_and(|s| s.success());
    let b = out?;
    if !ok && b.is_empty() {
        return None;
    }
    // some tools write UTF-16 when they are asked for XML
    Some(if b.starts_with(&[0xff, 0xfe]) || b.get(1) == Some(&0) {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&b).into_owned()
    })
}

struct Scan {
    report: DeepScanReport,
    entries: Vec<Entry>,
    now: SystemTime,
}

impl Scan {
    fn item(&mut self, kind: &'static str, location: &str, entry: &str, days: Option<u64>) {
        self.report.inventory.push(InventoryItem {
            kind,
            location: location.to_string(),
            entry: entry.to_string(),
            modified_days: days,
        });
    }

    fn unreadable(&mut self, what: &str) {
        self.report.unreadable.push(what.to_string());
    }

    fn age(&self, path: &Path) -> Option<u64> {
        let m = std::fs::metadata(path).ok()?.modified().ok()?;
        Some(self.now.duration_since(m).unwrap_or_default().as_secs() / 86_400)
    }

    /// Finds the file behind a command. Bare names are looked up where Windows would
    fn resolve(&self, command: &str) -> String {
        let p = payload(command);
        if p.contains('\\') || p.is_empty() {
            return if Path::new(&p).extension().is_none() && !Path::new(&p).is_file() {
                format!("{p}.exe")
            } else {
                p
            };
        }
        let sys = windows_dir();
        for dir in [
            sys.join("System32"),
            sys.join(r"System32\drivers"),
            sys.clone(),
            sys.join(r"System32\WindowsPowerShell\v1.0"),
        ] {
            for name in [p.clone(), format!("{p}.exe"), format!("{p}.dll")] {
                let f = dir.join(name);
                if f.is_file() {
                    return f.to_string_lossy().into_owned();
                }
            }
        }
        p
    }

    /// Notes something that starts by itself
    fn autostart(
        &mut self,
        kind: &'static str,
        location: &str,
        name: &str,
        command: &str,
        mitre: &'static str,
    ) {
        let command = expand(command, env);
        if command.is_empty() {
            return;
        }
        let file = self.resolve(&command);
        let there = Path::new(&file).is_file();
        let days = self.age(Path::new(&file));
        let trust = if there {
            trust(&file).0
        } else {
            Trust::Unknown
        };
        self.item(
            kind,
            location,
            &format!(
                "{name}: {command} [{}]",
                match &trust {
                    Trust::Signed(by) if by.is_empty() => "signed".to_string(),
                    Trust::Signed(by) => format!("signed by {by}"),
                    _ if !there => "file not found".to_string(),
                    t => format!("signature: {}", t.label()),
                }
            ),
            days,
        );
        self.entries.push(Entry {
            kind,
            location: location.to_string(),
            name: name.to_string(),
            command,
            file,
            trust,
            age_days: days,
            mitre,
        });
    }

    /// Every value of a key as an autostart command
    fn values(
        &mut self,
        root: &RegKey,
        hive: &str,
        path: &str,
        kind: &'static str,
        mitre: &'static str,
    ) {
        for (view, tag) in [(KEY_WOW64_64KEY, ""), (KEY_WOW64_32KEY, " (32-bit)")] {
            // the user's part has no separate 32-bit side
            if hive == "HKCU" && !tag.is_empty() {
                continue;
            }
            let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | view) else {
                continue;
            };
            for (name, v) in key.enum_values().flatten() {
                let command = text(&v);
                let name = if name.is_empty() {
                    "(default)".to_string()
                } else {
                    name
                };
                self.autostart(
                    kind,
                    &format!(r"{hive}\{path}{tag}"),
                    &name,
                    &command,
                    mitre,
                );
            }
        }
    }

    fn registry(&mut self) {
        for (root, hive) in [(HKLM, "HKLM"), (HKCU, "HKCU")] {
            for key in [
                "Run",
                "RunOnce",
                "RunOnceEx",
                "RunServices",
                r"Policies\Explorer\Run",
            ] {
                self.values(root, hive, &format!(r"{CV}\{key}"), "run key", "T1547.001");
            }
            if let Some(v) = root
                .open_subkey(r"SOFTWARE\Microsoft\Command Processor")
                .ok()
                .and_then(|k| value(&k, "AutoRun"))
            {
                let at = format!(r"{hive}\SOFTWARE\Microsoft\Command Processor");
                self.autostart("command prompt", &at, "AutoRun", &v, "T1546");
            }
        }
        // libraries that Windows components load
        for (path, value_name, kind, mitre) in [
            (
                format!(r"{CONTROL}\Print\Monitors"),
                "Driver",
                "print monitor",
                "T1547.010",
            ),
            (
                format!(r"{CONTROL}\Print\Providers"),
                "Name",
                "print provider",
                "T1547.012",
            ),
            (
                r"SOFTWARE\Microsoft\Active Setup\Installed Components".to_string(),
                "StubPath",
                "active setup",
                "T1547.014",
            ),
            (
                format!(r"{SERVICES}\W32Time\TimeProviders"),
                "DllName",
                "time provider",
                "T1547.003",
            ),
        ] {
            let Ok(key) = HKLM.open_subkey(&path) else {
                continue;
            };
            for sub in key.enum_keys().flatten() {
                if let Some(v) = key
                    .open_subkey(&sub)
                    .ok()
                    .and_then(|k| value(&k, value_name))
                {
                    self.autostart(kind, &format!(r"HKLM\{path}\{sub}"), &sub, &v, mitre);
                }
            }
        }
        self.values(
            HKLM,
            "HKLM",
            r"SOFTWARE\Microsoft\NetSh",
            "netsh helper",
            "T1546.007",
        );
        self.debuggers();
        self.com_overrides();
        self.root_certificates();
    }

    fn debuggers(&mut self) {
        let path = format!(r"{NT}\Image File Execution Options");
        if let Ok(key) = HKLM.open_subkey(&path) {
            for sub in key.enum_keys().flatten() {
                if let Some(d) = key
                    .open_subkey(&sub)
                    .ok()
                    .and_then(|k| value(&k, "Debugger"))
                    .filter(|d| !d.is_empty())
                {
                    self.item("debugger", &format!(r"HKLM\{path}\{sub}"), &d, None);
                    self.report.findings.extend(judge::judge_debugger(&sub, &d));
                }
            }
        }
        let path = format!(r"{NT}\SilentProcessExit");
        if let Ok(key) = HKLM.open_subkey(&path) {
            for sub in key.enum_keys().flatten() {
                if let Some(d) = key
                    .open_subkey(&sub)
                    .ok()
                    .and_then(|k| value(&k, "MonitorProcess"))
                {
                    self.autostart(
                        "exit monitor",
                        &format!(r"HKLM\{path}\{sub}"),
                        &sub,
                        &d,
                        "T1546.012",
                    );
                }
            }
        }
    }

    /// Classes the user registered: they win over the ones of the system, so any program of the
    /// user can put itself in place of a part of Windows
    fn com_overrides(&mut self) {
        let path = r"Software\Classes\CLSID";
        let Ok(key) = HKCU.open_subkey(path) else {
            return;
        };
        // one library often serves hundreds of classes, so they are put together by file
        let mut files: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for id in key.enum_keys().flatten() {
            for server in ["InprocServer32", "LocalServer32"] {
                if let Some(v) = key
                    .open_subkey(format!(r"{id}\{server}"))
                    .ok()
                    .and_then(|k| value(&k, ""))
                    .filter(|v| !v.is_empty())
                {
                    files.entry(v).or_insert_with(|| (id.clone(), 0)).1 += 1;
                }
            }
        }
        for (command, (id, n)) in files {
            let more = if n > 1 {
                format!(" and {} more classes", n - 1)
            } else {
                String::new()
            };
            self.autostart(
                "com class",
                &format!(r"HKCU\{path}"),
                &format!("{id}{more}"),
                &command,
                "T1546.015",
            );
        }
    }

    /// Certificates only this user trusts. Whoever adds one can read encrypted traffic
    fn root_certificates(&mut self) {
        let path = r"Software\Microsoft\SystemCertificates\Root\Certificates";
        let Ok(key) = HKCU.open_subkey(path) else {
            return;
        };
        for id in key.enum_keys().flatten() {
            self.item("root certificate", &format!(r"HKCU\{path}"), &id, None);
            self.report.findings.push(Finding::new(
                format!("root-cert:{}", id.to_lowercase()),
                Severity::Medium,
                Category::Integrity,
                "An extra root certificate was added for this user",
                format!(
                    "thumbprint {id}. Whoever owns it can read your encrypted traffic. Company networks, debugging proxies and some virus scanners add one, and so does malware"
                ),
                "T1553.004",
                None,
            ));
        }
    }

    fn services(&mut self) {
        let Ok(key) = HKLM.open_subkey(SERVICES) else {
            self.unreadable("services");
            return;
        };
        for name in key.enum_keys().flatten() {
            let Ok(k) = key.open_subkey(&name) else {
                continue;
            };
            let number = |n: &str| value(&k, n).and_then(|v| v.parse::<u32>().ok());
            // 4 is disabled, and only 1, 2 (drivers), 0x10 and 0x20 (services) start something
            let (Some(kind), Some(start)) = (number("Type"), number("Start")) else {
                continue;
            };
            if start == 4 {
                continue;
            }
            let at = format!(r"HKLM\{SERVICES}\{name}");
            let library = k
                .open_subkey("Parameters")
                .ok()
                .and_then(|p| value(&p, "ServiceDll"))
                .or_else(|| value(&k, "ServiceDll"));
            let image = value(&k, "ImagePath");
            if kind & 0x3 != 0 {
                if let Some(image) = image {
                    self.autostart("driver", &at, &name, &image, "T1543.003");
                }
            } else if kind & 0x30 != 0 {
                let shared = image
                    .as_deref()
                    .is_some_and(|i| i.to_lowercase().contains("svchost.exe"));
                match (library, image) {
                    (Some(lib), _) if shared => {
                        self.autostart("service", &at, &name, &lib, "T1543.003")
                    }
                    (_, Some(image)) => self.autostart("service", &at, &name, &image, "T1543.003"),
                    _ => {}
                }
            }
        }
    }

    fn startup_folders(&mut self) {
        let tail = r"Microsoft\Windows\Start Menu\Programs\Startup";
        for base in ["ProgramData", "APPDATA"] {
            let Some(dir) = env(base).map(|b| Path::new(&b).join(tail)) else {
                continue;
            };
            for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let (path, name) = (f.path(), f.file_name().to_string_lossy().into_owned());
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let command = if name.to_lowercase().ends_with(".lnk") {
                    std::fs::read(&path).ok().and_then(|b| parse::shortcut(&b))
                } else {
                    None
                };
                let command = command.unwrap_or_else(|| format!("\"{}\"", path.display()));
                self.autostart(
                    "startup folder",
                    &dir.to_string_lossy(),
                    &name,
                    &command,
                    "T1547.001",
                );
            }
        }
        // scripts PowerShell runs whenever it starts
        let mut profiles = vec![windows_dir().join(r"System32\WindowsPowerShell\v1.0\profile.ps1")];
        if let Some(home) = env("USERPROFILE") {
            for d in ["WindowsPowerShell", "PowerShell"] {
                for f in ["profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
                    profiles.push(Path::new(&home).join("Documents").join(d).join(f));
                }
            }
        }
        for p in profiles {
            let Ok(content) = std::fs::read(&p) else {
                continue;
            };
            let (at, days) = (p.display().to_string(), self.age(&p));
            self.item(
                "powershell profile",
                &at,
                "runs whenever PowerShell starts",
                days,
            );
            for line in String::from_utf8_lossy(&content).lines() {
                if let Some(v) =
                    crate::security::win::commands::judge(&format!("powershell {line}"))
                {
                    self.report.findings.push(Finding::new(
                        format!("ps-profile:{}", lower(&at)),
                        v.severity,
                        Category::Persistence,
                        format!("PowerShell profile {}", v.reason),
                        format!("{at}: {}", line.trim()),
                        "T1546.013",
                        None,
                    ));
                }
            }
        }
    }

    fn tasks(&mut self) {
        let Some(xml) = run("schtasks.exe", &["/query", "/xml"]) else {
            self.unreadable("scheduled tasks");
            return;
        };
        for t in parse::tasks(&xml).into_iter().filter(|t| t.enabled) {
            let before = self.entries.len();
            self.autostart(
                "scheduled task",
                "Task Scheduler",
                &t.name,
                &t.command,
                "T1053.005",
            );
            if t.hidden
                && t.system
                && let Some(e) = self.entries.get(before)
                && !e.trust.is_signed()
                && !e.file.is_empty()
                && Path::new(&e.file).is_file()
            {
                self.report.findings.push(Finding::new(
                    format!("hidden-task:{}", t.name.to_lowercase()),
                    Severity::Medium,
                    Category::Persistence,
                    "Hidden task with full rights starts an unsigned program",
                    format!("\"{}\" by {} starts {}", t.name, t.author, t.command),
                    "T1053.005",
                    None,
                ));
            }
        }
    }

    fn settings(&mut self) {
        let mut s = BTreeMap::new();
        let mut get = |key: &'static str, root: &RegKey, path: &str, name: &str| {
            if let Some(v) = root.open_subkey(path).ok().and_then(|k| value(&k, name)) {
                s.insert(key, v);
            }
        };
        let logon = format!(r"{NT}\Winlogon");
        let lsa = format!(r"{CONTROL}\Lsa");
        let fw = format!(r"{SERVICES}\SharedAccess\Parameters\FirewallPolicy");
        let def = r"SOFTWARE\Policies\Microsoft\Windows Defender";
        get("Shell", HKLM, &logon, "Shell");
        get("Shell", HKCU, &logon, "Shell");
        get("Userinit", HKLM, &logon, "Userinit");
        get(
            "LoadAppInit",
            HKLM,
            &format!(r"{NT}\Windows"),
            "LoadAppInit_DLLs",
        );
        get("AppInit", HKLM, &format!(r"{NT}\Windows"), "AppInit_DLLs");
        get(
            "BootExecute",
            HKLM,
            &format!(r"{CONTROL}\Session Manager"),
            "BootExecute",
        );
        get("LsaSecurity", HKLM, &lsa, "Security Packages");
        get("LsaAuth", HKLM, &lsa, "Authentication Packages");
        get("LsaNotify", HKLM, &lsa, "Notification Packages");
        get(
            "WDigest",
            HKLM,
            &format!(r"{CONTROL}\SecurityProviders\WDigest"),
            "UseLogonCredential",
        );
        get(
            "EnableLUA",
            HKLM,
            &format!(r"{CV}\Policies\System"),
            "EnableLUA",
        );
        get(
            "RemoteDesktop",
            HKLM,
            &format!(r"{CONTROL}\Terminal Server"),
            "fDenyTSConnections",
        );
        get(
            "SMB1",
            HKLM,
            &format!(r"{SERVICES}\LanmanServer\Parameters"),
            "SMB1",
        );
        get(
            "FirewallPrivate",
            HKLM,
            &format!(r"{fw}\StandardProfile"),
            "EnableFirewall",
        );
        get(
            "FirewallPublic",
            HKLM,
            &format!(r"{fw}\PublicProfile"),
            "EnableFirewall",
        );
        get("PolicyDefenderOff", HKLM, def, "DisableAntiSpyware");
        get(
            "PolicyRealtimeOff",
            HKLM,
            &format!(r"{def}\Real-Time Protection"),
            "DisableRealtimeMonitoring",
        );
        get(
            "RealtimeOff",
            HKLM,
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
        );
        get("LogonScript", HKCU, "Environment", "UserInitMprLogonScript");
        get(
            "Screensaver",
            HKCU,
            r"Control Panel\Desktop",
            "SCRNSAVE.EXE",
        );
        get(
            "OfficeTest",
            HKCU,
            r"Software\Microsoft\Office test\Special\Perf",
            "",
        );
        if let Ok(k) = HKLM.open_subkey(format!(r"{CONTROL}\Session Manager\AppCertDlls")) {
            let all: Vec<String> = k.enum_values().flatten().map(|(_, v)| text(&v)).collect();
            s.insert("AppCert", all.join(", "));
        }
        let hosts_file = windows_dir().join(r"System32\drivers\etc\hosts");
        let hosts = match std::fs::read(&hosts_file) {
            Ok(b) => parse::hosts(&String::from_utf8_lossy(&b)),
            Err(_) => Vec::new(),
        };
        let (at, days) = (hosts_file.display().to_string(), self.age(&hosts_file));
        for (ip, name) in &hosts {
            self.item("hosts file", &at, &format!("{name} is {ip}"), days);
        }
        self.report
            .findings
            .extend(judge::judge_settings(&Settings(s), &hosts));

        let mut skipped = Vec::new();
        for root in [
            r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
        ] {
            for kind in ["Paths", "Extensions", "Processes"] {
                if let Ok(k) = HKLM.open_subkey(format!(r"{root}\{kind}")) {
                    skipped.extend(k.enum_values().flatten().map(|(n, _)| n));
                }
            }
        }
        for x in &skipped {
            self.item("defender exclusion", "Microsoft Defender", x, None);
        }
        self.report
            .findings
            .extend(judge::judge_exclusions(&skipped));
    }

    /// WMI subscriptions and local administrators. Only PowerShell gives these without a lot of
    /// code, and it can be told to print them in a form that is the same in every language
    fn wmi_and_admins(&mut self) {
        const SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;\
            Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer|%{\"W`t$($_.Name)`t$($_.CommandLineTemplate) $($_.ExecutablePath)\"};\
            Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer|%{\"W`t$($_.Name)`ta script: $(($_.ScriptText+$_.ScriptFileName) -replace '\\s+',' ')\"};\
            Get-LocalGroupMember -SID S-1-5-32-544|%{\"A`t$($_.Name)`t$($_.PrincipalSource)\"};\
            'done'";
        let ps = r"WindowsPowerShell\v1.0\powershell.exe";
        let out = run(
            ps,
            &[
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                SCRIPT,
            ],
        )
        .unwrap_or_default();
        if !out.contains("done") {
            self.unreadable("WMI subscriptions");
            return;
        }
        let mut consumers = Vec::new();
        for l in out.lines() {
            let f: Vec<&str> = l.splitn(3, '\t').collect();
            match f.as_slice() {
                ["W", name, what] => {
                    let what: String = what.trim().chars().take(400).collect();
                    self.item(
                        "wmi subscription",
                        r"root\subscription",
                        &format!("{name}: {what}"),
                        None,
                    );
                    consumers.push(((*name).to_string(), what));
                }
                ["A", name, source] => {
                    self.item(
                        "administrator",
                        "local group",
                        &format!("{name} ({source})"),
                        None,
                    );
                    if name.ends_with('$') {
                        self.report.findings.push(Finding::new(
                            format!("hidden-admin:{}", name.to_lowercase()),
                            Severity::High,
                            Category::Persistence,
                            "Hidden administrator account",
                            format!(
                                "{name} ends with a dollar sign, which hides it from most lists"
                            ),
                            "T1564.002",
                            None,
                        ));
                    }
                }
                _ => {}
            }
        }
        self.report.findings.extend(judge::judge_wmi(&consumers));
    }

    fn query(&mut self, log: &str, filter: &str, count: &str) -> Vec<Event> {
        let q = format!("/q:{filter}");
        match run(
            "wevtutil.exe",
            &["qe", log, &q, "/f:xml", "/rd:true", &format!("/c:{count}")],
        ) {
            Some(xml) => parse::events(&xml),
            None => {
                self.unreadable(&format!("event log \"{log}\""));
                Vec::new()
            }
        }
    }

    fn event_logs(&mut self) {
        // a week in milliseconds
        const WEEK: &str = "TimeCreated[timediff(@SystemTime) <= 604800000]";
        let logons = self.query(
            "Security",
            &format!("*[System[(EventID=4625 or EventID=4624) and {WEEK}]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='8']]"),
            "4000",
        );
        let readable = !self
            .report
            .unreadable
            .iter()
            .any(|u| u.contains("Security"));
        let auth = judge::logins(&logons);
        self.report.findings.extend(judge::judge_logins(&auth));
        for l in &auth.logins {
            self.item(
                "network login",
                "Security log",
                &format!("{} {} from {} ({})", l.time, l.user, l.from, l.method),
                None,
            );
        }
        self.report.ssh_failed_sources = auth.failures.len();
        self.report.ssh_failed_attempts = auth.failures.values().map(|f| f.attempts).sum();
        self.report.ssh_logins = auth.logins.into_iter().rev().take(100).collect();
        if readable {
            self.report.auth_logs = vec!["the Security event log".to_string()];
        }
        let mut other = self.query(
            "Security",
            &format!("*[System[EventID=1102 and {WEEK}]]"),
            "20",
        );
        other.extend(self.query(
            "System",
            &format!("*[System[(EventID=7045 or EventID=104) and {WEEK}]]"),
            "200",
        ));
        other.extend(self.query(
            "Microsoft-Windows-Windows Defender/Operational",
            &format!("*[System[(EventID=1116 or EventID=1117) and {WEEK}]]"),
            "100",
        ));
        for e in other.iter().filter(|e| e.id == 7045) {
            self.item(
                "new service",
                "System log",
                &format!(
                    "{} {}: {}",
                    e.time,
                    e.get("ServiceName"),
                    e.get("ImagePath")
                ),
                None,
            );
        }
        self.report.findings.extend(judge::judge_events(&other));
        self.report.unreadable.dedup();
    }

    /// Signatures of everything that runs, code injected into other programs, hidden processes
    fn running(&mut self) {
        let snap = snapshot();
        let mut files: Vec<&str> = snap
            .processes
            .values()
            .filter_map(|p| p.exe.as_deref())
            .collect();
        files.sort_unstable();
        files.dedup();
        self.report.integrity.package_db = true;
        for f in files {
            match trust(f).0 {
                Trust::Signed(_) => self.report.integrity.verified += 1,
                Trust::Unsigned => self.report.integrity.unowned.push(f.to_string()),
                Trust::Invalid(why) => self.report.integrity.modified.push((f.to_string(), why)),
                Trust::Unknown => {}
            }
        }
        let mut per: HashMap<u32, judge::Injected> = HashMap::new();
        for i in win::find_injected_threads() {
            let e = per.entry(i.pid).or_insert_with(|| judge::Injected {
                pid: i.pid,
                name: snap
                    .processes
                    .get(&i.pid)
                    .map(|p| p.name.clone())
                    .unwrap_or_default(),
                address: i.address,
                ..judge::Injected::default()
            });
            e.threads += 1;
            e.writable |= i.writable;
        }
        let tools: Vec<String> = snap
            .processes
            .values()
            .map(|p| p.name.to_lowercase())
            .collect();
        self.report
            .findings
            .extend(judge::judge_injected(per.into_values().collect(), &tools));
        self.report.hidden_probe_max_pid = PROBE_MAX_PID;
        for pid in win::hidden_processes(PROBE_MAX_PID) {
            self.report.findings.push(Finding::new(
                format!("hidden:pid:{pid}"),
                Severity::Critical,
                Category::Integrity,
                "A process hides from the process list",
                format!("pid {pid} runs but Windows does not list it. Rootkits do this"),
                "T1014",
                Some(pid),
            ));
        }
    }

    /// Unsigned programs left in folders nobody installs to
    fn odd_files(&mut self) {
        let mut dirs: Vec<PathBuf> = [r"PerfLogs", r"Users\Public"]
            .iter()
            .map(|d| Path::new(r"C:\").join(d))
            .collect();
        dirs.extend(env("ProgramData").map(PathBuf::from));
        dirs.extend(
            ["Temp", "Tasks", "tracing"]
                .iter()
                .map(|d| windows_dir().join(d)),
        );
        for dir in dirs {
            let shallow = dir.ends_with("ProgramData");
            let mut open = vec![(dir, 0)];
            let mut budget = 2000;
            while let Some((d, depth)) = open.pop() {
                for f in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    budget -= 1;
                    if budget == 0 {
                        open.clear();
                        break;
                    }
                    let path = f.path();
                    let Ok(kind) = f.file_type() else { continue };
                    if kind.is_dir() {
                        if depth < 2 && !shallow {
                            open.push((path, depth + 1));
                        }
                        continue;
                    }
                    let text = path.display().to_string();
                    let name = file_name(&text);
                    if ![".exe", ".dll", ".scr", ".sys", ".com"]
                        .iter()
                        .any(|e| name.ends_with(e))
                        || !trust(&text).0.is_bad()
                    {
                        continue;
                    }
                    let days = self.age(&path);
                    self.item("odd file", &text, "program without a valid signature", days);
                    self.report.findings.push(Finding::new(
                        format!("odd-file:{}", lower(&text)),
                        if days.is_some_and(|d| d < 7) {
                            Severity::Medium
                        } else {
                            Severity::Low
                        },
                        Category::Integrity,
                        "Unsigned program in a folder nobody installs to",
                        text,
                        "T1036.005",
                        None,
                    ));
                }
            }
        }
    }
}

pub fn deep_scan() -> DeepScanReport {
    let begin = Instant::now();
    let mut s = Scan {
        report: DeepScanReport::default(),
        entries: Vec::new(),
        now: SystemTime::now(),
    };
    s.registry();
    s.services();
    s.startup_folders();
    s.tasks();
    s.settings();
    s.wmi_and_admins();
    s.event_logs();
    s.running();
    s.odd_files();
    let Scan {
        mut report,
        entries,
        ..
    } = s;
    report
        .findings
        .extend(entries.iter().filter_map(judge::judge));
    report
        .findings
        .sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    report.findings.dedup_by(|a, b| a.id == b.id);
    report.duration_ms = begin.elapsed().as_millis();
    report
}
