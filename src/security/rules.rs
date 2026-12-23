//! Live compromise indicators evaluated on every process and socket snapshot.
//!
//! Heuristics follow public detection engineering guidance (Elastic prebuilt rules,
//! Sandfly Security, MITRE ATT&CK): fileless and deleted executables, binaries running from
//! temporary directories, kernel-thread masquerading, web servers spawning shells, shells with
//! sockets on their standard streams, reverse-shell command lines, cryptominers, dynamic linker
//! hijacking and connections to ports favoured by backdoors and mining pools.

use std::collections::HashMap;

use crate::security::findings::{Category, Finding, Severity, is_temp_path, suspicious_command};
use crate::security::procfs::ProcessInfo;
use crate::security::snapshot::SystemSnapshot;
use crate::security::sockets::{AddrScope, Direction, LinkKind, Proto, SockState};

const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "tcsh", "csh", "ash", "busybox",
];
const NETCATS: &[&str] = &[
    "nc",
    "ncat",
    "netcat",
    "nc.openbsd",
    "nc.traditional",
    "socat",
    "telnet",
    "cryptcat",
];
const INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "perl", "ruby", "php", "node", "lua", "tclsh",
];
const RECON_TOOLS: &[&str] = &[
    "whoami", "id", "uname", "ifconfig", "ip", "ss", "netstat", "curl", "wget", "base64",
    "hostname",
];
/// Network-facing services that should never spawn shells or interpreters
const SERVICE_PARENTS: &[&str] = &[
    "apache",
    "apache2",
    "httpd",
    "nginx",
    "lighttpd",
    "caddy",
    "haproxy",
    "gunicorn",
    "uwsgi",
    "puma",
    "unicorn",
    "uvicorn",
    "tomcat",
    "catalina",
    "jetty",
    "mysqld",
    "mariadbd",
    "postgres",
    "redis-server",
    "mongod",
    "memcached",
    "vsftpd",
    "proftpd",
    "named",
];
/// Kernel thread names abused by malware to look harmless in process listings
const KTHREAD_NAMES: &[&str] = &[
    "kworker",
    "kthreadd",
    "ksoftirqd",
    "kswapd",
    "migration",
    "rcu_sched",
    "rcu_preempt",
    "watchdog",
    "kdevtmpfs",
    "khungtaskd",
    "kauditd",
    "jbd2",
    "kblockd",
    "kcompactd",
];
/// System daemons whose names malware borrows
const DAEMON_NAMES: &[&str] = &[
    "sshd",
    "systemd",
    "cron",
    "crond",
    "rsyslogd",
    "dbus-daemon",
    "init",
    "agetty",
    "atd",
    "polkitd",
    "udevd",
    "systemd-udevd",
    "auditd",
];
/// Directories daemons legitimately run from
const SYSTEM_DIRS: &[&str] = &[
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/usr/lib/",
    "/lib/",
];
/// Cryptominer and well-known Linux malware binary names
const MALWARE_NAMES: &[&str] = &[
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "cgminer",
    "bfgminer",
    "ethminer",
    "nbminer",
    "t-rex",
    "phoenixminer",
    "lolminer",
    "nanominer",
    "srbminer",
    "teamredminer",
    "ccminer",
    "kdevtmpfsi",
    "kinsing",
    "kthreaddi",
    "dbused",
    "sysrv",
    "watchbog",
    "xmrig-notls",
];
/// Remote ports favoured by backdoors, IRC botnets and mining pools
const SUSPICIOUS_REMOTE_PORTS: &[u16] = &[
    1337, 31337, 4444, 4445, 6666, 6667, 6668, 6669, 3333, 7777, 14433, 14444, 45560, 45700,
];
/// Default ports of Tor relays (`ORPort`, `DirPort`) and of the local Tor SOCKS proxy: malware
/// tunnels its command-and-control traffic through Tor to hide where it goes
const TOR_PORTS: &[u16] = &[9001, 9030, 9050, 9051, 9150];
/// Programs that legitimately open packet-capture sockets (DHCP clients, Wi-Fi authentication,
/// link discovery, capture tools)
const PACKET_SOCKET_OWNERS: &[&str] = &[
    "vensniffer",
    "tcpdump",
    "dumpcap",
    "tshark",
    "wireshark",
    "wpa_supplicant",
    "networkmanager",
    "nm-dhcp-helper",
    "dhclient",
    "dhcpcd",
    "udhcpc",
    "systemd-networkd",
    "systemd-network",
    "iwd",
    "hostapd",
    "lldpd",
    "avahi-autoipd",
    "arping",
    "kea-dhcp4",
    "kea-dhcp6",
    "dnsmasq",
    "keepalived",
    "modemmanager",
    "ladvd",
];
/// Programs that legitimately open raw IP sockets (ping, path discovery, routing and router
/// advertisements)
const RAW_SOCKET_OWNERS: &[&str] = &[
    "vensniffer",
    "ping",
    "ping6",
    "fping",
    "traceroute",
    "traceroute6",
    "tracepath",
    "mtr",
    "mtr-packet",
    "networkmanager",
    "systemd-networkd",
    "systemd-network",
    "dhcpcd",
    "radvd",
    "bird",
    "bird6",
    "zebra",
    "ospfd",
    "keepalived",
    "ndppd",
    "chronyd",
    "smokeping",
    "nmap",
    "wireshark",
    "dumpcap",
    "tcpdump",
];
/// Debuggers and tracers that attach to processes with ptrace for legitimate reasons
const DEBUGGERS: &[&str] = &[
    "gdb",
    "gdbserver",
    "lldb",
    "lldb-server",
    "strace",
    "ltrace",
    "perf",
    "valgrind",
    "rr",
    "bpftrace",
    "uftrace",
    "criu",
];
/// Local ports bound by default by common backdoors and C2 frameworks
const BACKDOOR_LISTEN_PORTS: &[u16] = &[1337, 31337, 4444, 4445, 12345, 54321, 6667];

/// Sustained-CPU threshold, in percent of one core
pub const HOT_CPU_PERCENT: f32 = 90.0;
/// Consecutive hot scans before flagging
pub const HOT_CPU_SCANS: u32 = 5;

/// Identifier of an indicator tied to one running process: it ends with the process, so it is
/// dismissed for this session only (see [`Finding::is_persistent`](crate::security::findings::Finding))
pub(crate) fn pid_id(rule: &str, pid: u32) -> String {
    format!("{rule}:pid:{pid}")
}

/// Directories package managers and administrators install programs to
fn installed_path(exe: &str) -> bool {
    SYSTEM_DIRS.iter().any(|d| exe.starts_with(d))
        || [
            "/usr/libexec/",
            "/usr/local/",
            "/snap/",
            "/nix/store/",
            "/run/current-system/",
            "/opt/",
        ]
        .iter()
        .any(|d| exe.starts_with(d))
}

fn base_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// Name matches one of `list`, ignoring version suffixes like `python3.12` or `php-fpm8.2`
fn name_in(name: &str, list: &[&str]) -> bool {
    let n = base_name(name).to_ascii_lowercase();
    list.iter().any(|l| {
        n == *l
            || n.strip_prefix(l).is_some_and(|rest| {
                rest.starts_with(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
            })
    })
}

fn either_name_in(p: &ProcessInfo, list: &[&str]) -> bool {
    name_in(&p.name, list) || name_in(p.exe_name(), list)
}

pub(crate) fn describe(p: &ProcessInfo) -> String {
    format!(
        "{} (pid {}, user {}) - {}",
        p.name,
        p.pid,
        p.user,
        truncate(&p.cmdline_str(), 160)
    )
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

/// Evaluates every live rule. `hot_scans` counts consecutive scans each pid spent above
/// [`HOT_CPU_PERCENT`].
pub fn evaluate(snap: &SystemSnapshot, hot_scans: &HashMap<u32, u32>) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in snap.processes.values().filter(|p| !p.kernel_thread) {
        process_rules(snap, p, &mut out);
        // VenSniffer's own load (capture, scans) is not a finding about the system
        if hot_scans.get(&p.pid).copied().unwrap_or(0) >= HOT_CPU_SCANS
            && p.pid != std::process::id()
        {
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
    preload_rules(snap, &mut out);
    network_rules(snap, &mut out);
    capture_rules(snap, &mut out);
    for session in snap.sessions.iter().filter(|s| s.is_remote()) {
        out.push(Finding::new(
            format!(
                "remote-session:{}:{}:{}",
                session.user, session.line, session.since
            ),
            Severity::Info,
            Category::Network,
            "Remote login session open",
            format!(
                "{} is logged in on {} from {} - check it is you or someone you expect",
                session.user,
                session.line,
                session
                    .addr
                    .map_or_else(|| session.host.clone(), |a| a.to_string())
            ),
            "T1021.004",
            (session.pid != 0).then_some(session.pid),
        ));
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    out
}

#[allow(clippy::too_many_lines)]
fn process_rules(snap: &SystemSnapshot, p: &ProcessInfo, out: &mut Vec<Finding>) {
    let pid = Some(p.pid);
    let exe = p.exe.as_deref().unwrap_or("");
    let cmd = p.cmdline_str();

    if p.is_memfd() {
        out.push(Finding::new(
            pid_id("memfd", p.pid),
            Severity::Critical,
            Category::Process,
            "Fileless process running from memory (memfd)",
            format!(
                "{} executes {exe}, an anonymous in-memory file with no copy on disk",
                describe(p)
            ),
            "T1620",
            pid,
        ));
    } else if p.exe_deleted {
        let (severity, detail) = match (installed_path(exe), p.exe_replaced) {
            (true, _) => (
                Severity::Low,
                format!(
                    "{} runs {exe}, which was deleted or replaced on disk after it started (system path: most likely a package upgrade - restart it)",
                    describe(p)
                ),
            ),
            (false, true) => (
                Severity::Medium,
                format!(
                    "{} runs an older copy of {exe}: the file was replaced after the process started, as a rebuild or self-update does - restart it to run the current file",
                    describe(p)
                ),
            ),
            (false, false) => (
                Severity::High,
                format!(
                    "{} runs {exe}, which no longer exists on disk; malware deletes its binary after launch to hide",
                    describe(p)
                ),
            ),
        };
        out.push(Finding::new(
            format!("deleted-exe:{exe}"),
            severity,
            Category::Process,
            "Process running from a deleted executable",
            detail,
            "T1070.004",
            pid,
        ));
    }

    if is_temp_path(exe) {
        out.push(Finding::new(
            format!("temp-exe:{exe}"),
            Severity::High,
            Category::Process,
            "Executable running from a temporary directory",
            format!(
                "{} runs {exe}; dropped payloads typically execute from /tmp, /var/tmp or /dev/shm",
                describe(p)
            ),
            "T1036.005",
            pid,
        ));
    }

    // kernel-thread masquerade: user space process named or displayed like a kernel thread
    // (`[kworker/0:1]`, `kworker/u8:2`); installed daemons that merely share a prefix, like
    // /usr/sbin/watchdog, are not disguises
    let argv0 = p.cmdline.first().map_or("", String::as_str);
    let kthread_like = |n: &str| {
        KTHREAD_NAMES.iter().any(|k| {
            n.strip_prefix(k).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with(['/', ':'])
                    || rest.chars().all(|c| c.is_ascii_digit())
            })
        })
    };
    if (argv0.starts_with('[') && argv0.ends_with(']'))
        || ((kthread_like(&p.name) || kthread_like(base_name(argv0))) && !installed_path(exe))
    {
        out.push(Finding::new(
            pid_id("kthread-masquerade", p.pid),
            Severity::Critical,
            Category::Process,
            "User-space process disguised as a kernel thread",
            format!(
                "{} is a normal program (exe {exe}) presenting itself as a kernel thread",
                describe(p)
            ),
            "T1036.004",
            pid,
        ));
    }

    // daemon-name masquerade: named like a system daemon but running from elsewhere
    if name_in(&p.name, DAEMON_NAMES) && !exe.is_empty() && !installed_path(exe) {
        out.push(Finding::new(
            format!("daemon-masquerade:{}:{exe}", p.name),
            Severity::High,
            Category::Process,
            "Process impersonating a system daemon",
            format!(
                "{} is named like a system daemon but its executable is {exe}",
                describe(p)
            ),
            "T1036.005",
            pid,
        ));
    }

    // service spawning a shell, interpreter, netcat or recon tool (web shell); worker
    // processes of the server itself (gunicorn, uvicorn and puma workers run the interpreter)
    // are not children of interest
    if let Some(parent) = snap.processes.get(&p.ppid)
        && either_name_in(parent, SERVICE_PARENTS)
        && !(parent.name == p.name || (parent.exe.is_some() && parent.exe == p.exe))
        && (either_name_in(p, SHELLS)
            || either_name_in(p, NETCATS)
            || either_name_in(p, INTERPRETERS)
            || either_name_in(p, RECON_TOOLS))
    {
        out.push(Finding::new(
            pid_id("service-child", p.pid),
            Severity::High,
            Category::Process,
            "Network service spawned a shell or tool",
            format!(
                "{} was started by {} (pid {}); web and database servers spawning shells or recon tools indicates a web shell or RCE",
                describe(p),
                parent.name,
                parent.pid
            ),
            "T1505.003",
            pid,
        ));
    }

    let is_shell_like = either_name_in(p, SHELLS) || either_name_in(p, NETCATS);
    // only TCP/UDP sockets count: unix sockets on stdio are normal (journald, terminals)
    let stdio_net = snap
        .sockets
        .iter()
        .find(|s| s.inode != 0 && p.stdio_inodes.contains(&s.inode));
    if is_shell_like && let Some(s) = stdio_net {
        out.push(Finding::new(
            pid_id("socket-shell", p.pid),
            Severity::Critical,
            Category::Process,
            "Shell wired to a network socket (reverse or bind shell)",
            format!(
                "{} has the {} socket {} ⇄ {} as stdin/stdout/stderr: its input comes from, and its output goes to, the network",
                describe(p),
                s.proto.label(),
                s.local,
                s.remote
            ),
            "T1059.004",
            pid,
        ));
    } else if is_shell_like
        && let Some(s) = snap.sockets_of(p.pid).find(|s| {
            s.proto == Proto::Tcp
                && s.state == SockState::Established
                && matches!(s.remote_scope(), AddrScope::Public | AddrScope::Private)
        })
    {
        out.push(Finding::new(
            pid_id("shell-net", p.pid),
            Severity::High,
            Category::Network,
            "Shell or netcat holding a network connection",
            format!(
                "{} is connected to {} ({})",
                describe(p),
                s.remote,
                s.direction.label()
            ),
            "T1059.004",
            pid,
        ));
    }

    if let Some(reason) = suspicious_command(&cmd) {
        let critical = reason.contains("shell") || reason.contains("mining");
        out.push(Finding::new(
            pid_id("cmdline", p.pid),
            if critical {
                Severity::Critical
            } else {
                Severity::High
            },
            Category::Process,
            format!("Malicious command line: {reason}"),
            describe(p),
            if reason.contains("mining") {
                "T1496"
            } else {
                "T1059"
            },
            pid,
        ));
    }

    if either_name_in(p, MALWARE_NAMES) {
        out.push(Finding::new(
            format!("malware-name:{}", p.exe.as_deref().unwrap_or(&p.name)),
            Severity::Critical,
            Category::Process,
            "Known cryptominer or malware binary",
            format!(
                "{} matches a known cryptominer / Linux malware name",
                describe(p)
            ),
            "T1496",
            pid,
        ));
    }

    // another process attached with ptrace: debuggers do this, so do injectors that write
    // code into a running program (credential theft from sshd, hiding inside a trusted process)
    if p.tracer_pid != 0
        && let Some(tracer) = snap.processes.get(&p.tracer_pid)
        && !either_name_in(tracer, DEBUGGERS)
    {
        out.push(Finding::new(
            pid_id("ptrace", p.pid),
            if tracer.uid == p.uid { Severity::Medium } else { Severity::High },
            Category::Process,
            "Process controlled by another process through ptrace",
            format!(
                "{} is being traced by {} (pid {}, user {}), which is not a known debugger; ptrace lets it read and rewrite the traced program's memory",
                describe(p),
                tracer.name,
                tracer.pid,
                tracer.user
            ),
            "T1055.008",
            pid,
        ));
    }

    if p.euid == 0
        && ["/home/", "/tmp/", "/var/tmp/", "/dev/shm/"]
            .iter()
            .any(|d| exe.starts_with(d))
    {
        out.push(Finding::new(
            format!("root-userpath:{exe}"),
            Severity::High,
            Category::Process,
            "Root process running from a user-writable location",
            format!(
                "{} runs as root from {exe}; anyone able to write there can run code as root",
                describe(p)
            ),
            "T1548",
            pid,
        ));
    }
}

/// Indicator id of a preloaded library set. `LD_PRELOAD` entries are separated by spaces or
/// colons: normalised so `:/a.so` and `/a.so` are one library set
pub fn preload_id(ld_preload: &str) -> Option<String> {
    let libs: Vec<&str> = ld_preload
        .split([':', ' '])
        .filter(|s| !s.is_empty())
        .collect();
    (!libs.is_empty()).then(|| format!("preload:{}", libs.join(" ")))
}

/// One finding per distinct preloaded library set, listing the processes it is injected into
fn preload_rules(snap: &SystemSnapshot, out: &mut Vec<Finding>) {
    let mut by_lib: HashMap<String, Vec<&ProcessInfo>> = HashMap::new();
    for p in snap.processes.values() {
        if let Some(id) = p.ld_preload.as_deref().and_then(preload_id) {
            by_lib.entry(id).or_default().push(p);
        }
    }
    for (id, mut procs) in by_lib {
        let lib = id.trim_start_matches("preload:");
        procs.sort_by_key(|p| p.pid);
        // bare names resolve through the system library path; /usr/libexec and read-only
        // snap images are package-managed
        let system = lib.split([':', ' ']).filter(|s| !s.is_empty()).all(|l| {
            !l.contains('/')
                || SYSTEM_DIRS.iter().any(|d| l.starts_with(d))
                || l.starts_with("/usr/libexec/")
                || l.starts_with("/snap/")
        });
        let mut names: Vec<&str> = procs.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        out.push(Finding::new(
            id.clone(),
            if system { Severity::Low } else { Severity::High },
            Category::Process,
            "Library injected via dynamic linker preload",
            format!(
                "{lib} is preloaded into {} process(es): {}; rootkits and credential stealers inject this way - dismiss if you installed it",
                procs.len(),
                truncate(&names.join(", "), 200)
            ),
            "T1574.006",
            procs.first().map(|p| p.pid),
        ));
    }
}

/// Packet-capture and raw sockets held by programs that have no reason to see raw traffic
/// (sniffers, BPFDoor-style "magic packet" backdoors), and interfaces in promiscuous mode
fn capture_rules(snap: &SystemSnapshot, out: &mut Vec<Finding>) {
    for ls in &snap.link_sockets {
        // unknown owner: other users' processes when VenSniffer lacks privileges
        let Some(owner) = snap.link_owner(ls) else {
            continue;
        };
        let (allowed, title, mitre) = match ls.kind {
            LinkKind::Packet => (
                PACKET_SOCKET_OWNERS,
                "Unexpected program capturing network packets",
                "T1040",
            ),
            LinkKind::Raw => (
                RAW_SOCKET_OWNERS,
                "Unexpected program using a raw IP socket",
                "T1205.002",
            ),
        };
        if either_name_in(owner, allowed) {
            continue;
        }
        out.push(Finding::new(
            format!(
                "capture:{:?}:{}:{}",
                ls.kind,
                ls.protocol,
                owner.exe.as_deref().unwrap_or(&owner.name)
            ),
            if ls.sees_all_traffic() {
                Severity::High
            } else {
                Severity::Medium
            },
            Category::Network,
            title,
            format!(
                "{} holds a {} socket for {}{}: it sees traffic below TCP/UDP, as sniffers and \"magic packet\" backdoors (BPFDoor) do - fine if it is a capture or network tool you use",
                describe(owner),
                match ls.kind {
                    LinkKind::Packet => "packet-capture",
                    LinkKind::Raw => "raw IP",
                },
                ls.protocol_label(),
                if ls.kind == LinkKind::Packet {
                    format!(" on {}", snap.iface_label(ls))
                } else {
                    String::new()
                }
            ),
            mitre,
            Some(owner.pid),
        ));
    }
    if !snap.promiscuous.is_empty() {
        out.push(Finding::new(
            format!("promiscuous:{}", snap.promiscuous.join(",")),
            Severity::Medium,
            Category::Network,
            "Network interface in promiscuous mode",
            format!(
                "{} receive(s) every frame on the network, not just traffic for this host; packet sniffers switch interfaces to this mode",
                snap.promiscuous.join(", ")
            ),
            "T1040",
            None,
        ));
    }
}

pub(crate) fn network_rules(snap: &SystemSnapshot, out: &mut Vec<Finding>) {
    for s in &snap.sockets {
        let owner = snap.owner(s);
        let who = owner.map_or_else(|| "unknown process".to_string(), describe);
        match s.direction {
            Direction::Outbound | Direction::Inbound
                if s.proto == Proto::Tcp
                    && s.state == SockState::Established
                    && s.remote_scope() == AddrScope::Public
                    && (SUSPICIOUS_REMOTE_PORTS.contains(&s.remote.port())
                        || TOR_PORTS.contains(&s.remote.port())) =>
            {
                let tor = TOR_PORTS.contains(&s.remote.port());
                out.push(Finding::new(
                    format!("susp-port:{}:{}", s.remote, s.local.port()),
                    Severity::Medium,
                    Category::Network,
                    if tor {
                        format!(
                            "Connection to port {} (Tor relay - hides where traffic goes)",
                            s.remote.port()
                        )
                    } else {
                        format!(
                            "Connection to port {} (backdoor / botnet / mining pool)",
                            s.remote.port()
                        )
                    },
                    format!("{who} is connected to {}", s.remote),
                    "T1571",
                    owner.map(|p| p.pid),
                ));
            }
            Direction::Listening
                if s.proto == Proto::Tcp
                    && s.remote_scope() != AddrScope::Loopback
                    && BACKDOOR_LISTEN_PORTS.contains(&s.local.port()) =>
            {
                out.push(Finding::new(
                    format!("backdoor-listen:{}:{}", s.proto.label(), s.local.port()),
                    Severity::High,
                    Category::Network,
                    format!("Listening on backdoor port {}", s.local.port()),
                    format!("{who} accepts connections on {} - a default port of common backdoors and C2 listeners", s.local),
                    "T1571",
                    owner.map(|p| p.pid),
                ));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]
mod tests {
    use super::*;
    use crate::security::sockets::{SockState, SocketEntry};

    fn proc_(pid: u32, ppid: u32, name: &str, exe: &str, cmd: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            name: name.to_string(),
            exe: Some(exe.to_string()),
            cmdline: cmd.split(' ').map(String::from).collect(),
            user: "www-data".to_string(),
            uid: 33,
            euid: 33,
            fds_readable: true,
            ..ProcessInfo::default()
        }
    }

    fn snap(procs: Vec<ProcessInfo>, sockets: Vec<SocketEntry>) -> SystemSnapshot {
        let socket_owner = procs
            .iter()
            .flat_map(|p| p.socket_inodes.iter().map(move |i| (*i, p.pid)))
            .collect();
        SystemSnapshot {
            processes: procs.into_iter().map(|p| (p.pid, p)).collect(),
            sockets,
            socket_owner,
            ..SystemSnapshot::default()
        }
    }

    fn ids(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| f.id.clone()).collect()
    }

    #[test]
    fn test_clean_system_raises_nothing() {
        let s = snap(
            vec![
                proc_(1, 0, "systemd", "/usr/lib/systemd/systemd", "/sbin/init"),
                proc_(500, 1, "sshd", "/usr/sbin/sshd", "sshd: /usr/sbin/sshd -D"),
                proc_(900, 1, "nginx", "/usr/sbin/nginx", "nginx: master process"),
                proc_(
                    901,
                    900,
                    "nginx",
                    "/usr/sbin/nginx",
                    "nginx: worker process",
                ),
                proc_(1000, 1, "bash", "/usr/bin/bash", "-bash"),
                proc_(
                    1001,
                    1000,
                    "python3.12",
                    "/usr/bin/python3.12",
                    "python3 app.py",
                ),
            ],
            vec![],
        );
        assert!(evaluate(&s, &HashMap::new()).is_empty());
    }

    #[test]
    fn test_web_shell_reverse_shell_and_masquerades() {
        let mut shell = proc_(2001, 900, "sh", "/usr/bin/dash", "sh -c id");
        shell.stdio_inodes = vec![42];
        shell.socket_inodes = vec![42];
        // a script logging to journald: unix socket on stdout, not in the inet tables
        let mut journald_script = proc_(
            2008,
            1,
            "bash",
            "/usr/bin/bash",
            "bash /usr/local/bin/watch.sh",
        );
        journald_script.stdio_inodes = vec![77];
        journald_script.socket_inodes = vec![77];
        let mut preloaded = proc_(2009, 1, "app", "/usr/bin/app", "app");
        preloaded.ld_preload = Some("/home/u/.x/hook.so".to_string());
        let mut preloaded2 = proc_(2010, 1, "app2", "/usr/bin/app2", "app2");
        preloaded2.ld_preload = Some("/home/u/.x/hook.so".to_string());
        let mut sandboxed = proc_(
            2011,
            1,
            "Web Content",
            "/opt/ff/firefox-bin",
            "firefox-bin -contentproc",
        );
        sandboxed.ld_preload = Some("libmozsandbox.so".to_string());
        let mut snap_pre = proc_(2012, 1, "dart", "/snap/fw/1/bin/dart", "dart");
        snap_pre.ld_preload = Some(":/snap/fw/1/lib/bindtextdomain.so".to_string());
        let mut fileless = proc_(2002, 1, "x", "/memfd:payload", "x");
        fileless.exe_deleted = true;
        let deleted = {
            let mut p = proc_(2003, 1, "updater", "/home/u/.cache/upd", "upd");
            p.exe_deleted = true;
            p
        };
        let fake_kworker = proc_(2004, 1, "kworker/0:2", "/var/tmp/.x/kw", "[kworker/0:2]");
        let fake_sshd = proc_(2005, 1, "sshd", "/home/u/.local/sshd2", "sshd");
        let mut root_tmp = proc_(2006, 1, "svc", "/tmp/svc", "/tmp/svc");
        root_tmp.euid = 0;
        let miner = proc_(
            2007,
            1,
            "xmrig",
            "/opt/x/xmrig",
            "./xmrig -o stratum+tcp://pool:3333",
        );
        let s = snap(
            vec![
                proc_(
                    900,
                    1,
                    "apache2",
                    "/usr/sbin/apache2",
                    "/usr/sbin/apache2 -k start",
                ),
                shell,
                fileless,
                deleted,
                fake_kworker,
                fake_sshd,
                root_tmp,
                miner,
                journald_script,
                preloaded,
                preloaded2,
                sandboxed,
                snap_pre,
            ],
            vec![SocketEntry {
                proto: Proto::Tcp,
                local: "10.0.0.5:80".parse().unwrap(),
                remote: "203.0.113.9:51515".parse().unwrap(),
                state: SockState::Established,
                uid: 33,
                inode: 42,
                direction: Direction::Inbound,
            }],
        );
        let f = ids(&evaluate(&s, &HashMap::new()));
        for expected in [
            "service-child:pid:2001",
            "socket-shell:pid:2001",
            "memfd:pid:2002",
            "deleted-exe:/home/u/.cache/upd",
            "temp-exe:/var/tmp/.x/kw",
            "kthread-masquerade:pid:2004",
            "daemon-masquerade:sshd:/home/u/.local/sshd2",
            "temp-exe:/tmp/svc",
            "root-userpath:/tmp/svc",
            "malware-name:/opt/x/xmrig",
            "cmdline:pid:2007",
            "preload:/home/u/.x/hook.so",
        ] {
            assert!(
                f.contains(&expected.to_string()),
                "missing {expected} in {f:?}"
            );
        }
        assert!(
            !f.iter().any(|i| i.starts_with("deleted-exe:/memfd")),
            "memfd reported once"
        );
        assert!(
            !f.iter().any(|i| i.ends_with(":2008")),
            "unix stdio is not a reverse shell: {f:?}"
        );
        assert_eq!(
            f.iter().filter(|i| i.starts_with("preload:")).count(),
            3,
            "one finding per library"
        );
        let all = evaluate(&s, &HashMap::new());
        let sev = |id: &str| all.iter().find(|x| x.id == id).map(|x| x.severity);
        assert_eq!(sev("preload:/home/u/.x/hook.so"), Some(Severity::High));
        assert_eq!(sev("preload:libmozsandbox.so"), Some(Severity::Low));
        assert_eq!(
            sev("preload:/snap/fw/1/lib/bindtextdomain.so"),
            Some(Severity::Low),
            "a leading colon separator is not part of the library"
        );
        let all = evaluate(&s, &HashMap::new());
        assert_eq!(all[0].severity, Severity::Critical, "sorted by severity");
    }

    #[test]
    fn test_network_rules() {
        let mut nc = proc_(3001, 1, "nc", "/usr/bin/nc.openbsd", "nc 203.0.113.9 4444");
        nc.socket_inodes = vec![7];
        let mut listener = proc_(3002, 1, "svc", "/usr/local/bin/svc", "svc");
        listener.socket_inodes = vec![8];
        let sockets = vec![
            SocketEntry {
                proto: Proto::Tcp,
                local: "10.0.0.5:51000".parse().unwrap(),
                remote: "203.0.113.9:4444".parse().unwrap(),
                state: SockState::Established,
                uid: 33,
                inode: 7,
                direction: Direction::Outbound,
            },
            SocketEntry {
                proto: Proto::Tcp,
                local: "0.0.0.0:31337".parse().unwrap(),
                remote: "0.0.0.0:0".parse().unwrap(),
                state: SockState::Listen,
                uid: 0,
                inode: 8,
                direction: Direction::Listening,
            },
        ];
        let s = snap(vec![nc, listener], sockets);
        let f = evaluate(&s, &HashMap::new());
        let f_ids = ids(&f);
        assert!(
            f_ids.contains(&"shell-net:pid:3001".to_string()),
            "{f_ids:?}"
        );
        assert!(
            f_ids
                .iter()
                .any(|i| i.starts_with("susp-port:203.0.113.9:4444"))
        );
        assert!(f_ids.contains(&"backdoor-listen:TCP:31337".to_string()));
        let bl = f
            .iter()
            .find(|x| x.id == "backdoor-listen:TCP:31337")
            .unwrap();
        assert_eq!(bl.pid, Some(3002));
    }

    #[test]
    fn test_capture_sockets_promiscuous_and_ptrace() {
        use crate::security::sockets::LinkSocket;
        let mut wpa = proc_(
            50,
            1,
            "wpa_supplicant",
            "/usr/sbin/wpa_supplicant",
            "wpa_supplicant",
        );
        wpa.socket_inodes = vec![500];
        let mut backdoor = proc_(51, 1, "hald", "/usr/libexec/hald", "/usr/libexec/hald");
        backdoor.socket_inodes = vec![501];
        let mut pinger = proc_(52, 1, "ping", "/usr/bin/ping", "ping 1.1.1.1");
        pinger.socket_inodes = vec![502];
        let mut sshd = proc_(53, 1, "sshd", "/usr/sbin/sshd", "sshd -D");
        sshd.tracer_pid = 54;
        sshd.uid = 0;
        let injector = proc_(54, 1, "upd", "/usr/bin/upd", "upd");
        let mut traced = proc_(55, 1, "app", "/usr/bin/app", "app");
        traced.tracer_pid = 56;
        let debugger = proc_(56, 1, "gdb", "/usr/bin/gdb", "gdb -p 55");
        let mut s = snap(
            vec![wpa, backdoor, pinger, sshd, injector, traced, debugger],
            vec![],
        );
        s.link_sockets = vec![
            LinkSocket {
                kind: LinkKind::Packet,
                inode: 500,
                protocol: 0x888e,
                iface: 3,
            },
            LinkSocket {
                kind: LinkKind::Packet,
                inode: 501,
                protocol: 0x0003,
                iface: 0,
            },
            LinkSocket {
                kind: LinkKind::Raw,
                inode: 502,
                protocol: 1,
                iface: 0,
            },
        ];
        s.promiscuous = vec!["eth0".to_string()];
        let all = evaluate(&s, &HashMap::new());
        let f = ids(&all);
        assert_eq!(
            f.iter().filter(|i| i.starts_with("capture:")).count(),
            1,
            "only the unknown packet socket owner: {f:?}"
        );
        let cap = all
            .iter()
            .find(|x| x.id.starts_with("capture:Packet"))
            .unwrap();
        assert_eq!(cap.severity, Severity::High, "captures all traffic");
        assert_eq!(cap.pid, Some(51));
        assert!(f.contains(&"promiscuous:eth0".to_string()));
        let pt = all.iter().find(|x| x.id == "ptrace:pid:53").unwrap();
        assert_eq!(pt.severity, Severity::High, "tracer runs as another user");
        assert!(
            !f.contains(&"ptrace:pid:55".to_string()),
            "gdb is a debugger"
        );
    }

    #[test]
    fn test_deleted_executable_severity_depends_on_what_replaced_it() {
        let deleted = |pid: u32, exe: &str, replaced: bool| {
            let mut p = proc_(pid, 1, "x", exe, "x");
            p.exe_deleted = true;
            p.exe_replaced = replaced;
            p
        };
        let s = snap(
            vec![
                deleted(70, "/usr/sbin/sshd", true),
                deleted(71, "/home/u/project/target/release/app", true),
                deleted(72, "/home/u/.cache/upd", false),
            ],
            vec![],
        );
        let all = evaluate(&s, &HashMap::new());
        let get = |pid: u32| {
            all.iter()
                .find(|f| f.pid == Some(pid) && f.id.starts_with("deleted-exe:"))
                .unwrap()
        };
        assert_eq!(get(70).severity, Severity::Low);
        let rebuilt = get(71);
        assert_eq!(rebuilt.severity, Severity::Medium);
        assert!(
            rebuilt.detail.contains("older copy") && !rebuilt.detail.contains("no longer exists")
        );
        let vanished = get(72);
        assert_eq!(vanished.severity, Severity::High);
        assert!(vanished.detail.contains("no longer exists on disk"));
    }

    #[test]
    fn test_tor_port_connection() {
        let mut app = proc_(60, 1, "app", "/usr/bin/app", "app");
        app.socket_inodes = vec![9];
        let s = snap(
            vec![app],
            vec![SocketEntry {
                proto: Proto::Tcp,
                local: "10.0.0.5:40000".parse().unwrap(),
                remote: "198.51.100.4:9001".parse().unwrap(),
                state: SockState::Established,
                uid: 1000,
                inode: 9,
                direction: Direction::Outbound,
            }],
        );
        let all = evaluate(&s, &HashMap::new());
        assert!(all[0].title.contains("Tor relay"), "{all:?}");
    }

    #[test]
    fn test_hot_cpu_needs_sustained_load() {
        let s = snap(
            vec![proc_(4001, 1, "busy", "/usr/bin/busy", "busy")],
            vec![],
        );
        let mut hot = HashMap::new();
        hot.insert(4001, HOT_CPU_SCANS - 1);
        assert!(evaluate(&s, &hot).is_empty());
        hot.insert(4001, HOT_CPU_SCANS);
        assert_eq!(ids(&evaluate(&s, &hot)), vec!["hot-cpu:/usr/bin/busy"]);
    }

    #[test]
    fn test_server_workers_and_installed_daemons_are_not_flagged() {
        let s = snap(
            vec![
                // gunicorn master and its workers all run the Python interpreter
                proc_(10, 1, "gunicorn", "/usr/bin/python3.12", "gunicorn app:app"),
                proc_(
                    11,
                    10,
                    "gunicorn",
                    "/usr/bin/python3.12",
                    "gunicorn app:app",
                ),
                proc_(
                    12,
                    10,
                    "python3",
                    "/usr/bin/python3.12",
                    "gunicorn: worker [app]",
                ),
                // installed daemons sharing a prefix with a kernel thread or a system daemon
                proc_(
                    20,
                    1,
                    "watchdog",
                    "/usr/sbin/watchdog",
                    "/usr/sbin/watchdog",
                ),
                proc_(21, 1, "sshd", "/nix/store/abc-openssh/bin/sshd", "sshd -D"),
                proc_(22, 1, "cron", "/usr/local/sbin/cron", "cron -f"),
            ],
            vec![],
        );
        assert!(ids(&evaluate(&s, &HashMap::new())).is_empty());

        // a real child process of a worker is still reported
        let s = snap(
            vec![
                proc_(10, 1, "gunicorn", "/usr/bin/python3.12", "gunicorn app:app"),
                proc_(13, 10, "sh", "/usr/bin/dash", "sh -c whoami"),
                proc_(30, 1, "watchdog", "/home/u/.x/wd", "watchdog"),
            ],
            vec![],
        );
        let f = ids(&evaluate(&s, &HashMap::new()));
        assert!(f.contains(&"service-child:pid:13".to_string()), "{f:?}");
        assert!(
            f.contains(&"kthread-masquerade:pid:30".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn test_name_matching_handles_versions() {
        assert!(name_in("python3.12", INTERPRETERS));
        assert!(name_in("php-fpm8.2", &["php-fpm"]));
        assert!(name_in("/usr/bin/bash", SHELLS));
        assert!(!name_in("shotwell", SHELLS));
        assert!(!name_in("bashful", SHELLS));
    }
}
