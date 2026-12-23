//! Process inventory read from `/proc`

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::security::trust::Trust;

/// `PF_KTHREAD` flag in `/proc/<pid>/stat`: the task is a kernel thread
const PF_KTHREAD: u64 = 0x0020_0000;
/// Clock ticks per second used by `/proc/<pid>/stat` (`USER_HZ`, 100 on all mainstream Linux ports)
pub const CLOCK_TICKS: f64 = 100.0;
/// Environment variable used for dynamic linker hijacking
const PRELOAD_VAR: &[u8] = b"LD_PRELOAD=";

/// One running process
#[derive(Debug, Clone, Default, PartialEq)]
#[allow(clippy::struct_excessive_bools)] // independent flags read from /proc
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Kernel command name (`comm`, max 15 characters)
    pub name: String,
    pub state: char,
    /// Real user id
    pub uid: u32,
    /// Effective user id
    pub euid: u32,
    pub user: String,
    /// Executable path, `None` if unreadable (permissions) or a kernel thread
    pub exe: Option<String>,
    /// The executable was deleted from disk after the process started
    pub exe_deleted: bool,
    /// The deleted executable's path holds a new file (rebuilt, updated or upgraded)
    pub exe_replaced: bool,
    pub cmdline: Vec<String>,
    pub cwd: Option<String>,
    pub threads: u32,
    pub rss_kb: u64,
    /// `utime + stime`, in clock ticks
    pub cpu_ticks: u64,
    /// Start time since boot, in clock ticks
    pub start_ticks: u64,
    pub kernel_thread: bool,
    /// Inodes of the sockets this process holds open
    pub socket_inodes: Vec<u64>,
    /// Socket inodes bound to stdin, stdout or stderr (a network one is typical of reverse and
    /// bind shells; unix ones are normal, e.g. the systemd journal)
    pub stdio_inodes: Vec<u64>,
    /// Value of the dynamic linker preload variable in the process environment, if set and readable
    pub ld_preload: Option<String>,
    /// File descriptors were readable (otherwise sockets are unknown: run with more privileges)
    pub fds_readable: bool,
    /// Pid of the process tracing this one with ptrace (debugger or injector), 0 if none
    pub tracer_pid: u32,
    /// Signature of the executable (Windows)
    pub trust: Trust,
    /// Web address the executable was downloaded from (Windows)
    pub origin: Option<String>,
}

impl ProcessInfo {
    /// Basename of the executable, falling back to `comm`
    pub fn exe_name(&self) -> &str {
        self.exe
            .as_deref()
            .and_then(|e| e.rsplit(if cfg!(windows) { '\\' } else { '/' }).next())
            .unwrap_or(&self.name)
    }

    pub fn cmdline_str(&self) -> String {
        if self.cmdline.is_empty() {
            format!("[{}]", self.name)
        } else {
            self.cmdline.join(" ")
        }
    }

    /// Exe is backed by an anonymous memory file (fileless execution)
    pub fn is_memfd(&self) -> bool {
        self.exe
            .as_deref()
            .is_some_and(|e| e.starts_with("/memfd:"))
    }
}

/// Parsed fields of `/proc/<pid>/stat`
#[derive(Debug, PartialEq)]
struct Stat {
    name: String,
    state: char,
    ppid: u32,
    flags: u64,
    cpu_ticks: u64,
    threads: u32,
    start_ticks: u64,
}

/// Parses `/proc/<pid>/stat`; `comm` may contain spaces and parentheses, so it is delimited
/// by the first `(` and the last `)`
fn parse_stat(content: &str) -> Option<Stat> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    let name = content.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = content.get(close + 1..)?.split_whitespace().collect();
    let num = |i: usize| rest.get(i).and_then(|v| v.parse::<u64>().ok());
    Some(Stat {
        name,
        state: rest.first()?.chars().next()?,
        ppid: u32::try_from(num(1)?).ok()?,
        flags: num(6)?,
        cpu_ticks: num(11)? + num(12)?,
        threads: u32::try_from(num(17)?).unwrap_or(u32::MAX),
        start_ticks: num(19)?,
    })
}

/// Start time (clock ticks after boot) of a running process, re-read from `/proc`
pub fn start_ticks(proc_root: &Path, pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    parse_stat(&stat).map(|s| s.start_ticks)
}

/// Real and effective uid from `/proc/<pid>/status`
fn parse_uids(status: &str) -> Option<(u32, u32)> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    let mut it = line.split_whitespace().skip(1);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Resident memory in kB from `/proc/<pid>/status` (`VmRSS`, already in kB whatever the
/// page size of the machine; absent for kernel threads)
fn parse_rss_kb(status: &str) -> u64 {
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

/// `TracerPid` from `/proc/<pid>/status`: the process attached with ptrace, 0 if none
fn parse_tracer(status: &str) -> u32 {
    status
        .lines()
        .find(|l| l.starts_with("TracerPid:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

/// Thread group id from `/proc/<pid>/status` (differs from the pid for threads)
fn parse_tgid(status: &str) -> Option<u32> {
    status
        .lines()
        .find(|l| l.starts_with("Tgid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Maps user ids to names, from an `/etc/passwd`-formatted file
pub fn parse_passwd(content: &str) -> HashMap<u32, String> {
    content
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

/// Splits an exe link target into path and "deleted" marker
fn split_deleted(target: &str) -> (String, bool) {
    match target.strip_suffix(" (deleted)") {
        Some(path) => (path.to_string(), true),
        None => (target.to_string(), false),
    }
}

/// Socket inode from an fd link target like `socket:[12345]`
pub fn socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

fn read_link(path: &Path) -> Option<String> {
    fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Value of the preload variable in a NUL-separated environment block
fn preload_from_environ(environ: &[u8]) -> Option<String> {
    environ
        .split(|c| *c == 0)
        .find_map(|kv| kv.strip_prefix(PRELOAD_VAR))
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .filter(|v| !v.trim().is_empty())
}

/// Reads one process; `None` if it vanished while being read
pub fn read_process(
    proc_root: &Path,
    pid: u32,
    users: &HashMap<u32, String>,
) -> Option<ProcessInfo> {
    let dir = proc_root.join(pid.to_string());
    let stat = parse_stat(&fs::read_to_string(dir.join("stat")).ok()?)?;
    let status = fs::read_to_string(dir.join("status")).unwrap_or_default();
    let (uid, euid) = parse_uids(&status).unwrap_or((u32::MAX, u32::MAX));
    let rss_kb = parse_rss_kb(&status);
    let tracer_pid = parse_tracer(&status);
    let kernel_thread = stat.flags & PF_KTHREAD != 0;

    let (exe, exe_deleted) = if kernel_thread {
        (None, false)
    } else {
        match read_link(&dir.join("exe")) {
            Some(t) => {
                let (p, d) = split_deleted(&t);
                (Some(p), d)
            }
            None => (None, false),
        }
    };
    let exe_replaced = exe_deleted && exe.as_deref().is_some_and(|e| Path::new(e).is_file());
    let cmdline = fs::read(dir.join("cmdline")).map_or_default(|b| {
        b.split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    });

    let mut socket_inodes = Vec::new();
    let mut stdio_inodes = Vec::new();
    let fds_readable = match fs::read_dir(dir.join("fd")) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if let Some(inode) = read_link(&entry.path()).as_deref().and_then(socket_inode) {
                    socket_inodes.push(inode);
                    if matches!(entry.file_name().to_str(), Some("0" | "1" | "2")) {
                        stdio_inodes.push(inode);
                    }
                }
            }
            true
        }
        Err(_) => kernel_thread,
    };

    let ld_preload = fs::read(dir.join("environ"))
        .ok()
        .and_then(|env| preload_from_environ(&env));

    Some(ProcessInfo {
        pid,
        ppid: stat.ppid,
        name: stat.name,
        state: stat.state,
        uid,
        euid,
        user: users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
        exe,
        exe_deleted,
        exe_replaced,
        cmdline,
        cwd: read_link(&dir.join("cwd")),
        threads: stat.threads,
        rss_kb,
        cpu_ticks: stat.cpu_ticks,
        start_ticks: stat.start_ticks,
        kernel_thread,
        socket_inodes,
        stdio_inodes,
        ld_preload,
        fds_readable,
        tracer_pid,
        trust: Trust::Unknown,
        origin: None,
    })
}

/// Pids listed in the proc directory
pub fn list_pids(proc_root: &Path) -> Vec<u32> {
    fs::read_dir(proc_root).map_or_default(|entries| {
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect()
    })
}

/// Reads every process
pub fn scan_processes(proc_root: &Path, users: &HashMap<u32, String>) -> HashMap<u32, ProcessInfo> {
    list_pids(proc_root)
        .into_iter()
        .filter_map(|pid| read_process(proc_root, pid, users).map(|p| (pid, p)))
        .collect()
}

/// Seconds since boot, from `/proc/uptime`
pub fn read_uptime(proc_root: &Path) -> f64 {
    fs::read_to_string(proc_root.join("uptime"))
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0.0)
}

/// Total memory in kB, from `/proc/meminfo`
pub fn read_mem_total_kb(proc_root: &Path) -> u64 {
    fs::read_to_string(proc_root.join("meminfo"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// Processes that exist (their `/proc/<pid>` entry answers) but are missing from the
/// directory listing: the signature of a rootkit hooking `getdents` to hide them.
/// Threads are not listed either, so entries whose thread group id differs are skipped,
/// and a pid must be missing from two listings taken before and after the probe.
pub fn find_hidden_pids(proc_root: &Path, max_pid: u32) -> Vec<u32> {
    let before: HashSet<u32> = list_pids(proc_root).into_iter().collect();
    let mut candidates = Vec::new();
    for pid in 1..=max_pid {
        if before.contains(&pid) {
            continue;
        }
        let Ok(status) = fs::read_to_string(proc_root.join(pid.to_string()).join("status")) else {
            continue;
        };
        if parse_tgid(&status) == Some(pid) {
            candidates.push(pid);
        }
    }
    if candidates.is_empty() {
        return candidates;
    }
    let after: HashSet<u32> = list_pids(proc_root).into_iter().collect();
    candidates.retain(|pid| !after.contains(pid) && proc_root.join(pid.to_string()).exists());
    candidates
}

/// Highest pid the kernel can assign, from `/proc/sys/kernel/pid_max`
pub fn read_pid_max(proc_root: &Path) -> u32 {
    fs::read_to_string(proc_root.join("sys/kernel/pid_max"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(32_768)
        .min(4_194_304)
}

#[cfg(all(test, not(windows)))] // they look at Linux processes and rules
#[allow(
    clippy::unwrap_used,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_stat_with_tricky_comm() {
        let line = "4242 (my (evil) proc) S 1 4242 4242 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 3 0 98765 1000000 512 18446744073709551615";
        let s = parse_stat(line).unwrap();
        assert_eq!(s.name, "my (evil) proc");
        assert_eq!(s.state, 'S');
        assert_eq!(s.ppid, 1);
        assert_eq!(s.cpu_ticks, 300);
        assert_eq!(s.threads, 3);
        assert_eq!(s.start_ticks, 98765);
        assert_eq!(s.flags & PF_KTHREAD, 0);
        let kthread =
            "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0 18446744073709551615";
        assert_ne!(parse_stat(kthread).unwrap().flags & PF_KTHREAD, 0);
    }

    #[test]
    fn test_small_parsers() {
        assert_eq!(
            parse_uids("Name:\tx\nUid:\t1000\t0\t0\t0\n"),
            Some((1000, 0))
        );
        assert_eq!(parse_tgid("Tgid:\t77\nPid:\t78\n"), Some(77));
        assert_eq!(parse_rss_kb("Name:\tx\nVmRSS:\t  20480 kB\n"), 20_480);
        assert_eq!(parse_rss_kb("Name:\tkthreadd\n"), 0);
        assert_eq!(parse_tracer("State:\tt\nTracerPid:\t4242\n"), 4242);
        assert_eq!(parse_tracer("TracerPid:\t0\n"), 0);
        assert_eq!(socket_inode("socket:[123456]"), Some(123_456));
        assert_eq!(socket_inode("pipe:[1]"), None);
        assert_eq!(
            split_deleted("/tmp/x (deleted)"),
            ("/tmp/x".to_string(), true)
        );
        let mut env = b"HOME=/root\0".to_vec();
        env.extend_from_slice(PRELOAD_VAR);
        env.extend_from_slice(b"/tmp/x.so\0");
        assert_eq!(preload_from_environ(&env).as_deref(), Some("/tmp/x.so"));
        assert_eq!(preload_from_environ(b"HOME=/root\0"), None);
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n#c\nbob:x:1000:1000::/home/bob:/bin/sh\n",
        );
        assert_eq!(users[&0], "root");
        assert_eq!(users[&1000], "bob");
    }

    #[test]
    fn test_reads_own_process_from_real_proc() {
        let users = parse_passwd(&fs::read_to_string("/etc/passwd").unwrap_or_default());
        let me = std::process::id();
        let procs = scan_processes(Path::new("/proc"), &users);
        let p = &procs[&me];
        assert_eq!(p.pid, me);
        assert!(p.fds_readable);
        assert!(p.exe.as_deref().is_some_and(|e| e.starts_with('/')));
        assert!(!p.cmdline.is_empty());
        assert!(!p.kernel_thread);
        assert!(p.rss_kb > 0, "resident memory of the test process");
        assert!(
            procs.values().any(|p| p.kernel_thread),
            "kthreadd and friends"
        );
        assert!(read_uptime(Path::new("/proc")) > 0.0);
        assert!(read_mem_total_kb(Path::new("/proc")) > 0);
    }

    #[test]
    fn test_no_hidden_pids_on_a_clean_listing() {
        // probe a small range: every live process in it must be listed
        assert!(find_hidden_pids(Path::new("/proc"), 5000).is_empty());
    }
}
