//! Fills the snapshot of processes, sockets and logins on Windows

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vensniffer_windows as win;

use crate::security::procfs::{CLOCK_TICKS, ProcessInfo};
use crate::security::sessions::Session;
use crate::security::snapshot::SystemSnapshot;
use crate::security::sockets::{
    self, Direction, LinkKind, LinkSocket, Proto, SockState, SocketEntry,
};
use crate::security::trust::Trust;
use crate::security::win::parse;
use crate::security::win::rules::user_writable;

/// Hundreds of nanoseconds in one of our clock ticks
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
const TICK: u64 = 10_000_000 / CLOCK_TICKS as u64;
/// Time spent on signatures in one scan. The rest waits for the next one
const TRUST_BUDGET: Duration = Duration::from_millis(400);
/// Files above this are too slow to hash while somebody waits
const TRUST_MAX_LEN: u64 = 600 << 20;
/// How often every process is asked again whether it loaded a capture library
const MODULES_EVERY: Duration = Duration::from_secs(60);
const CAPTURE_LIBRARIES: &[&str] = &["wpcap.dll", "packet.dll", "npcap.dll", "windivert.dll"];

/// What does not change while a process runs, so it is only asked once
struct Known {
    started: u64,
    details: Option<win::Details>,
}

#[derive(Default)]
struct Cache {
    processes: HashMap<u32, Known>,
    /// Account names by SID
    names: HashMap<String, String>,
    capture: HashMap<u32, u64>,
    modules_seen: HashSet<(u32, u64)>,
    modules_at: Option<Instant>,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Mutex::default);

type Stamp = (Option<SystemTime>, u64);
type TrustMap = HashMap<String, (Stamp, Trust, Option<String>)>;
static TRUST: LazyLock<Mutex<TrustMap>> = LazyLock::new(Mutex::default);

/// Signature of a file and where it was downloaded from. Remembered until the file changes
pub fn trust(path: &str) -> (Trust, Option<String>) {
    let Ok(meta) = std::fs::metadata(path) else {
        return (Trust::Unknown, None);
    };
    let stamp = (meta.modified().ok(), meta.len());
    let map = || TRUST.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((s, t, o)) = map().get(path)
        && *s == stamp
    {
        return (t.clone(), o.clone());
    }
    let t = if meta.len() > TRUST_MAX_LEN || !meta.is_file() {
        Trust::Unknown
    } else {
        match win::verify(Path::new(path)) {
            win::Trust::Unknown => Trust::Unknown,
            win::Trust::Signed(by) => Trust::Signed(by),
            win::Trust::Unsigned => Trust::Unsigned,
            win::Trust::Invalid(why) => Trust::Invalid(why),
        }
    };
    // browsers write the source of a download into a second stream of the file
    let origin = std::fs::read(format!("{path}:Zone.Identifier"))
        .ok()
        .and_then(|b| parse::origin(&String::from_utf8_lossy(&b)));
    map().insert(path.to_string(), (stamp, t.clone(), origin.clone()));
    (t, origin)
}

/// The answer of [`trust`] if it is known already
fn known_trust(path: &str) -> Option<(Trust, Option<String>)> {
    let map = TRUST.lock().unwrap_or_else(PoisonError::into_inner);
    map.get(path).map(|(_, t, o)| (t.clone(), o.clone()))
}

/// Hundreds of nanoseconds since 1601, the clock Windows writes start times in
fn now() -> u64 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(unix.as_nanos() / 100).unwrap_or(0) + 116_444_736_000_000_000
}

pub fn start_ticks(pid: u32) -> Option<u64> {
    win::start_time(pid).map(|t| t / TICK)
}

pub fn exe_file(pid: u32) -> Option<PathBuf> {
    let cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    cache
        .processes
        .get(&pid)?
        .details
        .as_ref()?
        .exe
        .as_deref()
        .map(PathBuf::from)
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Kernel parts that show up as processes
fn is_kernel(p: &win::Process) -> bool {
    p.pid <= 4
        || (p.ppid == 4
            && matches!(
                p.name.as_str(),
                "Registry" | "Memory Compression" | "Secure System" | "MemCompression"
            ))
        || p.name == "Secure System"
}

pub fn snapshot() -> SystemSnapshot {
    let begin = Instant::now();
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    // number 0 stands for the time nothing runs
    let list: Vec<win::Process> = win::processes()
        .into_iter()
        .filter(|p| p.pid != 0)
        .collect();
    let alive: HashMap<u32, u64> = list.iter().map(|p| (p.pid, p.started)).collect();
    cache
        .processes
        .retain(|pid, k| alive.get(pid) == Some(&k.started));

    let mut processes = HashMap::new();
    for p in &list {
        let Cache {
            processes: known,
            names,
            ..
        } = &mut *cache;
        let kernel_thread = is_kernel(p);
        let details = &known
            .entry(p.pid)
            .or_insert_with(|| Known {
                started: p.started,
                details: if kernel_thread {
                    None
                } else {
                    win::details(p.pid, &p.name, names)
                },
            })
            .details;
        let d = details.clone().unwrap_or_default();
        let mut info = ProcessInfo {
            pid: p.pid,
            ppid: p.ppid,
            name: p.name.clone(),
            state: if p.suspended { 'T' } else { 'S' },
            uid: if details.is_none() && (kernel_thread || p.session == 0) {
                18
            } else {
                d.rid
            },
            euid: if d.elevated || details.is_none() && (kernel_thread || p.session == 0) {
                0
            } else {
                d.rid
            },
            user: if d.user.is_empty() {
                if kernel_thread {
                    r"NT AUTHORITY\SYSTEM"
                } else {
                    "(no access)"
                }
                .to_string()
            } else {
                parse::short_user(&d.user, &hostname())
            },
            exe: d.exe,
            cmdline: if d.cmdline.is_empty() {
                Vec::new()
            } else {
                vec![d.cmdline.trim().to_string()]
            },
            cwd: d.cwd,
            threads: p.threads,
            rss_kb: p.rss_kb,
            cpu_ticks: p.cpu / TICK,
            start_ticks: p.started / TICK,
            kernel_thread,
            fds_readable: details.is_some(),
            tracer_pid: 0,
            ..ProcessInfo::default()
        };
        if let Some((t, o)) = info.exe.as_deref().and_then(known_trust) {
            (info.trust, info.origin) = (t, o);
        }
        processes.insert(p.pid, info);
    }
    check_signatures(&mut processes, begin);

    let sockets = open_sockets(true, true);
    // an owner is all Windows tells about a socket, so its number stands for all its sockets
    let mut socket_owner: HashMap<u64, u32> = sockets
        .iter()
        .filter(|s| s.inode != 0)
        .filter_map(|s| Some((s.inode, u32::try_from(s.inode).ok()?)))
        .collect();
    let link_sockets = capture_users(&mut cache, &alive);
    socket_owner.extend(
        link_sockets
            .iter()
            .filter_map(|l| Some((l.inode, u32::try_from(l.inode).ok()?))),
    );
    let sessions = win::sessions()
        .into_iter()
        .map(|s| Session {
            user: parse::short_user(&s.user, &hostname()),
            line: s.station,
            host: s.client,
            addr: s.address,
            pid: 0,
            since: s.since,
        })
        .collect();
    #[allow(clippy::cast_precision_loss)]
    SystemSnapshot {
        processes,
        sockets,
        link_sockets,
        sessions,
        socket_owner,
        // same clock as the start times
        uptime_secs: now() as f64 / 1e7,
        mem_total_kb: win::memory_total_kb(),
        scan_ms: begin.elapsed().as_millis(),
        ..SystemSnapshot::default()
    }
}

/// Programs in folders of the user first and always, the others while there is time
fn check_signatures(processes: &mut HashMap<u32, ProcessInfo>, begin: Instant) {
    let mut open: Vec<String> = processes
        .values()
        .filter(|p| p.trust == Trust::Unknown)
        .filter_map(|p| p.exe.clone())
        .filter(|e| known_trust(e).is_none())
        .collect();
    open.sort_unstable();
    open.dedup();
    open.sort_by_key(|e| !user_writable(e));
    for exe in open {
        if !user_writable(&exe) && begin.elapsed() > TRUST_BUDGET {
            break;
        }
        let (t, o) = trust(&exe);
        for p in processes
            .values_mut()
            .filter(|p| p.exe.as_deref() == Some(&exe))
        {
            (p.trust, p.origin) = (t.clone(), o.clone());
        }
    }
}

/// Programs that loaded a capture library. Asking costs time, so new processes are asked at once
/// and the others now and then
fn capture_users(cache: &mut Cache, alive: &HashMap<u32, u64>) -> Vec<LinkSocket> {
    cache.capture.retain(|p, start| alive.get(p) == Some(start));
    if cache.modules_at.is_none_or(|t| t.elapsed() > MODULES_EVERY) {
        cache.modules_at = Some(Instant::now());
        cache.modules_seen.clear();
    }
    let ask: Vec<u32> = alive
        .iter()
        .filter(|(p, s)| cache.modules_seen.insert((**p, **s)))
        .map(|(p, _)| *p)
        .collect();
    for (pid, _) in win::modules_named(ask.into_iter(), CAPTURE_LIBRARIES) {
        cache
            .capture
            .insert(pid, alive.get(&pid).copied().unwrap_or(0));
    }
    let mut out: Vec<LinkSocket> = cache
        .capture
        .keys()
        .map(|pid| LinkSocket {
            kind: LinkKind::Packet,
            inode: u64::from(*pid),
            protocol: 3,
            iface: 0,
        })
        .collect();
    out.sort_unstable_by_key(|l| l.inode);
    out
}

/// Sockets with the id of their owner in place of an inode
pub fn open_sockets(tcp: bool, udp: bool) -> Vec<SocketEntry> {
    let mut all: Vec<SocketEntry> = win::sockets(tcp, udp)
        .into_iter()
        .map(|s| SocketEntry {
            proto: if s.tcp { Proto::Tcp } else { Proto::Udp },
            local: s.local,
            remote: s.remote,
            state: match s.state {
                2 => SockState::Listen,
                3 => SockState::SynSent,
                4 => SockState::SynRecv,
                5 => SockState::Established,
                6 => SockState::FinWait1,
                7 => SockState::FinWait2,
                8 => SockState::CloseWait,
                9 => SockState::Closing,
                10 => SockState::LastAck,
                11 => SockState::TimeWait,
                _ => SockState::Close,
            },
            uid: 0,
            inode: u64::from(s.pid),
            direction: Direction::Outbound,
        })
        .collect();
    sockets::classify(&mut all);
    all
}
