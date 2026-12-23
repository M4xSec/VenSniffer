//! Runs the collectors on the computer the tests run on

use std::collections::HashSet;

use crate::packets::owners::Finder;
use crate::packets::proto::Proto;
use crate::security::actions::{self, ProcAction};
use crate::security::findings::Severity;
use crate::security::platform;
use crate::security::sockets::Direction;

#[test]
fn test_snapshot_describes_this_process() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let snap = platform::snapshot();
    let me = std::process::id();
    let p = &snap.processes[&me];
    assert!(p.fds_readable && p.exe.is_some() && !p.kernel_thread);
    assert!(
        (0.0..600.0).contains(&snap.age_secs(p)),
        "{}",
        snap.age_secs(p)
    );
    assert_eq!(platform::start_ticks(me), Some(p.start_ticks));
    assert!(platform::exe_file(me).unwrap().is_file());
    assert!(snap.processes[&4].kernel_thread && !snap.processes.contains_key(&0));
    let mine: Vec<_> = snap.sockets_of(me).collect();
    assert!(
        mine.iter()
            .any(|s| s.local.port() == port && s.direction == Direction::Listening)
    );
    // the parts of Windows that always run
    for name in [
        "System",
        "csrss.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
    ] {
        assert!(snap.processes.values().any(|p| p.name == name), "{name}");
    }
    // ids and start times stay the same from scan to scan
    let again = platform::snapshot();
    assert_eq!(again.processes[&me].start_ticks, p.start_ticks);
    assert!(again.uptime_secs > snap.uptime_secs);
    // the core of Windows must never look fake
    let odd: Vec<_> = platform::evaluate(&again, &std::collections::HashMap::new())
        .into_iter()
        .filter(|f| {
            [
                "fake-core",
                "wrong-parent",
                "bare-svchost",
                "look-alike",
                "unsigned-system",
            ]
            .iter()
            .any(|r| f.id.starts_with(r))
        })
        .collect();
    assert!(odd.is_empty(), "{odd:#?}");
}

#[test]
fn test_actions_refuse_a_reused_id() {
    let mut child = std::process::Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let start = platform::start_ticks(pid).unwrap();
    assert!(actions::apply(pid, start + 1, false, ProcAction::Kill).is_err());
    assert!(child.try_wait().unwrap().is_none());
    actions::apply(pid, start, false, ProcAction::Suspend).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(platform::snapshot().processes[&pid].state, 'T');
    // it has no window, so it is ended
    actions::apply(pid, start, false, ProcAction::Terminate).unwrap();
    assert!(!child.wait().unwrap().success());
}

#[test]
fn test_owner_of_a_connection() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let got = Finder::default().find(&HashSet::from([(Proto::Tcp, port)]));
    assert_eq!((got[0].pid, got[0].local.1), (std::process::id(), port));
    assert!(got[0].name.ends_with(".exe"));
}

#[test]
fn test_deep_scan_reads_every_place() {
    let r = platform::deep_scan();
    let kinds: HashSet<&str> = r.inventory.iter().map(|i| i.kind).collect();
    for k in [
        "service",
        "driver",
        "scheduled task",
        "print monitor",
        "netsh helper",
        "administrator",
    ] {
        assert!(
            kinds.contains(k),
            "{k} is missing: {kinds:?}, not readable: {:?}",
            r.unreadable
        );
    }
    assert!(r.integrity.verified > 10);
    let mut per: Vec<(&str, usize)> = kinds
        .iter()
        .map(|k| (*k, r.inventory.iter().filter(|i| i.kind == *k).count()))
        .collect();
    per.sort_by_key(|p| std::cmp::Reverse(p.1));
    println!(
        "{} ms, not readable: {:?}\n{per:?}",
        r.duration_ms, r.unreadable
    );
    for f in r.findings.iter().filter(|f| f.severity >= Severity::Low) {
        println!("[{}] {} | {}", f.severity, f.title, f.detail);
    }
}
