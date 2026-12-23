//! Checks against the running system: they need Windows, and compare with what the standard
//! library or Windows itself says

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use super::*;

fn sleeper() -> Child {
    Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn state(pid: u32) -> Option<Process> {
    processes().into_iter().find(|p| p.pid == pid)
}

#[test]
fn own_process_is_described_correctly() {
    let me = std::process::id();
    let p = state(me).unwrap();
    assert!(p.started > 0 && p.rss_kb > 500 && p.threads > 0 && !p.suspended);
    assert_eq!(start_time(me), Some(p.started));
    let d = details(me, &p.name, &mut HashMap::new()).unwrap();
    let exe = std::env::current_exe().unwrap();
    assert_eq!(
        d.exe.as_deref().map(str::to_lowercase),
        exe.to_str().map(str::to_lowercase)
    );
    assert!(d.cmdline.to_lowercase().contains(&p.name.to_lowercase()));
    assert_eq!(
        d.cwd.unwrap().to_lowercase(),
        std::env::current_dir()
            .unwrap()
            .to_str()
            .unwrap()
            .to_lowercase()
    );
    let name = std::env::var("USERNAME").unwrap().to_lowercase();
    assert!(
        d.user.to_lowercase().ends_with(&format!("\\{name}")),
        "{}",
        d.user
    );
    assert_eq!(d.elevated, elevated());
    assert!(processes().len() > 30);
}

#[test]
fn child_is_suspended_resumed_and_ended() {
    let mut c = sleeper();
    let pid = c.id();
    assert_eq!(state(pid).unwrap().ppid, std::process::id());
    suspend(pid).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(state(pid).unwrap().suspended);
    resume(pid).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(!state(pid).unwrap().suspended);
    assert_eq!(close_windows(pid), 0);
    kill(pid).unwrap();
    c.wait().unwrap();
    assert!(state(pid).is_none() && kill(pid).is_err());
}

#[test]
fn own_sockets_are_listed_with_their_owner() {
    let me = std::process::id();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let l6 = TcpListener::bind("[::1]:0").unwrap();
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    let all = sockets(true, true);
    let find = |tcp, a| {
        all.iter()
            .find(|s| s.tcp == tcp && s.local == a)
            .copied()
            .unwrap()
    };
    // the accepted connection has the same local address
    let s = *all
        .iter()
        .find(|s| s.local == l.local_addr().unwrap() && s.state == 2)
        .unwrap();
    assert_eq!((s.state, s.pid, s.remote.port()), (2, me, 0));
    let s = find(true, c.local_addr().unwrap());
    assert_eq!((s.state, s.pid, s.remote), (5, me, l.local_addr().unwrap()));
    assert_eq!(find(true, l6.local_addr().unwrap()).pid, me);
    assert_eq!(find(false, u.local_addr().unwrap()).pid, me);
    assert!(sockets(false, true).iter().all(|s| !s.tcp));
}

#[test]
fn signatures() {
    let sys = Path::new(r"C:\Windows\System32");
    // signed through a catalog, and inside the file
    for f in [
        sys.join("notepad.exe"),
        sys.join("ping.exe"),
        sys.join("kernel32.dll"),
        Path::new(r"C:\Windows\explorer.exe").into(),
    ] {
        let t = verify(&f);
        assert!(
            matches!(&t, Trust::Signed(by) if by.contains("Microsoft")),
            "{f:?} {t:?}"
        );
    }
    assert_eq!(verify(&std::env::current_exe().unwrap()), Trust::Unsigned);
    // one changed byte in a file that carries its signature
    let mut b = std::fs::read(r"C:\Windows\explorer.exe").unwrap();
    let at = b.len() / 3;
    b[at] ^= 0xff;
    let copy = std::env::temp_dir().join(format!("vensniffer-test-{}.exe", std::process::id()));
    std::fs::write(&copy, b).unwrap();
    let t = verify(&copy);
    std::fs::remove_file(&copy).unwrap();
    assert!(
        matches!(&t, Trust::Invalid(why) if why.contains("changed")),
        "{t:?}"
    );
    assert_eq!(verify(Path::new(r"C:\nothing\here.exe")), Trust::Unknown);
}

#[test]
fn network_and_sessions() {
    let a = adapters();
    let up = a.iter().find(|a| a.up && !a.gateways.is_empty()).unwrap();
    assert!(
        up.guid.starts_with('{') && !up.name.is_empty() && !up.dns.is_empty() && up.mtu >= 1280,
        "{up:?}"
    );
    assert!(
        ping("127.0.0.1".parse().unwrap(), Duration::from_secs(2)).unwrap()
            < Duration::from_millis(500)
    );
    assert!(ping("::1".parse().unwrap(), Duration::from_secs(2)).is_ok());
    assert_eq!(
        ping("192.0.2.1".parse().unwrap(), Duration::from_millis(600)).is_ok(),
        false
    );
    let s = sessions();
    assert!(
        s.iter().any(|s| s.active && s.since > 1_600_000_000),
        "{s:?}"
    );
    assert!(memory_total_kb() > 1 << 20 && uptime_ms() > 1000);
}

#[test]
fn nothing_hides_on_a_normal_machine() {
    assert_eq!(hidden_processes(131_072), Vec::<u32>::new());
    let me = std::process::id();
    assert!(modules_named([me].into_iter(), &["kernel32.dll"]).len() == 1);
    assert!(find_injected_threads().iter().all(|i| i.pid != me));
    assert!(!open_url("calc.exe") && !open_url(r"file:///C:/Windows/System32/calc.exe"));
}
