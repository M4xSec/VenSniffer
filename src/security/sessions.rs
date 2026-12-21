//! Login sessions from the utmp database (`/var/run/utmp`), as listed by `who`

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Size of one `struct utmp` record on Linux (glibc, all 64-bit and 32-bit ports)
const RECORD: usize = 384;
/// `ut_type` of a logged-in user
const USER_PROCESS: i16 = 7;

/// One logged-in session
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub user: String,
    /// Terminal (`pts/3`, `tty2`, `:0`)
    pub line: String,
    /// Remote host or display the session comes from (empty for a local console)
    pub host: String,
    /// Remote address, when the session came over the network
    pub addr: Option<IpAddr>,
    pub pid: u32,
    /// Login time, seconds since the Unix epoch
    pub since: i64,
}

impl Session {
    /// The session was opened from another machine (SSH, telnet...), not on this screen
    ///
    /// sshd and login record the client address; terminal multiplexers and local X sessions
    /// leave it empty and put their own label in the host field (`tmux(1234).%5`, `:0`)
    pub fn is_remote(&self) -> bool {
        self.addr
            .is_some_and(|a| !a.is_unspecified() && !a.is_loopback())
            || self.host.starts_with("via mosh")
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn i32_at(r: &[u8], at: usize) -> i32 {
    r.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, i32::from_ne_bytes)
}

/// Parses utmp records (`ut_type` 0, `ut_pid` 4, `ut_line` 8, `ut_user` 44, `ut_host` 76,
/// `ut_tv` 340, `ut_addr_v6` 348)
pub fn parse_utmp(data: &[u8]) -> Vec<Session> {
    data.as_chunks::<RECORD>()
        .0
        .iter()
        .filter(|r| i16::from_ne_bytes([r[0], r[1]]) == USER_PROCESS)
        .map(|r| {
            let words: Vec<u32> = (0..4)
                .map(|i| u32::from_ne_bytes(i32_at(r, 348 + 4 * i).to_ne_bytes()))
                .collect();
            let addr = if words[1..].iter().all(|w| *w == 0) {
                (words[0] != 0).then(|| IpAddr::V4(Ipv4Addr::from(words[0].to_ne_bytes())))
            } else {
                let mut b = [0_u8; 16];
                for (i, w) in words.iter().enumerate() {
                    b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
                }
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            };
            Session {
                user: c_string(&r[44..76]),
                line: c_string(&r[8..40]),
                host: c_string(&r[76..332]),
                addr,
                pid: u32::try_from(i32_at(r, 4)).unwrap_or(0),
                since: i64::from(i32_at(r, 340)),
            }
        })
        .collect()
}

/// Current login sessions (empty if the database is missing, e.g. on systemd-only distros)
pub fn read_sessions(utmp: &Path) -> Vec<Session> {
    fs::read(utmp).map_or_default(|d| parse_utmp(&d))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn record(kind: i16, pid: i32, line: &str, user: &str, host: &str, addr: [u8; 4]) -> Vec<u8> {
        let mut r = vec![0_u8; RECORD];
        r[0..2].copy_from_slice(&kind.to_ne_bytes());
        r[4..8].copy_from_slice(&pid.to_ne_bytes());
        r[8..8 + line.len()].copy_from_slice(line.as_bytes());
        r[44..44 + user.len()].copy_from_slice(user.as_bytes());
        r[76..76 + host.len()].copy_from_slice(host.as_bytes());
        r[340..344].copy_from_slice(&1_700_000_000_i32.to_ne_bytes());
        r[348..352].copy_from_slice(&addr);
        r
    }

    #[test]
    fn test_parse_utmp_keeps_user_sessions() {
        let mut data = record(2, 0, "~", "reboot", "6.8.0", [0; 4]); // BOOT_TIME
        data.extend(record(7, 1200, "tty2", "alice", ":0", [0; 4]));
        data.extend(record(
            7,
            3300,
            "pts/4",
            "bob",
            "203.0.113.7",
            [203, 0, 113, 7],
        ));
        data.extend(record(7, 3400, "pts/9", "alice", "tmux(18780).%11", [0; 4]));
        let s = parse_utmp(&data);
        assert_eq!(s.len(), 3);
        assert!(!s[2].is_remote(), "tmux panes are local");
        assert_eq!(s[0].user, "alice");
        assert!(!s[0].is_remote());
        assert_eq!(s[1].line, "pts/4");
        assert_eq!(s[1].pid, 3300);
        assert_eq!(s[1].since, 1_700_000_000);
        assert_eq!(s[1].addr, Some("203.0.113.7".parse().unwrap()));
        assert!(s[1].is_remote());
    }

    #[test]
    fn test_reads_real_utmp_without_panicking() {
        let _ = read_sessions(Path::new("/var/run/utmp"));
    }
}
