//! SSH login history from the authentication log (`/var/log/auth.log` on Debian / Ubuntu,
//! `/var/log/secure` on Red Hat family systems): password-guessing (brute force) sources and
//! successful logins, including a success from an address that was guessing (MITRE ATT&CK
//! T1110.001, T1078). The same lines `fail2ban` and Elastic's "Potential SSH Brute Force"
//! rule work from.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// One successful SSH login
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub time: String,
    pub user: String,
    pub from: String,
    /// `password`, `publickey`, `keyboard-interactive/pam`...
    pub method: String,
}

/// Failed attempts from one address
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailedSource {
    pub attempts: usize,
    pub users: BTreeSet<String>,
    pub last_time: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthLogReport {
    /// Log files that were read
    pub files: Vec<String>,
    pub logins: Vec<Login>,
    pub failures: BTreeMap<String, FailedSource>,
}

/// Timestamp at the start of a syslog line: ISO 8601 (`2025-12-21T03:02:01.1+01:00`) or
/// traditional (`Dec 21 03:02:01`)
fn line_time(line: &str) -> String {
    let mut words = line.split_whitespace();
    match words.next() {
        Some(first) if first.contains('T') && first.starts_with(|c: char| c.is_ascii_digit()) => {
            first.chars().take(19).collect::<String>().replace('T', " ")
        }
        Some(month) => {
            let rest: Vec<&str> = words.take(2).collect();
            format!("{month} {}", rest.join(" "))
        }
        None => String::new(),
    }
}

/// Word following `marker` in `line`
fn word_after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &line[line.find(marker)? + marker.len()..];
    rest.split_whitespace().next()
}

/// Parses the sshd lines of an authentication log
pub fn parse(content: &str, report: &mut AuthLogReport) {
    for line in content.lines().filter(|l| l.contains("sshd")) {
        if let Some(pos) = line.find("Accepted ") {
            // Accepted publickey for alice from 203.0.113.7 port 52144 ssh2: ...
            let rest = &line[pos + "Accepted ".len()..];
            let mut w = rest.split_whitespace();
            let method = w.next().unwrap_or_default().to_string();
            if let (Some(user), Some(from)) =
                (word_after(rest, " for "), word_after(rest, " from "))
            {
                report.logins.push(Login {
                    time: line_time(line),
                    user: user.to_string(),
                    from: from.to_string(),
                    method,
                });
            }
        } else if line.contains("Failed password for")
            || line.contains("Failed publickey for")
            || line.contains("Invalid user ")
        {
            // Failed password for [invalid user] bob from 198.51.100.9 port 4242 ssh2
            // Invalid user admin from 198.51.100.9 port 4242
            let Some(from) = word_after(line, " from ") else {
                continue;
            };
            let user = if let Some(u) = word_after(line, "invalid user ") {
                u
            } else if let Some(u) = word_after(line, "Invalid user ") {
                u
            } else {
                word_after(line, " for ").unwrap_or("?")
            };
            // "Invalid user" is followed by "Failed password for invalid user" for the same
            // attempt: count the password failure only
            if line.contains("Invalid user ") && !line.contains("Failed") {
                let entry = report.failures.entry(from.to_string()).or_default();
                entry.users.insert(user.to_string());
                entry.last_time = line_time(line);
                continue;
            }
            let entry = report.failures.entry(from.to_string()).or_default();
            entry.attempts += 1;
            entry.users.insert(user.to_string());
            entry.last_time = line_time(line);
        }
    }
}

/// Reads the current and the previous (rotated, uncompressed) authentication logs
pub fn read(log_dir: &Path) -> AuthLogReport {
    let mut report = AuthLogReport::default();
    // oldest first, so the last login / attempt times end up being the newest ones
    for name in ["auth.log.1", "auth.log", "secure.1", "secure"] {
        let path = log_dir.join(name);
        if let Ok(bytes) = fs::read(&path) {
            parse(&String::from_utf8_lossy(&bytes), &mut report);
            report.files.push(path.display().to_string());
        }
    }
    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const LOG: &str = "\
2025-12-21T03:00:01.000000+01:00 host sshd[100]: Invalid user admin from 198.51.100.9 port 4242
2025-12-21T03:00:01.100000+01:00 host sshd[100]: Failed password for invalid user admin from 198.51.100.9 port 4242 ssh2
2025-12-21T03:00:02.000000+01:00 host sshd[101]: Failed password for root from 198.51.100.9 port 4243 ssh2
Dec 21 03:00:03 host sshd[102]: Failed password for alice from 198.51.100.9 port 4244 ssh2
2025-12-21T03:05:00.000000+01:00 host sshd[200]: Accepted password for alice from 198.51.100.9 port 4300 ssh2
2025-12-21T09:00:00.000000+01:00 host sshd[300]: Accepted publickey for alice from 203.0.113.7 port 52144 ssh2: ED25519 SHA256:x
2025-12-21T09:00:01.000000+01:00 host sudo: alice : TTY=pts/1 ; COMMAND=/usr/bin/ls
";

    #[test]
    fn test_parse_failures_and_logins() {
        let mut r = AuthLogReport::default();
        parse(LOG, &mut r);
        let src = &r.failures["198.51.100.9"];
        assert_eq!(
            src.attempts, 3,
            "the Invalid user line is not a second attempt"
        );
        assert_eq!(
            src.users.iter().cloned().collect::<Vec<_>>(),
            vec!["admin", "alice", "root"]
        );
        assert_eq!(src.last_time, "Dec 21 03:00:03");
        assert_eq!(r.logins.len(), 2);
        assert_eq!(r.logins[0].user, "alice");
        assert_eq!(r.logins[0].method, "password");
        assert_eq!(r.logins[0].time, "2025-12-21 03:05:00");
        assert_eq!(r.logins[1].from, "203.0.113.7");
        assert_eq!(r.logins[1].method, "publickey");
    }
}
