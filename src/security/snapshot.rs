//! A point-in-time view of every process and socket on the host

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::security::procfs::{self, ProcessInfo};
use crate::security::sessions::{self, Session};
use crate::security::sockets::{self, LinkSocket, SocketEntry};

#[derive(Debug, Clone, Default)]
pub struct SystemSnapshot {
    pub processes: HashMap<u32, ProcessInfo>,
    pub sockets: Vec<SocketEntry>,
    /// Packet-capture and raw IP sockets
    pub link_sockets: Vec<LinkSocket>,
    /// Interfaces in promiscuous mode
    pub promiscuous: Vec<String>,
    /// Interface index -> name
    pub interfaces: HashMap<u32, String>,
    /// Logged-in users
    pub sessions: Vec<Session>,
    /// Socket inode -> owning pid
    pub socket_owner: HashMap<u64, u32>,
    /// Seconds since boot when the snapshot was taken
    pub uptime_secs: f64,
    pub mem_total_kb: u64,
    /// How long the scan took, in milliseconds
    pub scan_ms: u128,
}

impl SystemSnapshot {
    /// Scans the given proc root (normally `/proc`)
    pub fn scan(proc_root: &Path, passwd: &Path) -> Self {
        let start = Instant::now();
        let users = procfs::parse_passwd(&fs::read_to_string(passwd).unwrap_or_default());
        let processes = procfs::scan_processes(proc_root, &users);
        let sockets = sockets::scan_sockets(proc_root);
        let link_sockets = sockets::scan_link_sockets(proc_root);
        let socket_owner = processes
            .values()
            .flat_map(|p| p.socket_inodes.iter().map(move |i| (*i, p.pid)))
            .collect();
        Self {
            processes,
            sockets,
            link_sockets,
            promiscuous: sockets::promiscuous_interfaces(Path::new("/sys/class/net")),
            interfaces: sockets::interface_names(Path::new("/sys/class/net")),
            sessions: sessions::read_sessions(Path::new("/var/run/utmp")),
            socket_owner,
            uptime_secs: procfs::read_uptime(proc_root),
            mem_total_kb: procfs::read_mem_total_kb(proc_root),
            scan_ms: start.elapsed().as_millis(),
        }
    }

    /// Process owning a socket, if known
    pub fn owner(&self, socket: &SocketEntry) -> Option<&ProcessInfo> {
        if socket.inode == 0 {
            return None;
        }
        self.processes.get(self.socket_owner.get(&socket.inode)?)
    }

    /// Interface a packet socket is bound to ("all interfaces" for index 0)
    pub fn iface_label(&self, socket: &LinkSocket) -> String {
        match socket.kind {
            crate::security::sockets::LinkKind::Raw => "-".to_string(),
            crate::security::sockets::LinkKind::Packet if socket.iface == 0 => {
                "all interfaces".to_string()
            }
            crate::security::sockets::LinkKind::Packet => self
                .interfaces
                .get(&socket.iface)
                .cloned()
                .unwrap_or_else(|| format!("#{}", socket.iface)),
        }
    }

    /// Process owning a packet-capture or raw socket, if known
    pub fn link_owner(&self, socket: &LinkSocket) -> Option<&ProcessInfo> {
        self.processes.get(self.socket_owner.get(&socket.inode)?)
    }

    /// Sockets held by a process
    pub fn sockets_of(&self, pid: u32) -> impl Iterator<Item = &SocketEntry> {
        self.sockets
            .iter()
            .filter(move |s| s.inode != 0 && self.socket_owner.get(&s.inode) == Some(&pid))
    }

    /// Number of sockets held by each process
    pub fn socket_counts(&self) -> HashMap<u32, usize> {
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for s in self.sockets.iter().filter(|s| s.inode != 0) {
            if let Some(pid) = self.socket_owner.get(&s.inode) {
                *counts.entry(*pid).or_default() += 1;
            }
        }
        counts
    }

    /// Parent -> children (sorted by pid)
    pub fn children_map(&self) -> HashMap<u32, Vec<u32>> {
        let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
        for p in self.processes.values() {
            map.entry(p.ppid).or_default().push(p.pid);
        }
        for children in map.values_mut() {
            children.sort_unstable();
        }
        map
    }

    /// The process and its ancestors, from the process up to the root
    pub fn ancestry(&self, pid: u32) -> Vec<&ProcessInfo> {
        let mut chain = Vec::new();
        let mut current = self.processes.get(&pid);
        while let Some(p) = current {
            if chain.iter().any(|c: &&ProcessInfo| c.pid == p.pid) || chain.len() > 64 {
                break;
            }
            chain.push(p);
            current = if p.ppid == 0 {
                None
            } else {
                self.processes.get(&p.ppid)
            };
        }
        chain
    }

    /// Processes whose file descriptors could be read, and total user-space processes
    pub fn visibility(&self) -> (usize, usize) {
        let user: Vec<&ProcessInfo> = self
            .processes
            .values()
            .filter(|p| !p.kernel_thread)
            .collect();
        (user.iter().filter(|p| p.fds_readable).count(), user.len())
    }

    /// Age of a process in seconds
    pub fn age_secs(&self, p: &ProcessInfo) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let started = p.start_ticks as f64 / procfs::CLOCK_TICKS;
        (self.uptime_secs - started).max(0.0)
    }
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
    fn test_real_snapshot_links_sockets_to_processes() {
        let snap = SystemSnapshot::scan(Path::new("/proc"), Path::new("/etc/passwd"));
        let me = std::process::id();
        assert!(snap.processes.contains_key(&me));
        let chain = snap.ancestry(me);
        assert_eq!(chain[0].pid, me);
        assert!(chain.len() >= 2, "test runner has a parent");
        let (readable, total) = snap.visibility();
        assert!(readable > 0 && readable <= total);
        // a listener we own must be attributed to us
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let snap = SystemSnapshot::scan(Path::new("/proc"), Path::new("/etc/passwd"));
        let mine: Vec<_> = snap.sockets_of(me).collect();
        assert!(
            mine.iter().any(|s| s.local.port() == port
                && s.direction == crate::security::sockets::Direction::Listening),
            "{mine:?}"
        );
        drop(listener);
    }
}
