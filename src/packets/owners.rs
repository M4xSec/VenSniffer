//! Fast answer to "which program opened this connection?" for connections too short to show up
//! in the regular process scan

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(not(windows))]
use std::{fs, path::Path};

use crate::packets::proto::Proto;
use crate::packets::record::SocketOwner;
use crate::security::sockets;
#[cfg(not(windows))]
use crate::security::sockets::scan_protocols;

/// Remembers which processes opened connections lately: they are the likely next ones
#[derive(Debug, Default)]
pub struct Finder {
    #[cfg(not(windows))]
    recent: Vec<u32>,
    /// Process names, read again when an unknown process shows up
    #[cfg(windows)]
    names: HashMap<u32, Arc<str>>,
}

#[cfg(windows)]
impl Finder {
    /// Owners of the sockets on the given local ports. The socket table of Windows names them
    pub fn find(&mut self, wanted: &HashSet<(Proto, u16)>) -> Vec<SocketOwner> {
        let has = |p| wanted.iter().any(|w| w.0 == p);
        let open: Vec<(Proto, sockets::SocketEntry)> =
            crate::security::win::collect::open_sockets(has(Proto::Tcp), has(Proto::Udp))
                .into_iter()
                .map(|s| match s.proto {
                    sockets::Proto::Tcp => (Proto::Tcp, s),
                    sockets::Proto::Udp => (Proto::Udp, s),
                })
                .filter(|(l4, s)| s.inode != 0 && wanted.contains(&(*l4, s.local.port())))
                .collect();
        let pid = |s: &sockets::SocketEntry| u32::try_from(s.inode).unwrap_or(0);
        if open.iter().any(|(_, s)| !self.names.contains_key(&pid(s))) {
            self.names = vensniffer_windows::processes()
                .into_iter()
                .map(|p| (p.pid, Arc::from(p.name.as_str())))
                .collect();
        }
        open.into_iter()
            .filter_map(|(l4, s)| {
                Some(SocketOwner {
                    l4,
                    local: (Some(plain(s.local.ip())), s.local.port()),
                    remote: (s.remote.port() != 0).then(|| (plain(s.remote.ip()), s.remote.port())),
                    pid: pid(&s),
                    name: self.names.get(&pid(&s))?.clone(),
                })
            })
            .collect()
    }
}

#[cfg(not(windows))]
impl Finder {
    /// Owners of the sockets on the given local ports
    pub fn find(&mut self, wanted: &HashSet<(Proto, u16)>) -> Vec<SocketOwner> {
        let proc_root = Path::new("/proc");
        let protos: Vec<sockets::Proto> = [
            (Proto::Tcp, sockets::Proto::Tcp),
            (Proto::Udp, sockets::Proto::Udp),
        ]
        .into_iter()
        .filter(|(p, _)| wanted.iter().any(|w| w.0 == *p))
        .map(|(_, s)| s)
        .collect();
        let mut open: HashMap<u64, (Proto, sockets::SocketEntry)> =
            scan_protocols(proc_root, &protos)
                .into_iter()
                .filter(|s| s.inode != 0)
                .map(|s| {
                    let l4 = match s.proto {
                        sockets::Proto::Tcp => Proto::Tcp,
                        sockets::Proto::Udp => Proto::Udp,
                    };
                    (s.inode, (l4, s))
                })
                .filter(|(_, (l4, s))| wanted.contains(&(*l4, s.local.port())))
                .collect();
        if open.is_empty() {
            return Vec::new();
        }
        let mut pids: Vec<u32> = fs::read_dir(proc_root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        // likely ones first, then the youngest: the search stops when everything is found
        pids.sort_unstable_by_key(|p| std::cmp::Reverse((self.recent.contains(p), *p)));
        let mut out = Vec::new();
        for pid in pids {
            let dir = proc_root.join(pid.to_string());
            let mut name: Option<Arc<str>> = None;
            for fd in fs::read_dir(dir.join("fd")).into_iter().flatten().flatten() {
                let Some(inode) = fs::read_link(fd.path()).ok().and_then(|l| {
                    l.to_str()?
                        .strip_prefix("socket:[")?
                        .strip_suffix(']')?
                        .parse::<u64>()
                        .ok()
                }) else {
                    continue;
                };
                let Some((l4, s)) = open.remove(&inode) else {
                    continue;
                };
                let name = name
                    .get_or_insert_with(|| {
                        Arc::from(
                            fs::read_to_string(dir.join("comm"))
                                .unwrap_or_default()
                                .trim(),
                        )
                    })
                    .clone();
                out.push(SocketOwner {
                    l4,
                    local: (Some(plain(s.local.ip())), s.local.port()),
                    remote: (s.remote.port() != 0).then(|| (plain(s.remote.ip()), s.remote.port())),
                    pid,
                    name,
                });
            }
            if name.is_some() && !self.recent.contains(&pid) {
                self.recent.push(pid);
                if self.recent.len() > 32 {
                    self.recent.remove(0);
                }
            }
            if open.is_empty() {
                break;
            }
        }
        out
    }
}

/// IPv4 addresses written the IPv6 way (`::ffff:1.2.3.4`) come from dual-stack sockets
pub fn plain(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        std::net::IpAddr::V4(_) => ip,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn test_finds_our_own_sockets() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let ports = [
            (Proto::Udp, udp.local_addr().unwrap().port()),
            (Proto::Tcp, client.local_addr().unwrap().port()),
        ];
        let mut f = Finder::default();
        let got = f.find(&HashSet::from(ports));
        for (l4, port) in ports {
            let o = got
                .iter()
                .find(|o| o.l4 == l4 && o.local.1 == port)
                .unwrap();
            assert_eq!(o.pid, std::process::id());
            assert!(!o.name.is_empty());
        }
        let far = got
            .iter()
            .find(|o| o.l4 == Proto::Tcp)
            .unwrap()
            .remote
            .unwrap();
        assert_eq!(far.1, tcp.local_addr().unwrap().port());
        assert_eq!(f.recent, [std::process::id()]);
        assert!(f.find(&HashSet::from([(Proto::Udp, 1)])).is_empty());
    }
}
