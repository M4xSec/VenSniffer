//! Socket inventory read from `/proc/net/{tcp,tcp6,udp,udp6}`

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// Socket state as reported by the kernel
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SockState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown,
}

impl SockState {
    fn from_hex(hex: &str) -> Self {
        match u8::from_str_radix(hex, 16).unwrap_or(0) {
            0x01 => SockState::Established,
            0x02 => SockState::SynSent,
            0x03 => SockState::SynRecv,
            0x04 => SockState::FinWait1,
            0x05 => SockState::FinWait2,
            0x06 => SockState::TimeWait,
            0x07 => SockState::Close,
            0x08 => SockState::CloseWait,
            0x09 => SockState::LastAck,
            0x0A => SockState::Listen,
            0x0B | 0x0C => SockState::Closing,
            _ => SockState::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SockState::Established => "ESTABLISHED",
            SockState::SynSent => "SYN_SENT",
            SockState::SynRecv => "SYN_RECV",
            SockState::FinWait1 => "FIN_WAIT1",
            SockState::FinWait2 => "FIN_WAIT2",
            SockState::TimeWait => "TIME_WAIT",
            SockState::Close => "CLOSE",
            SockState::CloseWait => "CLOSE_WAIT",
            SockState::LastAck => "LAST_ACK",
            SockState::Listen => "LISTEN",
            SockState::Closing => "CLOSING",
            SockState::Unknown => "UNKNOWN",
        }
    }
}

/// Who opened the connection
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    /// A remote peer connected to a local listening port
    Inbound,
    /// This host connected to a remote peer
    Outbound,
    /// Waiting for connections (TCP `LISTEN`, or a bound unconnected UDP socket)
    Listening,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Inbound => "IN",
            Direction::Outbound => "OUT",
            Direction::Listening => "LISTEN",
        }
    }
}

/// Reachability class of an address
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AddrScope {
    Loopback,
    Private,
    Public,
    Unspecified,
}

impl AddrScope {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_unspecified() {
            return AddrScope::Unspecified;
        }
        if ip.is_loopback() {
            return AddrScope::Loopback;
        }
        let private = match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) // CGNAT
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return AddrScope::of(IpAddr::V4(v4));
                }
                let seg = v6.segments()[0];
                (seg & 0xfe00) == 0xfc00 // unique local
                    || (seg & 0xffc0) == 0xfe80 // link local
                    || v6.is_multicast()
            }
        };
        if private {
            AddrScope::Private
        } else {
            AddrScope::Public
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AddrScope::Loopback => "loopback",
            AddrScope::Private => "private",
            AddrScope::Public => "public",
            AddrScope::Unspecified => "any",
        }
    }
}

/// One kernel socket
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SocketEntry {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: SockState,
    pub uid: u32,
    /// 0 for sockets with no owning file (e.g. `TIME_WAIT`)
    pub inode: u64,
    pub direction: Direction,
}

impl SocketEntry {
    /// State as `ss` shows it: UDP has no connection states, so an unconnected UDP socket is
    /// `UNCONN` and a connected one `ESTAB` (the kernel reports them as CLOSE / ESTABLISHED)
    pub fn state_label(&self) -> &'static str {
        match (self.proto, self.state) {
            (Proto::Udp, SockState::Established) => "ESTAB",
            (Proto::Udp, _) => "UNCONN",
            (Proto::Tcp, state) => state.label(),
        }
    }

    /// Scope of the peer (or of the bound address for listeners)
    pub fn remote_scope(&self) -> AddrScope {
        if self.direction == Direction::Listening {
            AddrScope::of(self.local.ip())
        } else {
            AddrScope::of(self.remote.ip())
        }
    }
}

/// Decodes a `/proc/net` address like `0100007F:0035` (little-endian 32-bit words)
fn parse_addr(field: &str) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = match ip_hex.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(ip_hex, 16).ok()?.to_le_bytes(),
        )),
        32 => {
            let mut bytes = [0_u8; 16];
            for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let word = u32::from_str_radix(ip_hex.get(i * 8..i * 8 + 8)?, 16).ok()?;
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Parses one `/proc/net/{tcp,udp}[6]` table; directions are assigned later by [`classify`]
pub fn parse_table(content: &str, proto: Proto) -> Vec<SocketEntry> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let local = parse_addr(f.get(1)?)?;
            let remote = parse_addr(f.get(2)?)?;
            Some(SocketEntry {
                proto,
                local,
                remote,
                state: SockState::from_hex(f.get(3)?),
                uid: f.get(7)?.parse().ok()?,
                inode: f.get(9)?.parse().ok()?,
                direction: Direction::Outbound,
            })
        })
        .collect()
}

/// Assigns directions: listeners first, then connections whose local port is a listening
/// port of the same protocol are inbound, everything else is outbound
pub fn classify(sockets: &mut [SocketEntry]) {
    let mut listening: HashSet<(Proto, u16)> = HashSet::new();
    for s in sockets.iter_mut() {
        let is_listener = match s.proto {
            Proto::Tcp => s.state == SockState::Listen,
            Proto::Udp => s.remote.port() == 0 && s.remote.ip().is_unspecified(),
        };
        if is_listener {
            s.direction = Direction::Listening;
            listening.insert((s.proto, s.local.port()));
        }
    }
    for s in sockets.iter_mut() {
        if s.direction != Direction::Listening {
            s.direction = if listening.contains(&(s.proto, s.local.port())) {
                Direction::Inbound
            } else {
                Direction::Outbound
            };
        }
    }
}

/// Reads and classifies every TCP and UDP socket of the current network namespace
pub fn scan_sockets(proc_root: &Path) -> Vec<SocketEntry> {
    scan_protocols(proc_root, &[Proto::Tcp, Proto::Udp])
}

/// Reads only the tables of some protocols: each one takes the kernel milliseconds to write
pub fn scan_protocols(proc_root: &Path, protos: &[Proto]) -> Vec<SocketEntry> {
    let mut all = Vec::new();
    for (file, proto) in [
        ("net/tcp", Proto::Tcp),
        ("net/tcp6", Proto::Tcp),
        ("net/udp", Proto::Udp),
        ("net/udp6", Proto::Udp),
    ] {
        if !protos.contains(&proto) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(proc_root.join(file)) {
            all.extend(parse_table(&content, proto));
        }
    }
    classify(&mut all);
    all
}

/// Kind of a link-layer or raw IP socket
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LinkKind {
    /// `AF_PACKET`: receives frames straight from a network interface (packet capture)
    Packet,
    /// `SOCK_RAW` IPv4 / IPv6: crafts or receives whole IP packets (ping, routing daemons)
    Raw,
}

/// A packet-capture or raw IP socket: these see traffic below the TCP/UDP layer, which is
/// what sniffers and "magic packet" backdoors such as `BPFDoor` rely on
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkSocket {
    pub kind: LinkKind,
    pub inode: u64,
    /// Ethertype (packet sockets) or IP protocol number (raw sockets)
    pub protocol: u16,
    /// Interface index for packet sockets (0 = every interface)
    pub iface: u32,
}

impl LinkSocket {
    /// Human-readable protocol
    pub fn protocol_label(&self) -> String {
        match (self.kind, self.protocol) {
            (LinkKind::Packet, 0x0003) => "all traffic".to_string(),
            (LinkKind::Packet, 0x0800) => "IPv4".to_string(),
            (LinkKind::Packet, 0x86dd) => "IPv6".to_string(),
            (LinkKind::Packet, 0x0806) => "ARP".to_string(),
            (LinkKind::Packet, 0x888e) => "EAPOL (Wi-Fi authentication)".to_string(),
            (LinkKind::Packet, 0x890d) => "802.11 TDLS (Wi-Fi direct link)".to_string(),
            (LinkKind::Packet, p) => format!("ethertype 0x{p:04x}"),
            (LinkKind::Raw, 1) => "ICMP".to_string(),
            (LinkKind::Raw, 58) => "ICMPv6".to_string(),
            (LinkKind::Raw, 6) => "TCP".to_string(),
            (LinkKind::Raw, 17) => "UDP".to_string(),
            (LinkKind::Raw, 255) => "any IP protocol".to_string(),
            (LinkKind::Raw, p) => format!("IP protocol {p}"),
        }
    }

    /// Captures every frame or every IP packet of an interface (not just one control protocol)
    pub fn sees_all_traffic(&self) -> bool {
        match self.kind {
            LinkKind::Packet => matches!(self.protocol, 0x0003 | 0x0800 | 0x86dd),
            LinkKind::Raw => matches!(self.protocol, 6 | 17 | 255),
        }
    }
}

/// Parses `/proc/net/packet`: `sk RefCnt Type Proto Iface R Rmem User Inode`
pub fn parse_packet_table(content: &str) -> Vec<LinkSocket> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            Some(LinkSocket {
                kind: LinkKind::Packet,
                protocol: u16::from_str_radix(f.get(3)?, 16).ok()?,
                iface: f.get(4)?.parse().ok()?,
                inode: f.get(8)?.parse().ok()?,
            })
        })
        .collect()
}

/// Parses `/proc/net/raw` or `raw6`: same layout as the TCP table, the "port" of the local
/// address is the IP protocol number
pub fn parse_raw_table(content: &str) -> Vec<LinkSocket> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            Some(LinkSocket {
                kind: LinkKind::Raw,
                protocol: parse_addr(f.get(1)?)?.port(),
                iface: 0,
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// Reads every packet-capture and raw IP socket of the current network namespace
pub fn scan_link_sockets(proc_root: &Path) -> Vec<LinkSocket> {
    let read = |f: &str| fs::read_to_string(proc_root.join(f)).unwrap_or_default();
    let mut all = parse_packet_table(&read("net/packet"));
    all.extend(parse_raw_table(&read("net/raw")));
    all.extend(parse_raw_table(&read("net/raw6")));
    all
}

/// Interface index -> name (`/sys/class/net/<name>/ifindex`)
pub fn interface_names(sys_net: &Path) -> std::collections::HashMap<u32, String> {
    fs::read_dir(sys_net).map_or_default(|entries| {
        entries
            .flatten()
            .filter_map(|e| {
                let idx = fs::read_to_string(e.path().join("ifindex")).ok()?;
                Some((
                    idx.trim().parse().ok()?,
                    e.file_name().to_string_lossy().into_owned(),
                ))
            })
            .collect()
    })
}

/// Interfaces in promiscuous mode (`IFF_PROMISC` in `/sys/class/net/<if>/flags`): they hand
/// every frame on the wire to the host, not only those addressed to it
pub fn promiscuous_interfaces(sys_net: &Path) -> Vec<String> {
    const IFF_PROMISC: u32 = 0x100;
    let mut out: Vec<String> = fs::read_dir(sys_net).map_or_default(|entries| {
        entries
            .flatten()
            .filter_map(|e| {
                let flags = fs::read_to_string(e.path().join("flags")).ok()?;
                let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()?;
                (flags & IFF_PROMISC != 0).then(|| e.file_name().to_string_lossy().into_owned())
            })
            .collect()
    });
    out.sort();
    out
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

    #[test]
    fn test_packet_and_raw_tables() {
        let packet = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n\
0000000000000000 3      2    888e   3     1 0      0      90158054\n\
0000000000000000 3      3    0003   0     1 0      0      123\n";
        let p = parse_packet_table(packet);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].protocol, 0x888e);
        assert_eq!(p[0].iface, 3);
        assert!(!p[0].sees_all_traffic());
        assert_eq!(p[1].inode, 123);
        assert!(p[1].sees_all_traffic());
        assert_eq!(p[1].protocol_label(), "all traffic");

        let raw6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
  180: 00000000000000000000000000000000:003A 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 90167897 2 0000000000000000 0\n";
        let r = parse_raw_table(raw6);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, LinkKind::Raw);
        assert_eq!(r[0].protocol, 58);
        assert_eq!(r[0].inode, 90_167_897);
        assert_eq!(r[0].protocol_label(), "ICMPv6");
    }

    #[test]
    fn test_udp_state_label_follows_ss() {
        let mut s = SocketEntry {
            proto: Proto::Udp,
            local: "0.0.0.0:5353".parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            state: SockState::Close,
            uid: 0,
            inode: 1,
            direction: Direction::Listening,
        };
        assert_eq!(s.state_label(), "UNCONN");
        s.state = SockState::Established;
        assert_eq!(s.state_label(), "ESTAB");
        s.proto = Proto::Tcp;
        assert_eq!(s.state_label(), "ESTABLISHED");
    }

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:0016 0101A8C0:D431 01 00000000:00000000 02:000A7D2D 00000000     0        0 333 4 0000000000000000 20 4 30 10 -1
   3: 0F02000A:B2A4 22D8B85D:01BB 01 00000000:00000000 02:000A7D2D 00000000  1000        0 444 2 0000000000000000 20 4 30 10 -1
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn test_parse_and_classify() {
        let mut s = parse_table(TCP, Proto::Tcp);
        s.extend(parse_table(TCP6, Proto::Tcp));
        classify(&mut s);
        assert_eq!(s.len(), 5);
        assert_eq!(s[0].local, "127.0.0.1:631".parse().unwrap());
        assert_eq!(s[0].direction, Direction::Listening);
        assert_eq!(s[0].inode, 31337);
        // remote 192.168.1.1 connected to our sshd on 22 -> inbound
        assert_eq!(s[2].remote, "192.168.1.1:54321".parse().unwrap());
        assert_eq!(s[2].direction, Direction::Inbound);
        assert_eq!(s[2].remote_scope(), AddrScope::Private);
        // ephemeral local port to 93.184.216.34:443 -> outbound, public
        assert_eq!(s[3].remote, "93.184.216.34:443".parse().unwrap());
        assert_eq!(s[3].direction, Direction::Outbound);
        assert_eq!(s[3].uid, 1000);
        assert_eq!(s[3].remote_scope(), AddrScope::Public);
        assert_eq!(s[4].local, "[::1]:80".parse().unwrap());
        assert_eq!(s[4].state, SockState::Listen);
    }

    #[test]
    fn test_udp_bound_socket_is_listening() {
        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 1: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 777 2 0000000000000000 0
 2: 0F02000A:C350 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 778 2 0000000000000000 0
";
        let mut s = parse_table(udp, Proto::Udp);
        classify(&mut s);
        assert_eq!(s[0].direction, Direction::Listening);
        assert_eq!(s[1].direction, Direction::Outbound);
        assert_eq!(s[1].remote, "8.8.8.8:53".parse().unwrap());
    }

    #[test]
    fn test_scopes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(AddrScope::of(ip("127.0.0.1")), AddrScope::Loopback);
        assert_eq!(AddrScope::of(ip("10.1.2.3")), AddrScope::Private);
        assert_eq!(AddrScope::of(ip("100.64.0.1")), AddrScope::Private);
        assert_eq!(AddrScope::of(ip("fe80::1")), AddrScope::Private);
        assert_eq!(AddrScope::of(ip("::ffff:8.8.8.8")), AddrScope::Public);
        assert_eq!(AddrScope::of(ip("0.0.0.0")), AddrScope::Unspecified);
        assert_eq!(AddrScope::of(ip("1.1.1.1")), AddrScope::Public);
    }

    #[cfg(not(windows))]
    #[test]
    fn test_real_proc_net_is_readable() {
        let sockets = scan_sockets(Path::new("/proc"));
        assert!(!sockets.is_empty());
    }
}
