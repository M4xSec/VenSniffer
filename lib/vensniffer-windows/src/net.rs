//! Socket table with owners, and network adapters

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, GetLastError, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable,
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_ADAPTER_ADDRESSES_LH, Icmp6CreateFile,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::from_ptr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socket {
    pub tcp: bool,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// `MIB_TCP_STATE`: 1 closed, 2 listen, 3 SYN sent, 4 SYN received, 5 established,
    /// 6 and 7 FIN wait, 8 close wait, 9 closing, 10 last ACK, 11 time wait. 0 for UDP
    pub state: u32,
    pub pid: u32,
}

/// Rows of a table call that fills `u32 count` followed by the rows
fn table<T: Copy>(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Vec<T> {
    let mut size = 0u32;
    call(std::ptr::null_mut(), &mut size);
    for _ in 0..6 {
        // u64 elements keep the buffer aligned for every row type
        let mut buf = vec![0u64; (size as usize + 4096).div_ceil(8)];
        size = (buf.len() * 8) as u32;
        let r = call(buf.as_mut_ptr().cast(), &mut size);
        if r == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if r != NO_ERROR {
            return Vec::new();
        }
        let base = buf.as_ptr().cast::<u8>();
        let at = 4usize.next_multiple_of(std::mem::align_of::<T>());
        let room = (buf.len() * 8 - at) / std::mem::size_of::<T>();
        // SAFETY: the call wrote the count first and that many rows after it, all inside `buf`
        return unsafe {
            let n = (*base.cast::<u32>() as usize).min(room);
            std::slice::from_raw_parts(base.add(at).cast::<T>(), n).to_vec()
        };
    }
    Vec::new()
}

/// Ports come in network byte order in the low half of a double word
fn port(v: u32) -> u16 {
    u16::from_be(v as u16)
}

fn v4(addr: u32, p: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr))), port(p))
}

fn v6(addr: [u8; 16], p: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(addr)), port(p))
}

pub fn sockets(tcp: bool, udp: bool) -> Vec<Socket> {
    let mut out = Vec::new();
    if tcp {
        for af in [AF_INET, AF_INET6] {
            // SAFETY: `table` passes a buffer of the size it announces
            let call = |b, s| unsafe {
                GetExtendedTcpTable(b, s, 0, u32::from(af), TCP_TABLE_OWNER_PID_ALL, 0)
            };
            if af == AF_INET {
                out.extend(table::<MIB_TCPROW_OWNER_PID>(call).iter().map(|r| Socket {
                    tcp: true,
                    local: v4(r.dwLocalAddr, r.dwLocalPort),
                    remote: v4(
                        r.dwRemoteAddr,
                        if r.dwState == 2 { 0 } else { r.dwRemotePort },
                    ),
                    state: r.dwState,
                    pid: r.dwOwningPid,
                }));
            } else {
                out.extend(table::<MIB_TCP6ROW_OWNER_PID>(call).iter().map(|r| Socket {
                    tcp: true,
                    local: v6(r.ucLocalAddr, r.dwLocalPort),
                    remote: v6(
                        r.ucRemoteAddr,
                        if r.dwState == 2 { 0 } else { r.dwRemotePort },
                    ),
                    state: r.dwState,
                    pid: r.dwOwningPid,
                }));
            }
        }
    }
    if udp {
        for af in [AF_INET, AF_INET6] {
            // SAFETY: as above
            let call = |b, s| unsafe {
                GetExtendedUdpTable(b, s, 0, u32::from(af), UDP_TABLE_OWNER_PID, 0)
            };
            if af == AF_INET {
                out.extend(table::<MIB_UDPROW_OWNER_PID>(call).iter().map(|r| Socket {
                    tcp: false,
                    local: v4(r.dwLocalAddr, r.dwLocalPort),
                    remote: v4(0, 0),
                    state: 0,
                    pid: r.dwOwningPid,
                }));
            } else {
                out.extend(table::<MIB_UDP6ROW_OWNER_PID>(call).iter().map(|r| Socket {
                    tcp: false,
                    local: v6(r.ucLocalAddr, r.dwLocalPort),
                    remote: v6([0; 16], 0),
                    state: 0,
                    pid: r.dwOwningPid,
                }));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adapter {
    /// `{GUID}`, the end of the capture device's name
    pub guid: String,
    /// Name in the network settings, such as "Ethernet" or "Wi-Fi"
    pub name: String,
    /// Name of the hardware
    pub description: String,
    /// `ifType`: 6 Ethernet, 71 Wi-Fi, 24 loopback, 131 tunnel, 23 PPP, 53 virtual
    pub kind: u32,
    pub up: bool,
    pub speed_mbps: Option<u32>,
    pub mac: Option<[u8; 6]>,
    pub mtu: u32,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub metric: u32,
}

/// # Safety
/// `p` must be null or point to a socket address
unsafe fn addr(p: *const SOCKADDR) -> Option<IpAddr> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the family tells which of the two layouts is there
    unsafe {
        match (*p).sa_family {
            AF_INET => {
                let a = &*p.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    a.sin_addr.S_un.S_addr,
                ))))
            }
            AF_INET6 => {
                let a = &*p.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

pub fn adapters() -> Vec<Adapter> {
    let mut size = 32_768u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: the buffer has the size that is passed
        let r = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if r == NO_ERROR {
            ok = true;
            break;
        }
        if r != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    let mut out = Vec::new();
    if !ok {
        return out;
    }
    let mut p: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
    // SAFETY: the call built linked lists inside `buf`, which outlives this block
    unsafe {
        while !p.is_null() {
            let a = &*p;
            let mut mac = None;
            if a.PhysicalAddressLength == 6 {
                mac = a.PhysicalAddress[..6].try_into().ok();
            }
            let mut gateways = Vec::new();
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                gateways.extend(addr((*g).Address.lpSockaddr));
                g = (*g).Next;
            }
            let mut dns = Vec::new();
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                dns.extend(addr((*d).Address.lpSockaddr));
                d = (*d).Next;
            }
            let speed = a.ReceiveLinkSpeed;
            out.push(Adapter {
                guid: std::ffi::CStr::from_ptr(a.AdapterName.cast())
                    .to_string_lossy()
                    .to_string(),
                name: from_ptr(a.FriendlyName),
                description: from_ptr(a.Description),
                kind: a.IfType,
                up: a.OperStatus == 1,
                speed_mbps: (speed > 0 && speed != u64::MAX).then_some((speed / 1_000_000) as u32),
                mac,
                mtu: a.Mtu,
                gateways,
                dns,
                metric: a.Ipv4Metric,
            });
            p = a.Next;
        }
    }
    out
}

/// Time until another computer answers a ping. Uses the service Windows has for that, since raw
/// sockets are only for administrators
pub fn ping(ip: IpAddr, timeout: Duration) -> Result<Duration, String> {
    let wait = timeout.as_millis() as u32;
    let data = [0u8; 8];
    let mut reply = [0u64; 32];
    let size = std::mem::size_of_val(&reply) as u32;
    // SAFETY: the handle is checked and closed once. Buffers have the sizes that are passed, and
    // the reply buffer is aligned and larger than either reply with the data and an ICMP error
    unsafe {
        let h = if ip.is_ipv4() {
            IcmpCreateFile()
        } else {
            Icmp6CreateFile()
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err("cannot send pings".to_string());
        }
        let start = Instant::now();
        let n = match ip {
            IpAddr::V4(v4) => IcmpSendEcho(
                h,
                u32::from(v4).to_be(),
                data.as_ptr().cast(),
                data.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr().cast(),
                size,
                wait,
            ),
            IpAddr::V6(v6) => {
                let from = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    ..Default::default()
                };
                let mut to = from;
                to.sin6_addr.u.Byte = v6.octets();
                Icmp6SendEcho2(
                    h,
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null(),
                    &from,
                    &to,
                    data.as_ptr().cast(),
                    data.len() as u16,
                    std::ptr::null(),
                    reply.as_mut_ptr().cast(),
                    size,
                    wait,
                )
            }
        };
        let took = start.elapsed();
        let code = GetLastError();
        IcmpCloseHandle(h);
        if n == 0 {
            // 11010 is a timeout
            return Err(if code == 11_010 {
                "No reply".to_string()
            } else {
                format!("ping failed (error {code})")
            });
        }
        let status = if ip.is_ipv4() {
            (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status
        } else {
            (*reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()).Status
        };
        if status == 0 {
            Ok(took)
        } else {
            Err(format!("not reachable (status {status})"))
        }
    }
}
