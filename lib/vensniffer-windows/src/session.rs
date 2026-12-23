//! Logged-in users, at the desk and over Remote Desktop

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CLIENT_ADDRESS, WTS_SESSION_INFOW, WTSActive, WTSClientAddress, WTSClientName,
    WTSDisconnected, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOW,
    WTSQuerySessionInformationW, WTSSessionInfo, WTSUserName,
};

use crate::from_ptr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: u32,
    pub user: String,
    /// "Console" or "RDP-Tcp#3"
    pub station: String,
    /// Name and address of the other computer, for Remote Desktop
    pub client: String,
    pub address: Option<IpAddr>,
    pub active: bool,
    /// Logon time, Unix seconds
    pub since: i64,
}

fn query(id: u32, what: i32) -> Option<(*mut u16, u32)> {
    let mut p = std::ptr::null_mut();
    let mut n = 0;
    // SAFETY: both results are plain out parameters
    let ok = unsafe { WTSQuerySessionInformationW(std::ptr::null_mut(), id, what, &mut p, &mut n) };
    (ok != 0 && !p.is_null()).then_some((p, n))
}

fn query_text(id: u32, what: i32) -> String {
    query(id, what).map_or_else(String::new, |(p, _)| {
        // SAFETY: these classes return zero-terminated text, freed once it is copied
        unsafe {
            let s = from_ptr(p);
            WTSFreeMemory(p.cast());
            s
        }
    })
}

pub fn sessions() -> Vec<Session> {
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut n = 0;
    // SAFETY: out parameters, the list is freed below
    if unsafe { WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut list, &mut n) } == 0
        || list.is_null()
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: the call returned `n` entries
    for s in unsafe { std::slice::from_raw_parts(list, n as usize) } {
        if s.State != WTSActive && s.State != WTSDisconnected {
            continue;
        }
        let user = query_text(s.SessionId, WTSUserName);
        if user.is_empty() {
            continue;
        }
        let domain = query_text(s.SessionId, WTSDomainName);
        let mut address = None;
        if let Some((p, len)) = query(s.SessionId, WTSClientAddress) {
            // SAFETY: the size was checked, and the memory is freed after the copy
            unsafe {
                if len as usize >= std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
                    let a = &*p.cast::<WTS_CLIENT_ADDRESS>();
                    let b = &a.Address;
                    address = match a.AddressFamily {
                        2 => Some(IpAddr::V4(Ipv4Addr::new(b[2], b[3], b[4], b[5]))),
                        23 => <[u8; 16]>::try_from(&b[2..18])
                            .ok()
                            .map(|x| IpAddr::V6(Ipv6Addr::from(x))),
                        _ => None,
                    }
                    .filter(|a| !a.is_unspecified());
                }
                WTSFreeMemory(p.cast());
            }
        }
        let mut since = 0;
        if let Some((p, len)) = query(s.SessionId, WTSSessionInfo) {
            // SAFETY: as above
            unsafe {
                if len as usize >= std::mem::size_of::<WTSINFOW>() {
                    // hundreds of nanoseconds since 1601
                    since = (*p.cast::<WTSINFOW>()).LogonTime / 10_000_000 - 11_644_473_600;
                }
                WTSFreeMemory(p.cast());
            }
        }
        out.push(Session {
            id: s.SessionId,
            user: if domain.is_empty() {
                user
            } else {
                format!("{domain}\\{user}")
            },
            // SAFETY: a zero-terminated name inside the list
            station: unsafe { from_ptr(s.pWinStationName) },
            client: query_text(s.SessionId, WTSClientName),
            address,
            active: s.State == WTSActive,
            since,
        });
    }
    // SAFETY: allocated by the call above and not used any more
    unsafe { WTSFreeMemory(list.cast()) };
    out
}
