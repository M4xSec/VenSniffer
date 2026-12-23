//! Safe wrappers around the Windows calls `VenSniffer` needs. Every function returns plain
//! values and treats a refused or failed call as "not known". Empty on other systems.

#![cfg(windows)]

mod net;
mod npcap;
mod process;
mod session;
mod shell;
mod trust;

#[cfg(test)]
mod tests;

pub use net::{Adapter, Socket, adapters, ping, sockets};
pub use npcap::{Npcap, load_npcap};
pub use process::{
    Details, Injected, Process, close_windows, debugged, details, elevated, find_injected_threads,
    hidden_processes, kill, memory_total_kb, modules_named, processes, restart_elevated, resume,
    start_time, suspend, uptime_ms,
};
pub use session::{Session, sessions};
pub use shell::{attach_console, glass, notify, open_url, redirect_output};
pub use trust::{Trust, verify};

/// Text up to the first zero
fn text(b: &[u16]) -> String {
    let n = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}

/// Zero-terminated copy for a call
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Text behind a zero-terminated pointer
///
/// # Safety
/// `p` must be null or point to zero-terminated UTF-16
unsafe fn from_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    // SAFETY: the caller promises a terminating zero, and the loop stops there
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Closes a handle when it goes out of scope
struct Handle(windows_sys::Win32::Foundation::HANDLE);

impl Handle {
    fn new(h: windows_sys::Win32::Foundation::HANDLE) -> Option<Self> {
        (!h.is_null() && h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE)
            .then_some(Self(h))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was checked when this was made and nobody else closes it
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}
