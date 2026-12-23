//! Loading of the capture driver's library. The program is linked to it with delayed loading, so
//! it starts without Npcap; this has to succeed before the first capture call

use std::path::PathBuf;

use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    SetDllDirectoryW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::{text, wide};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Npcap {
    /// Npcap's own folder
    Loaded,
    /// A `wpcap.dll` in the system folder, from Npcap in `WinPcap` mode
    Compatible,
    Missing,
}

/// Loads `wpcap.dll`, from Npcap's folder first
pub fn load_npcap() -> Npcap {
    let mut b = [0u16; 512];
    // SAFETY: the buffer and its size match
    let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) };
    if n == 0 {
        return Npcap::Missing;
    }
    let system = PathBuf::from(text(&b));
    let dir = system.join("Npcap");
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // full paths only: a wpcap.dll next to the program or in the current folder is never loaded
    let load = |p: PathBuf| {
        let p = wide(&p.to_string_lossy());
        // SAFETY: the path is zero-terminated and lives through the call
        unsafe {
            let lib = LoadLibraryExW(p.as_ptr(), std::ptr::null_mut(), flags);
            // the old WinPcap lacks this one and must not be used
            !lib.is_null()
                && GetProcAddress(lib, c"pcap_set_immediate_mode".as_ptr().cast()).is_some()
        }
    };
    let npcap = wide(&dir.to_string_lossy());
    // SAFETY: as above. The delayed loader looks in this folder too
    unsafe { SetDllDirectoryW(npcap.as_ptr()) };
    if load(dir.join("wpcap.dll")) {
        return Npcap::Loaded;
    }
    // SAFETY: an empty string removes the current folder from the search
    unsafe { SetDllDirectoryW(wide("").as_ptr()) };
    if load(system.join("wpcap.dll")) {
        return Npcap::Compatible;
    }
    Npcap::Missing
}
