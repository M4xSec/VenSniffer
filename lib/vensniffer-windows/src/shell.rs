//! The look of the window, output, opening links and showing notifications

use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, INVALID_HANDLE_VALUE, LPARAM, RECT};
use windows_sys::Win32::Graphics::Dwm::{
    DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::{BLACK_BRUSH, GetStockObject, InvalidateRect};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_UNKNOWN, GetFileType};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    SetStdHandle,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::MARGINS;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, EnumWindows, GCLP_HBRBACKGROUND, GW_OWNER, GetClientRect,
    GetWindow, GetWindowThreadProcessId, HWND_MESSAGE, IDI_WARNING, IsWindowVisible, LoadIconW,
    SW_SHOWNORMAL, SetClassLongPtrW,
};
use windows_sys::core::BOOL;

use crate::wide;

/// Makes the see-through parts of the program's window look like dark glass. Without this, Windows
/// puts a white sheet behind them. Waits for the window on its own thread
pub fn glass() {
    std::thread::spawn(|| {
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(50));
            let w = main_window(std::process::id());
            if !w.is_null() {
                // SAFETY: a window of this process. The attributes are plain numbers of the size
                // that is passed, and unknown ones are refused by older versions
                unsafe {
                    // black without opacity is what the window is erased with from now on
                    SetClassLongPtrW(w, GCLP_HBRBACKGROUND, GetStockObject(BLACK_BRUSH) as isize);
                    let on: i32 = 1;
                    DwmSetWindowAttribute(
                        w,
                        DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                        (&raw const on).cast(),
                        4,
                    );
                    // blurred backdrop, from Windows 11 22H2 on
                    let acrylic = DWMSBT_TRANSIENTWINDOW;
                    if DwmSetWindowAttribute(
                        w,
                        DWMWA_SYSTEMBACKDROP_TYPE as u32,
                        (&raw const acrylic).cast(),
                        4,
                    ) == 0
                    {
                        let all = MARGINS {
                            cxLeftWidth: -1,
                            cxRightWidth: -1,
                            cyTopHeight: -1,
                            cyBottomHeight: -1,
                        };
                        DwmExtendFrameIntoClientArea(w, &all);
                    }
                    InvalidateRect(w, std::ptr::null(), 1);
                }
                return;
            }
        }
    });
}

struct Search {
    pid: u32,
    found: HWND,
}

unsafe extern "system" fn is_main(w: HWND, p: LPARAM) -> BOOL {
    // SAFETY: `p` is the structure passed by `main_window`, alive during the enumeration
    unsafe {
        let s = &mut *(p as *mut Search);
        let mut pid = 0;
        GetWindowThreadProcessId(w, &mut pid);
        // the window library keeps another one without a size to receive events
        let mut r = RECT::default();
        GetClientRect(w, &mut r);
        if pid == s.pid
            && IsWindowVisible(w) != 0
            && GetWindow(w, GW_OWNER).is_null()
            && r.right > 0
        {
            s.found = w;
            return 0;
        }
    }
    1
}

fn main_window(pid: u32) -> HWND {
    let mut s = Search {
        pid,
        found: std::ptr::null_mut(),
    };
    // SAFETY: the callback only runs during this call
    unsafe { EnumWindows(Some(is_main), &raw mut s as LPARAM) };
    s.found
}

/// Prints to the terminal the program was started from, or to where its output was sent to. False
/// when there is neither
pub fn attach_console() -> bool {
    // SAFETY: plain calls
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        let redirected =
            !out.is_null() && out != INVALID_HANDLE_VALUE && GetFileType(out) != FILE_TYPE_UNKNOWN;
        redirected || AttachConsole(ATTACH_PARENT_PROCESS) != 0
    }
}

/// Sends everything that is printed from now on to a file
pub fn redirect_output(file: std::fs::File) {
    // the file stays open until the program ends
    let h = std::os::windows::io::IntoRawHandle::into_raw_handle(file);
    // SAFETY: an open file that nobody closes
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, h.cast());
        SetStdHandle(STD_ERROR_HANDLE, h.cast());
    }
}

/// Opens a web address with the default browser. Anything else is refused, since the shell would
/// also start programs
pub fn open_url(url: &str) -> bool {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return false;
    }
    let (verb, url) = (wide("open"), wide(url));
    // SAFETY: zero-terminated strings that live through the call
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            url.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as usize > 32
}

fn fill(to: &mut [u16], text: &str) {
    let mut n = 0;
    for c in text.chars() {
        let mut b = [0; 2];
        let units = c.encode_utf16(&mut b);
        // one place stays free for the zero at the end
        if n + units.len() >= to.len() {
            break;
        }
        to[n..n + units.len()].copy_from_slice(units);
        n += units.len();
    }
}

/// Shows a notification for a while. Runs on its own thread
pub fn notify(title: &str, text: &str) {
    let (title, text) = (title.to_string(), text.to_string());
    std::thread::spawn(move || {
        let class = wide("STATIC");
        // SAFETY: a hidden window that only this thread uses and destroys. The structure carries
        // its size, and the icon is a shared one that must not be freed
        unsafe {
            let w = CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if w.is_null() {
                return;
            }
            let mut d = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: w,
                uID: 1,
                uFlags: NIF_ICON | NIF_INFO | NIF_TIP,
                dwInfoFlags: NIIF_WARNING,
                ..Default::default()
            };
            // number 1 is the icon the build puts into the program
            d.hIcon = LoadIconW(
                GetModuleHandleW(std::ptr::null()),
                std::ptr::without_provenance(1),
            );
            if d.hIcon.is_null() {
                d.hIcon = LoadIconW(std::ptr::null_mut(), IDI_WARNING);
            }
            fill(&mut d.szTip, "VenSniffer");
            fill(&mut d.szInfoTitle, &title);
            fill(&mut d.szInfo, &text);
            if Shell_NotifyIconW(NIM_ADD, &d) != 0 {
                std::thread::sleep(Duration::from_secs(12));
                Shell_NotifyIconW(NIM_DELETE, &d);
            }
            DestroyWindow(w);
        }
    });
}
