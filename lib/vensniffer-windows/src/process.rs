//! Processes: what runs, who runs it, and what can be done to it

use std::collections::{HashMap, HashSet};
use std::os::windows::ffi::OsStrExt;

use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, NtQueryInformationThread};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, FILETIME, GetLastError, HANDLE, HWND, LPARAM, LocalFree,
    STATUS_INFO_LENGTH_MISMATCH, STILL_ACTIVE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW,
    SID_NAME_USE, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation,
    TokenIntegrityLevel, TokenUser,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, VirtualQueryEx,
};
use windows_sys::Win32::System::SystemInformation::{
    GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    OpenThread, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROCESS_VM_READ, QueryFullProcessImageNameW,
    THREAD_QUERY_INFORMATION, TerminateProcess,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SW_SHOWNORMAL, WM_CLOSE,
};
use windows_sys::core::BOOL;

use crate::{Handle, from_ptr, text, wide};

/// What the system tells about every process, protected ones too
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub threads: u32,
    pub session: u32,
    /// Start time, hundreds of nanoseconds since 1601
    pub started: u64,
    /// User and kernel time, hundreds of nanoseconds
    pub cpu: u64,
    pub rss_kb: u64,
    /// Every thread is suspended
    pub suspended: bool,
}

/// What has to be asked from the process itself. It does not change while the process runs
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Details {
    pub exe: Option<String>,
    pub cmdline: String,
    /// Folder it was started in
    pub cwd: Option<String>,
    /// `DOMAIN\user`
    pub user: String,
    /// Relative id of the account: 18 SYSTEM, 19 local service, 20 network service, else the
    /// number of the user
    pub rid: u32,
    /// Runs with administrator rights
    pub elevated: bool,
    /// 0x1000 low, 0x2000 medium, 0x3000 high, 0x4000 system
    pub integrity: u32,
}

fn open(pid: u32, access: u32) -> Option<Handle> {
    // SAFETY: plain call, the result is checked
    Handle::new(unsafe { OpenProcess(access, 0, pid) })
}

fn time(f: FILETIME) -> u64 {
    u64::from(f.dwHighDateTime) << 32 | u64::from(f.dwLowDateTime)
}

fn created(h: &Handle) -> Option<u64> {
    let mut t = [FILETIME::default(); 4];
    let [a, b, c, d] = &mut t;
    // SAFETY: four out parameters
    (unsafe { GetProcessTimes(h.0, a, b, c, d) } != 0).then(|| time(t[0]))
}

/// Start time of a running process, to notice a reused id
pub fn start_time(pid: u32) -> Option<u64> {
    created(&open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?)
}

fn image(h: &Handle) -> Option<String> {
    let mut b = vec![0u16; 1024];
    let mut n = b.len() as u32;
    // SAFETY: buffer and size match
    (unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) } != 0)
        .then(|| String::from_utf16_lossy(&b[..n as usize]))
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeString {
    len: u16,
    max: u16,
    ptr: *const u16,
}

/// `ProcessCommandLineInformation`: the system copies the text, so no access to the memory of the
/// process is needed
fn command_line(h: &Handle) -> Option<String> {
    let mut size = 0u32;
    // SAFETY: asks for the size only
    unsafe { NtQueryInformationProcess(h.0, 60, std::ptr::null_mut(), 0, &mut size) };
    if size == 0 || size > 1 << 20 {
        return None;
    }
    let mut b = vec![0u64; (size as usize).div_ceil(8) + 2];
    let room = (b.len() * 8) as u32;
    // SAFETY: the buffer has the announced size, and the text it points to lies inside it
    unsafe {
        if NtQueryInformationProcess(h.0, 60, b.as_mut_ptr().cast(), room, &mut size) != 0 {
            return None;
        }
        let s = *b.as_ptr().cast::<UnicodeString>();
        let (from, to) = (b.as_ptr() as usize, b.as_ptr() as usize + b.len() * 8);
        let at = s.ptr as usize;
        if s.ptr.is_null() || at < from || at + usize::from(s.len) > to {
            return None;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            s.ptr,
            usize::from(s.len) / 2,
        )))
    }
}

/// Current folder, read from the parameters block of a 64-bit process
fn current_dir(pid: u32) -> Option<String> {
    let h = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let mut basic = [0usize; 6];
    let read = |at: usize, to: *mut core::ffi::c_void, n: usize| {
        let mut got = 0;
        // SAFETY: `to` has room for `n` bytes in every call below
        unsafe { ReadProcessMemory(h.0, at as *const _, to, n, &mut got) != 0 && got == n }
    };
    // SAFETY: PROCESS_BASIC_INFORMATION is six pointers long
    let r = unsafe {
        NtQueryInformationProcess(
            h.0,
            0,
            basic.as_mut_ptr().cast(),
            std::mem::size_of_val(&basic) as u32,
            std::ptr::null_mut(),
        )
    };
    let peb = basic[1];
    if r != 0 || peb == 0 {
        return None;
    }
    let mut params = 0usize;
    let mut s = UnicodeString {
        len: 0,
        max: 0,
        ptr: std::ptr::null(),
    };
    // PEB.ProcessParameters, then RTL_USER_PROCESS_PARAMETERS.CurrentDirectory
    if !read(peb + 0x20, (&raw mut params).cast(), 8)
        || !read(
            params + 0x38,
            (&raw mut s).cast(),
            std::mem::size_of::<UnicodeString>(),
        )
        || s.len > 2048
    {
        return None;
    }
    let mut b = vec![0u16; usize::from(s.len) / 2];
    read(s.ptr as usize, b.as_mut_ptr().cast(), b.len() * 2).then(|| {
        let t = String::from_utf16_lossy(&b);
        if t.len() > 3 {
            t.trim_end_matches('\\').to_string()
        } else {
            t
        }
    })
}

/// Raw answer of a token query, aligned for the structures in it
fn token_info(token: HANDLE, class: i32) -> Option<Vec<u64>> {
    let mut n = 0;
    // SAFETY: asks for the size only
    unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut n) };
    if n == 0 {
        return None;
    }
    let mut b = vec![0u64; (n as usize).div_ceil(8)];
    // SAFETY: the buffer has at least the size that is passed
    (unsafe { GetTokenInformation(token, class, b.as_mut_ptr().cast(), n, &mut n) } != 0)
        .then_some(b)
}

struct Account {
    sid: String,
    rid: u32,
    elevated: bool,
    integrity: u32,
}

/// Account of a process. Names are looked up once per SID, in `names`
fn account(h: &Handle, names: &mut HashMap<String, String>) -> Option<Account> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: out parameter, closed by the guard
    if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = Handle::new(token)?;
    let user = token_info(token.0, TokenUser)?;
    // SAFETY: the answers have the layout of the class that was asked for, and SIDs point into
    // the buffers that are still alive
    unsafe {
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut p = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut p) == 0 {
            return None;
        }
        let text_sid = from_ptr(p);
        LocalFree(p.cast());
        if !names.contains_key(&text_sid) {
            let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
            let (mut a, mut b) = (256, 256);
            let mut kind: SID_NAME_USE = 0;
            let ok = LookupAccountSidW(
                std::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut a,
                domain.as_mut_ptr(),
                &mut b,
                &mut kind,
            );
            let full = if ok == 0 {
                text_sid.clone()
            } else if domain[0] == 0 {
                text(&name)
            } else {
                format!("{}\\{}", text(&domain), text(&name))
            };
            names.insert(text_sid.clone(), full);
        }
        let last = |sid| {
            let n = *GetSidSubAuthorityCount(sid);
            if n == 0 {
                0
            } else {
                *GetSidSubAuthority(sid, u32::from(n) - 1)
            }
        };
        let elevated = token_info(token.0, TokenElevation)
            .is_some_and(|b| (*b.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated != 0);
        let integrity = token_info(token.0, TokenIntegrityLevel).map_or(0, |b| {
            last((*b.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid)
        });
        Some(Account {
            rid: last(sid),
            sid: text_sid,
            elevated,
            integrity,
        })
    }
}

#[repr(C)]
struct ThreadInfo {
    times: [i64; 3],
    wait_time: u32,
    start: usize,
    client: [usize; 2],
    priority: i32,
    base_priority: i32,
    switches: u32,
    /// 5 is waiting
    state: u32,
    /// 5 is suspended
    wait_reason: u32,
}

/// `SYSTEM_PROCESS_INFORMATION` with the fields the public headers leave out
#[repr(C)]
struct ProcessInfo {
    next: u32,
    threads: u32,
    private_set: i64,
    hard_faults: u32,
    peak_threads: u32,
    cycles: u64,
    created: i64,
    user: i64,
    kernel: i64,
    name: UnicodeString,
    priority: i32,
    pid: usize,
    ppid: usize,
    handles: u32,
    session: u32,
    key: usize,
    peak_virtual: usize,
    virtual_size: usize,
    faults: u32,
    peak_set: usize,
    working_set: usize,
    pools: [usize; 4],
    pagefile: [usize; 3],
    io: [i64; 6],
}

/// Every process, in one call
pub fn processes() -> Vec<Process> {
    let mut size = 1u32 << 19;
    for _ in 0..8 {
        let mut b = vec![0u64; size as usize / 8];
        let mut need = 0;
        // SAFETY: the buffer has the size that is passed. 5 is SystemProcessInformation
        let r = unsafe { NtQuerySystemInformation(5, b.as_mut_ptr().cast(), size, &mut need) };
        if r == STATUS_INFO_LENGTH_MISMATCH {
            size = (need.max(size) + (1 << 17)).next_multiple_of(8);
            continue;
        }
        if r != 0 {
            break;
        }
        return walk(&b);
    }
    Vec::new()
}

fn walk(b: &[u64]) -> Vec<Process> {
    let (base, len) = (b.as_ptr().cast::<u8>(), b.len() * 8);
    let (head, each) = (size_of::<ProcessInfo>(), size_of::<ThreadInfo>());
    let mut out = Vec::new();
    let mut at = 0;
    while at + head <= len {
        // SAFETY: the system wrote a chain of these records, each followed by its threads. Both
        // were checked to lie inside the buffer, hold only numbers and pointers, and are copied
        // without assuming an alignment
        unsafe {
            let p = base.add(at).cast::<ProcessInfo>().read_unaligned();
            let first = at + head;
            let n = (p.threads as usize).min((len - first) / each);
            let name = if p.name.ptr.is_null() {
                "Idle".to_string()
            } else {
                String::from_utf16_lossy(std::slice::from_raw_parts(
                    p.name.ptr,
                    usize::from(p.name.len) / 2,
                ))
            };
            let suspended = n > 0
                && (0..n).all(|i| {
                    let t = base
                        .add(first + i * each)
                        .cast::<ThreadInfo>()
                        .read_unaligned();
                    t.state == 5 && t.wait_reason == 5
                });
            out.push(Process {
                pid: p.pid as u32,
                ppid: p.ppid as u32,
                name,
                threads: p.threads,
                session: p.session,
                started: p.created as u64,
                cpu: (p.user + p.kernel) as u64,
                rss_kb: p.working_set as u64 / 1024,
                suspended,
            });
            if p.next == 0 {
                break;
            }
            at += p.next as usize;
        }
    }
    out
}

/// Asks a process about itself. `None` when the system refuses, as it does for protected
/// processes and, without administrator rights, for those of other users
pub fn details(pid: u32, name: &str, names: &mut HashMap<String, String>) -> Option<Details> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut d = Details {
        exe: image(&h),
        cmdline: command_line(&h).unwrap_or_default(),
        ..Details::default()
    };
    if let Some(a) = account(&h, names) {
        d.user = names.get(&a.sid).cloned().unwrap_or(a.sid);
        (d.rid, d.elevated, d.integrity) = (a.rid, a.elevated, a.integrity);
    }
    // this one holds the passwords: reading its memory is what thieves do, so stay away from it
    if !name.eq_ignore_ascii_case("lsass.exe") {
        d.cwd = current_dir(pid);
    }
    Some(d)
}

/// A debugger is attached
pub fn debugged(pid: u32) -> bool {
    let Some(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
        return false;
    };
    let mut port = 0usize;
    // SAFETY: ProcessDebugPort is one pointer
    unsafe {
        NtQueryInformationProcess(h.0, 7, (&raw mut port).cast(), 8, std::ptr::null_mut()) == 0
            && port != 0
    }
}

/// Processes that can be opened but are missing from the list, as a rootkit would hide them
pub fn hidden_processes(max: u32) -> Vec<u32> {
    let seen: HashSet<u32> = processes().iter().map(|p| p.pid).collect();
    let mut found: Vec<u32> = (4..max)
        .step_by(4)
        .filter(|pid| !seen.contains(pid))
        .filter(|pid| {
            let Some(h) = open(*pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
                return false;
            };
            let mut code = 0;
            // an ended process stays openable while somebody holds a handle on it
            // SAFETY: out parameter
            unsafe { GetExitCodeProcess(h.0, &mut code) != 0 && code == STILL_ACTIVE as u32 }
        })
        .collect();
    // one that started in between is in the list now
    let now: HashSet<u32> = processes().iter().map(|p| p.pid).collect();
    found.retain(|p| !now.contains(p));
    found
}

/// A thread that started in memory no program file belongs to
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Injected {
    pub pid: u32,
    pub tid: u32,
    pub address: u64,
    /// The memory can be written and run at the same time
    pub writable: bool,
}

/// Looks for the trace of code injection: threads whose start address lies in executable memory
/// that is not part of a loaded file
pub fn find_injected_threads() -> Vec<Injected> {
    let mut threads: HashMap<u32, Vec<u32>> = HashMap::new();
    // SAFETY: the entry carries its size
    unsafe {
        let Some(s) = Handle::new(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)) else {
            return Vec::new();
        };
        let mut e = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut more = Thread32First(s.0, &mut e);
        while more != 0 {
            threads
                .entry(e.th32OwnerProcessID)
                .or_default()
                .push(e.th32ThreadID);
            more = Thread32Next(s.0, &mut e);
        }
    }
    let me = std::process::id();
    let mut out = Vec::new();
    for (pid, tids) in threads {
        if pid == 0 || pid == 4 || pid == me {
            continue;
        }
        let Some(p) = open(pid, PROCESS_QUERY_INFORMATION) else {
            continue;
        };
        for tid in tids {
            // SAFETY: results are checked, structures have their real sizes
            unsafe {
                let Some(t) = Handle::new(OpenThread(THREAD_QUERY_INFORMATION, 0, tid)) else {
                    continue;
                };
                let mut start = 0usize;
                // ThreadQuerySetWin32StartAddress
                if NtQueryInformationThread(
                    t.0,
                    9,
                    (&raw mut start).cast(),
                    8,
                    std::ptr::null_mut(),
                ) != 0
                    || start == 0
                {
                    continue;
                }
                let mut m = MEMORY_BASIC_INFORMATION::default();
                let n = VirtualQueryEx(
                    p.0,
                    start as *const _,
                    &mut m,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );
                let run = PAGE_EXECUTE
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY;
                if n != 0 && m.State == MEM_COMMIT && m.Type != MEM_IMAGE && m.Protect & run != 0 {
                    out.push(Injected {
                        pid,
                        tid,
                        address: start as u64,
                        writable: m.Protect & PAGE_EXECUTE_READWRITE != 0,
                    });
                }
            }
        }
    }
    out
}

/// Processes that loaded one of the given libraries (lower case file names)
pub fn modules_named(pids: impl Iterator<Item = u32>, names: &[&str]) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    for pid in pids.filter(|p| *p > 4) {
        // SAFETY: the entry carries its size
        unsafe {
            let Some(s) = Handle::new(CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                pid,
            )) else {
                continue;
            };
            let mut e = MODULEENTRY32W {
                dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
                ..Default::default()
            };
            let mut more = Module32FirstW(s.0, &mut e);
            while more != 0 {
                let name = text(&e.szModule).to_ascii_lowercase();
                if names.contains(&name.as_str()) {
                    out.push((pid, name));
                    break;
                }
                more = Module32NextW(s.0, &mut e);
            }
        }
    }
    out
}

fn explain(what: &str) -> String {
    // SAFETY: plain call
    match unsafe { GetLastError() } {
        ERROR_ACCESS_DENIED => format!("{what}: access denied, run VenSniffer as administrator"),
        e => format!("{what}: {}", std::io::Error::from_raw_os_error(e as i32)),
    }
}

pub fn kill(pid: u32) -> Result<(), String> {
    let h = open(pid, PROCESS_TERMINATE).ok_or_else(|| explain("Cannot open the process"))?;
    // SAFETY: valid handle with the right it needs
    if unsafe { TerminateProcess(h.0, 1) } == 0 {
        Err(explain("Cannot end the process"))
    } else {
        Ok(())
    }
}

/// `NtSuspendProcess` and `NtResumeProcess` are not in the public headers, but every process
/// viewer uses them
fn nt_process(name: &[u8], pid: u32) -> Result<(), String> {
    let h = open(pid, PROCESS_SUSPEND_RESUME).ok_or_else(|| explain("Cannot open the process"))?;
    // SAFETY: ntdll is always loaded, the names are zero-terminated, and both functions take one
    // handle and return a status
    let status = unsafe {
        let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        let Some(f) = GetProcAddress(ntdll, name.as_ptr()) else {
            return Err("Not available on this version of Windows".to_string());
        };
        let f: unsafe extern "system" fn(HANDLE) -> i32 = std::mem::transmute(f);
        f(h.0)
    };
    if status < 0 {
        Err(format!("Refused by the system (0x{status:08x})"))
    } else {
        Ok(())
    }
}

pub fn suspend(pid: u32) -> Result<(), String> {
    nt_process(b"NtSuspendProcess\0", pid)
}

pub fn resume(pid: u32) -> Result<(), String> {
    nt_process(b"NtResumeProcess\0", pid)
}

struct Closing {
    pid: u32,
    count: u32,
}

unsafe extern "system" fn close_one(w: HWND, p: LPARAM) -> BOOL {
    // SAFETY: `p` is the structure passed by `close_windows`, alive during the enumeration
    unsafe {
        let c = &mut *(p as *mut Closing);
        let mut pid = 0;
        GetWindowThreadProcessId(w, &mut pid);
        if pid == c.pid && IsWindowVisible(w) != 0 && PostMessageW(w, WM_CLOSE, 0, 0) != 0 {
            c.count += 1;
        }
    }
    1
}

/// Asks the windows of a process to close, as a click on the X does. Returns how many there were
pub fn close_windows(pid: u32) -> u32 {
    let mut c = Closing { pid, count: 0 };
    // SAFETY: the callback only runs during this call
    unsafe { EnumWindows(Some(close_one), &raw mut c as LPARAM) };
    c.count
}

/// Whether this process has administrator rights
pub fn elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no closing, the token is closed by the guard
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let Some(t) = Handle::new(token) else {
            return false;
        };
        token_info(t.0, TokenElevation)
            .is_some_and(|b| (*b.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated != 0)
    }
}

/// Starts this program again with administrator rights. Windows asks the user first
pub fn restart_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let verb = wide("runas");
    // SAFETY: zero-terminated strings that live through the call
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as usize > 32
}

pub fn uptime_ms() -> u64 {
    // SAFETY: plain call
    unsafe { GetTickCount64() }
}

pub fn memory_total_kb() -> u64 {
    let mut m = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure carries its size
    if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 {
        0
    } else {
        m.ullTotalPhys / 1024
    }
}
