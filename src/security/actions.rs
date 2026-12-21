//! Actions on a process chosen in the Processes page: stop it, pause it, resume it.
//! A signal is only sent if the pid still belongs to the process the user looked at (its start
//! time is unchanged), so a pid reused by another program in the meantime is never hit.

use std::path::Path;

use crate::security::procfs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcAction {
    /// SIGTERM: asks the program to exit cleanly
    Terminate,
    /// SIGKILL: ends it immediately, it cannot refuse
    Kill,
    /// SIGSTOP: freezes it (keeps it in memory for inspection)
    Suspend,
    /// SIGCONT: resumes a suspended process
    Resume,
}

impl ProcAction {
    pub const ALL: [ProcAction; 4] = [Self::Suspend, Self::Resume, Self::Terminate, Self::Kill];

    pub fn label(self) -> &'static str {
        match self {
            Self::Terminate => "Terminate",
            Self::Kill => "Kill",
            Self::Suspend => "Suspend",
            Self::Resume => "Resume",
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Self::Terminate => "asks it to exit (SIGTERM); unsaved work in it may be lost",
            Self::Kill => "ends it immediately (SIGKILL); it cannot clean up or refuse",
            Self::Suspend => {
                "freezes it (SIGSTOP) so it stops running but stays in memory for inspection"
            }
            Self::Resume => "lets a suspended process run again (SIGCONT)",
        }
    }

    pub fn is_destructive(self) -> bool {
        matches!(self, Self::Terminate | Self::Kill)
    }

    #[cfg(unix)]
    fn signal(self) -> nix::sys::signal::Signal {
        use nix::sys::signal::Signal;
        match self {
            Self::Terminate => Signal::SIGTERM,
            Self::Kill => Signal::SIGKILL,
            Self::Suspend => Signal::SIGSTOP,
            Self::Resume => Signal::SIGCONT,
        }
    }
}

/// Reason the action may not be applied to this process at all
pub fn refusal(pid: u32, kernel_thread: bool) -> Option<&'static str> {
    if pid <= 1 {
        Some("pid 1 is the init system: stopping it would bring the whole system down")
    } else if pid == std::process::id() {
        Some("this is VenSniffer itself")
    } else if kernel_thread {
        Some("kernel threads cannot be signalled")
    } else {
        None
    }
}

/// Sends the action's signal to `pid` if it still has the given start time
pub fn apply(
    proc_root: &Path,
    pid: u32,
    start_ticks: u64,
    kernel_thread: bool,
    action: ProcAction,
) -> Result<String, String> {
    if let Some(reason) = refusal(pid, kernel_thread) {
        return Err(format!("Not allowed: {reason}"));
    }
    if procfs::start_ticks(proc_root, pid) != Some(start_ticks) {
        return Err(format!(
            "pid {pid} has exited (or now belongs to another program): nothing was sent"
        ));
    }
    send(pid, action)
}

#[cfg(unix)]
fn send(pid: u32, action: ProcAction) -> Result<String, String> {
    use nix::errno::Errno;
    use nix::unistd::Pid;
    // a positive pid targets exactly one process (0 and negatives address process groups)
    let Ok(raw) = i32::try_from(pid) else {
        return Err(format!("invalid pid {pid}"));
    };
    if raw <= 0 {
        return Err(format!("invalid pid {pid}"));
    }
    match nix::sys::signal::kill(Pid::from_raw(raw), action.signal()) {
        Ok(()) => Ok(format!("{} sent to pid {pid}", action.label())),
        Err(Errno::EPERM) => Err(format!(
            "Permission denied: pid {pid} belongs to another user (run VenSniffer with sudo, or grant it CAP_KILL)"
        )),
        Err(Errno::ESRCH) => Err(format!("pid {pid} has already exited")),
        Err(e) => Err(format!("{} failed: {e}", action.label())),
    }
}

#[cfg(not(unix))]
fn send(_pid: u32, _action: ProcAction) -> Result<String, String> {
    Err("process actions are only available on Linux".to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn test_refuses_init_self_and_kernel_threads() {
        assert!(refusal(1, false).is_some());
        assert!(refusal(0, false).is_some());
        assert!(refusal(std::process::id(), false).is_some());
        assert!(refusal(2, true).is_some());
        assert!(refusal(4242, false).is_none());
    }

    #[test]
    fn test_suspend_resume_terminate_a_child_and_reject_a_stale_start_time() {
        let proc_root = Path::new("/proc");
        let mut child = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = procfs::start_ticks(proc_root, pid).unwrap();
        let state = || {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| {
                    s.rsplit_once(')')
                        .map(|(_, r)| r.trim().chars().next().unwrap())
                })
        };
        // wrong start time: the pid "was reused", nothing is sent
        assert!(apply(proc_root, pid, start + 1, false, ProcAction::Kill).is_err());
        assert_ne!(state(), Some('Z'));

        apply(proc_root, pid, start, false, ProcAction::Suspend).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(state(), Some('T'), "stopped");
        apply(proc_root, pid, start, false, ProcAction::Resume).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(state(), Some('S'), "running again");
        apply(proc_root, pid, start, false, ProcAction::Terminate).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success(), "ended by a signal");
        assert!(apply(proc_root, pid, start, false, ProcAction::Kill).is_err());
    }
}
