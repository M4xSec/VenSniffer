//! The few places where the systems differ: where processes, sockets and autostart entries are
//! read from, and which rules judge them

use crate::security::report::IntegrityReport;

#[cfg(windows)]
pub use crate::security::win::{
    collect::{exe_file, hostname, snapshot, start_ticks},
    deep::deep_scan,
    rules::evaluate,
};

#[cfg(not(windows))]
pub use linux::*;

#[cfg(not(windows))]
mod linux {
    use std::path::{Path, PathBuf};

    use crate::security::persistence::{self, ScanRoots};
    use crate::security::procfs;
    use crate::security::report::DeepScanReport;
    pub use crate::security::rules::evaluate;
    use crate::security::snapshot::SystemSnapshot;

    pub fn snapshot() -> SystemSnapshot {
        SystemSnapshot::scan(Path::new("/proc"), Path::new("/etc/passwd"))
    }

    pub fn deep_scan() -> DeepScanReport {
        persistence::deep_scan(&ScanRoots::default())
    }

    /// Start time of a running process, to notice a reused id
    pub fn start_ticks(pid: u32) -> Option<u64> {
        procfs::start_ticks(Path::new("/proc"), pid)
    }

    /// The file the process really runs, even if the path on disk was replaced or deleted
    #[allow(clippy::unnecessary_wraps)] // not known for every process on other systems
    pub fn exe_file(pid: u32) -> Option<PathBuf> {
        Some(Path::new("/proc").join(pid.to_string()).join("exe"))
    }

    pub fn hostname() -> String {
        std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default()
    }
}

/// Texts that differ between the systems, because the things they talk about do
pub struct Words {
    /// How to see the details of every process
    pub more_rights: &'static str,
    /// Accounts that can do everything
    pub admin: &'static str,
    pub kernel: &'static str,
    /// Programs reading packets, as counted above the connections
    pub capture: &'static str,
    pub capture_none: &'static str,
    pub capture_about: &'static str,
    pub folder: &'static str,
    /// What vouches for a program
    pub integrity: &'static str,
    pub integrity_none: &'static str,
    /// Logins from other computers
    pub logins: &'static str,
    pub logins_unreadable: &'static str,
    pub no_sessions: &'static str,
    pub inventory: &'static str,
}

pub const WORDS: Words = if cfg!(windows) {
    Words {
        more_rights: "run VenSniffer as administrator to see the details of the others",
        admin: "Administrator",
        kernel: "kernel processes",
        capture: "capturing",
        capture_none: "No program has a packet capture library loaded",
        capture_about: "Programs that loaded a packet capture library (Npcap, WinDivert) can read or change network traffic. Wireshark, Nmap and some VPN, firewall and game tools do. So do sniffers.",
        folder: "Folder",
        integrity: "Signatures of running programs",
        integrity_none: "Signatures were not checked.",
        logins: "Network",
        logins_unreadable: "the Security event log is only readable as administrator",
        no_sessions: "Windows reports no login session",
        inventory: "Autostart & persistence inventory (Run keys, services, drivers, scheduled tasks, startup folders, WMI, COM classes, print monitors, Active Setup, IFEO debuggers, PowerShell profiles, hosts file, Defender exclusions, root certificates, administrators, network logins)",
    }
} else {
    Words {
        more_rights: "run VenSniffer as root (or grant cap_sys_ptrace,cap_dac_read_search) to see sockets and details of other users' processes",
        admin: "Root",
        kernel: "kernel threads",
        capture: "packet/raw",
        capture_none: "No packet-capture or raw IP sockets are open",
        capture_about: "Packet-capture and raw sockets see network traffic below TCP/UDP. DHCP, Wi-Fi authentication, ping and capture tools use them legitimately; sniffers and \"magic packet\" backdoors such as BPFDoor use them to hide.",
        folder: "Cwd",
        integrity: "Package integrity",
        integrity_none: "No dpkg package database on this system.",
        logins: "SSH",
        logins_unreadable: "authentication log not readable (needs the adm group or CAP_DAC_READ_SEARCH)",
        no_sessions: "No login sessions recorded in /var/run/utmp",
        inventory: "Autostart & persistence inventory (cron, at, systemd, autostart, shell rc, udev, motd, APT hooks, NetworkManager, init.d, SSH keys, sudoers, kernel modules, programs in temp dirs, SSH logins)",
    }
};

/// One line on the programs that run and who vouches for them
pub fn integrity_line(i: &IntegrityReport) -> String {
    let (ok, bad, none) = (i.verified, i.modified.len(), i.unowned.len());
    if cfg!(windows) {
        format!("Running programs: {ok} signed, {bad} with a broken signature, {none} unsigned")
    } else {
        format!(
            "Packages: {ok} running programs verified, {bad} modified, {none} not from a package"
        )
    }
}

/// Whether more could be seen with a restart as administrator, which the program can offer
pub fn can_elevate() -> bool {
    #[cfg(windows)]
    {
        static ELEVATED: std::sync::LazyLock<bool> =
            std::sync::LazyLock::new(vensniffer_windows::elevated);
        !*ELEVATED
    }
    #[cfg(not(windows))]
    false
}

/// Starts the program again as administrator. Windows asks the user first
pub fn elevate() -> bool {
    #[cfg(windows)]
    return vensniffer_windows::restart_elevated();
    #[cfg(not(windows))]
    false
}
