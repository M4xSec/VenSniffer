//! Facts about this machine shown before a capture starts: host, OS, uptime, default route,
//! DNS servers and whether packet capture is permitted.

use std::net::Ipv4Addr;
use std::path::Path;

/// Whether this process may open packet-capture sockets
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePermission {
    Root,
    /// `cap_net_raw` granted with `setcap`
    Capability,
    Missing,
    /// The capture driver of Windows is installed
    #[cfg(windows)]
    Npcap,
    #[cfg(windows)]
    NoNpcap,
    Unknown,
}

/// Folder of the user, where dialogs start
pub fn home_dir() -> String {
    std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default()
}

impl CapturePermission {
    pub fn label(self) -> &'static str {
        match self {
            CapturePermission::Root => "granted (running as root)",
            CapturePermission::Capability => "granted (cap_net_raw)",
            CapturePermission::Missing => "missing: run setcap (see README)",
            #[cfg(windows)]
            CapturePermission::Npcap => "granted (Npcap)",
            #[cfg(windows)]
            CapturePermission::NoNpcap => "missing: install Npcap",
            CapturePermission::Unknown => "not checked on this system",
        }
    }

    pub fn is_ok(self) -> bool {
        #[cfg(windows)]
        if self == CapturePermission::Npcap {
            return true;
        }
        matches!(
            self,
            CapturePermission::Root | CapturePermission::Capability
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemInfo {
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub uptime_secs: Option<u64>,
    /// Default IPv4 gateway and the interface it is reached through
    pub gateway: Option<(Ipv4Addr, String)>,
    pub dns: Vec<String>,
    /// DNS queries go through a local resolver (systemd-resolved) to these servers
    pub dns_via_local_resolver: bool,
    pub capture: CapturePermission,
}

/// "Windows 10 Pro" is what the registry says on Windows 11 too: only the build tells
#[cfg(any(windows, test))]
fn windows_name(product: &str, build: u32) -> String {
    if build >= 22_000 {
        product.replacen("Windows 10", "Windows 11", 1)
    } else {
        product.to_string()
    }
}

#[cfg(windows)]
impl SystemInfo {
    pub fn read() -> Self {
        let nt = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        let value = |name: &str| {
            nt.as_ref()
                .ok()
                .and_then(|k| k.get_value::<String, _>(name).ok())
                .filter(|s| !s.is_empty())
        };
        let build = value("CurrentBuildNumber");
        let number = build.as_deref().and_then(|b| b.parse().ok()).unwrap_or(0);
        let patch = nt
            .as_ref()
            .ok()
            .and_then(|k| k.get_value::<u32, _>("UBR").ok());
        let mut adapters = vensniffer_windows::adapters();
        adapters.retain(|a| a.up);
        adapters.sort_by_key(|a| a.metric);
        let mut dns: Vec<String> = Vec::new();
        for d in adapters
            .iter()
            .filter(|a| !a.gateways.is_empty())
            .flat_map(|a| &a.dns)
        {
            let d = d.to_string();
            if !dns.contains(&d) {
                dns.push(d);
            }
        }
        Self {
            hostname: std::env::var("COMPUTERNAME").ok(),
            os: value("ProductName").map(|p| {
                let name = windows_name(&p, number);
                value("DisplayVersion").map_or_else(|| name.clone(), |v| format!("{name} {v}"))
            }),
            kernel: build
                .map(|b| patch.map_or_else(|| format!("build {b}"), |p| format!("build {b}.{p}"))),
            uptime_secs: Some(vensniffer_windows::uptime_ms() / 1000),
            gateway: adapters.iter().find_map(|a| {
                a.gateways.iter().find_map(|g| match g {
                    std::net::IpAddr::V4(g) => Some((*g, a.name.clone())),
                    std::net::IpAddr::V6(_) => None,
                })
            }),
            dns,
            dns_via_local_resolver: false,
            capture: if crate::networking::capture_library::is_ready() {
                CapturePermission::Npcap
            } else {
                CapturePermission::NoNpcap
            },
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
impl SystemInfo {
    #[cfg(not(windows))]
    pub fn read() -> Self {
        Self::read_from(Path::new("/proc"), Path::new("/etc"), Path::new("/run"))
    }

    pub fn read_from(proc_root: &Path, etc: &Path, run: &Path) -> Self {
        let read = |p: &Path| std::fs::read_to_string(p).ok();
        let first_line = |p: &Path| {
            read(p)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let os = read(&etc.join("os-release")).and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_string())
        });
        let uptime_secs = read(&proc_root.join("uptime")).and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
                .map(|v| {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let secs = v as u64;
                    secs
                })
        });
        let gateway = read(&proc_root.join("net/route")).and_then(|s| default_gateway(&s));

        let mut dns = read(&etc.join("resolv.conf")).map_or_default(|s| nameservers(&s));
        let mut dns_via_local_resolver = false;
        if dns.iter().all(|d| d.starts_with("127.")) && !dns.is_empty() {
            let upstream =
                read(&run.join("systemd/resolve/resolv.conf")).map_or_default(|s| nameservers(&s));
            if !upstream.is_empty() {
                dns = upstream;
                dns_via_local_resolver = true;
            }
        }

        Self {
            hostname: first_line(&proc_root.join("sys/kernel/hostname")),
            os,
            kernel: first_line(&proc_root.join("sys/kernel/osrelease")),
            uptime_secs,
            gateway,
            dns,
            dns_via_local_resolver,
            capture: read(&proc_root.join("self/status"))
                .map_or(CapturePermission::Unknown, |s| capture_permission(&s)),
        }
    }
}

/// Default route with the lowest metric from `/proc/net/route`
fn default_gateway(route: &str) -> Option<(Ipv4Addr, String)> {
    route
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let (iface, dest, gw, flags, metric) = (
                cols.first()?,
                cols.get(1)?,
                cols.get(2)?,
                cols.get(3)?,
                cols.get(6)?,
            );
            let flags = u32::from_str_radix(flags, 16).ok()?;
            // RTF_UP | RTF_GATEWAY on the 0.0.0.0 destination
            if *dest != "00000000" || flags & 0x3 != 0x3 {
                return None;
            }
            // the kernel prints the address in host (little-endian) byte order
            let gw = u32::from_str_radix(gw, 16).ok()?;
            let metric: u32 = metric.parse().ok()?;
            Some((
                metric,
                Ipv4Addr::from(gw.swap_bytes()),
                (*iface).to_string(),
            ))
        })
        .min_by_key(|(metric, _, _)| *metric)
        .map(|(_, gw, iface)| (gw, iface))
}

fn nameservers(resolv: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ns in resolv.lines().filter_map(|l| {
        l.trim()
            .strip_prefix("nameserver")
            .map(str::trim)
            .filter(|n| !n.is_empty())
    }) {
        if !out.iter().any(|o| o == ns) {
            out.push(ns.to_string());
        }
    }
    out
}

fn capture_permission(status: &str) -> CapturePermission {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
    };
    let euid = field("Uid:").and_then(|v| v.split_whitespace().nth(1));
    if euid == Some("0") {
        return CapturePermission::Root;
    }
    match field("CapEff:").and_then(|v| u64::from_str_radix(v, 16).ok()) {
        // CAP_NET_RAW is capability 13
        Some(caps) if caps & (1 << 13) != 0 => CapturePermission::Capability,
        Some(_) => CapturePermission::Missing,
        None => CapturePermission::Unknown,
    }
}

/// "17d 6h", "5h 12m", "12m", "40s"
pub fn uptime_label(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m")
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_default_gateway_prefers_lowest_metric() {
        let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(
            default_gateway(route),
            Some((Ipv4Addr::new(10, 0, 0, 1), "eth0".to_string()))
        );
        assert_eq!(default_gateway("Iface\tDestination\n"), None);
    }

    #[test]
    fn test_capture_permission_and_nameservers() {
        let status = "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000003000\n";
        assert_eq!(capture_permission(status), CapturePermission::Capability);
        let status = "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n";
        assert_eq!(capture_permission(status), CapturePermission::Missing);
        let status = "Uid:\t1000\t0\t0\t0\nCapEff:\t0000000000000000\n";
        assert_eq!(capture_permission(status), CapturePermission::Root);
        assert_eq!(
            nameservers(
                "# x\nnameserver 1.1.1.1\nnameserver 1.1.1.1\nnameserver ::1\nsearch lan\n"
            ),
            vec!["1.1.1.1".to_string(), "::1".to_string()]
        );
        assert_eq!(uptime_label(1_492_000), "17d 6h");
        assert_eq!(uptime_label(3_700), "1h 1m");
        assert_eq!(uptime_label(59), "59s");
        assert_eq!(windows_name("Windows 10 Pro", 26_100), "Windows 11 Pro");
        assert_eq!(windows_name("Windows 10 Pro", 19_045), "Windows 10 Pro");
    }

    #[test]
    fn test_reads_local_resolver_upstream() {
        let root = std::env::temp_dir().join(format!("vensniffer-sysinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (proc_root, etc, run) = (root.join("proc"), root.join("etc"), root.join("run"));
        std::fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(run.join("systemd/resolve")).unwrap();
        std::fs::write(proc_root.join("sys/kernel/hostname"), "box\n").unwrap();
        std::fs::write(proc_root.join("uptime"), "3700.52 100.0\n").unwrap();
        std::fs::write(
            etc.join("os-release"),
            "NAME=X\nPRETTY_NAME=\"Example Linux 1.0\"\n",
        )
        .unwrap();
        std::fs::write(etc.join("resolv.conf"), "nameserver 127.0.0.53\n").unwrap();
        std::fs::write(
            run.join("systemd/resolve/resolv.conf"),
            "nameserver 9.9.9.9\n",
        )
        .unwrap();
        let info = SystemInfo::read_from(&proc_root, &etc, &run);
        assert_eq!(info.hostname.as_deref(), Some("box"));
        assert_eq!(info.os.as_deref(), Some("Example Linux 1.0"));
        assert_eq!(info.uptime_secs, Some(3700));
        assert_eq!(info.dns, vec!["9.9.9.9".to_string()]);
        assert!(info.dns_via_local_resolver);
        assert_eq!(info.capture, CapturePermission::Unknown);
        let _ = std::fs::remove_dir_all(&root);
    }
}
