//! Details of a network adapter read from the operating system: what kind of link it is,
//! whether it is up, its speed, hardware address and MTU (Linux `/sys/class/net`).

use std::path::Path;

/// What a capture device is, as shown on its card
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    /// The `any` pseudo-device
    AllInterfaces,
    Ethernet,
    WiFi,
    Loopback,
    /// VPN or tunnel (`WireGuard`, `OpenVPN` tun/tap, `ZeroTier`, Tailscale, PPP…)
    Tunnel,
    /// Bridge, container or virtual machine network
    Virtual,
    Bluetooth,
    /// USB bus monitor (`usbmon`)
    UsbMonitor,
    /// Not network traffic: D-Bus, netfilter log and queue
    System,
    Other,
}

impl AdapterKind {
    pub fn label(self) -> &'static str {
        match self {
            AdapterKind::AllInterfaces => "ALL",
            AdapterKind::Ethernet => "ETHERNET",
            AdapterKind::WiFi => "WI-FI",
            AdapterKind::Loopback => "LOOPBACK",
            AdapterKind::Tunnel => "VPN/TUNNEL",
            AdapterKind::Virtual => "VIRTUAL",
            AdapterKind::Bluetooth => "BLUETOOTH",
            AdapterKind::UsbMonitor => "USB",
            AdapterKind::System => "SYSTEM",
            AdapterKind::Other => "OTHER",
        }
    }

    /// One-line explanation of what capturing on this kind of device shows
    pub fn explanation(self) -> &'static str {
        match self {
            AdapterKind::AllInterfaces => "every interface at once (no link-layer headers)",
            AdapterKind::Ethernet => "wired network traffic",
            AdapterKind::WiFi => "wireless network traffic",
            AdapterKind::Loopback => "traffic between programs on this machine",
            AdapterKind::Tunnel => "traffic inside a VPN or tunnel, before encryption",
            AdapterKind::Virtual => "traffic of a bridge, container or virtual machine",
            AdapterKind::Bluetooth => "Bluetooth packets",
            AdapterKind::UsbMonitor => "USB bus packets, not network traffic",
            AdapterKind::System => "system messages, not network traffic",
            AdapterKind::Other => "packets seen by this device",
        }
    }

    /// Whether capturing on this device shows IP traffic worth monitoring
    pub fn carries_ip(self) -> bool {
        !matches!(
            self,
            AdapterKind::Bluetooth | AdapterKind::UsbMonitor | AdapterKind::System
        )
    }

    /// Classifies a device from its name and, on Linux, its `/sys/class/net` entry
    pub fn classify(sys_net: &Path, name: &str) -> Self {
        let dir = sys_net.join(name);
        let starts = |prefixes: &[&str]| prefixes.iter().any(|p| name.starts_with(p));
        if name == "any" {
            AdapterKind::AllInterfaces
        } else if name == "lo" || name.starts_with("lo0") {
            AdapterKind::Loopback
        } else if starts(&["bluetooth"]) {
            AdapterKind::Bluetooth
        } else if starts(&["usbmon"]) {
            AdapterKind::UsbMonitor
        } else if starts(&["dbus", "nflog", "nfqueue"]) {
            AdapterKind::System
        } else if dir.join("wireless").exists() || dir.join("phy80211").exists() || starts(&["wl"])
        {
            AdapterKind::WiFi
        } else if dir.join("tun_flags").exists()
            || starts(&[
                "tun",
                "tap",
                "wg",
                "zt",
                "tailscale",
                "ppp",
                "vpn",
                "utun",
                "ipsec",
                "nordlynx",
            ])
        {
            AdapterKind::Tunnel
        } else if starts(&[
            "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "lxc", "lxd", "cni", "flannel",
            "podman", "cali", "vnet",
        ]) || dir.join("bridge").exists()
        {
            AdapterKind::Virtual
        } else if dir.join("device").exists() || starts(&["en", "eth", "em"]) {
            AdapterKind::Ethernet
        } else if sys_net.join(name).exists() {
            // a software interface with no hardware behind it
            AdapterKind::Virtual
        } else {
            AdapterKind::Other
        }
    }
}

/// State of a network adapter
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub kind: AdapterKind,
    /// Operational state (`up`, `down`, `dormant`…), if the OS reports one
    pub state: Option<String>,
    /// Link speed in Mb/s, if the driver reports one
    pub speed_mbps: Option<u32>,
    /// Hardware (MAC) address
    pub mac: Option<String>,
    pub mtu: Option<u32>,
}

impl AdapterInfo {
    pub fn read(sys_net: &Path, name: &str) -> Self {
        let dir = sys_net.join(name);
        let read = |file: &str| {
            std::fs::read_to_string(dir.join(file))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let state = read("operstate").filter(|s| s != "unknown").or_else(|| {
            // loopback and tunnels report "unknown": fall back to the administrative flag
            read("flags")
                .and_then(|f| u32::from_str_radix(f.trim_start_matches("0x"), 16).ok())
                .map(|flags| if flags & 1 == 1 { "up" } else { "down" }.to_string())
        });
        Self {
            kind: AdapterKind::classify(sys_net, name),
            state,
            // drivers report -1 or nothing when there is no carrier
            speed_mbps: read("speed")
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|s| u32::try_from(s).ok())
                .filter(|s| *s > 0),
            mac: read("address").filter(|m| m != "00:00:00:00:00:00" && m.len() == 17),
            mtu: read("mtu").and_then(|m| m.parse().ok()),
        }
    }

    pub fn is_up(&self) -> Option<bool> {
        self.state.as_deref().map(|s| s == "up")
    }

    /// "1 Gb/s", "100 Mb/s", "2.5 Gb/s"
    pub fn speed_label(&self) -> Option<String> {
        self.speed_mbps.map(|s| {
            if s >= 1000 {
                let g = f64::from(s) / 1000.0;
                if s % 1000 == 0 {
                    format!("{g:.0} Gb/s")
                } else {
                    format!("{g:.1} Gb/s")
                }
            } else {
                format!("{s} Mb/s")
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn fake_iface(root: &Path, name: &str, files: &[(&str, &str)], dirs: &[&str]) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (f, content) in files {
            std::fs::write(dir.join(f), content).unwrap();
        }
        for d in dirs {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
    }

    #[test]
    fn test_classify_and_read_adapters() {
        let root = std::env::temp_dir().join(format!("vensniffer-adapters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        fake_iface(
            &root,
            "enp3s0",
            &[
                ("operstate", "up\n"),
                ("speed", "2500\n"),
                ("address", "aa:bb:cc:dd:ee:ff\n"),
                ("mtu", "1500\n"),
            ],
            &["device"],
        );
        fake_iface(
            &root,
            "wlp2s0",
            &[("operstate", "down\n"), ("speed", "-1\n")],
            &["wireless", "device"],
        );
        fake_iface(
            &root,
            "lo",
            &[
                ("operstate", "unknown\n"),
                ("flags", "0x9\n"),
                ("address", "00:00:00:00:00:00\n"),
            ],
            &[],
        );
        fake_iface(&root, "ztabc", &[("tun_flags", "0x1002\n")], &[]);
        fake_iface(&root, "br0", &[], &["bridge"]);
        fake_iface(&root, "dummy0", &[], &[]);

        let eth = AdapterInfo::read(&root, "enp3s0");
        assert_eq!(eth.kind, AdapterKind::Ethernet);
        assert_eq!(eth.is_up(), Some(true));
        assert_eq!(eth.speed_label().as_deref(), Some("2.5 Gb/s"));
        assert_eq!(eth.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(eth.mtu, Some(1500));

        let wifi = AdapterInfo::read(&root, "wlp2s0");
        assert_eq!(wifi.kind, AdapterKind::WiFi);
        assert_eq!(wifi.is_up(), Some(false));
        assert_eq!(wifi.speed_mbps, None);

        let lo = AdapterInfo::read(&root, "lo");
        assert_eq!(lo.kind, AdapterKind::Loopback);
        assert_eq!(lo.is_up(), Some(true));
        assert_eq!(lo.mac, None);

        assert_eq!(AdapterInfo::read(&root, "ztabc").kind, AdapterKind::Tunnel);
        assert_eq!(AdapterInfo::read(&root, "br0").kind, AdapterKind::Virtual);
        assert_eq!(
            AdapterInfo::read(&root, "dummy0").kind,
            AdapterKind::Virtual
        );
        assert_eq!(
            AdapterKind::classify(&root, "any"),
            AdapterKind::AllInterfaces
        );
        assert_eq!(
            AdapterKind::classify(&root, "bluetooth-monitor"),
            AdapterKind::Bluetooth
        );
        assert_eq!(
            AdapterKind::classify(&root, "usbmon1"),
            AdapterKind::UsbMonitor
        );
        assert_eq!(AdapterKind::classify(&root, "nflog"), AdapterKind::System);
        assert!(!AdapterKind::System.carries_ip());
        assert_eq!(AdapterKind::classify(&root, "nothing"), AdapterKind::Other);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_speed_labels() {
        let mut info = AdapterInfo {
            kind: AdapterKind::Ethernet,
            state: None,
            speed_mbps: Some(1000),
            mac: None,
            mtu: None,
        };
        assert_eq!(info.speed_label().as_deref(), Some("1 Gb/s"));
        info.speed_mbps = Some(100);
        assert_eq!(info.speed_label().as_deref(), Some("100 Mb/s"));
    }
}
