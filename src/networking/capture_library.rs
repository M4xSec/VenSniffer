//! Access to the capture library. On Windows that is Npcap, which may not be installed: then
//! everything else has to work without it, and it is picked up as soon as it is there

use pcap::{Device, DeviceFlags};

/// Shown where a capture was asked for but cannot start
pub const MISSING: &str =
    "Packet capture needs Npcap, which is not installed. Install it, then go back and start again";

#[cfg(windows)]
mod npcap {
    use std::sync::atomic::{AtomicBool, Ordering};

    static READY: AtomicBool = AtomicBool::new(false);

    pub fn ready() -> bool {
        READY.load(Ordering::Relaxed)
    }

    /// Looks again while it is missing: somebody may install it while the program runs
    pub fn load() -> bool {
        if !ready() && vensniffer_windows::load_npcap() != vensniffer_windows::Npcap::Missing {
            READY.store(true, Ordering::Relaxed);
        }
        ready()
    }
}

/// Whether captures can be opened
pub fn is_ready() -> bool {
    #[cfg(windows)]
    return npcap::ready();
    #[cfg(not(windows))]
    true
}

fn load() -> bool {
    #[cfg(windows)]
    return npcap::load();
    #[cfg(not(windows))]
    true
}

/// An error to show if captures cannot be opened
pub fn check() -> Result<(), String> {
    if load() {
        Ok(())
    } else {
        Err(MISSING.to_string())
    }
}

/// Every device packets can be captured on
pub fn devices() -> Result<Vec<Device>, pcap::Error> {
    if !load() {
        return Ok(Vec::new());
    }
    #[allow(unused_mut)]
    let mut list = Device::list()?;
    // the parts of the dial-up driver show up as devices that never carry anything
    #[cfg(windows)]
    list.retain(|d| {
        !d.desc
            .as_deref()
            .is_some_and(|x| x.starts_with("WAN Miniport"))
    });
    Ok(list)
}

/// The device most traffic goes through
pub fn default_device() -> Device {
    let found = if load() {
        #[cfg(windows)]
        let best = busiest_route();
        #[cfg(not(windows))]
        let best = None;
        best.or_else(|| Device::lookup().unwrap_or(None))
    } else {
        None
    };
    found.unwrap_or_else(|| Device {
        name: String::new(),
        desc: None,
        addresses: vec![],
        flags: DeviceFlags::empty(),
    })
}

/// The adapter that leads to the internet. The library would just take the first one
#[cfg(windows)]
fn busiest_route() -> Option<Device> {
    let list = devices().ok()?;
    let mut adapters = vensniffer_windows::adapters();
    adapters.retain(|a| a.up && !a.gateways.is_empty());
    adapters.sort_by_key(|a| a.metric);
    adapters
        .iter()
        .find_map(|a| list.iter().find(|d| d.name.ends_with(&a.guid)).cloned())
}
