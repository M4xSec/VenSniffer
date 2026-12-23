//! Host security monitoring: live process and socket inventory, compromise indicators,
//! persistence and integrity checks.
//!
//! Everything here is read-only: it inspects `/proc`, `/etc` and a few well-known
//! persistence locations (on Windows the process list, the registry and the event logs), and
//! never modifies the system. [`platform`] picks the side for the system it runs on.

pub mod actions;
#[cfg_attr(windows, allow(dead_code))]
pub mod authlog;
#[cfg_attr(windows, allow(dead_code))]
pub mod findings;
#[cfg_attr(windows, allow(dead_code))]
pub mod integrity;
pub mod monitor;
#[cfg(not(windows))]
pub mod persistence;
pub mod platform;
#[cfg_attr(windows, allow(dead_code))]
pub mod procfs;
pub mod report;
#[cfg_attr(windows, allow(dead_code))]
pub mod rules;
#[cfg_attr(windows, allow(dead_code))]
pub mod sessions;
#[cfg_attr(windows, allow(dead_code))]
pub mod snapshot;
#[cfg_attr(windows, allow(dead_code))]
pub mod sockets;
#[cfg_attr(not(windows), allow(dead_code))]
pub mod trust;
#[cfg(any(windows, test))]
pub mod win;
