//! Host security monitoring: live process and socket inventory, compromise indicators,
//! persistence and integrity checks.
//!
//! Everything here is read-only: it inspects `/proc`, `/etc` and a few well-known
//! persistence locations, and never modifies the system.

pub mod actions;
pub mod authlog;
pub mod findings;
pub mod integrity;
pub mod monitor;
pub mod persistence;
pub mod procfs;
pub mod rules;
pub mod sessions;
pub mod snapshot;
pub mod sockets;
