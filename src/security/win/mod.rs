//! Host security on Windows: the same views as on Linux, filled from the Windows interfaces

#[cfg(windows)]
pub mod collect;
pub mod commands;
#[cfg(windows)]
pub mod deep;
pub mod parse;
pub mod persistence;
pub mod rules;

#[cfg(all(test, windows))]
mod live_tests;
