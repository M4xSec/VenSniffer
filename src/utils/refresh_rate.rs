//! Live refresh rate of `VenSniffer`.
//!
//! The capture backend emits a traffic update every `tick` (adjustable from 50 ms to 1 s),
//! and every update records how long it actually lasted.
//! All "per second" figures (rates, chart points, notification thresholds) are scaled by
//! that measured duration, so units stay correct at any refresh rate.

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Fastest selectable refresh interval, in milliseconds
pub const MIN_REFRESH_MS: u32 = 50;
/// Slowest selectable refresh interval, in milliseconds (the original 1-second cadence)
pub const MAX_REFRESH_MS: u32 = 1000;
/// Default refresh interval of the chart and overview, in milliseconds
pub const DEFAULT_REFRESH_MS: u32 = 200;
/// Default refresh interval of the host, service and program columns, in milliseconds
pub const DEFAULT_TABLES_REFRESH_MS: u32 = 500;
/// Step of the refresh slider, in milliseconds
pub const REFRESH_STEP_MS: u32 = 50;
/// Default refresh interval of the Inspect page's connection table, in milliseconds
pub const DEFAULT_INSPECT_REFRESH_MS: u32 = 2000;
/// Fastest and slowest refresh of the Inspect page's connection table, in milliseconds
pub const INSPECT_REFRESH_RANGE_MS: std::ops::RangeInclusive<u32> = 500..=10_000;
/// Step of the Inspect refresh slider, in milliseconds
pub const INSPECT_REFRESH_STEP_MS: u32 = 500;

/// Inspect refresh interval rounded to a whole step and kept in range
pub fn sanitize_inspect_refresh_ms(ms: u32) -> u32 {
    let stepped =
        (ms + INSPECT_REFRESH_STEP_MS / 2) / INSPECT_REFRESH_STEP_MS * INSPECT_REFRESH_STEP_MS;
    stepped.clamp(
        *INSPECT_REFRESH_RANGE_MS.start(),
        *INSPECT_REFRESH_RANGE_MS.end(),
    )
}

/// Interval the capture backend waits between two traffic updates
static TICK_MS: AtomicU32 = AtomicU32::new(DEFAULT_REFRESH_MS);
thread_local! {
    /// Duration covered by the traffic update currently displayed in the GUI.
    /// Thread-local: it is only written and read by the GUI thread (update and view),
    /// which also keeps parallel tests independent of each other.
    static RATE_WINDOW_MS: Cell<u32> = const { Cell::new(1000) };
}

/// Clamps a refresh interval to the supported range, snapping to the slider step
pub fn sanitize_refresh_ms(ms: u32) -> u32 {
    let clamped = ms.clamp(MIN_REFRESH_MS, MAX_REFRESH_MS);
    (clamped + REFRESH_STEP_MS / 2) / REFRESH_STEP_MS * REFRESH_STEP_MS
}

/// Sets the interval between two backend traffic updates
pub fn set_tick_ms(ms: u32) {
    TICK_MS.store(sanitize_refresh_ms(ms), Ordering::Relaxed);
}

/// Interval between two backend traffic updates
pub fn tick_duration() -> Duration {
    Duration::from_millis(u64::from(TICK_MS.load(Ordering::Relaxed)))
}

/// Records the duration covered by the traffic update the GUI is about to display
pub fn set_rate_window_ms(ms: u32) {
    RATE_WINDOW_MS.with(|w| w.set(ms.max(1)));
}

/// Duration covered by the traffic update currently displayed in the GUI
pub fn rate_window_ms() -> u32 {
    RATE_WINDOW_MS.with(Cell::get)
}

/// Converts an amount observed over `window_ms` milliseconds into a per-second amount
pub fn scale_to_per_second(amount: u128, window_ms: u32) -> u128 {
    if window_ms == 1000 {
        amount
    } else {
        amount * 1000 / u128::from(window_ms.max(1))
    }
}

/// Runs `f` with per-second figures computed over a window of `ms` milliseconds,
/// restoring the previous window afterwards
pub fn with_rate_window<T>(ms: u32, f: impl FnOnce() -> T) -> T {
    let previous = rate_window_ms();
    set_rate_window_ms(ms);
    let res = f();
    set_rate_window_ms(previous);
    res
}

/// Backend tick serving both live views: the greatest common divisor of their intervals
pub fn backend_tick_ms(overview_ms: u32, tables_ms: u32) -> u32 {
    let (mut a, mut b) = (
        sanitize_refresh_ms(overview_ms),
        sanitize_refresh_ms(tables_ms),
    );
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Converts an amount observed over the current GUI window into a per-second amount
pub fn per_second(amount: u128) -> u128 {
    scale_to_per_second(amount, rate_window_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scale_to_per_second() {
        assert_eq!(scale_to_per_second(500, 1000), 500);
        assert_eq!(scale_to_per_second(100, 200), 500);
        assert_eq!(scale_to_per_second(10, 50), 200);
        assert_eq!(scale_to_per_second(3, 0), 3000);
    }

    #[test]
    fn test_per_second_follows_rate_window() {
        set_rate_window_ms(1000);
        assert_eq!(per_second(42), 42);
        set_rate_window_ms(250);
        assert_eq!(per_second(42), 168);
        set_rate_window_ms(0); // never divides by zero
        assert_eq!(per_second(1), 1000);
        set_rate_window_ms(1000);
    }

    #[test]
    fn test_backend_tick_serves_both_views() {
        assert_eq!(backend_tick_ms(200, 500), 100);
        assert_eq!(backend_tick_ms(200, 1000), 200);
        assert_eq!(backend_tick_ms(150, 200), 50);
        assert_eq!(backend_tick_ms(300, 300), 300);
        assert_eq!(backend_tick_ms(0, 5000), 50);
    }

    #[test]
    fn test_with_rate_window_restores_previous_window() {
        set_rate_window_ms(100);
        assert_eq!(with_rate_window(500, || per_second(50)), 100);
        assert_eq!(rate_window_ms(), 100);
        set_rate_window_ms(1000);
    }

    #[test]
    fn test_sanitize_refresh_ms() {
        assert_eq!(sanitize_refresh_ms(0), MIN_REFRESH_MS);
        assert_eq!(sanitize_refresh_ms(5000), MAX_REFRESH_MS);
        assert_eq!(sanitize_refresh_ms(220), 200);
        assert_eq!(sanitize_refresh_ms(230), 250);
        assert_eq!(sanitize_refresh_ms(DEFAULT_REFRESH_MS), DEFAULT_REFRESH_MS);
    }
}
