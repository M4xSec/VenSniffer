use serde::{Deserialize, Serialize};

use crate::gui::styles::types::gradient_type::GradientType;
use crate::gui::types::conf::deserialize_or_default;
use crate::notifications::types::notifications::Notifications;
use crate::{Language, StyleType};

/// Default size of text and controls: 125%
pub const DEFAULT_SCALE_FACTOR: f32 = 1.25;
/// Smallest and largest allowed size of text and controls
pub const SCALE_FACTOR_RANGE: std::ops::RangeInclusive<f32> = 0.5..=3.0;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Settings {
    #[serde(deserialize_with = "deserialize_or_default")]
    pub color_gradient: GradientType,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub style_path: String,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub language: Language,
    /// Size of text and controls (the whole interface is scaled by this factor)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub scale_factor: f32,
    /// Whether `scale_factor` has been moved to the larger default introduced with the
    /// text-size control (missing in older configuration files, hence `false` there)
    #[serde(default, deserialize_with = "deserialize_or_default")]
    pub ui_scale_migrated: bool,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub expanded_view: bool,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub mmdb_country: String,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub mmdb_asn: String,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub ip_blacklist: String,
    /// Live refresh interval in milliseconds (see `utils::refresh_rate`)
    #[serde(deserialize_with = "deserialize_or_default")]
    pub refresh_ms: u32,
    /// Refresh interval of the host, service and program columns, in milliseconds
    #[serde(deserialize_with = "deserialize_or_default")]
    pub tables_refresh_ms: u32,
    /// Refresh interval of the Inspect page's connection table, in milliseconds
    #[serde(deserialize_with = "deserialize_or_default")]
    pub inspect_refresh_ms: u32,
    // ---------------------------------------------------------------------------------------------
    #[serde(deserialize_with = "deserialize_or_default")]
    pub notifications: Notifications,
    #[serde(deserialize_with = "deserialize_or_default")]
    pub style: StyleType,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            color_gradient: GradientType::default(),
            language: Language::default(),
            scale_factor: DEFAULT_SCALE_FACTOR,
            ui_scale_migrated: true,
            expanded_view: false,
            mmdb_country: String::new(),
            mmdb_asn: String::new(),
            ip_blacklist: String::new(),
            refresh_ms: crate::utils::refresh_rate::DEFAULT_REFRESH_MS,
            tables_refresh_ms: crate::utils::refresh_rate::DEFAULT_TABLES_REFRESH_MS,
            inspect_refresh_ms: crate::utils::refresh_rate::DEFAULT_INSPECT_REFRESH_MS,
            style_path: String::new(),
            notifications: Notifications::default(),
            style: StyleType::default(),
        }
    }
}

impl Settings {
    /// Moves configurations written before the text-size control from the old 100% default
    /// to the larger default; a size the user picked on purpose is kept.
    pub fn migrate_scale_factor(&mut self) {
        if !self.ui_scale_migrated {
            if (self.scale_factor - 1.0).abs() < f32::EPSILON {
                self.scale_factor = DEFAULT_SCALE_FACTOR;
            }
            self.ui_scale_migrated = true;
        }
    }

    /// Text size one step (10%) larger or smaller, rounded to whole steps and kept in range
    pub fn stepped_scale_factor(&self, increase: bool) -> f32 {
        // move to the next whole step: 1.25 -> 1.3 (up) or 1.2 (down)
        let tenths = self.scale_factor * 10.0;
        let steps = if increase {
            (tenths + 1e-3).floor() + 1.0
        } else {
            (tenths - 1e-3).ceil() - 1.0
        };
        (steps / 10.0).clamp(*SCALE_FACTOR_RANGE.start(), *SCALE_FACTOR_RANGE.end())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn test_old_default_scale_is_migrated_once_and_user_choice_kept() {
        let mut old: Settings = toml::from_str("scale_factor = 1.0").unwrap();
        assert!(!old.ui_scale_migrated);
        old.migrate_scale_factor();
        assert_eq!(old.scale_factor, DEFAULT_SCALE_FACTOR);
        // a later deliberate choice of 100% survives restarts
        old.scale_factor = 1.0;
        old.migrate_scale_factor();
        assert_eq!(old.scale_factor, 1.0);

        let mut chosen: Settings = toml::from_str("scale_factor = 1.7").unwrap();
        chosen.migrate_scale_factor();
        assert_eq!(chosen.scale_factor, 1.7);

        assert!(Settings::default().ui_scale_migrated);
        assert_eq!(Settings::default().scale_factor, DEFAULT_SCALE_FACTOR);
    }

    #[test]
    fn test_scale_steps_are_exact_and_bounded() {
        let mut s = Settings {
            scale_factor: 1.0,
            ..Settings::default()
        };
        for expected in [1.1, 1.2, 1.3] {
            s.scale_factor = s.stepped_scale_factor(true);
            assert_eq!(s.scale_factor, expected);
        }
        s.scale_factor = 1.25;
        assert_eq!(s.stepped_scale_factor(false), 1.2);
        s.scale_factor = 3.0;
        assert_eq!(s.stepped_scale_factor(true), 3.0);
        s.scale_factor = 0.5;
        assert_eq!(s.stepped_scale_factor(false), 0.5);
    }
}
