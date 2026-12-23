#![allow(clippy::unreadable_literal)]

//! `VenSniffer` neon themes by Venexy: transparent black glass with electric purple accents.
//! `Glass` renders the window background translucent (needs a compositor);
//! `Void` is the same look on an opaque black background.

use iced::{Color, color};

use crate::gui::styles::types::palette::Palette;
use crate::gui::styles::types::palette_extension::PaletteExtension;

/// Opacity of the window background in the Glass variant. Windows puts a grey blur behind it, which
/// has to be darkened more to stay black
pub const GLASS_ALPHA: f32 = if cfg!(windows) { 0.86 } else { 0.65 };

const fn neon_palette(primary_alpha: f32) -> Palette {
    Palette {
        primary: Color::from_rgba(0.027, 0.016, 0.051, primary_alpha), // #07040d near-black
        secondary: color!(0xa855f7),                                   // electric purple (incoming)
        outgoing: color!(0xff3fd2),                                    // neon magenta (outgoing)
        starred: color!(0xffd166),
        text_headers: color!(0xffffff),
        text_body: color!(0xe9ddff),
    }
}

const fn neon_extension() -> PaletteExtension {
    PaletteExtension {
        is_nightly: true,
        alpha_chart_badge: 0.35,
        alpha_round_borders: 0.55,
        alpha_round_containers: 0.22,
        buttons_color: color!(0x3b1d66),
        red_alert_color: color!(0xff5c8a),
    }
}

pub static VEN_GLASS_PALETTE: std::sync::LazyLock<Palette> =
    std::sync::LazyLock::new(|| neon_palette(GLASS_ALPHA));

pub static VEN_GLASS_PALETTE_EXTENSION: std::sync::LazyLock<PaletteExtension> =
    std::sync::LazyLock::new(neon_extension);

pub static VEN_VOID_PALETTE: std::sync::LazyLock<Palette> =
    std::sync::LazyLock::new(|| neon_palette(1.0));

pub static VEN_VOID_PALETTE_EXTENSION: std::sync::LazyLock<PaletteExtension> =
    std::sync::LazyLock::new(neon_extension);

/// Dark glass used behind header/footer and modal panels of the neon themes.
pub const NEON_PANEL: Color = Color::from_rgba(0.075, 0.035, 0.14, 0.92); // #130924

#[cfg(test)]
mod tests {
    use super::GLASS_ALPHA;
    use crate::StyleType;
    use crate::gui::styles::types::gradient_type::GradientType;
    use crate::gui::types::settings::Settings;

    #[test]
    fn test_vensniffer_defaults() {
        let settings = Settings::default();
        assert_eq!(settings.style, StyleType::VenGlass);
        assert_eq!(settings.color_gradient, GradientType::Wild);
        assert!(settings.style.is_neon());
        assert!(StyleType::VenVoid.is_neon());
        assert!(!StyleType::A11yDark.is_neon());
    }

    #[test]
    fn test_glass_is_translucent_and_void_is_opaque() {
        let glass = StyleType::VenGlass.get_palette().primary.a;
        assert!((glass - GLASS_ALPHA).abs() < f32::EPSILON);
        assert!(glass < 1.0);
        assert!((StyleType::VenVoid.get_palette().primary.a - 1.0).abs() < f32::EPSILON);
        assert!(StyleType::VenGlass.get_extension().is_nightly);
    }
}
