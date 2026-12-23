//! Containers style

#![allow(clippy::module_name_repetitions)]

use iced::border::Radius;
use iced::widget::container::{Catalog, Style};
use iced::{Background, Border, Color, Shadow, Vector};

use crate::StyleType;
use crate::gui::styles::custom_themes::vensniffer::NEON_PANEL;
use crate::gui::styles::style_constants::{BORDER_ROUNDED_RADIUS, BORDER_WIDTH};
use crate::gui::styles::types::gradient_type::{
    GradientType, get_gradient_headers, get_neon_gradient_headers,
};

#[derive(Default)]
pub enum ContainerType {
    #[default]
    Standard,
    BorderedRound,
    Tooltip,
    Badge,
    BadgeInfo,
    Palette,
    Gradient(GradientType),
    Modal,
    Highlighted,
    HighlightedOnHeader,
    ModalBackground,
    AdapterAddress,
    /// Telemetry chip in the live status strip
    Hud,
    /// Table row: background, and whether it is the selected one
    Row(Color, bool),
    /// Floating menu
    Menu,
}

impl ContainerType {
    fn appearance(&self, style: &StyleType) -> Style {
        let colors = style.get_palette();
        let ext = style.get_extension();
        Style {
            text_color: Some(match self {
                ContainerType::Gradient(_) | ContainerType::Highlighted => colors.text_headers,
                _ => colors.text_body,
            }),
            background: Some(match self {
                ContainerType::Gradient(GradientType::None) | ContainerType::Highlighted => {
                    Background::Color(colors.secondary)
                }
                ContainerType::Row(c, _) => Background::Color(*c),
                ContainerType::Menu => Background::Color(Color {
                    a: 1.0,
                    ..colors.primary
                }),
                ContainerType::Tooltip => Background::Color(ext.buttons_color),
                ContainerType::BorderedRound | ContainerType::Hud => Background::Color(Color {
                    a: ext.alpha_round_containers,
                    ..ext.buttons_color
                }),
                ContainerType::Badge | ContainerType::BadgeInfo => Background::Color(Color {
                    a: ext.alpha_chart_badge,
                    ..colors.secondary
                }),
                ContainerType::Gradient(gradient_type) => Background::Gradient(
                    get_gradient_headers(&colors, *gradient_type, ext.is_nightly),
                ),
                ContainerType::Modal | ContainerType::HighlightedOnHeader => {
                    Background::Color(colors.primary)
                }
                ContainerType::Standard | ContainerType::Palette => {
                    Background::Color(Color::TRANSPARENT)
                }
                ContainerType::ModalBackground => Background::Color(Color {
                    a: 0.75,
                    ..Color::BLACK
                }),
                ContainerType::AdapterAddress => Background::Color(Color {
                    a: if ext.is_nightly { 0.4 } else { 0.7 },
                    ..ext.buttons_color
                }),
            }),
            border: Border {
                radius: match self {
                    ContainerType::BorderedRound => BORDER_ROUNDED_RADIUS.into(),
                    ContainerType::Modal => Radius::new(0).bottom(BORDER_ROUNDED_RADIUS),
                    ContainerType::Tooltip => 7.0.into(),
                    ContainerType::Hud | ContainerType::Menu => 4.0.into(),
                    ContainerType::Row(..) => 2.0.into(),
                    ContainerType::Badge
                    | ContainerType::AdapterAddress
                    | ContainerType::BadgeInfo
                    | ContainerType::Highlighted
                    | ContainerType::HighlightedOnHeader => 100.0.into(),
                    _ => 0.0.into(),
                },
                width: match self {
                    ContainerType::Standard
                    | ContainerType::ModalBackground
                    | ContainerType::Gradient(_)
                    | ContainerType::HighlightedOnHeader
                    | ContainerType::Highlighted => 0.0,
                    ContainerType::Row(_, selected) => f32::from(u8::from(*selected)),
                    ContainerType::Tooltip | ContainerType::Hud | ContainerType::Menu => {
                        BORDER_WIDTH / 2.0
                    }
                    ContainerType::BorderedRound => BORDER_WIDTH * 2.0,
                    _ => BORDER_WIDTH,
                },
                color: match self {
                    ContainerType::AdapterAddress => colors.primary,
                    ContainerType::Palette => Color::BLACK,
                    ContainerType::BadgeInfo | ContainerType::Menu | ContainerType::Row(..) => {
                        colors.secondary
                    }
                    ContainerType::Hud => Color {
                        a: 0.6,
                        ..colors.secondary
                    },
                    ContainerType::Modal => ext.buttons_color,
                    _ => Color {
                        a: ext.alpha_round_borders,
                        ..ext.buttons_color
                    },
                },
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

impl ContainerType {
    /// Neon layer applied on top of the base appearance for the `VenSniffer` themes
    fn neon(&self, style: &StyleType, mut s: Style) -> Style {
        let colors = style.get_palette();
        let glow = |a: f32, blur: f32| Shadow {
            color: Color {
                a,
                ..colors.secondary
            },
            offset: Vector::ZERO,
            blur_radius: blur,
        };
        match self {
            ContainerType::BorderedRound => {
                s.background = Some(Background::Color(Color {
                    a: 0.40,
                    ..NEON_PANEL
                }));
                s.border = Border {
                    radius: NEON_RADIUS.into(),
                    width: 1.5,
                    color: Color {
                        a: 0.55,
                        ..colors.secondary
                    },
                };
                s.shadow = glow(0.28, 16.0);
            }
            ContainerType::Gradient(gradient_type) => {
                s.background = Some(Background::Gradient(get_neon_gradient_headers(
                    &colors,
                    *gradient_type,
                )));
            }
            ContainerType::Modal => {
                s.background = Some(Background::Color(Color {
                    a: 0.97,
                    ..NEON_PANEL
                }));
                s.border = Border {
                    radius: Radius::new(0).bottom(NEON_RADIUS),
                    width: 1.5,
                    color: colors.secondary,
                };
                s.shadow = glow(0.55, 30.0);
            }
            ContainerType::Tooltip => {
                s.background = Some(Background::Color(NEON_PANEL));
                s.border = Border {
                    radius: 4.0.into(),
                    width: 1.0,
                    color: colors.secondary,
                };
                s.shadow = glow(0.4, 10.0);
            }
            ContainerType::ModalBackground => {
                s.background = Some(Background::Color(Color {
                    a: 0.6,
                    ..Color::BLACK
                }));
            }
            ContainerType::Hud => {
                s.background = Some(Background::Color(Color {
                    a: 0.75,
                    ..NEON_PANEL
                }));
                s.shadow = glow(0.35, 8.0);
            }
            _ => {}
        }
        s
    }
}

/// Corner radius of panels in the neon themes (sharper than the default rounded look)
pub const NEON_RADIUS: f32 = 6.0;

impl Catalog for StyleType {
    type Class<'a> = ContainerType;

    fn default<'a>() -> Self::Class<'a> {
        Self::Class::default()
    }

    fn style(&self, class: &Self::Class<'_>) -> Style {
        let base = class.appearance(self);
        if self.is_neon() {
            class.neon(self, base)
        } else {
            base
        }
    }
}
