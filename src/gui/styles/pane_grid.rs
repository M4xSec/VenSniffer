//! Pane grid style: the draggable borders between panes

use iced::widget::pane_grid::{Catalog, Highlight, Line, Style};
use iced::{Background, Border, Color};

use crate::StyleType;

impl Catalog for StyleType {
    type Class<'a> = ();

    fn default<'a>() -> <Self as Catalog>::Class<'a> {}

    fn style(&self, (): &<Self as Catalog>::Class<'_>) -> Style {
        let colors = self.get_palette();
        Style {
            hovered_region: Highlight {
                background: Background::Color(Color::TRANSPARENT),
                border: Border::default(),
            },
            picked_split: Line {
                color: colors.outgoing,
                width: 2.0,
            },
            hovered_split: Line {
                color: colors.secondary,
                width: 2.0,
            },
        }
    }
}
