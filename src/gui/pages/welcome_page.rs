use crate::StyleType;
use crate::gui::styles::text::TextType;
use crate::gui::types::message::Message;
use iced::alignment::{Horizontal, Vertical};
use iced::widget::{Column, Container, Space, Text};
use iced::{Alignment, Length};

pub fn welcome_page<'a>(x: u8, thumbnail: bool) -> Container<'a, Message, StyleType> {
    // VenSniffer splash: the neon mark fades in, then the name types itself out
    let icon = Text::new(match x {
        0..=3 | 20.. => "",
        4..=19 => "◢◤◥◣",
    });

    let full = crate::VENSNIFFER_TITLECASE;
    let shown = usize::from(x.saturating_sub(3)).min(full.len());
    let text = Text::new(match x {
        0..=3 | 20.. => "",
        _ => &full[..shown],
    });

    let byline = Text::new(match x {
        14..=19 => format!("by {}", crate::APP_AUTHOR),
        _ => String::new(),
    });

    let text_type = match x {
        0..=3 | 20.. => TextType::Welcome(0.0),
        4..=11 => TextType::Welcome(f32::from(x - 3) / 8.0),
        12..=19 => TextType::Welcome(1.0),
    };

    let icon_size = if thumbnail { 50 } else { 110 };
    let text_size = if thumbnail { 40 } else { 75 };
    let byline_size = if thumbnail { 14 } else { 22 };

    let body = Column::new()
        .align_x(Alignment::Center)
        .push(Space::new().height(Length::Fill))
        .push(icon.size(icon_size).line_height(0.9).class(text_type))
        .push(text.size(text_size).class(text_type))
        .push(byline.size(byline_size).class(TextType::Title))
        .push(Space::new().height(Length::FillPortion(2)));

    Container::new(body)
        .height(Length::Fill)
        .width(Length::Fill)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center)
}
