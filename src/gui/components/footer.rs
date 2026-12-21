//! GUI bottom footer

use crate::gui::styles::container::ContainerType;
use crate::gui::styles::style_constants::{FONT_SIZE_FOOTER, FONT_SIZE_TITLE};
use crate::gui::styles::text::TextType;
use crate::gui::styles::types::gradient_type::GradientType;
use crate::gui::styles::types::style_type::StyleType;
use crate::gui::types::message::Message;
use crate::utils::formatted_strings::APP_VERSION;
use crate::{APP_AUTHOR, VENSNIFFER_TITLECASE};
use iced::widget::{Column, Container, Row, Text};
use iced::{Alignment, Length};

pub fn footer<'a>(
    thumbnail: bool,
    color_gradient: GradientType,
    dots_pulse: &(String, u8),
    expanded_view: bool,
) -> Option<Container<'a, Message, StyleType>> {
    if thumbnail || expanded_view {
        return None;
    }

    let release_details_row = get_release_details(expanded_view);

    let pulse = match dots_pulse.1 {
        1 => "◆",
        2 => "◈",
        _ => "◇",
    };

    let footer_row = Row::new()
        .spacing(10)
        .padding([0, 20])
        .align_y(Alignment::Center)
        .push(release_details_row)
        .push(
            Column::new()
                .width(Length::Fill)
                .align_x(Alignment::End)
                .push(
                    Row::new()
                        .height(Length::Fill)
                        .spacing(6)
                        .align_y(Alignment::Center)
                        .push(
                            Text::new(pulse)
                                .size(FONT_SIZE_FOOTER)
                                .class(TextType::Outgoing),
                        )
                        .push(Text::new("Crafted by").size(FONT_SIZE_FOOTER))
                        .push(
                            Text::new(APP_AUTHOR)
                                .size(FONT_SIZE_FOOTER)
                                .class(TextType::Title),
                        ),
                ),
        );

    Some(
        Container::new(footer_row)
            .height(45)
            .align_y(Alignment::Center)
            .class(ContainerType::Gradient(color_gradient)),
    )
}

pub(super) fn get_release_details<'a>(expanded_view: bool) -> Row<'a, Message, StyleType> {
    let mut ret_val = Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .height(Length::Fill)
        .width(if expanded_view {
            Length::Shrink
        } else {
            Length::Fill
        });

    if expanded_view {
        ret_val = ret_val.push(
            Text::new("◢◤")
                .align_y(Alignment::Center)
                .size(FONT_SIZE_TITLE)
                .class(TextType::Outgoing),
        );
        ret_val = ret_val.push(Text::new(VENSNIFFER_TITLECASE).size(FONT_SIZE_TITLE));
    } else {
        ret_val = ret_val
            .push(
                Text::new(VENSNIFFER_TITLECASE)
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Title),
            )
            .push(Text::new(format!("v{APP_VERSION}")).size(FONT_SIZE_FOOTER));
    }

    ret_val
}
