use crate::gui::components::tab::get_pages_tabs;
use crate::gui::pages::initial_page::button_get_npcap;
use crate::gui::pages::overview_page::col_device;
use crate::gui::pages::types::running_page::RunningPage;
use crate::gui::sniffer::Sniffer;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::types::style_type::StyleType;
use crate::gui::types::message::Message;
use crate::gui::types::settings::Settings;
use crate::networking::capture_library;
use crate::networking::types::capture_context::{CaptureError, CaptureSource};
use crate::networking::types::data_representation::DataRepr;
use crate::translations::translations::{
    error_translation, no_addresses_translation, waiting_translation,
};
use crate::translations::translations_3::unsupported_link_type_translation;
use crate::translations::translations_4::reading_from_pcap_translation;
use crate::translations::translations_6::{
    invalid_ipfix_received_translation, make_sure_valid_ipfix_translation,
    waiting_ipfix_connections_translation,
};
use crate::utils::types::icon::Icon;
use iced::widget::{Column, Container, Space, Text};
use iced::{Alignment, Length};
use vensniffer_packet_parser::LinkType;

/// Shown in place of the pages about traffic until there is some, and when the capture failed. The
/// tabs stay, since the pages about this computer work anyway
#[allow(clippy::too_many_lines)]
pub fn waiting_page(
    sniffer: &Sniffer,
    page: RunningPage,
) -> Option<Container<'_, Message, StyleType>> {
    let Settings { language, .. } = sniffer.conf.settings;

    let dots = &sniffer.dots_pulse.0;
    let cs = &sniffer.capture_source;

    let capture_error = sniffer.capture_error.as_ref();
    let tot_packets = sniffer
        .info_traffic
        .tot_data_info
        .tot_data(DataRepr::packets(false));

    if tot_packets > 0 {
        return None;
    }

    let link_type = cs.get_link_type();
    let (icon_text, nothing_to_see_text) = if let Some(CaptureError::Fatal(error)) = capture_error {
        (
            Icon::Error.to_text().size(60),
            format!("{}\n\n{error}", error_translation(language)),
        )
    } else if matches!(capture_error, Some(CaptureError::IpfixUndecodable)) {
        (
            Icon::Warning.to_text().size(60),
            format!(
                "{}\n\n{}",
                invalid_ipfix_received_translation(language),
                make_sure_valid_ipfix_translation(language)
            ),
        )
    } else if matches!(cs, CaptureSource::Ipfix(_)) {
        (
            Icon::get_hourglass(dots.len()).size(60),
            format!(
                "{}\n\n{}",
                waiting_ipfix_connections_translation(language),
                make_sure_valid_ipfix_translation(language)
            ),
        )
    } else if !link_type.is_some_and(LinkType::is_supported) {
        (
            Icon::Forbidden.to_text().size(60),
            unsupported_link_type_translation(language).to_string(),
        )
    } else if matches!(cs, CaptureSource::File(_)) {
        (
            Icon::File.to_text().size(60),
            reading_from_pcap_translation(language).to_string(),
        )
    } else if cs.get_addresses().is_empty() {
        (
            Icon::Warning.to_text().size(60),
            no_addresses_translation(language).to_string(),
        )
    } else {
        (
            Icon::get_hourglass(dots.len()).size(60),
            waiting_translation(language).to_string(),
        )
    };

    let nothing_to_see_col = Column::new()
        .align_x(Alignment::Center)
        .push(icon_text)
        .push(Space::new().height(25))
        .push(Text::new(nothing_to_see_text).align_x(Alignment::Center))
        .push((!capture_library::is_ready()).then(|| {
            Column::new()
                .push(Space::new().height(20))
                .push(button_get_npcap())
        }))
        .push(Text::new(dots).size(50));

    let body = Column::new()
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10)
        .align_x(Alignment::Center)
        .push(Space::new().height(Length::Fill))
        .push((!cs.label().is_empty()).then(|| {
            Container::new(
                col_device(
                    language,
                    cs,
                    &sniffer.conf.filters,
                    &sniffer.combobox_data_states.data.exporters.0,
                    sniffer.conf.export_pcap.full_path(),
                )
                .height(Length::Shrink),
            )
            .padding([15, 30])
            .class(ContainerType::BorderedRound)
        }))
        .push(Space::new().height(20))
        .push(
            Container::new(nothing_to_see_col)
                .align_x(Alignment::Center)
                .width(Length::Fill)
                .padding(15)
                .class(ContainerType::BorderedRound),
        )
        .push(Space::new().height(Length::FillPortion(2)));
    Some(Container::new(
        Column::new()
            .height(Length::Fill)
            .push(get_pages_tabs(page, sniffer))
            .push(body),
    ))
}
