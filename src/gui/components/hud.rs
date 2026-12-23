//! `VenSniffer` live telemetry strip, shown under the header while a capture is running

use iced::widget::tooltip::Position;
use iced::widget::{Container, Row, Slider, Text, Tooltip};
use iced::{Alignment, Length};

use crate::StyleType;
use crate::gui::sniffer::Sniffer;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::style_constants::FONT_SIZE_FOOTER;
use crate::gui::styles::style_constants::TOOLTIP_DELAY;
use crate::gui::styles::text::TextType;
use crate::gui::types::message::Message;
use crate::networking::types::capture_context::{CaptureError, CaptureSource};
use crate::networking::types::data_representation::DataRepr;
use crate::utils::refresh_rate::{MAX_REFRESH_MS, MIN_REFRESH_MS, REFRESH_STEP_MS};

/// Formats a number of seconds as `HH:MM:SS`
pub fn format_uptime(secs: u32) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// Compact count that never grows past five characters: `9999`, `16.1k`, `512k`, `3.4M`
pub fn compact_count(n: u128) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    // tiers switch on the rounded value, so 99 999 becomes "100k", never "100.0k"
    if n < 10_000 {
        n.to_string()
    } else if n < 99_950 {
        format!("{:.1}k", f / 1e3)
    } else if n < 999_500 {
        format!("{:.0}k", f / 1e3)
    } else if n < 9_950_000 {
        format!("{:.1}M", f / 1e6)
    } else {
        format!("{:.0}M", f / 1e6)
    }
}

/// A labelled readout. With `chars`, the value gets a fixed width (monospace font) so the
/// strip does not change width, and wrap onto a second line, as the numbers grow
fn chip(
    label: &str,
    value: String,
    value_type: TextType,
    chars: Option<u16>,
) -> Container<'_, Message, StyleType> {
    let mut value = Text::new(value)
        .size(FONT_SIZE_FOOTER)
        .class(value_type)
        .wrapping(iced::widget::text::Wrapping::None);
    if let Some(chars) = chars {
        value = value.width(f32::from(chars) * FONT_SIZE_FOOTER * 0.5 + 2.0);
    }
    Container::new(
        Row::new()
            .spacing(5)
            .align_y(Alignment::Center)
            .push(
                Text::new(label)
                    .size(FONT_SIZE_FOOTER - 1.0)
                    .class(TextType::Dimmed),
            )
            .push(value),
    )
    .padding([3, 5])
    .class(ContainerType::Hud)
}

/// Human readable refresh interval, e.g. `200 ms · 5/s`
pub fn format_refresh(ms: u32) -> String {
    let per_sec = 1000.0 / f64::from(ms.max(1));
    if per_sec.fract() == 0.0 {
        format!("{ms} ms · {per_sec:.0}/s")
    } else {
        format!("{ms} ms · {per_sec:.1}/s")
    }
}

/// The two independently refreshed areas of the overview
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTarget {
    /// Traffic chart, left overview box and telemetry strip
    Graph,
    /// Network host, service and program columns
    Tables,
}

impl RefreshTarget {
    pub fn label(self) -> &'static str {
        match self {
            RefreshTarget::Graph => "GRAPH",
            RefreshTarget::Tables => "TABLES",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            RefreshTarget::Graph => "traffic chart and overview box",
            RefreshTarget::Tables => "network host, service and program columns",
        }
    }

    pub fn current_ms(self, sniffer: &Sniffer) -> u32 {
        match self {
            RefreshTarget::Graph => sniffer.conf.settings.refresh_ms,
            RefreshTarget::Tables => sniffer.conf.settings.tables_refresh_ms,
        }
    }

    fn message(self, ms: u32) -> Message {
        match self {
            RefreshTarget::Graph => Message::ChangeRefreshRate(ms),
            RefreshTarget::Tables => Message::ChangeTablesRefreshRate(ms),
        }
    }
}

/// Slider controlling a refresh interval: dragging right makes updates faster
pub fn refresh_slider<'a>(
    target: RefreshTarget,
    refresh_ms: u32,
    width: f32,
) -> Slider<'a, u32, Message, StyleType> {
    // the slider value is mirrored so that right = faster (shorter interval)
    let mirror = MAX_REFRESH_MS + MIN_REFRESH_MS;
    Slider::new(
        MIN_REFRESH_MS..=MAX_REFRESH_MS,
        mirror - refresh_ms.clamp(MIN_REFRESH_MS, MAX_REFRESH_MS),
        move |v| target.message(mirror - v),
    )
    .step(REFRESH_STEP_MS)
    .width(width)
}

/// Compact refresh-rate slider shown in the live strip
fn refresh_control<'a>(target: RefreshTarget, refresh_ms: u32) -> Tooltip<'a, Message, StyleType> {
    Tooltip::new(
        Container::new(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(
                    Text::new(target.label())
                        .size(FONT_SIZE_FOOTER - 1.0)
                        .class(TextType::Dimmed),
                )
                .push(refresh_slider(target, refresh_ms, 60.0))
                .push(
                    Text::new(format!("{refresh_ms} ms"))
                        .size(FONT_SIZE_FOOTER)
                        .wrapping(iced::widget::text::Wrapping::None)
                        .width(FONT_SIZE_FOOTER * 0.5 * 7.0 + 2.0),
                ),
        )
        .padding([3, 5])
        .class(ContainerType::Hud),
        Text::new(format!(
            "Refresh rate of the {}: {}  (drag right for faster updates)",
            target.description(),
            format_refresh(refresh_ms)
        ))
        .size(FONT_SIZE_FOOTER),
        Position::Bottom,
    )
    .gap(5)
    .class(ContainerType::Tooltip)
    .delay(TOOLTIP_DELAY)
}

/// Rate, volume and count readouts of the live strip
fn traffic_chips<'a>(
    row: Row<'a, Message, StyleType>,
    sniffer: &Sniffer,
) -> Row<'a, Message, StyleType> {
    let info = &sniffer.overview_view;
    let tot = info.tot_data_info;
    let bytes = DataRepr::bytes(false);
    let bytes_s = DataRepr::bytes(true);
    let packets = DataRepr::packets(false);
    // same sliding 1-second average as the chart, so the readouts match the curve
    let (in_rate, out_rate) = sniffer.traffic_chart.current_byte_rates();
    row.push(chip(
        "▼ IN",
        bytes_s.formatted_string(in_rate),
        TextType::Incoming,
        Some(9),
    ))
    .push(chip(
        "▲ OUT",
        bytes_s.formatted_string(out_rate),
        TextType::Outgoing,
        Some(9),
    ))
    .push(chip(
        "PKTS",
        compact_count(tot.tot_data(packets)),
        TextType::Standard,
        Some(5),
    ))
    .push(chip(
        "DATA",
        bytes.formatted_string(tot.tot_data(bytes)),
        TextType::Standard,
        Some(7),
    ))
    .push(chip(
        "CONN",
        compact_count(info.connections as u128),
        TextType::Standard,
        Some(5),
    ))
    .push(chip(
        "HOSTS",
        compact_count(info.hosts as u128),
        TextType::Standard,
        Some(5),
    ))
    .push(chip(
        "SVC",
        compact_count(info.services as u128),
        TextType::Standard,
        Some(4),
    ))
}

pub fn hud(sniffer: &Sniffer) -> Option<Container<'_, Message, StyleType>> {
    if sniffer.thumbnail || sniffer.running_page.is_none() || sniffer.welcome.is_some() {
        return None;
    }

    let info = &sniffer.overview_view;
    let tot = info.tot_data_info;
    let packets = DataRepr::packets(false);

    // the pages about this computer also work when the capture could not start
    let failed = matches!(sniffer.capture_error, Some(CaptureError::Fatal(_)));
    let (status, status_type) = if failed {
        ("○ NO CAPTURE", TextType::Danger)
    } else if sniffer.frozen {
        ("❚❚ PAUSED", TextType::Dimmed)
    } else {
        match sniffer.capture_source {
            CaptureSource::Device(_) => ("● LIVE", TextType::Outgoing),
            CaptureSource::File(_) => ("◉ PCAP", TextType::Incoming),
            CaptureSource::Ipfix(_) => ("◉ IPFIX", TextType::Incoming),
        }
    };

    let mut row = Row::new()
        .spacing(4)
        .align_y(Alignment::Center)
        .push(chip(
            "SRC",
            match sniffer.capture_source.label() {
                name if name.is_empty() => "none".to_string(),
                name => name,
            },
            TextType::Standard,
            None,
        ))
        .push(chip(
            "STATE",
            status.to_string(),
            status_type,
            Some(if failed { 12 } else { 9 }),
        ))
        .push(chip(
            "T+",
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            format_uptime(sniffer.traffic_chart.elapsed_secs as u32),
            TextType::Standard,
            Some(8),
        ))
        .push(refresh_control(
            RefreshTarget::Graph,
            sniffer.conf.settings.refresh_ms,
        ))
        .push(refresh_control(
            RefreshTarget::Tables,
            sniffer.conf.settings.tables_refresh_ms,
        ));
    row = traffic_chips(row, sniffer);

    if let Some(dropped) = info.dropped_packets {
        let dropped = dropped.total(packets, tot);
        row = row.push(chip(
            "DROP",
            compact_count(dropped),
            if dropped > 0 {
                TextType::Danger
            } else {
                TextType::Standard
            },
            Some(5),
        ));
    }

    Some(
        Container::new(row.wrap().vertical_spacing(6))
            .padding([6, 15])
            .width(Length::Fill)
            .align_y(Alignment::Center),
    )
}

#[cfg(test)]
mod tests {
    use super::{RefreshTarget, compact_count, format_refresh, format_uptime, refresh_slider};

    #[test]
    fn test_compact_count_stays_within_five_chars() {
        assert_eq!(compact_count(0), "0");
        assert_eq!(compact_count(9_999), "9999");
        assert_eq!(compact_count(16_079), "16.1k");
        assert_eq!(compact_count(99_949), "99.9k");
        assert_eq!(compact_count(512_345), "512k");
        assert_eq!(compact_count(3_400_000), "3.4M");
        assert_eq!(compact_count(99_999), "100k");
        assert_eq!(compact_count(999_999), "1.0M");
        for n in [
            0_u128,
            9,
            99_949,
            99_999,
            999_499,
            999_999,
            9_949_999,
            99_999_999,
            999_999_999,
        ] {
            assert!(
                compact_count(n).chars().count() <= 5,
                "{n}: {}",
                compact_count(n)
            );
        }
    }

    #[test]
    fn test_slider_accepts_out_of_range_intervals() {
        // a hand-edited configuration must not underflow the mirrored slider value
        for ms in [0, 7, 5000, u32::MAX] {
            let _ = refresh_slider(RefreshTarget::Graph, ms, 100.0);
        }
    }

    #[test]
    fn test_format_refresh() {
        assert_eq!(format_refresh(200), "200 ms · 5/s");
        assert_eq!(format_refresh(1000), "1000 ms · 1/s");
        assert_eq!(format_refresh(50), "50 ms · 20/s");
        assert_eq!(format_refresh(300), "300 ms · 3.3/s");
    }

    #[test]
    fn test_format_uptime() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(59), "00:00:59");
        assert_eq!(format_uptime(61), "00:01:01");
        assert_eq!(format_uptime(3600 + 23 * 60 + 5), "01:23:05");
        assert_eq!(format_uptime(100 * 3600), "100:00:00");
    }
}
