//! Panels of the overview dashboard: the link header, the traffic statistics above the
//! chart and the insight tiles (protocol mix, traffic scope, top countries, host security).

use crate::StyleType;
use crate::chart::types::traffic_chart::CHART_WINDOWS;
use crate::countries::country_utils::get_flag_tooltip;
use crate::countries::types::country::Country;
use crate::gui::pages::overview_page::get_bars;
use crate::gui::pages::types::running_page::RunningPage;
use crate::gui::sniffer::Sniffer;
use crate::gui::styles::button::ButtonType;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::rule::RuleType;
use crate::gui::styles::style_constants::{FONT_SIZE_BODY, FONT_SIZE_FOOTER, FONT_SIZE_TITLE};
use crate::gui::styles::text::TextType;
use crate::gui::types::live_view::{PROTOCOL_LABELS, SCOPE_LABELS};
use crate::gui::types::message::Message;
use crate::networking::types::adapter_info::AdapterInfo;
use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_info_host::DataInfoHost;
use crate::networking::types::data_representation::{DataRepr, DataUnit};
use crate::security::findings::{Severity, Verdict};
use crate::translations::translations::traffic_rate_translation;
use iced::widget::text::Wrapping;
use iced::widget::{Column, Container, Row, Space, Text, button, responsive};
use iced::{Alignment, Color, Element, Length};

/// Colours of the share bars, after the incoming and outgoing colours of the theme
const EXTRA_BAR_COLORS: [Color; 3] = [
    Color::from_rgb(0.13, 0.83, 0.93),
    Color::from_rgb(0.96, 0.62, 0.04),
    Color::from_rgb(0.20, 0.83, 0.60),
];

fn bar_colors(style: StyleType) -> [Color; 5] {
    let p = style.get_palette();
    [
        p.secondary,
        p.outgoing,
        EXTRA_BAR_COLORS[0],
        EXTRA_BAR_COLORS[1],
        EXTRA_BAR_COLORS[2],
    ]
}

/// "82.4%", "<0.1%"
pub fn percent_label(part: u128, total: u128) -> String {
    if total == 0 || part == 0 {
        return "0%".to_string();
    }
    #[allow(clippy::cast_precision_loss)]
    let pct = part as f64 * 100.0 / total as f64;
    if pct < 0.1 {
        "<0.1%".to_string()
    } else if pct >= 99.95 {
        "100%".to_string()
    } else {
        format!("{pct:.1}%")
    }
}

/// Horizontal bar split into coloured segments proportional to `parts`
fn stacked_bar<'a>(parts: &[(u128, Color)]) -> Row<'a, Message, StyleType> {
    let total: u128 = parts.iter().map(|(v, _)| v).sum();
    let mut row = Row::new().height(10).spacing(2);
    if total == 0 {
        return row.push(RuleType::Standard.horizontal(10).width(Length::Fill));
    }
    for (value, color) in parts.iter().filter(|(v, _)| *v > 0) {
        // every non-empty part stays visible
        #[allow(clippy::cast_possible_truncation)]
        let portion = ((value * 1000 / total) as u16).max(12);
        row = row.push(
            RuleType::Bar(*color)
                .horizontal(10)
                .width(Length::FillPortion(portion)),
        );
    }
    row
}

fn legend_line<'a>(
    color: Color,
    label: &str,
    value: u128,
    total: u128,
    data_repr: DataRepr,
) -> Row<'a, Message, StyleType> {
    let dim = value == 0;
    let class = if dim {
        TextType::Dimmed
    } else {
        TextType::Standard
    };
    Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .push(RuleType::Bar(color).horizontal(10).width(10))
        .push(
            Text::new(label.to_string())
                .size(FONT_SIZE_FOOTER)
                .class(class)
                .wrapping(Wrapping::None)
                .width(Length::Fill),
        )
        .push(
            Text::new(percent_label(value, total))
                .size(FONT_SIZE_FOOTER)
                .class(class)
                .align_x(Alignment::End)
                .wrapping(Wrapping::None)
                .width(50),
        )
        .push(
            Text::new(data_repr.formatted_string(value))
                .size(FONT_SIZE_FOOTER)
                .class(class)
                .align_x(Alignment::End)
                .wrapping(Wrapping::None)
                .width(78),
        )
}

fn tile_title(title: &str, hint: String) -> Row<'_, Message, StyleType> {
    Row::new()
        .align_y(Alignment::Center)
        .push(
            Text::new(title)
                .size(FONT_SIZE_BODY)
                .class(TextType::Title)
                .wrapping(Wrapping::None),
        )
        .push(Space::new().width(Length::Fill))
        .push(
            Text::new(hint)
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed)
                .wrapping(Wrapping::None),
        )
}

fn tile(content: Column<'_, Message, StyleType>) -> Container<'_, Message, StyleType> {
    Container::new(content.spacing(7))
        .padding([8, 12])
        .width(Length::FillPortion(1))
        .height(Length::Fill)
        .clip(true)
        .class(ContainerType::BorderedRound)
}

fn amount_hint(data_repr: DataRepr) -> String {
    if data_repr.per_second {
        "per second".to_string()
    } else {
        "since start".to_string()
    }
}

/// Bar plus one legend line per entry
fn share_tile<'a>(
    title: &'a str,
    data_repr: DataRepr,
    entries: &[(&str, DataInfo)],
    colors: &[Color],
    empty_text: &'a str,
) -> Container<'a, Message, StyleType> {
    let values: Vec<u128> = entries
        .iter()
        .map(|(_, info)| info.tot_data(data_repr))
        .collect();
    let total: u128 = values.iter().sum();
    let mut col = Column::new().push(tile_title(title, amount_hint(data_repr)));
    if total == 0 {
        return tile(
            col.push(stacked_bar(&[])).push(
                Text::new(empty_text)
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed),
            ),
        );
    }
    let parts: Vec<(u128, Color)> = values.iter().copied().zip(colors.iter().copied()).collect();
    col = col.push(stacked_bar(&parts));
    let mut legend = Column::new().spacing(3);
    for (((label, _), value), color) in entries.iter().zip(&values).zip(colors) {
        legend = legend.push(legend_line(*color, label, *value, total, data_repr));
    }
    tile(col.push(legend))
}

fn protocol_tile(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let insights = &sniffer.tables_view.insights;
    let entries: Vec<(&str, DataInfo)> = PROTOCOL_LABELS
        .iter()
        .copied()
        .zip(insights.protocols)
        .collect();
    share_tile(
        "Protocol mix",
        sniffer.conf.data_repr,
        &entries,
        &bar_colors(sniffer.conf.settings.style),
        "No traffic yet",
    )
}

fn scope_tile(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let insights = &sniffer.tables_view.insights;
    let entries: Vec<(&str, DataInfo)> =
        SCOPE_LABELS.iter().copied().zip(insights.scopes).collect();
    let c = bar_colors(sniffer.conf.settings.style);
    share_tile(
        "Where traffic goes",
        sniffer.conf.data_repr,
        &entries,
        &[c[1], c[0], c[3], c[2]],
        "No traffic yet",
    )
}

fn countries_tile(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let data_repr = sniffer.conf.data_repr;
    let language = sniffer.conf.settings.language;
    let countries = &sniffer.tables_view.insights.countries;
    let mut sorted: Vec<(&Country, &DataInfo)> = countries.iter().collect();
    sorted.sort_by(|a, b| {
        b.1.tot_data(data_repr)
            .cmp(&a.1.tot_data(data_repr))
            .then_with(|| a.0.to_string().cmp(&b.0.to_string()))
    });
    let hint = match countries.len() {
        0 => amount_hint(data_repr),
        1 => "1 country".to_string(),
        n => format!("{n} countries"),
    };
    let mut col = Column::new().push(tile_title("Top countries", hint));
    let Some((_, first)) = sorted.first() else {
        let text = if matches!(
            *sniffer.mmdb_readers.country,
            crate::mmdb::types::mmdb_reader::MmdbReader::Empty
        ) {
            "Country database not loaded"
        } else {
            "No internet hosts located yet"
        };
        return tile(
            col.push(
                Text::new(text)
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed),
            ),
        );
    };
    let first = **first;
    for (country, info) in sorted.into_iter().take(4) {
        let flag = get_flag_tooltip(*country, &DataInfoHost::default(), language, true, 1.0);
        col = col.push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(flag)
                .push(
                    Text::new(country.to_string())
                        .size(FONT_SIZE_FOOTER)
                        .width(28),
                )
                .push(
                    Container::new(get_bars(data_repr, &first, info))
                        .width(Length::Fill)
                        .align_y(Alignment::Center),
                )
                .push(
                    Text::new(data_repr.formatted_string(info.tot_data(data_repr)))
                        .size(FONT_SIZE_FOOTER)
                        .align_x(Alignment::End)
                        .width(92),
                ),
        );
    }
    tile(col.spacing(5))
}

fn security_tile(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let mon = &sniffer.security;
    let mut col = Column::new().push(tile_title(
        "Host security",
        if mon.snapshot.is_some() {
            "live scan every 2 s".to_string()
        } else {
            "scanning…".to_string()
        },
    ));
    let verdict = mon.verdict();
    col = col.push(
        Text::new(verdict.headline())
            .size(FONT_SIZE_FOOTER)
            .class(match verdict {
                Verdict::Clean => TextType::Title,
                Verdict::MinorAnomalies => TextType::Subtitle,
                Verdict::Suspicious | Verdict::LikelyCompromised => TextType::Danger,
            }),
    );
    let counts = mon.severity_counts();
    let mut chips = Row::new().spacing(5);
    for (severity, count) in Severity::ALL.iter().zip(counts).rev() {
        if *severity == Severity::Info || count == 0 {
            continue;
        }
        let class = if *severity >= Severity::High {
            TextType::Danger
        } else {
            TextType::Standard
        };
        chips = chips.push(
            Container::new(
                Text::new(format!("{} {count}", severity.label()))
                    .size(FONT_SIZE_FOOTER)
                    .class(class)
                    .wrapping(Wrapping::None),
            )
            .padding([1, 6])
            .class(ContainerType::Hud),
        );
    }
    col = col.push(chips);
    let open = |label: &'static str, page: RunningPage| {
        button(Text::new(label).size(FONT_SIZE_FOOTER))
            .padding([2, 9])
            .class(ButtonType::BorderedRound)
            .on_press(Message::ChangeRunningPage(page))
    };
    col = col.push(
        Row::new()
            .spacing(6)
            .push(open("Threats ▸", RunningPage::Threats))
            .push(open("Connections ▸", RunningPage::Connections))
            .push(open("Processes ▸", RunningPage::Processes))
            .wrap(),
    );
    if let Some((listening, public)) = mon.exposure() {
        col = col.push(
            Text::new(format!(
                "{listening} port(s) reachable from the network · {public} internet connection(s)"
            ))
            .size(FONT_SIZE_FOOTER)
            .class(TextType::Dimmed),
        );
    }
    tile(col)
}

/// The insight tiles shown between the chart and the columns
pub fn tiles_row(sniffer: &Sniffer) -> Row<'_, Message, StyleType> {
    Row::new()
        .height(170)
        .spacing(10)
        .push(protocol_tile(sniffer))
        .push(scope_tile(sniffer))
        .push(countries_tile(sniffer))
        .push(security_tile(sniffer))
}

fn rate_chip(
    label: &str,
    label_class: TextType,
    now: f32,
    avg: f32,
    peak: f32,
    unit: DataUnit,
    details: bool,
) -> Container<'_, Message, StyleType> {
    let repr = DataRepr {
        data_unit: unit,
        per_second: true,
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fmt = |v: f32| repr.formatted_string(v.max(0.0).round() as u128);
    Container::new(
        Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(
                Text::new(label)
                    .size(FONT_SIZE_FOOTER)
                    .class(label_class)
                    .wrapping(Wrapping::None),
            )
            .push(
                Text::new(fmt(now))
                    .size(FONT_SIZE_BODY)
                    .wrapping(Wrapping::None),
            )
            .push(details.then(|| {
                Text::new(format!("avg {} · peak {}", fmt(avg), fmt(peak)))
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed)
                    .wrapping(Wrapping::None)
            })),
    )
    .padding([3, 9])
    .class(ContainerType::Hud)
}

/// Title, live incoming / outgoing statistics and the window selector above the chart. The averages
/// and peaks are left out where they would push the selector out of sight
pub fn chart_header(sniffer: &Sniffer) -> Element<'_, Message, StyleType> {
    const DETAILS_FROM: f32 = 960.0;
    Container::new(responsive(|size| {
        chart_header_row(sniffer, size.width >= DETAILS_FROM).into()
    }))
    .height(46)
    .into()
}

fn chart_header_row(sniffer: &Sniffer, details: bool) -> Row<'_, Message, StyleType> {
    let title = traffic_rate_translation(sniffer.conf.settings.language);
    let chart = &sniffer.traffic_chart;
    let unit = sniffer.conf.data_repr.data_unit;
    let (now_in, now_out) = chart.current_rates(unit);
    let (peak_in, peak_out) = chart.session_peaks(unit);
    let tot = sniffer.overview_view.tot_data_info;
    let totals = DataRepr {
        data_unit: unit,
        per_second: false,
    };
    #[allow(clippy::cast_precision_loss)]
    let avg = |amount: u128| {
        if chart.elapsed_secs > 0.0 {
            amount as f32 / chart.elapsed_secs
        } else {
            0.0
        }
    };
    let mut row = Row::new()
        .spacing(10)
        .padding([8, 14])
        .align_y(Alignment::Center)
        .push(
            title
                .size(FONT_SIZE_TITLE)
                .class(TextType::Title)
                .wrapping(Wrapping::None),
        )
        .push(Space::new().width(6))
        .push(rate_chip(
            "▼ IN",
            TextType::Incoming,
            now_in,
            avg(tot.incoming_data(totals)),
            peak_in,
            unit,
            details,
        ))
        .push(rate_chip(
            "▲ OUT",
            TextType::Outgoing,
            now_out,
            avg(tot.outgoing_data(totals)),
            peak_out,
            unit,
            details,
        ))
        .push(Space::new().width(Length::Fill));
    if chart.is_live_capture {
        for secs in CHART_WINDOWS {
            let label = if secs < 60 {
                format!("{secs} s")
            } else {
                format!("{} min", secs / 60)
            };
            row = row.push(
                button(
                    Text::new(label)
                        .size(FONT_SIZE_FOOTER)
                        .wrapping(Wrapping::None),
                )
                .padding([2, 9])
                .class(if chart.window_secs == secs {
                    ButtonType::BorderedRoundSelected
                } else {
                    ButtonType::BorderedRound
                })
                .on_press(Message::ChartWindow(secs)),
            );
        }
    }
    row
}

/// Kind badge, name, link state and hardware details of a capture device
pub fn link_header<'a>(name: &'a str, info: &AdapterInfo) -> Column<'a, Message, StyleType> {
    let state: Element<'a, Message, StyleType> = match info.is_up() {
        Some(up) => {
            let mut text = if up { "● UP" } else { "● DOWN" }.to_string();
            if let Some(speed) = info.speed_label() {
                text.push_str(" · ");
                text.push_str(&speed);
            }
            Text::new(text)
                .size(FONT_SIZE_FOOTER)
                .class(if up {
                    TextType::Outgoing
                } else {
                    TextType::Danger
                })
                .wrapping(Wrapping::None)
                .into()
        }
        None => Space::new().into(),
    };
    let mut details: Vec<String> = Vec::new();
    if let Some(mac) = &info.mac {
        details.push(format!("MAC {mac}"));
    }
    if let Some(mtu) = info.mtu {
        details.push(format!("MTU {mtu}"));
    }
    Column::new()
        .spacing(4)
        .push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(kind_badge(info))
                .push(
                    Text::new(name)
                        .size(FONT_SIZE_BODY)
                        .class(TextType::Title)
                        .wrapping(Wrapping::None),
                )
                .push(Space::new().width(Length::Fill))
                .push(state),
        )
        .push(
            Text::new(info.kind.explanation())
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed),
        )
        .push((!details.is_empty()).then(|| {
            Text::new(details.join(" · "))
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed)
                .wrapping(Wrapping::None)
        }))
}

pub fn kind_badge<'a>(info: &AdapterInfo) -> Container<'a, Message, StyleType> {
    Container::new(
        Text::new(info.kind.label())
            .size(FONT_SIZE_FOOTER)
            .class(TextType::Subtitle)
            .wrapping(Wrapping::None),
    )
    .padding([1, 7])
    .class(ContainerType::Hud)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_percent_labels() {
        assert_eq!(percent_label(0, 0), "0%");
        assert_eq!(percent_label(824, 1000), "82.4%");
        assert_eq!(percent_label(1, 100_000), "<0.1%");
        assert_eq!(percent_label(99_999, 100_000), "100%");
        assert_eq!(percent_label(5, 10), "50.0%");
    }
}
