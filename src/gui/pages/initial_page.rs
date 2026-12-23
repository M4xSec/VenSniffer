//! Module defining the initial page of the application.
//!
//! It contains elements to select network adapter and traffic filters.

use crate::chart::types::preview_chart::PreviewChart;
use crate::gui::components::button::button_open_file;
use crate::gui::pages::dashboard;
use crate::gui::sniffer::Sniffer;
use crate::gui::styles::button::ButtonType;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::scrollbar::ScrollbarType;
use crate::gui::styles::style_constants::{FONT_SIZE_FOOTER, FONT_SIZE_SUBTITLE, FONT_SIZE_TITLE};
use crate::gui::styles::text::TextType;
use crate::gui::styles::types::gradient_type::GradientType;
use crate::gui::types::export_pcap::ExportPcap;
use crate::gui::types::filters::Filters;
use crate::gui::types::ipfix_socket::{DEFAULT_IPFIX_ADDR, DEFAULT_IPFIX_PORT, MyIpfixSocket};
use crate::gui::types::message::Message;
use crate::gui::types::settings::Settings;
use crate::networking::capture_library;
use crate::networking::types::adapter_info::AdapterInfo;
use crate::networking::types::capture_context::{CaptureSource, CaptureSourcePicklist};
use crate::networking::types::my_device::MyDevice;
use crate::security::findings::{Severity, Verdict};
use crate::security::monitor::SecurityMessage;
use crate::translations::translations::{address_translation, network_adapter_translation};
use crate::translations::translations_3::{
    directory_translation, export_capture_translation, file_name_translation, port_translation,
};
use crate::translations::translations_4::capture_file_translation;
use crate::translations::translations_5::{filter_traffic_translation, traffic_source_translation};
use crate::translations::translations_6::ipfix_collector_translation;
use crate::utils::formatted_strings::get_path_termination_string;
use crate::utils::system_info::uptime_label;
use crate::utils::types::file_info::FileInfo;
use crate::utils::types::icon::Icon;
use crate::{Language, StyleType};
use iced::Length::FillPortion;
use iced::widget::scrollable::Direction;
use iced::widget::text::Wrapping;
use iced::widget::{
    Button, Checkbox, Column, Container, PickList, Row, Scrollable, Space, Text, TextInput, button,
    center, row,
};
use iced::widget::{Tooltip, tooltip};
use iced::{Alignment, Length, Padding, alignment};
use pcap::Address;
use vensniffer_packet_parser::LinkType;

/// Ready-made capture filters: label, BPF expression, explanation
pub const FILTER_PRESETS: [(&str, &str, &str); 6] = [
    ("All traffic", "", "no filter"),
    (
        "Web",
        "tcp port 80 or tcp port 443 or udp port 443",
        "HTTP, HTTPS and QUIC",
    ),
    (
        "DNS",
        "port 53 or port 853 or port 5353",
        "DNS, DNS over TLS and mDNS",
    ),
    (
        "Remote access",
        "tcp port 22 or tcp port 3389 or tcp port 5900",
        "SSH, RDP and VNC",
    ),
    ("ICMP / ping", "icmp or icmp6", "ping and network errors"),
    (
        "Internet only",
        "not (ip and (src net 10.0.0.0/8 or src net 172.16.0.0/12 or src net 192.168.0.0/16 or src net 169.254.0.0/16) and (dst net 10.0.0.0/8 or dst net 172.16.0.0/12 or dst net 192.168.0.0/16 or dst net 169.254.0.0/16)) and not arp and not dst net 224.0.0.0/4 and not dst host 255.255.255.255 and not dst net ff00::/8",
        "skips LAN-to-LAN IPv4, ARP, multicast and broadcast",
    ),
];

/// Computes the body of gui initial page
pub fn initial_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let Settings {
        language,
        color_gradient,
        ..
    } = sniffer.conf.settings;

    let col_data_source = get_col_data_source(sniffer, language);

    let mut console = Column::new()
        .width(Length::Fill)
        .padding(Padding::new(10.0).top(18))
        .spacing(10)
        .push(
            Text::new("Launch console")
                .class(TextType::Title)
                .size(FONT_SIZE_TITLE),
        )
        .push(selected_source_panel(sniffer));
    if sniffer.conf.capture_source_picklist.supports_filters() {
        console = console.push(get_filters_group(&sniffer.conf.filters, language));
    }
    console = console
        .push(get_export_pcap_group_maybe(
            sniffer.conf.capture_source_picklist,
            &sniffer.conf.export_pcap,
            language,
        ))
        .push(preflight_panel(sniffer))
        .push(Space::new().height(Length::Fill))
        .push(button_start(sniffer, color_gradient));

    let body = Row::new()
        .padding(Padding::ZERO.bottom(10))
        .push(col_data_source)
        .push(Space::new().width(10))
        .push(
            Scrollable::with_direction(console, Direction::Vertical(ScrollbarType::properties()))
                .width(FillPortion(2)),
        );

    Container::new(body).height(Length::Fill)
}

/// What will be captured: the selected adapter, file or collector
fn selected_source_panel(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let mut col = Column::new().spacing(6).push(
        Text::new("Selected source")
            .size(FONT_SIZE_FOOTER)
            .class(TextType::Dimmed),
    );
    match &sniffer.capture_source {
        CaptureSource::Device(device)
            if sniffer.conf.capture_source_picklist == CaptureSourcePicklist::Device =>
        {
            let name = device.get_name();
            match sniffer.adapters.get(name) {
                Some(info) => col = col.push(dashboard::link_header(device.label(), info)),
                None if name.is_empty() => {
                    col = col.push(Text::new("none").size(FONT_SIZE_SUBTITLE));
                }
                None => {
                    col = col.push(Text::new(device.label()).size(FONT_SIZE_SUBTITLE));
                }
            }
            col = col.push(get_addresses_row(
                device.get_link_type(),
                device.get_addresses(),
            ));
            if let Some((_, chart)) = sniffer
                .preview_charts
                .iter()
                .find(|(d, _)| d.get_name() == name)
            {
                col = col.push(
                    Text::new(format!(
                        "{} packets/s now · {} packets in the last 30 s",
                        rate_text(chart.last_packets),
                        rate_text(chart.tot_packets)
                    ))
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Subtitle),
                );
            }
        }
        CaptureSource::File(_) => {
            col = col
                .push(Text::new(sniffer.capture_source.get_name()).size(FONT_SIZE_SUBTITLE))
                .push(
                    Text::new("packets are read from the file as fast as possible")
                        .size(FONT_SIZE_FOOTER)
                        .class(TextType::Dimmed),
                );
        }
        CaptureSource::Ipfix(_) => {
            col = col
                .push(Text::new(sniffer.capture_source.get_name()).size(FONT_SIZE_SUBTITLE))
                .push(
                    Text::new("flows are received from IPFIX exporters on this address")
                        .size(FONT_SIZE_FOOTER)
                        .class(TextType::Dimmed),
                );
        }
        CaptureSource::Device(_) => {
            col = col.push(
                Text::new("Pick a source on the left")
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed),
            );
        }
    }
    Container::new(col)
        .padding(14)
        .width(Length::Fill)
        .class(ContainerType::BorderedRound)
}

fn rate_text(packets: f32) -> String {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    crate::gui::components::hud::compact_count(packets.max(0.0).round() as u128)
}

/// Facts that decide whether the capture will work and what it will see
fn preflight_panel(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let info = &sniffer.system_info;
    let line = |label: &'static str, value: String, class: TextType| {
        Row::new()
            .spacing(10)
            .push(
                Text::new(label)
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed)
                    .width(150),
            )
            .push(
                Text::new(value)
                    .size(FONT_SIZE_FOOTER)
                    .class(class)
                    .width(Length::Fill),
            )
    };
    let unknown = || "unknown".to_string();
    let machine = match (&info.hostname, &info.os) {
        (Some(h), Some(os)) => format!("{h} · {os}"),
        (Some(h), None) => h.clone(),
        (None, Some(os)) => os.clone(),
        (None, None) => unknown(),
    };
    let kernel = match (&info.kernel, info.uptime_secs) {
        (Some(k), Some(up)) => format!("{k} · up {}", uptime_label(up)),
        (Some(k), None) => k.clone(),
        (None, Some(up)) => format!("up {}", uptime_label(up)),
        (None, None) => unknown(),
    };
    let route = info.gateway.as_ref().map_or_else(
        || "none (no IPv4 default route)".to_string(),
        |(gw, iface)| format!("{gw} via {iface}"),
    );
    let dns = if info.dns.is_empty() {
        unknown()
    } else if info.dns_via_local_resolver {
        format!("{} (through the local resolver)", info.dns.join(", "))
    } else {
        info.dns.join(", ")
    };
    let mon = &sniffer.security;
    let security = if mon.snapshot.is_none() {
        ("first scan running…".to_string(), TextType::Dimmed)
    } else {
        let counts = mon.severity_counts();
        let parts: Vec<String> = Severity::ALL
            .iter()
            .zip(counts)
            .rev()
            .filter(|(s, c)| *c > 0 && **s != Severity::Info)
            .map(|(s, c)| format!("{c} {}", s.label().to_lowercase()))
            .collect();
        let verdict = mon.verdict();
        let class = match verdict {
            Verdict::Suspicious | Verdict::LikelyCompromised => TextType::Danger,
            Verdict::MinorAnomalies => TextType::Subtitle,
            Verdict::Clean => TextType::Title,
        };
        let mut text = verdict.headline().to_string();
        if !parts.is_empty() {
            text = format!("{text} ({})", parts.join(", "));
        }
        (text, class)
    };
    let col = Column::new()
        .spacing(6)
        .push(
            Text::new("Pre-flight check")
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed),
        )
        .push(line(
            "Capture access",
            info.capture.label().to_string(),
            if info.capture.is_ok() {
                TextType::Outgoing
            } else {
                TextType::Danger
            },
        ))
        .push(line("This machine", machine, TextType::Standard))
        .push(line(
            if cfg!(windows) { "Version" } else { "Kernel" },
            kernel,
            TextType::Standard,
        ))
        .push(line("Default route", route, TextType::Standard))
        .push(line("DNS servers", dns, TextType::Standard))
        .push(line("Host security", security.0, security.1));
    Container::new(col)
        .padding(14)
        .width(Length::Fill)
        .class(ContainerType::BorderedRound)
}

fn button_start(sniffer: &Sniffer, color_gradient: GradientType) -> Button<'_, Message, StyleType> {
    let ready = sniffer.is_capture_source_consistent();
    let label = match (
        &sniffer.capture_source,
        sniffer.conf.capture_source_picklist,
    ) {
        _ if !ready => "Select a source to start".to_string(),
        (_, CaptureSourcePicklist::Device) if !capture_library::is_ready() => {
            "▶   Open without packet capture".to_string()
        }
        (CaptureSource::Device(d), CaptureSourcePicklist::Device) => {
            format!("▶   Start capture on {}", d.label())
        }
        (CaptureSource::File(_), _) => "▶   Analyze capture file".to_string(),
        (CaptureSource::Ipfix(_), _) => "▶   Start IPFIX collector".to_string(),
        _ => "▶   Start".to_string(),
    };
    button(
        Text::new(label)
            .size(FONT_SIZE_TITLE)
            .width(Length::Fill)
            .align_x(alignment::Alignment::Center)
            .align_y(alignment::Alignment::Center),
    )
    .padding(18)
    .width(Length::Fill)
    .class(ButtonType::Gradient(color_gradient))
    .on_press_maybe(ready.then_some(Message::Start))
}

fn get_col_data_source(sniffer: &Sniffer, language: Language) -> Column<'_, Message, StyleType> {
    let current_option = match sniffer.conf.capture_source_picklist {
        CaptureSourcePicklist::Device => network_adapter_translation(language),
        CaptureSourcePicklist::File => capture_file_translation(language),
        CaptureSourcePicklist::Ipfix => ipfix_collector_translation(language),
    };
    let picklist = PickList::new(
        [
            network_adapter_translation(language),
            capture_file_translation(language),
            ipfix_collector_translation(language),
        ],
        Some(current_option),
        move |option| {
            if option == network_adapter_translation(language) {
                Message::SetCaptureSource(CaptureSourcePicklist::Device)
            } else if option == capture_file_translation(language) {
                Message::SetCaptureSource(CaptureSourcePicklist::File)
            } else {
                Message::SetCaptureSource(CaptureSourcePicklist::Ipfix)
            }
        },
    )
    .padding([2, 7]);

    let summary = (sniffer.conf.capture_source_picklist == CaptureSourcePicklist::Device
        && !sniffer.preview_charts.is_empty())
    .then(|| {
        let active = sniffer
            .preview_charts
            .iter()
            .filter(|(_, c)| c.tot_packets > 0.0)
            .count();
        Text::new(format!(
            "{} sources · {active} with traffic in the last 30 s",
            sniffer.preview_charts.len()
        ))
        .size(FONT_SIZE_FOOTER)
        .class(TextType::Dimmed)
    });
    let mut col = Column::new()
        .padding(Padding::new(10.0).top(18).bottom(0))
        .spacing(14)
        .height(Length::Fill)
        .width(FillPortion(3))
        .push(
            Row::new()
                .spacing(12)
                .align_y(Alignment::Center)
                .push(
                    Text::new(traffic_source_translation(language))
                        .class(TextType::Title)
                        .size(FONT_SIZE_TITLE),
                )
                .push(picklist)
                .push(Space::new().width(Length::Fill))
                .push(summary),
        );

    match &sniffer.conf.capture_source_picklist {
        CaptureSourcePicklist::Device => {
            col = col.push(get_col_adapter(sniffer));
        }
        CaptureSourcePicklist::File => {
            col = col.push(get_col_import_pcap(
                language,
                &sniffer.capture_source,
                &sniffer.conf.import_pcap_path,
            ));
        }
        CaptureSourcePicklist::Ipfix => {
            col = col.push(get_col_ipfix_collector(
                language,
                &sniffer.conf.ipfix_socket,
            ));
        }
    }

    col
}

fn get_col_adapter(sniffer: &Sniffer) -> Column<'_, Message, StyleType> {
    if !capture_library::is_ready() {
        return missing_library().height(Length::Fill);
    }
    if sniffer.preview_charts.is_empty() {
        return Column::new().height(Length::Fill).push(center(
            Icon::get_hourglass(sniffer.dots_pulse.0.len()).size(60),
        ));
    }
    let selected = match &sniffer.capture_source {
        CaptureSource::Device(device) => Some(device.get_name().as_str()),
        _ => None,
    };
    let carries_ip = |dev: &MyDevice| {
        sniffer
            .adapters
            .get(dev.get_name())
            .is_none_or(|i| i.kind.carries_ip())
    };
    // network adapters first (busiest first), then sources that are not IP traffic
    let (network, other): (Vec<_>, Vec<_>) = sniffer
        .preview_charts
        .iter()
        .partition(|(d, _)| carries_ip(d));
    // "any" sums every interface, so it is never the busiest adapter
    let busiest = network
        .iter()
        .find(|(d, c)| c.tot_packets > 0.0 && d.get_name() != "any")
        .map(|(d, _)| d.get_name().as_str());

    let mut content = Column::new()
        .padding(Padding::ZERO.right(13).bottom(10))
        .spacing(12)
        .push(adapter_grid(sniffer, &network, selected, busiest));
    if !other.is_empty() {
        content = content
            .push(
                Text::new("Other capture sources (not IP traffic)")
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Dimmed),
            )
            .push(adapter_grid(sniffer, &other, selected, busiest));
    }
    Column::new()
        .height(Length::Fill)
        .push(Scrollable::with_direction(
            content,
            Direction::Vertical(ScrollbarType::properties()),
        ))
}

/// Adapter cards, two per row
fn adapter_grid<'a>(
    sniffer: &'a Sniffer,
    devices: &[&'a (MyDevice, PreviewChart)],
    selected: Option<&str>,
    busiest: Option<&str>,
) -> Column<'a, Message, StyleType> {
    let mut col = Column::new().spacing(10);
    for pair in devices.chunks(2) {
        let mut row = Row::new().spacing(10);
        for (dev, chart) in pair.iter().map(|p| (&p.0, &p.1)) {
            let name = dev.get_name().as_str();
            row = row.push(adapter_card(
                sniffer,
                dev,
                chart,
                selected == Some(name),
                busiest == Some(name),
            ));
        }
        if pair.len() == 1 {
            row = row.push(Space::new().width(FillPortion(1)));
        }
        col = col.push(row);
    }
    col
}

/// One adapter: kind, name, link state, addresses and its last 30 seconds of packets
#[allow(clippy::too_many_lines)]
fn adapter_card<'a>(
    sniffer: &'a Sniffer,
    dev: &'a MyDevice,
    chart: &'a PreviewChart,
    selected: bool,
    busiest: bool,
) -> Button<'a, Message, StyleType> {
    let name = dev.get_name();
    let info = sniffer.adapters.get(name);
    let up = info.and_then(AdapterInfo::is_up);
    let mut top = Row::new().spacing(8).align_y(Alignment::Center);
    if let Some(info) = info {
        top = top.push(dashboard::kind_badge(info));
    }
    top = top.push(
        Container::new(
            Text::new(dev.label())
                .class(TextType::Title)
                .size(FONT_SIZE_SUBTITLE)
                .wrapping(Wrapping::None),
        )
        .width(Length::Fill)
        .clip(true),
    );
    if busiest {
        top = top.push(
            Container::new(
                Text::new("MOST ACTIVE")
                    .size(FONT_SIZE_FOOTER)
                    .class(TextType::Outgoing)
                    .wrapping(Wrapping::None),
            )
            .padding([1, 7])
            .class(ContainerType::Hud),
        );
    }
    // the state has its own line with the description: next to a long name it would not fit
    let mut about = Row::new().spacing(10);
    if let Some(up) = up {
        let mut state = if up { "● UP" } else { "● DOWN" }.to_string();
        if let Some(speed) = info.and_then(AdapterInfo::speed_label) {
            state = format!("{state} · {speed}");
        }
        about = about.push(
            Text::new(state)
                .size(FONT_SIZE_FOOTER)
                .class(if up {
                    TextType::Outgoing
                } else {
                    TextType::Dimmed
                })
                .wrapping(Wrapping::None),
        );
    }
    let description = dev
        .get_desc()
        .cloned()
        .or_else(|| info.map(|i| i.kind.explanation().to_string()));
    about = about.push(description.map(|d| {
        Text::new(d)
            .size(FONT_SIZE_FOOTER)
            .class(TextType::Dimmed)
            .width(Length::Fill)
    }));

    let traffic: iced::Element<Message, StyleType> = if chart.max_packets > 0.0 {
        Row::new()
            .spacing(12)
            .align_y(Alignment::Center)
            .push(Container::new(chart.view()).width(Length::Fill))
            .push(
                Column::new()
                    .align_x(Alignment::End)
                    .push(Text::new(rate_text(chart.last_packets)).size(FONT_SIZE_TITLE))
                    .push(
                        Text::new("packets/s")
                            .size(FONT_SIZE_FOOTER)
                            .class(TextType::Dimmed),
                    )
                    .push(
                        Text::new(format!("{} in 30 s", rate_text(chart.tot_packets)))
                            .size(FONT_SIZE_FOOTER)
                            .class(TextType::Dimmed)
                            .wrapping(Wrapping::None),
                    ),
            )
            .into()
    } else {
        Text::new(if up == Some(false) {
            "link down: no traffic"
        } else {
            "no traffic in the last 30 seconds"
        })
        .size(FONT_SIZE_FOOTER)
        .class(TextType::Dimmed)
        .into()
    };

    Button::new(
        Column::new()
            .spacing(7)
            .push(top)
            .push(about)
            .push(get_addresses_row(dev.get_link_type(), dev.get_addresses()))
            .push(traffic),
    )
    .padding(14)
    .width(FillPortion(1))
    .class(if selected {
        ButtonType::BorderedRoundSelected
    } else {
        ButtonType::BorderedRound
    })
    .on_press(Message::DeviceSelection(name.clone()))
}

pub(crate) fn get_addresses_row(
    link_type: Option<LinkType>,
    addresses: &[Address],
) -> Option<row::Wrapping<'_, Message, StyleType>> {
    if addresses.is_empty()
        || matches!(
            link_type,
            Some(LinkType::LinuxSll(_) | LinkType::LinuxSll2(_))
        )
    {
        return None;
    }

    let mut row = Row::new().spacing(5);
    for addr in addresses {
        let address_string = addr.addr.to_string();
        row = row.push(
            Container::new(Text::new(address_string).size(FONT_SIZE_FOOTER))
                .padding(Padding::new(5.0).left(10).right(10))
                .class(ContainerType::AdapterAddress),
        );
    }
    Some(row.wrap())
}

/// Opens the download page of the capture driver
pub fn button_get_npcap<'a>() -> Button<'a, Message, StyleType> {
    button(Text::new("Get Npcap").size(FONT_SIZE_SUBTITLE))
        .padding([8, 18])
        .on_press(Message::Security(SecurityMessage::OpenUrl(
            "https://npcap.com/#download".to_string(),
        )))
}

/// What the pages about packets need and how to get it, where the capture library is missing
fn missing_library<'a>() -> Column<'a, Message, StyleType> {
    let text = |t: &'static str| Text::new(t).size(FONT_SIZE_FOOTER).width(Length::Fill);
    Column::new().push(
        Container::new(
            Column::new()
                .spacing(12)
                .push(
                    Text::new("One thing is missing: Npcap")
                        .size(FONT_SIZE_TITLE)
                        .class(TextType::Title),
                )
                .push(text(
                    "Windows cannot hand packets to a program by itself. Npcap adds that. It is the driver Wireshark and Nmap use, and it is free for personal use.",
                ))
                .push(text(
                    "Install it with the default options. The adapters show up here as soon as it is done, without a restart.",
                ))
                .push(button_get_npcap())
                .push(text(
                    "Connections, Processes and Threats do not need it. Open them with the button on the right.",
                )),
        )
        .padding(20)
        .width(Length::Fill)
        .class(ContainerType::BorderedRound),
    )
}

fn get_col_import_pcap<'a>(
    language: Language,
    cs: &CaptureSource,
    path: &str,
) -> Column<'a, Message, StyleType> {
    let is_import_pcap_set = matches!(cs, CaptureSource::File(_));

    let button_row = Row::new()
        .align_y(Alignment::Center)
        .push(Text::new(get_path_termination_string(path, 25)))
        .push(button_open_file(
            path.to_string(),
            FileInfo::PcapImport,
            language,
            true,
            Message::SetPcapImport,
        ));

    let content = Column::new()
        .width(Length::Fill)
        .align_x(alignment::Alignment::Center)
        .spacing(5)
        .push(button_row);

    let button = Container::new(
        Button::new(content)
            .width(Length::Fill)
            .padding([20, 30])
            .class(if is_import_pcap_set {
                ButtonType::BorderedRoundSelected
            } else {
                ButtonType::BorderedRound
            })
            .on_press(Message::SetPcapImport(path.to_string())),
    )
    .padding(Padding::ZERO.right(13));

    Column::new().spacing(5).push(button)
}

fn get_col_ipfix_collector<'a>(
    language: Language,
    ipfix_socket: &MyIpfixSocket,
) -> Column<'a, Message, StyleType> {
    let addr_row = Row::new()
        .align_y(Alignment::Center)
        .spacing(5)
        .push(Text::new(format!("{}:", address_translation(language))))
        .push(
            TextInput::new(&DEFAULT_IPFIX_ADDR.to_string(), ipfix_socket.addr())
                .on_input(Message::SetIpfixAddr)
                .padding([2, 5]),
        );
    let port_row = Row::new()
        .align_y(Alignment::Center)
        .spacing(5)
        .push(Text::new(format!("{}:", port_translation(language))))
        .push(
            TextInput::new(&DEFAULT_IPFIX_PORT.to_string(), ipfix_socket.port())
                .on_input(Message::SetIpfixPort)
                .padding([2, 5]),
        );
    let content = Column::new()
        .width(Length::Fill)
        .padding(15)
        .spacing(10)
        .push(addr_row)
        .push(port_row);

    Column::new().spacing(5).push(
        Container::new(content)
            .width(Length::Fill)
            .class(ContainerType::BorderedRound),
    )
}

fn get_filters_group<'a>(
    filters: &Filters,
    language: Language,
) -> Container<'a, Message, StyleType> {
    let expanded = filters.expanded();
    let bpf = filters.bpf();

    let caption = filter_traffic_translation(language);
    let checkbox = Checkbox::new(expanded)
        .label(caption)
        .on_toggle(move |_| Message::ToggleFilters)
        .size(18);

    let mut presets = Row::new().spacing(6);
    for (label, preset, explanation) in FILTER_PRESETS {
        let active = if preset.is_empty() {
            !filters.is_some_filter_active()
        } else {
            expanded && bpf == preset
        };
        presets = presets.push(
            Tooltip::new(
                button(
                    Text::new(label)
                        .size(FONT_SIZE_FOOTER)
                        .wrapping(Wrapping::None),
                )
                .padding([2, 9])
                .class(if active {
                    ButtonType::BorderedRoundSelected
                } else {
                    ButtonType::BorderedRound
                })
                .on_press(Message::FilterPreset(preset.to_string())),
                Text::new(explanation).size(FONT_SIZE_FOOTER),
                tooltip::Position::Top,
            )
            .class(ContainerType::Tooltip),
        );
    }

    let mut ret_val = Column::new()
        .spacing(10)
        .push(
            Text::new("Quick filters")
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed),
        )
        .push(presets.wrap().vertical_spacing(6))
        .push(checkbox);

    if expanded {
        let input = TextInput::new("e.g. tcp port 443 or udp port 53", bpf)
            .on_input(Message::BpfFilter)
            .padding([2, 5]);
        let inner_col = Column::new()
            .spacing(10)
            .padding(Padding::ZERO.left(26))
            .push(
                Row::new()
                    .align_y(Alignment::Center)
                    .spacing(5)
                    .push(Text::new("BPF:"))
                    .push(input),
            );
        ret_val = ret_val.push(inner_col);
    }

    Container::new(ret_val)
        .padding(15)
        .width(Length::Fill)
        .class(ContainerType::BorderedRound)
}

fn get_export_pcap_group_maybe<'a>(
    cs_pick: CaptureSourcePicklist,
    export_pcap: &ExportPcap,
    language: Language,
) -> Option<Container<'a, Message, StyleType>> {
    if !cs_pick.supports_export_pcap() {
        return None;
    }

    let enabled = export_pcap.enabled();
    let file_name = export_pcap.file_name();
    let directory = export_pcap.directory();

    let caption = export_capture_translation(language);
    let checkbox = Checkbox::new(enabled)
        .label(caption)
        .on_toggle(move |_| Message::ToggleExportPcap)
        .size(18);

    let mut ret_val = Column::new().spacing(10).push(checkbox);

    if enabled {
        let inner_col = Column::new()
            .spacing(10)
            .padding(Padding::ZERO.left(26))
            .push(
                Row::new()
                    .align_y(Alignment::Center)
                    .spacing(5)
                    .push(Text::new(format!("{}:", file_name_translation(language))))
                    .push(
                        TextInput::new(ExportPcap::DEFAULT_FILE_NAME, file_name)
                            .on_input(Message::OutputPcapFile)
                            .padding([2, 5]),
                    ),
            )
            .push(
                Row::new()
                    .align_y(Alignment::Center)
                    .spacing(5)
                    .push(Text::new(format!("{}:", directory_translation(language))))
                    .push(Text::new(get_path_termination_string(directory, 25)))
                    .push(button_open_file(
                        directory.to_owned(),
                        FileInfo::Directory,
                        language,
                        true,
                        Message::OutputPcapDir,
                    )),
            );
        ret_val = ret_val.push(inner_col);
    }

    Some(
        Container::new(ret_val)
            .padding(15)
            .width(Length::Fill)
            .class(ContainerType::BorderedRound),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::FILTER_PRESETS;
    use pcap::{Capture, Linktype};

    #[test]
    fn test_filter_presets_compile_for_common_link_types() {
        for linktype in [
            Linktype::ETHERNET,
            Linktype::LINUX_SLL,
            Linktype::LINUX_SLL2,
            Linktype::NULL,
        ] {
            let cap = Capture::dead(linktype).unwrap();
            for (label, bpf, _) in FILTER_PRESETS {
                assert!(
                    cap.compile(bpf, true).is_ok(),
                    "preset {label} does not compile for {linktype:?}"
                );
            }
        }
    }
}
