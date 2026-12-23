//! Host security pages: Connections, Processes and Threats

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use iced::widget::scrollable::Direction;
use iced::widget::text::Wrapping;
use iced::widget::{
    Column, Container, Row, Scrollable, Space, Text, TextInput, Toggler, Tooltip, button, tooltip,
};
use iced::{Alignment, Length};

use crate::gui::components::tab::get_pages_tabs;
use crate::gui::styles::button::ButtonType;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::rule::RuleType;
use crate::gui::styles::scrollbar::ScrollbarType;
use crate::gui::styles::style_constants::{FONT_SIZE_FOOTER, FONT_SIZE_SUBTITLE, FONT_SIZE_TITLE};
use crate::gui::styles::text::TextType;
use crate::gui::styles::text_input::TextInputType;
use crate::gui::types::message::Message;
use crate::networking::types::host::Host;
use crate::security::actions::ProcAction;
use crate::security::findings::{Category, Finding, Severity, Verdict};
use crate::security::monitor::{
    ConnSort, ProcShow, ProcSort, ProcView, SecurityMessage, SecurityMonitor,
};
use crate::security::platform::{self, WORDS};
use crate::security::procfs::ProcessInfo;
use crate::security::snapshot::SystemSnapshot;
use crate::security::sockets::{AddrScope, Direction as SockDir, Proto, SocketEntry};
use crate::{RunningPage, Sniffer, StyleType};

/// Rows rendered per table (keeps the GUI responsive on busy hosts)
const MAX_ROWS: usize = 400;
const SMALL: f32 = FONT_SIZE_FOOTER;

fn sec(msg: SecurityMessage) -> Message {
    Message::Security(msg)
}

// ---------------------------------------------------------------------------------------------
// shared widgets

fn page_frame<'a>(
    sniffer: &Sniffer,
    page: RunningPage,
    body: Column<'a, Message, StyleType>,
) -> Container<'a, Message, StyleType> {
    Container::new(
        Column::new()
            .height(Length::Fill)
            .push(get_pages_tabs(page, sniffer))
            .push(body.padding([8, 12]).spacing(8).height(Length::Fill)),
    )
    .height(Length::Fill)
}

fn seg<'a>(label: &str, active: bool, msg: Message) -> button::Button<'a, Message, StyleType> {
    button(
        Text::new(label.to_string())
            .size(SMALL)
            .align_x(Alignment::Center),
    )
    .padding([2, 9])
    .class(if active {
        ButtonType::BorderedRoundSelected
    } else {
        ButtonType::BorderedRound
    })
    .on_press(msg)
}

fn group<'a>(
    title: &str,
    buttons: Vec<button::Button<'a, Message, StyleType>>,
) -> Row<'a, Message, StyleType> {
    let mut row = Row::new().spacing(4).align_y(Alignment::Center).push(
        Text::new(title.to_string())
            .size(SMALL)
            .class(TextType::Dimmed),
    );
    for b in buttons {
        row = row.push(b);
    }
    row
}

fn search<'a>(
    placeholder: &str,
    value: &str,
    on_input: impl Fn(String) -> Message + 'a,
    width: f32,
) -> TextInput<'a, Message, StyleType> {
    TextInput::new(placeholder, value)
        .on_input(on_input)
        .padding([3, 8])
        .size(FONT_SIZE_FOOTER)
        .width(width)
        .class(if value.is_empty() {
            TextInputType::Standard
        } else {
            TextInputType::Badge
        })
}

fn toggle<'a>(
    label: &str,
    value: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Toggler<'a, Message, StyleType> {
    Toggler::new(value)
        .label(label.to_string())
        .text_size(SMALL)
        .on_toggle(on_toggle)
        .size(18)
        .spacing(6)
        .width(Length::Shrink)
}

fn severity_text_type(s: Severity) -> TextType {
    match s {
        Severity::Critical | Severity::High => TextType::Danger,
        Severity::Medium => TextType::Outgoing,
        Severity::Low => TextType::Incoming,
        Severity::Info => TextType::Dimmed,
    }
}

fn severity_badge<'a>(s: Severity) -> Container<'a, Message, StyleType> {
    Container::new(
        Text::new(s.label())
            .size(SMALL)
            .class(severity_text_type(s))
            .width(74)
            .align_x(Alignment::Center),
    )
    .padding([1, 4])
    .class(ContainerType::Hud)
}

fn cell<'a>(text: impl Into<String>, width: f32, class: TextType) -> Text<'a, StyleType> {
    let text: String = text.into();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let max_chars = ((width / 7.6) as usize).max(3);
    Text::new(clip(&text, max_chars))
        .size(SMALL)
        .width(width)
        // a row is one line high, and Windows paths would break after the drive letter
        .wrapping(Wrapping::None)
        .class(class)
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    }
}

fn header_row<'a>(cols: &[(&str, f32)]) -> Row<'a, Message, StyleType> {
    let mut row = Row::new().spacing(6).padding([2, 6]);
    for (title, width) in cols {
        row = row.push(
            Text::new((*title).to_string())
                .size(SMALL)
                .width(*width)
                .class(TextType::Subtitle),
        );
    }
    row
}

fn scroll(content: Column<'_, Message, StyleType>) -> Scrollable<'_, Message, StyleType> {
    Scrollable::with_direction(content, Direction::Vertical(ScrollbarType::properties()))
        .width(Length::Fill)
        .height(Length::Fill)
}

fn panel<'a>(
    content: impl Into<iced::Element<'a, Message, StyleType>>,
) -> Container<'a, Message, StyleType> {
    Container::new(content)
        .padding(8)
        .width(Length::Fill)
        .class(ContainerType::BorderedRound)
}

fn waiting<'a>(sniffer: &Sniffer, page: RunningPage) -> Container<'a, Message, StyleType> {
    page_frame(
        sniffer,
        page,
        Column::new().push(
            Text::new("Scanning processes and sockets…")
                .size(FONT_SIZE_SUBTITLE)
                .class(TextType::Dimmed),
        ),
    )
}

fn visibility_line<'a>(snap: &SystemSnapshot) -> Row<'a, Message, StyleType> {
    let (readable, total) = snap.visibility();
    let row = Row::new().spacing(10).align_y(Alignment::Center);
    if readable == total {
        return row.push(
            Text::new(format!("Visibility: all {total} processes fully inspected"))
                .size(SMALL)
                .class(TextType::Dimmed),
        );
    }
    // the button comes first so that a long text next to it cannot squeeze it
    row.push(platform::can_elevate().then(|| {
        button(Text::new("Restart as administrator").size(SMALL))
            .padding([1, 7])
            .class(ButtonType::BorderedRound)
            .on_press(sec(SecurityMessage::Elevate))
    }))
    .push(
        Text::new(format!(
            "Visibility: {readable}/{total} processes fully inspected - {}",
            WORDS.more_rights
        ))
        .size(SMALL)
        .class(TextType::Outgoing),
    )
}

fn process_label(p: Option<&ProcessInfo>) -> String {
    p.map_or_else(|| "-".to_string(), |p| format!("{} ({})", p.name, p.pid))
}

/// Total CPU in percent of all cores. Per-process values are in percent of one core. The sum of
/// an empty iterator is -0.0 in Rust, which would print as "-0%" on the first scan
fn total_cpu_percent(per_process: impl Iterator<Item = f32>, cores: usize) -> f32 {
    #[allow(clippy::cast_precision_loss)]
    let total = per_process.sum::<f32>() / cores.max(1) as f32;
    total.abs()
}

fn human_kb(kb: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let kb_f = kb as f64;
    if kb >= 1024 * 1024 {
        format!("{:.1} GB", kb_f / 1024.0 / 1024.0)
    } else if kb >= 1024 {
        format!("{:.0} MB", kb_f / 1024.0)
    } else {
        format!("{kb} KB")
    }
}

#[allow(clippy::cast_precision_loss)]
fn secs_f64(ms: u128) -> f64 {
    ms as f64 / 1000.0
}

fn human_age(secs: f64) -> String {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s = secs as u64;
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, (s % 86_400) / 3600)
    } else if s >= 3600 {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

// ---------------------------------------------------------------------------------------------
// Connections

/// Who the peer is: its domain, its reverse-DNS name, the network operator (AS) that owns
/// the address, or at least whether it is public / private / loopback
fn host_label(resolved: Option<&(String, Host)>, s: &SocketEntry) -> String {
    if s.direction == SockDir::Listening {
        return format!("{} interface", s.remote_scope().label());
    }
    // a name that is just the address again says nothing: fall through to the next source
    let is_name = |n: &str| !n.is_empty() && n.parse::<std::net::IpAddr>().is_err();
    match resolved {
        Some((_, host)) if is_name(&host.domain) => host.domain.clone(),
        Some((rdns, _)) if is_name(rdns) => rdns.clone(),
        Some((_, host)) if !host.asn.name.is_empty() => host.asn.name.clone(),
        Some(_) => format!("{} · no reverse DNS", s.remote_scope().label()),
        // only addresses seen in the capture are looked up (other adapters are not)
        None if s.remote_scope() == AddrScope::Public => "public · not looked up".to_string(),
        None => s.remote_scope().label().to_string(),
    }
}

/// Sockets matching the connection filters, sorted
pub fn filtered_connections<'a>(
    snap: &'a SystemSnapshot,
    mon: &SecurityMonitor,
    resolved: &HashMap<std::net::IpAddr, (String, Host)>,
) -> Vec<&'a SocketEntry> {
    let f = &mon.conn_filter;
    let flagged = mon.flagged_pids();
    let needle = f.search.to_ascii_lowercase();
    let mut rows: Vec<&SocketEntry> = snap
        .sockets
        .iter()
        .filter(|s| f.direction.is_none_or(|d| s.direction == d))
        .filter(|s| f.proto.is_none_or(|p| s.proto == p))
        .filter(|s| f.scope.is_none_or(|sc| s.remote_scope() == sc))
        .filter(|s| !f.hide_loopback || s.remote_scope() != AddrScope::Loopback)
        .filter(|s| {
            !f.suspicious_only || snap.owner(s).is_some_and(|p| flagged.contains_key(&p.pid))
        })
        .filter(|s| {
            if needle.is_empty() {
                return true;
            }
            let owner = snap.owner(s);
            let mut hay = format!(
                "{} {} {} {} {}",
                s.local,
                s.remote,
                s.state_label(),
                s.proto.label(),
                s.direction.label()
            );
            if let Some(p) = owner {
                let _ = write!(
                    hay,
                    " {} {} {} {}",
                    p.name,
                    p.pid,
                    p.user,
                    p.exe.as_deref().unwrap_or("")
                );
            }
            if let Some((rdns, host)) = resolved.get(&s.remote.ip()) {
                let _ = write!(hay, " {rdns} {} {}", host.domain, host.asn.name);
            }
            hay.to_ascii_lowercase().contains(&needle)
        })
        .collect();
    // a total order (ties broken by the addresses) keeps rows in place between scans
    rows.sort_by_key(|s| (s.local, s.remote, s.proto));
    match f.sort {
        ConnSort::Process => rows.sort_by_cached_key(|s| {
            // sockets with a known owner first; kernel-owned ones (e.g. TIME_WAIT) last
            snap.owner(s).map_or((true, String::new(), 0), |p| {
                (false, p.name.to_ascii_lowercase(), p.pid)
            })
        }),
        ConnSort::Remote => rows.sort_by_key(|s| s.remote),
        ConnSort::LocalPort => rows.sort_by_key(|s| s.local.port()),
        ConnSort::State => rows.sort_by_key(|s| (s.state, s.direction)),
    }
    rows
}

#[allow(clippy::too_many_lines)]
pub fn connections_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let mon = &sniffer.security;
    let Some(snap) = mon.snapshot.as_deref() else {
        return waiting(sniffer, RunningPage::Connections);
    };
    let f = &mon.conn_filter;
    let resolved = &sniffer.addresses_resolved;
    let flagged = mon.flagged_pids();

    let count = |d: SockDir| snap.sockets.iter().filter(|s| s.direction == d).count();
    let public_out = snap
        .sockets
        .iter()
        .filter(|s| s.direction == SockDir::Outbound && s.remote_scope() == AddrScope::Public)
        .count();
    let blacklist = &sniffer.ip_blacklist;
    let blacklisted = |s: &SocketEntry| {
        s.direction != SockDir::Listening
            && !blacklist.is_invalid()
            && blacklist.contains(&s.remote.ip())
    };
    let blacklisted_count = snap.sockets.iter().filter(|s| blacklisted(s)).count();
    let summary = Text::new(format!(
        "{} sockets   ▼ inbound {}   ▲ outbound {} ({} to public internet)   ◉ listening {}   ⌁ {} {}{}",
        snap.sockets.len(),
        count(SockDir::Inbound),
        count(SockDir::Outbound),
        public_out,
        count(SockDir::Listening),
        WORDS.capture,
        snap.link_sockets.len(),
        if blacklisted_count > 0 {
            format!("   ⛔ {blacklisted_count} with blacklisted IPs")
        } else {
            String::new()
        }
    ))
    .size(FONT_SIZE_FOOTER)
    .class(if blacklisted_count > 0 {
        TextType::Danger
    } else {
        TextType::Standard
    });

    let proto_msg = |p: Option<Proto>| sec(SecurityMessage::ConnProto(p));
    let filters1 = Row::new()
        .spacing(14)
        .align_y(Alignment::Center)
        .push(search(
            "Search process, pid, user, IP, port, domain…",
            &f.search,
            |s| sec(SecurityMessage::ConnSearch(s)),
            330.0,
        ))
        .push(group(
            "Direction",
            vec![
                seg(
                    "All",
                    f.direction.is_none(),
                    sec(SecurityMessage::ConnDirection(None)),
                ),
                seg(
                    "Inbound",
                    f.direction == Some(SockDir::Inbound),
                    sec(SecurityMessage::ConnDirection(Some(SockDir::Inbound))),
                ),
                seg(
                    "Outbound",
                    f.direction == Some(SockDir::Outbound),
                    sec(SecurityMessage::ConnDirection(Some(SockDir::Outbound))),
                ),
                seg(
                    "Listening",
                    f.direction == Some(SockDir::Listening),
                    sec(SecurityMessage::ConnDirection(Some(SockDir::Listening))),
                ),
            ],
        ))
        .push(group(
            "Proto",
            vec![
                seg("All", f.proto.is_none() && !f.link_sockets, proto_msg(None)),
                seg(
                    "TCP",
                    f.proto == Some(Proto::Tcp) && !f.link_sockets,
                    proto_msg(Some(Proto::Tcp)),
                ),
                seg(
                    "UDP",
                    f.proto == Some(Proto::Udp) && !f.link_sockets,
                    proto_msg(Some(Proto::Udp)),
                ),
                seg(
                    &format!(
                        "{} ({})",
                        if cfg!(windows) {
                            "Capturing"
                        } else {
                            "Packet/raw"
                        },
                        snap.link_sockets.len()
                    ),
                    f.link_sockets,
                    sec(SecurityMessage::ConnShowLink(true)),
                ),
            ],
        ));
    let filters2 = Row::new()
        .spacing(14)
        .align_y(Alignment::Center)
        .push(group(
            "Peer",
            vec![
                seg(
                    "All",
                    f.scope.is_none(),
                    sec(SecurityMessage::ConnScope(None)),
                ),
                seg(
                    "Public",
                    f.scope == Some(AddrScope::Public),
                    sec(SecurityMessage::ConnScope(Some(AddrScope::Public))),
                ),
                seg(
                    "Private",
                    f.scope == Some(AddrScope::Private),
                    sec(SecurityMessage::ConnScope(Some(AddrScope::Private))),
                ),
                seg(
                    "Loopback",
                    f.scope == Some(AddrScope::Loopback),
                    sec(SecurityMessage::ConnScope(Some(AddrScope::Loopback))),
                ),
                seg(
                    "Any-addr",
                    f.scope == Some(AddrScope::Unspecified),
                    sec(SecurityMessage::ConnScope(Some(AddrScope::Unspecified))),
                ),
            ],
        ))
        .push(group(
            "Sort",
            vec![
                seg(
                    "Process",
                    f.sort == ConnSort::Process,
                    sec(SecurityMessage::ConnSort(ConnSort::Process)),
                ),
                seg(
                    "Remote",
                    f.sort == ConnSort::Remote,
                    sec(SecurityMessage::ConnSort(ConnSort::Remote)),
                ),
                seg(
                    "Port",
                    f.sort == ConnSort::LocalPort,
                    sec(SecurityMessage::ConnSort(ConnSort::LocalPort)),
                ),
                seg(
                    "State",
                    f.sort == ConnSort::State,
                    sec(SecurityMessage::ConnSort(ConnSort::State)),
                ),
            ],
        ))
        .push(toggle("Flagged only", f.suspicious_only, |b| {
            sec(SecurityMessage::ConnSuspicious(b))
        }))
        .push(toggle("Hide loopback", f.hide_loopback, |b| {
            sec(SecurityMessage::ConnHideLoopback(b))
        }));

    if f.link_sockets {
        let body = Column::new()
            .push(summary)
            .push(filters1)
            .push(RuleType::Standard.horizontal(4))
            .push(link_sockets_view(snap, mon));
        return page_frame(sniffer, RunningPage::Connections, body);
    }

    let rows = filtered_connections(snap, mon, resolved);
    let cols: [(&str, f32); 10] = [
        ("", 18.0),
        ("DIR", 52.0),
        ("PROTO", 44.0),
        ("LOCAL", 190.0),
        ("REMOTE", 190.0),
        ("HOST", 240.0),
        ("CC", 30.0),
        ("STATE", 92.0),
        ("PROCESS", 200.0),
        ("USER", 80.0),
    ];
    let mut table = Column::new().spacing(1);
    for s in rows.iter().take(MAX_ROWS) {
        let owner = snap.owner(s);
        let flag = owner.and_then(|p| flagged.get(&p.pid)).copied();
        let dir_class = match s.direction {
            SockDir::Inbound => TextType::Incoming,
            SockDir::Outbound => TextType::Outgoing,
            SockDir::Listening => TextType::Title,
        };
        let remote = if s.direction == SockDir::Listening {
            "*".to_string()
        } else {
            s.remote.to_string()
        };
        let resolved_host = resolved.get(&s.remote.ip());
        let banned = blacklisted(s);
        let host = if banned {
            format!("BLACKLISTED · {}", host_label(resolved_host, s))
        } else {
            host_label(resolved_host, s)
        };
        let country = if s.direction == SockDir::Listening || s.remote_scope() != AddrScope::Public
        {
            String::new()
        } else {
            resolved_host.map_or_else(String::new, |(_, h)| h.country.to_string())
        };
        let row = Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(cell(
                if banned {
                    "⛔"
                } else if flag.is_some() {
                    "●"
                } else {
                    ""
                },
                cols[0].1,
                if banned {
                    TextType::Danger
                } else {
                    flag.map_or(TextType::Dimmed, severity_text_type)
                },
            ))
            .push(cell(s.direction.label(), cols[1].1, dir_class))
            .push(cell(s.proto.label(), cols[2].1, TextType::Standard))
            .push(cell(s.local.to_string(), cols[3].1, TextType::Standard))
            .push(cell(remote, cols[4].1, TextType::Standard))
            .push(cell(
                host,
                cols[5].1,
                if banned {
                    TextType::Danger
                } else {
                    TextType::Dimmed
                },
            ))
            .push(cell(country, cols[6].1, TextType::Dimmed))
            .push(cell(s.state_label(), cols[7].1, TextType::Standard))
            .push(cell(process_label(owner), cols[8].1, TextType::Standard))
            .push(cell(
                owner.map_or_else(|| s.uid.to_string(), |p| p.user.clone()),
                cols[9].1,
                TextType::Dimmed,
            ));
        let mut b = button(row).padding([1, 6]).class(ButtonType::Neutral);
        if let Some(p) = owner {
            b = b.on_press(sec(SecurityMessage::InspectProcess(p.pid)));
        }
        let mut line = Row::new().align_y(Alignment::Center).push(b);
        if s.direction != SockDir::Listening {
            let port = s.local.port();
            let l4 = if s.proto == Proto::Tcp { "tcp" } else { "udp" };
            line = line.push(
                button(Text::new("Packets").size(SMALL))
                    .padding([0, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(Message::Packets(
                        crate::packets::state::PacketsMessage::Jump(format!(
                            "ip.addr == {} && {l4}.port == {port}",
                            crate::packets::owners::plain(s.remote.ip())
                        )),
                    )),
            );
        }
        table = table.push(line);
    }
    let shown = Text::new(if rows.len() > MAX_ROWS {
        format!(
            "Showing {MAX_ROWS} of {} matching sockets - refine the filters to see the rest",
            rows.len()
        )
    } else {
        format!(
            "{} matching sockets · click a row to open its process",
            rows.len()
        )
    })
    .size(SMALL)
    .class(TextType::Dimmed);

    let body = Column::new()
        .push(summary)
        .push(filters1)
        .push(filters2)
        .push(RuleType::Standard.horizontal(4))
        .push(header_row(&cols))
        .push(panel(scroll(table)).height(Length::Fill))
        .push(
            Row::new()
                .spacing(20)
                .push(shown)
                .push(visibility_line(snap)),
        );
    page_frame(sniffer, RunningPage::Connections, body)
}

/// Packet-capture and raw IP sockets: who sees traffic below TCP/UDP, and whether that is
/// expected
fn link_sockets_view<'a>(
    snap: &SystemSnapshot,
    mon: &SecurityMonitor,
) -> Column<'a, Message, StyleType> {
    let flagged = mon.flagged_pids();
    let cols: [(&str, f32); 7] = [
        ("", 18.0),
        ("KIND", 110.0),
        ("CAPTURES", 230.0),
        ("INTERFACE", 130.0),
        ("PROCESS", 200.0),
        ("USER", 90.0),
        ("VERDICT", 260.0),
    ];
    let mut entries: Vec<_> = snap.link_sockets.iter().collect();
    entries.sort_by_key(|ls| (snap.link_owner(ls).map(|p| p.pid), ls.kind, ls.protocol));
    let mut table = Column::new().spacing(1);
    for ls in &entries {
        let owner = snap.link_owner(ls);
        let flag = owner.and_then(|p| flagged.get(&p.pid)).copied();
        let verdict = match (owner, flag) {
            (None, _) => "owner not visible with current privileges".to_string(),
            (Some(_), Some(sev)) => format!("flagged ({}) - see Threats", sev.label()),
            (Some(_), None) => "expected for this program".to_string(),
        };
        let row = Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(cell(
                if flag.is_some() { "●" } else { "" },
                cols[0].1,
                flag.map_or(TextType::Dimmed, severity_text_type),
            ))
            .push(cell(
                match ls.kind {
                    crate::security::sockets::LinkKind::Packet => "packet capture",
                    crate::security::sockets::LinkKind::Raw => "raw IP",
                },
                cols[1].1,
                TextType::Title,
            ))
            .push(cell(ls.protocol_label(), cols[2].1, TextType::Standard))
            .push(cell(snap.iface_label(ls), cols[3].1, TextType::Standard))
            .push(cell(process_label(owner), cols[4].1, TextType::Standard))
            .push(cell(
                owner.map_or_else(String::new, |p| p.user.clone()),
                cols[5].1,
                TextType::Dimmed,
            ))
            .push(cell(
                verdict,
                cols[6].1,
                flag.map_or(TextType::Dimmed, severity_text_type),
            ));
        let mut b = button(row).padding([1, 6]).class(ButtonType::Neutral);
        if let Some(p) = owner {
            b = b.on_press(sec(SecurityMessage::InspectProcess(p.pid)));
        }
        table = table.push(b);
    }
    if entries.is_empty() {
        table = table.push(
            Text::new(WORDS.capture_none)
                .size(SMALL)
                .class(TextType::Dimmed),
        );
    }
    let promisc = if snap.promiscuous.is_empty() {
        "No interface is in promiscuous mode".to_string()
    } else {
        format!(
            "Promiscuous mode (sees all traffic on the wire): {}",
            snap.promiscuous.join(", ")
        )
    };
    Column::new()
        .spacing(8)
        .push(
            Text::new(WORDS.capture_about)
                .size(SMALL)
                .class(TextType::Dimmed),
        )
        .push(header_row(&cols))
        .push(panel(scroll(table)).height(Length::Fill))
        .push(
            Text::new(promisc)
                .size(SMALL)
                .class(if snap.promiscuous.is_empty() {
                    TextType::Dimmed
                } else {
                    TextType::Outgoing
                }),
        )
}

// ---------------------------------------------------------------------------------------------
// Processes

fn process_matches(
    p: &ProcessInfo,
    socket_counts: &HashMap<u32, usize>,
    mon: &SecurityMonitor,
    flagged: &HashMap<u32, Severity>,
    needle: &str,
) -> bool {
    let f = &mon.proc_filter;
    if f.hide_kernel && p.kernel_thread {
        return false;
    }
    let show_ok = match f.show {
        ProcShow::All => true,
        ProcShow::WithNetwork => socket_counts.contains_key(&p.pid),
        ProcShow::Flagged => flagged.contains_key(&p.pid),
        ProcShow::Root => p.euid == 0,
    };
    if !show_ok {
        return false;
    }
    needle.is_empty()
        || format!(
            "{} {} {} {} {}",
            p.pid,
            p.name,
            p.user,
            p.exe.as_deref().unwrap_or(""),
            p.cmdline_str()
        )
        .to_ascii_lowercase()
        .contains(needle)
}

/// Rows of the process table as `(pid, tree depth)`
pub fn process_rows(snap: &SystemSnapshot, mon: &SecurityMonitor) -> Vec<(u32, usize)> {
    let f = &mon.proc_filter;
    let flagged = mon.flagged_pids();
    let needle = f.search.to_ascii_lowercase();
    let socket_counts = snap.socket_counts();
    let matching: HashSet<u32> = snap
        .processes
        .values()
        .filter(|p| process_matches(p, &socket_counts, mon, &flagged, &needle))
        .map(|p| p.pid)
        .collect();

    match f.view {
        ProcView::List => {
            let mut rows: Vec<&ProcessInfo> = matching
                .iter()
                .filter_map(|pid| snap.processes.get(pid))
                .collect();
            // pid order first, then a stable sort: equal values (0% CPU, same name...) keep
            // a fixed order instead of following hash-set order on every redraw
            rows.sort_unstable_by_key(|p| p.pid);
            let conns = |p: &ProcessInfo| socket_counts.get(&p.pid).copied().unwrap_or(0);
            match f.sort {
                ProcSort::Pid => {}
                ProcSort::Cpu => rows.sort_by(|a, b| {
                    let c = |p: &ProcessInfo| mon.cpu.get(&p.pid).copied().unwrap_or(0.0);
                    c(b).total_cmp(&c(a))
                }),
                ProcSort::Memory => rows.sort_by_key(|p| std::cmp::Reverse(p.rss_kb)),
                ProcSort::Name => rows.sort_by_cached_key(|p| p.name.to_ascii_lowercase()),
                ProcSort::Connections => rows.sort_by_key(|p| std::cmp::Reverse(conns(p))),
            }
            rows.into_iter().map(|p| (p.pid, 0)).collect()
        }
        ProcView::Tree => {
            // keep the ancestors of every match so the tree stays connected
            let mut visible: HashSet<u32> = HashSet::new();
            for pid in &matching {
                for a in snap.ancestry(*pid) {
                    if f.hide_kernel && a.kernel_thread {
                        break;
                    }
                    visible.insert(a.pid);
                }
            }
            let children = snap.children_map();
            let mut roots: Vec<u32> = visible
                .iter()
                .copied()
                .filter(|pid| {
                    snap.processes
                        .get(pid)
                        .is_none_or(|p| !visible.contains(&p.ppid) || p.ppid == p.pid)
                })
                .collect();
            roots.sort_unstable();
            let mut out = Vec::new();
            let mut stack: Vec<(u32, usize)> = roots.into_iter().rev().map(|r| (r, 0)).collect();
            let mut seen = HashSet::new();
            while let Some((pid, depth)) = stack.pop() {
                if !seen.insert(pid) {
                    continue;
                }
                out.push((pid, depth));
                if let Some(kids) = children.get(&pid) {
                    for kid in kids.iter().rev().filter(|k| visible.contains(k)) {
                        stack.push((*kid, depth + 1));
                    }
                }
            }
            out
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn processes_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let mon = &sniffer.security;
    let Some(snap) = mon.snapshot.as_deref() else {
        return waiting(sniffer, RunningPage::Processes);
    };
    let f = &mon.proc_filter;
    let flagged = mon.flagged_pids();

    let user_procs = snap.processes.values().filter(|p| !p.kernel_thread).count();
    let users: HashSet<&str> = snap.processes.values().map(|p| p.user.as_str()).collect();
    let socket_counts = snap.socket_counts();
    let with_net = socket_counts.len();
    // per-process figures are in percent of one core; the total is shown against all cores
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let total_cpu = total_cpu_percent(mon.cpu.values().copied(), cores);
    let summary = Text::new(format!(
        "{user_procs} processes ({} {})   {} users   {with_net} with network sockets   {} flagged   CPU {total_cpu:.0}% of {cores} cores   RAM {}",
        snap.processes.len() - user_procs,
        WORDS.kernel,
        users.len(),
        flagged.len(),
        human_kb(snap.mem_total_kb)
    ))
    .size(FONT_SIZE_FOOTER);

    let filters = Row::new()
        .spacing(14)
        .align_y(Alignment::Center)
        .push(search(
            "Search pid, name, user, path, command line…",
            &f.search,
            |s| sec(SecurityMessage::ProcSearch(s)),
            300.0,
        ))
        .push(group(
            "View",
            vec![
                seg(
                    "Tree",
                    f.view == ProcView::Tree,
                    sec(SecurityMessage::ProcView(ProcView::Tree)),
                ),
                seg(
                    "List",
                    f.view == ProcView::List,
                    sec(SecurityMessage::ProcView(ProcView::List)),
                ),
            ],
        ))
        .push(group(
            "Show",
            vec![
                seg(
                    "All",
                    f.show == ProcShow::All,
                    sec(SecurityMessage::ProcShow(ProcShow::All)),
                ),
                seg(
                    "Network",
                    f.show == ProcShow::WithNetwork,
                    sec(SecurityMessage::ProcShow(ProcShow::WithNetwork)),
                ),
                seg(
                    "Flagged",
                    f.show == ProcShow::Flagged,
                    sec(SecurityMessage::ProcShow(ProcShow::Flagged)),
                ),
                seg(
                    WORDS.admin,
                    f.show == ProcShow::Root,
                    sec(SecurityMessage::ProcShow(ProcShow::Root)),
                ),
            ],
        ))
        .push(toggle(
            &format!("Hide {}", WORDS.kernel),
            f.hide_kernel,
            |b| sec(SecurityMessage::ProcHideKernel(b)),
        ));
    let sort_row = group(
        "Sort (list view)",
        vec![
            seg(
                "PID",
                f.sort == ProcSort::Pid,
                sec(SecurityMessage::ProcSort(ProcSort::Pid)),
            ),
            seg(
                "CPU",
                f.sort == ProcSort::Cpu,
                sec(SecurityMessage::ProcSort(ProcSort::Cpu)),
            ),
            seg(
                "Memory",
                f.sort == ProcSort::Memory,
                sec(SecurityMessage::ProcSort(ProcSort::Memory)),
            ),
            seg(
                "Name",
                f.sort == ProcSort::Name,
                sec(SecurityMessage::ProcSort(ProcSort::Name)),
            ),
            seg(
                "Sockets",
                f.sort == ProcSort::Connections,
                sec(SecurityMessage::ProcSort(ProcSort::Connections)),
            ),
        ],
    );

    let rows = process_rows(snap, mon);
    let cols: [(&str, f32); 8] = [
        ("", 14.0),
        ("PID", 58.0),
        ("NAME", 230.0),
        ("USER", 110.0),
        ("CPU%", 50.0),
        ("MEM", 62.0),
        ("NET", 34.0),
        ("EXECUTABLE", 420.0),
    ];
    let mut table = Column::new().spacing(1);
    for (pid, depth) in rows.iter().take(MAX_ROWS) {
        let Some(p) = snap.processes.get(pid) else {
            continue;
        };
        let flag = flagged.get(pid).copied();
        let indent = if depth == &0 {
            String::new()
        } else {
            format!("{}└ ", "  ".repeat((*depth - 1).min(12)))
        };
        let selected = mon.selected_pid == Some(*pid);
        let name_class = if flag.is_some() {
            TextType::Danger
        } else if p.kernel_thread {
            TextType::Dimmed
        } else {
            TextType::Standard
        };
        let cpu = mon.cpu.get(pid).copied().unwrap_or(0.0);
        let row = Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(cell(
                if flag.is_some() { "●" } else { "" },
                cols[0].1,
                flag.map_or(TextType::Dimmed, severity_text_type),
            ))
            .push(cell(pid.to_string(), cols[1].1, TextType::Dimmed))
            .push(cell(format!("{indent}{}", p.name), cols[2].1, name_class))
            .push(cell(
                p.user.clone(),
                cols[3].1,
                if p.euid == 0 {
                    TextType::Outgoing
                } else {
                    TextType::Dimmed
                },
            ))
            .push(cell(
                format!("{cpu:.1}"),
                cols[4].1,
                if cpu >= 50.0 {
                    TextType::Outgoing
                } else {
                    TextType::Standard
                },
            ))
            .push(cell(human_kb(p.rss_kb), cols[5].1, TextType::Standard))
            .push(cell(
                socket_counts
                    .get(&p.pid)
                    .map_or_else(String::new, ToString::to_string),
                cols[6].1,
                TextType::Incoming,
            ))
            .push(cell(
                p.exe.clone().unwrap_or_else(|| {
                    if p.kernel_thread {
                        "[kernel]".to_string()
                    } else {
                        "(no access)".to_string()
                    }
                }),
                cols[7].1,
                TextType::Dimmed,
            ));
        table = table.push(
            button(row)
                .padding([1, 6])
                .class(if selected {
                    ButtonType::BorderedRoundSelected
                } else {
                    ButtonType::Neutral
                })
                .on_press(sec(SecurityMessage::SelectProcess(if selected {
                    None
                } else {
                    Some(*pid)
                }))),
        );
    }
    let shown = Text::new(if rows.len() > MAX_ROWS {
        format!(
            "Showing {MAX_ROWS} of {} processes - refine the filters",
            rows.len()
        )
    } else {
        format!(
            "{} processes shown · click one for parent chain, children, sockets and indicators",
            rows.len()
        )
    })
    .size(SMALL)
    .class(TextType::Dimmed);

    let list = Column::new()
        .spacing(4)
        .width(Length::Fill)
        .push(header_row(&cols))
        .push(panel(scroll(table)).height(Length::Fill));
    let mut main = Row::new().spacing(10).height(Length::Fill).push(list);
    if let Some(p) = mon.selected_process() {
        main = main.push(process_details(snap, mon, p));
    }

    let body = Column::new()
        .push(summary)
        .push(filters)
        .push(sort_row)
        .push(RuleType::Standard.horizontal(4))
        .push(main)
        .push(
            Row::new()
                .spacing(20)
                .push(shown)
                .push(visibility_line(snap)),
        );
    page_frame(sniffer, RunningPage::Processes, body)
}

fn kv<'a>(k: &str, v: String) -> Row<'a, Message, StyleType> {
    // a path may break anywhere, but not only after its drive letter
    let wrapping = if v.get(1..3) == Some(":\\") {
        Wrapping::Glyph
    } else {
        Wrapping::WordOrGlyph
    };
    Row::new()
        .spacing(6)
        .push(
            Text::new(k.to_string())
                .size(SMALL)
                .class(TextType::Subtitle)
                .width(70),
        )
        .push(
            Text::new(v)
                .size(SMALL)
                .wrapping(wrapping)
                .width(Length::Fill),
        )
}

#[allow(clippy::too_many_lines)]
fn process_details<'a>(
    snap: &SystemSnapshot,
    mon: &SecurityMonitor,
    p: &ProcessInfo,
) -> Container<'a, Message, StyleType> {
    let mut col = Column::new().spacing(6).width(Length::Fill);
    col = col.push(
        Row::new()
            .align_y(Alignment::Center)
            .push(
                Text::new(format!("{} · pid {}", p.name, p.pid))
                    .size(FONT_SIZE_SUBTITLE)
                    .class(TextType::Title)
                    .width(Length::Fill),
            )
            .push(
                button(Text::new("✕").size(SMALL))
                    .padding([1, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(sec(SecurityMessage::SelectProcess(None))),
            ),
    );

    // a preload indicator covers every process with that library, not only the one it names
    let preload_id = p
        .ld_preload
        .as_deref()
        .and_then(crate::security::rules::preload_id);
    let findings: Vec<&Finding> = mon
        .active_findings()
        .into_iter()
        .filter(|f| f.pid == Some(p.pid) || preload_id.as_deref() == Some(f.id.as_str()))
        .collect();
    if findings.is_empty() {
        col = col.push(
            Text::new("No indicators for this process")
                .size(SMALL)
                .class(TextType::Dimmed),
        );
    }
    for f in findings {
        col = col.push(
            Row::new()
                .spacing(6)
                .align_y(Alignment::Center)
                .push(severity_badge(f.severity))
                .push(
                    Text::new(format!("{} [{}]", f.title, f.mitre))
                        .size(SMALL)
                        .class(severity_text_type(f.severity)),
                ),
        );
    }
    col = col.push(RuleType::Standard.horizontal(4));

    let cmd = p.cmdline_str();
    col = col
        .push(
            Row::new()
                .spacing(6)
                .align_y(Alignment::Center)
                .push(
                    Text::new("Command")
                        .size(SMALL)
                        .class(TextType::Subtitle)
                        .width(Length::Fill),
                )
                .push(
                    button(Text::new("Copy").size(SMALL))
                        .padding([1, 7])
                        .class(ButtonType::BorderedRound)
                        .on_press(sec(SecurityMessage::Copy(cmd.clone()))),
                ),
        )
        .push(
            Text::new(clip(&cmd, 600))
                .size(SMALL)
                .wrapping(Wrapping::WordOrGlyph),
        )
        .push(kv(
            "Exe",
            match (&p.exe, p.exe_deleted) {
                (Some(e), true) if p.exe_replaced => format!("{e}  (replaced on disk)"),
                (Some(e), true) => format!("{e}  (deleted)"),
                (Some(e), false) => e.clone(),
                (None, _) => {
                    if p.kernel_thread {
                        "[kernel thread]".to_string()
                    } else {
                        "(no access)".to_string()
                    }
                }
            },
        ))
        .push(kv(
            WORDS.folder,
            p.cwd.clone().unwrap_or_else(|| "(no access)".to_string()),
        ))
        .push(kv(
            "User",
            if cfg!(windows) {
                let rights = if p.euid == 0 {
                    " · administrator rights"
                } else {
                    ""
                };
                format!("{}{rights}", p.user)
            } else if p.uid == p.euid {
                format!("{} (uid {})", p.user, p.uid)
            } else {
                format!("{} (uid {}, effective uid {})", p.user, p.uid, p.euid)
            },
        ))
        .push(kv(
            "Running",
            format!(
                "{} · {} · {} threads · {:.1}% CPU · {}",
                human_age(snap.age_secs(p)),
                match p.state {
                    'T' if cfg!(windows) => "suspended".to_string(),
                    _ if cfg!(windows) => "active".to_string(),
                    c => format!("state {c}"),
                },
                p.threads,
                mon.cpu.get(&p.pid).copied().unwrap_or(0.0),
                human_kb(p.rss_kb)
            ),
        ));
    if let Some(pre) = &p.ld_preload {
        col = col.push(kv("Preload", pre.clone()));
    }
    if cfg!(windows) && p.exe.is_some() {
        col = col.push(kv("Signed", p.trust.label()));
    }
    if let Some(from) = &p.origin {
        col = col.push(kv("Came from", clip(from, 300)));
    }
    if p.tracer_pid != 0 {
        let tracer = snap.processes.get(&p.tracer_pid);
        col = col.push(
            Row::new()
                .spacing(6)
                .align_y(Alignment::Center)
                .push(
                    Text::new("Traced by")
                        .size(SMALL)
                        .class(TextType::Subtitle)
                        .width(70),
                )
                .push(
                    button(
                        Text::new(format!(
                            "{} (pid {}) - can read and change this process's memory",
                            tracer.map_or("?", |t| t.name.as_str()),
                            p.tracer_pid
                        ))
                        .size(SMALL)
                        .class(TextType::Outgoing),
                    )
                    .padding([1, 5])
                    .class(ButtonType::Neutral)
                    .on_press_maybe(
                        tracer.map(|t| sec(SecurityMessage::SelectProcess(Some(t.pid)))),
                    ),
                ),
        );
    }

    // executable fingerprint: SHA-256 is what malware databases index samples by
    if p.exe.is_some() {
        let label = Text::new("SHA-256")
            .size(SMALL)
            .class(TextType::Subtitle)
            .width(70);
        match mon.selected_hash() {
            Some(Some(hash)) => {
                col = col
                    .push(
                        Row::new()
                            .spacing(6)
                            .align_y(Alignment::Center)
                            .push(label)
                            .push(Space::new().width(Length::Fill))
                            .push(
                                button(Text::new("Copy").size(SMALL))
                                    .padding([1, 7])
                                    .class(ButtonType::BorderedRound)
                                    .on_press(sec(SecurityMessage::Copy(hash.clone()))),
                            )
                            .push(
                                Tooltip::new(
                                    button(Text::new("Look up on VirusTotal").size(SMALL))
                                        .padding([1, 7])
                                        .class(ButtonType::BorderedRound)
                                        .on_press(sec(SecurityMessage::OpenUrl(format!(
                                            "https://www.virustotal.com/gui/file/{hash}"
                                        )))),
                                    Text::new("Opens the file's report in your browser (only the hash is sent, never the file)").size(SMALL),
                                    tooltip::Position::Top,
                                )
                                .class(ContainerType::Tooltip),
                            ),
                    )
                    // 64 hex digits have no break opportunity: wrap at any glyph
                    .push(
                        Text::new(hash.clone())
                            .size(SMALL)
                            .wrapping(Wrapping::Glyph)
                            .width(Length::Fill),
                    );
            }
            Some(None) => {
                col = col.push(
                    Row::new().spacing(6).push(label).push(
                        Text::new("not readable with current privileges")
                            .size(SMALL)
                            .class(TextType::Dimmed),
                    ),
                );
            }
            None => {
                let busy = mon.hashing.contains(&(p.pid, p.start_ticks));
                col = col.push(
                    Row::new()
                        .spacing(6)
                        .align_y(Alignment::Center)
                        .push(label)
                        .push(
                            button(
                                Text::new(if busy { "Hashing…" } else { "Compute" }).size(SMALL),
                            )
                            .padding([1, 7])
                            .class(ButtonType::BorderedRound)
                            .on_press_maybe((!busy).then(|| sec(SecurityMessage::HashExe(p.pid)))),
                        ),
                );
            }
        }
    }

    col = col.push(
        Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(
                Text::new("Traffic")
                    .size(SMALL)
                    .class(TextType::Subtitle)
                    .width(70),
            )
            .push(
                button(Text::new("Show its packets").size(SMALL))
                    .padding([1, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(Message::Packets(
                        crate::packets::state::PacketsMessage::Jump(format!("pid == {}", p.pid)),
                    )),
            ),
    );

    // actions
    if let Some(reason) = crate::security::actions::refusal(p.pid, p.kernel_thread) {
        col = col.push(
            Text::new(format!("Actions unavailable: {reason}"))
                .size(SMALL)
                .class(TextType::Dimmed),
        );
    } else {
        let mut actions_row = Row::new().spacing(6).align_y(Alignment::Center).push(
            Text::new("Actions")
                .size(SMALL)
                .class(TextType::Subtitle)
                .width(70),
        );
        for action in ProcAction::ALL {
            actions_row = actions_row.push(
                button(Text::new(action.label()).size(SMALL))
                    .padding([2, 8])
                    .class(if action.is_destructive() {
                        ButtonType::Alert
                    } else {
                        ButtonType::BorderedRound
                    })
                    .on_press(sec(SecurityMessage::RequestAction(p.pid, action))),
            );
        }
        col = col.push(actions_row);
        if let Some((pid, _, action)) = mon.pending_action
            && pid == p.pid
        {
            col = col.push(
                Container::new(
                    Column::new()
                        .spacing(6)
                        .push(
                            Text::new(format!(
                                "{} {} (pid {})? This {}.",
                                action.label(),
                                p.name,
                                p.pid,
                                action.explanation()
                            ))
                            .size(SMALL),
                        )
                        .push(
                            Row::new()
                                .spacing(8)
                                .push(
                                    button(
                                        Text::new(format!(
                                            "Yes, {}",
                                            action.label().to_lowercase()
                                        ))
                                        .size(SMALL),
                                    )
                                    .padding([2, 10])
                                    .class(ButtonType::Alert)
                                    .on_press(sec(SecurityMessage::ConfirmAction(true))),
                                )
                                .push(
                                    button(Text::new("Cancel").size(SMALL))
                                        .padding([2, 10])
                                        .class(ButtonType::BorderedRound)
                                        .on_press(sec(SecurityMessage::ConfirmAction(false))),
                                ),
                        ),
                )
                .padding(8)
                .class(ContainerType::Hud),
            );
        }
        if let Some((status, failed)) = &mon.action_status {
            col = col.push(Text::new(status.clone()).size(SMALL).class(if *failed {
                TextType::Danger
            } else {
                TextType::Incoming
            }));
        }
    }

    // parent chain
    col = col.push(
        Text::new("Parent chain")
            .size(SMALL)
            .class(TextType::Subtitle),
    );
    let chain = snap.ancestry(p.pid);
    let mut chain_row = Row::new().spacing(4).align_y(Alignment::Center);
    for (i, a) in chain.iter().rev().enumerate() {
        if i > 0 {
            chain_row = chain_row.push(Text::new("→").size(SMALL).class(TextType::Dimmed));
        }
        chain_row = chain_row.push(
            button(Text::new(format!("{} ({})", a.name, a.pid)).size(SMALL))
                .padding([1, 5])
                .class(if a.pid == p.pid {
                    ButtonType::BorderedRoundSelected
                } else {
                    ButtonType::BorderedRound
                })
                .on_press(sec(SecurityMessage::SelectProcess(Some(a.pid)))),
        );
    }
    col = col.push(
        Scrollable::with_direction(
            chain_row,
            Direction::Horizontal(ScrollbarType::properties()),
        )
        .width(Length::Fill),
    );

    // children
    let children = snap.children_map();
    let kids = children.get(&p.pid).cloned().unwrap_or_default();
    col = col.push(
        Text::new(format!("Children ({})", kids.len()))
            .size(SMALL)
            .class(TextType::Subtitle),
    );
    let mut kids_col = Column::new().spacing(2);
    for kid in kids.iter().take(40) {
        if let Some(k) = snap.processes.get(kid) {
            kids_col = kids_col.push(
                button(
                    Text::new(clip(
                        &format!("{} ({}) - {}", k.name, k.pid, k.cmdline_str()),
                        70,
                    ))
                    .size(SMALL),
                )
                .padding([1, 5])
                .class(ButtonType::Neutral)
                .on_press(sec(SecurityMessage::SelectProcess(Some(k.pid)))),
            );
        }
    }
    col = col.push(kids_col);

    // sockets
    let sockets: Vec<&SocketEntry> = snap.sockets_of(p.pid).collect();
    col = col.push(
        Text::new(format!("Sockets ({})", sockets.len()))
            .size(SMALL)
            .class(TextType::Subtitle),
    );
    if !p.fds_readable {
        col = col.push(
            Text::new("Open files not readable with current privileges")
                .size(SMALL)
                .class(TextType::Outgoing),
        );
    }
    for s in sockets.iter().take(60) {
        let peer = if s.direction == SockDir::Listening {
            String::new()
        } else {
            format!(" ⇄ {}", s.remote)
        };
        col = col.push(
            Text::new(format!(
                "{} {} {}{} {}",
                s.direction.label(),
                s.proto.label(),
                s.local,
                peer,
                s.state_label()
            ))
            .size(SMALL)
            .class(match s.direction {
                SockDir::Inbound => TextType::Incoming,
                SockDir::Outbound => TextType::Outgoing,
                SockDir::Listening => TextType::Standard,
            }),
        );
    }

    Container::new(scroll(col))
        .padding(10)
        .width(430)
        .height(Length::Fill)
        .class(ContainerType::BorderedRound)
}

// ---------------------------------------------------------------------------------------------
// Threats

fn verdict_class(v: Verdict) -> TextType {
    match v {
        Verdict::Clean => TextType::Incoming,
        Verdict::MinorAnomalies => TextType::Title,
        Verdict::Suspicious | Verdict::LikelyCompromised => TextType::Danger,
    }
}

/// Findings matching the threat filters
pub fn filtered_findings(mon: &SecurityMonitor) -> Vec<&Finding> {
    let f = &mon.threat_filter;
    let needle = f.search.to_ascii_lowercase();
    mon.active_findings()
        .into_iter()
        .filter(|x| x.severity >= f.min_severity)
        .filter(|x| f.category.is_none_or(|c| x.category == c))
        .filter(|x| {
            needle.is_empty()
                || format!("{} {} {} {}", x.title, x.detail, x.mitre, x.id)
                    .to_ascii_lowercase()
                    .contains(&needle)
        })
        .collect()
}

#[allow(clippy::too_many_lines)]
pub fn threats_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let mon = &sniffer.security;
    let Some(snap) = mon.snapshot.as_deref() else {
        return waiting(sniffer, RunningPage::Threats);
    };
    let f = &mon.threat_filter;
    let verdict = mon.verdict();
    let active = mon.active_findings();
    let count = |s: Severity| active.iter().filter(|x| x.severity == s).count();

    let mut chips = Row::new().spacing(6).align_y(Alignment::Center);
    for s in Severity::ALL.iter().rev() {
        chips = chips.push(
            Container::new(
                Text::new(format!("{} {}", s.label(), count(*s)))
                    .size(SMALL)
                    .class(if count(*s) > 0 {
                        severity_text_type(*s)
                    } else {
                        TextType::Dimmed
                    }),
            )
            .padding([2, 8])
            .class(ContainerType::Hud),
        );
    }
    let deep_status = match (&mon.deep, mon.deep_running) {
        (_, true) => "Deep scan running… (persistence, integrity, hidden processes)".to_string(),
        (Some(d), false) => format!(
            "Deep scan: {} autostart entries, {} unreadable locations, hidden-process probe up to pid {} ({:.1} s)",
            d.inventory.len(),
            d.unreadable.len(),
            d.hidden_probe_max_pid,
            secs_f64(d.duration_ms)
        ),
        (None, false) => "Deep scan not run yet".to_string(),
    };
    let mut banner_col = Column::new()
            .spacing(6)
            .push(
                Row::new()
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .push(
                        Text::new(verdict.headline())
                            .size(FONT_SIZE_TITLE)
                            .class(verdict_class(verdict))
                            .width(Length::Fill),
                    )
                    .push(
                        Tooltip::new(
                            toggle("Alerts", mon.alerts_enabled, |b| {
                                sec(SecurityMessage::ToggleAlerts(b))
                            }),
                            Text::new("Sound and desktop notification when a new HIGH or CRITICAL indicator appears").size(SMALL),
                            tooltip::Position::Bottom,
                        )
                        .class(ContainerType::Tooltip),
                    )
                    .push(
                        Tooltip::new(
                            button(Text::new("Export report").size(SMALL))
                                .padding([3, 12])
                                .class(ButtonType::BorderedRound)
                                .on_press(sec(SecurityMessage::ExportReport)),
                            Text::new("Save a Markdown report: indicators, integrity, logins, sessions, exposed ports, autostart inventory and timeline").size(SMALL),
                            tooltip::Position::Bottom,
                        )
                        .class(ContainerType::Tooltip),
                    )
                    .push(
                        button(
                            Text::new(if mon.deep_running {
                                "Scanning…"
                            } else {
                                "Run deep scan"
                            })
                            .size(SMALL),
                        )
                        .padding([3, 12])
                        .class(ButtonType::BorderedRound)
                        .on_press_maybe(
                            (!mon.deep_running).then(|| sec(SecurityMessage::DeepScan)),
                        ),
                    ),
            )
            .push(chips)
            .push(
                Text::new(format!(
                    "Live scan every 2 s: {} processes, {} sockets ({} ms)",
                    snap.processes.len(),
                    snap.sockets.len(),
                    snap.scan_ms
                ))
                .size(SMALL)
                .class(TextType::Dimmed),
            )
            .push(Text::new(deep_status).size(SMALL).class(TextType::Dimmed))
            .push(posture_line(snap, mon))
            .push(visibility_line(snap));
    if let Some((m, failed)) = &mon.export_status {
        banner_col = banner_col.push(Text::new(m.clone()).size(SMALL).class(if *failed {
            TextType::Danger
        } else {
            TextType::Incoming
        }));
    }
    let wire = &sniffer.packets.findings;
    if !wire.is_empty() {
        let serious = sniffer.packets.alarms();
        banner_col = banner_col.push(
            Row::new()
                .spacing(8)
                .align_y(Alignment::Center)
                .push(
                    Text::new(format!(
                        "In the network traffic: {} findings, {serious} of them serious",
                        wire.len()
                    ))
                    .size(SMALL)
                    .class(if serious > 0 {
                        TextType::Danger
                    } else {
                        TextType::Dimmed
                    }),
                )
                .push(
                    button(Text::new("Open them").size(SMALL))
                        .padding([1, 7])
                        .class(ButtonType::BorderedRound)
                        .on_press(Message::Packets(
                            crate::packets::state::PacketsMessage::JumpFindings,
                        )),
                ),
        );
    }
    let banner = panel(banner_col);

    let mut sev_buttons = Vec::new();
    for s in Severity::ALL {
        sev_buttons.push(seg(
            &format!("≥ {}", s.label()),
            f.min_severity == s,
            sec(SecurityMessage::ThreatMinSeverity(s)),
        ));
    }
    let mut cat_buttons = vec![seg(
        "All",
        f.category.is_none(),
        sec(SecurityMessage::ThreatCategory(None)),
    )];
    for c in Category::ALL {
        cat_buttons.push(seg(
            c.label(),
            f.category == Some(c),
            sec(SecurityMessage::ThreatCategory(Some(c))),
        ));
    }
    let mut filters = Row::new()
        .spacing(14)
        .align_y(Alignment::Center)
        .push(search(
            "Search indicators, MITRE id…",
            &f.search,
            |s| sec(SecurityMessage::ThreatSearch(s)),
            240.0,
        ))
        .push(group("Severity", sev_buttons))
        .push(group("Area", cat_buttons));
    let hidden = mon.dismissed_active_count();
    if hidden > 0 {
        filters = filters.push(seg(
            &format!("Show {hidden} dismissed"),
            false,
            sec(SecurityMessage::RestoreDismissed),
        ));
    }

    // findings
    let findings = filtered_findings(mon);
    let mut list = Column::new().spacing(6);
    if findings.is_empty() {
        list = list.push(
            Text::new("No indicators match the current filters")
                .size(FONT_SIZE_FOOTER)
                .class(TextType::Dimmed),
        );
    }
    for x in findings.iter().take(MAX_ROWS) {
        let mut actions = Row::new().spacing(6);
        if let Some(pid) = x.pid
            && snap.processes.contains_key(&pid)
        {
            actions = actions.push(
                button(Text::new("Open process").size(SMALL))
                    .padding([1, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(sec(SecurityMessage::InspectProcess(pid))),
            );
        }
        actions = actions
            .push(
                button(Text::new("Copy").size(SMALL))
                    .padding([1, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(sec(SecurityMessage::Copy(format!(
                        "[{}] {} ({}, MITRE ATT&CK {})\n{}",
                        x.severity,
                        x.title,
                        x.category.label(),
                        x.mitre,
                        x.detail
                    )))),
            )
            .push(
                button(Text::new("Dismiss").size(SMALL))
                    .padding([1, 7])
                    .class(ButtonType::BorderedRound)
                    .on_press(sec(SecurityMessage::Dismiss(x.id.clone()))),
            );
        list = list.push(
            Container::new(
                Column::new()
                    .spacing(3)
                    .push(
                        Row::new()
                            .spacing(8)
                            .align_y(Alignment::Center)
                            .push(severity_badge(x.severity))
                            .push(
                                Text::new(x.title.clone())
                                    .size(FONT_SIZE_FOOTER)
                                    .class(severity_text_type(x.severity))
                                    .width(Length::Fill),
                            )
                            .push(
                                Text::new(format!("{} · {}", x.category.label(), x.mitre))
                                    .size(SMALL)
                                    .class(TextType::Dimmed),
                            )
                            .push(actions),
                    )
                    .push(
                        Text::new(x.detail.clone())
                            .size(SMALL)
                            .wrapping(Wrapping::WordOrGlyph),
                    ),
            )
            .padding([5, 8])
            .width(Length::Fill)
            .class(ContainerType::Hud),
        );
    }

    // timeline
    let mut timeline = Column::new().spacing(2);
    let events: Vec<_> = mon.timeline(f.min_severity).into_iter().take(200).collect();
    if events.is_empty() {
        timeline = timeline.push(Text::new("No events at this severity yet (lower the severity filter to INFO to see process starts)").size(SMALL).class(TextType::Dimmed));
    }
    for e in events {
        let row = Row::new()
            .spacing(8)
            .push(
                Text::new(e.time.clone())
                    .size(SMALL)
                    .class(TextType::Dimmed)
                    .width(64),
            )
            .push(
                Text::new(e.severity.label())
                    .size(SMALL)
                    .class(severity_text_type(e.severity))
                    .width(70),
            )
            .push(
                Text::new(clip(&e.text, 220))
                    .size(SMALL)
                    .width(Length::Fill),
            );
        let mut b = button(row).padding([1, 4]).class(ButtonType::Neutral);
        if let Some(pid) = e.pid
            && snap.processes.contains_key(&pid)
        {
            b = b.on_press(sec(SecurityMessage::InspectProcess(pid)));
        }
        timeline = timeline.push(b);
    }

    // persistence inventory
    let mut inventory = Column::new().spacing(2);
    if let Some(d) = &mon.deep {
        let needle = f.search.to_ascii_lowercase();
        let items: Vec<_> = d
            .inventory
            .iter()
            .filter(|i| {
                needle.is_empty()
                    || format!("{} {} {}", i.kind, i.location, i.entry)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        if items.len() > MAX_ROWS {
            inventory = inventory.push(
                Text::new(format!(
                    "First {MAX_ROWS} of {} entries. The search above finds the others",
                    items.len()
                ))
                .size(SMALL)
                .class(TextType::Dimmed),
            );
        }
        for item in items.into_iter().take(MAX_ROWS) {
            inventory = inventory.push(
                Row::new()
                    .spacing(8)
                    .push(
                        Text::new(item.kind)
                            .size(SMALL)
                            .class(TextType::Title)
                            .width(100),
                    )
                    .push(
                        Text::new(clip(&item.location, 60))
                            .wrapping(Wrapping::WordOrGlyph)
                            .size(SMALL)
                            .class(TextType::Dimmed)
                            .width(330),
                    )
                    .push(
                        Text::new(clip(&item.entry, 120))
                            .wrapping(Wrapping::WordOrGlyph)
                            .size(SMALL)
                            .width(Length::Fill),
                    )
                    .push(
                        Text::new(
                            item.modified_days
                                .map_or(String::new(), |d| format!("{d}d ago")),
                        )
                        .size(SMALL)
                        .class(if item.modified_days.is_some_and(|d| d < 7) {
                            TextType::Outgoing
                        } else {
                            TextType::Dimmed
                        })
                        .width(70),
                    ),
            );
        }
        if !d.unreadable.is_empty() {
            inventory = inventory.push(
                Text::new(format!(
                    "Not readable with current privileges: {}",
                    d.unreadable.join(", ")
                ))
                .size(SMALL)
                .class(TextType::Outgoing),
            );
        }
    }

    let content = Column::new()
        .spacing(10)
        .push(
            Text::new(format!("Indicators ({})", findings.len()))
                .size(FONT_SIZE_SUBTITLE)
                .class(TextType::Subtitle),
        )
        .push(list)
        .push(RuleType::Standard.horizontal(6))
        .push(
            Text::new("Security timeline")
                .size(FONT_SIZE_SUBTITLE)
                .class(TextType::Subtitle),
        )
        .push(timeline)
        .push(RuleType::Standard.horizontal(6))
        .push(
            Text::new("Logins & sessions")
                .size(FONT_SIZE_SUBTITLE)
                .class(TextType::Subtitle),
        )
        .push(sessions_view(snap, mon))
        .push(RuleType::Standard.horizontal(6))
        .push(
            Text::new(WORDS.inventory)
                .size(FONT_SIZE_SUBTITLE)
                .class(TextType::Subtitle),
        )
        .push(inventory)
        .push(Space::new().height(10));

    let body = Column::new()
        .push(banner)
        .push(filters)
        .push(panel(scroll(content)).height(Length::Fill));
    page_frame(sniffer, RunningPage::Threats, body)
}

/// One line on the integrity of programs, network logins and logged-in users
fn posture_line<'a>(snap: &SystemSnapshot, mon: &SecurityMonitor) -> Text<'a, StyleType> {
    let remote = snap.sessions.iter().filter(|s| s.is_remote()).count();
    let mut parts = vec![format!(
        "Sessions: {} logged in ({remote} remote)",
        snap.sessions.len()
    )];
    let mut alarm = remote > 0;
    if let Some(d) = &mon.deep {
        let i = &d.integrity;
        if i.package_db {
            parts.push(platform::integrity_line(i));
            alarm |= !i.modified.is_empty();
        }
        if d.auth_logs.is_empty() {
            parts.push(format!("{} logins: log not readable", WORDS.logins));
        } else {
            parts.push(format!(
                "{} logins: {} failed attempts from {} addresses, {} logins",
                WORDS.logins,
                d.ssh_failed_attempts,
                d.ssh_failed_sources,
                d.ssh_logins.len()
            ));
        }
    }
    Text::new(parts.join("   ·   "))
        .size(SMALL)
        .class(if alarm {
            TextType::Outgoing
        } else {
            TextType::Dimmed
        })
}

/// Logged-in users (utmp) and recent SSH logins (authentication log)
fn sessions_view<'a>(
    snap: &SystemSnapshot,
    mon: &SecurityMonitor,
) -> Column<'a, Message, StyleType> {
    let mut col = Column::new().spacing(2);
    let mut sessions: Vec<_> = snap.sessions.iter().collect();
    sessions.sort_by(|a, b| {
        b.is_remote()
            .cmp(&a.is_remote())
            .then_with(|| b.since.cmp(&a.since))
    });
    for s in sessions.iter().take(30) {
        let since = jiff::Timestamp::from_second(s.since).map_or_default(|t| {
            t.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        });
        let origin = if s.is_remote() {
            format!(
                "REMOTE from {}",
                s.addr.map_or_else(|| s.host.clone(), |a| a.to_string())
            )
        } else if s.host.is_empty() {
            "local console".to_string()
        } else {
            format!("local ({})", s.host)
        };
        col = col.push(
            Row::new()
                .spacing(8)
                .push(
                    Text::new(s.user.clone())
                        .size(SMALL)
                        .class(TextType::Title)
                        .width(110),
                )
                .push(Text::new(s.line.clone()).size(SMALL).width(80))
                .push(
                    Text::new(since)
                        .size(SMALL)
                        .class(TextType::Dimmed)
                        .width(140),
                )
                .push(
                    Text::new(origin)
                        .size(SMALL)
                        .class(if s.is_remote() {
                            TextType::Outgoing
                        } else {
                            TextType::Dimmed
                        })
                        .width(Length::Fill),
                ),
        );
    }
    if sessions.is_empty() {
        col = col.push(
            Text::new(WORDS.no_sessions)
                .size(SMALL)
                .class(TextType::Dimmed),
        );
    }
    if let Some(d) = &mon.deep {
        col = col.push(Space::new().height(6)).push(
            Text::new(if d.auth_logs.is_empty() {
                format!("{} logins: {}", WORDS.logins, WORDS.logins_unreadable)
            } else {
                format!(
                    "{} logins ({} in {})",
                    WORDS.logins,
                    d.ssh_logins.len(),
                    d.auth_logs.join(", ")
                )
            })
            .size(SMALL)
            .class(TextType::Subtitle),
        );
        for l in d.ssh_logins.iter().take(20) {
            col = col.push(
                Text::new(format!(
                    "{}  {} from {} ({})",
                    l.time, l.user, l.from, l.method
                ))
                .size(SMALL),
            );
        }
        if !d.auth_logs.is_empty() && d.ssh_logins.is_empty() {
            col = col.push(
                Text::new(format!("No {} logins in the current logs", WORDS.logins))
                    .size(SMALL)
                    .class(TextType::Dimmed),
            );
        }
    }
    col
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::similar_names)]
mod tests {
    use super::*;
    use crate::security::monitor::ConnFilter;
    use crate::security::sockets::SockState;

    #[test]
    fn test_total_cpu_percent_never_prints_negative_zero() {
        assert_eq!(
            format!("{:.0}", total_cpu_percent(std::iter::empty(), 8)),
            "0"
        );
        assert_eq!(
            format!("{:.0}", total_cpu_percent([50.0, 30.0].into_iter(), 4)),
            "20"
        );
        assert_eq!(
            format!("{:.0}", total_cpu_percent([10.0].into_iter(), 0)),
            "10"
        );
    }

    fn sock(inode: u64, local: &str, remote: &str, dir: SockDir, state: SockState) -> SocketEntry {
        SocketEntry {
            proto: Proto::Tcp,
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            state,
            uid: 1000,
            inode,
            direction: dir,
        }
    }

    fn proc_(pid: u32, ppid: u32, name: &str, inodes: Vec<u64>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            name: name.to_string(),
            exe: Some(format!("/usr/bin/{name}")),
            cmdline: vec![name.to_string()],
            user: "u".to_string(),
            uid: 1000,
            euid: 1000,
            socket_inodes: inodes,
            fds_readable: true,
            ..ProcessInfo::default()
        }
    }

    fn fixture() -> SystemSnapshot {
        let procs = vec![
            proc_(1, 0, "systemd", vec![]),
            proc_(10, 1, "sshd", vec![1]),
            proc_(20, 1, "firefox", vec![2]),
            proc_(21, 20, "web-content", vec![]),
            proc_(30, 1, "curl", vec![3]),
        ];
        let socket_owner = procs
            .iter()
            .flat_map(|p| p.socket_inodes.iter().map(move |i| (*i, p.pid)))
            .collect();
        SystemSnapshot {
            processes: procs.into_iter().map(|p| (p.pid, p)).collect(),
            sockets: vec![
                sock(
                    0,
                    "127.0.0.1:8080",
                    "127.0.0.1:5555",
                    SockDir::Inbound,
                    SockState::TimeWait,
                ),
                sock(
                    1,
                    "0.0.0.0:22",
                    "0.0.0.0:0",
                    SockDir::Listening,
                    SockState::Listen,
                ),
                sock(
                    2,
                    "10.0.0.2:40000",
                    "93.184.216.34:443",
                    SockDir::Outbound,
                    SockState::Established,
                ),
                sock(
                    3,
                    "10.0.0.2:40001",
                    "10.0.0.9:80",
                    SockDir::Outbound,
                    SockState::Established,
                ),
            ],
            socket_owner,
            ..SystemSnapshot::default()
        }
    }

    #[test]
    fn test_connection_filters_and_owner_first_sort() {
        let snap = fixture();
        let mut mon = SecurityMonitor::default();
        let host = Host {
            domain: "example.com".to_string(),
            ..Host::default()
        };
        let resolved = HashMap::from([(
            "93.184.216.34".parse().unwrap(),
            ("93.184.216.34".to_string(), host),
        )]);
        let ports =
            |rows: Vec<&SocketEntry>| rows.iter().map(|s| s.local.port()).collect::<Vec<_>>();

        // default sort: owned sockets by process name, kernel-owned TIME_WAIT last
        assert_eq!(
            ports(filtered_connections(&snap, &mon, &resolved)),
            vec![40001, 40000, 22, 8080]
        );
        mon.conn_filter.direction = Some(SockDir::Outbound);
        mon.conn_filter.scope = Some(AddrScope::Public);
        assert_eq!(
            ports(filtered_connections(&snap, &mon, &resolved)),
            vec![40000]
        );
        mon.conn_filter = ConnFilter::default();
        mon.conn_filter.search = "EXAMPLE.com".to_string();
        assert_eq!(
            ports(filtered_connections(&snap, &mon, &resolved)),
            vec![40000]
        );
        mon.conn_filter.search = "sshd".to_string();
        assert_eq!(
            ports(filtered_connections(&snap, &mon, &resolved)),
            vec![22]
        );
        mon.conn_filter = ConnFilter::default();
        mon.conn_filter.hide_loopback = true;
        assert!(!ports(filtered_connections(&snap, &mon, &resolved)).contains(&8080));
    }

    #[test]
    fn test_host_label_never_repeats_the_address() {
        let out = sock(
            1,
            "10.0.0.5:40000",
            "93.184.216.34:443",
            SockDir::Outbound,
            SockState::Established,
        );
        let host = |domain: &str, asn: &str| Host {
            domain: domain.to_string(),
            asn: crate::networking::types::asn::Asn {
                name: asn.to_string(),
                code: String::new(),
            },
            country: crate::countries::types::country::Country::US,
        };
        let r = |rdns: &str, h: Host| Some((rdns.to_string(), h));
        assert_eq!(
            host_label(
                r("93.184.216.34", host("93.184.216.34", "Example Org")).as_ref(),
                &out
            ),
            "Example Org"
        );
        assert_eq!(
            host_label(r("93.184.216.34", host("93.184.216.34", "")).as_ref(), &out),
            "public · no reverse DNS"
        );
        assert_eq!(
            host_label(
                r("www.example.net", host("example.net", "Example Org")).as_ref(),
                &out
            ),
            "example.net"
        );
        assert_eq!(host_label(None, &out), "public · not looked up");
    }

    #[test]
    fn test_process_tree_keeps_ancestors_of_matches() {
        let snap = fixture();
        let mut mon = SecurityMonitor::default();
        assert_eq!(
            process_rows(&snap, &mon),
            vec![(1, 0), (10, 1), (20, 1), (21, 2), (30, 1)]
        );
        mon.proc_filter.search = "web-content".to_string();
        assert_eq!(process_rows(&snap, &mon), vec![(1, 0), (20, 1), (21, 2)]);
        mon.proc_filter.search.clear();
        mon.proc_filter.show = ProcShow::WithNetwork;
        mon.proc_filter.view = ProcView::List;
        let pids: Vec<u32> = process_rows(&snap, &mon)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(pids, vec![10, 20, 30]);
    }
}
