//! Packets page: every captured packet, with filters, details and the views built from them

#![allow(clippy::too_many_lines, clippy::map_unwrap_or)]

use iced::mouse::ScrollDelta;
use iced::widget::scrollable::Direction;
use iced::widget::text::Wrapping;
use iced::widget::{
    Canvas, Column, Container, PaneGrid, Responsive, Row, Scrollable, Slider, Space, Stack, Text,
    TextInput, Toggler, Tooltip, button, mouse_area, opaque, pane_grid, pin, tooltip,
};
use iced::{Alignment, Color, Element, Length, Padding};

use crate::gui::components::packet_canvas::{
    Bytes, FONT, Ladder, ROW, Ruler, STEP, Timeline, family_color,
};
use crate::gui::components::tab::get_pages_tabs;
use crate::gui::styles::button::ButtonType;
use crate::gui::styles::container::ContainerType;
use crate::gui::styles::scrollbar::ScrollbarType;
use crate::gui::styles::style_constants::FONT_SIZE_FOOTER;
use crate::gui::styles::text::TextType;
use crate::gui::styles::text_input::TextInputType;
use crate::gui::types::message::Message;
use crate::packets::engine::Core;
use crate::packets::explain::ms;
use crate::packets::export::Format;
use crate::packets::filter::expression;
use crate::packets::proto::Proto;
use crate::packets::record::{Act, Packet};
use crate::packets::state::{
    Deep, FILTER_ID, Group, MAX_ROWS, PacketsMessage, PacketsState, Pane, Spot, StreamMode,
    StreamView, Tab, Talk, TalkSort, TimeMode, cell_filter, clock, lines, row_family, size,
    visible,
};
use crate::packets::stream::Stream;
use crate::packets::tree::{Mood, clip};
use crate::security::findings::Severity;
use crate::security::monitor::SecurityMessage;
use crate::{RunningPage, Sniffer, StyleType};

type El<'a> = Element<'a, Message, StyleType>;
const S: f32 = FONT;

fn pk(m: PacketsMessage) -> Message {
    Message::Packets(m)
}

fn txt<'a>(s: impl Into<String>, class: TextType) -> Text<'a, StyleType> {
    Text::new(s.into()).size(S).class(class)
}

/// Single-line cell, cut at its edge
fn cell<'a>(
    s: impl Into<String>,
    width: impl Into<Length>,
    class: TextType,
) -> Container<'a, Message, StyleType> {
    Container::new(txt(s, class).wrapping(Wrapping::None))
        .width(width)
        .clip(true)
}

fn seg<'a>(
    label: impl Into<String>,
    active: bool,
    m: PacketsMessage,
) -> button::Button<'a, Message, StyleType> {
    button(txt(label, TextType::Standard).align_x(Alignment::Center))
        .padding([2, 8])
        .class(if active {
            ButtonType::BorderedRoundSelected
        } else {
            ButtonType::BorderedRound
        })
        .on_press(pk(m))
}

fn tip<'a>(e: impl Into<El<'a>>, text: &'a str) -> Tooltip<'a, Message, StyleType> {
    Tooltip::new(e, Text::new(text).size(S), tooltip::Position::Bottom)
        .gap(4)
        .class(ContainerType::Tooltip)
}

fn scroll<'a>(c: impl Into<El<'a>>) -> Scrollable<'a, Message, StyleType> {
    Scrollable::with_direction(c, Direction::Vertical(ScrollbarType::properties()))
        .width(Length::Fill)
        .height(Length::Fill)
}

fn box_<'a>(c: impl Into<El<'a>>) -> Container<'a, Message, StyleType> {
    Container::new(c)
        .padding(6)
        .width(Length::Fill)
        .height(Length::Fill)
        .class(ContainerType::BorderedRound)
}

fn search<'a>(
    hint: &str,
    value: &str,
    f: impl Fn(String) -> PacketsMessage + 'a,
) -> TextInput<'a, Message, StyleType> {
    TextInput::new(hint, value)
        .on_input(move |s| pk(f(s)))
        .padding([3, 8])
        .size(S)
        .width(300)
}

pub fn packets_page(sniffer: &Sniffer) -> Container<'_, Message, StyleType> {
    let st = &sniffer.packets;
    let style = sniffer.conf.settings.style;
    let body: El = match &st.engine {
        None => Container::new(
            txt(
                "This source sends traffic summaries, not packets. Pick a network adapter or a capture file on the start screen to look inside packets.",
                TextType::Dimmed,
            )
            .size(FONT_SIZE_FOOTER),
        )
        .center(Length::Fill)
        .into(),
        Some(e) => {
            let core = e.read();
            let main: El = match st.tab {
                Tab::List => list_view(st, &core, style),
                Tab::Talks => talks_view(st),
                Tab::Activity => activity_view(st, &core),
                Tab::Findings => findings_view(st),
                Tab::Protocols => protocols_view(&core, style),
                Tab::Files => files_view(st),
                Tab::Stream => st.stream.as_ref().map_or_else(|| Space::new().into(), |v| stream_view(st, v)),
            };
            Column::new().spacing(5).push(toolbar(st, &core)).push(main).into()
        }
    };
    Container::new(
        Column::new()
            .push(get_pages_tabs(RunningPage::Packets, sniffer))
            .push(Container::new(body).padding([6, 10]).height(Length::Fill)),
    )
    .height(Length::Fill)
}

fn toolbar<'a>(st: &'a PacketsState, core: &Core) -> El<'a> {
    let tab = |label: &str, t: Tab| seg(label, st.tab == t, PacketsMessage::Open(t));
    let mut left = Row::new()
        .spacing(4)
        .align_y(Alignment::Center)
        .push(tab("Packets", Tab::List))
        .push(tab("Conversations", Tab::Talks))
        .push(tab("Activity", Tab::Activity))
        .push(tab(
            &format!("Findings ({})", st.findings.len()),
            Tab::Findings,
        ))
        .push(tab("Protocols", Tab::Protocols))
        .push(tab("Files", Tab::Files));
    if let Some(v) = &st.stream {
        left = left.push(tab(&format!("Stream {}", v.id), Tab::Stream));
    }
    let skipped = st
        .engine
        .as_ref()
        .map_or(0, crate::packets::engine::Engine::skipped);
    let mut count = format!("{} packets", core.total());
    if core.evicted > 0 {
        count = format!("{count}, oldest {} dropped", core.evicted);
    }
    if skipped > 0 {
        count = format!("{count}, {skipped} skipped");
    }
    let right = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(txt(count, TextType::Dimmed))
        .push(tip(
            Row::new()
                .spacing(5)
                .align_y(Alignment::Center)
                .push(
                    Slider::new(64..=2048u32, st.limit_mb, |v| {
                        pk(PacketsMessage::LimitMb(v))
                    })
                    .step(64u32)
                    .width(70),
                )
                .push(
                    txt(
                        format!("{} / {} MB", core.bytes / 1_000_000, st.limit_mb),
                        TextType::Standard,
                    )
                    .width(92),
                ),
            "Memory for packets. When it is full the oldest ones are dropped",
        ))
        .push(tip(
            Toggler::new(st.recording)
                .label("Record")
                .text_size(S)
                .size(16)
                .spacing(5)
                .width(Length::Shrink)
                .on_toggle(|b| pk(PacketsMessage::Record(b))),
            "Keep whole packets in memory. Off saves CPU and memory, the other tabs go on working",
        ))
        .push(tip(
            seg("Clear", false, PacketsMessage::Clear),
            "Forget all packets and start over",
        ));
    Row::new()
        .align_y(Alignment::Center)
        .push(left)
        .push(Space::new().width(Length::Fill))
        .push(right)
        .into()
}

/// Filters one click away: label, expression
const QUICK: &[(&str, &str)] = &[
    ("Problems", "bad"),
    ("DNS", "dns"),
    ("Web", "(http || tls || quic)"),
    ("TCP", "tcp"),
    ("UDP", "udp"),
    ("Outgoing", "dir == out"),
    ("Incoming", "dir == in"),
    ("Internet", "!local"),
    ("No broadcast", "!broadcast"),
    ("Passwords", "credentials"),
    ("Marked", "marked"),
    ("Without VenSniffer", "!(process == \"vensniffer\")"),
];

/// Adds a condition to a filter, or takes it out when it is there already
fn toggled(filter: &str, term: &str) -> (bool, String) {
    let terms: Vec<&str> = filter.split(" && ").filter(|t| !t.is_empty()).collect();
    if terms.contains(&term) {
        return (
            true,
            terms
                .into_iter()
                .filter(|t| *t != term)
                .collect::<Vec<_>>()
                .join(" && "),
        );
    }
    if filter.is_empty() {
        return (false, term.to_string());
    }
    let old = if filter.contains("||") && !filter.starts_with('(') {
        format!("({filter})")
    } else {
        filter.to_string()
    };
    (false, format!("{old} && {term}"))
}

fn filter_bar<'a>(st: &'a PacketsState, core: &Core) -> El<'a> {
    let input = TextInput::new(
        "Filter: a word, an address, a port, or an expression like  tcp.port == 443 && process == \"firefox\"",
        &st.input,
    )
    .id(FILTER_ID)
    .on_input(|s| pk(PacketsMessage::Input(s)))
    .on_submit(pk(PacketsMessage::Apply))
    .padding([4, 9])
    .size(S + 1.0)
    .width(Length::Fill)
    .class(if st.mistake().is_some() {
        TextInputType::Error
    } else if st.applied.is_empty() {
        TextInputType::Standard
    } else {
        TextInputType::Good
    });
    let shown = match core.progress() {
        Some(p) => format!("searching {:.0}%", p * 100.0),
        None if st.applied.is_empty() => format!("{} shown", core.shown()),
        None => format!("{} of {} shown", core.shown(), core.packets.len()),
    };
    let row = Row::new()
        .spacing(5)
        .align_y(Alignment::Center)
        .push(input)
        .push(
            txt(shown, TextType::Subtitle)
                .width(170)
                .align_x(Alignment::Center),
        )
        .push(tip(
            seg("x", false, PacketsMessage::ClearFilter),
            "Show everything",
        ))
        .push(tip(
            seg("Save filter", false, PacketsMessage::SaveFilter),
            "Keep this filter as a button",
        ))
        .push(Text::new("Export").size(S).class(TextType::Dimmed))
        .push(tip(
            seg("pcapng", false, PacketsMessage::Export(Format::Pcapng)),
            "Packets in the list, with your notes and the process names, for Wireshark and others",
        ))
        .push(tip(
            seg("CSV", false, PacketsMessage::Export(Format::Csv)),
            "Table of the packets in the list",
        ))
        .push(tip(
            seg("JSON", false, PacketsMessage::Export(Format::Json)),
            "Table of the packets in the list",
        ));
    let row = if st.has_wireshark {
        row.push(tip(
            seg("Wireshark", false, PacketsMessage::Wireshark),
            "Open the packets in the list in Wireshark",
        ))
    } else {
        row
    };

    // the line below helps with whatever is going on: a mistake, typing, or nothing in particular
    let help: El = if let Some(e) = st.mistake() {
        let mut r = Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(txt(e.message.clone(), TextType::Danger));
        if let Some(f) = &e.fix {
            r = r.push(seg(format!("Use {f}"), true, PacketsMessage::Fix));
        }
        r.into()
    } else if !st.suggestions.is_empty() {
        let mut r = Row::new().spacing(5).align_y(Alignment::Center);
        for (name, desc) in &st.suggestions {
            r = r.push(tip(seg(*name, false, PacketsMessage::Suggest(name)), desc));
        }
        Container::new(r).clip(true).into()
    } else {
        let mut r = Row::new().spacing(5).align_y(Alignment::Center);
        for (label, expr) in QUICK {
            let (on, next) = toggled(&st.applied, expr);
            r = r.push(seg(*label, on, PacketsMessage::SetFilter(next)));
        }
        for f in &st.saved {
            r = r.push(
                mouse_area(tip(
                    seg(
                        clip(f, 24),
                        st.applied == *f,
                        PacketsMessage::SetFilter(f.clone()),
                    ),
                    "Your filter. Right click removes the button",
                ))
                .on_right_press(pk(PacketsMessage::ForgetFilter(f.clone()))),
            );
        }
        if let Some(reading) = &st.reading {
            r = r.push(txt(
                format!("Understood as: {}", clip(reading, 60)),
                TextType::Subtitle,
            ));
        }
        Container::new(r.wrap()).into()
    };
    let mut col = Column::new().spacing(4).push(row).push(help);
    if let Some((t, good, _)) = &st.toast {
        col = col.push(txt(
            t.clone(),
            if *good {
                TextType::Incoming
            } else {
                TextType::Danger
            },
        ));
    }
    if let Some((no, text)) = &st.note {
        col = col.push(
            Row::new()
                .spacing(6)
                .align_y(Alignment::Center)
                .push(txt(format!("Note for packet {no}"), TextType::Subtitle))
                .push(
                    TextInput::new("What did you find out?", text)
                        .id("packet-note")
                        .on_input(|s| pk(PacketsMessage::NoteInput(s)))
                        .on_submit(pk(PacketsMessage::NoteSave))
                        .padding([3, 8])
                        .size(S)
                        .width(Length::Fill),
                )
                .push(seg("Save", true, PacketsMessage::NoteSave)),
        );
    }
    col.into()
}

// ---------------------------------------------------------------------------------------------
// Packet list

fn list_view<'a>(st: &'a PacketsState, core: &Core, style: StyleType) -> El<'a> {
    let col = Column::new()
        .spacing(5)
        .push(filter_bar(st, core))
        .push(timeline(st, core));
    if core.packets.is_empty() {
        let text = if st.recording {
            "Waiting for packets"
        } else {
            "Recording is off. Switch it on to see packets here"
        };
        return col
            .push(
                Container::new(txt(text, TextType::Dimmed).size(FONT_SIZE_FOOTER))
                    .center(Length::Fill),
            )
            .into();
    }
    if st.details && st.detail.is_some() {
        let grid = PaneGrid::new(&st.panes, move |_, pane, _| {
            pane_grid::Content::new(match pane {
                Pane::List => table(st, style),
                Pane::Tree => tree(st),
                Pane::Bytes => bytes(st),
            })
        })
        .spacing(6)
        .min_size(90)
        .on_resize(8, |r| pk(PacketsMessage::Resized(r)));
        col.push(grid).into()
    } else {
        col.push(table(st, style)).into()
    }
}

fn timeline<'a>(st: &PacketsState, core: &Core) -> El<'a> {
    let rows = st.rows.get().max(1);
    let first = first_row(st, core);
    let view = core
        .shown_at(first)
        .zip(core.shown_at((first + rows).min(core.shown()).saturating_sub(1)))
        .map(|(a, b)| (a.us, b.us));
    let t = Timeline {
        slices: core.timeline.slices.clone(),
        start_us: core.timeline.start_us,
        width_us: core.timeline.width_us,
        view: view.filter(|_| core.timeline.end_us() > core.timeline.start_us),
        selected: st.selected.and_then(|n| core.get(n)).map(|p| p.us),
    };
    Canvas::new(t).width(Length::Fill).height(36).into()
}

fn first_row(st: &PacketsState, core: &Core) -> usize {
    let end = core.shown().saturating_sub(st.rows.get());
    if st.tail {
        end
    } else {
        core.position(st.top).min(end)
    }
}

struct Cols {
    no: f32,
    time: f32,
    addr: f32,
    proto: f32,
    len: f32,
    process: f32,
}

fn cols(width: f32, clock: bool) -> Cols {
    let wide = width > 1000.0;
    Cols {
        no: 62.0,
        time: if clock { 100.0 } else { 84.0 },
        addr: if wide { 210.0 } else { 165.0 },
        proto: 82.0,
        len: 50.0,
        process: if width > 820.0 { 112.0 } else { 0.0 },
    }
}

fn table(st: &PacketsState, style: StyleType) -> El<'_> {
    Responsive::new(move |area| {
        let Some(e) = &st.engine else {
            return Space::new().into();
        };
        let core = e.read();
        let c = cols(area.width, st.time == TimeMode::Clock);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rows = ((area.height - ROW - 13.0) / ROW).max(1.0) as usize;
        st.rows.set(rows);
        let first = first_row(st, &core);
        let stream = st.selected.and_then(|n| core.get(n)).and_then(|p| p.stream);

        let time_next = match st.time {
            TimeMode::Relative => (TimeMode::Delta, "Time"),
            TimeMode::Delta => (TimeMode::Clock, "Since last"),
            TimeMode::Clock => (TimeMode::Relative, "Clock"),
        };
        let head = |s: &str, w: f32| cell(s, w, TextType::Subtitle);
        let link = |s: &str, w: f32, m: PacketsMessage| {
            mouse_area(cell(format!("{s} *"), w, TextType::Subtitle)).on_press(pk(m)).interaction(iced::mouse::Interaction::Pointer)
        };
        let mut header = Row::new()
            .spacing(6)
            .padding([0, 5])
            .height(ROW)
            .push(head("No", c.no))
            .push(tip(link(time_next.1, c.time, PacketsMessage::Time(time_next.0)), "Click to switch between time since start, time since the packet before, and clock time"))
            .push(tip(link("Source", c.addr, PacketsMessage::Names), "Click to switch between names and addresses"))
            .push(head("Destination", c.addr))
            .push(head("Protocol", c.proto))
            .push(head("Size", c.len));
        if c.process > 0.0 {
            header = header.push(head("Program", c.process));
        }
        header = header
            .push(cell("What it says", Length::Fill, TextType::Subtitle))
            .push(tip(seg("Details", st.details, PacketsMessage::Details), "Show or hide the panes below"))
            .push(tip(seg("Newest", st.tail, PacketsMessage::Tail), "Follow new packets as they arrive"));

        let mut list = Column::new();
        for i in first..(first + rows).min(core.shown()) {
            let Some(p) = core.shown_at(i) else { break };
            let before = if st.time == TimeMode::Delta && i > 0 { core.shown_at(i - 1).map(|p| p.us) } else { None };
            list = list.push(packet_row(st, &core, p, before, &c, stream, style));
        }
        if core.shown() == 0 {
            list = list.push(
                Container::new(txt("No packet matches this filter", TextType::Dimmed)).center_x(Length::Fill).padding(20),
            );
        }
        let ruler = Ruler {
            first,
            rows,
            total: core.shown(),
            marks: core.marks.keys().take(500).map(|n| core.position(*n)).collect(),
            selected: st.selected.map(|n| core.position(n)),
        };
        let wheel = |d: ScrollDelta| {
            pk(PacketsMessage::Scroll(match d {
                ScrollDelta::Lines { y, .. } => -y * 3.0,
                ScrollDelta::Pixels { y, .. } => -y / ROW,
            }))
        };
        box_(
            Column::new().push(header).push(
                Row::new()
                    .push(
                        mouse_area(Container::new(list).width(Length::Fill).height(Length::Fill).clip(true)).on_scroll(wheel),
                    )
                    .push(Canvas::new(ruler).width(11).height(Length::Fill)),
            ),
        )
        .into()
    })
    .into()
}

/// How an end of a conversation is shown: names are easier to read than addresses
fn end_name(st: &PacketsState, p: &Packet, s: Option<&Stream>, src: bool, width: f32) -> String {
    let addr = || p.end(src);
    let Some(s) = s.filter(|_| st.names) else {
        return addr();
    };
    let side = if src {
        usize::from(p.side)
    } else {
        1 - usize::from(p.side)
    };
    let port = s.ends[side].1;
    if s.local == Some(side) {
        return format!("this PC:{port}");
    }
    match &s.host {
        // a long name is cut in the middle of the line, never the port after it
        Some(h) if s.local.is_some() || side == 1 => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let room = (width / (FONT * 0.5)) as usize;
            let port = format!(":{port}");
            format!("{}{port}", clip(h, room.saturating_sub(port.len())))
        }
        _ => addr(),
    }
}

fn packet_row<'a>(
    st: &PacketsState,
    core: &Core,
    p: &Packet,
    before: Option<i64>,
    c: &Cols,
    stream: Option<u32>,
    style: StyleType,
) -> El<'a> {
    let s = p.stream.and_then(|s| core.streams.get(&s));
    let owner = s.and_then(|s| s.owner.as_ref());
    let mark = core.marks.get(&p.no);
    let (family, bad) = row_family(p);
    let ext = style.get_extension();
    let palette = style.get_palette();
    let color = if bad {
        ext.red_alert_color
    } else {
        family_color(family, &style)
    };
    let selected = st.selected == Some(p.no);
    let background = if mark.is_some_and(|m| m.marked) {
        Color {
            a: 0.32,
            ..palette.starred
        }
    } else if selected {
        Color {
            a: 0.38,
            ..palette.secondary
        }
    } else if stream.is_some() && p.stream == stream {
        Color {
            a: 0.17,
            ..palette.secondary
        }
    } else {
        Color {
            a: if bad { 0.16 } else { 0.05 },
            ..color
        }
    };
    let time = match st.time {
        TimeMode::Relative => format!("{:.4}", secs(p.us - core.start_us.unwrap_or(p.us))),
        TimeMode::Delta => {
            before.map_or_else(|| "-".to_string(), |b| format!("+{:.4}", secs(p.us - b)))
        }
        TimeMode::Clock => clock(p.us, false),
    };
    let menu = |e: Container<'a, Message, StyleType>, expr: String| -> El<'a> {
        mouse_area(e)
            .on_right_press(pk(PacketsMessage::Menu(Spot::Cell(p.no, expr))))
            .into()
    };
    let mut row = Row::new()
        .spacing(6)
        .padding([0, 5])
        .height(ROW)
        .align_y(Alignment::Center)
        .push(menu(
            cell(p.no.to_string(), c.no, TextType::Dimmed),
            String::new(),
        ))
        .push(menu(cell(time, c.time, TextType::Dimmed), String::new()))
        .push(menu(
            cell(end_name(st, p, s, true, c.addr), c.addr, TextType::Standard),
            cell_filter(p, true),
        ))
        .push(menu(
            cell(
                end_name(st, p, s, false, c.addr),
                c.addr,
                TextType::Standard,
            ),
            cell_filter(p, false),
        ))
        .push(menu(
            cell(p.proto.label(), c.proto, TextType::Custom(color)),
            p.proto.filter().to_string(),
        ))
        .push(menu(
            cell(p.olen.to_string(), c.len, TextType::Dimmed),
            format!("frame.len == {}", p.olen),
        ));
    if c.process > 0.0 {
        let name = owner.map(|o| o.name.to_string()).unwrap_or_default();
        let expr = if name.is_empty() {
            String::new()
        } else {
            format!("process == \"{name}\"")
        };
        row = row.push(menu(cell(name, c.process, TextType::Subtitle), expr));
    }
    let mut info = String::new();
    if let Some(m) = mark.filter(|m| !m.note.is_empty()) {
        info = format!("[{}] ", m.note);
    }
    for f in p.flags.iter().filter(|f| f.2) {
        info = format!("{info}[{}] ", f.3);
    }
    info.push_str(&p.info);
    let class = if bad {
        TextType::Custom(color)
    } else {
        TextType::Standard
    };
    row = row.push(menu(
        cell(clip(&info, 300), Length::Fill, class),
        String::new(),
    ));
    mouse_area(
        Container::new(row)
            .width(Length::Fill)
            .class(ContainerType::Row(background, selected)),
    )
    .on_press(pk(PacketsMessage::Select(p.no)))
    .into()
}

#[allow(clippy::cast_precision_loss)]
fn secs(us: i64) -> f64 {
    us as f64 / 1e6
}

fn tree(st: &PacketsState) -> El<'_> {
    let Some(d) = &st.detail else {
        return Space::new().into();
    };
    let mut words = Column::new().spacing(2);
    for (i, w) in d.words.iter().enumerate() {
        words = words.push(txt(
            w.clone(),
            if i == 0 {
                TextType::Title
            } else {
                TextType::Outgoing
            },
        ));
    }
    let mut actions = Row::new().spacing(5).align_y(Alignment::Center);
    if let Some(id) = d.stream {
        actions = actions.push(tip(
            seg("Follow", false, PacketsMessage::Follow(id)),
            "Read the whole conversation (double click on a row does the same)",
        ));
    }
    actions = actions
        .push(tip(
            seg("Open all", false, PacketsMessage::FoldAll(true)),
            "Open every line",
        ))
        .push(tip(
            seg("Close all", false, PacketsMessage::FoldAll(false)),
            "Close every line",
        ));
    if st.has_tshark {
        let (label, on) = match d.deep {
            Deep::Loading => ("Decoding", true),
            Deep::On => ("Deep decode", true),
            _ => ("Deep decode", false),
        };
        actions = actions.push(tip(
            seg(label, on, PacketsMessage::Deep(d.no)),
            "Let tshark read this packet: it knows thousands of protocols",
        ));
    }
    if let Deep::Failed(e) = &d.deep {
        actions = actions.push(txt(e.clone(), TextType::Danger));
    }
    if let Some(n) = d.node.and_then(|i| d.nodes.get(i))
        && crate::packets::fields::find(&n.field).is_some()
        && let Some(e) = expression(&n.field, &n.val)
    {
        actions = actions.push(tip(
            seg(
                clip(&e, 44),
                false,
                PacketsMessage::Combine(crate::packets::state::Join::Replace, e),
            ),
            "Filter by the selected line",
        ));
    }

    let mut col = Column::new().width(Length::Fill);
    for (i, open) in visible(&d.nodes, &st.open).into_iter().take(3000) {
        let n = &d.nodes[i];
        let class = match n.mood {
            Mood::Bad => TextType::Danger,
            Mood::Warn => TextType::Outgoing,
            Mood::Derived => TextType::Subtitle,
            Mood::Plain if n.depth == 0 => TextType::Title,
            Mood::Plain => TextType::Standard,
        };
        let sign = match open {
            Some(true) => "- ",
            Some(false) => "+ ",
            None => "  ",
        };
        let selected = d.node == Some(i);
        let palette = Color {
            a: if selected { 0.4 } else { 0.0 },
            ..Color::from_rgb8(0xa8, 0x55, 0xf7)
        };
        let line = Container::new(
            Row::new()
                .push(Space::new().width(f32::from(n.depth) * 15.0))
                .push(txt(sign, TextType::Dimmed))
                .push(txt(clip(&n.label, 500), class).wrapping(Wrapping::WordOrGlyph)),
        )
        .width(Length::Fill)
        .padding([1, 4])
        .class(ContainerType::Row(palette, false));
        let press = if open.is_some() {
            PacketsMessage::Fold(i)
        } else {
            PacketsMessage::Node(i)
        };
        col = col.push(
            mouse_area(line)
                .on_press(pk(press))
                .on_right_press(pk(PacketsMessage::Menu(Spot::Node(i)))),
        );
    }
    box_(
        Column::new()
            .spacing(5)
            .push(words)
            .push(actions.wrap())
            .push(scroll(col)),
    )
    .into()
}

fn bytes(st: &PacketsState) -> El<'_> {
    let Some(d) = &st.detail else {
        return Space::new().into();
    };
    let mut head = Row::new().spacing(5).align_y(Alignment::Center);
    for (i, (name, _)) in d.bufs.iter().enumerate() {
        head = head.push(seg(name.clone(), d.buf == i, PacketsMessage::Buffer(i)));
    }
    let picked = d
        .node
        .and_then(|i| d.nodes.get(i))
        .filter(|n| n.buf == d.buf && n.len > 0);
    let mark = picked.map_or((0, 0), |n| (n.start, n.len));
    if let Some(n) = picked {
        head = head.push(txt(
            format!(
                "{} at {}, {} bytes",
                clip(n.label.split(':').next().unwrap_or(""), 34),
                n.start,
                n.len
            ),
            TextType::Subtitle,
        ));
    }
    let Some((_, data)) = d.bufs.get(d.buf) else {
        return Space::new().into();
    };
    let canvas = Canvas::new(Bytes {
        data: data.clone(),
        buf: d.buf,
        top: d.top,
        mark,
    })
    .width(Length::Fixed(Bytes::WIDTH))
    .height(Length::Fill);
    box_(Column::new().spacing(5).push(head.wrap()).push(canvas)).into()
}

/// Context menu, drawn over the whole window at the pointer
pub fn menu_overlay<'a>(content: El<'a>, st: &'a PacketsState) -> El<'a> {
    let Some(m) = &st.menu else {
        return content;
    };
    let layer = Responsive::new(move |area| {
        const W: f32 = 270.0;
        #[allow(clippy::cast_precision_loss)]
        let h = m.items.len() as f32 * 25.0 + 36.0;
        let x = m.at.x.min(area.width - W - 6.0).max(0.0);
        let y = if m.at.y + h > area.height {
            (m.at.y - h).max(0.0)
        } else {
            m.at.y
        };
        let mut col = Column::new().push(
            Container::new(txt(m.title.clone(), TextType::Subtitle).wrapping(Wrapping::None))
                .padding([3, 8])
                .clip(true),
        );
        for (label, action) in &m.items {
            col = col.push(
                button(txt(label.clone(), TextType::Standard).wrapping(Wrapping::None))
                    .padding([3, 10])
                    .width(Length::Fill)
                    .class(ButtonType::Neutral)
                    .on_press(pk(action.clone())),
            );
        }
        let menu = Container::new(col)
            .width(W)
            .padding(3)
            .class(ContainerType::Menu);
        mouse_area(
            Container::new(pin(opaque(menu)).x(x).y(y))
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .on_press(pk(PacketsMessage::CloseMenu))
        .on_right_press(pk(PacketsMessage::CloseMenu))
        .into()
    });
    Stack::new().push(content).push(opaque(layer)).into()
}

// ---------------------------------------------------------------------------------------------
// Conversations

fn talks_view(st: &PacketsState) -> El<'_> {
    let sort = |l: &str, s: TalkSort| seg(l, st.talk_sort == s, PacketsMessage::TalkSort(s));
    let group = |l: &str, g: Group| seg(l, st.group == g, PacketsMessage::Group(g));
    let bar = Row::new()
        .spacing(5)
        .align_y(Alignment::Center)
        .push(search(
            "Search address, program, server, country",
            &st.talk_search,
            PacketsMessage::TalkSearch,
        ))
        .push(txt("Group by", TextType::Dimmed))
        .push(group("Nothing", Group::None))
        .push(group("Server", Group::Host))
        .push(group("Program", Group::Process))
        .push(group("Country", Group::Country))
        .push(Space::new().width(8))
        .push(txt("Sort by", TextType::Dimmed))
        .push(sort("Traffic", TalkSort::Bytes))
        .push(sort("Packets", TalkSort::Packets))
        .push(sort("Newest", TalkSort::Recent))
        .push(sort("Duration", TalkSort::Duration))
        .push(sort("Round trip", TalkSort::Rtt))
        .push(sort("Problems", TalkSort::Problems));
    let single = st.group == Group::None;
    let mut widths: Vec<(&str, f32)> = Vec::new();
    if single {
        widths.extend([
            ("Protocol", 84.0),
            ("Opened by", 180.0),
            ("To", 180.0),
            ("Server", 220.0),
        ]);
    } else {
        widths.extend([("Name", 330.0), ("Conversations", 100.0)]);
    }
    widths.extend([
        ("Program", 120.0),
        ("CC", 30.0),
        ("Packets", 70.0),
        ("Sent", 76.0),
        ("Received", 76.0),
        ("Duration", 76.0),
        ("Round trip", 78.0),
        ("Problems", 66.0),
        ("State", 70.0),
    ]);
    let mut head = Row::new().spacing(6).padding([0, 6]);
    for (n, w) in &widths {
        head = head.push(cell(*n, *w, TextType::Subtitle));
    }
    let mut col = Column::new();
    for t in &st.talks {
        col = col.push(talk_row(t, single));
    }
    let note = if st.talk_total > MAX_ROWS {
        format!(
            "First {MAX_ROWS} of {}. Search to narrow it down",
            st.talk_total
        )
    } else if single {
        format!(
            "{} conversations. Click one to read it, right click to see its packets",
            st.talk_total
        )
    } else {
        format!("{} groups. Click one to see its packets", st.talk_total)
    };
    Column::new()
        .spacing(5)
        .push(bar.wrap())
        .push(box_(Column::new().spacing(3).push(head).push(scroll(col))))
        .push(txt(note, TextType::Dimmed))
        .into()
}

fn talk_row<'a>(t: &Talk, single: bool) -> El<'a> {
    let mut r = Row::new().spacing(6).padding([2, 6]);
    if single {
        r = r
            .push(cell(
                t.proto.map_or("", Proto::label),
                84.0,
                TextType::Incoming,
            ))
            .push(cell(t.from.clone(), 180.0, TextType::Standard))
            .push(cell(t.to.clone(), 180.0, TextType::Standard))
            .push(cell(t.host.clone(), 220.0, TextType::Title));
    } else {
        r = r
            .push(cell(t.from.clone(), 330.0, TextType::Title))
            .push(cell(t.count.to_string(), 100.0, TextType::Standard));
    }
    let bad = if t.problems > 0 {
        TextType::Danger
    } else {
        TextType::Dimmed
    };
    r = r
        .push(cell(t.process.clone(), 120.0, TextType::Subtitle))
        .push(cell(t.country.clone(), 30.0, TextType::Dimmed))
        .push(cell(t.packets.to_string(), 70.0, TextType::Standard))
        .push(cell(size(t.up), 76.0, TextType::Outgoing))
        .push(cell(size(t.down), 76.0, TextType::Incoming))
        .push(cell(ms(t.end_us - t.start_us), 76.0, TextType::Dimmed))
        .push(cell(
            t.rtt_us.map_or_else(|| "-".to_string(), ms),
            78.0,
            TextType::Dimmed,
        ))
        .push(cell(t.problems.to_string(), 66.0, bad))
        .push(cell(t.state, 70.0, TextType::Dimmed));
    let click = match t.id {
        Some(id) => PacketsMessage::Follow(id),
        None if t.filter.is_empty() => PacketsMessage::CloseMenu,
        None => PacketsMessage::SetFilter(t.filter.clone()),
    };
    let mut b = mouse_area(
        button(r)
            .padding(0)
            .width(Length::Fill)
            .class(ButtonType::Neutral)
            .on_press(pk(click)),
    );
    if !t.filter.is_empty() {
        b = b.on_right_press(pk(PacketsMessage::SetFilter(t.filter.clone())));
    }
    b.into()
}

// ---------------------------------------------------------------------------------------------
// Activity

fn activity_view<'a>(st: &'a PacketsState, core: &Core) -> El<'a> {
    let kind = |l: &str, k: Option<Act>| seg(l, st.act_kind == k, PacketsMessage::ActKind(k));
    let mut bar = Row::new()
        .spacing(5)
        .align_y(Alignment::Center)
        .push(search(
            "Search name, program, answer",
            &st.act_search,
            PacketsMessage::ActSearch,
        ))
        .push(kind("All", None));
    for a in Act::ALL {
        bar = bar.push(kind(a.label(), Some(a)));
    }
    bar = bar.push(tip(
        Toggler::new(st.show_own)
            .label("Own lookups")
            .text_size(S)
            .size(16)
            .spacing(5)
            .width(Length::Shrink)
            .on_toggle(|b| pk(PacketsMessage::ShowOwn(b))),
        "VenSniffer looks up the names of addresses it sees. Off hides those lookups",
    ));
    bar = bar.push(txt(
        "Each line is one request with its answer. Click to see the packet",
        TextType::Dimmed,
    ));
    let head = Row::new()
        .spacing(6)
        .padding([0, 6])
        .push(cell("Time", 100.0, TextType::Subtitle))
        .push(cell("Kind", 46.0, TextType::Subtitle))
        .push(cell("Program", 120.0, TextType::Subtitle))
        .push(cell("Request", Length::FillPortion(4), TextType::Subtitle))
        .push(cell("Answer after", 90.0, TextType::Subtitle))
        .push(cell("Answer", Length::FillPortion(5), TextType::Subtitle));
    let mut col = Column::new();
    for (a, who) in &st.activity {
        let slow = a.ms.is_some_and(|m| m > 500.0);
        let r = Row::new()
            .spacing(6)
            .padding([2, 6])
            .push(cell(clock(a.us, false), 100.0, TextType::Dimmed))
            .push(cell(a.kind.label(), 46.0, TextType::Incoming))
            .push(cell(who.clone(), 120.0, TextType::Subtitle))
            .push(cell(
                clip(&a.name, 200),
                Length::FillPortion(4),
                TextType::Title,
            ))
            .push(cell(
                a.ms.map_or_else(
                    || "-".to_string(),
                    |m| {
                        if m < 10.0 {
                            format!("{m:.1} ms")
                        } else {
                            format!("{m:.0} ms")
                        }
                    },
                ),
                90.0,
                if slow {
                    TextType::Danger
                } else {
                    TextType::Dimmed
                },
            ))
            .push(cell(
                clip(&a.detail, 300),
                Length::FillPortion(5),
                if a.bad {
                    TextType::Danger
                } else {
                    TextType::Standard
                },
            ));
        col = col.push(
            button(r)
                .padding(0)
                .width(Length::Fill)
                .class(ButtonType::Neutral)
                .on_press_maybe(core.get(a.no).map(|_| pk(PacketsMessage::Show(a.no)))),
        );
    }
    if st.activity.is_empty() {
        col = col.push(txt("Nothing yet", TextType::Dimmed));
    }
    Column::new()
        .spacing(5)
        .push(bar.wrap())
        .push(box_(Column::new().spacing(3).push(head).push(scroll(col))))
        .into()
}

// ---------------------------------------------------------------------------------------------
// Findings

fn severity_class(s: Severity) -> TextType {
    match s {
        Severity::Critical | Severity::High => TextType::Danger,
        Severity::Medium => TextType::Outgoing,
        Severity::Low => TextType::Incoming,
        Severity::Info => TextType::Dimmed,
    }
}

fn findings_view(st: &PacketsState) -> El<'_> {
    if st.findings.is_empty() {
        return box_(
            Container::new(
                txt(
                    "Nothing suspicious so far.\n\nThis view watches the traffic for passwords in clear text, ARP spoofing, port scans, regular check-ins of malware, data hidden in DNS or pings, programs downloaded without encryption, bad certificates, outdated encryption, rogue DHCP servers and lossy connections.",
                    TextType::Dimmed,
                )
                .align_x(Alignment::Center),
            )
            .center(Length::Fill),
        )
        .into();
    }
    let mut col = Column::new().spacing(6).padding(Padding::ZERO.right(12));
    for f in st.findings.iter().take(MAX_ROWS) {
        let mut facts = Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(seg(
                "Show packets",
                false,
                PacketsMessage::SetFilter(f.filter.clone()),
            ))
            .push(seg(
                format!("First: packet {}", f.first_no),
                false,
                PacketsMessage::Show(f.first_no),
            ));
        if f.count > 1 {
            facts = facts.push(txt(format!("seen {} times", f.count), TextType::Dimmed));
        }
        facts = facts.push(txt(
            format!("last at {}", clock(f.last_us, false)),
            TextType::Dimmed,
        ));
        if let Some(o) = &f.owner {
            facts = facts.push(txt(format!("program {o}"), TextType::Subtitle));
        }
        if !f.mitre.is_empty() {
            facts = facts.push(txt(format!("ATT&CK {}", f.mitre), TextType::Subtitle));
        }
        col = col.push(
            Container::new(
                Column::new()
                    .spacing(4)
                    .push(
                        Row::new()
                            .spacing(8)
                            .align_y(Alignment::Center)
                            .push(
                                Container::new(
                                    txt(f.severity.label(), severity_class(f.severity))
                                        .width(70)
                                        .align_x(Alignment::Center),
                                )
                                .padding([1, 4])
                                .class(ContainerType::Hud),
                            )
                            .push(
                                txt(f.title.clone(), severity_class(f.severity))
                                    .size(FONT_SIZE_FOOTER),
                            ),
                    )
                    .push(txt(f.detail.clone(), TextType::Standard))
                    .push(txt(f.advice, TextType::Subtitle))
                    .push(facts.wrap()),
            )
            .padding(8)
            .width(Length::Fill)
            .class(ContainerType::BorderedRound),
        );
    }
    scroll(col).into()
}

// ---------------------------------------------------------------------------------------------
// Protocols

fn protocols_view<'a>(core: &Core, style: StyleType) -> El<'a> {
    let mut rows: Vec<(Proto, u64, u64)> =
        core.protos.iter().map(|(p, v)| (*p, v.0, v.1)).collect();
    rows.sort_by_key(|r| (std::cmp::Reverse(r.2), r.0));
    let total: u64 = core.total().max(1);
    let bytes = rows.iter().map(|r| r.2).max().unwrap_or(1).max(1);
    let head = Row::new()
        .spacing(8)
        .padding([0, 6])
        .push(cell("Protocol", 120.0, TextType::Subtitle))
        .push(cell("What it is", 330.0, TextType::Subtitle))
        .push(cell("Packets", 80.0, TextType::Subtitle))
        .push(cell("Share", 60.0, TextType::Subtitle))
        .push(cell("Bytes", 80.0, TextType::Subtitle))
        .push(cell("", Length::Fill, TextType::Subtitle));
    let mut col = Column::new();
    for (p, n, b) in rows {
        let color = family_color(p.family(), &style);
        #[allow(clippy::cast_possible_truncation)]
        let part = (b * 1000 / bytes).clamp(1, 1000) as u16;
        let bar = Row::new()
            .push(
                Container::new(Space::new())
                    .width(Length::FillPortion(part))
                    .height(8)
                    .class(ContainerType::Row(Color { a: 0.8, ..color }, false)),
            )
            .push(Space::new().width(Length::FillPortion(1001 - part)));
        #[allow(clippy::cast_precision_loss)]
        let share = n as f64 * 100.0 / total as f64;
        let r = Row::new()
            .spacing(8)
            .padding([2, 6])
            .align_y(Alignment::Center)
            .push(cell(p.label(), 120.0, TextType::Custom(color)))
            .push(cell(p.desc(), 330.0, TextType::Dimmed))
            .push(cell(n.to_string(), 80.0, TextType::Standard))
            .push(cell(format!("{share:.1}%"), 60.0, TextType::Standard))
            .push(cell(size(b), 80.0, TextType::Standard))
            .push(bar);
        col = col.push(
            button(r)
                .padding(0)
                .width(Length::Fill)
                .class(ButtonType::Neutral)
                .on_press(pk(PacketsMessage::SetFilter(p.filter().to_string()))),
        );
    }
    Column::new()
        .spacing(5)
        .push(box_(Column::new().spacing(3).push(head).push(scroll(col))))
        .push(txt(
            "Counts every packet since the start. Click a protocol to see its packets",
            TextType::Dimmed,
        ))
        .into()
}

// ---------------------------------------------------------------------------------------------
// Files

fn keylog_buttons(st: &PacketsState) -> El<'_> {
    let mut r = Row::new().spacing(5).align_y(Alignment::Center).push(tip(
        seg(
            st.keylog.as_ref().map_or_else(|| "Key log".to_string(), |k| format!("Key log: {} connections", k.len())),
            st.keylog.is_some(),
            PacketsMessage::PickKeyLog,
        ),
        "File with TLS secrets, to read your own encrypted traffic. Start a browser with SSLKEYLOGFILE=/path/to/file to create one",
    ));
    if st.keylog.is_some() {
        r = r.push(seg(
            "Forget it",
            false,
            PacketsMessage::KeyLog(String::new()),
        ));
    }
    r.into()
}

fn files_view(st: &PacketsState) -> El<'_> {
    let files = st.files.as_deref().map_or(&[][..], Vec::as_slice);
    let bar = Row::new()
        .spacing(6)
        .align_y(Alignment::Center)
        .push(seg(
            if st.files_loading {
                "Searching"
            } else {
                "Search again"
            },
            st.files_loading,
            PacketsMessage::Open(Tab::Files),
        ))
        .push(keylog_buttons(st))
        .push(txt(
            format!(
                "{} files in web traffic without encryption, or decrypted with a key log",
                files.len()
            ),
            TextType::Dimmed,
        ));
    let head = Row::new()
        .spacing(6)
        .padding([0, 6])
        .push(cell("Packet", 62.0, TextType::Subtitle))
        .push(cell("Server", 190.0, TextType::Subtitle))
        .push(cell("File", Length::Fill, TextType::Subtitle))
        .push(cell("Type", 150.0, TextType::Subtitle))
        .push(cell("Content", 170.0, TextType::Subtitle))
        .push(cell("Size", 76.0, TextType::Subtitle))
        .push(cell("SHA-256", 120.0, TextType::Subtitle))
        .push(cell("", 230.0, TextType::Subtitle));
    let mut col = Column::new().spacing(2);
    for (i, o) in files.iter().enumerate().take(MAX_ROWS) {
        let risky = o
            .kind
            .is_some_and(|k| k.contains("program") || k == "shell script");
        let kind = match (o.kind, o.partial) {
            (k, true) => format!("{} (cut)", k.unwrap_or("")),
            (k, false) => k.unwrap_or("").to_string(),
        };
        col = col.push(
            Row::new()
                .spacing(6)
                .padding([1, 6])
                .align_y(Alignment::Center)
                .push(cell(o.no.to_string(), 62.0, TextType::Dimmed))
                .push(cell(o.host.clone(), 190.0, TextType::Title))
                .push(cell(clip(&o.path, 200), Length::Fill, TextType::Standard))
                .push(cell(o.ctype.clone(), 150.0, TextType::Dimmed))
                .push(cell(
                    kind,
                    170.0,
                    if risky {
                        TextType::Danger
                    } else {
                        TextType::Subtitle
                    },
                ))
                .push(cell(size(o.data.len() as u64), 76.0, TextType::Standard))
                .push(cell(clip(&o.sha256, 15), 120.0, TextType::Dimmed))
                .push(
                    Row::new()
                        .spacing(4)
                        .width(230)
                        .push(seg("Packet", false, PacketsMessage::Show(o.no)))
                        .push(seg("Save", false, PacketsMessage::SaveObject(i)))
                        .push(tip(
                            button(txt("VirusTotal", TextType::Standard))
                                .padding([2, 8])
                                .class(ButtonType::BorderedRound)
                                .on_press(Message::Security(SecurityMessage::OpenUrl(format!(
                                    "https://www.virustotal.com/gui/file/{}",
                                    o.sha256
                                )))),
                            "Looks the file up by its SHA-256. The file itself stays here",
                        )),
                ),
        );
    }
    if files.is_empty() && !st.files_loading {
        col = col.push(txt("No files found. Most of the web is encrypted: load a key log to look inside your own HTTPS traffic", TextType::Dimmed));
    }
    Column::new()
        .spacing(5)
        .push(bar.wrap())
        .push(box_(Column::new().spacing(3).push(head).push(scroll(col))))
        .into()
}

// ---------------------------------------------------------------------------------------------
// One conversation

/// Text shown of a conversation. Saving writes all of it
const MAX_TEXT: usize = 160_000;

fn stream_view<'a>(st: &'a PacketsState, v: &'a StreamView) -> El<'a> {
    let mode = |l: &str, m: StreamMode| seg(l, v.mode == m, PacketsMessage::StreamMode(m));
    let side = |l: &str, s: Option<usize>| seg(l, v.side == s, PacketsMessage::StreamSide(s));
    let bar = Row::new()
        .spacing(5)
        .align_y(Alignment::Center)
        .push(mode("Text", StreamMode::Text))
        .push(mode("Hex", StreamMode::Hex))
        .push(mode("Diagram", StreamMode::Ladder))
        .push(Space::new().width(8))
        .push(side("Both sides", None))
        .push(side("Client", Some(0)))
        .push(side("Server", Some(1)))
        .push(Space::new().width(8))
        .push(
            search(
                "Find in the conversation",
                &v.search,
                PacketsMessage::StreamSearch,
            )
            .width(200),
        )
        .push(seg("Save bytes", false, PacketsMessage::StreamSave))
        .push(seg(
            "Save packets",
            false,
            PacketsMessage::ExportStream(v.id),
        ))
        .push(seg(
            "Show packets",
            false,
            PacketsMessage::SetFilter(format!("stream == {}", v.id)),
        ))
        .push(keylog_buttons(st));
    let mut facts = Row::new().spacing(6);
    for f in &v.facts {
        facts = facts.push(
            Container::new(txt(f.clone(), TextType::Standard))
                .padding([1, 6])
                .class(ContainerType::Hud),
        );
    }
    let body: El = if v.loading {
        Container::new(txt("Putting the conversation together", TextType::Dimmed))
            .center(Length::Fill)
            .into()
    } else if v.mode == StreamMode::Ladder {
        #[allow(clippy::cast_precision_loss)]
        let h = v.steps.len() as f32 * STEP + 8.0;
        let ladder = Canvas::new(Ladder {
            steps: v.steps.clone(),
            side: v.side,
        })
        .width(Length::Fill)
        .height(h);
        let ends = Row::new()
            .push(Space::new().width(150))
            .push(txt(clip(&v.ends[0], 60), TextType::Outgoing).width(Length::Fill))
            .push(txt(clip(&v.ends[1], 60), TextType::Incoming));
        Column::new()
            .spacing(4)
            .push(ends)
            .push(scroll(ladder))
            .into()
    } else {
        stream_text(v)
    };
    let mut col = Column::new()
        .spacing(5)
        .push(txt(v.title.clone(), TextType::Title).size(FONT_SIZE_FOOTER))
        .push(facts.wrap())
        .push(bar.wrap());
    if !v.data.note.is_empty() {
        let class = if v.data.decrypted {
            TextType::Incoming
        } else {
            TextType::Outgoing
        };
        col = col.push(txt(v.data.note.clone(), class));
    }
    col.push(box_(body)).into()
}

fn stream_text(v: &StreamView) -> El<'_> {
    let needle = v.search.to_lowercase();
    let mut col = Column::new().width(Length::Fill);
    let (mut used, mut hits, mut last) = (0, 0, usize::MAX);
    for c in v
        .shown
        .iter()
        .filter(|c| v.side.is_none_or(|s| s == c.side))
    {
        let class = if c.side == 0 {
            TextType::Outgoing
        } else {
            TextType::Incoming
        };
        if c.side != last || c.gap {
            last = c.side;
            let who = if c.side == 0 { "client" } else { "server" };
            let gap = if c.gap {
                ", some bytes before this are missing"
            } else {
                ""
            };
            col = col.push(
                mouse_area(txt(
                    format!("--- {who}, packet {}{gap}", c.no),
                    TextType::Dimmed,
                ))
                .on_press(pk(PacketsMessage::Show(c.no)))
                .interaction(iced::mouse::Interaction::Pointer),
            );
        }
        let left = MAX_TEXT.saturating_sub(used);
        let data = &c.data[..c.data.len().min(left)];
        used += data.len();
        let text = if v.mode == StreamMode::Hex {
            crate::packets::export::hexdump(&data[..data.len().min(16_384)])
                .lines()
                .map(ToString::to_string)
                .collect()
        } else {
            lines(data)
        };
        for l in text {
            let hit = !needle.is_empty() && l.to_lowercase().contains(&needle);
            hits += usize::from(hit);
            if !needle.is_empty() && !hit {
                continue;
            }
            col = col.push(txt(clip(&l, 2000), class).wrapping(Wrapping::WordOrGlyph));
        }
        if used >= MAX_TEXT {
            col = col.push(txt(
                "The rest is not shown here. Save bytes writes all of it",
                TextType::Dimmed,
            ));
            break;
        }
    }
    if used == 0 {
        col = col.push(txt(
            "No data in this conversation, only control packets. Diagram shows them",
            TextType::Dimmed,
        ));
    } else if !needle.is_empty() {
        col = col.push(txt(
            format!("{hits} lines with \"{}\"", v.search),
            TextType::Subtitle,
        ));
    }
    scroll(col).into()
}

#[cfg(test)]
mod tests {
    use super::toggled;

    #[test]
    fn test_quick_filters_toggle() {
        assert_eq!(toggled("", "dns"), (false, "dns".into()));
        assert_eq!(toggled("dns", "dns"), (true, String::new()));
        assert_eq!(
            toggled("tcp && bad && !local", "bad"),
            (true, "tcp && !local".into())
        );
        assert_eq!(toggled("a || b", "bad"), (false, "(a || b) && bad".into()));
        assert_eq!(
            toggled("(http || tls || quic)", "bad").1,
            "(http || tls || quic) && bad"
        );
    }

    #[test]
    fn test_quick_filters_are_valid() {
        for (label, e) in super::QUICK {
            assert!(crate::packets::filter::Filter::parse(e).is_ok(), "{label}");
        }
    }
}
