//! Drawn parts of the Packets page: timeline, bytes, scrollbar and sequence diagram

#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)]

use std::sync::Arc;

use iced::alignment::Vertical;
use iced::mouse::{Button, Cursor, Interaction, ScrollDelta};
use iced::widget::canvas::{self, Action, Frame, Geometry, Path, Stroke, Text};
use iced::widget::text::Alignment;
use iced::{Color, Event, Pixels, Point, Rectangle, Renderer, Size, mouse};

use crate::StyleType;
use crate::gui::styles::style_constants::SARASA_MONO;
use crate::gui::types::message::Message;
use crate::packets::proto::Family;
use crate::packets::record::Slice;
use crate::packets::state::{PacketsMessage, Step, clock, size};

pub const ROW: f32 = 20.0;
pub const FONT: f32 = 13.0;
const HEX_LINE: f32 = 17.0;
const HEX_FONT: f32 = 13.0;
/// The font is monospaced: half as wide as high
const CHAR: f32 = HEX_FONT * 0.5;
pub const STEP: f32 = 24.0;

fn send(m: PacketsMessage) -> Option<Action<Message>> {
    Some(Action::publish(Message::Packets(m)).and_capture())
}

/// Colour of a protocol family. Light themes get darker shades
pub fn family_color(f: Family, style: &StyleType) -> Color {
    let c = match f {
        Family::Link | Family::Network => Color::from_rgb8(0x9f, 0xb0, 0xd8),
        Family::Control => Color::from_rgb8(0xff, 0xd1, 0x66),
        Family::Transport => Color::from_rgb8(0xb9, 0xa5, 0xe8),
        Family::Names => Color::from_rgb8(0x5c, 0xd6, 0xff),
        Family::Web => Color::from_rgb8(0x6e, 0xf0, 0xa0),
        Family::Secure => Color::from_rgb8(0xc7, 0x7d, 0xff),
        Family::Files => Color::from_rgb8(0xff, 0xa9, 0x5c),
        Family::Infra => Color::from_rgb8(0x7c, 0xe0, 0xd3),
        Family::Clear => Color::from_rgb8(0xff, 0x7a, 0x8a),
        Family::Media => Color::from_rgb8(0xff, 0x8f, 0xd8),
        Family::Data => Color::from_rgb8(0xa8, 0xa0, 0xb8),
    };
    if style.get_extension().is_nightly {
        c
    } else {
        Color {
            r: c.r * 0.5,
            g: c.g * 0.5,
            b: c.b * 0.5,
            a: 1.0,
        }
    }
}

fn fade(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

fn text(frame: &mut Frame, s: impl Into<String>, at: Point, size: f32, color: Color) {
    frame.fill_text(Text {
        content: s.into(),
        position: at,
        color,
        size: Pixels(size),
        font: SARASA_MONO,
        align_y: Vertical::Center,
        ..Text::default()
    });
}

fn lines(delta: ScrollDelta) -> f32 {
    match delta {
        ScrollDelta::Lines { y, .. } => -y * 3.0,
        ScrollDelta::Pixels { y, .. } => -y / ROW,
    }
}

// ---------------------------------------------------------------------------------------------

/// Traffic over time. Click to go there, drag to show only that part
pub struct Timeline {
    pub slices: Vec<Slice>,
    pub start_us: i64,
    pub width_us: i64,
    /// Time range of the rows on screen
    pub view: Option<(i64, i64)>,
    pub selected: Option<i64>,
}

#[derive(Default)]
pub struct Drag {
    from: Option<f32>,
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
impl Timeline {
    fn total(&self) -> f32 {
        self.width_us as f32 * self.slices.len().max(1) as f32
    }

    fn time(&self, x: f32, width: f32) -> i64 {
        self.start_us + (x.clamp(0.0, width) / width * self.total()) as i64
    }

    fn x(&self, us: i64, width: f32) -> f32 {
        ((us - self.start_us) as f32 / self.total()).clamp(0.0, 1.0) * width
    }
}

#[allow(clippy::cast_precision_loss)]
impl canvas::Program<Message, StyleType> for Timeline {
    type State = Drag;

    fn update(
        &self,
        state: &mut Drag,
        event: &Event,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Option<Action<Message>> {
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(Button::Left)) => {
                let p = cursor.position_in(bounds)?;
                state.from = Some(p.x);
                Some(Action::request_redraw().and_capture())
            }
            Event::Mouse(mouse::Event::ButtonReleased(Button::Left)) => {
                let from = state.from.take()?;
                let to = cursor.position().map_or(from, |p| p.x - bounds.x);
                if (to - from).abs() < 5.0 {
                    return send(PacketsMessage::JumpTime(self.time(to, bounds.width)));
                }
                let (a, b) = (from.min(to), from.max(to));
                send(PacketsMessage::Range(
                    self.time(a, bounds.width),
                    self.time(b, bounds.width),
                ))
            }
            Event::Mouse(mouse::Event::CursorMoved { .. })
                if state.from.is_some() || cursor.is_over(bounds) =>
            {
                Some(Action::request_redraw())
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        state: &Drag,
        renderer: &Renderer,
        theme: &StyleType,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, bounds.size());
        let colors = theme.get_palette();
        let ext = theme.get_extension();
        let (w, h) = (bounds.width, bounds.height);
        f.fill_rectangle(Point::ORIGIN, bounds.size(), fade(ext.buttons_color, 0.18));
        if self.slices.is_empty() {
            return vec![f.into_geometry()];
        }
        let n = self.slices.len();
        let bars = (w / 3.0).max(1.0).min(n as f32);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bars = bars as usize;
        let sums: Vec<(f32, f32, u32)> = (0..bars)
            .map(|i| {
                let (a, b) = (i * n / bars, ((i + 1) * n / bars).max(i * n / bars + 1));
                self.slices[a..b.min(n)].iter().fold((0.0, 0.0, 0), |s, x| {
                    (
                        s.0 + x.bytes_in as f32,
                        s.1 + x.bytes_out as f32,
                        s.2 + x.bad,
                    )
                })
            })
            .collect();
        let max = sums.iter().map(|s| s.0 + s.1).fold(1.0f32, f32::max);
        // the square root keeps quiet moments visible next to a download
        let scale = |v: f32| (v / max).sqrt() * (h - 5.0);
        let bw = w / bars as f32;
        for (i, (down, up, bad)) in sums.iter().enumerate() {
            let x = i as f32 * bw;
            let all = scale(down + up);
            let part = if down + up > 0.0 {
                all * up / (down + up)
            } else {
                0.0
            };
            let bar = Size::new((bw - 0.6).max(0.8), all - part);
            f.fill_rectangle(
                Point::new(x, h - all + part),
                bar,
                fade(colors.secondary, 0.85),
            );
            f.fill_rectangle(
                Point::new(x, h - all),
                Size::new(bar.width, part),
                fade(colors.outgoing, 0.9),
            );
            if *bad > 0 {
                f.fill_rectangle(
                    Point::new(x, 0.0),
                    Size::new(bar.width.max(2.0), 3.0),
                    ext.red_alert_color,
                );
            }
        }
        if let Some((a, b)) = self.view {
            let (a, b) = (self.x(a, w), self.x(b, w));
            let r = Path::rectangle(Point::new(a, 0.5), Size::new((b - a).max(3.0), h - 1.0));
            f.fill(&r, fade(colors.text_body, 0.10));
            f.stroke(
                &r,
                Stroke::default()
                    .with_color(fade(colors.text_body, 0.55))
                    .with_width(1.0),
            );
        }
        if let Some(us) = self.selected {
            f.fill_rectangle(
                Point::new(self.x(us, w), 0.0),
                Size::new(1.5, h),
                colors.starred,
            );
        }
        if let Some(p) = cursor.position_in(bounds) {
            if let Some(from) = state.from {
                let (a, b) = (from.min(p.x), from.max(p.x));
                f.fill_rectangle(
                    Point::new(a, 0.0),
                    Size::new(b - a, h),
                    fade(colors.starred, 0.25),
                );
            }
            let us = self.time(p.x, w);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let i = ((p.x / bw) as usize).min(bars - 1);
            let label = format!(
                "{}  {}{}",
                clock(us, false),
                size_of(sums[i].0 + sums[i].1),
                if sums[i].2 > 0 {
                    format!("  {} problems", sums[i].2)
                } else {
                    String::new()
                }
            );
            let tw = label.chars().count() as f32 * 6.0 + 10.0;
            let x = if p.x + tw + 12.0 > w {
                p.x - tw - 6.0
            } else {
                p.x + 8.0
            };
            f.fill_rectangle(
                Point::new(x, 2.0),
                Size::new(tw, 17.0),
                fade(Color::BLACK, 0.75),
            );
            text(&mut f, label, Point::new(x + 5.0, 10.5), 12.0, Color::WHITE);
            f.fill_rectangle(
                Point::new(p.x, 0.0),
                Size::new(1.0, h),
                fade(colors.text_body, 0.6),
            );
        }
        vec![f.into_geometry()]
    }

    fn mouse_interaction(&self, _: &Drag, bounds: Rectangle, cursor: Cursor) -> Interaction {
        if cursor.is_over(bounds) {
            Interaction::Pointer
        } else {
            Interaction::default()
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn size_of(v: f32) -> String {
    size(v as u64)
}

// ---------------------------------------------------------------------------------------------

/// Bytes of a packet. Click one to find the field it belongs to
pub struct Bytes {
    pub data: Arc<[u8]>,
    pub buf: usize,
    pub top: usize,
    /// Highlighted range: start and length
    pub mark: (usize, usize),
}

const HEX_AT: f32 = 6.0 * CHAR + 6.0;
const TEXT_AT: f32 = HEX_AT + 16.0 * 3.0 * CHAR + CHAR * 2.0;

impl Bytes {
    pub const WIDTH: f32 = TEXT_AT + 17.0 * CHAR;

    #[allow(clippy::cast_precision_loss)]
    fn hex_x(col: usize) -> f32 {
        HEX_AT + col as f32 * 3.0 * CHAR + if col >= 8 { CHAR } else { 0.0 }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn at(&self, p: Point) -> Option<usize> {
        let line = (p.y / HEX_LINE) as usize + self.top;
        let col = if p.x >= TEXT_AT {
            ((p.x - TEXT_AT) / CHAR) as usize
        } else {
            (0..16)
                .rev()
                .find(|c| p.x >= Self::hex_x(*c) - CHAR / 2.0)?
        };
        let i = line * 16 + col;
        (col < 16 && i < self.data.len()).then_some(i)
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
impl canvas::Program<Message, StyleType> for Bytes {
    type State = ();

    fn update(
        &self,
        (): &mut (),
        event: &Event,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Option<Action<Message>> {
        let p = cursor.position_in(bounds)?;
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(Button::Left)) => {
                send(PacketsMessage::Byte(self.buf, self.at(p)?))
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) => {
                send(PacketsMessage::HexScroll(lines(*delta)))
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => Some(Action::request_redraw()),
            _ => None,
        }
    }

    fn draw(
        &self,
        (): &(),
        renderer: &Renderer,
        theme: &StyleType,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, bounds.size());
        let colors = theme.get_palette();
        let hover = cursor.position_in(bounds).and_then(|p| self.at(p));
        let body = colors.text_body;
        let (from, to) = (self.mark.0, self.mark.0 + self.mark.1);
        let rows = (bounds.height / HEX_LINE).ceil() as usize;
        for (r, chunk) in self.data.chunks(16).skip(self.top).take(rows).enumerate() {
            let base = (self.top + r) * 16;
            let y = r as f32 * HEX_LINE + HEX_LINE / 2.0;
            text(
                &mut f,
                format!("{base:05x}"),
                Point::new(0.0, y),
                HEX_FONT,
                fade(body, 0.4),
            );
            // one background per run of highlighted bytes
            let a = from.clamp(base, base + chunk.len()) - base;
            let b = to.clamp(base, base + chunk.len()) - base;
            if b > a {
                let color = fade(colors.outgoing, 0.45);
                let top = y - HEX_LINE / 2.0;
                let x = Self::hex_x(a) - 2.0;
                f.fill_rectangle(
                    Point::new(x, top),
                    Size::new(Self::hex_x(b - 1) + 2.0 * CHAR + 2.0 - x, HEX_LINE),
                    color,
                );
                f.fill_rectangle(
                    Point::new(TEXT_AT + a as f32 * CHAR, top),
                    Size::new((b - a) as f32 * CHAR, HEX_LINE),
                    color,
                );
            }
            for (c, v) in chunk.iter().enumerate() {
                let i = base + c;
                let printable = v.is_ascii_graphic() || *v == b' ';
                let color = if (from..to).contains(&i) {
                    Color::WHITE
                } else if *v == 0 {
                    fade(body, 0.35)
                } else if printable {
                    body
                } else {
                    fade(body, 0.7)
                };
                if hover == Some(i) {
                    let size = Size::new(2.0 * CHAR + 2.0, HEX_LINE);
                    f.fill_rectangle(
                        Point::new(Self::hex_x(c) - 1.0, y - HEX_LINE / 2.0),
                        size,
                        fade(colors.secondary, 0.5),
                    );
                }
                text(
                    &mut f,
                    format!("{v:02x}"),
                    Point::new(Self::hex_x(c), y),
                    HEX_FONT,
                    color,
                );
                let ch = if printable { char::from(*v) } else { '.' };
                text(
                    &mut f,
                    ch.to_string(),
                    Point::new(TEXT_AT + c as f32 * CHAR, y),
                    HEX_FONT,
                    color,
                );
            }
        }
        vec![f.into_geometry()]
    }
}

// ---------------------------------------------------------------------------------------------

/// Scrollbar of the packet list, with your marks and the selected packet drawn on it.
/// It works with positions, so a million packets scroll as well as a hundred
pub struct Ruler {
    pub first: usize,
    pub rows: usize,
    pub total: usize,
    pub marks: Vec<usize>,
    pub selected: Option<usize>,
}

#[allow(clippy::cast_precision_loss)]
impl Ruler {
    fn ratio(&self, y: f32, h: f32) -> f32 {
        let thumb = self.thumb(h);
        ((y - thumb / 2.0) / (h - thumb).max(1.0)).clamp(0.0, 1.0)
    }

    fn thumb(&self, h: f32) -> f32 {
        (self.rows as f32 / self.total.max(1) as f32 * h).clamp(24.0, h)
    }
}

#[allow(clippy::cast_precision_loss)]
impl canvas::Program<Message, StyleType> for Ruler {
    type State = bool;

    fn update(
        &self,
        held: &mut bool,
        event: &Event,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Option<Action<Message>> {
        let y = cursor.position().map(|p| p.y - bounds.y);
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(Button::Left)) if cursor.is_over(bounds) => {
                *held = true;
                send(PacketsMessage::ScrollTo(self.ratio(y?, bounds.height)))
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if *held => {
                send(PacketsMessage::ScrollTo(self.ratio(y?, bounds.height)))
            }
            Event::Mouse(mouse::Event::ButtonReleased(Button::Left)) if *held => {
                *held = false;
                None
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) if cursor.is_over(bounds) => {
                send(PacketsMessage::Scroll(lines(*delta)))
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        held: &bool,
        renderer: &Renderer,
        theme: &StyleType,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, bounds.size());
        let colors = theme.get_palette();
        let ext = theme.get_extension();
        let (w, h) = (bounds.width, bounds.height);
        f.fill_rectangle(Point::ORIGIN, bounds.size(), fade(ext.buttons_color, 0.25));
        if self.total > self.rows {
            let thumb = self.thumb(h);
            let at = self.first as f32 / (self.total - self.rows) as f32;
            let color = if *held || cursor.is_over(bounds) {
                colors.secondary
            } else {
                fade(colors.secondary, 0.55)
            };
            f.fill(
                &Path::rounded_rectangle(
                    Point::new(2.0, at.min(1.0) * (h - thumb)),
                    Size::new(w - 4.0, thumb),
                    4.0.into(),
                ),
                color,
            );
        }
        let y = |i: usize| (i as f32 + 0.5) / self.total.max(1) as f32 * h;
        for m in &self.marks {
            f.fill_rectangle(
                Point::new(0.0, y(*m) - 1.0),
                Size::new(w, 2.0),
                colors.starred,
            );
        }
        if let Some(s) = self.selected {
            f.fill_rectangle(
                Point::new(0.0, y(s) - 1.0),
                Size::new(w, 2.0),
                colors.outgoing,
            );
        }
        vec![f.into_geometry()]
    }
}

// ---------------------------------------------------------------------------------------------

/// Conversation as arrows between the two sides
pub struct Ladder {
    pub steps: Vec<Step>,
    pub side: Option<usize>,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
impl canvas::Program<Message, StyleType> for Ladder {
    type State = ();

    fn update(
        &self,
        (): &mut (),
        event: &Event,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Option<Action<Message>> {
        let p = cursor.position_in(bounds)?;
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(Button::Left)) => send(PacketsMessage::Show(
                self.steps.get((p.y / STEP) as usize)?.no,
            )),
            Event::Mouse(mouse::Event::CursorMoved { .. }) => Some(Action::request_redraw()),
            _ => None,
        }
    }

    fn draw(
        &self,
        (): &(),
        renderer: &Renderer,
        theme: &StyleType,
        bounds: Rectangle,
        cursor: Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, bounds.size());
        let colors = theme.get_palette();
        let ext = theme.get_extension();
        let (left, right) = (190.0, bounds.width - 40.0);
        for x in [left, right] {
            f.fill_rectangle(
                Point::new(x, 0.0),
                Size::new(1.5, bounds.height),
                fade(colors.text_body, 0.35),
            );
        }
        let start = self.steps.first().map_or(0, |s| s.us);
        let hover = cursor.position_in(bounds).map(|p| (p.y / STEP) as usize);
        for (i, s) in self.steps.iter().enumerate() {
            let y = i as f32 * STEP + STEP - 5.0;
            if hover == Some(i) {
                f.fill_rectangle(
                    Point::new(0.0, i as f32 * STEP),
                    Size::new(bounds.width, STEP),
                    fade(colors.secondary, 0.18),
                );
            }
            let dim = self.side.is_some_and(|x| x != s.side);
            let color = if s.bad {
                ext.red_alert_color
            } else if s.side == 0 {
                colors.outgoing
            } else {
                colors.secondary
            };
            let color = if dim { fade(color, 0.25) } else { color };
            let gap = s.us - self.steps.get(i.wrapping_sub(1)).map_or(start, |p| p.us);
            let since = (s.us - start) as f32 / 1e6;
            text(
                &mut f,
                format!("#{:<7} {since:>8.3}s", s.no),
                Point::new(4.0, y - 5.0),
                12.0,
                fade(colors.text_body, if gap > 1_000_000 { 1.0 } else { 0.55 }),
            );
            let (a, b, head) = if s.side == 0 {
                (left, right, -7.0)
            } else {
                (right, left, 7.0)
            };
            f.stroke(
                &Path::line(Point::new(a, y), Point::new(b, y)),
                Stroke::default().with_color(color).with_width(1.4),
            );
            f.fill(
                &Path::new(|p| {
                    p.move_to(Point::new(b, y));
                    p.line_to(Point::new(b + head, y - 4.0));
                    p.line_to(Point::new(b + head, y + 4.0));
                    p.close();
                }),
                color,
            );
            f.fill_text(Text {
                content: s.text.clone(),
                position: Point::new(f32::midpoint(left, right), y - 7.5),
                color: if dim {
                    fade(colors.text_body, 0.3)
                } else {
                    colors.text_body
                },
                size: Pixels(12.0),
                font: SARASA_MONO,
                align_x: Alignment::Center,
                align_y: Vertical::Center,
                ..Text::default()
            });
        }
        vec![f.into_geometry()]
    }

    fn mouse_interaction(&self, (): &(), bounds: Rectangle, cursor: Cursor) -> Interaction {
        if cursor.is_over(bounds) {
            Interaction::Pointer
        } else {
            Interaction::default()
        }
    }
}
