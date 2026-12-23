//! State of the Packets page and what its buttons do

use std::collections::HashSet;
use std::io::BufWriter;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use iced::widget::pane_grid;
use iced::{Point, Task};

use crate::gui::types::message::Message;
use crate::packets::detect::WireFinding;
use crate::packets::dissect::dissect;
use crate::packets::engine::{Core, Engine};
use crate::packets::explain::{explain, ms};
use crate::packets::export::{self, Format};
use crate::packets::fields;
use crate::packets::filter::{Filter, FilterError, Mark, expression};
use crate::packets::follow::{Chunk, Followed, Object, all_objects, follow, h2_text, is_h2};
use crate::packets::proto::{Family, Proto};
use crate::packets::record::{Act, Activity, Packet};
use crate::packets::stream::{Flags, Stream};
use crate::packets::tlsdec::KeyLog;
use crate::packets::tree::{Mood, Node, Val, clip, hex};
use crate::packets::tshark::{self, Scratch};

/// Last pointer position in the window. Kept outside the state because the event listener can
/// only be a plain function, and a message per mouse move would redraw everything
static POINTER: (AtomicU32, AtomicU32) = (AtomicU32::new(0), AtomicU32::new(0));

pub fn remember_pointer(p: Point) {
    POINTER.0.store(p.x.to_bits(), Ordering::Relaxed);
    POINTER.1.store(p.y.to_bits(), Ordering::Relaxed);
}

fn pointer() -> Point {
    Point::new(
        f32::from_bits(POINTER.0.load(Ordering::Relaxed)),
        f32::from_bits(POINTER.1.load(Ordering::Relaxed)),
    )
}

pub const FILTER_ID: &str = "packet-filter";
/// Rows the page keeps of the long tables
pub const MAX_ROWS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    List,
    Talks,
    Activity,
    Findings,
    Protocols,
    Files,
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    List,
    Tree,
    Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeMode {
    #[default]
    Relative,
    Delta,
    Clock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TalkSort {
    #[default]
    Bytes,
    Packets,
    Recent,
    Duration,
    Rtt,
    Problems,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Group {
    #[default]
    None,
    Host,
    Process,
    Country,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamMode {
    #[default]
    Text,
    Hex,
    Ladder,
}

/// How a value from the context menu joins the current filter
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Join {
    Replace,
    And,
    Or,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    StreamUp,
    StreamDown,
    Escape,
    Find,
    Mark,
    Back,
}

/// What the pointer was on when the menu was opened
#[derive(Debug, Clone, PartialEq)]
pub enum Spot {
    /// A cell of the packet list: packet, filter field and value
    Cell(u64, String),
    /// A line of the details pane
    Node(usize),
}

#[derive(Debug, Clone)]
pub enum PacketsMessage {
    Tick,
    Open(Tab),
    Record(bool),
    Clear,
    LimitMb(u32),
    Input(String),
    Apply,
    ClearFilter,
    Fix,
    Suggest(&'static str),
    SetFilter(String),
    Combine(Join, String),
    SaveFilter,
    ForgetFilter(String),
    Scroll(f32),
    ScrollTo(f32),
    JumpTime(i64),
    Range(i64, i64),
    Tail,
    Select(u64),
    Show(u64),
    Key(Key),
    Node(usize),
    Fold(usize),
    FoldAll(bool),
    Byte(usize, usize),
    Buffer(usize),
    HexScroll(f32),
    Menu(Spot),
    CloseMenu,
    Mark(u64),
    NoteOpen(u64),
    NoteInput(String),
    NoteSave,
    Names,
    ShowOwn(bool),
    Time(TimeMode),
    Resized(pane_grid::ResizeEvent),
    Details,
    Follow(u32),
    Followed(u32, Arc<Followed>, Arc<Vec<Chunk>>),
    StreamMode(StreamMode),
    StreamSide(Option<usize>),
    StreamSearch(String),
    StreamSave,
    TalkSort(TalkSort),
    Group(Group),
    TalkSearch(String),
    ActKind(Option<Act>),
    ActSearch(String),
    FilesReady(Arc<Vec<Object>>),
    SaveObject(usize),
    PickKeyLog,
    KeyLog(String),
    Deep(u64),
    DeepReady(u64, Result<Vec<Node>, String>),
    Export(Format),
    ExportStream(u32),
    Wireshark,
    Done(Result<String, String>),
    Copy(String, &'static str),
    CopyPacket(u64, &'static str),
    /// From another tab: show the packets that match
    Jump(String),
    /// Go to the Findings view
    JumpFindings,
    /// To the Processes tab
    OpenProcess(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Deep {
    #[default]
    Off,
    Loading,
    On,
    Failed(String),
}

/// The selected packet, taken apart
#[derive(Debug, Clone)]
pub struct Detail {
    pub no: u64,
    pub stream: Option<u32>,
    pub nodes: Vec<Node>,
    /// The frame first, then reassembled or decrypted data
    pub bufs: Vec<(String, Arc<[u8]>)>,
    pub words: Vec<String>,
    pub node: Option<usize>,
    pub buf: usize,
    /// First line of the bytes pane
    pub top: usize,
    pub deep: Deep,
}

#[derive(Debug, Clone)]
pub struct Menu {
    pub at: Point,
    pub title: String,
    pub items: Vec<(String, PacketsMessage)>,
}

/// Row of the conversations table
#[derive(Debug, Clone)]
pub struct Talk {
    pub id: Option<u32>,
    pub count: usize,
    pub proto: Option<Proto>,
    pub from: String,
    pub to: String,
    pub process: String,
    pub host: String,
    pub country: String,
    pub packets: u64,
    pub up: u64,
    pub down: u64,
    pub start_us: i64,
    pub end_us: i64,
    pub rtt_us: Option<i64>,
    pub problems: u32,
    pub state: &'static str,
    pub filter: String,
}

/// Step of the sequence diagram
#[derive(Debug, Clone)]
pub struct Step {
    pub no: u64,
    pub us: i64,
    pub side: usize,
    pub text: String,
    pub bad: bool,
}

#[derive(Debug, Clone, Default)]
pub struct StreamView {
    pub id: u32,
    pub title: String,
    pub facts: Vec<String>,
    pub ends: [String; 2],
    pub loading: bool,
    pub data: Arc<Followed>,
    /// Readable form of `data`: HTTP/2 frames as text, everything else as is
    pub shown: Arc<Vec<Chunk>>,
    pub steps: Vec<Step>,
    pub mode: StreamMode,
    pub side: Option<usize>,
    pub search: String,
}

pub struct PacketsState {
    pub engine: Option<Engine>,
    pub recording: bool,
    pub limit_mb: u32,
    pub tab: Tab,
    pub input: String,
    pub error: Option<FilterError>,
    pub reading: Option<String>,
    pub applied: String,
    /// Time of the last keystroke not applied yet
    edited: Option<Instant>,
    pub suggestions: Vec<(&'static str, &'static str)>,
    pub saved: Vec<String>,
    /// Packet at the top of the list when not following the newest
    pub top: u64,
    pub tail: bool,
    /// Rows the list showed last
    pub rows: std::cell::Cell<usize>,
    pub selected: Option<u64>,
    pub detail: Option<Detail>,
    pub details: bool,
    /// Lines the user opened, by field, kept from packet to packet
    pub open: HashSet<String>,
    visited: Vec<u64>,
    /// Last packet clicked, to notice a double click
    clicked: Option<(u64, Instant)>,
    pub menu: Option<Menu>,
    pub note: Option<(u64, String)>,
    pub names: bool,
    pub time: TimeMode,
    pub panes: pane_grid::State<Pane>,
    pub stream: Option<StreamView>,
    pub talks: Vec<Talk>,
    pub talk_total: usize,
    pub talk_sort: TalkSort,
    pub group: Group,
    pub talk_search: String,
    pub activity: Vec<(Activity, String)>,
    pub act_kind: Option<Act>,
    pub act_search: String,
    pub findings: Vec<WireFinding>,
    /// Findings already announced
    announced: HashSet<String>,
    /// The Activity view leaves out this program's own name lookups
    pub show_own: bool,
    pub files: Option<Arc<Vec<Object>>>,
    pub files_loading: bool,
    pub keylog: Option<Arc<KeyLog>>,
    pub keylog_path: String,
    keylog_time: Option<std::time::SystemTime>,
    pub toast: Option<(String, bool, Instant)>,
    pub has_wireshark: bool,
    pub has_tshark: bool,
    version: u64,
}

fn msg(m: PacketsMessage) -> Message {
    Message::Packets(m)
}

impl PacketsState {
    pub fn new(recording: bool, limit_mb: u32, saved: Vec<String>, keylog: &str) -> Self {
        let panes = pane_grid::State::with_configuration(pane_grid::Configuration::Split {
            axis: pane_grid::Axis::Horizontal,
            ratio: 0.52,
            a: Box::new(pane_grid::Configuration::Pane(Pane::List)),
            b: Box::new(pane_grid::Configuration::Split {
                axis: pane_grid::Axis::Vertical,
                ratio: 0.56,
                a: Box::new(pane_grid::Configuration::Pane(Pane::Tree)),
                b: Box::new(pane_grid::Configuration::Pane(Pane::Bytes)),
            }),
        });
        let mut s = Self {
            engine: None,
            recording,
            limit_mb,
            tab: Tab::List,
            input: String::new(),
            error: None,
            reading: None,
            applied: String::new(),
            edited: None,
            suggestions: Vec::new(),
            saved,
            top: 0,
            tail: true,
            rows: std::cell::Cell::new(20),
            selected: None,
            detail: None,
            details: true,
            open: HashSet::new(),
            visited: Vec::new(),
            clicked: None,
            menu: None,
            note: None,
            names: true,
            time: TimeMode::Relative,
            panes,
            stream: None,
            talks: Vec::new(),
            talk_total: 0,
            talk_sort: TalkSort::Bytes,
            group: Group::None,
            talk_search: String::new(),
            activity: Vec::new(),
            act_kind: None,
            act_search: String::new(),
            findings: Vec::new(),
            announced: HashSet::new(),
            show_own: false,
            files: None,
            files_loading: false,
            keylog: None,
            keylog_path: String::new(),
            keylog_time: None,
            toast: None,
            has_wireshark: tshark::find("wireshark").is_some(),
            has_tshark: tshark::find("tshark").is_some(),
            version: 0,
        };
        if !keylog.is_empty() {
            s.load_keylog(keylog.to_string());
            s.toast = None;
        }
        s
    }

    /// Attaches a new capture and forgets the previous one
    pub fn begin(&mut self, core: Core) {
        self.engine = Some(Engine::start(core, self.recording));
        self.top = 0;
        self.tail = true;
        self.selected = None;
        self.detail = None;
        self.visited.clear();
        self.stream = None;
        self.files = None;
        self.files_loading = false;
        self.talks.clear();
        self.activity.clear();
        self.findings.clear();
        self.announced.clear();
        self.menu = None;
        self.note = None;
        if matches!(self.tab, Tab::Stream | Tab::Files) {
            self.tab = Tab::List;
        }
        self.version = 0;
        let filter = self.applied.clone();
        self.apply(&filter);
    }

    pub fn end(&mut self) {
        self.engine = None;
    }

    /// Looks for new findings, whatever tab is open. Returns the serious ones not announced yet
    pub fn watch(&mut self) -> Vec<WireFinding> {
        let Some(e) = &self.engine else {
            return Vec::new();
        };
        {
            let core = e.read();
            let found = &core.detector.found;
            if found.len() == self.findings.len() {
                return Vec::new();
            }
            self.findings.clone_from(found);
        }
        self.findings
            .sort_by_key(|f| (std::cmp::Reverse(f.severity), std::cmp::Reverse(f.last_us)));
        let serious = crate::security::findings::Severity::High;
        self.findings
            .iter()
            .filter(|f| f.severity >= serious && self.announced.insert(f.key.clone()))
            .cloned()
            .collect()
    }

    /// Findings serious enough for the badge on the tab
    pub fn alarms(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= crate::security::findings::Severity::High)
            .count()
    }

    fn say(&mut self, text: impl Into<String>, good: bool) {
        self.toast = Some((text.into(), good, Instant::now()));
    }

    fn load_keylog(&mut self, path: String) {
        match std::fs::read(&path) {
            Ok(b) => {
                let log = KeyLog::parse(&String::from_utf8_lossy(&b));
                self.keylog_time = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                self.say(
                    format!("Key log loaded, secrets of {} connections", log.len()),
                    true,
                );
                self.keylog = Some(Arc::new(log));
                self.keylog_path = path;
            }
            Err(e) => self.say(format!("Cannot read {path}: {e}"), false),
        }
    }

    /// Browsers keep adding secrets to the file while they run
    fn refresh_keylog(&mut self) {
        if self.keylog_path.is_empty() {
            return;
        }
        let time = std::fs::metadata(&self.keylog_path)
            .and_then(|m| m.modified())
            .ok();
        if time != self.keylog_time {
            let path = self.keylog_path.clone();
            let toast = self.toast.take();
            self.load_keylog(path);
            self.toast = toast;
        }
    }

    fn apply(&mut self, text: &str) {
        self.edited = None;
        match Filter::parse(text) {
            Ok(f) => {
                self.error = None;
                self.reading = f.as_ref().and_then(|f| f.reading.clone());
                self.applied = text.trim().to_string();
                let f = f.map(Arc::new);
                if let Some(e) = &self.engine {
                    e.edit(|c| c.set_filter(f));
                }
            }
            Err(e) => {
                self.error = Some(e);
                self.reading = None;
            }
        }
    }

    fn set_filter(&mut self, text: String) {
        self.input = text;
        self.suggestions.clear();
        let t = self.input.clone();
        self.apply(&t);
        self.tab = Tab::List;
        self.menu = None;
        if self.error.is_some() {
            return;
        }
        // details of a packet the new filter hides would only confuse
        let gone = self
            .selected
            .zip(self.engine.as_ref())
            .is_some_and(|(no, e)| {
                let core = e.read();
                let hit = core
                    .get(no)
                    .zip(core.filter.as_ref())
                    .map(|(p, f)| f.matches(&core.facts(p)));
                hit == Some(false)
            });
        if gone {
            self.selected = None;
            self.detail = None;
        }
        // stay near the packet that was being looked at
        if let Some(no) = self.selected {
            self.tail = false;
            self.top = no;
        }
    }

    fn combine(&mut self, how: Join, expr: &str) {
        let old = self.applied.clone();
        let wrap = |s: &str| {
            if s.contains("||") || s.contains(" or ") {
                format!("({s})")
            } else {
                s.to_string()
            }
        };
        let text = match how {
            Join::Replace => expr.to_string(),
            Join::Not if old.is_empty() => format!("!({expr})"),
            Join::Not => format!("{} && !({expr})", wrap(&old)),
            _ if old.is_empty() => expr.to_string(),
            Join::And => format!("{} && {}", wrap(&old), wrap(expr)),
            Join::Or => format!("{old} || {expr}"),
        };
        self.set_filter(text);
    }

    /// Selects a packet and takes it apart
    fn select(&mut self, no: u64) {
        let Some(e) = self.engine.clone() else { return };
        let core = e.read();
        let Some(p) = core.get(no) else { return };
        if let Some(old) = self.selected.filter(|o| *o != no) {
            self.visited.push(old);
            if self.visited.len() > 200 {
                self.visited.remove(0);
            }
        }
        let keep = self
            .detail
            .as_ref()
            .filter(|d| d.no == no)
            .map(|d| (d.node, d.buf, d.top));
        let last = self
            .detail
            .as_ref()
            .and_then(|d| d.nodes.get(d.node?))
            .map(|n| n.field.to_string());
        let mut d = build_detail(&core, p);
        if let Some((node, buf, top)) = keep {
            (d.node, d.buf, d.top) = (node, buf, top);
        } else if let Some(f) = last.filter(|f| !f.is_empty()) {
            // stepping through packets keeps the same field in focus
            d.node = d.nodes.iter().position(|n| n.field == f);
        }
        self.selected = Some(no);
        self.detail = Some(d);
    }

    /// Scrolls so that a packet is visible
    fn reveal(&mut self, no: u64) {
        let Some(e) = &self.engine else { return };
        let core = e.read();
        let rows = self.rows.get().max(4);
        let at = core.position(no);
        let first = if self.tail {
            core.shown().saturating_sub(rows)
        } else {
            core.position(self.top)
        };
        if at < first || at >= first + rows {
            let top = at.saturating_sub(rows / 3);
            self.top = core.shown_at(top).map_or(no, |p| p.no);
            self.tail = false;
        } else if self.tail {
            self.top = core.shown_at(first).map_or(no, |p| p.no);
            self.tail = false;
        }
    }

    fn scroll(&mut self, lines: f32) {
        let Some(e) = &self.engine else { return };
        let core = e.read();
        let rows = self.rows.get().max(1);
        let end = core.shown().saturating_sub(rows);
        let first = if self.tail {
            end
        } else {
            core.position(self.top).min(end)
        };
        let to = (first as f32 + lines).round().max(0.0) as usize;
        self.tail = to >= end && lines > 0.0;
        self.top = core.shown_at(to.min(end)).map_or(0, |p| p.no);
    }

    fn step(&mut self, by: i64) {
        let Some(e) = self.engine.clone() else { return };
        let target = {
            let core = e.read();
            let n = core.shown();
            if n == 0 {
                return;
            }
            let at = match self.selected {
                Some(no) => {
                    let at = core.position(no) as i64;
                    let exact = core.shown_at(at as usize).is_some_and(|p| p.no == no);
                    if exact || by < 0 { at + by } else { at }
                }
                // nothing selected yet: start at an end of the list, or where the user looks
                None if by == i64::from(i32::MIN) => 0,
                None if by == i64::from(i32::MAX) => n as i64 - 1,
                None if by > 0 && !self.tail => core.position(self.top) as i64,
                None => n as i64 - 1,
            };
            core.shown_at(at.clamp(0, n as i64 - 1) as usize)
                .map(|p| p.no)
        };
        if let Some(no) = target {
            self.select(no);
            self.reveal(no);
        }
    }

    fn key(&mut self, k: Key) -> Task<Message> {
        if k == Key::Find {
            self.tab = Tab::List;
            return iced::widget::operation::focus(FILTER_ID);
        }
        if k == Key::Escape {
            if self.menu.take().is_some() || self.note.take().is_some() {
                return Task::none();
            }
            if self.tab == Tab::Stream {
                self.tab = Tab::List;
            } else if self.selected.is_some() {
                self.selected = None;
                self.detail = None;
            }
            return Task::none();
        }
        if self.tab != Tab::List {
            return Task::none();
        }
        let page = self.rows.get().saturating_sub(1).max(1) as i64;
        match k {
            Key::Up => self.step(-1),
            Key::Down => self.step(1),
            Key::PageUp => self.step(-page),
            Key::PageDown => self.step(page),
            Key::Home => self.step(i64::from(i32::MIN)),
            Key::End => self.step(i64::from(i32::MAX)),
            Key::StreamUp | Key::StreamDown => {
                let next = self
                    .selected
                    .zip(self.engine.as_ref())
                    .and_then(|(no, e)| e.read().in_stream(no, k == Key::StreamDown));
                if let Some(no) = next {
                    self.select(no);
                    self.reveal(no);
                }
            }
            Key::Mark => {
                if let Some(no) = self.selected {
                    return self.update(PacketsMessage::Mark(no));
                }
            }
            Key::Back => {
                if let Some(no) = self.visited.pop() {
                    self.select(no);
                    self.visited.pop();
                    self.reveal(no);
                }
            }
            Key::Find | Key::Escape => {}
        }
        Task::none()
    }

    /// Entries of the context menu
    fn menu_for(&self, spot: &Spot) -> Option<Menu> {
        let e = self.engine.as_ref()?;
        let core = e.read();
        let (no, expr, copy) = match spot {
            Spot::Cell(no, expr) => (*no, expr.clone(), None),
            Spot::Node(i) => {
                let d = self.detail.as_ref()?;
                let n = d.nodes.get(*i)?;
                let known =
                    fields::find(&n.field).is_some() || Proto::from_filter(&n.field).is_some();
                let expr = if known {
                    expression(&n.field, &n.val)
                } else {
                    None
                };
                (d.no, expr.unwrap_or_default(), Some(n.label.clone()))
            }
        };
        let p = core.get(no)?;
        let s = p.stream.and_then(|s| core.streams.get(&s));
        let mut items: Vec<(String, PacketsMessage)> = Vec::new();
        if !expr.is_empty() {
            items.push((
                "Show only this".into(),
                PacketsMessage::Combine(Join::Replace, expr.clone()),
            ));
            items.push((
                "Hide this".into(),
                PacketsMessage::Combine(Join::Not, expr.clone()),
            ));
            if !self.applied.is_empty() {
                items.push((
                    "And this".into(),
                    PacketsMessage::Combine(Join::And, expr.clone()),
                ));
                items.push((
                    "Or this".into(),
                    PacketsMessage::Combine(Join::Or, expr.clone()),
                ));
            }
        }
        if let Some(s) = s {
            items.push((
                "Follow the conversation".into(),
                PacketsMessage::Follow(s.id),
            ));
            items.push((
                "Only this conversation".into(),
                PacketsMessage::SetFilter(format!("stream == {}", s.id)),
            ));
            if let Some(o) = &s.owner {
                items.push((
                    format!("Everything from {}", o.name),
                    PacketsMessage::SetFilter(format!("pid == {}", o.pid)),
                ));
                items.push((
                    format!("Open {} in Processes", o.name),
                    PacketsMessage::OpenProcess(o.pid),
                ));
            }
            if let Some(h) = &s.host {
                items.push((
                    format!("Everything with {}", clip(h, 26)),
                    PacketsMessage::SetFilter(format!("host == \"{h}\"")),
                ));
            }
        }
        let marked = core.marks.get(&no).is_some_and(|m| m.marked);
        items.push((
            (if marked { "Remove mark" } else { "Mark" }).into(),
            PacketsMessage::Mark(no),
        ));
        items.push(("Write a note".into(), PacketsMessage::NoteOpen(no)));
        if let Some(c) = copy {
            items.push((
                "Copy this line".into(),
                PacketsMessage::Copy(c, "Line copied"),
            ));
        } else {
            items.push((
                "Copy as text".into(),
                PacketsMessage::CopyPacket(no, "text"),
            ));
        }
        items.push((
            "Copy bytes as hex".into(),
            PacketsMessage::CopyPacket(no, "hex"),
        ));
        if self.has_tshark {
            items.push(("Deep decode with tshark".into(), PacketsMessage::Deep(no)));
        }
        let title = if expr.is_empty() {
            format!("Packet {no}")
        } else {
            clip(&expr, 40)
        };
        Some(Menu {
            at: pointer(),
            title,
            items,
        })
    }

    fn open_tab(&mut self, tab: Tab) -> Task<Message> {
        self.tab = tab;
        self.menu = None;
        self.version = 0;
        self.refresh();
        if tab == Tab::Files {
            self.find_files()
        } else {
            Task::none()
        }
    }

    fn find_files(&mut self) -> Task<Message> {
        self.refresh_keylog();
        let (Some(e), false) = (self.engine.clone(), self.files_loading) else {
            return Task::none();
        };
        self.files_loading = true;
        let log = self.keylog.clone();
        background(
            move || all_objects(&e.read(), log.as_deref()),
            |o| PacketsMessage::FilesReady(Arc::new(o.unwrap_or_default())),
        )
    }

    fn follow(&mut self, id: u32) -> Task<Message> {
        self.refresh_keylog();
        let Some(e) = self.engine.clone() else {
            return Task::none();
        };
        {
            let core = e.read();
            let Some(s) = core.streams.get(&id) else {
                return Task::none();
            };
            let mode = self.stream.as_ref().map(|v| v.mode).unwrap_or_default();
            self.stream = Some(StreamView {
                id,
                title: stream_title(s),
                facts: stream_facts(s),
                ends: [stream_end(s, 0), stream_end(s, 1)],
                loading: true,
                steps: steps(&core, id),
                mode,
                ..StreamView::default()
            });
        }
        self.tab = Tab::Stream;
        self.menu = None;
        let log = self.keylog.clone();
        background(
            move || {
                let f = follow(&e.read(), id, log.as_deref());
                let shown = if is_h2(&f) {
                    h2_text(&f)
                } else {
                    f.chunks.clone()
                };
                (Arc::new(f), Arc::new(shown))
            },
            move |r| {
                let (f, shown) = r.unwrap_or_default();
                PacketsMessage::Followed(id, f, shown)
            },
        )
    }

    /// Copies what the current tab shows out of the engine
    fn refresh(&mut self) {
        let Some(e) = self.engine.clone() else { return };
        let core = e.read();
        if core.version == self.version {
            return;
        }
        self.version = core.version;
        if self.tab == Tab::Findings {
            self.findings.clone_from(&core.detector.found);
            self.findings
                .sort_by_key(|f| (std::cmp::Reverse(f.severity), std::cmp::Reverse(f.last_us)));
        }
        match self.tab {
            Tab::Talks => {
                (self.talks, self.talk_total) =
                    talks(&core, self.group, self.talk_sort, &self.talk_search);
            }
            Tab::Activity => {
                let needle = self.act_search.to_lowercase();
                let me = std::process::id();
                self.activity = core
                    .activity
                    .iter()
                    .rev()
                    .filter(|a| self.act_kind.is_none_or(|k| k == a.kind))
                    .filter(|a| {
                        self.show_own
                            || a.stream
                                .and_then(|s| core.streams.get(&s))
                                .and_then(|s| s.owner.as_ref())
                                .is_none_or(|o| o.pid != me)
                    })
                    .map(|a| {
                        let who = a
                            .stream
                            .and_then(|s| core.streams.get(&s))
                            .and_then(|s| s.owner.as_ref())
                            .map(|o| o.name.to_string())
                            .unwrap_or_default();
                        (a, who)
                    })
                    .filter(|(a, who)| {
                        needle.is_empty()
                            || a.name.to_lowercase().contains(&needle)
                            || a.detail.to_lowercase().contains(&needle)
                            || who.to_lowercase().contains(&needle)
                    })
                    .take(MAX_ROWS)
                    .map(|(a, who)| (a.clone(), who))
                    .collect();
            }
            _ => {}
        }
    }

    fn export(&self, format: Format) -> Task<Message> {
        let Some(e) = self.engine.clone() else {
            return Task::none();
        };
        Task::future(async move {
            let picked = rfd::AsyncFileDialog::new()
                .set_title("Save the packets shown in the list")
                .set_file_name(format!("vensniffer-packets.{}", format.ext()))
                .save_file()
                .await;
            let Some(file) = picked else {
                return msg(PacketsMessage::CloseMenu);
            };
            let path = file.path().to_path_buf();
            let done = spawn(move || write_shown(&e, format, &path, None)).await;
            msg(PacketsMessage::Done(
                done.unwrap_or_else(|| Err("Export failed".into())),
            ))
        })
    }

    /// What is wrong with the filter. A field that is only half typed is no mistake yet, as long as
    /// there is something to suggest for it
    pub fn mistake(&self) -> Option<&FilterError> {
        self.error.as_ref().filter(|_| self.suggestions.is_empty())
    }

    #[allow(clippy::too_many_lines)]
    pub fn update(&mut self, message: PacketsMessage) -> Task<Message> {
        match message {
            PacketsMessage::Tick => {
                // apply the filter once typing pauses
                if self
                    .edited
                    .is_some_and(|t| t.elapsed() > Duration::from_millis(350))
                {
                    let t = self.input.clone();
                    let kept = std::mem::take(&mut self.suggestions);
                    self.apply(&t);
                    self.suggestions = kept;
                }
                if self
                    .toast
                    .as_ref()
                    .is_some_and(|t| t.2.elapsed() > Duration::from_secs(6))
                {
                    self.toast = None;
                }
                self.refresh();
            }
            PacketsMessage::Open(t) => return self.open_tab(t),
            PacketsMessage::Record(on) => {
                self.recording = on;
                if let Some(e) = &self.engine {
                    e.set_recording(on);
                }
            }
            PacketsMessage::Clear => {
                if let Some(e) = &self.engine {
                    e.edit(Core::clear);
                }
                self.selected = None;
                self.detail = None;
                self.stream = None;
                self.files = None;
                self.findings.clear();
                self.talks.clear();
                self.activity.clear();
                self.tail = true;
                self.say("Buffer cleared", true);
            }
            PacketsMessage::LimitMb(mb) => {
                self.limit_mb = mb;
                if let Some(e) = &self.engine {
                    e.set_limit(mb as usize * 1_000_000);
                }
            }
            PacketsMessage::Input(s) => {
                let word = s
                    .rsplit([' ', '(', '!', '&', '|'])
                    .next()
                    .unwrap_or("")
                    .to_string();
                self.suggestions = fields::complete(&word, 7);
                self.input = s;
                self.edited = Some(Instant::now());
            }
            PacketsMessage::Apply => {
                let t = self.input.clone();
                self.suggestions.clear();
                self.apply(&t);
            }
            PacketsMessage::ClearFilter => self.set_filter(String::new()),
            PacketsMessage::Fix => {
                if let Some(f) = self.error.as_ref().and_then(|e| e.fix.clone()) {
                    self.set_filter(f);
                }
            }
            PacketsMessage::Suggest(name) => {
                let start = self
                    .input
                    .rfind([' ', '(', '!', '&', '|'])
                    .map_or(0, |i| i + 1);
                self.input.truncate(start);
                self.input.push_str(name);
                self.suggestions.clear();
                // a protocol is complete as it is, a field wants a value
                if Proto::from_filter(name).is_some() {
                    let t = self.input.clone();
                    self.apply(&t);
                } else {
                    self.input.push_str(" == ");
                    self.edited = None;
                }
                return Task::batch([
                    iced::widget::operation::focus(FILTER_ID),
                    iced::widget::operation::move_cursor_to_end(FILTER_ID),
                ]);
            }
            PacketsMessage::SetFilter(t) => self.set_filter(t),
            PacketsMessage::Combine(how, e) => self.combine(how, &e),
            PacketsMessage::SaveFilter => {
                if !self.applied.is_empty() && !self.saved.contains(&self.applied) {
                    self.saved.push(self.applied.clone());
                    if self.saved.len() > 12 {
                        self.saved.remove(0);
                    }
                    self.say("Filter saved", true);
                }
            }
            PacketsMessage::ForgetFilter(f) => self.saved.retain(|s| *s != f),
            PacketsMessage::Scroll(lines) => self.scroll(lines),
            PacketsMessage::ScrollTo(at) => {
                if let Some(e) = &self.engine {
                    let core = e.read();
                    let end = core.shown().saturating_sub(self.rows.get());
                    let to = (at.clamp(0.0, 1.0) * end as f32) as usize;
                    self.tail = at >= 0.999;
                    self.top = core.shown_at(to).map_or(0, |p| p.no);
                }
            }
            PacketsMessage::JumpTime(us) => {
                let no = self.engine.as_ref().and_then(|e| {
                    let core = e.read();
                    core.shown_at(core.position_at(us)).map(|p| p.no)
                });
                if let Some(no) = no {
                    self.tail = false;
                    self.top = no;
                    self.tab = Tab::List;
                }
            }
            PacketsMessage::Range(a, b) => {
                let start = self
                    .engine
                    .as_ref()
                    .and_then(|e| e.read().start_us)
                    .unwrap_or(a);
                let secs = |us: i64| format!("{:.3}", (us - start) as f64 / 1e6);
                let e = format!(
                    "frame.time_relative >= {} && frame.time_relative <= {}",
                    secs(a),
                    secs(b)
                );
                self.combine(Join::Replace, &e);
                self.tail = false;
                self.top = 0;
            }
            PacketsMessage::Tail => self.tail = !self.tail,
            PacketsMessage::Select(no) => {
                self.menu = None;
                let now = Instant::now();
                let last = self.clicked.replace((no, now));
                if last.is_some_and(|(n, t)| n == no && now - t < Duration::from_millis(450)) {
                    let id = self.engine.as_ref().and_then(|e| e.read().get(no)?.stream);
                    if let Some(id) = id {
                        self.clicked = None;
                        return self.follow(id);
                    }
                }
                if self.tail {
                    self.reveal(no);
                }
                self.select(no);
            }
            PacketsMessage::Show(no) => {
                self.tab = Tab::List;
                self.menu = None;
                // a filter that hides the packet would make the jump look broken
                let hidden = self.engine.as_ref().is_some_and(|e| {
                    let c = e.read();
                    c.shown_at(c.position(no)).is_none_or(|p| p.no != no)
                });
                if hidden {
                    self.set_filter(String::new());
                }
                self.select(no);
                self.reveal(no);
            }
            PacketsMessage::Key(k) => return self.key(k),
            PacketsMessage::Node(i) => {
                if let Some(d) = &mut self.detail {
                    d.node = Some(i);
                    if let Some(n) = d.nodes.get(i).filter(|n| n.len > 0) {
                        d.buf = n.buf.min(d.bufs.len().saturating_sub(1));
                        let line = n.start / 16;
                        if line < d.top || line >= d.top + 8 {
                            d.top = line.saturating_sub(2);
                        }
                    }
                }
            }
            PacketsMessage::Fold(i) => {
                if let Some(d) = &self.detail
                    && let Some(id) = fold_id(&d.nodes, i)
                    && !self.open.remove(&id)
                {
                    self.open.insert(id);
                }
                return self.update(PacketsMessage::Node(i));
            }
            PacketsMessage::FoldAll(open) => {
                self.open.clear();
                if open && let Some(d) = &self.detail {
                    self.open = (0..d.nodes.len())
                        .filter_map(|i| fold_id(&d.nodes, i))
                        .collect();
                }
            }
            PacketsMessage::Byte(buf, at) => {
                let Some(d) = &mut self.detail else {
                    return Task::none();
                };
                // the smallest field that covers the byte
                let best = d
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| {
                        n.buf == buf && n.len > 0 && (n.start..n.start + n.len).contains(&at)
                    })
                    .min_by_key(|(i, n)| (n.len, std::cmp::Reverse(*i)))
                    .map(|(i, _)| i);
                d.node = best;
                if let Some(i) = best {
                    let mut depth = d.nodes[i].depth;
                    for j in (0..i).rev() {
                        if d.nodes[j].depth < depth {
                            depth = d.nodes[j].depth;
                            if let Some(id) = fold_id(&d.nodes, j) {
                                self.open.insert(id);
                            }
                        }
                    }
                }
            }
            PacketsMessage::Buffer(i) => {
                if let Some(d) = &mut self.detail {
                    d.buf = i;
                    d.top = 0;
                }
            }
            PacketsMessage::HexScroll(lines) => {
                if let Some(d) = &mut self.detail {
                    let total = d.bufs.get(d.buf).map_or(0, |b| b.1.len().div_ceil(16));
                    d.top = ((d.top as f32 + lines).round().max(0.0) as usize)
                        .min(total.saturating_sub(4));
                }
            }
            PacketsMessage::Menu(spot) => {
                match &spot {
                    Spot::Cell(no, _) => {
                        let no = *no;
                        if self.tail {
                            self.reveal(no);
                        }
                        self.select(no);
                    }
                    Spot::Node(i) => {
                        if let Some(d) = &mut self.detail {
                            d.node = Some(*i);
                        }
                    }
                }
                self.menu = self.menu_for(&spot);
            }
            PacketsMessage::CloseMenu => self.menu = None,
            PacketsMessage::Mark(no) => {
                self.menu = None;
                if let Some(e) = &self.engine {
                    e.edit(|c| {
                        let m = c.marks.entry(no).or_default();
                        m.marked = !m.marked;
                        if *m == Mark::default() {
                            c.marks.remove(&no);
                        }
                        c.version += 1;
                    });
                    if self.applied.contains("marked") {
                        e.edit(Core::rescan);
                    }
                }
            }
            PacketsMessage::NoteOpen(no) => {
                self.menu = None;
                let old = self
                    .engine
                    .as_ref()
                    .and_then(|e| e.read().marks.get(&no).map(|m| m.note.clone()));
                self.note = Some((no, old.unwrap_or_default()));
                return iced::widget::operation::focus("packet-note");
            }
            PacketsMessage::NoteInput(s) => {
                if let Some(n) = &mut self.note {
                    n.1 = s;
                }
            }
            PacketsMessage::NoteSave => {
                if let (Some((no, text)), Some(e)) = (self.note.take(), &self.engine) {
                    e.edit(|c| {
                        let m = c.marks.entry(no).or_default();
                        m.note = text.trim().to_string();
                        if *m == Mark::default() {
                            c.marks.remove(&no);
                        }
                        c.rescan();
                    });
                    self.select(no);
                }
            }
            PacketsMessage::Jump(f) => {
                self.selected = None;
                self.detail = None;
                self.tail = true;
                self.set_filter(f);
            }
            PacketsMessage::JumpFindings => return self.open_tab(Tab::Findings),
            PacketsMessage::OpenProcess(_) => self.menu = None,
            PacketsMessage::ShowOwn(b) => {
                self.show_own = b;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::Names => self.names = !self.names,
            PacketsMessage::Time(t) => self.time = t,
            PacketsMessage::Resized(r) => self.panes.resize(r.split, r.ratio),
            PacketsMessage::Details => self.details = !self.details,
            PacketsMessage::Follow(id) => return self.follow(id),
            PacketsMessage::Followed(id, f, shown) => {
                if let Some(v) = self.stream.as_mut().filter(|v| v.id == id) {
                    v.loading = false;
                    v.data = f;
                    v.shown = shown;
                }
            }
            PacketsMessage::StreamMode(m) => {
                if let Some(v) = &mut self.stream {
                    v.mode = m;
                }
            }
            PacketsMessage::StreamSide(s) => {
                if let Some(v) = &mut self.stream {
                    v.side = s;
                }
            }
            PacketsMessage::StreamSearch(s) => {
                if let Some(v) = &mut self.stream {
                    v.search = s;
                }
            }
            PacketsMessage::StreamSave => {
                let Some(v) = &self.stream else {
                    return Task::none();
                };
                let data: Vec<u8> = v
                    .shown
                    .iter()
                    .filter(|c| v.side.is_none_or(|s| s == c.side))
                    .flat_map(|c| c.data.iter().copied())
                    .collect();
                return save_bytes(format!("conversation-{}.bin", v.id), data);
            }
            PacketsMessage::TalkSort(s) => {
                self.talk_sort = s;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::Group(g) => {
                self.group = g;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::TalkSearch(s) => {
                self.talk_search = s;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::ActKind(k) => {
                self.act_kind = k;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::ActSearch(s) => {
                self.act_search = s;
                self.version = 0;
                self.refresh();
            }
            PacketsMessage::FilesReady(o) => {
                self.files_loading = false;
                self.files = Some(o);
            }
            PacketsMessage::SaveObject(i) => {
                if let Some(o) = self.files.as_ref().and_then(|f| f.get(i)) {
                    return save_bytes(o.file_name(), o.data.to_vec());
                }
            }
            PacketsMessage::PickKeyLog => {
                return Task::future(async {
                    let f = rfd::AsyncFileDialog::new()
                        .set_title("Choose the TLS key log file (SSLKEYLOGFILE)")
                        .pick_file()
                        .await;
                    msg(f.map_or(PacketsMessage::CloseMenu, |f| {
                        PacketsMessage::KeyLog(f.path().to_string_lossy().to_string())
                    }))
                });
            }
            PacketsMessage::KeyLog(path) => {
                if path.is_empty() {
                    self.keylog = None;
                    self.keylog_path.clear();
                    self.keylog_time = None;
                    self.say("Key log removed", true);
                } else {
                    self.load_keylog(path);
                }
                if self.tab == Tab::Files {
                    return self.find_files();
                }
                if let Some(id) = self
                    .stream
                    .as_ref()
                    .map(|v| v.id)
                    .filter(|_| self.tab == Tab::Stream)
                {
                    return self.follow(id);
                }
            }
            PacketsMessage::Deep(no) => {
                self.menu = None;
                if self.selected != Some(no) {
                    self.select(no);
                }
                let (Some(d), Some(e)) = (&mut self.detail, self.engine.clone()) else {
                    return Task::none();
                };
                if d.deep == Deep::On {
                    // back to the built-in view
                    self.detail = None;
                    self.select(no);
                    return Task::none();
                }
                d.deep = Deep::Loading;
                let log = (!self.keylog_path.is_empty()).then(|| PathBuf::from(&self.keylog_path));
                return background(
                    move || deep_decode(&e, no, log.as_deref()),
                    move |r| {
                        PacketsMessage::DeepReady(
                            no,
                            r.unwrap_or_else(|| Err("Deep decode failed".into())),
                        )
                    },
                );
            }
            PacketsMessage::DeepReady(no, r) => {
                if let Some(d) = self.detail.as_mut().filter(|d| d.no == no) {
                    match r {
                        Ok(nodes) => {
                            let about = d
                                .nodes
                                .iter()
                                .skip(1)
                                .position(|n| n.depth == 0)
                                .map_or(0, |i| i + 1);
                            d.nodes.truncate(about);
                            d.nodes.extend(nodes);
                            d.bufs.truncate(1);
                            d.buf = 0;
                            d.node = None;
                            d.deep = Deep::On;
                        }
                        Err(e) => d.deep = Deep::Failed(e),
                    }
                }
            }
            PacketsMessage::Export(f) => return self.export(f),
            PacketsMessage::ExportStream(id) => {
                let Some(e) = self.engine.clone() else {
                    return Task::none();
                };
                return Task::future(async move {
                    let picked = rfd::AsyncFileDialog::new()
                        .set_title("Save this conversation")
                        .set_file_name(format!("conversation-{id}.pcapng"))
                        .save_file()
                        .await;
                    let Some(file) = picked else {
                        return msg(PacketsMessage::CloseMenu);
                    };
                    let path = file.path().to_path_buf();
                    let done =
                        spawn(move || write_shown(&e, Format::Pcapng, &path, Some(id))).await;
                    msg(PacketsMessage::Done(
                        done.unwrap_or_else(|| Err("Export failed".into())),
                    ))
                });
            }
            PacketsMessage::Wireshark => {
                let Some(e) = self.engine.clone() else {
                    return Task::none();
                };
                return background(
                    move || open_in_wireshark(&e),
                    |r| {
                        PacketsMessage::Done(
                            r.unwrap_or_else(|| Err("Wireshark did not start".into())),
                        )
                    },
                );
            }
            PacketsMessage::Done(r) => match r {
                Ok(t) => self.say(t, true),
                Err(t) => self.say(t, false),
            },
            PacketsMessage::Copy(text, what) => {
                self.menu = None;
                self.say(what, true);
                return iced::clipboard::write(text);
            }
            PacketsMessage::CopyPacket(no, how) => {
                self.menu = None;
                let text = self.engine.as_ref().and_then(|e| {
                    let core = e.read();
                    let p = core.get(no)?;
                    Some(if how == "hex" {
                        export::hexdump(&p.data)
                    } else {
                        let r = export::row(&core, p);
                        format!(
                            "{} {:.6} {} > {} {} {} {}",
                            r.no, r.time, r.src, r.dst, r.proto, r.len, r.info
                        )
                    })
                });
                if let Some(t) = text {
                    self.say("Copied", true);
                    return iced::clipboard::write(t);
                }
            }
        }
        Task::none()
    }
}

use crate::security::monitor::blocking as spawn;

fn background<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(Option<T>) -> PacketsMessage + Send + 'static,
) -> Task<Message> {
    Task::future(async move { msg(done(spawn(f).await)) })
}

fn save_bytes(name: String, data: Vec<u8>) -> Task<Message> {
    Task::future(async move {
        let picked = rfd::AsyncFileDialog::new()
            .set_title("Save as")
            .set_file_name(name)
            .save_file()
            .await;
        let Some(file) = picked else {
            return msg(PacketsMessage::CloseMenu);
        };
        let r = file.write(&data).await;
        msg(PacketsMessage::Done(match r {
            Ok(()) => Ok(format!(
                "Saved {} bytes to {}",
                data.len(),
                file.path().display()
            )),
            Err(e) => Err(format!("Not saved: {e}")),
        }))
    })
}

fn write_shown(
    e: &Engine,
    format: Format,
    path: &std::path::Path,
    stream: Option<u32>,
) -> Result<String, String> {
    let core = e.read();
    let file =
        std::fs::File::create(path).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    let mut w = BufWriter::new(file);
    let packets: Box<dyn Iterator<Item = &Packet>> = match stream {
        Some(id) => Box::new(core.packets.iter().filter(move |p| p.stream == Some(id))),
        None => Box::new((0..core.shown()).filter_map(|i| core.shown_at(i))),
    };
    let n = match format {
        Format::Pcapng => export::pcapng(&mut w, &core, packets),
        Format::Csv => export::csv(&mut w, &core, packets),
        Format::Json => export::json(&mut w, &core, packets),
    }
    .and_then(|n| std::io::Write::flush(&mut w).map(|()| n))
    .map_err(|e| e.to_string())?;
    Ok(format!("{n} packets saved to {}", path.display()))
}

fn deep_decode(e: &Engine, no: u64, log: Option<&std::path::Path>) -> Result<Vec<Node>, String> {
    let dir = Scratch::new().map_err(|e| e.to_string())?;
    let path = dir.0.join("packets.pcapng");
    let (number, frame) = {
        let core = e.read();
        let p = core.get(no).ok_or("The packet left the buffer")?;
        let mut w = BufWriter::new(std::fs::File::create(&path).map_err(|e| e.to_string())?);
        // the packets before it in the conversation carry what tshark needs to understand it
        let list = core
            .packets
            .iter()
            .filter(|q| q.no == no || (q.no < no && p.stream.is_some() && q.stream == p.stream));
        let n = export::pcapng(&mut w, &core, list).map_err(|e| e.to_string())?;
        std::io::Write::flush(&mut w).map_err(|e| e.to_string())?;
        (n, p.data.clone())
    };
    tshark::decode(&path, number, log, &frame)
}

fn open_in_wireshark(e: &Engine) -> Result<String, String> {
    let bin = tshark::find("wireshark").ok_or("Wireshark is not installed")?;
    let dir = Scratch::new().map_err(|e| e.to_string())?;
    let path = dir.0.join("vensniffer.pcapng");
    let text = write_shown(e, Format::Pcapng, &path, None)?;
    let mut child = std::process::Command::new(bin)
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Wireshark did not start: {e}"))?;
    let _ = std::thread::Builder::new()
        .name("thread_wireshark".into())
        .spawn(move || {
            // the file has to live as long as the window
            let _ = child.wait();
            drop(dir);
        });
    Ok(format!(
        "Opened in Wireshark ({})",
        text.split(" saved").next().unwrap_or("")
    ))
}

/// Name a foldable line is remembered by, or `None` when it has nothing below it
pub fn fold_id(nodes: &[Node], i: usize) -> Option<String> {
    let n = nodes.get(i)?;
    if nodes.get(i + 1)?.depth <= n.depth {
        return None;
    }
    // unnamed groups are told apart by the start of their label
    Some(if n.field.is_empty() {
        n.label
            .split([':', '(', ','])
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    } else {
        n.field.to_string()
    })
}

/// Lines to draw: index and whether it is open
pub fn visible(nodes: &[Node], open: &HashSet<String>) -> Vec<(usize, Option<bool>)> {
    let mut out = Vec::new();
    let mut closed: Option<u8> = None;
    // the innermost protocol is what people look for: it starts open
    let last = nodes.iter().rposition(|n| n.depth == 0).unwrap_or(0);
    for (i, n) in nodes.iter().enumerate() {
        if closed.is_some_and(|c| n.depth > c) {
            continue;
        }
        closed = None;
        let id = fold_id(nodes, i);
        let is_open = id.as_ref().map(|id| {
            let flipped = open.contains(id);
            if i == last { !flipped } else { flipped }
        });
        if is_open == Some(false) {
            closed = Some(n.depth);
        }
        out.push((i, is_open));
    }
    out
}

fn build_detail(core: &Core, p: &Packet) -> Detail {
    let (_, t) = dissect(&p.data, p.olen as usize, core.link, p.ctx.clone());
    let s = p.stream.and_then(|s| core.streams.get(&s));
    let mut nodes = about(core, p, s);
    nodes.extend(t.nodes);
    let mut bufs = vec![(
        format!("Frame ({} bytes)", p.data.len()),
        Arc::from(&p.data[..]),
    )];
    bufs.extend(
        t.bufs
            .into_iter()
            .map(|(n, b)| (format!("{n} ({} bytes)", b.len()), Arc::from(b))),
    );
    Detail {
        no: p.no,
        stream: p.stream,
        nodes,
        bufs,
        words: explain(p, s),
        node: None,
        buf: 0,
        top: 0,
        deep: Deep::Off,
    }
}

/// What is known around the packet, shown above its layers
fn about(core: &Core, p: &Packet, s: Option<&Stream>) -> Vec<Node> {
    let line = |label: String, field: &'static str, val: Val, mood: Mood, depth: u8| Node {
        label,
        field: field.into(),
        val,
        start: 0,
        len: 0,
        buf: 0,
        depth,
        mood,
    };
    let d = Mood::Derived;
    let clock = clock(p.us, true);
    let mut v = vec![line(
        format!("About packet {}, {clock}", p.no),
        "",
        Val::None,
        d,
        0,
    )];
    let start = core.start_us.unwrap_or(p.us);
    let rel = (p.us - start) as f64 / 1e6;
    v.push(line(
        format!("Time since the start: {rel:.6} s"),
        "frame.time_relative",
        Val::F(rel),
        d,
        1,
    ));
    if let Some(prev) = p.no.checked_sub(1).and_then(|n| core.get(n)) {
        v.push(line(
            format!("Time since the packet before: {}", ms(p.us - prev.us)),
            "",
            Val::None,
            d,
            1,
        ));
    }
    let cut = if (p.data.len() as u32) < p.olen {
        format!(", {} captured", p.data.len())
    } else {
        String::new()
    };
    v.push(line(
        format!("Length: {} bytes{cut}", p.olen),
        "frame.len",
        Val::U(p.olen.into()),
        d,
        1,
    ));
    let dir = match p.out {
        Some(true) => ("sent by this machine", "out"),
        Some(false) => ("received", "in"),
        None => ("between other machines, or unknown", "other"),
    };
    v.push(line(
        format!("Direction: {}", dir.0),
        "dir",
        Val::S(dir.1.into()),
        d,
        1,
    ));
    if let Some(s) = s {
        if let Some(o) = &s.owner {
            v.push(line(
                format!("Program: {}", o.name),
                "process",
                Val::S(o.name.to_string()),
                d,
                1,
            ));
            v.push(line(
                format!("Process ID: {}", o.pid),
                "pid",
                Val::U(o.pid.into()),
                d,
                1,
            ));
        }
        if let Some(h) = &s.host {
            v.push(line(
                format!("Server: {h}"),
                "host",
                Val::S(h.to_string()),
                d,
                1,
            ));
        }
        if !s.country.is_empty() {
            v.push(line(
                format!("Country: {}", s.country),
                "country",
                Val::S(s.country.to_string()),
                d,
                1,
            ));
        }
        if !s.asn.is_empty() {
            v.push(line(
                format!("Network: {}", s.asn),
                "asn",
                Val::S(s.asn.to_string()),
                d,
                1,
            ));
        }
        v.push(line(
            format!(
                "Conversation {}: {} packets, {}",
                s.id,
                s.packets[0] + s.packets[1],
                size(s.bytes[0] + s.bytes[1])
            ),
            "stream",
            Val::U(s.id.into()),
            d,
            1,
        ));
        if let Some(r) = s.rtt_us {
            v.push(line(
                format!("Round trip of the handshake: {}", ms(r)),
                "tcp.analysis.initial_rtt",
                Val::F(r as f64 / 1e6),
                d,
                1,
            ));
        }
        if let Some(t) = &p.tcp {
            let side = usize::from(p.side);
            let rel = t.seq.wrapping_sub(s.base(side));
            v.push(line(
                format!("Position in the stream: byte {rel}"),
                "tcp.seq",
                Val::U(t.seq.into()),
                d,
                1,
            ));
        }
    }
    for f in p.flags.iter() {
        let mood = if f.2 { Mood::Bad } else { d };
        v.push(line(f.3.to_string(), f.1, Val::B(true), mood, 1));
    }
    if let Some(m) = core.marks.get(&p.no).filter(|m| !m.note.is_empty()) {
        v.push(line(
            format!("Your note: {}", m.note),
            "note",
            Val::S(m.note.clone()),
            Mood::Warn,
            1,
        ));
    }
    v[0].field = "about".into();
    v
}

pub fn size(n: u64) -> String {
    match n {
        0..1000 => format!("{n} B"),
        1000..1_000_000 => format!("{:.1} KB", n as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", n as f64 / 1e6),
        _ => format!("{:.2} GB", n as f64 / 1e9),
    }
}

/// Local time of day of a packet, with the date when asked
pub fn clock(us: i64, date: bool) -> String {
    jiff::Timestamp::from_microsecond(us).map_or_else(
        |_| String::new(),
        |t| {
            let z = t.to_zoned(jiff::tz::TimeZone::system());
            z.strftime(if date {
                "%Y-%m-%d %H:%M:%S%.6f"
            } else {
                "%H:%M:%S%.3f"
            })
            .to_string()
        },
    )
}

fn stream_end(s: &Stream, side: usize) -> String {
    let (ip, port) = s.ends[side];
    let who = if s.local == Some(side) {
        s.owner.as_ref().map(|o| o.name.to_string())
    } else if s.local.is_some() || side == 1 {
        s.host.as_deref().map(ToString::to_string)
    } else {
        None
    };
    let addr = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    who.map_or_else(|| addr.clone(), |w| format!("{w} ({addr})"))
}

fn stream_title(s: &Stream) -> String {
    format!("{}   >   {}", stream_end(s, 0), stream_end(s, 1))
}

fn stream_facts(s: &Stream) -> Vec<String> {
    let mut v = vec![
        s.app.unwrap_or(s.l4).label().to_string(),
        format!("{} packets", s.packets[0] + s.packets[1]),
        format!("sent {}", size(s.bytes[0])),
        format!("received {}", size(s.bytes[1])),
        format!("lasted {}", ms(s.duration_us())),
    ];
    if !s.state().is_empty() {
        v.push(s.state().to_string());
    }
    if let Some(r) = s.rtt_us {
        v.push(format!("round trip {}", ms(r)));
    }
    if s.retrans > 0 {
        v.push(format!("{} sent again", s.retrans));
    }
    if let Some(o) = &s.owner {
        v.push(format!("pid {}", o.pid));
    }
    if !s.asn.is_empty() {
        v.push(format!("{} {}", s.asn, s.country));
    }
    if let Some(t) = &s.tls {
        v.push(t.version.clone());
        if !t.cipher.is_empty() {
            v.push(t.cipher.clone());
        }
        v.push(format!("JA4 {}", t.ja4));
    }
    v
}

/// Packets of a conversation as steps of a diagram
fn steps(core: &Core, id: u32) -> Vec<Step> {
    core.packets
        .iter()
        .filter(|p| p.stream == Some(id))
        .take(MAX_ROWS)
        .map(|p| {
            let plain = matches!(p.proto, Proto::Tcp | Proto::Udp);
            let mut text = match &p.tcp {
                Some(t) if plain => {
                    let f = crate::packets::dissect::flag_names(t.flags);
                    if t.len > 0 {
                        format!("{f}, {} bytes", t.len)
                    } else {
                        f
                    }
                }
                _ if plain => format!("{} bytes", p.payload.1),
                _ => p.info.to_string(),
            };
            for f in p.flags.iter() {
                text = format!("{text} [{}]", f.3);
            }
            Step {
                no: p.no,
                us: p.us,
                side: usize::from(p.side),
                text: clip(&text, 110),
                bad: p.flags.bad(),
            }
        })
        .collect()
}

fn talks(core: &Core, group: Group, sort: TalkSort, search: &str) -> (Vec<Talk>, usize) {
    let needle = search.to_lowercase();
    let mut rows: Vec<Talk> = core
        .streams
        .values()
        .map(|s| {
            // up is what this machine sent (or the side that opened it)
            let me = s.local.unwrap_or(0);
            let end = |i: usize| {
                let (ip, port) = s.ends[i];
                if ip.is_ipv6() {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                }
            };
            Talk {
                id: Some(s.id),
                count: 1,
                proto: Some(s.app.unwrap_or(s.l4)),
                from: end(0),
                to: end(1),
                process: s
                    .owner
                    .as_ref()
                    .map(|o| o.name.to_string())
                    .unwrap_or_default(),
                host: s.host.as_deref().unwrap_or(&s.asn).to_string(),
                country: s.country.to_string(),
                packets: s.packets[0] + s.packets[1],
                up: s.bytes[me],
                down: s.bytes[1 - me],
                start_us: s.first_us,
                end_us: s.last_us,
                rtt_us: s.rtt_us,
                problems: s.retrans + s.resets + s.zero_windows,
                state: s.state(),
                filter: format!("stream == {}", s.id),
            }
        })
        .filter(|t| {
            needle.is_empty()
                || [&t.from, &t.to, &t.process, &t.host, &t.country]
                    .iter()
                    .any(|x| x.to_lowercase().contains(&needle))
                || t.proto
                    .is_some_and(|p| p.label().to_lowercase().contains(&needle))
        })
        .collect();
    if group != Group::None {
        let mut map: std::collections::HashMap<String, Talk> = std::collections::HashMap::new();
        for t in rows {
            let (key, filter) = match group {
                Group::Process => (t.process.clone(), format!("process == \"{}\"", t.process)),
                Group::Country => (t.country.clone(), format!("country == \"{}\"", t.country)),
                _ => (t.host.clone(), format!("host == \"{}\"", t.host)),
            };
            let missing = key.is_empty();
            let e = map.entry(key.clone()).or_insert_with(|| Talk {
                id: None,
                count: 0,
                proto: None,
                from: if missing {
                    "(unknown)".to_string()
                } else {
                    key
                },
                to: String::new(),
                packets: 0,
                up: 0,
                down: 0,
                problems: 0,
                state: "",
                filter: if missing { String::new() } else { filter },
                ..t.clone()
            });
            e.count += 1;
            e.packets += t.packets;
            e.up += t.up;
            e.down += t.down;
            e.problems += t.problems;
            e.start_us = e.start_us.min(t.start_us);
            e.end_us = e.end_us.max(t.end_us);
            e.rtt_us = match (e.rtt_us, t.rtt_us) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        rows = map.into_values().collect();
    }
    let total = rows.len();
    // ties are broken by the filter text so rows do not jump around
    rows.sort_by(|a, b| {
        let k = |t: &Talk| match sort {
            TalkSort::Bytes => (t.up + t.down) as i64,
            TalkSort::Packets => t.packets as i64,
            TalkSort::Recent => t.end_us,
            TalkSort::Duration => t.end_us - t.start_us,
            TalkSort::Rtt => t.rtt_us.unwrap_or(-1),
            TalkSort::Problems => t.problems.into(),
        };
        k(b).cmp(&k(a)).then_with(|| a.filter.cmp(&b.filter))
    });
    rows.truncate(MAX_ROWS);
    (rows, total)
}

/// Family whose colour a row gets: trouble first, then the protocol
pub fn row_family(p: &Packet) -> (Family, bool) {
    let loud = Flags(Flags::DUP_ACK.0 | Flags::ACKED_UNSEEN.0);
    let bad = Flags(p.flags.0 & !loud.0).bad();
    (p.proto.family(), bad)
}

fn ascii(b: &[u8]) -> String {
    b.iter()
        .map(|c| {
            if c.is_ascii_graphic() || *c == b' ' {
                char::from(*c)
            } else {
                '.'
            }
        })
        .collect()
}

/// Text of a chunk, one string per line, binary shown as dots
pub fn lines(data: &[u8]) -> Vec<String> {
    let binary = data
        .iter()
        .take(512)
        .filter(|b| **b < 9 || (14..32).contains(*b) || **b >= 0x80)
        .count()
        * 4
        > data.len().min(512);
    if binary {
        return vec![format!(
            "({} bytes of binary data, open Hex to see them)  {}",
            data.len(),
            ascii(&data[..data.len().min(90)])
        )];
    }
    String::from_utf8_lossy(data)
        .split('\n')
        .map(|l| {
            let l = l.strip_suffix('\r').unwrap_or(l);
            l.chars()
                .map(|c| {
                    if c == '\t' {
                        ' '
                    } else if c.is_control() {
                        '.'
                    } else {
                        c
                    }
                })
                .collect()
        })
        .collect()
}

/// Filter for the MAC address or name shown in a cell
pub fn cell_filter(p: &Packet, src: bool) -> String {
    let (ip, mac) = if src {
        (p.src, p.smac)
    } else {
        (p.dst, p.dmac)
    };
    match (ip, mac) {
        (Some(ip), _) => format!("ip.addr == {ip}"),
        (None, Some(m)) => format!("eth.addr == {}", hex(&m)),
        _ => String::new(),
    }
}
