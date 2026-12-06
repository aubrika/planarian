//! The Graph view: units grouped by what they are (your session, system
//! services, filesystems and devices, targets), each box saying in words what
//! state the unit is in, with desired, observed and health kept apart as
//! three captioned indicators. Planarian's own `planarian-hold@<unit>` helpers
//! are hidden unless asked for; a held unit shows that on itself.
//!
//! Everything that decides what is drawn (grouping, labels, state words,
//! truncation, layout, edge end points) is a pure function of the report, so
//! it is tested without a window.

use crate::{MUTED, Message, RAISED, TEXT};
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, LineDash, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};
use planarian_ipc::{ConsoleReport, GraphNode};
use planarian_schema::{EdgeKind, Scope, UnitId, UnitKind, UnitStatus};
use std::collections::{BTreeMap, BTreeSet};

pub const LEGEND: &str = "Each box says what the unit is doing now, in words, with a shape and colour.\n\
    The three dots say: what Planarian wants (wants), what the system reports (is), and the health checks (health).\n\
    Select a unit to see what it needs and what needs it. Hatched: left alone on request. A clock: no fresh evidence.";

/// A box in the graph.
pub const NODE: Size = Size::new(214.0, 88.0);
/// The narrowest canvas that holds one box; narrower windows scroll sideways.
pub const MIN_WIDTH: f32 = NODE.width + 2.0 * PAD;
/// Room for a box's state words: the box less its margins, the shape and the
/// stale clock. Every state's words must fit it (tested).
pub const STATE_WIDTH: f32 = NODE.width - 16.0 - 18.0 - 18.0;

// The state words stay left of the stale-evidence clock at the box's right edge.
const _: () = assert!(26.0 + STATE_WIDTH <= NODE.width - 16.0 - 6.0);
const GAP: f32 = 12.0;
const PAD: f32 = 12.0;
const GROUP_HEAD: f32 = 28.0;
const LEGEND_H: f32 = 34.0;
const TITLE_SIZE: f32 = 14.0;
const SMALL_SIZE: f32 = 12.0;
const ID_SIZE: f32 = 10.0;

/// The prefix of Planarian's own hold helpers (`planarian-hold@<unit>`): one
/// per network tool, internal machinery rather than something the user runs.
pub const INTERNAL_PREFIX: &str = "planarian-hold@";

// ---- What a unit is -------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Session,
    System,
    Storage,
    Targets,
    Internal,
}

impl Group {
    pub const ORDER: [Group; 5] = [Group::Session, Group::System, Group::Storage, Group::Targets, Group::Internal];

    pub fn title(self) -> &'static str {
        match self {
            Group::Session => "Your session",
            Group::System => "System services",
            Group::Storage => "Filesystems and devices",
            Group::Targets => "Milestones (targets)",
            Group::Internal => "Planarian's network holds (internal)",
        }
    }
}

pub fn is_internal(u: &UnitId) -> bool {
    u.kind == UnitKind::Service && matches!(u.scope, Scope::System) && u.name.starts_with(INTERNAL_PREFIX)
}

pub fn group_of(u: &UnitId) -> Group {
    if is_internal(u) {
        Group::Internal
    } else if matches!(u.scope, Scope::User { .. }) {
        Group::Session
    } else {
        match u.kind {
            UnitKind::Device => Group::Storage,
            UnitKind::Target => Group::Targets,
            UnitKind::Service => Group::System,
        }
    }
}

/// The unit a hold helper holds: `planarian-hold@sshd` holds `service:sshd`.
pub fn held_unit(hold: &UnitId) -> Option<UnitId> {
    is_internal(hold).then(|| UnitId::service(&hold.name[INTERNAL_PREFIX.len()..]))
}

/// The units whose traffic is held now: those whose hold helper is active.
pub fn held_units(r: &ConsoleReport) -> BTreeSet<UnitId> {
    r.nodes.iter().filter(|n| n.observed.starts_with("Active")).filter_map(|n| held_unit(&n.unit)).collect()
}

/// A human title for a unit, with the raw id kept for the smaller line. The
/// daemon does not send systemd's `Description=` yet, so this is a mapping of
/// the names a desktop commonly has, and the name itself otherwise.
pub struct Label {
    pub title: String,
    pub id: String,
}

fn friendly(name: &str) -> Option<&'static str> {
    Some(match name {
        "fs-root" => "Root filesystem (/)",
        "fs-boot" => "Boot partition (/boot)",
        "fs-home" => "Home folders (/home)",
        "graphical-session" => "Graphical desktop session",
        "wireplumber" => "WirePlumber (audio routing)",
        "pipewire" => "PipeWire (audio and video)",
        "pipewire-pulse" => "PipeWire (PulseAudio bridge)",
        "NetworkManager" => "Network Manager",
        "NetworkManager-wait-online" => "Wait until the network is up",
        "sshd" => "SSH server",
        "display-manager" => "Login screen",
        "cosmic-greeter" => "COSMIC login screen",
        "systemd-resolved" => "DNS resolver",
        "systemd-timesyncd" => "Clock synchronisation",
        "systemd-logind" => "Login and seat manager",
        "planariad" => "Planarian daemon",
        "dbus" => "Message bus (D-Bus)",
        "cups" => "Printing",
        "bluetooth" => "Bluetooth",
        _ => return None,
    })
}

pub fn label(u: &UnitId) -> Label {
    let id = u.to_string();
    let title = match held_unit(u) {
        Some(inner) => format!("Hold for {}", label(&inner).title),
        None => match friendly(&u.name) {
            Some(t) => t.to_string(),
            None => match u.name.strip_prefix("fs-") {
                Some(rest) if u.kind == UnitKind::Device => format!("Filesystem {rest}"),
                _ => u.name.clone(),
            },
        },
    };
    Label { title, id }
}

/// How a unit is doing, for a glance: a colour and a shape, never the colour
/// alone (the words say it too).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Running as wanted: a filled circle.
    Good,
    /// Running but unhealthy, or not as wanted yet: a triangle.
    Attention,
    /// Failed, or its network traffic is held: a diamond.
    Bad,
    /// Idle, absent or no fresh evidence: a hollow circle.
    Quiet,
    /// Changed by the user (left alone, stopped on request): a square.
    Changed,
}

/// The short words a box shows for a unit's state, and its tone. They are
/// short on purpose: they must fit [`STATE_WIDTH`] whole (a test pins it), so
/// the state is never cut off. Whether the unit's traffic is held is a badge of
/// its own, not part of these words.
pub fn state_words(n: &GraphNode) -> (&'static str, Tone) {
    use UnitStatus as S;
    if is_internal(&n.unit) {
        // A hold helper is active exactly while it holds its unit's traffic.
        return match &n.health {
            S::Failed(_) => ("hold failed", Tone::Bad),
            S::Degraded(_) => ("hold unhealthy", Tone::Attention),
            S::Transitioning => ("hold changing", Tone::Attention),
            _ if n.observed.starts_with("Active") => ("holding traffic", Tone::Bad),
            _ => ("not holding", Tone::Quiet),
        };
    }
    match &n.health {
        S::Failed(_) => ("failed", Tone::Bad),
        S::Overridden(d) => (
            match d {
                planarian_schema::OverrideDesired::LeaveAlone => "left alone by you",
                planarian_schema::OverrideDesired::Stopped => "stopped by you",
                planarian_schema::OverrideDesired::Absent => "disabled by you",
                planarian_schema::OverrideDesired::Detected => "detached by you",
            },
            Tone::Changed,
        ),
        _ if n.suppressed => ("left alone by you", Tone::Changed),
        S::Degraded(_) => ("unhealthy", Tone::Attention),
        S::Running => ("running", Tone::Good),
        S::Bound => ("driver bound", Tone::Good),
        S::Transitioning => ("starting or stopping", Tone::Attention),
        S::Stopped if n.expected && n.desired == "Running" => ("stopped, wanted", Tone::Attention),
        S::Stopped => ("stopped", Tone::Quiet),
        S::Unknown => ("no recent data", Tone::Quiet),
        S::Absent => ("not present", Tone::Quiet),
        S::Detected => ("no driver bound", Tone::Quiet),
        S::NotExpected => ("not needed now", Tone::Quiet),
    }
}

/// The tone of a unit's box: a held unit is `Bad` whatever else it is.
pub fn box_tone(n: &GraphNode, held: bool) -> Tone {
    if held { Tone::Bad } else { state_words(n).1 }
}

/// The words for a unit's state in full (the detail panel, the summary): the
/// short words, and "traffic held" for a held unit.
pub fn state(n: &GraphNode, held: bool) -> (String, Tone) {
    let (words, _) = state_words(n);
    if held { (format!("{words} · traffic held"), Tone::Bad) } else { (words.to_string(), state_words(n).1) }
}

/// An upper estimate of a glyph's width in ems for a sans-serif font: narrow
/// letters and punctuation are cheap, `m`, `w`, `%` and anything outside ASCII
/// are charged a full em, `@` a little more, wide symbols (`&`, `+`, `=`) 0.9,
/// capitals 0.82, everything else 0.66. A test
/// checks it is no smaller than the real advance of every printable ASCII
/// character in Fira Sans (the font the console bundles) and, where installed,
/// DejaVu Sans (among the widest common sans fonts); the canvas cannot measure
/// text, so the estimate is generous.
pub fn glyph_em(c: char) -> f32 {
    match c {
        'i' | 'j' | 'l' | 't' | 'f' | 'r' | 'I' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | ' ' | '(' | ')' | '-' => {
            0.42
        }
        '/' => 0.55,
        'm' | 'w' | 'M' | 'W' | '%' => 1.0,
        '@' => 1.05,
        '&' | '#' | '+' | '<' | '=' | '>' | '^' | '~' => 0.9,
        c if !c.is_ascii() => 1.0,
        c if c.is_uppercase() => 0.82,
        _ => 0.66,
    }
}

/// The estimated width of `s` in ems.
pub fn text_em(s: &str) -> f32 {
    s.chars().map(glyph_em).sum()
}

/// `s` itself when its estimated width at `size` pixels fits `width`, else the
/// longest start of it that fits with an ellipsis after it. Never cuts a
/// character in half, and the result's estimated width is within `width`
/// (except that a box narrower than the ellipsis gets just the ellipsis).
pub fn fit_text(s: &str, width: f32, size: f32) -> String {
    let budget = width / size;
    if text_em(s) <= budget {
        return s.to_string();
    }
    let mut used = glyph_em('…');
    let mut out = String::new();
    for c in s.chars() {
        let w = glyph_em(c);
        if used + w > budget {
            break;
        }
        used += w;
        out.push(c);
    }
    out.push('…');
    out
}

/// The diagonal strokes that hatch a box, each clipped to it: a segment
/// from the top edge down-left to the left or bottom edge. Every end point is
/// on or inside the box.
pub fn hatch_segments(rect: Rectangle) -> Vec<(Point, Point)> {
    let (w, h) = (rect.width, rect.height);
    let mut out = vec![];
    let mut x = 0.0;
    while x < w + h {
        // The line from (x, 0) down and to the left: points (x - t, t).
        let top = Point::new(x.min(w), (x - w).max(0.0));
        let bottom = Point::new((x - h).max(0.0), x.min(h));
        out.push((Point::new(rect.x + top.x, rect.y + top.y), Point::new(rect.x + bottom.x, rect.y + bottom.y)));
        x += 9.0;
    }
    out
}

/// The words a detail panel shows for one unit.
pub struct Detail {
    pub title: String,
    pub id: String,
    pub state: String,
    pub lines: Vec<String>,
    pub needs: Vec<String>,
    pub needed_by: Vec<String>,
}

pub fn detail(r: &ConsoleReport, n: &GraphNode) -> Detail {
    let held = held_units(r).contains(&n.unit);
    let l = label(&n.unit);
    let (state, _) = state(n, held);
    let mut lines = vec![
        format!("wants: {}{}", n.desired, if n.expected { "" } else { " (not now)" }),
        format!("is: {}", n.observed),
        format!("health: {}", planarian_ipc::status_words(&n.health)),
    ];
    if held {
        lines.push("Its network traffic is blocked until it is back.".to_string());
    }
    if n.stale {
        lines.push("No fresh evidence of its state.".to_string());
    }
    let name_of = |u: &UnitId| {
        let l = label(u);
        if l.title == u.name { l.title } else { format!("{} ({})", l.title, u.name) }
    };
    let mut needs = vec![];
    let mut needed_by = vec![];
    for e in &r.edges {
        if matches!(e.kind, EdgeKind::Requires | EdgeKind::Wants) {
            if e.from == n.unit {
                needs.push(name_of(&e.to));
            } else if e.to == n.unit {
                needed_by.push(name_of(&e.from));
            }
        }
    }
    Detail { title: l.title, id: l.id, state, lines, needs, needed_by }
}

/// The units the graph shows. Planarian's own hold helpers are hidden unless
/// asked for, except two kinds: a helper that is itself in trouble (failed,
/// unhealthy or changing), and a helper that is holding traffic for a unit with
/// no box of its own (an unmanaged network tool): there the helper is the only
/// place the hold can be seen. An idle helper of such a unit stays hidden, and
/// so does a helper of a unit with a box (that box says "traffic held").
pub fn visible(r: &ConsoleReport, show_internal: bool) -> Vec<&GraphNode> {
    let present: BTreeSet<&UnitId> = r.nodes.iter().map(|n| &n.unit).collect();
    r.nodes
        .iter()
        .filter(|n| {
            show_internal
                || !is_internal(&n.unit)
                || matches!(n.health, UnitStatus::Failed(_) | UnitStatus::Degraded(_) | UnitStatus::Transitioning)
                || (n.observed.starts_with("Active") && held_unit(&n.unit).is_none_or(|u| !present.contains(&u)))
        })
        .collect()
}

/// One line for the top of the view.
pub fn summary(r: &ConsoleReport, show_internal: bool) -> String {
    let held = held_units(r);
    let shown = visible(r, show_internal);
    let hidden = r.nodes.len() - shown.len();
    let running = shown.iter().filter(|n| state(n, false).1 == Tone::Good).count();
    let attention =
        shown.iter().filter(|n| matches!(state(n, held.contains(&n.unit)).1, Tone::Bad | Tone::Attention)).count();
    let mut s = format!("{} units · {running} running · {attention} need a look", shown.len());
    if !held.is_empty() {
        s.push_str(&format!(" · {} with traffic held", held.len()));
    }
    if hidden > 0 {
        s.push_str(&format!(" · {hidden} internal hidden"));
    }
    s
}

// ---- Layout ---------------------------------------------------------------

/// Where everything goes, for one width.
#[derive(Clone, Debug, Default)]
pub struct Placed {
    /// The canvas width the layout needs: the asked width, or [`MIN_WIDTH`]
    /// when the window is narrower (the view then scrolls sideways).
    pub width: f32,
    pub groups: Vec<(Group, Rectangle)>,
    pub nodes: BTreeMap<UnitId, Rectangle>,
    pub height: f32,
}

/// Groups stacked down the page, each a labelled panel with its units in
/// rows, alphabetical by the title shown.
pub fn layout(r: &ConsoleReport, show_internal: bool, width: f32) -> Placed {
    let visible = visible(r, show_internal);
    let width = width.max(MIN_WIDTH);
    let inner = width - 2.0 * PAD;
    let per_row = (((inner + GAP) / (NODE.width + GAP)).floor() as usize).max(1);
    let mut out = Placed { width, ..Placed::default() };
    let mut y = LEGEND_H;
    for g in Group::ORDER {
        let mut units: Vec<&GraphNode> = visible.iter().copied().filter(|n| group_of(&n.unit) == g).collect();
        if units.is_empty() {
            continue;
        }
        units.sort_by_cached_key(|n| (label(&n.unit).title.to_lowercase(), n.unit.clone()));
        let rows = units.len().div_ceil(per_row);
        let h = GROUP_HEAD + rows as f32 * (NODE.height + GAP) + PAD - GAP;
        out.groups.push((g, Rectangle::new(Point::new(0.0, y), Size::new(width, h))));
        for (i, n) in units.iter().enumerate() {
            let (row, col) = (i / per_row, i % per_row);
            let at =
                Point::new(PAD + col as f32 * (NODE.width + GAP), y + GROUP_HEAD + row as f32 * (NODE.height + GAP));
            out.nodes.insert(n.unit.clone(), Rectangle::new(at, NODE));
        }
        y += h + GAP;
    }
    out.height = y;
    out
}

/// Where a line from the middle of `rect` towards `toward` leaves the box.
pub fn edge_point(rect: Rectangle, toward: Point) -> Point {
    let c = Point::new(rect.x + rect.width / 2.0, rect.y + rect.height / 2.0);
    let (dx, dy) = (toward.x - c.x, toward.y - c.y);
    if dx == 0.0 && dy == 0.0 {
        return c;
    }
    let sx = if dx == 0.0 { f32::INFINITY } else { (rect.width / 2.0) / dx.abs() };
    let sy = if dy == 0.0 { f32::INFINITY } else { (rect.height / 2.0) / dy.abs() };
    let s = sx.min(sy);
    Point::new(c.x + dx * s, c.y + dy * s)
}

// ---- Colours --------------------------------------------------------------

fn tone_color(t: Tone) -> Color {
    match t {
        Tone::Good => Color::from_rgb8(0x3f, 0xb5, 0x6a),
        Tone::Attention => Color::from_rgb8(0xe0, 0xa4, 0x3a),
        Tone::Bad => Color::from_rgb8(0xe0, 0x52, 0x4f),
        Tone::Quiet => Color::from_rgb8(0x9a, 0x9f, 0xa5),
        Tone::Changed => Color::from_rgb8(0x7a, 0x8f, 0xe0),
    }
}

fn observed_color(o: &str) -> Color {
    if o.starts_with("Active") || o.starts_with("Bound") {
        tone_color(Tone::Good)
    } else if o.starts_with("Failed") {
        tone_color(Tone::Bad)
    } else if o.starts_with("Transitioning") {
        tone_color(Tone::Attention)
    } else {
        tone_color(Tone::Quiet)
    }
}

fn desired_color(n: &GraphNode) -> Color {
    if !n.expected || n.desired == "Stopped" || n.desired == "Absent" {
        tone_color(Tone::Quiet)
    } else {
        tone_color(Tone::Good)
    }
}

fn health_color(s: &UnitStatus) -> Color {
    state_tone_of_health(s)
}

fn state_tone_of_health(s: &UnitStatus) -> Color {
    use UnitStatus as S;
    tone_color(match s {
        S::Running | S::Bound => Tone::Good,
        S::Degraded(_) | S::Transitioning => Tone::Attention,
        S::Failed(_) => Tone::Bad,
        S::Overridden(_) => Tone::Changed,
        S::Stopped | S::Absent | S::Detected | S::Unknown | S::NotExpected => Tone::Quiet,
    })
}

// ---- Drawing --------------------------------------------------------------

pub struct Graph<'a> {
    pub report: &'a ConsoleReport,
    pub selected: Option<&'a UnitId>,
    pub show_internal: bool,
    /// Draw every link, not only the selected unit's.
    pub show_links: bool,
    /// Cleared when the report, the selection or a toggle changes, so
    /// animation frames elsewhere in the window do not redraw the graph.
    pub cache: &'a canvas::Cache,
}

/// A tone's shape, centred on `c`: a filled circle, a triangle, a diamond, a
/// hollow circle, a square.
fn shape(f: &mut Frame, tone: Tone, c: Point, r: f32) {
    let color = tone_color(tone);
    match tone {
        Tone::Good => f.fill(&Path::circle(c, r), color),
        Tone::Quiet => f.stroke(&Path::circle(c, r - 0.75), Stroke::default().with_color(color).with_width(1.5)),
        Tone::Attention => f.fill(
            &Path::new(|b| {
                b.move_to(Point::new(c.x, c.y - r));
                b.line_to(Point::new(c.x + r, c.y + r * 0.8));
                b.line_to(Point::new(c.x - r, c.y + r * 0.8));
                b.close();
            }),
            color,
        ),
        Tone::Bad => f.fill(
            &Path::new(|b| {
                b.move_to(Point::new(c.x, c.y - r));
                b.line_to(Point::new(c.x + r, c.y));
                b.line_to(Point::new(c.x, c.y + r));
                b.line_to(Point::new(c.x - r, c.y));
                b.close();
            }),
            color,
        ),
        Tone::Changed => {
            f.fill(&Path::rectangle(Point::new(c.x - r * 0.8, c.y - r * 0.8), Size::new(r * 1.6, r * 1.6)), color)
        }
    }
}

/// Text ellipsized to fit `width` pixels, drawn at `at`. What fits is chosen
/// by [`fit_text`]'s generous width estimate; `max_width` is left unbounded so
/// the text never wraps onto the row below.
fn fitted(f: &mut Frame, at: Point, width: f32, content: &str, size: f32, color: Color) {
    f.fill_text(Text {
        content: fit_text(content, width, size),
        position: at,
        size: size.into(),
        color,
        ..Text::default()
    });
}

impl canvas::Program<Message> for Graph<'_> {
    type State = ();

    fn update(
        &self,
        _state: &mut (),
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<Message>> {
        let canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) = event else { return None };
        let p = cursor.position_in(bounds)?;
        let placed = layout(self.report, self.show_internal, bounds.width);
        let hit = placed.nodes.iter().find(|(_, r)| r.contains(p))?;
        Some(canvas::Action::publish(Message::Select(hit.0.clone())))
    }

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        vec![self.cache.draw(renderer, bounds.size(), |f| self.paint(f, bounds))]
    }
}

impl Graph<'_> {
    fn links(&self, f: &mut Frame, placed: &Placed, only: Option<&UnitId>, strong: bool) {
        for e in &self.report.edges {
            if let Some(u) = only
                && &e.from != u
                && &e.to != u
            {
                continue;
            }
            let (Some(a), Some(b)) = (placed.nodes.get(&e.from), placed.nodes.get(&e.to)) else { continue };
            let (ca, cb) = (
                Point::new(a.x + a.width / 2.0, a.y + a.height / 2.0),
                Point::new(b.x + b.width / 2.0, b.y + b.height / 2.0),
            );
            let (pa, pb) = (edge_point(*a, cb), edge_point(*b, ca));
            let (segments, width, alpha): (&[f32], f32, f32) = match e.kind {
                EdgeKind::Requires => (&[], 2.0, 0.9),
                EdgeKind::Wants => (&[8.0, 5.0], 1.8, 0.85),
                EdgeKind::Ordering => (&[2.0, 4.0], 1.2, 0.6),
                EdgeKind::Diagnostic { confidence } => {
                    (&[10.0, 4.0, 2.0, 4.0], 1.8, 0.3 + 0.5 * confidence.0 as f32 / 1000.0)
                }
            };
            let (alpha, width) = if strong { (alpha, width + 0.5) } else { (alpha * 0.22, width.min(1.2)) };
            let color = Color { a: alpha, ..Color::from_rgb8(0xc8, 0xcc, 0xd2) };
            let stroke = Stroke {
                line_dash: LineDash { segments, offset: 0 },
                ..Stroke::default().with_color(color).with_width(width)
            };
            f.stroke(&Path::line(pa, pb), stroke);
            if strong {
                // An end dot at the unit the line points to.
                f.fill(&Path::circle(pb, 3.5), Color { a: 0.95, ..color });
            }
        }
    }

    fn paint(&self, f: &mut Frame, bounds: Rectangle) {
        let placed = layout(self.report, self.show_internal, bounds.width);
        let held = held_units(self.report);

        // The legend: the five tones, each its shape and its words.
        let mut x = PAD;
        for (tone, words) in [
            (Tone::Good, "running"),
            (Tone::Attention, "needs a look"),
            (Tone::Bad, "failed or held"),
            (Tone::Quiet, "idle or unknown"),
            (Tone::Changed, "changed by you"),
        ] {
            shape(f, tone, Point::new(x + 6.0, 16.0), 6.0);
            f.fill_text(Text {
                content: words.to_string(),
                position: Point::new(x + 18.0, 8.0),
                size: 13.0.into(),
                color: TEXT,
                ..Text::default()
            });
            x += 30.0 + words.chars().count() as f32 * 7.4;
        }

        for (g, rect) in &placed.groups {
            let panel = Path::rounded_rectangle(rect.position(), rect.size(), 8.0.into());
            f.fill(&panel, Color::from_rgb8(0x1b, 0x1e, 0x21));
            let count = placed.nodes.keys().filter(|u| group_of(u) == *g).count();
            f.fill_text(Text {
                content: format!("{}  ·  {count}", g.title()),
                position: Point::new(rect.x + PAD, rect.y + 7.0),
                size: 13.0.into(),
                color: MUTED,
                ..Text::default()
            });
        }

        // Faint links underneath, when asked; the selection's links on top.
        if self.show_links {
            self.links(f, &placed, None, false);
        }

        for n in &self.report.nodes {
            let Some(rect) = placed.nodes.get(&n.unit) else { continue };
            let at = rect.position();
            let is_held = held.contains(&n.unit);
            let (words, _) = state_words(n);
            let tone = box_tone(n, is_held);
            let path = Path::rounded_rectangle(at, NODE, 6.0.into());
            f.fill(&path, if n.stale { Color::from_rgb8(0x2e, 0x31, 0x35) } else { RAISED });
            if n.suppressed {
                // Hatching: diagonal strokes, each clipped to the box by geometry.
                for (a, b) in hatch_segments(*rect) {
                    f.stroke(
                        &Path::line(a, b),
                        Stroke::default().with_color(Color::from_rgba8(0x7a, 0x8f, 0xe0, 0.35)).with_width(1.0),
                    );
                }
            }
            let selected = self.selected == Some(&n.unit);
            // The outline carries the tone for anything that needs a look.
            let outline = match tone {
                Tone::Bad | Tone::Attention => tone_color(tone),
                _ => Color::from_rgb8(0x4a, 0x4f, 0x56),
            };
            f.stroke(
                &path,
                Stroke::default().with_color(if selected { TEXT } else { outline }).with_width(if selected {
                    2.5
                } else {
                    1.5
                }),
            );
            let l = label(&n.unit);
            let inner = NODE.width - 16.0;
            // The title, the raw id small under it, then the state in words with
            // its shape: each ellipsized to the box. The state words are short
            // enough to fit whole.
            fitted(f, Point::new(at.x + 8.0, at.y + 5.0), inner, &l.title, TITLE_SIZE, TEXT);
            fitted(f, Point::new(at.x + 8.0, at.y + 24.0), inner, &l.id, ID_SIZE, MUTED);
            shape(f, tone, Point::new(at.x + 14.0, at.y + 49.0), 5.5);
            fitted(f, Point::new(at.x + 26.0, at.y + 42.0), STATE_WIDTH, words, SMALL_SIZE, tone_color(tone));
            if is_held {
                // A badge of its own, so the hold is never cut off with the words.
                let pill = Path::rounded_rectangle(
                    Point::new(at.x + NODE.width - 52.0, at.y + NODE.height - 22.0),
                    Size::new(44.0, 16.0),
                    8.0.into(),
                );
                f.fill(&pill, tone_color(Tone::Bad));
                f.fill_text(Text {
                    content: "HELD".to_string(),
                    position: Point::new(at.x + NODE.width - 42.0, at.y + NODE.height - 21.0),
                    size: 11.0.into(),
                    color: Color::WHITE,
                    ..Text::default()
                });
            }
            // The three indicators, captioned.
            let dots =
                [("wants", desired_color(n)), ("is", observed_color(&n.observed)), ("health", health_color(&n.health))];
            let mut dx = at.x + 14.0;
            for (caption, c) in dots {
                let y = at.y + NODE.height - 11.0;
                f.fill(&Path::circle(Point::new(dx, y), 4.0), c);
                f.fill_text(Text {
                    content: caption.to_string(),
                    position: Point::new(dx + 7.0, y - 6.5),
                    size: 10.0.into(),
                    color: MUTED,
                    ..Text::default()
                });
                dx += 12.0 + caption.chars().count() as f32 * 6.0 + 8.0;
            }
            if n.stale {
                // A small clock: no fresh evidence.
                let c = Point::new(at.x + NODE.width - 16.0, at.y + 49.0);
                let s = Stroke::default().with_color(MUTED).with_width(1.2);
                f.stroke(&Path::circle(c, 6.0), s);
                f.stroke(&Path::line(c, Point::new(c.x, c.y - 4.0)), s);
                f.stroke(&Path::line(c, Point::new(c.x + 3.0, c.y)), s);
            }
        }

        // The selected unit's links, on top of the boxes, with an end dot.
        if let Some(u) = self.selected {
            self.links(f, &placed, Some(u), true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use planarian_ipc::{GraphEdge, StatusReport};
    use planarian_schema::GenerationId;
    use proptest::prelude::*;

    fn node_for(unit: UnitId, health: UnitStatus, observed: &str) -> GraphNode {
        GraphNode {
            unit,
            desired: "Running".into(),
            expected: true,
            observed: observed.into(),
            health,
            suppressed: false,
            stale: false,
        }
    }

    fn node(name: &str) -> GraphNode {
        node_for(UnitId::service(name), UnitStatus::Running, "Active")
    }

    fn report(nodes: Vec<GraphNode>, edges: Vec<GraphEdge>) -> ConsoleReport {
        let status: StatusReport = serde_json::from_value(serde_json::json!({
            "generation": 1, "known_good": null, "live_tested": null, "accepted_baseline": null,
            "boot_default": null, "baseline_note": null, "units": [], "incidents": [], "pending": [],
            "in_flight": [], "interlock": [], "reconciliation": null, "notices": []
        }))
        .unwrap();
        ConsoleReport {
            status,
            nodes,
            edges,
            timeline: vec![],
            previous: None,
            last_booted: Some(GenerationId(1)),
            candidates: vec![],
            last_change_reverted: false,
            now: Default::default(),
        }
    }

    fn hold(of: &str, active: bool) -> GraphNode {
        node_for(
            UnitId::service(&format!("{INTERNAL_PREFIX}{of}")),
            if active { UnitStatus::Running } else { UnitStatus::Stopped },
            if active { "Active" } else { "Inactive" },
        )
    }

    #[test]
    fn a_group_is_alphabetical_by_the_title_shown() {
        // Titles: "Bluetooth", "cron", "Root filesystem (/)"-style mapped names
        // sort with the names they show, ignoring case.
        let r = report(vec![node("cron"), node("bluetooth"), node("avahi-daemon"), node("Zeta")], vec![]);
        let p = layout(&r, false, 1000.0);
        let mut by_x: Vec<(&UnitId, f32)> = p.nodes.iter().map(|(u, r)| (u, r.x)).collect();
        by_x.sort_by(|a, b| a.1.total_cmp(&b.1));
        let titles: Vec<String> = by_x.iter().map(|(u, _)| label(u).title).collect();
        assert_eq!(titles, ["avahi-daemon", "Bluetooth", "cron", "Zeta"]);
    }

    #[test]
    fn hold_helpers_are_hidden_by_default_and_their_unit_says_it_is_held() {
        let r = report(vec![node("sshd"), node("tunnel"), hold("tunnel", true), hold("sshd", false)], vec![]);
        // (An active helper whose unit has a box says so on that box.)
        let hidden = layout(&r, false, 900.0);
        assert!(hidden.nodes.keys().all(|u| !is_internal(u)), "internal helpers hidden: {:?}", hidden.nodes.keys());
        assert_eq!(hidden.nodes.len(), 2);
        let shown = layout(&r, true, 900.0);
        assert_eq!(shown.nodes.len(), 4);
        // Only the active helper means traffic is held.
        let held = held_units(&r);
        assert_eq!(held, [UnitId::service("tunnel")].into());
        let (words, tone) = state(&r.nodes[1], true);
        assert_eq!(words, "running · traffic held");
        assert_eq!(tone, Tone::Bad);
        assert!(summary(&r, false).contains("1 with traffic held"));
        assert!(summary(&r, false).contains("2 internal hidden"));
        // The hidden helpers' edges are not drawn either (no node to draw to).
        assert!(!hidden.nodes.contains_key(&UnitId::service("planarian-hold@tunnel")));
    }

    #[test]
    fn a_helper_in_trouble_or_with_no_unit_box_is_shown_though_internal_units_are_hidden() {
        let mut failed = hold("sshd", false);
        failed.health = UnitStatus::Failed(planarian_schema::Reason::ExitCode(1));
        failed.observed = "Failed: exit code 1".into();
        let mut changing = hold("tunnel", false);
        changing.health = UnitStatus::Transitioning;
        let mut unhealthy = hold("lamp", false);
        unhealthy.health = UnitStatus::Degraded(vec![]);
        // `ghost` is an unmanaged network tool: a hold, but no box for the tool;
        // `idle-ghost` is one whose hold is not standing.
        let r = report(
            vec![
                node("sshd"),
                node("tunnel"),
                node("web"),
                failed,
                changing,
                unhealthy,
                hold("ghost", true),
                hold("idle-ghost", false),
                hold("web", false),
            ],
            vec![],
        );
        let shown: BTreeSet<String> = visible(&r, false).iter().map(|n| n.unit.name.clone()).collect();
        assert!(shown.contains("planarian-hold@sshd"), "a failed helper is shown: {shown:?}");
        assert!(shown.contains("planarian-hold@tunnel"), "a changing helper is shown: {shown:?}");
        assert!(shown.contains("planarian-hold@ghost"), "the only place a ghost's hold shows: {shown:?}");
        assert!(shown.contains("planarian-hold@lamp"), "an unhealthy helper is shown: {shown:?}");
        assert!(!shown.contains("planarian-hold@web"), "an idle helper of a unit with a box stays hidden: {shown:?}");
        assert!(!shown.contains("planarian-hold@idle-ghost"), "an idle ghost's helper stays hidden: {shown:?}");
        // An active helper of a unit with a box is not shown: the box says "traffic held".
        let held_r = report(vec![node("web"), hold("web", true)], vec![]);
        assert!(visible(&held_r, false).iter().all(|n| !is_internal(&n.unit)));
        // They count as needing a look, and the summary says what is still hidden.
        assert!(summary(&r, false).contains("2 internal hidden"), "{}", summary(&r, false));
        let (words, tone) = state(visible(&r, false).iter().find(|n| n.unit.name.ends_with("@ghost")).unwrap(), false);
        assert_eq!((words.as_str(), tone), ("holding traffic", Tone::Bad));
    }

    #[test]
    fn groups_split_the_session_from_system_services_and_filesystems() {
        let user: UnitId = "service@1000:wireplumber".parse().unwrap();
        let r = report(
            vec![
                node("sshd"),
                node_for(user.clone(), UnitStatus::Running, "Active"),
                node_for(UnitId::device("fs-root"), UnitStatus::Bound, "Bound"),
                node_for(UnitId::target("graphical-session"), UnitStatus::Running, "Active"),
            ],
            vec![],
        );
        assert_eq!(group_of(&UnitId::service("sshd")), Group::System);
        assert_eq!(group_of(&user), Group::Session);
        assert_eq!(group_of(&UnitId::device("fs-root")), Group::Storage);
        assert_eq!(group_of(&UnitId::target("graphical-session")), Group::Targets);
        let p = layout(&r, false, 900.0);
        assert_eq!(p.groups.len(), 4);
        // The panels do not overlap and each unit is inside its own panel.
        for w in p.groups.windows(2) {
            assert!(w[0].1.y + w[0].1.height <= w[1].1.y, "{:?}", p.groups);
        }
        for (u, rect) in &p.nodes {
            let (_, panel) = p.groups.iter().find(|(g, _)| *g == group_of(u)).expect("its panel");
            assert!(
                panel.contains(rect.position())
                    && panel.contains(Point::new(rect.x + rect.width, rect.y + rect.height))
            );
        }
    }

    /// Every status the schema has, with every variant of the ones that carry
    /// something, as (health, expected, desired, words, tone).
    fn every_status() -> Vec<(UnitStatus, bool, &'static str, &'static str, Tone)> {
        use UnitStatus as S;
        use planarian_schema::{OverrideDesired as O, Reason};
        vec![
            (S::Running, true, "Running", "running", Tone::Good),
            (S::Degraded(vec![]), true, "Running", "unhealthy", Tone::Attention),
            (S::Stopped, true, "Running", "stopped, wanted", Tone::Attention),
            (S::Stopped, false, "Running", "stopped", Tone::Quiet),
            (S::Stopped, true, "Stopped", "stopped", Tone::Quiet),
            (S::Overridden(O::LeaveAlone), true, "Running", "left alone by you", Tone::Changed),
            (S::Overridden(O::Stopped), true, "Running", "stopped by you", Tone::Changed),
            (S::Overridden(O::Absent), true, "Running", "disabled by you", Tone::Changed),
            (S::Overridden(O::Detected), true, "Running", "detached by you", Tone::Changed),
            (S::Unknown, true, "Running", "no recent data", Tone::Quiet),
            (S::Failed(Reason::ExitCode(1)), true, "Running", "failed", Tone::Bad),
            (S::Failed(Reason::DriverError("x".into())), true, "Running", "failed", Tone::Bad),
            (S::Failed(Reason::Backend("x".into())), true, "Running", "failed", Tone::Bad),
            (S::Absent, true, "Running", "not present", Tone::Quiet),
            (S::Detected, true, "Running", "no driver bound", Tone::Quiet),
            (S::Bound, true, "Running", "driver bound", Tone::Good),
            (S::Transitioning, true, "Running", "starting or stopping", Tone::Attention),
            (S::NotExpected, true, "Running", "not needed now", Tone::Quiet),
        ]
    }

    #[test]
    fn every_state_has_words_and_a_tone_that_is_not_only_a_colour() {
        for (health, expected, desired, words, tone) in every_status() {
            let mut n = node_for(UnitId::service("x"), health.clone(), "Active");
            n.expected = expected;
            n.desired = desired.into();
            assert_eq!(state_words(&n), (words, tone), "{health:?} expected={expected} desired={desired}");
            assert_eq!(box_tone(&n, false), tone);
            // The same with the unit marked "left alone" (suppressed): a plain
            // status then reads as left alone, a failure still reads as failed.
            n.suppressed = true;
            let (w, t) = state_words(&n);
            if matches!(health, UnitStatus::Failed(_) | UnitStatus::Overridden(_)) {
                assert_eq!((w, t), (words, tone), "suppressed {health:?}");
            } else {
                assert_eq!((w, t), ("left alone by you", Tone::Changed), "suppressed {health:?}");
            }
        }
        // Held: the words keep their meaning and the tone is Bad whatever it was.
        for (health, expected, desired, words, _) in every_status() {
            let mut n = node_for(UnitId::service("x"), health, "Active");
            n.expected = expected;
            n.desired = desired.into();
            assert_eq!(box_tone(&n, true), Tone::Bad);
            assert_eq!(state(&n, true).0, format!("{words} · traffic held"));
            assert_eq!(state(&n, false).0, words);
        }
    }

    /// Hold helpers say whether they hold; a failed or changing one is a
    /// thing to look at.
    #[test]
    fn a_hold_helper_says_whether_it_is_holding() {
        use UnitStatus as S;
        let mut h = hold("x", true);
        assert_eq!(state_words(&h), ("holding traffic", Tone::Bad));
        h = hold("x", false);
        assert_eq!(state_words(&h), ("not holding", Tone::Quiet));
        h.health = S::Failed(planarian_schema::Reason::ExitCode(1));
        assert_eq!(state_words(&h), ("hold failed", Tone::Bad));
        h.health = S::Degraded(vec![]);
        assert_eq!(state_words(&h), ("hold unhealthy", Tone::Attention));
        h.health = S::Transitioning;
        assert_eq!(state_words(&h), ("hold changing", Tone::Attention));
    }

    /// The state is never cut off: every state's short words fit the box whole,
    /// stale or not (a stale box reserves room for its clock), held or not (the
    /// hold is a badge of its own).
    #[test]
    fn a_boxs_state_words_always_fit_whole() {
        let mut all: Vec<String> = every_status().iter().map(|e| e.3.to_string()).collect();
        all.extend(
            ["holding traffic", "not holding", "hold failed", "hold unhealthy", "hold changing"].map(String::from),
        );
        for w in all {
            assert_eq!(
                fit_text(&w, STATE_WIDTH, SMALL_SIZE),
                w,
                "{w:?} is {} em in {} em",
                text_em(&w),
                STATE_WIDTH / SMALL_SIZE
            );
        }
    }

    #[test]
    fn labels_say_what_a_unit_is_and_keep_the_id() {
        let l = label(&UnitId::device("fs-root"));
        assert_eq!((l.title.as_str(), l.id.as_str()), ("Root filesystem (/)", "device:fs-root"));
        assert_eq!(label(&UnitId::service("unmapped-thing")).title, "unmapped-thing");
        assert_eq!(label(&UnitId::device("fs-data")).title, "Filesystem data");
        assert_eq!(
            label(&UnitId::service("planarian-hold@NetworkManager-wait-online")).title,
            "Hold for Wait until the network is up"
        );
    }

    #[test]
    fn the_detail_names_what_a_unit_needs_and_what_needs_it() {
        let r = report(
            vec![node("app"), node("NetworkManager")],
            vec![
                GraphEdge {
                    from: UnitId::service("app"),
                    to: UnitId::service("NetworkManager"),
                    kind: EdgeKind::Requires,
                },
                GraphEdge { from: UnitId::service("app"), to: UnitId::service("db"), kind: EdgeKind::Wants },
                // Ordering and diagnostic edges are not needs.
                GraphEdge {
                    from: UnitId::service("NetworkManager"),
                    to: UnitId::service("app"),
                    kind: EdgeKind::Ordering,
                },
            ],
        );
        let d = detail(&r, &r.nodes[0]);
        // A mapped unit reads "title (name)"; an unmapped one is just its name.
        assert_eq!(d.needs, vec!["Network Manager (NetworkManager)".to_string(), "db".to_string()]);
        assert!(d.needed_by.is_empty());
        let d = detail(&r, &r.nodes[1]);
        assert_eq!(d.needed_by, vec!["app".to_string()]);
        assert!(d.needs.is_empty());
        assert_eq!((d.title.as_str(), d.id.as_str()), ("Network Manager", "service:NetworkManager"));
    }

    #[test]
    fn the_detail_says_when_traffic_is_held_and_when_evidence_is_stale() {
        let mut stale = node("tunnel");
        stale.stale = true;
        let r = report(vec![stale, hold("tunnel", true), node("calm")], vec![]);
        let d = detail(&r, &r.nodes[0]);
        assert_eq!(d.state, "running · traffic held");
        assert!(d.lines.iter().any(|l| l == "Its network traffic is blocked until it is back."), "{:?}", d.lines);
        assert!(d.lines.iter().any(|l| l == "No fresh evidence of its state."), "{:?}", d.lines);
        assert!(d.lines.iter().any(|l| l.starts_with("wants: Running")), "{:?}", d.lines);
        let calm = detail(&r, &r.nodes[2]);
        assert_eq!(calm.state, "running");
        assert!(!calm.lines.iter().any(|l| l.contains("blocked") || l.contains("fresh")), "{:?}", calm.lines);
        let mut off = node("later");
        off.expected = false;
        assert!(detail(&report(vec![off.clone()], vec![]), &off).lines[0].ends_with("(not now)"));
    }

    /// The estimate is a real upper bound: no printable ASCII character is
    /// wider in Fira Sans (bundled) or, where installed, DejaVu Sans (among the
    /// widest common sans fonts) than `glyph_em` says.
    #[test]
    fn the_glyph_estimate_is_no_smaller_than_the_real_fonts() {
        let mut fonts: Vec<(String, Vec<u8>)> =
            vec![("Fira Sans".to_string(), iced_graphics::text::FIRA_SANS_REGULAR.to_vec())];
        if let Ok(b) = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf") {
            fonts.push(("DejaVu Sans".to_string(), b));
        }
        let mut too_small: Vec<String> = vec![];
        for (name, bytes) in fonts {
            let face = ttf_parser::Face::parse(&bytes, 0).expect("a font");
            let upm = f32::from(face.units_per_em());
            for c in (0x20u8..0x7f).map(char::from) {
                let adv = face.glyph_index(c).and_then(|g| face.glyph_hor_advance(g)).map(|a| f32::from(a) / upm);
                if let Some(adv) = adv
                    && glyph_em(c) < adv
                {
                    too_small.push(format!("{name}: {c:?} is {adv:.3} em, estimated {} em", glyph_em(c)));
                }
            }
        }
        assert!(too_small.is_empty(), "{too_small:#?}");
    }

    /// A string's estimate is the sum over its characters: never less than the
    /// summed real advances of the same string, and never more than the sum of
    /// the per-character estimates.
    #[test]
    fn a_strings_estimate_covers_its_real_summed_width() {
        let bytes = iced_graphics::text::FIRA_SANS_REGULAR.to_vec();
        let face = ttf_parser::Face::parse(&bytes, 0).expect("a font");
        let upm = f32::from(face.units_per_em());
        for s in ["planarian-hold@sshd.service", "Stop repairing this unit", "wants: Running", "a b"] {
            let real: f32 = s
                .chars()
                .map(|c| {
                    face.glyph_index(c).and_then(|g| face.glyph_hor_advance(g)).map_or(0.0, |a| f32::from(a) / upm)
                })
                .sum();
            assert!(text_em(s) >= real, "{s:?}: estimated {} em, real {real} em", text_em(s));
            let each: f32 = s.chars().map(glyph_em).sum();
            assert!((text_em(s) - each).abs() < 1e-4, "{s:?}");
        }
    }

    #[test]
    fn hatching_stays_inside_its_box() {
        let rect = Rectangle::new(Point::new(30.0, 40.0), NODE);
        let inside = |p: Point| {
            p.x >= rect.x - 0.01
                && p.x <= rect.x + rect.width + 0.01
                && p.y >= rect.y - 0.01
                && p.y <= rect.y + rect.height + 0.01
        };
        let segs = hatch_segments(rect);
        assert!(!segs.is_empty());
        for (a, b) in segs {
            assert!(inside(a) && inside(b), "{a:?} {b:?}");
        }
    }

    #[test]
    fn edge_points_sit_on_the_box_border_facing_the_target() {
        let rect = Rectangle::new(Point::new(10.0, 20.0), NODE);
        let right = edge_point(rect, Point::new(1000.0, 20.0 + NODE.height / 2.0));
        assert!((right.x - (10.0 + NODE.width)).abs() < 0.01 && (right.y - (20.0 + NODE.height / 2.0)).abs() < 0.01);
        let below = edge_point(rect, Point::new(10.0 + NODE.width / 2.0, 1000.0));
        assert!((below.y - (20.0 + NODE.height)).abs() < 0.01);
        assert_eq!(
            edge_point(rect, Point::new(10.0 + NODE.width / 2.0, 20.0 + NODE.height / 2.0)),
            Point::new(10.0 + NODE.width / 2.0, 20.0 + NODE.height / 2.0)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// Fitted text never exceeds its box by the width estimate: the text
        /// itself when it fits, else its start and an ellipsis, never a cut
        /// character; wide letters are charged more than narrow ones, so a run
        /// of `m`s is cut sooner than a run of `i`s.
        #[test]
        fn fitted_text_stays_inside_its_box(s in "\\PC{0,80}", width in 4.0f32..260.0, size in 9.0f32..18.0) {
            let e = fit_text(&s, width, size);
            if text_em(&s) <= width / size {
                prop_assert_eq!(&e, &s);
            } else {
                prop_assert!(e.ends_with('…'));
                prop_assert!(s.starts_with(e.trim_end_matches('…')));
                if width / size >= glyph_em('…') {
                    prop_assert!(text_em(&e) <= width / size + 0.001, "{e:?} is {} em in {} em", text_em(&e), width / size);
                } else {
                    prop_assert_eq!(&e, "…");
                }
            }
        }

        /// A wider box never shows less: the fitted text grows with the width.
        #[test]
        fn fitted_text_grows_with_the_width(s in "\\PC{0,60}", w1 in 4.0f32..260.0, extra in 0.0f32..120.0, size in 9.0f32..18.0) {
            let (a, b) = (fit_text(&s, w1, size), fit_text(&s, w1 + extra, size));
            prop_assert!(a.chars().count() <= b.chars().count(), "{a:?} then {b:?}");
        }

        /// The layout puts every visible unit in exactly one box, whatever the
        /// window width (a narrow one gets the minimum width and scrolls), with
        /// every box and panel inside the canvas, boxes never overlapping,
        /// panels stacked without overlap, each box inside its own panel, a
        /// hidden helper never placed, the height covering the last panel, and
        /// the links (which the layout ignores) never changing any of it.
        #[test]
        fn the_layout_places_each_visible_unit_once_without_overlap(
            names in proptest::collection::btree_set("[a-z]{1,8}", 0..30),
            helpers in proptest::collection::btree_set("[a-z]{1,8}", 0..30),
            links in proptest::collection::vec((0usize..60, 0usize..60, 0u8..3), 0..40),
            width in 1.0f32..1800.0,
            show_internal in any::<bool>(),
        ) {
            let mut nodes: Vec<GraphNode> = names.iter().map(|n| node(n)).collect();
            nodes.extend(helpers.iter().map(|h| hold(h, true)));
            let edges: Vec<GraphEdge> = links
                .iter()
                .filter(|(a, b, _)| *a < nodes.len() && *b < nodes.len())
                .map(|(a, b, k)| GraphEdge {
                    from: nodes[*a].unit.clone(),
                    to: nodes[*b].unit.clone(),
                    kind: [EdgeKind::Requires, EdgeKind::Wants, EdgeKind::Ordering][*k as usize],
                })
                .collect();
            let bare = report(nodes.clone(), vec![]);
            let r = report(nodes, edges);
            let p = layout(&r, show_internal, width);
            let q = layout(&bare, show_internal, width);
            prop_assert_eq!(&p.nodes, &q.nodes);
            prop_assert_eq!(p.width, width.max(MIN_WIDTH));
            let shown: BTreeSet<UnitId> = visible(&r, show_internal).iter().map(|n| n.unit.clone()).collect();
            prop_assert_eq!(p.nodes.keys().cloned().collect::<BTreeSet<_>>(), shown.clone());
            for n in &r.nodes {
                prop_assert!(shown.contains(&n.unit) || is_internal(&n.unit), "{:?} is hidden", n.unit);
            }
            prop_assert!(show_internal || p.nodes.len() >= names.len());
            for (g, panel) in &p.groups {
                prop_assert_eq!(panel.width, p.width);
                prop_assert!(panel.x >= 0.0 && panel.y + panel.height <= p.height + 0.01, "{g:?} {panel:?}");
            }
            for w in p.groups.windows(2) {
                prop_assert!(w[0].1.y + w[0].1.height <= w[1].1.y, "{:?}", p.groups);
            }
            let rects: Vec<(&UnitId, &Rectangle)> = p.nodes.iter().collect();
            for (i, (u, a)) in rects.iter().enumerate() {
                prop_assert!(a.x >= 0.0 && a.x + a.width <= p.width + 0.01, "{a:?} runs past {}", p.width);
                let (_, panel) = p.groups.iter().find(|(g, _)| *g == group_of(u)).expect("its panel");
                prop_assert!(
                    a.x >= panel.x && a.x + a.width <= panel.x + panel.width + 0.01 && a.y >= panel.y && a.y + a.height <= panel.y + panel.height + 0.01,
                    "{a:?} outside its panel {panel:?}"
                );
                for (_, b) in &rects[i + 1..] {
                    prop_assert!(!a.intersects(b), "{a:?} overlaps {b:?}");
                }
            }
        }
    }
}
