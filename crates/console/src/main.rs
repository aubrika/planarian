//! `planarian-console`: the read-only visual console (SPEC §16a).
//!
//! Views: Graph (units grouped by what they are, each saying its state in
//! words with a shape and colour, and desired, observed and health as three
//! captioned indicators; Planarian's own network-hold helpers hidden unless
//! asked for, a held unit marked on itself; edge style by kind, drawn for the
//! selected unit; suppressed units hatched; Unknown units grey with a
//! stale-clock mark), Timeline (transactions with their journal states),
//! Generations, Incidents. Buttons: undo, override and release, which the
//! daemon runs as Runtime transitions with the user as the actor. It reads
//! only the daemon's socket. It starts minimized unless something needs
//! attention: an open incident, a pending approval, a reconciliation record,
//! or a reverted change (`--show`, which the status indicator passes, keeps
//! it up regardless).

mod graph;
mod mark;

use iced::widget::{button, canvas, column, container, responsive, row, rule, scrollable, text};
use iced::{Color, Element, Fill, Subscription, Task, Theme, color, time, window};
use mark::{Mark, Motion};
use planarian_ipc::{ConsoleReport, Request, Response, SOCKET, status_words, waiting_words};
use planarian_schema::{IncidentState, UnitId, Until};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// The identity kit's charcoal surface.
pub const SURFACE: Color = color!(0x151719);
/// A raised surface (graph nodes, panels) on the charcoal.
pub const RAISED: Color = color!(0x222529);
pub const TEXT: Color = color!(0xeceeef);
pub const MUTED: Color = color!(0x9a9fa5);

fn main() -> iced::Result {
    let icon = window::icon::from_rgba(include_bytes!("icon-64.rgba").to_vec(), 64, 64).ok();
    iced::application(Console::new, Console::update, Console::view)
        .title("planarian")
        .subscription(Console::subscription)
        .theme(Console::theme)
        .window(window::Settings {
            size: iced::Size::new(1100.0, 720.0),
            icon,
            // Matches planarian.desktop, so the shell shows the right icon.
            platform_specific: window::settings::PlatformSpecific {
                application_id: "planarian".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .run()
}

/// Dark by default: the kit is monochrome on charcoal. Status colours stay
/// (health is not identity), toned for a dark surface.
fn dark() -> Theme {
    Theme::custom(
        "planarian dark",
        iced::theme::Palette {
            background: SURFACE,
            text: TEXT,
            primary: color!(0xe8eaec),
            success: color!(0x3fb56a),
            warning: color!(0xe0a43a),
            danger: color!(0xe0524f),
        },
    )
}

/// One request to the daemon, one answer.
pub fn call(req: &Request) -> Result<Response, String> {
    let path = std::env::var("PLANARIAN_SOCKET").unwrap_or_else(|_| SOCKET.into());
    let mut s = UnixStream::connect(&path).map_err(|e| format!("{path}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    s.write_all(req.encode().as_bytes()).map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("bad answer: {e}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Graph,
    Timeline,
    Generations,
    Incidents,
}

#[derive(Clone, Debug)]
enum Message {
    Tick,
    Frame,
    Show(View),
    Select(UnitId),
    /// Show Planarian's own `planarian-hold@<unit>` helpers in the graph.
    ToggleInternal,
    /// Draw every link, not only the selected unit's.
    ToggleLinks,
    Undo,
    Suppress(UnitId),
    LiftOverride(UnitId),
}

struct Console {
    view: View,
    report: Option<ConsoleReport>,
    error: Option<String>,
    selected: Option<UnitId>,
    /// The answer to the last button.
    answer: Option<String>,
    first: bool,
    /// `--show` (from the tray): stay up even when nothing needs attention.
    show: bool,
    /// The animation clock.
    started: Instant,
    seconds: f32,
    /// `PLANARIAN_REDUCED_MOTION=1`: show the still mark instead of motion.
    reduced_motion: bool,
    graph_cache: canvas::Cache,
    /// Graph view: show the internal hold helpers (hidden by default).
    show_internal: bool,
    /// Graph view: draw every link (only the selected unit's by default).
    show_links: bool,
}

impl Console {
    fn new() -> (Console, Task<Message>) {
        // `--view timeline|generations|incidents` opens on that view.
        let arg = std::env::args().skip_while(|a| a != "--view").nth(1).unwrap_or_default();
        let view = match arg.as_str() {
            "timeline" => View::Timeline,
            "generations" => View::Generations,
            "incidents" => View::Incidents,
            _ => View::Graph,
        };
        let reduced_motion = std::env::var("PLANARIAN_REDUCED_MOTION").is_ok_and(|v| v != "0" && !v.is_empty());
        let c = Console {
            view,
            report: None,
            error: None,
            selected: None,
            answer: None,
            first: true,
            show: std::env::args().any(|a| a == "--show"),
            started: Instant::now(),
            seconds: 0.0,
            reduced_motion,
            graph_cache: canvas::Cache::new(),
            show_internal: false,
            show_links: false,
        };
        (c, Task::done(Message::Tick))
    }

    fn theme(&self) -> Theme {
        dark()
    }

    fn subscription(&self) -> Subscription<Message> {
        let tick = time::every(Duration::from_secs(2)).map(|_| Message::Tick);
        if self.motion() == Motion::Still || self.reduced_motion {
            tick
        } else {
            Subscription::batch([tick, time::every(Duration::from_millis(60)).map(|_| Message::Frame)])
        }
    }

    /// What the daemon is doing, if anything: "loading" while there is no
    /// answer yet, "working" while a transaction is in flight or the daemon
    /// answers from its busy snapshot.
    fn activity(&self) -> Option<(Motion, String)> {
        let Some(r) = &self.report else {
            return self.error.is_none().then(|| (Motion::Loading, "connecting to planariad…".to_string()));
        };
        let busy = r.status.notices.iter().find(|n| n.starts_with("busy with"));
        if let Some(n) = busy {
            let what = n.split(':').next().unwrap_or(n);
            return Some((Motion::Working, format!("{what}. Showing how things stood when it started.")));
        }
        if let Some(n) = r.status.notices.iter().find(|n| n.starts_with("building ")) {
            return Some((Motion::Working, n.clone()));
        }
        r.status.in_flight.first().map(|(t, state, what)| match waiting_words(state) {
            Some(w) => (Motion::Still, format!("#{} is {w}: {what}", t.0)),
            None => (Motion::Working, format!("working on #{}: {what} ({})", t.0, planarian_state_name(state))),
        })
    }

    fn motion(&self) -> Motion {
        self.activity().map(|a| a.0).unwrap_or(Motion::Still)
    }

    fn mark(&self, size: f32, motion: Motion) -> Element<'_, Message> {
        let motion = if self.reduced_motion { Motion::Still } else { motion };
        canvas(Mark { motion, seconds: self.seconds, color: TEXT }).width(size).height(size).into()
    }

    fn refresh(&mut self) {
        match call(&Request::Console) {
            Ok(Response::Console(r)) => {
                if self.report.as_ref() != Some(&*r) {
                    self.graph_cache.clear();
                }
                self.report = Some(*r);
                self.error = None;
            }
            Ok(other) => self.error = Some(format!("unexpected answer: {other:?}")),
            Err(e) => self.error = Some(format!("cannot reach planariad: {e}")),
        }
    }

    fn act(&mut self, req: Request) {
        self.answer = Some(match call(&req) {
            Ok(r) => describe(&r),
            Err(e) => e,
        });
        self.refresh();
    }

    fn update(&mut self, m: Message) -> Task<Message> {
        match m {
            Message::Tick => {
                self.refresh();
                if std::mem::take(&mut self.first) && !self.show && !self.needs_attention() {
                    return window::latest().and_then(|id| window::minimize(id, true));
                }
            }
            Message::Frame => self.seconds = self.started.elapsed().as_secs_f32(),
            Message::Show(v) => self.view = v,
            Message::Select(u) => {
                self.selected = Some(u);
                self.graph_cache.clear();
            }
            Message::ToggleInternal => {
                self.show_internal = !self.show_internal;
                self.graph_cache.clear();
            }
            Message::ToggleLinks => {
                self.show_links = !self.show_links;
                self.graph_cache.clear();
            }
            Message::Undo => self.act(Request::Undo),
            Message::Suppress(unit) => self.act(Request::SetOverride {
                unit,
                until: Until::Explicit,
                desired: planarian_schema::OverrideDesired::LeaveAlone,
            }),
            Message::LiftOverride(unit) => self.act(Request::LiftOverride { unit }),
        }
        Task::none()
    }

    /// §16a: start visible only when something needs attention (the tray
    /// turns amber or red on the same condition).
    fn needs_attention(&self) -> bool {
        self.report.as_ref().is_none_or(ConsoleReport::needs_attention)
    }

    fn view(&self) -> Element<'_, Message> {
        let tab = |label: &'static str, v: View| {
            let b = button(text(label)).on_press(Message::Show(v));
            if self.view == v { b.style(button::primary) } else { b.style(button::secondary) }
        };
        let header = row![
            self.mark(28.0, Motion::Still),
            text("planarian").size(20),
            iced::widget::space::horizontal().width(12),
            tab("Graph", View::Graph),
            tab("Timeline", View::Timeline),
            tab("Generations", View::Generations),
            tab("Incidents", View::Incidents),
            iced::widget::space::horizontal(),
            button(text("Undo last change")).on_press(Message::Undo).style(button::secondary),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);
        let mut page = column![header].spacing(10).padding(12);
        if let Some((motion, what)) = self.activity() {
            page = page.push(
                container(
                    row![self.mark(40.0, motion), text(what).size(14)].spacing(12).align_y(iced::Alignment::Center),
                )
                .padding(6)
                .width(Fill)
                .style(container::rounded_box),
            );
        }
        if let Some(e) = &self.error {
            page = page.push(banner(e.clone(), true));
        }
        if let Some(r) = &self.report {
            for b in banners(r) {
                page = page.push(b);
            }
        }
        if let Some(a) = &self.answer {
            page = page.push(text(a.clone()).size(14));
        }
        page = page.push(rule::horizontal(1));
        let body: Element<'_, Message> = match (&self.report, self.view) {
            (None, _) => text("").into(),
            (Some(r), View::Graph) => self.graph_view(r),
            (Some(r), View::Timeline) => timeline(r),
            (Some(r), View::Generations) => generations(r),
            (Some(r), View::Incidents) => incidents(r),
        };
        page.push(body).into()
    }

    fn graph_view<'a>(&'a self, r: &'a ConsoleReport) -> Element<'a, Message> {
        let (selected, show_internal, show_links, cache) =
            (self.selected.as_ref(), self.show_internal, self.show_links, &self.graph_cache);
        // The canvas is as tall as its groups need, inside a scrollable, so a
        // long list scrolls instead of squeezing boxes together; a window
        // narrower than one box scrolls sideways instead of clipping the boxes.
        let canvas = responsive(move |size| {
            let placed = graph::layout(r, show_internal, size.width);
            scrollable(
                canvas(graph::Graph { report: r, selected, show_internal, show_links, cache })
                    .width(placed.width)
                    .height(placed.height),
            )
            .direction(scrollable::Direction::Both {
                vertical: scrollable::Scrollbar::default(),
                horizontal: scrollable::Scrollbar::default(),
            })
            .width(Fill)
            .height(Fill)
            .into()
        });
        let internal = r.nodes.len() - graph::visible(r, false).len();
        let toggles = row![
            text(graph::summary(r, show_internal)).size(14),
            iced::widget::space::horizontal(),
            button(text(if show_links { "Links: all" } else { "Links: selected unit" }).size(13))
                .on_press(Message::ToggleLinks)
                .style(button::secondary),
            button(
                text(if show_internal {
                    "Hide internal units".to_string()
                } else {
                    format!("Show internal units ({internal})")
                })
                .size(13)
            )
            .on_press(Message::ToggleInternal)
            .style(button::secondary),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);
        let side: Element<'_, Message> = match self
            .selected
            .as_ref()
            .and_then(|u| r.nodes.iter().find(|n| &n.unit == u))
        {
            None => scrollable(
                column![
                    text("Select a unit to see what it is doing, what it needs and what needs it.").size(14),
                    text(graph::LEGEND).size(13),
                ]
                .spacing(10)
                .width(Fill),
            )
            .into(),
            Some(n) => {
                let d = graph::detail(r, n);
                let (action, explain) = if n.suppressed {
                    (
                            button(text("Let Planarian repair it again")).on_press(Message::LiftOverride(n.unit.clone())),
                            "Planarian is leaving this unit exactly as it is. Press to let it repair this unit again if it stops or fails (this does not start it by itself).".to_string(),
                        )
                } else {
                    (
                        button(text("Stop repairing this unit")).on_press(Message::Suppress(n.unit.clone())),
                        format!(
                            "Planarian will leave it exactly as it is, even if it stops or fails, until you release it: press \"Let Planarian repair it again\" here, or run `planarian release {}`.",
                            n.unit
                        ),
                    )
                };
                let mut panel = column![
                    text(d.title).size(18).line_height(text::LineHeight::Relative(1.4)).width(Fill),
                    text(d.id).size(12).color(MUTED).width(Fill),
                    text(d.state).size(15).width(Fill),
                ]
                .spacing(8)
                .width(Fill);
                for l in d.lines {
                    panel = panel.push(text(l).size(14).width(Fill));
                }
                if !d.needs.is_empty() {
                    panel = panel.push(text(format!("Needs: {}", d.needs.join(", "))).size(14).width(Fill));
                }
                if !d.needed_by.is_empty() {
                    panel = panel.push(text(format!("Needed by: {}", d.needed_by.join(", "))).size(14).width(Fill));
                }
                scrollable(
                    panel
                        .push(action)
                        .push(text(explain).size(13).color(MUTED).width(Fill))
                        .push(text(graph::LEGEND).size(12).color(MUTED).width(Fill)),
                )
                .into()
            }
        };
        column![toggles, row![canvas, container(side).width(300).padding(4)].spacing(12).height(Fill)]
            .spacing(8)
            .height(Fill)
            .into()
    }
}

fn banner<'a>(s: String, warn: bool) -> Element<'a, Message> {
    container(text(s).size(14))
        .padding(8)
        .width(Fill)
        .style(if warn { container::danger } else { container::rounded_box })
        .into()
}

/// A change waiting for approval, with what it would change (§16
/// *Approvals show the change*; the core computed the diff).
fn pending_text(p: &planarian_ipc::Pending) -> String {
    let mut t = format!("Waiting for approval: {} (as root: planarian approve {})", p.what, p.approve);
    if !p.diff.is_empty() {
        t.push_str("\nIt would change:");
        for l in p.diff.lines() {
            t.push_str("\n  ");
            t.push_str(&l);
        }
    }
    t
}

fn banners<'a>(r: &ConsoleReport) -> Vec<Element<'a, Message>> {
    let s = &r.status;
    let mut out = vec![];
    for (t, why) in &s.interlock {
        out.push(banner(
            format!(
                "Recovery failed (transaction {}): {why}. Automatic repair is stopped until an administrator runs `planarian resolve {}`.",
                t.0, t.0
            ),
            true,
        ));
    }
    for p in &s.pending {
        out.push(banner(pending_text(p), false));
    }
    // §11 (B-11): stops taken as someone's intent, until a user acknowledges.
    for (u, why) in &s.inferred {
        out.push(banner(
            format!("Left stopped: {u} was {why}; Planarian took that as intended. If it was not, start it again; `planarian ack` once seen."),
            false,
        ));
    }
    if let Some(n) = &s.baseline_note {
        out.push(banner(n.clone(), false));
    }
    if r.last_change_reverted {
        out.push(banner("The last configuration change was reverted; see the Timeline.".into(), false));
    }
    if let Some(sp) = &s.space
        && let Some(short) = sp.shortfall
    {
        out.push(banner(
            format!(
                "Generations are {:.1} GB over their space budget; Planarian cannot collect the ones it must keep, so the budget is a target, not a guarantee.",
                short as f64 / 1e9
            ),
            false,
        ));
    }
    if let Some(rec) = &s.reconciliation
        && !rec.is_empty()
    {
        out.push(banner(format!("After the last restart: {}", rec.join("; ")), false));
    }
    out
}

fn timeline<'a>(r: &'a ConsoleReport) -> Element<'a, Message> {
    let mut list = column![].spacing(6);
    if r.timeline.is_empty() {
        list = list.push(text("No transactions yet."));
    }
    for t in &r.timeline {
        let who = if t.by_watchdog { " · finished by the watchdog" } else { "" };
        let live = if t.live { " · in progress" } else { "" };
        let why = if t.why.is_empty() { String::new() } else { format!("\n    because {}", t.why) };
        list = list.push(
            text(format!(
                "#{}  {} — {}{live}{who}\n    {}{why}",
                t.txn.0,
                t.what,
                planarian_state_name(&t.state),
                t.path.join(" → ")
            ))
            .size(14),
        );
    }
    scrollable(list).height(Fill).into()
}

fn planarian_state_name(s: &planarian_schema::TxnState) -> String {
    match s {
        planarian_schema::TxnState::Rejected(r) => format!("Rejected ({r:?})"),
        planarian_schema::TxnState::Cancelled(a) => format!("Cancelled by {a:?}"),
        other => format!("{other:?}"),
    }
}

fn generations<'a>(r: &'a ConsoleReport) -> Element<'a, Message> {
    let s = &r.status;
    let g = |o: Option<planarian_schema::GenerationId>| o.map(|g| g.0.to_string()).unwrap_or_else(|| "—".into());
    let confirmed = |o: Option<planarian_schema::GenerationId>| {
        if o.is_some() && o == r.last_booted { " (boot-confirmed: running since boot)" } else { "" }
    };
    let mut rows = column![
        text(format!("current: {}{}", s.generation.0, confirmed(Some(s.generation)))).size(15),
        text(format!("previous: {}", g(r.previous))).size(15),
        text(format!(
            "known good: {}{}",
            g(s.known_good),
            if s.known_good.is_some() { " (boot-confirmed)" } else { "" }
        ))
        .size(15),
        text(format!("live-tested, not yet rebooted: {}", g(s.live_tested))).size(15),
        text(format!("accepted baseline: {}", g(s.accepted_baseline))).size(15),
        text(format!("boots by default: {}", g(s.boot_default))).size(15),
        text(format!("last booted: {}", g(r.last_booted))).size(15),
    ]
    .spacing(6);
    for c in &r.candidates {
        rows = rows.push(text(format!("candidate in progress: {}", c.0)).size(15));
    }
    if let Some(sp) = &s.space {
        rows = rows.push(
            text(format!(
                "space: {} generation(s), {:.1} GB of a {:.1} GB budget",
                sp.generations,
                sp.bytes as f64 / 1e9,
                sp.max_bytes as f64 / 1e9
            ))
            .size(15),
        );
    }
    rows.into()
}

fn incidents<'a>(r: &'a ConsoleReport) -> Element<'a, Message> {
    let mut list = column![].spacing(6);
    if r.status.incidents.is_empty() {
        list = list.push(text("No open incidents."));
    }
    for i in &r.status.incidents {
        let state = match &i.state {
            IncidentState::Cooldown { until } => format!("cooling down for {}", minutes(until.0, r.now.0)),
            IncidentState::Escalated { until, .. } => {
                format!("needs a person (no automatic action for {})", minutes(until.0, r.now.0))
            }
            IncidentState::Open => "open".into(),
            s => format!("{s:?}").to_lowercase(),
        };
        list = list.push(
            text(format!(
                "#{}  {} — {}\n    {state}; {} attempt(s)",
                i.id.0,
                i.target,
                status_words(&i.divergence.1),
                i.attempts.len()
            ))
            .size(14),
        );
    }
    scrollable(list).height(Fill).into()
}

fn describe(r: &Response) -> String {
    match r {
        Response::Done { txn, state, message } => format!("transaction {}: {state:?}. {message}", txn.0),
        Response::NeedsApproval { what, approve, .. } => {
            format!("{what} needs approval (as root: planarian approve {approve})")
        }
        Response::Rejected { reason, message } => format!("refused ({reason}): {message}"),
        Response::Ok { message } | Response::Error { message } | Response::Unmatched { message } => message.clone(),
        other => format!("{other:?}"),
    }
}

/// "12 min", "1 h 5 min": from `now` until `until`, both in milliseconds.
fn minutes(until: u64, now: u64) -> String {
    let m = until.saturating_sub(now).div_ceil(60_000);
    if m >= 60 { format!("{} h {} min", m / 60, m % 60) } else { format!("{m} min") }
}
