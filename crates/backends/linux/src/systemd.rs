//! `UnitBackend` over systemd (§8 systemd mapping).
//!
//! `active` → Active; `failed` → Failed(exit status); `inactive`/`dead` →
//! Bound; `activating`/`deactivating`/`reloading` → Transitioning; not
//! found → Absent; a systemctl error → Err (state reports Unknown).
//! User-scope units go through the user's manager (`--machine=<uid>@.host --user`).

use crate::admitted;
use crate::cmd::run;
use planarian_schema::{
    Ending, JobId, Millis, Observed, OpId, Outcome, Reason, Restarts, Scope, Timestamp, UnitAnswer, UnitBackend,
    UnitId, UnitKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
pub const JOB_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug)]
pub struct Systemd {
    txn_dir: PathBuf,
}

pub fn unit_name(id: &UnitId) -> String {
    let suffix = match id.kind {
        UnitKind::Service => "service",
        UnitKind::Target => "target",
        UnitKind::Device => "device",
    };
    if id.name.contains('.') { id.name.clone() } else { format!("{}.{suffix}", id.name) }
}

/// The `systemctl` prefix for a unit's manager.
pub fn systemctl(scope: &Scope) -> Vec<String> {
    match scope {
        Scope::System => vec!["systemctl".into()],
        Scope::User { uid, .. } => vec!["systemctl".into(), "--user".into(), format!("--machine={uid}@.host")],
    }
}

/// Parse `systemctl show` key=value output.
pub fn parse_show(text: &str) -> BTreeMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// `Result`, `ExecMainCode` (1 exited, 2 killed, 3 dumped core) and
/// `ExecMainStatus` → how the main process last ended.
pub fn ending_from(props: &BTreeMap<String, String>) -> Option<Ending> {
    let get = |k: &str| props.get(k).map(String::as_str).unwrap_or("");
    let status: i32 = get("ExecMainStatus").parse().ok()?;
    if get("Result") == "oom-kill" {
        return Some(Ending::OomKill);
    }
    match get("ExecMainCode") {
        "1" => Some(Ending::Exited(status)),
        "2" | "3" => Some(Ending::Signal(status)),
        _ => None,
    }
}

/// `systemctl show --property=Id,Names,… a.service b.service`: one block of
/// `Key=value` lines per unit, blocks separated by a blank line, in no
/// promised order. systemd names a unit's primary name `Id` and lists its
/// aliases only in `Names`, so a block answers for a requested name that is
/// its `Id` or any of its `Names` (whole names). The blocks that answer for
/// `name`, each distinct one once (a unit named twice, by alias and by
/// primary name, prints two identical blocks: one unit).
fn claims<'a>(blocks: &'a [BTreeMap<String, String>], name: &str) -> Vec<&'a BTreeMap<String, String>> {
    let mut out: Vec<&BTreeMap<String, String>> = vec![];
    for b in blocks {
        let answers = b.get("Id").is_some_and(|id| id == name)
            || b.get("Names").is_some_and(|ns| ns.split_whitespace().any(|x| x == name));
        if answers && !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

/// Per requested name: its properties, or why they are not known: absent from
/// the output, claimed by more than one distinct block, or (in an output with
/// a block that has no `Id`) not accounted for, is an error, never a guess.
pub fn parse_show_many(text: &str, names: &[String]) -> Vec<Result<BTreeMap<String, String>, String>> {
    let mut blocks: Vec<BTreeMap<String, String>> = vec![];
    let mut unreadable = 0;
    for block in text.split("\n\n").map(str::trim).filter(|b| !b.is_empty()) {
        let props = parse_show(block);
        match props.get("Id") {
            Some(id) if !id.is_empty() => blocks.push(props),
            _ => unreadable += 1,
        }
    }
    names
        .iter()
        .map(|n| match claims(&blocks, n).as_slice() {
            [one] => Ok((*one).clone()),
            [] if unreadable > 0 => Err(format!("{n}: not in the output (a block had no Id)")),
            [] => Err(format!("{n}: not in systemctl show's output")),
            _ => Err(format!("{n}: more than one block in systemctl show's output")),
        })
        .collect()
}

/// The arguments of the one `systemctl show` that `observe_many` runs. The
/// names follow `--`, so a name that begins with `-` is read as a unit and
/// never as an option (`planariad --observe-units` takes names from its
/// command line). `NRestarts` is read in the same command, so residue asks
/// no second one for the Security services' restart counts (D27).
pub fn observe_many_args(names: &[String]) -> Vec<String> {
    let mut args = vec![
        "show".to_string(),
        "--property=Id,Names,LoadState,ActiveState,SubState,ExecMainStatus,Result,ExecMainCode,NRestarts".to_string(),
        "--".to_string(),
    ];
    args.extend(names.iter().cloned());
    args
}

/// The arguments of the one `systemctl show` that `auto_restarts_many` runs
/// (names after `--`, as for `observe_many`).
pub fn auto_restarts_args(names: &[String]) -> Vec<String> {
    let mut args = vec!["show".to_string(), "--property=Id,Names,NRestarts".to_string(), "--".to_string()];
    args.extend(names.iter().cloned());
    args
}

/// `auto_restarts_many` from the command's result. A name that no block
/// answers for, or more than one distinct block does, a failed command, or a
/// count that is not a number is `None` for that unit, as `auto_restarts`
/// gives for it alone (aliases and twice-named units as for `parse_show_many`).
pub fn auto_restarts_from(names: &[String], ok: bool, stdout: &str) -> Vec<Option<u32>> {
    if !ok {
        return names.iter().map(|_| None).collect();
    }
    let blocks: Vec<BTreeMap<String, String>> = stdout
        .split("\n\n")
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(parse_show)
        .filter(|b| b.get("Id").is_some_and(|id| !id.is_empty()))
        .collect();
    names
        .iter()
        .map(|n| match claims(&blocks, n).as_slice() {
            [b] => b.get("NRestarts").and_then(|c| c.trim().parse().ok()),
            _ => None,
        })
        .collect()
}

/// `observe_many` from the command's result: a failed command or a timeout
/// is an error for every unit, and no restart count was read (`NotAsked`:
/// it is asked again on its own); otherwise each as `observe` and
/// `ended_by` would give it (how it ended only for a unit that is not
/// running), with its restart count as `auto_restarts_from` reads it: a
/// name no single block answers for, or a count that is not a number, is
/// `Unreadable`, never guessed.
pub fn observe_many_from(names: &[String], ok: bool, stdout: &str, tail: &str, now: Timestamp) -> Vec<UnitAnswer> {
    if !ok {
        return names
            .iter()
            .map(|_| UnitAnswer {
                observed: Err(Outcome::Failed(tail.to_string())),
                ended: None,
                restarts: Restarts::NotAsked,
            })
            .collect();
    }
    parse_show_many(stdout, names)
        .into_iter()
        .map(|r| match r {
            Err(why) => {
                UnitAnswer { observed: Err(Outcome::Unknown(why)), ended: None, restarts: Restarts::Unreadable }
            }
            Ok(props) => {
                let observed = observed_from(&props, now);
                let ended = matches!(observed, Observed::Absent | Observed::Bound | Observed::Detected)
                    .then(|| ending_from(&props))
                    .flatten();
                let restarts = match props.get("NRestarts").and_then(|c| c.trim().parse().ok()) {
                    Some(n) => Restarts::Count(n),
                    None => Restarts::Unreadable,
                };
                UnitAnswer { observed: Ok(observed), ended, restarts }
            }
        })
        .collect()
}

/// `footprint_units` from what netwatch's directory holds: the units it has
/// a footprint for, or None unless the view names every footprint at `now`
/// (`FootprintView::names_every_footprint`: the watch attached and fresh,
/// nothing unattributed; an unreadable directory reads as a watch not
/// attached).
pub fn footprint_units_from(view: &planarian_backend_netwatch::FootprintView, now: u64) -> Option<BTreeSet<UnitId>> {
    view.names_every_footprint(now).then(|| view.units.keys().map(|n| UnitId::service(n)).collect())
}

/// `footprint_units` over netwatch's directory `dir` at `now`. `read` leaves
/// out a footprint file that cannot be read or parsed (fail closed for
/// *protecting*, where missing counts as protecting), but for *naming* that
/// would hide an instance: so if the directory's footprint files (every
/// entry not starting with `.`) are not exactly the ones read, this is None
/// (reviewer, #124). A file written or removed between the two looks is
/// None too, which only lists systemd's units once more.
pub fn footprint_units_in(dir: &Path, now: u64) -> Option<BTreeSet<UnitId>> {
    let view = planarian_backend_netwatch::read(dir);
    let names = footprint_units_from(&view, now)?;
    let mut files = 0;
    for e in std::fs::read_dir(dir).ok()? {
        if !e.ok()?.file_name().to_string_lossy().starts_with('.') {
            files += 1;
        }
    }
    (files == view.units.len()).then_some(names)
}

/// A unit file that belongs to the generation: in the store (directly or
/// through /etc's links into it), written by a systemd generator, transient,
/// or none at all (scopes, slices, devices, mounts systemd makes up).
pub fn declared(fragment: &str) -> bool {
    // Transient units (`systemd-run`, Planarian's own operations) are made at
    // run time by root over D-Bus and do not persist: not a planted file.
    if fragment.is_empty()
        || fragment.starts_with("/nix/store/")
        || fragment.starts_with("/run/systemd/generator")
        || fragment.starts_with("/run/systemd/transient/")
    {
        return true;
    }
    std::fs::canonicalize(fragment).is_ok_and(|p| p.starts_with("/nix/store/"))
}

pub fn observed_from(props: &BTreeMap<String, String>, now: Timestamp) -> Observed {
    let get = |k: &str| props.get(k).map(String::as_str).unwrap_or("");
    if get("LoadState") == "not-found" {
        return Observed::Absent;
    }
    match get("ActiveState") {
        "active" => Observed::Active,
        "failed" => Observed::Failed(Reason::ExitCode(get("ExecMainStatus").parse().unwrap_or(1))),
        // A unit that ended and waits out its `RestartSec` is `activating`
        // with `SubState=auto-restart` (or `auto-restart-queued`, after the
        // timer fired while its restart job waits behind others; systemd's
        // src/core/service.c `state_translation_table`, checked at systemd
        // main 207c2c6, maps both to `activating`): it is down, and it ended (the
        // exit that sent it there is in `ExecMainStatus`), not starting. Read as
        // Failed, it is held and repaired as a failed unit is (the incident
        // manager defers to systemd within its restart policy, §13); read as
        // Transitioning it would pass for a start (D29's second look) and a
        // crashed network tool would go unheld for its whole restart delay.
        "activating" if matches!(get("SubState"), "auto-restart" | "auto-restart-queued") => {
            Observed::Failed(Reason::ExitCode(get("ExecMainStatus").parse().unwrap_or(1)))
        }
        "inactive" | "dead" => Observed::Bound,
        "activating" | "deactivating" | "reloading" | "refreshing" | "maintenance" => {
            Observed::Transitioning { from: Box::new(Observed::Bound), since: now }
        }
        other => Observed::Unknown { since: now, reason: format!("ActiveState={other:?}") },
    }
}

impl Systemd {
    pub fn new(txn_dir: PathBuf) -> Systemd {
        Systemd { txn_dir }
    }

    fn ctl(&self, scope: &Scope, args: &[&str], timeout: Duration) -> crate::cmd::Output {
        let mut argv = systemctl(scope);
        argv.extend(args.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run(&refs, timeout)
    }

    fn job(&self, verb: &str, id: &UnitId, op: &OpId) -> Outcome {
        if !admitted(&self.txn_dir, op) {
            return Outcome::fenced();
        }
        let o = self.ctl(&id.scope, &[verb, &unit_name(id)], JOB_TIMEOUT);
        if o.timed_out {
            Outcome::Unknown(format!("systemctl {verb} {} did not finish", unit_name(id)))
        } else if o.ok() {
            Outcome::Succeeded
        } else {
            Outcome::Failed(o.tail())
        }
    }
}

fn now() -> Timestamp {
    Timestamp(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
    )
}

impl UnitBackend for Systemd {
    /// §12d: netwatch's footprints in `/run/planarian/footprint`, read with its
    /// own fail-closed rules, at the boot clock's now.
    fn protecting(&self, tools: &[UnitId]) -> Result<BTreeSet<UnitId>, Outcome> {
        let now = planarian_backend_netwatch::host::boottime_secs()
            .ok_or_else(|| Outcome::Unknown("no /proc/uptime".into()))?;
        Ok(planarian_backend_netwatch::read(std::path::Path::new(planarian_backend_netwatch::DIR))
            .protecting(tools, now))
    }
    fn footprint_units(&self) -> Option<BTreeSet<UnitId>> {
        // The files netwatch writes (no command), at netwatch's clock.
        let now = planarian_backend_netwatch::host::boottime_secs()?;
        footprint_units_in(std::path::Path::new(planarian_backend_netwatch::DIR), now)
    }
    fn observe(&self, id: &UnitId) -> Result<Observed, Outcome> {
        let name = unit_name(id);
        let o = self.ctl(
            &id.scope,
            &["show", "--property=LoadState,ActiveState,SubState,ExecMainStatus", &name],
            QUERY_TIMEOUT,
        );
        if !o.ok() {
            // A user manager that isn't running means the unit isn't either.
            if matches!(id.scope, Scope::User { .. }) {
                return Ok(Observed::Absent);
            }
            return Err(Outcome::Failed(o.tail()));
        }
        Ok(observed_from(&parse_show(&o.stdout), now()))
    }

    fn observe_many(&self, ids: &[UnitId]) -> Vec<UnitAnswer> {
        // One command for system units; a user manager's units one at a time
        // (no restart count: `auto_restarts` is asked for those).
        if ids.is_empty() || ids.iter().any(|u| u.scope != Scope::System) {
            return ids
                .iter()
                .map(|u| {
                    let observed = self.observe(u);
                    let ended = matches!(observed, Ok(Observed::Absent | Observed::Bound | Observed::Detected))
                        .then(|| self.ended_by(u))
                        .flatten();
                    UnitAnswer { observed, ended, restarts: Restarts::NotAsked }
                })
                .collect();
        }
        let names: Vec<String> = ids.iter().map(unit_name).collect();
        let args = observe_many_args(&names);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = self.ctl(&Scope::System, &args, QUERY_TIMEOUT);
        observe_many_from(&names, o.ok(), &o.stdout, &o.tail(), now())
    }

    fn foreign_units(&self) -> Vec<String> {
        let o = self.ctl(
            &Scope::System,
            &["list-units", "--state=active", "--no-legend", "--plain", "--all"],
            QUERY_TIMEOUT,
        );
        if !o.ok() {
            return vec![];
        }
        let mut out = vec![];
        for name in o.stdout.lines().filter_map(|l| l.split_whitespace().next()) {
            let s = self.ctl(&Scope::System, &["show", "--property=FragmentPath", "--value", name], QUERY_TIMEOUT);
            let frag = s.stdout.trim();
            if s.ok() && !declared(frag) {
                out.push(format!("{name} ({frag})"));
            }
        }
        out
    }

    fn ended_by(&self, id: &UnitId) -> Option<Ending> {
        let o = self.ctl(
            &id.scope,
            &["show", "--property=Result,ExecMainCode,ExecMainStatus", &unit_name(id)],
            QUERY_TIMEOUT,
        );
        o.ok().then(|| ending_from(&parse_show(&o.stdout))).flatten()
    }

    fn auto_restarts(&self, id: &UnitId) -> Option<u32> {
        let o = self.ctl(&id.scope, &["show", "--property=NRestarts", "--value", &unit_name(id)], QUERY_TIMEOUT);
        o.ok().then(|| o.stdout.trim().parse().ok()).flatten()
    }

    fn auto_restarts_many(&self, ids: &[UnitId]) -> Vec<Option<u32>> {
        // One command for system units; a user manager's units one at a time.
        if ids.is_empty() || ids.iter().any(|u| u.scope != Scope::System) {
            return ids.iter().map(|u| self.auto_restarts(u)).collect();
        }
        let names: Vec<String> = ids.iter().map(unit_name).collect();
        let args = auto_restarts_args(&names);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = self.ctl(&Scope::System, &args, QUERY_TIMEOUT);
        auto_restarts_from(&names, o.ok(), &o.stdout)
    }

    fn queued_jobs(&self) -> Result<Vec<JobId>, Outcome> {
        let o = self.ctl(&Scope::System, &["list-jobs", "--no-legend", "--plain"], QUERY_TIMEOUT);
        if !o.ok() {
            return Err(Outcome::Unknown(format!("systemctl list-jobs: {}", o.tail())));
        }
        parse_list_jobs(&o.stdout).map_err(|e| Outcome::Unknown(format!("systemctl list-jobs: {e}")))
    }

    fn list(&self) -> Result<Vec<UnitId>, Outcome> {
        let o = self.ctl(
            &Scope::System,
            &["list-units", "--type=service", "--all", "--plain", "--no-legend"],
            QUERY_TIMEOUT,
        );
        if !o.ok() {
            return Err(Outcome::Failed(o.tail()));
        }
        Ok(o.stdout
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter_map(|n| n.strip_suffix(".service"))
            .map(UnitId::service)
            .collect())
    }

    fn start_agent(
        &self,
        name: &str,
        argv: &[String],
        limits: &planarian_schema::backend::AgentLimits,
    ) -> Result<planarian_schema::backend::InstanceId, Outcome> {
        if !planarian_schema::backend::valid_agent_name(name) {
            return Err(Outcome::Failed(format!("bad agent name {name:?}")));
        }
        // I20: no agent starts while a failure class is raised.
        if posture_failed(Path::new(FAILED_DIR)) {
            return Err(Outcome::Failed("a failure posture is engaged: agents do not start".into()));
        }
        let unit = format!("--unit={}", planarian_schema::backend::agent_unit(name));
        let slice = format!("--slice={}", planarian_schema::backend::AGENTS_SLICE);
        let tasks = format!("--property=TasksMax={}", limits.tasks_max);
        let memory = format!("--property=MemoryMax={}", limits.memory_max);
        // A uid of its own (DynamicUser), so it is never the person who
        // started it (§11); no privilege it could gain by exec. In the
        // agents' slice, which the posture stops as a whole, after and
        // requiring planarian-ready.target, and conditioned on no failure
        // class being raised (§12d, I20, R05).
        let mut a: Vec<&str> = vec![
            "systemd-run",
            &unit,
            &slice,
            "--collect",
            "--quiet",
            "--property=DynamicUser=yes",
            "--property=NoNewPrivileges=yes",
            "--property=Requires=planarian-ready.target",
            "--property=After=planarian-ready.target",
            "--property=ConditionPathExistsGlob=!/run/planarian/failed-*",
            &tasks,
            &memory,
            "--",
        ];
        a.extend(argv.iter().map(String::as_str));
        let o = run(&a, JOB_TIMEOUT);
        if !o.ok() {
            return Err(Outcome::Failed(o.tail()));
        }
        // The instance that started, read back from systemd (I24).
        let unit = format!("{}.service", planarian_schema::backend::agent_unit(name));
        let id = run(&["systemctl", "show", "-p", "InvocationID", "--value", &unit], QUERY_TIMEOUT);
        planarian_schema::backend::InstanceId::parse(id.stdout.trim().as_bytes())
            .ok_or_else(|| Outcome::Unknown(format!("{unit} started, but it has no InvocationID")))
    }

    fn agent_running(&self, name: &str) -> bool {
        let unit = format!("{}.service", planarian_schema::backend::agent_unit(name));
        let o = run(&["systemctl", "show", "-p", "ActiveState", "--value", &unit], QUERY_TIMEOUT);
        matches!(o.stdout.trim(), "active" | "activating" | "reloading" | "deactivating")
    }

    fn restart(&self, id: &UnitId, op: &OpId) -> Outcome {
        self.job("restart", id, op)
    }

    fn stop(&self, id: &UnitId, op: &OpId) -> Outcome {
        self.job("stop", id, op)
    }
    // §12d: the hold, a failure posture response (crate::hold).
    fn hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        crate::hold::apply(unit, ms(wait))
    }
    fn lift_hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        crate::hold::lift(unit, ms(wait))
    }
    fn held(&self) -> Result<std::collections::BTreeSet<UnitId>, Outcome> {
        crate::hold::held_in(Path::new(crate::hold::HOLD_DIR))
    }
    fn release_hold(&self, unit: &UnitId, until: Option<Timestamp>, wait: Millis) -> Outcome {
        crate::hold::release_in(Path::new(crate::hold::RELEASED_DIR), unit, until, ms(wait))
    }
    fn timed_release_active(&self, unit: &UnitId, until: Timestamp) -> Result<bool, Outcome> {
        crate::hold::timed_release_active_in(Path::new(crate::hold::RELEASED_DIR), unit, until)
    }
    fn end_release(&self, unit: &UnitId) -> Outcome {
        crate::hold::end_release_in(Path::new(crate::hold::RELEASED_DIR), unit)
    }
    fn hold_table_present(&self, wait: Millis) -> Result<bool, Outcome> {
        crate::hold::table_present(ms(wait))
    }
    fn reapply_hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        crate::hold::reapply(unit, ms(wait))
    }
}

fn ms(m: Millis) -> std::time::Duration {
    std::time::Duration::from_millis(m.0)
}

/// Where the posture marks a raised failure class (`failed-<class>`).
const FAILED_DIR: &str = "/run/planarian";

/// `systemctl list-jobs --no-legend --plain`: one line per job, `JOB UNIT
/// TYPE STATE` (e.g. `5731 gym-web.service stop running`); nothing at all
/// when the queue is empty. A line that is not that shape is an error, never
/// skipped (an unreadable queue must not read as an empty one).
fn parse_list_jobs(out: &str) -> Result<Vec<JobId>, String> {
    let mut jobs = vec![];
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            [id, unit, _type, _state] if id.parse::<u64>().is_ok() && unit.contains('.') => {
                jobs.push(JobId(format!("{id} {unit}")));
            }
            _ => return Err(format!("unreadable line {line:?}")),
        }
    }
    Ok(jobs)
}

/// A failure class is raised: `failed-*` exists in `dir`.
fn posture_failed(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("failed-")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R05, I20: the launcher refuses while a failure class is raised.
    #[test]
    fn no_agent_starts_while_a_failure_class_is_raised() {
        let d = std::env::temp_dir().join(format!("planarian-posture-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(!posture_failed(&d));
        std::fs::write(d.join("alarm"), "").unwrap();
        assert!(!posture_failed(&d), "only failed-<class> counts");
        std::fs::write(d.join("failed-crashed"), "").unwrap();
        assert!(posture_failed(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn list_jobs_output_is_parsed_and_an_unreadable_line_is_an_error() {
        let sample = "  5731 gym-web.service stop running\n  5732 gym-web.service start waiting\n 5733 multi-user.target start waiting\n";
        let jobs = parse_list_jobs(sample).unwrap();
        assert_eq!(jobs.len(), 3);
        assert_eq!(jobs[0], JobId("5731 gym-web.service".into()));
        assert_eq!(parse_list_jobs("").unwrap(), vec![], "an empty queue prints nothing");
        assert_eq!(parse_list_jobs("\n\n").unwrap(), vec![]);
        for bad in ["No jobs running.", "3 jobs listed.", "x gym-web.service stop running", "5731 gym-web.service stop"]
        {
            assert!(parse_list_jobs(bad).is_err(), "{bad}");
        }
    }

    mod list_jobs_props {
        use super::super::parse_list_jobs;
        use proptest::prelude::*;

        fn good() -> impl Strategy<Value = String> {
            (
                1u64..1_000_000,
                "[a-z][a-z0-9@-]{0,12}",
                "(service|target|socket|mount)",
                "(start|stop|restart|reload)",
                "(running|waiting)",
            )
                .prop_map(|(id, n, k, t, st)| format!("{id} {n}.{k} {t} {st}"))
        }
        /// Anything `parse_list_jobs` must refuse: wrong field count, a
        /// non-numeric id, a unit without a '.', a legend line.
        fn bad() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("No jobs running.".to_string()),
                (1u32..99).prop_map(|n| format!("{n} jobs listed.")),
                "[a-z]{1,6} [a-z]{1,6}\\.service stop running",
                (1u32..99999).prop_map(|n| format!("{n} gym-web.service stop")),
                (1u32..99999).prop_map(|n| format!("{n} gym-web.service stop running extra")),
                (1u32..99999).prop_map(|n| format!("{n} gymweb stop running")),
            ]
        }
        fn pad() -> impl Strategy<Value = String> {
            "[ \\t]{0,4}"
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 200, failure_persistence: None, ..ProptestConfig::default() })]

            /// Well-formed lines, padded any way, with blank lines between,
            /// parse to exactly that many jobs, in order.
            #[test]
            fn well_formed_lines_parse_to_exactly_that_many_jobs(
                lines in prop::collection::vec((good(), pad(), pad(), 0usize..3), 0..8),
            ) {
                let text: String = lines
                    .iter()
                    .map(|(l, a, b, blank)| format!("{a}{l}{b}\n{}", "\n".repeat(*blank)))
                    .collect();
                let jobs = parse_list_jobs(&text).unwrap();
                prop_assert_eq!(jobs.len(), lines.len());
                for (j, (l, ..)) in jobs.iter().zip(&lines) {
                    let mut f = l.split_whitespace();
                    prop_assert_eq!(&j.0, &format!("{} {}", f.next().unwrap(), f.next().unwrap()));
                }
            }

            /// One unreadable line anywhere makes the whole parse an Err:
            /// an unreadable queue never reads as a shorter or empty one.
            #[test]
            fn one_unreadable_line_makes_the_parse_an_error(
                before in prop::collection::vec(good(), 0..4),
                after in prop::collection::vec(good(), 0..4),
                bad in bad(),
            ) {
                let text = before.iter().chain([&bad]).chain(&after).map(|l| format!("{l}\n")).collect::<String>();
                prop_assert!(parse_list_jobs(&text).is_err(), "{text:?}");
            }
        }
    }

    /// The mapping of every (ActiveState, SubState) pair a service can show
    /// (systemd's src/core/service.c `state_translation_table`, checked at
    /// systemd main 207c2c6 and HAND-WRITTEN from it, not captured; the
    /// substate names are also in 255's libsystemd-core, and the VM's systemd
    /// proves the running version) against an
    /// independent table of what each must be read as: Failed for a unit that
    /// is down and waiting to restart, Transitioning only for one really
    /// starting, stopping, reloading or cleaning. Whatever `ExecMainStatus`
    /// and other properties come with it, and for any other ActiveState the
    /// answer is Unknown, never a guess.
    mod mapping_props {
        use super::super::{observed_from, parse_show};
        use planarian_schema::{Observed, Reason, Timestamp};
        use proptest::prelude::*;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Class {
            Active,
            Failed,
            Bound,
            Transitioning,
        }
        const TABLE: &[(&str, &str, Class)] = &[
            ("active", "running", Class::Active),
            ("active", "exited", Class::Active),
            ("reloading", "reload", Class::Transitioning),
            ("reloading", "reload-signal", Class::Transitioning),
            ("reloading", "reload-notify", Class::Transitioning),
            ("activating", "condition", Class::Transitioning),
            ("activating", "start-pre", Class::Transitioning),
            ("activating", "start", Class::Transitioning),
            ("activating", "start-post", Class::Transitioning),
            ("deactivating", "stop", Class::Transitioning),
            ("deactivating", "stop-watchdog", Class::Transitioning),
            ("deactivating", "stop-sigterm", Class::Transitioning),
            ("deactivating", "stop-sigkill", Class::Transitioning),
            ("deactivating", "stop-post", Class::Transitioning),
            ("deactivating", "final-watchdog", Class::Transitioning),
            ("deactivating", "final-sigterm", Class::Transitioning),
            ("deactivating", "final-sigkill", Class::Transitioning),
            ("failed", "failed", Class::Failed),
            ("inactive", "dead", Class::Bound),
            ("inactive", "dead-before-auto-restart", Class::Bound),
            ("failed", "failed-before-auto-restart", Class::Failed),
            ("inactive", "dead-resources-pinned", Class::Bound),
            ("activating", "auto-restart", Class::Failed),
            ("activating", "auto-restart-queued", Class::Failed),
            ("maintenance", "cleaning", Class::Transitioning),
        ];

        proptest! {
            #![proptest_config(ProptestConfig { cases: 300, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn every_service_state_pair_reads_as_the_table_says(
                row in 0..TABLE.len(),
                status in prop::option::of(0u32..256),
            ) {
                let (active, sub, class) = TABLE[row];
                let st = status.map(|n| format!("ExecMainStatus={n}\n")).unwrap_or_default();
                let got = observed_from(
                    &parse_show(&format!("LoadState=loaded\nActiveState={active}\nSubState={sub}\n{st}")),
                    Timestamp(0),
                );
                let ok = match (class, &got) {
                    (Class::Active, Observed::Active) | (Class::Bound, Observed::Bound) => true,
                    (Class::Failed, Observed::Failed(Reason::ExitCode(n))) => *n == status.unwrap_or(1) as i32,
                    (Class::Transitioning, Observed::Transitioning { .. }) => true,
                    _ => false,
                };
                prop_assert!(ok, "{active}/{sub}: want {class:?}, got {got:?}");
            }

            #[test]
            fn an_unknown_active_state_is_unknown_whatever_the_substate(
                active in "[a-z]{3,10}",
                sub in "[a-z-]{0,20}",
            ) {
                prop_assume!(!TABLE.iter().any(|r| r.0 == active));
                let got = observed_from(
                    &parse_show(&format!("LoadState=loaded\nActiveState={active}\nSubState={sub}\n")),
                    Timestamp(0),
                );
                prop_assert!(matches!(got, Observed::Unknown { .. }), "{active}/{sub}: {got:?}");
            }
        }
    }

    /// A multi-unit `systemctl show` (three units, a blank line between),
    /// HAND-WRITTEN from systemd's documented output, not captured: the
    /// format itself is proven against the real command by vm-netsec
    /// (`planariad --observe-units`). Matched by Id, whatever the order.
    const SHOW_MANY: &str = "Id=sshd.service
LoadState=loaded
ActiveState=active
SubState=running
Result=success
ExecMainCode=0
ExecMainStatus=0

Id=wg-quick-wg0.service
LoadState=loaded
ActiveState=inactive
SubState=dead
Result=success
ExecMainCode=2
ExecMainStatus=15

Id=modprobe@dm_mod.service
LoadState=loaded
ActiveState=inactive
SubState=dead
Result=success
ExecMainCode=1
ExecMainStatus=0
";

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_multi_unit_show_is_matched_by_id_in_any_order() {
        let n = names(&["modprobe@dm_mod.service", "sshd.service", "wg-quick-wg0.service"]);
        let got = observe_many_from(&n, true, SHOW_MANY, "", Timestamp(0));
        assert_eq!(
            (got[0].observed.clone(), got[0].ended),
            (Ok(Observed::Bound), Some(Ending::Exited(0))),
            "a finished oneshot"
        );
        assert_eq!(
            (got[1].observed.clone(), got[1].ended),
            (Ok(Observed::Active), None),
            "running: how it ended is not asked"
        );
        assert_eq!(
            (got[2].observed.clone(), got[2].ended),
            (Ok(Observed::Bound), Some(Ending::Signal(15))),
            "stopped by SIGTERM"
        );
    }

    /// Rule 21: what cannot be matched is an error for that unit, never Absent.
    #[test]
    fn a_missing_duplicate_or_unreadable_block_is_an_error_for_that_unit() {
        let n = names(&["sshd.service", "absent.service"]);
        let got = observe_many_from(&n, true, SHOW_MANY, "", Timestamp(0));
        assert!(matches!(got[0].observed, Ok(Observed::Active)));
        assert!(matches!(&got[1].observed, Err(Outcome::Unknown(w)) if w.contains("absent.service")), "{:?}", got[1]);
        let dup = format!("{SHOW_MANY}\nId=sshd.service\nLoadState=loaded\nActiveState=failed\n");
        let got = observe_many_from(&names(&["sshd.service", "wg-quick-wg0.service"]), true, &dup, "", Timestamp(0));
        assert!(matches!(&got[0].observed, Err(Outcome::Unknown(w)) if w.contains("more than one")), "{:?}", got[0]);
        assert!(got[1].observed.is_ok(), "the others are unaffected");
        let junk = format!("{SHOW_MANY}\nLoadState=loaded\nActiveState=active\n");
        let got = observe_many_from(&names(&["sshd.service", "gone.service"]), true, &junk, "", Timestamp(0));
        assert!(got[0].observed.is_ok());
        assert!(matches!(&got[1].observed, Err(Outcome::Unknown(w)) if w.contains("no Id")), "{:?}", got[1]);
    }

    #[test]
    fn a_failed_command_is_an_error_for_every_unit() {
        let n = names(&["sshd.service", "wg-quick-wg0.service"]);
        let got = observe_many_from(&n, false, "", "Failed to connect to bus", Timestamp(0));
        assert!(
            got.iter().all(|a| matches!(a.observed, Err(Outcome::Failed(_)))
                && a.ended.is_none()
                && a.restarts == Restarts::NotAsked),
            "{got:?}"
        );
        // The same output with an empty stdout and ok is not a pass.
        let got = observe_many_from(&n, true, "", "", Timestamp(0));
        assert!(got.iter().all(|a| a.observed.is_err()), "{got:?}");
    }

    /// `planariad --observe-units` takes unit names from its command line:
    /// one that begins with `-` must reach systemctl as a name. Every name
    /// follows the one `--`, in order, and nothing but the verb and the
    /// property list comes before it.
    #[test]
    fn a_unit_name_that_starts_with_a_dash_is_passed_as_a_name() {
        let ns = names(&["-h.service", "--user", "--property=Id", "-", "sshd.service"]);
        let args = observe_many_args(&ns);
        let dd = args.iter().position(|a| a == "--").expect("a `--`");
        assert_eq!(args[0], "show");
        assert!(args[1].starts_with("--property="), "{args:?}");
        assert_eq!(dd, 2, "{args:?}");
        assert_eq!(&args[dd + 1..], &ns[..], "{args:?}");
        assert_eq!(args.iter().filter(|a| *a == "--").count(), 1);
        proptest::proptest!(|(raw in proptest::collection::vec("[-a-z.@]{1,12}", 0..8))| {
            let args = observe_many_args(&raw);
            proptest::prop_assert_eq!(&args[..3], &["show".to_string(), args[1].clone(), "--".to_string()]);
            proptest::prop_assert_eq!(&args[3..], &raw[..]);
        });
    }

    /// `auto_restarts_many`: one `systemctl show` for all the names, after
    /// `--`; each unit's count is what `auto_restarts` alone gives (its
    /// number), matched on `Id` or on any of `Names` (an alias is no `Id`),
    /// and a failed command, a missing block, two answering blocks or a count
    /// that is not a number is `None` for that unit.
    #[test]
    fn restart_counts_are_read_in_one_command_and_never_guessed() {
        let ns = names(&["-x.service", "a.service", "b.service", "c.service"]);
        let args = auto_restarts_args(&ns);
        assert_eq!(&args[..3], &["show", "--property=Id,Names,NRestarts", "--"]);
        assert_eq!(&args[3..], &ns[..]);
        let text = "Id=b.service\nNames=b.service\nNRestarts=2\n\nId=a.service\nNames=a.service\nNRestarts=0\n\nId=c.service\nNames=c.service\nNRestarts=\n";
        // Matched by Id, in the names' order; the name with no block, and the
        // empty count, are None.
        assert_eq!(auto_restarts_from(&ns, true, text), vec![None, Some(0), Some(2), None]);
        assert_eq!(auto_restarts_from(&ns, false, text), vec![None; 4]);
        assert_eq!(auto_restarts_from(&[], true, ""), Vec::<Option<u32>>::new());
        // Two different blocks for one name are an error for that name, not
        // the first; the same block twice (a unit named by alias and by
        // primary name) is one unit.
        let twice = "Id=a.service\nNames=a.service\nNRestarts=1\n\nId=a.service\nNames=a.service\nNRestarts=5\n";
        assert_eq!(auto_restarts_from(&names(&["a.service"]), true, twice), vec![None]);
        let same = "Id=s.service\nNames=s.service t.service\nNRestarts=4\n\nId=s.service\nNames=s.service t.service\nNRestarts=4\n";
        assert_eq!(auto_restarts_from(&names(&["s.service", "t.service"]), true, same), vec![Some(4), Some(4)]);
    }

    /// An alias answers with its unit's count (the per-unit call does), where
    /// the batch once gave None for it and lost the §11 alarm: `Id` is the
    /// primary name, an alias is only in `Names`. A name matching nothing is
    /// still None, and a name two different units claim is None.
    #[test]
    fn a_restart_count_is_found_by_an_alias_too() {
        let text = "Id=sshd.service\nNames=sshd.service ssh.service\nNRestarts=3\n\nId=nginx.service\nNames=nginx.service\nNRestarts=1\n";
        let ns = names(&["ssh.service", "sshd.service", "nginx.service", "nosuch.service"]);
        assert_eq!(auto_restarts_from(&ns, true, text), vec![Some(3), Some(3), Some(1), None]);
        // An alias that is another block's Id too is ambiguous, never a guess.
        let clash =
            "Id=a.service\nNames=a.service b.service\nNRestarts=1\n\nId=b.service\nNames=b.service\nNRestarts=9\n";
        assert_eq!(auto_restarts_from(&names(&["a.service", "b.service"]), true, clash), vec![Some(1), None]);
    }

    /// A name is matched whole: a name that is a substring of another unit's
    /// `Id` or alias (`a.service` in `ba.service`) is not answered by that
    /// unit's block, and a requested name that contains another unit's `Id` is
    /// not either (prop-auditor, #106).
    #[test]
    fn a_restart_count_is_matched_on_the_whole_name() {
        let text =
            "Id=a.service\nNames=a.service\nNRestarts=1\n\nId=ba.service\nNames=ba.service ca.service\nNRestarts=7\n";
        let ns = names(&["a.service", "ba.service", "ca.service", "a", "ra.service"]);
        assert_eq!(auto_restarts_from(&ns, true, text), vec![Some(1), Some(7), Some(7), None, None]);
        // A name only another block's longer name contains is not answered.
        let only_long = "Id=ba.service\nNames=ba.service\nNRestarts=7\n";
        assert_eq!(auto_restarts_from(&names(&["a.service"]), true, only_long), vec![None]);
        // A requested name that contains a block's Id is not that block's.
        let short = "Id=a.service\nNames=a.service\nNRestarts=1\n";
        assert_eq!(auto_restarts_from(&names(&["ba.service"]), true, short), vec![None]);
    }

    /// `observe_many` finds a unit by an alias too (`Names`), as the per-unit
    /// `observe` does: a manifest unit named by an alias got an error from the
    /// batch where `observe` gives its real state. A unit named twice (by
    /// alias and by primary name) prints two identical blocks: one unit, and
    /// both names resolve; two different blocks for one name are an error. A
    /// name that is only part of another unit's name is not answered by it.
    #[test]
    fn observe_many_finds_a_unit_by_an_alias_and_matches_whole_names() {
        let text = "Id=sshd.service\nNames=sshd.service ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\nId=ba.service\nNames=ba.service\nLoadState=loaded\nActiveState=failed\nExecMainStatus=3\n";
        let ns = names(&["ssh.service", "sshd.service", "ba.service", "a.service"]);
        let got = observe_many_from(&ns, true, text, "", Timestamp(0));
        assert_eq!(got[0].observed, Ok(Observed::Active), "an alias answers with its unit's state");
        assert_eq!(got[1].observed, Ok(Observed::Active));
        assert!(matches!(got[2].observed, Ok(Observed::Failed(_))));
        assert!(matches!(&got[3].observed, Err(Outcome::Unknown(w)) if w.contains("a.service")), "{:?}", got[3]);
        // Twice: the same block twice is one unit.
        let one =
            "Id=sshd.service\nNames=sshd.service ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n";
        let twice = format!("{one}\n{one}");
        let got = observe_many_from(&names(&["ssh.service", "sshd.service"]), true, &twice, "", Timestamp(0));
        assert!(got.iter().all(|a| a.observed == Ok(Observed::Active)), "{got:?}");
        // Two different blocks claiming one name are not guessed between.
        let clash = "Id=a.service\nNames=a.service b.service\nLoadState=loaded\nActiveState=active\n\nId=b.service\nNames=b.service\nLoadState=loaded\nActiveState=failed\n";
        let got = observe_many_from(&names(&["a.service", "b.service"]), true, clash, "", Timestamp(0));
        assert_eq!(got[0].observed, Ok(Observed::Active));
        assert!(matches!(&got[1].observed, Err(Outcome::Unknown(w)) if w.contains("more than one")), "{:?}", got[1]);
    }

    /// The restart count rides in `observe_many`'s one command (D27: residue
    /// ran a second `systemctl show` for the Security services every tick).
    /// It is read as `auto_restarts_from` reads it: by `Id` or an alias, and
    /// a missing or non-numeric count, or a name no single block answers
    /// for, is `Unreadable`, never guessed; a failed command read nothing
    /// (`NotAsked`, so it is asked again on its own).
    #[test]
    fn observe_many_reads_the_restart_count_in_the_same_command() {
        assert!(
            observe_many_args(&names(&["a.service"]))[1].split(['=', ',']).any(|p| p == "NRestarts"),
            "NRestarts is in the batch's property list"
        );
        let text = "Id=sshd.service\nNames=sshd.service ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=3\n\nId=b.service\nNames=b.service\nLoadState=loaded\nActiveState=active\nNRestarts=\n\nId=c.service\nNames=c.service\nLoadState=loaded\nActiveState=active\nNRestarts=x\n\nId=d.service\nNames=d.service\nLoadState=loaded\nActiveState=active\n";
        let ns = names(&["ssh.service", "sshd.service", "b.service", "c.service", "d.service", "e.service"]);
        let got: Vec<Restarts> =
            observe_many_from(&ns, true, text, "", Timestamp(0)).into_iter().map(|a| a.restarts).collect();
        assert_eq!(
            got,
            vec![
                Restarts::Count(3),
                Restarts::Count(3),
                Restarts::Unreadable,
                Restarts::Unreadable,
                Restarts::Unreadable,
                Restarts::Unreadable
            ]
        );
        // The same answers as the separate command gives for each unit alone.
        for (n, r) in ns.iter().zip(&got) {
            let alone = auto_restarts_from(std::slice::from_ref(n), true, text);
            assert_eq!(Some(alone[0]), r.asked(), "{n}");
        }
        let failed = observe_many_from(&ns, false, "", "Failed to connect to bus", Timestamp(0));
        assert!(failed.iter().all(|a| a.restarts == Restarts::NotAsked), "{failed:?}");
    }

    /// D27: the footprints name the units only while the watch is attached
    /// and fresh and nothing stands unattributed; otherwise None (the caller
    /// lists systemd's units every tick, fail closed). A stale `.watch` is a
    /// dead or wedged netwatch's last heartbeat; an unreadable directory
    /// reads as a watch not attached (reviewer, #124).
    #[test]
    fn footprint_units_are_named_only_by_an_attached_watch_with_nothing_unattributed() {
        use planarian_backend_netwatch::{FRESH_SECS, Footprint, FootprintView, WatchState};
        let now = 1000;
        let units = ["openvpn@work", "wg-quick-wg0"].map(|n| (n.to_string(), Footprint::default())).into();
        let mut v = FootprintView { watch: WatchState::Attached { at: now }, unattributed: vec![], units };
        assert_eq!(
            footprint_units_from(&v, now),
            Some([UnitId::service("openvpn@work"), UnitId::service("wg-quick-wg0")].into())
        );
        v.watch = WatchState::Attached { at: now - FRESH_SECS - 1 };
        assert_eq!(footprint_units_from(&v, now), None, "a stale watch: netwatch died or wedged");
        v.watch = WatchState::Attached { at: now };
        v.unattributed = vec!["Route default: no unit made it".into()];
        assert_eq!(footprint_units_from(&v, now), None, "a change stands unattributed");
        v.unattributed.clear();
        v.watch = WatchState::Failed { reason: "no BTF".into() };
        assert_eq!(footprint_units_from(&v, now), None, "the watch failed");
        v.watch = WatchState::Unknown;
        assert_eq!(footprint_units_from(&v, now), None, "the watch unknown");
        let unreadable = planarian_backend_netwatch::read(std::path::Path::new("/nonexistent/planarian-netwatch"));
        assert_eq!(footprint_units_from(&unreadable, now), None, "an unreadable directory");
    }

    /// A footprint file that cannot be parsed (or read) is no footprint for
    /// `read`, but it must not hide its unit from the listing's trigger:
    /// `footprint_units_in` is None while one stands (reviewer, #124).
    #[test]
    fn a_footprint_file_that_does_not_parse_names_nothing() {
        use planarian_backend_netwatch::{Footprint, FootprintView, WatchState};
        let dir = std::env::temp_dir().join(format!("planarian-netwatch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let now = 1000;
        let units = ["openvpn@work"].map(|n| (n.to_string(), Footprint { at: now, ..Default::default() })).into();
        let v = FootprintView { watch: WatchState::Attached { at: now }, unattributed: vec![], units };
        planarian_backend_netwatch::write(&dir, &v).unwrap();
        assert_eq!(footprint_units_in(&dir, now), Some([UnitId::service("openvpn@work")].into()));
        std::fs::write(dir.join("openvpn@home"), "not a footprint\n").unwrap();
        assert_eq!(footprint_units_in(&dir, now), None, "an unparseable footprint file");
        std::fs::remove_file(dir.join("openvpn@home")).unwrap();
        assert!(footprint_units_in(&dir, now).is_some());
        assert_eq!(footprint_units_in(&dir, now + 31), None, "the heartbeat went stale");
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(footprint_units_in(&dir, now), None, "no directory");
    }

    /// A crashed unit waiting out its `RestartSec` is `ActiveState=activating`
    /// with `SubState=auto-restart`: down, so Failed (held and repaired as a
    /// failed unit is), never Transitioning, which D29's second look takes for
    /// a start (§12d: a crashed VPN with Restart=on-failure must be held for
    /// its whole restart delay). A start (`SubState=start`, `start-pre`) and
    /// `deactivating` stay Transitioning. The same through the batch.
    #[test]
    fn a_unit_waiting_to_restart_is_failed_and_one_starting_is_transitioning() {
        let o = |s: &str| observed_from(&parse_show(s), Timestamp(0));
        assert_eq!(
            o("LoadState=loaded\nActiveState=activating\nSubState=auto-restart\nExecMainStatus=9\n"),
            Observed::Failed(Reason::ExitCode(9))
        );
        assert_eq!(
            o("LoadState=loaded\nActiveState=activating\nSubState=auto-restart\n"),
            Observed::Failed(Reason::ExitCode(1)),
            "no ExecMainStatus: the same default as a failed unit's"
        );
        assert_eq!(
            o("LoadState=loaded\nActiveState=activating\nSubState=auto-restart-queued\nExecMainStatus=7\n"),
            Observed::Failed(Reason::ExitCode(7)),
            "the restart job queued behind others: still down"
        );
        for sub in ["start", "start-pre", "start-post"] {
            assert!(
                matches!(
                    o(&format!("LoadState=loaded\nActiveState=activating\nSubState={sub}\n")),
                    Observed::Transitioning { .. }
                ),
                "{sub}"
            );
        }
        assert!(matches!(
            o("LoadState=loaded\nActiveState=deactivating\nSubState=stop-sigterm\n"),
            Observed::Transitioning { .. }
        ));
        let text = "Id=vpn.service\nNames=vpn.service\nLoadState=loaded\nActiveState=activating\nSubState=auto-restart\nExecMainStatus=1\n\nId=web.service\nNames=web.service\nLoadState=loaded\nActiveState=activating\nSubState=start\n";
        let got = observe_many_from(&names(&["vpn.service", "web.service"]), true, text, "", Timestamp(0));
        assert_eq!(got[0].observed, Ok(Observed::Failed(Reason::ExitCode(1))));
        assert!(matches!(got[1].observed, Ok(Observed::Transitioning { .. })));
    }

    #[test]
    fn a_not_found_unit_is_absent_only_because_systemd_said_so() {
        let text = "Id=ghost.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n";
        let got = observe_many_from(&names(&["ghost.service"]), true, text, "", Timestamp(0));
        assert_eq!((got[0].observed.clone(), got[0].ended), (Ok(Observed::Absent), None));
    }

    #[test]
    fn mapping() {
        let o = |s: &str| observed_from(&parse_show(s), Timestamp(0));
        assert_eq!(o("LoadState=loaded\nActiveState=active\nSubState=running\nExecMainStatus=0\n"), Observed::Active);
        assert!(
            declared("") && declared("/nix/store/abc-unit/x.service") && declared("/run/systemd/generator/a.mount")
        );
        assert!(!declared("/etc/systemd/system/planted-by-hand-0000.service"));
        assert!(declared("/run/systemd/transient/run-u12.service"));
        let e = |t: &str| ending_from(&parse_show(t));
        assert_eq!(e("Result=signal\nExecMainCode=2\nExecMainStatus=9\n"), Some(Ending::Signal(9)));
        assert_eq!(e("Result=success\nExecMainCode=2\nExecMainStatus=15\n"), Some(Ending::Signal(15)));
        assert_eq!(e("Result=core-dump\nExecMainCode=3\nExecMainStatus=11\n"), Some(Ending::Signal(11)));
        assert_eq!(e("Result=oom-kill\nExecMainCode=2\nExecMainStatus=9\n"), Some(Ending::OomKill));
        assert_eq!(e("Result=exit-code\nExecMainCode=1\nExecMainStatus=3\n"), Some(Ending::Exited(3)));
        assert_eq!(
            o("LoadState=loaded\nActiveState=failed\nExecMainStatus=137\n"),
            Observed::Failed(Reason::ExitCode(137))
        );
        assert_eq!(o("LoadState=loaded\nActiveState=inactive\n"), Observed::Bound);
        assert_eq!(o("LoadState=not-found\nActiveState=inactive\n"), Observed::Absent);
        assert!(matches!(o("LoadState=loaded\nActiveState=activating\n"), Observed::Transitioning { .. }));
        assert_eq!(unit_name(&UnitId::service("sshd")), "sshd.service");
        assert_eq!(unit_name(&UnitId::target("graphical-session")), "graphical-session.target");
        assert_eq!(
            systemctl(&Scope::User { uid: 1000, session: None }),
            ["systemctl", "--user", "--machine=1000@.host"]
        );
    }
}
