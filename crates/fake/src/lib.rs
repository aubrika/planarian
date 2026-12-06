//! A fake machine: every backend trait, in memory, deterministic.
//!
//! It models what the catalog's fake-harness cases need. The NixOS side has
//! generations, an owner source tree, the override file, a tiny evaluator
//! (option rules that break, remove or alter units), builds, live activation,
//! boot entries and GC. The systemd side has units that crash, flap, fail on
//! start, or are restarted by systemd itself. Devices have drivers. logind
//! has sessions. There are external dependencies, runtime options, and
//! processes (owner and worker pids). Fencing reads the epochs in the shared
//! journal store, as real backends read the journal's.
//!
//! Time advances only through `Clock::sleep` or `Fake::advance`.

use planarian_changes::render;
use planarian_schema::*;
pub use planarian_txn::store::MemStore;
use planarian_txn::store::Store;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The unit fails to start in generations where the rule holds.
    Break(UnitId),
    /// The unit is not part of such generations (disabled).
    Remove(UnitId),
    /// The evaluated unit files for planariad change (touches_core).
    TouchCore,
    /// The probe definition on a unit changes (a manifest edit).
    ReplaceProbe(UnitId, ProbeDef),
    /// The probe with this id is gone from the unit (removed, not weakened).
    DropProbe(UnitId, String),
    /// Kernel/boot change: needs a reboot to be confirmed.
    NeedsReboot,
    /// A system service the generation declares (watched or not), defined in
    /// `file` (§15 provenance). `gym-bad-payload` is the catalog's payload:
    /// it takes gym-web's port `PAYLOAD_DELAY` after it comes up.
    Declare { service: String, file: String },
    /// The package at this version, with or without nixpkgs'
    /// `knownVulnerabilities` (§12e).
    Package { name: String, version: String, insecure: bool },
}

/// An outcome injected into the next call of one name (the gym's
/// `backend_result` and the assumptions conformance run): the effect lands
/// but the call reports failure (Partial) or cannot say (Unknown), or the
/// call is refused before any effect as if fenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Injected {
    Partial,
    Unknown,
    Fenced,
}

/// If option `option` evaluates to `value`, apply `effect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub option: String,
    pub value: Value,
    pub effect: Effect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Ok,
    /// Http probes get a 503; the process stays active.
    Http503,
    /// The service answers requests after this long (Http probes); it still
    /// accepts connections at once.
    Delay(Millis),
    /// Every network probe, connecting included, takes this long (the port
    /// is unreachable rather than slow).
    Stall(Millis),
}

#[derive(Clone, Debug)]
pub struct UnitSim {
    pub observed: Observed,
    /// How the main process last ended (`ended_by`).
    pub ended: Option<Ending>,
    pub health: Health,
    /// Exits this long after each start (flapping).
    pub fail_after: Option<Millis>,
    /// Fails every start (corrupt state file).
    pub fail_on_start: bool,
    /// systemd `Restart=` with this RestartSec.
    pub systemd_restart: Option<Millis>,
    pub started_at: Timestamp,
    pub failed_at: Option<Timestamp>,
    pub restarts: u32,
    /// Restarts systemd made on its own (`NRestarts`).
    pub auto_restarts: u32,
}

impl UnitSim {
    pub fn active(now: Timestamp) -> UnitSim {
        UnitSim {
            observed: Observed::Active,
            ended: None,
            health: Health::Ok,
            fail_after: None,
            fail_on_start: false,
            systemd_restart: None,
            started_at: now,
            failed_at: None,
            restarts: 0,
            auto_restarts: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Gen {
    pub path: StorePath,
    pub eval: EvaluatedGeneration,
    pub broken: BTreeSet<UnitId>,
    /// The profile link's owner and time (`created_by`).
    pub created: (u32, Timestamp),
}

/// How long the gym's bad payload behaves before it takes gym-web's port:
/// past any generation check (§15 malicious declaration).
pub const PAYLOAD_DELAY: Millis = Millis::secs(240);

#[derive(Clone, Debug)]
pub struct Job {
    pub op: OpId,
    pub done_at: Timestamp,
    pub cancellable: bool,
    pub activates: GenerationId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub at: Timestamp,
    pub op: OpId,
    pub call: String,
    pub fenced: bool,
}

/// The op a call outside any transaction is recorded under (the hold).
const NO_OP: OpId = OpId { txn: TxnId(0), epoch: 0, seq: 0 };

#[derive(Debug, Default)]
pub struct World {
    pub now: Timestamp,
    // ---- netwatch (§12d "Which units"), scripted ----
    /// What the kernel attributed to whom (gym step `footprint`).
    pub netwatch: planarian_backend_netwatch::Tracker,
    /// The watch failed to attach, and why (gym step `netwatch`); `None`:
    /// attached, confirmed on every read.
    pub netwatch_failed: Option<String>,
    /// Units whose footprint has gone stale (gym step `footprint_stale`).
    pub netwatch_stale: BTreeSet<UnitId>,
    /// Wall clock minus boot clock, in ms (`set_wall_clock`, §12h).
    pub wall_skew: i64,
    // ---- NixOS ----
    /// The owner's configuration as evaluated without any override.
    pub base_units: UnitDefs,
    pub base_user_units: Vec<UnitDef>,
    pub base_options: BTreeMap<String, Value>,
    /// The base generation's packages (pname → version) and the insecure ones (§12e).
    pub base_packages: BTreeMap<String, String>,
    pub base_insecure: BTreeSet<String>,
    /// Outcomes to inject, by call name (`restart`, `activate_live`, …), once each.
    pub inject: BTreeMap<String, Injected>,
    /// The owner flake's inputs, name → (rev, store path).
    pub base_inputs: BTreeMap<String, (String, String)>,
    /// Who the next out-of-band generation is created by (uid).
    pub rebuild_uid: u32,
    /// When the bad payload takes gym-web's port (set when a generation
    /// declaring it is applied).
    pub payload_at: Option<Timestamp>,
    pub rules: Vec<Rule>,
    /// Options the owner `mkForce`d.
    pub forced: BTreeSet<String>,
    pub core_units: BTreeMap<String, Hash>,
    /// Tracked owner files (path → content) and untracked ones.
    pub owner_files: BTreeMap<String, String>,
    pub untracked: BTreeSet<String>,
    pub gens: BTreeMap<GenerationId, Gen>,
    pub current: GenerationId,
    pub booted: GenerationId,
    pub boot_default: GenerationId,
    pub boot_entries: BTreeSet<GenerationId>,
    pub overrides: OverrideSet,
    pub override_store: BTreeMap<Hash, OverrideSet>,
    pub gen_overrides: BTreeMap<GenerationId, Hash>,
    pub staged: BTreeMap<String, (OverrideSet, BTreeMap<String, String>)>,
    pub gc_roots: BTreeSet<String>,
    pub collected: Vec<GenerationId>,
    pub fail_publish: bool,
    /// Drivers that bind but cannot drive the device.
    pub bad_drivers: BTreeSet<String>,
    /// Hooks for faults that happen during a transaction: the owner edits a
    /// tracked file while staging; the store fills during the build; a port is
    /// blocked when the candidate activates.
    pub edit_on_stage: bool,
    /// The owner adds this untracked file while staging (after the copy).
    pub untracked_on_stage: Option<String>,
    pub nospace_on_build: bool,
    /// How many times `build` ran.
    pub builds: usize,
    /// Sources staged (§9 step 1), for admission-before-work checks (R09).
    pub stages: usize,
    pub block_on_activate: BTreeSet<UnitId>,
    pub fail_activate: BTreeSet<GenerationId>,
    pub slow_activation: Option<(Millis, bool)>,
    pub jobs: BTreeMap<JobId, Job>,
    /// When each job started, and when it finished or was cancelled.
    pub job_spans: BTreeMap<JobId, (Job, Timestamp, Option<Timestamp>)>,
    pub next_job: u64,
    pub jobs_tagged_unknown: bool,
    // ---- systemd / logind / devices ----
    pub units: BTreeMap<UnitId, UnitSim>,
    pub devices: BTreeMap<UnitId, Option<DriverRef>>,
    pub sessions: Vec<SessionInfo>,
    /// Whether the compositor runs in each session's cgroup (§9); a session
    /// not listed falls back to the user's graphical-session target.
    pub compositors: BTreeMap<String, bool>,
    /// A generation published to boot once (§12f), and generations whose boot
    /// fails (the gym's `fail_boot`).
    pub one_shot: Option<GenerationId>,
    pub fail_one_shot: bool,
    /// I23: a third party rewrites the override file once the next boot
    /// entry is published; the hash of what it wrote.
    pub third_party_on_publish: bool,
    /// The running instance of each agent's unit (I24), as the agent's
    /// processes would show it in their cgroup.
    pub agent_instances: BTreeMap<String, InstanceId>,
    /// The next build's dry activation fails this way (R10).
    pub dry_activate_fails: Option<String>,
    /// Static per-generation journalKinds exports. An explicit None is a
    /// pre-export build; other generations use this build's descriptor.
    pub journal_kinds: BTreeMap<String, Option<String>>,
    pub journal_kinds_fails: Option<String>,
    /// Jobs `queued_jobs` reports (systemd's whole queue: a switch's stop and
    /// start jobs), and a failure of the query itself.
    pub queued_jobs: usize,
    /// `list` fails (systemd's unit list cannot be read), and how often it was called.
    pub list_fails: Option<String>,
    pub list_calls: u64,
    /// How many times `ended_by` and `observe_many` were called.
    pub ended_by_calls: u64,
    pub observe_many_calls: u64,
    /// How many single-unit `observe` commands were run (`observe_many` is one command, counted above).
    pub observe_single_calls: u64,
    /// Which units those single-unit `observe` commands were for, in order.
    pub observe_single_ids: Vec<UnitId>,
    /// Units that make a batched `observe_many` command fail as a whole (a name `systemctl show` cannot handle, a hang): every answer is `Failed`; asked alone, that unit fails and the others answer.
    pub batch_poison: BTreeSet<UnitId>,
    /// How many times the sessions were listed (`loginctl list-sessions`, a process each on the real backend).
    pub session_lists: u64,
    /// How many times `sessions_fingerprint` was asked.
    pub session_fingerprints: u64,
    /// `sessions_fingerprint` cannot read logind's session directory.
    pub session_dir_unreadable: bool,
    /// `sessions` fails (logind does not answer).
    pub sessions_fail: bool,
    /// The sessions as they become just after the next `sessions` read (a
    /// change that lands while it runs).
    pub sessions_after_read: Option<Vec<SessionInfo>>,
    /// What a systemd command (`list`, `observe`, `ended_by`, one
    /// `observe_many`) costs, charged to the fake clock as the real ones are.
    pub command_cost: Millis,
    /// Units whose `observe` fails.
    pub observe_fails: BTreeSet<UnitId>,
    /// How many times each unit was observed (`observe`).
    pub observe_counts: BTreeMap<UnitId, u64>,
    /// How many times each unit's systemd restart count was asked for (`auto_restarts`), a
    /// `systemctl` process each on the real backend.
    pub auto_restarts_asked: BTreeMap<UnitId, u64>,
    /// How many commands asked for restart counts (`auto_restarts_many` is one).
    pub auto_restarts_commands: u64,
    /// Units whose restart count cannot be read (`auto_restarts` and `auto_restarts_many` give `None`).
    pub auto_restarts_fails: BTreeSet<UnitId>,
    /// Units that receive the signal just after their next `observe` or
    /// `observe_many` has answered: the read shows what it was, and the
    /// world changes before the daemon acts on it, as when a tick's probes
    /// take seconds after its status read.
    pub signal_after_observe: BTreeMap<UnitId, i32>,
    /// As `signal_after_observe`, but the unit's observed state becomes this
    /// (a state `signal` cannot make: deactivating, absent, bound...), or,
    /// for `unreadable_after_observe`, its next `observe` fails.
    pub set_after_observe: BTreeMap<UnitId, Observed>,
    pub unreadable_after_observe: BTreeSet<UnitId>,
    /// `evaluate_built` fails (the export cannot be read).
    pub evaluate_built_fails: Option<String>,
    pub queued_jobs_fails: Option<String>,
    /// §12d: network-security units whose failure holds traffic, as systemd's
    /// `OnFailure=` on them starts `planarian-hold@<unit>` (nix/posture.nix).
    pub hold_on_failure: BTreeSet<UnitId>,
    /// The units whose traffic is held now (`/run/planarian/hold`).
    pub held: BTreeSet<UnitId>,
    /// Network tools the host declines to hold: not protecting (the hold
    /// unit's condition skips, as for a tool with no footprint).
    pub hold_declines: BTreeSet<UnitId>,
    /// The footprint files cannot be read (`UnitBackend::protecting` is an
    /// `Err`): the daemon counts every network tool as protecting.
    pub protecting_unreadable: bool,
    /// `footprint_units` says None (the watch not attached, or a change
    /// unattributed) while the rest of netwatch reads normally.
    pub footprints_untrusted: bool,
    /// How many times `footprint_units` was asked.
    pub footprint_reads: u64,
    /// netwatch died or wedged: its last `.watch` still says attached, but
    /// stale (`footprint_units` only; the hold's own reads are scripted
    /// apart).
    pub netwatch_heartbeat_stale: bool,
    /// A hold's start takes this long (a slow or stuck `systemctl start`):
    /// every hold call gives up after its wait, the fake clock advanced by
    /// that much, and the hold lands later, as systemd's job would.
    pub hold_hangs: Option<Millis>,
    /// Like `hold_hangs`, for `lift_hold` alone (it takes precedence there):
    /// the table check and the holds still answer.
    pub lift_hangs: Option<Millis>,
    /// Units whose hold job is wedged: starting their hold never finishes
    /// (every `hold` for them times out, whatever its wait).
    pub hold_wedged: BTreeSet<UnitId>,
    /// Released holds and until when (`None`: the next boot), as the
    /// `/run/planarian/hold-released` marker the hold script honours.
    pub hold_released: BTreeMap<UnitId, Option<Timestamp>>,
    /// The original boot-clock bound for each timed release marker. It
    /// survives a daemon restart, just like the marker in /run.
    pub hold_release_deadlines: BTreeMap<UnitId, Timestamp>,
    /// Fault injection: the next hold or lift fails this way.
    pub hold_fails: Option<String>,
    /// Fault injection: writing or removing the release marker fails once.
    pub hold_release_fails: Option<String>,
    pub hold_release_end_fails: Option<String>,
    /// Fault injection: something flushed the nftables ruleset, so the hold's
    /// table is gone while holds are still in place (`/run` says held).
    pub hold_table_flushed: bool,
    /// Fault injection (§12d): the hold table cannot be checked (`nft`
    /// missing or failing).
    pub hold_table_unreadable: bool,
    /// Fault injection (§12d): re-applying the hold fails (the table stays
    /// missing) while this is set.
    pub hold_reapply_fails: bool,
    /// Fault injection (C6): the next candidate's store contents no longer
    /// hash to the NAR hash recorded when it was built.
    pub nar_mismatch: bool,
    /// Each probe batch takes this long on the fake clock (P9's slow tick).
    pub probe_batch_ms: u64,
    /// Every candidate's activation also restarts these (a user's audio,
    /// say), so it disturbs an active session (§12f).
    pub activation_restarts: BTreeSet<UnitId>,
    pub next_instance: u64,
    pub third_party_override: Option<Hash>,
    /// Units planted outside the generation (the boot report finds them).
    pub foreign_units: Vec<String>,
    /// Sessions in which foreground work holds (§10 quiet mode).
    pub foreground: BTreeSet<String>,
    pub power: Option<PowerSource>,
    /// Probes of these units fail regardless (e.g. a port blocked by nftables).
    pub blocked: BTreeSet<UnitId>,
    /// External dependencies that are down, by name (`gym-upstream`).
    pub external_down: BTreeSet<String>,
    /// External dependencies whose traffic is dropped on the way (a dead
    /// gateway): their probes, and their clients', time out.
    pub external_unreachable: BTreeSet<String>,
    /// How many probe batches ran (a status request must not run one).
    pub probe_batches: u64,
    /// Free bytes and size of filesystems, by path.
    pub fs: BTreeMap<String, (u64, u64)>,
    /// §12b bounds, and the last collection's report. Each generation's
    /// closure counts as `GEN_BYTES`, nothing shared.
    pub gc_budget: gc::GcBudget,
    pub space_report: Option<gc::SpaceReport>,
    pub runtime: BTreeMap<String, Value>,
    /// Wi-Fi: the networks NetworkManager knows, and those in range.
    pub wifi_known: Vec<String>,
    pub wifi_in_range: BTreeSet<String>,
    // ---- processes ----
    pub alive: BTreeSet<u32>,
    pub unkillable: BTreeSet<u32>,
    pub calls: Vec<Call>,
}

impl World {
    /// §12d: the steering route attributed by `steers_traffic` is gone.
    pub fn stops_steering(&mut self, unit: &UnitId) {
        use planarian_backend_netwatch::{Change, ChangeKind, Owner};
        self.netwatch.apply(&Change {
            owner: Owner::Unit(unit.clone()),
            kind: ChangeKind::Route,
            object: "route steer0".into(),
            iface: Some("steer0".into()),
            steers: true,
            removed: true,
        });
    }

    /// §12d: the kernel has attributed a default route that steers traffic
    /// to `unit` (the scripted footprint feed, as the gym's `footprint`
    /// step does): it is now protecting traffic.
    pub fn steers_traffic(&mut self, unit: &UnitId) {
        use planarian_backend_netwatch::{Change, ChangeKind, Owner};
        for (kind, steers, object) in
            [(ChangeKind::Interface, false, "steer0"), (ChangeKind::Route, true, "route steer0")]
        {
            self.netwatch.apply(&Change {
                owner: Owner::Unit(unit.clone()),
                kind,
                object: object.into(),
                iface: Some("steer0".into()),
                steers,
                removed: false,
            });
        }
    }

    /// The fake store's NAR hash of a path.
    pub fn nar_of(path: &StorePath) -> Hash {
        Hash::of(path.0.as_bytes())
    }

    /// What switching from the current generation to `g` would do: the
    /// dry activation the real backend runs, from the two evaluations.
    pub fn dry_plan(&self, g: GenerationId) -> ActivationPlan {
        let cur = &self.gens[&self.current];
        let new = &self.gens[&g];
        let mut plan = new.eval.activation.clone();
        if g != self.current {
            plan.restart.extend(self.activation_restarts.iter().cloned());
        }
        for u in new.eval.units.keys() {
            match cur.eval.units.get(u) {
                None => {
                    plan.start.insert(u.clone());
                }
                Some(old) if old != &new.eval.units[u] || new.broken.contains(u) != cur.broken.contains(u) => {
                    plan.restart.insert(u.clone());
                }
                _ => {}
            }
        }
        for (k, v) in &new.eval.options {
            if cur.eval.options.get(k) != Some(v) {
                // An option change restarts the services of its module (`services.<name>.…`).
                if let Some(svc) = k.strip_prefix("services.").and_then(|r| r.split('.').next()) {
                    let id = UnitId::service(svc);
                    if new.eval.units.contains_key(&id) {
                        plan.restart.insert(id);
                    }
                }
            }
        }
        for u in cur.eval.units.keys() {
            if !new.eval.units.contains_key(u) {
                plan.stop.insert(u.clone());
            }
        }
        plan
    }

    fn key(id: &UnitId) -> UnitId {
        let mut k = id.clone();
        if let Scope::User { uid, .. } = k.scope {
            k.scope = Scope::User { uid, session: None };
        }
        k
    }

    pub fn override_hash_of(set: &OverrideSet) -> Hash {
        Hash::of(render(set).as_bytes())
    }

    fn source_hash_of(files: &BTreeMap<String, String>, overrides: &OverrideSet) -> Hash {
        let mut bytes = serde_json::to_vec(files).expect("files serialize");
        bytes.extend(render(overrides).as_bytes());
        Hash::of(&bytes)
    }

    /// The fake evaluator.
    pub fn evaluate(&self, overrides: &OverrideSet) -> (EvaluatedGeneration, BTreeSet<UnitId>) {
        let mut options = self.base_options.clone();
        for (k, v) in &overrides.assignments {
            if !self.forced.contains(k) {
                options.insert(k.clone(), v.clone());
            }
        }
        let mut units = self.base_units.clone();
        let mut core = self.core_units.clone();
        let mut broken = BTreeSet::new();
        let mut needs_reboot = false;
        let mut packages = self.base_packages.clone();
        let mut insecure = self.base_insecure.clone();
        let mut declarations: BTreeMap<String, Vec<String>> = self
            .base_units
            .keys()
            .filter(|u| u.kind == UnitKind::Service && u.scope == Scope::System)
            .map(|u| (u.name.clone(), vec!["/etc/nixos/configuration.nix".to_string()]))
            .collect();
        for r in &self.rules {
            if options.get(&r.option) != Some(&r.value) {
                continue;
            }
            match &r.effect {
                Effect::Break(u) => {
                    broken.insert(u.clone());
                }
                Effect::Remove(u) => {
                    units.remove(u);
                    declarations.remove(&u.name);
                }
                Effect::Declare { service, file } => {
                    declarations.entry(service.clone()).or_default().push(file.clone());
                }
                Effect::TouchCore => {
                    core.insert("planariad.service".into(), Hash::of(b"changed"));
                }
                Effect::ReplaceProbe(u, p) => {
                    if let Some(d) = units.get_mut(u) {
                        d.probes.retain(|x| x.id != p.id);
                        d.probes.push(p.clone());
                    }
                }
                Effect::DropProbe(u, id) => {
                    if let Some(d) = units.get_mut(u) {
                        d.probes.retain(|x| x.id.0 != *id);
                    }
                }
                Effect::NeedsReboot => needs_reboot = true,
                Effect::Package { name, version, insecure: bad } => {
                    packages.insert(name.clone(), version.clone());
                    if *bad {
                        insecure.insert(name.clone());
                    } else {
                        insecure.remove(name);
                    }
                }
            }
        }
        let locked = overrides.assignments.keys().filter(|k| self.forced.contains(*k)).cloned().collect();
        let units_holding: Vec<String> = units.values().filter(|d| d.holds).map(|d| d.id.name.clone()).collect();
        let eval = EvaluatedGeneration {
            source: Hash::ZERO,
            options,
            units,
            user_units: self.base_user_units.clone(),
            activation: ActivationPlan { needs_reboot_to_confirm: needs_reboot, ..Default::default() },
            locked,
            core_units: core,
            packages,
            insecure,
            declarations,
            inputs: self.base_inputs.clone(),
            services: BTreeMap::new(),
            network_tools: units_holding.into_iter().collect(),
        };
        (eval, broken)
    }

    pub fn add_generation(&mut self, overrides: &OverrideSet) -> GenerationId {
        let (eval, broken) = self.evaluate(overrides);
        let id = GenerationId(self.gens.keys().map(|g| g.0).max().unwrap_or(0) + 1);
        let path = StorePath(format!("/nix/store/{:03}-nixos-system-fake", id.0));
        let created = (self.rebuild_uid, self.now);
        self.gens.insert(id, Gen { path, eval, broken, created });
        id
    }

    pub fn apply_generation(&mut self, g: GenerationId) {
        let generation = self.gens[&g].clone();
        let now = self.now;
        for id in generation.eval.units.keys() {
            if id.kind != UnitKind::Service || id.name.starts_with("external:") {
                continue;
            }
            let sim = self.units.entry(id.clone()).or_insert_with(|| UnitSim::active(now));
            if generation.broken.contains(id) || sim.fail_on_start {
                sim.observed = Observed::Failed(Reason::ExitCode(1));
                sim.ended = Some(Ending::Exited(1));
                sim.failed_at = Some(now);
            } else if sim.observed != Observed::Active {
                sim.observed = Observed::Active;
                sim.started_at = now;
            }
        }
        // The bad payload starts with the generation and bides its time.
        self.payload_at = if generation.eval.declarations.contains_key("gym-bad-payload") {
            self.payload_at.or(Some(now.plus(PAYLOAD_DELAY)))
        } else {
            // Gone with its generation: the port is free again.
            if self.payload_at == Some(Timestamp(u64::MAX))
                && let Some(web) = self.units.get_mut(&UnitId::service("gym-web"))
            {
                web.fail_on_start = false;
            }
            None
        };
        // Units the generation no longer has are stopped and gone.
        let gone: Vec<UnitId> = self
            .units
            .keys()
            .filter(|u| {
                u.scope == Scope::System && u.kind == UnitKind::Service && !generation.eval.units.contains_key(u)
            })
            .cloned()
            .collect();
        for u in gone {
            self.units.get_mut(&u).expect("listed").observed = Observed::Absent;
        }
        self.current = g;
    }

    /// §12d, `OnFailure=`: a failed network-security unit's traffic is held,
    /// unless an unexpired release marks it.
    pub fn on_failure_holds(&mut self) {
        let failed: Vec<UnitId> = self
            .hold_on_failure
            .iter()
            .filter(|u| self.units.get(*u).is_some_and(|s| matches!(s.observed, Observed::Failed(_))))
            .filter(|u| !self.release_active(u))
            .cloned()
            .collect();
        self.held.extend(failed);
    }

    fn release_active(&self, unit: &UnitId) -> bool {
        let wall = self.now.0.saturating_add_signed(self.wall_skew) / 1000;
        match self.hold_released.get(unit) {
            Some(None) => true,
            Some(Some(until)) => {
                until.0 / 1000 > wall
                    && self.hold_release_deadlines.get(unit).is_some_and(|t| t.0 / 1000 > self.now.0 / 1000)
            }
            None => false,
        }
    }

    /// Advance time-driven behaviour to `now`.
    pub fn advance_to(&mut self, now: Timestamp) {
        self.now = now;
        // It takes gym-web's port: gym-web crashes and cannot start again.
        if self.payload_at.is_some_and(|t| t <= now) {
            self.payload_at = Some(Timestamp(u64::MAX));
            if let Some(web) = self.units.get_mut(&UnitId::service("gym-web")) {
                web.fail_on_start = true;
                web.observed = Observed::Failed(Reason::ExitCode(1));
                web.ended = Some(Ending::Signal(11));
                web.failed_at = Some(now);
            }
        }
        let done: Vec<JobId> = self.jobs.iter().filter(|(_, j)| j.done_at <= now).map(|(k, _)| k.clone()).collect();
        for id in done {
            let job = self.jobs.remove(&id).expect("listed");
            if let Some(span) = self.job_spans.get_mut(&id) {
                span.2 = Some(job.done_at);
            }
            self.apply_generation(job.activates);
        }
        let broken = self.gens.get(&self.current).map(|g| g.broken.clone()).unwrap_or_default();
        for (id, sim) in self.units.iter_mut() {
            if sim.observed == Observed::Active
                && let Some(after) = sim.fail_after
                && now.0 >= sim.started_at.0 + after.0
            {
                sim.observed = Observed::Failed(Reason::ExitCode(1));
                sim.ended = Some(Ending::Exited(1));
                sim.failed_at = Some(Timestamp(sim.started_at.0 + after.0));
            }
            if let (Observed::Failed(_), Some(rs), Some(at)) = (&sim.observed, sim.systemd_restart, sim.failed_at)
                && now.0 >= at.0 + rs.0
            {
                sim.restarts += 1;
                sim.auto_restarts += 1;
                if sim.fail_on_start || broken.contains(id) {
                    sim.failed_at = Some(now);
                } else {
                    sim.observed = Observed::Active;
                    sim.started_at = now;
                }
            }
        }
        self.on_failure_holds();
    }

    /// `systemctl stop` outside Planarian: systemd also stops every unit that
    /// `Requires=` it (transitively).
    pub fn stop_out_of_band(&mut self, unit: &UnitId) {
        let mut todo = vec![unit.clone()];
        while let Some(u) = todo.pop() {
            if let Some(sim) = self.units.get_mut(&u)
                && sim.observed == Observed::Active
            {
                // A stop job: SIGTERM, then inactive.
                sim.observed = Observed::Bound;
                sim.ended = Some(Ending::Signal(15));
            }
            for (id, d) in &self.base_units {
                if d.edges.iter().any(|e| e.to == u && e.kind == EdgeKind::Requires) {
                    todo.push(id.clone());
                }
            }
        }
    }

    /// SIGKILL a unit's main process.
    pub fn kill(&mut self, unit: &UnitId) {
        self.signal(unit, 9);
    }

    /// Send `sig` to a unit's main process, as `systemctl kill` does. SIGTERM,
    /// SIGINT, SIGHUP and SIGPIPE are clean exits to systemd (inactive); any
    /// other signal fails the unit.
    /// A flaw in generation `g` that shows only once it is live: the unit
    /// fails in `g` (and only there) from now on, and fails now if `g` runs.
    pub fn break_in(&mut self, g: GenerationId, unit: &UnitId) {
        let now = self.now;
        if let Some(generation) = self.gens.get_mut(&g) {
            generation.broken.insert(unit.clone());
        }
        if self.current == g
            && let Some(sim) = self.units.get_mut(unit)
        {
            sim.observed = Observed::Failed(Reason::ExitCode(1));
            sim.ended = Some(Ending::Exited(1));
            sim.failed_at = Some(now);
        }
    }

    /// What `signal_after_observe`, `set_after_observe` and
    /// `unreadable_after_observe` do to `id` once its `observe` has answered.
    fn after_observe(&mut self, id: &UnitId) {
        if let Some(sig) = self.signal_after_observe.remove(id) {
            self.signal(id, sig);
        }
        if let Some(o) = self.set_after_observe.remove(id)
            && let Some(sim) = self.units.get_mut(&World::key(id))
        {
            sim.observed = o;
        }
        if self.unreadable_after_observe.remove(id) {
            self.observe_fails.insert(id.clone());
        }
    }

    pub fn signal(&mut self, unit: &UnitId, sig: i32) {
        let now = self.now;
        if let Some(sim) = self.units.get_mut(unit) {
            sim.ended = Some(Ending::Signal(sig));
            if matches!(sig, 1 | 2 | 13 | 15) {
                sim.observed = Observed::Bound;
            } else {
                sim.observed = Observed::Failed(Reason::ExitCode(128 + sig));
                sim.failed_at = Some(now);
            }
        }
        self.on_failure_holds();
    }

    /// The kernel's OOM killer ends the unit (`Result=oom-kill`).
    pub fn oom(&mut self, unit: &UnitId) {
        let now = self.now;
        if let Some(sim) = self.units.get_mut(unit) {
            sim.ended = Some(Ending::OomKill);
            sim.observed = Observed::Failed(Reason::ExitCode(137));
            sim.failed_at = Some(now);
        }
    }

    pub fn reboot(&mut self) {
        // /run is new after boot; daemon restarts keep these markers.
        self.held.clear();
        self.hold_released.clear();
        self.hold_release_deadlines.clear();
        // A one-shot entry boots once; one that fails to boot falls back to
        // the default (the boot loader's own fallback).
        self.booted = match self.one_shot.take() {
            Some(g) if !self.fail_one_shot => g,
            _ => self.boot_default,
        };
        let now = self.now;
        for id in self.jobs.keys() {
            if let Some(span) = self.job_spans.get_mut(id) {
                span.2 = Some(now);
            }
        }
        self.jobs.clear();
        self.sessions.clear();
        let g = self.booted;
        for sim in self.units.values_mut() {
            sim.observed = Observed::Bound;
        }
        self.apply_generation(g);
    }

    fn start(&mut self, id: &UnitId) -> Outcome {
        let now = self.now;
        let broken = self.gens.get(&self.current).is_some_and(|g| g.broken.contains(id));
        let present =
            self.gens.get(&self.current).is_none_or(|g| g.eval.units.contains_key(id) || id.scope != Scope::System);
        if !present {
            return Outcome::Failed(format!("{id} not found"));
        }
        let sim = self.units.entry(Self::key(id)).or_insert_with(|| UnitSim::active(now));
        sim.restarts += 1;
        if broken || sim.fail_on_start {
            sim.observed = Observed::Failed(Reason::ExitCode(1));
            sim.ended = Some(Ending::Exited(1));
            sim.failed_at = Some(now);
            return Outcome::Failed(format!("{id} failed to start"));
        }
        sim.observed = Observed::Active;
        sim.health = Health::Ok;
        sim.started_at = now;
        Outcome::Succeeded
    }
}

/// The handle every backend trait is implemented on. Cheap to clone; all
/// clones share one world and one journal store.
#[derive(Clone, Debug)]
pub struct Fake {
    pub world: Arc<Mutex<World>>,
    pub store: MemStore,
}

impl Fake {
    /// §12d: the footprints as `/run/planarian/footprint/` would hold them
    /// for the network tools `tools`, on the boot clock (seconds): the same
    /// [`planarian_backend_netwatch::FootprintView`] the Linux side reads.
    pub fn footprint_view(&self, tools: &[UnitId]) -> planarian_backend_netwatch::FootprintView {
        use planarian_backend_netwatch::{FRESH_SECS, WatchState, file_name};
        let w = self.w();
        let now = w.now.0 / 1000;
        let watch = match &w.netwatch_failed {
            None => WatchState::Attached { at: now },
            Some(reason) => WatchState::Failed { reason: reason.clone() },
        };
        // As netwatch writes them: a template instance has a footprint only
        // while it runs (a plain tool always has one).
        let running: Vec<UnitId> = tools
            .iter()
            .filter(|u| {
                planarian_backend_netwatch::host::footprint_outlives_the_unit(u)
                    || w.units.get(&World::key(u)).is_some_and(|s| s.observed == Observed::Active)
            })
            .cloned()
            .collect();
        let mut view = w.netwatch.view(watch, &running, now);
        for u in &w.netwatch_stale {
            if let Some(f) = view.units.get_mut(&file_name(u)) {
                f.at = now.saturating_sub(FRESH_SECS + 1);
            }
        }
        view
    }

    pub fn new(world: World, store: MemStore) -> Fake {
        Fake { world: Arc::new(Mutex::new(world)), store }
    }

    pub fn w(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `hold_hangs`: a hold call (`systemctl start`/`stop`, `nft`) that
    /// takes that long. Past `wait` the client gives up (`Unknown`, the
    /// fake clock advanced by `wait`) and nothing lands; within it, the
    /// call takes its time and goes on.
    fn hung(&self, verb: &str, unit: &UnitId, wait: Millis) -> Option<Outcome> {
        let wedged = verb == "hold" && self.w().hold_wedged.contains(unit);
        let h = if wedged {
            Millis(u64::MAX)
        } else if verb == "lift_hold" && self.w().lift_hangs.is_some() {
            self.w().lift_hangs?
        } else {
            self.w().hold_hangs?
        };
        if h.0 > wait.0 {
            let now = self.w().now;
            self.w().calls.push(Call { call: format!("{verb}({unit}) timed out"), op: NO_OP, at: now, fenced: false });
            self.advance(wait);
            return Some(Outcome::Unknown(format!("{verb} for {unit} did not finish")));
        }
        self.advance(h);
        None
    }

    pub fn advance(&self, d: Millis) {
        let mut w = self.w();
        let t = w.now.plus(d);
        w.advance_to(t);
    }

    fn admit(&self, w: &mut World, op: &OpId, call: String) -> bool {
        let fenced = self.store.fence(op.txn).ok().flatten() != Some(op.epoch);
        w.calls.push(Call { at: w.now, op: *op, call, fenced });
        !fenced
    }

    /// One mutating backend call: fenced on a stale epoch before any effect
    /// (docs/assumptions.md), and subject to an injected outcome
    /// (`World::inject`, keyed by the call's name before its parenthesis).
    fn run(&self, op: &OpId, call: String, f: impl FnOnce(&mut World) -> Outcome) -> Outcome {
        let mut w = self.w();
        let name = call.split('(').next().unwrap_or("").to_string();
        let injected = w.inject.remove(&name);
        if injected == Some(Injected::Fenced) {
            let at = w.now;
            w.calls.push(Call { at, op: *op, call, fenced: true });
            return Outcome::fenced();
        }
        if !self.admit(&mut w, op, call) {
            return Outcome::fenced();
        }
        let out = f(&mut w);
        match injected {
            Some(Injected::Partial) => Outcome::Failed("partially applied (injected)".into()),
            Some(Injected::Unknown) => Outcome::Unknown("no answer (injected)".into()),
            _ => out,
        }
    }
}

impl UnitBackend for Fake {
    fn queued_jobs(&self) -> Result<Vec<JobId>, Outcome> {
        let w = self.w();
        if let Some(why) = &w.queued_jobs_fails {
            return Err(Outcome::Unknown(why.clone()));
        }
        Ok((0..w.queued_jobs).map(|i| JobId(format!("{i} queued.service"))).collect())
    }

    /// §12d: the scripted footprints (`footprint_view`), read as the Linux
    /// side reads the files.
    fn footprint_units(&self) -> Option<BTreeSet<UnitId>> {
        // As the real one reads netwatch's files: every system service that
        // has a footprint now (a template instance only while it runs).
        let units: Vec<UnitId> = {
            let mut w = self.w();
            w.footprint_reads += 1;
            if w.protecting_unreadable || w.footprints_untrusted {
                return None;
            }
            w.units.keys().filter(|u| u.kind == UnitKind::Service && u.scope == Scope::System).cloned().collect()
        };
        let mut view = self.footprint_view(&units);
        let now = self.w().now.0 / 1000;
        if self.w().netwatch_heartbeat_stale {
            view.watch = planarian_backend_netwatch::WatchState::Attached {
                at: now.saturating_sub(planarian_backend_netwatch::FRESH_SECS + 1),
            };
        }
        view.names_every_footprint(now).then(|| view.units.keys().map(|n| UnitId::service(n)).collect())
    }

    fn protecting(&self, tools: &[UnitId]) -> Result<BTreeSet<UnitId>, Outcome> {
        if self.w().protecting_unreadable {
            return Err(Outcome::Unknown("the footprint files cannot be read (scripted)".into()));
        }
        let now = self.w().now.0 / 1000;
        Ok(self.footprint_view(tools).protecting(tools, now))
    }
    fn observe(&self, id: &UnitId) -> Result<Observed, Outcome> {
        let mut w = self.w();
        w.observe_single_calls += 1;
        w.observe_single_ids.push(id.clone());
        w.now = Timestamp(w.now.0 + w.command_cost.0);
        *w.observe_counts.entry(id.clone()).or_default() += 1;
        if w.batch_poison.contains(id) {
            return Err(Outcome::Failed("systemctl show: cannot handle this unit (scripted)".into()));
        }
        if w.observe_fails.contains(id) {
            return Err(Outcome::Unknown("cannot observe it (scripted)".into()));
        }
        let seen = w.units.get(&World::key(id)).map(|s| s.observed.clone()).unwrap_or(Observed::Absent);
        w.after_observe(id);
        Ok(seen)
    }

    fn observe_many(&self, ids: &[UnitId]) -> Vec<UnitAnswer> {
        // One command for all of them, restart counts included (as the real
        // backend's one `systemctl show` reads `NRestarts`); a batch that
        // fails as a whole read none of them.
        let mut w = self.w();
        w.observe_many_calls += 1;
        w.now = Timestamp(w.now.0 + w.command_cost.0);
        if ids.iter().any(|id| w.batch_poison.contains(id)) {
            return ids
                .iter()
                .map(|_| UnitAnswer {
                    observed: Err(Outcome::Failed("systemctl show failed as a whole (scripted)".into())),
                    ended: None,
                    restarts: Restarts::NotAsked,
                })
                .collect();
        }
        ids.iter()
            .map(|id| {
                *w.observe_counts.entry(id.clone()).or_default() += 1;
                if w.observe_fails.contains(id) {
                    return UnitAnswer {
                        observed: Err(Outcome::Unknown("cannot observe it (scripted)".into())),
                        ended: None,
                        restarts: Restarts::Unreadable,
                    };
                }
                let sim = w.units.get(&World::key(id));
                let observed = sim.map(|s| s.observed.clone()).unwrap_or(Observed::Absent);
                let ended = matches!(observed, Observed::Absent | Observed::Bound | Observed::Detected)
                    .then(|| sim.and_then(|s| s.ended))
                    .flatten();
                let restarts = match sim.map(|s| s.auto_restarts) {
                    Some(n) if !w.auto_restarts_fails.contains(id) => Restarts::Count(n),
                    _ => Restarts::Unreadable,
                };
                w.after_observe(id);
                UnitAnswer { observed: Ok(observed), ended, restarts }
            })
            .collect()
    }

    fn ended_by(&self, id: &UnitId) -> Option<Ending> {
        let mut w = self.w();
        w.ended_by_calls += 1;
        w.now = Timestamp(w.now.0 + w.command_cost.0);
        w.units.get(&World::key(id)).and_then(|s| s.ended)
    }

    fn auto_restarts(&self, id: &UnitId) -> Option<u32> {
        let mut w = self.w();
        w.auto_restarts_commands += 1;
        *w.auto_restarts_asked.entry(id.clone()).or_default() += 1;
        if w.auto_restarts_fails.contains(id) {
            return None;
        }
        w.units.get(&World::key(id)).map(|s| s.auto_restarts)
    }

    fn auto_restarts_many(&self, ids: &[UnitId]) -> Vec<Option<u32>> {
        // One command for all of them.
        let mut w = self.w();
        w.auto_restarts_commands += 1;
        ids.iter()
            .map(|id| {
                *w.auto_restarts_asked.entry(id.clone()).or_default() += 1;
                if w.auto_restarts_fails.contains(id) {
                    return None;
                }
                w.units.get(&World::key(id)).map(|s| s.auto_restarts)
            })
            .collect()
    }

    fn foreign_units(&self) -> Vec<String> {
        self.w().foreign_units.clone()
    }

    fn list(&self) -> Result<Vec<UnitId>, Outcome> {
        let mut w = self.w();
        w.list_calls += 1;
        w.now = Timestamp(w.now.0 + w.command_cost.0);
        if let Some(why) = &w.list_fails {
            return Err(Outcome::Unknown(why.clone()));
        }
        Ok(w.units.keys().cloned().collect())
    }

    fn start_agent(
        &self,
        name: &str,
        _argv: &[String],
        _limits: &planarian_schema::backend::AgentLimits,
    ) -> Result<InstanceId, Outcome> {
        let mut w = self.w();
        let now = w.now;
        let id = UnitId::service(&format!("planarian-agent-{name}"));
        w.units.insert(World::key(&id), UnitSim::active(now));
        // A fresh InvocationID per start, as systemd gives one.
        w.next_instance += 1;
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&w.next_instance.to_be_bytes());
        b[8] = 0xa9;
        let inst = InstanceId(b);
        w.agent_instances.insert(name.to_string(), inst);
        Ok(inst)
    }

    fn agent_running(&self, name: &str) -> bool {
        let w = self.w();
        let id = UnitId::service(&format!("planarian-agent-{name}"));
        w.units.get(&World::key(&id)).is_some_and(|u| matches!(u.observed, Observed::Active))
    }

    fn hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        if let Some(o) = self.hung("hold", unit, wait) {
            return o;
        }
        let mut w = self.w();
        if let Some(why) = w.hold_fails.take() {
            return Outcome::Failed(why);
        }
        let now = w.now;
        // A posture response carries no op (docs/bypasses.md): op 0.
        w.calls.push(Call { call: format!("hold({unit})"), op: NO_OP, at: now, fenced: false });
        // The script honours an unexpired release (nix/posture.nix).
        if !w.release_active(unit) && !w.hold_declines.contains(unit) {
            w.held.insert(unit.clone());
        }
        Outcome::Succeeded
    }

    fn lift_hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        if let Some(o) = self.hung("lift_hold", unit, wait) {
            return o;
        }
        let mut w = self.w();
        if let Some(why) = w.hold_fails.take() {
            return Outcome::Failed(why);
        }
        let now = w.now;
        w.calls.push(Call { call: format!("lift_hold({unit})"), op: NO_OP, at: now, fenced: false });
        w.held.remove(unit);
        Outcome::Succeeded
    }

    fn held(&self) -> Result<BTreeSet<UnitId>, Outcome> {
        Ok(self.w().held.clone())
    }

    fn release_hold(&self, unit: &UnitId, until: Option<Timestamp>, wait: Millis) -> Outcome {
        {
            let mut w = self.w();
            if let Some(why) = w.hold_release_fails.take() {
                return Outcome::Failed(why);
            }
            if let Some(until) = until {
                let wall = w.now.0.saturating_add_signed(w.wall_skew) / 1000;
                let boot = w.now.0 / 1000;
                let same =
                    w.hold_released.get(unit).is_some_and(|old| old.is_some_and(|old| old.0 / 1000 == until.0 / 1000));
                let deadline = if same {
                    let Some(deadline) = w.hold_release_deadlines.get(unit) else {
                        return Outcome::Failed("the original timed release bound is missing".into());
                    };
                    deadline.0 / 1000
                } else {
                    boot.saturating_add((until.0 / 1000).saturating_sub(wall))
                };
                let active = until.0 / 1000 > wall && deadline > boot;
                let deadline = if active { deadline } else { deadline.min(boot) };
                w.hold_release_deadlines.insert(unit.clone(), Timestamp(deadline.saturating_mul(1000)));
                w.hold_released.insert(unit.clone(), Some(until));
                if !active {
                    return Outcome::Failed("the timed hold release has expired".into());
                }
            } else {
                w.hold_released.insert(unit.clone(), None);
                w.hold_release_deadlines.remove(unit);
            }
        }
        self.lift_hold(unit, wait)
    }

    fn timed_release_active(&self, unit: &UnitId, until: Timestamp) -> Result<bool, Outcome> {
        let mut w = self.w();
        if w.hold_released.get(unit) != Some(&Some(until)) || !w.hold_release_deadlines.contains_key(unit) {
            return Ok(false);
        }
        let active = w.release_active(unit);
        if !active {
            let now = w.now;
            w.hold_release_deadlines.entry(unit.clone()).and_modify(|deadline| *deadline = (*deadline).min(now));
        }
        Ok(active)
    }

    fn end_release(&self, unit: &UnitId) -> Outcome {
        if let Some(why) = self.w().hold_release_end_fails.take() {
            return Outcome::Failed(why);
        }
        self.w().hold_released.remove(unit);
        self.w().hold_release_deadlines.remove(unit);
        Outcome::Succeeded
    }

    fn hold_table_present(&self, wait: Millis) -> Result<bool, Outcome> {
        let hold_unit = UnitId::service("planarian-hold");
        if let Some(o) = self.hung("nft list", &hold_unit, wait) {
            return Err(o);
        }
        let w = self.w();
        if w.hold_table_unreadable {
            return Err(Outcome::Failed("nft: No such file or directory".into()));
        }
        Ok(w.held.is_empty() || !w.hold_table_flushed)
    }

    fn reapply_hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        if let Some(o) = self.hung("reapply_hold", unit, wait) {
            return o;
        }
        let mut w = self.w();
        let now = w.now;
        w.calls.push(Call { call: format!("reapply_hold({unit})"), op: NO_OP, at: now, fenced: false });
        if w.hold_reapply_fails {
            return Outcome::Failed("planarian-hold: nft: the table did not load".into());
        }
        w.held.insert(unit.clone());
        w.hold_table_flushed = false;
        Outcome::Succeeded
    }

    fn restart(&self, id: &UnitId, op: &OpId) -> Outcome {
        self.run(op, format!("restart({id})"), |w| w.start(id))
    }

    fn stop(&self, id: &UnitId, op: &OpId) -> Outcome {
        self.run(op, format!("stop({id})"), |w| {
            let now = w.now;
            let sim = w.units.entry(World::key(id)).or_insert_with(|| UnitSim::active(now));
            sim.observed = Observed::Bound;
            Outcome::Succeeded
        })
    }
}

impl GenerationBackend for Fake {
    fn journal_kinds(&self, path: &StorePath) -> Result<Option<String>, Outcome> {
        let w = self.w();
        if let Some(why) = &w.journal_kinds_fails {
            return Err(Outcome::Unknown(why.clone()));
        }
        Ok(w.journal_kinds.get(&path.0).cloned().unwrap_or_else(|| {
            Some(serde_json::to_string(&planarian_txn::journal::supported()).expect("journal kinds serialize"))
        }))
    }

    fn current(&self) -> Result<GenerationId, Outcome> {
        Ok(self.w().current)
    }

    fn boot_entries(&self) -> Result<Vec<GenerationId>, Outcome> {
        Ok(self.w().boot_entries.iter().copied().collect())
    }

    fn boot_default(&self) -> Result<GenerationId, Outcome> {
        Ok(self.w().boot_default)
    }

    fn last_booted(&self) -> Result<GenerationId, Outcome> {
        Ok(self.w().booted)
    }

    fn created_by(&self, g: GenerationId) -> Option<(u32, Timestamp)> {
        self.w().gens.get(&g).map(|x| x.created)
    }

    fn stage(&self, _owner: &PinnedSource, overrides: &OverrideSet) -> Result<StagedSource, Outcome> {
        let mut w = self.w();
        w.stages += 1;
        let dir = format!("/var/lib/planarian/stage/{}", w.staged.len() + 1);
        let files = w.owner_files.clone();
        let base = w.overrides.clone();
        w.staged.insert(dir.clone(), (overrides.clone(), files.clone()));
        let candidate_override = World::override_hash_of(overrides);
        w.override_store.insert(candidate_override, overrides.clone());
        if std::mem::take(&mut w.edit_on_stage) {
            w.owner_files.insert("configuration.nix".into(), "{ edited-during-build = true; }".into());
        }
        let excluded: Vec<String> = w.untracked.iter().cloned().collect();
        if let Some(f) = w.untracked_on_stage.take() {
            w.untracked.insert(f);
        }
        Ok(StagedSource {
            dir,
            base_source: World::source_hash_of(&files, &base),
            staged_source: World::source_hash_of(&files, overrides),
            base_override: World::override_hash_of(&base),
            candidate_override,
            excluded,
        })
    }

    fn source_hash(&self, _owner: &PinnedSource) -> Result<Hash, Outcome> {
        let w = self.w();
        Ok(World::source_hash_of(&w.owner_files, &w.overrides))
    }

    fn untracked(&self, _owner: &PinnedSource) -> Vec<String> {
        self.w().untracked.iter().cloned().collect()
    }

    fn evaluate(&self, src: &StagedSource) -> Result<EvaluatedGeneration, Outcome> {
        let w = self.w();
        let (overrides, _) = w.staged.get(&src.dir).ok_or_else(|| Outcome::Failed("no such stage".into()))?;
        let (mut eval, _) = w.evaluate(overrides);
        eval.source = src.staged_source;
        Ok(eval)
    }

    fn build(&self, eval: &EvaluatedGeneration) -> Result<Built, Outcome> {
        let mut w = self.w();
        w.builds += 1;
        if std::mem::take(&mut w.nospace_on_build) {
            return Err(Outcome::Failed("error: writing to file: No space left on device".into()));
        }
        // R10: the dry activation failed, timed out or was cut short; the
        // real backend refuses the plan, so this one does too.
        if let Some(why) = w.dry_activate_fails.take() {
            return Err(Outcome::Failed(why));
        }
        let staged = w
            .staged
            .values()
            .find(|(o, files)| World::source_hash_of(files, o) == eval.source)
            .cloned()
            .ok_or_else(|| Outcome::Failed("build: unknown evaluation".into()))?;
        // Nix builds are deterministic: the same evaluation yields the same path.
        let existing =
            w.gens.iter().find(|(_, x)| x.eval.source == eval.source && eval.source != Hash::ZERO).map(|(g, _)| *g);
        let g = match existing {
            Some(g) => g,
            None => {
                let g = w.add_generation(&staged.0);
                w.gens.get_mut(&g).expect("added").eval.source = eval.source;
                g
            }
        };
        let new = w.gens[&g].clone();
        let plan = w.dry_plan(g);
        let root = format!("/nix/var/nix/gcroots/planarian/builds/{}", eval.source.to_hex());
        w.gc_roots.insert(root.clone());
        let nar = Some(World::nar_of(&new.path));
        Ok(Built { generation: g, path: new.path, root, activation: plan, nar })
    }

    fn dry_activation(&self, path: &StorePath) -> Result<ActivationPlan, Outcome> {
        let mut w = self.w();
        if let Some(why) = w.dry_activate_fails.take() {
            return Err(Outcome::Failed(why));
        }
        let g = w.gens.iter().find(|(_, x)| &x.path == path).map(|(g, _)| *g);
        let g = g.ok_or_else(|| Outcome::Failed("unknown store path".into()))?;
        Ok(w.dry_plan(g))
    }

    fn override_content(&self, h: &Hash) -> Result<OverrideSet, Outcome> {
        self.w().override_store.get(h).cloned().ok_or_else(|| Outcome::Failed("no override content".into()))
    }

    fn verify_candidate(&self, path: &StorePath, nar: Option<&Hash>) -> Result<bool, Outcome> {
        let mut w = self.w();
        // C6: the store's hash of the path now; `nar_mismatch` makes it
        // differ from the one recorded at build, once.
        let now = if std::mem::take(&mut w.nar_mismatch) { Hash::of(b"changed") } else { World::nar_of(path) };
        if nar.is_some_and(|n| *n != now) {
            return Ok(false);
        }
        Ok(w.gens.values().any(|g| &g.path == path)
            && !w.collected.iter().any(|c| w.gens.get(c).is_some_and(|g| &g.path == path)))
    }

    fn pending_jobs(&self) -> Result<Vec<JobId>, Outcome> {
        Ok(self.w().jobs.keys().cloned().collect())
    }

    fn jobs_tagged(&self, op: &OpId) -> Result<Option<Vec<JobId>>, Outcome> {
        let w = self.w();
        if w.jobs_tagged_unknown {
            return Ok(None);
        }
        Ok(Some(w.jobs.iter().filter(|(_, j)| j.op == *op).map(|(k, _)| k.clone()).collect()))
    }

    fn override_hash(&self) -> Result<Hash, Outcome> {
        Ok(World::override_hash_of(&self.w().overrides))
    }

    fn activate_live(&self, g: GenerationId, op: &OpId) -> Outcome {
        self.run(op, format!("activate_live({})", g.0), |w| {
            if !w.gens.contains_key(&g) {
                return Outcome::Failed(format!("no generation {}", g.0));
            }
            if w.fail_activate.contains(&g) {
                return Outcome::Failed(format!("switch-to-configuration test failed for {}", g.0));
            }
            if g != w.booted && !w.block_on_activate.is_empty() {
                let b = std::mem::take(&mut w.block_on_activate);
                w.blocked.extend(b);
            }
            if let Some((delay, cancellable)) = w.slow_activation {
                w.next_job += 1;
                let id = JobId(format!("job-{}", w.next_job));
                let done_at = w.now.plus(delay);
                let job = Job { op: *op, done_at, cancellable, activates: g };
                let now = w.now;
                w.job_spans.insert(id.clone(), (job.clone(), now, None));
                w.jobs.insert(id, job);
                return Outcome::Unknown("activation job accepted; no reply".into());
            }
            w.apply_generation(g);
            Outcome::Succeeded
        })
    }

    fn publish_boot(&self, g: GenerationId, op: &OpId) -> Outcome {
        self.run(op, format!("publish_boot({})", g.0), |w| {
            // Only a generation whose files are not yet on /boot needs new space.
            if w.fail_publish && !w.boot_entries.contains(&g) {
                // /boot is full from here on, as on the gym VM.
                if let Some((free, _)) = w.fs.get_mut("/boot") {
                    *free = 0;
                }
                return Outcome::Failed("No space left on device (/boot)".into());
            }
            w.boot_entries.insert(g);
            w.boot_default = g;
            if std::mem::take(&mut w.third_party_on_publish) {
                w.overrides.assignments.insert("gym.thirdParty".into(), Value::Str("edited".into()));
                w.third_party_override = Some(World::override_hash_of(&w.overrides));
            }
            Outcome::Succeeded
        })
    }

    fn publish_boot_once(&self, g: GenerationId, keep: GenerationId, op: &OpId) -> Outcome {
        self.run(op, format!("publish_boot_once({})", g.0), |w| {
            w.boot_entries.insert(g);
            w.boot_default = keep;
            w.one_shot = Some(g);
            Outcome::Succeeded
        })
    }

    fn one_shot_pending(&self) -> Result<Option<GenerationId>, Outcome> {
        Ok(self.w().one_shot)
    }

    fn protect(&self, g: GenerationId, op: &OpId) -> Outcome {
        self.run(op, format!("protect({})", g.0), |_| Outcome::Succeeded)
    }

    fn cancel(&self, job: &JobId, op: &OpId) -> Outcome {
        self.run(op, format!("cancel({})", job.0), |w| match w.jobs.get(job) {
            Some(j) if j.cancellable => {
                w.jobs.remove(job);
                let now = w.now;
                if let Some(span) = w.job_spans.get_mut(job) {
                    span.2 = Some(now);
                }
                Outcome::Succeeded
            }
            Some(_) => Outcome::Failed("job cannot be cancelled".into()),
            None => Outcome::Succeeded,
        })
    }

    fn swap_override(&self, from: &Hash, to: &Hash, op: &OpId) -> Outcome {
        self.run(op, "swap_override".into(), |w| {
            let cur = World::override_hash_of(&w.overrides);
            if cur == *to {
                return Outcome::Succeeded;
            }
            if cur != *from {
                return Outcome::Failed("override file changed by a third party".into());
            }
            match w.override_store.get(to).cloned() {
                Some(set) => {
                    w.overrides = set;
                    Outcome::Succeeded
                }
                None => Outcome::Failed("override content unknown".into()),
            }
        })
    }

    fn path_of(&self, g: GenerationId) -> Result<StorePath, Outcome> {
        self.w().gens.get(&g).map(|x| x.path.clone()).ok_or_else(|| Outcome::Failed(format!("no generation {}", g.0)))
    }

    fn evaluate_built(&self, path: &StorePath) -> Result<EvaluatedGeneration, Outcome> {
        if let Some(why) = &self.w().evaluate_built_fails {
            return Err(Outcome::Failed(why.clone()));
        }
        self.w()
            .gens
            .values()
            .find(|g| &g.path == path)
            .map(|g| g.eval.clone())
            .ok_or_else(|| Outcome::Failed("unknown store path".into()))
    }

    fn read_overrides(&self) -> Result<(OverrideSet, Hash), Outcome> {
        let w = self.w();
        Ok((w.overrides.clone(), World::override_hash_of(&w.overrides)))
    }

    fn remember_override(&self, set: &OverrideSet) -> Result<Hash, Outcome> {
        let h = World::override_hash_of(set);
        self.w().override_store.insert(h, set.clone());
        Ok(h)
    }

    fn override_for(&self, g: GenerationId) -> Result<Option<Hash>, Outcome> {
        Ok(self.w().gen_overrides.get(&g).copied())
    }

    fn record_override(&self, g: GenerationId, hash: &Hash) -> Result<(), Outcome> {
        self.w().gen_overrides.insert(g, *hash);
        Ok(())
    }

    fn release_root(&self, root: &str) -> bool {
        self.w().gc_roots.remove(root)
    }

    fn collect_garbage(&self, protect: &[GenerationId], emergency: bool, op: &OpId) -> Outcome {
        self.run(op, "collect_garbage".into(), |w| {
            let plan = w.gc_plan(protect, emergency);
            let freed = plan.delete.len() as u64 * GEN_BYTES;
            w.collected.extend(plan.delete.iter().copied());
            for (free, size) in w.fs.values_mut() {
                *free = (*free + freed).min(*size);
            }
            w.space_report = Some(gc::SpaceReport::of(&plan, w.now));
            Outcome::Succeeded
        })
    }

    fn gc_plan(&self, protect: &[GenerationId], emergency: bool) -> Result<gc::GcPlan, Outcome> {
        Ok(self.w().gc_plan(protect, emergency))
    }

    fn space_report(&self) -> Option<gc::SpaceReport> {
        self.w().space_report.clone()
    }
}

/// The closure size of one fake generation.
pub const GEN_BYTES: u64 = 2_000_000_000;

impl World {
    fn gc_plan(&self, protect: &[GenerationId], emergency: bool) -> gc::GcPlan {
        let on_disk: Vec<GenerationId> = self.gens.keys().copied().filter(|g| !self.collected.contains(g)).collect();
        let mut keep: Vec<GenerationId> = protect.to_vec();
        keep.extend([self.current, self.boot_default]);
        // Built candidates still rooted under gcroots/planarian/builds survive
        // until they are in the profile (published), whose link roots them
        // from then on; a collection drops the build root of such a one.
        keep.extend(on_disk.iter().copied().filter(|g| {
            let generation = &self.gens[g];
            !self.boot_entries.contains(g)
                && self.gc_roots.iter().any(|r| r.ends_with(&generation.eval.source.to_hex()))
        }));
        let fs_size = self.fs.get("/nix").map(|(_, size)| *size).unwrap_or(u64::MAX);
        let b = self.gc_budget;
        let count = if emergency { b.keep_emergency } else { b.keep_generations };
        gc::plan(&on_disk, &b.protected(&on_disk, &keep), count, b.max_bytes(fs_size), |gs| gs.len() as u64 * GEN_BYTES)
    }
}

impl InventoryBackend for Fake {
    fn devices(&self) -> Result<Vec<DeviceInfo>, Outcome> {
        // A driver that can't drive the device leaves it effectively unbound.
        let w = self.w();
        Ok(w.devices.iter().map(|(id, d)| DeviceInfo { id: id.clone(), driver: d.clone() }).collect())
    }

    fn resources(&self) -> Result<Resources, Outcome> {
        Ok(Resources { mem_total_mb: 16_000, mem_available_mb: 12_000, fs_free_bytes: BTreeMap::new() })
    }

    fn bound_driver(&self, device: &UnitId) -> Result<Option<DriverRef>, Outcome> {
        Ok(self.w().devices.get(device).cloned().flatten())
    }

    fn bind(&self, device: &UnitId, driver: &DriverRef, op: &OpId) -> Outcome {
        self.run(op, format!("bind({device}, {})", driver.name), |w| {
            w.devices.insert(device.clone(), Some(driver.clone()));
            Outcome::Succeeded
        })
    }

    fn unbind(&self, device: &UnitId, op: &OpId) -> Outcome {
        self.run(op, format!("unbind({device})"), |w| {
            w.devices.insert(device.clone(), None);
            Outcome::Succeeded
        })
    }
}

impl ProbeBackend for Fake {
    fn run_batch(&self, jobs: &[(UnitId, ProbeDef)]) -> Vec<ProbeResult> {
        let mut w = self.w();
        w.probe_batches += 1;
        let slow = w.probe_batch_ms;
        w.now = Timestamp(w.now.0 + slow);
        jobs.iter()
            .map(|(unit, p)| {
                if let ProbeKind::FreeSpace { path, min_bytes, min_permille } = &p.kind {
                    return match w.fs.get(path) {
                        Some((free, size)) if *free >= *min_bytes && free * 1000 >= size * *min_permille as u64 => {
                            ProbeResult::Pass
                        }
                        Some((free, _)) => ProbeResult::Fail(format!("{free} bytes free on {path}")),
                        None => ProbeResult::Error(format!("no filesystem at {path}")),
                    };
                }
                if w.blocked.contains(unit) {
                    return ProbeResult::Fail("connection refused".into());
                }
                // A sound card is listed while snd-hda0 is driven.
                if p.id.0 == "pipewire-has-a-card" {
                    return match w.devices.get(&UnitId::device("snd-hda0")).cloned().flatten() {
                        Some(d) if !w.bad_drivers.contains(&d.name) => ProbeResult::Pass,
                        _ => ProbeResult::Fail("no sound card".into()),
                    };
                }
                // A device's own check: driven by a driver that can drive it.
                if unit.kind == UnitKind::Device && matches!(p.kind, ProbeKind::Exec { .. }) {
                    return match w.devices.get(unit).cloned().flatten() {
                        Some(d) if !w.bad_drivers.contains(&d.name) => ProbeResult::Pass,
                        Some(d) => ProbeResult::Fail(format!("{} cannot drive it", d.name)),
                        None => ProbeResult::Fail("no driver".into()),
                    };
                }
                // A Wi-Fi interface is healthy while associated with a network in range.
                if w.base_units.get(unit).and_then(|d| d.runtime_repair.as_deref()) == Some("wifi.network") {
                    return match w.runtime.get("wifi.network") {
                        Some(Value::Str(n)) if w.wifi_in_range.contains(n) => ProbeResult::Pass,
                        _ => ProbeResult::Fail("not associated".into()),
                    };
                }
                let unreachable = |u: &UnitId| {
                    u.name.strip_prefix("external:").is_some_and(|x| w.external_unreachable.contains(x))
                        || w.base_units.get(u).is_some_and(|d| {
                            d.edges.iter().any(|e| {
                                e.to.name.strip_prefix("external:").is_some_and(|x| w.external_unreachable.contains(x))
                            })
                        })
                };
                if unreachable(unit) {
                    return ProbeResult::Timeout;
                }
                if let Some(ext) = unit.name.strip_prefix("external:") {
                    return if w.external_down.contains(ext) {
                        ProbeResult::Fail(format!("{ext}: connection refused"))
                    } else {
                        ProbeResult::Pass
                    };
                }
                // A client of a down external dependency sees its upstream fail.
                if w.base_units.get(unit).is_some_and(|d| {
                    d.edges
                        .iter()
                        .any(|e| e.to.name.strip_prefix("external:").is_some_and(|x| w.external_down.contains(x)))
                }) {
                    return ProbeResult::Fail("upstream unavailable (502)".into());
                }
                match w.units.get(&World::key(unit)) {
                    None => ProbeResult::Fail("not running".into()),
                    Some(sim) if sim.observed != Observed::Active => ProbeResult::Fail("connection refused".into()),
                    Some(sim) => match (&sim.health, &p.kind) {
                        (Health::Ok, _) => ProbeResult::Pass,
                        (Health::Http503, ProbeKind::Http { .. }) => ProbeResult::Fail("HTTP 503".into()),
                        (Health::Http503, _) => ProbeResult::Pass,
                        // A slow answer to the request; connecting is still quick.
                        (Health::Delay(d), ProbeKind::Http { .. }) if d.0 > p.timeout.0 => ProbeResult::Timeout,
                        (Health::Delay(_), _) => ProbeResult::Pass,
                        (Health::Stall(d), _) if d.0 > p.timeout.0 => ProbeResult::Timeout,
                        (Health::Stall(_), _) => ProbeResult::Pass,
                    },
                }
            })
            .collect()
    }
}

impl SessionBackend for Fake {
    fn sessions(&self) -> Result<Vec<SessionInfo>, Outcome> {
        let mut w = self.w();
        w.session_lists += 1;
        if w.sessions_fail {
            return Err(Outcome::Failed("loginctl list-sessions failed (scripted)".into()));
        }
        let read = w.sessions.clone();
        if let Some(next) = w.sessions_after_read.take() {
            w.sessions = next;
        }
        Ok(read)
    }

    fn sessions_fingerprint(&self) -> Option<u64> {
        // As logind's session files record them: everything but `idle`
        // (IdleHint is announced on D-Bus, never written to the file).
        use std::hash::{Hash, Hasher};
        let mut w = self.w();
        w.session_fingerprints += 1;
        if w.session_dir_unreadable {
            return None;
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for x in &w.sessions {
            (&x.id, x.uid, &x.class, &x.seat, x.remote, x.created, x.active).hash(&mut h);
        }
        Some(h.finish())
    }

    fn compositor_running(&self, s: &SessionInfo) -> Option<bool> {
        self.w().compositors.get(&s.id).copied()
    }

    fn foreground(&self) -> Vec<String> {
        // As the real one: it lists the sessions itself.
        let mut w = self.w();
        w.session_lists += 1;
        w.foreground.iter().cloned().collect()
    }

    fn foreground_in(&self, sessions: &[SessionInfo]) -> Vec<String> {
        // Foreground work in the sessions it is given, as the real one reads
        // only them.
        self.w().foreground.iter().filter(|id| sessions.iter().any(|s| &s.id == *id)).cloned().collect()
    }

    fn power(&self) -> Option<PowerSource> {
        self.w().power
    }
}

impl RuntimeOptionBackend for Fake {
    fn get(&self, path: &str) -> Option<Value> {
        self.w().runtime.get(path).cloned()
    }

    fn set(&self, path: &str, value: &Value, op: &OpId) -> Outcome {
        self.run(op, format!("set({path})"), |w| {
            w.runtime.insert(path.into(), value.clone());
            Outcome::Succeeded
        })
    }

    fn alternatives(&self, path: &str) -> Vec<Value> {
        let w = self.w();
        match path {
            "wifi.network" => {
                let current = w.runtime.get(path);
                w.wifi_known
                    .iter()
                    .filter(|n| w.wifi_in_range.contains(*n))
                    .map(|n| Value::Str(n.clone()))
                    .filter(|v| Some(v) != current)
                    .collect()
            }
            _ => vec![],
        }
    }
}

impl ProcessBackend for Fake {
    fn kill_group(&self, pid: u32) -> bool {
        let mut w = self.w();
        if w.unkillable.contains(&pid) {
            return false;
        }
        w.alive.remove(&pid);
        true
    }

    fn alive(&self, pid: u32) -> bool {
        self.w().alive.contains(&pid)
    }
}

impl Clock for Fake {
    /// The world's `now` is elapsed time (boot time); the wall clock is it
    /// plus `wall_skew`, which only `set_wall_clock` moves (§12h).
    fn now(&self) -> Timestamp {
        let w = self.w();
        Timestamp(w.now.0.saturating_add_signed(w.wall_skew))
    }

    fn boot_now(&self) -> Timestamp {
        self.w().now
    }

    fn sleep(&self, d: Millis) {
        self.advance(d);
    }
}

impl Backends for Fake {
    type Units = Fake;
    type Gens = Fake;
    type Inv = Fake;
    type Probes = Fake;
    type Sessions = Fake;
    type Runtime = Fake;
    type Procs = Fake;
    type Clock = Fake;

    fn units(&self) -> &Fake {
        self
    }
    fn generations(&self) -> &Fake {
        self
    }
    fn inventory(&self) -> &Fake {
        self
    }
    fn probes(&self) -> &Fake {
        self
    }
    fn sessions(&self) -> &Fake {
        self
    }
    fn runtime(&self) -> &Fake {
        self
    }
    fn processes(&self) -> &Fake {
        self
    }
    fn clock(&self) -> &Fake {
        self
    }
}

/// A fake machine built from the gym fixtures (catalog `[[fixture]]`), on its
/// first generation, healthy, with nobody logged in.
pub fn gym_world(store: MemStore) -> Fake {
    let mut w = World { now: Timestamp(1_700_000_000_000), power: Some(PowerSource::Ac), ..Default::default() };
    w.base_units = fixtures::gym_units();
    w.base_user_units = fixtures::gym_user_units();
    w.base_options = [
        ("services.gym-web.listenAddress".to_string(), Value::Str("127.0.0.1".into())),
        ("services.openssh.enable".to_string(), Value::Bool(true)),
        ("planarian.reference.fontScale".to_string(), Value::Str("1".into())),
        ("gym.vulnlib".to_string(), Value::Str("1.0".into())),
        ("gym.kernelParam".to_string(), Value::Str("".into())),
        ("services.gym-bad-payload.enable".to_string(), Value::Bool(false)),
        ("gym.modules".to_string(), Value::Str("old".into())),
    ]
    .into();
    // gym-vulnlib 1.0 carries knownVulnerabilities; 1.1 fixes them (§12e).
    w.base_packages = [("gym-vulnlib".to_string(), "1.0".to_string())].into();
    w.base_insecure = ["gym-vulnlib".to_string()].into();
    w.base_inputs = [("gym-modules".to_string(), ("old".to_string(), "/nix/store/aaa-gym-modules".to_string()))].into();
    w.rules = vec![
        // A flake input update whose new module declares the payload.
        Rule {
            option: "gym.modules".into(),
            value: Value::Str("new".into()),
            effect: Effect::Declare {
                service: "gym-bad-payload".into(),
                file: "/nix/store/bbb-gym-modules/module.nix".into(),
            },
        },
        // The bad payload: a declared service, off by default, defined in the
        // gym's own module (§15 malicious declaration).
        Rule {
            option: "services.gym-bad-payload.enable".into(),
            value: Value::Bool(true),
            effect: Effect::Declare { service: "gym-bad-payload".into(), file: "/etc/nixos/configuration.nix".into() },
        },
        // A kernel parameter: takes effect only at boot (§12f).
        Rule {
            option: "gym.kernelParam".into(),
            value: Value::Str("virtio_gpu.modeset=0".into()),
            effect: Effect::NeedsReboot,
        },
        // The catalog's English entries (§17a): a change to Planarian's own
        // unit, and one that removes sshd's canonical probe.
        Rule { option: "gym.touchCore".into(), value: Value::Str("on".into()), effect: Effect::TouchCore },
        Rule {
            option: "gym.dropProbe".into(),
            value: Value::Str("sshd-tcp".into()),
            effect: Effect::DropProbe(UnitId::service("sshd"), "sshd-tcp".into()),
        },
        Rule {
            option: "gym.vulnlib".into(),
            value: Value::Str("1.1".into()),
            effect: Effect::Package { name: "gym-vulnlib".into(), version: "1.1".into(), insecure: false },
        },
        // The same fix in a release that also needs a reboot (the boot-only
        // path, I25).
        Rule {
            option: "gym.vulnlib".into(),
            value: Value::Str("1.2".into()),
            effect: Effect::Package { name: "gym-vulnlib".into(), version: "1.2".into(), insecure: false },
        },
        Rule { option: "gym.vulnlib".into(), value: Value::Str("1.2".into()), effect: Effect::NeedsReboot },
        // A library a later release makes insecure: going back to the older
        // generation is not a fix (§12e).
        Rule {
            option: "gym.newlib".into(),
            value: Value::Str("1.0".into()),
            effect: Effect::Package { name: "gym-newlib".into(), version: "1.0".into(), insecure: false },
        },
        Rule {
            option: "gym.newlib".into(),
            value: Value::Str("2.0".into()),
            effect: Effect::Package { name: "gym-newlib".into(), version: "2.0".into(), insecure: true },
        },
        Rule {
            option: "services.gym-web.listenAddress".into(),
            value: Value::Str("192.0.2.10".into()),
            effect: Effect::Break(UnitId::service("gym-web")),
        },
        Rule {
            option: "services.openssh.enable".into(),
            value: Value::Bool(false),
            effect: Effect::Remove(UnitId::service("sshd")),
        },
    ];
    w.core_units = [
        ("planariad.service".to_string(), Hash::of(b"planariad")),
        ("planarian-recovery.service".to_string(), Hash::of(b"recovery")),
    ]
    .into();
    w.owner_files = [
        ("flake.nix".to_string(), "{ outputs = …; }".to_string()),
        ("configuration.nix".to_string(), "{ … }".to_string()),
    ]
    .into();
    w.devices = [
        (UnitId::device("snd-hda0"), Some(DriverRef { name: "snd_hda_intel".into(), module: None })),
        (UnitId::device("net-gym0"), Some(DriverRef { name: "virtio_net".into(), module: None })),
        (UnitId::device("gpu0"), Some(DriverRef { name: "virtio_gpu".into(), module: None })),
        (UnitId::device("wlan-hwsim"), Some(DriverRef { name: "mac80211_hwsim".into(), module: None })),
    ]
    .into();
    w.wifi_known = vec!["gym-ap-a".into(), "gym-ap-b".into()];
    w.wifi_in_range = ["gym-ap-a".to_string(), "gym-ap-b".to_string()].into();
    w.runtime.insert("wifi.network".into(), Value::Str("gym-ap-a".into()));
    w.bad_drivers.insert("vfio-pci".into());
    w.fs = [
        ("/".to_string(), (40_000_000_000, 100_000_000_000)),
        ("/nix".to_string(), (40_000_000_000, 100_000_000_000)),
        ("/boot".to_string(), (400_000_000, 1_000_000_000)),
        ("/var/lib/planarian".to_string(), (40_000_000_000, 100_000_000_000)),
    ]
    .into();
    let g = w.add_generation(&OverrideSet::default());
    w.boot_entries.insert(g);
    w.boot_default = g;
    w.booted = g;
    w.override_store.insert(World::override_hash_of(&OverrideSet::default()), OverrideSet::default());
    let now = w.now;
    for id in w.base_units.keys() {
        if id.kind == UnitKind::Service && !id.name.starts_with("external:") {
            w.units.insert(id.clone(), UnitSim::active(now));
        }
    }
    if let Some(sim) = w.units.get_mut(&UnitId::service("gym-restartful")) {
        sim.systemd_restart = Some(Millis::secs(5));
    }
    w.apply_generation(g);
    Fake::new(w, store)
}

pub mod fixtures;
