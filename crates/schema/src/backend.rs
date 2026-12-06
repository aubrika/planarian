//! Backend contracts (§8). Generic parameters only; no `dyn` (§6).
//!
//! Every mutating call takes the `OpId` that was durably journaled before it
//! (§12). The OpId carries `(txn, epoch)`: the backend refuses the call with
//! `Outcome::fenced()` if that epoch is not the journal's current epoch for the
//! transaction, and tags the work it starts with the OpId so `jobs_tagged` can
//! find it later. This replaces the `&Lease` parameter in §8.

use crate::ids::{GenerationId, Hash, JobId, Millis, OpId, SnapshotId, StorePath, Timestamp};
use crate::state::{Observed, Resources};
use crate::transition::ActivationPlan;
use crate::transition::{DriverRef, EvaluatedGeneration, Value};
use crate::txn::Outcome;
use crate::unit::{ProbeDef, ProbeResult, UnitId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    Git,
    Directory,
}

/// The owner's configuration as Nix will see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedSource {
    pub root: String,
    pub kind: SourceKind,
}

/// Flat option assignments for `planarian/overrides.nix` (wrapped in `lib.mkOverride 90`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideSet {
    pub assignments: BTreeMap<String, Value>,
}

/// An immutable staged copy (§9 step 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedSource {
    pub dir: String,
    pub base_source: Hash,
    pub staged_source: Hash,
    pub base_override: Hash,
    pub candidate_override: Hash,
    /// Untracked files that were excluded (reported, §9 step 1).
    pub excluded: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: UnitId,
    pub driver: Option<DriverRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Built {
    pub generation: GenerationId,
    pub path: StorePath,
    /// The GC root `build` created for its own output (§9 step 5).
    pub root: String,
    /// What switching to it would start, stop, restart and reload (dry-activate).
    pub activation: ActivationPlan,
    /// Its NAR hash, as the store reported it at build time (C6).
    #[serde(default)]
    pub nar: Option<Hash>,
}

/// How a unit's main process last ended, as the supervisor reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ending {
    /// It exited with this status.
    Exited(i32),
    /// A signal ended it (`systemctl stop` sends SIGTERM).
    Signal(i32),
    /// The kernel's OOM killer ended it (`Result=oom-kill`).
    OomKill,
}

impl Ending {
    /// §11 residue: a termination signal, which a person (or a stop job) sends,
    /// as opposed to a crash signal or an exit status. Owner decision Q5.
    pub fn is_termination(&self) -> bool {
        matches!(self, Ending::Signal(1 | 2 | 9 | 15))
    }
}

/// What `observe_many` read of the unit's restart count (`NRestarts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restarts {
    /// This answer did not ask (one unit at a time, a user manager's unit, a
    /// batch that failed as a whole): `auto_restarts` must be asked for it.
    NotAsked,
    /// Asked, and the answer could not be read: what `auto_restarts` gives
    /// as `None`, never guessed and not asked again.
    Unreadable,
    Count(u32),
}

impl Restarts {
    /// The count as `auto_restarts` gives it, if this answer asked.
    pub fn asked(self) -> Option<Option<u32>> {
        match self {
            Restarts::NotAsked => None,
            Restarts::Unreadable => Some(None),
            Restarts::Count(n) => Some(Some(n)),
        }
    }
}

/// One unit's answer in `observe_many`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitAnswer {
    pub observed: Result<Observed, Outcome>,
    /// How it last ended, only for a unit that is not running (`ended_by`).
    pub ended: Option<Ending>,
    pub restarts: Restarts,
}

pub trait UnitBackend {
    fn observe(&self, id: &UnitId) -> Result<Observed, Outcome>;
    /// `observe` for many units, with how a unit that is not running last
    /// ended (`ended_by`) and, where the same command can read it, its
    /// restart count, in `ids`' order: one command where the backend can
    /// (the default asks one unit at a time, and no restart count). A unit
    /// whose answer could not be read is an `Err`, never `Absent`.
    fn observe_many(&self, ids: &[UnitId]) -> Vec<UnitAnswer> {
        ids.iter()
            .map(|u| {
                let observed = self.observe(u);
                let ended = matches!(observed, Ok(Observed::Absent | Observed::Bound | Observed::Detected))
                    .then(|| self.ended_by(u))
                    .flatten();
                UnitAnswer { observed, ended, restarts: Restarts::NotAsked }
            })
            .collect()
    }
    /// How the unit's main process last ended; None if the backend cannot say.
    fn ended_by(&self, _id: &UnitId) -> Option<Ending> {
        None
    }
    /// How many times systemd itself restarted the unit (`NRestarts`); None
    /// if the backend cannot say.
    fn auto_restarts(&self, _id: &UnitId) -> Option<u32> {
        None
    }
    /// `auto_restarts` for many units, in `ids`' order: one command where the
    /// backend can (the default asks one unit at a time). Each answer is what
    /// `auto_restarts` gives for that unit alone.
    fn auto_restarts_many(&self, ids: &[UnitId]) -> Vec<Option<u32>> {
        ids.iter().map(|u| self.auto_restarts(u)).collect()
    }
    /// Every job systemd has queued or is running (stop, start, restart,
    /// reload), not only Planarian's own. Used to tell when a switch outside
    /// Planarian has finished. A backend that cannot say, or whose query fails,
    /// returns `Err`, never an empty list.
    fn queued_jobs(&self) -> Result<Vec<JobId>, Outcome> {
        Err(Outcome::Unknown("this backend cannot list queued jobs".into()))
    }
    /// The boot report's unit check (§10): active units whose definition does
    /// not come from the running generation (a file outside the store that is
    /// not a generator's).
    fn foreign_units(&self) -> Vec<String> {
        vec![]
    }
    /// §12d "Which units": which of the network tools `tools` are protecting
    /// traffic now, from netwatch's kernel-attributed footprints, with every
    /// unknown counted as protecting (fail closed). `Err` means netwatch could
    /// not be read at all; a caller counts every tool as protecting then. The
    /// default is that error: a backend without netwatch never waives a hold.
    fn protecting(&self, _tools: &[UnitId]) -> Result<BTreeSet<UnitId>, Outcome> {
        Err(Outcome::Unknown("no netwatch".into()))
    }
    /// The units netwatch holds a footprint for now (a plain network tool
    /// always, a template's instance while it runs), so a new instance is
    /// seen without listing systemd's units (D27). None when that cannot be
    /// trusted to name every one: the watch is not attached, a change stands
    /// unattributed, or the footprints cannot be read. The default is None: a
    /// backend without netwatch lists every tick.
    fn footprint_units(&self) -> Option<BTreeSet<UnitId>> {
        None
    }
    fn list(&self) -> Result<Vec<UnitId>, Outcome>;
    /// Start an agent (§11, §16): the transient unit `planarian-agent-<name>`,
    /// under a dynamic uid of its own. Returns the started unit's instance
    /// (its InvocationID), read back once it has started (I24).
    fn start_agent(&self, _name: &str, _argv: &[String], _limits: &AgentLimits) -> Result<InstanceId, Outcome> {
        Err(Outcome::Failed("this backend cannot start agents".into()))
    }
    /// Whether an agent's unit under this name is loaded and running (I24:
    /// `agent run` refuses a name in use).
    fn agent_running(&self, _name: &str) -> bool {
        false
    }
    fn restart(&self, id: &UnitId, op: &OpId) -> Outcome;
    fn stop(&self, id: &UnitId, op: &OpId) -> Outcome;
    /// §12d *Network security fails closed*: hold the traffic a failed
    /// network-security unit protected (`planarian-hold@<unit>`). A failure
    /// posture response, not a transition: no `Prepared`, no lease (it only
    /// ever restricts traffic; docs/bypasses.md). Idempotent. Unlike the
    /// other mutations here it takes no `OpId`; the daemon journals
    /// `HoldApplied` before calling it.
    ///
    /// Every hold call here runs on the daemon's tick (or a request on its
    /// core) and waits at most `wait`: past it the call returns `Unknown`
    /// (or, for `hold_table_present`, an error: cannot say), and what it
    /// started goes on in the host. A hold not confirmed within `wait`
    /// counts as held; the socket, approvals and repairs are never stalled
    /// for a stuck `systemctl` (reviewer, #61).
    fn hold(&self, _unit: &UnitId, _wait: Millis) -> Outcome {
        Outcome::Failed("this backend cannot hold traffic".into())
    }
    /// Lift a unit's hold, once it is Running and its Readiness probes pass
    /// (journaled `HoldLifted` first). Idempotent. At most `wait`.
    fn lift_hold(&self, _unit: &UnitId, _wait: Millis) -> Outcome {
        Outcome::Failed("this backend cannot hold traffic".into())
    }
    /// The units whose traffic is held now, as the host says (§12d: the
    /// hold survives a restart of planariad). An error means "cannot say",
    /// never "none".
    fn held(&self) -> Result<BTreeSet<UnitId>, Outcome> {
        Ok(BTreeSet::new())
    }
    /// `planarian hold release` (an attested Override, decided before this):
    /// mark the unit's hold released until `until` (`None`: the next boot),
    /// then lift it, waiting at most `wait`. While the mark stands, a new
    /// failure does not hold.
    fn release_hold(&self, _unit: &UnitId, _until: Option<Timestamp>, _wait: Millis) -> Outcome {
        Outcome::Failed("this backend cannot hold traffic".into())
    }
    /// Whether this exact timed release still has its original persisted
    /// bound and is active on both wall and boot clocks. Reconciliation must
    /// not recreate a missing bound from wall time after a clock rollback.
    fn timed_release_active(&self, _unit: &UnitId, _until: Timestamp) -> Result<bool, Outcome> {
        Err(Outcome::Failed("this backend cannot verify a timed hold release".into()))
    }
    /// The release ended (expired, or the override lifted): remove the mark.
    fn end_release(&self, _unit: &UnitId) -> Outcome {
        Outcome::Succeeded
    }
    /// Whether the hold's nftables table is in place. Anything else that
    /// flushes the ruleset (`nft flush ruleset`) removes it and would fail
    /// open; the daemon checks this while a hold is active. An error means
    /// "cannot say" (also past `wait`).
    fn hold_table_present(&self, _wait: Millis) -> Result<bool, Outcome> {
        Ok(true)
    }
    /// Build a unit's hold again (the table was removed under it): restart
    /// its hold unit, since starting an active one does nothing. At most
    /// `wait`.
    fn reapply_hold(&self, unit: &UnitId, wait: Millis) -> Outcome {
        self.hold(unit, wait)
    }
}

pub trait GenerationBackend {
    // Read-only; allowed before Prepared.
    fn current(&self) -> Result<GenerationId, Outcome>;
    fn boot_entries(&self) -> Result<Vec<GenerationId>, Outcome>;
    fn boot_default(&self) -> Result<GenerationId, Outcome>;
    fn last_booted(&self) -> Result<GenerationId, Outcome>;
    fn stage(&self, owner: &PinnedSource, overrides: &OverrideSet) -> Result<StagedSource, Outcome>;
    /// Recompute the NAR hash of the owner's Nix-visible source now (stale check, §9 step 6).
    fn source_hash(&self, owner: &PinnedSource) -> Result<Hash, Outcome>;
    /// The owner's files Nix cannot see now (untracked in a git flake), to
    /// report with the stale check: one added during the build was not
    /// there at staging (§9 step 1).
    fn untracked(&self, _owner: &PinnedSource) -> Vec<String> {
        vec![]
    }
    fn evaluate(&self, src: &StagedSource) -> Result<EvaluatedGeneration, Outcome>;
    /// Store-only; roots its own output.
    fn build(&self, eval: &EvaluatedGeneration) -> Result<Built, Outcome>;
    /// The path is a whole system, its contents still hash to what the store
    /// recorded, and, when `nar` is given (the transaction built it), that is
    /// the NAR hash recorded at build (§9 step 3, C6).
    fn verify_candidate(&self, path: &StorePath, nar: Option<&Hash>) -> Result<bool, Outcome>;
    /// What switching from the running generation to an existing one would
    /// start, stop, restart and reload (its dry activation), for
    /// SwitchGeneration / Revert / Rollback (§11, R04). An activation that
    /// failed, timed out or was cut short is an error, never a smaller plan.
    fn dry_activation(&self, _path: &StorePath) -> Result<ActivationPlan, Outcome> {
        Err(Outcome::Unknown("this backend has no dry activation".into()))
    }
    fn pending_jobs(&self) -> Result<Vec<JobId>, Outcome>;
    /// `None`: the backend cannot say whether work tagged with `op` exists.
    fn jobs_tagged(&self, op: &OpId) -> Result<Option<Vec<JobId>>, Outcome>;
    /// The override file's current content hash (promotion compares against it, §9 step 4).
    fn override_hash(&self) -> Result<Hash, Outcome>;

    // Mutating; require a durable Prepared and a current epoch.
    /// `switch-to-configuration test`.
    fn activate_live(&self, g: GenerationId, op: &OpId) -> Outcome;
    /// Boot entry only; no re-activation.
    fn publish_boot(&self, g: GenerationId, op: &OpId) -> Outcome;
    /// The boot-only path (§12 step 7, §12f): `g` boots once, at the next
    /// boot; `keep` stays the default. All or nothing.
    fn publish_boot_once(&self, _g: GenerationId, _keep: GenerationId, _op: &OpId) -> Outcome {
        Outcome::Failed("this boot loader cannot boot a generation once".into())
    }
    /// Who created generation `g` and when (its profile link's owner and
    /// time): the provenance of a rebuild made outside Planarian (§15).
    fn created_by(&self, _g: GenerationId) -> Option<(u32, Timestamp)> {
        None
    }
    /// The generation a one-shot entry will boot next, if one is pending.
    fn one_shot_pending(&self) -> Result<Option<GenerationId>, Outcome> {
        Err(Outcome::Unknown("this boot loader has no one-shot entries".into()))
    }
    fn protect(&self, g: GenerationId, op: &OpId) -> Outcome;
    fn cancel(&self, job: &JobId, op: &OpId) -> Outcome;
    /// Atomically replace the live override file with the content whose hash is
    /// `to`, but only if its current hash is `from`. Idempotent: if it already
    /// hashes to `to`, succeed without writing.
    fn swap_override(&self, from: &Hash, to: &Hash, op: &OpId) -> Outcome;

    // Bookkeeping beyond §8 that the protocol needs.
    /// The system store path of a known generation.
    fn path_of(&self, g: GenerationId) -> Result<StorePath, Outcome>;
    /// Evaluate an already-built generation from its store path (its exported
    /// manifest), for SwitchGeneration / Revert / Rollback.
    fn evaluate_built(&self, path: &StorePath) -> Result<EvaluatedGeneration, Outcome>;
    /// The target build's static journalKinds descriptor (§12c), read from
    /// its installed share/planarian/journal-kinds.json. None means the
    /// descriptor is absent (a pre-export build), never an unreadable or
    /// truncated descriptor. Do not execute an older daemon to query it.
    fn journal_kinds(&self, _path: &StorePath) -> Result<Option<String>, Outcome> {
        Err(Outcome::Unknown("this backend cannot read target journal kinds".into()))
    }
    /// The live override set and its content hash.
    fn read_overrides(&self) -> Result<(OverrideSet, Hash), Outcome>;
    /// Keep override content addressable by hash, so `swap_override` can write it.
    fn remember_override(&self, set: &OverrideSet) -> Result<Hash, Outcome>;
    /// The override content recorded for a generation when it was committed.
    fn override_for(&self, g: GenerationId) -> Result<Option<Hash>, Outcome>;
    /// The override content `remember_override` kept under this hash.
    fn override_content(&self, _h: &Hash) -> Result<OverrideSet, Outcome> {
        Err(Outcome::Unknown("this backend keeps no override content".into()))
    }
    fn record_override(&self, g: GenerationId, hash: &Hash) -> Result<(), Outcome>;
    /// Remove a GC root symlink this backend created.
    fn release_root(&self, root: &str) -> bool;
    /// Remove build roots no transaction can still use: older than the
    /// longest a candidate may wait (§12f), a crashed build's included.
    /// At startup and before every collection (§9 step 5, C4). Returns them.
    fn age_out_build_roots(&self) -> Vec<String> {
        vec![]
    }
    /// Collect generations under the §12b bounds (`gc::plan`), never touching
    /// `protect` (I3), then collect store garbage. Mutating.
    fn collect_garbage(&self, protect: &[GenerationId], emergency: bool, op: &OpId) -> Outcome;
    /// What `collect_garbage` would delete now. Read-only.
    fn gc_plan(&self, protect: &[GenerationId], emergency: bool) -> Result<crate::gc::GcPlan, Outcome>;
    /// The last collection's result.
    fn space_report(&self) -> Option<crate::gc::SpaceReport>;
}

pub trait SnapshotBackend {
    fn supported(&self) -> bool;
    fn snapshot(&self, label: &str, op: &OpId) -> Result<SnapshotId, Outcome>;
    fn restore(&self, id: &SnapshotId, op: &OpId) -> Outcome;
    fn usage_bytes(&self) -> u64;
}

pub trait InventoryBackend {
    fn devices(&self) -> Result<Vec<DeviceInfo>, Outcome>;
    fn resources(&self) -> Result<Resources, Outcome>;
    fn bound_driver(&self, device: &UnitId) -> Result<Option<DriverRef>, Outcome>;
    fn bind(&self, device: &UnitId, driver: &DriverRef, op: &OpId) -> Outcome;
    fn unbind(&self, device: &UnitId, op: &OpId) -> Outcome;
}

pub trait ProbeBackend {
    /// Run probes concurrently, each in its sandbox, each killed at its timeout
    /// (§10). One result per job, in order. `FreeSpace` probes are answered
    /// here too; `SystemdActive` and `SessionTarget` are evaluated by `state`.
    fn run_batch(&self, jobs: &[(UnitId, ProbeDef)]) -> Vec<ProbeResult>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub uid: u32,
    /// logind class: `user`, `greeter`, `lock-screen`, `background`, `manager`, …
    pub class: String,
    pub seat: Option<String>,
    pub remote: bool,
    pub created: Timestamp,
    /// logind `State=active`: the session in the foreground of its seat.
    #[serde(default)]
    pub active: bool,
    /// logind `IdleHint`: nobody has used it for a while.
    #[serde(default)]
    pub idle: bool,
}

impl SessionInfo {
    /// §10: only `user`-class sessions with a seat, or remote user sessions, count.
    pub fn establishes(&self) -> bool {
        self.class == "user" && (self.seat.is_some() || self.remote)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerSource {
    Ac,
    Battery,
}

pub trait SessionBackend {
    /// A fresh read of the sessions (logind), every call.
    fn sessions(&self) -> Result<Vec<SessionInfo>, Outcome>;
    /// A cheap fingerprint of what logind has recorded of its sessions,
    /// without asking it: it changes when a session is created or removed,
    /// and when logind rewrites a session's record (state, seat, active,
    /// class, type; not IdleHint, which logind does not record). The state
    /// asks `sessions` again only when it changes (D27). None when it cannot
    /// be read; the default, so a backend without one is asked every tick.
    fn sessions_fingerprint(&self) -> Option<u64> {
        None
    }
    fn power(&self) -> Option<PowerSource>;
    /// Whether a compositor runs in this session's own cgroup (§9); None if
    /// the backend cannot see.
    fn compositor_running(&self, _s: &SessionInfo) -> Option<bool> {
        None
    }
    /// Sessions in which foreground work holds (§10: a GameMode client, a
    /// gamescope session, …): `Condition::Foreground`.
    fn foreground(&self) -> Vec<String> {
        vec![]
    }
    /// `foreground` given the sessions the caller has just listed, so a tick
    /// lists them once (the default lists them again).
    fn foreground_in(&self, _sessions: &[SessionInfo]) -> Vec<String> {
        self.foreground()
    }
}

/// The core-owned runtime-settable options (§12a).
pub trait RuntimeOptionBackend {
    fn get(&self, path: &str) -> Option<crate::transition::Value>;
    /// `Outcome::Failed("no live mechanism")` when the option can only be
    /// changed through its write-back.
    fn set(&self, path: &str, value: &crate::transition::Value, op: &OpId) -> Outcome;
    /// Other values the option could take right now (for `wifi.network`:
    /// known networks in range, besides the current one).
    fn alternatives(&self, path: &str) -> Vec<crate::transition::Value> {
        let _ = path;
        vec![]
    }
}

pub trait ProcessBackend {
    /// SIGTERM, then SIGKILL, the process group via pidfd; true once confirmed gone.
    fn kill_group(&self, pid: u32) -> bool;
    fn alive(&self, pid: u32) -> bool;
}

pub trait Clock {
    /// Wall-clock time: for what people see and records compared across boots.
    fn now(&self) -> Timestamp;
    /// Milliseconds on `CLOCK_BOOTTIME`: for everything that does not survive
    /// a reboot (approval tokens, leases, cooldowns, windows; §12h). Moving
    /// the wall clock never moves it.
    fn boot_now(&self) -> Timestamp;
    fn sleep(&self, d: Millis);
}

/// Every backend the system needs, as one generic parameter (§6: generics, no
/// `dyn`). The daemon and the watchdog instantiate it with the real backends;
/// the gym, with fakes.
pub trait Backends {
    type Units: UnitBackend;
    /// Cloned onto a worker thread for the slow part of planning a change.
    type Gens: GenerationBackend + Clone + Send + 'static;
    type Inv: InventoryBackend;
    type Probes: ProbeBackend;
    type Sessions: SessionBackend;
    type Runtime: RuntimeOptionBackend;
    type Procs: ProcessBackend;
    type Clock: Clock;

    fn units(&self) -> &Self::Units;
    fn generations(&self) -> &Self::Gens;
    fn inventory(&self) -> &Self::Inv;
    fn probes(&self) -> &Self::Probes;
    fn sessions(&self) -> &Self::Sessions;
    fn runtime(&self) -> &Self::Runtime;
    fn processes(&self) -> &Self::Procs;
    fn clock(&self) -> &Self::Clock;
}

/// An agent's name: 1-32 of `a-z`, `0-9` and `-`, not starting with `-`.
pub fn valid_agent_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// One start of an agent's unit: its systemd InvocationID (I24). The name
/// alone never identifies an agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InstanceId(pub [u8; 16]);

impl InstanceId {
    /// From systemd's form (32 hex digits, as `InvocationID` and the
    /// cgroup's `trusted.invocation_id` carry it) or the 16 raw bytes.
    pub fn parse(b: &[u8]) -> Option<InstanceId> {
        let b = b.strip_suffix(b"\n").unwrap_or(b);
        if b.len() == 16 {
            return Some(InstanceId(b.try_into().ok()?));
        }
        let s = std::str::from_utf8(b).ok()?.trim();
        if s.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        (out != [0; 16]).then_some(InstanceId(out))
    }
}

/// The unit an agent runs in (§11, §16).
pub fn agent_unit(name: &str) -> String {
    format!("planarian-agent-{name}")
}

/// The slice every launched agent runs in (§12d, R05): the posture stops it
/// as a whole.
pub const AGENTS_SLICE: &str = "planarian-agents.slice";

/// Limits on launched agents (`services.planarian.agents.limits`, §12d).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentLimits {
    /// Per launch: systemd `TasksMax=` and `MemoryMax=`.
    pub tasks_max: u32,
    pub memory_max: String,
    /// Agents one uid may have running at once.
    pub per_uid: u32,
}

impl Default for AgentLimits {
    fn default() -> AgentLimits {
        AgentLimits { tasks_max: 512, memory_max: "4G".into(), per_uid: 4 }
    }
}
