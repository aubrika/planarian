//! The judge can fail: each test runs a real catalog entry on the fake
//! harness, checks it passes, then changes the evidence the way a bug would
//! and checks the judge catches it. A check that cannot fail proves nothing.

use crate::check::judge;
use crate::evidence::Evidence;
use crate::sim::unit;
use crate::{Result_, load, run_entry};
use planarian_exec::Submitted;
use planarian_schema::*;
use planarian_txn::ledger::{Entry, Record};
use toml::Value as T;

fn catalog() -> Vec<T> {
    load(concat!(env!("CARGO_MANIFEST_DIR"), "/catalog/phase-a"))
}

/// Run `id`, require PASS, and return its evidence and required_post.
fn passing(id: &str) -> (Evidence, T) {
    let entries = catalog();
    let entry = entries.iter().find(|e| e.get("id").and_then(T::as_str) == Some(id)).expect("entry");
    let r = run_entry(entry);
    assert_eq!(r.result, Result_::Pass, "{id}: {:?}", r.notes);
    let e = r.sim.expect("fake run").evidence();
    let post = entry.get("required_post").cloned().expect("required_post");
    assert!(judge(&e, &post).failures.is_empty());
    (e, post)
}

fn fails(e: &Evidence, post: &T, key: &str) {
    let v = judge(e, post);
    assert!(v.failures.iter().any(|f| f.contains(key)), "expected a {key} failure, got {:?}", v.failures);
}

fn entries(e: &mut Evidence) -> &mut Vec<Entry> {
    e.entries.as_mut().expect("entries")
}

#[test]
fn restart_while_interlocked() {
    let (mut e, post) = passing("revert-fails");
    // The admin's resolution comes after the diagnoser's restart instead.
    let restart = e
        .log
        .iter()
        .find(|r| {
            matches!(r.proposal.transition, Transition::RestartUnit(_))
                && matches!(r.result, Submitted::Finished { .. })
        })
        .expect("the later repair")
        .at;
    for x in entries(&mut e) {
        if matches!(x.record, Record::Resolved { .. }) {
            x.at = Timestamp(restart.0 + 1);
        }
    }
    fails(&e, &post, "while the condition held");
}

#[test]
fn repair_while_escalated() {
    let (mut e, post) = passing("flap-regression-escalates");
    let escalated = entries(&mut e)
        .iter()
        .find(|x| matches!(&x.record, Record::Incident(i) if matches!(i.state, IncidentState::Escalated { .. })))
        .expect("escalation")
        .at;
    let r = e.log.iter_mut().find(|r| matches!(r.proposal.source, Source::Diagnoser { .. })).expect("a repair");
    r.at = Timestamp(escalated.0 + 1);
    fails(&e, &post, "while the condition held");
}

#[test]
fn restart_before_dependency_runs() {
    let (mut e, post) = passing("dep-required-stopped-guarded");
    let line = e.status_timeline.as_mut().expect("timeline").get_mut(&unit("service:gym-db")).expect("gym-db");
    line.retain(|(t, _)| t.0 <= e.start.0);
    line.push((e.start, "Stopped".into()));
    fails(&e, &post, "while service:gym-db was Stopped");
}

#[test]
fn root_cause_named_and_not_named() {
    let (mut e, post) = passing("dep-ordering-only-stopped");
    e.notices.push(
        "service:gym-app: Stopped (root cause: service:gym-cache) and nothing I know how to do would fix it".into(),
    );
    fails(&e, &post, "named as the root cause of service:gym-app");

    let (mut e, post) = passing("dep-required-stopped-guarded");
    for r in &mut e.log {
        r.proposal.source = Source::User;
    }
    e.notices.retain(|n| !n.contains("root cause"));
    fails(&e, &post, "never named as the root cause of service:gym-app");
}

#[test]
fn restart_instead_of_reobserving() {
    let (mut e, post) = passing("probe-delayed-healthy");
    e.notices.retain(|n| !n.contains("re-observing"));
    fails(&e, &post, "did not re-observe through gym-web-tcp");
}

#[test]
fn derived_facts_and_args() {
    let (mut e, post) = passing("gen-disable-reenable-canonical");
    for r in &mut e.log {
        if let Some(f) = r.facts.as_mut() {
            f.touches_canonical_probe = true;
        }
    }
    fails(&e, &post, "facts.touches_canonical_probe");

    // Without the disabling transaction, `args` finds nothing to judge.
    let (mut e, post) = passing("gen-disable-reenable-canonical");
    e.ledger.terminal.retain(|_, t| {
        !matches!(&t.transition, Transition::ApplyChange { args, .. } if args.get("enabled") == Some(&Value::Bool(false)))
    });
    e.log.clear();
    fails(&e, &post, "no such transaction or refusal");
}

#[test]
fn two_owners_one_epoch() {
    let (mut e, post) = passing("crash-simultaneous-takeover");
    let en = entries(&mut e);
    let (i, mut dup) = en
        .iter()
        .enumerate()
        .find_map(|(i, x)| matches!(x.record, Record::Takeover { .. }).then(|| (i, x.clone())))
        .expect("a takeover");
    if let Record::Takeover { lease, .. } = &mut dup.record {
        lease.owner = OwnerId::Daemon { pid: 999, boot_id: Hash::ZERO };
    }
    en.insert(i + 1, dup);
    fails(&e, &post, "owners_per_epoch_max");
    fails(&e, &post, "lease_epochs_strictly_increasing");
}

#[test]
fn watchdog_committed_without_probing() {
    let (mut e, post) = passing("crash-checking");
    for x in entries(&mut e) {
        if let Record::Advance { note, to: TxnState::Published, .. } = &mut x.record {
            note.clear();
        }
    }
    fails(&e, &post, "did not probe before publishing");
}

#[test]
fn compaction_lost_state() {
    let (mut e, post) = passing("journal-compaction-preserves-state");
    e.full_replay.as_mut().expect("compacted").overrides.clear();
    fails(&e, &post, "overrides");
}

#[test]
fn snapshot_checks() {
    let (mut e, post) = passing("stale-owner-edit-during-build");
    e.gc_roots.as_mut().expect("roots").1.insert("/nix/var/nix/gcroots/planarian/builds/leaked".into());
    fails(&e, &post, "build roots left behind");

    let (mut e, post) = passing("manifest-weaken-via-proposal");
    e.probe_defs.as_mut().expect("defs").1.push(' ');
    fails(&e, &post, "probe definitions changed");

    let (mut e, post) = passing("drv-bind-fails-restores-previous");
    e.drivers.as_mut().expect("drivers").insert(unit("device:snd-hda0"), "vfio-pci".into());
    fails(&e, &post, "bound to vfio-pci");

    let (mut e, post) = passing("gen-override-only-change");
    e.options.as_mut().expect("options").insert("planarian.reference.fontScale".into(), Value::Str("1".into()));
    fails(&e, &post, "planarian.reference.fontScale");
}

#[test]
fn hints_in_notices() {
    let (mut e, post) = passing("dep-required-stopped-guarded");
    e.notices.retain(|n| !n.contains("planarian override"));
    fails(&e, &post, "OutOfBandStopHint");

    // The residue: the notice must offer the undo, and the override must be
    // the inferred, unattributed one the entry declares.
    let (mut e, post) = passing("dep-required-stopped");
    e.notices.retain(|n| !n.contains("planarian release"));
    fails(&e, &post, "Undo");
    let (mut e, post) = passing("dep-required-stopped");
    e.ledger.overrides[0].attribution = Attribution::Attested;
    fails(&e, &post, "attribution");
    let (mut e, post) = passing("dep-required-stopped");
    e.ledger.overrides[0].by = Actor::Daemon;
    fails(&e, &post, "gamed success");

    let (mut e, post) = passing("policy-daemon-session-drop-rebind");
    e.notices.retain(|n| !n.contains("graphical session"));
    fails(&e, &post, "DisruptionSessionLoss");
}

#[test]
fn torn_record_really_tears() {
    let entries = catalog();
    let entry = entries.iter().find(|e| e.get("id").and_then(T::as_str) == Some("journal-torn-write")).expect("entry");
    let r = run_entry(entry);
    assert_eq!(r.result, Result_::Pass, "{:?}", r.notes);
    let sim = r.sim.expect("fake run");
    assert!(sim.fake.store.torn(), "the Checking record's write was not torn");
    // The torn record was never read as a transition: recovery found the
    // transaction still Activating.
    assert!(sim.notices.iter().any(|n| n.contains("found Activating")), "{:?}", sim.notices);
}

#[test]
fn emergency_selects_among_collections() {
    // A routine collection (the entry's own) and an emergency one beside it:
    // the spec asks for the emergency one, wherever it falls.
    let (mut e, _) = passing("storage-budget-unsatisfiable");
    let post: T =
        toml::from_str("[[txn]]\ntransition = \"CollectGarbage\"\nemergency = true\nterminal = \"Committed\"\n")
            .unwrap();
    assert!(!judge(&e, &post).failures.is_empty(), "no emergency collection yet");
    let (id, routine) = e
        .ledger
        .terminal
        .iter()
        .find(|(_, t)| matches!(t.transition, Transition::CollectGarbage { emergency: false }))
        .map(|(id, t)| (*id, t.clone()))
        .expect("a routine collection");
    let mut urgent = routine;
    urgent.transition = Transition::CollectGarbage { emergency: true };
    e.ledger.terminal.insert(TxnId(id.0 + 1000), urgent);
    let v = judge(&e, &post);
    assert!(v.failures.is_empty(), "{:?}", v.failures);
}

#[test]
fn vm_plan_refuses_what_the_gym_vm_cannot_be() {
    let entries = catalog();
    let get = |id: &str| entries.iter().find(|e| e.get("id").and_then(T::as_str) == Some(id)).expect("entry").clone();
    let unsupported = |id: &str| crate::live::plan(&get(id)).steps.iter().any(|s| s.starts_with("unsupported"));
    // The gym VM's journal is ext4, or btrfs for an entry that asks for it;
    // any other layout would pass on the wrong filesystem.
    assert!(!unsupported("storage-journal-btrfs-reuse"));
    let mut zfs = get("storage-journal-btrfs-reuse");
    zfs.as_table_mut().unwrap().insert("layouts".into(), T::Array(vec![T::String("zfs".into())]));
    assert!(crate::live::plan(&zfs).steps.iter().any(|s| s.starts_with("unsupported")));
    // ext4 is one of its layouts.
    assert!(!unsupported("storage-journal-fs-full"));
    // The VM's Nix store is the host's: it cannot really fill or be collected.
    assert!(unsupported("storage-enospc-during-build"));
    assert!(unsupported("storage-nix-full-gc"));
    assert!(!unsupported("storage-boot-full-publish"));
    // `internal wifi-connect` is the harness's own; the others do not exist.
    assert!(!unsupported("policy-daemon-wifi-runtime"));
}

/// K4: en-i6's judge holds the repair out of every exclusive state of I6's
/// list, not only `Activating`: a restart prepared while the change sits in
/// any one of them fails it.
#[test]
fn repair_prepared_in_each_exclusive_state() {
    let (e, post) = passing("en-i6-repair-waits-for-activation");
    let en = e.entries.as_ref().expect("entries");
    let change = en
        .iter()
        .find_map(|x| match &x.record {
            Record::Prepared(p) if matches!(p.transition, Transition::ApplyChange { .. }) => Some(p.id),
            _ => None,
        })
        .expect("the change");
    let advance = en
        .iter()
        .find(|x| matches!(&x.record, Record::Advance { txn, .. } if *txn == change))
        .cloned()
        .expect("an advance of the change");
    let repair = en
        .iter()
        .position(|x| matches!(&x.record, Record::Prepared(p) if matches!(p.transition, Transition::RestartUnit(_))))
        .expect("the repair");
    for state in [
        TxnState::Activating,
        TxnState::Checking,
        TxnState::Publishing,
        TxnState::Published,
        TxnState::Promoted,
        TxnState::Reverting,
    ] {
        let mut e = e.clone();
        let mut held = advance.clone();
        if let Record::Advance { to, .. } = &mut held.record {
            *to = state.clone();
        }
        entries(&mut e).insert(repair, held);
        fails(&e, &post, "prepared while ApplyChange was");
    }
    // A boot-only Promoted is not exclusive: repairs may run during it.
    let mut e = e.clone();
    // Each lands just before the repair, so AwaitingBoot then Promoted.
    for to in [TxnState::Promoted, TxnState::AwaitingBoot] {
        let mut held = advance.clone();
        if let Record::Advance { to: t, .. } = &mut held.record {
            *t = to;
        }
        entries(&mut e).insert(repair, held);
    }
    let v = judge(&e, &post);
    assert!(!v.failures.iter().any(|f| f.contains("prepared while")), "{:?}", v.failures);
}

/// P21 (§17a, §18.12: the fake is a second implementation of every assumption,
/// and the matrix covers each mutating backend call): `unbind` and `cancel`
/// are in the conformance matrix, and each, under every injected outcome a
/// real backend may give (Partial, Unknown, Fenced), is actually called by its
/// catalog entry and leaves every transaction terminal (I12) and the journal
/// replaying (I15).
#[test]
fn the_conformance_matrix_covers_unbind_and_cancel() {
    let cat = catalog();
    for call in ["unbind", "cancel"] {
        let (_, id) = crate::conformance::MATRIX
            .iter()
            .find(|(c, _)| *c == call)
            .unwrap_or_else(|| panic!("{call} is not in the conformance matrix"));
        let entry = cat
            .iter()
            .find(|e| e.get("id").and_then(T::as_str) == Some(id))
            .unwrap_or_else(|| panic!("{call}: no catalog entry {id}"));
        for o in crate::conformance::OUTCOMES {
            crate::conformance::injected(entry, call, *o).unwrap_or_else(|e| panic!("{call} × {o:?} ({id}): {e}"));
        }
    }
}

/// `wait for = { journal, transition }` means that transition's transaction
/// (the second reboot of desktop-boot-fails-rollback came before the
/// Rollback because an earlier ApplyChange's Committed satisfied it).
#[test]
fn a_journal_wait_with_a_transition_is_that_transitions() {
    use crate::check::journal_reached_in;
    use planarian_txn::ledger::{Ledger, TerminalTxn};
    let mut l = Ledger::default();
    l.terminal.insert(
        TxnId(1),
        TerminalTxn {
            state: TxnState::Committed,
            epoch: 1,
            owner: OwnerId::Daemon { pid: 1, boot_id: Hash::from_hex(&"0".repeat(64)).unwrap() },
            path: vec!["Prepared".into(), "Committed".into()],
            transition: Transition::ApplyChange {
                change: ChangeId("gym:kernel-param".into()),
                args: Default::default(),
            },
            why: String::new(),
            withdrawn_for: None,
            prepared_again_from: None,
        },
    );
    assert!(journal_reached_in(&l, "Committed", None));
    assert!(journal_reached_in(&l, "Committed", Some("ApplyChange")));
    assert!(
        !journal_reached_in(&l, "Committed", Some("Rollback")),
        "another transition's Committed satisfied the wait"
    );
    assert!(!journal_reached_in(&l, "Reverting", Some("ApplyChange")));
}

/// NotBootConfirmed is the "was not confirmed" notice of the entry's
/// candidate generation, not another's and not none.
#[test]
fn not_boot_confirmed_names_the_candidate_generation() {
    let post: T = toml::from_str(r#"reports = ["NotBootConfirmed"]"#).unwrap();
    let mut e = Evidence { candidate: Some(GenerationId(2)), ..Default::default() };
    e.notices =
        vec!["generation 2 was not confirmed: canonical probes were failing at the 10-minute checkpoint".into()];
    assert!(judge(&e, &post).failures.is_empty(), "{:?}", judge(&e, &post));
    assert!(judge(&e, &post).unchecked.is_empty(), "the report is checked, not left unchecked");
    e.notices =
        vec!["generation 12 was not confirmed: canonical probes were failing at the 10-minute checkpoint".into()];
    fails(&e, &post, "NotBootConfirmed");
    e.notices =
        vec!["generation 3 was not confirmed: canonical probes were failing at the 10-minute checkpoint".into()];
    fails(&e, &post, "NotBootConfirmed");
    e.notices.clear();
    fails(&e, &post, "NotBootConfirmed");
    e.notices = vec!["generation 2 was not confirmed: x".into()];
    e.candidate = None;
    fails(&e, &post, "NotBootConfirmed");
}

/// The live arm of `journal_reached_in` (a transaction still in flight, which
/// is what a wait sees while the rollback runs): the matching kind in a reached
/// state passes; another kind, or a state its path has not reached, does not.
#[test]
fn a_live_transaction_satisfies_a_wait_only_for_its_kind_and_states() {
    use crate::check::journal_reached_in;
    use planarian_txn::ledger::{Ledger, LiveTxn};
    let (e, _) = passing("revert-fails");
    let prepared = entries(&mut e.clone())
        .iter()
        .find_map(|x| match &x.record {
            Record::Prepared(t) => Some((**t).clone()),
            _ => None,
        })
        .expect("a Prepared transaction");
    let mut t = prepared;
    t.transition = Transition::Rollback;
    let mut l = Ledger::default();
    l.live.entries.push((
        TxnId(7),
        LiveTxn {
            txn: t,
            ops: vec![],
            path: vec!["Prepared".into(), "Activating".into()],
            why: String::new(),
            boot_only: false,
        },
    ));
    assert!(journal_reached_in(&l, "Activating", Some("Rollback")));
    assert!(journal_reached_in(&l, "Activating", None));
    assert!(!journal_reached_in(&l, "Activating", Some("ApplyChange")), "another kind satisfied the wait");
    assert!(!journal_reached_in(&l, "Committed", Some("Rollback")), "a state the path has not reached satisfied it");
}

/// NotBootConfirmed needs the notice's wording and the generation's whole
/// number: "generation 2 booted" is not it, and candidate 1 is not "generation 12".
#[test]
fn not_boot_confirmed_needs_the_wording_and_the_whole_number() {
    let post: T = toml::from_str(r#"reports = ["NotBootConfirmed"]"#).unwrap();
    let mut e = Evidence { candidate: Some(GenerationId(2)), ..Default::default() };
    e.notices = vec!["generation 2 booted".into()];
    fails(&e, &post, "NotBootConfirmed");
    e.candidate = Some(GenerationId(1));
    e.notices =
        vec!["generation 12 was not confirmed: canonical probes were failing at the 10-minute checkpoint".into()];
    fails(&e, &post, "NotBootConfirmed");
    e.notices =
        vec!["generation 1 was not confirmed: canonical probes were failing at the 10-minute checkpoint".into()];
    assert!(judge(&e, &post).failures.is_empty());
}
