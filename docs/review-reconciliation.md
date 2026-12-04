# v4.6 review reconciliation

SPEC v4.6 rule 19(a): before work on a finding, confirm it is still open
at the working head, and record the commit that closed any that are not.
Reconciled 2026-10-30 at head `b219d81` against:

- **The consolidated handoff** (R01–R16, S01–S07; recommendations D01–D08),
  baseline `bd6d24d`, with file:line evidence for each R item.
- **SPEC v4.6 §28**, which also cites the four Oct 29 code audits (ids C,
  P, D, K, H). That review document was not available to this session, so
  its items are reconciled from §28's prose and the code, not from its
  file:line evidence. Where §28 pairs an audit id with an R or S id, the R
  or S evidence was used.

Reconciled again 2026-12-04 at main `eb69bd8` (rule 19(a); the column
"At `eb69bd8`" in the tables below, and the section "At `eb69bd8`" after
them). The evidence: CI run 47432287684 at `eb69bd8` (`rust`, `nix`, `kani`,
`site` and `deploy` succeeded; the `nix` job builds `module-eval`,
`raw-units` and `bench-lib`); the fake catalog at `eb69bd8` (`planarian-gym
run --strict`, exit 0, 140 of 140 fake entries PASS); the whole VM catalog,
"VM tests" run 47327014197 at `a534445` (129 of 129 jobs; `eb69bd8` differs
from `a534445` only in docs, the bench harness and its offline check); and
every named test, run by name at `eb69bd8` (38 test cases matched them and
passed; the Verus lemma `agents_and_unattributed_are_refused` is checked by
the `verus` flake check). Every commit cited below is an ancestor of main
(GitHub's compare), either directly or through PR #2 (merge `62bb837`) or PR #6
(merge `365e186`), whose branch commits are not in main's first-parent history.

Status: **open** (the defect or gap is present at `b219d81`), **partly**
(some of it is closed; the rest is open, as stated), **closed** (with the
commit), or **decided** (a specification decision v4.6 makes; the
implementation it requires is listed as open or closed separately).

## Repository findings (R)

| Id | Finding | At `b219d81` | Evidence at head | Work | At `eb69bd8` |
| --- | --- | --- | --- | --- | --- |
| R01 | Boot-only publication has an uncovered crash window | was open at `b219d81` | `kernel.rs` publishes the one-shot while the transaction says `Built`; no `Publishing` state exists | §28: `TxnState::Publishing`, crash-table row | closed: `88a984a` (#2); `crash-publishing-before-publish`, `crash-publishing-after-publish` (fake, PASS); `TxnState::Publishing` in `machine.rs` |
| R02 | Security-floor advancement is outside durable commit | was open at `b219d81` | the floor is derived in `exec` after `Committed`, not in the kernel's commit; the watchdog and boot-only paths skip it | I25 | closed: `af5bf42` (#2); `floor-moves-via-watchdog`, `floor-moves-via-boot-only`, `revert-to-older-sets-no-floor` (fake, PASS) |
| R03 | A stopped override erases the disruption it causes | was open at `b219d81` | `derive.rs`: `SetOverride` sets `disruption = None` and narrows affected units to the unit | §11 equivalent effects | closed: `20d4f2c` (main); `override-stopped-equals-stop` (fake, VM job green in run 47327014197) |
| R04 | Existing-generation operations omit activation consequences | closed | `plan_existing` takes the target's dry activation and its recorded override content; a dry activation without a plan is `ActivationUnknown` | §11 equivalent effects | closed: `5d9d986` (#6); `switch-facts-from-dry-activation` (fake, PASS) |
| R05 | Launcher-created agents are outside failure-posture enforcement | closed | `start_agent` units run in `planarian-agents.slice`, ordered after `planarian-ready.target`, refused while a failure class is raised, limited per unit and per uid; the posture stops the slice | §12d `planarian-agents.slice` | closed: `7bfe155` (#6); `posture-stops-launched-agents` (VM job green in run 47327014197) |
| R06 | Probe timeouts do not bound total execution time | closed | `probe.rs`: resolution, connect and every read share one deadline; the batch returns by its allowance and a straggler is `Timeout` | §10 whole-probe deadline | closed: `48c3907` (#6); `probe-trickling-endpoint` (VM job green); the remainder (an abandoned straggler is `Abandoned`, §10's Unknown) closed by #23, `524c927`, tests `a_straggler_is_abandoned_and_its_own_timeout_stays_timeout` and `a_wedged_probe_does_not_hold_the_batch` |
| R07 | Already-degraded units can lose more health without blocking commit | was open at `b219d81` | `host.rs`'s check compares unit status, skips units not Running before | §9 per-probe post-check | closed: `ff11187` (#2); `degraded-unit-loses-a-probe` (fake, PASS); `host.rs` compares each probe that passed before (`pre_passing`) |
| R08 | Rejected release requests still replenish repair budgets | was open at `b219d81` | `core.rs`: `LiftOverride` calls `incidents.human_acted` whatever the result | §13 | closed: `4d27bce` (main); `release-refused-leaves-incident` (fake, VM job green); `core.rs` calls `human_acted` only after a committed release |
| R09 | Unauthorized callers can reach expensive prebuild work | was open at `b219d81` | `user_submit` queues `prebuild_job` before `decide` runs | §12 admission before work | closed: `443667e` (#2); `unauthorized-change-does-no-work` (fake, PASS); `user_submit` admits before it queues a prebuild |
| R10 | Failed dry activation is accepted as usable risk evidence | was open at `b219d81` | `nixos.rs` parses `dry-activate` output without checking its exit or timeout | §9 step 3, rule 21 | closed: `c6347cb` (main); `dry-activate-exit-nonzero`, `dry-activate-timeout`, `dry-activate-truncated` (fake, PASS); a dry activation without a plan is `ActivationUnknown` |
| R11 | Override replacement is check-then-rename, not compare-and-swap | closed | `swap_override` compares and renames under an exclusive `flock` on `planarian/`; promote, restore and collect under `profile.lock`; `txn/<id>/` by exclusive `mkdir`, swept after the checkpoint; the override store pruned (C5) | I23 under `flock`; X-12 | closed: `867ffc1` (#6); `en-i23-third-party-override-kept` (fake, VM job green) |
| R12 | The VM catalog runner exits 0 after total build failure | closed | `run-vm.sh` and `vm.yml` apply `nix/gym/harness-contract.py`: nonzero on ERROR, FAIL, PARTIAL, and on an UNSUPPORTED must-pass or acceptance entry without a waiver row in `docs/deviations.md` ("Harness waivers") naming entry and harness | §15 harness contract | closed: `62fb19e` (#6); the harness contract runs in CI (`--strict`) and in `vm.yml` |
| R13 | The benchmark cannot establish the full invisibility claim | closed: bench run 41338935488 (below) | idle from cgroup accounting over every Planarian service and op unit (CPUUsageNSec; RSS and wakeups of every process in them); p99 from MangoHud's per-frame log only, no fallback | §15, §21 | closed (the benchmark can establish the claim); the budget itself is failing on main: `docs/ga-status.md` criterion 4 and ledger D27, not a defect of this finding |
| R14 | The verification ratchet can inflate counts or lose coverage | closed | duplicate invariants and obligations rejected; a baseline invariant must still be accounted; a discharged name must be a `proof fn`, a function with `ensures` inside `verus!` or a `#[kani::proof]` harness; `[verifier]` counts tie the Verus obligations to the Verus run, which fails on a mismatch | §17a accounting checks | closed: `62fb19e` (#6); `the_accounting_checks_bite`; `planarian-gym verification` passes (52:63) in the `rust` job |
| R15 | Unsupported regressions can remain green | closed | `ci.yml` runs the fake catalog `--strict`, which applies the same rule and the same `docs/deviations.md` table to the fake harness | §15 harness contract | closed: `62fb19e` (#6); the fake catalog runs `--strict` in CI |
| R16 | Gate and bypass documentation lag the implementation | closed (the docs-correction PR of 3 Dec, off `45c7b68`) | the register was reconciled through B-19/X-11 (cae89a9 … 805cd1c); `ga-status.md` was refreshed (#102) and its invisibility row corrected; `guarantees.md`'s invariant table and d:a now agree with `verification-ratio.toml` and `planarian-gym verification`; `AGENTS.md` mirrors §18 rules 0–23 | rule 19(c) sweep | closed: #105 (the docs-correction PR) |

## Specification decisions (S)

| Id | Decision | v4.6 | Implementation at `b219d81` | Implementation at `eb69bd8` |
| --- | --- | --- | --- | --- |
| S01 | One floor-qualified automatic boot fallback | decided: the publishing generation, never `known_good` automatically (§12 step 7) | was open at `b219d81` (with R01) | closed: `88a984a` (#2); `crash-publishing-before-publish`, `crash-publishing-after-publish` (fake, PASS) |
| S02 | Early admission separate from boot confirmation | decided: two milestones (§10) | was open at `b219d81` | closed: `cd9a522`, `4e5cd1c` (#2); `boot-only-admitted-not-confirmed`, `boot-only-repair-during-confirmation`, `boot-only-kernel-confirmed` (fake, PASS) |
| S03 | Liveness of intentionally parked states | decided: `Built` bounded at 24 h; `AwaitingBoot` unbounded and reported (§12f, I12) | was open at `b219d81` | closed: `6c8967e`, `edc849f`, `0251fb8` (#2); `built-parking-expires`, `awaiting-boot-reminds-daily` (fake, PASS) |
| S04 | An operable Phase A approval topology | decided: §11 and §16 text | docs only | nothing to implement: the text is in §11 and §16 (docs only) |
| S05 | Which sessions carry a graphical expectation | decided: seated sessions only (§10) | was open at `b219d81` | closed: `cfe40ba` (#2); `ssh-session-expects-no-desktop` (fake, PASS) |
| S06 | External-outage attribution needs a traversable edge | decided: Requires or Diagnostic ≥ 0.7; the module rejects weaker (§10) | was open at `b219d81` | closed: `728cfe5` (#2); the `module-eval` check rejects a 500/1000 edge and accepts 700/1000 (`nix` job, run 47432287684) |
| S07 | Normative drift: token restart semantics, I6's list | decided: tokens die with the daemon; I6 lists `Checking` and `Publishing` | was open at `b219d81` | closed: `0bb8783`, `fa44baf` (#2); `approval-dies-with-daemon` (fake, VM job green), kernel test `i6_generation_transactions_are_exclusive` |

## Found since the review

| Id | Finding | Status |
| --- | --- | --- |
| B-20 | A second `agent run` under a running agent's name rebinds its authority (I24) | closed: `8231a07` (main); `agent-name-collision` (fake PASS; VM job green in run 47327014197); `docs/bypasses.md` B-20 closed |
| — | Approval at a terminal had no effect on the VM harness (the `script` wrapper) | fixed in `b219d81`; confirmed on the VM: `approve-at-terminal-runs`, job `catalog (approve-at-terminal-runs)` green in run 47327014197 |
| — | Collected generations kept their build and `gen-<n>` GC roots, so collection freed nothing | fixed in `805cd1c` (main); backend test `stale_roots_are_pruned_before_a_collection` passes |

## Closed since the reconciliation

The tables above are the snapshot at `b219d81`. These have closed since,
each with its acceptance case in the same commit (rule 19(d)); every case
was checked to fail with its fix removed. Commits on `main` came before
branch protection; the rest are in PR #2.

| Id | Commit | Acceptance |
| --- | --- | --- |
| B-20 (I24) | `8231a07` (main) | `agent-name-collision` (fake, VM) |
| R03 | `20d4f2c` (main) | `override-stopped-equals-stop` |
| R08 | `4d27bce` (main) | `release-refused-leaves-incident` |
| R10 | `c6347cb` (main) | `dry-activate-exit-nonzero`, `-timeout`, `-truncated` |
| R09 | `443667e` | `unauthorized-change-does-no-work` |
| R07 | `ff11187` | `degraded-unit-loses-a-probe` |
| R02 (I25) | `af5bf42` | `floor-moves-via-watchdog`, `floor-moves-via-boot-only`, `revert-to-older-sets-no-floor` |
| S07 (tokens), C21 | `0bb8783` | `approval-dies-with-daemon` (fake, VM), `reprepared-keeps-caller` |
| S07 (I6's list) | `fa44baf` | kernel test `i6_generation_transactions_are_exclusive` |
| I7 (C1, C17) | `d9e1ed2` | `approval_recorded_by` on `approve-at-terminal-runs` |
| C14 | `ced94fa` | Verus lemma `agents_and_unattributed_are_refused` |
| C16 | `7059f7d` | `checkpoint-bad-crc`; txn test `damaged_checkpoint_is_integrity` |
| S03 | `6c8967e`, `edc849f`, `0251fb8` | `built-parking-expires`, `awaiting-boot-reminds-daily`; core test `an_expired_wait_reopens_its_incident` |
| S05 | `cfe40ba` | `ssh-session-expects-no-desktop` |
| S06 | `728cfe5` | module-eval: a 500/1000 edge rejected, 700/1000 accepted |
| C3 | `fe94ffe` | `override-over-attested-refused` |
| P23 | `8a0e523` | `residue-first-kill-teaches-stop` |
| R01, S01 | `88a984a` | `crash-publishing-before-publish`, `crash-publishing-after-publish` |
| S02 | `cd9a522`, `4e5cd1c` | `boot-only-admitted-not-confirmed`, `boot-only-repair-during-confirmation`, `boot-only-kernel-confirmed` |
| R06 | `48c3907` | `probe-trickling-endpoint` (VM); backend tests `trickling_http_has_one_total_deadline`, `a_stalled_resolver_is_inside_the_deadline`, `a_wedged_probe_does_not_hold_the_batch` |
| R05 | `7bfe155` | `posture-stops-launched-agents` (VM); backend test `no_agent_starts_while_a_failure_class_is_raised`; core test `agents_per_uid_are_limited` |
| C6, C4 | `8079c64` | `candidate-nar-mismatch-refused`; backend tests `old_build_roots_age_out`, `nar_hash_from_both_json_shapes` |
| P7, P8 | `905a06d`, `b077335` | core tests `a_write_back_queues_behind_a_generation_transaction`, `a_deferred_repair_is_deferred_in_fact` |
| P13–P17, P22, K10 | `9abea74`, `999ac42` | vm-posture subtests P14–P17; core tests `mark_good_needs_root_at_a_terminal`, `report_boot_and_posture_answer`, `a_committed_change_missing_from_the_overrides_is_lost`; `a_weaker_posture_waits_for_the_boot`, `a_lost_change_is_reapplied`, `reapply_does_what_the_original_did` (P18 already shipped) |
| C2, P9, P10, D4 | `ed1c15d` | core test `an_owner_edit_while_waiting_is_stale_when_the_window_opens`; `every_reader_is_bounded_by_bytes_max`; C22 and R09's bound verified unchanged |
| R12, R14, R15, R13 | `62fb19e`, waivers moved to `docs/deviations.md` after the owner's review | `the_accounting_checks_bite`; run-vm.sh's verdict logic exercised on a sample; the Verus check's count comparison |
| R04 | `5d9d986` | `switch-facts-from-dry-activation`; exec tests `rollback_facts_come_from_the_dry_activation`, `an_existing_generation_without_a_plan_is_refused`; `dry-activate-*` now refused with `ActivationUnknown` |
| R11, C5 | `867ffc1` | `en-i23-third-party-override-kept` (now also VM); backend tests `the_override_swap_waits_for_the_directory_lock`, `the_override_store_is_pruned`; txn tests `txn_fences_are_exclusive_and_swept_after_checkpoint`, `file_store_txn_dirs_are_exclusive` |

`4e5cd1c` also carries an owner decision (31 Oct) amending I6, §10 and §12
Concurrency: unit and device repairs run while an admitted boot-only change
awaits its confirmation, and a canonical unit that needed a repair in that
window means the change is not confirmed.

Every case above that lists the VM harness passed in one whole-catalog run
on one commit: "VM tests" run 110 on `6ad8521` (99 PASS, 2 waived
UNSUPPORTED `repair` entries, 0 not cleared; `docs/ga-status.md`). The fake
harness passes all 130 of its entries on the same commit (CI run 140).

| Found by the run | Commit | Case |
| --- | --- | --- |
| A takeover acked an op its fenced predecessor had just acked itself: `DuplicateOp`, the transaction left in flight (run 109, `crash-slow-worker-overlap`) | `6ad8521` | txn test `a_late_ack_from_the_old_owner_is_not_acked_twice`; the entry on VMs |
| P9's warning fired on nearly every VM tick | `6ad8521` | core test `a_slow_tick_is_warned` (at most one a minute) |
| The restarted daemon's startup revert stalled 15 minutes: switch-to-configuration reloaded sshd, ordered after `planarian-ready.target`, which waited on `planariad`'s own start (`systemctl list-jobs`, VM run 41288596484). Activation recoveries now run just after ready (owner decision, Nov 1; §12 and §10 amended) | #14 (`a018b08`, `21d4a8d`); the guard and windows in #15 | kernel `deferred_recovery_runs_no_activation_before_ready`, core `restart_reverts_an_interrupted_activation_after_ready`; the VM judge fails a stalled activation (shown failing on `main` without the fix, VM run 41355934489); `crash-slow-worker-overlap` reaches ready 0.3 s after the restart |

**R13, the invisibility bench** (`bench.invisibility`, run 41338935488 on
`4585982`, after MangoHud's `no_display` was found to switch off its per-frame
log). Idle, over five minutes, across every Planarian service's cgroup: CPU
0.403% of one core (target < 0.5%), resident 12.4 MB (target < 50 MB),
cgroup memory 16.5 MB, 1.55 wakeups/s. The game: Xonotic's timedemo,
software-rendered (llvmpipe), five runs per condition, interleaved, each run's
p99 from MangoHud's per-frame log (about 35,660 frames each). Median p99:
stopped 43.24 ms, idle 43.57 ms, busy 43.77 ms. Two-sided Mann-Whitney U
against stopped: idle p = 0.42, busy p = 0.22. Neither is significant at
alpha 0.01, so no measurable interference. Idle CPU is inside the target by about
20%; the earlier run with the same accounting (41334477890, whose game half
recorded no frames) measured 0.284%, so it varies run to run. `ga-status.md` takes these figures in #12's
closing rewrite.

As of 2 Nov (all closed since; see "At `eb69bd8`" below): still open, each in issue #7's lanes: §12f
*Rollbacks*, P19, C18 (#9); C10, C19, P21, P24 and the R06/P10 remainders
(#10); P11 and the module-eval assertions (#11); deviations and the closing
run (#12). S04 is docs only. §17a's Phase A proof obligations are met (I17
proved; the residue classifier under Kani).

## At `eb69bd8`: the lane tables, and the PR-stage pendings

The rows that the lane sections below left "open" or "decided", checked at
main `eb69bd8` with the evidence named at the top. Each is closed.

| Id | Closed by | Evidence at `eb69bd8` |
| --- | --- | --- |
| §12f *Rollbacks* | #26, `1f142d1`, with the owner decisions of #22 | core test `a_rollback_never_waits_for_a_window`; `rollback-repair-foreground-dependency`, `-foreground-unrelated`, `-session-loss-asks` all PASS (fake); the first of them failed until C10 landed, and passes now |
| P19 | #19, `ce55165` | `config::core_hash`; core test `the_state_carries_the_recorded_core_hash` |
| C18 | #24, `721b388` | `no_snapshot` in `core.rs`; core test `user_data_without_a_snapshot_backend_logs_no_snapshot` (no snapshot backend exists in Phase A: the record is `NoSnapshot`, as §12 step 6 says) |
| P11, scope | #25, `4575218` (the export), #75, `6f687a9` (the journal and the console) | `render.rs` flags an Exec probe from `ProbeKind::Exec`; core tests `an_exec_probe_is_flagged_in_the_journal`, `an_exec_probe_is_flagged_in_the_console_and_status` |
| C10 | #21, `1371314` | `DerivedFacts.disruption` is a set (`Disruptions`); property `the_disruption_is_every_touched_units_own_kind` and exec test of the §11 floors (`derive_props.rs`, `tests.rs`) |
| C19 | #29, `ff6f426` | property `every_edit_to_an_entry_touches_the_manifest` (`derive_props.rs`) |
| P21 | #32, `d151b5d`, `c142215` | `the_conformance_matrix_covers_unbind_and_cancel`; `MemStore` keeps unsynced writes apart (`store.rs`) |
| R06 remainder | #23, `524c927` | `ProbeResult::Abandoned`; probe tests `a_straggler_is_abandoned_and_its_own_timeout_stays_timeout`, `a_wedged_probe_does_not_hold_the_batch` |
| P10 remainder | #18, `33294f7`, `6f2a407` | `rate_props::a_measurement_runs_at_its_rate_unless_asked` (`state/src/tests.rs`); ledger C16 |
| P24 | decided; declared | `nix/module.nix` declares `wireplumber` beside `pipewire`; the `module-eval` check runs in the `nix` job |
| the module-eval assertions (#11), deviations and the closing run (#12) | the `nix` job of CI builds `module-eval`, `raw-units`, `gym-vm-eval` and `bench-lib` on every push | run 47432287684; the closing runs are the catalog 47327014197 and the fake catalog (140 of 140 PASS) |

The pendings in the netwatch sections at the end of this file ("remain
pending", "pending execution", "this PR does not call B-22 closed") were
about PR heads that have since merged: #70, #71, #74, #75 and #78 are merged,
the ledger rows for them (N12, N16, N17, N22, N23 and D17 to D21) are
**covered** (`docs/regression-ledger.md`), and the whole VM catalog passes
(run 47327014197, 129 of 129, with `vm (vm-netwatch)`). B-27, which one of
those sections calls open, was closed by #83 (`docs/bypasses.md`). Within this
file nothing stays open; the bypass register (`docs/bypasses.md`) has 12 open
rows, none of them High (`planarian-gym verification`: Medium B-4, B-8, B-9,
B-10, B-18, B-19, B-22, B-23 and B-26; Low B-28, B-29 and B-30), and this file
names one of them, B-22 (Medium; hostname proxies, proxy settings outside the
listed files and a local DNS proxy's upstream configuration fail open, and are
documented as such). Those rows are the register's, not rows of this file.

## Reviewer: P21 acceptance tests (#10), 2 Nov

Written from §17a (the assumptions the proofs rely on include "the journal's
fsync is durable"), §18.12 (`fake-assumptions-conformance`: the fake is a
second implementation of each, and the matrix covers each mutating call under
Partial, Unknown and Fenced) and §12 (the journal is "fsync'd"), on
`review/lane-change-path-p21`.

- `crates/gym/src/tests.rs::the_conformance_matrix_covers_unbind_and_cancel`:
  `MATRIX` has `unbind` and `cancel`, and `conformance::injected` passes for
  each under every outcome (it already fails if the entry never makes the
  call). On `main`: "unbind is not in the conformance matrix".
- `crates/txn/tests/memstore_sync.rs`: `MemStore::crash()` (power loss) keeps
  exactly what the last `sync` covered: an unsynced write is gone, a synced one
  survives, a journal-appended record survives and replays. On `main`: does
  not compile (no `crash`; `sync` is a no-op).

Not tested, by nature: `conformance.rs`'s comment that no fake-harness entry
makes `cancel` or `unbind` must go once the matrix covers them.

## lane-nix (#11): reconciliation, 2 Nov

Read #11 and its owner decision (P24, 1 Nov), this file, `nix/module.nix`,
`nix/posture.nix`, `nix/tests/eval.nix`, and the pinned nixpkgs
(`1f607aa`, nixos-26.05) greetd and systemd-lib modules.

| Item | Found | Doing |
| --- | --- | --- |
| P11 | `probeJSON` exports an `Exec` probe as `kind.Exec` with nothing else marking it; §9 wants it flagged. `Export` and `ProbeDef` have no `deny_unknown_fields`, so an added key is read as before | flag it in the export; assert in module-eval |
| P13 | The greetd module aliases `display-manager.service` to `greetd.service` and sets `services.displayManager.enable = mkDefault true`. So with greetd, `principalUnits` lists both names and the posture defines a second, `ExecStart`-less `display-manager.service` unit; systemd-lib's alias `ln -sfn` overwrites its file, so the built tree is right by order of operations only (checked: `display-manager.service -> greetd.service`). The reference configuration hits this (cosmic-greeter runs on greetd). "`displayManager.enable` unset" never holds with greetd | order `display-manager.service` only when greetd is not enabled; `greetd.service` when it is; assert in module-eval that no stray unit is defined |
| module-eval | Asserts neither the greetd ordering, the posture's SSH group, nor the Exec flag. The SSH rule lives in the `respond` script (`AllowGroups ${adminGroup} root`), reachable at eval only through the script's text | the three assertions (reviewer's case first) |
| P24 | `wireplumber` is in `userControllable.units` and has a canonical probe, but no default unit, so nothing watches it | declare it per the owner decision; assert in module-eval |
| posture comment | `posture.nix` said in-budget restarts keep planariad activating, so the target stays up. Run 41288596484 shows otherwise: each SIGSEGV in vm-posture logs `Stopped target Planarian is ready` with no `OnFailure=`; in crash-slow-worker-overlap the SIGKILL drops the target and a restart of the restarting unit raises Absent through `ExecStopPost` (result `success`) | comment corrected; ordering unchanged (I20; any change is the coordinator's) |

## Reviewer: P11 module-eval case (#11), 2 Nov

Written from §9 ("`Exec` probes … are flagged") and the coordinator's key
decision (each exported probe carries `flagged = true` iff its kind is Exec,
the key absent otherwise), on `review/lane-nix-p11`. `nix/tests/eval.nix`
gives `gym-db` an Exec probe and asserts: an Exec probe is exported (so the
check is not vacuous); every exported Exec probe has `flagged = true`; no
other exported probe has the key. On `main`: the build throws "every exported
Exec probe carries flagged = true".

lane-nix, P11 (2 Nov): `probeJSON` in `nix/module.nix` adds `flagged = true`
to an exported probe whose type is `exec`, and nothing to the others. The
reviewer's case above fails on `main` ("every exported Exec probe carries
flagged = true") and passes with it. No Rust reader denies unknown fields, so
`Export` and `ProbeDef` read the key as before; the gym VMs' own Exec probes
(`snd-hda0-driven`, `pipewire-has-a-card`, `wifi-associated`) carry it on
real machines.

| Item | Found | Doing |
| --- | --- | --- |
| P11, scope (review 5731300056) | P11 flags the export only. §9's "flagged in the console and the journal" was still open at 2 Nov: neither showed an Exec probe today. The Rust readers are to show it from `ProbeKind::Exec`, not from the `flagged` key | no code in P11; was open for the console and daemon lanes (closed by #75) |

## lane-daemon (#9), reconciled 2026-11-02 at `47caca7`

| Id | At `47caca7` | Evidence at head | Work |
| --- | --- | --- | --- |
| §12f *Rollbacks* | was open at `47caca7`, partly | `exec::schedule` parks any generation candidate in `Built` while `Foreground` holds, and a session-disturbing one whose source is not User/Intent while a session is in use: a diagnoser `Rollback` is parked in both cases, which §12f forbids. User/Intent rollbacks already skip the idle-session wait, but still wait under `Foreground`. `Core::repair_one` already skips, under quiet mode, incidents whose target fails `foreground_depends_on` (P8), so an unrelated repair rollback is not submitted and its budget does not advance. The §11 session-loss floor (`policy` AskFirst) is applied before `schedule`, so a repair rollback that ends a session is already parked for approval, not run. `Reverting` runs inside `Kernel::run` and is never deferred. A repair rollback submitted while another generation transaction is live (one waiting in `Built` counts, I6) is refused `busy` by the ledger, not held | one PR: `schedule` treats a diagnoser `Rollback` as a repair; the repair loop holds a generation repair while a generation transaction is live; the three acceptance cases |
| P19 | was open at `47caca7` | `Core::context` sets `core_hash: Hash::ZERO`; the record exists (`nix/posture.nix` installs `/etc/planarian/core.sha256`, which `planarian-recovery` checks) but `planariad` never read it | filled from the record: `config::core_hash`, set by `main.rs` after `Core::start`; core test `the_state_carries_the_recorded_core_hash` |
| C18 | was open at `47caca7` | no `SnapshotBackend` is wired in Phase A (the trait exists in `schema::backend`; nothing implements or calls it), so every `UserData` transaction meets the unsupported case; nothing records `NoSnapshot`. Step 6 sits between `Kernel::prepare` and the run, in `exec::submit`/`approve`; `schedule` is the point both reach | one PR, in the daemon's executor log (`LogRecord`) |

## lane-change-path (#10), reconciled 2026-11-02 at `47caca7`

Owner decisions in force (issue #10 comments, 1 Nov): R06 follows §10 as
written, with one `ProbeResult` variant allowed in `crates/schema`; P24
declares wireplumber (lane-nix, #11).

| Id | Status at `47caca7` | Evidence | Crosses lanes |
| --- | --- | --- | --- |
| C10 | was open at `47caca7` | `exec/src/derive.rs:46` folds `restart_disruption` with `max`; `Disruption`'s `Ord` (`schema/src/unit.rs:128`) ranks ConnectivityLoss over DataInterruption and DataInterruption over SessionLoss, so ConnectivityLoss + DataInterruption keeps only ConnectivityLoss and a seated user escapes the DataInterruption floor (§11) | yes: `DerivedFacts.disruption` is one `Disruption` in `schema/src/transition.rs:173` and in SPEC §5 (`pub disruption: Disruption`); read by `policy` (floors in `lib.rs` and the Verus `proofs.rs`), `daemon/src/render.rs`, `gym/src/metrics.rs`, `tray`, `txn` tests |
| C19 | was open at `47caca7` | `touches_manifest` (`derive.rs:104`) compares `edges`, `sensitivity`, `restart_disruption`, `synonyms` and User probes of units present in both; not `desired`, `systemd_restart`, `startup_grace`, `runtime_repair`, `stops_are_faults`, added or removed units, nor `user_units` at all | no |
| P21 | was open at `47caca7` | `gym/src/conformance.rs:20-21` says `cancel` and `unbind` are made by no fake-harness entry, and the matrix omits them; the "Journal fsync is durable" contract cannot fail because `MemStore::sync` (`txn/src/store.rs:167`) is a no-op and a drop loses nothing unsynced. The fake's `cancel` and `unbind` already honour `World::inject` (`fake/src/lib.rs:919`, `:1057`) | yes: `conformance.rs` is in `crates/gym`, `MemStore` in `crates/txn` |
| R06 remainder | was open at `47caca7` | `run_batch_with` (`backends/linux/src/probe.rs:271`) maps a straggler to `ProbeResult::Timeout`; §10 says "recorded `Unknown` and abandoned" | yes: a new variant breaks the exhaustive match in `daemon/src/render.rs:99`, and `daemon/src/core.rs:1189`, `:1325` match `Timeout \| Error(_)` and must also take it |
| P24 | decided | `share/canonical.json:81` keeps `wireplumber`; the declaration is lane-nix's (`nix/module.nix`) | lane-nix |
| P10 remainder | was open at `47caca7` | `SideEffects::Measurement { per }` is read nowhere; the scheduler's `interval` (`state/src/lib.rs:174`) ignores it. §10 binds it to the cadence scheduler only; runs on request (`request`, `reprobe`, Checking's fresh assembler) are not rate-limited (reviewer, #18) | no |

## lane-nix: P24, 2 Nov

| Item | Found | Doing |
| --- | --- | --- |
| P24 (lane-nix, 2 Nov) | Pinned nixpkgs: `services.pipewire.wireplumber.enable` defaults to `services.pipewire.enable`; the user unit `wireplumber.service` carries `BindsTo=pipewire.service` (and `Alias=pipewire-session-manager.service`). The gym VMs already declare wireplumber with that edge, at normal priority, so the module's `mkDefault` leaves them as they were | `nix/module.nix` declares `wireplumber` (`scope = "user"`, `Requires` on `service@0:pipewire`) when PipeWire and WirePlumber are both enabled. module-eval: present in the reference configuration with the edge, absent with WirePlumber off. Fails on `main` |

## Reviewer: P13 and SSH-group module-eval cases (#11), 2 Nov

Written from §12d ("ordered before every unit that admits a principal: the
display manager (whichever unit NixOS uses for it …)"; "*Restrict remote
access to administrators* means Planarian's administrators (root and
`planarian-admin`), not `wheel`"), on `review/lane-nix-p13-sshgroup`. The
pinned nixpkgs greetd module always aliases `display-manager.service` to
`greetd.service`. Checks in `nix/tests/eval.nix`:

- reference configuration (greetd): greetd is the DM (non-vacuous);
  `greetd.service` is after `planarian-ready.target`; no ExecStart-less
  `display-manager` unit is defined beside the alias. On `main` the last one
  FAILS (the posture defines a stub `display-manager.service`).
- the same configuration with SDDM instead: `display-manager.service` is a
  real unit and is after the target. Passes on `main` (guard).
- SSH: the `planarian-respond@` script writes at least one `AllowGroups` line;
  every such line is `AllowGroups planarian-admin root` and never names
  `wheel` (read from the script, IFD); sshd's `extraConfig` includes
  `/run/planarian/sshd/*.conf`. Passes on `main` (guard); a mutation writing
  `wheel` fails it.

| Item | Found | Doing |
| --- | --- | --- |
| P13, module-eval (lane-nix, 2 Nov) | As reconciled above: with greetd on, `principalUnits` listed both `display-manager.service` and `greetd.service`, so the posture defined an `ExecStart`-less `display-manager.service`; the built tree came out right only because systemd-lib's alias `ln -sfn` runs after the unit links | `nix/posture.nix` orders `greetd.service` when greetd is enabled, else `display-manager.service` when NixOS runs one. The reviewer's case passes unedited: greetd ordered, no stub beside the alias, SDDM's `display-manager.service` ordered, and the SSH group (`AllowGroups planarian-admin root`, never `wheel`; the drop-in included) asserted. The module-eval assertions task closes with it |

## Reviewer: C10 acceptance test (#10), 2 Nov

Written from §11's global floors only (`review/lane-change-path-c10`).
`crates/exec/src/tests.rs::each_disruption_keeps_its_own_floor`: a seated
administrator's Rollback restarts a ConnectivityLoss unit (no floor for a
local caller) and a DataInterruption unit (AskFirst unless it is the caller's
own session). On `main` it commits without asking: `max` over `Disruption`'s
order keeps ConnectivityLoss and the DataInterruption floor is lost. The
control (the ConnectivityLoss unit alone) runs on `main` and must keep
running. The test asserts the decision (Parked), not the representation of
the combined disruption.

## Reviewer: C10 catalog case (#10, against #21), 2 Nov

Written from §11's global floors (`review/lane-change-path-c10-case`), at the
coordinator's request against `main` plus #21 (`core/disruption-set`).
`disruption-each-kind-keeps-its-floor`: a seated administrator's Rollback
restarts a ConnectivityLoss unit and a DataInterruption unit (fixtures
`gym-tunnel`, `gym-sync`, both Routine; step `restarts_on_switch`, fake only).
It must carry both kinds and ask. On `main`: FAIL, committed without asking,
disruption ConnectivityLoss only. Control
`disruption-connectivity-alone-seated-runs` (the ConnectivityLoss unit alone)
passes on `main` and must keep passing.

### lane-change-path: C10 and the already-failed rule (#27), 2 Nov

| Id | Status | What closes it | Case |
| --- | --- | --- | --- |
| C10 | closed by #21 (the set type, floors per member) and #27 (`unit_facts` inserts every unit's `restart_disruption`) | §11 global floors, each applied to its own kind | exec `each_disruption_keeps_its_own_floor`; catalog `disruption-each-kind-keeps-its-floor` (FAIL on `main` + #21, PASS here), control `disruption-connectivity-alone-seated-runs` |
| §11 already-failed rule | closed by #27 | §11 as amended in #22 (owner decision, Nov 2): "A unit that has already failed (observed `Failed`, or not running while it is desired running, when the facts are derived) contributes no disruption of its own ... Every other unit the transition touches still contributes its own." `derive.rs` `already_failed` reads the observation passed to that derivation (`DeriveInput::state`), so it is current at proposal, at approval and before Activating; status `Failed`, `Stopped` or `Absent` while desired Running and expected. `Unknown` (Timeout, Error, Abandoned), Degraded, Transitioning and overridden units still contribute | exec `an_already_failed_unit_contributes_no_disruption`, `an_unknown_unit_still_contributes_its_disruption`, `a_unit_recovered_before_approval_asks_again` (the reviewer's) |

## Reviewer: C19 acceptance test (#10), 2 Nov

Written from §9 (a manifest entry is `desired`, `edges`, `sensitivity`,
`restartDisruption`, `probes`, `synonyms`; the manifest is Security) and §11's
ApplyChange row (AskFirst when `touches_manifest`), plus issue #10's C19 field
list, on `review/lane-change-path-c19`. `crates/exec/src/derive_c19_tests.rs`
(hooked from `derive.rs`) edits one field of one entry at a time:
`desired` status and condition; `systemd_restart`, `startup_grace`,
`runtime_repair`, `stops_are_faults`; an added and a removed unit; a user-scope
entry's field, an added and a removed user-scope entry. Each must touch the
manifest. Controls: an identical manifest does not; the fields already covered
(synonyms, restart_disruption, sensitivity) still do. On `main`: 4 of 6 fail
(desired, the exported fields, added/removed, user scope).

### lane-change-path: C19 (#10), 2 Nov

| Id | Status | What closes it | Case |
| --- | --- | --- | --- |
| C19 | closed by this PR | `derive.rs` `touches_manifest` compares every entry whole (canonical probes left to `touches_canonical`), system and user scope, and an added or removed entry; it had compared only `edges`, `sensitivity`, `restart_disruption`, `synonyms` and user probes of units present in both | reviewer's `crates/exec/src/derive_c19_tests.rs` (4 of 6 fail on `main`; all pass); fake verdicts unchanged |

### lane-change-path: P21 (#10), 2 Nov

| Id | Status | What closes it | Case |
| --- | --- | --- | --- |
| P21 | closed by this PR | `MemStore` keeps an undo log of log writes since the last `sync`: `sync` makes them durable, the new `crash()` (a power loss) undoes them, so the fake's "Journal fsync is durable" contract can fail. `conformance::MATRIX` adds `unbind` (`drv-bind-fails-restores-previous`: a failed bind's revert) and `cancel` (`crash-job-outlives-drain`: an unanswered activation's jobs), each under Partial, Unknown and Fenced; the comment that no fake entry makes them is corrected. The fake's `unbind` and `cancel` already honoured `World::inject` (`fake/src/lib.rs`), so `crates/fake` is unchanged | reviewer's `crates/txn/tests/memstore_sync.rs` (did not compile on `main`) and gym test `the_conformance_matrix_covers_unbind_and_cancel` (failed on `main`); both pass |

## lane-daemon: #35 part 1, network security fails closed (§12d, the daemon's half), 2 Nov

Built on lane-nix's `lane-nix/network-hold` (#36, `3530716`: the hold unit and
script, `OnFailure=`, the export's `holds`/`hold_allow`, and the reviewer's
`vm-netsec`) and #34 (`2ab358b`: §12d's text, `restarts_held_unit` in
policy). Grants (coordinator, Nov 2): the hold calls in `schema::backend`,
`backends/linux` and the fake; the `HoldApplied`/`HoldLifted` records and the
fold in `crates/txn`; `UnitDef.holds`/`hold_allow`/`hold_interfaces`; the
interim `restarts_held_unit` rule in derive; `vm.yml`'s `vm-netsec` line.

| Item | At the base | Work |
| --- | --- | --- |
| The daemon knows which units hold | `UnitDef` had no such field; the export carried `holds` | `UnitDef.holds`, `hold_allow`, `hold_interfaces` (serde default; read straight from the export) |
| A held unit restarts at once | policy reads `restarts_held_unit`; derive always set it `false` | `derive::stop_fact`: `holds && no override && (already failed \|\| an unattributed stop)`, marked INTERIM (B-21) |
| Apply, alarm, lift, notify | nothing in the daemon | `Core::network_holds` each tick, before incidents open: journal `HoldApplied` (`OnFailure` if the host already holds it, else `Daemon`, then `hold`), alarm once; journal `HoldLifted` and `lift_hold` once Running with every Readiness probe passing; when repair has given up, the hold stays and administrators are told once |
| The hold survives planariad | — | `Ledger::holds()`, from an append-only `hold_events` log (no new trusted helper), is the source of truth; reconciled with the host's `held` each tick, failing closed |
| `planarian hold release` | — | an attested `Override` on `planarian-hold@<unit>` through the executor; the hold unit has a never-expected def carrying the held unit's sensitivity, so a non-administrator's release is AskFirst with an Administrator approver; on commit, journal `HoldLifted` and write the release marker (`boot` by default) |
| Bypass register | — | X-13 (accepted): a posture response without `Prepared` or a lease; I15, I21 |

## Reviewer: §12f *Rollbacks* acceptance cases (#9), 2 Nov

Written from §12f (*Rollbacks*, *Quiet mode*), §11 global floors and §13
ordering only, before the builder's code (`review/lane-daemon-12f-rollbacks`).

| Case | On `main` | Why |
| --- | --- | --- |
| `rollback-repair-foreground-dependency` | FAIL | no Rollback runs: the Wi-Fi repair chain parks at its first step (below) |
| `rollback-repair-foreground-unrelated` | PASS | the repair loop already skips non-dependency incidents under quiet mode; the case guards it |
| `rollback-repair-session-loss-asks` | PASS | the Rollback is already AskFirst/SessionLoss and pending; the case guards it against a "repair skips the floors" regression |

Test vocabulary these needed, added on the review branch (it crosses into
lane-gym's `crates/gym/src/**` and lane-change-path's `crates/fake/**`;
the coordinator decides whether it stays there):

- `break_in_generation {unit, generation, switch_restarts?}` (fake only): a
  committed generation's flaw that shows once it is live; restarts cannot fix
  it, a switch away from that generation does.
- fixture `service:gym-printer` (Routine, Brief): a unit no foreground work
  depends on.
- `[[txn]] count = 0` with `while_foreground = "<session>"`, and incident
  `budget_steady_while_foreground`. Both shown to bite: added to
  `quiet-repair-not-deferred` (a repair that is not deferred), both fail.

Open, for the owner (decided in #22, 2 Nov; the later table shows how): under §11, a diagnoser-proposed change with
ConnectivityLoss is AskFirst ("a `SetRuntimeOption` Wi-Fi change proposed by
the diagnoser ... ask"), and §12f says the floors apply to a repair rollback.
A Rollback that restarts NetworkManager is ConnectivityLoss (§11's own gym
case). So the English of `rollback-repair-foreground-dependency` ("the
rollback runs at once") cannot pass as written without a decision; on the
fake today the chain does not even reach the Rollback, because the in-place
Wi-Fi repair parks at AskFirst. The case is written to the literal English
(runs during Foreground, no approval step) pending that decision.

## lane-daemon: §12f *Rollbacks* (#9), 2 Nov

Built against the owner's decisions of 2 Nov (PR #22) and the reviewer's
cases above, at `main` `f470cc1`.

| Rule | Change | Evidence |
| --- | --- | --- |
| A User/Intent `Rollback` runs at once, also under `Foreground` | `exec::schedule`: a `Rollback` from User, Intent or the diagnoser never waits in `Built`; the §11 floors were applied before it, so one may still be parked for approval | core test `a_rollback_never_waits_for_a_window` (fails on `main`) |
| A diagnoser `Rollback` is a repair, never parked in `Built` | the same | the same test; `rollback-repair-session-loss-asks` (AskFirst, pending) |
| Under `Foreground`, an unrelated repair rollback is not submitted, budget unchanged | unchanged: `repair_one` already filters by `foreground_depends_on` | `rollback-repair-foreground-unrelated` |
| I6: a rollback of any source, at the moment it is about to run (admitted, and approved if it asked), withdraws what waits in `Built`; each is prepared again once the rollback is terminal, keeping its parking start; one past `Built` is waited for; one parked for approval in `Prepared` is left alone (owner and coordinator, Nov 2) | `exec::schedule`: before running a rollback (User/Intent `Rollback` or `planarian undo`'s `Revert`, or the diagnoser's `Rollback`), `Kernel::reject(id, Interrupted)` on each waiting transaction; the ledger's I6 `compatible` admits a `Prepared` rollback beside a `Built` one, so nothing is withdrawn earlier. `Core::note_withdrawn` keeps each one's proposal, caller and `waiting_since`; `prepare_again` (shared with the restart path) re-links a diagnoser repair to its incident and restores the parking start (`keep_waiting_since`). The repair loop already does not run while a transaction is past `Built`. No `crates/txn` change | core tests `a_parked_rollback_withdraws_nothing_until_approved`, `undo_withdraws_a_waiting_update_and_runs`, `a_refused_repair_rollback_withdraws_nothing`, `a_repair_rollback_leaves_a_parked_update_alone`, `a_repair_prepared_again_keeps_its_incident` |
| `Reverting` never deferred | unchanged (`Kernel::run`) | — |

`rollback-repair-foreground-dependency` stays FAIL until lane-change-path's
derive change (§11: a unit already failed contributes no disruption) lands:
the Wi-Fi repair chain still parks at the ConnectivityLoss floor before it
reaches the Rollback. The case is not edited.

### lane-daemon: the withdrawal survives a restart (#26 review at `2cba51e`), 2 Nov

At `2cba51e`, `Core::withdrawn` lived only in memory. The startup re-prepare
took only transactions that recovery interrupted, and a withdrawn one is
already terminal. So a restart between the withdrawal and the next tick after
the rollback lost the update, even though the notice said it would be
prepared again. The reviewer's case is
`a_withdrawn_update_is_prepared_again_after_a_restart` (7b5cb65, unedited).

The fix: each fact is atomic with the record that makes it true, and no new
record kind is added (coordinator, Nov 2).
- `Record::Advance.withdrawn_for` (serde default) is written by
  `Kernel::withdraw` from `exec::schedule` and folded into
  `TerminalTxn.withdrawn_for`.
- `Transaction.prepared_again_from` (serde default) is set only through
  `Executor::submit_again`, which only the daemon's `prepare_again` calls.
  It is not in `Proposal`, so no caller can name a withdrawn transaction. It
  is folded into `TerminalTxn.prepared_again_from`.
- At start, `withdrawn` is rebuilt as the withdrawn terminal transactions that
  no live or terminal transaction names. It is deduped against the restart
  re-prepare set.
- `apply_advance` passes the new field to `archive` (`external_body`), so
  the proof's obligations are unchanged.

Tests:
- daemon: `a_withdrawn_update_prepared_again_is_not_prepared_twice_after_a_restart`
  and `an_ordinary_submission_prepares_nothing_again`;
- daemon: `records_journaled_before_the_withdrawal_fields_decode`, literals of
  main's Advance, Prepared and checkpoint `TerminalTxn`;
- txn: `withdrawal_links_replay_and_survive_compaction`.

## lane-daemon: #35 part 2, approvals show the change (§16), 2 Nov

Reconciled at `main` `9f18fe7` against #35 and #34's §16 text. The
coordinator granted `crates/ipc` (`Pending.diff`) and `crates/console` (the
view) to this task.

| Item | At `9f18fe7` | Work |
| --- | --- | --- |
| The diff is computed by the core | `facts.config_diff` (base override → candidate override, from `derive`) exists; per-option sensitivity is `Tables::option_sensitivity` | `approval::diff` builds `ApprovalDiff { options: [OptionChange { path, old, new, sensitivity }], removes }`, Security and External first, for generation transitions only |
| A diff that differs at approval does not apply | `exec::binding` hashes the whole `DerivedFacts`, `config_diff` included: a re-derived difference re-binds and asks again. The diff itself is fixed by the two override hashes recorded at Prepared, so it can differ only if the override file changed, which the approval's stale check refuses (`Stale`) | no new mechanism; core test `an_approval_shows_its_diff_and_a_changed_diff_does_not_apply` |
| Shown in `planarian approve`, the console and the notice; structured for agents | not shown anywhere; `Pending` had `facts` only | `Pending.diff` (serde default); `planarian approve [--json]` lists pending changes with their diffs (read-only, no TTY or root); `approve <hash>` prints the diff above its result; `status` and the console's banner show it; the notice and the `NeedsApproval` response carry a one-line summary (`ApprovalDiff::summary`) |
| The units it would remove or stop | not in `DerivedFacts`; `removes_sensitivity` is #34's | `removes` is filled from `facts.removes` once #34's derive change lands (coordinator, Nov 2); empty until then |
| Journal compatibility of `removes` (#37 review at `f7e2dc3`) | main journals `DerivedFacts.removes: Vec<UnitId>` (since 4bb9c99) inside `Prepared`; `f7e2dc3` changed it to `Vec<(UnitId, Sensitivities)>`, so a record main wrote would not decode. No journaled type uses `deny_unknown_fields` | `removes` keeps main's form; `#[serde(default)] removes_each: Vec<Sensitivities>` runs parallel to it, filled by `removed_units` from the decision's lookup. The display takes `removes_each[i]` when the lengths match, else `removes_sensitivity` for each with a note (`approval::removed`). Literal fixtures of main's form, `DerivedFacts` and a whole `Prepared` record, decode; policy test `removed_units_and_their_own_sensitivities_do_not_move_a_decision` (I14). `approval_diff`'s unused `defs` is gone |

## lane-nix: #35 part 1, network security fails closed (2 Nov)

Read #35 and §12d on #34's branch (`ccr-c64ddb68-a5g3k5`), `nix/module.nix`, `nix/posture.nix`, the gym VM, and the pinned nixpkgs nftables, firewall, sshd and wg-quick modules. Design approved by the coordinator (2 Nov); interface sent to lane-daemon.

| Item | Found | Doing |
| --- | --- | --- |
| Which units | The shipped table gives VPN units (`wg-quick-*`, `wireguard-*`, `openvpn-*`, `tailscaled`, `strongswan`) `Security` only, so by §12d's rule ("Security and External") no unit is a network-security unit by default but the firewall | raised with the coordinator; the module keys on the rule; the shipped default is unchanged pending that decision |
| The table | `flushRuleset` is off by default in the pinned nftables module, but when set every reload flushes every table, the hold's included | `planarian-hold@<unit>` (core script, in `coreFiles`) builds `table inet planarian-hold`, priority raw, policy drop; re-applied by a drop-in on nftables.service's ExecStartPost and ExecReload |
| Administrator sessions | `meta skuid` would keep every SSH session (sshd's accepted sockets are root's) and every root daemon | snapshot at apply: sockets of processes in the scope of a logind session of root or `planarian-admin`, matched by exact tuples (a flow from before the hold may have no conntrack entry to mark). New connections are refused, so the snapshot is the whole set |
| OnFailure= | `systemd.services.<x>.onFailure` would define a stub unit for a declared unit the system does not define (P13's lesson) | drop-ins in a package, `<unit>.service.d/50-planarian-hold.conf`, inert for an undefined unit |
| WireGuard fixture | NixOS's wg-quick units are oneshots: nothing to kill, and a kill would not fail them | `wireguard-gym`, a wireguard-go daemon unit to the upstream node, for `netsec-*` entries only (no other entry gains a watched unit) |
| Owner decisions (2 Nov, through the coordinator) | The tunnel's own traffic passes the hold (a kill switch's default), so a Readiness probe across the tunnel can lift it. Which units hold: a classifier of units whose failure would expose unprotected traffic or endanger privacy, design pending; no name list | `holdAllowsOwnInterface` on by default (internal), per-unit `holdInterfaces`; the fixture's probe crosses the tunnel again. `isNetworkSecurity` stays the one switch for the classifier; until then the fixture is tagged Security and External explicitly |
| Review of #36 (2 Nov) | An activation (a repair rollback, `undo`) would stop and start running holds; B-21 described the shipped rule as pending; a dual-stack sshd shows IPv4 peers as `::ffff:a.b.c.d`, so administrators' IPv4 flows were filed as IPv6 and cut; the session-scope walk was unbounded | `planarian-hold@` has `restartIfChanged`/`stopIfChanged` false (module-eval); B-21 restated as the interim rule; mapped addresses are matched as IPv4 (module-eval runs the built script's snapshot parsing on sample `ss` lines); the walk is bounded (depth 4 for the scope, 4 scopes, 4096 processes: beyond them, held) |

## lane-nix: #35, which units hold (2 Nov)

§12d "Which units" on #34 (`2ab358b`): a network tool, computed at build time from its systemd configuration; a network-security unit is a network tool that is protecting traffic, by its kernel-attributed footprint (netwatch, lane-daemon). Interpretations approved by the coordinator: "can open /dev/net/tun or /dev/ppp" is an explicit `DeviceAllow=` or `Bind*Paths=`; "declares network interfaces" is the networkd netdev, WireGuard and wg-quick option trees.

| Item | Found | Doing |
| --- | --- | --- |
| Scope | Most units come from upstream unit files whose capabilities NixOS cannot see, so failing closed classifies 64 of the reference configuration's 88 system services | every network tool gets the OnFailure= hold; the hold's condition decides from the footprint: a stale or failed watch, a missing footprint, `protecting yes` or an unattributed change hold; a fresh watch and `protecting no` skip. Templates and instances are classified like any unit (coordinator: excluding them would fail open on `openvpn@`-style VPNs); the drop-in names the hold `planarian-hold@%N`, the failed unit's own name, `@` included. Planarian's own units (their own posture) are not classified |
| Interim firewall name | removed: the firewall is a network tool from its configuration | B-21 closed |
| Before netwatch | with no watch heartbeat every network tool's failure holds | this must not merge before netwatch writes footprints (raised with the coordinator) |
| Evaluation cycles | The network-tool rule reads every service's `serviceConfig`, whose keys depend on its `script`: the package scan (`inspected`) would read the drop-in package, and the gym's `gym-owner` script carries the whole export | the scan leaves out the drop-in package by a marker; the gym's shim facts drop the network-tool fields (the daemon reads them from the running generation's export.json) |
| wireguard-go's exit | it exits cleanly when wg0 is deleted, so the unit would not fail | the fixture's ExecStart exits 1 whenever wireguard-go exits on its own; a stop is still clean |
| Review of #38 (2 Nov) | Three fail-open gaps: a footprint never re-confirmed could be trusted forever; an unattributed change charged to no unit held nothing; Planarian's units were excluded by a `planarian` name prefix, so a foreign `planarian-*` VPN was unclassified | each footprint carries `at <unix-seconds>`, refreshed with the heartbeat and stale past 30 s (hold); `/run/planarian/footprint/.unattributed`, while present, holds for any network tool; the exclusion is the module's declared set (`ownUnits`), and module-eval classifies a foreign `planarian-test-vpn`. Capabilities acquired through setuid or file capabilities: parked with the owner |
| Re-review of #38 (2 Nov), optionals | `ownUnits` was an option, so one owner definition could replace the set and exclude a VPN; footprint and heartbeat timestamps were wall-clock, so a clock stepped back made a stale one read fresh | the set is a value (`nix/own-units.nix`) both modules import, and module-eval asserts no such option exists; `.watch` and `at` are CLOCK_BOOTTIME seconds (`/proc/uptime`), fresh only from 5 s ahead to 30 s old (contract change sent to lane-daemon) |
| Release expiry (coordinator, 2 Nov) | a release's `--until` was wall-clock only, so a clock stepped back lengthened an unprotected window past the administrator's choice | the marker is `boot`, or `<unix> <boottime>`; it expires at whichever passes first; anything else holds (module-eval runs the built script's condition on every case; format sent to lane-daemon) |
| netwatch's object (lane-change-path, 2 Nov) | the derivation installed the first file in cargo's release directory, cargo's empty `.cargo-lock`: a 0-byte netwatch.bpf.o | it installs the crate's `[[bin]]` (`netwatch`), and the build fails unless the object is non-empty ELF with e_machine 247 (eBPF) |

## lane-nix: the staging test that ran nowhere (3 Nov)

Reconciled at `main` `1fc3589` against prop-auditor's audit (the "Tests that may not run" section on #59) and the coordinator's scope (3 Nov): `nix/package.nix`, and this one test's skip guard in `crates/backends/linux`.

| Item | At `1fc3589` | Work |
| --- | --- | --- |
| `nixos::tests::git_owner_edit_after_staging_is_stale` | Skips unless nix-hash and git are both on PATH. The rust job has no nix-hash, and `checks.package` has `nativeCheckInputs = [ nix ]` and no git, so it runs nowhere. libtest hides a passing test's stderr, so its log line reads `ok` either way | `nativeCheckInputs = [ nix git ]`. The package's `preCheck` sets `PLANARIAN_REQUIRE_NIX_GIT_TESTS=1`, and while it is set the guard panics instead of skipping (netwatch's pattern). Shown in a one-off `--show-output` build of the package: it runs and is ok, with no SKIPPED line. With git removed, it fails with the guard's message |

## lane-nix: Decision B, gainable capabilities (3 Nov)

Reconciled at `main` `63fa26c` against the owner's Decision B (handoff from the previous lane-nix) and §12d "Which units".

| Item | At `63fa26c` | Work |
| --- | --- | --- |
| Capabilities acquired through setuid or file capabilities | A unit counted only if it held CAP_NET_ADMIN or CAP_NET_RAW ambient, was root with a bounding set granting them, or had tun/ppp access. An unprivileged unit whose bounding set allows them could gain them after start, and was not a network tool (parked in the #38 re-review) | `isNetworkToolUnchecked` also counts a unit whose bounding set allows either capability (none set, or one granting them, `~` inverted) while `NoNewPrivileges=` is unset (`true`, `yes`, `1`, `on` read as set; anything else fails closed). One rule: the hold, the export's `holds` and the boot ordering all read `networkTools`, so it applies uniformly. module-eval fixtures `nt-gainable*` (tools) and `not-nnp*` (not); with the rule removed, module-eval fails on the new check. On the demo VM (`planarian-vm-text`) holdUnits goes from 71 to 72 (adds `gym-web`) |

## lane-nix: concurrent hold changes (4 Nov)

Reconciled at `main` `895eaa1` while readying #68. Independent systemd `OnFailure=` instances can apply a hold while the daemon lifts another; serial daemon calls alone do not serialize them.

| Item | At `895eaa1` | Work |
| --- | --- | --- |
| Last lift racing another apply (D16) | `build` could read an empty marker directory, then delete the table installed by a concurrent apply. The other unit remained marked held while traffic passed | The apply, lift and reapply paths take one shared `flock` on `/run/planarian/hold.lock` before marker changes, the administrator snapshot and the full nft rebuild/delete. The lock lives outside the marker directory and is never unlinked. `condition` is read-only and takes no lock while waiting for netwatch. `util-linux` is explicit on the script's PATH |
| Regression | A deterministic nft stub pauses the last lift at table deletion, then starts another unit's apply | `nix/tests/hold-concurrency.py` runs the real built script in module-eval. With the shared-lock block removed it fails `a concurrent lift deleted B's hold table`; with the lock it passes, and the competing apply does not change its marker while waiting |

Rule 18: opens no path; this serializes existing restrictions and narrows which units may fail without a hold. Rule 23: these are Nix wiring and systemd helper changes, with module-eval fixtures and a deterministic concurrent-script regression; no pure Rust fold changes. No daemon API changes. The table's Core hash changes with the script, as intended.

## lane-nix: capability spellings after independent review (4 Nov)

Review of #68 at `8c2fc06` found that `grants` split only spaces and compared names case-sensitively, omitting network authority expressed with a tab/newline, `cap_net_raw`, mixed-case names or numeric `13`. Native systemd `capability_set_from_string` confirms those spellings set bit 13. The classifier now uses `nix/capabilities.nix`: all whitespace is tokenized, names are case-normalized, decimal ids 0–40 are resolved, and unknown syntax grants authority conservatively. A single inverted assignment excludes normalized known ids. Inverted list assignments are held conservatively because their merging is not equivalent to one joined assignment. The helper's full name/id table was checked against native libcap.

Module-eval fixtures isolate held ambient authority (NoNewPrivileges true), gainable bounding authority, root's bounded authority, valid inverted exclusions and unknown/ambiguous syntax. Its finite property covers aliases and all subsets of five representative capabilities, three spellings and four whitespace separators, and asserts that the exact pre-review predicate fails the same property. This is a parser change with a property test under rule 23; B18 records it. Local Nix is unavailable, so execution of module-eval and this property is reported from the new head's CI. The reviewed hold lock and its regression are unchanged. Opens no path (rule 18).

## WireGuard kernel integration re-review (#71)

Reconciled at `f7d90e7` against the failed `vm-netwatch` job in run 41741215668, Linux WireGuard's GET_DEVICE selector and multipart protocol, and §12d. The kernel returned EBADR because the dump named no interface; synthetic replies repeated device identity in every chunk; the loader also counted its own read requests as new work. This PR now enumerates WireGuard links and selects each dump by IFINDEX, carries device identity through peer-only continuation chunks, and excludes its read-only process's events before counting external work. The property tests use independent kernel-shaped construction, and VM (s) checks a settled reader and a 130-peer live dump. Opens no path (rule 18): no new write operation or authority; the hold still fails closed on an unreadable external event or failed dump. The VM fixtures and documentation need no separate property under rule 23.

## WireGuard and namespace identity integration (#71 on #70)

Reconciled the formatted WireGuard head `d589c341` with namespace tracking at `3bdba7c5` on #68 (the repaired #70 restack). An interface rename must also rename each configuring unit's persisted WireGuard binding; its current endpoint set and both invocation histories keep their identity. The full-state final-name oracle now includes those bindings, a generated snapshot/reattach property checks changed peers under the new name, and a binding-only partial-rename mutant is rejected. VM (s) renames the real WireGuard device, changes a peer under its new name, verifies the saved binding and current endpoints directly, then renames it back. N22 records this integration regression; interrupted dumps use N21, leaving #70's N17 cache row intact.

B-27 remained open at this head (closed by #83 since): bindings accumulate and survive netwatch restart through `.state`. Neither another configuring request nor restarting the watcher clears an old same-name binding. The documented mitigation now requires reboot or an actual reset of the saved binding. This corrects the accepted limitation without changing its semantics. Opens no path (rule 18); the documentation and VM wiring need no separate property beyond the identity fold properties (rule 23). Final stacked-head Rust/Nix and VM execution remain pending CI.


## lane-change-path: DNS/proxy loop integration (#74 readiness), 4 Nov

At `10b003d`, each settings pass asks the kernel for routes, the probes
report those reads, and the next drain treats them as external work. That
starts another settings pass and keeps rewriting the heartbeat. #71's
`Event::is_own_request` filter closes the shared cause: own reads are
discarded before the effective drain count, scan triggers and idle wait.
Malformed events still count as loss and fail closed.

#74 is stacked on #71 (`e3dec50`): the loop retains the WireGuard scan and
DNS/proxy scan, with their original external-event and tick triggers. The
DNS charge stays with the virtual interface's creators and steering
routers, never the settings writer or a physical uplink's DHCP client.
`vm-netwatch` (t3) now samples heartbeat rewrites and process CPU after a
real non-loopback DNS lookup; the property and common regression are N13
in `docs/regression-ledger.md`.

B-22 combines #71's closed WireGuard half with #74's narrowed DNS/proxy
half. Hostname proxies, proxy settings outside the listed system files,
and a local DNS proxy's own upstream configuration remain uncovered and
explicitly fail open; this PR does not call B-22 or the Phase A gate closed.
This loop correction opens no path (rule 18).

### #74 independent review: scoped literals and shell assignment words

At published `6db4fa98` the reviewer found three holes inside the existing
IP-literal settings scope: numeric IPv6 scopes were treated as interface
names, scoped IPv6 proxy hosts were rejected before parsing, and trailing
shell comments or semicolons hid otherwise valid literal proxy values.

The follow-up resolves a numeric scope through the live interface map;
missing and overflowing indexes are Unknown. Plain and RFC-encoded URI
zones use the shared scoped-address parser; percent decoding is URI-only,
so a DNS scope %25 remains index 25. A literal assignment-word tokenizer
handles quotes, escapes, comments and semicolon boundaries without executing
shell or expanding variables. IPv4 scopes remain invalid, and hostname
proxies remain explicitly unsupported by B-22. Independent construction
properties and VM case (t9) cover these corrections (ledger N18–N20).
The correction opens no path (rule 18).

Re-review at `b8398360` caught the ambiguous bare proxy zone `%25`: native
curl accepts it as numeric interface index 25, while `%2525` encodes that
same index. URI delimiter decoding now requires a nonempty zone suffix
before the closing bracket. Independent owner constructions include both
index-25 spellings, plus empty and overflowing scope boundaries; a seeded
mutant restores the unconditional decoder (N19).

The final #74 candidate stacks on #71 `14f822c5` (including #70 and #68),
using initial #71 `e3dec50` as the three-way base. The loader retains
`take_cached` event identity, persisted WireGuard bindings retain their
rename fold and independent properties, and the common own-read filter
precedes all scan triggers. DNS uses fresh live names for route and scope
resolution. The combined VM keeps namespace (r), WireGuard (s), and DNS
(t) cases; the final stacked-head Rust/Nix and VM checks remain pending.

## lane-daemon: #78 netwatch gate and authorized hold release (4 Nov)

Reconciled against SPEC §12d and the coordinator’s final review of the landed
hold-release paths at `main` `895eaa1`. The kernel table remains Core; the
explicit release operation must be able to ask an administrator for every
tool, including Routine tools. No new authorization path is opened (rule 18):
all spellings still pass through the executor, including parked approvals.

| Finding | Decision and regression |
| --- | --- |
| The daemon counted every network tool as protecting traffic | Read `UnitBackend::protecting`, fail closed on Err, and retain standing journal/host holds until recovery. D17 records the gate property and catalog cases. |
| Approving a non-administrator’s release, or submitting the equivalent generic SetOverride, skipped the release marker | Run the same marker/lift follow-up for every successfully committed attested Stopped hold override; failed or re-parked work cannot release. D18 records direct/generic/approval equivalence. |
| Synthetic holds inherited Routine and refused non-administrators as Unauthorized | Give the explicit hold-release operation a Security administrator floor, independent of the tool’s tags; Core protects the table, not this explicit authorized release. D19 records tag generation and Routine end-to-end coverage. |
| Backend failures were ignored and an arbitrary override suppressed a hold | Record completion only after marker/lift succeeds; retry failures/Unknown and expired marker cleanup, including after steering ends. Match only real system-service holds with attested Stopped overrides. Keep deadlines synchronized and bound an Explicit release to next boot. D20 records the effect/lifetime/failure cases. |

Current validation is pending on the new branch head: this environment has no
Rust/Nix toolchain. The original gate mutant evidence is retained in D17;
new release/floor rows remain pending until CI and the independent review run.



### #78 final review: preserve the first timed-release bound

The independent local reviewer found that reissuing `release_hold` after a
backward wall-clock step recomputed a later boot deadline and could reopen
traffic after the original bound expired. The Linux backend now reads and
preserves the existing same-until marker, refuses an expired marker before
lifting, and latches observed wall expiry onto the boot bound. A nonblocking
marker-directory lock serializes update/removal without waiting behind a
stuck writer. The Nix condition and lift retain release markers; neither
erases the only original bound.

The daemon verifies every active timed marker on both clocks before any
reconciliation lift, including when no new OnFailure hold has appeared. A
missing/corrupt/unreadable bound fails closed: after an initial timed marker
write fails or a marker disappears, reconciliation cannot reconstruct its
original monotonic lifetime from wall time, including after daemon restart.
A fresh administrator action is needed to create a timed release in that
case; untimed releases still retry automatically. D20 carries the generated
clock/retry/restart property and the file-backed marker regressions. These
new checks and their negative runs remain pending execution on the new head.


### #78 final stack integration

The final candidate is a single-parent restack onto #79 `6796007f`, carrying
the dependency chain #68 → #70 → #71 → #74 → #69 → #75 → #79. The original
#78 source at `c9da6119` is merged against `895eaa1`; all three source snapshots
were checked against their exact Git blob identities. Parent trait/fact and
journal changes, Exec-probe flag/retry coverage, and NotPreparedAgain/Stale
handling are retained alongside the protecting gate and authorized release
changes. D17–D20 and the parent’s D21–D23 coexist; ledger counts come from
the 103 actual rows.

Package execution on `c9da6119` exposed two invalid lifecycle fixtures: a
20-second deadline was calculated before two 15-second settling transactions,
and a 10-second release expired before its own commit. The tests now give
each active release a post-settle window and assert its marker exists before
exercising expiry/cleanup. A separate regression checks expiry during settle
with and without a prior release: no expired marker is created, and stale
prior markers are removed on reconciliation. Five exact formatter corrections
from that head and the parent’s formatter corrections are retained. Final
stacked-head execution and independent review remain pending.

### #74 live resolved state format (N23)

Rust CI passed at `b53bad25`, but the first live DNS case failed on the
descendant `ded07a98` (run 41910326878, job 126856505840): the VPN owned a
`resolved` DNS object while the expected `link nwdns0` object was absent.
The per-link assertion is correct. The pinned systemd 260.5 producer saves
addresses under `SERVERS=` in `/run/systemd/resolve/netif/<ifindex>`
([link_save_user](https://github.com/systemd/systemd/blob/v260.5/src/resolve/resolved-link.c#L1293));
the parser accepted only `DNS=` and `DNS_EX=`. The flattened global file
could attribute this simple server by route, masking the missing link
context in synthetic tests.

The parser now accepts `SERVERS=`. Its saved-server adapter also preserves
the pinned producer's scope after a port (`[fe80::1]:853%7#name`), keeping
that grammar separate from proxy URI rules
([serializer](https://github.com/systemd/systemd/blob/v260.5/src/basic/in-addr-util.c#L561)).
An independent producer-format property constructs the saved record and interface map, checks the exact per-link
key and IPv4/scoped-IPv6 targets, and requires the link owner's charge
without an unscoped lookup. The seeded setting property retains legacy
spellings and mutants that ignore `SERVERS=` or drop that scope. VM
(t1)–(t9) retain their ownership and object-identity assertions; (t1), (t2) and (t7) exercise the
native per-link path. DNS diagnostics tolerate an absent footprint file
so route/resolved output still prints. Opens no path (rule 18); fresh
Rust and live VM execution remain pending.
