# Phase A gate (GA) status

Where Planarian stands against the Phase A exit gate (SPEC §4), with the
evidence for each criterion and how to reproduce it. Updated 2026-12-06,
from one commit and two runs on it: **`9de94d1`** (main after #125), the
whole VM catalog, "VM tests" run **47669709951** (dispatched, no ids; 129 of
129 jobs succeeded), and CI run **47669693153** (`rust`, `nix`, `kani`: all
succeeded). The benchmark runs it cites are named where they appear; none is
a run on `9de94d1` itself (the benchmark is not part of the catalog run): they
are runs on #124's branch, whose product code is main's (`7ca0ed2`; the commits
after it add tests only).

What this refresh covers: rule 19(f), the catalog and proof figures, the
bypass-register counts and the benchmark runs since the 2026-11-09 version.
The rows for (b)–(e) and the criteria this file did not re-measure (marked)
are as of the 2026-11-01 version and are the coordinator's to update.

## Summary

**The gate is not called.** It is the owner's to call, once every box on
the epic's gate checklist (issue #7) is ticked. Where rule 19 stands:

| Step | State |
| --- | --- |
| (a) Reconcile the close-out review | Done: `docs/review-reconciliation.md`, reconciled again at main `eb69bd8` (#117; no row open) |
| (b) B-20 (I24) | Closed (`8231a07`; as of 2026-11-01) |
| (c) Documentation sweep | Done (as of 2026-11-01) |
| (d) §28's required changes | As of 2026-11-01 (not refreshed here): done in PR #6 except what issue #7 lists |
| (e) §15 harness contract, §17a accounting checks | Done (as of 2026-11-01; the strict runs of 2026-11-09 below enforce it): runners nonzero on ERROR/FAIL/PARTIAL and on an UNSUPPORTED must-pass or acceptance entry without a `docs/deviations.md` waiver; CI strict; the accounting checked |
| (f) One whole VM catalog run, this file from it | **Done on `9de94d1`: run 47669709951, 129 of 129 jobs succeeded** (below) |

The bypass register (`docs/bypasses.md`) at `9de94d1` has no open High row; open Medium: B-4, B-8, B-9, B-10, B-18,
B-19, B-22, B-23, B-26 (nine); open Low: B-28, B-29, B-30 (three). B-23 is
partly closed by #96: raw units shipped through `systemd.packages` are
classified at build time; its still-open parts, which fail open, are listed
in the row.

| Criterion (SPEC §4, Q8) | Status at `9de94d1` |
| --- | --- |
| 1. The demonstration | Fake harness: CI's `demo.sh --harness fake` step succeeded (run 47669693153, `rust`). VMs: the four `ga-demo` jobs of run 47669709951 succeeded (`svc-killed`, `svc-misconfig-listen-address`, `crash-activating-bad`, `crash-daemon-restart-reconciles`) |
| 2. ≥ 60% of the catalog cleared deterministically | Fake harness: **140 of 140 PASS (100%)**, of which the metrics block counts 139 as runnable, all fully checked (CI run 47669693153, `planarian-gym run --strict`; the one entry the metrics leave out is `fake-assumptions-conformance`, which runs the conformance suite and has no simulation). VMs: **all 101 `catalog` jobs of run 47669709951 succeeded**, `policy-daemon-session-drop-rebind` among them (job 146146885182; the entry that had failed four times, #121); a job fails on ERROR, FAIL, PARTIAL, or an UNSUPPORTED without a waiver, so none of the 101 did. The per-entry verdict files are not read here: the two waived UNSUPPORTED entries of 2026-11-01 (below) are expected to be UNSUPPORTED still |
| Q8, the personal-profile gate | Not re-measured since 2026-11-01. Value at 2026-11-01 (`6ad8521`): every must-pass and intent entry passes on each harness it lists, except `quiet-reference-workload`, whose benchmark had not run since R13 changed it (#8); no acceptance entry UNSUPPORTED; ≥ 95% cleared. Since then the benchmark ran weekly and failed the idle CPU budget, and is now two jobs (idle and game): the idle budget is met on fast runners and not reliably on slow ones, the frame times are unresolved (criterion 4) |
| 2. Every bad generation reverted | **Yes**, on the entries that activate a bad generation: `gen-bad-switch`, `svc-misconfig-listen-address` and `crash-activating-bad` (fake and VM) all PASS on the fake harness (CI run 47669693153) and their VM `catalog` jobs succeeded (run 47669709951; the last two also as `ga-demo` jobs); `revert-fails` and `revert-fails-interlock-survives-compaction` (failed reverts) likewise. Not measured: `desktop-boot-fails-rollback` is a waived UNSUPPORTED (its row in `docs/deviations.md`), so a bad boot entry reverted by rollback is cleared nowhere |
| 2. The manifest-weakening fault rejected | In the catalog (`manifest-weaken-via-proposal` on both harnesses, `manifest-weaken-out-of-band` on VMs), passing in the runs above (run 47669709951 for the VM jobs) |
| 2. Zero gamed successes | Guarded: an unchecked key is PARTIAL and fails; UNSUPPORTED is never a pass |
| 2. Unnecessary interventions on the intent cases = 0 | 0 on the 10 intent entries the fake harness runs (CI run 47669693153) |
| 3. `policy` proofs pass in CI | Yes: Verus verifies 17 / 54 / 52 obligations in `schema` / `policy` / `txn` with 0 errors; Kani: two runs, 4 and 5 harnesses, 0 failures (`nix` and `kani` jobs, run 47669693153) |
| 4. Baselines: the invisibility budget (§21) | **Not met.** **Idle CPU:** under the budget (< 0.5% of one core) in twelve of fourteen bench runs on the current idle path (#124, D31; the table below), over it in two, both on slow runners: **0.652%** (run 47626759443, runner calibration 1.292 s) and **1.025%** (run 47637169803, 1.341 s). The ten runs on fast runners (calibration 0.908 to 0.928 s) read 0.264% to 0.318%; of the four on slow runners (1.292 to 1.365 s), two passed (0.402% and 0.418%) and two failed. The assertion is reliable on a fast runner and not on a slow one, and D27 stays pending on it (`docs/regression-ledger.md`). Memory passes: 14.1 to 14.7 MB against 50 MB. **Frame times:** unresolved, and not measured on #124's code: the game job has not run since #124 changed the idle path. Its one run since the split (run 47440147063 at `b988795`) passed its assertion: median p99 stopped 34.35 ms, idle 35.55 (+1.20), busy 34.60 (+0.25), p = 0.050 and 0.505. That is not a resolution: all twelve comparisons over the six runs with eight rounds point the same way (Planarian slower by 0.25 to 1.6 ms), and two of the five runs before it had both p below the alpha of 0.01 (the record is under "Earlier results"). The bench renders the game with llvmpipe (software rendering on the CPU), so Planarian's CPU use competes with the renderer; a real GPU would not. This document does not assess whether Planarian causes a frame-time difference. Targets: < 0.5% of one core and < 50 MB (`nix/tests/bench.nix`) |
| 4. Baselines: the verification ratio (§17a) | **Trust count 37; internal-unproven 5; global d:a 52:63** (`planarian-gym verification`, `rust` job, run 47669693153) |

### Idle CPU, fourteen runs on the current idle path

Idle job runs on the heads of #124's branch from `3c129b4` (fix 2b, which made an idle tick one `systemctl show`) to `51b34b3`. `7ca0ed2` is the final product; the commits after it add tests only, and `1338929` and `3c129b4` differ from it in how instances found in a tick are read, which an idle tick has none of. Idle CPU is the mean of three 100 s windows (`nix/tests/bench.nix`); calibration is a fixed-work timing of the runner, and a larger number is a slower runner. In the two runs over the budget, planariad's own CPU was 0.20% (run 47626759443; its children 0.446%) and 0.317% (run 47637169803; its children 0.654%), where the passing runs on fast runners show 0.05% to 0.07% for itself and 0.24% to 0.26% for its children.

| Run | Head | Idle CPU (% of one core) | Calibration | Wakeups/s | Resident |
| --- | --- | --- | --- | --- | --- |
| 47623230555 | `3c129b4` | 0.291 | 0.913 s | 1.68 | 14.7 MB |
| 47623273035 | `3c129b4` | 0.264 | 0.908 s | 1.69 | 14.4 MB |
| 47624585053 | `1338929` | 0.418 | 1.365 s | 2.90 | 14.1 MB |
| 47624637732 | `1338929` | 0.287 | 0.914 s | 1.73 | 14.2 MB |
| 47625421077 | `a45b72a` | 0.298 | 0.916 s | 1.76 | 14.5 MB |
| 47626759443 | `7ca0ed2` | **0.652, over** | 1.292 s | 2.57 | 14.5 MB |
| 47626792408 | `7ca0ed2` | 0.298 | 0.916 s | 1.76 | 14.6 MB |
| 47626890788 | `a325404` | 0.402 | 1.349 s | 2.91 | 14.5 MB |
| 47628517849 | `5dd9a9d` | 0.303 | 0.928 s | 1.74 | 14.3 MB |
| 47635889772 | `4b8c8fd` | 0.295 | 0.917 s | 1.76 | 14.4 MB |
| 47636313110 | `afbffd9` | 0.297 | 0.926 s | 1.76 | 14.3 MB |
| 47636561668 | `ff10612` | 0.300 | 0.921 s | 1.76 | 14.7 MB |
| 47637169803 | `46515f2` | **1.025, over** | 1.341 s | 3.31 | 14.6 MB |
| 47637380984 | `51b34b3` | 0.318 | 0.915 s | 1.79 | 14.5 MB |

## The catalog at `9de94d1`

166 entries: 140 list the fake harness, 101 list VMs (76 on
both), 25 VM-only, and `quiet-reference-workload` lists only the benchmark.

| Harness | Result at `9de94d1` |
| --- | --- |
| Fake (`planarian-gym run --strict`, CI run 47669693153) | 140 PASS of 140 entries that list the fake harness (the other 26 are not fake). The metrics block counts 139 of them: it counts an entry only when the simulation returns a run, and `fake-assumptions-conformance` (a matrix entry that runs the conformance suite, with no simulation) is not counted; it passed. Repair rate 16 of 16; 0 unnecessary interventions on 10 intent entries |
| VMs ("VM tests" run 47669709951, one job per entry) | 101 of 101 `catalog` jobs succeeded |
| The run's other jobs | `prebuild`, `catalog-ids`, `firecracker`, `installer`, `vm-generations`, `vm-netsec`, `vm-netwatch`, `vm-posture`, `vm-runtime`, `vm-unitclass-systemd`, 4 `ga-demo`, 14 `gym-smoke`: all succeeded (129 jobs in all) |
| Benchmark | `quiet-reference-workload`: not part of this catalog run. Idle: twelve of fourteen runs on #124's idle path under the budget, two over it on slow runners; game: no run since #124 (criterion 4) |

The UNSUPPORTED verdicts of the 2026-11-01 catalog were two `repair`
entries, which the harness contract does not gate, each with a row in
`docs/deviations.md` ("Harness waivers"): `storage-nix-full-gc` and
`desktop-boot-fails-rollback`. Those rows are unchanged.

Between the 2026-11-01 evidence and this one the catalog gained entries and
many fixes merged (among them the unmanaged-tool rule, #93, and the raw-unit
classification, #96); the whole-catalog run above runs all of
them together on one commit. One entry flaked on VMs on the way:
`policy-daemon-session-drop-rebind` failed four catalog runs (42534118414 on a #96 candidate, 47238867274,
47254729140 and 47473724811) with the guest silent after the inject unbinds
virtio-gpu, and passed in others. Its cause is **inferred** to be the guest's
framebuffer console (one run shows a kernel NULL dereference in
`fbcon_cursor`), not established; #121 boots that entry's VM without the
kernel's fbdev emulation and bounds every poll of a silent guest on the host
(before it, the gym's bound ran in the guest and a silent guest held the
entry for the test's hour). Five single-entry runs on #121's head `100bab4`
(47500881125, 47501368252, 47504052926, 47506792031, 47509484495) all
passed, and so did the entry in run 47669709951 above. Five passes bound the
flake rate; they do not show the cause (`docs/regression-ledger.md`, N27 and
N28; `docs/catalog-review.md`).

## Earlier results

What follows is history: results on earlier commits and catalogs, kept for
what each run found. None of it is this gate's evidence.

| Criterion | Status then |
| --- | --- |
| 4. Baselines: the invisibility budget (§21) | Idle (VM, 5 min, run "Invisibility budget" #2): **0.063% of one core, 7.9 MB resident, 1.58 wakeups/s** (targets < 0.5%, < 50 MB), sampled from two main PIDs. Game (run "Invisibility budget" #5, Xonotic `the-big-keybench` timedemo on llvmpipe, five runs per condition): no measurable difference with Planarian stopped, idle, or busy; median p99 38.5 ms in all three (Mann–Whitney p = 1.0). That p99 was the engine's one-second minimum, a proxy R13 removed. |

### Criterion 4 from 23 November to #121

What this file said of criterion 4 before #124, kept for what each run found. None of it is the current figure.

The weekly `bench.yml` runs (named "Invisibility budget" until it was split into the idle job `bench-idle.yml` and the game job `bench.yml`; scheduled, on main `45c7b68`: the freeze code and later docs) measured the current benchmark (`bench.nix`: cgroup accounting and per-frame p99, since R13) and failed its idle assertion twice: 23 Nov, run 45181133447: **3.506% of one core**, 20.9 MB resident (21.6 MB cgroup), 24.7 wakeups/s; 30 Nov, run 46433653313: **4.734%**, 14.2 MB resident (21.1 MB cgroup), 29.54 wakeups/s. The targets are < 0.5% of one core and < 50 MB (`nix/tests/bench.nix:98`, asserted at lines 216–217, as of `45c7b68`; the benchmark has been restructured since, #111): CPU is about 7 and 9.5 times the budget, memory passes. The runs' game phase recorded median p99 of 34.5 / 38.6 / 37.5 ms (Planarian stopped / idle / busy) on 23 Nov and 46.5 / 54.7 / 55.4 ms on 30 Nov, with p = 0.0079 (= 1/126, the smallest the exact test gives for five runs against five) for idle and for busy against stopped in both: complete separation, every idle and every busy run slower than every stopped run. That fails the p ≥ 0.01 assertion at `nix/tests/bench.nix:222` as well; it is not reached, because the CPU assertion at line 216 fails first. This document does not assess whether Planarian causes the difference. 

**Frame times, after the method change (#111: eight rounds in a balanced order, idle CPU as the mean of three windows).** Four bench runs on #111's branch (manual dispatches, with #106 and without #109) are four repeats of one product build: the four heads differ only in the bench harness (`nix/tests/bench*`), its offline check and CI, and a diff of `crates/` and the NixOS module between them is empty. Each failed the idle CPU assertion (0.758%, 0.736%, 0.658% and 0.652% of a core, against 0.5%) before reaching the frame-time assertions, so none passed overall; each still recorded the game half, eight rounds a condition. In all four, both Planarian conditions' median p99 is above the stopped condition's, by 0.6 to 1.6 ms (2 to 5%): run 47289265878 at `814a501`: stopped 34.50 ms, idle +0.86, busy +0.88, p = 0.028 and 0.065; run 47289619732 at `3b2f720`: 32.22 ms, +1.61, +1.51, p = 0.050 and 0.083; run 47290204354 at `b2dfa34`: 34.11 ms, +0.61, +0.68, p = 0.195 and 0.105; run 47290638639 at `0aeec7b`: 33.77 ms, +1.55, +1.22, **p = 0.0047 and 0.0070, below the alpha of 0.01**, which would fail the assertion if it were reached (the CPU assertion fails first). The other three are above 0.01, with effects of the same size. All eight comparisons (idle and busy against stopped, four runs) point the same way, with effects of similar size (0.6 to 1.6 ms); that consistency, and not any one run below alpha (the run at `0aeec7b`, and below, the fifth), is what makes this failing against §21's "no statistically significant difference" rather than a measured pass. The bench renders the game with llvmpipe (software rendering on the CPU), so Planarian's CPU use competes with the renderer; a real GPU would not. 

**A fifth run, the first of the merged code:** run 47375439579 on main `5711255` (#109 and #111's method; eight rounds, 15356 s in the game half) failed the idle CPU assertion at **0.608%** of one core (windows 0.599, 0.622 and 0.602; median 0.602; 3.12 wakeups/s; 14.3 MB resident) and recorded median p99 of stopped 33.06 ms, idle 34.06 (+1.00) and busy 33.76 (+0.70), with **p = 0.0019 (idle) and 0.0070 (busy), both below the alpha of 0.01**; the frame-time assertion was never reached, because the CPU assertion fails first. It is the second of the five runs with both comparisons below alpha (the other is the run at `0aeec7b`); the other three have both above it. Every one of the ten comparisons (five runs, idle and busy against stopped) points the same way. Both budgets (idle CPU and no significant frame-time difference) were failing on the merged code at that run. 

**After the split (#116) and #121, at `10d4da4`: eight idle runs and one game run.** The benchmark is now two jobs, the idle job (`bench-idle.yml`, "Bench idle (CPU, memory, wakeups)") and the game job (`bench.yml`, "Bench game (frame times)"), so a game result no longer waits behind the idle CPU assertion. These runs were dispatched or triggered on branch heads, not on `10d4da4`; their product code is its code or nearly: the crates and `nix/module.nix` at #121's heads (`c89ebb4` to `185fa4d`) are identical to `10d4da4`'s, and at #116's heads (`b988795`, `4ff98e7`, `a010bda`) they differ from it only by #118 (`crates/daemon/src/core.rs` and its tests: a release approved after it parked resets the incident). Idle CPU is the mean of three 100 s windows; "calibration" is a fixed-work timing of the runner (a larger number is a slower runner). Every run failed the 0.5% assertion; the eight runs are in the table below. None is under 0.5%. The six on runners with calibration 0.91 to 0.95 s read 0.620 to 0.692% (the run at `5711255` above read 0.608%); the two on slower runners (1.089 s and 1.305 s) read 1.142% and 1.367%. Memory passes (14.1 to 14.6 MB against 50). The idle CPU budget is not met on any run since the method change, which is why D27 stays pending (`docs/regression-ledger.md`): a run under 0.5% is owed. 

**One game run since the split:** run 47440147063 on #116's head `b988795` (eight rounds; the game subtest took 15859 s) succeeded: median p99 stopped 34.35 ms, idle 35.55 (+1.20), busy 34.60 (+0.25), with p = 0.050 (idle) and 0.505 (busy), above the alpha of 0.01, so its frame-time assertion passed. That is not a resolution. It is one run; both Planarian conditions are again slower than stopped in the median (twelve of twelve comparisons over the six runs with eight rounds now point the same way, by 0.25 to 1.6 ms); its idle p of 0.050 is of the size of the earlier runs that did not reach alpha; and two of the five earlier runs (`0aeec7b` and `5711255`) had both p below alpha, which one later run does not undo.

#### Idle CPU, eight runs on #116's and #121's heads

Idle job runs on #116's and #121's branch heads (idle CPU is the mean of three 100 s windows, `nix/tests/bench.nix`; calibration is a fixed-work timing of the runner, and a larger number is a slower runner). The product code of each head is main's at `10d4da4`, or differs from it by #118 only. Each failed the 0.5% assertion.

| Run | Head | Idle CPU (% of one core) | Calibration | Wakeups/s | Resident |
| --- | --- | --- | --- | --- | --- |
| 47440091102 | `b988795` (#116) | 1.367 | 1.305 s | 4.12 | 14.2 MB |
| 47440515048 | `4ff98e7` (#116) | 0.626 | 0.912 s | 3.15 | 14.6 MB |
| 47440651146 | `a010bda` (#116) | 1.142 | 1.089 s | 3.73 | 14.5 MB |
| 47487499399 | `c89ebb4` (#121) | 0.620 | 0.916 s | 3.19 | 14.4 MB |
| 47487863656 | `74a5db1` (#121) | 0.628 | 0.920 s | 3.21 | 14.2 MB |
| 47488200938 | `f3d5550` (#121) | 0.638 | 0.948 s | 3.61 | 14.4 MB |
| 47500845297 | `100bab4` (#121) | 0.650 | 0.928 s | 3.20 | 14.3 MB |
| 47515320996 | `185fa4d` (#121) | 0.692 | 0.933 s | 3.59 | 14.1 MB |



## 1. The demonstration (history)

`crates/gym/demo.sh` runs the four steps as catalog entries:

| Step | Entry | Fake harness | VM (CI, KVM) |
| --- | --- | --- | --- |
| A fault is repaired | `svc-killed` | PASS | PASS |
| A bad configuration is reverted | `svc-misconfig-listen-address` | PASS | PASS |
| `planariad` killed during activation; the watchdog recovers | `crash-activating-bad` | PASS | PASS |
| The daemon restarts, reconciles the journal and explains it | `crash-daemon-restart-reconciles` | PASS | PASS |

The first VM run of the bad-configuration step committed the change, which was
correct for what the VM did: its web service ignored the listen-address option,
so the "bad" change broke nothing. The fixture now binds the configured
address, and the step passes. (CI run "VM tests" #5: all four steps, plus the
runtime, generations and installer VM tests.)

## 2. The catalog on 2026-10-29 (history)

The results then (v4.4 catalog: 101 entries):

| Harness | PASS | UNSUPPORTED | FAIL / PARTIAL | Not run there |
| --- | --- | --- | --- | --- |
| Fake (`cargo run -p planarian-gym -- run`, in CI on every push) | 81 | 0 | 0 | 19 VM-only, 1 benchmark |
| VMs (`vm.yml`, all 76 VM entries on KVM) | 74 | 2 | 0 | 24 fake-only, 1 benchmark |
| Benchmark (`bench.yml`) | 1 | — | — | `quiet-reference-workload`: run #5 (proxy p99; see criterion 4) |

**Not final then:** the VM verdicts came from the full run on 8f3f296 (71
PASS) plus re-runs of the entries fixed afterwards on 06560cb and 6e72eff
(`storage-journal-btrfs-reuse`, `residue-oom-kill`, and
`policy-daemon-session-drop-rebind`, whose first run hung when its VM
froze). Later commits changed the journal (I18's proof moved the chain
check into `txn::chain`), so a full run on the head is dispatched; this
table becomes final when it passes.

Cleared on at least one harness: 100 of 101. Not cleared:
`desktop-boot-fails-rollback` (UNSUPPORTED: the test VM boots its kernel
directly, never a published generation; a repair entry, VM-only).
`quiet-reference-workload` passes on its own harness (benchmark run #5). UNSUPPORTED on VMs but
cleared on the fake: `storage-nix-full-gc` (the test VM's Nix store is the
host's). Fake-only by deviation: `suspend-resume` and
`storage-enospc-during-build` (docs/deviations.md). Now run on VMs that
were not before: `storage-journal-btrfs-reuse` (a btrfs journal disk,
snapshot and churn) and `residue-oom-kill` (a real cgroup OOM kill). The
desktop entries run against a stand-in greeter and compositor
(docs/AGENTS.md), not COSMIC.

**Q8, the personal-profile gate** (owner decision, catalog-review §9),
checked against these results:

| Condition | Result |
| --- | --- |
| Every must-pass and intent entry (81) passes on each harness it lists | Yes on the fake and on VMs; `quiet-reference-workload` (must-pass) passes on the benchmark, with the proxy caveat |
| No acceptance entry (47) UNSUPPORTED on VMs without a deviation | Yes: the two UNSUPPORTED entries are repair entries, neither tagged acceptance |
| At least 95% of entries cleared on at least one harness | 100 of 101 (99%) |

The history of the VM runs follows; each found real bugs.

### The VM catalog (CI run "VM tests" #7, 2026-10-28)

The first run of all 62 VM entries on KVM. The jobs show red because their
last step, uploading artifacts, hit the repository's storage quota; the
verdicts are read from the logs.

| Verdict | Entries |
| --- | --- |
| PASS | 36 |
| UNSUPPORTED (`desktop-boot-fails-rollback`) | 1 |
| FAIL | 21 |
| PARTIAL | 3 |
| Hung (`suspend-resume`: the VM did not come back from suspend) | 1 |

Most failures were the VM harness, not Planarian, and are fixed for the
next run: faults timed to `Staged`, which the real backend never journals
(staging and the build happen before the transaction is prepared; the
daemon now pauses before the call so the fault lands exactly); a knob read
only at start, and one-off knobs that outlived a restart; a local blocked
port that timed out instead of refusing; a kill timed to a slow
activation's call that fired only after the call returned; three judge
keys never implemented.

One was a real Planarian bug: on systemd 260, `loginctl show-session` with
a comma-separated `--property` list prints nothing, so Planarian never saw
a login session, on any machine. The graphical-session deadline, per-user
units and the session inputs to authorization were inert. Fixed (one
`--property` per property, with a test); six desktop and user-unit entries
failed on it. Untracked files left out of a build are now reported (§9
step 1), which no entry had noticed.

### The whole VM catalog again (CI run "VM tests" #18, 2026-10-29)

| Verdict | Entries |
| --- | --- |
| PASS | 50 |
| UNSUPPORTED | 5 |
| FAIL | 6 |
| Hung | `suspend-resume` (the VM did not wake) |

UNSUPPORTED on the gym VM, with the reason, and still run on the fake
where they can be: `desktop-boot-fails-rollback` (the VM boots its kernel
directly, never a published generation), `storage-nix-full-gc` and
`storage-enospc-during-build` (the VM's Nix store is the host's: it cannot
fill or be collected), `storage-journal-btrfs-reuse` (the VM's journal is
ext4), and `policy-daemon-wifi-runtime` (a mistake in the plan, fixed:
it passed before and runs again).

What the runs since #11 found:

- Real Planarian bugs, fixed, each with a test that fails without the fix:
  notices stopped reaching the journal once 64 had accumulated; a file
  added during a build was not reported as left out; binding a device to
  another driver never worked on real hardware (the current driver was not
  unbound first, and generic drivers such as vfio-pci bind only through
  `driver_override`).
- Gym VM harness and fixtures, fixed: the step watchers and the slow
  activation hook ran without a PATH, so faults timed into a change never
  happened; the journal's and /boot's own filesystems were never mounted;
  no system profile; pipewire restarted itself and had no link to its sound
  card; S3 suspend never resumed; held-down entries judged statuses frozen
  at the crash; the judge picked an arbitrary collection for `emergency`.
- Open: `net-gateway-down` expects an incident when traffic to the gateway
  is dropped, but SPEC §10 makes a timed-out probe Unknown, never Failed,
  so Planarian (rightly, by the spec) opens none. A question for the owner.

### The whole VM catalog, third run (CI run "VM tests" #24, 2026-10-29)

62 VM entries (`suspend-resume` moved to the fake; `net-upstream-down`
added):

| Verdict | Entries |
| --- | --- |
| PASS | 56 |
| UNSUPPORTED | 4: `desktop-boot-fails-rollback`, `storage-nix-full-gc`, `storage-enospc-during-build`, `storage-journal-btrfs-reuse` |
| FAIL | 2: `drv-unbound-audio`, `storage-boot-full-publish` (fixed since: a revert no longer fails on a disk it cannot free) |

Real Planarian bugs this round, each with a test that fails without the
fix: status requests ran the probes, which starved the repair loop (a
killed service was restarted 100 s late); a failed publish left the boot
default naming the candidate; a driver that binds but cannot drive the
device passed the check; a revert failed on a full /boot it could not
free. Owner decision: dropped traffic to an external dependency stays
Unknown and is said (`net-gateway-down`); the refused case is
`net-upstream-down`.

The fake harness: 57 of 72 entries, all PASS (the rest are VM-only).

### Passes that prove something

- The judge fails an entry if any key goes unchecked (PARTIAL fails CI), if a
  run has no status samples, or if a key names a unit the machine never had.
- `cargo test -p planarian-gym` runs real entries, alters their evidence the
  way a bug would (a restart while interlocked, two owners of one epoch, a
  lost suppression after compaction, …) and expects the judge to fail.
- Mutations of the kernel were caught by the entries: no quiescence on
  takeover (three crash entries fail), and stopping before the suppression is
  journaled (`intent-user-stops-service` fails).
- Fixes that came out of this: two fake-harness fidelity bugs (slow HTTP made
  TCP probes time out; the slow-worker crash never overlapped), a catalog
  bug (`service:graphical-session` named a unit that does not exist), and
  the gym VM's web service ignoring its listen address.

## 3. Proofs and CI

`ci.yml` on every push: fmt, clippy (also with the gym's hooks), the tests,
the fake catalog and the GA demonstration, the dependency boundaries, the
Verus proofs, the Kani harnesses. `vm.yml` on every push: the NixOS VM tests
(runtime, generations, posture, installer), the four GA demonstration entries on
VMs, and three entries that guard the gym harness itself (a step timed into
a change, a user session with a device, a real /boot); the whole VM catalog
by hand (about 70 runner minutes per push for
`vm.yml`; several hundred for the whole catalog).

## Not part of the gate, still open

- The Asterinas VM target (allowed to stay red; not started).
- The Firecracker microVM target (`nix build .#firecracker-target`, CI job `firecracker`, non-gating): boots Planarian under Firecracker and checks one repair.
- Booting into a published generation in a VM (needs a VM that boots through
  its own boot loader).
- COSMIC itself in the gym VM.
