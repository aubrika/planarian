# The invisibility budget (SPEC §21; catalog quiet-reference-workload; owner
# decision Q7), as two jobs that share a harness. Each is its own derivation,
# so a job builds (and downloads) only what it uses:
#
#   idle   (bench.idle; .github/workflows/bench-idle.yml) Planarian's idle
#          cost and nothing else: no Xonotic, no game. Every Planarian
#          service's cgroup after settling (planariad, planarian-recovery,
#          the transient planarian-op-* units; R13): CPU from systemd's
#          cgroup accounting (CPUUsageNSec, % of one core), resident memory
#          of every process in them, and wakeups per second (context switches
#          of every thread in them), in three windows of 100 s after a 120 s
#          settle; the CPU figure (and the budget) is the mean of the three,
#          which is the total over 300 s, with the windows and their median
#          beside it. The restart checks (same planariad invocation, no unit's
#          CPU going down) run inside the windows. A fixed-work timing
#          (runner_calibration_s) is reported next to it, so a slow runner
#          shows at a glance, and the CPU budget is read on the figure
#          normalised to a baseline runner (raw x baseline / calibration,
#          bench_lib.idle_scale; the raw figure, the scale and the runner's CPU
#          are reported with it). Targets: CPU < 0.5% (normalised), resident
#          < 50 MB; the job fails on either. Runs on pull requests that touch what can change
#          the daemon's idle cost (bench-idle.yml's path filter), and on
#          demand.
#   game   (bench.game; .github/workflows/bench.yml) Xonotic's timedemo under
#          MangoHud, software-rendered (llvmpipe), up to eight rounds, each
#          running the three conditions once, in a balanced order (two Latin
#          squares, nix/tests/bench_lib.py; each condition once in each
#          position over rounds 1-3 and over 4-6, and the order of every round
#          printed): Planarian stopped, idle, and busy (a watched service
#          crashed and repaired every 30 s). A round starts only if the time
#          budget allows it (a slow runner gets fewer, never fewer than five).
#          Each run's p99 frame time, from MangoHud's per-frame log only (a
#          run without one has no p99; R13), is compared between conditions
#          with a two-sided Mann-Whitney U test (alpha 0.01; with eight runs a
#          side a complete separation gives p = 0.00016 and one swapped pair
#          about 0.0003, where five a side gave 0.0079 for a complete one).
#          It does not measure idle CPU (the idle job does, on every relevant
#          change; a game run's hours of Xonotic add nothing to that figure).
#
# Without a GPU the game measures Planarian's CPU interference with a
# CPU-bound renderer, which is the harder case for it; a real reference
# machine runs the same script at phase gates. Run with:
#   nix build -L .#legacyPackages.x86_64-linux.bench.idle
#   nix build -L .#legacyPackages.x86_64-linux.bench.game
{ pkgs, self }:

let
  # Both jobs: the same node (cores, memory, Planarian, the watched service),
  # except that the game adds Xonotic, MangoHud, xvfb, mesa-demos and
  # hardware.graphics, which the idle node does not have.
  node = extra: { pkgs, ... }: {
    imports = [ self.nixosModules.default ];
    services.planarian.enable = true;
    services.planarian.healthReport.interval = 3600;
    virtualisation.cores = 4;
    virtualisation.memorySize = 4096;
    virtualisation.diskSize = 8192;

    # A watched service (the game's busy condition crashes it, repaired each
    # time; in the idle job it is simply a unit Planarian watches).
    systemd.services.bench-svc = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
    };
    services.planarian.units.bench-svc = { };
  } // extra;

  # The shared Python of both test scripts: the pure parts (checked offline by
  # the flake check `bench-lib`), the guest helpers, and the cgroup sampler.
  common = ''
    import base64, importlib.util, json, statistics, time

    # The pure parts (the game-run parse, the exact test, the round budget, the
    # idle CPU figure), checked offline by the flake check `bench-lib`.
    spec = importlib.util.spec_from_file_location("bench_lib", "${./bench_lib.py}")
    lib = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    # The host-side bound on calls to a silent guest (nix/tests/vm_guard.py,
    # checked offline by the flake check `vm-guard`): the driver's `timeout=`
    # runs in the guest, and the host then reads the shell with no bound.
    vspec = importlib.util.spec_from_file_location("vm_guard", "${./vm_guard.py}")
    assert vspec is not None and vspec.loader is not None  # the driver type-checks this script
    vm_guard = importlib.util.module_from_spec(vspec)
    vspec.loader.exec_module(vm_guard)
    TEST_START = time.monotonic()

    # wait_for_unit retries for 900 s, but only between calls: a guest that
    # stops answering mid-call would hold it for the test's whole limit.
    vm_guard.bounded(lambda: machine.wait_for_unit("planarian-ready.target"), 960, "planarian-ready.target")
    vm_guard.bounded(lambda: machine.wait_for_unit("bench-svc.service"), 960, "bench-svc.service")
    vm_guard.bounded(lambda: machine.succeed("mkdir -p /tmp/bench", timeout=120), 150, "mkdir /tmp/bench")
    report: dict = {}

    def dump(why):
        # What the guest still shows, bounded itself on the host (a wedged
        # guest answers nothing, and this must not hang too); the first
        # silence ends it, since every further read would hang as well.
        print(f"guest check: {why}")
        for label, cmd in (("dmesg", "dmesg | tail -n 200"),
                           ("processes", "ps -eo pid,etime,stat,cmd | grep -E 'xonotic|Xvfb|mangohud|timeout' | grep -v grep")):
            try:
                print(f"{label}:\n" + vm_guard.bounded(lambda: machine.execute(cmd, timeout=60)[1], 90, label))
            except vm_guard.GuestSilent as e:
                print(f"{label}: not readable ({e})")
                break
            except Exception as e:
                print(f"{label}: not readable ({e})")

    def guest(cmd, t=120):
        # Every command to the guest is bounded, on the host: `timeout=` runs
        # in the guest, and a guest that stops answering never replies, so a
        # hung probe (run 47214944287) held a runner for the test's whole
        # limit. A hang fails 30 s after the command's own limit, with the
        # guest log if the guest still answers (a silent one is not read again).
        return vm_guard.guest_call(lambda: machine.succeed(cmd, timeout=t), t + 30, repr(cmd[:100]), dump)

    # The runner's CPU model (the guest shows the host's), reported with every
    # figure: GitHub hands out different CPU generations, and a slow runner
    # (the idle job's calibration, the game demo's frame rate) can then be read
    # against the model it got.
    report["runner_cpu"] = lib.cpu_model(guest("cat /proc/cpuinfo"))
    print(f"runner CPU: {report['runner_cpu']}")

    def units():
        # Planarian's own services, not the agents it launches.
        listed = guest(
            "systemctl list-units --all --plain --no-legend 'planariad.service' 'planarian-recovery.service' "
            "'planarian-op-*.service' | awk '{print $1}'").split()
        return sorted(set(listed) | {"planariad.service", "planarian-recovery.service"})

    def sample():
        # R13: cgroup accounting, so child processes and op units count.
        out = {}
        for u in units():
            show = dict(l.split("=", 1) for l in guest(
                f"systemctl show -p CPUUsageNSec -p MemoryCurrent -p ControlGroup -p MainPID -p InvocationID {u}").splitlines() if "=" in l)
            # A process in the cgroup may exit between listing it and reading
            # /proc (a short-lived child, such as a systemctl the daemon
            # spawned): a pid that has gone is skipped (`|| true` below, as the
            # shell here runs with pipefail), not a failure of the sample. The
            # unit's CPU comes from the cgroup's own accounting, which keeps
            # what such a child used; only its context switches are lost.
            cg = show.get("ControlGroup", "")
            procs = guest(f"cat /sys/fs/cgroup{cg}/cgroup.procs 2>/dev/null || true").split() if cg else []
            rss = sum(int(x) for x in guest(
                "for p in " + " ".join(procs) + "; do sed -n 's/^VmRSS:[[:space:]]*\\([0-9]*\\).*/\\1/p' /proc/$p/status 2>/dev/null || true; done"
            ).split()) if procs else 0
            sw = sum(int(x) for x in guest(
                "for p in " + " ".join(procs) + "; do cat /proc/$p/task/*/status 2>/dev/null || true; done"
                " | sed -n 's/^\\(non\\)\\?voluntary_ctxt_switches:[[:space:]]*//p'").split()) if procs else 0
            if u == "planariad.service":
                # Only a process that has exited is skipped above; the daemon's
                # own main process is never skipped silently: if it is not in
                # the cgroup, or is gone now, it crashed, and this fails.
                main = show.get("MainPID", "0")
                assert main != "0" and main in procs, f"planariad has no main process in its cgroup: {show}"
                guest(f"kill -0 {main}")
            num = lambda k: int(show[k]) if show.get(k, "").isdigit() else 0
            out[u] = (num("CPUUsageNSec"), rss, sw, num("MemoryCurrent"), show.get("InvocationID", ""))
        return out

  '';

  # The idle measurement (both jobs' budget, the idle job's whole point).
  idleMeasure = ''
    with subtest("idle"):
        machine.sleep(120)
        # A runner-speed figure, outside the windows (the idle job has no game
        # to show a slow runner by its frame times): a fixed amount of work,
        # best of three. Compare it across runs before comparing idle CPU.
        calib = []
        for _ in range(3):
            t0 = time.monotonic()
            guest("${pkgs.gawk}/bin/awk 'BEGIN { for (i = 0; i < 20000000; i++) s += i }'")
            calib.append(time.monotonic() - t0)
        WINDOWS, WINDOW = 3, 100
        samples = [sample()]
        for _ in range(WINDOWS):
            machine.sleep(WINDOW)
            samples.append(sample())
        # The budget is read from cgroup counters that reset when a unit
        # restarts, so a daemon that crashed and came back inside a window
        # would leave a live main process at both samples and a small or
        # negative delta that passes. It must be the same invocation of
        # planariad throughout (the main process was checked alive at each
        # sample, in sample()), and no unit's CPU may have gone down.
        d0 = samples[0].get("planariad.service")
        assert d0 and d0[4], f"planariad has no invocation: {d0}"
        for k in range(1, WINDOWS + 1):
            dk = samples[k].get("planariad.service")
            assert dk and dk[4] == d0[4], f"planariad restarted inside the idle windows: {d0[4]} -> {dk and dk[4]}"
            for u in samples[k]:
                if u in samples[k - 1]:
                    assert samples[k][u][0] >= samples[k - 1][u][0], (
                        f"{u}: CPU went down ({samples[k - 1][u][0]} -> {samples[k][u][0]} ns): it restarted inside a window")
        # A unit that came and went inside a window is counted by its later
        # sample alone (an op unit is gone by the next one).
        zero = (0, 0, 0, 0, "")
        cpus = [sum(samples[k][u][0] - samples[k - 1].get(u, zero)[0] for u in samples[k]) / 1e9 / WINDOW * 100
                for k in range(1, WINDOWS + 1)]
        wakes = [sum(samples[k][u][2] - samples[k - 1].get(u, zero)[2] for u in samples[k]) / WINDOW
                 for k in range(1, WINDOWS + 1)]
        rss = [sum(v[1] for v in samples[k].values()) / 1024 for k in range(1, WINDOWS + 1)]
        mem = [sum(v[3] for v in samples[k].values()) / 2**20 for k in range(1, WINDOWS + 1)]
        cpu_mean, cpu_median = lib.idle_cpu(cpus)
        report["idle"] = {"cpu_percent_of_one_core": round(cpu_mean, 3),
                          "cpu_percent_median": round(cpu_median, 3),
                          "cpu_percent_windows": [round(c, 3) for c in cpus],
                          "resident_mb": round(statistics.median(rss), 1),
                          "resident_mb_windows": [round(r, 1) for r in rss],
                          "cgroup_memory_mb": round(statistics.median(mem), 1),
                          "wakeups_per_second": round(statistics.median(wakes), 2),
                          "wakeups_per_second_windows": [round(w, 2) for w in wakes],
                          "window_s": WINDOW, "windows": WINDOWS, "units": sorted(samples[-1]),
                          "source": "cgroup accounting (CPUUsageNSec), every process in the units' cgroups; the CPU figure is the mean of the windows (total over 300 s), their median beside it",
                          "runner_calibration_s": round(min(calib), 3),
                          "runner_cpu": report["runner_cpu"],
                          "cpu_percent_normalised": round(lib.idle_cpu_normalised(cpu_mean, min(calib)), 3),
                          "cpu_scale": round(lib.idle_scale(min(calib)), 4),
                          "baseline_calibration_s": lib.BASELINE_CAL_S,
                          "targets": {"cpu_percent_of_one_core": 0.5, "resident_mb": 50}}
        print(json.dumps(report["idle"]))

    # Report only, after the windows so it cannot perturb the figure: the
    # daemon's own CPU against its children's, the commands it starts, and
    # the context switches of its long-lived threads. It never touches the
    # budget assertions, and records its own failure rather than raising it.
    with subtest("idle profile"):
        PROFILE_S, STRACE_S = 60, 30
        try:
            main = guest("systemctl show -p MainPID --value planariad.service").strip()
            cg = guest("systemctl show -p ControlGroup --value planariad.service").strip()
            rcg = guest("systemctl show -p ControlGroup --value planarian-recovery.service").strip()
            clk = int(guest("getconf CLK_TCK").strip())

            def usec(path):
                text = guest(f"cat /sys/fs/cgroup{path}/cpu.stat")
                return int(dict(l.split() for l in text.splitlines())["usage_usec"])

            def self_ticks():
                # The process's own utime+stime, dead threads included.
                return lib.proc_stat_ticks(guest(f"cat /proc/{main}/stat"))

            def threads():
                # Live threads only: the readers a command starts are gone by
                # the time of a sample, so this is the long-lived threads.
                out = {}
                for t in guest(f"ls /proc/{main}/task").split():
                    comm = guest(f"cat /proc/{main}/task/{t}/comm 2>/dev/null || true").strip()
                    out.setdefault(comm, []).append(guest(f"cat /proc/{main}/task/{t}/status 2>/dev/null || true"))
                return out

            s0, c0, r0, w0 = self_ticks(), usec(cg), usec(rcg), lib.thread_switches(threads())
            machine.sleep(PROFILE_S)
            s1, c1, r1, w1 = self_ticks(), usec(cg), usec(rcg), lib.thread_switches(threads())
            split = lib.cpu_split(c1 - c0, s1 - s0, clk, PROFILE_S)
            # Then the execs, apart from the CPU window (strace costs CPU):
            # every thread attached, children and new threads followed;
            # SIGINT detaches strace cleanly.
            attach = " ".join(f"-p {t}" for t in guest(f"ls /proc/{main}/task").split())
            guest(f"timeout -s INT {STRACE_S} strace -f -qq -e trace=execve -o /tmp/bench/execs.txt {attach} || true", 120)
            census = lib.exec_census(guest("cat /tmp/bench/execs.txt"))
            report["idle_profile"] = {
                "note": "report only: measured after the idle windows, never part of the budget; the CPU split is a "
                        f"{PROFILE_S} s window with no tracing, the exec census a separate {STRACE_S} s window under strace",
                "window_s": PROFILE_S, "clk_tck": clk,
                "planariad": {k: round(v, 4) for k, v in split.items()},
                "planarian_recovery_cgroup_percent": round(100 * (r1 - r0) / 1e6 / PROFILE_S, 4),
                "ctx_switches_per_s_by_long_lived_thread": {
                    k: round((w1[k] - w0[k]) / PROFILE_S, 2) for k in sorted(w1) if k in w0},
                "exec_census": census, "exec_census_window_s": STRACE_S,
                "execs_per_s": round(sum(census.values()) / STRACE_S, 3),
                "runner_calibration_s": report["idle"]["runner_calibration_s"],
            }
        except Exception as e:
            report["idle_profile"] = {"error": f"{type(e).__name__}: {e}"}
        print("IDLE PROFILE " + json.dumps(report["idle_profile"]))
  '';

  report = ''
    encoded = base64.b64encode(json.dumps(report).encode()).decode()
    guest(f"echo {encoded} | base64 -d > /tmp/bench/report.json")
    machine.copy_from_machine("/tmp/bench/report.json", "")
  '';
in
{
  idle = pkgs.testers.runNixOSTest {
    name = "planarian-bench-idle";
    # The report is a free-form dict; the driver's type checker cannot follow it.
    skipTypeCheck = true;
    # Boot, a 120 s settle and 300 s of windows: about ten minutes in the VM,
    # so 30 minutes is a wide margin; the workflow's 60-minute job timeout
    # leaves room beyond it for installing Nix and building the VM.
    globalTimeout = 1800;
    # strace for the report-only exec census (the idle profile).
    nodes.machine = node { environment.systemPackages = [ pkgs.strace ]; };
    testScript = common + idleMeasure + report + ''
      idle = report["idle"]
      print(f"SUMMARY idle CPU raw {idle['cpu_percent_of_one_core']}% of a core (mean of the windows {idle['cpu_percent_windows']}), "
            f"normalised {idle['cpu_percent_normalised']}% (x{idle['cpu_scale']}, baseline calibration {idle['baseline_calibration_s']} s), "
            f"wakeups {idle['wakeups_per_second']}/s (windows {idle['wakeups_per_second_windows']}), "
            f"resident {idle['resident_mb']} MB (windows {idle['resident_mb_windows']}), "
            f"median {idle['cpu_percent_median']}%, runner calibration {idle['runner_calibration_s']} s, runner CPU {report['runner_cpu']}")
      # The budget (a ratchet: failing it fails this test).
      # On the normalised figure (bench_lib.idle_scale): SPEC section 21's 0.5% is unchanged,
      # only the runner's speed is taken out of the measurement.
      assert idle["cpu_percent_normalised"] < 0.5, (
          f"idle CPU {idle['cpu_percent_normalised']}% of a core normalised "
          f"(raw {idle['cpu_percent_of_one_core']}%, calibration {idle['runner_calibration_s']} s, runner CPU {idle['runner_cpu']})")
      assert idle["resident_mb"] < 50, f"resident {idle['resident_mb']} MB"
    '';
  };

  game = pkgs.testers.runNixOSTest {
    name = "planarian-invisibility";
    skipTypeCheck = true;
    # A probe and up to 24 game runs (about 11 min each on a normal runner,
    # about 16 on a slow one, with the stop/start between them): about 4.5 h
    # (6.5 h slow, so a slow runner gets fewer rounds); the round budget below
    # keeps a slow runner inside the limit, and bench.yml's job timeout is
    # longer than this.
    globalTimeout = 20400;
    nodes.machine = node {
      environment.systemPackages = [ pkgs.xonotic pkgs.mangohud pkgs.xvfb-run pkgs.unzip pkgs.mesa-demos ];
      hardware.graphics.enable = true;
    };
    testScript = common + ''
    # The demo: the benchmark demo Xonotic ships, else the first one found.
    # nixpkgs' xonotic installs xonotic-sdl (and xonotic-glx in some builds);
    # its data is a separate store path in the closure.
    game = guest(
        "for b in xonotic-glx xonotic-sdl xonotic; do command -v $b && break; done").strip().splitlines()[0]
    demos = guest(
        "for p in $(nix-store -qR /run/current-system | grep -i xonotic); do"
        " find $p -name '*.pk3' 2>/dev/null; done | sort -u | while read f; do"
        " unzip -Z1 $f 2>/dev/null | grep -i '^demos/.*\\.dem$'; done | sort -u || true", 600).split()
    demo = next((d for d in demos if "keybench" in d), demos[0] if demos else None)
    report["game"] = {"binary": game, "demos_found": demos, "demo": demo, "renderer": guest(
        "timeout -k 10 120 xvfb-run -a glxinfo -B 2>/dev/null | grep -i 'renderer string' || true", 300).strip()}

    def stopped(on):
        if on:
            # Planarian stopped on purpose: hold the posture's Absent responses.
            guest("systemctl mask --runtime planarian-failed@absent.target")
            guest("systemctl stop planariad planarian-recovery")
        else:
            guest("systemctl start planarian-recovery planariad")
            vm_guard.bounded(lambda: machine.wait_for_unit("planarian-ready.target"), 960, "planarian-ready.target")  # 900 s
            guest("systemctl unmask --runtime planarian-failed@absent.target")

    # A run's limit. The demo is the same every run (35534 frames), so only the
    # runner's speed moves the time it needs: about 610-680 s on a Xeon 6975P-C
    # (56 fps) and about 950-1000 s on a Xeon Platinum 8573C (36-38 fps, run
    # 47675026980, where 900 s cut every run off). A run ends when the demo
    # does, so a longer limit costs nothing on a fast runner.
    RUN_LIMIT_S = 1500

    def run(cond, i, limit=RUN_LIMIT_S):
        assert demo
        out = f"/tmp/mh/{cond}-{i}"
        guest(f"rm -rf {out}; mkdir -p {out}")
        busy = cond == "busy"
        if busy:
            guest("systemd-run --unit=bench-crasher ${pkgs.runtimeShell} -c "
                  "'while true; do ${pkgs.coreutils}/bin/sleep 30; ${pkgs.systemd}/bin/systemctl kill --signal=SIGSEGV bench-svc; done'")
        # `timeout -k`: the INT at the limit, then a KILL 30 s later, since the
        # game under xvfb-run may ignore the INT; and the driver's own bound,
        # a little past that, so a wedged guest fails the run (with the guest
        # log) instead of waiting for the test's limit.
        # Not no_display: it turns MangoHud's logging off with the HUD
        # (no per-frame log in any run, bench run 41334477890).
        # fps_only keeps the drawn HUD to one number in every condition.
        launch = (
            f"MANGOHUD_CONFIG=fps_only,autostart_log=1,output_folder={out} "
            f"timeout -k 30 -s INT {limit} xvfb-run -a -s '-screen 0 320x240x24' mangohud --dlsym {game} "
            f"-nosound -benchmark {demo.removesuffix('.dem')} +exec effects-low.cfg +vid_fullscreen 0 "
            f"+vid_width 320 +vid_height 240 2>&1 | tail -n 40")
        _, log = vm_guard.guest_call(lambda: machine.execute(launch, timeout=limit + 180), limit + 210,
                                     f"the {cond} run {i}", dump)
        if busy:
            vm_guard.bounded(lambda: machine.execute("systemctl stop bench-crasher", timeout=60), 90, "stop bench-crasher")
        csv = guest(f"cat {out}/*.csv 2>/dev/null || true", 300)
        # R13: the p99 of the per-frame times, from MangoHud's log only, and
        # only of a run that finished (the game's completion line is in its
        # output): a run `timeout` cut off has none, and the comparison needs
        # every round's run on each side.
        result = lib.parse_run(csv, log)
        result.update({"source": "mangohud per-frame log", "tail": log.splitlines()[-12:],
                       "mangohud_files": guest(f"ls -la {out}").splitlines()[1:]})
        print(f"{cond}-{i}:", json.dumps(result, indent=1))
        return result

    print(json.dumps(report["game"], indent=1))
    if demo:
        # A short probe first, for the log: what the game prints and what
        # MangoHud writes in three minutes.
        with subtest("probe"):
            report["game"]["probe"] = run("probe", 0, limit=180)
    if demo:
        with subtest("game"):
            runs = {"stopped": [], "idle": [], "busy": []}
            # The order of the conditions within a round is balanced (two Latin
            # squares: bench_lib.round_order), so that a drift of the runner
            # over a round (thermal, a noisy neighbour) does not always fall on
            # the same condition; each round's order is printed and reported.
            ROUNDS, MIN_ROUNDS, BUDGET_S = 8, 5, 19000  # budget: seconds from the test's start
            print(f"game: up to {ROUNDS} rounds (at least {MIN_ROUNDS}), round-start budget {BUDGET_S} s from the test's start")
            report["game"].update({"rounds_planned": ROUNDS, "order": []})
            worst_round_s = 0.0
            for i in range(ROUNDS):
                # A round starts only if it fits in the time budget, counted
                # from the start of the test, with the worst round seen so far
                # and a margin (a slow runner gets fewer rounds, never fewer
                # than MIN_ROUNDS).
                elapsed = time.monotonic() - TEST_START
                if not lib.round_may_start(i, MIN_ROUNDS, elapsed, worst_round_s, BUDGET_S):
                    report["game"]["note"] = (f"stopped after {i} rounds: the time budget ({BUDGET_S} s from the "
                                              f"test's start; {elapsed:.0f} s used, worst round {worst_round_s:.0f} s)")
                    print(report["game"]["note"])
                    break
                round_began = time.monotonic()
                order = lib.round_order(i)
                report["game"]["order"].append(order)
                print(f"round {i}: {order}")
                for cond in order:
                    stopped(cond == "stopped")
                    runs[cond].append(run(cond, i))
                    if cond == "stopped":
                        stopped(False)
                worst_round_s = max(worst_round_s, time.monotonic() - round_began)
                # A first round without one frame-time sample will not get
                # better: stop, and say so, instead of spending hours.
                err = lib.first_round_error([runs[c][0] for c in runs], RUN_LIMIT_S, report["runner_cpu"]) if i == 0 else None
                if err:
                    report["game"]["error"] = err
                    break
            report["game"]["rounds_done"] = len(runs["stopped"])
            report["game"]["runs"] = runs
            p99 = {c: [r["p99_ms"] for r in rs if r["p99_ms"] is not None] for c, rs in runs.items()}
            report["game"]["p99_ms_median"] = {c: statistics.median(v) if v else None for c, v in p99.items()}
            for c in ("idle", "busy"):
                # Every round's run of both conditions has a p99 (a missing one
                # leaves the sides unequal and the comparison is not made).
                if len(p99[c]) == report["game"]["rounds_done"] and len(p99["stopped"]) == report["game"]["rounds_done"]:
                    report["game"][f"p_{c}_vs_stopped"] = lib.mann_whitney_p(p99[c], p99["stopped"])
            print(json.dumps(report["game"], indent=1))
    elif "error" not in report["game"]:
        report["game"]["error"] = "no demo in the Xonotic data"

    '' + report + ''
      # Frame times only: the idle job measures idle CPU (not repeated here).
      assert demo and "error" not in report["game"], report["game"].get("error")
      for c in ("idle", "busy"):
          p = report["game"].get(f"p_{c}_vs_stopped")
          assert p is not None, f"{c}: not enough frame-time samples"
          assert p >= 0.01, f"{c} vs stopped: p99 frame time differs (p = {p})"
    '';
  };
}
