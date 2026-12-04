# The invisibility budget (SPEC §21; catalog quiet-reference-workload; owner
# decision Q7). Two parts, one report (report.json in the output):
#
#   idle   every Planarian service's cgroup after settling (planariad,
#          planarian-recovery, the transient planarian-op-* units; R13): CPU
#          from systemd's cgroup accounting (CPUUsageNSec, % of one core),
#          resident memory of every process in them, and wakeups per second
#          (context switches of every thread in them), in three windows of 100
#          s after the settle; the CPU figure is the median of the three, and
#          all three windows' CPU, wakeups and resident are in the report.
#          Targets: CPU < 0.5%, resident < 50 MB; wakeups and the cgroups'
#          own memory (MemoryCurrent, page cache included) reported. The
#          stopped condition's median p99 (below) is reported next to the CPU,
#          so a slow runner shows at a glance.
#   game   Xonotic's timedemo under MangoHud, software-rendered (llvmpipe),
#          up to eight rounds, each running the three conditions once, in an
#          order shuffled within the round by a fixed seed (printed): Planarian
#          stopped, idle, and busy (a watched service crashed and repaired
#          every 30 s). A round starts only if the time budget allows it (a
#          slow runner gets fewer, never fewer than five). Each
#          run's p99 frame time, from MangoHud's per-frame log only (a run
#          without one has no p99; R13), is compared between conditions with a
#          two-sided Mann-Whitney U test (alpha 0.01; with eight runs a side
#          a complete separation gives p = 0.00016 and one overlapping pair
#          about 0.0008, where five a side gave 0.0079 for a complete one).
#
# Without a GPU this measures Planarian's CPU interference with a CPU-bound
# renderer, which is the harder case for it; a real reference machine runs
# the same script at phase gates. Run with:
#   nix build -L .#legacyPackages.x86_64-linux.bench.invisibility
{ pkgs, self }:

pkgs.testers.runNixOSTest {
  name = "planarian-invisibility";
  # The report is a free-form dict; the driver's type checker cannot follow it.
  skipTypeCheck = true;
  # Idle (7 min), a probe, and up to 24 game runs (about 11 min each on a
  # normal runner, with the stop/start between them): about 4.7 h; the round
  # budget below keeps a slow runner inside the limit, and bench.yml's job
  # timeout is longer than this.
  globalTimeout = 20400;

  nodes.machine = { pkgs, ... }: {
    imports = [ self.nixosModules.default ];
    services.planarian.enable = true;
    services.planarian.healthReport.interval = 3600;
    virtualisation.cores = 4;
    virtualisation.memorySize = 4096;
    virtualisation.diskSize = 8192;
    environment.systemPackages = [ pkgs.xonotic pkgs.mangohud pkgs.xvfb-run pkgs.unzip pkgs.mesa-demos ];
    hardware.graphics.enable = true;

    # A watched service the busy condition crashes (repaired each time).
    systemd.services.bench-svc = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
    };
    services.planarian.units.bench-svc = { };
  };

  testScript = ''
    import base64, itertools, json, random, re, statistics, time

    machine.wait_for_unit("planarian-ready.target")
    machine.wait_for_unit("bench-svc.service")
    machine.succeed("mkdir -p /tmp/bench", timeout=120)
    report: dict = {}

    def dump(why):
        # What the guest still shows, bounded itself (a wedged guest answers
        # nothing, and this must not hang too).
        print(f"guest check: {why}")
        for label, cmd in (("dmesg", "dmesg | tail -n 200"),
                           ("processes", "ps -eo pid,etime,stat,cmd | grep -E 'xonotic|Xvfb|mangohud|timeout' | grep -v grep")):
            try:
                print(f"{label}:\n" + machine.execute(cmd, timeout=60)[1])
            except Exception as e:
                print(f"{label}: not readable ({e})")

    def guest(cmd, t=120):
        # Every command to the guest is bounded: `succeed` has no timeout in
        # this driver, and a hung probe (run 47214944287) held a runner for
        # the test's whole limit. A hang fails in minutes, with the guest log.
        try:
            return machine.succeed(cmd, timeout=t)
        except Exception as e:
            dump(f"{cmd[:100]!r}: {e}")
            raise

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

    with subtest("idle"):
        machine.sleep(120)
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
        report["idle"] = {"cpu_percent_of_one_core": round(statistics.median(cpus), 3),
                          "cpu_percent_windows": [round(c, 3) for c in cpus],
                          "resident_mb": round(statistics.median(rss), 1),
                          "resident_mb_windows": [round(r, 1) for r in rss],
                          "cgroup_memory_mb": round(statistics.median(mem), 1),
                          "wakeups_per_second": round(statistics.median(wakes), 2),
                          "wakeups_per_second_windows": [round(w, 2) for w in wakes],
                          "window_s": WINDOW, "windows": WINDOWS, "units": sorted(samples[-1]),
                          "source": "cgroup accounting (CPUUsageNSec), every process in the units' cgroups; the median of the windows",
                          "targets": {"cpu_percent_of_one_core": 0.5, "resident_mb": 50}}
        print(json.dumps(report["idle"]))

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
            machine.wait_for_unit("planarian-ready.target")  # bounded: 900 s
            guest("systemctl unmask --runtime planarian-failed@absent.target")

    def run(cond, i, limit=900):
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
        try:
            _, log = machine.execute(launch, timeout=limit + 180)
        except Exception as e:
            dump(f"the {cond} run {i}: {e}")
            raise
        if busy:
            machine.execute("systemctl stop bench-crasher")
        csv = guest(f"cat {out}/*.csv 2>/dev/null || true", 300)
        rows = [l.split(",") for l in csv.splitlines()]
        header = next((r for r in rows if "frametime" in r), None)
        times = []
        if header:
            k = header.index("frametime")
            for r in rows[rows.index(header) + 1:]:
                try:
                    times.append(float(r[k]))
                except (ValueError, IndexError):
                    pass
        times.sort()
        # R13: the p99 of the per-frame times, from MangoHud's log only. The
        # engine's one-second minimum is not a p99, so a run without the log
        # has none (and the comparison needs five a side).
        p99 = times[int(len(times) * 0.99) - 1] if len(times) >= 100 else None
        source = "mangohud per-frame log"
        engine = re.search(r"(\d+) frames ([\d.]+) seconds ([\d.]+) fps, one-second fps min/avg/max: ([\d.]+)", log)
        result = {"frames": len(times), "p99_ms": p99, "source": source,
                  "engine": engine.group(0) if engine else None, "tail": log.splitlines()[-12:],
                  "mangohud_files": guest(f"ls -la {out}").splitlines()[1:]}
        print(f"{cond}-{i}:", json.dumps(result, indent=1))
        return result

    def mann_whitney_p(a, b):
        # Exact two-sided p of the U statistic, by enumerating every split.
        pooled = a + b
        def u(x, y):
            return sum(1.0 if i > j else 0.5 if i == j else 0.0 for i in x for j in y)
        observed = abs(u(a, b) - len(a) * len(b) / 2)
        n, hits = 0, 0
        for idx in itertools.combinations(range(len(pooled)), len(a)):
            xa = [pooled[i] for i in idx]
            xb = [pooled[i] for i in range(len(pooled)) if i not in idx]
            n += 1
            hits += abs(u(xa, xb) - len(a) * len(b) / 2) >= observed - 1e-9
        return hits / n

    print(json.dumps(report["game"], indent=1))
    if demo:
        # A short probe first, for the log: what the game prints and what
        # MangoHud writes in three minutes.
        with subtest("probe"):
            report["game"]["probe"] = run("probe", 0, limit=180)
    if demo:
        with subtest("game"):
            runs = {"stopped": [], "idle": [], "busy": []}
            # The order of the conditions within a round is shuffled, from a
            # fixed seed that is printed, so that a drift of the runner over
            # a round (thermal, a noisy neighbour) does not always fall on the
            # same condition, and a run can be reproduced.
            SEED, ROUNDS, MIN_ROUNDS, BUDGET_S = 20261204, 8, 5, 19000
            rng = random.Random(SEED)
            print(f"game: seed {SEED}, up to {ROUNDS} rounds (at least {MIN_ROUNDS}), start budget {BUDGET_S} s")
            report["game"].update({"seed": SEED, "rounds_planned": ROUNDS, "order": []})
            began, last_round_s = time.monotonic(), 0.0
            for i in range(ROUNDS):
                # A round starts only if it fits in the time budget (a slow
                # runner gets fewer rounds, never fewer than MIN_ROUNDS).
                elapsed = time.monotonic() - began
                if i >= MIN_ROUNDS and elapsed + 1.15 * last_round_s > BUDGET_S:
                    report["game"]["note"] = f"stopped after {i} rounds: the time budget ({BUDGET_S} s; {elapsed:.0f} s used)"
                    print(report["game"]["note"])
                    break
                round_began = time.monotonic()
                order = ["stopped", "idle", "busy"]
                rng.shuffle(order)
                report["game"]["order"].append(order)
                print(f"round {i}: {order}")
                for cond in order:
                    stopped(cond == "stopped")
                    runs[cond].append(run(cond, i))
                    if cond == "stopped":
                        stopped(False)
                last_round_s = time.monotonic() - round_began
                # A first round without one frame-time sample will not get
                # better: stop, and say so, instead of spending hours.
                if i == 0 and all(runs[c][0]["p99_ms"] is None for c in runs):
                    report["game"]["error"] = "the first round recorded no frame times"
                    break
            report["game"]["rounds_done"] = len(runs["stopped"])
            report["game"]["runs"] = runs
            p99 = {c: [r["p99_ms"] for r in rs if r["p99_ms"] is not None] for c, rs in runs.items()}
            report["game"]["p99_ms_median"] = {c: statistics.median(v) if v else None for c, v in p99.items()}
            for c in ("idle", "busy"):
                # Every round's run of both conditions has a p99 (a missing one
                # leaves the sides unequal and the comparison is not made).
                if len(p99[c]) == report["game"]["rounds_done"] and len(p99["stopped"]) == report["game"]["rounds_done"]:
                    report["game"][f"p_{c}_vs_stopped"] = mann_whitney_p(p99[c], p99["stopped"])
            # Next to the idle CPU, so a slow runner shows at a glance.
            report["idle"]["stopped_p99_ms_median"] = report["game"]["p99_ms_median"]["stopped"]
            print(json.dumps(report["game"], indent=1))
    elif "error" not in report["game"]:
        report["game"]["error"] = "no demo in the Xonotic data"

    encoded = base64.b64encode(json.dumps(report).encode()).decode()
    machine.succeed(f"echo {encoded} | base64 -d > /tmp/bench/report.json")
    machine.copy_from_machine("/tmp/bench/report.json", "")

    # The figures together: the stopped baseline's p99 beside the idle CPU shows a slow runner.
    idle = report["idle"]
    print(f"SUMMARY idle CPU {idle['cpu_percent_of_one_core']}% of a core (windows {idle['cpu_percent_windows']}), "
          f"wakeups {idle['wakeups_per_second']}/s (windows {idle['wakeups_per_second_windows']}), "
          f"resident {idle['resident_mb']} MB (windows {idle['resident_mb_windows']}), "
          f"stopped p99 median {idle.get('stopped_p99_ms_median')} ms")
    # The budget (a ratchet: failing it fails this test).
    assert idle["cpu_percent_of_one_core"] < 0.5, f"idle CPU {idle['cpu_percent_of_one_core']}% of a core"
    assert idle["resident_mb"] < 50, f"resident {idle['resident_mb']} MB"
    assert demo and "error" not in report["game"], report["game"].get("error")
    for c in ("idle", "busy"):
        p = report["game"].get(f"p_{c}_vs_stopped")
        assert p is not None, f"{c}: not enough frame-time samples"
        assert p >= 0.01, f"{c} vs stopped: p99 frame time differs (p = {p})"
  '';
}
