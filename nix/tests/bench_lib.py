"""The pure parts of the invisibility benchmark (nix/tests/bench.nix), kept in
a file of their own so that they can be checked offline (bench_lib_test.py,
the flake check `bench-lib`): the parse of a game run, the exact
Mann-Whitney test, the round budget and the idle CPU figure."""

import itertools
import re
import statistics

# The line the engine prints when a timedemo ends; a run cut off by `timeout`
# has none.
ENGINE = re.compile(r"(\d+) frames ([\d.]+) seconds ([\d.]+) fps, one-second fps min/avg/max: ([\d.]+)")


def frame_times(csv):
    """Every frame time (ms) in a MangoHud log, sorted."""
    rows = [line.split(",") for line in csv.splitlines()]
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
    return times


def parse_run(csv, log):
    """A game run's result. The p99 is the p99 of the per-frame times, and only
    of a run that finished: a run `timeout` cut off (no completion line in the
    game's output) has none, so the comparison cannot be made and the bench
    fails instead of taking a partial run for a measurement."""
    times = frame_times(csv)
    engine = ENGINE.search(log)
    complete = engine is not None
    p99 = times[int(len(times) * 0.99) - 1] if complete and len(times) >= 100 else None
    return {"frames": len(times), "p99_ms": p99, "complete": complete,
            "engine": engine.group(0) if engine else None}


def first_round_error(runs, limit_s, cpu):
    """None if any run of the first round has a p99; otherwise why the bench
    stops: a run `timeout` cut off at its limit says the runner is too slow for
    the limit (the demo is the same every run, so only the runner's speed moves
    the time it needs), not that data is missing."""
    if any(r["p99_ms"] is not None for r in runs):
        return None
    cut = [r for r in runs if not r["complete"]]
    if cut:
        why = (f"{len(cut)} of {len(runs)} runs were cut off by the {limit_s} s limit before the demo finished "
               f"(frames reached: {[r['frames'] for r in runs]}): the runner is too slow for the limit")
    else:
        why = "the runs finished but wrote too few frame times"
    return f"the first round recorded no frame times: {why}; runner CPU {cpu}"


def cpu_model(cpuinfo):
    """The CPU model of a /proc/cpuinfo text (the guest shows the host's), or 'unknown'."""
    for line in cpuinfo.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "model name" and value.strip():
            return value.strip()
    return "unknown"


def mann_whitney_p(a, b):
    """Exact two-sided p of the U statistic, by enumerating every split."""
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


# The order of the conditions in a round: two 3x3 Latin squares, so that each
# condition is run in each position equally often and a drift of the runner
# over a round (thermal, a noisy neighbour) never lands on one condition. Rounds
# 1-3 are the first square, 4-6 the second (so all six permutations appear),
# and 7-8 repeat 1-2; any prefix of 3 or 6 rounds is exactly balanced.
SQUARES = (
    (("stopped", "idle", "busy"), ("idle", "busy", "stopped"), ("busy", "stopped", "idle")),
    (("stopped", "busy", "idle"), ("busy", "idle", "stopped"), ("idle", "stopped", "busy")),
)


def round_order(i):
    """The conditions' order in round `i` (from 0)."""
    return list(SQUARES[(i % 6) // 3][i % 3])


def round_may_start(i, min_rounds, elapsed_s, worst_round_s, budget_s):
    """Whether round `i` (from 0) starts: the first `min_rounds` always do; a
    later one only if, with the worst round seen so far taken with a margin, it
    ends inside the budget (counted from the start of the test)."""
    return i < min_rounds or elapsed_s + 1.15 * worst_round_s <= budget_s


def idle_cpu(window_cpus):
    """(mean, median) of the windows' CPU. The budget is on the mean: the total
    over all windows divided by their total length, the meaning the old single
    window had; the median is reported beside it."""
    return sum(window_cpus) / len(window_cpus), statistics.median(window_cpus)


# The idle budget is read against a baseline runner, not the raw figure.
# BASELINE_CAL_S is the best-of-three calibration (a fixed amount of awk work)
# of the fast Xeon Platinum 6975P-C runners: 0.908 to 0.928 s over the idle
# runs recorded in docs/ga-status.md. A slower runner needs more CPU for the
# same idle work, so its raw figure is scaled down by baseline / calibration
# before it meets the budget (SPEC section 21's 0.5% is unchanged; only the
# measurement is put on a common footing). The scale never goes above 1 (a
# runner faster than the baseline is not held to a stricter figure, since a
# noisy calibration would then fail a good run) and never below MIN_SCALE (so
# a runner whose calibration is wildly off cannot excuse any figure: past
# twice the baseline's time the allowance stops growing).
BASELINE_CAL_S = 0.92
MIN_SCALE = 0.5


def idle_scale(calibration_s):
    """Factor applied to the raw idle CPU: baseline / calibration, within
    [MIN_SCALE, 1]; 1 when the calibration is missing or not positive."""
    if not calibration_s or calibration_s <= 0:
        return 1.0
    return min(1.0, max(MIN_SCALE, BASELINE_CAL_S / calibration_s))


def idle_cpu_normalised(raw_percent, calibration_s):
    return raw_percent * idle_scale(calibration_s)


# The idle profile (report only, never part of the budget).

def proc_stat_ticks(stat):
    """utime + stime, in clock ticks, from the text of /proc/<pid>/stat. The
    process name (field 2) may contain spaces and parentheses, so the rest of
    the fields are counted from the last ')'. Raises ValueError if it cannot
    be read."""
    rest = stat[stat.rindex(")") + 1:].split()
    # rest[0] is the state (field 3): utime is field 14, stime field 15.
    return int(rest[11]) + int(rest[12])


EXECVE = re.compile(r'^(?:\[pid\s+)?(\d+)\]?\s+execve\("([^"]*)", \[(.*?)\], .*\)\s+=\s+(-?\d+)')


def exec_census(strace_text):
    """{command: count} from strace -f -e trace=execve output: the program's
    basename plus argv[1:3]; failed execs (a negative result) are not counted."""
    counts = {}
    for line in strace_text.splitlines():
        m = EXECVE.match(line.strip())
        if not m or int(m.group(4)) < 0:
            continue
        argv = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(3))
        prog = m.group(2).rsplit("/", 1)[-1]
        key = " ".join([prog] + argv[1:3])
        counts[key] = counts.get(key, 0) + 1
    return counts


def thread_switches(statuses):
    """{comm: total} of voluntary + nonvoluntary context switches, from
    {comm: [the text of /proc/<pid>/task/<tid>/status]}."""
    out = {}
    for comm, texts in statuses.items():
        total = 0
        for text in texts:
            for line in text.splitlines():
                if line.startswith(("voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:")):
                    total += int(line.split(":", 1)[1])
        out[comm] = out.get(comm, 0) + total
    return out


def cpu_split(cgroup_usec, self_ticks, clk_tck, window_s):
    """The unit's cgroup CPU over a window split into the main process's own
    and the rest (its children), as percent of one core. The own figure is
    counted in clock ticks, so its resolution is reported beside it."""
    own_s = self_ticks / clk_tck
    total_s = cgroup_usec / 1e6
    return {"cgroup_percent": 100 * total_s / window_s,
            "self_percent": 100 * own_s / window_s,
            "children_percent": 100 * max(total_s - own_s, 0.0) / window_s,
            "tick_resolution_percent": 100 / clk_tck / window_s}
