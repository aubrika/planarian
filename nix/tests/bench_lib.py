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
