"""Offline checks of bench_lib.py (the flake check `bench-lib`); each fails if
the property it names is broken."""

import bench_lib as b

CSV = "os,cpu\nfps,frametime\n" + "\n".join(f"{1000 / 50},{20.0 + (i % 100) / 10}" for i in range(500))
DONE = "...\n35534 frames 657.8 seconds 54.0 fps, one-second fps min/avg/max: 33 56 108 (592 seconds)\n"
CUT = "[BOT]Eureka picked up the BLUE Key\n"

# A run that printed the completion line has a p99, from the per-frame log.
r = b.parse_run(CSV, DONE)
assert r["complete"] and r["p99_ms"] is not None and r["engine"].startswith("35534 frames"), r
# A run `timeout` cut off (no completion line) has none, whatever the log holds.
r = b.parse_run(CSV, CUT)
assert not r["complete"] and r["p99_ms"] is None and r["frames"] == 500, r
# A finished run with no frame times, or too few, has none either.
assert b.parse_run("", DONE)["p99_ms"] is None
assert b.parse_run("os\nfps,frametime\n1,20\n", DONE)["p99_ms"] is None

# The p99 is pinned: the 0.99 and the -1 of its index both matter (1..1000 ms
# give exactly 990.0 and 1..200 give 198.0), and so does the sort (the same
# frame times in a scrambled order give the same p99).
def run_of(values):
    csv = "os,x\nfps,frametime\n" + "\n".join(f"60,{float(v)}" for v in values)
    return b.parse_run(csv, DONE)["p99_ms"]


assert run_of(range(1, 1001)) == 990.0
assert run_of(range(1, 201)) == 198.0
scrambled = [v for k in range(7) for v in range(1 + k, 1001, 7)]
assert sorted(scrambled) == list(range(1, 1001)) and scrambled != sorted(scrambled)
assert run_of(scrambled) == 990.0
# The frame-count boundary: 99 frames have no p99, 100 have one.
assert run_of(range(1, 100)) is None
assert run_of(range(1, 101)) == 99.0

# The exact test: eight a side, complete separation is the smallest p; the same
# samples are 1.0; one overlapping pair is larger.
low, high = [float(x) for x in range(8)], [float(x) for x in range(8, 16)]
assert abs(b.mann_whitney_p(high, low) - 2 / 12870) < 1e-12
assert abs(b.mann_whitney_p(low, high) - 2 / 12870) < 1e-12  # two-sided: the same either way round
assert b.mann_whitney_p(low, low) == 1.0
assert b.mann_whitney_p([1, 2, 3, 4, 5, 6, 7, 9.0], [0, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.0]) > 0.5

# The order of the conditions: for 3, 6 and 8 rounds, each condition's count in
# each position; exactly equal for 3 and 6, within one for 8; and all six
# permutations appear in six rounds.
conds = ("stopped", "idle", "busy")
for n, spread in ((3, 0), (6, 0), (8, 1)):
    orders = [b.round_order(i) for i in range(n)]
    assert all(sorted(o) == sorted(conds) for o in orders), orders
    for pos in range(3):
        counts = [sum(o[pos] == c for o in orders) for c in conds]
        assert max(counts) - min(counts) == spread, (n, pos, counts)
        if spread == 0:
            assert counts == [n // 3] * 3, (n, pos, counts)
assert len({tuple(b.round_order(i)) for i in range(6)}) == 6
assert b.round_order(6) == b.round_order(0) and b.round_order(7) == b.round_order(1)

# The round budget: the first five always start; a later one needs the worst
# round seen (not the last) with a margin to fit.
assert b.round_may_start(0, 5, 99999, 0, 19000)
assert b.round_may_start(4, 5, 99999, 3000, 19000)
assert b.round_may_start(6, 5, 19000, 0, 19000)              # the edge: 19000 + 0 <= 19000
assert not b.round_may_start(6, 5, 19001, 0, 19000)
assert b.round_may_start(5, 5, 14000, 2000, 19000)          # 14000 + 2300 <= 19000
assert not b.round_may_start(5, 5, 17000, 2000, 19000)      # 17000 + 2300 > 19000
assert not b.round_may_start(6, 5, 15000, 3500, 19000)      # the worst, 3500, would not fit
assert b.round_may_start(6, 5, 15000, 3000, 19000)

# The idle CPU: the mean of the windows is the budget's figure; one window with a
# periodic cost in it moves the mean, and not the median.
mean, median = b.idle_cpu([0.2, 0.2, 1.4])
assert abs(mean - 0.6) < 1e-12 and median == 0.2
print("bench_lib: ok")
