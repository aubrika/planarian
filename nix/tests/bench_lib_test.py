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
# The idle profile. /proc/<pid>/stat: the name may hold spaces and
# parentheses; utime (7) and stime (5) are counted after the last ')'.
assert b.proc_stat_ticks(
    "812 (plan (ariad) x) S 1 812 812 0 -1 4194560 100 0 0 0 7 5 0 0 20 0 9 0 12345 1000000 500 18446744073709551615") == 12
try:
    b.proc_stat_ticks("not a stat line")
    raise AssertionError("an unreadable stat line must raise")
except ValueError:
    pass

# The exec census: pid-prefixed and [pid N]-prefixed lines both count; a
# failed exec and a signal line do not.
strace = "\n".join([
    '812   execve("/run/current-system/sw/bin/systemctl", ["systemctl", "show", "--property=Id,Names", "a.service"], 0x7ffd /* 9 vars */) = 0',
    '[pid   813] execve("/run/current-system/sw/bin/systemctl", ["systemctl", "show", "--property=Id,Names", "b.service"], 0x7ffd /* 9 vars */) = 0',
    '814 execve("/run/current-system/sw/bin/loginctl", ["loginctl", "list-sessions", "--no-legend"], 0x7ffd /* 9 vars */) = 0',
    '815 execve("/usr/bin/loginctl", ["loginctl", "list-sessions", "--no-legend"], 0x7ffd /* 9 vars */) = -1 ENOENT (No such file or directory)',
    '812 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=813, si_uid=0, si_status=0, si_utime=0, si_stime=0} ---',
])
assert b.exec_census(strace) == {"systemctl show --property=Id,Names": 2, "loginctl list-sessions --no-legend": 1}, b.exec_census(strace)

# Context switches per thread name, threads of one name summed.
st = lambda v, n: f"Name:\tx\nvoluntary_ctxt_switches:\t{v}\nnonvoluntary_ctxt_switches:\t{n}\n"
assert b.thread_switches({"tick": [st(4, 1), st(6, 1)], "io": [st(5, 1)]}) == {"tick": 12, "io": 6}

# The CPU split: 0.3 s of cgroup CPU in 60 s is 0.5%, of which 6 ticks at
# 100 Hz (0.06 s) are the main process's own; children never go negative.
split = b.cpu_split(300_000, 6, 100, 60)
assert abs(split["cgroup_percent"] - 0.5) < 1e-12 and abs(split["self_percent"] - 0.1) < 1e-12, split
assert abs(split["children_percent"] - 0.4) < 1e-12 and split["tick_resolution_percent"] == 100 / 100 / 60, split
assert b.cpu_split(10_000, 6, 100, 60)["children_percent"] == 0.0


# The first round's failure says what happened. Runs cut off at the limit are
# "too slow for the limit" (with the frames each reached and the CPU); runs
# that finished with too few frame times say that; any run with a p99 is fine.
cut = {"frames": 33913, "p99_ms": None, "complete": False}
ok = {"frames": 35000, "p99_ms": 34.0, "complete": True}
few = {"frames": 50, "p99_ms": None, "complete": True}
assert b.first_round_error([cut, cut, ok], 1500, "X") is None
msg = b.first_round_error([cut, dict(cut, frames=32203), cut], 1500, "Intel Xeon 8573C")
assert msg == ("the first round recorded no frame times: 3 of 3 runs were cut off by the 1500 s limit before "
               "the demo finished (frames reached: [33913, 32203, 33913]): the runner is too slow for the limit; "
               "runner CPU Intel Xeon 8573C"), msg
assert "1 of 3 runs were cut off" in b.first_round_error([few, cut, few], 900, "X")
msg = b.first_round_error([few, few, few], 1500, "X")
assert "too few frame times" in msg and "cut off" not in msg, msg

# The CPU model: the first "model name" of /proc/cpuinfo; "unknown" without one.
assert b.cpu_model("processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8573C\nprocessor\t: 1\nmodel name\t: other\n") \
    == "Intel(R) Xeon(R) Platinum 8573C"
assert b.cpu_model("processor : 0\nvendor_id : x\n") == "unknown" and b.cpu_model("") == "unknown"
# The idle budget is read on a normalised figure: raw x baseline / calibration,
# the scale held within [0.5, 1].
assert b.BASELINE_CAL_S == 0.92 and b.MIN_SCALE == 0.5
assert b.idle_scale(0.92) == 1.0 and b.idle_scale(0.8) == 1.0, "a faster runner is not scaled up"
assert abs(b.idle_scale(1.084) - 0.92 / 1.084) < 1e-12, "a slower runner is scaled down by baseline / calibration"
assert b.idle_scale(1.84) == 0.5 and b.idle_scale(5.0) == 0.5, "the allowance stops at twice the baseline"
assert b.idle_scale(None) == 1.0 and b.idle_scale(0) == 1.0 and b.idle_scale(-1) == 1.0
# Run 47689953413: 0.535% raw at calibration 1.084 s is 0.454% on the baseline runner.
assert abs(b.idle_cpu_normalised(0.535, 1.084) - 0.4540) < 1e-4, b.idle_cpu_normalised(0.535, 1.084)
assert b.idle_cpu_normalised(0.535, 1.084) < 0.5 < 0.535
# A figure over budget on the baseline runner stays over it, and a slower runner
# does not excuse a figure far over (1.025% at 1.341 s is 0.703%).
assert b.idle_cpu_normalised(0.62, 0.92) == 0.62
assert b.idle_cpu_normalised(1.025, 1.341) > 0.5
# A fast runner's figure is unchanged.
assert b.idle_cpu_normalised(0.3, 0.9) == 0.3
print("bench_lib: ok")
