# What the daemon spawns each idle tick

SPEC §21: idle under 0.5% of one core and single-digit MB resident; §18 rule
15: degradation is a failing test. Every process `planariad` spawns is in its
cgroup, so every one counts (the bench, `nix/tests/bench.nix`, sums
`CPUUsageNSec` of `planariad.service` and `planarian-recovery.service`). This is
the census of what an idle tick runs on the real backend, from the code
(`Core::tick`, `Assembler::observe`, `Core::residue`, `refresh_unmanaged`,
`with_unmanaged`), and which of it grows with what.

A tick is 5 s. Numbers are processes per tick, with N the manifest's units, S
its Security services, T the template instances of the exported network tools
(unmanaged), E the always-observed unmanaged tools (seen running and protecting).
None is a retry loop and no tick calls the backend again unless it acted
(`residue`, a hold applied).

| Source | Command | Per tick | Grows with |
| --- | --- | --- | --- |
| `Assembler::observe` | `systemctl show` for all the manifest's system units in one command (`observe_many`, D28; a user manager's units one at a time). Only when that command fails: each unit alone, no new call once 5 s are spent (a hung systemd costs the tick about 20 s: the batch's 10 s timeout and one single call of up to 10 s; a persistent bad name costs N + 1 processes a tick while it lasts) | 1 (+ user units) | nothing (was N) |
| `Core::observe` → sessions | `loginctl list-sessions` once (`foreground_in` works on the sessions the tick listed; D28), and `loginctl show-session` per session | 1 + 1 per session | logged-in sessions (was 2 + 2 per session) |
| `Core::residue` | `systemctl show -p Id,NRestarts` (one for all the Security services; D27) | 1 if S > 0 | nothing (was S + one per hold unit, a hold unit for every managed network tool and every unmanaged instance) |
| `refresh_unmanaged` | `systemctl list-units` (cached once a tick) | 1 if a template tool is exported | nothing |
| `with_unmanaged` | `systemctl show` of the always-observed tools in chunks of 32, then the rotation's 8 | ceil(E / 32) + 1 | E, in 32s |
| `network_holds` | `nft list table` (only while a hold stands) | 0 idle | holds |
| exec probes | the probe's command, when its cadence is due | per due probe | the manifest's Exec probes |

Not processes: the footprint reads (`protecting`, files), `held` (a directory),
the journal and the generation reads, typed probes (threads and sockets), the
hardware reads every 60 s.

So an idle tick is 1 + 1 + 1 + 1 + 2 processes, about 6 on a machine with a
template tool (plus one per session, one per user unit, and the Exec probes
that are due), and none grows with the number of manifest units or of unmanaged
tool instances. Before D27, the residue rule's restart counts alone were S + H
processes, H the hold units (one per managed network tool and one per unmanaged
instance); before D28, a tick was N + 6 and a repair's second observation pass
was N more.

Wakeups: `cmd::run` waits for each child with `try_wait` and a 20 ms sleep, so
a command that lives 30 ms costs the daemon's main thread one or two wakeups
and its two reader threads and the child their own. The bench's wakeups are the
context switches of the threads alive at its samples.

Possible further savings, not done here: a blocking wait with a timeout in
`cmd::run` instead of the 20 ms poll (a helper thread that waits and reports
over a channel; it removes the polling wakeups and adds a thread a command, so
measure the wakeups first).
