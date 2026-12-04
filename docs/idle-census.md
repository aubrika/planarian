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
| `Assembler::observe` | `systemctl show` for each manifest unit | N | the manifest |
| `Core::observe` → sessions, foreground | `loginctl list-sessions`, twice (`sessions`, then `foreground` asks again), and `loginctl show-session` per session each time | 2 + 2 per session | logged-in sessions |
| `Core::residue` | `systemctl show -p Id,NRestarts` (one for all the Security services; D27) | 1 if S > 0 | nothing (was S + one per hold unit, a hold unit for every managed network tool and every unmanaged instance) |
| `refresh_unmanaged` | `systemctl list-units` (cached once a tick) | 1 if a template tool is exported | nothing |
| `with_unmanaged` | `systemctl show` of the always-observed tools in chunks of 32, then the rotation's 8 | ceil(E / 32) + 1 | E, in 32s |
| `network_holds` | `nft list table` (only while a hold stands) | 0 idle | holds |
| exec probes | the probe's command, when its cadence is due | per due probe | the manifest's Exec probes |

Not processes: the footprint reads (`protecting`, files), `held` (a directory),
the journal and the generation reads, typed probes (threads and sockets), the
hardware reads every 60 s.

So an idle tick is N + 2 + 1 + 1 + 2 processes, about N + 6 on a machine with
a template tool, and none grows with the number of unmanaged tool instances.
Before D27, the residue rule's restart counts alone were S + H processes, H the
hold units (one per managed network tool and one per unmanaged instance).

Wakeups: `cmd::run` waits for each child with `try_wait` and a 20 ms sleep, so
a command that lives 30 ms costs the daemon's main thread one or two wakeups
and its two reader threads and the child their own. The bench's wakeups are the
context switches of the threads alive at its samples.

Possible further savings, not done here (each changes something that is read or
the alarm path, or is a larger change): one `loginctl list-sessions` a tick (the
two calls are `sessions` and `foreground`); `Assembler::observe` asking
`observe_many` for all the manifest's units in one command; a blocking wait
with a timeout in `cmd::run` instead of the 20 ms poll.
