"""A host-side bound for calls to a VM's shell (used by the gym VM test).

The NixOS test driver's `machine.execute(cmd, timeout=N)` puts the timeout in
the guest (`timeout N bash -c ...`); the host then reads the shell socket with
no bound of its own. A guest that has stopped answering (a wedged kernel) never
replies, so the call blocks until the test's own limit closes the socket, and
the failure is then `[Errno 9] Bad file descriptor`, an hour later
(policy-daemon-session-drop-rebind, run 47473724811: judge started 04:15:10,
reported 05:14:22). `bounded` gives the call a bound on the host.
"""
import threading


class GuestSilent(Exception):
    """The guest did not answer within the bound."""


def bounded(fn, limit_s, what="a call to the guest"):
    """Run fn() and return its value, raise what it raises, or raise
    GuestSilent if it has not finished in limit_s seconds.

    fn runs in a daemon thread, so a call stuck on a dead socket does not keep
    the driver from exiting; the stuck call is abandoned (the shell it used is
    not trusted afterwards, so the caller fails rather than carries on).
    """
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as e:  # handed to the caller below
            box["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit_s)
    if t.is_alive():
        raise GuestSilent(f"{what} did not answer within {limit_s} s")
    if "error" in box:
        raise box["error"]
    return box["value"]


def guest_call(call, limit_s, what, report, silent=print):
    """`bounded`, plus what a test does with a failure.

    A guest that answers with an error is reported (`report`, which may read
    the guest again: it still answers). A guest that is silent is not: its
    shell is not trusted, and another read would hang too, so only `silent`
    (no guest read) is told, and GuestSilent is raised either way.
    """
    try:
        return bounded(call, limit_s, what)
    except GuestSilent as e:
        silent(f"guest check: {e}")
        raise
    except Exception as e:
        report(f"{what}: {e}")
        raise
