import signal, threading, time
from vm_guard import GuestSilent, bounded

# A broken guard would hang the test: fail instead after 30 s.
signal.alarm(30)

# A normal call returns its value.
assert bounded(lambda: (0, "ok"), 5) == (0, "ok")

# What the call raises is raised to the caller (the driver's own errors).
try:
    bounded(lambda: (_ for _ in ()).throw(OSError(9, "Bad file descriptor")), 5)
    raise SystemExit("an error from the call was swallowed")
except OSError as e:
    assert e.errno == 9

# A call that never returns (a wedged guest) fails after the bound, not never.
never = threading.Event()
t0 = time.monotonic()
try:
    bounded(never.wait, 0.3, "the poll")
    raise SystemExit("a call that never returns was not bounded")
except GuestSilent as e:
    assert "the poll did not answer within 0.3 s" in str(e), str(e)
took = time.monotonic() - t0
assert 0.25 <= took < 3, took

# A call just inside the bound is not cut off.
assert bounded(lambda: (time.sleep(0.1), "late")[1], 2) == "late"

# The abandoned call does not stop the interpreter from exiting (daemon thread).
print("vm_guard tests passed")
