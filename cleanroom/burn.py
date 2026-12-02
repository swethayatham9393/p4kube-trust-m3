#!/usr/bin/env python3
"""
burn.py  —  overload a node's backend from INSIDE its heavy-server pod.

Why: stress-ng started over SSH runs outside Kubernetes, and Linux gives the
Kubernetes pods priority over it, so the web server kept getting CPU and the
probe saw no slowdown (Dec 2 probe test: x1.0). Burning CPU inside the pod's own
container makes the service itself overloaded -- the realistic case -- and the
node's CPU (kubectl top) still reads high.

Run from the master, script fed on stdin (nothing to install in the pod):
    kubectl exec -i <pod> -- python3 - <level> <seconds> [<mult>] < burn.py
It forks into the background and returns at once. mult x CPUs busy workers, each
busy `level`% of every 100 ms. level<100 with mult=1 -> node near level% CPU (busy
but not overloaded). level=100 with mult=3 -> 3x more demand than CPUs: a truly
overloaded service (the web server gets ~1/3 of its usual CPU share). Stops by itself after <seconds> (safety net), or:
    kubectl exec <pod> -- sh -c 'kill $(cat /tmp/burn.pids)'
Stdlib only.
"""
import os
import sys
import time

LEVEL = max(1, min(100, int(sys.argv[1]) if len(sys.argv) > 1 else 100))
SECS = int(sys.argv[2]) if len(sys.argv) > 2 else 900
MULT = max(1, int(sys.argv[3]) if len(sys.argv) > 3 else 1)

if os.fork():            # parent returns at once, so `kubectl exec` finishes
    sys.exit(0)
os.setsid()
if os.fork():
    os._exit(0)
fd = os.open(os.devnull, os.O_RDWR)
for i in (0, 1, 2):
    os.dup2(fd, i)

deadline = time.time() + SECS
busy = 0.1 * LEVEL / 100.0
idle = 0.1 - busy
pids = [os.getpid()]
for _ in range(MULT * (os.cpu_count() or 1)):
    pid = os.fork()
    if pid == 0:
        while time.time() < deadline:
            t = time.time()
            while time.time() - t < busy:
                pass
            if idle > 0:
                time.sleep(idle)
        os._exit(0)
    pids.append(pid)
with open("/tmp/burn.pids", "w") as f:
    f.write(" ".join(map(str, pids)))
try:
    while True:
        os.wait()
except ChildProcessError:
    pass
