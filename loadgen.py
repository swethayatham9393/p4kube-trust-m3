#!/usr/bin/env python3
"""
loadgen.py  —  our own load generator (runs on the client node).

Fires N requests at the virtual IP with concurrency C and attributes each
response to the node that served it by reading the response body (the heavy
backend replies "<node> <digest>"). Prints a JSON summary so the collector in
the notebook can parse it. Stdlib only.

    python3 loadgen.py http://10.0.0.2/ 2000 200
"""
import json
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

URL = sys.argv[1] if len(sys.argv) > 1 else "http://10.0.0.2/"
N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
C = int(sys.argv[3]) if len(sys.argv) > 3 else 200
TIMEOUT = float(sys.argv[4]) if len(sys.argv) > 4 else 5.0


def one(_):
    t0 = time.time()
    try:
        with urllib.request.urlopen(URL, timeout=TIMEOUT) as r:
            body = r.read().decode(errors="replace").strip()
        node = body.split()[0] if body else "?"
        return node, (time.time() - t0) * 1000.0, True
    except Exception:
        return None, (time.time() - t0) * 1000.0, False


def main():
    per_node, lats, ok = {}, [], 0
    with ThreadPoolExecutor(max_workers=C) as ex:
        for node, ms, good in ex.map(one, range(N)):
            if good:
                ok += 1
                lats.append(ms)
                if node:
                    per_node[node] = per_node.get(node, 0) + 1
    lats.sort()
    summary = {
        "url": URL, "n": N, "c": C,
        "total_ok": ok, "failed": N - ok,
        "per_node": per_node,
        "mean_ms": round(sum(lats) / len(lats), 1) if lats else None,
        "p50_ms": round(lats[len(lats) // 2], 1) if lats else None,
        "p99_ms": round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 1) if lats else None,
    }
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
