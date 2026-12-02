#!/usr/bin/env python3
"""
heavy_server.py  —  a CPU-bound backend for the P4Kube trust study.

Unlike a static nginx page (answers in ~1 ms at any load), this server burns CPU
on every request (HASH_ITERS SHA-256 rounds). So a node pinned to 100% CPU
*cannot* answer fast — overload finally shows up as response latency, which is
exactly what the Watchdog defense needs to observe.

It replies with the node's name (from the downward-API env NODE_NAME), so the
collector can attribute each request to the node that served it by reading the
response body — no access-log scraping, backend-agnostic.

Stdlib only, so it runs in a stock python image with no build step.
Env:
  NODE_NAME   node this pod runs on (injected by the DaemonSet via downward API)
  HASH_ITERS  CPU work per request (default 200000; tune so one request is tens
              to a few hundred ms, not seconds)
  PORT        listen port (default 8080)
"""
import hashlib
import os
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NODE = os.environ.get("NODE_NAME", os.uname().nodename)
ITERS = int(os.environ.get("HASH_ITERS", "200000"))
PORT = int(os.environ.get("PORT", "8080"))


def burn(n: int) -> str:
    """CPU-bound work: n rounds of SHA-256. Returns a short digest so the work
    can't be optimized away."""
    h = b"p4kube-trust"
    for _ in range(n):
        h = hashlib.sha256(h).digest()
    return h.hex()[:8]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        digest = burn(ITERS)
        body = f"{NODE} {digest}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):   # quiet; the collector attributes by body
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    print(f"heavy backend on :{PORT} node={NODE} hash_iters={ITERS}", flush=True)
    Server(("0.0.0.0", PORT), Handler).serve_forever()
