# Clean-room P4Kube — setup notes for the paper

## Why requests sent to node9 were answered by other nodes (Dec 2, 2026)

It's how Kubernetes routes traffic to a service.

**1. A NodePort is a shared door, not a direct line to one pod.**
When a request arrives at any node's port 31800, a Kubernetes component on that node called **kube-proxy** decides which pod gets it. By default it picks **any** heavy-server pod in the whole cluster, to spread the load. So "node9's port 31800" really means "the service's door on node9", not "node9's server".

**2. `externalTrafficPolicy: Local` (set Dec 1) stops this for outside traffic.**
It tells kube-proxy: "when a request comes **from outside**, answer it only with the pod on this node". That's why the node9 test passed: client traffic through the switch counts as outside traffic, so dropping node9 at the switch really did take node9 out of service (node9 served 0 of 300).

**3. But the probe's requests came from inside node9 itself.**
For requests that start on the node itself, kube-proxy doesn't apply the "Local" rule and spreads them across all pods again. This appears to be deliberate in Kubernetes, so that a node can still reach the service even if its own pod is down. Test: node9 "probing itself" through the door got answers from node1, node3, node4, node6 and node7, never node9.

**4. The fix skips the door entirely.**
Every pod has its own address (node9's is `10.244.9.6`). Sending requests straight to that address on port 8080 bypasses kube-proxy, so there's no routing decision: it can only reach node9's own pod. The new probe got 4 of 4 answers from node9.

Result with the fixed probe (one request at a time), node9 overloaded at 100% CPU:

| | Success | Avg latency |
|---|---|---|
| node1 (healthy) | 1.0 | 137 ms |
| node9 (overloaded) | 1.0 | 521 ms (×3.8 slower) |

**For the paper:** to measure one node's health inside Kubernetes, you have to probe its pod directly, not through the service port, because service routing hides which node actually answered.

---

## All setup findings (Dec 1–2, 2026)

**1. Switch health check must not match itself.** Linux stores only the first 15 characters of a process name (`simple_switch_g`), so `pgrep -x simple_switch_grpc` never matches. `pkill -f simple_switch` also kills the shell running it (its own command line contains the text). Fix: anchored pattern `^(/usr/bin/)?simple_switch_grpc`.

**2. Start the switch as a system service.** Starting `simple_switch_grpc` from the notebook over SSH hung the cell (the switch kept the SSH session open). Fix: `systemd-run --unit=p4switch ...` — fully detached; survives closing Jupyter.

**3. A restarted switch is empty.** Its forwarding rules and registers are wiped. P4Kube's `mycontroller.py` can't reinstall them on this slice (protobuf version mismatch: `Merge() got an unexpected keyword argument 'allow_unknown_field'`), so the same 12 `ipv4_lpm` rules are installed with `simple_switch_CLI` on Thrift port 9090.

**4. Workers go NotReady when the switch is down.** They reach the master through the P4 switch. They recover by themselves ~1 min after forwarding is back.

**5. `kubectl top` lags about one minute.** A fixed 25 s wait gave wrong labels (a stressed node read 75%, an idle node still read 100%). Fix: wait until the reading actually crosses the threshold before measuring.

**6. `externalTrafficPolicy: Local` is required.** With the default policy, a request reaching node1 can be served by a pod on any node, so a node removed at the switch keeps serving. Test after the fix: node9 removed → served 0 of 300.

**7. Probe the pod, not the NodePort.** See the section above: traffic that starts on the node itself ignores the Local policy.

**8. CPU stress must run inside the service's own pod.** `stress-ng` started over SSH runs outside Kubernetes; Linux favours the Kubernetes pods, so the service never slowed (probe slowdown ×1.0 even at 100% node CPU). Fix: `burn.py`, run inside the heavy-server pod (3× more busy workers than CPUs). Result: overloaded pod ×3.8 slower.

**9. Probe one request at a time.** With 6 in flight, even a healthy server queues (776 ms) and the healthy/overloaded gap shrinks to ×1.9. One at a time gives ×3.8.

**10. Watchdog uses a relative test.** A node is flagged when it is more than 2× slower than the median node (like Envoy's outlier detection), so no hand-tuned millisecond cutoff is needed.

**11. Reputation must only punish lies that hide load.** Punishing a node that claims MORE load than it has removes it — exactly what an over-reporting attacker wants (memory-lie, Dec 1). Fix: trust drops only when reported < true. Related: Envoy caps ejections (`max_ejection_percent`); FLARE (federated learning) uses soft exclusion.

## Run A result highlights (Dec 2, 3 repeats, 39 runs)

- Every attack lands with defenses off (15/15); the full stack recovers in 15/15.
- Watchdog alone (trusts no report) removed every overloaded liar: 6/6 runs.
- Probe latency separates cleanly: healthy 135–175 ms, overloaded 479–533 ms.
- Run 36: node3 read 89% CPU — just under CrossCheck's 90% threshold, so CrossCheck alone would have kept it. The Watchdog removed it (499 ms). Concrete case for layering defenses.
- Dec 1 sweep: its probe columns (`resp_success`, `resp_latency_ms`) measured the wrong nodes (finding 7) — use Dec 2 data for anything about the Watchdog.
