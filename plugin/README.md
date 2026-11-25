# Modified kubectl plugin

`main.go_LBBENCH_TRUST` is the upstream P4Kube kubectl plugin
(`kubectl-plugin/main.go`, load-aware variant) with **one addition**: a telemetry
knob that lets chosen nodes report a load that differs from reality. This is how
the trust study injects each attack in a controlled, repeatable way on our own
slice — no external attacker, no forged packets here (the forged-packet attack is
separate, in `dataset/forge_control_packet.py`).

With no environment variables set, the plugin behaves **exactly** like stock
load-aware. The lie is controlled entirely by env vars:

| Env var | Meaning |
|---------|---------|
| `LBT_NODE` / `LBT_NODES` | which node (or comma-separated nodes) lie |
| `LBT_CPU_SCALE` | multiply the target's real CPU ratio (e.g. `0.3` = report 30% of true) |
| `LBT_MEM_SCALE` | same, for memory |
| `LBT_CPU_SET` | claim a fixed CPU ratio, ignoring reality (e.g. `0.99` = "I'm at 99%") |
| `LBT_MEM_SET` | claim a fixed memory ratio |

The `SET` knobs exist because a near-idle node cannot be pushed over the 90%
threshold by a multiplier — over-reporting from idle needs an absolute claim.

Examples:

```bash
# under-report: an overloaded node9 claims 30% CPU -> keeps getting traffic
LBT_NODES=node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer

# over-report: a healthy node9 claims 99% CPU -> switch drops it
LBT_NODES=node9 LBT_CPU_SET=0.99 ./kubectl-p4_loadbalancer

# collusion: node3 and node9 both under-report
LBT_NODES=node3,node9 LBT_CPU_SCALE=0.3 ./kubectl-p4_loadbalancer
```

The change is localized to `checkNodeOverloaded()` (where the scale/set is
applied before the overload test) and `init()` (where the env vars are read).
