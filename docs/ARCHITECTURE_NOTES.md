# Clean-room controller — architecture decision & future hooks

## Decision: how our controller drives the switch
**We use direct register writes** (bmv2 `simple_switch_CLI`), derived from the P4
program `p4kube_LBBENCH_TRUST.p4`. For virtual IP `10.0.0.2` (deployment index
`dpl-2 = 0`) the switch hashes new connections across `replica_count[0]` backends
and forwards to `ip_addresses[0..k-1]` on `node_port[0]`. So our controller sets
the eligible pool by writing:

    ip_addresses[0..k-1] = <node data-plane IPs of eligible nodes>
    replica_count[0]     = k
    node_port[0]         = <NodePort of the backend service>

This is enough for the **core project**: the telemetry-lie attacks (under-report,
over-report, memory lie, collusion) are injected in the controller's decision
logic, and all defense layers (cross-check, watchdog, reputation, switch-counter)
run in the controller. Low-risk, already wired in `controller.py` / `SwitchControl`.

## What register-writes CANNOT demonstrate
Only the **forged-packet attack** (a node sending its own crafted control packet
on the unauthenticated channel) and its **authentication defense**. That attack is
the one our load defenses can't catch anyway, and the base P4Kube paper leaves
channel security to future work — so it's a **thesis extension**, not core.

## Control-packet format (from the original P4Kube paper, for the future chapter)
Grigoryan, Penkowski, Kwon — *P4Kube: In-Network Load Balancer for Kubernetes*
(arXiv 2505.05996). The plugin sends a UDP control packet to the router:

- reserved UDP control port: **7777**
- payload carries:
  - **NodePort** number
  - **replica count**
  - **list of node IPs** hosting replicas (duplicate IPs => weighted balancing)
  - **virtual IP** and **port**
- the P4 parser extracts these and the ingress pipeline writes them to registers
- **no authentication / validation** of control packets — the register path trusts
  any UDP packet on 7777 (this is the forged-packet vulnerability, by omission)

To build the authentic sender later we still need exact field widths/order from
the switch's `include/headers.p4` + `include/parsers.p4`. With those, our
controller could push via the real control packet instead of register writes,
which would let us (a) demo the forged-packet attack natively and (b) evaluate a
signed/authenticated control channel as the defense.

## Novelty framing (confirmed by the base paper)
The original P4Kube is **not load-aware** — it balances by replica count and node
IPs, with **no measured load signal**, and lists load-aware balancing as **future
work**. So the misreporting threat only exists in the load-aware extension this
project implements. Contribution story: *P4Kube proposed in-network LB and left
load-awareness as future work; we implement it, show it introduces a trust
vulnerability, and defend it.*
