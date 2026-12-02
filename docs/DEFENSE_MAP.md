# Defense coverage — which mechanism stops which attack

All defenses live in `controller.py` and are passed to `Controller(..., defenses=[...])`.
Offline-tested: every attack lands with defenses off and is handled with them on.

| # | Attack | What the node does | Defense that handles it | Prevent or detect |
|---|--------|--------------------|-------------------------|-------------------|
| 1 | **Under-report** | overloaded, reports low → stays in rotation | **CrossCheck** excludes it (true load > 90% but served) | **Prevent** |
| 2 | **Over-report** | idle, reports high → gets dropped | **CrossCheck** re-admits it (true load healthy) | **Prevent** |
| 3 | **Memory lie** | idle, claims high memory → dropped | **CrossCheck** re-admits it (true mem healthy) | **Prevent** |
| 4 | **Collusion** | several nodes under-report together | **CrossCheck** excludes each overloaded-but-served liar; **Reputation** erodes their trust | **Prevent** |
| 5a | **Forged erase** | spoofed packet drops a healthy victim | **ControlAuth** rejects the unsigned packet (victim stays); **CrossCheck** re-admits a healthy node wrongly dropped | **Prevent** |
| 5b | **Forged boost** | spoofed packet grabs a huge share | **ControlAuth** rejects it; **CounterCheck** detects the share/entropy skew if the channel is unauthenticated | **Prevent** (auth) / **Detect** (counter) |

## The five mechanisms

- **CrossCheck** — decides eligibility on the **true** load read from the metrics-server, ignoring the node's claim. Covers all four telemetry lies (1–4) and re-admits forge-erase victims. *The backbone.*
- **Watchdog** — probes each node's real service latency/success (heavy backend makes overload visible). Independent confirmation of 1 & 4 with no trusted report.
- **Reputation** — per-node trust decays when report-vs-truth keeps disagreeing. Catches stealthy/intermittent lying and compounding collusion.
- **CounterCheck** — switch-counter share + Shannon entropy. **Detects** the forged packet's *effect* (skew) and over-concentration — the one thing CrossCheck can't see. Forge-proof (switch-measured).
- **ControlAuth** — HMAC on control messages. **Prevents** the forged packet: a node without the controller's key can't produce a valid MAC, so its forged list is rejected. The only defense that *prevents* rather than *detects* attack 5.

## How to enable (one line)
```python
KEY = b"controller-secret-key"
defenses = [
    CrossCheck(cfg),
    Watchdog(cfg, probe_fn),      # probe_fn(node) -> (success, latency_ms)
    CounterCheck(cfg),            # pass observed_share=... to Controller.cycle
    ControlAuth(KEY),
    reputation,                   # a shared Reputation instance (persists across cycles)
]
Controller(cfg, run_master, switch, attack=atk, defenses=defenses, reputation=reputation)
```

## Honest notes
- **Prevent vs detect for the forged packet:** with `ControlAuth` on, the forge is rejected outright (prevention). With it off, `CounterCheck` can only *flag* the resulting skew (detection) — because an unauthenticated forged packet overrides the controller by design.
- **CrossCheck assumes the metrics-server is honest** (the node distorts the forwarded value, not the kernel-level accounting). That is the model's one stated assumption; `Watchdog` is the fallback that needs no trusted report.
