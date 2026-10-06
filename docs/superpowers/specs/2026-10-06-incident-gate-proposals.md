# False-alarm reduction: incident-gate proposals D37 and D38

Status: **proposed — awaiting owner decision.** Nothing here is implemented.

## 1. Problem

On the owner's real service runs (10 runs, Sep 21–30, ~78 h, teacher
healthy in every run), with the two known attacks excluded (the dnscat2
tunnel to `192.168.118.116`, and the owner's own router test against
`192.168.31.1` on Sep 24 02:00–02:07), the frozen D28 detector flags
**7,189 of 367,847 benign flows (1.95%)** and the aggregator opens
**4,571 benign incidents — about one false incident per minute.** The
per-flow rate is acceptable; the incident volume is not.

Reproduce with:

```
python3 docs/2026-09-22-limited-deployment/fpr.py --all \
  --exclude-ip 192.168.118.116 \
  --exclude-span 192.168.31.1 "2026-09-24 02:00" "2026-09-24 02:07" \
  --breakdown
```

Where the false flags come from (`--breakdown`):

| Reason | Flags | Dominant services |
|---|---|---|
| `specialist_multimodz` (multimodz percentile ≥ 0.99201, core fused < 0.99) | 4,366 (61%) | 4-pkt/276 B TLS to Alibaba Cloud and AWS (core ≈ 0.36); identical 10-pkt/740 B HTTP fetches to five port-80 hosts; ~36 s idle TLS to Cloudflare/Google/Telegram (fused ≈ 0.98) |
| `core_threshold` (fused ≥ 0.99) | 2,823 (39%) | Telegram `149.154.167.99:443`; LAN discovery multicast/broadcast (mDNS, SSDP, `255.255.255.255:8610`, `239.255.102.18`); DNS-over-TCP to `192.168.90.200` |

## 2. Constraint: the detector stays frozen

The D28 verdict is `pred = core_alert OR mm_alarm`
(`nids/scoring.py:276`), with thresholds pinned in
`models/d28_fusion.json` (`tau_deployed 0.99`, multimodz
`tau 0.9920124251164855`, target class SqlInjection). Changing that gate
would break README invariants 1–2 (artifact and algorithmic parity), the
S2 parity-golden "verdict columns exact" gate, and would need
research-side re-validation.

Both proposals are therefore **post-detection incident gates**. They
change which attack decisions are turned into incidents. They never
change a score, a verdict, a route, or a line of `decisions.jsonl`.
The existing allow/IOC triage layer (B4) cannot do this job: by design
it never converts an `attack` verdict.

## 3. D37 — multimodz corroboration floor

**Rule.** A decision with `reason == "specialist_multimodz"` (multimodz
fired, core did not) **and** `fused < 0.90` is not submitted to the
aggregator.

**Why it is safe on the evidence we have.** Multimodz is essential —
98.5% of real attack flags (13,281 of 13,477) are multimodz-only — but
every true-attack multimodz-only flag scores high on the core ensemble
too:

| Evidence set | Lowest `fused` of a multimodz-only true-attack detection |
|---|---|
| Live: dnscat2 + router scan (13,281 flags) | 0.9747 |
| Benchmark S1–S3 (SqlInjection, WebScan, Slowloris windows) | 0.981 |

The benign multimodz-only flags it removes sit far below that (core ≈
0.36–0.82). The floor 0.90 leaves ≥ 0.07 margin. **Hard ceiling: the
floor must never go above ~0.97** — benchmark S1 `W12:DoS-Slowloris` is
detected by a single multimodz-only decision at 0.987, and live dnscat2
reaches down to 0.9747.

SqlInjection concern (multimodz's pinned target class): on S1–S3 every
SqlInjection window is detected by the **core** threshold (96 of 98
detections in S1 W3); the multimodz-only SQLi detections score 0.981.
No SQLi window depends on a multimodz-only flag below 0.90.

**Measured effect** (offline replay of every run's attack decisions
through the real `AlertAggregator`; the replay reproduces the recorded
incident count to within 1):

| Floor | Benign flags removed | Benign incidents | Real attack incidents kept | Benchmark windows lost |
|---|---|---|---|---|
| none (today) | 0 | 4,572 | 12 / 12 | — |
| 0.80 | 1,446 | 3,525 (−22.9%) | 12 / 12 | 0 / 17 |
| **0.90 (proposed)** | **1,697** | **3,276 (−28.3%)** | **12 / 12** | **0 / 17** |
| 0.95 | 1,706 | 3,270 (−28.5%) | 12 / 12 | 0 / 17 |

0.95 buys 9 more flags for a third of the margin; 0.90 is the proposal.

## 4. D38 — LAN multicast / broadcast destinations

**Rule.** An attack decision whose destination is IPv4 multicast
(`224.0.0.0/4`), IPv6 multicast (`ff00::/8`) or the limited broadcast
`255.255.255.255` is not submitted to the aggregator.

This is LAN service discovery (mDNS from 72 hosts, SSDP, port-8610
broadcast, `239.255.102.18`) — a traffic class absent from the
detector's training manifold, flagged mostly by the core threshold.

Not included: directed broadcast (`x.x.x.255`). Recognising it needs
the local subnet masks (`.255` is a valid host on anything wider than
/24); it is only 19 flags. Revisit with an explicit `--local-nets`
setting if it matters.

**Measured effect:**

| | Benign flags removed | Benign incidents | Real attack incidents kept | Benchmark windows lost |
|---|---|---|---|---|
| D38 alone | 828 (694 multicast, 134 limited broadcast) | 3,868 (−15.4%) | 12 / 12 | 0 / 17 |
| **D37 (0.90) + D38** | **2,525** | **2,572 (−43.7%)** | **12 / 12** | **0 / 17** |

(With the `.255` directed-broadcast heuristic as well, D38 would remove
847 flags / −15.8%; it is excluded for the reason above.)

**Blind spot, stated plainly.** Attacks *carried to* a multicast or
broadcast address produce no incident: e.g. LLMNR/NBT-NS/mDNS query
floods, SSDP-based discovery abuse inside the LAN. The common LAN
attack in this family, Responder-style poisoning, answers victims over
**unicast**, and the follow-on credential capture is unicast too — those
flows remain fully gated by the normal path. Reflection DDoS that uses
these protocols hits the victim over unicast as well.

## 5. Design (both rules)

- **Where:** a small `IncidentGate` in `Pipeline.handle_flow`, between
  the decision append and `aggregator.submit`. New module
  `nids/gate.py`; pure, stateless rules.
- **Off by default.** Enabled per rule: `--gate-mm-floor 0.90`,
  `--gate-mcast`; `--gate-mode shadow|enforce` (default `shadow`).
- **Shadow:** every decision is still submitted (incidents unchanged);
  each decision the gate *would* drop gets one line in
  `gate.jsonl` `{key, ts, rule, reason, fused, dst_ip, dst_port}`.
- **Enforce:** those decisions are not submitted; the same
  `gate.jsonl` line is written. Nothing is deleted — the decision line in
  `decisions.jsonl` keeps `verdict: "attack"`.
- **Always bypass:** triage IOC copies (`reason == "ioc_match"` —
  known-bad wins).
- **Unaffected:** the correlation channel (sweeps, `beacon_pair`,
  `dns_unexpected_server`) still sees every decision; `nids.cli queue`,
  the engine sidecar and the syslog sink behave as today (the sink only
  sees incidents that are formed).
- **Report:** `live_report.json` gains `incident_gate {mode, rules,
  would_drop|dropped by rule}` only when a rule is enabled (same
  byte-identical-when-off law as `triage` and `alert_sink`).
- **Archive:** add `gate.jsonl` to `nids/archive.py` `ARCHIVE_FILES`.
- **Offline:** `nids.cli gate-sim --runs ROOT [--mm-floor X] [--mcast]`,
  read-only and streaming (the `triage-sim` precedent), reporting the
  table in §3/§4 for any set of recorded runs.

## 6. Re-validation plan (all must pass before `enforce`)

1. **Gates:** `python3 -m pytest -q` green; `nids.cli verify` PASS (15
   checks); parity-golden unchanged (detector untouched).
2. **Off = identical:** with no gate flag, every output of a replay is
   byte-identical to today (test).
3. **Recorded live runs:** `gate-sim` over all service runs reproduces
   §3/§4 and keeps 12/12 known-attack incidents.
4. **Benchmark:** S1–S3 — every labeled window keeps at least one
   gate-surviving detector-positive decision (17/17), and the Step 2
   regression scalars are unchanged with the gate off.
5. **Attack diversity on a real interface (not loopback — loopback is a
   known OOD artifact):** dnscat2, `sqlmap` (SQLi, multimodz's class),
   `hydra`, `nikto`, an `nmap` scan, and a Responder-style LLMNR/NBT-NS
   poisoning run (exercises D38's blind spot). Pass = no attack loses
   its incident under the gate.
6. **Shadow on the live service ≥ 7 days:** daily `gate.jsonl` counts
   per rule; owner reviews the top would-drop services. **Any
   would-drop decision touching a known attack aborts enforcement.**
7. **Enforce**, keeping `gate.jsonl` permanently as evidence.

Success: ≥ 25% (D37) and ≥ 12% (D38) fewer benign incidents in the
shadow week, with zero attack incidents lost on every labeled set.

## 7. Alternatives considered

| Alternative | Why not |
|---|---|
| Change the D28 OR-gate or raise multimodz `tau` | Detector change: breaks parity gates and README invariants 1–2, needs research re-validation; same alert reduction is available post-detection |
| Allowlist the noisy services (B4 triage) | Cannot convert `attack` verdicts by design; per-service lists are whack-a-mole |
| Stop scoring multicast before detection | Removes evidence from `decisions.jsonl` and from correlation; the post-detection gate keeps both |
| Require core corroboration for **all** multimodz flags | Would lose 98.5% of real attack flags — multimodz is the detector that actually catches them |

## 8. Owner decisions

| # | Decision | Proposed |
|---|---|---|
| D37 | Adopt the multimodz corroboration floor, value | Yes, 0.90 (never > 0.97) |
| D38 | Adopt the multicast/broadcast gate, scope | Yes — multicast + limited broadcast; no directed-broadcast heuristic |
| — | Shadow length before enforce | 7 days |
| — | Should would-drop decisions also appear in `nids.cli queue`? | No (queue stays uncertain-only) |
