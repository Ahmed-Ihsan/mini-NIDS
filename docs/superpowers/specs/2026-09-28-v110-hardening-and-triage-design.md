# V1.10 Hardening and Post-Detection Triage — Design

Date: 2026-09-28
Status: **draft — awaiting owner approval (see §11 Open decisions)**
Evidence base: `out/live_runs/service/*` (10 real-network runs, 132,244
decisions, ~17.7 h), Suricata `eve.json*` (6 files), lab ground truth
`192.168.118.116` = dnscat2 server (owner statement, 2026-09-28).

---

## 1. Context and goal

The 2026-09-28 log review found (a) evidence-integrity defects in the live
service and (b) a detection blind spot that the frozen D28 detector cannot
close by itself: the dnscat2 tunnel scores `fused` ≈ 0.984 in every flow,
below the frozen 0.99 core threshold, so only 9 of 97 flows (9.3%) became
`attack`; 88% sat in `uncertain/gray_zone`, and the background tagger then
marked 5 of the tunnel's 8 incidents `background_suspect`.

This design adds **post-detection** mechanisms only. It follows the same
rule as the aggregator and correlation specs: detection stays frozen, every
new layer is additive, and `decisions.jsonl` is never rewritten or filtered.

Two parts:

- **Part A — Evidence integrity (V1.9.x).** Bug-class fixes, no new features.
- **Part B — Triage and detection intelligence (V1.10).** New additive
  channels, all verifiable offline against recorded runs.

## 2. Non-goals (explicitly frozen)

- D28 scorer, weights, thresholds (`att 0.99`, `norm 0.95`, `ood 0.05`,
  `spec_multimodz 0.992…`), feature contract (59 features), models.
- Any training, update or promotion path (README invariant 3, manifest P8).
- Rewriting a verdict, a route, or a line of `decisions.jsonl`.
- Suricata configuration (system-level, needs root; handled as an ops
  runbook, §9). No new external infrastructure.
- Changing the multimodz specialist on encrypted ports — V2.0 work with
  new evidence, not a V1.x change.

## 3. Evidence summary (drives every requirement)

| Finding | Measured value | Requirement |
|---|---|---|
| Duplicate emission of one flow (`sweep` + `gc`, 1–2 s apart) | 484 duplicate keys / 23,858 flows (4 h run); 483 are gc+sweep | A1 |
| Run killed without clean stop → no `live_report.json` | 8 h run lost its report; engine report stale by 8 h | A2, A3 |
| dnscat2 flows scored 0.9823–0.9881 (p5–p90) | 9/97 flagged; 85 in gray zone | B1 |
| Pair fused-score stability separates dnscat2 from all benign pairs | dnscat2 sd 0.0026; router 0.028; Telegram 0.18; Cloudflare 0.007–0.02 at median 0.971 | B1 |
| Tunnel uses `.116` itself as DNS server | 13,814 Suricata dns events, 0 alerts | B3 |
| 5/8 tunnel incidents tagged `background_suspect` (`long_persistent`/`burst_repeat`) | INC-000067…74 | B2 |
| `uncertain` = 43% of decisions (56,887) | 42,905 of them verdict=normal | B5 |
| Safe allowlist coverage of `uncertain` | ≈ 1.8–2.3% | B4 (keep it small) |
| Safe blocklist coverage of `uncertain+normal` | 121 flows, 0.28% (B1 rule: 117, 0 false positives) | B4 |
| Teacher confidence is a constant 0.65 (2,138/2,138 labels) | trusted (≥0.80) never true | §8 (M2) |

## 4. Part A — Evidence integrity

### A1. Single emission per flow

**Problem.** `flow.sweep()` reads `flow.get_data()` outside `session._lock`,
deletes the key later, then emits. cicflowmeter's own background GC can emit
the same flow in that window.

**Requirement.**
1. Root cause: `sweep()` removes the flow from `session.flows` **under the
   lock before** `get_data()` (pop-then-read), so a flow has exactly one
   owner. The task MUST first reproduce the double emission in a test, then
   confirm the fix removes it (the gc-thread hypothesis is unverified until
   reproduced).
2. Defence in depth: `Pipeline.handle_flow` keeps a **bounded** recent-key
   set (cap 65,536 keys, insertion-ordered eviction) and drops a second
   emission of a key already emitted, counting it. Suppressed duplicates are
   never hidden: `live_report.json.ingest.duplicates_suppressed` and one
   `loop_events` entry of type `duplicate_suppressed` per 1,000 suppressed.
3. The first emission wins; verdicts of the 484 observed pairs were
   identical, so no evidence is lost.

**Acceptance.** Replay/golden parity unchanged (replay never sweeps).
Regression test reproducing the race; test that a duplicate key produces one
decision line and increments the counter; memory of the recent-key set is
bounded (property test).

### A2. Periodic report checkpoint (product)

`live_report.json` remains the **final** report and is still written only at
a clean end (contract: its presence means the run finished). A new
`live_report.partial.json` is written atomically (tmp + replace) every
60 s (`--checkpoint-s`, default 60, 0 = off) by a daemon thread, from the
bounded aggregates only: `n_decisions`, route/emitter counts,
`ingest_errors`, scoring-latency budget, `queue` counters, `uptime_s`,
`final: false`, `generated`. `status`/`doctor` show it as `running (partial
report at <ts>)` when no final report exists.

**Acceptance.** Killing the process (SIGKILL) mid-run leaves a partial
report no older than one interval; final report supersedes it; no partial
file is required by any gate; no unbounded state added.

### A3. Periodic engine report

`engine.cli run --follow` gains `--report-every S` (default 300): the tail
calls `build_report(...)` with `final: false` on that interval. The final
report on stop is unchanged. Engine still writes only `engine_*` files.

### A4. Archive command (no deletion)

P0-1 forbids deleting evidence, so "retention" is **archive**:
`python3 -m nids.cli archive --out ROOT --older-than-days N [--dry-run]`
gzips `decisions.jsonl`, `engine_decisions.jsonl`, `feedback_queue.jsonl`,
`incidents.jsonl`, `correlation.jsonl` of **finished** runs only (a run is
finished iff `live_report.json` exists and it is not the `latest.json`
target). It writes `<file>.gz`, verifies by re-reading and sha-comparing the
decompressed stream, and only then removes the plain file. `--dry-run`
prints sizes. Never touches an active run. Consumers that read plain
`.jsonl` (status, engine, evaluation) document that archived runs must be
un-gzipped first.

### A5. F3 capture file — decision required, not scheduled

Measured: Suricata saw 91.5 MB in the first 948 s (~8 GB/day of pcap). The
F3 file mode never rotates, so adding `--capture-file` to the service unit
without a size policy fills the disk. Not implemented until the owner
chooses a policy (§11 D3).

## 5. Part B — Triage and detection intelligence

All Part B channels consume decision records, write **new** records, and
never alter `decisions.jsonl`. New parameters are constants in the module
(pinned, versioned in the contract), mirroring `correlation.py` (K_V, K_H…).
Every rule is flagged `experimental: true` until validated on more than one
attack sample (§10).

### B1. Pair-stability channel (near-threshold beaconing)

New event type `beacon_pair` in `correlation.jsonl` (additive record type;
`PRODUCT_CONTRACTS.md` §7 gains §7.2).

Pair identity: `(src_ip, dst_ip, service_port, protocol)`, where
`service_port` is the lower port side (so request and response flows
merge). State per pair, in event time, bounded:
last 64 `(ts, fused)` samples (ring), first_seen, last_seen.

Rule (all must hold over the last 64 samples, ≥ 20 samples required):

| Constant | Value | Meaning |
|---|---|---|
| `MIN_FLOWS_BEACON` | 20 | minimum samples |
| `BEACON_BAND_LO / HI` | 0.980 / 0.990 | median `fused` band (just below `att`) |
| `BEACON_MAX_SD` | 0.005 | population sd of `fused` |
| `BEACON_COOLDOWN_S` | 900 | one event per pair per cooldown |

Constants are literals **in the correlation module**, not read from the
model artifact: they are heuristics on the score, not detector thresholds,
and are not consulted by the scorer.

Bounded memory: pair table GC on the existing correlation GC beat
(`GC_HORIZON_S = 3600`); a global cap of 20,000 tracked pairs evicting
oldest-last-seen. Record schema: `event_id` (`BCN-%06d`), `type`,
`src_ip`, `dst_ip`, `service_port`, `protocol`, `n`, `median_fused`,
`sd_fused`, `first_ts`, `last_ts`, `experimental: true`,
`runtime_version`, `decision_keys` (first 256, same cap as sweeps).

**Recorded-data expectation (must be reproduced offline, §10):** fires for
`192.168.118.111→.116:53/17` (n=107, median 0.9838, sd 0.0026) and for **no**
benign pair in the 10 service runs. Known non-firing cases that must stay
non-firing: router `:80` (sd 0.028), Telegram `:443` (sd 0.18), Cloudflare
(median 0.971, outside band).

### B2. Beacon join on incidents (additive, tagger rules untouched)

Not a rewrite of `burst_repeat`/`long_persistent` — those semantics and the
Step 2/3 regression pins stay byte-identical. `enrich_incident` additionally
returns `correlation.beacon_event_ids` (list, may be empty): `beacon_pair`
events whose pair matches the incident's `(src_ip, dst_ip, protocol)` and
whose time span overlaps the incident. Consumers (triage, queue) treat
`background_suspect == true AND beacon_event_ids != []` as **not
background**. The join uses the existing single join law style of
`sweep_event_ids`.

### B3. Unexpected DNS server detector

Config: `--known-resolvers ip[,ip…]` and/or `config/resolvers.json`
(operational, allowed by `x-forbidden-categories`). **If not configured the
detector is disabled** (it must never guess what is normal).

Rule: a decision whose service port is 53 (tcp or udp) and whose
resolver-side IP is not in the configured set → per `(src_ip, dst_ip)`
one `dns_unexpected_server` event per cooldown (900 s) with flow count
and first/last ts; written to `correlation.jsonl` (new record type,
contract §7.3). No verdict change. Loopback and multicast/mDNS (5353) are
outside the rule.

### B4. Triage layer (allowlist / blocklist), separate mechanisms

New module `nids/triage.py`, writes `triage.jsonl` (one line per
**changed** flow; unchanged flows produce no line). Loaded from
`config/triage.json`, validated at startup against a schema addition in
`config.schema.json`; an invalid file refuses startup (like manifest drift).

Entry: `{id, kind: "allow"|"ioc", match: {remote: ip|cidr, port, proto,
direction}, reason, owner, added, expires}`.

Load-time rejections (fail loudly): `expires` missing or past; port-only
entry (no `remote`); any `allow` entry with `port == 53`; `remote` of
`0.0.0.0/0` or a private /8 or larger; more than 200 allow entries.

Semantics:

| Rule | Input | Effect | Never |
|---|---|---|---|
| `allow` | route `uncertain`, verdict `normal` | `triage_route = confident_normal` (line in `triage.jsonl`) | changes an `attack` verdict: an `attack` on an allow-listed entry writes `allowlisted_attack` (route unchanged) |
| `ioc` | any verdict | `triage_route = confident_attack`; a **copy** of the record with `verdict="attack"`, `reason="ioc_match"` is submitted to the aggregator so an incident forms | mutate the original record |

Reporting: per-entry hit counters and expired-entry warnings in
`live_report.json.triage`; an expired entry is ignored (never applied) and
warned once per run.

`python3 -m nids.cli triage-sim --triage FILE --runs ROOT` prints, for the
chosen list over recorded runs: converted counts by rule, attack verdicts
touched, and per-run coverage — the exact table used to justify entries.
The initial shipped list is **empty** except entries the owner approves;
recommended first entries from the evidence: MNDP broadcast `:5678/udp`
(1,011 flows, 0 attack verdicts) and `192.168.118.116` as `ioc`.

Cover the evidence honestly: measured safe yield is about 2% (allow) and
0.28% (ioc) of `uncertain`; this layer is precision tooling, not the
mechanism that shrinks `uncertain` (that is B5).

### B5. Analyst queue command

`python3 -m nids.cli queue --run DIR|--out ROOT [--top N] [--min-fused X]
[--json]` streams `decisions.jsonl` (constant memory) and prints
`uncertain` flows grouped by `(remote, service_port, proto)` with: flows,
verdict split, `fused` median/max/sd, first/last ts, and any `beacon_pair` /
`triage` / `background` annotations from the run's other files. Sorted by
(has beacon event, median `fused`, flows) descending. Read-only.

### B6. Incident sink

On incident close, optionally emit one syslog line (JSON body) via
`logging.handlers.SysLogHandler` (`--syslog /dev/log`, default off). The
sink runs after the incident line is written, catches all exceptions,
never blocks the aggregator lock (formatting outside the lock is not
possible — the record is already built; the send is non-blocking with a
bounded queue of 1,000, dropping oldest and counting drops in
`live_report.json.alert_sink`). Webhook egress is out of scope for this
version.

## 6. Data flow after the change

```
decisions ─► Pipeline.handle_flow ─(dedup A1)─► decisions.jsonl
   ├─► aggregator (attack + ioc copies) ─► incidents.jsonl ─► syslog (B6)
   ├─► correlation (all): sweeps · background tags · beacon_pair (B1)
   │        · dns_unexpected_server (B3) ──► correlation.jsonl
   │        enrich_incident + beacon_event_ids (B2)
   ├─► triage (B4) ──► triage.jsonl
   └─► audit worker (unchanged in Part B)
checkpoint thread (A2) ─► live_report.partial.json
offline: nids.cli queue · triage-sim · archive
```

## 7. Contracts and integrity impact

- `PRODUCT_CONTRACTS.md`: new §7.2 (`beacon_pair`), §7.3
  (`dns_unexpected_server`), §8 (triage schema), §2 addition
  (`live_report.partial.json`, `duplicates_suppressed`), Known Limitations
  note that per-flow D28 misses near-threshold beaconing.
- `PRODUCT_MANIFEST.json`: `nids/triage.py` is a new runtime module — P6
  requires the manifest to cover it; every changed `nids/*.py` needs
  `refresh-manifest` (orchestrator, after review) — never by the
  implementer.
- New modules carry the provenance header
  (`origin: new — V1.10 …; delta: …`).
- P7/P8 AST checks must still pass; no import of research code, no
  update/promotion calls.

## 8. Deferred: M2 simplifications (owner decision)

Not part of the default scope. Reasons documented, action optional (§11 D2):

- **D7/PSI trigger + per-case `feedback_queue.jsonl`.** PSI fired in 9 of 10
  runs (0.24–12.6) and trust never fires (constant teacher confidence 0.65 <
  0.80), so it emits `update_denied` on every run and mirrors up to 17k
  cases per 4 h. Removing it touches README invariant 3, manifest P8 tests
  and the audit worker; replacing it with a one-number PSI in the report is
  the low-risk alternative.
- **Teacher confidence.** Fix the evidence-weighted formula or drop the
  `trusted` notion.
- **`teacher_max_lag_ms`** measures run length, not lag (up to 14.5 M ms
  vs a 60 s budget): rename/redefine or merge labels incrementally.

## 9. Ops runbook items (outside the repo, need sudo)

1. Suricata drops 43% of packets (`kernel_drops` 624,676 / 1,450,164):
   raise af-packet ring/threads.
2. Add the internal-direction dnscat2 rule set (`$HOME_NET → $HOME_NET:53`
   excluding the known resolvers) beside SIDs 9000001–9000003.
3. Reinstall the changed `service/nids.service` copy (release-blocking
   drift test `tests/test_service_unit.py` compares installed vs pinned).

## 10. Verification strategy

- **Unit + regression tests** per task (plan §Tasks); full suite must stay
  green (baseline 188 passed, 1 skipped).
- **Recorded-run replay of new channels** (offline, no service needed):
  a script feeds every `decisions.jsonl` in the 10 service runs through the
  new channel and asserts the §5 expectations: B1 fires only for the
  dnscat2 pair; B3 fires only for `.111→.116` when the router is the sole
  known resolver; triage-sim numbers equal §3.
- **Parity/golden gates untouched** (`test_parity_golden.py`,
  `test_release_gates.py`); `python3 -m nids.cli verify` must end
  `INTEGRITY: PASS (15 checks)` after each `refresh-manifest`.
- **Limits of the evidence (binding).** B1 constants derive from ONE attack
  tool in ONE lab (dnscat2, `--delay` default). Required before dropping
  the `experimental` flag: dnscat2 with other delay/jitter, iodine or
  dns2tcp, and ≥ 24 h more benign traffic. The rules are expected to catch
  regular beacons only; they are not a general DNS-tunnel detector.

## 11. Open decisions (owner)

| # | Decision | Default in this design |
|---|---|---|
| D1 | Was the router activity of Sep 24 02:00–02:06 (Nmap-UA alerts then ~28k flows to `192.168.31.1`) your own test? Determines whether router traffic is ever allow-listed | Router is **not** allow-listed; ask before any router entry |
| D2 | Remove D7/PSI + audit queue (§8)? | Deferred (not in scope) |
| D3 | F3 capture-file disk policy (size cap / rotation / disabled) | Not scheduled |
| D4 | Which resolvers are legitimate (B3 needs the list) | B3 disabled until supplied |
| D5 | Commit strategy for the already-verified 4 fixes and your uncommitted files | Separate commits, yours untouched |

## 12. Risks

| Risk | Mitigation |
|---|---|
| B1 constants overfit one attack sample | `experimental` flag, offline replay gate, documented limit (§10) |
| Allowlist hides a real attack | verdict-normal-only, `allowlisted_attack` tag, expiry, no `:53`, hit counters, triage-sim before enabling |
| New per-pair state grows memory (regression of the 2026-09-27 fixes) | ring buffers, horizon GC, global cap, boundedness property tests |
| Manifest drift blocks service start | orchestrator runs `refresh-manifest` + `verify` before every hand-off |
| Contract pins (Step 2/3 evaluation regression) | Part B is additive; `evaluate` regression scalars must remain equal |
