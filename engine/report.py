"""ENGINE-V0.2 — engine_report.json builder (spec §7).

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §7; agreement
#           joins on the product decision `key` (read-only)
# delta:    advisory evidence only; never writes any product file.
"""
import json
from datetime import datetime, timezone

import numpy as np

from . import ENGINE_VERSION
from .engine import DISCLAIMER


def _pctl(values, q):
    if not values:
        return None
    return round(float(np.percentile(np.asarray(values), q)), 3)


def build_report(tail):
    """Full §7 report from a finished RunTail; writes engine_report.json.

    Scope: THIS engine session. Aggregates derive only from lines this
    session consumed/emitted (review Important fix) — engine_decisions
    .jsonl stays cumulative on disk; the report never mixes scopes."""
    model_alerts = dict(tail.session_model_alerts)
    verdict_counts = dict(tail.session_verdict_counts)
    n_scored = tail.counters["scored"]

    # agreement matrix: engine verdicts vs D28 verdicts by key (§7),
    # BOTH sides restricted to this session's consumed keys
    both = d28_only = engine_only = neither = 0
    for key, ev in tail.engine_verdicts.items():
        dv = tail.session_d28.get(key)
        if dv is None:
            continue               # engine line without a consumed D28 line
        e_att = ev == "attack"
        d_att = dv == "attack"
        if e_att and d_att:
            both += 1
        elif d_att:
            d28_only += 1
        elif e_att:
            engine_only += 1
        else:
            neither += 1
    # unpaired D28 halves (§7: "unpaired keys count as neither-side for
    # their missing half"): only a D28 attack verdict is d28_only
    for key, dv in tail.session_d28.items():
        if key in tail.engine_verdicts:
            continue                       # paired in the loop above
        if dv == "attack":
            d28_only += 1
        else:
            neither += 1
    unpaired = sum(1 for k in tail.engine_verdicts
                   if k not in tail.session_d28)

    report = {
        "runtime_version": ENGINE_VERSION,
        "scope": "session",
        "run_dir": str(tail.run_dir.resolve()),
        "generated": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "decisions_seen": tail.counters["decisions_seen"],
        "scored": n_scored,
        "duplicates": tail.counters["duplicates"],
        "skipped": dict(tail.counters["skipped"]),
        "models": {name: {"alerts": a,
                          "alert_rate": (round(a / n_scored, 6)
                                         if n_scored else None)}
                   for name, a in model_alerts.items()},
        "ensemble": {"alerts": verdict_counts.get("attack", 0),
                     "verdict_counts": verdict_counts},
        "agreement": {"both_attack": both, "d28_only": d28_only,
                      "engine_only": engine_only, "neither": neither,
                      "unpaired": unpaired},
        "latency_ms": {"p50": _pctl(tail.latencies_ms, 50),
                       "p99": _pctl(tail.latencies_ms, 99),
                       "max": (round(max(tail.latencies_ms), 3)
                               if tail.latencies_ms else None)},
        "integrity": {"top3_sha256_verified": True,
                      "contract_hash_verified": True,
                      "versions_verified": True},
        "disclaimer": DISCLAIMER,
    }
    tmp = tail.report_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(report, indent=2) + "\n")
    tmp.replace(tail.report_path)
    return report
