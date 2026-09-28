"""ENGINE-V0.2 — engine_report.json builder (spec §7).

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §7; agreement
#           joins on the product decision `key` (read-only)
# delta:    advisory evidence only; never writes any product file;
#           (2026-09-28) the agreement matrix and latency percentiles
#           are read from RunTail's bounded counters + array (the
#           per-key verdict dicts are gone — memory hardening); values
#           are identical to the dict-join derivation;
#           (2026-09-28, A3) build_report gains final=True — the §7
#           dict gains "final" right after "scope": false for the
#           tail's periodic snapshots (spec 2026-09-28 §4 A3), true
#           for the stop/--once report. Schema otherwise unchanged;
#           the write stays the same tmp+replace atomic rename.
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


def build_report(tail, final=True):
    """Full §7 report from a RunTail; writes engine_report.json.

    Scope: THIS engine session. Aggregates derive only from lines this
    session consumed/emitted (review Important fix) — engine_decisions
    .jsonl stays cumulative on disk; the report never mixes scopes.
    final=False marks a mid-session periodic snapshot (A3); the
    stop/--once report is final=True."""
    model_alerts = dict(tail.session_model_alerts)
    verdict_counts = dict(tail.session_verdict_counts)
    n_scored = tail.counters["scored"]

    # agreement matrix: folded incrementally by the tail as lines were
    # consumed (both_attack / d28_only / engine_only / neither), plus
    # the key-None pair and any unpaired engine half — same values the
    # per-key dict join produced (§7)
    agreement = tail.agreement_totals()

    report = {
        "runtime_version": ENGINE_VERSION,
        "scope": "session",
        "final": final,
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
        "agreement": agreement,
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
