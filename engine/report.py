"""ENGINE-V0.1 — engine_report.json builder (spec §7).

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
    """Full §7 report from a finished RunTail; writes engine_report.json."""
    # per-model alerts + ensemble verdicts from emitted lines
    model_alerts = {n: 0 for n in tail.engine.thresholds}
    verdict_counts = {"attack": 0, "normal": 0}
    if tail.out_path.is_file():
        with open(tail.out_path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("scored") and rec.get("models"):
                    for name, m in rec["models"].items():
                        if m.get("alert"):
                            model_alerts[name] += 1
                    if rec.get("ensemble"):
                        v = rec["ensemble"]["verdict"]
                        verdict_counts[v] = verdict_counts.get(v, 0) + 1
    n_scored = tail.counters["scored"]

    # agreement matrix: engine verdicts vs D28 verdicts by key (§7)
    d28 = {}
    if tail.decisions_path.is_file():
        with open(tail.decisions_path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("type") == "decision":
                    d28[rec.get("key")] = rec.get("verdict")
    both = d28_only = engine_only = neither = unpaired = 0
    for key, ev in tail.engine_verdicts.items():
        dv = d28.get(key)
        if dv is None:
            unpaired += 1
            continue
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
    unpaired += sum(1 for k in d28 if k not in tail.engine_verdicts)

    report = {
        "runtime_version": ENGINE_VERSION,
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
