#!/usr/bin/env python3
"""PARITY GATE (release-blocking, G4/P9 + parity-golden) — V1.9 Phase 2 Step 5.

Concept A — Algorithmic parity: the product D28 scorer (nids.scoring) must
reproduce the validated research D28 scorer exactly:

  P9            refit (promoted payload + D16 seeds) must reproduce the
                payload's fit_sorted ECDFs within 1e-9 (v13 check-03 rule).
                MEASUREMENT NOTE (Step 5 amendment, owner-directed
                re-verification): the payload's fit_sorted was produced by
                the v18 build scoring the FULL sorted flow matrix (6439
                rows) in ONE zoo_score pass and taking the fit rows — so P9
                must use that exact batch composition. Measured: v18
                composition => max|d| = 0 (bitwise) for all 5 members;
                scoring the 4507-row fit subsample alone changes BLAS
                reduction shapes and drifts lof by 1.14e-9 (0 rank impact —
                golden percentiles stay at 1.11e-16). The drift was a test
                artifact, not a product defect.
  PARITY-GOLDEN scoring the S2 scenario flows through the product scorer
                must reproduce the research per-detector percentiles,
                fused_core, and verdict columns (tolerance 1e-12 for parse
                noise; boolean verdict columns exact).

Fixtures are READ-ONLY research artifacts, pinned below by SHA-256. If a
fixture drifts, the gate fails loudly (never silently re-pinned).

Usage:  python3 tests/test_parity_golden.py     (exit 0 = PASS)
"""
import hashlib
import json
import pickle
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent                 # product/v1.9/
REPO = PRODUCT.parent.parent          # "test 10"/
sys.path.insert(0, str(PRODUCT))

from nids.scoring import D28Scorer, LIVE_MEMBERS, _FITTERS, zoo_score  # noqa: E402
from nids.features import ordering_sha256, clip_scale                  # noqa: E402

FIXTURES = {
    "flows": REPO / "v20-weighted-fusion/out/scenarios/S2/flows.csv",
    "golden": REPO / "v20-weighted-fusion/out/scenarios/S2/scores_d28.csv",
    "payload": REPO / "v18-live-trial/out/models/live_trial.pkl",
    "artifact": REPO / "v20-weighted-fusion/out/d28_fusion.json",
    "v18_flow_matrix": REPO / "v18-live-trial/out/live_trial_flows.csv",
}
PINNED_SHA = {
    "flows": "57acd019ceda868433db9907fd295b7293ac5f359aedf1c357b038de58d60881",
    "golden": "0289839db677e812a21fe9f65d8ec39e5220749156f114417333aec01aff0151",
    "payload": "ea10661acbc6718b6b65cdf6f313caef1bbb5e45e5d1fdc0334ab33e59c9140d",
    "artifact": "0553b3fae1968bc919acffeb47c0a27565b397814f54238051ea5bfb58204873",
    "v18_flow_matrix": "95c816096cf0a1f4fe7d70d121f2136e27441739438c0d85f11ab3586339ceb7",
}
PARSE_TOL = 1e-12
FIT_SORTED_TOL = 1e-9

problems = []


def check(name, cond, detail=""):
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f" ({detail})" if detail else ""))
    if not cond:
        problems.append(name)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    print("=== V1.9 algorithmic parity gate ===")

    print("[fixtures] pinned research evidence (read-only)")
    for k, p in FIXTURES.items():
        got = sha256(p)
        check(f"fixture {k} sha pinned", got == PINNED_SHA[k], got[:16] + "…")

    print("[P9] refit reproduces the payload fit_sorted ECDFs")
    with open(FIXTURES["payload"], "rb") as fh:
        payload = pickle.load(fh)
    feats = list(payload["features"])
    mn = np.asarray(payload["scaler"]["min"], dtype=np.float64)
    span = np.asarray(payload["scaler"]["span"], dtype=np.float64)
    fit_rows = np.asarray(payload["fit_rows"])

    # v18-identical batch composition: the payload's fit_sorted was produced
    # by scoring the FULL sorted flow matrix in one zoo_score pass (see
    # module docstring). Reproduce that composition exactly.
    order = pd.read_csv(FIXTURES["v18_flow_matrix"])
    order = order.sort_values(["timestamp", "src_port", "src_ip",
                               "dst_port", "dst_ip"]).reset_index(drop=True)
    Xs = clip_scale(order[feats].to_numpy(dtype=np.float64), mn, span)
    for n in LIVE_MEMBERS:
        st = _FITTERS[n](Xs[fit_rows])
        raw_all = zoo_score(n, st, Xs).astype(np.float64)
        d = float(np.max(np.abs(
            np.sort(raw_all[fit_rows])
            - np.asarray(payload["fit_sorted"][n], dtype=np.float64))))
        check(f"P9 fit_sorted reproduced [{n}]", d <= FIT_SORTED_TOL,
              f"max|Δ| {d:.3g} <= {FIT_SORTED_TOL:g}")

    # assemble a throwaway models dir from the pinned research artifacts
    # (symlinks — no copy, no promotion; promotion is a later step)
    with tempfile.TemporaryDirectory(prefix="v19_parity_models.") as tmp:
        tmp = Path(tmp)
        (tmp / "live_trial.pkl").symlink_to(FIXTURES["payload"])
        (tmp / "d28_fusion.json").symlink_to(FIXTURES["artifact"])
        (tmp / "feature_contract.json").symlink_to(
            PRODUCT / "models" / "feature_contract.json")
        scorer = D28Scorer(models_dir=tmp,
                           # P0-3: research-parity harness loads the
                           # sha-pinned research fixtures through
                           # symlinks — bind them to the product
                           # manifest (fixture sha == promoted pin)
                           manifest_path=PRODUCT / "PRODUCT_MANIFEST.json")
        info = scorer.load()
        print(f"  scorer loaded (refit {info['refit_s']}s, n_fit {info['n_fit']})")
        check("feature contract matched at load",
              info is not None and scorer.features is not None
              and len(scorer.features) == 59)

    print("[PARITY-GOLDEN] S2 scenario corpus through the product scorer")
    flows = pd.read_csv(FIXTURES["flows"])
    golden = pd.read_csv(FIXTURES["golden"])
    check("row counts align", len(flows) == len(golden) and len(flows) > 0,
          f"{len(flows)} rows")
    got = scorer.score_matrix(flows[scorer.features].to_numpy(dtype=np.float64))
    pcts, fused = got["pcts"], got["fused"]

    for n in LIVE_MEMBERS:
        d = float(np.max(np.abs(
            pcts[n] - golden[n].to_numpy(dtype=np.float64))))
        check(f"percentiles [{n}] == research", d <= PARSE_TOL,
              f"max|Δ| {d:.3g}")
    d = float(np.max(np.abs(fused - golden["fused_core"].to_numpy(dtype=np.float64))))
    check("fused_core == research (pinned arithmetic)", d <= PARSE_TOL,
          f"max|Δ| {d:.3g}")

    tau_art = scorer.tau
    core_ok = bool(np.array_equal(
        (fused >= tau_art["att"]).astype(int),
        golden["core_alert"].to_numpy(dtype=int)))
    mm_ok = bool(np.array_equal(
        (pcts["multimodz"] >= tau_art["spec_multimodz"]).astype(int),
        golden["multimodz_alarm"].to_numpy(dtype=int)))
    alert_ok = bool(np.array_equal(
        ((fused >= tau_art["att"])
         | (pcts["multimodz"] >= tau_art["spec_multimodz"])).astype(int),
        golden["alert"].to_numpy(dtype=int)))
    check("verdict columns exact: core_alert / multimodz_alarm / alert(OR)",
          core_ok and mm_ok and alert_ok)

    print("[rowwise interface] live decision path vs batch (sampled)")
    rng = np.random.RandomState(16)
    idx = rng.choice(len(flows), size=min(50, len(flows)), replace=False)
    mism = 0
    for i in idx:
        x = flows[scorer.features].iloc[i].to_numpy(dtype=np.float64)
        r = scorer.score_row(x)
        exp_pred = bool(golden["alert"].iloc[i] == 1)
        exp_route = ("uncertain" if (golden["fused_core"].iloc[i] < tau_art["att"]
                                     and (golden["fused_core"].iloc[i] >= tau_art["norm"]
                                          or r["ood_frac"] > tau_art["ood"]))
                     else "confident_attack" if exp_pred else "confident_normal")
        if r["fusion_pred"] != exp_pred:
            mism += 1
        if not exp_pred and r["route"] != exp_route and r["route"] == "confident_attack":
            mism += 1
    check("rowwise fusion_pred == golden alert column (sampled)", mism == 0,
          f"{len(idx)} rows, {mism} mismatches")

    print(f"\nPARITY GATE: {'PASS' if not problems else 'FAIL'}")
    result = {
        "gate": "algorithmic-parity", "status": "PASS" if not problems else "FAIL",
        "fixtures": {k: sha256(v) for k, v in FIXTURES.items()},
        "n_rows_golden": int(len(flows)),
    }
    print(json.dumps(result, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
