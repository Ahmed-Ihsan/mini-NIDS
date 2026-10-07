"""Shared fixtures for the XAI tests (not a test module).

real_scorer(): the promoted D28 scorer, loaded ONCE per test process
(~30 s) and shared by every XAI test class — callers must treat it as
read-only. contract_features(): the 59-feature order straight from
models/feature_contract.json (the single source of truth; never a
hand-copied list).
"""
import functools
import json

from nids.cli import MODELS


@functools.lru_cache(maxsize=1)
def real_scorer():
    from nids.scoring import D28Scorer
    s = D28Scorer(models_dir=MODELS)
    s.load()
    return s


def contract_features():
    with open(MODELS / "feature_contract.json") as fh:
        return list(json.load(fh)["features"])
