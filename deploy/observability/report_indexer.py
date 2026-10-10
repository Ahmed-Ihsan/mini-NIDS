#!/usr/bin/env python3
"""Index the NIDS per-run JSON reports into OpenSearch.

NOT part of the NIDS V1.9 product (see NOT_PRODUCT.md) — lab tooling only.

Fluent Bit tails append-only JSONL files; the run reports are whole JSON
documents rewritten in place, which a tail input cannot ship. This loop
does it instead, READ-ONLY over the mounted out/ tree:

  live_report.json          -> nids-run-reports    (_id = run id, final=true)
  live_report.partial.json  -> nids-run-reports    (same _id, final=false;
                               only while the run has no final report)
  engine_report.json        -> nids-engine-reports (_id = run id)

One document per run, overwritten by id, so re-sending is idempotent and
the index never holds duplicates; a restart simply re-sends every run once.
A file is re-sent only when its (mtime, size) changed. Stdlib only.

Env: OUT_DIR (default /out), OPENSEARCH_URL (default
http://opensearch:9200), INTERVAL_S (default 30).
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

OUT = Path(os.environ.get("OUT_DIR", "/out"))
OS_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200").rstrip("/")
INTERVAL_S = float(os.environ.get("INTERVAL_S", "30"))

seen = {}   # (index, run_id) -> (file name, mtime_ns, size) last indexed


def log(msg):
    print(msg, flush=True)


def put(index, doc_id, doc):
    req = urllib.request.Request(
        f"{OS_URL}/{index}/_doc/{urllib.request.quote(doc_id, safe='')}",
        data=json.dumps(doc).encode(), method="PUT",
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        r.read()


def run_dirs():
    for pattern in ("live_runs/*/run-*", "live_runs/run-*"):
        yield from (p for p in OUT.glob(pattern) if p.is_dir())


def ship(index, run, path, final):
    st = path.stat()
    stamp = (path.name, st.st_mtime_ns, st.st_size)
    key = (index, run.name)
    if seen.get(key) == stamp:
        return False
    try:
        report = json.loads(path.read_text())
    except (OSError, ValueError):
        return False      # mid-rewrite or unreadable: retry next pass
    doc = dict(report)
    doc["run_id"] = run.name
    doc["runs_root"] = run.parent.name
    doc["report_file"] = path.name
    if final is not None:
        doc["final"] = final
    doc["@timestamp"] = report.get("generated") or time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))
    try:
        put(index, run.name, doc)
    except urllib.error.HTTPError as e:
        # a rejected document (e.g. mapping conflict) must not block the
        # other runs; it is retried only when the file changes again
        log(f"rejected {run.name}/{path.name}: HTTP {e.code} "
            f"{e.read()[:300].decode(errors='replace')}")
        seen[key] = stamp
        return False
    seen[key] = stamp
    return True


def one_pass():
    n = 0
    for run in run_dirs():
        final = run / "live_report.json"
        partial = run / "live_report.partial.json"
        if final.is_file():
            n += ship("nids-run-reports", run, final, True)
        elif partial.is_file():
            n += ship("nids-run-reports", run, partial, False)
        engine = run / "engine_report.json"
        if engine.is_file():
            n += ship("nids-engine-reports", run, engine, None)
    return n


def main():
    log(f"report_indexer: {OUT} -> {OS_URL} every {INTERVAL_S:.0f}s")
    while True:
        try:
            n = one_pass()
            if n:
                log(f"indexed {n} report(s)")
        except (urllib.error.URLError, OSError) as e:
            log(f"opensearch not reachable ({e}); retrying")
        time.sleep(INTERVAL_S)


if __name__ == "__main__":
    sys.exit(main())
