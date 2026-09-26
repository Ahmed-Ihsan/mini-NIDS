"""V1.9 tree — ENGINE-V0.2 run tailer: decisions.jsonl -> engine lines.

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §6/§7/§8
# delta:    byte-offset resume + inode reset + key dedup idempotence;
#           product files are READ-ONLY here — the tailer writes ONLY
#           engine_decisions.jsonl / engine_state.json (report: Task 5).
"""
import json
import math
import time
from pathlib import Path

from . import ENGINE_VERSION


def classify_line(rec, n_features):
    """None = scoreable; else a spec §7 skip_reason. Pure."""
    if rec.get("verdict") == "error":
        return "error_verdict"
    x = rec.get("x_raw")
    if x is None:
        return "no_x_raw"
    if not isinstance(x, list) or len(x) != n_features:
        return "bad_x_raw"
    for v in x:
        if v is None or isinstance(v, bool) or not isinstance(v, (int, float)):
            return "bad_x_raw"
        if isinstance(v, float) and math.isnan(v):
            return "bad_x_raw"
    return None


class RunTail:
    """Tails ONE run dir's decisions.jsonl (spec §6)."""

    def __init__(self, run_dir, engine, poll_s=1.0):
        self.run_dir = Path(run_dir)
        self.engine = engine
        self.poll_s = poll_s
        self.decisions_path = self.run_dir / "decisions.jsonl"
        self.out_path = self.run_dir / "engine_decisions.jsonl"
        self.state_path = self.run_dir / "engine_state.json"
        self.report_path = self.run_dir / "engine_report.json"
        self.counters = {"decisions_seen": 0, "scored": 0,
                         "duplicates": 0,
                         "skipped": {"no_x_raw": 0, "bad_x_raw": 0,
                                     "error_verdict": 0, "score_error": 0}}
        self.latencies_ms = []
        self.engine_verdicts = {}      # key -> "attack"|"normal"
        # per-SESSION aggregates (report scope = this engine session;
        # emitted lines stay cumulative — review Important fix)
        self.session_model_alerts = {n: 0 for n in engine.thresholds}
        self.session_verdict_counts = {"attack": 0, "normal": 0}
        self.session_d28 = {}          # key -> D28 verdict (this session)

    # -- state ----------------------------------------------------------
    def _load_state(self):
        try:
            return json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            return None

    def _save_state(self, offset, st):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "offset": offset, "inode": f"{st.st_dev}:{st.st_ino}",
            "updated_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n")
        tmp.replace(self.state_path)

    def _seen_keys(self):
        seen = set()
        if self.out_path.is_file():
            with open(self.out_path) as f:
                for line in f:
                    try:
                        seen.add(json.loads(line).get("key"))
                    except ValueError:
                        continue
        seen.discard(None)
        return seen

    # -- emission -------------------------------------------------------
    def _emit(self, rec):
        line = {"type": "engine_decision", "key": rec.get("key"),
                "ts": rec.get("ts"),
                "contract_hash": self.engine.contract_hash}
        reason = classify_line(rec, len(self.engine.features))
        if reason is None:
            try:
                t0 = time.perf_counter()
                models_out, ens = self.engine.score_vector(rec["x_raw"])
                lat = (time.perf_counter() - t0) * 1000.0
                self.latencies_ms.append(lat)
                line.update({"scored": True, "models": models_out,
                             "ensemble": ens})
                self.counters["scored"] += 1
                self.engine_verdicts[line["key"]] = ens["verdict"]
                self.session_verdict_counts[ens["verdict"]] = \
                    self.session_verdict_counts.get(ens["verdict"], 0) + 1
                for name, m in models_out.items():
                    if m["alert"]:
                        self.session_model_alerts[name] += 1
            except Exception as e:
                line.update({"scored": False, "skip_reason": "score_error",
                             "error_class": type(e).__name__,
                             "error": str(e)[:300],
                             "models": None, "ensemble": None})
                self.counters["skipped"]["score_error"] += 1
        else:
            line.update({"scored": False, "skip_reason": reason,
                         "models": None, "ensemble": None})
            self.counters["skipped"][reason] += 1
        line["runtime_version"] = ENGINE_VERSION
        line["provenance"] = {"top3_sha256": self.engine.payload_sha256}
        with open(self.out_path, "a") as f:
            f.write(json.dumps(line) + "\n")

    def _emit_skip_only(self, raw):
        """A line that is not JSON at all: still evidence, never silent,
        never crashing the tail (spec §8). Emits a scored=false line
        with a synthetic key from the raw-text hash."""
        import hashlib as _hl
        self.counters["skipped"]["bad_x_raw"] += 1
        line = {"type": "engine_decision",
                "key": "unparsed|" + _hl.sha256(
                    raw.encode("utf-8", "replace")).hexdigest()[:16],
                "ts": None,
                "contract_hash": self.engine.contract_hash,
                "scored": False, "skip_reason": "bad_x_raw",
                "models": None, "ensemble": None,
                "runtime_version": ENGINE_VERSION,
                "provenance": {"top3_sha256":
                               self.engine.payload_sha256}}
        with open(self.out_path, "a") as f:
            f.write(json.dumps(line) + "\n")

    # -- consumption ----------------------------------------------------
    def _poll_once(self, seen, state):
        if not self.decisions_path.is_file():
            return
        st = self.decisions_path.stat()
        inode = f"{st.st_dev}:{st.st_ino}"
        if state is None or state.get("inode") != inode:
            offset = 0                      # rotated/recreated file
        else:
            offset = int(state.get("offset", 0))
        if offset > st.st_size:             # truncated underneath us
            offset = 0
        with open(self.decisions_path, "rb") as f:
            f.seek(offset)
            new = f.read()
        if not new:
            return
        consumed = new.rfind(b"\n") + 1     # split at the BYTE level: a chunk
        for raw in new[:consumed].split(b"\n"):   # ending mid multi-byte UTF-8
            if not raw.strip():             # sequence stays unconsumed
                continue
            line = raw.decode("utf-8", errors="replace")
            try:
                rec = json.loads(line)
            except ValueError:
                self._emit_skip_only(line)  # counter lives in the emitter
                continue
            if rec.get("type") != "decision":
                continue
            self.counters["decisions_seen"] += 1
            if rec.get("key") in seen:
                self.counters["duplicates"] += 1
                continue
            self.session_d28[rec.get("key")] = rec.get("verdict")
            self._emit(rec)
            if rec.get("key") is not None:
                # merge_teacher rewrites decisions.jsonl via tmp+rename
                # (new inode -> offset resets to 0): without this the
                # re-read lines re-emit (duplicate engine lines)
                seen.add(rec["key"])
        self._save_state(offset + consumed, st)

    def run(self, once=False, stop_event=None):
        seen = self._seen_keys()
        state = self._load_state()
        while True:
            self._poll_once(seen, self._load_state() or state)
            if once:
                break
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(self.poll_s)
        return self.finalize()

    # -- report (Task 5 completes finalize) ------------------------------
    def finalize(self):
        from .report import build_report
        return build_report(self)
