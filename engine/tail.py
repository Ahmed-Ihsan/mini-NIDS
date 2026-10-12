"""V1.9 tree — ENGINE-V0.2 run tailer: decisions.jsonl -> engine lines.

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §6/§7/§8
# delta:    byte-offset resume + inode reset + key dedup idempotence;
#           product files are READ-ONLY here — the tailer writes ONLY
#           engine_decisions.jsonl / engine_state.json (report: Task 5);
#           memory hardening (2026-09-28): scoring latencies in an
#           8-byte-per-line array and the agreement matrix folded
#           incrementally (bounded counters + one None-key pair slot)
#           instead of unbounded per-key verdict dicts — report values
#           unchanged (None is the only key never deduplicated via
#           `seen`, so its LAST (d28, engine) pair is kept and folded
#           at report time, preserving dict-overwrite semantics);
#           periodic report (2026-09-28, spec 2026-09-28 §4 A3):
#           while following (never --once) the loop rewrites
#           engine_report.json with final:false every report_every_s
#           (default 300, 0 = off); a periodic failure prints one
#           stderr line and the loop continues — the stop report
#           stays final:true.
#           (2026-10-11, application logging) a failed periodic report
#           is logged at ERROR with its traceback (engine.report_failed)
#           instead of printed; the tail still never stops on it.
"""
import array
import json
import logging
import math
import time
from pathlib import Path

from . import ENGINE_VERSION, logsetup

log = logging.getLogger(__name__)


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

    def __init__(self, run_dir, engine, poll_s=1.0, report_every_s=300.0):
        self.run_dir = Path(run_dir)
        self.engine = engine
        self.poll_s = poll_s
        self.report_every_s = float(report_every_s)
        self.decisions_path = self.run_dir / "decisions.jsonl"
        self.out_path = self.run_dir / "engine_decisions.jsonl"
        self.state_path = self.run_dir / "engine_state.json"
        self.report_path = self.run_dir / "engine_report.json"
        self.counters = {"decisions_seen": 0, "scored": 0,
                         "duplicates": 0,
                         "skipped": {"no_x_raw": 0, "bad_x_raw": 0,
                                     "error_verdict": 0, "score_error": 0}}
        self.latencies_ms = array.array("d")   # 8 B per scored line
        # per-SESSION aggregates (report scope = this engine session;
        # emitted lines stay cumulative — review Important fix)
        self.session_model_alerts = {n: 0 for n in engine.thresholds}
        self.session_verdict_counts = {"attack": 0, "normal": 0}
        # agreement matrix, folded incrementally per consumed line
        # (2026-09-28): bounded counters instead of per-key verdict
        # dicts. Every consumed D28 line pairs with its engine verdict
        # in the same _poll_once step (or is an unpaired D28 half);
        # key None (never added to `seen`) keeps only its LAST pair.
        self.agreement = {"both_attack": 0, "d28_only": 0,
                          "engine_only": 0, "neither": 0, "unpaired": 0}
        self.none_pair = None   # key None: [d28_verdict, engine_verdict]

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

    # -- agreement fold (2026-09-28) -------------------------------------
    def _observe(self, target, d28_v, engine_v):
        """Fold ONE consumed line's (D28, engine) verdict pair into the
        agreement counters — the exact classification previously in
        report.py. engine_v None = an unpaired D28 half (skipped/failed
        scoring)."""
        if engine_v is None:
            if d28_v == "attack":
                target["d28_only"] += 1
            else:
                target["neither"] += 1
            return
        if d28_v is None:
            return          # engine verdict without a consumed D28 line
        e_att = engine_v == "attack"
        d_att = d28_v == "attack"
        if e_att and d_att:
            target["both_attack"] += 1
        elif d_att:
            target["d28_only"] += 1
        elif e_att:
            target["engine_only"] += 1
        else:
            target["neither"] += 1

    def agreement_totals(self):
        """The bounded agreement matrix for the report: the incremental
        counters plus the key-None pair folded in (dict-overwrite
        semantics preserved — None is never in `seen`)."""
        a = dict(self.agreement)
        if self.none_pair is not None:
            self._observe(a, self.none_pair[0], self.none_pair[1])
        return a

    # -- emission -------------------------------------------------------
    def _emit(self, rec):
        line = {"type": "engine_decision", "key": rec.get("key"),
                "ts": rec.get("ts"),
                "contract_hash": self.engine.contract_hash}
        reason = classify_line(rec, len(self.engine.features))
        if reason is None:
            paired = False          # engine verdict recorded (old dict
            try:                    # semantics: an exception AFTER the
                                    # write still paired the key)
                t0 = time.perf_counter()
                models_out, ens = self.engine.score_vector(rec["x_raw"])
                lat = (time.perf_counter() - t0) * 1000.0
                self.latencies_ms.append(lat)
                line.update({"scored": True, "models": models_out,
                             "ensemble": ens})
                self.counters["scored"] += 1
                verdict = ens["verdict"]
                if line["key"] is None:
                    if self.none_pair is None:      # not via _poll_once
                        self.agreement["unpaired"] += 1
                    else:
                        self.none_pair[1] = verdict
                else:
                    self._observe(self.agreement, rec.get("verdict"),
                                  verdict)
                paired = True
                self.session_verdict_counts[verdict] = \
                    self.session_verdict_counts.get(verdict, 0) + 1
                for name, m in models_out.items():
                    if m["alert"]:
                        self.session_model_alerts[name] += 1
            except Exception as e:
                line.update({"scored": False, "skip_reason": "score_error",
                             "error_class": type(e).__name__,
                             "error": str(e)[:300],
                             "models": None, "ensemble": None})
                self.counters["skipped"]["score_error"] += 1
                if line["key"] is not None and not paired:
                    self._observe(self.agreement, rec.get("verdict"), None)
        else:
            line.update({"scored": False, "skip_reason": reason,
                         "models": None, "ensemble": None})
            self.counters["skipped"][reason] += 1
            if line["key"] is not None:
                self._observe(self.agreement, rec.get("verdict"), None)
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
            if rec.get("key") is None:
                # None is never added to `seen` (re-read on every poll):
                # keep only its LAST (d28, engine) pair — same overwrite
                # semantics the old per-key dicts had; folded at report
                # time. Non-None keys are counted inside _emit.
                if self.none_pair is None:
                    self.none_pair = [rec.get("verdict"), None]
                else:
                    self.none_pair[0] = rec.get("verdict")
            self._emit(rec)
            if rec.get("key") is not None:
                # merge_teacher rewrites decisions.jsonl via tmp+rename
                # (new inode -> offset resets to 0): without this the
                # re-read lines re-emit (duplicate engine lines)
                seen.add(rec["key"])
        self._save_state(offset + consumed, st)

    def run(self, once=False, stop_event=None):
        from .report import build_report
        seen = self._seen_keys()
        state = self._load_state()
        last_report = time.monotonic()      # the interval clock: start
        while True:
            self._poll_once(seen, self._load_state() or state)
            if once:
                break
            if (self.report_every_s > 0 and time.monotonic()
                    - last_report >= self.report_every_s):
                last_report = time.monotonic()   # one attempt / interval
                try:                             # a failure never stops
                    build_report(self, final=False)   # the tail (§8)
                except Exception as e:
                    log.error("engine: periodic report failed: %s", e,
                              exc_info=True, extra=logsetup.ev(
                                  "engine.report_failed"))
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(self.poll_s)
        return self.finalize()

    # -- report (Task 5 completes finalize) ------------------------------
    def finalize(self):
        from .report import build_report
        return build_report(self)
