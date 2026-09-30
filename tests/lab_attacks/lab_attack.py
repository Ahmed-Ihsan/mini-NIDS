#!/usr/bin/env python3
"""V1.9 lab_attack — LOOPBACK-ONLY lab attack-runner + auto-labeler.

AUTHORIZED LAB USE ONLY: run this on hardware you own, against a
loopback address only. The runner drives YOUR installed attack tools
(nmap, hydra, ...) against the plan target on 127.0.0.0/8 or ::1 while
dumpcap/tcpdump captures the loopback interface, then writes a labels
file in the exact `nids.labeval` schema so that

    python3 -m nids.cli lab-eval --labels <out>

can replay and score each capture.

Hard safety rules (non-negotiable):
- LOOPBACK ONLY: the plan target must satisfy ipaddress(...).is_loopback
  and the capture interface must be "lo" or "lo0". A bad target or
  interface is a hard refusal BEFORE any capture starts or any tool
  runs. There is NO default target.
- scope "lan" plan entries are NEVER executed by this runner; they are
  recorded as skipped and excluded from the labels output (documentation
  for a future LAN lab only).
- The runner never installs tools and never elevates privileges: a
  missing tool is recorded as skipped ("tool not found") and the run
  continues. THE USER runs this script, with sudo where a tool or the
  capture needs it.

Failure isolation: one entry's crash never aborts the run (the same
pattern as nids.labeval.run_lab_eval); a nonzero tool exit is recorded
and the run continues.

Standard library only. OS boundaries are injectable for tests: Popen,
subprocess_run, which, _now, _sleep (tests replace these attributes;
nothing else here touches the OS process world).

Run:    python3 tests/lab_attacks/lab_attack.py --plan PLAN [--dry-run]
Exit:   0 clean (skips allowed) | 1 >=1 entry errored | 2 refusal
"""
import argparse
import ipaddress
import json
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent.parent

DEFAULT_IFACE = "lo"
LOOPBACK_IFACES = ("lo", "lo0")
DEFAULT_CAPTURE_DIR = "tests/fixtures/lab_attacks/pcaps"
DEFAULT_LABELS_OUT = "tests/fixtures/lab_attacks/labels.generated.json"
DEFAULT_SETTLE_S = 0.5
DEFAULT_TIMEOUT_S = 600.0
DEFAULT_TOL_S = 2.0
DEFAULT_BASELINE_S = 30.0
STOP_GRACE_S = 5.0

Popen = subprocess.Popen
subprocess_run = subprocess.run
which = shutil.which
_now = time.time
_sleep = time.sleep


class PlanRefusal(Exception):
    """Hard refusal: nothing was started and nothing will be."""


class CaptureUnavailable(Exception):
    """Neither dumpcap nor tcpdump is on PATH."""


def validate_target(target):
    """Return the validated target string, or raise PlanRefusal. Only
    a literal loopback IP (127.0.0.0/8 or ::1) is accepted; there is NO
    default target."""
    if target is None or not str(target).strip():
        raise PlanRefusal(
            "plan has no 'target': there is NO default target; set "
            "'target' to a loopback address (127.0.0.1 or ::1)")
    t = str(target).strip()
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        raise PlanRefusal(
            "target %r is not a valid IP literal (use 127.0.0.1 or ::1)"
            % t)
    if not ip.is_loopback:
        raise PlanRefusal(
            "target %s is not a loopback address; this runner "
            "only ever targets 127.0.0.0/8 or ::1" % t)
    return t


def validate_iface(iface):
    """Only a loopback interface name is allowed ("lo" or "lo0")."""
    if iface not in LOOPBACK_IFACES:
        raise PlanRefusal(
            "capture interface %r is not a loopback interface; "
            "allowed: %s" % (iface, ", ".join(LOOPBACK_IFACES)))
    return iface


def substitute(argv, mapping):
    """Replace {target}, {wordlist} etc. (plan top-level scalar keys)
    in each argv element; untouched placeholders pass through."""
    out = []
    for a in argv:
        s = str(a)
        for k, v in mapping.items():
            s = s.replace("{" + k + "}", v)
        out.append(s)
    return out


def build_mapping(plan, target):
    mapping = {"target": target}
    for k, v in plan.items():
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            mapping.setdefault(str(k), str(v))
    return mapping


def _check_name(name, kind):
    if not isinstance(name, str) or not name.strip():
        raise PlanRefusal("%s entry without a 'name'" % kind)
    if (name != Path(name).name or "/" in name or "\\" in name
            or name in (".", "..") or any(c.isspace() for c in name)):
        raise PlanRefusal(
            "%s name %r is not path-safe (it becomes a pcap filename "
            "and a lab-eval row name)" % (kind, name))


def validate_plan(plan):
    """Structural validation of the plan; raises PlanRefusal naming
    the offending entry. Total BEFORE anything runs."""
    if not isinstance(plan, dict):
        raise PlanRefusal("plan file must contain a JSON object")
    attacks = plan.get("attacks") or []
    baselines = plan.get("baselines") or []
    if not attacks and not baselines:
        raise PlanRefusal("plan has neither 'attacks' nor 'baselines'")
    for lst, kind in ((attacks, "attack"), (baselines, "baseline")):
        if not isinstance(lst, list):
            raise PlanRefusal("plan '%ss' must be a list" % kind)
        for e in lst:
            if not isinstance(e, dict):
                raise PlanRefusal("plan %s entry must be an object" % kind)
            _check_name(e.get("name"), kind)
    for e in attacks:
        if not isinstance(e.get("cmd"), list) or not e["cmd"]:
            raise PlanRefusal("attack %r: 'cmd' must be a non-empty argv "
                              "list" % e["name"])
    names = [e["name"] for e in attacks] + [e["name"] for e in baselines]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise PlanRefusal("duplicate plan names: %s" % ", ".join(dupes))
    return plan


def find_capture_cmd():
    for tool in ("dumpcap", "tcpdump"):
        if which(tool):
            return tool
    return None


def start_capture(iface, pcap_path, caplog_path):
    """Start dumpcap (preferred) or tcpdump on the loopback iface; the
    capture's own stdout/stderr goes to caplog_path. Raises
    CaptureUnavailable when no capture tool exists."""
    tool = find_capture_cmd()
    if tool is None:
        raise CaptureUnavailable(
            "neither dumpcap nor tcpdump found on PATH; install one "
            "(e.g. sudo apt install tshark) and grant capture "
            "privileges (sudo setcap cap_net_raw,cap_net_admin=eip "
            "$(which dumpcap))")
    cmd = [tool, "-i", iface, "-w", str(pcap_path)]
    logf = open(caplog_path, "wb")
    try:
        proc = Popen(cmd, stdout=logf, stderr=subprocess.STDOUT)
    except OSError:
        logf.close()
        raise
    return proc, logf, cmd


def stop_capture(proc, logf):
    """Stop the capture gracefully so the pcap flushes: SIGINT then
    SIGTERM, each with a grace wait; SIGKILL only as a last resort."""
    rc = None
    try:
        if proc.poll() is None:
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    proc.send_signal(sig)
                except (OSError, ProcessLookupError):
                    break
                try:
                    rc = proc.wait(timeout=STOP_GRACE_S)
                    break
                except subprocess.TimeoutExpired:
                    continue
            if rc is None and proc.poll() is None:
                proc.kill()
                rc = proc.wait()
        else:
            rc = proc.returncode
    finally:
        logf.close()
    return rc


def run_attack_entry(entry, ctx):
    """Capture + launch ONE loopback attack; returns a result dict
    {name, status: ran|skipped|error, detail[, label]}. Never raises
    for expected conditions; the caller still wraps it for isolation."""
    name = entry["name"]
    scope = entry.get("scope", "loopback")
    if scope != "loopback":
        return {"name": name, "status": "skipped",
                "detail": "scope %r not allowed in loopback-only runner"
                          % scope}
    tool = entry.get("tool")
    if not tool or which(tool) is None:
        return {"name": name, "status": "skipped",
                "detail": "tool not found: %s" % (tool or "?")}
    effective = entry.get("target", ctx["target"])
    try:
        validate_target(effective)
    except PlanRefusal as e:
        return {"name": name, "status": "error",
                "detail": "entry target refused: %s" % e}
    cmd = substitute(entry["cmd"], dict(ctx["mapping"],
                                        target=effective))
    capture_dir = ctx["capture_dir"]
    pcap = capture_dir / (name + ".pcap")
    caplog = capture_dir / (name + ".capture.log")
    timeout = float(entry.get("timeout_s", ctx["timeout_s"]))
    try:
        proc, logf, _ = start_capture(ctx["iface"], pcap, caplog)
    except CaptureUnavailable as e:
        return {"name": name, "status": "error", "detail": str(e)}
    except OSError as e:
        return {"name": name, "status": "error",
                "detail": "capture launch failed: %s" % e}
    try:
        _sleep(ctx["settle_s"])
        if proc.poll() is not None:
            return {"name": name, "status": "error",
                    "detail": "capture exited immediately (rc=%s); the "
                              "tool was NOT launched; see %s"
                              % (proc.returncode, caplog)}
        start = _now()
        how, rc, note = "exit", None, ""
        toollog = open(capture_dir / (name + ".log"), "wb")
        try:
            r = subprocess_run(cmd, stdout=toollog,
                               stderr=subprocess.STDOUT, timeout=timeout)
            rc = r.returncode
        except subprocess.TimeoutExpired:
            how, note = "timeout", "timeout after %gs" % timeout
        except OSError as e:
            how, note = "error", "tool launch failed: %s" % e
        finally:
            toollog.close()
        end = _now()
        _sleep(ctx["settle_s"])
    finally:
        stop_capture(proc, logf)
    if how == "error":
        return {"name": name, "status": "error", "detail": note}
    label = {"name": name, "pcap": str(pcap),
             "attack_type": entry.get("attack_type", "unlabeled"),
             "attacker_ip": effective, "start": start, "end": end}
    if entry.get("mitre"):
        label["mitre"] = entry["mitre"]
    return {"name": name, "status": "ran",
            "detail": "%s in %.1fs (exit %s) -> %s"
                      % (note or "ran", end - start, rc, pcap),
            "label": label}


def run_baseline_entry(entry, ctx):
    """Capture the loopback iface for duration_s with NO tool launched;
    a BASELINE label row is {name, pcap} only."""
    name = entry["name"]
    duration = float(entry.get("duration_s", DEFAULT_BASELINE_S))
    capture_dir = ctx["capture_dir"]
    pcap = capture_dir / (name + ".pcap")
    caplog = capture_dir / (name + ".capture.log")
    try:
        proc, logf, _ = start_capture(ctx["iface"], pcap, caplog)
    except CaptureUnavailable as e:
        return {"name": name, "status": "error", "detail": str(e)}
    except OSError as e:
        return {"name": name, "status": "error",
                "detail": "capture launch failed: %s" % e}
    try:
        _sleep(ctx["settle_s"])
        if proc.poll() is not None:
            return {"name": name, "status": "error",
                    "detail": "capture exited immediately (rc=%s); see "
                              "%s" % (proc.returncode, caplog)}
        start = _now()
        _sleep(duration)
        end = _now()
        _sleep(ctx["settle_s"])
    finally:
        stop_capture(proc, logf)
    return {"name": name, "status": "ran",
            "detail": "idle %.1fs (no tool) -> %s" % (end - start, pcap),
            "label": {"name": name, "pcap": str(pcap)}}


def dry_run_lines(entry, ctx, cap_tool):
    name = entry["name"]
    scope = entry.get("scope", "loopback")
    if scope != "loopback":
        return None
    found = bool(entry.get("tool")) and which(entry["tool"]) is not None
    cmd = substitute(entry["cmd"], ctx["mapping"])
    pcap = ctx["capture_dir"] / (name + ".pcap")
    timeout = float(entry.get("timeout_s", ctx["timeout_s"]))
    return [
        "tool:    %s (%s)" % (entry.get("tool") or "?",
                              "found on PATH" if found
                              else "NOT FOUND -> will be skipped"),
        "cmd:     %s" % " ".join(cmd),
        "capture: %s -i %s -w %s"
        % (cap_tool or "<no dumpcap/tcpdump on PATH>", ctx["iface"],
           pcap),
        "timeout: %gs   settle: %.2fs   tool log: %s"
        % (timeout, ctx["settle_s"], ctx["capture_dir"]
           / (name + ".log")),
    ]


def dry_run_plan(attacks, baselines, ctx):
    """Resolved commands + capture plan ONLY; nothing is launched and
    no directory or file is created."""
    cap_tool = find_capture_cmd()
    results = []
    for e in attacks:
        name = e["name"]
        scope = e.get("scope", "loopback")
        if scope != "loopback":
            results.append({"name": name, "status": "skipped",
                            "detail": "scope %r not allowed in "
                                      "loopback-only runner" % scope})
            continue
        results.append({"name": name, "status": "dry", "detail": "",
                        "lines": dry_run_lines(e, ctx, cap_tool)})
    for e in baselines:
        pcap = ctx["capture_dir"] / (e["name"] + ".pcap")
        results.append({
            "name": e["name"], "status": "dry", "detail": "",
            "lines": [
                "capture: %s -i %s -w %s  for %ss (no tool launched)"
                % (cap_tool or "<no dumpcap/tcpdump on PATH>",
                   ctx["iface"], pcap,
                   float(e.get("duration_s", DEFAULT_BASELINE_S)))]})
    return results


def execute_plan(plan, iface, only=None, dry_run=False):
    """Validate the plan, then run (or dry-run) every selected entry.
    Returns (labels, results, exit_code); labels contains ONLY entries
    that actually captured a pcap. One entry's failure never aborts
    the run (failure isolation)."""
    validate_plan(plan)
    target = validate_target(plan.get("target"))
    iface = validate_iface(iface)
    capture_dir = Path(plan.get("capture_dir") or DEFAULT_CAPTURE_DIR)
    ctx = {
        "target": target,
        "iface": iface,
        "capture_dir": capture_dir,
        "settle_s": float(plan.get("capture_settle_s", DEFAULT_SETTLE_S)),
        "timeout_s": float(plan.get("timeout_s", DEFAULT_TIMEOUT_S)),
        "mapping": build_mapping(plan, target),
    }
    attacks = plan.get("attacks") or []
    baselines = plan.get("baselines") or []
    if only:
        sel = list(only)
        attacks = [e for e in attacks if e["name"] in sel]
        baselines = [e for e in baselines if e["name"] in sel]
        chosen = {e["name"] for e in attacks} \
            | {e["name"] for e in baselines}
        notes = [{"name": n, "status": "note",
                  "detail": "no plan entry named %r" % n}
                 for n in sel if n not in chosen]
    else:
        notes = []
    if dry_run:
        return {}, notes + dry_run_plan(attacks, baselines, ctx), 0
    capture_dir.mkdir(parents=True, exist_ok=True)
    labels = {"tol_s": float(plan.get("tol_s", DEFAULT_TOL_S)),
              "attacks": [], "baselines": []}
    results = []
    for runner, entries, key in ((run_attack_entry, attacks, "attacks"),
                                 (run_baseline_entry, baselines,
                                  "baselines")):
        for e in entries:
            try:
                r = runner(e, ctx)
            except Exception as exc:
                r = {"name": e["name"], "status": "error",
                     "detail": "%s: %s" % (type(exc).__name__, exc)}
            results.append(r)
            if r["status"] == "ran":
                labels[key].append(r["label"])
    exit_code = 1 if any(r["status"] == "error" for r in results) else 0
    return labels, notes + results, exit_code


def _print_results(results, dry=False):
    for r in results:
        head = "[%s]" % r["status"].upper()
        detail = (" %s" % r["detail"]) if r.get("detail") else ""
        print("%-10s %s%s" % (head, r["name"], detail))
        for ln in r.get("lines") or ():
            print("    %s" % ln)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="lab_attack.py",
        description="AUTHORIZED LAB USE ONLY - loopback-only attack "
                    "runner + auto-labeler feeding "
                    "`python3 -m nids.cli lab-eval`. Targets 127.0.0.0/8"
                    "/::1 on lo|lo0 ONLY; never installs tools, never "
                    "elevates; missing tools are skipped.",
        epilog="exit codes: 0 clean (skips allowed) | 1 >=1 entry "
               "errored | 2 refusal (bad plan/target/iface, nothing "
               "started)")
    ap.add_argument("--plan", required=True,
                    help="attack-plan JSON (see attack_plan.example.json)")
    ap.add_argument("--out", default=None,
                    help="labels file to write (default: plan "
                         "'labels_out' or %s)" % DEFAULT_LABELS_OUT)
    ap.add_argument("--iface", default=None,
                    help="loopback capture interface: lo|lo0 (default: "
                         "plan 'iface' or %s)" % DEFAULT_IFACE)
    ap.add_argument("--dry-run", action="store_true",
                    help="print resolved commands + capture plan; "
                         "launch NOTHING (safe inspection default)")
    ap.add_argument("--only", nargs="+", metavar="NAME",
                    help="run only these attacks/baselines")
    args = ap.parse_args(argv)

    try:
        plan = json.loads(Path(args.plan).read_text())
    except OSError as e:
        print("REFUSED: cannot read plan %s: %s" % (args.plan, e),
              file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print("REFUSED: plan %s is not valid JSON: %s" % (args.plan, e),
              file=sys.stderr)
        return 2
    if not isinstance(plan, dict):
        print("REFUSED: plan %s must contain a JSON object" % args.plan,
              file=sys.stderr)
        return 2

    labels_out = Path(args.out or plan.get("labels_out")
                      or DEFAULT_LABELS_OUT)
    iface = args.iface or plan.get("iface") or DEFAULT_IFACE
    try:
        labels, results, code = execute_plan(plan, iface, only=args.only,
                                             dry_run=args.dry_run)
    except PlanRefusal as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 2

    if args.dry_run:
        cap_tool = find_capture_cmd()
        print("=== lab_attack DRY RUN - nothing will be launched ===")
        print("target: %s (loopback ok)   iface: %s   capture tool: %s"
              % (validate_target(plan.get("target")), iface,
                 cap_tool or "NONE on PATH"))
        print()
    _print_results(results, dry=args.dry_run)

    if not args.dry_run:
        labels_out.parent.mkdir(parents=True, exist_ok=True)
        labels_out.write_text(json.dumps(labels, indent=2) + "\n")
        print("\nlabels: %s (attacks=%d, baselines=%d)"
              % (labels_out, len(labels["attacks"]),
                 len(labels["baselines"])))
        print("next:\n  python3 -m nids.cli lab-eval --labels %s"
              % labels_out)
    return code


if __name__ == "__main__":
    sys.exit(main())
