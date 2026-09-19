"""V1.9 CLI — replay / live / status / doctor / verify.

Provenance
# origin:   v20-weighted-fusion/scripts/live_pipeline_d28.py (entry surface)
#           v13-live-inline/scripts/live_pipeline.py (main()/status shape)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) the scorer-swap patch (lp.Scorer = D28Scorer) is GONE — the
#               product Pipeline takes the scorer by constructor injection;
#            (2) subcommand layout: replay / live / status / doctor / verify;
#            (3) teacher = nids.alerts.LiveTeacher (Suricata eve tail only;
#               Snort/replay teacher is research-only) — replay without --eve
#               runs the documented degraded mode;
#            (4) models/config/out paths default to this product tree;
#            (5) config.yaml wiring is NOT in V1.9's CLI yet (operational
#               config step) — explicit flags only.

Usage:
  python3 -m nids.cli replay PCAP [PCAP...] [--eve PATH] [--out DIR]
  python3 -m nids.cli live -i IFACE [--pcap-stream FIFO] [--eve PATH]
                        [--out DIR] [--record-features]
  python3 -m nids.cli status  [--out DIR]
  python3 -m nids.cli doctor  [--out DIR] [--eve PATH]
  python3 -m nids.cli verify
"""
import argparse
import json
import sys
from pathlib import Path

PRODUCT = Path(__file__).resolve().parent.parent
MODELS = PRODUCT / "models"
DEFAULT_OUT = PRODUCT / "out" / "live_runs" / "latest"


def _scorer():
    from .scoring import D28Scorer
    s = D28Scorer(models_dir=MODELS)
    info = s.load()
    print(f"scorer loaded (promoted models): {info}")
    return s


def cmd_replay(args):
    from .alerts import LiveTeacher
    from .runtime import run_replay
    teacher = LiveTeacher(args.eve) if args.eve else None
    run_replay(args.pcaps, args.out, _scorer(), teacher=teacher)
    return 0   # report is on disk; a truthy return here would exit(1)


def cmd_live(args):
    from .alerts import LiveTeacher
    from .runtime import run_live_mode
    teacher = LiveTeacher(args.eve)
    run_live_mode(args.iface, args.pcap_stream, args.out, _scorer(),
                  eve_path=args.eve, teacher=teacher,
                  record_features=args.record_features)
    return 0


def cmd_status(args):
    from .runtime import status
    status(args.out)
    return 0


def cmd_doctor(args):
    from .health import format_health, health_report
    report = health_report(product_root=PRODUCT, out_dir=args.out,
                           eve_path=args.eve)
    print(format_health(report))
    return 0 if report["runtime_readiness"] == "ready" else 1


def cmd_verify(args):
    from .integrity import verify
    result = verify(PRODUCT)
    return 0 if result["verdict"] == "PASS" else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="nids", description="V1.9 product CLI (D28 weighted fusion)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    rp = sub.add_parser("replay", help="deterministic replay over PCAPs")
    rp.add_argument("pcaps", nargs="+", metavar="PCAP")
    rp.add_argument("--eve", default=None,
                    help="eve.json to tail for teacher metadata (optional; "
                         "omitted = degraded mode)")
    rp.add_argument("--out", default=str(DEFAULT_OUT))

    lv = sub.add_parser("live", help="live mode on an interface")
    lv.add_argument("-i", "--iface", required=True)
    lv.add_argument("--pcap-stream", default=None,
                    help="FIFO producer instead of dumpcap (D21)")
    lv.add_argument("--eve", required=True, help="Suricata eve.json (D20)")
    lv.add_argument("--out", default=str(DEFAULT_OUT))
    lv.add_argument("--record-features", action="store_true")

    st = sub.add_parser("status", help="last run summary")
    st.add_argument("--out", default=str(DEFAULT_OUT))

    dr = sub.add_parser("doctor", help="health report (CONTRACTS §2)")
    dr.add_argument("--out", default=str(DEFAULT_OUT))
    dr.add_argument("--eve", default=None)

    vf = sub.add_parser("verify", help="product integrity verification (P1-P8)")

    args = ap.parse_args(argv)
    return {"replay": cmd_replay, "live": cmd_live, "status": cmd_status,
            "doctor": cmd_doctor, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main() or 0)
