#!/usr/bin/env bash
# validate_gate.sh — score the captured lab attacks through the FROZEN
# detector and check the incident gate does not eat them.
#
# Per labeled attack: `nids replay` the pcap ONCE with the gate in
# SHADOW mode (--gate-mm-floor 0.90 --gate-mcast), then require
#   (a) gate.jsonl has NO line involving the attacker IP (neither the
#       D37 mm-floor nor the D38 mcast rule would-drop the attack), and
#   (b) the attack still produced an incident in incidents.jsonl.
# Finally runs `nids lab-eval` over the same labels and prints its
# detection table. All outputs go to the throwaway out/gate-test/
# tree — never out/live_runs. Read-only on the pcaps; the detector,
# models and the running service are untouched.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LAB_DIR/../.." && pwd)"
LABELS_REL="tests/lab_docker/labels.generated.json"
LABELS_FILE="$LAB_DIR/labels.generated.json"
GATE_OUT_REL="out/gate-test"
LABEVAL_OUT_REL="$GATE_OUT_REL/labeval"
MM_FLOOR=0.90

die() { echo "validate_gate: $*" >&2; exit 1; }

[ -f "$LABELS_FILE" ] || die "no labels.generated.json — run run_attacks.sh first"
cd "$REPO_ROOT"

mapfile -t ENTRIES < <(python3 - "$LABELS_FILE" <<'PY'
import json, sys
labels = json.load(open(sys.argv[1]))
for a in labels.get("attacks", []):
    print("%s\t%s\t%s" % (a["name"], a["pcap"], a["attacker_ip"]))
PY
)
[ "${#ENTRIES[@]}" -gt 0 ] || die "labels file has no attacks"

PASS=0
FAIL=0
declare -a ROWS=()

for entry in "${ENTRIES[@]}"; do
  IFS=$'\t' read -r name pcap attacker_ip <<<"$entry"
  out="$GATE_OUT_REL/$name"

  echo
  echo "=== replay $name"
  echo "    python3 -m nids.cli replay $pcap --gate-mm-floor $MM_FLOOR --gate-mcast --gate-mode shadow --out $out"
  rm -rf "$out"   # replay appends jsonl — never reuse a stale run dir
  python3 -m nids.cli replay "$pcap" \
    --gate-mm-floor "$MM_FLOOR" --gate-mcast --gate-mode shadow \
    --out "$out"

  # gate.jsonl involvement + incident presence for this attacker IP
  read -r gate_total gate_involved n_incidents < <(python3 - "$out" "$attacker_ip" <<'PY'
import json, sys
from pathlib import Path

run_dir, ip = Path(sys.argv[1]), sys.argv[2]

def jsonl(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] \
        if p.is_file() else []

def key_has_ip(key, ip):
    parts = key.split("|")
    return parts[:1] == [ip] or ip in parts[2:3]

gate = jsonl(run_dir / "gate.jsonl")
involved = [g for g in gate
            if g.get("dst_ip") == ip or key_has_ip(str(g.get("key")), ip)]
incidents = jsonl(run_dir / "incidents.jsonl")
matched = [i for i in incidents
           if i.get("src_ip") == ip or i.get("dst_ip") == ip]
print(len(gate), len(involved), len(matched))
PY
)
  if [ "$gate_involved" -eq 0 ] && [ "$n_incidents" -ge 1 ]; then
    verdict=PASS; PASS=$((PASS + 1))
  else
    verdict=FAIL; FAIL=$((FAIL + 1))
  fi
  ROWS+=("$name" "$gate_total" "$gate_involved" "$n_incidents" "$verdict")
done

echo
echo "=== gate validation (shadow mode, mm_floor=$MM_FLOOR, mcast=on)"
echo "PASS = gate.jsonl would-drop NOTHING involving the attack AND an"
echo "       incident for the attacker IP still formed."
python3 - "${ROWS[@]}" <<'PY'
import sys
rows = sys.argv[1:]
header = ["attack", "gate_lines", "gate_involving_attack",
          "incidents_for_attack", "result"]
table = [header]
for i in range(0, len(rows), 5):
    table.append(rows[i:i + 5])
w = [max(len(str(r[c])) for r in table) for c in range(5)]
for n, r in enumerate(table):
    print("  ".join(str(r[c]).ljust(w[c]) for c in range(5)))
    if n == 0:
        print("  ".join("-" * w[c] for c in range(5)))
PY

echo
echo "=== lab-eval detection table"
echo "    python3 -m nids.cli lab-eval --labels $LABELS_REL --out $LABEVAL_OUT_REL"
lab_eval_rc=0
rm -rf "$LABEVAL_OUT_REL"   # lab-eval replays into the same lab-<name> dirs
python3 -m nids.cli lab-eval --labels "$LABELS_REL" --out "$LABEVAL_OUT_REL" \
  || lab_eval_rc=$?
if [ "$lab_eval_rc" -ne 0 ]; then
  echo "(lab-eval exited $lab_eval_rc — a row errored; see table above)"
fi

echo
echo "gate validation: $PASS PASS, $FAIL FAIL"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
