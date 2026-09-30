# lab_attacks — loopback-only attack runner + auto-labeler

**AUTHORIZED LAB USE ONLY.** Run this on hardware you own, against a
loopback address only (`127.0.0.0/8` or `::1`). The runner hard-refuses
any non-loopback target and only ever captures on a loopback interface
(`lo` or `lo0`). It is a harness for the existing `lab-eval` scorer: it
automates the capture + label step that
`tests/fixtures/lab_attacks/README.md` describes by hand.

## What it does / does not do

- Does: start `dumpcap` (preferred) or `tcpdump` on `lo`, run each
  planned attack tool against the plan target, stop the capture, and
  write a labels file in the exact `nids.labeval` schema.
- Does not: install tools, elevate privileges, or touch anything under
  `nids/`, `models/`, `config/`. **You** install the tools and **you**
  run the harness, with sudo where a tool or the capture needs it.

## Prerequisites

1. Capture privileges — either
   `sudo setcap cap_net_raw,cap_net_admin=eip $(which dumpcap)`
   or run the harness itself under `sudo`.
2. Install the attack tools yourself (nmap, masscan, hydra, sqlmap,
   nikto, gobuster, hping3, slowloris, metasploit-framework, bettercap).
   A tool not on `PATH` is simply recorded as skipped
   (`tool not found`) and the run continues.
3. Run vulnerable services locally for the web/login entries: hydra
   needs a local sshd; sqlmap/nikto/gobuster/slowloris want a local
   (deliberately vulnerable, e.g. DVWA) web server; metasploit wants
   your chosen vulnerable target service. Edit
   `attack_plan.example.json` (copy it first) to match your setup —
   including the top-level `wordlist` path, which is user-provided.

## Two-step flow

```bash
# step 0 (optional, safe): inspect the exact resolved commands + capture plan; launches NOTHING
python3 tests/lab_attacks/lab_attack.py --plan tests/lab_attacks/attack_plan.example.json --dry-run

# step 1: capture + auto-label (loopback only)
python3 tests/lab_attacks/lab_attack.py --plan tests/lab_attacks/attack_plan.example.json

# step 2: score the captures through the frozen detector
python3 -m nids.cli lab-eval --labels tests/fixtures/lab_attacks/labels.generated.json
```

Useful flags: `--only NAME ...` (run a subset), `--out FILE` (labels
destination override), `--iface lo|lo0` (loopback interface override).

Exit codes: `0` clean (skips allowed) · `1` at least one entry errored
(labels still written) · `2` refusal — bad plan/target/interface,
nothing was started.

## scope "lan" is out of scope here by design

`bettercap` (ARP spoof / MITM, T1557.002) is listed in the example plan
with `"scope": "lan"` as documentation only. ARP spoofing needs a real
LAN segment and CANNOT run on loopback — the runner never executes
`lan` entries: it logs them as skipped
(`scope 'lan' not allowed in loopback-only runner`) and excludes them
from the labels output. Those tools need a dedicated LAN lab, which
this runner does not target.

## Notes

- On loopback both flow endpoints are `127.0.0.1`, so the generated
  labels carry `attacker_ip: 127.0.0.1` — correct and expected.
- v1.9's frozen model treats loopback traffic as OOD (see the product
  README "Known limitations"): expect elevated false positives on
  baselines. That is a documented property of the manifold, not a
  defect — do not tune anything to suppress it.
- Per-entry artifacts land in `capture_dir`: `<name>.pcap`,
  `<name>.log` (tool stdout/stderr), `<name>.capture.log` (capture
  tool diagnostics).
