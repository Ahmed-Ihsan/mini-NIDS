# lab_docker — ISOLATED docker attack lab for the nids V1.9 detector

**AUTHORIZED USE ONLY.** This lab exists to validate the operator's
OWN detector, on hardware the operator owns. Every attack target is a
lab container on a `--internal` docker network — never a host-LAN,
gateway, or public address.

## Isolation guarantees (hard rails)

1. **One internal network.** `make net-up` creates exactly
   `docker network create --internal --subnet 172.30.0.0/24 labnet`.
   `--internal` gives the network NO route to the host LAN or the
   internet. Every container attaches ONLY to `labnet` (no second
   network, no `network_mode: host`).
2. **Pinned targets.** victim-web `172.30.0.10` (DVWA on :80),
   victim-ssh `172.30.0.11` (throwaway `labuser/labpass123` on :22),
   attacker `172.30.0.50` (Kali with nmap, sqlmap, hydra, nikto — the
   only tools baked into `Dockerfile.attacker`).
3. **Refuse anything else.** `run_attacks.sh` aborts (exit 1) if any
   planned or *resolved* target is outside `172.30.0.0/24`, if `labnet`
   is not `Internal=true`, if its subnet differs, or if any lab
   container is attached to more than `labnet`. Verify any time:
   `make -C tests/lab_docker isolation-check`.
4. **Host untouched.** Attacks run inside containers via `docker exec`.
   The only host-side tool is the operator's `dumpcap` (already granted
   `cap_net_raw,cap_net_admin` via setcap — no sudo here) capturing the
   labnet **bridge** interface only. Nothing touches the host network
   stack, `/etc`, systemd, the running `nids.service`, or `out/live_runs`.
   Tool installs happen at image *build* time only (docker's default
   bridge), never on the host.
5. **Detector untouched.** Replays read the pcaps read-only and write
   only to the throwaway `out/gate-test/` tree. Frozen model, weights
   and thresholds are never modified.

## Prerequisites

- docker + docker compose, and the two base images pulled
  (`kalilinux/kali-rolling`, `vulnerables/web-dvwa`) plus build-time
  internet for `apt-get` inside the image builds.
- `dumpcap` on PATH with capabilities
  (`sudo setcap cap_net_raw,cap_net_admin=eip $(which dumpcap)` —
  already set on this host).
- Internet is needed ONLY for `make up` (image builds); the attack run
  itself is fully offline inside labnet.

## Usage (from the repo root or anywhere)

```bash
make -C tests/lab_docker up         # net-up (internal labnet) + build + start
make -C tests/lab_docker dry-run    # print every docker/dumpcap/exec command; launch NOTHING
make -C tests/lab_docker isolation-check
make -C tests/lab_docker attacks    # 4 attacks -> pcaps/ + labels.generated.json
make -C tests/lab_docker validate   # gate shadow-mode check + lab-eval table
make -C tests/lab_docker all        # up -> attacks -> validate
```

## What the attack runner does

Per attack (nmap SYN+service full-port scan, sqlmap on the DVWA sqli
page at security=low, nikto web scan, hydra SSH brute force with a
25-password list baked in the attacker image): start `dumpcap` on the
labnet bridge, record UTC start, `docker exec attacker <tool>`,
record UTC end, stop the capture — one pcap per attack under
`tests/lab_docker/pcaps/`. It then writes
`tests/lab_docker/labels.generated.json` in the exact `nids.labeval`
schema (name, pcap, attack_type, attacker_ip `172.30.0.50`, mitre,
epoch `start`/`end`).

DVWA is prepared automatically: wait for the login page, curl-login
`admin/password` with the CSRF token, create/reset the database, set
security=low, and hand the `PHPSESSID` to sqlmap.

## What validate_gate.sh checks

For each labeled pcap it runs (from the repo root):

```bash
python3 -m nids.cli replay <pcap> --gate-mm-floor 0.90 --gate-mcast \
    --gate-mode shadow --out out/gate-test/<name>
```

then prints a per-attack PASS/FAIL table where PASS means: the run's
`gate.jsonl` contains NO gate line involving the attack (neither the
D37 multimodz-floor nor the D38 mcast rule would-drop it) AND the
attack still formed an incident in `incidents.jsonl`. It finishes with
`python3 -m nids.cli lab-eval --labels tests/lab_docker/labels.generated.json
--out out/gate-test/labeval` and prints the detection table.

## Teardown

```bash
make -C tests/lab_docker teardown
# equivalent to:
# docker compose -f tests/lab_docker/docker-compose.yml down -v && \
#     docker network rm labnet
```

Artifacts kept after teardown: `pcaps/*.pcap`, `pcaps/*.log`,
`labels.generated.json` (all under `tests/lab_docker/`), plus the
throwaway `out/gate-test/` outputs (gitignored with the rest of
`out/`).

## Notes

- `pcaps/` and `out/` are gitignored (`*.pcap`, `out/`); only the lab
  sources themselves are meant to be committed (not by this session).
- `shellcheck` is not installed on this host; scripts were checked
  with `bash -n` instead.
