# V1.9 systemd user service

The product runs **as the owner's user, no root** (Phase 1 decision 4).
Capture privileges come from the `wireshark` group + dumpcap file caps
(`cap_net_admin,cap_net_raw=ep` on `/usr/bin/dumpcap`) — verified available
in the real `systemctl --user` execution context (Step 10 live test).

## Interpreter & integrity gate (#4 hardening)

- `ExecStart` launches the **validated interpreter by absolute path**
  (`/home/ahmed/anaconda3/bin/python3` — the environment where P13 pins,
  bitwise parity and every release gate pass). Never a bare `python3`
  PATH lookup: `/usr/bin/python3` (3.14) has the four direct pins but no
  parity evidence on this checkout and a transitive drift (scipy 1.18.0).
- `ExecStartPre` runs `nids.cli verify` under the SAME interpreter — the
  service REFUSES to start on any artifact/contract/source drift.
- A stop during the ~30 s scorer load exits **cleanly (code 0)** — no
  restart loop, no empty run directory.

## Capture interface: `-i auto` (V1.10, CONTRACTS §8.3)

Interfaces change (Wi-Fi ↔ USB Ethernet): the service previously pinned
`-i wlp0s20f3` and kept capturing an idle link after the traffic moved
to a USB Ethernet adapter (`enp0s20f0u4u4`). The unit now runs
`nids.cli live -i auto`:

- the interface carrying the **IPv4 default route** is resolved fresh
  at every start (after the scorer load; exit 2, no run-dir litter,
  when nothing resolves — `Restart=on-failure` retries);
- a daemon watcher re-checks every 30 s (`--iface-follow-s`, 0 =
  off): a **different** interface on 2 consecutive checks (debounce —
  one flap never switches) ends the run through the normal clean path
  (final `live_report.json` + `latest.json`) and the process exits
  **code 75**; `Restart=on-failure` then restarts the service **on the
  new interface**;
- every run records an `iface_selected` loop event; `-i auto` runs add
  a `capture` block to `live_report.json` (`switched_to` names the new
  interface after a move);
- `python3 -m nids.cli iface` prints the resolved interface
  (pre-flight check; exit 1 when none).

The Suricata **teacher must follow the same interface**. The root-side
dispatcher hook (installed once by the owner; the product itself runs
as the user, no root):

```bash
sudo install -m 0755 -o root -g root service/suricata-iface-dispatcher.sh /etc/NetworkManager/dispatcher.d/90-suricata-iface
sudo /etc/NetworkManager/dispatcher.d/90-suricata-iface "" up   (apply once now)
```

On NetworkManager `up` / `down` / `dhcp4-change` /
`connectivity-change` events it applies the SAME selection law to
`$OPTIONS` in `/etc/sysconfig/suricata`: when the `-i` token differs
from the default-route interface it replaces ONLY that token (flags
like `--user suricata` are kept), writes the file atomically (one-time
`.orig` backup) and restarts `suricata`. Idempotent: unchanged or
unresolvable → no-op. Verify with `journalctl -t suricata-iface`.

**HOME_NET follower (opt-in, 2026-10-15).** Suricata's default
`HOME_NET` covers every private range, so a LAN attacker is "home" and
the ET rules that watch `EXTERNAL_NET -> HOME_NET` stay silent (lab:
2/7 attacks detected; with `HOME_NET` = the laptop only, 6/7 and still
0 false alarms on 19 h of work traffic — v53/v54). Opt in once:

```bash
echo 'NIDS_HOME_NET=self' | sudo tee -a /etc/sysconfig/suricata
sudo install -m 0755 -o root -g root service/suricata-iface-dispatcher.sh /etc/NetworkManager/dispatcher.d/90-suricata-iface
sudo /etc/NetworkManager/dispatcher.d/90-suricata-iface "" up
```

The hook then keeps one token
`--set vars.address-groups.HOME_NET=[<ipv4 of the capture iface>]` in
`$OPTIONS` (`suricata.yaml` is not edited) and rewrites it + restarts
Suricata when the interface or its address changes (`dhcp4-change`
included). An interface without IPv4 leaves the token as it is. Undo:
delete the `NIDS_HOME_NET=self` line and the `--set ...HOME_NET=...`
token, then restart `suricata`.

## Rules first: Suricata policy + live Zeek notices (2026-10-13)

The unit runs `--rules --d28-role advisory` (CONTRACTS §8.5): incidents
come from Suricata and Zeek; D28 only ranks them.

1. **Suricata rules (root, once):**

   ```bash
   sudo sh deploy/suricata/install-rules.sh
   ```

   Installs the dnscat2 rules (SIDs 9000001-9000002) and a
   `disable.conf` (INFO/POLICY groups, .to TLD, SimpleHTTP), rebuilds
   `suricata.rules` from the cached ET Open (`--offline`) and reloads
   Suricata. The product filters the same policy on its side, so it is
   correct before this step; only the dnscat2 rules need it.
   After a Suricata upgrade `--offline` misses the (version-keyed)
   cache; the script then rebuilds from the newest cached ET Open
   tarball. It reloads Suricata only when both dnscat2 SIDs are in
   `suricata.rules`.

2. **Zeek notice channel (user service, no root):**

   ```bash
   cp service/zeek-notice.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable zeek-notice.service   # WantedBy=nids.service
   ```

   `dumpcap | zeek -r -` on the NIDS interface; writes only
   `out/zeek_live/run-<UTC>/notice.log` (+ `current` symlink). It is a
   separate capture: the zeek-recorder tree is never touched. Bound to
   `nids.service` (starts, stops and moves interface with it).

## Install

```bash
mkdir -p ~/.config/systemd/user
cp product/v1.9/service/nids.service ~/.config/systemd/user/
systemctl --user daemon-reload
```

## Enable at boot (release decision — NOT enabled by Step 10)

```bash
systemctl --user enable --now nids.service
```

## Operate

```bash
systemctl --user status nids.service
journalctl --user -u nids.service -f
systemctl --user stop nids.service      # SIGTERM -> clean flush + report
```

## Evidence layout (P0-1 run lifecycle)

`--out` (`product/v1.9/out/live_runs/service`) is a **runs root**: every
live run gets a fresh `run-<UTC>-<id>/` directory holding
`decisions.jsonl`, `incidents.jsonl`, `correlation.jsonl`,
`loop_events.jsonl` and the clean-stop `live_report.json`. A `latest.json` pointer at the runs root names the
active run; `status`/`doctor` resolve through it. **Crash or restart
never deletes prior evidence** — the unlinked-startup behavior is gone.

Legacy loose files from pre-P0-1 runs may still sit directly in the
runs root; they are historical and never rewritten.

## Capability verification (G6 user-service gate, owner decision 4)

Direct probe (user context, no root):

```bash
getcap /usr/bin/dumpcap          # expect: cap_net_admin,cap_net_raw=ep
timeout 6 dumpcap -i lo -q -w /tmp/probe.pcap   # rc=124 (timeout) = OK
```

Measured 2026-09-18 (Step 10): file caps present; user-context dumpcap OK;
bounded `systemctl --user start nids.service` live run on `wlp0s20f3`
produced decisions and a clean-stop report.

Re-validated 2026-09-22 (#4 stop/start test, final code): clean start →
115 flows (p99 24.7 ms) clean stop + report; restart → fresh `run-<id>`
dir, prior run's evidence byte-identical; SIGTERM during scorer load →
clean exit 0, zero directory litter.

If dumpcap is ever unavailable, the CLI falls back to the D21 FIFO producer:
`python3 -m nids.cli live -i lo --pcap-stream <fifo> --eve …`.
