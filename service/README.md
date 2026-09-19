# V1.9 systemd user service

The product runs **as the owner's user, no root** (Phase 1 decision 4).
Capture privileges come from the `wireshark` group + dumpcap file caps
(`cap_net_admin,cap_net_raw=ep` on `/usr/bin/dumpcap`) — verified available
in the real `systemctl --user` execution context (Step 10 live test).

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

Decision/evidence files land in
`product/v1.9/out/live_runs/service/` (`decisions.jsonl`,
`loop_events.jsonl`, `live_report.json` — written on clean stop).

## Capability verification (G6 user-service gate, owner decision 4)

Direct probe (user context, no root):

```bash
getcap /usr/bin/dumpcap          # expect: cap_net_admin,cap_net_raw=ep
timeout 6 dumpcap -i lo -q -w /tmp/probe.pcap   # rc=124 (timeout) = OK
```

Measured 2026-09-18 (Step 10): file caps present; user-context dumpcap OK;
bounded `systemctl --user start nids.service` live run on `wlp0s20f3`
produced decisions and a clean-stop report — see the Step 10 report and
`out/live_runs/service/live_report.json`.

If dumpcap is ever unavailable, the CLI falls back to the D21 FIFO producer:
`python3 -m nids.cli live -i lo --pcap-stream <fifo> --eve …`.
