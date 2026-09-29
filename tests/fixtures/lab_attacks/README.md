# Lab attack fixtures (USER-provided — this directory ships NO pcaps)

You capture the pcaps yourself (nmap / hydra / sqlmap / dnscat2 +
dumpcap/tcpdump on your own lab network) and you write the labels file
(attacker IP + capture window per pcap). This harness never runs
attacks or captures traffic — it only replays and scores what you put
here.

1. Capture each attack session and one clean session to `.pcap` files
   in this directory.
2. Copy `labels.example.json` to `labels.json` and fill in your real
   pcap paths, attacker IPs and window start/end times (`tol_s`,
   `attack_type` and `mitre` are optional).
3. Score it:

       python3 -m nids.cli lab-eval --labels tests/fixtures/lab_attacks/labels.json

   (or point `--labels` at `labels.example.json` after editing it).
   Per-entry replay run dirs land under `out/lab_eval/lab-<name>/`; the
   merged result is `out/lab_eval/lab_eval_report.json`.

The `.pcap` names in `labels.example.json` are PLACEHOLDERS — running
it as-is fails cleanly with exit 2 until the files exist.
