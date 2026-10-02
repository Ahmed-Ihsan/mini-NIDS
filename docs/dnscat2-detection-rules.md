# dnscat2 / DNS Tunneling Detection Rules

Tested against live dnscat2 traffic (Sep 27, 2026) — purple-team validation of the
Suricata sensor (`wlp0s20f3`, ET Open 52,707 rules, Suricata 8.0.6).

## Result summary

| Layer | Result |
|---|---|
| Suricata production ruleset (ET Open) | ❌ 0 alerts (offline + live, 1,582 DNS txns parsed) |
| Custom rules below | ✅ 82 live alerts, all 3 signatures fired |
| V1.9/D28 AI detector | ✅ verdict `attack`, fused score 0.992 |

Reference pcap: `/tmp/opencode/nids-test/phase1_prod.pcap`
(production-shape dnscat2 traffic: `$HOME_NET -> $EXTERNAL_NET:53`).

## Production rules

Scope: real deployment on the sensor (`$HOME_NET -> $EXTERNAL_NET:53`).
SIDs 9000001-9000003 are reserved locally.

```suricata
# T1071.004 / T1048.003 — generic encoded-label DNS tunnel (dnscat2-style)
alert dns $HOME_NET any -> $EXTERNAL_NET 53 (msg:"LOCAL DNS tunnel - long encoded subdomain label (dnscat2-style)"; dns.query; pcre:"/^[a-z0-9]{40,}\./i"; classtype:trojan-activity; sid:9000001; rev:1;)

# DNS tunnel chunking shape: 3+ deep labels, each 15+ chars
alert dns $HOME_NET any -> $EXTERNAL_NET 53 (msg:"LOCAL DNS tunnel - deep subdomain chain (3+ labels, 15+ chars)"; dns.query; pcre:"/^([a-z0-9]{15,}\.){3,}[a-z]/i"; classtype:trojan-activity; sid:9000002; rev:1;)

# Known-bad tunnel domain IOC (example / lab)
alert dns $HOME_NET any -> $EXTERNAL_NET 53 (msg:"LOCAL DNS tunnel domain skynet.test (lab IOC)"; dns.query; content:"skynet.test"; nocase; endswith; classtype:trojan-activity; sid:9000003; rev:1;)
```

## Live-loopback variant (lab only — do NOT deploy)

Direction-agnostic, used for the 127.0.0.1 loopback test only.

```suricata
alert dns any any -> any any (msg:"LOCAL DNS tunnel [LIVE] - long encoded subdomain label (dnscat2-style)"; dns.query; pcre:"/^[a-z0-9]{40,}\./i"; classtype:trojan-activity; sid:9000004; rev:1;)
alert dns any any -> any any (msg:"LOCAL DNS tunnel [LIVE] - deep subdomain chain"; dns.query; pcre:"/^([a-z0-9]{15,}\.){3,}[a-z]/i"; classtype:trojan-activity; sid:9000005; rev:1;)
alert dns any any -> any any (msg:"LOCAL DNS tunnel [LIVE] - domain skynet.test (lab IOC)"; dns.query; content:"skynet.test"; nocase; endswith; classtype:trojan-activity; sid:9000006; rev:1;)
```

## Rule logic

| SID | Matches | Live hits | Purpose |
|---|---|---|---|
| 9000001 | First label >= 40 `[a-z0-9]` chars (dnscat2 encrypted hex payload) | 2 (handshake) | Generic detector — any encoded-label tunnel |
| 9000002 | 3+ label chain, each >= 15 chars (tunnel chunking) | 1 | Backup behavioral shape |
| 9000003 | Any subdomain of a known-bad domain (`endswith`) | 79 | IOC pinning (lab example) |

## Deployment notes

1. **Do not use the systemd `--set rule-files=[...]` override** — the JSON-array
   override failed silently in live mode during testing. Add the rules file via
   `rule-files:` in `/etc/suricata/suricata.yaml` directly.
2. Reload without restart: `sudo suricatasc -c reload-rules`
3. Tune `{40,}` down to `{30,}` for more sensitivity — baseline FP check against
   DKIM/SPF/CDN hosts first.
4. Real dnscat2 uses port 53, so no detection-ports changes are needed in production
   (the lab tunnel used 5553, which required a `detection-ports` override for parsing).
5. MITRE mapping: T1071.004 (DNS Application Layer Protocol),
   T1048.003 (Exfiltration Over Alternative Protocol: DNS).
