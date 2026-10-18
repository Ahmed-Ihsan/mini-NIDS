# nids-observability (NOT PRODUCT)

Lab-local search & visualization for NIDS V1.9 evidence. Read
`NOT_PRODUCT.md` first: this layer is optional operations tooling, not part
of the product, and must never modify the product or its evidence.

## Architecture

```
nids.service (product, UNTOUCHED)
   │ appends evidence
   ▼
product/v1.9/out/live_runs/**/incidents.jsonl
   │  (bind mount, READ-ONLY — the only bridge)
   ▼
fluent-bit 3.2  ── sqlite offset DB ./state (no re-index)
   ▼
OpenSearch 2 (single node)  ──►  OpenSearch Dashboards :5601
```

## One-time host requirement

OpenSearch needs the virtual-memory map limit:

```bash
sudo sysctl -w vm.max_map_count=262144        # runtime
# persist: echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-opensearch.conf
```

If the product tree is not at `../../product/v1.9`, copy `.env.example`
to `.env` and set `NIDS_OUT_DIR` to its absolute path.

## Run

```bash
docker compose up -d
docker compose ps          # wait until opensearch is healthy
docker compose logs -f shipper
```

## First use of Dashboards

1. Open http://127.0.0.1:5601 (loopback only).
2. Stack Management → Index Patterns → create `nids-incidents*`,
   time field: choose none (use `@timestamp` if present, else no filter).
3. Discover: each document is one aggregated incident
   (schema: `PRODUCT_CONTRACTS.md §5` of the product tree).

## Scope decision (per ADR)

- **Streams shipped: incidents + correlation + decisions** (added
  2026-09-22). `decisions.jsonl` is high-volume (~50x incidents); its
  index (`nids-decisions`) has no retention/ILM policy yet — it lives
  with local disk. To add another stream later: add an extra `[INPUT]`
  + `[OUTPUT]` pair in `fluent-bit.conf` with its own `DB`, `Tag` and
  `Index`. New streams start from end-of-file (`Read_from_Head false`) —
  only lines appended after the shipper (re)start are indexed.
- **Rule alerts (added 2026-10-18):** `rule_alerts.jsonl` (`--rules`
  runs) → `nids-rule-alerts`, read from the head (a new stream with no
  history). `rule.id` is a Suricata sid (number) or a Zeek note (string),
  so `build_dashboard.py` maps it `keyword` with an index template. **Run
  `build_dashboard.py` before restarting the shipper** with this stream,
  so the template exists before Fluent Bit creates the index; otherwise
  the first engine decides the type and the other engine's alerts are
  rejected. The **Rules** board (rule incidents + D28 priority) appears
  once a rule incident has been indexed; re-run the script then.
- **No full-history re-index:** `Read_from_Head false` starts from the end
  of each file on first start; afterwards the fluent-bit offset DB
  (sqlite, persisted in `./state`) resumes from the last cursor.
  Restarts never replay.
  (Later, a tiny pointer-sidecar reading `latest.json` could make this
  exact instead of end-of-file — not needed now.)
- **Kafka: deliberately absent.** One producer, one consumer, single host;
  the append-only JSONL is already the durable log.
- **Shipper is Fluent Bit, not Filebeat:** filebeat-oss 7.17 fails against
  OpenSearch (its `/_license` connect probe is rejected with 400).
  Fluent Bit ships an official `opensearch` output plugin.

## ⚠️ Lab-only security posture

OpenSearch security and Dashboards security are **disabled** in this
compose file for local experimentation:

- Never expose ports 9200/5601 beyond loopback (already enforced by
  `127.0.0.1:` bindings — keep them).
- Never point this stack at real/production evidence over a network.
- For real deployment: remove `DISABLE_SECURITY_PLUGIN` /
  `DISABLE_SECURITY_DASHBOARDS_PLUGIN`, configure TLS certificates and
  authentication, and review `OPENSEARCH_JAVA_OPTS` heap sizing (1GB here).

## Guarantees & boundary

| Guarantee | Mechanism |
|---|---|
| Product code/artifacts untouched | This tree lives outside `product/v1.9`; nothing pinned in the manifest |
| Evidence immutable | `/out` mounted `read_only: true`; shipper cannot write |
| NIDS unaware of this layer | No env vars, no config keys, no imports, no network calls from the NIDS |
| NIDS survives stack failure | Shipper/Docker crash ⇒ NIDS keeps appending; shipper resumes from registry |

After any change here, re-prove the boundary (from `product/v1.9`):

```bash
python3 -m nids.cli verify && python3 -m nids.cli doctor && pytest tests/ && git status --porcelain
```

All green, and `git status` empty, means the product is unaffected.
