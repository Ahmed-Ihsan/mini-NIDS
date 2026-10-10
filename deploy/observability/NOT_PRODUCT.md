# NOT_PRODUCT.md — Status Declaration

> **هذه الطبقة أداة تشغيل/مراقبة اختيارية، وليست جزءًا من منتج NIDS V1.9.**
> (English text below is authoritative for review purposes.)

## Declaration

The contents of this directory (`myProject/ops/observability/`) are
**optional operational/observability tooling**. They are **NOT part of the
NIDS V1.9 product**.

Specifically:

1. **Not subject to the product contracts.** `PRODUCT_CONTRACTS.md`,
   `PRODUCT_MANIFEST.json`, and all release-blocking invariants of
   `product/v1.9` do not apply to, cover, or constrain anything here.
2. **Not shipped with the product.** Nothing here is distributed, packaged,
   or certified as part of a product release.
3. **Out of audit scope.** Release gates (P1–P18), integrity checks
   (`nids.cli verify`), health checks (`nids.cli doctor`), and the test
   suite must not depend on, import, or exercise anything in this tree.
4. **Hard isolation rules — violations are defects of this layer, never of
   the product:**
   - The `out/` tree of the product is mounted **READ-ONLY**. Nothing here
     may write, delete, rotate, truncate, re-permission, or lock product
     evidence files.
   - No change is permitted in `product/v1.9` because of this layer:
     not `nids/`, not `models/`, not `config/`, not the `nids.service`
     unit, not `requirements.txt`.
   - No imports in either direction (`nids` ⇄ this tree). This layer
     contains no Python and needs none.
   - No new environment variables, config keys, or network calls are added
     to the NIDS. If Docker, OpenSearch, or the shipper stops, the NIDS
     must continue operating as if this layer did not exist.
5. **Manifest pinning.** No file here is (or may become) pinned in
   `PRODUCT_MANIFEST.json` runtime sources or immutable artifacts.

## Placement rationale

Docker / SIEM / search-and-visualization are **explicitly out of scope for
V1.9** (README, "Explicitly out of scope"). Keeping this layer outside the
product tree preserves the cleanliness the product contracts require and
avoids ambiguity about support, contracts, shipping, and audit scope.

## Proof that the product is unaffected

Run from `product/v1.9` after any change to this layer:

```bash
python3 -m nids.cli verify      # integrity (P1-P8, P13) — PASS
python3 -m nids.cli doctor      # health — healthy / ready
pytest tests/                   # release gates — all green
git status --porcelain          # product tree untouched
```

All four must stay green. Any red means this layer violated its boundary —
fix this layer; never touch the product.
