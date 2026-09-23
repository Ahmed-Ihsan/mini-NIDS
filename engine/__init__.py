"""V1.9 tree — Ensemble Engine sidecar (ENGINE-V0.1).

Advisory supervised second opinion (knn25_dist / hist_gb / extra_tree,
frozen v27/D34 thresholds) over product runs. OUT-OF-PROCESS by design:
this package never modifies nids/, models/, config/, or any product
run artifact. Spec: docs/superpowers/specs/2026-09-23-ensemble-engine-design.md

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   MazeGame/test 10/v27-fast-classifiers (D33 bakeoff),
#           MazeGame/test 10/v28-live-eval/scripts/fit_top3.py (D34 payload)
# delta:    sidecar adaptation; no research-tree imports at runtime
"""
ENGINE_VERSION = "ENGINE-V0.1"
