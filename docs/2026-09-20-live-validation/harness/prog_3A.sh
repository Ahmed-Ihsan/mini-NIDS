#!/bin/bash
# Phase 3A program: normal traffic only (5 min, standard cadence).
P=$1
"$(dirname "$(readlink -f "$0")")/normal_traffic.sh" 300 "$P/" \
  "$(dirname "$(readlink -f "$0")")/peers5.txt" normal
