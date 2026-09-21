#!/bin/bash
P=$1
"$(dirname "$(readlink -f "$0")")/normal_traffic.sh" 300 "$P/" "$(dirname "$(readlink -f "$0")")/peers5.txt" normal
