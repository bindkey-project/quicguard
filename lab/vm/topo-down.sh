#!/usr/bin/env bash
# Destroy the test topology. Safe to run twice.
# Usage: topo-down.sh
set -euo pipefail

dir="$(dirname "$0")"

for vm in client router server; do
    "$dir/down.sh" "$vm"
done