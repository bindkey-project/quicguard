#!/usr/bin/env bash
# Create client -- qg-net-a -- router -- qg-net-b -- server
# Usage: QG_WORK_DIR=<dir> topo-up.sh
set -euo pipefail

dir="$(dirname "$0")"

"$dir/up.sh" client qg-net-a:10
"$dir/up.sh" router qg-net-a:1 qg-net-b:1
"$dir/up.sh" server qg-net-b:10

# The VMs boot in parallel, wait for all of them
for vm in client router server; do
    "$dir/wait-ssh.sh" "$vm"
done
