#!/usr/bin/env bash
# Build the test VM kernel, cached by version + Rust + config.
# Prints the kernel build dir (KDIR) on stdout, logs on stderr.
# Usage: build.sh
set -euo pipefail

KVER=7.3.4
KSHA256=b11b6df8295e8e991ff040b71aaa4994a8b55caa23b6b092907f195b5840fd1f
URL="https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-$KVER.tar.xz"

here="$(cd "$(dirname "$0")" && pwd)"
frag="$here/../../kernel/qg-vm.config"
cache="${QG_KCACHE:-$HOME/kcache}"
export PATH="$HOME/.cargo/bin:$PATH"

# Cache key: everything that changes the kernel we get
key="$( { echo "$KVER"; rustc --version; cat "$frag"; } \
    | sha256sum | cut -c1-12)"
kdir="$cache/$key/linux-$KVER"

if [ -e "$cache/$key/.done" ]; then
    echo "kernel cache hit: $key" >&2
    echo "$kdir"
    exit 0
fi

# Download once, always check the pinned checksum
mkdir -p "$cache/dl"
tarball="$cache/dl/linux-$KVER.tar.xz"
if [ ! -e "$tarball" ]; then
    curl -fsSL -o "$tarball.part" "$URL"
    mv "$tarball.part" "$tarball"
fi
echo "$KSHA256  $tarball" | sha256sum -c - >&2

# No .done: start again from a clean dir
rm -rf "${cache:?}/$key"
mkdir -p "$cache/$key"
tar -xf "$tarball" -C "$cache/$key"
cd "$kdir"

make LLVM=1 rustavailable >&2
make LLVM=1 defconfig kvm_guest.config >&2
scripts/kconfig/merge_config.sh -m .config "$frag" >&2
make LLVM=1 olddefconfig >&2

# Every CONFIG_ line of the fragment must survive olddefconfig
grep '^CONFIG_' "$frag" | while read -r opt; do
    grep -qx "$opt" .config \
        || { echo "option lost: $opt" >&2; exit 1; }
done

make LLVM=1 -j"$(nproc)" >&2

touch "$cache/$key/.done"
echo "kernel built: $key" >&2
echo "$kdir"