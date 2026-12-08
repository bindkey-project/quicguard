#!/usr/bin/env bash
# Create one test VM: overlay disk and cloud-init files
# Usage: QG_WORK_DIR=<dir> up.sh NAME [NET:HOST]...
set -euo pipefail

POOL=qg-images
BASE=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
DISK_SIZE=10G

# Every virsh call talks to the system libvirt
virsh_sys() {
    virsh -c qemu:///system "$@"
}

name="${1:?usage: up.sh NAME [NET:HOST]...}"
shift

# Per-job work dir, set by the workflow
work="${QG_WORK_DIR:?QG_WORK_DIR is not set}"
vm_dir="$work/$name"
mkdir -p "$vm_dir"

# Overlay disk on top of the base image (copy-on-write)
virsh_sys vol-create-as "$POOL" "qg-$name.qcow2" "$DISK_SIZE" \
    --format qcow2 \
    --backing-vol "$BASE" --backing-vol-format qcow2

# cloud-init: VM identity
cat > "$vm_dir/meta-data" <<EOF
instance-id: qg-$name
local-hostname: qg-$name
EOF

# cloud-init: SSH access with the per-job key
pubkey="$(cat "$work/id_ed25519.pub")"

cat > "$vm_dir/user-data" <<EOF
#cloud-config
ssh_authorized_keys:
    - $pubkey
EOF

# Admin NIC: DHCP on "default", random MAC prefixed 52:54:00:ad
admin_mac="$(printf '52:54:00:ad:%02x:%02x' \
    $((RANDOM % 256)) $((RANDOM % 256)))"
net_args=(--network "network=default,model=virtio,mac=$admin_mac")

cat > "$vm_dir/network-config" <<EOF
version: 2
ethernets:
    admin:
        match:
            macaddress: "$admin_mac"
        dhcp4: true
EOF

# Test NICs: fixed MAC and static IP, one per NET:HOST
# e.g. qg-net-a:10 -> 52:54:00:0a:00:0a, 10.0.1.10/24
router=0
for spec in "$@"; do
    net="${spec%%:*}"
    host="${spec##*:}"
    letter="${net##*-}"
    case "$letter" in
        a) subnet=1 ;;
        b) subnet=2 ;;
        *) echo "unknown test network: $net" >&2; exit 1 ;;
    esac
    if [ "$host" = 1 ]; then
        router=1
    fi
    mac="$(printf '52:54:00:0%s:00:%02x' "$letter" "$host")"
    net_args+=(--network "network=$net,model=virtio,mac=$mac")
    cat >> "$vm_dir/network-config" <<EOF
    $net:
        match:
            macaddress: "$mac"
        addresses: [10.0.$subnet.$host/24]
        mtu: 1500
EOF
    # Non-router hosts (not .1) reach the other test network through the router
    if [ "$host" != 1 ]; then
        other=$((3 - subnet))
        cat >> "$vm_dir/network-config" <<EOF
        routes:
            - to: 10.0.$other.0/24
              via: 10.0.$subnet.1
EOF
    fi
done

# The router (.1) forwards packets between test networks
if [ "$router" = 1 ]; then
    cat >> "$vm_dir/user-data" <<EOF
runcmd:
    - sysctl -w net.ipv4.ip_forward=1
EOF
fi

# cloud-init seed: an ISO labelled "cidata" (NoCloud)
seed="$vm_dir/seed.iso"
xorriso -as mkisofs -quiet -output "$seed" \
    -volid cidata -joliet -rock \
    "$vm_dir/user-data" "$vm_dir/meta-data" \
    "$vm_dir/network-config"

# Upload it into the pool so that QEMU can read it
seed_vol="qg-$name-seed.iso"
virsh_sys vol-create-as "$POOL" "$seed_vol" \
    "$(stat -c %s "$seed")" --format raw
virsh_sys vol-upload "$seed_vol" "$seed" --pool "$POOL"

# Optional: boot our own kernel (QG_KERNEL = path to a bzImage)
# instead of the image's one. No initramfs: root is /dev/vda3
boot_args=()
if [ -n "${QG_KERNEL:-}" ]; then
    kvol="qg-$name-kernel"
    virsh_sys vol-create-as "$POOL" "$kvol" \
        "$(stat -c %s "$QG_KERNEL")" --format raw
    virsh_sys vol-upload "$kvol" "$QG_KERNEL" --pool "$POOL"
    kpath="$(virsh_sys vol-path "$kvol" --pool "$POOL")"
    kargs="root=/dev/vda3 rootflags=subvol=root rw"
    kargs="$kargs console=ttyS0 no_timer_check"
    boot_args=(--boot "kernel=$kpath,kernel_args=\"$kargs\"")
fi

# Define and boot the VM: admin NIC on "default", then test NICs
virt-install --connect qemu:///system \
    --name "qg-$name" \
    --memory 1024 --vcpus 1 \
    --cpu host-passthrough \
    --osinfo linux2024 \
    --import \
    --disk vol="$POOL/qg-$name.qcow2",bus=virtio \
    --disk vol="$POOL/$seed_vol",device=cdrom \
    "${boot_args[@]}" \
    "${net_args[@]}" \
    --graphics none \
    --noautoconsole
