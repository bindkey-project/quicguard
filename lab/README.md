# lab

The QuicGuard test lab, managed as code with GitOps.

The lab grows in two stages:

- **v1 (current)**: a single Intel Mac, `qg-lab-1`. It is both the GitHub Actions self-hosted runner and the KVM host that runs the test VMs. Every test runs inside VMs, and the kernel module is never loaded on the host.
- **v2 (later)**: two Macs on a direct link, with a Raspberry Pi as the runner. Only v2 will test the module on bare metal.

## How it works

The `main` branch is the single source of truth. The Mac pulls its own configuration from it. Nobody pushes changes to it by hand.

```
  PR merged into main
          │
          ▼
       GitHub  ◀── git clone/pull ──  qg-gitops.timer (every 15 min, as root)
          │                                 │
          │                          ansible-pull → lab/ansible/site.yml
          │                                 │
          │                                 ▼
          └── jobs (runs-on: qg-lab) ──▶  qg-runner.service (user gh-runner)
                                           └─ builds, starts VMs, runs tests
```

- The Mac always opens the connections to GitHub. No inbound port is needed and no secret is stored in GitHub.
- Any manual change on the Mac to a file that a role manages is overwritten on the next run.

## Layout

```
lab/
├── ansible/
│   ├── ansible.cfg
│   ├── inventory.yml        # hosts (addresses live in host_vars/, ignored by Git)
│   ├── site.yml             # the single playbook: applies every role to group "lab"
│   └── roles/
│       ├── base/            # dnf kernel exclusion, kernel.panic=10, SSH key-only, no dnf-makecache
│       ├── libvirt/         # virtualization packages, modular libvirt daemons, test networks
│       ├── vm_image/        # xorriso, qg-images pool, pinned Fedora Cloud base image
│       ├── gitops/          # ansible-pull service + timer
│       ├── runner/          # gh-runner user, GitHub Actions runner, systemd unit, CI lock
│       └── kbuild/          # kernel build toolchain (LLVM, bindgen) and Rust for gh-runner
├── kernel/
│   └── build.sh             # builds the test VM kernel, cached (see "Kernel module CI")
└── vm/                      # test VM scripts, run by CI jobs (see "Test VMs")
    ├── up.sh
    ├── down.sh
    ├── ssh.sh
    ├── wait-ssh.sh
    ├── topo-up.sh
    └── topo-down.sh
```

### Roles

| Role | What it manages |
|---|---|
| `base` | `excludepkgs=kernel kernel-core kernel-modules*` in `dnf.conf` (the host kernel never changes, but `kernel-headers` and `kernel-srpm-macros` still update); `kernel.panic=10` (reboot 10 s after a panic); SSH password authentication disabled; `dnf-makecache.timer` disabled |
| `libvirt` | The `@virtualization` group and `python3-lxml`. It switches from the monolithic `libvirtd` to the modular daemons (`virtqemud`, `virtnetworkd`, `virtstoraged`) and defines the isolated test networks |
| `vm_image` | `xorriso`, the `qg-images` libvirt pool (`/var/lib/libvirt/images/qg`) and the pinned Fedora Cloud base image, checked by SHA-256 |
| `gitops` | `git`, `ansible`, `qg-gitops.service` (runs `ansible-pull` on `main`) and `qg-gitops.timer` (every 15 min) |
| `runner` | The `gh-runner` system user (groups `libvirt` and `kvm`, no sudo). It installs a pinned runner version with a checksum, registers it once, and manages `qg-runner.service` and the `/run/qg-lab` lock directory |
| `kbuild` | The toolchain to build a Rust for Linux kernel (`clang`, `lld`, `llvm`, `bindgen-cli`, `dwarves`…). It installs Rust `kbuild_rust_version` with `rust-src` for `gh-runner` through `rustup-init` |

### Test networks

| libvirt network | Bridge | Use |
|---|---|---|
| `default` | `virbr0` | NAT to the Internet, for VM administration |
| `qg-net-a` | `qg-br-a` | Isolated: client ↔ router |
| `qg-net-b` | `qg-br-b` | Isolated: router ↔ server |

The isolated networks have no `<forward>` and no `<ip>`. They have no route outside, and the host has no address on them. Their MTU is 9000, so each VM can test with 1500 or 9000.

## Test VMs

Test VMs are short-lived: a CI job creates them, uses them and destroys them. Ansible only manages what is permanent (the pool and the base image), and the scripts in `lab/vm/` manage the VMs.

### Topology

```
         qg-net-a (10.0.1.0/24)          qg-net-b (10.0.2.0/24)
client ───────────────────────── router ───────────────────────── server
10.0.1.10                10.0.1.1    10.0.2.1                10.0.2.10

Each VM also has an admin NIC on "default" (DHCP), used for SSH.
```

`topo-up.sh` creates it, and `topo-down.sh` destroys it:

```bash
up.sh client qg-net-a:10
up.sh router qg-net-a:1 qg-net-b:1
up.sh server qg-net-b:10
```

The three VMs boot in parallel. The script then waits until each one answers over SSH.

### Scripts

| Script | What it does |
|---|---|
| `up.sh NAME [NET:HOST]...` | Creates a copy-on-write overlay `qg-NAME.qcow2` on the base image and writes the cloud-init `meta-data`, `user-data` and `network-config`. It uploads the seed ISO (`cidata` label) into the pool and boots `qg-NAME` with `virt-install --import`: one admin NIC, plus one test NIC per `NET:HOST` |
| `down.sh NAME` | Powers off and undefines `qg-NAME`, then deletes its volumes (overlay, seed, kernel). It never touches the base image and is safe to run twice |
| `ssh.sh NAME CMD...` | Finds the VM's IP on `default` (`virsh domifaddr`) and runs a command as user `fedora` |
| `wait-ssh.sh NAME` | Retries `ssh.sh` for about 3 minutes until the VM answers |
| `topo-up.sh` / `topo-down.sh` | Create or destroy the client, router and server topology. `topo-down.sh` is safe to run twice |

If `QG_KERNEL` holds the path of a `bzImage`, `up.sh` boots the VM on that kernel instead of Fedora's (see "Kernel module CI"). Otherwise nothing changes.

### Addressing conventions

Inside a VM, NIC names (`enp1s0`, `enp2s0`…) depend on PCI order. The test NICs are therefore identified by a fixed MAC, and cloud-init `network-config` (v2) matches each NIC by its MAC.

| NIC | MAC | IP |
|---|---|---|
| Admin, on `default` | `52:54:00:ad:xx:xx` (random) | DHCP |
| `qg-net-a:HOST` | `52:54:00:0a:00:HH` (`HH` = `HOST` in hex) | `10.0.1.HOST/24` |
| `qg-net-b:HOST` | `52:54:00:0b:00:HH` | `10.0.2.HOST/24` |

- **The router is always host `.1`.** Every other host gets a route to the other test network through `.1`. A VM with a `.1` NIC gets `net.ipv4.ip_forward=1` (cloud-init `runcmd`).
- Test NICs use MTU 1500 by default. The bridges allow 9000, so jumbo frames can be enabled for benchmarks.
- MACs are quoted in the generated YAML, because an unquoted value such as `52:54:00:00:00:01` can be parsed as a base-60 number.

- VMs get 1 vCPU and 1 GiB, and `--cpu host-passthrough`, so that the guest sees AES-NI. This matters for the benchmarks.
- Every script needs `QG_WORK_DIR`, a per-job directory that holds a throwaway SSH key (`id_ed25519`) and the cloud-init files. No key is stored in Git or in GitHub.
- All disks go through the libvirt pool (`vol-create-as`, `vol-upload`). The files are owned by root with the `virt_image_t` SELinux label, and `gh-runner` never needs write access to the directory.
- The base image name appears in both `roles/vm_image/defaults/main.yml` and `vm/up.sh`. Change both together.

## Local dev lab: network namespaces (`netns.sh`)

For day-to-day development of `qg-userland-v0`, two network namespaces linked by a veth pair
replace the two VMs: lighter, and each side gets its own routes for its TUN interface.

```
[ qg-client ]                                [ qg-server ]
 veth-cli 10.99.0.1/24  <==== veth ====>  veth-srv 10.99.0.2/24
```

`10.99.0.0/24` is the underlay (carries QUIC/UDP). The tunnel (overlay) uses `10.0.0.0/24`.

```bash
sudo ./lab/netns.sh up       # create (or recreate) the lab
sudo ./lab/netns.sh status   # show addresses and routes
sudo ./lab/netns.sh down     # remove everything

# run any command inside a namespace
sudo ip netns exec qg-client ping -c 3 10.99.0.2
sudo ip netns exec qg-server ./target/debug/qg-userland-v0 server --listen 10.99.0.2:4433 ...
```

Build with `cargo build` as a normal user, run the binary with `sudo` (never `sudo cargo`).
Namespaces do not survive a reboot.

## Changing the lab

1. Change a role on a branch.
2. Test it from your machine before merging (see below).
3. Merge into `main`. The Mac applies the change within 15 minutes.

A broken role on `main` breaks the lab, so always test before merging.

### Running the playbook from your machine

Requirements: Ansible (`sudo dnf install ansible`) and SSH key access to the host.

The host address is kept out of Git. Create `lab/ansible/host_vars/qg-lab-1.yml`:

```yaml
ansible_host: <ip of the Mac>
```

Then, from `lab/ansible/`:

```bash
ansible lab -m ping                          # connectivity check
ansible-playbook site.yml --check --diff -K  # dry run
ansible-playbook site.yml --diff -K          # apply
```

A second run must report `changed=0`, which shows that the roles are idempotent.

### Operating GitOps on the Mac

```bash
systemctl list-timers qg-gitops.timer          # last and next run
sudo systemctl start qg-gitops.service         # reconcile now
journalctl -u qg-gitops.service -n 50          # output of the last run (look for PLAY RECAP)
```

## CI runner

- Labels: `self-hosted`, `Linux`, `X64`, `qg-lab`. Workflows target it with `runs-on: [self-hosted, qg-lab]`.
- One runner means one job at a time. Other jobs wait in the queue.
- `.github/workflows/lab-smoke.yml` checks the whole chain: runner identity, libvirt access and the lock.
- `.github/workflows/lab-vm.yml` brings up the topology, checks that the client sees AES-NI, then pings the server from the client. Because the router is the only path, a successful ping proves forwarding. `tracepath` shows the hop through `10.0.1.1`. The job runs `topo-down.sh` before and after (`if: always()`), so leftovers from a crashed job are cleaned up. It takes about 40 s.
- `.github/workflows/kmod.yml` builds the kernel and the module, boots the topology on that kernel, then loads and unloads the module in every VM (see below). It takes about 1 min 20 s when the kernel is cached.

### The CI lock

Running `ansible-pull` during a job would skew benchmarks and could restart the runner. A job that needs a quiet machine takes the lock:

```yaml
- name: Take lab lock
  run: touch /run/qg-lab/busy
# ...
- name: Release lab lock
  if: always()
  run: rm -f /run/qg-lab/busy
```

While `/run/qg-lab/busy` exists, `qg-gitops.service` skips its run (`ExecCondition`). `/run` is cleared at boot, so a crash cannot leave the lock behind.

### Security (public repository)

A self-hosted runner executes workflow code on our hardware, and anyone can fork a public repository.

- In *Settings > Actions > General*, require approval for all external contributors.
- Never trigger self-hosted jobs on `pull_request` from forks. Use `push` and `workflow_dispatch` only.
- The runner runs as `gh-runner`: no sudo and no `wheel`, only the `libvirt` and `kvm` groups. Its unit sets `NoNewPrivileges`, `ProtectSystem=full` and `PrivateTmp`.
- Workflows set `permissions: contents: read`.
- Never commit secrets (runner token, private keys) or host addresses.

## Kernel module CI

The module is written in Rust for Linux, so Fedora's kernel cannot load it. The test VMs boot **our own kernel** (Linux 7.3.4 with `CONFIG_RUST`) on the usual Fedora Cloud disk, so cloud-init, SSH and the test networks stay the same.

```
push (kernel/**, lab/kernel/**, lab/vm/**)
  → lab/kernel/build.sh     kernel 7.3.4, cached: ~11 min once, then ~1 s
  → make -C kernel          quicguard.ko for that kernel (vermagic 7.3.4)
  → topo-up.sh              3 VMs booted on our bzImage (QG_KERNEL)
  → uname -r = 7.3.4        in every VM, or the job fails
  → copy .ko, insmod, check qg0, rmmod, dmesg
  → topo-down.sh            always
```

### Kernel build and cache

- `kernel/qg-vm.config` is a config fragment (Rust, no debug info, btrfs, ISO9660, netem). `build.sh` applies it on top of `make defconfig kvm_guest.config`, then fails if `olddefconfig` dropped any `CONFIG_` line of the fragment (a typo or a missing dependency).
- The kernel tarball is pinned by SHA-256 and downloaded once into `~gh-runner/kcache/dl/`.
- Each build lives in `~gh-runner/kcache/<key>/`. The key is a hash of the kernel version, `rustc --version` and the fragment, so changing any of them triggers a rebuild. A `.done` marker is written only after a successful build, and a crashed build is wiped and started again.
- `build.sh` prints the kernel build dir on stdout and its logs on stderr. The workflow stores that dir in `QG_KDIR`, and the module Makefile uses it as `KDIR`.
- The Rust version (`kbuild_rust_version`) must match the one used for the kernel. Old cache entries are not cleaned automatically yet.

### Booting the VMs on our kernel

- `up.sh` uploads the `bzImage` into the pool (`qg-NAME-kernel`), because QEMU cannot read the runner's home. It then boots with `virt-install --boot kernel=…,kernel_args=…`.
- There is no initramfs, so the kernel arguments name the root partition directly: `root=/dev/vda3 rootflags=subvol=root rw console=ttyS0 no_timer_check`. Everything needed to boot (virtio, btrfs, ISO9660, AHCI, serial console) is built in (`=y`).
- Booting takes about 60 s, against about 30 s with Fedora's kernel.

### Loading the module

- The `.ko` is copied over SSH (`ssh.sh vm 'cat > /tmp/quicguard.ko' < kernel/quicguard.ko`), then loaded with `sudo insmod`.
- The job checks that `qg0` exists, unloads the module, and always prints `dmesg | grep quicguard` before the VMs are destroyed, even after a failure.
- `loading out-of-tree module taints kernel` in `dmesg` is expected.

## Setting up a new host from scratch

1. Install Fedora Server, enable SSH with a key, and create an admin user.
2. Add the host to `inventory.yml` and its address to `host_vars/<name>.yml`.
3. In GitHub, go to *Settings > Actions > Runners > New self-hosted runner* and copy only the token.
4. Bootstrap from your machine:
   ```bash
   read -rs RUNNER_TOKEN
   ansible-playbook site.yml --diff -K -e runner_token="$RUNNER_TOKEN"
   ```
   The token is only used when the runner is not registered yet. It is hidden with `no_log`, and `ansible-pull` never needs it.
5. Check that `systemctl status qg-runner` shows `Listening for Jobs` and that the runner is **Idle** in GitHub.

From then on, the host manages itself from `main`.

## Known pitfalls

| Symptom | Cause | Fix in the repo |
|---|---|---|
| `ansible-pull`: *Unable to advance to origin/main because local commits will be lost* | Shallow clone (`depth=1`) plus merge commits on `main` | `--clean` in `qg-gitops.service` |
| Runner: *No usable version of libssl was found* | Fedora 45 ships OpenSSL 4, but the runner's .NET needs `libssl.so.3` | `openssl3-libs` in the runner dependencies |
| `qg-runner.service`: `203/EXEC`, *Permission denied* | `bin/runsvc.sh` is not executable, and SELinux blocks systemd from executing files in `/var/lib` | `ExecStart=/usr/bin/bash …/bin/runsvc.sh` |
| `--check` fails on a `dnf` task | `python3-libdnf5` is missing until the first real run | Run once without `--check` |
| *Module invocation had junk after the JSON data* | Shows up only with `sudo` over SSH | Harmless, ignore it |
| `dnf`: *Depsolve Error*, `kernel-headers … filtered out by exclude filtering` | `excludepkgs=kernel*` also matched `kernel-headers` (needed by `glibc-devel`, so by `clang`) and `kernel-srpm-macros` (needed by `perl`) | Exclude only `kernel kernel-core kernel-modules*` |

## Next steps

- Kernel module functional tests: bring `qg0` up, then traffic from client to server through the tunnel.
- Network scenarios on the router: `tc netem` (loss, latency), reduced MTU, UDP blocking.
- Benchmarks against WireGuard (MTU 1500 and 9000, vCPU allocation and pinning).
