# Kernel data path (v1): design and work split

This document is the reference for building the QuicGuard v1 kernel data path.
It defines how the work is split between two people, the contract between the two halves,
and the rules each half must follow.

> **For AI assistants:** read this whole file before writing code in `kernel/`, `crates/qg-engine`
> or `crates/qg-wire`. The rules in [Side B rules](#4-side-b-rules-qg-engine) and
> [Side A rules](#6-side-a-rules-kernel) are hard constraints, not style preferences:
> code that breaks them will not build or will crash the kernel.

## 1. Big picture

The data path is the per-packet work of the VPN. It runs entirely in the kernel:

```
 send:     app → IP stack → qg0 → [engine: encapsulate] → kernel UDP socket → network
 receive:  network → kernel UDP socket → [engine: decapsulate] → qg0 → IP stack → app
```

The handshake, HTTP/3 and the `CONNECT-IP` request stay in a userspace daemon (`qg-daemon`),
which installs the 1-RTT keys in the kernel over netlink (see the README, "Userspace and kernel split").

The kernel module is built from two halves that never touch the same files:

| | **Side A: kernel plumbing** | **Side B: QUIC packet engine** |
|---|---|---|
| Directory | `kernel/` | `crates/qg-engine`, `crates/qg-wire` |
| Job | Talk to the kernel: network interface, UDP socket, crypto API, netlink, locks, timers | Turn IP packets into QUIC 1-RTT packets and back: pure byte manipulation |
| Language | Rust (`qg_main.rs`) + a thin C layer (`qg_glue.c/.h`) | Rust `#![no_std]`, no dependencies |
| Tested with | A VM (`vng` locally, or the lab VMs in CI) | `cargo test` on any machine |
| Knows about QUIC? | **No**: it passes buffers to the engine | Yes |
| Knows about the kernel? | Yes | **No**: it never calls a kernel function |

That separation is the whole point. Side A never parses a QUIC byte, and side B never includes
a kernel header. They only meet through the API described in [section 3](#3-the-contract-engine-api).

## 2. Why a C layer (side A)

The Rust bindings of Linux 7.3.4 do not expose the functions the data path needs:
`alloc_netdev`/`register_netdev`, kernel UDP sockets (`udp_sock_create`, `setup_udp_tunnel_sock`)
and the AEAD crypto API (`crypto_alloc_aead`) are missing, and the generic netlink abstraction only supports multicast.

We do **not** patch the kernel to add these bindings, because the module must build against a stock 7.3.4 tree.
Instead, `kernel/qg_glue.c` wraps the few C functions we need, and `kernel/qg_main.rs` calls them
through an `unsafe extern "C"` block. The C layer stays as thin as possible: it only wraps kernel calls,
and all logic stays in Rust.

Current state (A2 done): the module creates `qg0`, opens a kernel UDP socket on port 443, and carries
IPv4 packets between two peers in plain UDP (no encryption yet). A real `ping` goes through the tunnel
in CI. See [section 8](#8-side-a-status-and-implementation-notes) for the details.

## 3. The contract (engine API)

The contract is the **public API of `qg-engine`**. Both sides write it together, signatures first,
before implementing anything. After that, it only changes through a dedicated pull request
reviewed by both sides (see [section 7](#7-milestone-and-collaboration)).

The sketch below is the starting point, and names may still change in that first session.

### 3.1 Crypto goes through traits

The engine needs AES-128-GCM (packet protection) and AES-ECB on one block (header protection),
but it cannot implement them: in the kernel they come from the crypto API (with AES-NI),
and in tests they come from a userland crate. So the engine only defines traits:

```rust
/// AEAD packet protection (RFC 9001 §5.3). AES-128-GCM for QuicGuard.
/// Implemented by side A with the kernel crypto API, and by tests with a userland crate.
pub trait PacketKey {
    /// Encrypts in place. `packet` is `header || plaintext || TAG_LEN bytes of room`;
    /// the header is the associated data, and the tag is written into the room at the end.
    fn seal(&self, nonce: &[u8; 12], packet: &mut [u8], header_len: usize) -> Result<(), CryptoError>;

    /// Decrypts in place. `packet` is `header || ciphertext || tag`.
    /// Returns the plaintext length on success; fails if the tag does not match.
    fn open(&self, nonce: &[u8; 12], packet: &mut [u8], header_len: usize) -> Result<usize, CryptoError>;
}

/// Header protection (RFC 9001 §5.4): returns the 5-byte mask computed from a 16-byte sample.
pub trait HeaderKey {
    fn mask(&self, sample: &[u8; 16]) -> Result<[u8; 5], CryptoError>;
}

pub const TAG_LEN: usize = 16;
```

Why `header || payload || tag` in **one contiguous buffer**: the kernel AEAD API works on
scatterlists, and one contiguous buffer is one scatterlist entry, which maps directly onto the
linear data of a socket buffer. The engine computes the nonce (IV XOR packet number), and the trait
implementation only runs the cipher.

### 3.2 Connection state is split into TX and RX

```rust
/// Everything the send path touches for each packet.
pub struct TxState { /* peer connection ID, next packet number, IV, key phase, quarter stream ID… */ }

/// Everything the receive path touches for each packet.
pub struct RxState { /* our connection ID, largest received PN, replay window, IV, key phase… */ }
```

The engine is **not thread-safe on purpose**: every function takes `&mut TxState` or `&mut RxState`,
and side A provides the locking. Sending and receiving run on different CPUs at the same time,
so having two separate structs lets side A use two separate locks.

### 3.3 Per-packet functions

```rust
/// Send path: wraps one IP packet into a protected QUIC 1-RTT packet.
/// Writes the UDP payload into `out` and returns its length.
pub fn encapsulate(
    tx: &mut TxState,
    ip_packet: &[u8],
    out: &mut [u8],
    key: &impl PacketKey,
    hp: &impl HeaderKey,
) -> Result<usize, Error>;

/// Receive path: unprotects one UDP payload in place and says what to do with it.
pub fn decapsulate<'a>(
    rx: &mut RxState,
    udp_payload: &'a mut [u8],
    key: &impl PacketKey,
    hp: &impl HeaderKey,
) -> Result<Event<'a>, Error>;

pub enum Event<'a> {
    /// An IP packet to inject into qg0.
    IpPacket(&'a [u8]),
    /// Frames the kernel does not handle (STREAM, NEW_CONNECTION_ID, CONNECTION_CLOSE…):
    /// to forward to the daemon over netlink.
    ToDaemon(&'a [u8]),
    /// Nothing to do (PADDING/PING only, or an ACK already processed).
    Nothing,
}

/// Errors carry no data and never allocate.
pub enum Error { BufferTooSmall, Malformed, UnknownConnectionId, Replayed, Crypto, /* … */ }
```

`encapsulate` copies the IP packet into `out`. That copy is fine for v1. A zero-copy variant
(encrypting in place inside the socket buffer, using its headroom) is a later performance step.

### 3.4 What one packet looks like

The engine produces and parses exactly this (RFC 9000 §17.3.1, RFC 9221, RFC 9297 §2.1, RFC 9484 §6):

```
QUIC short header (protected):
  first byte   0b0 1 S RR K PP   form=0, fixed=1, spin, reserved, key phase, PN length - 1
  DCID         connection ID of the receiver (length fixed per connection, not encoded)
  PN           packet number, 1 to 4 bytes (truncated, RFC 9000 §17.1)
encrypted payload (frames):
  DATAGRAM frame   type 0x30 (no length: runs to the end of the packet)
    HTTP/3 datagram    Quarter Stream ID (varint) | Context ID = 0 (varint)
    IP packet          the inner packet, unchanged
  [optional] ACK frame (type 0x02), PADDING (0x00), PING (0x01)
AEAD tag       16 bytes
```

## 4. Side B rules (`qg-engine`)

Side B code is compiled twice: by Cargo for the tests, **and inside the kernel module by Kbuild**.
The second build is the strict one. Every rule below comes from it.

### Hard constraints

1. **`#![no_std]` and no `alloc`.** There is no heap: every buffer comes from the caller as a slice,
   and every state struct has a fixed size (for example `[u8; 20]` + a length for a connection ID).
2. **No dependencies** in `[dependencies]`, not even `qg-wire`. Kbuild does not run Cargo, so a dependency
   cannot exist in the kernel. Test-only crates in `[dev-dependencies]` are fine.
3. **No panics, ever.** In the kernel, a panic is a crash of the whole machine. Concretely:
   - no `unwrap()`, `expect()`, `panic!`, `unreachable!`, `todo!` outside tests;
   - no `slice[i]` or `slice[a..b]` on data that comes from the network: use `get()`, `split_at_checked()`
     or check the length before, and return `Error::Malformed`;
   - no plain `+ - *` that can overflow: the kernel is built with overflow checks, so an overflow panics.
     Use `checked_*`, `wrapping_*` or `saturating_*`, depending on the meaning.
4. **No floating point.** The kernel does not allow it.
5. **Small stack.** The kernel stack is 16 KB in total, and it is shared with the network stack below us.
   No local arrays over ~256 bytes, and no recursion.
6. **No time, no randomness, no I/O inside the engine.** If something needs the time (ACK delay)
   or random bytes, the caller passes them as parameters.
7. **Use relative paths inside the crate** (`super::varint`, not `crate::varint`).
   Inside the kernel module, `crate` means the module itself, not the engine (see [section 5](#5-how-the-engine-gets-into-the-module)).
8. **`unsafe` is not allowed** in the engine. If something seems to need it, ask side A.
9. **Every `pub` item has a `///` doc comment**: modules, types, enum variants, fields, functions and trait methods.
   The kernel builds Rust with `-Wmissing_docs` and `-Wunreachable_pub`, and `CONFIG_WERROR` turns them into errors.
   To catch this with Cargo too, the root `Cargo.toml` enables both lints:

   ```toml
   [workspace.lints.rust]
   missing_docs = "warn"
   unreachable_pub = "warn"
   ```

### Testing

- Unit tests live next to the code in `#[cfg(test)] mod tests`, and may use `std` (`extern crate std;`).
- The crypto traits are implemented in the tests with RustCrypto crates (`aes-gcm`, `aes`)
  added as **`[dev-dependencies]` only**.
- Use the official vectors:

| What | Source |
|---|---|
| Varints | RFC 9000 Appendix A.1: `0xc2197c5eff14e88c` = 151288809941952652, `0x9d7f3e7d` = 494878333, `0x7bbd` = 15293, `0x25` = 37 |
| Packet number decoding | RFC 9000 Appendix A.3: largest `0xa82f30ea`, truncated `0x9b32` on 16 bits → `0xa82f9b32` |
| AES-128-GCM protection + AES header protection | RFC 9001 Appendix A.2 (client Initial). It is a long-header packet, but it uses exactly the same AEAD, nonce and header protection steps as 1-RTT |
| Short header end to end | RFC 9001 Appendix A.5 (uses ChaCha20-Poly1305: implement the traits with `chacha20poly1305` in tests to check parsing, PN and header protection logic) |

- Check that the crate really builds without `std` (a test build always links `std`, so `cargo test` alone does not prove it):

```bash
rustup target add x86_64-unknown-none
cargo build -p qg-engine --target x86_64-unknown-none
```

- `cargo clippy -p qg-engine` and `cargo fmt --check` must be clean.
- Check rule 3 in the real kernel build: the compiler sometimes keeps a panic path that the source
  does not show (for example `copy_from_slice` when it cannot prove both lengths are equal).
  In the module build, such a path shows up as an `objtool` warning ("falls through to next function"),
  and in the object file as a call to a `*panic*` or `*_fail` function:

  ```bash
  make -C kernel clean && make -C kernel
  objdump -dr kernel/quicguard.o | grep -E 'panic|fail'    # only __stack_chk_fail is expected
  ```

  This is how issue #31 (`varint::encode`) was found and checked.

### Scope, in order

| Step | Content | Reference |
|---|---|---|
| B1 | Varint encode/decode; short header build/parse (without protection) | RFC 9000 §16, §17.3.1 |
| B2 | Packet number encode/decode; nonce; header protection apply/remove | RFC 9000 §17.1 + Appendix A; RFC 9001 §5.3, §5.4 |
| B3 | `encapsulate`/`decapsulate` with the DATAGRAM frame and the HTTP/3 datagram prefix | RFC 9221, RFC 9297 §2.1, RFC 9484 §6 |
| B4 | Replay window (sliding bitmap) and ACK frame generation | RFC 9000 §13.2, §19.3; RFC 6479 |

Out of scope for now: loss detection and congestion control (RFC 9002), key update,
connection migration. They come after the first end-to-end ping.

## 5. How the engine gets into the module

Kbuild compiles the module as one Rust crate and cannot use Cargo, so the engine sources are pulled in
with `#[path]` in `kernel/qg_main.rs`:

```rust
/// QUIC packet engine, compiled from crates/qg-engine (see docs/kernel.md §5).
#[path = "../crates/qg-engine/src"]
pub mod engine {
    pub mod crypto;
    pub mod error;
    pub mod header;
    pub mod pn;
    pub mod protect;
    pub mod varint;
    // one `pub mod` line per file of the engine
}
```

- `#[path]` on an inline `mod { }` sets the **directory** where `rustc` looks for the submodules,
  relative to `qg_main.rs`. `pub mod crypto;` therefore reads `crates/qg-engine/src/crypto.rs`.
- The engine's `lib.rs` is **not** used by the module: its `#![no_std]` is a crate-level attribute,
  which is not allowed in a submodule (the module is already `no_std`). So `lib.rs` must stay limited to
  `#![no_std]` plus `pub mod` lines, and **every new engine file needs a matching line here**.
- `engine` is `pub`: otherwise every engine item the module does not use yet triggers a `dead_code`
  warning, which is an error in the kernel build. It also needs its own doc comment (`missing_docs`).

That is why the engine must have no dependencies, must use `super::` paths, and must document
every `pub` item.

**Status: validated in step A1.** `crypto.rs` compiles inside the module, and the only errors were missing
doc comments in the engine (now rule 9 of [section 4](#4-side-b-rules-qg-engine)).
Since then, every B1 and B2 file (`error`, `header`, `pn`, `protect`, `varint`) is built into the module
by the `kmod` CI job, so a side B change that breaks the kernel build is caught on every push to `kernel/`.
The engine is compiled in but not called yet: that is step A4.

## 6. Side A rules (`kernel/`)

- **Never load the module on a host machine.** Use `vng` locally (see `kernel/README.md`), or the lab VMs.
- **Every C function exposed to Rust**: has a `qg_` prefix, is declared in `qg_glue.h`, is declared again
  identically in the `extern "C"` block of `qg_main.rs`, returns `0` or a negative errno
  (converted with `to_result`), and only passes opaque pointers.
- **Everything else in C is `static`.** The C layer wraps kernel calls; it makes no protocol decisions.
- **Every `unsafe` block has a `// SAFETY:` comment** explaining why the call is sound.
- **Context matters.** The UDP receive callback and `ndo_start_xmit` run in softirq context:
  no sleeping, no `GFP_KERNEL` (use `GFP_ATOMIC`), no mutex (use a spinlock).
- **Crypto**: request synchronous implementations (`gcm(aes)` with the async flag masked out),
  so that `seal`/`open` return only once the work is done. Async crypto is a later optimisation.
- `checkpatch.pl` is clean on the C files, and `rustfmt` on the Rust files. C is indented with tabs.

### Scope, in order

| Step | Content | Status |
|---|---|---|
| A1 | Build a skeleton `qg-engine` inside the module (validates [section 5](#5-how-the-engine-gets-into-the-module)) | ✅ Done |
| A2 | Kernel UDP socket on port 443 (`udp_sock_create` + `setup_udp_tunnel_sock` with an `encap_rcv` callback, as WireGuard does), plumbed to `qg0` with plain UDP, no encryption | ✅ Done, ping through the tunnel in CI |
| A3 | `PacketKey` and `HeaderKey` implemented with the kernel crypto API, tested in the VM against the RFC 9001 A.2 vectors | Next |
| A4 | **Integration** with B3: `qg0 → encapsulate → UDP` and back | Waits for A3 + B3 |

## 7. Milestone and collaboration

**Milestone after A4 + B3:** an encrypted ping between two lab VMs through `qg0`,
with hard-coded keys and connection IDs (module parameters). Netlink and the daemon come next.

Collaboration rules:

1. **Directory ownership**: side A changes `kernel/`, side B changes `crates/qg-engine` and `crates/qg-wire`.
   Changing the other side's files goes through its owner.
2. **The contract** (public items of `qg-engine`: traits, state structs, `encapsulate`, `decapsulate`, `Event`, `Error`)
   changes only in a dedicated pull request, approved by both sides.
3. **One branch per feature and short pull requests**: `feat/kmod-udp-socket`, `feat/engine-short-header`…
4. **The engine never waits for the kernel:** side B can finish B1–B4 with `cargo test` only.
   Side A can work against an engine stub until B3 is ready.

## 8. Side A: status and implementation notes

Status after A2: an **unencrypted IP-over-UDP tunnel**. Two lab VMs ping each other through `qg0`,
across the router VM, and the whole test runs in CI. The QUIC engine is compiled into the module
but not called yet.

### 8.1 Files

| File | Content |
|---|---|
| `kernel/Kbuild` | `obj-m := quicguard.o`, `quicguard-y := qg_main.o qg_glue.o`: one module built from one Rust and one C object |
| `kernel/qg_main.rs` | Module entry: parameters, RAII types `NetDev` and `UdpSocket`, `init`/`drop`, and the engine pulled in with `#[path]` |
| `kernel/qg_glue.h` | The contract between Rust and C: the only C functions Rust may call |
| `kernel/qg_glue.c` | The C layer: `qg0` (setup, `ndo_start_xmit`), the kernel UDP socket and its receive callback |
| `kernel/qg-vm.config` | Kernel config fragment for the CI VMs (adds `CONFIG_WIREGUARD=y`, see [8.6](#86-pitfalls-met-so-far)) |
| `.github/workflows/kmod.yml` | CI: build the kernel (cached) and the module, boot 3 VMs, load, ping, unload, check the kernel log |
| `tests/kmod/inner_ping.py` | Sends one hand-made ICMP echo inside UDP: tests the receive path alone, without the send path |

C functions exposed to Rust (`qg_glue.h`):

| Function | Role |
|---|---|
| `qg_netdev_create(peer_ip, peer_port, &dev)` | Allocates and registers `qg0` with room for `struct qg_priv`, stores the peer |
| `qg_netdev_destroy(dev)` | `unregister_netdev` + `free_netdev` |
| `qg_udp_create(port, dev, &sock)` | Kernel UDP socket on `port`, receive callback `qg_udp_rcv`, `qg0` attached in `sk_user_data`, socket published in `qg_priv` |
| `qg_udp_destroy(sock)` | Unpublishes the socket, waits for running senders (`synchronize_net`), releases it |

Module parameters (temporary, until the daemon configures the peer over netlink): `peer_ip` as a hex
integer (`0x0a00020a` = 10.0.2.10, `0` = no peer) and `peer_port` (default 443). Rust-for-Linux 7.3.4
module parameters only support integers and booleans, not strings.

### 8.2 Lifetimes and ordering

`QuicGuard` owns two RAII values, each with its own `Drop`:

```
insmod: NetDev::new()  →  UdpSocket::new(&netdev)       (qg0 first: the socket points to it)
rmmod:  drop _udp      →  drop _netdev                   (fields drop in declaration order)
```

- The socket keeps a **raw pointer to `qg0`** (`sk_user_data`), so `qg0` must exist before the socket
  and outlive it. The field order in `struct QuicGuard` guarantees it.
- If `UdpSocket::new` fails (port already in use…), the `?` returns from `init` and Rust drops the
  `NetDev` that was already created: no leak, no manual cleanup path.
- `bindings::socket` is not FFI-safe for Rust (it contains a `lockdep_map`), so Rust holds the socket as
  an opaque `*mut c_void`. Rust never dereferences it; it only hands it back to C.

### 8.3 Receive path

`qg_udp_rcv(sk, skb)` is the `encap_rcv` callback. The kernel calls it in softirq context for every
datagram on port 443, after checking the UDP checksum, with `skb->data` on the UDP header:

1. `rcu_dereference_sk_user_data(sk)` gives `qg0`.
2. `pskb_pull` strips the 8-byte UDP header.
3. `skb_reset_network_header` + `pskb_network_may_pull(sizeof(struct iphdr))` + `version == 4`:
   never read a header from the network before checking that it is there.
4. `skb_scrub_packet` forgets the outer packet (route, conntrack, mark), then `skb->dev = qg0`,
   `protocol = ETH_P_IP`, `pkt_type = PACKET_HOST`, `ip_summed = CHECKSUM_NONE` (the stack checks the
   inner checksums; with AEAD this can become `CHECKSUM_UNNECESSARY`, as in WireGuard).
5. `dev_sw_netstats_rx_add`, then `netif_rx`: the packet now belongs to the IP stack.

Returning `0` means "consumed": on every error path the callback frees the skb itself (`kfree_skb`).

### 8.4 Send path

The IP stack calls `qg_xmit(skb, qg0)` (`ndo_start_xmit`) for every packet routed to `qg0`, with
bottom halves disabled and under `rcu_read_lock_bh()`:

1. Only IPv4 and only with a peer; anything else is dropped. The 2 `TX dropped` seen on each end in CI
   are most likely the IPv6 multicast packets the kernel sends when `qg0` goes up.
2. `rcu_dereference_bh(priv->sock)`: the socket may be going away during `rmmod`.
3. `ip_route_output_key` finds the route to the peer. A route that goes back through `qg0` is
   dropped, otherwise every packet would be wrapped again forever.
4. `skb_cow_head` guarantees 28 bytes of headroom for the outer IPv4 + UDP headers.
5. `udp_tunnel_xmit_skb` (the same helper as WireGuard's `send4`) adds UDP (with checksum: a zero
   UDP checksum would be an easy DPI fingerprint) and IPv4, and sends. The route reference goes with
   the skb; on error paths we release it with `ip_rt_put`.

`qg_xmit` always returns `NETDEV_TX_OK`, also when it drops: `NETDEV_TX_BUSY` would make the stack
retry the same packet.

**Concurrency.** `struct qg_priv` (in `netdev_priv(qg0)`) holds `struct socket __rcu *sock`.
`qg_udp_create` publishes it with `rcu_assign_pointer`, and `qg_udp_destroy` sets it to `NULL` and calls
`synchronize_net()` before releasing the socket, so a `qg_xmit` running on another CPU never uses a
freed socket.

### 8.5 CI test (`kmod.yml`)

```
client  qg0 10.99.0.1, peer 10.0.2.10 ── qg-net-a ── router ── qg-net-b ── server  qg0 10.99.0.2, peer 10.0.1.10
```

1. Build the module against the cached CI kernel, boot the 3 VMs on it, check `uname -r`.
2. `insmod` with `peer_ip` on the client and the server (the router loads it without a peer).
3. Check the socket (`ss -uln`), configure `qg0` on both ends, then `ping -c 3` in both directions.
4. `ip -s link show qg0` on both ends (always shown, even after a failure).
5. `rmmod` everywhere, show the module's `dmesg` lines and any kernel warning block.
6. **Fail the job if `dmesg` contains `cut here`, `BUG:` or `Oops`**, even if the ping passed.

### 8.6 Pitfalls met so far

| Symptom | Cause | Fix |
|---|---|---|
| `error: no previous prototype` on a C function | `-Wmissing-prototypes` + `CONFIG_WERROR` | Declare every non-`static` function in `qg_glue.h` |
| `missing documentation for a variant` in engine code | `-Wmissing_docs` in the kernel Rust flags | Rule 9 of [section 4](#4-side-b-rules-qg-engine) |
| `modpost: udp_sock_create4 undefined` | `CONFIG_NET_UDP_TUNNEL` is off, and it is a **hidden** option (no prompt): it is only enabled by a `select` | `CONFIG_WIREGUARD=y` selects it (and gives the WireGuard baseline for benchmarks) |
| `extern block uses type lockdep_map, which is not FFI-safe` | `bindings::socket` in an `extern "C"` signature | Opaque `*mut c_void` |
| `objtool: ... falls through to next function` | A panic path kept by the compiler (`copy_from_slice` length check) | See "Testing" in [section 4](#4-side-b-rules-qg-engine), issue #31 |
| `vng` loads an old `.ko` after a rebuild | The guest caches the shared file (virtiofs) | `echo 3 > /proc/sys/vm/drop_caches` before `insmod` |

#### The `iptunnel_xmit` warning: a test that passes is not a test that is clean

The first version of the send path passed the CI: 3/3 pings in both directions. But each VM's log
contained two lines with our module name:

```
Modules linked in: quicguard(O)
 qg_xmit+0x20d/0x230 [quicguard]
```

These lines are part of a kernel stack trace. Printing the whole block between `cut here` and
`end trace` showed the real message:

```
WARNING: ./include/net/ip_tunnels.h:696 at iptunnel_xmit+0x252/0x300
 udp_tunnel_xmit_skb+0xf2/0x110
 qg_xmit+0x20d/0x230 [quicguard]
```

After sending, `udp_tunnel_xmit_skb` calls `iptunnel_xmit_stats()`, which updates the TX counters of
`skb->dev` (`qg0`) **itself**, and requires the device to use per-CPU statistics:

```c
if (dev->pcpu_stat_type == NETDEV_PCPU_STAT_DSTATS) { ...; return; }
if (dev->pcpu_stat_type == NETDEV_PCPU_STAT_TSTATS) { ...; return; }
pr_err_once("iptunnel_xmit_stats pcpu_stat_type=%d\n", dev->pcpu_stat_type);
WARN_ON_ONCE(1);
```

`qg0` declared no type, so the first packet triggered the warning. `WARN_ON_ONCE` only fires once,
and the packet was still sent, which is why the ping worked and nothing failed.

The fix is the one WireGuard uses (`drivers/net/wireguard/device.c`):

- `dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS` in `qg_setup`. The core allocates the per-CPU
  counters at `register_netdev`.
- `qg_xmit` no longer counts successful packets (the tunnel helper does; counting them too would count
  every packet twice). Drops still go to `dev->stats` (`DEV_STATS_INC(dev, tx_dropped)`), and the core adds
  both sources when the counters are read (`dev_get_tstats64`).
- The receive path uses `dev_sw_netstats_rx_add` to count in the same per-CPU counters.

Per-CPU counters are also the right choice for performance: with `DEV_STATS_INC`, every CPU increments
the same atomic counter, which becomes a contention point at hundreds of thousands of packets per
second. With per-CPU counters each CPU writes its own, and they are only summed when someone reads them.
The first ping went from 51 ms to under 1 ms, because the kernel no longer printed a stack trace on the
serial console during that first packet.

Two lessons for the rest of the project:

- **A green test is not enough**: the kernel can report a bug without crashing and without breaking the
  test. That is why the CI job now fails on any `cut here`, `BUG:` or `Oops` in `dmesg`.
- **Reusing a kernel helper means meeting its expectations.** `udp_tunnel_xmit_skb` is a tunnel helper,
  and it assumes the device behaves like a tunnel device. When a helper is new to us, read how
  WireGuard or VXLAN set up their device before using it.

## References

- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) QUIC transport, [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) QUIC-TLS (packet protection)
- [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) DATAGRAM frame, [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297.html) HTTP Datagrams, [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html) CONNECT-IP
- [RFC 6479](https://www.rfc-editor.org/rfc/rfc6479.html) anti-replay window
- WireGuard kernel sources (`drivers/net/wireguard/`): `socket.c` for the kernel UDP socket, `device.c` for the interface
- [Rust for Linux documentation](https://docs.kernel.org/rust/)
