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
| Language | Rust (`qg_main.rs`, `kcrypto.rs`) + a thin C layer (`qg_glue.c`, `qg_crypto.c`, `qg_glue.h`) | Rust `#![no_std]`, no dependencies |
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
Instead, two C files wrap the few C functions we need: `kernel/qg_glue.c` for the network side and
`kernel/qg_crypto.c` for the crypto side. The Rust code calls them through `unsafe extern "C"` blocks.
The C layer stays as thin as possible: it only wraps kernel calls, and all logic stays in Rust.

Current state (A4 done): the module creates `qg0`, opens a kernel UDP socket on port 443, and carries
IPv4 packets between two peers as **encrypted QUIC 1-RTT packets** (DATAGRAM frames, AES-128-GCM with
AES-NI, header protection, replay window). A real `ping` goes through the encrypted tunnel in CI, in both
directions. The keys and connection IDs are still public test values hard-coded in `conn.rs`: the daemon
and netlink come next.
See [section 8](#8-side-a-status-and-implementation-notes) for the details.

## 3. The contract (engine API)

The contract is the **public API of `qg-engine`**. Both sides write it together, signatures first,
before implementing anything. After that, it only changes through a dedicated pull request
reviewed by both sides (see [section 7](#7-milestone-and-collaboration)).

The contract is implemented: steps B1 to B4 are merged. The signatures below are the real ones
(`crates/qg-engine/src/crypto.rs` and `engine.rs`), with doc comments shortened.

### 3.1 Crypto goes through traits

The engine needs AES-128-GCM (packet protection) and AES-ECB on one block (header protection),
but it cannot implement them: in the kernel they come from the crypto API (with AES-NI),
and in tests they come from a userland crate. So the engine only defines traits (`crypto.rs`):

```rust
pub const TAG_LEN: usize = 16;     // AEAD tag
pub const NONCE_LEN: usize = 12;   // AEAD nonce
pub const SAMPLE_LEN: usize = 16;  // header protection sample
pub const MASK_LEN: usize = 5;     // header protection mask

pub enum CryptoError { InvalidLength, AuthFailed, Backend }

/// AEAD packet protection (RFC 9001 §5.3). AES-128-GCM for QuicGuard.
pub trait PacketKey {
    /// Encrypts in place. `packet` is `header || plaintext || TAG_LEN bytes of room`;
    /// the header is the associated data, and the tag is written into the room at the end.
    fn seal(&self, nonce: &[u8; NONCE_LEN], packet: &mut [u8], header_len: usize)
        -> Result<(), CryptoError>;

    /// Decrypts in place. `packet` is `header || ciphertext || tag`.
    /// Returns the plaintext length; `AuthFailed` if the tag does not match.
    fn open(&self, nonce: &[u8; NONCE_LEN], packet: &mut [u8], header_len: usize)
        -> Result<usize, CryptoError>;
}

/// Header protection (RFC 9001 §5.4): the 5-byte mask computed from a 16-byte sample.
pub trait HeaderKey {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError>;
}
```

Implementations: `KernelPacketKey` and `KernelHeaderKey` in `kernel/kcrypto.rs` (side A, see
[section 8.5](#85-crypto-a3)); RustCrypto-based test keys in the engine's unit tests (side B).

Why `header || payload || tag` in **one contiguous buffer**: the kernel AEAD API works on
scatterlists, and one contiguous buffer is one scatterlist entry, which maps directly onto the
linear data of a socket buffer. The engine computes the nonce (IV XOR packet number), and the trait
implementation only runs the cipher.

### 3.2 Connection state is split into TX and RX

```rust
/// Fixed-capacity connection ID (0..=20 bytes, no allocation).
pub struct ConnectionId { /* [u8; 20] + length */ }
impl ConnectionId { pub fn new(slice: &[u8]) -> Result<Self, Error>; /* … */ }

/// Everything the send path touches for each packet:
/// peer connection ID, next packet number, largest acknowledged PN, IV, key phase, quarter stream ID.
pub struct TxState { /* … */ }
impl TxState {
    pub fn new(peer_cid: ConnectionId, iv: [u8; NONCE_LEN], quarter_stream_id: u64,
               initial_pn: u64) -> Result<Self, Error>;
    pub fn next_pn(&self) -> u64;
    pub fn set_largest_acked(&mut self, pn: u64);
}

/// Everything the receive path touches for each packet:
/// our connection ID, replay window (largest received PN + bitmap), IV, quarter stream ID.
pub struct RxState { /* … */ }
impl RxState {
    /// `initial_largest_pn`: largest PN already authenticated before the kernel takes over the
    /// connection (`None` for a new one). Every PN up to it is rejected as replayed.
    pub fn new(local_cid: ConnectionId, iv: [u8; NONCE_LEN], quarter_stream_id: u64,
               initial_largest_pn: Option<u64>) -> Result<Self, Error>;
    pub fn largest_pn(&self) -> Option<u64>;
    /// Writes an ACK frame (type 0x02) covering the received packets.
    pub fn encode_ack(&self, ack_delay: u64, out: &mut [u8]) -> Result<usize, Error>;
}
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
) -> Result<DecapsulateResult<'a>, Error>;

/// What `decapsulate` found in one authenticated packet.
pub struct DecapsulateResult<'a> {
    /// What to do with the payload.
    pub event: Event<'a>,
    /// Largest packet number acknowledged by the ACK frames of this packet, if any.
    /// The caller passes it to `TxState::set_largest_acked`, under the TX lock.
    pub largest_acked: Option<u64>,
}

pub enum Event<'a> {
    /// An IP packet to inject into qg0.
    IpPacket(&'a [u8]),
    /// Frames the kernel does not handle (STREAM, NEW_CONNECTION_ID, CONNECTION_CLOSE…):
    /// to forward to the daemon over netlink.
    ToDaemon(&'a [u8]),
    /// Nothing to do (PADDING/PING only).
    Nothing,
}

/// Errors never allocate.
pub enum Error { BufferTooSmall, Malformed, UnknownConnectionId, Replayed, Crypto(CryptoError) }
```

`encapsulate` copies the IP packet into `out`. That copy is fine for v1. A zero-copy variant
(encrypting in place inside the socket buffer, using its headroom) is a later performance step.

Order of operations, which matters for security:

- **Send:** build the header and frames, `seal`, **then** apply header protection (the sample is taken
  from the ciphertext), then advance the packet number.
- **Receive:** remove header protection, parse the header, decode the packet number, `check` the replay
  window, `open`, and **only then** `accept` the packet number. A forged packet never changes the window.

**ACK frames (B5).** `decapsulate` reads ACK frames (`0x02`, and `0x03` with ECN counts), keeps the
largest acknowledged packet number, and keeps parsing: a packet `ACK | DATAGRAM` still delivers the IP
packet. The receive path then hands `largest_acked` to the send path (`set_largest_acked`, under the TX
lock): without it the encoded packet number keeps growing and `encapsulate` fails after 2³¹ packets.
This value crosses from the RX state to the TX state, which is why it is returned instead of stored.

`set_largest_acked` ignores any value at or above `next_pn`, which would be an ACK for a packet never
sent (PR #45). Accepting it would make `encode_pn` refuse every following packet (`full_pn <= acked`)
and block the tunnel. RFC 9000 §13.1 treats such an ACK as a protocol violation: closing the connection
with `PROTOCOL_VIOLATION` will be the daemon's job; for now the value is just ignored.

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

| Step | Content | Reference | Status |
|---|---|---|---|
| B1 | Varint encode/decode; short header build/parse (without protection) | RFC 9000 §16, §17.3.1 | ✅ Merged (`varint.rs`, `header.rs`, `error.rs`) |
| B2 | Packet number encode/decode; nonce; header protection apply/remove | RFC 9000 §17.1 + Appendix A; RFC 9001 §5.3, §5.4 | ✅ Merged (`pn.rs`, `protect.rs`) |
| B3 | `encapsulate`/`decapsulate` with the DATAGRAM frame and the HTTP/3 datagram prefix | RFC 9221, RFC 9297 §2.1, RFC 9484 §6 | ✅ Merged (`engine.rs`) |
| B4 | Replay window (sliding bitmap) and ACK frame generation | RFC 9000 §13.2, §19.3; RFC 6479 | ✅ Merged (`replay.rs`) |
| B5 | Parse received ACK frames: return `largest_acked` for `set_largest_acked`, keep parsing after an ACK | RFC 9000 §19.3 | ✅ Merged (`engine.rs`: `DecapsulateResult`) |
| B5.1 | `set_largest_acked` ignores ACKs for packet numbers never sent | RFC 9000 §13.1 | ✅ Merged (PR #45) |
| B5.2 | `RxState::new` resumes from an already received packet number (handover from the daemon) | RFC 9000 §21.4 | ✅ Merged (PR #51) |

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
    pub mod engine;
    pub mod error;
    pub mod header;
    pub mod pn;
    pub mod protect;
    pub mod replay;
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
Since then, every engine file (B1 to B5) is built into the module by the `kmod` CI job, so a side B
change that breaks the kernel build is caught on every push to `kernel/`. The engine module inside the
kernel module is reached as `engine::engine` (the module `engine` from the file `engine.rs`).

**Generic functions are only checked when they are used.** `encapsulate` and `decapsulate` take
`&impl PacketKey`/`&impl HeaderKey`, so `rustc` only generates their machine code when the module calls
them with a real type. Before A4, the panic check with `objdump` (section 4, "Testing") covered the
non-generic engine code only (it found the overflow paths of `replay.rs` this way). Since A4.1, the
engine self-test calls both with `KernelPacketKey`/`KernelHeaderKey`, so the check now covers the whole
send and receive paths of the engine too.

## 6. Side A rules (`kernel/`)

- **Never load the module on a host machine.** Use `vng` locally (see `kernel/README.md`), or the lab VMs.
- **Every C function exposed to Rust**: has a `qg_` prefix, is declared in `qg_glue.h` (the single list of
  everything Rust may call, for both C files), is declared again identically in an `extern "C"` block
  (`qg_main.rs` for the network functions, `kcrypto.rs` for the crypto functions), returns `0` or a
  negative errno (converted with `to_result`), and only passes opaque pointers (`*mut c_void` on the Rust side).
- **Everything else in C is `static`.** The C layer wraps kernel calls; it makes no protocol decisions.
- **Every `unsafe` block has a `// SAFETY:` comment** explaining why the call is sound.
- **Context matters.** The UDP receive callback and `ndo_start_xmit` run in softirq context:
  no sleeping, no `GFP_KERNEL` (use `GFP_ATOMIC`), no mutex (use a spinlock).
- **Crypto**: only synchronous implementations (`crypto_alloc_sync_aead`), so that `seal`/`open` return
  once the work is done and the request can live on the stack. Buffers given to the AEAD go through a
  scatterlist, so they must be **heap or skb memory, never a stack buffer** (`CONFIG_VMAP_STACK=y`).
- **Keys are erased when freed**: `kfree_sensitive` for our own key structures, `crypto_free_*` for
  crypto API transforms (which erases them itself), `memzero_explicit` for temporary blocks on the stack.
- **Rust items used across modules of the kernel crate are `pub(crate)`**, not `pub`: a `pub` item in a
  private module triggers `-Wunreachable_pub`, an error in the kernel build.
- **The module must not contain panic paths either**: the `objdump` check of section 4 applies to the
  whole module, not only to the engine.
- `checkpatch.pl` is clean on the C files, and `rustfmt` on the Rust files. C is indented with tabs.
  Run `rustfmt` only on files without `mod` declarations (for example `kcrypto.rs`): on `qg_main.rs`,
  it follows `#[path]` and reformats the engine files with the wrong edition.

### Scope, in order

| Step | Content | Status |
|---|---|---|
| A1 | Build a skeleton `qg-engine` inside the module (validates [section 5](#5-how-the-engine-gets-into-the-module)) | ✅ Done |
| A2 | Kernel UDP socket on port 443 (`udp_sock_create` + `setup_udp_tunnel_sock` with an `encap_rcv` callback, as WireGuard does), plumbed to `qg0` with plain UDP, no encryption | ✅ Done, ping through the tunnel in CI |
| A3 | `PacketKey` and `HeaderKey` implemented with the kernel crypto API, tested in the VM against reference vectors | ✅ Done, self-tests at load time in CI, driver `generic-gcm-aesni-avx` |
| A4.1 | Test connection (`conn.rs`: RFC 9001 A.1 keys per direction, fixed connection IDs) and engine self-test in the kernel: client `encapsulate` → server `decapsulate`, then replay rejected | ✅ Done, 49 bytes on the wire as expected |
| A4.2a | `Conn` shared by both paths: one `SpinLock` per direction, `encapsulate`/`decapsulate` methods, `largest_acked` from the receive path handed to `set_largest_acked` | ✅ Done |
| A4.2b | One `Conn` kept in the module (`server` parameter selects the role), its address stored in `qg_priv` for the C side | ✅ Done |
| A4.3 | Send path: `qg_xmit` encrypts through `qg_conn_encap` (Rust, called from C) before `udp_tunnel_xmit_skb` | ✅ Done |
| A4.4 | Receive path: `qg_udp_rcv` decrypts in place through `qg_conn_decap` before `netif_rx` | ✅ Done, encrypted ping in CI, 0 RX drops |
| N1 | Generic netlink family `quicguard` with a `GET_INFO` command | 🔜 In progress |
| P0 | First iperf3 measurement against WireGuard | Planned |
| N2 | `INSTALL_CONN`: keys, IVs, connection IDs, peer, packet numbers, stream ID | Planned, waits for the quinn handover prototype (D0) |
| D1 | `qg-daemon`: handshake and CONNECT-IP, then `INSTALL_CONN` | Planned |
| D2 | Frames between kernel and daemon, ACKs sent by the kernel, connection close | Planned |

## 7. Milestone and collaboration

**Milestone after A4 + B3 (reached):** an encrypted ping between two lab VMs through `qg0`,
with hard-coded test keys and connection IDs (`conn.rs`). Netlink and the daemon come next.

Collaboration rules:

1. **Directory ownership**: side A changes `kernel/`, side B changes `crates/qg-engine` and `crates/qg-wire`.
   Changing the other side's files goes through its owner.
2. **The contract** (public items of `qg-engine`: traits, state structs, `encapsulate`, `decapsulate`, `DecapsulateResult`, `Event`, `Error`)
   changes only in a dedicated pull request, approved by both sides.
3. **One branch per feature and short pull requests**: `feat/kmod-udp-socket`, `feat/engine-short-header`…
4. **The engine never waits for the kernel:** side B can finish B1–B4 with `cargo test` only.
   Side A can work against an engine stub until B3 is ready.

## 8. Side A: status and implementation notes

Status after A4: an **encrypted QUIC 1-RTT tunnel**. Two lab VMs ping each other through `qg0`, across
the router VM, and every packet on the wire is a QUIC short-header packet carrying the IP packet in a
DATAGRAM frame, protected with AES-128-GCM and header protection. At load time the module checks its AES
header protection and AES-128-GCM packet protection against reference vectors, then runs the whole QUIC
engine (B1 to B5) once between a test client and a test server. The whole test runs in CI on every push.

What is still temporary: the keys and connection IDs are public test values (`conn.rs`), the peer comes
from module parameters, there is one connection per module, and only IPv4 is carried.

### 8.1 Files

| File | Content |
|---|---|
| `kernel/Kbuild` | `obj-m := quicguard.o`, `quicguard-y := qg_main.o qg_glue.o qg_crypto.o`: one module built from one Rust crate and two C objects |
| `kernel/qg_main.rs` | Crate root: parameters, RAII types `NetDev` and `UdpSocket`, `init`/`drop` (runs the three self-tests first), the engine pulled in with `#[path]`, `mod kcrypto` and `mod conn` |
| `kernel/kcrypto.rs` | Rust side of the crypto: `KernelHeaderKey` and `KernelPacketKey` (the engine traits), and the two self-tests |
| `kernel/conn.rs` | One tunnel connection `Conn`: engine state and kernel keys per direction, each behind its own `SpinLock`. The two functions the C data path calls (`qg_conn_encap`, `qg_conn_decap`). TEST ONLY: RFC 9001 A.1 keys and fixed connection IDs until netlink. Engine self-test |
| `kernel/qg_glue.h` | The contract between Rust and C: the C functions Rust may call (both C files), and the two Rust functions C calls |
| `kernel/qg_glue.c` | Network C layer: `qg0` (setup, `ndo_start_xmit`), the kernel UDP socket and its receive callback |
| `kernel/qg_crypto.c` | Crypto C layer: AES library for header protection, synchronous AEAD for packet protection |
| `kernel/qg-vm.config` | Kernel config fragment for the CI VMs (adds `CONFIG_WIREGUARD=y` and `CONFIG_CRYPTO_AES_NI_INTEL=y`, see [8.7](#87-pitfalls-met-so-far)) |
| `.github/workflows/kmod.yml` | CI: build the kernel (cached) and the module, boot 3 VMs, load, ping, unload, check the kernel log |
| `tests/kmod/quic_sniff.py` | CI, on the router: captures the tunnel packets, checks they are QUIC short-header packets without plaintext, logs them in hex |
| `tests/kmod/quic_decrypt.py` | CI, on the runner: decrypts the captured packets with aioquic and checks the pings inside |
| `tests/kmod/inner_ping.py` | **Obsolete since A4.4**: sends one hand-made ICMP echo inside plain UDP, which the receive path now rejects (no valid AEAD tag). Not used by the CI; to remove or rewrite |

The Rust file is `kcrypto.rs` and not `qg_crypto.rs` on purpose: Kbuild can build `qg_crypto.o` from a
`.c` or a `.rs` file, so two sources with the same base name would make the rule ambiguous. A `.rs` file
next to `qg_main.rs` is a submodule of the same crate (`mod kcrypto;`), not a separate object, so it does
not appear in `Kbuild`.

C functions exposed to Rust (`qg_glue.h`):

| Function | File | Role |
|---|---|---|
| `qg_netdev_create(peer_ip, peer_port, conn, &dev)` | `qg_glue.c` | Allocates and registers `qg0` with room for `struct qg_priv`, stores the peer and the `Conn` address |
| `qg_netdev_destroy(dev)` | `qg_glue.c` | `unregister_netdev` + `free_netdev` |
| `qg_udp_create(port, dev, &sock)` | `qg_glue.c` | Kernel UDP socket on `port`, receive callback `qg_udp_rcv`, `qg0` attached in `sk_user_data`, socket published in `qg_priv` |
| `qg_udp_destroy(sock)` | `qg_glue.c` | Unpublishes the socket, waits for running senders (`synchronize_net`), releases it |
| `qg_hp_key_new(raw_key, &hp)` / `qg_hp_key_free(hp)` | `qg_crypto.c` | Prepares the AES-128 key schedule (`aes_prepareenckey`) / erases and frees it (`kfree_sensitive`) |
| `qg_hp_mask(hp, sample, mask)` | `qg_crypto.c` | One AES block on the 16-byte sample, keeps the first 5 bytes. Any context |
| `qg_packet_key_new(raw_key, &pk)` / `qg_packet_key_free(pk)` | `qg_crypto.c` | Synchronous `gcm(aes)` transform, `setkey`, 16-byte tag / frees it (the crypto API erases the key) |
| `qg_packet_key_seal(pk, nonce, packet, len, header_len)` | `qg_crypto.c` | AES-128-GCM in place: `header || plaintext || 16 bytes` → `header || ciphertext || tag`. Any context |
| `qg_packet_key_open(pk, nonce, packet, len, header_len, &plain_len)` | `qg_crypto.c` | The reverse; `-EBADMSG` if the tag does not match. Any context |
| `qg_packet_key_log_driver(pk)` | `qg_crypto.c` | Logs the implementation the kernel picked for `gcm(aes)` |

Rust functions exposed to C (`conn.rs`, declared in `qg_glue.h`):

| Function | Called from | Returns |
|---|---|---|
| `qg_conn_encap(conn, ip, ip_len, out, out_len)` | `qg_xmit` | Length of the QUIC packet written to `out`, or `-errno` |
| `qg_conn_decap(conn, packet, len, &ip_off)` | `qg_udp_rcv` | Length of the inner IP packet (at offset `ip_off` in `packet`, decrypted in place), `0` if there is nothing for `qg0`, or `-errno` if the packet must be dropped |

They are `#[no_mangle] unsafe extern "C" fn`: `#[no_mangle]` keeps the symbol name exactly as written so
the C code links to it, `extern "C"` uses the C calling convention, and `unsafe` means the caller must
respect the `# Safety` contract written above each function (valid `conn`, buffers readable/writable for
the given lengths). Inside, `slice::from_raw_parts` turns each pointer + length into a slice once, and
everything after that is safe Rust with bounds checks. Errors become negative errno values
(`Error::to_errno`), the C convention used everywhere else in the glue.

Module parameters (temporary, until the daemon configures the peer over netlink): `peer_ip` as a hex
integer (`0x0a00020a` = 10.0.2.10, `0` = no peer), `peer_port` (default 443), and `server` (bool, default
false): the server encrypts with the server → client keys and receives on connection ID `qgserver`, the
client does the opposite. Rust-for-Linux 7.3.4 module parameters only support integers and booleans, not
strings.

### 8.2 Lifetimes and ordering

`QuicGuard` owns three values, each freed by its own `Drop`:

```
insmod: Conn::new_test()  →  NetDev::new(&conn)  →  UdpSocket::new(&netdev)
rmmod:  drop _udp         →  drop _netdev        →  drop _conn      (fields drop in declaration order)
```

- The socket keeps a **raw pointer to `qg0`** (`sk_user_data`), so `qg0` must exist before the socket
  and outlive it. The field order in `struct QuicGuard` guarantees it.
- `qg0` keeps a **raw pointer to the `Conn`** (`qg_priv.conn`), used by both data paths. It is written
  before `register_netdev`, so before `qg_xmit` can run, and never changes. The `Conn` is dropped last:
  receiving has stopped (socket released) and `unregister_netdev` has waited for running `qg_xmit` calls.
  No RCU is needed for this pointer.
- The `Conn` is a `Pin<KBox<Conn>>`: heap memory that never moves. Its spinlocks must not move once
  initialised, and the C side keeps its address. Moving the `KBox` into `QuicGuard` only moves the
  pointer, not the `Conn`.
- If `UdpSocket::new` fails (port already in use…), the `?` returns from `init` and Rust drops the
  `NetDev` that was already created: no leak, no manual cleanup path.
- `bindings::socket` is not FFI-safe for Rust (it contains a `lockdep_map`), so Rust holds the socket as
  an opaque `*mut c_void`. Rust never dereferences it; it only hands it back to C.

### 8.3 Receive path

`qg_udp_rcv(sk, skb)` is the `encap_rcv` callback. The kernel calls it in softirq context for every
datagram on port 443, after checking the UDP checksum, with `skb->data` on the UDP header:

1. `rcu_dereference_sk_user_data(sk)` gives `qg0`, and `netdev_priv(qg0)->conn` the connection.
2. `pskb_pull` strips the 8-byte UDP header: `skb->data` is now the QUIC packet.
3. `skb_ensure_writable(skb, skb->len)`: the engine decrypts **in place** and reads one contiguous slice,
   so the data must be linear and private to us. A received skb can be split across pages, or shared with
   a clone (`tcpdump`); this makes a private linear copy only when needed.
4. `qg_conn_decap` (Rust): RX lock → remove header protection → check the connection ID → replay check →
   AES-GCM open in place → `accept` the packet number → parse the frames. RX lock released, then, if the
   packet carried an ACK, TX lock → `set_largest_acked`. The two locks are never held together.
5. Negative result: forged, corrupted, replayed or unknown connection ID → `rx_dropped`, `kfree_skb`.
   Zero: nothing for `qg0` (frames for the daemon, or only PADDING/PING) → `consume_skb`.
6. Positive result: the IP packet sits inside the buffer, after the short header and the DATAGRAM prefix.
   `__skb_pull(skb, ip_off)` and `skb_trim(skb, ip_len)` keep only it, without copying:

```
after pskb_pull:   | short header 10 | DATAGRAM 3 | IP packet (encrypted) | tag 16 |
after decap:       |        dropped by __skb_pull  | IP packet (plaintext) | trim   |
```

7. `skb_reset_network_header` + `pskb_network_may_pull(sizeof(struct iphdr))` + `version == 4`:
   never read a header before checking that it is there, even after decryption.
8. `skb_scrub_packet` forgets the outer packet (route, conntrack, mark), then `skb->dev = qg0`,
   `protocol = ETH_P_IP`, `pkt_type = PACKET_HOST`, `ip_summed = CHECKSUM_NONE` (the stack checks the
   inner checksums; with AEAD this can become `CHECKSUM_UNNECESSARY`, as in WireGuard).
9. `dev_sw_netstats_rx_add`, then `netif_rx`: the packet now belongs to the IP stack.

Returning `0` means "consumed": on every error path the callback frees the skb itself (`kfree_skb`).
RX statistics count the decrypted inner IP packets.

### 8.4 Send path

The IP stack calls `qg_xmit(skb, qg0)` (`ndo_start_xmit`) for every packet routed to `qg0`, with
bottom halves disabled and under `rcu_read_lock_bh()`:

1. Only IPv4 and only with a peer; anything else is dropped. The 2 `TX dropped` seen on each end in CI
   are the IPv6 packets (MLD report, router solicitation) the kernel sends when `qg0` goes up.
2. `rcu_dereference_bh(priv->sock)`: the socket may be going away during `rmmod`.
3. `ip_route_output_key` finds the route to the peer. A route that goes back through `qg0` is
   dropped, otherwise every packet would be wrapped again forever. From here on, every error path goes
   through `drop_rt`, which releases the route (`ip_rt_put`).
4. `skb_linearize`: the engine reads the IP packet as one contiguous slice.
5. `alloc_skb(hlen + ip_len + QG_QUIC_OVERHEAD, GFP_ATOMIC)` + `skb_reserve(hlen)`: the engine does not
   encrypt in place (`encapsulate` copies the IP packet into its output buffer), so the QUIC packet goes into
   a **new skb**. `hlen` is the room for the outer link, IPv4 and UDP headers; `QG_QUIC_OVERHEAD` (64) is
   an upper bound of what QUIC adds (29 bytes with our 8-byte connection IDs). `GFP_ATOMIC` because this
   runs in softirq context and must not sleep. skb memory is heap memory, as the AEAD needs.
6. `qg_conn_encap` (Rust) writes the QUIC packet into the tailroom of the new skb (`skb_tail_pointer`,
   `skb_tailroom`): TX lock → packet number → short header + DATAGRAM frame + copy → AES-GCM seal →
   header protection. `skb_put(nskb, len)` then marks those bytes as data.
7. `skb_reset_inner_network_header(nskb)` marks the start of the QUIC packet, so the TX statistics count
   the QUIC packet (see [8.7](#87-pitfalls-met-so-far)); `nskb->dev = qg0`, because `udp_tunnel_xmit_skb`
   counts the TX statistics on `skb->dev` (a new skb has none: NULL dereference); `consume_skb` frees the
   plaintext skb.
8. `udp_tunnel_xmit_skb` (the same helper as WireGuard's `send4`) adds UDP (with checksum: a zero
   UDP checksum would be an easy DPI fingerprint) and IPv4, and sends. The route reference goes with
   the skb.

`qg_xmit` always returns `NETDEV_TX_OK`, also when it drops: `NETDEV_TX_BUSY` would make the stack
retry the same packet.

**Concurrency.**

- `struct qg_priv` (in `netdev_priv(qg0)`) holds `struct socket __rcu *sock`. `qg_udp_create` publishes
  it with `rcu_assign_pointer`, and `qg_udp_destroy` sets it to `NULL` and calls `synchronize_net()`
  before releasing the socket, so a `qg_xmit` running on another CPU never uses a freed socket.
- `qg_xmit` can run on several CPUs at once, and `qg_udp_rcv` too. The `Conn` has **one spinlock per
  direction** (`SpinLock<TxSide>`, `SpinLock<RxSide>`): two senders never get the same packet number (the
  same AES-GCM nonce would break the encryption), and sending never waits for receiving. A plain spinlock
  (not `_bh`) is enough because both paths already run with bottom halves disabled.
- The TX lock is released before `udp_tunnel_xmit_skb`, so packets from two CPUs can leave slightly out of
  packet number order. That is fine: the receiver's replay window accepts reordering.

### 8.5 Crypto (A3)

Each QUIC packet has two layers of protection, each with its own key from the TLS key schedule
(RFC 9001 §5): the **packet key** (`key` + `iv`) encrypts and authenticates the payload, and the
**header key** (`hp`) hides the packet number. The daemon will hand these raw keys to the module over
netlink; until then they are public test values hard-coded in `conn.rs` (RFC 9001 Appendix A.1: the
client Initial keys for client → server, the server Initial keys for server → client).

| | `KernelHeaderKey` (`HeaderKey`) | `KernelPacketKey` (`PacketKey`) |
|---|---|---|
| Algorithm | AES-128 on one block (RFC 9001 §5.4.3) | AES-128-GCM, 16-byte tag (RFC 9001 §5.3) |
| Kernel API | AES library, `<crypto/aes.h>`: `aes_prepareenckey` once, `aes_encrypt` per packet | Crypto API, `<crypto/aead.h>`: `crypto_alloc_sync_aead("gcm(aes)")`, `setkey`, `setauthsize(16)` |
| Per packet | One call, no allocation, no request | Request on the stack (`SYNC_AEAD_REQUEST_ON_STACK`), one scatterlist entry over the whole buffer (`sg_init_one`), in place |
| Freed with | `kfree_sensitive` (the key schedule is erased) | `crypto_free_sync_aead` (the transform erases the key) + `kfree` |
| Implementation in CI | AES-NI through the AES library | `generic-gcm-aesni-avx`: AES-NI + PCLMULQDQ with AVX (the lab CPU has AVX2 but no VAES) |

Why two different APIs: header protection needs a single AES block per packet, which the AES library
does with a plain function call. The crypto API is built for longer operations; it picks the best driver
for `"gcm(aes)"` by priority, which is how AES-NI is used without any CPU-specific code in the module.

Details that matter:

- **Synchronous only.** `crypto_alloc_sync_aead` refuses asynchronous drivers (hardware accelerators that
  answer later through a callback). That is what makes the on-stack request safe, and the result is ready
  when `seal`/`open` return, which the softirq data path needs. The callback flags are `0`, so the driver
  is not allowed to sleep.
- **Buffers are never on the stack.** A scatterlist points to physical pages. With `CONFIG_VMAP_STACK=y`,
  the kernel stack is in vmalloc memory, whose pages are not contiguous, so a stack buffer in a scatterlist
  is a bug. Packet buffers must be heap memory or skb data; the self-test uses a `KBox<[u8; 36]>`.
- **Lengths are checked in an order that cannot underflow:** `header_len > len` first, then
  `len - header_len < 16`. Writing `len < header_len + 16` could overflow.
- **Error mapping** (`kcrypto.rs`): `-EBADMSG` → `CryptoError::AuthFailed`, `-EINVAL` →
  `CryptoError::InvalidLength`, anything else → `CryptoError::Backend`.
- **`Send`/`Sync`:** both keys are only read after creation (`aes_encrypt` takes a const key; each AEAD
  call has its own request), so one key can be used by several CPUs at the same time without a lock.
- The driver name is logged by C (`qg_packet_key_log_driver`): converting the C string to a Rust `CStr`
  added a panic path (the length computation), and the module must not contain any.

**Self-tests** (`kcrypto.rs`), run first in `init`. If one fails, `init` returns `EINVAL` and `insmod`
fails, so wrong crypto can never run:

| Test | Vector | Checks |
|---|---|---|
| `selftest_header_key` | RFC 9001 Appendix A.2: `hp = 9f50449e…`, sample `d1b1c98d…` → mask `437b9aec36` | The AES block and the 5-byte mask |
| `selftest_packet_key` | Key and IV of RFC 9001 A.2, packet number 2, a 10-byte short header, plaintext `QuicGuard!`; expected ciphertext + tag computed with OpenSSL (Python `cryptography`) | `seal` gives the exact bytes, `open` restores the plaintext, and `open` rejects the packet after one header bit is flipped (`AuthFailed`) |

RFC 9001 has no short AES-GCM example (its A.2 packet is 1162 bytes), which is why the packet test uses
the RFC key and IV with a short message checked against an independent implementation.

A third self-test, `selftest_engine` (`conn.rs`), runs after these two. It builds a test client and a test
server with the keys of both directions, encapsulates a 20-byte IPv4 header on the client, checks that
the server's `decapsulate` returns exactly that packet (`Event::IpPacket`), then sends a saved copy of the
same wire bytes again and checks that it is refused (replay window). The copy is needed because
`decapsulate` decrypts in place. On the wire, that packet is 49 bytes: short header 10 (first byte, 8-byte
connection ID, 1-byte packet number) + DATAGRAM frame 3 (type, quarter stream ID, context ID) + 20 + tag 16.

### 8.6 CI test (`kmod.yml`)

```
client  qg0 10.99.0.1, peer 10.0.2.10 ── qg-net-a ── router ── qg-net-b ── server  qg0 10.99.0.2, peer 10.0.1.10
```

1. Build the module against the cached CI kernel, boot the 3 VMs on it, check `uname -r`.
2. `insmod` with `peer_ip` on the client and the server, plus `server=1` on the server (the router loads
   it without a peer). The crypto and engine self-tests run here: a failure stops the job at this step.
3. Check the socket (`ss -uln`), configure `qg0` on both ends, then `ping -c 3` in both directions.
   **A ping that passes proves the encryption:** AES-GCM authenticates every packet, so plaintext or a
   wrong key on either side would be rejected by the peer (`RX dropped`) and the ping would fail.
   The pings use `-p 51756963477561726421`, so their payload repeats `QuicGuard!`.
4. **Wire check on the router** (`tests/kmod/quic_sniff.py`, started before the ping): an `AF_PACKET`
   socket sees the 12 tunnel packets crossing the router. Each one must start with a QUIC short header,
   carry `qgclient` or `qgserver` as DCID, and never contain `QuicGuard!`.
5. **Independent decryption** (`tests/kmod/quic_decrypt.py`, on the runner): **aioquic**, a third-party QUIC
   implementation (`python3-aioquic`, installed by the `runner` Ansible role), derives the RFC 9001 A.1 keys
   itself, removes header protection, opens the AEAD and must find the 12 pings inside. No QuicGuard code
   is involved, so a misreading of the RFC shared by our engine and our tests cannot pass this step.
   tcpdump or Wireshark cannot do this check: without a captured handshake, a short-header packet cannot
   even be recognised as QUIC. Wireshark becomes the right tool once the daemon does a real handshake.
6. `ip -s link show qg0` on both ends (always shown, even after a failure).
7. `rmmod` everywhere, show the module's `dmesg` lines and any kernel warning block.
8. **Fail the job if `dmesg` contains `cut here`, `BUG:` or `Oops`**, even if the ping passed.

Expected module log on each VM:

```
quicguard: crypto self-test: header protection OK
quicguard: crypto self-test: packet protection OK
quicguard: packet protection driver: generic-gcm-aesni-avx
quicguard: engine self-test: client to server OK (49 bytes on the wire)
quicguard: loaded QuicGuard as client, listening on UDP 443, peer 10.0.2.10:443
quicguard: unloaded QuicGuard
```

(`as server` and peer `10.0.1.10` on the server; the router shows `as client` with peer `0.0.0.0`.)

Expected `qg0` counters on each end after the 2 × 3 pings:

| | Bytes | Packets | Dropped | Counts |
|---|---|---|---|---|
| RX | 504 = 6 × 84 | 6 | 0 | Decrypted IP packets delivered to `qg0` (84-byte ping) |
| TX | 678 = 6 × 113 | 6 | 2 | QUIC packets sent: 84 + 10 (short header) + 3 (DATAGRAM) + 16 (tag). The 2 drops are IPv6 (8.4, step 1) |

### 8.7 Pitfalls met so far

| Symptom | Cause | Fix |
|---|---|---|
| `error: no previous prototype` on a C function | `-Wmissing-prototypes` + `CONFIG_WERROR` | Declare every non-`static` function in `qg_glue.h` |
| `missing documentation for a variant` in engine code | `-Wmissing_docs` in the kernel Rust flags | Rule 9 of [section 4](#4-side-b-rules-qg-engine) |
| `modpost: udp_sock_create4 undefined` | `CONFIG_NET_UDP_TUNNEL` is off, and it is a **hidden** option (no prompt): it is only enabled by a `select` | `CONFIG_WIREGUARD=y` selects it (and gives the WireGuard baseline for benchmarks) |
| `extern block uses type lockdep_map, which is not FFI-safe` | `bindings::socket` in an `extern "C"` signature | Opaque `*mut c_void` |
| `objtool: ... falls through to next function` | A panic path kept by the compiler (`copy_from_slice` length check) | See "Testing" in [section 4](#4-side-b-rules-qg-engine), issue #31 |
| `panic_const_add_overflow` / `_sub_overflow` in `objdump` | Plain `+`/`-` the compiler cannot prove safe (`replay.rs`, B4) | `wrapping_*` for bounded values, `checked_*` for network input |
| `expected DecapsulateResult<'_>, found Event<'_>` after a rebase | B5 changed the return type of `decapsulate` (a contract change) | Compare `result.event`; contract changes go through a PR reviewed by both sides ([section 7](#7-milestone-and-collaboration)) |
| `qg0` TX bytes far too high (1134 instead of 678 for 6 pings) | `iptunnel_xmit` counts `skb->len - skb_inner_network_offset(skb)`. On a new skb the inner network header is unset (offset 0 = start of the buffer), so the headroom is counted too. `skb_reset_inner_headers` does not help: it **copies** the outer headers, which are unset too | `skb_reset_inner_network_header(nskb)` after `skb_put`: marks the start of the QUIC packet |
| `type bool cannot be dereferenced` on a module parameter | Integer and `bool` parameters return a value, not a reference | `module_parameters::server.value()`, without `*` |
| `vng` loads an old `.ko` after a rebuild | The guest caches the shared file (virtiofs) | `echo 3 > /proc/sys/vm/drop_caches` before `insmod` |
| `incompatible pointer types ... (aka 'unsigned long *')` on `kzalloc_obj` | `kzalloc_obj(sizeof(*p), ...)`: the 7.3 macro takes the object, not a size | `kzalloc_obj(*p, GFP_KERNEL)` (checkpatch prefers it to `kzalloc(sizeof(*p), ...)`) |
| `expected *const u8, found *const i8` | `core::ffi::c_char` is `i8`, the kernel's `c_char` is `u8` | Use the C types from the kernel prelude (`c_int`, `c_uint`, `c_char`), only `c_void` from `core::ffi` |
| Extra panic paths in `objdump` after adding code | Kernel library code instantiated in our crate: `KVec::extend_from_slice`, `CStr::from_char_ptr` | Fixed-size `KBox<[u8; N]>` instead of `KVec`; print C strings from C |
| `No space left on device` in the CI kernel build | The lab's root volume was 15 GB (Fedora Server installer default) | Root grown online with `lvextend -r` (see `lab/README.md`); kernel cache pruning still to do |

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
- [Linux kernel crypto API](https://docs.kernel.org/crypto/index.html) (AEAD, synchronous transforms, scatterlists)
- [Rust for Linux documentation](https://docs.kernel.org/rust/)
