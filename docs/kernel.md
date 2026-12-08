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

Current state: the module creates `qg0` (layer 3, `ARPHRD_NONE`, `POINTOPOINT,NOARP`) at load time,
drops every packet sent to it, and removes it at unload time.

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

| Step | Content |
|---|---|
| A1 | Build a skeleton `qg-engine` inside the module (validates [section 5](#5-how-the-engine-gets-into-the-module)) |
| A2 | Kernel UDP socket on port 443 (`udp_sock_create` + `setup_udp_tunnel_sock` with an `encap_rcv` callback, as WireGuard does), plumbed to `qg0` with plain UDP, no encryption |
| A3 | `PacketKey` and `HeaderKey` implemented with the kernel crypto API, tested in the VM against the RFC 9001 A.2 vectors |
| A4 | **Integration** with B3: `qg0 → encapsulate → UDP` and back |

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

## References

- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) QUIC transport, [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) QUIC-TLS (packet protection)
- [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) DATAGRAM frame, [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297.html) HTTP Datagrams, [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html) CONNECT-IP
- [RFC 6479](https://www.rfc-editor.org/rfc/rfc6479.html) anti-replay window
- WireGuard kernel sources (`drivers/net/wireguard/`): `socket.c` for the kernel UDP socket, `device.c` for the interface
- [Rust for Linux documentation](https://docs.kernel.org/rust/)
