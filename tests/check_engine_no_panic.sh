#!/usr/bin/env bash
# Verifies that `qg-engine` compiles cleanly via `#[path]` (as in Kbuild)
# for `x86_64-unknown-none` with overflow checks enabled, and emits zero
# panic/fail symbols in the monomorphized object file (docs/kernel.md §4).
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
engine_src="${repo_root}/crates/qg-engine/src"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

cat > "${tmp_dir}/kcheck.rs" <<EOF
#![no_std]
//! Kbuild-equivalent harness that monomorphizes generic \`qg-engine\` entry points.

/// Engine included via \`#[path]\` just like \`kernel/qg_main.rs\`.
#[path = "${engine_src}"]
pub mod engine {
    pub mod crypto;
    pub mod engine;
    pub mod error;
    pub mod header;
    pub mod pn;
    pub mod protect;
    pub mod replay;
    pub mod varint;
}

use engine::crypto::{CryptoError, HeaderKey, MASK_LEN, NONCE_LEN, PacketKey, SAMPLE_LEN};
use engine::engine::{
    ConnectionId, DecapsulateResult, RxState, TxState, decapsulate, encapsulate,
};
use engine::error::Error;

/// Opaque extern backend so LLVM cannot constant-fold seal/open/mask.
pub struct ExternKey;

unsafe extern "C" {
    fn ext_seal(n: *const u8, p: *mut u8, len: usize, hlen: usize) -> i32;
    fn ext_open(n: *const u8, p: *mut u8, len: usize, hlen: usize) -> i32;
    fn ext_mask(s: *const u8, out: *mut u8) -> i32;
}

impl PacketKey for ExternKey {
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), CryptoError> {
        let r = unsafe { ext_seal(nonce.as_ptr(), packet.as_mut_ptr(), packet.len(), header_len) };
        if r == 0 { Ok(()) } else { Err(CryptoError::Backend) }
    }

    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError> {
        let r = unsafe { ext_open(nonce.as_ptr(), packet.as_mut_ptr(), packet.len(), header_len) };
        if r >= 0 { Ok(r as usize) } else { Err(CryptoError::AuthFailed) }
    }
}

impl HeaderKey for ExternKey {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
        let mut out = [0u8; MASK_LEN];
        let r = unsafe { ext_mask(sample.as_ptr(), out.as_mut_ptr()) };
        if r == 0 { Ok(out) } else { Err(CryptoError::Backend) }
    }
}

/// Monomorphized entry point for \`TxState::new\`.
#[unsafe(no_mangle)]
pub fn call_tx_new(cid: &[u8], iv: [u8; NONCE_LEN], qsid: u64, pn: u64) -> Result<TxState, Error> {
    TxState::new(ConnectionId::new(cid)?, iv, qsid, pn)
}

/// Monomorphized entry point for \`RxState::new\`.
#[unsafe(no_mangle)]
pub fn call_rx_new(cid: &[u8], iv: [u8; NONCE_LEN], qsid: u64, initial_largest_pn: Option<u64>,) -> Result<RxState, Error> {
    RxState::new(ConnectionId::new(cid)?, iv, qsid, initial_largest_pn)
}

/// Monomorphized entry point for \`TxState::set_largest_acked\`.
#[unsafe(no_mangle)]
pub fn call_set_largest_acked(tx: &mut TxState, pn: u64) {
    tx.set_largest_acked(pn);
}

/// Monomorphized entry point for \`encapsulate\`.
#[unsafe(no_mangle)]
pub fn call_encapsulate(tx: &mut TxState, ip: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    encapsulate(tx, ip, out, &ExternKey, &ExternKey)
}

/// Monomorphized entry point for \`decapsulate\`.
#[unsafe(no_mangle)]
pub fn call_decapsulate<'a>(
    rx: &mut RxState,
    pkt: &'a mut [u8],
) -> Result<DecapsulateResult<'a>, Error> {
    decapsulate(rx, pkt, &ExternKey, &ExternKey)
}

/// Monomorphized entry point for \`RxState::encode_ack\`.
#[unsafe(no_mangle)]
pub fn call_encode_ack(rx: &RxState, delay: u64, out: &mut [u8]) -> Result<usize, Error> {
    rx.encode_ack(delay, out)
}
EOF

rustc \
    --crate-type=lib \
    --edition=2024 \
    --target=x86_64-unknown-none \
    -C opt-level=2 \
    -C overflow-checks=yes \
    -D missing-docs \
    -D unreachable-pub \
    -D warnings \
    --emit=obj \
    -o "${tmp_dir}/kcheck.o" \
    "${tmp_dir}/kcheck.rs"

if objdump -dr "${tmp_dir}/kcheck.o" | grep -E 'panic|fail|slice_index'; then
    echo "ERROR: panic/fail symbol found in monomorphized qg-engine object (breaks docs/kernel.md §4 rule 3)" >&2
    exit 1
fi

echo "OK: qg-engine compiles via #[path] with zero panic/fail symbols."
