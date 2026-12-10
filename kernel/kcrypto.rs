// SPDX-License-Identifier: GPL-2.0

//! Kernel implementations of the engine's crypto traits, and their self-tests.

use crate::engine::crypto::{CryptoError, HeaderKey, MASK_LEN, SAMPLE_LEN};
use core::{ffi::c_void, ptr};
use kernel::{error::to_result, prelude::*};

// Functions provided by qg_crypto.c; must match qg_glue.h exactly.
unsafe extern "C" {
    fn qg_hp_key_new(raw_key: *const u8, out: *mut *mut c_void) -> c_int;
    fn qg_hp_key_free(hp: *mut c_void);
    fn qg_hp_mask(hp: *const c_void, sample: *const u8, mask: *mut u8);
}

/// AES-128 header protection key (RFC 9001 §5.4.3), backed by the kernel AES library.
pub(crate) struct KernelHeaderKey(*mut c_void);

impl KernelHeaderKey {
    /// Prepares the AES key schedule once; `mask()` can then be called from any context.
    pub(crate) fn new(raw_key: &[u8; 16]) -> Result<Self> {
        let mut hp = ptr::null_mut();
        // SAFETY: `raw_key` points to 16 readable bytes, and `hp` is a valid place
        // where the C side writes the new pointer.
        to_result(unsafe { qg_hp_key_new(raw_key.as_ptr(), &mut hp) })?;
        Ok(KernelHeaderKey(hp))
    }
}

impl Drop for KernelHeaderKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from qg_hp_key_new and is freed only once, here.
        unsafe { qg_hp_key_free(self.0) };
    }
}

impl HeaderKey for KernelHeaderKey {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
        let mut mask = [0u8; MASK_LEN];
        // SAFETY: `self.0` is a live key from qg_hp_key_new, `sample` has 16 readable
        // bytes and `mask` has 5 writable bytes, as qg_hp_mask expects.
        unsafe { qg_hp_mask(self.0.cast_const(), sample.as_ptr(), mask.as_mut_ptr()) };
        Ok(mask)
    }
}

// SAFETY: the key is only read after creation (qg_hp_mask takes a const pointer),
// so it can be sent to and shared between CPUs.
unsafe impl Send for KernelHeaderKey {}
// SAFETY: same reason
unsafe impl Sync for KernelHeaderKey {}

/// Checks the header protection key against RFC 9001 Appendix A.2 (client Initial).
pub(crate) fn selftest_header_key() -> Result {
    const HP_KEY: [u8; 16] = [
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    ];
    const SAMPLE: [u8; SAMPLE_LEN] = [
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc,
        0x9b,
    ];
    const MASK: [u8; MASK_LEN] = [0x43, 0x7b, 0x9a, 0xec, 0x36];

    let hp = KernelHeaderKey::new(&HP_KEY)?;
    if hp.mask(&SAMPLE) == Ok(MASK) {
        pr_info!("crypto self-test: header protection OK\n");
        Ok(())
    } else {
        pr_err!("crypto self-test: header protection FAILED\n");
        Err(EINVAL)
    }
}
