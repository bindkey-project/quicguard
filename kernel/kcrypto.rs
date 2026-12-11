// SPDX-License-Identifier: GPL-2.0

//! Kernel implementations of the engine's crypto traits, and their self-tests.

use crate::engine::crypto::{CryptoError, HeaderKey, PacketKey, MASK_LEN, NONCE_LEN, SAMPLE_LEN};
use core::{ffi::c_void, ptr};
use kernel::{error::to_result, prelude::*};

// Functions provided by qg_crypto.c; must match qg_glue.h exactly.
unsafe extern "C" {
    fn qg_hp_key_new(raw_key: *const u8, out: *mut *mut c_void) -> c_int;
    fn qg_hp_key_free(hp: *mut c_void);
    fn qg_hp_mask(hp: *const c_void, sample: *const u8, mask: *mut u8);
    fn qg_packet_key_new(raw_key: *const u8, out: *mut *mut c_void) -> c_int;
    fn qg_packet_key_free(pk: *mut c_void);
    fn qg_packet_key_log_driver(pk: *const c_void);
    fn qg_packet_key_seal(
        pk: *const c_void,
        nonce: *const u8,
        packet: *mut u8,
        len: c_uint,
        header_len: c_uint,
    ) -> c_int;
    fn qg_packet_key_open(
        pk: *const c_void,
        nonce: *const u8,
        packet: *mut u8,
        len: c_uint,
        header_len: c_uint,
        plain_len: *mut c_uint,
    ) -> c_int;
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
// SAFETY: same reason.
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

/// AES-128-GCM packet protection key (RFC 9001 §5.3), backed by the kernel AEAD API.
pub(crate) struct KernelPacketKey(*mut c_void);

impl KernelPacketKey {
    /// Allocates a synchronous `gcm(aes)` transform and sets the key.
    pub(crate) fn new(raw_key: &[u8; 16]) -> Result<Self> {
        let mut pk = ptr::null_mut();
        // SAFETY: `raw_key` points to 16 readable bytes, and `pk` is a valid place
        // where the C side writes the new pointer.
        to_result(unsafe { qg_packet_key_new(raw_key.as_ptr(), &mut pk) })?;
        Ok(KernelPacketKey(pk))
    }

    /// Logs the kernel implementation in use, e.g. `generic-gcm-aesni`.
    pub(crate) fn log_driver(&self) {
        // SAFETY: `self.0` is a live key from qg_packet_key_new.
        unsafe { qg_packet_key_log_driver(self.0.cast_const()) };
    }
}

impl Drop for KernelPacketKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from qg_packet_key_new and is freed only once, here.
        unsafe { qg_packet_key_free(self.0) };
    }
}

/// Converts a buffer length for the C side, which uses `unsigned int`.
fn c_len(len: usize) -> core::result::Result<c_uint, CryptoError> {
    c_uint::try_from(len).map_err(|_| CryptoError::InvalidLength)
}

/// Maps an errno from qg_packet_key_seal/qg_packet_key_open to the engine's error type.
fn crypto_error(ret: c_int) -> CryptoError {
    if ret == EBADMSG.to_errno() {
        CryptoError::AuthFailed
    } else if ret == EINVAL.to_errno() {
        CryptoError::InvalidLength
    } else {
        CryptoError::Backend
    }
}

impl PacketKey for KernelPacketKey {
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), CryptoError> {
        let len = c_len(packet.len())?;
        let header_len = c_len(header_len)?;
        // SAFETY: `self.0` is a live key, `nonce` has 12 readable bytes and `packet`
        // is `len` writable bytes. The caller must pass linearly mapped memory
        // (kmalloc or skb data), never a stack buffer.
        let ret = unsafe {
            qg_packet_key_seal(
                self.0.cast_const(),
                nonce.as_ptr(),
                packet.as_mut_ptr(),
                len,
                header_len,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(crypto_error(ret))
        }
    }

    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError> {
        let len = c_len(packet.len())?;
        let header_len = c_len(header_len)?;
        let mut plain_len: c_uint = 0;
        // SAFETY: same as `seal`, and `plain_len` is a valid place for the result.
        let ret = unsafe {
            qg_packet_key_open(
                self.0.cast_const(),
                nonce.as_ptr(),
                packet.as_mut_ptr(),
                len,
                header_len,
                &mut plain_len,
            )
        };
        if ret == 0 {
            usize::try_from(plain_len).map_err(|_| CryptoError::InvalidLength)
        } else {
            Err(crypto_error(ret))
        }
    }
}

// SAFETY: the key is set once at creation and only read afterwards; each seal/open
// uses its own request on the stack, so the transform can be shared between CPUs.
unsafe impl Send for KernelPacketKey {}
// SAFETY: same reason.
unsafe impl Sync for KernelPacketKey {}

/// Checks the packet key against a known answer computed with OpenSSL, then checks
/// that `open` restores the plaintext and rejects a modified packet.
/// Key and IV: RFC 9001 Appendix A.2 (client Initial), packet number 2.
pub(crate) fn selftest_packet_key() -> Result {
    const KEY: [u8; 16] = [
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
        0x2d,
    ];
    const NONCE: [u8; NONCE_LEN] = [
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5e,
    ];
    const HEADER: [u8; 10] = [0x41, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x02];
    const PLAINTEXT: [u8; 10] = *b"QuicGuard!";
    const SEALED: [u8; 26] = [
        0x86, 0xc4, 0xe0, 0x1f, 0x91, 0x1d, 0xfe, 0x27, 0x8b, 0x33, 0xd4, 0x48, 0x71, 0xa6, 0x4f,
        0x4a, 0xba, 0x6e, 0xc9, 0xd9, 0xf4, 0xd3, 0x46, 0x02, 0x7f, 0xb9,
    ];

    let pk = KernelPacketKey::new(&KEY)?;

    // Heap buffer: the scatterlist cannot point to the stack (CONFIG_VMAP_STACK).
    let mut buf = KBox::new([0u8; 36], GFP_KERNEL)?;
    let (header, body) = buf.split_at_mut(HEADER.len());
    header.copy_from_slice(&HEADER);
    let (plain, _tag) = body.split_at_mut(PLAINTEXT.len());
    plain.copy_from_slice(&PLAINTEXT);

    let sealed_ok =
        pk.seal(&NONCE, &mut buf[..], HEADER.len()).is_ok() && buf[HEADER.len()..] == SEALED;
    let opened_ok = pk.open(&NONCE, &mut buf[..], HEADER.len()) == Ok(PLAINTEXT.len())
        && buf[HEADER.len()..HEADER.len() + PLAINTEXT.len()] == PLAINTEXT;

    // Restore the sealed packet and modify one header byte: authentication must fail.
    let (header, body) = buf.split_at_mut(HEADER.len());
    header.copy_from_slice(&HEADER);
    body.copy_from_slice(&SEALED);
    buf[0] ^= 0x01;
    let tamper_ok = pk.open(&NONCE, &mut buf[..], HEADER.len()) == Err(CryptoError::AuthFailed);

    if sealed_ok && opened_ok && tamper_ok {
        pr_info!("crypto self-test: packet protection OK\n");
        pk.log_driver();
        Ok(())
    } else {
        pr_err!(
            "crypto self-test: packet protection FAILED (sealed {}, open {}, tamper {})\n",
            sealed_ok,
            opened_ok,
            tamper_ok,
        );
        Err(EINVAL)
    }
}
