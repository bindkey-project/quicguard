// SPDX-License-Identifier: GPL-2.0-only
//! Cryptographic traits for QUIC 1-RTT packet and header protection (RFC 9001 §5).
//!
//! `qg-engine` is `#![no_std]` with no dependencies, so it cannot implement the
//! ciphers itself: the kernel module implements these traits using the Linux
//! crypto API (with AES-NI), and unit tests implement them using userland crates.

/// Length in bytes of an AEAD authentication tag
pub const TAG_LEN: usize = 16;

/// Length in bytes of an AEAD nonce
pub const NONCE_LEN: usize = 12;

/// Length in bytes of the ciphertext sample used for header protection
pub const SAMPLE_LEN: usize = 16;

/// Length in bytes of the mask returned by header protection
pub const MASK_LEN: usize = 5;

/// Errors returned by a cryptographic backend
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The packet buffer is too short to hold `header_len + TAG_LEN` bytes.
    InvalidLength,
    /// AEAD tag verification failed (corrupted or forged packet).
    AuthFailed,
    /// The underlying crypto backend failed (e.g. kernel crypto API error).
    Backend,
}

/// AEAD packet protection
pub trait PacketKey {
    /// Encrypts in place
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), CryptoError>;

    /// Decrypts and authenticates in place
    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError>;
}

/// Header protection
pub trait HeaderKey {
    /// Returns the 5-byte header protection mask for `sample`.
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dummy XOR backend verify the trait contract in unit tests.
    struct MockKey(u8);

    impl PacketKey for MockKey {
        fn seal(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<(), CryptoError> {
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }

            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag) = packet.split_at_mut(tag_offset);
            let (_, payload) = body.split_at_mut(header_len);

            for b in payload.iter_mut() {
                *b ^= self.0 ^ nonce[0];
            }
            tag.fill(self.0);
            Ok(())
        }

        fn open(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<usize, CryptoError> {
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }

            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag) = packet.split_at_mut(tag_offset);
            if tag.iter().any(|&b| b != self.0) {
                return Err(CryptoError::AuthFailed);
            }

            let (_, payload) = body.split_at_mut(header_len);
            for b in payload.iter_mut() {
                *b ^= self.0 ^ nonce[0];
            }
            Ok(payload.len())
        }
    }

    impl HeaderKey for MockKey {
        fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
            Ok([
                sample[0] ^ self.0,
                sample[1] ^ self.0,
                sample[2] ^ self.0,
                sample[3] ^ self.0,
                sample[4] ^ self.0,
            ])
        }
    }

    #[test]
    fn seal_open_roundtrip() -> Result<(), CryptoError> {
        let key = MockKey(0x5a);
        let nonce = [0x11; NONCE_LEN];
        let header_len = 4;

        // 4 bytes header + 5 bytes payload + 16 bytes tag room
        let mut buf = [0u8; 4 + 5 + TAG_LEN];
        buf[..4].copy_from_slice(&[0x40, 0xaa, 0xbb, 0x01]);
        buf[4..9].copy_from_slice(b"hello");

        key.seal(&nonce, &mut buf, header_len)?;
        assert_eq!(&buf[..4], &[0x40, 0xaa, 0xbb, 0x01]);
        assert_ne!(&buf[4..9], b"hello");

        let pt_len = key.open(&nonce, &mut buf, header_len)?;
        assert_eq!(pt_len, 5);
        assert_eq!(&buf[4..9], b"hello");
        Ok(())
    }

    #[test]
    fn open_rejects_bad_and_short_buffer() -> Result<(), CryptoError> {
        let key = MockKey(0x5a);
        let nonce = [0u8; NONCE_LEN];

        let mut short = [0u8; TAG_LEN];
        assert_eq!(
            key.seal(&nonce, &mut short, 1),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            key.open(&nonce, &mut short, 1),
            Err(CryptoError::InvalidLength)
        );

        let mut buf = [0u8; 4 + 3 + TAG_LEN];
        key.seal(&nonce, &mut buf, 4)?;
        buf[4 + 3] ^= 0xff; // corrupt tag
        assert_eq!(key.open(&nonce, &mut buf, 4), Err(CryptoError::AuthFailed));
        Ok(())
    }

    #[test]
    fn header_mask_length() -> Result<(), CryptoError> {
        let hp = MockKey(0xff);
        let mask = hp.mask(&[0x00; SAMPLE_LEN])?;
        assert_eq!(mask, [0xff; MASK_LEN]);
        Ok(())
    }
}
