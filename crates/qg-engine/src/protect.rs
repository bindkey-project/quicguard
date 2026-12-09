// SPDX-License-Identifier: GPL-2.0-only

//! QUIC 1-RTT nonce construction and header protection (RFC 9001 §5.3 & §5.4).

use super::crypto::{HeaderKey, NONCE_LEN, SAMPLE_LEN};
use super::error::Error;

const HEADER_FORM_MASK: u8 = 0x80;
const LONG_HEADER_MASK: u8 = 0x0f;
const SHORT_HEADER_MASK: u8 = 0x1f;
const PN_LEN_MASK: u8 = 0x03;

///Offset from the start of the packet number field to the 16-byte sample.
const SAMPLE_OFFSET_FROM_PN: usize = 4;

///Builds the 12-byte AEAD nonce by XORing 'iv' with the big-endian 62-bit
pub fn build_nonce(iv: &[u8; NONCE_LEN], packet_number: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *iv;
    let pn_bytes = packet_number.to_be_bytes();
    for (n, p) in nonce[NONCE_LEN - 8..].iter_mut().zip(pn_bytes.iter()) {
        *n ^= *p;
    }
    nonce
}

///Extracts the 16-bytes ciphertext sample starting at 'pn_offset + 4'.
fn extract_sample(packet: &[u8], pn_offset: usize) -> Result<[u8; SAMPLE_LEN], Error> {
    let sample_start = pn_offset
        .checked_add(SAMPLE_OFFSET_FROM_PN)
        .ok_or(Error::Malformed)?;
    let sample_end = sample_start
        .checked_add(SAMPLE_LEN)
        .ok_or(Error::Malformed)?;
    let slice = packet
        .get(sample_start..sample_end)
        .ok_or(Error::Malformed)?;

    let mut sample = [0u8; SAMPLE_LEN];
    sample.copy_from_slice(slice);
    Ok(sample)
}

///Applies QUIC header protection in place
pub fn apply_header_protection(
    packet: &mut [u8],
    pn_offset: usize,
    hp: &impl HeaderKey,
) -> Result<(), Error> {
    let &first = packet.first().ok_or(Error::Malformed)?;

    let pn_len = usize::from(first & PN_LEN_MASK) + 1;
    let pn_end = pn_offset.checked_add(pn_len).ok_or(Error::Malformed)?;

    let sample = extract_sample(packet, pn_offset)?;
    let mask = hp.mask(&sample)?;

    let first_mask = if (first & HEADER_FORM_MASK) != 0 {
        LONG_HEADER_MASK
    } else {
        SHORT_HEADER_MASK
    };

    if let Some(first_byte) = packet.first_mut() {
        *first_byte ^= mask[0] & first_mask;
    }

    let pn_slice = packet.get_mut(pn_offset..pn_end).ok_or(Error::Malformed)?;
    for (b, m) in pn_slice.iter_mut().zip(mask[1..].iter()) {
        *b ^= *m;
    }

    Ok(())
}

///Removes QUIC header protection in place.
pub fn remove_header_protection(
    packet: &mut [u8],
    pn_offset: usize,
    hp: &impl HeaderKey,
) -> Result<usize, Error> {
    let &first = packet.first().ok_or(Error::Malformed)?;
    let sample = extract_sample(packet, pn_offset)?;
    let mask = hp.mask(&sample)?;

    let first_mask = if (first & HEADER_FORM_MASK) != 0 {
        LONG_HEADER_MASK
    } else {
        SHORT_HEADER_MASK
    };

    let unmasked_first = first ^ (mask[0] & first_mask);
    //Read pn_len AFTER unmasking the first byte.
    let pn_len = usize::from(unmasked_first & PN_LEN_MASK) + 1;
    let pn_end = pn_offset.checked_add(pn_len).ok_or(Error::Malformed)?;

    if packet.len() < pn_end {
        return Err(Error::Malformed);
    }

    if let Some(first_byte) = packet.first_mut() {
        *first_byte = unmasked_first;
    }

    let pn_slice = packet.get_mut(pn_offset..pn_end).ok_or(Error::Malformed)?;
    for (b, m) in pn_slice.iter_mut().zip(mask[1..].iter()) {
        *b ^= *m;
    }

    Ok(pn_len)
}

#[cfg(test)]
mod tests {
    use super::super::crypto::{CryptoError, MASK_LEN, PacketKey, TAG_LEN};
    use super::super::header::ShortHeader;
    use super::super::pn::decode_pn;
    use super::*;
    struct Aes128GcmKey(aes_gcm::Aes128Gcm);
    struct Aes128HpKey(aes::Aes128);
    struct ChaChaKey(chacha20poly1305::ChaCha20Poly1305);
    struct ChaChaHpKey([u8; 32]);
    impl PacketKey for Aes128GcmKey {
        fn seal(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<(), CryptoError> {
            use aes_gcm::AeadInPlace;
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }
            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag_out) = packet.split_at_mut(tag_offset);
            let (header, payload) = body.split_at_mut(header_len);
            let tag = self
                .0
                .encrypt_in_place_detached(nonce.into(), header, payload)
                .map_err(|_| CryptoError::Backend)?;
            tag_out.copy_from_slice(&tag);
            Ok(())
        }
        fn open(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<usize, CryptoError> {
            use aes_gcm::AeadInPlace;
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }
            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag) = packet.split_at_mut(tag_offset);
            let (header, payload) = body.split_at_mut(header_len);
            self.0
                .decrypt_in_place_detached(
                    nonce.into(),
                    header,
                    payload,
                    aes_gcm::Tag::from_slice(tag),
                )
                .map_err(|_| CryptoError::AuthFailed)?;
            Ok(payload.len())
        }
    }
    impl HeaderKey for Aes128HpKey {
        fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
            use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
            let mut block = GenericArray::clone_from_slice(sample);
            self.0.encrypt_block(&mut block);
            let mut out = [0u8; MASK_LEN];
            out.copy_from_slice(&block[..MASK_LEN]);
            Ok(out)
        }
    }
    impl PacketKey for ChaChaKey {
        fn seal(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<(), CryptoError> {
            use chacha20poly1305::AeadInPlace;
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }
            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag_out) = packet.split_at_mut(tag_offset);
            let (header, payload) = body.split_at_mut(header_len);
            let tag = self
                .0
                .encrypt_in_place_detached(nonce.into(), header, payload)
                .map_err(|_| CryptoError::Backend)?;
            tag_out.copy_from_slice(&tag);
            Ok(())
        }
        fn open(
            &self,
            nonce: &[u8; NONCE_LEN],
            packet: &mut [u8],
            header_len: usize,
        ) -> Result<usize, CryptoError> {
            use chacha20poly1305::AeadInPlace;
            let min_len = header_len
                .checked_add(TAG_LEN)
                .ok_or(CryptoError::InvalidLength)?;
            if packet.len() < min_len {
                return Err(CryptoError::InvalidLength);
            }
            let tag_offset = packet.len() - TAG_LEN;
            let (body, tag) = packet.split_at_mut(tag_offset);
            let (header, payload) = body.split_at_mut(header_len);
            self.0
                .decrypt_in_place_detached(
                    nonce.into(),
                    header,
                    payload,
                    chacha20poly1305::Tag::from_slice(tag),
                )
                .map_err(|_| CryptoError::AuthFailed)?;
            Ok(payload.len())
        }
    }
    impl HeaderKey for ChaChaHpKey {
        fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
            use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
            let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
            let nonce = &sample[4..16];
            let mut cipher = chacha20::ChaCha20::new((&self.0).into(), nonce.into());
            cipher.seek(u64::from(counter) * 64);
            let mut out = [0u8; MASK_LEN];
            cipher.apply_keystream(&mut out);
            Ok(out)
        }
    }
    #[test]
    fn nonce_matches_rfc9001_vectors() {
        // RFC 9001 Appendix A.2 (pn = 2)
        let iv_a2 = [
            0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
        ];
        assert_eq!(
            build_nonce(&iv_a2, 2),
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5e
            ]
        );
        // RFC 9001 Appendix A.5 (pn = 654360564)
        let iv_a5 = [
            0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44,
        ];
        assert_eq!(
            build_nonce(&iv_a5, 654_360_564),
            [
                0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x6d, 0x41, 0x7e, 0xb0
            ]
        );
    }
    /// Official end-to-end 1-RTT Short Header vector from RFC 9001 Appendix A.5.
    #[test]
    fn rfc9001_appendix_a5_short_header_end_to_end() -> Result<(), Error> {
        use chacha20poly1305::KeyInit;
        let key = ChaChaKey(
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(&[
                0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1, 0xb2, 0x18, 0x20, 0x94, 0xf6, 0x9c,
                0xaa, 0x2e, 0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88, 0x96, 0x0a, 0x7a, 0x98, 0x49, 0x79,
                0xfb, 0x23, 0xe1, 0xc8,
            ])
            .map_err(|_| CryptoError::Backend)?,
        );
        let iv = [
            0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44,
        ];
        let hp = ChaChaHpKey([
            0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc,
            0x8f, 0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b,
            0x0a, 0xb7, 0xa7, 0xa4,
        ]);
        let expected_wire: [u8; 21] = [
            0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57,
            0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
        ];
        // --- Protect (TX) ---
        let mut pkt = [0u8; 21];
        let hdr = ShortHeader {
            spin: false,
            key_phase: false,
            dcid: &[],
            truncated_pn: 0x0000_bff4,
            pn_len: 3,
        };
        let header_len = hdr.build(&mut pkt)?;
        assert_eq!(header_len, 4);
        pkt[header_len] = 0x01; // PING frame
        let nonce = build_nonce(&iv, 654_360_564);
        key.seal(&nonce, &mut pkt, header_len)?;
        apply_header_protection(&mut pkt, 1, &hp)?;
        assert_eq!(pkt, expected_wire);
        // --- Unprotect (RX) ---
        let pn_len = remove_header_protection(&mut pkt, 1, &hp)?;
        assert_eq!(pn_len, 3);
        let (parsed, parsed_hdr_len) = ShortHeader::parse(&pkt, 0)?;
        assert_eq!(parsed_hdr_len, 4);
        let full_pn = decode_pn(Some(654_360_563), parsed.truncated_pn, parsed.pn_len)?;
        assert_eq!(full_pn, 654_360_564);
        let rx_nonce = build_nonce(&iv, full_pn);
        let pt_len = key.open(&rx_nonce, &mut pkt, parsed_hdr_len)?;
        assert_eq!(pt_len, 1);
        assert_eq!(pkt[parsed_hdr_len], 0x01);
        Ok(())
    }
    /// AES-128-GCM + AES-128-ECB short header roundtrip using RFC 9001 Appendix A.2 key material.
    #[test]
    fn aes128_gcm_and_hp_roundtrip() -> Result<(), Error> {
        use aes::cipher::KeyInit as _;
        let key = Aes128GcmKey(
            aes_gcm::Aes128Gcm::new_from_slice(&[
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ])
            .map_err(|_| CryptoError::Backend)?,
        );
        let iv = [
            0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
        ];
        let hp = Aes128HpKey(
            aes::Aes128::new_from_slice(&[
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ])
            .map_err(|_| CryptoError::Backend)?,
        );
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let payload = b"hello quicguard";
        let hdr = ShortHeader {
            spin: false,
            key_phase: false,
            dcid: &dcid,
            truncated_pn: 2,
            pn_len: 1,
        };
        let header_len = 1 + dcid.len() + 1;
        let total_len = header_len + payload.len() + TAG_LEN;
        let mut buf = [0u8; 64];
        let pkt = &mut buf[..total_len];
        assert_eq!(hdr.build(pkt)?, header_len);
        pkt[header_len..header_len + payload.len()].copy_from_slice(payload);
        let nonce = build_nonce(&iv, 2);
        key.seal(&nonce, pkt, header_len)?;
        apply_header_protection(pkt, 1 + dcid.len(), &hp)?;
        // Unprotect
        let pn_len = remove_header_protection(pkt, 1 + dcid.len(), &hp)?;
        assert_eq!(pn_len, 1);
        let (parsed, parsed_hdr_len) = ShortHeader::parse(pkt, dcid.len())?;
        assert_eq!(parsed, hdr);
        let pt_len = key.open(&nonce, pkt, parsed_hdr_len)?;
        assert_eq!(&pkt[parsed_hdr_len..parsed_hdr_len + pt_len], payload);
        Ok(())
    }
}
