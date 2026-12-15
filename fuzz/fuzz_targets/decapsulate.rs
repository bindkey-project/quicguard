#![no_main]

use libfuzzer_sys::fuzz_target;
use qg_engine::crypto::{CryptoError, HeaderKey, MASK_LEN, NONCE_LEN, PacketKey, SAMPLE_LEN, TAG_LEN};
use qg_engine::engine::{ConnectionId, RxState, decapsulate};

/// Identity crypto backend so libFuzzer reaches deep into header parsing,
/// replay window, ACK frame parsing, and MASQUE datagram parsing.
struct IdentityKey;

impl PacketKey for IdentityKey {
    fn seal(
        &self,
        _nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), CryptoError> {
        let min_len = header_len
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::InvalidLength)?;
        if packet.len() < min_len {
            return Err(CryptoError::InvalidLength);
        }
        Ok(())
    }

    fn open(
        &self,
        _nonce: &[u8; NONCE_LEN],
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError> {
        let min_len = header_len
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::InvalidLength)?;
        if packet.len() < min_len {
            return Err(CryptoError::InvalidLength);
        }
        Ok(packet.len() - header_len - TAG_LEN)
    }
}

impl HeaderKey for IdentityKey {
    fn mask(&self, _sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
        Ok([0u8; MASK_LEN])
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }

    // Use a 4-byte CID matching bytes 1..5 of the packet so the fuzzer explores
    // past the DCID check into PN decoding, replay window, ACK and DATAGRAM frames.
    let Ok(cid) = ConnectionId::new(&data[1..5]) else {
        return;
    };
    let Ok(mut rx) = RxState::new(cid, [0u8; NONCE_LEN], 0, None) else {
        return;
    };

    let mut buf = data.to_vec();
    if decapsulate(&mut rx, &mut buf, &IdentityKey, &IdentityKey).is_ok() {
        let mut ack_out = [0u8; 64];
        let _ = rx.encode_ack(0, &mut ack_out);
    }
});
