// SPDX-License-Identifier: GPL-2.0-only

//! QUIC variable-length integer encoding and decoding (RFC 9000 §16).

use super::error::Error;

///Maximum valued representable as a QUIC varint.
pub const MAX_VARINT: u64 = (1 << 62) - 1;

///Returns the encoded byte length of 'val',
pub const fn encoded_len(val: u64) -> Result<usize, Error> {
    if val < (1 << 6) {
        Ok(1)
    } else if val < (1 << 14) {
        Ok(2)
    } else if val < (1 << 30) {
        Ok(4)
    } else if val <= MAX_VARINT {
        Ok(8)
    } else {
        Err(Error::Malformed)
    }
}

///Encodes 'val' as a QUIC varint into the start of 'out'.
///
/// Returns the number of bytes written (1, 2, 4, 8).
pub fn encode(val: u64, out: &mut [u8]) -> Result<usize, Error> {
    let len = encoded_len(val)?;
    let Some(dst) = out.get_mut(..len) else {
        return Err(Error::BufferTooSmall);
    };

    match len {
        1 => {
            dst.copy_from_slice(&[val as u8]);
        }
        2 => {
            let bytes = ((val as u16) | (0b01 << 14)).to_be_bytes();
            dst.copy_from_slice(&bytes);
        }
        4 => {
            let bytes = ((val as u32) | (0b10 << 30)).to_be_bytes();
            dst.copy_from_slice(&bytes);
        }
        8 => {
            let bytes = (val | (0b11 << 62)).to_be_bytes();
            dst.copy_from_slice(&bytes);
        }
        _ => return Err(Error::Malformed),
    }

    Ok(len)
}

///Decodes a QUIC varint from the start of 'buf'.
pub fn decode(buf: &[u8]) -> Result<(u64, usize), Error> {
    let &first = buf.first().ok_or(Error::Malformed)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len).ok_or(Error::Malformed)?;

    let mut val = u64::from(first & 0x3f);
    for &b in bytes.get(1..).ok_or(Error::Malformed)? {
        val = (val << 8) | u64::from(b);
    }

    Ok((val, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    ///Official test vectors from RFC Appendix A.1
    #[test]
    fn rfc9000_appendix_a1_vectors() -> Result<(), Error> {
        let cases: &[(&[u8], u64)] = &[
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];

        for &(expected_bytes, expected_val) in cases {
            let (decoded, consumed) = decode(expected_bytes)?;
            assert_eq!(decoded, expected_val);
            assert_eq!(consumed, expected_bytes.len());

            let mut out = [0u8; 8];
            let written = encode(expected_val, &mut out)?;
            assert_eq!(written, expected_bytes.len());
            assert_eq!(&out[..written], expected_bytes);
        }

        let (decoded, consumed) = decode(&[0x40, 0x25])?;
        assert_eq!(decoded, 37);
        assert_eq!(consumed, 2);

        Ok(())
    }

    #[test]
    fn boundary_values_roundtrip() -> Result<(), Error> {
        let boundaries = [
            (0, 1),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (MAX_VARINT, 8),
        ];

        for (val, expected_len) in boundaries {
            let mut buf = [0u8; 8];
            let written = encode(val, &mut buf)?;
            assert_eq!(written, expected_len);

            let (decoded, consumed) = decode(&buf[..written])?;
            assert_eq!(decoded, val);
            assert_eq!(consumed, expected_len);
        }

        Ok(())
    }

    #[test]
    fn error_cases() {
        let mut buf = [0u8; 8];
        assert_eq!(encode(MAX_VARINT + 1, &mut buf), Err(Error::Malformed));
        assert_eq!(encode(64, &mut buf[..1]), Err(Error::BufferTooSmall));
        assert_eq!(decode(&[]), Err(Error::Malformed));
        // Prefix 0b01 expects 2 bytes, only 1 provided
        assert_eq!(decode(&[0x40]), Err(Error::Malformed));
        // Prefix 0b11 expects 8 bytes, only 4 provided
        assert_eq!(decode(&[0xc0, 0x00, 0x00, 0x00]), Err(Error::Malformed));
    }
}
