// SPDX-License-Identifier: GPL-2.0-only

//! QUIC packet number encoding and decoding (RFC 9000 §17.1, Appendix A.2 & A.3).

use super::error::Error;

///Maximum valid QUIC packet number
pub const MAX_PACKET_NUMBER: u64 = (1 << 62) - 1;

///Chooses the encoded byte length ('1..4=).
pub fn encode_pn(full_pn: u64, largest_acked: Option<u64>) -> Result<(u32, usize), Error> {
    if full_pn > MAX_PACKET_NUMBER {
        return Err(Error::Malformed);
    }

    let num_unacked = match largest_acked {
        Some(acked) => {
            if full_pn <= acked {
                return Err(Error::Malformed);
            }
            full_pn - acked
        }
        None => full_pn.checked_add(1).ok_or(Error::Malformed)?,
    };

    //Range 2^(8 * pn_len) must be strictly greater than 2 * num_unacked.
    let pn_len = if num_unacked < (1 << 7) {
        1
    } else if num_unacked < (1 << 15) {
        2
    } else if num_unacked < (1 << 23) {
        3
    } else if num_unacked < (1 << 31) {
        4
    } else {
        return Err(Error::Malformed);
    };

    let mask = if pn_len == 4 {
        u32::MAX
    } else {
        (1u32 << (pn_len * 8)) - 1
    };

    Ok(((full_pn as u32) & mask, pn_len))
}

///Reconstruct the full 62-bit packet number from a 'truncated_pn' of 'pn_len' bytes
pub fn decode_pn(largest_pn: Option<u64>, truncated_pn: u32, pn_len: usize) -> Result<u64, Error> {
    if !(1..=4).contains(&pn_len) {
        return Err(Error::Malformed);
    }

    let expected_pn = match largest_pn {
        Some(largest) => {
            if largest >= MAX_PACKET_NUMBER {
                return Err(Error::Malformed);
            }
            largest + 1
        }
        None => 0,
    };

    let pn_nbits = pn_len * 8;
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;

    let truncated = u64::from(truncated_pn);
    if truncated > pn_mask {
        return Err(Error::Malformed);
    }

    let candidate_pn = (expected_pn & !pn_mask) | truncated;
    if expected_pn
        .checked_sub(pn_hwin)
        .is_some_and(|low| candidate_pn <= low)
        && candidate_pn < (1u64 << 62) - pn_win
    {
        return Ok(candidate_pn + pn_win);
    }

    if candidate_pn > expected_pn.saturating_add(pn_hwin) && candidate_pn >= pn_win {
        return Ok(candidate_pn - pn_win);
    }

    Ok(candidate_pn)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Official test vector from RFC 9000 Appendix A.3.
    #[test]
    fn rfc9000_appendix_a3_vector() -> Result<(), Error> {
        let decoded = decode_pn(Some(0xa82f_30ea), 0x9b32, 2)?;
        assert_eq!(decoded, 0xa82f_9b32);
        Ok(())
    }
    #[test]
    fn decode_first_packet_without_underflow() -> Result<(), Error> {
        assert_eq!(decode_pn(None, 0, 1)?, 0);
        assert_eq!(decode_pn(None, 5, 1)?, 5);
        assert_eq!(decode_pn(Some(0), 1, 1)?, 1);
        Ok(())
    }
    #[test]
    fn decode_wrap_around_up_and_down() -> Result<(), Error> {
        // Wrap-around upward across 16-bit boundary
        assert_eq!(decode_pn(Some(0xa82f_f000), 0x0010, 2)?, 0xa830_0010);
        // Out-of-order packet from before the 16-bit boundary (wrap-around downward)
        assert_eq!(decode_pn(Some(0xa830_0010), 0xff00, 2)?, 0xa82f_ff00);
        Ok(())
    }
    #[test]
    fn encode_and_decode_roundtrip() -> Result<(), Error> {
        let cases = [
            (0, None, 1),
            (1, Some(0), 1),
            (126, Some(0), 1),
            (128, Some(0), 2),
            (0x00ac_5c02 + 0x100, Some(0x00ac_5c02), 2),
            (0x007f_ffff, Some(0), 3),
            (0x0100_0000, Some(0), 4),
        ];
        for (full_pn, largest_acked, expected_len) in cases {
            let (trunc, len) = encode_pn(full_pn, largest_acked)?;
            assert_eq!(len, expected_len);
            let decoded = decode_pn(largest_acked, trunc, len)?;
            assert_eq!(decoded, full_pn);
        }
        Ok(())
    }
    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(
            encode_pn(MAX_PACKET_NUMBER + 1, None),
            Err(Error::Malformed)
        );
        assert_eq!(encode_pn(10, Some(10)), Err(Error::Malformed));
        assert_eq!(decode_pn(None, 0, 0), Err(Error::Malformed));
        assert_eq!(decode_pn(None, 0, 5), Err(Error::Malformed));
        assert_eq!(decode_pn(None, 0x100, 1), Err(Error::Malformed));
    }
}
