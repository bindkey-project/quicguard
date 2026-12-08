// SPDX-License-Identifier: GPL-2.0-only

//! QUIC 1-RTT short header build and parse (RFC 9000 §17.3.1).
//!
//! This module handles unprotected short headers only. Header protection
//! (RFC 9001 §5.4) is applied/removed separately before parsing or after building.

use super::error::Error;

/// Maximum length in bytes of a QUIC v1 Connection ID.
pub const MAX_CID_LEN: usize = 20;

const HEADER_FORM_MASK: u8 = 0x80;
const FIXED_BIT: u8 = 0x40;
const SPIN_BIT: u8 = 0x20;
const RESERVED_BIT_MASK: u8 = 0x18;
const KEY_PHASE_BIT: u8 = 0x04;
const PN_LEN_MASK: u8 = 0x03;

/// Unprotected QUIC 1-RTT short header
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortHeader<'a> {
    /// Latency spin bit (RFC 9000 §17.4).
    pub spin: bool,
    /// Key phase bit (RFC 9001 §6).
    pub key_phase: bool,
    /// Destination Connection ID (`0..=MAX_CID_LEN` bytes).
    pub dcid: &'a [u8],
    /// Truncated packet number (lowest `pn_len` bytes are written/read in big-endian).
    pub truncated_pn: u32,
    /// Encoded packet number length in bytes (`1..=4`).
    pub pn_len: usize,
}

impl<'a> ShortHeader<'a> {
    ///Encodes this unprotected short header into the start of 'out'.
    pub fn build(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.dcid.len() > MAX_CID_LEN || !(1..=4).contains(&self.pn_len) {
            return Err(Error::Malformed);
        }

        let header_len = 1usize
            .checked_add(self.dcid.len())
            .and_then(|n| n.checked_add(self.pn_len))
            .ok_or(Error::Malformed)?;

        let Some(dst) = out.get_mut(..header_len) else {
            return Err(Error::BufferTooSmall);
        };

        let mut first = FIXED_BIT | ((self.pn_len as u8) - 1);
        if self.spin {
            first |= SPIN_BIT;
        }
        if self.key_phase {
            first |= KEY_PHASE_BIT;
        }

        let (first_slot, rest) = dst.split_at_mut(1);
        first_slot[0] = first;

        let (dcid_slot, pn_slot) = rest.split_at_mut(self.dcid.len());
        dcid_slot.copy_from_slice(self.dcid);

        let pn_bytes = self.truncated_pn.to_be_bytes();
        let pn_start = 4 - self.pn_len;
        let pn_src = pn_bytes.get(pn_start..).ok_or(Error::Malformed)?;
        pn_slot.copy_from_slice(pn_src);

        Ok(header_len)
    }

    ///Parses an unprotected short header from the start of 'buf'.
    pub fn parse(buf: &'a [u8], dcid_len: usize) -> Result<(Self, usize), Error> {
        if dcid_len > MAX_CID_LEN {
            return Err(Error::Malformed);
        }

        let &first = buf.first().ok_or(Error::Malformed)?;

        //Must be a short header (form=0), fixed bit=1, and reserved bits=0.
        if (first & HEADER_FORM_MASK) != 0
            || (first & FIXED_BIT) == 0
            || (first & RESERVED_BIT_MASK) != 0
        {
            return Err(Error::Malformed);
        }

        let spin = (first & SPIN_BIT) != 0;
        let key_phase = (first & KEY_PHASE_BIT) != 0;
        let pn_len = usize::from(first & PN_LEN_MASK) + 1;

        let dcid_end = 1usize.checked_add(dcid_len).ok_or(Error::Malformed)?;
        let header_len = dcid_end.checked_add(pn_len).ok_or(Error::Malformed)?;

        let dcid = buf.get(1..dcid_end).ok_or(Error::Malformed)?;
        let pn_slice = buf.get(dcid_end..header_len).ok_or(Error::Malformed)?;

        let mut truncated_pn = 0u32;
        for &b in pn_slice {
            truncated_pn = (truncated_pn << 8) | u32::from(b);
        }
        let header = Self {
            spin,
            key_phase,
            dcid,
            truncated_pn,
            pn_len,
        };

        Ok((header, header_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn build_and_parse_roundtrip() -> Result<(), Error> {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let hdr = ShortHeader {
            spin: true,
            key_phase: true,
            dcid: &dcid,
            truncated_pn: 0x1234,
            pn_len: 2,
        };
        let mut buf = [0u8; 32];
        let len = hdr.build(&mut buf)?;
        assert_eq!(len, 1 + dcid.len() + 2);
        // 0b0110_0101 = 0x65 (fixed=1, spin=1, reserved=00, key_phase=1, pn_len-1=01)
        assert_eq!(buf[0], 0x65);
        assert_eq!(&buf[1..9], &dcid);
        assert_eq!(&buf[9..11], &[0x12, 0x34]);
        let (parsed, parsed_len) = ShortHeader::parse(&buf[..len], dcid.len())?;
        assert_eq!(parsed_len, len);
        assert_eq!(parsed, hdr);
        Ok(())
    }
    #[test]
    fn all_pn_lengths() -> Result<(), Error> {
        let dcid = [0xaa, 0xbb, 0xcc, 0xdd];
        let cases = [
            (1, 0x0000_0042),
            (2, 0x0000_9b32),
            (3, 0x0012_3456),
            (4, 0xdead_beef),
        ];
        for (pn_len, truncated_pn) in cases {
            let hdr = ShortHeader {
                spin: false,
                key_phase: false,
                dcid: &dcid,
                truncated_pn,
                pn_len,
            };
            let mut buf = [0u8; 32];
            let len = hdr.build(&mut buf)?;
            let (parsed, parsed_len) = ShortHeader::parse(&buf[..len], dcid.len())?;
            assert_eq!(parsed_len, len);
            assert_eq!(parsed, hdr);
        }
        Ok(())
    }
    #[test]
    fn rejects_invalid_headers() {
        // Empty buffer
        assert_eq!(ShortHeader::parse(&[], 4), Err(Error::Malformed));
        // Long header (form bit = 1)
        assert_eq!(
            ShortHeader::parse(&[0xc0, 1, 2, 3, 4, 5], 4),
            Err(Error::Malformed)
        );
        // Fixed bit = 0
        assert_eq!(
            ShortHeader::parse(&[0x00, 1, 2, 3, 4, 5], 4),
            Err(Error::Malformed)
        );
        // Non-zero reserved bits (0x18)
        assert_eq!(
            ShortHeader::parse(&[0x48, 1, 2, 3, 4, 5], 4),
            Err(Error::Malformed)
        );
        // Truncated packet (needs 1 + 4 + 2 = 7 bytes, only 6 provided)
        assert_eq!(
            ShortHeader::parse(&[0x41, 1, 2, 3, 4, 5], 4),
            Err(Error::Malformed)
        );
        // CID too long (> 20)
        assert_eq!(
            ShortHeader::parse(&[0x40; 32], MAX_CID_LEN + 1),
            Err(Error::Malformed)
        );
        // Buffer too small on build
        let hdr = ShortHeader {
            spin: false,
            key_phase: false,
            dcid: &[1, 2, 3, 4],
            truncated_pn: 1,
            pn_len: 1,
        };
        let mut small = [0u8; 5]; // needs 6
        assert_eq!(hdr.build(&mut small), Err(Error::BufferTooSmall));
    }
}
