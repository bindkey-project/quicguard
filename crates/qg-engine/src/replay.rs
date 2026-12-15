// SPDX-License-Identifier: GPL-2.0-only

//! Sliding anti-replay window (RFC 6479) and QUIC ACK frame encoding (RFC 9000 §19.3).

use super::error::Error;
use super::pn::MAX_PACKET_NUMBER;
use super::varint;

const FRAME_ACK: u64 = 0x02;

/// Number of `u64` words in the circular bitmap (`32 * 8 = 256` bytes).
const RING_WORDS: usize = 32;
const RING_MASK: usize = RING_WORDS - 1;

/// Effective sliding window size in packets (`31 * 64 = 1984`).
/// One word is kept as guard so the oldest block never aliases the newest block.
pub const WINDOW_SIZE: u64 = ((RING_WORDS - 1) * 64) as u64;

/// Maximum number of additional `(gap, range_len)` pairs emitted in one ACK frame.
const MAX_ACK_RANGES: usize = 8;

/// Maximum distance scanned backwards when building an ACK frame.
const MAX_ACK_SCAN: u64 = 256;

/// Fixed-size sliding anti-replay window.
///
/// Tracks which packet numbers have been authenticated so duplicates and packets older than `WINDOW_SIZE` are rejected with `Error::Replayed`.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    largest: Option<u64>,
    floor: Option<u64>,
    bitmap: [u64; RING_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Creates an empty replay window (no packets received yet).
    pub const fn new() -> Self {
        Self {
            largest: None,
            floor: None,
            bitmap: [0u64; RING_WORDS],
        }
    }

    /// Creates a replay window resuming after an already-authenticated packet number `largest`.
    ///
    /// Every packet number `<= largest` is permanently rejected as replayed, while only
    /// `largest` itself is marked in the bitmap so [`Self::encode_ack`] never acknowledges
    /// packets that may not have arrived before handover (RFC 9000 §21.4).
    pub fn resume(largest: u64) -> Result<Self, Error> {
        if largest >= MAX_PACKET_NUMBER {
            return Err(Error::Malformed);
        }
        let mut win = Self {
            largest: Some(largest),
            floor: Some(largest),
            bitmap: [0u64; RING_WORDS],
        };
        win.set_bit(largest);
        Ok(win)
    }

    /// Returns the largest authenticated packet number recorded so far.
    pub const fn largest(&self) -> Option<u64> {
        self.largest
    }

    /// Checks whether `pn` is acceptable (not a duplicate and not below the window).
    ///
    /// Does not modify state: call [`Self::accept`] only after AEAD authentication succeeds.
    pub fn check(&self, pn: u64) -> Result<(), Error> {
        if self.floor.is_some_and(|floor| pn <= floor) {
            return Err(Error::Replayed);
        }

        let Some(largest) = self.largest else {
            return Ok(());
        };

        if pn > largest {
            return Ok(());
        }

        let diff = largest.wrapping_sub(pn);
        if diff >= WINDOW_SIZE {
            return Err(Error::Replayed);
        }

        if self.is_set(pn) {
            return Err(Error::Replayed);
        }

        Ok(())
    }

    /// Records `pn` as received and advances the sliding window if `pn` > largest.
    ///
    /// Must only called **after** AEAD authentication (`PacketKey::open`) has succeeded.
    pub fn accept(&mut self, pn: u64) {
        if self.floor.is_some_and(|floor| pn <= floor) {
            return;
        }

        match self.largest {
            None => {
                self.largest = Some(pn);
                self.set_bit(pn);
            }
            Some(largest) if pn > largest => {
                let old_block = largest >> 6;
                let new_block = pn >> 6;
                let block_diff = new_block.wrapping_sub(old_block);

                if block_diff >= RING_WORDS as u64 {
                    self.bitmap.fill(0);
                } else {
                    for step in 1..=block_diff {
                        let idx = (old_block.wrapping_add(step) as usize) & RING_MASK;
                        if let Some(word) = self.bitmap.get_mut(idx) {
                            *word = 0;
                        }
                    }
                }

                self.set_bit(pn);
                self.largest = Some(pn);
            }
            Some(largest) => {
                if largest.wrapping_sub(pn) < WINDOW_SIZE {
                    self.set_bit(pn);
                }
            }
        }
    }

    /// Encodes a QUIC `ACK` frame (type `0x02`, RFC 9000 §19.3) into `out`
    /// covering packets received in this window.
    ///
    /// `ack_delay` is passed by the caller (no clock inside `qg-engine`).
    /// Returns the number of bytes written, or `Err(Error::Malformed)` if no
    /// packet has been received yet.
    pub fn encode_ack(&self, ack_delay: u64, out: &mut [u8]) -> Result<usize, Error> {
        let largest = self.largest.ok_or(Error::Malformed)?;

        // Scan backwards from `largest` to build First ACK Range + up to MAX_ACK_RANGES ranges.
        let scan_limit = largest.min(MAX_ACK_SCAN.min(WINDOW_SIZE - 1));
        let min_pn = largest.wrapping_sub(scan_limit);

        // 1. First ACK Range: contiguous received packets below `largest`.
        let mut cursor = largest;
        let mut first_range = 0u64;
        while cursor > min_pn && self.is_set(cursor.wrapping_sub(1)) {
            cursor = cursor.wrapping_sub(1);
            first_range = first_range.wrapping_add(1);
        }

        // 2. Additional (gap, range_len) pairs for out-of-order / loss intervals.
        let mut ranges = [(0u64, 0u64); MAX_ACK_RANGES];
        let mut range_count = 0usize;

        while cursor > min_pn && range_count < MAX_ACK_RANGES {
            // Count contiguous missing packets.
            let mut missing = 0u64;
            while cursor > min_pn && !self.is_set(cursor.wrapping_sub(1)) {
                cursor = cursor.wrapping_sub(1);
                missing = missing.wrapping_add(1);
            }
            if cursor == min_pn || missing == 0 {
                break;
            }

            // Count contiguous received packets in this range.
            let mut received = 0u64;
            while cursor > min_pn && self.is_set(cursor.wrapping_sub(1)) {
                cursor = cursor.wrapping_sub(1);
                received = received.wrapping_add(1);
            }
            if received == 0 {
                break;
            }

            // RFC 9000 §19.3.1: Gap = missing - 1, ACK Range Length = received - 1.
            if let Some(slot) = ranges.get_mut(range_count) {
                *slot = (missing.wrapping_sub(1), received.wrapping_sub(1));
                range_count = range_count.wrapping_add(1);
            }
        }

        // 3. Serialize ACK frames with varints.
        let mut pos = 0usize;
        pos = encode_field(out, pos, FRAME_ACK)?;
        pos = encode_field(out, pos, largest)?;
        pos = encode_field(out, pos, ack_delay)?;
        pos = encode_field(out, pos, range_count as u64)?;
        pos = encode_field(out, pos, first_range)?;

        for &(gap, range_len) in ranges.get(..range_count).unwrap_or(&[]) {
            pos = encode_field(out, pos, gap)?;
            pos = encode_field(out, pos, range_len)?;
        }

        Ok(pos)
    }

    fn is_set(&self, pn: u64) -> bool {
        let idx = ((pn >> 6) as usize) & RING_MASK;
        let bit = 1u64 << (pn & 63);
        self.bitmap.get(idx).is_some_and(|&word| (word & bit) != 0)
    }

    fn set_bit(&mut self, pn: u64) {
        let idx = ((pn >> 6) as usize) & RING_MASK;
        let bit = 1u64 << (pn & 63);
        if let Some(word) = self.bitmap.get_mut(idx) {
            *word |= bit;
        }
    }
}

fn encode_field(out: &mut [u8], pos: usize, val: u64) -> Result<usize, Error> {
    let dst = out.get_mut(pos..).ok_or(Error::BufferTooSmall)?;
    let written = varint::encode(val, dst)?;
    pos.checked_add(written).ok_or(Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_order_and_duplicate_rejection() -> Result<(), Error> {
        let mut win = ReplayWindow::new();
        for pn in 0..10 {
            win.check(pn)?;
            win.accept(pn);
        }
        assert_eq!(win.largest(), Some(9));
        // Any already-received packet is rejected
        assert_eq!(win.check(0), Err(Error::Replayed));
        assert_eq!(win.check(5), Err(Error::Replayed));
        assert_eq!(win.check(9), Err(Error::Replayed));
        Ok(())
    }
    #[test]
    fn out_of_order_and_window_boundary() -> Result<(), Error> {
        let mut win = ReplayWindow::new();
        win.accept(2500);
        // Just inside window: 2500 - 1983 = 517
        let oldest_ok = 2500 - (WINDOW_SIZE - 1);
        win.check(oldest_ok)?;
        win.accept(oldest_ok);
        assert_eq!(win.check(oldest_ok), Err(Error::Replayed));
        // Just outside window: 2500 - 1984 = 516
        assert_eq!(win.check(2500 - WINDOW_SIZE), Err(Error::Replayed));
        Ok(())
    }
    #[test]
    fn large_jump_clears_old_bits() -> Result<(), Error> {
        let mut win = ReplayWindow::new();
        win.accept(5);
        // Jump way past the ring capacity
        win.accept(50_000);
        assert_eq!(win.check(5), Err(Error::Replayed));
        // Packet 49_995 is inside the new window and was never received
        win.check(49_995)?;
        Ok(())
    }
    #[test]
    fn encode_ack_contiguous_and_with_gaps() -> Result<(), Error> {
        let mut win = ReplayWindow::new();
        // Receive 4, 5, (miss 6, 7), 8, 9, 10
        for pn in [4, 5, 8, 9, 10] {
            win.accept(pn);
        }
        let mut buf = [0u8; 32];
        let len = win.encode_ack(0, &mut buf)?;
        // Expected:
        //   0x02 (ACK)
        //   0x0a (largest = 10)
        //   0x00 (ack_delay = 0)
        //   0x01 (range_count = 1)
        //   0x02 (first_range = 2 -> 8..=10)
        //   0x01 (gap = 2 missing - 1 = 1 -> skips 6, 7)
        //   0x01 (range_len = 2 received - 1 = 1 -> 4..=5)
        assert_eq!(&buf[..len], &[0x02, 0x0a, 0x00, 0x01, 0x02, 0x01, 0x01]);
        Ok(())
    }
    #[test]
    fn resume_enforces_floor_and_ack_range() -> Result<(), Error> {
        assert_eq!(
            ReplayWindow::resume(MAX_PACKET_NUMBER).err(),
            Some(Error::Malformed)
        );

        let mut win = ReplayWindow::resume(299)?;
        assert_eq!(win.largest(), Some(299));

        // Everything <= 299 is rejected as replayed.
        assert_eq!(win.check(299), Err(Error::Replayed));
        assert_eq!(win.check(298), Err(Error::Replayed));
        assert_eq!(win.check(0), Err(Error::Replayed));

        // 300 is accepted once, then rejected.
        win.check(300)?;
        win.accept(300);
        assert_eq!(win.check(300), Err(Error::Replayed));

        // Floor stays enforced after accepting 301.
        win.check(301)?;
        win.accept(301);
        assert_eq!(win.check(299), Err(Error::Replayed));
        assert_eq!(win.check(298), Err(Error::Replayed));

        // ACK covers 299..=301 only (largest=301=0x412d, delay=0, count=0, first_range=2).
        let mut ack = [0u8; 16];
        let len = win.encode_ack(0, &mut ack)?;
        assert_eq!(&ack[..len], &[0x02, 0x41, 0x2d, 0x00, 0x00, 0x02]);
        Ok(())
    }
}
