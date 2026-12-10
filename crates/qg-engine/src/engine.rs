// SPDX-License-Identifier: GPL-2.0-only

//! QUIC 1-RTT + MASQUE CONNECT-IP packet encapsulation and decapsulation
//! (RFC 9000 §17.3.1, RFC 9221, RFC 9297 §2.1, RFC 9484 §6).

use super::crypto::{HeaderKey, NONCE_LEN, PacketKey, TAG_LEN};
use super::error::Error;
use super::header::{MAX_CID_LEN, ShortHeader};
use super::pn::{MAX_PACKET_NUMBER, decode_pn, encode_pn};
use super::protect::{apply_header_protection, build_nonce, remove_header_protection};
use super::replay::ReplayWindow;
use super::varint;

const FRAME_PADDING: u64 = 0x00;
const FRAME_PING: u64 = 0x01;
const FRAME_DATAGRAM_NO_LEN: u64 = 0x30;
const FRAME_DATAGRAM_WITH_LEN: u64 = 0x31;

///MASQUE CONNECT-IP Context ID for raw packets.
const CONNECT_IP_CONTEXT_ID: u64 = 0;

/// Fixed-capacity QUIC COnnection ID (`0..=20` bytes, no heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionId {
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl ConnectionId {
    ///Creates a `ConnectionId` from a byte slice (`0..=20` bytes).
    pub fn new(slice: &[u8]) -> Result<Self, Error> {
        if slice.len() > MAX_CID_LEN {
            return Err(Error::Malformed);
        }
        let mut bytes = [0u8; MAX_CID_LEN];
        if let Some(dst) = bytes.get_mut(..slice.len()) {
            dst.copy_from_slice(slice);
        }
        Ok(Self {
            bytes,
            len: slice.len() as u8,
        })
    }

    ///Returns the Connection ID bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Returns the length in bytes of this Connection ID.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    ///Returns `true` if the Connection ID is empty (0 bytes).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Everything the send path touches for each packet.
///
/// Not thread-safe by design: the caller holds the TX lock.
#[derive(Debug, Clone)]
pub struct TxState {
    peer_cid: ConnectionId,
    next_pn: u64,
    largest_acked: Option<u64>,
    iv: [u8; NONCE_LEN],
    key_phase: bool,
    quarter_stream_id: u64,
}

impl TxState {
    /// Creates a new TX state for a 1-RTT MASQUE CONNECT-IP tunnel.
    pub fn new(
        peer_cid: ConnectionId,
        iv: [u8; NONCE_LEN],
        quarter_stream_id: u64,
        initial_pn: u64,
    ) -> Result<Self, Error> {
        if initial_pn > MAX_PACKET_NUMBER || quarter_stream_id > varint::MAX_VARINT {
            return Err(Error::Malformed);
        }
        Ok(Self {
            peer_cid,
            next_pn: initial_pn,
            largest_acked: None,
            iv,
            key_phase: false,
            quarter_stream_id,
        })
    }

    /// Returns the next packet number that will be used on send.
    pub fn next_pn(&self) -> u64 {
        self.next_pn
    }

    ///Updates the largest acknowledged packet number (used for PN truncation).
    pub fn set_largest_acked(&mut self, pn: u64) {
        self.largest_acked = Some(match self.largest_acked {
            Some(cur) if cur >= pn => cur,
            _ => pn,
        });
    }
}

///Everything the receive path touches for each packet.
///
/// Not thread-safe by design: the caller holds the RX lock.
#[derive(Debug, Clone)]
pub struct RxState {
    local_cid: ConnectionId,
    replay: ReplayWindow,
    iv: [u8; NONCE_LEN],
    quarter_stream_id: u64,
}

impl RxState {
    /// Creates a new RX state for a 1-RTT MASQUE CONNECT-IP tunnel.
    pub fn new(
        local_cid: ConnectionId,
        iv: [u8; NONCE_LEN],
        quarter_stream_id: u64,
    ) -> Result<Self, Error> {
        if quarter_stream_id > varint::MAX_VARINT {
            return Err(Error::Malformed);
        }
        Ok(Self {
            local_cid,
            replay: ReplayWindow::new(),
            iv,
            quarter_stream_id,
        })
    }

    /// Returns the largest authenticated packet number received so far.
    pub fn largest_pn(&self) -> Option<u64> {
        self.replay.largest()
    }

    /// Encodes a QUIC ACK frame (type `0x02`) covering received packets.
    pub fn encode_ack(&self, ack_delay: u64, out: &mut [u8]) -> Result<usize, Error> {
        self.replay.encode_ack(ack_delay, out)
    }
}

/// Outcome of decapsulating one incoming QUIC 1-RTT UDP payload.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// An inner IP packet to inject into `qg0`.
    IpPacket(&'a [u8]),
    /// Frames the kernel data path does not handle (STREAm, NEW_CONNECTION_ID, CONNECTION_CLOSE, etc.): forward to the userspace daemon over netlink.
    ToDaemon(&'a [u8]),
    /// Nothing to do (PADDING/PING only).
    Nothing,
}

/// Send path: wraps one IP packet into a protected QUIC 1-RTT packet.
///
/// Writes the full UDP payload (`short_header || encrypted(DATAGRAM) || tag`) into `out` and returns its length in bytes.
pub fn encapsulate(
    tx: &mut TxState,
    ip_packet: &[u8],
    out: &mut [u8],
    key: &impl PacketKey,
    hp: &impl HeaderKey,
) -> Result<usize, Error> {
    if tx.next_pn > MAX_PACKET_NUMBER {
        return Err(Error::Malformed);
    }

    let full_pn = tx.next_pn;
    let (truncated_pn, pn_len) = encode_pn(full_pn, tx.largest_acked)?;

    let qsid_len = varint::encoded_len(tx.quarter_stream_id)?;
    let ctx_len = varint::encoded_len(CONNECT_IP_CONTEXT_ID)?;
    let dgram_frame_len = 1usize
        .checked_add(qsid_len)
        .and_then(|n| n.checked_add(ctx_len))
        .and_then(|n| n.checked_add(ip_packet.len()))
        .ok_or(Error::Malformed)?;

    // RFC 9001 §5.4.2: header protection needs 16-byte sample starting at pn_offset + 4,
    // so `pn_len + plaintext_len >= 4`. Add leading PADDING (0x00) if needed.
    let pad_len = 4usize.saturating_sub(pn_len.saturating_add(dgram_frame_len));
    let plaintext_len = pad_len
        .checked_add(dgram_frame_len)
        .ok_or(Error::Malformed)?;

    let header = ShortHeader {
        spin: false,
        key_phase: tx.key_phase,
        dcid: tx.peer_cid.as_slice(),
        truncated_pn,
        pn_len,
    };

    let pn_offset = 1usize
        .checked_add(tx.peer_cid.len())
        .ok_or(Error::Malformed)?;
    let header_len = pn_offset.checked_add(pn_len).ok_or(Error::Malformed)?;
    let total_len = header_len
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or(Error::Malformed)?;

    let Some(pkt) = out.get_mut(..total_len) else {
        return Err(Error::BufferTooSmall);
    };

    //1. Write unprotected short header.
    let written_hdr = header.build(pkt)?;
    if written_hdr != header_len {
        return Err(Error::Malformed);
    }

    // 2. Write optionnal leading PADDING, then DATAGRAM (0x30), QSID, COntext ID, IP packet.
    let mut pos = header_len;
    if pad_len > 0 {
        let pad_end = pos.checked_add(pad_len).ok_or(Error::Malformed)?;
        pkt.get_mut(pos..pad_end)
            .ok_or(Error::BufferTooSmall)?
            .fill(0);
        pos = pad_end;
    }

    let frame_written = varint::encode(
        FRAME_DATAGRAM_NO_LEN,
        pkt.get_mut(pos..).ok_or(Error::BufferTooSmall)?,
    )?;
    pos = pos.checked_add(frame_written).ok_or(Error::Malformed)?;

    let qsid_written = varint::encode(
        tx.quarter_stream_id,
        pkt.get_mut(pos..).ok_or(Error::BufferTooSmall)?,
    )?;
    pos = pos.checked_add(qsid_written).ok_or(Error::Malformed)?;

    let ctx_written = varint::encode(
        CONNECT_IP_CONTEXT_ID,
        pkt.get_mut(pos..).ok_or(Error::BufferTooSmall)?,
    )?;
    pos = pos.checked_add(ctx_written).ok_or(Error::Malformed)?;

    pkt.get_mut(pos..)
        .and_then(|rest| rest.get_mut(..ip_packet.len()))
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(ip_packet);

    // AEAD seal in place, then apply header protection

    let nonce = build_nonce(&tx.iv, full_pn);
    key.seal(&nonce, pkt, header_len)?;
    apply_header_protection(pkt, pn_offset, hp)?;

    //4. Advance packet number only after everything succeded.
    tx.next_pn = full_pn.checked_add(1).ok_or(Error::Malformed)?;
    Ok(total_len)
}

/// Receive path: unprotects one QUIC 1-RTT UDP payload in place and returns what to do with it.
pub fn decapsulate<'a>(
    rx: &mut RxState,
    udp_payload: &'a mut [u8],
    key: &impl PacketKey,
    hp: &impl HeaderKey,
) -> Result<Event<'a>, Error> {
    let pn_offset = 1usize
        .checked_add(rx.local_cid.len())
        .ok_or(Error::Malformed)?;

    // 1. Remove header protection
    let _pn_len = remove_header_protection(udp_payload, pn_offset, hp)?;

    // 2. Parse unprotected short header and verify DCID.
    let (hdr, header_len) = ShortHeader::parse(udp_payload, rx.local_cid.len())?;
    if hdr.dcid != rx.local_cid.as_slice() {
        return Err(Error::UnknownConnectionId);
    }

    // 3. Reconstruct full PN, compute nonce, and AEAD-open in place.
    let full_pn = decode_pn(rx.replay.largest(), hdr.truncated_pn, hdr.pn_len)?;
    rx.replay.check(full_pn)?;
    let nonce = build_nonce(&rx.iv, full_pn);
    let pt_len = key.open(&nonce, udp_payload, header_len)?;

    // 4. Packet is now authenticated: safe to update RX state.
    rx.replay.accept(full_pn);

    let pt_end = header_len.checked_add(pt_len).ok_or(Error::Malformed)?;
    let plaintext = udp_payload
        .get(header_len..pt_end)
        .ok_or(Error::Malformed)?;

    parse_frames(plaintext, rx.quarter_stream_id)
}

/// Parses decrypted QUIC 1-RTT frames and extracts an HTTP/3 CONNECT-IP datagram if present.
fn parse_frames(plaintext: &[u8], expected_qsid: u64) -> Result<Event<'_>, Error> {
    let mut pos = 0usize;

    // Skip leading PADDING (0x00) and PING (0x01) frames.
    while let Some(rest) = plaintext.get(pos..) {
        if rest.is_empty() {
            return Ok(Event::Nothing);
        }
        let (frame_type, consumed) = varint::decode(rest)?;
        match frame_type {
            FRAME_PADDING | FRAME_PING => {
                pos = pos.checked_add(consumed).ok_or(Error::Malformed)?;
            }
            FRAME_DATAGRAM_NO_LEN => {
                let dgram_start = pos.checked_add(consumed).ok_or(Error::Malformed)?;
                let dgram = plaintext.get(dgram_start..).ok_or(Error::Malformed)?;
                return parse_masque_datagram(dgram, expected_qsid, plaintext);
            }
            FRAME_DATAGRAM_WITH_LEN => {
                let after_type = pos.checked_add(consumed).ok_or(Error::Malformed)?;
                let rest_len = plaintext.get(after_type..).ok_or(Error::Malformed)?;
                let (dgram_len_u64, len_bytes) = varint::decode(rest_len)?;
                let dgram_len = usize::try_from(dgram_len_u64).map_err(|_| Error::Malformed)?;
                let dgram_start = after_type.checked_add(len_bytes).ok_or(Error::Malformed)?;
                let dgram_end = dgram_start.checked_add(dgram_len).ok_or(Error::Malformed)?;
                let dgram = plaintext
                    .get(dgram_start..dgram_end)
                    .ok_or(Error::Malformed)?;
                return parse_masque_datagram(dgram, expected_qsid, plaintext);
            }
            _ => {
                return Ok(Event::ToDaemon(plaintext));
            }
        }
    }

    Ok(Event::Nothing)
}

///Parses an HTTP/3 MASQUE CONNECT-IP datagram payload (`Quarter Stream ID | Context ID | IP`).
fn parse_masque_datagram<'a>(
    dgram: &'a [u8],
    expected_qsid: u64,
    full_plaintext: &'a [u8],
) -> Result<Event<'a>, Error> {
    let (qsid, qsid_len) = varint::decode(dgram)?;
    if qsid != expected_qsid {
        return Ok(Event::ToDaemon(full_plaintext));
    }

    let after_qsid = dgram.get(qsid_len..).ok_or(Error::Malformed)?;
    let (ctx_id, ctx_len) = varint::decode(after_qsid)?;
    if ctx_id != CONNECT_IP_CONTEXT_ID {
        return Err(Error::Malformed);
    }

    let ip_packet = after_qsid.get(ctx_len..).ok_or(Error::Malformed)?;
    Ok(Event::IpPacket(ip_packet))
}

#[cfg(test)]
mod tests {
    use super::super::crypto::{CryptoError, MASK_LEN, SAMPLE_LEN};
    use super::*;
    struct TestAesKey(aes_gcm::Aes128Gcm);
    struct TestHpKey(aes::Aes128);
    impl PacketKey for TestAesKey {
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
    impl HeaderKey for TestHpKey {
        fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; MASK_LEN], CryptoError> {
            use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
            let mut block = GenericArray::clone_from_slice(sample);
            self.0.encrypt_block(&mut block);
            let mut out = [0u8; MASK_LEN];
            out.copy_from_slice(&block[..MASK_LEN]);
            Ok(out)
        }
    }
    fn test_keys() -> Result<(TestAesKey, TestHpKey, [u8; NONCE_LEN]), Error> {
        use aes::cipher::KeyInit;
        let key = TestAesKey(
            aes_gcm::Aes128Gcm::new_from_slice(&[
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ])
            .map_err(|_| CryptoError::Backend)?,
        );
        let hp = TestHpKey(
            aes::Aes128::new_from_slice(&[
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ])
            .map_err(|_| CryptoError::Backend)?,
        );
        let iv = [
            0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
        ];
        Ok((key, hp, iv))
    }
    #[test]
    fn encapsulate_decapsulate_roundtrip() -> Result<(), Error> {
        let (key, hp, iv) = test_keys()?;
        let cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])?;
        let mut tx = TxState::new(cid, iv, 0, 1)?;
        let mut rx = RxState::new(cid, iv, 0)?;
        // Minimal 20-byte IPv4 header stub + 8-byte ICMP payload
        let ip_pkt = [0x45u8; 28];
        let mut wire = [0u8; 128];
        let wire_len = encapsulate(&mut tx, &ip_pkt, &mut wire, &key, &hp)?;
        assert_eq!(tx.next_pn(), 2);
        let event = decapsulate(&mut rx, &mut wire[..wire_len], &key, &hp)?;
        assert_eq!(event, Event::IpPacket(&ip_pkt));
        assert_eq!(rx.largest_pn(), Some(1));
        Ok(())
    }
    #[test]
    fn decapsulate_rejects_wrong_cid_and_tampering() -> Result<(), Error> {
        let (key, hp, iv) = test_keys()?;
        let cid_a = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8])?;
        let cid_b = ConnectionId::new(&[9, 9, 9, 9, 9, 9, 9, 9])?;
        let mut tx = TxState::new(cid_a, iv, 0, 10)?;
        let mut rx_wrong_cid = RxState::new(cid_b, iv, 0)?;
        let mut rx_ok = RxState::new(cid_a, iv, 0)?;
        let mut wire = [0u8; 128];
        let len = encapsulate(&mut tx, b"fake-ip-packet-data", &mut wire, &key, &hp)?;
        // Wrong CID rejected
        let mut copy_for_wrong_cid = wire;
        assert_eq!(
            decapsulate(&mut rx_wrong_cid, &mut copy_for_wrong_cid[..len], &key, &hp),
            Err(Error::UnknownConnectionId)
        );
        // Tampered ciphertext rejected AND largest_pn stays None
        wire[len - 1] ^= 0xff;
        assert_eq!(
            decapsulate(&mut rx_ok, &mut wire[..len], &key, &hp),
            Err(Error::Crypto(CryptoError::AuthFailed))
        );
        assert_eq!(rx_ok.largest_pn(), None);
        Ok(())
    }
    #[test]
    fn parse_frames_handles_ping_padding_datagram_len_and_daemon() -> Result<(), Error> {
        // PADDING + PING only -> Nothing
        assert_eq!(parse_frames(&[0x00, 0x00, 0x01], 0)?, Event::Nothing);
        // STREAM frame (0x08) -> ToDaemon
        let stream_frame = [0x08, 0x00, 0x01, 0xaa];
        assert_eq!(
            parse_frames(&stream_frame, 0)?,
            Event::ToDaemon(&stream_frame)
        );
        // DATAGRAM with length (0x31): len=5, qsid=0, ctx=0, ip="abc"
        let dgram_with_len = [0x31, 0x05, 0x00, 0x00, b'a', b'b', b'c'];
        assert_eq!(parse_frames(&dgram_with_len, 0)?, Event::IpPacket(b"abc"));
        Ok(())
    }
}
