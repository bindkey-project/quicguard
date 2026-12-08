// SPDX-License-Identifier: GPL-2.0-only

//! Common error type for `qg-engine`.

use super::crypto::CryptoError;

/// Errors returned by the QUIC 1-RTT packet engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Output buffer is too small to hold the encoded data.
    BufferTooSmall,
    /// Input packet or field is truncated, out of range, or violates RFC 9000.
    Malformed,
    /// Packet destination connection ID does not match the connection.
    UnknownConnectionId,
    /// Packet number was already received or falls below the replay window.
    Replayed,
    /// Cryptographic operation failed (AEAD or header protection).
    Crypto(CryptoError),
}

impl From<CryptoError> for Error {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}
