//! Réglages QUIC/TLS communs au client et au serveur.

use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;

/// ALPN de HTTP/3 (RFC 9114), exigé par la spec v0.
pub(crate) const ALPN_H3: &[u8] = b"h3";

/// Taille des buffers de datagrammes QUIC (envoi et réception) : 1 Mio.
const DATAGRAM_BUFFER: usize = 1024 * 1024;

/// Intervalle des PING QUIC : garde la connexion vivante quand le tunnel est silencieux.
const KEEP_ALIVE: Duration = Duration::from_secs(10);

/// Le fournisseur crypto de rustls : aws-lc-rs.
///
/// Avec la feature `prefer-post-quantum`, l'échange de clés TLS 1.3 préféré est l'hybride
/// X25519MLKEM768 (X25519 classique + ML-KEM post-quantique).
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Paramètres de transport QUIC partagés par le client et le serveur.
///
/// `datagram_receive_buffer_size(Some(..))` annonce le paramètre de transport
/// `max_datagram_frame_size` (RFC 9221) : c'est ce qui active les DATAGRAM.
pub(crate) fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    transport.datagram_send_buffer_size(DATAGRAM_BUFFER);
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    Arc::new(transport)
}
