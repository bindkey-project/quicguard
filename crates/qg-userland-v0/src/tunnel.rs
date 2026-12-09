//! Le tunnel : relie la TUN et la connexion QUIC, dans les deux sens.
//!
//! Jalon 1 : chaque datagramme QUIC contient un paquet IPv4 brut, sans en-tête MASQUE.

use anyhow::{Context, Result};
use quinn::SendDatagramError;
use tun_rs::AsyncDevice;

use crate::tun;

/// Fait passer les paquets TUN ↔ QUIC jusqu'à ce qu'un des deux sens échoue
/// (en général : la connexion est fermée). L'erreur renvoyée est la raison de l'arrêt.
pub(crate) async fn forward(conn: &quinn::Connection, dev: &AsyncDevice) -> Result<()> {
    tokio::try_join!(tun_to_quic(conn, dev), quic_to_tun(conn, dev))?;
    Ok(())
}

/// Sens sortant : paquet lu sur la TUN → datagramme QUIC.
async fn tun_to_quic(conn: &quinn::Connection, dev: &AsyncDevice) -> Result<()> {
    let mut buf = vec![0u8; tun::BUF_SIZE];
    loop {
        let len = dev.recv(&mut buf).await.context("lecture sur la TUN")?;
        let packet = &buf[..len];

        // v0 ne transporte que de l'IPv4 (par exemple, les messages IPv6 du noyau restent en local).
        if !tun::is_ipv4(packet) {
            tracing::trace!(len, "paquet non IPv4 ignoré");
            continue;
        }

        match conn.send_datagram(packet.to_vec().into()) {
            Ok(()) => tracing::debug!(len, "TUN → QUIC"),
            // La spec : un paquet trop grand est abandonné, pas fragmenté.
            Err(SendDatagramError::TooLarge) => {
                tracing::warn!(len, "paquet trop grand pour un datagramme, abandonné");
            }
            Err(e) => return Err(e).context("envoi d'un datagramme"),
        }
    }
}

/// Sens entrant : datagramme QUIC → paquet écrit sur la TUN.
async fn quic_to_tun(conn: &quinn::Connection, dev: &AsyncDevice) -> Result<()> {
    loop {
        let datagram = conn.read_datagram().await?;

        if !tun::is_ipv4(&datagram) {
            tracing::debug!(len = datagram.len(), "datagramme non IPv4 ignoré");
            continue;
        }

        dev.send(&datagram).await.context("écriture sur la TUN")?;
        tracing::debug!(len = datagram.len(), "QUIC → TUN");
    }
}
