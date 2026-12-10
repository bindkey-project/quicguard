//! Interface réseau virtuelle TUN : le point d'entrée et de sortie des paquets IP du tunnel.

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Nom de l'interface (distinct de `qg0`, réservé au module noyau v1).
pub(crate) const NAME: &str = "qgv0";

/// MTU de la TUN : un paquet IP doit tenir dans un seul datagramme QUIC.
///
/// Avec l'MTU initiale de quinn (1200 octets d'UDP), le datagramme maximal est
/// de 1162 octets. On garde une marge pour l'en-tête MASQUE du jalon 2.
pub(crate) const MTU: u16 = 1150;

/// Taille du buffer de lecture : la plus grande taille possible d'un paquet IP.
pub(crate) const BUF_SIZE: usize = 65535;

/// Crée l'interface TUN, lui donne son adresse et l'active (nécessite CAP_NET_ADMIN).
pub(crate) fn create(addr: Ipv4Net) -> Result<AsyncDevice> {
    let dev = DeviceBuilder::new()
        .name(NAME)
        .ipv4(addr.addr(), addr.prefix_len(), None)
        .mtu(MTU)
        .build_async()
        .with_context(|| {
            format!("création de l'interface {NAME} (root ou CAP_NET_ADMIN requis)")
        })?;

    tracing::info!(name = NAME, %addr, mtu = MTU, "interface TUN créée");
    Ok(dev)
}

/// Vrai si le paquet est de l'IPv4 : les 4 premiers bits d'un paquet IP donnent sa version.
pub(crate) fn is_ipv4(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b >> 4 == 4)
}
