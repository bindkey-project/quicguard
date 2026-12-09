//! Interface réseau virtuelle TUN : le point d'entrée et de sortie des paquets IP du tunnel.

use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// Nom de l'interface (distinct de `qg0`, réservé au module noyau v1).
pub const NAME: &str = "qgv0";

/// MTU de la TUN : un paquet IP doit tenir dans un seul datagramme QUIC.
///
/// Avec l'MTU initiale de quinn (1200 octets d'UDP), le datagramme maximal est
/// de 1162 octets. On garde une marge pour l'en-tête MASQUE du jalon 2.
pub const MTU: u16 = 1150;

/// Taille du buffer de lecture : la plus grande taille possible d'un paquet IP.
const BUF_SIZE: usize = 65535;

/// Crée l'interface TUN, lui donne son adresse et l'active (nécessite CAP_NET_ADMIN).
pub fn create(addr: Ipv4Net) -> Result<AsyncDevice> {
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

/// Étape 1b : affiche les paquets lus sur la TUN (le tunnel n'est pas encore branché).
pub async fn log_packets(dev: &AsyncDevice) -> Result<()> {
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let len = dev.recv(&mut buf).await.context("lecture sur la TUN")?;
        let packet = &buf[..len];

        // Les 4 premiers bits d'un paquet IP donnent sa version.
        match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 => {
                let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                let proto = packet[9];
                tracing::info!(len, %src, %dst, proto, "paquet IPv4 lu sur la TUN");
            }
            version => tracing::info!(len, ?version, "autre paquet lu sur la TUN"),
        }
    }
}
