//! Côté serveur : accepte les clients et leur attribue une adresse.

use std::fs;
use std::sync::Arc;

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tun_rs::AsyncDevice;

use crate::cli::ServerArgs;
use crate::{quic, tun, tunnel};

pub(crate) async fn run(args: ServerArgs) -> Result<()> {
    let config = server_config(&args)?;
    let endpoint = quinn::Endpoint::server(config, args.listen)
        .with_context(|| format!("écoute impossible sur {}", args.listen))?;

    tracing::info!(listen = %endpoint.local_addr()?, pool = %args.pool, "serveur en écoute");

    // Le serveur prend la première adresse du pool (10.0.0.1 pour 10.0.0.0/24).
    let tun_ip = args
        .pool
        .hosts()
        .next()
        .context("pool d'adresses trop petit")?;
    let dev = tun::create(Ipv4Net::new(tun_ip, args.pool.prefix_len())?)?;

    // Jalon 1 : un seul client à la fois. Deux tunnels liraient la même TUN et se
    // voleraient les paquets ; il faudra une table « adresse → client » (jalon 2).
    while let Some(incoming) = endpoint.accept().await {
        if let Err(e) = handle_connection(incoming, &dev).await {
            tracing::warn!(error = %e, "connexion échouée");
        }
    }
    Ok(())
}

/// Construit la configuration TLS 1.3 + QUIC du serveur.
fn server_config(args: &ServerArgs) -> Result<quinn::ServerConfig> {
    let cert = fs::read(&args.cert)
        .with_context(|| format!("lecture du certificat {}", args.cert.display()))?;
    let key =
        fs::read(&args.key).with_context(|| format!("lecture de la clé {}", args.key.display()))?;

    let cert = CertificateDer::from(cert);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));

    let mut tls = rustls::ServerConfig::builder_with_provider(quic::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .context("certificat ou clé invalide")?;
    tls.alpn_protocols = vec![quic::ALPN_H3.to_vec()];
    tls.key_log = Arc::new(rustls::KeyLogFile::new());

    let tls = QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    config.transport_config(quic::transport_config());
    Ok(config)
}

/// Termine le handshake d'un client puis fait passer ses paquets jusqu'à la déconnexion.
async fn handle_connection(incoming: quinn::Incoming, dev: &AsyncDevice) -> Result<()> {
    let remote = incoming.remote_address();
    let conn = incoming.await?;
    tracing::info!(%remote, "client connecté, tunnel ouvert");

    if let Err(reason) = tunnel::forward(&conn, dev).await {
        tracing::info!(%remote, reason = %format!("{reason:#}"), "tunnel fermé");
    }
    Ok(())
}
