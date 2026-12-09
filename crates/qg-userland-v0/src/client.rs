//! Côté client : se connecte au serveur et monte le tunnel.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;

use crate::cli::ClientArgs;
use crate::{quic, tun};

/// Délai maximal pour recevoir l'écho du serveur.
const ECHO_TIMEOUT: Duration = Duration::from_secs(3);

/// Adresse TUN du client, fixe pour l'instant : au jalon 2, elle viendra d'ADDRESS_ASSIGN.
const TUN_ADDR: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 2), 24);

pub async fn run(args: ClientArgs) -> Result<()> {
    let config = client_config(&args)?;

    // Port local 0 : le système choisit un port UDP libre.
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
    endpoint.set_default_client_config(config);

    tracing::info!(server = %args.server, name = %args.name, "connexion au serveur");
    let connecting = endpoint.connect(args.server, &args.name)?;
    let conn = connecting
        .await
        .with_context(|| format!("échec de la connexion QUIC à {}", args.server))?;

    // None = le serveur n'a pas annoncé max_datagram_frame_size : pas de tunnel possible.
    let Some(max_datagram_size) = conn.max_datagram_size() else {
        bail!("le serveur ne prend pas en charge les DATAGRAM QUIC (RFC 9221)");
    };
    tracing::info!(rtt = ?conn.rtt(), max_datagram_size, "connexion QUIC établie");

    echo_test(&conn).await?;

    let tun = tun::create(TUN_ADDR)?;
    tracing::info!("en attente de paquets, Ctrl-C pour quitter");
    tokio::select! {
        res = tun::log_packets(&tun) => res?,
        _ = tokio::signal::ctrl_c() => tracing::info!("arrêt demandé"),
    }

    // Fermeture propre : code applicatif 0 = "pas d'erreur".
    conn.close(quinn::VarInt::from_u32(0), b"bye");
    endpoint.wait_idle().await;
    Ok(())
}

/// Envoie un datagramme au serveur et vérifie qu'il revient à l'identique.
async fn echo_test(conn: &quinn::Connection) -> Result<()> {
    let payload: &[u8] = b"ping";
    conn.send_datagram(payload.to_vec().into())
        .context("envoi du datagramme de test")?;

    // Premier `?` : délai dépassé. Second `?` : connexion fermée.
    let reply = tokio::time::timeout(ECHO_TIMEOUT, conn.read_datagram())
        .await
        .context("pas d'écho du serveur dans le délai")??;

    ensure!(&reply[..] == payload, "écho inattendu : {reply:?}");
    tracing::info!(
        len = reply.len(),
        "écho reçu : les DATAGRAM QUIC fonctionnent"
    );
    Ok(())
}

/// Construit la configuration TLS 1.3 + QUIC du client.
fn client_config(args: &ClientArgs) -> Result<quinn::ClientConfig> {
    let ca = fs::read(&args.ca)
        .with_context(|| format!("lecture du certificat CA {}", args.ca.display()))?;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca))
        .context("certificat CA invalide")?;

    let mut tls = rustls::ClientConfig::builder_with_provider(quic::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![quic::ALPN_H3.to_vec()];
    tls.key_log = Arc::new(rustls::KeyLogFile::new());

    let tls = QuicClientConfig::try_from(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    config.transport_config(quic::transport_config());
    Ok(config)
}
