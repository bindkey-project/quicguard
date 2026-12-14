//! Côté serveur : accepte les clients et leur attribue une adresse.

use std::fs;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::StatusCode;
use ipnet::Ipv4Net;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tun_rs::AsyncDevice;

use crate::cli::ServerArgs;
use crate::{masque, quic, tun, tunnel};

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

/// Termine le handshake d'un client, attend sa requête CONNECT-IP,
/// puis fait passer ses paquets jusqu'à la déconnexion.
async fn handle_connection(incoming: quinn::Incoming, dev: &AsyncDevice) -> Result<()> {
    let remote = incoming.remote_address();
    let conn = incoming.await?;
    tracing::info!(%remote, "client connecté");

    // Couche HTTP/3 au-dessus de QUIC. On garde un clone de `conn` pour les datagrammes.
    // SETTINGS envoyés : ENABLE_CONNECT_PROTOCOL = 1 (RFC 9220) et H3_DATAGRAM = 1 (RFC 9297).
    let mut h3_conn: h3::server::Connection<_, Bytes> = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .context("ouverture de la session HTTP/3")?;

    // Première requête du client. `None` : il est parti sans rien demander.
    let Some(resolver) = h3_conn.accept().await? else {
        tracing::info!(%remote, "client parti sans requête");
        return Ok(());
    };
    let (request, mut stream) = resolver.resolve_request().await?;

    if !masque::is_connect_ip(&request) {
        stream
            .send_response(masque::response(StatusCode::BAD_REQUEST)?)
            .await?;
        stream.finish().await?;
        bail!(
            "requête refusée (pas un CONNECT-IP) : {} {}",
            request.method(),
            request.uri()
        );
    }

    stream
        .send_response(masque::response(StatusCode::OK)?)
        .await?;
    tracing::info!(
        %remote,
        stream_id = stream.id().into_inner(),
        "CONNECT-IP accepté, tunnel ouvert"
    );

    // `h3_conn` et `stream` restent vivants pendant tout le tunnel :
    // les détruire fermerait la session HTTP/3.
    if let Err(reason) = tunnel::forward(&conn, dev).await {
        tracing::info!(%remote, reason = %format!("{reason:#}"), "tunnel fermé");
    }
    Ok(())
}
