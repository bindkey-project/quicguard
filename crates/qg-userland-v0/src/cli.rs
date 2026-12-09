//! Description de la ligne de commande de qg-userland-v0.
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;

/// QuicGuard v0 : VPN MASQUE CONNECT-IP en espace utilisateur.
#[derive(Debug, Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Les deux modes de fonctionnement du binaire.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Lance le serveur : accepte les requêtes CONNECT-IP.
    Server(ServerArgs),
    /// Lance le client : ouvre un tunnel vers un serveur.
    Client(ClientArgs),
    /// Génère un certificat auto-signé de TEST (développement uniquement).
    GenCert(GenCertArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ServerArgs {
    /// Adresse et port UDP d'écoute.
    #[arg(long, default_value = "0.0.0.0:4433")]
    pub listen: SocketAddr,

    /// Certificat du serveur (format DER).
    #[arg(long)]
    pub cert: PathBuf,

    /// Clé privée du serveur.
    #[arg(long)]
    pub key: PathBuf,

    /// Plage d'adresses IPv4 attribuées aux clients (via ADDRESS_ASSIGN).
    #[arg(long, default_value = "10.0.0.0/24")]
    pub pool: Ipv4Net,
}

#[derive(Debug, Args)]
pub(crate) struct ClientArgs {
    /// Adresse et port UDP du serveur.
    #[arg(long)]
    pub server: SocketAddr,

    /// Nom attendu dans le certificat du serveur (SNI et :authority).
    #[arg(long, default_value = "localhost")]
    pub name: String,

    /// Certificat de confiance (CA) servant à vérifier le serveur (format DER).
    #[arg(long)]
    pub ca: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct GenCertArgs {
    /// Nom DNS mis dans le certificat (doit correspondre au --name du client).
    #[arg(long, default_value = "localhost")]
    pub name: String,

    /// Fichier de sortie du certificat (DER).
    #[arg(long, default_value = "server.der")]
    pub cert: PathBuf,

    /// Fichier de sortie de la clé privée (PKCS#8, DER).
    #[arg(long, default_value = "server.key")]
    pub key: PathBuf,
}
