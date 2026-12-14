//! MASQUE CONNECT-IP (RFC 9484) : la requête HTTP/3 qui ouvre le tunnel.
//!
//! Le client envoie un CONNECT étendu (RFC 9220) sur un stream bidirectionnel :
//!
//! ```text
//! :method    = CONNECT
//! :protocol  = connect-ip
//! :scheme    = https
//! :authority = <nom du serveur>
//! :path      = /.well-known/masque/ip/*/*/
//! capsule-protocol = ?1
//! ```
//!
//! Le serveur accepte avec un statut 2xx. Le stream reste ouvert pendant toute la session.

use anyhow::Result;
use h3::ext::Protocol;
use http::{Method, Request, Response, StatusCode};

/// Chemin par défaut de CONNECT-IP (RFC 9484 §3) : `*/*` = toutes les cibles, tous les protocoles.
pub(crate) const PATH: &str = "/.well-known/masque/ip/*/*/";

/// En-tête qui annonce que le corps du stream est une suite de capsules (RFC 9297 §3.4).
const CAPSULE_PROTOCOL: &str = "capsule-protocol";

/// Code d'erreur HTTP/3 « pas d'erreur » (RFC 9114 §8.1), pour fermer proprement la connexion.
pub(crate) const H3_NO_ERROR: u32 = 0x100;

/// Construit la requête CONNECT-IP du client. `authority` est le nom du serveur (`--name`).
pub(crate) fn connect_ip_request(authority: &str) -> Result<Request<()>> {
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{authority}{PATH}"))
        .header(CAPSULE_PROTOCOL, "?1")
        .extension(Protocol::CONNECT_IP)
        .body(())?;
    Ok(request)
}

/// Vrai si la requête reçue par le serveur est un CONNECT-IP que v0 sait servir.
pub(crate) fn is_connect_ip(request: &Request<()>) -> bool {
    request.method() == Method::CONNECT
        && request.extensions().get::<Protocol>() == Some(&Protocol::CONNECT_IP)
        && request.uri().path() == PATH
}

/// Réponse du serveur : `200` + `capsule-protocol` pour accepter, un statut d'erreur sinon.
pub(crate) fn response(status: StatusCode) -> Result<Response<()>> {
    let mut builder = Response::builder().status(status);
    if status.is_success() {
        builder = builder.header(CAPSULE_PROTOCOL, "?1");
    }
    Ok(builder.body(())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_request_is_valid_connect_ip() -> Result<()> {
        let request = connect_ip_request("localhost")?;
        assert!(is_connect_ip(&request));
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(
            request.uri().authority().map(|a| a.as_str()),
            Some("localhost")
        );
        assert_eq!(request.headers()[CAPSULE_PROTOCOL], "?1");
        Ok(())
    }

    #[test]
    fn rejects_other_requests() -> Result<()> {
        // Un GET ordinaire.
        let get = Request::get(format!("https://localhost{PATH}")).body(())?;
        assert!(!is_connect_ip(&get));

        // Un CONNECT étendu, mais pour un autre protocole.
        let udp = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://localhost{PATH}"))
            .extension(Protocol::CONNECT_UDP)
            .body(())?;
        assert!(!is_connect_ip(&udp));

        // Le bon protocole, mais un autre chemin.
        let other_path = Request::builder()
            .method(Method::CONNECT)
            .uri("https://localhost/autre")
            .extension(Protocol::CONNECT_IP)
            .body(())?;
        assert!(!is_connect_ip(&other_path));
        Ok(())
    }

    #[test]
    fn responses() -> Result<()> {
        let ok = response(StatusCode::OK)?;
        assert_eq!(ok.headers()[CAPSULE_PROTOCOL], "?1");
        let refused = response(StatusCode::BAD_REQUEST)?;
        assert!(refused.headers().get(CAPSULE_PROTOCOL).is_none());
        Ok(())
    }
}
