//! Password transport for the explicitly selected Sepolia protocol server.
//! Never use this transport for an indexer, Ethereum RPC, verifier or provider.
use std::sync::OnceLock;
use std::time::Duration;

use crate::error::ClientError;

// One pool per process, keyed internally by origin. Quote/auth calls carry
// the same protocol credential, so sharing their connection does not link
// distinct user identities; it avoids opening a fresh proof-gated tunnel for
// every quote leg.
fn shared_http() -> Result<reqwest::Client, ()> {
    static HTTP: OnceLock<Result<reqwest::Client, ()>> = OnceLock::new();
    HTTP.get_or_init(|| {
        with_extra_roots(reqwest::Client::builder())
            // Leave headroom over the 270s per-request queue-aware timeout.
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            // Keep the quote/indexer connection for the lease POST that
            // follows it, so one origin uses one ShadeNet stream.
            .pool_idle_timeout(Duration::from_secs(55))
            .pool_max_idle_per_host(1)
            .build()
            .map_err(|_| ())
    })
    .clone()
}

/// Adds the CA certificates of the PEM bundle named by `SSL_CERT_FILE` (the
/// standard trust-store variable) to the builder's built-in roots, so a
/// deployment's own CA is trusted besides the public ones. Unset or empty
/// leaves the builder untouched; an unreadable bundle is reported and ignored.
pub fn with_extra_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    match std::env::var_os("SSL_CERT_FILE") {
        Some(path) if !path.is_empty() => with_roots_from(builder, std::path::Path::new(&path)),
        _ => builder,
    }
}

fn with_roots_from(
    mut builder: reqwest::ClientBuilder,
    path: &std::path::Path,
) -> reqwest::ClientBuilder {
    let certificates = std::fs::read(path)
        .map_err(|error| error.to_string())
        .and_then(|pem| {
            reqwest::Certificate::from_pem_bundle(&pem).map_err(|error| error.to_string())
        });
    match certificates {
        Ok(certificates) => {
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        Err(error) => eprintln!("ignoring SSL_CERT_FILE {}: {error}", path.display()),
    }
    builder
}

const HEADER: &str = "X-ZKAPI-Testnet-Password";

/// The shared protocol-server HTTP client. The indexer lives on the same
/// origin in the pinned deployment, so it uses this same pool: one HTTP/2
/// connection (and one ShadeNet tunnel) serves both instead of one per
/// client. Callers that need a different timeout set it per request.
pub fn http_client() -> Result<reqwest::Client, ClientError> {
    shared_http().map_err(|_| ClientError::ServerError("invalid protocol HTTP transport".into()))
}

pub fn request(
    chain_id: u64,
    server: &str,
    method: reqwest::Method,
    target: String,
) -> Result<reqwest::RequestBuilder, ClientError> {
    let password = if chain_id == 11155111 {
        std::env::var("OA_ZKAPI_TESTNET_PASSWORD").ok()
    } else {
        None
    };
    build_request(chain_id, server, method, target, password.as_deref())
}

fn build_request(
    chain_id: u64,
    server: &str,
    method: reqwest::Method,
    target: String,
    password: Option<&str>,
) -> Result<reqwest::RequestBuilder, ClientError> {
    let invalid = || ClientError::ServerError("invalid testnet authentication transport".into());
    let base = reqwest::Url::parse(server).map_err(|_| invalid())?;
    let url = reqwest::Url::parse(&target).map_err(|_| invalid())?;
    let prefix = format!("{}/", base.path().trim_end_matches('/'));
    if base.origin() != url.origin()
        || !url.path().starts_with(&prefix)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid());
    }
    let http = shared_http().map_err(|_| invalid())?;
    let mut request = http.request(method, url.clone());
    if chain_id == 11155111 {
        if let Some(password) = password.filter(|value| !value.is_empty()) {
            if url.scheme() != "https"
                || password.len() > 1024
                || password.trim() != password
                || !password.bytes().all(|c| (0x20..=0x7e).contains(&c))
            {
                return Err(invalid());
            }
            let mut value =
                reqwest::header::HeaderValue::from_str(password).map_err(|_| invalid())?;
            value.set_sensitive(true);
            request = request.header(HEADER, value);
        }
    }
    Ok(request)
}

pub fn check_response(response: reqwest::Response) -> Result<reqwest::Response, ClientError> {
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(ClientError::TestnetPasswordRequired);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A self-signed P-256 CA, as a deployment's own CA would be.
    const TEST_ROOT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBPjCB5qADAgECAgkAuyDgGYyJXFcwCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwP\n\
emthcGkgdGVzdCByb290MCAXDTI2MTIxNzIyMDQzNFoYDzIxMjYxMTIzMjIwNDM0\n\
WjAaMRgwFgYDVQQDDA96a2FwaSB0ZXN0IHJvb3QwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAATJEv0T92c81j07bO7b6qTb/pkUwMFv3hmP3IwTPH494ExOyAQmUBXs\n\
5MqqcFNRbIy6JqC53MCT1g69nFLFVpeZoxMwETAPBgNVHRMBAf8EBTADAQH/MAoG\n\
CCqGSM49BAMCA0cAMEQCIGztG/JscPjcweWPG+eslyKYaYirFs2H6DLfjRrO0VYa\n\
AiBkjUtZe6quGoojWK+qzVYj85AvKaQ0892pSTtuBfOYrg==\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn extra_roots_are_additive_and_optional() {
        let path = std::env::temp_dir().join(format!("zkapi-test-root-{}.pem", std::process::id()));
        std::fs::write(&path, TEST_ROOT).unwrap();
        let roots = reqwest::Certificate::from_pem_bundle(TEST_ROOT.as_bytes()).unwrap();
        assert_eq!(roots.len(), 1);
        let build = |path: &std::path::Path| {
            with_roots_from(reqwest::Client::builder(), path)
                .build()
                .unwrap()
        };
        build(&path);
        // An unreadable or invalid bundle leaves the built-in roots alone.
        std::fs::write(&path, "not a certificate").unwrap();
        build(&path);
        std::fs::remove_file(&path).unwrap();
        build(&path);
        // Without SSL_CERT_FILE the builder is untouched.
        if std::env::var_os("SSL_CERT_FILE").is_none() {
            with_extra_roots(reqwest::Client::builder())
                .build()
                .unwrap();
        }
    }

    #[test]
    fn password_is_sepolia_only_and_sensitive() {
        for chain in [1, 11155111] {
            let request = build_request(
                chain,
                "https://server.example/protocol",
                reqwest::Method::GET,
                "https://server.example/protocol/v2/auth".into(),
                Some("shared secret"),
            )
            .unwrap()
            .build()
            .unwrap();
            let header = request.headers().get(HEADER);
            assert_eq!(header.is_some(), chain == 11155111);
            if let Some(header) = header {
                assert!(header.is_sensitive());
                assert_eq!(header, "shared secret");
            }
            assert!(!format!("{request:?}").contains("shared secret"));
        }
    }
    #[test]
    fn refuses_plaintext_and_other_destinations() {
        for target in [
            "https://rpc.example/protocol/v2/auth",
            "https://server.example/elsewhere",
            "https://server.example/protocol-other/v2/auth",
            "https://user@server.example/protocol/v2/auth",
        ] {
            assert!(build_request(
                11155111,
                "https://server.example/protocol",
                reqwest::Method::GET,
                target.into(),
                Some("secret")
            )
            .is_err());
        }
        assert!(build_request(
            11155111,
            "http://server.example",
            reqwest::Method::GET,
            "http://server.example/v2/auth".into(),
            Some("secret")
        )
        .is_err());
        for password in ["secret\r\ninjected", " leading", "trailing "] {
            assert!(build_request(
                11155111,
                "https://server.example",
                reqwest::Method::GET,
                "https://server.example/v2/auth".into(),
                Some(password)
            )
            .is_err());
        }
    }
}
