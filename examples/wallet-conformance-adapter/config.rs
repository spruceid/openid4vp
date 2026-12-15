use std::path::Path;

use anyhow::{ensure, Context};
use url::Url;
use x509_cert::Certificate;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Config {
    /// The authorization endpoint URL (public-facing)
    pub authorization_endpoint: Url,

    /// Public URL of the adapter (used for metadata)
    pub public_url: Url,

    /// Port to listen on
    pub port: u16,

    /// Host to bind to
    pub host: String,

    /// CA certificates that the `x5c` chain of an `x509_hash` request must lead to. With none,
    /// every `x509_hash` request is refused.
    pub trusted_roots: Vec<Certificate>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            authorization_endpoint: "http://localhost:3000/authorize".parse().unwrap(),
            public_url: "http://localhost:3000".parse().unwrap(),
            port: 3000,
            host: "0.0.0.0".to_string(),
            trusted_roots: Vec::new(),
        }
    }
}

/// Read every certificate in a PEM file. A file without a certificate is an error.
pub fn load_trusted_roots(path: &Path) -> anyhow::Result<Vec<Certificate>> {
    let pem = std::fs::read(path)
        .with_context(|| format!("unable to read trusted root '{}'", path.display()))?;
    parse_trusted_roots(&pem)
        .with_context(|| format!("trusted root '{}' is not valid", path.display()))
}

fn parse_trusted_roots(pem: &[u8]) -> anyhow::Result<Vec<Certificate>> {
    let pem = pem.trim_ascii();
    // `load_pem_chain` panics on empty input, and returns no certificates for a single byte
    ensure!(!pem.is_empty(), "the file is empty");
    let roots = Certificate::load_pem_chain(pem).context("expected PEM certificates")?;
    ensure!(!roots.is_empty(), "the file holds no PEM certificate");
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_roots_must_be_pem_certificates() {
        let root = include_bytes!("verifier-ca.pem");
        assert_eq!(parse_trusted_roots(root).unwrap().len(), 1);
        assert_eq!(parse_trusted_roots(&root.repeat(2)).unwrap().len(), 2);

        for invalid in [
            "",
            "\n",
            "x",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
        ] {
            assert!(
                parse_trusted_roots(invalid.as_bytes()).is_err(),
                "{invalid}"
            );
        }
    }
}
