use anyhow::{bail, Context, Result};
use base64::prelude::*;
use sha2::{Digest, Sha256};
use tracing::debug;
use x509_cert::{der::Encode, Certificate};

use crate::core::{
    authorization_request::{
        parameters::ClientIdScheme,
        verification::x509::{
            get_header_certificate, validate_chain, validate_signature, UntrustedCertificate,
        },
        AuthorizationRequestObject,
    },
    metadata::WalletMetadata,
};

use super::verifier::Verifier;

/// Default implementation of request validation for `x509_hash` Client Identifier Prefix.
/// Per OID4VP v1.0 Section 5.9.3.
///
/// This validates that:
/// 1. The JWT header contains an `x5c` array with at least one certificate
/// 2. The base64url-encoded SHA-256 hash of the leaf certificate matches the client_id
/// 3. The JWT signature is valid using the leaf certificate's public key
/// 4. The certificate chain leads to one of `trusted_roots`. A hash names no host, so there is
///    no `response_uri` fallback as for `x509_san_dns`: an untrusted chain rejects the request
///    with [`UntrustedCertificate`].
///
/// # Arguments
///
/// * `wallet_metadata` - The wallet's metadata, used to check supported signing algorithms
/// * `request_object` - The decoded authorization request object
/// * `request_jwt` - The original JWT string
/// * `trusted_roots` - Trusted root certificates for chain validation. `None` and an empty slice
///   both mean that no certificate is trusted, so every request is rejected.
pub fn validate<V: Verifier>(
    wallet_metadata: &WalletMetadata,
    request_object: &AuthorizationRequestObject,
    request_jwt: String,
    trusted_roots: Option<&[Certificate]>,
) -> Result<()> {
    let (chain, alg) = get_header_certificate(wallet_metadata, &request_jwt)?;

    // Strip prefix if present
    let client_id = request_object
        .client_id()
        .context("client_id is required")?;
    let expected_hash = client_id
        .0
        .strip_prefix(&format!("{}:", ClientIdScheme::X509_HASH))
        .unwrap_or(&client_id.0);

    // Compute SHA-256 hash of the DER-encoded certificate and base64url encode
    let leaf = chain.first().context("'x5c' was empty")?;
    let computed_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(leaf.to_der()?));

    debug!(
        "x509_hash verification: expected='{}', computed='{}'",
        expected_hash, computed_hash
    );

    if computed_hash != expected_hash {
        bail!(
            "client_id hash '{}' does not match certificate hash '{}'",
            expected_hash,
            computed_hash
        );
    }

    validate_signature::<V>(&chain, alg, request_jwt)?;
    validate_chain(&chain, trusted_roots)
        .map_err(|e| UntrustedCertificate::new("the x509_hash certificate is not trusted", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        authorization_request::verification::{
            verifier::P256Verifier, x509::X509VerificationError,
        },
        object::UntypedObject,
    };

    use base64::{
        prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
        Engine,
    };

    use crate::core::authorization_request::verification::test_util::*;
    use serde_json::json;
    use x509_cert::der::Encode;

    /// Builds a signed JWT; x5c or alg can be invalid to test error paths
    fn make_jwt(header: serde_json::Value, body: serde_json::Value, key: &SigningKey) -> String {
        let h = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let b: String = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap());
        let signing_input = format!("{h}.{b}");
        let sig = key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", BASE64_URL_SAFE_NO_PAD.encode(sig))
    }

    /// Builds header containing specified alg and cert chain
    fn x5c_header(alg: &str, chain: &[&Certificate]) -> serde_json::Value {
        let x5c: Vec<String> = chain
            .iter()
            .map(|c| BASE64_STANDARD.encode(c.to_der().unwrap()))
            .collect();
        json!({ "alg": alg, "x5c": x5c })
    }

    #[test]
    fn validate_x509_hash_dns_prefix_success() {
        // Test e2e validation of multi certificate chain with allowed header
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let leaf_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&chain[0].to_der().unwrap()));

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "client_id": format!("x509_hash:{leaf_hash}"),
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://example.com/response",
            }),
            &key,
        );
        let authorization_request_object: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
        )
        .unwrap();
    }

    #[test]
    fn sha_256_hash_client_id_mismatch() {
        // Reject request_object has a client_id different from leaf certificate's SHA-256 hash
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0].clone(), &chain.last().unwrap()]),
            json!({
                "client_id": "x509_hash:invalid",
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://example.com/response",
            }),
            &key,
        );
        let authorization_request_object: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()])
        )
        .unwrap_err()
        .to_string()
        .contains("does not match certificate hash"));
    }

    #[test]
    fn no_client_id() {
        // Reject request_object that doesn't contain client_id
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://example.com/response",
            }),
            &key,
        );
        let authorization_request_object: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()])
        )
        .unwrap_err()
        .to_string()
        .contains("client_id is required"));
    }

    #[test]
    fn reject_untrusted_root_x509_hash() {
        // Test e2e validation of multi certificate chain with allowed header
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let (unrelated_chain, _) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let leaf_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&chain[0].to_der().unwrap()));

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "client_id": format!("x509_hash:{leaf_hash}"),
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://example.com/response",
            }),
            &key,
        );
        let authorization_request_object: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[unrelated_chain.last().unwrap().clone()]),
        )
        .unwrap_err()
        .to_string()
        .contains("chain's self-signed root is not in the trusted roots list"));
    }

    #[test]
    fn untrusted_certificate_is_rejected() {
        // A hash names no host, so there is no response_uri fallback: without a trusted chain
        // the request is rejected, whatever response_uri it carries
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = to_x509(
            &rcgen::CertificateParams::new(vec!["example.com".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap(),
        );
        let signing_key = SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
        let leaf_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(leaf.to_der().unwrap()));
        let jwt = make_jwt(
            x5c_header("ES256", &[&leaf]),
            json!({
                "client_id": format!("x509_hash:{leaf_hash}"),
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://example.com/response",
            }),
            &signing_key,
        );
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        for roots in [None, Some(&[][..])] {
            let error =
                validate::<P256Verifier>(&wallet(), &request, jwt.clone(), roots).unwrap_err();
            let untrusted = error.downcast_ref::<UntrustedCertificate>().unwrap();
            assert_eq!(untrusted.chain_error, X509VerificationError::NoTrustedRoots);
            assert_eq!(
                error.to_string(),
                "the x509_hash certificate is not trusted: no trusted roots are configured"
            );
        }
    }

    #[test]
    fn expired_certificate_under_a_trusted_root_is_rejected() {
        let (root, leaf, key) = expired_leaf("leaf.example");
        let leaf_hash = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(leaf.to_der().unwrap()));
        let jwt = make_jwt(
            x5c_header("ES256", &[&leaf]),
            json!({
                "client_id": format!("x509_hash:{leaf_hash}"),
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://leaf.example/response",
            }),
            &key,
        );
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        let error = validate::<P256Verifier>(&wallet(), &request, jwt, Some(&[root])).unwrap_err();
        let untrusted = error.downcast_ref::<UntrustedCertificate>().unwrap();
        assert_eq!(untrusted.chain_error, X509VerificationError::Expired);
    }
}
