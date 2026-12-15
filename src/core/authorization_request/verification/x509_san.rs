use anyhow::{bail, Context, Result};
use tracing::debug;
use url::Url;
use x509_cert::{
    ext::pkix::{name::GeneralName, SubjectAltName},
    Certificate,
};

use crate::core::{
    authorization_request::{
        parameters::{
            ClientId, ClientIdScheme, ExpectedOrigins,
            ResponseMode::{self},
        },
        verification::x509::{
            get_header_certificate, validate_chain, validate_signature, UntrustedCertificate,
            X509Trust,
        },
        AuthorizationRequestObject,
    },
    metadata::WalletMetadata,
};

use super::verifier::Verifier;

/// Default implementation of request validation for `x509_san_dns` Client Identifier Prefix.
/// Per OID4VP v1.0 Section 5.9.3.
///
/// This validates that:
/// 1. The JWT header contains an `x5c` array with at least one certificate
/// 2. A DNS Subject Alternative Name of the leaf certificate matches the client_id
/// 3. The JWT signature is valid using the leaf certificate's public key
/// 4. The certificate chain is valid ([`validate_chain`]) and leads to one of `trusted_roots`
/// 5. The response goes to the host the certificate names:
///    - outside the DC API, the FQDN of the `response_uri` / `redirect_uri` must equal the
///      client_id, unless the chain is trusted and the client_id is in `trusted_client_ids`
///      (OID4VP 1.0 §5.9.3);
///    - over the DC API, the host of every `expected_origins` entry must equal the client_id,
///      unless the chain is trusted. The caller must also check that the calling origin is one of
///      `expected_origins` (OID4VP 1.0 Appendix A), as it must for any signed DC API request.
///
/// A request whose chain is sound but not anchored (no roots, or no trusted root issued it: see
/// [`X509VerificationError::is_unanchored`](super::x509::X509VerificationError::is_unanchored))
/// is accepted as [`X509Trust::Untrusted`] if it passes check 5, because its response still goes
/// to the host it names. This is a policy of this crate: OID4VP 1.0 §5.9.3 requires the Wallet to
/// validate the trust chain, so a Wallet that applies it strictly must reject that result. Such a
/// request that fails check 5 is rejected with [`UntrustedCertificate`].
///
/// A chain that is not sound (an expired or not yet valid certificate, a bad signature, an
/// issuer that is not a CA, a violated path length or name constraint, an unsupported critical
/// extension or algorithm) is rejected with [`UntrustedCertificate`] whatever the host, with or
/// without trusted roots, and over the DC API too.
///
/// # Arguments
///
/// * `wallet_metadata` - The wallet's metadata, used to check supported signing algorithms
/// * `request_object` - The decoded authorization request object
/// * `request_jwt` - The original JWT string
/// * `trusted_roots` - Trusted root certificates for chain validation. `None` and an empty slice
///   both mean that no certificate is trusted, so every accepted request is
///   [`X509Trust::Untrusted`].
/// * `trusted_client_ids` - `client_id` values that may choose any `response_uri` when their
///   chain is trusted. `None` and an empty slice both mean that every client_id must use a
///   `response_uri` on its own host.
pub fn validate<V: Verifier>(
    wallet_metadata: &WalletMetadata,
    request_object: &AuthorizationRequestObject,
    request_jwt: String,
    trusted_roots: Option<&[Certificate]>,
    trusted_client_ids: Option<&[ClientId]>,
) -> Result<X509Trust> {
    let (chain, alg) = get_header_certificate(wallet_metadata, &request_jwt)?;
    // Strip prefix if present
    let x509_san_dns_prefix = &format!("{}:", ClientIdScheme::X509_SAN_DNS);
    let client_id = request_object
        .client_id()
        .context("client_id is required")?;
    let client_id_source = client_id
        .0
        .strip_prefix(x509_san_dns_prefix)
        .unwrap_or(&client_id.0);

    let leaf_cert = chain.first().context("'x5c' certificate chain was empty")?;
    if !leaf_cert
        .tbs_certificate
        .filter::<SubjectAltName>()
        .filter_map(|r| match r {
            Ok((_crit, san)) => Some(san.0.into_iter()),
            Err(e) => {
                debug!("unable to parse SubjectAlternativeName from DER: {e}");
                None
            }
        })
        .flatten()
        .filter_map(|gn| match gn {
            GeneralName::DnsName(dns) => Some(dns.to_string()),
            gn => {
                debug!("found non-DNS SAN: {gn:?}");
                None
            }
        })
        .any(|dns| {
            debug!("comparing SAN '{dns}' to client_id '{client_id_source}'");
            dns == client_id_source
        })
    {
        bail!("client_id does not match any DNS Subject Alternative Name")
    }

    validate_signature::<V>(&chain, alg, request_jwt)?;
    // Only a sound chain that nothing configured vouches for may use the host rule below
    let chain_error = match validate_chain(&chain, trusted_roots) {
        Ok(()) => None,
        Err(chain_error) if chain_error.is_unanchored() => Some(chain_error),
        Err(chain_error) => bail!(UntrustedCertificate::new(
            "the x509_san_dns certificate chain is not valid",
            chain_error
        )),
    };

    let is_dc = matches!(
        request_object.response_mode(),
        ResponseMode::DcApi | ResponseMode::DcApiJwt
    );

    if is_dc {
        if let Some(chain_error) = &chain_error {
            let untrusted = |context: &str| UntrustedCertificate::new(context, chain_error.clone());
            let expected_origins: ExpectedOrigins = request_object
                .get()
                .ok_or_else(|| untrusted("expected_origins is required for an untrusted x509_san_dns certificate over the DC API"))?
                .context("failed to parse expected_origins")?;
            if expected_origins.0.is_empty() {
                bail!(untrusted(
                    "expected_origins is empty, and the certificate is not trusted"
                ));
            }
            for origin in &expected_origins.0 {
                let host = Url::parse(origin)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned));
                if !host.is_some_and(|host| host.eq_ignore_ascii_case(client_id_source)) {
                    bail!(untrusted(&format!(
                        "expected origin {origin} does not match client_id {client_id_source}, and the certificate is not trusted"
                    )));
                }
            }
        }
    } else {
        // OID4VP 1.0 §5.9.3: only a client_id the wallet trusts may choose its response_uri.
        // A listed client_id counts only with a trusted chain, since an untrusted certificate
        // can name any host.
        let may_choose_response_uri = chain_error.is_none()
            && trusted_client_ids.is_some_and(|trusted_client_ids| {
                trusted_client_ids
                    .iter()
                    .filter(|id| id.0.starts_with(x509_san_dns_prefix))
                    .any(|trusted_client_id| trusted_client_id == client_id)
            });
        if !may_choose_response_uri {
            let redirect_uri = request_object.return_uri();
            let fqdn = redirect_uri
                .host_str()
                .map(str::to_owned)
                .context("no host found in redirect_uri")?;
            if !fqdn.eq_ignore_ascii_case(client_id_source) {
                match &chain_error {
                    Some(chain_error) => bail!(UntrustedCertificate::new(
                        &format!("redirect_uri FQDN {fqdn} does not match client_id {client_id_source}, and the certificate is not trusted"),
                        chain_error.clone(),
                    )),
                    None => bail!(
                        "redirect_uri FQDN {fqdn} does not match client_id {client_id_source}"
                    ),
                }
            }
        }
    }

    Ok(match chain_error {
        None => X509Trust::TrustedChain,
        Some(chain_error) => {
            debug!("x509_san_dns accepted without a trusted chain: {chain_error}");
            X509Trust::Untrusted
        }
    })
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
    fn validate_x509_san_dns_prefix_success() {
        // Test e2e validation of multi certificate chain with allowed header
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "client_id": "x509_san_dns:leaf.example",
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
        let trusted_client_id = ClientId("x509_san_dns:leaf.example".to_string());
        let trust = validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
            Some(&[trusted_client_id]),
        )
        .unwrap();
        assert_eq!(trust, X509Trust::TrustedChain);
    }

    #[test]
    fn dns_san_client_id_mismatch() {
        // Reject request_object has a client_id different from leaf certificate's DNS Subject Alternative Name
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0].clone(), &chain.last().unwrap()]),
            json!({
                "client_id": "x509_san_dns:invalid",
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
        let trusted_client_id = ClientId("x509_san_dns:leaf.example".to_string());
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
            Some(&[trusted_client_id])
        )
        .unwrap_err()
        .to_string()
        .contains("client_id does not match any DNS Subject Alternative Name"));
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
        let trusted_client_id = ClientId("x509_san_dns:leaf.example".to_string());
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
            Some(&[trusted_client_id])
        )
        .unwrap_err()
        .to_string()
        .contains("client_id is required"));
    }

    #[test]
    fn reject_untrusted_root_x509_san() {
        // Test e2e validation of multi certificate chain containing untrusted root
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let (unrelated_chain, _) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "client_id": "x509_san_dns:leaf.example",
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
        let trusted_client_id = ClientId("x509_san_dns:leaf.example".to_string());
        assert!(validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[unrelated_chain.last().unwrap().clone()]),
            Some(&[trusted_client_id])
        )
        .unwrap_err()
        .to_string()
        .contains("chain's self-signed root is not in the trusted roots list"));
    }

    #[test]
    fn reject_fqdn_client_id_mismatch() {
        // Reject FQDN of redirect_uri that does not match client_id
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0], &chain.last().unwrap()]),
            json!({
                "client_id": "x509_san_dns:leaf.example",
                "response_type": "vp_token",
                "nonce": "abc123",
                "response_mode": "direct_post",
                "response_uri": "https://mismatch.com/response",
            }),
            &key,
        );
        let authorization_request_object: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        let trusted_client_id = ClientId("x509_san_dns:https://mismatch.com/response".to_string());
        let error_msg = validate::<P256Verifier>(
            &wallet(),
            &authorization_request_object,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
            Some(&[trusted_client_id]),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error_msg.contains("redirect_uri FQDN")
                && error_msg.contains("does not match client_id")
        );
    }

    /// A self-signed leaf certificate for `dns_name`, and its key.
    fn self_signed_leaf(dns_name: &str) -> (Certificate, SigningKey) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![dns_name.into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            to_x509(&cert),
            SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap(),
        )
    }

    fn validate_claims(
        claims: serde_json::Value,
        chain: &[&Certificate],
        key: &SigningKey,
        trusted_roots: Option<&[Certificate]>,
    ) -> Result<X509Trust> {
        let jwt = make_jwt(x5c_header("ES256", chain), claims, key);
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        validate::<P256Verifier>(&wallet(), &request, jwt, trusted_roots, None)
    }

    fn direct_post_claims(response_uri: &str) -> serde_json::Value {
        json!({
            "client_id": "x509_san_dns:leaf.example",
            "response_type": "vp_token",
            "nonce": "abc123",
            "response_mode": "direct_post",
            "response_uri": response_uri,
        })
    }

    fn dc_api_claims(expected_origins: &[&str]) -> serde_json::Value {
        json!({
            "client_id": "x509_san_dns:leaf.example",
            "response_type": "vp_token",
            "nonce": "abc123",
            "response_mode": "dc_api",
            "expected_origins": expected_origins,
        })
    }

    #[test]
    fn trusted_chain_without_listed_client_id_needs_response_uri_on_its_host() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let roots = [chain.last().unwrap().clone()];
        let trust = validate_claims(
            direct_post_claims("https://leaf.example/response"),
            &[&chain[0]],
            &key,
            Some(&roots),
        )
        .unwrap();
        assert_eq!(trust, X509Trust::TrustedChain);

        let other_client_id = [ClientId("x509_san_dns:other.example".to_string())];
        for trusted_client_ids in [None, Some(&[][..]), Some(&other_client_id[..])] {
            let jwt = make_jwt(
                x5c_header("ES256", &[&chain[0]]),
                direct_post_claims("https://other.example/response"),
                &key,
            );
            let request: AuthorizationRequestObject =
                ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                    .unwrap()
                    .try_into()
                    .unwrap();
            let error = validate::<P256Verifier>(
                &wallet(),
                &request,
                jwt,
                Some(&roots),
                trusted_client_ids,
            )
            .unwrap_err()
            .to_string();
            assert_eq!(
                error,
                "redirect_uri FQDN other.example does not match client_id leaf.example"
            );
        }
    }

    #[test]
    fn trusted_chain_and_listed_client_id_allow_any_response_uri() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let jwt = make_jwt(
            x5c_header("ES256", &[&chain[0]]),
            direct_post_claims("https://other.example/response"),
            &key,
        );
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        let trust = validate::<P256Verifier>(
            &wallet(),
            &request,
            jwt,
            Some(&[chain.last().unwrap().clone()]),
            Some(&[ClientId("x509_san_dns:leaf.example".to_string())]),
        )
        .unwrap();
        assert_eq!(trust, X509Trust::TrustedChain);
    }

    #[test]
    fn listed_client_id_with_untrusted_certificate_needs_response_uri_on_its_host() {
        let (leaf, key) = self_signed_leaf("leaf.example");
        let jwt = make_jwt(
            x5c_header("ES256", &[&leaf]),
            direct_post_claims("https://other.example/response"),
            &key,
        );
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        let error = validate::<P256Verifier>(
            &wallet(),
            &request,
            jwt,
            None,
            Some(&[ClientId("x509_san_dns:leaf.example".to_string())]),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("does not match client_id") && error.contains("not trusted"),
            "{error}"
        );
    }

    #[test]
    fn untrusted_certificate_is_accepted_when_response_uri_host_matches() {
        // A policy of this crate, not a rule of OID4VP 1.0 §5.9.3: the response still goes to the
        // host the certificate names
        let (leaf, key) = self_signed_leaf("leaf.example");
        let (other_chain, _) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let unrelated_roots = [other_chain.last().unwrap().clone()];
        for roots in [None, Some(&[][..]), Some(&unrelated_roots[..])] {
            let trust = validate_claims(
                direct_post_claims("https://leaf.example/response"),
                &[&leaf],
                &key,
                roots,
            )
            .unwrap();
            assert_eq!(trust, X509Trust::Untrusted);
        }
    }

    #[test]
    fn untrusted_certificate_is_rejected_when_response_uri_host_differs() {
        let (leaf, key) = self_signed_leaf("leaf.example");
        let (other_chain, _) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let unrelated_roots = [other_chain.last().unwrap().clone()];
        for (roots, reason) in [
            (None, "no trusted roots are configured"),
            (Some(&[][..]), "no trusted roots are configured"),
            (
                Some(&unrelated_roots[..]),
                "no trusted root is a valid issuer",
            ),
        ] {
            let error = validate_claims(
                direct_post_claims("https://attacker.example/response"),
                &[&leaf],
                &key,
                roots,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("does not match client_id")
                    && error.contains("not trusted")
                    && error.contains(reason),
                "{error}"
            );
        }
    }

    #[test]
    fn rejected_untrusted_certificate_is_a_typed_error() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let roots = [chain.last().unwrap().clone()];
        let other_host = "https://other.example/response";
        let mut no_origins = dc_api_claims(&[]);
        no_origins
            .as_object_mut()
            .unwrap()
            .remove("expected_origins");
        for claims in [
            direct_post_claims(other_host),
            dc_api_claims(&["https://other.example"]),
            dc_api_claims(&[]),
            no_origins,
        ] {
            let error = validate_claims(claims, &[&chain[0]], &key, None).unwrap_err();
            let untrusted = error.downcast_ref::<UntrustedCertificate>().unwrap();
            assert_eq!(untrusted.chain_error, X509VerificationError::NoTrustedRoots);
            assert!(error
                .to_string()
                .ends_with(": no trusted roots are configured"));
        }

        // The host rule also rejects a trusted chain, and that is not an untrusted certificate
        let error = validate_claims(
            direct_post_claims(other_host),
            &[&chain[0]],
            &key,
            Some(&roots),
        )
        .unwrap_err();
        assert!(error.downcast_ref::<UntrustedCertificate>().is_none());
    }

    #[test]
    fn expired_certificate_under_a_trusted_root_is_refused() {
        let (root, leaf, key) = expired_leaf("leaf.example");
        for roots in [None, Some(std::slice::from_ref(&root))] {
            for uri in [
                "https://leaf.example/response",
                "https://other.example/response",
            ] {
                let error =
                    validate_claims(direct_post_claims(uri), &[&leaf], &key, roots).unwrap_err();
                let untrusted = error.downcast_ref::<UntrustedCertificate>().unwrap();
                assert_eq!(untrusted.chain_error, X509VerificationError::Expired);
            }
        }
    }

    #[test]
    fn untrusted_certificate_still_needs_a_valid_signature() {
        let (leaf, _) = self_signed_leaf("leaf.example");
        let (_, other_key) = self_signed_leaf("leaf.example");
        let error = validate_claims(
            direct_post_claims("https://leaf.example/response"),
            &[&leaf],
            &other_key,
            None,
        )
        .unwrap_err();
        assert!(error.downcast_ref::<UntrustedCertificate>().is_none());
        let error = error.to_string();
        assert!(error.contains("signature could not be verified"), "{error}");
    }

    #[test]
    fn dc_api_untrusted_certificate_needs_every_expected_origin_on_its_host() {
        let (leaf, key) = self_signed_leaf("leaf.example");
        let trust = validate_claims(
            dc_api_claims(&["https://leaf.example"]),
            &[&leaf],
            &key,
            None,
        )
        .unwrap();
        assert_eq!(trust, X509Trust::Untrusted);

        for origins in [
            &["https://attacker.example"][..],
            &["https://leaf.example", "https://attacker.example"][..],
            &[][..],
        ] {
            let error = validate_claims(dc_api_claims(origins), &[&leaf], &key, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("not trusted"), "{error}");
        }
    }

    #[test]
    fn untrusted_certificate_host_comparison() {
        let (leaf, key) = self_signed_leaf("leaf.example");
        let accepted = [
            "https://LEAF.example/response",
            "https://leaf.example:8443/response",
        ];
        for uri in accepted {
            let trust = validate_claims(direct_post_claims(uri), &[&leaf], &key, None).unwrap();
            assert_eq!(trust, X509Trust::Untrusted, "{uri}");
        }
        let refused = [
            "https://leaf.example.attacker.example/response",
            "https://leaf.example@attacker.example/response",
            "https://attacker.example/leaf.example",
            "https://leaf.example./response",
            "https://sub.leaf.example/response",
        ];
        for uri in refused {
            let error = validate_claims(direct_post_claims(uri), &[&leaf], &key, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("not trusted"), "{uri}: {error}");
        }

        let mut dc_api_jwt = dc_api_claims(&["https://attacker.example"]);
        dc_api_jwt["response_mode"] = json!("dc_api.jwt");
        let error = validate_claims(dc_api_jwt, &[&leaf], &key, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not trusted"), "{error}");
        for origin in ["not a url", "https://leaf.example.attacker.example"] {
            let error = validate_claims(dc_api_claims(&[origin]), &[&leaf], &key, None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("not trusted"), "{origin}: {error}");
        }
    }

    #[test]
    fn dc_api_trusted_chain_allows_any_expected_origin() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let trust = validate_claims(
            dc_api_claims(&["https://other.example"]),
            &[&chain[0]],
            &key,
            Some(&[chain.last().unwrap().clone()]),
        )
        .unwrap();
        assert_eq!(trust, X509Trust::TrustedChain);
    }
}
