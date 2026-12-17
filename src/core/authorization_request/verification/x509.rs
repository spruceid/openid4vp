use anyhow::{bail, Context, Result};
use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    prelude::*,
};
use const_oid::{
    db::{
        rfc3280::EMAIL_ADDRESS,
        rfc5280::{
            ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES,
            ID_CE_EXT_KEY_USAGE, ID_CE_INHIBIT_ANY_POLICY, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS,
            ID_CE_POLICY_CONSTRAINTS, ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER,
        },
        rfc5912::{
            ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ECDSA_WITH_SHA_512, SECP_256_R_1, SECP_384_R_1,
            SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        },
    },
    AssociatedOid,
};
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::OffsetDateTime;
use tracing::debug;
use x509_cert::{
    attr::AttributeTypeAndValue,
    der::{referenced::OwnedToRef, Decode, Encode},
    ext::pkix::{
        constraints::name::GeneralSubtree,
        name::{DirectoryString, GeneralName},
        AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage,
        InhibitAnyPolicy, KeyUsage, NameConstraints, PolicyConstraints, SubjectAltName,
        SubjectKeyIdentifier,
    },
    name::Name,
    spki::SubjectPublicKeyInfoRef,
    Certificate,
};

use crate::core::{
    metadata::{parameters::wallet::RequestObjectSigningAlgValuesSupported, WalletMetadata},
    object::ParsingErrorContext,
};

use super::verifier::{RsaVerifier, Verifier};

#[derive(Debug, Clone, thiserror::Error, PartialEq)]
pub enum X509VerificationError {
    #[error("distinguished names do not match")]
    DnMismatch,
    #[error("issuer signature invalid: {reason}")]
    IssuerSignatureInvalid { reason: String },
    #[error("unsupported algorithm: {oid}")]
    UnsupportedAlgorithm { oid: String },
    #[error("issuing certificate is not a CA")]
    IssuerNotCa,
    #[error(
        "non-self-issued intermediate certificates that follow this certificate exceed constraint"
    )]
    ExceedPathLenConstraint,
    #[error("issuing certificate's public key is not authorized to sign")]
    IssuerNotAuthorizedToSign,
    #[error("certificate is expired")]
    Expired,
    #[error("certificate is not yet valid")]
    NotYetValid,
    #[error("chain's self-signed root is not in the trusted roots list")]
    UntrustedRoot,
    #[error("leaf certificate is not authorized to sign (missing digitalSignature key usage)")]
    LeafNotAuthorizedToSign,
    #[error("no trusted root is a valid issuer of the certificate chain")]
    NoValidTrustedRoot,
    #[error("no trusted roots are configured")]
    NoTrustedRoots,
    #[error("request signature could not be verified")]
    SignatureVerificationFailed,
    #[error("{reason}")]
    BadRequest { reason: String },
    #[error("certificate has an unsupported critical extension: {oid}")]
    UnsupportedCriticalExtension { oid: String },
    #[error("certificate extension {oid} is malformed: {reason}")]
    MalformedExtension { oid: String, reason: String },
    #[error("certificate name {name} is not allowed by the name constraints of an issuing CA")]
    NameConstraintViolation { name: String },
    #[error("certificate path requires an explicit certificate policy, which is not supported")]
    ExplicitPolicyRequired,
}

impl X509VerificationError {
    /// Whether the chain is sound but nothing configured vouches for it: no trusted roots are
    /// configured ([`NoTrustedRoots`](Self::NoTrustedRoots)), the chain ends in a self-signed
    /// root that is not trusted ([`UntrustedRoot`](Self::UntrustedRoot)), or no trusted root
    /// claims to have issued its top certificate
    /// ([`NoValidTrustedRoot`](Self::NoValidTrustedRoot)).
    ///
    /// Every other error of [`validate_chain`] means that the chain itself is broken (an
    /// expired certificate, a bad signature, a violated constraint, an unsupported algorithm or
    /// critical extension), whether or not a root is configured.
    pub fn is_unanchored(&self) -> bool {
        matches!(
            self,
            Self::NoTrustedRoots | Self::UntrustedRoot | Self::NoValidTrustedRoot
        )
    }
}

/// Decodes `x5c` entries with or without `=` padding. RFC 7515 §4.1.6 calls for padded base64;
/// unpadded input is also taken on this branch so that verifiers which drop the padding keep
/// working.
const X5C_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The error of an X.509 Client Identifier Prefix request that is rejected because its
/// certificate does not chain to a trusted root.
///
/// `x509_san::validate` and `x509_hash::validate` return it inside an [`anyhow::Error`]. Use
/// `downcast_ref::<UntrustedCertificate>()` to tell an untrusted verifier from a malformed or
/// wrongly signed request.
#[derive(Debug, Clone, thiserror::Error, PartialEq)]
#[error("{message}")]
pub struct UntrustedCertificate {
    message: String,
    /// Why the chain is not trusted, for example [`X509VerificationError::NoTrustedRoots`] or
    /// [`X509VerificationError::Expired`]. `message` already contains its text, so it is not
    /// repeated as the error's `source()`.
    pub chain_error: X509VerificationError,
}

impl UntrustedCertificate {
    /// `context` says what was rejected. The error reads `{context}: {chain_error}`.
    pub(super) fn new(context: &str, chain_error: X509VerificationError) -> Self {
        Self {
            message: format!("{context}: {chain_error}"),
            chain_error,
        }
    }
}

/// Shared functionality from x509_san.rs and x509_hash.rs to check whether the JWT header contains an `x5c` array and valid `alg`
/// Validates and decodes certificate chain
pub fn get_header_certificate(
    wallet_metadata: &WalletMetadata,
    request_jwt: &str,
) -> Result<(Vec<Certificate>, String)> {
    let (headers_b64, _body_b64, _sig_b64) = ssi::claims::jws::split_jws(request_jwt)?;

    let headers_json_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(headers_b64)
        .context("jwt headers were not valid base64url")?;

    let mut headers = serde_json::from_slice::<Map<String, Json>>(&headers_json_bytes)
        .context("jwt headers were not valid json")?;

    let Json::String(alg) = headers
        .remove("alg")
        .context("'alg' was missing from jwt headers")?
    else {
        bail!("'alg' header was not a string")
    };

    let supported_algs: RequestObjectSigningAlgValuesSupported =
        wallet_metadata.get().parsing_error()?;

    if !supported_algs.0.contains(&alg) {
        bail!("request was signed with unsupported algorithm: {alg}")
    }

    let Json::Array(x5chain) = headers
        .remove("x5c")
        .context("'x5c' was missing from jwt headers")?
    else {
        bail!("'x5c' header was not an array")
    };

    if x5chain.is_empty() {
        bail!("'x5c' header was an empty array")
    }

    // Decode full chain
    let chain = x5chain
        .iter()
        .map(|value| {
            let b64 = value
                .as_str()
                .context("certificate in 'x5c' was not a string")?;
            let der = X5C_BASE64
                .decode(b64)
                .context("certificate in 'x5c' was not valid base64")?;
            Certificate::from_der(&der).context("certificate in 'x5c' was not valid DER")
        })
        .collect::<Result<Vec<Certificate>>>()?;

    let leaf_cert = chain.first();

    debug!("Leaf certificate: {leaf_cert:?}");
    Ok((chain, alg))
}

/// Whether the `x5c` chain of an X.509 Client Identifier Prefix request leads to a trusted root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Trust {
    /// The chain was validated to one of the trusted roots: the certificate's identity is
    /// authenticated. See [`validate_chain`] for what is checked.
    ///
    /// Not checked: revocation (no CRL or OCSP lookup), and the leaf's extendedKeyUsage, because
    /// OID4VP 1.0 defines no extended key usage for verifiers.
    TrustedChain,
    /// The chain is sound but does not lead to a trusted root, or no roots are configured (see
    /// [`X509VerificationError::is_unanchored`]). The request was accepted only because its
    /// response goes to the host the certificate names, so the verifier's identity is not
    /// authenticated and must not be shown as such. Accepting it is this crate's policy: OID4VP
    /// 1.0 §5.9.3 requires the Wallet to validate the trust chain.
    Untrusted,
}

/// Ensure the certificate chain is anchored in a trusted root, each certificate signature in it
/// is valid, and the request JWT is signed by the leaf.
///
/// `None` and an empty slice both mean that no root is trusted: every chain is rejected.
pub fn validate_chain_and_signature<V: Verifier>(
    chain: &[Certificate],
    trusted_roots: Option<&[Certificate]>,
    alg: String,
    request_jwt: String,
) -> Result<(), X509VerificationError> {
    validate_chain(chain, trusted_roots)?;
    validate_signature::<V>(chain, alg, request_jwt)
}

/// Validate the certificate chain (leaf first) and ensure it is anchored in a trusted root.
///
/// The `x5c` certificates are checked first, with or without trusted roots (RFC 5280 §6.1):
/// - every certificate: no unsupported critical extension, no duplicate or malformed extension
///   that this function processes;
/// - the leaf's validity period, then each link: the issuer's name and signature, that the
///   issuer is a CA allowed to sign certificates (basicConstraints, keyUsage) and within its
///   validity period;
/// - the pathLenConstraint and the nameConstraints of every CA above each certificate.
///
/// Then the anchor: the top certificate is a trusted root, or is issued by one. A trusted root
/// that names the top certificate's issuer is checked like any other link, its nameConstraints
/// and pathLenConstraint included; any of several roots with the same name may anchor the chain.
///
/// Errors for which [`X509VerificationError::is_unanchored`] is true say only that no trusted
/// root vouches for a chain that is otherwise sound. `None` and an empty slice both mean that no
/// root is trusted: a sound chain is then rejected with [`X509VerificationError::NoTrustedRoots`].
///
/// Supported certificate signatures: ECDSA on P-256 or P-384 with SHA-256, SHA-384 or SHA-512,
/// and RSA PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512. Any other algorithm rejects the chain
/// with [`X509VerificationError::UnsupportedAlgorithm`].
///
/// Critical extensions that are understood: basicConstraints, keyUsage, nameConstraints,
/// subjectAltName, subjectKeyIdentifier, authorityKeyIdentifier, extKeyUsage (not enforced),
/// certificatePolicies and inhibitAnyPolicy (no policy is required, so they cannot fail the
/// path), and policyConstraints without requireExplicitPolicy. Name constraints are processed for
/// dNSName, directoryName and uniformResourceIdentifier; a constraint on another name type
/// rejects a certificate that has a name of that type. directoryName values are compared without
/// case and with spaces folded, not with the full RFC 4518 preparation. extKeyUsage is not
/// enforced in CA certificates either. Revocation is not checked.
pub fn validate_chain(
    chain: &[Certificate],
    trusted_roots: Option<&[Certificate]>,
) -> Result<(), X509VerificationError> {
    let top = chain.last().ok_or(X509VerificationError::BadRequest {
        reason: ("'x5c' certificate chain was empty".to_string()),
    })?;
    let x5c: Vec<&Certificate> = chain.iter().collect();
    for certificate in &x5c {
        check_extensions(certificate)?;
    }
    validate_full_chain(&x5c)?;

    let trusted_roots = match trusted_roots {
        Some(roots) if !roots.is_empty() => roots,
        _ => {
            debug!("No trusted roots provided: the 'x5c' chain cannot be trusted");
            return Err(X509VerificationError::NoTrustedRoots);
        }
    };

    if is_self_issued(top) {
        let top_is_ca = is_ca(top)?;
        if top_is_ca && trusted_roots.contains(top) {
            return Ok(());
        }
        // A self-issued certificate is normally signed by its own key, so a trusted root with
        // the same name whose key did not sign it says nothing about the chain. One whose key
        // did (a CA key rollover) must anchor it: if the path then fails, report why. A root
        // that is not a CA anchors nothing, so a pinned non-CA certificate stays unanchored.
        let mut first_error = None;
        for root in trusted_roots
            .iter()
            .filter(|root| matches!(is_ca(root), Ok(true)))
            .filter(|root| root.tbs_certificate.subject == top.tbs_certificate.issuer)
            .filter(|root| verify_issuer_signature(root, top).is_ok())
        {
            match anchor_chain(&x5c, root) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        return Err(if top_is_ca {
            X509VerificationError::UntrustedRoot
        } else {
            X509VerificationError::NoValidTrustedRoot
        });
    }

    // A trusted root that names the top certificate's issuer must anchor the chain: if none of
    // them does, report why rather than treating the chain as unanchored.
    let mut first_error = None;
    for root in trusted_roots
        .iter()
        .filter(|root| may_have_issued(root, top))
    {
        match anchor_chain(&x5c, root) {
            Ok(()) => return Ok(()),
            Err(error) => {
                debug!(
                    "trusted root {} does not anchor the chain: {error}",
                    root.tbs_certificate.subject
                );
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error.unwrap_or(X509VerificationError::NoValidTrustedRoot))
}

/// Whether `root` may be the issuer of `certificate`: its subject is the certificate's issuer,
/// and their key identifiers, when both are present, are the same.
fn may_have_issued(root: &Certificate, certificate: &Certificate) -> bool {
    if root.tbs_certificate.subject != certificate.tbs_certificate.issuer {
        return false;
    }
    let authority_key_id = extension::<AuthorityKeyIdentifier>(certificate)
        .ok()
        .flatten()
        .and_then(|aki| aki.key_identifier);
    let subject_key_id = extension::<SubjectKeyIdentifier>(root).ok().flatten();
    match (authority_key_id, subject_key_id) {
        (Some(aki), Some(ski)) => aki == ski.0,
        _ => true,
    }
}

/// Validate the link from the top of `x5c` to the trusted `root`, and the constraints of the
/// whole path with `root` as its anchor.
fn anchor_chain(x5c: &[&Certificate], root: &Certificate) -> Result<(), X509VerificationError> {
    let top = x5c.last().ok_or(X509VerificationError::BadRequest {
        reason: ("'x5c' certificate chain was empty".to_string()),
    })?;
    check_extensions(root)?;
    validate_chain_steps(top, root)?;
    let mut path = x5c.to_vec();
    path.push(root);
    check_path_constraints(&path)
}

/// Ensure the request JWT is signed by the leaf certificate of the chain, and that the leaf may
/// sign. This says nothing about who the leaf belongs to: see [`validate_chain`].
pub fn validate_signature<V: Verifier>(
    chain: &[Certificate],
    alg: String,
    request_jwt: String,
) -> Result<(), X509VerificationError> {
    let leaf_cert = chain.first().ok_or(X509VerificationError::BadRequest {
        reason: ("'x5c' certificate chain was empty".to_string()),
    })?;

    // A leaf certificate should have the digitalSignature bit asserted (RFC 5280 §4.2.1.3) in order to verify request object signatures
    if let Some(ku) = extension::<KeyUsage>(leaf_cert)? {
        if !ku.digital_signature() {
            return Err(X509VerificationError::LeafNotAuthorizedToSign);
        }
    }

    let verifier = V::from_spki(
        leaf_cert
            .tbs_certificate
            .subject_public_key_info
            .owned_to_ref(),
        alg,
    )
    .map_err(|_| X509VerificationError::BadRequest {
        reason: ("unable to parse SPKI".to_string()),
    })?;

    let (headers_b64, body_b64, sig_b64) =
        ssi::claims::jws::split_jws(&request_jwt).map_err(|_| {
            X509VerificationError::BadRequest {
                reason: ("request object jwt was malformed".to_string()),
            }
        })?;

    let payload = [headers_b64.as_bytes(), b".", body_b64.as_bytes()].concat();
    let signature =
        BASE64_URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| X509VerificationError::BadRequest {
                reason: ("could not decode base64url encoded jwt signature".to_string()),
            })?;

    verifier
        .verify(&payload, &signature)
        .map_err(|_| X509VerificationError::SignatureVerificationFailed)?;

    Ok(())
}

/// Validate the leaf's validity period, each link of `chain` (leaf first), and the constraints of
/// the path.
fn validate_full_chain(chain: &[&Certificate]) -> Result<(), X509VerificationError> {
    if chain.is_empty() {
        return Err(X509VerificationError::BadRequest {
            reason: ("'x5c' certificate chain was empty".to_string()),
        });
    }
    // check leaf cert's validity period, issuers are checked in validate_chain_steps
    check_cert_validity_period(chain[0])?;

    for window in chain.windows(2) {
        let &[child, parent] = window else { continue };
        validate_chain_steps(child, parent)?;
    }
    check_path_constraints(chain)
}

/// Check the pathLenConstraint and the nameConstraints of every CA in `path` (leaf first) against
/// the certificates below it (RFC 5280 §6.1.3 (b), (c) and §6.1.4 (g), (m)).
fn check_path_constraints(path: &[&Certificate]) -> Result<(), X509VerificationError> {
    // pathLenConstraint counts only non-self-issued intermediates (RFC 5280 §4.2.1.9).
    let mut non_self_issued_below = 0;
    for (position, window) in path.windows(2).enumerate() {
        let &[child, parent] = window else { continue };

        if position > 0 && !is_self_issued(child) {
            non_self_issued_below += 1
        }

        if let Some(max_path_len) = path_len(parent)? {
            if non_self_issued_below > usize::from(max_path_len) {
                return Err(X509VerificationError::ExceedPathLenConstraint);
            }
        }
    }

    for (position, ca) in path.iter().enumerate().skip(1) {
        let Some(constraints) = extension::<NameConstraints>(ca)? else {
            continue;
        };
        for (below, certificate) in path[..position].iter().enumerate() {
            // A self-issued intermediate is exempt, the leaf never is (RFC 5280 §6.1.4 (b))
            if below > 0 && is_self_issued(certificate) {
                continue;
            }
            check_name_constraints(certificate, &constraints)?;
        }
    }
    Ok(())
}

/// RFC 5280 §3.2: Self-issued certificates are CA certificates in which the issuer and subject are the same entity.
fn is_self_issued(cert: &Certificate) -> bool {
    cert.tbs_certificate.subject == cert.tbs_certificate.issuer
}

/// The value of the extension `T` of `cert`, if present. A duplicate or undecodable extension is
/// an error, never read as absent.
fn extension<'a, T: Decode<'a> + AssociatedOid>(
    cert: &'a Certificate,
) -> Result<Option<T>, X509VerificationError> {
    cert.tbs_certificate
        .get::<T>()
        .map(|found| found.map(|(_critical, value)| value))
        .map_err(|e| X509VerificationError::MalformedExtension {
            oid: T::OID.to_string(),
            reason: e.to_string(),
        })
}

/// Reject a certificate with a duplicate extension (RFC 5280 §4.2), a malformed extension that
/// path validation reads, or a critical extension that it does not process.
fn check_extensions(cert: &Certificate) -> Result<(), X509VerificationError> {
    let extensions = cert
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or_default();
    for (index, ext) in extensions.iter().enumerate() {
        let oid = ext.extn_id;
        if extensions[..index].iter().any(|other| other.extn_id == oid) {
            return Err(X509VerificationError::MalformedExtension {
                oid: oid.to_string(),
                reason: "the extension appears more than once".into(),
            });
        }
        let value = ext.extn_value.as_bytes();
        let decoded = match oid {
            ID_CE_BASIC_CONSTRAINTS => BasicConstraints::from_der(value).map(drop),
            ID_CE_KEY_USAGE => KeyUsage::from_der(value).map(drop),
            ID_CE_NAME_CONSTRAINTS => NameConstraints::from_der(value).map(drop),
            ID_CE_SUBJECT_ALT_NAME => SubjectAltName::from_der(value).map(drop),
            ID_CE_SUBJECT_KEY_IDENTIFIER => SubjectKeyIdentifier::from_der(value).map(drop),
            ID_CE_AUTHORITY_KEY_IDENTIFIER => AuthorityKeyIdentifier::from_der(value).map(drop),
            ID_CE_POLICY_CONSTRAINTS => {
                let constraints = PolicyConstraints::from_der(value).map_err(|e| {
                    X509VerificationError::MalformedExtension {
                        oid: oid.to_string(),
                        reason: e.to_string(),
                    }
                })?;
                // Policies are not processed, so a path that must carry an acceptable policy
                // cannot be validated
                if constraints.require_explicit_policy.is_some() {
                    return Err(X509VerificationError::ExplicitPolicyRequired);
                }
                Ok(())
            }
            // Understood, but without an effect on the path: no extended key usage is required
            // of a verifier, and with no required certificate policy (RFC 5280 §6.1.1 (c), (e),
            // (f) with their default values), policy information cannot fail a path. Only a
            // critical one must still decode.
            ID_CE_EXT_KEY_USAGE if ext.critical => ExtendedKeyUsage::from_der(value).map(drop),
            ID_CE_CERTIFICATE_POLICIES if ext.critical => {
                CertificatePolicies::from_der(value).map(drop)
            }
            ID_CE_INHIBIT_ANY_POLICY if ext.critical => InhibitAnyPolicy::from_der(value).map(drop),
            ID_CE_EXT_KEY_USAGE | ID_CE_CERTIFICATE_POLICIES | ID_CE_INHIBIT_ANY_POLICY => Ok(()),
            _ if ext.critical => {
                return Err(X509VerificationError::UnsupportedCriticalExtension {
                    oid: oid.to_string(),
                })
            }
            _ => Ok(()),
        };
        decoded.map_err(|e| X509VerificationError::MalformedExtension {
            oid: oid.to_string(),
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

fn is_ca(cert: &Certificate) -> Result<bool, X509VerificationError> {
    Ok(extension::<BasicConstraints>(cert)?.is_some_and(|bc| bc.ca))
}

fn path_len(cert: &Certificate) -> Result<Option<u8>, X509VerificationError> {
    Ok(extension::<BasicConstraints>(cert)?.and_then(|bc| bc.path_len_constraint))
}

fn key_cert_sign(cert: &Certificate) -> Result<bool, X509VerificationError> {
    Ok(extension::<KeyUsage>(cert)?.is_some_and(|ku| ku.key_cert_sign()))
}

fn validate_chain_steps(
    subject: &Certificate,
    candidate_issuer: &Certificate,
) -> Result<(), X509VerificationError> {
    if subject.tbs_certificate.issuer != candidate_issuer.tbs_certificate.subject {
        return Err(X509VerificationError::DnMismatch);
    } else {
        verify_issuer_signature(candidate_issuer, subject)?;
    }

    if !is_ca(candidate_issuer)? {
        return Err(X509VerificationError::IssuerNotCa);
    }
    if !key_cert_sign(candidate_issuer)? {
        return Err(X509VerificationError::IssuerNotAuthorizedToSign);
    }
    // leaf validity was tested previously, verify intermediates + root
    check_cert_validity_period(candidate_issuer)?;

    Ok(())
}

fn check_cert_validity_period(certificate: &Certificate) -> Result<(), X509VerificationError> {
    let validity = certificate.tbs_certificate.validity;
    if OffsetDateTime::from(validity.not_after.to_system_time()) < OffsetDateTime::now_utc() {
        return Err(X509VerificationError::Expired);
    };
    if OffsetDateTime::from(validity.not_before.to_system_time()) > OffsetDateTime::now_utc() {
        return Err(X509VerificationError::NotYetValid);
    };
    Ok(())
}

/// A name of a certificate, as name constraints see it.
enum ConstrainedName<'a> {
    Dns(&'a str),
    Directory(&'a Name),
    Uri(&'a str),
    /// A name type whose constraints are not processed, by its RFC 5280 name.
    Other(&'static str),
}

impl ConstrainedName<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Self::Dns(_) => "dNSName",
            Self::Directory(_) => "directoryName",
            Self::Uri(_) => "uniformResourceIdentifier",
            Self::Other(kind) => kind,
        }
    }
}

impl std::fmt::Display for ConstrainedName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dns(name) | Self::Uri(name) => write!(f, "{} {name}", self.kind()),
            Self::Directory(name) => write!(f, "{} {name}", self.kind()),
            Self::Other(kind) => f.write_str(kind),
        }
    }
}

fn constrained_name(name: &GeneralName) -> ConstrainedName<'_> {
    match name {
        GeneralName::DnsName(dns) => ConstrainedName::Dns(dns.as_str()),
        GeneralName::DirectoryName(dn) => ConstrainedName::Directory(dn),
        GeneralName::UniformResourceIdentifier(uri) => ConstrainedName::Uri(uri.as_str()),
        GeneralName::Rfc822Name(_) => ConstrainedName::Other("rfc822Name"),
        GeneralName::IpAddress(_) => ConstrainedName::Other("iPAddress"),
        GeneralName::OtherName(_) => ConstrainedName::Other("otherName"),
        GeneralName::EdiPartyName(_) => ConstrainedName::Other("ediPartyName"),
        GeneralName::RegisteredId(_) => ConstrainedName::Other("registeredID"),
    }
}

/// Check the subject and subjectAltName names of `cert` against a CA's name constraints (RFC
/// 5280 §4.2.1.10). Each name must be within a permitted subtree of its type, if the CA lists
/// any, and in no excluded subtree. A constraint on a type that is not processed here rejects a
/// certificate that has a name of that type.
fn check_name_constraints(
    cert: &Certificate,
    constraints: &NameConstraints,
) -> Result<(), X509VerificationError> {
    let alt_names = extension::<SubjectAltName>(cert)?.map(|san| san.0);
    let subject = &cert.tbs_certificate.subject;
    let mut names: Vec<ConstrainedName> =
        alt_names.iter().flatten().map(constrained_name).collect();
    if !subject.0.is_empty() {
        names.push(ConstrainedName::Directory(subject));
    }
    // An emailAddress attribute in the subject is an rfc822Name (RFC 5280 §4.2.1.10)
    if subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .any(|attribute| attribute.oid == EMAIL_ADDRESS)
    {
        names.push(ConstrainedName::Other("rfc822Name"));
    }

    let permitted = constraints
        .permitted_subtrees
        .as_deref()
        .unwrap_or_default();
    let excluded = constraints.excluded_subtrees.as_deref().unwrap_or_default();
    for subtree in permitted.iter().chain(excluded) {
        // RFC 5280 §4.2.1.10: minimum MUST be zero, and maximum MUST be absent
        if subtree.minimum != 0 || subtree.maximum.is_some() {
            return Err(X509VerificationError::MalformedExtension {
                oid: ID_CE_NAME_CONSTRAINTS.to_string(),
                reason: "a subtree sets minimum or maximum".into(),
            });
        }
    }

    for name in &names {
        let violation = || X509VerificationError::NameConstraintViolation {
            name: name.to_string(),
        };
        let permitted = subtrees_of_kind(permitted, name.kind());
        let excluded = subtrees_of_kind(excluded, name.kind());
        if permitted.is_empty() && excluded.is_empty() {
            continue;
        }
        if matches!(name, ConstrainedName::Other(_)) {
            return Err(violation());
        }
        if !permitted.is_empty() && !permitted.iter().any(|base| name_within(name, base, false)) {
            return Err(violation());
        }
        if excluded.iter().any(|base| name_within(name, base, true)) {
            return Err(violation());
        }
    }
    Ok(())
}

fn subtrees_of_kind<'a>(subtrees: &'a [GeneralSubtree], kind: &str) -> Vec<ConstrainedName<'a>> {
    subtrees
        .iter()
        .map(|subtree| constrained_name(&subtree.base))
        .filter(|base| base.kind() == kind)
        .collect()
}

/// Whether `name` is within the subtree `base` of the same type. For an `excluded` subtree, also
/// true when a wildcard DNS name could match a name within `base`. A URI without a host is never
/// within a permitted subtree and always within an excluded one, so any URI constraint rejects
/// it.
fn name_within(name: &ConstrainedName, base: &ConstrainedName, excluded: bool) -> bool {
    match (name, base) {
        (ConstrainedName::Dns(name), ConstrainedName::Dns(base)) => {
            let name = name.to_ascii_lowercase();
            let base = base.to_ascii_lowercase();
            if dns_within(&name, &base) {
                return true;
            }
            // `*.bank.example` matches `www.bank.example`, which is within an excluded
            // `www.bank.example`
            excluded
                && name.strip_prefix("*.").is_some_and(|domain| {
                    // The wildcard stands for a single label
                    base.split_once('.')
                        .is_some_and(|(_, parent)| parent == domain)
                })
        }
        (ConstrainedName::Directory(name), ConstrainedName::Directory(base)) => {
            base.0.len() <= name.0.len()
                && base.0.iter().zip(name.0.iter()).all(|(base_rdn, rdn)| {
                    base_rdn.0.len() == rdn.0.len()
                        && base_rdn.0.iter().all(|base_attribute| {
                            rdn.0
                                .iter()
                                .any(|attribute| attribute_matches(attribute, base_attribute))
                        })
                })
        }
        (ConstrainedName::Uri(uri), ConstrainedName::Uri(base)) => {
            let Some(host) = url::Url::parse(uri)
                .ok()
                .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            else {
                return excluded;
            };
            let base = base.to_ascii_lowercase();
            // A URI constraint is a host, or a domain when it starts with a period
            if base.starts_with('.') {
                host.ends_with(&base)
            } else {
                host == base
            }
        }
        _ => false,
    }
}

/// Whether the DNS name `name` is `base` or one of its subdomains, compared by whole labels. A
/// `base` that starts with a period matches subdomains only, and an empty `base` matches every
/// name. Both must already be lowercase.
fn dns_within(name: &str, base: &str) -> bool {
    if base.is_empty() {
        return true;
    }
    if base.starts_with('.') {
        return name.ends_with(base);
    }
    name == base
        || name
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// RFC 5280 §7.1 compares attribute values after RFC 4518 string preparation; this compares
/// them as text without case and with runs of spaces folded, or byte for byte otherwise.
fn attribute_matches(attribute: &AttributeTypeAndValue, base: &AttributeTypeAndValue) -> bool {
    if attribute.oid != base.oid {
        return false;
    }
    if attribute.value == base.value {
        return true;
    }
    fn text(attribute: &AttributeTypeAndValue) -> Option<String> {
        let value = DirectoryString::from_der(&attribute.value.to_der().ok()?).ok()?;
        let text = match value {
            DirectoryString::PrintableString(s) => s.to_string(),
            DirectoryString::TeletexString(s) => s.to_string(),
            DirectoryString::Utf8String(s) => s,
        };
        Some(
            text.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        )
    }
    matches!((text(attribute), text(base)), (Some(a), Some(b)) if a == b)
}

fn verify_issuer_signature(
    candidate_issuer: &Certificate,
    subject: &Certificate,
) -> Result<(), X509VerificationError> {
    let spki = candidate_issuer
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();
    let tbs = subject
        .tbs_certificate
        .to_der()
        .context("failed to encode subject TBS certificate")
        .map_err(invalid_sig)?;
    // RFC 5280 §4.1.1.2: the signed algorithm identifier must be the outer one
    if subject.signature_algorithm != subject.tbs_certificate.signature {
        return Err(X509VerificationError::IssuerSignatureInvalid {
            reason: "signatureAlgorithm differs from the signature field it signs".into(),
        });
    }
    let sig = subject.signature.raw_bytes();
    let oid = subject.signature_algorithm.oid;

    let result = if oid == ECDSA_WITH_SHA_256 {
        verify_ecdsa(spki, &Sha256::digest(&tbs), sig)?
    } else if oid == ECDSA_WITH_SHA_384 {
        verify_ecdsa(spki, &Sha384::digest(&tbs), sig)?
    } else if oid == ECDSA_WITH_SHA_512 {
        verify_ecdsa(spki, &Sha512::digest(&tbs), sig)?
    } else if oid == SHA_256_WITH_RSA_ENCRYPTION {
        RsaVerifier::from_spki(spki, String::from("RS256"))
            .map_err(invalid_sig)?
            .verify(&tbs, sig)
    } else if oid == SHA_384_WITH_RSA_ENCRYPTION {
        RsaVerifier::from_spki(spki, String::from("RS384"))
            .map_err(invalid_sig)?
            .verify(&tbs, sig)
    } else if oid == SHA_512_WITH_RSA_ENCRYPTION {
        RsaVerifier::from_spki(spki, String::from("RS512"))
            .map_err(invalid_sig)?
            .verify(&tbs, sig)
    } else {
        return Err(X509VerificationError::UnsupportedAlgorithm {
            oid: oid.to_string(),
        });
    };

    result.map_err(invalid_sig)
}

/// Verify a DER ECDSA signature over `prehash`. The curve comes from the issuer's key, and the
/// digest from the signature algorithm: X.509 allows, for example, a P-384 key to sign with
/// SHA-256.
fn verify_ecdsa(
    spki: SubjectPublicKeyInfoRef<'_>,
    prehash: &[u8],
    signature: &[u8],
) -> Result<Result<()>, X509VerificationError> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;

    let curve = spki
        .algorithm
        .parameters_oid()
        .context("the issuer's key is not an EC key with a named curve")
        .map_err(invalid_sig)?;
    Ok(if curve == SECP_256_R_1 {
        let key = p256::ecdsa::VerifyingKey::try_from(spki).map_err(invalid_sig)?;
        p256::ecdsa::Signature::from_der(signature)
            .and_then(|signature| key.verify_prehash(prehash, &signature))
            .map_err(anyhow::Error::from)
    } else if curve == SECP_384_R_1 {
        let key = p384::ecdsa::VerifyingKey::try_from(spki).map_err(invalid_sig)?;
        p384::ecdsa::Signature::from_der(signature)
            .and_then(|signature| key.verify_prehash(prehash, &signature))
            .map_err(anyhow::Error::from)
    } else {
        return Err(X509VerificationError::UnsupportedAlgorithm {
            oid: curve.to_string(),
        });
    })
}

fn invalid_sig<E: std::fmt::Debug>(e: E) -> X509VerificationError {
    X509VerificationError::IssuerSignatureInvalid {
        reason: format!("{e:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::authorization_request::verification::{
        test_util::*,
        verifier::{P256Verifier, P384Verifier},
    };
    use rcgen::{
        DistinguishedName,
        KeyUsagePurpose::{DigitalSignature, KeyCertSign, KeyEncipherment},
        SignatureAlgorithm,
    };
    use serde_json::json;

    struct Leaf {
        cert: Certificate,
        key: SigningKey,
    }

    #[test]
    fn x5c_is_decoded_with_or_without_padding() {
        // A certificate whose DER length is not a multiple of 3, so its base64 form is padded
        let leaf =
            std::iter::repeat_with(|| self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf"))
                .find(|leaf| leaf.cert.to_der().unwrap().len() % 3 != 0)
                .unwrap();
        let der = leaf.cert.to_der().unwrap();
        for b64 in [
            BASE64_STANDARD.encode(&der),
            BASE64_STANDARD_NO_PAD.encode(&der),
        ] {
            let jwt = make_jwt(json!({ "alg": "ES256", "x5c": [b64] }), &leaf.key);
            let (chain, _) = get_header_certificate(&wallet(), &jwt).unwrap();
            assert_eq!(chain, [leaf.cert.clone()]);
        }

        let jwt = make_jwt(json!({ "alg": "ES256", "x5c": ["not base64!"] }), &leaf.key);
        let error = get_header_certificate(&wallet(), &jwt).unwrap_err();
        assert!(error.to_string().contains("not valid base64"), "{error}");
    }

    /// Self-signed P-256 CA cert + its signing key
    fn self_signed_cert(alg: &'static SignatureAlgorithm, common_name: &str) -> Leaf {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        let key_pair = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyCertSign, DigitalSignature];
        let cert = params.self_signed(&key_pair).unwrap();

        let key = SigningKey::from_pkcs8_der(&key_pair.serialize_der()).unwrap();
        Leaf {
            cert: to_x509(&cert),
            key,
        }
    }

    #[test]
    fn decode_multi_cert_chain() {
        // Test get_header_certificate ability to decode multi certificate chain and extract alg from header
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);

        let jwt = make_jwt(
            x5c_header(
                "ES256",
                &[&chain[0].clone(), &chain.last().unwrap().clone()],
            ),
            &key,
        );

        let (chain, alg) = get_header_certificate(&wallet(), &jwt).unwrap();
        assert_eq!(alg, "ES256");
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn header_missing_alg() {
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf");
        let jwt = make_jwt(json!({ "x5c": [] }), &leaf.key);
        let err = get_header_certificate(&wallet(), &jwt).unwrap_err();
        assert!(err.to_string().contains("'alg' was missing"));
    }

    #[test]
    fn header_rejects_unsupported_alg() {
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf");
        let jwt = make_jwt(x5c_header("ES384", &[&leaf.cert]), &leaf.key);
        assert!(get_header_certificate(&wallet(), &jwt)
            .unwrap_err()
            .to_string()
            .contains("unsupported algorithm"));
    }

    #[test]
    fn header_missing_x5c() {
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf");
        let jwt = make_jwt(json!({ "alg": "ES256" }), &leaf.key);
        assert!(get_header_certificate(&wallet(), &jwt)
            .unwrap_err()
            .to_string()
            .contains("'x5c' was missing"));
    }

    #[test]
    fn header_rejects_empty_x5c() {
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf");
        let jwt = make_jwt(json!({ "alg": "ES256", "x5c": [] }), &leaf.key);
        assert!(get_header_certificate(&wallet(), &jwt)
            .unwrap_err()
            .to_string()
            .contains("empty array"));
    }

    #[test]
    fn no_trusted_roots_rejected() {
        // With no roots configured, no chain is trusted, but the signature check alone passes
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "leaf");
        let jwt = make_jwt(x5c_header("ES256", &[&leaf.cert]), &leaf.key);
        assert_eq!(
            validate_chain_and_signature::<P256Verifier>(
                std::slice::from_ref(&leaf.cert),
                None,
                "ES256".into(),
                jwt.clone(),
            ),
            Err(X509VerificationError::NoTrustedRoots)
        );
        validate_signature::<P256Verifier>(std::slice::from_ref(&leaf.cert), "ES256".into(), jwt)
            .unwrap();
    }

    #[test]
    // JWT signature is signed by the wrong key (not leaf certificate's key)
    fn invalid_jwt_signature() {
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "cert");
        let other = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "cert");
        let jwt = make_jwt(x5c_header("ES256", &[&leaf.cert]), &other.key);
        assert_eq!(
            validate_signature::<P256Verifier>(
                std::slice::from_ref(&leaf.cert),
                "ES256".into(),
                jwt
            ),
            Err(X509VerificationError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn empty_chain_is_rejected() {
        assert!(validate_chain_and_signature::<P256Verifier>(
            &[],
            None,
            "ES256".into(),
            "a.b.c".into(),
        )
        .unwrap_err()
        .to_string()
        .contains("chain was empty"));
    }

    #[test]
    // x5c carries only the leaf; the issuing root lives in trusted_roots
    fn accepts_chain_when_root_appended_from_trusted_roots() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ]);
        let jwt = make_jwt(x5c_header("ES384", &[&chain[0].clone()]), &key);
        validate_chain_and_signature::<P384Verifier>(
            &[chain[0].clone(), chain[1].clone()],
            Some(&[chain.last().unwrap().clone()]),
            "ES384".into(),
            jwt,
        )
        .unwrap();
    }

    #[test]
    // Root on x5c is not included in trusted roots
    fn rejects_with_untrusted_root() {
        let (chain, key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let trusted_root_1 = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "trusted_root_1");
        let jwt = make_jwt(x5c_header("ES256", &[&chain[0].clone()]), &key);

        let formatted_chain = [chain[0].clone(), chain[1].clone()];
        let formatted_trusted_roots = [trusted_root_1.cert];
        assert!(validate_chain_and_signature::<P256Verifier>(
            &formatted_chain,
            Some(&formatted_trusted_roots),
            "ES256".into(),
            jwt,
        )
        .unwrap_err()
        .to_string()
        .contains("root is not in the trusted roots list"));
    }

    #[test]
    fn empty_trusted_roots_rejected() {
        // An empty list of roots trusts nothing, like `None`
        let leaf = self_signed_cert(&rcgen::PKCS_ECDSA_P384_SHA384, "leaf");
        let jwt = make_jwt(x5c_header("ES384", &[&leaf.cert]), &leaf.key);
        assert_eq!(
            validate_chain_and_signature::<P384Verifier>(
                std::slice::from_ref(&leaf.cert),
                Some(&[]),
                "ES384".into(),
                jwt,
            ),
            Err(X509VerificationError::NoTrustedRoots)
        );
    }

    #[test]
    // Root is trusted, but leaf certificate signs intermediate cert
    fn rejects_with_leaf_as_issuer() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".into()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyCertSign];
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        leaf_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        leaf_params.key_usages = vec![KeyCertSign];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &root_cert, &root_key)
            .unwrap();

        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut inter_params = CertificateParams::new(vec!["inter.example".into()]).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params.key_usages = vec![KeyCertSign];
        let inter_cert = inter_params
            .signed_by(&inter_key, &leaf_cert, &leaf_key)
            .unwrap();

        let key = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let x509_chain = [
            &to_x509(&leaf_cert),
            &to_x509(&inter_cert),
            &to_x509(&root_cert),
        ];

        let jwt = make_jwt(x5c_header("ES256", &x509_chain), &key);

        let err = validate_chain_and_signature::<P256Verifier>(
            &[
                x509_chain[0].clone(),
                x509_chain[1].clone(),
                x509_chain[2].clone(),
            ],
            Some(&[to_x509(&root_cert)]),
            "ES256".into(),
            jwt,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            X509VerificationError::IssuerSignatureInvalid { .. }
        ));
    }

    #[test]
    // Include postdated leaf - should fail early
    fn postdated_leaf() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        use time::Duration;

        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".into()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyCertSign];
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();

        // Valid 10 days from now
        let now = OffsetDateTime::now_utc();
        leaf_params.not_before = now + Duration::days(10);
        leaf_params.not_after = now + Duration::days(375);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &root_cert, &root_key)
            .unwrap();

        let key = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let x509_chain = [&to_x509(&leaf_cert), &to_x509(&root_cert)];

        let jwt = make_jwt(x5c_header("ES256", &x509_chain), &key);

        let err = validate_chain_and_signature::<P256Verifier>(
            &[x509_chain[0].clone(), x509_chain[1].clone()],
            Some(&[to_x509(&root_cert)]),
            "ES256".into(),
            jwt,
        )
        .unwrap_err();
        assert_eq!(err, X509VerificationError::NotYetValid,);
    }

    #[test]
    // Include expired certificate in chain
    fn expired_cert() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        use time::Duration;

        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".into()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyCertSign];
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut inter_params = CertificateParams::new(vec!["inter.example".into()]).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params.key_usages = vec![KeyCertSign];
        // Expired yesterday
        let now = OffsetDateTime::now_utc();
        inter_params.not_before = now - Duration::days(10);
        inter_params.not_after = now - Duration::days(1);
        let inter_cert = inter_params
            .signed_by(&inter_key, &root_cert, &root_key)
            .unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &inter_cert, &inter_key)
            .unwrap();

        let key = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let x509_chain = [
            &to_x509(&leaf_cert),
            &to_x509(&inter_cert),
            &to_x509(&root_cert),
        ];

        let jwt = make_jwt(x5c_header("ES256", &x509_chain), &key);

        let err = validate_chain_and_signature::<P256Verifier>(
            &[
                x509_chain[0].clone(),
                x509_chain[1].clone(),
                x509_chain[2].clone(),
            ],
            Some(&[to_x509(&root_cert)]),
            "ES256".into(),
            jwt,
        )
        .unwrap_err();

        assert_eq!(err, X509VerificationError::Expired,);
    }

    #[test]
    // Reject leaf that doesn't assert digitalSignature bit in KeyUsage extension
    fn reject_leaf_without_digital_signature_bit() {
        use rcgen::{CertificateParams, KeyPair};
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        leaf_params.key_usages = vec![KeyEncipherment]; // indicates the key should only be used for key management
        let leaf_cert = leaf_params.self_signed(&leaf_key).unwrap();
        let key = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
        let x509_chain = [&to_x509(&leaf_cert)];

        let jwt = make_jwt(x5c_header("ES384", &x509_chain), &key);
        let err = validate_signature::<P384Verifier>(&[x509_chain[0].clone()], "ES384".into(), jwt)
            .unwrap_err()
            .to_string();

        assert!(err.contains("is not authorized"))
    }

    #[test]
    // Test valid signature between pair of certificates (root and leaf)
    fn step_issuer_subject_success() {
        let (chain, _key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        assert!(validate_chain_steps(&chain[0], &chain.last().unwrap()).is_ok());
    }

    #[test]
    // Reject distinguished names not matching in pair of two self signed certificates
    fn reject_dn_mismatch() {
        let cert1 = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "cert1").cert;
        let cert2 = self_signed_cert(&rcgen::PKCS_ECDSA_P256_SHA256, "cert2").cert;
        assert_eq!(
            validate_chain_steps(&cert1, &cert2).unwrap_err(),
            X509VerificationError::DnMismatch
        )
    }

    #[test]
    // Reject when an unrelated cert is not the signer of leaf
    fn reject_broken_signature() {
        let (chain, _key) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        let (unrelated_chain, _) = issued_chain(&[
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ]);
        assert!(matches!(
            validate_chain_steps(&chain[0], &unrelated_chain.last().unwrap()).unwrap_err(),
            X509VerificationError::IssuerSignatureInvalid { .. }
        ))
    }

    #[test]
    // Reject issuers that are not CA
    fn reject_not_ca() {
        use rcgen::{CertificateParams, KeyPair};

        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".into()]).unwrap();
        root_params.key_usages = vec![KeyCertSign];
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &root_cert, &root_key)
            .unwrap();
        assert_eq!(
            validate_chain_steps(&to_x509(&leaf_cert), &to_x509(&root_cert)).unwrap_err(),
            X509VerificationError::IssuerNotCa
        );
    }

    #[test]
    // Reject chains that exceed a CA's pathLenConstraint
    fn reject_exceed_pathlen() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        // A distinct subject distinguished name is used for each certificate so they can be formed as non-self-issued, hence counting towards the path length constraint
        fn ca_params(cn: &str, constraint: BasicConstraints) -> CertificateParams {
            let mut params = CertificateParams::new(vec![format!("{cn}.example")]).unwrap();
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(constraint);
            params.key_usages = vec![KeyCertSign];
            params
        }

        // chain is leaf > inter_2 > inter_1 > root; inter_1 has pathLen=0
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root_cert = ca_params("root", BasicConstraints::Unconstrained)
            .self_signed(&root_key)
            .unwrap();

        let inter_1_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let inter_1_cert = ca_params("inter_1", BasicConstraints::Constrained(0))
            .signed_by(&inter_1_key, &root_cert, &root_key)
            .unwrap();

        let inter_2_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let inter_2_cert = ca_params("inter_2", BasicConstraints::Unconstrained)
            .signed_by(&inter_2_key, &inter_1_cert, &inter_1_key)
            .unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let mut leaf_dn = rcgen::DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "leaf");
        leaf_params.distinguished_name = leaf_dn;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &inter_2_cert, &inter_2_key)
            .unwrap();

        let chain = [
            &to_x509(&leaf_cert),
            &to_x509(&inter_2_cert),
            &to_x509(&inter_1_cert),
            &to_x509(&root_cert),
        ];
        assert_eq!(
            validate_full_chain(&chain).unwrap_err(),
            X509VerificationError::ExceedPathLenConstraint
        );
    }

    #[test]
    // Reject issuers that are not authorized to sign other certificates
    fn reject_not_authorized_to_sign() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(vec!["root.example".into()]).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_cert = root_params.self_signed(&root_key).unwrap();

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["leaf.example".into()]).unwrap();
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &root_cert, &root_key)
            .unwrap();

        assert_eq!(
            validate_chain_steps(&to_x509(&leaf_cert), &to_x509(&root_cert)).unwrap_err(),
            X509VerificationError::IssuerNotAuthorizedToSign
        )
    }
}
