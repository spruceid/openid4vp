//! Path validation of `x5c` chains through every X.509 entry point, with no roots, an unrelated
//! root and the right root configured.

use std::fmt;

use base64::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_cert::{
    der::{asn1::BitString, Encode},
    Certificate,
};

use super::{test_util::*, verifier::P256Verifier, x509::X509Trust, x509_hash, x509_san};
use crate::core::{authorization_request::AuthorizationRequestObject, object::UntypedObject};

/// A CA certificate and its key, so that it can issue more certificates.
struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    fn x509(&self) -> Certificate {
        to_x509(&self.cert)
    }
}

fn ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
}

fn new_root(common_name: &str) -> Ca {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = ca_params(common_name).self_signed(&key).unwrap();
    Ca { cert, key }
}

fn issue_ca(params: CertificateParams, issuer: &Ca) -> Ca {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    Ca { cert, key }
}

fn leaf_params(dns_name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(vec![dns_name.into()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, dns_name);
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params
}

/// A leaf for `dns_name` issued by `issuer`, and its signing key.
fn issue_leaf(params: CertificateParams, issuer: &Ca) -> (Certificate, SigningKey) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    (
        to_x509(&cert),
        SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap(),
    )
}

fn unknown_critical_extension() -> CustomExtension {
    // A private OID with a NULL value
    let mut extension =
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![0x05, 0x00]);
    extension.set_criticality(true);
    extension
}

/// Flips a bit of the certificate's signature, which leaves the DER intact.
fn corrupt_signature(cert: &mut Certificate) {
    let mut bytes = cert.signature.raw_bytes().to_vec();
    *bytes.last_mut().unwrap() ^= 0x01;
    cert.signature = BitString::from_bytes(&bytes).unwrap();
}

/// A request's `x5c` chain, leaf first, and the leaf's key.
struct Case {
    name: &'static str,
    dns_name: &'static str,
    x5c: Vec<Certificate>,
    key: SigningKey,
    /// Whether the chain is sound, so that only its anchor decides whether it is trusted.
    sound: bool,
    /// Whether the chain leads to `Pki::root`.
    from_root: bool,
}

struct Pki {
    root: Ca,
    unrelated_root: Ca,
    cases: Vec<Case>,
}

fn pki() -> Pki {
    let root = new_root("Test Root");
    let unrelated_root = new_root("Unrelated Root");
    let inter = issue_ca(ca_params("Test Intermediate"), &root);
    let now = OffsetDateTime::now_utc();

    let mut cases = vec![];
    let mut add = |name, dns_name, x5c: Vec<Certificate>, key, sound, from_root| {
        cases.push(Case {
            name,
            dns_name,
            x5c,
            key,
            sound,
            from_root,
        })
    };

    let (leaf, key) = issue_leaf(leaf_params("bank.example"), &inter);
    add(
        "valid",
        "bank.example",
        vec![leaf, inter.x509()],
        key,
        true,
        true,
    );

    {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = leaf_params("bank.example").self_signed(&key).unwrap();
        let key = SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
        add(
            "self-signed leaf",
            "bank.example",
            vec![to_x509(&leaf)],
            key,
            true,
            false,
        );
    }

    {
        let other_root = new_root("Other Root");
        let other_inter = issue_ca(ca_params("Other Intermediate"), &other_root);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &other_inter);
        add(
            "unrelated CA",
            "bank.example",
            vec![leaf, other_inter.x509()],
            key,
            true,
            false,
        );
    }

    {
        let mut params = leaf_params("bank.example");
        params.not_before = now - Duration::days(30);
        params.not_after = now - Duration::days(1);
        let (leaf, key) = issue_leaf(params, &inter);
        add(
            "expired leaf",
            "bank.example",
            vec![leaf, inter.x509()],
            key,
            false,
            true,
        );
    }

    {
        let mut params = leaf_params("bank.example");
        params.not_before = now + Duration::days(1);
        params.not_after = now + Duration::days(30);
        let (leaf, key) = issue_leaf(params, &inter);
        add(
            "not yet valid leaf",
            "bank.example",
            vec![leaf, inter.x509()],
            key,
            false,
            true,
        );
    }

    {
        let (mut leaf, key) = issue_leaf(leaf_params("bank.example"), &inter);
        corrupt_signature(&mut leaf);
        add(
            "corrupted issuer signature",
            "bank.example",
            vec![leaf, inter.x509()],
            key,
            false,
            true,
        );
    }

    {
        let mut params = ca_params("Expired Intermediate");
        params.not_before = now - Duration::days(30);
        params.not_after = now - Duration::days(1);
        let expired = issue_ca(params, &root);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &expired);
        add(
            "expired intermediate",
            "bank.example",
            vec![leaf, expired.x509()],
            key,
            false,
            true,
        );
    }

    {
        let mut params = ca_params("Not A CA");
        params.is_ca = IsCa::NoCa;
        let not_ca = issue_ca(params, &root);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &not_ca);
        add(
            "issuer not a CA",
            "bank.example",
            vec![leaf, not_ca.x509()],
            key,
            false,
            true,
        );
    }

    {
        let mut params = ca_params("Path Length Zero");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let constrained = issue_ca(params, &root);
        let below = issue_ca(ca_params("Below Path Length Zero"), &constrained);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &below);
        add(
            "path length exceeded",
            "bank.example",
            vec![leaf, below.x509(), constrained.x509()],
            key,
            false,
            true,
        );
    }

    let constrained_ca = |permitted: Vec<GeneralSubtree>, excluded: Vec<GeneralSubtree>| {
        let mut params = ca_params("Constrained Intermediate");
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: excluded,
        });
        issue_ca(params, &root)
    };
    {
        let ca = constrained_ca(vec![GeneralSubtree::DnsName("bank.example".into())], vec![]);
        let (leaf, key) = issue_leaf(leaf_params("other.example"), &ca);
        add(
            "leaf outside permitted names",
            "other.example",
            vec![leaf, ca.x509()],
            key,
            false,
            true,
        );
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &ca);
        add(
            "leaf inside permitted names",
            "bank.example",
            vec![leaf, ca.x509()],
            key,
            true,
            true,
        );
    }
    {
        let ca = constrained_ca(vec![], vec![GeneralSubtree::DnsName("bank.example".into())]);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &ca);
        add(
            "excluded name",
            "bank.example",
            vec![leaf, ca.x509()],
            key,
            false,
            true,
        );
    }

    {
        let mut params = leaf_params("bank.example");
        params.custom_extensions = vec![unknown_critical_extension()];
        let (leaf, key) = issue_leaf(params, &inter);
        add(
            "unknown critical extension on leaf",
            "bank.example",
            vec![leaf, inter.x509()],
            key,
            false,
            true,
        );
    }
    {
        let mut params = ca_params("Intermediate With Unknown Extension");
        params.custom_extensions = vec![unknown_critical_extension()];
        let ca = issue_ca(params, &root);
        let (leaf, key) = issue_leaf(leaf_params("bank.example"), &ca);
        add(
            "unknown critical extension on intermediate",
            "bank.example",
            vec![leaf, ca.x509()],
            key,
            false,
            true,
        );
    }

    {
        // OID4VP 1.0 names no extendedKeyUsage for verifiers, so none is required
        let mut params = leaf_params("bank.example");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        let (leaf, key) = issue_leaf(params, &inter);
        add(
            "codeSigning-only EKU",
            "bank.example",
            vec![leaf, inter.x509()],
            key,
            true,
            true,
        );
    }

    Pki {
        root,
        unrelated_root,
        cases,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Trusted,
    Untrusted,
    Refused,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Outcome::Trusted => "accepted, trusted chain",
            Outcome::Untrusted => "accepted, untrusted",
            Outcome::Refused => "refused",
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum EntryPoint {
    SanDnsDirectPost,
    SanDnsDcApi,
    Hash,
}

impl EntryPoint {
    const ALL: [Self; 3] = [Self::SanDnsDirectPost, Self::SanDnsDcApi, Self::Hash];

    fn name(self) -> &'static str {
        match self {
            Self::SanDnsDirectPost => "x509_san_dns direct_post",
            Self::SanDnsDcApi => "x509_san_dns dc_api",
            Self::Hash => "x509_hash",
        }
    }

    fn run(self, case: &Case, roots: Option<&[Certificate]>) -> (Outcome, String) {
        let leaf_hash =
            BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(case.x5c[0].to_der().unwrap()));
        let claims = match self {
            Self::SanDnsDirectPost => json!({
                "client_id": format!("x509_san_dns:{}", case.dns_name),
                "response_type": "vp_token",
                "nonce": "n",
                "response_mode": "direct_post",
                "response_uri": format!("https://{}/response", case.dns_name),
            }),
            Self::SanDnsDcApi => json!({
                "client_id": format!("x509_san_dns:{}", case.dns_name),
                "response_type": "vp_token",
                "nonce": "n",
                "response_mode": "dc_api",
                "expected_origins": [format!("https://{}", case.dns_name)],
            }),
            Self::Hash => json!({
                "client_id": format!("x509_hash:{leaf_hash}"),
                "response_type": "vp_token",
                "nonce": "n",
                "response_mode": "direct_post",
                "response_uri": format!("https://{}/response", case.dns_name),
            }),
        };
        let x5c: Vec<&Certificate> = case.x5c.iter().collect();
        let jwt = make_request_jwt(x5c_header("ES256", &x5c), claims, &case.key);
        let request: AuthorizationRequestObject =
            ssi::claims::jwt::decode_unverified::<UntypedObject>(&jwt)
                .unwrap()
                .try_into()
                .unwrap();
        let result = match self {
            Self::SanDnsDirectPost | Self::SanDnsDcApi => {
                x509_san::validate::<P256Verifier>(&wallet(), &request, jwt, roots, None)
            }
            Self::Hash => x509_hash::validate::<P256Verifier>(&wallet(), &request, jwt, roots)
                .map(|()| X509Trust::TrustedChain),
        };
        match result {
            Ok(X509Trust::TrustedChain) => (Outcome::Trusted, String::new()),
            Ok(X509Trust::Untrusted) => (Outcome::Untrusted, String::new()),
            Err(error) => (Outcome::Refused, error.to_string()),
        }
    }

    fn expected(self, case: &Case, anchored: bool) -> Outcome {
        match (case.sound, anchored, self) {
            (false, _, _) => Outcome::Refused,
            (true, true, _) => Outcome::Trusted,
            (true, false, Self::Hash) => Outcome::Refused,
            (true, false, _) => Outcome::Untrusted,
        }
    }
}

fn make_request_jwt(
    header: serde_json::Value,
    body: serde_json::Value,
    key: &SigningKey,
) -> String {
    let h = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let b = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap());
    let signing_input = format!("{h}.{b}");
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", BASE64_URL_SAFE_NO_PAD.encode(sig))
}

/// Prints one line per case, roots and entry point, and fails with the list of unexpected
/// outcomes.
#[test]
fn chain_defects_are_refused_with_and_without_roots() {
    let pki = pki();
    let right = [pki.root.x509()];
    let unrelated = [pki.unrelated_root.x509()];
    let columns: [(&str, Option<&[Certificate]>); 3] = [
        ("no roots", None),
        ("unrelated root", Some(&unrelated)),
        ("right root", Some(&right)),
    ];

    let mut unexpected = vec![];
    for case in &pki.cases {
        for (column, roots) in columns {
            let anchored = case.from_root && column == "right root";
            for entry_point in EntryPoint::ALL {
                let (outcome, error) = entry_point.run(case, roots);
                let expected = entry_point.expected(case, anchored);
                let mark = if outcome == expected { "ok  " } else { "DIFF" };
                println!(
                    "{mark} {:<42} | {:<14} | {:<24} | {outcome}{}",
                    case.name,
                    column,
                    entry_point.name(),
                    if error.is_empty() {
                        String::new()
                    } else {
                        format!(": {error}")
                    }
                );
                if outcome != expected {
                    unexpected.push(format!(
                        "{} / {column} / {}: {outcome}, expected {expected}",
                        case.name,
                        entry_point.name()
                    ));
                }
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "{} unexpected outcomes:\n{}",
        unexpected.len(),
        unexpected.join("\n")
    );
}

/// Signs `cert` again with `issuer_key` over `digest`, labelled with `signature_oid`.
fn resign(
    cert: &mut Certificate,
    issuer_key: &KeyPair,
    signature_oid: const_oid::ObjectIdentifier,
    digest: &[u8],
) {
    use p256::{ecdsa::signature::hazmat::PrehashSigner, pkcs8::DecodePrivateKey};
    let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: signature_oid,
        parameters: None,
    };
    cert.tbs_certificate.signature = algorithm.clone();
    cert.signature_algorithm = algorithm;
    let tbs = cert.tbs_certificate.to_der().unwrap();
    let prehash = match digest.len() {
        32 => Sha256::digest(&tbs).to_vec(),
        48 => sha2::Sha384::digest(&tbs).to_vec(),
        64 => sha2::Sha512::digest(&tbs).to_vec(),
        _ => unreachable!(),
    };
    let der = issuer_key.serialize_der();
    let signature = if let Ok(key) = p256::ecdsa::SigningKey::from_pkcs8_der(&der) {
        let signature: p256::ecdsa::Signature = key.sign_prehash(&prehash).unwrap();
        signature.to_der().as_bytes().to_vec()
    } else {
        let key = p384::ecdsa::SigningKey::from_pkcs8_der(&der).unwrap();
        let signature: p384::ecdsa::Signature = key.sign_prehash(&prehash).unwrap();
        signature.to_der().as_bytes().to_vec()
    };
    cert.signature = BitString::from_bytes(&signature).unwrap();
}

#[test]
fn ecdsa_issuer_key_and_digest_may_differ() {
    use const_oid::db::rfc5912::{ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ECDSA_WITH_SHA_512};
    for (alg, oid, digest_len) in [
        (&rcgen::PKCS_ECDSA_P384_SHA384, ECDSA_WITH_SHA_256, 32),
        (&rcgen::PKCS_ECDSA_P256_SHA256, ECDSA_WITH_SHA_384, 48),
        (&rcgen::PKCS_ECDSA_P256_SHA256, ECDSA_WITH_SHA_512, 64),
        (&rcgen::PKCS_ECDSA_P384_SHA384, ECDSA_WITH_SHA_512, 64),
    ] {
        let key = KeyPair::generate_for(alg).unwrap();
        let root = Ca {
            cert: ca_params("Mixed Root").self_signed(&key).unwrap(),
            key,
        };
        let (mut leaf, _) = issue_leaf(leaf_params("bank.example"), &root);
        resign(&mut leaf, &root.key, oid, &vec![0; digest_len]);
        let result = super::x509::validate_chain(&[leaf], Some(&[root.x509()]));
        println!("issuer key {alg:?}, signature {oid}: {result:?}");
        assert_eq!(result, Ok(()), "{alg:?} with {oid}");
    }
}

#[test]
fn leaf_with_corrupted_signature_from_a_configured_root_reports_why() {
    use super::x509::{validate_chain, X509VerificationError};
    let root = new_root("Test Root");
    let (mut leaf, _) = issue_leaf(leaf_params("bank.example"), &root);
    corrupt_signature(&mut leaf);
    let result = validate_chain(&[leaf], Some(&[root.x509()]));
    println!("corrupted leaf directly under the configured root: {result:?}");
    assert!(
        matches!(
            result,
            Err(X509VerificationError::IssuerSignatureInvalid { .. })
        ),
        "{result:?}"
    );
}

mod path_validation {
    use std::str::FromStr;

    use rcgen::SanType;
    use x509_cert::{
        der::asn1::Ia5String,
        ext::pkix::{
            constraints::name::GeneralSubtree as X509Subtree, name::GeneralName,
            NameConstraints as X509NameConstraints, PolicyConstraints,
        },
        name::Name,
    };

    use super::*;
    use crate::core::authorization_request::verification::x509::{
        validate_chain, X509VerificationError,
    };

    fn dns(name: &str) -> GeneralName {
        GeneralName::DnsName(Ia5String::new(name).unwrap())
    }

    fn uri(name: &str) -> GeneralName {
        GeneralName::UniformResourceIdentifier(Ia5String::new(name).unwrap())
    }

    fn directory(name: &str) -> GeneralName {
        GeneralName::DirectoryName(Name::from_str(name).unwrap())
    }

    fn name_constraints(
        permitted: Vec<GeneralName>,
        excluded: Vec<GeneralName>,
    ) -> CustomExtension {
        let subtrees = |names: Vec<GeneralName>| {
            (!names.is_empty()).then(|| {
                names
                    .into_iter()
                    .map(|base| X509Subtree {
                        base,
                        minimum: 0,
                        maximum: None,
                    })
                    .collect()
            })
        };
        let value = X509NameConstraints {
            permitted_subtrees: subtrees(permitted),
            excluded_subtrees: subtrees(excluded),
        };
        let mut extension =
            CustomExtension::from_oid_content(&[2, 5, 29, 30], value.to_der().unwrap());
        extension.set_criticality(true);
        extension
    }

    fn custom(oid: &[u64], value: Vec<u8>, critical: bool) -> CustomExtension {
        let mut extension = CustomExtension::from_oid_content(oid, value);
        extension.set_criticality(critical);
        extension
    }

    /// A leaf with `names` as its subjectAltName and `subject` as its DN.
    fn leaf_with(names: Vec<SanType>, subject: &[(DnType, &str)]) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.subject_alt_names = names;
        let mut dn = DistinguishedName::new();
        for (kind, value) in subject {
            dn.push(kind.clone(), *value);
        }
        params.distinguished_name = dn;
        params
    }

    fn san_dns(name: &str) -> SanType {
        SanType::DnsName(name.try_into().unwrap())
    }

    /// Validates `leaf` issued by an intermediate with `extensions`, under a trusted root.
    fn validate_under(
        extensions: Vec<CustomExtension>,
        leaf: CertificateParams,
    ) -> Result<(), X509VerificationError> {
        let root = new_root("Test Root");
        let mut params = ca_params("Test Intermediate");
        params.custom_extensions = extensions;
        let inter = issue_ca(params, &root);
        let (leaf, _) = issue_leaf(leaf, &inter);
        validate_chain(&[leaf, inter.x509()], Some(&[root.x509()]))
    }

    fn violation(result: Result<(), X509VerificationError>) -> bool {
        matches!(
            result,
            Err(X509VerificationError::NameConstraintViolation { .. })
        )
    }

    #[test]
    fn dns_name_constraints_compare_whole_labels_without_case() {
        let permitted = || vec![name_constraints(vec![dns("bank.example")], vec![])];
        for name in [
            "bank.example",
            "BANK.example",
            "www.bank.example",
            "a.b.Bank.Example",
        ] {
            let result = validate_under(permitted(), leaf_with(vec![san_dns(name)], &[]));
            assert_eq!(result, Ok(()), "{name}");
        }
        for name in [
            "notbank.example",
            "bank.example.other.example",
            "other.example",
        ] {
            let result = validate_under(permitted(), leaf_with(vec![san_dns(name)], &[]));
            assert!(violation(result.clone()), "{name}: {result:?}");
        }

        // A leading period permits subdomains only
        let subdomains = || vec![name_constraints(vec![dns(".bank.example")], vec![])];
        let result = validate_under(
            subdomains(),
            leaf_with(vec![san_dns("www.bank.example")], &[]),
        );
        assert_eq!(result, Ok(()));
        let result = validate_under(subdomains(), leaf_with(vec![san_dns("bank.example")], &[]));
        assert!(violation(result));

        // Every name of the type must be permitted
        let result = validate_under(
            permitted(),
            leaf_with(vec![san_dns("bank.example"), san_dns("other.example")], &[]),
        );
        assert!(violation(result));

        let excluded = || vec![name_constraints(vec![], vec![dns("Bank.Example")])];
        let result = validate_under(
            excluded(),
            leaf_with(vec![san_dns("www.bank.example")], &[]),
        );
        assert!(violation(result));
        let result = validate_under(excluded(), leaf_with(vec![san_dns("notbank.example")], &[]));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn wildcard_dns_names_and_name_constraints() {
        // `*.bank.example` is within `bank.example`, but not within `www.bank.example`
        let result = validate_under(
            vec![name_constraints(vec![dns("bank.example")], vec![])],
            leaf_with(vec![san_dns("*.bank.example")], &[]),
        );
        assert_eq!(result, Ok(()));
        let result = validate_under(
            vec![name_constraints(vec![dns("www.bank.example")], vec![])],
            leaf_with(vec![san_dns("*.bank.example")], &[]),
        );
        assert!(violation(result));

        // It matches `www.bank.example`, so an excluded `www.bank.example` rejects it
        let result = validate_under(
            vec![name_constraints(vec![], vec![dns("www.bank.example")])],
            leaf_with(vec![san_dns("*.bank.example")], &[]),
        );
        assert!(violation(result));
        let result = validate_under(
            vec![name_constraints(vec![], vec![dns("other.example")])],
            leaf_with(vec![san_dns("*.bank.example")], &[]),
        );
        assert_eq!(result, Ok(()));
        // It stands for one label, so it matches nothing within `a.www.bank.example`
        let result = validate_under(
            vec![name_constraints(vec![], vec![dns("a.www.bank.example")])],
            leaf_with(vec![san_dns("*.bank.example")], &[]),
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn directory_name_constraints_apply_to_the_subject() {
        let subject = [
            (DnType::OrganizationName, "Bank"),
            (DnType::CommonName, "leaf"),
        ];
        let other = [
            (DnType::OrganizationName, "Other"),
            (DnType::CommonName, "leaf"),
        ];
        let permitted = || vec![name_constraints(vec![directory("O=bank")], vec![])];
        let result = validate_under(
            permitted(),
            leaf_with(vec![san_dns("bank.example")], &subject),
        );
        assert_eq!(result, Ok(()));
        let result = validate_under(
            permitted(),
            leaf_with(vec![san_dns("bank.example")], &other),
        );
        assert!(violation(result));

        let excluded = || vec![name_constraints(vec![], vec![directory("O=Bank")])];
        let result = validate_under(
            excluded(),
            leaf_with(vec![san_dns("bank.example")], &subject),
        );
        assert!(violation(result));
        let result = validate_under(excluded(), leaf_with(vec![san_dns("bank.example")], &other));
        assert_eq!(result, Ok(()));

        // An empty subject is not checked
        let result = validate_under(permitted(), leaf_with(vec![san_dns("bank.example")], &[]));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn uri_name_constraints_compare_the_host() {
        let leaf = |name: &str| leaf_with(vec![SanType::URI(name.try_into().unwrap())], &[]);
        let host = || vec![name_constraints(vec![uri("bank.example")], vec![])];
        assert_eq!(
            validate_under(host(), leaf("https://Bank.example/x")),
            Ok(())
        );
        assert!(violation(validate_under(
            host(),
            leaf("https://www.bank.example/x")
        )));
        assert!(violation(validate_under(host(), leaf("urn:example:bank"))));

        let domain = || vec![name_constraints(vec![uri(".bank.example")], vec![])];
        assert_eq!(
            validate_under(domain(), leaf("https://www.bank.example/x")),
            Ok(())
        );
        assert!(violation(validate_under(
            domain(),
            leaf("https://bank.example/x")
        )));

        let excluded = || vec![name_constraints(vec![], vec![uri("bank.example")])];
        assert!(violation(validate_under(
            excluded(),
            leaf("https://bank.example/x")
        )));
        assert!(violation(validate_under(
            excluded(),
            leaf("urn:example:bank")
        )));
        assert_eq!(
            validate_under(excluded(), leaf("https://other.example/x")),
            Ok(())
        );
    }

    #[test]
    fn constraints_on_other_name_types_reject_names_of_that_type() {
        let email = GeneralName::Rfc822Name(Ia5String::new("bank.example").unwrap());
        let constraints = || vec![name_constraints(vec![email.clone()], vec![])];
        let result = validate_under(
            constraints(),
            leaf_with(
                vec![
                    san_dns("bank.example"),
                    SanType::Rfc822Name("a@bank.example".try_into().unwrap()),
                ],
                &[],
            ),
        );
        assert!(violation(result));
        // A certificate without a name of that type is not affected
        let result = validate_under(constraints(), leaf_with(vec![san_dns("bank.example")], &[]));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn name_constraints_of_the_trust_anchor_apply() {
        let mut params = ca_params("Constrained Root");
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("bank.example".into())],
            excluded_subtrees: vec![],
        });
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root = Ca {
            cert: params.self_signed(&key).unwrap(),
            key,
        };
        let inter = issue_ca(ca_params("Test Intermediate"), &root);
        let (leaf, _) = issue_leaf(leaf_params("other.example"), &inter);
        let result = validate_chain(&[leaf.clone(), inter.x509()], Some(&[root.x509()]));
        assert!(violation(result));
        // The anchor is unknown without roots: the chain is only unanchored
        let result = validate_chain(&[leaf, inter.x509()], None);
        assert_eq!(result, Err(X509VerificationError::NoTrustedRoots));
    }

    #[test]
    fn self_issued_intermediates_are_exempt_from_name_constraints() {
        // Root > constrained CA > self-issued CA (same name, new key) > leaf
        let root = new_root("Test Root");
        let mut params = ca_params("Bank CA");
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("bank.example".into())],
            excluded_subtrees: vec![],
        });
        let constrained = issue_ca(params, &root);
        let rollover = issue_ca(ca_params("Bank CA"), &constrained);
        let (leaf, _) = issue_leaf(leaf_params("www.bank.example"), &rollover);
        let chain = [leaf, rollover.x509(), constrained.x509()];
        assert_eq!(validate_chain(&chain, Some(&[root.x509()])), Ok(()));
    }

    #[test]
    fn critical_extensions() {
        let leaf = || leaf_params("bank.example");
        // extKeyUsage, certificatePolicies and inhibitAnyPolicy are understood
        let eku = custom(
            &[2, 5, 29, 37],
            vec![
                0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
            ],
            true,
        );
        let any_policy = custom(
            // certificatePolicies with anyPolicy (2.5.29.32.0)
            &[2, 5, 29, 32],
            vec![0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00],
            true,
        );
        let inhibit_any_policy = custom(&[2, 5, 29, 54], vec![0x02, 0x01, 0x00], true);
        assert_eq!(
            validate_under(vec![eku, any_policy, inhibit_any_policy], leaf()),
            Ok(())
        );

        // policyConstraints is understood unless it requires an explicit policy
        let constraints = |require_explicit_policy| {
            let value = PolicyConstraints {
                require_explicit_policy,
                inhibit_policy_mapping: Some(0),
            };
            custom(&[2, 5, 29, 36], value.to_der().unwrap(), true)
        };
        assert_eq!(validate_under(vec![constraints(None)], leaf()), Ok(()));
        assert_eq!(
            validate_under(vec![constraints(Some(0))], leaf()),
            Err(X509VerificationError::ExplicitPolicyRequired)
        );

        // Any other critical extension rejects the chain, a non-critical one does not
        assert_eq!(
            validate_under(vec![unknown_critical_extension()], leaf()),
            Err(X509VerificationError::UnsupportedCriticalExtension {
                oid: "1.3.6.1.4.1.99999.1".into()
            })
        );
        let unknown = custom(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![0x05, 0x00], false);
        assert_eq!(validate_under(vec![unknown], leaf()), Ok(()));
    }

    #[test]
    fn duplicate_or_malformed_extensions_are_not_read_as_absent() {
        let leaf = || leaf_params("bank.example");
        let unknown = || custom(&[1, 3, 6, 1, 4, 1, 99999, 1], vec![0x05, 0x00], false);
        let result = validate_under(vec![unknown(), unknown()], leaf());
        assert!(
            matches!(
                result,
                Err(X509VerificationError::MalformedExtension { .. })
            ),
            "{result:?}"
        );

        // A second keyUsage on the intermediate, which rcgen already writes
        let key_usage = custom(&[2, 5, 29, 15], vec![0x03, 0x02, 0x01, 0x06], true);
        let result = validate_under(vec![key_usage], leaf());
        assert!(
            matches!(
                result,
                Err(X509VerificationError::MalformedExtension { .. })
            ),
            "{result:?}"
        );

        // An undecodable nameConstraints
        let broken = custom(&[2, 5, 29, 30], vec![0x30, 0x03, 0xa0, 0x01], true);
        let result = validate_under(vec![broken], leaf());
        assert!(
            matches!(
                result,
                Err(X509VerificationError::MalformedExtension { .. })
            ),
            "{result:?}"
        );

        // An undecodable basicConstraints on the leaf is not read as "not a CA"
        let mut params = leaf();
        params.custom_extensions =
            vec![custom(&[2, 5, 29, 19], vec![0x30, 0x03, 0x01, 0x01], true)];
        let result = validate_under(vec![], params);
        assert!(
            matches!(
                result,
                Err(X509VerificationError::MalformedExtension { .. })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn several_roots_may_share_a_name() {
        let old_root = new_root("Test Root");
        let new_root_ca = new_root("Test Root");
        let (leaf, _) = issue_leaf(leaf_params("bank.example"), &new_root_ca);
        for roots in [
            [old_root.x509(), new_root_ca.x509()],
            [new_root_ca.x509(), old_root.x509()],
        ] {
            assert_eq!(
                validate_chain(std::slice::from_ref(&leaf), Some(&roots)),
                Ok(())
            );
        }
        // Only the root with the same name that fails to verify it: the reason is reported
        let result = validate_chain(std::slice::from_ref(&leaf), Some(&[old_root.x509()]));
        assert!(
            matches!(
                result,
                Err(X509VerificationError::IssuerSignatureInvalid { .. })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn a_root_whose_key_identifier_differs_is_not_the_issuer() {
        let root = new_root("Test Root");
        let other = new_root("Test Root");
        let mut params = leaf_params("bank.example");
        params.use_authority_key_identifier_extension = true;
        let (leaf, _) = issue_leaf(params, &root);
        let result = validate_chain(std::slice::from_ref(&leaf), Some(&[other.x509()]));
        assert_eq!(result, Err(X509VerificationError::NoValidTrustedRoot));
        assert!(result.unwrap_err().is_unanchored());
        assert_eq!(
            validate_chain(
                std::slice::from_ref(&leaf),
                Some(&[other.x509(), root.x509()])
            ),
            Ok(())
        );

        // Without an authority key identifier, a root with the same name is a candidate
        let (leaf, _) = issue_leaf(leaf_params("bank.example"), &root);
        let result = validate_chain(std::slice::from_ref(&leaf), Some(&[other.x509()]));
        assert!(!result.unwrap_err().is_unanchored());
    }

    /// `openssl req -x509` marks the certificate as a CA and adds no keyUsage.
    #[test]
    fn self_signed_ca_certificate_used_as_the_leaf_stays_unanchored() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = leaf_params("bank.example");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![];
        let leaf = to_x509(&params.self_signed(&key).unwrap());
        assert_eq!(
            validate_chain(std::slice::from_ref(&leaf), None),
            Err(X509VerificationError::NoTrustedRoots)
        );
        assert_eq!(
            validate_chain(
                std::slice::from_ref(&leaf),
                Some(&[new_root("Other Root").x509()])
            ),
            Err(X509VerificationError::UntrustedRoot)
        );
        assert_eq!(
            validate_chain(std::slice::from_ref(&leaf), Some(&[leaf.clone()])),
            Ok(())
        );
    }

    #[test]
    fn self_signed_leaf_stays_unanchored() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = to_x509(&leaf_params("bank.example").self_signed(&key).unwrap());
        let root = new_root("Test Root");
        // Also when the leaf itself is listed: a root that is not a CA anchors nothing.
        for roots in [
            None,
            Some(&[root.x509()][..]),
            Some(std::slice::from_ref(&leaf)),
        ] {
            let error = validate_chain(std::slice::from_ref(&leaf), roots).unwrap_err();
            assert!(error.is_unanchored(), "{error:?}");
        }
    }

    #[test]
    fn unsupported_signature_algorithm_is_not_unanchored() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let root = Ca {
            cert: ca_params("Ed25519 Root").self_signed(&key).unwrap(),
            key,
        };
        let inter = issue_ca(ca_params("Test Intermediate"), &root);
        let (leaf, _) = issue_leaf(leaf_params("bank.example"), &inter);
        // The intermediate's signature is checked against the root, which x5c includes
        let chain = [leaf, inter.x509(), root.x509()];
        for roots in [None, Some(&[root.x509()][..])] {
            let error = validate_chain(&chain, roots).unwrap_err();
            assert!(
                matches!(error, X509VerificationError::UnsupportedAlgorithm { .. }),
                "{error:?}"
            );
            assert!(!error.is_unanchored());
        }
    }

    #[test]
    fn rollover_signed_by_a_trusted_root_must_meet_its_constraints() {
        let mut params = ca_params("Constrained Root");
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("bank.example".into())],
            excluded_subtrees: vec![],
        });
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root = Ca {
            cert: params.self_signed(&key).unwrap(),
            key,
        };
        // Same name as the root, a new key, signed by the root's key
        let rollover = issue_ca(ca_params("Constrained Root"), &root);
        let (leaf, key) = issue_leaf(leaf_params("other.example"), &rollover);
        let case = Case {
            name: "rollover",
            dns_name: "other.example",
            x5c: vec![leaf, rollover.x509()],
            key,
            sound: false,
            from_root: true,
        };
        let roots = [root.x509()];
        let result = validate_chain(&case.x5c, Some(&roots));
        assert!(violation(result));
        let (outcome, error) = EntryPoint::SanDnsDirectPost.run(&case, Some(&roots));
        assert_eq!(outcome, Outcome::Refused, "{error}");

        // Within the constraints, the rollover anchors the chain
        let (leaf, _) = issue_leaf(leaf_params("bank.example"), &rollover);
        assert_eq!(
            validate_chain(&[leaf, rollover.x509()], Some(&roots)),
            Ok(())
        );
    }

    #[test]
    fn malformed_critical_extensions_that_are_not_enforced_still_must_decode() {
        for oid in [&[2, 5, 29, 37][..], &[2, 5, 29, 32], &[2, 5, 29, 54]] {
            let broken = custom(oid, vec![0x04, 0x00], true);
            let result = validate_under(vec![broken], leaf_params("bank.example"));
            assert!(
                matches!(
                    result,
                    Err(X509VerificationError::MalformedExtension { .. })
                ),
                "{oid:?}: {result:?}"
            );
        }
    }

    #[test]
    fn outer_signature_algorithm_must_match_the_signed_one() {
        let root = new_root("Test Root");
        let (mut leaf, _) = issue_leaf(leaf_params("bank.example"), &root);
        assert_eq!(
            validate_chain(std::slice::from_ref(&leaf), Some(&[root.x509()])),
            Ok(())
        );
        // Same algorithm, but with parameters that the signed copy does not have
        leaf.signature_algorithm.parameters = Some(x509_cert::der::asn1::Null.into());
        let result = validate_chain(&[leaf], Some(&[root.x509()]));
        assert!(
            matches!(
                result,
                Err(X509VerificationError::IssuerSignatureInvalid { .. })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn unanchored_errors() {
        for error in [
            X509VerificationError::NoTrustedRoots,
            X509VerificationError::UntrustedRoot,
            X509VerificationError::NoValidTrustedRoot,
        ] {
            assert!(error.is_unanchored(), "{error:?}");
        }
        for error in [
            X509VerificationError::Expired,
            X509VerificationError::NotYetValid,
            X509VerificationError::IssuerNotCa,
            X509VerificationError::ExceedPathLenConstraint,
            X509VerificationError::IssuerSignatureInvalid { reason: "".into() },
            X509VerificationError::UnsupportedCriticalExtension { oid: "".into() },
        ] {
            assert!(!error.is_unanchored(), "{error:?}");
        }
    }
}
