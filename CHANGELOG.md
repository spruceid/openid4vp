# Changelog

## [Unreleased]

### Added

- **DCQL (Digital Credentials Query Language)** support per Section 6:
  - `DcqlQuery` struct with `credentials` and optional `credential_sets` fields
  - `DcqlCredentialQuery` with all v1.0 fields including:
    - `meta`: REQUIRED object for format-specific constraints (default empty `{}`)
    - `trusted_authorities`: Array of trust framework objects (Section 6.1.1)
    - `require_cryptographic_holder_binding`: Boolean (default `true`)
    - `multiple`: Boolean (default `false`)
  - `TrustedAuthoritiesQuery` with types: `aki`, `etsi_tl`, `openid_federation`
  - `DcqlCredentialSetQuery` with `options` and `is_required()` (default `true`)
  - `DcqlCredentialClaimsQuery` with `path` (NonEmptyVec) and optional `values` (NonEmptyVec)
  - `AuthorizationRequestObject::dcql_query()` method for retrieving DCQL queries
- New authorization request parameters per Section 5.1:
  - `transaction_data`: Array of base64url-encoded transaction binding objects
  - `verifier_info`: Array of verifier attestation objects
  - `request_uri_method`: HTTP method selector (`get`/`post`) for request URI dereferencing
  - `expected_origins`: Array of expected origin strings for Digital Credentials API (Appendix A.2)
- New response modes for Digital Credentials API (Appendix A):
  - `dc_api`: Unencrypted response via DC API
  - `dc_api.jwt`: Encrypted (JARM) response via DC API
- New client identifier schemes per Section 5.9.3:
  - `x509_hash`: X.509 certificate hash-based identification
  - `verifier_attestation`: Verifier attestation JWT-based identification
  - `origin`: Reserved for Digital Credentials API (Wallet MUST reject)
- New `X509SanDnsClient` verifier client for `x509_san_dns` scheme
- `authorization_request::InvalidRequest` error, returned by `AuthorizationRequest::validate()` for a request the Wallet must answer with an `invalid_request` Authorization Response error. It carries the parsed request, so the Wallet can send the error to its `response_uri` with its `state`
- **ISO 18013-7 mdoc support** for OID4VP v1.0 (Section B.2.6):
  - `Handover` struct for redirect flow per Section B.2.6.1
  - `DcApiHandover` struct for Digital Credentials API flow per Section B.2.6.2
  - `SessionTranscript` struct (`[null, null, Handover]`) for mdoc DeviceAuthentication
  - `compute_jwk_thumbprint()` function per RFC 7638
  - `get_encryption_jwk_thumbprint()` helper for extracting JWK thumbprint from request
  - Test vectors from specification Annex B
- **JWE builder** (`JweBuilder`) for encrypted authorization responses per Section 8.3:
  - `alg` is obtained from JWK's `alg` field (MUST be present per spec)
  - `enc` is obtained from `encrypted_response_enc_values_supported` (default: `A128GCM`)
  - `find_encryption_jwk()` returns `EncryptionJwkInfo` with `alg`, `kid`, and `jwk`
  - `kid` from JWK is propagated to JWE header when present
  - APU/APV parameters intentionally omitted (optional per spec, not used in v1.0)
- `x509_hash` client identifier scheme verification per Section 5.9.3.3
- `DcqlQuery::matching_credentials()` method for credential matching against queries
- Wallet `submit_response()` validates verifier response per Section 8.2:
  - Empty response body returns `Ok(None)` (no redirect required)
  - Invalid JSON returns explicit error
  - Invalid `redirect_uri` URL returns explicit error
  - Valid JSON with `redirect_uri` returns `Ok(Some(url))`

### Changed

- **BREAKING**: HTTP Prefer header updated from `OID4VP-0.0.20` to `OID4VP-1.0.0` (Note: This header is not required by the spec but kept for compatibility)
- **BREAKING**: Request Object JWT `typ` header changed to `oauth-authz-req+jwt` per Section 5
- **BREAKING**: Client identifier scheme constants renamed to match v1.0 spec (Section 5.9.3):
  - `DID` → `DECENTRALIZED_IDENTIFIER`
  - `ENTITY_ID` → `OPENID_FEDERATION`
- **BREAKING**: `RequestVerifier` trait method `did()` renamed to `decentralized_identifier()`
- **BREAKING**: `X509SanClient` renamed to `X509SanDnsClient` (simplified to DNS-only)
- **BREAKING**: `RequestBuilder` now uses `with_dcql_query()` instead of `with_presentation_definition()`
- **BREAKING**: `Session` struct now contains `dcql_query: DcqlQuery` instead of optional `presentation_definition`
- **BREAKING**: `VpToken` changed from `Vec<VpTokenItem>` to `HashMap<String, Vec<VpTokenItem>>` per Section 8.1:
  - Keys are credential query `id` values from the `dcql_query`
  - Values are arrays of Verifiable Presentations matching that query
  - New constructors: `VpToken::new()`, `VpToken::with_credential(id, presentations)`
  - New methods: `insert()`, `get()`, `is_empty()`, `len()`, `iter()`
- **BREAKING**: `UnencodedAuthorizationResponse` simplified for v1.0:
  - Removed `presentation_submission` field (not used in v1.0 with DCQL)
  - Removed `should_strip_quotes` field
  - New constructors: `new(vp_token)`, `with_state(vp_token, state)`
- **BREAKING**: `AuthorizationResponse::from_x_www_form_urlencoded()` no longer takes a boolean parameter
- **BREAKING**: `ResponseMode::default()` changed from `Unsupported("fragment")` to `DirectPost`
  - Fragment response mode is not valid for OID4VP v1.0
- **BREAKING**: Wallet metadata parameter renamed per Section 10.1:
  - `client_id_schemes_supported` → `client_id_prefixes_supported`
  - `WalletMetadata::add_client_id_schemes_supported()` → `add_client_id_prefixes_supported()`
- **BREAKING**: `AuthorizationRequestObject` parsing accepts `redirect_uri` next to `response_uri` for Response Modes `direct_post` and `direct_post.jwt`. `AuthorizationRequest::validate()` then returns an `InvalidRequest` error after client verification, per Section 8.2 ("the Wallet MUST return an `invalid_request` Authorization Response error")
- **BREAKING**: `WalletMetadata::add_client_id_prefixes_supported()` on metadata without a `client_id_prefixes_supported` list creates the list with only the given prefixes. It no longer adds the `pre-registered` default that applies when the list is absent, so a Wallet advertises only the prefixes it lists
- **BREAKING**: Verifier metadata key renamed per Section 11.1:
  - `VpFormats::KEY` changed from `vp_formats` to `vp_formats_supported`
### Removed

- **BREAKING**: Removed `presentation_definition` and `presentation_submission` modules entirely
  - Use `dcql_query::DcqlQuery` instead per OpenID4VP v1.0 spec
  - Use `response::parameters::VpToken` instead of `PresentationSubmission`
  - Removed all DIF Presentation Exchange test fixtures
- **BREAKING**: Removed `presentation_definition` and `presentation_definition_uri` parameters
  - Use `dcql_query` instead per OpenID4VP v1.0 spec
  - `AuthorizationRequestObject::resolve_presentation_definition()` removed
  - `PresentationDefinition` and `PresentationDefinitionUri` types removed from `authorization_request::parameters`
  - `PresentationDefinitionIndirection` enum removed
- **BREAKING**: Removed client identifier schemes not in v1.0 spec:
  - `HTTPS` (use `OPENID_FEDERATION` instead)
  - `WEB_ORIGIN`
  - `X509_SAN_URI` (use `X509_SAN_DNS` or `X509_HASH` instead)
- **BREAKING**: Removed `RequestVerifier` trait methods:
  - `web_origin()`
  - `x509_san_uri()`
- **BREAKING**: Removed `X509SanVariant` enum (no longer needed)
- **BREAKING**: Removed `client_metadata_uri` parameter (not in v1.0 spec)
  - `ClientMetadataUri` type removed from `authorization_request::parameters`
  - `ClientMetadata::resolve()` no longer takes HTTP client parameter (metadata must be inline)
- **BREAKING**: Removed `maximize_interoperability` feature flag
  - No longer needed; library now targets v1.0 compliance exclusively
- **BREAKING**: Removed `input_descriptor` module entirely
  - Use `dcql_query` module instead for credential queries
- **BREAKING**: Removed JARM parameters from verifier metadata (not in OID4VP v1.0):
  - `AuthorizationEncryptedResponseAlg` - use JWK's `alg` field instead
  - `AuthorizationEncryptedResponseEnc` - use `EncryptedResponseEncValuesSupported` instead
  - `AuthorizationSignedResponseAlg` - not used in v1.0
  - `RequireSignedRequestObject` - not used in v1.0
- **BREAKING**: Removed `ClientMetadata` methods (replaced by v1.0 approach):
  - `authorization_signed_response_alg()` - not in v1.0
  - `authorization_encrypted_response_alg()` - use JWK's `alg` field
  - `authorization_encrypted_response_enc()` - use `encrypted_response_enc_values_supported()`

### Security

- **BREAKING**: Request Objects for the `redirect_uri` Client Identifier Prefix must carry `typ: oauth-authz-req+jwt` like any other Request Object, per Section 5 ("Wallets MUST NOT process Request Objects where the `typ` Header Parameter is not present or does not have the value `oauth-authz-req+jwt`")
- **BREAKING**: `AuthorizationRequest::validate()` requires the `client_id` of a Request Object to be present and identical to the Authorization Request's `client_id`, per Section 5.10.1 ("MUST be identical, including the Client Identifier Prefix")
  - Requests where only one side carried a `client_id` were accepted without comparison
  - A signed request over the Digital Credentials API (Response Mode `dc_api` or `dc_api.jwt`) needs no `client_id` outside the Request Object (Appendix A.3.2)
- **BREAKING**: `verification::did::verify_with_resolver()` now rejects unsigned Request Objects (`alg: none`, case-insensitive) for the `decentralized_identifier` Client Identifier Prefix, per Section 5.9.3 ("the request MUST be signed with a private key associated with the DID")
  - Previously an unsigned request was accepted without checking `kid`, `client_id`, `trusted_dids` or any signature whenever the wallet metadata listed `none` in `request_object_signing_alg_values_supported`, so a verifier could claim any DID
  - The check runs before the supported-algorithm check, so listing `none` in the wallet metadata no longer re-enables unsigned requests
  - Wallets that relied on unsigned `decentralized_identifier` requests now get an error
- **BREAKING**: `request_uri` and `response_uri` must use `https`, per OID4VP 1.0 Section 14.6
  (BCP195). Debug builds also accept `http` on a loopback host. See `core::util::require_https`.
  - `ResponseUri` parsing and `AuthorizationRequest::resolve_request()` (before the fetch)
    apply the check.
  - `VerifierBuilder::build()` refuses a non-`https` submission endpoint or `by_reference` URL.
  - `ReqwestClient` uses `https_only` in release builds. GET and HEAD requests follow a redirect
    only to a target that passes the check, and other requests follow none: a Response URI
    that answers the Authorization Response with a redirect now fails the submission.
- **BREAKING**: X.509 Client Identifier Prefixes validate the certificate chain for every `trusted_roots` value (Section 5.9.3)
  - `trusted_roots`: `None` and an empty slice both mean that no root is trusted (`X509VerificationError::NoTrustedRoots`)
  - An `x509_san_dns` certificate that does not chain to a trusted root is accepted only when the response goes to the host it names (the `response_uri` / `redirect_uri` host, or the host of every `expected_origins` entry over the DC API), and is reported as `X509Trust::Untrusted`. This is a policy of this crate: Section 5.9.3 requires a trusted chain, so a Wallet that applies it strictly must reject `Untrusted`
  - Outside the DC API, an `x509_san_dns` request must use a `response_uri` / `redirect_uri` on the client_id's host even when its chain is trusted (Section 5.9.3); only a client_id listed in `trusted_client_ids`, with a trusted chain, may choose another host. `None` or an empty list exempts no one
  - An `x509_hash` request is rejected unless its chain leads to a trusted root
  - Only a sound chain that no configured root anchors may use the `x509_san_dns` host rule (`NoTrustedRoots`, `UntrustedRoot`, `NoValidTrustedRoot`; see `X509VerificationError::is_unanchored`). Any other chain error rejects the request with `x509::UntrustedCertificate`, whatever the host and over the DC API too: an expired or not yet valid certificate, a bad issuer signature, an issuer that is not a CA or may not sign certificates, a pathLenConstraint or name constraint violation, an unsupported critical extension, signature algorithm or explicit policy requirement, or a duplicate or malformed extension
  - `validate_chain` checks the `x5c` certificates before it looks for a trusted root, so these errors are found with no roots configured too. A trusted root whose name is the top certificate's issuer (and whose subjectKeyIdentifier does not differ from the authorityKeyIdentifier) must verify it: if none of the roots with that name does, the error says why, instead of `NoValidTrustedRoot`
  - `validate_chain` processes nameConstraints (RFC 5280 Section 4.2.1.10) of every CA in the path, the trust anchor's included: permitted and excluded `dNSName`, `directoryName` (also against the subject) and `uniformResourceIdentifier` subtrees. A constraint on another name type rejects a certificate that has a name of that type
  - A critical extension that `validate_chain` does not process rejects the path (RFC 5280 Section 4.2). Understood: basicConstraints, keyUsage, nameConstraints, subjectAltName, key identifiers, extKeyUsage, certificatePolicies, inhibitAnyPolicy, and policyConstraints without requireExplicitPolicy. The leaf's extKeyUsage is not enforced (OID4VP 1.0 defines none for verifiers), and revocation is not checked
  - Certificate signatures: ECDSA takes the curve from the issuer's key and the digest from the signature algorithm, so a P-384 key signing with SHA-256 verifies; ECDSA with SHA-512 is supported. A certificate whose signatureAlgorithm differs from the signed one is rejected
  - New `X509VerificationError` variants: `UnsupportedCriticalExtension`, `MalformedExtension`, `NameConstraintViolation`, `ExplicitPolicyRequired`
  - A request rejected because its certificate is not trusted fails with `x509::UntrustedCertificate`, which callers can `downcast_ref` and which keeps the `X509VerificationError`
  - `x509_san::validate` returns `Result<X509Trust>`; new `x509::validate_chain` and `x509::validate_signature`
  - The `wallet-conformance-adapter` example takes the verifier's CA certificate with `--trusted-root`; it refuses `x509_hash` requests without one
- **BREAKING**: an `AuthorizationRequestObject` must contain `response_mode` (Section 5.2); parsing one without it fails with "'response_mode' is required"
- `x5c` entries must be padded base64, as RFC 7515 Section 4.1.6 specifies

## [0.1.0]

Initial release supporting OpenID4VP Draft 20.
