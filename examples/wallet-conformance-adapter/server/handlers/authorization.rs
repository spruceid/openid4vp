use anyhow::Context as _;
use async_trait::async_trait;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Form, Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openid4vp::core::{
    authorization_request::{
        parameters::{ClientIdScheme, ResponseMode, State as RequestState, TransactionData},
        verification::{verifier::P256Verifier, x509_hash, RequestVerifier},
        AuthorizationRequest, AuthorizationRequestObject,
    },
    credential_format::{ClaimFormatDesignation, ClaimFormatMap, ClaimFormatPayload},
    dcql_query::DcqlQuery,
    jwe::build_encrypted_response,
    metadata::{
        parameters::wallet::{
            AuthorizationEncryptionAlgValuesSupported, AuthorizationEncryptionEncValuesSupported,
            AuthorizationEndpoint, ClientIdPrefixesSupported,
            RequestObjectSigningAlgValuesSupported, VpFormatsSupported,
        },
        WalletMetadata,
    },
    response::{parameters::VpToken, AuthorizationResponse, UnencodedAuthorizationResponse},
    util::ReqwestClient,
};
use openid4vp::wallet::Wallet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, error, info, instrument, warn};
use x509_cert::Certificate;

use crate::{config::Config, server::AppState};

#[derive(Debug, Clone, Deserialize)]
pub struct AuthorizationParams {
    /// Client ID (with "redirect_uri:" scheme prefix)
    pub client_id: Option<String>,
    /// Request object JWT (by-value delivery)
    pub request: Option<String>,
    /// Request URI (by-reference delivery)
    pub request_uri: Option<String>,
    /// Response type (should be "vp_token")
    pub response_type: Option<String>,
    /// Nonce for replay protection
    pub nonce: Option<String>,
    /// State to echo back
    pub state: Option<String>,
    /// Response mode (direct_post, direct_post.jwt)
    pub response_mode: Option<String>,
    /// Response URI (where to send the response)
    pub response_uri: Option<String>,
    /// DCQL query (for direct encoding, rare)
    pub dcql_query: Option<String>,
}

/// Error response structure
#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
    error_description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

/// Success response (redirect info)
#[derive(Debug, Serialize)]
struct SuccessResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uri: Option<String>,
}

/// GET /authorize
///
/// Authorization endpoint accepting requests via query parameters.
#[instrument(skip(state), fields(client_id = ?params.client_id))]
pub async fn authorization_get(
    State(state): State<AppState>,
    Query(params): Query<AuthorizationParams>,
) -> Response {
    info!("Received authorization request (GET)");
    debug!(?params, "Request parameters");
    process_authorization_request(state, params).await
}

/// POST /authorize
///
/// Authorization endpoint accepting requests via form body.
#[instrument(skip(state), fields(client_id = ?params.client_id))]
pub async fn authorization_post(
    State(state): State<AppState>,
    Form(params): Form<AuthorizationParams>,
) -> Response {
    info!("Received authorization request (POST)");
    debug!(?params, "Request parameters");
    process_authorization_request(state, params).await
}

/// Process the authorization request
async fn process_authorization_request(state: AppState, params: AuthorizationParams) -> Response {
    // 1. Build the URL for the openid4vp library
    let url = match build_request_url(&state, &params) {
        Ok(url) => url,
        Err(e) => {
            error!("Failed to build request URL: {}", e);
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &e.to_string(),
                params.state.as_deref(),
            );
        }
    };

    debug!(%url, "Constructed authorization request URL");

    // 2. Parse the authorization request using openid4vp library
    let auth_request =
        match AuthorizationRequest::from_url(url.clone(), &state.config.authorization_endpoint) {
            Ok(req) => req,
            Err(e) => {
                error!("Failed to parse authorization request: {}", e);
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("Failed to parse request: {}", e),
                    params.state.as_deref(),
                );
            }
        };

    // 3. Resolve and verify the request.
    let wallet = match ConformanceWallet::new(&state.config) {
        Ok(w) => w,
        Err(e) => {
            error!("Failed to build wallet for verification: {}", e);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("Failed to build wallet: {}", e),
                params.state.as_deref(),
            );
        }
    };
    let request_object = match auth_request.validate(&wallet).await {
        Ok(aro) => aro,
        Err(e) => {
            error!("Authorization request validation failed: {:#}", e);
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("{e:#}"),
                params.state.as_deref(),
            );
        }
    };

    debug!("Authorization request resolved and verified successfully");

    // 3c. Reject requests carrying transaction_data with an unrecognized type
    // (OID4VP §5.1 / §8.4). This wallet supports no transaction_data types.
    if let Err(e) = validate_transaction_data(&request_object) {
        error!("transaction_data validation failed: {}", e);
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_transaction_data",
            &e,
            params.state.as_deref(),
        );
    }

    // 4. Extract DCQL query using the dedicated method
    let dcql_query: DcqlQuery = match request_object.dcql_query() {
        Some(Ok(q)) => q,
        Some(Err(e)) => {
            error!("Failed to parse dcql_query: {}", e);
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("Invalid dcql_query: {}", e),
                params.state.as_deref(),
            );
        }
        None => {
            error!("Missing dcql_query in request");
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Missing required parameter: dcql_query",
                params.state.as_deref(),
            );
        }
    };

    debug!(?dcql_query, "Extracted DCQL query");

    // 5. Process with wallet engine (select credentials)
    let selection = match state.engine.process_request(&request_object).await {
        Ok(sel) => sel,
        Err(e) => {
            error!("Engine processing failed: {}", e);
            return error_response(
                StatusCode::BAD_REQUEST,
                "access_denied",
                &e.to_string(),
                params.state.as_deref(),
            );
        }
    };

    // 6. Security validation: verify response_uri matches client_id for redirect_uri scheme
    // Per OID4VP spec, when client_id_scheme is "redirect_uri", the response_uri MUST equal client_id
    if let Some(client_id) = request_object.client_id() {
        let client_id_str = &client_id.0;
        let response_uri_str = request_object.return_uri().as_str();

        // Check if client_id uses redirect_uri scheme
        if client_id_str.starts_with("redirect_uri:") {
            let expected_response_uri = client_id_str.strip_prefix("redirect_uri:").unwrap();

            if response_uri_str != expected_response_uri {
                error!(
                    %client_id_str,
                    %response_uri_str,
                    %expected_response_uri,
                    "Security violation: response_uri does not match client_id"
                );
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "response_uri must match client_id when using redirect_uri client_id_scheme",
                    params.state.as_deref(),
                );
            }
            debug!("Security check passed: response_uri matches client_id");
        }
    }

    // 7. Extract nonce and audience for VP creation
    let nonce = request_object.nonce().as_str();
    let audience = request_object
        .client_id()
        .map(|c| c.0.as_str())
        .unwrap_or("unknown-verifier");

    // 8. Build vp_token
    let vp_token_map = match state
        .engine
        .build_vp_token(&selection, nonce, audience)
        .await
    {
        Ok(vp) => vp,
        Err(e) => {
            error!("Failed to build vp_token: {}", e);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("Failed to build presentation: {}", e),
                params.state.as_deref(),
            );
        }
    };

    // 9. Get response mode and URI
    let response_mode = request_object.response_mode();
    let response_uri = request_object.return_uri();

    // Get state from request if present
    let request_state = request_object.state().and_then(|r| r.ok()).map(|s| s.0);
    let state_to_echo = request_state.or(params.state.clone());

    info!(
        ?response_mode,
        %response_uri,
        "Submitting response"
    );

    // 10. Submit response based on response_mode
    match response_mode {
        ResponseMode::DirectPost => {
            submit_direct_post(&state, response_uri, vp_token_map, state_to_echo).await
        }
        ResponseMode::DirectPostJwt => {
            submit_direct_post_jwt(
                &state,
                &request_object,
                response_uri,
                vp_token_map,
                state_to_echo,
            )
            .await
        }
        other => {
            error!(?other, "Unsupported response mode");
            error_response(
                StatusCode::BAD_REQUEST,
                "unsupported_response_mode",
                &format!("Response mode {:?} is not supported", other),
                params.state.as_deref(),
            )
        }
    }
}

/// Build the request URL from parameters
fn build_request_url(state: &AppState, params: &AuthorizationParams) -> anyhow::Result<url::Url> {
    let mut url = state.config.authorization_endpoint.clone();

    {
        let mut query = url.query_pairs_mut();

        if let Some(ref client_id) = params.client_id {
            query.append_pair("client_id", client_id);
        }
        if let Some(ref request) = params.request {
            query.append_pair("request", request);
        }
        if let Some(ref request_uri) = params.request_uri {
            query.append_pair("request_uri", request_uri);
        }
        if let Some(ref response_type) = params.response_type {
            query.append_pair("response_type", response_type);
        }
        if let Some(ref nonce) = params.nonce {
            query.append_pair("nonce", nonce);
        }
        if let Some(ref state_val) = params.state {
            query.append_pair("state", state_val);
        }
        if let Some(ref response_mode) = params.response_mode {
            query.append_pair("response_mode", response_mode);
        }
        if let Some(ref response_uri) = params.response_uri {
            query.append_pair("response_uri", response_uri);
        }
        if let Some(ref dcql) = params.dcql_query {
            query.append_pair("dcql_query", dcql);
        }
    }

    Ok(url)
}

/// Submit response via direct_post
async fn submit_direct_post(
    _state: &AppState,
    response_uri: &url::Url,
    vp_token: VpToken,
    original_state: Option<String>,
) -> Response {
    let auth_response = match original_state {
        Some(ref state_val) => {
            UnencodedAuthorizationResponse::with_state(vp_token, RequestState(state_val.clone()))
        }
        None => UnencodedAuthorizationResponse::new(vp_token),
    };

    let body = match auth_response.into_x_www_form_urlencoded() {
        Ok(b) => b,
        Err(e) => {
            error!("Failed to encode authorization response: {}", e);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "encoding_error",
                &e.to_string(),
                original_state.as_deref(),
            );
        }
    };

    debug!(%response_uri, body_len = body.len(), "Submitting direct_post response");

    // POST to response_uri
    let client = reqwest::Client::new();
    match client
        .post(response_uri.as_str())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            info!(?status, "Verifier response received");

            if status.is_success() {
                // Check for redirect_uri in response
                if let Ok(body) = resp.text().await {
                    if let Ok(json) = serde_json::from_str::<Value>(&body) {
                        if let Some(redirect) = json.get("redirect_uri").and_then(|v| v.as_str()) {
                            info!(%redirect, "Verifier returned redirect_uri, following redirect");

                            // Follow the redirect_uri as required by OID4VP spec
                            // This completes the flow for scenarios with redirect
                            let redirect_client = reqwest::Client::new();
                            match redirect_client.get(redirect).send().await {
                                Ok(redirect_resp) => {
                                    let redirect_status = redirect_resp.status();
                                    info!(?redirect_status, "Redirect response received");
                                }
                                Err(e) => {
                                    warn!("Failed to follow redirect_uri: {}", e);
                                }
                            }

                            return Json(SuccessResponse {
                                redirect_uri: Some(redirect.to_string()),
                            })
                            .into_response();
                        }
                    }
                }

                Json(SuccessResponse { redirect_uri: None }).into_response()
            } else {
                let error_body = resp.text().await.unwrap_or_default();
                warn!(?status, error_body, "Verifier returned error");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "verifier_error",
                    &format!("Verifier returned {}: {}", status, error_body),
                    original_state.as_deref(),
                )
            }
        }
        Err(e) => {
            error!("Failed to submit response: {}", e);
            error_response(
                StatusCode::BAD_GATEWAY,
                "submission_failed",
                &e.to_string(),
                original_state.as_deref(),
            )
        }
    }
}

/// Submit response via direct_post.jwt (encrypted JWE)
async fn submit_direct_post_jwt(
    _state: &AppState,
    request_object: &AuthorizationRequestObject,
    response_uri: &url::Url,
    vp_token: VpToken,
    original_state: Option<String>,
) -> Response {
    // Build the JWE-encrypted response per OID4VP §8.3.
    let state_param = original_state.as_ref().map(|s| RequestState(s.clone()));
    let jwe = match build_encrypted_response(request_object, &vp_token, state_param.as_ref()) {
        Ok(AuthorizationResponse::Jwt(jwt)) => jwt.response,
        Ok(_) => {
            error!("encrypted response was unexpectedly not a JWT");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "encryption_error",
                "unexpected response form",
                original_state.as_deref(),
            );
        }
        Err(e) => {
            error!("JWE encryption failed: {:#}", e);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "encryption_error",
                &e.to_string(),
                original_state.as_deref(),
            );
        }
    };

    debug!(%response_uri, jwe_len = jwe.len(), "Submitting direct_post.jwt response");

    // Submit as form with `response` parameter
    let body = serde_urlencoded::to_string([("response", &jwe)]).unwrap_or_default();

    let client = reqwest::Client::new();
    match client
        .post(response_uri.as_str())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            info!(?status, "Verifier response received (JWE)");

            if status.is_success() {
                // Check for redirect_uri in response
                if let Ok(body) = resp.text().await {
                    if let Ok(json) = serde_json::from_str::<Value>(&body) {
                        if let Some(redirect) = json.get("redirect_uri").and_then(|v| v.as_str()) {
                            info!(%redirect, "Verifier returned redirect_uri, following redirect");

                            // Follow the redirect_uri as required by OID4VP spec
                            let redirect_client = reqwest::Client::new();
                            match redirect_client.get(redirect).send().await {
                                Ok(redirect_resp) => {
                                    let redirect_status = redirect_resp.status();
                                    info!(?redirect_status, "Redirect response received");
                                }
                                Err(e) => {
                                    warn!("Failed to follow redirect_uri: {}", e);
                                }
                            }

                            return Json(SuccessResponse {
                                redirect_uri: Some(redirect.to_string()),
                            })
                            .into_response();
                        }
                    }
                }

                Json(SuccessResponse { redirect_uri: None }).into_response()
            } else {
                let error_body = resp.text().await.unwrap_or_default();
                warn!(?status, error_body, "Verifier returned error");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "verifier_error",
                    &format!("Verifier returned {}: {}", status, error_body),
                    original_state.as_deref(),
                )
            }
        }
        Err(e) => {
            error!("Failed to submit JWE response: {}", e);
            error_response(
                StatusCode::BAD_GATEWAY,
                "submission_failed",
                &e.to_string(),
                original_state.as_deref(),
            )
        }
    }
}

/// A minimal [`Wallet`]/[`RequestVerifier`] used to validate incoming requests
/// through the library: the dispatch in `verify_request` rejects unsupported
/// client_id prefixes (via the wallet metadata and the default `bail!`ing trait
/// methods) and verifies the request object signature for `x509_hash`.
struct ConformanceWallet {
    metadata: WalletMetadata,
    http_client: ReqwestClient,
    trusted_roots: Vec<Certificate>,
}

impl ConformanceWallet {
    fn new(config: &Config) -> anyhow::Result<Self> {
        Ok(Self {
            metadata: build_verification_metadata(config.authorization_endpoint.clone()),
            http_client: ReqwestClient::new()?,
            trusted_roots: config.trusted_roots.clone(),
        })
    }
}

#[async_trait]
impl RequestVerifier for ConformanceWallet {
    /// `x509_hash` (HAIP): verify the request object signature against the `x5c`
    /// leaf, that `client_id == x509_hash:<sha256(leaf)>`, and that the chain leads
    /// to one of the configured trusted roots.
    async fn x509_hash(
        &self,
        decoded_request: &AuthorizationRequestObject,
        request_jwt: Option<String>,
    ) -> anyhow::Result<()> {
        let jwt = request_jwt.context("x509_hash request object must be a signed JWT")?;
        x509_hash::validate::<P256Verifier>(
            self.metadata(),
            decoded_request,
            jwt,
            Some(&self.trusted_roots),
        )
    }

    /// `redirect_uri` (unsigned base profile): nothing to verify here; the
    /// response_uri/client_id match is checked later in the handler.
    async fn redirect_uri(
        &self,
        _decoded_request: &AuthorizationRequestObject,
        _request_jwt: Option<String>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    // All other prefixes (including unknown ones via `other`) keep the default
    // implementations, which reject the request.
}

#[async_trait]
impl Wallet for ConformanceWallet {
    type HttpClient = ReqwestClient;

    fn metadata(&self) -> &WalletMetadata {
        &self.metadata
    }

    fn http_client(&self) -> &Self::HttpClient {
        &self.http_client
    }
}

/// Build the wallet metadata used to validate incoming requests. It advertises
/// the prefixes (`x509_hash`, `redirect_uri`) and crypto the conformance plans
/// use, so the library's metadata check passes for valid requests and rejects
/// unsupported prefixes.
fn build_verification_metadata(authorization_endpoint: url::Url) -> WalletMetadata {
    let mut vp_formats = ClaimFormatMap::new();
    vp_formats.insert(
        ClaimFormatDesignation::Other("dc+sd-jwt".to_string()),
        ClaimFormatPayload::Other(serde_json::json!({})),
    );

    let mut metadata = WalletMetadata::new(
        AuthorizationEndpoint(authorization_endpoint),
        VpFormatsSupported(vp_formats),
        None,
    );
    metadata.insert(ClientIdPrefixesSupported(vec![
        ClientIdScheme(ClientIdScheme::X509_HASH.to_string()),
        ClientIdScheme(ClientIdScheme::REDIRECT_URI.to_string()),
    ]));
    metadata.insert(RequestObjectSigningAlgValuesSupported(vec![
        "ES256".to_string()
    ]));
    metadata.insert(AuthorizationEncryptionAlgValuesSupported(vec![
        "ECDH-ES".to_string()
    ]));
    metadata.insert(AuthorizationEncryptionEncValuesSupported(vec![
        "A256GCM".to_string(),
        "A128GCM".to_string(),
    ]));
    metadata
}

/// Reject `transaction_data` entries whose `type` the wallet does not support.
///
/// Per OID4VP §5.1/§8.4 the wallet MUST error if a `transaction_data` entry has
/// an unrecognized type. This headless wallet supports no transaction_data
/// types, so any entry is rejected. Entries are base64url-encoded JSON objects.
fn validate_transaction_data(request_object: &AuthorizationRequestObject) -> Result<(), String> {
    let Some(td) = request_object.get::<TransactionData>() else {
        return Ok(());
    };
    let td = td.map_err(|e| format!("invalid transaction_data: {e}"))?;

    for entry in &td.0 {
        // Best-effort decode to name the offending type in the error.
        let typ = URL_SAFE_NO_PAD
            .decode(entry)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|json| json.get("type").and_then(|t| t.as_str()).map(String::from))
            .unwrap_or_else(|| "<unparseable>".to_string());
        return Err(format!("unsupported transaction_data type: '{typ}'"));
    }
    Ok(())
}

/// Create an error response
fn error_response(
    status: StatusCode,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Response {
    let body = ErrorResponse {
        error: error.to_string(),
        error_description: description.to_string(),
        state: state.map(String::from),
    };

    (status, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use openid4vp::core::authorization_request::verification::x509::{
        UntrustedCertificate, X509VerificationError,
    };
    use p256::{
        ecdsa::{signature::Signer, Signature, SigningKey},
        pkcs8::DecodePrivateKey,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use x509_cert::der::Decode;

    fn new_ca(common_name: &str) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        (params.self_signed(&key).unwrap(), key)
    }

    /// An `/authorize` URL with an `x509_hash` request signed by a certificate that `ca` issued.
    fn x509_hash_request(config: &Config, ca: &rcgen::Certificate, ca_key: &KeyPair) -> url::Url {
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["verifier.example".into()])
            .unwrap()
            .signed_by(&key, ca, ca_key)
            .unwrap();
        let client_id = format!(
            "x509_hash:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(leaf.der()))
        );
        let header = json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "x5c": [STANDARD.encode(leaf.der())],
        });
        let claims = json!({
            "client_id": client_id,
            "response_type": "vp_token",
            "response_mode": "direct_post",
            "response_uri": "https://verifier.example/response",
            "nonce": "nonce",
        });
        let payload = [header, claims]
            .map(|part| URL_SAFE_NO_PAD.encode(part.to_string()))
            .join(".");
        let signature: Signature = SigningKey::from_pkcs8_der(&key.serialize_der())
            .unwrap()
            .sign(payload.as_bytes());
        let request = format!("{payload}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));

        let mut url = config.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("client_id", &client_id)
            .append_pair("request", &request);
        url
    }

    #[tokio::test]
    async fn x509_hash_request_needs_a_configured_trusted_root() {
        let (ca, ca_key) = new_ca("Verifier CA");
        let (other_ca, _) = new_ca("Other CA");
        let root = |cert: &rcgen::Certificate| Certificate::from_der(cert.der()).unwrap();
        let mut config = Config::default();
        let url = x509_hash_request(&config, &ca, &ca_key);

        for (trusted_roots, expected) in [
            (vec![root(&ca)], None),
            (vec![root(&other_ca), root(&ca)], None),
            (vec![], Some(X509VerificationError::NoTrustedRoots)),
            (
                vec![root(&other_ca)],
                Some(X509VerificationError::NoValidTrustedRoot),
            ),
        ] {
            config.trusted_roots = trusted_roots;
            let wallet = ConformanceWallet::new(&config).unwrap();
            let result =
                AuthorizationRequest::from_url(url.clone(), &config.authorization_endpoint)
                    .unwrap()
                    .validate(&wallet)
                    .await;
            let chain_error = result.err().map(|error| {
                error
                    .downcast_ref::<UntrustedCertificate>()
                    .unwrap_or_else(|| panic!("{error:#}"))
                    .chain_error
                    .clone()
            });
            assert_eq!(chain_error, expected);
        }
    }
}
