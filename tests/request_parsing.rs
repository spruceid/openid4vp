//! Wallet-side parsing and validation of Authorization Requests: `redirect_uri` with
//! `direct_post`, the `client_id` comparison between the Authorization Request and the
//! Request Object, the Request Object `typ` header, and the advertised Client Identifier
//! Prefixes.

use anyhow::{bail, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{Request, Response};
use openid4vp::{
    core::{
        authorization_request::{
            parameters::ClientIdScheme, verification::RequestVerifier, AuthorizationRequest,
            AuthorizationRequestObject, InvalidRequest, RequestIndirection,
        },
        metadata::{parameters::wallet::ClientIdPrefixesSupported, WalletMetadata},
        object::UntypedObject,
        util::AsyncHttpClient,
    },
    wallet::Wallet,
};
use serde_json::{json, Value};

const RESPONSE_URI: &str = "https://verifier.example.com/post";
const STATE: &str = "state-1234";

struct NoHttp;

#[async_trait]
impl AsyncHttpClient for NoHttp {
    async fn execute(&self, _: Request<Vec<u8>>) -> Result<Response<Vec<u8>>> {
        bail!("no HTTP expected in these tests")
    }
}

/// Accepts every request it is asked to verify, so the tests reach the checks that run
/// around client verification, unless `refuse_clients` is set.
struct TestWallet {
    metadata: WalletMetadata,
    http_client: NoHttp,
    refuse_clients: bool,
}

impl TestWallet {
    fn new() -> Self {
        let metadata = serde_json::from_value(json!({
            "authorization_endpoint": "openid4vp:",
            "client_id_prefixes_supported": ["redirect_uri", "x509_san_dns"],
            "response_types_supported": ["vp_token"],
            "vp_formats_supported": {
                "jwt_vc_json": { "alg_values_supported": ["ES256"] }
            }
        }))
        .unwrap();
        Self {
            metadata,
            http_client: NoHttp,
            refuse_clients: false,
        }
    }

    fn refusing_clients() -> Self {
        Self {
            refuse_clients: true,
            ..Self::new()
        }
    }

    fn verify_client(&self) -> Result<()> {
        if self.refuse_clients {
            bail!("client verification failed")
        }
        Ok(())
    }
}

#[async_trait]
impl Wallet for TestWallet {
    type HttpClient = NoHttp;

    fn metadata(&self) -> &WalletMetadata {
        &self.metadata
    }

    fn http_client(&self) -> &Self::HttpClient {
        &self.http_client
    }
}

#[async_trait]
impl RequestVerifier for TestWallet {
    async fn preregistered(&self, _: &AuthorizationRequestObject, _: Option<String>) -> Result<()> {
        self.verify_client()
    }

    async fn redirect_uri(&self, _: &AuthorizationRequestObject, _: Option<String>) -> Result<()> {
        self.verify_client()
    }

    async fn x509_san_dns(&self, _: &AuthorizationRequestObject, _: Option<String>) -> Result<()> {
        self.verify_client()
    }
}

fn request_payload(client_id: Option<&str>, response_mode: &str) -> Value {
    let mut payload = json!({
        "response_type": "vp_token",
        "response_mode": response_mode,
        "nonce": "n-0S6_WzA2Mj",
        "state": STATE,
        "dcql_query": {
            "credentials": [
                { "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:pid"] } }
            ]
        },
        "client_metadata": {
            "vp_formats_supported": { "dc+sd-jwt": {} }
        }
    });
    if let Some(client_id) = client_id {
        payload["client_id"] = json!(client_id);
    }
    if response_mode.starts_with("direct_post") {
        payload["response_uri"] = json!(RESPONSE_URI);
    }
    if response_mode.ends_with(".jwt") {
        payload["client_metadata"]["jwks"] = json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "x": "StF0H4foaK2f_ed4aw6FwNALrHz7FkGk5Iz9TtiRjyo",
                "y": "OCgRLGrs6lZHp1Rye2xJ3r9aXdMP1DcoeQuNpA0ryn8",
                "kid": "enc-key",
                "alg": "ECDH-ES",
                "use": "enc"
            }]
        });
    }
    payload
}

/// A request without a Request Object that carries `redirect_uri` next to `response_uri`.
fn direct_request_with_redirect_uri(response_mode: &str) -> AuthorizationRequest {
    let mut payload = request_payload(Some("verifier"), response_mode);
    payload["redirect_uri"] = json!("https://verifier.example.com/cb");
    AuthorizationRequest {
        client_id: Some("verifier".into()),
        request_indirection: RequestIndirection::Direct(serde_json::from_value(payload).unwrap()),
    }
}

/// An unsigned (`alg: none`) Request Object with the given JOSE header.
fn request_object_jwt(header: Value, payload: &Value) -> String {
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap()),
    )
}

fn typed_header() -> Value {
    json!({ "alg": "none", "typ": "oauth-authz-req+jwt" })
}

fn by_value(url_client_id: Option<&str>, jwt: String) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: url_client_id.map(String::from),
        request_indirection: RequestIndirection::ByValue { request: jwt },
    }
}

// --- `redirect_uri` with `direct_post` (Sections 5.1 and 8.2) ---

#[test]
fn redirect_uri_with_direct_post_still_parses() {
    for response_mode in ["direct_post", "direct_post.jwt"] {
        let mut payload = request_payload(Some("verifier"), response_mode);
        payload["redirect_uri"] = json!("https://verifier.example.com/cb");
        let object: UntypedObject = serde_json::from_value(payload).unwrap();

        let request = AuthorizationRequestObject::try_from(object)
            .unwrap_or_else(|e| panic!("{response_mode}: {e:#}"));

        assert_eq!(request.return_uri().as_str(), RESPONSE_URI);
    }
}

#[tokio::test]
async fn redirect_uri_with_direct_post_is_an_invalid_request_with_response_uri_and_state() {
    for response_mode in ["direct_post", "direct_post.jwt"] {
        let err = direct_request_with_redirect_uri(response_mode)
            .validate(&TestWallet::new())
            .await
            .unwrap_err();

        assert!(
            format!("{err:#}").contains("invalid_request"),
            "{response_mode}: expected an invalid_request error, got: {err:#}"
        );
        let invalid = err
            .downcast_ref::<InvalidRequest>()
            .expect("the error carries the request to answer");
        assert_eq!(invalid.request.return_uri().as_str(), RESPONSE_URI);
        assert_eq!(invalid.request.state().unwrap().unwrap().0, STATE);
    }
}

#[tokio::test]
async fn redirect_uri_with_direct_post_from_a_refused_client_is_not_an_invalid_request() {
    // The `response_uri` of a request that fails client verification must not be handed
    // to the wallet as a place to send an error.
    let err = direct_request_with_redirect_uri("direct_post")
        .validate(&TestWallet::refusing_clients())
        .await
        .unwrap_err();

    assert!(
        err.downcast_ref::<InvalidRequest>().is_none(),
        "a refused client produced an InvalidRequest: {err:#}"
    );
    assert!(
        format!("{err:#}").contains("client verification failed"),
        "{err:#}"
    );
}

#[test]
fn redirect_uri_with_dc_api_is_still_refused_at_parse_time() {
    let mut payload = request_payload(None, "dc_api");
    payload["redirect_uri"] = json!("https://verifier.example.com/cb");
    let object: UntypedObject = serde_json::from_value(payload).unwrap();

    assert!(AuthorizationRequestObject::try_from(object).is_err());
}

// --- `client_id` in the Authorization Request and the Request Object (Section 5.10.1) ---

#[tokio::test]
async fn client_ids_that_match_are_accepted() {
    let client_id = "x509_san_dns:verifier.example.com";
    let jwt = request_object_jwt(
        typed_header(),
        &request_payload(Some(client_id), "direct_post"),
    );

    by_value(Some(client_id), jwt)
        .validate(&TestWallet::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn client_ids_that_differ_are_refused() {
    let jwt = request_object_jwt(
        typed_header(),
        &request_payload(Some("x509_san_dns:verifier.example.com"), "direct_post"),
    );

    let err = by_value(Some("x509_san_dns:other.example.com"), jwt)
        .validate(&TestWallet::new())
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("different client ids"),
        "{err:#}"
    );
}

#[tokio::test]
async fn request_object_without_client_id_is_refused() {
    let jwt = request_object_jwt(typed_header(), &request_payload(None, "direct_post"));

    let err = by_value(Some("x509_san_dns:verifier.example.com"), jwt)
        .validate(&TestWallet::new())
        .await;

    assert!(
        err.is_err(),
        "a Request Object without client_id was accepted"
    );
}

#[tokio::test]
async fn authorization_request_without_client_id_is_refused() {
    let jwt = request_object_jwt(
        typed_header(),
        &request_payload(Some("x509_san_dns:verifier.example.com"), "direct_post"),
    );

    let err = by_value(None, jwt).validate(&TestWallet::new()).await;

    assert!(
        err.is_err(),
        "an Authorization Request without client_id was accepted"
    );
}

#[tokio::test]
async fn dc_api_signed_request_needs_no_outer_client_id() {
    // Appendix A.3.2.1: a signed DC API request is `{ "request": "<JWS>" }`, so the
    // client_id is only in the Request Object.
    let jwt = request_object_jwt(
        typed_header(),
        &request_payload(Some("x509_san_dns:verifier.example.com"), "dc_api"),
    );

    by_value(None, jwt)
        .validate(&TestWallet::new())
        .await
        .unwrap();
}

// --- Request Object `typ` (Section 5) ---

#[tokio::test]
async fn redirect_uri_prefix_request_object_without_typ_is_refused() {
    let client_id = format!("redirect_uri:{RESPONSE_URI}");
    let payload = request_payload(Some(&client_id), "direct_post");

    for header in [
        json!({ "alg": "none" }),
        json!({ "alg": "none", "typ": "JWT" }),
    ] {
        let request = by_value(
            Some(&client_id),
            request_object_jwt(header.clone(), &payload),
        );

        let result = request.resolve_request(&NoHttp).await;

        assert!(
            result.is_err(),
            "Request Object with header {header} was accepted"
        );
    }
}

// --- Advertised Client Identifier Prefixes (Section 10.1) ---

fn prefixes(metadata: &WalletMetadata) -> Vec<String> {
    metadata
        .get_or_default::<ClientIdPrefixesSupported>()
        .unwrap()
        .0
        .into_iter()
        .map(|p| p.0)
        .collect()
}

#[test]
fn metadata_without_prefixes_reads_as_pre_registered() {
    let metadata = WalletMetadata::openid4vp_scheme_static();

    assert_eq!(prefixes(&metadata), vec!["pre-registered"]);
}

#[test]
fn adding_prefixes_to_metadata_without_a_list_advertises_only_those() {
    let mut metadata = WalletMetadata::openid4vp_scheme_static();

    metadata
        .add_client_id_prefixes_supported(&[ClientIdScheme(
            ClientIdScheme::X509_SAN_DNS.to_string(),
        )])
        .unwrap();

    assert_eq!(prefixes(&metadata), vec!["x509_san_dns"]);
}

#[test]
fn adding_prefixes_to_an_explicit_list_appends() {
    let mut metadata = TestWallet::new().metadata;

    metadata
        .add_client_id_prefixes_supported(&[ClientIdScheme(ClientIdScheme::X509_HASH.to_string())])
        .unwrap();

    assert_eq!(
        prefixes(&metadata),
        vec!["redirect_uri", "x509_san_dns", "x509_hash"]
    );
}
