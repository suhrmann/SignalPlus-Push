//! HTTP API the app uses to register its push device and APNs token.
//!
//! One call does everything: the gateway assigns the account a UnifiedPush endpoint, stores the
//! APNs token behind it and registers the push device's credentials plus that endpoint with
//! MollySocket. MollySocket itself is never exposed to the internet.
//!
//! Requests authenticate with the push device's credentials as HTTP Basic auth
//! (`<aci>.<deviceId>:<password>`, the form Signal's server uses). `PUT` also needs the shared
//! `X-Registration-Token`, because MollySocket accepts any credentials without checking them.
//!
//! `POST /v1/call` lets the app's notification extension ask for one VoIP push when it has
//! decrypted an incoming call: iOS only lets a VoIP push wake the app if it ends in a call screen,
//! and only the extension can tell calls from texts.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{debug, info, warn};

use crate::apns::{PushOutcome, Pusher};
use crate::config::Config;
use crate::db::{
    ApnsEnvironment, Db, Endpoint, EndpointState, hash_password, new_endpoint_id, now,
};
use crate::mollysocket::{Connection, Registrar, RegistrationStatus};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Db,
    pub pusher: Arc<dyn Pusher>,
    pub registrar: Arc<dyn Registrar>,
    pub call_limiter: Arc<CallLimiter>,
}

/// At most `CALLS_PER_WINDOW` call wake-ups per endpoint within `CALL_WINDOW`. Every VoIP push must
/// end in a call screen: a misbehaving client must not get the app throttled by iOS.
const CALLS_PER_WINDOW: usize = 10;
const CALL_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct CallLimiter(Mutex<HashMap<String, VecDeque<Instant>>>);

impl CallLimiter {
    fn allow(&self, endpoint_id: &str) -> bool {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, calls| {
            while calls.front().is_some_and(|t| now - *t >= CALL_WINDOW) {
                calls.pop_front();
            }
            !calls.is_empty()
        });
        let calls = map.entry(endpoint_id.to_owned()).or_default();
        if calls.len() >= CALLS_PER_WINDOW {
            return false;
        }
        calls.push_back(now);
        true
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/info", get(info))
        .route(
            "/v1/registration",
            get(get_registration)
                .put(put_registration)
                .delete(delete_registration),
        )
        .route("/v1/call", post(post_call))
        .with_state(state)
}

// MARK: - Errors

#[derive(Debug)]
pub struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        warn!("internal error: {e:#}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// `Json`, but an unreadable body answers in the API's error format (`invalid_request`) instead of
/// axum's plain-text rejection.
struct ApiJson<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                // The text can quote values from the body: debug only.
                debug!("unreadable request body: {}", rejection.body_text());
                Err(ApiError(rejection.status(), "invalid_request"))
            }
        }
    }
}

// MARK: - Credentials

struct DeviceCredentials {
    aci: String,
    device_id: u32,
    password: String,
}

fn credentials(headers: &HeaderMap) -> ApiResult<DeviceCredentials> {
    const MISSING: ApiError = ApiError(StatusCode::UNAUTHORIZED, "missing_credentials");
    let value = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(MISSING)?;
    let encoded = value.strip_prefix("Basic ").ok_or(MISSING)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| MISSING)?;
    let decoded = String::from_utf8(decoded).map_err(|_| MISSING)?;
    let (username, password) = decoded.split_once(':').ok_or(MISSING)?;
    let (aci, device_id) = username.rsplit_once('.').ok_or(MISSING)?;
    let aci = uuid::Uuid::parse_str(aci)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_aci"))?
        .hyphenated()
        .to_string();
    let device_id: u32 = device_id.parse().map_err(|_| MISSING)?;
    if password.is_empty() {
        return Err(MISSING);
    }
    Ok(DeviceCredentials {
        aci,
        device_id,
        password: password.to_owned(),
    })
}

fn check_registration_token(config: &Config, headers: &HeaderMap) -> ApiResult<()> {
    let given = headers
        .get("x-registration-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if bool::from(given.as_bytes().ct_eq(config.registration.token.as_bytes())) {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "invalid_registration_token",
        ))
    }
}

/// Loads the endpoint and checks the request's credentials against the stored hash.
fn authenticated(state: &AppState, headers: &HeaderMap) -> ApiResult<Endpoint> {
    let creds = credentials(headers)?;
    match state.db.by_aci(&creds.aci)? {
        Some(stored)
            if stored.device_id == creds.device_id
                && bool::from(
                    stored
                        .password_hash
                        .as_bytes()
                        .ct_eq(hash_password(&creds.password).as_bytes()),
                ) =>
        {
            Ok(stored)
        }
        _ => Err(ApiError(StatusCode::NOT_FOUND, "not_registered")),
    }
}

// MARK: - Handlers

#[derive(Serialize)]
struct RegistrationView {
    aci: String,
    device_id: u32,
    apns_environment: ApnsEnvironment,
    state: EndpointState,
    last_push_at: Option<i64>,
    last_ping_at: Option<i64>,
    updated_at: i64,
    /// Only on `PUT`: MollySocket's test push reached the gateway during this registration.
    #[serde(skip_serializing_if = "Option::is_none")]
    ping_received: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    test_push: Option<String>,
}

fn view(e: &Endpoint) -> RegistrationView {
    RegistrationView {
        aci: e.aci.clone(),
        device_id: e.device_id,
        apns_environment: e.apns_environment,
        state: e.state,
        last_push_at: e.last_push_at,
        last_ping_at: e.last_ping_at,
        updated_at: e.updated_at,
        ping_received: None,
        test_push: None,
    }
}

/// `features` lets the app find out what this gateway supports before it sends new fields:
/// `RegistrationRequest` rejects unknown fields.
async fn info() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "service": "signalplus-push",
        "version": env!("CARGO_PKG_VERSION"),
        "features": ["call_wake"],
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationRequest {
    /// Hex-encoded APNs device token.
    apns_token: String,
    /// Hex-encoded PushKit (VoIP) token for `POST /v1/call`. Leaving it out clears a stored one.
    #[serde(default)]
    apns_voip_token: Option<String>,
    apns_environment: ApnsEnvironment,
    /// Also send a real wake-up push through APNs and report how it went.
    #[serde(default)]
    send_test_push: bool,
}

fn valid_apns_token(token: &str) -> bool {
    (64..=200).contains(&token.len())
        && token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn mollysocket_error(status: &RegistrationStatus, config: &Config) -> ApiError {
    match status {
        RegistrationStatus::Ok => unreachable!(),
        RegistrationStatus::InvalidUuid => {
            warn!("MollySocket refused the account: check MOLLY_ALLOWED_UUIDS");
            ApiError(StatusCode::FORBIDDEN, "account_not_allowed")
        }
        RegistrationStatus::InvalidEndpoint => {
            warn!(
                "MollySocket refused the endpoint: add {:?} to MOLLY_ALLOWED_ENDPOINTS",
                config.endpoint_base
            );
            ApiError(StatusCode::BAD_GATEWAY, "mollysocket_rejects_endpoint")
        }
        RegistrationStatus::Forbidden => {
            ApiError(StatusCode::CONFLICT, "mollysocket_connection_disabled")
        }
        RegistrationStatus::InternalError => {
            warn!(
                "MollySocket answered internal_error. With new credentials for an account whose old \
                 ones still work, remove the old connection: mollysocket connection remove <aci>"
            );
            ApiError(StatusCode::BAD_GATEWAY, "mollysocket_error")
        }
        RegistrationStatus::Other(s) => {
            warn!("MollySocket answered unknown status {s:?}");
            ApiError(StatusCode::BAD_GATEWAY, "mollysocket_error")
        }
    }
}

async fn put_registration(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RegistrationRequest>,
) -> ApiResult<Json<RegistrationView>> {
    check_registration_token(&state.config, &headers)?;
    let creds = credentials(&headers)?;
    if creds.device_id <= 1 {
        // Device 1 is the primary (the phone itself). Its credentials control the whole account
        // and its websocket would fight the app's own: only a dedicated linked device is accepted.
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "primary_device_not_allowed",
        ));
    }
    if !state.config.registration.allows(&creds.aci) {
        return Err(ApiError(StatusCode::FORBIDDEN, "account_not_allowed"));
    }
    let apns_token = body.apns_token.to_ascii_lowercase();
    if !valid_apns_token(&apns_token) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_apns_token"));
    }
    let apns_voip_token = body.apns_voip_token.map(|t| t.to_ascii_lowercase());
    if apns_voip_token
        .as_deref()
        .is_some_and(|t| !valid_apns_token(t))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_apns_voip_token"));
    }

    let existing = state.db.by_aci(&creds.aci)?;
    let started = now();
    let endpoint = Endpoint {
        id: existing
            .as_ref()
            .map_or_else(new_endpoint_id, |e| e.id.clone()),
        aci: creds.aci.clone(),
        device_id: creds.device_id,
        password_hash: hash_password(&creds.password),
        apns_token,
        apns_voip_token,
        apns_environment: body.apns_environment,
        state: EndpointState::Active,
        created_at: existing.as_ref().map_or(started, |e| e.created_at),
        updated_at: started,
        last_push_at: existing.as_ref().and_then(|e| e.last_push_at),
        last_ping_at: existing.as_ref().and_then(|e| e.last_ping_at),
    };
    // Stored before calling MollySocket: it sends its test push to the endpoint before it answers.
    state.db.upsert(&endpoint)?;
    let rollback = || -> anyhow::Result<()> {
        match &existing {
            Some(previous) => state.db.upsert(previous),
            None => state.db.remove_aci(&endpoint.aci).map(|_| ()),
        }
    };

    let connection = Connection {
        aci: &creds.aci,
        device_id: creds.device_id,
        password: &creds.password,
        endpoint: &state.config.endpoint_url(&endpoint.id),
    };
    let status = match state.registrar.register(connection).await {
        Ok(status) => status,
        Err(e) => {
            warn!("could not register with MollySocket: {e:#}");
            rollback()?;
            return Err(ApiError(StatusCode::BAD_GATEWAY, "mollysocket_unavailable"));
        }
    };
    if status != RegistrationStatus::Ok {
        rollback()?;
        return Err(mollysocket_error(&status, &state.config));
    }

    let mut endpoint = state.db.by_id(&endpoint.id)?.unwrap_or(endpoint);
    info!(
        id = endpoint.log_id(),
        new = existing.is_none(),
        "registered with MollySocket"
    );
    let ping_received = endpoint.last_ping_at.is_some_and(|t| t >= started);
    if !ping_received {
        warn!(
            id = endpoint.log_id(),
            "MollySocket's test push did not arrive: check endpoint_base"
        );
    }

    let test_push = if body.send_test_push {
        Some(match state.pusher.push(&endpoint).await {
            PushOutcome::Delivered => {
                state.db.record_push(&endpoint.id)?;
                "delivered".to_owned()
            }
            PushOutcome::Failed(reason) => format!("failed: {reason}"),
            PushOutcome::Unregistered(reason) => {
                state
                    .db
                    .set_state(&endpoint.id, EndpointState::ApnsUnregistered)?;
                endpoint.state = EndpointState::ApnsUnregistered;
                format!("unregistered: {reason}")
            }
        })
    } else {
        None
    };
    Ok(Json(RegistrationView {
        ping_received: Some(ping_received),
        test_push,
        ..view(&endpoint)
    }))
}

async fn get_registration(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<RegistrationView>> {
    Ok(Json(view(&authenticated(&state, &headers)?)))
}

/// Forgets the endpoint. MollySocket's next push to it gets 404, upon which MollySocket disables
/// the connection for good: the app should unlink the push device afterwards.
async fn delete_registration(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let endpoint = authenticated(&state, &headers)?;
    state.db.remove_aci(&endpoint.aci)?;
    info!(id = endpoint.log_id(), "registration removed");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallRequest {
    payload: CallPayload,
}

/// What Signal's notification extension passes to `reportNewIncomingVoIPPushPayload`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallPayload {
    /// Random id under which the extension stored the call offer for the app. No content.
    #[serde(rename = "CallMessageRelayPayload")]
    relay: String,
}

/// Wakes the app with one VoIP push so it shows the incoming call the extension just decrypted.
async fn post_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CallRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let endpoint = authenticated(&state, &headers)?;
    let relay = uuid::Uuid::parse_str(&body.payload.relay)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_payload"))?;
    let Some(voip_token) = endpoint.apns_voip_token.clone() else {
        return Err(ApiError(StatusCode::CONFLICT, "no_voip_token"));
    };
    if !state.call_limiter.allow(&endpoint.id) {
        warn!(id = endpoint.log_id(), "call wake-up rate limited");
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    match state.pusher.call(&endpoint, &voip_token, relay).await {
        PushOutcome::Delivered => {
            info!(id = endpoint.log_id(), "call wake-up sent");
            Ok((
                StatusCode::ACCEPTED,
                Json(serde_json::json!({ "status": "sent" })),
            ))
        }
        PushOutcome::Unregistered(reason) => {
            warn!(
                id = endpoint.log_id(),
                reason, "VoIP token no longer valid; cleared it"
            );
            state.db.clear_voip_token(&endpoint.id)?;
            Err(ApiError(StatusCode::GONE, "voip_token_unregistered"))
        }
        PushOutcome::Failed(reason) => {
            warn!(id = endpoint.log_id(), reason, "call wake-up failed");
            Err(ApiError(StatusCode::BAD_GATEWAY, "apns_error"))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mollysocket::Connection;
    use axum::body::Body;
    use axum::http::Request;
    use futures_util::future::BoxFuture;
    use std::sync::Mutex;
    use tower::ServiceExt;

    pub const ACI: &str = "6f8e3b0a-1c2d-4e5f-8a9b-0c1d2e3f4a5b";
    const TOKEN: &str = "0123456789abcdef";

    /// Answers with a fixed status and, like MollySocket, "pings" the endpoint before answering.
    pub struct FakeMollySocket {
        pub status: Mutex<RegistrationStatus>,
        pub calls: Mutex<Vec<(String, u32, String)>>,
        pub db: Db,
    }

    impl Registrar for FakeMollySocket {
        fn register<'a>(
            &'a self,
            c: Connection<'a>,
        ) -> BoxFuture<'a, anyhow::Result<RegistrationStatus>> {
            self.calls
                .lock()
                .unwrap()
                .push((c.aci.to_owned(), c.device_id, c.endpoint.to_owned()));
            let status = self.status.lock().unwrap().clone();
            if status == RegistrationStatus::Ok {
                let id = c.endpoint.rsplit('/').next().unwrap();
                self.db.record_ping(id).unwrap();
            }
            Box::pin(async move { Ok(status) })
        }
    }

    /// Pops outcomes from `.0` (default: delivered) and records call wake-ups in `.1`.
    pub struct FakePusher(
        pub Mutex<Vec<PushOutcome>>,
        pub Mutex<Vec<(String, uuid::Uuid)>>,
    );

    impl FakePusher {
        fn next(&self) -> PushOutcome {
            self.0
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(PushOutcome::Delivered)
        }
    }

    impl Pusher for FakePusher {
        fn push<'a>(&'a self, _: &'a Endpoint) -> BoxFuture<'a, PushOutcome> {
            let outcome = self.next();
            Box::pin(async move { outcome })
        }

        fn call<'a>(
            &'a self,
            _: &'a Endpoint,
            voip_token: &'a str,
            relay: uuid::Uuid,
        ) -> BoxFuture<'a, PushOutcome> {
            self.1.lock().unwrap().push((voip_token.to_owned(), relay));
            let outcome = self.next();
            Box::pin(async move { outcome })
        }
    }

    pub fn state() -> (AppState, Arc<FakeMollySocket>, Arc<FakePusher>) {
        let db = Db::in_memory();
        let molly = Arc::new(FakeMollySocket {
            status: Mutex::new(RegistrationStatus::Ok),
            calls: Mutex::default(),
            db: db.clone(),
        });
        let pusher = Arc::new(FakePusher(Mutex::default(), Mutex::default()));
        let state = AppState {
            config: Arc::new(Config::parse(crate::config::TEST_CONFIG).unwrap()),
            db,
            pusher: pusher.clone(),
            registrar: molly.clone(),
            call_limiter: Arc::default(),
        };
        (state, molly, pusher)
    }

    pub fn basic_auth(aci: &str, device_id: u32, password: &str) -> String {
        let raw = format!("{aci}.{device_id}:{password}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    fn request(
        method: &str,
        device_id: u32,
        password: &str,
        body: Option<serde_json::Value>,
    ) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri("/v1/registration")
            .header("authorization", basic_auth(ACI, device_id, password))
            .header("x-registration-token", TOKEN)
            .header("content-type", "application/json")
            .body(body.map(|b| Body::from(b.to_string())).unwrap_or_default())
            .unwrap()
    }

    fn put_body() -> serde_json::Value {
        serde_json::json!({ "apns_token": "AB".repeat(32), "apns_environment": "sandbox", "send_test_push": true })
    }

    async fn json(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn parses_basic_auth() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            basic_auth(&ACI.to_uppercase(), 3, "p:w").parse().unwrap(),
        );
        let creds = credentials(&headers).unwrap();
        assert_eq!(
            (creds.aci.as_str(), creds.device_id, creds.password.as_str()),
            (ACI, 3, "p:w")
        );
    }

    #[tokio::test]
    async fn register_read_and_delete() {
        let (state, molly, _) = state();
        let app = router(state.clone());

        let response = app
            .clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        assert_eq!(body["state"], "active");
        assert_eq!(body["ping_received"], true);
        assert_eq!(body["test_push"], "delivered");
        let stored = state.db.by_aci(ACI).unwrap().unwrap();
        assert_eq!(stored.apns_token, "ab".repeat(32));
        assert_ne!(stored.password_hash, "pw", "only a hash is stored");
        assert_eq!(
            molly.calls.lock().unwrap()[0],
            (
                ACI.to_owned(),
                3,
                format!("http://signalplus-push:8031/up/{}", stored.id)
            )
        );

        // Re-registering keeps the endpoint id, so MollySocket sees "running", not new credentials.
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(state.db.by_aci(ACI).unwrap().unwrap().id, stored.id);
        let calls = molly.calls.lock().unwrap().clone();
        assert_eq!(calls[1].2, calls[0].2);

        let response = app
            .clone()
            .oneshot(request("GET", 3, "wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = app
            .clone()
            .oneshot(request("GET", 3, "pw", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(request("DELETE", 3, "pw", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(state.db.by_aci(ACI).unwrap().is_none());
    }

    fn call_request(device_id: u32, password: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/v1/call")
            .header("authorization", basic_auth(ACI, device_id, password))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn call_body(relay: &str) -> serde_json::Value {
        serde_json::json!({ "payload": { "CallMessageRelayPayload": relay } })
    }

    fn put_body_with_voip() -> serde_json::Value {
        serde_json::json!({
            "apns_token": "AB".repeat(32),
            "apns_environment": "development",
            "apns_voip_token": "CD".repeat(32),
        })
    }

    #[tokio::test]
    async fn info_lists_call_wake() {
        let (state, _, _) = state();
        let request = Request::builder()
            .uri("/v1/info")
            .body(Body::empty())
            .unwrap();
        let body = json(router(state).oneshot(request).await.unwrap()).await;
        assert_eq!(body["features"], serde_json::json!(["call_wake"]));
    }

    #[tokio::test]
    async fn registration_stores_and_clears_voip_token() {
        let (state, _, _) = state();
        let app = router(state.clone());
        let response = app
            .clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body_with_voip())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let stored = state.db.by_aci(ACI).unwrap().unwrap();
        assert_eq!(stored.apns_voip_token, Some("cd".repeat(32)));
        assert_eq!(stored.apns_environment, ApnsEnvironment::Sandbox);

        // Registering without it clears it.
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(state.db.by_aci(ACI).unwrap().unwrap().apns_voip_token, None);

        let bad = serde_json::json!({
            "apns_token": "AB".repeat(32), "apns_environment": "sandbox", "apns_voip_token": "xyz"
        });
        let response = app
            .clone()
            .oneshot(request("PUT", 3, "pw", Some(bad)))
            .await
            .unwrap();
        assert_eq!(json(response).await["error"], "invalid_apns_voip_token");
    }

    #[tokio::test]
    async fn unreadable_bodies_answer_in_api_error_format() {
        let (state, _, _) = state();
        let body =
            serde_json::json!({ "apns_token": "AB".repeat(32), "apns_environment": "staging" });
        let response = router(state)
            .oneshot(request("PUT", 3, "pw", Some(body)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json(response).await["error"], "invalid_request");
    }

    #[tokio::test]
    async fn call_sends_voip_push() {
        let (state, _, pusher) = state();
        let app = router(state.clone());
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body_with_voip())))
            .await
            .unwrap();
        let relay = uuid::Uuid::new_v4();
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay.to_string())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(json(response).await["status"], "sent");
        assert_eq!(pusher.1.lock().unwrap()[0], ("cd".repeat(32), relay));
    }

    #[tokio::test]
    async fn call_rejects_wrong_credentials_missing_token_and_bad_payloads() {
        let (state, _, pusher) = state();
        let app = router(state.clone());
        let relay = uuid::Uuid::new_v4().to_string();

        // Not registered / wrong password.
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        let response = app
            .clone()
            .oneshot(call_request(3, "wrong", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // Registered without a VoIP token.
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(json(response).await["error"], "no_voip_token");

        // Payload validation.
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body("not-a-uuid")))
            .await
            .unwrap();
        assert_eq!(json(response).await["error"], "invalid_payload");
        let extra =
            serde_json::json!({ "payload": { "CallMessageRelayPayload": relay, "name": "Anna" } });
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", extra))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json(response).await["error"], "invalid_request");

        assert!(pusher.1.lock().unwrap().is_empty(), "no VoIP push sent");
    }

    #[tokio::test]
    async fn call_clears_token_apns_rejects() {
        let (state, _, pusher) = state();
        let app = router(state.clone());
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body_with_voip())))
            .await
            .unwrap();
        pusher
            .0
            .lock()
            .unwrap()
            .push(PushOutcome::Unregistered("410 Unregistered".into()));
        let relay = uuid::Uuid::new_v4().to_string();
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GONE);
        assert_eq!(state.db.by_aci(ACI).unwrap().unwrap().apns_voip_token, None);

        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body_with_voip())))
            .await
            .unwrap();
        pusher
            .0
            .lock()
            .unwrap()
            .push(PushOutcome::Failed("500 InternalServerError".into()));
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(json(response).await["error"], "apns_error");
    }

    #[tokio::test]
    async fn call_is_rate_limited() {
        let (state, _, pusher) = state();
        let app = router(state.clone());
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body_with_voip())))
            .await
            .unwrap();
        let relay = uuid::Uuid::new_v4().to_string();
        for _ in 0..CALLS_PER_WINDOW {
            let response = app
                .clone()
                .oneshot(call_request(3, "pw", call_body(&relay)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }
        let response = app
            .clone()
            .oneshot(call_request(3, "pw", call_body(&relay)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(pusher.1.lock().unwrap().len(), CALLS_PER_WINDOW);
    }

    #[tokio::test]
    async fn rolls_back_when_mollysocket_refuses() {
        let (state, molly, _) = state();
        let app = router(state.clone());
        *molly.status.lock().unwrap() = RegistrationStatus::Forbidden;
        let response = app
            .clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            json(response).await["error"],
            "mollysocket_connection_disabled"
        );
        assert!(
            state.db.by_aci(ACI).unwrap().is_none(),
            "new endpoint removed again"
        );

        // An existing registration is restored, including its old credentials.
        *molly.status.lock().unwrap() = RegistrationStatus::Ok;
        app.clone()
            .oneshot(request("PUT", 3, "pw", Some(put_body())))
            .await
            .unwrap();
        *molly.status.lock().unwrap() = RegistrationStatus::InternalError;
        let response = app
            .clone()
            .oneshot(request("PUT", 4, "new", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let stored = state.db.by_aci(ACI).unwrap().unwrap();
        assert_eq!(
            (stored.device_id, stored.password_hash),
            (3, hash_password("pw"))
        );
    }

    #[tokio::test]
    async fn rejects_bad_requests() {
        let (state, molly, _) = state();
        let app = router(state);

        let mut no_token = request("PUT", 3, "pw", Some(put_body()));
        no_token.headers_mut().remove("x-registration-token");
        let response = app.clone().oneshot(no_token).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(request("PUT", 1, "pw", Some(put_body())))
            .await
            .unwrap();
        assert_eq!(json(response).await["error"], "primary_device_not_allowed");

        let bad_token = serde_json::json!({ "apns_token": "xyz", "apns_environment": "sandbox" });
        let response = app
            .clone()
            .oneshot(request("PUT", 3, "pw", Some(bad_token)))
            .await
            .unwrap();
        assert_eq!(json(response).await["error"], "invalid_apns_token");

        assert!(
            molly.calls.lock().unwrap().is_empty(),
            "nothing reached MollySocket"
        );
    }
}
