//! HTTP API the app uses to register its push device and APNs token.
//!
//! One call does everything: the gateway assigns the account a UnifiedPush endpoint, stores the
//! APNs token behind it and registers the push device's credentials plus that endpoint with
//! MollySocket. MollySocket itself is never exposed to the internet.
//!
//! Requests authenticate with the push device's credentials as HTTP Basic auth
//! (`<aci>.<deviceId>:<password>`, the form Signal's server uses). `PUT` also needs the shared
//! `X-Registration-Token`, because MollySocket accepts any credentials without checking them.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{info, warn};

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

async fn info() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "service": "signalplus-push", "version": env!("CARGO_PKG_VERSION") }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationRequest {
    /// Hex-encoded APNs device token.
    apns_token: String,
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
    Json(body): Json<RegistrationRequest>,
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

    pub struct FakePusher(pub Mutex<Vec<PushOutcome>>);

    impl Pusher for FakePusher {
        fn push<'a>(&'a self, _: &'a Endpoint) -> BoxFuture<'a, PushOutcome> {
            let outcome = self
                .0
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(PushOutcome::Delivered);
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
        let pusher = Arc::new(FakePusher(Mutex::default()));
        let state = AppState {
            config: Arc::new(Config::parse(crate::config::TEST_CONFIG).unwrap()),
            db,
            pusher: pusher.clone(),
            registrar: molly.clone(),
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
