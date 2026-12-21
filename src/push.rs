//! The UnifiedPush endpoints MollySocket posts to: `POST /up/<id>`.
//!
//! MollySocket sends plain JSON (despite its `Content-Encoding: aes128gcm` header):
//! `{"urgent":true}` for a new message, `{"test":true}` when it accepts a registration, and
//! `{"code":4409}` when Signal reports the push device connected elsewhere. It treats 403, 404
//! and 410 as "endpoint gone" and then disables the connection for good; it ignores every other
//! status. So only an unknown endpoint gets 404; a dead APNs token is answered with 202 and the
//! connection stays alive, so the app can recover by registering a new token.
//!
//! This listener must only be reachable by MollySocket: anyone who can reach it and knows an
//! endpoint id can trigger (content-free) pushes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use tracing::{debug, info, warn};

use crate::api::AppState;
use crate::apns::PushOutcome;
use crate::db::EndpointState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/up/{id}", post(receive))
        .with_state(state)
}

enum PostKind {
    Test,
    DeliveryCheck,
    NewMessage,
}

fn classify(body: &[u8]) -> PostKind {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    if value.get("test").is_some() {
        PostKind::Test
    } else if value.get("code").is_some() {
        PostKind::DeliveryCheck
    } else {
        // `{"urgent":true}`, or anything else: waking the app once too often is harmless.
        PostKind::NewMessage
    }
}

async fn receive(State(state): State<AppState>, Path(id): Path<String>, body: Bytes) -> StatusCode {
    let endpoint = match state.db.by_id(&id) {
        Ok(Some(endpoint)) => endpoint,
        Ok(None) => return StatusCode::NOT_FOUND,
        Err(e) => {
            warn!("database error: {e:#}");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    };
    let result = match classify(&body) {
        PostKind::Test => {
            debug!(id = endpoint.log_id(), "test push from MollySocket");
            state.db.record_ping(&endpoint.id).map(|_| StatusCode::OK)
        }
        PostKind::DeliveryCheck => {
            info!(
                id = endpoint.log_id(),
                "MollySocket: push device connected elsewhere (4409)"
            );
            Ok(StatusCode::OK)
        }
        PostKind::NewMessage if endpoint.state == EndpointState::ApnsUnregistered => {
            debug!(id = endpoint.log_id(), "dropped: APNs token unregistered");
            Ok(StatusCode::ACCEPTED)
        }
        PostKind::NewMessage => match state.pusher.push(&endpoint).await {
            PushOutcome::Delivered => {
                debug!(id = endpoint.log_id(), "pushed");
                state.db.record_push(&endpoint.id).map(|_| StatusCode::OK)
            }
            PushOutcome::Unregistered(reason) => {
                warn!(
                    id = endpoint.log_id(),
                    reason, "APNs token no longer valid; waiting for the app to register a new one"
                );
                state
                    .db
                    .set_state(&endpoint.id, EndpointState::ApnsUnregistered)
                    .map(|_| StatusCode::ACCEPTED)
            }
            PushOutcome::Failed(reason) => {
                warn!(id = endpoint.log_id(), reason, "APNs push failed");
                Ok(StatusCode::BAD_GATEWAY)
            }
        },
    };
    result.unwrap_or_else(|e| {
        warn!("database error: {e:#}");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::state;
    use crate::db::sample;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn post(id: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(format!("/up/{id}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn handles_mollysocket_messages() {
        let (state, _, pusher) = state();
        let endpoint = sample("aci");
        state.db.upsert(&endpoint).unwrap();
        let app = router(state.clone());

        assert_eq!(
            app.clone()
                .oneshot(post("unknown", r#"{"urgent":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"test":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let stored = state.db.by_id(&endpoint.id).unwrap().unwrap();
        assert!(
            stored.last_ping_at.is_some() && stored.last_push_at.is_none(),
            "a test is not pushed"
        );

        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"code":4409}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(
            state
                .db
                .by_id(&endpoint.id)
                .unwrap()
                .unwrap()
                .last_push_at
                .is_none()
        );

        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"urgent":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(
            state
                .db
                .by_id(&endpoint.id)
                .unwrap()
                .unwrap()
                .last_push_at
                .is_some()
        );

        // Transient APNs failure: not 403/404/410, so MollySocket keeps the connection.
        pusher
            .0
            .lock()
            .unwrap()
            .push(PushOutcome::Failed("503".into()));
        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"urgent":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_GATEWAY
        );

        // Dead token: marked, later pushes dropped without calling APNs, still no 404.
        pusher
            .0
            .lock()
            .unwrap()
            .push(PushOutcome::Unregistered("410".into()));
        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"urgent":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            state.db.by_id(&endpoint.id).unwrap().unwrap().state,
            EndpointState::ApnsUnregistered
        );
        pusher
            .0
            .lock()
            .unwrap()
            .push(PushOutcome::Failed("must not be called".into()));
        assert_eq!(
            app.clone()
                .oneshot(post(&endpoint.id, r#"{"urgent":true}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::ACCEPTED
        );
    }
}
