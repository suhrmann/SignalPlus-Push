//! Apple Push Notification service client (token-based authentication, HTTP/2).

use std::time::{Duration, Instant};

use anyhow::Context;
use futures_util::future::BoxFuture;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::config::ApnsConfig;
use crate::db::{ApnsEnvironment, Endpoint};

/// What happened to one push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    Delivered,
    /// The device token is no longer valid for this topic: stop pushing to it.
    Unregistered(String),
    /// Anything else (network, throttling, configuration). Worth a log line, not a state change.
    Failed(String),
}

/// Sends pushes. A trait so the handlers can be tested without APNs.
pub trait Pusher: Send + Sync + 'static {
    /// The content-free wake-up for new messages, to `apns_token`.
    fn push<'a>(&'a self, endpoint: &'a Endpoint) -> BoxFuture<'a, PushOutcome>;
    /// A VoIP push to `voip_token` that makes the app show an incoming call. `relay` is the
    /// random id under which the notification extension stored the call offer.
    fn call<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        voip_token: &'a str,
        relay: uuid::Uuid,
    ) -> BoxFuture<'a, PushOutcome>;
}

/// One APNs request: everything that differs between the message wake-up and the call wake-up.
#[derive(Debug, Clone, PartialEq)]
pub struct PushRequest {
    pub push_type: &'static str,
    pub topic: String,
    /// Unix time after which APNs stops trying; 0 = deliver now or never.
    pub expiration: i64,
    pub collapse_id: Option<&'static str>,
    pub payload: serde_json::Value,
}

impl PushRequest {
    /// Undelivered wake-ups for the same device collapse into one: each of them makes the
    /// extension fetch everything that is queued anyway.
    pub fn new_messages(topic: &str, now: i64) -> Self {
        Self {
            push_type: "alert",
            topic: topic.to_owned(),
            expiration: now + 24 * 60 * 60,
            collapse_id: Some("signal-new-messages"),
            payload: wake_up_payload(),
        }
    }

    /// The payload the app's PushKit handler expects, the same one Signal hands to
    /// `CXProvider.reportNewIncomingVoIPPushPayload`. A call is only worth delivering right now,
    /// and every call needs its own push, so no expiration and no collapsing.
    pub fn incoming_call(topic: &str, relay: uuid::Uuid) -> Self {
        Self {
            push_type: "voip",
            topic: format!("{topic}.voip"),
            expiration: 0,
            collapse_id: None,
            payload: serde_json::json!({ "CallMessageRelayPayload": relay.hyphenated().to_string() }),
        }
    }
}

/// The payload Signal's own server sends: no content, just enough for iOS to start the
/// Notification Service Extension (`mutable-content`), which then fetches and decrypts the
/// messages over its own connection. If the extension cannot run, iOS shows the localized
/// fallback text "You may have new messages" (`APN_Message` in Localizable.strings).
pub fn wake_up_payload() -> serde_json::Value {
    serde_json::json!({
        "aps": {
            "alert": { "loc-key": "APN_Message" },
            "mutable-content": 1,
            "sound": "default"
        }
    })
}

/// Apple allows reusing a provider token for up to an hour; refresh well before that.
const TOKEN_LIFETIME: Duration = Duration::from_secs(45 * 60);

pub struct ApnsClient {
    http: reqwest::Client,
    key: EncodingKey,
    key_id: String,
    team_id: String,
    topic: String,
    token: Mutex<Option<(String, Instant)>>,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    iat: i64,
}

#[derive(Deserialize)]
struct ApnsError {
    reason: String,
}

impl ApnsClient {
    pub fn new(config: &ApnsConfig) -> anyhow::Result<Self> {
        let pem = std::fs::read(&config.key_file)
            .with_context(|| format!("reading APNs key {}", config.key_file.display()))?;
        let key = EncodingKey::from_ec_pem(&pem).context("parsing APNs .p8 key")?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(crate::tls::client_config(&[b"h2"])?)
            .http2_prior_knowledge()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .context("building APNs HTTP client")?;
        Ok(Self {
            http,
            key,
            key_id: config.key_id.clone(),
            team_id: config.team_id.clone(),
            topic: config.topic.clone(),
            token: Mutex::new(None),
        })
    }

    async fn provider_token(&self, force_refresh: bool) -> anyhow::Result<String> {
        let mut cached = self.token.lock().await;
        if !force_refresh
            && let Some((token, issued)) = cached.as_ref()
            && issued.elapsed() < TOKEN_LIFETIME
        {
            return Ok(token.clone());
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let claims = Claims {
            iss: &self.team_id,
            iat: crate::db::now(),
        };
        let token =
            jsonwebtoken::encode(&header, &claims, &self.key).context("signing APNs token")?;
        *cached = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    fn url(environment: ApnsEnvironment, device_token: &str) -> String {
        let host = match environment {
            ApnsEnvironment::Production => "api.push.apple.com",
            ApnsEnvironment::Sandbox => "api.sandbox.push.apple.com",
        };
        format!("https://{host}/3/device/{device_token}")
    }

    async fn send_once(
        &self,
        environment: ApnsEnvironment,
        device_token: &str,
        request: &PushRequest,
        force_refresh: bool,
    ) -> anyhow::Result<(reqwest::StatusCode, Option<String>)> {
        let token = self.provider_token(force_refresh).await?;
        let mut builder = self
            .http
            .post(Self::url(environment, device_token))
            .bearer_auth(token)
            .header("apns-topic", &request.topic)
            .header("apns-push-type", request.push_type)
            .header("apns-priority", "10")
            .header("apns-expiration", request.expiration.to_string());
        if let Some(collapse_id) = request.collapse_id {
            builder = builder.header("apns-collapse-id", collapse_id);
        }
        let response = builder
            .json(&request.payload)
            .send()
            .await
            .context("sending APNs request")?;
        let status = response.status();
        let reason = if status.is_success() {
            None
        } else {
            response.json::<ApnsError>().await.ok().map(|e| e.reason)
        };
        Ok((status, reason))
    }

    /// The wake-up for new messages.
    pub async fn send(&self, endpoint: &Endpoint) -> PushOutcome {
        let request = PushRequest::new_messages(&self.topic, crate::db::now());
        self.deliver(endpoint.apns_environment, &endpoint.apns_token, &request)
            .await
    }

    async fn deliver(
        &self,
        environment: ApnsEnvironment,
        device_token: &str,
        request: &PushRequest,
    ) -> PushOutcome {
        let mut force_refresh = false;
        for _ in 0..2 {
            let (status, reason) = match self
                .send_once(environment, device_token, request, force_refresh)
                .await
            {
                Ok(result) => result,
                Err(e) => return PushOutcome::Failed(format!("{e:#}")),
            };
            let reason = reason.unwrap_or_default();
            match (status.as_u16(), reason.as_str()) {
                (200, _) => return PushOutcome::Delivered,
                (410, _) | (400, "BadDeviceToken") | (400, "DeviceTokenNotForTopic") => {
                    return PushOutcome::Unregistered(format!("{status} {reason}"));
                }
                (403, "ExpiredProviderToken") if !force_refresh => force_refresh = true,
                _ => return PushOutcome::Failed(format!("{status} {reason}")),
            }
        }
        PushOutcome::Failed("APNs rejected a freshly signed provider token".into())
    }
}

impl Pusher for ApnsClient {
    fn push<'a>(&'a self, endpoint: &'a Endpoint) -> BoxFuture<'a, PushOutcome> {
        Box::pin(self.send(endpoint))
    }

    fn call<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        voip_token: &'a str,
        relay: uuid::Uuid,
    ) -> BoxFuture<'a, PushOutcome> {
        Box::pin(async move {
            let request = PushRequest::incoming_call(&self.topic, relay);
            self.deliver(endpoint.apns_environment, voip_token, &request)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_wakes_the_notification_service_extension() {
        let payload = wake_up_payload();
        assert_eq!(payload["aps"]["mutable-content"], 1);
        assert_eq!(payload["aps"]["alert"]["loc-key"], "APN_Message");
    }

    #[test]
    fn message_wake_up_request() {
        let request = PushRequest::new_messages("org.example.app", 1000);
        assert_eq!(request.push_type, "alert");
        assert_eq!(request.topic, "org.example.app");
        assert_eq!(request.expiration, 1000 + 24 * 60 * 60);
        assert_eq!(request.collapse_id, Some("signal-new-messages"));
        assert_eq!(request.payload, wake_up_payload());
    }

    #[test]
    fn call_wake_up_request() {
        let relay = uuid::Uuid::new_v4();
        let request = PushRequest::incoming_call("org.example.app", relay);
        assert_eq!(request.push_type, "voip");
        assert_eq!(request.topic, "org.example.app.voip");
        assert_eq!(request.expiration, 0, "deliver now or never");
        assert_eq!(request.collapse_id, None, "every call gets its own push");
        assert_eq!(
            request.payload,
            serde_json::json!({ "CallMessageRelayPayload": relay.hyphenated().to_string() }),
            "top-level payload, no aps key"
        );
    }

    #[test]
    fn urls() {
        assert_eq!(
            ApnsClient::url(ApnsEnvironment::Sandbox, "abc"),
            "https://api.sandbox.push.apple.com/3/device/abc"
        );
        assert_eq!(
            ApnsClient::url(ApnsEnvironment::Production, "abc"),
            "https://api.push.apple.com/3/device/abc"
        );
    }

    #[tokio::test]
    async fn signs_provider_token_with_p8_key() {
        crate::tls::install_crypto_provider();
        // A throwaway P-256 key in PKCS#8 PEM, the format of Apple's .p8 files.
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("AuthKey_TEST.p8");
        std::fs::write(&key_file, TEST_P8).unwrap();
        let client = ApnsClient::new(&ApnsConfig {
            key_file,
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "org.example.app".into(),
        })
        .unwrap();
        let token = client.provider_token(false).await.unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEYID12345"));
        assert_eq!(
            client.provider_token(false).await.unwrap(),
            token,
            "token is cached"
        );
    }

    // Throwaway P-256 key generated for these tests; not a real APNs key.
    const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwczqFa7PpuiGwyqM
1GP0JPRNlKmbeQ1hf+w8XTfZvfqhRANCAATLh3f2Q7hiwsJBBcRJlIR9O3zbVGNy
CU1/v26JjNJaIZI2YuHvkW6/7Mw0reYk0QCXhjZsCMm9FapWoTv5FKr/
-----END PRIVATE KEY-----
";
}
