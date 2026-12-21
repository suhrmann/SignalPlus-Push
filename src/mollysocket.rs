//! Client for MollySocket's registration API (`POST /`).

use std::time::Duration;

use anyhow::Context;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

/// What MollySocket answered (`{"mollysocket":{"status":"…"}}`), see its `RegistrationStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationStatus {
    /// New, endpoint updated, credentials replaced, or already running.
    Ok,
    /// The ACI is not in MollySocket's `allowed_uuids`.
    InvalidUuid,
    /// The endpoint is not allowed by MollySocket's `allowed_endpoints`.
    InvalidEndpoint,
    /// MollySocket disabled this connection earlier: Signal refused the credentials, or the
    /// endpoint answered 403/404/410. Only new credentials (a new linked device) revive it.
    Forbidden,
    /// MollySocket's catch-all, also for new credentials while the old ones still work.
    InternalError,
    Other(String),
}

impl RegistrationStatus {
    fn parse(s: &str) -> Self {
        match s {
            "ok" => Self::Ok,
            "invalid_uuid" => Self::InvalidUuid,
            "invalid_endpoint" => Self::InvalidEndpoint,
            "forbidden" => Self::Forbidden,
            "internal_error" => Self::InternalError,
            other => Self::Other(other.to_owned()),
        }
    }
}

pub struct Connection<'a> {
    pub aci: &'a str,
    pub device_id: u32,
    pub password: &'a str,
    pub endpoint: &'a str,
}

/// Registers connections with MollySocket. A trait so the API can be tested without it.
pub trait Registrar: Send + Sync + 'static {
    fn register<'a>(
        &'a self,
        connection: Connection<'a>,
    ) -> BoxFuture<'a, anyhow::Result<RegistrationStatus>>;
}

pub struct MollySocketClient {
    http: reqwest::Client,
    url: String,
}

#[derive(Serialize)]
struct Request<'a> {
    uuid: &'a str,
    device_id: u32,
    password: &'a str,
    endpoint: &'a str,
    /// Ask for a test push even when nothing changed, so the app learns that the whole chain works.
    ping: bool,
}

#[derive(Deserialize)]
struct Response {
    mollysocket: ResponseBody,
}

#[derive(Deserialize)]
struct ResponseBody {
    status: Option<String>,
}

impl MollySocketClient {
    pub fn new(url: &str) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(crate::tls::client_config(&[b"h2", b"http/1.1"])?)
            .connect_timeout(Duration::from_secs(10))
            // MollySocket sends its test push before it answers, and that push goes through APNs.
            .timeout(Duration::from_secs(60))
            .build()
            .context("building MollySocket HTTP client")?;
        Ok(Self {
            http,
            url: format!("{url}/"),
        })
    }

    async fn post(&self, c: Connection<'_>) -> anyhow::Result<RegistrationStatus> {
        let body = Request {
            uuid: c.aci,
            device_id: c.device_id,
            password: c.password,
            endpoint: c.endpoint,
            ping: true,
        };
        let response = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .context("calling MollySocket")?;
        let status = response.status();
        if !status.is_success() {
            anyhow::bail!("MollySocket answered HTTP {status}");
        }
        let response: Response = response
            .json()
            .await
            .context("reading MollySocket's answer")?;
        let status = response
            .mollysocket
            .status
            .context("MollySocket's answer has no status")?;
        Ok(RegistrationStatus::parse(&status))
    }
}

impl Registrar for MollySocketClient {
    fn register<'a>(
        &'a self,
        connection: Connection<'a>,
    ) -> BoxFuture<'a, anyhow::Result<RegistrationStatus>> {
        Box::pin(self.post(connection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};

    #[tokio::test]
    async fn posts_registration_and_parses_status() {
        crate::tls::install_crypto_provider();
        let app = Router::new().route(
            "/",
            post(|Json(body): Json<serde_json::Value>| async move {
                assert_eq!(body["uuid"], "aci");
                assert_eq!(body["device_id"], 3);
                assert_eq!(body["password"], "pw");
                assert_eq!(body["endpoint"], "http://gw/up/x");
                assert_eq!(body["ping"], true);
                Json(serde_json::json!({ "mollysocket": { "status": "forbidden", "version": "1.7.1" } }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = MollySocketClient::new(&format!("http://{addr}")).unwrap();
        let status = client
            .register(Connection {
                aci: "aci",
                device_id: 3,
                password: "pw",
                endpoint: "http://gw/up/x",
            })
            .await
            .unwrap();
        assert_eq!(status, RegistrationStatus::Forbidden);
    }
}
