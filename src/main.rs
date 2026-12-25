//! Signal+ push gateway: a UnifiedPush → APNs gateway that lets MollySocket wake Signal+ on iOS.
//!
//! Signal's server only sends APNs pushes to Signal's own app. MollySocket closes that gap for
//! Molly on Android: it holds a websocket to Signal as a keyless linked device and, on every
//! urgent message, posts to a UnifiedPush endpoint. This gateway is that endpoint for iOS: it turns
//! each post into a content-free APNs push, which starts the app's Notification Service Extension
//! to fetch and decrypt the message itself.

mod api;
mod apns;
mod config;
mod db;
mod mollysocket;
mod push;
mod tls;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tracing::info;

use crate::apns::ApnsClient;
use crate::config::Config;
use crate::db::Db;
use crate::mollysocket::MollySocketClient;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Configuration file (TOML).
    #[arg(
        short,
        long,
        env = "SIGNALPLUS_PUSH_CONFIG",
        default_value = "signalplus-push.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the app API and the UnifiedPush endpoints (default).
    Serve,
    /// List registrations.
    List,
    /// Remove a registration. MollySocket disables the connection on its next push.
    Remove { aci: String },
    /// Send a wake-up push to a registration's device.
    TestPush { aci: String },
    /// Exit 0 if the app API answers on /health (for container health checks).
    Health,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "signalplus_push=info".into()),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    tls::install_crypto_provider();

    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async move {
        match cli.command.unwrap_or(Command::Serve) {
            Command::Serve => serve(config).await,
            Command::List => list(&config),
            Command::Remove { aci } => {
                let removed = Db::open(&config.db)?.remove_aci(&aci)?;
                println!("{}", if removed { "removed" } else { "not found" });
                Ok(())
            }
            Command::TestPush { aci } => {
                let endpoint = Db::open(&config.db)?
                    .by_aci(&aci)?
                    .context("no such registration")?;
                let outcome = ApnsClient::new(&config.apns)?.send(&endpoint).await;
                println!("{outcome:?}");
                Ok(())
            }
            Command::Health => health(&config).await,
        }
    })
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let state = api::AppState {
        db: Db::open(&config.db)?,
        pusher: Arc::new(ApnsClient::new(&config.apns)?),
        registrar: Arc::new(MollySocketClient::new(&config.mollysocket.url)?),
        call_limiter: Arc::default(),
        config: Arc::new(config),
    };
    let config = state.config.clone();
    let api_listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    let push_listener = tokio::net::TcpListener::bind(config.push_listen)
        .await
        .with_context(|| format!("binding {}", config.push_listen))?;
    info!(listen = %config.listen, push_listen = %config.push_listen, endpoint_base = config.endpoint_base, "listening");

    let api = axum::serve(api_listener, api::router(state.clone()))
        .with_graceful_shutdown(shutdown_signal());
    let push =
        axum::serve(push_listener, push::router(state)).with_graceful_shutdown(shutdown_signal());
    tokio::try_join!(async { api.await.context("app API") }, async {
        push.await.context("push endpoints")
    })?;
    info!("stopped");
    Ok(())
}

fn list(config: &Config) -> anyhow::Result<()> {
    let time = |t: Option<i64>| t.map_or("never".to_owned(), |t| t.to_string());
    for e in Db::open(&config.db)?.list()? {
        println!(
            "{}  device {}  {:?}  {:?}  voip {}  last push {}  last ping {}",
            e.aci,
            e.device_id,
            e.state,
            e.apns_environment,
            if e.apns_voip_token.is_some() {
                "yes"
            } else {
                "no"
            },
            time(e.last_push_at),
            time(e.last_ping_at)
        );
    }
    Ok(())
}

async fn health(config: &Config) -> anyhow::Result<()> {
    let mut addr = config.listen;
    if addr.ip().is_unspecified() {
        addr.set_ip([127, 0, 0, 1].into());
    }
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/health"))
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    anyhow::ensure!(body == "ok", "unexpected answer {body:?}");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
