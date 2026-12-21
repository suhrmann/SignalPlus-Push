use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// App API (`/v1/registration`). Put a TLS-terminating reverse proxy in front of it.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// UnifiedPush endpoints MollySocket posts to (`/up/<id>`). Must not be reachable from the
    /// internet: keep it on a network shared only with MollySocket.
    #[serde(default = "default_push_listen")]
    pub push_listen: SocketAddr,
    /// Base URL under which MollySocket reaches `push_listen`. Its origin must be listed in
    /// MollySocket's `allowed_endpoints`.
    #[serde(default = "default_endpoint_base")]
    pub endpoint_base: String,
    /// SQLite database: endpoint IDs, APNs tokens, password hashes.
    #[serde(default = "default_db")]
    pub db: PathBuf,
    #[serde(default)]
    pub mollysocket: MollySocketConfig,
    pub apns: ApnsConfig,
    pub registration: RegistrationConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MollySocketConfig {
    /// MollySocket's web server, which takes registrations at `POST /`.
    pub url: String,
}

impl Default for MollySocketConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8020".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApnsConfig {
    /// The `.p8` APNs auth key from the Apple developer account.
    pub key_file: PathBuf,
    pub key_id: String,
    pub team_id: String,
    /// The app's bundle identifier.
    pub topic: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationConfig {
    /// Shared secret the app sends as `X-Registration-Token`. MollySocket does not check
    /// credentials when it accepts a connection, so this is what keeps strangers out.
    pub token: String,
    /// ACIs that may register, or `"*"` for any account.
    #[serde(default = "any_account")]
    pub allowed_accounts: Vec<String>,
}

impl RegistrationConfig {
    pub fn allows(&self, aci: &str) -> bool {
        self.allowed_accounts
            .iter()
            .any(|a| a == "*" || a.eq_ignore_ascii_case(aci))
    }
}

fn any_account() -> Vec<String> {
    vec!["*".to_owned()]
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8030".parse().unwrap()
}

fn default_push_listen() -> SocketAddr {
    "127.0.0.1:8031".parse().unwrap()
}

fn default_endpoint_base() -> String {
    "http://127.0.0.1:8031".to_owned()
}

fn default_db() -> PathBuf {
    "signalplus-push.sqlite".into()
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in config {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut config: Config = toml::from_str(text)?;
        config.endpoint_base = config.endpoint_base.trim_end_matches('/').to_owned();
        config.mollysocket.url = config.mollysocket.url.trim_end_matches('/').to_owned();
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.apns.key_id.trim().is_empty() || self.apns.team_id.trim().is_empty() {
            bail!("apns.key_id and apns.team_id must be set");
        }
        if self.apns.topic.trim().is_empty() {
            bail!("apns.topic (the app's bundle identifier) must be set");
        }
        if self.registration.token.len() < 16 {
            bail!(
                "registration.token must be at least 16 characters (e.g. `openssl rand -hex 32`)"
            );
        }
        for (name, url) in [
            ("endpoint_base", &self.endpoint_base),
            ("mollysocket.url", &self.mollysocket.url),
        ] {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                bail!("{name} must be an http:// or https:// URL");
            }
        }
        Ok(())
    }

    /// The UnifiedPush endpoint MollySocket gets for one registration.
    pub fn endpoint_url(&self, id: &str) -> String {
        format!("{}/up/{id}", self.endpoint_base)
    }
}

#[cfg(test)]
pub(crate) const TEST_CONFIG: &str = r#"
    endpoint_base = "http://signalplus-push:8031/"
    [apns]
    key_file = "AuthKey.p8"
    key_id = "KEY"
    team_id = "TEAM"
    topic = "org.example.signal"
    [registration]
    token = "0123456789abcdef"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let config = Config::parse(TEST_CONFIG).unwrap();
        assert_eq!(
            config.endpoint_url("abc"),
            "http://signalplus-push:8031/up/abc"
        );
        assert_eq!(config.mollysocket.url, "http://127.0.0.1:8020");
        assert!(config.registration.allows("anything"));
    }

    #[test]
    fn rejects_short_token() {
        let text = TEST_CONFIG.replace("0123456789abcdef", "short");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn allowed_accounts() {
        let reg = RegistrationConfig {
            token: String::new(),
            allowed_accounts: vec!["ABC".into()],
        };
        assert!(reg.allows("abc"));
        assert!(!reg.allows("def"));
    }
}
