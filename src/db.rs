use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApnsEnvironment {
    /// Development-signed builds (Xcode, debug). Also accepts `development`, the value of Apple's
    /// `aps-environment` entitlement.
    #[serde(alias = "development")]
    Sandbox,
    /// TestFlight / App Store / ad-hoc builds.
    Production,
}

impl ApnsEnvironment {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Production => "production",
        }
    }

    fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "sandbox" => Ok(Self::Sandbox),
            "production" => Ok(Self::Production),
            other => bail!("unknown APNs environment {other:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointState {
    /// Pushes from MollySocket go to APNs.
    Active,
    /// APNs reported the device token as no longer valid. Pushes are dropped until the app
    /// registers a new token.
    ApnsUnregistered,
}

impl EndpointState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ApnsUnregistered => "apns_unregistered",
        }
    }

    fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "apns_unregistered" => Ok(Self::ApnsUnregistered),
            other => bail!("unknown endpoint state {other:?}"),
        }
    }
}

/// One account's UnifiedPush endpoint and the APNs token behind it.
#[derive(Clone)]
pub struct Endpoint {
    /// Random, unguessable: the last path segment of the endpoint URL MollySocket posts to.
    pub id: String,
    pub aci: String,
    pub device_id: u32,
    /// SHA-256 of the push device's password, to authenticate the app's later requests.
    /// The password itself is only passed through to MollySocket.
    pub password_hash: String,
    pub apns_token: String,
    /// PushKit (VoIP) token, used only to wake the app for an incoming call (`POST /v1/call`).
    /// Same APNs environment as `apns_token`.
    pub apns_voip_token: Option<String>,
    pub apns_environment: ApnsEnvironment,
    pub state: EndpointState,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_push_at: Option<i64>,
    /// Last test push from MollySocket (sent when it accepts a registration).
    pub last_ping_at: Option<i64>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("id", &short(&self.id))
            .field("aci", &self.aci)
            .field("device_id", &self.device_id)
            .field("apns_token", &short(&self.apns_token))
            .field(
                "apns_voip_token",
                &self.apns_voip_token.as_deref().map(short),
            )
            .field("apns_environment", &self.apns_environment)
            .field("state", &self.state)
            .finish()
    }
}

impl Endpoint {
    /// Short identifier for logs.
    pub fn log_id(&self) -> String {
        format!("{}.{}", short(&self.aci), self.device_id)
    }
}

fn short(s: &str) -> &str {
    &s[..s.len().min(8)]
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn hash_password(password: &str) -> String {
    Sha256::digest(password.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn new_endpoint_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const SCHEMA_VERSION: i64 = 3;

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let existed = path.exists();
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        if !existed {
            restrict_permissions(path)?;
        }
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(conn: Connection) -> anyhow::Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            bail!("database schema {version} is newer than this build ({SCHEMA_VERSION})");
        }
        if version < 2 {
            // Version 1 was the pre-MollySocket design that kept device passwords; drop them.
            conn.execute_batch(
                "DROP TABLE IF EXISTS registrations;
                CREATE TABLE endpoints (
                    id TEXT PRIMARY KEY NOT NULL,
                    aci TEXT NOT NULL UNIQUE,
                    device_id INTEGER NOT NULL,
                    password_hash TEXT NOT NULL,
                    apns_token TEXT NOT NULL,
                    apns_environment TEXT NOT NULL CHECK (apns_environment IN ('sandbox', 'production')),
                    state TEXT NOT NULL CHECK (state IN ('active', 'apns_unregistered')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    last_push_at INTEGER,
                    last_ping_at INTEGER
                );
                PRAGMA user_version = 2;",
            )?;
        }
        if version < 3 {
            conn.execute_batch(
                "ALTER TABLE endpoints ADD COLUMN apns_voip_token TEXT;
                PRAGMA user_version = 3;",
            )?;
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> anyhow::Result<T> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f(&conn)?)
    }

    /// Inserts or replaces the endpoint of `e.aci`, keeping its id.
    pub fn upsert(&self, e: &Endpoint) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO endpoints
                    (id, aci, device_id, password_hash, apns_token, apns_environment, state,
                     created_at, updated_at, last_push_at, last_ping_at, apns_voip_token)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(aci) DO UPDATE SET
                    device_id = excluded.device_id,
                    password_hash = excluded.password_hash,
                    apns_token = excluded.apns_token,
                    apns_environment = excluded.apns_environment,
                    state = excluded.state,
                    updated_at = excluded.updated_at,
                    last_push_at = excluded.last_push_at,
                    last_ping_at = excluded.last_ping_at,
                    apns_voip_token = excluded.apns_voip_token",
                params![
                    e.id,
                    e.aci,
                    e.device_id,
                    e.password_hash,
                    e.apns_token,
                    e.apns_environment.as_str(),
                    e.state.as_str(),
                    e.created_at,
                    e.updated_at,
                    e.last_push_at,
                    e.last_ping_at,
                    e.apns_voip_token,
                ],
            )
            .map(|_| ())
        })
    }

    pub fn by_id(&self, id: &str) -> anyhow::Result<Option<Endpoint>> {
        self.one("SELECT * FROM endpoints WHERE id = ?1", id)
    }

    pub fn by_aci(&self, aci: &str) -> anyhow::Result<Option<Endpoint>> {
        self.one("SELECT * FROM endpoints WHERE aci = ?1", aci)
    }

    fn one(&self, sql: &str, key: &str) -> anyhow::Result<Option<Endpoint>> {
        let row = self.with(|c| c.query_row(sql, [key], raw_row).optional())?;
        row.map(RawRow::into_endpoint).transpose()
    }

    pub fn list(&self) -> anyhow::Result<Vec<Endpoint>> {
        let rows = self.with(|c| {
            let mut stmt = c.prepare("SELECT * FROM endpoints ORDER BY created_at")?;
            stmt.query_map([], raw_row)?
                .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        rows.into_iter().map(RawRow::into_endpoint).collect()
    }

    pub fn set_state(&self, id: &str, state: EndpointState) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE endpoints SET state = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, state.as_str(), now()],
            )
            .map(|_| ())
        })
    }

    /// Forgets the VoIP token, e.g. after APNs reported it as invalid.
    pub fn clear_voip_token(&self, id: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE endpoints SET apns_voip_token = NULL, updated_at = ?2 WHERE id = ?1",
                params![id, now()],
            )
            .map(|_| ())
        })
    }

    pub fn record_push(&self, id: &str) -> anyhow::Result<()> {
        self.touch(id, "last_push_at")
    }

    pub fn record_ping(&self, id: &str) -> anyhow::Result<()> {
        self.touch(id, "last_ping_at")
    }

    fn touch(&self, id: &str, column: &'static str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                &format!("UPDATE endpoints SET {column} = ?2 WHERE id = ?1"),
                params![id, now()],
            )
            .map(|_| ())
        })
    }

    pub fn remove_aci(&self, aci: &str) -> anyhow::Result<bool> {
        self.with(|c| {
            c.execute("DELETE FROM endpoints WHERE aci = ?1", [aci])
                .map(|n| n > 0)
        })
    }
}

struct RawRow {
    id: String,
    aci: String,
    device_id: u32,
    password_hash: String,
    apns_token: String,
    apns_voip_token: Option<String>,
    apns_environment: String,
    state: String,
    created_at: i64,
    updated_at: i64,
    last_push_at: Option<i64>,
    last_ping_at: Option<i64>,
}

fn raw_row(row: &Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        id: row.get("id")?,
        aci: row.get("aci")?,
        device_id: row.get("device_id")?,
        password_hash: row.get("password_hash")?,
        apns_token: row.get("apns_token")?,
        apns_voip_token: row.get("apns_voip_token")?,
        apns_environment: row.get("apns_environment")?,
        state: row.get("state")?,
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
        last_push_at: row.get("last_push_at")?,
        last_ping_at: row.get("last_ping_at")?,
    })
}

impl RawRow {
    fn into_endpoint(self) -> anyhow::Result<Endpoint> {
        Ok(Endpoint {
            apns_environment: ApnsEnvironment::parse(&self.apns_environment)?,
            state: EndpointState::parse(&self.state)?,
            id: self.id,
            aci: self.aci,
            device_id: self.device_id,
            password_hash: self.password_hash,
            apns_token: self.apns_token,
            apns_voip_token: self.apns_voip_token,
            created_at: self.created_at,
            updated_at: self.updated_at,
            last_push_at: self.last_push_at,
            last_ping_at: self.last_ping_at,
        })
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting permissions of {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) fn sample(aci: &str) -> Endpoint {
    Endpoint {
        id: new_endpoint_id(),
        aci: aci.to_owned(),
        device_id: 3,
        password_hash: hash_password("secret"),
        apns_token: "ab".repeat(32),
        apns_voip_token: None,
        apns_environment: ApnsEnvironment::Sandbox,
        state: EndpointState::Active,
        created_at: now(),
        updated_at: now(),
        last_push_at: None,
        last_ping_at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apns_environment_accepts_apples_development_name() {
        let parse = |v: &str| serde_json::from_value::<ApnsEnvironment>(serde_json::json!(v)).ok();
        assert_eq!(parse("sandbox"), Some(ApnsEnvironment::Sandbox));
        assert_eq!(parse("development"), Some(ApnsEnvironment::Sandbox));
        assert_eq!(parse("production"), Some(ApnsEnvironment::Production));
        assert_eq!(parse("staging"), None);
    }

    #[test]
    fn upsert_lookup_update_remove() {
        let db = Db::in_memory();
        let mut e = sample("aci-1");
        db.upsert(&e).unwrap();
        assert_eq!(db.by_id(&e.id).unwrap().unwrap().aci, "aci-1");

        e.device_id = 4;
        db.upsert(&e).unwrap();
        assert_eq!(db.list().unwrap().len(), 1);
        assert_eq!(db.by_aci("aci-1").unwrap().unwrap().device_id, 4);

        db.set_state(&e.id, EndpointState::ApnsUnregistered)
            .unwrap();
        db.record_push(&e.id).unwrap();
        db.record_ping(&e.id).unwrap();
        let stored = db.by_aci("aci-1").unwrap().unwrap();
        assert_eq!(stored.state, EndpointState::ApnsUnregistered);
        assert!(stored.last_push_at.is_some() && stored.last_ping_at.is_some());

        assert!(db.remove_aci("aci-1").unwrap());
        assert!(db.by_id(&e.id).unwrap().is_none());
    }

    #[test]
    fn stores_and_clears_voip_token() {
        let db = Db::in_memory();
        let mut e = sample("aci-1");
        e.apns_voip_token = Some("cd".repeat(32));
        db.upsert(&e).unwrap();
        assert_eq!(
            db.by_id(&e.id).unwrap().unwrap().apns_voip_token,
            Some("cd".repeat(32))
        );
        db.clear_voip_token(&e.id).unwrap();
        assert_eq!(db.by_id(&e.id).unwrap().unwrap().apns_voip_token, None);
    }

    #[test]
    fn migrates_schema_2_databases() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            // A database as 0.2.x left it: schema 2, without the VoIP column.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE endpoints (
                    id TEXT PRIMARY KEY NOT NULL, aci TEXT NOT NULL UNIQUE,
                    device_id INTEGER NOT NULL, password_hash TEXT NOT NULL,
                    apns_token TEXT NOT NULL, apns_environment TEXT NOT NULL,
                    state TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                    last_push_at INTEGER, last_ping_at INTEGER);
                INSERT INTO endpoints VALUES
                    ('id1', 'aci-1', 3, 'hash', 'abab', 'sandbox', 'active', 1, 1, NULL, NULL);
                PRAGMA user_version = 2;",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let stored = db.by_id("id1").unwrap().unwrap();
        assert_eq!(stored.apns_token, "abab");
        assert_eq!(stored.apns_voip_token, None);
    }

    #[test]
    fn ids_are_random_and_hashes_stable() {
        assert_ne!(new_endpoint_id(), new_endpoint_id());
        assert_eq!(new_endpoint_id().len(), 32);
        assert_eq!(hash_password("a"), hash_password("a"));
        assert_ne!(hash_password("a"), hash_password("b"));
    }

    #[test]
    fn database_file_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        Db::open(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
