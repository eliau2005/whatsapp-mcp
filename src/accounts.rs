//! Multiple WhatsApp accounts with strictly isolated storage.
//!
//! The registry lives in the server database (`<data_dir>/server.db`), next
//! to OAuth state, admin sessions and the per-connection account grants.
//! Every account has its own directory `<data_dir>/accounts/<id>/` with its
//! own SQLCipher message database, WhatsApp session database, media and
//! staging folders, each encrypted with keys derived for that account only
//! ([`Keys::account`]). Nothing in one account's storage can be read with
//! another account's keys.
//!
//! A data directory of the single-account layout (`messages.db`,
//! `session.db`, `media/` at its root) is migrated on startup into
//! `accounts/main/` as the account "main", keeping its original keys; its
//! OAuth clients move to `server.db` and keep access to it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::app::{Account, AdminCredentials, App};
use crate::config::Config;
use crate::crypto::{KeyScheme, Keys};
use crate::db::{self, Db};
use crate::media::MediaStore;
use crate::policy::Policy;
use crate::wa::Wa;
use crate::webhook::Webhook;

pub const MESSAGES_DB: &str = "messages.db";
pub const SESSION_DB: &str = "session.db";
pub const SERVER_DB: &str = "server.db";
/// Id (and label) of the account created for a fresh install or migrated
/// from the single-account layout.
pub const MAIN: &str = "main";

#[derive(Debug, Clone, Serialize)]
pub struct AccountRow {
    pub id: String,
    pub label: String,
    pub phone: Option<String>,
    #[serde(skip)]
    pub key_scheme: KeyScheme,
    pub created_at: i64,
    pub linked_at: Option<i64>,
}

pub fn account_dir(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join("accounts").join(id)
}

pub fn new_account_id() -> String {
    let b: [u8; 4] = rand::random();
    format!("a{}", hex::encode(b))
}

/// Account ids appear in paths and URLs: lowercase ASCII letters, digits, `-`, `_`.
pub fn valid_account_id(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Labels identify accounts to people and to Claude ("work", "אישי", ...).
pub fn validate_label(label: &str) -> Result<String> {
    let l = label.trim();
    if l.is_empty() || l.chars().count() > 40 {
        bail!("account name must be 1-40 characters");
    }
    if l.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\' | '&')) {
        bail!("account name contains characters that are not allowed");
    }
    Ok(l.to_string())
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRow> {
    Ok(AccountRow {
        id: r.get(0)?,
        label: r.get(1)?,
        phone: r.get(2)?,
        key_scheme: KeyScheme::from_i64(r.get(3)?),
        created_at: r.get(4)?,
        linked_at: r.get(5)?,
    })
}

const COLS: &str = "id, label, phone, key_scheme, created_at, linked_at";

pub fn list(conn: &Connection) -> Result<Vec<AccountRow>> {
    let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM accounts ORDER BY created_at, label"))?;
    let rows = stmt.query_map([], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn get(conn: &Connection, id: &str) -> Result<Option<AccountRow>> {
    Ok(conn
        .query_row(&format!("SELECT {COLS} FROM accounts WHERE id = ?1"), params![id], row)
        .optional()?)
}

pub fn insert(conn: &Connection, a: &AccountRow) -> Result<()> {
    if !valid_account_id(&a.id) {
        bail!("invalid account id");
    }
    conn.execute(
        "INSERT INTO accounts (id, label, phone, key_scheme, created_at, linked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![a.id, a.label, a.phone, a.key_scheme as i64, a.created_at, a.linked_at],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            anyhow::anyhow!("an account named '{}' already exists", a.label)
        }
        e => e.into(),
    })?;
    Ok(())
}

/// Register a new account with per-account keys.
pub fn create(conn: &Connection, label: &str) -> Result<AccountRow> {
    let label = validate_label(label)?;
    let taken = list(conn)?;
    if taken.iter().any(|a| a.label.to_lowercase() == label.to_lowercase()) {
        bail!("an account named '{label}' already exists");
    }
    let id = if taken.is_empty() && label == MAIN { MAIN.to_string() } else { new_account_id() };
    let a = AccountRow {
        id,
        label,
        phone: None,
        key_scheme: KeyScheme::PerAccount,
        created_at: db::now(),
        linked_at: None,
    };
    insert(conn, &a)?;
    Ok(a)
}

pub fn rename(conn: &Connection, id: &str, label: &str) -> Result<String> {
    let label = validate_label(label)?;
    let clash = list(conn)?
        .iter()
        .any(|a| a.id != id && a.label.to_lowercase() == label.to_lowercase());
    if clash {
        bail!("an account named '{label}' already exists");
    }
    let n = conn.execute("UPDATE accounts SET label = ?2 WHERE id = ?1", params![id, label])?;
    if n == 0 {
        bail!("unknown account");
    }
    Ok(label)
}

/// Keep the registry's phone number in step with the linked device.
pub fn set_phone(conn: &Connection, id: &str, phone: Option<&str>) -> Result<()> {
    conn.execute(
        "UPDATE accounts SET phone = ?2,
            linked_at = CASE WHEN ?2 IS NULL THEN NULL ELSE COALESCE(linked_at, ?3) END
         WHERE id = ?1 AND (phone IS NOT ?2 OR (?2 IS NOT NULL AND linked_at IS NULL))",
        params![id, phone, db::now()],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection, id: &str) -> Result<()> {
    conn.execute("DELETE FROM client_accounts WHERE account_id = ?1", params![id])?;
    conn.execute("DELETE FROM accounts WHERE id = ?1", params![id])?;
    Ok(())
}

/// Find an account by id, label (case-insensitive) or phone number. Without a
/// reference, the only account (an error when there are several).
pub fn resolve(conn: &Connection, reference: Option<&str>) -> Result<AccountRow> {
    let all = list(conn)?;
    let names = || all.iter().map(|a| a.label.clone()).collect::<Vec<_>>().join(", ");
    match reference.map(str::trim).filter(|r| !r.is_empty()) {
        None => match all.len() {
            0 => bail!("no WhatsApp account is configured"),
            1 => Ok(all[0].clone()),
            _ => bail!("several WhatsApp accounts exist; choose one with --account ({})", names()),
        },
        Some(r) => {
            let digits: String = r.chars().filter(char::is_ascii_digit).collect();
            all.iter()
                .find(|a| {
                    a.id.eq_ignore_ascii_case(r)
                        || a.label.to_lowercase() == r.to_lowercase()
                        || (!digits.is_empty() && a.phone.as_deref() == Some(digits.as_str()))
                })
                .cloned()
                .with_context(|| format!("no account '{r}' (accounts: {})", names()))
        }
    }
}

/// Accounts an OAuth client (one Claude connection) may access.
pub fn client_accounts(conn: &Connection, client_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT ca.account_id FROM client_accounts ca JOIN accounts a ON a.id = ca.account_id
         WHERE ca.client_id = ?1 ORDER BY a.created_at, a.label",
    )?;
    let rows = stmt
        .query_map(params![client_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
}

/// Replace a client's account grants (unknown account ids are ignored).
pub fn set_client_accounts(conn: &Connection, client_id: &str, accounts: &[String]) -> Result<()> {
    conn.execute("DELETE FROM client_accounts WHERE client_id = ?1", params![client_id])?;
    for a in accounts {
        conn.execute(
            "INSERT OR IGNORE INTO client_accounts (client_id, account_id)
             SELECT ?1, id FROM accounts WHERE id = ?2",
            params![client_id, a],
        )?;
    }
    Ok(())
}

/// Every client's grants (admin view).
pub fn all_grants(conn: &Connection) -> Result<HashMap<String, Vec<String>>> {
    let mut stmt = conn.prepare("SELECT client_id, account_id FROM client_accounts")?;
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for r in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (c, a) = r?;
        out.entry(c).or_default().push(a);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Migration from the single-account layout
// ---------------------------------------------------------------------------

const LEGACY_FILES: &[&str] = &[
    "session.db",
    "session.db-wal",
    "session.db-shm",
    "media",
    "staging",
    "messages.db-wal",
    "messages.db-shm",
    // Last: while it is still at the root, an interrupted migration resumes.
    "messages.db",
];

/// Move a pre-multi-account data directory into `accounts/<id>/` as the
/// account "main" (keeping its original keys) and move OAuth/admin state into
/// the server database; every existing OAuth client keeps access to it.
/// Idempotent: an interrupted run completes on the next start. Must only run
/// while holding the data-directory lock.
pub fn migrate_legacy_layout(data_dir: &Path, keys: &Keys, server: &Db) -> Result<Option<String>> {
    let legacy_db = data_dir.join(MESSAGES_DB);
    let present: Vec<&str> = LEGACY_FILES.iter().copied().filter(|n| data_dir.join(n).exists()).collect();
    let known: Option<String> = server.with(|c| {
        Ok(c.query_row("SELECT id FROM accounts WHERE key_scheme = 0 ORDER BY created_at LIMIT 1", [], |r| r.get(0))
            .optional()?)
    })?;
    let has_db = legacy_db.exists() || data_dir.join(SESSION_DB).exists();
    if present.is_empty() || (!has_db && known.is_none()) {
        return Ok(None);
    }
    let id = match known {
        Some(id) => id,
        None => server.with(|c| {
            let all = list(c)?;
            let id = if all.iter().any(|a| a.id == MAIN) { new_account_id() } else { MAIN.to_string() };
            let label = if all.iter().any(|a| a.label == MAIN) { format!("{MAIN}-{id}") } else { MAIN.to_string() };
            insert(c, &AccountRow {
                id: id.clone(),
                label,
                phone: None,
                key_scheme: KeyScheme::Legacy,
                created_at: db::now(),
                linked_at: None,
            })?;
            Ok(id)
        })?,
    };

    if legacy_db.exists() {
        move_server_state(&legacy_db, &data_dir.join(SERVER_DB), keys, &id)?;
    }

    // Move the files (no connection to them is open at this point).
    let dir = account_dir(data_dir, &id);
    std::fs::create_dir_all(&dir)?;
    restrict_dir(&dir);
    for name in present {
        let from = data_dir.join(name);
        let to = dir.join(name);
        if to.exists() {
            bail!("cannot migrate {}: {} already exists", from.display(), to.display());
        }
        std::fs::rename(&from, &to).with_context(|| format!("moving {}", from.display()))?;
    }
    tracing::info!(account = %id, "migrated the single-account data directory into accounts/{id}");
    Ok(Some(id))
}

/// Copy OAuth clients/codes/tokens, admin sessions, the TOTP replay marker and
/// server-level audit entries from the old database into `server.db`, grant
/// every existing client access to account `id`, then remove them from the
/// old (now account-only) database.
fn move_server_state(legacy_db: &Path, server_path: &Path, keys: &Keys, id: &str) -> Result<()> {
    let conn = db::open_connection(legacy_db, &keys.messages_db)?;
    let hex = zeroize::Zeroizing::new(hex::encode(keys.server_db.0));
    conn.execute(
        &format!("ATTACH DATABASE ?1 AS srv KEY \"x'{}'\"", hex.as_str()),
        params![server_path.to_str().context("non-UTF-8 data path")?],
    )?;
    let copy = (|| -> Result<()> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let r = (|| -> Result<()> {
            conn.execute(
                "INSERT OR IGNORE INTO srv.oauth_clients (client_id, secret_hash, client_name, redirect_uris, auth_method, created_at, last_used_at)
                 SELECT client_id, secret_hash, client_name, redirect_uris, auth_method, created_at, last_used_at FROM main.oauth_clients",
                [],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO srv.oauth_codes (code_hash, client_id, redirect_uri, code_challenge, scope, resource, expires_at, used)
                 SELECT code_hash, client_id, redirect_uri, code_challenge, scope, resource, expires_at, used FROM main.oauth_codes",
                [],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO srv.oauth_tokens (token_hash, kind, client_id, scope, resource, family_id, expires_at, revoked, created_at)
                 SELECT token_hash, kind, client_id, scope, resource, family_id, expires_at, revoked, created_at FROM main.oauth_tokens",
                [],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO srv.admin_sessions (id_hash, csrf, expires_at)
                 SELECT id_hash, csrf, expires_at FROM main.admin_sessions",
                [],
            )?;
            conn.execute(
                "INSERT INTO srv.audit_log (ts, actor, action, target, message_id, status, detail)
                 SELECT ts, actor, action, target, message_id, status, detail FROM main.audit_log
                 WHERE action LIKE 'oauth_%' OR action IN ('admin_login', 'revoke_client')",
                [],
            )?;
            conn.execute(
                "DELETE FROM main.audit_log WHERE action LIKE 'oauth_%' OR action IN ('admin_login', 'revoke_client')",
                [],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO srv.kv (k, v) SELECT k, v FROM main.kv WHERE k = 'totp_last_step'",
                [],
            )?;
            // Every existing Claude connection keeps access to this account.
            conn.execute(
                "INSERT OR IGNORE INTO srv.client_accounts (client_id, account_id)
                 SELECT client_id, ?1 FROM main.oauth_clients",
                params![id],
            )?;
            for t in ["oauth_codes", "oauth_tokens", "oauth_clients", "admin_sessions"] {
                conn.execute(&format!("DELETE FROM main.{t}"), [])?;
            }
            conn.execute("DELETE FROM main.kv WHERE k = 'totp_last_step'", [])?;
            Ok(())
        })();
        match r {
            Ok(()) => conn.execute_batch("COMMIT")?,
            Err(_) => {
                let _ = conn.execute_batch("ROLLBACK");
            }
        }
        r
    })();
    conn.execute_batch("DETACH DATABASE srv")?;
    copy?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Open `server.db`, migrate a single-account layout and make sure at least
/// one account exists. Callers must hold the data-directory lock (the
/// migration moves files).
pub fn open_registry(data_dir: &Path, keys: &Keys) -> Result<Db> {
    let server = Db::open_server(&data_dir.join(SERVER_DB), &keys.server_db)?;
    migrate_legacy_layout(data_dir, keys, &server)?;
    server.with(|c| {
        if list(c)?.is_empty() {
            create(c, MAIN)?;
        }
        Ok(())
    })?;
    Ok(server)
}

/// Open the message database of an account (CLI use, server stopped or not).
pub fn open_account_db(data_dir: &Path, keys: &Keys, a: &AccountRow) -> Result<Db> {
    let dir = account_dir(data_dir, &a.id);
    std::fs::create_dir_all(&dir)?;
    restrict_dir(&dir);
    Db::open(&dir.join(MESSAGES_DB), &keys.account(&a.id, a.key_scheme).messages_db)
        .with_context(|| format!("opening the database of account '{}'", a.label))
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/// The running WhatsApp client of one account.
pub struct Runtime {
    shutdown: CancellationToken,
    supervisor: tokio::task::JoinHandle<()>,
}

impl Runtime {
    /// Cancelled when the account stops (server shutdown or removal).
    pub fn token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Stop the account's WhatsApp client and wait (bounded) for it.
    pub async fn stop(self) {
        self.shutdown.cancel();
        if tokio::time::timeout(Duration::from_secs(20), self.supervisor).await.is_err() {
            tracing::warn!("WhatsApp client did not stop within 20s");
        }
    }
}

/// Everything needed to start accounts.
#[derive(Clone)]
pub struct Starter {
    pub cfg: Arc<Config>,
    pub keys: Keys,
    pub webhook: Webhook,
    pub data_dir: PathBuf,
    pub server: Db,
    pub shutdown: CancellationToken,
}

impl Starter {
    pub async fn start(&self, row: &AccountRow) -> Result<(Arc<Account>, Runtime)> {
        let keys = self.keys.account(&row.id, row.key_scheme);
        let dir = account_dir(&self.data_dir, &row.id);
        std::fs::create_dir_all(&dir)?;
        restrict_dir(&dir);
        let db = Db::open(&dir.join(MESSAGES_DB), &keys.messages_db)
            .with_context(|| format!("opening the database of account '{}'", row.label))?;
        // The old global group switch is replaced by per-group access levels.
        let legacy_groups = self.cfg.policy.groups_enabled;
        db.with(|c| crate::access::retire_legacy_group_switch(c, legacy_groups))?;
        let session_db = crate::wa::open_session_db(&dir.join(SESSION_DB), &keys.session_db).await?;
        let media = Arc::new(
            MediaStore::new(&dir, keys.media.clone(), self.keys.url_signing.clone(), self.cfg.server.public_url.clone())?
                .for_account(&row.id),
        );
        let webhook = self.webhook.for_account(&row.id, &row.label);
        let shutdown = self.shutdown.child_token();
        let (wa, supervisor) =
            Wa::start(self.cfg.clone(), db.clone(), media.clone(), webhook.clone(), session_db, shutdown.clone()).await?;
        let policy = Arc::new(Policy::new(self.cfg.clone(), db.clone(), wa.clone(), media.clone(), webhook));
        let account = Arc::new(Account {
            id: row.id.clone(),
            label: row.label.clone(),
            db,
            media,
            wa,
            policy,
        });
        self.sync_phone(&account, shutdown.clone());
        Ok((account, Runtime { shutdown, supervisor }))
    }

    /// Keep the registry's phone number in step with the linked device.
    fn sync_phone(&self, account: &Account, shutdown: CancellationToken) {
        let mut status = account.wa.subscribe();
        let server = self.server.clone();
        let id = account.id.clone();
        tokio::spawn(async move {
            let mut last: Option<Option<String>> = None;
            loop {
                let s = status.borrow_and_update().clone();
                let phone = match s.state {
                    crate::wa::ConnState::NeedsPairing | crate::wa::ConnState::LoggedOut => None,
                    _ => s.phone.clone(),
                };
                let known = matches!(
                    s.state,
                    crate::wa::ConnState::Connected | crate::wa::ConnState::NeedsPairing | crate::wa::ConnState::LoggedOut
                );
                if known && last.as_ref() != Some(&phone) {
                    let (i, p) = (id.clone(), phone.clone());
                    let _ = server.call(move |c| set_phone(c, &i, p.as_deref())).await;
                    last = Some(phone);
                }
                tokio::select! {
                    r = status.changed() => if r.is_err() { return },
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }
}

/// Open the server registry, migrate an old layout, start every account and
/// build the application state.
pub async fn bootstrap(
    cfg: Arc<Config>,
    keys: Keys,
    webhook: Webhook,
    admin: AdminCredentials,
    shutdown: CancellationToken,
) -> Result<Arc<App>> {
    let data_dir = cfg.storage.data_dir.clone();
    let server = open_registry(&data_dir, &keys)?;
    let rows = server.with(|c| list(c))?;
    let starter = Starter {
        cfg: cfg.clone(),
        keys: keys.clone(),
        webhook,
        data_dir,
        server: server.clone(),
        shutdown,
    };
    let mut accounts = Vec::new();
    let mut runtimes = HashMap::new();
    for row in &rows {
        let (account, runtime) = starter.start(row).await?;
        accounts.push(account);
        runtimes.insert(row.id.clone(), runtime);
    }
    tracing::info!(accounts = accounts.len(), "WhatsApp accounts started");
    let app = Arc::new(App::new(cfg, server, accounts, keys, admin, db::now()));
    app.attach_runtimes(starter, runtimes);
    Ok(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_ids() {
        assert_eq!(validate_label("  work ").unwrap(), "work");
        assert_eq!(validate_label("אישי").unwrap(), "אישי");
        assert!(validate_label("").is_err());
        assert!(validate_label("a<b>").is_err());
        assert!(validate_label(&"x".repeat(41)).is_err());
        let id = new_account_id();
        assert!(id.starts_with('a') && id.len() == 9 && valid_account_id(&id));
        assert!(valid_account_id("main"));
        assert!(!valid_account_id("../x"));
        assert!(!valid_account_id("A"));
        assert!(!valid_account_id(""));
    }

    fn row(id: &str, label: &str) -> AccountRow {
        AccountRow {
            id: id.into(),
            label: label.into(),
            phone: None,
            key_scheme: KeyScheme::PerAccount,
            created_at: 1,
            linked_at: None,
        }
    }

    #[test]
    fn registry_and_client_access() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("registry test master secret, long enough!!");
        let server = Db::open_server(&dir.path().join(SERVER_DB), &keys.server_db).unwrap();
        server
            .with(|c| {
                insert(c, &row("a1", "work"))?;
                insert(c, &row("a2", "home"))?;
                assert!(insert(c, &row("a3", "work")).is_err(), "labels are unique");
                assert!(create(c, "WORK").is_err(), "case-insensitively");
                assert!(insert(c, &row("../x", "x")).is_err());
                set_client_accounts(c, "client", &["a1".into(), "nope".into()])?;
                assert_eq!(client_accounts(c, "client")?, vec!["a1".to_string()]);
                assert!(client_accounts(c, "other")?.is_empty(), "no grant, no access");
                set_phone(c, "a1", Some("15550001"))?;
                let a = get(c, "a1")?.unwrap();
                assert_eq!(a.phone.as_deref(), Some("15550001"));
                assert!(a.linked_at.is_some());
                assert_eq!(resolve(c, Some("+1 555 0001"))?.id, "a1");
                assert_eq!(resolve(c, Some("Home"))?.id, "a2");
                assert_eq!(resolve(c, Some("a2"))?.id, "a2");
                assert!(resolve(c, None).is_err(), "ambiguous");
                assert!(resolve(c, Some("nobody")).is_err());
                assert_eq!(rename(c, "a2", " family ")?, "family");
                assert!(rename(c, "a2", "work").is_err());
                assert_eq!(all_grants(c)?["client"], vec!["a1".to_string()]);
                delete(c, "a1")?;
                assert!(client_accounts(c, "client")?.is_empty(), "grants go with the account");
                assert_eq!(list(c)?.len(), 1);
                assert_eq!(resolve(c, None)?.id, "a2");
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn fresh_registry_gets_a_main_account() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("fresh registry master secret, long enough!");
        let server = open_registry(dir.path(), &keys).unwrap();
        let rows = server.with(|c| list(c)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].id.as_str(), rows[0].label.as_str()), (MAIN, MAIN));
        assert_eq!(rows[0].key_scheme, KeyScheme::PerAccount);
        // Opening again changes nothing.
        drop(server);
        let server = open_registry(dir.path(), &keys).unwrap();
        assert_eq!(server.with(|c| list(c)).unwrap().len(), 1);
        let second = server.with(|c| create(c, "work")).unwrap();
        assert_ne!(second.id, MAIN);
    }

    #[test]
    fn legacy_layout_is_migrated_once() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("legacy migration master secret, long enough");
        // Old layout: messages.db at the root with an OAuth client, a token and a message.
        {
            let old = Db::open(&dir.path().join(MESSAGES_DB), &keys.messages_db).unwrap();
            old.with(|c| {
                c.execute(
                    "INSERT INTO oauth_clients (client_id, redirect_uris, auth_method, created_at) VALUES ('c1', '[]', 'none', 1)",
                    [],
                )?;
                c.execute(
                    "INSERT INTO oauth_tokens (token_hash, kind, client_id, family_id, expires_at, created_at)
                     VALUES ('h', 'access', 'c1', 'f', 9999999999, 1)",
                    [],
                )?;
                db::kv_set(c, "totp_last_step", "77")?;
                db::audit(c, "anonymous", "oauth_register", Some("c1"), None, "ok", &serde_json::json!({}))?;
                db::audit(c, "oauth:c1", "send_text", Some("x"), None, "sent", &serde_json::json!({}))?;
                db::insert_message(c, &db::NewMessage {
                    chat_jid: "1@s.whatsapp.net".into(),
                    id: "M".into(),
                    ts: 1,
                    kind: "text".into(),
                    text: Some("kept".into()),
                    source: "live".into(),
                    ..Default::default()
                })?;
                Ok(())
            })
            .unwrap();
        }
        std::fs::write(dir.path().join(SESSION_DB), b"session placeholder").unwrap();
        std::fs::create_dir_all(dir.path().join("media/ab")).unwrap();
        std::fs::write(dir.path().join("media/ab/x.enc"), b"x").unwrap();

        let server = open_registry(dir.path(), &keys).unwrap();
        assert!(migrate_legacy_layout(dir.path(), &keys, &server).unwrap().is_none(), "idempotent");
        for name in [MESSAGES_DB, SESSION_DB, "media"] {
            assert!(!dir.path().join(name).exists(), "{name} moved");
        }
        let acc_dir = account_dir(dir.path(), MAIN);
        assert!(acc_dir.join("media/ab/x.enc").exists());
        assert_eq!(std::fs::read(acc_dir.join(SESSION_DB)).unwrap(), b"session placeholder");

        server
            .with(|c| {
                let all = list(c)?;
                assert_eq!(all.len(), 1, "no extra account was created");
                let a = &all[0];
                assert_eq!((a.id.as_str(), a.label.as_str()), (MAIN, MAIN));
                assert_eq!(a.key_scheme, KeyScheme::Legacy);
                assert_eq!(client_accounts(c, "c1")?, vec![MAIN.to_string()]);
                let n: i64 = c.query_row("SELECT count(*) FROM oauth_tokens WHERE client_id = 'c1'", [], |r| r.get(0))?;
                assert_eq!(n, 1);
                assert_eq!(db::kv_get(c, "totp_last_step")?.as_deref(), Some("77"));
                let actions: Vec<String> = db::recent_audit(c, 10)?.into_iter().map(|a| a.action).collect();
                assert_eq!(actions, vec!["oauth_register".to_string()]);
                Ok(())
            })
            .unwrap();
        // The account database still opens with the legacy key and keeps its messages.
        let acc = Db::open(&acc_dir.join(MESSAGES_DB), &keys.account(MAIN, KeyScheme::Legacy).messages_db).unwrap();
        let rows = acc.with(|c| db::read_chat(c, "1@s.whatsapp.net", None, None, 5)).unwrap();
        assert_eq!(rows[0].text.as_deref(), Some("kept"));
        acc.with(|c| {
            let n: i64 = c.query_row("SELECT count(*) FROM oauth_clients", [], |r| r.get(0))?;
            assert_eq!(n, 0, "OAuth state no longer lives in the account database");
            let actions: Vec<String> = db::recent_audit(c, 10)?.into_iter().map(|a| a.action).collect();
            assert_eq!(actions, vec!["send_text".to_string()], "account audit stays with the account");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn interrupted_migration_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("interrupted migration master secret, long!!");
        drop(Db::open(&dir.path().join(MESSAGES_DB), &keys.messages_db).unwrap());
        std::fs::create_dir_all(dir.path().join("media")).unwrap();
        let server = Db::open_server(&dir.path().join(SERVER_DB), &keys.server_db).unwrap();
        // First run registered the account and moved media, then stopped.
        server
            .with(|c| {
                let mut r = row(MAIN, MAIN);
                r.key_scheme = KeyScheme::Legacy;
                insert(c, &r)
            })
            .unwrap();
        std::fs::create_dir_all(account_dir(dir.path(), MAIN)).unwrap();
        std::fs::rename(dir.path().join("media"), account_dir(dir.path(), MAIN).join("media")).unwrap();
        assert_eq!(migrate_legacy_layout(dir.path(), &keys, &server).unwrap().as_deref(), Some(MAIN));
        assert!(account_dir(dir.path(), MAIN).join(MESSAGES_DB).exists());
        assert!(!dir.path().join(MESSAGES_DB).exists());
        assert_eq!(server.with(|c| list(c)).unwrap().len(), 1);
    }
}
