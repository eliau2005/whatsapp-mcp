//! Shared application state handed to every HTTP handler and MCP session.
//!
//! WhatsApp data is reached only through an [`Account`]: one linked WhatsApp
//! number with its own message database, client, media store and send
//! policy. Tools never touch account data except through
//! [`App::accounts_for_client`], the single place where a connection's access
//! to accounts is decided.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};

use crate::accounts::{self, Runtime, Starter};
use crate::config::Config;
use crate::crypto::Keys;
use crate::db::Db;
use crate::media::MediaStore;
use crate::policy::Policy;
use crate::ratelimit::Limiter;
use crate::transcribe::Stt;
use crate::wa::Wa;

/// One linked WhatsApp account and everything private to it.
pub struct Account {
    /// Stable id (used in URLs and grants).
    pub id: String,
    /// Human-readable name ("main", "work", ...).
    pub label: String,
    /// This account's message database (chats, messages, contacts, allowlist,
    /// approvals, account-level audit and settings).
    pub db: Db,
    pub media: Arc<MediaStore>,
    pub wa: Wa,
    pub policy: Arc<Policy>,
}

impl Account {
    /// `label (+phone)`, for people and for Claude.
    pub fn display(&self) -> String {
        match self.wa.status().phone {
            Some(p) => format!("{} (+{p})", self.label),
            None => self.label.clone(),
        }
    }

    /// The same account under another label (all state is shared).
    pub fn relabeled(&self, label: &str) -> Account {
        Account {
            id: self.id.clone(),
            label: label.to_string(),
            db: self.db.clone(),
            media: self.media.clone(),
            wa: self.wa.clone(),
            policy: self.policy.clone(),
        }
    }

    /// Whether `reference` (id, label or phone number) names this account.
    pub fn matches(&self, reference: &str) -> bool {
        let r = reference.trim();
        if r.eq_ignore_ascii_case(&self.id) || r.eq_ignore_ascii_case(&self.label) {
            return true;
        }
        let digits: String = r.chars().filter(char::is_ascii_digit).collect();
        !digits.is_empty() && self.wa.status().phone.as_deref() == Some(digits.as_str())
    }
}

pub struct App {
    pub cfg: Arc<Config>,
    /// Server registry (`server.db`): accounts and per-connection account
    /// grants, OAuth clients/tokens, admin sessions, server-level audit.
    pub server_db: Db,
    accounts: RwLock<Vec<Arc<Account>>>,
    /// Starts account runtimes (set when the server runs accounts itself).
    starter: OnceLock<Starter>,
    runtimes: Mutex<HashMap<String, Runtime>>,
    pub keys: Keys,
    pub admin: AdminCredentials,
    pub http_limiter: Limiter,
    pub auth_ip_limiter: Limiter,
    pub auth_global_limiter: Limiter,
    pub started_at: i64,
    /// Voice-note transcription (engines are server-level; jobs per account).
    pub stt: Arc<Stt>,
}

/// Password hash + TOTP secret guarding the OAuth consent screen and dashboard.
pub struct AdminCredentials {
    pub password_hash: Option<String>,
    pub totp: Option<totp_rs::Totp>,
}

impl AdminCredentials {
    pub fn configured(&self) -> bool {
        self.password_hash.is_some() && self.totp.is_some()
    }
}

impl App {
    pub fn new(
        cfg: Arc<Config>,
        server_db: Db,
        accounts: Vec<Arc<Account>>,
        keys: Keys,
        admin: AdminCredentials,
        started_at: i64,
    ) -> Self {
        let (http_limiter, auth_ip_limiter, auth_global_limiter) = Self::limiters(&cfg);
        crate::redact::configure(Self::stored_redaction(&cfg, &server_db));
        let stt = Stt::new(cfg.clone(), server_db.clone());
        Self {
            stt,
            cfg,
            server_db,
            accounts: RwLock::new(accounts),
            starter: OnceLock::new(),
            runtimes: Mutex::new(HashMap::new()),
            keys,
            admin,
            http_limiter,
            auth_ip_limiter,
            auth_global_limiter,
            started_at,
        }
    }

    pub fn limiters(cfg: &Config) -> (Limiter, Limiter, Limiter) {
        let fifteen = Duration::from_secs(15 * 60);
        (
            Limiter::new(cfg.limits.http_per_minute_per_ip, Duration::from_secs(60)),
            Limiter::new(cfg.limits.auth_attempts_per_ip_per_15min, fifteen),
            Limiter::new(cfg.limits.auth_attempts_global_per_15min, fifteen),
        )
    }

    /// All accounts (admin use; never expose to a connection without
    /// filtering through [`App::accounts_for_client`]).
    pub fn all_accounts(&self) -> Vec<Arc<Account>> {
        self.accounts.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn account_by_id(&self, id: &str) -> Option<Arc<Account>> {
        self.all_accounts().into_iter().find(|a| a.id == id)
    }

    /// The account the dashboard and CLI act on when none is specified.
    pub fn default_account(&self) -> Option<Arc<Account>> {
        self.all_accounts().into_iter().next()
    }

    /// The accounts an OAuth client (one Claude connection) may access: those
    /// granted to it on the consent screen or in the dashboard
    /// (`client_accounts` in `server.db`, read on every call so changes apply
    /// to the next tool call).
    ///
    /// This is the only authorization decision for account data: every MCP
    /// tool resolves its account(s) through it. Fails closed.
    pub async fn accounts_for_client(&self, client_id: &str) -> Vec<Arc<Account>> {
        let id = client_id.to_string();
        let granted = match self.server_db.call(move |c| accounts::client_accounts(c, &id)).await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!(error = %e, "cannot read account grants");
                return Vec::new();
            }
        };
        self.all_accounts()
            .into_iter()
            .filter(|a| granted.iter().any(|g| g == &a.id))
            .collect()
    }

    /// Hand over the account runtimes started by [`accounts::bootstrap`].
    pub fn attach_runtimes(&self, starter: Starter, runtimes: HashMap<String, Runtime>) {
        let _ = self.starter.set(starter);
        self.runtimes.lock().unwrap_or_else(|e| e.into_inner()).extend(runtimes);
    }

    /// Registry rows (label, phone, key scheme, ...) of all accounts.
    pub async fn account_rows(&self) -> Vec<accounts::AccountRow> {
        self.server_db.call(|c| accounts::list(c)).await.unwrap_or_default()
    }

    /// Start voice-note transcription: stop it at server shutdown, and one
    /// worker per running account that ends with the account.
    pub fn start_transcription(&self, shutdown: tokio_util::sync::CancellationToken) {
        self.stt.stop_on(shutdown);
        let tokens: Vec<_> = {
            let runtimes = self.runtimes.lock().unwrap_or_else(|e| e.into_inner());
            self.all_accounts()
                .into_iter()
                .filter_map(|a| runtimes.get(&a.id).map(|r| (a, r.token())))
                .collect()
        };
        for (acct, token) in tokens {
            self.stt.spawn_worker(acct, token);
        }
    }

    /// Register a new account and start its WhatsApp client (unpaired).
    pub async fn add_account(&self, label: &str, actor: &str) -> Result<Arc<Account>> {
        let starter = self.starter.get().context("accounts cannot be added in this mode")?;
        let label = label.to_string();
        let row = self.server_db.call(move |c| accounts::create(c, &label)).await?;
        let (account, runtime) = match starter.start(&row).await {
            Ok(v) => v,
            Err(e) => {
                let id = row.id.clone();
                let _ = self.server_db.call(move |c| accounts::delete(c, &id)).await;
                return Err(e);
            }
        };
        self.stt.spawn_worker(account.clone(), runtime.token());
        self.runtimes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(row.id.clone(), runtime);
        self.accounts.write().unwrap_or_else(|e| e.into_inner()).push(account.clone());
        self.server_audit(actor, "account_add", &row.id, serde_json::json!({ "label": row.label })).await;
        Ok(account)
    }

    pub async fn rename_account(&self, id: &str, label: &str, actor: &str) -> Result<()> {
        let (i, l) = (id.to_string(), label.to_string());
        let label = self.server_db.call(move |c| accounts::rename(c, &i, &l)).await?;
        {
            let mut list = self.accounts.write().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = list.iter_mut().find(|a| a.id == id) {
                *slot = Arc::new(slot.relabeled(&label));
            }
        }
        self.server_audit(actor, "account_rename", id, serde_json::json!({ "label": label })).await;
        Ok(())
    }

    /// Unlink (when linked), stop and forget an account and delete all of its
    /// data: messages, session keys, media, grants.
    pub async fn remove_account(&self, id: &str, actor: &str) -> Result<()> {
        let account = self.account_by_id(id).context("unknown account")?;
        if account.wa.status().phone.is_some()
            && let Err(e) = tokio::time::timeout(Duration::from_secs(20), account.wa.unlink())
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")))
        {
            tracing::warn!(account = %id, error = %e, "could not log the device out before removal");
        }
        let runtime = self.runtimes.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        if let Some(r) = runtime {
            r.stop().await;
        }
        self.accounts.write().unwrap_or_else(|e| e.into_inner()).retain(|a| a.id != id);
        let i = id.to_string();
        self.server_db.call(move |c| accounts::delete(c, &i)).await?;
        let dir = accounts::account_dir(&self.cfg.storage.data_dir, id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).with_context(|| format!("deleting {}", dir.display()))?;
        }
        self.server_audit(actor, "account_remove", id, serde_json::json!({ "label": account.label })).await;
        Ok(())
    }

    /// Stop every account's WhatsApp client (server shutdown).
    pub async fn stop_accounts(&self) {
        let all: Vec<Runtime> = self
            .runtimes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, r)| r)
            .collect();
        futures::future::join_all(all.into_iter().map(Runtime::stop)).await;
    }

    /// Record a server-level event (accounts, OAuth, admin) in `server.db`.
    /// Redaction settings: the config file's, unless changed in the dashboard.
    fn stored_redaction(cfg: &Config, server_db: &Db) -> crate::redact::Options {
        let flag = |k: &str, default: bool| {
            server_db
                .with(|c| crate::db::kv_get(c, k))
                .ok()
                .flatten()
                .map(|v| v == "1")
                .unwrap_or(default)
        };
        crate::redact::Options {
            ids: flag("redact_ids", cfg.policy.redact_ids),
            phones: flag("redact_phone_numbers", cfg.policy.redact_phone_numbers),
        }
    }

    /// Change redaction (dashboard): applied at once, kept across restarts, audited.
    pub async fn set_redaction(&self, o: crate::redact::Options, actor: &str) -> anyhow::Result<()> {
        let actor = actor.to_string();
        self.server_db
            .call(move |c| {
                let tx = c.transaction()?;
                crate::db::kv_set(&tx, "redact_ids", if o.ids { "1" } else { "0" })?;
                crate::db::kv_set(&tx, "redact_phone_numbers", if o.phones { "1" } else { "0" })?;
                crate::db::audit(&tx, &actor, "set_redaction", None, None, "ok", &serde_json::json!({ "ids": o.ids, "phone_numbers": o.phones }))?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        crate::redact::configure(o);
        Ok(())
    }

    pub async fn server_audit(&self, actor: &str, action: &str, target: &str, detail: serde_json::Value) {
        let (a, ac, t) = (actor.to_string(), action.to_string(), target.to_string());
        let _ = self
            .server_db
            .call(move |c| crate::db::audit(c, &a, &ac, Some(&t), None, "ok", &detail))
            .await;
    }
}

pub type SharedApp = Arc<App>;
