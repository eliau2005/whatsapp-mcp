//! Shared application state handed to every HTTP handler and MCP session.
//!
//! WhatsApp data is reached only through an [`Account`]: one linked WhatsApp
//! number with its own message database, client, media store and send
//! policy. Tools never touch account data except through
//! [`App::accounts_for_client`], the single place where a connection's access
//! to accounts is decided.

use std::sync::{Arc, RwLock};
use std::time::Duration;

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
    /// Server-level store: OAuth clients/tokens, admin sessions, server audit.
    /// (In the single-account layout this is the account's database file;
    /// multi-account support moves it to its own `server.db`.)
    pub server_db: Db,
    accounts: RwLock<Vec<Arc<Account>>>,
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
        let stt = Stt::new(cfg.clone(), server_db.clone());
        Self {
            stt,
            cfg,
            server_db,
            accounts: RwLock::new(accounts),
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

    #[allow(dead_code)] // used once accounts can be addressed by id (URLs, grants)
    pub fn account_by_id(&self, id: &str) -> Option<Arc<Account>> {
        self.all_accounts().into_iter().find(|a| a.id == id)
    }

    /// The account the dashboard and CLI act on when none is specified.
    pub fn default_account(&self) -> Option<Arc<Account>> {
        self.all_accounts().into_iter().next()
    }

    /// The accounts an OAuth client (one Claude connection) may access.
    ///
    /// This is the only authorization decision for account data: every MCP
    /// tool resolves its account(s) through it. Single-account layout: the
    /// connection may use the one account.
    pub async fn accounts_for_client(&self, _client_id: &str) -> Vec<Arc<Account>> {
        self.all_accounts()
    }
}

pub type SharedApp = Arc<App>;
