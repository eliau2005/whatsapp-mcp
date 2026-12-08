//! Shared application state handed to every HTTP handler and MCP session.

use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::crypto::Keys;
use crate::db::Db;
use crate::media::MediaStore;
use crate::policy::Policy;
use crate::ratelimit::Limiter;
use crate::wa::Wa;

pub struct App {
    pub cfg: Arc<Config>,
    pub db: Db,
    pub wa: Wa,
    pub media: Arc<MediaStore>,
    pub policy: Arc<Policy>,
    pub keys: Keys,
    pub admin: AdminCredentials,
    pub http_limiter: Limiter,
    pub auth_ip_limiter: Limiter,
    pub auth_global_limiter: Limiter,
    pub started_at: i64,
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
    pub fn limiters(cfg: &Config) -> (Limiter, Limiter, Limiter) {
        let fifteen = Duration::from_secs(15 * 60);
        (
            Limiter::new(cfg.limits.http_per_minute_per_ip, Duration::from_secs(60)),
            Limiter::new(cfg.limits.auth_attempts_per_ip_per_15min, fifteen),
            Limiter::new(cfg.limits.auth_attempts_global_per_15min, fifteen),
        )
    }
}

pub type SharedApp = Arc<App>;
