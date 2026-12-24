//! Configuration: built-in defaults, then an optional TOML file, then
//! `WAMCP_*` environment variables (nested keys separated by `__`, e.g.
//! `WAMCP_SERVER__PUBLIC_URL`). Every secret can alternatively be read from a
//! file (`*_file` keys) so Docker/Kubernetes secrets work without env leaks.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub auth: AuthConfig,
    pub whatsapp: WhatsAppConfig,
    pub limits: LimitsConfig,
    pub policy: PolicyConfig,
    pub history: HistoryConfig,
    pub media: MediaConfig,
    pub webhook: WebhookConfig,
    pub logging: LoggingConfig,
    pub schedule: ScheduleConfig,
    pub insights: InsightsConfig,
    pub transcription: TranscriptionConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the public HTTP listener binds to (put a TLS reverse proxy or tunnel in front).
    pub listen: SocketAddr,
    /// Public HTTPS base URL, e.g. `https://wa.example.com`. Required: it is the OAuth
    /// issuer, the MCP resource identifier and the base of signed media URLs.
    pub public_url: String,
    /// Loopback-only control listener used by the `pair` CLI while the server runs.
    pub control_listen: SocketAddr,
    /// Serve the admin dashboard on this separate listener instead of the public one
    /// (e.g. `127.0.0.1:8092` behind a tailnet-only `tailscale serve`). When set, the
    /// public listener answers 404 for `/admin`.
    pub admin_listen: Option<SocketAddr>,
    /// Base URL where the dashboard is reachable (used in links such as approval
    /// notices). Defaults to `public_url`.
    pub admin_url: Option<String>,
    /// Honour `X-Forwarded-For` / `X-Real-IP` for client IPs (rate limiting, audit).
    /// Enable only when the service is reachable exclusively through your proxy.
    pub trust_proxy_headers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    /// Master encryption secret (>= 32 chars). Prefer `db_key_file`.
    pub db_key: Option<String>,
    pub db_key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Argon2id PHC hash (generate with `whatsapp-mcp hash-password`).
    pub admin_password_hash: Option<String>,
    pub admin_password_hash_file: Option<PathBuf>,
    /// Base32 TOTP secret (generate with `whatsapp-mcp totp-setup`).
    pub totp_secret: Option<String>,
    pub totp_secret_file: Option<PathBuf>,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub admin_session_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WhatsAppConfig {
    /// Initial reconnect delay; doubles (times `reconnect_multiplier`) per failed attempt.
    pub reconnect_initial_secs: f64,
    pub reconnect_max_secs: f64,
    pub reconnect_multiplier: f64,
    /// Skip the initial history sync after pairing (only new messages are stored).
    pub skip_history_sync: bool,
    /// How long a read reported by the phone for a message not stored yet is
    /// remembered (it is applied when the message arrives).
    pub read_marker_ttl_days: u64,
}

/// How much chat history is requested from the phone: once when linking, and
/// afterwards per chat with the `fetch_history` tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    /// Ask for the full history when linking instead of the last few months.
    /// Sent only while linking: an already linked device has to be linked again.
    pub full_sync: bool,
    /// Days of history to ask for with `full_sync` (0 = do not state a number).
    /// The phone decides how much it really sends.
    pub full_sync_days: u32,
    /// Size limit to ask for with `full_sync` (0 = do not state one).
    pub full_sync_size_mb: u32,
    /// With `full_sync`, also introduce a new link as WhatsApp for Windows
    /// instead of a browser. A linked device keeps the identity it has.
    pub windows_identity: bool,
    /// Storage quota announced with `full_sync` (0 = none). A hint for the phone.
    pub storage_quota_mb: u32,
    /// Messages per `fetch_history` request to the phone.
    pub pull_page_size: u32,
    /// Minimum seconds between two requests.
    pub pull_interval_secs: u64,
    /// Maximum requests per 24 hours (0 = `fetch_history` is off).
    pub pull_daily_cap: u32,
    /// How long to wait for the phone's answer to a request.
    pub pull_timeout_secs: u64,
    /// Unanswered requests in a row before a chat is given up.
    pub pull_max_attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScheduleConfig {
    /// IANA time zone for times given without an offset ("2025-03-01 09:00",
    /// "tomorrow 08:30") and for displaying scheduled times.
    pub timezone: String,
    /// A scheduled message that could not go out on time (server down,
    /// WhatsApp disconnected) is still sent up to this long after its due time;
    /// later it is marked `missed` instead.
    pub grace_secs: u64,
    /// How often the scheduler checks for due messages.
    pub poll_secs: u64,
    /// How far ahead messages may be scheduled.
    pub max_days_ahead: u64,
    /// Maximum number of messages waiting to be sent, per account.
    pub max_pending: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub send_per_minute: u32,
    pub send_per_hour: u32,
    pub send_per_chat_per_minute: u32,
    /// Requests per minute per client IP on the public listener.
    pub http_per_minute_per_ip: u32,
    /// Password/TOTP attempts per IP per 15 minutes (login + OAuth authorize).
    pub auth_attempts_per_ip_per_15min: u32,
    /// Global cap on password/TOTP attempts per 15 minutes (distributed brute force).
    pub auth_attempts_global_per_15min: u32,
    /// Maximum size of a file accepted by `send_file`.
    pub max_send_file_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// Numbers (E.164, digits) or JIDs that may be messaged without prior history.
    pub allowlist: Vec<String>,
    /// How long a send awaiting approval stays valid.
    pub approval_ttl_secs: u64,
    /// Allow `send_file` to fetch from private/loopback addresses (SSRF risk; off).
    pub allow_private_url_fetch: bool,
    /// DEPRECATED and ignored (a warning is logged if set). Group access is now
    /// chosen per group (none / read / read_write) in the dashboard or with
    /// `whatsapp-mcp groups set`; every group starts with no access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups_enabled: Option<bool>,
    /// Expose the `mark_read` tool (sends read receipts / blue ticks). Off by
    /// default: Claude reading a chat never marks it as read.
    pub allow_mark_read: bool,
    /// Replace Israeli ID numbers (Teudat Zehut) in message content returned to
    /// Claude with `[ID redacted]`.
    pub redact_ids: bool,
    /// Replace phone numbers inside message content returned to Claude with
    /// `[phone redacted]` (chat/contact JIDs and `phone=` fields are kept).
    pub redact_phone_numbers: bool,
    /// Two-step sending: Claude must call `prepare_send` (preview + token) and
    /// then `confirm_send`; `send_message` / `send_file` are not offered.
    pub require_send_confirmation: bool,
    /// Validity of a `prepare_send` token.
    pub send_confirmation_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MediaConfig {
    /// Media larger than this is not auto-downloaded on arrival.
    pub max_download_bytes: u64,
    /// Also download media referenced by history sync (older media may have expired).
    pub download_history_media: bool,
    /// Media of history messages older than this many days is not downloaded
    /// automatically (0 = no limit); `download_media` still fetches it on demand.
    pub history_media_max_age_days: u32,
    /// Concurrent media downloads.
    pub download_concurrency: usize,
    /// Validity of signed media URLs returned by `download_media`.
    pub signed_url_ttl_secs: u64,
    /// Images up to this size are returned inline as image content.
    pub max_inline_image_bytes: u64,
    /// Background recovery of failed media (asks the phone to re-upload files
    /// whose CDN link expired or was deleted). Runs only while connected.
    pub recovery_enabled: bool,
    /// Minimum seconds between two re-upload requests to the phone (background
    /// queue and on-demand `download_media` share this spacing).
    pub recovery_interval_secs: u64,
    /// Maximum re-upload requests the background queue sends per 24 hours.
    /// On-demand `download_media` is not capped (it is one file at a time).
    pub recovery_daily_cap: u32,
    /// Attempts per message before the queue gives up on it (it stays `failed`).
    pub recovery_max_attempts: u32,
    /// Pause the queue for this long when the phone does not answer (offline).
    pub recovery_offline_backoff_secs: u64,
    /// New download failures of messages younger than this many days are
    /// queued for recovery automatically (0 = only explicit `retry_media` /
    /// dashboard requests queue anything).
    pub recovery_auto_max_age_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebhookConfig {
    /// Notification endpoint (Slack/Discord/ntfy-compatible JSON body). Empty = disabled.
    pub url: Option<String>,
    pub url_file: Option<PathBuf>,
    /// HMAC-SHA256 secret for the `X-WAMCP-Signature` header.
    pub secret: Option<String>,
    pub secret_file: Option<PathBuf>,
    /// Only report a disconnect if it lasts longer than this.
    pub disconnect_grace_secs: u64,
}

/// Voice-note transcription. Google (Speech-to-Text, or the Gemini API, see
/// `google_api`) is used when the owner has set an API key in the dashboard; otherwise (and as a fallback) a local
/// whisper.cpp model, downloaded on first use into `<data_dir>/models`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TranscriptionConfig {
    /// Transcribe voice notes automatically as they arrive (and the backlog).
    pub enabled: bool,
    /// Message kinds transcribed automatically: `voice` (push-to-talk notes) and
    /// optionally `audio` (forwarded audio files; only Ogg/Opus is supported).
    pub kinds: Vec<String>,
    /// Voice notes from this many days before the feature first ran are
    /// transcribed automatically (newest first); older ones on request.
    pub backlog_days: u32,
    /// Longer recordings are skipped.
    pub max_duration_secs: u64,
    /// `transcribe_voice` waits this long for small requests before reporting
    /// them as queued.
    pub sync_timeout_secs: u64,
    /// Requests with more voice notes than this are queued, not awaited.
    pub sync_max_messages: usize,

    /// Use the local whisper.cpp engine (when built with the `local-stt` feature).
    pub local_enabled: bool,
    /// ggml Whisper model, downloaded on first use. Default: ivrit.ai Hebrew
    /// whisper-large-v3-turbo, q8_0 quantization (874 MB).
    pub model_url: String,
    /// Expected SHA-256 (hex) of the model file; checked after download and
    /// before first use. Empty = not checked.
    pub model_sha256: String,
    /// Expected size in bytes (0 = not checked).
    pub model_size: u64,
    /// Model file location; default `<data_dir>/models/<file name of model_url>`.
    pub model_path: Option<PathBuf>,
    /// CPU threads for whisper.cpp (0 = number of cores minus one, at most 8).
    pub threads: usize,
    /// Spoken language for the local engine (`he`, `en`, ... or `auto` to detect).
    pub language: String,
    /// Beam search width for the local engine (1 = greedy, faster).
    pub beam_size: u32,
    /// Free the model's memory after this long without work (0 = keep loaded).
    pub unload_after_idle_secs: u64,

    /// Which Google API the dashboard key is used with: `speech` (Cloud
    /// Speech-to-Text) or `gemini` (Gemini API; works with a Google AI Studio key).
    pub google_api: String,
    /// Language code for Google (the expected language; a hint for Gemini).
    pub google_language: String,
    /// Optional Google recognition model (e.g. `latest_long`); empty = default.
    pub google_model: String,
    /// Speech-to-Text API base URL.
    pub google_endpoint: String,
    /// Concurrent Google requests per account.
    pub google_concurrency: usize,
    /// Gemini model used with `google_api = "gemini"` (must accept audio input).
    pub gemini_model: String,
    /// Gemini API base URL.
    pub gemini_endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InsightsConfig {
    /// IANA time zone for the analysis tools (`awaiting_reply`, `chat_stats`,
    /// `chat_digest`): local times, day/week/hour buckets and dates without a
    /// time zone in tool arguments. E.g. `Asia/Jerusalem`.
    pub timezone: String,
    /// Default character budget of one `chat_digest` page.
    pub digest_default_chars: usize,
    /// Largest `max_chars` a `chat_digest` call may ask for.
    pub digest_max_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// `tracing` env-filter directive, e.g. `info` or `info,whatsapp_rust=warn`.
    pub level: String,
    /// `text` or `json`.
    pub format: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".parse().expect("static addr"),
            public_url: String::new(),
            control_listen: "127.0.0.1:8081".parse().expect("static addr"),
            admin_listen: None,
            admin_url: None,
            trust_proxy_headers: false,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            db_key: None,
            db_key_file: None,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            admin_password_hash: None,
            admin_password_hash_file: None,
            totp_secret: None,
            totp_secret_file: None,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            admin_session_ttl_secs: 12 * 3600,
        }
    }
}

impl Default for WhatsAppConfig {
    fn default() -> Self {
        Self {
            reconnect_initial_secs: 2.0,
            reconnect_max_secs: 300.0,
            reconnect_multiplier: 2.0,
            skip_history_sync: false,
            read_marker_ttl_days: 30,
        }
    }
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            full_sync: true,
            full_sync_days: 3650,
            full_sync_size_mb: 10_240,
            windows_identity: true,
            storage_quota_mb: 10_240,
            pull_page_size: 50,
            pull_interval_secs: 10,
            pull_daily_cap: 1000,
            pull_timeout_secs: 60,
            pull_max_attempts: 4,
        }
    }
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            timezone: "Asia/Jerusalem".into(),
            grace_secs: 3600,
            poll_secs: 15,
            max_days_ahead: 365,
            max_pending: 200,
        }
    }
}

impl ScheduleConfig {
    pub fn tz(&self) -> Result<chrono_tz::Tz> {
        self.timezone
            .parse::<chrono_tz::Tz>()
            .map_err(|_| anyhow::anyhow!("schedule.timezone '{}' is not an IANA time zone (e.g. Asia/Jerusalem)", self.timezone))
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            send_per_minute: 10,
            send_per_hour: 120,
            send_per_chat_per_minute: 5,
            http_per_minute_per_ip: 240,
            auth_attempts_per_ip_per_15min: 10,
            auth_attempts_global_per_15min: 50,
            max_send_file_bytes: 64 * 1024 * 1024,
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            approval_ttl_secs: 24 * 3600,
            allow_private_url_fetch: false,
            groups_enabled: None,
            allow_mark_read: false,
            redact_ids: true,
            redact_phone_numbers: true,
            require_send_confirmation: true,
            send_confirmation_ttl_secs: 600,
        }
    }
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            max_download_bytes: 100 * 1024 * 1024,
            download_history_media: true,
            history_media_max_age_days: 90,
            download_concurrency: 4,
            signed_url_ttl_secs: 300,
            max_inline_image_bytes: 3_500_000,
            recovery_enabled: true,
            recovery_interval_secs: 5,
            recovery_daily_cap: 500,
            recovery_max_attempts: 3,
            recovery_offline_backoff_secs: 600,
            recovery_auto_max_age_days: 30,
        }
    }
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            url: None,
            url_file: None,
            secret: None,
            secret_file: None,
            disconnect_grace_secs: 60,
        }
    }
}

impl Default for InsightsConfig {
    fn default() -> Self {
        Self {
            timezone: "Asia/Jerusalem".into(),
            digest_default_chars: 20_000,
            digest_max_chars: 80_000,
        }
    }
}

/// ivrit.ai whisper-large-v3-turbo (Hebrew), q8_0. Byte-identical to
/// `whisper-quantize ggml-model.bin out.bin q8_0` (whisper.cpp 1.8.3) run on
/// the official `ivrit-ai/whisper-large-v3-turbo-ggml` f16 file.
pub const DEFAULT_MODEL_URL: &str = "https://huggingface.co/tagidu/ivrit-whisper-large-v3-turbo-ggml-quantized/resolve/main/ggml-ivrit-large-v3-turbo-q8_0.bin";
pub const DEFAULT_MODEL_SHA256: &str = "123a936e686b06d45b52dc1790251a1418841352ca94079ae643d57893ffc9a6";
pub const DEFAULT_MODEL_SIZE: u64 = 874_188_075;

impl Default for TranscriptionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            kinds: vec!["voice".into()],
            backlog_days: 30,
            max_duration_secs: 30 * 60,
            sync_timeout_secs: 90,
            sync_max_messages: 5,
            local_enabled: true,
            model_url: DEFAULT_MODEL_URL.into(),
            model_sha256: DEFAULT_MODEL_SHA256.into(),
            model_size: DEFAULT_MODEL_SIZE,
            model_path: None,
            threads: 0,
            language: "he".into(),
            beam_size: 5,
            unload_after_idle_secs: 900,
            google_api: "speech".into(),
            google_language: "he-IL".into(),
            google_model: String::new(),
            google_endpoint: "https://speech.googleapis.com".into(),
            google_concurrency: 2,
            gemini_model: "gemini-flash-latest".into(),
            gemini_endpoint: "https://generativelanguage.googleapis.com".into(),
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info,whatsapp_rust=warn,wacore=warn".into(),
            format: "text".into(),
        }
    }
}

/// Secrets resolved from inline values or files, validated once at startup.
pub struct Secrets {
    pub db_key: Zeroizing<String>,
    pub admin_password_hash: Option<String>,
    pub totp_secret: Option<Zeroizing<String>>,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<Zeroizing<String>>,
}

impl Config {
    /// Load configuration. `path` defaults to `$WAMCP_CONFIG`, then `./config.toml`
    /// or `/etc/whatsapp-mcp/config.toml` if present.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut figment = Figment::from(Serialized::defaults(Config::default()));
        let path = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("WAMCP_CONFIG").map(PathBuf::from))
            .or_else(|| {
                ["config.toml", "/etc/whatsapp-mcp/config.toml"]
                    .into_iter()
                    .map(PathBuf::from)
                    .find(|p| p.exists())
            });
        if let Some(path) = &path {
            if !path.exists() {
                bail!("config file {} does not exist", path.display());
            }
            figment = figment.merge(Toml::file(path));
        }
        figment = figment.merge(
            Env::prefixed("WAMCP_")
                .ignore(&["CONFIG", "BACKUP_PASSPHRASE"])
                .split("__")
                .map(|k| k.as_str().to_ascii_lowercase().into()),
        );
        let mut config: Config = figment.extract().context("invalid configuration")?;
        config.normalize();
        Ok(config)
    }

    fn normalize(&mut self) {
        while self.server.public_url.ends_with('/') {
            self.server.public_url.pop();
        }
        if let Some(u) = &mut self.server.admin_url {
            while u.ends_with('/') {
                u.pop();
            }
        }
    }

    /// Checks needed by `serve` (other commands only need storage settings).
    pub fn validate_for_serve(&self) -> Result<()> {
        let url = url::Url::parse(&self.server.public_url).with_context(|| {
            "server.public_url (WAMCP_SERVER__PUBLIC_URL) must be set to the public HTTPS URL"
        })?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if url.scheme() != "https" && !local {
            bail!("server.public_url must use https (got {})", self.server.public_url);
        }
        if url.path() != "/" || url.query().is_some() {
            bail!("server.public_url must be a bare origin without path or query");
        }
        if !self.server.control_listen.ip().is_loopback() {
            bail!("server.control_listen must be a loopback address");
        }
        if let Some(admin) = self.server.admin_listen
            && (admin == self.server.listen || admin == self.server.control_listen)
        {
            bail!("server.admin_listen must differ from server.listen and server.control_listen");
        }
        if let Some(u) = &self.server.admin_url {
            let parsed = url::Url::parse(u).context("server.admin_url is not a valid URL")?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.path() != "/" {
                bail!("server.admin_url must be a bare http(s) origin without path");
            }
        }
        if self.whatsapp.reconnect_initial_secs <= 0.0
            || self.whatsapp.reconnect_max_secs < self.whatsapp.reconnect_initial_secs
            || self.whatsapp.reconnect_multiplier < 1.0
        {
            bail!("invalid whatsapp reconnect backoff settings");
        }
        if self.limits.send_per_minute == 0
            || self.limits.send_per_hour == 0
            || self.limits.send_per_chat_per_minute == 0
            || self.limits.http_per_minute_per_ip == 0
            || self.limits.auth_attempts_per_ip_per_15min == 0
            || self.limits.auth_attempts_global_per_15min == 0
        {
            bail!("rate limits must be greater than zero");
        }
        if self.policy.send_confirmation_ttl_secs == 0 || self.policy.send_confirmation_ttl_secs > 24 * 3600 {
            bail!("policy.send_confirmation_ttl_secs must be between 1 and 86400");
        }
        if self.media.download_concurrency == 0 {
            bail!("media.download_concurrency must be greater than zero");
        }
        self.schedule.tz()?;
        if self.schedule.poll_secs == 0 || self.schedule.max_days_ahead == 0 {
            bail!("schedule.poll_secs and schedule.max_days_ahead must be greater than zero");
        }
        let h = &self.history;
        if h.pull_interval_secs == 0 || h.pull_timeout_secs == 0 || h.pull_max_attempts == 0 {
            bail!("history.pull_interval_secs, pull_timeout_secs and pull_max_attempts must be greater than zero");
        }
        if !(1..=500).contains(&h.pull_page_size) {
            bail!("history.pull_page_size must be between 1 and 500");
        }
        if self.media.recovery_interval_secs == 0 || self.media.recovery_max_attempts == 0 {
            bail!("media.recovery_interval_secs and media.recovery_max_attempts must be greater than zero");
        }
        if jiff::tz::TimeZone::get(&self.insights.timezone).is_err() {
            bail!("insights.timezone '{}' is not a known IANA time zone (e.g. Asia/Jerusalem, UTC)", self.insights.timezone);
        }
        if self.insights.digest_default_chars < 2_000
            || self.insights.digest_max_chars < self.insights.digest_default_chars
        {
            bail!("insights.digest_default_chars must be >= 2000 and <= insights.digest_max_chars");
        }
        self.transcription.validate()?;
        Ok(())
    }

    /// Where people should open the dashboard.
    pub fn admin_base_url(&self) -> &str {
        self.server.admin_url.as_deref().unwrap_or(&self.server.public_url)
    }

    pub fn public_host(&self) -> Option<String> {
        url::Url::parse(&self.server.public_url).ok().and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            })
        })
    }

    pub fn secrets(&self) -> Result<Secrets> {
        let db_key = read_secret(
            "storage.db_key",
            self.storage.db_key.as_deref(),
            self.storage.db_key_file.as_deref(),
        )?
        .context(
            "no database key: set WAMCP_STORAGE__DB_KEY or WAMCP_STORAGE__DB_KEY_FILE \
             (generate one with `whatsapp-mcp gen-key`)",
        )?;
        if db_key.chars().count() < 32 {
            bail!("the database key must be at least 32 characters");
        }
        let admin_password_hash = read_secret(
            "auth.admin_password_hash",
            self.auth.admin_password_hash.as_deref(),
            self.auth.admin_password_hash_file.as_deref(),
        )?
        .map(|s| s.to_string());
        let totp_secret = read_secret(
            "auth.totp_secret",
            self.auth.totp_secret.as_deref(),
            self.auth.totp_secret_file.as_deref(),
        )?;
        let webhook_url = read_secret(
            "webhook.url",
            self.webhook.url.as_deref(),
            self.webhook.url_file.as_deref(),
        )?
        .map(|s| s.to_string());
        let webhook_secret = read_secret(
            "webhook.secret",
            self.webhook.secret.as_deref(),
            self.webhook.secret_file.as_deref(),
        )?;
        Ok(Secrets {
            db_key,
            admin_password_hash,
            totp_secret,
            webhook_url,
            webhook_secret,
        })
    }
}

impl TranscriptionConfig {
    fn validate(&self) -> Result<()> {
        if self.google_concurrency == 0 || self.beam_size == 0 {
            bail!("transcription.google_concurrency and transcription.beam_size must be greater than zero");
        }
        if let Some(k) = self.kinds.iter().find(|k| !matches!(k.as_str(), "voice" | "audio")) {
            bail!("transcription.kinds: unknown kind '{k}' (use \"voice\" and/or \"audio\")");
        }
        let sha = &self.model_sha256;
        if !sha.is_empty() && (sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit())) {
            bail!("transcription.model_sha256 must be 64 hex characters (or empty)");
        }
        if !matches!(self.google_api.as_str(), "speech" | "gemini") {
            bail!("transcription.google_api must be \"speech\" or \"gemini\"");
        }
        let m = &self.gemini_model;
        if m.is_empty() || m.len() > 100 || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)) {
            bail!("transcription.gemini_model is not a valid model name");
        }
        for (name, u) in
            [("model_url", &self.model_url), ("google_endpoint", &self.google_endpoint), ("gemini_endpoint", &self.gemini_endpoint)]
        {
            let parsed = url::Url::parse(u).with_context(|| format!("transcription.{name} is not a valid URL"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                bail!("transcription.{name} must be an http(s) URL");
            }
        }
        Ok(())
    }

    /// Where the local model lives.
    pub fn model_file(&self, data_dir: &Path) -> PathBuf {
        if let Some(p) = &self.model_path {
            return p.clone();
        }
        let name = url::Url::parse(&self.model_url)
            .ok()
            .and_then(|u| u.path_segments().and_then(|mut s| s.next_back().map(str::to_string)))
            .filter(|n| {
                !n.is_empty() && !n.starts_with('.') && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            .unwrap_or_else(|| "whisper-model.bin".into());
        data_dir.join("models").join(name)
    }
}

fn read_secret(
    name: &str,
    inline: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    match (inline.filter(|s| !s.trim().is_empty()), file) {
        (Some(_), Some(_)) => bail!("set either {name} or {name}_file, not both"),
        (Some(v), None) => Ok(Some(Zeroizing::new(v.trim().to_string()))),
        (None, Some(path)) => {
            let raw = Zeroizing::new(
                std::fs::read_to_string(path)
                    .with_context(|| format!("reading {name}_file {}", path.display()))?,
            );
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("{name}_file {} is empty", path.display());
            }
            Ok(Some(Zeroizing::new(trimmed.to_string())))
        }
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = Config::default();
        assert_eq!(c.server.listen.port(), 8080);
        assert!(c.server.control_listen.ip().is_loopback());
        assert!(c.validate_for_serve().is_err(), "public_url is required");
    }

    #[test]
    fn validate_public_url() {
        let mut c = Config::default();
        c.server.public_url = "http://wa.example.com".into();
        assert!(c.validate_for_serve().is_err());
        c.server.public_url = "https://wa.example.com/path".into();
        assert!(c.validate_for_serve().is_err());
        c.server.public_url = "https://wa.example.com".into();
        c.validate_for_serve().unwrap();
        assert_eq!(c.public_host().as_deref(), Some("wa.example.com"));
        assert_eq!(c.admin_base_url(), "https://wa.example.com");
        c.server.admin_url = Some("https://admin.ts.net:8446".into());
        assert_eq!(c.admin_base_url(), "https://admin.ts.net:8446");
        c.validate_for_serve().unwrap();
        c.server.admin_url = Some("https://admin.ts.net/admin".into());
        assert!(c.validate_for_serve().is_err());
        c.server.admin_url = None;
        c.server.admin_listen = Some(c.server.listen);
        assert!(c.validate_for_serve().is_err());
    }

    #[test]
    fn example_config_parses() {
        let c: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::string(include_str!("../config.example.toml")))
            .extract()
            .unwrap();
        assert_eq!(c.server.public_url, "https://wa.example.com");
        assert_eq!(c.policy.groups_enabled, None);
        assert!(c.policy.redact_ids && c.policy.redact_phone_numbers && c.policy.require_send_confirmation);
        assert_eq!(c.schedule.timezone, "Asia/Jerusalem");
        assert_eq!(c.whatsapp.read_marker_ttl_days, 30);
        assert!(c.history.full_sync && c.history.full_sync_days == 3650 && c.history.windows_identity);
        assert_eq!(c.media.history_media_max_age_days, 90);
        c.validate_for_serve().unwrap();
        assert_eq!(c.transcription.model_sha256, DEFAULT_MODEL_SHA256);
        assert_eq!(c.transcription.model_url, DEFAULT_MODEL_URL);
    }

    #[test]
    fn transcription_settings() {
        let mut c = Config::default();
        c.server.public_url = "https://wa.example.com".into();
        c.validate_for_serve().unwrap();
        assert_eq!(
            c.transcription.model_file(Path::new("/var/lib/wamcp")),
            Path::new("/var/lib/wamcp/models/ggml-ivrit-large-v3-turbo-q8_0.bin")
        );
        c.transcription.model_url = "https://example.com/weird/..%2Fescape".into();
        assert_eq!(c.transcription.model_file(Path::new("/d")), Path::new("/d/models/whisper-model.bin"));
        c.transcription.model_path = Some("/models/mine.bin".into());
        assert_eq!(c.transcription.model_file(Path::new("/d")), Path::new("/models/mine.bin"));
        c.transcription.kinds = vec!["video".into()];
        assert!(c.validate_for_serve().is_err());
        c.transcription.kinds = vec!["voice".into(), "audio".into()];
        c.transcription.model_sha256 = "abc".into();
        assert!(c.validate_for_serve().is_err());
        c.transcription.model_sha256 = String::new();
        c.transcription.google_endpoint = "ftp://x".into();
        assert!(c.validate_for_serve().is_err());
    }

    #[test]
    fn legacy_groups_switch_still_parses() {
        let c: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::string("[policy]\ngroups_enabled = true\n"))
            .extract()
            .unwrap();
        assert_eq!(c.policy.groups_enabled, Some(true));
    }

    #[test]
    fn schedule_timezone_is_validated() {
        let mut c = Config::default();
        c.server.public_url = "https://wa.example.com".into();
        c.validate_for_serve().unwrap();
        c.schedule.timezone = "Mars/Olympus".into();
        assert!(c.validate_for_serve().is_err());
    }

    #[test]
    fn secret_file_and_inline_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("k");
        std::fs::write(&f, "  abc\n").unwrap();
        assert_eq!(read_secret("x", None, Some(&f)).unwrap().unwrap().as_str(), "abc");
        assert!(read_secret("x", Some("v"), Some(&f)).is_err());
        assert!(read_secret("x", Some("  "), None).unwrap().is_none());
    }
}
