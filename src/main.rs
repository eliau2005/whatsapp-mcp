//! whatsapp-mcp: a self-hosted WhatsApp MCP server for Claude.

mod access;
mod accounts;
mod admin;
mod app;
mod backup;
mod config;
mod control;
mod crypto;
mod db;
mod hebrew;
mod ident;
mod insights;
mod mcp;
mod media;
mod oauth;
mod policy;
mod ratelimit;
mod readsync;
mod redact;
mod schedule;
mod transcribe;
mod untrusted;
mod wa;
mod web;
mod webhook;

#[cfg(test)]
mod http_tests;


/// Version and build (commit) of this binary, e.g. "0.1.0 (a23c454e1f)".
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("WAMCP_BUILD"), ")");
use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use crate::app::AdminCredentials;
use crate::config::Config;
use crate::crypto::Keys;
use crate::db::Db;

#[derive(Parser)]
#[command(name = "whatsapp-mcp", version = VERSION, about = "Self-hosted WhatsApp MCP server for Claude")]
struct Cli {
    /// Path to the TOML config file (default: $WAMCP_CONFIG, ./config.toml, /etc/whatsapp-mcp/config.toml).
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (default).
    Serve,
    /// List the MCP tools Claude gets from this binary with this configuration.
    Tools,
    /// Link WhatsApp via QR code (default) or pairing code. Works with the server
    /// running (talks to it over the loopback control API) or stopped.
    Pair {
        /// Phone number (with country code) to request an 8-character pairing code instead of a QR code.
        #[arg(long)]
        phone: Option<String>,
        /// Account to pair (name, id or phone number); needed when there are several.
        #[arg(long)]
        account: Option<String>,
        /// Create a new account with this name and pair it.
        #[arg(long, conflicts_with = "account")]
        new_account: Option<String>,
    },
    /// Show the WhatsApp connection status of the running server (all accounts by default).
    Status {
        #[arg(long)]
        account: Option<String>,
    },
    /// Choose which group chats Claude may see: none (default), read or read_write.
    Groups {
        #[command(subcommand)]
        action: GroupsCmd,
        /// Account (name, id or phone number); needed when there are several.
        #[arg(long, global = true)]
        account: Option<String>,
    },
    /// Chats Claude must never see: never stored, shown or messaged.
    Exclude {
        #[command(subcommand)]
        action: ExcludeCmd,
        /// Account (name, id or phone number); needed when there are several.
        #[arg(long, global = true)]
        account: Option<String>,
    },
    /// Show chats with unread messages and the state of read synchronisation
    /// with the phone (works while the server runs).
    Unread {
        /// Maximum chats to list.
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Account (name, id or phone number); needed when there are several.
        #[arg(long)]
        account: Option<String>,
    },
    /// Manage numbers that may be messaged without prior history.
    Allowlist {
        #[command(subcommand)]
        action: AllowlistCmd,
        /// Account (name, id or phone number); needed when there are several.
        #[arg(long, global = true)]
        account: Option<String>,
    },
    /// Encrypted backups (the server registry and every account).
    Backup {
        #[command(subcommand)]
        action: BackupCmd,
    },
    /// Hash an admin password for `auth.admin_password_hash` (reads stdin or prompts).
    HashPassword,
    /// Generate a TOTP secret for `auth.totp_secret` and show it as a QR code.
    TotpSetup {
        #[arg(long, default_value = "admin")]
        account: String,
    },
    /// Read-only diagnostics.
    Diag {
        #[command(subcommand)]
        what: DiagCmd,
    },
    /// Generate a random master database key.
    GenKey,
    /// Exit 0 if the local server reports healthy (for container health checks).
    Healthcheck {
        /// Also require an active WhatsApp connection.
        #[arg(long)]
        require_connected: bool,
    },
}

#[derive(Subcommand)]
enum DiagCmd {
    /// Media download results per month: downloaded / failed / other, CDN 403
    /// vs 404/410, and whether failed links had expired (`oe=`).
    Media {
        /// Account (name, id or phone number); needed when there are several.
        #[arg(long)]
        account: Option<String>,
    },
}

#[derive(Subcommand)]
enum AllowlistCmd {
    Add {
        number: String,
        #[arg(long)]
        note: Option<String>,
    },
    Remove {
        number: String,
    },
    List,
}

#[derive(Subcommand)]
enum GroupsCmd {
    /// List known groups with their access level (optionally filtered by name).
    List {
        /// Only groups whose name or JID contains this text.
        filter: Option<String>,
    },
    /// Set a group's access level.
    Set {
        /// Group JID (`...@g.us`) or its exact / unique name.
        group: String,
        #[arg(value_parser = ["none", "read", "read_write"])]
        level: String,
    },
}

#[derive(Subcommand)]
enum ExcludeCmd {
    /// Exclude a chat and permanently delete everything stored for it.
    Add {
        /// Phone number (with country code) or JID (person or group).
        chat: String,
        #[arg(long)]
        note: Option<String>,
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Stop excluding a chat (deleted data does not come back).
    Remove { chat: String },
    List,
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Write an encrypted backup (safe while the server runs).
    Create {
        /// Output file (default: <data_dir>/backups/whatsapp-mcp-<timestamp>.wamcp).
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Encrypt with a passphrase (prompted, or from $WAMCP_BACKUP_PASSPHRASE) instead of the database key.
        #[arg(long)]
        passphrase: bool,
    },
    /// Restore a backup into the data directory (stop the server first).
    Restore {
        input: PathBuf,
        /// Replace existing data (moved aside to <data_dir>/pre-restore-*).
        #[arg(long)]
        force: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Serve);
    match command {
        Command::HashPassword => return hash_password(),
        Command::TotpSetup { account } => return totp_setup(&account),
        Command::GenKey => {
            println!("{}", crypto::generate_master_key());
            return Ok(());
        }
        _ => {}
    }
    let config = Config::load(cli.config.as_deref())?;
    init_tracing(&config);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        match command {
            Command::Serve => serve(config).await,
            Command::Pair { phone, account, new_account } => pair(config, phone, account, new_account).await,
            Command::Status { account } => status(config, account).await,
            Command::Groups { action, account } => groups(config, action, account.as_deref()),
            Command::Exclude { action, account } => exclude(config, action, account.as_deref()),
            Command::Allowlist { action, account } => allowlist(config, action, account.as_deref()),
            Command::Unread { limit, json, account } => unread(config, limit, json, account.as_deref()),
            Command::Backup { action } => backup_cmd(config, action),
            Command::Diag { what: DiagCmd::Media { account } } => diag_media(config, account.as_deref()),
            Command::Tools => {
                println!("whatsapp-mcp {VERSION}");
                let names = mcp::exposed_tools(&config);
                println!("{} tools exposed to Claude:", names.len());
                for n in &names {
                    println!("  {n}");
                }
                if config.policy.require_send_confirmation {
                    println!("Sending is two-step (prepare_send, then confirm_send); send_message and send_file are not exposed.");
                } else {
                    println!("WARNING: policy.require_send_confirmation = false: send_message and send_file send directly.");
                }
                Ok(())
            }
            Command::Healthcheck { require_connected } => healthcheck(config, require_connected).await,
            Command::HashPassword | Command::TotpSetup { .. } | Command::GenKey => unreachable!(),
        }
    })
}

fn init_tracing(config: &Config) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("RUST_LOG").unwrap_or_else(|_| EnvFilter::new(&config.logging.level));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if config.logging.format == "json" {
        builder.json().init();
    } else {
        builder.init();
    }
}

fn data_dir(config: &Config) -> Result<PathBuf> {
    let dir = config.storage.data_dir.clone();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating data dir {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

/// Exclusive lock on the data directory: one process owns the WhatsApp session.
fn try_lock(dir: &Path) -> Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// The server registry, for CLI commands. When the server is not running the
/// data directory is migrated/initialised first (as the server would).
fn open_registry_cli(config: &Config, keys: &Keys) -> Result<Db> {
    let dir = data_dir(config)?;
    match try_lock(&dir)? {
        Some(_lock) => accounts::open_registry(&dir, keys),
        None => Db::open_server(&dir.join(accounts::SERVER_DB), &keys.server_db),
    }
}

/// The message database of the account a CLI command names.
fn open_account_cli(config: &Config, keys: &Keys, account: Option<&str>) -> Result<(accounts::AccountRow, Db)> {
    let server = open_registry_cli(config, keys)?;
    let row = server.with(|c| accounts::resolve(c, account))?;
    let db = accounts::open_account_db(&data_dir(config)?, keys, &row)?;
    Ok((row, db))
}

fn totp_from_secret(secret: totp_rs::Secret, account: &str) -> Result<totp_rs::Totp> {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("WhatsApp MCP"))
        .with_account_name(account)
        .build()
        .map_err(|e| anyhow::anyhow!("invalid TOTP secret: {e:?}"))
}

fn build_totp(secret_b32: &str) -> Result<totp_rs::Totp> {
    let secret = totp_rs::Secret::try_from_base32(secret_b32.replace(' ', "").to_uppercase())
        .map_err(|e| anyhow::anyhow!("auth.totp_secret is not valid base32: {e:?}"))?;
    totp_from_secret(secret, "admin")
}

async fn serve(config: Config) -> Result<()> {
    config.validate_for_serve()?;
    let secrets = config.secrets()?;
    let dir = data_dir(&config)?;
    let _lock = try_lock(&dir)?.context(
        "another whatsapp-mcp process is using this data directory (only one instance may own the WhatsApp session)",
    )?;
    let keys = Keys::derive(&secrets.db_key);
    let config = Arc::new(config);

    let webhook = webhook::Webhook::new(
        secrets.webhook_url.clone(),
        secrets.webhook_secret.clone(),
        config.server.public_url.clone(),
    );
    let admin = AdminCredentials {
        password_hash: secrets.admin_password_hash.clone(),
        totp: secrets.totp_secret.as_deref().map(|s| build_totp(s)).transpose()?,
    };
    if let Some(h) = &admin.password_hash {
        argon2::PasswordHash::new(h).map_err(|e| anyhow::anyhow!("auth.admin_password_hash is not a valid PHC hash: {e}"))?;
    }
    if !admin.configured() {
        tracing::warn!(
            "admin password and/or TOTP secret not configured: the dashboard and OAuth consent are disabled \
             (run `whatsapp-mcp hash-password` and `whatsapp-mcp totp-setup`)"
        );
    }

    let shutdown = CancellationToken::new();
    // Server registry (migrating a single-account data directory) and one
    // WhatsApp runtime per account.
    let app = accounts::bootstrap(config.clone(), keys, webhook, admin, shutdown.clone()).await?;

    // Scheduled messages (every account).
    schedule::spawn(app.clone(), shutdown.clone());
    // Voice-note transcription: one worker per account (accounts added later
    // start theirs in `App::add_account`).
    app.start_transcription(shutdown.clone());

    // Periodic limiter cleanup.
    {
        let app = app.clone();
        let token = shutdown.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(600));
            loop {
                tokio::select! { _ = t.tick() => {}, _ = token.cancelled() => return }
                app.http_limiter.cleanup();
                app.auth_ip_limiter.cleanup();
            }
        });
    }

    let control_token = control::write_token(&dir)?;
    let control_listener = tokio::net::TcpListener::bind(config.server.control_listen)
        .await
        .with_context(|| format!("binding control listener {}", config.server.control_listen))?;
    let control_router = control::router(app.clone(), control_token);
    let ct = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(control_listener, control_router)
            .with_graceful_shutdown(async move { ct.cancelled().await })
            .await;
    });

    if let Some(admin_addr) = config.server.admin_listen {
        let admin_listener = tokio::net::TcpListener::bind(admin_addr)
            .await
            .with_context(|| format!("binding admin listener {admin_addr}"))?;
        let admin_router = web::admin_router(app.clone());
        let at = shutdown.clone();
        tokio::spawn(async move {
            let _ = axum::serve(admin_listener, admin_router.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move { at.cancelled().await })
                .await;
        });
        tracing::info!(listen = %admin_addr, "admin dashboard on a separate listener (not exposed on the public one)");
    }

    let listener = tokio::net::TcpListener::bind(config.server.listen)
        .await
        .with_context(|| format!("binding {}", config.server.listen))?;
    tracing::info!(
        listen = %config.server.listen,
        public_url = %config.server.public_url,
        "whatsapp-mcp {} ready; MCP endpoint {}/mcp, dashboard {}/admin",
        VERSION,
        config.server.public_url,
        config.admin_base_url()
    );
    let tools = mcp::exposed_tools(&config);
    tracing::info!(
        two_step_sending = config.policy.require_send_confirmation,
        "{} MCP tools exposed: {}",
        tools.len(),
        tools.join(", ")
    );
    let router = web::router(app.clone(), shutdown.clone());
    let sd = shutdown.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown requested");
        sd.cancel();
    });
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown({
            let s = shutdown.clone();
            async move { s.cancelled().await }
        })
        .await?;
    shutdown.cancel();
    app.stop_accounts().await;
    let _ = std::fs::remove_file(control::token_path(&dir));
    tracing::info!("bye");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

fn print_qr(code: &str) {
    use qrcode::render::unicode::Dense1x2;
    if let Ok(qr) = qrcode::QrCode::new(code.as_bytes()) {
        let s = qr
            .render::<Dense1x2>()
            .dark_color(Dense1x2::Light)
            .light_color(Dense1x2::Dark)
            .quiet_zone(true)
            .build();
        println!("\n{s}\n");
    }
}

/// Follow pairing progress and print QR codes / pairing codes until linked.
async fn follow_pairing<F, Fut>(mut get_status: F, deadline: Duration) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<wa::WaStatus>>,
{
    let start = tokio::time::Instant::now();
    let mut last_qr = None;
    let mut last_code = None;
    let mut last_err = None;
    loop {
        let s = get_status().await?;
        if s.state == wa::ConnState::Connected || (s.state == wa::ConnState::Connecting && s.phone.is_some() && last_qr.is_some()) {
            println!("✅ Linked as +{}.", s.phone.unwrap_or_default());
            return Ok(());
        }
        if s.qr.is_some() && s.qr != last_qr {
            println!("Scan with WhatsApp → Settings → Linked devices → Link a device:");
            print_qr(s.qr.as_deref().unwrap_or_default());
            last_qr = s.qr.clone();
        }
        if s.pair_code.is_some() && s.pair_code != last_code {
            let c = s.pair_code.clone().unwrap_or_default();
            let pretty = if c.len() == 8 { format!("{}-{}", &c[..4], &c[4..]) } else { c };
            println!("Pairing code: {pretty}\nOn your phone: Linked devices → Link a device → Link with phone number instead.");
            last_code = s.pair_code.clone();
        }
        if s.last_error.is_some() && s.last_error != last_err {
            eprintln!("⚠ {}", s.last_error.clone().unwrap_or_default());
            last_err = s.last_error.clone();
        }
        if matches!(s.state, wa::ConnState::NeedsPairing) && last_qr.is_some() {
            bail!("pairing timed out; run the command again");
        }
        if start.elapsed() > deadline {
            bail!("pairing did not complete in time");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn pair(config: Config, phone: Option<String>, account: Option<String>, new_account: Option<String>) -> Result<()> {
    let dir = data_dir(&config)?;
    let lock = try_lock(&dir)?;
    if lock.is_none() {
        // Server is running: drive it over the control API.
        let client = control::ControlClient::new(config.server.control_listen, &dir)?;
        let account = match &new_account {
            Some(label) => {
                let id = client.create_account(label).await?;
                println!("Created account '{label}' (id {id}).");
                Some(id)
            }
            None => account,
        };
        let account = account.as_deref();
        match &phone {
            Some(p) => {
                client.pair_code(account, p).await?;
            }
            None => client.pair_qr(account).await?,
        }
        return follow_pairing(|| client.status(account), Duration::from_secs(600)).await;
    }
    // Standalone: run the account's WhatsApp client just for pairing + initial sync.
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let mut config = config;
    if config.server.public_url.is_empty() {
        config.server.public_url = "http://localhost".into();
    }
    let config = Arc::new(config);
    let server = accounts::open_registry(&dir, &keys)?;
    let row = match &new_account {
        Some(label) => {
            let row = server.with(|c| accounts::create(c, label))?;
            println!("Created account '{}' (id {}).", row.label, row.id);
            row
        }
        None => server.with(|c| accounts::resolve(c, account.as_deref()))?,
    };
    let shutdown = CancellationToken::new();
    let starter = accounts::Starter {
        cfg: config,
        keys,
        webhook: webhook::Webhook::disabled(),
        data_dir: dir.clone(),
        server,
        shutdown: shutdown.clone(),
    };
    let (acct, runtime) = starter.start(&row).await?;
    let (wa, db) = (acct.wa.clone(), acct.db.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;
    if wa.status().phone.is_some() {
        println!(
            "Account '{}' is already linked (+{}). Unlink it from the dashboard first to pair again.",
            row.label,
            wa.status().phone.unwrap_or_default()
        );
        runtime.stop().await;
        return Ok(());
    }
    match &phone {
        Some(p) => {
            wa.start_code_pairing(p).await?;
        }
        None => wa.start_qr_pairing().await?,
    }
    let w = wa.clone();
    let result = follow_pairing(|| { let s = w.status(); async move { Ok(s) } }, Duration::from_secs(600)).await;
    if result.is_ok() {
        // WhatsApp sends the chat history only once, right after linking: wait for it.
        println!("Receiving initial history (keep this running; it stops when the sync goes quiet)…");
        let mut last = 0i64;
        let mut quiet = 0;
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let n = db.call(|c| Ok(db::stats(c)?.messages)).await.unwrap_or(0);
            if n == last {
                quiet += 1;
            } else {
                quiet = 0;
                last = n;
                print!("\r{n} messages stored");
                let _ = std::io::stdout().flush();
            }
            if quiet >= 20 {
                break;
            }
        }
        println!("\nDone. Start the server now.");
    }
    drop(acct);
    runtime.stop().await;
    result
}

fn status_json(s: &wa::WaStatus) -> serde_json::Value {
    serde_json::json!({
        "state": s.state,
        "phone": s.phone.as_ref().map(|p| format!("+{p}")),
        "last_connected_at": s.last_connected_at,
        "last_disconnected_at": s.last_disconnected_at,
        "last_error": s.last_error,
    })
}

async fn status(config: Config, account: Option<String>) -> Result<()> {
    let dir = data_dir(&config)?;
    if try_lock(&dir)?.is_some() {
        println!("The server is not running.");
        return Ok(());
    }
    let client = control::ControlClient::new(config.server.control_listen, &dir)?;
    let out = match account {
        Some(a) => status_json(&client.status(Some(&a)).await?),
        None => serde_json::Value::Array(
            client
                .accounts()
                .await?
                .iter()
                .map(|a| {
                    let mut v = status_json(&a.status);
                    v["account"] = serde_json::json!(a.label);
                    v["id"] = serde_json::json!(a.id);
                    v
                })
                .collect(),
        ),
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn groups(config: Config, action: GroupsCmd, account: Option<&str>) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let (row, db) = open_account_cli(&config, &keys, account)?;
    db.with(|c| {
        access::retire_legacy_group_switch(c, config.policy.groups_enabled)?;
        match action {
            GroupsCmd::List { filter } => {
                let groups = access::list_groups(c, filter.as_deref())?;
                if groups.is_empty() {
                    println!("No groups known yet.");
                }
                for g in groups {
                    println!(
                        "{:<10}  {:<40}  {:>7}  {:<20}  {}",
                        g.level.as_str(),
                        g.jid,
                        g.participants.map(|n| format!("{n} ppl")).unwrap_or_default(),
                        g.last_message_at.map(mcp::fmt_ts).unwrap_or_default(),
                        g.name.unwrap_or_default()
                    );
                }
            }
            GroupsCmd::Set { group, level } => {
                let jid = access::resolve_group(c, &group)?;
                let level = access::GroupLevel::parse(&level)?;
                let previous = access::set_group_level(c, &jid, level, "cli")?;
                println!("{jid}: {previous} -> {level}");
            }
        }
        println!("(account: {})", row.label);
        Ok(())
    })
}

fn unread(config: Config, limit: i64, as_json: bool, account: Option<&str>) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let (_row, db) = open_account_cli(&config, &keys, account)?;
    let o = db.with(|c| readsync::overview(c, limit.max(1)))?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&o)?);
        return Ok(());
    }
    let ts = |t: Option<i64>| t.map(mcp::fmt_ts).unwrap_or_else(|| "-".into());
    println!("{} chat(s) with {} unread message(s)\n", o.unread_chats, o.unread_messages);
    println!("{:<34} {:>6}  {:<24} {:<24} name", "chat", "unread", "oldest unread", "read on phone up to");
    for c in &o.chats {
        println!(
            "{:<34} {:>6}  {:<24} {:<24} {}",
            c.jid,
            c.unread,
            ts(c.oldest_unread_at),
            ts(c.read_until),
            c.name.as_deref().unwrap_or("")
        );
    }
    println!("\nRead sync:");
    println!("  reads waiting for their message: {}", o.markers_waiting);
    println!("  reads known by message id:       {}", o.markers_applied);
    println!("  event counters:                  {}", o.counters);
    for (label, v) in [
        ("last read receipt from the phone", &o.last_self_receipt),
        ("last chat read/unread (app state)", &o.last_app_state_read),
        ("last app-state sync failure", &o.last_app_state_failure),
    ] {
        match v {
            Some(v) => println!("  {label}: {} {}", ts(v["at"].as_i64()), v),
            None => println!("  {label}: never"),
        }
    }
    Ok(())
}

fn exclude(config: Config, action: ExcludeCmd, account: Option<&str>) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let dir = data_dir(&config)?;
    let (row, db) = open_account_cli(&config, &keys, account)?;
    let account_keys = keys.account(&row.id, row.key_scheme);
    match action {
        ExcludeCmd::Add { chat, note, yes } => {
            let jid = ident::normalize_recipient(&chat)?;
            if !yes {
                if !std::io::stdin().is_terminal() {
                    bail!("excluding deletes stored data for {jid}; pass --yes to confirm");
                }
                print!("Exclude {jid} and permanently delete its stored messages and media? [y/N] ");
                std::io::stdout().flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    println!("Cancelled.");
                    return Ok(());
                }
            }
            let media = media::MediaStore::new(
                &accounts::account_dir(&dir, &row.id),
                account_keys.media.clone(),
                keys.url_signing.clone(),
                String::new(),
            )?;
            let report = db.with(|c| access::exclude_chat(c, &jid, note.as_deref(), "cli"))?;
            let files = db.with(|c| access::sweep_trash(c, &media))?;
            println!(
                "Excluded {jid}. Deleted {} messages, {} chat entries, {} contacts, {} files; cancelled {} pending approvals, {} unconfirmed sends and {} scheduled messages.",
                report.messages, report.chats, report.contacts, files, report.pending_sends, report.staged_sends, report.scheduled
            );
        }
        ExcludeCmd::Remove { chat } => {
            let jid = ident::normalize_recipient(&chat)?;
            if db.with(|c| access::include_chat(c, &jid, "cli"))? {
                println!("{jid} is no longer excluded (new messages will be stored again).");
            } else {
                println!("{jid} was not excluded.");
            }
        }
        ExcludeCmd::List => {
            for e in db.with(|c| access::list_exclusions(c))? {
                println!("{}\t{}\t{}", e.jid, mcp::fmt_ts(e.added_at), e.note.unwrap_or_default());
            }
        }
    }
    Ok(())
}

fn allowlist(config: Config, action: AllowlistCmd, account: Option<&str>) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let (_row, db) = open_account_cli(&config, &keys, account)?;
    db.with(|c| {
        match action {
            AllowlistCmd::Add { number, note } => {
                let jid = ident::normalize_recipient(&number)?;
                db::allowlist_add(c, &jid, note.as_deref(), "cli")?;
                db::audit(c, "cli", "allowlist_add", Some(&jid), None, "ok", &serde_json::json!({}))?;
                println!("Added {jid}");
            }
            AllowlistCmd::Remove { number } => {
                let jid = ident::normalize_recipient(&number)?;
                if db::allowlist_remove(c, &jid)? {
                    db::audit(c, "cli", "allowlist_remove", Some(&jid), None, "ok", &serde_json::json!({}))?;
                    println!("Removed {jid}");
                } else {
                    println!("{jid} was not on the allowlist");
                }
            }
            AllowlistCmd::List => {
                for e in db::allowlist_list(c)? {
                    println!("{}\t{}", e.jid, e.note.unwrap_or_default());
                }
                for e in &config.policy.allowlist {
                    println!("{e}\t(config file)");
                }
            }
        }
        Ok(())
    })
}

/// `diag media`: read-only report on the account database (safe while the server runs).
fn diag_media(config: Config, account: Option<&str>) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let (row, db) = open_account_cli(&config, &keys, account)?;
    println!("account: {}", row.label);
    db.with(|c| {
        let report = wa::recovery::diag_media(c, db::now())?;
        print!("{}", wa::recovery::render_diag(&report));
        println!("\nmedia by status:");
        for (status, n) in db::media_status_counts(c)? {
            println!("{n:>8}  {status}");
        }
        let p = db::recovery_progress(c)?;
        println!(
            "\nrecovery queue: {} waiting ({} deferred), {} re-upload requests in the last 24h",
            p.waiting, p.deferred, p.reupload_requests_24h
        );
        if let Some(b) = p.batch_started_at {
            println!(
                "since {}: {} recovered, {} unavailable, {} failed",
                mcp::fmt_ts(b),
                p.recovered,
                p.unavailable,
                p.failed
            );
        }
        Ok(())
    })
}

fn read_passphrase(confirm: bool) -> Result<String> {
    if let Ok(p) = std::env::var("WAMCP_BACKUP_PASSPHRASE")
        && !p.is_empty()
    {
        return Ok(p);
    }
    let p = rpassword::prompt_password("Backup passphrase: ")?;
    if p.chars().count() < 12 {
        bail!("use a passphrase of at least 12 characters");
    }
    if confirm && rpassword::prompt_password("Repeat passphrase: ")? != p {
        bail!("passphrases do not match");
    }
    Ok(p)
}

fn backup_cmd(config: Config, action: BackupCmd) -> Result<()> {
    let secrets = config.secrets()?;
    let keys = Keys::derive(&secrets.db_key);
    let dir = data_dir(&config)?;
    match action {
        BackupCmd::Create { output, passphrase } => {
            if !dir.join(accounts::SERVER_DB).exists() && !dir.join(backup::MESSAGES_DB).exists() {
                bail!("no database found in {}", dir.display());
            }
            // Migrates a single-account layout first when the server is stopped.
            drop(open_registry_cli(&config, &keys)?);
            let output = match output {
                Some(o) => o,
                None => {
                    let b = dir.join("backups");
                    std::fs::create_dir_all(&b)?;
                    b.join(format!("whatsapp-mcp-{}.wamcp", chrono::Utc::now().format("%Y%m%dT%H%M%SZ")))
                }
            };
            let pass = passphrase.then(|| read_passphrase(true)).transpose()?;
            let s = backup::create(&dir, &keys, &output, pass.as_deref())?;
            println!(
                "Backup written to {} ({} account(s), {} media files).",
                output.display(),
                s.accounts,
                s.media_files
            );
            if pass.is_none() {
                println!("It is encrypted with a key derived from your database key: keep that key safe, you need it to restore.");
            }
        }
        BackupCmd::Restore { input, force } => {
            let _lock = try_lock(&dir)?.context("stop the server before restoring")?;
            let pass = if backup::needs_passphrase(&input)? { Some(read_passphrase(false)?) } else { None };
            let moved = backup::restore(&dir, &keys, &input, pass.as_deref(), force)?;
            println!("Restored into {}.", dir.display());
            if !moved.as_os_str().is_empty() {
                println!("Previous data moved to {}.", moved.display());
            }
        }
    }
    Ok(())
}

fn hash_password() -> Result<()> {
    use argon2::password_hash::PasswordHasher;
    let stdin = std::io::stdin();
    let password = if stdin.is_terminal() {
        let p = rpassword::prompt_password("Admin password: ")?;
        if rpassword::prompt_password("Repeat password: ")? != p {
            bail!("passwords do not match");
        }
        p
    } else {
        let mut s = String::new();
        stdin.read_line(&mut s)?;
        s.trim_end_matches(['\r', '\n']).to_string()
    };
    if password.chars().count() < 12 {
        bail!("use a password of at least 12 characters");
    }
    let hash = argon2::Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing failed: {e}"))?;
    println!("{hash}");
    Ok(())
}

fn totp_setup(account: &str) -> Result<()> {
    let secret = totp_rs::Secret::generate();
    let b32 = secret.to_base32();
    let totp = totp_from_secret(secret, account)?;
    let url = totp.to_url().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    println!("Add this to your authenticator app (scan the QR code or enter the secret):");
    print_qr(&url);
    println!("Secret: {b32}\notpauth URL: {url}\n");
    println!("Then configure it as auth.totp_secret (or WAMCP_AUTH__TOTP_SECRET / a *_file secret).");
    Ok(())
}

async fn healthcheck(config: Config, require_connected: bool) -> Result<()> {
    let mut addr = config.server.listen;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { [127, 0, 0, 1].into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
    }
    let url = format!(
        "http://{addr}/health{}",
        if require_connected { "?require_connected=1" } else { "" }
    );
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?
        .get(&url)
        .send()
        .await
        .context("server not reachable")?;
    let ok = resp.status().is_success();
    println!("{}", resp.text().await.unwrap_or_default());
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}
