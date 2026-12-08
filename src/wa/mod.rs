//! WhatsApp connection manager: one linked device, supervised with
//! exponential-backoff reconnects, pairing via QR or pairing code, and
//! persistence of every incoming/outgoing message (plus eager media download).

pub mod convert;
pub mod recovery;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use whatsapp_rust::ConnectAdmission;
use whatsapp_rust::download::{DownloadLimits, DownloadParams};
use whatsapp_rust::pair_code::PairCodeOptions;
use whatsapp_rust::prelude::*;
use whatsapp_rust::store::{SqliteDatabase, SqliteDatabaseConfig};
use whatsapp_rust::upload::UploadOptions;
use whatsapp_rust::wacore::download::MediaType;

use crate::config::Config;
use crate::crypto::{Key32, sqlcipher_key_pragma};
use crate::db::{self, Db, NewMessage};
use crate::media::MediaStore;
use crate::webhook::Webhook;
use convert::Extracted;
use recovery::{Mode, queue_decision};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnState {
    Starting,
    NeedsPairing,
    Pairing,
    Connecting,
    Connected,
    Disconnected,
    LoggedOut,
}

impl ConnState {
    /// The state as shown to people (`needs_pairing`, `connected`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::NeedsPairing => "needs_pairing",
            Self::Pairing => "pairing",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::LoggedOut => "logged_out",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaStatus {
    pub state: ConnState,
    pub phone: Option<String>,
    pub qr: Option<String>,
    pub pair_code: Option<String>,
    pub pairing_expires_at: Option<i64>,
    pub last_connected_at: Option<i64>,
    pub last_disconnected_at: Option<i64>,
    pub last_error: Option<String>,
    pub reconnect_attempt: u32,
}

impl Default for WaStatus {
    fn default() -> Self {
        Self {
            state: ConnState::Starting,
            phone: None,
            qr: None,
            pair_code: None,
            pairing_expires_at: None,
            last_connected_at: None,
            last_disconnected_at: None,
            last_error: None,
            reconnect_attempt: 0,
        }
    }
}

enum Command {
    PairQr(oneshot::Sender<Result<()>>),
    PairCode(String, oneshot::Sender<Result<String>>),
    Reconnect,
    Unlink(oneshot::Sender<Result<()>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    LoggedOut,
    QrExhausted,
}

/// A message to quote when replying.
#[derive(Debug, Clone)]
pub struct QuoteRef {
    pub id: String,
    pub sender_jid: Option<String>,
    pub raw: Option<Vec<u8>>,
}

/// A file to send.
pub struct OutgoingFile {
    pub data: Vec<u8>,
    pub mime: String,
    pub file_name: Option<String>,
    pub caption: Option<String>,
    pub as_document: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SentInfo {
    pub message_id: String,
    pub chat_jid: String,
    pub timestamp: i64,
}

#[derive(Clone)]
pub struct Wa {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: Arc<Config>,
    db: Db,
    media: Arc<MediaStore>,
    webhook: Webhook,
    session_db: SqliteDatabase,
    status: watch::Sender<WaStatus>,
    client: RwLock<Option<Arc<Client>>>,
    cmd_tx: mpsc::UnboundedSender<Command>,
    stop_tx: mpsc::UnboundedSender<StopReason>,
    event_tx: mpsc::UnboundedSender<Arc<Event>>,
    media_tx: mpsc::UnboundedSender<i64>,
    failures: Arc<AtomicU32>,
    disconnect_gen: AtomicU64,
    disconnect_notified: AtomicBool,
    group_fetch: StdMutex<HashSet<String>>,
    media_inflight: StdMutex<HashSet<i64>>,
    lid_backfill_running: AtomicBool,
    /// Spacing / daily cap of re-upload requests to the phone.
    reupload_limiter: StdMutex<recovery::Limiter>,
    /// Wakes the recovery queue when something was queued.
    recovery_wake: Notify,
}

/// Raw event handler: runs inline on the dispatch path, so we only enqueue
/// (lossless, ordered) and process on our own task.
struct Forwarder(mpsc::UnboundedSender<Arc<Event>>);

impl EventHandler for Forwarder {
    fn handle_event(&self, event: Arc<Event>) {
        let _ = self.0.send(event);
    }
}

/// Exponential backoff with jitter, consulted by the client's run loop before
/// every dial. The failure counter resets on `Connected`.
struct Backoff {
    failures: Arc<AtomicU32>,
    initial: f64,
    max: f64,
    multiplier: f64,
}

impl Backoff {
    fn delay_for(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let exp = self.initial * self.multiplier.powi(failures.min(64) as i32 - 1);
        let base = exp.min(self.max);
        let jitter = 0.8 + rand::random::<f64>() * 0.4;
        Duration::from_secs_f64((base * jitter).min(self.max))
    }
}

impl ConnectAdmission for Backoff {
    fn delay(&self) -> Duration {
        let n = self.failures.fetch_add(1, Ordering::SeqCst);
        let d = self.delay_for(n);
        if !d.is_zero() {
            tracing::info!(attempt = n, delay_secs = d.as_secs_f64(), "reconnect backoff");
        }
        d
    }
}

/// Open the whatsapp-rust session store inside its own SQLCipher database.
pub async fn open_session_db(path: &std::path::Path, key: &Key32) -> Result<SqliteDatabase> {
    let pragma = sqlcipher_key_pragma(key);
    let config = SqliteDatabaseConfig::default().with_connection_init(move |conn| {
        use diesel::RunQueryDsl;
        diesel::sql_query(pragma.as_str()).execute(conn)?;
        diesel::sql_query("SELECT count(*) FROM sqlite_master;").execute(conn)?;
        Ok(())
    });
    let url = path.to_str().context("non-UTF-8 data path")?;
    SqliteDatabase::open(url, config).await.map_err(|e| {
        anyhow!("cannot open WhatsApp session store {url}: {e} (wrong database key?)")
    })
}

impl Wa {
    pub async fn start(
        cfg: Arc<Config>,
        db: Db,
        media: Arc<MediaStore>,
        webhook: Webhook,
        session_db: SqliteDatabase,
        shutdown: CancellationToken,
    ) -> Result<(Self, tokio::task::JoinHandle<()>)> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (media_tx, media_rx) = mpsc::unbounded_channel();
        let (status, _) = watch::channel(WaStatus::default());
        let (interval, cap) = (cfg.media.recovery_interval_secs, cfg.media.recovery_daily_cap);
        let history = db
            .call(|c| {
                let interrupted = db::reset_interrupted_reuploads(c)?;
                if interrupted > 0 {
                    tracing::info!(interrupted, "media re-upload requests interrupted by the restart marked failed");
                }
                db::reupload_times_since(c, db::now() - 86_400)
            })
            .await?;
        let inner = Arc::new(Inner {
            cfg,
            db,
            media,
            webhook,
            session_db,
            status,
            client: RwLock::new(None),
            cmd_tx,
            stop_tx,
            event_tx,
            media_tx,
            failures: Arc::new(AtomicU32::new(0)),
            disconnect_gen: AtomicU64::new(0),
            disconnect_notified: AtomicBool::new(false),
            group_fetch: StdMutex::new(HashSet::new()),
            media_inflight: StdMutex::new(HashSet::new()),
            lid_backfill_running: AtomicBool::new(false),
            reupload_limiter: StdMutex::new(recovery::Limiter::new(interval, cap, history)),
            recovery_wake: Notify::new(),
        });
        tokio::spawn(inner.clone().event_loop(event_rx));
        tokio::spawn(inner.clone().media_worker(media_rx));
        tokio::spawn(inner.clone().housekeeping(shutdown.clone()));
        tokio::spawn(inner.clone().recovery_worker(shutdown.clone()));
        let supervisor = tokio::spawn(inner.clone().supervise(cmd_rx, stop_rx, shutdown));
        Ok((Self { inner }, supervisor))
    }

    pub fn status(&self) -> WaStatus {
        self.inner.status.borrow().clone()
    }

    /// Follow status changes.
    pub fn subscribe(&self) -> watch::Receiver<WaStatus> {
        self.inner.status.subscribe()
    }

    pub async fn start_qr_pairing(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .cmd_tx
            .send(Command::PairQr(tx))
            .map_err(|_| anyhow!("WhatsApp supervisor is not running"))?;
        rx.await.context("pairing request dropped")?
    }

    pub async fn start_code_pairing(&self, phone: &str) -> Result<String> {
        let digits = crate::ident::phone_digits(phone)?;
        let (tx, rx) = oneshot::channel();
        self.inner
            .cmd_tx
            .send(Command::PairCode(digits, tx))
            .map_err(|_| anyhow!("WhatsApp supervisor is not running"))?;
        tokio::time::timeout(Duration::from_secs(90), rx)
            .await
            .context("timed out waiting for a pairing code")?
            .context("pairing request dropped")?
    }

    pub fn reconnect(&self) {
        let _ = self.inner.cmd_tx.send(Command::Reconnect);
    }

    /// Log out the linked device on WhatsApp and wipe the local session keys.
    pub async fn unlink(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .cmd_tx
            .send(Command::Unlink(tx))
            .map_err(|_| anyhow!("WhatsApp supervisor is not running"))?;
        rx.await.context("unlink request dropped")?
    }

    fn connected_client(&self) -> Result<Arc<Client>> {
        self.inner.connected_client()
    }

    /// Other JIDs that address the same person (phone number <-> LID).
    pub async fn alternate_jids(&self, jid: &str) -> Vec<String> {
        let mut out = vec![jid.to_string()];
        if let Ok(parsed) = jid.parse::<Jid>()
            && let Some(client) = self.inner.client()
            && let Ok(Some(entry)) = client.get_lid_pn_entry(&parsed).await
        {
            out.push(format!("{}@{}", entry.lid, crate::ident::LID_SERVER));
            out.push(format!("{}@{}", entry.phone_number, crate::ident::PN_SERVER));
        }
        let lookup = jid.to_string();
        if let Ok(Some(c)) = self
            .inner
            .db
            .call(move |c| db::get_contact(c, &lookup))
            .await
        {
            if let Some(p) = c.phone {
                out.push(format!("{p}@{}", crate::ident::PN_SERVER));
            }
            if let Some(l) = c.lid {
                out.push(format!("{l}@{}", crate::ident::LID_SERVER));
            }
            out.push(c.jid);
        }
        out.sort();
        out.dedup();
        out
    }

    /// The JID under which a chat with `target` is stored (LID chats are
    /// matched by their phone-number alias).
    pub async fn storage_chat_jid(&self, target: &str) -> String {
        let t = target.to_string();
        match self
            .inner
            .db
            .call(move |c| Ok(db::get_chat(c, &t)?.map(|ch| ch.jid).unwrap_or(db::canonical_jid(c, &t)?)))
            .await
        {
            Ok(jid) => jid,
            Err(_) => target.to_string(),
        }
    }

    pub async fn send_text(
        &self,
        to: &str,
        text: &str,
        quote: Option<QuoteRef>,
    ) -> Result<SentInfo> {
        let client = self.connected_client()?;
        let jid: Jid = to.parse().map_err(|e| anyhow!("invalid JID {to}: {e:?}"))?;
        let message = match &quote {
            None => wa::Message::text(text),
            Some(q) => {
                let mut m = wa::Message::default();
                m.extended_text_message = MessageField::some({
                    let mut t = wa::message::ExtendedTextMessage::default();
                    t.text = Some(text.to_string());
                    t.context_info = MessageField::some(context_for(q));
                    t
                });
                m
            }
        };
        let result = client
            .send_message(jid, message)
            .await
            .map_err(|e| anyhow!("send failed: {e}"))?;
        let chat = self.storage_chat_jid(to).await;
        let ts = db::now();
        let new = NewMessage {
            chat_jid: chat.clone(),
            id: result.message_id.to_string(),
            sender_jid: client.pn().map(|j| j.to_non_ad_string()),
            sender_name: Some("me".into()),
            from_me: true,
            ts,
            kind: "text".into(),
            text: Some(text.to_string()),
            quoted_id: quote.map(|q| q.id),
            is_read: true,
            source: "sent".into(),
            ..Default::default()
        };
        self.inner.db.call(move |c| db::insert_message(c, &new)).await?;
        Ok(SentInfo {
            message_id: result.message_id.to_string(),
            chat_jid: chat,
            timestamp: ts,
        })
    }

    pub async fn send_file(&self, to: &str, file: OutgoingFile, quote: Option<QuoteRef>) -> Result<SentInfo> {
        let OutgoingFile { data, mime, file_name, caption, as_document } = file;
        let (mime, file_name, caption) = (mime.as_str(), file_name.as_deref(), caption.as_deref());
        let client = self.connected_client()?;
        let jid: Jid = to.parse().map_err(|e| anyhow!("invalid JID {to}: {e:?}"))?;
        let essence = mime.split(';').next().unwrap_or(mime).trim().to_ascii_lowercase();
        let kind = if as_document {
            "document"
        } else if matches!(essence.as_str(), "image/jpeg" | "image/png") {
            "image"
        } else if matches!(essence.as_str(), "video/mp4" | "video/3gpp") {
            "video"
        } else if essence.starts_with("audio/") {
            "audio"
        } else {
            "document"
        };
        let media_type = match kind {
            "image" => MediaType::Image,
            "video" => MediaType::Video,
            "audio" => MediaType::Audio,
            _ => MediaType::Document,
        };
        let up = client
            .upload(data.clone(), media_type, UploadOptions::default())
            .await
            .map_err(|e| anyhow!("media upload failed: {e}"))?;
        let ctx = quote.as_ref().map(context_for);
        let caption_s = caption.map(str::to_string).filter(|c| !c.is_empty());
        let mut message = wa::Message::default();
        match kind {
            "image" => {
                let mut i = wa::message::ImageMessage::default();
                i.url = Some(up.url.clone());
                i.direct_path = Some(up.direct_path.clone());
                i.media_key = Some(up.media_key.to_vec());
                i.file_enc_sha256 = Some(up.file_enc_sha256.to_vec());
                i.file_sha256 = Some(up.file_sha256.to_vec());
                i.file_length = Some(up.file_length);
                i.media_key_timestamp = Some(up.media_key_timestamp);
                i.mimetype = Some(essence.clone());
                i.caption = caption_s.clone();
                if let Some(ctx) = ctx {
                    i.context_info = MessageField::some(ctx);
                }
                message.image_message = MessageField::some(i);
            }
            "video" => {
                let mut v = wa::message::VideoMessage::default();
                v.url = Some(up.url.clone());
                v.direct_path = Some(up.direct_path.clone());
                v.media_key = Some(up.media_key.to_vec());
                v.file_enc_sha256 = Some(up.file_enc_sha256.to_vec());
                v.file_sha256 = Some(up.file_sha256.to_vec());
                v.file_length = Some(up.file_length);
                v.media_key_timestamp = Some(up.media_key_timestamp);
                v.mimetype = Some(essence.clone());
                v.caption = caption_s.clone();
                v.streaming_sidecar = up.streaming_sidecar.clone();
                if let Some(ctx) = ctx {
                    v.context_info = MessageField::some(ctx);
                }
                message.video_message = MessageField::some(v);
            }
            "audio" => {
                let mut a = wa::message::AudioMessage::default();
                a.url = Some(up.url.clone());
                a.direct_path = Some(up.direct_path.clone());
                a.media_key = Some(up.media_key.to_vec());
                a.file_enc_sha256 = Some(up.file_enc_sha256.to_vec());
                a.file_sha256 = Some(up.file_sha256.to_vec());
                a.file_length = Some(up.file_length);
                a.media_key_timestamp = Some(up.media_key_timestamp);
                a.mimetype = Some(mime.to_string());
                a.streaming_sidecar = up.streaming_sidecar.clone();
                if let Some(ctx) = ctx {
                    a.context_info = MessageField::some(ctx);
                }
                message.audio_message = MessageField::some(a);
            }
            _ => {
                let mut d = wa::message::DocumentMessage::default();
                d.url = Some(up.url.clone());
                d.direct_path = Some(up.direct_path.clone());
                d.media_key = Some(up.media_key.to_vec());
                d.file_enc_sha256 = Some(up.file_enc_sha256.to_vec());
                d.file_sha256 = Some(up.file_sha256.to_vec());
                d.file_length = Some(up.file_length);
                d.media_key_timestamp = Some(up.media_key_timestamp);
                d.mimetype = Some(essence.clone());
                let name = file_name
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("file.{}", crate::media::extension_for(&essence)));
                d.file_name = Some(name.clone());
                d.title = Some(name);
                d.caption = caption_s.clone();
                if let Some(ctx) = ctx {
                    d.context_info = MessageField::some(ctx);
                }
                message.document_message = MessageField::some(d);
            }
        }
        let raw = message.encode_to_vec();
        let result = client
            .send_message(jid, message)
            .await
            .map_err(|e| anyhow!("send failed: {e}"))?;
        let chat = self.storage_chat_jid(to).await;
        let ts = db::now();
        let size = data.len() as i64;
        let (path, sha) = self.inner.media.put(data).await?;
        let text = match (kind, &caption_s, file_name) {
            ("document", Some(c), Some(f)) => Some(format!("{c}\n[file: {f}]")),
            ("document", None, Some(f)) => Some(format!("[file: {f}]")),
            (_, c, _) => c.clone(),
        };
        let new = NewMessage {
            chat_jid: chat.clone(),
            id: result.message_id.to_string(),
            sender_jid: client.pn().map(|j| j.to_non_ad_string()),
            sender_name: Some("me".into()),
            from_me: true,
            ts,
            kind: kind.into(),
            text,
            quoted_id: quote.map(|q| q.id),
            media_mime: Some(essence),
            media_file_name: file_name.map(str::to_string),
            media_size: Some(size),
            media_status: Some("downloaded".into()),
            raw: Some(raw),
            is_read: true,
            source: "sent".into(),
        };
        let rowid = self.inner.db.call(move |c| db::insert_message(c, &new)).await?;
        if let Some(rowid) = rowid {
            self.inner
                .db
                .call(move |c| {
                    db::set_media_result(c, rowid, "downloaded", Some(&path), Some(&sha), Some(size), None)
                })
                .await?;
        }
        Ok(SentInfo {
            message_id: result.message_id.to_string(),
            chat_jid: chat,
            timestamp: ts,
        })
    }

    /// Send read receipts. Each item is (chat as addressed on the wire, message
    /// id, sender as addressed on the wire); receipts must go to the address the
    /// message actually used, which may be a LID even if it is stored under a phone number.
    pub async fn mark_read(&self, items: Vec<(String, String, Option<String>)>) -> Result<()> {
        let client = self.connected_client()?;
        let mut grouped: std::collections::BTreeMap<(String, Option<String>), Vec<String>> = Default::default();
        for (chat, id, sender) in items {
            let sender = if crate::ident::is_group(&chat) { sender } else { None };
            grouped.entry((chat, sender)).or_default().push(id);
        }
        let mut chats = std::collections::BTreeSet::new();
        for ((chat, sender), ids) in grouped {
            let chat_jid: Jid = chat.parse().map_err(|e| anyhow!("invalid JID {chat}: {e:?}"))?;
            let sender_jid = match &sender {
                Some(s) => Some(s.parse::<Jid>().map_err(|e| anyhow!("invalid sender JID {s}: {e:?}"))?),
                None => None,
            };
            let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            client
                .mark_as_read(&chat_jid, sender_jid.as_ref(), &refs)
                .await
                .map_err(|e| anyhow!("sending read receipts failed: {e}"))?;
            chats.insert(chat);
        }
        // Sync the "read" state to the user's other devices (best effort).
        for chat in chats {
            let Ok(chat_jid) = chat.parse::<Jid>() else { continue };
            if let Err(e) = client.chat_actions().mark_chat_as_read(&chat_jid, true, None).await {
                tracing::debug!(error = %e, "mark_chat_as_read app-state sync failed");
            }
        }
        Ok(())
    }

    /// Whether the client is connected right now (sends would be attempted).
    pub fn is_connected(&self) -> bool {
        self.inner.connected_client().is_ok()
    }

    /// Re-fetch the app-state collections that carry chat read/unread marks
    /// as a snapshot, replaying every `markChatAsRead` (admin repair tool).
    pub async fn resync_app_state(&self) -> Result<String> {
        use whatsapp_rust::WAPatchName;
        use whatsapp_rust::AppStateResyncMode;
        let client = self.connected_client()?;
        let report = client
            .resync_app_state(
                [WAPatchName::Regular, WAPatchName::RegularLow, WAPatchName::RegularHigh],
                AppStateResyncMode::Snapshot,
            )
            .await
            .map_err(|e| anyhow!("app-state resync failed: {e}"))?;
        Ok(format!(
            "synced: {:?}; fatal: {:?}; retryable: {:?}; skipped: {:?}",
            report.synced, report.fatal, report.retryable, report.skipped
        ))
    }

    /// Run the event handler on one event (tests drive read sync through it).
    #[cfg(test)]
    pub async fn handle_event_for_test(&self, event: Event) -> Result<()> {
        self.inner.process_event(Arc::new(event)).await
    }

    /// Download (or retry) a message's media right now. If the CDN copy is
    /// gone, the phone is asked to re-upload it (waits up to about a minute).
    pub async fn download_media_now(&self, rowid: i64) -> Result<()> {
        self.inner.recover_media(rowid, Mode::OnDemand).await
    }

    /// Put failed media into the background recovery queue.
    pub async fn queue_media_recovery(&self, sel: db::RecoverySelection) -> Result<db::QueueReport> {
        let report = self.inner.db.call(move |c| db::queue_media_recovery(c, &sel)).await?;
        if report.queued > 0 {
            self.inner.recovery_wake.notify_one();
        }
        Ok(report)
    }

    /// Queue progress and limits, for `retry_media` and the dashboard.
    pub async fn media_recovery_status(&self) -> Result<RecoveryStatus> {
        let progress = self.inner.db.call(|c| db::recovery_progress(c)).await?;
        let now = db::now();
        let (used_24h, paused_until) = {
            let mut l = self.inner.reupload_limiter.lock().unwrap_or_else(|e| e.into_inner());
            (l.used_24h(now), l.paused_until(now))
        };
        let m = &self.inner.cfg.media;
        Ok(RecoveryStatus {
            progress,
            enabled: m.recovery_enabled,
            connected: self.inner.status.borrow().state == ConnState::Connected,
            paused_until,
            interval_secs: m.recovery_interval_secs,
            daily_cap: m.recovery_daily_cap,
            used_24h,
        })
    }
}

/// State of the media recovery queue.
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryStatus {
    pub progress: db::RecoveryProgress,
    pub enabled: bool,
    pub connected: bool,
    /// The queue is paused (the phone did not answer) until this time.
    pub paused_until: Option<i64>,
    pub interval_secs: u64,
    pub daily_cap: u32,
    /// Re-upload requests in the last 24 hours.
    pub used_24h: usize,
}

impl RecoveryStatus {
    /// One-paragraph summary for people and Claude.
    pub fn summary(&self) -> String {
        let p = &self.progress;
        let mut s = format!(
            "Recovery queue: {} waiting ({} deferred after a failed try), {} waiting for the phone now.",
            p.waiting, p.deferred, p.in_progress
        );
        if let Some(b) = p.batch_started_at {
            s.push_str(&format!(
                " Since {}: {} recovered, {} unavailable (no longer on the phone), {} failed.",
                crate::mcp::fmt_ts(b),
                p.recovered,
                p.unavailable,
                p.failed
            ));
        }
        s.push_str(&format!(
            " Rate: at most one re-upload request every {}s and {} per day ({} used in the last 24h).",
            self.interval_secs, self.daily_cap, self.used_24h
        ));
        if !self.enabled {
            s.push_str(
                " The background queue is DISABLED (media.recovery_enabled = false); only download_media recovers files.",
            );
        } else if !self.connected {
            s.push_str(" WhatsApp is not connected: the queue resumes when it is.");
        } else if let Some(t) = self.paused_until {
            s.push_str(&format!(
                " Paused until {}: the phone did not answer (it must be online).",
                crate::mcp::fmt_ts(t)
            ));
        }
        s
    }
}

/// [`recovery::MediaBackend`] backed by the live WhatsApp client.
struct LiveBackend<'a> {
    inner: &'a Inner,
    client: &'a Client,
    rowid: i64,
    background: bool,
}

impl recovery::MediaBackend for LiveBackend<'_> {
    async fn download(&self, source: recovery::Source<'_>, max: u64) -> Result<Vec<u8>, recovery::FetchError> {
        use recovery::{FetchError, Source};
        let limits = DownloadLimits::new(max + 64 * 1024, max);
        let result = match source {
            Source::Original(message) => {
                let d = convert::downloadable(message)
                    .ok_or_else(|| FetchError::Unusable("the message has no downloadable media".into()))?;
                self.client.download(d, limits).await
            }
            Source::Reuploaded { direct_path, info } => {
                let (Some(key), Some(sha)) = (info.media_key, info.file_sha256.as_deref()) else {
                    return Err(FetchError::Unusable("no media key".into()));
                };
                let params =
                    DownloadParams::reupload(direct_path, &key, sha, info.file_length.unwrap_or(0), info.media_type)
                        .map_err(|e| FetchError::Unusable(e.to_string()))?;
                self.client.download(&params, limits).await
            }
        };
        result.map_err(|e| recovery::classify_download_error(&e))
    }

    async fn before_reupload(&self) -> Result<(), String> {
        use recovery::Gate;
        let mut waited = 0;
        loop {
            let gate = {
                let mut l = self.inner.reupload_limiter.lock().unwrap_or_else(|e| e.into_inner());
                l.try_acquire(db::now(), self.background)
            };
            match gate {
                Gate::Ready => break,
                Gate::Wait(s) if waited + s <= 120 => {
                    waited += s;
                    tokio::time::sleep(Duration::from_secs(s.max(1) as u64)).await;
                }
                Gate::Wait(_) => return Err("too many re-upload requests right now; try again shortly".into()),
                Gate::CapReached { until } => {
                    return Err(format!(
                        "daily limit of re-upload requests reached (next slot {})",
                        crate::mcp::fmt_ts(until)
                    ));
                }
                Gate::Paused { until } => {
                    return Err(format!(
                        "recovery paused until {}: the phone did not answer recently",
                        crate::mcp::fmt_ts(until)
                    ));
                }
            }
        }
        let rowid = self.rowid;
        self.inner
            .db
            .call(move |c| db::mark_reupload_requested(c, rowid))
            .await
            .map_err(|e| e.to_string())
    }

    async fn request_reupload(
        &self,
        target: &recovery::ReuploadTarget,
        media_key: &[u8; 32],
    ) -> Result<recovery::ReuploadReply, recovery::ReuploadFailure> {
        use recovery::{ReuploadFailure, ReuploadReply};
        use whatsapp_rust::{MediaReuploadError, MediaReuploadPhase, MediaReuploadRequest, MediaRetryResult};
        let (chat, sender) = target.jids().map_err(ReuploadFailure::Other)?;
        let id = MessageId::new(&target.id).map_err(|e| ReuploadFailure::Other(e.to_string()))?;
        let message_ref = MessageRef::new(&chat, id, sender.as_ref(), target.from_me)
            .map_err(|e| ReuploadFailure::Other(e.to_string()))?;
        let request = MediaReuploadRequest { target: message_ref, media_key };
        tracing::debug!(rowid = self.rowid, chat = %target.chat, "asking the phone to re-upload media");
        match self.client.media_reupload().request(&request).await {
            Ok(MediaRetryResult::Success { direct_path, .. }) => Ok(ReuploadReply::Ready { direct_path }),
            Ok(MediaRetryResult::NotFound) => Ok(ReuploadReply::NotFound),
            Ok(MediaRetryResult::GeneralError) => Ok(ReuploadReply::GeneralError),
            Ok(MediaRetryResult::DecryptionError) => Ok(ReuploadReply::DecryptionError),
            Err(e @ MediaReuploadError::Timeout { phase: MediaReuploadPhase::Notification }) => {
                Err(ReuploadFailure::PhoneOffline(e.to_string()))
            }
            Err(e) => Err(ReuploadFailure::Other(e.to_string())),
        }
    }
}

fn context_for(q: &QuoteRef) -> wa::ContextInfo {
    let mut c = wa::ContextInfo::default();
    c.stanza_id = Some(q.id.clone());
    c.participant = q.sender_jid.clone();
    if let Some(raw) = &q.raw
        && let Ok(m) = <wa::Message as ProtoMessage>::decode(&mut raw.as_slice())
    {
        c.quoted_message = MessageField::from_box(m.prepare_for_quote());
    }
    c
}

impl Inner {
    fn client(&self) -> Option<Arc<Client>> {
        self.client.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_client(&self, c: Option<Arc<Client>>) {
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = c;
    }

    fn connected_client(&self) -> Result<Arc<Client>> {
        let status = self.status.borrow().state;
        match (self.client(), status) {
            (Some(c), ConnState::Connected) => Ok(c),
            (_, ConnState::NeedsPairing | ConnState::LoggedOut) => {
                bail!("WhatsApp is not linked: pair the device from the admin dashboard or the `pair` command")
            }
            _ => bail!("WhatsApp is not connected right now (state: {status:?}); it reconnects automatically, try again shortly"),
        }
    }

    fn update(&self, f: impl FnOnce(&mut WaStatus)) {
        self.status.send_modify(f);
    }

    fn backoff(&self) -> Backoff {
        Backoff {
            failures: self.failures.clone(),
            initial: self.cfg.whatsapp.reconnect_initial_secs,
            max: self.cfg.whatsapp.reconnect_max_secs,
            multiplier: self.cfg.whatsapp.reconnect_multiplier,
        }
    }

    async fn build_bot(&self) -> Result<Bot> {
        let mut builder = Bot::builder()
            .with_backend(self.session_db.store(1))
            .with_event_handler(Forwarder(self.event_tx.clone()))
            .with_connect_admission(self.backoff());
        if self.cfg.whatsapp.skip_history_sync {
            builder = builder.skip_history_sync();
        }
        builder
            .build()
            .await
            .map_err(|e| anyhow!("building WhatsApp client: {e}"))
    }

    async fn supervise(
        self: Arc<Self>,
        mut cmd_rx: mpsc::UnboundedReceiver<Command>,
        mut stop_rx: mpsc::UnboundedReceiver<StopReason>,
        shutdown: CancellationToken,
    ) {
        let mut pending_pair: Option<Command> = None;
        let mut announced_unpaired = false;
        let mut rebuild_failures: u32 = 0;
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            let bot = match self.build_bot().await {
                Ok(b) => b,
                Err(e) => {
                    rebuild_failures += 1;
                    let delay = self.backoff().delay_for(rebuild_failures);
                    tracing::error!(error = %e, retry_in = ?delay, "cannot start WhatsApp client");
                    self.update(|s| s.last_error = Some(e.to_string()));
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = shutdown.cancelled() => return,
                    }
                    continue;
                }
            };
            let client = bot.client();
            let paired = client.pn().is_some();

            if !paired && pending_pair.is_none() {
                drop(bot);
                self.update(|s| {
                    s.state = ConnState::NeedsPairing;
                    s.qr = None;
                    s.pair_code = None;
                    s.phone = None;
                });
                if !announced_unpaired {
                    announced_unpaired = true;
                    tracing::warn!("WhatsApp is not linked; start pairing from /admin or with `whatsapp-mcp pair`");
                    self.webhook.notify(
                        "pairing_required",
                        "WhatsApp is not linked. Pair the device from the admin dashboard.",
                        serde_json::json!({}),
                    );
                }
                tokio::select! {
                    cmd = cmd_rx.recv() => match cmd {
                        None => return,
                        Some(Command::Reconnect) => continue,
                        Some(Command::Unlink(reply)) => { let _ = reply.send(Ok(())); continue; }
                        Some(cmd @ (Command::PairQr(_) | Command::PairCode(..))) => { pending_pair = Some(cmd); continue; }
                    },
                    _ = shutdown.cancelled() => return,
                }
            }

            while stop_rx.try_recv().is_ok() {}
            self.set_client(Some(client.clone()));
            self.update(|s| {
                s.state = if paired { ConnState::Connecting } else { ConnState::Pairing };
                s.phone = client.pn().map(|j| j.user.to_string());
                s.last_error = None;
            });
            let mut handle = bot.spawn();

            if !paired {
                match pending_pair.take() {
                    Some(Command::PairQr(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(Command::PairCode(phone, reply)) => {
                        self.clone().spawn_pair_code(client.clone(), phone, reply);
                    }
                    _ => {}
                }
                self.update(|s| s.pairing_expires_at = Some(db::now() + 300));
            }

            enum Exit {
                Finished,
                Stopped(StopReason),
                Unlinked,
                Shutdown,
            }
            let exit = loop {
                tokio::select! {
                    _ = &mut handle => break Exit::Finished,
                    reason = stop_rx.recv() => {
                        if let Some(reason) = reason { break Exit::Stopped(reason); }
                    }
                    cmd = cmd_rx.recv() => match cmd {
                        None => break Exit::Shutdown,
                        Some(Command::Reconnect) => {
                            self.failures.store(0, Ordering::SeqCst);
                            client.reconnect_immediately().await;
                        }
                        Some(Command::PairQr(reply)) => {
                            let _ = reply.send(if client.pn().is_some() {
                                Err(anyhow!("WhatsApp is already linked; unlink it first to pair again"))
                            } else {
                                Ok(())
                            });
                        }
                        Some(Command::PairCode(phone, reply)) => {
                            if client.pn().is_some() {
                                let _ = reply.send(Err(anyhow!("WhatsApp is already linked; unlink it first to pair again")));
                            } else {
                                self.clone().spawn_pair_code(client.clone(), phone, reply);
                            }
                        }
                        Some(Command::Unlink(reply)) => {
                            let report = client.logout().await;
                            tracing::info!(?report, "logged out from WhatsApp");
                            let _ = reply.send(Ok(()));
                            break Exit::Unlinked;
                        }
                    },
                    _ = shutdown.cancelled() => break Exit::Shutdown,
                }
            };

            let report = handle.shutdown().await;
            tracing::debug!(?report, "WhatsApp client stopped");
            self.set_client(None);
            match exit {
                Exit::Shutdown => {
                    self.update(|s| s.state = ConnState::Disconnected);
                    return;
                }
                Exit::Stopped(StopReason::LoggedOut) | Exit::Unlinked => {
                    if let Err(e) = self.session_db.reset_device(1).await {
                        tracing::error!(error = %e, "failed to wipe WhatsApp session after logout");
                    }
                    self.update(|s| {
                        s.state = ConnState::LoggedOut;
                        s.phone = None;
                        s.qr = None;
                        s.pair_code = None;
                    });
                    announced_unpaired = true; // the logged_out webhook already said so
                    rebuild_failures = 0;
                }
                Exit::Stopped(StopReason::QrExhausted) => {
                    self.update(|s| {
                        s.state = ConnState::NeedsPairing;
                        s.qr = None;
                        s.pair_code = None;
                        s.last_error = Some("pairing timed out; start pairing again".into());
                    });
                }
                Exit::Finished => {
                    rebuild_failures += 1;
                    let delay = self.backoff().delay_for(rebuild_failures);
                    tracing::warn!(retry_in = ?delay, "WhatsApp run loop ended; restarting");
                    self.update(|s| {
                        s.state = ConnState::Disconnected;
                        s.reconnect_attempt = rebuild_failures;
                    });
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = shutdown.cancelled() => return,
                    }
                }
            }
        }
    }

    fn spawn_pair_code(
        self: Arc<Self>,
        client: Arc<Client>,
        phone: String,
        reply: oneshot::Sender<Result<String>>,
    ) {
        tokio::spawn(async move {
            let result = async {
                client
                    .wait_for_socket_ready(Duration::from_secs(45))
                    .await
                    .map_err(|e| anyhow!("could not reach WhatsApp: {e}"))?;
                client.cancel_pair_code().await;
                let opts = PairCodeOptions {
                    phone_number: phone,
                    show_push_notification: true,
                    ..Default::default()
                };
                client
                    .pair_with_code(opts)
                    .await
                    .map_err(|e| anyhow!("pairing code request failed: {e}"))
            }
            .await;
            if let Ok(code) = &result {
                self.update(|s| {
                    s.pair_code = Some(code.clone());
                    s.state = ConnState::Pairing;
                });
            }
            let _ = reply.send(result);
        });
    }

    async fn housekeeping(self: Arc<Self>, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.cancelled() => return,
            }
            let ttl = self.cfg.whatsapp.read_marker_ttl_days as i64 * 86_400;
            if let Ok(n) = self.db.call(move |c| crate::readsync::prune_markers(c, ttl)).await
                && n > 0
            {
                tracing::debug!(pruned = n, "expired read markers");
            }
            if let Ok(files) = self.db.call(|c| db::expire_pending(c)).await {
                for f in files {
                    self.media.remove_staged(&f);
                }
            }
            // Unconfirmed two-step sends (audited) and files of purged chats.
            let expired = self
                .db
                .call(|c| {
                    let rows = db::expire_staged(c)?;
                    for (target, _) in &rows {
                        db::audit(c, "system", "confirm_send", Some(target), None, "expired", &serde_json::json!({}))?;
                    }
                    Ok(rows)
                })
                .await;
            for f in expired.unwrap_or_default().into_iter().filter_map(|(_, f)| f) {
                self.media.remove_staged(&f);
            }
            let media = self.media.clone();
            if let Err(e) = self.db.call(move |c| crate::access::sweep_trash(c, &media)).await {
                tracing::warn!(error = %e, "deleting purged media failed");
            }
            if self.status.borrow().state == ConnState::Connected {
                self.enqueue_pending_media().await;
            }
        }
    }

    async fn enqueue_pending_media(&self) {
        if let Ok(rows) = self.db.call(|c| db::pending_media(c, 500)).await {
            for r in rows {
                let _ = self.media_tx.send(r);
            }
        }
    }

    async fn media_worker(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<i64>) {
        let sem = Arc::new(Semaphore::new(self.cfg.media.download_concurrency));
        while let Some(rowid) = rx.recv().await {
            {
                let mut inflight = self.media_inflight.lock().unwrap_or_else(|e| e.into_inner());
                if !inflight.insert(rowid) {
                    continue;
                }
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                return;
            };
            let inner = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if inner.status.borrow().state == ConnState::Connected
                    && let Err(e) = inner.recover_media(rowid, Mode::Eager).await
                {
                    tracing::warn!(rowid, error = %e, "media download failed");
                }
                inner
                    .media_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&rowid);
            });
        }
    }

    /// Download a message's media (see [`Mode`]), record the result and keep
    /// the recovery queue up to date.
    async fn recover_media(self: &Arc<Self>, rowid: i64, mode: Mode) -> Result<()> {
        let client = self.connected_client()?;
        let job = self
            .db
            .call(move |c| db::media_job(c, rowid))
            .await?
            .context("message not found")?;
        if job.row.media_status.is_none() {
            bail!("this message has no media");
        }
        let (_, queue_attempts) = self
            .db
            .call(move |c| db::begin_media_attempt(c, rowid, mode == Mode::Background))
            .await?;
        let message = job
            .raw
            .as_deref()
            .and_then(|raw| <wa::Message as ProtoMessage>::decode(&mut &raw[..]).ok());
        let outcome = match &message {
            None => recovery::Outcome::Failed {
                error: "no download information was stored for this message".into(),
                retry: recovery::Retry::Never,
            },
            Some(message) => {
                let target = recovery::ReuploadTarget::from_row(&job.row);
                let target = match target.jids() {
                    Ok(_) => Some(target),
                    Err(e) => {
                        tracing::debug!(rowid, error = %e, "cannot address a re-upload request");
                        None
                    }
                };
                let backend = LiveBackend { inner: self, client: &client, rowid, background: mode == Mode::Background };
                let max = self.cfg.media.max_download_bytes;
                recovery::recover(&backend, message, target.as_ref(), mode != Mode::Eager, max, db::now()).await
            }
        };
        self.apply_outcome(&job, mode, queue_attempts, outcome).await
    }

    async fn apply_outcome(
        &self,
        job: &db::MediaJob,
        mode: Mode,
        queue_attempts: i64,
        outcome: recovery::Outcome,
    ) -> Result<()> {
        use recovery::{Outcome, Retry};
        let rowid = job.row.rowid;
        let (status, error, retry) = match outcome {
            Outcome::Downloaded { bytes, via_reupload } => {
                self.store_downloaded(rowid, bytes).await?;
                if via_reupload {
                    tracing::info!(rowid, "media recovered: the phone re-uploaded it");
                }
                return Ok(());
            }
            Outcome::TooLarge(e) => ("too_large", e, Retry::Never),
            Outcome::Unavailable(e) => ("unavailable", e, Retry::Never),
            Outcome::Failed { error, retry } => ("failed", error, retry),
        };
        let now = db::now();
        let m = &self.cfg.media;
        let queue = queue_decision(mode, retry, queue_attempts, m.recovery_max_attempts, now);
        let auto_enqueue = mode == Mode::Eager
            && retry != Retry::Never
            && m.recovery_enabled
            && m.recovery_auto_max_age_days > 0
            && job.row.ts >= now - i64::from(m.recovery_auto_max_age_days) * 86_400;
        if retry == Retry::PhoneOffline {
            let mut l = self.reupload_limiter.lock().unwrap_or_else(|e| e.into_inner());
            l.pause_until(now + m.recovery_offline_backoff_secs as i64);
        }
        let e = error.clone();
        let queued = self
            .db
            .call(move |c| {
                db::set_media_result(c, rowid, status, None, None, None, Some(&e))?;
                if let Some(after) = queue {
                    db::set_recovery_retry(c, rowid, after)?;
                }
                if auto_enqueue {
                    return db::enqueue_media_recovery(c, rowid);
                }
                Ok(false)
            })
            .await?;
        if queued {
            self.recovery_wake.notify_one();
        }
        Err(anyhow!("{error}"))
    }

    /// The single place where a media download completes: the file is stored
    /// (encrypted) and the message marked `downloaded`. Post-download
    /// processing (e.g. voice transcription) hooks in here.
    async fn store_downloaded(&self, rowid: i64, bytes: Vec<u8>) -> Result<()> {
        let size = bytes.len() as i64;
        let (path, sha) = self.media.put(bytes).await?;
        self.db
            .call(move |c| {
                db::set_media_result(c, rowid, "downloaded", Some(&path), Some(&sha), Some(size), None)?;
                db::set_recovery_retry(c, rowid, None)
            })
            .await?;
        tracing::debug!(rowid, size, "media stored");
        Ok(())
    }

    /// Background recovery queue: newest first, one message at a time, only
    /// while connected, re-upload requests spaced and capped by the limiter.
    async fn recovery_worker(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            let wait = self.recovery_step().await;
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.recovery_wake.notified() => {}
                _ = shutdown.cancelled() => return,
            }
        }
    }

    /// Work on one queued message if allowed; returns how long to wait before the next step.
    async fn recovery_step(self: &Arc<Self>) -> Duration {
        if !self.cfg.media.recovery_enabled {
            return Duration::from_secs(3600);
        }
        if self.status.borrow().state != ConnState::Connected {
            return Duration::from_secs(15);
        }
        let now = db::now();
        let gate = {
            let mut l = self.reupload_limiter.lock().unwrap_or_else(|e| e.into_inner());
            l.check(now, true)
        };
        match gate {
            recovery::Gate::Ready => {}
            recovery::Gate::Wait(s) => return Duration::from_secs(s.max(1) as u64),
            recovery::Gate::CapReached { until } | recovery::Gate::Paused { until } => {
                return Duration::from_secs((until - now).clamp(1, 600) as u64);
            }
        }
        let skip: Vec<i64> = self.media_inflight.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().collect();
        let next = match self.db.call(move |c| db::next_media_recovery(c, now, &skip)).await {
            Ok(Some(rowid)) => rowid,
            Ok(None) => return Duration::from_secs(60),
            Err(e) => {
                tracing::error!(error = %e, "media recovery queue");
                return Duration::from_secs(60);
            }
        };
        if !self.media_inflight.lock().unwrap_or_else(|e| e.into_inner()).insert(next) {
            return Duration::from_secs(1);
        }
        match self.recover_media(next, Mode::Background).await {
            Ok(()) => tracing::debug!(rowid = next, "queued media recovered"),
            Err(e) => tracing::info!(rowid = next, error = %e, "queued media not recovered"),
        }
        self.media_inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&next);
        Duration::from_millis(500)
    }

    async fn event_loop(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Arc<Event>>) {
        while let Some(event) = rx.recv().await {
            if let Err(e) = self.process_event(event).await {
                tracing::error!(error = %e, "failed to process WhatsApp event");
            }
        }
    }

    async fn process_event(self: &Arc<Self>, event: Arc<Event>) -> Result<()> {
        match &*event {
            Event::Messages(batch) => {
                let source = match batch.origin {
                    BatchOrigin::Live => "live",
                    _ => "offline",
                };
                for m in batch.messages.iter() {
                    if let Err(e) = self.store_inbound(m, source).await {
                        tracing::error!(error = %e, "failed to store message");
                    }
                }
            }
            Event::HistorySync(_) => self.store_history(event.clone()).await?,
            Event::Connected(_) => {
                self.failures.store(0, Ordering::SeqCst);
                let phone = self.client().and_then(|c| c.pn()).map(|j| j.user.to_string());
                self.update(|s| {
                    s.state = ConnState::Connected;
                    s.last_connected_at = Some(db::now());
                    s.qr = None;
                    s.pair_code = None;
                    s.pairing_expires_at = None;
                    s.reconnect_attempt = 0;
                    s.last_error = None;
                    if phone.is_some() {
                        s.phone = phone;
                    }
                });
                tracing::info!("WhatsApp connected");
                if self.disconnect_notified.swap(false, Ordering::SeqCst) {
                    self.webhook.notify(
                        "reconnected",
                        "WhatsApp connection restored.",
                        serde_json::json!({}),
                    );
                }
                self.enqueue_pending_media().await;
                self.clone().spawn_lid_backfill();
                // The phone may be reachable again: resume media recovery.
                self.reupload_limiter.lock().unwrap_or_else(|e| e.into_inner()).resume();
                self.recovery_wake.notify_one();
            }
            Event::Disconnected(d) => {
                let reason = format!("{:?}", d.reason);
                tracing::warn!(%reason, "WhatsApp disconnected");
                let generation = self.disconnect_gen.fetch_add(1, Ordering::SeqCst) + 1;
                self.update(|s| {
                    if matches!(s.state, ConnState::Connected | ConnState::Connecting) {
                        s.state = ConnState::Disconnected;
                    }
                    s.last_disconnected_at = Some(db::now());
                    s.reconnect_attempt = self.failures.load(Ordering::SeqCst);
                });
                let inner = self.clone();
                let grace = Duration::from_secs(self.cfg.webhook.disconnect_grace_secs);
                tokio::spawn(async move {
                    tokio::time::sleep(grace).await;
                    let state = inner.status.borrow().state;
                    if state == ConnState::Disconnected
                        && inner.disconnect_gen.load(Ordering::SeqCst) == generation
                        && !inner.disconnect_notified.swap(true, Ordering::SeqCst)
                    {
                        inner.webhook.notify(
                            "disconnected",
                            &format!(
                                "WhatsApp has been disconnected for over {}s; reconnecting with backoff.",
                                grace.as_secs()
                            ),
                            serde_json::json!({ "reason": reason }),
                        );
                    }
                });
            }
            Event::LoggedOut(l) => {
                tracing::error!(reason = ?l.reason, "WhatsApp session logged out; re-pairing required");
                self.update(|s| {
                    s.state = ConnState::LoggedOut;
                    s.last_error = Some(format!("logged out: {:?}", l.reason));
                });
                self.webhook.notify(
                    "logged_out",
                    "WhatsApp logged this device out. Re-pairing is required (admin dashboard or `pair` command).",
                    serde_json::json!({ "reason": format!("{:?}", l.reason) }),
                );
                let _ = self.stop_tx.send(StopReason::LoggedOut);
            }
            Event::PairingQrCode(q) => {
                let expires = db::now() + q.timeout.as_secs() as i64;
                self.update(|s| {
                    s.state = ConnState::Pairing;
                    s.qr = Some(q.code.clone());
                    s.pairing_expires_at = Some(expires);
                });
            }
            Event::PairingCode(c) => {
                let expires = db::now() + c.timeout.as_secs() as i64;
                self.update(|s| {
                    s.state = ConnState::Pairing;
                    s.pair_code = Some(c.code.clone());
                    s.pairing_expires_at = Some(expires);
                });
            }
            Event::PairSuccess(p) => {
                tracing::info!(platform = %p.platform, "device paired");
                self.update(|s| {
                    s.state = ConnState::Connecting;
                    s.phone = Some(p.id.user.to_string());
                    s.qr = None;
                    s.pair_code = None;
                    s.last_error = None;
                });
                self.webhook.notify(
                    "paired",
                    "WhatsApp device linked successfully.",
                    serde_json::json!({ "platform": p.platform }),
                );
            }
            Event::PairError(e) => {
                self.update(|s| s.last_error = Some(format!("pairing failed: {e:?}")));
            }
            Event::PairingCodeError(e) => {
                self.update(|s| s.last_error = Some(format!("pairing code error: {}", e.error)));
            }
            Event::PairingQrCodesExhausted(_) => {
                let _ = self.stop_tx.send(StopReason::QrExhausted);
            }
            Event::TemporaryBan(b) => {
                let msg = format!(
                    "WhatsApp temporarily banned this account ({:?}) for {}s",
                    b.code,
                    b.expire.as_secs()
                );
                tracing::error!("{msg}");
                self.update(|s| s.last_error = Some(msg.clone()));
                self.webhook.notify("temporary_ban", &msg, serde_json::json!({ "code": format!("{:?}", b.code) }));
            }
            Event::StreamReplaced(_) => {
                let msg = "Another client connected with this session (stream replaced). Make sure only one instance runs.";
                tracing::error!("{msg}");
                self.update(|s| s.last_error = Some(msg.into()));
                self.webhook.notify("stream_replaced", msg, serde_json::json!({}));
            }
            Event::ConnectFailure(f) => {
                self.update(|s| s.last_error = Some(format!("connect failure: {:?}", f.reason)));
            }
            Event::ClientOutdated(_) => {
                let msg = "WhatsApp rejected this client version as outdated; upgrade whatsapp-mcp.";
                self.update(|s| s.last_error = Some(msg.into()));
                self.webhook.notify("client_outdated", msg, serde_json::json!({}));
            }
            Event::ContactUpdate(c) => {
                let jid = c.jid.to_non_ad_string();
                let a = &c.action;
                let mut up = contact_base(&jid);
                up.full_name = a.full_name.clone();
                up.first_name = a.first_name.clone();
                up.username = a.username.clone();
                if let Some(lid) = a.lid_jid.as_deref() {
                    up.lid = lid.split('@').next().map(str::to_string);
                }
                if let Some(pn) = a.pn_jid.as_deref() {
                    up.phone = pn.split('@').next().map(str::to_string);
                }
                if let (Some(lid), Some(pn)) = (up.lid.clone(), up.phone.clone()) {
                    self.learn_mappings(vec![(lid, pn)]).await;
                }
                self.db.call(move |c| db::upsert_contact(c, &up)).await?;
            }
            Event::MarkChatAsReadUpdate(u) => {
                // App-state sync: the owner marked the chat read/unread on another
                // device (e.g. from the chat list). A read carries the range it covers.
                let action = crate::readsync::classify_mark_chat_as_read(u);
                tracing::info!(target: "receipts", kind = "app_state_mark_chat_as_read", chat = %action.chat,
                    read = ?action.read, until = ?action.until, listed = action.ids.len(),
                    action_ts = ?action.action_ts, from_full_sync = action.from_full_sync);
                self.handle_chat_read(action).await?;
            }
            Event::Receipt(r) => {
                tracing::info!(target: "receipts", kind = ?r.r#type, chat = %r.source.chat.to_non_ad_string(),
                    sender = %r.source.sender.to_non_ad_string(), from_me = r.source.is_from_me,
                    ids = r.message_ids.len(), offline = r.offline, "receipt");
                if let Some(alt) = &r.source.sender_alt {
                    let pairs = lid_pn_pair(&r.source.sender.to_non_ad_string(), &alt.to_non_ad_string());
                    self.learn_mappings(pairs.into_iter().collect()).await;
                }
                if let Some(rr) = crate::readsync::classify_receipt(r, &self.own_jids()) {
                    self.handle_read_receipt(rr).await?;
                }
            }
            Event::AppStateSyncFailed(f) => {
                // Without app-state sync, chats marked read/unread from the chat
                // list on the phone are not mirrored here (receipts still are).
                tracing::warn!(target: "receipts", fatal = ?f.fatal, retryable = ?f.retryable,
                    skipped = ?f.skipped, "app-state sync failed");
                let detail = serde_json::json!({ "fatal": f.fatal, "retryable": f.retryable, "skipped": f.skipped });
                self.db.call(move |c| crate::readsync::note_event(c, "app_state_failure", &detail)).await?;
            }
            Event::ArchiveUpdate(u) => {
                let jid = u.jid.to_non_ad_string();
                let archived = u.action.archived.unwrap_or(false);
                self.db
                    .call(move |c| db::set_chat_meta(c, &jid, None, Some(archived), None))
                    .await?;
            }
            Event::GroupUpdate(g) => {
                let jid = g.group_jid.to_non_ad_string();
                self.group_fetch.lock().unwrap_or_else(|e| e.into_inner()).remove(&jid);
                self.clone().maybe_fetch_group_name(jid, true);
            }
            _ => {}
        }
        Ok(())
    }

    /// The account's own JIDs (phone number and LID), for recognising reads
    /// made on the owner's other devices.
    fn own_jids(&self) -> Vec<String> {
        let Some(client) = self.client() else { return Vec::new() };
        [client.pn(), client.lid()]
            .into_iter()
            .flatten()
            .map(|j| j.to_non_ad_string())
            .collect()
    }

    /// A read reported by a receipt (see [`crate::readsync`]).
    async fn handle_read_receipt(&self, rr: crate::readsync::ReadReceipt) -> Result<()> {
        if let Some(chat) = rr.chat.as_deref().filter(|c| c.ends_with("@lid")) {
            self.resolve_lid(chat).await;
        }
        let applied = self
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                let applied = crate::readsync::apply_read_receipt(&tx, &rr)?;
                if rr.certain || applied.matched > 0 {
                    crate::readsync::note_event(
                        &tx,
                        "receipt",
                        &serde_json::json!({ "chat": rr.chat, "kind": rr.kind, "ids": rr.ids.len(),
                            "offline": rr.offline, "certain": rr.certain, "applied": applied }),
                    )?;
                }
                tx.commit()?;
                Ok(applied)
            })
            .await?;
        if applied != crate::readsync::Applied::default() {
            tracing::info!(target: "receipts", marked_read = applied.marked_read, matched = applied.matched,
                remembered = applied.remembered, "messages read on another device");
        }
        Ok(())
    }

    /// An app-state `markChatAsRead` mutation (see [`crate::readsync`]).
    async fn handle_chat_read(&self, action: crate::readsync::ChatRead) -> Result<()> {
        if action.chat.ends_with("@lid") {
            self.resolve_lid(&action.chat).await;
        }
        let applied = self
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                let applied = crate::readsync::apply_chat_read(&tx, &action)?;
                crate::readsync::note_event(
                    &tx,
                    "app_state",
                    &serde_json::json!({ "chat": action.chat, "read": action.read, "until": action.until,
                        "from_full_sync": action.from_full_sync, "applied": applied }),
                )?;
                tx.commit()?;
                Ok(applied)
            })
            .await?;
        tracing::info!(target: "receipts", marked_read = applied.marked_read, remembered = applied.remembered,
            "chat read state synced from another device");
        Ok(())
    }

    /// Record LID <-> phone mappings (user parts) and merge split chats.
    async fn learn_mappings(&self, pairs: Vec<(String, String)>) {
        for (lid, pn) in pairs {
            let (l, p) = (lid.clone(), pn.clone());
            match self.db.call(move |c| db::record_lid_mapping(c, &l, &p)).await {
                Ok(n) if n > 0 => tracing::info!(moved = n, "merged a LID chat into its phone-number chat"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "failed to record LID mapping"),
            }
        }
    }

    /// For a LID we have no phone number for, ask the client's LID/PN store.
    async fn resolve_lid(&self, lid_jid: &str) {
        let j = lid_jid.to_string();
        let known = self
            .db
            .call(move |c| Ok(db::canonical_jid(c, &j)? != j))
            .await
            .unwrap_or(true);
        if known {
            return;
        }
        let Some(client) = self.client() else { return };
        let Ok(parsed) = lid_jid.parse::<Jid>() else { return };
        if let Ok(Some(entry)) = client.get_lid_pn_entry(&parsed).await {
            self.learn_mappings(vec![(entry.lid.to_string(), entry.phone_number.to_string())])
                .await;
        }
    }

    /// Merge every LID chat/sender/contact whose phone number the client knows.
    fn spawn_lid_backfill(self: Arc<Self>) {
        if self.lid_backfill_running.swap(true, Ordering::SeqCst) {
            return;
        }
        tokio::spawn(async move {
            let unmapped = self.db.call(|c| db::unmapped_lids(c)).await.unwrap_or_default();
            let total = unmapped.len();
            let mut resolved = 0usize;
            if let Some(client) = self.client() {
                for jid in unmapped {
                    let Ok(parsed) = jid.parse::<Jid>() else { continue };
                    if let Ok(Some(entry)) = client.get_lid_pn_entry(&parsed).await {
                        self.learn_mappings(vec![(entry.lid.to_string(), entry.phone_number.to_string())])
                            .await;
                        resolved += 1;
                    }
                }
            }
            if total > 0 {
                tracing::info!(unmapped = total, resolved, "LID identity backfill finished");
            }
            // Fetch subjects (and member counts) of groups we only know by id.
            let groups = self
                .db
                .call(|c| {
                    let mut g = db::unnamed_groups(c, 50)?;
                    g.extend(db::groups_missing_info(c, 50)?);
                    g.sort();
                    g.dedup();
                    Ok(g)
                })
                .await
                .unwrap_or_default();
            for g in groups {
                self.clone().maybe_fetch_group_name(g, false);
            }
            self.lid_backfill_running.store(false, Ordering::SeqCst);
        });
    }

    fn maybe_fetch_group_name(self: Arc<Self>, jid: String, force: bool) {
        {
            let mut set = self.group_fetch.lock().unwrap_or_else(|e| e.into_inner());
            if !force && set.contains(&jid) {
                return;
            }
            set.insert(jid.clone());
        }
        tokio::spawn(async move {
            let Some(client) = self.client() else { return };
            let Ok(parsed) = jid.parse::<Jid>() else { return };
            match client.groups().fetch_metadata(&parsed).await {
                Ok(meta) => {
                    let members = meta.participants.len() as i64;
                    let subject = meta.subject.filter(|s| !s.is_empty());
                    let _ = self
                        .db
                        .call(move |c| {
                            if let Some(subject) = subject {
                                db::upsert_chat_name(c, &jid, &subject)?;
                            }
                            if members > 0 {
                                db::set_group_participants(c, &jid, members)?;
                            }
                            Ok(())
                        })
                        .await;
                }
                Err(e) => tracing::debug!(error = %e, "group metadata fetch failed"),
            }
        });
    }

    fn media_status_for(&self, size: Option<u64>, history: bool) -> &'static str {
        if history && !self.cfg.media.download_history_media {
            "skipped"
        } else if size.unwrap_or(0) > self.cfg.media.max_download_bytes {
            "too_large"
        } else {
            "pending"
        }
    }

    async fn store_inbound(self: &Arc<Self>, m: &InboundMessage, source: &str) -> Result<()> {
        let info = &m.info;
        let src = &info.source;
        if info.is_status_stanza {
            return Ok(());
        }
        let chat = src.chat.to_non_ad_string();
        if !(chat.ends_with("@s.whatsapp.net") || chat.ends_with("@g.us") || chat.ends_with("@lid")) {
            return Ok(()); // status broadcasts, newsletters, ...
        }
        let own = self.client().and_then(|c| c.pn()).map(|j| j.to_non_ad_string());
        let sender = if src.is_from_me {
            own.clone().unwrap_or_else(|| src.sender.to_non_ad_string())
        } else {
            src.sender.to_non_ad_string()
        };
        let push_name = info.push_name.to_string();
        let ts = info.timestamp.as_secs();

        // Learn LID <-> phone-number identities first, so the message is stored
        // in the person's single (phone-number) chat.
        let mut pairs = Vec::new();
        if let Some(alt) = &src.sender_alt {
            pairs.extend(lid_pn_pair(&src.sender.to_non_ad_string(), &alt.to_non_ad_string()));
        }
        if let Some(alt) = &src.recipient_alt
            && !src.is_group
        {
            pairs.extend(lid_pn_pair(&chat, &alt.to_non_ad_string()));
        }
        self.learn_mappings(pairs).await;
        for jid in [&chat, &sender] {
            if jid.ends_with("@lid") {
                self.resolve_lid(jid).await;
            }
        }

        // Contact bookkeeping (push names); stored under the canonical identity.
        if !src.is_from_me {
            let mut up = contact_base(&sender);
            up.push_name = Some(push_name.clone()).filter(|p| !p.is_empty());
            // Business senders carry their verified business name.
            up.business_name = info.verified_name.as_ref().and_then(|v| v.name.clone());
            self.db.call(move |c| db::upsert_contact(c, &up)).await?;
        }

        let id = info.id.to_string();
        match convert::extract(&m.message) {
            Extracted::Ignore => {}
            Extracted::Revoke { target_id } => {
                self.db.call(move |c| db::apply_revoke(c, &chat, &target_id)).await?;
            }
            Extracted::Edit { target_id, new_text } => {
                self.db
                    .call(move |c| db::apply_edit(c, &chat, &target_id, &new_text))
                    .await?;
            }
            Extracted::Message(content) => {
                let media_status = content
                    .media
                    .as_ref()
                    .map(|md| self.media_status_for(md.size, false).to_string());
                let raw = content.media.as_ref().map(|_| m.message.encode_to_vec());
                let is_group = src.is_group;
                let new = NewMessage {
                    chat_jid: chat.clone(),
                    id,
                    sender_jid: Some(sender),
                    sender_name: if src.is_from_me {
                        Some("me".into())
                    } else {
                        Some(push_name).filter(|p| !p.is_empty())
                    },
                    from_me: src.is_from_me,
                    ts,
                    kind: content.kind.into(),
                    text: content.text,
                    quoted_id: content.quoted_id,
                    media_mime: content.media.as_ref().and_then(|md| md.mime.clone()),
                    media_file_name: content.media.as_ref().and_then(|md| md.file_name.clone()),
                    media_size: content.media.as_ref().and_then(|md| md.size.map(|s| s as i64)),
                    media_status: media_status.clone(),
                    raw,
                    is_read: src.is_from_me,
                    source: source.into(),
                };
                let rowid = self.db.call(move |c| db::insert_message(c, &new)).await?;
                if let (Some(rowid), Some("pending")) = (rowid, media_status.as_deref()) {
                    let _ = self.media_tx.send(rowid);
                }
                if is_group {
                    let c2 = chat.clone();
                    let has_name = self
                        .db
                        .call(move |c| Ok(db::get_chat(c, &c2)?.and_then(|ch| ch.name).is_some()))
                        .await
                        .unwrap_or(false);
                    if !has_name {
                        self.clone().maybe_fetch_group_name(chat, false);
                    }
                }
            }
        }
        Ok(())
    }

    async fn store_history(self: &Arc<Self>, event: Arc<Event>) -> Result<()> {
        let own = self.client().and_then(|c| c.pn()).map(|j| j.to_non_ad_string());
        let download_history = self.cfg.media.download_history_media;
        let max = self.cfg.media.max_download_bytes;
        let batch = tokio::task::spawn_blocking(move || -> Option<HistoryBatch> {
            let Event::HistorySync(h) = &*event else { return None };
            let hs = h.get()?;
            Some(build_history_batch(hs, own.as_deref(), download_history, max))
        })
        .await?;
        let Some(batch) = batch else {
            tracing::warn!("history sync chunk could not be decoded");
            return Ok(());
        };
        let n_msgs = batch.messages.len();
        let pending = self
            .db
            .call(move |c| {
                let tx = c.transaction()?;
                // Mappings first: everything below is stored under phone-number identities.
                for (lid_jid, pn_jid) in &batch.lid_pn {
                    if let (Some(lid), Some(pn)) = (lid_jid.strip_suffix("@lid"), pn_jid.strip_suffix("@s.whatsapp.net")) {
                        db::record_lid_mapping(&tx, lid, pn)?;
                    }
                }
                for (jid, name) in &batch.chat_names {
                    db::upsert_chat_name(&tx, jid, name)?;
                }
                for m in &batch.chat_meta {
                    db::set_chat_meta(&tx, &m.jid, None, m.archived, m.last_activity)?;
                }
                for c in &batch.name_hints {
                    db::fill_contact_names(&tx, c)?;
                }
                for c in &batch.contacts {
                    db::upsert_contact(&tx, c)?;
                }
                let mut pending = Vec::new();
                for m in &batch.messages {
                    if let Some(rowid) = db::insert_message(&tx, m)?
                        && m.media_status.as_deref() == Some("pending")
                    {
                        pending.push(rowid);
                    }
                }
                // WhatsApp's unread counts, applied once the messages exist, to
                // the messages the snapshot covered.
                for m in &batch.chat_meta {
                    crate::readsync::apply_history_unread(&tx, &m.jid, m.unread, m.marked_unread, m.last_message_ts)?;
                }
                tx.commit()?;
                Ok(pending)
            })
            .await?;
        tracing::info!(messages = n_msgs, media_queued = pending.len(), "history sync chunk stored");
        for r in pending {
            let _ = self.media_tx.send(r);
        }
        Ok(())
    }
}

/// `(lid_user, phone_user)` if one JID is a LID and the other a phone number.
fn lid_pn_pair(a: &str, b: &str) -> Option<(String, String)> {
    let (lid, pn) = if a.ends_with("@lid") { (a, b) } else { (b, a) };
    let lid = lid.strip_suffix("@lid")?;
    let pn = pn.strip_suffix("@s.whatsapp.net")?;
    Some((lid.to_string(), pn.to_string()))
}

fn contact_base(jid: &str) -> db::ContactUpdate {
    db::ContactUpdate::for_jid(jid)
}

/// Per-conversation metadata from a history sync chunk.
#[derive(Debug, Default, Clone, PartialEq)]
struct ChatMeta {
    jid: String,
    unread: Option<i64>,
    marked_unread: bool,
    archived: Option<bool>,
    last_activity: Option<i64>,
    /// Time of the chat's last message when the phone built the snapshot.
    last_message_ts: Option<i64>,
}

#[derive(Default)]
struct HistoryBatch {
    chat_names: Vec<(String, String)>,
    chat_meta: Vec<ChatMeta>,
    /// Current names (push names list, address book): replace known ones.
    contacts: Vec<db::ContactUpdate>,
    /// Possibly stale names (seen on old messages, conversation display
    /// names): only fill names that are missing.
    name_hints: Vec<db::ContactUpdate>,
    lid_pn: Vec<(String, String)>,
    messages: Vec<NewMessage>,
}

fn nonempty(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn bare_jid(s: &str) -> Option<String> {
    let (user, server) = s.split_once('@')?;
    let user = user.split(':').next()?;
    let user = user.split('.').next()?;
    if user.is_empty() {
        return None;
    }
    Some(format!("{user}@{server}"))
}

fn storable_chat(jid: &str) -> bool {
    jid.ends_with("@s.whatsapp.net") || jid.ends_with("@g.us") || jid.ends_with("@lid")
}

fn build_history_batch(
    hs: &wa::HistorySync,
    own: Option<&str>,
    download_media: bool,
    max_media: u64,
) -> HistoryBatch {
    let mut b = HistoryBatch::default();
    // Latest name seen per sender on this chunk's messages.
    let mut sender_names: std::collections::HashMap<String, (i64, db::ContactUpdate)> = Default::default();
    for p in &hs.pushnames {
        if let (Some(id), Some(name)) = (p.id.as_deref().and_then(bare_jid), p.pushname.clone()) {
            let mut c = contact_base(&id);
            c.push_name = Some(name);
            b.contacts.push(c);
        }
    }
    for m in &hs.phone_number_to_lid_mappings {
        if let (Some(pn), Some(lid)) = (
            m.pn_jid.as_deref().and_then(bare_jid),
            m.lid_jid.as_deref().and_then(bare_jid),
        ) {
            let mut c = contact_base(&pn);
            c.lid = lid.split('@').next().map(str::to_string);
            b.contacts.push(c);
            b.lid_pn.push((lid, pn));
        }
    }
    // Address-book entries sent inline with the history (names the owner saved).
    for ic in &hs.inline_contacts {
        let pn = ic.pn_jid.as_deref().and_then(bare_jid).filter(|j| j.ends_with("@s.whatsapp.net"));
        let lid = ic.lid_jid.as_deref().and_then(bare_jid).filter(|j| j.ends_with("@lid"));
        let Some(jid) = pn.clone().or(lid.clone()) else { continue };
        let mut c = contact_base(&jid);
        if let (Some(pn), Some(lid)) = (&pn, &lid) {
            c.lid = lid.split('@').next().map(str::to_string);
            b.lid_pn.push((lid.clone(), pn.clone()));
        }
        c.full_name = nonempty(&ic.full_name);
        c.first_name = nonempty(&ic.first_name);
        c.username = nonempty(&ic.username);
        b.contacts.push(c);
    }
    for conv in &hs.conversations {
        let Some(chat) = bare_jid(&conv.id) else { continue };
        if !storable_chat(&chat) {
            continue;
        }
        let is_group = chat.ends_with("@g.us");
        // A person's chat names its other identity (LID <-> phone number).
        if !is_group {
            for other in [conv.pn_jid.as_deref(), conv.lid_jid.as_deref()].into_iter().flatten() {
                if let Some(pair) = bare_jid(other).and_then(|o| lid_pn_pair(&chat, &o)) {
                    b.lid_pn.push((format!("{}@lid", pair.0), format!("{}@s.whatsapp.net", pair.1)));
                }
            }
        }
        match nonempty(&conv.name) {
            Some(name) => b.chat_names.push((chat.clone(), name)),
            None if is_group => {
                if let Some(name) = nonempty(&conv.display_name) {
                    b.chat_names.push((chat.clone(), name));
                }
            }
            None => {}
        }
        if !is_group && (nonempty(&conv.display_name).is_some() || nonempty(&conv.username).is_some()) {
            let mut c = contact_base(&chat);
            c.push_name = nonempty(&conv.display_name);
            c.username = nonempty(&conv.username);
            b.name_hints.push(c);
        }
        b.chat_meta.push(ChatMeta {
            jid: chat.clone(),
            unread: conv.unread_count.map(i64::from),
            marked_unread: conv.marked_as_unread.unwrap_or(false),
            archived: conv.archived,
            last_activity: conv.conversation_timestamp.or(conv.last_msg_timestamp).map(|t| t as i64),
            last_message_ts: conv.last_msg_timestamp.map(|t| t as i64).or_else(|| {
                conv.messages
                    .iter()
                    .filter_map(|m| m.message.as_option()?.message_timestamp)
                    .max()
                    .map(|t| t as i64)
            }),
        });
        for hm in &conv.messages {
            let Some(w) = hm.message.as_option() else { continue };
            let Some(key) = w.key.as_option() else { continue };
            let Some(id) = key.id.clone() else { continue };
            let Some(msg) = w.message.as_option() else { continue };
            let from_me = key.from_me.unwrap_or(false);
            let sender = if from_me {
                own.map(str::to_string)
            } else if chat.ends_with("@g.us") {
                w.participant
                    .as_deref()
                    .or(key.participant.as_deref())
                    .and_then(bare_jid)
            } else {
                Some(chat.clone())
            };
            // The sender's name as of this message (profile / verified business name).
            let ts = w.message_timestamp.unwrap_or(0) as i64;
            if !from_me
                && let Some(s) = &sender
                && (nonempty(&w.push_name).is_some() || nonempty(&w.verified_biz_name).is_some())
                && sender_names.get(s).is_none_or(|(seen, _)| *seen < ts)
            {
                let mut c = contact_base(s);
                c.push_name = nonempty(&w.push_name);
                c.business_name = nonempty(&w.verified_biz_name);
                sender_names.insert(s.clone(), (ts, c));
            }
            let content = match convert::extract(msg) {
                Extracted::Message(c) => c,
                _ => continue,
            };
            let media_status = content.media.as_ref().map(|md| {
                if !download_media {
                    "skipped"
                } else if md.size.unwrap_or(0) > max_media {
                    "too_large"
                } else {
                    "pending"
                }
                .to_string()
            });
            b.messages.push(NewMessage {
                chat_jid: chat.clone(),
                id,
                sender_jid: sender,
                sender_name: if from_me {
                    Some("me".into())
                } else {
                    w.push_name.clone().filter(|p| !p.is_empty())
                },
                from_me,
                ts,
                kind: content.kind.into(),
                text: content.text,
                quoted_id: content.quoted_id,
                media_mime: content.media.as_ref().and_then(|md| md.mime.clone()),
                media_file_name: content.media.as_ref().and_then(|md| md.file_name.clone()),
                media_size: content.media.as_ref().and_then(|md| md.size.map(|s| s as i64)),
                media_status,
                raw: content.media.as_ref().map(|_| msg.encode_to_vec()),
                is_read: true,
                source: "history".into(),
            });
        }
    }
    b.name_hints.extend(sender_names.into_values().map(|(_, c)| c));
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_exponentially_and_caps() {
        let b = Backoff {
            failures: Arc::new(AtomicU32::new(0)),
            initial: 2.0,
            max: 60.0,
            multiplier: 2.0,
        };
        assert_eq!(b.delay_for(0), Duration::ZERO);
        for (n, base) in [(1u32, 2.0f64), (2, 4.0), (3, 8.0), (4, 16.0)] {
            let d = b.delay_for(n).as_secs_f64();
            assert!(d >= base * 0.8 - 1e-9 && d <= base * 1.2 + 1e-9, "n={n} d={d}");
        }
        assert!(b.delay_for(30).as_secs_f64() <= 60.0);
        assert!(b.delay_for(1000).as_secs_f64() <= 60.0);
        // The admission policy counts attempts and resets externally.
        assert_eq!(b.delay(), Duration::ZERO);
        assert!(b.delay() > Duration::ZERO);
        b.failures.store(0, Ordering::SeqCst);
        assert_eq!(b.delay(), Duration::ZERO);
    }

    #[test]
    fn bare_jids() {
        assert_eq!(bare_jid("123:4@s.whatsapp.net").as_deref(), Some("123@s.whatsapp.net"));
        assert_eq!(bare_jid("123.0:4@lid").as_deref(), Some("123@lid"));
        assert_eq!(bare_jid("nope"), None);
        assert!(storable_chat("1@g.us"));
        assert!(!storable_chat("status@broadcast"));
        assert!(!storable_chat("1@newsletter"));
    }

    #[test]
    fn history_batch_extracts_messages() {
        let mut hs = wa::HistorySync::default();
        let mut conv = wa::Conversation::default();
        conv.id = "15550001111@s.whatsapp.net".into();
        conv.name = Some("Alice".into());
        conv.unread_count = Some(2);
        let mut hm = wa::HistorySyncMsg::default();
        hm.message = MessageField::some({
            let mut w = wa::WebMessageInfo::default();
            w.key = MessageField::some({
                let mut k = wa::MessageKey::default();
                k.id = Some("H1".into());
                k.remote_jid = Some("15550001111@s.whatsapp.net".into());
                k.from_me = Some(false);
                k
            });
            w.message = MessageField::some(wa::Message::text("old message"));
            w.message_timestamp = Some(1_700_000_000);
            w.push_name = Some("Alice P".into());
            w
        });
        conv.messages.push(hm);
        hs.conversations.push(conv);
        let b = build_history_batch(&hs, Some("1999@s.whatsapp.net"), true, 1000);
        assert_eq!(b.messages.len(), 1);
        assert_eq!(b.messages[0].text.as_deref(), Some("old message"));
        assert_eq!(b.messages[0].sender_jid.as_deref(), Some("15550001111@s.whatsapp.net"));
        assert_eq!(b.chat_names, vec![("15550001111@s.whatsapp.net".into(), "Alice".into())]);
        assert_eq!(b.chat_meta[0].unread, Some(2));
        assert_eq!(b.chat_meta[0].last_message_ts, Some(1_700_000_000));
        // The sender's name on the message is kept as a gap-filling hint.
        assert_eq!(b.name_hints.len(), 1);
        assert_eq!(b.name_hints[0].push_name.as_deref(), Some("Alice P"));
    }

    fn history_msg(id: &str, from: &str, ts: u64, push: Option<&str>, biz: Option<&str>) -> wa::HistorySyncMsg {
        let mut hm = wa::HistorySyncMsg::default();
        hm.message = MessageField::some({
            let mut w = wa::WebMessageInfo::default();
            w.key = MessageField::some({
                let mut k = wa::MessageKey::default();
                k.id = Some(id.into());
                k.remote_jid = Some(from.into());
                k.from_me = Some(false);
                k
            });
            w.message = MessageField::some(wa::Message::text("x"));
            w.message_timestamp = Some(ts);
            w.push_name = push.map(str::to_string);
            w.verified_biz_name = biz.map(str::to_string);
            w
        });
        hm
    }

    #[test]
    fn history_batch_collects_every_name_source() {
        let mut hs = wa::HistorySync::default();
        // Address book entry sent inline, with both identities.
        let mut ic = wa::InlineContact::default();
        ic.pn_jid = Some("15550002222@s.whatsapp.net".into());
        ic.lid_jid = Some("4444@lid".into());
        ic.full_name = Some("Dana Cohen".into());
        ic.username = Some("dana".into());
        hs.inline_contacts.push(ic);
        // A LID-keyed conversation naming its phone number, with a display name.
        let mut conv = wa::Conversation::default();
        conv.id = "5555@lid".into();
        conv.pn_jid = Some("15550003333@s.whatsapp.net".into());
        conv.display_name = Some("Yossi".into());
        conv.username = Some("yossi.b".into());
        conv.messages.push(history_msg("A", "5555@lid", 10, Some("Yossi old"), None));
        conv.messages.push(history_msg("B", "5555@lid", 20, Some("Yossi new"), Some("Yossi Ltd")));
        hs.conversations.push(conv);
        // A group known only by display name.
        let mut group = wa::Conversation::default();
        group.id = "120363000000000001@g.us".into();
        group.display_name = Some("Family".into());
        hs.conversations.push(group);

        let b = build_history_batch(&hs, None, false, 0);
        assert!(b.lid_pn.contains(&("4444@lid".into(), "15550002222@s.whatsapp.net".into())));
        assert!(b.lid_pn.contains(&("5555@lid".into(), "15550003333@s.whatsapp.net".into())));
        let dana = b.contacts.iter().find(|c| c.jid == "15550002222@s.whatsapp.net").unwrap();
        assert_eq!((dana.full_name.as_deref(), dana.username.as_deref(), dana.lid.as_deref()), (Some("Dana Cohen"), Some("dana"), Some("4444")));
        assert!(b.chat_names.contains(&("120363000000000001@g.us".into(), "Family".into())));
        let conv_hint = b.name_hints.iter().find(|c| c.username.is_some()).unwrap();
        assert_eq!((conv_hint.jid.as_str(), conv_hint.push_name.as_deref()), ("5555@lid", Some("Yossi")));
        let msg_hint = b.name_hints.iter().find(|c| c.business_name.is_some()).unwrap();
        assert_eq!((msg_hint.push_name.as_deref(), msg_hint.business_name.as_deref()), (Some("Yossi new"), Some("Yossi Ltd")), "latest message wins");
        assert_eq!(b.name_hints.len(), 2, "one hint per sender");

        // Stored: the LID chat lands on the phone-number chat with a name.
        let dir = tempfile::tempdir().unwrap();
        let keys = crate::crypto::Keys::derive("history names master secret, long enough!");
        let db = Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        db.with(|c| {
            let tx = c.transaction()?;
            for (lid, pn) in &b.lid_pn {
                db::record_lid_mapping(&tx, lid.strip_suffix("@lid").unwrap(), pn.strip_suffix("@s.whatsapp.net").unwrap())?;
            }
            for c in &b.name_hints {
                db::fill_contact_names(&tx, c)?;
            }
            for c in &b.contacts {
                db::upsert_contact(&tx, c)?;
            }
            for m in &b.messages {
                db::insert_message(&tx, m)?;
            }
            tx.commit()?;
            let chat = db::get_chat(c, "15550003333@s.whatsapp.net")?.unwrap();
            assert_eq!(chat.jid, "15550003333@s.whatsapp.net");
            assert_eq!(chat.name.as_deref(), Some("Yossi Ltd"), "business name outranks push names");
            Ok(())
        })
        .unwrap();
    }
}
