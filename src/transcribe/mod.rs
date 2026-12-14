//! Voice-note transcription.
//!
//! Engines: Google when the owner has set an API key in the dashboard
//! (server-level, stored in the encrypted server database): Cloud
//! Speech-to-Text, or the Gemini API with `google_api = "gemini"`; else a
//! local whisper.cpp model (`local-stt` feature). When Google fails for a
//! message, the local engine takes over.
//!
//! Every account has a worker that transcribes new voice notes once their
//! media is stored, plus the backlog (voice notes from `backlog_days` before
//! the feature first ran), newest first. Job state lives in the account
//! database (`messages.transcript_*`), so it survives restarts; transcripts
//! are part of the full-text index.

pub mod audio;
pub mod gemini;
pub mod google;
#[cfg(feature = "local-stt")]
pub mod local;
pub mod model;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use futures::StreamExt;
use futures::future::BoxFuture;
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::app::Account;
use crate::config::Config;
use crate::db::{self, Db, TranscriptionJob};
use model::{ModelManager, ModelStatus};

/// Server-level setting holding the Google API key (never shown back).
const GOOGLE_KEY: &str = "stt_google_api_key";
/// The worker looks for work at least this often.
const TICK: Duration = Duration::from_secs(60);

/// A voice note to transcribe: the Ogg/Opus file and its parsed header.
pub struct AudioClip {
    pub data: Vec<u8>,
    pub info: audio::OpusInfo,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Transcript {
    pub text: String,
    /// Detected or configured language (ISO 639-1, e.g. `he`).
    pub language: Option<String>,
}

/// A speech recognition engine.
pub trait Engine: Send + Sync {
    /// `google` or `local` (stored with each transcript).
    fn name(&self) -> &'static str;
    /// Usable right now (e.g. the model file is present and verified).
    fn ready(&self) -> bool {
        true
    }
    /// Whether [`Engine::prepare`] should be started (`force`: ignore recent failures).
    fn needs_prepare(&self, _force: bool) -> bool {
        false
    }
    /// Get ready (download/verify the model).
    fn prepare(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    /// Whether a model is held in memory.
    fn loaded(&self) -> bool {
        false
    }
    /// Periodic housekeeping (free memory when idle).
    fn maintain(&self) {}
    /// Stop work in progress (server shutdown).
    fn shutdown(&self) {}
    fn transcribe<'a>(&'a self, clip: &'a AudioClip) -> BoxFuture<'a, Result<Transcript>>;
}

/// What the dashboard shows.
#[derive(Debug, Clone, Serialize)]
pub struct SttStatus {
    pub enabled: bool,
    pub google_key_set: bool,
    /// Built with the local engine and enabled in the configuration.
    pub local_available: bool,
    pub local_compiled: bool,
    pub model: Option<ModelStatus>,
    pub model_path: Option<String>,
    pub model_loaded: bool,
    /// Google rejected the key (401/403): skipped until this time, and why.
    pub google_paused: Option<(i64, String)>,
}

/// How long Google is skipped after it rejected the key (permissions,
/// disabled API): a wrong key would otherwise fail once per voice note.
const GOOGLE_PAUSE_SECS: i64 = 30 * 60;

enum Plan {
    Run(Vec<Arc<dyn Engine>>),
    /// No engine can take this job yet (model downloading, nothing configured).
    Wait,
}

enum Outcome {
    Done { engine: &'static str, transcript: Transcript },
    Skipped(String),
    /// Google failed and the local model is still being prepared: try locally later.
    RetryLocal(String),
}

pub struct Stt {
    cfg: Arc<Config>,
    server_db: Db,
    http: reqwest::Client,
    google_key: RwLock<Option<String>>,
    google_paused: Mutex<Option<(i64, String)>>,
    model: Option<Arc<ModelManager>>,
    local: RwLock<Option<Arc<dyn Engine>>>,
    wakers: Mutex<HashMap<String, Arc<Notify>>>,
    inflight: Mutex<HashSet<(String, i64)>>,
    /// Set at shutdown: take no new jobs, leave interrupted ones to be resumed.
    stopping: AtomicBool,
}

impl Stt {
    pub fn new(cfg: Arc<Config>, server_db: Db) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("whatsapp-mcp/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_default();
        let google_key = server_db
            .with(|c| db::kv_get(c, GOOGLE_KEY))
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "cannot read the Google Speech-to-Text key setting");
                None
            })
            .filter(|k| !k.is_empty());
        let t = &cfg.transcription;
        let local_on = cfg!(feature = "local-stt") && t.local_enabled;
        let model = local_on.then(|| {
            Arc::new(ModelManager::new(
                t.model_file(&cfg.storage.data_dir),
                t.model_url.clone(),
                Some(t.model_sha256.clone()).filter(|s| !s.is_empty()),
                Some(t.model_size).filter(|s| *s > 0),
                http.clone(),
            ))
        });
        let local: Option<Arc<dyn Engine>> = local_engine(model.as_ref(), &cfg);
        Arc::new(Self {
            cfg,
            server_db,
            http,
            google_key: RwLock::new(google_key),
            google_paused: Mutex::new(None),
            model,
            local: RwLock::new(local),
            wakers: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashSet::new()),
            stopping: AtomicBool::new(false),
        })
    }

    /// Replace the local engine (tests).
    #[cfg(test)]
    pub fn set_local_engine(&self, engine: Option<Arc<dyn Engine>>) {
        *self.local.write().unwrap_or_else(|e| e.into_inner()) = engine;
    }

    fn local(&self) -> Option<Arc<dyn Engine>> {
        self.local.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn google_key_set(&self) -> bool {
        self.google_key.read().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Set (Some) or clear (None) the Google API key. Wakes the workers.
    pub async fn set_google_key(&self, key: Option<String>) -> Result<()> {
        let key = key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
        if let Some(k) = &key
            && (k.len() > 200 || !k.bytes().all(|b| b.is_ascii_graphic()))
        {
            bail!("that does not look like a Google API key");
        }
        let stored = key.clone();
        self.server_db
            .call(move |c| match &stored {
                Some(k) => db::kv_set(c, GOOGLE_KEY, k),
                None => {
                    c.execute("DELETE FROM kv WHERE k = ?1", [GOOGLE_KEY])?;
                    Ok(())
                }
            })
            .await?;
        *self.google_key.write().unwrap_or_else(|e| e.into_inner()) = key;
        *self.google_paused.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.wake_all();
        Ok(())
    }

    /// Google's rejection of the key, while it lasts.
    fn google_paused(&self) -> Option<(i64, String)> {
        let mut p = self.google_paused.lock().unwrap_or_else(|e| e.into_inner());
        if p.as_ref().is_some_and(|(until, _)| *until <= db::now()) {
            *p = None;
        }
        p.clone()
    }

    /// Google refused the key itself (not this one note): stop asking it for a while.
    fn note_google_error(&self, error: &str) {
        if !(error.contains("(HTTP 401)") || error.contains("(HTTP 403)")) {
            return;
        }
        let mut p = self.google_paused.lock().unwrap_or_else(|e| e.into_inner());
        if p.is_none() {
            tracing::warn!(
                error,
                minutes = GOOGLE_PAUSE_SECS / 60,
                "Google rejected the API key; using the local engine meanwhile"
            );
        }
        *p = Some((db::now() + GOOGLE_PAUSE_SECS, error.to_string()));
    }

    fn google(&self) -> Option<Arc<dyn Engine>> {
        if self.google_paused().is_some() {
            return None;
        }
        let key = self.google_key.read().unwrap_or_else(|e| e.into_inner()).clone()?;
        let t = &self.cfg.transcription;
        if t.google_api == "gemini" {
            return Some(Arc::new(gemini::GeminiEngine {
                http: self.http.clone(),
                endpoint: t.gemini_endpoint.clone(),
                api_key: key,
                language: t.google_language.clone(),
                model: t.gemini_model.clone(),
                timeout: Duration::from_secs(t.max_duration_secs.clamp(120, 600)),
            }));
        }
        Some(Arc::new(google::GoogleEngine {
            http: self.http.clone(),
            endpoint: t.google_endpoint.clone(),
            api_key: key,
            language: t.google_language.clone(),
            model: t.google_model.clone(),
            poll_every: google::POLL_EVERY,
            max_wait: Duration::from_secs(t.max_duration_secs.max(60) * 2),
        }))
    }

    pub fn status(&self) -> SttStatus {
        let local = self.local();
        SttStatus {
            enabled: self.cfg.transcription.enabled,
            google_key_set: self.google_key_set(),
            local_available: local.is_some(),
            local_compiled: cfg!(feature = "local-stt"),
            model: self.model.as_ref().map(|m| m.status()),
            model_path: self.model.as_ref().map(|m| m.path().display().to_string()),
            model_loaded: local.is_some_and(|l| l.loaded()),
            google_paused: self.google_paused(),
        }
    }

    /// Start preparing the local engine (model download) in the background.
    pub fn prepare_local(self: &Arc<Self>, force: bool) -> bool {
        let Some(local) = self.local() else { return false };
        if !local.needs_prepare(force) {
            return false;
        }
        let me = self.clone();
        tokio::spawn(async move {
            match local.prepare().await {
                Ok(()) => me.wake_all(),
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "local speech model is not available"),
            }
        });
        true
    }

    fn waker(&self, account_id: &str) -> Arc<Notify> {
        self.wakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(account_id.to_string())
            .or_default()
            .clone()
    }

    pub fn wake(&self, account_id: &str) {
        self.waker(account_id).notify_one();
    }

    pub fn wake_all(&self) {
        for n in self.wakers.lock().unwrap_or_else(|e| e.into_inner()).values() {
            n.notify_one();
        }
    }

    fn kinds(&self) -> (bool, bool) {
        let k = &self.cfg.transcription.kinds;
        (k.iter().any(|k| k == "voice"), k.iter().any(|k| k == "audio"))
    }

    /// Queue the backlog of an account (all voice notes since `since`, all
    /// when `None`, without a transcript; failed ones again). Returns how many.
    pub async fn queue_backlog(&self, acct: &Account, since: Option<i64>) -> Result<usize> {
        let (voice, audio) = self.kinds();
        let n = acct
            .db
            .call(move |c| db::queue_transcription_backlog(c, voice, audio, since))
            .await?;
        self.wake(&acct.id);
        Ok(n)
    }

    /// Run an account's transcription worker until `shutdown`.
    /// Interrupt a running local transcription promptly at server shutdown.
    pub fn stop_on(self: &Arc<Self>, shutdown: CancellationToken) {
        let me = self.clone();
        tokio::spawn(async move {
            shutdown.cancelled().await;
            me.stopping.store(true, Ordering::SeqCst);
            if let Some(l) = me.local() {
                l.shutdown();
            }
        });
    }

    /// The worker of one account; it ends when `shutdown` (the account's
    /// runtime token: server shutdown or account removal) is cancelled.
    pub fn spawn_worker(self: &Arc<Self>, acct: Arc<Account>, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        let notify = self.waker(&acct.id);
        let mut media = Some(acct.wa.subscribe_media_stored());
        tokio::spawn(async move {
            match acct.db.call(|c| db::reset_running_transcriptions(c)).await {
                Ok(n) if n > 0 => tracing::info!(jobs = n, "resuming interrupted transcriptions"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "cannot reset transcription jobs"),
            }
            loop {
                if let Err(e) = me.cycle(&acct).await {
                    tracing::error!(error = %format!("{e:#}"), "transcription worker error");
                }
                let media_event = async {
                    match media.as_mut() {
                        Some(rx) => !matches!(rx.recv().await, Err(tokio::sync::broadcast::error::RecvError::Closed)),
                        None => std::future::pending().await,
                    }
                };
                let mut closed = false;
                tokio::select! {
                    _ = notify.notified() => {}
                    open = media_event => closed = !open,
                    _ = tokio::time::sleep(TICK) => {}
                    _ = shutdown.cancelled() => return,
                }
                if closed {
                    media = None;
                }
                if let Some(l) = me.local() {
                    l.maintain();
                }
            }
        })
    }

    /// Queue new voice notes, then work through everything pending that an
    /// engine can take now.
    async fn cycle(self: &Arc<Self>, acct: &Arc<Account>) -> Result<()> {
        let t = &self.cfg.transcription;
        if t.enabled {
            let (voice, audio) = self.kinds();
            let window = i64::from(t.backlog_days) * 86_400;
            acct.db
                .call(move |c| {
                    let since = db::transcription_anchor(c)? - window;
                    db::queue_new_transcriptions(c, voice, audio, since)
                })
                .await?;
        }
        let mut attempted = HashSet::new();
        loop {
            if self.stopping.load(Ordering::SeqCst) {
                return Ok(());
            }
            let jobs = acct.db.call(|c| db::next_transcription_jobs(c, 32)).await?;
            let jobs: Vec<TranscriptionJob> = jobs.into_iter().filter(|j| attempted.insert(j.rowid)).collect();
            if jobs.is_empty() {
                return Ok(());
            }
            let mut runnable = Vec::new();
            for job in jobs {
                if let Plan::Run(engines) = self.plan(job.engine.as_deref()) {
                    runnable.push((job, engines));
                }
            }
            if runnable.is_empty() {
                continue;
            }
            let remote = runnable.iter().any(|(_, e)| e.first().is_some_and(|e| e.name() == "google"));
            let concurrency = if remote { t.google_concurrency } else { 1 };
            futures::stream::iter(runnable)
                .for_each_concurrent(concurrency, |(job, engines)| async move {
                    if let Err(e) = self.process(acct, job.rowid, engines).await {
                        tracing::error!(rowid = job.rowid, error = %format!("{e:#}"), "transcription bookkeeping failed");
                    }
                })
                .await;
        }
    }

    /// Engines to try, in order, for a job with the requested engine.
    fn plan(self: &Arc<Self>, requested: Option<&str>) -> Plan {
        let google = self.google();
        let local = self.local();
        let local_ready = local.clone().filter(|l| l.ready());
        let wants_local = match requested {
            Some("local") => true,
            Some("google") => false,
            _ => google.is_none(),
        };
        if wants_local && local.is_some() && local_ready.is_none() {
            self.prepare_local(false);
        }
        let engines: Vec<Arc<dyn Engine>> = match requested {
            Some("local") => local_ready.into_iter().collect(),
            _ => google.into_iter().chain(local_ready).collect(),
        };
        if engines.is_empty() { Plan::Wait } else { Plan::Run(engines) }
    }

    /// Transcribe one message (if no one else is) and record the outcome.
    async fn process(self: &Arc<Self>, acct: &Arc<Account>, rowid: i64, engines: Vec<Arc<dyn Engine>>) -> Result<()> {
        let key = (acct.id.clone(), rowid);
        if !self.inflight.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone()) {
            return Ok(());
        }
        let result = async {
            if !acct.db.call(move |c| db::start_transcription(c, rowid)).await? {
                return Ok(());
            }
            let outcome = self.run_job(acct, rowid, &engines).await;
            if self.stopping.load(Ordering::SeqCst) {
                // Interrupted: stays `running` and is resumed after the restart.
                return Ok(());
            }
            acct.db
                .call(move |c| match outcome {
                    Ok(Outcome::Done { engine, transcript }) => db::finish_transcription(
                        c,
                        rowid,
                        "done",
                        Some(engine),
                        transcript.language.as_deref(),
                        Some(transcript.text.trim()),
                        None,
                    ),
                    Ok(Outcome::Skipped(why)) => db::finish_transcription(c, rowid, "skipped", None, None, None, Some(&why)),
                    Ok(Outcome::RetryLocal(why)) => {
                        db::finish_transcription(c, rowid, "pending", Some("local"), None, None, Some(&why))
                    }
                    Err(e) => db::finish_transcription(c, rowid, "failed", None, None, None, Some(&format!("{e:#}"))),
                })
                .await
        }
        .await;
        self.inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        result
    }

    async fn run_job(self: &Arc<Self>, acct: &Arc<Account>, rowid: i64, engines: &[Arc<dyn Engine>]) -> Result<Outcome> {
        let max = self.cfg.transcription.max_duration_secs;
        let Some(mut m) = acct.db.call(move |c| db::get_message_by_rowid(c, rowid)).await? else {
            return Ok(Outcome::Skipped("message no longer stored".into()));
        };
        if m.deleted {
            return Ok(Outcome::Skipped("message was deleted".into()));
        }
        if m.media_status.as_deref() != Some("downloaded") {
            if !acct.wa.is_connected() {
                bail!("the voice note is not downloaded and WhatsApp is not connected");
            }
            acct.wa
                .download_media_now(rowid)
                .await
                .map_err(|e| anyhow!("the voice note could not be downloaded: {e}"))?;
            m = acct
                .db
                .call(move |c| db::get_message_by_rowid(c, rowid))
                .await?
                .ok_or_else(|| anyhow!("message vanished"))?;
        }
        let path = m.media_path.clone().ok_or_else(|| anyhow!("media file missing"))?;
        let data = acct.media.get(&path).await?;
        if !audio::is_ogg(&data) {
            return Ok(Outcome::Skipped(format!(
                "unsupported audio format ({}); only Ogg/Opus can be transcribed",
                m.media_mime.as_deref().unwrap_or("unknown")
            )));
        }
        let info = audio::probe(&data)?;
        if info.duration_secs > max as f64 {
            return Ok(Outcome::Skipped(format!(
                "recording is {:.0} s long, more than the {max} s limit",
                info.duration_secs
            )));
        }
        let clip = AudioClip { data, info };
        let mut errors = Vec::new();
        for engine in engines {
            match engine.transcribe(&clip).await {
                Ok(transcript) => {
                    tracing::info!(rowid, engine = engine.name(), secs = clip.info.duration_secs, "voice note transcribed");
                    return Ok(Outcome::Done { engine: engine.name(), transcript });
                }
                Err(e) => {
                    let error = format!("{e:#}");
                    tracing::warn!(rowid, engine = engine.name(), error = %error, "transcription attempt failed");
                    if engine.name() == "google" {
                        self.note_google_error(&error);
                    }
                    errors.push(format!("{}: {error}", engine.name()));
                }
            }
        }
        // Google failed: fall back to the local engine once its model is ready.
        if engines.iter().all(|e| e.name() == "google")
            && let Some(local) = self.local()
            && !local.ready()
        {
            self.prepare_local(false);
            return Ok(Outcome::RetryLocal(format!("{}; will retry with the local engine", errors.join("; "))));
        }
        Err(anyhow!(errors.join("; ")))
    }

    /// Queue specific voice notes with priority and, when `wait` is given,
    /// transcribe them right away, waiting up to `wait`. Returns true when
    /// none of them is still pending or running.
    pub async fn request(
        self: &Arc<Self>,
        acct: &Arc<Account>,
        rowids: Vec<i64>,
        engine: Option<String>,
        force: bool,
        wait: Option<Duration>,
    ) -> Result<bool> {
        let ids = rowids.clone();
        let eng = engine.clone();
        acct.db
            .call(move |c| db::queue_transcriptions(c, &ids, 1, eng.as_deref(), force))
            .await?;
        let Some(wait) = wait else {
            self.wake(&acct.id);
            return Ok(false);
        };
        let me = self.clone();
        let a = acct.clone();
        let ids = rowids.clone();
        let work = tokio::spawn(async move {
            for rowid in ids {
                if let Plan::Run(engines) = me.plan(engine.as_deref())
                    && let Err(e) = me.process(&a, rowid, engines).await
                {
                    tracing::error!(rowid, error = %format!("{e:#}"), "transcription bookkeeping failed");
                }
            }
        });
        let db = acct.db.clone();
        let finished = tokio::time::timeout(wait, async move {
            let _ = work.await;
            // Some may be in the worker's hands: wait for those too.
            loop {
                let ids = rowids.clone();
                let busy = db
                    .call(move |c| {
                        let mut running = 0;
                        for id in &ids {
                            if let Some(m) = db::get_message_by_rowid(c, *id)?
                                && m.transcript_status.as_deref() == Some("running")
                            {
                                running += 1;
                            }
                        }
                        Ok(running)
                    })
                    .await
                    .unwrap_or(0);
                if busy == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .is_ok();
        self.wake(&acct.id);
        Ok(finished)
    }
}

#[cfg(feature = "local-stt")]
fn local_engine(model: Option<&Arc<ModelManager>>, cfg: &Config) -> Option<Arc<dyn Engine>> {
    model.map(|m| Arc::new(local::WhisperEngine::new(m.clone(), &cfg.transcription)) as Arc<dyn Engine>)
}

#[cfg(not(feature = "local-stt"))]
fn local_engine(_model: Option<&Arc<ModelManager>>, _cfg: &Config) -> Option<Arc<dyn Engine>> {
    None
}

#[cfg(test)]
pub mod testutil {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Serve `app` on a loopback port; returns its base URL.
    pub async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// A scripted engine that records how often it ran.
    pub struct MockEngine {
        pub name: &'static str,
        pub text: String,
        pub fail: bool,
        pub ready: std::sync::atomic::AtomicBool,
        pub calls: AtomicUsize,
        pub delay: Duration,
    }

    impl MockEngine {
        pub fn new(name: &'static str, text: &str) -> Arc<Self> {
            Arc::new(Self {
                name,
                text: text.into(),
                fail: false,
                ready: true.into(),
                calls: AtomicUsize::new(0),
                delay: Duration::ZERO,
            })
        }

        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Engine for MockEngine {
        fn name(&self) -> &'static str {
            self.name
        }
        fn ready(&self) -> bool {
            self.ready.load(Ordering::SeqCst)
        }
        fn transcribe<'a>(&'a self, clip: &'a AudioClip) -> BoxFuture<'a, Result<Transcript>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                if self.fail {
                    bail!("mock failure");
                }
                assert!(audio::is_ogg(&clip.data));
                Ok(Transcript { text: self.text.clone(), language: Some("he".into()) })
            })
        }
    }

    /// A minimal valid Ogg/Opus file (headers and `secs` of granule time; the
    /// mock engines never decode it).
    pub fn fake_voice_note(secs: u32) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = ogg::PacketWriter::new(&mut out);
            let mut head = b"OpusHead".to_vec();
            head.extend_from_slice(&[1, 1]);
            head.extend_from_slice(&312u16.to_le_bytes());
            head.extend_from_slice(&16000u32.to_le_bytes());
            head.extend_from_slice(&[0, 0, 0]);
            w.write_packet(head, 1, ogg::PacketWriteEndInfo::EndPage, 0).unwrap();
            w.write_packet(b"OpusTags\0\0\0\0\0\0\0\0".to_vec(), 1, ogg::PacketWriteEndInfo::EndPage, 0)
                .unwrap();
            let granule = 312 + u64::from(secs) * 48_000;
            w.write_packet(vec![0xf8, 0xff, 0xfe], 1, ogg::PacketWriteEndInfo::EndStream, granule).unwrap();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::crypto::Keys;

    struct Env {
        _dir: tempfile::TempDir,
        stt: Arc<Stt>,
        acct: Arc<Account>,
        _shutdown: CancellationToken,
    }

    async fn env(tweak: impl FnOnce(&mut Config)) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.server.public_url = "https://wa.example.com".into();
        cfg.storage.data_dir = dir.path().to_path_buf();
        tweak(&mut cfg);
        let cfg = Arc::new(cfg);
        let keys = Keys::derive("transcription test master secret, 32+ chars");
        let db = Db::open(&dir.path().join("messages.db"), &keys.messages_db).unwrap();
        let session_db = crate::wa::open_session_db(&dir.path().join("session.db"), &keys.session_db).await.unwrap();
        let media = Arc::new(
            crate::media::MediaStore::new(dir.path(), keys.media.clone(), keys.url_signing.clone(), "https://wa.example.com".into())
                .unwrap(),
        );
        let shutdown = CancellationToken::new();
        let webhook = crate::webhook::Webhook::disabled();
        let (wa, _) = crate::wa::Wa::start(cfg.clone(), db.clone(), media.clone(), webhook.clone(), session_db, shutdown.clone())
            .await
            .unwrap();
        let policy = Arc::new(crate::policy::Policy::new(cfg.clone(), db.clone(), wa.clone(), media.clone(), webhook));
        let acct = Arc::new(Account { id: "main".into(), label: "main".into(), db: db.clone(), media, wa, policy });
        let stt = Stt::new(cfg, db);
        Env { _dir: dir, stt, acct, _shutdown: shutdown }
    }

    /// Store a voice note whose media is downloaded; returns its rowid.
    async fn voice(acct: &Account, id: &str, ts: i64, secs: u32) -> i64 {
        let (path, _) = acct.media.put(fake_voice_note(secs)).await.unwrap();
        let id = id.to_string();
        acct.db
            .call(move |c| {
                let rowid = db::insert_message(c, &db::NewMessage {
                    chat_jid: "972500000001@s.whatsapp.net".into(),
                    id,
                    sender_jid: Some("972500000001@s.whatsapp.net".into()),
                    ts,
                    kind: "voice".into(),
                    text: Some(format!("({secs}s)")),
                    media_mime: Some("audio/ogg; codecs=opus".into()),
                    media_status: Some("pending".into()),
                    source: "live".into(),
                    ..Default::default()
                })?
                .unwrap();
                db::set_media_result(c, rowid, "downloaded", Some(&path), None, None, None)?;
                Ok(rowid)
            })
            .await
            .unwrap()
    }

    async fn row(acct: &Account, rowid: i64) -> db::MessageRow {
        acct.db.call(move |c| db::get_message_by_rowid(c, rowid)).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn worker_transcribes_new_and_backlog_newest_first_and_skips_old() {
        let e = env(|_| {}).await;
        let local = MockEngine::new("local", "שלום עולם");
        e.stt.set_local_engine(Some(local.clone()));
        let now = db::now();
        let recent = voice(&e.acct, "V1", now - 3600, 4).await;
        let older = voice(&e.acct, "V2", now - 10 * 86_400, 4).await;
        let ancient = voice(&e.acct, "V3", now - 90 * 86_400, 4).await;
        let too_long = voice(&e.acct, "V4", now - 60, 4000).await;

        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(local.calls(), 2);
        for r in [recent, older] {
            let m = row(&e.acct, r).await;
            assert_eq!(m.transcript_status.as_deref(), Some("done"));
            assert_eq!(m.transcript.as_deref(), Some("שלום עולם"));
            assert_eq!(m.transcript_engine.as_deref(), Some("local"));
            assert_eq!(m.transcript_language.as_deref(), Some("he"));
        }
        assert_eq!(row(&e.acct, ancient).await.transcript_status, None, "outside the backlog window");
        let m = row(&e.acct, too_long).await;
        assert_eq!(m.transcript_status.as_deref(), Some("skipped"));
        assert!(m.transcript_error.unwrap().contains("limit"));

        // Searchable.
        let hits = e
            .acct
            .db
            .call(|c| {
                let q = db::fts_query("עולם", false).unwrap();
                db::search_messages(c, &db::SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })
            })
            .await
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits[0].transcript_snippet.as_deref().unwrap().contains("«עולם»"));

        // The dashboard backlog button reaches older notes too.
        assert_eq!(e.stt.queue_backlog(&e.acct, None).await.unwrap(), 1);
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(row(&e.acct, ancient).await.transcript_status.as_deref(), Some("done"));
        let stats = e.acct.db.call(|c| db::transcription_stats(c)).await.unwrap();
        assert_eq!((stats.done, stats.skipped, stats.pending), (3, 1, 0));
    }

    #[tokio::test]
    async fn jobs_survive_restarts_and_wait_for_an_engine() {
        let e = env(|_| {}).await;
        e.stt.set_local_engine(None);
        let r = voice(&e.acct, "V1", db::now(), 3).await;
        // No engine at all: the job stays queued.
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(row(&e.acct, r).await.transcript_status.as_deref(), Some("pending"));
        // A job interrupted by a restart is resumed.
        e.acct.db.call(move |c| Ok(c.execute("UPDATE messages SET transcript_status = 'running' WHERE rowid = ?1", [r])?)).await.unwrap();
        assert_eq!(e.acct.db.call(|c| db::reset_running_transcriptions(c)).await.unwrap(), 1);
        // A model that is still downloading keeps it pending as well.
        let local = MockEngine::new("local", "x");
        local.ready.store(false, std::sync::atomic::Ordering::SeqCst);
        e.stt.set_local_engine(Some(local.clone()));
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(local.calls(), 0);
        local.ready.store(true, std::sync::atomic::Ordering::SeqCst);
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(row(&e.acct, r).await.transcript_status.as_deref(), Some("done"));
    }

    #[tokio::test]
    async fn google_is_preferred_and_falls_back_to_local() {
        use axum::routing::post;
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f2 = fail.clone();
        let base = serve(axum::Router::new().route(
            "/v1/speech:recognize",
            post(move || {
                let fail = f2.load(std::sync::atomic::Ordering::SeqCst);
                async move {
                    if fail {
                        (axum::http::StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!({"error": {"message": "backend down"}})))
                    } else {
                        (axum::http::StatusCode::OK, axum::Json(serde_json::json!({"results": [{"alternatives": [{"transcript": "מגוגל"}]}]})))
                    }
                }
            }),
        ))
        .await;
        let e = env(|c| c.transcription.google_endpoint = base.clone()).await;
        let local = MockEngine::new("local", "מקומי");
        e.stt.set_local_engine(Some(local.clone()));
        assert!(!e.stt.google_key_set());
        assert!(e.stt.set_google_key(Some("bad key with spaces".into())).await.is_err());
        e.stt.set_google_key(Some("AIzaTestKey".into())).await.unwrap();
        assert!(e.stt.status().google_key_set);

        let a = voice(&e.acct, "A", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        let m = row(&e.acct, a).await;
        assert_eq!((m.transcript.as_deref(), m.transcript_engine.as_deref()), (Some("מגוגל"), Some("google")));
        assert_eq!(local.calls(), 0);

        fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let b = voice(&e.acct, "B", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        let m = row(&e.acct, b).await;
        assert_eq!((m.transcript.as_deref(), m.transcript_engine.as_deref()), (Some("מקומי"), Some("local")));

        // Re-transcribing with an explicit engine, synchronously.
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let done = e.stt.request(&e.acct, vec![b], Some("google".into()), true, Some(Duration::from_secs(10))).await.unwrap();
        assert!(done);
        assert_eq!(row(&e.acct, b).await.transcript_engine.as_deref(), Some("google"));
        // Without force, a done note is left alone.
        e.stt.request(&e.acct, vec![b], Some("local".into()), false, Some(Duration::from_secs(10))).await.unwrap();
        assert_eq!(row(&e.acct, b).await.transcript_engine.as_deref(), Some("google"));

        e.stt.set_google_key(None).await.unwrap();
        assert!(!e.stt.google_key_set());
        let stored = e.stt.server_db.call(|c| db::kv_get(c, GOOGLE_KEY)).await.unwrap();
        assert_eq!(stored, None);
    }

    #[tokio::test]
    async fn a_rejected_google_key_is_paused() {
        use axum::routing::post;
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h2 = hits.clone();
        let base = serve(axum::Router::new().route(
            "/v1/speech:recognize",
            post(move || {
                h2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    (
                        axum::http::StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({"error": {"code": 403, "message": "Permission denied on the service.", "status": "PERMISSION_DENIED"}})),
                    )
                }
            }),
        ))
        .await;
        let e = env(|c| c.transcription.google_endpoint = base.clone()).await;
        let local = MockEngine::new("local", "מקומי");
        e.stt.set_local_engine(Some(local.clone()));
        e.stt.set_google_key(Some("AIzaRejected".into())).await.unwrap();

        // The first note tries Google, is refused, and is transcribed locally.
        let a = voice(&e.acct, "A", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(row(&e.acct, a).await.transcript_engine.as_deref(), Some("local"));
        let paused = e.stt.status().google_paused.expect("paused");
        assert!(paused.1.contains("Permission denied") && paused.0 > db::now());
        // Later notes skip Google entirely.
        for id in ["B", "C", "D"] {
            voice(&e.acct, id, db::now(), 5).await;
        }
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "Google is asked once");
        assert_eq!(local.calls(), 4);
        // Server errors do not pause; saving a key resumes Google.
        e.stt.set_google_key(Some("AIzaNewKey".into())).await.unwrap();
        assert!(e.stt.status().google_paused.is_none());
        e.stt.note_google_error("google: Google Speech-to-Text error (HTTP 503): backend down");
        assert!(e.stt.status().google_paused.is_none());
    }

    #[tokio::test]
    async fn gemini_api_is_used_when_configured() {
        use axum::routing::post;
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h2 = hits.clone();
        let base = serve(axum::Router::new().route(
            "/v1beta/models/{call}",
            post(move |headers: axum::http::HeaderMap| {
                let n = h2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    assert_eq!(headers.get("x-goog-api-key").unwrap(), "AIzaStudio");
                    if n == 0 {
                        let text = r#"{"text": "מג'מיני", "language": "he"}"#;
                        return (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({"candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}]})),
                        );
                    }
                    (
                        axum::http::StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({"error": {"code": 403, "message": "API key was reported as leaked.", "status": "PERMISSION_DENIED"}})),
                    )
                }
            }),
        ))
        .await;
        let e = env(|c| {
            c.transcription.google_api = "gemini".into();
            c.transcription.gemini_endpoint = base.clone();
            // Never contacted in this mode.
            c.transcription.google_endpoint = "http://127.0.0.1:1".into();
        })
        .await;
        let local = MockEngine::new("local", "מקומי");
        e.stt.set_local_engine(Some(local.clone()));
        e.stt.set_google_key(Some("AIzaStudio".into())).await.unwrap();

        let a = voice(&e.acct, "A", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        let m = row(&e.acct, a).await;
        assert_eq!((m.transcript.as_deref(), m.transcript_engine.as_deref()), (Some("מג'מיני"), Some("google")));
        assert_eq!(local.calls(), 0);
        // A rejected key falls back to the local engine and pauses Gemini like Speech-to-Text.
        let b = voice(&e.acct, "B", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        assert_eq!(row(&e.acct, b).await.transcript_engine.as_deref(), Some("local"));
        assert!(e.stt.status().google_paused.expect("paused").1.contains("leaked"));
    }

    #[tokio::test]
    async fn google_failure_waits_for_the_local_model() {
        use axum::routing::post;
        let base = serve(axum::Router::new().route(
            "/v1/speech:recognize",
            post(|| async { (axum::http::StatusCode::TOO_MANY_REQUESTS, "quota") }),
        ))
        .await;
        let e = env(|c| c.transcription.google_endpoint = base.clone()).await;
        let local = MockEngine::new("local", "בסדר");
        local.ready.store(false, std::sync::atomic::Ordering::SeqCst);
        e.stt.set_local_engine(Some(local.clone()));
        e.stt.set_google_key(Some("AIzaTestKey".into())).await.unwrap();
        let r = voice(&e.acct, "A", db::now(), 5).await;
        e.stt.cycle(&e.acct).await.unwrap();
        let m = row(&e.acct, r).await;
        assert_eq!(m.transcript_status.as_deref(), Some("pending"));
        assert_eq!(m.transcript_engine.as_deref(), Some("local"));
        assert!(m.transcript_error.unwrap().contains("HTTP 429"));
        local.ready.store(true, std::sync::atomic::Ordering::SeqCst);
        e.stt.cycle(&e.acct).await.unwrap();
        let m = row(&e.acct, r).await;
        assert_eq!((m.transcript_status.as_deref(), m.transcript.as_deref()), (Some("done"), Some("בסדר")));
    }

    #[tokio::test]
    async fn unsupported_and_missing_media() {
        let e = env(|_| {}).await;
        let local = MockEngine::new("local", "x");
        e.stt.set_local_engine(Some(local.clone()));
        // An mp3 "audio" message requested explicitly is skipped, not failed.
        let (path, _) = e.acct.media.put(b"ID3\x03\0\0\0\0\0\0mp3 data".to_vec()).await.unwrap();
        let mp3 = e
            .acct
            .db
            .call(move |c| {
                let rowid = db::insert_message(c, &db::NewMessage {
                    chat_jid: "1@s.whatsapp.net".into(), id: "MP3".into(), ts: db::now(), kind: "audio".into(),
                    media_mime: Some("audio/mpeg".into()), media_status: Some("pending".into()), source: "live".into(),
                    ..Default::default()
                })?
                .unwrap();
                db::set_media_result(c, rowid, "downloaded", Some(&path), None, None, None)?;
                Ok(rowid)
            })
            .await
            .unwrap();
        // Media never downloaded and WhatsApp offline: failed with a reason.
        let missing = e
            .acct
            .db
            .call(|c| {
                Ok(db::insert_message(c, &db::NewMessage {
                    chat_jid: "1@s.whatsapp.net".into(), id: "OLD".into(), ts: db::now() - 400 * 86_400, kind: "voice".into(),
                    media_status: Some("skipped".into()), source: "history".into(), ..Default::default()
                })?
                .unwrap())
            })
            .await
            .unwrap();
        let done = e.stt.request(&e.acct, vec![mp3, missing], None, false, Some(Duration::from_secs(10))).await.unwrap();
        assert!(done);
        let m = row(&e.acct, mp3).await;
        assert_eq!(m.transcript_status.as_deref(), Some("skipped"));
        assert!(m.transcript_error.unwrap().contains("Ogg/Opus"));
        let m = row(&e.acct, missing).await;
        assert_eq!(m.transcript_status.as_deref(), Some("failed"));
        assert!(m.transcript_error.unwrap().contains("not connected"));
        assert_eq!(local.calls(), 0);
    }
}
