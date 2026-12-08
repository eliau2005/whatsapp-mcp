//! Local speech recognition: whisper.cpp (through whisper-rs) on the CPU,
//! with the ivrit.ai Hebrew model by default. One transcription at a time;
//! the model is loaded on first use and freed again after a period of idleness.
//! ggml's CPU backend uses no JIT, so this runs under `MemoryDenyWriteExecute`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use futures::future::BoxFuture;
use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters};

use super::model::ModelManager;
use super::{AudioClip, Engine, Transcript, audio};

pub struct WhisperEngine {
    model: Arc<ModelManager>,
    threads: usize,
    language: String,
    beam_size: u32,
    max_secs: u64,
    idle_unload: Option<Duration>,
    loaded: Mutex<Option<Loaded>>,
    /// One transcription at a time (it uses all configured cores).
    run: tokio::sync::Mutex<()>,
    abort: Arc<AtomicBool>,
}

struct Loaded {
    ctx: Arc<WhisperContext>,
    last_used: Instant,
}

impl WhisperEngine {
    pub fn new(model: Arc<ModelManager>, cfg: &crate::config::TranscriptionConfig) -> Self {
        static HOOKS: std::sync::Once = std::sync::Once::new();
        HOOKS.call_once(whisper_rs::install_logging_hooks);
        let threads = if cfg.threads > 0 {
            cfg.threads
        } else {
            let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
            cores.saturating_sub(1).clamp(1, 8)
        };
        Self {
            model,
            threads,
            language: cfg.language.trim().to_ascii_lowercase(),
            beam_size: cfg.beam_size.max(1),
            max_secs: cfg.max_duration_secs,
            idle_unload: (cfg.unload_after_idle_secs > 0).then(|| Duration::from_secs(cfg.unload_after_idle_secs)),
            loaded: Mutex::new(None),
            run: tokio::sync::Mutex::new(()),
            abort: Arc::new(AtomicBool::new(false)),
        }
    }


    async fn context(&self) -> Result<Arc<WhisperContext>> {
        if let Some(l) = self.loaded.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            l.last_used = Instant::now();
            return Ok(l.ctx.clone());
        }
        let path = self.model.ensure().await?;
        let ctx = tokio::task::spawn_blocking(move || {
            let mut params = WhisperContextParameters::default();
            params.use_gpu(false);
            WhisperContext::new_with_params(&path, params)
                .map_err(|e| anyhow!("cannot load the speech model {}: {e}", path.display()))
        })
        .await??;
        let ctx = Arc::new(ctx);
        tracing::info!(threads = self.threads, "local speech recognition model loaded");
        *self.loaded.lock().unwrap_or_else(|e| e.into_inner()) = Some(Loaded { ctx: ctx.clone(), last_used: Instant::now() });
        Ok(ctx)
    }

    async fn run(&self, clip: &AudioClip) -> Result<Transcript> {
        let _one = self.run.lock().await;
        if !self.model.is_ready() {
            bail!("the local speech model is not ready yet");
        }
        let ctx = self.context().await?;
        let data = clip.data.clone();
        let (threads, beam, max_secs) = (self.threads, self.beam_size, self.max_secs);
        let language = self.language.clone();
        let abort = self.abort.clone();
        let started = Instant::now();
        let out = tokio::task::spawn_blocking(move || -> Result<Transcript> {
            let mut pcm = audio::decode_16k_mono(&data, max_secs)?;
            // whisper.cpp wants at least a second of audio.
            if pcm.len() < 17_600 {
                pcm.resize(17_600, 0.0);
            }
            let mut state = ctx.create_state().map_err(|e| anyhow!("whisper: {e}"))?;
            let strategy = if beam > 1 {
                SamplingStrategy::BeamSearch { beam_size: beam as i32, patience: -1.0 }
            } else {
                SamplingStrategy::Greedy { best_of: 1 }
            };
            let mut params = FullParams::new(strategy);
            params.set_n_threads(threads as i32);
            params.set_language(Some(if language.is_empty() { "auto" } else { language.as_str() }));
            params.set_translate(false);
            params.set_no_timestamps(true);
            params.set_suppress_nst(true);
            params.set_print_special(false);
            params.set_print_progress(false);
            params.set_print_realtime(false);
            params.set_print_timestamps(false);
            // (whisper-rs 0.16's `set_abort_callback_safe` passes the wrong
            // pointer type to its trampoline, so use the raw hook.)
            // SAFETY: the user data points to the AtomicBool owned by `abort`,
            // which is alive until after `full` returns.
            unsafe {
                params.set_abort_callback(Some(should_abort));
                params.set_abort_callback_user_data(Arc::as_ptr(&abort) as *mut std::ffi::c_void);
            }
            state.full(params, &pcm).map_err(|e| anyhow!("whisper: {e}"))?;
            drop(abort);
            let mut parts = Vec::new();
            for seg in state.as_iter() {
                let t = seg.to_str_lossy().map_err(|e| anyhow!("whisper: {e}"))?;
                let t = t.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
            let lang = whisper_rs::get_lang_str(state.full_lang_id_from_state()).map(str::to_string);
            Ok(Transcript { text: parts.join(" "), language: lang })
        })
        .await
        .context("transcription task failed")??;
        tracing::debug!(secs = started.elapsed().as_secs_f32(), audio_secs = clip.info.duration_secs, "local transcription finished");
        if let Some(l) = self.loaded.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            l.last_used = Instant::now();
        }
        Ok(out)
    }
}

/// ggml abort hook: `data` is the engine's abort flag.
unsafe extern "C" fn should_abort(data: *mut std::ffi::c_void) -> bool {
    // SAFETY: set up in `run` to point to a live AtomicBool.
    unsafe { (*(data as *const AtomicBool)).load(Ordering::Relaxed) }
}

impl Engine for WhisperEngine {
    fn name(&self) -> &'static str {
        "local"
    }

    fn ready(&self) -> bool {
        self.model.is_ready()
    }

    fn needs_prepare(&self, force: bool) -> bool {
        !self.model.is_ready() && self.model.should_fetch(force)
    }

    fn prepare(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.model.ensure().await.map(|_| ()) })
    }

    fn loaded(&self) -> bool {
        self.loaded.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn maintain(&self) {
        let Some(idle) = self.idle_unload else { return };
        // Never unload in the middle of a transcription.
        let Ok(_one) = self.run.try_lock() else { return };
        let mut loaded = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        if loaded.as_ref().is_some_and(|l| l.last_used.elapsed() >= idle) {
            *loaded = None;
            tracing::info!("local speech recognition model unloaded after inactivity");
        }
    }

    fn shutdown(&self) {
        self.abort.store(true, Ordering::Relaxed);
    }

    fn transcribe<'a>(&'a self, clip: &'a AudioClip) -> BoxFuture<'a, Result<Transcript>> {
        Box::pin(self.run(clip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real model smoke test (not run by default: needs the model file):
    /// `WAMCP_TEST_MODEL=/path/model.bin WAMCP_TEST_OGG=/path/note.ogg cargo test -- --ignored --nocapture whisper_smoke`
    #[tokio::test]
    #[ignore]
    async fn whisper_smoke() {
        let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
        let model = std::path::PathBuf::from(std::env::var("WAMCP_TEST_MODEL").expect("WAMCP_TEST_MODEL"));
        let ogg = std::fs::read(std::env::var("WAMCP_TEST_OGG").expect("WAMCP_TEST_OGG")).unwrap();
        let cfg = crate::config::TranscriptionConfig { model_sha256: String::new(), model_size: 0, ..Default::default() };
        let manager = Arc::new(ModelManager::new(model, "http://127.0.0.1:9/".into(), None, None, reqwest::Client::new()));
        manager.ensure().await.unwrap();
        let engine = WhisperEngine::new(manager, &cfg);
        let clip = AudioClip { info: audio::probe(&ogg).unwrap(), data: ogg };
        let started = Instant::now();
        let t = engine.transcribe(&clip).await.unwrap();
        println!(
            "{:.1}s audio in {:.1}s ({} threads): [{}] {}",
            clip.info.duration_secs,
            started.elapsed().as_secs_f32(),
            engine.threads,
            t.language.unwrap_or_default(),
            t.text
        );
        assert!(!t.text.is_empty());
    }
}
