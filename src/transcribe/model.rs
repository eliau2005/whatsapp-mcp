//! The local Whisper model file: downloaded on first use into
//! `<data_dir>/models`, written to a `.part` file, checked (size and SHA-256)
//! and only then renamed into place, so a present file is a complete one.
// Without the local engine nothing downloads models (the status type stays in use).
#![cfg_attr(not(feature = "local-stt"), allow(dead_code))]

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

/// Refuse downloads beyond this when no size is configured.
const MAX_UNKNOWN_SIZE: u64 = 4 * 1024 * 1024 * 1024;
/// After a failed download, wait this long before trying again on our own.
const RETRY_AFTER: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ModelStatus {
    /// Not downloaded yet (happens on first use).
    Missing,
    Downloading { done: u64, total: Option<u64> },
    /// Present (and verified when a checksum is configured, once per process).
    Ready { bytes: u64 },
    Failed { error: String },
}

pub struct ModelManager {
    path: PathBuf,
    url: String,
    sha256: Option<String>,
    size: Option<u64>,
    http: reqwest::Client,
    state: Mutex<State>,
    /// Serialises downloads and verification.
    work: tokio::sync::Mutex<()>,
}

struct State {
    status: ModelStatus,
    verified: bool,
    failed_at: Option<Instant>,
}

impl ModelManager {
    pub fn new(path: PathBuf, url: String, sha256: Option<String>, size: Option<u64>, http: reqwest::Client) -> Self {
        let status = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => ModelStatus::Ready { bytes: m.len() },
            _ => ModelStatus::Missing,
        };
        Self {
            path,
            url,
            sha256: sha256.map(|s| s.to_ascii_lowercase()),
            size,
            http,
            state: Mutex::new(State { status, verified: false, failed_at: None }),
            work: tokio::sync::Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn status(&self) -> ModelStatus {
        self.lock().status.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, status: ModelStatus) {
        let mut s = self.lock();
        if matches!(status, ModelStatus::Failed { .. }) {
            s.failed_at = Some(Instant::now());
        }
        s.status = status;
    }

    /// True if the model is present and verified (no I/O).
    pub fn is_ready(&self) -> bool {
        let s = self.lock();
        s.verified && matches!(s.status, ModelStatus::Ready { .. })
    }

    /// Whether a background download should start now (not running, not
    /// recently failed unless `force`).
    pub fn should_fetch(&self, force: bool) -> bool {
        let s = self.lock();
        match &s.status {
            ModelStatus::Downloading { .. } => false,
            ModelStatus::Ready { .. } => !s.verified,
            ModelStatus::Missing => true,
            ModelStatus::Failed { .. } => force || s.failed_at.is_none_or(|t| t.elapsed() >= RETRY_AFTER),
        }
    }

    /// Make sure the model file is present and intact, downloading it if needed.
    pub async fn ensure(&self) -> Result<PathBuf> {
        let _guard = self.work.lock().await;
        if self.is_ready() {
            return Ok(self.path.clone());
        }
        let result = self.ensure_locked().await;
        match &result {
            Ok(bytes) => {
                let mut s = self.lock();
                s.status = ModelStatus::Ready { bytes: *bytes };
                s.verified = true;
            }
            Err(e) => self.set(ModelStatus::Failed { error: format!("{e:#}") }),
        }
        result.map(|_| self.path.clone())
    }

    async fn ensure_locked(&self) -> Result<u64> {
        if let Ok(meta) = tokio::fs::metadata(&self.path).await {
            // Present: check it once per process.
            let path = self.path.clone();
            let (len, sha) = tokio::task::spawn_blocking(move || hash_file(&path)).await??;
            debug_assert_eq!(len, meta.len());
            if let Err(e) = self.check(len, &sha) {
                bail!("{} is not the expected model ({e}); delete it to download again", self.path.display());
            }
            return Ok(len);
        }
        self.download().await
    }

    fn check(&self, len: u64, sha: &str) -> Result<()> {
        if let Some(size) = self.size
            && len != size
        {
            bail!("size {len} bytes, expected {size}");
        }
        if let Some(want) = &self.sha256
            && sha != want
        {
            bail!("SHA-256 {sha}, expected {want}");
        }
        Ok(())
    }

    async fn download(&self) -> Result<u64> {
        let dir = self.path.parent().context("model path has no directory")?;
        tokio::fs::create_dir_all(dir)
            .await
            .with_context(|| format!("creating {}", dir.display()))?;
        let part = self.path.with_extension("part");
        tracing::info!(url = %self.url, path = %self.path.display(), "downloading speech recognition model");
        self.set(ModelStatus::Downloading { done: 0, total: self.size });
        let mut resp = self
            .http
            .get(&self.url)
            .send()
            .await
            .map_err(|e| anyhow!("model download failed: {e}"))?;
        if !resp.status().is_success() {
            bail!("model download failed: HTTP {}", resp.status());
        }
        let total = self.size.or(resp.content_length());
        let cap = self.size.unwrap_or(MAX_UNKNOWN_SIZE);
        if let Some(t) = resp.content_length()
            && t > cap
        {
            bail!("model download is {t} bytes, more than the expected {cap}");
        }
        let mut file = tokio::fs::File::create(&part)
            .await
            .with_context(|| format!("creating {}", part.display()))?;
        let mut hasher = Sha256::new();
        let mut done = 0u64;
        let mut last_report = Instant::now();
        let result: Result<()> = async {
            while let Some(chunk) = resp.chunk().await.map_err(|e| anyhow!("model download interrupted: {e}"))? {
                done += chunk.len() as u64;
                if done > cap {
                    bail!("model download exceeds the expected {cap} bytes");
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
                if last_report.elapsed() >= Duration::from_millis(500) {
                    last_report = Instant::now();
                    self.set(ModelStatus::Downloading { done, total });
                }
            }
            file.flush().await?;
            file.sync_all().await?;
            let sha = hex::encode(hasher.finalize_reset());
            self.check(done, &sha)?;
            Ok(())
        }
        .await;
        drop(file);
        if let Err(e) = result {
            let _ = tokio::fs::remove_file(&part).await;
            return Err(e);
        }
        tokio::fs::rename(&part, &self.path)
            .await
            .with_context(|| format!("moving the model into {}", self.path.display()))?;
        tracing::info!(bytes = done, path = %self.path.display(), "speech recognition model ready");
        Ok(done)
    }
}

/// Length and SHA-256 (hex) of a file.
fn hash_file(path: &Path) -> Result<(u64, String)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        len += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((len, hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcribe::testutil::serve;

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[tokio::test]
    async fn downloads_verifies_and_installs_atomically() {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let body = data.clone();
        let base = serve(axum::Router::new().route("/m.bin", axum::routing::get(move || async move { body.clone() }))).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models").join("m.bin");
        let http = reqwest::Client::new();

        // Wrong checksum: nothing is installed, the partial file is removed.
        let bad = ModelManager::new(path.clone(), format!("{base}/m.bin"), Some("00".repeat(32)), None, http.clone());
        assert_eq!(bad.status(), ModelStatus::Missing);
        let err = bad.ensure().await.unwrap_err().to_string();
        assert!(err.contains("SHA-256"), "{err}");
        assert!(!path.exists() && !path.with_extension("part").exists());
        assert!(matches!(bad.status(), ModelStatus::Failed { .. }));
        assert!(!bad.should_fetch(false), "no immediate automatic retry");
        assert!(bad.should_fetch(true));

        // Wrong size.
        let bad = ModelManager::new(path.clone(), format!("{base}/m.bin"), None, Some(10), http.clone());
        assert!(bad.ensure().await.is_err());
        assert!(!path.exists());

        // Right checksum and size.
        let m = ModelManager::new(path.clone(), format!("{base}/m.bin"), Some(sha(&data)), Some(data.len() as u64), http.clone());
        assert!(m.should_fetch(false));
        assert_eq!(m.ensure().await.unwrap(), path);
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert!(m.is_ready());
        assert_eq!(m.status(), ModelStatus::Ready { bytes: data.len() as u64 });

        // A later process verifies the existing file instead of downloading.
        let again = ModelManager::new(path.clone(), "http://127.0.0.1:9/unreachable".into(), Some(sha(&data)), None, http.clone());
        assert!(!again.is_ready(), "verified once per process before use");
        again.ensure().await.unwrap();
        // A tampered file is refused.
        std::fs::write(&path, b"tampered").unwrap();
        let tampered = ModelManager::new(path.clone(), "http://127.0.0.1:9/unreachable".into(), Some(sha(&data)), None, http);
        assert!(tampered.ensure().await.unwrap_err().to_string().contains("not the expected model"));
    }

    #[tokio::test]
    async fn http_errors_are_reported() {
        let base = serve(axum::Router::new()).await;
        let dir = tempfile::tempdir().unwrap();
        let m = ModelManager::new(dir.path().join("x.bin"), format!("{base}/missing"), None, None, reqwest::Client::new());
        assert!(m.ensure().await.unwrap_err().to_string().contains("404"));
    }
}
