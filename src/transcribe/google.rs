//! Google Cloud Speech-to-Text v1 (REST, API key): `speech:recognize` for
//! short notes, `speech:longrunningrecognize` plus operation polling for
//! longer ones. Audio is sent as-is (`OGG_OPUS`).

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use base64::Engine as _;
use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::{AudioClip, Engine, Transcript};

/// Synchronous recognition accepts up to one minute of audio.
const SYNC_MAX_SECS: f64 = 55.0;
/// Inline audio is limited to 10 MB.
const MAX_INLINE_BYTES: usize = 10 * 1024 * 1024;
/// Polling interval for long-running operations.
pub const POLL_EVERY: Duration = Duration::from_secs(3);

pub struct GoogleEngine {
    pub http: reqwest::Client,
    pub endpoint: String,
    pub api_key: String,
    pub language: String,
    pub model: String,
    pub poll_every: Duration,
    /// Longest wait for a long-running operation.
    pub max_wait: Duration,
}

impl GoogleEngine {
    fn config(&self, clip: &AudioClip) -> Value {
        let mut config = json!({
            "encoding": "OGG_OPUS",
            "sampleRateHertz": clip.info.google_sample_rate(),
            "audioChannelCount": clip.info.channels.clamp(1, 2),
            "languageCode": self.language,
            "enableAutomaticPunctuation": true,
        });
        if !self.model.is_empty() {
            config["model"] = json!(self.model);
        }
        config
    }

    async fn post(&self, method: &str, body: &Value) -> Result<Value> {
        let url = format!("{}/v1/speech:{method}", self.endpoint.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .header("x-goog-api-key", &self.api_key)
            .json(body)
            .timeout(Duration::from_secs(120))
            .send()
            .await
            .map_err(|e| anyhow!("Google Speech-to-Text request failed: {}", without_url(&e)))?;
        read_json(resp).await
    }

    async fn run(&self, clip: &AudioClip) -> Result<Transcript> {
        if clip.data.len() > MAX_INLINE_BYTES {
            bail!("recording is too large for Google Speech-to-Text inline audio (10 MB)");
        }
        let body = json!({
            "config": self.config(clip),
            "audio": { "content": base64::engine::general_purpose::STANDARD.encode(&clip.data) },
        });
        let result = if clip.info.duration_secs <= SYNC_MAX_SECS {
            self.post("recognize", &body).await?
        } else {
            let op = self.post("longrunningrecognize", &body).await?;
            let name = op["name"].as_str().filter(|n| safe_operation_name(n));
            let name = name.ok_or_else(|| anyhow!("Google returned no usable operation name"))?.to_string();
            self.wait(&name).await?
        };
        Ok(parse_results(&result, &self.language))
    }

    async fn wait(&self, name: &str) -> Result<Value> {
        let url = format!("{}/v1/operations/{}", self.endpoint.trim_end_matches('/'), name);
        let deadline = tokio::time::Instant::now() + self.max_wait;
        loop {
            tokio::time::sleep(self.poll_every).await;
            let resp = self
                .http
                .get(&url)
                .header("x-goog-api-key", &self.api_key)
                .timeout(Duration::from_secs(60))
                .send()
                .await
                .map_err(|e| anyhow!("Google Speech-to-Text polling failed: {}", without_url(&e)))?;
            let op = read_json(resp).await?;
            if op["done"].as_bool() == Some(true) {
                if let Some(err) = op.get("error") {
                    bail!("Google Speech-to-Text: {}", err["message"].as_str().unwrap_or("operation failed"));
                }
                return Ok(op["response"].clone());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Google Speech-to-Text did not finish within {} s", self.max_wait.as_secs());
            }
        }
    }
}

impl Engine for GoogleEngine {
    fn name(&self) -> &'static str {
        "google"
    }

    fn transcribe<'a>(&'a self, clip: &'a AudioClip) -> BoxFuture<'a, Result<Transcript>> {
        Box::pin(self.run(clip))
    }
}

/// reqwest errors include the URL; ours carry no secrets (the key is a
/// header), but keep messages short.
fn without_url(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), "speech API");
    }
    s
}

/// Operation names are numeric; refuse anything that could alter the URL.
fn safe_operation_name(s: &str) -> bool {
    !s.is_empty() && !s.contains("..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-./".contains(&b))
}

async fn read_json(resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if !status.is_success() {
        let msg = v["error"]["message"].as_str().map(str::to_string).unwrap_or_else(|| {
            text.chars().take(200).collect::<String>()
        });
        bail!("Google Speech-to-Text error (HTTP {}): {}", status.as_u16(), msg);
    }
    if v.is_null() {
        bail!("Google Speech-to-Text returned an unreadable response");
    }
    Ok(v)
}

/// Join the best alternative of every result.
fn parse_results(v: &Value, requested_language: &str) -> Transcript {
    let mut parts = Vec::new();
    let mut language = None;
    for r in v["results"].as_array().into_iter().flatten() {
        if let Some(t) = r["alternatives"][0]["transcript"].as_str() {
            let t = t.trim();
            if !t.is_empty() {
                parts.push(t.to_string());
            }
        }
        if language.is_none() {
            language = r["languageCode"].as_str().map(str::to_string);
        }
    }
    Transcript {
        text: parts.join(" "),
        language: Some(normalize_language(language.as_deref().unwrap_or(requested_language))),
    }
}

/// `iw-il` / `he-IL` -> `he`.
pub(super) fn normalize_language(code: &str) -> String {
    let base = code.split(['-', '_']).next().unwrap_or(code).to_ascii_lowercase();
    if base == "iw" { "he".into() } else { base }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::extract::{Path, State};
    use axum::http::HeaderMap;
    use axum::routing::{get, post};

    use super::*;
    use crate::transcribe::audio::OpusInfo;
    use crate::transcribe::testutil::serve;

    #[derive(Default)]
    struct Seen {
        bodies: Vec<Value>,
        keys: Vec<String>,
        polls: usize,
    }
    type S = Arc<Mutex<Seen>>;

    fn clip(secs: f64) -> AudioClip {
        AudioClip {
            data: b"OggS fake opus".to_vec(),
            info: OpusInfo {
                channels: 1,
                input_sample_rate: 16000,
                pre_skip: 312,
                output_gain: 0,
                mapping_family: 0,
                duration_secs: secs,
            },
        }
    }

    async fn mock() -> (String, S) {
        let seen: S = Default::default();
        async fn record(st: &S, headers: &HeaderMap, body: Value) {
            let mut s = st.lock().unwrap();
            s.keys.push(headers.get("x-goog-api-key").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default());
            s.bodies.push(body);
        }
        let app = axum::Router::new()
            .route(
                "/v1/speech:recognize",
                post(|State(st): State<S>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let bad_key = headers.get("x-goog-api-key").is_none_or(|k| k != "good-key");
                    record(&st, &headers, body).await;
                    if bad_key {
                        return (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(json!({"error": {"code": 403, "message": "API key not valid. Please pass a valid API key.", "status": "PERMISSION_DENIED"}})),
                        );
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({"results": [
                            {"alternatives": [{"transcript": "שלום מה שלומך", "confidence": 0.93}], "languageCode": "iw-il"},
                            {"alternatives": [{"transcript": " נדבר מחר "}]}
                        ]})),
                    )
                }),
            )
            .route(
                "/v1/speech:longrunningrecognize",
                post(|State(st): State<S>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    record(&st, &headers, body).await;
                    Json(json!({"name": "7381094"}))
                }),
            )
            .route(
                "/v1/operations/{name}",
                get(|State(st): State<S>, Path(name): Path<String>| async move {
                    let mut s = st.lock().unwrap();
                    s.polls += 1;
                    assert_eq!(name, "7381094");
                    if s.polls < 2 {
                        Json(json!({"name": name, "done": false}))
                    } else {
                        Json(json!({"name": name, "done": true, "response": {"results": [{"alternatives": [{"transcript": "הודעה ארוכה"}]}]}}))
                    }
                }),
            )
            .with_state(seen.clone());
        (serve(app).await, seen)
    }

    fn engine(endpoint: &str, key: &str) -> GoogleEngine {
        GoogleEngine {
            http: reqwest::Client::new(),
            endpoint: endpoint.into(),
            api_key: key.into(),
            language: "he-IL".into(),
            model: String::new(),
            poll_every: Duration::from_millis(10),
            max_wait: Duration::from_secs(30),
        }
    }

    #[tokio::test]
    async fn short_notes_use_recognize() {
        let (base, seen) = mock().await;
        let t = engine(&base, "good-key").transcribe(&clip(12.0)).await.unwrap();
        assert_eq!(t.text, "שלום מה שלומך נדבר מחר");
        assert_eq!(t.language.as_deref(), Some("he"));
        let s = seen.lock().unwrap();
        assert_eq!(s.keys, ["good-key"], "key goes in a header, not the URL");
        let cfg = &s.bodies[0]["config"];
        assert_eq!(cfg["encoding"], "OGG_OPUS");
        assert_eq!(cfg["sampleRateHertz"], 16000);
        assert_eq!(cfg["languageCode"], "he-IL");
        assert!(cfg.get("model").is_none());
        let audio = base64::engine::general_purpose::STANDARD.decode(s.bodies[0]["audio"]["content"].as_str().unwrap()).unwrap();
        assert_eq!(audio, b"OggS fake opus");
    }

    #[tokio::test]
    async fn long_notes_use_long_running_operations() {
        let (base, seen) = mock().await;
        let t = engine(&base, "good-key").transcribe(&clip(240.0)).await.unwrap();
        assert_eq!(t.text, "הודעה ארוכה");
        assert_eq!(t.language.as_deref(), Some("he"));
        assert_eq!(seen.lock().unwrap().polls, 2);
    }

    #[tokio::test]
    async fn api_errors_are_readable() {
        let (base, _) = mock().await;
        let err = engine(&base, "bad-key").transcribe(&clip(5.0)).await.unwrap_err().to_string();
        assert!(err.contains("HTTP 403") && err.contains("API key not valid"), "{err}");
        assert!(!err.contains("bad-key"));
    }

    #[test]
    fn language_codes() {
        assert_eq!(normalize_language("iw-il"), "he");
        assert_eq!(normalize_language("he-IL"), "he");
        assert_eq!(normalize_language("en-US"), "en");
        let t = parse_results(&json!({}), "he-IL");
        assert_eq!(t.text, "");
    }
}
