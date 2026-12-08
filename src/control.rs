//! Loopback-only control API so CLI commands (e.g. `pair` via `docker exec`)
//! can drive a running server. Authenticated with a random token stored in
//! `<data_dir>/control.token` (mode 0600, readable only by the service user).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

use crate::app::SharedApp;
use crate::wa::WaStatus;

pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join("control.token")
}

pub fn write_token(data_dir: &Path) -> Result<String> {
    let token = crate::crypto::random_token(32);
    let path = token_path(data_dir);
    let _ = std::fs::remove_file(&path);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("writing {}", path.display()))?;
        f.write_all(token.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, &token)?;
    Ok(token)
}

#[derive(Clone)]
struct ControlState {
    app: SharedApp,
    token: String,
}

async fn check_token(State(s): State<ControlState>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get("x-control-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| crate::crypto::ct_eq(t.as_bytes(), s.token.as_bytes()));
    if !ok {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

async fn status(State(s): State<ControlState>) -> Response {
    match s.app.default_account() {
        Some(a) => Json(a.wa.status()).into_response(),
        None => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "no account" }))).into_response(),
    }
}

async fn pair_qr(State(s): State<ControlState>) -> Response {
    let Some(acct) = s.app.default_account() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "no account" }))).into_response();
    };
    match acct.wa.start_qr_pairing().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::CONFLICT, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct PairCode {
    phone: String,
}

async fn pair_code(State(s): State<ControlState>, Json(p): Json<PairCode>) -> Response {
    let Some(acct) = s.app.default_account() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "no account" }))).into_response();
    };
    match acct.wa.start_code_pairing(&p.phone).await {
        Ok(code) => Json(json!({ "code": code })).into_response(),
        Err(e) => (StatusCode::CONFLICT, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub fn router(app: SharedApp, token: String) -> Router {
    let state = ControlState { app, token };
    Router::new()
        .route("/control/status", get(status))
        .route("/control/pair/qr", post(pair_qr))
        .route("/control/pair/code", post(pair_code))
        .layer(middleware::from_fn_with_state(state.clone(), check_token))
        .with_state(state)
}

/// Client side used by the CLI.
pub struct ControlClient {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl ControlClient {
    pub fn new(control_listen: std::net::SocketAddr, data_dir: &Path) -> Result<Self> {
        let token = std::fs::read_to_string(token_path(data_dir))
            .context("cannot read the control token (is the server running with the same data_dir and user?)")?;
        Ok(Self {
            base: format!("http://{control_listen}"),
            token: token.trim().to_string(),
            http: reqwest::Client::builder().timeout(Duration::from_secs(120)).build()?,
        })
    }

    pub async fn status(&self) -> Result<WaStatus> {
        let r = self
            .http
            .get(format!("{}/control/status", self.base))
            .header("x-control-token", &self.token)
            .send()
            .await
            .context("cannot reach the server's control endpoint")?;
        if !r.status().is_success() {
            bail!("control API returned {}", r.status());
        }
        Ok(r.json().await?)
    }

    pub async fn pair_qr(&self) -> Result<()> {
        let r = self
            .http
            .post(format!("{}/control/pair/qr", self.base))
            .header("x-control-token", &self.token)
            .send()
            .await?;
        if !r.status().is_success() {
            let v: serde_json::Value = r.json().await.unwrap_or_default();
            bail!("{}", v["error"].as_str().unwrap_or("pairing request failed"));
        }
        Ok(())
    }

    pub async fn pair_code(&self, phone: &str) -> Result<String> {
        let r = self
            .http
            .post(format!("{}/control/pair/code", self.base))
            .header("x-control-token", &self.token)
            .json(&json!({ "phone": phone }))
            .send()
            .await?;
        let ok = r.status().is_success();
        let v: serde_json::Value = r.json().await.unwrap_or_default();
        if !ok {
            bail!("{}", v["error"].as_str().unwrap_or("pairing request failed"));
        }
        Ok(v["code"].as_str().unwrap_or_default().to_string())
    }
}
