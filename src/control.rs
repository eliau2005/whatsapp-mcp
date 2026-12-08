//! Loopback-only control API so CLI commands (e.g. `pair` via `docker exec`)
//! can drive a running server. Authenticated with a random token stored in
//! `<data_dir>/control.token` (mode 0600, readable only by the service user).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{Account, SharedApp};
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

#[derive(Deserialize)]
struct AccountQuery {
    account: Option<String>,
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

/// The account a CLI command names (id, label or phone), or the only one.
fn pick(s: &ControlState, account: Option<&str>) -> Result<Arc<Account>, Response> {
    let all = s.app.all_accounts();
    let names = || all.iter().map(|a| a.label.clone()).collect::<Vec<_>>().join(", ");
    match account.map(str::trim).filter(|a| !a.is_empty()) {
        Some(r) => all
            .iter()
            .find(|a| a.matches(r))
            .cloned()
            .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no account '{r}' (accounts: {})", names()))),
        None => match all.len() {
            0 => Err(err(StatusCode::SERVICE_UNAVAILABLE, "no account")),
            1 => Ok(all[0].clone()),
            _ => Err(err(
                StatusCode::BAD_REQUEST,
                format!("several WhatsApp accounts exist; choose one with --account ({})", names()),
            )),
        },
    }
}

/// One account as reported to the CLI.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccountStatus {
    pub id: String,
    pub label: String,
    pub status: WaStatus,
}

async fn status(State(s): State<ControlState>, Query(q): Query<AccountQuery>) -> Response {
    match pick(&s, q.account.as_deref()) {
        Ok(a) => Json(a.wa.status()).into_response(),
        Err(r) => r,
    }
}

async fn list_accounts(State(s): State<ControlState>) -> Response {
    let list: Vec<AccountStatus> = s
        .app
        .all_accounts()
        .iter()
        .map(|a| AccountStatus { id: a.id.clone(), label: a.label.clone(), status: a.wa.status() })
        .collect();
    Json(list).into_response()
}

#[derive(Deserialize)]
struct NewAccount {
    label: String,
}

async fn create_account(State(s): State<ControlState>, Json(n): Json<NewAccount>) -> Response {
    match s.app.add_account(&n.label, "cli").await {
        Ok(a) => Json(json!({ "id": a.id, "label": a.label })).into_response(),
        Err(e) => err(StatusCode::CONFLICT, e.to_string()),
    }
}

async fn pair_qr(State(s): State<ControlState>, Query(q): Query<AccountQuery>) -> Response {
    let acct = match pick(&s, q.account.as_deref()) {
        Ok(a) => a,
        Err(r) => return r,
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

async fn pair_code(State(s): State<ControlState>, Query(q): Query<AccountQuery>, Json(p): Json<PairCode>) -> Response {
    let acct = match pick(&s, q.account.as_deref()) {
        Ok(a) => a,
        Err(r) => return r,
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
        .route("/control/accounts", get(list_accounts).post(create_account))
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

    fn url(&self, path: &str, account: Option<&str>) -> Result<url::Url> {
        let mut u = url::Url::parse(&format!("{}{path}", self.base))?;
        if let Some(a) = account {
            u.query_pairs_mut().append_pair("account", a);
        }
        Ok(u)
    }

    async fn error_of(r: reqwest::Response, fallback: &str) -> anyhow::Error {
        let status = r.status();
        let v: serde_json::Value = r.json().await.unwrap_or_default();
        anyhow::anyhow!("{}", v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("{fallback} ({status})")))
    }

    pub async fn status(&self, account: Option<&str>) -> Result<WaStatus> {
        let r = self
            .http
            .get(self.url("/control/status", account)?)
            .header("x-control-token", &self.token)
            .send()
            .await
            .context("cannot reach the server's control endpoint")?;
        if !r.status().is_success() {
            return Err(Self::error_of(r, "control API error").await);
        }
        Ok(r.json().await?)
    }

    pub async fn accounts(&self) -> Result<Vec<AccountStatus>> {
        let r = self
            .http
            .get(self.url("/control/accounts", None)?)
            .header("x-control-token", &self.token)
            .send()
            .await
            .context("cannot reach the server's control endpoint")?;
        if !r.status().is_success() {
            return Err(Self::error_of(r, "control API error").await);
        }
        Ok(r.json().await?)
    }

    /// Register a new account on the running server; returns its id.
    pub async fn create_account(&self, label: &str) -> Result<String> {
        let r = self
            .http
            .post(self.url("/control/accounts", None)?)
            .header("x-control-token", &self.token)
            .json(&json!({ "label": label }))
            .send()
            .await?;
        if !r.status().is_success() {
            return Err(Self::error_of(r, "could not create the account").await);
        }
        let v: serde_json::Value = r.json().await?;
        Ok(v["id"].as_str().unwrap_or_default().to_string())
    }

    pub async fn pair_qr(&self, account: Option<&str>) -> Result<()> {
        let r = self
            .http
            .post(self.url("/control/pair/qr", account)?)
            .header("x-control-token", &self.token)
            .send()
            .await?;
        if !r.status().is_success() {
            let v: serde_json::Value = r.json().await.unwrap_or_default();
            bail!("{}", v["error"].as_str().unwrap_or("pairing request failed"));
        }
        Ok(())
    }

    pub async fn pair_code(&self, account: Option<&str>, phone: &str) -> Result<String> {
        let r = self
            .http
            .post(self.url("/control/pair/code", account)?)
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
