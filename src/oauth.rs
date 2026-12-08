//! Minimal OAuth 2.1 authorization server for the MCP endpoint:
//! RFC 8414 / RFC 9728 metadata, RFC 7591 dynamic client registration
//! (redirect URIs restricted to claude.ai / claude.com), authorization code +
//! PKCE (S256 only), rotating refresh tokens with reuse detection, revocation,
//! and a consent screen that requires the admin password AND a TOTP code.

use std::time::Duration;

use axum::Form;
use axum::Json;
use axum::extract::{Extension, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{App, SharedApp};
use crate::crypto::{self, token_hash};
use crate::db::{self, now};
use crate::web::{ClientIp, esc, page};

pub const SCOPE: &str = "whatsapp";
const CODE_TTL: i64 = 120;
const AUTHZ_FORM_TTL: i64 = 900;
/// How long the account-selection step stays valid after password + TOTP.
const ACCOUNT_STEP_TTL: i64 = 300;

/// Identity attached to authenticated `/mcp` requests.
#[derive(Debug, Clone)]
pub struct AuthInfo {
    pub client_id: String,
}

// ---------------------------------------------------------------------------
// Redirect URI policy
// ---------------------------------------------------------------------------

/// Only HTTPS callbacks on claude.ai / claude.com (or their subdomains).
pub fn redirect_uri_allowed(uri: &str) -> bool {
    let Ok(u) = url::Url::parse(uri) else { return false };
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return false;
    }
    if u.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(url::Host::Domain(host)) = u.host() else { return false };
    let host = host.to_ascii_lowercase();
    ["claude.ai", "claude.com"]
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

// ---------------------------------------------------------------------------
// Admin credential check (shared with the dashboard login)
// ---------------------------------------------------------------------------

pub enum CredError {
    RateLimited(Duration),
    Invalid,
    NotConfigured,
}

impl CredError {
    pub fn message(&self) -> String {
        match self {
            CredError::RateLimited(d) => format!("Too many attempts. Try again in {} seconds.", d.as_secs().max(1)),
            CredError::Invalid => "Wrong password or authenticator code.".into(),
            CredError::NotConfigured => {
                "Admin password and TOTP are not configured on the server (see README).".into()
            }
        }
    }
}

/// Verify password + TOTP. Both are always evaluated; TOTP codes are single use.
pub async fn verify_admin(app: &App, ip: &str, password: &str, code: &str) -> Result<(), CredError> {
    if !app.admin.configured() {
        return Err(CredError::NotConfigured);
    }
    app.auth_ip_limiter.check(ip).map_err(CredError::RateLimited)?;
    app.auth_global_limiter.check("global").map_err(CredError::RateLimited)?;

    let hash = app.admin.password_hash.clone().expect("configured");
    let pw = zeroize::Zeroizing::new(password.to_string());
    let password_ok = tokio::task::spawn_blocking(move || {
        use argon2::PasswordVerifier;
        match argon2::PasswordHash::new(&hash) {
            Ok(parsed) => argon2::Argon2::default()
                .verify_password(pw.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    })
    .await
    .unwrap_or(false);

    let totp = app.admin.totp.as_ref().expect("configured");
    let code: String = code.chars().filter(char::is_ascii_digit).collect();
    let matched_step = if code.len() == usize::from(totp.digits()) {
        totp.check(&code, now() as u64)
    } else {
        None
    };
    let totp_ok = match matched_step {
        Some(s) if password_ok => {
            // Replay protection: each time step can be used once.
            app.server_db
                .call(move |c| {
                    let last: u64 = db::kv_get(c, "totp_last_step")?
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if s <= last {
                        return Ok(false);
                    }
                    db::kv_set(c, "totp_last_step", &s.to_string())?;
                    Ok(true)
                })
                .await
                .unwrap_or(false)
        }
        Some(_) => true,
        None => false,
    };
    if password_ok && totp_ok {
        Ok(())
    } else {
        tracing::warn!(target: "audit", ip, "failed admin authentication");
        Err(CredError::Invalid)
    }
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

pub async fn protected_resource_metadata(State(app): State<SharedApp>) -> impl IntoResponse {
    let base = &app.cfg.server.public_url;
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
        "resource_name": "WhatsApp MCP",
    }))
}

pub async fn authorization_server_metadata(State(app): State<SharedApp>) -> impl IntoResponse {
    let base = &app.cfg.server.public_url;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "revocation_endpoint": format!("{base}/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [SCOPE],
        "authorization_response_iss_parameter_supported": true,
    }))
}

// ---------------------------------------------------------------------------
// Dynamic client registration (RFC 7591)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (status, Json(json!({ "error": error, "error_description": description }))).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn register(State(app): State<SharedApp>, Json(req): Json<RegisterRequest>) -> Response {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 10 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "between 1 and 10 redirect_uris are required");
    }
    if let Some(bad) = req.redirect_uris.iter().find(|u| !redirect_uri_allowed(u)) {
        tracing::warn!(target: "audit", uri = %bad, "rejected client registration with disallowed redirect URI");
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "only https callback URLs on claude.ai or claude.com are allowed",
        );
    }
    let method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "client_secret_basic".into());
    if !matches!(method.as_str(), "none" | "client_secret_post" | "client_secret_basic") {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "unsupported token_endpoint_auth_method");
    }
    if let Some(g) = &req.grant_types
        && g.iter().any(|g| g != "authorization_code" && g != "refresh_token")
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "unsupported grant_types");
    }
    if let Some(r) = &req.response_types
        && r.iter().any(|r| r != "code")
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "unsupported response_types");
    }
    let client_id = format!("wamcp_{}", crypto::random_token(16));
    let secret = (method != "none").then(|| crypto::random_token(32));
    let secret_hash = secret.as_deref().map(token_hash);
    let name = req
        .client_name
        .clone()
        .map(|n| n.chars().take(100).collect::<String>());
    let uris = serde_json::to_string(&req.redirect_uris).expect("json");
    let issued = now();
    let (cid, m2, n2) = (client_id.clone(), method.clone(), name.clone());
    let stored = app
        .server_db
        .call(move |c| {
            c.execute(
                "INSERT INTO oauth_clients (client_id, secret_hash, client_name, redirect_uris, auth_method, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![cid, secret_hash, n2, uris, m2, issued],
            )?;
            db::audit(c, "anonymous", "oauth_register", Some(&cid), None, "ok", &json!({ "client_name": n2 }))
        })
        .await;
    if stored.is_err() {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "could not store client");
    }
    let mut body = json!({
        "client_id": client_id,
        "client_id_issued_at": issued,
        "redirect_uris": req.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
        "scope": req.scope.unwrap_or_else(|| SCOPE.into()),
    });
    if let Some(n) = name {
        body["client_name"] = json!(n);
    }
    if let Some(s) = secret {
        body["client_secret"] = json!(s);
        body["client_secret_expires_at"] = json!(0);
    }
    let mut resp = (StatusCode::CREATED, Json(body)).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

struct Client {
    client_id: String,
    secret_hash: Option<String>,
    client_name: Option<String>,
    redirect_uris: Vec<String>,
}

async fn load_client(app: &App, client_id: &str) -> Option<Client> {
    let id = client_id.to_string();
    app.server_db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT client_id, secret_hash, client_name, redirect_uris FROM oauth_clients WHERE client_id = ?1",
                params![id],
                |r| {
                    let uris: String = r.get(3)?;
                    Ok(Client {
                        client_id: r.get(0)?,
                        secret_hash: r.get(1)?,
                        client_name: r.get(2)?,
                        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
                    })
                },
            )
            .optional()?)
        })
        .await
        .ok()
        .flatten()
}

// ---------------------------------------------------------------------------
// Authorization endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

/// Validated request, carried through the consent form under an HMAC.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingAuthz {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: String,
    resource: Option<String>,
    exp: i64,
}

fn redirect_with(redirect_uri: &str, pairs: &[(&str, &str)]) -> Response {
    let mut u = url::Url::parse(redirect_uri).expect("validated redirect URI");
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
    }
    Redirect::to(u.as_str()).into_response()
}

fn error_page(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        page("Authorization error", &format!("<h1>Authorization error</h1><p class=err>{}</p>", esc(msg)), None),
    )
        .into_response()
}

async fn validate_authorize(app: &App, p: &AuthorizeParams) -> Result<(PendingAuthz, Client), Response> {
    let Some(client_id) = p.client_id.as_deref() else {
        return Err(error_page("missing client_id"));
    };
    let Some(client) = load_client(app, client_id).await else {
        return Err(error_page("unknown client"));
    };
    let redirect_uri = match p.redirect_uri.as_deref() {
        Some(r) if client.redirect_uris.iter().any(|u| u == r) && redirect_uri_allowed(r) => r.to_string(),
        Some(_) => return Err(error_page("redirect_uri is not registered for this client")),
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => return Err(error_page("missing redirect_uri")),
    };
    let state = p.state.clone();
    let err = |code: &str, desc: &str| {
        let mut pairs = vec![("error", code), ("error_description", desc), ("iss", app.cfg.server.public_url.as_str())];
        if let Some(s) = &state {
            pairs.push(("state", s));
        }
        redirect_with(&redirect_uri, &pairs)
    };
    if p.response_type.as_deref() != Some("code") {
        return Err(err("unsupported_response_type", "only response_type=code is supported"));
    }
    let Some(challenge) = p.code_challenge.clone().filter(|c| (43..=128).contains(&c.len())) else {
        return Err(err("invalid_request", "PKCE code_challenge is required"));
    };
    if p.code_challenge_method.as_deref() != Some("S256") {
        return Err(err("invalid_request", "code_challenge_method must be S256"));
    }
    if let Some(res) = &p.resource {
        let base = &app.cfg.server.public_url;
        let r = res.trim_end_matches('/');
        if r != format!("{base}/mcp") && r != base {
            return Err(err("invalid_target", "unknown resource"));
        }
    }
    Ok((
        PendingAuthz {
            client_id: client.client_id.clone(),
            redirect_uri,
            code_challenge: challenge,
            state,
            scope: SCOPE.into(),
            resource: p.resource.clone(),
            exp: now() + AUTHZ_FORM_TTL,
        },
        client,
    ))
}

fn consent_page(app: &App, req: &PendingAuthz, client: &Client, error: Option<&str>) -> Response {
    let blob = crypto::b64url(serde_json::to_string(req).expect("json").as_bytes());
    let sig = crypto::sign(&app.keys.form_signing, &format!("authz:{blob}"));
    let host = url::Url::parse(&req.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let name = client.client_name.as_deref().unwrap_or("An MCP client");
    let body = format!(
        r#"<h1>Connect to your WhatsApp?</h1>
<p><b>{name}</b> (client <code>{cid}</code>) wants access to your WhatsApp: read chats, search messages,
send messages and files, and mark chats as read. Next you choose which WhatsApp accounts it may use.
After approval you will be sent to <b>{host}</b>.</p>
{error}
<form method="post" action="/authorize" autocomplete="off">
<input type="hidden" name="req" value="{blob}"><input type="hidden" name="sig" value="{sig}">
<label>Admin password<input type="password" name="password" required autofocus></label>
<label>Authenticator code<input name="totp" inputmode="numeric" pattern="[0-9 ]{{6,8}}" required></label>
<div class=row><button name="action" value="approve">Approve</button>
<button name="action" value="deny" class=secondary formnovalidate>Deny</button></div>
</form>
<p class=muted>Only approve if you started this connection yourself just now.</p>"#,
        name = esc(name),
        cid = esc(&client.client_id),
        host = esc(&host),
        error = error.map(|e| format!("<p class=err>{}</p>", esc(e))).unwrap_or_default(),
    );
    page("Authorize access", &body, None).into_response()
}

pub async fn authorize_get(State(app): State<SharedApp>, Query(p): Query<AuthorizeParams>) -> Response {
    match validate_authorize(&app, &p).await {
        Ok((req, client)) => consent_page(&app, &req, &client, None),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    req: String,
    sig: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: String,
    action: Option<String>,
}

pub async fn authorize_post(
    State(app): State<SharedApp>,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<AuthorizeForm>,
) -> Response {
    if !crypto::verify(&app.keys.form_signing, &format!("authz:{}", f.req), &f.sig) {
        return error_page("invalid or tampered authorization request");
    }
    let Some(req) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(f.req.as_bytes())
        .ok()
        .and_then(|b| serde_json::from_slice::<PendingAuthz>(&b).ok())
    else {
        return error_page("invalid authorization request");
    };
    if req.exp < now() {
        return error_page("this authorization page expired; start the connection again");
    }
    let Some(client) = load_client(&app, &req.client_id).await else {
        return error_page("unknown client");
    };
    if !client.redirect_uris.contains(&req.redirect_uri) || !redirect_uri_allowed(&req.redirect_uri) {
        return error_page("redirect_uri is not registered for this client");
    }
    let iss = app.cfg.server.public_url.clone();
    if f.action.as_deref() == Some("deny") {
        let mut pairs = vec![("error", "access_denied"), ("iss", iss.as_str())];
        if let Some(s) = &req.state {
            pairs.push(("state", s));
        }
        return redirect_with(&req.redirect_uri, &pairs);
    }
    if let Err(e) = verify_admin(&app, &ip.0, &f.password, &f.totp).await {
        return consent_page(&app, &req, &client, Some(&e.message()));
    }
    // Step 2: which accounts may this connection use?
    let step = AccountStep {
        req,
        nonce: crypto::random_token(24),
        exp: now() + ACCOUNT_STEP_TTL,
    };
    let (nonce, exp) = (step.nonce.clone(), step.exp);
    let stored = app
        .server_db
        .call(move |c| {
            c.execute("DELETE FROM oauth_consents WHERE expires_at < ?1", params![now()])?;
            c.execute("INSERT INTO oauth_consents (nonce, expires_at) VALUES (?1, ?2)", params![nonce, exp])?;
            Ok(())
        })
        .await;
    if stored.is_err() {
        return error_page("internal error");
    }
    accounts_page(&app, &step, &client, None).await
}

/// The account-selection step, carried in a signed, expiring, single-use form.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountStep {
    req: PendingAuthz,
    nonce: String,
    exp: i64,
}

fn sign_step(app: &App, step: &AccountStep) -> (String, String) {
    let blob = crypto::b64url(serde_json::to_string(step).expect("json").as_bytes());
    let sig = crypto::sign(&app.keys.form_signing, &format!("authz-accounts:{blob}"));
    (blob, sig)
}

async fn accounts_page(app: &App, step: &AccountStep, client: &Client, error: Option<&str>) -> Response {
    let (blob, sig) = sign_step(app, step);
    let rows = app.account_rows().await;
    let accounts = app.all_accounts();
    let name = client.client_name.as_deref().unwrap_or("An MCP client");
    let mut list = String::new();
    for a in &accounts {
        let status = a.wa.status();
        let phone = status
            .phone
            .clone()
            .or_else(|| rows.iter().find(|r| r.id == a.id).and_then(|r| r.phone.clone()))
            .map(|p| format!("+{p}"))
            .unwrap_or_else(|| "not linked".into());
        let state = status.state.as_str();
        list.push_str(&format!(
            r#"<label style="font-weight:400"><input type=checkbox name="acct_{id}" value=1 style="display:inline;width:auto"{checked}> <b>{label}</b> · {phone} · <span class=pill>{state}</span></label>"#,
            id = esc(&a.id),
            checked = if accounts.len() == 1 { " checked" } else { "" },
            label = esc(&a.label),
            phone = esc(&phone),
            state = esc(state),
        ));
    }
    if accounts.is_empty() {
        list.push_str("<p class=err>No WhatsApp account is configured. Add one in the admin dashboard first.</p>");
    }
    let body = format!(
        r#"<h1>Choose WhatsApp accounts</h1>
<p><b>{name}</b> (client <code>{cid}</code>) will be able to use only the accounts you select. You can change this
later under "Connected apps" in the admin dashboard.</p>
{error}
<form method="post" action="/authorize/accounts" autocomplete="off">
<input type="hidden" name="step" value="{blob}"><input type="hidden" name="sig" value="{sig}">
{list}
<div class=row><button name="action" value="approve">Allow access</button>
<button name="action" value="deny" class=secondary>Deny</button></div>
</form>
<p class=muted>At least one account is required. This page expires in a few minutes.</p>"#,
        name = esc(name),
        cid = esc(&client.client_id),
        error = error.map(|e| format!("<p class=err>{}</p>", esc(e))).unwrap_or_default(),
    );
    page("Choose accounts", &body, None).into_response()
}

/// Step 2 of the consent screen: store the selected account grants and only
/// then issue the authorization code.
pub async fn authorize_accounts_post(
    State(app): State<SharedApp>,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<std::collections::HashMap<String, String>>,
) -> Response {
    let (Some(blob), Some(sig)) = (f.get("step"), f.get("sig")) else {
        return error_page("invalid authorization request");
    };
    if !crypto::verify(&app.keys.form_signing, &format!("authz-accounts:{blob}"), sig) {
        return error_page("invalid or tampered authorization request");
    }
    let Some(step) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(blob.as_bytes())
        .ok()
        .and_then(|b| serde_json::from_slice::<AccountStep>(&b).ok())
    else {
        return error_page("invalid authorization request");
    };
    if step.exp < now() || step.req.exp < now() {
        return error_page("this authorization page expired; start the connection again");
    }
    let req = step.req.clone();
    let Some(client) = load_client(&app, &req.client_id).await else {
        return error_page("unknown client");
    };
    if !client.redirect_uris.contains(&req.redirect_uri) || !redirect_uri_allowed(&req.redirect_uri) {
        return error_page("redirect_uri is not registered for this client");
    }
    let iss = app.cfg.server.public_url.clone();
    let deny = f.get("action").map(String::as_str) == Some("deny");
    let selected: Vec<String> = app
        .all_accounts()
        .iter()
        .filter(|a| f.contains_key(&format!("acct_{}", a.id)))
        .map(|a| a.id.clone())
        .collect();
    if !deny && selected.is_empty() {
        return accounts_page(&app, &step, &client, Some("Select at least one account.")).await;
    }
    // Single use: the step's nonce is consumed by the first decision.
    let nonce = step.nonce.clone();
    let fresh = app
        .server_db
        .call(move |c| {
            Ok(c.execute(
                "DELETE FROM oauth_consents WHERE nonce = ?1 AND expires_at >= ?2",
                params![nonce, now()],
            )? == 1)
        })
        .await
        .unwrap_or(false);
    if !fresh {
        return error_page("this authorization page was already used or expired; start the connection again");
    }
    if deny {
        let mut pairs = vec![("error", "access_denied"), ("iss", iss.as_str())];
        if let Some(s) = &req.state {
            pairs.push(("state", s));
        }
        return redirect_with(&req.redirect_uri, &pairs);
    }
    let code = format!("wam_ac_{}", crypto::random_token(32));
    let code_hash = token_hash(&code);
    let r = req.clone();
    let ip_s = ip.0.clone();
    let stored = app
        .server_db
        .call(move |c| {
            let tx = c.transaction()?;
            crate::accounts::set_client_accounts(&tx, &r.client_id, &selected)?;
            tx.execute(
                "INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, code_challenge, scope, resource, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![code_hash, r.client_id, r.redirect_uri, r.code_challenge, r.scope, r.resource, now() + CODE_TTL],
            )?;
            db::audit(
                &tx,
                "admin",
                "oauth_authorize",
                Some(&r.client_id),
                None,
                "approved",
                &json!({ "ip": ip_s, "accounts": selected }),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await;
    if stored.is_err() {
        return error_page("internal error");
    }
    let mut pairs = vec![("code", code.as_str()), ("iss", iss.as_str())];
    if let Some(s) = &req.state {
        pairs.push(("state", s));
    }
    redirect_with(&req.redirect_uri, &pairs)
}

// ---------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

/// Authenticate the client per its registered method. Returns the client id.
async fn authenticate_client(
    app: &App,
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<Client, Response> {
    let mut id = form_id.map(str::to_string);
    let mut secret = form_secret.map(str::to_string);
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(b64) = auth.strip_prefix("Basic ")
        && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
        && let Ok(s) = String::from_utf8(decoded)
        && let Some((u, p)) = s.split_once(':')
    {
        let dec = |x: &str| url::form_urlencoded::parse(format!("x={x}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default();
        id = Some(dec(u));
        secret = Some(dec(p));
    }
    let invalid = || oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed");
    let Some(id) = id else { return Err(invalid()) };
    let Some(client) = load_client(app, &id).await else { return Err(invalid()) };
    if let Some(hash) = &client.secret_hash {
        match secret {
            Some(s) if crypto::ct_eq(token_hash(&s).as_bytes(), hash.as_bytes()) => {}
            _ => return Err(invalid()),
        }
    }
    Ok(client)
}

fn issue_tokens(conn: &rusqlite::Connection, app: &App, client_id: &str, resource: Option<&str>, family: &str) -> anyhow::Result<serde_json::Value> {
    let access = format!("wam_at_{}", crypto::random_token(32));
    let refresh = format!("wam_rt_{}", crypto::random_token(32));
    let t = now();
    let access_ttl = app.cfg.auth.access_token_ttl_secs as i64;
    let refresh_ttl = app.cfg.auth.refresh_token_ttl_secs as i64;
    for (tok, kind, ttl) in [(&access, "access", access_ttl), (&refresh, "refresh", refresh_ttl)] {
        conn.execute(
            "INSERT INTO oauth_tokens (token_hash, kind, client_id, scope, resource, family_id, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![token_hash(tok), kind, client_id, SCOPE, resource, family, t + ttl, t],
        )?;
    }
    conn.execute(
        "UPDATE oauth_clients SET last_used_at = ?2 WHERE client_id = ?1",
        params![client_id, t],
    )?;
    Ok(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": access_ttl,
        "refresh_token": refresh,
        "scope": SCOPE,
    }))
}

pub async fn token(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    let client = match authenticate_client(&app, &headers, f.client_id.as_deref(), f.client_secret.as_deref()).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let app2 = app.clone();
    let result: anyhow::Result<Result<serde_json::Value, (&'static str, &'static str)>> = match f.grant_type.as_deref() {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (f.code.clone(), f.code_verifier.clone()) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code and code_verifier are required");
            };
            let redirect_uri = f.redirect_uri.clone();
            let client_id = client.client_id.clone();
            app.server_db
                .call(move |c| {
                    let tx = c.transaction()?;
                    let hash = token_hash(&code);
                    let row: Option<(String, String, String, Option<String>, i64, bool)> = tx
                        .query_row(
                            "SELECT client_id, redirect_uri, code_challenge, resource, expires_at, used FROM oauth_codes WHERE code_hash = ?1",
                            params![hash],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                        )
                        .optional()?;
                    let Some((cid, ruri, challenge, resource, exp, used)) = row else {
                        return Ok(Err(("invalid_grant", "unknown authorization code")));
                    };
                    if used {
                        // Code replay: revoke everything issued from it.
                        tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ?1", params![hash])?;
                        tx.commit()?;
                        tracing::warn!(target: "audit", client = %cid, "authorization code reuse detected; tokens revoked");
                        return Ok(Err(("invalid_grant", "authorization code already used")));
                    }
                    tx.execute("UPDATE oauth_codes SET used = 1 WHERE code_hash = ?1", params![hash])?;
                    if exp < now() {
                        tx.commit()?;
                        return Ok(Err(("invalid_grant", "authorization code expired")));
                    }
                    if cid != client_id || redirect_uri.as_deref().is_some_and(|r| r != ruri) {
                        tx.commit()?;
                        return Ok(Err(("invalid_grant", "code was issued to another client or redirect_uri")));
                    }
                    if !crypto::pkce_s256_matches(&verifier, &challenge) {
                        tx.commit()?;
                        return Ok(Err(("invalid_grant", "PKCE verification failed")));
                    }
                    let body = issue_tokens(&tx, &app2, &cid, resource.as_deref(), &hash)?;
                    db::audit(&tx, &format!("oauth:{cid}"), "oauth_token", Some(&cid), None, "issued", &json!({ "grant": "authorization_code" }))?;
                    tx.commit()?;
                    Ok(Ok(body))
                })
                .await
        }
        Some("refresh_token") => {
            let Some(rt) = f.refresh_token.clone() else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token is required");
            };
            let client_id = client.client_id.clone();
            let requested_resource = f.resource.clone();
            app.server_db
                .call(move |c| {
                    let tx = c.transaction()?;
                    let hash = token_hash(&rt);
                    let row: Option<(String, String, Option<String>, i64, bool)> = tx
                        .query_row(
                            "SELECT client_id, family_id, resource, expires_at, revoked FROM oauth_tokens WHERE token_hash = ?1 AND kind = 'refresh'",
                            params![hash],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                        )
                        .optional()?;
                    let Some((cid, family, resource, exp, revoked)) = row else {
                        return Ok(Err(("invalid_grant", "unknown refresh token")));
                    };
                    if cid != client_id {
                        return Ok(Err(("invalid_grant", "refresh token was issued to another client")));
                    }
                    if revoked {
                        // A rotated-out refresh token came back: assume theft, kill the family.
                        tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ?1", params![family])?;
                        tx.commit()?;
                        tracing::warn!(target: "audit", client = %cid, "refresh token reuse detected; token family revoked");
                        return Ok(Err(("invalid_grant", "refresh token already used")));
                    }
                    if exp < now() {
                        return Ok(Err(("invalid_grant", "refresh token expired")));
                    }
                    if requested_resource.is_some() && requested_resource != resource {
                        return Ok(Err(("invalid_target", "resource does not match the original grant")));
                    }
                    tx.execute("UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?1", params![hash])?;
                    let body = issue_tokens(&tx, &app2, &cid, resource.as_deref(), &family)?;
                    tx.commit()?;
                    Ok(Ok(body))
                })
                .await
        }
        _ => {
            return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "use authorization_code or refresh_token");
        }
    };
    match result {
        Ok(Ok(body)) => {
            let mut resp = Json(body).into_response();
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Ok(Err((code, desc))) => oauth_error(StatusCode::BAD_REQUEST, code, desc),
        Err(e) => {
            tracing::error!(error = %e, "token endpoint failure");
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "internal error")
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

pub async fn revoke(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<RevokeForm>) -> Response {
    let client = match authenticate_client(&app, &headers, f.client_id.as_deref(), f.client_secret.as_deref()).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let hash = token_hash(&f.token);
    let cid = client.client_id;
    let _ = app
        .server_db
        .call(move |c| {
            // Revoking either token of a grant ends the whole grant.
            let family: Option<String> = c
                .query_row(
                    "SELECT family_id FROM oauth_tokens WHERE token_hash = ?1 AND client_id = ?2",
                    params![hash, cid],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(f) = family {
                c.execute("UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ?1", params![f])?;
            }
            Ok(())
        })
        .await;
    StatusCode::OK.into_response()
}

// ---------------------------------------------------------------------------
// Bearer guard for /mcp
// ---------------------------------------------------------------------------

fn unauthorized(app: &App, error: Option<&str>) -> Response {
    let base = &app.cfg.server.public_url;
    let mut v = format!(
        "Bearer realm=\"whatsapp-mcp\", resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\", scope=\"{SCOPE}\""
    );
    if let Some(e) = error {
        v.push_str(&format!(", error=\"{e}\""));
    }
    let mut resp = (StatusCode::UNAUTHORIZED, Json(json!({ "error": error.unwrap_or("unauthorized") }))).into_response();
    if let Ok(h) = HeaderValue::from_str(&v) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, h);
    }
    resp
}

pub async fn require_bearer(State(app): State<SharedApp>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(|t| t.trim().to_string());
    let Some(token) = token else {
        return unauthorized(&app, None);
    };
    let hash = token_hash(&token);
    let base = app.cfg.server.public_url.clone();
    let found = app
        .server_db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT client_id, resource FROM oauth_tokens
                 WHERE token_hash = ?1 AND kind = 'access' AND revoked = 0 AND expires_at > ?2",
                params![hash, now()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?)
        })
        .await;
    match found {
        Ok(Some((client_id, resource))) => {
            if let Some(r) = resource {
                let r = r.trim_end_matches('/');
                if r != format!("{base}/mcp") && r != base {
                    return unauthorized(&app, Some("invalid_token"));
                }
            }
            req.extensions_mut().insert(AuthInfo { client_id });
            next.run(req).await
        }
        Ok(None) => unauthorized(&app, Some("invalid_token")),
        Err(e) => {
            tracing::error!(error = %e, "token lookup failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_policy() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "https://www.claude.ai/cb",
            "https://CLAUDE.AI/cb?x=1",
            "https://claude.ai:443/cb",
        ] {
            assert!(redirect_uri_allowed(ok), "{ok}");
        }
        for bad in [
            "http://claude.ai/api/mcp/auth_callback",
            "https://claude.ai.evil.com/cb",
            "https://evilclaude.ai/cb",
            "https://evil.com/claude.ai",
            "https://user@claude.ai/cb",
            "https://claude.ai:8443/cb",
            "https://claude.ai/cb#frag",
            "https://localhost/cb",
            "https://anthropic.com/cb",
            "claude.ai/cb",
            "javascript:alert(1)",
        ] {
            assert!(!redirect_uri_allowed(bad), "{bad}");
        }
    }
}
