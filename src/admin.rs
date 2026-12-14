//! Admin dashboard (`/admin`): login with password + TOTP, WhatsApp accounts
//! (add, pair, rename, remove), and per account: pairing/status, per-group
//! access levels, excluded chats, approvals for sends to new numbers,
//! allowlist, unread/read-sync view, scheduled messages, custom chat tags and
//! audit log; connected OAuth clients and the accounts each may use; voice
//! transcription (Google key, model, backlog).
//!
//! Per-account pages act on the account selected with the account bar (a
//! `wamcp_account` cookie; any admin GET URL also accepts `?account=<id>`).

use std::fmt::Write as _;

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::middleware::{self, Next};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::params;
use serde::Deserialize;
use serde_json::json;

use crate::accounts;
use crate::access::{self, GroupLevel};
use crate::app::{Account, App, SharedApp};
use crate::crypto::{self, token_hash};
use crate::db::{self, now};
use crate::ident;
use crate::mcp::fmt_ts;
use crate::policy;
use crate::wa::ConnState;
use crate::web::{ClientIp, app_page, esc, page};

const COOKIE: &str = "wamcp_admin";
/// The account the per-account pages show (a view preference, not a secret).
const ACCOUNT_COOKIE: &str = "wamcp_account";

pub fn routes() -> Router<SharedApp> {
    Router::new()
        .route("/admin", get(dashboard))
        .route("/admin/accounts", get(accounts_page).post(account_add))
        .route("/admin/accounts/{id}/rename", post(account_rename))
        .route("/admin/accounts/{id}/remove", post(account_remove))
        .route("/admin/labels", get(labels).post(labels_post))
        .route("/admin/clients/{id}/accounts", post(client_accounts))
        .route("/admin/login", post(login))
        .route("/admin/logout", post(logout))
        .route("/admin/status.json", get(status_json))
        .route("/admin/pair/qr", post(pair_qr))
        .route("/admin/pair/code", post(pair_code))
        .route("/admin/reconnect", post(reconnect))
        .route("/admin/unlink", post(unlink))
        .route("/admin/groups", get(groups_page).post(set_group_level))
        .route("/admin/exclusions", get(exclusions_page).post(exclusion_add))
        .route("/admin/exclusions/remove", post(exclusion_remove))
        .route("/admin/media/recover", post(media_recover))
        .route("/admin/approvals", get(approvals))
        .route("/admin/approvals/{id}/{decision}", post(decide))
        .route("/admin/allowlist", get(allowlist).post(allowlist_add))
        .route("/admin/allowlist/remove", post(allowlist_remove))
        .route("/admin/audit", get(audit))
        .route("/admin/summaries", get(summaries))
        .route("/admin/clients", get(clients))
        .route("/admin/clients/{id}/revoke", post(revoke_client))
        .route("/admin/unread", get(unread))
        .route("/admin/unread/resync", post(resync_app_state))
        .route("/admin/unread/clear", post(clear_unread))
        .route("/admin/scheduled", get(scheduled))
        .route("/admin/scheduled/{id}/cancel", post(cancel_scheduled))
        .route("/admin/transcription/google-key", post(set_google_key))
        .route("/admin/transcription/model", post(download_model))
        .route("/admin/transcription/backlog", post(transcribe_backlog))
        .route("/admin/media", get(media_page))
        .route("/admin/privacy", get(privacy_page).post(privacy_save))
        .layer(middleware::from_fn(select_from_query))
}

/// `GET /admin/...?account=<id>` selects that account and reloads the page
/// without the parameter (links in notifications use this).
async fn select_from_query(req: Request, next: Next) -> Response {
    if req.method() == axum::http::Method::GET
        && let Some(q) = req.uri().query()
        && let Some(id) = url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "account")
            .map(|(_, v)| v.into_owned())
        && accounts::valid_account_id(&id)
    {
        let mut resp = Redirect::to(req.uri().path()).into_response();
        if let Ok(v) = HeaderValue::from_str(&format!("{ACCOUNT_COOKIE}={id}; Path=/admin; HttpOnly; SameSite=Lax")) {
            resp.headers_mut().insert(header::SET_COOKIE, v);
        }
        return resp;
    }
    next.run(req).await
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// The account the per-account pages act on: the selected one, else the first.
fn selected_account(app: &App, headers: &HeaderMap) -> Option<Arc<Account>> {
    cookie(headers, ACCOUNT_COOKIE)
        .and_then(|id| app.account_by_id(&id))
        .or_else(|| app.default_account())
}


struct Session {
    csrf: String,
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    cookie(headers, COOKIE)
}

async fn session(app: &App, headers: &HeaderMap) -> Option<Session> {
    let token = cookie_value(headers)?;
    let hash = token_hash(&token);
    app.server_db
        .call(move |c| {
            use rusqlite::OptionalExtension;
            Ok(c.query_row(
                "SELECT csrf FROM admin_sessions WHERE id_hash = ?1 AND expires_at > ?2",
                params![hash, now()],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
        })
        .await
        .ok()
        .flatten()
        .map(|csrf| Session { csrf })
}

/// Session + CSRF check for state-changing requests.
async fn authorized(app: &App, headers: &HeaderMap, csrf: &str) -> Result<Session, Response> {
    let Some(s) = session(app, headers).await else {
        return Err(Redirect::to("/admin").into_response());
    };
    if !crypto::ct_eq(s.csrf.as_bytes(), csrf.as_bytes()) {
        return Err((StatusCode::FORBIDDEN, "invalid CSRF token").into_response());
    }
    Ok(s)
}

fn no_account() -> Response {
    // Every account was removed: adding one is the only thing to do.
    Redirect::to("/admin/accounts").into_response()
}



#[derive(Deserialize)]
struct LoginForm {
    password: String,
    totp: String,
}

async fn login(State(app): State<SharedApp>, Extension(ip): Extension<ClientIp>, Form(f): Form<LoginForm>) -> Response {
    if let Err(e) = crate::oauth::verify_admin(&app, &ip.0, &f.password, &f.totp).await {
        return login_page(Some(&e.message()));
    }
    let token = crypto::random_token(32);
    let csrf = crypto::random_token(24);
    let hash = token_hash(&token);
    let ttl = app.cfg.auth.admin_session_ttl_secs as i64;
    let ip_s = ip.0.clone();
    let _ = app
        .server_db
        .call(move |c| {
            c.execute("DELETE FROM admin_sessions WHERE expires_at <= ?1", params![now()])?;
            c.execute(
                "INSERT INTO admin_sessions (id_hash, csrf, expires_at) VALUES (?1, ?2, ?3)",
                params![hash, csrf, now() + ttl],
            )?;
            db::audit(c, "admin", "admin_login", None, None, "ok", &json!({ "ip": ip_s }))
        })
        .await;
    let secure = if app.cfg.admin_base_url().starts_with("https://") { "; Secure" } else { "" };
    let mut resp = Redirect::to("/admin").into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age={ttl}{secure}"
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn logout(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if authorized(&app, &headers, &f.csrf).await.is_ok()
        && let Some(tok) = cookie_value(&headers)
    {
        let hash = token_hash(&tok);
        let _ = app
            .server_db
            .call(move |c| Ok(c.execute("DELETE FROM admin_sessions WHERE id_hash = ?1", params![hash])?))
            .await;
    }
    let mut resp = Redirect::to("/admin").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("wamcp_admin=; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    resp
}

fn qr_svg(code: &str) -> Option<String> {
    let qr = qrcode::QrCode::new(code.as_bytes()).ok()?;
    Some(
        qr.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(240, 240)
            .quiet_zone(true)
            .build(),
    )
}

async fn status_json(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if session(&app, &headers).await.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let s = acct.wa.status();
    let mut v = serde_json::to_value(&s).unwrap_or_default();
    if let Some(qr) = s.qr.as_deref() {
        v["qr_svg"] = json!(qr_svg(qr));
    }
    v["qr"] = serde_json::Value::Null; // the raw ref is not needed by the page
    let mut recovery = serde_json::Map::new();
    for a in app.all_accounts() {
        if let Ok(r) = a.wa.media_recovery_status().await {
            recovery.insert(a.id.clone(), json!(r.summary()));
        }
    }
    v["media_recovery"] = serde_json::Value::Object(recovery);
    let mut resp = Json(v).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}



fn mb(bytes: u64) -> String {
    format!("{:.0} MB", bytes as f64 / 1_000_000.0)
}


#[derive(Deserialize)]
struct GoogleKeyForm {
    csrf: String,
    action: String,
    key: Option<String>,
}

async fn set_google_key(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<GoogleKeyForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let (key, action) = match f.action.as_str() {
        "clear" => (None, "stt_google_key_clear"),
        _ => match f.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(k) => (Some(k.to_string()), "stt_google_key_set"),
            None => return message_page(&f.csrf, "Voice transcription", "Paste an API key first.", false),
        },
    };
    if let Err(e) = app.stt.set_google_key(key).await {
        return message_page(&f.csrf, "Voice transcription", &e.to_string(), false);
    }
    let _ = app
        .server_db
        .call(move |c| db::audit(c, "admin", action, None, None, "ok", &json!({})))
        .await;
    Redirect::to("/admin/media").into_response()
}

async fn download_model(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    if !app.stt.status().local_available {
        return message_page(&f.csrf, "Voice transcription", "The local engine is not available.", false);
    }
    app.stt.prepare_local(true);
    Redirect::to("/admin/media").into_response()
}

#[derive(Deserialize)]
struct BacklogForm {
    csrf: String,
    days: Option<String>,
}

async fn transcribe_backlog(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<BacklogForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let since = match f.days.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        None => None,
        Some(d) => match d.parse::<u32>() {
            Ok(days) => Some(now() - i64::from(days) * 86_400),
            Err(_) => return message_page(&f.csrf, "Voice transcription", "Days must be a whole number.", false),
        },
    };
    let mut queued = 0;
    for acct in app.all_accounts() {
        match app.stt.queue_backlog(&acct, since).await {
            Ok(n) => {
                queued += n;
                let _ = acct
                    .db
                    .call(move |c| db::audit(c, "admin", "transcribe_backlog", None, None, "ok", &json!({ "queued": n })))
                    .await;
            }
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }
    message_page(
        &f.csrf,
        "Voice transcription",
        &format!("Queued {queued} voice note(s); they are transcribed in the background, newest first."),
        true,
    )
}

async fn pair_qr(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    if let Err(e) = acct.wa.start_qr_pairing().await {
        return message_page(&f.csrf, "Pairing", &e.to_string(), false);
    }
    Redirect::to("/admin").into_response()
}

#[derive(Deserialize)]
struct PairCodeForm {
    csrf: String,
    phone: String,
}

async fn pair_code(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<PairCodeForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    match acct.wa.start_code_pairing(&f.phone).await {
        Ok(_) => Redirect::to("/admin").into_response(),
        Err(e) => message_page(&f.csrf, "Pairing", &e.to_string(), false),
    }
}

async fn reconnect(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    acct.wa.reconnect();
    Redirect::to("/admin").into_response()
}

#[derive(Deserialize)]
struct UnlinkForm {
    csrf: String,
    confirm: String,
}

async fn unlink(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<UnlinkForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    if f.confirm.trim() != "UNLINK" {
        return message_page(&f.csrf, "Unlink", "Type UNLINK to confirm.", false);
    }
    let result = acct.wa.unlink().await;
    let _ = acct
        .db
        .call(move |c| db::audit(c, "admin", "unlink_device", None, None, "ok", &json!({})))
        .await;
    match result {
        Ok(()) => Redirect::to("/admin").into_response(),
        Err(e) => message_page(&f.csrf, "Unlink", &e.to_string(), false),
    }
}




#[derive(Deserialize)]
struct GroupLevelForm {
    csrf: String,
    account: Option<String>,
    jid: String,
    level: String,
    q: Option<String>,
}

/// The account a form acts on: its explicit `account` field, otherwise the
/// account selected in the dashboard's account bar.
fn form_account(app: &App, headers: &HeaderMap, id: Option<&str>) -> Option<std::sync::Arc<Account>> {
    match id.filter(|s| !s.is_empty()) {
        Some(id) => app.account_by_id(id),
        None => selected_account(app, headers),
    }
}

async fn set_group_level(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<GroupLevelForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let Some(acct) = form_account(&app, &headers, f.account.as_deref()) else {
        return no_account();
    };
    let level = match GroupLevel::parse(&f.level) {
        Ok(l) => l,
        Err(e) => return message_page(&f.csrf, "Groups", &e.to_string(), false),
    };
    let jid = match ident::normalize_recipient(&f.jid) {
        Ok(j) => j,
        Err(e) => return message_page(&f.csrf, "Groups", &e.to_string(), false),
    };
    match acct.db.call(move |c| access::set_group_level(c, &jid, level, "admin")).await {
        Ok(_) => {
            let q = f.q.unwrap_or_default();
            let back = if q.is_empty() {
                "/admin/groups".to_string()
            } else {
                format!("/admin/groups?q={}", url::form_urlencoded::byte_serialize(q.as_bytes()).collect::<String>())
            };
            Redirect::to(&back).into_response()
        }
        Err(e) => message_page(&f.csrf, "Groups", &e.to_string(), false),
    }
}


#[derive(Deserialize)]
struct ExclusionForm {
    csrf: String,
    account: Option<String>,
    chat: String,
    note: Option<String>,
    confirm: Option<String>,
}

async fn exclusion_add(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<ExclusionForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let Some(acct) = form_account(&app, &headers, f.account.as_deref()) else {
        return no_account();
    };
    if f.confirm.as_deref() != Some("1") {
        return message_page(&f.csrf, "Exclusions", "Tick the confirmation box: excluding deletes stored data.", false);
    }
    let jid = match ident::normalize_recipient(&f.chat) {
        Ok(j) => j,
        Err(e) => return message_page(&f.csrf, "Exclusions", &e.to_string(), false),
    };
    let note = f.note.filter(|n| !n.trim().is_empty());
    let j = jid.clone();
    let result = acct.db.call(move |c| access::exclude_chat(c, &j, note.as_deref(), "admin")).await;
    match result {
        Ok(r) => {
            let media = acct.media.clone();
            let files = acct.db.call(move |c| access::sweep_trash(c, &media)).await.unwrap_or(0);
            message_page(
                &f.csrf,
                "Exclusions",
                &format!(
                    "{jid} is excluded. Deleted {} messages, {} chat entries, {} contacts and {} files; cancelled {} pending approvals, {} unconfirmed sends and {} scheduled messages.",
                    r.messages, r.chats, r.contacts, files, r.pending_sends, r.staged_sends, r.scheduled
                ),
                true,
            )
        }
        Err(e) => message_page(&f.csrf, "Exclusions", &e.to_string(), false),
    }
}

async fn exclusion_remove(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<ExclusionForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let Some(acct) = form_account(&app, &headers, f.account.as_deref()) else {
        return no_account();
    };
    let jid = match ident::normalize_recipient(&f.chat) {
        Ok(j) => j,
        Err(e) => return message_page(&f.csrf, "Exclusions", &e.to_string(), false),
    };
    match acct.db.call(move |c| access::include_chat(c, &jid, "admin")).await {
        Ok(_) => Redirect::to("/admin/exclusions").into_response(),
        Err(e) => message_page(&f.csrf, "Exclusions", &e.to_string(), false),
    }
}


#[derive(Deserialize)]
struct MediaRecoverForm {
    csrf: String,
    account: String,
    since: Option<String>,
    include_unavailable: Option<String>,
}

async fn media_recover(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<MediaRecoverForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let Some(acct) = app.account_by_id(&f.account) else {
        return message_page(&f.csrf, "Media recovery", "Unknown account.", false);
    };
    let since = match f.since.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(crate::mcp::parse_time) {
        None => None,
        Some(Ok(t)) => Some(t),
        Some(Err(e)) => return message_page(&f.csrf, "Media recovery", &e, false),
    };
    let sel = db::RecoverySelection {
        from_ts: since,
        include_unavailable: f.include_unavailable.is_some(),
        // The owner acts here: the group switch only limits Claude.
        include_groups: true,
        ..Default::default()
    };
    let report = match acct.wa.queue_media_recovery(sel).await {
        Ok(r) => r,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let detail = json!({ "matched": report.matched, "queued": report.queued, "from": since });
    let _ = acct
        .db
        .call(move |c| db::audit(c, "admin", "retry_media", None, None, "ok", &detail))
        .await;
    let summary = acct.wa.media_recovery_status().await.map(|s| s.summary()).unwrap_or_default();
    message_page(
        &f.csrf,
        "Media recovery",
        &format!(
            "Queued {} file(s) for recovery ({} matched, {} were already queued). {summary}",
            report.queued, report.matched, report.already_queued
        ),
        true,
    )
}



#[derive(Deserialize)]
struct DecideForm {
    csrf: String,
    allowlist: Option<String>,
}

async fn decide(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path((id, decision)): Path<(String, String)>,
    Form(f): Form<DecideForm>,
) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let result = match decision.as_str() {
        "approve" => {
            if f.allowlist.is_some() {
                let id2 = id.clone();
                if let Ok(Some(p)) = acct.db.call(move |c| db::get_pending(c, &id2)).await {
                    let _ = acct
                        .db
                        .call(move |c| db::allowlist_add(c, &p.target_jid, Some("approved send"), "admin"))
                        .await;
                }
            }
            acct.policy.approve(&id, "admin").await.map(|s| format!("Sent (message id {}).", s.message_id))
        }
        "reject" => acct.policy.reject(&id, "admin").await.map(|_| "Rejected.".to_string()),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match result {
        Ok(msg) => message_page(&f.csrf, "Approvals", &msg, true),
        Err(e) => message_page(&f.csrf, "Approvals", &e.to_string(), false),
    }
}


#[derive(Deserialize)]
struct AllowForm {
    csrf: String,
    jid: String,
    note: Option<String>,
}

async fn allowlist_add(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<AllowForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let jid = match ident::normalize_recipient(&f.jid) {
        Ok(j) => j,
        Err(e) => return message_page(&f.csrf, "Allowlist", &e.to_string(), false),
    };
    let note = f.note.filter(|n| !n.trim().is_empty());
    let _ = acct
        .db
        .call(move |c| {
            db::allowlist_add(c, &jid, note.as_deref(), "admin")?;
            db::audit(c, "admin", "allowlist_add", Some(&jid), None, "ok", &json!({}))
        })
        .await;
    Redirect::to("/admin/allowlist").into_response()
}

async fn allowlist_remove(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<AllowForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let jid = f.jid.clone();
    let _ = acct
        .db
        .call(move |c| {
            db::allowlist_remove(c, &jid)?;
            db::audit(c, "admin", "allowlist_remove", Some(&jid), None, "ok", &json!({}))
        })
        .await;
    Redirect::to("/admin/allowlist").into_response()
}





/// Replace which accounts a connected app may use.
async fn client_accounts(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorized(&app, &headers, f.get("csrf").map(String::as_str).unwrap_or("")).await {
        return r;
    }
    let selected: Vec<String> = app
        .all_accounts()
        .iter()
        .filter(|a| f.contains_key(&format!("acct_{}", a.id)))
        .map(|a| a.id.clone())
        .collect();
    let result = app
        .server_db
        .call(move |c| {
            let tx = c.transaction()?;
            accounts::set_client_accounts(&tx, &id, &selected)?;
            db::audit(&tx, "admin", "client_accounts", Some(&id), None, "ok", &json!({ "accounts": selected }))?;
            tx.commit()?;
            Ok(())
        })
        .await;
    match result {
        Ok(()) => Redirect::to("/admin/clients").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}


#[derive(Deserialize)]
struct LabelForm {
    csrf: String,
    label: String,
}

fn select_cookie(resp: &mut Response, id: &str) {
    if let Ok(v) = HeaderValue::from_str(&format!("{ACCOUNT_COOKIE}={id}; Path=/admin; HttpOnly; SameSite=Lax")) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
}

async fn account_add(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<LabelForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    match app.add_account(&f.label, "admin").await {
        Ok(a) => {
            // Open the new account's page, where it can be paired.
            let mut resp = Redirect::to("/admin").into_response();
            select_cookie(&mut resp, &a.id);
            resp
        }
        Err(e) => message_page(&f.csrf, "Accounts", &e.to_string(), false),
    }
}

async fn account_rename(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<LabelForm>,
) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    match app.rename_account(&id, &f.label, "admin").await {
        Ok(()) => Redirect::to("/admin/accounts").into_response(),
        Err(e) => message_page(&f.csrf, "Accounts", &e.to_string(), false),
    }
}

async fn account_remove(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<UnlinkForm>,
) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let Some(acct) = app.account_by_id(&id) else {
        return message_page(&f.csrf, "Accounts", "Unknown account.", false);
    };
    if f.confirm.trim() != acct.label {
        return message_page(
            &f.csrf,
            "Accounts",
            &format!("Type the account name ({}) exactly to confirm removal.", acct.label),
            false,
        );
    }
    drop(acct);
    match app.remove_account(&id, "admin").await {
        Ok(()) => Redirect::to("/admin/accounts").into_response(),
        Err(e) => message_page(&f.csrf, "Accounts", &e.to_string(), false),
    }
}

async fn revoke_client(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let _ = app
        .server_db
        .call(move |c| {
            c.execute("UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ?1", params![id])?;
            c.execute("DELETE FROM oauth_clients WHERE client_id = ?1", params![id])?;
            c.execute("DELETE FROM client_accounts WHERE client_id = ?1", params![id])?;
            db::audit(c, "admin", "revoke_client", Some(&id), None, "ok", &json!({}))
        })
        .await;
    Redirect::to("/admin/clients").into_response()
}

fn opt_ts(t: Option<i64>) -> String {
    t.map(fmt_ts).unwrap_or_else(|| "—".into())
}


#[derive(Deserialize)]
struct ClearUnreadForm {
    csrf: String,
    jid: String,
}

async fn clear_unread(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<ClearUnreadForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let jid = f.jid.clone();
    match acct
        .db
        .call(move |c| {
            let n = crate::readsync::mark_read_locally(c, &jid)?;
            db::audit(c, "admin", "mark_read_locally", Some(&jid), None, "ok", &json!({ "count": n }))
        })
        .await
    {
        Ok(()) => Redirect::to("/admin/unread").into_response(),
        Err(e) => message_page(&f.csrf, "Unread", &e.to_string(), false),
    }
}

async fn resync_app_state(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let result = acct.wa.resync_app_state().await;
    let (status, msg) = match &result {
        Ok(m) => ("ok", m.clone()),
        Err(e) => ("failed", e.to_string()),
    };
    let m2 = msg.clone();
    let _ = acct
        .db
        .call(move |c| db::audit(c, "admin", "resync_app_state", None, None, status, &json!({ "result": m2 })))
        .await;
    message_page(&f.csrf, "Re-sync", &msg, result.is_ok())
}


async fn cancel_scheduled(
    State(app): State<SharedApp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    match acct.db.call(move |c| crate::schedule::cancel(c, &id, "admin")).await {
        Ok(Some(_)) => Redirect::to("/admin/scheduled").into_response(),
        Ok(None) => message_page(&f.csrf, "Scheduled", "That message is no longer waiting to be sent.", false),
        Err(e) => message_page(&f.csrf, "Scheduled", &e.to_string(), false),
    }
}

// ---------------------------------------------------------------------------
// Labels and custom tags
// ---------------------------------------------------------------------------


#[derive(Deserialize)]
struct TagForm {
    csrf: String,
    action: String,
    id: Option<i64>,
    name: Option<String>,
    chat: Option<String>,
}

async fn labels_post(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<TagForm>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let chat = match f.chat.as_deref().map(ident::normalize_recipient).transpose() {
        Ok(c) => c,
        Err(e) => return message_page(&f.csrf, "Labels", &e.to_string(), false),
    };
    let chat = match chat {
        Some(c) => Some(acct.wa.storage_chat_jid(&c).await),
        None => None,
    };
    let (action, id, name) = (f.action.clone(), f.id, f.name.clone().unwrap_or_default());
    let result = acct
        .db
        .call(move |c| {
            let need_id = || id.ok_or_else(|| anyhow::anyhow!("missing label id"));
            let need_chat = || chat.clone().ok_or_else(|| anyhow::anyhow!("missing chat"));
            match action.as_str() {
                "create" => {
                    db::ensure_custom_label(c, &name)?;
                }
                "rename" => db::rename_custom_label(c, need_id()?, &name)?,
                "delete" => db::delete_custom_label(c, need_id()?)?,
                "assign" => {
                    db::set_custom_tag(c, need_id()?, &need_chat()?, true)?;
                }
                "unassign" => {
                    db::set_custom_tag(c, need_id()?, &need_chat()?, false)?;
                }
                _ => anyhow::bail!("unknown action"),
            }
            db::audit(c, "admin", &format!("label_{action}"), chat.as_deref(), None, "ok", &json!({ "label_id": id, "name": name }))
        })
        .await;
    match result {
        Ok(()) => Redirect::to("/admin/labels").into_response(),
        Err(e) => message_page(&f.csrf, "Labels", &e.to_string(), false),
    }
}

/// Sidebar sections, named by what the owner wants to do.
const NAV: &[(&str, &[(&str, &str)])] = &[
    ("Overview", &[("/admin", "Status")]),
    (
        "Claude's access",
        &[("/admin/groups", "Groups"), ("/admin/exclusions", "Excluded chats"), ("/admin/privacy", "Privacy"), ("/admin/clients", "Connected apps")],
    ),
    ("Sending", &[("/admin/approvals", "Approvals"), ("/admin/allowlist", "Allowlist"), ("/admin/scheduled", "Scheduled")]),
    ("Messages", &[("/admin/unread", "Unread"), ("/admin/labels", "Labels"), ("/admin/summaries", "Summaries"), ("/admin/media", "Media & voice")]),
    ("System", &[("/admin/accounts", "Accounts"), ("/admin/audit", "Audit log")]),
];

/// The frame of one signed-in page: which nav entry is current, the title
/// row (lede is trusted HTML) and the account switcher of per-account pages.
struct Frame<'a> {
    path: &'a str,
    title: String,
    lede: String,
    switch: String,
    pending: usize,
}

/// Build a page frame; `acct` adds the account switcher.
async fn frame<'a>(app: &App, acct: Option<&Account>, path: &'a str, title: &str, lede: &str) -> Frame<'a> {
    let mut pending = 0;
    for a in app.all_accounts() {
        pending += a.db.call(|c| Ok(db::list_pending(c, true, 100)?.len())).await.unwrap_or(0);
    }
    Frame {
        path,
        title: title.to_string(),
        lede: lede.to_string(),
        switch: acct.map(|a| account_switch(app, a, path)).unwrap_or_default(),
        pending,
    }
}

/// The account switcher: one link per account (selection is a cookie set by `?account=`).
fn account_switch(app: &App, acct: &Account, path: &str) -> String {
    let all = app.all_accounts();
    let mut out = String::from("<nav class=switch aria-label=\"WhatsApp account\">");
    if all.len() < 2 {
        let _ = write!(out, "<a href=\"/admin/accounts\" aria-current=true title=\"Manage accounts\">{}</a>", esc(&acct.display()));
    } else {
        for a in &all {
            let _ = write!(
                out,
                "<a href=\"{path}?account={id}\"{cur}>{label}</a>",
                path = esc(path),
                id = esc(&a.id),
                cur = if a.id == acct.id { " aria-current=true" } else { "" },
                label = esc(&a.label),
            );
        }
    }
    out.push_str("</nav>");
    out
}

fn layout(csrf: &str, f: Frame<'_>, body: &str, script: Option<(&str, &str)>) -> Response {
    let mut nav = String::new();
    for (group, items) in NAV {
        let _ = write!(nav, "<div class=navgroup><h2>{group}</h2>");
        for (href, label) in *items {
            let count = if *href == "/admin/approvals" && f.pending > 0 {
                format!("<span class=count title=\"waiting for approval\">{}</span>", f.pending)
            } else {
                String::new()
            };
            let cur = if *href == f.path { " aria-current=page" } else { "" };
            let _ = write!(nav, "<a href=\"{href}\"{cur}><span>{}</span>{count}</a>", esc(label));
        }
        nav.push_str("</div>");
    }
    let lede = if f.lede.is_empty() { String::new() } else { format!("<p class=lede>{}</p>", f.lede) };
    let html = format!(
        r#"<div class=app><aside class=side>{brand}<nav aria-label=Sections>{nav}</nav>
<form method=post action="/admin/logout"><input type=hidden name=csrf value="{csrf}"><button class="secondary small">Sign out</button></form></aside>
<div class=main><header class=top><div><h1>{title}</h1>{lede}</div>{switch}</header>{body}</div></div>"#,
        brand = crate::web::brand(true),
        csrf = esc(csrf),
        title = esc(&f.title),
        switch = f.switch,
    );
    app_page(&f.title, &html, script)
}

/// Colour of a status word (connection state, send status, audit result).
fn tone(status: &str) -> &'static str {
    match status {
        "connected" | "sent" | "ok" | "approved" | "downloaded" | "done" | "read_write" => "ok",
        "pending" | "scheduled" | "starting" | "pairing" | "connecting" | "pending_approval" | "sending" | "queued"
        | "needs_pairing" | "running" | "read" | "reupload_requested" => "warn",
        "failed" | "rejected" | "logged_out" | "error" | "missed" | "interrupted" | "disconnected" | "unavailable" => "bad",
        s if s.starts_with("blocked") || s.starts_with("denied") => "bad",
        _ => "",
    }
}

fn badge(status: &str) -> String {
    format!("<span class=\"badge {}\">{}</span>", tone(status), esc(&status.replace('_', " ")))
}

/// A connection state in words.
fn state_label(state: ConnState) -> &'static str {
    match state {
        ConnState::Starting => "Starting…",
        ConnState::NeedsPairing => "Not linked yet",
        ConnState::Pairing => "Waiting for your phone…",
        ConnState::Connecting => "Connecting…",
        ConnState::Connected => "Connected",
        ConnState::Disconnected => "Disconnected",
        ConnState::LoggedOut => "Logged out",
    }
}

fn hidden_csrf(csrf: &str) -> String {
    format!("<input type=hidden name=csrf value=\"{}\">", esc(csrf))
}

/// A table, or a friendly empty state.
fn table_or_empty(head: &str, rows: &str, empty_title: &str, empty_text: &str) -> String {
    if rows.is_empty() {
        format!("<div class=empty><b>{}</b>{}</div>", esc(empty_title), empty_text)
    } else {
        format!("<div class=scroll><table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>")
    }
}

/// A chat for people: its saved name (untrusted, any direction) and number.
fn chat_cell(jid: &str, name: Option<&str>) -> String {
    let number = ident::display_phone(jid).unwrap_or_else(|| jid.to_string());
    match name.filter(|n| !n.trim().is_empty()) {
        Some(n) => format!("<span dir=auto>{}</span><span class=sub>{}</span>", esc(n), esc(&number)),
        None => esc(&number),
    }
}

fn login_page(error: Option<&str>) -> Response {
    let body = format!(
        r#"<div class=card><h1>Sign in</h1><p class=muted>Use your admin password and the code from your authenticator app.</p>{err}
<form method=post action="/admin/login" autocomplete=off>
<label>Admin password<input type=password name=password required autofocus></label>
<label>Authenticator code<input name=totp inputmode=numeric pattern="[0-9 ]{{6,8}}" required></label>
<div class=row><button>Sign in</button></div></form></div>"#,
        err = error.map(|e| format!("<p class=\"notice bad\">{}</p>", esc(e))).unwrap_or_default()
    );
    page("Sign in", &body, None)
}

const STATUS_JS: &str = r#"
const LABELS={starting:'Starting…',needs_pairing:'Not linked yet',pairing:'Waiting for your phone…',connecting:'Connecting…',connected:'Connected',disconnected:'Disconnected',logged_out:'Logged out'};
function set(id,f){const e=document.getElementById(id);if(e)f(e);}
async function poll(){try{const r=await fetch('/admin/status.json',{cache:'no-store'});if(!r.ok)return;const s=await r.json();
set('state',e=>e.textContent=LABELS[s.state]||s.state);
set('qr',e=>e.innerHTML=s.qr_svg||'');
set('paircode',e=>e.textContent=s.pair_code?s.pair_code.replace(/(.{4})/,'$1-'):'');
set('lasterr',e=>e.textContent=s.last_error||'');
let was;set('hero',e=>{was=e.dataset.state;e.dataset.state=s.state;});
if(s.media_recovery){for(const [id,t] of Object.entries(s.media_recovery))set('mr-'+id,e=>e.textContent=t);}
if(was&&was!==s.state&&(s.state==='connected'||was==='connected'))location.reload();}catch(e){}}
poll();setInterval(poll,2000);
"#;

async fn dashboard(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return login_page(None);
    };
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let s = acct.wa.status();
    let (stats, groups, excluded, pending) = match acct
        .db
        .call(move |c| {
            Ok((
                db::stats(c)?,
                access::list_groups(c, None)?,
                access::list_exclusions(c)?.len(),
                db::list_pending(c, true, 100)?.len(),
            ))
        })
        .await
    {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let csrf = hidden_csrf(&sess.csrf);
    let linked = s.phone.is_some() && !matches!(s.state, ConnState::NeedsPairing | ConnState::LoggedOut);
    let mut body = String::new();
    let who = match &s.phone {
        Some(p) => format!(
            "Linked to <b>+{}</b>.{}",
            esc(p),
            s.last_connected_at.map(|t| format!(" Last connected {}.", fmt_ts(t))).unwrap_or_default()
        ),
        None => "No phone is linked to this account.".into(),
    };
    let _ = write!(
        body,
        r#"<section class=panel id=hero data-state="{state}"><div class=hero><span class=dot></span><div><div class=state id=state>{label}</div><div class=who>{who}</div></div></div>
<p class="notice bad" id=lasterr style="margin:16px 0 0">{err}</p>"#,
        state = s.state.as_str(),
        label = state_label(s.state),
        err = esc(s.last_error.as_deref().unwrap_or("")),
    );
    if !linked {
        let _ = write!(
            body,
            r#"<div style="margin-top:22px"><h2>Link this account to WhatsApp</h2>
<p class=hint>On your phone, open WhatsApp, go to Settings, then Linked devices, then Link a device.</p>
<form method=post action="/admin/pair/qr">{csrf}<button>Show QR code</button></form>
<div id=qr style="margin-top:16px"></div><p class=code id=paircode></p>
<form method=post action="/admin/pair/code" style="margin-top:18px">{csrf}<div class=fields><label>Or link with a code instead: your phone number<input name=phone placeholder="+972501234567" required></label><button class=secondary>Get pairing code</button></div></form></div>"#
        );
    }
    body.push_str("</section>");

    // What needs the owner now.
    let mut todo = String::new();
    if pending > 0 {
        let _ = write!(
            todo,
            "<li><span><b>{pending}</b> message(s) wait for your approval before they are sent.</span><a class=\"button small\" href=\"/admin/approvals\">Review</a></li>"
        );
    }
    if stats.media_failed > 0 {
        let _ = write!(
            todo,
            "<li><span><b>{}</b> media file(s) could not be downloaded. Your phone can usually re-upload them.</span><a class=\"button secondary\" href=\"/admin/media\">Recover</a></li>",
            stats.media_failed
        );
    }
    if todo.is_empty() {
        todo = "<li><span class=muted>Nothing needs your attention.</span></li>".into();
    }
    let _ = write!(body, "<section class=panel><h2>Needs your attention</h2><ul class=plain>{todo}</ul></section>");

    let read = groups.iter().filter(|g| g.level == GroupLevel::Read).count();
    let read_write = groups.iter().filter(|g| g.level == GroupLevel::ReadWrite).count();
    let r = crate::redact::current();
    let hidden = |on: bool| if on { "hidden from Claude" } else { "visible to Claude" };
    let sending = if app.cfg.policy.require_send_confirmation {
        "Claude shows you every message first and sends it only after you confirm."
    } else {
        "Claude can send messages directly (two-step confirmation is off in the config file)."
    };
    let _ = write!(
        body,
        r#"<div class=grid2><section class=panel><h2>What Claude can see and do</h2><ul class=plain>
<li><span><b>{shared}</b> of {total} groups shared with Claude ({read} read only, {read_write} read &amp; write). Other groups are invisible to it.</span><a href="/admin/groups">Groups</a></li>
<li><span><b>{excluded}</b> chat(s) excluded: never stored, shown or messaged.</span><a href="/admin/exclusions">Excluded chats</a></li>
<li><span>ID numbers are {ids}, phone numbers in message text are {phones}.</span><a href="/admin/privacy">Privacy</a></li>
<li><span>{sending}</span></li></ul></section>
<section class=panel><h2>Stored on this server</h2><dl class=kv>
<dt>Chats</dt><dd>{chats}</dd><dt>Messages</dt><dd>{msgs}</dd><dt>Contacts</dt><dd>{contacts}</dd>
<dt>Media</dt><dd>{dl} downloaded, {pend} waiting, {failed} failed</dd>
<dt>Address for Claude</dt><dd><code>{url}/mcp</code></dd></dl></section></div>"#,
        shared = read + read_write,
        total = groups.len(),
        ids = hidden(r.ids),
        phones = hidden(r.phones),
        chats = stats.chats,
        msgs = stats.messages,
        contacts = stats.contacts,
        dl = stats.media_downloaded,
        pend = stats.media_pending,
        failed = stats.media_failed,
        url = esc(&app.cfg.server.public_url),
    );
    if linked {
        let _ = write!(
            body,
            r#"<details class="zone danger"><summary>Reconnect or unlink this phone</summary>
<p class=hint>Reconnecting is harmless. Unlinking logs this server out of WhatsApp; you will have to link the phone again.</p>
<form method=post action="/admin/reconnect">{csrf}<button class=secondary>Reconnect now</button></form>
<form method=post action="/admin/unlink" style="margin-top:16px">{csrf}<div class=fields><label>Type UNLINK to log this device out<input name=confirm autocomplete=off></label><button class=danger>Unlink device</button></div></form></details>"#
        );
    }
    let f = frame(&app, Some(&acct), "/admin", &acct.label, "Connection, and what Claude can see in this account.").await;
    let nonce = crypto::random_token(16);
    layout(&sess.csrf, f, &body, Some((&nonce, STATUS_JS)))
}

/// Media recovery of every account and voice transcription.
async fn media_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let mut body = String::new();
    for a in app.all_accounts() {
        body.push_str(&media_card(&app, &a, &sess.csrf).await);
    }
    body.push_str(&transcription_card(&app, &sess.csrf).await);
    let f = frame(
        &app,
        None,
        "/admin/media",
        "Media & voice",
        "Recover photos, videos and files whose download failed, and manage how voice notes are transcribed.",
    )
    .await;
    let nonce = crypto::random_token(16);
    layout(&sess.csrf, f, &body, Some((&nonce, STATUS_JS)))
}

/// Where a result page's "Back" goes, by its title.
fn back_path(title: &str) -> &'static str {
    match title {
        "Accounts" => "/admin/accounts",
        "Allowlist" => "/admin/allowlist",
        "Approvals" => "/admin/approvals",
        "Exclusions" => "/admin/exclusions",
        "Groups" => "/admin/groups",
        "Labels" => "/admin/labels",
        "Media recovery" | "Voice transcription" => "/admin/media",
        "Scheduled" => "/admin/scheduled",
        "Re-sync" | "Unread" => "/admin/unread",
        "Privacy" => "/admin/privacy",
        _ => "/admin",
    }
}

fn message_page(csrf: &str, title: &str, msg: &str, ok: bool) -> Response {
    let back = back_path(title);
    let body = format!(
        "<section class=panel><p class=\"notice{}\" style=\"margin:0 0 14px\">{}</p><a class=\"button secondary\" href=\"{back}\">Back</a></section>",
        if ok { "" } else { " bad" },
        esc(msg)
    );
    let f = Frame { path: back, title: title.to_string(), lede: String::new(), switch: String::new(), pending: 0 };
    layout(csrf, f, &body, None)
}

/// Voice transcription: engines, counters and actions.
async fn transcription_card(app: &App, csrf: &str) -> String {
    use crate::transcribe::model::ModelStatus;
    let csrf = hidden_csrf(csrf);
    let st = app.stt.status();
    let mut totals = db::TranscriptionStats::default();
    for acct in app.all_accounts() {
        if let Ok(s) = acct.db.call(|c| db::transcription_stats(c)).await {
            totals.done += s.done;
            totals.pending += s.pending;
            totals.running += s.running;
            totals.failed += s.failed;
            totals.skipped += s.skipped;
            totals.not_queued += s.not_queued;
        }
    }
    let t = &app.cfg.transcription;
    let mut card = String::from("<section class=panel><h2>Voice transcription</h2>");
    if st.enabled {
        card.push_str("<p class=hint>New voice notes are transcribed automatically, so Claude can read and search what was said.</p>");
    } else {
        card.push_str("<p class=hint>Automatic transcription is off in the config file (<code>transcription.enabled</code>). Claude can still ask for a transcript with <code>transcribe_voice</code>.</p>");
    }
    let gemini = t.google_api == "gemini";
    let google = match (&st.google_paused, st.google_key_set) {
        (Some((until, why)), true) => format!(
            "<span class=\"badge bad\">key rejected by Google</span><span class=sub>{}. Voice notes use the local engine; Google is tried again after {}. {} then save the key again.</span>",
            esc(why),
            fmt_ts(*until),
            if gemini {
                "Check that the key is a valid Gemini API (Google AI Studio) key,"
            } else {
                "Check that the Speech-to-Text API is enabled in the key's Google Cloud project and that the key's API restrictions allow it,"
            }
        ),
        (_, true) => "<span class=\"badge ok\">API key set</span>".to_string(),
        _ => "<b>not configured</b>".to_string(),
    };
    let _ = write!(
        card,
        r#"<ul class=plain><li><span>{service} ({lang}): {google}<span class=sub>Used first when a key is set. The audio is sent to Google.</span></span></li>"#,
        service = if gemini { format!("Google Gemini API, {}", esc(&t.gemini_model)) } else { "Google Speech-to-Text".to_string() },
        lang = esc(&t.google_language),
    );
    let local = if !st.local_compiled {
        "<span class=badge>not in this build</span>".to_string()
    } else if !st.local_available {
        "<span class=badge>turned off in the config file</span>".to_string()
    } else {
        let state = match &st.model {
            Some(ModelStatus::Ready { bytes }) => format!("<span class=\"badge ok\">model ready, {}</span>", mb(*bytes)),
            Some(ModelStatus::Downloading { done, total }) => format!(
                "<span class=\"badge warn\">downloading model: {}{}</span>",
                mb(*done),
                total.map(|t| format!(" of {} ({:.0}%)", mb(t), *done as f64 * 100.0 / t.max(1) as f64)).unwrap_or_default()
            ),
            Some(ModelStatus::Failed { error }) => format!("<span class=\"badge bad\">model unavailable</span><span class=sub>{}</span>", esc(error)),
            Some(ModelStatus::Missing) | None => "<span class=badge>model downloads on first use</span>".into(),
        };
        format!(
            "{state}{loaded}<span class=sub>Runs on this server, nothing leaves it. Language <code>{lang}</code>.</span>",
            loaded = if st.model_loaded { " <span class=badge>in memory</span>" } else { "" },
            lang = esc(&t.language),
        )
    };
    let download = if st.local_available && !matches!(st.model, Some(ModelStatus::Ready { .. } | ModelStatus::Downloading { .. })) {
        format!(r#"<form method=post action="/admin/transcription/model">{csrf}<button class="secondary small">Download model now</button></form>"#)
    } else {
        String::new()
    };
    let _ = write!(card, "<li><span>Local engine (whisper.cpp): {local}</span>{download}</li></ul>");
    let _ = write!(
        card,
        r#"<form method=post action="/admin/transcription/google-key" autocomplete=off style="margin-top:14px">{csrf}
<div class=fields><label>{key_label}<input type=password name=key autocomplete=off placeholder="{placeholder}"><span class=sub>{key_needs} Stored encrypted and never shown again.</span></label>
<button name=action value=set>Save key</button>{clear}</div></form>"#,
        key_label = if gemini { "Gemini API key (Google AI Studio)" } else { "Google Cloud API key" },
        key_needs = if gemini { "Needs the Gemini API." } else { "Needs the Speech-to-Text API." },
        placeholder = if st.google_key_set { "A key is saved; paste a new one to replace it" } else { "AIza…" },
        clear = if st.google_key_set { "<button name=action value=clear class=secondary>Remove key</button>" } else { "" },
    );
    let _ = write!(
        card,
        r#"<h2 style="margin-top:22px">Progress</h2><p class=hint><b>{done}</b> transcribed, <b>{pending}</b> queued, <b>{running}</b> in progress, <b>{failed}</b> failed, <b>{skipped}</b> skipped. {nq} older voice notes were not queued (from before the last {days} days, or their audio is missing).</p>
<form method=post action="/admin/transcription/backlog">{csrf}<div class=fields><label>Transcribe older voice notes from the last N days<input name=days inputmode=numeric pattern="[0-9]*" placeholder="Leave empty for all"><span class=sub>Failed ones are retried too.</span></label><button>Transcribe backlog</button></div></form></section>"#,
        done = totals.done,
        pending = totals.pending,
        running = totals.running,
        failed = totals.failed,
        skipped = totals.skipped,
        nq = totals.not_queued,
        days = t.backlog_days,
    );
    card
}

async fn media_card(app: &App, acct: &crate::app::Account, csrf: &str) -> String {
    let counts = acct.db.call(|c| db::media_status_counts(c)).await.unwrap_or_default();
    let summary = match acct.wa.media_recovery_status().await {
        Ok(s) => s.summary(),
        Err(e) => format!("recovery status unavailable: {e}"),
    };
    let counts = if counts.is_empty() {
        "<span class=muted>No media yet.</span>".to_string()
    } else {
        counts
            .iter()
            .map(|(s, n)| format!("<span class=\"badge {}\">{n} {}</span>", tone(s), esc(&s.replace('_', " "))))
            .collect::<Vec<_>>()
            .join("")
    };
    let m = &app.cfg.media;
    format!(
        r#"<section class=panel><h2>Media of {label}</h2><div class=tags style="margin:10px 0">{counts}</div><p class=muted id="mr-{id}">{summary}</p>
<form method=post action="/admin/media/recover" style="margin-top:14px">{csrf}<input type=hidden name=account value="{id}">
<div class=fields><label>Recover media of messages since<input type=date name=since><span class=sub>Leave empty for all failed media.</span></label><button>Recover failed media</button></div>
<label class=check style="margin-top:12px"><input type=checkbox name=include_unavailable value=1> Also retry media the phone already reported as gone</label></form>
<p class=hint style="margin:12px 0 0">Your phone re-uploads expired media, newest first, at most one request every {interval} seconds and {cap} a day, while it is online.</p></section>"#,
        label = esc(&acct.display()),
        id = esc(&acct.id),
        csrf = hidden_csrf(csrf),
        summary = esc(&summary),
        interval = m.recovery_interval_secs,
        cap = m.recovery_daily_cap,
    )
}

#[derive(Deserialize)]
struct GroupsQuery {
    q: Option<String>,
    show: Option<String>,
}

/// The access control of one group: three buttons, the current one pressed.
fn level_buttons(current: GroupLevel, name: &str) -> String {
    let mut out = format!("<div class=seg role=group aria-label=\"Claude's access to {}\">", esc(name));
    for l in [GroupLevel::None, GroupLevel::Read, GroupLevel::ReadWrite] {
        let _ = write!(
            out,
            "<button name=level value=\"{}\" aria-pressed={}>{}</button>",
            l.as_str(),
            l == current,
            esc(l.label())
        );
    }
    out.push_str("</div>");
    out
}

async fn groups_page(State(app): State<SharedApp>, headers: HeaderMap, Query(q): Query<GroupsQuery>) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let query = q.q.unwrap_or_default();
    let shared_only = q.show.as_deref() == Some("shared");
    let filter = Some(query.clone()).filter(|q| !q.trim().is_empty());
    let groups = acct.db.call(move |c| access::list_groups(c, filter.as_deref())).await.unwrap_or_default();
    let shared = groups.iter().filter(|g| g.level != GroupLevel::None).count();
    let total = groups.len();
    let mut rows = String::new();
    for g in groups.into_iter().filter(|g| !shared_only || g.level != GroupLevel::None) {
        let name = g.name.clone().unwrap_or_else(|| "(name not known yet)".into());
        let _ = write!(
            rows,
            r#"<tr><td><span dir=auto><b>{name}</b></span><span class=sub><code>{jid}</code></span></td><td class=num>{members}</td><td>{last}</td>
<td class=act><form method=post action="/admin/groups" class=inline>{csrf}<input type=hidden name=account value="{account}"><input type=hidden name=jid value="{jid}"><input type=hidden name=q value="{q}">{buttons}</form></td></tr>"#,
            name = esc(&name),
            jid = esc(&g.jid),
            members = g.participants.map(|n| n.to_string()).unwrap_or_else(|| "—".into()),
            last = g.last_message_at.map(fmt_ts).unwrap_or_else(|| "—".into()),
            csrf = hidden_csrf(&sess.csrf),
            account = esc(&acct.id),
            q = esc(&query),
            buttons = level_buttons(g.level, &name),
        );
    }
    let qs = esc(&query);
    let chip = |show: &str, label: &str, on: bool| {
        format!(
            "<a href=\"/admin/groups?q={qs}{s}\"{cur}>{label}</a>",
            s = if show.is_empty() { String::new() } else { format!("&show={show}") },
            cur = if on { " aria-current=true" } else { "" }
        )
    };
    let empty = if !query.trim().is_empty() {
        format!("No group name or ID contains “{}”.", esc(&query))
    } else if shared_only {
        "No group is shared yet. Choose Read only or Read &amp; write next to a group to share it.".into()
    } else {
        "Groups appear here once WhatsApp has synced your chats.".into()
    };
    let body = format!(
        r#"<section class="panel flush"><header><form method=get action="/admin/groups" class=fields style="flex:1;max-width:520px"><label>Find a group<input name=q value="{qs}" placeholder="Group name or ID"></label><button class=secondary>Search</button></form>
<nav class=switch aria-label=Filter>{all}{only}</nav></header>
<p class=hint style="padding:0 20px">{shared} of {total} groups are shared with Claude.</p>{table}</section>"#,
        all = chip("", "All groups", !shared_only),
        only = chip("shared", "Shared only", shared_only),
        table = table_or_empty(
            "<th>Group</th><th class=num>Members</th><th>Last message</th><th class=act>Claude's access</th>",
            &rows,
            "Nothing to show",
            &empty,
        ),
    );
    let f = frame(
        &app,
        Some(&acct),
        "/admin/groups",
        "Groups",
        "Every group starts hidden from Claude. <b>Read only</b> lets Claude find and read a group. <b>Read &amp; write</b> also lets it send there, always through your confirmation and the audit log. Changes apply at once.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

async fn exclusions_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let csrf = hidden_csrf(&sess.csrf);
    let account = esc(&acct.id);
    let list = acct.db.call(|c| access::list_exclusions(c)).await.unwrap_or_default();
    let mut rows = String::new();
    for r in list {
        let _ = write!(
            rows,
            r#"<tr><td><code>{jid}</code></td><td dir=auto>{note}</td><td>{at}<span class=sub>by {by}</span></td><td class=act><form method=post action="/admin/exclusions/remove">{csrf}<input type=hidden name=account value="{account}"><input type=hidden name=chat value="{jid}"><button class="secondary small">Stop excluding</button></form></td></tr>"#,
            jid = esc(&r.jid),
            note = esc(r.note.as_deref().unwrap_or("")),
            at = fmt_ts(r.added_at),
            by = esc(&r.added_by),
        );
    }
    let body = format!(
        r#"<section class=panel><h2>Exclude a chat</h2><p class=hint>Everything already stored for the chat is deleted for good: messages, search index, media files and waiting sends.</p>
<form method=post action="/admin/exclusions">{csrf}<input type=hidden name=account value="{account}">
<div class=fields><label>Phone number or group ID<input name=chat placeholder="+972501234567 or 1203…@g.us" required></label><label>Note for yourself<input name=note placeholder="Optional"></label></div>
<label class=check style="margin-top:14px"><input type=checkbox name=confirm value=1 required> I understand that everything stored for this chat is deleted permanently</label>
<div class=actions><button class=danger>Exclude and delete</button></div></form></section>
<section class="panel flush"><header><h2>Excluded chats</h2></header>{table}</section>"#,
        table = table_or_empty(
            "<th>Chat</th><th>Note</th><th>Excluded</th><th></th>",
            &rows,
            "No excluded chats",
            "Exclude a person or group above to keep it away from Claude completely.",
        ),
    );
    let f = frame(
        &app,
        Some(&acct),
        "/admin/exclusions",
        "Excluded chats",
        "An excluded chat is never stored and never reaches Claude: its messages, media and names are dropped as they arrive, and nothing can be sent to it. Stopping an exclusion only affects new messages.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

/// Redaction of sensitive numbers in what Claude reads (server-wide).
async fn privacy_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let r = crate::redact::current();
    let checked = |on: bool| if on { " checked" } else { "" };
    let body = format!(
        r#"<section class=panel><h2>Hide sensitive numbers from Claude</h2>
<p class=hint>Applies to message text, captions, transcripts, quotes and file names before Claude reads them. Each chat's own number stays visible so Claude can still tell who is who. Changes apply to the next tool call.</p>
<form method=post action="/admin/privacy">{csrf}
<label class=check><input type=checkbox name=ids value=1{ids}><span>Israeli ID numbers<span class=sub>“my ID is 123456782” reaches Claude as “my ID is [ID redacted]”. Only 9-digit numbers with a valid check digit are hidden.</span></span></label>
<label class=check><input type=checkbox name=phones value=1{phones}><span>Phone numbers inside messages<span class=sub>“call 050-123-4567” reaches Claude as “call [phone redacted]”. Dates, amounts, codes and order numbers are left alone.</span></span></label>
<div class=actions><button>Save privacy settings</button></div></form></section>
<section class=panel><h2>Sending</h2><p style="margin:0">{sending}</p></section>"#,
        csrf = hidden_csrf(&sess.csrf),
        ids = checked(r.ids),
        phones = checked(r.phones),
        sending = if app.cfg.policy.require_send_confirmation {
            "Claude prepares every message and shows you a preview; nothing is sent until you confirm it. To change this, set <code>policy.require_send_confirmation</code> in the config file."
        } else {
            "<b>Two-step confirmation is off</b>: Claude can send messages directly. Set <code>policy.require_send_confirmation = true</code> in the config file to require your confirmation."
        },
    );
    let f = frame(&app, None, "/admin/privacy", "Privacy", "Choose what Claude may read inside messages. These settings apply to every account.").await;
    layout(&sess.csrf, f, &body, None)
}

#[derive(Deserialize)]
struct PrivacyForm {
    csrf: String,
    ids: Option<String>,
    phones: Option<String>,
}

async fn privacy_save(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<PrivacyForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let o = crate::redact::Options { ids: f.ids.is_some(), phones: f.phones.is_some() };
    match app.set_redaction(o, "admin").await {
        Ok(()) => Redirect::to("/admin/privacy").into_response(),
        Err(e) => message_page(&f.csrf, "Privacy", &e.to_string(), false),
    }
}

async fn clients(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = app
        .server_db
        .call(|c| {
            let mut stmt = c.prepare(
                "SELECT cl.client_id, cl.client_name, cl.created_at, cl.last_used_at,
                    (SELECT count(*) FROM oauth_tokens t WHERE t.client_id = cl.client_id AND t.revoked = 0 AND t.expires_at > ?1)
                 FROM oauth_clients cl ORDER BY COALESCE(cl.last_used_at, cl.created_at) DESC LIMIT 200",
            )?;
            let rows = stmt
                .query_map(params![now()], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await
        .unwrap_or_default();
    let grants = app.server_db.call(|c| accounts::all_grants(c)).await.unwrap_or_default();
    let all = app.all_accounts();
    let csrf = hidden_csrf(&sess.csrf);
    let mut rows = String::new();
    for (id, name, created, used, active) in list {
        let granted = grants.get(&id).cloned().unwrap_or_default();
        let mut boxes = String::new();
        for a in &all {
            let _ = write!(
                boxes,
                r#"<label class=check style="margin:0 0 6px"><input type=checkbox name="acct_{aid}" value=1{checked}> {label}</label>"#,
                aid = esc(&a.id),
                checked = if granted.contains(&a.id) { " checked" } else { "" },
                label = esc(&a.display()),
            );
        }
        let _ = write!(
            rows,
            r#"<tr><td><b>{name}</b><span class=sub><code>{id}</code></span></td><td>{created}<span class=sub>last used {used}</span></td><td class=num>{active}</td>
<td><form method=post action="/admin/clients/{id}/accounts">{csrf}{boxes}<button class="secondary small">Save access</button></form></td>
<td class=act><form method=post action="/admin/clients/{id}/revoke">{csrf}<button class="danger small">Disconnect</button></form></td></tr>"#,
            name = esc(name.as_deref().unwrap_or("(unnamed)")),
            id = esc(&id),
            created = fmt_ts(created),
            used = used.map(fmt_ts).unwrap_or_else(|| "never".into()),
        );
    }
    let body = format!(
        "<section class=\"panel flush\">{}</section>",
        table_or_empty(
            "<th>App</th><th>Connected</th><th class=num>Active sessions</th><th>WhatsApp accounts it may use</th><th></th>",
            &rows,
            "No connected apps",
            "Add this server as a connector in Claude; it appears here after you approve it.",
        )
    );
    let f = frame(
        &app,
        None,
        "/admin/clients",
        "Connected apps",
        "Claude connections that signed in to this server. Each may only use the accounts ticked for it; changes apply to its next request.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

/// What a parked send contains, for people.
fn payload_html(payload: &str) -> String {
    match serde_json::from_str::<policy::Payload>(payload).ok() {
        Some(policy::Payload::Text { text, .. }) => format!("<pre dir=auto>{}</pre>", esc(&text)),
        Some(policy::Payload::File { mime, file_name, caption, size, .. }) => format!(
            "File <b dir=auto>{}</b> <span class=muted>({}, {} KB)</span>{}",
            esc(file_name.as_deref().unwrap_or("(unnamed)")),
            esc(&mime),
            size.div_ceil(1024),
            caption.as_deref().map(|c| format!("<pre dir=auto style=\"margin-top:6px\">{}</pre>", esc(c))).unwrap_or_default()
        ),
        Some(policy::Payload::Reaction { message_id, emoji }) => format!(
            "Reaction {} on message <code>{}</code>",
            if emoji.is_empty() { "removed".to_string() } else { esc(&emoji) },
            esc(&message_id)
        ),
        None => "<span class=muted>(content cannot be shown)</span>".into(),
    }
}

async fn approvals(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = acct.db.call(|c| db::list_pending(c, false, 100)).await.unwrap_or_default();
    let csrf = hidden_csrf(&sess.csrf);
    let (open, past): (Vec<_>, Vec<_>) = list.into_iter().partition(|p| p.status == "pending" && p.expires_at > now());
    let mut body = String::new();
    if open.is_empty() {
        body.push_str("<section class=panel><div class=empty><b>Nothing is waiting for you</b>Messages Claude sends to numbers you never chatted with, and that are not on the allowlist, wait here for your approval.</div></section>");
    }
    for p in &open {
        let id = esc(&p.id);
        let _ = write!(
            body,
            r#"<section class=panel><header><h2>To {to}</h2>{badge}</header><p class=muted style="margin:-6px 0 10px">Requested by <code>{actor}</code> on {at}. Expires {exp}.</p>
<div class=msg>{content}</div>
<div class=actions><form method=post action="/admin/approvals/{id}/approve" class=actions style="margin:0">{csrf}<button>Approve and send</button><label class=check style="margin:0"><input type=checkbox name=allowlist value=1> Also allow this number from now on</label></form>
<form method=post action="/admin/approvals/{id}/reject" style="margin-inline-start:auto">{csrf}<button class=secondary>Reject</button></form></div></section>"#,
            to = esc(&ident::display_phone(&p.target_jid).unwrap_or(p.target_jid.clone())),
            badge = badge(&p.status),
            actor = esc(&p.actor),
            at = fmt_ts(p.created_at),
            exp = fmt_ts(p.expires_at),
            content = payload_html(&p.payload),
        );
    }
    let mut rows = String::new();
    for p in &past {
        let _ = write!(
            rows,
            "<tr><td>{at}</td><td>{to}</td><td>{content}</td><td>{badge}<span class=sub>{result}</span></td></tr>",
            at = fmt_ts(p.created_at),
            to = esc(&ident::display_phone(&p.target_jid).unwrap_or(p.target_jid.clone())),
            content = payload_html(&p.payload),
            badge = badge(if p.status == "pending" { "expired" } else { &p.status }),
            result = esc(p.result.as_deref().unwrap_or("")),
        );
    }
    if !rows.is_empty() {
        let _ = write!(
            body,
            "<section class=\"panel flush\"><header><h2>Earlier requests</h2></header><div class=scroll><table><thead><tr><th>Requested</th><th>To</th><th>Content</th><th>Outcome</th></tr></thead><tbody>{rows}</tbody></table></div></section>"
        );
    }
    let f = frame(
        &app,
        Some(&acct),
        "/admin/approvals",
        "Approvals",
        "Messages to new numbers wait here until you decide. Approving sends the message immediately.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

async fn allowlist(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = acct.db.call(|c| db::allowlist_list(c)).await.unwrap_or_default();
    let csrf = hidden_csrf(&sess.csrf);
    let mut rows = String::new();
    for r in list {
        let _ = write!(
            rows,
            r#"<tr><td>{number}</td><td dir=auto>{note}</td><td>{at}</td><td class=act><form method=post action="/admin/allowlist/remove">{csrf}<input type=hidden name=jid value="{jid}"><button class="secondary small">Remove</button></form></td></tr>"#,
            number = esc(&ident::display_phone(&r.jid).unwrap_or_else(|| r.jid.clone())),
            jid = esc(&r.jid),
            note = esc(r.note.as_deref().unwrap_or("")),
            at = fmt_ts(r.added_at),
        );
    }
    let from_config = if app.cfg.policy.allowlist.is_empty() {
        String::new()
    } else {
        format!("<p class=hint style=\"padding:0 20px\">Also allowed by the config file: {}.</p>", esc(&app.cfg.policy.allowlist.join(", ")))
    };
    let body = format!(
        r#"<section class=panel><h2>Allow a number</h2><form method=post action="/admin/allowlist">{csrf}<div class=fields><label>Phone number<input name=jid placeholder="+972501234567" required></label><label>Note for yourself<input name=note placeholder="Optional"></label><button>Add number</button></div></form></section>
<section class="panel flush"><header><h2>Allowed numbers</h2></header>{from_config}{table}</section>"#,
        table = table_or_empty(
            "<th>Number</th><th>Note</th><th>Added</th><th></th>",
            &rows,
            "No numbers yet",
            "Numbers you already chatted with never need to be added.",
        ),
    );
    let f = frame(
        &app,
        Some(&acct),
        "/admin/allowlist",
        "Allowlist",
        "Numbers Claude may message without your approval even though they never appeared in your chats.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

async fn scheduled(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let tz = app.cfg.schedule.tz().unwrap_or(chrono_tz::Asia::Jerusalem);
    let list = acct.db.call(|c| crate::schedule::list(c, true, 300)).await.unwrap_or_default();
    let csrf = hidden_csrf(&sess.csrf);
    let mut rows = String::new();
    for r in list {
        let cancel = if r.status == "scheduled" {
            format!(
                r#"<form method=post action="/admin/scheduled/{id}/cancel">{csrf}<button class="secondary small">Cancel</button></form>"#,
                id = esc(&r.id)
            )
        } else {
            String::new()
        };
        let _ = write!(
            rows,
            "<tr><td>{due}<span class=sub>{rel}</span></td><td>{to}</td><td><pre dir=auto>{text}</pre></td><td>{badge}<span class=sub>{result}</span></td><td><code>{actor}</code><span class=sub>{id}</span></td><td class=act>{cancel}</td></tr>",
            due = esc(&crate::schedule::fmt_short(r.due_at, tz)),
            rel = esc(&crate::schedule::fmt_relative(r.due_at, now())),
            to = esc(&ident::display_phone(&r.target_jid).unwrap_or_else(|| r.target_jid.clone())),
            text = esc(&r.text().unwrap_or_default()),
            badge = badge(&r.status),
            result = esc(r.result.as_deref().unwrap_or("")),
            actor = esc(&r.actor),
            id = esc(&r.id),
        );
    }
    let body = format!(
        "<section class=\"panel flush\">{}</section>",
        table_or_empty(
            "<th>Due</th><th>To</th><th>Message</th><th>Status</th><th>Requested by</th><th></th>",
            &rows,
            "Nothing scheduled",
            "Ask Claude to send a message later and it appears here until it is sent.",
        )
    );
    let lede = format!(
        "Times are in {}. Messages go out through the normal send rules; if the server was down at the due time, they are still sent up to {} minutes late, otherwise marked missed.",
        esc(&tz.to_string()),
        app.cfg.schedule.grace_secs / 60
    );
    let f = frame(&app, Some(&acct), "/admin/scheduled", "Scheduled messages", &lede).await;
    layout(&sess.csrf, f, &body, None)
}

/// Unread chats and the state of read synchronisation with the phone, to
/// check in production that reads on the phone arrive here.
async fn unread(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let o = match acct.db.call(|c| crate::readsync::overview(c, 200)).await {
        Ok(o) => o,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let csrf = hidden_csrf(&sess.csrf);
    let mut rows = String::new();
    for c in &o.chats {
        let _ = write!(
            rows,
            r#"<tr><td>{chat}</td><td class=num>{unread}</td><td>{oldest}<span class=sub>newest {newest}</span></td><td>{read}</td><td class=act><form method=post action="/admin/unread/clear">{csrf}<input type=hidden name=jid value="{jid}"><button class="secondary small">Mark read here</button></form></td></tr>"#,
            chat = chat_cell(&c.jid, c.name.as_deref()),
            unread = c.unread,
            oldest = opt_ts(c.oldest_unread_at),
            newest = opt_ts(c.newest_unread_at),
            read = opt_ts(c.read_until),
            jid = esc(&c.jid),
        );
    }
    let event = |v: &Option<serde_json::Value>| match v {
        Some(v) => format!("{}<span class=sub><code>{}</code></span>", opt_ts(v["at"].as_i64()), esc(&v.to_string())),
        None => "never".into(),
    };
    let body = format!(
        r#"<section class="panel flush">{table}</section>
<section class=panel><h2>Sync with your phone</h2><p class=hint>Reading a chat on your phone should clear it here within seconds. “Mark read here” only changes this server's copy; WhatsApp gets no read receipt.</p>
<dl class=kv><dt>Last read receipt from the phone</dt><dd>{receipt}</dd><dt>Last chat marked read or unread</dt><dd>{app_state}</dd><dt>Last sync failure</dt><dd>{failure}</dd>
<dt>Reads waiting for their message</dt><dd>{waiting}</dd><dt>Reads known by message</dt><dd>{applied}</dd><dt>Counters</dt><dd><code>{counters}</code></dd></dl>
<form method=post action="/admin/unread/resync" style="margin-top:16px">{csrf}<button class=secondary>Re-sync chat read/unread state from WhatsApp</button></form></section>"#,
        table = table_or_empty(
            "<th>Chat</th><th class=num>Unread</th><th>Oldest unread</th><th>Read on phone up to</th><th></th>",
            &rows,
            "Everything is read",
            "No chat has unread messages.",
        ),
        receipt = event(&o.last_self_receipt),
        app_state = event(&o.last_app_state_read),
        failure = event(&o.last_app_state_failure),
        waiting = o.markers_waiting,
        applied = o.markers_applied,
        counters = esc(&o.counters.to_string()),
    );
    let lede = format!("<b>{}</b> unread message(s) in <b>{}</b> chat(s).", o.unread_messages, o.unread_chats);
    let f = frame(&app, Some(&acct), "/admin/unread", "Unread", &lede).await;
    layout(&sess.csrf, f, &body, None)
}

async fn labels(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = acct
        .db
        .call(|c| {
            let mut out = Vec::new();
            for l in db::list_labels(c, false)? {
                let mut chats = Vec::new();
                for jid in db::label_chats(c, l.id)? {
                    let name = db::get_chat(c, &jid)?.and_then(|ch| ch.name);
                    chats.push((jid, name));
                }
                out.push((l, chats));
            }
            Ok(out)
        })
        .await
        .unwrap_or_default();
    let csrf = hidden_csrf(&sess.csrf);
    let mut body = format!(
        r#"<section class=panel><h2>New tag</h2><form method=post action="/admin/labels">{csrf}<input type=hidden name=action value=create><div class=fields><label>Name<input name=name required maxlength=60 placeholder="e.g. Suppliers"></label><button>Create tag</button></div></form></section>"#
    );
    let (custom, synced): (Vec<_>, Vec<_>) = list.into_iter().partition(|(l, _)| l.source == "custom");
    if !synced.is_empty() {
        let mut items = String::new();
        for (l, chats) in &synced {
            let names: Vec<String> = chats.iter().take(6).map(|(j, n)| chat_cell(j, n.as_deref())).collect();
            let _ = write!(
                items,
                "<tr><td><b dir=auto>{}</b></td><td class=num>{}</td><td>{}{}</td></tr>",
                esc(&l.name),
                chats.len(),
                names.join("<br>"),
                if chats.len() > 6 { format!("<span class=sub>and {} more</span>", chats.len() - 6) } else { String::new() }
            );
        }
        let _ = write!(
            body,
            "<section class=\"panel flush\"><header><h2>From WhatsApp</h2><span class=badge>read only</span></header><p class=hint style=\"padding:0 20px\">Labels and chat lists from your phone; change them in WhatsApp.</p><div class=scroll><table><thead><tr><th>Label</th><th class=num>Chats</th><th>Includes</th></tr></thead><tbody>{items}</tbody></table></div></section>"
        );
    }
    for (l, chats) in custom {
        let id = l.id;
        let mut rows = String::new();
        for (jid, name) in &chats {
            let _ = write!(
                rows,
                r#"<tr><td>{chat}</td><td class=act><form method=post action="/admin/labels">{csrf}<input type=hidden name=action value=unassign><input type=hidden name=id value="{id}"><input type=hidden name=chat value="{jid}"><button class="secondary small">Remove</button></form></td></tr>"#,
                chat = chat_cell(jid, name.as_deref()),
                jid = esc(jid),
            );
        }
        let _ = write!(
            body,
            r#"<section class=panel><header><h2 dir=auto>{name}</h2><span class=badge>{n} chat(s)</span></header>
{table}
<form method=post action="/admin/labels" style="margin-top:14px">{csrf}<input type=hidden name=action value=assign><input type=hidden name=id value="{id}"><div class=fields><label>Add a chat<input name=chat required placeholder="+972501234567 or group ID"></label><button class=secondary>Add chat</button></div></form>
<details class=zone style="margin:16px 0 0"><summary>Rename or delete this tag</summary>
<form method=post action="/admin/labels">{csrf}<input type=hidden name=action value=rename><input type=hidden name=id value="{id}"><div class=fields><label>New name<input name=name required maxlength=60 value="{name}"></label><button class=secondary>Rename</button></div></form>
<form method=post action="/admin/labels" style="margin-top:14px">{csrf}<input type=hidden name=action value=delete><input type=hidden name=id value="{id}"><button class=danger>Delete tag</button></form></details></section>"#,
            name = esc(&l.name),
            n = chats.len(),
            table = if rows.is_empty() {
                "<p class=muted>No chats tagged yet.</p>".to_string()
            } else {
                format!("<table><tbody>{rows}</tbody></table>")
            },
        );
    }
    let f = frame(
        &app,
        Some(&acct),
        "/admin/labels",
        "Labels",
        "Group chats into tags that only exist on this server (Claude can set them too, with <code>tag_chats</code>). WhatsApp's own labels are shown for reference.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

/// Read-only list of the summaries Claude stored with `save_summary`.
async fn summaries(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = acct.db.call(|c| db::insights::recent_summaries(c, 200)).await.unwrap_or_default();
    let mut rows = String::new();
    for r in list {
        let period = match (r.period_from, r.period_to) {
            (None, None) => String::new(),
            (f, t) => format!("{} – {}", f.map(fmt_ts).unwrap_or_default(), t.map(fmt_ts).unwrap_or_default()),
        };
        let tags: String = r.tags.split(',').map(str::trim).filter(|t| !t.is_empty()).map(|t| format!("<span class=badge dir=auto>{}</span>", esc(t))).collect();
        let _ = write!(
            rows,
            "<tr><td><details><summary dir=auto><b>{title}</b></summary><pre dir=auto style=\"margin-top:8px\">{body}</pre></details><div class=tags style=\"margin-top:6px\">{tags}</div></td><td>{chat}</td><td>{period}</td><td>{at}<span class=sub><code>{by}</code></span></td></tr>",
            title = esc(&r.title),
            body = esc(&r.body),
            chat = match r.chat_jid.as_deref() {
                Some(j) => format!("<code>{}</code>", esc(j)),
                None => "<span class=muted>several chats</span>".into(),
            },
            period = esc(&period),
            at = fmt_ts(r.created_at),
            by = esc(&r.created_by),
        );
    }
    let body = format!(
        "<section class=\"panel flush\">{}</section>",
        table_or_empty(
            "<th>Summary</th><th>Chat</th><th>Period</th><th>Saved</th>",
            &rows,
            "No summaries yet",
            "When Claude saves a summary of your chats, it appears here.",
        )
    );
    let f = frame(
        &app,
        Some(&acct),
        "/admin/summaries",
        "Summaries",
        "Summaries Claude wrote and saved so later conversations can reuse them (latest 200).",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

async fn accounts_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let reg = app.account_rows().await;
    let csrf = hidden_csrf(&sess.csrf);
    let mut rows = String::new();
    for a in app.all_accounts() {
        let status = a.wa.status();
        let row = reg.iter().find(|r| r.id == a.id);
        let phone = status.phone.clone().or_else(|| row.and_then(|r| r.phone.clone()));
        let _ = write!(
            rows,
            r#"<tr><td><b>{label}</b><span class=sub><code>{id}</code></span></td><td>{phone}</td><td>{badge}</td><td>{added}</td>
<td class=act><a class="button secondary small" href="/admin?account={id}">{open}</a></td></tr>
<tr><td colspan=5 style="padding-top:0"><details class=zone style="margin:0"><summary>Rename or remove {label}</summary>
<form method=post action="/admin/accounts/{id}/rename">{csrf}<div class=fields><label>Name<input name=label value="{label}" required maxlength=40></label><button class=secondary>Rename</button></div></form>
<form method=post action="/admin/accounts/{id}/remove" style="margin-top:16px">{csrf}<div class=fields><label>Type the account name to remove it and delete all its data<input name=confirm autocomplete=off></label><button class=danger>Remove account</button></div></form></details></td></tr>"#,
            label = esc(&a.label),
            id = esc(&a.id),
            phone = phone.map(|p| format!("+{}", esc(&p))).unwrap_or_else(|| "<span class=muted>not linked</span>".into()),
            badge = badge(status.state.as_str()),
            added = row.map(|r| fmt_ts(r.created_at)).unwrap_or_default(),
            open = if status.phone.is_none() { "Link phone" } else { "Open" },
        );
    }
    let body = format!(
        r#"<section class="panel flush">{table}</section>
<section class=panel><h2>Add an account</h2><p class=hint>Creates an empty account; you then link a phone to it with a QR code or a pairing code.</p>
<form method=post action="/admin/accounts">{csrf}<div class=fields><label>Name<input name=label required maxlength=40 placeholder="e.g. work"></label><button>Add account</button></div></form></section>"#,
        table = table_or_empty(
            "<th>Account</th><th>Number</th><th>State</th><th>Added</th><th></th>",
            &rows,
            "No accounts",
            "Add one below to link a WhatsApp number.",
        ),
    );
    let f = frame(
        &app,
        None,
        "/admin/accounts",
        "Accounts",
        "Each account is one WhatsApp number with its own encrypted storage. A Claude connection only sees the accounts you allow for it under Connected apps.",
    )
    .await;
    layout(&sess.csrf, f, &body, None)
}

async fn audit(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let list = acct.db.call(|c| db::recent_audit(c, 300)).await.unwrap_or_default();
    let server_list = app.server_db.call(|c| db::recent_audit(c, 100)).await.unwrap_or_default();
    let head = "<th>Time</th><th>Who</th><th>Action</th><th>Target</th><th>Result</th><th>Detail</th>";
    let body = format!(
        r#"<section class="panel flush"><header><h2>This account</h2><span class=muted>latest 300</span></header>{a}</section>
<section class="panel flush"><header><h2>Server</h2><span class=muted>sign-ins, connections and account changes, latest 100</span></header>{b}</section>"#,
        a = table_or_empty(head, &audit_rows(list), "No entries yet", ""),
        b = table_or_empty(head, &audit_rows(server_list), "No entries yet", ""),
    );
    let f = frame(&app, Some(&acct), "/admin/audit", "Audit log", "Every message Claude tried to send, every change of access, and what happened.").await;
    layout(&sess.csrf, f, &body, None)
}

fn audit_rows(rows: Vec<db::AuditRow>) -> String {
    let mut out = String::new();
    for r in rows {
        let _ = write!(
            out,
            "<tr><td style=\"white-space:nowrap\">{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            fmt_ts(r.ts),
            esc(&r.actor),
            esc(&r.action.replace('_', " ")),
            esc(r.target.as_deref().unwrap_or("")),
            badge(&r.status),
            esc(r.detail.as_deref().unwrap_or("")),
        );
    }
    out
}

