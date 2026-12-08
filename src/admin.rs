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
use crate::web::{ClientIp, esc, page};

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

/// Which account a per-account page shows, with a switcher when there are several.
fn account_bar(app: &App, acct: &Account, path: &str) -> String {
    let all = app.all_accounts();
    if all.len() < 2 {
        return format!(
            "<p class=muted>WhatsApp account: <b>{}</b> · <a href=\"/admin/accounts\">manage accounts</a></p>",
            esc(&acct.display())
        );
    }
    let mut options = String::new();
    for a in &all {
        let _ = write!(
            options,
            "<option value=\"{id}\"{sel}>{label}</option>",
            id = esc(&a.id),
            sel = if a.id == acct.id { " selected" } else { "" },
            label = esc(&a.display()),
        );
    }
    format!(
        r#"<form method=get action="{path}" class=row style="margin:0 0 12px"><span>WhatsApp account:</span>
<select name=account style="width:auto;display:inline-block;margin:0">{options}</select><button class=secondary>Switch</button>
<a href="/admin/accounts">manage accounts</a></form>"#,
        path = esc(path),
    )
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

fn nav(csrf: &str) -> String {
    format!(
        r#"<nav class=card><a href="/admin">Status</a><a href="/admin/accounts">Accounts</a><a href="/admin/groups">Groups</a><a href="/admin/exclusions">Exclusions</a><a href="/admin/approvals">Approvals</a><a href="/admin/allowlist">Allowlist</a><a href="/admin/unread">Unread</a><a href="/admin/scheduled">Scheduled</a><a href="/admin/labels">Labels</a><a href="/admin/summaries">Summaries</a><a href="/admin/audit">Audit log</a><a href="/admin/clients">Connected apps</a>
<form class=inline method=post action="/admin/logout"><input type=hidden name=csrf value="{csrf}"><button class=secondary>Sign out</button></form></nav>"#
    )
}

fn login_page(error: Option<&str>) -> Response {
    let body = format!(
        r#"<div class=card><h1>WhatsApp MCP admin</h1>{err}
<form method=post action="/admin/login" autocomplete=off>
<label>Admin password<input type=password name=password required autofocus></label>
<label>Authenticator code<input name=totp inputmode=numeric pattern="[0-9 ]{{6,8}}" required></label>
<div class=row><button>Sign in</button></div></form></div>"#,
        err = error.map(|e| format!("<p class=err>{}</p>", esc(e))).unwrap_or_default()
    );
    page("Sign in", &body, None)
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

const STATUS_JS: &str = r#"
async function poll(){try{const r=await fetch('/admin/status.json',{cache:'no-store'});if(!r.ok)return;const s=await r.json();
document.getElementById('state').textContent=s.state.replace('_',' ');
const qr=document.getElementById('qr');qr.innerHTML=s.qr_svg||'';
const pc=document.getElementById('paircode');pc.textContent=s.pair_code?s.pair_code.replace(/(.{4})/,'$1-'):'';
const err=document.getElementById('lasterr');err.textContent=s.last_error||'';
const was=document.body.dataset.state;document.body.dataset.state=s.state;
if(s.media_recovery){for(const [id,t] of Object.entries(s.media_recovery)){const e=document.getElementById('mr-'+id);if(e)e.textContent=t;}}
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
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin"));
    let _ = write!(
        body,
        r#"<div class=card><h1>{label} <span class=pill id=state>{state}</span></h1>
<p>Linked number: <b>{phone}</b>{connected}</p><p class=err id=lasterr>{err}</p>"#,
        label = esc(&acct.label),
        state = esc(&format!("{:?}", s.state).to_lowercase()),
        phone = s.phone.as_deref().map(|p| format!("+{p}")).map(|p| esc(&p)).unwrap_or_else(|| "—".into()),
        connected = s.last_connected_at.map(|t| format!(" · last connected {}", fmt_ts(t))).unwrap_or_default(),
        err = esc(s.last_error.as_deref().unwrap_or("")),
    );
    let linked = s.phone.is_some() && !matches!(s.state, ConnState::NeedsPairing | ConnState::LoggedOut);
    if linked {
        let _ = write!(
            body,
            r#"<div class=row><form method=post action="/admin/reconnect"><input type=hidden name=csrf value="{csrf}"><button class=secondary>Reconnect now</button></form>
<form method=post action="/admin/unlink"><input type=hidden name=csrf value="{csrf}"><label class=muted>Type UNLINK to log this device out<input name=confirm></label><button class=danger>Unlink device</button></form></div>"#
        );
    } else {
        let _ = write!(
            body,
            r#"<h2>Link WhatsApp to this account</h2>
<p class=muted>On your phone: WhatsApp → Settings → Linked devices → Link a device.</p>
<div class=row><form method=post action="/admin/pair/qr"><input type=hidden name=csrf value="{csrf}"><button>Show QR code</button></form></div>
<form method=post action="/admin/pair/code"><input type=hidden name=csrf value="{csrf}">
<label>…or get a pairing code for phone number (with country code)<input name=phone placeholder="+15551234567" required></label><button>Get pairing code</button></form>
<div id=qr></div><p class=code id=paircode></p>"#
        );
    }
    body.push_str("</div>");
    let read = groups.iter().filter(|g| g.level == GroupLevel::Read).count();
    let read_write = groups.iter().filter(|g| g.level == GroupLevel::ReadWrite).count();
    let _ = write!(
        body,
        r#"<div class=card><h2>Group chats</h2>
<p>Claude sees only the groups you share: <b>{shared}</b> of {total} groups ({read} read only, {read_write} read &amp; write). All other groups are hidden from listing, search and reading, and cannot be messaged (they are still recorded).</p>
<p>{excluded} chat(s) are <a href="/admin/exclusions">excluded</a> entirely (never stored, shown or messaged).</p>
<div class=row><a href="/admin/groups"><button type=button>Choose groups</button></a></div></div>"#,
        shared = read + read_write,
        total = groups.len(),
    );
    let _ = write!(
        body,
        r#"<div class=card><h2>Storage</h2><p>{chats} chats · {msgs} messages · {contacts} contacts · media: {dl} downloaded, {pend} pending, {failed} failed</p>
<p>{pending} message(s) awaiting <a href="/admin/approvals">approval</a>.</p>
<p class=muted>MCP endpoint: <code>{url}/mcp</code></p></div>"#,
        chats = stats.chats,
        msgs = stats.messages,
        contacts = stats.contacts,
        dl = stats.media_downloaded,
        pend = stats.media_pending,
        failed = stats.media_failed,
        url = esc(&app.cfg.server.public_url),
    );
    for a in app.all_accounts() {
        body.push_str(&media_card(&app, &a, &csrf).await);
    }
    body.push_str(&transcription_card(&app, &csrf).await);
    let nonce = crypto::random_token(16);
    page("Status", &body, Some((&nonce, STATUS_JS)))
}

fn mb(bytes: u64) -> String {
    format!("{:.0} MB", bytes as f64 / 1_000_000.0)
}

/// Voice transcription: engines, counters and actions.
async fn transcription_card(app: &App, csrf: &str) -> String {
    use crate::transcribe::model::ModelStatus;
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
    let mut card = String::from("<div class=card><h2>Voice transcription</h2>");
    if !st.enabled {
        card.push_str("<p class=muted>Automatic transcription is off (<code>transcription.enabled = false</code>); <code>transcribe_voice</code> still works on request.</p>");
    }
    let google = if st.google_key_set {
        "<b class=ok>API key set</b> (used first; the local model is the fallback)"
    } else {
        "<b>not configured</b>"
    };
    let _ = write!(
        card,
        r#"<p>Google Speech-to-Text ({lang}): {google}</p>
<form method=post action="/admin/transcription/google-key" autocomplete=off><input type=hidden name=csrf value="{csrf}">
<label>Google Cloud API key (Speech-to-Text API enabled; stored encrypted, never shown again)<input type=password name=key autocomplete=off></label>
<div class=row><button name=action value=set>Save key</button>{clear}</div></form>"#,
        lang = esc(&t.google_language),
        clear = if st.google_key_set { "<button name=action value=clear class=secondary>Remove key</button>" } else { "" },
    );
    let local = if !st.local_compiled {
        "not included in this build (<code>local-stt</code> feature)".to_string()
    } else if !st.local_available {
        "disabled in the configuration".to_string()
    } else {
        let state = match &st.model {
            Some(ModelStatus::Ready { bytes }) => format!("<b class=ok>model present</b> ({})", mb(*bytes)),
            Some(ModelStatus::Downloading { done, total }) => format!(
                "<b>downloading model</b>: {}{}",
                mb(*done),
                total.map(|t| format!(" of {} ({:.0}%)", mb(t), *done as f64 * 100.0 / t.max(1) as f64)).unwrap_or_default()
            ),
            Some(ModelStatus::Failed { error }) => format!("<b class=err>model unavailable</b>: {}", esc(error)),
            Some(ModelStatus::Missing) | None => "model not downloaded yet (downloads on first use)".into(),
        };
        format!(
            "{state}{loaded}<br><span class=muted>{path} · language <code>{lang}</code></span>",
            loaded = if st.model_loaded { " · loaded in memory" } else { "" },
            path = esc(st.model_path.as_deref().unwrap_or("")),
            lang = esc(&t.language),
        )
    };
    let _ = write!(card, "<p>Local whisper.cpp engine: {local}</p>");
    if st.local_available && !matches!(st.model, Some(ModelStatus::Ready { .. } | ModelStatus::Downloading { .. })) {
        let _ = write!(
            card,
            r#"<form method=post action="/admin/transcription/model"><input type=hidden name=csrf value="{csrf}"><button class=secondary>Download model now</button></form>"#
        );
    }
    let _ = write!(
        card,
        r#"<p>{done} transcribed · {pending} queued · {running} in progress · {failed} failed · {skipped} skipped · {nq} not queued (older than {days} days or media missing)</p>
<form method=post action="/admin/transcription/backlog"><input type=hidden name=csrf value="{csrf}">
<label>Transcribe the backlog: voice notes of the last N days without a transcript, failed ones included (empty = all stored)<input name=days inputmode=numeric pattern="[0-9]*" placeholder="all"></label>
<button>Transcribe backlog</button></form></div>"#,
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
    Redirect::to("/admin").into_response()
}

async fn download_model(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    if !app.stt.status().local_available {
        return message_page(&f.csrf, "Voice transcription", "The local engine is not available.", false);
    }
    app.stt.prepare_local(true);
    Redirect::to("/admin").into_response()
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
struct GroupsQuery {
    q: Option<String>,
}

fn level_select(current: GroupLevel) -> String {
    let mut out = String::from("<select name=level style=\"display:inline;width:auto;margin:0\">");
    for l in [GroupLevel::None, GroupLevel::Read, GroupLevel::ReadWrite] {
        let _ = write!(
            out,
            "<option value=\"{}\"{}>{}</option>",
            l.as_str(),
            if l == current { " selected" } else { "" },
            l.label()
        );
    }
    out.push_str("</select>");
    out
}

async fn groups_page(State(app): State<SharedApp>, headers: HeaderMap, Query(q): Query<GroupsQuery>) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let csrf = esc(&sess.csrf);
    let query = q.q.unwrap_or_default();
    let mut body = nav(&csrf);
    let _ = write!(
        body,
        r#"<div class=card><h1>Groups</h1><p class=muted>Every group starts with <b>No access</b>: Claude cannot see it at all. <b>Read only</b> lets Claude list, search and read the group and its media. <b>Read &amp; write</b> also lets it send messages, files and reactions there (still subject to rate limits and the audit log). Changes apply immediately and are audited.</p>
<form method=get action="/admin/groups" class=row><input name=q value="{q}" placeholder="Search by group name or JID" style="flex:1;margin:0"><button class=secondary>Search</button></form></div>"#,
        q = esc(&query),
    );
    for acct in app.all_accounts() {
        let filter = Some(query.clone()).filter(|q| !q.trim().is_empty());
        let groups = acct.db.call(move |c| access::list_groups(c, filter.as_deref())).await.unwrap_or_default();
        let _ = write!(
            body,
            "<div class=card><h2>{}</h2><table><tr><th>Group</th><th>Members</th><th>Last activity</th><th>Claude's access</th></tr>",
            esc(&acct.display())
        );
        if groups.is_empty() {
            body.push_str("<tr><td colspan=4>No groups found.</td></tr>");
        }
        for g in groups {
            let _ = write!(
                body,
                r#"<tr><td>{name}<br><code>{jid}</code></td><td>{members}</td><td>{last}</td><td><form method=post action="/admin/groups" class=inline><input type=hidden name=csrf value="{csrf}"><input type=hidden name=account value="{account}"><input type=hidden name=jid value="{jid}"><input type=hidden name=q value="{q}">{select} <button class=secondary>Save</button></form></td></tr>"#,
                name = esc(g.name.as_deref().unwrap_or("(name not known yet)")),
                jid = esc(&g.jid),
                members = g.participants.map(|n| n.to_string()).unwrap_or_else(|| "—".into()),
                last = g.last_message_at.map(fmt_ts).unwrap_or_else(|| "—".into()),
                account = esc(&acct.id),
                q = esc(&query),
                select = level_select(g.level),
            );
        }
        body.push_str("</table></div>");
    }
    page("Groups", &body, None)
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

async fn exclusions_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(r#"<div class=card><h1>Excluded chats</h1><p class=muted>An excluded chat (a person or a group) is <b>never stored</b>: its messages, media, contact and chat names are dropped as they arrive (live, offline and history sync), it never appears in anything Claude sees, and it cannot be messaged. Excluding a chat <b>permanently deletes</b> what was already stored for it (messages, search index, media files, pending sends). Removing an exclusion only affects new messages.</p></div>"#);
    for acct in app.all_accounts() {
        let rows = acct.db.call(|c| access::list_exclusions(c)).await.unwrap_or_default();
        let account = esc(&acct.id);
        let _ = write!(
            body,
            r#"<div class=card><h2>{name}</h2>
<form method=post action="/admin/exclusions"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=account value="{account}">
<label>Phone number or JID (person or group)<input name=chat placeholder="+972501234567 or 1203...@g.us" required></label><label>Note (only shown here)<input name=note></label>
<label class=muted><input type=checkbox name=confirm value=1 style="display:inline;width:auto" required> I understand that everything stored for this chat is deleted permanently</label><button class=danger>Exclude</button></form>
<table><tr><th>Chat</th><th>Note</th><th>Excluded</th><th></th></tr>"#,
            name = esc(&acct.display()),
        );
        for r in rows {
            let _ = write!(
                body,
                r#"<tr><td><code>{jid}</code></td><td>{note}</td><td>{at} by {by}</td><td><form method=post action="/admin/exclusions/remove"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=account value="{account}"><input type=hidden name=chat value="{jid}"><button class=secondary>Remove exclusion</button></form></td></tr>"#,
                jid = esc(&r.jid),
                note = esc(r.note.as_deref().unwrap_or("")),
                at = fmt_ts(r.added_at),
                by = esc(&r.added_by),
            );
        }
        body.push_str("</table></div>");
    }
    page("Exclusions", &body, None)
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

/// Per-account media status and the "recover failed media" form.
async fn media_card(app: &App, acct: &crate::app::Account, csrf: &str) -> String {
    let counts = acct.db.call(|c| db::media_status_counts(c)).await.unwrap_or_default();
    let summary = match acct.wa.media_recovery_status().await {
        Ok(s) => s.summary(),
        Err(e) => format!("recovery status unavailable: {e}"),
    };
    let counts = if counts.is_empty() {
        "no media yet".to_string()
    } else {
        counts.iter().map(|(s, n)| format!("{n} {}", esc(s))).collect::<Vec<_>>().join(" · ")
    };
    let m = &app.cfg.media;
    format!(
        r#"<div class=card><h2>Media · {label}</h2><p>{counts}</p><p id="mr-{id}">{summary}</p>
<form method=post action="/admin/media/recover"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=account value="{id}">
<label>Recover failed media of messages since (empty = all)<input type=date name=since></label>
<label class=muted><input type=checkbox name=include_unavailable value=1 style="display:inline;width:auto"> also retry media the phone already reported as gone</label>
<button>Recover failed media</button></form>
<p class=muted>Expired or deleted WhatsApp media is recovered by asking your phone to re-upload it, newest first, at most one request every {interval}s and {cap} per day, while connected. Keep the phone online. <code>whatsapp-mcp diag media</code> shows a per-month breakdown.</p></div>"#,
        label = esc(&acct.display()),
        id = esc(&acct.id),
        summary = esc(&summary),
        interval = m.recovery_interval_secs,
        cap = m.recovery_daily_cap,
    )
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

fn message_page(csrf: &str, title: &str, msg: &str, ok: bool) -> Response {
    page(
        title,
        &format!(
            "{}<div class=card><h1>{}</h1><p class={}>{}</p><p><a href=\"/admin\">Back</a></p></div>",
            nav(&esc(csrf)),
            esc(title),
            if ok { "ok" } else { "err" },
            esc(msg)
        ),
        None,
    )
}

async fn approvals(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::list_pending(c, false, 100)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin/approvals"));
    body.push_str("<div class=card><h1>Approvals</h1><p class=muted>Messages Claude tried to send to numbers that never appeared in your WhatsApp history and are not allowlisted. Approving sends the message immediately.</p>");
    if rows.is_empty() {
        body.push_str("<p>Nothing here.</p>");
    }
    for p in rows {
        let payload: Option<policy::Payload> = serde_json::from_str(&p.payload).ok();
        let content = match &payload {
            Some(policy::Payload::Text { text, .. }) => format!("<pre style=\"white-space:pre-wrap\">{}</pre>", esc(text)),
            Some(policy::Payload::File { mime, file_name, caption, size, .. }) => format!(
                "File <b>{}</b> ({}, {} bytes){}",
                esc(file_name.as_deref().unwrap_or("(unnamed)")),
                esc(mime),
                size,
                caption.as_deref().map(|c| format!("<br>Caption: {}", esc(c))).unwrap_or_default()
            ),
            Some(policy::Payload::Reaction { message_id, emoji }) => format!(
                "Reaction {} to message <code>{}</code>",
                if emoji.is_empty() { "removal".to_string() } else { esc(emoji) },
                esc(message_id)
            ),
            None => "(unreadable payload)".into(),
        };
        let _ = write!(
            body,
            "<div class=card><p><b>To {}</b> · requested by <code>{}</code> · {} · status <span class=pill>{}</span></p>{}",
            esc(&ident::display_phone(&p.target_jid).unwrap_or(p.target_jid.clone())),
            esc(&p.actor),
            fmt_ts(p.created_at),
            esc(&p.status),
            content
        );
        if p.status == "pending" && p.expires_at > now() {
            let id = esc(&p.id);
            let _ = write!(
                body,
                r#"<div class=row><form method=post action="/admin/approvals/{id}/approve"><input type=hidden name=csrf value="{csrf}"><label class=muted><input type=checkbox name=allowlist value=1 style="display:inline;width:auto"> also allowlist this number</label><button>Approve &amp; send</button></form>
<form method=post action="/admin/approvals/{id}/reject"><input type=hidden name=csrf value="{csrf}"><button class=danger>Reject</button></form></div>"#
            );
        } else if let Some(r) = &p.result {
            let _ = write!(body, "<p class=muted>{}</p>", esc(r));
        }
        body.push_str("</div>");
    }
    body.push_str("</div>");
    page("Approvals", &body, None)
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

async fn allowlist(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::allowlist_list(c)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin/allowlist"));
    let _ = write!(
        body,
        r#"<div class=card><h1>Allowlist</h1><p class=muted>Numbers Claude may message without approval even if they never appeared in your history. Entries from the config file: {cfg}.</p>
<form method=post action="/admin/allowlist"><input type=hidden name=csrf value="{csrf}">
<label>Phone number or JID<input name=jid placeholder="+15551234567" required></label><label>Note<input name=note></label><button>Add</button></form>
<table><tr><th>Number / JID</th><th>Note</th><th>Added</th><th></th></tr>"#,
        cfg = if app.cfg.policy.allowlist.is_empty() { "none".to_string() } else { esc(&app.cfg.policy.allowlist.join(", ")) },
    );
    for r in rows {
        let _ = write!(
            body,
            r#"<tr><td><code>{jid}</code></td><td>{note}</td><td>{at}</td><td><form method=post action="/admin/allowlist/remove"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=jid value="{jid}"><button class=secondary>Remove</button></form></td></tr>"#,
            jid = esc(&r.jid),
            note = esc(r.note.as_deref().unwrap_or("")),
            at = fmt_ts(r.added_at),
        );
    }
    body.push_str("</table></div>");
    page("Allowlist", &body, None)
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

async fn audit(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::recent_audit(c, 300)).await.unwrap_or_default();
    let server_rows = app.server_db.call(|c| db::recent_audit(c, 100)).await.unwrap_or_default();
    let mut body = nav(&esc(&sess.csrf));
    body.push_str(&account_bar(&app, &acct, "/admin/audit"));
    body.push_str("<div class=card><h1>Audit log</h1><p class=muted>Latest 300 entries of this account. Every outgoing message attempt is recorded here.</p><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Status</th><th>Detail</th></tr>");
    audit_rows(&mut body, rows);
    body.push_str("</table></div>");
    body.push_str("<div class=card><h2>Server events</h2><p class=muted>Connections, sign-ins and account changes (latest 100).</p><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Status</th><th>Detail</th></tr>");
    audit_rows(&mut body, server_rows);
    body.push_str("</table></div>");
    page("Audit log", &body, None)
}

fn audit_rows(body: &mut String, rows: Vec<db::AuditRow>) {
    for r in rows {
        let _ = write!(
            body,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            fmt_ts(r.ts),
            esc(&r.actor),
            esc(&r.action),
            esc(r.target.as_deref().unwrap_or("")),
            esc(&r.status),
            esc(r.detail.as_deref().unwrap_or("")),
        );
    }
}

/// Read-only list of the summaries Claude stored with `save_summary`.
async fn summaries(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::insights::recent_summaries(c, 200)).await.unwrap_or_default();
    let mut body = nav(&esc(&sess.csrf));
    body.push_str(&account_bar(&app, &acct, "/admin/summaries"));
    let _ = write!(
        body,
        "<div class=card><h1>Summaries</h1><p class=muted>Summaries Claude wrote from WhatsApp content and stored with \
         <code>save_summary</code> (latest 200, read-only). Claude finds them again with <code>get_summaries</code>.</p>"
    );
    if rows.is_empty() {
        body.push_str("<p>No summaries stored yet.</p>");
    } else {
        body.push_str("<table><tr><th>Saved</th><th>Chat</th><th>Period</th><th>Tags</th><th>Summary</th><th>By</th></tr>");
        for r in rows {
            let period = match (r.period_from, r.period_to) {
                (None, None) => String::new(),
                (f, t) => format!(
                    "{} – {}",
                    f.map(fmt_ts).unwrap_or_default(),
                    t.map(fmt_ts).unwrap_or_default()
                ),
            };
            let _ = write!(
                body,
                "<tr><td>#{} {}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><details><summary>{}</summary>\
                 <pre style=\"white-space:pre-wrap\">{}</pre></details></td><td><code>{}</code></td></tr>",
                r.id,
                fmt_ts(r.created_at),
                esc(r.chat_jid.as_deref().unwrap_or("(several chats)")),
                esc(&period),
                esc(&r.tags),
                esc(&r.title),
                esc(&r.body),
                esc(&r.created_by),
            );
        }
        body.push_str("</table>");
    }
    body.push_str("</div>");
    page("Summaries", &body, None)
}

async fn clients(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = app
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
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str("<div class=card><h1>Connected apps</h1><p class=muted>Each connection may only use the WhatsApp accounts checked for it; changes apply to its next tool call.</p><table><tr><th>Client</th><th>Registered</th><th>Last token</th><th>Active tokens</th><th>WhatsApp accounts</th><th></th></tr>");
    for (id, name, created, used, active) in rows {
        let granted = grants.get(&id).cloned().unwrap_or_default();
        let mut boxes = String::new();
        for a in &all {
            let _ = write!(
                boxes,
                r#"<label style="font-weight:400;margin:2px 0"><input type=checkbox name="acct_{aid}" value=1 style="display:inline;width:auto"{checked}> {label}</label>"#,
                aid = esc(&a.id),
                checked = if granted.contains(&a.id) { " checked" } else { "" },
                label = esc(&a.display()),
            );
        }
        let _ = write!(
            body,
            r#"<tr><td>{name}<br><code>{id}</code></td><td>{created}</td><td>{used}</td><td>{active}</td>
<td><form method=post action="/admin/clients/{id}/accounts"><input type=hidden name=csrf value="{csrf}">{boxes}<button class=secondary>Save access</button></form></td>
<td><form method=post action="/admin/clients/{id}/revoke"><input type=hidden name=csrf value="{csrf}"><button class=danger>Revoke access</button></form></td></tr>"#,
            name = esc(name.as_deref().unwrap_or("(unnamed)")),
            id = esc(&id),
            created = fmt_ts(created),
            used = used.map(fmt_ts).unwrap_or_else(|| "never".into()),
        );
    }
    body.push_str("</table></div>");
    page("Connected apps", &body, None)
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

async fn accounts_page(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = app.account_rows().await;
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(
        "<div class=card><h1>WhatsApp accounts</h1><p class=muted>Each account is one linked WhatsApp number with its own \
         encrypted storage. Claude connections only see the accounts granted to them (chosen when connecting, \
         editable under Connected apps).</p><table><tr><th>Account</th><th>Number</th><th>State</th><th>Added</th><th></th></tr>",
    );
    for a in app.all_accounts() {
        let status = a.wa.status();
        let row = rows.iter().find(|r| r.id == a.id);
        let phone = status.phone.clone().or_else(|| row.and_then(|r| r.phone.clone()));
        let _ = write!(
            body,
            r#"<tr><td><b>{label}</b><br><code>{id}</code></td><td>{phone}</td><td><span class=pill>{state}</span></td><td>{added}</td>
<td><a href="/admin?account={id}">Open{pair}</a>
<form method=post action="/admin/accounts/{id}/rename" class=row><input type=hidden name=csrf value="{csrf}"><input name=label value="{label}" required style="width:auto;display:inline-block;margin:0"><button class=secondary>Rename</button></form>
<form method=post action="/admin/accounts/{id}/remove" class=row><input type=hidden name=csrf value="{csrf}"><label class=muted style="margin:0">Type the account name to remove it and delete all its data<input name=confirm autocomplete=off></label><button class=danger>Remove</button></form></td></tr>"#,
            label = esc(&a.label),
            id = esc(&a.id),
            phone = phone.map(|p| format!("+{}", esc(&p))).unwrap_or_else(|| "—".into()),
            state = esc(status.state.as_str()),
            added = row.map(|r| fmt_ts(r.created_at)).unwrap_or_default(),
            pair = if status.phone.is_none() { " · pair" } else { "" },
        );
    }
    body.push_str("</table></div>");
    let _ = write!(
        body,
        r#"<div class=card><h2>Add an account</h2><p class=muted>Creates an empty account and opens its page, where you link it by QR code or pairing code.</p>
<form method=post action="/admin/accounts"><input type=hidden name=csrf value="{csrf}"><label>Name (e.g. work, personal)<input name=label required maxlength=40></label><button>Add account</button></form></div>"#
    );
    page("Accounts", &body, None)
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
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin/unread"));
    let _ = write!(
        body,
        r#"<div class=card><h1>Unread chats</h1><p>{chats} chat(s), {msgs} unread message(s). Reading a chat on the phone should clear it here within seconds.</p>
<table><tr><th>Chat</th><th>Name</th><th>Unread</th><th>Oldest unread</th><th>Newest unread</th><th>Read on phone up to</th><th></th></tr>"#,
        chats = o.unread_chats,
        msgs = o.unread_messages,
    );
    for c in &o.chats {
        let _ = write!(
            body,
            r#"<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><form method=post action="/admin/unread/clear"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=jid value="{}"><button class=secondary>Mark read here</button></form></td></tr>"#,
            esc(&ident::display_phone(&c.jid).unwrap_or_else(|| c.jid.clone())),
            esc(c.name.as_deref().unwrap_or("")),
            c.unread,
            opt_ts(c.oldest_unread_at),
            opt_ts(c.newest_unread_at),
            opt_ts(c.read_until),
            esc(&c.jid),
        );
    }
    body.push_str(r#"</table><p class=muted>"Mark read here" only changes this server's copy (for state left over from before read sync worked); no read receipt is sent to WhatsApp.</p></div>"#);
    let event = |v: &Option<serde_json::Value>| match v {
        Some(v) => format!("{} <code>{}</code>", opt_ts(v["at"].as_i64()), esc(&v.to_string())),
        None => "never".into(),
    };
    let _ = write!(
        body,
        r#"<div class=card><h2>Read sync</h2>
<p>Last read receipt from the phone: {receipt}</p>
<p>Last chat marked read/unread (app state): {app_state}</p>
<p>Last app-state sync failure: {failure}</p>
<p>Reads waiting for their message: {waiting} · reads known by message id: {applied} · counters <code>{counters}</code></p>
<form method=post action="/admin/unread/resync"><input type=hidden name=csrf value="{csrf}"><button class=secondary>Re-sync chat read/unread state from WhatsApp</button></form>
<p class=muted>Re-fetches the app-state collections as a snapshot and replays every "mark as read/unread" made on your devices. Live receipts need no action.</p></div>"#,
        receipt = event(&o.last_self_receipt),
        app_state = event(&o.last_app_state_read),
        failure = event(&o.last_app_state_failure),
        waiting = o.markers_waiting,
        applied = o.markers_applied,
        counters = esc(&o.counters.to_string()),
    );
    page("Unread", &body, None)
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

async fn scheduled(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let tz = app.cfg.schedule.tz().unwrap_or(chrono_tz::Asia::Jerusalem);
    let rows = acct.db.call(|c| crate::schedule::list(c, true, 300)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin/scheduled"));
    let _ = write!(
        body,
        r#"<div class=card><h1>Scheduled messages</h1><p class=muted>Times in {tz}. Messages are sent at their due time through the normal send rules; if the server is down then, they are still sent up to {grace}s late, otherwise marked missed.</p>
<table><tr><th>Due</th><th>To</th><th>Text</th><th>Status</th><th>Requested by</th><th></th></tr>"#,
        tz = esc(&tz.to_string()),
        grace = app.cfg.schedule.grace_secs,
    );
    if rows.is_empty() {
        body.push_str("<tr><td colspan=6>Nothing scheduled.</td></tr>");
    }
    for r in rows {
        let cancel = if r.status == "scheduled" {
            format!(
                r#"<form method=post action="/admin/scheduled/{id}/cancel"><input type=hidden name=csrf value="{csrf}"><button class=danger>Cancel</button></form>"#,
                id = esc(&r.id)
            )
        } else {
            String::new()
        };
        let _ = write!(
            body,
            "<tr><td>{due}<br><span class=muted>{rel}</span></td><td><code>{to}</code></td><td><pre style=\"white-space:pre-wrap\">{text}</pre></td><td><span class=pill>{status}</span><br><span class=muted>{result}</span></td><td><code>{actor}</code><br><span class=muted>{id}</span></td><td>{cancel}</td></tr>",
            due = esc(&crate::schedule::fmt_short(r.due_at, tz)),
            rel = esc(&crate::schedule::fmt_relative(r.due_at, now())),
            to = esc(&ident::display_phone(&r.target_jid).unwrap_or_else(|| r.target_jid.clone())),
            text = esc(&r.text().unwrap_or_default()),
            status = esc(&r.status),
            result = esc(r.result.as_deref().unwrap_or("")),
            actor = esc(&r.actor),
            id = esc(&r.id),
        );
    }
    body.push_str("</table></div>");
    page("Scheduled", &body, None)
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

async fn labels(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = selected_account(&app, &headers) else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct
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
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str(&account_bar(&app, &acct, "/admin/labels"));
    let _ = write!(
        body,
        r#"<div class=card><h1>Labels</h1><p class=muted>WhatsApp labels and chat lists are synced from your phone and can only be changed there. Custom tags live on this server only (never sent to WhatsApp); Claude can also set them with the <code>tag_chats</code> tool.</p>
<form method=post action="/admin/labels"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value=create>
<label>New custom tag<input name=name required maxlength=60></label><button>Create</button></form>"#
    );
    for (l, chats) in rows {
        let id = l.id;
        let _ = write!(
            body,
            "<div class=card><h2>{} <span class=pill>{}</span></h2><p class=muted>id {id} · {} chat(s)</p>",
            esc(&l.name),
            if l.source == "custom" { "custom tag" } else { "WhatsApp" },
            chats.len()
        );
        if !chats.is_empty() {
            body.push_str("<table>");
            for (jid, name) in &chats {
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td><code>{}</code></td><td>",
                    esc(name.as_deref().unwrap_or("")),
                    esc(&ident::display_phone(jid).unwrap_or_else(|| jid.clone()))
                );
                if l.source == "custom" {
                    let _ = write!(
                        body,
                        r#"<form method=post action="/admin/labels"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value=unassign><input type=hidden name=id value="{id}"><input type=hidden name=chat value="{}"><button class=secondary>Remove</button></form>"#,
                        esc(jid)
                    );
                }
                body.push_str("</td></tr>");
            }
            body.push_str("</table>");
        }
        if l.source == "custom" {
            let _ = write!(
                body,
                r#"<div class=row><form method=post action="/admin/labels"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value=assign><input type=hidden name=id value="{id}"><label>Add chat (phone number or JID)<input name=chat required></label><button>Add</button></form>
<form method=post action="/admin/labels"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value=rename><input type=hidden name=id value="{id}"><label>Rename<input name=name required maxlength=60 value="{name}"></label><button class=secondary>Rename</button></form>
<form method=post action="/admin/labels"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value=delete><input type=hidden name=id value="{id}"><button class=danger>Delete tag</button></form></div>"#,
                name = esc(&l.name)
            );
        }
        body.push_str("</div>");
    }
    body.push_str("</div>");
    page("Labels", &body, None)
}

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
