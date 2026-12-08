//! Admin dashboard (`/admin`): login with password + TOTP, WhatsApp pairing,
//! group-chat access switch, approvals for sends to new numbers, allowlist,
//! audit log and connected OAuth clients.

use std::fmt::Write as _;

use axum::extract::{Extension, Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::params;
use serde::Deserialize;
use serde_json::json;

use crate::app::{App, SharedApp};
use crate::crypto::{self, token_hash};
use crate::db::{self, now};
use crate::ident;
use crate::mcp::fmt_ts;
use crate::policy;
use crate::wa::ConnState;
use crate::web::{ClientIp, esc, page};

const COOKIE: &str = "wamcp_admin";

pub fn routes() -> Router<SharedApp> {
    Router::new()
        .route("/admin", get(dashboard))
        .route("/admin/login", post(login))
        .route("/admin/logout", post(logout))
        .route("/admin/status.json", get(status_json))
        .route("/admin/pair/qr", post(pair_qr))
        .route("/admin/pair/code", post(pair_code))
        .route("/admin/reconnect", post(reconnect))
        .route("/admin/unlink", post(unlink))
        .route("/admin/groups", post(set_groups))
        .route("/admin/approvals", get(approvals))
        .route("/admin/approvals/{id}/{decision}", post(decide))
        .route("/admin/allowlist", get(allowlist).post(allowlist_add))
        .route("/admin/allowlist/remove", post(allowlist_remove))
        .route("/admin/audit", get(audit))
        .route("/admin/clients", get(clients))
        .route("/admin/clients/{id}/revoke", post(revoke_client))
        .route("/admin/unread", get(unread))
        .route("/admin/unread/resync", post(resync_app_state))
        .route("/admin/unread/clear", post(clear_unread))
        .route("/admin/scheduled", get(scheduled))
        .route("/admin/scheduled/{id}/cancel", post(cancel_scheduled))
}

struct Session {
    csrf: String,
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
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
    (StatusCode::SERVICE_UNAVAILABLE, "no WhatsApp account is configured").into_response()
}

fn nav(csrf: &str) -> String {
    format!(
        r#"<nav class=card><a href="/admin">Status</a><a href="/admin/approvals">Approvals</a><a href="/admin/allowlist">Allowlist</a><a href="/admin/unread">Unread</a><a href="/admin/scheduled">Scheduled</a><a href="/admin/audit">Audit log</a><a href="/admin/clients">Connected apps</a>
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
    let Some(acct) = app.default_account() else {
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
if(was&&was!==s.state&&(s.state==='connected'||was==='connected'))location.reload();}catch(e){}}
poll();setInterval(poll,2000);
"#;

async fn dashboard(State(app): State<SharedApp>, headers: HeaderMap) -> Response {
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return login_page(None);
    };
    let s = acct.wa.status();
    let cfg = app.cfg.clone();
    let (stats, groups_on, pending) = match acct
        .db
        .call(move |c| {
            Ok((
                db::stats(c)?,
                policy::groups_enabled_sync(c, &cfg)?,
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
    let _ = write!(
        body,
        r#"<div class=card><h1>WhatsApp <span class=pill id=state>{state}</span></h1>
<p>Linked number: <b>{phone}</b>{connected}</p><p class=err id=lasterr>{err}</p>"#,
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
            r#"<h2>Link your WhatsApp</h2>
<p class=muted>On your phone: WhatsApp → Settings → Linked devices → Link a device.</p>
<div class=row><form method=post action="/admin/pair/qr"><input type=hidden name=csrf value="{csrf}"><button>Show QR code</button></form></div>
<form method=post action="/admin/pair/code"><input type=hidden name=csrf value="{csrf}">
<label>…or get a pairing code for phone number (with country code)<input name=phone placeholder="+15551234567" required></label><button>Get pairing code</button></form>
<div id=qr></div><p class=code id=paircode></p>"#
        );
    }
    body.push_str("</div>");
    let _ = write!(
        body,
        r#"<div class=card><h2>Group chats</h2>
<p>Claude's access to group chats is <b class="{cls}">{state}</b>. When off, group chats are hidden from listing and search and cannot be read, messaged or marked read (they are still recorded).</p>
<form method=post action="/admin/groups"><input type=hidden name=csrf value="{csrf}"><input type=hidden name=enabled value="{next}"><button class="{btn}">{label}</button></form></div>"#,
        cls = if groups_on { "ok" } else { "err" },
        state = if groups_on { "ON" } else { "OFF" },
        next = if groups_on { "0" } else { "1" },
        btn = if groups_on { "danger" } else { "" },
        label = if groups_on { "Turn group access off" } else { "Turn group access on" },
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
    let nonce = crypto::random_token(16);
    page("Status", &body, Some((&nonce, STATUS_JS)))
}

async fn pair_qr(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
struct GroupsForm {
    csrf: String,
    enabled: String,
}

async fn set_groups(State(app): State<SharedApp>, headers: HeaderMap, Form(f): Form<GroupsForm>) -> Response {
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    if let Err(r) = authorized(&app, &headers, &f.csrf).await {
        return r;
    }
    let enabled = f.enabled == "1";
    match acct
        .db
        .call(move |c| policy::set_groups_enabled_sync(c, enabled, "admin"))
        .await
    {
        Ok(()) => Redirect::to("/admin").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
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
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::list_pending(c, false, 100)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::allowlist_list(c)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let rows = acct.db.call(|c| db::recent_audit(c, 300)).await.unwrap_or_default();
    let mut body = nav(&esc(&sess.csrf));
    body.push_str("<div class=card><h1>Audit log</h1><p class=muted>Latest 300 entries. Every outgoing message attempt is recorded here.</p><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Status</th><th>Detail</th></tr>");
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
    body.push_str("</table></div>");
    page("Audit log", &body, None)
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
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
    body.push_str("<div class=card><h1>Connected apps</h1><table><tr><th>Client</th><th>Registered</th><th>Last token</th><th>Active tokens</th><th></th></tr>");
    for (id, name, created, used, active) in rows {
        let _ = write!(
            body,
            r#"<tr><td>{name}<br><code>{id}</code></td><td>{created}</td><td>{used}</td><td>{active}</td><td><form method=post action="/admin/clients/{id}/revoke"><input type=hidden name=csrf value="{csrf}"><button class=danger>Revoke access</button></form></td></tr>"#,
            name = esc(name.as_deref().unwrap_or("(unnamed)")),
            id = esc(&id),
            created = fmt_ts(created),
            used = used.map(fmt_ts).unwrap_or_else(|| "never".into()),
        );
    }
    body.push_str("</table></div>");
    page("Connected apps", &body, None)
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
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
    let Some(acct) = app.default_account() else {
        return no_account();
    };
    let Some(sess) = session(&app, &headers).await else {
        return Redirect::to("/admin").into_response();
    };
    let tz = app.cfg.schedule.tz().unwrap_or(chrono_tz::Asia::Jerusalem);
    let rows = acct.db.call(|c| crate::schedule::list(c, true, 300)).await.unwrap_or_default();
    let csrf = esc(&sess.csrf);
    let mut body = nav(&csrf);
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
    let Some(acct) = app.default_account() else {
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
