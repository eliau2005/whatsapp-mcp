//! HTTP surface: OAuth endpoints, `/mcp`, admin dashboard, health check and
//! signed media downloads, with per-IP rate limiting and security headers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::app::SharedApp;
use crate::db;
use crate::mcp::WhatsAppMcp;
use crate::oauth;

/// Client IP as seen by the service (proxy headers honoured only when trusted).
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const CSS: &str = r#"
:root{color-scheme:light dark;
--ink:#16202A;--ink-2:#3B4754;--slate:#5A6878;--canvas:#EEF1F5;--surface:#FFFFFF;--line:#DCE2E9;--line-strong:#C5CED8;
--teal:#0E7C6B;--teal-soft:#E2F2EE;--amber:#A16207;--amber-soft:#FBF0D9;--red:#B42318;--red-soft:#FBE8E6;--on-signal:#FFFFFF}
@media(prefers-color-scheme:dark){:root{
--ink:#E6EBF0;--ink-2:#C3CCD5;--slate:#93A1AF;--canvas:#0E141A;--surface:#161F28;--line:#25303B;--line-strong:#34414E;
--teal:#4CC2AD;--teal-soft:#123029;--amber:#E5AE50;--amber-soft:#33270E;--red:#F28B80;--red-soft:#3A1C1A;--on-signal:#0E141A}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font:14.5px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans Hebrew","Noto Sans",sans-serif;background:var(--canvas);color:var(--ink)}
a{color:var(--teal);text-decoration-thickness:1px;text-underline-offset:2px}
:focus-visible{outline:2px solid var(--teal);outline-offset:2px}
h1,h2,h3{line-height:1.25;margin:0}
p{margin:0 0 10px}
code{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--canvas);border-radius:5px;padding:1px 5px;overflow-wrap:anywhere}
pre{white-space:pre-wrap;margin:0;font:inherit}
.num{text-align:end;font-variant-numeric:tabular-nums}
.muted,.sub{color:var(--slate)}.sub{display:block;font-size:12.5px;margin-top:2px}
.err{color:var(--red);font-weight:600}.ok{color:var(--teal);font-weight:600}
/* app shell */
.app{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh}
.side{background:var(--surface);border-right:1px solid var(--line);padding:18px 12px;position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;flex-direction:column;gap:14px}
.brand{display:flex;align-items:center;gap:10px;padding:2px 10px 6px;font-weight:700;font-size:15px;color:var(--ink);text-decoration:none}
.brand svg{flex:none}
.navgroup h2{font-size:12px;font-weight:600;color:var(--slate);padding:0 10px;margin:0 0 4px}
.navgroup a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 10px;border-radius:8px;color:var(--ink-2);text-decoration:none;font-weight:500}
.navgroup a:hover{background:var(--canvas);color:var(--ink)}
.navgroup a[aria-current=page]{background:var(--teal-soft);color:var(--teal);font-weight:650}
.count{min-width:20px;padding:0 6px;border-radius:999px;background:var(--amber);color:var(--on-signal);font-size:12px;font-weight:700;text-align:center}
.side form{margin-top:auto;padding:0 4px}
.side form button{width:100%}
.main{padding:28px 40px 72px;max-width:1160px;width:100%}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;margin-bottom:22px}
.top h1{font-size:27px;font-weight:700;letter-spacing:-.015em}
.lede{color:var(--slate);max-width:70ch;margin:6px 0 0}
.switch{display:flex;gap:3px;flex-wrap:wrap;background:var(--surface);border:1px solid var(--line);border-radius:999px;padding:3px;flex:none}
.switch a{padding:5px 13px;border-radius:999px;color:var(--ink-2);text-decoration:none;font-weight:600;font-size:13px}
.switch a[aria-current=true]{background:var(--ink);color:var(--surface)}
.side nav{display:flex;flex-direction:column;gap:14px}
a.button.small{padding:5px 11px;font-size:13px;border-radius:8px}
.msg{background:var(--canvas);border-radius:10px;padding:12px 14px}
.switch a:hover{color:var(--ink)}
/* panels */
.panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin:0 0 18px}
.panel>h2,.panel>header>h2{font-size:16px;font-weight:650}
.panel>h2{margin-bottom:8px}.panel>h2+.hint{margin-top:-4px}
.panel>header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:12px}
.hint{color:var(--slate);font-size:13.5px;max-width:72ch;margin:4px 0 14px}
.panel.flush{padding:0;overflow:hidden}.panel.flush>header{padding:16px 20px 0}
.scroll{overflow-x:auto}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px;align-items:start}
.grid2>.panel{margin:0}
/* tables */
table{width:100%;border-collapse:collapse;font-size:14px}
th{font-size:12.5px;font-weight:600;color:var(--slate);text-align:start;padding:10px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:11px 14px;border-bottom:1px solid var(--line);vertical-align:top;text-align:start}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover td{background:color-mix(in srgb,var(--canvas) 55%,transparent)}
.panel:not(.flush) table th:first-child,.panel:not(.flush) table td:first-child{padding-inline-start:0}
.panel:not(.flush) table th:last-child,.panel:not(.flush) table td:last-child{padding-inline-end:0}
td.act,th.act{text-align:end;white-space:nowrap}
.panel.flush th:first-child,.panel.flush td:first-child{padding-inline-start:20px}.panel.flush th:last-child,.panel.flush td:last-child{padding-inline-end:20px}
.empty{padding:34px 20px;text-align:center;color:var(--slate)}
.empty b{display:block;color:var(--ink);font-size:15px;margin-bottom:4px}
/* forms */
label{display:block;font-weight:600;font-size:13.5px;margin:0 0 12px}
input,select,textarea{display:block;width:100%;margin-top:6px;padding:9px 11px;border:1px solid var(--line-strong);border-radius:9px;background:var(--surface);color:var(--ink);font:inherit;font-weight:400}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--teal);box-shadow:0 0 0 3px var(--teal-soft)}
input[type=checkbox]{display:inline;width:auto;margin:0;accent-color:var(--teal)}
label.check{display:flex;gap:9px;align-items:flex-start;font-weight:500}
label.check input{margin-top:3px;flex:none}
.fields{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end;max-width:780px}
.fields>label{flex:1 1 220px;margin:0}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:14px}
form.inline{display:inline}
button{font:inherit;font-size:14px;font-weight:600;border-radius:9px;padding:8px 15px;border:1px solid transparent;background:var(--teal);color:var(--on-signal);cursor:pointer;white-space:nowrap}
button:hover{filter:brightness(1.07)}
button.secondary{background:var(--surface);color:var(--ink);border-color:var(--line-strong)}
button.secondary:hover{background:var(--canvas);filter:none}
button.danger{background:var(--red)}
button.small{padding:5px 11px;font-size:13px;border-radius:8px}
a.button{display:inline-block;font-weight:600;border-radius:9px;padding:8px 15px;background:var(--teal);color:var(--on-signal);text-decoration:none}
a.button.secondary{background:var(--surface);color:var(--ink);border:1px solid var(--line-strong)}
/* access levels: the one loud control */
.seg{display:inline-flex;gap:2px;padding:3px;border-radius:999px;background:var(--canvas);border:1px solid var(--line)}
.seg button{background:transparent;color:var(--slate);border:0;border-radius:999px;padding:5px 12px;font-size:13px}
.seg button:hover{color:var(--ink);filter:none}
.seg button[aria-pressed=true]{background:var(--surface);color:var(--ink);box-shadow:0 0 0 1px var(--line-strong)}
.seg button[aria-pressed=true][value=read]{background:var(--amber);color:var(--on-signal);box-shadow:none}
.seg button[aria-pressed=true][value=read_write]{background:var(--teal);color:var(--on-signal);box-shadow:none}
/* badges */
.badge{display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;font-size:12.5px;font-weight:600;background:var(--canvas);color:var(--ink-2);white-space:nowrap}
.badge.ok{background:var(--teal-soft);color:var(--teal)}.badge.warn{background:var(--amber-soft);color:var(--amber)}.badge.bad{background:var(--red-soft);color:var(--red)}
/* status */
.hero{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.dot{width:14px;height:14px;border-radius:50%;flex:none;background:var(--slate);box-shadow:0 0 0 6px var(--canvas)}
[data-state=connected] .dot{background:var(--teal);box-shadow:0 0 0 6px var(--teal-soft)}
[data-state=connecting] .dot,[data-state=reconnecting] .dot{background:var(--amber);box-shadow:0 0 0 6px var(--amber-soft);animation:pulse 1.6s ease-in-out infinite}
[data-state=needs_pairing] .dot,[data-state=logged_out] .dot,[data-state=disconnected] .dot{background:var(--red);box-shadow:0 0 0 6px var(--red-soft)}
@keyframes pulse{50%{box-shadow:0 0 0 10px var(--amber-soft)}}
.hero .state{font-size:22px;font-weight:700;letter-spacing:-.01em}
.hero .who{color:var(--slate)}
.notice{padding:12px 14px;border-radius:10px;background:var(--teal-soft);margin:0 0 16px}
.notice.bad{background:var(--red-soft)}.notice:empty{display:none}
ul.plain{list-style:none;margin:0;padding:0}
ul.plain li{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:11px 0;border-bottom:1px solid var(--line)}
ul.plain li:last-child{border-bottom:0}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:8px 22px;margin:0}
dl.kv dt{color:var(--slate)}dl.kv dd{margin:0;font-variant-numeric:tabular-nums}
details.zone{border:1px solid var(--line);border-radius:14px;background:var(--surface);padding:0 22px;margin:0 0 18px}
details.zone summary{cursor:pointer;padding:15px 0;font-weight:600;color:var(--ink-2)}
details.zone[open]{padding-bottom:18px}
details.zone.danger summary{color:var(--red)}
#qr svg{display:block;width:240px;height:240px;background:#fff;padding:10px;border-radius:14px;border:1px solid var(--line)}
#qr:empty{display:none}
.code{font:700 30px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.16em;margin:14px 0 0}
.tags{display:flex;gap:6px;flex-wrap:wrap}
/* narrow pages: sign-in, consent, errors */
main.narrow{max-width:460px;margin:9vh auto;padding:0 16px}
main.narrow .card{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:26px 26px 22px}
main.narrow h1{font-size:22px;margin:0 0 6px}
main.narrow .brand{padding:0 0 18px}
.card label{margin:12px 0}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:16px}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;background:var(--canvas);font-size:12.5px;font-weight:600}
@media(max-width:880px){
.app{grid-template-columns:minmax(0,1fr);grid-template-rows:auto 1fr}
.side{min-width:0}.scroll table{min-width:660px}
.side{position:static;height:auto;flex-direction:row;align-items:center;overflow-x:auto;gap:4px;max-height:none;border-right:0;border-bottom:1px solid var(--line);padding:8px 10px}
.side nav{flex-direction:row;gap:2px}.navgroup{display:flex}.navgroup h2{display:none}.navgroup a{white-space:nowrap}
.brand span{display:none}.side form{margin:0 0 0 auto}.side form button{width:auto}
.main{padding:20px 16px 56px}.top{flex-direction:column}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"#;

/// A small centred page (sign-in, connection consent, errors) with strict
/// security headers. `nonce` enables one inline script.
pub fn page(title: &str, body: &str, script: Option<(&str, &str)>) -> Response {
    document(title, &format!("<main class=narrow>{}{body}</main>", brand(false)), script)
}

/// The product mark: a speech bubble with a key-hole (WhatsApp, but gated).
/// A link to the dashboard inside it, plain on public pages (consent).
pub fn brand(link: bool) -> String {
    let svg = r#"<svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true"><rect width="26" height="26" rx="8" style="fill:var(--teal)"/><path d="M7 8.5A2.5 2.5 0 0 1 9.5 6h7A2.5 2.5 0 0 1 19 8.5v5a2.5 2.5 0 0 1-2.5 2.5H12l-3.6 3v-3.1A2.5 2.5 0 0 1 7 13.5z" style="fill:var(--on-signal)"/><circle cx="13" cy="10" r="1.5" style="fill:var(--teal)"/><path d="M12.4 11h1.2l.4 2.6h-2z" style="fill:var(--teal)"/></svg><span>WhatsApp MCP</span>"#;
    if link { format!("<a class=brand href=\"/admin\">{svg}</a>") } else { format!("<div class=brand>{svg}</div>") }
}

/// A full-width page whose `body` brings its own layout (the admin shell).
pub fn app_page(title: &str, body: &str, script: Option<(&str, &str)>) -> Response {
    document(title, body, script)
}

fn document(title: &str, body: &str, script: Option<(&str, &str)>) -> Response {
    let (script_tag, script_src) = match script {
        Some((nonce, js)) => (
            format!("<script nonce=\"{nonce}\">{js}</script>"),
            format!("'nonce-{nonce}'"),
        ),
        None => (String::new(), "'none'".to_string()),
    };
    let html = format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <meta name=robots content=noindex><title>{} · WhatsApp MCP</title><style>{CSS}</style></head><body>{body}{script_tag}</body></html>",
        esc(title)
    );
    let mut resp = Html(html).into_response();
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src {script_src}; connect-src 'self'; \
         form-action 'self' https://claude.ai https://*.claude.ai https://claude.com https://*.claude.com; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(&csp).expect("ascii"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    resp
}

pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> String {
    if trust_proxy {
        let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim);
        if let Some(ip) = get("cf-connecting-ip").or_else(|| get("x-real-ip")).filter(|s| !s.is_empty()) {
            return ip.to_string();
        }
        if let Some(xff) = get("x-forwarded-for")
            && let Some(last) = xff.rsplit(',').map(str::trim).find(|s| !s.is_empty())
        {
            return last.to_string();
        }
    }
    peer.map(|p| p.ip().to_string()).unwrap_or_else(|| "unknown".into())
}

async fn ip_and_rate_limit(State(app): State<SharedApp>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = client_ip(req.headers(), peer, app.cfg.server.trust_proxy_headers);
    if !matches!(req.uri().path(), "/health" | "/healthz")
        && let Err(wait) = app.http_limiter.check(&ip)
    {
        let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded\n").into_response();
        if let Ok(v) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

#[derive(Deserialize)]
struct HealthQuery {
    require_connected: Option<String>,
}

async fn health(State(app): State<SharedApp>, Query(q): Query<HealthQuery>) -> Response {
    let mut db_ok = app.server_db.ping().await.is_ok();
    let mut all_connected = true;
    let mut accounts = Vec::new();
    for a in app.all_accounts() {
        db_ok &= a.db.ping().await.is_ok();
        let wa = a.wa.status();
        all_connected &= wa.state == crate::wa::ConnState::Connected;
        // No labels or phone numbers here: /health is public.
        accounts.push(json!({
            "id": a.id,
            "state": wa.state,
            "last_connected_at": wa.last_connected_at,
            "last_disconnected_at": wa.last_disconnected_at,
            "reconnect_attempt": wa.reconnect_attempt,
        }));
    }
    let connected = all_connected && !accounts.is_empty();
    let strict = q.require_connected.is_some_and(|v| v != "0" && v != "false");
    let healthy = db_ok && (!strict || connected);
    let body = json!({
        "status": if !db_ok { "error" } else if connected { "ok" } else { "degraded" },
        "version": env!("CARGO_PKG_VERSION"),
        "build": env!("WAMCP_BUILD"),
        "uptime_secs": db::now() - app.started_at,
        "database": if db_ok { "ok" } else { "error" },
        // First account, for clients of the single-account format.
        "whatsapp": accounts.first().cloned().unwrap_or(serde_json::Value::Null),
        "accounts": accounts,
    });
    let status = if healthy { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let mut resp = (status, axum::Json(body)).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /healthz` on the admin listener (tailnet only): is every WhatsApp
/// link up? 200 when all accounts are connected, 503 otherwise, with the
/// state, since when, and the last error. For external monitors (Gatus).
/// No labels, phone numbers or message content: account ids only, and the
/// error text is always run through ID / phone redaction.
async fn healthz(State(app): State<SharedApp>) -> Response {
    let mut all_connected = true;
    let mut accounts = Vec::new();
    for a in app.all_accounts() {
        let wa = a.wa.status();
        let connected = wa.state == crate::wa::ConnState::Connected;
        all_connected &= connected;
        let since = if connected { wa.last_connected_at } else { wa.last_disconnected_at };
        let last_error = wa
            .last_error
            .as_deref()
            .map(|e| crate::redact::redact_with(e, crate::redact::Options { ids: true, phones: true }).into_owned());
        let mut entry = json!({
            "account": a.id,
            "whatsapp": wa.state.as_str(),
            "since": since,
        });
        if !connected {
            entry["last_error"] = json!(last_error);
            entry["disconnected_at"] = json!(wa.last_disconnected_at);
            entry["last_connected_at"] = json!(wa.last_connected_at);
            entry["reconnect_attempt"] = json!(wa.reconnect_attempt);
        }
        accounts.push(entry);
    }
    let connected = all_connected && !accounts.is_empty();
    // Top level: the first account that is down, else the first account
    // (single-account setups need read only this).
    let lead = accounts.iter().find(|a| a["whatsapp"] != "connected").or(accounts.first());
    let mut body = lead.cloned().unwrap_or_else(|| json!({ "whatsapp": "no_account", "since": null }));
    if let Some(o) = body.as_object_mut() {
        o.remove("account");
        o.insert("build".into(), json!(env!("WAMCP_BUILD")));
        o.insert("accounts".into(), json!(accounts));
    }
    let status = if connected { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let mut resp = (status, axum::Json(body)).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct MediaQuery {
    exp: i64,
    sig: String,
}

async fn media(
    State(app): State<SharedApp>,
    Path((account, rowid)): Path<(String, i64)>,
    Query(q): Query<MediaQuery>,
) -> Response {
    // The signature binds the account id: a link never serves another account's media.
    let Some(acct) = app.account_by_id(&account) else {
        return (StatusCode::FORBIDDEN, "link invalid or expired\n").into_response();
    };
    if !acct.media.verify_url(rowid, q.exp, &q.sig) {
        return (StatusCode::FORBIDDEN, "link invalid or expired\n").into_response();
    }
    let row = acct
        .db
        .call(move |c| {
            Ok(c.query_row(
                "SELECT media_path, media_mime, media_file_name, kind, chat_jid FROM messages WHERE rowid = ?1",
                rusqlite::params![rowid],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )?)
        })
        .await;
    let Ok((Some(path), mime, name, kind, chat)) = row else {
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    };
    // Access is checked when the link is used, not only when it was issued.
    if crate::access::check_db(&acct.db, &chat, crate::access::Need::Read).await.is_some() {
        return (StatusCode::FORBIDDEN, "this chat is not shared\n").into_response();
    }
    let data = match acct.media.get(&path).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "reading media");
            return (StatusCode::INTERNAL_SERVER_ERROR, "cannot read media\n").into_response();
        }
    };
    let mime = mime.unwrap_or_else(|| "application/octet-stream".into());
    let essence = mime.split(';').next().unwrap_or(&mime).trim().to_ascii_lowercase();
    // Never let attacker-supplied active content render on our origin.
    let safe = essence.starts_with("image/") && essence != "image/svg+xml"
        || essence.starts_with("video/")
        || essence.starts_with("audio/")
        || essence == "application/pdf";
    let content_type = if safe { essence.clone() } else { "application/octet-stream".into() };
    let file_name = name
        .map(|n| crate::untrusted::inline(&n, 120).replace(['/', '\\', ';'], "_"))
        .unwrap_or_else(|| format!("{kind}-{rowid}.{}", crate::media::extension_for(&essence)));
    let ascii_name: String = file_name.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '_' }).collect();
    let mut resp = data.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&content_type).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", ascii_name.replace('"', "'"))) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; sandbox"));
    resp
}

async fn root(State(app): State<SharedApp>) -> Response {
    let admin_link = if app.cfg.server.admin_listen.is_none() {
        "<p><a href=\"/admin\">Admin dashboard</a></p>"
    } else {
        ""
    };
    page(
        "WhatsApp MCP",
        &format!(
            "<div class=card><h1>WhatsApp MCP</h1><p>This server exposes a Model Context Protocol endpoint at <code>/mcp</code>. \
             Add this server's URL + <code>/mcp</code> as a custom connector in Claude.</p>{admin_link}</div>"
        ),
        None,
    )
}

fn with_common_layers(router: Router, app: SharedApp) -> Router {
    router
        .layer(middleware::from_fn_with_state(app, ip_and_rate_limit))
        .layer(middleware::from_fn(security_headers))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// The dashboard on its own listener (used when `server.admin_listen` is set).
pub fn admin_router(app: SharedApp) -> Router {
    let router = crate::admin::routes()
        .route("/", get(|| async { axum::response::Redirect::to("/admin") }))
        .route("/healthz", get(healthz))
        .with_state(app.clone());
    with_common_layers(router, app)
}

pub fn router(app: SharedApp, shutdown: CancellationToken) -> Router {
    let mut allowed_hosts = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if let Some(h) = app.cfg.public_host() {
        allowed_hosts.push(h.clone());
        if let Some((host, _)) = h.split_once(':') {
            allowed_hosts.push(host.to_string());
        }
    }
    let max_body = (app.cfg.limits.max_send_file_bytes as usize) * 4 / 3 + 1024 * 1024;
    let mcp_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts)
        .with_sse_keep_alive(Some(Duration::from_secs(15)))
        .with_max_request_body_bytes(max_body)
        .with_cancellation_token(shutdown.child_token());
    let mcp_app = app.clone();
    let mcp_service: StreamableHttpService<WhatsAppMcp, LocalSessionManager> = StreamableHttpService::new(
        move || Ok(WhatsAppMcp::new(mcp_app.clone())),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    let mcp_routes = Router::new()
        .route_service("/mcp", mcp_service)
        // route_layer: only /mcp itself requires a bearer token; unknown paths stay 404.
        .route_layer(DefaultBodyLimit::max(max_body))
        .route_layer(middleware::from_fn_with_state(app.clone(), oauth::require_bearer));

    let mut public = Router::new()
        .route("/", get(root))
        .route("/health", get(health))
        .route("/media/{account}/{rowid}", get(media))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(oauth::protected_resource_metadata))
        .route("/.well-known/oauth-authorization-server", get(oauth::authorization_server_metadata))
        .route("/.well-known/oauth-authorization-server/mcp", get(oauth::authorization_server_metadata))
        .route("/register", post(oauth::register))
        .route("/authorize", get(oauth::authorize_get).post(oauth::authorize_post))
        .route("/authorize/accounts", post(oauth::authorize_accounts_post))
        .route("/token", post(oauth::token))
        .route("/revoke", post(oauth::revoke));
    if app.cfg.server.admin_listen.is_none() {
        public = public.merge(crate::admin::routes());
    }
    let router = public.with_state(app.clone()).merge(mcp_routes);
    with_common_layers(router, app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(esc("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    }

    #[test]
    fn ip_extraction() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6, 1.2.3.4"));
        let peer = Some("10.0.0.2:5000".parse().unwrap());
        assert_eq!(client_ip(&h, peer, false), "10.0.0.2");
        assert_eq!(client_ip(&h, peer, true), "1.2.3.4");
        h.insert("cf-connecting-ip", HeaderValue::from_static("9.9.9.9"));
        assert_eq!(client_ip(&h, peer, true), "9.9.9.9");
    }
}
