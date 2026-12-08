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
:root{color-scheme:light dark;--fg:#1d2327;--muted:#646970;--bg:#f6f7f7;--card:#fff;--line:#dcdcde;--accent:#0a7c4a;--err:#b32d2e}
@media(prefers-color-scheme:dark){:root{--fg:#e8e8e8;--muted:#a0a5aa;--bg:#16191c;--card:#1f2327;--line:#33383d;--accent:#3ccf8e;--err:#ff7b7b}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:860px;margin:32px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px 22px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 12px}h2{font-size:17px;margin:0 0 10px}
label{display:block;margin:10px 0;font-weight:600}input,select{display:block;width:100%;margin-top:4px;padding:9px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
button{padding:8px 14px;border:0;border-radius:6px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
button.secondary{background:transparent;color:var(--fg);border:1px solid var(--line)}button.danger{background:var(--err)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}.inline{display:inline}
.err{color:var(--err);font-weight:600}.ok{color:var(--accent);font-weight:600}.muted{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
code{font-size:12px;word-break:break-all}nav a{margin-right:14px;color:var(--accent);font-weight:600;text-decoration:none}
.pill{display:inline-block;padding:2px 10px;border-radius:99px;border:1px solid var(--line);font-weight:600}
#qr svg{width:260px;height:260px;background:#fff;padding:8px;border-radius:8px}.code{font:600 28px/1 ui-monospace,monospace;letter-spacing:4px}
"#;

/// A standalone HTML page with strict security headers. `nonce` enables one inline script.
pub fn page(title: &str, body: &str, script: Option<(&str, &str)>) -> Response {
    let (script_tag, script_src) = match script {
        Some((nonce, js)) => (
            format!("<script nonce=\"{nonce}\">{js}</script>"),
            format!("'nonce-{nonce}'"),
        ),
        None => (String::new(), "'none'".to_string()),
    };
    let html = format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <meta name=robots content=noindex><title>{} · WhatsApp MCP</title><style>{CSS}</style></head><body><main>{body}</main>{script_tag}</body></html>",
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
    if req.uri().path() != "/health"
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
