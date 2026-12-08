//! Outgoing message policy. Every send attempt goes through [`Policy::submit`]
//! and is audited:
//!
//! 1. access: excluded chats can never be messaged, and groups need the
//!    `read_write` level ([`crate::access`]);
//! 2. recipients must have appeared in stored history, be allowlisted, or the
//!    send is parked for explicit human approval in the admin dashboard;
//! 3. global and per-chat rate limits apply;
//! 4. the outcome (sent / pending / blocked / rate-limited / failed) is logged.
//!
//! Two-step sending ([`Policy::prepare`] / [`Policy::confirm`]) stages the
//! exact payload server-side behind a single-use token and then hands it to
//! [`Policy::submit`], so every rule is checked again at confirmation time.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::{self, Denied, Need};
use crate::config::Config;
use crate::db::{self, Db, PendingSend, StagedSend};
use crate::ident;
use crate::media::MediaStore;
use crate::ratelimit::Limiter;
use crate::wa::{OutgoingFile, QuoteRef, ReactTarget, SentInfo, Wa};
use crate::webhook::Webhook;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Payload {
    Text {
        text: String,
        reply_to: Option<String>,
    },
    File {
        mime: String,
        file_name: Option<String>,
        caption: Option<String>,
        as_document: bool,
        size: u64,
        reply_to: Option<String>,
    },
    /// Reaction to a message of the target chat; empty `emoji` removes mine.
    Reaction {
        message_id: String,
        emoji: String,
    },
}

impl Payload {
    pub fn kind(&self) -> &'static str {
        match self {
            Payload::Text { .. } => "text",
            Payload::File { .. } => "file",
            Payload::Reaction { .. } => "reaction",
        }
    }

    pub fn reply_to(&self) -> Option<&str> {
        match self {
            Payload::Text { reply_to, .. } | Payload::File { reply_to, .. } => reply_to.as_deref(),
            Payload::Reaction { .. } => None,
        }
    }

    fn summary(&self) -> serde_json::Value {
        match self {
            Payload::Text { text, reply_to } => json!({
                "type": "text",
                "chars": text.chars().count(),
                "sha256": crate::crypto::sha256_hex(text.as_bytes()),
                "preview": text.chars().take(80).collect::<String>(),
                "reply_to": reply_to,
            }),
            Payload::File { mime, file_name, caption, size, reply_to, .. } => json!({
                "type": "file",
                "mime": mime,
                "file_name": file_name,
                "size": size,
                "caption_preview": caption.as_deref().map(|c| c.chars().take(80).collect::<String>()),
                "reply_to": reply_to,
            }),
            Payload::Reaction { message_id, emoji } => json!({
                "type": "reaction",
                "message_id": message_id,
                "emoji": emoji,
                "removal": emoji.is_empty(),
            }),
        }
    }
}

pub enum Outcome {
    Sent(SentInfo),
    PendingApproval { id: String, expires_at: i64 },
}

/// A send staged by [`Policy::prepare`].
pub struct Prepared {
    pub token: String,
    pub expires_at: i64,
    /// Whether the recipient is known (otherwise confirming parks it for approval).
    pub known: bool,
}

/// Binds the staged payload: target, payload JSON and file content.
fn staged_digest(target: &str, payload_json: &str, file: Option<&[u8]>) -> String {
    let file_hash = file.map(crate::crypto::sha256_hex).unwrap_or_default();
    crate::crypto::sha256_hex(format!("{target}\n{payload_json}\n{file_hash}").as_bytes())
}

pub struct Policy {
    cfg: Arc<Config>,
    db: Db,
    wa: Wa,
    media: Arc<MediaStore>,
    webhook: Webhook,
    per_minute: Limiter,
    per_hour: Limiter,
    per_chat: Limiter,
}

impl Policy {
    pub fn new(cfg: Arc<Config>, db: Db, wa: Wa, media: Arc<MediaStore>, webhook: Webhook) -> Self {
        let l = &cfg.limits;
        Self {
            per_minute: Limiter::new(l.send_per_minute, Duration::from_secs(60)),
            per_hour: Limiter::new(l.send_per_hour, Duration::from_secs(3600)),
            per_chat: Limiter::new(l.send_per_chat_per_minute, Duration::from_secs(60)),
            cfg,
            db,
            wa,
            media,
            webhook,
        }
    }

    async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        message_id: Option<&str>,
        status: &str,
        detail: serde_json::Value,
    ) {
        let (actor, action, target, mid, status) = (
            actor.to_string(),
            action.to_string(),
            target.to_string(),
            message_id.map(str::to_string),
            status.to_string(),
        );
        if let Err(e) = self
            .db
            .call(move |c| db::audit(c, &actor, &action, Some(&target), mid.as_deref(), &status, &detail))
            .await
        {
            tracing::error!(error = %e, "AUDIT LOG WRITE FAILED");
        }
    }

    /// Whether the recipient may be messaged without approval.
    pub async fn is_known(&self, target: &str) -> Result<bool> {
        let alternates = self.wa.alternate_jids(target).await;
        let mut config_allow = Vec::new();
        for entry in &self.cfg.policy.allowlist {
            match ident::normalize_recipient(entry) {
                Ok(j) => config_allow.push(j),
                Err(e) => tracing::warn!(entry, error = %e, "ignoring invalid allowlist entry"),
            }
        }
        if alternates.iter().any(|a| config_allow.contains(a)) {
            return Ok(true);
        }
        self.db
            .call(move |c| Ok(db::allowlist_contains(c, &alternates)? || db::has_history_with(c, &alternates)?))
            .await
    }

    /// Whether `target` may be written to at all: not excluded (in any of its
    /// phone-number / LID identities) and, for groups, shared `read_write`.
    pub async fn check_target(&self, target: &str) -> Option<Denied> {
        for jid in self.wa.alternate_jids(target).await {
            if let Some(d) = access::check_db(&self.db, &jid, Need::Write).await {
                return Some(d);
            }
        }
        None
    }

    /// Submit an outgoing message on behalf of `actor` (OAuth client id or admin).
    /// The single choke point for everything that sends.
    pub async fn submit(&self, actor: &str, target: &str, payload: Payload, file: Option<Vec<u8>>) -> Result<Outcome> {
        let action = format!("send_{}", payload.kind());
        if let Some(denied) = self.check_target(target).await {
            self.audit(actor, &action, target, None, denied.audit_status(), payload.summary()).await;
            return Err(denied.into());
        }
        if !self.is_known(target).await? {
            let id = format!("ap_{}", crate::crypto::random_token(12));
            let file_path = match file {
                Some(data) => Some(self.media.stage(data).await?),
                None => None,
            };
            let now = db::now();
            let expires_at = now + self.cfg.policy.approval_ttl_secs as i64;
            let pending = PendingSend {
                id: id.clone(),
                created_at: now,
                expires_at,
                actor: actor.to_string(),
                target_jid: target.to_string(),
                kind: payload.kind().into(),
                payload: serde_json::to_string(&payload)?,
                file_path,
                status: "pending".into(),
                decided_at: None,
                result: None,
            };
            self.db.call(move |c| db::insert_pending(c, &pending)).await?;
            self.audit(actor, &action, target, None, "pending_approval", json!({ "approval_id": id, "payload": payload.summary() }))
                .await;
            self.webhook.notify(
                "approval_required",
                &format!(
                    "A message to {} needs your approval: {}/admin/approvals?account={}",
                    ident::display_phone(target).unwrap_or_else(|| target.to_string()),
                    self.cfg.admin_base_url(),
                    self.media.account()
                ),
                json!({ "approval_id": id, "target": target }),
            );
            return Ok(Outcome::PendingApproval { id, expires_at });
        }
        let data = file;
        self.deliver(actor, &action, target, &payload, data).await.map(Outcome::Sent)
    }

    fn check_limits(&self, target: &str) -> Result<(), Duration> {
        self.per_chat.check(target)?;
        self.per_minute.check("global")?;
        self.per_hour.check("global")?;
        Ok(())
    }

    async fn deliver(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        payload: &Payload,
        data: Option<Vec<u8>>,
    ) -> Result<SentInfo> {
        if let Err(wait) = self.check_limits(target) {
            self.audit(actor, action, target, None, "rate_limited", payload.summary()).await;
            bail!(
                "rate limit reached for outgoing messages; retry in about {}s",
                wait.as_secs().max(1)
            );
        }
        let quote = match payload.reply_to() {
            Some(id) => Some(self.quote_ref(target, id).await?),
            None => None,
        };
        let result = match payload {
            Payload::Text { text, .. } => self.wa.send_text(target, text, quote).await,
            Payload::File { mime, file_name, caption, as_document, .. } => {
                let data = data.context("file payload missing")?;
                let file = OutgoingFile {
                    data,
                    mime: mime.clone(),
                    file_name: file_name.clone(),
                    caption: caption.clone(),
                    as_document: *as_document,
                };
                self.wa.send_file(target, file, quote).await
            }
            Payload::Reaction { message_id, emoji } => match self.react_target(target, message_id).await {
                Ok(t) => self.wa.send_reaction(target, t, emoji).await,
                Err(e) => Err(e),
            },
        };
        match &result {
            Ok(sent) => {
                self.audit(actor, action, target, Some(&sent.message_id), "sent", payload.summary()).await;
            }
            Err(e) => {
                let mut detail = payload.summary();
                detail["error"] = json!(e.to_string());
                self.audit(actor, action, target, None, "failed", detail).await;
            }
        }
        result
    }

    async fn quote_ref(&self, target: &str, id: &str) -> Result<QuoteRef> {
        let chat = self.wa.storage_chat_jid(target).await;
        let id_owned = id.to_string();
        let row = self
            .db
            .call(move |c| {
                let Some(m) = db::get_message(c, Some(&chat), &id_owned)? else {
                    return Ok(None);
                };
                let raw = db::get_message_raw(c, m.rowid)?;
                Ok(Some((m, raw)))
            })
            .await?;
        let (m, raw) = row.ok_or_else(|| anyhow!("message {id} to reply to was not found in this chat"))?;
        Ok(QuoteRef {
            sender_jid: m.receipt_sender().map(str::to_string),
            id: m.id,
            raw,
        })
    }

    async fn react_target(&self, target: &str, id: &str) -> Result<ReactTarget> {
        let chat = self.wa.storage_chat_jid(target).await;
        let id_owned = id.to_string();
        let m = self
            .db
            .call(move |c| db::get_message(c, Some(&chat), &id_owned))
            .await?
            .ok_or_else(|| anyhow!("message {id} to react to was not found in this chat"))?;
        Ok(ReactTarget {
            chat_wire: m.receipt_chat().to_string(),
            sender_wire: m.receipt_sender().map(str::to_string),
            from_me: m.from_me,
            id: m.id,
        })
    }

    /// Approve a parked send (admin). Sends immediately.
    pub async fn approve(&self, id: &str, admin: &str) -> Result<SentInfo> {
        let id_owned = id.to_string();
        let decided = self
            .db
            .call(move |c| db::decide_pending(c, &id_owned, "approved"))
            .await?;
        if !decided {
            bail!("approval {id} is not pending (already decided or expired)");
        }
        let id_owned = id.to_string();
        let p = self
            .db
            .call(move |c| db::get_pending(c, &id_owned))
            .await?
            .context("approval vanished")?;
        let payload: Payload = serde_json::from_str(&p.payload)?;
        let data = match &p.file_path {
            Some(name) => Some(self.media.take_staged(name).await?),
            None => None,
        };
        // Access may have changed since the send was parked.
        if let Some(denied) = self.check_target(&p.target_jid).await {
            let id_owned = id.to_string();
            self.db
                .call(move |c| db::finish_pending(c, &id_owned, "failed", denied.audit_status()))
                .await?;
            self.audit(admin, "approve_send", &p.target_jid, None, denied.audit_status(), json!({ "approval_id": id }))
                .await;
            bail!("{}", denied.message());
        }
        self.audit(admin, "approve_send", &p.target_jid, None, "approved", json!({ "approval_id": id, "requested_by": p.actor }))
            .await;
        let actor = format!("{} (approved by {admin})", p.actor);
        let result = self
            .deliver(&actor, &format!("send_{}", payload.kind()), &p.target_jid, &payload, data)
            .await;
        let (status, text) = match &result {
            Ok(s) => ("sent", format!("message_id={}", s.message_id)),
            Err(e) => ("failed", e.to_string()),
        };
        let id_owned = id.to_string();
        self.db
            .call(move |c| db::finish_pending(c, &id_owned, status, &text))
            .await?;
        result
    }

    /// Two-step sending, step 1: check the policy, stage the exact payload
    /// (file encrypted in the staging area) and return a single-use token bound
    /// to `client_id` and `account_id`. Nothing is sent.
    pub async fn prepare(
        &self,
        client_id: &str,
        account_id: &str,
        target: &str,
        payload: Payload,
        file: Option<Vec<u8>>,
    ) -> Result<Prepared> {
        let actor = format!("oauth:{client_id}");
        if let Some(denied) = self.check_target(target).await {
            self.audit(&actor, "prepare_send", target, None, denied.audit_status(), payload.summary()).await;
            return Err(denied.into());
        }
        let known = self.is_known(target).await?;
        let payload_json = serde_json::to_string(&payload)?;
        let digest = staged_digest(target, &payload_json, file.as_deref());
        let file_path = match file {
            Some(data) => Some(self.media.stage(data).await?),
            None => None,
        };
        let token = format!("st_{}", crate::crypto::random_token(24));
        let now = db::now();
        let expires_at = now + self.cfg.policy.send_confirmation_ttl_secs as i64;
        let staged = StagedSend {
            token_hash: crate::crypto::token_hash(&token),
            created_at: now,
            expires_at,
            client_id: client_id.to_string(),
            account_id: account_id.to_string(),
            target_jid: target.to_string(),
            payload: payload_json,
            file_path,
            digest,
            status: "staged".into(),
        };
        self.db.call(move |c| db::insert_staged(c, &staged)).await?;
        let mut detail = payload.summary();
        detail["known_recipient"] = json!(known);
        detail["expires_at"] = json!(expires_at);
        self.audit(&actor, "prepare_send", target, None, "prepared", detail).await;
        Ok(Prepared { token, expires_at, known })
    }

    /// Two-step sending, step 2: consume the token (once, by the same client
    /// and account, before it expires) and submit exactly the staged payload.
    /// Returns the target and the outcome of [`Policy::submit`].
    pub async fn confirm(&self, client_id: &str, account_id: &str, token: &str) -> Result<(String, Outcome)> {
        let actor = format!("oauth:{client_id}");
        let hash = crate::crypto::token_hash(token.trim());
        let h = hash.clone();
        let Some(s) = self.db.call(move |c| db::get_staged(c, &h)).await? else {
            self.audit(&actor, "confirm_send", "", None, "unknown_token", json!({})).await;
            bail!("unknown confirmation token: call prepare_send again");
        };
        let target = s.target_jid.clone();
        if s.account_id != account_id {
            self.audit(&actor, "confirm_send", &target, None, "blocked_wrong_account", json!({ "account": account_id })).await;
            bail!("this token was prepared for a different WhatsApp account");
        }
        if s.client_id != client_id {
            self.audit(&actor, "confirm_send", &target, None, "blocked_wrong_client", json!({ "prepared_by": s.client_id }))
                .await;
            bail!("this token was prepared by a different connection and cannot be used here");
        }
        match s.status.as_str() {
            "staged" => {}
            "expired" => bail!("this token has expired: call prepare_send again"),
            "purged" => bail!("{}", Denied::NotShared.message()),
            _ => bail!("this token was already used (each token sends at most once)"),
        }
        if s.expires_at <= db::now() {
            let h = hash.clone();
            if let Ok(Some(f)) = self.db.call(move |c| db::expire_staged_one(c, &h)).await {
                self.media.remove_staged(&f);
            }
            self.audit(&actor, "confirm_send", &target, None, "expired", json!({ "expired_at": s.expires_at })).await;
            bail!("this token has expired: call prepare_send again");
        }
        let (h, cid) = (hash.clone(), client_id.to_string());
        if !self.db.call(move |c| db::claim_staged(c, &h, &cid)).await? {
            bail!("this token was already used (each token sends at most once)");
        }
        let data = match &s.file_path {
            Some(name) => Some(self.media.take_staged(name).await?),
            None => None,
        };
        if staged_digest(&target, &s.payload, data.as_deref()) != s.digest {
            self.audit(&actor, "confirm_send", &target, None, "integrity_failed", json!({})).await;
            bail!("the staged message failed its integrity check and was not sent; call prepare_send again");
        }
        let payload: Payload = serde_json::from_str(&s.payload)?;
        self.audit(&actor, "confirm_send", &target, None, "confirmed", payload.summary()).await;
        let outcome = self.submit(&actor, &target, payload, data).await?;
        Ok((target, outcome))
    }

    pub async fn reject(&self, id: &str, admin: &str) -> Result<()> {
        let id_owned = id.to_string();
        let p = self
            .db
            .call(move |c| db::get_pending(c, &id_owned))
            .await?
            .context("unknown approval id")?;
        let id_owned = id.to_string();
        if !self.db.call(move |c| db::decide_pending(c, &id_owned, "rejected")).await? {
            bail!("approval {id} is not pending");
        }
        if let Some(f) = &p.file_path {
            self.media.remove_staged(f);
        }
        let id_owned = id.to_string();
        self.db
            .call(move |c| db::finish_pending(c, &id_owned, "rejected", "rejected by admin"))
            .await?;
        self.audit(admin, "reject_send", &p.target_jid, None, "rejected", json!({ "approval_id": id, "requested_by": p.actor }))
            .await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SSRF-safe URL fetching for send_file
// ---------------------------------------------------------------------------

pub struct Fetched {
    pub data: Vec<u8>,
    pub content_type: Option<String>,
    pub file_name: Option<String>,
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x64 && s[1] == 0xff9b) // NAT64 (could reach private v4)
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || s[0..6] == [0, 0, 0, 0, 0, 0]) // v4-compatible / reserved
        }
    }
}

pub async fn fetch_url(raw_url: &str, max_bytes: u64, allow_private: bool) -> Result<Fetched> {
    let mut url = url::Url::parse(raw_url).context("invalid URL")?;
    for _ in 0..5 {
        if !matches!(url.scheme(), "http" | "https") {
            bail!("only http(s) URLs are supported");
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("URLs with credentials are not allowed");
        }
        let host = url.host_str().context("URL has no host")?.to_string();
        let port = url.port_or_known_default().context("URL has no port")?;
        let lookup_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((lookup_host.as_str(), port))
            .await
            .with_context(|| format!("cannot resolve {host}"))?
            .collect();
        if addrs.is_empty() {
            bail!("cannot resolve {host}");
        }
        if !allow_private && addrs.iter().any(|a| !is_public_ip(a.ip())) {
            bail!("refusing to fetch from a private or local network address");
        }
        // Pin the vetted addresses so DNS cannot change between check and connect.
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .resolve_to_addrs(&lookup_host, &addrs)
            .user_agent(concat!("whatsapp-mcp/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let mut resp = client.get(url.clone()).send().await.context("download failed")?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .context("redirect without location")?;
            url = url.join(loc).context("invalid redirect")?;
            continue;
        }
        if !resp.status().is_success() {
            bail!("download failed: HTTP {}", resp.status());
        }
        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            bail!("file is too large ({len} bytes, limit {max_bytes})");
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let file_name = url
            .path_segments()
            .and_then(|mut s| s.next_back().map(str::to_string))
            .filter(|s| !s.is_empty())
            .map(|s| percent_decode(&s));
        let mut data = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if data.len() as u64 + chunk.len() as u64 > max_bytes {
                bail!("file is too large (limit {max_bytes} bytes)");
            }
            data.extend_from_slice(&chunk);
        }
        return Ok(Fetched { data, content_type, file_name });
    }
    bail!("too many redirects")
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_classification() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
            "0.0.0.0", "255.255.255.255", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1",
            "::ffff:10.0.0.1", "64:ff9b::a00:1", "198.18.0.1", "240.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn refuses_local_urls() {
        for u in ["http://127.0.0.1:1/x", "http://localhost/x", "ftp://example.com/x", "http://user:pw@example.com/"] {
            assert!(fetch_url(u, 1000, false).await.is_err(), "{u}");
        }
    }

    #[test]
    fn decode_names() {
        assert_eq!(percent_decode("my%20file.pdf"), "my file.pdf");
        assert_eq!(percent_decode("a+b.txt"), "a+b.txt");
    }

    #[test]
    fn payload_roundtrip() {
        let p = Payload::Text { text: "hi".into(), reply_to: None };
        let s = serde_json::to_string(&p).unwrap();
        assert!(s.contains("\"type\":\"text\""));
        let back: Payload = serde_json::from_str(&s).unwrap();
        assert_eq!(back.kind(), "text");
        let r = Payload::Reaction { message_id: "M1".into(), emoji: "👍".into() };
        let back: Payload = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.kind(), "reaction");
        assert_eq!(back.summary()["emoji"], "👍");
    }
}
