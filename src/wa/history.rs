//! Older chat history.
//!
//! A phone sends its history to a new linked device once, right after linking,
//! and decides itself how much. What the device asks for travels in the
//! registration ([`device_props`]), so changing it needs a new link.
//!
//! Afterwards older messages can only be requested chat by chat: "the N
//! messages before this one", answered with a history sync chunk marked
//! `ON_DEMAND`. The worker here does that for the chats queued by the
//! `fetch_history` tool, one request at a time, spaced and capped. Requests go
//! to the owner's own phone; nothing is sent to contacts. The queue itself is
//! in `db::history`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use whatsapp_rust::prelude::*;
use whatsapp_rust::wacore::store::{DevicePropsOverride, device::default_history_sync_config};
use whatsapp_rust::{ClientProfile, WebSubPlatform};

use super::{ConnState, Inner, Wa, recovery};
use crate::config::HistoryConfig;
use crate::db;
use crate::db::history::{Anchor, HistoryPull, PullPage, PullRequest, QueueOutcome, Remaining};

/// The registration fields that ask for the full history, or `None` to keep
/// the library's default (recent history only). With `windows_identity` they
/// are what WhatsApp for Windows sends, apart from the limits; without it only
/// the request is added to the identity the library has by default.
pub fn device_props(cfg: &HistoryConfig) -> Option<DevicePropsOverride> {
    if !cfg.full_sync {
        return None;
    }
    let mut sync = default_history_sync_config();
    sync.full_sync_days_limit = (cfg.full_sync_days > 0).then_some(cfg.full_sync_days);
    sync.full_sync_size_mb_limit = (cfg.full_sync_size_mb > 0).then_some(cfg.full_sync_size_mb);
    sync.storage_quota_mb = (cfg.storage_quota_mb > 0).then_some(cfg.storage_quota_mb);
    sync.on_demand_ready = Some(true);
    sync.complete_on_demand_ready = Some(true);
    let props = DevicePropsOverride::new().with_require_full_sync(true).with_history_sync_config(sync);
    Some(if cfg.windows_identity {
        props.with_os("Windows").with_platform_type(wa::device_props::PlatformType::UWP)
    } else {
        props
    })
}

/// Key-value entry: how the linked device introduced itself when it was linked.
pub(super) const IDENTITY_KEY: &str = "wa_identity";
const WINDOWS: &str = "windows";
const BROWSER: &str = "browser";

/// The identity a new link uses: WhatsApp for Windows, matching
/// [`device_props`], or a browser (the library's default).
pub(super) fn linking_identity(cfg: &HistoryConfig) -> &'static str {
    if cfg.full_sync && cfg.windows_identity { WINDOWS } else { BROWSER }
}

/// The client profile for this session. It is sent at every login, so a linked
/// device keeps the identity it was linked with (`linked_as`; devices linked
/// before this was recorded are browsers), whatever the settings say now.
pub(super) fn client_profile(cfg: &HistoryConfig, paired: bool, linked_as: Option<&str>) -> ClientProfile {
    let identity = if paired { linked_as.unwrap_or(BROWSER) } else { linking_identity(cfg) };
    match identity {
        WINDOWS => ClientProfile::web_with_sub_platform(WebSubPlatform::WIN_HYBRID),
        _ => ClientProfile::web(),
    }
}

/// Which kind of history chunk this is, as far as storing it is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkKind {
    /// The first chunk after linking: the current state of the chats.
    Bootstrap,
    /// Recent messages, or a type this server does not treat specially.
    Recent,
    /// Older messages (full sync), possibly many chunks per chat.
    Full,
    /// The answer to a request of this server.
    OnDemand,
}

impl ChunkKind {
    pub fn of(sync_type: i32) -> Self {
        use wa::message::HistorySyncType as T;
        if sync_type == T::INITIAL_BOOTSTRAP as i32 {
            Self::Bootstrap
        } else if sync_type == T::FULL as i32 {
            Self::Full
        } else if sync_type == T::ON_DEMAND as i32 {
            Self::OnDemand
        } else {
            Self::Recent
        }
    }
}

/// The page an on-demand chunk carries; `stored` is filled in after storing.
pub fn page_of(hs: &wa::HistorySync) -> PullPage {
    use wa::conversation::EndOfHistoryTransferType as End;
    let mut page = PullPage { received: 0, stored: 0, oldest: None, remaining: Remaining::Unknown };
    for conv in &hs.conversations {
        match conv.end_of_history_transfer_type {
            Some(End::COMPLETE_AND_NO_MORE_MESSAGE_REMAIN_ON_PRIMARY) => page.remaining = Remaining::Nothing,
            Some(End::COMPLETE_ON_DEMAND_SYNC_WITH_MORE_MSG_ON_PRIMARY_BUT_NO_ACCESS) => {
                page.remaining = Remaining::NoAccess
            }
            Some(_) => page.remaining = Remaining::More,
            None => {}
        }
        for m in &conv.messages {
            let Some(w) = m.message.as_option() else { continue };
            page.received += 1;
            let (Some(key), Some(ts)) = (w.key.as_option(), w.message_timestamp) else { continue };
            let Some(id) = key.id.clone().filter(|i| !i.is_empty()) else { continue };
            let ts = ts as i64;
            if ts > 0 && page.oldest.as_ref().is_none_or(|o| ts < o.ts) {
                page.oldest = Some(Anchor { id, from_me: key.from_me.unwrap_or(false), ts });
            }
        }
    }
    page
}

/// The request currently waiting for its answer.
pub(super) struct Waiter {
    session: String,
    reply: oneshot::Sender<PullPage>,
}

/// State of the queue, for the `fetch_history` tool.
#[derive(Debug, Clone)]
pub struct PullStatus {
    pub pulls: Vec<HistoryPull>,
    pub connected: bool,
    pub enabled: bool,
    pub used_24h: usize,
    pub daily_cap: u32,
    pub paused_until: Option<i64>,
}

impl Wa {
    /// Queue a chat (stored JID) and wake the worker.
    pub async fn queue_history(&self, chat: &str, until: Option<i64>) -> Result<QueueOutcome> {
        if self.inner.cfg.history.pull_daily_cap == 0 {
            bail!("fetching older history is turned off (history.pull_daily_cap = 0)");
        }
        let chat = chat.to_string();
        let outcome = self.inner.db.call(move |c| db::history::queue_history_pull(c, &chat, until)).await?;
        if matches!(outcome, QueueOutcome::Queued { .. }) {
            self.inner.history_wake.notify_one();
        }
        Ok(outcome)
    }

    /// Progress of one chat, or of all chats Claude may read.
    pub async fn history_status(&self, chat: Option<String>) -> Result<PullStatus> {
        let pulls = self
            .inner
            .db
            .call(move |c| match chat {
                Some(chat) => Ok(db::history::get_history_pull(c, &chat)?.into_iter().collect()),
                None => db::history::list_history_pulls(c, 30),
            })
            .await?;
        let now = db::now();
        let mut l = self.inner.history_limiter.lock().unwrap_or_else(|e| e.into_inner());
        Ok(PullStatus {
            pulls,
            connected: self.inner.status.borrow().state == ConnState::Connected,
            enabled: self.inner.cfg.history.pull_daily_cap > 0,
            used_24h: l.used_24h(now),
            daily_cap: self.inner.cfg.history.pull_daily_cap,
            paused_until: l.paused_until(now),
        })
    }
}

impl Inner {
    /// Hand a stored on-demand chunk to the request waiting for it. An answer
    /// nobody waits for (it came too late) is stored all the same.
    pub(super) fn history_answered(&self, session: Option<&str>, page: PullPage) {
        let mut slot = self.history_waiter.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|w| Some(w.session.as_str()) == session)
            && let Some(w) = slot.take()
        {
            let _ = w.reply.send(page);
        }
    }

    pub(super) fn expect_history(&self, session: String) -> oneshot::Receiver<PullPage> {
        let (reply, rx) = oneshot::channel();
        *self.history_waiter.lock().unwrap_or_else(|e| e.into_inner()) = Some(Waiter { session, reply });
        rx
    }

    pub(super) async fn history_worker(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            let wait = tokio::select! {
                w = self.history_step() => w,
                _ = shutdown.cancelled() => return,
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.history_wake.notified() => {}
                _ = shutdown.cancelled() => return,
            }
        }
    }

    /// Send one request if allowed; returns how long to wait before the next step.
    async fn history_step(&self) -> Duration {
        let cfg = &self.cfg.history;
        if cfg.pull_daily_cap == 0 {
            return Duration::from_secs(3600);
        }
        if self.status.borrow().state != ConnState::Connected {
            return Duration::from_secs(15);
        }
        let now = db::now();
        let gate = {
            let mut l = self.history_limiter.lock().unwrap_or_else(|e| e.into_inner());
            l.check(now, true)
        };
        match gate {
            recovery::Gate::Ready => {}
            recovery::Gate::Wait(s) => return Duration::from_secs(s.max(1) as u64),
            recovery::Gate::CapReached { until } | recovery::Gate::Paused { until } => {
                return Duration::from_secs((until - now).clamp(1, 600) as u64);
            }
        }
        let req = match self.db.call(move |c| db::history::next_history_pull(c, now)).await {
            Ok(Some(r)) => r,
            Ok(None) => return Duration::from_secs(60),
            Err(e) => {
                tracing::error!(error = %e, "older-history queue");
                return Duration::from_secs(60);
            }
        };
        self.history_limiter.lock().unwrap_or_else(|e| e.into_inner()).try_acquire(now, true);
        let chat = req.chat_jid.clone();
        if let Err(e) = self.db.call(move |c| db::history::note_history_request(c, &chat, now)).await {
            tracing::error!(error = %e, "older-history queue");
            return Duration::from_secs(60);
        }
        let recorded = match self.request_history(&req).await {
            Ok(page) => {
                tracing::info!(received = page.received, new = page.stored, "older history page stored");
                self.db.call(move |c| db::history::record_history_page(c, &req, &page)).await
            }
            // The connection dropped meanwhile: not the phone's fault, ask again later.
            Err(_) if self.status.borrow().state != ConnState::Connected => return Duration::from_secs(15),
            Err(e) => {
                tracing::info!(error = %e, "older history request failed");
                let (error, max) = (e.to_string(), cfg.pull_max_attempts);
                self.db
                    .call(move |c| db::history::record_history_failure(c, &req.chat_jid, &error, max))
                    .await
            }
        };
        if let Err(e) = recorded {
            tracing::error!(error = %e, "older-history queue");
            return Duration::from_secs(60);
        }
        Duration::from_millis(500)
    }

    /// Ask the phone for the messages before `req.anchor` and wait until they
    /// are stored.
    async fn request_history(&self, req: &PullRequest) -> Result<PullPage> {
        let client = self.connected_client()?;
        let chat: Jid = req.address.parse().map_err(|e| anyhow!("invalid chat JID {}: {e:?}", req.address))?;
        let session = client.generate_message_id();
        // Registered first: the answer may overtake the end of the send.
        let answer = self.expect_history(session.as_str().to_string());
        let cfg = &self.cfg.history;
        client
            .fetch_message_history_with_id(
                &chat,
                &req.anchor.id,
                req.anchor.from_me,
                req.anchor.ts * 1000,
                cfg.pull_page_size as i32,
                &session,
            )
            .await
            .map_err(|e| anyhow!("the request could not be sent: {e}"))?;
        tokio::time::timeout(Duration::from_secs(cfg.pull_timeout_secs), answer)
            .await
            .context("the phone did not answer (it must be online)")?
            .context("the request was replaced by another one")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_sync_is_requested_as_configured() {
        let mut cfg = HistoryConfig::default();
        let p = device_props(&cfg).unwrap();
        assert_eq!(p.require_full_sync, Some(true));
        assert_eq!(p.platform_type, Some(wa::device_props::PlatformType::UWP));
        let sync = p.history_sync_config.unwrap();
        assert_eq!((sync.full_sync_days_limit, sync.full_sync_size_mb_limit, sync.storage_quota_mb), (Some(3650), Some(10_240), Some(10_240)));
        assert_eq!((sync.on_demand_ready, sync.complete_on_demand_ready), (Some(true), Some(true)));
        assert_eq!(sync.support_group_history, Some(true), "the library's other defaults are kept");

        cfg.full_sync_days = 0;
        cfg.full_sync_size_mb = 0;
        cfg.storage_quota_mb = 0;
        let sync = device_props(&cfg).unwrap().history_sync_config.unwrap();
        assert_eq!((sync.full_sync_days_limit, sync.full_sync_size_mb_limit, sync.storage_quota_mb), (None, None, None));
        cfg.windows_identity = false;
        let p = device_props(&cfg).unwrap();
        assert_eq!((p.require_full_sync, p.platform_type, p.os), (Some(true), None, None));
        cfg.full_sync = false;
        assert!(device_props(&cfg).is_none());
    }

    #[test]
    fn a_linked_device_keeps_its_identity() {
        let mut cfg = HistoryConfig::default();
        let sub = |cfg: &HistoryConfig, paired, linked_as| client_profile(cfg, paired, linked_as).web_sub_platform;
        assert_eq!(sub(&cfg, false, None), WebSubPlatform::WIN_HYBRID, "new links match the full-sync request");
        assert_eq!(sub(&cfg, true, None), WebSubPlatform::WEB_BROWSER, "linked before this was recorded");
        assert_eq!(sub(&cfg, true, Some(WINDOWS)), WebSubPlatform::WIN_HYBRID);
        cfg.windows_identity = false;
        assert_eq!(sub(&cfg, true, Some(WINDOWS)), WebSubPlatform::WIN_HYBRID, "a setting change waits for a new link");
        assert_eq!(sub(&cfg, false, Some(WINDOWS)), WebSubPlatform::WEB_BROWSER);
        cfg.windows_identity = true;
        cfg.full_sync = false;
        assert_eq!(linking_identity(&cfg), BROWSER);
    }

    #[test]
    fn chunk_kinds() {
        let kinds: Vec<_> = [0, 2, 3, 6, 4, 99].into_iter().map(ChunkKind::of).collect();
        use ChunkKind::*;
        assert_eq!(kinds, [Bootstrap, Full, Recent, OnDemand, Recent, Recent]);
    }
}
