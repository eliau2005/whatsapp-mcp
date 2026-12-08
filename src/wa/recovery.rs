//! Recovery of media whose CDN copy is gone.
//!
//! WhatsApp media links are signed and expire (`oe=` in the direct path), and
//! the CDN deletes files after a while. History-sync media is therefore often
//! unreachable (HTTP 403 for an expired link, 404/410 for a deleted file).
//! WhatsApp Web solves this by asking the phone to upload the file again
//! (a "media retry" receipt); the phone answers with a fresh direct path, or
//! "not found" if it no longer has the file. This module holds that state
//! machine, the rate limiter that keeps the phone from being flooded, and the
//! `diag media` report. Everything that talks to WhatsApp sits behind
//! [`MediaBackend`] so it can be tested offline.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::future::Future;

use whatsapp_rust::download::{ClientDownloadError, DownloadPolicyError};
use whatsapp_rust::prelude::*;
use whatsapp_rust::wacore::download::{Downloadable, MediaType};

use super::convert;
use crate::db::MessageRow;

/// Download metadata of a stored message.
#[derive(Clone)]
pub struct MediaInfo {
    pub direct_path: Option<String>,
    pub media_key: Option<[u8; 32]>,
    pub file_sha256: Option<Vec<u8>>,
    pub file_length: Option<u64>,
    pub media_type: MediaType,
}

impl std::fmt::Debug for MediaInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaInfo")
            .field("has_direct_path", &self.direct_path.is_some())
            .field("has_media_key", &self.media_key.is_some())
            .field("file_length", &self.file_length)
            .field("media_type", &self.media_type)
            .finish()
    }
}

impl MediaInfo {
    pub fn of(d: &dyn Downloadable) -> Self {
        Self {
            direct_path: d.direct_path().filter(|p| !p.is_empty()).map(str::to_string),
            media_key: d.media_key().and_then(|k| <[u8; 32]>::try_from(k).ok()),
            file_sha256: d.file_sha256().filter(|h| h.len() == 32).map(<[u8]>::to_vec),
            file_length: d.file_length(),
            media_type: d.app_info(),
        }
    }

    /// When the stored link stops working (`oe=` query parameter), if known.
    pub fn link_expiry(&self) -> Option<i64> {
        self.direct_path.as_deref().and_then(direct_path_expiry)
    }

    /// Whether the phone can be asked to re-upload (and the result verified).
    pub fn can_reupload(&self) -> bool {
        self.media_key.is_some() && self.file_sha256.is_some()
    }
}

/// `oe=` in a WhatsApp CDN direct path is the link's expiry (unix time, hex).
pub fn direct_path_expiry(direct_path: &str) -> Option<i64> {
    let query = direct_path.split_once('?')?.1;
    let oe = url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "oe")?.1;
    i64::from_str_radix(&oe, 16).ok()
}

/// The direct path of a message's media, if any.
pub fn direct_path(message: &wa::Message) -> Option<String> {
    convert::downloadable(message).and_then(|d| d.direct_path().map(str::to_string))
}

/// Wire address of a message for the phone re-upload request. Must be the
/// address the message actually used (a LID chat stays a LID), and group
/// messages need their author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReuploadTarget {
    pub chat: String,
    pub id: String,
    pub sender: Option<String>,
    pub from_me: bool,
}

impl ReuploadTarget {
    pub fn from_row(row: &MessageRow) -> Self {
        Self {
            chat: row.receipt_chat().to_string(),
            id: row.id.clone(),
            // Own messages: WhatsApp Web omits the participant; the library
            // resolves our identity itself.
            sender: if row.from_me { None } else { row.receipt_sender().map(str::to_string) },
            from_me: row.from_me,
        }
    }

    /// Parsed JIDs (chat, sender), validated the way `MessageRef` needs them.
    pub fn jids(&self) -> Result<(Jid, Option<Jid>), String> {
        let chat: Jid = self.chat.parse().map_err(|e| format!("invalid chat JID {}: {e:?}", self.chat))?;
        let sender = match &self.sender {
            Some(s) => Some(s.parse::<Jid>().map_err(|e| format!("invalid sender JID {s}: {e:?}"))?),
            None => None,
        };
        // Same validation the request performs, so a bad address fails before
        // anything is sent (and is not retried forever).
        MessageRef::new(&chat, MessageId::new(&self.id).map_err(|e| e.to_string())?, sender.as_ref(), self.from_me)
            .map_err(|e| e.to_string())?;
        Ok((chat, sender))
    }
}

/// Why a CDN download failed, as far as recovery is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Over the configured size limit.
    TooLarge(String),
    /// The CDN no longer serves this reference (expired link, deleted file).
    Gone(String),
    /// The stored reference cannot be turned into a request (missing fields).
    Unusable(String),
    /// Network trouble and the like: the same request may work later.
    Transient(String),
}

impl FetchError {
    pub fn message(&self) -> &str {
        match self {
            Self::TooLarge(m) | Self::Gone(m) | Self::Unusable(m) | Self::Transient(m) => m,
        }
    }
}

/// Classification by HTTP status for errors without a more specific variant.
pub fn classify_status(status: Option<u16>, text: String) -> FetchError {
    match status {
        Some(401 | 403 | 404 | 410) => FetchError::Gone(text),
        _ => FetchError::Transient(text),
    }
}

pub fn classify_download_error(e: &ClientDownloadError) -> FetchError {
    use whatsapp_rust::ErrorChainExt;
    let status = e.http_status();
    let text = match status {
        Some(s) => format!("CDN HTTP {s}: {e}"),
        None => e.to_string(),
    };
    match e {
        ClientDownloadError::ResourcePolicy(DownloadPolicyError::LimitExceeded { .. }) => FetchError::TooLarge(text),
        ClientDownloadError::ReferenceRejected(_) | ClientDownloadError::NoHostsAfterRefresh(_) => {
            FetchError::Gone(text)
        }
        ClientDownloadError::Preparation(_) => FetchError::Unusable(text),
        _ => classify_status(status, text),
    }
}

/// The phone's answer to a re-upload request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuploadReply {
    Ready { direct_path: String },
    NotFound,
    GeneralError,
    DecryptionError,
}

/// The re-upload request itself failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReuploadFailure {
    /// No answer from the phone (it is probably offline).
    PhoneOffline(String),
    Other(String),
}

/// Where to download from.
pub enum Source<'a> {
    /// The reference stored with the message.
    Original(&'a wa::Message),
    /// A fresh direct path the phone uploaded to.
    Reuploaded { direct_path: &'a str, info: &'a MediaInfo },
}

/// The WhatsApp side of recovery (a live client, or a mock in tests).
pub trait MediaBackend: Sync {
    fn download(&self, source: Source<'_>, max_bytes: u64) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
    /// Called right before the phone is asked (rate limiting and status
    /// bookkeeping). An error means "not now".
    fn before_reupload(&self) -> impl Future<Output = Result<(), String>> + Send;
    fn request_reupload(
        &self,
        target: &ReuploadTarget,
        media_key: &[u8; 32],
    ) -> impl Future<Output = Result<ReuploadReply, ReuploadFailure>> + Send;
}

/// What to do with a message after a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Try again later (transient trouble).
    Later,
    /// The phone did not answer: pause the whole queue for a while.
    PhoneOffline,
    /// The CDN copy is gone; only a phone re-upload can help (not attempted in this mode).
    NeedsReupload,
    /// Nothing more can be done.
    Never,
}

#[derive(Debug)]
pub enum Outcome {
    Downloaded { bytes: Vec<u8>, via_reupload: bool },
    TooLarge(String),
    /// The phone no longer has the file.
    Unavailable(String),
    Failed { error: String, retry: Retry },
}

/// Download one message's media: from the stored link if it may still work,
/// otherwise (or when the CDN says it is gone) by asking the phone to re-upload
/// it, if `allow_reupload`.
pub async fn recover<B: MediaBackend>(
    b: &B,
    message: &wa::Message,
    target: Option<&ReuploadTarget>,
    allow_reupload: bool,
    max_bytes: u64,
    now: i64,
) -> Outcome {
    let Some(d) = convert::downloadable(message) else {
        return Outcome::Failed { error: "the stored message has no downloadable media".into(), retry: Retry::Never };
    };
    let info = MediaInfo::of(d);
    let expired_at = info.link_expiry().filter(|oe| *oe <= now);
    let cdn_error = match (&info.direct_path, expired_at) {
        (Some(_), None) => match b.download(Source::Original(message), max_bytes).await {
            Ok(bytes) => return Outcome::Downloaded { bytes, via_reupload: false },
            Err(FetchError::TooLarge(e)) => return Outcome::TooLarge(e),
            Err(FetchError::Transient(e)) => return Outcome::Failed { error: e, retry: Retry::Later },
            Err(e @ (FetchError::Gone(_) | FetchError::Unusable(_))) => e.message().to_string(),
        },
        (Some(_), Some(oe)) => format!("the media link expired at {}", crate::mcp::fmt_ts(oe)),
        (None, _) => "the message has no media link".to_string(),
    };
    if !allow_reupload {
        return Outcome::Failed { error: cdn_error, retry: Retry::NeedsReupload };
    }
    let (Some(key), Some(target), true) = (info.media_key, target, info.can_reupload()) else {
        return Outcome::Failed {
            error: format!("{cdn_error}; the phone cannot be asked to re-upload it (no media key or address stored)"),
            retry: Retry::Never,
        };
    };
    if let Err(e) = b.before_reupload().await {
        return Outcome::Failed { error: format!("{cdn_error}; {e}"), retry: Retry::Later };
    }
    match b.request_reupload(target, &key).await {
        Ok(ReuploadReply::Ready { direct_path }) => {
            match b.download(Source::Reuploaded { direct_path: &direct_path, info: &info }, max_bytes).await {
                Ok(bytes) => Outcome::Downloaded { bytes, via_reupload: true },
                Err(FetchError::TooLarge(e)) => Outcome::TooLarge(e),
                Err(e) => Outcome::Failed {
                    error: format!("the phone re-uploaded the file but downloading it failed: {}", e.message()),
                    retry: Retry::Later,
                },
            }
        }
        Ok(ReuploadReply::NotFound) => {
            Outcome::Unavailable("the phone no longer has this file (it was deleted from the phone)".into())
        }
        Ok(ReuploadReply::DecryptionError) => Outcome::Failed {
            error: "the phone could not decrypt the re-upload request".into(),
            retry: Retry::Never,
        },
        Ok(ReuploadReply::GeneralError) => Outcome::Failed {
            error: "the phone reported an error while re-uploading the file".into(),
            retry: Retry::Later,
        },
        Err(ReuploadFailure::PhoneOffline(e)) => Outcome::Failed {
            error: format!("the phone did not answer the re-upload request (is it online?): {e}"),
            retry: Retry::PhoneOffline,
        },
        Err(ReuploadFailure::Other(e)) => {
            Outcome::Failed { error: format!("re-upload request failed: {e}"), retry: Retry::Later }
        }
    }
}

/// Whether a re-upload request may be sent now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Ready,
    /// Wait this many seconds (minimum spacing between requests).
    Wait(i64),
    /// The background daily cap is used up until this time.
    CapReached { until: i64 },
    /// The background queue is paused (phone offline) until this time.
    Paused { until: i64 },
}

/// Spacing and daily cap for re-upload requests to the phone. On-demand
/// requests (the user waiting in `download_media`) respect the spacing but
/// not the cap or pause; they still count towards the cap.
#[derive(Debug)]
pub struct Limiter {
    interval: i64,
    daily_cap: usize,
    recent: VecDeque<i64>,
    paused_until: i64,
}

const DAY: i64 = 86_400;

impl Limiter {
    /// `history`: times of requests already sent (e.g. from the database).
    pub fn new(interval_secs: u64, daily_cap: u32, mut history: Vec<i64>) -> Self {
        history.sort_unstable();
        Self {
            interval: interval_secs.max(1) as i64,
            daily_cap: daily_cap as usize,
            recent: history.into(),
            paused_until: 0,
        }
    }

    fn prune(&mut self, now: i64) {
        while self.recent.front().is_some_and(|t| *t <= now - DAY) {
            self.recent.pop_front();
        }
    }

    pub fn check(&mut self, now: i64, background: bool) -> Gate {
        self.prune(now);
        if background && self.paused_until > now {
            return Gate::Paused { until: self.paused_until };
        }
        if background && self.recent.len() >= self.daily_cap {
            let until = self.recent.front().map(|t| t + DAY).unwrap_or(now + DAY);
            return Gate::CapReached { until };
        }
        if let Some(last) = self.recent.back()
            && now < last + self.interval
        {
            return Gate::Wait(last + self.interval - now);
        }
        Gate::Ready
    }

    /// Like [`Self::check`], recording a request when the answer is `Ready`.
    pub fn try_acquire(&mut self, now: i64, background: bool) -> Gate {
        let gate = self.check(now, background);
        if gate == Gate::Ready {
            self.recent.push_back(now);
        }
        gate
    }

    pub fn pause_until(&mut self, until: i64) {
        self.paused_until = self.paused_until.max(until);
    }

    pub fn resume(&mut self) {
        self.paused_until = 0;
    }

    pub fn paused_until(&self, now: i64) -> Option<i64> {
        (self.paused_until > now).then_some(self.paused_until)
    }

    pub fn used_24h(&mut self, now: i64) -> usize {
        self.prune(now);
        self.recent.len()
    }
}

/// Delay before the queue retries a message after its `attempts`-th failure.
pub fn retry_delay(attempts: i64) -> i64 {
    (15 * 60 * attempts.max(1)).min(6 * 3600)
}

/// Who is downloading: eager download on arrival (never asks the phone),
/// the user waiting in `download_media`, or the background recovery queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Eager,
    OnDemand,
    Background,
}

/// Recovery-queue bookkeeping after a failed attempt: `None` = leave the
/// queue state alone, `Some(None)` = take it out of the queue,
/// `Some(Some(t))` = keep it queued and try again at `t`.
pub fn queue_decision(mode: Mode, retry: Retry, queue_attempts: i64, max_attempts: u32, now: i64) -> Option<Option<i64>> {
    match (mode, retry) {
        (_, Retry::Never) => Some(None),
        (Mode::Background, _) if queue_attempts >= i64::from(max_attempts) => Some(None),
        (Mode::Background, _) => Some(Some(now + retry_delay(queue_attempts))),
        // On demand: a queued message stays queued; the queue tries again later.
        (Mode::OnDemand | Mode::Eager, _) => None,
    }
}

// ---------------------------------------------------------------------------
// `whatsapp-mcp diag media`
// ---------------------------------------------------------------------------

/// HTTP status recorded in a stored download error, if any.
pub fn cdn_status(error: &str) -> Option<u16> {
    let after = |marker: &str| -> Option<u16> {
        let i = error.find(marker)? + marker.len();
        error[i..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
    };
    after("CDN HTTP ").or_else(|| after("http_status: Some(")).or_else(|| {
        // Older errors: any `Some(4xx)` in the diagnostic.
        [403u16, 404, 410, 401].into_iter().find(|s| error.contains(&format!("Some({s})")))
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiagMonth {
    pub downloaded: u64,
    pub failed: u64,
    pub unavailable: u64,
    pub other: u64,
    pub failed_403: u64,
    pub failed_410_404: u64,
    pub failed_link_expired: u64,
    pub failed_link_valid: u64,
    pub failed_no_link: u64,
}

#[derive(Debug, Default)]
pub struct DiagReport {
    pub months: BTreeMap<String, DiagMonth>,
    pub errors: BTreeMap<String, u64>,
}

/// Read-only media statistics per month of the message date.
pub fn diag_media(conn: &rusqlite::Connection, now: i64) -> anyhow::Result<DiagReport> {
    let mut report = DiagReport::default();
    let mut stmt = conn.prepare("SELECT ts, media_status, media_error, raw FROM messages WHERE media_status IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let ts: i64 = r.get(0)?;
        let status: String = r.get(1)?;
        let error: Option<String> = r.get(2)?;
        let raw: Option<Vec<u8>> = r.get(3)?;
        let month = chrono::DateTime::from_timestamp(ts, 0)
            .map(|d| d.format("%Y-%m").to_string())
            .unwrap_or_else(|| "????".into());
        let e = report.months.entry(month).or_default();
        match status.as_str() {
            "downloaded" => e.downloaded += 1,
            "unavailable" => e.unavailable += 1,
            "failed" => {
                e.failed += 1;
                let err = error.unwrap_or_default();
                match cdn_status(&err) {
                    Some(403) => e.failed_403 += 1,
                    Some(404 | 410) => e.failed_410_404 += 1,
                    _ => {}
                }
                let short: String = err.split(':').take(2).collect::<Vec<_>>().join(":").chars().take(70).collect();
                *report.errors.entry(short).or_default() += 1;
                let dp = raw
                    .and_then(|b| <wa::Message as ProtoMessage>::decode(&mut b.as_slice()).ok())
                    .and_then(|m| direct_path(&m));
                match dp.as_deref().and_then(direct_path_expiry) {
                    Some(oe) if oe < now => e.failed_link_expired += 1,
                    Some(_) => e.failed_link_valid += 1,
                    None => e.failed_no_link += 1,
                }
            }
            _ => e.other += 1,
        }
    }
    Ok(report)
}

pub fn render_diag(r: &DiagReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<8} {:>10} {:>7} {:>11} {:>6} | failed: {:>5} {:>7} | link expired {:>6} still valid {:>6} no link {:>6}",
        "month", "downloaded", "failed", "unavailable", "other", "403", "410/404", "", "", ""
    );
    for (m, e) in &r.months {
        let _ = writeln!(
            out,
            "{:<8} {:>10} {:>7} {:>11} {:>6} |         {:>5} {:>7} |              {:>6}             {:>6}         {:>6}",
            m,
            e.downloaded,
            e.failed,
            e.unavailable,
            e.other,
            e.failed_403,
            e.failed_410_404,
            e.failed_link_expired,
            e.failed_link_valid,
            e.failed_no_link
        );
    }
    out.push_str("\nfailure kinds:\n");
    for (e, n) in &r.errors {
        let _ = writeln!(out, "{n:>6}  {e}");
    }
    out.push_str(
        "\n403 with an expired link: the signed URL timed out. 404/410 with a valid link: the CDN deleted the file.\n\
         Both are recoverable while the phone still has the file: use `retry_media` or the dashboard.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn image(direct_path: Option<&str>, key: bool) -> wa::Message {
        let mut m = wa::Message::default();
        m.image_message = MessageField::some({
            let mut i = wa::message::ImageMessage::default();
            i.direct_path = direct_path.map(str::to_string);
            if key {
                i.media_key = Some(vec![7u8; 32]);
                i.file_sha256 = Some(vec![9u8; 32]);
                i.file_enc_sha256 = Some(vec![8u8; 32]);
            }
            i.file_length = Some(1234);
            i.mimetype = Some("image/jpeg".into());
            i
        });
        m
    }

    fn row(chat: &str, sender: Option<&str>, from_me: bool) -> MessageRow {
        MessageRow {
            rowid: 1,
            chat_jid: chat.into(),
            id: "3EB0ABC".into(),
            sender_jid: sender.map(str::to_string),
            sender_name: None,
            from_me,
            ts: 0,
            kind: "image".into(),
            text: None,
            quoted_id: None,
            media_mime: None,
            media_file_name: None,
            media_size: None,
            media_status: Some("failed".into()),
            media_path: None,
            media_error: None,
            is_read: true,
            edited: false,
            deleted: false,
            wire_chat_jid: None,
            wire_sender_jid: None,
            snippet: None,
            ..Default::default()
        }
    }

    #[derive(Default)]
    struct Mock {
        original: Option<Result<Vec<u8>, FetchError>>,
        gate: Option<String>,
        reply: Option<Result<ReuploadReply, ReuploadFailure>>,
        reuploaded: Option<Result<Vec<u8>, FetchError>>,
        calls: Mutex<Vec<String>>,
    }

    impl MediaBackend for Mock {
        async fn download(&self, source: Source<'_>, _max: u64) -> Result<Vec<u8>, FetchError> {
            match source {
                Source::Original(_) => {
                    self.calls.lock().unwrap().push("cdn".into());
                    self.original.clone().expect("unexpected CDN download")
                }
                Source::Reuploaded { direct_path, info } => {
                    assert_eq!(info.media_key, Some([7u8; 32]));
                    self.calls.lock().unwrap().push(format!("reuploaded:{direct_path}"));
                    self.reuploaded.clone().expect("unexpected re-uploaded download")
                }
            }
        }
        async fn before_reupload(&self) -> Result<(), String> {
            self.calls.lock().unwrap().push("gate".into());
            match &self.gate {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
        async fn request_reupload(&self, t: &ReuploadTarget, key: &[u8; 32]) -> Result<ReuploadReply, ReuploadFailure> {
            assert_eq!(key, &[7u8; 32]);
            self.calls.lock().unwrap().push(format!("reupload:{}", t.id));
            self.reply.clone().expect("unexpected re-upload request")
        }
    }

    fn calls(m: &Mock) -> Vec<String> {
        m.calls.lock().unwrap().clone()
    }

    const NOW: i64 = 1_800_000_000;
    fn path(oe: i64) -> String {
        format!("/v/t62.7118-24/f.enc?ccb=11-4&oh=01_x&oe={oe:X}&_nc_sid=5e03e0")
    }

    fn target() -> ReuploadTarget {
        ReuploadTarget::from_row(&row("15550001111@s.whatsapp.net", Some("15550001111@s.whatsapp.net"), false))
    }

    #[test]
    fn expiry_from_direct_path() {
        assert_eq!(direct_path_expiry("/v/t62/x.enc?ccb=11-4&oh=01_a&oe=65BCEDEA&_nc_sid=1"), Some(0x65BCEDEA));
        assert_eq!(direct_path_expiry("/v/t62/x.enc"), None);
        assert_eq!(direct_path_expiry("/v/t62/x.enc?oe=zz"), None);
        let m = image(Some(&path(NOW + 10)), true);
        assert_eq!(MediaInfo::of(convert::downloadable(&m).unwrap()).link_expiry(), Some(NOW + 10));
        assert_eq!(direct_path(&m), Some(path(NOW + 10)));
    }

    #[tokio::test]
    async fn valid_link_downloads_from_cdn_without_asking_the_phone() {
        let m = Mock { original: Some(Ok(b"jpeg".to_vec())), ..Default::default() };
        let out = recover(&m, &image(Some(&path(NOW + 100)), true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Downloaded { ref bytes, via_reupload: false } if bytes == b"jpeg"));
        assert_eq!(calls(&m), ["cdn"]);
    }

    #[tokio::test]
    async fn expired_link_goes_straight_to_the_phone() {
        let m = Mock {
            reply: Some(Ok(ReuploadReply::Ready { direct_path: "/fresh".into() })),
            reuploaded: Some(Ok(b"img".to_vec())),
            ..Default::default()
        };
        let out = recover(&m, &image(Some(&path(NOW - 1)), true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Downloaded { via_reupload: true, .. }), "{out:?}");
        assert_eq!(calls(&m), ["gate", "reupload:3EB0ABC", "reuploaded:/fresh"]);
    }

    #[tokio::test]
    async fn cdn_deleted_file_with_valid_link_is_reuploaded() {
        let m = Mock {
            original: Some(Err(FetchError::Gone("CDN HTTP 410".into()))),
            reply: Some(Ok(ReuploadReply::Ready { direct_path: "/fresh".into() })),
            reuploaded: Some(Ok(b"img".to_vec())),
            ..Default::default()
        };
        let out = recover(&m, &image(Some(&path(NOW + 100)), true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Downloaded { via_reupload: true, .. }), "{out:?}");
        assert_eq!(calls(&m), ["cdn", "gate", "reupload:3EB0ABC", "reuploaded:/fresh"]);
    }

    #[tokio::test]
    async fn missing_link_is_reuploaded_and_not_found_means_unavailable() {
        let m = Mock { reply: Some(Ok(ReuploadReply::NotFound)), ..Default::default() };
        let out = recover(&m, &image(None, true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Unavailable(_)), "{out:?}");
        assert_eq!(calls(&m), ["gate", "reupload:3EB0ABC"]);
    }

    #[tokio::test]
    async fn transient_errors_and_eager_mode_do_not_ask_the_phone() {
        let m = Mock { original: Some(Err(FetchError::Transient("timeout".into()))), ..Default::default() };
        let out = recover(&m, &image(Some(&path(NOW + 100)), true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::Later, .. }), "{out:?}");

        let m = Mock { original: Some(Err(FetchError::Gone("CDN HTTP 403".into()))), ..Default::default() };
        let out = recover(&m, &image(Some(&path(NOW + 100)), true), Some(&target()), false, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::NeedsReupload, .. }), "{out:?}");
        assert_eq!(calls(&m), ["cdn"]);

        let m = Mock { original: Some(Err(FetchError::TooLarge("big".into()))), ..Default::default() };
        let out = recover(&m, &image(Some(&path(NOW + 100)), true), Some(&target()), true, 10, NOW).await;
        assert!(matches!(out, Outcome::TooLarge(_)));
    }

    #[tokio::test]
    async fn no_key_no_address_or_gate_closed() {
        let m = Mock::default();
        let out = recover(&m, &image(Some(&path(NOW - 1)), false), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::Never, .. }), "{out:?}");
        let out = recover(&m, &image(Some(&path(NOW - 1)), true), None, true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::Never, .. }), "{out:?}");
        assert!(calls(&m).is_empty());

        let m = Mock { gate: Some("rate limited".into()), ..Default::default() };
        let out = recover(&m, &image(Some(&path(NOW - 1)), true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::Later, ref error } if error.contains("rate limited")));
        assert_eq!(calls(&m), ["gate"]);
    }

    #[tokio::test]
    async fn phone_failures_map_to_retry_policies() {
        for (reply, expect) in [
            (Err(ReuploadFailure::PhoneOffline("timeout".into())), Retry::PhoneOffline),
            (Err(ReuploadFailure::Other("rejected".into())), Retry::Later),
            (Ok(ReuploadReply::GeneralError), Retry::Later),
            (Ok(ReuploadReply::DecryptionError), Retry::Never),
        ] {
            let m = Mock { reply: Some(reply), ..Default::default() };
            let out = recover(&m, &image(None, true), Some(&target()), true, 10_000, NOW).await;
            assert!(matches!(out, Outcome::Failed { retry, .. } if retry == expect), "{out:?}");
        }
        let m = Mock {
            reply: Some(Ok(ReuploadReply::Ready { direct_path: "/fresh".into() })),
            reuploaded: Some(Err(FetchError::Gone("403".into()))),
            ..Default::default()
        };
        let out = recover(&m, &image(None, true), Some(&target()), true, 10_000, NOW).await;
        assert!(matches!(out, Outcome::Failed { retry: Retry::Later, .. }), "{out:?}");
    }

    #[test]
    fn request_uses_the_wire_address() {
        // Direct chat stored under the phone number but received via LID.
        let mut r = row("15550001111@s.whatsapp.net", Some("15550001111@s.whatsapp.net"), false);
        r.wire_chat_jid = Some("12345678901234@lid".into());
        r.wire_sender_jid = Some("12345678901234@lid".into());
        let t = ReuploadTarget::from_row(&r);
        assert_eq!(t.chat, "12345678901234@lid");
        let (chat, sender) = t.jids().unwrap();
        let mref = MessageRef::new(&chat, MessageId::new(&t.id).unwrap(), sender.as_ref(), t.from_me).unwrap();
        assert_eq!(mref.chat().to_string(), "12345678901234@lid");
        assert_eq!(mref.receipt_sender(), None, "no participant in direct chats");
        assert!(!mref.from_me());

        // Group message: the author (as addressed on the wire) is required.
        let mut g = row("120363000000000001@g.us", Some("15550002222@s.whatsapp.net"), false);
        g.wire_sender_jid = Some("98765@lid".into());
        let t = ReuploadTarget::from_row(&g);
        let (chat, sender) = t.jids().unwrap();
        let mref = MessageRef::new(&chat, MessageId::new(&t.id).unwrap(), sender.as_ref(), false).unwrap();
        assert_eq!(mref.receipt_sender().map(|j| j.to_string()).as_deref(), Some("98765@lid"));
        let orphan = ReuploadTarget::from_row(&row("120363000000000001@g.us", None, false));
        assert!(orphan.jids().unwrap_err().contains("sender"));

        // Own message in a group: no participant needed.
        let own = ReuploadTarget::from_row(&row("120363000000000001@g.us", Some("1999@s.whatsapp.net"), true));
        assert_eq!(own.sender, None);
        assert!(own.jids().is_ok());
    }

    #[test]
    fn queue_bookkeeping_after_failures() {
        // Background: retry later with growing delays, until max attempts.
        assert_eq!(queue_decision(Mode::Background, Retry::Later, 1, 3, NOW), Some(Some(NOW + retry_delay(1))));
        assert_eq!(queue_decision(Mode::Background, Retry::PhoneOffline, 2, 3, NOW), Some(Some(NOW + retry_delay(2))));
        assert_eq!(queue_decision(Mode::Background, Retry::Later, 3, 3, NOW), Some(None));
        // Hopeless cases leave the queue in every mode.
        for mode in [Mode::Background, Mode::OnDemand, Mode::Eager] {
            assert_eq!(queue_decision(mode, Retry::Never, 1, 3, NOW), Some(None));
        }
        // On-demand and eager failures do not touch the queue state.
        assert_eq!(queue_decision(Mode::OnDemand, Retry::Later, 1, 3, NOW), None);
        assert_eq!(queue_decision(Mode::Eager, Retry::NeedsReupload, 0, 3, NOW), None);
    }

    #[test]
    fn diag_report_per_month() {
        let dir = tempfile::tempdir().unwrap();
        let keys = crate::crypto::Keys::derive("diag test master secret, long enough to use");
        let db = crate::db::Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        let month = |y: i32, m: u32| {
            chrono::NaiveDate::from_ymd_opt(y, m, 10).unwrap().and_hms_opt(12, 0, 0).unwrap().and_utc().timestamp()
        };
        let add = |id: &str, ts: i64, status: &str, error: Option<&str>, raw: Option<Vec<u8>>| {
            let (id, status, error) = (id.to_string(), status.to_string(), error.map(str::to_string));
            db.with(move |c| {
                let rowid = crate::db::insert_message(
                    c,
                    &crate::db::NewMessage {
                        chat_jid: "1@s.whatsapp.net".into(),
                        id,
                        ts,
                        kind: "image".into(),
                        media_status: Some(status.clone()),
                        raw,
                        source: "history".into(),
                        ..Default::default()
                    },
                )?
                .unwrap();
                crate::db::set_media_result(c, rowid, &status, None, None, None, error.as_deref())
            })
            .unwrap();
        };
        let sep = month(2026, 9);
        let nov = month(2026, 11);
        let dec = month(2026, 12);
        add("A", sep, "failed", Some("CDN HTTP 403: the CDN rejected the media reference"), Some(image(Some(&path(NOW - 10)), true).encode_to_vec()));
        add("B", sep, "failed", Some("download failed: the CDN rejected the media reference: MediaFailure { http_status: Some(403) }"), Some(image(Some(&path(NOW - 10)), true).encode_to_vec()));
        add("C", nov, "failed", Some("download failed: every media host failed: MediaFailure { http_status: Some(410) }"), Some(image(Some(&path(NOW + 10)), true).encode_to_vec()));
        add("D", nov, "failed", Some("download failed: could not prepare the media reference: MediaFailure"), Some(image(None, true).encode_to_vec()));
        add("E", nov, "downloaded", None, None);
        add("F", dec, "unavailable", Some("gone"), None);
        add("G", dec, "pending", None, None);
        let report = db.with(|c| diag_media(c, NOW)).unwrap();
        let s = &report.months["2026-09"];
        assert_eq!((s.failed, s.failed_403, s.failed_link_expired), (2, 2, 2));
        let n = &report.months["2026-11"];
        assert_eq!((n.downloaded, n.failed, n.failed_410_404, n.failed_link_valid, n.failed_no_link), (1, 2, 1, 1, 1));
        let d = &report.months["2026-12"];
        assert_eq!((d.unavailable, d.other), (1, 1));
        assert_eq!(report.errors.values().sum::<u64>(), 4);
        let text = render_diag(&report);
        assert!(text.contains("2026-09") && text.contains("2026-12") && text.contains("retry_media"));
    }

    #[test]
    fn download_errors_are_classified() {
        assert!(matches!(classify_status(Some(403), "x".into()), FetchError::Gone(_)));
        assert!(matches!(classify_status(Some(410), "x".into()), FetchError::Gone(_)));
        assert!(matches!(classify_status(Some(500), "x".into()), FetchError::Transient(_)));
        assert!(matches!(classify_status(None, "x".into()), FetchError::Transient(_)));
        assert_eq!(cdn_status("CDN HTTP 410: the CDN rejected"), Some(410));
        assert_eq!(cdn_status("rejected: MediaFailure { iq_code: None, http_status: Some(403), io_kind: None }"), Some(403));
        assert_eq!(cdn_status("download failed: status Some(404)"), Some(404));
        assert_eq!(cdn_status("could not prepare the media reference"), None);
    }

    #[test]
    fn limiter_spacing_cap_and_pause() {
        let mut l = Limiter::new(5, 3, vec![]);
        assert_eq!(l.try_acquire(100, true), Gate::Ready);
        assert_eq!(l.try_acquire(102, true), Gate::Wait(3));
        assert_eq!(l.try_acquire(102, false), Gate::Wait(3), "on-demand respects the spacing too");
        assert_eq!(l.try_acquire(105, true), Gate::Ready);
        assert_eq!(l.try_acquire(110, false), Gate::Ready);
        // Cap reached for the background queue, not for on-demand requests.
        assert_eq!(l.try_acquire(120, true), Gate::CapReached { until: 100 + DAY });
        assert_eq!(l.try_acquire(120, false), Gate::Ready);
        assert_eq!(l.used_24h(120), 4);
        // A day later the oldest requests no longer count.
        assert_eq!(l.used_24h(100 + DAY + 6), 2);
        assert_eq!(l.check(100 + DAY + 6, true), Gate::Ready);
        // Pause applies to the background queue only.
        l.pause_until(100 + DAY + 600);
        assert_eq!(l.check(100 + DAY + 20, true), Gate::Paused { until: 100 + DAY + 600 });
        assert_eq!(l.check(100 + DAY + 20, false), Gate::Ready);
        l.resume();
        assert_eq!(l.check(100 + DAY + 20, true), Gate::Ready);
        // Seeded from history (after a restart).
        let mut l = Limiter::new(5, 2, vec![NOW - 10, NOW - 100_000, NOW - 20]);
        assert_eq!(l.check(NOW, true), Gate::CapReached { until: NOW - 20 + DAY });
        assert!(retry_delay(1) < retry_delay(2) && retry_delay(100) == 6 * 3600);
    }
}
