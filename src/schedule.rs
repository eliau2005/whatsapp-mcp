//! Scheduled messages: stored per account, sent by a background scheduler at
//! their due time through [`Policy::submit`](crate::policy::Policy::submit),
//! so group access, known-recipient approval, rate limits and the audit log
//! apply *at send time* exactly as for an immediate send.
//!
//! Lifecycle (`status`): `scheduled` -> `sending` -> `sent` |
//! `pending_approval` | `failed`; or `cancelled`, or `missed` when it could
//! not go out within `schedule.grace_secs` of its due time (server down,
//! WhatsApp disconnected). A row left in `sending` by a crash becomes
//! `interrupted` and is never retried (it may already have been delivered).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::app::{Account, SharedApp};
use crate::config::Config;
use crate::db::{self, now};
use crate::policy::{Outcome, Payload};

// ---------------------------------------------------------------------------
// Time parsing
// ---------------------------------------------------------------------------

fn local_to_utc(tz: Tz, naive: NaiveDateTime) -> Result<i64, String> {
    use chrono::offset::LocalResult;
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(t) => Ok(t.timestamp()),
        // Clocks going back: the first of the two instants.
        LocalResult::Ambiguous(first, _) => Ok(first.timestamp()),
        LocalResult::None => Err(format!(
            "{} does not exist in {tz} (daylight-saving change); pick another time",
            naive.format("%Y-%m-%d %H:%M")
        )),
    }
}

fn parse_clock(s: &str) -> Option<NaiveTime> {
    let s = s.trim();
    for fmt in ["%H:%M", "%H:%M:%S", "%H.%M"] {
        if let Ok(t) = NaiveTime::parse_from_str(s, fmt) {
            return Some(t);
        }
    }
    None
}

/// `in 2h`, `in 1h 30m`, `in 45 minutes`, `+90m`, `in 2 days`.
fn parse_relative(s: &str) -> Option<Result<i64, String>> {
    let rest = s.strip_prefix("in ").or_else(|| s.strip_prefix('+'))?.trim();
    let rest = rest.replace(" and ", " ").replace(',', " ");
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut unit = String::new();
    let mut any = false;
    let mut flush = |num: &mut String, unit: &mut String| -> Result<(), String> {
        if num.is_empty() && unit.is_empty() {
            return Ok(());
        }
        let n: i64 = num.parse().map_err(|_| format!("cannot read '{num}{unit}' as a duration"))?;
        let secs = match unit.as_str() {
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 7 * 86_400,
            "" => return Err(format!("'{num}' needs a unit (m, h, d)")),
            u => return Err(format!("unknown time unit '{u}' (use m, h, d or w)")),
        };
        total = total.saturating_add(n.saturating_mul(secs));
        num.clear();
        unit.clear();
        Ok(())
    };
    let tokens: Vec<String> = rest
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    for (i, tok) in tokens.iter().enumerate() {
        // "an hour" / "a day"
        if (tok == "an" || tok == "a") && tokens.get(i + 1).is_some() {
            num = "1".into();
            continue;
        }
        for ch in tok.chars() {
            if ch.is_ascii_digit() {
                if !unit.is_empty()
                    && let Err(e) = flush(&mut num, &mut unit)
                {
                    return Some(Err(e));
                }
                num.push(ch);
            } else {
                unit.push(ch);
            }
        }
        if !unit.is_empty() {
            any = true;
            if let Err(e) = flush(&mut num, &mut unit) {
                return Some(Err(e));
            }
        }
    }
    if !num.is_empty() {
        return Some(Err(format!("'{num}' needs a unit (m, h, d)")));
    }
    if !any || total <= 0 {
        return Some(Err(format!("cannot read '{s}' as a relative time (e.g. \"in 2h\", \"in 30m\")")));
    }
    Some(Ok(total))
}

/// Parse when a message should be sent. Accepts:
/// - ISO 8601 / RFC 3339 with an offset (`2025-03-01T09:00:00+02:00`, `...Z`);
/// - a local date and time in `tz` (`2025-03-01 09:00`, `2025-03-01T09:00`);
/// - a local time of day (`09:00`: the next time it occurs), optionally
///   prefixed with `today` or `tomorrow`;
/// - a relative time (`in 2h`, `in 1h 30m`, `in 45 minutes`, `+90m`);
/// - unix seconds.
pub fn parse_when(input: &str, now: DateTime<Utc>, tz: Tz) -> Result<i64, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("`at` is empty".into());
    }
    if s.len() >= 9 && s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse::<i64>().map_err(|e| e.to_string());
    }
    if let Some(r) = parse_relative(&s) {
        return r.map(|secs| now.timestamp() + secs);
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(input.trim()) {
        return Ok(d.timestamp());
    }
    let mut upper = input.trim().replace(' ', "T");
    if let Some(stripped) = upper.strip_suffix(['Z', 'z']) {
        upper = format!("{stripped}+00:00");
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%:z", "%Y-%m-%dT%H:%M%:z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M%z"] {
        if let Ok(d) = DateTime::parse_from_str(&upper, fmt) {
            return Ok(d.timestamp());
        }
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%d/%m/%YT%H:%M", "%d.%m.%YT%H:%M"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&upper, fmt) {
            return local_to_utc(tz, naive);
        }
    }
    let local_now = now.with_timezone(&tz);
    let today = local_now.date_naive();
    let (day, rest, explicit_day) = if let Some(r) = s.strip_prefix("tomorrow") {
        (today.succ_opt().ok_or("date out of range")?, r, true)
    } else if let Some(r) = s.strip_prefix("today") {
        (today, r, true)
    } else {
        (today, s.as_str(), false)
    };
    let rest = rest.trim().trim_start_matches("at ").trim();
    if let Some(t) = parse_clock(rest) {
        let mut ts = local_to_utc(tz, day.and_time(t))?;
        if !explicit_day && ts <= now.timestamp() {
            let next: NaiveDate = day.succ_opt().ok_or("date out of range")?;
            ts = local_to_utc(tz, next.and_time(t))?;
        }
        return Ok(ts);
    }
    if NaiveDate::parse_from_str(&s, "%Y-%m-%d").is_ok() {
        return Err(format!("'{}' has no time of day; give one, e.g. \"{s} 09:00\"", input.trim()));
    }
    Err(format!(
        "cannot parse '{}' as a time. Use ISO 8601 (2025-03-01T09:00+02:00), a local \"YYYY-MM-DD HH:MM\" \
         ({tz}), \"tomorrow 08:30\", \"18:00\" or a relative time like \"in 2h\"",
        input.trim()
    ))
}

/// `2025-03-01 09:00 Asia/Jerusalem (07:00 UTC)`.
pub fn fmt_local(ts: i64, tz: Tz) -> String {
    match DateTime::from_timestamp(ts, 0) {
        Some(utc) => {
            let local = utc.with_timezone(&tz);
            let same_day = local.date_naive() == utc.date_naive();
            format!(
                "{} {tz} ({} UTC)",
                local.format("%Y-%m-%d %H:%M"),
                if same_day { utc.format("%H:%M").to_string() } else { utc.format("%Y-%m-%d %H:%M").to_string() }
            )
        }
        None => ts.to_string(),
    }
}

/// `in 3h 5m` / `2m ago`.
pub fn fmt_relative(ts: i64, now: i64) -> String {
    let d = ts - now;
    let a = d.unsigned_abs();
    let text = if a < 60 {
        format!("{a}s")
    } else if a < 3600 {
        format!("{}m", a / 60)
    } else if a < 86_400 {
        format!("{}h {}m", a / 3600, (a % 3600) / 60)
    } else {
        format!("{}d {}h", a / 86_400, (a % 86_400) / 3600)
    };
    if d >= 0 { format!("in {text}") } else { format!("{text} ago") }
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Scheduled {
    pub id: String,
    pub created_at: i64,
    pub actor: String,
    pub target_jid: String,
    pub payload: String,
    pub due_at: i64,
    pub timezone: String,
    pub status: String,
    pub attempts: i64,
    pub updated_at: i64,
    pub result: Option<String>,
    pub message_id: Option<String>,
}

impl Scheduled {
    pub fn text(&self) -> Option<String> {
        match serde_json::from_str::<Payload>(&self.payload).ok()? {
            Payload::Text { text, .. } => Some(text),
            _ => None,
        }
    }

    pub fn reply_to(&self) -> Option<String> {
        match serde_json::from_str::<Payload>(&self.payload).ok()? {
            Payload::Text { reply_to, .. } => reply_to,
            _ => None,
        }
    }
}

const COLS: &str = "id, created_at, actor, target_jid, payload, due_at, timezone, status, attempts, updated_at, result, message_id";

fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Scheduled> {
    Ok(Scheduled {
        id: r.get(0)?,
        created_at: r.get(1)?,
        actor: r.get(2)?,
        target_jid: r.get(3)?,
        payload: r.get(4)?,
        due_at: r.get(5)?,
        timezone: r.get(6)?,
        status: r.get(7)?,
        attempts: r.get(8)?,
        updated_at: r.get(9)?,
        result: r.get(10)?,
        message_id: r.get(11)?,
    })
}

pub fn insert(conn: &Connection, s: &Scheduled) -> Result<()> {
    conn.execute(
        &format!("INSERT INTO scheduled_messages ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"),
        params![
            s.id, s.created_at, s.actor, s.target_jid, s.payload, s.due_at, s.timezone, s.status, s.attempts,
            s.updated_at, s.result, s.message_id
        ],
    )?;
    Ok(())
}

pub fn get(conn: &Connection, id: &str) -> Result<Option<Scheduled>> {
    Ok(conn
        .query_row(&format!("SELECT {COLS} FROM scheduled_messages WHERE id = ?1"), params![id], from_row)
        .optional()?)
}

/// Upcoming messages first (soonest first), then finished ones (latest first).
pub fn list(conn: &Connection, include_finished: bool, limit: i64) -> Result<Vec<Scheduled>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLS} FROM scheduled_messages
         WHERE (?1 = 1 OR status IN ('scheduled', 'sending'))
         ORDER BY status NOT IN ('scheduled', 'sending'),
                  CASE WHEN status IN ('scheduled', 'sending') THEN due_at ELSE -updated_at END
         LIMIT ?2"
    ))?;
    let rows = stmt
        .query_map(params![include_finished, limit], from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn count_waiting(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT count(*) FROM scheduled_messages WHERE status = 'scheduled'", [], |r| r.get(0))?)
}

/// Cancel a scheduled message. Returns the row if it was still waiting.
pub fn cancel(conn: &Connection, id: &str, actor: &str) -> Result<Option<Scheduled>> {
    let changed = conn.execute(
        "UPDATE scheduled_messages SET status = 'cancelled', updated_at = ?2, result = ?3
         WHERE id = ?1 AND status = 'scheduled'",
        params![id, now(), format!("cancelled by {actor}")],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    let row = get(conn, id)?.context("scheduled message vanished")?;
    db::audit(conn, actor, "cancel_scheduled", Some(&row.target_jid), None, "cancelled", &json!({ "id": id, "due_at": row.due_at }))?;
    Ok(Some(row))
}

/// Atomically take a due message for sending (prevents double sends).
fn claim(conn: &Connection, id: &str) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE scheduled_messages SET status = 'sending', attempts = attempts + 1, updated_at = ?2
         WHERE id = ?1 AND status = 'scheduled'",
        params![id, now()],
    )? > 0)
}

fn finish(conn: &Connection, id: &str, status: &str, result: &str, message_id: Option<&str>) -> Result<()> {
    conn.execute(
        "UPDATE scheduled_messages SET status = ?2, result = ?3, message_id = COALESCE(?4, message_id), updated_at = ?5
         WHERE id = ?1",
        params![id, status, result, message_id, now()],
    )?;
    Ok(())
}

/// Messages left in `sending` by a crash or kill: never retried (they may have
/// gone out), reported as `interrupted`.
pub fn recover_interrupted(conn: &Connection) -> Result<usize> {
    let rows: Vec<Scheduled> = {
        let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM scheduled_messages WHERE status = 'sending'"))?;
        stmt.query_map([], from_row)?.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for r in &rows {
        finish(conn, &r.id, "interrupted", "the server stopped while sending; it may or may not have been delivered", None)?;
        db::audit(conn, "scheduler", "scheduled_send", Some(&r.target_jid), None, "interrupted", &json!({ "id": r.id }))?;
    }
    Ok(rows.len())
}

/// Waiting messages whose grace window has passed become `missed`.
fn expire_missed(conn: &Connection, now: i64, grace: i64) -> Result<Vec<Scheduled>> {
    let rows: Vec<Scheduled> = {
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM scheduled_messages WHERE status = 'scheduled' AND due_at < ?1"
        ))?;
        stmt.query_map(params![now - grace], from_row)?.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for r in &rows {
        let why = format!(
            "not sent: it could not go out within {} of its due time (server down or WhatsApp disconnected)",
            fmt_relative(grace, 0).trim_start_matches("in ")
        );
        finish(conn, &r.id, "missed", &why, None)?;
        db::audit(conn, "scheduler", "scheduled_send", Some(&r.target_jid), None, "missed", &json!({ "id": r.id, "due_at": r.due_at }))?;
    }
    Ok(rows)
}

fn due(conn: &Connection, now: i64, limit: i64) -> Result<Vec<Scheduled>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLS} FROM scheduled_messages WHERE status = 'scheduled' AND due_at <= ?1 ORDER BY due_at LIMIT ?2"
    ))?;
    let rows = stmt.query_map(params![now, limit], from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Scheduling and sending
// ---------------------------------------------------------------------------

/// What was scheduled, for the tool's preview.
pub struct Created {
    pub row: Scheduled,
    /// The recipient never appeared in the history and is not allowlisted:
    /// at the due time the message is parked for approval instead of sent.
    pub needs_approval: bool,
}

pub struct Request<'a> {
    pub actor: &'a str,
    /// Normalised recipient JID.
    pub target: &'a str,
    pub text: String,
    pub at: &'a str,
    pub reply_to: Option<String>,
}

/// Validate and store a scheduled message. Checks that can be made now are
/// made now (time, group access, reply target, recipient status); the send
/// policy is applied again when it is sent.
pub async fn create(acct: &Account, cfg: &Arc<Config>, req: Request<'_>) -> Result<Created> {
    let tz = cfg.schedule.tz()?;
    let now_dt = Utc::now();
    let due_at = parse_when(req.at, now_dt, tz).map_err(anyhow::Error::msg)?;
    let now = now_dt.timestamp();
    if due_at <= now {
        bail!(
            "that time ({}) is in the past; to send now use send_message",
            fmt_local(due_at, tz)
        );
    }
    let max = cfg.schedule.max_days_ahead as i64 * 86_400;
    if due_at - now > max {
        bail!("messages can be scheduled at most {} days ahead", cfg.schedule.max_days_ahead);
    }
    if req.text.trim().is_empty() {
        bail!("text is empty");
    }
    if req.text.len() > 65_536 {
        bail!("text is too long (max 64 KiB)");
    }
    // Same rules as an immediate send: shared read_write groups only, never
    // excluded chats. (Checked again at send time by Policy::submit.)
    if let Some(denied) = crate::access::check_db(&acct.db, req.target, crate::access::Need::Write).await {
        bail!("{}", denied.message());
    }
    if let Some(id) = &req.reply_to {
        let chat = acct.wa.storage_chat_jid(req.target).await;
        let id2 = id.clone();
        let found = acct.db.call(move |c| Ok(db::get_message(c, Some(&chat), &id2)?.is_some())).await?;
        if !found {
            bail!("message {id} to reply to was not found in this chat");
        }
    }
    let waiting = acct.db.call(|c| count_waiting(c)).await?;
    if waiting >= cfg.schedule.max_pending as i64 {
        bail!("there are already {waiting} scheduled messages waiting (limit {})", cfg.schedule.max_pending);
    }
    let needs_approval = !acct.policy.is_known(req.target).await?;
    let payload = Payload::Text { text: req.text.clone(), reply_to: req.reply_to.clone() };
    let row = Scheduled {
        id: format!("sch_{}", crate::crypto::random_token(10)),
        created_at: now,
        actor: req.actor.to_string(),
        target_jid: req.target.to_string(),
        payload: serde_json::to_string(&payload)?,
        due_at,
        timezone: tz.to_string(),
        status: "scheduled".into(),
        attempts: 0,
        updated_at: now,
        result: None,
        message_id: None,
    };
    let r2 = row.clone();
    let detail = json!({
        "id": row.id,
        "due_at": due_at,
        "timezone": row.timezone,
        "needs_approval": needs_approval,
        "chars": req.text.chars().count(),
        "sha256": crate::crypto::sha256_hex(req.text.as_bytes()),
        "preview": req.text.chars().take(80).collect::<String>(),
        "reply_to": req.reply_to,
    });
    acct.db
        .call(move |c| {
            let tx = c.transaction()?;
            insert(&tx, &r2)?;
            db::audit(&tx, &r2.actor, "schedule_message", Some(&r2.target_jid), None, "scheduled", &detail)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(Created { row, needs_approval })
}

fn retryable(e: &anyhow::Error) -> bool {
    let m = e.to_string();
    m.contains("rate limit") || m.contains("not connected right now") || m.contains("is not linked")
}

/// One scheduler pass over an account: expire missed messages, then send the
/// due ones (only while WhatsApp is connected). Returns `(id, status)` for
/// every message that changed state.
pub async fn run_due(acct: &Account, cfg: &Config) -> Result<Vec<(String, String)>> {
    run_due_with(acct, cfg, acct.wa.is_connected()).await
}

/// [`run_due`] with the connection state given (tests exercise the send path
/// without a linked device).
pub async fn run_due_with(acct: &Account, cfg: &Config, connected: bool) -> Result<Vec<(String, String)>> {
    let now = now();
    let grace = cfg.schedule.grace_secs as i64;
    let mut changed: Vec<(String, String)> = acct
        .db
        .call(move |c| expire_missed(c, now, grace))
        .await?
        .into_iter()
        .map(|r| {
            tracing::warn!(id = %r.id, due_at = r.due_at, "scheduled message missed its grace window");
            (r.id, "missed".to_string())
        })
        .collect();
    if !connected {
        return Ok(changed);
    }
    let rows = acct.db.call(move |c| due(c, now, 20)).await?;
    for row in rows {
        let id = row.id.clone();
        if !acct.db.call(move |c| claim(c, &id)).await? {
            continue;
        }
        let payload: Payload = match serde_json::from_str(&row.payload) {
            Ok(p) => p,
            Err(e) => {
                let (id, msg) = (row.id.clone(), format!("unreadable payload: {e}"));
                acct.db.call(move |c| finish(c, &id, "failed", &msg, None)).await?;
                changed.push((row.id, "failed".into()));
                continue;
            }
        };
        let actor = format!("{} (scheduled {})", row.actor, row.id);
        let late = now - row.due_at;
        let (status, result, message_id) = match acct.policy.submit(&actor, &row.target_jid, payload, None).await {
            Ok(Outcome::Sent(s)) => ("sent", format!("sent {}s after the due time", late.max(0)), Some(s.message_id)),
            Ok(Outcome::PendingApproval { id, .. }) => (
                "pending_approval",
                format!("waiting for the owner's approval (approval_id={id}): the recipient is not known"),
                None,
            ),
            Err(e) if retryable(&e) => {
                // Nothing went out: try again on the next pass (until the grace window ends).
                let id = row.id.clone();
                acct.db
                    .call(move |c| {
                        c.execute(
                            "UPDATE scheduled_messages SET status = 'scheduled', updated_at = ?2, result = ?3 WHERE id = ?1",
                            params![id, db::now(), format!("will retry: {e}")],
                        )?;
                        Ok(())
                    })
                    .await?;
                continue;
            }
            Err(e) => ("failed", format!("not sent: {e}"), None),
        };
        let (id, target, res, mid) = (row.id.clone(), row.target_jid.clone(), result.clone(), message_id.clone());
        acct.db
            .call(move |c| {
                finish(c, &id, status, &res, mid.as_deref())?;
                db::audit(c, "scheduler", "scheduled_send", Some(&target), mid.as_deref(), status, &json!({ "id": id, "late_secs": late }))
            })
            .await?;
        tracing::info!(id = %row.id, status, "scheduled message processed");
        changed.push((row.id, status.to_string()));
    }
    Ok(changed)
}

/// Background scheduler over every account. Runs until shutdown.
pub fn spawn(app: SharedApp, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for acct in app.all_accounts() {
            match acct.db.call(|c| recover_interrupted(c)).await {
                Ok(n) if n > 0 => tracing::warn!(account = %acct.id, n, "scheduled messages interrupted by a restart"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "scheduler recovery failed"),
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(app.cfg.schedule.poll_secs.max(1)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.cancelled() => return,
            }
            for acct in app.all_accounts() {
                if let Err(e) = run_due(&acct, &app.cfg).await {
                    tracing::error!(account = %acct.id, error = %e, "scheduler pass failed");
                }
            }
        }
    })
}

/// Weekday-aware short date for listings.
pub fn fmt_short(ts: i64, tz: Tz) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|u| {
            let l = u.with_timezone(&tz);
            format!("{} {}", l.weekday(), l.format("%Y-%m-%d %H:%M"))
        })
        .unwrap_or_else(|| ts.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tz() -> Tz {
        "Asia/Jerusalem".parse().unwrap()
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn absolute_times() {
        let now = at("2026-12-08T10:00:00Z"); // 12:00 in Israel (winter, UTC+2)
        assert_eq!(parse_when("2026-12-09T09:00:00+02:00", now, tz()).unwrap(), at("2026-12-09T07:00:00Z").timestamp());
        assert_eq!(parse_when("2026-12-09T07:00Z", now, tz()).unwrap(), at("2026-12-09T07:00:00Z").timestamp());
        // Local wall-clock time in the configured zone.
        assert_eq!(parse_when("2026-12-09 09:00", now, tz()).unwrap(), at("2026-12-09T07:00:00Z").timestamp());
        assert_eq!(parse_when("2026-12-09T09:00", now, tz()).unwrap(), at("2026-12-09T07:00:00Z").timestamp());
        // Summer time (UTC+3).
        assert_eq!(parse_when("2027-07-01 09:00", now, tz()).unwrap(), at("2027-07-01T06:00:00Z").timestamp());
        assert_eq!(parse_when("1800000000", now, tz()).unwrap(), 1_800_000_000);
        assert!(parse_when("2026-12-09", now, tz()).unwrap_err().contains("no time of day"));
        assert!(parse_when("next blue moon", now, tz()).is_err());
    }

    #[test]
    fn times_of_day() {
        let now = at("2026-12-08T10:00:00Z"); // 12:00 local
        assert_eq!(parse_when("18:30", now, tz()).unwrap(), at("2026-12-08T16:30:00Z").timestamp());
        // Already passed today: tomorrow.
        assert_eq!(parse_when("08:00", now, tz()).unwrap(), at("2026-12-09T06:00:00Z").timestamp());
        assert_eq!(parse_when("tomorrow 08:30", now, tz()).unwrap(), at("2026-12-09T06:30:00Z").timestamp());
        assert_eq!(parse_when("Tomorrow at 8:30", now, tz()).unwrap(), at("2026-12-09T06:30:00Z").timestamp());
        // "today" keeps the day even if the time passed (then rejected as past by `create`).
        assert_eq!(parse_when("today 08:00", now, tz()).unwrap(), at("2026-12-08T06:00:00Z").timestamp());
    }

    #[test]
    fn relative_times() {
        let now = at("2026-12-08T10:00:00Z");
        let t = now.timestamp();
        assert_eq!(parse_when("in 2h", now, tz()).unwrap(), t + 7200);
        assert_eq!(parse_when("in 1h 30m", now, tz()).unwrap(), t + 5400);
        assert_eq!(parse_when("in 1h30m", now, tz()).unwrap(), t + 5400);
        assert_eq!(parse_when("in 45 minutes", now, tz()).unwrap(), t + 2700);
        assert_eq!(parse_when("in 2 days", now, tz()).unwrap(), t + 2 * 86_400);
        assert_eq!(parse_when("in an hour", now, tz()).unwrap(), t + 3600);
        assert_eq!(parse_when("+90m", now, tz()).unwrap(), t + 5400);
        assert_eq!(parse_when("In 1 hour and 15 minutes", now, tz()).unwrap(), t + 4500);
        assert!(parse_when("in 5", now, tz()).is_err());
        assert!(parse_when("in 3 fortnights", now, tz()).is_err());
    }

    #[test]
    fn dst_gaps_and_overlaps() {
        let now = at("2026-01-01T00:00:00Z");
        // Israel springs forward on Friday 2026-03-27 at 02:00 -> 03:00.
        assert!(parse_when("2026-03-27 02:30", now, tz()).unwrap_err().contains("daylight-saving"));
        // Falls back on 2026-10-25 at 02:00 -> 01:00: 01:30 happens twice, take the first.
        assert_eq!(parse_when("2026-10-25 01:30", now, tz()).unwrap(), at("2026-10-24T22:30:00Z").timestamp());
    }

    #[test]
    fn formatting() {
        let ts = at("2026-12-09T07:00:00Z").timestamp();
        assert_eq!(fmt_local(ts, tz()), "2026-12-09 09:00 Asia/Jerusalem (07:00 UTC)");
        assert_eq!(fmt_relative(ts, ts - 3 * 3600 - 5 * 60), "in 3h 5m");
        assert_eq!(fmt_relative(ts, ts + 120), "2m ago");
        assert_eq!(fmt_short(ts, tz()), "Wed 2026-12-09 09:00");
    }
}
