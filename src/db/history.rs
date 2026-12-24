//! Pulling older history of a chat from the phone, page by page: the queue
//! (one row per chat) and the bookkeeping of each request and answer. The
//! WhatsApp side is `wa::history`.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

use super::now;
use crate::access::{self, Need};

/// A message that marks a position in a chat's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub id: String,
    pub from_me: bool,
    pub ts: i64,
}

/// One request to send: "messages of `wire_chat` older than `anchor`".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    pub chat_jid: String,
    /// The chat as addressed in this request.
    pub address: String,
    /// Whether `address` is the LID its messages used, not the phone number.
    pub use_lid: bool,
    pub anchor: Anchor,
    /// How far back this chat's history was known when the request was made.
    pub known_oldest: i64,
}

/// What the phone says about the messages before an answer's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remaining {
    /// The phone did not say.
    Unknown,
    /// The phone has more.
    More,
    /// The page completes the chat.
    Nothing,
    /// The phone has more but does not give it to linked devices.
    NoAccess,
}

/// The phone's answer to one request, after its messages were stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullPage {
    /// Messages in the answer, including ones that are not stored as messages
    /// (system messages, reactions, edits).
    pub received: usize,
    /// Messages that were new here.
    pub stored: usize,
    pub oldest: Option<Anchor>,
    pub remaining: Remaining,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPull {
    pub chat_jid: String,
    /// `queued`, `done`, `failed` or `stopped`.
    pub status: String,
    /// Why it ended, or the last problem while queued.
    pub detail: Option<String>,
    pub until_ts: Option<i64>,
    pub requests: i64,
    pub messages: i64,
    pub not_before: Option<i64>,
    pub updated_at: i64,
    /// Oldest message stored for the chat.
    pub oldest_stored: Option<i64>,
}

fn pull_from_row(r: &Row<'_>) -> rusqlite::Result<HistoryPull> {
    Ok(HistoryPull {
        chat_jid: r.get(0)?,
        status: r.get(1)?,
        detail: r.get(2)?,
        until_ts: r.get(3)?,
        requests: r.get(4)?,
        messages: r.get(5)?,
        not_before: r.get(6)?,
        updated_at: r.get(7)?,
        oldest_stored: r.get(8)?,
    })
}

const PULL_COLS: &str = "h.chat_jid, h.status, h.detail, h.until_ts, h.requests, h.messages, h.not_before, h.updated_at, \
    (SELECT min(ts) FROM messages m WHERE m.chat_jid = h.chat_jid AND m.ts > 0)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOutcome {
    Queued { oldest: i64 },
    /// The stored history already reaches the requested time.
    AlreadyThere { oldest: i64 },
    /// No message of the chat is stored, so there is nothing to ask "before".
    NoAnchor,
}

pub fn oldest_stored_ts(conn: &Connection, chat: &str) -> Result<Option<i64>> {
    Ok(conn.query_row(
        "SELECT min(ts) FROM messages WHERE chat_jid = ?1 AND ts > 0",
        params![chat],
        |r| r.get(0),
    )?)
}

/// Queue a chat (canonical JID): pull its history back to `until`, or as far
/// as the phone goes. Queueing again resumes from where it stopped.
pub fn queue_history_pull(conn: &Connection, chat: &str, until: Option<i64>) -> Result<QueueOutcome> {
    let Some(oldest) = oldest_stored_ts(conn, chat)? else {
        return Ok(QueueOutcome::NoAnchor);
    };
    if until.is_some_and(|u| oldest <= u) {
        return Ok(QueueOutcome::AlreadyThere { oldest });
    }
    conn.execute(
        "INSERT INTO history_pulls (chat_jid, status, until_ts, created_at, updated_at) VALUES (?1, 'queued', ?2, ?3, ?3)
         ON CONFLICT(chat_jid) DO UPDATE SET status = 'queued', until_ts = excluded.until_ts, detail = NULL,
            attempts = 0, not_before = NULL, updated_at = excluded.updated_at",
        params![chat, until, now()],
    )?;
    Ok(QueueOutcome::Queued { oldest })
}

/// Stop pulling a chat; returns whether it was queued.
pub fn stop_history_pull(conn: &Connection, chat: &str) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE history_pulls SET status = 'stopped', detail = 'stopped on request', updated_at = ?2
         WHERE chat_jid = ?1 AND status = 'queued'",
        params![chat, now()],
    )? > 0)
}

pub fn get_history_pull(conn: &Connection, chat: &str) -> Result<Option<HistoryPull>> {
    Ok(conn
        .query_row(
            &format!("SELECT {PULL_COLS} FROM history_pulls h WHERE h.chat_jid = ?1"),
            params![chat],
            pull_from_row,
        )
        .optional()?)
}

/// Pulls of chats Claude may read, waiting ones first.
pub fn list_history_pulls(conn: &Connection, limit: i64) -> Result<Vec<HistoryPull>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PULL_COLS} FROM history_pulls h WHERE {}
         ORDER BY h.status = 'queued' DESC, h.updated_at DESC LIMIT ?1",
        access::readable_chat_sql("h.chat_jid")
    ))?;
    let rows = stmt.query_map(params![limit], pull_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn finish(conn: &Connection, chat: &str, status: &str, detail: &str) -> Result<()> {
    conn.execute(
        "UPDATE history_pulls SET status = ?2, detail = ?3, not_before = NULL, updated_at = ?4 WHERE chat_jid = ?1",
        params![chat, status, detail, now()],
    )?;
    Ok(())
}

/// The next request to send, or `None` when nothing is due. Chats take turns
/// (least recently served first), so a long chat does not hold up the others.
pub fn next_history_pull(conn: &Connection, at: i64) -> Result<Option<PullRequest>> {
    loop {
        type Next = (String, Option<i64>, i64, Option<String>, Option<bool>, Option<i64>, bool);
        let next: Option<Next> = conn
            .query_row(
                "SELECT chat_jid, until_ts, attempts, cursor_id, cursor_from_me, cursor_ts, use_lid FROM history_pulls
                 WHERE status = 'queued' AND COALESCE(not_before, 0) <= ?1 ORDER BY updated_at, chat_jid LIMIT 1",
                params![at],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let Some((chat, until, attempts, cursor_id, cursor_from_me, cursor_ts, lid_worked)) = next else {
            return Ok(None);
        };
        // Access may have changed since the chat was queued.
        if access::check(conn, &chat, Need::Read)?.is_some() {
            finish(conn, &chat, "stopped", "the chat is not shared any more")?;
            continue;
        }
        let stored: Vec<(Anchor, String)> = conn
            .prepare_cached(
                "SELECT id, from_me, ts, COALESCE(wire_chat_jid, chat_jid) FROM messages
                 WHERE chat_jid = ?1 AND ts > 0 AND kind != 'reaction' ORDER BY ts, rowid LIMIT 3",
            )?
            .query_map(params![chat], |r| Ok((Anchor { id: r.get(0)?, from_me: r.get(1)?, ts: r.get(2)? }, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let Some((first, wire_chat)) = stored.first().cloned() else {
            finish(conn, &chat, "failed", "no message of this chat is stored to start from")?;
            continue;
        };
        // Pages can end in messages that are not stored (system messages);
        // the cursor remembers how far the phone really went.
        let cursor = match (cursor_id, cursor_from_me, cursor_ts) {
            (Some(id), Some(from_me), Some(ts)) if ts <= first.ts => Some(Anchor { id, from_me, ts }),
            _ => None,
        };
        let known_oldest = cursor.as_ref().map_or(first.ts, |c| c.ts);
        if until.is_some_and(|u| known_oldest <= u) {
            finish(conn, &chat, "done", "reached the requested date")?;
            continue;
        }
        let attempts = attempts.max(0) as usize;
        // Phones are reported to ignore requests that address a person by LID
        // and to answer the phone number, so that goes first (`chat` is the
        // number whenever it is known). If it stays unanswered, try the LID.
        let has_lid = wire_chat != chat;
        let use_lid = has_lid && (lid_worked != (attempts % 2 == 1));
        // The phone may also no longer have the oldest message (deleted
        // there): then start from the next one.
        let mut candidates: Vec<Anchor> = cursor.into_iter().chain(stored.into_iter().map(|(a, _)| a)).collect();
        let turn = if has_lid { attempts / 2 } else { attempts };
        let anchor = candidates.swap_remove(turn % candidates.len());
        let address = if use_lid { wire_chat } else { chat.clone() };
        return Ok(Some(PullRequest { chat_jid: chat, address, use_lid, anchor, known_oldest }));
    }
}

/// Count a request against the daily cap (survives restarts).
pub fn note_history_request(conn: &Connection, chat: &str, at: i64) -> Result<()> {
    conn.execute("DELETE FROM history_requests WHERE at <= ?1", params![at - 86_400])?;
    conn.execute("INSERT INTO history_requests (at) VALUES (?1)", params![at])?;
    conn.execute(
        "UPDATE history_pulls SET requests = requests + 1, updated_at = ?2 WHERE chat_jid = ?1",
        params![chat, at],
    )?;
    Ok(())
}

pub fn history_request_times(conn: &Connection, since: i64) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare("SELECT at FROM history_requests WHERE at > ?1 ORDER BY at")?;
    let rows = stmt.query_map(params![since], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
    Ok(rows)
}

/// Record the answer to `req` and decide whether the chat needs another page.
pub fn record_history_page(conn: &Connection, req: &PullRequest, page: &PullPage) -> Result<()> {
    let chat = super::canonical_jid(conn, &req.chat_jid)?;
    let chat = chat.as_str();
    conn.execute(
        "UPDATE history_pulls SET messages = messages + ?2, attempts = 0, not_before = NULL, detail = NULL, updated_at = ?3,
            use_lid = ?4
         WHERE chat_jid = ?1",
        params![chat, page.stored as i64, now(), req.use_lid],
    )?;
    // Stopped or excluded while the request was on its way.
    if get_history_pull(conn, chat)?.is_none_or(|p| p.status != "queued") {
        return Ok(());
    }
    // Messages older than anything known, or as old and new here.
    let oldest = page
        .oldest
        .as_ref()
        .filter(|o| o.ts > 0 && (o.ts < req.known_oldest || (o.ts == req.known_oldest && page.stored > 0)));
    if let Some(o) = oldest {
        conn.execute(
            "UPDATE history_pulls SET cursor_id = ?2, cursor_from_me = ?3, cursor_ts = ?4 WHERE chat_jid = ?1",
            params![chat, o.id, o.from_me, o.ts],
        )?;
    }
    match (page.remaining, oldest) {
        (Remaining::NoAccess, _) => {
            finish(conn, chat, "done", "the phone has older messages but does not give them to linked devices")
        }
        (Remaining::More, None) => finish(
            conn,
            chat,
            "done",
            "the phone has older messages but did not send any (it may stop at about three years)",
        ),
        (Remaining::Nothing, _) | (_, None) => finish(conn, chat, "done", "the phone has no older messages of this chat"),
        (Remaining::Unknown | Remaining::More, Some(_)) => Ok(()),
    }
}

/// Record a request that failed or was not answered.
pub fn record_history_failure(conn: &Connection, chat: &str, error: &str, max_attempts: u32) -> Result<()> {
    let chat = super::canonical_jid(conn, chat)?;
    let t = now();
    // Soon once (with the chat's other address, if it has one), then less often.
    conn.execute(
        "UPDATE history_pulls SET attempts = attempts + 1, detail = ?2, updated_at = ?3,
            not_before = ?3 + CASE attempts WHEN 0 THEN 60 ELSE min(900 * attempts, 21600) END,
            status = CASE WHEN attempts + 1 >= ?4 THEN 'failed' ELSE status END
         WHERE chat_jid = ?1 AND status = 'queued'",
        params![chat, error, t, max_attempts],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, NewMessage, insert_message, record_lid_mapping};

    const CHAT: &str = "15550001111@s.whatsapp.net";

    fn open() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let keys = crate::crypto::Keys::derive("history pulls master secret, long enough!");
        let db = Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        (dir, db)
    }

    fn store(c: &Connection, chat: &str, id: &str, ts: i64) {
        let m = NewMessage {
            chat_jid: chat.into(),
            id: id.into(),
            ts,
            kind: "text".into(),
            text: Some(id.into()),
            is_read: true,
            source: "history".into(),
            ..Default::default()
        };
        insert_message(c, &m).unwrap();
    }

    fn page(oldest: Option<(&str, i64)>, stored: usize, remaining: Remaining) -> PullPage {
        PullPage {
            received: stored,
            stored,
            oldest: oldest.map(|(id, ts)| Anchor { id: id.into(), from_me: false, ts }),
            remaining,
        }
    }

    fn status(c: &Connection, chat: &str) -> (String, String) {
        let p = get_history_pull(c, chat).unwrap().unwrap();
        (p.status, p.detail.unwrap_or_default())
    }

    #[test]
    fn pages_back_until_the_phone_has_no_more() {
        let (_dir, db) = open();
        db.with(|c| {
            assert_eq!(queue_history_pull(c, CHAT, None)?, QueueOutcome::NoAnchor);
            store(c, CHAT, "M5", 5000);
            store(c, CHAT, "M6", 6000);
            assert_eq!(queue_history_pull(c, CHAT, None)?, QueueOutcome::Queued { oldest: 5000 });
            let r = next_history_pull(c, now())?.unwrap();
            assert_eq!((r.anchor.id.as_str(), r.anchor.ts, r.address.as_str()), ("M5", 5000, CHAT));

            // The page ends in a system message that is not stored: the next
            // request starts there, not at the oldest stored message.
            store(c, CHAT, "M4", 4000);
            record_history_page(c, &r, &page(Some(("SYS", 3900)), 1, Remaining::Unknown))?;
            let r = next_history_pull(c, now())?.unwrap();
            assert_eq!((r.anchor.id.as_str(), r.known_oldest), ("SYS", 3900));

            // An answer without anything older ends the pull instead of looping.
            record_history_page(c, &r, &page(Some(("M5", 5000)), 0, Remaining::Unknown))?;
            assert_eq!(status(c, CHAT).0, "done");
            assert!(next_history_pull(c, now())?.is_none());
            assert_eq!(get_history_pull(c, CHAT)?.unwrap().messages, 1);

            // Asking again resumes; the phone's own "that was all" ends it too.
            queue_history_pull(c, CHAT, None)?;
            let r = next_history_pull(c, now())?.unwrap();
            assert_eq!(r.anchor.id, "SYS");
            record_history_page(c, &r, &page(Some(("M1", 1000)), 3, Remaining::Nothing))?;
            assert!(status(c, CHAT).1.contains("no older messages"));
            queue_history_pull(c, CHAT, None)?;
            let r = next_history_pull(c, now())?.unwrap();
            record_history_page(c, &r, &page(None, 0, Remaining::NoAccess))?;
            assert!(status(c, CHAT).1.contains("does not give them"));
            // An empty answer that says there is more: the phone's own limit.
            queue_history_pull(c, CHAT, None)?;
            let r = next_history_pull(c, now())?.unwrap();
            record_history_page(c, &r, &page(None, 0, Remaining::More))?;
            assert!(status(c, CHAT).1.contains("did not send any"));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn stops_at_the_requested_date() {
        let (_dir, db) = open();
        db.with(|c| {
            store(c, CHAT, "M5", 5000);
            assert_eq!(queue_history_pull(c, CHAT, Some(5000))?, QueueOutcome::AlreadyThere { oldest: 5000 });
            queue_history_pull(c, CHAT, Some(3000))?;
            let r = next_history_pull(c, now())?.unwrap();
            store(c, CHAT, "M2", 2900);
            record_history_page(c, &r, &page(Some(("M2", 2900)), 1, Remaining::Unknown))?;
            assert!(next_history_pull(c, now())?.is_none());
            assert_eq!(status(c, CHAT), ("done".into(), "reached the requested date".into()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn unanswered_requests_back_off_and_try_other_anchors() {
        let (_dir, db) = open();
        db.with(|c| {
            store(c, CHAT, "M5", 5000);
            store(c, CHAT, "M6", 6000);
            queue_history_pull(c, CHAT, None)?;
            record_history_failure(c, CHAT, "no answer", 3)?;
            assert!(next_history_pull(c, now())?.is_none(), "backs off");
            let later = now() + 3600;
            let r = next_history_pull(c, later)?.unwrap();
            assert_eq!((r.anchor.id.as_str(), r.known_oldest), ("M6", 5000));
            // An answer that only repeats known messages is not progress.
            record_history_page(c, &r, &page(Some(("M5", 5000)), 0, Remaining::Unknown))?;
            assert_eq!(status(c, CHAT).0, "done");

            queue_history_pull(c, CHAT, None)?;
            for _ in 0..3 {
                record_history_failure(c, CHAT, "no answer", 3)?;
            }
            assert_eq!(status(c, CHAT), ("failed".into(), "no answer".into()));
            assert!(next_history_pull(c, now() + 86_400)?.is_none());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn chats_take_turns_and_can_be_stopped() {
        let (_dir, db) = open();
        let other = "15550002222@s.whatsapp.net";
        db.with(|c| {
            for chat in [CHAT, other] {
                store(c, chat, "M", 5000);
                queue_history_pull(c, chat, None)?;
            }
            c.execute("UPDATE history_pulls SET updated_at = 1", [])?;
            let r = next_history_pull(c, now())?.unwrap();
            assert_eq!(r.chat_jid, CHAT);
            note_history_request(c, &r.chat_jid, now())?;
            assert_eq!(next_history_pull(c, now())?.unwrap().chat_jid, other);
            assert_eq!(history_request_times(c, now() - 60)?.len(), 1);
            assert!(stop_history_pull(c, other)?);
            assert!(!stop_history_pull(c, other)?);
            assert_eq!(next_history_pull(c, now())?.unwrap().chat_jid, CHAT);
            // An answer that arrives after the stop does not restart it.
            let late = PullRequest { chat_jid: other.into(), ..r };
            record_history_page(c, &late, &page(Some(("OLD", 10)), 1, Remaining::Unknown))?;
            assert_eq!(status(c, other).0, "stopped");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn access_rules_and_identity_changes_apply_to_queued_chats() {
        let (_dir, db) = open();
        let group = "120363000000000001@g.us";
        db.with(|c| {
            // A group that is not shared (any more) is not pulled or listed.
            store(c, group, "G", 5000);
            queue_history_pull(c, group, None)?;
            assert!(next_history_pull(c, now())?.is_none());
            assert_eq!(status(c, group).0, "stopped");
            assert!(list_history_pulls(c, 10)?.is_empty());

            // A LID chat merged into its phone-number chat keeps its pull. It is
            // addressed by number first, by LID when that is not answered.
            store(c, "777@lid", "L", 5000);
            queue_history_pull(c, "777@lid", None)?;
            record_lid_mapping(c, "777", "15550001111")?;
            let r = next_history_pull(c, now())?.unwrap();
            assert_eq!((r.chat_jid.as_str(), r.address.as_str(), r.use_lid), (CHAT, CHAT, false));
            record_history_failure(c, CHAT, "no answer", 9)?;
            let later = now() + 90;
            let r = next_history_pull(c, later)?.unwrap();
            assert_eq!((r.chat_jid.as_str(), r.address.as_str(), r.anchor.id.as_str()), (CHAT, "777@lid", "L"));
            // The address that worked is used for the next page as well.
            record_history_page(c, &r, &page(Some(("K", 4000)), 1, Remaining::More))?;
            let r = next_history_pull(c, later)?.unwrap();
            assert_eq!((r.address.as_str(), r.anchor.id.as_str()), ("777@lid", "K"));
            record_history_failure(c, CHAT, "no answer", 9)?;
            assert_eq!(next_history_pull(c, later)?.unwrap().address, CHAT);

            // Excluding the chat removes it.
            access::exclude_chat(c, CHAT, None, "test")?;
            assert!(get_history_pull(c, CHAT)?.is_none());
            record_history_page(c, &r, &page(Some(("OLD", 10)), 0, Remaining::Unknown))?;
            assert!(get_history_pull(c, CHAT)?.is_none());
            Ok(())
        })
        .unwrap();
    }
}
