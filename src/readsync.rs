//! Read-state synchronisation with the owner's other devices (the phone).
//!
//! WhatsApp tells a linked device that the owner read something in three ways,
//! and each has a failure mode this module exists to handle:
//!
//! 1. **Self read receipts** (`read-self` / `played-self`, or a plain `read`
//!    authored by the owner's own account). The library delivers receipts
//!    inline, while messages from the offline queue are decrypted and handed
//!    over in batches (up to 400 messages / 3 s), so after a reconnect the
//!    receipt routinely arrives *before* the message it reads. Unknown ids are
//!    therefore remembered as *read markers* and applied when the message is
//!    stored. Receipts the library cannot classify (our own LID unknown, no
//!    peer `recipient`, aggregated `<participants>` receipts) still arrive as
//!    `Read` naming our own account or chat; they are resolved by message id.
//! 2. **App-state `markChatAsRead`** (chat list "mark as read/unread"): carries
//!    a timestamp range; it becomes a per-chat *read watermark* so messages
//!    that arrive later but are older than the range are read on arrival.
//! 3. **The owner replying** from any device (handled in `db::insert_message`;
//!    it also raises the watermark).
//!
//! History sync carries unread counts that are snapshots taken when the phone
//! built the chunk; [`apply_history_unread`] confines them to the messages the
//! snapshot covered and never undoes a later read.
//!
//! The event-to-action functions ([`classify_receipt`],
//! [`classify_mark_chat_as_read`]) are pure so every path can be tested with
//! real library event values; the `apply_*` functions take a connection.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use whatsapp_rust::wacore::types::events::{MarkChatAsReadUpdate, Receipt};
use whatsapp_rust::wacore::types::presence::ReceiptType;
use whatsapp_rust::wacore_binary::jid::JidExt;

use crate::db::{self, now};

/// A read reported by a receipt, after classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadReceipt {
    /// Chat the receipt names, or `None` when it names our own account (an
    /// own-account receipt the library left unclassified).
    pub chat: Option<String>,
    pub ids: Vec<String>,
    /// The owner certainly read these (self receipt). When false the receipt
    /// may be a peer's read of *our* messages; it can then only match incoming
    /// messages if it is in fact ours, so ids are matched but not remembered.
    pub certain: bool,
    pub kind: String,
    pub offline: bool,
}

fn bare(jid: &str) -> String {
    match jid.split_once('@') {
        Some((user, server)) => {
            let user = user.split(':').next().unwrap_or(user);
            format!("{}@{server}", user.split('.').next().unwrap_or(user))
        }
        None => jid.to_string(),
    }
}

/// Classify a receipt event. `own` holds the account's own JIDs (phone number
/// and LID, any form). Returns `None` for receipts that say nothing about the
/// owner having read something (deliveries, retries, status, newsletters).
pub fn classify_receipt(r: &Receipt, own: &[String]) -> Option<ReadReceipt> {
    let self_type = matches!(r.r#type, ReceiptType::ReadSelf | ReceiptType::PlayedSelf);
    if !self_type && !matches!(r.r#type, ReceiptType::Read | ReceiptType::Played) {
        return None;
    }
    if r.source.chat.is_status_broadcast() || r.source.chat.is_newsletter() {
        return None;
    }
    let own: Vec<String> = own.iter().map(|j| bare(j)).collect();
    let chat = r.source.chat.to_non_ad_string();
    let sender = r.source.sender.to_non_ad_string();
    let chat_is_own = own.contains(&chat);
    let sender_is_own = own.contains(&sender);
    let ids: Vec<String> = r.message_ids.iter().map(|i| i.to_string()).filter(|i| !i.is_empty()).collect();
    if ids.is_empty() {
        return None;
    }
    Some(ReadReceipt {
        chat: (!chat_is_own).then_some(chat),
        ids,
        certain: self_type || r.source.is_from_me || sender_is_own || chat_is_own,
        kind: format!("{:?}", r.r#type),
        offline: r.offline,
    })
}

/// What an app-state `markChatAsRead` mutation asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatRead {
    pub chat: String,
    /// `Some(true)` read, `Some(false)` marked unread, `None` malformed.
    pub read: Option<bool>,
    /// Incoming messages up to (and including) this unix time are read.
    pub until: Option<i64>,
    /// Message ids the range lists explicitly.
    pub ids: Vec<String>,
    /// When the owner acted (unix seconds), if the mutation said.
    pub action_ts: Option<i64>,
    pub from_full_sync: bool,
}

/// App-state timestamps are seconds; tolerate milliseconds. Zero/negative
/// mean "not given".
pub fn normalize_epoch(t: i64) -> Option<i64> {
    match t {
        t if t <= 0 => None,
        t if t > 100_000_000_000 => Some(t / 1000),
        t => Some(t),
    }
}

pub fn classify_mark_chat_as_read(u: &MarkChatAsReadUpdate) -> ChatRead {
    let range = u.action.message_range.as_option();
    let listed_max = range
        .and_then(|r| r.messages.iter().filter_map(|m| m.timestamp.and_then(normalize_epoch)).max());
    let until = range
        .and_then(|r| {
            [r.last_message_timestamp, r.last_system_message_timestamp]
                .into_iter()
                .flatten()
                .filter_map(normalize_epoch)
                .max()
        })
        .into_iter()
        .chain(listed_max)
        .max();
    let ids = range
        .map(|r| {
            r.messages
                .iter()
                .filter_map(|m| m.key.as_option().and_then(|k| k.id.clone()))
                .filter(|id| !id.is_empty())
                .collect()
        })
        .unwrap_or_default();
    ChatRead {
        chat: u.jid.to_non_ad_string(),
        read: u.action.read,
        until,
        ids,
        action_ts: u.action_timestamp.map(|t| t.as_secs()),
        from_full_sync: u.from_full_sync,
    }
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// Every stored form of a chat: its canonical (phone-number) JID, the LIDs
/// mapped to it, and the input itself.
pub fn chat_aliases(conn: &Connection, jid: &str) -> Result<Vec<String>> {
    let jid = bare(jid);
    let canonical = db::canonical_jid(conn, &jid)?;
    let mut out = vec![jid.clone(), canonical.clone()];
    if let Some(pn) = canonical.strip_suffix("@s.whatsapp.net") {
        let mut stmt = conn.prepare(
            "SELECT lid FROM lid_map WHERE pn = ?1 UNION SELECT lid FROM contacts WHERE jid = ?2 AND lid IS NOT NULL",
        )?;
        for lid in stmt.query_map(params![pn, canonical], |r| r.get::<_, String>(0))? {
            out.push(format!("{}@lid", lid?));
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn watermark(conn: &Connection, aliases: &[String]) -> Result<Option<i64>> {
    let mut best: Option<i64> = None;
    for a in aliases {
        let v: Option<i64> = conn
            .query_row("SELECT read_until FROM chat_read_state WHERE chat_jid = ?1", params![a], |r| r.get(0))
            .optional()?;
        best = best.max(v);
    }
    Ok(best)
}

/// Incoming messages of `chat` up to `until` are read; remember it for
/// messages that arrive later (offline drain, history).
pub fn raise_watermark(conn: &Connection, chat: &str, until: i64) -> Result<()> {
    let chat = db::canonical_jid(conn, &bare(chat))?;
    conn.execute(
        "INSERT INTO chat_read_state (chat_jid, read_until, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(chat_jid) DO UPDATE SET read_until = MAX(read_until, excluded.read_until),
            updated_at = excluded.updated_at",
        params![chat, until, now()],
    )?;
    Ok(())
}

fn lower_watermark(conn: &Connection, aliases: &[String], below: i64) -> Result<()> {
    for a in aliases {
        conn.execute(
            "UPDATE chat_read_state SET read_until = MIN(read_until, ?2), updated_at = ?3 WHERE chat_jid = ?1",
            params![a, below, now()],
        )?;
    }
    Ok(())
}

fn in_list(n: usize, first: usize) -> String {
    (0..n).map(|i| format!("?{}", first + i)).collect::<Vec<_>>().join(",")
}

/// Mark incoming messages of `aliases` with `ts <= until` read. Returns how
/// many changed.
fn read_up_to(conn: &Connection, aliases: &[String], until: i64) -> Result<usize> {
    let sql = format!(
        "UPDATE messages SET is_read = 1 WHERE from_me = 0 AND is_read = 0 AND ts <= ?1
           AND (chat_jid IN ({0}) OR wire_chat_jid IN ({0}))",
        in_list(aliases.len(), 2)
    );
    let mut values: Vec<&dyn rusqlite::ToSql> = vec![&until];
    values.extend(aliases.iter().map(|a| a as &dyn rusqlite::ToSql));
    Ok(conn.execute(&sql, values.as_slice())?)
}

/// Incoming messages with this id, in `aliases` (any chat when empty):
/// `(rowid, chat_jid, ts)`.
fn find_incoming(conn: &Connection, id: &str, aliases: &[String]) -> Result<Vec<(i64, String, i64)>> {
    let sql = if aliases.is_empty() {
        "SELECT rowid, chat_jid, ts FROM messages WHERE id = ?1 AND from_me = 0".to_string()
    } else {
        format!(
            "SELECT rowid, chat_jid, ts FROM messages WHERE id = ?1 AND from_me = 0
               AND (chat_jid IN ({0}) OR wire_chat_jid IN ({0}))",
            in_list(aliases.len(), 2)
        )
    };
    let mut values: Vec<&dyn rusqlite::ToSql> = vec![&id];
    values.extend(aliases.iter().map(|a| a as &dyn rusqlite::ToSql));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(values.as_slice(), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Remember that the owner read message `id`. `applied` is false for ids not
/// stored yet (applied when the message arrives); ids already applied are
/// kept too, so a later history snapshot cannot make them unread again.
fn remember(conn: &Connection, id: &str, chat: Option<&str>, source: &str, applied: bool) -> Result<bool> {
    let chat = match chat {
        Some(c) => db::canonical_jid(conn, &bare(c))?,
        None => String::new(),
    };
    let applied_at = applied.then(now);
    Ok(conn.execute(
        "INSERT INTO read_markers (msg_id, chat_jid, source, created_at, applied_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(msg_id, chat_jid) DO NOTHING",
        params![id, chat, source, now(), applied_at],
    )? > 0)
}

/// Opening a chat reads everything in it: after a message at `ts` is known to
/// be read, older incoming messages of the chat are read too.
fn read_before(conn: &Connection, chat: &str, ts: i64) -> Result<usize> {
    raise_watermark(conn, chat, ts - 1)?;
    let aliases = chat_aliases(conn, chat)?;
    read_up_to(conn, &aliases, ts - 1)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct Applied {
    /// Messages that changed from unread to read.
    pub marked_read: usize,
    /// Listed ids found in the database.
    pub matched: usize,
    /// Listed ids not stored yet, remembered for when they arrive.
    pub remembered: usize,
}

/// Apply a classified read receipt.
pub fn apply_read_receipt(conn: &Connection, rr: &ReadReceipt) -> Result<Applied> {
    let aliases = match &rr.chat {
        Some(c) => chat_aliases(conn, c)?,
        None => Vec::new(),
    };
    let mut out = Applied::default();
    let mut newest: BTreeMap<String, i64> = BTreeMap::new();
    for id in &rr.ids {
        let mut found = find_incoming(conn, id, &aliases)?;
        if found.is_empty() && !aliases.is_empty() {
            // The receipt may name the chat by an address we have not linked
            // to the stored one (LID vs phone number): ids are unique enough.
            found = find_incoming(conn, id, &[])?;
        }
        if found.is_empty() {
            if rr.certain && remember(conn, id, rr.chat.as_deref(), "receipt", false)? {
                out.remembered += 1;
            }
            continue;
        }
        out.matched += 1;
        for (rowid, chat, ts) in found {
            if rr.certain {
                remember(conn, id, Some(&chat), "receipt", true)?;
            }
            out.marked_read += conn.execute("UPDATE messages SET is_read = 1 WHERE rowid = ?1 AND is_read = 0", params![rowid])?;
            let e = newest.entry(chat).or_insert(ts);
            *e = (*e).max(ts);
        }
    }
    for (chat, ts) in newest {
        out.marked_read += read_before(conn, &chat, ts)?;
        db::recompute_unread(conn, &chat)?;
    }
    Ok(out)
}

/// Apply an app-state `markChatAsRead` mutation.
pub fn apply_chat_read(conn: &Connection, a: &ChatRead) -> Result<Applied> {
    let aliases = chat_aliases(conn, &a.chat)?;
    let canonical = db::canonical_jid(conn, &bare(&a.chat))?;
    let mut out = Applied::default();
    match a.read {
        Some(true) => {
            let until = match a.until.or(a.action_ts) {
                Some(t) => t,
                // No range and no time: everything stored now.
                None => {
                    let sql = format!(
                        "SELECT COALESCE(max(ts), 0) FROM messages WHERE chat_jid IN ({0}) OR wire_chat_jid IN ({0})",
                        in_list(aliases.len(), 1)
                    );
                    let values: Vec<&dyn rusqlite::ToSql> = aliases.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
                    conn.query_row(&sql, values.as_slice(), |r| r.get(0))?
                }
            };
            out.marked_read += read_up_to(conn, &aliases, until)?;
            if until > 0 {
                raise_watermark(conn, &canonical, until)?;
            }
            for id in &a.ids {
                let mut found = find_incoming(conn, id, &aliases)?;
                if found.is_empty() {
                    found = find_incoming(conn, id, &[])?;
                }
                if found.is_empty() {
                    if remember(conn, id, Some(&canonical), "app_state", false)? {
                        out.remembered += 1;
                    }
                    continue;
                }
                out.matched += 1;
                for (rowid, chat, _) in found {
                    remember(conn, id, Some(&chat), "app_state", true)?;
                    out.marked_read +=
                        conn.execute("UPDATE messages SET is_read = 1 WHERE rowid = ?1 AND is_read = 0", params![rowid])?;
                }
            }
        }
        Some(false) => {
            // A read that happened after this "mark as unread" wins (a full
            // sync replays old mutations).
            let last_read: Option<i64> = {
                let mut best = None;
                for al in &aliases {
                    let v: Option<i64> = conn
                        .query_row("SELECT updated_at FROM chat_read_state WHERE chat_jid = ?1", params![al], |r| r.get(0))
                        .optional()?;
                    best = best.max(v);
                }
                best
            };
            if let (Some(acted), Some(read_at)) = (a.action_ts, last_read)
                && read_at > acted
            {
                return Ok(out);
            }
            let latest: Option<i64> = conn
                .query_row(
                    "SELECT max(ts) FROM messages WHERE chat_jid = ?1 AND from_me = 0",
                    params![canonical],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            if let Some(latest) = latest {
                lower_watermark(conn, &aliases, latest - 1)?;
            }
            db::mark_chat_unread_local(conn, &canonical)?;
        }
        None => {}
    }
    for al in &aliases {
        db::recompute_unread(conn, al)?;
    }
    Ok(out)
}

/// Called by `db::insert_message` for a newly stored incoming message: whether
/// it is already read (a receipt or chat read that arrived before it).
pub fn read_on_arrival(conn: &Connection, chat: &str, id: &str, ts: i64) -> Result<bool> {
    let marker: Option<String> = conn
        .query_row(
            "SELECT chat_jid FROM read_markers WHERE msg_id = ?1 ORDER BY applied_at IS NULL DESC LIMIT 1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    if marker.is_some() {
        conn.execute(
            "UPDATE read_markers SET applied_at = COALESCE(applied_at, ?2) WHERE msg_id = ?1",
            params![id, now()],
        )?;
        read_before(conn, chat, ts)?;
        tracing::info!(target: "receipts", chat, id, "earlier read receipt applied to a message stored after it");
        return Ok(true);
    }
    let aliases = chat_aliases(conn, chat)?;
    Ok(watermark(conn, &aliases)?.is_some_and(|w| ts <= w))
}

/// History sync: apply a conversation's unread count (a snapshot taken by the
/// phone) to the messages it covers: those up to `snapshot_ts` (the chat's
/// last message time in the snapshot). Messages newer than the snapshot keep
/// their live state, and reads known from receipts or app state win.
pub fn apply_history_unread(
    conn: &Connection,
    chat: &str,
    unread: Option<i64>,
    marked_unread: bool,
    snapshot_ts: Option<i64>,
) -> Result<()> {
    let n = match (unread.unwrap_or(0), marked_unread) {
        (0, true) => 1,
        (n, _) => n.max(0),
    };
    if unread.is_none() && !marked_unread {
        return Ok(());
    }
    let chat = db::canonical_jid(conn, &bare(chat))?;
    let bound: i64 = match snapshot_ts.filter(|t| *t > 0) {
        Some(t) => t,
        None => conn.query_row(
            "SELECT COALESCE(max(ts), 0) FROM messages WHERE chat_jid = ?1 AND source = 'history'",
            params![chat],
            |r| r.get(0),
        )?,
    };
    let last_reply: i64 = conn.query_row(
        "SELECT COALESCE(max(ts), 0) FROM messages WHERE chat_jid = ?1 AND from_me = 1 AND ts <= ?2",
        params![chat, bound],
        |r| r.get(0),
    )?;
    conn.execute(
        "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0 AND ts <= ?2",
        params![chat, bound],
    )?;
    if n > 0 {
        conn.execute(
            "UPDATE messages SET is_read = 0 WHERE rowid IN (
                 SELECT rowid FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND ts > ?2 AND ts <= ?3
                 ORDER BY ts DESC, rowid DESC LIMIT ?4)",
            params![chat, last_reply, bound, n],
        )?;
    }
    // Later knowledge wins over the snapshot.
    let aliases = chat_aliases(conn, &chat)?;
    if let Some(w) = watermark(conn, &aliases)? {
        read_up_to(conn, &aliases, w)?;
    }
    conn.execute(
        "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0
           AND id IN (SELECT msg_id FROM read_markers)",
        params![chat],
    )?;
    conn.execute(
        "UPDATE read_markers SET applied_at = ?2 WHERE applied_at IS NULL
           AND msg_id IN (SELECT id FROM messages WHERE chat_jid = ?1)",
        params![chat, now()],
    )?;
    db::recompute_unread(conn, &chat)
}

/// Local clean-up from the dashboard: mark every incoming message of `chat`
/// read in this database only (no receipt is sent to WhatsApp).
pub fn mark_read_locally(conn: &Connection, chat: &str) -> Result<usize> {
    let a = ChatRead {
        chat: chat.to_string(),
        read: Some(true),
        until: None,
        ids: Vec::new(),
        action_ts: None,
        from_full_sync: false,
    };
    Ok(apply_chat_read(conn, &a)?.marked_read)
}

/// Forget read markers older than `ttl_secs` (ids of messages that never
/// arrived, e.g. undecryptable ones).
pub fn prune_markers(conn: &Connection, ttl_secs: i64) -> Result<usize> {
    Ok(conn.execute("DELETE FROM read_markers WHERE created_at < ?1", params![now() - ttl_secs])?)
}

// ---------------------------------------------------------------------------
// Diagnostics (admin dashboard / CLI)
// ---------------------------------------------------------------------------

const KV_LAST_RECEIPT: &str = "read_sync.last_self_receipt";
const KV_LAST_APP_STATE: &str = "read_sync.last_app_state_read";
const KV_APP_STATE_FAILURE: &str = "read_sync.last_app_state_failure";
const KV_COUNTERS: &str = "read_sync.counters";

/// Record the outcome of a read-sync event for the dashboard.
pub fn note_event(conn: &Connection, what: &str, detail: &serde_json::Value) -> Result<()> {
    let key = match what {
        "receipt" => KV_LAST_RECEIPT,
        "app_state" => KV_LAST_APP_STATE,
        _ => KV_APP_STATE_FAILURE,
    };
    let mut d = detail.clone();
    d["at"] = serde_json::json!(now());
    db::kv_set(conn, key, &d.to_string())?;
    let mut counters: serde_json::Value = db::kv_get(conn, KV_COUNTERS)?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let n = counters[what].as_i64().unwrap_or(0) + 1;
    counters[what] = serde_json::json!(n);
    db::kv_set(conn, KV_COUNTERS, &counters.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct UnreadChat {
    pub jid: String,
    pub name: Option<String>,
    pub is_group: bool,
    pub unread: i64,
    pub oldest_unread_at: Option<i64>,
    pub newest_unread_at: Option<i64>,
    pub read_until: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub chats: Vec<UnreadChat>,
    pub unread_chats: i64,
    pub unread_messages: i64,
    pub markers_waiting: i64,
    pub markers_applied: i64,
    pub last_self_receipt: Option<serde_json::Value>,
    pub last_app_state_read: Option<serde_json::Value>,
    pub last_app_state_failure: Option<serde_json::Value>,
    pub counters: serde_json::Value,
}

pub fn overview(conn: &Connection, limit: i64) -> Result<Overview> {
    let chats = db::list_chats(conn, None, true, true, true, limit, 0)?;
    let mut out = Vec::new();
    for c in chats {
        let (oldest, newest): (Option<i64>, Option<i64>) = conn.query_row(
            "SELECT min(ts), max(ts) FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0",
            params![c.jid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let aliases = chat_aliases(conn, &c.jid)?;
        out.push(UnreadChat {
            read_until: watermark(conn, &aliases)?,
            jid: c.jid,
            name: c.name,
            is_group: c.is_group,
            unread: c.unread_count,
            oldest_unread_at: oldest,
            newest_unread_at: newest,
        });
    }
    let (unread_chats, unread_messages): (i64, i64) = conn.query_row(
        "SELECT count(*), COALESCE(sum(unread_count), 0) FROM chats WHERE unread_count > 0 AND last_message_at IS NOT NULL",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (waiting, applied): (i64, i64) = conn.query_row(
        "SELECT count(*) FILTER (WHERE applied_at IS NULL), count(*) FILTER (WHERE applied_at IS NOT NULL) FROM read_markers",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let json = |k: &str| -> Result<Option<serde_json::Value>> {
        Ok(db::kv_get(conn, k)?.and_then(|s| serde_json::from_str(&s).ok()))
    };
    Ok(Overview {
        chats: out,
        unread_chats,
        unread_messages,
        markers_waiting: waiting,
        markers_applied: applied,
        last_self_receipt: json(KV_LAST_RECEIPT)?,
        last_app_state_read: json(KV_LAST_APP_STATE)?,
        last_app_state_failure: json(KV_APP_STATE_FAILURE)?,
        counters: json(KV_COUNTERS)?.unwrap_or_else(|| serde_json::json!({})),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::Keys;
    use crate::db::{Db, NewMessage, get_chat, insert_message, record_lid_mapping};
    use whatsapp_rust::Jid;
    use whatsapp_rust::wacore::types::message::MessageSource;
    use whatsapp_rust::wacore_binary::MessageId;
    use whatsapp_rust::waproto::whatsapp as wa;

    const OWN_PN: &str = "972500000000@s.whatsapp.net";
    const OWN_LID: &str = "99999999999999@lid";
    const PEER: &str = "972500000001@s.whatsapp.net";
    const PEER_LID: &str = "123456789012345@lid";
    const GROUP: &str = "120363000000000001@g.us";

    fn own() -> Vec<String> {
        vec!["972500000000:3@s.whatsapp.net".into(), OWN_LID.into()]
    }

    fn temp_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("test master secret that is at least 32 chars");
        let db = Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        (dir, db)
    }

    fn incoming(chat: &str, id: &str, ts: i64) -> NewMessage {
        NewMessage {
            chat_jid: chat.into(),
            id: id.into(),
            sender_jid: Some(if chat.ends_with("@g.us") { PEER.into() } else { chat.into() }),
            ts,
            kind: "text".into(),
            text: Some("hi".into()),
            source: "live".into(),
            ..Default::default()
        }
    }

    pub(crate) fn receipt(kind: ReceiptType, chat: &str, sender: &str, from_me: bool, ids: &[&str]) -> Receipt {
        let source = MessageSource {
            chat: chat.parse::<Jid>().unwrap(),
            sender: sender.parse::<Jid>().unwrap(),
            is_from_me: from_me,
            is_group: chat.ends_with("@g.us"),
            ..Default::default()
        };
        Receipt::builder()
            .source(source)
            .message_ids(ids.iter().map(|i| MessageId::from(*i)).collect())
            .timestamp(whatsapp_rust::time::now_utc())
            .r#type(kind)
            .offline(false)
            .build()
    }

    pub(crate) fn chat_read_event(
        chat: &str,
        read: bool,
        last_ts: Option<i64>,
        ids: &[&str],
        action_ms: Option<i64>,
        full: bool,
    ) -> MarkChatAsReadUpdate {
        let mut action = wa::sync_action_value::MarkChatAsReadAction::default();
        action.read = Some(read);
        if last_ts.is_some() || !ids.is_empty() {
            let mut range = wa::sync_action_value::SyncActionMessageRange::default();
            range.last_message_timestamp = last_ts;
            for id in ids {
                let mut m = wa::sync_action_value::SyncActionMessage::default();
                let mut key = wa::MessageKey::default();
                key.id = Some((*id).into());
                m.key = whatsapp_rust::waproto::protobuf::MessageField::some(key);
                range.messages.push(m);
            }
            action.message_range = whatsapp_rust::waproto::protobuf::MessageField::some(range);
        }
        MarkChatAsReadUpdate::builder()
            .jid(chat.parse::<Jid>().unwrap())
            .timestamp(whatsapp_rust::time::now_utc())
            .maybe_action_timestamp(action_ms.and_then(whatsapp_rust::time::from_millis))
            .action(Box::new(action))
            .from_full_sync(full)
            .build()
    }

    fn unread(c: &Connection, chat: &str) -> i64 {
        get_chat(c, chat).unwrap().map(|c| c.unread_count).unwrap_or(-1)
    }

    #[test]
    fn classification_of_receipts() {
        // Library-classified self read: chat is the peer.
        let r = classify_receipt(&receipt(ReceiptType::ReadSelf, PEER, OWN_PN, true, &["A"]), &own()).unwrap();
        assert_eq!(r.chat.as_deref(), Some(PEER));
        assert!(r.certain);
        // Unclassified own-account DM receipt: plain Read addressed to our own LID.
        let r = classify_receipt(&receipt(ReceiptType::Read, OWN_LID, OWN_LID, false, &["A"]), &own()).unwrap();
        assert_eq!(r.chat, None, "own chat means: resolve by id");
        assert!(r.certain);
        // Device suffix on our own JID still counts as us.
        let r = classify_receipt(&receipt(ReceiptType::Read, "972500000000:7@s.whatsapp.net", OWN_PN, false, &["A"]), &own()).unwrap();
        assert!(r.certain && r.chat.is_none());
        // Group read by our own participant (aggregated / own LID unknown to the library).
        let r = classify_receipt(&receipt(ReceiptType::Read, GROUP, "99999999999999:2@lid", false, &["G"]), &own()).unwrap();
        assert_eq!(r.chat.as_deref(), Some(GROUP));
        assert!(r.certain);
        // A peer reading our message: matched by id only, never remembered.
        let r = classify_receipt(&receipt(ReceiptType::Read, PEER, PEER, false, &["MINE"]), &own()).unwrap();
        assert!(!r.certain);
        // Played voice note on the phone.
        assert!(classify_receipt(&receipt(ReceiptType::PlayedSelf, PEER, OWN_PN, true, &["V"]), &own()).unwrap().certain);
        // Deliveries and status say nothing about reading.
        assert!(classify_receipt(&receipt(ReceiptType::Delivered, PEER, PEER, false, &["A"]), &own()).is_none());
        assert!(classify_receipt(&receipt(ReceiptType::ReadSelf, "status@broadcast", OWN_PN, true, &["S"]), &own()).is_none());
    }

    #[test]
    fn classification_of_mark_chat_as_read() {
        let a = classify_mark_chat_as_read(&chat_read_event(PEER, true, Some(1_700_000_000), &["A", "B"], Some(1_700_000_100_000), false));
        assert_eq!(a.read, Some(true));
        assert_eq!(a.until, Some(1_700_000_000));
        assert_eq!(a.ids, ["A", "B"]);
        assert_eq!(a.action_ts, Some(1_700_000_100), "mutation timestamps are milliseconds");
        // Milliseconds in the range and zero meaning "absent".
        assert_eq!(classify_mark_chat_as_read(&chat_read_event(PEER, true, Some(1_700_000_000_123), &[], None, false)).until, Some(1_700_000_000));
        assert_eq!(classify_mark_chat_as_read(&chat_read_event(PEER, true, Some(0), &[], None, true)).until, None);
        assert_eq!(classify_mark_chat_as_read(&chat_read_event("123:4@lid", false, None, &[], None, true)).chat, "123@lid");
    }

    #[test]
    fn receipt_before_message_is_applied_on_arrival() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &incoming(PEER, "OLD", 90))?;
            // Offline drain: the read-self receipt for B and C is dispatched
            // before the batch holding A, B, C.
            let rr = classify_receipt(&receipt(ReceiptType::ReadSelf, PEER, OWN_PN, true, &["B", "C"]), &own()).unwrap();
            let a = apply_read_receipt(c, &rr)?;
            assert_eq!((a.matched, a.remembered), (0, 2));
            for (id, ts) in [("A", 100), ("B", 101), ("C", 102)] {
                insert_message(c, &incoming(PEER, id, ts))?;
            }
            assert_eq!(unread(c, PEER), 0, "A and OLD are older than a read message");
            // A message after the read stays unread.
            insert_message(c, &incoming(PEER, "D", 103))?;
            assert_eq!(unread(c, PEER), 1);
            let o = overview(c, 10)?;
            assert_eq!((o.markers_waiting, o.markers_applied), (0, 2));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn receipt_addressed_by_unlinked_lid_matches_by_id() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &incoming(PEER, "A", 100))?;
            insert_message(c, &incoming(PEER, "B", 101))?;
            // The phone reads; the receipt names the LID we have no mapping for.
            let rr = classify_receipt(&receipt(ReceiptType::ReadSelf, PEER_LID, OWN_LID, true, &["B"]), &own()).unwrap();
            let a = apply_read_receipt(c, &rr)?;
            assert_eq!(a.matched, 1);
            assert_eq!(unread(c, PEER), 0);
            // Once mapped, the LID is an alias of the chat.
            record_lid_mapping(c, "123456789012345", "972500000001")?;
            assert!(chat_aliases(c, PEER)?.contains(&PEER_LID.to_string()));
            assert!(chat_aliases(c, PEER_LID)?.contains(&PEER.to_string()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn message_stored_under_lid_read_via_phone_number_receipt() {
        let (_d, db) = temp_db();
        db.with(|c| {
            record_lid_mapping(c, "123456789012345", "972500000001")?;
            insert_message(c, &incoming(PEER_LID, "L1", 100))?; // stored under PN, wire LID
            let rr = classify_receipt(&receipt(ReceiptType::ReadSelf, PEER, OWN_PN, true, &["L1"]), &own()).unwrap();
            assert_eq!(apply_read_receipt(c, &rr)?.marked_read, 1);
            assert_eq!(unread(c, PEER), 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn unclassified_own_receipts_resolve_by_id() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &incoming(PEER, "A", 100))?;
            insert_message(c, &incoming(GROUP, "G1", 100))?;
            insert_message(c, &incoming(GROUP, "G2", 101))?;
            let rr = classify_receipt(&receipt(ReceiptType::Read, OWN_LID, OWN_LID, false, &["A"]), &own()).unwrap();
            assert_eq!(apply_read_receipt(c, &rr)?.marked_read, 1);
            assert_eq!(unread(c, PEER), 0);
            let rr = classify_receipt(&receipt(ReceiptType::Read, GROUP, OWN_LID, false, &["G2"]), &own()).unwrap();
            apply_read_receipt(c, &rr)?;
            assert_eq!(unread(c, GROUP), 0, "G1 is older than G2");
            // A peer's read of our message never touches incoming state or markers.
            let rr = classify_receipt(&receipt(ReceiptType::Read, PEER, PEER, false, &["UNKNOWN"]), &own()).unwrap();
            assert_eq!(apply_read_receipt(c, &rr)?, Applied::default());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn app_state_read_and_unread() {
        let (_d, db) = temp_db();
        db.with(|c| {
            for (id, ts) in [("A", 100), ("B", 101), ("C", 105)] {
                insert_message(c, &incoming(PEER, id, ts))?;
            }
            // Incremental mutation: read up to 101, plus a listed id not stored yet.
            let a = classify_mark_chat_as_read(&chat_read_event(PEER, true, Some(101), &["LATE"], Some(now() * 1000), false));
            let r = apply_chat_read(c, &a)?;
            assert_eq!((r.marked_read, r.remembered), (2, 1));
            assert_eq!(unread(c, PEER), 1);
            // Offline-drain message older than the range arrives later: read on arrival.
            insert_message(c, &incoming(PEER, "X", 99))?;
            assert_eq!(unread(c, PEER), 1);
            insert_message(c, &incoming(PEER, "LATE", 110))?;
            assert_eq!(unread(c, PEER), 0, "listed id is read; C is older than it");

            // Marked unread on the phone (live).
            let a = classify_mark_chat_as_read(&chat_read_event(PEER, false, None, &[], Some((now() + 5) * 1000), false));
            apply_chat_read(c, &a)?;
            assert_eq!(unread(c, PEER), 1);
            // A stale "unread" replayed by a full sync does not undo a newer read.
            let a = classify_mark_chat_as_read(&chat_read_event(PEER, true, None, &[], None, false));
            apply_chat_read(c, &a)?;
            assert_eq!(unread(c, PEER), 0);
            let a = classify_mark_chat_as_read(&chat_read_event(PEER, false, None, &[], Some(1_000_000), true));
            apply_chat_read(c, &a)?;
            assert_eq!(unread(c, PEER), 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn reply_raises_watermark_for_late_messages() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &NewMessage { from_me: true, ..incoming(PEER, "ME", 200) })?;
            // An older incoming message delivered after the reply (offline drain).
            insert_message(c, &incoming(PEER, "LATE", 150))?;
            assert_eq!(unread(c, PEER), 0);
            insert_message(c, &incoming(PEER, "NEW", 201))?;
            assert_eq!(unread(c, PEER), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn history_counts_are_bounded_by_their_snapshot() {
        let (_d, db) = temp_db();
        db.with(|c| {
            let hist = |id: &str, ts| NewMessage { is_read: true, source: "history".into(), ..incoming(PEER, id, ts) };
            for (id, ts) in [("H1", 100), ("H2", 101), ("H3", 102)] {
                insert_message(c, &hist(id, ts))?;
            }
            // A live message after the snapshot.
            insert_message(c, &incoming(PEER, "LIVE", 200))?;
            apply_history_unread(c, PEER, Some(0), false, Some(102))?;
            assert_eq!(unread(c, PEER), 1, "a stale zero does not mark the live message read");
            apply_history_unread(c, PEER, Some(2), false, Some(102))?;
            assert_eq!(unread(c, PEER), 3);
            // The phone reads H3 (receipt); a later chunk repeating the old count does not undo it.
            let rr = classify_receipt(&receipt(ReceiptType::ReadSelf, PEER, OWN_PN, true, &["H3"]), &own()).unwrap();
            apply_read_receipt(c, &rr)?;
            assert_eq!(unread(c, PEER), 1);
            apply_history_unread(c, PEER, Some(2), false, Some(102))?;
            assert_eq!(unread(c, PEER), 1, "receipt and watermark win over the snapshot");
            // Marked as unread with no count.
            let other = "972500000009@s.whatsapp.net";
            insert_message(c, &NewMessage { is_read: true, source: "history".into(), ..incoming(other, "Z", 50) })?;
            apply_history_unread(c, other, Some(0), true, Some(50))?;
            assert_eq!(unread(c, other), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn markers_expire() {
        let (_d, db) = temp_db();
        db.with(|c| {
            remember(c, "GONE", None, "receipt", false)?;
            c.execute("UPDATE read_markers SET created_at = 1", [])?;
            assert_eq!(prune_markers(c, 3600)?, 1);
            Ok(())
        })
        .unwrap();
    }
}
