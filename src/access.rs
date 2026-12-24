//! What Claude may see and do, per chat.
//!
//! * **Groups are private by default.** Every group has an access level:
//!   `none` (default: invisible to Claude), `read` (listed, searchable,
//!   readable, media downloadable) or `read_write` (also sending, reactions,
//!   scheduled messages and read receipts). Levels are set by the owner in the
//!   dashboard or with `whatsapp-mcp groups set`.
//! * **Excluded chats** (direct or group) are never stored, never shown and
//!   cannot be messaged. Excluding a chat purges what was already stored.
//!
//! # Choke points (every feature must go through these)
//!
//! | Path | Function |
//! |---|---|
//! | Reading one chat (by JID or via a message's `chat_jid`) | [`check`] / [`check_db`] with [`Need::Read`] (in tools: `WhatsAppMcp::resolve_chat` / `WhatsAppMcp::readable`) |
//! | Listing / searching across chats in SQL | [`readable_chat_sql`] in the `WHERE` clause |
//! | Anything that sends or marks read | [`Need::Write`]; `Policy::submit` enforces it for every payload |
//! | Storing anything (messages, contacts, chat names/meta) | `db::insert_message`, `db::upsert_contact`, `db::upsert_chat_name`, `db::set_chat_meta` drop excluded chats via [`is_excluded`] |

use std::fmt;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::json;

use crate::db::{self, Db};
use crate::ident;

/// Message shown to Claude for any chat it may not see. Deliberately the same
/// for unshared groups and excluded chats, and never includes chat content.
pub const NOT_SHARED: &str = "This chat is not shared with Claude. The owner decides which group \
chats Claude can see (admin dashboard → Groups); do not try to reach it another way.";

pub const READ_ONLY: &str = "This group is shared with Claude read-only: it can be read, but \
nothing can be sent to it and it cannot be marked as read. Only the owner can change that \
(admin dashboard → Groups).";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupLevel {
    None,
    Read,
    ReadWrite,
}

impl GroupLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupLevel::None => "none",
            GroupLevel::Read => "read",
            GroupLevel::ReadWrite => "read_write",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "none" | "off" => GroupLevel::None,
            "read" | "ro" | "read_only" => GroupLevel::Read,
            "read_write" | "rw" | "write" => GroupLevel::ReadWrite,
            other => bail!("unknown access level '{other}' (use none, read or read_write)"),
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            GroupLevel::None => "No access",
            GroupLevel::Read => "Read only",
            GroupLevel::ReadWrite => "Read & write",
        }
    }
}

impl fmt::Display for GroupLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a tool wants to do with a chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// List, search, read, download media, signed media URLs.
    Read,
    /// Send anything (messages, files, reactions, scheduled sends) or mark read.
    Write,
}

/// Why access was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// A group with level `none`, or an excluded chat (indistinguishable to Claude).
    NotShared,
    /// A group shared read-only, asked to write.
    ReadOnly,
}

impl Denied {
    pub fn message(self) -> &'static str {
        match self {
            Denied::NotShared => NOT_SHARED,
            Denied::ReadOnly => READ_ONLY,
        }
    }

    /// Short status for the audit log.
    pub fn audit_status(self) -> &'static str {
        match self {
            Denied::NotShared => "blocked_not_shared",
            Denied::ReadOnly => "blocked_read_only",
        }
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Denied {}

/// SQL condition that is true for chats Claude may read. `col` is a chat JID
/// column (e.g. `"m.chat_jid"`). Use it in every query that lists or searches
/// across chats.
pub fn readable_chat_sql(col: &str) -> String {
    format!(
        "(({col} NOT LIKE '%@g.us' OR {col} IN (SELECT jid FROM group_access)) \
         AND {col} NOT IN (SELECT jid FROM excluded_chats))"
    )
}

pub fn group_level(conn: &Connection, jid: &str) -> Result<GroupLevel> {
    let level: Option<String> = conn
        .query_row("SELECT level FROM group_access WHERE jid = ?1", params![jid], |r| r.get(0))
        .optional()?;
    Ok(match level.as_deref() {
        Some("read") => GroupLevel::Read,
        Some("read_write") => GroupLevel::ReadWrite,
        _ => GroupLevel::None,
    })
}

/// The access decision for one chat. `Ok(None)` means allowed.
pub fn check(conn: &Connection, jid: &str, need: Need) -> Result<Option<Denied>> {
    if is_excluded(conn, jid)? {
        return Ok(Some(Denied::NotShared));
    }
    if !ident::is_group(jid) {
        return Ok(None);
    }
    Ok(match (group_level(conn, jid)?, need) {
        (GroupLevel::None, _) => Some(Denied::NotShared),
        (GroupLevel::Read, Need::Write) => Some(Denied::ReadOnly),
        _ => None,
    })
}

/// [`check`] from async code; fails closed on database errors.
pub async fn check_db(db: &Db, jid: &str, need: Need) -> Option<Denied> {
    let j = jid.to_string();
    match db.call(move |c| check(c, &j, need)).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "access check failed; denying");
            Some(Denied::NotShared)
        }
    }
}

// ---------------------------------------------------------------------------
// Group levels
// ---------------------------------------------------------------------------

/// Set a group's access level (audited).
pub fn set_group_level(conn: &Connection, jid: &str, level: GroupLevel, actor: &str) -> Result<GroupLevel> {
    if !ident::is_group(jid) {
        bail!("{jid} is not a group chat");
    }
    if is_excluded(conn, jid)? {
        bail!("{jid} is excluded; remove the exclusion first");
    }
    let previous = group_level(conn, jid)?;
    match level {
        GroupLevel::None => {
            conn.execute("DELETE FROM group_access WHERE jid = ?1", params![jid])?;
        }
        _ => {
            conn.execute(
                "INSERT INTO group_access (jid, level, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(jid) DO UPDATE SET level = excluded.level, updated_at = excluded.updated_at,
                    updated_by = excluded.updated_by",
                params![jid, level.as_str(), db::now(), actor],
            )?;
        }
    }
    db::audit(
        conn,
        actor,
        "set_group_access",
        Some(jid),
        None,
        level.as_str(),
        &json!({ "previous": previous.as_str() }),
    )?;
    Ok(previous)
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupInfo {
    pub jid: String,
    pub name: Option<String>,
    pub participants: Option<i64>,
    pub last_message_at: Option<i64>,
    pub level: GroupLevel,
}

/// Every known group (any level), for the owner. Shared groups first, then by recency.
pub fn list_groups(conn: &Connection, query: Option<&str>) -> Result<Vec<GroupInfo>> {
    let like = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(|q| format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")));
    let mut stmt = conn.prepare(
        "SELECT g.jid, c.name, c.participant_count, c.last_message_at, ga.level
         FROM (SELECT jid FROM chats WHERE is_group = 1 UNION SELECT jid FROM group_access) g
         LEFT JOIN chats c ON c.jid = g.jid
         LEFT JOIN group_access ga ON ga.jid = g.jid
         WHERE g.jid NOT IN (SELECT jid FROM excluded_chats)
           AND (?1 IS NULL OR c.name LIKE ?1 ESCAPE '\\' OR g.jid LIKE ?1 ESCAPE '\\')
         ORDER BY (ga.level IS NULL), COALESCE(c.last_message_at, 0) DESC, g.jid",
    )?;
    let rows = stmt
        .query_map(params![like], |r| {
            let level: Option<String> = r.get(4)?;
            Ok(GroupInfo {
                jid: r.get(0)?,
                name: r.get(1)?,
                participants: r.get(2)?,
                last_message_at: r.get(3)?,
                level: match level.as_deref() {
                    Some("read") => GroupLevel::Read,
                    Some("read_write") => GroupLevel::ReadWrite,
                    _ => GroupLevel::None,
                },
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// A group JID from a JID or (unique) group name, for the CLI.
pub fn resolve_group(conn: &Connection, input: &str) -> Result<String> {
    let s = input.trim();
    if s.contains('@') {
        let jid = ident::normalize_recipient(s)?;
        if !ident::is_group(&jid) {
            bail!("{jid} is not a group JID");
        }
        return Ok(jid);
    }
    let groups = list_groups(conn, None)?;
    let exact: Vec<_> = groups
        .iter()
        .filter(|g| g.name.as_deref().is_some_and(|n| n.trim().to_lowercase() == s.to_lowercase()))
        .collect();
    let candidates = if exact.is_empty() {
        groups
            .iter()
            .filter(|g| g.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&s.to_lowercase())))
            .collect()
    } else {
        exact
    };
    match candidates.as_slice() {
        [one] => Ok(one.jid.clone()),
        [] => bail!("no group named '{s}' (see `whatsapp-mcp groups list`)"),
        many => bail!(
            "'{s}' matches several groups; use the JID:\n{}",
            many.iter()
                .map(|g| format!("  {}  {}", g.jid, g.name.as_deref().unwrap_or("")))
                .collect::<Vec<_>>()
                .join("\n")
        ),
    }
}

/// The old on/off switch (`policy.groups_enabled`, kv `groups_enabled`) is no
/// longer used: every group starts with no access. Warn once and drop the key.
pub fn retire_legacy_group_switch(conn: &Connection, config_value: Option<bool>) -> Result<()> {
    if let Some(v) = config_value {
        tracing::warn!(
            value = v,
            "policy.groups_enabled is no longer supported and is ignored: group access is now set per \
             group (none by default). Share groups in the admin dashboard or with `whatsapp-mcp groups set`"
        );
    }
    if let Some(old) = db::kv_get(conn, "groups_enabled")? {
        tracing::warn!(
            previous = %old,
            "the old group on/off switch was found and removed: no group is shared with Claude until you \
             select groups in the admin dashboard (Groups) or with `whatsapp-mcp groups set`"
        );
        db::kv_delete(conn, "groups_enabled")?;
        db::audit(conn, "system", "retire_group_switch", None, None, "ok", &json!({ "previous": old }))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Exclusions
// ---------------------------------------------------------------------------

/// Every JID that may address the same chat as `jid` (phone number <-> LID).
fn identities(conn: &Connection, jid: &str) -> Result<Vec<String>> {
    let mut out = vec![jid.to_string()];
    let canonical = db::canonical_jid(conn, jid)?;
    out.push(canonical.clone());
    if let Some(pn) = canonical.strip_suffix("@s.whatsapp.net") {
        let mut stmt = conn.prepare(
            "SELECT lid FROM lid_map WHERE pn = ?1
             UNION SELECT lid FROM contacts WHERE (phone = ?1 OR jid = ?2) AND lid IS NOT NULL",
        )?;
        for lid in stmt.query_map(params![pn, canonical], |r| r.get::<_, String>(0))? {
            out.push(format!("{}@lid", lid?));
        }
    }
    if let Some(lid) = jid.strip_suffix("@lid") {
        let mut stmt = conn.prepare("SELECT phone FROM contacts WHERE lid = ?1 AND phone IS NOT NULL")?;
        for pn in stmt.query_map(params![lid], |r| r.get::<_, String>(0))? {
            out.push(format!("{}@s.whatsapp.net", pn?));
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Whether `jid` (in any of its identities) is an excluded chat.
pub fn is_excluded(conn: &Connection, jid: &str) -> Result<bool> {
    let any: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM excluded_chats)", [], |r| r.get(0))?;
    if !any {
        return Ok(false);
    }
    for j in identities(conn, jid)? {
        let hit: bool =
            conn.query_row("SELECT EXISTS(SELECT 1 FROM excluded_chats WHERE jid = ?1)", params![j], |r| r.get(0))?;
        if hit {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug, Clone, Serialize)]
pub struct Exclusion {
    pub jid: String,
    pub note: Option<String>,
    pub added_at: i64,
    pub added_by: String,
}

pub fn list_exclusions(conn: &Connection) -> Result<Vec<Exclusion>> {
    let mut stmt = conn.prepare("SELECT jid, note, added_at, added_by FROM excluded_chats ORDER BY added_at DESC")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Exclusion {
                jid: r.get(0)?,
                note: r.get(1)?,
                added_at: r.get(2)?,
                added_by: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct PurgeReport {
    pub messages: usize,
    pub chats: usize,
    pub contacts: usize,
    pub media_files: usize,
    pub pending_sends: usize,
    pub staged_sends: usize,
    pub scheduled: usize,
}

/// Delete everything stored for `jid` (all identities): messages (and their
/// FTS rows, reactions, edit history, deferred edits), chat summary, contact,
/// group access, labels, read state, stored summaries; parked, staged and
/// scheduled sends.
/// Files go to `media_trash` for [`sweep_trash`].
pub fn purge_chat_data(conn: &Connection, jid: &str) -> Result<PurgeReport> {
    let ids = identities(conn, jid)?;
    let mut r = PurgeReport::default();
    for j in &ids {
        // Media files of the chat's messages.
        {
            let mut stmt = conn.prepare("SELECT media_path FROM messages WHERE chat_jid = ?1 AND media_path IS NOT NULL")?;
            let paths = stmt
                .query_map(params![j], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for p in paths {
                r.media_files += conn.execute(
                    "INSERT OR IGNORE INTO media_trash (path, kind) VALUES (?1, 'media')",
                    params![p],
                )?;
            }
        }
        // The messages_ad trigger removes the FTS rows.
        r.messages += conn.execute("DELETE FROM messages WHERE chat_jid = ?1", params![j])?;
        r.chats += conn.execute("DELETE FROM chats WHERE jid = ?1 OR pn_jid = ?1", params![j])?;
        let user = j.split('@').next().unwrap_or_default();
        r.contacts += if j.ends_with("@lid") {
            conn.execute("DELETE FROM contacts WHERE jid = ?1 OR lid = ?2", params![j, user])?
        } else if j.ends_with("@s.whatsapp.net") {
            conn.execute("DELETE FROM contacts WHERE jid = ?1 OR phone = ?2", params![j, user])?
        } else {
            conn.execute("DELETE FROM contacts WHERE jid = ?1", params![j])?
        };
        conn.execute("DELETE FROM group_access WHERE jid = ?1", params![j])?;
        for table in ["reactions", "message_versions", "pending_mutations", "chat_labels", "read_markers", "chat_read_state", "summaries", "history_pulls"] {
            conn.execute(&format!("DELETE FROM {table} WHERE chat_jid = ?1"), params![j])?;
        }
        // Scheduled messages not sent yet: cancelled, their text dropped.
        r.scheduled += conn.execute(
            "UPDATE scheduled_messages SET status = 'cancelled', payload = '{}', result = 'chat excluded', updated_at = ?2
             WHERE target_jid = ?1 AND status = 'scheduled'",
            params![j, db::now()],
        )?;
        // Parked approvals and staged two-step sends to this chat.
        for (table, status_col_done) in [("pending_sends", "pending"), ("staged_sends", "staged")] {
            let mut stmt = conn.prepare(&format!(
                "SELECT file_path FROM {table} WHERE target_jid = ?1 AND status = '{status_col_done}' AND file_path IS NOT NULL"
            ))?;
            let files = stmt
                .query_map(params![j], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for f in files {
                conn.execute("INSERT OR IGNORE INTO media_trash (path, kind) VALUES (?1, 'staged')", params![f])?;
            }
            let n = conn.execute(
                &format!(
                    "UPDATE {table} SET status = 'purged', file_path = NULL, payload = '{{}}'
                     WHERE target_jid = ?1 AND status = '{status_col_done}'"
                ),
                params![j],
            )?;
            if table == "pending_sends" {
                r.pending_sends += n;
            } else {
                r.staged_sends += n;
            }
        }
    }
    Ok(r)
}

/// Exclude a chat and purge what was stored for it (audited). `jid` must be
/// normalised (`ident::normalize_recipient`).
pub fn exclude_chat(conn: &mut Connection, jid: &str, note: Option<&str>, actor: &str) -> Result<PurgeReport> {
    let jid = db::canonical_jid(conn, jid)?;
    // Overwrite deleted content on disk, not just unlink it.
    let previous_secure: i64 = conn.query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
    conn.execute_batch("PRAGMA secure_delete = ON;")?;
    let result = (|| -> Result<PurgeReport> {
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO excluded_chats (jid, note, added_at, added_by) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(jid) DO UPDATE SET note = COALESCE(excluded.note, excluded_chats.note)",
            params![jid, note, db::now(), actor],
        )?;
        let report = purge_chat_data(&tx, &jid)?;
        db::audit(&tx, actor, "exclude_chat", Some(&jid), None, "ok", &json!({ "purged": report }))?;
        tx.commit()?;
        Ok(report)
    })();
    if result.is_ok() {
        // Drop the deleted terms from the full-text index's segments and the WAL.
        let _ = conn.execute_batch("INSERT INTO messages_fts(messages_fts) VALUES ('optimize');");
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
    let _ = conn.execute_batch(&format!("PRAGMA secure_delete = {previous_secure};"));
    result
}

/// Remove an exclusion (audited). Purged data does not come back; new
/// messages are stored again from now on.
pub fn include_chat(conn: &Connection, jid: &str, actor: &str) -> Result<bool> {
    let canonical = db::canonical_jid(conn, jid)?;
    let mut removed = 0;
    for j in identities(conn, &canonical)? {
        removed += conn.execute("DELETE FROM excluded_chats WHERE jid = ?1", params![j])?;
    }
    if removed > 0 {
        db::audit(conn, actor, "include_chat", Some(&canonical), None, "ok", &json!({}))?;
    }
    Ok(removed > 0)
}

/// Delete purged files from disk (media and staged uploads). Safe to call
/// any time; the server also calls it periodically.
pub fn sweep_trash(conn: &Connection, media: &crate::media::MediaStore) -> Result<usize> {
    let rows: Vec<(String, String)> = {
        let mut stmt = conn.prepare("SELECT path, kind FROM media_trash")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut n = 0;
    for (path, kind) in rows {
        let removed = if kind == "staged" {
            media.remove_staged(&path);
            true
        } else {
            media.remove(&path).context("removing purged media").is_ok()
        };
        if removed {
            conn.execute("DELETE FROM media_trash WHERE path = ?1 AND kind = ?2", params![path, kind])?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keys;
    use crate::db::{NewMessage, insert_message};

    fn temp_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("access test master secret, at least 32 chars");
        let db = Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        (dir, db)
    }

    fn msg(chat: &str, id: &str, text: &str) -> NewMessage {
        NewMessage {
            chat_jid: chat.into(),
            id: id.into(),
            sender_jid: Some(chat.into()),
            ts: 100,
            kind: "text".into(),
            text: Some(text.into()),
            source: "live".into(),
            ..Default::default()
        }
    }

    const G: &str = "120363000000000001@g.us";
    const DM: &str = "972500000001@s.whatsapp.net";

    #[test]
    fn levels_and_checks() {
        let (_d, db) = temp_db();
        db.with(|c| {
            assert_eq!(check(c, G, Need::Read)?, Some(Denied::NotShared), "groups start unshared");
            assert_eq!(check(c, DM, Need::Write)?, None);
            assert_eq!(set_group_level(c, G, GroupLevel::Read, "t")?, GroupLevel::None);
            assert_eq!(check(c, G, Need::Read)?, None);
            assert_eq!(check(c, G, Need::Write)?, Some(Denied::ReadOnly));
            set_group_level(c, G, GroupLevel::ReadWrite, "t")?;
            assert_eq!(check(c, G, Need::Write)?, None);
            set_group_level(c, G, GroupLevel::None, "t")?;
            assert_eq!(check(c, G, Need::Read)?, Some(Denied::NotShared));
            assert!(set_group_level(c, DM, GroupLevel::Read, "t").is_err());
            let audit = db::recent_audit(c, 10)?;
            assert_eq!(audit.iter().filter(|a| a.action == "set_group_access").count(), 3);
            assert_eq!(GroupLevel::parse("read-write")?, GroupLevel::ReadWrite);
            assert!(GroupLevel::parse("admin").is_err());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn exclusion_purges_and_blocks_ingest() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(DM, "A", "secret words"))?;
            insert_message(c, &msg("972500000002@s.whatsapp.net", "B", "other words"))?;
            c.execute("UPDATE messages SET media_path = 'ab/abcdef.enc' WHERE id = 'A'", [])?;
            db::upsert_contact(c, &db::ContactUpdate { jid: DM.into(), push_name: Some("Secret".into()), ..Default::default() })?;
            db::insert_pending(c, &db::PendingSend {
                id: "p1".into(), created_at: db::now(), expires_at: db::now() + 60, actor: "a".into(),
                target_jid: DM.into(), kind: "text".into(), payload: "{\"text\":\"x\"}".into(),
                file_path: Some("f.enc".into()), status: "pending".into(), decided_at: None, result: None,
            })?;
            let report = exclude_chat(c, DM, Some("private"), "test")?;
            assert_eq!(report.messages, 1);
            assert_eq!(report.media_files, 1);
            assert_eq!(report.pending_sends, 1);
            assert!(report.contacts >= 1);
            assert!(db::get_chat(c, DM)?.is_none());
            assert!(db::get_contact(c, DM)?.is_none());
            let q = db::fts_query("secret", false).unwrap();
            let p = db::SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 5 };
            assert!(db::search_messages(c, &p)?.is_empty());
            let fts_rows: i64 = c.query_row("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'secret'", [], |r| r.get(0))?;
            assert_eq!(fts_rows, 0);
            let trash: i64 = c.query_row("SELECT count(*) FROM media_trash", [], |r| r.get(0))?;
            assert_eq!(trash, 2, "media file + staged approval file");
            assert_eq!(db::get_pending(c, "p1")?.unwrap().status, "purged");

            // New traffic (any source) and metadata are dropped.
            assert!(insert_message(c, &msg(DM, "C", "more"))?.is_none());
            assert!(insert_message(c, &NewMessage { source: "history".into(), ..msg(DM, "D", "old") })?.is_none());
            db::upsert_chat_name(c, DM, "Name")?;
            db::set_chat_meta(c, DM, Some(3), Some(false), Some(500))?;
            db::upsert_contact(c, &db::ContactUpdate { jid: DM.into(), push_name: Some("Again".into()), ..Default::default() })?;
            assert!(db::get_chat(c, DM)?.is_none());
            assert!(db::get_contact(c, DM)?.is_none());
            assert_eq!(check(c, DM, Need::Read)?, Some(Denied::NotShared));
            // Other chats are untouched.
            assert_eq!(db::list_chats(c, None, false, false, true, 10, 0)?.len(), 1);

            // Removing the exclusion lets new messages in again (old ones stay gone).
            assert!(include_chat(c, DM, "test")?);
            assert!(insert_message(c, &msg(DM, "E", "hello again"))?.is_some());
            assert_eq!(db::read_chat(c, DM, None, None, 10)?.len(), 1);
            let actions: Vec<_> = db::recent_audit(c, 10)?.into_iter().map(|a| a.action).collect();
            assert!(actions.contains(&"exclude_chat".to_string()) && actions.contains(&"include_chat".to_string()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn exclusion_purges_reactions_edits_labels_and_schedules() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(DM, "A", "first text"))?;
            db::apply_edit(c, DM, "A", "second text", db::now())?;
            db::apply_reaction(c, &db::NewReaction {
                chat_jid: DM.into(), target_id: "A".into(), reactor_jid: Some(DM.into()),
                emoji: "👍".into(), ts: db::now(), ..Default::default()
            })?;
            db::upsert_wa_label(c, "1", Some("Clients"), None, Some("custom"), false)?;
            db::set_wa_label_association(c, "1", DM, true)?;
            c.execute(
                "INSERT INTO scheduled_messages (id, created_at, actor, target_jid, payload, due_at, timezone, status, updated_at)
                 VALUES ('s1', 0, 'a', ?1, '{\"text\":\"later\"}', 9999999999, 'UTC', 'scheduled', 0)",
                params![DM],
            )?;
            let report = exclude_chat(c, DM, None, "test")?;
            assert_eq!(report.scheduled, 1);
            let count = |sql: &str| -> Result<i64> { Ok(c.query_row(sql, [], |r| r.get(0))?) };
            for t in ["reactions", "message_versions", "chat_labels", "pending_mutations"] {
                assert_eq!(count(&format!("SELECT count(*) FROM {t}"))?, 0, "{t}");
            }
            assert_eq!(count("SELECT count(*) FROM scheduled_messages WHERE payload = '{}' AND status = 'cancelled'")?, 1);

            // Later traffic for the chat is dropped, including edits for unknown messages.
            assert!(!db::apply_edit(c, DM, "Z", "text of an unknown message", db::now())?);
            assert!(!db::apply_revoke(c, DM, "Y", db::now())?);
            assert!(!db::apply_reaction(c, &db::NewReaction {
                chat_jid: DM.into(), target_id: "Z".into(), reactor_jid: Some(DM.into()),
                emoji: "❤️".into(), ts: db::now(), ..Default::default()
            })?);
            db::set_wa_label_association(c, "1", DM, true)?;
            db::set_wa_favorites(c, &[DM.into()])?;
            for t in ["reactions", "pending_mutations", "chat_labels"] {
                assert_eq!(count(&format!("SELECT count(*) FROM {t}"))?, 0, "{t} after exclusion");
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn exclusion_follows_lid_identity() {
        let (_d, db) = temp_db();
        const LID: &str = "123456789012345@lid";
        db.with(|c| {
            // Messages arrive under the LID before the mapping is known.
            insert_message(c, &msg(LID, "L1", "via lid"))?;
            exclude_chat(c, DM, None, "test")?;
            assert!(db::get_chat(c, LID)?.is_some(), "identity not known yet");
            // Once the mapping is learnt the data is purged and further LID traffic dropped.
            db::record_lid_mapping(c, "123456789012345", "972500000001")?;
            assert!(db::get_chat(c, DM)?.is_none());
            assert!(db::get_chat(c, LID)?.is_none());
            assert!(insert_message(c, &msg(LID, "L2", "again via lid"))?.is_none());
            assert!(is_excluded(c, LID)?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn listing_and_search_respect_access() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(DM, "A", "hello dm"))?;
            insert_message(c, &msg(G, "G", "hello group"))?;
            db::upsert_chat_name(c, G, "Reserve unit")?;
            db::set_group_participants(c, G, 42)?;
            let q = db::fts_query("hello", false).unwrap();
            let p = db::SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 5 };
            assert_eq!(db::search_messages(c, &p)?.len(), 1);
            assert_eq!(db::list_chats(c, None, false, false, true, 10, 0)?.len(), 1);
            set_group_level(c, G, GroupLevel::Read, "t")?;
            assert_eq!(db::search_messages(c, &p)?.len(), 2);
            assert_eq!(db::list_chats(c, None, false, false, true, 10, 0)?.len(), 2);
            let groups = list_groups(c, Some("reserve"))?;
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].participants, Some(42));
            assert_eq!(groups[0].level, GroupLevel::Read);
            assert_eq!(resolve_group(c, "reserve unit")?, G);
            assert_eq!(resolve_group(c, "Reserve")?, G);
            assert!(resolve_group(c, "nope-nope").is_err());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn legacy_switch_is_retired() {
        let (_d, db) = temp_db();
        db.with(|c| {
            db::kv_set(c, "groups_enabled", "1")?;
            retire_legacy_group_switch(c, Some(true))?;
            assert!(db::kv_get(c, "groups_enabled")?.is_none());
            assert_eq!(check(c, G, Need::Read)?, Some(Denied::NotShared), "no group access after migration");
            Ok(())
        })
        .unwrap();
    }
}
