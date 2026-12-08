//! SQL behind the insight tools (`awaiting_reply`, `chat_stats`,
//! `chat_digest`, cursor paging of `read_chat`) and stored summaries.
//!
//! Read access is decided by the caller and passed in as a [`ChatScope`];
//! every function here that can return data from more than one chat filters
//! through it.

use std::collections::HashSet;

use anyhow::{Result, bail};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::Serialize;

use super::{MESSAGE_COLS, MessageRow, message_from_row, now};

/// Which chats a read-only tool may see.
///
/// Built by the MCP layer from the account's access settings
/// ([`ChatScope::from_access`]: shared groups only, never excluded chats); the
/// in-memory twin of `access::readable_chat_sql`.
#[derive(Debug, Clone, Default)]
pub struct ChatScope {
    /// Group chats may be readable at all (false: no group is shared).
    pub groups: bool,
    /// When set, only these groups are readable (the ones shared with Claude).
    pub shared_groups: Option<HashSet<String>>,
    /// Chats Claude must not see, whatever their type.
    pub hidden: HashSet<String>,
}

impl ChatScope {
    /// Every direct chat, and every group when `groups` (tests).
    #[cfg(test)]
    pub fn new(groups: bool) -> Self {
        Self { groups, shared_groups: None, hidden: HashSet::new() }
    }

    /// Claude's scope from the account's access settings.
    pub fn from_access(conn: &Connection) -> Result<Self> {
        let set = |sql: &str| -> Result<HashSet<String>> {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<HashSet<_>>>()?;
            Ok(rows)
        };
        let shared = set("SELECT jid FROM group_access")?;
        Ok(Self { groups: !shared.is_empty(), shared_groups: Some(shared), hidden: set("SELECT jid FROM excluded_chats")? })
    }

    pub fn allows(&self, jid: &str) -> bool {
        if self.hidden.contains(jid) {
            return false;
        }
        if !crate::ident::is_group(jid) {
            return true;
        }
        self.groups && self.shared_groups.as_ref().is_none_or(|s| s.contains(jid))
    }
}

// ---------------------------------------------------------------------------
// awaiting_reply
// ---------------------------------------------------------------------------

pub struct AwaitingQuery<'a> {
    pub now: i64,
    /// Only chats whose first unanswered message is at least this old.
    pub min_wait: i64,
    /// Only chats with activity at or after this time.
    pub active_since: i64,
    pub include_groups: bool,
    pub include_archived: bool,
    /// The owner's own identities (phone digits, LID digits) to find
    /// `@mentions` in group messages.
    pub own_ids: &'a [String],
}

#[derive(Debug, Clone, Serialize)]
pub struct Awaiting {
    pub chat_jid: String,
    pub is_group: bool,
    pub archived: bool,
    pub unread: i64,
    /// The owner's latest message in the chat (any kind, reactions included).
    pub my_last: Option<i64>,
    /// First and latest of their messages since then (that need a reply).
    pub first_ts: i64,
    pub last_ts: i64,
    pub count: i64,
    pub last_kind: String,
    pub last_text: Option<String>,
    pub last_sender_jid: Option<String>,
    pub last_sender_name: Option<String>,
}

/// Chats where the other side wrote after the owner's last message.
///
/// Direct chats: every incoming message (reactions and deleted messages
/// excluded) after the owner's last message counts. Group chats: only
/// messages that quote one of the owner's messages or contain an `@mention`
/// of one of `own_ids` count. Sorted by waiting time, longest first.
pub fn awaiting_reply(conn: &Connection, q: &AwaitingQuery<'_>, scope: &ChatScope) -> Result<Vec<Awaiting>> {
    let candidates: Vec<(String, bool, bool, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT jid, is_group, archived, unread_count FROM chats
             WHERE last_message_at >= ?1 AND (?2 = 1 OR is_group = 0) AND (?3 = 1 OR archived = 0)",
        )?;
        stmt.query_map(params![q.active_since, q.include_groups, q.include_archived], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut my_last_stmt =
        conn.prepare_cached("SELECT max(ts) FROM messages WHERE chat_jid = ?1 AND from_me = 1")?;
    const THEIRS: &str = "m.chat_jid = ?1 AND m.from_me = 0 AND m.ts > ?2 AND m.kind != 'reaction' AND m.deleted = 0";
    let direct_agg = format!("SELECT count(*), min(m.ts), max(m.ts) FROM messages m WHERE {THEIRS}");
    let direct_last = format!(
        "SELECT m.kind, m.text, m.sender_jid, m.sender_name FROM messages m WHERE {THEIRS}
         ORDER BY m.ts DESC, m.rowid DESC LIMIT 1"
    );
    // Group: a reply to one of my messages, or an @mention of me.
    let mut group_cond = String::from(
        "(EXISTS (SELECT 1 FROM messages mine WHERE mine.chat_jid = m.chat_jid AND mine.id = m.quoted_id AND mine.from_me = 1)",
    );
    let needles: Vec<String> = q
        .own_ids
        .iter()
        .filter(|id| !id.is_empty())
        .map(|id| format!("@{id}"))
        .collect();
    for i in 0..needles.len() {
        group_cond.push_str(&format!(" OR instr(COALESCE(m.text, ''), ?{}) > 0", i + 3));
    }
    group_cond.push(')');
    let group_agg = format!("{direct_agg} AND {group_cond}");
    let group_last = format!(
        "SELECT m.kind, m.text, m.sender_jid, m.sender_name FROM messages m WHERE {THEIRS} AND {group_cond}
         ORDER BY m.ts DESC, m.rowid DESC LIMIT 1"
    );

    let mut out = Vec::new();
    for (jid, is_group, archived, unread) in candidates {
        if !scope.allows(&jid) {
            continue;
        }
        let my_last: Option<i64> = my_last_stmt.query_row(params![jid], |r| r.get(0))?;
        let mut args: Vec<Value> = vec![Value::Text(jid.clone()), Value::Integer(my_last.unwrap_or(i64::MIN))];
        let (agg_sql, last_sql) = if is_group {
            args.extend(needles.iter().map(|n| Value::Text(n.clone())));
            (&group_agg, &group_last)
        } else {
            (&direct_agg, &direct_last)
        };
        let (count, first, last): (i64, Option<i64>, Option<i64>) = conn
            .prepare_cached(agg_sql)?
            .query_row(params_from_iter(args.iter()), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let (Some(first_ts), Some(last_ts)) = (first, last) else { continue };
        if count == 0 || q.now - first_ts < q.min_wait {
            continue;
        }
        let (last_kind, last_text, last_sender_jid, last_sender_name) = conn
            .prepare_cached(last_sql)?
            .query_row(params_from_iter(args.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
        out.push(Awaiting {
            chat_jid: jid,
            is_group,
            archived,
            unread,
            my_last,
            first_ts,
            last_ts,
            count,
            last_kind,
            last_text,
            last_sender_jid,
            last_sender_name,
        });
    }
    out.sort_by(|a, b| a.first_ts.cmp(&b.first_ts).then_with(|| a.chat_jid.cmp(&b.chat_jid)));
    Ok(out)
}

/// The owner's own identities as JID user parts (phone digits and, when
/// known, the LID), used to recognise `@mentions`.
pub fn own_ids(conn: &Connection, phone: Option<&str>) -> Result<Vec<String>> {
    let phone: Option<String> = match phone.filter(|p| !p.is_empty()) {
        Some(p) => Some(p.to_string()),
        None => conn
            .query_row(
                "SELECT sender_jid FROM messages WHERE from_me = 1 AND sender_jid LIKE '%@s.whatsapp.net'
                 ORDER BY ts DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|j| j.split('@').next().map(str::to_string)),
    };
    let mut ids = Vec::new();
    if let Some(p) = phone {
        let mut stmt = conn.prepare("SELECT lid FROM lid_map WHERE pn = ?1")?;
        let lids = stmt
            .query_map(params![p], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ids.push(p);
        ids.extend(lids);
    }
    Ok(ids)
}

// ---------------------------------------------------------------------------
// chat_stats
// ---------------------------------------------------------------------------

/// Stream `(chat_jid, from_me, ts)` of all messages in `[from, to]`
/// (reactions excluded), ordered by chat then time, so callers can follow
/// turn changes per chat without holding everything in memory.
pub fn for_each_stat_row(
    conn: &Connection,
    from: i64,
    to: i64,
    chat: Option<&str>,
    mut f: impl FnMut(&str, bool, i64),
) -> Result<()> {
    let mut stmt = conn.prepare_cached(
        "SELECT chat_jid, from_me, ts FROM messages
         WHERE ts >= ?1 AND ts <= ?2 AND (?3 IS NULL OR chat_jid = ?3) AND kind != 'reaction'
         ORDER BY chat_jid, ts, rowid",
    )?;
    let mut rows = stmt.query(params![from, to, chat])?;
    while let Some(r) = rows.next()? {
        let jid = r.get_ref(0)?.as_str()?;
        f(jid, r.get(1)?, r.get(2)?);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// chat_digest
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct DigestChat {
    pub jid: String,
    pub count: i64,
    pub last_ts: i64,
}

/// Chats with messages in `[from, to]`, most recently active first (ties by
/// JID), so the order is stable for a fixed window.
pub fn digest_chats(
    conn: &Connection,
    from: i64,
    to: i64,
    chat: Option<&str>,
    reactions: bool,
    scope: &ChatScope,
) -> Result<Vec<DigestChat>> {
    let mut stmt = conn.prepare_cached(
        "SELECT chat_jid, count(*), max(ts) FROM messages
         WHERE ts >= ?1 AND ts <= ?2 AND (?3 IS NULL OR chat_jid = ?3) AND (?4 = 1 OR kind != 'reaction')
         GROUP BY chat_jid",
    )?;
    let mut out = stmt
        .query_map(params![from, to, chat, reactions], |r| {
            Ok(DigestChat { jid: r.get(0)?, count: r.get(1)?, last_ts: r.get(2)? })
        })?
        .filter(|c| c.as_ref().map(|c| scope.allows(&c.jid)).unwrap_or(true))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    out.sort_by(|a, b| b.last_ts.cmp(&a.last_ts).then_with(|| a.jid.cmp(&b.jid)));
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct Quoted {
    pub from_me: bool,
    pub kind: String,
    pub text: Option<String>,
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DigestMsg {
    pub rowid: i64,
    pub ts: i64,
    pub from_me: bool,
    pub sender_jid: Option<String>,
    /// Best known name of the sender (address book, then profile name).
    pub sender_name: Option<String>,
    pub kind: String,
    pub text: Option<String>,
    pub edited: bool,
    pub deleted: bool,
    /// The quoted (replied-to / reacted-to) message, when stored.
    pub quoted: Option<Quoted>,
    /// Voice-message transcript, when the transcription feature stored one.
    pub transcript: Option<String>,
}

/// Columns that may hold a voice transcript, checked in order. Integration
/// hook for voice transcription: when its migration adds one of these
/// columns to `messages`, digests show the transcript automatically.
const TRANSCRIPT_COLUMNS: &[&str] = &["transcript", "transcription", "voice_transcript"];

/// SQL expression for a message's transcript (`NULL` if none is stored).
pub fn transcript_expr(conn: &Connection) -> Result<String> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM pragma_table_info('messages') WHERE name = ?1")?;
    for col in TRANSCRIPT_COLUMNS {
        if stmt.exists(params![col])? {
            return Ok(format!("m.{col}"));
        }
    }
    Ok("NULL".into())
}

/// Messages of one chat in `[from, to]` strictly after position `after`
/// (`(ts, rowid)`), oldest first.
#[allow(clippy::too_many_arguments)]
pub fn digest_messages(
    conn: &Connection,
    chat: &str,
    from: i64,
    to: i64,
    after: (i64, i64),
    reactions: bool,
    transcript: &str,
    limit: i64,
) -> Result<Vec<DigestMsg>> {
    let sql = format!(
        "SELECT m.rowid, m.ts, m.from_me, m.sender_jid,
                COALESCE(ct.full_name, ct.first_name, ct.business_name, ct.push_name, m.sender_name),
                m.kind, m.text, m.edited, m.deleted, q.from_me, q.kind, q.text, q.deleted, {transcript}
         FROM messages m
         LEFT JOIN contacts ct ON ct.jid = m.sender_jid
         LEFT JOIN messages q ON m.quoted_id IS NOT NULL AND q.chat_jid = m.chat_jid AND q.id = m.quoted_id
         WHERE m.chat_jid = ?1 AND m.ts >= ?2 AND m.ts <= ?3 AND (m.ts, m.rowid) > (?4, ?5)
           AND (?6 = 1 OR m.kind != 'reaction')
         ORDER BY m.ts, m.rowid LIMIT ?7"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt
        .query_map(params![chat, from, to, after.0, after.1, reactions, limit], |r| {
            let q_kind: Option<String> = r.get(10)?;
            Ok(DigestMsg {
                rowid: r.get(0)?,
                ts: r.get(1)?,
                from_me: r.get(2)?,
                sender_jid: r.get(3)?,
                sender_name: r.get(4)?,
                kind: r.get(5)?,
                text: r.get(6)?,
                edited: r.get(7)?,
                deleted: r.get(8)?,
                quoted: match q_kind {
                    Some(kind) => Some(Quoted {
                        from_me: r.get(9)?,
                        kind,
                        text: r.get(11)?,
                        deleted: r.get(12)?,
                    }),
                    None => None,
                },
                transcript: r.get::<_, Option<String>>(13)?.filter(|t| !t.trim().is_empty()),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// read_chat cursor paging
// ---------------------------------------------------------------------------

/// Like [`super::read_chat`], but paging back from an exact `(ts, rowid)`
/// position so messages sharing a timestamp are never skipped.
pub fn read_chat_before(
    conn: &Connection,
    chat_jid: &str,
    before: (i64, i64),
    after_ts: Option<i64>,
    limit: i64,
) -> Result<Vec<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS} FROM messages m
         WHERE m.chat_jid = ?1 AND (m.ts, m.rowid) < (?2, ?3) AND (?4 IS NULL OR m.ts > ?4)
         ORDER BY m.ts DESC, m.rowid DESC LIMIT ?5"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt
        .query_map(params![chat_jid, before.0, before.1, after_ts, limit], message_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.reverse();
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Stored summaries
// ---------------------------------------------------------------------------

pub const MAX_SUMMARY_CHARS: usize = 20_000;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_TAGS: usize = 20;

#[derive(Debug, Clone, Default)]
pub struct NewSummary {
    pub chat_jid: Option<String>,
    pub period_from: Option<i64>,
    pub period_to: Option<i64>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SummaryRow {
    pub id: i64,
    pub chat_jid: Option<String>,
    pub period_from: Option<i64>,
    pub period_to: Option<i64>,
    pub title: String,
    pub body: String,
    /// Normalised tags, space separated.
    pub tags: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub created_by: String,
}

/// Lower-case, `#`-less, dash-joined tags; duplicates and empties dropped.
pub fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t: String = t
            .trim()
            .trim_start_matches('#')
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("-")
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
            .take(40)
            .collect();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Insert a summary, or replace summary `id` (returns its id).
pub fn save_summary(conn: &Connection, id: Option<i64>, s: &NewSummary) -> Result<i64> {
    if s.title.trim().is_empty() || s.body.trim().is_empty() {
        bail!("title and text are required");
    }
    if s.title.chars().count() > MAX_TITLE_CHARS {
        bail!("title is too long (max {MAX_TITLE_CHARS} characters)");
    }
    if s.body.chars().count() > MAX_SUMMARY_CHARS {
        bail!("text is too long (max {MAX_SUMMARY_CHARS} characters)");
    }
    let tags = normalize_tags(&s.tags);
    if tags.len() > MAX_TAGS {
        bail!("too many tags (max {MAX_TAGS})");
    }
    if let (Some(f), Some(t)) = (s.period_from, s.period_to)
        && f > t
    {
        bail!("period start is after its end");
    }
    let tags = tags.join(" ");
    let ts = now();
    match id {
        Some(id) => {
            let n = conn.execute(
                "UPDATE summaries SET chat_jid = ?2, period_from = ?3, period_to = ?4, title = ?5, body = ?6,
                    tags = ?7, updated_at = ?8, created_by = ?9
                 WHERE id = ?1",
                params![id, s.chat_jid, s.period_from, s.period_to, s.title.trim(), s.body.trim(), tags, ts, s.created_by],
            )?;
            if n == 0 {
                bail!("no stored summary with id {id}");
            }
            Ok(id)
        }
        None => {
            conn.execute(
                "INSERT INTO summaries (chat_jid, period_from, period_to, title, body, tags, created_at, updated_at, created_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)",
                params![s.chat_jid, s.period_from, s.period_to, s.title.trim(), s.body.trim(), tags, ts, s.created_by],
            )?;
            Ok(conn.last_insert_rowid())
        }
    }
}

const SUMMARY_COLS: &str =
    "s.id, s.chat_jid, s.period_from, s.period_to, s.title, s.body, s.tags, s.created_at, s.updated_at, s.created_by";

fn summary_from_row(r: &Row<'_>) -> rusqlite::Result<SummaryRow> {
    Ok(SummaryRow {
        id: r.get(0)?,
        chat_jid: r.get(1)?,
        period_from: r.get(2)?,
        period_to: r.get(3)?,
        title: r.get(4)?,
        body: r.get(5)?,
        tags: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        created_by: r.get(9)?,
    })
}

#[derive(Debug, Default)]
pub struct SummaryFilter<'a> {
    pub ids: &'a [i64],
    pub chat_jid: Option<&'a str>,
    /// Summaries whose period overlaps `[from, to]` (a summary without a
    /// period counts as covering the time it was written).
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// All of these tags (normalised).
    pub tags: &'a [String],
    /// Safe FTS5 query (from [`super::fts_query`]).
    pub fts: Option<&'a str>,
    pub limit: i64,
}

/// Stored summaries matching `f` that `scope` allows (cross-chat summaries
/// are always visible). Best match first with a query, else newest first.
pub fn find_summaries(conn: &Connection, f: &SummaryFilter<'_>, scope: &ChatScope) -> Result<Vec<SummaryRow>> {
    let mut sql = format!("SELECT {SUMMARY_COLS} FROM summaries s");
    let mut args: Vec<Value> = Vec::new();
    let mut conds: Vec<String> = Vec::new();
    if let Some(q) = f.fts {
        sql.push_str(" JOIN summaries_fts ON summaries_fts.rowid = s.id");
        args.push(Value::Text(q.to_string()));
        conds.push(format!("summaries_fts MATCH ?{}", args.len()));
    }
    if !f.ids.is_empty() {
        let list = f.ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        conds.push(format!("s.id IN ({list})"));
    }
    if let Some(c) = f.chat_jid {
        args.push(Value::Text(c.to_string()));
        conds.push(format!("s.chat_jid = ?{}", args.len()));
    }
    if let Some(from) = f.from {
        args.push(Value::Integer(from));
        conds.push(format!("COALESCE(s.period_to, s.created_at) >= ?{}", args.len()));
    }
    if let Some(to) = f.to {
        args.push(Value::Integer(to));
        conds.push(format!("COALESCE(s.period_from, s.created_at) <= ?{}", args.len()));
    }
    for t in f.tags {
        args.push(Value::Text(format!("% {t} %")));
        conds.push(format!("(' ' || s.tags || ' ') LIKE ?{}", args.len()));
    }
    if !conds.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&conds.join(" AND "));
    }
    sql.push_str(if f.fts.is_some() { " ORDER BY rank, s.id DESC" } else { " ORDER BY s.created_at DESC, s.id DESC" });
    sql.push_str(" LIMIT 2000");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(args.iter()), summary_from_row)?
        .filter(|s| {
            s.as_ref()
                .map(|s| s.chat_jid.as_deref().is_none_or(|j| scope.allows(j)))
                .unwrap_or(true)
        })
        .take(f.limit.max(0) as usize)
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Latest summaries, for the admin dashboard.
pub fn recent_summaries(conn: &Connection, limit: i64) -> Result<Vec<SummaryRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SUMMARY_COLS} FROM summaries s ORDER BY s.created_at DESC, s.id DESC LIMIT ?1"
    ))?;
    let rows = stmt
        .query_map(params![limit], summary_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}
