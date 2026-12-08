//! Encrypted (SQLCipher) application database: messages with an FTS5 index,
//! chats, contacts, OAuth state, audit log, approvals and the allowlist.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

use crate::crypto::{Key32, sqlcipher_key_pragma};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const MIGRATIONS: &[&str] = &[
    // v1
    r#"
    CREATE TABLE chats (
        jid TEXT PRIMARY KEY,
        name TEXT,
        is_group INTEGER NOT NULL DEFAULT 0,
        pn_jid TEXT,
        last_message_at INTEGER,
        last_message_preview TEXT,
        unread_count INTEGER NOT NULL DEFAULT 0,
        archived INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX chats_last ON chats(last_message_at DESC);

    CREATE TABLE contacts (
        jid TEXT PRIMARY KEY,
        phone TEXT,
        lid TEXT,
        push_name TEXT,
        full_name TEXT,
        first_name TEXT,
        business_name TEXT,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX contacts_phone ON contacts(phone);
    CREATE INDEX contacts_lid ON contacts(lid);

    CREATE TABLE messages (
        rowid INTEGER PRIMARY KEY,
        chat_jid TEXT NOT NULL,
        id TEXT NOT NULL,
        sender_jid TEXT,
        sender_name TEXT,
        from_me INTEGER NOT NULL,
        ts INTEGER NOT NULL,
        kind TEXT NOT NULL,
        text TEXT,
        quoted_id TEXT,
        media_mime TEXT,
        media_file_name TEXT,
        media_size INTEGER,
        media_status TEXT,
        media_path TEXT,
        media_sha256 TEXT,
        media_error TEXT,
        raw BLOB,
        is_read INTEGER NOT NULL DEFAULT 0,
        edited INTEGER NOT NULL DEFAULT 0,
        deleted INTEGER NOT NULL DEFAULT 0,
        source TEXT NOT NULL,
        UNIQUE(chat_jid, id)
    );
    CREATE INDEX messages_chat_ts ON messages(chat_jid, ts);
    CREATE INDEX messages_id ON messages(id);
    CREATE INDEX messages_sender ON messages(sender_jid);
    CREATE INDEX messages_media_pending ON messages(media_status) WHERE media_status = 'pending';

    CREATE VIRTUAL TABLE messages_fts USING fts5(
        text, sender_name,
        content='messages', content_rowid='rowid',
        tokenize='unicode61 remove_diacritics 2'
    );
    CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
        INSERT INTO messages_fts(rowid, text, sender_name) VALUES (new.rowid, new.text, new.sender_name);
    END;
    CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name) VALUES ('delete', old.rowid, old.text, old.sender_name);
    END;
    CREATE TRIGGER messages_au AFTER UPDATE OF text, sender_name ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name) VALUES ('delete', old.rowid, old.text, old.sender_name);
        INSERT INTO messages_fts(rowid, text, sender_name) VALUES (new.rowid, new.text, new.sender_name);
    END;

    CREATE TABLE oauth_clients (
        client_id TEXT PRIMARY KEY,
        secret_hash TEXT,
        client_name TEXT,
        redirect_uris TEXT NOT NULL,
        auth_method TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
    );
    CREATE TABLE oauth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        scope TEXT,
        resource TEXT,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE oauth_tokens (
        token_hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        client_id TEXT NOT NULL,
        scope TEXT,
        resource TEXT,
        family_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX oauth_tokens_family ON oauth_tokens(family_id);
    CREATE INDEX oauth_tokens_client ON oauth_tokens(client_id);

    CREATE TABLE admin_sessions (
        id_hash TEXT PRIMARY KEY,
        csrf TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    );

    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        message_id TEXT,
        status TEXT NOT NULL,
        detail TEXT
    );
    CREATE INDEX audit_ts ON audit_log(ts);

    CREATE TABLE pending_sends (
        id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        target_jid TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL,
        file_path TEXT,
        status TEXT NOT NULL,
        decided_at INTEGER,
        result TEXT
    );

    CREATE TABLE allowlist (
        jid TEXT PRIMARY KEY,
        note TEXT,
        added_at INTEGER NOT NULL,
        added_by TEXT NOT NULL
    );

    CREATE TABLE kv (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
    );
    "#,
];

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Db {
    pub fn open(path: &Path, key: &Key32) -> Result<Self> {
        let conn = open_connection(path, key)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let mut conn = self.lock();
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)
                .with_context(|| format!("applying migration v{}", i + 1))?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run blocking database work off the async runtime.
    pub async fn call<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Connection) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard)
        })
        .await
        .context("database task panicked")?
    }

    /// Synchronous access for CLI commands and tests.
    pub fn with<R>(&self, f: impl FnOnce(&mut Connection) -> Result<R>) -> Result<R> {
        f(&mut self.lock())
    }

    pub async fn ping(&self) -> Result<()> {
        self.call(|c| {
            c.query_row("SELECT 1", [], |_| Ok(()))?;
            Ok(())
        })
        .await
    }
}

pub fn open_connection(path: &Path, key: &Key32) -> Result<Connection> {
    let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    conn.execute_batch(&sqlcipher_key_pragma(key))?;
    let cipher: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .optional()?;
    if cipher.is_none() {
        bail!("SQLite was built without SQLCipher; refusing to store data unencrypted");
    }
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|_| {
            anyhow::anyhow!(
                "cannot decrypt {}: wrong database key or not a whatsapp-mcp database",
                path.display()
            )
        })?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 10000;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(conn)
}

/// `sqlcipher_export` into a fresh file keyed with `key`.
pub fn export_encrypted(conn: &Connection, dest: &Path, key: &Key32) -> Result<()> {
    if dest.exists() {
        bail!("{} already exists", dest.display());
    }
    let hex = zeroize::Zeroizing::new(hex::encode(key.0));
    let dest_str = dest.to_str().context("non-UTF-8 backup path")?;
    conn.execute(
        &format!("ATTACH DATABASE ?1 AS backup KEY \"x'{}'\"", hex.as_str()),
        params![dest_str],
    )?;
    let result = conn
        .query_row("SELECT sqlcipher_export('backup')", [], |_| Ok(()))
        .and_then(|_| {
            let v: i64 = conn.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
            conn.execute_batch(&format!("PRAGMA backup.user_version = {v};"))
        });
    conn.execute_batch("DETACH DATABASE backup")?;
    result?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Messages, chats, contacts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct NewMessage {
    pub chat_jid: String,
    pub id: String,
    pub sender_jid: Option<String>,
    pub sender_name: Option<String>,
    pub from_me: bool,
    pub ts: i64,
    pub kind: String,
    pub text: Option<String>,
    pub quoted_id: Option<String>,
    pub media_mime: Option<String>,
    pub media_file_name: Option<String>,
    pub media_size: Option<i64>,
    /// `pending` when media should be downloaded, `skipped`/`too_large` otherwise.
    pub media_status: Option<String>,
    pub raw: Option<Vec<u8>>,
    pub is_read: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageRow {
    pub rowid: i64,
    pub chat_jid: String,
    pub id: String,
    pub sender_jid: Option<String>,
    pub sender_name: Option<String>,
    pub from_me: bool,
    pub ts: i64,
    pub kind: String,
    pub text: Option<String>,
    pub quoted_id: Option<String>,
    pub media_mime: Option<String>,
    pub media_file_name: Option<String>,
    pub media_size: Option<i64>,
    pub media_status: Option<String>,
    pub media_path: Option<String>,
    pub media_error: Option<String>,
    pub is_read: bool,
    pub edited: bool,
    pub deleted: bool,
    pub snippet: Option<String>,
}

const MESSAGE_COLS: &str = "m.rowid, m.chat_jid, m.id, m.sender_jid, m.sender_name, m.from_me, m.ts, \
    m.kind, m.text, m.quoted_id, m.media_mime, m.media_file_name, m.media_size, m.media_status, \
    m.media_path, m.media_error, m.is_read, m.edited, m.deleted";

fn message_from_row(r: &Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        rowid: r.get(0)?,
        chat_jid: r.get(1)?,
        id: r.get(2)?,
        sender_jid: r.get(3)?,
        sender_name: r.get(4)?,
        from_me: r.get(5)?,
        ts: r.get(6)?,
        kind: r.get(7)?,
        text: r.get(8)?,
        quoted_id: r.get(9)?,
        media_mime: r.get(10)?,
        media_file_name: r.get(11)?,
        media_size: r.get(12)?,
        media_status: r.get(13)?,
        media_path: r.get(14)?,
        media_error: r.get(15)?,
        is_read: r.get(16)?,
        edited: r.get(17)?,
        deleted: r.get(18)?,
        snippet: None,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatRow {
    pub jid: String,
    pub name: Option<String>,
    pub is_group: bool,
    pub pn_jid: Option<String>,
    pub last_message_at: Option<i64>,
    pub last_message_preview: Option<String>,
    pub unread_count: i64,
    pub archived: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContactRow {
    pub jid: String,
    pub phone: Option<String>,
    pub lid: Option<String>,
    pub push_name: Option<String>,
    pub full_name: Option<String>,
    pub first_name: Option<String>,
    pub business_name: Option<String>,
}

/// Insert a message (idempotent on `(chat_jid, id)`) and update the chat summary.
/// Returns the new rowid, or `None` if the message was already stored.
pub fn insert_message(conn: &Connection, m: &NewMessage) -> Result<Option<i64>> {
    let inserted = conn.execute(
        "INSERT INTO messages (chat_jid, id, sender_jid, sender_name, from_me, ts, kind, text, quoted_id,
            media_mime, media_file_name, media_size, media_status, raw, is_read, source)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(chat_jid, id) DO NOTHING",
        params![
            m.chat_jid,
            m.id,
            m.sender_jid,
            m.sender_name,
            m.from_me,
            m.ts,
            m.kind,
            m.text,
            m.quoted_id,
            m.media_mime,
            m.media_file_name,
            m.media_size,
            m.media_status,
            m.raw,
            m.is_read,
            m.source,
        ],
    )? > 0;
    if !inserted {
        return Ok(None);
    }
    let rowid = conn.last_insert_rowid();
    {
        let preview = preview_of(m);
        let unread_inc = i64::from(!m.from_me && !m.is_read && m.source != "history");
        conn.execute(
            "INSERT INTO chats (jid, is_group, last_message_at, last_message_preview, unread_count, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(jid) DO UPDATE SET
                last_message_preview = CASE WHEN excluded.last_message_at >= COALESCE(chats.last_message_at, 0)
                    THEN excluded.last_message_preview ELSE chats.last_message_preview END,
                last_message_at = MAX(COALESCE(chats.last_message_at, 0), excluded.last_message_at),
                unread_count = chats.unread_count + ?5,
                updated_at = excluded.updated_at",
            params![
                m.chat_jid,
                m.chat_jid.ends_with("@g.us"),
                m.ts,
                preview,
                unread_inc,
                now()
            ],
        )?;
    }
    Ok(Some(rowid))
}

fn preview_of(m: &NewMessage) -> String {
    let body = m.text.as_deref().unwrap_or("");
    let mut p = if m.kind == "text" {
        body.to_string()
    } else if body.is_empty() {
        format!("[{}]", m.kind)
    } else {
        format!("[{}] {}", m.kind, body)
    };
    if p.chars().count() > 120 {
        p = p.chars().take(119).collect::<String>() + "…";
    }
    p
}

pub fn apply_edit(conn: &Connection, chat_jid: &str, id: &str, new_text: &str) -> Result<()> {
    conn.execute(
        "UPDATE messages SET text = ?3, edited = 1 WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id, new_text],
    )?;
    Ok(())
}

pub fn apply_revoke(conn: &Connection, chat_jid: &str, id: &str) -> Result<()> {
    conn.execute(
        "UPDATE messages SET deleted = 1, text = NULL WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id],
    )?;
    Ok(())
}

pub fn upsert_chat_name(conn: &Connection, jid: &str, name: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO chats (jid, name, is_group, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(jid) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
        params![jid, name, jid.ends_with("@g.us"), now()],
    )?;
    Ok(())
}

pub fn set_chat_meta(
    conn: &Connection,
    jid: &str,
    unread: Option<i64>,
    archived: Option<bool>,
    last_ts: Option<i64>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO chats (jid, is_group, unread_count, archived, last_message_at, updated_at)
         VALUES (?1, ?2, COALESCE(?3, 0), COALESCE(?4, 0), ?5, ?6)
         ON CONFLICT(jid) DO UPDATE SET
            unread_count = COALESCE(?3, chats.unread_count),
            archived = COALESCE(?4, chats.archived),
            last_message_at = MAX(COALESCE(chats.last_message_at, 0), COALESCE(?5, 0)),
            updated_at = ?6",
        params![jid, jid.ends_with("@g.us"), unread, archived, last_ts, now()],
    )?;
    Ok(())
}

pub fn set_chat_pn(conn: &Connection, jid: &str, pn_jid: &str) -> Result<()> {
    conn.execute(
        "UPDATE chats SET pn_jid = ?2 WHERE jid = ?1 AND (pn_jid IS NULL OR pn_jid != ?2)",
        params![jid, pn_jid],
    )?;
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub struct ContactUpdate {
    pub jid: String,
    pub phone: Option<String>,
    pub lid: Option<String>,
    pub push_name: Option<String>,
    pub full_name: Option<String>,
    pub first_name: Option<String>,
    pub business_name: Option<String>,
}

pub fn upsert_contact(conn: &Connection, c: &ContactUpdate) -> Result<()> {
    conn.execute(
        "INSERT INTO contacts (jid, phone, lid, push_name, full_name, first_name, business_name, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(jid) DO UPDATE SET
            phone = COALESCE(excluded.phone, contacts.phone),
            lid = COALESCE(excluded.lid, contacts.lid),
            push_name = COALESCE(excluded.push_name, contacts.push_name),
            full_name = COALESCE(excluded.full_name, contacts.full_name),
            first_name = COALESCE(excluded.first_name, contacts.first_name),
            business_name = COALESCE(excluded.business_name, contacts.business_name),
            updated_at = excluded.updated_at",
        params![
            c.jid,
            c.phone,
            c.lid,
            c.push_name.as_deref().filter(|s| !s.is_empty()),
            c.full_name.as_deref().filter(|s| !s.is_empty()),
            c.first_name.as_deref().filter(|s| !s.is_empty()),
            c.business_name.as_deref().filter(|s| !s.is_empty()),
            now()
        ],
    )?;
    Ok(())
}

fn contact_from_row(r: &Row<'_>) -> rusqlite::Result<ContactRow> {
    Ok(ContactRow {
        jid: r.get(0)?,
        phone: r.get(1)?,
        lid: r.get(2)?,
        push_name: r.get(3)?,
        full_name: r.get(4)?,
        first_name: r.get(5)?,
        business_name: r.get(6)?,
    })
}

pub fn get_contact(conn: &Connection, jid: &str) -> Result<Option<ContactRow>> {
    Ok(conn
        .query_row(
            "SELECT jid, phone, lid, push_name, full_name, first_name, business_name FROM contacts
             WHERE jid = ?1 OR lid = ?1 ORDER BY (jid = ?1) DESC LIMIT 1",
            params![jid],
            contact_from_row,
        )
        .optional()?)
}

pub fn search_contacts(conn: &Connection, query: &str, limit: i64) -> Result<Vec<ContactRow>> {
    let like = format!("%{}%", escape_like(query.trim()));
    let digits: String = query.chars().filter(char::is_ascii_digit).collect();
    let digits_like = if digits.len() >= 3 {
        format!("%{digits}%")
    } else {
        "\u{0}".to_string()
    };
    let mut stmt = conn.prepare(
        "SELECT jid, phone, lid, push_name, full_name, first_name, business_name FROM contacts
         WHERE full_name LIKE ?1 ESCAPE '\\' OR first_name LIKE ?1 ESCAPE '\\'
            OR push_name LIKE ?1 ESCAPE '\\' OR business_name LIKE ?1 ESCAPE '\\'
            OR phone LIKE ?2 OR jid LIKE ?2
         ORDER BY (full_name IS NULL), full_name, push_name LIMIT ?3",
    )?;
    let rows = stmt
        .query_map(params![like, digits_like, limit], contact_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

fn chat_from_row(r: &Row<'_>) -> rusqlite::Result<ChatRow> {
    Ok(ChatRow {
        jid: r.get(0)?,
        name: r.get(1)?,
        is_group: r.get(2)?,
        pn_jid: r.get(3)?,
        last_message_at: r.get(4)?,
        last_message_preview: r.get(5)?,
        unread_count: r.get(6)?,
        archived: r.get(7)?,
    })
}

/// Chats ordered by recency. The display name falls back to the contact's name.
pub fn list_chats(
    conn: &Connection,
    query: Option<&str>,
    unread_only: bool,
    include_archived: bool,
    include_groups: bool,
    limit: i64,
    offset: i64,
) -> Result<Vec<ChatRow>> {
    let like = query.map(|q| format!("%{}%", escape_like(q.trim())));
    let mut stmt = conn.prepare(
        "SELECT c.jid,
                COALESCE(c.name, ct.full_name, ct.first_name, ct.business_name, ct.push_name,
                         ctp.full_name, ctp.first_name, ctp.business_name, ctp.push_name),
                c.is_group, c.pn_jid, c.last_message_at, c.last_message_preview, c.unread_count, c.archived
         FROM chats c
         LEFT JOIN contacts ct ON ct.jid = c.jid
         LEFT JOIN contacts ctp ON ctp.jid = c.pn_jid
         WHERE (?1 IS NULL OR c.name LIKE ?1 ESCAPE '\\' OR ct.full_name LIKE ?1 ESCAPE '\\'
                OR ct.push_name LIKE ?1 ESCAPE '\\' OR ctp.full_name LIKE ?1 ESCAPE '\\'
                OR ctp.push_name LIKE ?1 ESCAPE '\\' OR c.jid LIKE ?1 ESCAPE '\\'
                OR c.pn_jid LIKE ?1 ESCAPE '\\')
           AND (?2 = 0 OR c.unread_count > 0)
           AND (?3 = 1 OR c.archived = 0)
           AND (?6 = 1 OR c.is_group = 0)
           AND c.last_message_at IS NOT NULL
         ORDER BY c.last_message_at DESC
         LIMIT ?4 OFFSET ?5",
    )?;
    let rows = stmt
        .query_map(
            params![like, unread_only, include_archived, limit, offset, include_groups],
            chat_from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_chat(conn: &Connection, jid: &str) -> Result<Option<ChatRow>> {
    Ok(conn
        .query_row(
            "SELECT c.jid,
                    COALESCE(c.name, ct.full_name, ct.first_name, ct.business_name, ct.push_name,
                             ctp.full_name, ctp.first_name, ctp.business_name, ctp.push_name),
                    c.is_group, c.pn_jid, c.last_message_at, c.last_message_preview, c.unread_count, c.archived
             FROM chats c
             LEFT JOIN contacts ct ON ct.jid = c.jid
             LEFT JOIN contacts ctp ON ctp.jid = c.pn_jid
             WHERE c.jid = ?1 OR c.pn_jid = ?1
             ORDER BY (c.jid = ?1) DESC LIMIT 1",
            params![jid],
            chat_from_row,
        )
        .optional()?)
}

/// Messages of a chat, newest first in the query, returned oldest-first.
pub fn read_chat(
    conn: &Connection,
    chat_jid: &str,
    before_ts: Option<i64>,
    after_ts: Option<i64>,
    limit: i64,
) -> Result<Vec<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS} FROM messages m
         WHERE m.chat_jid = ?1 AND (?2 IS NULL OR m.ts < ?2) AND (?3 IS NULL OR m.ts > ?3)
         ORDER BY m.ts DESC, m.rowid DESC LIMIT ?4"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt
        .query_map(params![chat_jid, before_ts, after_ts, limit], message_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.reverse();
    Ok(rows)
}

pub fn get_message(conn: &Connection, chat_jid: Option<&str>, id: &str) -> Result<Option<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS} FROM messages m WHERE m.id = ?1 AND (?2 IS NULL OR m.chat_jid = ?2)
         ORDER BY m.ts DESC LIMIT 1"
    );
    Ok(conn
        .query_row(&sql, params![id, chat_jid], message_from_row)
        .optional()?)
}

pub fn get_message_raw(conn: &Connection, rowid: i64) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT raw FROM messages WHERE rowid = ?1", params![rowid], |r| r.get(0))
        .optional()?
        .flatten())
}

pub struct SearchParams<'a> {
    pub fts_query: &'a str,
    pub chat_jid: Option<&'a str>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub include_groups: bool,
    pub limit: i64,
}

pub fn search_messages(conn: &Connection, p: &SearchParams<'_>) -> Result<Vec<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS}, snippet(messages_fts, 0, '«', '»', '…', 16)
         FROM messages_fts JOIN messages m ON m.rowid = messages_fts.rowid
         WHERE messages_fts MATCH ?1
           AND (?2 IS NULL OR m.chat_jid = ?2)
           AND (?3 IS NULL OR m.ts >= ?3)
           AND (?4 IS NULL OR m.ts <= ?4)
           AND m.deleted = 0
           AND (?6 = 1 OR m.chat_jid NOT LIKE '%@g.us')
         ORDER BY rank LIMIT ?5"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(
            params![p.fts_query, p.chat_jid, p.from_ts, p.to_ts, p.limit, p.include_groups],
            |r| {
                let mut m = message_from_row(r)?;
                m.snippet = r.get(19)?;
                Ok(m)
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Turn free text into a safe FTS5 query: every term is quoted (so FTS syntax
/// characters are literal); a trailing `*` keeps prefix matching.
pub fn fts_query(input: &str, any: bool) -> Option<String> {
    let terms: Vec<String> = input
        .split_whitespace()
        .filter_map(|t| {
            let prefix = t.ends_with('*');
            let core = t.trim_end_matches('*');
            if core.is_empty() {
                return None;
            }
            let quoted = format!("\"{}\"", core.replace('"', "\"\""));
            Some(if prefix { format!("{quoted}*") } else { quoted })
        })
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(if any { " OR " } else { " " }))
    }
}

/// Whether a chat or sender has appeared in stored messages (any direction).
pub fn has_history_with(conn: &Connection, jids: &[String]) -> Result<bool> {
    for jid in jids {
        let seen: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE chat_jid = ?1)
                 OR EXISTS(SELECT 1 FROM messages WHERE sender_jid = ?1)
                 OR EXISTS(SELECT 1 FROM chats WHERE (jid = ?1 OR pn_jid = ?1) AND last_message_at IS NOT NULL)",
            params![jid],
            |r| r.get(0),
        )?;
        if seen {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn unread_incoming(conn: &Connection, chat_jid: &str, limit: i64) -> Result<Vec<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS} FROM messages m
         WHERE m.chat_jid = ?1 AND m.from_me = 0 AND m.is_read = 0
         ORDER BY m.ts DESC LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![chat_jid, limit], message_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn mark_read(conn: &Connection, chat_jid: &str, ids: &[String]) -> Result<()> {
    for id in ids {
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND id = ?2",
            params![chat_jid, id],
        )?;
    }
    let remaining: i64 = conn.query_row(
        "SELECT count(*) FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0 AND source != 'history'",
        params![chat_jid],
        |r| r.get(0),
    )?;
    conn.execute(
        "UPDATE chats SET unread_count = ?2 WHERE jid = ?1",
        params![chat_jid, remaining],
    )?;
    Ok(())
}

pub fn mark_chat_read_local(conn: &Connection, chat_jid: &str) -> Result<()> {
    conn.execute(
        "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0",
        params![chat_jid],
    )?;
    conn.execute("UPDATE chats SET unread_count = 0 WHERE jid = ?1", params![chat_jid])?;
    Ok(())
}

pub fn set_media_result(
    conn: &Connection,
    rowid: i64,
    status: &str,
    path: Option<&str>,
    sha256: Option<&str>,
    size: Option<i64>,
    error: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE messages SET media_status = ?2, media_path = COALESCE(?3, media_path),
            media_sha256 = COALESCE(?4, media_sha256), media_size = COALESCE(?5, media_size),
            media_error = ?6
         WHERE rowid = ?1",
        params![rowid, status, path, sha256, size, error],
    )?;
    Ok(())
}

pub fn pending_media(conn: &Connection, limit: i64) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT rowid FROM messages WHERE media_status = 'pending' ORDER BY ts DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    Ok(rows)
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub chats: i64,
    pub messages: i64,
    pub contacts: i64,
    pub media_downloaded: i64,
    pub media_pending: i64,
    pub media_failed: i64,
}

pub fn stats(conn: &Connection) -> Result<Stats> {
    Ok(conn.query_row(
        "SELECT (SELECT count(*) FROM chats WHERE last_message_at IS NOT NULL),
                (SELECT count(*) FROM messages),
                (SELECT count(*) FROM contacts),
                (SELECT count(*) FROM messages WHERE media_status = 'downloaded'),
                (SELECT count(*) FROM messages WHERE media_status = 'pending'),
                (SELECT count(*) FROM messages WHERE media_status = 'failed')",
        [],
        |r| {
            Ok(Stats {
                chats: r.get(0)?,
                messages: r.get(1)?,
                contacts: r.get(2)?,
                media_downloaded: r.get(3)?,
                media_pending: r.get(4)?,
                media_failed: r.get(5)?,
            })
        },
    )?)
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub message_id: Option<String>,
    pub status: String,
    pub detail: Option<String>,
}

pub fn audit(
    conn: &Connection,
    actor: &str,
    action: &str,
    target: Option<&str>,
    message_id: Option<&str>,
    status: &str,
    detail: &serde_json::Value,
) -> Result<()> {
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, message_id, status, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![now(), actor, action, target, message_id, status, detail.to_string()],
    )?;
    tracing::info!(target: "audit", actor, action, target, message_id, status, detail = %detail);
    Ok(())
}

pub fn recent_audit(conn: &Connection, limit: i64) -> Result<Vec<AuditRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, actor, action, target, message_id, status, detail FROM audit_log
         ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(AuditRow {
                id: r.get(0)?,
                ts: r.get(1)?,
                actor: r.get(2)?,
                action: r.get(3)?,
                target: r.get(4)?,
                message_id: r.get(5)?,
                status: r.get(6)?,
                detail: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Pending sends (approval queue) and allowlist
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PendingSend {
    pub id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub actor: String,
    pub target_jid: String,
    pub kind: String,
    pub payload: String,
    pub file_path: Option<String>,
    pub status: String,
    pub decided_at: Option<i64>,
    pub result: Option<String>,
}

fn pending_from_row(r: &Row<'_>) -> rusqlite::Result<PendingSend> {
    Ok(PendingSend {
        id: r.get(0)?,
        created_at: r.get(1)?,
        expires_at: r.get(2)?,
        actor: r.get(3)?,
        target_jid: r.get(4)?,
        kind: r.get(5)?,
        payload: r.get(6)?,
        file_path: r.get(7)?,
        status: r.get(8)?,
        decided_at: r.get(9)?,
        result: r.get(10)?,
    })
}

const PENDING_COLS: &str =
    "id, created_at, expires_at, actor, target_jid, kind, payload, file_path, status, decided_at, result";

pub fn insert_pending(conn: &Connection, p: &PendingSend) -> Result<()> {
    conn.execute(
        &format!("INSERT INTO pending_sends ({PENDING_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"),
        params![
            p.id, p.created_at, p.expires_at, p.actor, p.target_jid, p.kind, p.payload,
            p.file_path, p.status, p.decided_at, p.result
        ],
    )?;
    Ok(())
}

pub fn get_pending(conn: &Connection, id: &str) -> Result<Option<PendingSend>> {
    Ok(conn
        .query_row(
            &format!("SELECT {PENDING_COLS} FROM pending_sends WHERE id = ?1"),
            params![id],
            pending_from_row,
        )
        .optional()?)
}

pub fn list_pending(conn: &Connection, only_open: bool, limit: i64) -> Result<Vec<PendingSend>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {PENDING_COLS} FROM pending_sends WHERE (?1 = 0 OR status = 'pending')
         ORDER BY created_at DESC LIMIT ?2"
    ))?;
    let rows = stmt
        .query_map(params![only_open, limit], pending_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Atomically move a pending send out of `pending`. Returns false if it was
/// already decided (prevents double sends on concurrent approvals).
pub fn decide_pending(conn: &Connection, id: &str, status: &str) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE pending_sends SET status = ?2, decided_at = ?3
         WHERE id = ?1 AND status = 'pending' AND expires_at > ?3",
        params![id, status, now()],
    )? > 0)
}

pub fn finish_pending(conn: &Connection, id: &str, status: &str, result: &str) -> Result<()> {
    conn.execute(
        "UPDATE pending_sends SET status = ?2, result = ?3, file_path = NULL WHERE id = ?1",
        params![id, status, result],
    )?;
    Ok(())
}

/// Expire stale approvals; returns staged file paths to delete.
pub fn expire_pending(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT file_path FROM pending_sends WHERE status = 'pending' AND expires_at <= ?1 AND file_path IS NOT NULL",
    )?;
    let files = stmt
        .query_map(params![now()], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    conn.execute(
        "UPDATE pending_sends SET status = 'expired', file_path = NULL WHERE status = 'pending' AND expires_at <= ?1",
        params![now()],
    )?;
    Ok(files)
}

#[derive(Debug, Clone, Serialize)]
pub struct AllowEntry {
    pub jid: String,
    pub note: Option<String>,
    pub added_at: i64,
    pub added_by: String,
}

pub fn allowlist_add(conn: &Connection, jid: &str, note: Option<&str>, by: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO allowlist (jid, note, added_at, added_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(jid) DO UPDATE SET note = excluded.note",
        params![jid, note, now(), by],
    )?;
    Ok(())
}

pub fn allowlist_remove(conn: &Connection, jid: &str) -> Result<bool> {
    Ok(conn.execute("DELETE FROM allowlist WHERE jid = ?1", params![jid])? > 0)
}

pub fn allowlist_contains(conn: &Connection, jids: &[String]) -> Result<bool> {
    for jid in jids {
        let found: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM allowlist WHERE jid = ?1)",
            params![jid],
            |r| r.get(0),
        )?;
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn allowlist_list(conn: &Connection) -> Result<Vec<AllowEntry>> {
    let mut stmt =
        conn.prepare("SELECT jid, note, added_at, added_by FROM allowlist ORDER BY added_at DESC")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AllowEntry {
                jid: r.get(0)?,
                note: r.get(1)?,
                added_at: r.get(2)?,
                added_by: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Key/value state
// ---------------------------------------------------------------------------

pub fn kv_get(conn: &Connection, k: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row("SELECT v FROM kv WHERE k = ?1", params![k], |r| r.get(0))
        .optional()?)
}

pub fn kv_set(conn: &Connection, k: &str, v: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        params![k, v],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keys;

    fn temp_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::derive("test master secret that is at least 32 chars");
        let db = Db::open(&dir.path().join("m.db"), &keys.messages_db).unwrap();
        (dir, db)
    }

    fn msg(chat: &str, id: &str, text: &str, ts: i64, from_me: bool) -> NewMessage {
        NewMessage {
            chat_jid: chat.into(),
            id: id.into(),
            sender_jid: Some(if from_me { "me@s.whatsapp.net".into() } else { chat.into() }),
            sender_name: Some("Alice".into()),
            from_me,
            ts,
            kind: "text".into(),
            text: Some(text.into()),
            source: "live".into(),
            ..Default::default()
        }
    }

    #[test]
    fn database_is_encrypted_and_key_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        let keys = Keys::derive("test master secret that is at least 32 chars");
        {
            let db = Db::open(&path, &keys.messages_db).unwrap();
            db.with(|c| insert_message(c, &msg("1@s.whatsapp.net", "A", "secret words", 1, false)))
                .unwrap();
        }
        // Plaintext must not appear on disk.
        let mut raw = std::fs::read(&path).unwrap();
        if let Ok(wal) = std::fs::read(path.with_extension("db-wal")) {
            raw.extend(wal);
        }
        assert!(!raw.windows(12).any(|w| w == b"secret words"));
        assert!(!raw.starts_with(b"SQLite format 3"));
        // A different key cannot open it.
        let other = Keys::derive("a completely different master secret value");
        assert!(Db::open(&path, &other.messages_db).is_err());
        // The right key can.
        let db = Db::open(&path, &keys.messages_db).unwrap();
        let rows = db.with(|c| read_chat(c, "1@s.whatsapp.net", None, None, 10)).unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn insert_is_idempotent_and_updates_chat() {
        let (_d, db) = temp_db();
        db.with(|c| {
            assert!(insert_message(c, &msg("1@s.whatsapp.net", "A", "hello", 10, false))?.is_some());
            assert!(insert_message(c, &msg("1@s.whatsapp.net", "A", "hello", 10, false))?.is_none());
            assert!(insert_message(c, &msg("1@s.whatsapp.net", "B", "world", 20, true))?.is_some());
            let chats = list_chats(c, None, false, false, true, 10, 0)?;
            assert_eq!(chats.len(), 1);
            assert_eq!(chats[0].unread_count, 1);
            assert_eq!(chats[0].last_message_preview.as_deref(), Some("world"));
            mark_read(c, "1@s.whatsapp.net", &["A".into()])?;
            assert_eq!(get_chat(c, "1@s.whatsapp.net")?.unwrap().unread_count, 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn fts_search_edit_and_revoke() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg("1@s.whatsapp.net", "A", "Meeting at the café tomorrow", 10, false))?;
            insert_message(c, &msg("2@s.whatsapp.net", "B", "Pizza tonight?", 20, false))?;
            let q = fts_query("cafe", false).unwrap();
            let hits = search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?;
            assert_eq!(hits.len(), 1, "diacritics are folded");
            assert!(hits[0].snippet.as_deref().unwrap().contains("«café»"));

            let q = fts_query("piz*", false).unwrap();
            let hits = search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?;
            assert_eq!(hits.len(), 1);

            apply_edit(c, "2@s.whatsapp.net", "B", "Sushi tonight?")?;
            let q = fts_query("pizza", false).unwrap();
            assert!(search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?.is_empty());
            let q = fts_query("sushi", false).unwrap();
            assert_eq!(search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?.len(), 1);

            apply_revoke(c, "2@s.whatsapp.net", "B")?;
            assert!(search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn group_filtering() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg("1@s.whatsapp.net", "A", "dm hello", 10, false))?;
            insert_message(c, &msg("120363000000000001@g.us", "G", "group hello", 20, false))?;
            assert_eq!(list_chats(c, None, false, false, true, 10, 0)?.len(), 2);
            let only_dm = list_chats(c, None, false, false, false, 10, 0)?;
            assert_eq!(only_dm.len(), 1);
            assert_eq!(only_dm[0].jid, "1@s.whatsapp.net");
            let q = fts_query("hello", false).unwrap();
            let mut p = SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 };
            assert_eq!(search_messages(c, &p)?.len(), 2);
            p.include_groups = false;
            let hits = search_messages(c, &p)?;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].chat_jid, "1@s.whatsapp.net");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn fts_query_escapes_syntax() {
        assert_eq!(fts_query("hello world", false).unwrap(), "\"hello\" \"world\"");
        assert_eq!(fts_query("a OR b", true).unwrap(), "\"a\" OR \"OR\" OR \"b\"");
        assert_eq!(fts_query("say \"hi\"", false).unwrap(), "\"say\" \"\"\"hi\"\"\"");
        assert_eq!(fts_query("pre*", false).unwrap(), "\"pre\"*");
        assert!(fts_query("  * ", false).is_none());
        // Hostile input must not produce an FTS syntax error.
        let (_d, db) = temp_db();
        db.with(|c| {
            for q in ["NEAR(a b)", "col:value", "\"unterminated", "a AND OR NOT", "^x -y +z ()"] {
                let fq = fts_query(q, false).unwrap();
                search_messages(c, &SearchParams { fts_query: &fq, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 5 })?;
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn history_and_allowlist() {
        let (_d, db) = temp_db();
        db.with(|c| {
            assert!(!has_history_with(c, &["1@s.whatsapp.net".into()])?);
            insert_message(c, &msg("1@s.whatsapp.net", "A", "x", 1, false))?;
            assert!(has_history_with(c, &["1@s.whatsapp.net".into()])?);
            assert!(!allowlist_contains(c, &["9@s.whatsapp.net".into()])?);
            allowlist_add(c, "9@s.whatsapp.net", Some("dentist"), "admin")?;
            assert!(allowlist_contains(c, &["9@s.whatsapp.net".into()])?);
            assert!(allowlist_remove(c, "9@s.whatsapp.net")?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn pending_decided_once() {
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_pending(c, &PendingSend {
                id: "p1".into(), created_at: now(), expires_at: now() + 60, actor: "a".into(),
                target_jid: "1@s.whatsapp.net".into(), kind: "text".into(), payload: "{}".into(),
                file_path: None, status: "pending".into(), decided_at: None, result: None,
            })?;
            assert!(decide_pending(c, "p1", "approved")?);
            assert!(!decide_pending(c, "p1", "approved")?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn export_is_encrypted_with_given_key() {
        let (dir, db) = temp_db();
        db.with(|c| insert_message(c, &msg("1@s.whatsapp.net", "A", "exported", 1, false))).unwrap();
        let keys = Keys::derive("test master secret that is at least 32 chars");
        let dest = dir.path().join("copy.db");
        db.with(|c| export_encrypted(c, &dest, &keys.messages_db)).unwrap();
        let copy = Db::open(&dest, &keys.messages_db).unwrap();
        assert_eq!(copy.with(|c| read_chat(c, "1@s.whatsapp.net", None, None, 5)).unwrap().len(), 1);
    }
}
