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
    // v2: one chat per person. WhatsApp addresses people by phone number
    // (`@s.whatsapp.net`) or by LID (`@lid`); `lid_map` lets every write and
    // query use the phone-number form, while `wire_*` keep the address the
    // message actually used (receipts and quotes must go back to it).
    r#"
    CREATE TABLE lid_map (
        lid TEXT PRIMARY KEY,
        pn TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX lid_map_pn ON lid_map(pn);
    ALTER TABLE messages ADD COLUMN wire_chat_jid TEXT;
    ALTER TABLE messages ADD COLUMN wire_sender_jid TEXT;
    "#,
    r#"
    -- voice transcription + quoted message excerpts
    -- Transcripts of voice notes and their job state (pending/running/done/
    -- failed/skipped; NULL = never queued). While pending, transcript_engine
    -- holds the requested engine (NULL = automatic).
    ALTER TABLE messages ADD COLUMN transcript TEXT;
    ALTER TABLE messages ADD COLUMN transcript_status TEXT;
    ALTER TABLE messages ADD COLUMN transcript_engine TEXT;
    ALTER TABLE messages ADD COLUMN transcript_language TEXT;
    ALTER TABLE messages ADD COLUMN transcript_error TEXT;
    ALTER TABLE messages ADD COLUMN transcript_priority INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE messages ADD COLUMN transcript_updated_at INTEGER;
    CREATE INDEX messages_transcript_status ON messages(transcript_status) WHERE transcript_status IS NOT NULL;
    CREATE INDEX messages_kind_ts ON messages(kind, ts);
    -- The quoted message as embedded in a reply (sender and a short excerpt),
    -- for replies to messages that are not stored.
    ALTER TABLE messages ADD COLUMN quoted_sender_jid TEXT;
    ALTER TABLE messages ADD COLUMN quoted_excerpt TEXT;
    -- Full-text index over transcripts too: recreate it and index existing rows.
    DROP TRIGGER messages_ai;
    DROP TRIGGER messages_ad;
    DROP TRIGGER messages_au;
    DROP TABLE messages_fts;
    CREATE VIRTUAL TABLE messages_fts USING fts5(
        text, sender_name, transcript,
        content='messages', content_rowid='rowid',
        tokenize='unicode61 remove_diacritics 2'
    );
    CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
        INSERT INTO messages_fts(rowid, text, sender_name, transcript)
        VALUES (new.rowid, new.text, new.sender_name, new.transcript);
    END;
    CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name, transcript)
        VALUES ('delete', old.rowid, old.text, old.sender_name, old.transcript);
    END;
    CREATE TRIGGER messages_au AFTER UPDATE OF text, sender_name, transcript ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name, transcript)
        VALUES ('delete', old.rowid, old.text, old.sender_name, old.transcript);
        INSERT INTO messages_fts(rowid, text, sender_name, transcript)
        VALUES (new.rowid, new.text, new.sender_name, new.transcript);
    END;
    INSERT INTO messages_fts(messages_fts) VALUES ('rebuild');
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
        db.with(|c| {
            if kv_get(c, "unread_state_version")?.as_deref() != Some("2") {
                let tx = c.transaction()?;
                let fixed = normalize_unread_state(&tx)?;
                kv_set(&tx, "unread_state_version", "2")?;
                tx.commit()?;
                if fixed > 0 {
                    tracing::info!(chats = fixed, "repaired unread state");
                }
            }
            Ok(())
        })?;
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
    /// Sender of the quoted message, as embedded in the reply.
    pub quoted_sender_jid: Option<String>,
    /// Short excerpt of the quoted message, as embedded in the reply.
    pub quoted_excerpt: Option<String>,
}

/// The message a reply quotes, for display.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct QuotedView {
    /// Whether the quoted message itself is stored (else: from the reply's embedded copy).
    pub stored: bool,
    pub from_me: bool,
    pub sender_jid: Option<String>,
    pub sender_name: Option<String>,
    pub ts: Option<i64>,
    pub excerpt: String,
}

#[derive(Debug, Clone, Default, Serialize)]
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
    /// Address the message used on the wire, when it differs from `chat_jid`.
    pub wire_chat_jid: Option<String>,
    /// Sender address used on the wire, when it differs from `sender_jid`.
    pub wire_sender_jid: Option<String>,
    pub transcript: Option<String>,
    /// pending / running / done / failed / skipped (None: never queued).
    pub transcript_status: Option<String>,
    pub transcript_engine: Option<String>,
    pub transcript_language: Option<String>,
    pub transcript_error: Option<String>,
    pub quoted_sender_jid: Option<String>,
    pub quoted_excerpt: Option<String>,
    /// Search: highlighted excerpt of the body.
    pub snippet: Option<String>,
    /// Search: highlighted excerpt of the transcript, when the match is there.
    pub transcript_snippet: Option<String>,
    /// The quoted message (see [`attach_quotes`]).
    pub quote: Option<QuotedView>,
}

impl MessageRow {
    pub fn is_voice_like(&self) -> bool {
        matches!(self.kind.as_str(), "voice" | "audio")
    }

    /// Where read receipts for this message must be sent.
    pub fn receipt_chat(&self) -> &str {
        self.wire_chat_jid.as_deref().unwrap_or(&self.chat_jid)
    }

    pub fn receipt_sender(&self) -> Option<&str> {
        self.wire_sender_jid.as_deref().or(self.sender_jid.as_deref())
    }
}

const MESSAGE_COLS: &str = "m.rowid, m.chat_jid, m.id, m.sender_jid, m.sender_name, m.from_me, m.ts, \
    m.kind, m.text, m.quoted_id, m.media_mime, m.media_file_name, m.media_size, m.media_status, \
    m.media_path, m.media_error, m.is_read, m.edited, m.deleted, m.wire_chat_jid, m.wire_sender_jid, \
    m.transcript, m.transcript_status, m.transcript_engine, m.transcript_language, m.transcript_error, \
    m.quoted_sender_jid, m.quoted_excerpt";
/// Number of columns in [`MESSAGE_COLS`] (extra selected columns follow).
const N_MESSAGE_COLS: usize = 28;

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
        wire_chat_jid: r.get(19)?,
        wire_sender_jid: r.get(20)?,
        transcript: r.get(21)?,
        transcript_status: r.get(22)?,
        transcript_engine: r.get(23)?,
        transcript_language: r.get(24)?,
        transcript_error: r.get(25)?,
        quoted_sender_jid: r.get(26)?,
        quoted_excerpt: r.get(27)?,
        snippet: None,
        transcript_snippet: None,
        quote: None,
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
    /// Whether the latest stored message was sent by the account owner
    /// (`None` when the chat has no stored messages).
    pub last_from_me: Option<bool>,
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
    // Store under the canonical (phone-number) identity; remember the wire form.
    let chat_jid = canonical_jid(conn, &m.chat_jid)?;
    let wire_chat = (chat_jid != m.chat_jid).then(|| m.chat_jid.clone());
    let sender_jid = m.sender_jid.as_deref().map(|s| canonical_jid(conn, s)).transpose()?;
    let wire_sender = match (&m.sender_jid, &sender_jid) {
        (Some(orig), Some(canon)) if orig != canon => Some(orig.clone()),
        _ => None,
    };
    let quoted_sender_jid = m.quoted_sender_jid.as_deref().map(|s| canonical_jid(conn, s)).transpose()?;
    let m = &NewMessage {
        chat_jid,
        sender_jid,
        quoted_sender_jid,
        ..m.clone()
    };
    let inserted = conn.execute(
        "INSERT INTO messages (chat_jid, id, sender_jid, sender_name, from_me, ts, kind, text, quoted_id,
            media_mime, media_file_name, media_size, media_status, raw, is_read, source,
            wire_chat_jid, wire_sender_jid, quoted_sender_jid, quoted_excerpt)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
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
            wire_chat,
            wire_sender,
            m.quoted_sender_jid,
            m.quoted_excerpt,
        ],
    )? > 0;
    if !inserted {
        return Ok(None);
    }
    let rowid = conn.last_insert_rowid();
    // Replying (from any of the owner's devices) means everything before was read.
    if m.from_me && m.source != "history" {
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0 AND ts <= ?2",
            params![m.chat_jid, m.ts],
        )?;
    }
    conn.execute(
        "INSERT INTO chats (jid, is_group, last_message_at, last_message_preview, unread_count, updated_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)
         ON CONFLICT(jid) DO UPDATE SET
            last_message_preview = CASE WHEN excluded.last_message_at >= COALESCE(chats.last_message_at, 0)
                THEN excluded.last_message_preview ELSE chats.last_message_preview END,
            last_message_at = MAX(COALESCE(chats.last_message_at, 0), excluded.last_message_at),
            updated_at = excluded.updated_at",
        params![m.chat_jid, m.chat_jid.ends_with("@g.us"), m.ts, preview_of(m), now()],
    )?;
    recompute_unread(conn, &m.chat_jid)?;
    Ok(Some(rowid))
}

fn preview_of(m: &NewMessage) -> String {
    preview_text(&m.kind, m.text.as_deref(), false)
}

pub fn preview_text(kind: &str, text: Option<&str>, deleted: bool) -> String {
    if deleted {
        return "(message deleted)".into();
    }
    let body = text.unwrap_or("");
    let mut p = if kind == "reaction" {
        format!("[reaction {body}]")
    } else if kind == "text" {
        body.to_string()
    } else if body.is_empty() {
        format!("[{kind}]")
    } else {
        format!("[{kind}] {body}")
    };
    if p.chars().count() > 120 {
        p = p.chars().take(119).collect::<String>() + "…";
    }
    p
}

pub fn apply_edit(conn: &Connection, chat_jid: &str, id: &str, new_text: &str) -> Result<()> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    conn.execute(
        "UPDATE messages SET text = ?3, edited = 1 WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id, new_text],
    )?;
    Ok(())
}

pub fn apply_revoke(conn: &Connection, chat_jid: &str, id: &str) -> Result<()> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    conn.execute(
        "UPDATE messages SET deleted = 1, text = NULL WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id],
    )?;
    Ok(())
}

pub fn upsert_chat_name(conn: &Connection, jid: &str, name: &str) -> Result<()> {
    let jid = &canonical_jid(conn, jid)?;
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
    let jid = &canonical_jid(conn, jid)?;
    conn.execute(
        "INSERT INTO chats (jid, is_group, unread_count, archived, last_message_at, updated_at)
         VALUES (?1, ?2, COALESCE(?3, 0), COALESCE(?4, 0), ?5, ?6)
         ON CONFLICT(jid) DO UPDATE SET
            unread_count = COALESCE(?3, chats.unread_count),
            archived = COALESCE(?4, chats.archived),
            last_message_at = NULLIF(MAX(COALESCE(chats.last_message_at, 0), COALESCE(?5, 0)), 0),
            updated_at = ?6",
        params![jid, jid.ends_with("@g.us"), unread, archived, last_ts, now()],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// LID <-> phone-number identity
// ---------------------------------------------------------------------------

/// The phone-number JID for a LID JID whose mapping is known; otherwise `jid`.
pub fn canonical_jid(conn: &Connection, jid: &str) -> Result<String> {
    if let Some(lid) = jid.strip_suffix("@lid") {
        let pn: Option<String> = conn
            .query_row("SELECT pn FROM lid_map WHERE lid = ?1", params![lid], |r| r.get(0))
            .optional()?;
        if let Some(pn) = pn {
            return Ok(format!("{pn}@s.whatsapp.net"));
        }
    }
    Ok(jid.to_string())
}

fn digits_only(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Record that `lid_user` (LID user part) is `pn_user` (phone digits) and merge
/// everything stored under the LID into the phone-number identity: the chat
/// and its messages, the sender of messages in groups, the contact and any
/// allowlist entry. Idempotent. Returns how many messages changed identity.
pub fn record_lid_mapping(conn: &Connection, lid_user: &str, pn_user: &str) -> Result<usize> {
    if !digits_only(lid_user) || !digits_only(pn_user) {
        return Ok(0);
    }
    let current: Option<String> = conn
        .query_row("SELECT pn FROM lid_map WHERE lid = ?1", params![lid_user], |r| r.get(0))
        .optional()?;
    if current.as_deref() != Some(pn_user) {
        conn.execute(
            "INSERT INTO lid_map (lid, pn, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(lid) DO UPDATE SET pn = excluded.pn, updated_at = excluded.updated_at",
            params![lid_user, pn_user, now()],
        )?;
    }
    let lid = format!("{lid_user}@lid");
    let pn = format!("{pn_user}@s.whatsapp.net");

    // Messages of the LID chat move to the phone-number chat. A message already
    // stored under both identities keeps its phone-number copy.
    let mut moved = conn.execute(
        "UPDATE OR IGNORE messages SET chat_jid = ?2, wire_chat_jid = COALESCE(wire_chat_jid, chat_jid)
         WHERE chat_jid = ?1",
        params![lid, pn],
    )?;
    conn.execute("DELETE FROM messages WHERE chat_jid = ?1", params![lid])?;
    moved += conn.execute(
        "UPDATE messages SET sender_jid = ?2, wire_sender_jid = COALESCE(wire_sender_jid, sender_jid)
         WHERE sender_jid = ?1",
        params![lid, pn],
    )?;
    conn.execute(
        "UPDATE messages SET quoted_sender_jid = ?2 WHERE quoted_sender_jid = ?1",
        params![lid, pn],
    )?;

    // Chat summary.
    let lid_chat_exists: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM chats WHERE jid = ?1)", params![lid], |r| r.get(0))?;
    if lid_chat_exists {
        conn.execute(
            "INSERT INTO chats (jid, name, is_group, pn_jid, last_message_at, last_message_preview, unread_count, archived, updated_at)
             SELECT ?2, name, 0, NULL, last_message_at, last_message_preview, unread_count, archived, ?3
             FROM chats WHERE jid = ?1
             ON CONFLICT(jid) DO UPDATE SET
                name = COALESCE(chats.name, excluded.name),
                last_message_preview = CASE WHEN COALESCE(excluded.last_message_at, 0) > COALESCE(chats.last_message_at, 0)
                    THEN excluded.last_message_preview ELSE chats.last_message_preview END,
                last_message_at = NULLIF(MAX(COALESCE(chats.last_message_at, 0), COALESCE(excluded.last_message_at, 0)), 0),
                unread_count = 0,
                archived = MIN(chats.archived, excluded.archived),
                updated_at = excluded.updated_at",
            params![lid, pn, now()],
        )?;
        conn.execute("DELETE FROM chats WHERE jid = ?1", params![lid])?;
    }
    conn.execute("UPDATE chats SET pn_jid = ?2 WHERE pn_jid = ?1", params![lid, pn])?;
    recompute_unread(conn, &pn)?;

    // Contact: one row per person, keyed by the phone number.
    conn.execute(
        "INSERT INTO contacts (jid, phone, lid, push_name, full_name, first_name, business_name, updated_at)
         SELECT ?2, ?3, ?4, push_name, full_name, first_name, business_name, ?5 FROM contacts WHERE jid = ?1
         ON CONFLICT(jid) DO UPDATE SET
            phone = excluded.phone,
            lid = excluded.lid,
            push_name = COALESCE(contacts.push_name, excluded.push_name),
            full_name = COALESCE(contacts.full_name, excluded.full_name),
            first_name = COALESCE(contacts.first_name, excluded.first_name),
            business_name = COALESCE(contacts.business_name, excluded.business_name),
            updated_at = excluded.updated_at",
        params![lid, pn, pn_user, lid_user, now()],
    )?;
    conn.execute("DELETE FROM contacts WHERE jid = ?1", params![lid])?;
    conn.execute(
        "INSERT INTO contacts (jid, phone, lid, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(jid) DO UPDATE SET phone = excluded.phone, lid = excluded.lid",
        params![pn, pn_user, lid_user, now()],
    )?;

    // Allowlist entries follow the person.
    conn.execute("UPDATE OR IGNORE allowlist SET jid = ?2 WHERE jid = ?1", params![lid, pn])?;
    conn.execute("DELETE FROM allowlist WHERE jid = ?1", params![lid])?;
    Ok(moved)
}

/// Group chats with messages but no known subject.
pub fn unnamed_groups(conn: &Connection, limit: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT jid FROM chats WHERE is_group = 1 AND (name IS NULL OR name = '') AND last_message_at IS NOT NULL
         ORDER BY last_message_at DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
}

/// LID JIDs still stored without a known phone number.
pub fn unmapped_lids(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT j FROM (
            SELECT jid AS j FROM chats WHERE jid LIKE '%@lid'
            UNION SELECT chat_jid FROM messages WHERE chat_jid LIKE '%@lid'
            UNION SELECT sender_jid FROM messages WHERE sender_jid LIKE '%@lid'
            UNION SELECT jid FROM contacts WHERE jid LIKE '%@lid'
         ) WHERE substr(j, 1, length(j) - 4) NOT IN (SELECT lid FROM lid_map)",
    )?;
    let rows = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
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
    let canonical = canonical_jid(conn, &c.jid)?;
    let mut c = c.clone();
    if canonical != c.jid {
        c.lid = c.jid.strip_suffix("@lid").map(str::to_string);
        c.phone = canonical.strip_suffix("@s.whatsapp.net").map(str::to_string);
        c.jid = canonical;
    }
    let c = &c;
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
    let jid = canonical_jid(conn, jid)?;
    let lid_user = jid.strip_suffix("@lid").unwrap_or("\u{0}").to_string();
    Ok(conn
        .query_row(
            "SELECT jid, phone, lid, push_name, full_name, first_name, business_name FROM contacts
             WHERE jid = ?1 OR lid = ?2 ORDER BY (jid = ?1) DESC LIMIT 1",
            params![jid, lid_user],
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

/// Chat summary: saved name, else the person's own WhatsApp (push) name taken
/// from their messages; preview and direction from the latest stored message.
const CHAT_SELECT: &str = "SELECT c.jid,
        COALESCE(c.name, ct.full_name, ct.first_name, ct.business_name, ct.push_name,
                 ctp.full_name, ctp.first_name, ctp.business_name, ctp.push_name,
                 CASE WHEN c.is_group = 0 THEN (
                     SELECT s.sender_name FROM messages s
                     WHERE s.chat_jid = c.jid AND s.from_me = 0 AND s.sender_name IS NOT NULL AND s.sender_name != ''
                     ORDER BY s.ts DESC LIMIT 1) END),
        c.is_group, c.pn_jid, c.last_message_at, c.last_message_preview, c.unread_count, c.archived,
        lm.kind, lm.text, lm.from_me, lm.deleted
     FROM chats c
     LEFT JOIN contacts ct ON ct.jid = c.jid
     LEFT JOIN contacts ctp ON ctp.jid = c.pn_jid
     LEFT JOIN messages lm ON lm.rowid = (
         SELECT x.rowid FROM messages x WHERE x.chat_jid = c.jid ORDER BY x.ts DESC, x.rowid DESC LIMIT 1)";

fn chat_from_row(r: &Row<'_>) -> rusqlite::Result<ChatRow> {
    let stored_preview: Option<String> = r.get(5)?;
    let kind: Option<String> = r.get(8)?;
    let text: Option<String> = r.get(9)?;
    let deleted: Option<bool> = r.get(11)?;
    let preview = match kind {
        Some(k) => Some(preview_text(&k, text.as_deref(), deleted.unwrap_or(false))),
        None => stored_preview,
    };
    Ok(ChatRow {
        jid: r.get(0)?,
        name: r.get(1)?,
        is_group: r.get(2)?,
        pn_jid: r.get(3)?,
        last_message_at: r.get(4)?,
        last_message_preview: preview,
        unread_count: r.get(6)?,
        archived: r.get(7)?,
        last_from_me: r.get(10)?,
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
    let mut stmt = conn.prepare(&format!(
        "{CHAT_SELECT}
         WHERE (?1 IS NULL OR c.name LIKE ?1 ESCAPE '\\' OR ct.full_name LIKE ?1 ESCAPE '\\'
                OR ct.push_name LIKE ?1 ESCAPE '\\' OR ctp.full_name LIKE ?1 ESCAPE '\\'
                OR ctp.push_name LIKE ?1 ESCAPE '\\' OR c.jid LIKE ?1 ESCAPE '\\'
                OR c.pn_jid LIKE ?1 ESCAPE '\\'
                OR (c.is_group = 0 AND EXISTS (SELECT 1 FROM messages s WHERE s.chat_jid = c.jid
                    AND s.from_me = 0 AND s.sender_name LIKE ?1 ESCAPE '\\')))
           AND (?2 = 0 OR c.unread_count > 0)
           AND (?3 = 1 OR c.archived = 0)
           AND (?6 = 1 OR c.is_group = 0)
           AND c.last_message_at IS NOT NULL
         ORDER BY c.last_message_at DESC
         LIMIT ?4 OFFSET ?5"
    ))?;
    let rows = stmt
        .query_map(
            params![like, unread_only, include_archived, limit, offset, include_groups],
            chat_from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_chat(conn: &Connection, jid: &str) -> Result<Option<ChatRow>> {
    let jid = &canonical_jid(conn, jid)?;
    Ok(conn
        .query_row(
            &format!("{CHAT_SELECT} WHERE c.jid = ?1 OR c.pn_jid = ?1 ORDER BY (c.jid = ?1) DESC LIMIT 1"),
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
        "SELECT {MESSAGE_COLS}, snippet(messages_fts, 0, '«', '»', '…', 16),
                snippet(messages_fts, 2, '«', '»', '…', 24)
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
                m.snippet = r.get(N_MESSAGE_COLS)?;
                let t: Option<String> = r.get(N_MESSAGE_COLS + 1)?;
                m.transcript_snippet = t.filter(|s| s.contains('«'));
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

/// A chat's unread count is always the number of unread incoming messages.
pub fn recompute_unread(conn: &Connection, chat_jid: &str) -> Result<()> {
    conn.execute(
        "UPDATE chats SET unread_count = (
             SELECT count(*) FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0)
         WHERE jid = ?1",
        params![chat_jid],
    )?;
    Ok(())
}

/// Mark specific messages read (read receipts from the owner's other devices).
pub fn mark_read(conn: &Connection, chat_jid: &str, ids: &[String]) -> Result<()> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    for id in ids {
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND id = ?2",
            params![chat_jid, id],
        )?;
    }
    recompute_unread(conn, chat_jid)
}

/// Mark messages read by id when the chat is unknown (a receipt may name the
/// chat in either LID or phone-number form, or only the message ids).
pub fn mark_ids_read_anywhere(conn: &Connection, chat_hint: &str, ids: &[String]) -> Result<usize> {
    let chat = canonical_jid(conn, chat_hint)?;
    let mut changed = 0;
    let mut chats = std::collections::BTreeSet::new();
    for id in ids {
        let mut stmt = conn.prepare(
            "SELECT chat_jid FROM messages WHERE id = ?1 AND from_me = 0 AND (chat_jid = ?2 OR wire_chat_jid = ?3)",
        )?;
        let found = stmt
            .query_map(params![id, chat, chat_hint], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for c in found {
            changed += conn.execute(
                "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND id = ?2 AND is_read = 0",
                params![c, id],
            )?;
            chats.insert(c);
        }
    }
    for c in chats {
        recompute_unread(conn, &c)?;
    }
    Ok(changed)
}

/// Apply an unread count reported by WhatsApp (history sync / "mark as
/// unread"): the latest `n` incoming messages after the owner's last reply
/// become unread, everything older read.
pub fn apply_unread_count(conn: &Connection, chat_jid: &str, n: i64) -> Result<()> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    let last_reply: i64 = conn.query_row(
        "SELECT COALESCE(max(ts), 0) FROM messages WHERE chat_jid = ?1 AND from_me = 1",
        params![chat_jid],
        |r| r.get(0),
    )?;
    conn.execute(
        "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0",
        params![chat_jid],
    )?;
    if n > 0 {
        conn.execute(
            "UPDATE messages SET is_read = 0 WHERE rowid IN (
                 SELECT rowid FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND ts > ?2
                 ORDER BY ts DESC, rowid DESC LIMIT ?3)",
            params![chat_jid, last_reply, n],
        )?;
    }
    recompute_unread(conn, chat_jid)
}

/// One-time repair of unread state stored by earlier versions (a counter that
/// was never reset by replies or reads on other devices).
pub fn normalize_unread_state(conn: &Connection) -> Result<usize> {
    let chats: Vec<(String, i64)> = {
        let mut stmt = conn.prepare("SELECT jid, unread_count FROM chats")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut fixed = 0;
    for (jid, stored) in chats {
        // Messages answered by the owner are read.
        conn.execute(
            "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0
               AND ts <= (SELECT COALESCE(max(ts), 0) FROM messages WHERE chat_jid = ?1 AND from_me = 1)",
            params![jid],
        )?;
        let flagged: i64 = conn.query_row(
            "SELECT count(*) FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0",
            params![jid],
            |r| r.get(0),
        )?;
        let last_from_me: Option<bool> = conn
            .query_row(
                "SELECT from_me FROM messages WHERE chat_jid = ?1 ORDER BY ts DESC, rowid DESC LIMIT 1",
                params![jid],
                |r| r.get(0),
            )
            .optional()?;
        // A count that only came from history sync becomes per-message flags,
        // unless the owner has replied since.
        if stored > flagged && last_from_me == Some(false) {
            apply_unread_count(conn, &jid, stored)?;
        } else {
            recompute_unread(conn, &jid)?;
        }
        let now_count: i64 =
            conn.query_row("SELECT unread_count FROM chats WHERE jid = ?1", params![jid], |r| r.get(0))?;
        if now_count != stored {
            fixed += 1;
        }
    }
    Ok(fixed)
}

/// WhatsApp "mark as unread" from another device.
pub fn mark_chat_unread_local(conn: &Connection, chat_jid: &str) -> Result<()> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    let unread: i64 = conn.query_row(
        "SELECT count(*) FROM messages WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0",
        params![chat_jid],
        |r| r.get(0),
    )?;
    if unread == 0 {
        apply_unread_count(conn, chat_jid, 1)?;
    }
    Ok(())
}

/// App-state `markChatAsRead`: incoming messages up to `until_ts` (all when
/// absent) plus any explicitly listed message ids become read.
pub fn mark_chat_read_until(conn: &Connection, chat_jid: &str, until_ts: Option<i64>, ids: &[String]) -> Result<usize> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    let mut changed = conn.execute(
        "UPDATE messages SET is_read = 1
         WHERE chat_jid = ?1 AND from_me = 0 AND is_read = 0 AND (?2 IS NULL OR ts <= ?2)",
        params![chat_jid, until_ts],
    )?;
    for id in ids {
        changed += conn.execute(
            "UPDATE messages SET is_read = 1 WHERE chat_jid = ?1 AND id = ?2 AND is_read = 0",
            params![chat_jid, id],
        )?;
    }
    recompute_unread(conn, chat_jid)?;
    Ok(changed)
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

pub fn get_message_by_rowid(conn: &Connection, rowid: i64) -> Result<Option<MessageRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {MESSAGE_COLS} FROM messages m WHERE m.rowid = ?1"),
            params![rowid],
            message_from_row,
        )
        .optional()?)
}

// ---------------------------------------------------------------------------
// Quoted messages
// ---------------------------------------------------------------------------

/// One line of at most `max` characters (whitespace collapsed, `…` when cut).
pub fn excerpt(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        flat.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    } else {
        flat
    }
}

fn excerpt_of_stored(q: &MessageRow) -> String {
    if q.deleted {
        return "(message deleted)".into();
    }
    match q.transcript.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(t) if q.is_voice_like() => format!("[{} transcript] {t}", q.kind),
        _ => preview_text(&q.kind, q.text.as_deref(), false),
    }
}

/// Fill [`MessageRow::quote`] for replies (and reactions): from the stored
/// original when we have it, otherwise from the copy embedded in the reply.
/// `own_jid` is the account's phone-number JID, to recognise quotes of the owner.
pub fn attach_quotes(conn: &Connection, rows: &mut [MessageRow], own_jid: Option<&str>) -> Result<()> {
    let sql = format!("SELECT {MESSAGE_COLS} FROM messages m WHERE m.chat_jid = ?1 AND m.id = ?2");
    let mut stmt = conn.prepare_cached(&sql)?;
    for m in rows.iter_mut() {
        let Some(qid) = m.quoted_id.as_deref() else { continue };
        let stored = stmt.query_row(params![m.chat_jid, qid], message_from_row).optional()?;
        m.quote = match stored {
            Some(q) => Some(QuotedView {
                stored: true,
                from_me: q.from_me,
                sender_name: if q.from_me { None } else { q.sender_name.clone() },
                excerpt: excerpt_of_stored(&q),
                sender_jid: q.sender_jid,
                ts: Some(q.ts),
            }),
            None if m.quoted_excerpt.is_some() || m.quoted_sender_jid.is_some() => {
                let from_me = own_jid.is_some() && m.quoted_sender_jid.as_deref() == own_jid;
                let sender_name = match (&m.quoted_sender_jid, from_me) {
                    (Some(j), false) => get_contact(conn, j)?
                        .and_then(|c| c.full_name.or(c.first_name).or(c.business_name).or(c.push_name)),
                    _ => None,
                };
                Some(QuotedView {
                    stored: false,
                    from_me,
                    sender_jid: m.quoted_sender_jid.clone(),
                    sender_name,
                    ts: None,
                    excerpt: m.quoted_excerpt.clone().unwrap_or_default(),
                })
            }
            None => None,
        };
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Voice-note transcription jobs
// ---------------------------------------------------------------------------

/// When transcription first ran for this account (the backlog window is
/// counted back from here). Set on first call.
pub fn transcription_anchor(conn: &Connection) -> Result<i64> {
    if let Some(v) = kv_get(conn, "transcription_anchor_at")?.and_then(|v| v.parse().ok()) {
        return Ok(v);
    }
    let t = now();
    kv_set(conn, "transcription_anchor_at", &t.to_string())?;
    Ok(t)
}

/// Queue downloaded voice notes (and audio when `audio`) at or after `since`
/// that were never queued. Returns how many were queued.
pub fn queue_new_transcriptions(conn: &Connection, voice: bool, audio: bool, since: i64) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE messages SET transcript_status = 'pending', transcript_priority = 0, transcript_updated_at = ?4
         WHERE ((kind = 'voice' AND ?1) OR (kind = 'audio' AND ?2))
           AND ts >= ?3 AND transcript_status IS NULL AND media_status = 'downloaded' AND deleted = 0",
        params![voice, audio, since, now()],
    )?)
}

/// Queue all voice notes (and audio when `audio`) since `since` (all when
/// `None`) without a transcript, including failed ones. Returns how many.
pub fn queue_transcription_backlog(conn: &Connection, voice: bool, audio: bool, since: Option<i64>) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE messages SET transcript_status = 'pending', transcript_priority = 0, transcript_engine = NULL,
            transcript_error = NULL, transcript_updated_at = ?4
         WHERE ((kind = 'voice' AND ?1) OR (kind = 'audio' AND ?2))
           AND (?3 IS NULL OR ts >= ?3) AND deleted = 0
           AND (transcript_status IS NULL OR transcript_status = 'failed')",
        params![voice, audio, since, now()],
    )?)
}

/// Queue specific messages (explicit requests). Done or running messages are
/// only queued again when `force`. `engine` is the requested engine (None = automatic).
pub fn queue_transcriptions(
    conn: &Connection,
    rowids: &[i64],
    priority: i64,
    engine: Option<&str>,
    force: bool,
) -> Result<usize> {
    let mut n = 0;
    for rowid in rowids {
        n += conn.execute(
            "UPDATE messages SET transcript_status = 'pending', transcript_priority = ?2,
                transcript_engine = ?3, transcript_error = NULL, transcript_updated_at = ?5
             WHERE rowid = ?1 AND (?4 OR transcript_status IS NULL OR transcript_status IN ('failed', 'skipped', 'pending'))
               AND COALESCE(transcript_status, '') != 'running'",
            params![rowid, priority, engine, force, now()],
        )?;
    }
    Ok(n)
}

/// After a restart nothing is running any more.
pub fn reset_running_transcriptions(conn: &Connection) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE messages SET transcript_status = 'pending' WHERE transcript_status = 'running'",
        [],
    )?)
}

#[derive(Debug, Clone, PartialEq)]
pub struct TranscriptionJob {
    pub rowid: i64,
    /// Requested engine (None = automatic).
    pub engine: Option<String>,
}

/// Pending jobs, explicit requests first, then newest first.
pub fn next_transcription_jobs(conn: &Connection, limit: i64) -> Result<Vec<TranscriptionJob>> {
    let mut stmt = conn.prepare_cached(
        "SELECT rowid, transcript_engine FROM messages WHERE transcript_status = 'pending'
         ORDER BY transcript_priority DESC, ts DESC, rowid DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| Ok(TranscriptionJob { rowid: r.get(0)?, engine: r.get(1)? }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Claim a pending job; false if someone else has it or it was not pending.
pub fn start_transcription(conn: &Connection, rowid: i64) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE messages SET transcript_status = 'running', transcript_updated_at = ?2
         WHERE rowid = ?1 AND transcript_status = 'pending'",
        params![rowid, now()],
    )? > 0)
}

/// Record the outcome of a job. The transcript text is only replaced on success.
pub fn finish_transcription(
    conn: &Connection,
    rowid: i64,
    status: &str,
    engine: Option<&str>,
    language: Option<&str>,
    text: Option<&str>,
    error: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE messages SET transcript_status = ?2, transcript_engine = ?3, transcript_language = ?4,
            transcript = CASE WHEN ?2 = 'done' THEN ?5 ELSE transcript END,
            transcript_error = ?6, transcript_priority = 0, transcript_updated_at = ?7
         WHERE rowid = ?1",
        params![rowid, status, engine, language, text, error, now()],
    )?;
    Ok(())
}

/// Voice notes (and audio when `audio`) of a chat in a time range, oldest first.
pub fn voice_messages(
    conn: &Connection,
    chat_jid: &str,
    from_ts: Option<i64>,
    to_ts: Option<i64>,
    audio: bool,
    limit: i64,
) -> Result<Vec<MessageRow>> {
    let sql = format!(
        "SELECT {MESSAGE_COLS} FROM messages m
         WHERE m.chat_jid = ?1 AND (m.kind = 'voice' OR (?4 AND m.kind = 'audio')) AND m.deleted = 0
           AND (?2 IS NULL OR m.ts >= ?2) AND (?3 IS NULL OR m.ts <= ?3)
         ORDER BY m.ts DESC LIMIT ?5"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt
        .query_map(params![chat_jid, from_ts, to_ts, audio, limit], message_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.reverse();
    Ok(rows)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct TranscriptionStats {
    pub done: i64,
    pub pending: i64,
    pub running: i64,
    pub failed: i64,
    pub skipped: i64,
    /// Voice notes never queued (older than the backlog window, or media missing).
    pub not_queued: i64,
}

pub fn transcription_stats(conn: &Connection) -> Result<TranscriptionStats> {
    let mut s = TranscriptionStats::default();
    let mut stmt = conn.prepare(
        "SELECT transcript_status, count(*) FROM messages WHERE kind IN ('voice', 'audio') AND deleted = 0
         GROUP BY transcript_status",
    )?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (status, n) in rows {
        match status.as_deref() {
            Some("done") => s.done += n,
            Some("pending") => s.pending += n,
            Some("running") => s.running += n,
            Some("failed") => s.failed += n,
            Some("skipped") => s.skipped += n,
            _ => s.not_queued += n,
        }
    }
    Ok(s)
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
            assert_eq!(chats[0].unread_count, 0, "replying marks earlier messages read");
            assert_eq!(chats[0].last_message_preview.as_deref(), Some("world"));
            assert_eq!(chats[0].last_from_me, Some(true));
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
    fn lid_and_phone_number_are_one_chat() {
        const LID: &str = "123456789012345@lid";
        const PN: &str = "972500000001@s.whatsapp.net";
        let (_d, db) = temp_db();
        db.with(|c| {
            // Before the mapping is known the person is split across two chats.
            insert_message(c, &msg(LID, "L1", "hello via lid", 10, false))?;
            insert_message(c, &msg(LID, "DUP", "same message twice", 15, false))?;
            insert_message(c, &msg(PN, "P1", "hello via phone", 20, false))?;
            insert_message(c, &msg(PN, "DUP", "same message twice", 15, false))?;
            upsert_contact(c, &ContactUpdate { jid: LID.into(), lid: Some("123456789012345".into()), push_name: Some("Dana".into()), ..Default::default() })?;
            upsert_chat_name(c, LID, "Dana L")?;
            // A group message whose sender is addressed by LID.
            insert_message(c, &NewMessage { sender_jid: Some(LID.into()), ..msg("120363000000000009@g.us", "G1", "group hi", 30, false) })?;
            assert_eq!(list_chats(c, None, false, false, true, 10, 0)?.len(), 3);
            assert_eq!(unmapped_lids(c)?, vec![LID.to_string()]);

            let moved = record_lid_mapping(c, "123456789012345", "972500000001")?;
            assert!(moved >= 2);
            assert!(unmapped_lids(c)?.is_empty());

            // One chat, all messages, duplicate collapsed, unread summed, name kept.
            let chats = list_chats(c, None, false, false, true, 10, 0)?;
            assert_eq!(chats.len(), 2, "{chats:?}");
            let dm = get_chat(c, PN)?.unwrap();
            assert_eq!(dm.jid, PN);
            assert_eq!(dm.name.as_deref(), Some("Dana L"));
            assert_eq!(dm.unread_count, 3, "unread = distinct unread incoming messages");
            let rows = read_chat(c, PN, None, None, 10)?;
            let ids: Vec<_> = rows.iter().map(|m| m.id.as_str()).collect();
            assert_eq!(ids, ["L1", "DUP", "P1"]);
            // Moved messages remember their wire address (receipts go there).
            assert_eq!(rows[0].receipt_chat(), LID);
            assert_eq!(rows[2].receipt_chat(), PN);
            // Looking up by LID finds the same chat; FTS still works after the move.
            assert_eq!(get_chat(c, LID)?.unwrap().jid, PN);
            let q = fts_query("lid", false).unwrap();
            let hits = search_messages(c, &SearchParams { fts_query: &q, chat_jid: Some(PN), from_ts: None, to_ts: None, include_groups: true, limit: 5 })?;
            assert_eq!(hits.len(), 1);
            // Group sender canonicalised, wire sender kept.
            let g = get_message(c, Some("120363000000000009@g.us"), "G1")?.unwrap();
            assert_eq!(g.sender_jid.as_deref(), Some(PN));
            assert_eq!(g.receipt_sender(), Some(LID));
            // One contact with both identities.
            let ct = get_contact(c, LID)?.unwrap();
            assert_eq!(ct.jid, PN);
            assert_eq!(ct.phone.as_deref(), Some("972500000001"));
            assert_eq!(ct.lid.as_deref(), Some("123456789012345"));
            assert_eq!(ct.push_name.as_deref(), Some("Dana"));
            assert_eq!(search_contacts(c, "Dana", 10)?.len(), 1);

            // New traffic addressed by LID lands in the phone-number chat.
            insert_message(c, &msg(LID, "L2", "later via lid", 40, false))?;
            apply_edit(c, LID, "L2", "edited via lid")?;
            let last = get_message(c, Some(PN), "L2")?.unwrap();
            assert_eq!(last.text.as_deref(), Some("edited via lid"));
            assert_eq!(last.wire_chat_jid.as_deref(), Some(LID));
            assert_eq!(list_chats(c, None, false, false, true, 10, 0)?.len(), 2);
            // Idempotent.
            assert_eq!(record_lid_mapping(c, "123456789012345", "972500000001")?, 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn unread_state_follows_all_devices() {
        const C: &str = "972500000002@s.whatsapp.net";
        let (_d, db) = temp_db();
        db.with(|c| {
            for (i, ts) in [(1, 10), (2, 11), (3, 12)] {
                insert_message(c, &msg(C, &format!("I{i}"), "hi", ts, false))?;
            }
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 3);
            assert_eq!(list_chats(c, None, true, false, true, 10, 0)?.len(), 1);

            // Read on the phone: read-self receipt for two of them.
            assert_eq!(mark_ids_read_anywhere(c, C, &["I1".into(), "I2".into()])?, 2);
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 1);

            // A reply from any device clears everything before it.
            insert_message(c, &msg(C, "ME1", "on my way", 13, true))?;
            let chat = get_chat(c, C)?.unwrap();
            assert_eq!(chat.unread_count, 0);
            assert_eq!(chat.last_from_me, Some(true));
            assert!(list_chats(c, None, true, false, true, 10, 0)?.is_empty());

            // New incoming message after the reply is unread again.
            insert_message(c, &msg(C, "I4", "thanks", 14, false))?;
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 1);
            assert_eq!(get_chat(c, C)?.unwrap().last_from_me, Some(false));

            // markChatAsRead up to a timestamp leaves later messages unread.
            insert_message(c, &msg(C, "I5", "later", 20, false))?;
            assert_eq!(mark_chat_read_until(c, C, Some(14), &[])?, 1);
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 1, "I5 is after the range");
            assert_eq!(mark_chat_read_until(c, C, Some(0), &["I5".into()])?, 1);
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 0);
            insert_message(c, &msg(C, "I6", "again", 21, false))?;

            // App-state sync: chat read elsewhere, then marked unread elsewhere.
            mark_chat_read_until(c, C, None, &[])?;
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 0);
            mark_chat_unread_local(c, C)?;
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 1);

            // History counts become per-message flags after the last reply only.
            apply_unread_count(c, C, 5)?;
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 3, "only the 3 messages after my reply can be unread");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn normalization_repairs_stale_counters() {
        let (_d, db) = temp_db();
        db.with(|c| {
            // Stale state from an older version: counter 13, but the owner replied last.
            insert_message(c, &msg("1@s.whatsapp.net", "A", "q", 10, false))?;
            insert_message(c, &NewMessage { source: "history".into(), ..msg("1@s.whatsapp.net", "B", "answer", 20, true) })?;
            c.execute("UPDATE messages SET is_read = 0 WHERE id = 'A'", [])?;
            c.execute("UPDATE chats SET unread_count = 13 WHERE jid = '1@s.whatsapp.net'", [])?;
            // A history-only count on a chat whose last message is incoming.
            for (id, ts) in [("H1", 1), ("H2", 2), ("H3", 3)] {
                insert_message(c, &NewMessage { is_read: true, source: "history".into(), ..msg("2@s.whatsapp.net", id, "x", ts, false) })?;
            }
            c.execute("UPDATE chats SET unread_count = 2 WHERE jid = '2@s.whatsapp.net'", [])?;

            normalize_unread_state(c)?;
            assert_eq!(get_chat(c, "1@s.whatsapp.net")?.unwrap().unread_count, 0);
            assert_eq!(get_chat(c, "2@s.whatsapp.net")?.unwrap().unread_count, 2);
            let unread: Vec<_> = unread_incoming(c, "2@s.whatsapp.net", 10)?.into_iter().map(|m| m.id).collect();
            assert_eq!(unread, ["H3", "H2"], "the latest two are the unread ones");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn names_fall_back_to_push_name_and_previews_to_latest_message() {
        let (_d, db) = temp_db();
        db.with(|c| {
            // Chat meta from history claims activity newer than any stored message.
            set_chat_meta(c, "3@s.whatsapp.net", None, Some(false), Some(500))?;
            insert_message(c, &NewMessage { sender_name: Some("Adir".into()), ..msg("3@s.whatsapp.net", "T", "hey", 10, false) })?;
            insert_message(c, &NewMessage { kind: "reaction".into(), text: Some("👍".into()), sender_name: None, ..msg("3@s.whatsapp.net", "R", "", 20, false) })?;
            let chat = get_chat(c, "3@s.whatsapp.net")?.unwrap();
            assert_eq!(chat.name.as_deref(), Some("Adir"), "push name from their messages");
            assert_eq!(chat.last_message_preview.as_deref(), Some("[reaction 👍]"));
            assert_eq!(list_chats(c, Some("adir"), false, false, true, 10, 0)?.len(), 1, "searchable by push name");

            insert_message(c, &NewMessage { kind: "sticker".into(), text: None, ..msg("3@s.whatsapp.net", "S", "", 30, false) })?;
            assert_eq!(get_chat(c, "3@s.whatsapp.net")?.unwrap().last_message_preview.as_deref(), Some("[sticker]"));
            apply_revoke(c, "3@s.whatsapp.net", "S")?;
            assert_eq!(get_chat(c, "3@s.whatsapp.net")?.unwrap().last_message_preview.as_deref(), Some("(message deleted)"));

            // A saved contact name wins; groups never take a sender's name.
            upsert_contact(c, &ContactUpdate { jid: "3@s.whatsapp.net".into(), full_name: Some("Adir Hankin".into()), ..Default::default() })?;
            assert_eq!(get_chat(c, "3@s.whatsapp.net")?.unwrap().name.as_deref(), Some("Adir Hankin"));
            insert_message(c, &NewMessage { sender_name: Some("Someone".into()), ..msg("120363000000000005@g.us", "G", "x", 40, false) })?;
            assert_eq!(get_chat(c, "120363000000000005@g.us")?.unwrap().name, None);
            assert_eq!(unnamed_groups(c, 10)?, vec!["120363000000000005@g.us".to_string()]);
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

    fn search(c: &Connection, words: &str) -> Result<Vec<MessageRow>> {
        let q = fts_query(words, false).unwrap();
        search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })
    }

    #[test]
    fn upgrade_reindexes_existing_messages_and_indexes_transcripts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        let keys = Keys::derive("test master secret that is at least 32 chars");
        {
            // A database from before this migration, with indexed messages.
            let conn = open_connection(&path, &keys.messages_db).unwrap();
            for sql in &MIGRATIONS[..2] {
                conn.execute_batch(sql).unwrap();
            }
            conn.pragma_update(None, "user_version", 2).unwrap();
            conn.execute(
                "INSERT INTO messages (chat_jid, id, from_me, ts, kind, text, source)
                 VALUES ('1@s.whatsapp.net', 'OLD', 0, 1, 'text', 'legacy words', 'live')",
                [],
            )
            .unwrap();
        }
        let db = Db::open(&path, &keys.messages_db).unwrap();
        db.with(|c| {
            assert_eq!(search(c, "legacy")?.len(), 1, "existing rows are in the rebuilt index");
            let rowid = insert_message(c, &NewMessage { kind: "voice".into(), text: Some("(4s)".into()), ..msg("1@s.whatsapp.net", "V", "", 5, false) })?.unwrap();
            assert!(search(c, "חדש")?.is_empty());
            finish_transcription(c, rowid, "done", Some("local"), Some("he"), Some("קול חדש לגמרי"), None)?;
            let hits = search(c, "חדש")?;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].transcript_snippet.as_deref(), Some("קול «חדש» לגמרי"));
            assert_eq!(hits[0].snippet.as_deref(), Some("(4s)"), "the body is not highlighted");
            // A failed re-transcription keeps the transcript; a new one replaces it.
            finish_transcription(c, rowid, "failed", None, None, None, Some("boom"))?;
            assert_eq!(search(c, "חדש")?.len(), 1);
            finish_transcription(c, rowid, "done", Some("google"), Some("he"), Some("משהו אחר"), None)?;
            assert!(search(c, "חדש")?.is_empty());
            assert_eq!(search(c, "אחר")?.len(), 1);
            c.execute("DELETE FROM messages WHERE rowid = ?1", [rowid])?;
            assert!(search(c, "אחר")?.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn transcription_queue() {
        let (_d, db) = temp_db();
        db.with(|c| {
            let voice = |id: &str, ts: i64, status: &str| NewMessage {
                kind: "voice".into(),
                media_status: Some(status.into()),
                ..msg("1@s.whatsapp.net", id, "", ts, false)
            };
            let a = insert_message(c, &voice("A", 100, "downloaded"))?.unwrap();
            let b = insert_message(c, &voice("B", 200, "downloaded"))?.unwrap();
            let _not_yet = insert_message(c, &voice("C", 300, "pending"))?.unwrap();
            let old = insert_message(c, &voice("D", 10, "downloaded"))?.unwrap();
            let audio = insert_message(c, &NewMessage { kind: "audio".into(), ..voice("E", 400, "downloaded") })?.unwrap();
            assert_eq!(queue_new_transcriptions(c, true, false, 50)?, 2, "only downloaded voice notes in the window");
            assert_eq!(queue_new_transcriptions(c, true, false, 50)?, 0, "idempotent");
            // Explicit requests come first, then newest first.
            queue_transcriptions(c, &[old], 1, Some("local"), false)?;
            let jobs = next_transcription_jobs(c, 10)?;
            assert_eq!(jobs.iter().map(|j| j.rowid).collect::<Vec<_>>(), [old, b, a]);
            assert_eq!(jobs[0].engine.as_deref(), Some("local"));
            assert!(start_transcription(c, b)?);
            assert!(!start_transcription(c, b)?, "claimed once");
            assert_eq!(queue_transcriptions(c, &[b], 1, None, true)?, 0, "a running job is left alone");
            finish_transcription(c, b, "done", Some("local"), Some("he"), Some("text"), None)?;
            assert_eq!(queue_transcriptions(c, &[b], 1, None, false)?, 0, "done stays done");
            assert_eq!(queue_transcriptions(c, &[b], 1, None, true)?, 1, "unless forced");
            assert!(start_transcription(c, a)?);
            assert_eq!(reset_running_transcriptions(c)?, 1);
            let s = transcription_stats(c)?;
            assert_eq!((s.pending, s.not_queued), (3, 2));
            assert_eq!(queue_transcription_backlog(c, true, true, None)?, 2, "C and the audio file");
            let _ = audio;
            assert_eq!(voice_messages(c, "1@s.whatsapp.net", Some(100), Some(300), false, 10)?.len(), 3);
            let anchor = transcription_anchor(c)?;
            assert_eq!(transcription_anchor(c)?, anchor, "fixed once set");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn quotes_come_from_the_store_or_the_embedded_copy() {
        const C: &str = "972500000003@s.whatsapp.net";
        const LID: &str = "555000111222333@lid";
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(C, "ORIG", "the original   message\nwith lines", 10, true))?;
            insert_message(c, &NewMessage { quoted_id: Some("ORIG".into()), ..msg(C, "R1", "reply", 20, false) })?;
            insert_message(c, &NewMessage {
                quoted_id: Some("GONE".into()),
                quoted_sender_jid: Some(LID.into()),
                quoted_excerpt: Some("long gone".into()),
                ..msg(C, "R2", "reply 2", 30, false)
            })?;
            insert_message(c, &NewMessage {
                quoted_id: Some("MINE".into()),
                quoted_sender_jid: Some("972500000099@s.whatsapp.net".into()),
                quoted_excerpt: Some("something I said".into()),
                ..msg(C, "R3", "reply 3", 40, false)
            })?;
            // The LID of the quoted sender becomes known later.
            record_lid_mapping(c, "555000111222333", "972500000004")?;
            upsert_contact(c, &ContactUpdate { jid: "972500000004@s.whatsapp.net".into(), push_name: Some("Gal".into()), ..Default::default() })?;
            let mut rows = read_chat(c, C, None, None, 10)?;
            attach_quotes(c, &mut rows, Some("972500000099@s.whatsapp.net"))?;
            assert_eq!(rows[0].quote, None);
            let q1 = rows[1].quote.clone().unwrap();
            assert!(q1.stored && q1.from_me);
            assert_eq!((q1.ts, q1.excerpt.as_str()), (Some(10), "the original   message\nwith lines"));
            assert_eq!(excerpt(&q1.excerpt, 20), "the original messag…");
            let q2 = rows[2].quote.clone().unwrap();
            assert!(!q2.stored && !q2.from_me);
            assert_eq!(q2.sender_jid.as_deref(), Some("972500000004@s.whatsapp.net"));
            assert_eq!(q2.sender_name.as_deref(), Some("Gal"));
            assert_eq!((q2.ts, q2.excerpt.as_str()), (None, "long gone"));
            let q3 = rows[3].quote.clone().unwrap();
            assert!(q3.from_me && q3.sender_name.is_none());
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
