//! Encrypted (SQLCipher) application database: messages with an FTS5 index,
//! chats, contacts, OAuth state, audit log, approvals and the allowlist.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

use crate::crypto::{Key32, sqlcipher_key_pragma};

pub mod history;
pub mod insights;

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
    -- chat names from history
    ALTER TABLE contacts ADD COLUMN username TEXT;
    "#,
    r#"
    -- access control: per-group access levels, excluded chats, two-step sends
    -- Groups without a row have no access (level "none").
    CREATE TABLE group_access (
        jid TEXT PRIMARY KEY,
        level TEXT NOT NULL CHECK (level IN ('read', 'read_write')),
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL
    );
    -- Chats that are never stored, shown or messaged.
    CREATE TABLE excluded_chats (
        jid TEXT PRIMARY KEY,
        note TEXT,
        added_at INTEGER NOT NULL,
        added_by TEXT NOT NULL
    );
    -- Files of purged data, deleted from disk by the next sweep.
    CREATE TABLE media_trash (
        path TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('media', 'staged')),
        PRIMARY KEY (path, kind)
    );
    -- prepare_send -> confirm_send: the exact payload, bound to a client and account.
    CREATE TABLE staged_sends (
        token_hash TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        client_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        target_jid TEXT NOT NULL,
        payload TEXT NOT NULL,
        file_path TEXT,
        digest TEXT NOT NULL,
        status TEXT NOT NULL,
        decided_at INTEGER
    );
    CREATE INDEX staged_sends_status ON staged_sends(status, expires_at);
    ALTER TABLE chats ADD COLUMN participant_count INTEGER;
    "#,
    r#"
    -- read sync and scheduled messages
    -- Reads reported by the owner's other devices (receipts, app state).
    -- `applied_at` is NULL while the message is not stored yet; `chat_jid` is
    -- '' when the receipt named no usable chat.
    CREATE TABLE read_markers (
        msg_id TEXT NOT NULL,
        chat_jid TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        applied_at INTEGER,
        PRIMARY KEY (msg_id, chat_jid)
    );
    CREATE INDEX read_markers_created ON read_markers(created_at);
    -- Per chat: incoming messages up to `read_until` are read.
    CREATE TABLE chat_read_state (
        chat_jid TEXT PRIMARY KEY,
        read_until INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE scheduled_messages (
        id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        target_jid TEXT NOT NULL,
        payload TEXT NOT NULL,
        due_at INTEGER NOT NULL,
        timezone TEXT NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        result TEXT,
        message_id TEXT
    );
    CREATE INDEX scheduled_messages_due ON scheduled_messages(status, due_at);
    "#,
    r#"
    -- media recovery
    -- Per-message media state beyond `media_status` (pending / downloaded /
    -- failed / reupload_requested / unavailable / skipped / too_large):
    -- attempts, phone re-upload requests and the recovery queue.
    ALTER TABLE messages ADD COLUMN media_attempts INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE messages ADD COLUMN media_last_attempt_at INTEGER;
    ALTER TABLE messages ADD COLUMN media_reupload_requests INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE messages ADD COLUMN media_reupload_requested_at INTEGER;
    ALTER TABLE messages ADD COLUMN media_updated_at INTEGER;
    -- 1 while the message waits in the recovery queue.
    ALTER TABLE messages ADD COLUMN media_recover_pending INTEGER NOT NULL DEFAULT 0;
    -- When it was (last) queued; kept afterwards for progress reporting.
    ALTER TABLE messages ADD COLUMN media_recover_queued_at INTEGER;
    -- Earliest time the queue may try it again (after a retryable failure).
    ALTER TABLE messages ADD COLUMN media_recover_after INTEGER;
    -- Queue attempts since it was (last) queued.
    ALTER TABLE messages ADD COLUMN media_recover_attempts INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX messages_media_recover ON messages(ts) WHERE media_recover_pending = 1;
    CREATE INDEX messages_media_ts ON messages(ts) WHERE media_status IS NOT NULL;
    CREATE INDEX messages_media_status ON messages(media_status, ts) WHERE media_status IS NOT NULL;
    "#,
    r#"
    -- organisation, reactions and edit history
    -- Chat organisation synced from WhatsApp (pin, mute) next to `archived`.
    ALTER TABLE chats ADD COLUMN pinned_at INTEGER;
    ALTER TABLE chats ADD COLUMN mute_until INTEGER;

    -- Labels: WhatsApp labels/lists (source 'whatsapp', keyed by wa_id) and
    -- server-side tags (source 'custom', never sent to WhatsApp).
    CREATE TABLE labels (
        id INTEGER PRIMARY KEY,
        source TEXT NOT NULL,
        wa_id TEXT,
        name TEXT NOT NULL,
        color INTEGER,
        list_type TEXT,
        deleted INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        UNIQUE(source, wa_id)
    );
    CREATE TABLE chat_labels (
        label_id INTEGER NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
        chat_jid TEXT NOT NULL,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (label_id, chat_jid)
    );
    CREATE INDEX chat_labels_chat ON chat_labels(chat_jid);

    -- Reactions aggregated on the target message: the latest reaction of each
    -- reactor ('me' for the owner). An empty emoji records a removal.
    CREATE TABLE reactions (
        chat_jid TEXT NOT NULL,
        target_id TEXT NOT NULL,
        reactor_jid TEXT NOT NULL,
        from_me INTEGER NOT NULL,
        reactor_name TEXT,
        emoji TEXT NOT NULL,
        ts INTEGER NOT NULL,
        reaction_id TEXT,
        PRIMARY KEY (chat_jid, target_id, reactor_jid)
    );

    -- Edits and deletions keep earlier text.
    ALTER TABLE messages ADD COLUMN edited_at INTEGER;
    ALTER TABLE messages ADD COLUMN deleted_at INTEGER;
    CREATE TABLE message_versions (
        id INTEGER PRIMARY KEY,
        chat_jid TEXT NOT NULL,
        message_id TEXT NOT NULL,
        text TEXT,
        valid_from INTEGER NOT NULL,
        reason TEXT NOT NULL,
        recorded_at INTEGER NOT NULL
    );
    CREATE INDEX message_versions_msg ON message_versions(chat_jid, message_id);
    -- Edits/deletions that arrived before the message they change.
    CREATE TABLE pending_mutations (
        chat_jid TEXT NOT NULL,
        target_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        text TEXT,
        ts INTEGER NOT NULL,
        received_at INTEGER NOT NULL,
        PRIMARY KEY (chat_jid, target_id, kind, ts)
    );

    -- Earlier versions stored reactions as standalone messages: fold them in.
    INSERT INTO reactions (chat_jid, target_id, reactor_jid, from_me, reactor_name, emoji, ts, reaction_id)
    SELECT chat_jid, quoted_id,
           CASE WHEN from_me THEN 'me' ELSE COALESCE(sender_jid, chat_jid) END,
           from_me, sender_name,
           CASE WHEN text IS NULL OR text = '(reaction removed)' THEN '' ELSE text END,
           ts, id
    FROM messages WHERE kind = 'reaction' AND quoted_id IS NOT NULL ORDER BY ts, rowid
    ON CONFLICT(chat_jid, target_id, reactor_jid) DO UPDATE SET
        emoji = excluded.emoji, ts = excluded.ts, reaction_id = excluded.reaction_id,
        reactor_name = COALESCE(excluded.reactor_name, reactions.reactor_name)
    WHERE excluded.ts >= reactions.ts;
    DELETE FROM messages WHERE kind = 'reaction';
    UPDATE chats SET unread_count = (
        SELECT count(*) FROM messages m WHERE m.chat_jid = chats.jid AND m.from_me = 0 AND m.is_read = 0);
    "#,
    r#"
    -- insights: indexes for awaiting_reply / chat_stats / chat_digest, stored summaries
    CREATE INDEX messages_chat_dir_ts ON messages(chat_jid, from_me, ts);
    CREATE INDEX messages_ts ON messages(ts);

    CREATE TABLE summaries (
        id INTEGER PRIMARY KEY,
        chat_jid TEXT,
        period_from INTEGER,
        period_to INTEGER,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        tags TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        created_by TEXT NOT NULL
    );
    CREATE INDEX summaries_chat ON summaries(chat_jid, created_at);
    CREATE INDEX summaries_created ON summaries(created_at);
    CREATE VIRTUAL TABLE summaries_fts USING fts5(
        title, body, tags,
        content='summaries', content_rowid='id',
        tokenize='unicode61 remove_diacritics 2'
    );
    CREATE TRIGGER summaries_ai AFTER INSERT ON summaries BEGIN
        INSERT INTO summaries_fts(rowid, title, body, tags) VALUES (new.id, new.title, new.body, new.tags);
    END;
    CREATE TRIGGER summaries_ad AFTER DELETE ON summaries BEGIN
        INSERT INTO summaries_fts(summaries_fts, rowid, title, body, tags) VALUES ('delete', old.id, old.title, old.body, old.tags);
    END;
    CREATE TRIGGER summaries_au AFTER UPDATE ON summaries BEGIN
        INSERT INTO summaries_fts(summaries_fts, rowid, title, body, tags) VALUES ('delete', old.id, old.title, old.body, old.tags);
        INSERT INTO summaries_fts(rowid, title, body, tags) VALUES (new.id, new.title, new.body, new.tags);
    END;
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
    r#"
    -- lid merge indexes
    -- Merging a LID identity into its phone number (record_lid_mapping, also
    -- run for every known mapping after an upgrade) must not scan all messages.
    CREATE INDEX messages_quoted_sender ON messages(quoted_sender_jid) WHERE quoted_sender_jid IS NOT NULL;
    CREATE INDEX reactions_reactor ON reactions(reactor_jid);
    "#,
    r#"
    -- hebrew prefix search
    -- Hebrew words carry prefix letters (ו ה ב כ ל מ ש): index each word also
    -- without them (wa_stems, see hebrew.rs) so "צירים" finds "לצירים".
    -- `search_stems` stays NULL in `messages`: it only exists so the external
    -- content table has every indexed column. The index is filled by the
    -- triggers, never by 'rebuild' (that would drop the stems).
    ALTER TABLE messages ADD COLUMN search_stems TEXT;
    DROP TRIGGER messages_ai;
    DROP TRIGGER messages_ad;
    DROP TRIGGER messages_au;
    DROP TABLE messages_fts;
    CREATE VIRTUAL TABLE messages_fts USING fts5(
        text, sender_name, transcript, search_stems,
        content='messages', content_rowid='rowid',
        tokenize='unicode61 remove_diacritics 2'
    );
    CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
        INSERT INTO messages_fts(rowid, text, sender_name, transcript, search_stems)
        VALUES (new.rowid, new.text, new.sender_name, new.transcript, wa_stems(new.text, new.transcript));
    END;
    CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name, transcript, search_stems)
        VALUES ('delete', old.rowid, old.text, old.sender_name, old.transcript, wa_stems(old.text, old.transcript));
    END;
    CREATE TRIGGER messages_au AFTER UPDATE OF text, sender_name, transcript ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, text, sender_name, transcript, search_stems)
        VALUES ('delete', old.rowid, old.text, old.sender_name, old.transcript, wa_stems(old.text, old.transcript));
        INSERT INTO messages_fts(rowid, text, sender_name, transcript, search_stems)
        VALUES (new.rowid, new.text, new.sender_name, new.transcript, wa_stems(new.text, new.transcript));
    END;
    INSERT INTO messages_fts(rowid, text, sender_name, transcript, search_stems)
        SELECT rowid, text, sender_name, transcript, wa_stems(text, transcript) FROM messages;
    "#,
    r#"
    -- older history pulls
    -- Chats whose older messages are being requested from the phone, page by
    -- page (see db/history.rs). The cursor is the oldest message the phone
    -- sent so far, which may be one that is not stored.
    CREATE TABLE history_pulls (
        chat_jid TEXT PRIMARY KEY,
        status TEXT NOT NULL,              -- queued / done / failed / stopped
        detail TEXT,
        until_ts INTEGER,
        cursor_id TEXT,
        cursor_from_me INTEGER,
        cursor_ts INTEGER,
        -- 1 once the phone answered to the chat's LID instead of its number.
        use_lid INTEGER NOT NULL DEFAULT 0,
        requests INTEGER NOT NULL DEFAULT 0,
        messages INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0,
        not_before INTEGER,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX history_pulls_queue ON history_pulls(updated_at) WHERE status = 'queued';
    -- Times of recent requests, for the daily cap.
    CREATE TABLE history_requests (at INTEGER NOT NULL);
    -- The unread count is recomputed on every insert: without this, storing a
    -- long chat's history gets slower with every message.
    CREATE INDEX messages_unread ON messages(chat_jid) WHERE from_me = 0 AND is_read = 0;
    "#,
];

/// Schema of the server registry database (`server.db`): accounts, OAuth,
/// admin sessions, per-connection account access and server-level audit.
/// Message data never lives here; each account has its own database
/// (which uses [`MIGRATIONS`]).
const SERVER_MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE accounts (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL UNIQUE,
        phone TEXT,
        key_scheme INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        linked_at INTEGER
    );
    CREATE TABLE client_accounts (
        client_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        PRIMARY KEY (client_id, account_id)
    );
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
    -- Single-use account-selection steps of the consent screen.
    CREATE TABLE oauth_consents (
        nonce TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    );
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
    CREATE TABLE kv (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
    );
"#];

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl Db {
    /// Open an account's message database.
    pub fn open(path: &Path, key: &Key32) -> Result<Self> {
        let db = Self::open_with(path, key, MIGRATIONS)?;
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
            if kv_get(c, "names_backfill_version")?.as_deref() != Some("1") {
                let tx = c.transaction()?;
                let filled = backfill_names(&tx)?;
                kv_set(&tx, "names_backfill_version", "1")?;
                tx.commit()?;
                if filled > 0 {
                    tracing::info!(updated = filled, "completed contact names from stored history");
                }
            }
            Ok(())
        })?;
        Ok(db)
    }

    /// Open the server registry database (`server.db`).
    pub fn open_server(path: &Path, key: &Key32) -> Result<Self> {
        Self::open_with(path, key, SERVER_MIGRATIONS)
    }

    fn open_with(path: &Path, key: &Key32, migrations: &[&str]) -> Result<Self> {
        let conn = open_connection(path, key)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate(migrations)?;
        Ok(db)
    }

    fn migrate(&self, migrations: &[&str]) -> Result<()> {
        let mut conn = self.lock();
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, sql) in migrations.iter().enumerate().skip(version as usize) {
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
    // Used by the messages_fts triggers (Hebrew prefix stems).
    crate::hebrew::register(&conn)?;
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
    /// WhatsApp username (people who chat by username instead of number).
    pub username: Option<String>,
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
    // Excluded chats are never stored (live, offline, history or sent).
    if crate::access::is_excluded(conn, &chat_jid)? {
        return Ok(None);
    }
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
        crate::readsync::raise_watermark(conn, &m.chat_jid, m.ts - 1)?;
    }
    // A read reported before the message arrived (receipt overtaking an
    // offline-drain batch, chat read on the phone before history arrived).
    if !m.from_me && !m.is_read && crate::readsync::read_on_arrival(conn, &m.chat_jid, &m.id, m.ts)? {
        conn.execute("UPDATE messages SET is_read = 1 WHERE rowid = ?1", params![rowid])?;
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
    // Edits/deletions that overtook this message apply now.
    apply_pending_mutations(conn, &m.chat_jid, &m.id)?;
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

// ---------------------------------------------------------------------------
// Edits and deletions (with history)
// ---------------------------------------------------------------------------

/// (text, ts, edited_at, deleted) of a stored message.
type EditState = (Option<String>, i64, Option<i64>, bool);

/// Current state of a stored message relevant to edits.
fn edit_state(conn: &Connection, chat_jid: &str, id: &str) -> Result<Option<EditState>> {
    Ok(conn
        .query_row(
            "SELECT text, ts, edited_at, deleted FROM messages WHERE chat_jid = ?1 AND id = ?2",
            params![chat_jid, id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?)
}

/// Remember an earlier text of a message (idempotent).
fn add_version(conn: &Connection, chat_jid: &str, id: &str, text: Option<&str>, valid_from: i64, reason: &str) -> Result<()> {
    let known: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM message_versions WHERE chat_jid = ?1 AND message_id = ?2
             AND valid_from = ?3 AND text IS ?4)",
        params![chat_jid, id, valid_from, text],
        |r| r.get(0),
    )?;
    if !known {
        conn.execute(
            "INSERT INTO message_versions (chat_jid, message_id, text, valid_from, reason, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![chat_jid, id, text, valid_from, reason, now()],
        )?;
    }
    Ok(())
}

fn defer_mutation(conn: &Connection, chat_jid: &str, id: &str, kind: &str, text: Option<&str>, ts: i64) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO pending_mutations (chat_jid, target_id, kind, text, ts, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![chat_jid, id, kind, text, ts, now()],
    )?;
    Ok(())
}

/// Apply an edit made at `ts`. The text it replaces is kept as a version; an
/// edit older than the current text is kept as an intermediate version; an
/// edit of a message not stored yet waits for it. Returns whether the message
/// was found.
pub fn apply_edit(conn: &Connection, chat_jid: &str, id: &str, new_text: &str, ts: i64) -> Result<bool> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    // Excluded chats: nothing is stored, not even a deferred edit.
    if crate::access::is_excluded(conn, chat_jid)? {
        return Ok(false);
    }
    let Some((text, orig_ts, edited_at, deleted)) = edit_state(conn, chat_jid, id)? else {
        defer_mutation(conn, chat_jid, id, "edit", Some(new_text), ts)?;
        return Ok(false);
    };
    let current_from = edited_at.unwrap_or(orig_ts);
    if deleted || ts < current_from {
        // Late (out-of-order) edit: history only.
        add_version(conn, chat_jid, id, Some(new_text), ts, "edit")?;
        conn.execute("UPDATE messages SET edited = 1 WHERE chat_jid = ?1 AND id = ?2", params![chat_jid, id])?;
        return Ok(true);
    }
    if text.as_deref() != Some(new_text) {
        add_version(conn, chat_jid, id, text.as_deref(), current_from, if edited_at.is_some() { "edit" } else { "original" })?;
    }
    conn.execute(
        "UPDATE messages SET text = ?3, edited = 1, edited_at = ?4 WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id, new_text, ts],
    )?;
    Ok(true)
}

/// "Delete for everyone" at `ts`: the message is marked deleted and its text
/// moves to the version history (so it leaves the search index but can still
/// be shown on explicit request). Returns whether the message was found.
pub fn apply_revoke(conn: &Connection, chat_jid: &str, id: &str, ts: i64) -> Result<bool> {
    let chat_jid = &canonical_jid(conn, chat_jid)?;
    // Excluded chats: nothing is stored, not even a deferred edit.
    if crate::access::is_excluded(conn, chat_jid)? {
        return Ok(false);
    }
    let Some((text, orig_ts, edited_at, deleted)) = edit_state(conn, chat_jid, id)? else {
        defer_mutation(conn, chat_jid, id, "revoke", None, ts)?;
        return Ok(false);
    };
    if deleted {
        return Ok(true);
    }
    if text.is_some() {
        add_version(conn, chat_jid, id, text.as_deref(), edited_at.unwrap_or(orig_ts), "deleted")?;
    }
    conn.execute(
        "UPDATE messages SET deleted = 1, deleted_at = ?3, text = NULL WHERE chat_jid = ?1 AND id = ?2",
        params![chat_jid, id, ts],
    )?;
    Ok(true)
}

/// Apply edits/deletions that arrived before the message itself.
fn apply_pending_mutations(conn: &Connection, chat_jid: &str, id: &str) -> Result<()> {
    let pending: Vec<(String, Option<String>, i64)> = {
        let mut stmt = conn.prepare_cached(
            "SELECT kind, text, ts FROM pending_mutations WHERE chat_jid = ?1 AND target_id = ?2 ORDER BY ts",
        )?;
        stmt.query_map(params![chat_jid, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if pending.is_empty() {
        return Ok(());
    }
    conn.execute(
        "DELETE FROM pending_mutations WHERE chat_jid = ?1 AND target_id = ?2",
        params![chat_jid, id],
    )?;
    for (kind, text, ts) in pending {
        match kind.as_str() {
            "edit" => {
                apply_edit(conn, chat_jid, id, text.as_deref().unwrap_or(""), ts)?;
            }
            "revoke" => {
                apply_revoke(conn, chat_jid, id, ts)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageVersion {
    pub text: Option<String>,
    /// When this text became current (send time, or the edit that introduced it).
    pub valid_from: i64,
    /// `original`, `edit` or `deleted` (the text at the time of deletion).
    pub reason: String,
}

/// Edit/deletion details and reactions of a message, for display.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MessageExtras {
    pub edited_at: Option<i64>,
    pub deleted_at: Option<i64>,
    /// Earlier texts, oldest first.
    pub versions: Vec<MessageVersion>,
    pub reactions: Vec<ReactionSummary>,
}

impl MessageExtras {
    /// The text a deleted message had when it was deleted.
    pub fn deleted_text(&self) -> Option<&str> {
        self.versions
            .iter()
            .rev()
            .find(|v| v.reason == "deleted")
            .and_then(|v| v.text.as_deref())
    }

    /// Earlier versions, excluding the preserved text of a deleted message.
    pub fn previous_versions(&self) -> impl Iterator<Item = &MessageVersion> {
        self.versions.iter().filter(|v| v.reason != "deleted")
    }
}

/// Extras for messages of one chat, keyed by message id (only non-empty entries).
pub fn message_extras(conn: &Connection, chat_jid: &str, ids: &[String]) -> Result<std::collections::HashMap<String, MessageExtras>> {
    let mut out = std::collections::HashMap::new();
    let mut state = conn.prepare_cached("SELECT edited_at, deleted_at FROM messages WHERE chat_jid = ?1 AND id = ?2")?;
    let mut versions = conn.prepare_cached(
        "SELECT text, valid_from, reason FROM message_versions WHERE chat_jid = ?1 AND message_id = ?2
         ORDER BY valid_from, id",
    )?;
    for id in ids {
        let (edited_at, deleted_at): (Option<i64>, Option<i64>) = state
            .query_row(params![chat_jid, id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .unwrap_or((None, None));
        let v = versions
            .query_map(params![chat_jid, id], |r| {
                Ok(MessageVersion { text: r.get(0)?, valid_from: r.get(1)?, reason: r.get(2)? })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let reactions = reaction_summary(conn, chat_jid, id)?;
        if edited_at.is_some() || deleted_at.is_some() || !v.is_empty() || !reactions.is_empty() {
            out.insert(id.clone(), MessageExtras { edited_at, deleted_at, versions: v, reactions });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Reactions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct NewReaction {
    pub chat_jid: String,
    pub target_id: String,
    /// The reactor; ignored when `from_me` (the owner is stored as `me`).
    pub reactor_jid: Option<String>,
    pub from_me: bool,
    pub reactor_name: Option<String>,
    /// Empty when the reaction was removed.
    pub emoji: String,
    pub ts: i64,
    pub reaction_id: Option<String>,
}

/// Record a reaction: the latest one per reactor wins (older ones arriving
/// late are ignored); an empty emoji removes the reactor's reaction.
pub fn apply_reaction(conn: &Connection, r: &NewReaction) -> Result<bool> {
    let chat_jid = canonical_jid(conn, &r.chat_jid)?;
    if crate::access::is_excluded(conn, &chat_jid)? {
        return Ok(false);
    }
    let reactor = if r.from_me {
        "me".to_string()
    } else {
        match r.reactor_jid.as_deref() {
            Some(j) => canonical_jid(conn, j)?,
            None if !chat_jid.ends_with("@g.us") => chat_jid.clone(),
            None => return Ok(false),
        }
    };
    let changed = conn.execute(
        "INSERT INTO reactions (chat_jid, target_id, reactor_jid, from_me, reactor_name, emoji, ts, reaction_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(chat_jid, target_id, reactor_jid) DO UPDATE SET
            emoji = excluded.emoji, ts = excluded.ts, reaction_id = excluded.reaction_id,
            reactor_name = COALESCE(excluded.reactor_name, reactions.reactor_name)
         WHERE excluded.ts >= reactions.ts",
        params![
            chat_jid,
            r.target_id,
            reactor,
            r.from_me,
            r.reactor_name.as_deref().filter(|n| !n.is_empty()),
            r.emoji.trim(),
            r.ts,
            r.reaction_id
        ],
    )?;
    Ok(changed > 0)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReactionSummary {
    pub emoji: String,
    pub count: usize,
    /// Display names of the reactors ("me" for the owner); third-party names.
    pub reactors: Vec<String>,
}

/// Current reactions on a message, grouped by emoji in order of first use.
pub fn reaction_summary(conn: &Connection, chat_jid: &str, target_id: &str) -> Result<Vec<ReactionSummary>> {
    let mut stmt = conn.prepare_cached(
        "SELECT r.emoji, r.from_me, r.reactor_jid,
                COALESCE(ct.full_name, ct.first_name, ct.business_name, ct.push_name, r.reactor_name)
         FROM reactions r LEFT JOIN contacts ct ON ct.jid = r.reactor_jid
         WHERE r.chat_jid = ?1 AND r.target_id = ?2 AND r.emoji != ''
         ORDER BY r.ts, r.reactor_jid",
    )?;
    let rows = stmt
        .query_map(params![chat_jid, target_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out: Vec<ReactionSummary> = Vec::new();
    for (emoji, from_me, jid, name) in rows {
        let who = if from_me {
            "me".to_string()
        } else {
            name.filter(|n| !n.trim().is_empty())
                .or_else(|| crate::ident::display_phone(&jid))
                .unwrap_or(jid)
        };
        match out.iter_mut().find(|s| s.emoji == emoji) {
            Some(s) => {
                s.count += 1;
                s.reactors.push(who);
            }
            None => out.push(ReactionSummary { emoji, count: 1, reactors: vec![who] }),
        }
    }
    Ok(out)
}

pub fn upsert_chat_name(conn: &Connection, jid: &str, name: &str) -> Result<()> {
    let jid = &canonical_jid(conn, jid)?;
    if crate::access::is_excluded(conn, jid)? {
        return Ok(());
    }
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
    if crate::access::is_excluded(conn, jid)? {
        return Ok(());
    }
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
    move_org_rows(conn, &lid, &pn)?;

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
        "INSERT INTO contacts (jid, phone, lid, push_name, full_name, first_name, business_name, username, updated_at)
         SELECT ?2, ?3, ?4, push_name, full_name, first_name, business_name, username, ?5 FROM contacts WHERE jid = ?1
         ON CONFLICT(jid) DO UPDATE SET
            phone = excluded.phone,
            lid = excluded.lid,
            push_name = COALESCE(contacts.push_name, excluded.push_name),
            full_name = COALESCE(contacts.full_name, excluded.full_name),
            first_name = COALESCE(contacts.first_name, excluded.first_name),
            business_name = COALESCE(contacts.business_name, excluded.business_name),
            username = COALESCE(contacts.username, excluded.username),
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

    // Data that arrived under the LID before we knew it is an excluded person.
    if crate::access::is_excluded(conn, &pn)? {
        crate::access::purge_chat_data(conn, &pn)?;
    }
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
    pub username: Option<String>,
}

impl ContactUpdate {
    /// An update for `jid` with its phone number or LID filled in from the JID.
    pub fn for_jid(jid: &str) -> Self {
        let mut c = Self {
            jid: jid.to_string(),
            ..Default::default()
        };
        if let Some(user) = jid.strip_suffix("@s.whatsapp.net") {
            c.phone = Some(user.to_string());
        } else if let Some(user) = jid.strip_suffix("@lid") {
            c.lid = Some(user.to_string());
        }
        c
    }

    fn canonicalized(&self, conn: &Connection) -> Result<Self> {
        let canonical = canonical_jid(conn, &self.jid)?;
        let mut c = self.clone();
        if canonical != c.jid {
            c.lid = c.jid.strip_suffix("@lid").map(str::to_string);
            c.phone = canonical.strip_suffix("@s.whatsapp.net").map(str::to_string);
            c.jid = canonical;
        }
        Ok(c)
    }
}

fn nonempty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Store names for a contact; known names are replaced by newer ones.
pub fn upsert_contact(conn: &Connection, c: &ContactUpdate) -> Result<()> {
    let c = &c.canonicalized(conn)?;
    if crate::access::is_excluded(conn, &c.jid)? {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO contacts (jid, phone, lid, push_name, full_name, first_name, business_name, username, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(jid) DO UPDATE SET
            phone = COALESCE(excluded.phone, contacts.phone),
            lid = COALESCE(excluded.lid, contacts.lid),
            push_name = COALESCE(excluded.push_name, contacts.push_name),
            full_name = COALESCE(excluded.full_name, contacts.full_name),
            first_name = COALESCE(excluded.first_name, contacts.first_name),
            business_name = COALESCE(excluded.business_name, contacts.business_name),
            username = COALESCE(excluded.username, contacts.username),
            updated_at = excluded.updated_at",
        params![
            c.jid,
            c.phone,
            c.lid,
            nonempty(&c.push_name),
            nonempty(&c.full_name),
            nonempty(&c.first_name),
            nonempty(&c.business_name),
            nonempty(&c.username),
            now()
        ],
    )?;
    Ok(())
}

/// Store name hints that are possibly stale (names seen on old messages,
/// a conversation's display name): they only fill names that are missing.
pub fn fill_contact_names(conn: &Connection, c: &ContactUpdate) -> Result<()> {
    let c = &c.canonicalized(conn)?;
    if crate::access::is_excluded(conn, &c.jid)? {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO contacts (jid, phone, lid, push_name, full_name, first_name, business_name, username, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(jid) DO UPDATE SET
            phone = COALESCE(contacts.phone, excluded.phone),
            lid = COALESCE(contacts.lid, excluded.lid),
            push_name = COALESCE(NULLIF(contacts.push_name, ''), excluded.push_name),
            full_name = COALESCE(NULLIF(contacts.full_name, ''), excluded.full_name),
            first_name = COALESCE(NULLIF(contacts.first_name, ''), excluded.first_name),
            business_name = COALESCE(NULLIF(contacts.business_name, ''), excluded.business_name),
            username = COALESCE(NULLIF(contacts.username, ''), excluded.username)",
        params![
            c.jid,
            c.phone,
            c.lid,
            nonempty(&c.push_name),
            nonempty(&c.full_name),
            nonempty(&c.first_name),
            nonempty(&c.business_name),
            nonempty(&c.username),
            now()
        ],
    )?;
    Ok(())
}

/// One-time completion of names from data stored by earlier versions:
/// LID identities whose phone number is known (from contact rows) are merged,
/// and every sender's latest push name from stored messages becomes the
/// contact's name when none is known. Returns how many rows changed.
pub fn backfill_names(conn: &Connection) -> Result<usize> {
    let mut changed = 0;
    // Contacts that know both identities, but the mapping was never recorded.
    let pairs: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT lid, phone FROM contacts
             WHERE lid IS NOT NULL AND phone IS NOT NULL AND lid NOT IN (SELECT lid FROM lid_map)",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    // LID identities still stored separately although their mapping is known.
    let leftover: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT l.lid, l.pn FROM lid_map l JOIN (
                SELECT jid AS j FROM chats WHERE jid LIKE '%@lid'
                UNION SELECT chat_jid FROM messages WHERE chat_jid LIKE '%@lid'
                UNION SELECT sender_jid FROM messages WHERE sender_jid LIKE '%@lid'
                UNION SELECT jid FROM contacts WHERE jid LIKE '%@lid'
             ) x ON x.j = l.lid || '@lid'",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (lid, pn) in pairs.into_iter().chain(leftover) {
        record_lid_mapping(conn, &lid, &pn)?;
        changed += 1;
    }
    // Latest push name per sender (SQLite returns the bare columns of the max row).
    let senders: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT sender_jid, sender_name, max(ts) FROM messages
             WHERE from_me = 0 AND sender_jid IS NOT NULL AND sender_name IS NOT NULL AND trim(sender_name) != ''
             GROUP BY sender_jid",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (jid, name) in senders {
        let had: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE jid = ?1 AND push_name IS NOT NULL AND push_name != '')",
            params![canonical_jid(conn, &jid)?],
            |r| r.get(0),
        )?;
        if !had {
            let mut c = ContactUpdate::for_jid(&jid);
            c.push_name = Some(name);
            fill_contact_names(conn, &c)?;
            changed += 1;
        }
    }
    Ok(changed)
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
        username: r.get(7)?,
    })
}

const CONTACT_COLS: &str = "jid, phone, lid, push_name, full_name, first_name, business_name, username";

pub fn get_contact(conn: &Connection, jid: &str) -> Result<Option<ContactRow>> {
    let jid = canonical_jid(conn, jid)?;
    let lid_user = jid.strip_suffix("@lid").unwrap_or("\u{0}").to_string();
    Ok(conn
        .query_row(
            &format!(
                "SELECT {CONTACT_COLS} FROM contacts
             WHERE jid = ?1 OR lid = ?2 ORDER BY (jid = ?1) DESC LIMIT 1"
            ),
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
    let mut stmt = conn.prepare(&format!(
        "SELECT {CONTACT_COLS} FROM contacts
         WHERE (full_name LIKE ?1 ESCAPE '\\' OR first_name LIKE ?1 ESCAPE '\\'
            OR push_name LIKE ?1 ESCAPE '\\' OR business_name LIKE ?1 ESCAPE '\\'
            OR username LIKE ?1 ESCAPE '\\' OR phone LIKE ?2 OR jid LIKE ?2)
           AND jid NOT IN (SELECT jid FROM excluded_chats)
         ORDER BY (full_name IS NULL), full_name, push_name LIMIT ?3"
    ))?;
    let rows = stmt
        .query_map(params![like, digits_like, limit], contact_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Chat summary: saved name (or group subject), else the contact's address
/// book / business / WhatsApp profile name or username (also when the chat is
/// still keyed by a LID that a contact row knows), else the person's push name
/// taken from their messages in this chat or any group; preview and direction
/// from the latest stored message.
const CHAT_SELECT: &str = "SELECT c.jid,
        COALESCE(NULLIF(c.name, ''), ct.full_name, ct.first_name, ct.business_name, ct.push_name, ct.username,
                 ctp.full_name, ctp.first_name, ctp.business_name, ctp.push_name, ctp.username,
                 CASE WHEN c.jid LIKE '%@lid' THEN (
                     SELECT COALESCE(cl.full_name, cl.first_name, cl.business_name, cl.push_name, cl.username)
                     FROM contacts cl WHERE cl.lid = substr(c.jid, 1, length(c.jid) - 4)
                     ORDER BY (cl.full_name IS NULL), (cl.push_name IS NULL) LIMIT 1) END,
                 CASE WHEN c.is_group = 0 THEN (
                     SELECT s.sender_name FROM messages s
                     WHERE s.chat_jid = c.jid AND s.from_me = 0 AND s.sender_name IS NOT NULL AND s.sender_name != ''
                     ORDER BY s.ts DESC LIMIT 1) END,
                 CASE WHEN c.is_group = 0 THEN (
                     SELECT s.sender_name FROM messages s
                     WHERE s.sender_jid = c.jid AND s.from_me = 0 AND s.sender_name IS NOT NULL AND s.sender_name != ''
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
    list_chats_filtered(conn, query, unread_only, include_archived, include_groups, limit, offset, &ChatFilter::default())
}

/// `list_chats` narrowed by a label and/or an automatic category.
#[allow(clippy::too_many_arguments)]
pub fn list_chats_filtered(
    conn: &Connection,
    query: Option<&str>,
    unread_only: bool,
    include_archived: bool,
    include_groups: bool,
    limit: i64,
    offset: i64,
    filter: &ChatFilter,
) -> Result<Vec<ChatRow>> {
    let like = query.map(|q| format!("%{}%", escape_like(q.trim())));
    let org = filter.sql(now())?;
    let mut stmt = conn.prepare(&format!(
        "{CHAT_SELECT}
         WHERE (?1 IS NULL OR c.name LIKE ?1 ESCAPE '\\' OR ct.full_name LIKE ?1 ESCAPE '\\'
                OR ct.push_name LIKE ?1 ESCAPE '\\' OR ctp.full_name LIKE ?1 ESCAPE '\\'
                OR ctp.push_name LIKE ?1 ESCAPE '\\' OR c.jid LIKE ?1 ESCAPE '\\'
                OR ct.business_name LIKE ?1 ESCAPE '\\' OR ctp.business_name LIKE ?1 ESCAPE '\\'
                OR ct.username LIKE ?1 ESCAPE '\\' OR ctp.username LIKE ?1 ESCAPE '\\'
                OR c.pn_jid LIKE ?1 ESCAPE '\\'
                OR (c.is_group = 0 AND EXISTS (SELECT 1 FROM messages s WHERE s.chat_jid = c.jid
                    AND s.from_me = 0 AND s.sender_name LIKE ?1 ESCAPE '\\')))
           AND (?2 = 0 OR c.unread_count > 0)
           AND (?3 = 1 OR c.archived = 0)
           AND (?6 = 1 OR c.is_group = 0)
           AND {readable}
           AND (c.pn_jid IS NULL OR c.pn_jid NOT IN (SELECT jid FROM excluded_chats))
           AND c.last_message_at IS NOT NULL
           AND {org}
         ORDER BY c.last_message_at DESC
         LIMIT ?4 OFFSET ?5",
        readable = crate::access::readable_chat_sql("c.jid"),
    ))?;
    let rows = stmt
        .query_map(
            params![like, unread_only, include_archived, limit, offset, include_groups, filter.label],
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

// ---------------------------------------------------------------------------
// Chat organisation: WhatsApp labels/lists, custom tags, pin/mute, categories
// ---------------------------------------------------------------------------

/// Automatic categories, computed at query time.
pub const CATEGORIES: &[(&str, &str)] = &[
    ("direct", "one-to-one chats"),
    ("group", "group chats"),
    ("saved_contact", "direct chats with someone in the address book"),
    ("unknown_number", "direct chats with a number not in the address book"),
    ("business", "chats with a WhatsApp Business account"),
    ("active", "last message within 7 days"),
    ("dormant", "no message for more than 90 days"),
    ("waiting_for_reply", "the last message is from them"),
    ("unread", "unread incoming messages"),
    ("pinned", "pinned in WhatsApp"),
    ("muted", "muted in WhatsApp"),
    ("archived", "archived in WhatsApp"),
];

const ACTIVE_SECS: i64 = 7 * 86_400;
const DORMANT_SECS: i64 = 90 * 86_400;
const SAVED_SQL: &str = "(ct.full_name IS NOT NULL OR ct.first_name IS NOT NULL \
     OR ctp.full_name IS NOT NULL OR ctp.first_name IS NOT NULL)";

/// SQL condition (over the `CHAT_SELECT` aliases) for an automatic category.
fn category_sql(category: &str, now: i64) -> Option<String> {
    Some(match category {
        "direct" => "c.is_group = 0".into(),
        "group" => "c.is_group = 1".into(),
        "saved_contact" => format!("(c.is_group = 0 AND {SAVED_SQL})"),
        "unknown_number" => format!("(c.is_group = 0 AND NOT {SAVED_SQL})"),
        "business" => "(ct.business_name IS NOT NULL OR ctp.business_name IS NOT NULL)".into(),
        "active" => format!("c.last_message_at >= {}", now - ACTIVE_SECS),
        "dormant" => format!("c.last_message_at < {}", now - DORMANT_SECS),
        "waiting_for_reply" => "lm.from_me = 0".into(),
        "unread" => "c.unread_count > 0".into(),
        "pinned" => "c.pinned_at IS NOT NULL".into(),
        "muted" => format!("(c.mute_until = -1 OR c.mute_until > {now})"),
        "archived" => "c.archived = 1".into(),
        _ => return None,
    })
}

/// Narrowing of `list_chats` by label (name or id, any source) and category.
#[derive(Debug, Clone, Default)]
pub struct ChatFilter {
    pub label: Option<String>,
    pub category: Option<String>,
}

impl ChatFilter {
    /// Condition to AND into the chat query; binds the label as `?7`.
    fn sql(&self, now: i64) -> Result<String> {
        let mut sql = "(?7 IS NULL OR EXISTS (SELECT 1 FROM chat_labels cl JOIN labels l ON l.id = cl.label_id
             WHERE cl.chat_jid = c.jid AND l.deleted = 0
               AND (l.name = ?7 COLLATE NOCASE OR CAST(l.id AS TEXT) = ?7)))"
            .to_string();
        if let Some(cat) = &self.category {
            let cond = category_sql(cat, now).with_context(|| format!("unknown category '{cat}'"))?;
            sql.push_str(" AND ");
            sql.push_str(&cond);
        }
        Ok(sql)
    }
}

pub fn is_category(name: &str) -> bool {
    CATEGORIES.iter().any(|(c, _)| *c == name)
}

/// Organisation facts about a chat that are not part of `ChatRow`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ChatOrg {
    pub pinned: bool,
    pub muted: bool,
    pub saved_contact: bool,
    pub business: bool,
    /// Label names (WhatsApp labels and custom tags).
    pub labels: Vec<String>,
}

pub fn chat_org(conn: &Connection, jids: &[String]) -> Result<std::collections::HashMap<String, ChatOrg>> {
    let now = now();
    let mut out = std::collections::HashMap::new();
    let mut info = conn.prepare_cached(&format!(
        "SELECT c.pinned_at IS NOT NULL, (c.mute_until = -1 OR c.mute_until > ?2), {SAVED_SQL},
                (ct.business_name IS NOT NULL OR ctp.business_name IS NOT NULL)
         FROM chats c
         LEFT JOIN contacts ct ON ct.jid = c.jid
         LEFT JOIN contacts ctp ON ctp.jid = c.pn_jid
         WHERE c.jid = ?1"
    ))?;
    let mut labels = conn.prepare_cached(
        "SELECT l.name FROM chat_labels cl JOIN labels l ON l.id = cl.label_id
         WHERE cl.chat_jid = ?1 AND l.deleted = 0 ORDER BY l.source DESC, l.name",
    )?;
    for jid in jids {
        let Some((pinned, muted, saved_contact, business)) = info
            .query_row(params![jid, now], |r| {
                Ok((r.get(0)?, r.get::<_, Option<bool>>(1)?.unwrap_or(false), r.get(2)?, r.get(3)?))
            })
            .optional()?
        else {
            continue;
        };
        let names = labels
            .query_map(params![jid], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        out.insert(jid.clone(), ChatOrg { pinned, muted, saved_contact, business, labels: names });
    }
    Ok(out)
}

/// The automatic categories a chat falls in.
pub fn chat_categories(c: &ChatRow, org: &ChatOrg, now: i64) -> Vec<&'static str> {
    let mut out = vec![if c.is_group { "group" } else { "direct" }];
    if !c.is_group {
        out.push(if org.saved_contact { "saved_contact" } else { "unknown_number" });
    }
    if org.business {
        out.push("business");
    }
    match c.last_message_at {
        Some(t) if t >= now - ACTIVE_SECS => out.push("active"),
        Some(t) if t < now - DORMANT_SECS => out.push("dormant"),
        _ => {}
    }
    if c.last_from_me == Some(false) {
        out.push("waiting_for_reply");
    }
    if c.unread_count > 0 {
        out.push("unread");
    }
    if org.pinned {
        out.push("pinned");
    }
    if org.muted {
        out.push("muted");
    }
    if c.archived {
        out.push("archived");
    }
    out
}

/// WhatsApp pin state (`pinned_at` = when it was pinned; `None` unpins).
pub fn set_chat_pinned(conn: &Connection, jid: &str, pinned_at: Option<i64>) -> Result<()> {
    let jid = &canonical_jid(conn, jid)?;
    conn.execute(
        "INSERT INTO chats (jid, is_group, pinned_at, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(jid) DO UPDATE SET pinned_at = excluded.pinned_at, updated_at = excluded.updated_at",
        params![jid, jid.ends_with("@g.us"), pinned_at, now()],
    )?;
    Ok(())
}

/// WhatsApp mute state: `Some(-1)` forever, `Some(ts)` until then, `None` unmuted.
pub fn set_chat_mute(conn: &Connection, jid: &str, mute_until: Option<i64>) -> Result<()> {
    let jid = &canonical_jid(conn, jid)?;
    conn.execute(
        "INSERT INTO chats (jid, is_group, mute_until, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(jid) DO UPDATE SET mute_until = excluded.mute_until, updated_at = excluded.updated_at",
        params![jid, jid.ends_with("@g.us"), mute_until, now()],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct LabelRow {
    pub id: i64,
    /// `whatsapp` (synced, read-only here) or `custom` (server-side tag).
    pub source: String,
    pub wa_id: Option<String>,
    pub name: String,
    pub color: Option<i64>,
    pub list_type: Option<String>,
    pub deleted: bool,
    /// Number of chats carrying the label.
    pub chats: i64,
}

/// Labels with their number of chats Claude may read (unshared groups and
/// excluded chats are not counted).
fn label_select() -> String {
    format!(
        "SELECT l.id, l.source, l.wa_id, l.name, l.color, l.list_type, l.deleted,
        (SELECT count(*) FROM chat_labels cl WHERE cl.label_id = l.id AND {}) FROM labels l",
        crate::access::readable_chat_sql("cl.chat_jid")
    )
}

fn label_from_row(r: &Row<'_>) -> rusqlite::Result<LabelRow> {
    Ok(LabelRow {
        id: r.get(0)?,
        source: r.get(1)?,
        wa_id: r.get(2)?,
        name: r.get(3)?,
        color: r.get(4)?,
        list_type: r.get(5)?,
        deleted: r.get(6)?,
        chats: r.get(7)?,
    })
}

pub fn list_labels(conn: &Connection, include_deleted: bool) -> Result<Vec<LabelRow>> {
    let mut stmt = conn.prepare(&format!(
        "{} WHERE (?1 = 1 OR l.deleted = 0) ORDER BY l.source DESC, l.name COLLATE NOCASE",
        label_select()
    ))?;
    let rows = stmt
        .query_map(params![include_deleted], label_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn get_label(conn: &Connection, id: i64) -> Result<Option<LabelRow>> {
    Ok(conn
        .query_row(&format!("{} WHERE l.id = ?1", label_select()), params![id], label_from_row)
        .optional()?)
}

/// A live label by id or (case-insensitive) name, optionally of one source.
pub fn find_label(conn: &Connection, name_or_id: &str, source: Option<&str>) -> Result<Option<LabelRow>> {
    let key = name_or_id.trim();
    Ok(conn
        .query_row(
            &format!(
                "{} WHERE l.deleted = 0 AND (?2 IS NULL OR l.source = ?2)
                   AND (l.name = ?1 COLLATE NOCASE OR CAST(l.id AS TEXT) = ?1)
                 ORDER BY (CAST(l.id AS TEXT) = ?1) DESC, (l.source = 'custom') DESC LIMIT 1",
                label_select()
            ),
            params![key, source],
            label_from_row,
        )
        .optional()?)
}

/// A label/tag name as typed by a person: trimmed, one line, at most 60 characters.
pub fn clean_label_name(name: &str) -> Result<String> {
    let cleaned: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        bail!("tag name is empty");
    }
    if cleaned.chars().count() > 60 {
        bail!("tag name is too long (max 60 characters)");
    }
    if cleaned.chars().all(|c| c.is_ascii_digit()) {
        bail!("tag name cannot be only digits (digits are used for label ids)");
    }
    Ok(cleaned)
}

/// The custom tag called `name`, created if needed. Returns (id, created).
pub fn ensure_custom_label(conn: &Connection, name: &str) -> Result<(i64, bool)> {
    let name = clean_label_name(name)?;
    if let Some(l) = find_label(conn, &name, Some("custom"))? {
        return Ok((l.id, false));
    }
    conn.execute(
        "INSERT INTO labels (source, wa_id, name, created_at, updated_at) VALUES ('custom', NULL, ?1, ?2, ?2)",
        params![name, now()],
    )?;
    Ok((conn.last_insert_rowid(), true))
}

fn custom_label(conn: &Connection, id: i64) -> Result<LabelRow> {
    match get_label(conn, id)? {
        Some(l) if l.source == "custom" && !l.deleted => Ok(l),
        Some(_) => bail!("label {id} is synced from WhatsApp and can only be changed in WhatsApp"),
        None => bail!("no label with id {id}"),
    }
}

pub fn rename_custom_label(conn: &Connection, id: i64, new_name: &str) -> Result<()> {
    custom_label(conn, id)?;
    let name = clean_label_name(new_name)?;
    if let Some(other) = find_label(conn, &name, Some("custom"))?
        && other.id != id
    {
        bail!("a tag named '{name}' already exists");
    }
    conn.execute("UPDATE labels SET name = ?2, updated_at = ?3 WHERE id = ?1", params![id, name, now()])?;
    Ok(())
}

pub fn delete_custom_label(conn: &Connection, id: i64) -> Result<()> {
    custom_label(conn, id)?;
    conn.execute("DELETE FROM chat_labels WHERE label_id = ?1", params![id])?;
    conn.execute("DELETE FROM labels WHERE id = ?1", params![id])?;
    Ok(())
}

/// Add (or remove) a custom tag on a chat. Returns whether anything changed.
pub fn set_custom_tag(conn: &Connection, label_id: i64, chat_jid: &str, on: bool) -> Result<bool> {
    custom_label(conn, label_id)?;
    let chat_jid = canonical_jid(conn, chat_jid)?;
    let n = if on {
        conn.execute(
            "INSERT OR IGNORE INTO chat_labels (label_id, chat_jid, added_at) VALUES (?1, ?2, ?3)",
            params![label_id, chat_jid, now()],
        )?
    } else {
        conn.execute("DELETE FROM chat_labels WHERE label_id = ?1 AND chat_jid = ?2", params![label_id, chat_jid])?
    };
    Ok(n > 0)
}

/// Chats carrying a label.
pub fn label_chats(conn: &Connection, label_id: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT chat_jid FROM chat_labels WHERE label_id = ?1 ORDER BY added_at")?;
    let rows = stmt
        .query_map(params![label_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
}

/// WhatsApp list types that are filters computed by the app (no stored
/// membership): they are not kept as labels. (Favorites membership arrives
/// separately and is stored under the synthetic `favorites_list` label.)
pub fn computed_list_type(list_type: &str) -> bool {
    !matches!(list_type, "none" | "custom" | "predefined" | "lead" | "third_party" | "favorites_list")
}

/// Label edit synced from WhatsApp (`LabelEditAction`). `name` and `color`
/// keep their stored value when absent.
pub fn upsert_wa_label(
    conn: &Connection,
    wa_id: &str,
    name: Option<&str>,
    color: Option<i64>,
    list_type: Option<&str>,
    deleted: bool,
) -> Result<()> {
    if let Some(t) = list_type
        && computed_list_type(t)
    {
        conn.execute(
            "UPDATE labels SET deleted = 1, list_type = ?2, updated_at = ?3 WHERE source = 'whatsapp' AND wa_id = ?1",
            params![wa_id, t, now()],
        )?;
        return Ok(());
    }
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    conn.execute(
        "INSERT INTO labels (source, wa_id, name, color, list_type, deleted, created_at, updated_at)
         VALUES ('whatsapp', ?1, COALESCE(?2, 'Label ' || ?1), ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(source, wa_id) DO UPDATE SET
            name = COALESCE(?2, labels.name),
            color = COALESCE(?3, labels.color),
            list_type = COALESCE(?4, labels.list_type),
            deleted = ?5,
            updated_at = ?6",
        params![wa_id, name, color, list_type, deleted, now()],
    )?;
    Ok(())
}

fn wa_label_id(conn: &Connection, wa_id: &str) -> Result<i64> {
    // Associations can arrive before the label itself: create a placeholder.
    conn.execute(
        "INSERT OR IGNORE INTO labels (source, wa_id, name, created_at, updated_at)
         VALUES ('whatsapp', ?1, 'Label ' || ?1, ?2, ?2)",
        params![wa_id, now()],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM labels WHERE source = 'whatsapp' AND wa_id = ?1",
        params![wa_id],
        |r| r.get(0),
    )?)
}

/// Label association synced from WhatsApp (`LabelAssociationAction`).
pub fn set_wa_label_association(conn: &Connection, wa_id: &str, chat_jid: &str, labeled: bool) -> Result<()> {
    let id = wa_label_id(conn, wa_id)?;
    let chat_jid = canonical_jid(conn, chat_jid)?;
    if labeled && crate::access::is_excluded(conn, &chat_jid)? {
        return Ok(());
    }
    if labeled {
        conn.execute(
            "INSERT OR IGNORE INTO chat_labels (label_id, chat_jid, added_at) VALUES (?1, ?2, ?3)",
            params![id, chat_jid, now()],
        )?;
    } else {
        conn.execute("DELETE FROM chat_labels WHERE label_id = ?1 AND chat_jid = ?2", params![id, chat_jid])?;
    }
    Ok(())
}

/// The WhatsApp "Favorites" list: each sync carries the whole list.
pub fn set_wa_favorites(conn: &Connection, jids: &[String]) -> Result<()> {
    upsert_wa_label(conn, "favorites", Some("Favorites"), None, Some("favorites_list"), false)?;
    let id = wa_label_id(conn, "favorites")?;
    conn.execute("DELETE FROM chat_labels WHERE label_id = ?1", params![id])?;
    for jid in jids {
        let jid = canonical_jid(conn, jid)?;
        if crate::access::is_excluded(conn, &jid)? {
            continue;
        }
        conn.execute(
            "INSERT OR IGNORE INTO chat_labels (label_id, chat_jid, added_at) VALUES (?1, ?2, ?3)",
            params![id, jid, now()],
        )?;
    }
    Ok(())
}

/// Move organisation data, reactions and edit history from a LID identity to
/// its phone-number identity (part of `record_lid_mapping`).
fn move_org_rows(conn: &Connection, lid: &str, pn: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO chats (jid, is_group, pinned_at, mute_until, archived, updated_at)
         SELECT ?2, 0, pinned_at, mute_until, archived, ?3 FROM chats
         WHERE jid = ?1 AND (pinned_at IS NOT NULL OR mute_until IS NOT NULL)
         ON CONFLICT(jid) DO UPDATE SET
            pinned_at = COALESCE(chats.pinned_at, excluded.pinned_at),
            mute_until = COALESCE(chats.mute_until, excluded.mute_until)",
        params![lid, pn, now()],
    )?;
    // Rows already present under the phone number win over their LID copies.
    for (table, col) in [
        ("chat_labels", "chat_jid"),
        ("reactions", "chat_jid"),
        ("reactions", "reactor_jid"),
        ("message_versions", "chat_jid"),
        ("pending_mutations", "chat_jid"),
        ("history_pulls", "chat_jid"),
    ] {
        conn.execute(&format!("UPDATE OR IGNORE {table} SET {col} = ?2 WHERE {col} = ?1"), params![lid, pn])?;
        conn.execute(&format!("DELETE FROM {table} WHERE {col} = ?1"), params![lid])?;
    }
    Ok(())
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
           AND m.kind != 'reaction'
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
           AND {readable}
         ORDER BY rank LIMIT ?5",
        readable = crate::access::readable_chat_sql("m.chat_jid"),
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(
            params![p.fts_query, p.chat_jid, p.from_ts, p.to_ts, p.limit, p.include_groups],
            |r| {
                let mut m = message_from_row(r)?;
                let snippet: Option<String> = r.get(N_MESSAGE_COLS)?;
                // Found through a word's Hebrew stem: FTS cannot mark it, so mark it here.
                m.snippet = match (&snippet, &m.text) {
                    (Some(s), Some(text)) if !s.contains('«') => {
                        crate::hebrew::mark_match(text, p.fts_query, 16).or(snippet)
                    }
                    _ => snippet,
                };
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
            media_error = ?6, media_updated_at = ?7
         WHERE rowid = ?1",
        params![rowid, status, path, sha256, size, error, now()],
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
// Media recovery queue and media listing
// ---------------------------------------------------------------------------

/// Everything needed to (re)download one message's media.
#[derive(Debug, Clone)]
pub struct MediaJob {
    pub row: MessageRow,
    pub raw: Option<Vec<u8>>,
}

pub fn media_job(conn: &Connection, rowid: i64) -> Result<Option<MediaJob>> {
    let Some(row) = get_message_by_rowid(conn, rowid)? else {
        return Ok(None);
    };
    let raw = conn.query_row("SELECT raw FROM messages WHERE rowid = ?1", params![rowid], |r| r.get(0))?;
    Ok(Some(MediaJob { row, raw }))
}

/// Count one more download attempt (`queued`: made by the recovery queue).
/// Returns (all attempts, queue attempts since the message was queued).
pub fn begin_media_attempt(conn: &Connection, rowid: i64, queued: bool) -> Result<(i64, i64)> {
    Ok(conn.query_row(
        "UPDATE messages SET media_attempts = media_attempts + 1, media_last_attempt_at = ?2,
            media_recover_attempts = media_recover_attempts + ?3
         WHERE rowid = ?1 RETURNING media_attempts, media_recover_attempts",
        params![rowid, now(), queued as i64],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

/// The phone was asked to re-upload this message's media.
pub fn mark_reupload_requested(conn: &Connection, rowid: i64) -> Result<()> {
    conn.execute(
        "UPDATE messages SET media_status = 'reupload_requested',
            media_reupload_requests = media_reupload_requests + 1,
            media_reupload_requested_at = ?2, media_updated_at = ?2
         WHERE rowid = ?1",
        params![rowid, now()],
    )?;
    Ok(())
}

/// Leave the recovery queue (`retry_after` = None) or stay in it until `retry_after`.
pub fn set_recovery_retry(conn: &Connection, rowid: i64, retry_after: Option<i64>) -> Result<()> {
    conn.execute(
        "UPDATE messages SET media_recover_pending = ?2, media_recover_after = ?3 WHERE rowid = ?1",
        params![rowid, retry_after.is_some(), retry_after],
    )?;
    Ok(())
}

const RECOVERY_BATCH_KEY: &str = "media_recovery_batch_at";

/// A new progress batch starts when something is queued while the queue is empty.
fn start_batch_if_idle(conn: &Connection) -> Result<()> {
    let waiting: i64 = conn.query_row(
        "SELECT count(*) FROM messages WHERE media_recover_pending = 1",
        [],
        |r| r.get(0),
    )?;
    if waiting == 0 {
        kv_set(conn, RECOVERY_BATCH_KEY, &now().to_string())?;
    }
    Ok(())
}

/// Queue one message for recovery (automatic, after a failed download).
pub fn enqueue_media_recovery(conn: &Connection, rowid: i64) -> Result<bool> {
    start_batch_if_idle(conn)?;
    Ok(conn.execute(
        "UPDATE messages SET media_recover_pending = 1, media_recover_queued_at = ?2, media_recover_after = NULL, media_recover_attempts = 0
         WHERE rowid = ?1 AND media_recover_pending = 0",
        params![rowid, now()],
    )? > 0)
}

/// What `retry_media` / the dashboard asked to recover.
#[derive(Debug, Default, Clone)]
pub struct RecoverySelection {
    /// Explicit message ids: any of their media that is not downloaded is queued.
    pub message_ids: Vec<String>,
    pub chat_jid: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    /// Filters (no ids) queue `failed` media; this adds `unavailable` too.
    pub include_unavailable: bool,
    /// Owner scope (dashboard/CLI): every chat except excluded ones. When
    /// false (Claude's tools): only chats Claude may read (group access levels).
    pub include_groups: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct QueueReport {
    /// Media messages that matched and are eligible.
    pub matched: i64,
    /// Newly added to the queue now.
    pub queued: i64,
    /// Matched but already waiting in the queue.
    pub already_queued: i64,
    /// Explicit ids whose media is already downloaded (nothing to do).
    pub already_downloaded: i64,
    /// Explicit ids that are unknown, have no (recoverable) media, or are not accessible.
    pub not_found: Vec<String>,
}

pub fn queue_media_recovery(conn: &Connection, sel: &RecoverySelection) -> Result<QueueReport> {
    start_batch_if_idle(conn)?;
    let t = now();
    let mut report = QueueReport::default();
    if !sel.message_ids.is_empty() {
        for id in &sel.message_ids {
            // Only chats the owner shares (group access levels, no exclusions).
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT m.rowid, m.media_status, m.media_recover_pending FROM messages m
                 WHERE m.id = ?1 AND (?2 IS NULL OR m.chat_jid = ?2) AND m.media_status IS NOT NULL
                   AND (?3 = 1 OR {}) AND m.chat_jid NOT IN (SELECT jid FROM excluded_chats)",
                crate::access::readable_chat_sql("m.chat_jid")
            ))?;
            let rows = stmt
                .query_map(params![id, sel.chat_jid, sel.include_groups], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if rows.is_empty() {
                report.not_found.push(id.clone());
            }
            for (rowid, status, pending) in rows {
                match status.as_str() {
                    "downloaded" => report.already_downloaded += 1,
                    "too_large" => report.not_found.push(id.clone()),
                    _ if pending => {
                        report.matched += 1;
                        report.already_queued += 1;
                    }
                    _ => {
                        report.matched += 1;
                        report.queued += conn.execute(
                            "UPDATE messages SET media_recover_pending = 1, media_recover_queued_at = ?2,
                                media_recover_after = NULL, media_recover_attempts = 0 WHERE rowid = ?1",
                            params![rowid, t],
                        )? as i64;
                    }
                }
            }
        }
        return Ok(report);
    }
    // Filter-based: failed media (and optionally unavailable) in the range.
    let filter = format!(
        "(m.media_status IN ('failed', 'reupload_requested') OR (?1 = 1 AND m.media_status = 'unavailable'))
         AND (?2 IS NULL OR m.chat_jid = ?2) AND (?3 IS NULL OR m.ts >= ?3) AND (?4 IS NULL OR m.ts <= ?4)
         AND (?5 = 1 OR {}) AND m.chat_jid NOT IN (SELECT jid FROM excluded_chats) AND m.deleted = 0",
        crate::access::readable_chat_sql("m.chat_jid")
    );
    let (matched, already): (i64, i64) = conn.query_row(
        &format!("SELECT count(*), COALESCE(sum(m.media_recover_pending), 0) FROM messages m WHERE {filter}"),
        params![sel.include_unavailable, sel.chat_jid, sel.from_ts, sel.to_ts, sel.include_groups],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let queued = conn.execute(
        &format!(
            "UPDATE messages AS m SET media_recover_pending = 1, media_recover_queued_at = ?6,
                media_recover_after = NULL, media_recover_attempts = 0
             WHERE m.media_recover_pending = 0 AND {filter}"
        ),
        params![sel.include_unavailable, sel.chat_jid, sel.from_ts, sel.to_ts, sel.include_groups, t],
    )? as i64;
    report.matched = matched;
    report.already_queued = already;
    report.queued = queued;
    Ok(report)
}

/// The next message the recovery queue should work on: newest first, skipping
/// deferred ones and `skip` (rows being downloaded right now).
pub fn next_media_recovery(conn: &Connection, now_ts: i64, skip: &[i64]) -> Result<Option<i64>> {
    let skip = skip.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    Ok(conn
        .query_row(
            "SELECT rowid FROM messages
             WHERE media_recover_pending = 1 AND (media_recover_after IS NULL OR media_recover_after <= ?1)
               AND instr(',' || ?2 || ',', ',' || rowid || ',') = 0
             ORDER BY ts DESC, rowid DESC LIMIT 1",
            params![now_ts, skip],
            |r| r.get(0),
        )
        .optional()?)
}

/// Progress of the recovery queue (results count since the current batch started).
#[derive(Debug, Default, Clone, Serialize)]
pub struct RecoveryProgress {
    pub batch_started_at: Option<i64>,
    /// Waiting in the queue (whole queue).
    pub waiting: i64,
    /// Of those, deferred after a failed attempt.
    pub deferred: i64,
    /// Batch results so far.
    pub recovered: i64,
    pub unavailable: i64,
    pub failed: i64,
    /// Waiting for the phone right now.
    pub in_progress: i64,
    /// Re-upload requests sent to the phone in the last 24 hours.
    pub reupload_requests_24h: i64,
}

pub fn recovery_progress(conn: &Connection) -> Result<RecoveryProgress> {
    let t = now();
    let batch: Option<i64> = kv_get(conn, RECOVERY_BATCH_KEY)?.and_then(|v| v.parse().ok());
    let mut p = RecoveryProgress { batch_started_at: batch, ..Default::default() };
    (p.waiting, p.deferred, p.in_progress, p.reupload_requests_24h) = conn.query_row(
        "SELECT (SELECT count(*) FROM messages WHERE media_recover_pending = 1),
                (SELECT count(*) FROM messages WHERE media_recover_pending = 1 AND media_recover_after > ?1),
                (SELECT count(*) FROM messages WHERE media_status = 'reupload_requested'),
                (SELECT count(*) FROM messages WHERE media_reupload_requested_at > ?1 - 86400)",
        params![t],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    if let Some(batch) = batch {
        let mut stmt = conn.prepare(
            "SELECT media_status, count(*) FROM messages
             WHERE media_recover_queued_at >= ?1 AND media_recover_pending = 0 GROUP BY media_status",
        )?;
        let rows = stmt
            .query_map(params![batch], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (status, n) in rows {
            match status.as_deref() {
                Some("downloaded") => p.recovered += n,
                Some("unavailable") => p.unavailable += n,
                _ => p.failed += n,
            }
        }
    }
    Ok(p)
}

/// Times of re-upload requests after `since` (seeds the rate limiter after a restart).
pub fn reupload_times_since(conn: &Connection, since: i64) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT media_reupload_requested_at FROM messages WHERE media_reupload_requested_at > ?1
         ORDER BY media_reupload_requested_at",
    )?;
    let rows = stmt
        .query_map(params![since], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    Ok(rows)
}

/// After a restart nothing is waiting for the phone any more.
pub fn reset_interrupted_reuploads(conn: &Connection) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE messages SET media_status = 'failed',
            media_error = 'interrupted while waiting for the phone to re-upload'
         WHERE media_status = 'reupload_requested'",
        [],
    )?)
}

/// Number of media messages per status.
pub fn media_status_counts(conn: &Connection) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT media_status, count(*) FROM messages WHERE media_status IS NOT NULL
         GROUP BY media_status ORDER BY count(*) DESC",
    )?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Filters of `list_media`.
#[derive(Debug, Default, Clone)]
pub struct MediaFilter {
    pub chat_jid: Option<String>,
    /// Message kinds (image, video, audio, voice, document, sticker); empty = all.
    pub kinds: Vec<String>,
    /// Media statuses; `not_downloaded` = anything but `downloaded`; empty = all.
    pub statuses: Vec<String>,
    /// Sender name (stored push name or contact name) or phone digits; `me` = own messages.
    pub sender: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    /// Owner scope: every chat except excluded ones. When false (Claude's
    /// tools): only chats Claude may read (group access levels).
    pub include_groups: bool,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MediaItem {
    pub rowid: i64,
    pub chat_jid: String,
    pub id: String,
    pub sender_jid: Option<String>,
    pub from_me: bool,
    pub ts: i64,
    pub kind: String,
    pub text: Option<String>,
    pub mime: Option<String>,
    pub file_name: Option<String>,
    pub size: Option<i64>,
    pub status: String,
    pub error: Option<String>,
    pub attempts: i64,
    pub chat_name: Option<String>,
    pub sender_name: Option<String>,
    /// Total matches of the filter (for paging).
    pub total: i64,
}

pub fn list_media(conn: &Connection, f: &MediaFilter) -> Result<Vec<MediaItem>> {
    let sender = f.sender.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let only_me = sender.is_some_and(|s| s.eq_ignore_ascii_case("me"));
    let like = sender.filter(|_| !only_me).map(|s| format!("%{}%", escape_like(s)));
    let digits: String = sender.unwrap_or_default().chars().filter(char::is_ascii_digit).collect();
    let digits_like = (digits.len() >= 5 && !only_me).then(|| format!("%{digits}%"));
    let not_downloaded = f.statuses.iter().any(|s| s == "not_downloaded");
    let statuses = f.statuses.join(",");
    let kinds = f.kinds.join(",");
    let readable = crate::access::readable_chat_sql("m.chat_jid");
    let sql = format!(
        "SELECT m.rowid, m.chat_jid, m.id, m.sender_jid, m.from_me, m.ts, m.kind, m.text, m.media_mime,
            m.media_file_name, m.media_size, m.media_status, m.media_error, m.media_attempts,
            COALESCE(ch.name, cc.full_name, cc.first_name, cc.business_name, cc.push_name),
            CASE WHEN m.from_me = 1 THEN 'me'
                 ELSE COALESCE(sc.full_name, sc.first_name, sc.business_name, sc.push_name, m.sender_name) END,
            count(*) OVER ()
        FROM messages m
        LEFT JOIN chats ch ON ch.jid = m.chat_jid
        LEFT JOIN contacts cc ON cc.jid = m.chat_jid
        LEFT JOIN contacts sc ON sc.jid = m.sender_jid
        WHERE m.media_status IS NOT NULL AND m.deleted = 0
          AND (?1 IS NULL OR m.chat_jid = ?1)
          AND (?2 IS NULL OR m.ts >= ?2)
          AND (?3 IS NULL OR m.ts <= ?3)
          AND (?4 = '' OR instr(',' || ?4 || ',', ',' || m.kind || ',') > 0)
          AND (?5 = '' OR instr(',' || ?5 || ',', ',' || m.media_status || ',') > 0
               OR (?6 = 1 AND m.media_status != 'downloaded'))
          AND (?7 = 1 OR {readable})
          AND m.chat_jid NOT IN (SELECT jid FROM excluded_chats)
          AND (?8 = 0 OR m.from_me = 1)
          AND (?9 IS NULL OR (m.from_me = 0 AND (
                m.sender_name LIKE ?9 ESCAPE '\\' OR sc.full_name LIKE ?9 ESCAPE '\\'
                OR sc.first_name LIKE ?9 ESCAPE '\\' OR sc.push_name LIKE ?9 ESCAPE '\\'
                OR sc.business_name LIKE ?9 ESCAPE '\\'
                OR (m.chat_jid = m.sender_jid AND (ch.name LIKE ?9 ESCAPE '\\' OR cc.full_name LIKE ?9 ESCAPE '\\'
                    OR cc.push_name LIKE ?9 ESCAPE '\\'))
                OR (?10 IS NOT NULL AND (m.sender_jid LIKE ?10 OR sc.phone LIKE ?10)))))
        ORDER BY m.ts DESC, m.rowid DESC
        LIMIT ?11 OFFSET ?12"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(
            params![
                f.chat_jid,
                f.from_ts,
                f.to_ts,
                kinds,
                statuses,
                not_downloaded,
                f.include_groups,
                only_me,
                like,
                digits_like,
                f.limit,
                f.offset
            ],
            |r| {
                Ok(MediaItem {
                    rowid: r.get(0)?,
                    chat_jid: r.get(1)?,
                    id: r.get(2)?,
                    sender_jid: r.get(3)?,
                    from_me: r.get(4)?,
                    ts: r.get(5)?,
                    kind: r.get(6)?,
                    text: r.get(7)?,
                    mime: r.get(8)?,
                    file_name: r.get(9)?,
                    size: r.get(10)?,
                    status: r.get(11)?,
                    error: r.get(12)?,
                    attempts: r.get(13)?,
                    chat_name: r.get(14)?,
                    sender_name: r.get(15)?,
                    total: r.get(16)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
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
// Group metadata
// ---------------------------------------------------------------------------

/// Record a group's member count (from group metadata).
pub fn set_group_participants(conn: &Connection, jid: &str, count: i64) -> Result<()> {
    if crate::access::is_excluded(conn, jid)? {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO chats (jid, is_group, participant_count, updated_at) VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(jid) DO UPDATE SET participant_count = excluded.participant_count",
        params![jid, count, now()],
    )?;
    Ok(())
}

/// Groups whose member count is not known yet (most recent first).
pub fn groups_missing_info(conn: &Connection, limit: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT jid FROM chats WHERE is_group = 1 AND last_message_at IS NOT NULL
           AND participant_count IS NULL
         ORDER BY last_message_at DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Staged sends (prepare_send -> confirm_send)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StagedSend {
    pub token_hash: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub client_id: String,
    pub account_id: String,
    pub target_jid: String,
    pub payload: String,
    pub file_path: Option<String>,
    pub digest: String,
    /// `staged`, `confirmed`, `expired` or `purged`.
    pub status: String,
}

const STAGED_COLS: &str =
    "token_hash, created_at, expires_at, client_id, account_id, target_jid, payload, file_path, digest, status";

pub fn insert_staged(conn: &Connection, s: &StagedSend) -> Result<()> {
    conn.execute(
        &format!("INSERT INTO staged_sends ({STAGED_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"),
        params![
            s.token_hash, s.created_at, s.expires_at, s.client_id, s.account_id, s.target_jid, s.payload,
            s.file_path, s.digest, s.status
        ],
    )?;
    Ok(())
}

pub fn get_staged(conn: &Connection, token_hash: &str) -> Result<Option<StagedSend>> {
    Ok(conn
        .query_row(
            &format!("SELECT {STAGED_COLS} FROM staged_sends WHERE token_hash = ?1"),
            params![token_hash],
            |r| {
                Ok(StagedSend {
                    token_hash: r.get(0)?,
                    created_at: r.get(1)?,
                    expires_at: r.get(2)?,
                    client_id: r.get(3)?,
                    account_id: r.get(4)?,
                    target_jid: r.get(5)?,
                    payload: r.get(6)?,
                    file_path: r.get(7)?,
                    digest: r.get(8)?,
                    status: r.get(9)?,
                })
            },
        )
        .optional()?)
}

/// Atomically consume a staged send. Returns false if it was already used,
/// expired, or belongs to another client (prevents double sends).
pub fn claim_staged(conn: &Connection, token_hash: &str, client_id: &str) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE staged_sends SET status = 'confirmed', decided_at = ?3, file_path = NULL
         WHERE token_hash = ?1 AND client_id = ?2 AND status = 'staged' AND expires_at > ?3",
        params![token_hash, client_id, now()],
    )? > 0)
}

/// Mark one staged send expired; returns its staged file, if any.
pub fn expire_staged_one(conn: &Connection, token_hash: &str) -> Result<Option<String>> {
    let file: Option<Option<String>> = conn
        .query_row(
            "SELECT file_path FROM staged_sends WHERE token_hash = ?1 AND status = 'staged'",
            params![token_hash],
            |r| r.get(0),
        )
        .optional()?;
    conn.execute(
        "UPDATE staged_sends SET status = 'expired', decided_at = ?2, file_path = NULL
         WHERE token_hash = ?1 AND status = 'staged'",
        params![token_hash, now()],
    )?;
    Ok(file.flatten())
}

/// Expire every stale staged send; returns `(target, staged file)` per expired entry.
pub fn expire_staged(conn: &Connection) -> Result<Vec<(String, Option<String>)>> {
    let mut stmt = conn.prepare(
        "SELECT target_jid, file_path FROM staged_sends WHERE status = 'staged' AND expires_at <= ?1",
    )?;
    let rows = stmt
        .query_map(params![now()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(String, Option<String>)>>>()?;
    conn.execute(
        "UPDATE staged_sends SET status = 'expired', decided_at = ?1, file_path = NULL
         WHERE status = 'staged' AND expires_at <= ?1",
        params![now()],
    )?;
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

pub fn kv_delete(conn: &Connection, k: &str) -> Result<bool> {
    Ok(conn.execute("DELETE FROM kv WHERE k = ?1", params![k])? > 0)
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

            apply_edit(c, "2@s.whatsapp.net", "B", "Sushi tonight?", 25)?;
            let q = fts_query("pizza", false).unwrap();
            assert!(search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?.is_empty());
            let q = fts_query("sushi", false).unwrap();
            assert_eq!(search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?.len(), 1);

            apply_revoke(c, "2@s.whatsapp.net", "B", 30)?;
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
            assert_eq!(list_chats(c, None, false, false, true, 10, 0)?.len(), 1, "groups are unshared by default");
            crate::access::set_group_level(c, "120363000000000001@g.us", crate::access::GroupLevel::Read, "test")?;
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
            crate::access::set_group_level(c, "120363000000000009@g.us", crate::access::GroupLevel::Read, "test")?;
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
            apply_edit(c, LID, "L2", "edited via lid", 41)?;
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

            // Read on the phone: read-self receipt for one of them (the
            // older one counts as read too: the chat was open).
            let rr = crate::readsync::ReadReceipt { chat: Some(C.into()), ids: vec!["I2".into()], certain: true, kind: "ReadSelf".into(), offline: false };
            assert_eq!(crate::readsync::apply_read_receipt(c, &rr)?.marked_read, 2);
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
            let chat_read = |until: Option<i64>, ids: &[&str]| crate::readsync::ChatRead {
                chat: C.into(),
                read: Some(true),
                until,
                ids: ids.iter().map(|s| s.to_string()).collect(),
                action_ts: None,
                from_full_sync: false,
            };
            assert_eq!(crate::readsync::apply_chat_read(c, &chat_read(Some(14), &[]))?.marked_read, 1);
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 1, "I5 is after the range");
            assert_eq!(crate::readsync::apply_chat_read(c, &chat_read(Some(1), &["I5"]))?.marked_read, 1);
            assert_eq!(get_chat(c, C)?.unwrap().unread_count, 0);
            insert_message(c, &msg(C, "I6", "again", 21, false))?;

            // App-state sync: chat read elsewhere, then marked unread elsewhere.
            crate::readsync::apply_chat_read(c, &chat_read(None, &[]))?;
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
            apply_revoke(c, "3@s.whatsapp.net", "S", 31)?;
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
    fn chat_names_come_from_every_known_source() {
        let (_d, db) = temp_db();
        db.with(|c| {
            // 1. Only outgoing messages, but the person spoke in a group.
            insert_message(c, &msg("15553334444@s.whatsapp.net", "O1", "hi", 10, true))?;
            insert_message(c, &NewMessage {
                sender_jid: Some("15553334444@s.whatsapp.net".into()),
                sender_name: Some("אלי".into()),
                ..msg("120363000000000009@g.us", "G1", "hello all", 11, false)
            })?;
            assert_eq!(get_chat(c, "15553334444@s.whatsapp.net")?.unwrap().name.as_deref(), Some("אלי"));

            // 2. A chat still keyed by LID, whose phone-number contact knows that LID.
            insert_message(c, &NewMessage { sender_name: None, ..msg("777@lid", "L1", "yo", 12, false) })?;
            assert_eq!(get_chat(c, "777@lid")?.unwrap().name, None);
            upsert_contact(c, &ContactUpdate {
                lid: Some("777".into()),
                full_name: Some("Dana".into()),
                ..ContactUpdate::for_jid("15556667777@s.whatsapp.net")
            })?;
            assert_eq!(get_chat(c, "777@lid")?.unwrap().name.as_deref(), Some("Dana"));

            // 3. Username only.
            insert_message(c, &NewMessage { sender_name: None, ..msg("888@lid", "U1", "x", 13, false) })?;
            upsert_contact(c, &ContactUpdate { username: Some("noa.k".into()), ..ContactUpdate::for_jid("888@lid") })?;
            assert_eq!(get_chat(c, "888@lid")?.unwrap().name.as_deref(), Some("noa.k"));
            assert_eq!(list_chats(c, Some("noa"), false, false, true, 10, 0)?.len(), 1);
            assert_eq!(search_contacts(c, "noa", 10)?[0].username.as_deref(), Some("noa.k"));

            // Name hints only fill gaps; current names replace older ones.
            let mut hint = ContactUpdate::for_jid("888@lid");
            hint.username = Some("other".into());
            hint.push_name = Some("Noa".into());
            fill_contact_names(c, &hint)?;
            let ct = get_contact(c, "888@lid")?.unwrap();
            assert_eq!((ct.username.as_deref(), ct.push_name.as_deref()), (Some("noa.k"), Some("Noa")));
            hint.push_name = Some("Old name".into());
            fill_contact_names(c, &hint)?;
            assert_eq!(get_contact(c, "888@lid")?.unwrap().push_name.as_deref(), Some("Noa"));
            upsert_contact(c, &ContactUpdate { push_name: Some("Noa K".into()), ..ContactUpdate::for_jid("888@lid") })?;
            assert_eq!(get_contact(c, "888@lid")?.unwrap().push_name.as_deref(), Some("Noa K"));
            // Names follow a LID contact into its phone-number identity.
            record_lid_mapping(c, "888", "15559990000")?;
            let ct = get_contact(c, "15559990000@s.whatsapp.net")?.unwrap();
            assert_eq!((ct.username.as_deref(), ct.lid.as_deref()), (Some("noa.k"), Some("888")));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn backfill_completes_names_from_stored_data() {
        let (_d, db) = temp_db();
        db.with(|c| {
            // Data as stored by earlier versions: a LID chat whose phone number
            // only a contact row knows, and senders with no contact row.
            insert_message(c, &NewMessage { sender_name: None, ..msg("777@lid", "L1", "yo", 12, false) })?;
            c.execute(
                "INSERT INTO contacts (jid, phone, lid, full_name, updated_at) VALUES ('15556667777@s.whatsapp.net', '15556667777', '777', 'Dana', 1)",
                [],
            )?;
            insert_message(c, &NewMessage { sender_name: Some("Old".into()), ..msg("15551230000@s.whatsapp.net", "P1", "a", 5, false) })?;
            insert_message(c, &NewMessage { sender_name: Some("Moshe".into()), ..msg("15551230000@s.whatsapp.net", "P2", "b", 6, false) })?;
            insert_message(c, &NewMessage {
                sender_jid: Some("15554440000@s.whatsapp.net".into()),
                sender_name: Some("Rivka".into()),
                ..msg("120363000000000009@g.us", "G1", "c", 7, false)
            })?;
            upsert_contact(c, &ContactUpdate { push_name: Some("Kept".into()), ..ContactUpdate::for_jid("15554440000@s.whatsapp.net") })?;

            let n = backfill_names(c)?;
            assert!(n >= 2, "{n}");
            assert!(get_chat(c, "15556667777@s.whatsapp.net")?.is_some_and(|ch| ch.jid == "15556667777@s.whatsapp.net"
                && ch.name.as_deref() == Some("Dana")), "LID chat merged into the named phone-number chat");
            assert_eq!(get_contact(c, "15551230000@s.whatsapp.net")?.unwrap().push_name.as_deref(), Some("Moshe"), "latest name");
            assert_eq!(get_contact(c, "15554440000@s.whatsapp.net")?.unwrap().push_name.as_deref(), Some("Kept"), "never overwrites");
            assert_eq!(backfill_names(c)?, 0, "idempotent");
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

    #[allow(clippy::too_many_arguments)]
    fn media_msg(
        chat: &str,
        id: &str,
        ts: i64,
        kind: &str,
        status: &str,
        sender: &str,
        sender_name: Option<&str>,
        file_name: Option<&str>,
    ) -> NewMessage {
        let from_me = sender == "me@s.whatsapp.net";
        NewMessage {
            chat_jid: chat.into(),
            id: id.into(),
            sender_jid: Some(sender.into()),
            sender_name: if from_me { Some("me".into()) } else { sender_name.map(str::to_string) },
            from_me,
            ts,
            kind: kind.into(),
            text: file_name.map(|f| format!("see attached\n[file: {f}]")),
            media_mime: Some("application/octet-stream".into()),
            media_file_name: file_name.map(str::to_string),
            media_size: Some(2048),
            media_status: Some(status.into()),
            raw: Some(vec![1, 2, 3]),
            source: "history".into(),
            ..Default::default()
        }
    }

    fn rowid_of(c: &Connection, id: &str) -> i64 {
        c.query_row("SELECT rowid FROM messages WHERE id = ?1", params![id], |r| r.get(0)).unwrap()
    }

    #[test]
    fn recovery_queue_selection_order_and_progress() {
        let (_d, db) = temp_db();
        let a = "15550001111@s.whatsapp.net";
        let g = "120363000000000001@g.us";
        db.with(|c| {
            for m in [
                media_msg(a, "F1", 100, "image", "failed", a, None, None),
                media_msg(a, "F2", 300, "video", "failed", a, None, None),
                media_msg(a, "U1", 200, "image", "unavailable", a, None, None),
                media_msg(a, "D1", 250, "image", "downloaded", a, None, None),
                media_msg(a, "S1", 260, "image", "skipped", a, None, None),
                media_msg(g, "G1", 400, "document", "failed", a, None, Some("x.pdf")),
                media_msg("15550009999@s.whatsapp.net", "O1", 50, "image", "failed", "15550009999@s.whatsapp.net", None, None),
            ] {
                insert_message(c, &m)?;
            }
            // Filter: failed media since ts 100, groups excluded.
            let r = queue_media_recovery(
                c,
                &RecoverySelection { from_ts: Some(100), include_groups: false, ..Default::default() },
            )?;
            assert_eq!((r.matched, r.queued, r.already_queued), (2, 2, 0));
            let batch = kv_get(c, RECOVERY_BATCH_KEY)?.unwrap();
            // Queueing again is idempotent; with groups and unavailable it adds G1 and U1.
            let r = queue_media_recovery(
                c,
                &RecoverySelection { from_ts: Some(100), include_groups: true, include_unavailable: true, ..Default::default() },
            )?;
            assert_eq!((r.matched, r.queued, r.already_queued), (4, 2, 2));
            assert_eq!(kv_get(c, RECOVERY_BATCH_KEY)?.unwrap(), batch, "same batch while the queue is busy");
            // Explicit ids: skipped media can be queued; downloaded/unknown are reported.
            let r = queue_media_recovery(
                c,
                &RecoverySelection {
                    message_ids: vec!["S1".into(), "D1".into(), "NOPE".into(), "F1".into()],
                    chat_jid: Some(a.into()),
                    include_groups: true,
                    ..Default::default()
                },
            )?;
            assert_eq!((r.queued, r.already_queued, r.already_downloaded), (1, 1, 1));
            assert_eq!(r.not_found, vec!["NOPE".to_string()]);

            // Newest first; rows in flight and deferred ones are skipped.
            let t = now();
            let next = next_media_recovery(c, t, &[])?.unwrap();
            assert_eq!(next, rowid_of(c, "G1"));
            assert_eq!(next_media_recovery(c, t, &[next])?.unwrap(), rowid_of(c, "F2"));
            set_recovery_retry(c, rowid_of(c, "G1"), Some(t + 900))?;
            assert_eq!(next_media_recovery(c, t, &[])?.unwrap(), rowid_of(c, "F2"));
            assert_eq!(next_media_recovery(c, t + 901, &[])?.unwrap(), rowid_of(c, "G1"));

            // Attempts and outcomes.
            let f2 = rowid_of(c, "F2");
            assert_eq!(begin_media_attempt(c, f2, true)?, (1, 1));
            assert_eq!(begin_media_attempt(c, f2, false)?, (2, 1));
            mark_reupload_requested(c, f2)?;
            let p = recovery_progress(c)?;
            assert_eq!((p.waiting, p.deferred, p.in_progress, p.reupload_requests_24h), (5, 1, 1, 1));
            assert_eq!(reupload_times_since(c, t - 10)?.len(), 1);
            set_media_result(c, f2, "downloaded", Some("ab/x.enc"), Some("00"), Some(10), None)?;
            set_recovery_retry(c, f2, None)?;
            let u1 = rowid_of(c, "U1");
            set_media_result(c, u1, "unavailable", None, None, None, Some("gone"))?;
            set_recovery_retry(c, u1, None)?;
            let p = recovery_progress(c)?;
            assert_eq!((p.waiting, p.recovered, p.unavailable, p.failed, p.in_progress), (3, 1, 1, 0, 0));
            assert!(p.batch_started_at.is_some());

            // A restart releases interrupted requests.
            mark_reupload_requested(c, rowid_of(c, "F1"))?;
            assert_eq!(reset_interrupted_reuploads(c)?, 1);
            let counts = media_status_counts(c)?;
            assert!(counts.contains(&("failed".to_string(), 3)), "{counts:?}");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn list_media_filters() {
        let (_d, db) = temp_db();
        let beni = "972501111111@s.whatsapp.net";
        let dana = "972502222222@s.whatsapp.net";
        let g = "120363000000000001@g.us";
        let me = "me@s.whatsapp.net";
        db.with(|c| {
            for m in [
                media_msg(beni, "B1", 1_000, "document", "downloaded", beni, Some("Beni"), Some("invoice.pdf")),
                media_msg(beni, "B2", 2_000, "image", "failed", beni, Some("Beni"), None),
                media_msg(g, "B3", 3_000, "document", "failed", beni, None, Some("plan.docx")),
                media_msg(g, "D1", 4_000, "document", "downloaded", dana, Some("Dana"), Some("menu.pdf")),
                media_msg(beni, "M1", 5_000, "voice", "downloaded", me, None, None),
                media_msg(beni, "OLD", 10, "document", "downloaded", beni, None, Some("old.pdf")),
            ] {
                insert_message(c, &m)?;
            }
            insert_message(c, &msg(beni, "T1", "just text", 1_500, false))?;
            // Beni's saved contact name, so his group media (no push name) matches too.
            upsert_contact(c, &ContactUpdate { jid: beni.into(), full_name: Some("Beni Cohen".into()), ..Default::default() })?;
            let ids = |f: &MediaFilter| -> Result<Vec<String>> {
                Ok(list_media(c, f)?.into_iter().map(|i| i.id).collect())
            };
            let base = MediaFilter { include_groups: true, limit: 50, ..Default::default() };
            assert_eq!(ids(&base)?, ["M1", "D1", "B3", "B2", "B1", "OLD"]);
            // "All documents Beni sent since ts 500."
            let f = MediaFilter {
                kinds: vec!["document".into()],
                sender: Some("beni".into()),
                from_ts: Some(500),
                ..base.clone()
            };
            assert_eq!(ids(&f)?, ["B3", "B1"]);
            let items = list_media(c, &f)?;
            assert_eq!(items[0].sender_name.as_deref(), Some("Beni Cohen"));
            assert_eq!(items[1].file_name.as_deref(), Some("invoice.pdf"));
            assert_eq!(items[0].total, 2);
            // By phone number, groups off, status filters, "me", chat, paging.
            let f = MediaFilter { sender: Some("+972 50-111-1111".into()), include_groups: false, ..base.clone() };
            assert_eq!(ids(&f)?, ["B2", "B1", "OLD"]);
            let f = MediaFilter { statuses: vec!["not_downloaded".into()], ..base.clone() };
            assert_eq!(ids(&f)?, ["B3", "B2"]);
            let f = MediaFilter { statuses: vec!["failed".into(), "downloaded".into()], kinds: vec!["image".into(), "voice".into()], ..base.clone() };
            assert_eq!(ids(&f)?, ["M1", "B2"]);
            let f = MediaFilter { sender: Some("me".into()), ..base.clone() };
            assert_eq!(ids(&f)?, ["M1"]);
            let f = MediaFilter { chat_jid: Some(g.into()), ..base.clone() };
            assert_eq!(ids(&f)?, ["D1", "B3"]);
            let f = MediaFilter { limit: 2, offset: 2, ..base.clone() };
            let page = list_media(c, &f)?;
            assert_eq!(page.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["B3", "B2"]);
            assert_eq!(page[0].total, 6);
            // Direct-chat media matches the chat's name even without stored sender names.
            upsert_chat_name(c, dana, "Dana Levi")?;
            insert_message(c, &media_msg(dana, "D2", 6_000, "image", "downloaded", dana, None, None))?;
            let f = MediaFilter { sender: Some("Levi".into()), ..base.clone() };
            assert_eq!(ids(&f)?, ["D2"]);
            Ok(())
        })
        .unwrap();
    }

    fn search_current(c: &Connection, q: &str) -> Vec<MessageRow> {
        let q = fts_query(q, false).unwrap();
        search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 }).unwrap()
    }

    #[test]
    fn edits_and_deletions_keep_history() {
        const C: &str = "972500000010@s.whatsapp.net";
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(C, "E", "meet at five", 100, false))?;
            assert!(apply_edit(c, C, "E", "meet at six", 110)?);
            assert!(apply_edit(c, C, "E", "meet at seven", 130)?);
            // A late (out-of-order) edit becomes an intermediate version only.
            assert!(apply_edit(c, C, "E", "meet at half past six", 120)?);
            // Duplicate delivery changes nothing.
            apply_edit(c, C, "E", "meet at seven", 130)?;
            let m = get_message(c, Some(C), "E")?.unwrap();
            assert_eq!(m.text.as_deref(), Some("meet at seven"));
            assert!(m.edited);
            let x = message_extras(c, C, &["E".into()])?.remove("E").unwrap();
            assert_eq!(x.edited_at, Some(130));
            let texts: Vec<_> = x.previous_versions().map(|v| (v.text.clone().unwrap(), v.valid_from)).collect();
            assert_eq!(
                texts,
                [("meet at five".to_string(), 100), ("meet at six".into(), 110), ("meet at half past six".into(), 120)]
            );
            // FTS indexes the current text only.
            assert_eq!(search_current(c, "seven").len(), 1);
            assert!(search_current(c, "five").is_empty());

            // Deletion keeps the last text out of the index but on record.
            assert!(apply_revoke(c, C, "E", 140)?);
            let m = get_message(c, Some(C), "E")?.unwrap();
            assert!(m.deleted && m.text.is_none());
            let x = message_extras(c, C, &["E".into()])?.remove("E").unwrap();
            assert_eq!(x.deleted_at, Some(140));
            assert_eq!(x.deleted_text(), Some("meet at seven"));
            assert_eq!(x.previous_versions().count(), 3);
            assert!(search_current(c, "seven").is_empty());
            assert_eq!(get_chat(c, C)?.unwrap().last_message_preview.as_deref(), Some("(message deleted)"));

            // Edits and deletions that arrive before their message wait for it.
            assert!(!apply_edit(c, C, "LATE", "second draft", 210)?);
            assert!(!apply_edit(c, C, "LATE", "third draft", 220)?);
            insert_message(c, &msg(C, "LATE", "first draft", 200, false))?;
            let m = get_message(c, Some(C), "LATE")?.unwrap();
            assert_eq!(m.text.as_deref(), Some("third draft"));
            let x = message_extras(c, C, &["LATE".into()])?.remove("LATE").unwrap();
            assert_eq!(x.previous_versions().count(), 2);
            assert!(!apply_revoke(c, C, "GONE", 310)?);
            insert_message(c, &msg(C, "GONE", "oops wrong chat", 300, false))?;
            let m = get_message(c, Some(C), "GONE")?.unwrap();
            assert!(m.deleted);
            assert_eq!(message_extras(c, C, &["GONE".into()])?["GONE"].deleted_text(), Some("oops wrong chat"));
            let left: i64 = c.query_row("SELECT count(*) FROM pending_mutations", [], |r| r.get(0))?;
            assert_eq!(left, 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn reactions_aggregate_on_the_target() {
        const G: &str = "120363000000000077@g.us";
        let (_d, db) = temp_db();
        let react = |c: &Connection, who: Option<&str>, emoji: &str, ts: i64| {
            apply_reaction(c, &NewReaction {
                chat_jid: G.into(),
                target_id: "T".into(),
                reactor_jid: who.map(str::to_string),
                from_me: who.is_none(),
                reactor_name: Some("push".into()),
                emoji: emoji.into(),
                ts,
                reaction_id: None,
            })
        };
        db.with(|c| {
            insert_message(c, &NewMessage { sender_jid: Some("972500000001@s.whatsapp.net".into()), ..msg(G, "T", "lunch?", 10, false) })?;
            upsert_contact(c, &ContactUpdate { jid: "972500000001@s.whatsapp.net".into(), full_name: Some("Dana".into()), ..Default::default() })?;
            react(c, Some("972500000001@s.whatsapp.net"), "👍", 20)?;
            react(c, None, "👍", 21)?;
            react(c, Some("972500000002@s.whatsapp.net"), "❤️", 22)?;
            react(c, Some("972500000003@s.whatsapp.net"), "😂", 23)?;
            // A changed reaction replaces the earlier one; a removal removes it.
            react(c, Some("972500000002@s.whatsapp.net"), "😮", 24)?;
            react(c, Some("972500000003@s.whatsapp.net"), "", 25)?;
            // An older reaction arriving late does not resurrect anything.
            assert!(!react(c, Some("972500000003@s.whatsapp.net"), "😂", 23)?);
            let s = reaction_summary(c, G, "T")?;
            assert_eq!(
                s,
                vec![
                    ReactionSummary { emoji: "👍".into(), count: 2, reactors: vec!["Dana".into(), "me".into()] },
                    ReactionSummary { emoji: "😮".into(), count: 1, reactors: vec!["push".into()] },
                ]
            );
            // Reactions are not messages: no unread, no preview, no read_chat line.
            assert_eq!(read_chat(c, G, None, None, 10)?.len(), 1);
            assert_eq!(get_chat(c, G)?.unwrap().last_message_preview.as_deref(), Some("lunch?"));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn legacy_reaction_rows_are_folded_into_reactions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        let keys = Keys::derive("test master secret that is at least 32 chars");
        {
            // A database as written before this migration.
            let conn = open_connection(&path, &keys.messages_db).unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.execute_batch(MIGRATIONS[1]).unwrap();
            conn.pragma_update(None, "user_version", 2).unwrap();
            for (id, from_me, text, ts) in [("R1", 0, "👍", 20), ("R2", 0, "❤️", 30), ("R3", 1, "😂", 25), ("R4", 1, "(reaction removed)", 26)] {
                conn.execute(
                    "INSERT INTO messages (chat_jid, id, sender_jid, from_me, ts, kind, text, quoted_id, source)
                     VALUES ('5@s.whatsapp.net', ?1, '5@s.whatsapp.net', ?2, ?3, 'reaction', ?4, 'T', 'live')",
                    params![id, from_me, ts, text],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO messages (chat_jid, id, sender_jid, from_me, ts, kind, text, source)
                 VALUES ('5@s.whatsapp.net', 'T', '5@s.whatsapp.net', 0, 10, 'text', 'hello', 'live')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chats (jid, unread_count, last_message_at, updated_at) VALUES ('5@s.whatsapp.net', 5, 30, 1)",
                [],
            )
            .unwrap();
        }
        let db = Db::open(&path, &keys.messages_db).unwrap();
        db.with(|c| {
            assert_eq!(read_chat(c, "5@s.whatsapp.net", None, None, 10)?.len(), 1);
            assert_eq!(get_chat(c, "5@s.whatsapp.net")?.unwrap().unread_count, 1);
            let s = reaction_summary(c, "5@s.whatsapp.net", "T")?;
            assert_eq!(s.len(), 1, "{s:?}");
            assert_eq!(s[0].emoji, "❤️");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn labels_tags_and_categories() {
        const A: &str = "972500000021@s.whatsapp.net";
        const B: &str = "972500000022@s.whatsapp.net";
        const G: &str = "120363000000000021@g.us";
        const LID: &str = "555000000000021@lid";
        const PN: &str = "972500000023@s.whatsapp.net";
        let (_d, db) = temp_db();
        db.with(|c| {
            let now = now();
            insert_message(c, &msg(A, "A1", "hi", now - 100, false))?;
            insert_message(c, &msg(B, "B1", "old", now - 100 * 86_400, true))?;
            insert_message(c, &msg(G, "G1", "group", now - 10 * 86_400, false))?;
            insert_message(c, &msg(LID, "L1", "via lid", now - 50, false))?;
            // Shared with Claude: unshared groups never appear in listings.
            crate::access::set_group_level(c, G, crate::access::GroupLevel::Read, "test")?;
            upsert_contact(c, &ContactUpdate { jid: A.into(), full_name: Some("Avi".into()), ..Default::default() })?;
            upsert_contact(c, &ContactUpdate { jid: B.into(), business_name: Some("Shop".into()), ..Default::default() })?;

            // WhatsApp labels: an association may precede the label itself.
            set_wa_label_association(c, "7", A, true)?;
            assert_eq!(find_label(c, "Label 7", None)?.unwrap().chats, 1);
            upsert_wa_label(c, "7", Some("Clients"), Some(3), Some("custom"), false)?;
            set_wa_label_association(c, "7", LID, true)?;
            // Computed lists (Unread, Groups, ...) are not stored as labels.
            upsert_wa_label(c, "8", Some("Unread"), None, Some("unread"), false)?;
            assert!(find_label(c, "Unread", None)?.is_none());
            set_wa_favorites(c, &[B.into()])?;
            // Custom tags.
            let (fam, created) = ensure_custom_label(c, "  Family ")?;
            assert!(created);
            assert_eq!(ensure_custom_label(c, "family")?, (fam, false));
            assert!(set_custom_tag(c, fam, G, true)?);
            assert!(!set_custom_tag(c, fam, G, true)?);
            let wa = find_label(c, "clients", None)?.unwrap();
            assert!(set_custom_tag(c, wa.id, A, true).is_err(), "WhatsApp labels are read-only");
            assert!(rename_custom_label(c, wa.id, "x").is_err());
            assert!(clean_label_name("123").is_err() && clean_label_name(" ").is_err());

            set_chat_pinned(c, A, Some(now))?;
            set_chat_mute(c, G, Some(-1))?;
            set_chat_mute(c, B, Some(now - 10))?; // expired

            let by_label = |c: &Connection, l: &str| -> Result<Vec<String>> {
                let f = ChatFilter { label: Some(l.into()), category: None };
                Ok(list_chats_filtered(c, None, false, true, true, 50, 0, &f)?.into_iter().map(|ch| ch.jid).collect())
            };
            let by_cat = |c: &Connection, cat: &str| -> Result<Vec<String>> {
                let f = ChatFilter { label: None, category: Some(cat.into()) };
                let mut v: Vec<String> =
                    list_chats_filtered(c, None, false, true, true, 50, 0, &f)?.into_iter().map(|ch| ch.jid).collect();
                v.sort();
                Ok(v)
            };
            assert_eq!(by_label(c, "CLIENTS")?, vec![LID.to_string(), A.to_string()]);
            assert_eq!(by_label(c, &fam.to_string())?, vec![G.to_string()]);
            assert_eq!(by_label(c, "Favorites")?, vec![B.to_string()]);
            assert!(by_label(c, "nope")?.is_empty());
            assert_eq!(by_cat(c, "group")?, vec![G.to_string()]);
            assert_eq!(by_cat(c, "saved_contact")?, vec![A.to_string()]);
            assert_eq!(by_cat(c, "unknown_number")?, vec![LID.to_string(), B.to_string()]);
            assert_eq!(by_cat(c, "business")?, vec![B.to_string()]);
            assert_eq!(by_cat(c, "dormant")?, vec![B.to_string()]);
            assert_eq!(by_cat(c, "active")?, vec![LID.to_string(), A.to_string()]);
            assert_eq!(by_cat(c, "waiting_for_reply")?.len(), 3);
            assert_eq!(by_cat(c, "pinned")?, vec![A.to_string()]);
            assert_eq!(by_cat(c, "muted")?, vec![G.to_string()]);
            assert!(ChatFilter { label: None, category: Some("bogus".into()) }.sql(now).is_err());

            let a = get_chat(c, A)?.unwrap();
            let org = chat_org(c, &[A.to_string()])?.remove(A).unwrap();
            assert_eq!(org.labels, vec!["Clients".to_string()]);
            assert_eq!(
                chat_categories(&a, &org, now),
                ["direct", "saved_contact", "active", "waiting_for_reply", "unread", "pinned"]
            );

            // The LID chat merges into the phone-number chat, labels and pin included.
            set_chat_pinned(c, LID, Some(now))?;
            record_lid_mapping(c, "555000000000021", "972500000023")?;
            assert_eq!(by_label(c, "Clients")?, vec![PN.to_string(), A.to_string()]);
            assert!(chat_org(c, &[PN.into()])?[PN].pinned);

            // Deleting a custom tag removes it everywhere.
            delete_custom_label(c, fam)?;
            assert!(by_label(c, "Family")?.is_empty());
            assert_eq!(list_labels(c, false)?.len(), 2);
            upsert_wa_label(c, "7", None, None, None, true)?;
            assert_eq!(list_labels(c, false)?.len(), 1);
            assert_eq!(list_labels(c, true)?.len(), 2);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn lid_merge_uses_indexes() {
        let (_d, db) = temp_db();
        db.with(|c| {
            for sql in [
                "UPDATE messages SET quoted_sender_jid = ?2 WHERE quoted_sender_jid = ?1",
                "UPDATE OR IGNORE messages SET chat_jid = ?2 WHERE chat_jid = ?1",
                "UPDATE messages SET sender_jid = ?2 WHERE sender_jid = ?1",
                "UPDATE OR IGNORE reactions SET reactor_jid = ?2 WHERE reactor_jid = ?1",
            ] {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let plan: Vec<String> = stmt.query_map(["a@lid", "b@s.whatsapp.net"], |r| r.get(3))?.collect::<rusqlite::Result<_>>()?;
                assert!(plan.iter().all(|p| !p.starts_with("SCAN")), "{sql}: {plan:?}");
            }
            Ok(())
        })
        .unwrap();
    }

    /// Ad-hoc: upgrade-time name backfill on a production-sized database.
    #[test]
    #[ignore]
    fn backfill_names_timing() {
        let (_d, db) = temp_db();
        db.with(|c| {
            let tx = c.transaction()?;
            for i in 0..45_000 {
                let chat = format!("97250{:07}@s.whatsapp.net", i % 1000);
                let mut m = msg(&chat, &format!("M{i}"), &"some words ".repeat(20), i as i64, false);
                m.raw = Some(vec![7; 1500]);
                insert_message(&tx, &m)?;
            }
            for i in 0..3000 {
                upsert_contact(&tx, &ContactUpdate {
                    jid: format!("97252{:07}@s.whatsapp.net", i),
                    phone: Some(format!("97252{:07}", i)),
                    lid: Some(format!("1{:014}", i)),
                    ..Default::default()
                })?;
            }
            tx.execute("DELETE FROM lid_map", [])?;
            tx.execute("DELETE FROM kv WHERE k = 'names_backfill_version'", [])?;
            tx.commit()?;
            if std::env::var("NO_INDEX").is_ok() {
                c.execute_batch("DROP INDEX messages_quoted_sender; DROP INDEX reactions_reactor;")?;
            }
            let t = std::time::Instant::now();
            let n = backfill_names(c)?;
            eprintln!("backfill_names: {n} changes in {:?}", t.elapsed());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn hebrew_prefix_search() {
        const C: &str = "972500000077@s.whatsapp.net";
        let (_d, db) = temp_db();
        db.with(|c| {
            insert_message(c, &msg(C, "H1", "קניתי לצירים חדשים", 100, false))?;
            insert_message(c, &msg(C, "H2", "זה היה בפלא", 110, false))?;
            insert_message(c, &msg(C, "H3", "ממש לפלא", 120, false))?;
            insert_message(c, &msg(C, "H4", "פלאפל טעים", 130, false))?;
            let ids = |c: &Connection, q: &str| -> Result<Vec<String>> {
                let q = fts_query(q, false).unwrap();
                let mut v: Vec<String> = search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 10 })?
                    .into_iter()
                    .map(|m| m.id)
                    .collect();
                v.sort();
                Ok(v)
            };
            assert_eq!(ids(c, "צירים")?, ["H1"]);
            assert_eq!(ids(c, "לצירים")?, ["H1"]);
            assert_eq!(ids(c, "פלא")?, ["H2", "H3"], "not פלאפל");
            assert_eq!(ids(c, "פלאפל")?, ["H4"]);
            // The stem-only hit is marked in the snippet.
            let q = fts_query("צירים", false).unwrap();
            let hit = &search_messages(c, &SearchParams { fts_query: &q, chat_jid: None, from_ts: None, to_ts: None, include_groups: true, limit: 1 })?[0];
            assert_eq!(hit.snippet.as_deref(), Some("קניתי «לצירים» חדשים"));
            // Edits, deletions and transcripts keep the stems in step.
            apply_edit(c, C, "H1", "קניתי מנעולים", 140)?;
            assert!(ids(c, "צירים")?.is_empty());
            assert_eq!(ids(c, "מנעולים")?, ["H1"]);
            c.execute("UPDATE messages SET transcript = 'נדבר בשבוע הבא' WHERE id = 'H4'", [])?;
            assert_eq!(ids(c, "שבוע")?, ["H4"]);
            c.execute("DELETE FROM messages WHERE id = 'H3'", [])?;
            assert_eq!(ids(c, "פלא")?, ["H2"]);
            Ok(())
        })
        .unwrap();
    }
}
