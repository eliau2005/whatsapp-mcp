# Working on whatsapp-mcp

Rust (edition 2024), single binary. `cargo test` and `cargo clippy --all-targets` must be clean
before any commit. Tests run offline: WhatsApp is never contacted in tests.

## Architecture

| File | Responsibility |
|---|---|
| `src/app.rs` | `App` (server-level state) and `Account` (one linked WhatsApp number: its own `db`, `wa`, `media`, `policy`). |
| `src/accounts.rs` | Account registry and per-connection grants (`server.db`), storage layout, single-account migration, account runtimes (`bootstrap`). |
| `src/mcp.rs` | All MCP tools (rmcp `#[tool_router]`). |
| `src/db.rs` | SQLCipher schema (`MIGRATIONS`) and all SQL. FTS5 index `messages_fts` over messages. |
| `src/wa/mod.rs` | WhatsApp client supervision, event handling (`process_event`), storage of incoming/history messages, sending, media download. |
| `src/wa/history.rs` | Chat history requested from the phone: the full-sync request sent while linking, and the worker that pages back through older messages (`fetch_history`); its queue is in `src/db/history.rs`. |
| `src/wa/convert.rs` | Protobuf message -> stored form. |
| `src/policy.rs` | **The only send path**: chat access, known-recipient/approval, rate limits, audit; two-step sends (`prepare` / `confirm`). |
| `src/access.rs` | **Who sees what**: per-group levels (none/read/read_write), excluded chats (drop at ingest, purge), the read/write checks. |
| `src/admin.rs` | Admin dashboard (`/admin`, tailnet-only in production). Every signed-in page is `frame(..)` + `layout(..)` (sidebar `NAV`, title, account switcher); styles live in `CSS` in `web.rs`. |
| `src/oauth.rs` | OAuth 2.1 (DCR, PKCE, password+TOTP consent). |
| `src/web.rs` | Router, `/health`, `/healthz` (admin listener: WhatsApp link status), signed media URLs. |
| `src/hebrew.rs` | Hebrew prefix stems for search (`wa_stems`, used by the `messages_fts` triggers; never `'rebuild'` that index). |
| `src/untrusted.rs` | Wrapping of third-party text for the model; applies `redact.rs` (ID / phone number redaction). |
| `src/insights.rs` | Analysis tools' logic and rendering (`awaiting_reply`, `chat_stats`, `chat_digest`, summaries); their SQL is in `src/db/insights.rs`. Multi-chat reads filter through `ChatScope` (built by `WhatsAppMcp::read_scope`). |
| `src/http_tests.rs` | In-process end-to-end tests (OAuth -> MCP tool calls). |

## Rules

1. **Accounts.** Every MCP tool's params struct has `account: Option<String>`, and every tool gets
   its account with `self.account(&parts, p.account.as_deref())` (or `self.accounts(..)` /
   `self.per_account(..)` for tools that aggregate over several, one labelled section per account).
   Never reach account data any other way: `App::accounts_for_client` (grants in `server.db`) is
   the single authorization point. Account data lives in `acct.db` (`accounts/<id>/messages.db`);
   server-level data (accounts, grants, OAuth, admin sessions, server audit) in `app.server_db`
   (`server.db`, schema `SERVER_MIGRATIONS`). Admin pages act on `selected_account(&app, &headers)`.
2. **Sending.** Anything that sends to WhatsApp (messages, files, reactions, scheduled or confirmed
   sends) goes through `Policy::submit` (add a `Payload` variant if needed) so access rules,
   approvals, rate limits and the audit log apply uniformly.
3. **Untrusted content.** Text written by third parties (bodies, captions, names, transcripts,
   file names, quoted excerpts) is returned inside `untrusted::wrap(..)` blocks or `untrusted::inline`.
4. **Schema changes.** Append exactly **one** new entry at the end of `MIGRATIONS` in `db.rs`,
   starting with a comment `-- <feature name>`. Never edit existing entries. (Parallel branches
   each append one entry; they are concatenated at merge time.)
5. **New tools** go at the end of the `#[tool_router] impl WhatsAppMcp` block; read-only tools get
   `read_only_hint = true`. Update the tool list assertion in `http_tests.rs` and the README table.
6. **Config.** New settings go in `config.rs` with defaults, documented in `config.example.toml`.
7. **Commits/PRs** are authored by the repository owner only: no AI/assistant attribution,
   no `Co-Authored-By` trailers, no "Generated with" footers.
8. Never contact the production servers.
9. **Chat access** (`src/access.rs`). Groups are invisible to Claude unless shared (`read` or
   `read_write`); excluded chats must never be stored or shown. Use the choke points, never your
   own checks:
   - **Reading one chat** given by Claude: `self.resolve_chat(&acct, input)` in tools (writing:
     `self.resolve_chat_write`). Reading via a message/row found by id: `self.readable(&acct,
     &row.chat_jid)`. Outside tools: `access::check(conn, jid, Need::Read|Write)` /
     `access::check_db(&db, ..)`. Refuse with `Denied::message()` (never reveal content).
   - **Listing / searching / aggregating across chats** (stats, digests, awaiting-reply, labels,
     media lists, ...): add `access::readable_chat_sql("<chat jid column>")` to the SQL `WHERE`.
   - **Sending** of any kind (messages, files, reactions, scheduled or confirmed sends) and
     **mark read** need `Need::Write`; `Policy::submit` already enforces it for every `Payload`.
     Scheduled sends must call `Policy::submit` at send time (access may have changed).
   - **Storing**: write through `db::insert_message`, `db::upsert_contact`, `db::upsert_chat_name`,
     `db::set_chat_meta` (they drop excluded chats). A new table holding per-chat data must also be
     cleaned in `access::purge_chat_data`.
10. **Redaction.** Message-derived text (bodies, captions, previews, transcripts, quoted excerpts,
    summaries, file names) must reach Claude through `untrusted::wrap` / `untrusted::inline`, which
    redact ID and phone numbers. Use `untrusted::sanitize` only for non-content strings (MIME types,
    the user's own outgoing file names). Pass JIDs as structural `wrap` attributes (`chat`, `jid`,
    `message_id`, ...) so they are not redacted.
11. **Two-step sending.** With `policy.require_send_confirmation` (default) `send_message` /
    `send_file` are removed from the router; a new tool that sends user-composed content should
    follow the same pattern (stage with `Policy::prepare`, send with `Policy::confirm`) or be
    removed from the router under that setting.
