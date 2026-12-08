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
| `src/wa/convert.rs` | Protobuf message -> stored form. |
| `src/policy.rs` | **The only send path**: group access, known-recipient/approval, rate limits, audit. |
| `src/admin.rs` | Admin dashboard (`/admin`, tailnet-only in production). |
| `src/oauth.rs` | OAuth 2.1 (DCR, PKCE, password+TOTP consent). |
| `src/web.rs` | Router, `/health`, signed media URLs. |
| `src/untrusted.rs` | Wrapping of third-party text for the model. |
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
