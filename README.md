# whatsapp-mcp

A self-hosted [Model Context Protocol](https://modelcontextprotocol.io) server that lets Claude
read, search and send messages on **your own WhatsApp account**, built in Rust as a single binary
(and a small, non-root Docker image).

- **WhatsApp**: one linked device via [`whatsapp-rust`](https://github.com/oxidezap/whatsapp-rust),
  paired by QR code or pairing code from the CLI or the admin dashboard.
- **Storage**: every incoming and outgoing message in SQLite with an **FTS5** full-text index. Media
  is downloaded and decrypted the moment it arrives, since WhatsApp media links expire.
- **Encryption at rest**: both databases use **SQLCipher**, and media files use XChaCha20-Poly1305. All
  keys are derived from one externally supplied secret.
- **MCP**: [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk) Streamable HTTP on `axum`, one
  endpoint: `/mcp`.
- **Auth**: built-in OAuth 2.1 server with Dynamic Client Registration and PKCE. Only `claude.ai` /
  `claude.com` callbacks are accepted, and the consent screen requires **password + TOTP**.
- **Safety**: WhatsApp content is returned explicitly marked as **untrusted**. Sending to a number that
  never appeared in your history needs an **allowlist entry or your explicit approval**. Outgoing
  messages are rate limited and **every attempt is audited**. Access to **group chats can be switched
  on/off** at any time.
- **Operations**: automatic reconnect with exponential backoff, `/health` endpoint, webhook on
  disconnect / re-pairing, and an encrypted `backup` command.

> **Disclaimer**: this uses an unofficial WhatsApp Web client. Automating a personal account may
> violate WhatsApp's Terms of Service and can get the number restricted. Use it for your own account,
> at your own risk, and don't use it for bulk messaging.

## How it fits together

```
Claude (Anthropic cloud) ──HTTPS──▶ your reverse proxy / tunnel ──HTTP──▶ whatsapp-mcp :8080
                                                                     ├── /mcp            MCP (OAuth bearer)
                                                                     ├── /authorize ...  OAuth 2.1 + DCR
                                                                     ├── /admin          dashboard (password + TOTP)
                                                                     ├── /media/{id}     signed, short-lived downloads
                                                                     └── /health
                                       whatsapp-mcp ──WebSocket──▶ WhatsApp servers (as a linked device)
```

Claude.ai connects from Anthropic's cloud, not from your computer, so the server needs a **public
HTTPS URL**. That is the only external requirement. Any reverse proxy or tunnel works: Caddy, nginx +
Let's Encrypt, Cloudflare Tunnel, Tailscale Funnel, ngrok, etc.

## Quick start (Docker Compose)

```sh
git clone https://github.com/eliau2005/whatsapp-mcp.git && cd whatsapp-mcp
docker compose build
./scripts/init-secrets.sh        # database key, admin password hash, TOTP secret (scan the QR)
$EDITOR docker-compose.yml       # set WAMCP_SERVER__PUBLIC_URL to your public https URL
docker compose up -d
```

Expose `127.0.0.1:8080` through your proxy or tunnel at the URL you configured, for example:

- **Caddy**: `wa.example.com { reverse_proxy 127.0.0.1:8080 }`
- **Cloudflare Tunnel**: create a tunnel with public hostname → `http://whatsapp-mcp:8080`, put the
  token in `.env` as `CLOUDFLARE_TUNNEL_TOKEN`, then `docker compose --profile tunnel up -d`.
- **Tailscale Funnel**: `tailscale funnel 8080`.

Then:

1. **Link WhatsApp**: open `https://<host>/admin`, sign in with password + authenticator code, and
   click *Show QR code* (or enter your number for an 8-character pairing code). On the phone, go to
   WhatsApp → Settings → Linked devices → Link a device. From a terminal you can instead run:
   ```sh
   docker compose exec whatsapp-mcp whatsapp-mcp pair                 # QR code in the terminal
   docker compose exec whatsapp-mcp whatsapp-mcp pair --phone +15551234567
   ```
   WhatsApp sends your recent history once, right after linking, and it is stored automatically.
2. **Connect Claude**: in Claude, go to Settings → Connectors → *Add custom connector* and enter
   `https://<host>/mcp`. Claude registers itself, and you approve on the consent screen with your
   password + TOTP code.

**Keeping the dashboard private.** Claude only needs `/mcp` and the OAuth endpoints to be public.
To keep `/admin` off the internet, set `server.admin_listen` (e.g. `127.0.0.1:8092`) and
`server.admin_url`, then expose that port only to your private network. With Tailscale:
`tailscale serve --bg --https=8446 http://127.0.0.1:8092` (tailnet only) next to
`tailscale funnel --bg --https=443 http://127.0.0.1:8080` (public). The public listener then
returns 404 for `/admin`.

The `whatsapp-mcp` image runs as UID 65532 on a read-only root filesystem with all capabilities
dropped. Only the `/data` volume is writable.

### Without Docker

```sh
cargo build --release                                   # needs a C compiler, perl and make (vendored OpenSSL/SQLCipher)
./target/release/whatsapp-mcp gen-key > secrets/db_key
./target/release/whatsapp-mcp hash-password > secrets/admin_password_hash
./target/release/whatsapp-mcp totp-setup                # put the printed secret in secrets/totp_secret
cp config.example.toml config.toml && $EDITOR config.toml
./target/release/whatsapp-mcp serve
```

Run it as an unprivileged user (e.g. a systemd unit with `User=whatsapp-mcp`, `DynamicUser=yes` or
`ProtectSystem=strict`).

## MCP tools

| Tool | What it does |
|---|---|
| `list_chats` | Chats by recency with unread counts and last-message preview; filter by name/number, unread, archived. |
| `read_chat` | Messages of one chat (oldest first), paging with `before` / `after`. |
| `search_messages` | FTS5 full-text search (diacritics-insensitive, `prefix*`), optionally per chat and time range. |
| `search_contacts` | Contacts and chats by name or phone number. Returns JIDs for the other tools. |
| `send_message` | Send text, optionally as a reply to a message. |
| `send_file` | Send an image / video / audio / document given as **base64** or a **URL**. URL fetching is SSRF-protected. |
| `download_media` | **Images** come back directly as image content. Other files come back as a **signed URL** valid for `media.signed_url_ttl_secs` (default 5 min). Media not stored yet is downloaded on the spot; if WhatsApp's link expired or the file was deleted from its CDN, the **phone is asked to re-upload it** (see *Media recovery*). |
| `list_media` | Media (image / video / audio / voice / document / sticker) in one chat or across chats, newest first, filtered by kind, sender (name, phone number or `me`), time range and download status, with paging. Answers "all documents Beni sent this month" in one call; returns message ids for `download_media`. |
| `retry_media` | Queue failed media for **recovery** by message ids, chat and/or time range (`from` alone = all failed since a date); reports how many were queued and the queue's progress. Without arguments it only reports progress. |
| `mark_read` | Send read receipts for specific messages or everything unread in a chat. **Disabled by default** (`policy.allow_mark_read`): the tool isn't offered to Claude unless you enable it, so reading chats through Claude never turns your blue ticks on. |

Recipients can be given as `+15551234567`, `15551234567`, or a JID (`...@s.whatsapp.net`, `...@g.us`,
`...@lid`).

### Media recovery

WhatsApp media links are signed and expire (the `oe=` parameter of the link), and the CDN deletes
files after a while. Media from the initial history sync is hit hardest: typically almost everything
older than a few weeks fails with HTTP 403 (expired link) or 404/410 (file deleted). WhatsApp Web
recovers such files by asking the **phone** to upload them again, and so does this server:

- `download_media` first tries the stored link (unless it has visibly expired); if the CDN refuses,
  it sends a re-upload request to the phone, waits for the new link (up to about a minute) and
  downloads from there. If the phone no longer has the file, the media is marked `unavailable`.
- A **background queue** works through queued media newest first, one message at a time, only while
  WhatsApp is connected: at most one re-upload request every `media.recovery_interval_secs` (5 s)
  and `media.recovery_daily_cap` (500) per 24 h, each message at most `media.recovery_max_attempts`
  times, with a pause of `media.recovery_offline_backoff_secs` when the phone does not answer. Queue
  media with `retry_media` or the **Recover failed media** button on the dashboard (per account,
  optional since-date, live progress counters). New download failures of messages younger than
  `media.recovery_auto_max_age_days` are queued automatically.
- Every media message has a status (`pending`, `downloaded`, `failed`, `reupload_requested`,
  `unavailable`, `skipped`, `too_large`) plus attempt count, last error and timestamps.
- `whatsapp-mcp diag media` prints a read-only per-month breakdown: downloaded / failed /
  unavailable / other, CDN 403 vs 404/410, and whether each failed link had expired.

The phone must be online for recovery. Re-upload requests go to your own phone only; nothing is sent
to your contacts.

## Security model

**Prompt injection.** Anything a third party can write (message text, captions, contact and group
names, file names) is returned inside `<untrusted_whatsapp_content>` blocks after a security notice,
and the server instructions tell Claude to treat it as data. Text that tries to close or forge those
blocks is neutralised. The server also limits what injected text could achieve:

- **New recipients need approval.** A number that never appeared in your message history (incoming
  or outgoing, phone or LID form) and isn't allowlisted is not messaged. The send is parked under
  **/admin/approvals**, you get a webhook notification, and it is sent only after you click
  *Approve*. Manage the allowlist in the dashboard, `policy.allowlist`, or
  `whatsapp-mcp allowlist add +15551234567`.
- **Group chat switch.** Turn Claude's access to groups off in the dashboard (*Group chats* card) or
  with `whatsapp-mcp groups off`. While off, group chats are hidden from `list_chats`,
  `search_messages` and `search_contacts`, and `read_chat`, `send_*`, `download_media`, `mark_read`
  and media links refuse group chats. Group messages are still recorded, so turning it back on
  (`groups on`) restores full access. The initial state comes from `policy.groups_enabled`.
- **Rate limits.** Global per-minute / per-hour limits and a per-chat limit apply to outgoing messages.
- **Audit log.** Every outgoing attempt is recorded in the encrypted database (see **/admin/audit**) and
  the `audit` log target: sent, pending approval, blocked, rate limited or failed, with the OAuth
  client, target, message id and a content hash.

**Authentication.** OAuth 2.1 authorization code flow with mandatory PKCE S256, RFC 7591 dynamic
registration (HTTPS redirect URIs on `claude.ai` / `claude.com` and their subdomains only), RFC 8707
resource binding, RFC 9207 `iss`, single-use codes, and rotating refresh tokens. Reuse of a code or a
rotated refresh token revokes the whole grant. Tokens are stored only as SHA-256 hashes. The consent
screen and the dashboard require the Argon2id password **and** a single-use TOTP code, and are
brute-force limited per IP and globally. Revoke a connected app under **/admin/clients**.

**Encryption at rest.** `storage.db_key` (≥ 32 chars, ideally from `gen-key`) is expanded with HKDF
into separate keys for the message database, the WhatsApp session database (Signal keys), media
files, URL signing, form signing and backups. Lose the key and the data is unrecoverable; leak it
and the data is readable. Supply it via a secret file, not the config file.

**Media links** are HMAC-signed, expire after a few minutes, are served as attachments with a
sandboxing CSP, and never render active content (HTML/SVG) on the server's origin.

## Operations

- **Health**: `GET /health` returns `200` while the process and database are fine. The JSON includes
  the WhatsApp state (`connected`, `disconnected`, `needs_pairing`, `logged_out`, …).
  `GET /health?require_connected=1` returns `503` unless WhatsApp is connected. The Docker image
  health check runs `whatsapp-mcp healthcheck`.
- **Reconnects**: the client retries with exponential backoff and jitter (`whatsapp.reconnect_*`). If
  WhatsApp logs the device out, the session keys are wiped and the server waits for re-pairing.
- **Webhook** (`webhook.url`): JSON POSTs for `disconnected` (after `disconnect_grace_secs`),
  `reconnected`, `logged_out` (re-pairing required), `pairing_required`, `paired`, `temporary_ban`,
  `stream_replaced`, `client_outdated` and `approval_required`. The body has `text`/`content` fields,
  so Slack- and Discord-style incoming webhooks render it as-is. With `webhook.secret` set, verify
  `X-WAMCP-Signature: sha256=hex(HMAC_SHA256(secret, X-WAMCP-Timestamp + "." + body))`.
- **Backups**:
  ```sh
  docker compose exec whatsapp-mcp whatsapp-mcp backup create          # -> /data/backups/*.wamcp
  docker compose exec whatsapp-mcp whatsapp-mcp backup create --passphrase   # separate passphrase
  # restore (server stopped):
  docker compose run --rm whatsapp-mcp backup restore /data/backups/<file>.wamcp --force
  ```
  A backup holds consistent SQLCipher snapshots of both databases plus the encrypted media, encrypted
  again as a whole. Restoring needs the same `db_key` (and the passphrase, if one was used).
- **Status**: `whatsapp-mcp status`, `whatsapp-mcp groups status`, `whatsapp-mcp allowlist list`.
- **Media diagnostics**: `whatsapp-mcp diag media` (read-only, safe while the server runs) shows
  media results per month and the recovery queue; see *Media recovery*.
- **One instance only**: the data directory is locked. Two clients on one WhatsApp session would keep
  kicking each other off.

## Configuration

See [`config.example.toml`](config.example.toml) for every option. Settings are read from built-in
defaults, then the TOML file (`--config`, `$WAMCP_CONFIG`, `./config.toml` or
`/etc/whatsapp-mcp/config.toml`), then environment variables `WAMCP_<SECTION>__<KEY>`. Secrets
(`storage.db_key`, `auth.admin_password_hash`, `auth.totp_secret`, `webhook.url`, `webhook.secret`)
also accept a `*_file` form.

| Required | Env var |
|---|---|
| Public HTTPS URL | `WAMCP_SERVER__PUBLIC_URL` |
| Database key | `WAMCP_STORAGE__DB_KEY_FILE` (or `..._DB_KEY`) |
| Admin password hash | `WAMCP_AUTH__ADMIN_PASSWORD_HASH_FILE` |
| TOTP secret | `WAMCP_AUTH__TOTP_SECRET_FILE` |

## Development

```sh
cargo test     # unit tests + in-process OAuth/MCP/admin integration tests (no WhatsApp needed)
cargo clippy
RUST_LOG=debug,whatsapp_rust=info cargo run -- serve
```

Code map: `wa/` (WhatsApp manager, event → storage), `db.rs` (SQLCipher + FTS5), `mcp.rs` (tools),
`oauth.rs`, `admin.rs`, `policy.rs` (send policy, approvals, rate limits, audit, SSRF-safe fetch),
`untrusted.rs`, `crypto.rs`, `media.rs`, `backup.rs`, `control.rs` (loopback API for the CLI).
