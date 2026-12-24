# whatsapp-mcp

A self-hosted [Model Context Protocol](https://modelcontextprotocol.io) server that lets Claude
read, search and send messages on **your own WhatsApp account**, built in Rust as a single binary
(and a small, non-root Docker image).

- **WhatsApp**: one or more accounts (each a linked device) via
  [`whatsapp-rust`](https://github.com/oxidezap/whatsapp-rust), paired by QR code or pairing code from
  the CLI or the admin dashboard. Accounts are **strictly isolated**: separate encrypted storage with
  separate keys, and each Claude connection only sees the accounts you granted it.
- **Storage**: every incoming and outgoing message in SQLite with an **FTS5** full-text index. Media
  is downloaded and decrypted the moment it arrives, since WhatsApp media links expire.
- **Voice notes**: transcribed automatically (Hebrew by default) with Google Speech-to-Text when you
  set an API key, or locally on the CPU with whisper.cpp and the ivrit.ai Hebrew model. Transcripts
  show up in `read_chat` and are full-text searchable.
- **Encryption at rest**: both databases use **SQLCipher**, and media files use XChaCha20-Poly1305. All
  keys are derived from one externally supplied secret.
- **MCP**: [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk) Streamable HTTP on `axum`, one
  endpoint: `/mcp`.
- **Auth**: built-in OAuth 2.1 server with Dynamic Client Registration and PKCE. Only `claude.ai` /
  `claude.com` callbacks are accepted, and the consent screen requires **password + TOTP**.
- **Safety**: WhatsApp content is returned explicitly marked as **untrusted**. Sending to a number that
  never appeared in your history needs an **allowlist entry or your explicit approval**. Outgoing
  messages are rate limited and **every attempt is audited**.
- **Privacy**: **group chats are private by default**: Claude sees only the groups you share, each
  read-only or read & write. Chats you **exclude** are never stored at all. **ID numbers and phone
  numbers** inside message content are **redacted** before Claude sees them. Sending is **two-step**
  by default (preview + explicit confirmation).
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
                                                                     ├── /media/{acct}/{id} signed, short-lived downloads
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
   WhatsApp sends your chat history once, right after linking, and it is stored automatically (see
   *Chat history* for how much).
2. **Connect Claude**: in Claude, go to Settings → Connectors → *Add custom connector* and enter
   `https://<host>/mcp`. Claude registers itself, and you approve on the consent screen with your
   password + TOTP code, then choose which WhatsApp account(s) this connection may use.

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
cargo build --release                                   # needs a C/C++ compiler, perl, make, cmake and libclang (see below)
./target/release/whatsapp-mcp gen-key > secrets/db_key
./target/release/whatsapp-mcp hash-password > secrets/admin_password_hash
./target/release/whatsapp-mcp totp-setup                # put the printed secret in secrets/totp_secret
cp config.example.toml config.toml && $EDITOR config.toml
./target/release/whatsapp-mcp serve
```

Run it as an unprivileged user (e.g. a systemd unit with `User=whatsapp-mcp`, `DynamicUser=yes` or
`ProtectSystem=strict`).

Build dependencies: vendored OpenSSL/SQLCipher need a C compiler, `perl` and `make`; local voice
transcription (the default `local-stt` feature) compiles whisper.cpp and libopus, which needs `cmake`,
a C++ compiler and libclang (Debian/Ubuntu: `apt install build-essential cmake clang libclang-dev`).
A native build optimises whisper.cpp for the build machine's CPU; set `GGML_NATIVE=OFF` to build a
binary for other machines (x86-64 with AVX2). `cargo build --release --no-default-features` leaves
the local engine out (Google Speech-to-Text still works). The local engine needs no JIT, so it runs
under `MemoryDenyWriteExecute=yes`; its model is stored in the data directory, which must be writable
(as it already is under `ProtectSystem=strict` with `ReadWritePaths=`).

## MCP tools

| Tool | What it does |
|---|---|
| `list_chats` | Chats by recency with unread counts and last-message preview, plus WhatsApp state (pinned, muted, archived), labels/tags and automatic categories; filter by name/number, unread, archived, `label` or `category`. |
| `read_chat` | Messages of one chat (oldest first), paging back with the returned `cursor` (exact, never skips messages sharing a timestamp) or `before` / `after`. Reactions appear on the message they react to (`reactions: 👍×2 (Dana, me)`); edited messages are marked `(edited)` and deleted ones `(deleted by sender)`, with earlier text on request (`include_history`, `show_deleted`). Replies show who and what they quote (a short excerpt and its date), voice notes their transcript. |
| `search_messages` | FTS5 full-text search (diacritics-insensitive, `prefix*`) over messages and voice-note transcripts, optionally per chat and time range. Hebrew words also match with their prefix letters (ו ה ב כ ל מ ש): `צירים` finds `לצירים`, `פלא` finds `בפלא`. |
| `search_contacts` | Contacts and chats by name or phone number. Returns JIDs for the other tools. |
| `prepare_send` | Step 1 of sending: checks the policy and **stages** a text or a file (base64 or URL, SSRF-protected) without sending it. Returns a preview (recipient name + number/JID, the full text or file details, the message being replied to) and a single-use `confirm_token` (valid `policy.send_confirmation_ttl_secs`, default 10 min, bound to the Claude connection and the account). |
| `confirm_send` | Step 2: sends **exactly** the staged payload (only the token is accepted; nothing can be changed). Marked destructive / open-world so Claude clients ask you first. Single use; refused for another connection, another account or after expiry. |
| `send_message` | Send text directly, optionally as a reply. **Only offered when `policy.require_send_confirmation = false`.** |
| `send_file` | Send an image / video / audio / document directly. **Only offered when `policy.require_send_confirmation = false`.** |
| `download_media` | **Images** come back directly as image content. Other files come back as a **signed URL** valid for `media.signed_url_ttl_secs` (default 5 min). Media not stored yet is downloaded on the spot; if WhatsApp's link expired or the file was deleted from its CDN, the **phone is asked to re-upload it** (see *Media recovery*). |
| `list_media` | Media (image / video / audio / voice / document / sticker) in one chat or across chats, newest first, filtered by kind, sender (name, phone number or `me`), time range and download status, with paging. Answers "all documents Beni sent this month" in one call; returns message ids for `download_media`. |
| `retry_media` | Queue failed media for **recovery** by message ids, chat and/or time range (`from` alone = all failed since a date); reports how many were queued and the queue's progress. Without arguments it only reports progress. |
| `fetch_history` | Fetch **older messages** of one chat from the phone, page by page in the background, back to `until` or as far as the phone allows (see *Chat history*). Calling it again reports progress; `stop` ends it. Without arguments it reports all chats being fetched. |
| `list_accounts` | The WhatsApp accounts this connection may use (name, phone number, state). |
| `list_labels` | WhatsApp labels and custom chat lists (synced, read-only), custom tags (server-side) with chat counts, and the automatic categories. |
| `tag_chats` | Add/remove custom tags on chats; tags are created on the fly and never sent to WhatsApp. Also manageable in the dashboard (`/admin/labels`). |
| `react` | React to a message with an emoji (empty emoji removes your reaction). Goes through the same send policy (access rules, approvals, rate limits, audit) as `send_message`. |
| `mark_read` | Send read receipts for specific messages or everything unread in a chat. **Disabled by default** (`policy.allow_mark_read`): the tool isn't offered to Claude unless you enable it, so reading chats through Claude never turns your blue ticks on. |
| `schedule_message` | Schedule a text (optionally a reply) for later: ISO 8601 with offset, a local `YYYY-MM-DD HH:MM` / `tomorrow 08:30` / `18:00` in `schedule.timezone` (default `Asia/Jerusalem`), or relative (`in 2h`, `in 1h 30m`). Returns a preview and an id. Unknown recipients are flagged at once: at the due time the message waits for your approval. |
| `list_scheduled` | Scheduled messages and their status (`scheduled`, `sent`, `pending_approval`, `failed`, `missed`, `cancelled`, `interrupted`). |
| `cancel_scheduled` | Cancel a scheduled message that has not been sent yet. |
| `awaiting_reply` | "What's waiting for me?" in one call: chats where the other side wrote after your last message and has waited longer than `older_than` (default `1h`), longest wait first, with waiting time, number of their messages, unread state and an excerpt of their last message. Direct chats by default; `include_groups` adds groups where someone replied to one of your messages or @mentioned your number. Checks every account the connection can use unless `account` is given. |
| `chat_stats` | Server-side statistics as a compact table: incoming/outgoing counts and your and their response times (median / avg / p90, measured at turn changes in direct chats, gaps over `max_gap` ignored), grouped by `chat` (top chats), `day`, `week`, `month`, `hour_of_day` or `weekday`; filters for chat, date range and direct/group. Buckets use `insights.timezone`. |
| `chat_digest` | Large-volume reading: one chat or all chats in a date range, one line per message (`HH:MM sender: text`, markers such as `[image]`, `[voice 12s: transcript]`, `[reply to me: …]`), one untrusted block per chat, limited to a character budget per page (`insights.digest_default_chars`, max `insights.digest_max_chars`) with an opaque cursor to continue deterministically. |
| `save_summary` | Store a summary Claude wrote (chat optional, period, title, text, tags) in the account's encrypted database, so later conversations can reuse it. Audited. |
| `get_summaries` | Find stored summaries by chat, period overlap, tags or full-text query. Each is returned as untrusted data marked "summary written by Claude on <date> from WhatsApp content". The dashboard lists them read-only at `/admin/summaries`. |

Times in the analysis tools (`awaiting_reply`, `chat_stats`, `chat_digest`) are shown in
`insights.timezone`; their date arguments accept `YYYY-MM-DD[ HH:MM]` in that zone, ISO 8601, unix
seconds or an age such as `7d`.
| `transcribe_voice` | Transcribe voice notes by message id, or a chat's voice notes in a time range; `retranscribe` to redo, `engine` = `auto` / `google` / `local`. Up to `transcription.sync_max_messages` notes are transcribed right away, larger requests are queued and reported with their status. |

Recipients can be given as `+15551234567`, `15551234567`, or a JID (`...@s.whatsapp.net`, `...@g.us`,
`...@lid`).

Every tool takes an optional `account` (account name, id or phone number). With access to a single
account it can be omitted. With several, `list_chats`, `search_messages` and `search_contacts` cover
all of them when it is omitted (one clearly labelled section per account); every other tool asks for
it.

Chat names come from (in order): the saved chat name or group subject; the contact's address-book,
business, WhatsApp profile name or username (also for chats still keyed by a LID that a contact
knows); and finally the push name on the person's own messages in that chat or in any group. History
sync feeds all of these (push names list, inline address-book contacts, each conversation's display
name/username and its phone-number/LID pair, the push name and verified business name on history
messages), as do contact sync actions and live messages.

## Multiple WhatsApp accounts

- **Add** an account in the dashboard (**/admin/accounts** → *Add account*, then pair it by QR code
  or pairing code on its page) or with `whatsapp-mcp pair --new-account work [--phone +1555…]`.
  Rename it or remove it there too; removing asks you to type its name, logs the device out and
  **deletes all of its data**.
- **Per-account settings**: the account bar on the dashboard pages (status/pairing, group switch,
  approvals, allowlist, audit) selects which account they act on. CLI commands take
  `--account <name|id|phone>` (`pair`, `status`, `groups`, `allowlist`).
- **Which accounts a connection sees**: when you connect Claude, after the password + TOTP step the
  consent screen asks which accounts to allow (at least one). Change it any time under **Connected
  apps** (checkboxes per app); it applies to the connection's next tool call. A connection without
  any granted account sees no WhatsApp data at all.
- **Storage**: `<data_dir>/server.db` holds the account registry, OAuth clients/tokens, admin
  sessions, the per-connection grants and server-level audit; each account lives in
  `<data_dir>/accounts/<id>/` (`messages.db`, `session.db`, `media/`, `staging/`), encrypted with keys
  derived for that account id only.
- **Upgrading** from a single-account version is automatic: on first start the old `messages.db`,
  `session.db`, `media/` and `staging/` move into `accounts/main/` as the account **main** (keeping
  their keys), OAuth clients and tokens move to `server.db`, and every existing connection keeps
  access to *main*. The migration is idempotent and resumes if interrupted. Take a backup first.
### Scheduled messages

Scheduled messages are stored per account in the encrypted database and survive restarts. A
background scheduler (every `schedule.poll_secs`) sends each one at its due time **through the same
send policy as `send_message`**: group access, approval for unknown recipients, rate limits and the
audit log are applied at send time (the recipient is also checked when scheduling). If the server is
down or WhatsApp is disconnected at the due time, the message is still sent once it is back, up to
`schedule.grace_secs` (default 1 h) late; after that it is marked `missed`. A message that was being
sent when the process died is marked `interrupted` and never sent twice. The dashboard's
**/admin/scheduled** lists everything and can cancel waiting messages.

### Unread state follows your phone

Chats you read on the phone (or any linked device) become read here too, through three channels:
read receipts your own account sends to its other devices (`read-self`/`played-self`, also when read
receipts are off in privacy settings), app-state "mark as read / unread" from the chat list, and your
own replies from any device. Reads that arrive before their message (common right after a reconnect:
receipts are delivered immediately while queued messages are decrypted in batches) are remembered and
applied when the message is stored. **/admin/unread** (or `whatsapp-mcp unread`) lists unread chats
and when the phone last reported a read; it can re-sync the app-state read marks from WhatsApp and
mark a stale chat read locally (no receipt is sent). Every receipt is logged under the `receipts`
log target.
### Chat history

**When linking**, the phone sends its history once, in parts over several minutes; keep WhatsApp open
on the phone and do not restart the server meanwhile, because parts that are lost are not sent again.
How much is up to the phone; the server can only ask. With `history.full_sync` (on by default) it
links the way WhatsApp for Windows does and asks for `history.full_sync_days` (3650) days; without it
the phone sends roughly the last three months. WhatsApp for Windows itself asks for 365 days; other
projects that ask for 3650 report about three years, and in one case everything the phone had. If
linking fails, set `windows_identity = false`; if it brings less than expected, set `full_sync_days` to
`1095` or `365`. Then link again.

The request is part of the registration, so **a device that is already linked has to be linked
again** for a change to take effect: take a backup, then *Unlink device* and *Show QR code* in the
dashboard. The database stays: messages that are already stored are recognised by their id and left as
they are (read state, transcripts, tags, edits), and scheduled messages stay scheduled. While the
phone is unlinked nothing can be sent, so link again before the next one is due.

Old messages arrive quietly: they are stored as read, media older than
`media.history_media_max_age_days` (90) is not downloaded until someone asks for it (`download_media`
gets it from the phone), and old voice notes are not transcribed automatically (see *Voice notes*).

**Afterwards**, `fetch_history` asks the phone for the messages before the oldest known one of a chat,
`history.pull_page_size` (50) at a time, and repeats until the phone has no more, refuses, or `until`
is reached. At most one request goes out every `history.pull_interval_secs` (10 s) and
`history.pull_daily_cap` (1000) per 24 h; a longer chat continues the next day and after a restart. It
needs one stored message to start from, and the phone must be online. Expect it to fill gaps rather than
to go much deeper than linking did: WhatsApp's own default limit for these requests is about three
years, and phones are reported to answer without messages beyond what the full sync covered. A person's
chat is addressed by phone number first and by LID if that stays unanswered (phones are reported to
ignore the LID).
Requests go to your own phone only.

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
**Chat organisation.** Pins, mutes, archive state, WhatsApp Business labels, the custom chat lists of
regular WhatsApp (they sync as labels) and the Favorites list are synced from the phone. Custom tags are
kept only on this server. Automatic categories are computed when you ask: `direct`, `group`,
`saved_contact`, `unknown_number`, `business`, `active` (last message within 7 days), `dormant`
(nothing for 90+ days), `waiting_for_reply` (last message from them), `unread`, `pinned`, `muted`,
`archived`.

**Edits and deletions** keep their history: every earlier text of an edited message and the text of a
message deleted for everyone are stored (encrypted, like everything else) and shown only on request.
Search indexes the current text only. Edits or deletions that arrive before the message itself are
applied when it arrives.
### Voice notes

Every voice note is transcribed in the background once its audio is downloaded, so `read_chat`
usually already shows a `voice_transcript` block (labelled with the engine and language), and
`search_messages` finds words spoken in it. Voice notes from the 30 days (`transcription.backlog_days`)
before the feature first ran are transcribed too, newest first; older ones on request
(`transcribe_voice`) or with *Transcribe backlog* in the dashboard. Job state (pending, done, failed,
skipped, engine, language, error) is stored per message and survives restarts.

- **Google Speech-to-Text** (v1 REST, `he-IL` by default) is used when you paste an API key in the
  dashboard's *Voice transcription* card. The key is stored in the encrypted database and never shown
  again; *Remove key* switches back to the local engine. Notes up to a minute use `speech:recognize`,
  longer ones `speech:longrunningrecognize`. The audio is sent to Google.
- **Gemini API** instead of Speech-to-Text: set `google_api = "gemini"` under `[transcription]` and
  paste a Google AI Studio key in the same dashboard field. The note is sent inline to `gemini_model`
  (`gemini-flash-latest` by default) with a transcription prompt; no Cloud project setup or
  Speech-to-Text API is needed. Transcripts are still stored with engine `google`.
- **Local** ([whisper.cpp](https://github.com/ggml-org/whisper.cpp) on the CPU, one note at a time):
  the ivrit.ai Hebrew [whisper-large-v3-turbo](https://huggingface.co/ivrit-ai/whisper-large-v3-turbo-ggml)
  model, q8_0-quantised (874 MB download, roughly 1.2-1.5 GB of RAM while loaded, freed after 15 idle
  minutes). It is downloaded into `<data_dir>/models/` the first time it is needed (or with
  *Download model now*), checked against its size and SHA-256, and only then moved into place. The
  default file is byte-identical to running `whisper-quantize ggml-model.bin out.bin q8_0`
  (whisper.cpp 1.8.3) on ivrit.ai's official f16 model, so you can produce it yourself and point
  `transcription.model_path` at it. Speed: about 7 s per 30 s of audio with 8 threads on a recent
  desktop CPU (whisper works in 30 s windows, so short notes cost about the same; slower server
  cores take longer).
- When Google fails for a note, the local engine takes over (after downloading its model if needed).

Transcripts are third-party content like any message text and are returned inside untrusted blocks.

## Security model

**What Claude can see.**

- **Groups are private by default.** Every group has an access level: **No access** (default; the
  group does not exist for Claude), **Read only** (listed, searchable, readable, media downloadable)
  or **Read & write** (also sending, reactions, scheduled messages and read receipts). Choose them per
  account under **/admin/groups** (search by name; shows members and last activity) or with
  `whatsapp-mcp groups list` / `whatsapp-mcp groups set <group JID or name> none|read|read_write`.
  Every change is audited. Group messages are still recorded, so sharing a group later gives access
  to its history. Claude is told only that a chat "is not shared", never anything about its content.
- **Excluded chats** (a person or a group, by number or JID) are **never stored**: messages, media,
  contact and chat names are dropped on arrival (live, offline delivery, history sync and your own
  sent messages, including traffic addressed by LID). Excluding a chat **permanently deletes** what
  was already stored for it (messages and their full-text index entries, media files, pending
  approvals and unconfirmed sends). Excluded chats never appear in any tool output and cannot be
  messaged. Manage them under **/admin/exclusions** or with `whatsapp-mcp exclude add|remove|list`;
  changes are audited. A person you exclude can still appear as a sender inside a group you shared.
- **Redaction.** In all message content returned to Claude (bodies, captions, previews, names, file
  names, quoted excerpts, transcripts, summaries) Israeli ID numbers (Teudat Zehut: 9 digits with a
  valid check digit, also with spaces or dashes) become `[ID redacted]` and phone numbers (Israeli
  mobile / landline formats such as `050-1234567`, `03-1234567`, `+972 50 …`, `972…`, and `+`-prefixed
  international numbers) become `[phone redacted]`. Dates, times, amounts, order and tracking
  numbers are left alone. The structured fields Claude needs to address chats (`jid=`, `phone=` of
  chats and contacts) are not redacted. Turn each on or off under **Privacy** in the dashboard
  (applies at once to every account, survives restarts, audited); `policy.redact_ids` /
  `policy.redact_phone_numbers` (both on by default) are the defaults until you change them there.

> **Upgrading from the on/off group switch:** `policy.groups_enabled` and the dashboard / CLI
> `groups on|off` switch are gone. **After upgrading, Claude has no access to any group** until you
> select groups explicitly (the old setting is ignored, with a warning in the log).

**Prompt injection.** Anything a third party can write (message text, captions, contact and group
names, file names, voice-note transcripts, quoted excerpts) is returned inside `<untrusted_whatsapp_content>` blocks after a security notice,
and the server instructions tell Claude to treat it as data. Text that tries to close or forge those
blocks is neutralised. The server also limits what injected text could achieve:

- **New recipients need approval.** A number that never appeared in your message history (incoming
  or outgoing, phone or LID form) and isn't allowlisted is not messaged. The send is parked under
  **/admin/approvals**, you get a webhook notification, and it is sent only after you click
  *Approve*. Manage the allowlist in the dashboard, `policy.allowlist`, or
  `whatsapp-mcp allowlist add +15551234567`.
- **Two-step sending** (`policy.require_send_confirmation`, on by default): Claude can only
  `prepare_send` (a preview and a token) and then `confirm_send` that exact payload, which clients
  show as a destructive action needing your OK. Both steps are audited (prepared, confirmed, expired,
  wrong connection / account). With the setting off, `send_message` / `send_file` work directly.
- **Group levels and exclusions** apply to every send: unshared or read-only groups and excluded
  chats are refused (and audited) at the single send path, including approvals decided later.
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

**Media links** are HMAC-signed and bound to their account (`/media/<account>/<id>`), expire after a few minutes, are served as attachments with a
sandboxing CSP, and never render active content (HTML/SVG) on the server's origin.

## Operations

- **Health**: `GET /health` returns `200` while the process and databases are fine. The JSON lists
  every account (`accounts`: id and WhatsApp state — `connected`, `disconnected`, `needs_pairing`,
  `logged_out`, …; no names or numbers, the endpoint is public) and repeats the first one as `whatsapp`.
  `GET /health?require_connected=1` returns `503` unless every account is connected. The Docker image
  health check runs `whatsapp-mcp healthcheck`.
- **Link monitor** (`server.admin_listen` only, so tailnet-only behind `tailscale serve`): `GET /healthz`
  returns `200` with `{"whatsapp":"connected","since":<unix time>}` while every account's WhatsApp
  link is up, and `503` otherwise with the state, `since` / `disconnected_at`, `last_connected_at`,
  `reconnect_attempt` and `last_error` (ID and phone numbers redacted). `accounts` lists each account
  by id. Point an uptime checker (e.g. Gatus, `[STATUS] == 200`) at it.
- **Reconnects**: the client retries with exponential backoff and jitter (`whatsapp.reconnect_*`). If
  WhatsApp logs the device out, the session keys are wiped and the server waits for re-pairing.
- **Webhook** (`webhook.url`): JSON POSTs for `disconnected` (after `disconnect_grace_secs`),
  `reconnected`, `logged_out` (re-pairing required), `pairing_required`, `paired`, `temporary_ban`,
  `stream_replaced`, `client_outdated` and `approval_required`. Each names its account (text prefix
  `[whatsapp-mcp · <name>]` and an `account: {id, label}` field). The body has `text`/`content` fields,
  so Slack- and Discord-style incoming webhooks render it as-is. With `webhook.secret` set, verify
  `X-WAMCP-Signature: sha256=hex(HMAC_SHA256(secret, X-WAMCP-Timestamp + "." + body))`.
- **Backups**:
  ```sh
  docker compose exec whatsapp-mcp whatsapp-mcp backup create          # -> /data/backups/*.wamcp
  docker compose exec whatsapp-mcp whatsapp-mcp backup create --passphrase   # separate passphrase
  # restore (server stopped):
  docker compose run --rm whatsapp-mcp backup restore /data/backups/<file>.wamcp --force
  ```
  A backup holds consistent SQLCipher snapshots of `server.db` and of every account's databases plus
  all encrypted media, encrypted again as a whole. Restoring needs the same `db_key` (and the
  passphrase, if one was used). Backups made by single-account versions still restore (they are
  migrated into account *main* on the next start).
- **Which build is running**: `whatsapp-mcp --version` and `GET /health` (`build`) show the version
  and the commit it was built from; the startup log names every MCP tool exposed.
  `whatsapp-mcp tools` lists exactly the tools Claude gets with your config (with two-step sending,
  `send_message` / `send_file` are not among them and calls to them are refused). After an upgrade
  that adds or removes tools, reconnect the connector in Claude so it fetches the new list.
- **Status**: `whatsapp-mcp status [--account work]`, `whatsapp-mcp groups list --account work`,
  `whatsapp-mcp exclude list --account work`, `whatsapp-mcp allowlist list --account work`
  (`--account` is only needed with several accounts).
  `whatsapp-mcp unread [--account work]` lists unread chats with read-sync diagnostics (`--json` for
  scripts).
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

Tests never download the speech model; engines are mocked. To try the real local engine:
`WAMCP_TEST_MODEL=/path/model.bin WAMCP_TEST_OGG=/path/note.ogg cargo test -- --ignored --nocapture whisper_smoke`.

Code map: `accounts.rs` (account registry, grants, storage layout and migration, runtimes),
`app.rs` (server state; `accounts_for_client` is the single authorization point for account data),
`wa/` (WhatsApp manager, event → storage, older history), `db.rs` (SQLCipher + FTS5), `mcp.rs` (tools),
`transcribe/` (voice notes: Ogg/Opus, Google and whisper.cpp engines, model download, worker),
`readsync.rs` (read state from the owner's other devices), `schedule.rs` (scheduled messages),
`oauth.rs`, `admin.rs`, `policy.rs` (send policy, two-step sends, approvals, rate limits, audit,
SSRF-safe fetch), `access.rs` (group levels, exclusions), `untrusted.rs` + `redact.rs` (untrusted
wrapping, redaction), `crypto.rs`, `media.rs`, `backup.rs`, `control.rs` (loopback API for the CLI).
