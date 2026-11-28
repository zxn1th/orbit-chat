# Orbit Chat

A self-hosted private chat application: connection requests, direct messages and
groups, voice notes, **end-to-end encrypted text and attachments**, chunked and
resumable large-file transfers, direct audio/video calls, presence, typing
indicators, and per-account privacy/appearance settings.

It runs as a **single Node.js process** with a static browser frontend and a
SQLite database. Messaging does not require external services; calls use
configurable STUN/TURN services. No native modules need to compile (the data
layer uses built-in `node:sqlite` in Node 24+).

> This project has **not** been independently security-audited. It has been
> hardened and tested, but see [Status and limitations](#status-and-limitations)
> before deploying it for sensitive communication.

See the [Phase 0 decisions](docs/DECISIONS.md), [Orbital Glass design
system](docs/DESIGN_SYSTEM.md), [Phase 1 message-core ADR](docs/ADR-001-message-core-v2.md),
[Phase 2 trust-core ADR](docs/ADR-002-trust-core.md), [Phase 3 attention ADR](docs/ADR-003-attention-system.md),
[Phase 4 local-search and collaboration ADR](docs/ADR-004-local-search-and-collaboration.md),
the [Phase 2 manual QA checklist](docs/PHASE-2-QA.md), [Phase 3 manual QA checklist](docs/PHASE-3-QA.md), [Phase 4 manual QA checklist](docs/PHASE-4-QA.md), [Phase 5 group-call ADR](docs/ADR-005-group-calls-sfu.md), [Phase 5 iOS/PWA lifecycle ADR](docs/ADR-006-ios-pwa-calls.md), [Phase 5 QA checklist](docs/PHASE-5-QA.md), [Phase 6 QA checklist](docs/PHASE-6-QA.md),
the [Phase 7 hardening checklist](docs/PHASE-7-QA.md), the [external-audit preparation notes](docs/EXTERNAL-AUDIT-PREP.md),
and the [current status note](docs/PRODUCTION_READINESS.md).

## Status and limitations

| Area | Status | Notes |
| --- | --- | --- |
| E2EE text messages (`e2:v1`, `e2:v2`) | Implemented and tested | New clients send signed AES-GCM envelopes; v1 history and writes remain supported. The server stores ciphertext only. |
| Replies, reactions, edits, delete-for-everyone | Implemented | Signed encrypted operations; edits retain a visible history. Delete leaves a server tombstone; copies already seen cannot be recalled. |
| On-device message search | Implemented, local index is opt-in | Indexing reads ciphertext and decrypts locally. Search supports text, conversation, person, private ring, date, type, file presence, and Warp navigation. IndexedDB holds identity-encrypted chunks; searches and filters do not reach the server. |
| Open-loop suggestions | Implemented, local and confirmable | Conservative rules run on decrypted messages in this browser. Suggestions remain local until the user reviews and creates an encrypted loop. Group assignee and due time are encrypted; compliant clients let the assignee or creator mark it complete. |
| Group decision log | Implemented, indexed locally | Mark a source message as a decision from its actions menu. The signed marker and summary are encrypted; index a group's history to include older decisions. |
| Constellation board | Implemented, encrypted operation log | Pin or unpin a message, file, link, decision, loop, poll or event. Items link to their source. Index older group history to rebuild earlier pins; new members need current members to re-pin items from old epochs. |
| Moons (side threads) | Implemented, encrypted | Branch from a message and keep replies out of the main timeline. Promotion creates a separate group and copies verified context/replies as new messages; the original Moon remains in its group. |
| Polls and events | Implemented, encrypted | Polls, UTC event time with local-zone display, RSVP and opt-in approximate location share. Poll deadlines and 30-minute location expiry are client-enforced; recipients may retain a location. |
| Group roles and key epochs | Implemented and security-tested | Owner/admin/member roles, ownership transfer, server-enforced announcement mode and key rotation when a member joins or leaves. It is not MLS or a Double Ratchet. |
| Group invites | Implemented, one-use | Seven-day invite link, admin approval on by default, accepted-connection and encryption-key requirements. New members cannot read earlier epochs. |
| Group mentions and labels | Implemented, local labels | `@username` autocomplete and message highlighting do not send notifications. Private member labels are encrypted on this device and do not sync. |
| Message idempotency, offline outbox and undo | Implemented, local | Encrypted messages and operations queue in this browser under the conversation key, then retry with the same client ID. Forward cursors fill gaps after reconnect. Sender may delete a message during the server-enforced 10-second undo window. |
| Delivery/read receipts | Implemented, opt-in | Sent/delivered/seen states use encrypted receipt envelopes. The device-wide switch and the contact's private ring rule both need to allow receipts. |
| Message drafts | Implemented, local | Draft text and reply context are encrypted in browser local storage with the conversation key. Drafts do not sync to other devices. |
| App lock | Implemented, local | Manual and idle lock clear local E2EE keys and decrypted views; timeout stays in this browser and the account session remains signed in. |
| Safety numbers | Implemented, local | Pairwise identity-key comparison is stored only on this browser and resets when either public key changes. No transparency log or real-world identity proof exists. |
| Privacy dashboard | Implemented | Shows server-visible membership, counts, byte sizes, timestamps, and shortened keyed IP hashes; it excludes message bodies and attachment manifests. |
| Recovery Key / Social Recovery | Implemented, client-controlled | A confirmed 24-word Recovery Key encrypts the identity and signing-key bundle. Optional 2-of-3 contact shares are created locally and sent only through verified encrypted DMs. Losing the phrase and fewer than two shares means permanent loss. |
| Multi-device QR linking / Passkeys | Implemented | A short-lived, one-time QR flow relays an end-to-end encrypted key bundle. Remote sign-out revokes the session, not key copies already on that device. Passkeys authenticate sign-in; the account password or a linked device unlocks E2EE. |
| E2EE attachments (`orbit-attach-v1`) | Implemented and tested | Per-file key, encrypted manifest (`om:v1`), per-chunk AES-GCM + SHA-256. |
| Orbit Rings and home view | Implemented | Core, Close, Known, Distant assignments and ring rules are encrypted in an account-scoped blob; they sync through linked devices. The classic list sorts by ring, then recency, with a concentric Orbit view. |
| Attention controls | Implemented | Ring rules control notifications, Focus bypass, presence, typing, receipts, calls, local DM text expiry, and small-image previews. Focus and Distant digests use generic notifications. |
| Pulse and Knock | Implemented | Reply intent and due times are end-to-end encrypted with each message. Due reminders are local to an open browser. Knock reasons are encrypted; non-bypass Knocks queue quietly during Focus, while Core can pass Focus with a silent generic alert. Replies are explicit and polite. |
| Drift | Implemented | Core/Close check-in reminders and dismissals stay in this browser. A ping sends only after the user presses Send a ping. |
| Web Push | Implemented, optional server setup | Providers receive standard RFC 8291 encrypted push bodies containing routing IDs and a Knock hint only. OS notification text is generic. Configure VAPID for the server; delivery can be delayed or dropped by the browser/provider. |
| Identity keys / key wrapping (`cw:v1`) | Implemented and tested | ECDH P-256, PBKDF2-SHA256 250,000 iterations, AES-GCM. Not independently audited. |
| CSRF / Origin protection | Implemented and tested | Session-bound tokens on all unsafe HTTP methods, Origin + Referer checks, Socket.IO handshake origin check. |
| Login enumeration mitigation | Implemented and tested | Dummy bcrypt comparison for missing accounts; no claim of perfect timing indistinguishability. |
| Registration controls | Implemented and tested | `open` / `invite` / `closed` modes, account cap, per-IP limit, audit trail. |
| Structured logging | Implemented and tested | JSON lines, request IDs, redaction, configurable level. |
| CI / lint / format | Implemented | GitHub Actions on Node 24; ESLint; Prettier for new files. |
| Phase 6 calm polish | Implemented; device and assistive-technology checks pending | Per-chat color/pattern, message text size and direction, preview-first Hindi input, optional visible-window sound/haptics, reduced-motion arrival, and dismissible Recovery Key onboarding. Preferences stay in this browser. See [Phase 6 QA](docs/PHASE-6-QA.md). |
| Performance budgets | Partial | Source size and 100-message cursor pagination have automated ceilings. Android startup under 2 seconds and 10,000-message 60 fps are not measured; list virtualization is not implemented. |
| Docker and backup/restore | Implemented; container build pending | Compose and Dockerfile use a non-root process, separate volumes and health check. Offline CLI checks SQLite and file hashes and restores only to clean targets. Docker is unavailable in this workspace; backup archives are unencrypted and exclude `.env`. See [Phase 7 QA](docs/PHASE-7-QA.md). |
| External audit preparation | Checklist ready; audit not commissioned | Scope, known trust boundaries, evidence and remaining gaps are documented. Orbit has not been independently audited. |
| **One-to-one and group audio/video calls** | Implemented; deployment and device gates pending | One-to-one calls and groups of 2–4 use signed WebRTC mesh signaling and app-level encrypted media. The latest signed-in run exercised a loopback TURN route under 18.63% observed RTP loss and 315–327 ms measured RTT: both clients reduced video, one switched to audio-only, and both recovered within 3.6 seconds. Presenter, group spotlight, and group presenter layouts passed local UI checks. A four-client local LiveKit run hashed encrypted frame bytes on publisher and subscriber transforms: hashes matched across forwarding for valid-key, wrong-key, and keyless clients; only a valid key decoded media, and a removed member could not decode the next epoch. The local receiver injected one duplicate encrypted audio frame and one duplicate video frame before decryption; neither produced duplicate plaintext. These client-side probes do not inspect LiveKit's internal buffers or server memory. Real screen picker/system audio, deployed-SFU validation, other codecs, and physical mobile lifecycle checks remain open. See [Calls](#calls) and [Phase 5 QA](docs/PHASE-5-QA.md). |
| **Key recovery** | **Recovery Key available** | Losing both the account password and the Recovery Key (or two contact shares) permanently destroys access to encrypted data. See [Recovery](#recovery-and-key-loss). |
| Horizontal scaling | Not implemented | Single-process only; rate limits and presence are in-memory. See [Scaling](#scaling). |
| Independent security audit | Not performed | Do not describe this project as audited. |

New `e2:v2:` messages are not readable by older Orbit clients; those clients
continue to read and send existing `e2:v1:` messages. Signatures bind the
message to the public signing key served by the Orbit server, but do not prove
the user's real-world identity or protect against a server that substitutes
that public key.

## Requirements

- **Node.js 24 or newer** (`node:sqlite` is used directly).
- A modern browser with WebCrypto (HTTPS or `localhost`).

## Quick start

```bash
npm install
cp .env.example .env      # set SESSION_SECRET to a long random value
npm start
```

Open `http://localhost:3000`. By default registration is open. The SQLite
database and upload folders are created automatically.

Web Push is optional. Generate VAPID keys with `npm run generate:vapid`, add
the printed subject and key values to the server environment, then restart.
The app works without push; local Focus, Drift, and Pulse reminders remain
available while Orbit is open.

Create an administrator (optional; required only for the admin API):

```bash
node scripts/make-admin.js      # interactive TTY only; password is hidden
```

The bootstrap refuses piped/noninteractive input, validates the username and
password, asks for confirmation and requires you to type `YES`. It never logs
credentials. The same account can be promoted later by running it again.

## Scripts

| Command | Description |
| --- | --- |
| `npm start` | Run the server. |
| `npm run dev` | Restart on file changes. |
| `npm run check` | Syntax-check every JavaScript source. |
| `npm test` | Crypto, calls, message, trust, attention, theme, backup and security suites. |
| `npm run smoke` | Self-contained socket + REST smoke test (boots its own disposable server). |
| `npm run test:all` | `check` + `test` + `smoke`. |
| `npm run lint` / `npm run format:check` | ESLint and Prettier checks. |

All integration suites create their own temporary data and upload directories
and remove them on exit. They never touch runtime data or require credentials.

## Appearance and responsive layout

Orbit uses a three-panel glass workspace on desktop and a separate conversation
list and full-screen chat layout on phones. The mobile chat has a back control,
a bottom navigation bar for existing app sections, and safe-area spacing for
device edges and the on-screen keyboard. Conversation search and the unread
filter operate on the conversations already loaded by the client.

In **Settings → Personalization**, choose Midnight Liquid, Arctic Glass,
Aurora, Lavender Dream, Rose Quartz, Obsidian, Solar, Sage Garden, Ember Glow,
Tidepool, or Dawn. Each preset changes the background lighting, glass tint and
transparency, borders, reflections, message surfaces and accent color. You can
adjust the accent, surface opacity, blur,
ambient glow and motion. Motion follows the operating system by default, and
the app always honors the system's reduced-motion preference.

Appearance choices are saved locally per account in this browser. Wallpapers
remain in the existing local IndexedDB store and are not uploaded. **Reset
appearance** restores the default theme and material controls while keeping the
current wallpaper; use **Remove image** to clear it.

Personalization also has collapsed **Per-chat colour and background**,
**Reading and input**, and **Attention cues** groups. Per-chat accents and soft
patterns, message text scaling, open spacing, direction and Hindi suggestions
are saved in this browser. A Hindi suggestion requires an explicit preview
selection before use. Soft sound and ring-specific vibration are off by default
and only run while Orbit is visible. These local choices do not sync to linked
devices. See [Phase 6 QA](docs/PHASE-6-QA.md) for the limitations.

## Docker deployment and backup

Docker Compose binds to `127.0.0.1:3000` by default and stores the database and
uploads in separate named volumes. Copy `.env.example` to `.env`, set a fresh
32-character `SESSION_SECRET` and the HTTPS `APP_ORIGIN`, then run:

```sh
docker compose config
docker compose up -d --build
docker compose ps
```

Put a TLS reverse proxy in front of Orbit. Change `ORBIT_BIND_ADDRESS` only
when the proxy needs to reach Orbit across an interface. Docker, LiveKit and
TURN are separate services; Compose does not start them.

For a local directory deployment, stop Orbit, create the archive outside the
data directories, verify it, then restore into new directories:

```sh
node scripts/backup.js create --server-stopped --output /safe/offline/orbit.tar.gz
node scripts/backup.js verify /safe/offline/orbit.tar.gz
node scripts/backup.js restore /safe/offline/orbit.tar.gz \
  --data-target /safe/restore/orbit-data \
  --upload-target /safe/restore/orbit-uploads
```

The stop flag is an operator assertion; the CLI cannot detect a running server.
Archives are unencrypted and exclude `.env`; they may include legacy plaintext
accepted by users. Protect them with encrypted storage and keep deployment
secrets separately. A restore refuses existing targets. See the
[Phase 7 QA checklist](docs/PHASE-7-QA.md) before using this on a production
volume.

## Configuration

Copy `.env.example`. Key variables:

| Variable | Meaning |
| --- | --- |
| `PORT` | Listen port (default 3000). |
| `SESSION_SECRET` | Required in production, ≥ 32 random characters. |
| `NODE_ENV` | Set to `production` when deploying. |
| `DATA_DIR` | SQLite database folder (default `data`). |
| `UPLOAD_DIR` | Attachment storage folder (default `private-uploads`). |
| `APP_ORIGIN` | Public origin; enables strict Origin/Referer checks for HTTP and WebSockets. |
| `TRUST_PROXY` | Trusted reverse-proxy hops. Unset/0 = trust none (default); set explicitly only behind a real proxy. |
| `REGISTRATION_MODE` | `open`, `invite` or `closed` (default `open`). |
| `REGISTRATION_INVITE_CODE` | Required, 16–128 chars, when mode is `invite`. |
| `REGISTRATION_MAX_ACCOUNTS` | 0 = unlimited; otherwise cap total accounts. |
| `REGISTRATION_PER_IP_PER_HOUR` | Per-IP registration limit (default 5). |
| `AUTH_RATE_LIMIT` | Per-IP login limit per 15 min (default 30). |
| `AUDIT_HASH_KEY` | Optional key used to one-way hash IPs in the abuse audit log. |
| `LOG_LEVEL` | `debug`, `info`, `warn` or `error`. |
| `LOG_HTTP_REQUESTS` | Set `false` to disable per-request access logs. |
| `CALL_STUN_URLS` | Comma-separated STUN URLs used for peer discovery (default: Google's public STUN service). |
| `CALL_TURN_URLS` | Optional comma-separated TURN/TURNS URLs; configure a Coturn REST shared-secret service. |
| `CALL_TURN_SHARED_SECRET` | Coturn shared secret (32+ characters); Orbit returns user-scoped, 10-minute credentials. |
| `LIVEKIT_URL` | Public `wss://` URL of a self-hosted LiveKit server; required for group calls with 5–25 members. |
| `LIVEKIT_API_KEY` | LiveKit server API key; keep server-side. Required with the secret and URL. |
| `LIVEKIT_API_SECRET` | LiveKit server API secret; never expose it to the browser. Required with key and URL. |
| `ATTACHMENT_MAX_CHUNK_MB` | Max encrypted chunk per PUT (default 64; client sends ~16 MB). |
| `ATTACHMENT_STALE_HOURS` | Sweep incomplete transfers older than this (default 72). |
| `ATTACHMENT_TOTAL_CAP_GB` | Disk budget for encrypted attachments (default 50). |
| `ATTACHMENT_MIN_FREE_GB` | Free space required to accept uploads (default 5). |
| `ATTACHMENT_CHUNKS_PER_WINDOW` | Per-user chunk-upload rate limit (default 3000). |
| `ATTACHMENT_GLOBAL_CONCURRENCY` | Max simultaneous chunk uploads per process (default 8). |
| `ATTACHMENT_PER_USER_CONCURRENCY` | Max simultaneous chunk uploads per user (default 3). |
| `ATTACHMENT_MAX_PENDING_PER_USER` | Max unfinished transfers per user (default 25). |

`GET /api/config` exposes only the registration mode flags to the browser.

## End-to-end encryption

Implemented and covered by `scripts/crypto-core-test.js` and
`scripts/attachment-test.js` (the code is shipped to the browser and reused by
the Node tests, so the tests exercise the real primitives).

### Key hierarchy

- Each account has an **ECDH P-256 identity keypair**. The private key is
  wrapped with AES-GCM under a key derived from the account password using
  **PBKDF2-SHA256, 250,000 iterations**, with a random per-account salt. Only
  the wrapped blob, public key, salt and iteration count reach the server.
- Each conversation has a random **256-bit conversation key**, wrapped per
  member using static-static ECDH + HKDF into a `cw:v1:` blob. A member unwraps
  it with their own private key. Existing wraps are never overwritten by
  another member, and the client will not create a second key for a conversation
  when a key holder could backfill it.
- Text messages are AES-GCM sealed under the conversation key with the `e2:v1:`
  envelope.
- Attachments use a random per-file key. A `om:v1:` manifest (name, MIME, size,
  per-chunk SHA-256 hashes) is sealed under the conversation key; each chunk is
  sealed with `HKDF(fileKey, "orbit-attach-v1:<attachmentId>", "chunk:<index>")`
  and AES-GCM. The client generates the UUID before uploading so chunk keys are
  bound to the file and its index.

### What the server can and cannot see

The server stores ciphertext and minimal routing metadata: who is a member of
which conversation, message timestamps and sizes, and encrypted blobs. It does
**not** receive plaintext message bodies, plaintext private keys, passwords,
plaintext filenames/MIME types for encrypted attachments, or attachment bytes
in the clear.

It *can* see conversation membership, timing, message/attachment sizes and IP
addresses. A modified or stale client can send a plaintext message only in a
conversation that has no key yet, and only after the user explicitly accepts an
unencrypted-send warning. Once a conversation has a key, the server rejects any
body that is not `e2:v1:`.

### Unlock flow

Signing in passes the password already held in memory for that request to the
client-side key unwrapping step, so normal login unlocks E2EE without a second
password prompt. After a page refresh, or if the user chose "Not now", an
unlock dialog reappears. The password is never sent to that step, stored in
`localStorage`/`sessionStorage`, or logged. Decrypted keys live in memory only
and are cleared on logout, session invalidation and account switch; JavaScript
cannot guarantee physical memory zeroization or protection against XSS.

### Transfers

- ~16 MB chunks, encrypted then uploaded with limited concurrency; the server
  computes a ciphertext SHA-256 per chunk and rejects conflicting duplicates.
- Uploads stream to a private temp file with backpressure and a hard byte cap;
  a conflicting duplicate never overwrites accepted bytes.
- Uploads/downloads are resumable via a server transfer-state endpoint plus a
  browser IndexedDB registry; downloads support byte ranges and per-chunk
  integrity verification.
- Incomplete transfers are swept with their chunk files; completed attachments
  are never swept.

## Calls

Open a one-to-one conversation or group and use the phone or camera button.
Microphone and camera access is requested when the caller runs the device
check. Incoming calls can be answered or declined. The call window provides
mute, camera and device controls, duration, quality feedback, reconnecting,
screen share where supported, an HD capture preference, low-data mode, group
spotlight, presenter layout, and a mini call bar. Browser/OS backgrounding can
suspend media; reconnect is attempted for up to 30 seconds when signaling or
media drops. Call media is not recorded or stored by Orbit. A small call log is
kept locally and encrypted on that device.

One-to-one and small-group media frames are encrypted in the browser with
AES-GCM encoded-frame transforms. Calls derive a separate random call secret
and bind the media key to the conversation key epoch. Start and signaling
messages are signed by the account's signing key. Group-call keys are wrapped
separately for current members; a join or leave advances the call media epoch.
For 2–4 members Orbit uses peer-to-peer mesh. For 5–25, Orbit uses the
self-hosted LiveKit SFU with its browser E2EE worker. The SFU receives only
encrypted media frames and a room-scoped short-lived token; its token does not
contain a media key. The server still sees call routing, conversation/member
IDs, timestamps, transport, participant count, and network metadata. This
implementation passed a four-client test against local LiveKit v1.13.11:
audio and video frame hashes matched from the publisher's post-encryption
transform to each subscriber's pre-decryption transform. Correct-key clients
decoded media; wrong-key and keyless clients did not. The test does not inspect
LiveKit's internal buffers or server memory, and does not replace deployment
validation. See the [SFU ADR](docs/ADR-005-group-calls-sfu.md) and [Phase 5 QA](docs/PHASE-5-QA.md).

When a group call is active, non-admin members knock before they can receive a
media token. Active owners/admins can admit or decline them in the small waiting
room panel. A knock expires after two minutes; a group invitation with no
participant expires after 30 seconds.

The server verifies signaling signatures against public keys it serves. A
malicious or compromised Orbit server could substitute those keys, so check
the in-call safety information through a trusted channel when identity
verification matters. Media E2EE reduces what a media relay can read; it does
not hide call metadata or replace an independent security audit.

Calls require HTTPS (or localhost) and a compatible browser. The default STUN
service is Google's public endpoint, which receives network discovery traffic;
operators can set `CALL_STUN_URLS` to a trusted service. Configure a TURN relay
for users behind restrictive NATs; `CALL_TURN_URLS` requires a Coturn REST
shared secret and Orbit gives the browser short-lived user-scoped credentials.
For direct and mesh calls, `turns:` on TCP 443 is recommended where UDP is
blocked. `CALL_TURN_*` configures Orbit's direct WebRTC peers; LiveKit's SFU
network and TURN settings must be configured in the LiveKit deployment itself.
Groups over four will fail to start unless all three LiveKit variables are set.
The existing Node application still uses in-memory signaling and presence and
supports one application process. Read [Phase 5 QA](docs/PHASE-5-QA.md) before
relying on calls across mobile backgrounding, network changes, or production
NATs.

## Recovery and key loss

The account password protects the local device copy of the identity keys. Orbit
can restore those keys only if the user previously configured a Recovery Key:
a 24-word BIP-39 phrase that encrypts a backup in the browser. Setup asks the
user to write it down and confirm three selected words; Orbit never displays it
again. The server stores only the encrypted backup and a public verification
key. A valid recovery proof lets the browser replace the account password wrap
and start a new session. Orbit cannot recover a lost phrase.

Users may also split the phrase entropy into three shares, with any two needed
to restore it. The browser creates the shares, and the user sends one to each
of three distinct contacts through verified encrypted DMs. The server sees only
ordinary encrypted messages. A single share cannot restore the account. If the
phrase is lost and fewer than two shares are available, encrypted history is
permanently inaccessible. A recovery phrase or two shares can reset the account
password, so they must be stored and shared carefully.

## Devices and passkeys

Device linking uses a short-lived, one-time QR code. The existing device
encrypts the key bundle directly to the new device's ephemeral public key; the
server relays only ciphertext. The user compares a pairing number and approves
the request on the trusted device. Remote sign-out removes the session and its
live socket, but cannot erase keys already copied to a device. Passkeys can
authenticate sign-in, but do not replace the account password or a linked
device for unlocking E2EE keys.

Safety-number comparisons are local to each browser and tied to the exact
published key fingerprints. A changed key loses its verified state. This does
not prove real-world identity or prevent a malicious server from substituting
keys. The privacy report shows server-visible membership, timestamps, message
counts, ciphertext sizes and existing keyed IP hashes; it does not expose
message text, ciphertext, attachment manifests, credentials or private keys.

## Security model

- Session cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` in production.
  Sessions live in SQLite and are revalidated on protected requests and socket
  handshake; disabled accounts are cut off immediately.
- Every state-changing HTTP request requires a session-bound CSRF token from
  `GET /api/csrf`, unless the Origin/Referer guard rejects it first. Tokens
  rotate when a session is regenerated. Socket.IO validates the handshake
  Origin.
- Passwords are hashed with bcrypt (cost 12). Missing-account logins perform a
  real dummy bcrypt comparison. Login, registration, request and chunk-upload
  limits are applied.
- Membership and ownership are checked on every conversation, message, key,
  attachment and download route.
- Helmet supplies strict security headers. CSP uses only same-origin scripts
  (the Socket.IO client is bundled locally, not loaded from a CDN), frames are
  denied, and mixed content is upgraded in production.
- Structured JSON logs include request IDs and redact sensitive field names;
  passwords, tokens, private keys and message/attachment plaintext are never
  logged. Logs are written to stdout/stderr — rotate them with your platform's
  log rotation or ship them to an external collector.
- Non-secret account lifecycle events (login, logout, registration denials)
  are recorded in `account_audit` with a one-way hashed IP. No credentials or
  raw addresses are stored.

## Deployment guide

### Clean installation

```bash
git clone <your-private-remote> orbit-chat
cd orbit-chat
npm ci
cp .env.example .env
# edit .env: NODE_ENV=production, APP_ORIGIN, SESSION_SECRET, AUDIT_HASH_KEY,
#            REGISTRATION_MODE, attachment limits
```

Generate secrets:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"  # AUDIT_HASH_KEY
```

### Database initialization

The schema and migrations run automatically on first start. No manual SQL is
required. `data/` contains `orbit.sqlite` plus WAL/SHM sidecar files.

### Administrator and start

```bash
node scripts/make-admin.js        # interactive TTY
NODE_ENV=production npm start
```

Terminate TLS at a trusted reverse proxy, forward to `PORT`, set `APP_ORIGIN`
to your public origin and set `TRUST_PROXY` to the correct hop count. Never
expose the raw Node port to the internet.

### Tests

```bash
npm run test:all
```

### Backup and recovery

Stop the server cleanly (`Ctrl-C` / `SIGTERM`) so SQLite flushes its WAL, then
back up both `DATA_DIR` and `UPLOAD_DIR` together:

```bash
tar -C . -czf orbit-backup-$(date +%Y%m%d).tar.gz data private-uploads .env
```

Keep backups outside the repository and access-controlled. Never commit them.
Restoring requires the matching `.env` (`SESSION_SECRET` changes invalidate
sessions; E2EE data itself is independent of it, but passwords are still
required to unlock keys).

### Safe upgrades

Pull the new revision, run `npm ci`, stop the server, back up `data/` and
`private-uploads/`, then start the new revision and run `npm run test:all`.
Schema migrations are additive `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE`
statements; downgrades are not supported.

### Scaling

This build is **single-process only**. Rate-limit maps, presence state and the
attachment concurrency counters are per-process. Running multiple instances
behind a load balancer would break those guarantees and require sticky
sessions plus shared rate limiting/presence (for example Redis) and shared
storage. Do not represent the current deployment as horizontally scalable.

## Data storage and privacy

- `DATA_DIR/orbit.sqlite` — users, messages (ciphertext), key wraps, sessions,
  attachment metadata and the non-secret audit table.
- `UPLOAD_DIR/attachments/` — encrypted chunk files with random names.
- `UPLOAD_DIR/` root may still contain **legacy plaintext files** from before
  the encrypted pipeline. The old plaintext upload endpoint returns `410`, but
  an authorized legacy download route still serves those existing files so no
  user data is silently deleted. They are **not** E2EE and should be migrated
  or discarded by the owner.

Original filenames for encrypted attachments never reach the API or database;
they exist only inside the encrypted manifest.

## Licensing

No license file has been adopted. The repository remains **unlicensed/private**,
not open source. The decision log recommends AGPL-3.0-only if the rights
holders choose to publish Orbit, but that recommendation is not a license grant.
