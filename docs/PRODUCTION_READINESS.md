# Orbit Chat — Production-Readiness Engineering Report

Audit snapshot: 2026-11-23
Status reconciled against current code: 2026-11-28
Repository root: `/Users/harshit./Documents/orbit-chat`
Statuses used: **PASS**, **PARTIAL**, **FAIL**, **NOT IMPLEMENTED**, **NOT APPLICABLE**.

> **Current status (2026-11-28):** Sections A–H below preserve the historical
> 2026-11-23 audit snapshot. Later phases added signed `e2:v2:` messages,
> recovery and device linking, private Rings and Web Push, local search and
> collaboration, and call flows. Phase 5 now has app-encrypted 1:1 calls,
> mesh group calls for 2–4 members, and a LiveKit SFU path for 5–25. Group
> invitations/signaling are authenticated, and call keys rotate on participant
> changes. The server sees call routing and metadata, and its public-key
> directory remains a trust boundary. A four-Chromium local LiveKit probe now
> uses Orbit's authenticated token/admission routes and the bundled client and
> worker. Matching clients decoded synthetic audio/video. In the latest run,
> wrong-key and keyless subscribers each received video and audio RTP bytes but
> decoded no frames or samples; current clients decoded after leave-triggered
> epoch rotation. A removed participant's unexpired token could rejoin, but the
> old key could not decode new media. This is black-box E2EE evidence; the
> probe did not inspect LiveKit's internal media buffers or server memory. The
> smoke test also verifies the LiveKit JWT contains no conversation key, call
> secret, or wrapped media key.
> A signed-in two-browser Chrome probe now completes local 1:1 encrypted voice
> and video calls through the UI using fake devices; both video transforms
> emitted the app envelope and the latest successful run rendered 960×540 and
> 480×270 remote camera frames. It requested 1280×720 camera capture and
> replaced the camera with a fake 1280×720 display track while media continued.
> Synthetic display audio also passed encrypted sender/receiver transform
> checks; real screen selection and system audio remain unverified.
> The presenter layout, group spotlight, and group presenter layout passed.
> The same probe completes an admitted two-member group mesh video call; the
> latest run rendered 320×180 remote frames on both clients. Hangup stops every
> captured track and closes every peer connection. It also verifies that the
> production mesh recovery handler clears both timers when a disconnected peer
> is removed. The disposable-server smoke test restarts with the same SQLite
> directory and confirms the Hearth room clears while the signed-in session
> remains valid; it also verifies member-removal key rotation ends an active
> Hearth room.
> The after-call browser check confirms in-memory suggestions are not sent or
> stored in plaintext, the card fits a 360×780 viewport, and dismissal clears
> unsaved text and metadata. An explicit Open Loop save stored only an `e2:v2:`
> envelope; a group call note and Constellation pin stored two encrypted
> envelopes. Offline Open Loop save remained encrypted through a page reload
> while locked, then delivered once after unlock with no active chat and the
> same client ID. Keyboard focus order, forced colors, reduced motion, and
> lock-time clearing of unsaved follow-up text pass in the browser probe. The
> tested VP8 path authenticates its short visible frame
> prefix as AES-GCM additional data. Direct SFU process instrumentation,
> physical device/lifecycle, impaired-network,
> screen-reader, and push checks remain open in
> [Phase 5 QA](PHASE-5-QA.md). The historical "no call
> subsystem" findings below were true on 2026-11-23 and are superseded by this
> update.
> Appearance now has eleven global palettes, including Sage Garden, Ember
> Glow, Tidepool, and Dawn; the selected palette reaches shared app tokens and
> browser chrome. Appearance still stays local to the current browser.
> Phase 1 adds signed `e2:v2:` message envelopes, idempotent message IDs,
> replies, reactions, edit history, tombstones, a server-enforced undo window,
> encrypted browser-local drafts, and opt-in encrypted receipts. Existing
> `e2:v1:` messages remain readable and old clients can still write v1, but
> old clients do not understand newly sent v2 messages.
>
> Phase 2 adds a browser-local app lock, pairwise safety numbers, a metadata
> dashboard, 24-word Recovery Key and optional 2-of-3 contact recovery,
> end-to-end encrypted QR device linking, session revocation, and passkey
> authentication. Recovery restores encrypted history in a clean-browser
> drill. Passkeys authenticate the account session; they do not unlock its
> encrypted identity. A lock cannot erase key copies from a device that was
> previously linked.
>
>
> Phase 3 adds private Orbit Rings synced in an encrypted settings blob, local
> Attention policies for presence, typing, receipts, calls and notifications,
> Focus, generic Web Push, Distant digests, local Drift and Pulse reminders,
> encrypted Knock reasons, per-ring local text expiry, and small-image preview
> rules. Provider-facing notification requests use RFC 8291 encrypted bodies;
> a dedicated leakage test checks that message text, contact names, ring labels
> and Knock reasons are absent. Reminders and expiry are browser-local and do
> not run while the browser is closed. Push delivery is optional and best-effort.
>
> Phase 4 adds encrypted collaboration events and client-local message search.
> Phase 5 adds app-encrypted mesh/SFU media, epoch rotation and the local
> receiver replay window; physical device, deployed SFU and process-memory
> checks remain open.
>
> Phase 6 adds local per-chat color/pattern, text size and direction, previewed
> Hindi input, optional visible-window sound/haptics, and reduced-motion-aware
> arrival. The guide and local comfort settings have automated core checks;
> device, screen-reader, Android startup and 10,000-message frame-rate checks
> remain manual gates. The message list is paginated, not virtualized.
>
> Phase 7 adds Docker/Compose files, a non-root container with read-only root,
> a local health check, and an offline SQLite/upload backup verification CLI.
> The CLI test covers stopped-server acknowledgement, checksums, a clean
> restore, overwrite refusal, tamper rejection and unsafe-link rejection.
> Docker is unavailable in this workspace, and the archive is unencrypted and
> excludes `.env`. Audit preparation is documented; no independent audit has
> been commissioned or completed.
>
> Current verification on 2026-11-28: `npm run check`, `npm run lint`,
> `npm run format:check`, `npm test`, `npm run smoke`, and `git diff --check`
> pass. The unit suite reports 43/43 attachment checks and 136/136 security
> checks, along with message, call, recovery, trust, attention, transliteration,
> source-size/pagination, backup/restore, and notification-leakage checks. Smoke
> verifies the Phase 6 controls are served before the app, comfort
> preferences and transliteration remain browser-local, and message-log
> announcement mode changes around initial/history loads; the full call and
> collaboration scenarios also pass.
>
> The performance check enforces source-size limits and 100-message cursor
> pagination only. Android startup under two seconds and 10,000-message 60 fps
> are unmeasured; message-list virtualization is not implemented. The backup
> CLI creates, verifies and restores a disposable SQLite/upload fixture,
> rejects checksum changes and symbolic links, and refuses existing targets.
> Docker Compose YAML parses, but Docker Engine is unavailable, so the image,
> health check and named-volume workflow have not been run here.
>
> Earlier Phase 5 browser probes cover 360px and 1440px layouts and call states.
> Interactive browser access was unavailable for this Phase 6 review, so its new
> personalization controls have not received visual browser or human
> screen-reader validation. Deployed SFU/TURN, configured push, physical device,
> external audit, and screen-reader checks remain open. See [Phase 5 QA](PHASE-5-QA.md),
> [Phase 6 QA](PHASE-6-QA.md), and [Phase 7 QA](PHASE-7-QA.md).

---

## A. Executive summary

### Initial audit findings (Phase 0; historical snapshot 2026-11-23)

The repository was a working single-process Express + Socket.IO application with
a static browser frontend, SQLite storage via built-in `node:sqlite`, real
client-side E2EE, and an encrypted chunked attachment pipeline. Baseline
evidence:

| Check | Baseline result |
| --- | --- |
| `node --version` | `v24.15.0` |
| `npm --version` | `11.19.0` |
| `git --version` | `2.39.5 (Apple Git-154)` |
| `npm run check` | PASS |
| `npm test` | PASS — `ALL CRYPTO CORE CHECKS PASSED`; `43/43 checks passed.` |
| `node scripts/crypto-core-test.js` | PASS |
| `node scripts/smoke-test.js` | **FAIL** — `Smoke test crashed: Error: login testalice failed: 401` |

The smoke failure was a fixture problem, not an application defect: the script
assumed `testalice`/`testbob`/`testcarol` and conversation `1` already existed,
while the README implied self-registration. It has been rewritten to provision
its own disposable server, users and conversation.

Additional defects found by inspection: duplicate `boot()` in `public/app.js`;
a second, broken file-input listener calling undefined `sendAttachment`; README
and `public/index.html` statements falsely denying E2EE; no CSRF tokens or
Origin checks; login short-circuiting bcrypt for missing users; unrestricted
registration; key-wrap overwrite by any member; plaintext chunk overwrite before
conflict detection; plaintext message downgrade path; split-key initialization
race; `/api/me` not revalidating account status; CDN entry in CSP; uncontrolled
`console` logging; insecure piped admin bootstrap; no CI/lint/format; no Git
history.

### Work completed

- Established Git history with a reviewed baseline commit and strict ignore rules.
- Fixed all of the above defects except the call requirement (see below).
- Added `auth.js`, `security.js`, `logger.js`, `admin-policy.js`, a 60-check
  security suite, a self-contained smoke test, ESLint, Prettier and GitHub
  Actions CI.
- Rewrote `README.md` and `.env.example` to match the implementation.

### Remaining blockers

1. **The mandatory "remove the password prompt before calls" requirement cannot
   be satisfied:** there is no call subsystem in this repository. No call
   initiation/acceptance, signaling, media encryption or call UI exists. There
   is consequently no additional password prompt to remove and no call E2EE to
   verify. This is reported as **NOT IMPLEMENTED / NOT APPLICABLE**, never
   faked.
2. **No key recovery mechanism** exists; password loss means irreversible loss
   of encrypted data (intentional, documented E2EE trade-off).
3. **No independent security audit** has been performed; passing tests are not
   a substitute for one.
4. Single-process scaling limits and legacy plaintext files remain (Section H).

### Final verdict

> **NOT PRODUCTION-READY.**
>
> The production-readiness gate requires a *verified password-free call flow
> without weakening cryptography* (gate item 5). The application has no call
> flow at all, so that gate item cannot be met. Gate items 1–4, 6–8 and 10 are
> addressed with evidence below; item 9 is addressed except for the call
> discrepancy, which is explicitly documented. Declaring production-ready would
> require either implementing and verifying a real E2EE call subsystem or
> formally removing the call requirement from scope.

---

## B. Implementation report

### B.1 Git initialization and data hygiene — PASS

- Ran `git init`, set local identity, staged only reviewed source/config/docs.
- Never used indiscriminate `git add .`; reviewed `git status` and
  `git diff --cached --stat` before each commit.
- `.gitignore` excludes `node_modules/`, `data/`, `private-uploads/`, `backups/`,
  `.env`, `.env.*` (except `.env.example`), databases + WAL/SHM/JOURNAL, keys,
  certs, logs, coverage, caches and editor noise.
- Real runtime data was preserved in place and additionally copied to a secure
  backup outside the repository at
  `/Users/harshit./orbit-chat-backups/20261123-190932` (`.env`, `orbit.sqlite`,
  `private-uploads`; permissions restricted). No data was deleted.
- Verified: `git check-ignore -v .env data/orbit.sqlite private-uploads/attachments node_modules`
  reports ignore rules from `.gitignore`; `git ls-files` contains no sensitive
  paths.

### B.2 Duplicate `boot()` and duplicate file listener — PASS

- **Root cause:** an earlier patch had appended a second `boot()` and a second
  `#file-input` change listener; the later declaration won (`hoisting`) and the
  earlier initialization intent was lost. The extra listener called undefined
  `sendAttachment`.
- **Correction:** `public/app.js` now has exactly one `boot()`, which loads public
  config, refreshes the CSRF token, validates `/api/me` and starts the app. The
  broken listener was removed; the authoritative attachment wiring remains.
- **Tests:** `npm run check`, `npm run smoke`, `npm test` — all PASS.

### B.3 README cryptography contradiction — PASS

- **Root cause:** stale "Known Limitations" text claimed messages and
  attachments were *not* E2EE, contradicting the implemented crypto core.
- **Correction:** `README.md` now documents ECDH P-256, PBKDF2-SHA256
  (250,000 iterations), AES-GCM, per-conversation keys, `cw:v1` wraps, `e2:v1`
  bodies, `om:v1` manifests, HKDF chunk keys, integrity checks, what the server
  can/cannot see, and explicit status categories. It explicitly states no
  independent audit, no calls, no recovery, and single-process scaling.
- `public/index.html` no longer claims voice notes are unencrypted.
- **Tests:** documentation reviewed against source; `scripts/security-test.js`
  asserts the CSP/frontend facts that back the claims.

### B.4 CSRF protection — PASS

- **Files:** `security.js`, `server.js`, `public/app.js`, `public/orbit-e2ee.js`,
  `public/attachment-transfer.js`, `scripts/*.js`.
- **Correction:** session-bound synchronizer token from `GET /api/csrf`, required
  in `X-CSRF-Token` on every POST/PATCH/PUT/DELETE; `timingSafeEqual` over SHA-256
  digests; token rotates on `req.session.regenerate()` (login/register); Origin
  and Referer guards for HTTP; Origin check on the Socket.IO handshake;
  `SameSite=Strict` + `HttpOnly` + production `Secure` cookies preserved.
- Legitimate requests receive the token in memory and auto-retry once on a CSRF
  error; test clients mirror the browser.
- **Tests:** missing/invalid/stale token → 403 `CSRF`; cross-origin Origin and
  Referer → 403 `ORIGIN`; same-origin with valid token → 200. All PASS in the
  60-check suite.

### B.5 Login timing enumeration — PASS

- **Files:** `auth.js`, `server.js`.
- **Correction:** `verifyCredentials()` always runs a real cost-12 bcrypt
  comparison, using a valid dummy hash when the account is missing or unusable,
  before returning a generic error. Generic messages preserved.
- **Tests:** unit test asserts the dummy hash is used; integration observation
  measured across runs at roughly 340–350ms for both cases with a ratio near
  `1.02`. This is a mitigation, not a
  proof of indistinguishability.

### B.6 Registration abuse protection — PASS

- **Files:** `server.js`, `public/app.js`, `public/index.html`, `.env.example`.
- **Correction:** `REGISTRATION_MODE=open|invite|closed`, optional shared invite
  code with constant-time comparison, `REGISTRATION_MAX_ACCOUNTS` cap, per-IP
  hourly limit, non-secret `account_audit` events with one-way hashed IPs, and
  a public `/api/config` so the UI reflects the policy. No email verification
  was added (no mail infrastructure exists).
- **Tests:** invite mode rejects missing/wrong codes and accepts the right one;
  closed mode rejects all; account cap blocks the second registration. All PASS.

### B.7 Password/key lifecycle — PARTIAL (recovery not implemented)

- **Files:** `public/orbit-e2ee.js`, `public/app.js`, `server.js`.
- **Correction:** login reuses the password already in memory to unlock E2EE —
  no second prompt during a valid, unlocked session. `lock()` zeroes cached raw
  conversation keys and drops private/public key references on logout, failed
  unlock, 401/session loss and account switch. `initialiseConversationEncryption`
  re-reads the authoritative wrap after writing to avoid split-key races; the
  server never overwrites an existing member wrap. A keyed conversation rejects
  plaintext bodies.
- **Key recovery:** explicitly **not implemented**. No server master key, escrow,
  plaintext private key, or recoverability claim. Documented as irreversible
  loss in README.
- **Tests:** lock lifecycle unit tests, wrong-password unwrap failure, DB
  inspection showing only wrapped material, wrap non-overwrite enforced by
  schema and transaction, plaintext rejection and `e2:v1` acceptance — all PASS.

### B.8 Calls password prompt — NOT IMPLEMENTED / NOT APPLICABLE

- **Investigation:** searched `server.js`, all `public/*.js`, `index.html`,
  package dependencies and routes. No `RTCPeerConnection`, WebRTC, call
  signaling events, call UI or call API endpoints exist. Voice notes use
  `getUserMedia` for **recording only** and are sent as encrypted attachments.
- **Result:** there is no call password prompt to remove. Nothing was fabricated
  or disabled. `scripts/security-test.js` asserts no `/api/calls` route exists
  and no call/WebRTC identifiers appear in the source, so this finding is
  mechanically verified. Added to the README and to the final verdict.

### B.9 Admin bootstrap — PASS

- **Files:** `scripts/make-admin.js`, `admin-policy.js`.
- **Correction:** interactive TTY required (piped input refused), hidden password
  with confirmation, bounded input length, username validation, explicit `YES`
  confirmation, safe Ctrl-C cancellation and no credential logging. Validation
  extracted to `admin-policy.js` for unit testing.
- **Tests:** noninteractive attempt exits 1 with the refusal message; validation
  unit tests PASS; an interactive pseudo-terminal run created a test admin in a
  disposable DB (`role=admin`) and did not echo the password.

### B.10 Attachment pipeline and resource controls — PASS

- **Files:** `server.js`, `security.js`, `public/attachment-transfer.js`.
- **Correction:** chunk bodies now stream to a `0600` temp file with
  backpressure and a hard size cap (no whole-body buffering); SHA-256 is
  computed during streaming; the DB row is committed before an atomic rename;
  conflicting duplicates return 409 without overwriting accepted bytes;
  identical duplicates are accepted and a missing file can be repaired.
  Added per-process global and per-user concurrency guards plus a pending
  transfer cap. Resumable uploads, byte ranges, stale sweep and integrity
  checks are preserved.
- **Tests:** 43/43 attachment checks PASS, including duplicate conflict,
  resume, cancel, stale sweep and AES-GCM corruption detection. A dedicated
  integration check held one chunk PUT open and confirmed a second upload gets
  `429 CONCURRENCY` with `ATTACHMENT_GLOBAL_CONCURRENCY=1`.

### B.11 CSP — PASS

- Removed `https://cdn.socket.io` from `script-src`; the app loads
  `/socket.io/socket.io.js` from the same origin. Added `base-uri 'self'`,
  `form-action 'self'`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`
  and `Cross-Origin-Resource-Policy: same-origin`.
- **Tests:** security suite parses the live CSP header and the served HTML. PASS.

### B.12 CI, lint, format — PASS locally / CI PARTIAL (not remotely run)

- `.github/workflows/ci.yml` runs on pushes/PRs with Node 24, `npm ci`,
  `npm run check`, `npm run lint`, `npm run format:check`, `npm test`,
  `npm run smoke`, plus a guard that fails if sensitive paths become tracked.
- ESLint flat config uses only correctness rules (0 errors, 0 warnings). Prettier
  config exists; `format:check` covers newly introduced files. Legacy sources
  were deliberately not mass-reformatted to keep this security diff reviewable.
- **Clean-room verification:** the workflow YAML was parsed, then every step was
  replayed against a fresh `git archive HEAD` checkout in an isolated directory
  with no `.env` and no runtime data: `npm ci` succeeded and `check`, `lint`,
  `format:check`, `npm test` and `npm run smoke` all exited 0. The sensitive-path
  guard was also run against the real repository and correctly found nothing.
  This reproduces the pipeline steps exactly, but GitHub-hosted execution itself
  was still not observable here, so CI remains **PARTIAL** in that narrow sense.

### B.13 Logging — PASS

- `logger.js` emits JSON lines with timestamps, levels, service, PID and request
  IDs returned in `X-Request-Id`; HTTP access lines can be disabled;
  `LOG_LEVEL` is configurable. Known-sensitive field names are redacted and
  values are length/depth bounded. Replaced all uncontrolled `console.log/error`
  in server and session store. Errors logged with request context, no message
  plaintext or credentials.
- **Tests:** exercised throughout every integration suite; structured lines
  observed in test output. Log rotation is delegated to the deployment platform.

### B.14 Routing and sessions — PASS

- `app.use("/api", ...)` returns JSON 404 for unknown API routes; `app.get("*")`
  serves the SPA only for non-API routes. Verified by the security suite.
- Sessions are stored in SQLite with absolute expiry, no rolling extension;
  disabled/deleted accounts are rejected on protected HTTP requests and on
  socket handshake; `/api/me` revalidates status and destroys stale sessions.
  Verified by logout, old-cookie and direct status-change tests.
- Single-process limitation documented in README.

### B.15 Independent review follow-up — PASS

A second, read-only review pass (server security; frontend E2EE and docs
honesty) was run after the original report. It found additional real defects,
all of which were fixed and covered by new regression checks. One reported
finding — "complete lacks sender authorization" — was verified as a **false
positive**: the sender check already existed.

| Finding | Severity | Resolution |
| --- | --- | --- |
| Deleting/rejecting an account left live Socket.IO room access | High | `disconnectUserSockets()` called on self-deletion and admin rejection; new regression test asserts immediate disconnect. |
| A chunk could exceed its transfer's declared `chunk_size`, defeating the storage quota | High/medium | Per-chunk cap is now `min(chunk_size, remaining) + overhead`; quota rechecked at commit; new regression test asserts 413. |
| Production defaulted to `TRUST_PROXY=1`, making IP-keyed limits spoofable | Medium | Default is now `false` in every environment; must be set explicitly; new regression test asserts spoofed `X-Forwarded-For` cannot evade the limit. |
| Cancel could delete storage after losing a race with completion | Medium/low | Delete/update are conditional on `status='pending'`; no storage deletion when no row changed. |
| Temp `.part` files survived post-stream errors; `INSERT` was not awaited | Low | `try/finally` cleanup on every path; awaited DB writes and rollback. |
| `DownloadTransfer` never created its `done` promise, so E2EE previews threw | High | Promise initialized and rejection absorbed for fire-and-forget callers. |
| Locking during an open unlock dialog left promises/UI hanging | Medium | `lockLocalSecrets()` settles waiters and closes the dialog. |
| First progress event preceded handle assignment, creating phantom rows | Low | `updateTransferRow()` ignores events with no handle. |
| Only the main API helper refreshed stale CSRF tokens | Low | E2EE and attachment helpers now refresh/retry once, including chunk PUTs. |
| Two suites leaked temp directories, contradicting the README | Low | Both suites now remove all temp directories in `finally`. |

The crypto test deliberately uses 1,000 PBKDF2 iterations for speed; it now
asserts that the production default in `orbit-crypto-core.js` is still 250,000,
so the test trade-off cannot silently become a production weakening.

---

## C. Cryptography report

### Existing architecture (verified, unchanged primitives)

- Identity: ECDH P-256 keypair per account. Private key wrapped with AES-GCM
  under PBKDF2-SHA256 (250,000 iterations, random salt); server stores only
  wrapped blob + public key + salt + iterations.
- Conversation key: random 256-bit key, wrapped per member with static-static
  ECDH + HKDF into `cw:v1:` blobs.
- Messages: AES-GCM `e2:v1:` envelopes under the conversation key.
- Attachments: random per-file key; `om:v1:` sealed manifest; per-chunk
  `HKDF(fileKey, "orbit-attach-v1:<id>", "chunk:<index>")` + AES-GCM, plus
  per-chunk SHA-256 in the manifest and server-side ciphertext hash checks.

### Changes made

No cryptographic primitive was replaced, mocked or weakened. Changes were
limited to key *lifecycle*: login-time unlock, locking on logout/401/account
switch, zeroing cached raw conversation keys, preventing wrap overwrite and
split-key races, and rejecting plaintext in keyed conversations.

### Password handling

Password is read from the login form, used in memory for bcrypt authentication
(server) and PBKDF2 unwrapping (client), then its input field is cleared. It is
never logged, persisted by the client, or used by any server-side decryption.

### Call encryption

None exists. No claim is made.

### Recovery policy

No recovery key, phrase, escrow or master key. Irreversible loss is documented
and tested only in the sense that a wrong password cannot unwrap the key; no
recoverability is claimed.

### Remaining cryptographic limitations

- Not independently audited; no formal proof of protocol properties.
- JavaScript cannot guarantee physical zeroization or resist XSS-based key
  exfiltration.
- Plaintext fallback remains for conversations with no keys, requiring explicit
  per-conversation user consent; server now refuses plaintext once keys exist.
- Metadata (membership, timing, sizes, IPs) is not hidden.

---

## D. Security report

| Area | Finding |
| --- | --- |
| Authentication | bcrypt cost 12; dummy comparison for missing users; generic errors; rate limits; TTY-only admin bootstrap. |
| Authorization | Membership/ownership checks on messages, keys, attachments, downloads and legacy files; non-member isolation tested. |
| CSRF | Session-bound tokens on all unsafe methods, rotation on regenerate, Origin + Referer defense in depth, Socket.IO origin check. |
| Enumeration | Timing mitigated (not proven identical); generic login errors; account audit stores no usernames or raw IPs. |
| Registration | open/invite/closed, cap, per-IP limit, audit, no unverifiable email claim. |
| Sessions | SQLite-backed, absolute expiry, revalidation on HTTP + socket, destroyed on logout/delete; `SameSite=Strict`, `HttpOnly`, production `Secure`. |
| Attachments | Streaming, bounded concurrency, authorization, ciphertext hashes, duplicate conflict safety, stale sweep, resumable transfers. |
| Logging | Structured, redacted, request IDs, configurable; no passwords/tokens/keys/plaintext logged. |
| CSP/headers | Same-origin scripts only, no CDN, frames denied, no-referrer, CORP, no-store on `/api`. |
| Error handling | Generic 5xx messages, structured server-side error logs, request IDs returned to clients. |

Manual review covered authentication, authorization, session management, key
management, attachment handling, database access, logging and error handling.
Call signaling was reviewed and found absent. Passing tests are **not** treated
as a complete security audit.

---

## E. Verification report

Final command: `npm run test:all` (exit code `0`). Extracted evidence:

```
ALL CRYPTO CORE CHECKS PASSED
43/43 checks passed.
60/60 security checks passed.
ALL SMOKE TESTS PASSED
```

Selected security-suite lines (actual output):

```
PASS  missing user still performs a real dummy bcrypt comparison
PASS  global concurrency guard rejects second in-flight request with 429
PASS  source contains no call/WebRTC subsystem (requirement is not fabricated)
PASS  lock() clears unlocked identity references on logout/account switch
PASS  CSP restricts scripts to same-origin and no longer allows the Socket.IO CDN
PASS  unsafe request without CSRF token is refused
PASS  CSRF token from before session rotation is rejected
PASS  cross-origin Origin header is refused
PASS  missing-user and wrong-password login both perform bcrypt work (coarse timing check) — ~343ms vs ~349ms, ratio 1.02
PASS  /api/me revalidates account status and invalidated disabled accounts — 401
PASS  database stores only wrapped private key + KDF parameters, never plaintext PKCS#8 material
PASS  plaintext message refused in a keyed conversation
PASS  e2:v1 ciphertext body accepted in a keyed conversation
PASS  no call-signaling endpoint exists (requirement not implemented, not faked) — 404
PASS  global attachment concurrency limit returns controlled 429 — 429
PASS  account deletion disconnects live sockets immediately
PASS  chunk larger than the declared size is rejected — 413
PASS  spoofed X-Forwarded-For cannot evade IP rate limits — 401/429
PASS  admin bootstrap refuses piped/noninteractive credentials
PASS  invite mode rejects an incorrect code — 403
PASS  closed mode rejects all registration — 403
PASS  account cap blocks registration after capacity is reached — 201/403
```

Additional checks: `npm run lint` exit `0`; `npm run format:check` exit `0`;
`npm run check` PASS (included in `test:all`). All integration suites use
temporary directories and now remove them in `finally`; no production data or
credentials were used. The entire CI step sequence was replayed on a clean
checkout with a fresh `npm ci` (all steps exit 0), but GitHub-hosted execution
itself was not observable here (**PARTIAL**).

---

## F. Git report

```
6163365 fix: revoke deactivated sockets, bound chunk sizes, secure proxy trust and E2EE UI lifecycle
edc8230 docs: add production-readiness engineering report
d457aa4 security: harden auth, CSRF, key lifecycle, attachments, logging and add CI/tests
0215d53 chore: import Orbit Chat baseline before production-readiness work
```

- Working tree clean after the hardening commit.
- Tracked files: source, tests, docs, configuration, lockfile, CI and lint
  configs only.
- Excluded and verified ignored: `node_modules/`, `data/`, `private-uploads/`,
  `.env`, databases/WAL/SHM, logs, backups, caches, keys and certificates.
- `git ls-files | grep -E '...sensitive patterns...'` → `none`.
- Baseline contained no previously committed secrets; no history rewrite or
  credential rotation was required. If a secret is ever committed, rotate it
  immediately and purge the history with `git filter-repo` (not performed here).
- Remaining untracked files: none relevant (runtime data is intentionally
  ignored and left in place).

---

## G. Deployment guide

Exact commands and configuration are in `README.md` ("Deployment guide").
Summary:

```bash
git clone <private-remote> orbit-chat && cd orbit-chat
npm ci
cp .env.example .env
# set NODE_ENV=production, APP_ORIGIN, SESSION_SECRET, AUDIT_HASH_KEY,
# REGISTRATION_MODE, attachment limits
node scripts/make-admin.js          # interactive TTY
NODE_ENV=production npm start
npm run test:all
```

Back up `data/`, `private-uploads/` and `.env` together after a clean shutdown;
restore with the matching environment. Upgrades: back up, `git pull`, `npm ci`,
restart, run `npm run test:all`. Schema migrations are additive; downgrades are
not supported. Terminate TLS at a reverse proxy and never expose the raw Node
port.

---

## H. Remaining risks

1. **Calls not implemented** — mandatory password-free call requirement is
   unmet; no call E2EE exists to verify. **Blocking.**
2. **No key recovery** — password loss permanently destroys encrypted data.
   **Blocking for recoverability-dependent deployments.**
3. **No independent audit or formal verification** of the E2EE design.
4. **JS memory model** — in-memory keys can be exposed by XSS; zeroization is
   best-effort only.
5. **Single-process only** — in-memory rate limits, presence and attachment
   concurrency counters are not shared; multi-instance deployment needs sticky
   sessions and shared state/storage.
6. **Legacy plaintext files** in the `private-uploads/` root remain readable
   through an authorized legacy download route; they are not E2EE and should be
   migrated or removed by the owner. No data was silently deleted.
7. **Plaintext fallback** remains possible in unkeyed conversations with
   explicit per-conversation consent; metadata is visible to the server.
8. **Audit retention** — `account_audit` grows without a retention/rotation
   policy; size it in operations.
9. **Attachment accounting** is per-process and approximate after restarts;
   enforce real disk quotas at the OS/container level.
10. **CI remote run unverified** — the exact workflow steps were replayed on a
    clean checkout with `npm ci` and all passed, but GitHub-hosted execution
    itself was not observed.
11. **No email verification** by design; registration abuse relies on the
    configured mode, invite code, cap and IP limits.

---

## Historical final statement (as of 2026-11-23)

All defects that could be safely addressed in the existing architecture have
been corrected and verified with real test runs. The application's E2EE
messages and attachments remain intact and are covered by 43 attachment checks,
the crypto-core suite and 60 security checks. The product **must not be
declared production-ready** while the mandatory call-flow requirement is
unmet and recovery/audit limitations persist.
