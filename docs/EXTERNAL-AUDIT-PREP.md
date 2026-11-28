# External security audit preparation

**Status (2026-11-28):** Preparation notes only. No independent review has
been commissioned or completed. Do not describe Orbit as audited.

## Review scope

Request an independent review of the browser and server trust boundaries for:

- Account signup/login, sessions, CSRF/Origin validation, WebAuthn, rate limits,
  registration controls and account deletion.
- `e2:v1:` and `e2:v2:` message compatibility, signature verification,
  idempotency, receipts, edit/delete operations, undo window and encrypted
  local drafts/outbox.
- `cw:v1:` identity and conversation key wrapping, group key epochs, member
  removal, Recovery Key and 2-of-3 Social Recovery, QR device linking and
  device revocation.
- Attachment manifests and chunk encryption, upload authorization, resumable
  transfers and local decrypt/preview paths.
- Notification payload encryption, service-worker storage and display,
  per-ring rules, Knock/Focus handling, and push provider boundaries.
- WebRTC/LiveKit signaling authorization, group admission, call epoch rotation,
  Insertable Streams worker patch, frame replay window, JWT contents and
  relay-only policies.
- Privacy dashboard accuracy, structured log redaction, storage permissions,
  backup/restore behavior, container boundaries and third-party dependency
  inventory.

## Architecture and threat-model notes

Orbit is a single-process Node.js 24+ application with Express, Socket.IO,
SQLite WAL, and a vanilla JavaScript browser client. The server necessarily
sees account and conversation membership, message timing and sizes, encrypted
message bodies, attachment routing and sizes, IP addresses or keyed hashes,
push routing identifiers, and live call participant/transport metadata.
Legacy plaintext messages may exist where users explicitly accepted the
unencrypted fallback. SQLite may contain plaintext metadata and encrypted
blobs. Uploaded attachment chunks are encrypted before upload.

The implementation does not defend against a malicious server that serves a
modified client, a compromised endpoint, an unlocked device, a user who copies
decrypted text, a compromised push account, traffic analysis, or physical
access to an unencrypted backup. The public-key directory is not backed by a
transparency log. Group epochs are not MLS or a Double Ratchet. Call replay
state and some presence/call routing live in process memory. The LiveKit
probe brackets the SFU path at client transforms and does not inspect SFU
memory.

## Evidence package to provide

- Source revision and dependency lockfile; generated LiveKit bundle and the
  pinned upstream patch anchors.
- [Architecture decisions](DECISIONS.md), the six phase ADRs, and the
  [design system](DESIGN_SYSTEM.md).
- [Current production-readiness report](PRODUCTION_READINESS.md), the
  [Phase 5 call QA](PHASE-5-QA.md), and [Phase 7 hardening QA](PHASE-7-QA.md).
- Results from `npm run check`, `npm run lint`, `npm run format:check`,
  `npm test`, `npm run smoke`, and the local TURN and LiveKit probes where
  their external runtimes are available.
- A disposable local backup/restore verification run. Do not give an auditor
  user backup archives, `.env`, passwords, recovery phrases, test keys, push
  credentials, or LiveKit secrets.

## Before commissioning

1. Pin a source revision and the exact release image digest.
2. Rotate any credential that was ever included in a shared archive. Supply
   fresh, time-limited test credentials through a separate channel.
3. Create a disposable test deployment and accounts with no real user data.
4. Agree on review scope, time, reporting channel, retest window, and handling
   of any vulnerability report before access is granted.
5. Ask the reviewer to inspect both protocol assumptions and implementation;
   unit-test success is not a substitute for cryptographic protocol review.
6. Record findings, severity, owner, fix, and retest evidence. Publish only an
   approved report with the review date, scope, exclusions, and version.

## Open evidence gaps

- Independent cryptographic and application security review.
- Browser/device coverage on current Safari, Firefox, Android and iOS,
  including screen-reader and physical call lifecycle behavior.
- Deployed TURN/TLS on port 443, configured push delivery, and deployed SFU
  verification; no process-memory inspection has been completed.
- An administrator-controlled encrypted off-site backup policy and recovery
  drill. The CLI verifies integrity but produces an unencrypted archive.
- Operational monitoring, incident response, retention policy, and a
  multi-process scaling plan. This project remains single-process.
