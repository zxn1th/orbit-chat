# ADR-005 — Mesh for small calls; LiveKit SFU for group calls

**Date:** 2026-11-26  
**Status:** Accepted; integration implemented, deployment gate pending

## Context

Orbit supports one-to-one calls and group calls up to 25 people. Small groups
can use peer-to-peer mesh, while larger groups need one uplink per publisher
and server-side selective forwarding. The server must route calls and enforce
current group membership without learning media keys. A call ends when the
creator or a group admin ends it; an empty invite expires after 30 seconds, an
empty call after the last participant leaves expires after 30 seconds, and an
active call expires after four hours. No media recording or server call-history
store is added.

## Options

| Option            | Fit                                                                                                                                                           | Trade-off                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Peer-to-peer mesh | No extra media server and works well for a small number of participants.                                                                                      | Every participant uploads a stream to each other participant, so uplink grows with group size. Orbit uses it for 2–4 members.                                                                                                                                                                                                                                               |
| LiveKit           | Self-hosted Go SFU, browser client SDK, room-scoped token grants, simulcast/adaptive stream, and an E2EE key-provider interface.                              | Adds a separate media service and its network configuration. Orbit must operate it and distribute keys securely. Its SFU forwards encoded media without decoding it, but the deployed app-level key path still needs an opaque-media test. [SFU](https://docs.livekit.io/reference/internals/livekit-sfu/) · [JS E2EE](https://docs.livekit.io/transport/encryption/start/) |
| mediasoup         | Node.js module with simulcast/SVC and fine-grained RTP control. It is not a standalone server and leaves signaling and room orchestration to the application. | Strong fit for a custom media plane, but requires more transport, signaling, and operational code inside Orbit. [Overview](https://mediasoup.org/documentation/overview/) · [Design](https://mediasoup.org/documentation/v3/mediasoup/design/)                                                                                                                              |
| ion-sfu           | Pure Go WebRTC SFU with audio/video/data forwarding and JSON-RPC or gRPC signaling.                                                                           | Requires Orbit to own a separate Go service integration and more of the client/server call protocol. [Project](https://github.com/ionorg/ion-sfu)                                                                                                                                                                                                                           |

## Decision

Use mesh for 2–4 current group members and a self-hosted LiveKit SFU for 5–25.
LiveKit's browser SDK, token grants, simulcast, and E2EE worker cover the
immediate SFU requirements with less custom media plumbing. mediasoup remains
a candidate if Orbit later needs a media plane embedded directly in its Node
service. ion-sfu remains a candidate if a Go signaling/service boundary becomes
desirable. Revisit only with measured deployment or feature needs.

The Orbit Node server creates room-scoped grants that expire after five
minutes, assigns a per-call HMAC participant alias, and enforces group
membership and moderator checks. The LiveKit API secret stays server-side.
Non-admin members use Knock while active group-call participants who are
current admins see a small waiting-room panel and can admit or decline the
request. The SFU service removes an admitted participant on leave or call end.
The browser generates a random call secret, wraps it separately to each
current group member, and signs the invitation. The media key is derived from
the conversation key epoch, call secret, call ID, and call epoch. Joining or
leaving increments the call epoch and causes the clients to rederive the key.
The SFU receives the encrypted wraps only through the Orbit control plane and
does not receive a plaintext media key.

One-to-one and mesh-group media derive independent audio and video keys,
counters, and replay windows. The tested VP8 transform keeps its short frame
prefix visible so WebRTC can packetize the frame and binds those bytes as
AES-GCM additional data. It encrypts the remaining encoded-frame payload.

SFU rooms use LiveKit active-speaker events. Mesh rooms select a speaker from
local inbound audio-level stats and use hysteresis to reduce highlight churn.
Group hand state is signed call data. Moderator mute is available for SFU
tracks; the control is hidden for mesh calls because a mesh peer cannot force
another browser to mute its own microphone.

## Metadata boundary

| Boundary                | Data                                                                                                                                                                                                                                                                               |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Orbit server sees       | Account and conversation IDs, current membership, caller, call mode, chosen transport, invite and join/leave times, call epoch, encrypted per-member key wraps, message routing/timing/size for saved follow-ups, and the pseudonymous participant aliases needed to issue tokens. |
| LiveKit sees            | Room ID, pseudonymous participant identity, IP/network metadata, tracks, timing, and encrypted media frames. Signed group data includes encrypted chat bodies but exposes reaction and hand values. It does not receive the Orbit conversation key or call secret.                 |
| Must remain client-only | Decodable audio/video payload, conversation key, call secret, derived media keys, decrypted call chat, call history, raw captions, and unselected follow-up suggestions. The short authenticated VP8 frame prefix remains visible. |

## Call identity verification

One-to-one call surfaces show the peer's deterministic Identity Planet and a
short safety-number code derived from both public identity keys. Group calls
offer a compact member list with one planet and twelve-digit spoken code per
current member. The existing browser-local verification record is reused; the
short code is never sent to Orbit or LiveKit. Each person compares the same
pairwise code aloud using a separate trusted channel. Keyboard, assistive
technology, two-client matching, and changed-key invalidation checks remain
open in [Phase 5 QA](PHASE-5-QA.md).

## After-call follow-up

On-device captions and deterministic phrase matching can suggest up to three
possible follow-ups. The card appears only after a connected call. Suggestions
remain in the browser until selected; the user can edit the text and must
choose an encrypted Open Loop or, for group calls, an encrypted call note
pinned to Constellation. The server receives ordinary message routing and
ciphertext metadata, not transcript or follow-up plaintext. The card clears on
lock, account/session reset, dismissal, or when a new call starts. Manual
screen-reader, mobile, and lock lifecycle checks remain open in
[Phase 5 QA](PHASE-5-QA.md).

## Hearth

Each group has one stable Hearth entry point in its chat header. The first
member explicitly joins by starting an audio-only call session; other members
can discover it through group-scoped participant presence and join without a
ring or admin Knock. The usual signed call invitation carries a creator
self-wrap so the first member can reconnect to the same active session. Each
participant receives only their own encrypted media-key wrap. Leaving rotates
the call epoch and removes that participant from the SFU or mesh. The room
remains open when empty for up to 24 hours, then expires. Active sessions are
in-memory and end on server restart; the header entry point remains available
to open a new session.

| Boundary            | Data                                                                                                                              |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Server sees         | Group ID, participant IDs/names for presence, session and call epoch, transport, join/leave time, and encrypted member key wraps. |
| Server must not see | Call secret, plaintext audio, decrypted captions, or caption text.                                                                |

Captions use the browser's local speech recognition path. No caption is sent
or saved by Hearth. This keeps the voice room usable as a drop-in space without
creating a shared transcript. Device, reconnection, restart, and accessibility
checks remain open in [Phase 5 QA](PHASE-5-QA.md).

WebRTC signaling and token issuance are authenticated and bounded, but a
malicious Orbit server can still deny service, observe routing metadata, or
substitute account public keys. A group call key join/leave rotation is not
MLS. A local LiveKit probe now covers matching, wrong, missing, and stale media
keys with generated audio and video. The authenticated Orbit call-token path,
server-boundary instrumentation, replay injection, and app-driven membership
rotation remain Phase 5 exit gates; see [Phase 5 QA](PHASE-5-QA.md).

## Rollout and operations

Set `LIVEKIT_URL`, `LIVEKIT_API_KEY`, and `LIVEKIT_API_SECRET` together. The
public client URL must be reachable over WSS. Configure LiveKit's own ICE,
TURN, ports, certificates, and room deployment separately from Orbit's
`CALL_TURN_*` values. The latter configure Orbit's direct and mesh WebRTC
connections only. Use `turns:` over TCP 443 for Orbit mesh where UDP is
blocked. Rebuild bundled browser assets with `npm run build:client-assets`.

## Follow-up

- Run a 5-person call against an actual self-hosted LiveKit deployment.
- Capture media at the SFU boundary and verify that neither audio nor video
  decrypts without the participant key; test join and leave epoch rotation.
- Run the 1:1, 4-person mesh, and 5/25-person SFU network/device matrix in
  [Phase 5 QA](PHASE-5-QA.md).
- Verify waiting-room admission and forced SFU participant removal against a
  running LiveKit server.
- Exercise mesh active-speaker selection, the SFU mute/unmute control, hand
  status, and waiting-room moderation in the device matrix.
- Validate the after-call card with captions off/on, no suggestion, edit/save,
  network queue/retry, lock, dismiss, and group Constellation pin states.
- Validate Hearth join/leave, empty-room expiry, restart behavior, audio-only
  operation, local captions, and key rotation on supported devices.
