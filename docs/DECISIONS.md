# Orbit Chat decisions

Decision log for product, security, and implementation choices. Dates use the
project's local time zone. New decisions supersede earlier ones only when the
log says so.

## DEC-001 — Keep the existing encrypted formats stable

**Date:** 2026-11-25  
**Status:** Accepted

Keep `e2:v1`, `cw:v1`, `om:v1`, and `orbit-attach-v1` readable. New message
envelopes and database changes must be additive and retain old-client
compatibility. Do not change existing cryptographic primitives or invent a new
ratchet. If message evolution needs Double Ratchet or group epochs need MLS,
write an ADR for a vetted library and migration before implementation.

**Reason:** Existing users' keys and history depend on these formats; a
security-sensitive format cannot be silently reinterpreted.

## DEC-002 — Build for closeness and user-set boundaries

**Date:** 2026-11-25  
**Status:** Accepted

Ring assignments are chosen by the account owner, never inferred or shown to
the other person. Suggestions, if added, stay on-device and require an explicit
choice. Calm defaults take priority over recency, engagement, and growth.

**Nearest competitor:** Signal's per-conversation notification controls.
Orbit's proposed distinction is one private, user-authored relationship model
that can govern attention and presence together; it must not become algorithmic
ranking or a social label visible to contacts.

## DEC-003 — Minimise metadata before building each feature

**Date:** 2026-11-25  
**Status:** Accepted; required for every future feature

Before implementation, add this two-row table to the feature's decision or
design entry. Fill it with that feature's actual protocol fields; do not use
"encrypted" as a substitute for listing routing metadata.

| Boundary | Data |
| --- | --- |
| Server sees | Authenticated account and conversation routing, timestamps, sizes, and opaque encrypted payloads required to deliver/store a message. |
| Server must not see | Plaintext message content, contact ring, drafts, local search terms, reminder rules, or decrypted attachment metadata. |

For the proposed Rings system, assignments and per-ring preferences remain in
an encrypted client settings blob. A server may see ordinary delivery
metadata; it must not receive the ring label or the reason a notification was
allowed, delayed, or suppressed. Review this boundary separately for Push,
Knock, calls, and any scheduled delivery before those features ship.

## DEC-004 — Be precise about current call security

**Date:** 2026-11-25  
**Status:** Superseded by DEC-015 on 2026-11-26; retained as the Phase 0 status

The repository has one-to-one WebRTC audio/video calls with authenticated
Socket.IO signaling. Current calls are not app-level E2EE, are not identity
verified, and are not group calls. Browser DTLS-SRTP protects media transport
between peers, but the signaling service can influence negotiation. Do not call
this end-to-end encrypted. Group calls and Insertable Streams remain future
work and require a security ADR and tests before claims change.

**Nearest competitor:** Signal's private one-to-one calls. Orbit's current
implementation does not match Signal's call privacy guarantees; the future
target is verifiable app-level media encryption tied to conversation epochs,
with the limitation stated until implemented and independently reviewed.

The statement above records the pre-Phase 5 implementation. It is not a
description of the current call implementation; see DEC-015 and the Phase 5
ADRs for the current limits and still-open deployment gate.

## DEC-005 — Recommend AGPL-3.0-only; do not grant it implicitly

**Date:** 2026-11-25  
**Status:** Recommendation; no license file added

Recommend **AGPL-3.0-only** if the maintainers decide to publish Orbit. Its
network-use source offer fits a self-hosted service whose users should be able
to inspect modifications. It is a stronger fit than MIT for that goal, though
it may reduce adoption by operators who cannot meet its source-sharing terms.
The GNU project describes AGPL as intended for network server software, and
section 13 requires modified versions that support remote network interaction
to offer corresponding source to those users ([license text](https://www.gnu.org/licenses/agpl-3.0.en.html), [GNU recommendation](https://www.gnu.org/licenses/license-recommendations.html)).
Do not add a license file until the copyright holders deliberately adopt the
license and verify contributor ownership. Until then the repository remains
unlicensed and private; this recommendation is not a license grant.

## DEC-006 — Keep the stack small and AI local

**Date:** 2026-11-25  
**Status:** Accepted

Keep the current vanilla-JS frontend and built-in Node.js SQLite unless an ADR
shows a concrete need. Add no tracker, ad SDK, remote font, CDN, server-side
link fetch, or cloud AI processing of message content. Any future AI assistance
must be opt-in, on-device, and safe to omit when the device cannot run it.

## DEC-007 — Phase 0 scope and verification

**Date:** 2026-11-25  
**Status:** Accepted

Phase 0 reconciles the current implementation and documentation, records the
design system and decisions, and removes sensitive runtime material from the
local project archive. It does not claim the planned Rings, recovery,
multi-device, push, group-call, or message-v2 features exist. Those remain in
their ordered build phases.

The style guide's light-mode and direction previews run in browser memory. The
server sees requests for the HTML/CSS/JS assets and ordinary HTTP metadata; it
receives no preview selections or interaction events.

**Verification run:** `npm run test:all`, `npm run lint`, and
`npm run format:check` on 2026-11-25. The current code passes; `npm run test:all`
includes syntax checks, crypto, attachment, security, and smoke suites. The
smoke suite also checks that the style guide and its local assets are served.

### Phase 0 self-critique

1. **The old readiness report could still mislead readers.** Its current-status
   note now marks the no-calls finding as historical and gives verified present
   call limits.
2. **A source archive could carry private runtime data.** The local Orbit Chat
   archive was rebuilt from source files only; workspace runtime data was left
   in place.
3. **A template session secret could be mistaken for a real secret.** The
   local `.env` now has a fresh random value, and the archive no longer contains
   an `.env` file.
4. **New palettes could drift across surfaces or create low-contrast controls.**
   All eleven presets use one root-token contract; theme checks cover both
   foreground contrast and the message, media, status, and call surfaces.
5. **A design preview or license recommendation could be mistaken for shipped
   behavior or permission to distribute.** The style guide labels unbuilt
   patterns; the call limit is explicit; the license recommendation is
   unadopted, no `LICENSE` file was added, and the README says the project is
   unlicensed/private.

## DEC-008 — Expand the palette and keep it coherent across the app

**Date:** 2026-11-25  
**Status:** Accepted

Keep the existing Midnight, Arctic, Aurora, Lavender, Rose, Obsidian, and Solar
palettes. Add Sage Garden, Ember Glow, Tidepool, and Dawn, bringing the picker
to eleven options. Each preset must fill the same semantic color/material
tokens; dialogs, messages, composer, media, call UI, status indicators, and
browser chrome read from those tokens. Derive foreground text for the chosen
custom accent from its luminance. Continue storing appearance per account in
local browser storage; this does not claim cross-device synchronization.

**Nearest competitor:** Signal's Appearance settings provide System, Light,
and Dark themes plus chat colors and wallpapers. Orbit's distinction is eleven
whole-app palettes driven by one token system, with the same selection reaching
navigation, messages, media, dialogs, and call surfaces. [Signal's current
appearance controls](https://support.signal.org/hc/en-us/articles/360007320951-Chat-Colors-Wallpaper-and-Themes)

| Boundary | Data |
| --- | --- |
| Server sees | Requests for the static app and theme assets, with ordinary HTTP metadata. |
| Server must not see | The selected palette, custom accent, opacity, blur, glow, or motion preference; these remain local in this version. |

**Reason:** Rose Quartz and Lavender Dream already exist, and the user asked
for more options with consistent application-wide styling. Four additional
palettes add distinct green, warm, aquatic, and sunrise directions without
introducing remote assets or a new dependency.

## DEC-009 — Quiet the glass and palette intensity

**Date:** 2026-11-25  
**Status:** Accepted

Keep all eleven themes, but reduce saturation, ambient glow, blur, border
contrast, and heavy shadows. Use neutral, closely spaced surfaces with one
muted accent, a quieter primary action, and restrained selection states. Apply
the same treatment to desktop panels and the mobile navigation/composer so the
app feels consistent at both sizes.

| Boundary | Data |
| --- | --- |
| Server sees | No new requests or theme metadata; this is a local presentation change. |
| Server must not see | Theme, accent, wallpaper, or visual preference values. |

**Reason:** The user liked the expanded theme choice and asked for a more
minimal, premium appearance. Reduce decoration while keeping the existing
layout, interaction states, and palette identity legible.

## DEC-010 — Add signed encrypted message operations

**Date:** 2026-11-25  
**Status:** Accepted; implemented in Phase 1

Retain all existing encryption formats and add the `e2:v2:` envelope for new
message operations. Keep ECDH identity keys separate from ECDSA signing keys;
wrap the signing private key with the existing password-derived key. The
server stores encrypted content, enforces random-ID idempotency, and leaves
only a tombstone after delete-for-everyone. The complete protocol and metadata
limits are recorded in [ADR-001](ADR-001-message-core-v2.md).

| Boundary | Data |
| --- | --- |
| Server sees | Sender, conversation, time, ciphertext size, random idempotency ID, and delete target row ID. |
| Server must not see | Content, operation type, semantic reference, reaction, receipt state, or draft text. |

**Reason:** Message features need typed operations while preserving existing
formats and the server's ciphertext-only content boundary. Signatures use a
separate standard WebCrypto key and are documented as key consistency, not
identity verification or protection from a malicious key directory.

**Nearest competitor:** Signal includes replies, reactions, message editing,
deletion, and read receipts. Orbit adds signed encrypted operation events and
same-browser encrypted drafts. Read receipts are opt-in until Phase 3 adds
per-ring controls; this implementation does not claim Signal's maturity or
independent review.

## DEC-011 — Build Trust Core without exposing key material

**Date:** 2026-11-25  
**Status:** Accepted; implemented in Phase 2

Phase 2 adds a local app lock, pairwise safety numbers, a server-data report, a
client-encrypted Recovery Key backup, optional 2-of-3 contact recovery,
end-to-end encrypted device linking, remote session sign-out, and WebAuthn
passkeys. A lock clears local keys and decrypted views; the server session
remains signed in. Safety-number verification stays local and is bound to the
exact public-key fingerprint, so a changed key cannot inherit a previous
verification. The dashboard reads only metadata already held by the server
and does not return message bodies, ciphertext, or attachment manifests.

| Boundary | Data |
| --- | --- |
| Server sees | Existing account, conversation membership, timestamps, ciphertext sizes, attachment sizes, and keyed IP hashes already stored in the audit table. |
| Server must not see | Safety-number verification choices, local lock timeout, recovery phrase, unwrapped account keys, or message and file contents. |

Recovery uses a 24-word BIP-39 phrase and browser WebCrypto to encrypt the
identity/signing-key bundle; the server stores only the encrypted backup and
public verification material. Social recovery uses the
`shamir-secret-sharing` package for 2-of-3 shares, created in the browser and
sent only in safety-number-verified encrypted DMs. Device linking uses
ephemeral ECDH, a short-lived one-time ciphertext relay, source-device
approval, and a target signature proof. Remote sign-out revokes a session and
socket, not keys already copied to a device. Passkeys use
`@simplewebauthn/server` with the configured origin and relying-party ID;
authentication does not unlock the E2EE key bundle.

**Nearest competitors:** Signal provides safety-number comparison and app
screen lock; Apple platforms provide account privacy reports and recovery
contacts. Orbit keeps trust signals local, exposes the server's actual
metadata in the same app, and will use an encrypted recovery flow rather than
asking contacts to disclose account secrets. Unlike Apple trusted contacts,
Orbit contacts each hold one encrypted threshold share; no contact can recover
the account alone, and Orbit cannot reconstruct shares on the server.

**Phase 2 failure review — risk and implemented correction:**

1. A lost or copied phrase can make recovery impossible or let another person
   reset the password. Setup displays it once, requires a three-word check,
   stores only an encrypted bundle, and warns that anyone with the phrase can
   access account keys. Recovery vectors and wrong-phrase/tamper checks cover
   the cryptographic behavior.
2. A contact share might be sent to the wrong person, or a partial retry might
   create inconsistent shares. Setup requires three distinct established DMs
   whose safety numbers are verified locally; retries reuse the same share
   set and report how many encrypted shares were delivered.
3. A QR request could be replayed or approved for the wrong device. Links
   expire, are one-time, bind the target ephemeral key, require source approval,
   and require the target to prove it opened the encrypted bundle. Automated
   tests cover replay, expiry, session isolation, and ciphertext-only storage.
4. Remote sign-out might be mistaken for erasing transferred history. The
   device screen and docs state that sign-out revokes the session/socket only;
   a separate key-rotation and history-revocation design is still needed.
5. A passkey might be mistaken for E2EE recovery or a local key unlock. The UI
   explains that password or linked-device access is still needed to decrypt;
   passkeys authenticate the account session only.

**Self-critique:**

1. A timeout can destroy an unsent draft. Persist it encrypted before locking,
   then clear the composer and invalidate outstanding decrypts.
2. A changed public key can be mistaken for a temporary display change. Bind
   verification to the fingerprint and make changed keys visibly unverified.
3. A privacy report could accidentally become a second message-history API.
   Return aggregate sizes and timestamps only; test that body fields never
   appear.
4. A recovery phrase can be lost, photographed, or phished. Show it once,
   force a confirmation, never upload it, and explain that Orbit cannot
   recover it.
5. Remote sign-out does not erase keys already copied to a device. The device
   flow labels session revocation separately from cryptographic key rotation
   and history revocation; that rotation protocol remains future work.

## DEC-012 — Keep attention policy private and client-evaluated

**Date:** 2026-11-26  
**Status:** Accepted; implemented in Phase 3

Orbit Rings, presence and call allowlists, Focus, local Pulse and Drift
reminders, Knock, local text expiry, and image preview rules remain client
decisions. Ring policy syncs as an encrypted account blob; the server sees only
ephemeral peer IDs needed to route presence and calls. Web Push carries
encrypted generic routing hints; service-worker notifications never reveal
message text, contact names, ring labels, or Knock reasons. Core may bypass
Focus; other queued alerts are grouped into generic messages or a digest.

| Boundary | Data |
| --- | --- |
| Server sees | Account and conversation membership, ciphertext and timing metadata, opaque attention settings, push subscription endpoints/keys, ephemeral presence/call allowlists, and a coarse Knock hint. |
| Server must not see | Ring assignment/rules, message text, Pulse intent or due time, Drift dismissal, or Knock reason. |

**Reason:** People should choose how closeness affects reachability without
exposing private relationship labels to the server. Generic notifications and
local reminders preserve attention controls while keeping the existing
ciphertext-only message boundary.

**Nearest competitor:** Signal has per-chat mute controls and notification
profiles on Android and Desktop. Orbit additionally syncs private rings that
govern presence, typing, receipts, call access, local expiry, and image
preview. This describes scope, not stronger security or maturity.

**Phase 3 failure review:**

1. A provider-facing notification could accidentally contain a Knock reason or
   text. The delivery helper accepts routing IDs and an optional coarse kind;
   the leakage suite checks the HTTP request body after Web Push encryption.
2. A newly linked device could expose presence before it loads its private
   settings. Device sockets start with empty allowlists until the client
   publishes its current policy.
3. One device might reveal presence another device denies. The server applies
   the intersection of active-device allowlists.
4. A local expiry could be mistaken for remote deletion. The client retains
   the server ciphertext and shows an explicit expired placeholder.
5. A Knock or Pulse reminder could send a reply without consent. Replies and
   pings require an explicit user action; reminders remain local.

## DEC-013 — Keep message search and hints on the encrypted client

**Date:** 2026-11-26  
**Status:** Accepted; implemented in Phase 4

Index message ciphertext only after the user asks. Decrypt and verify it in the
browser, then store searchable records in IndexedDB as identity-key-encrypted
chunks. Search filters and result queries stay in memory. When a compliant
client shows a loop hint, it remains local until the user confirms creating an
encrypted loop. Decision markers are encrypted messages that reference their
source; the local decision log uses the same index.

| Boundary | Data |
| --- | --- |
| Server sees | Existing history reads and their timing, conversation ID, message metadata, ciphertext sizes, and encrypted loop/decision messages after user action. |
| Server must not see | Search text, results, index content, ring filters, local loop hints, loop assignee/due time, decision type, or decision summary. |

**Reason:** Search and lightweight collaboration should use decrypted content
only on a device that holds the conversation and identity keys. The server
does not receive a search endpoint or plaintext index. Encrypted loop fields
cannot be server-enforced as authorization rules; the client gates completion
to the assigned member or creator.

**Nearest competitor:** Signal's conversation search. Orbit builds an opt-in,
identity-key-encrypted local index with filters that include private rings and
file presence. It is device-local and must be rebuilt on linked devices.

## DEC-014 — Use an encrypted group operation log for collaboration

**Date:** 2026-11-26  
**Status:** Accepted; implemented in Phase 4

Group decision markers, Constellation pins, Moon create/reply markers, polls,
votes, events and RSVPs are signed encrypted messages. Constellation is a
local projection of add/remove operations that point to source messages. Moon
replies stay hidden from the main timeline; promoting a Moon creates a separate
group and re-encrypts a copy of the context and replies. Copied author names
and times are visible text, not the original authors' signatures.

Group roles and announcement-only enforcement are server-side. Invite links
expire after seven days, are one-use, and require an accepted connection and
encryption setup. Admin approval is the default. Adding or removing a member
advances the key epoch; new members receive no previous epoch wraps. Current
members retain previous wraps for history. This is not MLS or a Double
Ratchet.

| Boundary | Data |
| --- | --- |
| Server sees | Group title, membership and role changes, invite status/requester, key epoch and recipient IDs for wraps, message sender/order/size, ciphertext, and event timing. |
| Server must not see | Message text, decision or board item details, Moon content, polls, votes, RSVP, event details, location coordinates, mention meaning, or device-local member labels. |

**Nearest competitors:** [Signal groups](https://support.signal.org/hc/en-us/articles/360007319331-Group-chats) provide roles, group links, mentions and optional approval. [Signal pinned messages](https://support.signal.org/hc/en-us/articles/10270961459226-Signal-Pinned-Messages) and [Slack Lists](https://slack.com/help/articles/27452748828179-Use-Lists-in-Slack) cover parts of Constellation. [Discord threads](https://support.discord.com/hc/en-us/articles/4403205878423-Threads-FAQ) are the nearest match for Moons. [WhatsApp communities](https://faq.whatsapp.com/495856382464992) and [Signal Polls](https://support.signal.org/hc/en-us/articles/9971667844506-Signal-Polls) cover group polls/events. Orbit keeps these smaller and inside signed encrypted message operations; it does not claim these basics are unique or more capable. The detailed comparison and limits are in [ADR-004](ADR-004-local-search-and-collaboration.md).

**Reason:** The server needs enforceable membership and epoch state, but it
does not need plaintext board, vote or thread storage. All decrypted group
views are rebuilt locally from messages the device can decrypt.

**Phase 4 failure review:**

1. A pin added before a member joins cannot be decrypted by that new member.
   Constellation tells current members to re-pin older items after a join.
2. Rotation can block sending when no current admin device is available. The
   epoch stays pending until an owner/admin creates complete wraps.
3. Announcement-only blocks member votes, reactions and RSVPs as well as
   plain messages. The group dialog spells this out.
4. Mentions do not notify members and labels do not sync between devices. The
   composer and private-label control say so.
5. Moon promotion reauthors a copy. The promotion dialog says the original
   stays in place; names/times are copied as text and original signatures do
   not move with the copy.

## DEC-015 — Use signed app-encrypted media for calls; keep SFU opaque

**Date:** 2026-11-26  
**Status:** Accepted; implementation and local checks complete, real SFU gate pending

One-to-one calls and 2–4 person group calls use WebRTC mesh with signed
signaling and app-level AES-GCM encoded-frame transforms. Audio and video use
separate keys, nonce counters, and replay windows. The tested Chrome VP8 path
leaves the 3-byte delta-frame prefix or 10-byte keyframe prefix visible for
packetization and authenticates it as AES-GCM additional data; the rest of the
encoded frame is encrypted. Groups of 5–25 use a self-hosted LiveKit SFU and
its browser E2EE worker. The call secret is random and wrapped to each current
member; media keys are bound to the conversation key epoch, call ID, and call
epoch. A participant join or leave advances the media epoch. The server issues
a five-minute room-scoped token with a per-call pseudonymous identity. It
never receives the plaintext media key.
Non-admin group members knock; current group admins can admit or decline
requests in the call lobby. Waiting requests expire after two minutes.

The optional four-client local LiveKit probe uses Orbit-issued tokens and the
app's media-key derivation. It verified valid-key audio/video, failure with a
wrong or missing key, leave-triggered rotation, and failure to decode new
media with a removed member's old key. The five-minute token itself remains
valid at LiveKit until expiry, so the removed member can briefly rejoin the
room and observe presence or send ciphertext. Immediate SFU authorization
revocation is not implemented.

| Boundary | Data |
| --- | --- |
| Server sees | Caller and member routing, conversation ID, transport, timestamps, participant count, encrypted key wraps, call epoch, public network metadata, and pseudonymous LiveKit identities. |
| Server/SFU must not see | Decodable audio/video payload, call secret, derived media key, decrypted in-call chat, or device-local call history. The short authenticated VP8 framing prefix remains visible. |

The server may deny service or substitute public signing keys it serves. This
design is not MLS or a substitute for independent cryptographic review. The
signed-in local two-browser test covers encrypted one-to-one voice and video
UI, media-envelope emission, remote video rendering, camera toggle, and
camera-to-display-track replacement and restore. Display capture is stubbed
with a fake local video track; the probe does not open a screen picker or
capture system audio. It exercised Chrome VP8 only. The local LiveKit probe
hashes ciphertext at client transforms and injects a duplicate before one
subscriber decrypts it; it does not capture RTP inside the SFU, inspect server
memory, or prove behavior of a deployed server. Deployment configuration and
device validation remain Phase 5 exit gates.

See [ADR-005](ADR-005-group-calls-sfu.md) for SFU comparison and key lifecycle,
[ADR-006](ADR-006-ios-pwa-calls.md) for iOS/PWA lifecycle, and
[Phase 5 QA](PHASE-5-QA.md) for the outstanding matrix.

## DEC-016 — Keep call follow-ups local until the user saves one

**Date:** 2026-11-26  
**Status:** Accepted; implemented in Phase 5, manual lifecycle validation pending

Call captions use the browser's on-device recognition mode. Final caption lines
are held in memory during the call, then checked locally for a small set of
action phrases. At most three suggestions are shown. The user must select or
edit one and explicitly save it as an encrypted Open Loop, or as an encrypted
call note and Constellation pin in a group. No caption or suggestion is sent
automatically. Locking the app or starting another call clears the card and
its text.

| Boundary | Data |
| --- | --- |
| Server sees | Conversation routing, sender, timestamps, encrypted envelope sizes, and opaque call note, Open Loop, or Constellation messages after explicit save. |
| Server must not see | Raw captions, unselected suggestions, follow-up text in plaintext, or an unsaved draft. |

**Nearest competitor:** AI meeting assistants that turn transcripts into
follow-up tasks. Orbit keeps the prompt extraction on-device, does not create a
transcript or summary, and requires a deliberate encrypted save.

**Self-critique:** Phrase matching can miss commitments or suggest a sentence
without enough context. The user can edit every suggestion, dismiss the card,
or ignore it; suggestions do not trigger a notification or shared record by
themselves.

## DEC-017 — Give every group a quiet Hearth entry point

**Date:** 2026-11-26  
**Status:** Accepted; implemented in Phase 5, device and lifecycle validation pending

Every group chat has one stable Hearth entry point. The first member starts an
audio-only call session, and other members can join through the group header
without ringing the group or requesting admin admission. The active session
stays open after its last member leaves for up to 24 hours. Active sessions are
in-memory and close on server restart; the stable entry point remains in the
group and creates a new session on the next join.

| Boundary | Data |
| --- | --- |
| Server sees | Group ID, participant IDs and display names for live presence, call transport and epoch, timestamps, and encrypted key wraps. |
| Server must not see | Call secret, plaintext media, or caption text. |

**Nearest competitor:** Persistent group voice channels such as Discord voice
channels. Hearth keeps the drop-in interaction attached to a private Orbit
group, uses Orbit's app-encrypted call media, and does not ring members or
create server-side transcripts.

**Alternatives considered:** A conventional outbound group call would interrupt
members with ringing. A persistent database room record would add lifecycle
state without changing the interaction; the group header already provides a
stable entry point, while an active session needs only short-lived routing
state.

**Self-critique:** A server restart ends an active room, and the 24-hour empty
session limit means Hearth is not an always-on audio bridge. Presence also
reveals which group members are in the room to current group members. Keep
presence group-scoped and validate restart, rejoin, device, and network behavior
before declaring Phase 5 complete.

## DEC-018 — Measure adverse call networks at the TURN relay

**Date:** 2026-11-27  
**Status:** Accepted; strict scripted test passed, other call-network cases pending

The Phase 5 loss gate uses a disposable Pion TURN server that binds only to
loopback. It validates Orbit's time-limited TURN REST credentials, forces both
browsers onto relay candidates, drops a measured 20% of relayed RTP media, and
adds 300 ms measured round-trip delay. The helper is a test-only Go module and
does not enter Orbit's production dependency graph. The test fails unless both
clients report RTP loss, the relay records dropped media, the call remains
connected, both clients degrade video, and both recover after impairment is
removed.

| Boundary | Data |
| --- | --- |
| Server and local test relay see | TURN username, temporary allocation and peer addresses, opaque DTLS-SRTP packets, timing, packet sizes, and test-only loss counters. |
| They must not see | Plaintext call audio/video, conversation key, call secret, or media encryption key. |

**Nearest competitor:** Browser-only network emulation, which can request loss
without showing that the packets used by the call were actually dropped. Orbit's
test records drops at the relay and correlates them with both clients' RTP loss
and recovery counters.

**Alternatives considered:** Host packet filters were unavailable in the
development environment, and the browser-only loss control produced no lost
RTP packets. A loopback TURN relay provides an observed impairment point on the
real WebRTC path without changing production media code.

**Self-critique:** The relay covers UDP TURN on one desktop browser and does not
represent carrier NATs, TURN/TLS on port 443, route changes, hard outages, SFU
transport, mobile backgrounding, or device performance. Those remain separate
Phase 5 checks; this result is not a general network-resilience claim.

## DEC-019 — Reject replayed LiveKit media frames

**Date:** 2026-11-28  
**Status:** Accepted; local LiveKit replay injection passed, deployment checks pending

The pinned LiveKit 2.25.0 E2EE worker now rejects a previously decrypted
encoded frame before decryption. The worker reads the sender SSRC, RTP
timestamp, send counter, and complete IV from LiveKit's encrypted frame
trailer. It tracks a 64-frame sliding window per SSRC, allows out-of-order
frames inside that window, handles the 65,535-value send-counter wrap, and uses
the RTP timestamp to distinguish a counter reused after a full cycle. It
records a frame only after successful decryption. Participant and track reuse
clear the window. Malformed trailers, stale frames, and a seventeenth source
fail closed.

The build patches pinned LiveKit worker anchors and fails if those anchors
change. The local browser probe duplicated one encrypted audio frame and one
encrypted video frame immediately before the valid-key subscriber's decrypt
transform. Both duplicates were rejected: the plaintext boundary recorded no
duplicate audio or video frame. The probe also confirmed ciphertext hashes
matched between publisher and valid-key, wrong-key, and keyless subscribers.

| Boundary | Data |
| --- | --- |
| Receiver worker holds | Per-SSRC frame counters, recent full IVs, and RTP timestamps, in memory for the active track only. |
| Server and SFU see | Existing routing metadata and opaque encrypted frames; replay state is never sent or persisted. |
| Must remain hidden | Plaintext audio/video, conversation key, call secret, and derived media key. |

**Nearest competitor:** The unmodified LiveKit E2EE worker authenticates frames
with AES-GCM but has no receiver replay window. Orbit keeps LiveKit's frame
encryption and adds bounded duplicate and stale-frame rejection at the
subscriber worker boundary.

**Alternatives considered:** Relying on AES-GCM alone authenticates a replayed
ciphertext as valid again. A process-wide replay cache would mix independent
tracks and grow across calls. Tracking per-SSRC state inside the existing
worker scopes the check to the decrypting track and lets participant or track
reuse clear it.

**Self-critique and mitigations:**

1. Upstream worker changes can invalidate the patch; exact source anchors are
   checked during the build, and a unit test exercises the patch against the
   installed worker.
2. Very old out-of-order frames may be rejected; the 64-frame window permits
   recent reordering, and late media cannot improve playback after that window.
3. Counter wrap can resemble an old frame; the RTP timestamp distinguishes a
   fresh cycle from a stale replay, with wrap behavior covered by unit tests.
4. Excess source IDs could consume memory; each worker caps state at 16 SSRCs
   and fails closed beyond that limit.
5. Local replay injection does not prove deployed SFU behavior or inspect
   server memory; the QA plan keeps deployed validation open and tests the
   receiver's actual pre-decryption path separately.

## DEC-020 — Keep Phase 6 comfort features local and optional

**Date:** 2026-11-28  
**Status:** Accepted; implementation and core tests added, device/accessibility validation pending

Phase 6 adds message-size and reading-spacing controls, app direction,
preview-first Hindi transliteration, local per-chat accent/background,
optional soft sound, per-ring haptics, a reduced-motion-aware message settle,
and a dismissible Recovery Key onboarding guide. All controls are local to the
current browser; the app does not upload style, reading, haptic, sound, or
transliteration preferences. The guide uses the existing Recovery Key status
route and never places Recovery Key words in the guide.

| Boundary | Data |
| --- | --- |
| Server sees | No new preference or composer data; only existing account/session, message routing and encrypted message data, plus the existing Recovery Key status request on app load and when Trust opens. |
| Server must not see | Local theme/style choices, draft or transliteration preview text, chosen cues, or guide dismissal state. |

**Nearest competitor:** WhatsApp per-chat backgrounds and Gboard Hindi input.
Orbit's background and reading choices stay on the sender's device, while the
Hindi helper only offers an editable preview and does not send keystrokes to a
remote keyboard or translation service. The global theme continues across the
full interface.

**Alternatives considered:** Building a large command palette, radial menu,
swipe gestures, stars/collections, sealed messages, and smart paste in this
phase would add persistent controls to a surface the user explicitly asked to
keep quiet. Those Tier C items are deferred for separate design and privacy
review. Bundling an external dyslexia font or sound pack would add a remote or
large asset dependency; open spacing and a tiny synthesized optional cue use
no external files.

**Self-critique and mitigations:**

1. The Hindi helper may produce a bad spelling; common-word tests, a preview,
   and explicit user selection reduce the chance of accidental sending.
2. Sound or vibration could interrupt someone; both are off by default, only
   run while the app is visible, and haptics are ring-specific.
3. Browser support differs; preview is user-initiated and unsupported vibration
   reports its limitation without blocking messages.
4. Local options do not sync to linked devices; controls say they are saved in
   this browser and make no server preference request.
5. Font scale and direction do not replace a true language layout or assistive
   technology review; those checks remain explicit manual release gates.

## DEC-021 — Make backup verification offline and non-overwriting

**Date:** 2026-11-28  
**Status:** Accepted; local create/verify/restore test passes, Docker execution pending

The Phase 7 maintenance CLI snapshots the SQLite files and upload directory
only after an operator confirms the server is stopped. It checks SQLite
integrity, records a SHA-256 and size for every file, rejects unsafe paths and
links, validates the archive before extracting, and refuses existing restore
destinations. It does not include `.env`, encrypt archives, upload them, or
make runtime requests. Docker uses a non-root Node user, a read-only root,
separate data/upload volumes and a local health endpoint.

| Boundary | Data |
| --- | --- |
| Server sees | No backup traffic; the local operator can read the archive and its SQLite metadata, ciphertext, attachment files and any legacy plaintext. |
| Server must not see | Backup contents or command output through an application endpoint, Recovery Key words, or a backup network transfer. The archive excludes `.env`. |

**Nearest competitor:** Manual SQLite/database and upload-volume copies.
Orbit validates the SQLite database and checks every restored file against its
manifest before writing into clean directories. It remains local and
dependency-light rather than sending private backups to a hosted provider.

**Alternatives considered:** A background live copy can capture inconsistent
SQLite/WAL state, so the CLI requires a stopped-server assertion. Automatic
overwrite or in-place restore could destroy the last usable copy, so restore
requires new destinations. Archive encryption needs a separate key-management
and recovery design; this CLI does not pretend a checksum provides secrecy or
authenticity.

**Self-critique and mitigations:**

1. The CLI cannot detect a still-running process; the flag is an operator
   assertion, and docs require stopping the service first.
2. The archive is unencrypted and can contain legacy plaintext; owner-only
   permissions and encrypted-storage guidance are documented, with off-site
   encryption left as an operational requirement.
3. SHA-256 detects accidental alteration but not a malicious replacement of
   both archive and manifest; archive custody remains the operator's job.
4. `.env` and service credentials are intentionally excluded; the deployment
   must preserve secrets separately and point Orbit to the restored paths.
5. A local fixture test does not prove a Docker-volume disaster drill; Compose
   build and restore remain manual because Docker is not installed here.
