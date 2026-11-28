# Phase 5 — Presence and calls QA

**Status (2026-11-27):** `npm run test:all` and the opt-in signed-in
two-browser smoke run pass. The latest app probe completed encrypted 1:1 voice
and video calls and an admitted two-member group mesh call. It verified live
microphone and camera replacement with sender encryption preserved, synthetic
screen-share audio through pre-attached encrypted sender/receiver transforms,
video continuity, presenter and spotlight layouts, and no page errors. The
360px bottom navigation and 1440px desktop rail fit without horizontal
overflow. During a live encrypted voice call, the probe also minimizes and
restores with the keyboard, browses from a direct chat to a group and back,
and confirms the same connected audio track stays live. At 360×780, the mini
call bar clears the chat header and composer while in a conversation and clears
the bottom navigation while on the chat list; at 1440×900 it clears the
composer. Both controls keep 44px targets and the call label exposes its live
encrypted status. The probe requested 20% packet loss through CDP but observed
zero lost RTP packets. That CDP-only attempt did not exercise the network gate.
The strict run now uses the disposable local TURN shaper described below.
Real screen-picker/system-audio capture, direct SFU process instrumentation,
physical mobile, real push delivery, screen-reader checks, and human comparison
of group codes over a separate trusted channel remain open.
The browser probe also drives the production mesh recovery handler with an
isolated disconnected peer and verifies that both the reconnect and 30-second
failure timers clear when that peer is removed. Real failure and recovery under
an impaired network remain open.
After group hangup, the browser probe uses temporary in-memory captions to
verify suggestions stay unsent and out of local storage, the follow-up card
fits at 360×780, and dismissal clears its text, suggestions, and call metadata.
An explicit Open Loop save emitted one `e2:v2:` message, and the API returned
the same ciphertext. Group call-note plus Constellation pin emitted two
`e2:v2:` messages, and the API returned both ciphertexts. The browser probe
also disconnects the app socket, saves an after-call Open Loop, confirms the
encrypted local outbox is the only copy, reconnects, and verifies one delivery
with the same client message ID; the server returns the queued ciphertext and
the local outbox clears. It also reloads the page while the message is queued,
confirms it stays encrypted while Orbit is locked, then unlocks with no active
chat and verifies the message sends once with its original ID. A keyboard probe
checks the suggestion-to-editor focus order and accessible status semantics;
Chromium forced-colors and reduced-motion emulation pass. Locking Orbit hides
the card and clears its unsaved text, suggestions, and call metadata. Human
screen-reader review remains open.
The service-worker call-push behavior is now unit-tested for private
notification content, Focus/Knock routing, visible-window suppression, and
Answer/Decline navigation. Provider delivery and real background ringing
remain open.
The standard smoke suite now starts a joined Hearth, restarts the disposable
server against the same SQLite directory, and confirms the ephemeral room is
gone while the signed-in session still works. It also removes a member during
a second Hearth session and verifies the membership key rotation ends that
room. After a member leaves, the smoke suite opens a fresh Socket.IO session,
discovers the still-active Hearth, rejoins, and verifies that the participant
set is restored on a newer call epoch. This covers room discovery and key
re-entry; media continuity across a real device or route change remains open.
Hearth drop-in sessions, per-member call verification, and the after-call card
are implemented; API and local unit coverage are included in the suite.

The optional four-Chromium LiveKit integration now
uses Orbit-issued tokens and the app's E2EE key derivation to publish and
decode synthetic audio/video, reject wrong and missing keys, and rotate media
keys after a member leaves. Its call-dialog check covers accessible control
names across incoming, setup, and connected states; status regions; keyboard
focus wrapping; reduced-motion timing; and dialog bounds at 360×780 and
1440×900. A stale five-minute room token can reconnect to the local SFU after
removal, but it cannot decode the next call epoch; the fresh-token route rejects
the removed member.

On 2026-11-28, the four-client media probe passed against local LiveKit
v1.13.11. It sampled encrypted frame hashes after the publisher's transform
and before subscriber decryption. The publisher tap captured 64 audio and 64
video frames. Hashes matched for 41 audio and 57 video frames at the valid-key
subscriber, 48 audio and 61 video frames at the wrong-key subscriber, and 42
audio and 61 video frames at the keyless subscriber. The valid-key subscriber
decoded 51 video frames and received 262,560 audio samples. The wrong-key
subscriber received media bytes but decoded zero video frames or audio samples;
the keyless subscriber also decoded zero frames or samples. After membership
removal, current members decoded media after call-key rotation; the removed
member rejoined with its still-valid token but decoded no new-epoch media.

The test also duplicated one encrypted audio frame and one encrypted video
frame at the valid-key subscriber boundary immediately before its decrypt
transform. The subscriber decoded 64 sampled audio frames and 58 sampled video
frames, with zero duplicate plaintext frames observed. The client taps and
injection do not inspect LiveKit's internal buffers or server memory.

This is runtime evidence that the local LiveKit SFU forwarded the encrypted
audio/video frame payloads unchanged to valid, wrong-key, and keyless clients,
that only a valid key decoded them, and that membership rotation changed the
media key. Hashes and frame bytes stay in the local browser test; the probe
emits only hash-match counts. The taps bracket the SFU path at client transforms
and do not inspect LiveKit's internal buffers or server memory. This remains
local deployment evidence. The API smoke suite also asserts that the LiveKit
room JWT contains neither the conversation key, call secret, nor user-wrapped
media-key value.

## Automated checks

Run `npm run test:all`, `npm run lint`, and `npm run format:check`.
The standard test suite also runs `scripts/service-worker-call-push-test.js` in
a service-worker harness. This checks notification payload shape and click
routing; it does not send a push through a provider or test an installed PWA.

The local signed-in app call probe can be included with:

```sh
SMOKE_CALL_APP_BROWSER=1 npm run smoke
```

The signed-in browser run passed the minimized-call browse/restore regression
at 360×780 and 1440×900. The earlier CDP-only 20% packet-loss request observed
no lost packets. The strict network command below now starts a separate,
loopback-only TURN shaper, forces both clients onto relay candidates, and drops
20% of RTP media while adding 300 ms measured path RTT. In the latest
2026-11-27 strict run, the relay dropped 433 of 2,324 RTP media packets
(18.63%); both clients recorded inbound RTP loss on relay candidates, with
315–327 ms RTT. Both clients reduced their video profiles; one switched to
audio-only while the other remained connected at low video quality. Both calls
stayed connected and returned to Excellent quality within 3.6 seconds. The Go
shaper tests and full smoke suite passed.

The optional app browser path requires Python Playwright and Google Chrome. It
creates disposable users, uses fake audio and video devices, and removes all
data with the smoke server. The ordinary `SMOKE_CALL_APP_BROWSER=1` mode uses
localhost mesh. The strict network command builds and starts the loopback TURN
shaper in `scripts/call-network-turn/` and requires Go 1.24 or newer on `PATH`
(or `ORBIT_GO_BIN`). It uses Orbit's short-lived TURN REST credentials, confirms
both ICE candidate pairs are relayed, applies 20% RTP packet loss and 300 ms
measured RTT for 15 seconds, and checks relay drops, both clients' inbound RTP
counters, video adaptation, call continuity, and recovery within 25 seconds.
The shaper only binds to loopback and is stopped and removed after the smoke
run. The earlier CDP-only run remains diagnostic; it produced no packet loss.
The call-core unit suite separately asserts that a 20% loss sample selects the
poor-network video profile and the 12-second audio-only threshold. This checks
policy selection only and does not substitute for observed RTP loss.
Run `npm run test:call:network` for the strict scripted gate. It exits with
failure unless the actual TURN relay reports media drops, both clients observe
RTP loss on relay candidates, the measured RTT is within 250–350 ms, the call
stays connected, both clients adapt video, and media recovers. The 2026-11-27
latest run passed all of these checks. This is a loopback relay test of the real mesh
media path; the Android/iOS, route-change, hard-outage, and SFU network cases
in the manual matrix remain open.

## Local LiveKit API integration

On 2026-11-26, the smoke suite ran against a loopback LiveKit v1.13.11 server
using the Orbit authenticated group-call token route and room-management
credentials:

```sh
SMOKE_LIVEKIT_URL=ws://127.0.0.1:7880 \
SMOKE_LIVEKIT_API_KEY=devkey \
SMOKE_LIVEKIT_API_SECRET=secret \
npm run smoke
```

The smoke suite passed. LiveKit recorded Orbit's `ListParticipants` request as
200 and its `RemoveParticipant` request as authenticated but 404 because no
LiveKit client had joined that room. This proves API connectivity and local
credential wiring; it does not prove the join token is accepted by a client,
remove a connected participant, or exercise media.

The optional headless Chrome path adds a real client join and active leave:

```sh
SMOKE_LIVEKIT_URL=ws://127.0.0.1:7880 \
SMOKE_LIVEKIT_API_KEY=devkey \
SMOKE_LIVEKIT_API_SECRET=secret \
SMOKE_LIVEKIT_BROWSER=1 \
npm run smoke
```

The optional browser path requires Python Playwright and Google Chrome locally;
the standard `npm test` suite does not enable it.

With `SMOKE_LIVEKIT_BROWSER=1`, two Chromium `Room` clients join the same room
using tokens from Orbit's authenticated endpoint and test server-directed
leave. This mode publishes no media tracks.

To run the four-client encrypted media check, set `SMOKE_LIVEKIT_MEDIA=1`
instead. It uses the same SFU URL and API credentials shown above.

On 2026-11-26, the additional `SMOKE_LIVEKIT_MEDIA=1` path admitted four
members through Orbit's Knock and admin-admission routes, then obtained each
token from `/api/calls/group/token`. Alice published a changing canvas video
track and synthetic 440 Hz audio through the same `ExternalE2EEKeyProvider`
and worker used by the app. Bob, using the matching derived key, decoded video
frames and nonzero inbound audio samples. Dave, using a wrong key, and Erin,
without a key, subscribed but decoded neither. Bob left through Orbit's
authenticated `/api/calls/group/leave` endpoint; the local SFU disconnected
him and the other clients advanced to call epoch 6. Alice and Dave installed
the new media key, and Dave decoded the new audio and video. Bob's still-valid
epoch-5 token rejoined the room, but his old key decoded no epoch-6 video
frames or audio samples. A new token request for Bob returned 403. The
`npm run smoke` run passed all checks.

The same headless browser pass opened the call dialog in incoming, setup, and
connected UI states. It confirmed the dialog's accessible name, all checked
button names, two live status regions, keyboard focus wrap across the 26
visible controls, reduced-motion duration, and mobile/desktop dialog geometry.
The call-state visibility was simulated in the static dialog; this does not
exercise a signed-in call from the app UI and is not a screen-reader test.

This local test covers Orbit token issuance, actual client media, E2EE key
acceptance/rejection, duplicate-frame injection at the subscriber's
pre-decryption transform, leave, and key rotation. It uses a temporary local
LiveKit server and an ephemeral client-only conversation key; it does not
capture media inside the SFU or replace the deployed SFU, network, device, and
accessibility checks below. The room token is a five-minute bearer credential:
LiveKit still accepts it after `/leave`
removes the participant, so a removed client can briefly rejoin the room and
observe room presence or send ciphertext. The call-epoch media key prevents
that token from decrypting new media; immediate token revocation would require
an SFU authorization or room-lifecycle change.

## Local responsive UI check

On 2026-11-26, the local app shell and Settings dialog were reviewed in a
browser at 360×780 and 1440×900. The page had no horizontal overflow at either
size. At 360px, the Settings tab row measured 59px high and the selected panel
scrolls within the dialog; at desktop width, the dialog remained centered.
This check covers the app shell and Settings geometry only. It is not a call
flow, assistive-technology, or physical-device pass.

The current call automation uses headless Chromium. An attempt to launch the
installed Playwright Firefox 1555 build failed before opening a page with
`Couldn't load XPCOM`; reinstalling the Playwright browser did not fix its
launch. No Firefox call result is recorded. Safari has not yet had a call-flow
run, so the desktop browser matrix remains open.

## Signed-in one-to-one and group browser calls

On 2026-11-27, `SMOKE_PORT=3266 SMOKE_CALL_APP_BROWSER=1 npm run smoke` passed
in headless Chrome. Two isolated browser contexts signed into disposable Orbit
accounts, provisioned identity and signing keys from their passwords, opened
the same DM, and shared its encrypted conversation key. The clients completed
voice and video calls through device preflight, signed invitation, ring,
answer, and hangup. Both reported the encrypted connected state; the latest
run rendered remote camera video at 640×360 on both clients, and the test
observed the `ORB1` media envelope on both video transforms. It requested
1280×720 camera capture and the camera toggle worked. During video, the probe replaced
the caller's camera sender track with a fake 1280×720 display track, confirmed
both remote videos kept rendering, restored the original camera track, and
verified the presenter layout. The browser reported no page errors. The Chrome
VP8 path keeps its 3-byte
delta-frame prefix or 10-byte keyframe prefix visible to the packetizer and
authenticates that prefix as AES-GCM additional data; the remaining encoded
frame bytes are encrypted. In the same probe, a two-member group video call
started through the app, the second member requested admission, the owner
admitted them through the waiting room, and both clients rendered 640×360 and
320×180 encrypted mesh video. Both group video transforms emitted the
encrypted media envelope and the call ended cleanly. Group spotlight and
presenter states were exercised in the call UI. The probe stubs display
capture with a fake local video device; it does not exercise the browser's
screen picker or system audio. It uses fake audio/video devices and localhost
ICE. The attempted 20% packet-loss injection produced zero dropped RTP packets
and does not validate loss, latency, or recovery. It does not validate real
devices, TURN, mobile backgrounding, SFU call UI, other video codecs, or a
screen reader.


The group call browser run caught and fixed a missing participant-tile map in
the mesh path. An intermittent key-input failure exposed an ordering race: the
server admitted a member before the browser finished opening that member's
wrapped call secret, allowing an early signed offer to arrive first. The client
now opens the secret before requesting its media token and defers incoming
signaling until local call setup completes. A second race allowed concurrent
group ICE and SDP signals to reuse sequence numbers; group signaling now uses a
per-call serialized signing and delivery queue. Hangup checks confirm all
captured tracks stop and all mesh peers close. The separate local LiveKit test
remains the evidence for SFU media.

The browser pass caught a real signaling race: ICE candidates and SDP offers
could be signed concurrently with the same per-call sequence. `signCallSignal`
and `signGroupCallSignal` now serialize signing and delivery per call. The
rerun completed without stale signal rejection.

The call tests cover canonical signed group invitations, deterministic wrap
ordering, media key derivation across conversation and call epochs, AES-GCM
frame encryption, tamper/replay rejection, old-epoch rejection, and API-level
mesh/SFU routing, membership, short-lived room-only grants, participant
aliases, signed signaling, knock and admin admission authorization, moderation
authorization, the SFU participant leave/epoch/fresh-admission sequence,
ephemeral call end behavior, and short-call-code formatting. The standard
smoke API sequence verifies that a departing member receives a new call epoch
event and cannot obtain another token without a new admin admission. Without
the optional LiveKit environment variables, it uses fake local credentials
and does not connect to an SFU. The optional local SFU results are recorded
above.
Smoke checks confirm the group identity panel is present and wired to the
client verifier; they do not render or operate it in a browser. The local SFU
tests still do not capture encrypted packets at the server boundary. A media
unit test models a receiver without a key and proves it cannot decrypt that
test frame; it is not proof of the deployed SFU path.

## Call identity verification

One-to-one calls show the peer Identity Planet and short safety-number code.
Group calls provide the same locally derived planet and twelve-digit spoken
code for each current member, with a per-device comparison marker. Pairwise
safety numbers are derived from the two public identity keys and never sent to
the server. The signed-in two-browser probe opens the group comparison on both
clients, confirms each side displays the same code and planet label, saves the
local comparison marker, and checks the active call and identity dialogs at
360×780 and 1440×900. The probe also caught and fixed a mismatch between the
60-digit safety number and a helper that accepted only 40 digits; one-to-one
and group calls now share that helper. It changed one saved local fingerprint,
verified that the UI marked it as changed, and then re-saved the current
comparison. This checks the invalidation path without rotating a real account
key. Automation does not perform the required comparison over another trusted
channel. Browser-level keyboard, screen-reader, actual remote key-change, and
manual two-device checks remain open.

## Earlier direct-token LiveKit media probe

On 2026-11-26, a temporary LiveKit v1.13.11 development server was built from
the upstream source and started locally. Five isolated Chromium participants
used the repository's bundled `livekit-client.js` and E2EE worker. A publisher
sent generated video and a continuous 440 Hz audio track through the SFU.

- A correct-key subscriber decoded both video and audio.
- A participant without a key and one with a wrong key subscribed to the same
  room but decoded no video frames or audio samples.
- A participant with the original key decoded media before rotation. After the
  publisher and current subscriber changed to a fresh 32-byte key, the current
  subscriber continued decoding while the old-key participant stopped after
  the short in-flight media drain.
- The browser run reported no page errors.

This earlier probe used live media through a real local SFU and the production
client bundle and worker, with development tokens minted directly by the
server SDK. The later authenticated media test above extends it through
Orbit's token and admission routes, call-epoch leave flow, and a duplicate
encrypted frame injected at the subscriber's pre-decryption transform. Neither
test inspects the SFU's internal buffers or proves behavior of a deployed
server, so the deployed SFU opacity gate remains open.

## Manual network matrix

Run each row for 1:1, four-person mesh, and five-person SFU. Run 25-person SFU
for join/leave, active-speaker, moderation, bandwidth, and CPU limits. Use a
traffic shaper such as Network Link Conditioner or `tc netem` and record the
exact tool and settings.

| Network case   | Suggested impairment                                               | Expected behavior                                                                                                                                          |
| -------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Baseline       | <50 ms RTT, 0% loss, stable Wi-Fi                                  | Call setup p50 under 2 s direct or under 4 s through TURN; no key or track errors.                                                                         |
| Typical mobile | 80–150 ms RTT, up to 1% loss, 20–30 ms jitter                      | Audio stays usable; video adapts; quality counter changes locally.                                                                                         |
| Constrained    | 250–400 ms RTT, 3–5% loss, 50 ms jitter, 1 Mbps down / 300 kbps up | Call degrades to audio when necessary; UI explains quality; controls remain responsive.                                                                    |
| Severe loss    | 300 ms RTT, 20% loss, 50 ms jitter, 1 Mbps down / 300 kbps up      | Video lowers resolution then frame rate; audio remains usable when possible or switches to audio-only; media recovers within 30 s after impairment clears. |
| Route change   | Wi-Fi to cellular and back during a connected call                 | ICE/room reconnection starts; media returns within 30 s or a clear ended state appears.                                                                    |
| Hard outage    | Drop signaling or media for 10 s, then restore; repeat with >30 s  | First recovers within the 30 s window; second ends cleanly and frees the room.                                                                             |
| TURN-only      | Block UDP and permit TURN/TLS over TCP 443                         | Relay-only call connects; the selected ICE candidate is relay. Test mesh and LiveKit using their respective TURN configuration.                            |

Record setup time, reconnect time, ICE candidate type, audio/video bitrate,
packet loss, RTT, frame rate, CPU, memory, battery impact, and whether the UI
degraded to audio. These counters stay local; do not add message contents,
contact labels, or call audio/video to telemetry.

## Device and lifecycle matrix

| Platform                             | Required runs                                                                                                                                                                                         |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Desktop Chrome, Firefox, and Safari  | 1:1 and SFU call; mic/camera switch; speaker output; screen share and cancellation; PiP; browser close/reopen.                                                                                        |
| Android Chrome                       | Foreground/background/resume; lock screen; Bluetooth headset; audio route; camera flip; Web Push answer/decline.                                                                                      |
| iOS/iPadOS installed Home Screen PWA | Permission grant/denial; foreground/background/lock; push while open/background/closed; answer/decline; Focus; Wi-Fi/cellular; Bluetooth route; camera flip; resume and reconnect. Record OS version. |
| Keyboard and screen reader           | Navigate incoming call and all in-call controls without a pointer; check focus order, labels, pressed state, status announcements, and reduced motion.                                                |

Microphone and camera selectors now remain available during active 1:1 and
group calls. Mesh calls replace the sender track in place, and LiveKit calls
use the room's active-device switch so the existing encrypted sender remains
attached. A device-change event refreshes the available-device list and
announces when a call track has ended. These are implementation changes; the
desktop, Android, iOS, and screen-reader matrix below still needs real-device
evidence.

Verify calls request devices only after the user's explicit action. Verify
leaving, declining, failed startup, page teardown, logout, account switch, and
conversation membership changes stop tracks, close peer connections, clear
call UI, and release the server room. Verify no call media, transcript, or
searchable call history is written to the server.

For after-call follow-up, check captions disabled/enabled, local-only suggestion
generation, editing and dismissal, explicit encrypted Open Loop save, group
call note plus Constellation pin, offline queue/retry, and app lock. The signed-in
browser probe covers offline queue/retry and same-ID delivery, lock dismissal,
keyboard order, forced colors, reduced motion, and a 360×780 viewport. It checks
a page reload while queued but does not terminate and restart the browser
process or cover human screen-reader review. Confirm that no caption or
suggestion is sent before the user saves and that lock or a new call clears
unsaved text. Complete the screen-reader review.

## Live SFU opacity gate

Use a self-hosted LiveKit deployment and at least two independently unlocked
Orbit clients. Capture or instrument media at the SFU ingress and egress. The
test passes only if the SFU cannot decode either audio or video without the
app-derived key, and valid clients can decrypt. Repeat with a wrong key, a
replayed frame, a member joining, and a member leaving. Confirm the next call
epoch works for current members and the removed member cannot decrypt new
frames. Validate the LiveKit token has only the expected room-scoped grants,
short expiry, and pseudonymous participant identity.

The authenticated local probe above hashes frame payloads immediately after
publisher encryption and before subscriber decryption. The hashes matched
across the local SFU for matching-key, wrong-key, and keyless subscribers; only
the matching-key client decoded audio and video. A duplicate encrypted audio
frame and video frame injected into the valid-key subscriber's pre-decryption
stream produced no duplicate plaintext. The probe also covers the token route,
room presence, leave, and call-epoch rotation. It demonstrates client-boundary
opacity across a running local SFU, but does not inspect the server's internal
memory. Repeat these checks against the deployed SFU before closing that gate.

## Exit criteria

- All automated checks pass.
- LiveKit ingress/egress opacity and join/leave key rotation pass on a real
  server.
- Network matrix meets the setup and 30-second recovery targets.
- Desktop, Android, and iOS PWA lifecycle and device controls pass.
- Incoming push actions, keyboard support, and screen-reader announcements
  pass on supported configurations.
- One-to-one and group call identity planets and safety codes match across
  both clients, and a changed identity key invalidates the local verified state.
- Hearth drop-in sessions pass their device, reconnect, server restart, and
  membership-rotation checks. The group header provides a stable logical
  Hearth entry point; an active empty session expires after 24 hours, and a
  server restart closes active sessions.
- The after-call card passes its privacy, accessibility, and lifecycle checks.
- Operators document TURN/TLS 443 and LiveKit network configuration.

Phase 5 is not complete until these checks have recorded evidence. The Knock
lobby and authenticated admin admission are implemented and API-tested; their
visual and device review remains in the matrix above. Active-speaker selection
uses LiveKit events in SFU calls and local inbound audio levels in mesh calls;
manual validation remains open. Moderator mute/unmute is available for SFU
tracks only. Hearth uses a signed, group-key-epoch-bound call secret, audio-only
media, no ringing, and group-scoped presence. The after-call follow-up card
uses on-device suggestions and explicit encrypted saves. Device, network, and
accessibility evidence remains outstanding for both.
See [ADR-005](ADR-005-group-calls-sfu.md).
