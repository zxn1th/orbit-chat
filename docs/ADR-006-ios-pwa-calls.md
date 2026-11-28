# ADR-006 — Keep calling in the web app; make iOS limits explicit

**Date:** 2026-11-26  
**Status:** Accepted for Phase 5; physical-device validation pending

## Decision

Keep the current responsive web app and installable PWA as the call client.
Use standard Web Push for generic incoming-call notifications. A notification
may open or focus Orbit and let the user answer or decline after the app
resumes. Do not promise an always-running call, guaranteed ring delivery, or a
native system incoming-call screen from the PWA.

iOS/iPadOS Home Screen web apps support standard Web Push in supported OS
versions, with permission requested after a user action. This covers
best-effort notification delivery, not a guarantee that an active browser media
session remains running when the app is backgrounded or suspended. Feature
detection and real device checks are required. [WebKit: Web Push for web apps
on iOS/iPadOS](https://webkit.org/blog/13878/)

If Orbit later requires an incoming call to wake a terminated iOS app and use
the native system call UI, build a native iOS client around CallKit and
PushKit. Apple's current guidance requires VoIP PushKit calls to be reported
through CallKit; this is a separate product and security boundary, not a
small PWA toggle. [Apple: PushKit VoIP notifications](https://developer.apple.com/documentation/PushKit/responding-to-voip-notifications-from-pushkit) ·
[Apple: Making and receiving VoIP calls](https://developer.apple.com/documentation/callkit/making-and-receiving-voip-calls)

## Current lifecycle

- Request microphone/camera only after an explicit start or answer action.
- Keep the media UI in the foreground. If the browser suspends a session,
  report reconnecting and attempt recovery for up to 30 seconds.
- Group calls leave/end the server-side room during page teardown; the server
  expires rooms with no connected participants after 30 seconds.
- Releasing a call stops media tracks, closes mesh peer connections, clears
  in-memory call key material where the browser API allows it, and disconnects
  the LiveKit room. JavaScript and browser crypto APIs cannot promise physical
  zeroization of every internal buffer.
- Calls do not write media or transcripts to the server. Call history is
  optional, local, and encrypted with the user's local identity key.
- Status and quality updates use the call UI's live status region. Controls
  retain labels and pressed state for keyboard and assistive technology; these
  still require manual screen-reader verification.

## Verification required

Test incoming push and answer/decline with Orbit open, in background, and
closed on an installed iOS PWA and Android/desktop browsers. Test permission
denial, Focus, notification actions, app resume, Wi-Fi/cellular transition,
Bluetooth audio route, camera/microphone selection, screen-share cancellation,
and a 30-second reconnect expiry. Record browser and OS versions; push providers
may delay or drop notifications. No physical iOS or Android call matrix has
been completed yet.

## Consequences

The PWA remains one frontend and avoids carrying native call credentials,
CallKit state, and a second media implementation. Users can receive a standard
push on supported installed web apps, but they must reopen Orbit to establish
media and may miss calls when browser/OS conditions suppress the notification.
The native path is deferred until product requirements justify its separate
implementation and review.
