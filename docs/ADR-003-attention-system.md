# ADR-003: Private Attention System

**Status:** Accepted; implemented in Phase 3  
**Date:** 2026-11-26

## Context

Orbit needs a calm way to prioritize people without exposing relationship labels
to the server or turning reminders into automatic messages. Notification rules
must work on every linked device, while browser push services still need a
route to the correct device. Message text, Pulse intent, and Knock reasons must
remain end-to-end encrypted.

## Decisions

### Private rings

Each account stores Core, Close, Known, and Distant assignments and rules in a
versioned `oa:v1:` account blob. A random AES-GCM key encrypts the data and is
wrapped to the account's ECDH identity key. Linked devices share that identity
bundle and can open the same blob. The server stores and returns only the
ciphertext. Ring labels and rules stay out of relational columns and logs.

Presence, call-access, and typing decisions are evaluated in the browser. The
client sends ephemeral user-ID allowlists so the server can route those events;
the list reveals which peers are allowed to see a status or ring a device, but
not the names of Orbit's rings. Presence requires every active device session
for an account to allow the viewer. Calls are delivered only to device sockets
that allow the caller. A new socket starts with empty allowlists until the
client publishes its policy.

### Notifications and privacy boundary

The server sends a generic versioned push hint with a conversation ID, sender
ID, and (for a Knock) one coarse `notificationKind` value. It does not add
message bodies, previews, sender names, ring labels, Pulse text, or Knock
reasons. The `web-push` library encrypts the payload using the Web Push content
encryption scheme before the request reaches the push provider. The browser
decrypts that standard Web Push payload before dispatching the service-worker
event; the worker then decrypts the browser-local AES-GCM attention cache to
apply per-ring behavior. Notifications say only “New message waiting.”

The push provider sees the subscription endpoint, the Orbit server's outgoing
request metadata, delivery timing, TTL, and approximate encrypted payload size.
The Orbit server also sees account and conversation membership, subscription
endpoints/keys, message routing IDs and timing, ciphertext sizes, and the
coarse Knock hint. Neither receives message text or ring labels through this
path. The browser may delay or drop background delivery.

| Boundary | Data |
| --- | --- |
| Orbit server stores | Account and conversation membership; opaque account settings blob; push subscription endpoint and browser keys; ordinary message ciphertext and routing metadata. |
| Orbit server processes ephemerally | User-ID allowlists for presence and calls; a Knock-versus-message push hint; generic conversation/sender routing IDs. |
| Push provider receives | Standard encrypted Web Push body, subscription endpoint, TTL, delivery timing, and outgoing request metadata from the Orbit server. |
| Browser decrypts locally | Ring names/rules, notification disposition, Pulse text and due time, Knock reason, and encrypted message content. |
| Must never reach server or provider as plaintext | Message text, reply intent text, due timestamp, Knock reason, contact name, or ring label. |

### Attention behaviors

- Defaults keep calls enabled for all rings for compatibility; users can
  disable calls per ring. Core alone bypasses Focus by default.
- Focus holds non-bypass messages in a browser-local queue. Distant uses a
  generic digest tick scheduled about every 12 hours. The browser can drop or
  delay ticks, so this is best-effort batching rather than a delivery promise.
- Pulse chips and `Need answer by` timestamps travel only inside the encrypted
  message envelope. Due reminders are stored locally and can surface while
  Orbit is open or the next time it opens. They do not send follow-ups.
- Knock reasons use the encrypted `knock` envelope. Yes / In 10 min / Text me
  replies require a user click. Non-bypass Knocks queue quietly during Focus;
  Core can pass Focus using a silent, generic notification.
- Drift uses the local conversation list and local dismissals. It only sends
  “Thinking of you” after the user presses the explicit send button.
- Per-ring text expiry hides plaintext on each device. Server ciphertext can
  remain; the UI says this instead of claiming remote deletion. Group messages,
  attachments, and media are outside this local text timer.
- Small-image auto-preview applies only to encrypted DM images under 2 MB. It
  does not auto-open video, audio, documents, or larger images.

## Differentiation

Signal offers per-chat mute and custom notification settings, and its current
Notification Profiles let users allow people and calls during selected
profiles on Android and Desktop ([Signal notification options](https://support.signal.org/hc/en-us/articles/360043273491-In-App-Notification-Options),
[Signal Notification Profiles](https://support.signal.org/hc/en-us/articles/11314274992282-Notification-Profiles)).
Orbit's product distinction is the account-synced private ring model that also
governs presence, typing, read receipts, call access, local text expiry, image
preview, a concentric Orbit home, and opt-in Drift. This is a product scope
difference, not a claim that Orbit has stronger security, notification
reliability, or maturity than Signal.

## Failure review

1. A crash between changing a rule and syncing it could lose the user's
   preference. The client encrypts a browser-local cache first, marks it dirty,
   and retries the encrypted server write after reconnect/unlock.
2. A second linked device could reveal presence while the first device denies
   it. Presence uses the intersection of active-device allowlists; one denying
   device suppresses the status.
3. The server could accidentally send text through a notification helper.
   `notification-delivery.js` accepts only routing IDs and an optional coarse
   Knock kind; a test passes secret-marker fields and proves none enter the
   server payload or Web Push request body.
4. A stale device could ring during Focus before loading settings. New socket
   allowlists start empty, so calls and presence fail closed until the client
   publishes the local or synced policy.
5. A user could mistake local expiry or a Drift reminder for remote deletion or
   automatic contact. The message placeholder states server ciphertext may
   remain, and Drift is only a reminder until a deliberate send click.

## Verification

`npm run test:all` covers ring-policy defaults and validation, encrypted account
settings across linked devices, call allowlists, notification leakage, push
endpoint validation and sign-out cleanup. `docs/PHASE-3-QA.md` covers browser
checks for desktop, mobile, keyboard, screen-reader, and reduced-motion use.

## Consequences and limits

The server can correlate the people a user allows for presence/calls and can
infer that a message was marked as a Knock from a small push hint. Push delivery
is generic and best-effort. Browser-local reminders and expiry do not execute
while a browser is shut down; they run after the app next opens. A user who
changes rings on one device must unlock that device so it can sync the encrypted
blob. There is no remote ciphertext purge tied to local expiry.
