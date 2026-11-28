# ADR-001: Signed encrypted message operations

**Status:** Accepted and implemented in Phase 1  
**Date:** 2026-11-25

## Context

Orbit stores each message as an opaque `e2:v1:` AES-GCM string. That format
does not distinguish text, replies, edits, reactions, deletion, or receipts.
The existing account identity key is ECDH-only and must not be reused for
signatures.

## Decision

Keep `e2:v1:`, `cw:v1:`, `om:v1:`, and `orbit-attach-v1` readable and unchanged.
New typed message operations use `e2:v2:` followed by base64 of a fresh
AES-GCM frame under the existing conversation key. The encrypted JSON shape is
`{v,t,id,ref,ts,sig,body}`. `t` is a fixed operation name; `id` is a random
client-generated UUID; `ref` is an optional client message ID; and `ts` is a
client timestamp. Text and operation data stay inside `body`.

The client signs a canonical tuple of version, type, ID, reference, timestamp,
authenticated account ID, and body using a **separate ECDSA P-256 key**. The
private signing key is wrapped with the existing password-derived wrapping key
and never sent unwrapped. WebCrypto performs key generation, signing, and
verification. The server stores and serves the public signing key alongside
the existing account key material. It does not vouch for identity: clients have
no transparency log or independently verified safety number yet.

Edits and reactions are encrypted append-only operations. Clients fold them
over the original event stream and verify the signer against the original
author before applying an edit or delete. Delete-for-everyone removes the
target ciphertext and attachment chunks from server storage, leaves a
tombstone row, and broadcasts only the deleted row ID. A bounded 10-second
undo window is enforced by the server. Clients state that copies already seen
or copied may remain.

Drafts are encrypted locally under the conversation key and kept in this
browser. If a conversation has no local encryption key, its draft is not
persisted. Read receipts are encrypted control envelopes. Their event type and
reference remain hidden from the server, though ordinary sender, conversation,
size, and timing metadata remain visible.

History supports both backward and forward row-ID cursors. After a Socket.IO
reconnect, the client fetches pages after its highest loaded row ID, dedupes
them against live events, and preserves the user’s scroll position. The offline
outbox stores only signed `e2:v2:` ciphertext, encrypts the queue again under
the conversation key for browser storage, and retries each stable client ID
until the server acknowledges it. Plaintext fallback messages are never queued.

## Metadata boundary

| Boundary | Data |
| --- | --- |
| Server sees | Authenticated sender, conversation, delivery time, encrypted body size, random idempotency UUID, pagination cursors, and the target row ID on an explicit delete request. |
| Server must not see | Message type, text, reply/edit/reaction/receipt reference, reaction value, receipt state, or draft contents. |
| Stored in this browser | Drafts and outbox entries are encrypted with the conversation key; outbox entries contain only signed v2 ciphertext and stable retry IDs. |

The random idempotency UUID is necessary to make retries safe and contains no
semantic message data. The delete route exposes a database row ID so the server
can remove the requested ciphertext; this metadata is documented rather than
claimed away.

## Compatibility and limits

New clients continue decrypting `e2:v1:` bodies. The server continues accepting
legacy `e2:v1:` writes from old clients. Old clients do not understand `e2:v2:`
and will display it as an unsupported encrypted body; they must not be told
that new message operations are backwards-readable. No existing encryption
format, attachment format, or account identity key is repurposed.

Signatures provide author-key consistency among clients that share the same
public-key directory. They do not prevent a malicious server from substituting
that directory, and they are not identity verification. This design does not
claim forward secrecy or a Double Ratchet; recommend an audited protocol
library before adding either property.

## Validation

- Crypto tests cover ECDSA key separation, sign/verify, wrong-author rejection,
  tamper rejection, e2:v2 round trips, and unchanged e2:v1 decryption. A frozen
  pre-v2 client fixture proves old and new clients can read v1 bodies; the
  security suite sends a pre-v2 AES-GCM body through the current server and
  asserts the stored bytes are unchanged. Message-core tests cover reaction
  toggles, author-only edits/deletes, monotonic receipt state, pending edit
  ordering, receipt batch bounds, and outbox validation/deduplication. The
  security suite verifies browser-local outbox encryption and conversation
  binding. Integration tests cover idempotent retries, delete authorization,
  successful and expired undo windows, tombstones, and forward-cursor gap
  pagination.

## Product distinction and self-critique

Signal offers replies, reactions, edits, deletion, and read receipts. Orbit's
implementation differs by storing these interactions as signed, encrypted
operations with client-generated IDs, plus same-browser encrypted drafts.
Receipts are opt-in until Orbit Rings adds per-ring rules. This phase does not
claim feature parity with Signal's maturity or security review.

1. **An old client cannot render a new v2 envelope.** Keep v1 history readable,
   preserve server acceptance of v1 writes, and state this upgrade boundary in
   the README and client-facing status documentation.
2. **A server could substitute a signing key.** Keep signatures separate from
   ECDH, publish no identity-verification claim, and record key transparency
   and safety numbers as later trust work.
3. **Users may confuse deletion with recall.** The confirmation says copies
   already seen cannot be recalled; deletion removes server ciphertext and
   attachments and leaves a visible tombstone.
4. **A long conversation could flood receipt limits, or a delayed delivery
   state could overwrite Seen.** Batch encrypted receipt references in groups
   of 40, keep receipts off by default, and only advance Delivered to Seen.
5. **A queued message could be mistaken for synced history, or an edit could
   beat its original during decryption.** Keep drafts and queued ciphertext
   encrypted on this browser, label queued delivery as local, and queue signed
   operations until the original message has verified.

## Manual QA

1. Create two accounts, connect them, and open the same DM in two browsers.
2. Send a message and a reply; use the quote chip to jump back to the original.
3. Open the reaction picker from both browsers, try a quick reaction and a custom
   emoji, then click your reaction chip to toggle it off. Use Tab/Enter to check
   the picker and confirm its status message is announced.
4. Edit an authored message and expand **Edited · view history**.
5. Delete an authored message and confirm the other browser shows a tombstone.
6. Send another message, choose **Undo** within ten seconds, then repeat after
   ten seconds and confirm the undo control expires.
7. Turn on receipts in **Settings → Privacy**, send a message, and confirm
   Sent/Delivered/Seen updates; turn receipts off and confirm no new receipt is
   sent.
8. Type a draft and reply context, switch conversations, return, and confirm
   both restore on the same browser. Check local storage contains only `od:v1:`
   ciphertext for the draft key.
9. Disable the network, queue an encrypted message, and confirm it clears from
   the composer with a local queued status. While still offline, confirm local
   storage holds `ol:v1:` ciphertext; reconnect and confirm the message is sent
   once and the queued entry is removed.
10. Repeat keyboard-only at 360 px and 1440 px, including Tab/Enter on message
   menus, the reaction picker, reply, edit dialog, and the undo button. Respect
   reduced motion.
