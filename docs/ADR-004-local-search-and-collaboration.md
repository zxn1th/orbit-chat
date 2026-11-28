# ADR-004: Keep memory and group collaboration on the encrypted client

**Date:** 2026-11-26  
**Status:** Accepted and implemented for Phase 4, with limits below

## Decisions

Search begins only when the user asks to index history. The browser verifies
and decrypts existing ciphertext, then stores searchable chunks encrypted with
the account identity key in IndexedDB. Search text, results, private-ring
filters and Warp navigation stay in browser memory. A linked device builds its
own index.

Open-loop suggestions are conservative local rules. They remain on the device
until a user reviews and creates an encrypted loop. The assignee and due time
are encrypted; the server cannot enforce the compliant client's completion
rule.

Decision markers and Constellation pins are signed encrypted message envelopes.
Constellation is a small board projected from those add/remove operations and
the local index. Each item points back to its source message. It adds no
plaintext board endpoint or server table. New members cannot decrypt pins from
older key epochs; the board asks the group to re-pin older items after a join.

Moons store their create marker and replies as encrypted signed messages in the
same group. Replies stay out of the main timeline. Promoting a Moon creates a
new group chosen from the user's connected contacts, then copies the context
and verified replies as new encrypted messages. The promoter authors those
copies; original display names and times are included as text, not preserved
as original signatures. The original Moon stays in its group.

Polls, votes, events and RSVP updates are encrypted message types. Event times
are stored in UTC and displayed in each viewer's time zone. Optional location
shares are rounded to about 1 km and hidden by compliant clients after 30
minutes. A recipient may already have copied or remembered a location.

Group roles are owner, admin and member. The server enforces role changes,
ownership transfer, member removal and announcement-only posting. A group
invite is a one-use seven-day link; admin approval is on by default. A new
member must have an accepted connection with a current group member and an
encryption key. Every member addition and removal advances the group key
epoch. New-epoch wraps must cover the current roster exactly; old wraps remain
available to current members for reading history, while removed members lose
the key API. This is an epoch scheme, not MLS or a Double Ratchet.

Private member labels are identity-key encrypted in browser local storage and
stay on that device. Group mentions autocomplete usernames and highlight them
in messages; they do not create mention notifications.

## Metadata boundary

| Area | Server sees | Server must not see |
| --- | --- | --- |
| Search and loops | History reads and timing; IDs, sender, timestamps, sizes; ciphertext for loops after user confirmation | Query, index contents, search results, filters, local suggestions, loop meaning, assignee or due time |
| Decision Log and Constellation | A normal encrypted message row, sender, conversation, epoch, size and time | Decision/pin action, label, item type, source reference or board projection |
| Moons | Encrypted rows, message order and conversation membership | Moon title, parent text, replies, promotion content |
| Polls and events | Encrypted envelope size, sender, conversation and time | Question, options, votes, RSVP, event name, description or location |
| Group membership | Group title, member IDs, roles, invite token/status, join/removal timing and current epoch | Message content, per-device private labels, mention text or board/poll semantics |

The server already stores message ciphertext and message metadata. Indexing
adds ordinary history reads only when requested. New group key wraps are
ciphertext addressed to member public keys; the server still sees the member
IDs and epoch they belong to.

## Competitor check

| Orbit feature | Nearest product feature | Orbit's difference and honest assessment |
| --- | --- | --- |
| Local search | Signal's in-conversation search shortcut | Orbit offers an opt-in identity-encrypted local index with ring, file, type and date filters. It is per device and must be rebuilt; this is a different storage boundary, not a claim that Signal search is unsafe. |
| Group roles, invites, mentions and announcement mode | [Signal groups](https://support.signal.org/hc/en-us/articles/360007319331-Group-chats) | The feature set is mostly table stakes. Orbit gates invite requests on an existing connection and exposes explicit server-enforced key epochs. It is narrower in maturity and does not claim to outperform Signal's group protocol. |
| Constellation | [Signal pinned messages](https://support.signal.org/hc/en-us/articles/10270961459226-Signal-Pinned-Messages) and [Slack Lists](https://slack.com/help/articles/27452748828179-Use-Lists-in-Slack) | Orbit pins existing messages, files, links, decisions, loops, polls and events into one source-linked board using encrypted add/remove operations. It is much lighter than Slack Lists and has no custom fields, views or task workflow. |
| Moons | [Discord Threads](https://support.discord.com/hc/en-us/articles/4403205878423-Threads-FAQ) | A Moon is attached to one message, keeps replies out of the timeline and can be copied into a new group. Promotion re-encrypts the copy and displays the original author/time as text; it is not a cryptographic move of the original thread. |
| Polls and events | [Signal Polls](https://support.signal.org/hc/en-us/articles/9971667844506-Signal-Polls) and [WhatsApp community events](https://faq.whatsapp.com/495856382464992) | Orbit carries these as signed encrypted messages and adds time-zone display plus an optional approximate location share. Poll close-time enforcement and location expiry are client-side limits. These are useful basics, not unique features. |
| Open Loops | [Slack reminders](https://slack.com/help/articles/208423427-Set-a-reminder-Set-a-reminder) | Orbit proposes a possible commitment locally and requires explicit confirmation before creating an encrypted loop. It has no server AI, automatic reminder or team task manager. |

## Limits and risks

- Search indexes, private labels and board projections are local to a browser.
  A user must reindex on another device; stale or incomplete indexes have an
  explicit reindex path.
- The first Constellation view includes loaded and indexed history only.
  Index older history to discover earlier board operations. Pins from an old
  key epoch are unavailable to a later group member unless someone re-pins the
  source after the join.
- A new key epoch pauses encrypted posting until an active owner/admin prepares
  wraps for every current member. If no admin device is active, members wait.
- Announcement-only mode blocks every member's encrypted send operation, not
  only plain text. Members also cannot send reactions, poll votes or RSVPs
  while it is on.
- Role and loop permissions are enforced by the server only where the server
  can see the role/membership. Encrypted loop assignment and completion remain
  client policy.
- Moon promotion verifies readable history before copying, but copies are new
  messages authored by the promoter. It stops above 200 replies rather than
  silently producing a partial group.
- Poll deadlines and event-location expiry cannot be enforced by a server that
  cannot decrypt the envelope. Participants may retain a location after the
  client hides it.
- Group titles, memberships, roles, epochs and invite status are server
  metadata. Group labels are encrypted per device and do not sync.
- IndexedDB quota, browser storage policy and device loss can remove the local
  search index. There is no server-side plaintext fallback.

## Five failure cases and mitigations

1. **Search or Constellation looks empty.** The UI says what is loaded and has
   an explicit older-history indexing action; failed/unreadable history is
   reported rather than treated as a complete index.
2. **A new member cannot read old pins or history.** The member-add flow
   advances the epoch without giving the new member old wraps, and the board
   asks current members to re-pin relevant items.
3. **A group appears frozen after membership changes.** The server refuses
   stale key epochs; the active admin refreshes and rotates automatically,
   while the UI reports when key setup is pending. An admin device may still
   need to come online.
4. **A mention is mistaken for a notification.** The composer says mentions
   only highlight a username; no targeted notification is sent. Local member
   labels also say that they stay on this device.
5. **A promoted Moon is mistaken for an original conversation.** The form says
   it copies the branch; each copied reply includes its original author and
   time as text, and the original Moon remains in the source group.

## Verification

- `scripts/local-search-test.js`: text normalization, filters, types, date
  navigation and local loop rules.
- `scripts/collaboration-core-test.js`: poll validation, time zones, RSVP and
  approximate location expiry behavior.
- `scripts/constellation-core-test.js`: deterministic add/remove operation
  projection.
- `scripts/crypto-core-test.js`: signed envelope and key-epoch compatibility.
- `scripts/security-test.js`: approval gate, ownership transfer, announcement
  restriction, epoch rotations, removed-member isolation and stale-epoch
  rejection.
- `scripts/smoke-test.js`: same-origin scripts, group UI, mention keyboard
  controls, Constellation, Moon promotion and collaboration surfaces.
- `docs/PHASE-4-QA.md`: manual desktop, mobile, keyboard, empty/offline and
  reduced-motion checklist.
