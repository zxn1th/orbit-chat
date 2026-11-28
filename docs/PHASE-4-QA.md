# Phase 4 manual QA

Run this after signing in with at least three test accounts: a group owner, a
regular group member, and a connected account that is not yet in the group.
Set up E2EE for each account. Use disposable test data.

## Metadata boundary

| Server sees | Server must not see |
| --- | --- |
| Conversation and member IDs, group title, roles, invite status, current key epoch, message IDs/order/timing/size, and opaque ciphertext | Search terms/results, local loop suggestions, decision summaries, Constellation entries, Moon text, poll/event content, votes, RSVP, approximate coordinates and private device labels |

## Desktop pass at 1440 px

1. Open a group and confirm the chat header shows the small group actions for
   Decisions, Board, Group, Poll and Event without covering the title or
   connection state.
2. In a normal message, type a word that could be a commitment. Confirm any
   loop suggestion is local and creates nothing until **Create an open loop**
   is selected. Assign it to a member, add a due time, and confirm the assignee
   or creator can complete it.
3. Open a message action menu and choose **Mark as decision**. Open **Decisions**,
   select the entry and confirm it returns to the source message. Index full
   group history and confirm older decisions appear.
4. Open **Board**, pin a message and a decision from their actions menus, and
   confirm each source link opens the original. Unpin one item and confirm it
   disappears after the encrypted operation arrives. Index older history and
   confirm older pins rebuild from the signed operation log.
5. Start a Moon from a message. Add two replies and confirm the main timeline
   contains only the Moon card. Reopen it, promote it to a new group with one
   connected member, and confirm the new group has a context message and
   attributed reply copies. Confirm the source Moon remains in the original
   group. The new copies should be authored by the promoter.
6. Create a poll with two options and one allowed vote. Vote, reload, and check
   counts. Create an event at a known time and confirm it displays in the
   current browser's time zone. RSVP and, when permission is available, share
   approximate location. Confirm the UI says it is rounded and hidden after 30
   minutes, and that a recipient may retain what they saw.
7. Open **Group** settings. Promote a member to admin, transfer ownership to
   them, transfer it back, and confirm ordinary members cannot change roles.
   Enable announcement-only mode and confirm its helper copy says that members
   cannot send replies, reactions, poll votes or RSVPs.
8. Create an invite with approval required. From the connected non-member
   account, open `/join/<token>` and request access. Confirm the account sees
   no group content while pending; a regular member cannot approve; an admin
   can. Confirm the join advances the key epoch and that messages stay blocked
   until current members have new wraps.
9. Turn announcement-only mode off. Type `@` plus a username prefix, use
   Down/Up and Enter, then send. Confirm the member mention is highlighted and
   the UI explains it does not send a notification. An unknown username stays
   ordinary text.
10. Open local Search, choose **Index history**, and search for a known phrase.
    Check conversation, person, ring, date, type and file filters and Warp to a
    date. Lock the app and confirm decrypted search/board details disappear;
    unlock and confirm the encrypted local index remains usable.

## Mobile and accessibility pass at 360 px

1. Repeat message action, Moon reply, poll, event, group settings and invite
   flows at a narrow viewport. Confirm dialogs stay inside the safe area and
   controls do not require horizontal scrolling.
2. Confirm composer and group-dialog controls have 44 px touch targets. Open
   mention suggestions with the software keyboard and select with arrows,
   Enter or Tab; Escape closes the list.
3. Use keyboard-only navigation on desktop. Confirm dialogs label their
   headings, lists, controls and live status; focus stays visible and returns
   to the invoking control when a dialog closes.
4. Enable reduced motion. Confirm message highlights and view transitions do
   not depend on animation to communicate state.

## Empty, offline and lock checks

1. Open Constellation with no pins. Confirm it gives the message-actions path
   and offers **Index older history**.
2. Start indexing, then cancel. Confirm the action stops and already saved
   chunks remain readable.
3. Disconnect the socket, create an encrypted message operation, then
   reconnect. Confirm the operation is queued locally and retries with its
   original client ID.
4. Remove a member. Confirm the removed account cannot fetch current or older
   key wraps, and a current member can prepare the new epoch for every current
   member.
5. Add a new member after an earlier board pin. Confirm the member cannot
   decrypt the earlier epoch and the Board explains that current members must
   re-pin it after the join.

## Automated checks

```bash
npm run test:all
npm run lint
npm run format:check
```

The competitor and scope comparison is in
[ADR-004](ADR-004-local-search-and-collaboration.md). The group's role, invite,
epoch, and message-promotion limits are also recorded there.
