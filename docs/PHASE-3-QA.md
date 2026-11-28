# Phase 3 manual QA

## Review notes

A local browser review on 2026-11-26 at 1088 × 816 checked the desktop glass
workspace, the Orbit Rings empty state, and the settings-panel layout. The
vertical settings tabs changed selection with ArrowDown. This was a desktop
spot check; it does not satisfy the phone, screen-reader, reduced-motion, or
real push-provider checks below.

Run against a disposable HTTPS deployment with two test accounts, at least two
linked devices for one account, and a push provider/VAPID key pair for the Web
Push cases. No real contacts or production database are needed.

## Desktop and mobile layout

- [ ] At 1440 px and 1280 px, the sidebar, chat, and settings use the existing
  restrained liquid-glass tokens; ring colors are accents, not large fills.
- [ ] At 390 px and 360 px, the conversation list, home-view switch, Focus
  control, drift card, composer, Pulse due-time field, and Knock controls fit
  without horizontal page scrolling.
- [ ] Open Settings on a narrow viewport. The settings tab row scrolls
  horizontally, keeps the selected label visible, and does not wrap each tab
  into a narrow column.
- [ ] At 200% browser zoom, controls remain visible, dialog content scrolls,
  and the conversation list can still be opened from the chat view.
- [ ] Check portrait and landscape orientation on a physical phone; confirm
  browser safe areas leave the bottom composer and navigation usable.

## Keyboard, screen reader, and motion

- [ ] Tab from the conversation search through List/Orbit and Focus controls.
  Left/Right and Home/End move through List/Orbit, with a visible focus ring.
- [ ] Open Settings and use Up/Down on desktop or Left/Right on narrow screens;
  Home/End changes the selected settings panel. Escape returns focus to the
  opener.
- [ ] Assign a ring and edit a ring rule using only the keyboard. Labels and
  selected controls are announced correctly by VoiceOver or NVDA.
- [ ] Check the Orbit view with a screen reader. Decorative rings are skipped;
  each planet and contact button announces the person's name and ring.
- [ ] Check Knock cards and reply buttons announce the Knock and the three
  available reply actions without announcing hidden message text twice.
- [ ] Enable `prefers-reduced-motion`. Orbit movement and glass transitions
  stop or become immediate; the layout stays readable.

## Ring behavior and message privacy

- [ ] Change a contact from Distant to Core. The private assignment and rules
  survive reload and appear after unlocking another linked device.
- [ ] Verify the stored `attention_settings.encrypted_blob` does not contain
  ring names, contact labels, or a unique marker placed in the test data.
- [ ] Verify presence and typing obey per-ring rules. Denying presence on one
  linked device hides it for every active session.
- [ ] Verify read receipts require both the device-wide privacy switch and the
  contact's ring receipt rule.
- [ ] Disable calls for one ring, enable Focus, and confirm only allowed ring
  peers can ring the device. Change the rule on a linked device and retry.
- [ ] Set a DM text expiry. After expiry the local device shows the honest
  expired placeholder; the server still stores the encrypted body unless the
  sender separately deletes it for everyone.
- [ ] Enable small-image previews for one ring. Only encrypted images under
  2 MB auto-preview; video/audio/documents remain explicit.

## Pulse, Knock, and Drift

- [ ] Send No reply needed, Reply when free, FYI, and Need answer by. The
  receiver sees the correct quiet chip; the due-time reminder is local.
- [ ] Inspect REST responses, Socket.IO events, database, logs, push payload,
  and provider request body. None contains message text, Pulse text or time,
  contact names, or Knock reasons in plaintext.
- [ ] Send a Knock while Focus is on. The reason decrypts only in the recipient
  client, non-bypass rings queue it quietly, Core can break Focus with a silent
  generic alert, and Yes / In 10 min / Text me each sends only after the user
  presses it.
- [ ] Enable Drift with a one-day interval and backdate a test DM locally. The
  card appears for Core/Close contacts; Not now dismisses locally. It does not
  message the other person until Send a ping is pressed.

## Web Push and digest

- [ ] Without VAPID configuration, the app explains that push is unavailable
  while ordinary in-app messaging remains usable.
- [ ] With VAPID configured, subscribe in a supported desktop browser and a
  supported mobile browser. Verify lock-screen text is generic and tapping it
  opens the conversation without putting message text in the URL.
- [ ] During Focus, deliver a test message and confirm its push is queued
  locally. Turn Focus off; immediate rings release one generic grouped alert.
- [ ] Send Distant messages and confirm only a generic digest is shown after a
  scheduled digest tick. Verify a disabled digest drops queued Distant hints.
- [ ] Sign out and revoke a linked device. Confirm server push subscriptions
  disappear and the old browser no longer receives pushes.
- [ ] Leave the browser closed past a Pulse reminder due time, then reopen.
  The reminder appears locally; verify no automatic reply is sent.

## Required evidence to attach after manual run

Record browser and OS versions, viewport and zoom, screen reader, reduced-motion
setting, push provider, pass/fail for each checklist, and screenshots of any
layout failure. Automated tests do not replace this manual browser/device
coverage.
