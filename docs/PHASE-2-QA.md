# Phase 2 Trust Core QA

Use a disposable account and test contacts on a non-production server. Never
paste a real Recovery Key, contact share, password, or QR link into a ticket,
screenshot, or test report. Clear the disposable accounts and test profile
after the run.

## Clean-browser Recovery Key drill

1. In browser profile A, register a disposable account and finish first sign-in.
2. Create a direct conversation and send a unique test message. Confirm the
   other test account can read it.
3. Open **Settings → Trust → Create Recovery Key**. Store the phrase offline
   for the duration of the test, confirm the requested words, and verify the
   dialog clears the phrase after confirmation.
4. Sign out. In a separate, clean browser profile B, select **Recover with
   Recovery Key** from the sign-in screen.
5. Enter the disposable username and phrase, complete recovery with a new
   password, then sign in and unlock the encrypted identity.
6. Open the existing conversation and verify the original message decrypts.
   This confirms recovery of prior encrypted history rather than only account
   sign-in. Destroy the temporary phrase and test account when finished.
7. Repeat with a mistyped word and with a second submission of the same
   recovery challenge. Both must fail without replacing the account keys.

## Contact recovery

1. Create three separate test DMs and compare each contact's safety number over
   a trusted, independent channel. Mark each number verified on the recovery
   account.
2. Open **Settings → Trust → Create contact shares**. Enter the test Recovery
   Key and select three different verified contacts.
3. Confirm the three unique shares arrive as encrypted messages and that the
   server response contains only ciphertext. Confirm a partial delivery has a
   retry path that reuses the same share set.
4. Use two separate shares in the clean-browser recovery form and confirm the
   old history opens. Try one share and two copies of the same share; both must
   fail.

## Device, passkey, and safety-number checks

1. In **Settings → Trust → Link a device**, scan the short-lived QR code from a
   second test browser. Compare the pairing number on both devices, approve on
   the trusted device, and confirm existing encrypted history opens on the
   linked device.
2. Revoke the linked session from **Devices**. Confirm its session and live
   socket are disconnected. Treat any already-copied keys as still accessible
   on that device.
3. Add a passkey with the test account password and the browser's platform
   authenticator prompt. Sign out and use the passkey to sign in. Confirm the
   encrypted identity still asks for the account password or a linked-device
   transfer. Remove the passkey after the check.
4. Open safety numbers from a direct conversation and compare through a
   separate trusted channel. Verify the numbers, then rotate a test identity
   key and confirm the old verified state no longer appears.

## Lock, privacy, accessibility, and layout

1. Set auto-lock to one minute. Leave the browser idle until it locks, then
   confirm decrypted message content and active previews are cleared. Unlock
   with the account password and confirm the saved draft and encrypted history
   return. Repeat with **Lock Orbit now**.
2. Open the privacy dashboard and confirm it shows account and activity
   metadata. Inspect the response and verify it contains no message bodies,
   attachment plaintext, private keys, session cookies, or credentials.
3. At 1440 px and 360 px viewport widths, check settings, Trust cards, dialogs,
   navigation, and the fixed Done action for clipping or horizontal overflow.
   Test reduced motion with the OS preference enabled and with motion set to
   Off.
4. With a keyboard, open Settings, move through tabs with the orientation's
   arrow keys, Home, and End, and confirm focus and selected-panel state stay
   aligned. Tab through the panel and close with the visible Done control.
5. With VoiceOver or another screen reader, verify the dialog title, tablist
   orientation, selected tab, panel label, status updates, and dialog close
   control are announced. Record platform and browser versions.

## Observed run in this repository

- The automated clean-browser restore drill, 2-of-3 reconstruction, wrong-key
  rejection, threshold rejection, tamper rejection, key-change invalidation,
  WebAuthn option binding, device-link expiry/replay checks, session revocation,
  app-lock lifecycle, and privacy-report response-shape checks pass in
  `npm run test:all`.
- Manual visual and keyboard review used Safari with a disposable local
  account. Desktop Settings and Trust content were inspected, keyboard focus
  was followed through the controls, and manual lock/unlock was exercised.
- Safari's accessibility snapshot reported the settings dialog, tab group,
  selected tab, and keyboard focus, but omitted the visible Trust panel
  descendants. A focus ring reached the inactivity selector; VoiceOver
  announcements still need direct platform verification.
- The narrow layout was inspected using Safari page zoom as a responsive
  viewport simulation. It is not a physical mobile-device check.
- VoiceOver, a physical iOS/Android device, contact-to-contact recovery
  delivery, and a real platform-authenticator ceremony were not exercised in
  this run. Complete those checks before a production release.
