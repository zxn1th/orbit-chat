# Phase 6 — Calm polish and accessibility QA

**Status (2026-11-28):** The local comfort controls, first-run guide, settling
message arrival, per-chat accent and pattern, and source-size guardrails are
implemented. Sound and vibration remain off until selected. Unit and static
budget checks pass. The full accessibility, screen-reader, physical-device,
Android performance, and 10,000-message frame-rate audits remain manual gates.

## Data boundaries

| Feature                                                         | Server can see                                                                                 | Server must not see                                                                     |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Reading size, spacing, direction and transliteration preference | No preference data; the normal authenticated session                                           | Reading choices, drafts, or transliteration previews                                    |
| Hindi suggestion preview                                        | A message only after the user chooses to send it, inside the normal encrypted message envelope | Keyboard contents while typing, suggestion text, or a local search of composer contents |
| Per-chat accent and pattern, sound and haptics                  | No preference data; ordinary message and membership metadata are unchanged                     | Private ring labels, local appearance choices, or which cue was played                  |
| Message arrival settle                                          | Existing new-message routing and timing                                                        | Animation state or decrypted message text                                               |
| First-run guide                                                 | The existing Recovery Key status request on app load and when the Trust panel is opened        | Theme choice, guide dismissal, or the user's completion state                           |
| Performance guardrails                                          | CI reads asset file sizes and test results                                                     | Runtime content or user-performance telemetry                                           |

## Implementation and comparison

The global palette continues to apply through shared app tokens. Per-chat Rose,
Lavender, Sage, Tide and Amber accents plus two low-contrast patterns are
stored per account in this browser. Message text can scale to 145%, use wider
spacing, and follow automatic, left-to-right or right-to-left direction. The
optional Hindi phonetic helper shows a preview; the user must choose **Use
suggestion**, and can still edit the result before sending. It uses a small
local transliteration table and no remote font or keyboard service.

Incoming messages use a short CSS settle animation. Reduced-motion settings
and `prefers-reduced-motion` disable it. Soft sound and per-ring vibration run
only while the app is visible and are off by default. A short synthesized tone
uses the Web Audio API; no audio file or third-party asset is fetched.

**Nearest competitors:** WhatsApp offers chat wallpapers and keyboard IMEs
such as Gboard offer transliteration. Orbit keeps per-chat styling and input
preferences on the device, previews a transliteration before use, and does not
share the style with contacts or send typing to a translation service. The
global theme remains consistent across the entire Orbit interface.

## Automated checks

```sh
node scripts/delight-core-test.js
node scripts/performance-budget-test.js
npm run check
npm run lint
npm run format:check
npm run test:all
```

The size guardrails currently cover `public/app.js` (600 KiB),
`public/liquid-glass.css` (150 KiB), and `public/livekit-client.js` (700 KiB),
plus a combined 1,400 KiB budget and the existing 100-message cursor page.
These are uncompressed source-size and pagination checks. They do **not** prove
interactive-under-two-seconds on a mid-range Android phone or 60 fps with
10,000 messages. Message history is paginated, but the visible list is not
virtualized.

## Manual QA script

1. Open a new account at 360 × 780. From the welcome surface choose **Choose a
   theme**. Confirm the guide and settings fit without horizontal scrolling or
   hiding the primary action. Repeat at 1440 × 900.
2. Open a direct chat, then **Settings → Personalization → Per-chat colour and
   background**. Choose Rose and Soft orbit; switch away and return. Confirm
   only that chat changes. Repeat with a group and Fine grid.
3. Open **Reading and input**. Increase message size to 145%, select Open
   spacing, and read Arabic and mixed Latin/Arabic text. Try a 360 px viewport
   with the keyboard open. Reset direction to Automatic and confirm the app
   chrome and composer remain usable.
4. Set Hindi phonetic suggestions to Hindi and type `namaste`. Confirm the
   suggestion appears but is not sent. Choose **Use suggestion**, edit it, and
   send only after pressing Send. Try ordinary English and Hindi script.
5. Keep sound and vibration off and receive a message; no cue should play.
   Enable Soft chime and Core vibration, press **Preview selected cues**, and
   confirm the app provides the selected cue where the browser and device
   support it. Set Distant to Off and verify that ring remains quiet.
6. With reduced motion enabled in the operating system, receive a message.
   Confirm there is no arrival motion. Repeat with Motion set to Off.
7. Navigate settings and the message composer using only Tab, Shift+Tab,
   arrows, Enter and Escape. Check focus visibility, 44 px target sizes for
  primary actions, and live-region announcements with VoiceOver or NVDA. The
  message log should announce newly added messages, while opening a chat and
  loading older history should stay quiet.
8. Store a Recovery Key through the first-run guide, then dismiss the guide.
   Reload and confirm it remains dismissed for this account and the theme,
   reading options and per-chat style remain in this browser.

## Self-critique and fixes

1. **Phonetic transliteration can guess the wrong Hindi spelling.** Suggestions
   stay optional and editable; tests cover common words and punctuation. It is
   a lightweight helper, not a full Hindi IME.
2. **An incoming sound or vibration can still interrupt someone.** Both are
   off by default, ring-specific vibration defaults to Off for Distant, and
   cues are restricted to a visible app window.
3. **Some browsers do not allow vibration or background audio.** The controls
   are optional, preview happens from a user click, and unsupported behavior
   does not block receiving or reading messages.
4. **Per-chat styling and reading preferences do not sync to linked devices.**
   The UI says they are saved in this browser, and no server preference field
   was added.
5. **Text scale and `dir=rtl` do not replace a full language-specific layout or
   screen-reader review.** Message text has an independent direction, layout
   remains responsive, and actual screen-reader and device checks stay on the
   release checklist instead of being described as passed.

## Deferred Tier C work

This release keeps the chat surface restrained. Swipe-to-reply, a radial
message menu, command palette and slash commands, collections/stars, message
snoozing, sealed messages, anniversaries, smart-paste link cleanup, and
encrypted export are not included. They need their own interaction and privacy
design and should not appear as completed in the product status table.
