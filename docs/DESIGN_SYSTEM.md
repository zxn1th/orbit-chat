# Orbital Glass design system

**Status:** Phase 0 specification. This document describes the current glass
foundation and the target behavior; planned patterns are not claims that those
features already ship.

## Product and design rules

Orbit is a calm, private messenger for people the user chooses to keep close.
The nearest competitor for the proposed relationship rings is Signal's
per-conversation notification controls. Orbit's intended difference is that a
private, user-chosen ring can coordinate attention, presence, receipts, calls,
and file behavior without exposing a social rank to the contact. Do not build
the system if those controls cannot stay private and understandable.

Prioritize, in order: user-chosen closeness; calm defaults; privacy by
construction; accurate security language; a clear reason for each feature;
careful empty, loading, offline, and error states; fast offline-friendly
behavior; and accessible international text and controls. No streaks, guilt,
fake urgency, public feeds, or algorithmic relationship ranking.

## Surface and spacing tokens

Use a 4 px spacing grid. Existing CSS variables in
`public/liquid-glass.css` and `public/app.js` are the source for current theme
colors and material settings. New components should consume those variables
instead of introducing one-off colors.

| Token | Use |
| --- | --- |
| Space | Background atmosphere, wallpaper, and ambient light; keep decoration behind content and low contrast. |
| Ring | Conversation panels, sheets, navigation, and grouped settings; use a consistent border and medium blur. |
| Object | Messages, planets, controls, and cards; maintain readable contrast and a clear focus outline. |
| `--bg`, `--panel`, `--panel2` | Page, container, and raised surface colors. |
| `--text`, `--muted`, `--line` | Primary text, supporting text, and boundaries. Muted text must remain readable. |
| `--accent`, `--green`, `--danger` | Action, success, and error states; pair each with text or an icon. |
| `--glass-blur`, `--surface-alpha`, `--glass-shadow` | Shared material controls; reduce blur on touch devices and never rely on blur for contrast. |
| `--motion-duration` | Current theme transition timing. New motion should stay between 120 and 240 ms and have a reduced-motion equivalent. |

The current app provides eleven dark palettes: Midnight, Arctic, Aurora,
Lavender, Rose, Obsidian, Solar, Sage Garden, Ember Glow, Tidepool, and Dawn.
Every palette must populate the same semantic token set. A theme change updates
all app surfaces and the browser chrome color from those tokens. The style
guide's light appearance is a design preview, not a claim that the application
currently ships a light theme.

The visual direction is quiet, premium glass. Keep panel colors close to the
background, use one muted palette accent for actions and selection, and reserve
strong color for status meaning. Default blur and glow stay low; borders and
shadows define depth without bright outlines, luminous buttons, or large
colored blooms. Desktop panes and mobile sheets share the same restraint, with
clear spacing and touch targets retained.

## Type, icons, and international text

Use a system stack and no remote fonts:

```css
font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI",
  "Noto Sans", "Noto Sans Arabic", "Noto Sans Hebrew",
  "Noto Sans Devanagari", sans-serif;
```

Target a documented scale of 12, 14, 16, 20, 24, and 32 px with line height
near 1.5 for message text. Allow browser zoom and large text to reflow without
clipping. Set direction from content or user preference; use logical CSS
properties and test Arabic, Hebrew, Devanagari, CJK, emoji, mixed-direction
messages, and long unbroken strings. Icons must have a visible label or an
accessible name and must not carry meaning by color alone.

## Relationship rings

These are target tokens for a later phase, not current account settings:

| Ring | Target color | Redundant shape / label |
| --- | --- | --- |
| Core | Warm gold | Filled center mark; label “Core” |
| Close | Teal | Double ring; label “Close” |
| Known | Blue | Single ring; label “Known” |
| Distant | Slate | Dashed ring; label “Distant” |

Always show a text label in settings and accessible names in Orbit view. A
contact cannot see their own ring assignment. A ring is never inferred or
changed without explicit confirmation. Verify contrast for each foreground and
theme combination before implementation; the color names above are not a
contrast certification.

## Motion and feedback

Use short, restrained transitions. The current app supports system motion,
subtle motion, and off, and honors `prefers-reduced-motion`. Every new motion
must preserve the same information and action when movement is disabled.
Reserve spring-like settling for an arrival or selection; avoid perpetual
motion, pulsing unread counts, or motion that implies urgency. Sound and haptic
feedback are off by default and never replace a visual or screen-reader signal.

## Component contract

The living `/styleguide.html` is the visual reference. Each component must
document its default, focus, disabled, loading, empty, offline, success, and
error states where those states apply.

| Component | Required states and behavior |
| --- | --- |
| Composer | Empty, text entry, attachment tray, recording, upload progress/failure, reply context, and send action; keyboard and touch reachable. |
| Message bubble | Incoming/outgoing, long text, reply, attachment, voice, pending, failed, edited, deleted tombstone, and selection/focus. |
| Ring chip and planet | Ring label plus shape; selected, unselected, unread glow, and text-only equivalent. |
| Orbit view | Empty, populated, unread, selection, and reduced-motion view; classic list remains available. |
| Command palette | Closed, open, filtered, no results, keyboard selection, and escape dismissal. |
| Bottom sheet and settings | Open/closed, focus containment, validation, saving, saved, offline, and failure. |
| Call surface | Incoming, connecting, connected, reconnecting, ended with reason, permission denied, and unsupported device; never imply app-level E2EE until verified. |
| Onboarding | Each step, back/skip where safe, validation, recovery-key confirmation, and completion; never hide key-loss consequences. |
| Empty/error/loading | State the observed condition, what remains safe, and the next useful action. Do not use guilt or blame. |

## Layout and accessibility

At 360 px, use a single-column conversation flow, safe-area padding, a
keyboard-aware composer, and thumb-reachable primary actions. At 1440 px, use
the three-panel workspace and allow the panes to resize. Current responsive
breakpoints are in `public/liquid-glass.css`; new breakpoints must follow the
content rather than device labels.

Target WCAG 2.2 AA, visible keyboard focus, 44 by 44 px touch targets, semantic
headings and controls, screen-reader labels, and live-region announcements only
for events that need attention. Verify keyboard-only use, screen-reader order,
200% text zoom, high contrast, reduced motion, RTL layout, and 360/1440 px
widths. Do not announce every keystroke or create a noisy live region.

## Privacy and feature review

Before each feature, add a two-line metadata table in `docs/DECISIONS.md` or
the feature's ADR:

| Boundary | Data |
| --- | --- |
| Server sees | Only routing, timing, size, and opaque ciphertext required for delivery. List any additional fields explicitly. |
| Server must not see | Plaintext message content and local-only choices such as ring assignment, drafts, search terms, reminders, and decrypted media metadata. |

This is a review template, not a universal protocol guarantee. Push, call
signaling, scheduled delivery, and invites need their own explicit metadata
analysis and tests before release.

## Theme consistency contract

The theme choice is saved locally per account in the current browser. Selecting
a palette updates the document root so navigation, dialogs, messages, composer,
media, call surfaces, status colors, and browser chrome use the same semantic
palette. New surfaces must consume `--bg`, `--panel`, `--panel2`, `--line`,
`--text`, `--muted`, `--accent`, `--accent2`, `--green`, `--danger`, and the
semantic foreground/status tokens. Never hard-code a new theme-specific color
into a component. Custom accent foreground is selected by luminance so button
text remains legible.

Theme preferences remain local in this version; they do not sync between
devices. A future sync feature must use the encrypted settings design and must
not turn a local appearance preference into server-side analytics.
