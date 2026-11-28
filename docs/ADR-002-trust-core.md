# ADR-002: Trust Core

**Status:** Accepted; implemented in Phase 2  
**Date:** 2026-11-25

## Context

The account password protects the browser's identity-key bundle. Without a
separate recovery path, losing that password can make existing encrypted
history inaccessible. A server-provided public key can also change without a
user-visible warning. App lock, recovery, passkey authentication, device
sessions and public-key comparison have different threat models, so they must
remain separate features.

## Decisions

### Local app lock

The lock is enforced in the browser and preserves the authenticated server
session. Before locking, it saves the active draft under the conversation key,
then clears in-memory keys and decrypted views, stops media previews and
invalidates pending decrypt/draft operations. The idle timeout is local to the
browser. Unlock requires the account password; passkey sign-in alone does not
unlock E2EE keys.

### Safety numbers

Each conversation member is identified by the SHA-256 fingerprint of the
ordered pair of published P-256 identity public keys. A code is shown for
comparison through a trusted independent channel. Verification is stored only
in the current browser and keyed by the fingerprint, so key changes remove
the verified state. This is key comparison, not real-world identity proof. A
malicious server can still substitute public keys because Orbit has no
transparency mechanism.

### Privacy dashboard

The dashboard reports account metadata, conversation membership, message
counts, ciphertext byte counts, encrypted attachment byte counts, timestamps
and shortened keyed IP hashes already in the account audit log. It does not
return message bodies, attachment manifest content, credentials, session
cookies or private keys. Aggregate counts do not claim that the server retains
no other operational metadata.

### Recovery Key

Use a 24-word BIP-39 English mnemonic with 256 bits of entropy. The mnemonic
stays in the browser. WebCrypto derives a wrapping key from the validated
entropy and encrypts the account identity and signing-key bundle with
AES-GCM. Setup shows the words once, asks the user to confirm three selected
words, and then clears the display. The server stores only the encrypted
bundle, KDF salt/parameters and public recovery verification key.

Password reset requires opening that bundle in the browser and signing a
short-lived server challenge with the recovered signing key. The same atomic
server update replaces the password hash and wrapped key material. A clean
browser test restores the identity and opens pre-existing encrypted history.
If the user loses the phrase, Orbit cannot recover it.

### Social recovery

Use the `shamir-secret-sharing` package rather than handwritten Shamir code.
The browser makes three shares with a 2-of-3 threshold. Each share is sent as
an encrypted message to a different existing DM contact; setup requires the
local safety-number state for each recipient to be verified. Shares are never
uploaded as plaintext to the recovery API. Retries reuse the same share set
and report partial delivery. The user can restore the phrase from any two
codes in the browser. A single contact cannot recover the account, and the
server cannot combine shares.

### Multi-device

The device inventory is based on authenticated server sessions. A one-time
link expires after five minutes. The new device creates an ephemeral ECDH
keypair; the existing device encrypts the key bundle directly to that public
key. The server relays only an expiring ciphertext envelope. The source device
requires explicit approval, a fingerprint-derived pairing number is available
for comparison, and the new device signs a completion proof to show it opened
the bundle. Remote sign-out revokes the session and its live socket. It cannot
erase keys already copied to a device; only a separate key-rotation protocol
could revoke cryptographic access.

### Passkeys

Use `@simplewebauthn/server` for WebAuthn ceremonies bound to the configured
application origin and relying-party ID. Registration requires current
password reauthentication and user verification. Store credential ID, public
key, sign counter, transports and device metadata only. Do not collect
biometric templates, authenticator PINs or private authenticator keys.
Passkeys authenticate a device session; the account password or a linked
device is still needed to unlock the E2EE identity bundle.

### Dependency choices

- `@scure/bip39` validates and converts the standard mnemonic without a
  handwritten wordlist implementation.
- `shamir-secret-sharing` supplies the threshold split/reconstruct primitive;
  Orbit adds the `orbit-share-v1:` display prefix and message delivery around
  the library output.
- `@simplewebauthn/server` handles WebAuthn challenge and authenticator
  verification instead of custom parsing.
- `qrcode` creates the local device-link QR image; the QR contains only the
  short-lived link URL and no account key material.

The three client-side packages are bundled locally. No CDN, analytics or
remote font was added.

### Metadata boundary

| Feature | Server sees | Server must not see |
| --- | --- | --- |
| App lock | Normal account activity | Timeout preference and decrypted local UI |
| Safety numbers | Existing public identity keys | Which codes the user compared or marked verified |
| Privacy dashboard | Metadata already in account, conversation, attachment and audit tables | A new copy of message contents or encrypted manifests |
| Recovery | Public recovery key, encrypted key bundle, challenge and completion times | Mnemonic, recovery entropy, unwrapped private keys |
| Contact recovery | Normal encrypted DM routing, ciphertext size and time | Plaintext threshold share or recovery phrase |
| Devices | Session/device label, last activity, temporary link ID and ciphertext size | Plaintext key transfer or local unlock secret |
| Passkeys | Credential ID, public key, challenge and sign counter | Biometric data, PIN or private authenticator key |

## Product distinction and limits

Signal has safety-number comparison and screen lock. Apple trusted contacts can
assist with account recovery. Orbit keeps verification and recovery shares
local to end-to-end encrypted flows: one contact's share is insufficient and
the server does not custody account plaintext. Orbit does not provide
real-world identity verification, a key-transparency log, protection from
XSS-based key theft, or secure revocation of keys already copied to an
offline device. The project has not had an independent security audit.

## Validation

Automated checks cover BIP-39 vectors, wrong phrase and tamper rejection,
2-of-3 share reconstruction, password-wrapper replacement, a clean-browser
restore that opens old history, ciphertext-only social-message storage,
WebAuthn option origin/RP binding and invalid/replayed response rejection,
device-link expiry/replay/session isolation/ciphertext relay, remote sign-out,
safety-number key-change invalidation, app-lock lifecycle and privacy-report
response shape. The exact phase command is `npm run test:all`; standalone
quality commands are `npm run lint` and `npm run format:check`.

The release checklist in `docs/PHASE-2-QA.md` records manual keyboard,
screen-reader, reduced-motion and responsive checks separately from automated
coverage. Automated success does not replace platform-authenticator coverage
or an independent security audit.
