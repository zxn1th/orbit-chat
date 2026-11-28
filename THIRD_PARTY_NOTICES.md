# Third-party notices

The trust and attention features use these packages. Three are bundled into
same-origin browser assets; the WebAuthn verifier and Web Push sender run only
on the server.

| Package                   | Version | License    | Purpose                                                       |
| ------------------------- | ------: | ---------- | ------------------------------------------------------------- |
| `@scure/bip39`            |   2.4.0 | MIT        | BIP-39 mnemonic generation, validation and entropy conversion |
| `shamir-secret-sharing`   |   0.0.4 | Apache-2.0 | 2-of-3 contact share split and reconstruction                 |
| `qrcode`                  |   1.5.4 | MIT        | Local QR rendering for one-time device linking                |
| `@simplewebauthn/server`  |  14.1.0 | MIT        | WebAuthn registration and authentication verification         |
| `web-push`                |   4.0.0 | MPL-2.0    | Encrypted Web Push request construction and delivery          |
| `livekit-client`          |  2.25.0 | Apache-2.0 | Self-hosted group-call client and browser E2EE worker         |
| `livekit-server-sdk`      |  2.20.1 | Apache-2.0 | Short-lived, room-scoped group-call tokens and SFU moderation |
| `github.com/pion/turn/v5` |   5.1.3 | MIT        | Test-only loopback TURN relay and RTP impairment harness      |

Package license texts and copyright notices are included with the installed
packages under `node_modules/` and are pinned by `package-lock.json`.

- [`@scure/bip39` license](https://github.com/paulmillr/scure-bip39/blob/master/LICENSE)
- [`shamir-secret-sharing` license](https://github.com/privy-io/shamir-secret-sharing/blob/main/LICENSE)
- [`qrcode` license](https://github.com/soldair/node-qrcode/blob/master/license)
- [`SimpleWebAuthn` license](https://github.com/MasterKale/SimpleWebAuthn/blob/master/LICENSE.md)
- [`web-push` license](https://github.com/web-push-libs/web-push/blob/master/LICENSE)
- [`livekit-client` license](https://github.com/livekit/client-sdk-js/blob/main/LICENSE)
- [`livekit-server-sdk` license](https://github.com/livekit/server-sdk-js/blob/main/LICENSE)
- [`pion/turn` license](https://github.com/pion/turn/blob/v5.1.3/LICENSE)
