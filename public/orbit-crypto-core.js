/*
 * Orbit Chat end-to-end crypto primitives (orbit-e2ee-v1).
 *
 * Shared by the browser (window.OrbitCrypto) and by Node-based tests
 * (module.exports). All primitives use the platform WebCrypto API so the
 * exact same code runs in both places.
 *
 * Threat model / properties:
 * - The server only ever stores wrapped keys. Unwrapping requires the user's
 *   password (account private key) or another member's private key (member
 *   key wraps), neither of which the server can obtain.
 * - Attachment chunks are encrypted with per-chunk AES-GCM keys derived via
 *   HKDF from a per-attachment key, so nonces are never reused.
 * - Every blob is authenticated (AES-GCM tag). Corruption is detected, not
 *   silently ignored.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitCrypto = api;
})(typeof self !== "undefined" ? self : this, function () {
  const subtle = globalThis.crypto.subtle;
  const encoder = new TextEncoder();

  // --- Base64 / bytes helpers (safe in Node and browsers, no window APIs) ---
  function bytesToB64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoaSafe(bin);
  }
  function b64ToBytes(b64) {
    const bin = atobSafe(String(b64));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function btoaSafe(bin) {
    if (typeof globalThis.btoa === "function") return globalThis.btoa(bin);
    return Buffer.from(bin, "binary").toString("base64");
  }
  function atobSafe(b64) {
    if (typeof globalThis.atob === "function") return globalThis.atob(b64);
    return Buffer.from(String(b64), "base64").toString("binary");
  }
  function joinBytes(...arrays) {
    const length = arrays.reduce((n, a) => n + a.length, 0);
    const out = new Uint8Array(length);
    let offset = 0;
    for (const a of arrays) { out.set(a, offset); offset += a.length; }
    return out;
  }
  const textToBytes = (s) => encoder.encode(String(s));
  function bytesToText(bytes) { return new TextDecoder().decode(bytes); }
  function randomBytes(n) {
    const out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  }

  function assertBytes(value, name) {
    if (!(value instanceof Uint8Array) || value.length === 0) {
      throw new TypeError(`${name} must be a non-empty Uint8Array`);
    }
    return value;
  }

  // --- PBKDF2 password-derived wrapping key (account private key wrapper) ---
  const PBKDF2_ITERATIONS = 250_000;
  async function deriveWrappingKeyBytes(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
    assertBytes(saltBytes, "saltBytes");
    const base = await subtle.importKey("raw", textToBytes(String(password)), "PBKDF2", false, ["deriveBits"]);
    const bits = await subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
      base, 256
    );
    return new Uint8Array(bits);
  }
  function importAesKey(rawBytes) {
    assertBytes(rawBytes, "aesKeyBytes");
    return subtle.importKey("raw", rawBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }
  // Returns nonce(12) || ciphertext. The AES key input here is raw key bytes.
  async function aesEncryptBytes(rawKeyBytes, plaintext) {
    assertBytes(rawKeyBytes, "rawKeyBytes");
    assertBytes(plaintext, "plaintext");
    const key = await importAesKey(rawKeyBytes);
    const nonce = randomBytes(12);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext));
    return joinBytes(nonce, ct);
  }
  async function aesDecryptBytes(rawKeyBytes, frame) {
    assertBytes(rawKeyBytes, "rawKeyBytes");
    assertBytes(frame, "frame");
    if (frame.length <= 12) throw new Error("Ciphertext frame is too short.");
    const key = await importAesKey(rawKeyBytes);
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: frame.subarray(0, 12) }, key, frame.subarray(12));
    return new Uint8Array(pt);
  }

  // --- Account identity: ECDH P-256 keypair, private key wrapped by password ---
  const ECDH_PARAMS = { name: "ECDH", namedCurve: "P-256" };
  const ECDSA_PARAMS = { name: "ECDSA", namedCurve: "P-256" };
  async function generateIdentityKeyPair() {
    const pair = await subtle.generateKey(ECDH_PARAMS, true, ["deriveKey", "deriveBits"]);
    return {
      publicKeyB64: bytesToB64(new Uint8Array(await subtle.exportKey("spki", pair.publicKey))),
      privateKeyB64: bytesToB64(new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey)))
    };
  }
  async function generateSigningKeyPair() {
    const pair = await subtle.generateKey(ECDSA_PARAMS, true, ["sign", "verify"]);
    return {
      publicKeyB64: bytesToB64(new Uint8Array(await subtle.exportKey("spki", pair.publicKey))),
      privateKeyB64: bytesToB64(new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey)))
    };
  }
  async function importSigningPrivateKey(pkcs8B64) {
    return subtle.importKey("pkcs8", b64ToBytes(pkcs8B64), ECDSA_PARAMS, false, ["sign"]);
  }
  async function sealValue(rawKeyBytes, plaintextBytes) { return aesEncryptBytes(rawKeyBytes, plaintextBytes); }
  async function openValue(rawKeyBytes, frameBytes) { return aesDecryptBytes(rawKeyBytes, frameBytes); }

  async function loadPrivateKey(pkcs8Bytes) {
    return subtle.importKey("pkcs8", pkcs8Bytes, ECDH_PARAMS, false, ["deriveBits"]);
  }
  async function loadPublicKey(spkiBytes) {
    return subtle.importKey("spki", spkiBytes, ECDH_PARAMS, false, []);
  }
  async function sharedSecretBytes(privateKey, publicKey) {
    const bits = await subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256);
    return new Uint8Array(bits);
  }

  // --- Conversation key wraps: ECDH static-static + HKDF -> AES-GCM blob ---
  // Blob = "cw:v1:" + base64(JSON{ pk, c }) where pk is the **creator's** SPKI
  // public key (so any member knows who to derive against) and c is
  // nonce||ciphertext of (0x01 || key bytes) under
  // key = HKDF(ECDH(creator priv, recipient pub), orbit-wrap-v1:<contextId>).
  // Static-static ECDH is symmetric, so the recipient re-derives the same
  // shared secret with their own private key and the recorded creator key.
  // For self-wraps creator and recipient are the same identity.
  async function createWrapBlob(rawKeyBytes, contextId, creatorPrivateB64, creatorPublicB64, recipientPublicB64) {
    assertBytes(rawKeyBytes, "rawKeyBytes");
    if (typeof creatorPublicB64 !== "string" || typeof recipientPublicB64 !== "string") {
      throw new TypeError("creatorPublicB64 and recipientPublicB64 must be base64 SPKI strings.");
    }
    const privKey = await loadPrivateKey(b64ToBytes(creatorPrivateB64));
    const shared = await sharedSecretBytes(privKey, await loadPublicKey(b64ToBytes(recipientPublicB64)));
    const kek = await deriveHkdfBytes(shared, `orbit-wrap-v1:${contextId}`, "wrap", 32);
    const frame = await aesEncryptBytes(kek, joinBytes(Uint8Array.from([1]), rawKeyBytes));
    const payload = { pk: creatorPublicB64, c: bytesToB64(frame) };
    return "cw:v1:" + bytesToB64(textToBytes(JSON.stringify(payload)));
  }
  // viewer = the member unwrapping; `creatorPublicB64` inside the blob is the
  // originator's key and is the ECDH peer (never the viewer's own key unless
  // the viewer was the creator, in which case the recorded key is theirs too).
  async function openWrapBlob(blob, contextId, viewerPrivateB64) {
    if (typeof blob !== "string" || !blob.startsWith("cw:v1:")) throw new Error("Unknown key-wrap format.");
    const payload = JSON.parse(bytesToText(b64ToBytes(blob.slice(6))));
    if (typeof payload.pk !== "string" || typeof payload.c !== "string") throw new Error("Malformed key wrap.");
    const privKey = await loadPrivateKey(b64ToBytes(viewerPrivateB64));
    const pubKey = await loadPublicKey(b64ToBytes(payload.pk));
    const shared = await sharedSecretBytes(privKey, pubKey);
    const kek = await deriveHkdfBytes(shared, `orbit-wrap-v1:${contextId}`, "wrap", 32);
    const opened = await aesDecryptBytes(kek, b64ToBytes(payload.c));
    if (!(opened.length === 33 && opened[0] === 1)) throw new Error("Stored key wrap failed validation.");
    return opened.subarray(1);
  }

  async function sealToEphemeralPublic(plaintext, contextId, senderPrivateB64, senderPublicB64, recipientPublicB64) {
    assertBytes(plaintext, "plaintext");
    const senderPrivate = await loadPrivateKey(b64ToBytes(senderPrivateB64));
    const recipientPublic = await loadPublicKey(b64ToBytes(recipientPublicB64));
    const shared = await sharedSecretBytes(senderPrivate, recipientPublic);
    const keyBytes = await deriveHkdfBytes(shared, `orbit-device-link-v1:${contextId}`, "bundle", 32);
    const frame = await aesEncryptBytes(keyBytes, plaintext);
    shared.fill(0); keyBytes.fill(0);
    return `ol:v1:${bytesToB64(textToBytes(JSON.stringify({ pk:senderPublicB64, c:bytesToB64(frame) })))}`;
  }
  async function openFromEphemeralPublic(blob, contextId, recipientPrivateB64) {
    if (typeof blob !== "string" || !blob.startsWith("ol:v1:")) throw new Error("Unknown device-link envelope.");
    const payload = JSON.parse(bytesToText(b64ToBytes(blob.slice("ol:v1:".length))));
    if (typeof payload?.pk !== "string" || typeof payload?.c !== "string") throw new Error("Malformed device-link envelope.");
    const recipientPrivate = await loadPrivateKey(b64ToBytes(recipientPrivateB64));
    const senderPublic = await loadPublicKey(b64ToBytes(payload.pk));
    const shared = await sharedSecretBytes(recipientPrivate, senderPublic);
    const keyBytes = await deriveHkdfBytes(shared, `orbit-device-link-v1:${contextId}`, "bundle", 32);
    const plaintext = await aesDecryptBytes(keyBytes, b64ToBytes(payload.c));
    shared.fill(0); keyBytes.fill(0);
    return plaintext;
  }

  async function deriveHkdfBytes(baseBytes, saltString, infoString, byteLength) {
    assertBytes(baseBytes, "baseBytes");
    const key = await subtle.importKey("raw", baseBytes, "HKDF", false, ["deriveBits"]);
    const out = await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: textToBytes(saltString), info: textToBytes(infoString) },
      key, byteLength * 8
    );
    return new Uint8Array(out);
  }

  // --- Conversation message bodies: AES-GCM under the conversation key ---
  const BODY_PREFIX = "e2:v1:";
  const BODY_V2_PREFIX = "e2:v2:";
  const ENVELOPE_TYPES = new Set([
    "text", "reply", "react", "edit", "delete", "intent", "poll", "vote",
    "loop", "decision", "capsule", "knock", "call", "system", "receipt", "event", "moon", "constellation"
  ]);
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  function validMessageEnvelope(envelope, allowUnsigned = false) {
    const validSignature = typeof envelope?.sig === "string" && (
      (allowUnsigned && envelope.sig === "") ||
      (envelope.sig.length >= 80 && envelope.sig.length <= 100 && BLOB_RE.test(envelope.sig))
    );
    return Boolean(envelope && typeof envelope === "object" && !Array.isArray(envelope) &&
      envelope.v === 2 && ENVELOPE_TYPES.has(envelope.t) && UUID_RE.test(envelope.id) &&
      (envelope.ref === null || typeof envelope.ref === "string" && envelope.ref.length <= 100) &&
      (!Object.hasOwn(envelope, "keyEpoch") || Number.isSafeInteger(envelope.keyEpoch) && envelope.keyEpoch >= 0) &&
      Number.isSafeInteger(envelope.ts) && envelope.ts > 0 &&
      validSignature &&
      Object.hasOwn(envelope, "body") && envelope.body !== undefined);
  }
  const BLOB_RE = /^[A-Za-z0-9+/=]+$/;
  function canonicalEnvelopeBytes(envelope, authorId) {
    if (!validMessageEnvelope(envelope, true) || !Number.isInteger(Number(authorId)) || Number(authorId) < 1) {
      throw new Error("Invalid message envelope.");
    }
    const signed = Object.hasOwn(envelope, "keyEpoch")
      ? JSON.stringify([2, envelope.t, envelope.id, envelope.ref, envelope.ts, envelope.keyEpoch, Number(authorId), envelope.body])
      : JSON.stringify([2, envelope.t, envelope.id, envelope.ref, envelope.ts, Number(authorId), envelope.body]);
    return textToBytes(signed);
  }
  async function signMessageEnvelope(signingPrivateKey, envelope, authorId) {
    if (!signingPrivateKey || typeof signingPrivateKey !== "object") throw new Error("Signing key is unavailable.");
    const bytes = canonicalEnvelopeBytes(envelope, authorId);
    return bytesToB64(new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingPrivateKey, bytes)));
  }
  async function signDetached(signingPrivateKey, message) {
    if (!signingPrivateKey || typeof signingPrivateKey !== "object") throw new Error("Signing key is unavailable.");
    const bytes = message instanceof Uint8Array ? message : textToBytes(message);
    return bytesToB64(new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingPrivateKey, bytes)));
  }
  async function verifyDetached(signingPublicKeyB64, message, signatureB64) {
    if (typeof signingPublicKeyB64 !== "string" || !BLOB_RE.test(signingPublicKeyB64) ||
        typeof signatureB64 !== "string" || !BLOB_RE.test(signatureB64)) return false;
    try {
      const publicKey = await subtle.importKey("spki", b64ToBytes(signingPublicKeyB64), ECDSA_PARAMS, false, ["verify"]);
      const bytes = message instanceof Uint8Array ? message : textToBytes(message);
      return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, b64ToBytes(signatureB64), bytes);
    } catch { return false; }
  }
  async function verifyMessageEnvelope(envelope, authorId, publicKeyB64) {
    if (typeof publicKeyB64 !== "string" || !BLOB_RE.test(publicKeyB64)) return false;
    try {
      const publicKey = await subtle.importKey("spki", b64ToBytes(publicKeyB64), ECDSA_PARAMS, false, ["verify"]);
      return subtle.verify(
        { name: "ECDSA", hash: "SHA-256" }, publicKey,
        b64ToBytes(envelope.sig), canonicalEnvelopeBytes(envelope, authorId)
      );
    } catch { return false; }
  }
  async function safetyNumber(publicKeyA, publicKeyB) {
    if (typeof publicKeyA !== "string" || typeof publicKeyB !== "string" ||
        !BLOB_RE.test(publicKeyA) || !BLOB_RE.test(publicKeyB)) {
      throw new Error("Both identity public keys are required to compare safety numbers.");
    }
    const pair = [publicKeyA, publicKeyB].sort();
    const digest = new Uint8Array(await subtle.digest("SHA-256", textToBytes(`orbit-safety-number-v1\n${pair.join("\n")}`)));
    const digits = [...digest.subarray(0, 20)].map(byte => String(byte).padStart(3, "0")).join("");
    return digits.match(/.{1,5}/g).join(" ");
  }
  async function encryptMessageEnvelope(rawKeyBytes, envelope, keyEpoch = Number(envelope?.keyEpoch) || 0) {
    if (!validMessageEnvelope(envelope)) throw new Error("Invalid message envelope.");
    if (!Number.isSafeInteger(keyEpoch) || keyEpoch < 0 || Number(envelope.keyEpoch || 0) !== keyEpoch) {
      throw new Error("Message key epoch does not match its envelope.");
    }
    const frame = await aesEncryptBytes(assertBytes(rawKeyBytes, "keyBytes"), textToBytes(JSON.stringify(envelope)));
    return BODY_V2_PREFIX + keyEpoch + ":" + bytesToB64(frame);
  }
  function readMessageEnvelopeEpoch(storedBody) {
    if (typeof storedBody !== "string" || !storedBody.startsWith(BODY_V2_PREFIX)) throw new Error("Not a version 2 message envelope.");
    const payload = storedBody.slice(BODY_V2_PREFIX.length);
    const colon = payload.indexOf(":");
    if (colon < 1 || !/^\d+$/.test(payload.slice(0, colon))) return 0;
    const epoch = Number(payload.slice(0, colon));
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Invalid message key epoch.");
    return epoch;
  }
  async function decryptMessageEnvelope(rawKeyBytes, storedBody, expectedEpoch = null) {
    if (typeof storedBody !== "string" || !storedBody.startsWith(BODY_V2_PREFIX)) throw new Error("Not a version 2 message envelope.");
    const payload = storedBody.slice(BODY_V2_PREFIX.length);
    const frameEpoch = readMessageEnvelopeEpoch(storedBody);
    const hasEpochPrefix = payload.startsWith(String(frameEpoch) + ":");
    if (expectedEpoch !== null && Number(expectedEpoch) !== frameEpoch) throw new Error("Message key epoch does not match its server record.");
    const encodedFrame = hasEpochPrefix ? payload.slice(payload.indexOf(":") + 1) : payload;
    const bytes = await aesDecryptBytes(assertBytes(rawKeyBytes, "keyBytes"), b64ToBytes(encodedFrame));
    const envelope = JSON.parse(bytesToText(bytes));
    if (!validMessageEnvelope(envelope)) throw new Error("Malformed message envelope.");
    if (Number(envelope.keyEpoch || 0) !== frameEpoch) throw new Error("Message key epoch does not match its signed envelope.");
    return envelope;
  }
  async function encryptBodyText(rawKeyBytes, text) {
    const frame = await aesEncryptBytes(assertBytes(rawKeyBytes, "keyBytes"), textToBytes(text));
    return BODY_PREFIX + bytesToB64(frame);
  }
  async function decryptBodyText(rawKeyBytes, storedBody) {
    if (typeof storedBody !== "string" || !storedBody.startsWith(BODY_PREFIX)) throw new Error("Not an encrypted body.");
    const bytes = await aesDecryptBytes(assertBytes(rawKeyBytes, "keyBytes"), b64ToBytes(storedBody.slice(BODY_PREFIX.length)));
    return bytesToText(bytes);
  }

  // --- Attachments: per-chunk HKDF keys, framed ciphertext, sha-256 chains ---
  async function sha256Hex(bytes) {
    const digest = await subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
  }
  async function deriveChunkKeyBytes(fileKeyBytes, attachmentId, chunkIndex) {
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0) throw new TypeError("chunkIndex must be a non-negative integer.");
    return deriveHkdfBytes(assertBytes(fileKeyBytes, "fileKeyBytes"),
      `orbit-attach-v1:${attachmentId}`, `chunk:${chunkIndex}`, 32);
  }
  // Frame layout: [4-byte big-endian chunk index][12-byte nonce][ciphertext]
  async function encryptChunk(fileKeyBytes, attachmentId, chunkIndex, plaintext) {
    assertBytes(plaintext, "plaintext");
    const keyBytes = await deriveChunkKeyBytes(fileKeyBytes, attachmentId, chunkIndex);
    const key = await importAesKey(keyBytes);
    const nonce = randomBytes(12);
    const indexBytes = new Uint8Array(4);
    new DataView(indexBytes.buffer).setUint32(0, chunkIndex >>> 0);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext));
    return joinBytes(indexBytes, nonce, ct);
  }
  async function decryptChunk(fileKeyBytes, attachmentId, chunkIndex, frame) {
    assertBytes(frame, "chunk frame");
    if (frame.length < 16) throw new Error("Chunk frame is too short.");
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const frameIndex = view.getUint32(0);
    if (frameIndex !== (chunkIndex >>> 0)) throw new Error("Chunk frame index does not match.");
    const keyBytes = await deriveChunkKeyBytes(fileKeyBytes, attachmentId, chunkIndex);
    const key = await importAesKey(keyBytes);
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: frame.subarray(4, 16) }, key, frame.subarray(16));
    return new Uint8Array(pt);
  }

  // Manifest/versioned encryption under any raw AES key (used for metaCipher).
  const MANIFEST_SELF_PREFIX = "om:v1:";
  async function sealManifestBytes(rawKeyBytes, messageBytes) {
    const frame = await aesEncryptBytes(assertBytes(rawKeyBytes, "keyBytes"), messageBytes);
    return MANIFEST_SELF_PREFIX + bytesToB64(frame);
  }
  async function openManifestBytes(rawKeyBytes, blob) {
    if (typeof blob !== "string" || !blob.startsWith(MANIFEST_SELF_PREFIX)) throw new Error("Unknown manifest format.");
    return aesDecryptBytes(assertBytes(rawKeyBytes, "keyBytes"), b64ToBytes(blob.slice(MANIFEST_SELF_PREFIX.length)));
  }

  return {
    PBKDF2_ITERATIONS,
    bytesToB64, b64ToBytes, joinBytes, textToBytes, bytesToText, randomBytes,
    deriveWrappingKeyBytes,
    generateIdentityKeyPair, generateSigningKeyPair, importSigningPrivateKey,
    sealValue, openValue,
    createWrapBlob, openWrapBlob,
    sealToEphemeralPublic, openFromEphemeralPublic,
    deriveHkdfBytes,
    encryptBodyText, decryptBodyText, BODY_PREFIX,
    encryptMessageEnvelope, decryptMessageEnvelope, signMessageEnvelope, verifyMessageEnvelope,
    signDetached, verifyDetached,
    safetyNumber,
    BODY_V2_PREFIX, ENVELOPE_TYPES, readMessageEnvelopeEpoch,
    encryptChunk, decryptChunk, deriveChunkKeyBytes, sha256Hex,
    sealManifestBytes, openManifestBytes
  };
});
