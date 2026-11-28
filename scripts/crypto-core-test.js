// Crypto-core unit tests: run with `node scripts/crypto-core-test.js`.
// Exercises the exact WebCrypto codepaths used by the browser client.
const crypto = require("../public/orbit-crypto-core.js");

const hex = (bytes) => [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");

// Deliberate speed trade-off: derivation round-trips below pass 1,000
// iterations so the suite stays fast. The primitive and codepath are the real
// ones; assert here that the production default itself has not been weakened.
if (crypto.PBKDF2_ITERATIONS !== 250_000) throw new Error("Production PBKDF2 iteration count unexpectedly changed.");

(async () => {
  // 1. Password-derived wrapping key: seal/open round trip of a private key.
  const me = await crypto.generateIdentityKeyPair();
  const salt = crypto.randomBytes(16);
  const wrapKey = await crypto.deriveWrappingKeyBytes("correct horse", salt, 1000);
  const sealed = await crypto.sealValue(wrapKey, crypto.textToBytes(me.privateKeyB64));
  const reopened = await crypto.openValue(wrapKey, sealed);
  if (crypto.bytesToText(reopened) !== me.privateKeyB64) throw new Error("seal/open round trip failed");

  // Wrong password (different derived key) must fail authentication.
  let wrongPasswordCaught = false;
  try { await crypto.openValue(await crypto.deriveWrappingKeyBytes("wrong password", salt, 1000), sealed); }
  catch { wrongPasswordCaught = true; }
  if (!wrongPasswordCaught) throw new Error("tampered private key was not detected");

  // 2. Conversation key wraps: creator self-wrap and cross-member wrap.
  const peer = await crypto.generateIdentityKeyPair();
  const convKey = crypto.randomBytes(32);
  const selfWrap = await crypto.createWrapBlob(convKey, "conv-1", me.privateKeyB64, me.publicKeyB64, me.publicKeyB64);
  const peerWrapForMe = await crypto.createWrapBlob(convKey, "conv-1", peer.privateKeyB64, peer.publicKeyB64, me.publicKeyB64);
  // Context confusion must be rejected before the key is usable.
  let contextCaught = false;
  try { await crypto.openWrapBlob(peerWrapForMe, "conv-2", me.privateKeyB64); }
  catch { contextCaught = true; }
  if (!contextCaught) throw new Error("wrap blob decrypted under the wrong context");
  const fromSelf = await crypto.openWrapBlob(selfWrap, "conv-1", me.privateKeyB64);
  const fromPeer = await crypto.openWrapBlob(peerWrapForMe, "conv-1", me.privateKeyB64);
  for (const [name, key] of [["self", fromSelf], ["cross", fromPeer]]) {
    if (hex(key) !== hex(convKey)) throw new Error(`conversation key unwrap (${name}) mismatch`);
  }

  // A wrap blob that cannot be opened by an unrelated third key must fail.
  const outsider = await crypto.generateIdentityKeyPair();
  let outsiderCaught = false;
  try { await crypto.openWrapBlob(peerWrapForMe, "conv-1", outsider.privateKeyB64); }
  catch { outsiderCaught = true; }
  if (!outsiderCaught) throw new Error("unrelated identity could unwrap the conversation key");

  const callSecret = crypto.randomBytes(32);
  const callContext = "orbit-call-key-v1:19:0:" + "ab".repeat(16) + ":1";
  const callKeyWrap = await crypto.createWrapBlob(callSecret, callContext, me.privateKeyB64, me.publicKeyB64, peer.publicKeyB64);
  const openedCallSecret = await crypto.openWrapBlob(callKeyWrap, callContext, peer.privateKeyB64);
  if (hex(openedCallSecret) !== hex(callSecret)) throw new Error("recipient could not open the call media secret");
  let oldEpochCallWrapCaught = false;
  try { await crypto.openWrapBlob(callKeyWrap, callContext.replace(":0:", ":1:"), peer.privateKeyB64); }
  catch { oldEpochCallWrapCaught = true; }
  if (!oldEpochCallWrapCaught) throw new Error("call secret wrap was not bound to the conversation epoch");

  // 3. Encrypted message body round trip + tamper detection.
  const body = await crypto.encryptBodyText(convKey, "héllo 汉字 🚀");
  if (!body.startsWith(crypto.BODY_PREFIX)) throw new Error("body missing e2:v1: prefix");
  const plain = await crypto.decryptBodyText(convKey, body);
  if (plain !== "héllo 汉字 🚀") throw new Error("message body round trip failed");
  let tamperCaught = false;
  try { await crypto.decryptBodyText(convKey, body.slice(0, -4) + "AAAA"); }
  catch { tamperCaught = true; }
  if (!tamperCaught) throw new Error("tampered message body was not detected");

  // 3a. Signed v2 envelope: independent ECDSA key, author binding, opaque encryption.
  const signing = await crypto.generateSigningKeyPair();
  const signingPrivate = await crypto.importSigningPrivateKey(signing.privateKeyB64);
  const envelope = {
    v:2, t:"text", id:"3f6a9d13-1111-4222-8333-444455556666", ref:null,
    ts:Date.now(), sig:"", body:"Signed and encrypted message"
  };
  envelope.sig = await crypto.signMessageEnvelope(signingPrivate, envelope, 17);
  if (!await crypto.verifyMessageEnvelope(envelope, 17, signing.publicKeyB64)) throw new Error("valid message signature was rejected");
  if (await crypto.verifyMessageEnvelope(envelope, 18, signing.publicKeyB64)) throw new Error("signature was not bound to its author");
  if (await crypto.verifyMessageEnvelope({ ...envelope, ref:"another-message" }, 17, signing.publicKeyB64)) throw new Error("signed reference tampering was accepted");
  if (!crypto.ENVELOPE_TYPES.has("constellation")) throw new Error("signed Constellation messages are not allowed by the envelope core");
  const safetyAB = await crypto.safetyNumber(me.publicKeyB64, peer.publicKeyB64);
  const safetyBA = await crypto.safetyNumber(peer.publicKeyB64, me.publicKeyB64);
  if (safetyAB !== safetyBA) throw new Error("safety number depends on key order");
  if (!/^\d{5}( \d{5}){11}$/.test(safetyAB)) throw new Error("safety number has an unexpected display format");
  if (safetyAB === await crypto.safetyNumber(me.publicKeyB64, outsider.publicKeyB64)) {
    throw new Error("safety number did not change when an identity key changed");
  }
  const envelopeCipher = await crypto.encryptMessageEnvelope(convKey, envelope);
  if (!envelopeCipher.startsWith(crypto.BODY_V2_PREFIX)) throw new Error("v2 envelope prefix missing");
  const envelopeBack = await crypto.decryptMessageEnvelope(convKey, envelopeCipher);
  if (JSON.stringify(envelopeBack) !== JSON.stringify(envelope)) throw new Error("v2 envelope round trip failed");
  const legacyFraming = crypto.BODY_V2_PREFIX + envelopeCipher.slice((crypto.BODY_V2_PREFIX + "0:").length);
  const legacyEnvelopeBack = await crypto.decryptMessageEnvelope(convKey, legacyFraming, 0);
  if (JSON.stringify(legacyEnvelopeBack) !== JSON.stringify(envelope)) throw new Error("pre-epoch v2 framing compatibility failed");
  const epochEnvelope = { ...envelope, id:"64fc50b1-3984-49a0-b1c8-f1d3a8be54b7", keyEpoch:3, sig:"", body:"Rotated group key" };
  epochEnvelope.sig = await crypto.signMessageEnvelope(signingPrivate, epochEnvelope, 17);
  const epochCipher = await crypto.encryptMessageEnvelope(convKey, epochEnvelope, 3);
  if (crypto.readMessageEnvelopeEpoch(epochCipher) !== 3) throw new Error("message epoch frame was not readable");
  const epochEnvelopeBack = await crypto.decryptMessageEnvelope(convKey, epochCipher, 3);
  if (epochEnvelopeBack.keyEpoch !== 3 || epochEnvelopeBack.body !== "Rotated group key") throw new Error("epoch-bound envelope round trip failed");
  let wrongEpochCaught = false;
  try { await crypto.decryptMessageEnvelope(convKey, epochCipher, 2); }
  catch { wrongEpochCaught = true; }
  if (!wrongEpochCaught) throw new Error("message encrypted in another group epoch was accepted");
  let v2TamperCaught = false;
  try { await crypto.decryptMessageEnvelope(convKey, envelopeCipher.slice(0, -4) + "AAAA"); }
  catch { v2TamperCaught = true; }
  if (!v2TamperCaught) throw new Error("tampered v2 envelope was not detected");

  // 4. Attachment chunk crypto: encrypt/decrypt, per-chunk key isolation.
  const attachmentId = "3f6a9d13-1111-4222-8333-444455556666";
  const fileKey = crypto.randomBytes(32);
  const plaintext = new Uint8Array(1024 * 1024);
  for (let i = 0; i < plaintext.length; i++) plaintext[i] = i % 251;
  const frame = await crypto.encryptChunk(fileKey, attachmentId, 3, plaintext);
  if (new DataView(frame.buffer, frame.byteOffset).getUint32(0) !== 3) throw new Error("frame index header wrong");
  const decrypted = await crypto.decryptChunk(fileKey, attachmentId, 3, frame);
  if (hex(decrypted) !== hex(plaintext)) throw new Error("chunk round trip failed");
  // Wrong index (key isolation) must be rejected; a flipped bit must fail auth.
  let isolated = false;
  try { await crypto.decryptChunk(fileKey, attachmentId, 4, frame); }
  catch { isolated = true; }
  if (!isolated) throw new Error("per-chunk key isolation failed");
  const corrupted = frame.slice(); corrupted[corrupted.length - 5] ^= 0x01;
  let corruptionCaught = false;
  try { await crypto.decryptChunk(fileKey, attachmentId, 3, corrupted); }
  catch { corruptionCaught = true; }
  if (!corruptionCaught) throw new Error("corrupted chunk was not detected");

  // 5. Manifest (attachment metadata) seal/open under the conversation key.
  const manifestBytes = crypto.textToBytes(JSON.stringify({ name: "photo.jpg", size: 3 }));
  const metaCipher = await crypto.sealManifestBytes(convKey, manifestBytes);
  const manifestBack = JSON.parse(crypto.bytesToText(await crypto.openManifestBytes(convKey, metaCipher)));
  if (manifestBack.name !== "photo.jpg") throw new Error("manifest round trip failed");

  console.log("ALL CRYPTO CORE CHECKS PASSED");
})().catch((e) => { console.error("CRYPTO TEST FAILED:", e); process.exit(1); });
