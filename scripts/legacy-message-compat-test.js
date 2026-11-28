const assert = require("node:assert/strict");
const nodeCrypto = require("node:crypto");
const OrbitCrypto = require("../public/orbit-crypto-core.js");

// Frozen e2:v1 fixture created with the pre-v2 client format from the repository
// baseline: 12-byte nonce followed by WebCrypto-compatible AES-GCM ciphertext.
const LEGACY_KEY = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");
const LEGACY_NONCE = Buffer.from("101112131415161718191a1b", "hex");
const LEGACY_TEXT = "Legacy Orbit message: hello 🌌";
const LEGACY_FIXTURE = "e2:v1:EBESExQVFhcYGRobMZv/dyqwGvy4F2FpLxQMIKQxKWsh4j/Ui5WNR67L2FcpjydnE+oKImhVQj+twSdA";

function oldClientEncrypt(key, nonce, plaintext) {
  const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
  return "e2:v1:" + Buffer.concat([nonce, encrypted]).toString("base64");
}

function oldClientDecrypt(body, key) {
  if (typeof body !== "string" || !body.startsWith("e2:v1:")) throw new Error("Unsupported encrypted message format.");
  const frame = Buffer.from(body.slice("e2:v1:".length), "base64");
  if (frame.length <= 28) throw new Error("Ciphertext frame is too short.");
  const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, frame.subarray(0, 12));
  decipher.setAuthTag(frame.subarray(-16));
  return Buffer.concat([decipher.update(frame.subarray(12, -16)), decipher.final()]).toString("utf8");
}

(async () => {
  assert.equal(oldClientEncrypt(LEGACY_KEY, LEGACY_NONCE, LEGACY_TEXT), LEGACY_FIXTURE);
  assert.equal(oldClientDecrypt(LEGACY_FIXTURE, LEGACY_KEY), LEGACY_TEXT);
  assert.equal(await OrbitCrypto.decryptBodyText(new Uint8Array(LEGACY_KEY), LEGACY_FIXTURE), LEGACY_TEXT);

  const newClientV1 = await OrbitCrypto.encryptBodyText(new Uint8Array(LEGACY_KEY), "Written by the updated client");
  assert.equal(oldClientDecrypt(newClientV1, LEGACY_KEY), "Written by the updated client");

  const signing = await OrbitCrypto.generateSigningKeyPair();
  const signingPrivate = await OrbitCrypto.importSigningPrivateKey(signing.privateKeyB64);
  const envelope = {
    v: 2,
    t: "text",
    id: "3f6a9d13-1111-4222-8333-444455556666",
    ref: null,
    ts: Date.now(),
    sig: "",
    body: "A new-client message",
  };
  envelope.sig = await OrbitCrypto.signMessageEnvelope(signingPrivate, envelope, 7);
  const newClientV2 = await OrbitCrypto.encryptMessageEnvelope(new Uint8Array(LEGACY_KEY), envelope);
  assert.throws(() => oldClientDecrypt(newClientV2, LEGACY_KEY), /Unsupported encrypted message format/);
  assert.equal(
    (await OrbitCrypto.decryptMessageEnvelope(new Uint8Array(LEGACY_KEY), newClientV2)).body,
    "A new-client message"
  );

  console.log("LEGACY MESSAGE COMPATIBILITY PASSED (old v1 fixture, cross-client writes, documented v2 boundary)");
})().catch((error) => {
  console.error("LEGACY MESSAGE COMPATIBILITY FAILED:", error);
  process.exitCode = 1;
});
