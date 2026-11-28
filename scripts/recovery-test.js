const crypto = require("../public/orbit-crypto-core.js");
const {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} = require("@scure/bip39");
const { wordlist } = require("@scure/bip39/wordlists/english.js");
const { split, combine } = require("shamir-secret-sharing");

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function equalBytes(left, right) {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

(async () => {
  const zeroEntropy = new Uint8Array(32);
  const knownPhrase = `${Array(23).fill("abandon").join(" ")} art`;
  assert(entropyToMnemonic(zeroEntropy, wordlist) === knownPhrase, "BIP-39 256-bit vector does not match");
  assert(equalBytes(mnemonicToEntropy(knownPhrase, wordlist), zeroEntropy), "BIP-39 vector did not restore its entropy");
  assert(validateMnemonic(knownPhrase, wordlist), "known 24-word recovery phrase was rejected");
  assert(!validateMnemonic(`${Array(23).fill("abandon").join(" ")} abandon`, wordlist), "bad mnemonic checksum was accepted");

  const generated = generateMnemonic(wordlist, 256);
  assert(generated.split(" ").length === 24 && validateMnemonic(generated, wordlist), "generated Recovery Key is not a valid 24-word phrase");
  const entropy = mnemonicToEntropy(generated, wordlist);
  const salt = crypto.randomBytes(16);
  const key = await crypto.deriveHkdfBytes(entropy, crypto.bytesToB64(salt), "orbit-recovery-bundle-v1", 32);
  const bundle = JSON.stringify({ v:1, identityPrivateKeyB64:"private identity bytes", signaturePrivateKeyB64:"private signing bytes" });
  const ciphertext = await crypto.sealValue(key, crypto.textToBytes(bundle));
  const opened = crypto.bytesToText(await crypto.openValue(key, ciphertext));
  assert(opened === bundle, "encrypted recovery bundle did not round-trip");

  const wrongEntropy = crypto.randomBytes(32);
  const wrongKey = await crypto.deriveHkdfBytes(wrongEntropy, crypto.bytesToB64(salt), "orbit-recovery-bundle-v1", 32);
  let wrongPhraseRejected = false;
  try { await crypto.openValue(wrongKey, ciphertext); } catch { wrongPhraseRejected = true; }
  assert(wrongPhraseRejected, "wrong Recovery Key opened the backup");

  const recoverySecret = crypto.randomBytes(32);
  const recoveryShares = await split(recoverySecret, 3, 2);
  assert(recoveryShares.length === 3, "social recovery did not produce three shares");
  const restored = await combine([recoveryShares[0], recoveryShares[2]]);
  assert(equalBytes(restored, recoverySecret), "two of three recovery shares did not reconstruct the secret");
  let insufficientRejected = false;
  try { await combine([recoveryShares[0]]); } catch { insufficientRejected = true; }
  assert(insufficientRejected, "social recovery accepted fewer than two shares");

  const sealedShare = await crypto.sealValue(recoverySecret, crypto.textToBytes("recovery bundle integrity"));
  const corruptedShares = recoveryShares[0].slice();
  corruptedShares[corruptedShares.length - 1] ^= 1;
  const corruptedSecret = await combine([corruptedShares, recoveryShares[1]]);
  let corruptIntegrityRejected = false;
  try { await crypto.openValue(corruptedSecret, sealedShare); } catch { corruptIntegrityRejected = true; }
  assert(corruptIntegrityRejected, "reconstructed secret with a corrupted share passed AES-GCM integrity");

  console.log("RECOVERY CRYPTO CHECKS PASSED (BIP-39 vector, wrong key, 2-of-3 shares, integrity)");
})().catch((error) => {
  console.error("RECOVERY CRYPTO CHECKS FAILED:", error);
  process.exit(1);
});
