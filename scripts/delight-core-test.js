const assert = require("node:assert/strict");
const Delight = require("../public/orbit-delight-core.js");

assert.equal(Delight.transliterateHindi("namaste"), "नमस्ते");
assert.equal(Delight.transliterateHindi("chalo"), "चलो");
assert.equal(Delight.transliterateHindi("mera ghar"), "मेरा घर");
assert.equal(Delight.transliterateHindi("kyaa?"), "क्या?");
assert.equal(Delight.transliterateHindi("नमस्ते"), "नमस्ते");
assert.equal(Delight.transliterateHindi("hello!"), "हेल्लो!");
assert.equal(Delight.transliterateHindi("aap kaise hain?"), "आप कैसे हैं?");

const defaults = Delight.normalizeComfort();
assert.equal(defaults.fontScale, 100);
assert.equal(defaults.hapticsEnabled, false);
assert.equal(defaults.sound, "off");
assert.deepEqual(Delight.hapticPattern("core", defaults), []);
const haptics = Delight.normalizeComfort({ hapticsEnabled: true, haptics: { core: "double", distant: "soft" } });
assert.deepEqual(Delight.hapticPattern("core", haptics), [8, 48, 8]);
assert.deepEqual(Delight.hapticPattern("distant", haptics), [10]);
assert.equal(Delight.normalizeComfort({ fontScale: 999 }).fontScale, 145);
assert.equal(Delight.normalizeComfort({ direction: "sideways" }).direction, "auto");
assert.deepEqual(Delight.normalizeChatStyle({ accent: "lavender", wallpaper: "orbit" }), {
  accent: "lavender",
  wallpaper: "orbit",
});
assert.deepEqual(Delight.normalizeChatStyle({ accent: "url(javascript:alert(1))", wallpaper: "remote" }), {
  accent: "default",
  wallpaper: "none",
});

console.log(
  "DELIGHT CORE CHECKS PASSED (Hindi input assist, safe local preferences, per-ring haptics, chat style tokens)"
);
