const assert = require("node:assert/strict");
const Attention = require("../public/orbit-attention-core.js");

const defaults = Attention.defaultAttention();
assert.deepEqual(Attention.RINGS, ["core", "close", "known", "distant"]);
assert.equal(Attention.ringForContact(defaults, 11), "distant");
assert.equal(Attention.notificationDisposition(defaults, 11), "digest");
assert.equal(Attention.allows(defaults, 11, "calls"), true);
assert.equal(Attention.allows(defaults, 11, "relayOnly"), true, "Distant calls relay by default");
defaults.contacts["12"] = "core";
assert.equal(Attention.allows(defaults, 12, "relayOnly"), false, "Core calls may connect directly by default");
defaults.digest.enabled = false;
assert.equal(Attention.notificationDisposition(defaults, 11), "none");
defaults.digest.enabled = true;
defaults.contacts["12"] = "known";
assert.equal(Attention.notificationDisposition(defaults, 12), "immediate");
defaults.contacts["12"] = "core";
defaults.focus = true;
assert.equal(Attention.notificationDisposition(defaults, 12), "immediate");
assert.equal(Attention.notificationDisposition(defaults, 11), "queue");
assert.equal(Attention.notificationDisposition(defaults, 11, "knock"), "quiet");
assert.equal(Attention.notificationDisposition(defaults, 12, "knock"), "immediate");
assert.equal(Attention.allows(defaults, 12, "presence"), true);
assert.equal(Attention.allows(defaults, 11, "presence"), false);
assert.equal(Attention.messageExpiry(defaults, 11, 1000), null);

defaults.rules.close.disappearingSeconds = 86400;
defaults.contacts["13"] = "close";
assert.equal(Attention.messageExpiry(defaults, 13, 1000), 86_401_000);
defaults.rules.close.autoDownload = "small-images";
assert.equal(Attention.normalizeAttention(defaults).rules.close.autoDownload, "small-images");

const untrusted = Attention.normalizeAttention({
  v: 1,
  contacts: { __proto__: "core", 13: "root", 14: "core", "1e2": "close" },
  focus: "yes",
  rules: { core: { notifications: "send-everything", presence: 1, disappearingSeconds: 3601 } },
  drift: { enabled: true, days: 999 },
});
assert.equal(Attention.ringForContact(untrusted, 13), "distant");
assert.equal(Attention.ringForContact(untrusted, 14), "core");
assert.equal(untrusted.focus, false);
assert.equal(untrusted.rules.core.notifications, "immediate");
assert.equal(untrusted.rules.core.presence, true);
assert.equal(untrusted.rules.core.disappearingSeconds, 0);
assert.equal(untrusted.rules.core.relayOnly, false);
assert.equal(untrusted.drift.days, 7);

console.log("ATTENTION CORE CHECKS PASSED (private ring defaults, policy validation, Focus, expiry and routing)");
