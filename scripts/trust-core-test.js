const assert = require("node:assert/strict");
const TrustCore = require("../public/orbit-trust-core.js");

assert.equal(TrustCore.parseAutoLockMinutes(null), 5);
assert.equal(TrustCore.parseAutoLockMinutes(undefined), 5);
assert.equal(TrustCore.parseAutoLockMinutes(""), 5);
assert.equal(TrustCore.parseAutoLockMinutes("0"), 0);
assert.equal(TrustCore.parseAutoLockMinutes("1"), 1);
assert.equal(TrustCore.parseAutoLockMinutes("5"), 5);
assert.equal(TrustCore.parseAutoLockMinutes("15"), 15);
assert.equal(TrustCore.parseAutoLockMinutes("60"), 5);
assert.equal(TrustCore.parseAutoLockMinutes("invalid"), 5);

assert.deepEqual(TrustCore.safetyVerificationState(null, "new-fingerprint"), {
  verified: false,
  changed: false,
});
assert.deepEqual(TrustCore.safetyVerificationState("same", "same"), {
  verified: true,
  changed: false,
});
assert.deepEqual(TrustCore.safetyVerificationState("old", "new"), {
  verified: false,
  changed: true,
});

console.log("TRUST CORE CHECKS PASSED (default app lock and safety-number invalidation)");
