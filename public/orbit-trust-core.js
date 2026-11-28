(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitTrustCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const AUTO_LOCK_MINUTES = new Set([0, 1, 5, 15]);

  function parseAutoLockMinutes(value) {
    if (value === null || value === undefined || value === "") return 5;
    const minutes = Number(value);
    return AUTO_LOCK_MINUTES.has(minutes) ? minutes : 5;
  }

  function safetyVerificationState(savedFingerprint, currentFingerprint) {
    const hasSavedFingerprint = typeof savedFingerprint === "string" && savedFingerprint.length > 0;
    return {
      verified: hasSavedFingerprint && savedFingerprint === currentFingerprint,
      changed: hasSavedFingerprint && savedFingerprint !== currentFingerprint,
    };
  }

  return { parseAutoLockMinutes, safetyVerificationState };
});
