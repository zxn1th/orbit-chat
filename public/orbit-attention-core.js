(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitAttentionCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const RINGS = ["core", "close", "known", "distant"];
  const RING_LABELS = { core: "Core", close: "Close", known: "Known", distant: "Distant" };
  const RING_ORDER = new Map(RINGS.map((ring, index) => [ring, index]));
  const EXPIRY_OPTIONS = new Set([0, 3600, 86400, 604800, 2592000]);
  const DEFAULT_RULES = {
    core: {
      notifications: "immediate",
      focusBypass: true,
      presence: true,
      typing: true,
      receipts: true,
      calls: true,
      relayOnly: false,
      disappearingSeconds: 0,
      autoDownload: "ask",
    },
    close: {
      notifications: "immediate",
      focusBypass: false,
      presence: true,
      typing: true,
      receipts: true,
      calls: true,
      relayOnly: false,
      disappearingSeconds: 0,
      autoDownload: "ask",
    },
    known: {
      notifications: "immediate",
      focusBypass: false,
      presence: false,
      typing: false,
      receipts: false,
      calls: true,
      relayOnly: false,
      disappearingSeconds: 0,
      autoDownload: "ask",
    },
    distant: {
      notifications: "digest",
      focusBypass: false,
      presence: false,
      typing: false,
      receipts: false,
      calls: true,
      relayOnly: true,
      disappearingSeconds: 0,
      autoDownload: "ask",
    },
  };

  function defaultAttention() {
    return {
      v: 1,
      contacts: {},
      rules: JSON.parse(JSON.stringify(DEFAULT_RULES)),
      focus: false,
      digest: { enabled: true },
      drift: { enabled: false, days: 7 },
    };
  }

  function normalizeAttention(value) {
    const defaults = defaultAttention();
    if (!value || typeof value !== "object" || Array.isArray(value) || value.v !== 1) return defaults;
    const out = defaults;
    if (value.contacts && typeof value.contacts === "object" && !Array.isArray(value.contacts)) {
      for (const [userId, ring] of Object.entries(value.contacts).slice(0, 500)) {
        if (/^[1-9]\d{0,8}$/.test(userId) && RING_ORDER.has(ring)) out.contacts[userId] = ring;
      }
    }
    for (const ring of RINGS) {
      const source = value.rules?.[ring];
      if (!source || typeof source !== "object" || Array.isArray(source)) continue;
      const rule = out.rules[ring];
      if (["immediate", "digest", "off"].includes(source.notifications)) rule.notifications = source.notifications;
      for (const field of ["focusBypass", "presence", "typing", "receipts", "calls", "relayOnly"]) {
        if (typeof source[field] === "boolean") rule[field] = source[field];
      }
      const expiry = Number(source.disappearingSeconds);
      if (EXPIRY_OPTIONS.has(expiry)) rule.disappearingSeconds = expiry;
      if (["ask", "small-images"].includes(source.autoDownload)) rule.autoDownload = source.autoDownload;
    }
    out.focus = value.focus === true;
    out.digest.enabled = value.digest?.enabled !== false;
    out.drift.enabled = value.drift?.enabled === true;
    if ([1, 3, 7, 14, 30].includes(Number(value.drift?.days))) out.drift.days = Number(value.drift.days);
    return out;
  }

  function ringForContact(attention, userId) {
    const id = String(Number(userId));
    const ring = attention?.contacts?.[id];
    return RING_ORDER.has(ring) ? ring : "distant";
  }

  function notificationDisposition(attention, senderId, kind = "message") {
    const safe = normalizeAttention(attention);
    const ring = ringForContact(safe, senderId);
    const rule = safe.rules[ring];
    if (rule.notifications === "off") return "none";
    if (safe.focus && !rule.focusBypass) return kind === "knock" ? "quiet" : "queue";
    if (kind === "knock" && safe.focus && rule.focusBypass) return "immediate";
    if (kind === "knock") return safe.digest.enabled ? "digest" : "none";
    if (rule.notifications === "digest") return safe.digest.enabled ? "digest" : "none";
    return "immediate";
  }

  function allows(attention, userId, capability) {
    const safe = normalizeAttention(attention);
    const ring = ringForContact(safe, userId);
    return Boolean(safe.rules[ring][capability]);
  }

  function messageExpiry(attention, recipientId, sentAt) {
    const safe = normalizeAttention(attention);
    const seconds = safe.rules[ringForContact(safe, recipientId)].disappearingSeconds;
    return seconds ? Number(sentAt) + seconds * 1000 : null;
  }

  function compareRing(a, b) {
    return (RING_ORDER.get(a) ?? RING_ORDER.get("distant")) - (RING_ORDER.get(b) ?? RING_ORDER.get("distant"));
  }

  function toBase64(bytes) {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  }
  function fromBase64(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }
  async function sealLocalCache(key, value) {
    if (!key || !value || typeof value !== "object") throw new Error("Local attention cache is unavailable.");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = new TextEncoder().encode(JSON.stringify(value));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
    return { v: 1, iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(ciphertext)) };
  }
  async function openLocalCache(key, value) {
    if (!key || value?.v !== 1 || typeof value.iv !== "string" || typeof value.ciphertext !== "string") {
      throw new Error("Local attention cache could not be opened.");
    }
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(value.iv) },
      key,
      fromBase64(value.ciphertext)
    );
    return JSON.parse(new TextDecoder().decode(plain));
  }

  return {
    RINGS,
    RING_LABELS,
    DEFAULT_RULES,
    defaultAttention,
    normalizeAttention,
    ringForContact,
    notificationDisposition,
    allows,
    messageExpiry,
    compareRing,
    sealLocalCache,
    openLocalCache,
  };
});
