/* Shared call state, signalling canonicalization and quality policy. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitCallCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const END_REASONS = new Set(["completed", "declined", "missed", "busy", "failed", "network", "cancelled"]);
  const TRANSITIONS = {
    idle: new Set(["ringing", "ended"]),
    ringing: new Set(["connecting", "ended"]),
    connecting: new Set(["connected", "reconnecting", "ended"]),
    connected: new Set(["reconnecting", "ended"]),
    reconnecting: new Set(["connected", "ended"]),
    ended: new Set(),
  };
  const QUALITY_LEVELS = ["excellent", "good", "limited", "poor"];
  const POOR_NETWORK_AUDIO_ONLY_DELAY_MS = 12_000;

  function createCallState(callId = null) {
    return { callId, state: "idle", reason: null, revision: 0, lastSequence: 0 };
  }

  function transitionCall(state, next, options = {}) {
    if (!state || !Object.hasOwn(TRANSITIONS, state.state) || !Object.hasOwn(TRANSITIONS, next)) {
      throw new TypeError("Unknown call state.");
    }
    const sequence = Number(options.sequence ?? state.lastSequence + 1);
    if (!Number.isSafeInteger(sequence) || sequence < 1) throw new TypeError("Invalid call sequence.");
    if (sequence <= state.lastSequence) return state;
    if (!TRANSITIONS[state.state].has(next)) throw new Error(`Invalid call transition: ${state.state} → ${next}.`);
    let reason = null;
    if (next === "ended") {
      reason = String(options.reason || "");
      if (!END_REASONS.has(reason)) throw new Error("An ended call needs a valid reason.");
    }
    return { ...state, state: next, reason, revision: state.revision + 1, lastSequence: sequence };
  }

  function stableJson(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`)
      .join(",")}}`;
  }

  function canonicalCallStart(value) {
    if (
      !value ||
      !/^[a-f0-9]{32}$/.test(String(value.callId)) ||
      !Number.isSafeInteger(Number(value.conversationId)) ||
      Number(value.conversationId) < 1 ||
      !["audio", "video"].includes(value.mode) ||
      !Number.isSafeInteger(Number(value.keyEpoch)) ||
      Number(value.keyEpoch) < 0 ||
      !Number.isSafeInteger(Number(value.callEpoch)) ||
      Number(value.callEpoch) < 1 ||
      typeof value.mediaKeyWrap !== "string" ||
      value.mediaKeyWrap.length > 4096 ||
      typeof value.nonce !== "string" ||
      !/^[a-f0-9]{32}$/.test(value.nonce) ||
      !Number.isSafeInteger(Number(value.fromUserId)) ||
      Number(value.fromUserId) < 1 ||
      !Number.isSafeInteger(Number(value.toUserId)) ||
      Number(value.toUserId) < 1
    ) {
      throw new TypeError("Invalid signed call invitation.");
    }
    return JSON.stringify([
      "orbit-call-start-v1",
      value.callId,
      Number(value.conversationId),
      value.mode,
      Number(value.keyEpoch),
      Number(value.callEpoch),
      value.mediaKeyWrap,
      value.nonce,
      Number(value.fromUserId),
      Number(value.toUserId),
    ]);
  }

  function canonicalCallSignal(value) {
    if (
      !value ||
      !/^[a-f0-9]{32}$/.test(String(value.callId)) ||
      !Number.isSafeInteger(Number(value.conversationId)) ||
      Number(value.conversationId) < 1 ||
      !Number.isSafeInteger(Number(value.sequence)) ||
      Number(value.sequence) < 1 ||
      !Number.isSafeInteger(Number(value.fromUserId)) ||
      Number(value.fromUserId) < 1 ||
      !Number.isSafeInteger(Number(value.toUserId)) ||
      Number(value.toUserId) < 1 ||
      !value.signal ||
      typeof value.signal !== "object" ||
      Array.isArray(value.signal)
    ) {
      throw new TypeError("Invalid signed call signal.");
    }
    return JSON.stringify([
      "orbit-call-signal-v1",
      value.callId,
      Number(value.conversationId),
      Number(value.sequence),
      Number(value.fromUserId),
      Number(value.toUserId),
      stableJson(value.signal),
    ]);
  }

  function canonicalGroupCallStart(value) {
    if (
      !value ||
      !/^[a-f0-9]{32}$/.test(String(value.callId)) ||
      !Number.isSafeInteger(Number(value.conversationId)) ||
      Number(value.conversationId) < 1 ||
      !["audio", "video"].includes(value.mode) ||
      !Number.isSafeInteger(Number(value.keyEpoch)) ||
      Number(value.keyEpoch) < 0 ||
      !Number.isSafeInteger(Number(value.fromUserId)) ||
      Number(value.fromUserId) < 1 ||
      !Array.isArray(value.wraps) ||
      value.wraps.length < 1 ||
      value.wraps.length > 24 ||
      (value.creatorWrap !== undefined &&
        (typeof value.creatorWrap !== "string" ||
          !value.creatorWrap.startsWith("cw:v1:") ||
          value.creatorWrap.length > 4096))
    ) {
      throw new TypeError("Invalid signed group call invitation.");
    }
    const seen = new Set();
    const wraps = value.wraps
      .map((item) => {
        const userId = Number(item?.userId);
        if (
          !Number.isSafeInteger(userId) ||
          userId < 1 ||
          userId === Number(value.fromUserId) ||
          seen.has(userId) ||
          typeof item.wrap !== "string" ||
          !item.wrap.startsWith("cw:v1:") ||
          item.wrap.length > 4096
        ) {
          throw new TypeError("Invalid group call key wrap.");
        }
        seen.add(userId);
        return [userId, item.wrap];
      })
      .sort((a, b) => a[0] - b[0]);
    const canonical = [
      "orbit-group-call-start-v1",
      value.callId,
      Number(value.conversationId),
      value.mode,
      Number(value.keyEpoch),
      Number(value.fromUserId),
      wraps,
    ];
    if (value.creatorWrap !== undefined) canonical.push("creator-wrap", value.creatorWrap);
    return JSON.stringify(canonical);
  }

  function qualityFromStats(stats = {}) {
    const loss = Math.max(0, Number(stats.packetLossPercent) || 0);
    const rtt = Math.max(0, Number(stats.rttMs) || 0);
    const downlink = Math.max(0, Number(stats.downlinkKbps) || 0);
    if (loss >= 12 || rtt >= 500 || (downlink > 0 && downlink < 160))
      return { level: "poor", reason: loss >= 12 ? "packet loss" : rtt >= 500 ? "latency" : "low bandwidth" };
    if (loss >= 6 || rtt >= 300 || (downlink > 0 && downlink < 400))
      return { level: "limited", reason: loss >= 6 ? "packet loss" : rtt >= 300 ? "latency" : "low bandwidth" };
    if (loss >= 2 || rtt >= 180 || (downlink > 0 && downlink < 900))
      return { level: "good", reason: loss >= 2 ? "packet loss" : rtt >= 180 ? "latency" : "bandwidth" };
    return { level: "excellent", reason: null };
  }

  function mediaProfile(quality, mode = "video", lowData = false) {
    const level = QUALITY_LEVELS.includes(quality) ? quality : "good";
    if (mode !== "video") return { maxBitrate: 32000, maxFramerate: 0, width: 0, audioOnly: true };
    if (lowData || level === "poor") return { maxBitrate: 180000, maxFramerate: 10, width: 320, audioOnly: false };
    if (level === "limited") return { maxBitrate: 350000, maxFramerate: 15, width: 640, audioOnly: false };
    if (level === "good") return { maxBitrate: 900000, maxFramerate: 24, width: 960, audioOnly: false };
    return { maxBitrate: 1800000, maxFramerate: 30, width: 1280, audioOnly: false };
  }

  function counterDelta(currentValue, previousValue = 0) {
    const current = Number(currentValue);
    const previous = Number(previousValue);
    const safeCurrent = Number.isFinite(current) ? Math.max(0, current) : 0;
    const safePrevious = Number.isFinite(previous) ? Math.max(0, previous) : 0;
    return safeCurrent >= safePrevious ? safeCurrent - safePrevious : safeCurrent;
  }

  function selectActiveSpeaker(levels = {}, currentSpeaker = null) {
    const entries = Object.entries(levels)
      .map(([identity, level]) => [String(identity), Number(level)])
      .filter(([, level]) => Number.isFinite(level) && level >= 0 && level <= 1)
      .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]));
    const strongest = entries[0];
    if (!strongest || strongest[1] < 0.03) return null;
    const current = entries.find(([identity]) => identity === String(currentSpeaker));
    if (current && current[1] >= 0.02 && strongest[1] < current[1] * 1.35) return current[0];
    return strongest[0];
  }

  function suggestCallFollowUps(lines = []) {
    if (!Array.isArray(lines)) return [];
    const actionLanguage =
      /\b(?:i(?:['’]?ll| will)|we should|we need to|can you|could you|remind me|follow up|please (?:send|share|check|review|confirm|book|schedule)|let['’]s)\b/i;
    const suggestions = [];
    const seen = new Set();
    for (const value of lines) {
      if (typeof value !== "string") continue;
      const text = value.replace(/\s+/g, " ").trim().slice(0, 180);
      const key = text.toLocaleLowerCase().replace(/[’‘]/g, "'");
      if (!text || !actionLanguage.test(text) || seen.has(key)) continue;
      seen.add(key);
      suggestions.push(text);
      if (suggestions.length === 3) break;
    }
    return suggestions;
  }

  function shortVerificationCode(safetyNumber) {
    if (typeof safetyNumber !== "string") throw new TypeError("A safety number is required.");
    const digits = safetyNumber.replace(/\s+/g, "");
    if (!/^(?:\d{40}|\d{60})$/.test(digits))
      throw new TypeError("A complete 40- or 60-digit safety number is required.");
    return digits
      .slice(0, 12)
      .match(/.{1,4}/g)
      .join(" ");
  }

  return {
    END_REASONS,
    QUALITY_LEVELS,
    POOR_NETWORK_AUDIO_ONLY_DELAY_MS,
    createCallState,
    transitionCall,
    stableJson,
    canonicalCallStart,
    canonicalCallSignal,
    canonicalGroupCallStart,
    qualityFromStats,
    mediaProfile,
    counterDelta,
    selectActiveSpeaker,
    suggestCallFollowUps,
    shortVerificationCode,
  };
});
