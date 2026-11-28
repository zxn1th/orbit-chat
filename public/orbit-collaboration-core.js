(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitCollaborationCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const POLL_OPTION_ID = /^[a-zA-Z0-9_-]{1,48}$/;
  const RSVP_STATES = new Set(["going", "maybe", "declined"]);
  const MAX_LOCATION_SHARE_MS = 60 * 60 * 1000;

  function normalizePoll(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const question = typeof value.question === "string" ? value.question.trim().slice(0, 280) : "";
    if (!question || !Array.isArray(value.options) || value.options.length < 2 || value.options.length > 8) return null;
    const options = [];
    const seen = new Set();
    for (const option of value.options) {
      const id = String(option?.id || "");
      const label = typeof option?.label === "string" ? option.label.trim().slice(0, 100) : "";
      if (!POLL_OPTION_ID.test(id) || !label || seen.has(id)) return null;
      seen.add(id);
      options.push({ id, label });
    }
    const closesAt = value.closesAt == null ? null : Number(value.closesAt);
    if (closesAt != null && (!Number.isSafeInteger(closesAt) || closesAt < 1)) return null;
    return { question, options, closesAt, allowMultiple: value.allowMultiple === true };
  }

  function validTimeZone(value) {
    if (typeof value !== "string" || value.length < 1 || value.length > 80) return false;
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: value });
      return true;
    } catch {
      return false;
    }
  }

  function normalizeEvent(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const title = typeof value.title === "string" ? value.title.trim().slice(0, 120) : "";
    const description = typeof value.description === "string" ? value.description.trim().slice(0, 2000) : "";
    const startsAt = Number(value.startsAt);
    const timeZone = value.timeZone;
    if (!title || !Number.isSafeInteger(startsAt) || startsAt < 1 || !validTimeZone(timeZone)) return null;
    return { title, description, startsAt, timeZone };
  }

  function normalizeLocationShare(value, now = Date.now()) {
    const latitude = Number(value?.latitude);
    const longitude = Number(value?.longitude);
    const expiresAt = Number(value?.expiresAt);
    if (
      !Number.isFinite(latitude) ||
      latitude < -90 ||
      latitude > 90 ||
      !Number.isFinite(longitude) ||
      longitude < -180 ||
      longitude > 180 ||
      !Number.isSafeInteger(expiresAt) ||
      expiresAt <= now ||
      expiresAt > now + MAX_LOCATION_SHARE_MS
    )
      return null;
    return {
      latitude: Number(latitude.toFixed(2)),
      longitude: Number(longitude.toFixed(2)),
      expiresAt,
    };
  }

  function applyPollVote(votes, value, actorId, messageId, poll, serverCreatedAt) {
    const actor = Number(actorId);
    const rowId = Number(messageId);
    const safePoll = normalizePoll(poll);
    if (
      !(votes instanceof Map) ||
      !safePoll ||
      !Number.isSafeInteger(actor) ||
      actor < 1 ||
      !Number.isSafeInteger(rowId) ||
      rowId < 1
    )
      return false;
    const ids = Array.isArray(value?.optionIds) ? [...new Set(value.optionIds.map(String))] : [];
    const allowed = new Set(safePoll.options.map((option) => option.id));
    if (
      !ids.length ||
      ids.length > (safePoll.allowMultiple ? safePoll.options.length : 1) ||
      ids.some((id) => !allowed.has(id))
    )
      return false;
    const parsedCreatedAt = Number(serverCreatedAt);
    const createdAt = Number.isSafeInteger(parsedCreatedAt) ? parsedCreatedAt : Date.parse(serverCreatedAt);
    if (safePoll.closesAt && (!Number.isSafeInteger(createdAt) || createdAt >= safePoll.closesAt)) return false;
    const previous = votes.get(actor);
    if (previous && previous.messageId >= rowId) return false;
    votes.set(actor, { optionIds: ids, messageId: rowId });
    return true;
  }

  function applyEventRsvp(rsvps, value, actorId, messageId, event, now = Date.now()) {
    const actor = Number(actorId);
    const rowId = Number(messageId);
    if (
      !(rsvps instanceof Map) ||
      !normalizeEvent(event) ||
      !Number.isSafeInteger(actor) ||
      actor < 1 ||
      !Number.isSafeInteger(rowId) ||
      rowId < 1 ||
      !RSVP_STATES.has(value?.status)
    )
      return false;
    const previous = rsvps.get(actor);
    if (previous && previous.messageId >= rowId) return false;
    const locationShare = normalizeLocationShare(value.locationShare, now);
    rsvps.set(actor, {
      status: value.status,
      messageId: rowId,
      locationShare,
    });
    return true;
  }

  function visibleLocationShare(value, now = Date.now()) {
    const safe = normalizeLocationShare(value, now);
    return safe && safe.expiresAt > now ? safe : null;
  }

  return {
    MAX_LOCATION_SHARE_MS,
    canVote: (poll, now = Date.now()) => {
      const safePoll = normalizePoll(poll);
      return Boolean(safePoll && (!safePoll.closesAt || now < safePoll.closesAt));
    },
    normalizePoll,
    normalizeEvent,
    validTimeZone,
    normalizeLocationShare,
    applyPollVote,
    applyEventRsvp,
    visibleLocationShare,
  };
});
