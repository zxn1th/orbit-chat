(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitLocalSearch = api;
})(typeof self !== "undefined" ? self : this, function () {
  const DB_NAME = "orbit-local-search-v1";
  const DB_VERSION = 1;
  const STORE_NAME = "indexes";
  const RECORD_TYPES = new Set([
    "text",
    "reply",
    "intent",
    "knock",
    "poll",
    "vote",
    "event",
    "decision",
    "loop",
    "constellation",
    "moon",
    "capsule",
    "system",
    "attachment",
    "call",
  ]);

  function normalizeRecord(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const messageId = Number(value.messageId);
    const conversationId = Number(value.conversationId);
    const senderId = Number(value.senderId);
    const personId = Number(value.personId);
    const timestamp = Number(value.timestamp);
    if (
      ![messageId, conversationId, senderId, personId].every(Number.isSafeInteger) ||
      [messageId, conversationId, senderId, personId].some((id) => id < 1) ||
      !Number.isSafeInteger(timestamp) ||
      timestamp < 0 ||
      typeof value.messageKey !== "string" ||
      value.messageKey.length > 120 ||
      typeof value.text !== "string" ||
      value.text.length > 20_000
    )
      return null;
    const type = RECORD_TYPES.has(value.type) ? value.type : "text";
    return {
      messageId,
      conversationId,
      senderId,
      personId,
      timestamp,
      messageKey: value.messageKey,
      sourceRef: typeof value.sourceRef === "string" && value.sourceRef.length <= 120 ? value.sourceRef : "",
      username: typeof value.username === "string" ? value.username.slice(0, 32) : "",
      conversationName: typeof value.conversationName === "string" ? value.conversationName.slice(0, 80) : "",
      type,
      hasFile: value.hasFile === true,
      text: value.deleted || value.expired ? "" : value.text.slice(0, 4000),
      deleted: value.deleted === true,
      expired: value.expired === true,
    };
  }

  function searchableText(value) {
    const parts = [];
    const add = (item) => {
      if (typeof item === "string") parts.push(item);
      else if (Array.isArray(item)) item.forEach(add);
    };
    add(value);
    if (value && typeof value === "object" && !Array.isArray(value)) {
      for (const key of [
        "text",
        "quote",
        "question",
        "title",
        "description",
        "summary",
        "decision",
        "reason",
        "name",
        "url",
      ])
        add(value[key]);
      if (Array.isArray(value.options))
        value.options.forEach((option) => add(typeof option === "string" ? option : option?.label));
    }
    return parts.join(" ").slice(0, 20_000);
  }

  function fold(value) {
    return String(value || "")
      .normalize("NFKC")
      .toLocaleLowerCase();
  }

  function searchRecords(records, filters = {}) {
    const terms = fold(filters.query).trim().split(/\s+/).filter(Boolean);
    const start = Number(filters.from) || 0;
    const end = Number(filters.to) || Number.MAX_SAFE_INTEGER;
    const filtered = [];
    for (const source of records || []) {
      const record = normalizeRecord(source);
      if (!record || record.deleted || record.expired) continue;
      if (filters.conversationId && record.conversationId !== Number(filters.conversationId)) continue;
      if (filters.personId && record.personId !== Number(filters.personId)) continue;
      if (filters.type === "attachment" && !record.hasFile) continue;
      if (filters.type && filters.type !== "all" && filters.type !== "attachment" && record.type !== filters.type)
        continue;
      if (filters.hasFile === "yes" && !record.hasFile) continue;
      if (filters.hasFile === "no" && record.hasFile) continue;
      if (record.timestamp < start || record.timestamp > end) continue;
      if (filters.ring && filters.ring !== "all" && filters.ringForPerson?.(record.personId) !== filters.ring) continue;
      const text = fold(record.text);
      if (terms.length && !terms.every((term) => text.includes(term))) continue;
      filtered.push(record);
    }
    filtered.sort((a, b) => b.timestamp - a.timestamp || b.messageId - a.messageId);
    return filtered.slice(0, Math.max(1, Math.min(Number(filters.limit) || 100, 500)));
  }

  function nearestRecord(records, timestamp) {
    const target = Number(timestamp);
    if (!Number.isSafeInteger(target)) return null;
    let best = null;
    let distance = Number.POSITIVE_INFINITY;
    for (const source of records || []) {
      const record = normalizeRecord(source);
      if (!record || record.deleted || record.expired) continue;
      const nextDistance = Math.abs(record.timestamp - target);
      if (nextDistance < distance) {
        best = record;
        distance = nextDistance;
      }
    }
    return best;
  }

  function loopSuggestion(text) {
    const value = String(text || "").trim();
    if (!value || value.length > 4000) return null;
    const patterns = [
      {
        kind: "promise",
        pattern:
          /\b(?:i['’]?ll|i will|we['’]?ll|we will)\s+(?:send|share|call|check|book|bring|finish|review|reply|follow up|follow-up|take care of|look into|let you know|remind)\b/i,
      },
      { kind: "plan", pattern: /\b(?:let['’]?s|we should|we need to|remind me to|don['’]?t forget to)\s+\w+/i },
      { kind: "question", pattern: /\b(?:can|could|would|will) you\b[^?]{2,}\?\s*$/i },
    ];
    const match = patterns.find((item) => item.pattern.test(value));
    return match ? { kind: match.kind, text: value.slice(0, 500) } : null;
  }

  function openDb() {
    if (typeof indexedDB === "undefined")
      return Promise.reject(new Error("This browser does not support a local search index."));
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME, { keyPath: "id" });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("The local search index could not be opened."));
    });
  }

  async function getIndex(userId, conversationId) {
    const prefix = `${Number(userId)}:${Number(conversationId)}:`;
    const legacyId = `${Number(userId)}:${Number(conversationId)}`;
    const db = await openDb();
    try {
      return await new Promise((resolve, reject) => {
        const entries = [];
        const request = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) {
            entries.sort((a, b) => a.id.localeCompare(b.id));
            resolve(entries.map((entry) => entry.ciphertext));
            return;
          }
          if (cursor.key === legacyId || String(cursor.key).startsWith(prefix)) entries.push(cursor.value);
          cursor.continue();
        };
        request.onerror = () => reject(request.error);
      });
    } finally {
      db.close();
    }
  }

  async function putIndex(userId, conversationId, ciphertexts, count) {
    const chunks = Array.isArray(ciphertexts) ? ciphertexts : [ciphertexts];
    if (chunks.some((ciphertext) => typeof ciphertext !== "string" || !ciphertext.startsWith("osi:v1:"))) {
      throw new Error("Search index must be encrypted before local storage.");
    }
    const exactId = `${Number(userId)}:${Number(conversationId)}`;
    const prefix = `${exactId}:`;
    const db = await openDb();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        const store = tx.objectStore(STORE_NAME);
        const request = store.openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) {
            chunks.forEach((ciphertext, index) =>
              store.put({
                id: `${prefix}${String(index).padStart(6, "0")}`,
                ciphertext,
                count: Math.max(0, Number(count) || 0),
                updatedAt: Date.now(),
              })
            );
            return;
          }
          if (cursor.key === exactId || String(cursor.key).startsWith(prefix)) cursor.delete();
          cursor.continue();
        };
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error("The local search index could not be saved."));
      });
    } finally {
      db.close();
    }
  }

  async function clearAccount(userId) {
    const prefix = `${Number(userId)}:`;
    const db = await openDb();
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        const store = tx.objectStore(STORE_NAME);
        const request = store.openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) return;
          if (String(cursor.key).startsWith(prefix)) cursor.delete();
          cursor.continue();
        };
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  return {
    normalizeRecord,
    searchableText,
    searchRecords,
    nearestRecord,
    loopSuggestion,
    getIndex,
    putIndex,
    clearAccount,
  };
});
