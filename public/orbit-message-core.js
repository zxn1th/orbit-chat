(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitMessageCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const OPERATION_TYPES = new Set(["react", "edit", "delete", "receipt"]);
  const RECEIPT_RANK = { delivered: 1, seen: 2 };

  function expandReceiptBatch(envelope) {
    if (envelope?.t !== "receipt" || envelope.ref !== null || !Array.isArray(envelope.body?.refs)) return null;
    if (envelope.body.refs.length > 40) return [];
    const uniqueRefs = [...new Set(envelope.body.refs.filter(ref => typeof ref === "string" && ref.length > 0 && ref.length <= 100))];
    if (uniqueRefs.length !== envelope.body.refs.length) return [];
    const state = envelope.body.state;
    if (!Object.hasOwn(RECEIPT_RANK, state)) return [];
    return uniqueRefs.map(ref => ({ ...envelope, ref, body: { state } }));
  }

  function isOutboxMessage(item) {
    return item && typeof item.clientMessageId === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(item.clientMessageId) &&
      typeof item.body === "string" && item.body.startsWith("e2:v2:") && item.body.length <= 12000 &&
      Number.isFinite(item.queuedAt) &&
      (!Object.hasOwn(item, "keyEpoch") || Number.isSafeInteger(item.keyEpoch) && item.keyEpoch >= 0) &&
      (!Object.hasOwn(item, "notificationKind") || item.notificationKind === "knock");
  }

  function isValidOutbox(items) {
    return Array.isArray(items) && items.length <= 100 && items.every(isOutboxMessage) &&
      new Set(items.map(item => item.clientMessageId)).size === items.length;
  }

  function addOutboxMessage(items, message) {
    if (!isValidOutbox(items) || !isOutboxMessage(message)) {
      return { ok: false, items, error: "This encrypted message cannot be queued." };
    }
    if (items.some(item => item.clientMessageId === message.clientMessageId)) {
      return { ok: true, items, added: false };
    }
    if (items.length >= 100) {
      return { ok: false, items, error: "The encrypted outbox is full. Reconnect and send its queued messages first." };
    }
    return { ok: true, items: [...items, message], added: true };
  }

  function removeOutboxMessage(items, clientMessageId) {
    return items.filter(item => item.clientMessageId !== clientMessageId);
  }

  function applyOperation(record, envelope, actorId, currentUserId) {
    if (!record || !OPERATION_TYPES.has(envelope?.t)) return false;
    const actor = Number(actorId);
    if (!Number.isSafeInteger(actor) || actor < 1) return false;

    if (envelope.t === "react") {
      if (record.deleted) return false;
      const emoji = typeof envelope.body === "string" ? envelope.body : envelope.body?.emoji;
      const validEmoji = typeof emoji === "string" && emoji.length > 0 && [...emoji].length <= 16;
      const previous = record.reactions.get(actor);
      if (validEmoji) {
        if (previous === emoji) return false;
        record.reactions.set(actor, emoji);
      } else {
        if (!previous) return false;
        record.reactions.delete(actor);
      }
      return true;
    }

    if (envelope.t === "edit") {
      if (record.deleted || !record.ready || actor !== Number(record.row.sender_id) ||
          typeof envelope.body?.text !== "string" || envelope.body.text.length > 4000 ||
          envelope.body.text === record.text) return false;
      record.history.push({ text: record.text, at: envelope.ts });
      record.text = envelope.body.text;
      return true;
    }

    if (envelope.t === "delete") {
      if (record.deleted || !record.ready || actor !== Number(record.row.sender_id)) return false;
      record.deleted = true;
      return true;
    }

    if (actor === Number(currentUserId) || record.deleted) return false;
    const nextState = envelope.body?.state;
    if (!Object.hasOwn(RECEIPT_RANK, nextState)) return false;
    const previous = record.receipts.get(actor);
    if ((RECEIPT_RANK[previous] || 0) >= RECEIPT_RANK[nextState]) return false;
    record.receipts.set(actor, nextState);
    return true;
  }

  return { expandReceiptBatch, applyOperation, isOutboxMessage, isValidOutbox, addOutboxMessage, removeOutboxMessage };
});
