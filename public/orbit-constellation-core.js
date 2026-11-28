(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitConstellationCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  const KINDS = new Set(["message", "link", "file", "decision", "loop", "event", "poll"]);

  function normalizeOperation(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const action = value.action === "pin" || value.action === "remove" ? value.action : null;
    const sourceRef = typeof value.sourceRef === "string" ? value.sourceRef.trim() : "";
    const messageId = Number(value.messageId);
    const timestamp = Number(value.timestamp);
    const senderId = Number(value.senderId);
    if (
      !action ||
      !sourceRef ||
      sourceRef.length > 120 ||
      !Number.isSafeInteger(messageId) ||
      messageId < 1 ||
      !Number.isSafeInteger(timestamp) ||
      timestamp < 0 ||
      !Number.isSafeInteger(senderId) ||
      senderId < 1
    )
      return null;
    return {
      action,
      sourceRef,
      kind: KINDS.has(value.kind) ? value.kind : "message",
      label: typeof value.label === "string" ? value.label.trim().slice(0, 400) : "Pinned item",
      messageId,
      timestamp,
      senderId,
    };
  }

  function reduceOperations(values) {
    const operations = (values || []).map(normalizeOperation).filter(Boolean);
    operations.sort((left, right) => left.timestamp - right.timestamp || left.messageId - right.messageId);
    const items = new Map();
    for (const operation of operations) {
      if (operation.action === "remove") items.delete(operation.sourceRef);
      else items.set(operation.sourceRef, operation);
    }
    return [...items.values()].sort(
      (left, right) => right.timestamp - left.timestamp || right.messageId - left.messageId
    );
  }

  return { normalizeOperation, reduceOperations };
});
