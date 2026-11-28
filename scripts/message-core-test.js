const assert = require("node:assert/strict");
const MessageCore = require("../public/orbit-message-core.js");

const queuedMessage = {
  clientMessageId: "6f6a9d13-1111-4222-8333-444455556666",
  body: "e2:v2:encrypted-envelope",
  queuedAt: 1234,
};
const queued = MessageCore.addOutboxMessage([], queuedMessage);
assert.equal(queued.ok, true);
assert.deepEqual(queued.items, [queuedMessage]);
assert.equal(MessageCore.isValidOutbox(queued.items), true);
assert.equal(MessageCore.addOutboxMessage(queued.items, queuedMessage).items.length, 1);
assert.equal(MessageCore.addOutboxMessage([], { ...queuedMessage, body: "plaintext" }).ok, false);
const fullOutbox = Array.from({ length: 100 }, (_, index) => ({
  ...queuedMessage,
  clientMessageId: `6f6a9d13-1111-4222-8333-${String(index + 1).padStart(12, "0")}`,
}));
assert.equal(MessageCore.addOutboxMessage(fullOutbox, queuedMessage).ok, false);
assert.equal(MessageCore.removeOutboxMessage(queued.items, queuedMessage.clientMessageId).length, 0);

function record() {
  return {
    row: { sender_id: 1 },
    text: "first version",
    history: [],
    reactions: new Map(),
    receipts: new Map(),
    deleted: false,
    ready: true,
  };
}

const target = record();
assert.equal(MessageCore.applyOperation(target, { t: "react", body: { emoji: "🌌" } }, 2, 1), true);
assert.equal(MessageCore.applyOperation(target, { t: "react", body: { emoji: "💜" } }, 2, 1), true);
assert.equal(target.reactions.size, 1);
assert.equal(target.reactions.get(2), "💜");
assert.equal(MessageCore.applyOperation(target, { t: "react", body: { emoji: null } }, 2, 1), true);
assert.equal(target.reactions.size, 0);

assert.equal(MessageCore.applyOperation(target, { t: "edit", ts: 10, body: { text: "forged edit" } }, 2, 1), false);
assert.equal(target.text, "first version");
assert.equal(MessageCore.applyOperation(target, { t: "edit", ts: 11, body: { text: "second version" } }, 1, 1), true);
assert.equal(target.text, "second version");
assert.deepEqual(target.history, [{ text: "first version", at: 11 }]);

assert.equal(MessageCore.applyOperation(target, { t: "receipt", body: { state: "delivered" } }, 2, 1), true);
assert.equal(MessageCore.applyOperation(target, { t: "receipt", body: { state: "seen" } }, 2, 1), true);
assert.equal(MessageCore.applyOperation(target, { t: "receipt", body: { state: "delivered" } }, 2, 1), false);
assert.equal(target.receipts.get(2), "seen");
assert.equal(MessageCore.applyOperation(target, { t: "receipt", body: { state: "seen" } }, 1, 1), false);

const notReady = record();
notReady.ready = false;
assert.equal(MessageCore.applyOperation(notReady, { t: "edit", ts: 12, body: { text: "later" } }, 1, 1), false);
assert.equal(notReady.text, "first version");

const receiptEnvelope = { t: "receipt", ref: null, body: { state: "seen", refs: ["legacy:1", "message-2"] } };
assert.deepEqual(MessageCore.expandReceiptBatch(receiptEnvelope), [
  { t: "receipt", ref: "legacy:1", body: { state: "seen" } },
  { t: "receipt", ref: "message-2", body: { state: "seen" } },
]);
assert.deepEqual(
  MessageCore.expandReceiptBatch({ ...receiptEnvelope, body: { state: "seen", refs: Array(41).fill("id") } }),
  []
);

assert.equal(MessageCore.applyOperation(target, { t: "delete" }, 2, 1), false);
assert.equal(MessageCore.applyOperation(target, { t: "delete" }, 1, 1), true);
assert.equal(MessageCore.applyOperation(target, { t: "react", body: { emoji: "❤️" } }, 2, 1), false);

console.log("MESSAGE CORE CHECKS PASSED (operations, receipt limits, encrypted outbox validation and deduplication)");
