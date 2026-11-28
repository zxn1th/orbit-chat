"use strict";
const assert = require("node:assert/strict");
const Search = require("../public/orbit-local-search.js");

const records = [
  {
    messageId: 1,
    conversationId: 5,
    senderId: 2,
    personId: 2,
    timestamp: 1000,
    messageKey: "message-1",
    username: "mira",
    conversationName: "Mira",
    type: "text",
    hasFile: false,
    text: "I will send the quiet rose palette tomorrow",
  },
  {
    messageId: 2,
    conversationId: 5,
    senderId: 1,
    personId: 2,
    timestamp: 2000,
    messageKey: "message-2",
    username: "me",
    conversationName: "Mira",
    type: "reply",
    hasFile: true,
    text: "Attached the lavender reference",
  },
  {
    messageId: 3,
    conversationId: 8,
    senderId: 4,
    personId: 4,
    timestamp: 3000,
    messageKey: "message-3",
    username: "sam",
    conversationName: "Studio",
    type: "poll",
    hasFile: false,
    text: "Choose a direction: rose or lavender",
  },
  {
    messageId: 4,
    conversationId: 5,
    senderId: 2,
    personId: 2,
    timestamp: 4000,
    messageKey: "message-4",
    username: "mira",
    conversationName: "Mira",
    type: "text",
    hasFile: false,
    text: "This one was deleted",
    deleted: true,
  },
];

assert.equal(Search.normalizeRecord({ ...records[0], text: "x".repeat(4500) }).text.length, 4000);
assert.equal(Search.normalizeRecord({ ...records[0], text: "deleted text", deleted: true }).text, "");
assert.equal(Search.normalizeRecord({ ...records[0], sourceRef: "message-4" }).sourceRef, "message-4");
assert.equal(Search.normalizeRecord({ ...records[0], type: "constellation" }).type, "constellation");
assert.equal(Search.normalizeRecord({ ...records[0], conversationId: 0 }), null);
assert.equal(
  Search.searchableText({ question: "Where?", options: [{ label: "Rose" }, { label: "Lavender" }] }),
  "Where? Rose Lavender"
);

assert.deepEqual(
  Search.searchRecords(records, { query: "QUIET rose" }).map((record) => record.messageId),
  [1]
);
assert.deepEqual(
  Search.searchRecords(records, { conversationId: 5, personId: 2, ring: "close", ringForPerson: () => "close" }).map(
    (record) => record.messageId
  ),
  [2, 1]
);
assert.deepEqual(
  Search.searchRecords(records, { type: "attachment" }).map((record) => record.messageId),
  [2]
);
assert.deepEqual(
  Search.searchRecords(records, { type: "poll" }).map((record) => record.messageId),
  [3]
);
assert.deepEqual(
  Search.searchRecords([{ ...records[0], type: "constellation" }], { type: "constellation" }).map(
    (record) => record.messageId
  ),
  [1]
);
assert.deepEqual(
  Search.searchRecords(records, { hasFile: "no", from: 2000, to: 3000 }).map((record) => record.messageId),
  [3]
);
assert.equal(Search.nearestRecord(records, 3900).messageId, 3);
assert.equal(Search.nearestRecord(records, 4000).messageId, 3);
assert.equal(Search.loopSuggestion("I'll send the notes tonight")?.kind, "promise");
assert.equal(Search.loopSuggestion("Could you confirm the time?")?.kind, "question");
assert.equal(Search.loopSuggestion("What's your name?"), null);
assert.equal(Search.loopSuggestion("We had a nice evening."), null);

console.log("LOCAL SEARCH CHECKS PASSED (normalization, filters, Warp dates and local loop hints)");
