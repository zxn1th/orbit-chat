"use strict";
const assert = require("node:assert/strict");
const Constellation = require("../public/orbit-constellation-core.js");

const operations = [
  {
    action: "pin",
    sourceRef: "source-a",
    kind: "decision",
    label: "Ship the quieter UI",
    senderId: 2,
    messageId: 4,
    timestamp: 400,
  },
  { action: "pin", sourceRef: "source-b", kind: "event", label: "Review", senderId: 1, messageId: 5, timestamp: 500 },
  { action: "remove", sourceRef: "source-a", senderId: 2, messageId: 6, timestamp: 600 },
  {
    action: "pin",
    sourceRef: "source-a",
    kind: "loop",
    label: "Send the notes",
    senderId: 3,
    messageId: 7,
    timestamp: 700,
  },
];

assert.equal(Constellation.normalizeOperation({ ...operations[0], sourceRef: "" }), null);
assert.equal(Constellation.normalizeOperation({ ...operations[0], action: "edit" }), null);
assert.equal(Constellation.normalizeOperation({ ...operations[0], kind: "unknown" }).kind, "message");
assert.deepEqual(
  Constellation.reduceOperations(operations).map(({ sourceRef, kind, label }) => ({ sourceRef, kind, label })),
  [
    { sourceRef: "source-a", kind: "loop", label: "Send the notes" },
    { sourceRef: "source-b", kind: "event", label: "Review" },
  ]
);

console.log("CONSTELLATION CORE CHECKS PASSED (operation-log projection, pin updates and removals)");
