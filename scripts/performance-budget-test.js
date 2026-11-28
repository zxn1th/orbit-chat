const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const budgets = [
  ["public/app.js", 600 * 1024],
  ["public/liquid-glass.css", 150 * 1024],
  ["public/livekit-client.js", 700 * 1024],
];
let total = 0;
for (const [relative, limit] of budgets) {
  const bytes = fs.statSync(path.join(ROOT, relative)).size;
  assert.ok(bytes <= limit, `${relative} is ${bytes} bytes; limit is ${limit}`);
  total += bytes;
  console.log(`PASS ${relative}: ${bytes} / ${limit} bytes`);
}
assert.ok(total <= 1400 * 1024, `Primary UI assets are ${total} bytes; combined budget is ${1400 * 1024}`);

const server = fs.readFileSync(path.join(ROOT, "server.js"), "utf8");
assert.match(server, /ORDER BY CASE WHEN \?=1 THEN m\.id END ASC, CASE WHEN \?=0 THEN m\.id END DESC LIMIT 101/);
assert.match(server, /const hasMore = rows\.length > 100/);
console.log(`PASS primary UI asset budget: ${total} / ${1400 * 1024} bytes`);
console.log("PASS message history uses a 100-message page with cursor pagination");
console.log("PERFORMANCE BUDGET CHECKS PASSED (source size and initial message-page guardrails)");
