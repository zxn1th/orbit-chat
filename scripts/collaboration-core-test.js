"use strict";
const assert = require("node:assert/strict");
const Collaboration = require("../public/orbit-collaboration-core.js");

const poll = Collaboration.normalizePoll({
  question: "Which date works?",
  options: [
    { id: "sat", label: "Saturday" },
    { id: "sun", label: "Sunday" },
  ],
  closesAt: 5000,
});
assert.ok(poll);
assert.equal(Collaboration.normalizePoll({ question: "", options: [] }), null);
assert.equal(
  Collaboration.normalizePoll({
    question: "Duplicate",
    options: [
      { id: "same", label: "A" },
      { id: "same", label: "B" },
    ],
  }),
  null
);

const votes = new Map();
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sat"] }, 2, 10, poll, 4000), true);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sun"] }, 2, 9, poll, 4000), false);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["other"] }, 3, 11, poll, 4000), false);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sat", "sun"] }, 3, 11, poll, 4000), false);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sun"] }, 3, 11, poll, 6000), false);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sun"] }, 3, 12, poll, "2026-11-26 00:00:05"), false);
assert.equal(Collaboration.applyPollVote(votes, { optionIds: ["sun"] }, 3, 13, poll, "unparseable"), false);
assert.equal(Collaboration.canVote(poll, 5000), false);
assert.deepEqual(votes.get(2).optionIds, ["sat"]);

const event = Collaboration.normalizeEvent({
  title: "Design review",
  description: "Bring the updated draft.",
  startsAt: 20_000,
  timeZone: "Asia/Kolkata",
});
assert.ok(event);
assert.equal(Collaboration.normalizeEvent({ ...event, timeZone: "not/a-zone" }), null);
const rsvps = new Map();
assert.equal(
  Collaboration.applyEventRsvp(
    rsvps,
    {
      status: "going",
      locationShare: { latitude: 37.78126, longitude: -122.41126, expiresAt: 50_000 },
    },
    3,
    10,
    event,
    20_000
  ),
  true
);
assert.deepEqual(rsvps.get(3).locationShare, {
  latitude: 37.78,
  longitude: -122.41,
  expiresAt: 50_000,
});
assert.equal(Collaboration.applyEventRsvp(rsvps, { status: "invalid" }, 4, 11, event, 20_000), false);
assert.equal(Collaboration.applyEventRsvp(rsvps, { status: "maybe" }, 3, 9, event, 20_000), false);
assert.equal(Collaboration.visibleLocationShare(rsvps.get(3).locationShare, 50_001), null);
assert.equal(
  Collaboration.normalizeLocationShare(
    {
      latitude: 91,
      longitude: 0,
      expiresAt: 50_000,
    },
    20_000
  ),
  null
);

console.log("COLLABORATION CORE CHECKS PASSED (polls, time zones, RSVP and expiring approximate locations)");
