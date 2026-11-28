const assert = require("node:assert/strict");
const Core = require("../public/orbit-call-core.js");

let state = Core.createCallState("a".repeat(32));
state = Core.transitionCall(state, "ringing", { sequence: 1 });
state = Core.transitionCall(state, "connecting", { sequence: 2 });
state = Core.transitionCall(state, "connected", { sequence: 3 });
state = Core.transitionCall(state, "reconnecting", { sequence: 4 });
state = Core.transitionCall(state, "connected", { sequence: 5 });
state = Core.transitionCall(state, "ended", { sequence: 6, reason: "completed" });
assert.equal(state.reason, "completed");
assert.equal(Core.transitionCall(state, "connected", { sequence: 5 }), state, "duplicate state events are idempotent");
assert.throws(() => Core.transitionCall(Core.createCallState(), "ended"), /valid reason/);
assert.throws(() => Core.transitionCall(Core.createCallState(), "connected"), /Invalid call transition/);
assert.throws(() => Core.transitionCall(state, "ringing"), /Invalid call transition/);

const paths = [
  ["idle", "ringing"],
  ["idle", "ended"],
  ["ringing", "connecting"],
  ["ringing", "ended"],
  ["connecting", "connected"],
  ["connecting", "reconnecting"],
  ["connecting", "ended"],
  ["connected", "reconnecting"],
  ["connected", "ended"],
  ["reconnecting", "connected"],
  ["reconnecting", "ended"],
];
for (const [from, to] of paths) {
  let current = Core.createCallState();
  const prefix = {
    idle: [],
    ringing: ["ringing"],
    connecting: ["ringing", "connecting"],
    connected: ["ringing", "connecting", "connected"],
    reconnecting: ["ringing", "connecting", "connected", "reconnecting"],
  }[from];
  for (const step of prefix) current = Core.transitionCall(current, step);
  const ended = to === "ended";
  current = Core.transitionCall(current, to, ended ? { reason: "network" } : {});
  assert.equal(current.state, to, `${from} → ${to} is a valid transition`);
  if (ended) assert.equal(current.reason, "network");
}
for (const reason of Core.END_REASONS) {
  const ended = Core.transitionCall(Core.createCallState(), "ended", { reason });
  assert.equal(ended.reason, reason, `end reason ${reason} is accepted`);
}
const invalidTargets = {
  idle: ["connecting", "connected", "reconnecting"],
  ringing: ["idle", "connected", "reconnecting"],
  connecting: ["idle", "ringing"],
  connected: ["idle", "ringing", "connecting"],
  reconnecting: ["idle", "ringing", "connecting"],
  ended: ["idle", "ringing", "connecting", "connected", "reconnecting"],
};
for (const [from, targets] of Object.entries(invalidTargets)) {
  let current = Core.createCallState();
  const prefix = {
    idle: [],
    ringing: ["ringing"],
    connecting: ["ringing", "connecting"],
    connected: ["ringing", "connecting", "connected"],
    reconnecting: ["ringing", "connecting", "connected", "reconnecting"],
    ended: ["ended"],
  }[from];
  for (const step of prefix)
    current = Core.transitionCall(current, step, step === "ended" ? { reason: "completed" } : {});
  for (const target of targets) assert.throws(() => Core.transitionCall(current, target), /Invalid call transition/);
}

const start = {
  callId: "a".repeat(32),
  conversationId: 7,
  mode: "video",
  keyEpoch: 0,
  callEpoch: 1,
  mediaKeyWrap: "cw:v1:wrapped",
  nonce: "b".repeat(32),
  fromUserId: 3,
  toUserId: 4,
};
assert.match(Core.canonicalCallStart(start), /orbit-call-start-v1/);
assert.throws(() => Core.canonicalCallStart({ ...start, mode: "audio;video" }));
const groupStart = {
  callId: "c".repeat(32),
  conversationId: 8,
  mode: "video",
  keyEpoch: 2,
  fromUserId: 3,
  wraps: [
    { userId: 9, wrap: "cw:v1:second" },
    { userId: 4, wrap: "cw:v1:first" },
  ],
};
const groupReordered = { ...groupStart, wraps: groupStart.wraps.slice().reverse() };
assert.equal(
  Core.canonicalGroupCallStart(groupStart),
  Core.canonicalGroupCallStart(groupReordered),
  "group invitation signatures are independent of wrap ordering"
);
assert.throws(
  () => Core.canonicalGroupCallStart({ ...groupStart, wraps: [...groupStart.wraps, groupStart.wraps[0]] }),
  /Invalid group call key wrap/
);
const hearthStart = { ...groupStart, creatorWrap: "cw:v1:creator" };
assert.notEqual(
  Core.canonicalGroupCallStart(hearthStart),
  Core.canonicalGroupCallStart(groupStart),
  "the Hearth creator wrap is authenticated by the room invitation"
);
assert.throws(
  () => Core.canonicalGroupCallStart({ ...groupStart, creatorWrap: "plain" }),
  /Invalid signed group call invitation/
);
assert.throws(() => Core.canonicalGroupCallStart({ ...groupStart, wraps: [] }), /Invalid signed group call invitation/);
const signal = {
  callId: start.callId,
  conversationId: 7,
  sequence: 1,
  fromUserId: 3,
  toUserId: 4,
  signal: { candidate: { candidate: "candidate:1", sdpMid: "0" }, type: "candidate" },
};
const reordered = { ...signal, signal: { type: "candidate", candidate: { sdpMid: "0", candidate: "candidate:1" } } };
assert.equal(
  Core.canonicalCallSignal(signal),
  Core.canonicalCallSignal(reordered),
  "canonical signatures ignore JSON object key order"
);
assert.throws(() => Core.canonicalCallSignal({ ...signal, sequence: 0 }));

assert.deepEqual(Core.qualityFromStats({ packetLossPercent: 0.5, rttMs: 80, downlinkKbps: 5000 }), {
  level: "excellent",
  reason: null,
});
assert.deepEqual(
  Core.qualityFromStats({ packetLossPercent: 0, rttMs: 40 }),
  { level: "excellent", reason: null },
  "an unavailable capacity estimate does not infer low bandwidth from the media bitrate"
);
assert.equal(Core.qualityFromStats({ packetLossPercent: 8, rttMs: 90 }).level, "limited");
assert.equal(Core.qualityFromStats({ rttMs: 600 }).reason, "latency");
const severeLossQuality = Core.qualityFromStats({ packetLossPercent: 20, rttMs: 300, downlinkKbps: 300 });
assert.deepEqual(severeLossQuality, { level: "poor", reason: "packet loss" });
assert.deepEqual(Core.mediaProfile(severeLossQuality.level), {
  maxBitrate: 180000,
  maxFramerate: 10,
  width: 320,
  audioOnly: false,
});
assert.equal(Core.POOR_NETWORK_AUDIO_ONLY_DELAY_MS, 12_000);
assert.deepEqual(Core.mediaProfile("poor", "video", false), {
  maxBitrate: 180000,
  maxFramerate: 10,
  width: 320,
  audioOnly: false,
});
assert.equal(Core.counterDelta(120, 100), 20, "quality uses new packets from the sample interval");
assert.equal(Core.counterDelta(5, 100), 5, "quality counters handle a reset after reconnect");
assert.equal(Core.mediaProfile("good", "audio").audioOnly, true);
assert.equal(Core.selectActiveSpeaker({ alice: 0.12, bob: 0.24 }), "bob", "the loudest remote mesh member is selected");
assert.equal(
  Core.selectActiveSpeaker({ alice: 0.2, bob: 0.23 }, "alice"),
  "alice",
  "speaker selection resists small level changes"
);
assert.equal(
  Core.selectActiveSpeaker({ alice: 0.2, bob: 0.31 }, "alice"),
  "bob",
  "a clearly louder member takes the speaker state"
);
assert.equal(Core.selectActiveSpeaker({ alice: 0.01 }, "alice"), null, "silence clears the active speaker");
assert.equal(Core.selectActiveSpeaker({ alice: 2 }), null, "invalid audio levels are ignored");
assert.deepEqual(
  Core.suggestCallFollowUps([
    "We talked about the weekend.",
    "I'll send the draft tomorrow.",
    "I’ll send the draft tomorrow.",
    "Could you check the dates?",
    "Let's book a table.",
    "Please share the notes.",
  ]),
  ["I'll send the draft tomorrow.", "Could you check the dates?", "Let's book a table."],
  "follow-up suggestions are local, deduplicated and capped at three"
);
assert.deepEqual(
  Core.suggestCallFollowUps(["The weather is nice.", "Sounds good."]),
  [],
  "ordinary conversation is not suggested"
);
assert.deepEqual(Core.suggestCallFollowUps("I'll call later"), [], "invalid input returns no suggestions");
assert.equal(
  Core.shortVerificationCode("12345 67890 12345 67890 12345 67890 12345 67890"),
  "1234 5678 9012",
  "legacy 40-digit safety numbers keep the first 12 digits in a spoken grouping"
);
assert.equal(
  Core.shortVerificationCode("12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890"),
  "1234 5678 9012",
  "current 60-digit safety numbers keep the first 12 digits in a spoken grouping"
);
assert.throws(() => Core.shortVerificationCode("1234"), /40- or 60-digit/);
console.log(
  "CALL CORE CHECKS PASSED (state machine, signatures, quality policy, active speaker, verification and local follow-up suggestions)"
);
