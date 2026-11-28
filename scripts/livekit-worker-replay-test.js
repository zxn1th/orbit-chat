const assert = require("node:assert/strict");
const fs = require("node:fs");
const Replay = require("../public/orbit-livekit-replay-core.js");
const { workerPackagePath } = require("./build-livekit");
const { patchLiveKitWorker } = require("./livekit-worker-replay-patch");

function frame(source, counter, timestamp) {
  const counterTail = (timestamp - counter) >>> 0;
  const iv = [source, timestamp, counterTail].map((value) => value.toString(16).padStart(8, "0")).join("");
  return { source, counter, timestamp, iv };
}

const window = new Replay.FrameReplayWindow();
const first = frame(5, 1000, 1000);
assert.equal(
  window.hasSeen(first.source, first.counter, first.timestamp, first.iv),
  false,
  "first frame may be checked"
);
assert.equal(
  window.record(first.source, first.counter, first.timestamp, first.iv),
  true,
  "successfully decrypted frame is recorded"
);
assert.equal(
  window.hasSeen(first.source, first.counter, first.timestamp, first.iv),
  true,
  "same encrypted frame is a replay"
);

const sameTimestamp = frame(5, 1001, 1000);
assert.equal(
  window.hasSeen(sameTimestamp.source, sameTimestamp.counter, sameTimestamp.timestamp, sameTimestamp.iv),
  false
);
assert.equal(
  window.record(sameTimestamp.source, sameTimestamp.counter, sameTimestamp.timestamp, sameTimestamp.iv),
  true,
  "distinct frames may share an RTP timestamp"
);

const forward = frame(5, 1030, 1030);
assert.equal(
  window.hasSeen(forward.source, forward.counter, forward.timestamp, forward.iv),
  false,
  "forward frame counter is new"
);
assert.equal(window.record(forward.source, forward.counter, forward.timestamp, forward.iv), true);
assert.equal(
  window.hasSeen(first.source, first.counter, first.timestamp, first.iv),
  true,
  "a replay remains blocked inside the window"
);

const reordered = frame(5, 1010, 1010);
assert.equal(
  window.hasSeen(reordered.source, reordered.counter, reordered.timestamp, reordered.iv),
  false,
  "unseen reordered frames inside the window remain valid"
);
assert.equal(window.record(reordered.source, reordered.counter, reordered.timestamp, reordered.iv), true);
assert.equal(
  window.hasSeen(reordered.source, reordered.counter, reordered.timestamp, reordered.iv),
  true,
  "reordered frames are recorded after successful decrypt"
);

const stale = frame(5, 900, 900);
assert.equal(
  window.hasSeen(stale.source, stale.counter, stale.timestamp, stale.iv),
  true,
  "stale frames outside the 64-frame window are rejected"
);
const inconsistent = frame(5, 1040, 950);
assert.equal(
  window.hasSeen(inconsistent.source, inconsistent.counter, inconsistent.timestamp, inconsistent.iv),
  true,
  "old RTP timestamps cannot masquerade as a new counter"
);

const wrappedWindow = new Replay.FrameReplayWindow();
const beforeWrap = frame(9, 0xfffe, 0xfffffff0);
const afterWrap = frame(9, 0, 10);
assert.equal(wrappedWindow.record(beforeWrap.source, beforeWrap.counter, beforeWrap.timestamp, beforeWrap.iv), true);
assert.equal(
  wrappedWindow.hasSeen(afterWrap.source, afterWrap.counter, afterWrap.timestamp, afterWrap.iv),
  false,
  "counter and RTP timestamp wraparound are accepted"
);
assert.equal(wrappedWindow.record(afterWrap.source, afterWrap.counter, afterWrap.timestamp, afterWrap.iv), true);
assert.equal(
  wrappedWindow.hasSeen(beforeWrap.source, beforeWrap.counter, beforeWrap.timestamp, beforeWrap.iv),
  true,
  "wrapped old frames remain rejected"
);

const counterCycleWindow = new Replay.FrameReplayWindow();
const priorCycle = frame(10, 100, 1000);
const nextCycle = frame(10, 100, 2000);
counterCycleWindow.record(priorCycle.source, priorCycle.counter, priorCycle.timestamp, priorCycle.iv);
assert.equal(
  counterCycleWindow.hasSeen(nextCycle.source, nextCycle.counter, nextCycle.timestamp, nextCycle.iv),
  false,
  "counter reuse after a full cycle is distinguished by its RTP timestamp"
);
assert.equal(counterCycleWindow.record(nextCycle.source, nextCycle.counter, nextCycle.timestamp, nextCycle.iv), true);
assert.equal(
  counterCycleWindow.hasSeen(priorCycle.source, priorCycle.counter, priorCycle.timestamp, priorCycle.iv),
  true,
  "the prior counter cycle remains stale"
);

const boundedWindow = new Replay.FrameReplayWindow();
for (let source = 0; source < 16; source++) {
  const item = frame(source, 1, 1);
  assert.equal(boundedWindow.record(item.source, item.counter, item.timestamp, item.iv), true);
}
const unknownSource = frame(16, 1, 1);
assert.equal(
  boundedWindow.hasSeen(unknownSource.source, unknownSource.counter, unknownSource.timestamp, unknownSource.iv),
  true,
  "unknown sources fail closed at the source limit"
);
assert.equal(
  boundedWindow.record(unknownSource.source, unknownSource.counter, unknownSource.timestamp, unknownSource.iv),
  false
);
boundedWindow.clear();
assert.equal(
  boundedWindow.hasSeen(unknownSource.source, unknownSource.counter, unknownSource.timestamp, unknownSource.iv),
  false,
  "track reuse clears its previous replay state"
);

const boundedFrames = new Replay.FrameReplayWindow();
for (let counter = 0; counter < 100; counter++) {
  const item = frame(1, counter, counter * 3000);
  assert.equal(boundedFrames.record(item.source, item.counter, item.timestamp, item.iv), true);
}
assert.equal(boundedFrames.sources.get(1).ivs.size, 64, "frame history remains bounded to 64 entries");

const frameData = new Uint8Array(18);
const frameView = new DataView(frameData.buffer);
frameView.setUint32(4, 0x11223344);
frameView.setUint32(8, 0x01020304);
frameView.setUint32(12, (0x01020304 - 7) >>> 0);
frameData.set([12, 0], frameData.length - 2);
assert.deepEqual(Replay.readFrameIvCoordinates(frameData), {
  source: 0x11223344,
  counter: 7,
  timestamp: 0x01020304,
  iv: "1122334401020304010202fd",
});
frameData[frameData.length - 2] = 11;
assert.equal(Replay.readFrameIvCoordinates(frameData), null, "malformed encrypted frame trailer fails closed");
frameData[frameData.length - 2] = 12;
frameView.setUint32(12, (0x01020304 - 0xffff) >>> 0);
assert.equal(Replay.readFrameIvCoordinates(frameData), null, "out-of-range frame counter fails closed");

const workerSource = fs.readFileSync(workerPackagePath, "utf8");
const patchedWorker = patchLiveKitWorker(workerSource);
assert.match(patchedWorker, /this\.replayWindows = new self\.OrbitLiveKitReplay\.FrameReplayWindow\(\)/);
assert.match(
  patchedWorker,
  /this\.replayWindows\.hasSeen\(frameCoordinates\.source, frameCoordinates\.counter, frameCoordinates\.timestamp, frameCoordinates\.iv\)/
);
assert.match(
  patchedWorker,
  /this\.replayWindows\.record\(frameCoordinates\.source, frameCoordinates\.counter, frameCoordinates\.timestamp, frameCoordinates\.iv\)/
);
assert.throws(
  () => patchLiveKitWorker(workerSource.replace("this.sendCounts = new Map();", "this.sendCounts = new Map ();")),
  /Expected one pinned LiveKit cryptor constructor anchor/
);

console.log(
  "LIVEKIT FRAME REPLAY CHECKS PASSED (64-frame ordering window, full-IV duplicate checks, counter/timestamp wrap, reorder, source bounds, malformed IV rejection, pinned worker patch)"
);
