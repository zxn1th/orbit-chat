"use strict";

function replaceExactly(source, anchor, replacement, label) {
  const matches = source.split(anchor).length - 1;
  if (matches !== 1) {
    throw new Error(`Expected one pinned LiveKit ${label} anchor, found ${matches}.`);
  }
  return source.replace(anchor, replacement);
}

function patchLiveKitWorker(source) {
  let patched = source;
  patched = replaceExactly(
    patched,
    "this.sendCounts = new Map();",
    "this.sendCounts = new Map();\n    this.replayWindows = new self.OrbitLiveKitReplay.FrameReplayWindow();",
    "cryptor constructor"
  );
  patched = replaceExactly(
    patched,
    "this.errorLimiter.reset();",
    "this.errorLimiter.reset();\n    this.replayWindows.clear();",
    "participant reset"
  );
  patched = replaceExactly(
    patched,
    "this.trackId = trackId;\n  }\n  hasActiveTransform()",
    "this.replayWindows.clear();\n    this.trackId = trackId;\n  }\n  hasActiveTransform()",
    "track reset"
  );
  patched = replaceExactly(
    patched,
    "      const data = new Uint8Array(encodedFrame.data);\n      const keyIndex = data[encodedFrame.data.byteLength - 1];",
    "      const data = new Uint8Array(encodedFrame.data);\n      const keyIndex = data[encodedFrame.data.byteLength - 1];\n      const frameCoordinates = self.OrbitLiveKitReplay.readFrameIvCoordinates(encodedFrame.data);\n      if (\n        !frameCoordinates ||\n        this.replayWindows.hasSeen(frameCoordinates.source, frameCoordinates.counter, frameCoordinates.timestamp, frameCoordinates.iv)\n      ) {\n        return;\n      }",
    "encrypted frame replay check"
  );
  patched = replaceExactly(
    patched,
    "          if (decodedFrame) {\n            return controller.enqueue(decodedFrame);\n          }",
    "          if (decodedFrame) {\n            this.replayWindows.record(frameCoordinates.source, frameCoordinates.counter, frameCoordinates.timestamp, frameCoordinates.iv);\n            return controller.enqueue(decodedFrame);\n          }",
    "successful frame replay record"
  );
  return patched;
}

module.exports = { patchLiveKitWorker };
