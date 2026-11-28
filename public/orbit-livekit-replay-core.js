/* Sliding replay window for LiveKit's encrypted encoded-frame receiver. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitLiveKitReplay = api;
})(typeof self !== "undefined" ? self : globalThis, function () {
  "use strict";

  const WINDOW_BITS = 64;
  const MAX_SOURCES = 16;
  const COUNTER_MODULUS = 0xffff;
  const COUNTER_HALF = 0x8000;
  const UINT32_HALF = 0x80000000;
  const UINT32_MASK = 0xffffffff;

  function normalizeUint32(value) {
    const number = Number(value);
    return Number.isSafeInteger(number) && number >= 0 && number <= UINT32_MASK ? number : null;
  }

  function normalizeCounter(value) {
    const number = Number(value);
    return Number.isSafeInteger(number) && number >= 0 && number < COUNTER_MODULUS ? number : null;
  }

  function normalizeIv(value) {
    if (typeof value !== "string" || !/^[\da-f]{24}$/i.test(value)) return null;
    return value.toLowerCase();
  }

  class FrameReplayWindow {
    constructor() {
      this.sources = new Map();
    }

    hasSeen(source, counter, timestamp, iv) {
      const sourceId = normalizeUint32(source);
      const sequence = normalizeCounter(counter);
      const rtpTimestamp = normalizeUint32(timestamp);
      const nonce = normalizeIv(iv);
      if (sourceId === null || sequence === null || rtpTimestamp === null || nonce === null) return true;

      const window = this.sources.get(sourceId);
      if (!window) return this.sources.size >= MAX_SOURCES;

      const forward = (sequence - window.highestCounter + COUNTER_MODULUS) % COUNTER_MODULUS;
      const timestampForward = (rtpTimestamp - window.highestTimestamp) >>> 0;
      if (forward === 0) {
        return window.ivs.get(sequence) === nonce || timestampForward === 0 || timestampForward >= UINT32_HALF;
      }
      if (forward < COUNTER_HALF) return timestampForward >= UINT32_HALF;

      const behind = (window.highestCounter - sequence + COUNTER_MODULUS) % COUNTER_MODULUS;
      return (
        behind >= WINDOW_BITS || (timestampForward > 0 && timestampForward < UINT32_HALF) || window.ivs.has(sequence)
      );
    }

    record(source, counter, timestamp, iv) {
      const sourceId = normalizeUint32(source);
      const sequence = normalizeCounter(counter);
      const rtpTimestamp = normalizeUint32(timestamp);
      const nonce = normalizeIv(iv);
      if (sourceId === null || sequence === null || rtpTimestamp === null || nonce === null) return false;

      let window = this.sources.get(sourceId);
      if (!window) {
        if (this.sources.size >= MAX_SOURCES) return false;
        this.sources.set(sourceId, {
          highestCounter: sequence,
          highestTimestamp: rtpTimestamp,
          ivs: new Map([[sequence, nonce]]),
        });
        return true;
      }

      const forward = (sequence - window.highestCounter + COUNTER_MODULUS) % COUNTER_MODULUS;
      const timestampForward = (rtpTimestamp - window.highestTimestamp) >>> 0;
      if (forward === 0) {
        if (window.ivs.get(sequence) === nonce || timestampForward === 0 || timestampForward >= UINT32_HALF) {
          return false;
        }
        window.highestTimestamp = rtpTimestamp;
        window.ivs.set(sequence, nonce);
        return true;
      }

      if (forward < COUNTER_HALF) {
        if (timestampForward >= UINT32_HALF) return false;
        if (forward >= WINDOW_BITS) {
          window.ivs.clear();
        } else {
          for (const seenCounter of window.ivs.keys()) {
            if ((sequence - seenCounter + COUNTER_MODULUS) % COUNTER_MODULUS >= WINDOW_BITS) {
              window.ivs.delete(seenCounter);
            }
          }
        }
        window.highestCounter = sequence;
        window.highestTimestamp = rtpTimestamp;
        window.ivs.set(sequence, nonce);
        return true;
      }

      const behind = (window.highestCounter - sequence + COUNTER_MODULUS) % COUNTER_MODULUS;
      if (
        behind >= WINDOW_BITS ||
        (timestampForward > 0 && timestampForward < UINT32_HALF) ||
        window.ivs.has(sequence)
      ) {
        return false;
      }
      window.ivs.set(sequence, nonce);
      return true;
    }

    clear() {
      this.sources.clear();
    }
  }

  function readFrameIvCoordinates(frameData) {
    const data = frameData instanceof Uint8Array ? frameData : new Uint8Array(frameData);
    if (data.byteLength < 14 || data[data.byteLength - 2] !== 12) return null;
    const ivStart = data.byteLength - 14;
    const view = new DataView(data.buffer, data.byteOffset + ivStart, 12);
    const timestamp = view.getUint32(4);
    const counter = (timestamp - view.getUint32(8)) >>> 0;
    if (counter >= COUNTER_MODULUS) return null;
    return {
      source: view.getUint32(0),
      counter,
      timestamp,
      iv: Array.from(data.subarray(ivStart, ivStart + 12), (byte) => byte.toString(16).padStart(2, "0")).join(""),
    };
  }

  return Object.freeze({ FrameReplayWindow, readFrameIvCoordinates });
});
