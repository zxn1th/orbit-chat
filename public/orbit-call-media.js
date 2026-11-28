/* Fail-closed WebRTC encoded-frame encryption for Orbit calls. */
(function (root, factory) {
  const api = factory(root);
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.OrbitCallMedia = api;
})(typeof window !== "undefined" ? window : globalThis, function (root) {
  "use strict";
  const MAGIC = Uint8Array.of(0x4f, 0x52, 0x42, 0x31); // ORB1
  const HEADER_LENGTH = 16;

  function writeUint64(view, offset, value) {
    if (typeof view.setBigUint64 === "function") view.setBigUint64(offset, value);
    else {
      view.setUint32(offset, Number((value >> 32n) & 0xffffffffn));
      view.setUint32(offset + 4, Number(value & 0xffffffffn));
    }
  }
  function readUint64(view, offset) {
    if (typeof view.getBigUint64 === "function") return view.getBigUint64(offset);
    return (BigInt(view.getUint32(offset)) << 32n) | BigInt(view.getUint32(offset + 4));
  }

  async function deriveCallMediaRoot(
    conversationKey,
    callSecret,
    conversationId,
    conversationEpoch,
    callId,
    callEpoch
  ) {
    if (
      !(conversationKey instanceof Uint8Array) ||
      conversationKey.length !== 32 ||
      !(callSecret instanceof Uint8Array) ||
      callSecret.length !== 32 ||
      !/^[a-f0-9]{32}$/.test(String(callId))
    )
      throw new Error("Call key inputs are invalid.");
    const secretSalt = root.OrbitCrypto.bytesToB64(callSecret);
    return root.OrbitCrypto.deriveHkdfBytes(
      conversationKey,
      secretSalt,
      `orbit-call-media-v1:${Number(conversationId)}:${Number(conversationEpoch)}:${callId}:${Number(callEpoch)}`,
      32
    );
  }

  function newMediaState({ conversationId, callId, localUserId, remoteUserId, callEpoch = 1 }) {
    if (!root.OrbitCrypto || !globalThis.crypto?.subtle || !globalThis.TransformStream) {
      throw new Error("This browser does not support encrypted call media. Update the browser before calling.");
    }
    return {
      conversationId: Number(conversationId),
      callId: String(callId),
      localUserId: Number(localUserId),
      remoteUserId: Number(remoteUserId),
      callEpoch: Number(callEpoch),
      roots: new Map(),
      materials: new Map(),
      sendCounters: new Map(),
      replayWindows: new Map(),
      targets: new WeakSet(),
      closed: false,
    };
  }

  async function installEpochRoot(state, epoch, rawRoot) {
    if (
      !state ||
      state.closed ||
      !Number.isSafeInteger(Number(epoch)) ||
      Number(epoch) < 1 ||
      !(rawRoot instanceof Uint8Array) ||
      rawRoot.length !== 32
    )
      throw new Error("Call media key is invalid.");
    for (const rootBytes of state.roots.values()) rootBytes.fill(0);
    for (const keys of state.materials.values()) keys.noncePrefix.fill(0);
    state.roots.clear();
    state.materials.clear();
    state.sendCounters.clear();
    state.replayWindows.clear();
    state.roots.set(Number(epoch), new Uint8Array(rawRoot));
    state.callEpoch = Number(epoch);
  }

  function normalizeMediaKind(mediaKind) {
    return mediaKind === "video" ? "video" : "audio";
  }

  function codecHeaderLength(frame, mediaKind, byteLength) {
    if (normalizeMediaKind(mediaKind) !== "video") return 0;
    // VP8 begins with a three-byte frame tag; key frames also carry a seven
    // byte start-code/size header. Keep this packetizer-facing header visible
    // and authenticate it as AEAD additional data.
    const required = frame.type === "key" ? 10 : frame.type === "delta" ? 3 : 0;
    return byteLength > required ? required : 0;
  }

  async function material(state, epoch, senderId, mediaKind = "audio") {
    const kind = normalizeMediaKind(mediaKind);
    const cacheKey = `${epoch}:${senderId}:${kind}`;
    if (state.materials.has(cacheKey)) return state.materials.get(cacheKey);
    const rootBytes = state.roots.get(Number(epoch));
    if (!rootBytes) return null;
    const salt = `orbit-call-media-salt-v1:${state.conversationId}:${state.callId}:${epoch}:${kind}`;
    const keyBytes = await root.OrbitCrypto.deriveHkdfBytes(rootBytes, salt, `frame-key:${senderId}:${kind}`, 32);
    const noncePrefix = await root.OrbitCrypto.deriveHkdfBytes(rootBytes, salt, `nonce-prefix:${senderId}:${kind}`, 4);
    const key = await globalThis.crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
    keyBytes.fill(0);
    const result = { key, noncePrefix };
    state.materials.set(cacheKey, result);
    return result;
  }

  function acceptCounter(state, epoch, senderId, counter, mediaKind = "audio") {
    const key = `${epoch}:${senderId}:${normalizeMediaKind(mediaKind)}`;
    const window = state.replayWindows.get(key) || { highest: -1n, seen: new Set() };
    if (window.highest >= 0n && counter + 64n <= window.highest) return false;
    if (window.seen.has(counter)) return false;
    window.seen.add(counter);
    if (counter > window.highest) window.highest = counter;
    for (const value of window.seen) if (value + 64n <= window.highest) window.seen.delete(value);
    state.replayWindows.set(key, window);
    return true;
  }

  function replaceFrameData(frame, data) {
    // Clone encoded video frames so native codec metadata stays attached to
    // the replacement bytes before they reach the encoder or decoder.
    if (typeof root.RTCEncodedVideoFrame === "function" && frame instanceof root.RTCEncodedVideoFrame) {
      const replacement = new root.RTCEncodedVideoFrame(frame);
      replacement.data = data;
      return replacement;
    }
    frame.data = data;
    return frame;
  }

  async function encryptFrame(state, frame, mediaKind = "audio") {
    const epoch = state.callEpoch;
    const senderId = state.localUserId;
    const kind = normalizeMediaKind(mediaKind);
    const keys = await material(state, epoch, senderId, kind);
    if (!keys) throw new Error("The current call encryption key is unavailable.");
    const counterKey = `${epoch}:${kind}`;
    const counter = (state.sendCounters.get(counterKey) || 0n) + 1n;
    state.sendCounters.set(counterKey, counter);
    const iv = new Uint8Array(12);
    iv.set(keys.noncePrefix, 0);
    writeUint64(new DataView(iv.buffer), 4, counter);
    const frameBytes = new Uint8Array(frame.data);
    const clearLength = codecHeaderLength(frame, kind, frameBytes.length);
    const clearHeader = frameBytes.subarray(0, clearLength);
    const plaintext = frameBytes.subarray(clearLength);
    const ciphertext = new Uint8Array(
      await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: clearHeader }, keys.key, plaintext)
    );
    const output = new Uint8Array(clearLength + HEADER_LENGTH + ciphertext.length);
    output.set(clearHeader, 0);
    output.set(MAGIC, clearLength);
    const view = new DataView(output.buffer);
    view.setUint32(clearLength + 4, epoch);
    writeUint64(view, clearLength + 8, counter);
    output.set(ciphertext, clearLength + HEADER_LENGTH);
    return replaceFrameData(frame, output.buffer);
  }

  async function decryptFrame(state, frame, senderId, mediaKind = "audio") {
    const bytes = new Uint8Array(frame.data);
    const kind = normalizeMediaKind(mediaKind);
    const clearLength = codecHeaderLength(frame, kind, bytes.length);
    if (
      bytes.length <= clearLength + HEADER_LENGTH ||
      !MAGIC.every((byte, index) => bytes[clearLength + index] === byte)
    )
      return null;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const epoch = view.getUint32(clearLength + 4);
    const counter = readUint64(view, clearLength + 8);
    const keys = await material(state, epoch, senderId, kind);
    if (!keys) return null;
    const iv = new Uint8Array(12);
    iv.set(keys.noncePrefix, 0);
    writeUint64(new DataView(iv.buffer), 4, counter);
    const plaintext = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: bytes.subarray(0, clearLength) },
      keys.key,
      bytes.subarray(clearLength + HEADER_LENGTH)
    );
    if (!acceptCounter(state, epoch, senderId, counter, kind)) return null;
    const restoredFrame = new Uint8Array(clearLength + plaintext.byteLength);
    restoredFrame.set(bytes.subarray(0, clearLength), 0);
    restoredFrame.set(new Uint8Array(plaintext), clearLength);
    return replaceFrameData(frame, restoredFrame.buffer);
  }

  function transformEndpoint(state, endpoint, direction, onError, mediaKindHint = "audio") {
    if (!endpoint || state.targets.has(endpoint)) return;
    if (typeof endpoint.createEncodedStreams !== "function") {
      throw new Error("This browser cannot create encrypted call media streams.");
    }
    const { readable, writable } = endpoint.createEncodedStreams();
    const senderId = direction === "send" ? state.localUserId : state.remoteUserId;
    const mediaKind = endpoint.track?.kind || mediaKindHint;
    const transformer = new TransformStream({
      async transform(frame, controller) {
        try {
          const result =
            direction === "send"
              ? await encryptFrame(state, frame, mediaKind)
              : await decryptFrame(state, frame, senderId, mediaKind);
          if (result) controller.enqueue(result);
        } catch (error) {
          onError?.(error);
        }
      },
    });
    readable
      .pipeThrough(transformer)
      .pipeTo(writable)
      .catch((error) => {
        if (!state.closed) onError?.(error);
      });
    state.targets.add(endpoint);
  }

  function attachPeerConnection(state, peerConnection, onError) {
    if (!state || state.closed || !peerConnection) throw new Error("Call media encryption is not ready.");
    const transceivers = peerConnection.getTransceivers?.() || [];
    if (!transceivers.length) throw new Error("Call media tracks must be attached before encryption is enabled.");
    for (const transceiver of transceivers) {
      const mediaKind = transceiver.receiver?.track?.kind || transceiver.sender?.track?.kind || "audio";
      if (transceiver.sender) transformEndpoint(state, transceiver.sender, "send", onError, mediaKind);
      if (transceiver.receiver) transformEndpoint(state, transceiver.receiver, "receive", onError, mediaKind);
    }
  }

  function close(state) {
    if (!state) return;
    state.closed = true;
    for (const rootBytes of state.roots.values()) rootBytes.fill(0);
    for (const keys of state.materials.values()) keys.noncePrefix.fill(0);
    state.roots.clear();
    state.materials.clear();
    state.sendCounters.clear();
    state.replayWindows.clear();
  }

  return {
    deriveCallMediaRoot,
    newMediaState,
    installEpochRoot,
    attachPeerConnection,
    close,
    encryptFrame,
    decryptFrame,
  };
});
