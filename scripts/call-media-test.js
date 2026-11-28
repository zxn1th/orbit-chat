const assert = require("node:assert/strict");
const Crypto = require("../public/orbit-crypto-core.js");
globalThis.OrbitCrypto = Crypto;
const CallMedia = require("../public/orbit-call-media.js");

(async () => {
  const conversationKey = Crypto.randomBytes(32);
  const callSecret = Crypto.randomBytes(32);
  const mediaRoot = await CallMedia.deriveCallMediaRoot(conversationKey, callSecret, 2, 4, "a".repeat(32), 1);
  const sameContext = await CallMedia.deriveCallMediaRoot(conversationKey, callSecret, 2, 4, "a".repeat(32), 1);
  const newConversationEpoch = await CallMedia.deriveCallMediaRoot(
    conversationKey,
    callSecret,
    2,
    5,
    "a".repeat(32),
    1
  );
  const nextCallEpoch = await CallMedia.deriveCallMediaRoot(conversationKey, callSecret, 2, 4, "a".repeat(32), 2);
  assert.deepEqual(mediaRoot, sameContext);
  assert.notDeepEqual(mediaRoot, newConversationEpoch, "conversation key epoch is included in media derivation");
  assert.notDeepEqual(mediaRoot, nextCallEpoch, "participant changes rotate the derived media key epoch");
  const attachmentState = CallMedia.newMediaState({
    conversationId: 2,
    callId: "b".repeat(32),
    localUserId: 7,
    remoteUserId: 9,
  });
  const encodedEndpoint = (kind) => ({
    track: kind ? { kind } : null,
    attachCount: 0,
    createEncodedStreams() {
      this.attachCount += 1;
      return {
        readable: new ReadableStream({ start: (controller) => controller.close() }),
        writable: new WritableStream(),
      };
    },
  });
  const senderAudio = encodedEndpoint("audio");
  const receiverAudio = encodedEndpoint("audio");
  const senderVideo = encodedEndpoint(null);
  const receiverVideo = encodedEndpoint("video");
  const attachmentPeer = {
    getTransceivers: () => [
      { sender: senderAudio, receiver: receiverAudio },
      { sender: senderVideo, receiver: receiverVideo },
    ],
  };
  CallMedia.attachPeerConnection(attachmentState, attachmentPeer, null);
  assert.deepEqual(
    [senderAudio.attachCount, senderVideo.attachCount, receiverAudio.attachCount, receiverVideo.attachCount],
    [1, 1, 1, 1],
    "sender and receiver transforms attach synchronously before negotiation"
  );
  CallMedia.attachPeerConnection(attachmentState, attachmentPeer, null);
  assert.deepEqual(
    [senderAudio.attachCount, senderVideo.attachCount, receiverAudio.attachCount, receiverVideo.attachCount],
    [1, 1, 1, 1],
    "revisiting endpoints is idempotent"
  );
  CallMedia.close(attachmentState);
  const sender = CallMedia.newMediaState({
    conversationId: 2,
    callId: "a".repeat(32),
    localUserId: 7,
    remoteUserId: 9,
  });
  const receiver = CallMedia.newMediaState({
    conversationId: 2,
    callId: "a".repeat(32),
    localUserId: 9,
    remoteUserId: 7,
  });
  await CallMedia.installEpochRoot(sender, 1, mediaRoot);
  await CallMedia.installEpochRoot(receiver, 1, mediaRoot);
  const original = Uint8Array.from([1, 2, 3, 4, 5, 6]);
  const encrypted = await CallMedia.encryptFrame(sender, { data: original.buffer.slice(0) });
  assert.notDeepEqual(new Uint8Array(encrypted.data), original);
  const decrypted = await CallMedia.decryptFrame(receiver, { data: encrypted.data.slice(0) }, 7);
  assert.deepEqual(new Uint8Array(decrypted.data), original);
  const videoEncrypted = await CallMedia.encryptFrame(sender, { data: original.buffer.slice(0) }, "video");
  assert.notDeepEqual(
    new Uint8Array(videoEncrypted.data),
    new Uint8Array(encrypted.data),
    "audio and video use independent frame keys and nonce domains"
  );
  const videoDecrypted = await CallMedia.decryptFrame(receiver, { data: videoEncrypted.data.slice(0) }, 7, "video");
  assert.deepEqual(new Uint8Array(videoDecrypted.data), original);
  const vp8KeyFrame = Uint8Array.from([0x10, 0x20, 0x30, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01, 4, 5, 6, 7, 8, 9]);
  const encryptedKeyFrame = await CallMedia.encryptFrame(
    sender,
    { data: vp8KeyFrame.buffer.slice(0), type: "key" },
    "video"
  );
  const encryptedKeyBytes = new Uint8Array(encryptedKeyFrame.data);
  assert.deepEqual(encryptedKeyBytes.slice(0, 10), vp8KeyFrame.slice(0, 10));
  assert.deepEqual(encryptedKeyBytes.slice(10, 14), Uint8Array.of(0x4f, 0x52, 0x42, 0x31));
  const decryptedKeyFrame = await CallMedia.decryptFrame(
    receiver,
    { data: encryptedKeyFrame.data.slice(0), type: "key" },
    7,
    "video"
  );
  assert.deepEqual(new Uint8Array(decryptedKeyFrame.data), vp8KeyFrame);
  const tamperedVideoHeader = new Uint8Array(encryptedKeyFrame.data.slice(0));
  tamperedVideoHeader[0] ^= 0xff;
  await assert.rejects(
    CallMedia.decryptFrame(receiver, { data: tamperedVideoHeader.buffer, type: "key" }, 7, "video"),
    "the visible VP8 header is authenticated"
  );
  assert.equal(
    await CallMedia.decryptFrame(receiver, { data: encrypted.data.slice(0) }, 7),
    null,
    "duplicate media frame is discarded"
  );
  const second = await CallMedia.encryptFrame(sender, { data: original.buffer.slice(0) });
  const tampered = new Uint8Array(second.data.slice(0));
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(CallMedia.decryptFrame(receiver, { data: tampered.buffer }, 7));
  await CallMedia.installEpochRoot(receiver, 2, nextCallEpoch);
  assert.equal(
    await CallMedia.decryptFrame(receiver, { data: second.data.slice(0) }, 7),
    null,
    "media from an earlier participant epoch is discarded after key rotation"
  );
  const sfu = CallMedia.newMediaState({ conversationId: 2, callId: "a".repeat(32), localUserId: 99, remoteUserId: 7 });
  assert.equal(
    await CallMedia.decryptFrame(sfu, { data: second.data.slice(0) }, 7),
    null,
    "an SFU without the conversation-derived key cannot decrypt a forwarded media frame"
  );
  CallMedia.close(sender);
  CallMedia.close(receiver);
  CallMedia.close(sfu);
  conversationKey.fill(0);
  callSecret.fill(0);
  mediaRoot.fill(0);
  sameContext.fill(0);
  newConversationEpoch.fill(0);
  nextCallEpoch.fill(0);
  console.log(
    "CALL MEDIA CHECKS PASSED (synchronous sender/receiver transforms, audio/video key separation, authenticated VP8 headers, epoch rotation, replay rejection and opaque SFU forwarding)"
  );
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
