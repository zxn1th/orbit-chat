const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const webPush = require("web-push");
const {
  sendMessagePushes,
  sendDigestPushes,
  DIGEST_INTERVAL_MS,
  buildMessagePushHint,
  buildDigestPushHint,
  buildCallPushHint,
  sendCallPushes,
} = require("../notification-delivery");

async function run() {
  const vapid = webPush.generateVAPIDKeys();
  const receiver = await crypto.webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const p256dh = Buffer.from(await crypto.webcrypto.subtle.exportKey("raw", receiver.publicKey)).toString("base64url");
  const auth = crypto.randomBytes(16).toString("base64url");
  const subscription = {
    endpoint: "https://fcm.googleapis.com/fcm/send/orbit-test-endpoint",
    keys: { p256dh, auth },
  };
  const vapidDetails = { subject: "mailto:security@orbit.example", ...vapid };
  const privateText = "orbit-notification-secret-marker-4c61";
  let providerBody = null;
  let serverPayload = null;
  const transport = {
    async sendNotification(target, payload, options) {
      serverPayload = payload;
      const request = webPush.generateRequestDetails(target, payload, {
        ...options,
        contentEncoding: "aes128gcm",
        vapidDetails,
      });
      providerBody = Buffer.from(request.body);
    },
  };
  const message = {
    conversation_id: 42,
    sender_id: 7,
    body: `e2:v2:${privateText}`,
    plaintext: privateText,
    sender_name: "Private Sender",
    ring: "core",
  };
  await sendMessagePushes(transport, [subscription], message);
  assert.deepEqual(JSON.parse(serverPayload), { v: 1, kind: "message", conversationId: 42, senderId: 7 });
  assert(!serverPayload.includes(privateText));
  assert(!serverPayload.includes("Private Sender"));
  assert(!serverPayload.includes("core"));
  assert(providerBody instanceof Buffer && providerBody.length > 32);
  assert(!providerBody.includes(Buffer.from(privateText)));
  const privateReason = "private Knock reason marker 91ff";
  await sendMessagePushes(transport, [subscription], {
    conversation_id: 42,
    sender_id: 7,
    notificationKind: "knock",
    body: privateReason,
    plaintext: privateReason,
    sender_name: "Private Sender",
    ring: "core",
  });
  const knockHint = JSON.parse(serverPayload);
  assert.deepEqual(knockHint, { v: 1, kind: "message", conversationId: 42, senderId: 7, notificationKind: "knock" });
  assert(!serverPayload.includes(privateReason));
  assert(!providerBody.includes(Buffer.from(privateReason)));
  assert.equal(JSON.parse(buildDigestPushHint()).kind, "digest");
  const callHint = JSON.parse(
    buildCallPushHint({
      id: "a".repeat(32),
      conversationId: 42,
      callerId: 7,
      callerName: "Private Sender",
      mode: "video",
      mediaKeyWrap: "cw:v1:secret-marker",
    })
  );
  assert.deepEqual(callHint, { v: 1, kind: "call", callId: "a".repeat(32), conversationId: 42, senderId: 7 });
  assert(!JSON.stringify(callHint).includes("Private Sender"));
  assert(!JSON.stringify(callHint).includes("secret-marker"));
  assert.deepEqual(JSON.parse(buildMessagePushHint({ conversationId: 3, senderId: 4, body: privateText })), {
    v: 1,
    kind: "message",
    conversationId: 3,
    senderId: 4,
  });
  assert.equal(DIGEST_INTERVAL_MS, 12 * 60 * 60 * 1000);
  assert.deepEqual(
    JSON.parse(
      buildMessagePushHint({ conversationId: 3, senderId: 4, notificationKind: "knock", body: privateReason })
    ),
    {
      v: 1,
      kind: "message",
      conversationId: 3,
      senderId: 4,
      notificationKind: "knock",
    }
  );

  let digestPayload = null;
  await sendDigestPushes(
    {
      async sendNotification(_target, payload) {
        digestPayload = payload;
      },
    },
    [subscription]
  );
  assert.deepEqual(JSON.parse(digestPayload), { v: 1, kind: "digest" });
  let callPushOptions = null;
  let callPayload = null;
  await sendCallPushes(
    {
      async sendNotification(_target, payload, options) {
        callPayload = payload;
        callPushOptions = options;
      },
    },
    [subscription],
    { id: "b".repeat(32), conversationId: 42, callerId: 7 }
  );
  assert.deepEqual(JSON.parse(callPayload), {
    v: 1,
    kind: "call",
    callId: "b".repeat(32),
    conversationId: 42,
    senderId: 7,
  });
  assert.equal(callPushOptions.TTL, 60);
  assert.equal(callPushOptions.urgency, "high");
  console.log(
    "NOTIFICATION LEAKAGE CHECKS PASSED (message and Knock payloads contain no plaintext; provider bodies use RFC 8291 encryption)"
  );
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
