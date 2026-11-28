const MESSAGE_TTL_SECONDS = 300;
const DIGEST_INTERVAL_MS = 12 * 60 * 60 * 1000;

function buildMessagePushHint(message) {
  const conversationId = Number(message?.conversation_id ?? message?.conversationId);
  const senderId = Number(message?.sender_id ?? message?.senderId);
  if (!Number.isInteger(conversationId) || conversationId < 1 || !Number.isInteger(senderId) || senderId < 1) {
    throw new Error("Push routing metadata is invalid.");
  }
  // Deliberately take no message body, sender name, preview, or ring value.
  const hint = { v: 1, kind: "message", conversationId, senderId };
  if (message.notificationKind === "knock") hint.notificationKind = "knock";
  return JSON.stringify(hint);
}

function buildDigestPushHint() {
  return JSON.stringify({ v: 1, kind: "digest" });
}

function buildCallPushHint(call) {
  const callId = String(call?.id || call?.callId || "");
  const conversationId = Number(call?.conversationId ?? call?.conversation_id);
  const senderId = Number(call?.callerId ?? call?.senderId ?? call?.sender_id);
  if (
    !/^[a-f0-9]{32}$/.test(callId) ||
    !Number.isInteger(conversationId) ||
    conversationId < 1 ||
    !Number.isInteger(senderId) ||
    senderId < 1
  ) {
    throw new Error("Call push routing metadata is invalid.");
  }
  // No display name, call mode, message preview, or media key enters push.
  return JSON.stringify({ v: 1, kind: "call", callId, conversationId, senderId });
}

async function sendPushHint(webPush, subscription, payload, options = {}) {
  try {
    await webPush.sendNotification(subscription, payload, { TTL: MESSAGE_TTL_SECONDS, urgency: "normal", ...options });
    return true;
  } catch (error) {
    if ([404, 410].includes(Number(error?.statusCode))) return false;
    throw error;
  }
}

async function sendMessagePushes(webPush, subscriptions, message) {
  const payload = buildMessagePushHint(message);
  return Promise.allSettled(subscriptions.map((subscription) => sendPushHint(webPush, subscription, payload)));
}

async function sendDigestPushes(webPush, subscriptions) {
  const payload = buildDigestPushHint();
  return Promise.allSettled(subscriptions.map((subscription) => sendPushHint(webPush, subscription, payload)));
}

async function sendCallPushes(webPush, subscriptions, call) {
  const payload = buildCallPushHint(call);
  return Promise.allSettled(
    subscriptions.map((subscription) => sendPushHint(webPush, subscription, payload, { TTL: 60, urgency: "high" }))
  );
}

module.exports = {
  MESSAGE_TTL_SECONDS,
  DIGEST_INTERVAL_MS,
  buildMessagePushHint,
  buildDigestPushHint,
  sendMessagePushes,
  sendDigestPushes,
  buildCallPushHint,
  sendCallPushes,
};
