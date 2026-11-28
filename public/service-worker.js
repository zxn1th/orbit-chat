importScripts("/orbit-attention-core.js");

const DB_NAME = "orbit-local-assets";
const DB_VERSION = 1;
const DIGEST_QUEUE_LIMIT = 100;

function openAssetsDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains("assets")) request.result.createObjectStore("assets");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Local notification settings are unavailable."));
  });
}

async function readAsset(key) {
  const db = await openAssetsDb();
  const result = await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readonly");
    const request = tx.objectStore("assets").get(key);
    request.onsuccess = () => resolve(request.result ?? null);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return result;
}

async function writeAsset(key, value) {
  const db = await openAssetsDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readwrite");
    tx.objectStore("assets").put(value, key);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

async function deleteAsset(key) {
  const db = await openAssetsDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readwrite");
    tx.objectStore("assets").delete(key);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

async function activeSettings() {
  const userId = Number(await readAsset("attention-active-user"));
  if (!Number.isInteger(userId) || userId < 1) return { userId:null, attention:OrbitAttentionCore.defaultAttention() };
  try {
    const key = await readAsset(`attention-cache-key:${userId}`);
    const ciphertext = await readAsset(`attention:${userId}`);
    const attention = await OrbitAttentionCore.openLocalCache(key, ciphertext);
    return { userId, attention:OrbitAttentionCore.normalizeAttention(attention) };
  } catch {
    return { userId, attention:OrbitAttentionCore.defaultAttention() };
  }
}

async function clientIsVisible() {
  const clientState = await readAsset("attention-client-state");
  return Boolean(clientState?.visible && Date.now() - Number(clientState.at || 0) < 2 * 60_000);
}

async function hasVisibleOrbitWindow() {
  const windows = await self.clients.matchAll({ type:"window", includeUncontrolled:true });
  return windows.some(client => client.visibilityState === "visible");
}

async function enqueuePush(userId, hint, disposition) {
  const key = `attention-push-queue:${userId}`;
  const queue = await readAsset(key);
  const next = Array.isArray(queue) ? queue.slice(-DIGEST_QUEUE_LIMIT + 1) : [];
  next.push({
    conversationId:Number(hint.conversationId),
    senderId:Number(hint.senderId),
    kind:hint.kind === "knock" ? "knock" : "message",
    queuedAt:Date.now(),
    disposition
  });
  await writeAsset(key, next);
}

async function showGenericNotification(title, body, conversationId = null, tag = "orbit-attention", silent = false) {
  await self.registration.showNotification(title, {
    body,
    icon:"/orbit-icon.svg",
    badge:"/orbit-icon.svg",
    tag,
    renotify:false,
    silent,
    data:{ conversationId:Number.isInteger(Number(conversationId)) ? Number(conversationId) : null },
    actions:[{ action:"open", title:"Open Orbit" }]
  });
}

async function showCallNotification(hint, focus = false) {
  const canAnswer = !focus;
  await self.registration.showNotification(focus ? "Orbit request" : "Orbit call", {
    body:focus ? "A contact is asking to talk. Open Orbit when you are ready." : "Incoming encrypted call.",
    icon:"/orbit-icon.svg",
    badge:"/orbit-icon.svg",
    tag:`orbit-call-${hint.callId}`,
    renotify:false,
    silent:focus,
    data:{ callId:hint.callId, conversationId:hint.conversationId },
    actions:canAnswer
      ? [{ action:"accept", title:"Answer" }, { action:"decline", title:"Decline" }]
      : [{ action:"open", title:"Open Orbit" }]
  });
}

async function deliverDigest(userId, attention) {
  const key = `attention-push-queue:${userId}`;
  const queue = await readAsset(key);
  if (!Array.isArray(queue) || !queue.length) return;
  const deliverable = [];
  const retained = [];
  let immediateCount = 0;
  const immediateKnocks = [];
  for (const item of queue) {
    const disposition = OrbitAttentionCore.notificationDisposition(attention, item.senderId, item.kind);
    if (disposition === "none") continue;
    if (disposition === "digest") {
      deliverable.push(item);
    } else if (disposition === "immediate") {
      if (item.kind === "knock") immediateKnocks.push(item);
      else immediateCount++;
    }
    else retained.push(item);
  }
  if (deliverable.length) {
    await showGenericNotification("Orbit digest", `${deliverable.length} messages are waiting in Orbit.`, null, "orbit-digest");
  }
  if (immediateCount) await showGenericNotification("Orbit", `${immediateCount} messages are waiting in Orbit.`, null, "orbit-focus-release");
  if (immediateKnocks.length) {
    const latestKnock = immediateKnocks[immediateKnocks.length - 1];
    await showGenericNotification("Orbit", "Someone is asking for your attention.", latestKnock.conversationId, "orbit-knock", true);
  }
  await writeAsset(key, retained);
}

async function deliverFocusRelease(userId, attention) {
  const key = `attention-push-queue:${userId}`;
  const queue = await readAsset(key);
  if (!Array.isArray(queue) || !queue.length) return;
  const deliverable = [];
  const knocks = [];
  const retained = [];
  for (const item of queue) {
    const disposition = OrbitAttentionCore.notificationDisposition(attention, item.senderId, item.kind);
    if (disposition === "none") continue;
    if (disposition === "immediate") (item.kind === "knock" ? knocks : deliverable).push(item);
    else retained.push(item);
  }
  if (deliverable.length) await showGenericNotification("Orbit", `${deliverable.length} messages are waiting in Orbit.`, null, "orbit-focus-release");
  if (knocks.length) {
    const latestKnock = knocks[knocks.length - 1];
    await showGenericNotification("Orbit", "Someone is asking for your attention.", latestKnock.conversationId, "orbit-knock", true);
  }
  await writeAsset(key, retained);
}

self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));

self.addEventListener("push", event => {
  event.waitUntil((async () => {
    let hint = null;
    try { hint = event.data ? event.data.json() : null; } catch {}
    const { userId, attention } = await activeSettings();
    if (hint?.v !== 1 || !["message", "digest", "call"].includes(hint.kind)) {
      await showGenericNotification("Orbit", "Open Orbit to check for updates.");
      return;
    }
    if (hint.kind === "digest") {
      if (userId) await deliverDigest(userId, attention);
      return;
    }
    if (hint.kind === "call") {
      if (!/^[a-f0-9]{32}$/.test(String(hint.callId || ""))) {
        await showGenericNotification("Orbit", "Open Orbit to check for updates.");
        return;
      }
      const conversationId = Number(hint.conversationId);
      const senderId = Number(hint.senderId);
      if (!Number.isInteger(conversationId) || conversationId < 1 || !Number.isInteger(senderId) || senderId < 1) {
        await showGenericNotification("Orbit", "Open Orbit to check for updates.");
        return;
      }
      if (await hasVisibleOrbitWindow()) return;
      if (userId && userId !== senderId && !OrbitAttentionCore.allows(attention, senderId, "calls")) return;
      const ring = OrbitAttentionCore.ringForContact(attention, senderId);
      const rule = attention.rules[ring];
      const knockFirst = Boolean(attention.focus && !rule.focusBypass);
      await showCallNotification({ callId:hint.callId, conversationId }, knockFirst);
      return;
    }
    const conversationId = Number(hint.conversationId);
    const senderId = Number(hint.senderId);
    if (!Number.isInteger(conversationId) || conversationId < 1 || !Number.isInteger(senderId) || senderId < 1) {
      await showGenericNotification("Orbit", "Open Orbit to check for updates.");
      return;
    }
    if (await clientIsVisible()) return;
    const notificationKind = hint.notificationKind === "knock" ? "knock" : "message";
    const disposition = OrbitAttentionCore.notificationDisposition(attention, senderId, notificationKind);
    if (disposition === "none") return;
    if (userId && ["digest", "queue", "quiet"].includes(disposition)) {
      await enqueuePush(userId, { conversationId, senderId, kind:notificationKind }, disposition);
      return;
    }
    if (notificationKind === "knock") {
      await showGenericNotification("Orbit", "Someone is asking for your attention.", conversationId, "orbit-knock", true);
      return;
    }
    await showGenericNotification("Orbit", "New message waiting.", conversationId, `orbit-conversation-${conversationId}`);
  })().catch(() => showGenericNotification("Orbit", "Open Orbit to check for updates.")));
});

self.addEventListener("message", event => {
  const message = event.data;
  if (!message || typeof message !== "object") return;
  event.waitUntil((async () => {
    if (message.type === "attention-client-state") {
      await writeAsset("attention-client-state", {
        visible:Boolean(message.visible), activeConversationId:Number(message.activeConversationId) || null, at:Date.now()
      });
    } else if (message.type === "attention-flush-focus") {
      const { userId, attention } = await activeSettings();
      if (userId) await deliverFocusRelease(userId, attention);
    } else if (message.type === "attention-clear-account") {
      const userId = Number(message.userId);
      if (Number.isInteger(userId) && userId > 0) {
        await deleteAsset(`attention:${userId}`);
        await deleteAsset(`attention-cache-key:${userId}`);
        await deleteAsset(`attention-push-queue:${userId}`);
      }
      await writeAsset("attention-active-user", null);
    }
  })());
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const conversationId = Number(event.notification.data?.conversationId);
  const callId = String(event.notification.data?.callId || "");
  const isCall = /^[a-f0-9]{32}$/.test(callId);
  const callAction = isCall && ["accept", "decline"].includes(event.action) ? event.action : "open";
  const targetUrl = isCall
    ? `/?call=${encodeURIComponent(callId)}&callAction=${encodeURIComponent(callAction)}&conversationId=${encodeURIComponent(conversationId)}`
    : Number.isInteger(conversationId) && conversationId > 0 ? `/?openConversation=${conversationId}` : "/";
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type:"window", includeUncontrolled:true });
    for (const client of windows) {
      if ("focus" in client) {
        await client.focus();
        if (isCall) client.postMessage({ type:"orbit-call-action", callId, action:callAction, conversationId });
        else client.postMessage({ type:"attention-open-conversation", conversationId:Number.isInteger(conversationId) ? conversationId : null });
        return;
      }
    }
    await self.clients.openWindow(targetUrl);
  })());
});
