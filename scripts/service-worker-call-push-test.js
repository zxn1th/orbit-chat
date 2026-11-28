const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const OrbitAttentionCore = require("../public/orbit-attention-core.js");

function createServiceWorker() {
  const listeners = new Map();
  const assets = new Map();
  const notifications = [];
  const openedWindows = [];
  let clients = [];

  const database = {
    objectStoreNames: { contains: () => true },
    createObjectStore() {},
    transaction() {
      const transaction = { oncomplete: null, onerror: null };
      transaction.objectStore = () => ({
        get(key) {
          const request = { result: assets.get(key) ?? null, error: null };
          queueMicrotask(() => request.onsuccess?.());
          return request;
        },
        put(value, key) {
          assets.set(key, value);
          queueMicrotask(() => transaction.oncomplete?.());
        },
        delete(key) {
          assets.delete(key);
          queueMicrotask(() => transaction.oncomplete?.());
        },
      });
      return transaction;
    },
    close() {},
  };
  const indexedDB = {
    open() {
      const request = { result: database, error: null };
      queueMicrotask(() => request.onsuccess?.());
      return request;
    },
  };
  const self = {
    addEventListener(name, callback) {
      listeners.set(name, callback);
    },
    skipWaiting: async () => {},
    registration: {
      showNotification: async (title, options) => notifications.push({ title, options }),
    },
    clients: {
      matchAll: async () => clients,
      openWindow: async (url) => openedWindows.push(url),
      claim: async () => {},
    },
  };
  const context = vm.createContext({
    self,
    indexedDB,
    OrbitAttentionCore,
    crypto: crypto.webcrypto,
    importScripts() {},
  });
  const serviceWorkerPath = path.join(__dirname, "../public/service-worker.js");
  vm.runInContext(fs.readFileSync(serviceWorkerPath, "utf8"), context, { filename: serviceWorkerPath });

  return {
    assets,
    listeners,
    notifications,
    openedWindows,
    setClients(value) {
      clients = value;
    },
  };
}

async function dispatchPush(worker, hint) {
  const pending = [];
  worker.listeners.get("push")({
    data: { json: () => hint },
    waitUntil: (promise) => pending.push(promise),
  });
  await Promise.all(pending);
}

async function dispatchNotificationClick(worker, notification, action = "") {
  const pending = [];
  let closed = false;
  worker.listeners.get("notificationclick")({
    action,
    notification: {
      data: notification.options.data,
      close() {
        closed = true;
      },
    },
    waitUntil: (promise) => pending.push(promise),
  });
  await Promise.all(pending);
  return closed;
}

async function run() {
  const worker = createServiceWorker();
  const callHint = {
    v: 1,
    kind: "call",
    callId: "a".repeat(32),
    conversationId: 42,
    senderId: 7,
  };

  await dispatchPush(worker, callHint);
  assert.equal(worker.notifications.length, 1);
  const incomingCall = worker.notifications[0];
  assert.equal(incomingCall.title, "Orbit call");
  assert.equal(incomingCall.options.body, "Incoming encrypted call.");
  assert.deepEqual(
    JSON.parse(JSON.stringify(incomingCall.options.actions.map(({ action, title }) => ({ action, title })))),
    [
      { action: "accept", title: "Answer" },
      { action: "decline", title: "Decline" },
    ]
  );
  assert.deepEqual(JSON.parse(JSON.stringify(incomingCall.options.data)), {
    callId: callHint.callId,
    conversationId: 42,
  });
  assert(!JSON.stringify(incomingCall).includes("senderId"));

  assert.equal(await dispatchNotificationClick(worker, incomingCall, "accept"), true);
  assert.equal(worker.openedWindows[0], `/?call=${callHint.callId}&callAction=accept&conversationId=42`);
  assert.equal(await dispatchNotificationClick(worker, incomingCall, "decline"), true);
  assert.equal(worker.openedWindows[1], `/?call=${callHint.callId}&callAction=decline&conversationId=42`);

  const messages = [];
  let focused = false;
  worker.setClients([
    {
      async focus() {
        focused = true;
      },
      postMessage(message) {
        messages.push(message);
      },
    },
  ]);
  assert.equal(await dispatchNotificationClick(worker, incomingCall, "accept"), true);
  assert.equal(focused, true);
  assert.deepEqual(JSON.parse(JSON.stringify(messages)), [
    { type: "orbit-call-action", callId: callHint.callId, action: "accept", conversationId: 42 },
  ]);

  worker.setClients([]);
  const key = await crypto.webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const attention = OrbitAttentionCore.defaultAttention();
  attention.focus = true;
  worker.assets.set("attention-active-user", 12);
  worker.assets.set("attention-cache-key:12", key);
  worker.assets.set("attention:12", await OrbitAttentionCore.sealLocalCache(key, attention));
  await dispatchPush(worker, callHint);
  const focusCall = worker.notifications.at(-1);
  assert.equal(focusCall.title, "Orbit request");
  assert.equal(focusCall.options.silent, true);
  assert.deepEqual(
    JSON.parse(JSON.stringify(focusCall.options.actions.map(({ action, title }) => ({ action, title })))),
    [{ action: "open", title: "Open Orbit" }]
  );

  worker.setClients([{ visibilityState: "visible" }]);
  const countBeforeVisiblePush = worker.notifications.length;
  await dispatchPush(worker, { ...callHint, callId: "b".repeat(32) });
  assert.equal(worker.notifications.length, countBeforeVisiblePush);

  console.log(
    "SERVICE WORKER CALL PUSH CHECKS PASSED (private ringing, Focus/Knock, visible-window suppression, Answer/Decline routing)"
  );
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
