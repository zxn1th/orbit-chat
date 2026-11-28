/*
 * End-to-end attachment subsystem tests (orbit-attach-v1).
 *
 * Boots a disposable server with its own SQLite + upload directories, then
 * runs two simulated clients using the SHARED WebCrypto code that ships to the
 * browser (public/orbit-crypto-core.js), over real HTTP. Covers:
 *   - key provisioning, conversation-key wraps (dm + group)
 *   - encrypted chunked upload of a >10 MB file (legacy limit is gone)
 *   - duplicate chunk re-upload (identical accepted, differing rejected)
 *   - unauthorized access (anonymous user, non-member user)
 *   - cancelled transfers clean rows + files from disk
 *   - stale pending transfer swept at server restart
 *   - download + decrypt + per-chunk + whole assemble verification
 *   - corrupted chunk detected through AES-GCM authentication
 *   - upload-state endpoint resuming a half-finished upload
 *   - client file validation rejects spoofed content (fake .png)
 *
 * Run: node scripts/attachment-test.js
 */
const { spawn } = require("child_process");
const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const C = require("../public/orbit-crypto-core.js");

const PORT = 3255;
const BASE = `http://127.0.0.1:${PORT}`;

const results = [];
function record(name, ok, detail = "") { results.push({ name, ok, detail }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`); }
function assert(condition, name, detail = "") { record(name, Boolean(condition), detail); if (!condition) process.exitCode = 1; }

// Fake File shim for the signature-sniffer (attach-transfer needs a browser
// global; we supply the minimum and call validateAndSniff directly).
const TransferModule = (function loadTransferModule() {
  global.window = global.window || globalThis;
  const cryptoCore = C;
  const fakeE2EE = {};
  global.window.OrbitCrypto = cryptoCore;
  global.window.OrbitE2EE = fakeE2EE;
  const moduleSource = fs.readFileSync(path.join(__dirname, "..", "public", "attachment-transfer.js"), "utf8");
  const sandbox = { window: { OrbitCrypto: cryptoCore, OrbitE2EE: fakeE2EE, crypto: globalThis.crypto } };
  new Function("window", moduleSource)(sandbox.window);
  return sandbox.window.AttachmentTransfer;
})();

// --- tiny cookie-jar HTTP client -------------------------------------------
// Mirrors the browser: fetch a session-bound CSRF token once, send it on every
// unsafe method, and refresh it whenever the server rotates the session
// (login/register call req.session.regenerate()).
function makeClient() {
  let cookie = null;
  let csrfToken = null;
  const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

  async function rawRequest(pathname, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (cookie) headers.cookie = cookie;
    const res = await fetch(BASE + pathname, { ...options, headers, redirect: "manual" });
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    return res;
  }

  async function request(pathname, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const unsafe = !SAFE.has(method);
    if (unsafe && !csrfToken) {
      const tokenRes = await rawRequest("/api/csrf", { method: "GET" });
      const data = await tokenRes.json().catch(() => ({}));
      if (tokenRes.ok && typeof data.csrfToken === "string") csrfToken = data.csrfToken;
    }
    const headers = { ...(options.headers || {}) };
    if (cookie) headers.cookie = cookie;
    if (unsafe && csrfToken) headers["X-CSRF-Token"] = csrfToken;
    const res = await fetch(BASE + pathname, { ...options, method, headers, redirect: "manual" });
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) {
      cookie = setCookie.split(";")[0];
      if (unsafe) csrfToken = null; // session was rotated; token is now stale
    }
    return res;
  }
  request.setCsrfToken = token => { csrfToken = token; };
  return request;
}
// The active cookie jar; reassigned between client phases below.
let request = makeClient();
class FakeFile {
  constructor(name, buffer) {
    this.name = name;
    this.buffer = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    this._size = this.buffer.length;
  }
  slice(start, end) {
    // NOTE: use new Uint8Array(s) (a copy) — Buffer.prototype.slice returns a
    // view into Node's shared pool, which would leak 8 KB of unrelated memory
    // as the "header". Browsers' Blob.slice has no such trap.
    const s = this.buffer.subarray(start, end);
    return { arrayBuffer: async () => new Uint8Array(s).buffer };
  }
  get size() { return this._size; }
}

// Stand-in for OrbitE2EE: same wiring app.js uses (manifest seal/open under the
// conversation key) but driven from Node.
function makeStubE2EE() {
  const keys = new Map(); // conversationId -> raw key bytes
  return {
    async getConversationKeyRaw(conversationId) { return keys.get(Number(conversationId)) || null; },
    async storeConversationKeyRaw(conversationId, raw) { keys.set(Number(conversationId), raw); },
    async sealManifest(conversationId, manifest) {
      const raw = keys.get(Number(conversationId));
      if (!raw) throw new Error("no conversation key");
      return C.sealManifestBytes(raw, C.textToBytes(JSON.stringify(manifest)));
    },
    async openManifest(conversationId, blob) {
      const raw = keys.get(Number(conversationId));
      if (!raw) throw new Error("no conversation key");
      return JSON.parse(C.bytesToText(await C.openManifestBytes(raw, blob)));
    }
  };
}

async function waitForServer(deadline = 25_000) {
  const start = Date.now();
  while (Date.now() - start < deadline) {
    try { const res = await fetch(`${BASE}/api/health`); if (res.ok) return true; } catch {}
    await sleep(300);
  }
  throw new Error("Server did not come up in time.");
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function startServer(dataDir, uploadDir) {
  const child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    env: {
      ...process.env,
      PORT: String(PORT),
      DATA_DIR: dataDir,
      UPLOAD_DIR: uploadDir,
      NODE_ENV: "development",
      ATTACHMENT_MAX_CHUNK_MB: "17", // allow 16 MiB default chunks with headroom
      ATTACHMENT_TOTAL_CAP_GB: "2",
      ATTACHMENT_MIN_FREE_GB: "0",
      ATTACHMENT_CHUNKS_PER_WINDOW: "5000"
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  child.stdout.on("data", d => process.env.VERBOSE && process.stdout.write(`[server] ${d}`));
  child.stderr.on("data", d => process.stdout.write(`[server!] ${d}`));
  child.jsonReady = waitForServer();
  return child;
}
function stopServer(child) {
  return new Promise(resolve => {
    child.on("exit", resolve);
    child.kill("SIGINT");
    setTimeout(() => { try { child.kill("SIGKILL"); } catch {} resolve(); }, 8_000);
  });
}

// Provisions this session's account with identity keys (password never used
// by the server: it only stores the client-wrapped key + salt).
async function provisionKeys() {
  const identity = await C.generateIdentityKeyPair();
  const salt = C.randomBytes(16);
  const wrapKey = await C.deriveWrappingKeyBytes("irrelevant locally wrapping password", salt, C.PBKDF2_ITERATIONS);
  const sealed = await C.sealValue(wrapKey, C.textToBytes(identity.privateKeyB64));
  await request("/api/keys/me", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      publicKey: identity.publicKeyB64,
      wrappedPrivateKey: C.bytesToB64(sealed),
      salt: C.bytesToB64(salt),
      iterations: C.PBKDF2_ITERATIONS
    })
  });
  return identity;
}

async function login(username, password) {
  const res = await request("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  if (!res.ok) throw new Error(`login failed for ${username}: ${res.status}`);
  return res.json();
}

function makeConversationKeyManager(conversationId, myIdentity) {
  // Publish wraps of a raw conversation key to a roster using this identity.
  return async function publishWraps(rawKey, members) {
    const wraps = [];
    for (const member of members) {
      if (!member.public_key) continue;
      const blob = await C.createWrapBlob(rawKey, String(conversationId), myIdentity.privateKeyB64, myIdentity.publicKeyB64, member.public_key);
      wraps.push({ userId: member.id, blob });
    }
    return wraps;
  };
}

// === main =====================================================================
let server;
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-attach-data-"));
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-attach-uploads-"));
void (async () => {
try {
  server = startServer(dataDir, uploadDir);
  await server.jsonReady;

  // -- account setup --------------------------------------------------------
  let res;
  const alice = { username: "alice_test", password: "correct-horse-battery-1" };
  const bob = { username: "bob_test", password: "staple-horse-mango-2" };
  const eve = { username: "eve_test", password: "surveillance-eavesdrop-3" };
  for (const user of [alice, bob, eve]) {
    res = await makeClient()("/api/register", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(user)
    });
    if (!res.ok) throw new Error(`register failed: ${res.status}`);
  }

  // Alice provisions identity keys, requests a connection from Bob.
  request = makeClient();
  await login(alice.username, alice.password);
  const aliceIdentity = await provisionKeys();
  await request("/api/connection-requests", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: bob.username }) });

  // Bob accepts, provisions his own keys, and opens the DM.
  const bobJar = makeClient();
  request = bobJar;
  await login(bob.username, bob.password);
  await provisionKeys();
  const bobRequests = await (await request("/api/connection-requests")).json();
  res = await request(`/api/connection-requests/${bobRequests.incoming[0].id}/respond`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "accept" }) });
  if (!res.ok) throw new Error("connection accept failed");
  const dm = (await (await request("/api/conversations/dm", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: alice.username }) })).json());
  assert(Number.isInteger(dm.id), "dm conversation created");

  // Alice fetches the roster and publishes a conversation key wrapped for
  // every member (exact flow the browser performs at first message time).
  request = makeClient();
  await login(alice.username, alice.password);
  const roster = await (await request(`/api/conversations/${dm.id}/members`)).json();
  assert(roster.every(m => m.public_key), "roster exposes every member's public key");
  const rawDmKey = C.randomBytes(32);
  const publisher = makeConversationKeyManager(dm.id, aliceIdentity);
  const dmWraps = await publisher(rawDmKey, roster);
  res = await request(`/api/conversations/${dm.id}/keys`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ wraps: dmWraps }) });
  assert(res.ok, "conversation key wraps accepted for dm");
  // Alice can unwrap her own wrap back to identical bytes.
  const myKey = await (await request(`/api/conversations/${dm.id}/key`)).json();
  const unwrapped = await C.openWrapBlob(myKey.wrappedKey, String(dm.id), aliceIdentity.privateKeyB64);
  assert(Buffer.from(unwrapped).equals(Buffer.from(rawDmKey)), "alice un-wraps the conversation key locally");

  // Eve (non-member) tries to read the conversation key endpoint: must 404.
  const eveJar = makeClient();
  request = eveJar;
  await login(eve.username, eve.password);
  await provisionKeys();
  res = await request(`/api/conversations/${dm.id}/key`);
  assert(res.status === 404, "non-member cannot read dm keys", `status ${res.status}`);

  // === encrypted chunked upload (>10 MB is no longer capped) ===============
  const aliceJar = makeClient();
  request = aliceJar;
  await login(alice.username, alice.password);

  const e2ee = makeStubE2EE();
  await e2ee.storeConversationKeyRaw(dm.id, rawDmKey);

  const payloadBytes = 11 * 1024 * 1024 + 4567; // > legacy 10 MB cap
  const payload = crypto.randomBytes(payloadBytes);
  const attachmentId = crypto.randomUUID();
  const chunkSize = 16 * 1024 * 1024;
  const chunkCount = Math.ceil(payloadBytes / chunkSize);
  assert(chunkCount === 1, "11MB payload splits into 1 chunk at 16MB chunkSize", `count ${chunkCount}`);
  // Hashes for each chunk + assembly; manifest sealed with the dm key.
  const chunkFiles = [];
  for (let i = 0; i < chunkCount; i++) chunkFiles.push(payload.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, payloadBytes)));
  const chunkHashes = [];
  for (const chunk of chunkFiles) chunkHashes.push(await C.sha256Hex(chunk));
  const manifest = {
    v: 1, name: "big-video.mp4", mime: "video/mp4", category: "video",
    size: payloadBytes, sha256: await C.sha256Hex(C.textToBytes(chunkHashes.join(""))),
    chunkSize, fileKey: C.bytesToB64(C.randomBytes(32)),
    chunks: chunkHashes.map((h, i) => ({ i, sha256: h }))
  };
  const metaCipher = await C.sealManifestBytes(rawDmKey, C.textToBytes(JSON.stringify(manifest)));
  res = await request(`/api/conversations/${dm.id}/attachments/init`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attachmentId, size: payloadBytes, chunkSize, chunkCount, metaCipher }) });
  assert(res.status === 201, "attachment init accepted", `${res.status}`);

  // Chunk 0 upload, then duplicate submission (same bytes) and a conflicting
  // duplicate (different bytes) — the server must accept the first and 409 the second.
  const frames = [];
  for (let i = 0; i < chunkCount; i++) frames.push(await C.encryptChunk(new Uint8Array(C.b64ToBytes(manifest.fileKey)), attachmentId, i, chunkFiles[i]));
  res = await request(`/api/attachments/${attachmentId}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[0] });
  assert(res.ok, "chunk 0 uploaded", `${res.status}`);
  const duplicate = await request(`/api/attachments/${attachmentId}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[0] });
  assert(duplicate.ok && (await duplicate.json()).duplicate === true, "identical duplicates accepted", `${duplicate.status}`);
  const tampered = frames[0].slice(); tampered[200] ^= 0xff;
  res = await request(`/api/attachments/${attachmentId}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: tampered });
  assert(res.status === 409, "conflicting duplicate chunk rejected", `${res.status}`);

  // Anonymous (session with CSRF token but no authenticated user) and
  // wrong-user uploads must be rejected by authorization.
  const anonClient = makeClient();
  res = await anonClient(`/api/attachments/${attachmentId}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[0] });
  assert(res.status === 401, "anonymous chunk upload rejected", `${res.status}`);

  // Bob (a member but not the sender) may not upload to Alice's transfer.
  {
    const save = makeClient(); request = save; await login(bob.username, bob.password);
    res = await request(`/api/attachments/${attachmentId}/chunks/${chunkCount - 1}`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[chunkCount - 1] });
    assert(res.status === 403, "non-sender member cannot upload chunks", `${res.status}`);
    // Bob (member, not sender) cannot download a pending transfer's bytes either.
    res = await request(`/api/attachments/${attachmentId}/chunks/0`, { method: "GET" });
    assert(res.status === 409, "pending-transfer chunk download refused", `${res.status}`);
  }

  // Switch back to Alice and finish the upload (duplicate PUTs are accepted).
  request = aliceJar;
  for (let i = 0; i < chunkCount; i++) {
    res = await request(`/api/attachments/${attachmentId}/chunks/${i}`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[i] });
  }
  assert(res.ok, "remaining chunk uploaded", `${res.status}`);

  // Finish the upload and let the server create the message.
  request = aliceJar;
  await login(alice.username, alice.password);
  const completeRes = await request(`/api/attachments/${attachmentId}/complete`, { method: "POST" });
  assert(completeRes.status === 201, "complete accepted", `${completeRes.status}`);
  const message = await completeRes.json();
  assert(message.attachment?.id === attachmentId, "server created the attachment message");
  assert(!JSON.stringify(message).includes("big-video.mp4"), "plaintext filename never reaches the API/DB");
  // Completing a second time must be refused.
  res = await request(`/api/attachments/${attachmentId}/complete`, { method: "POST" });
  assert(res.status === 409, "double-complete refused", `${res.status}`);

  // === download + decrypt + integrity ======================================
  request = bobJar;
  await login(bob.username, bob.password);
  const state = await (await request(`/api/attachments/${attachmentId}`)).json();
  const receivedManifest = await C.openManifestBytes(rawDmKey, state.metaCipher);
  const manifestJson = JSON.parse(C.bytesToText(receivedManifest));
  const gotKey = C.b64ToBytes(manifestJson.fileKey);
  const downloaded = [];
  for (let i = 0; i < state.chunkCount; i++) {
    const chunkRes = await request(`/api/attachments/${attachmentId}/chunks/${i}`);
    assert(chunkRes.ok, `chunk ${i} downloaded by member`, `${chunkRes.status}`);
    const frame = new Uint8Array(await chunkRes.arrayBuffer());
    // A flipped byte anywhere must fail AES-GCM authentication.
    if (i === 0) {
      const corrupted = frame.slice(); corrupted[corrupted.length - 3] ^= 0x01;
      let caught = false;
      try { await C.decryptChunk(gotKey, attachmentId, 0, corrupted); }
      catch { caught = true; }
      assert(caught, "corrupted chunk detected via AES-GCM auth");
      // Range request should also serve byte ranges (206).
      const rangeRes = await request(`/api/attachments/${attachmentId}/chunks/${i}`, { headers: { range: "bytes=0-15" } });
      assert(rangeRes.status === 206 && (await rangeRes.arrayBuffer()).byteLength === 16, "byte-range chunk download works", `${rangeRes.status}`);
    }
    const plain = await C.decryptChunk(gotKey, attachmentId, i, frame);
    const sha = await C.sha256Hex(plain);
    assert(sha === manifestJson.chunks[i].sha256, `chunk ${i} plaintext integrity ok`);
    downloaded.push(plain);
  }
  const assembled = concatBytes(downloaded);
  assert(assembled.length === payloadBytes, "assembled plaintext matches original size", `${assembled.length}`);
  assert(Buffer.compare(Buffer.from(assembled), Buffer.from(payload)) === 0, "assembled plaintext byte-identical to original");

  // Bob's client validation of manifest name never leaks it to the server.
  assert(manifestJson.name === "big-video.mp4", "manifest decrypts with the original filename on the member side");

  // === client-side validation catches spoofed files =========================
  {
    const fakePng = new FakeFile("sneaky.png", Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0, 0, 0, 0])); // MZ header
    const verdict = await TransferModule.validateAndSniff(fakePng);
    assert(verdict.ok === false, "spoofed .png (exe header) rejected by client validation", verdict.error?.slice(0, 22));
    const realPng = new FakeFile("picture.png", Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), crypto.randomBytes(64)]));
    const okVerdict = await TransferModule.validateAndSniff(realPng);
    assert(okVerdict.ok === true && okVerdict.category === "image", "real .png accepted");
    const exe = new FakeFile("setup.exe", crypto.randomBytes(64));
    assert((await TransferModule.validateAndSniff(exe)).ok === false, ".exe blocked");
    const svg = new FakeFile("logo.svg", Buffer.from("<svg+xml>", "utf8"));
    assert((await TransferModule.validateAndSniff(svg)).ok === false, ".svg blocked");
    const spoofedPdf = new FakeFile("not.pdf", Buffer.from("MZexec", "utf8"));
    assert((await TransferModule.validateAndSniff(spoofedPdf)).ok === false, "fake .pdf rejected by signature sniff");
    const exeSwappedName = new FakeFile("notes.txt", Buffer.from("MZ exe-like text but plain utf8", "utf8"));
    const txtVerdict = await TransferModule.validateAndSniff(exeSwappedName);
    assert(txtVerdict.ok === true, "plain .txt accepted (text header sniff)");
  }

  // === resumable upload state ==============================================
  request = makeClient(); await login(alice.username, alice.password);
  const attachmentId2 = crypto.randomUUID();
  const payload2 = crypto.randomBytes(2 * chunkSize + 1234);
  const chunkSize2 = chunkSize, count2 = 3;
  const manifest2 = {
    v: 1, name: "split-file.bin", mime: "application/octet-stream", category: "document",
    size: payload2.length, sha256: "", chunkSize: chunkSize2, fileKey: C.bytesToB64(C.randomBytes(32)),
    chunks: []
  };
  const metaCipher2 = await C.sealManifestBytes(rawDmKey, C.textToBytes(JSON.stringify(manifest2)));
  res = await request(`/api/conversations/${dm.id}/attachments/init`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attachmentId: attachmentId2, size: payload2.length, chunkSize: chunkSize2, chunkCount: count2, metaCipher: metaCipher2 }) });
  assert(res.status === 201, "second transfer init accepted");
  const frames2 = [];
  const fileKey2 = new Uint8Array(C.b64ToBytes(manifest2.fileKey));
  for (let i = 0; i < count2; i++) {
    frames2.push(await C.encryptChunk(fileKey2, attachmentId2, i, payload2.subarray(i * chunkSize2, Math.min((i + 1) * chunkSize2, payload2.length))));
  }
  await request(`/api/attachments/${attachmentId2}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames2[0] });
  const stateRes = await request(`/api/attachments/${attachmentId2}`);
  const state2 = await stateRes.json();
  assert(Array.isArray(state2.uploadedChunks) && state2.uploadedChunks.length === 1 && state2.uploadedChunks[0] === 0, "upload-state reports chunk 0 stored", JSON.stringify(state2.uploadedChunks));

  // Simulate a client resume from that state: upload the missing chunks.
  await request(`/api/attachments/${attachmentId2}/chunks/1`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames2[1] });
  await request(`/api/attachments/${attachmentId2}/chunks/2`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames2[2] });
  res = await request(`/api/attachments/${attachmentId2}/complete`, { method: "POST" });
  assert(res.status === 201, "resumed upload completes server-side", `${res.status}`);

  // === cancellation cleanup =================================================
  const attachmentId3 = crypto.randomUUID();
  const manifest3 = { v: 1, name: "cancel.bin", mime: "application/octet-stream", category: "document", size: 1024, sha256: "", chunkSize, fileKey: C.bytesToB64(C.randomBytes(32)), chunks: [] };
  const metaCipher3 = await C.sealManifestBytes(rawDmKey, C.textToBytes(JSON.stringify(manifest3)));
  res = await request(`/api/conversations/${dm.id}/attachments/init`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attachmentId: attachmentId3, size: 1024, chunkSize, chunkCount: 1, metaCipher: metaCipher3 }) });
  await request(`/api/attachments/${attachmentId3}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[0] });
  res = await request(`/api/attachments/${attachmentId3}/cancel`, { method: "POST" });
  assert(res.ok, "cancel accepted");
  res = await request(`/api/attachments/${attachmentId3}/chunks/0`);
  assert(res.status === 404, "cancelled attachment unavailable");
  assert(!fs.existsSync(path.join(uploadDir, "attachments", attachmentId3)), "cancelled chunk files removed from disk");

  // Bob must not cancel Alice's pending transfer.
  const attachmentId4 = crypto.randomUUID();
  const metaCipher4 = await C.sealManifestBytes(rawDmKey, C.textToBytes(JSON.stringify(manifest3)));
  await request(`/api/conversations/${dm.id}/attachments/init`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attachmentId: attachmentId4, size: 1024, chunkSize, chunkCount: 1, metaCipher: metaCipher4 }) });
  request = bobJar; await login(bob.username, bob.password);
  res = await request(`/api/attachments/${attachmentId4}/cancel`, { method: "POST" });
  assert(res.status === 403, "bob cannot cancel alice's transfer", `${res.status}`);

  // === stale pending transfer swept at restart ==============================
  request = aliceJar; await login(alice.username, alice.password);
  const attachmentId5 = crypto.randomUUID();
  const metaCipher5 = await C.sealManifestBytes(rawDmKey, C.textToBytes(JSON.stringify(manifest3)));
  res = await request(`/api/conversations/${dm.id}/attachments/init`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attachmentId: attachmentId5, size: 1024, chunkSize, chunkCount: 1, metaCipher: metaCipher5 }) });
  assert(res.status === 201, "stale-sweep setup transfer init accepted", `${res.status}`);
  await request(`/api/attachments/${attachmentId5}/chunks/0`, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: frames[0] });
  fs.writeFileSync(path.join(uploadDir, "attachments", attachmentId5, "0"), frames[0]);

  await stopServer(server);
  server = null;

  // Move the pending transfer's expiry into the past so the restart sweep eats it.
  const { DatabaseSync } = require("node:sqlite");
  {
    const db = new DatabaseSync(path.join(dataDir, "orbit.sqlite"));
    db.exec("UPDATE attachments SET expires_at='2000-01-01 00:00:00' WHERE status='pending'");
    db.close();
  }
  server = startServer(dataDir, uploadDir);
  await server.jsonReady;
  request = aliceJar; await login(alice.username, alice.password);
  const staleDirectory = path.join(uploadDir, "attachments", attachmentId5);
  const staleDeadline = Date.now() + 5_000;
  do {
    res = await request(`/api/attachments/${attachmentId5}`);
    if (res.status === 404 && !fs.existsSync(staleDirectory)) break;
    await sleep(50);
  } while (Date.now() < staleDeadline);
  assert(res.status === 404, "stale pending attachment swept at restart", `${res.status}`);
  assert(!fs.existsSync(staleDirectory), "stale attachment chunk files swept from disk");

  // Completed attachment after restart still downloadable (no accidental cleanup).
  res = await request(`/api/attachments/${attachmentId}/chunks/0`);
  assert(res.ok, "completed attachment survived the sweep");
  // Bob cannot read alice's own manifest? healthy member can; skip.

  // todo gone; reach the end:
  const totals = results.length + 0; // snapshot before the final assert pushes
  assert(totals >= 30, "enough scenarios ran", `${totals} checks`);
  console.log(`\n${results.filter(r => r.ok).length}/${results.length} checks passed.`);
} catch (error) {
  console.error("TEST RUNNER FAILED:", error);
  process.exitCode = 1;
} finally {
  if (server) await stopServer(server).catch(() => {});
  fs.rmSync(dataDir, { recursive: true, force: true });
  fs.rmSync(uploadDir, { recursive: true, force: true });
}
})();

function concatBytes(arrays) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) { out.set(a, offset); offset += a.length; }
  return out;
}
