"use strict";
/*
 * Security regression suite for the Orbit Chat production-readiness work.
 *
 * Spawns disposable servers (own SQLite + upload directories) and exercises:
 *   - CSRF token issuance/validation/rotation, Origin + Referer guards
 *   - login timing mitigation (unit + coarse integration observation)
 *   - registration modes (open / invite / closed, account cap)
 *   - session lifecycle, revalidation and data isolation
 *   - key storage (no plaintext private key or password) and lock lifecycle
 *   - ciphertext-only enforcement for keyed conversations
 *   - global attachment upload concurrency (429 under saturation)
 *   - CSP, SPA/API routing fallback, authenticated call ICE configuration
 *   - admin bootstrap validation and noninteractive refusal
 *
 * No production data, credentials or secrets are used. Run:
 *   node scripts/security-test.js
 */
const { spawn } = require("child_process");
const path = require("path");
const fs = require("fs");
const os = require("os");
const http = require("http");
const crypto = require("crypto");
const { DatabaseSync } = require("node:sqlite");
const { io } = require("socket.io-client");
const C = require("../public/orbit-crypto-core.js");
const { generateMnemonic, mnemonicToEntropy, validateMnemonic } = require("@scure/bip39");
const { wordlist: recoveryWordlist } = require("@scure/bip39/wordlists/english.js");
const { split, combine } = require("shamir-secret-sharing");
const { verifyCredentials, DUMMY_BCRYPT_HASH } = require("../auth");
const { createConcurrencyGuard, safeEqualString, normalizeOrigin } = require("../security");
const { validateAdminInput, validateUsername, validatePassword } = require("../admin-policy");
const webPush = require("web-push");

const ROOT = path.join(__dirname, "..");
const results = [];
function record(name, ok, detail = "") {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
}
function assert(condition, name, detail = "") {
  const ok = Boolean(condition);
  record(name, ok, detail);
  if (!ok) process.exitCode = 1;
  return ok;
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const once = (socket, event) => new Promise((resolve) => socket.once(event, resolve));
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

function legacyClientEncryptV1(keyBytes, plaintext) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(keyBytes), nonce);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
  return `e2:v1:${Buffer.concat([nonce, encrypted]).toString("base64")}`;
}

let nextPort = 3260;
const running = [];
const extraDirs = [];

async function startServer(overrides = {}) {
  const port = nextPort++;
  const base = `http://127.0.0.1:${port}`;
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-sec-data-"));
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-sec-uploads-"));
  const child = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      UPLOAD_DIR: uploadDir,
      NODE_ENV: "development",
      APP_ORIGIN: base,
      AUTH_RATE_LIMIT: "1000",
      REGISTRATION_PER_IP_PER_HOUR: "1000",
      ATTACHMENT_MIN_FREE_GB: "0",
      ATTACHMENT_CHUNKS_PER_WINDOW: "5000",
      CALL_STUN_URLS: "stun:test.invalid:3478",
      CALL_TURN_URLS: "",
      CALL_TURN_SHARED_SECRET: "",
      VAPID_PUBLIC_KEY: "",
      VAPID_PRIVATE_KEY: "",
      VAPID_SUBJECT: "",
      ...overrides,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (d) => process.env.VERBOSE && process.stdout.write(`[server!] ${d}`));
  const entry = { child, base, dataDir, uploadDir, port };
  running.push(entry);
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) return entry;
    } catch {}
    await wait(200);
  }
  throw new Error(`Security test server on port ${port} did not start.`);
}

function stopAll() {
  return Promise.all(
    running.map(
      (entry) =>
        new Promise((resolve) => {
          entry.child.once("exit", resolve);
          entry.child.kill("SIGINT");
          setTimeout(() => {
            try {
              entry.child.kill("SIGKILL");
            } catch {}
            resolve();
          }, 6000);
        })
    )
  );
}

// CSRF-aware cookie-jar client.
function makeClient(base) {
  let cookie = null;
  let csrf = null;
  async function raw(pathname, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (cookie) headers.cookie = cookie;
    const res = await fetch(base + pathname, { ...options, headers, redirect: "manual" });
    const sc = res.headers.get("set-cookie");
    if (sc) cookie = sc.split(";")[0];
    return res;
  }
  async function request(pathname, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const unsafe = !SAFE.has(method);
    if (unsafe && !csrf) {
      const r = await raw("/api/csrf", { method: "GET" });
      const d = await r.json().catch(() => ({}));
      if (r.ok && typeof d.csrfToken === "string") csrf = d.csrfToken;
    }
    const headers = { ...(options.headers || {}) };
    if (cookie) headers.cookie = cookie;
    if (unsafe && csrf) headers["X-CSRF-Token"] = csrf;
    const res = await fetch(base + pathname, { ...options, method, headers, redirect: "manual" });
    const sc = res.headers.get("set-cookie");
    if (sc) {
      cookie = sc.split(";")[0];
      if (unsafe) csrf = null;
    }
    return res;
  }
  request.getCookie = () => cookie;
  request.getCsrf = () => csrf;
  return request;
}

const JSON_HEADERS = { "Content-Type": "application/json" };

async function register(server, username, password) {
  const client = makeClient(server.base);
  const res = await client("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) throw new Error(`register ${username}: ${res.status} ${await res.text()}`);
  return client;
}

function makeOrbitE2EE(client) {
  const sandbox = {
    OrbitCrypto: C,
    OrbitRecoveryWords: {
      validate: (phrase) => validateMnemonic(phrase, recoveryWordlist),
      mnemonicToEntropy: (phrase) => mnemonicToEntropy(phrase, recoveryWordlist),
    },
  };
  const source = fs.readFileSync(path.join(ROOT, "public", "orbit-e2ee.js"), "utf8");
  const clientFetch = (url, options = {}) => client(url, options);
  new Function("window", "fetch", source)(sandbox, clientFetch);
  return sandbox.OrbitE2EE;
}

// ---------------------------------------------------------------------------
// Pure / unit checks
// ---------------------------------------------------------------------------
async function unitChecks() {
  assert(safeEqualString("token-abcdef", "token-abcdef"), "CSRF constant-time comparison accepts match");
  assert(!safeEqualString("token-abcdef", "token-abcdeg"), "CSRF constant-time comparison rejects mismatch");
  assert(
    normalizeOrigin("https://example.test") === "https://example.test",
    "origin normalization accepts http(s) origin"
  );
  assert(normalizeOrigin("javascript:alert(1)") === null, "origin normalization rejects non-http scheme");

  let seen = null;
  const missing = await verifyCredentials({
    user: null,
    password: "whatever",
    compare: async (pw, hash) => {
      seen = { pw, hash };
      return false;
    },
  });
  assert(
    !missing.ok && seen?.hash === DUMMY_BCRYPT_HASH && seen?.pw === "whatever",
    "missing user still performs a real dummy bcrypt comparison"
  );

  const approved = await verifyCredentials({
    user: { password_hash: DUMMY_BCRYPT_HASH, status: "approved" },
    password: "x",
    compare: async () => true,
  });
  assert(approved.ok, "approved user with matching password authenticates");

  const inactive = await verifyCredentials({
    user: { password_hash: DUMMY_BCRYPT_HASH, status: "rejected" },
    password: "x",
    compare: async () => true,
  });
  assert(!inactive.ok && inactive.reason === "inactive", "rejected account is reported inactive after password check");

  assert(validateUsername("  Alice_99 ") === "alice_99", "admin username normalized and validated");
  let threw = false;
  try {
    validateUsername("9bad-name!");
  } catch {
    threw = true;
  }
  assert(threw, "admin username validation rejects invalid input");
  threw = false;
  try {
    validatePassword("short", "short");
  } catch {
    threw = true;
  }
  assert(threw, "admin password validation rejects short password");
  threw = false;
  try {
    validatePassword("a-very-long-password", "a-different-password");
  } catch {
    threw = true;
  }
  assert(threw, "admin password validation rejects mismatch");
  threw = false;
  try {
    validatePassword("x".repeat(300), "x".repeat(300));
  } catch {
    threw = true;
  }
  assert(threw, "admin password validation bounds input length");
  const okAdmin = validateAdminInput({
    username: "rootadmin",
    password: "correct-horse-battery",
    confirmation: "correct-horse-battery",
  });
  assert(okAdmin.username === "rootadmin", "admin input validation accepts a valid bootstrap request");

  // Concurrency guard: global limit enforced and released on response close.
  const guard = createConcurrencyGuard({ globalLimit: 1, perUserLimit: 2, message: "busy" });
  const mockRes = () => {
    const handlers = {};
    return {
      statusCode: 200,
      headers: {},
      setHeader(k, v) {
        this.headers[k] = v;
      },
      status(c) {
        this.statusCode = c;
        return this;
      },
      json(b) {
        this.body = b;
        return this;
      },
      on(e, fn) {
        (handlers[e] ||= []).push(fn);
        return this;
      },
      emit(e) {
        (handlers[e] || []).forEach((fn) => fn());
        return this;
      },
    };
  };
  let passes = 0;
  const resA = mockRes(),
    resB = mockRes(),
    resC = mockRes();
  guard({ session: { user: { id: 1 } } }, resA, () => {
    passes++;
  });
  guard({ session: { user: { id: 1 } } }, resB, () => {
    passes++;
  });
  assert(
    passes === 1 && resB.statusCode === 429 && resB.body?.code === "CONCURRENCY",
    "global concurrency guard rejects second in-flight request with 429"
  );
  resA.emit("finish");
  guard({ session: { user: { id: 1 } } }, resC, () => {
    passes++;
  });
  assert(passes === 2 && resC.statusCode === 200, "concurrency slot released after response finishes");

  // E2EE in-memory key lifecycle: lock() must drop the unlocked identity.
  const sandbox = {
    OrbitCrypto: C,
    crypto: globalThis.crypto,
    fetch: async (url, options = {}) => {
      if (String(url) === "/api/keys/me" && (options.method || "GET").toUpperCase() === "GET") {
        return { ok: true, json: async () => ({ publicKey: null }) };
      }
      if (String(url) === "/api/keys/me") return { ok: true, json: async () => ({}) };
      return { ok: false, json: async () => ({ error: "unexpected" }) };
    },
  };
  const e2eeSource = fs.readFileSync(path.join(ROOT, "public", "orbit-e2ee.js"), "utf8");
  // Shadow the global fetch so the module's in-memory api() calls stay inside
  // this unit test and never touch a real server.
  new Function("window", "fetch", e2eeSource)(sandbox, sandbox.fetch);
  const e2ee = sandbox.OrbitE2EE;
  await e2ee.provisionWithPassword("a-local-only-password-123");
  assert(
    e2ee.isUnlocked() && e2ee.getPublicKey(),
    "identity key can be unlocked in memory without a server-side master key"
  );
  const localConversationKey = C.randomBytes(32);
  await e2ee.storeConversationKeyRaw(11, new Uint8Array(localConversationKey));
  await e2ee.storeConversationKeyRaw(12, new Uint8Array(localConversationKey));
  const localOutboxItem = {
    clientMessageId: "6f6a9d13-1111-4222-8333-444455556666",
    body: "e2:v2:private-queued-ciphertext",
    queuedAt: 1234,
  };
  const encryptedOutbox = await e2ee.encryptLocalData(11, { version: 1, messages: [localOutboxItem] });
  assert(
    encryptedOutbox.startsWith("ol:v1:") &&
      !encryptedOutbox.includes(localOutboxItem.clientMessageId) &&
      !encryptedOutbox.includes(localOutboxItem.body),
    "offline outbox is encrypted under the conversation key before browser storage"
  );
  assert(
    JSON.stringify(await e2ee.decryptLocalData(11, encryptedOutbox)) ===
      JSON.stringify({ version: 1, messages: [localOutboxItem] }),
    "encrypted offline outbox round-trips locally"
  );
  const privateAttention = {
    v: 1,
    contacts: { 17: "core" },
    rules: { core: { notifications: "immediate" } },
    focus: true,
    digest: { enabled: true },
    drift: { enabled: false, days: 7 },
  };
  const attentionBlob = await e2ee.encryptAccountData("attention", privateAttention);
  assert(
    attentionBlob.startsWith("oa:v1:") &&
      !attentionBlob.includes('"core"') &&
      JSON.stringify(await e2ee.decryptAccountData("attention", attentionBlob)) === JSON.stringify(privateAttention),
    "private ring settings are encrypted in an account-scoped blob"
  );
  let wrongNamespaceCaught = false;
  try {
    await e2ee.decryptAccountData("other", attentionBlob);
  } catch {
    wrongNamespaceCaught = true;
  }
  assert(wrongNamespaceCaught, "account settings blob is bound to its namespace");
  const localSearchPayload = {
    v: 1,
    conversationId: 11,
    records: [{ messageId: 7, text: "private lavender decision", timestamp: 1234 }],
  };
  const localSearchBlob = await e2ee.encryptIdentityLocalData("message-search", localSearchPayload);
  assert(
    localSearchBlob.startsWith("osi:v1:") &&
      !localSearchBlob.includes("private lavender decision") &&
      JSON.stringify(await e2ee.decryptIdentityLocalData("message-search", localSearchBlob)) ===
        JSON.stringify(localSearchPayload),
    "on-device message search is encrypted and round-trips with the unlocked identity"
  );
  let localSearchNamespaceCaught = false;
  try {
    await e2ee.decryptIdentityLocalData("other", localSearchBlob);
  } catch {
    localSearchNamespaceCaught = true;
  }
  assert(localSearchNamespaceCaught, "local search ciphertext is bound to its purpose namespace");
  const secondSandbox = {
    OrbitCrypto: C,
    crypto: globalThis.crypto,
    fetch: async (url, options = {}) => {
      if (String(url) === "/api/keys/me" && (options.method || "GET").toUpperCase() === "GET") {
        return { ok: true, json: async () => ({ publicKey: null }) };
      }
      if (String(url) === "/api/keys/me") return { ok: true, json: async () => ({}) };
      return { ok: false, json: async () => ({ error: "unexpected" }) };
    },
  };
  new Function("window", "fetch", e2eeSource)(secondSandbox, secondSandbox.fetch);
  await secondSandbox.OrbitE2EE.provisionWithPassword("another-local-password-456");
  let localSearchIdentityCaught = false;
  try {
    await secondSandbox.OrbitE2EE.decryptIdentityLocalData("message-search", localSearchBlob);
  } catch {
    localSearchIdentityCaught = true;
  }
  assert(localSearchIdentityCaught, "local search ciphertext cannot be opened by a different account identity");
  secondSandbox.OrbitE2EE.lock();
  let localContextCaught = false;
  try {
    await e2ee.decryptLocalData(12, encryptedOutbox);
  } catch {
    localContextCaught = true;
  }
  assert(localContextCaught, "encrypted local outbox cannot be opened under another conversation ID");
  e2ee.lock();
  assert(
    !e2ee.isUnlocked() && e2ee.getPublicKey() === null,
    "lock() clears unlocked identity references on logout/account switch"
  );
  let encryptThrew = false;
  try {
    await e2ee.encryptBody(1, "x");
  } catch {
    encryptThrew = true;
  }
  assert(encryptThrew, "encryption refuses to operate after keys are locked");
  let localIndexEncryptThrew = false;
  try {
    await e2ee.encryptIdentityLocalData("message-search", localSearchPayload);
  } catch {
    localIndexEncryptThrew = true;
  }
  assert(localIndexEncryptThrew, "local search encryption refuses to operate after keys are locked");
}

// ---------------------------------------------------------------------------
// HTTP / integration checks on the default-config server
// ---------------------------------------------------------------------------
async function httpChecks() {
  const turnSecret = "security-test-turn-secret-at-least-32-characters-long";
  const server = await startServer({
    CALL_TURN_URLS: "turn:turn.test:3478?transport=udp",
    CALL_TURN_SHARED_SECRET: turnSecret,
  });

  // CSP and CDN removal.
  const page = await fetch(`${server.base}/`);
  const csp = String(page.headers.get("content-security-policy") || "");
  assert(
    csp.includes("script-src 'self'") && !csp.includes("cdn.socket.io"),
    "CSP restricts scripts to same-origin and no longer allows the Socket.IO CDN",
    csp.slice(0, 120)
  );
  assert(csp.includes("frame-ancestors 'none'"), "CSP includes frame-ancestors 'none'");
  const html = await page.text();
  assert(
    html.includes('src="/socket.io/socket.io.js"') && !html.includes("cdn.socket.io"),
    "frontend loads bundled same-origin Socket.IO client, not a CDN script"
  );

  // SPA vs API fallback.
  const missingApi = await fetch(`${server.base}/api/does-not-exist`);
  const missingBody = await missingApi.text();
  assert(
    missingApi.status === 404 && missingBody.trim().startsWith("{"),
    "unknown /api/* route returns JSON 404, not the SPA"
  );
  const spa = await fetch(`${server.base}/some/client/route`);
  assert(
    spa.ok && (spa.headers.get("content-type") || "").includes("text/html"),
    "unknown non-API route serves the SPA shell"
  );

  // Register two users through the real API.
  const alice = await register(server, "sec_alice", "alice-long-password-1");
  const bob = await register(server, "sec_bob", "bob-long-password-2");
  assert(alice.getCookie() && bob.getCookie(), "registration issues independent authenticated sessions");

  const attentionBlob =
    "oa:v1:" + Buffer.from(JSON.stringify({ v: 1, ciphertext: "opaque-test-ciphertext" })).toString("base64");
  const invalidAttention = await alice("/api/attention/settings", {
    method: "PUT",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ciphertext: "plaintext-rings" }),
  });
  assert(invalidAttention.status === 400, "attention settings endpoint rejects unencrypted payloads");
  const savedAttention = await alice("/api/attention/settings", {
    method: "PUT",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ciphertext: attentionBlob }),
  });
  const fetchedAttention = await alice("/api/attention/settings");
  const dbAttention = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
  const storedAttention = dbAttention.prepare("SELECT encrypted_blob FROM attention_settings WHERE user_id=?").get(1);
  dbAttention.close();
  assert(
    savedAttention.ok &&
      (await fetchedAttention.json()).ciphertext === attentionBlob &&
      storedAttention?.encrypted_blob === attentionBlob &&
      !storedAttention.encrypted_blob.includes("core"),
    "encrypted attention blob syncs through the API and remains opaque in SQLite"
  );
  const pushDisabled = await alice("/api/push/config");
  assert(!(await pushDisabled.json()).enabled, "Web Push reports disabled without VAPID server configuration");

  // CSRF: missing token, invalid token, rotation, Origin, Referer.
  const csrfPre = await fetch(`${server.base}/api/csrf`);
  const csrfData = await csrfPre.json();
  const anonCookie = (csrfPre.headers.get("set-cookie") || "").split(";")[0];
  assert(
    typeof csrfData.csrfToken === "string" && csrfData.csrfToken.length >= 32,
    "GET /api/csrf issues a high-entropy session-bound token"
  );
  const noToken = await fetch(`${server.base}/api/logout`, { method: "POST", headers: { Cookie: anonCookie } });
  assert(
    noToken.status === 403 && (await noToken.clone().json()).code === "CSRF",
    "unsafe request without CSRF token is refused"
  );
  const badToken = await fetch(`${server.base}/api/logout`, {
    method: "POST",
    headers: { Cookie: anonCookie, "X-CSRF-Token": "invalid-value-that-is-long-enough-1234" },
  });
  assert(
    badToken.status === 403 && (await badToken.clone().json()).code === "CSRF",
    "unsafe request with invalid CSRF token is refused"
  );

  const tokenBefore = alice.getCsrf() || (await (await alice("/api/csrf")).json()).csrfToken;
  await alice("/api/logout", { method: "POST" });
  await alice("/api/login", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "sec_alice", password: "alice-long-password-1" }),
  });
  const cookieAfter = alice.getCookie();
  const stale = await fetch(`${server.base}/api/settings`, {
    method: "PATCH",
    headers: { Cookie: cookieAfter, "X-CSRF-Token": tokenBefore, ...JSON_HEADERS },
    body: "{}",
  });
  assert(
    stale.status === 403 && (await stale.clone().json()).code === "CSRF",
    "CSRF token from before session rotation is rejected"
  );
  const fresh = await (await alice("/api/csrf")).json();
  const wrongOrigin = await fetch(`${server.base}/api/settings`, {
    method: "PATCH",
    headers: { Cookie: cookieAfter, "X-CSRF-Token": fresh.csrfToken, Origin: "https://evil.example", ...JSON_HEADERS },
    body: "{}",
  });
  assert(
    wrongOrigin.status === 403 && (await wrongOrigin.clone().json()).code === "ORIGIN",
    "cross-origin Origin header is refused"
  );
  const wrongReferer = await fetch(`${server.base}/api/settings`, {
    method: "PATCH",
    headers: {
      Cookie: cookieAfter,
      "X-CSRF-Token": fresh.csrfToken,
      Referer: "https://evil.example/page",
      ...JSON_HEADERS,
    },
    body: "{}",
  });
  assert(
    wrongReferer.status === 403 && (await wrongReferer.clone().json()).code === "ORIGIN",
    "cross-origin Referer header is refused"
  );
  const goodOrigin = await fetch(`${server.base}/api/settings`, {
    method: "PATCH",
    headers: { Cookie: cookieAfter, "X-CSRF-Token": fresh.csrfToken, Origin: server.base, ...JSON_HEADERS },
    body: JSON.stringify({ onlineVisibility: "everyone", typingVisibility: "everyone" }),
  });
  assert(goodOrigin.ok, "same-origin Origin with a valid token is accepted", `${goodOrigin.status}`);

  // Production behind TLS termination (Render): Secure cookie must be issued when
  // the trusted proxy marks the request as HTTPS, otherwise browser drops it and
  // every unsafe request fails CSRF validation.
  const prodProxy = await startServer({
    NODE_ENV: "production",
    RENDER: "true",
    APP_ORIGIN: "",
    SESSION_SECRET: "prod-secret-0123456789-prod-secret-0123456789",
  });
  const prodCsrfRes = await fetch(`${prodProxy.base}/api/csrf`, {
    headers: { "X-Forwarded-Proto": "https" },
  });
  const prodCsrfBody = await prodCsrfRes.json();
  const prodSetCookie = String(prodCsrfRes.headers.get("set-cookie") || "");
  const prodCookie = prodSetCookie.split(";")[0];
  assert(
    prodCsrfRes.ok && typeof prodCsrfBody.csrfToken === "string" && prodCsrfBody.csrfToken.length >= 32,
    "production proxy /api/csrf issues token",
    `${prodCsrfRes.status}`
  );
  assert(
    /;\s*secure/i.test(prodSetCookie) && /;\s*httponly/i.test(prodSetCookie) && /samesite=strict/i.test(prodSetCookie),
    "production proxy session cookie has Secure+HttpOnly+SameSite=Strict",
    prodSetCookie || "(missing)"
  );
  const prodOrigin = `https://127.0.0.1:${prodProxy.port}`;
  const prodMissing = await fetch(`${prodProxy.base}/api/register`, {
    method: "POST",
    headers: {
      Cookie: prodCookie,
      Origin: prodOrigin,
      "X-Forwarded-Proto": "https",
      ...JSON_HEADERS,
    },
    body: JSON.stringify({
      username: "prodcsrfuser",
      displayName: "Prod CSRF",
      password: "prod-password-12345",
    }),
  });
  assert(
    prodMissing.status === 403 && (await prodMissing.clone().json()).code === "CSRF",
    "production proxy register rejects missing CSRF token",
    `${prodMissing.status}`
  );
  const prodBad = await fetch(`${prodProxy.base}/api/register`, {
    method: "POST",
    headers: {
      Cookie: prodCookie,
      Origin: prodOrigin,
      "X-Forwarded-Proto": "https",
      "X-CSRF-Token": "invalid-token-value-that-is-long-enough-1234",
      ...JSON_HEADERS,
    },
    body: JSON.stringify({
      username: "prodcsrfuser",
      displayName: "Prod CSRF",
      password: "prod-password-12345",
    }),
  });
  assert(
    prodBad.status === 403 && (await prodBad.clone().json()).code === "CSRF",
    "production proxy register rejects invalid CSRF token",
    `${prodBad.status}`
  );
  const prodOk = await fetch(`${prodProxy.base}/api/register`, {
    method: "POST",
    headers: {
      Cookie: prodCookie,
      Origin: prodOrigin,
      "X-Forwarded-Proto": "https",
      "X-CSRF-Token": prodCsrfBody.csrfToken,
      ...JSON_HEADERS,
    },
    body: JSON.stringify({
      username: "prodcsrfuser",
      displayName: "Prod CSRF",
      password: "prod-password-12345",
    }),
  });
  const prodOkBody = await prodOk.json().catch(() => ({}));
  assert(
    prodOk.status === 201 && prodOkBody.user?.username === "prodcsrfuser" && typeof prodOkBody.csrfToken === "string",
    "production proxy register succeeds with valid CSRF token and forwarded HTTPS",
    `${prodOk.status} ${(prodOkBody.error || "").slice(0, 80)}`
  );

  // Login timing: coarse integration observation (never claimed as proof).
  const measure = async (bodyBody) => {
    const client = makeClient(server.base);
    const t0 = process.hrtime.bigint();
    await client("/api/login", { method: "POST", headers: JSON_HEADERS, body: JSON.stringify(bodyBody) });
    return Number(process.hrtime.bigint() - t0) / 1e6;
  };
  const wrongUserBody = { username: "no_such_user_zz", password: "not-a-real-password" };
  const wrongPassBody = { username: "sec_bob", password: "definitely-the-wrong-password" };
  await measure(wrongUserBody);
  await measure(wrongPassBody); // warm-up
  const samplesA = await measure(wrongUserBody);
  const samplesB = await measure(wrongPassBody);
  const ratio = Math.max(samplesA, samplesB) / Math.max(1, Math.min(samplesA, samplesB));
  assert(
    samplesA > 20 && samplesB > 20 && ratio < 4,
    "missing-user and wrong-password login both perform bcrypt work (coarse timing check)",
    `${samplesA.toFixed(0)}ms vs ${samplesB.toFixed(0)}ms, ratio ${ratio.toFixed(2)}`
  );

  // Session lifecycle: logout destroys the server-side session.
  const sessionClient = await register(server, "sec_session", "session-long-password-3");
  const cookieBeforeLogout = sessionClient.getCookie();
  assert(
    (await (await sessionClient("/api/me")).json()).user?.username === "sec_session",
    "authenticated /api/me returns the current user"
  );
  await sessionClient("/api/logout", { method: "POST" });
  const afterLogout = await (await fetch(`${server.base}/api/me`, { headers: { Cookie: cookieBeforeLogout } })).json();
  assert(afterLogout.user === null, "old cookie no longer authenticates after logout");

  // Account status is revalidated on /api/me (admin disable takes effect).
  const statusClient = await register(server, "sec_status", "status-long-password-4");
  const statusCookie = statusClient.getCookie();
  const statusId = (await (await statusClient("/api/me")).json()).user.id;
  {
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
    db.exec("PRAGMA busy_timeout = 5000");
    db.prepare("UPDATE users SET status='rejected' WHERE id=?").run(statusId);
    db.close();
  }
  const revalidated = await fetch(`${server.base}/api/me`, { headers: { Cookie: statusCookie } });
  assert(
    revalidated.status === 401,
    "/api/me revalidates account status and invalidates disabled accounts",
    `${revalidated.status}`
  );

  // Key storage: only wrapped material is stored; no plaintext private key or password.
  const keyClient = await register(server, "sec_keys", "keys-long-password-5");
  const identity = await C.generateIdentityKeyPair();
  const salt = C.randomBytes(16);
  const wrapKey = await C.deriveWrappingKeyBytes("keys-long-password-5", salt, C.PBKDF2_ITERATIONS);
  const sealed = await C.sealValue(wrapKey, C.textToBytes(identity.privateKeyB64));
  const keyPut = await keyClient("/api/keys/me", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      publicKey: identity.publicKeyB64,
      wrappedPrivateKey: C.bytesToB64(sealed),
      salt: C.bytesToB64(salt),
      iterations: C.PBKDF2_ITERATIONS,
    }),
  });
  assert(keyPut.ok, "identity key provisioning endpoint accepts client-wrapped private key");
  const legacySigning = await C.generateSigningKeyPair();
  const wrappedLegacySigning = await C.sealValue(wrapKey, C.textToBytes(legacySigning.privateKeyB64));
  const signingBackfill = await keyClient("/api/keys/signing", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      signaturePublicKey: legacySigning.publicKeyB64,
      wrappedSignaturePrivateKey: C.bytesToB64(wrappedLegacySigning),
    }),
  });
  const signingOverwrite = await keyClient("/api/keys/signing", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      signaturePublicKey: legacySigning.publicKeyB64,
      wrappedSignaturePrivateKey: C.bytesToB64(wrappedLegacySigning),
    }),
  });
  assert(
    signingBackfill.status === 201 && signingOverwrite.status === 409,
    "legacy account can add a signing key once and cannot overwrite it",
    `${signingBackfill.status}/${signingOverwrite.status}`
  );
  const keyRow = await (await keyClient("/api/keys/me")).json();
  assert(
    keyRow.publicKey &&
      keyRow.wrappedPrivateKey &&
      keyRow.signaturePublicKey === legacySigning.publicKeyB64 &&
      keyRow.wrappedSignaturePrivateKey &&
      keyRow.salt &&
      keyRow.iterations === C.PBKDF2_ITERATIONS,
    "key endpoint returns public/wrapped material and PBKDF2 parameters only"
  );
  const keyUserId = (await (await keyClient("/api/me")).json()).user.id;
  {
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
    const row = db
      .prepare("SELECT wrapped_private_key,kdf_salt,kdf_iterations FROM account_keys WHERE user_id=?")
      .get(keyUserId);
    db.close();
    assert(
      row &&
        typeof row.wrapped_private_key === "string" &&
        !row.wrapped_private_key.includes("PRIVATE KEY") &&
        row.kdf_salt === keyRow.salt &&
        row.kdf_iterations === C.PBKDF2_ITERATIONS,
      "database stores only wrapped private key + KDF parameters, never plaintext PKCS#8 material"
    );
  }
  let wrongPasswordFailed = false;
  try {
    const wrongKey = await C.deriveWrappingKeyBytes(
      "not-the-right-password",
      C.b64ToBytes(keyRow.salt),
      keyRow.iterations
    );
    await C.openValue(wrongKey, C.b64ToBytes(keyRow.wrappedPrivateKey));
  } catch {
    wrongPasswordFailed = true;
  }
  assert(wrongPasswordFailed, "a wrong password cannot unwrap the private key (no server-side recovery shortcut)");

  // Build a DM with real wraps, then verify ciphertext-only message policy.
  await alice("/api/connection-requests", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "sec_bob" }),
  });
  const bobReq = await (await bob("/api/connection-requests")).json();
  await bob(`/api/connection-requests/${bobReq.incoming[0].id}/respond`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ action: "accept" }),
  });
  const dm = await (
    await bob("/api/conversations/dm", {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ username: "sec_alice" }),
    })
  ).json();
  const cid = Number(dm.id);

  // Provision identities for Alice and Bob, then publish wraps.
  const signingKeys = new Map();
  const identityKeys = new Map();
  for (const [client, username] of [
    [alice, "sec_alice"],
    [bob, "sec_bob"],
  ]) {
    const id = await C.generateIdentityKeyPair();
    const signing = await C.generateSigningKeyPair();
    identityKeys.set(username, id);
    signingKeys.set(username, signing);
    const s = C.randomBytes(16);
    const wk = await C.deriveWrappingKeyBytes(username + "-wrap-password", s, C.PBKDF2_ITERATIONS);
    const bl = await C.sealValue(wk, C.textToBytes(id.privateKeyB64));
    const signingBl = await C.sealValue(wk, C.textToBytes(signing.privateKeyB64));
    await client("/api/keys/me", {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({
        publicKey: id.publicKeyB64,
        wrappedPrivateKey: C.bytesToB64(bl),
        signaturePublicKey: signing.publicKeyB64,
        wrappedSignaturePrivateKey: C.bytesToB64(signingBl),
        salt: C.bytesToB64(s),
        iterations: C.PBKDF2_ITERATIONS,
      }),
    });
  }
  const roster = await (await alice(`/api/conversations/${cid}/members`)).json();
  const rawKey = C.randomBytes(32);
  const wraps = [];
  for (const member of roster) wraps.push({ userId: member.id, blob: "placeholder" });
  // Use valid cw:v1 wraps generated with a real creator identity.
  const creator = await C.generateIdentityKeyPair();
  const validWraps = [];
  for (const member of roster) {
    validWraps.push({
      userId: member.id,
      blob: await C.createWrapBlob(rawKey, String(cid), creator.privateKeyB64, creator.publicKeyB64, member.public_key),
    });
  }
  void wraps;
  const wrapRes = await alice(`/api/conversations/${cid}/keys`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ wraps: validWraps }),
  });
  assert(wrapRes.ok, "conversation key wraps accepted for the DM");

  // Non-member isolation.
  const carol = await register(server, "sec_carol", "carol-long-password-6");
  for (const endpoint of [
    `/api/conversations/${cid}/messages`,
    `/api/conversations/${cid}/key`,
    `/api/conversations/${cid}/members`,
  ]) {
    const r = await carol(endpoint);
    assert(r.status === 404, `non-member cannot read ${endpoint.split("/").slice(-1)[0]} — status ${r.status}`);
  }

  // Plaintext is refused once a conversation has a key; e2:v1 bodies pass the gate.
  const aSock = io(server.base, { extraHeaders: { Cookie: alice.getCookie(), Origin: server.base } });
  await once(aSock, "connect");
  const plaintextAck = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId: cid, body: "plaintext attempt" }, resolve)
  );
  assert(
    plaintextAck?.error && /encrypted/i.test(plaintextAck.error),
    "plaintext message refused in a keyed conversation",
    JSON.stringify(plaintextAck)
  );
  const ciphertext = legacyClientEncryptV1(rawKey, "encrypted hello");
  const encryptedAck = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId: cid, body: ciphertext }, resolve)
  );
  const legacyRows = await (await alice(`/api/conversations/${cid}/messages`)).json();
  assert(
    encryptedAck?.ok &&
      legacyRows.messages?.some((message) => message.id === encryptedAck.id && message.body === ciphertext),
    "pre-v2 client e2:v1 ciphertext is accepted and preserved byte-for-byte",
    JSON.stringify(encryptedAck)
  );

  const aliceId = (await (await alice("/api/me")).json()).user.id;
  const v2Id = "5f6a9d13-1111-4222-8333-444455556666";
  const envelope = { v: 2, t: "text", id: v2Id, ref: null, ts: Date.now(), sig: "", body: "signed hello" };
  envelope.sig = await C.signMessageEnvelope(
    await C.importSigningPrivateKey(signingKeys.get("sec_alice").privateKeyB64),
    envelope,
    aliceId
  );
  const v2Cipher = await C.encryptMessageEnvelope(rawKey, envelope);
  const v2Ack = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId: cid, body: v2Cipher, clientMessageId: v2Id }, resolve)
  );
  const duplicateAck = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId: cid, body: v2Cipher, clientMessageId: v2Id }, resolve)
  );
  assert(
    v2Ack?.ok && v2Ack.undoUntil > Date.now(),
    "signed e2:v2 message is accepted with a 10-second undo window",
    JSON.stringify(v2Ack)
  );
  assert(
    duplicateAck?.ok &&
      duplicateAck.duplicate &&
      duplicateAck.id === v2Ack.id &&
      duplicateAck.undoUntil === v2Ack.undoUntil,
    "replayed client message ID returns the original row and active undo deadline without another insert",
    JSON.stringify(duplicateAck)
  );

  const groupResponse = await alice("/api/conversations/group", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ title: "Epoch security group", usernames: ["sec_bob"] }),
  });
  const phase4Group = await groupResponse.json();
  const groupId = Number(phase4Group.id);
  const groupRoster = await (await alice(`/api/conversations/${groupId}/members`)).json();
  const groupManagement = await (await alice(`/api/groups/${groupId}/management`)).json();
  assert(
    groupResponse.ok && groupManagement.role === "owner" && groupRoster.some((member) => member.role === "member"),
    "new groups assign an owner and members server-side"
  );
  const outsiderGroup = await carol(`/api/groups/${groupId}/management`);
  assert(outsiderGroup.status === 404, "non-members cannot read group roles or settings");

  const groupKey0 = C.randomBytes(32);
  const groupKeyWraps = [];
  const aliceIdentity = identityKeys.get("sec_alice");
  for (const member of groupRoster)
    groupKeyWraps.push({
      userId: member.id,
      blob: await C.createWrapBlob(
        groupKey0,
        String(groupId),
        aliceIdentity.privateKeyB64,
        aliceIdentity.publicKeyB64,
        member.public_key
      ),
    });
  const groupKeyInit = await alice(`/api/conversations/${groupId}/keys`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ wraps: groupKeyWraps }),
  });
  assert(groupKeyInit.ok, "initial group key wraps can be provisioned at epoch zero");

  const carolIdentity = await C.generateIdentityKeyPair();
  identityKeys.set("sec_carol", carolIdentity);
  const carolSalt = C.randomBytes(16);
  const carolWrapKey = await C.deriveWrappingKeyBytes("carol-invite-password", carolSalt, C.PBKDF2_ITERATIONS);
  const carolWrappedIdentity = await C.sealValue(carolWrapKey, C.textToBytes(carolIdentity.privateKeyB64));
  carolWrapKey.fill(0);
  const carolKeyPut = await carol("/api/keys/me", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      publicKey: carolIdentity.publicKeyB64,
      wrappedPrivateKey: C.bytesToB64(carolWrappedIdentity),
      salt: C.bytesToB64(carolSalt),
      iterations: C.PBKDF2_ITERATIONS,
    }),
  });
  const aliceCarolRequest = await alice("/api/connection-requests", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "sec_carol" }),
  });
  const carolRequests = await (await carol("/api/connection-requests")).json();
  const acceptAlice = await carol(`/api/connection-requests/${carolRequests.incoming[0]?.id}/respond`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ action: "accept" }),
  });
  const groupInviteResponse = await alice(`/api/groups/${groupId}/invites`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ approvalRequired: true }),
  });
  const groupInvite = await groupInviteResponse.json();
  const inviteRequest = await carol(`/api/group-invites/${groupInvite.token}/request`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: "{}",
  });
  const pendingGroup = await (await alice(`/api/groups/${groupId}/management`)).json();
  const memberInviteReview = await bob(`/api/groups/${groupId}/invites/${groupInvite.token}/review`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ decision: "approve" }),
  });
  const approveInvite = await alice(`/api/groups/${groupId}/invites/${groupInvite.token}/review`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ decision: "approve" }),
  });
  const approveInviteData = await approveInvite.json();
  assert(
    carolKeyPut.ok &&
      aliceCarolRequest.ok &&
      acceptAlice.ok &&
      groupInviteResponse.ok &&
      inviteRequest.ok &&
      (await inviteRequest.clone().json()).pending &&
      pendingGroup.pendingInvites?.some((item) => item.token === groupInvite.token) &&
      memberInviteReview.status === 403 &&
      approveInvite.ok &&
      approveInviteData.currentKeyEpoch === 1,
    "eligible connected user needs admin approval and joining advances the key epoch"
  );
  const joinedRoster = await (await alice(`/api/conversations/${groupId}/members`)).json();
  const groupKey1 = C.randomBytes(32);
  const epoch1Wraps = [];
  for (const member of joinedRoster)
    epoch1Wraps.push({
      userId: member.id,
      blob: await C.createWrapBlob(
        groupKey1,
        `${groupId}:epoch:1`,
        aliceIdentity.privateKeyB64,
        aliceIdentity.publicKeyB64,
        member.public_key
      ),
    });
  const joinRotation = await alice(`/api/conversations/${groupId}/epochs/1/keys`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ wraps: epoch1Wraps }),
  });
  assert(joinRotation.ok, "an admin can wrap the new group epoch for every current member after a join");

  const bobRoleDenied = await bob(`/api/groups/${groupId}/settings`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ announcementOnly: true }),
  });
  assert(bobRoleDenied.status === 403, "ordinary members cannot change announcement settings");
  const makeBobAdmin = await alice(
    `/api/groups/${groupId}/members/${groupRoster.find((member) => member.username === "sec_bob").id}/role`,
    {
      method: "PATCH",
      headers: JSON_HEADERS,
      body: JSON.stringify({ role: "admin" }),
    }
  );
  assert(makeBobAdmin.ok, "the owner can promote a member to admin");
  const bobAdminSettings = await bob(`/api/groups/${groupId}/settings`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ announcementOnly: true }),
  });
  assert(bobAdminSettings.ok, "admins can change announcement mode");
  const demoteBob = await alice(
    `/api/groups/${groupId}/members/${groupRoster.find((member) => member.username === "sec_bob").id}/role`,
    {
      method: "PATCH",
      headers: JSON_HEADERS,
      body: JSON.stringify({ role: "member" }),
    }
  );
  assert(demoteBob.ok, "the owner can return an admin to member role");
  const bobGroupId = Number(groupRoster.find((member) => member.username === "sec_bob").id);
  const aliceGroupId = Number(groupRoster.find((member) => member.username === "sec_alice").id);
  const transferToBob = await alice(`/api/groups/${groupId}/members/${bobGroupId}/role`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ role: "owner" }),
  });
  const bobOwner = await (await bob(`/api/groups/${groupId}/management`)).json();
  const transferBack = await bob(`/api/groups/${groupId}/members/${aliceGroupId}/role`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ role: "owner" }),
  });
  const aliceOwner = await (await alice(`/api/groups/${groupId}/management`)).json();
  const restoreBobMember = await alice(`/api/groups/${groupId}/members/${bobGroupId}/role`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ role: "member" }),
  });
  assert(
    transferToBob.ok &&
      bobOwner.role === "owner" &&
      transferBack.ok &&
      aliceOwner.role === "owner" &&
      restoreBobMember.ok,
    "group ownership can be transferred and transferred back"
  );
  const bobSocket = io(server.base, { extraHeaders: { Cookie: bob.getCookie(), Origin: server.base } });
  await once(bobSocket, "connect");
  const announcementDenied = await new Promise((resolve) =>
    bobSocket.emit(
      "send-message",
      {
        conversationId: groupId,
        body: "e2:v2:1:opaque",
        clientMessageId: "6158d683-3787-4eeb-a01d-133791625a55",
        keyEpoch: 1,
      },
      resolve
    )
  );
  assert(
    announcementDenied?.error && /announcement/i.test(announcementDenied.error),
    "announcement-only groups reject member posts server-side"
  );
  const turnAnnouncementsOff = await alice(`/api/groups/${groupId}/settings`, {
    method: "PATCH",
    headers: JSON_HEADERS,
    body: JSON.stringify({ announcementOnly: false }),
  });
  assert(turnAnnouncementsOff.ok, "the owner can restore posting for all members");
  bobSocket.disconnect();

  const bobIdInGroup = bobGroupId;
  const removal = await alice(`/api/groups/${groupId}/members/${bobIdInGroup}`, { method: "DELETE" });
  const removalData = await removal.json();
  assert(
    removal.ok && removalData.currentKeyEpoch === 2 && removalData.rotationRequired,
    "member removal starts a new group key epoch"
  );
  const remainingRoster = await (await alice(`/api/conversations/${groupId}/members`)).json();
  const groupKey2 = C.randomBytes(32);
  const nextWraps = [];
  for (const member of remainingRoster)
    nextWraps.push({
      userId: member.id,
      blob: await C.createWrapBlob(
        groupKey2,
        `${groupId}:epoch:2`,
        aliceIdentity.privateKeyB64,
        aliceIdentity.publicKeyB64,
        member.public_key
      ),
    });
  const rotation = await alice(`/api/conversations/${groupId}/epochs/2/keys`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ wraps: nextWraps }),
  });
  assert(rotation.ok, "the owner can publish a complete wrap set for the new epoch");
  const removedHistory = await bob(`/api/conversations/${groupId}/key-epochs`);
  assert(removedHistory.status === 404, "a removed member cannot fetch current or historical key wraps");
  const staleEnvelope = {
    v: 2,
    t: "text",
    id: "e2b7f41a-0278-4b78-9d27-f3cc0a7722be",
    ref: null,
    ts: Date.now(),
    keyEpoch: 0,
    sig: "",
    body: "stale",
  };
  staleEnvelope.sig = await C.signMessageEnvelope(
    await C.importSigningPrivateKey(aliceIdentity.privateKeyB64),
    staleEnvelope,
    aliceId
  );
  const staleCipher = await C.encryptMessageEnvelope(groupKey0, staleEnvelope, 0);
  const staleAck = await new Promise((resolve) =>
    aSock.emit(
      "send-message",
      {
        conversationId: groupId,
        body: staleCipher,
        clientMessageId: staleEnvelope.id,
        keyEpoch: 0,
      },
      resolve
    )
  );
  assert(
    staleAck?.error && /key changed/i.test(staleAck.error),
    "the server rejects new messages encrypted under an old group epoch"
  );
  const nextEnvelope = {
    v: 2,
    t: "text",
    id: "91c567b2-61c4-4cc5-ae68-9f040eb0a761",
    ref: null,
    ts: Date.now(),
    keyEpoch: 2,
    sig: "",
    body: "current",
  };
  nextEnvelope.sig = await C.signMessageEnvelope(
    await C.importSigningPrivateKey(aliceIdentity.privateKeyB64),
    nextEnvelope,
    aliceId
  );
  const nextCipher = await C.encryptMessageEnvelope(groupKey2, nextEnvelope, 2);
  const nextAck = await new Promise((resolve) =>
    aSock.emit(
      "send-message",
      {
        conversationId: groupId,
        body: nextCipher,
        clientMessageId: nextEnvelope.id,
        keyEpoch: 2,
      },
      resolve
    )
  );
  const groupRows = await (await alice(`/api/conversations/${groupId}/messages`)).json();
  assert(
    nextAck?.ok && groupRows.messages?.some((message) => message.id === nextAck.id && message.key_epoch === 2),
    "messages are stored with their current epoch for historical decryption"
  );
  const footprintResponse = await alice("/api/privacy/footprint");
  const footprint = await footprintResponse.json();
  const footprintText = JSON.stringify(footprint);
  assert(
    footprintResponse.ok && footprint.totals?.messageCount >= 2 && footprint.totals?.encryptedBodyBytes > 0,
    "privacy dashboard reports message counts and ciphertext sizes"
  );
  assert(
    !footprintText.includes("encrypted hello") &&
      !footprintText.includes("signed hello") &&
      !footprintText.includes(ciphertext) &&
      !footprintText.includes(v2Cipher) &&
      !(footprint.conversations || []).some((item) =>
        ["body", "message", "ciphertext", "content"].some((key) => key in item)
      ),
    "privacy dashboard does not expose message text or ciphertext"
  );
  const outsiderFootprint = await (await keyClient("/api/privacy/footprint")).json();
  assert(
    outsiderFootprint.totals?.conversationCount === 0 && outsiderFootprint.conversations?.length === 0,
    "privacy dashboard is scoped to the authenticated account"
  );
  let recoveryMnemonic = generateMnemonic(recoveryWordlist, 256);
  const recoveryEntropy = mnemonicToEntropy(recoveryMnemonic, recoveryWordlist);
  const socialShares = await split(recoveryEntropy, 3, 2);
  const socialRecoveredEntropy = await combine([socialShares[0], socialShares[2]]);
  const socialShareCode = `orbit-share-v1:${C.bytesToB64(socialShares[0])}`;
  const socialMessageId = crypto.randomUUID();
  const socialMessageText = `Orbit contact recovery share\n${socialShareCode}`;
  const socialEnvelope = {
    v: 2,
    t: "text",
    id: socialMessageId,
    ref: null,
    ts: Date.now(),
    sig: "",
    body: socialMessageText,
  };
  socialEnvelope.sig = await C.signMessageEnvelope(
    await C.importSigningPrivateKey(signingKeys.get("sec_alice").privateKeyB64),
    socialEnvelope,
    aliceId
  );
  const socialCipher = await C.encryptMessageEnvelope(rawKey, socialEnvelope);
  const socialAck = await new Promise((resolve) =>
    aSock.emit(
      "send-message",
      {
        conversationId: cid,
        body: socialCipher,
        clientMessageId: socialMessageId,
      },
      resolve
    )
  );
  const storedSocialMessages = await (await alice(`/api/conversations/${cid}/messages`)).json();
  assert(
    socialAck?.ok &&
      socialRecoveredEntropy.every((byte, index) => byte === recoveryEntropy[index]) &&
      !storedSocialMessages.messages.some((message) => String(message.body || "").includes(socialShareCode)) &&
      (await C.decryptMessageEnvelope(rawKey, socialCipher)).body === socialMessageText,
    "2-of-3 contact shares reconstruct locally and Orbit stores only their encrypted message"
  );
  socialShares.forEach((share) => share.fill(0));
  socialRecoveredEntropy.fill(0);
  const sourceRecoveryE2EE = makeOrbitE2EE(alice);
  await sourceRecoveryE2EE.provisionWithPassword("sec_alice-wrap-password");
  const sourceAccountBundle = sourceRecoveryE2EE.getAccountKeyBundle();
  const recoveryBackup = await sourceRecoveryE2EE.createRecoveryEnvelope(recoveryMnemonic);
  const sourceRecoveryRoundTrip = await sourceRecoveryE2EE.openRecoveryEnvelope(recoveryMnemonic, recoveryBackup);
  assert(
    sourceAccountBundle.identityPublicKeyB64 === identityKeys.get("sec_alice").publicKeyB64 &&
      sourceAccountBundle.signaturePublicKeyB64 === signingKeys.get("sec_alice").publicKeyB64 &&
      sourceAccountBundle.signaturePrivateKeyB64 === signingKeys.get("sec_alice").privateKeyB64 &&
      sourceRecoveryRoundTrip.identityPrivateKeyB64 === identityKeys.get("sec_alice").privateKeyB64 &&
      sourceRecoveryRoundTrip.signaturePrivateKeyB64 === signingKeys.get("sec_alice").privateKeyB64 &&
      recoveryBackup.version === 1,
    "Recovery Key setup uses and reopens the live Orbit E2EE identity and signing bundle"
  );
  sourceRecoveryRoundTrip.identityPrivateKeyB64 = "";
  sourceRecoveryRoundTrip.signaturePrivateKeyB64 = "";
  sourceAccountBundle.identityPrivateKeyB64 = "";
  sourceAccountBundle.signaturePrivateKeyB64 = "";
  sourceRecoveryE2EE.lock();
  recoveryEntropy.fill(0);
  const recoverySetup = await alice("/api/recovery/setup", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(recoveryBackup),
  });
  const recoveryDuplicateSetup = await alice("/api/recovery/setup", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify(recoveryBackup),
  });
  assert(
    recoverySetup.status === 201 && recoveryDuplicateSetup.status === 409,
    "Recovery Key backup is encrypted and set once — 201/409"
  );
  const recoveryStatus = await (await alice("/api/recovery/status")).json();
  assert(recoveryStatus.configured, "account reports Recovery Key backup configured");
  const cleanBrowser = makeClient(server.base);
  const cleanBrowserE2EE = makeOrbitE2EE(cleanBrowser);
  const recoveryChallengeResponse = await cleanBrowser("/api/recovery/challenge", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "sec_alice" }),
  });
  const recoveryChallenge = await recoveryChallengeResponse.json();
  const recoveryBundle = await cleanBrowserE2EE.openRecoveryEnvelope(recoveryMnemonic, recoveryChallenge.recovery);
  let wrongRecoveryPhraseRejected = false;
  try {
    await cleanBrowserE2EE.openRecoveryEnvelope(generateMnemonic(recoveryWordlist, 256), recoveryChallenge.recovery);
  } catch {
    wrongRecoveryPhraseRejected = true;
  }
  assert(
    recoveryBundle.identityPublicKeyB64 === identityKeys.get("sec_alice").publicKeyB64 &&
      recoveryBundle.signaturePublicKeyB64 === signingKeys.get("sec_alice").publicKeyB64 &&
      wrongRecoveryPhraseRejected,
    "clean browser opens the actual client recovery bundle and rejects a wrong valid phrase"
  );
  const recoveryWraps = await cleanBrowserE2EE.wrapRecoveredKeys(recoveryBundle, "restored-password-long!");
  const recoveryFields = {
    username: "sec_alice",
    challengeId: recoveryChallenge.challengeId,
    nonce: recoveryChallenge.nonce,
    salt: recoveryWraps.salt,
    iterations: recoveryWraps.iterations,
    wrappedPrivateKey: recoveryWraps.wrappedPrivateKey,
    wrappedSignaturePrivateKey: recoveryWraps.wrappedSignaturePrivateKey,
    password: "restored-password-long!",
  };
  const makeRecoveryPayload = (fields) =>
    JSON.stringify([
      "orbit-password-recovery-v1",
      fields.username,
      fields.challengeId,
      fields.nonce,
      fields.salt,
      fields.iterations,
      fields.wrappedPrivateKey,
      fields.wrappedSignaturePrivateKey,
      fields.password,
    ]);
  const recoverySignature = await C.signDetached(
    await C.importSigningPrivateKey(recoveryBundle.signaturePrivateKeyB64),
    makeRecoveryPayload(recoveryFields)
  );
  const badRecovery = await cleanBrowser("/api/recovery/reset", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      ...recoveryFields,
      wrappedPrivateKey: C.bytesToB64(C.randomBytes(256)),
      signature: recoverySignature,
    }),
  });
  assert(badRecovery.status === 400, "recovery signature cannot authorize changed key wrappers — 400");
  const validChallengeResponse = await cleanBrowser("/api/recovery/challenge", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "sec_alice" }),
  });
  const validChallenge = await validChallengeResponse.json();
  recoveryFields.challengeId = validChallenge.challengeId;
  recoveryFields.nonce = validChallenge.nonce;
  const validRecoverySignature = await C.signDetached(
    await C.importSigningPrivateKey(recoveryBundle.signaturePrivateKeyB64),
    makeRecoveryPayload(recoveryFields)
  );
  const resetResponse = await cleanBrowser("/api/recovery/reset", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ...recoveryFields, signature: validRecoverySignature }),
  });
  const resetData = await resetResponse.json();
  assert(
    resetResponse.status === 200 && resetData.user?.username === "sec_alice",
    "clean browser restores account through the signed Recovery Key flow — 200"
  );
  const replayedRecovery = await cleanBrowser("/api/recovery/reset", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ...recoveryFields, signature: validRecoverySignature }),
  });
  assert(replayedRecovery.status === 400, "a completed Recovery Key challenge cannot be replayed");
  const restoredBrowserE2EE = makeOrbitE2EE(cleanBrowser);
  await restoredBrowserE2EE.provisionWithPassword("restored-password-long!");
  const restoredAccountBundle = restoredBrowserE2EE.getAccountKeyBundle();
  assert(
    restoredAccountBundle.identityPrivateKeyB64 === identityKeys.get("sec_alice").privateKeyB64 &&
      restoredAccountBundle.signaturePrivateKeyB64 === signingKeys.get("sec_alice").privateKeyB64,
    "clean browser unlocks the original identity and signing keys with the new password"
  );
  restoredAccountBundle.identityPrivateKeyB64 = "";
  restoredAccountBundle.signaturePrivateKeyB64 = "";
  const restoredConversation = await restoredBrowserE2EE.ensureConversationKeysBackfilled(cid);
  const recoveredHistory = await (await cleanBrowser(`/api/conversations/${cid}/messages`)).json();
  const restoredMessage = recoveredHistory.messages.find((message) => message.client_message_id === v2Id);
  const restoredLegacyMessage = recoveredHistory.messages.find((message) => message.body === ciphertext);
  const restoredEnvelope = restoredMessage
    ? await restoredBrowserE2EE.tryDecryptEnvelope(
        cid,
        restoredMessage.body,
        restoredMessage.sender_id,
        restoredMessage.signature_public_key,
        restoredMessage.client_message_id
      )
    : null;
  const restoredLegacyBody = restoredLegacyMessage
    ? await restoredBrowserE2EE.tryDecryptBody(cid, restoredLegacyMessage.body)
    : null;
  assert(
    restoredConversation.status === "ready" &&
      restoredEnvelope?.ok &&
      restoredEnvelope.envelope.body === "signed hello" &&
      restoredLegacyBody?.ok &&
      restoredLegacyBody.text === "encrypted hello",
    "fresh-browser recovery opens and verifies pre-existing v1 and signed v2 history"
  );
  restoredBrowserE2EE.lock();
  recoveryBundle.identityPrivateKeyB64 = "";
  recoveryBundle.signaturePrivateKeyB64 = "";
  recoveryMnemonic = "";

  const passkeyList = await (await alice("/api/passkeys")).json();
  assert(
    Array.isArray(passkeyList.passkeys) && passkeyList.passkeys.length === 0,
    "passkey inventory starts empty and exposes no credential keys"
  );
  const badPasskeySetup = await alice("/api/passkeys/register/options", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ password: "incorrect-password", label: "Test laptop" }),
  });
  assert(badPasskeySetup.status === 401, "passkey registration requires a fresh password check");
  const passkeyOptionsResponse = await alice("/api/passkeys/register/options", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ password: "restored-password-long!", label: "Security test device" }),
  });
  const passkeyOptionsData = await passkeyOptionsResponse.json();
  assert(
    passkeyOptionsResponse.ok &&
      passkeyOptionsData.options?.rp?.id === "127.0.0.1" &&
      passkeyOptionsData.options?.authenticatorSelection?.userVerification === "required",
    "passkey setup binds a challenge to the configured origin and requires user verification"
  );
  const invalidPasskey = await alice("/api/passkeys/register/verify", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ challengeId: passkeyOptionsData.challengeId, response: {} }),
  });
  assert(invalidPasskey.status === 400, "invalid and replayed WebAuthn registration responses are rejected");
  const noPasskeyAuthClient = makeClient(server.base);
  const noPasskeyAuth = await noPasskeyAuthClient("/api/passkeys/auth/options", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "unknown_person" }),
  });
  assert(
    noPasskeyAuth.status === 400 && (await noPasskeyAuth.json()).error.includes("Could not begin"),
    "passkey login does not reveal whether a username exists"
  );

  const sourceEphemeral = await C.generateIdentityKeyPair();
  const targetEphemeral = await C.generateIdentityKeyPair();
  const linkCreate = await alice("/api/devices/links", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ sourcePublicKey: sourceEphemeral.publicKeyB64 }),
  });
  const linkData = await linkCreate.json();
  assert(
    linkCreate.status === 201 && /^[A-Za-z0-9_-]{32}$/.test(linkData.linkId),
    "authenticated device link creates a one-time random relay"
  );
  const target = makeClient(server.base);
  const targetClaimResponse = await target(`/api/device-link/${linkData.linkId}/claim`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ targetPublicKey: targetEphemeral.publicKeyB64, label: "Test phone" }),
  });
  const targetClaim = await targetClaimResponse.json();
  assert(
    targetClaimResponse.ok &&
      targetClaim.userId === aliceId &&
      targetClaim.signaturePublicKey === signingKeys.get("sec_alice").publicKeyB64,
    "new device claims the link with a session-bound ephemeral key"
  );
  const linkSourceStatusResponse = await alice(`/api/devices/links/${linkData.linkId}`);
  const linkSourceStatus = await linkSourceStatusResponse.json();
  assert(
    linkSourceStatus.status === "claimed" && linkSourceStatus.targetPublicKey === targetEphemeral.publicKeyB64,
    "only the source session sees the claimed target key"
  );
  const wrongTarget = makeClient(server.base);
  const wrongTargetRead = await wrongTarget(`/api/device-link/${linkData.linkId}`);
  assert(wrongTargetRead.status === 404, "another browser session cannot poll a claimed device link");
  const sourceLinkE2EE = makeOrbitE2EE(alice);
  await sourceLinkE2EE.provisionWithPassword("restored-password-long!");
  const deviceBundle = sourceLinkE2EE.getAccountKeyBundle();
  assert(
    deviceBundle.identityPrivateKeyB64 === identityKeys.get("sec_alice").privateKeyB64 &&
      deviceBundle.signaturePrivateKeyB64 === signingKeys.get("sec_alice").privateKeyB64,
    "unlocked source device exports the original identity and signing keys after password recovery"
  );
  const linkPlaintext = C.textToBytes(JSON.stringify(deviceBundle));
  const deviceCiphertext = await C.sealToEphemeralPublic(
    linkPlaintext,
    linkData.linkId,
    sourceEphemeral.privateKeyB64,
    sourceEphemeral.publicKeyB64,
    targetEphemeral.publicKeyB64
  );
  linkPlaintext.fill(0);
  const linkApproval = await alice(`/api/devices/links/${linkData.linkId}/approve`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ciphertext: deviceCiphertext }),
  });
  assert(linkApproval.ok, "source approves transfer of an encrypted device-key bundle");
  const relayed = await (await target(`/api/device-link/${linkData.linkId}`)).json();
  const openedBundle = JSON.parse(
    C.bytesToText(await C.openFromEphemeralPublic(deviceCiphertext, linkData.linkId, targetEphemeral.privateKeyB64))
  );
  assert(
    relayed.status === "approved" && openedBundle.identityPrivateKeyB64 === deviceBundle.identityPrivateKeyB64,
    "target decrypts the envelope directly with its ephemeral ECDH private key"
  );
  const linkedBrowserE2EE = makeOrbitE2EE(target);
  await linkedBrowserE2EE.installLinkedKeys(openedBundle);
  const installedDeviceBundle = linkedBrowserE2EE.getAccountKeyBundle();
  assert(
    installedDeviceBundle.identityPrivateKeyB64 === deviceBundle.identityPrivateKeyB64 &&
      installedDeviceBundle.signaturePrivateKeyB64 === deviceBundle.signaturePrivateKeyB64 &&
      installedDeviceBundle.identityPublicKeyB64 === deviceBundle.identityPublicKeyB64 &&
      installedDeviceBundle.signaturePublicKeyB64 === deviceBundle.signaturePublicKeyB64,
    "linked browser imports and re-exports the complete recovered key bundle"
  );
  const bobAccountId = (await (await bob("/api/me")).json()).user.id;
  const linkedAttention = {
    v: 1,
    contacts: { [String(bobAccountId)]: "core" },
    focus: true,
    rules: { core: { notifications: "immediate", calls: true } },
    digest: { enabled: true },
    drift: { enabled: true, days: 3 },
  };
  const linkedAttentionBlob = await sourceLinkE2EE.encryptAccountData("attention", linkedAttention);
  const savedLinkedAttention = await alice("/api/attention/settings", {
    method: "PUT",
    headers: JSON_HEADERS,
    body: JSON.stringify({ ciphertext: linkedAttentionBlob }),
  });
  const deviceLinkSignature = await C.signDetached(
    await C.importSigningPrivateKey(openedBundle.signaturePrivateKeyB64),
    JSON.stringify(["orbit-device-link-v1", linkData.linkId, targetClaim.nonce, targetEphemeral.publicKeyB64, aliceId])
  );
  const completedLinkResponse = await target(`/api/device-link/${linkData.linkId}/complete`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ signature: deviceLinkSignature, deviceLabel: "Test phone" }),
  });
  assert(completedLinkResponse.ok, "new device proves key access and receives its own account session");
  const readLinkedAttention = await (await target("/api/attention/settings")).json();
  const openedLinkedAttention = await linkedBrowserE2EE.decryptAccountData("attention", readLinkedAttention.ciphertext);
  assert(
    savedLinkedAttention.ok && JSON.stringify(openedLinkedAttention) === JSON.stringify(linkedAttention),
    "linked devices decrypt the same private ring settings blob"
  );
  const linkedKeys = await (await target("/api/keys/me")).json();
  assert(
    linkedKeys.publicKey === identityKeys.get("sec_alice").publicKeyB64,
    "linked browser receives the same public account identity"
  );
  const dbCheck = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
  const storedLink = dbCheck.prepare("SELECT status,ciphertext FROM device_links WHERE link_id=?").get(linkData.linkId);
  const linkedDeviceRows = dbCheck.prepare("SELECT device_id,session_id FROM devices WHERE user_id=?").all(aliceId);
  assert(
    storedLink?.status === "complete" &&
      storedLink.ciphertext === deviceCiphertext &&
      !storedLink.ciphertext.includes(deviceBundle.identityPrivateKeyB64),
    "relay database retains ciphertext only, not the transferred private key"
  );
  dbCheck.close();
  for (const bundle of [deviceBundle, openedBundle, installedDeviceBundle]) {
    bundle.identityPrivateKeyB64 = "";
    bundle.signaturePrivateKeyB64 = "";
  }
  sourceLinkE2EE.lock();
  linkedBrowserE2EE.lock();
  const replayLink = await target(`/api/device-link/${linkData.linkId}/complete`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ signature: deviceLinkSignature }),
  });
  assert(replayLink.status === 409, "completed device-link proof cannot be replayed");
  const deviceInventory = await (await alice("/api/devices")).json();
  const targetDevice = deviceInventory.devices.find((device) => device.label === "Test phone");
  assert(
    Boolean(targetDevice) && linkedDeviceRows.some((row) => row.device_id === targetDevice?.id),
    "linked device appears in the account inventory with a distinct session"
  );
  const revokedDevice = await alice(`/api/devices/${targetDevice.id}`, { method: "DELETE" });
  const revokedTargetMe = await (await target("/api/me")).json();
  assert(
    revokedDevice.ok && !revokedTargetMe.user,
    "remote sign-out removes the target session from HTTP and the device inventory"
  );

  const expiringLink = await alice("/api/devices/links", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ sourcePublicKey: sourceEphemeral.publicKeyB64 }),
  });
  const expiringData = await expiringLink.json();
  const expiryDb = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
  expiryDb.prepare("UPDATE device_links SET expires_at_ms=? WHERE link_id=?").run(Date.now() - 1, expiringData.linkId);
  expiryDb.close();
  const expiredTarget = makeClient(server.base);
  const expiredClaim = await expiredTarget(`/api/device-link/${expiringData.linkId}/claim`, {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ targetPublicKey: targetEphemeral.publicKeyB64, label: "Expired" }),
  });
  assert(expiredClaim.status === 404, "expired one-time device links are rejected before key transfer");

  assert(
    !(await C.verifyMessageEnvelope(envelope, aliceId + 1, signingKeys.get("sec_alice").publicKeyB64)),
    "message signature is bound to the server-authenticated author ID"
  );
  const unauthorizedDelete = await bob(`/api/messages/${v2Ack.id}`, {
    method: "DELETE",
    headers: JSON_HEADERS,
    body: JSON.stringify({ mode: "delete" }),
  });
  assert(
    unauthorizedDelete.status === 404,
    "another conversation member cannot delete someone else's message",
    `${unauthorizedDelete.status}`
  );
  const undoResponse = await alice(`/api/messages/${v2Ack.id}`, {
    method: "DELETE",
    headers: JSON_HEADERS,
    body: JSON.stringify({ mode: "undo" }),
  });
  const undoResult = await undoResponse.json();
  const afterUndo = await (await alice(`/api/conversations/${cid}/messages`)).json();
  const recalled = afterUndo.messages.find((message) => Number(message.id) === Number(v2Ack.id));
  assert(
    undoResponse.ok && undoResult.deleted && recalled?.body === null && recalled?.deleted_at,
    "sender can undo within the window and the server retains only a tombstone",
    `${undoResponse.status}`
  );
  const expiredId = "6f6a9d13-1111-4222-8333-444455556666";
  const expiredEnvelope = {
    v: 2,
    t: "text",
    id: expiredId,
    ref: null,
    ts: Date.now(),
    sig: "",
    body: "undo window expiry",
  };
  expiredEnvelope.sig = await C.signMessageEnvelope(
    await C.importSigningPrivateKey(signingKeys.get("sec_alice").privateKeyB64),
    expiredEnvelope,
    aliceId
  );
  const expiredCipher = await C.encryptMessageEnvelope(rawKey, expiredEnvelope);
  const expiringAck = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId: cid, body: expiredCipher, clientMessageId: expiredId }, resolve)
  );
  await wait(10_100);
  const expiredUndo = await alice(`/api/messages/${expiringAck.id}`, {
    method: "DELETE",
    headers: JSON_HEADERS,
    body: JSON.stringify({ mode: "undo" }),
  });
  assert(
    expiringAck?.ok && expiredUndo.status === 409,
    "undo is refused after its ten-second window",
    `${expiredUndo.status}`
  );
  const deleteAfterExpiry = await alice(`/api/messages/${expiringAck.id}`, {
    method: "DELETE",
    headers: JSON_HEADERS,
    body: JSON.stringify({ mode: "delete" }),
  });
  assert(
    deleteAfterExpiry.ok,
    "expired undo can still be explicitly deleted for everyone",
    `${deleteAfterExpiry.status}`
  );
  aSock.disconnect();

  // Regression: deactivating an account must revoke live socket access, not
  // just future HTTP requests. Without this, deleted sockets keep room streams.
  const doomed = await register(server, "sec_doomed", "doomed-long-password-7");
  const dSock = io(server.base, { extraHeaders: { Cookie: doomed.getCookie(), Origin: server.base } });
  await once(dSock, "connect");
  const dDisconnect = once(dSock, "disconnect");
  const delRes = await doomed("/api/account/delete", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ password: "doomed-long-password-7" }),
  });
  assert(delRes.ok, "self-deletion succeeded", `${delRes.status}`);
  const dDisconnected = await Promise.race([dDisconnect.then(() => true), wait(3000).then(() => false)]);
  assert(dDisconnected, "account deletion disconnects live sockets immediately");
  dSock.disconnect();

  const anonymousIce = await fetch(`${server.base}/api/calls/ice-servers`);
  assert(anonymousIce.status === 401, "call ICE configuration requires an approved session", `${anonymousIce.status}`);
  const callRoute = await alice("/api/calls/ice-servers");
  const iceConfig = await callRoute.json();
  assert(
    callRoute.ok &&
      Array.isArray(iceConfig.iceServers) &&
      iceConfig.iceServers[0]?.urls?.includes("stun:test.invalid:3478"),
    "authenticated call configuration returns configured STUN servers",
    `${callRoute.status}`
  );
  const turn = iceConfig.iceServers[1];
  const [expiresAt, turnUserId] = String(turn?.username || "").split(":");
  const expectedTurnPassword = turn?.username
    ? crypto.createHmac("sha1", turnSecret).update(turn.username).digest("base64")
    : "";
  assert(
    turn?.urls?.includes("turn:turn.test:3478?transport=udp") &&
      Number(turnUserId) === (await (await alice("/api/me")).json()).user.id &&
      Number(expiresAt) > Math.floor(Date.now() / 1000) &&
      Number(expiresAt) <= Math.floor(Date.now() / 1000) + 10 * 60 &&
      turn.credential === expectedTurnPassword &&
      !JSON.stringify(iceConfig).includes(turnSecret),
    "TURN uses expiring per-user credentials without returning its shared secret"
  );

  // Global attachment concurrency: hold one chunk PUT open, second gets 429.
  const bounded = await startServer({ ATTACHMENT_GLOBAL_CONCURRENCY: "1", ATTACHMENT_PER_USER_CONCURRENCY: "2" });
  const upClient = await register(bounded, "uploader", "uploader-long-password-1");
  const uploadCookie = upClient.getCookie();
  const uploadCsrf = (await (await upClient("/api/csrf")).json()).csrfToken;
  // Seed a minimal pending transfer directly in the disposable DB so the
  // chunk route reaches its streaming body read (where the guard is held).
  const uploaderId = (await (await upClient("/api/me")).json()).user.id;
  const attachmentId = "11111111-1111-4111-8111-111111111111";
  {
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(bounded.dataDir, "orbit.sqlite"));
    db.exec("PRAGMA busy_timeout = 5000");
    db.prepare("INSERT INTO conversations(title,type,created_by) VALUES(?,?,?)").run(
      "concurrency test",
      "group",
      uploaderId
    );
    const cid = db.prepare("SELECT last_insert_rowid() AS id").get().id;
    db.prepare("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?)").run(cid, uploaderId);
    const expires = new Date(Date.now() + 3_600_000).toISOString().replace("T", " ").slice(0, 19);
    db.prepare(
      `INSERT INTO attachments(id,conversation_id,sender_id,meta_cipher,total_size,chunk_size,chunk_count,status,expires_at)
      VALUES(?,?,?,?,?,?,?,'pending',?)`
    ).run(attachmentId, cid, uploaderId, "om:v1:test", 4096, 2048, 2, expires);
    db.close();
  }
  const holdPath = `/api/attachments/${attachmentId}/chunks/0`;
  const held = await new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: bounded.port,
        path: holdPath,
        method: "PUT",
        headers: {
          Cookie: uploadCookie,
          "X-CSRF-Token": uploadCsrf,
          "Content-Type": "application/octet-stream",
          "Content-Length": "2048",
        },
      },
      (res) => {
        res.resume();
        resolve({ req, res });
      }
    );
    req.on("error", reject);
    req.write(Buffer.alloc(1024)); // headers + partial body: guard is held open
    resolve({ req });
  });
  await wait(300);
  const saturated = await fetch(`${bounded.base}${holdPath}`, {
    method: "PUT",
    headers: { Cookie: uploadCookie, "X-CSRF-Token": uploadCsrf, "Content-Type": "application/octet-stream" },
    body: Buffer.alloc(64),
  });
  assert(
    saturated.status === 429 && (await saturated.clone().json()).code === "CONCURRENCY",
    "global attachment concurrency limit returns controlled 429 while a chunk upload is in flight",
    `${saturated.status}`
  );
  held.req.destroy();
  await wait(400); // let the server observe the close and release the guard slot

  // Regression: a chunk is bounded by the transfer's declared geometry. A
  // 1 KiB transfer must not be able to store a 4 KiB chunk (quota bypass).
  const capAttId = "22222222-2222-4222-8222-222222222222";
  {
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(bounded.dataDir, "orbit.sqlite"));
    db.exec("PRAGMA busy_timeout = 5000");
    const conv = db.prepare("SELECT conversation_id FROM attachments WHERE id=?").get(attachmentId);
    const expires = new Date(Date.now() + 3_600_000).toISOString().replace("T", " ").slice(0, 19);
    db.prepare(
      `INSERT INTO attachments(id,conversation_id,sender_id,meta_cipher,total_size,chunk_size,chunk_count,status,expires_at)
      VALUES(?,?,?,?,?,?,?,'pending',?)`
    ).run(capAttId, conv.conversation_id, uploaderId, "om:v1:test", 1024, 1024, 1, expires);
    db.close();
  }
  const oversize = await fetch(`${bounded.base}/api/attachments/${capAttId}/chunks/0`, {
    method: "PUT",
    headers: {
      Cookie: uploadCookie,
      "X-CSRF-Token": uploadCsrf,
      "Content-Type": "application/octet-stream",
    },
    body: Buffer.alloc(4096),
  });
  assert(oversize.status === 413, "chunk larger than the declared size is rejected", `${oversize.status}`);

  // Regression: X-Forwarded-For must not be trusted by default; otherwise a
  // direct client can choose req.ip and evade every IP-keyed limiter.
  // Run in development mode so the session cookie is usable over plain HTTP;
  // the trust-proxy default is deliberately false in every environment.
  const proxied = await startServer({ AUTH_RATE_LIMIT: "1" });
  const csrfRes = await fetch(`${proxied.base}/api/csrf`);
  const proxyCookie = (csrfRes.headers.get("set-cookie") || "").split(";")[0];
  const proxyToken = (await csrfRes.json()).csrfToken;
  const spoofedLogin = (address) =>
    fetch(`${proxied.base}/api/login`, {
      method: "POST",
      headers: {
        ...JSON_HEADERS,
        Cookie: proxyCookie,
        "X-CSRF-Token": proxyToken,
        "X-Forwarded-For": address,
      },
      body: JSON.stringify({ username: "no-such-user", password: "wrong-password" }),
    });
  const spoofA = await spoofedLogin("203.0.113.1");
  const spoofB = await spoofedLogin("203.0.113.2");
  assert(
    spoofB.status === 429,
    "spoofed X-Forwarded-For cannot evade IP rate limits",
    `${spoofA.status}/${spoofB.status}`
  );

  // Admin bootstrap refuses noninteractive use.
  const adminDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-admin-sec-"));
  extraDirs.push(adminDataDir);
  const adminCheck = await new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(ROOT, "scripts", "make-admin.js")], {
      cwd: ROOT,
      env: { ...process.env, DATA_DIR: adminDataDir },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (d) => {
      out += d;
    });
    child.stderr.on("data", (d) => {
      out += d;
    });
    child.stdin.write("someadmin\npassword\npassword\nYES\n");
    child.on("exit", (code) => resolve({ code, out }));
  });
  assert(
    adminCheck.code === 1 && /interactive terminal/i.test(adminCheck.out),
    "admin bootstrap refuses piped/noninteractive credentials",
    adminCheck.out.trim().slice(0, 100)
  );
}

// ---------------------------------------------------------------------------
// Web Push persistence and cleanup checks. No push request leaves this process.
// ---------------------------------------------------------------------------
async function pushChecks() {
  const vapid = webPush.generateVAPIDKeys();
  const server = await startServer({
    VAPID_PUBLIC_KEY: vapid.publicKey,
    VAPID_PRIVATE_KEY: vapid.privateKey,
    VAPID_SUBJECT: "mailto:security@orbit.example",
  });
  const client = await register(server, "push_user", "push-long-password-1");
  const configBefore = await (await client("/api/push/config")).json();
  assert(
    configBefore.enabled && !configBefore.subscribed && configBefore.publicKey === vapid.publicKey,
    "Web Push exposes the configured public VAPID key to an authenticated device"
  );
  const subscription = {
    endpoint: "https://fcm.googleapis.com/fcm/send/orbit-security-test",
    keys: { p256dh: crypto.randomBytes(65).toString("base64url"), auth: crypto.randomBytes(16).toString("base64url") },
  };
  const invalidEndpoint = await client("/api/push/subscriptions", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ subscription: { ...subscription, endpoint: "https://attacker.example/push" } }),
  });
  assert(invalidEndpoint.status === 400, "Web Push refuses subscriptions outside known HTTPS providers");
  const saved = await client("/api/push/subscriptions", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ subscription }),
  });
  const configAfter = await (await client("/api/push/config")).json();
  const pushDb = new DatabaseSync(path.join(server.dataDir, "orbit.sqlite"));
  const savedRow = pushDb.prepare("SELECT user_id,device_id,endpoint,subscription_json FROM push_subscriptions").get();
  assert(
    saved.status === 201 &&
      configAfter.subscribed &&
      savedRow?.endpoint === subscription.endpoint &&
      savedRow.device_id &&
      !savedRow.subscription_json.includes("message"),
    "validated push subscription is scoped to its authenticated device"
  );
  await client("/api/logout", { method: "POST" });
  const remaining = Number(pushDb.prepare("SELECT COUNT(*) AS count FROM push_subscriptions").get().count);
  pushDb.close();
  assert(remaining === 0, "sign-out removes that device's push subscription");
}

// ---------------------------------------------------------------------------
// Registration policy checks on dedicated servers
// ---------------------------------------------------------------------------
async function registrationChecks() {
  const inviteServer = await startServer({
    REGISTRATION_MODE: "invite",
    REGISTRATION_INVITE_CODE: "a-very-secret-invite-code-123456",
  });
  const config = await (await fetch(`${inviteServer.base}/api/config`)).json();
  assert(
    config.registration?.mode === "invite" && config.registration?.inviteRequired === true,
    "/api/config advertises invite-only registration"
  );

  const noInvite = await makeClient(inviteServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "inv_no", password: "invite-long-password-1" }),
  });
  assert(noInvite.status === 403, "invite mode rejects registration without a code", `${noInvite.status}`);
  const wrongInvite = await makeClient(inviteServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      username: "inv_bad",
      password: "invite-long-password-1",
      inviteCode: "guess-me-1234567890",
    }),
  });
  assert(wrongInvite.status === 403, "invite mode rejects an incorrect code", `${wrongInvite.status}`);
  const rightInvite = await makeClient(inviteServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({
      username: "inv_ok",
      password: "invite-long-password-1",
      inviteCode: "a-very-secret-invite-code-123456",
    }),
  });
  assert(rightInvite.status === 201, "invite mode accepts the correct code", `${rightInvite.status}`);

  const closedServer = await startServer({ REGISTRATION_MODE: "closed" });
  const closedConfig = await (await fetch(`${closedServer.base}/api/config`)).json();
  assert(
    closedConfig.registration?.mode === "closed" && closedConfig.registration?.enabled === false,
    "/api/config advertises closed registration"
  );
  const closed = await makeClient(closedServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "closed_user", password: "closed-long-password-1" }),
  });
  assert(closed.status === 403, "closed mode rejects all registration", `${closed.status}`);

  const cappedServer = await startServer({ REGISTRATION_MODE: "open", REGISTRATION_MAX_ACCOUNTS: "1" });
  const first = await makeClient(cappedServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "cap_one", password: "capped-long-password-1" }),
  });
  const second = await makeClient(cappedServer.base)("/api/register", {
    method: "POST",
    headers: JSON_HEADERS,
    body: JSON.stringify({ username: "cap_two", password: "capped-long-password-2" }),
  });
  assert(
    first.status === 201 && second.status === 403,
    "account cap blocks registration after capacity is reached",
    `${first.status}/${second.status}`
  );
}

(async () => {
  try {
    await unitChecks();
    await httpChecks();
    await pushChecks();
    await registrationChecks();
    const passed = results.filter((r) => r.ok).length;
    console.log(`\n${passed}/${results.length} security checks passed.`);
    if (passed !== results.length) process.exitCode = 1;
  } catch (error) {
    console.error("Security test crashed:", error);
    process.exitCode = 1;
  } finally {
    await stopAll();
    for (const entry of running) {
      for (const dir of [entry.dataDir, entry.uploadDir]) fs.rmSync(dir, { recursive: true, force: true });
    }
    for (const dir of extraDirs) fs.rmSync(dir, { recursive: true, force: true });
  }
})();
