// Self-contained smoke test for Orbit Chat: boots a disposable server with its
// own SQLite + upload directories, provisions three users through the real
// REST API, then exercises two live socket clients plus REST pagination.
//
// Usage: node scripts/smoke-test.js   (optional: [baseUrl] to test a running
// instance — in that mode fixture setup is skipped and SMOKE_PORT is ignored).
//
// Prints PASS/FAIL lines and exits 1 on any failure. No production data or
// credentials are used, and no fixture files are left behind.
const { spawn, spawnSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const net = require("net");
const dgram = require("dgram");
const { io } = require("socket.io-client");
const OrbitCrypto = require("../public/orbit-crypto-core.js");
const OrbitCallCore = require("../public/orbit-call-core.js");

const EXTERNAL_BASE = process.argv[2] || "";
const PORT = Number(process.env.SMOKE_PORT || 3256);
const BASE = EXTERNAL_BASE || `http://127.0.0.1:${PORT}`;
const PASSWORD = "correct-horse-battery-staple!";

const fail = [];
const smokeSockets = new Set();
function trackSmokeSocket(socket) {
  smokeSockets.add(socket);
  return socket;
}
function check(name, ok, extra = "") {
  console.log(`${ok ? "PASS" : "FAIL"} ${name} ${extra}`);
  if (!ok) fail.push(name);
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const once = (socket, event) => new Promise((resolve) => socket.once(event, resolve));
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

// --- CSRF-aware cookie-jar client -------------------------------------------
function makeClient() {
  let cookie = null;
  let csrfToken = null;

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
      if (unsafe) csrfToken = null;
    }
    return res;
  }
  request.getCookie = () => cookie;
  return request;
}

function runLiveKitBrowserProbe(input) {
  const result = spawnSync("python3", [path.join(__dirname, "livekit-browser-probe.py")], {
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 90_000,
    maxBuffer: 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(
      `LiveKit browser probe failed: ${result.error?.message || result.stderr || result.status}${result.stderr ? `\n${result.stderr}` : ""}`
    );
  }
  return JSON.parse(result.stdout);
}

function runSignedInCallBrowserProbe(input) {
  const result = spawnSync("python3", [path.join(__dirname, "call-app-browser-probe.py")], {
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`Signed-in call browser probe failed: ${result.error?.message || result.stderr || result.status}`);
  }
  return JSON.parse(result.stdout);
}

// --- disposable server lifecycle --------------------------------------------
let server = null;
let dataDir = null;
let uploadDir = null;
let localCallTurnRelay = null;

async function freeTcpPort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolve);
  });
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close((error) => (error ? reject(error) : resolve())));
  return port;
}

async function freeUdpPort() {
  const socket = dgram.createSocket("udp4");
  await new Promise((resolve, reject) => {
    socket.once("error", reject);
    socket.bind(0, "127.0.0.1", resolve);
  });
  const { port } = socket.address();
  await new Promise((resolve, reject) => socket.close((error) => (error ? reject(error) : resolve())));
  return port;
}

async function startLocalCallTurnRelay() {
  const goExecutable = process.env.ORBIT_GO_BIN || "go";
  const relayDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-call-turn-build-"));
  const relayExecutable = path.join(relayDirectory, "orbit-call-network-turn");
  const test = spawnSync(goExecutable, ["test", "./..."], {
    cwd: path.join(__dirname, "call-network-turn"),
    env: process.env,
    encoding: "utf8",
    timeout: 120_000,
    maxBuffer: 1024 * 1024,
  });
  if (test.error || test.status !== 0) {
    fs.rmSync(relayDirectory, { recursive: true, force: true });
    throw new Error(
      `Local TURN shaper tests failed: ${test.error?.message || test.stderr || test.stdout || test.status}`
    );
  }
  const build = spawnSync(goExecutable, ["build", "-o", relayExecutable, "."], {
    cwd: path.join(__dirname, "call-network-turn"),
    env: process.env,
    encoding: "utf8",
    timeout: 120_000,
    maxBuffer: 1024 * 1024,
  });
  if (build.error || build.status !== 0) {
    fs.rmSync(relayDirectory, { recursive: true, force: true });
    throw new Error(
      `Strict call network test needs Go 1.24+ to build the local TURN shaper: ${build.error?.message || build.stderr || build.status}`
    );
  }

  const listenPort = await freeUdpPort();
  const statsPort = await freeTcpPort();
  const sharedSecret = crypto.randomBytes(48).toString("base64url");
  const child = spawn(
    relayExecutable,
    ["-listen", `127.0.0.1:${listenPort}`, "-stats", `127.0.0.1:${statsPort}`, "-secret", sharedSecret],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  let output = "";
  child.stdout.on("data", (data) => (output += data));
  child.stderr.on("data", (data) => (output += data));
  const controlUrl = `http://127.0.0.1:${statsPort}`;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      await stopServer(child);
      fs.rmSync(relayDirectory, { recursive: true, force: true });
      throw new Error(`Local TURN shaper exited before starting: ${output}`);
    }
    try {
      const response = await fetch(`${controlUrl}/healthz`);
      if (response.ok && (await response.json()).ready) {
        return {
          child,
          relayDirectory,
          sharedSecret,
          urls: `turn:127.0.0.1:${listenPort}?transport=udp`,
          controlUrl,
        };
      }
    } catch {}
    await wait(100);
  }
  child.kill("SIGKILL");
  fs.rmSync(relayDirectory, { recursive: true, force: true });
  throw new Error(`Local TURN shaper did not start: ${output}`);
}

async function waitForServer(deadline = 25000) {
  const start = Date.now();
  while (Date.now() - start < deadline) {
    try {
      const res = await fetch(`${BASE}/api/health`);
      if (res.ok) return;
    } catch {}
    await wait(300);
  }
  throw new Error("Server did not come up in time.");
}

function startServer() {
  if (!dataDir) dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-smoke-data-"));
  if (!uploadDir) uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-smoke-uploads-"));
  const child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    env: {
      ...process.env,
      ...(localCallTurnRelay
        ? {
            CALL_TURN_URLS: localCallTurnRelay.urls,
            CALL_TURN_SHARED_SECRET: localCallTurnRelay.sharedSecret,
          }
        : {}),
      PORT: String(PORT),
      DATA_DIR: dataDir,
      UPLOAD_DIR: uploadDir,
      NODE_ENV: "development",
      APP_ORIGIN: BASE,
      LIVEKIT_URL: process.env.SMOKE_LIVEKIT_URL || "wss://livekit.example.invalid",
      LIVEKIT_API_KEY: process.env.SMOKE_LIVEKIT_API_KEY || "orbit-smoke-key",
      LIVEKIT_API_SECRET:
        process.env.SMOKE_LIVEKIT_API_SECRET || "orbit-smoke-secret-with-enough-entropy-for-local-tests",
      REGISTRATION_PER_IP_PER_HOUR: "20",
      ATTACHMENT_MIN_FREE_GB: "0",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => process.env.VERBOSE && process.stdout.write(`[server] ${d}`));
  child.stderr.on("data", (d) => process.stdout.write(`[server!] ${d}`));
  return child;
}

function stopServer(child) {
  return new Promise((resolve) => {
    if (!child) return resolve();
    const forceStopTimer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {}
      resolve();
    }, 8000);
    child.once("exit", () => {
      clearTimeout(forceStopTimer);
      resolve();
    });
    child.kill("SIGINT");
  });
}

async function provisionUser(username) {
  const client = makeClient();
  const json = { "Content-Type": "application/json" };
  let res = await client("/api/register", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ username, password: PASSWORD }),
  });
  if (!res.ok) throw new Error(`register ${username} failed: ${res.status}`);
  // Exercise logout + login so session rotation and CSRF refresh are covered.
  res = await client("/api/logout", { method: "POST" });
  if (!res.ok) throw new Error(`logout ${username} failed: ${res.status}`);
  res = await client("/api/login", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ username, password: PASSWORD }),
  });
  if (!res.ok) throw new Error(`login ${username} failed: ${res.status}`);
  const data = await res.json();
  return { username, id: data.user.id, client };
}

async function provisionCallKeys(user) {
  user.identity = await OrbitCrypto.generateIdentityKeyPair();
  user.signing = await OrbitCrypto.generateSigningKeyPair();
  const response = await user.client("/api/keys/me", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      publicKey: user.identity.publicKeyB64,
      wrappedPrivateKey: OrbitCrypto.bytesToB64(OrbitCrypto.randomBytes(128)),
      signaturePublicKey: user.signing.publicKeyB64,
      wrappedSignaturePrivateKey: OrbitCrypto.bytesToB64(OrbitCrypto.randomBytes(128)),
      salt: OrbitCrypto.bytesToB64(OrbitCrypto.randomBytes(16)),
      iterations: 250_000,
    }),
  });
  if (!response.ok) throw new Error(`call key provisioning failed for ${user.username}: ${response.status}`);
}

async function signedCallStart(from, to, conversationId, mode) {
  const randomHex32 = () => [...OrbitCrypto.randomBytes(16)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const callId = randomHex32();
  const callSecret = OrbitCrypto.randomBytes(32);
  const keyEpoch = 0,
    callEpoch = 1;
  const context = `orbit-call-key-v1:${Number(conversationId)}:${keyEpoch}:${callId}:${callEpoch}`;
  const mediaKeyWrap = await OrbitCrypto.createWrapBlob(
    callSecret,
    context,
    from.identity.privateKeyB64,
    from.identity.publicKeyB64,
    to.identity.publicKeyB64
  );
  const auth = {
    callId,
    conversationId: Number(conversationId),
    mode,
    keyEpoch,
    callEpoch,
    mediaKeyWrap,
    nonce: randomHex32(),
    fromUserId: Number(from.id),
    toUserId: Number(to.id),
  };
  const signingKey = await OrbitCrypto.importSigningPrivateKey(from.signing.privateKeyB64);
  return { ...auth, signature: await OrbitCrypto.signDetached(signingKey, OrbitCallCore.canonicalCallStart(auth)) };
}

async function signedGroupCallStart(from, recipients, conversationId, mode, options = {}) {
  const callId = [...OrbitCrypto.randomBytes(16)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const callSecret = OrbitCrypto.randomBytes(32);
  const keyEpoch = 0;
  const wraps = [];
  for (const recipient of recipients) {
    const context = `orbit-call-key-v1:${Number(conversationId)}:${keyEpoch}:${callId}:1`;
    wraps.push({
      userId: Number(recipient.id),
      wrap: await OrbitCrypto.createWrapBlob(
        callSecret,
        context,
        from.identity.privateKeyB64,
        from.identity.publicKeyB64,
        recipient.identity.publicKeyB64
      ),
    });
  }
  const creatorWrap = options.hearth
    ? await OrbitCrypto.createWrapBlob(
        callSecret,
        `orbit-call-key-v1:${Number(conversationId)}:${keyEpoch}:${callId}:1`,
        from.identity.privateKeyB64,
        from.identity.publicKeyB64,
        from.identity.publicKeyB64
      )
    : null;
  callSecret.fill(0);
  const auth = {
    callId,
    conversationId: Number(conversationId),
    mode,
    keyEpoch,
    fromUserId: Number(from.id),
    wraps,
    ...(options.hearth ? { creatorWrap } : {}),
  };
  const signingKey = await OrbitCrypto.importSigningPrivateKey(from.signing.privateKeyB64);
  return {
    ...auth,
    ...(options.hearth ? { hearth: true } : {}),
    signature: await OrbitCrypto.signDetached(signingKey, OrbitCallCore.canonicalGroupCallStart(auth)),
  };
}

async function signedCallSignal(from, to, callId, conversationId, sequence, signal) {
  const auth = {
    callId,
    conversationId: Number(conversationId),
    sequence,
    fromUserId: Number(from.id),
    toUserId: Number(to.id),
    signal,
  };
  const signingKey = await OrbitCrypto.importSigningPrivateKey(from.signing.privateKeyB64);
  return { auth, signature: await OrbitCrypto.signDetached(signingKey, OrbitCallCore.canonicalCallSignal(auth)) };
}

async function run() {
  if (!EXTERNAL_BASE) {
    if (process.env.SMOKE_REQUIRE_PACKET_LOSS === "1") {
      localCallTurnRelay = await startLocalCallTurnRelay();
    }
    server = startServer();
    await waitForServer();
  } else if (process.env.SMOKE_REQUIRE_PACKET_LOSS === "1") {
    throw new Error("The strict call network gate requires its disposable local server and TURN shaper.");
  }

  const styleguideResponse = await fetch(`${BASE}/styleguide.html`);
  const styleguideHtml = await styleguideResponse.text();
  const appShellResponse = await fetch(`${BASE}/`);
  const appShellHtml = await appShellResponse.text();
  const appClientResponse = await fetch(`${BASE}/app.js`);
  const appClientScript = await appClientResponse.text();
  const messageCoreResponse = await fetch(BASE + "/orbit-message-core.js");
  const messageCoreScript = await messageCoreResponse.text();
  const localSearchResponse = await fetch(BASE + "/orbit-local-search.js");
  const localSearchScript = await localSearchResponse.text();
  const collaborationCoreResponse = await fetch(BASE + "/orbit-collaboration-core.js");
  const collaborationCoreScript = await collaborationCoreResponse.text();
  const constellationCoreResponse = await fetch(BASE + "/orbit-constellation-core.js");
  const constellationCoreScript = await constellationCoreResponse.text();
  const e2eeCoreResponse = await fetch(BASE + "/orbit-e2ee.js");
  const e2eeCoreScript = await e2eeCoreResponse.text();
  const trustCoreResponse = await fetch(BASE + "/orbit-trust-core.js");
  const trustCoreScript = await trustCoreResponse.text();
  const attentionCoreResponse = await fetch(BASE + "/orbit-attention-core.js");
  const attentionCoreScript = await attentionCoreResponse.text();
  const delightCoreResponse = await fetch(BASE + "/orbit-delight-core.js");
  const delightCoreScript = await delightCoreResponse.text();
  const serviceWorkerResponse = await fetch(BASE + "/service-worker.js");
  const serviceWorkerScript = await serviceWorkerResponse.text();
  const manifestResponse = await fetch(BASE + "/manifest.webmanifest");
  const manifestText = await manifestResponse.text();
  const styleguideCss = await fetch(`${BASE}/styleguide.css`);
  const styleguideJs = await fetch(`${BASE}/styleguide.js`);
  const styleguideScript = await styleguideJs.text();
  check(
    "style guide and same-origin assets are served",
    styleguideResponse.ok &&
      styleguideCss.ok &&
      styleguideJs.ok &&
      styleguideHtml.includes('id="components"') &&
      styleguideHtml.includes('href="/styleguide.css"') &&
      styleguideHtml.includes('src="/styleguide.js"'),
    `${styleguideResponse.status}/${styleguideCss.status}/${styleguideJs.status}`
  );
  check(
    "app and style guide expose eleven themes plus accessible light/RTL previews",
    [
      "midnight",
      "arctic",
      "aurora",
      "lavender",
      "rose",
      "obsidian",
      "solar",
      "sage",
      "ember",
      "tidepool",
      "dawn",
    ].every((theme) => styleguideHtml.includes(`value="${theme}"`) && appShellHtml.includes(`value="${theme}"`)) &&
      styleguideHtml.includes('aria-pressed="false"') &&
      styleguideHtml.includes('id="direction-toggle"') &&
      styleguideScript.includes('setAttribute("aria-pressed"') &&
      styleguideScript.includes("root.dir ="),
    "palette, mode, and direction controls"
  );
  check(
    "Phase 6 comfort choices stay local and opt-in",
    delightCoreResponse.ok &&
      delightCoreScript.includes("function transliterateHindi") &&
      delightCoreScript.includes("function normalizeComfort") &&
      appShellHtml.indexOf('src="/orbit-delight-core.js"') < appShellHtml.indexOf('src="/app.js"') &&
      appShellHtml.includes('id="setting-font-scale"') &&
      appShellHtml.includes('id="setting-direction"') &&
      appShellHtml.includes('id="setting-transliteration"') &&
      appShellHtml.includes('id="setting-sound"') &&
      appShellHtml.includes('id="setting-haptics-enabled"') &&
      appShellHtml.includes('value="off">Off</option>') &&
      appClientScript.includes("localStorage.setItem(delightStorageKey()") &&
      appClientScript.includes("localStorage.setItem(chatStylesStorageKey()") &&
      appClientScript.includes("function updateTransliterationSuggestion") &&
      appClientScript.includes('element.classList.add("message-arrival")'),
    `${delightCoreResponse.status}; browser-only preferences and explicit Hindi preview`
  );
  check(
    "conversation log announces new messages without reading history loads",
    /id="messages"[^>]*role="log"[^>]*aria-label="Conversation messages"[^>]*aria-live="off"[^>]*aria-relevant="additions"/.test(
      appShellHtml
    ) &&
      appClientScript.includes('$("#messages").setAttribute("aria-live", "off")') &&
      appClientScript.includes('$("#messages").setAttribute("aria-live", "polite")') &&
      appClientScript.includes('box.setAttribute("aria-live", "off")') &&
      appClientScript.includes('box.setAttribute("aria-live", previousLiveMode)'),
    "live-region announcement mode changes with the message list operation"
  );
  check(
    "Trust Core controls are present and locally scoped",
    appShellHtml.includes('role="tablist"') &&
      appShellHtml.includes('id="settings-tab-trust"') &&
      /role="tab"\s+aria-selected="false"\s+aria-controls="settings-panel-trust"/.test(appShellHtml) &&
      /<section\s+id="settings-panel-trust"\s+class="settings-panel hidden"\s+role="tabpanel"\s+aria-labelledby="settings-tab-trust"\s+tabindex="0"\s+hidden/.test(
        appShellHtml
      ) &&
      appClientResponse.ok &&
      appClientScript.includes("event.key === previousKey") &&
      appClientScript.includes("event.key === nextKey") &&
      appClientScript.includes('event.key === "Home"') &&
      appClientScript.includes('event.key === "End"') &&
      appShellHtml.includes('data-settings-tab="trust"') &&
      appShellHtml.includes('id="setting-auto-lock"') &&
      appShellHtml.includes('id="privacy-dashboard"') &&
      appShellHtml.includes('id="safety-number-dialog"') &&
      appShellHtml.includes('id="group-call-verification-dialog"') &&
      appShellHtml.includes('id="call-verify-members"') &&
      appShellHtml.includes('id="lock-app-now"'),
    "tab semantics, keyboard tab controls, app lock, safety numbers, and privacy dashboard"
  );
  check(
    "group calls expose local Identity Planets and per-member spoken verification codes",
    appClientScript.includes("async function openGroupCallVerification") &&
      appClientScript.includes("OrbitCallCore.shortVerificationCode(safety)") &&
      appShellHtml.includes("Compare group identities"),
    "member keys stay local; verification choices use the browser-only safety-number store"
  );
  check(
    "style guide previews stay local to the browser",
    !styleguideScript.includes("fetch(") &&
      !styleguideScript.includes("XMLHttpRequest") &&
      !styleguideScript.includes("history."),
    "no analytics or preview-state requests"
  );
  check(
    "message operation core is served before the application",
    messageCoreResponse.ok &&
      messageCoreScript.includes("function applyOperation") &&
      appShellHtml.indexOf('src="/orbit-message-core.js"') < appShellHtml.indexOf('src="/app.js"'),
    `${messageCoreResponse.status}`
  );
  check(
    "local message search, loops, and decisions stay inside the encrypted client",
    localSearchResponse.ok &&
      localSearchScript.includes("function searchRecords") &&
      localSearchScript.includes("function nearestRecord") &&
      appShellHtml.includes('id="message-search-dialog"') &&
      appShellHtml.includes('id="loop-compose-dialog"') &&
      appShellHtml.includes('id="decision-log-dialog"') &&
      appShellHtml.indexOf('src="/orbit-local-search.js"') < appShellHtml.indexOf('src="/app.js"') &&
      e2eeCoreScript.includes("encryptIdentityLocalData") &&
      appClientScript.includes("function indexLocalMessageHistory") &&
      appClientScript.includes("function applyLoopCompletion") &&
      appClientScript.includes("async function openDecisionLog"),
    `${localSearchResponse.status}`
  );
  check(
    "polls, time-zone events, and expiring location shares use encrypted envelopes",
    collaborationCoreResponse.ok &&
      collaborationCoreScript.includes("function normalizePoll") &&
      collaborationCoreScript.includes("function normalizeEvent") &&
      collaborationCoreScript.includes("function applyEventRsvp") &&
      appShellHtml.indexOf('src="/orbit-collaboration-core.js"') < appShellHtml.indexOf('src="/app.js"') &&
      appShellHtml.includes('id="poll-create-dialog"') &&
      appShellHtml.includes('id="event-create-dialog"') &&
      appClientScript.includes("function renderPollCard") &&
      appClientScript.includes("function renderEventCard") &&
      appClientScript.includes("getApproximateLocation"),
    `${collaborationCoreResponse.status}`
  );
  check(
    "group collaboration has keyboard-accessible mentions, private labels, approval invites, Moons, and epochs",
    appShellHtml.includes('id="mention-suggestions"') &&
      appShellHtml.includes('id="group-create-invite"') &&
      appShellHtml.includes('id="group-invite-approval"') &&
      appShellHtml.includes('id="moon-thread-dialog"') &&
      appShellHtml.includes('id="moon-promote-form"') &&
      appClientScript.includes('event.key === "ArrowDown"') &&
      appClientScript.includes('event.key === "Escape"') &&
      appClientScript.includes("appendMessageText(text, record.text") &&
      appClientScript.includes("saveLocalGroupLabels") &&
      appClientScript.includes("processGroupInviteLink") &&
      appClientScript.includes("readMoonThreadReplies") &&
      appClientScript.includes("moon-promote-submit") &&
      e2eeCoreScript.includes("/api/conversations/${id}/epochs/${currentEpoch}/keys") &&
      appClientScript.includes('className = "message-mention"'),
    "accessible encrypted group collaboration UI and current-epoch rotation"
  );
  check(
    "Constellation is a signed encrypted operation board with a tested deterministic projection",
    constellationCoreResponse.ok &&
      constellationCoreScript.includes("function reduceOperations") &&
      appShellHtml.includes('id="open-constellation"') &&
      appShellHtml.includes('id="constellation-dialog"') &&
      appClientScript.includes("OrbitConstellationCore.reduceOperations") &&
      appClientScript.includes('sendEncryptedEnvelope(conversationId, "constellation"') &&
      appShellHtml.indexOf('src="/orbit-constellation-core.js"') < appShellHtml.indexOf('src="/app.js"'),
    "same-origin core, encrypted board dialog, and signed-message operation path"
  );
  check(
    "Trust Core is served before the application and owns preference and verification parsing",
    trustCoreResponse.ok &&
      trustCoreScript.includes("function parseAutoLockMinutes") &&
      trustCoreScript.includes("function safetyVerificationState") &&
      appShellHtml.indexOf('src="/orbit-trust-core.js"') < appShellHtml.indexOf('src="/app.js"') &&
      appClientScript.includes("OrbitTrustCore.parseAutoLockMinutes") &&
      appClientScript.includes("OrbitTrustCore.safetyVerificationState"),
    `${trustCoreResponse.status}`
  );
  check(
    "Attention Core, PWA worker, and install manifest are served same-origin",
    attentionCoreResponse.ok &&
      serviceWorkerResponse.ok &&
      manifestResponse.ok &&
      appShellHtml.indexOf('src="/orbit-attention-core.js"') < appShellHtml.indexOf('src="/app.js"') &&
      attentionCoreScript.includes("function notificationDisposition") &&
      serviceWorkerScript.includes("function deliverDigest") &&
      serviceWorkerScript.includes('"New message waiting."') &&
      manifestText.includes('"display": "standalone"'),
    `${attentionCoreResponse.status}/${serviceWorkerResponse.status}/${manifestResponse.status}`
  );
  check(
    "Orbit Rings, Pulse, Knock, and Drift controls are connected in the app shell",
    appShellHtml.includes('id="settings-panel-attention"') &&
      appShellHtml.includes('id="attention-contact-list"') &&
      appShellHtml.includes('id="pulse-intent"') &&
      appShellHtml.includes('id="knock-form"') &&
      appShellHtml.includes('id="drift-reminders"') &&
      appClientScript.includes("function sendEncryptedText") &&
      appClientScript.includes("function schedulePulseReminder") &&
      appClientScript.includes("function canSendReceiptForMessage"),
    "private rings, encrypted intent and Knock, local reminders, and per-ring receipts"
  );
  check(
    "message reactions use a compact accessible picker",
    appShellHtml.includes('id="message-reaction-dialog"') &&
      appShellHtml.includes('aria-label="Quick reactions"') &&
      appShellHtml.includes('id="message-reaction-status" class="tiny muted" role="status"') &&
      appClientScript.includes("function chooseReactionValue") &&
      appClientScript.includes('button.setAttribute("aria-pressed"') &&
      !appClientScript.includes("window.prompt("),
    "quick reactions, custom emoji, live status, no blocking prompt"
  );
  check(
    "offline outbox encrypts locally and retries stable message IDs",
    e2eeCoreResponse.ok &&
      e2eeCoreScript.includes("function encryptLocalData") &&
      e2eeCoreScript.includes("function decryptLocalData") &&
      appClientScript.includes("orbit:outbox:v1:") &&
      appClientScript.includes("function flushMessageOutbox") &&
      appClientScript.includes("sendSocketMessage(id, next.body, next.clientMessageId") &&
      /notificationKind:\s*next\.notificationKind/.test(appClientScript),
    "conversation-key storage, local retry, idempotent IDs"
  );
  check(
    "contact recovery reports success only after server acknowledgement",
    appClientScript.includes("queueOnFailure = options.queueOnFailure !== false") &&
      /sendSocketMessage\(recipient\.conversationId,\s*ciphertext,\s*messageId,\s*\{\s*queueOnFailure:\s*false\s*\}\)/.test(
        appClientScript
      ),
    "recovery shares stay retryable until acknowledged"
  );

  const alice = await provisionUser("testalice");
  const bob = await provisionUser("testbob");
  const carol = await provisionUser("testcarol");
  const dave = await provisionUser("testdave");
  const erin = await provisionUser("testerin");
  const frank = await provisionUser("testfrank");
  check(
    "fixtures provisioned via REST",
    [alice, bob, carol, dave, erin, frank].every((user) => user.id > 0)
  );

  // Establish a DM between Alice and Bob through the real API.
  const json = { "Content-Type": "application/json" };
  let res = await alice.client("/api/connection-requests", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ username: bob.username }),
  });
  check("connection request accepted by API", res.ok, `${res.status}`);
  const bobRequests = await (await bob.client("/api/connection-requests")).json();
  res = await bob.client(`/api/connection-requests/${bobRequests.incoming[0].id}/respond`, {
    method: "POST",
    headers: json,
    body: JSON.stringify({ action: "accept" }),
  });
  check("connection request responded", res.ok, `${res.status}`);
  const dm = await (
    await bob.client("/api/conversations/dm", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ username: alice.username }),
    })
  ).json();
  const conversationId = Number(dm.id);
  check("dm conversation created", Number.isInteger(conversationId), `${conversationId}`);

  if (process.env.SMOKE_CALL_APP_BROWSER === "1") {
    const callUiAlice = await provisionUser("uicallalice");
    const callUiBob = await provisionUser("uicallbob");
    const connectionResponse = await callUiAlice.client("/api/connection-requests", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ username: callUiBob.username }),
    });
    const callUiBobRequests = await (await callUiBob.client("/api/connection-requests")).json();
    const connectionAccept = await callUiBob.client(
      `/api/connection-requests/${callUiBobRequests.incoming[0]?.id}/respond`,
      { method: "POST", headers: json, body: JSON.stringify({ action: "accept" }) }
    );
    const callUiDmResponse = await callUiAlice.client("/api/conversations/dm", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ username: callUiBob.username }),
    });
    const callUiDm = await callUiDmResponse.json();
    if (!connectionResponse.ok || !connectionAccept.ok || !callUiDmResponse.ok) {
      throw new Error("Could not create the signed-in call browser fixtures.");
    }
    const callUiGroupResponse = await callUiAlice.client("/api/conversations/group", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ title: "Call UI group", usernames: [callUiBob.username] }),
    });
    const callUiGroup = await callUiGroupResponse.json();
    if (!callUiGroupResponse.ok || !Number.isSafeInteger(Number(callUiGroup.id))) {
      throw new Error("Could not create the signed-in group-call browser fixture.");
    }
    const callUiProbe = runSignedInCallBrowserProbe({
      appUrl: BASE,
      conversationId: Number(callUiDm.id),
      groupConversationId: Number(callUiGroup.id),
      aliceUsername: callUiAlice.username,
      bobUsername: callUiBob.username,
      password: PASSWORD,
      relayOnly: Boolean(localCallTurnRelay),
      turnControlUrl: localCallTurnRelay?.controlUrl || null,
    });
    const responsiveNavigation = callUiProbe.responsiveNavigation;
    check(
      "mobile navigation hides the desktop rail and desktop restores it",
      responsiveNavigation.mobile.appVisible &&
        responsiveNavigation.mobile.railDisplay === "none" &&
        responsiveNavigation.mobile.bottomBarDisplay === "grid" &&
        responsiveNavigation.mobile.noHorizontalOverflow &&
        responsiveNavigation.desktop.appVisible &&
        responsiveNavigation.desktop.railDisplay === "flex" &&
        responsiveNavigation.desktop.bottomBarDisplay === "none" &&
        responsiveNavigation.desktop.noHorizontalOverflow,
      JSON.stringify(responsiveNavigation)
    );
    const miniCallBar = callUiProbe.miniCallBar;
    check(
      "minimized calls stay active while browsing and restore by keyboard at mobile and desktop sizes",
      miniCallBar.minimizedByKeyboard.lifecycle === "connected" &&
        miniCallBar.minimizedByKeyboard.status === "Encrypted · live" &&
        miniCallBar.minimizedByKeyboard.trackReadyState === "live" &&
        miniCallBar.minimizedByKeyboard.restoreLabel.includes("Return to") &&
        miniCallBar.mobileChat.viewport.width === 360 &&
        miniCallBar.mobileChat.chatOpen &&
        !miniCallBar.mobileChat.intersectsHeader &&
        !miniCallBar.mobileChat.intersectsComposer &&
        miniCallBar.mobileChat.controlsAtLeast44px &&
        miniCallBar.mobileList.viewport.width === 360 &&
        !miniCallBar.mobileList.chatOpen &&
        !miniCallBar.mobileList.intersectsNav &&
        miniCallBar.mobileList.controlsAtLeast44px &&
        miniCallBar.mobileList.noHorizontalOverflow &&
        miniCallBar.callPreservedAfterBrowsing.sameCall &&
        miniCallBar.callPreservedAfterBrowsing.lifecycle === "connected" &&
        miniCallBar.callPreservedAfterBrowsing.sameLiveTrack &&
        miniCallBar.callPreservedAfterBrowsing.activeConversation === Number(callUiDm.id) &&
        miniCallBar.desktop.viewport.width === 1440 &&
        !miniCallBar.desktop.intersectsComposer &&
        miniCallBar.desktop.controlsAtLeast44px &&
        miniCallBar.restoredByKeyboard.sameCall &&
        miniCallBar.restoredByKeyboard.dialogOpen &&
        miniCallBar.restoredByKeyboard.miniBarHidden,
      JSON.stringify(miniCallBar)
    );
    check(
      "signed-in app completes encrypted one-to-one voice and video calls",
      callUiProbe.connected &&
        [...callUiProbe.voiceStatuses, ...callUiProbe.videoStatuses].every((status) =>
          status.includes("End-to-end encrypted")
        ) &&
        callUiProbe.videoSetupLabel === "Start video call" &&
        callUiProbe.remoteVideoSizes.every((size) => size.width > 0 && size.height > 0) &&
        callUiProbe.videoEncryptionObserved.every((observation) => observation.passed) &&
        callUiProbe.cameraToggleWorked &&
        callUiProbe.screenShareStarted &&
        callUiProbe.screenShareStopped &&
        callUiProbe.hdVideoCaptureRequested &&
        callUiProbe.presenterLayoutWorked &&
        callUiProbe.screenVideoSizes.every((size) => size.width > 0 && size.height > 0) &&
        callUiProbe.pageErrors.length === 0,
      JSON.stringify(callUiProbe)
    );
    const liveDeviceSwitches = callUiProbe.liveDeviceSwitches;
    check(
      "active one-to-one and mesh calls replace selected devices without detaching E2EE",
      ["oneToOneMicrophone", "oneToOneCamera", "groupMicrophone", "groupCamera"].every(
        (key) =>
          liveDeviceSwitches[key]?.enabled &&
          liveDeviceSwitches[key]?.trackReplaced &&
          liveDeviceSwitches[key]?.encryptedSenderTransformPreserved
      ),
      JSON.stringify(liveDeviceSwitches)
    );
    check(
      "camera selection locks during screen sharing and returns afterward",
      callUiProbe.cameraSelectorDisabledDuringShare &&
        callUiProbe.cameraSelectorRestoredAfterShare &&
        callUiProbe.groupCall.cameraSelectorDisabledDuringShare &&
        callUiProbe.groupCall.cameraSelectorRestoredAfterShare,
      JSON.stringify({
        oneToOne: {
          disabledDuringShare: callUiProbe.cameraSelectorDisabledDuringShare,
          restoredAfterShare: callUiProbe.cameraSelectorRestoredAfterShare,
        },
        group: {
          disabledDuringShare: callUiProbe.groupCall.cameraSelectorDisabledDuringShare,
          restoredAfterShare: callUiProbe.groupCall.cameraSelectorRestoredAfterShare,
        },
      })
    );
    const screenShareAudio = callUiProbe.screenShareAudio;
    check(
      "shared audio receives encrypted sender and receiver transforms",
      screenShareAudio.audioRequested &&
        screenShareAudio.audioTrackCaptured &&
        screenShareAudio.encryptedSenderAttached &&
        screenShareAudio.audioEnvelopeObserved &&
        screenShareAudio.receiverEncryptedTransformAttached,
      JSON.stringify(screenShareAudio)
    );
    check(
      "signed-in app completes an admitted encrypted group mesh video call",
      callUiProbe.groupCall.connected &&
        callUiProbe.groupCall.videoSetupLabel === "Start group video" &&
        callUiProbe.groupCall.waitingStatus.includes("Waiting for a group admin") &&
        callUiProbe.groupCall.admissionApproved &&
        callUiProbe.groupCall.statuses.every((status) => status.includes("Encrypted group media")) &&
        callUiProbe.groupCall.remoteVideoSizes.every((size) => size.width > 0 && size.height > 0) &&
        callUiProbe.groupCall.encryptedVideoObserved.every(Boolean) &&
        callUiProbe.groupCall.spotlightLayoutWorked &&
        callUiProbe.groupCall.presenterLayoutWorked &&
        callUiProbe.groupCall.identityVerification.dialogsOpen.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.codesMatch &&
        callUiProbe.groupCall.identityVerification.memberCounts.every((count) => count === 1) &&
        callUiProbe.groupCall.identityVerification.planetLabelsPresent.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.locallySaved.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.fitsViewport.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.callDialogFitsViewport.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.viewports.map((viewport) => viewport.width).join(",") ===
          "360,1440" &&
        callUiProbe.groupCall.identityVerification.keyChangeDetected.every(Boolean) &&
        callUiProbe.groupCall.identityVerification.resavedAfterChange.every(Boolean) &&
        callUiProbe.groupCall.pageErrors.length === 0,
      JSON.stringify(callUiProbe.groupCall)
    );
    check(
      "departed group peers clear their recovery timers",
      callUiProbe.groupCall.peerRemovalTimers.every(
        (timers) => timers.peerFound && timers.recoveryScheduled && timers.failureScheduled && timers.timersCleared
      ),
      JSON.stringify(callUiProbe.groupCall.peerRemovalTimers)
    );
    const afterCallFollowUp = callUiProbe.groupCall.afterCallFollowUp;
    check(
      "group follow-up stays local until save and dismissal clears unsaved content",
      afterCallFollowUp.wasVisible &&
        afterCallFollowUp.suggestions.length === 3 &&
        afterCallFollowUp.selectedSuggestion === afterCallFollowUp.suggestions[0] &&
        afterCallFollowUp.groupSaveAvailable &&
        afterCallFollowUp.unsavedBeforeDismiss &&
        afterCallFollowUp.boundsFitViewport &&
        afterCallFollowUp.noMessageSentBeforeSave &&
        afterCallFollowUp.noPlaintextPersisted &&
        afterCallFollowUp.dismissed &&
        afterCallFollowUp.noteCleared &&
        afterCallFollowUp.suggestionsCleared &&
        afterCallFollowUp.callMetadataCleared &&
        afterCallFollowUp.messageEmitsAfterDismiss === 0,
      JSON.stringify(afterCallFollowUp)
    );
    const afterCallAccessibility = callUiProbe.groupCall.afterCallAccessibility;
    check(
      "after-call follow-up exposes keyboard order, status semantics, forced colors, and reduced motion",
      afterCallAccessibility.accessibleStructure &&
        JSON.stringify(afterCallAccessibility.keyboardSequence) ===
          JSON.stringify(afterCallAccessibility.expectedKeyboardSequence) &&
        afterCallAccessibility.forcedColors &&
        afterCallAccessibility.reducedMotion,
      JSON.stringify(afterCallAccessibility)
    );
    const afterCallLoopSave = callUiProbe.groupCall.afterCallLoopSave;
    check(
      "explicit Open Loop save sends and stores only its encrypted envelope",
      afterCallLoopSave.sentCount === 1 &&
        afterCallLoopSave.encrypted &&
        afterCallLoopSave.noPlaintextInEnvelope &&
        afterCallLoopSave.persistedCiphertext &&
        afterCallLoopSave.saved &&
        afterCallLoopSave.status === "Saved as an encrypted Open Loop."
    );
    const afterCallConstellationSave = callUiProbe.groupCall.afterCallConstellationSave;
    check(
      "group call note and Constellation pin are stored as encrypted envelopes",
      afterCallConstellationSave.sentCount === 2 &&
        afterCallConstellationSave.encrypted &&
        afterCallConstellationSave.noPlaintextInEnvelopes &&
        afterCallConstellationSave.persistedCiphertexts &&
        afterCallConstellationSave.saved &&
        afterCallConstellationSave.status === "Encrypted call note saved to Constellation."
    );
    const afterCallOfflineQueued = callUiProbe.groupCall.afterCallOfflineQueued;
    check(
      "offline after-call save stays encrypted on this device until reconnect",
      afterCallOfflineQueued.queued &&
        afterCallOfflineQueued.encryptedLocalOutbox &&
        afterCallOfflineQueued.oneEncryptedQueuedEnvelope &&
        afterCallOfflineQueued.noSendWhileOffline &&
        afterCallOfflineQueued.notPersistedBeforeReconnect,
      JSON.stringify(afterCallOfflineQueued)
    );
    const afterCallOfflineRestart = callUiProbe.groupCall.afterCallOfflineRestart;
    check(
      "offline after-call outbox survives a page reload while locked",
      afterCallOfflineRestart.stayedLocked &&
        afterCallOfflineRestart.noActiveConversation &&
        afterCallOfflineRestart.socketConnectedWhileLocked &&
        afterCallOfflineRestart.encryptedOutboxSurvivedReload &&
        afterCallOfflineRestart.serverUnchangedWhileLocked,
      JSON.stringify(afterCallOfflineRestart)
    );
    const afterCallOfflineRetry = callUiProbe.groupCall.afterCallOfflineRetry;
    check(
      "offline after-call envelope retries once after reload and unlock without an active chat",
      afterCallOfflineRetry.sentCount === 1 &&
        afterCallOfflineRetry.encrypted &&
        afterCallOfflineRetry.noPlaintextInEnvelope &&
        afterCallOfflineRetry.persistedCiphertext &&
        afterCallOfflineRetry.outboxCleared &&
        afterCallOfflineRetry.socketReconnected &&
        afterCallOfflineRetry.unlockedWithoutActiveConversation &&
        afterCallOfflineRetry.stableClientMessageId,
      JSON.stringify(afterCallOfflineRetry)
    );
    const afterCallLockClearsUnsaved = callUiProbe.groupCall.afterCallLockClearsUnsaved;
    check(
      "app lock dismisses and clears unsaved after-call content",
      afterCallLockClearsUnsaved.locked &&
        afterCallLockClearsUnsaved.hidden &&
        afterCallLockClearsUnsaved.noteCleared &&
        afterCallLockClearsUnsaved.metadataCleared &&
        afterCallLockClearsUnsaved.suggestionsCleared &&
        afterCallLockClearsUnsaved.noPlaintextPersisted,
      JSON.stringify(afterCallLockClearsUnsaved)
    );
    check(
      "one-to-one and group hangup close media tracks and peer connections",
      callUiProbe.mediaResourceCleanup.every(
        (resources) =>
          resources.trackCount > 0 &&
          resources.liveTrackCount === 0 &&
          resources.peerCount > 0 &&
          resources.openPeerCount === 0
      ),
      JSON.stringify(callUiProbe.mediaResourceCleanup)
    );
    if (callUiProbe.networkImpairment.observedPacketLoss) {
      check(
        "encrypted video call recovers after observed packet loss",
        callUiProbe.networkImpairment.qualityDegraded &&
          callUiProbe.networkImpairment.videoAdapted &&
          callUiProbe.networkImpairment.callStayedActive &&
          callUiProbe.networkImpairment.recovered &&
          callUiProbe.networkImpairment.recoverySeconds <= 25 &&
          (!callUiProbe.networkImpairment.turnRelayRequired ||
            (callUiProbe.networkImpairment.relayOnly &&
              callUiProbe.networkImpairment.relayRoutesUsed &&
              callUiProbe.networkImpairment.relayMediaDrops > 0 &&
              callUiProbe.networkImpairment.rtpLossByClient.every(Boolean) &&
              callUiProbe.networkImpairment.relayLossPercent >= 15 &&
              callUiProbe.networkImpairment.relayLossPercent <= 25 &&
              callUiProbe.networkImpairment.impairedRelayRttMs.every((rtt) => rtt >= 250 && rtt <= 350))),
        JSON.stringify(callUiProbe.networkImpairment)
      );
    } else {
      const detail = JSON.stringify(callUiProbe.networkImpairment);
      if (process.env.SMOKE_REQUIRE_PACKET_LOSS === "1") {
        check("requested network impairment produces observed RTP loss", false, detail);
      } else {
        console.log(
          `SKIP scripted packet-loss recovery: Chromium was asked for 20% loss but localhost P2P reported no dropped RTP packets ${detail}`
        );
      }
    }
  }

  await Promise.all([alice, bob, carol, dave, erin, frank].map(provisionCallKeys));
  for (const target of [dave, erin, frank]) {
    const requestResponse = await alice.client("/api/connection-requests", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ username: target.username }),
    });
    const requestList = await (await target.client("/api/connection-requests")).json();
    const requestId = requestList.incoming[0]?.id;
    const response = await target.client(`/api/connection-requests/${requestId}/respond`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ action: "accept" }),
    });
    if (!requestResponse.ok || !response.ok)
      throw new Error(`could not connect ${target.username} for group call smoke`);
  }
  const groupResponse = await alice.client("/api/conversations/group", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ title: "Smoke group", usernames: [bob.username] }),
  });
  const groupId = Number((await groupResponse.json()).id);
  check(
    "group conversation created for SFU call checks",
    groupResponse.status === 201 && groupId > 0,
    `${groupResponse.status}/${groupId}`
  );

  const aSock = io(BASE, {
    extraHeaders: { Cookie: alice.client.getCookie(), Origin: BASE },
    transports: ["polling", "websocket"],
  });
  trackSmokeSocket(aSock);
  const bSock = io(BASE, {
    extraHeaders: { Cookie: bob.client.getCookie(), Origin: BASE },
    transports: ["polling", "websocket"],
  });
  trackSmokeSocket(bSock);
  await Promise.all([once(aSock, "connect"), once(bSock, "connect")]);
  check("sockets connected", aSock.connected && bSock.connected);

  const groupInvitationPromise = once(bSock, "call:group-incoming");
  const groupStart = await signedGroupCallStart(alice, [bob], groupId, "video");
  const invalidGroupStart = await alice.client("/api/calls/group/start", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ ...groupStart, signature: "A".repeat(88) }),
  });
  check("forged group call invitation is rejected", invalidGroupStart.status === 403, `${invalidGroupStart.status}`);
  const omittedGroupWrap = await alice.client("/api/calls/group/start", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ ...groupStart, wraps: [] }),
  });
  check(
    "group call refuses an invitation missing a member key wrap",
    omittedGroupWrap.status === 400,
    `${omittedGroupWrap.status}`
  );
  const groupStartResponse = await alice.client("/api/calls/group/start", {
    method: "POST",
    headers: json,
    body: JSON.stringify(groupStart),
  });
  const groupStartResult = await groupStartResponse.json();
  const groupInvitation = await Promise.race([groupInvitationPromise, wait(3000).then(() => null)]);
  check(
    "signed group call invitation reaches the invited member",
    groupStartResponse.ok &&
      groupStartResult.ok &&
      groupInvitation?.callId === groupStart.callId &&
      groupInvitation.wraps.length === 1 &&
      (await OrbitCrypto.verifyDetached(
        alice.signing.publicKeyB64,
        OrbitCallCore.canonicalGroupCallStart({
          callId: groupInvitation.callId,
          conversationId: groupInvitation.conversationId,
          mode: groupInvitation.mode,
          keyEpoch: groupInvitation.keyEpoch,
          fromUserId: groupInvitation.fromUserId,
          wraps: groupInvitation.wraps,
        }),
        groupInvitation.signature
      ))
  );
  const outsiderGroupToken = await carol.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, conversationId: groupId }),
  });
  check(
    "a non-member cannot enter a group mesh call",
    outsiderGroupToken.status === 404,
    `${outsiderGroupToken.status}`
  );
  const aliceGroupTokenResponse = await alice.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, conversationId: groupId }),
  });
  const aliceGroupToken = await aliceGroupTokenResponse.json();
  const unadmittedBobToken = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, conversationId: groupId }),
  });
  check("group members must be admitted before receiving a media token", unadmittedBobToken.status === 403);
  const groupKnockNoticePromise = once(aSock, "call:group-knock");
  const groupAdmissionNoticePromise = once(bSock, "call:group-admitted");
  const bobKnockResponse = await bob.client("/api/calls/group/knock", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId }),
  });
  const groupKnockNotice = await Promise.race([groupKnockNoticePromise, wait(3000).then(() => null)]);
  check(
    "group member Knock reaches the active call organizer",
    bobKnockResponse.ok && groupKnockNotice?.userId === bob.id
  );
  const nonAdminAdmission = await bob.client("/api/calls/group/admit", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, userId: bob.id, admit: true }),
  });
  check("ordinary members cannot admit another caller", nonAdminAdmission.status === 404);
  const groupEpochPromise = once(aSock, "call:group-epoch");
  const groupAdmitResponse = await alice.client("/api/calls/group/admit", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, userId: bob.id, admit: true }),
  });
  const groupAdmissionNotice = await Promise.race([groupAdmissionNoticePromise, wait(3000).then(() => null)]);
  check(
    "group organizer can admit a pending member",
    groupAdmitResponse.ok && groupAdmissionNotice?.callId === groupStart.callId
  );
  const bobGroupTokenResponse = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, conversationId: groupId }),
  });
  const bobGroupToken = await bobGroupTokenResponse.json();
  const groupEpoch = await Promise.race([groupEpochPromise, wait(3000).then(() => null)]);
  check(
    "small group calls use the authenticated mesh path with key epoch updates",
    bobGroupTokenResponse.ok &&
      aliceGroupTokenResponse.ok &&
      aliceGroupToken.callEpoch === 2 &&
      bobGroupToken.callEpoch === 3 &&
      groupEpoch?.callEpoch === 3 &&
      bobGroupToken.transport === "mesh" &&
      !bobGroupToken.token &&
      bobGroupToken.mediaKeyWrap === groupStart.wraps[0].wrap
  );
  const groupSignalPromise = once(bSock, "call:group-signal");
  const groupOffer = await signedCallSignal(alice, bob, groupStart.callId, groupId, 1, {
    description: { type: "offer", sdp: "v=0\r\n" },
  });
  const groupSignalAck = await new Promise((resolve) => aSock.emit("call:group-signal", groupOffer, resolve));
  const groupSignal = await Promise.race([groupSignalPromise, wait(3000).then(() => null)]);
  check(
    "small group mesh signaling is signed and authorized",
    groupSignalAck?.ok &&
      groupSignal?.auth?.toUserId === bob.id &&
      (await OrbitCrypto.verifyDetached(
        alice.signing.publicKeyB64,
        OrbitCallCore.canonicalCallSignal(groupSignal.auth),
        groupSignal.signature
      ))
  );
  const nonAdminMute = await bob.client("/api/calls/group/mute", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId, muted: true }),
  });
  check(
    "ordinary group members cannot invoke SFU moderator mute",
    nonAdminMute.status === 404,
    `${nonAdminMute.status}`
  );
  const groupEndedPromise = once(bSock, "call:group-ended");
  const groupEnd = await alice.client("/api/calls/group/end", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: groupStart.callId }),
  });
  const groupEnded = await Promise.race([groupEndedPromise, wait(3000).then(() => null)]);
  check("group owner can end the ephemeral mesh room", groupEnd.ok && groupEnded?.callId === groupStart.callId);

  const initialHearth = await alice.client(`/api/hearth/${groupId}`);
  const deniedHearth = await carol.client(`/api/hearth/${groupId}`);
  check(
    "each group has a Hearth entry and non-members cannot inspect presence",
    initialHearth.ok && !(await initialHearth.json()).active && deniedHearth.status === 404
  );
  await Promise.all(
    [aSock, bSock].map((socket) => new Promise((resolve) => socket.emit("join-conversation", groupId, resolve)))
  );
  const noHearthRingPromise = once(bSock, "call:group-incoming");
  const hearthStart = await signedGroupCallStart(alice, [bob], groupId, "audio", { hearth: true });
  const hearthStartResponse = await alice.client("/api/calls/group/start", {
    method: "POST",
    headers: json,
    body: JSON.stringify(hearthStart),
  });
  const hearthStartResult = await hearthStartResponse.json();
  const unexpectedHearthRing = await Promise.race([noHearthRingPromise, wait(350).then(() => null)]);
  check(
    "Hearth opens an audio room without ringing the group",
    hearthStartResponse.ok && hearthStartResult.hearth && hearthStartResult.invited === 0 && !unexpectedHearthRing
  );
  const aliceHearthPresencePromise = once(aSock, "hearth:presence");
  const aliceHearthTokenResponse = await alice.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: hearthStart.callId, conversationId: groupId }),
  });
  const aliceHearthToken = await aliceHearthTokenResponse.json();
  const aliceHearthPresence = await Promise.race([aliceHearthPresencePromise, wait(3000).then(() => null)]);
  const openHearth = await bob.client(`/api/hearth/${groupId}`);
  const openHearthData = await openHearth.json();
  const hearthInvitation = openHearthData.invitation;
  const validHearthInvitation =
    hearthInvitation &&
    (await OrbitCrypto.verifyDetached(
      alice.signing.publicKeyB64,
      OrbitCallCore.canonicalGroupCallStart({
        callId: hearthInvitation.callId,
        conversationId: hearthInvitation.conversationId,
        mode: hearthInvitation.mode,
        keyEpoch: hearthInvitation.keyEpoch,
        fromUserId: hearthInvitation.fromUserId,
        wraps: hearthInvitation.wraps,
        creatorWrap: hearthInvitation.creatorWrap,
      }),
      hearthInvitation.signature
    ));
  const aliceBobJoinPresencePromise = once(aSock, "hearth:presence");
  const bobHearthPresencePromise = once(bSock, "hearth:presence");
  const bobHearthTokenResponse = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: hearthStart.callId, conversationId: groupId }),
  });
  const bobHearthToken = await bobHearthTokenResponse.json();
  const bobHearthPresence = await Promise.race([bobHearthPresencePromise, wait(3000).then(() => null)]);
  const aliceBobJoinPresence = await Promise.race([aliceBobJoinPresencePromise, wait(3000).then(() => null)]);
  check(
    "members can drop into Hearth with a signed key invitation and ambient presence",
    aliceHearthTokenResponse.ok &&
      aliceHearthToken.mediaKeyWrap === hearthStart.creatorWrap &&
      aliceHearthPresence?.participants.some((person) => person.userId === alice.id) &&
      openHearthData.active &&
      validHearthInvitation &&
      bobHearthTokenResponse.ok &&
      bobHearthToken.mediaKeyWrap === hearthStart.wraps[0].wrap &&
      bobHearthPresence?.participants.length === 2 &&
      aliceBobJoinPresence?.participants.length === 2
  );
  const hearthLeavePresencePromise = once(aSock, "hearth:presence");
  const bobHearthLeave = await bob.client("/api/calls/group/leave", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: hearthStart.callId }),
  });
  const hearthAfterLeave = await Promise.race([hearthLeavePresencePromise, wait(3000).then(() => null)]);
  const persistentHearth = await alice.client(`/api/hearth/${groupId}`);
  const persistentHearthData = await persistentHearth.json();
  check(
    "Hearth stays available when a member leaves",
    bobHearthLeave.ok &&
      hearthAfterLeave?.participants.length === 1 &&
      hearthAfterLeave.participants[0].userId === alice.id &&
      persistentHearthData.active
  );
  const reconnectSock = io(BASE, {
    extraHeaders: { Cookie: bob.client.getCookie(), Origin: BASE },
    transports: ["polling", "websocket"],
  });
  trackSmokeSocket(reconnectSock);
  try {
    await once(reconnectSock, "connect");
    const reconnectPresencePromise = once(reconnectSock, "hearth:presence");
    const reconnectJoin = await new Promise((resolve) => reconnectSock.emit("join-conversation", groupId, resolve));
    const reconnectPresence = await Promise.race([reconnectPresencePromise, wait(3000).then(() => null)]);
    const rejoinHearthResponse = await bob.client(`/api/hearth/${groupId}`);
    const rejoinHearthData = await rejoinHearthResponse.json();
    const rejoinPresencePromise = once(aSock, "hearth:presence");
    const rejoinTokenResponse = await bob.client("/api/calls/group/token", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: hearthStart.callId, conversationId: groupId }),
    });
    const rejoinToken = await rejoinTokenResponse.json();
    const rejoinPresence = await Promise.race([rejoinPresencePromise, wait(3000).then(() => null)]);
    check(
      "a reconnected Hearth member discovers the room and rejoins on a fresh media epoch",
      reconnectJoin?.ok &&
        reconnectPresence?.participants.length === 1 &&
        reconnectPresence.participants[0].userId === alice.id &&
        rejoinHearthResponse.ok &&
        rejoinHearthData.active &&
        rejoinHearthData.invitation?.callId === hearthStart.callId &&
        rejoinTokenResponse.ok &&
        rejoinToken.callEpoch > bobHearthToken.callEpoch &&
        rejoinToken.participants.includes(alice.id) &&
        rejoinToken.participants.includes(bob.id) &&
        rejoinPresence?.participants.length === 2,
      JSON.stringify({
        joinedGroupAfterReconnect: reconnectJoin?.ok,
        roomVisible: rejoinHearthData.active,
        priorCallEpoch: bobHearthToken.callEpoch,
        newCallEpoch: rejoinToken.callEpoch,
        participantCount: rejoinPresence?.participants.length,
      })
    );
  } finally {
    reconnectSock.disconnect();
  }
  const closeHearth = await alice.client("/api/calls/group/end", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: hearthStart.callId }),
  });
  check("Hearth session closes cleanly for test cleanup", closeHearth.ok);

  const largeGroupResponse = await alice.client("/api/conversations/group", {
    method: "POST",
    headers: json,
    body: JSON.stringify({
      title: "SFU smoke group",
      usernames: [bob.username, dave.username, erin.username, frank.username],
    }),
  });
  const largeGroupId = Number((await largeGroupResponse.json()).id);
  const largeGroupStart = await signedGroupCallStart(alice, [bob, dave, erin, frank], largeGroupId, "video");
  const largeInvitationPromise = once(bSock, "call:group-incoming");
  const largeStartResponse = await alice.client("/api/calls/group/start", {
    method: "POST",
    headers: json,
    body: JSON.stringify(largeGroupStart),
  });
  const largeStartResult = await largeStartResponse.json();
  const largeInvitation = await Promise.race([largeInvitationPromise, wait(3000).then(() => null)]);
  check(
    "five-person group calls select the self-hosted SFU path",
    largeStartResponse.ok &&
      largeStartResult.transport === "sfu" &&
      largeInvitation?.transport === "sfu" &&
      largeInvitation.wraps.length === 4
  );
  const largeAliceTokenResponse = await alice.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  const largeAliceToken = await largeAliceTokenResponse.json();
  const largeUnadmittedBobToken = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  check("SFU participants also wait for admin admission", largeUnadmittedBobToken.status === 403);
  const largeKnockNoticePromise = once(aSock, "call:group-knock");
  const largeAdmissionNoticePromise = once(bSock, "call:group-admitted");
  const largeBobKnock = await bob.client("/api/calls/group/knock", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId }),
  });
  const largeKnockNotice = await Promise.race([largeKnockNoticePromise, wait(3000).then(() => null)]);
  const largeAdminAdmission = await alice.client("/api/calls/group/admit", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, userId: bob.id, admit: true }),
  });
  const largeAdmissionNotice = await Promise.race([largeAdmissionNoticePromise, wait(3000).then(() => null)]);
  const largeEpochPromise = once(aSock, "call:group-epoch");
  const largeBobTokenResponse = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  const largeBobToken = await largeBobTokenResponse.json();
  const largeEpoch = await Promise.race([largeEpochPromise, wait(3000).then(() => null)]);
  const decodedGroupJwt = largeBobToken.token
    ? JSON.parse(Buffer.from(largeBobToken.token.split(".")[1], "base64url").toString())
    : {};
  check(
    "SFU tokens use room-only grants and per-call participant aliases",
    largeBobTokenResponse.ok &&
      largeAliceTokenResponse.ok &&
      largeBobKnock.ok &&
      largeKnockNotice?.userId === bob.id &&
      largeAdminAdmission.ok &&
      largeAdmissionNotice?.callId === largeGroupStart.callId &&
      largeBobToken.transport === "sfu" &&
      largeAliceToken.callEpoch === 2 &&
      largeBobToken.callEpoch === 3 &&
      largeEpoch?.callEpoch === 3 &&
      decodedGroupJwt.video?.room === `orbit-${largeGroupStart.callId}` &&
      decodedGroupJwt.video?.roomJoin === true &&
      decodedGroupJwt.sub !== String(bob.id) &&
      largeBobToken.mediaKeyWrap === largeGroupStart.wraps.find((item) => item.userId === bob.id).wrap
  );
  const serializedGroupJwt = JSON.stringify(decodedGroupJwt);
  check(
    "LiveKit room JWT carries no conversation key, call secret, or media-key wrap",
    !["conversationKey", "callSecret", "mediaKey", "mediaKeyWrap"].some((key) => Object.hasOwn(decodedGroupJwt, key)) &&
      typeof largeBobToken.mediaKeyWrap === "string" &&
      !serializedGroupJwt.includes(largeBobToken.mediaKeyWrap),
    serializedGroupJwt
  );
  const liveKitMediaEnabled = process.env.SMOKE_LIVEKIT_MEDIA === "1";
  let largeDaveToken = null;
  let largeErinToken = null;
  let largeBobCurrentToken = largeBobToken;
  let largeAliceCurrentToken = largeAliceToken;
  if (liveKitMediaEnabled) {
    const admitAndGetToken = async (member) => {
      const knock = await member.client("/api/calls/group/knock", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ callId: largeGroupStart.callId }),
      });
      const admission = await alice.client("/api/calls/group/admit", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ callId: largeGroupStart.callId, userId: member.id, admit: true }),
      });
      const tokenResponse = await member.client("/api/calls/group/token", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
      });
      if (!knock.ok || !admission.ok || !tokenResponse.ok) {
        throw new Error(`Could not admit ${member.username} for the LiveKit media probe.`);
      }
      return tokenResponse.json();
    };
    largeDaveToken = await admitAndGetToken(dave);
    largeErinToken = await admitAndGetToken(erin);
    const currentBobResponse = await bob.client("/api/calls/group/token", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
    });
    largeBobCurrentToken = await currentBobResponse.json();
    const currentAliceResponse = await alice.client("/api/calls/group/token", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
    });
    largeAliceCurrentToken = await currentAliceResponse.json();
    check(
      "four Orbit group members are admitted for the live media probe",
      currentAliceResponse.ok &&
        currentBobResponse.ok &&
        largeBobCurrentToken.callEpoch === 5 &&
        largeAliceCurrentToken.callEpoch === 5 &&
        largeDaveToken.callEpoch === 4 &&
        largeErinToken.callEpoch === 5
    );
  }
  let largeBobLeave;
  let largeBobLeaveEpoch;
  if (process.env.SMOKE_LIVEKIT_BROWSER === "1" || liveKitMediaEnabled) {
    if (!process.env.SMOKE_LIVEKIT_URL) {
      throw new Error("Set SMOKE_LIVEKIT_URL to a running LiveKit server for the browser probe.");
    }
    const leaveEpochPromise = once(aSock, "call:group-epoch");
    const csrfResponse = await bob.client("/api/csrf");
    const csrfData = await csrfResponse.json();
    let mediaProbe = null;
    if (liveKitMediaEnabled) {
      const callSecretWrap = largeGroupStart.wraps.find((item) => item.userId === bob.id).wrap;
      const callSecret = await OrbitCrypto.openWrapBlob(
        callSecretWrap,
        `orbit-call-key-v1:${largeGroupId}:${largeGroupStart.keyEpoch}:${largeGroupStart.callId}:1`,
        bob.identity.privateKeyB64
      );
      const conversationKey = OrbitCrypto.randomBytes(32);
      mediaProbe = {
        conversationId: largeGroupId,
        conversationEpoch: largeGroupStart.keyEpoch,
        callId: largeGroupStart.callId,
        callEpoch: largeAliceCurrentToken.callEpoch,
        conversationKeyB64: OrbitCrypto.bytesToB64(conversationKey),
        callSecretB64: OrbitCrypto.bytesToB64(callSecret),
      };
      callSecret.fill(0);
      conversationKey.fill(0);
    }
    const browserProbe = runLiveKitBrowserProbe({
      appUrl: BASE,
      serverUrl: largeAliceCurrentToken.serverUrl,
      aliceToken: largeAliceCurrentToken.token,
      bobToken: largeBobCurrentToken.token,
      bobCookie: bob.client.getCookie(),
      csrfToken: csrfData.csrfToken,
      callId: largeGroupStart.callId,
      daveToken: largeDaveToken?.token || null,
      erinToken: largeErinToken?.token || null,
      media: mediaProbe,
    });
    check(
      liveKitMediaEnabled
        ? "four Orbit group tokens join one live SFU room"
        : "two Orbit group tokens join one live SFU room",
      browserProbe.aliceRemotes.includes(browserProbe.bobIdentity) &&
        browserProbe.bobRemotes.includes(browserProbe.aliceIdentity)
    );
    check(
      "call surface supports named controls, modal focus, reduced motion, and both widths",
      browserProbe.callUi?.dialogNamed &&
        Object.values(browserProbe.callUi?.namedButtons || {}).every(Boolean) &&
        browserProbe.callUi?.liveStatusRegions >= 2 &&
        browserProbe.callUi?.tabFocusStayedInside &&
        browserProbe.callUi?.mobileDialogFits &&
        browserProbe.callUi?.desktopDialogCentered &&
        browserProbe.callUi?.reducedMotionApplied,
      JSON.stringify(browserProbe.callUi)
    );
    check(
      "Orbit leave ejects the connected member from the live SFU room",
      browserProbe.leaveStatus === 200 &&
        browserProbe.bobDisconnectedByServer &&
        !browserProbe.aliceRemotesAfterLeave.includes(browserProbe.bobIdentity),
      JSON.stringify({
        leaveStatus: browserProbe.leaveStatus,
        bobDisconnectedByServer: browserProbe.bobDisconnectedByServer,
        aliceRemotesAfterLeave: browserProbe.aliceRemotesAfterLeave,
        bobIdentity: browserProbe.bobIdentity,
      })
    );
    if (liveKitMediaEnabled) {
      check(
        "SFU forwards media that only the matching E2EE key can decode",
        browserProbe.media?.matchingVideoFrames > 0 &&
          browserProbe.media?.matchingVideoInboundBytes > 0 &&
          browserProbe.media?.matchingVideoInboundPackets > 0 &&
          browserProbe.media?.matchingAudioActive > 0 &&
          browserProbe.media?.matchingAudioInboundBytes > 0 &&
          browserProbe.media?.matchingAudioInboundPackets > 0 &&
          browserProbe.media?.wrongVideoFrames === 0 &&
          browserProbe.media?.wrongVideoInboundBytes > 0 &&
          browserProbe.media?.wrongVideoInboundPackets > 0 &&
          browserProbe.media?.wrongAudioActive === 0 &&
          browserProbe.media?.wrongAudioSamplesReceived === 0 &&
          browserProbe.media?.wrongAudioInboundBytes > 0 &&
          browserProbe.media?.wrongAudioInboundPackets > 0 &&
          browserProbe.media?.missingVideoFrames === 0 &&
          browserProbe.media?.missingVideoInboundBytes > 0 &&
          browserProbe.media?.missingVideoInboundPackets > 0 &&
          browserProbe.media?.missingAudioActive === 0 &&
          browserProbe.media?.missingAudioSamplesReceived === 0 &&
          browserProbe.media?.missingAudioInboundBytes > 0 &&
          browserProbe.media?.missingAudioInboundPackets > 0 &&
          browserProbe.media?.nextEpochVideoFrames > 0 &&
          browserProbe.media?.nextEpochAudioActive > 0 &&
          browserProbe.media?.nextEpochAudioSamplesReceived > 0 &&
          (!browserProbe.media?.staleTokenJoined ||
            (browserProbe.media?.staleTokenVideoFrames === 0 &&
              browserProbe.media?.staleTokenAudioActive === 0 &&
              browserProbe.media?.staleTokenAudioSamplesReceived === 0)),
        JSON.stringify(browserProbe.media)
      );
      check(
        "LiveKit drops replayed encrypted audio and video frames",
        browserProbe.media?.sfuReplayCheck?.injectedAudioFrames > 0 &&
          browserProbe.media?.sfuReplayCheck?.injectedVideoFrames > 0 &&
          browserProbe.media?.sfuReplayCheck?.decodedAudioFrames > 0 &&
          browserProbe.media?.sfuReplayCheck?.decodedVideoFrames > 0 &&
          browserProbe.media?.sfuReplayCheck?.duplicatePlaintextAudioFrames === 0 &&
          browserProbe.media?.sfuReplayCheck?.duplicatePlaintextVideoFrames === 0,
        JSON.stringify(browserProbe.media?.sfuReplayCheck)
      );
      check(
        "a removed member cannot decrypt new-epoch SFU media",
        !browserProbe.media?.staleTokenJoined ||
          (browserProbe.media?.staleTokenVideoFrames === 0 &&
            browserProbe.media?.staleTokenAudioActive === 0 &&
            browserProbe.media?.staleTokenAudioSamplesReceived === 0),
        browserProbe.media?.staleTokenJoined
          ? "stale room token rejoined, but the old key decoded no frames or audio"
          : `stale room token rejected: ${browserProbe.media?.staleTokenJoinError || "no error detail"}`
      );
    }
    largeBobLeave = { ok: browserProbe.leaveStatus === 200 };
    largeBobLeaveEpoch = await Promise.race([leaveEpochPromise, wait(3000).then(() => null)]);
  } else {
    const largeBobLeaveEpochPromise = once(aSock, "call:group-epoch");
    largeBobLeave = await bob.client("/api/calls/group/leave", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: largeGroupStart.callId }),
    });
    largeBobLeaveEpoch = await Promise.race([largeBobLeaveEpochPromise, wait(3000).then(() => null)]);
  }
  const expectedLeaveEpoch = liveKitMediaEnabled ? 6 : 4;
  const largeAliceAfterLeaveResponse = await alice.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  const largeAliceAfterLeave = await largeAliceAfterLeaveResponse.json();
  const largeBobRejoinWithoutAdmission = await bob.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  check(
    "SFU member leave advances the call epoch and requires fresh admission",
    largeBobLeave.ok &&
      largeBobLeaveEpoch?.callEpoch === expectedLeaveEpoch &&
      largeBobLeaveEpoch?.leftUserId === bob.id &&
      largeAliceAfterLeaveResponse.ok &&
      largeAliceAfterLeave.callEpoch === expectedLeaveEpoch &&
      largeBobRejoinWithoutAdmission.status === 403
  );
  const outsiderLargeToken = await carol.client("/api/calls/group/token", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, conversationId: largeGroupId }),
  });
  check("an outside account cannot receive a five-person room token", outsiderLargeToken.status === 404);
  const largeNonAdminMute = await bob.client("/api/calls/group/mute", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId, muted: true }),
  });
  check("only group moderators can request SFU mute", largeNonAdminMute.status === 404);
  const largeEnd = await alice.client("/api/calls/group/end", {
    method: "POST",
    headers: json,
    body: JSON.stringify({ callId: largeGroupStart.callId }),
  });
  check("group owner can end an SFU room", largeEnd.ok);

  const aliceAttention = await new Promise((resolve) =>
    aSock.emit(
      "attention:visibility",
      {
        visibleTo: [bob.id],
        allowCallsFrom: [bob.id],
      },
      resolve
    )
  );
  const bobAttentionClosed = await new Promise((resolve) =>
    bSock.emit(
      "attention:visibility",
      {
        visibleTo: [alice.id],
        allowCallsFrom: [],
      },
      resolve
    )
  );
  check("private attention policies validate and acknowledge", aliceAttention?.ok && bobAttentionClosed?.ok);

  // Presence: carol's connect/disconnect re-triggers an emission bob can observe.
  const presencePromise = new Promise((resolve) => bSock.once("presence", resolve));
  const cSock = io(BASE, { extraHeaders: { Cookie: carol.client.getCookie(), Origin: BASE }, transports: ["polling"] });
  trackSmokeSocket(cSock);
  await once(cSock, "connect");
  const presence = await Promise.race([presencePromise, wait(3000).then(() => null)]);
  check(
    "presence shows alice online to bob",
    Array.isArray(presence) && presence.some((p) => Number(p.userId) === alice.id),
    JSON.stringify(presence)
  );

  const joined = await new Promise((resolve) => bSock.emit("join-conversation", conversationId, resolve));
  check("bob join-conversation", joined && joined.ok, JSON.stringify(joined));

  const rejected = await new Promise((resolve) => cSock.emit("join-conversation", conversationId, resolve));
  check("carol join rejected", rejected && rejected.error, JSON.stringify(rejected));
  const rejectedSend = await new Promise((resolve) =>
    cSock.emit("send-message", { conversationId, body: "intrude" }, resolve)
  );
  check("carol send rejected", rejectedSend && rejectedSend.error, JSON.stringify(rejectedSend));
  const outsiderCallStart = await signedCallStart(carol, alice, conversationId, "audio");
  const rejectedCallStart = await new Promise((resolve) => cSock.emit("call:start", outsiderCallStart, resolve));
  check("non-member cannot start a call", !!rejectedCallStart?.error, JSON.stringify(rejectedCallStart));

  const ringBlockedCall = await new Promise((resolve) =>
    signedCallStart(alice, bob, conversationId, "audio").then((payload) => aSock.emit("call:start", payload, resolve))
  );
  check(
    "recipient ring call policy blocks the caller",
    /not accepting calls/i.test(ringBlockedCall?.error || ""),
    JSON.stringify(ringBlockedCall)
  );
  const bobAttentionOpen = await new Promise((resolve) =>
    bSock.emit(
      "attention:visibility",
      {
        visibleTo: [alice.id],
        allowCallsFrom: [alice.id],
      },
      resolve
    )
  );
  check("recipient can update the allowed call list", bobAttentionOpen?.ok);

  const bobFocusKnock = await new Promise((resolve) =>
    bSock.emit(
      "attention:visibility",
      {
        visibleTo: [alice.id],
        allowCallsFrom: [],
        knockCallsFrom: [alice.id],
      },
      resolve
    )
  );
  check("Focus allows a quiet Knock request without ring-through", bobFocusKnock?.ok);
  const focusIncomingPromise = once(bSock, "call:incoming");
  const focusStartPayload = await signedCallStart(alice, bob, conversationId, "audio");
  const focusStart = await new Promise((resolve) => aSock.emit("call:start", focusStartPayload, resolve));
  const focusIncoming = await Promise.race([focusIncomingPromise, wait(3000).then(() => null)]);
  check("Focus call becomes a quiet request", focusStart?.ok && focusStart.knock && focusIncoming?.knock === true);
  const focusDeclinePromise = once(aSock, "call:ended");
  const focusDecline = await new Promise((resolve) =>
    bSock.emit("call:decline", { callId: focusStart.callId }, resolve)
  );
  const focusEnded = await Promise.race([focusDeclinePromise, wait(3000).then(() => null)]);
  check("callee decline ends a quiet call", focusDecline?.ok && focusEnded?.callId === focusStart.callId);

  const bobAttentionRestored = await new Promise((resolve) =>
    bSock.emit(
      "attention:visibility",
      {
        visibleTo: [alice.id],
        allowCallsFrom: [alice.id],
        knockCallsFrom: [],
      },
      resolve
    )
  );
  check("recipient restores normal call ring-through", bobAttentionRestored?.ok);

  const incomingCallPromise = once(bSock, "call:incoming");
  const validStart = await signedCallStart(alice, bob, conversationId, "audio");
  const callStarted = await new Promise((resolve) => aSock.emit("call:start", validStart, resolve));
  check(
    "one-to-one voice call starts",
    callStarted?.ok && /^[a-f0-9]{32}$/.test(callStarted.callId),
    JSON.stringify(callStarted)
  );
  const callId = callStarted?.callId || "invalid-call-id";
  const incomingCall = await Promise.race([incomingCallPromise, wait(3000).then(() => null)]);
  const incomingAuth = incomingCall && {
    callId: incomingCall.callId,
    conversationId: incomingCall.conversationId,
    mode: incomingCall.mode,
    keyEpoch: incomingCall.keyEpoch,
    callEpoch: incomingCall.callEpoch,
    mediaKeyWrap: incomingCall.mediaKeyWrap,
    nonce: incomingCall.nonce,
    fromUserId: incomingCall.fromUserId,
    toUserId: incomingCall.toUserId,
  };
  check(
    "recipient receives authenticated incoming call",
    incomingCall?.callId === callId &&
      incomingCall?.mode === "audio" &&
      (await OrbitCrypto.verifyDetached(
        alice.signing.publicKeyB64,
        OrbitCallCore.canonicalCallStart(incomingAuth),
        incomingCall.signature
      )),
    JSON.stringify(incomingCall)
  );
  const glareStartPayload = await signedCallStart(bob, alice, conversationId, "audio");
  const glareAck = await new Promise((resolve) => bSock.emit("call:start", glareStartPayload, resolve));
  check(
    "simultaneous calls merge into the existing invitation",
    glareAck?.ok && glareAck.glare && glareAck.callId === callId
  );
  const acceptedCallPromise = once(aSock, "call:accepted");
  const callAccepted = await new Promise((resolve) => bSock.emit("call:accept", { callId }, resolve));
  check("recipient can accept the call", callAccepted?.ok, JSON.stringify(callAccepted));
  const acceptedCall = await Promise.race([acceptedCallPromise, wait(3000).then(() => null)]);
  check("caller is notified when call is accepted", acceptedCall?.callId === callId, JSON.stringify(acceptedCall));
  const connectedCallAck = await new Promise((resolve) => aSock.emit("call:connected", { callId }, resolve));
  check("connected media clears the setup timeout", connectedCallAck?.ok, JSON.stringify(connectedCallAck));

  const unauthorizedSignal = await signedCallSignal(carol, alice, callId, conversationId, 1, {
    description: { type: "offer", sdp: "v=0\\r\\n" },
  });
  const unauthorizedCallSignal = await new Promise((resolve) => cSock.emit("call:signal", unauthorizedSignal, resolve));
  check(
    "non-member cannot signal a call",
    /not part/i.test(unauthorizedCallSignal?.error || ""),
    JSON.stringify(unauthorizedCallSignal)
  );

  const receivedCallSignalPromise = once(bSock, "call:signal");
  const offerSignal = { description: { type: "offer", sdp: "v=0\\r\\n" } };
  const signedOffer = await signedCallSignal(alice, bob, callId, conversationId, 1, offerSignal);
  const signalAck = await new Promise((resolve) => aSock.emit("call:signal", signedOffer, resolve));
  const receivedCallSignal = await Promise.race([receivedCallSignalPromise, wait(3000).then(() => null)]);
  check(
    "bounded WebRTC offer is relayed to the other participant",
    signalAck?.ok &&
      receivedCallSignal?.auth?.signal?.description?.sdp === offerSignal.description.sdp &&
      (await OrbitCrypto.verifyDetached(
        alice.signing.publicKeyB64,
        OrbitCallCore.canonicalCallSignal(receivedCallSignal.auth),
        receivedCallSignal.signature
      )),
    JSON.stringify(receivedCallSignal)
  );

  const receivedPresenterStartPromise = once(bSock, "call:signal");
  const presenterStart = await signedCallSignal(alice, bob, callId, conversationId, 2, { screenShare: true });
  const presenterStartAck = await new Promise((resolve) => aSock.emit("call:signal", presenterStart, resolve));
  const presenterStartRelay = await Promise.race([receivedPresenterStartPromise, wait(3000).then(() => null)]);
  check(
    "signed screen-share state is relayed to the other participant",
    presenterStartAck?.ok && presenterStartRelay?.auth?.signal?.screenShare === true,
    JSON.stringify(presenterStartRelay)
  );
  const receivedPresenterStopPromise = once(bSock, "call:signal");
  const presenterStop = await signedCallSignal(alice, bob, callId, conversationId, 3, { screenShare: false });
  const presenterStopAck = await new Promise((resolve) => aSock.emit("call:signal", presenterStop, resolve));
  const presenterStopRelay = await Promise.race([receivedPresenterStopPromise, wait(3000).then(() => null)]);
  check(
    "signed screen-share stop state is relayed to the other participant",
    presenterStopAck?.ok && presenterStopRelay?.auth?.signal?.screenShare === false,
    JSON.stringify(presenterStopRelay)
  );

  let replayForwarded = false;
  bSock.once("call:signal", () => {
    replayForwarded = true;
  });
  const replayedSignal = await new Promise((resolve) => aSock.emit("call:signal", signedOffer, resolve));
  await wait(100);
  check(
    "replayed call signaling is idempotently acknowledged and not forwarded",
    replayedSignal?.ok && replayedSignal?.duplicate && !replayForwarded
  );

  const forgedSignal = {
    ...signedOffer,
    auth: {
      ...signedOffer.auth,
      signal: { description: { ...signedOffer.auth.signal.description, sdp: "v=0 forged" } },
    },
  };
  const forgedSignalAck = await new Promise((resolve) => aSock.emit("call:signal", forgedSignal, resolve));
  check(
    "forged call signaling is rejected by the identity signature",
    /signature/i.test(forgedSignalAck?.error || ""),
    JSON.stringify(forgedSignalAck)
  );

  const oversizedSignal = await signedCallSignal(alice, bob, callId, conversationId, 4, {
    description: { type: "offer", sdp: "x".repeat(80_001) },
  });
  const invalidSignal = await new Promise((resolve) => aSock.emit("call:signal", oversizedSignal, resolve));
  check("oversized WebRTC signaling payload is refused", !!invalidSignal?.error, JSON.stringify(invalidSignal));
  const callEndedPromise = once(bSock, "call:ended");
  const callEndedAck = await new Promise((resolve) => aSock.emit("call:end", { callId }, resolve));
  const callEnded = await Promise.race([callEndedPromise, wait(3000).then(() => null)]);
  check(
    "either participant can end a call",
    callEndedAck?.ok && callEnded?.reason === "completed",
    JSON.stringify(callEnded)
  );

  const cancelledIncomingPromise = once(bSock, "call:incoming");
  const secondStart = await signedCallStart(alice, bob, conversationId, "video");
  const secondCall = await new Promise((resolve) => aSock.emit("call:start", secondStart, resolve));
  const cancelledIncoming = await Promise.race([cancelledIncomingPromise, wait(3000).then(() => null)]);
  const cancelledCallPromise = once(bSock, "call:ended");
  const cancelAck = await new Promise((resolve) => aSock.emit("call:cancel", { callId: secondCall?.callId }, resolve));
  const cancelledCall = await Promise.race([cancelledCallPromise, wait(3000).then(() => null)]);
  check(
    "caller can cancel a ringing video call",
    secondCall?.ok && cancelledIncoming?.mode === "video" && cancelAck?.ok && cancelledCall?.reason === "cancelled",
    JSON.stringify(cancelledCall)
  );
  cSock.disconnect();

  const received = new Promise((resolve) => bSock.once("new-message", resolve));
  await wait(200);
  const ack = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId, body: "hello bob" }, resolve)
  );
  check("alice send-message ack", ack && ack.ok, JSON.stringify(ack));
  const msg = await received;
  check(
    "bob received new-message",
    msg?.body === "hello bob" && msg?.username === "testalice",
    JSON.stringify(msg?.body)
  );

  const empty = await new Promise((resolve) => aSock.emit("send-message", { conversationId, body: "   " }, resolve));
  check("empty body rejected", !!(empty && empty.error));
  const huge = await new Promise((resolve) =>
    aSock.emit("send-message", { conversationId, body: "x".repeat(4001) }, resolve)
  );
  check("oversized body rejected", !!(huge && huge.error));

  let rejects = 0;
  for (let i = 0; i < 40; i++) {
    const r = await new Promise((resolve) =>
      aSock.emit("send-message", { conversationId, body: `flood ${i}` }, resolve)
    );
    if (r && r.error) rejects++;
  }
  check("socket rate limit kicks in", rejects >= 8, `rejected=${rejects}/40`);

  // Seed enough history for pagination directly in the disposable DB.
  if (dataDir) {
    const { DatabaseSync } = require("node:sqlite");
    const seedDb = new DatabaseSync(path.join(dataDir, "orbit.sqlite"));
    seedDb.exec("PRAGMA busy_timeout = 5000");
    const current = seedDb.prepare("SELECT COUNT(*) c FROM messages").get().c;
    const insert = seedDb.prepare("INSERT INTO messages(conversation_id,sender_id,body) VALUES(?,?,?)");
    for (let i = current; i < 230; i++) insert.run(conversationId, alice.id, `seed ${i}`);
    seedDb.close();
  }
  const page1 = await (await alice.client(`/api/conversations/${conversationId}/messages`)).json();
  check(
    "page1 returns 100 messages with hasMore",
    page1.messages?.length === 100 && page1.hasMore === true && page1.nextBefore > 0,
    `n=${page1.messages?.length} hasMore=${page1.hasMore} next=${page1.nextBefore}`
  );
  const page2 = await (
    await alice.client(`/api/conversations/${conversationId}/messages?before=${page1.nextBefore}`)
  ).json();
  check(
    "page2 returns older messages",
    page2.messages?.length > 0 && page2.messages.every((m) => m.id < page1.nextBefore),
    `n=${page2.messages?.length}`
  );
  check(
    "pagination pages interleave correctly",
    Math.max(...page2.messages.map((m) => m.id)) < Math.min(...page1.messages.map((m) => m.id))
  );
  const afterPage1 = await (await alice.client(`/api/conversations/${conversationId}/messages?after=0`)).json();
  check(
    "forward cursor returns the first missed page in ascending order",
    afterPage1.messages?.length === 100 &&
      afterPage1.hasMore === true &&
      afterPage1.nextAfter > 0 &&
      afterPage1.messages.every((message, index, rows) => index === 0 || rows[index - 1].id < message.id),
    `n=${afterPage1.messages?.length} next=${afterPage1.nextAfter}`
  );
  const afterPage2 = await (
    await alice.client(`/api/conversations/${conversationId}/messages?after=${afterPage1.nextAfter}`)
  ).json();
  check(
    "forward cursor continues without gaps or duplicates",
    afterPage2.messages?.length === 100 &&
      afterPage2.messages.every((message) => message.id > afterPage1.nextAfter) &&
      afterPage2.messages[0].id > afterPage1.messages[afterPage1.messages.length - 1].id,
    `n=${afterPage2.messages?.length}`
  );
  const conflictingCursor = await alice.client(
    `/api/conversations/${conversationId}/messages?before=${page1.nextBefore}&after=0`
  );
  check("forward and backward cursors cannot be combined", conflictingCursor.status === 400);

  const anon = io(BASE, { transports: ["polling"] });
  trackSmokeSocket(anon);
  const err = await once(anon, "connect_error");
  check("anonymous socket refused", !!err);
  anon.disconnect();

  aSock.disconnect();
  bSock.disconnect();
  await wait(200);

  if (!EXTERNAL_BASE) {
    const restartHearthStart = await signedGroupCallStart(alice, [bob], groupId, "audio", { hearth: true });
    const restartHearthResponse = await alice.client("/api/calls/group/start", {
      method: "POST",
      headers: json,
      body: JSON.stringify(restartHearthStart),
    });
    const restartHearthTokenResponse = await alice.client("/api/calls/group/token", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: restartHearthStart.callId, conversationId: groupId }),
    });
    const hearthBeforeRestartResponse = await alice.client(`/api/hearth/${groupId}`);
    const hearthBeforeRestart = await hearthBeforeRestartResponse.json();
    const hearthWasActive = restartHearthResponse.ok && restartHearthTokenResponse.ok && hearthBeforeRestart.active;
    await stopServer(server);
    server = startServer();
    await waitForServer();
    const hearthAfterRestartResponse = await alice.client(`/api/hearth/${groupId}`);
    const hearthAfterRestart = await hearthAfterRestartResponse.json();
    check(
      "server restart closes ephemeral Hearth sessions and preserves signed-in access",
      hearthWasActive &&
        hearthAfterRestartResponse.ok &&
        !hearthAfterRestart.active &&
        hearthAfterRestart.participants.length === 0 &&
        hearthAfterRestart.invitation === null,
      JSON.stringify({
        activeBeforeRestart: hearthBeforeRestart.active,
        participantCountBeforeRestart: hearthBeforeRestart.participants.length,
        activeAfterRestart: hearthAfterRestart.active,
        participantCountAfterRestart: hearthAfterRestart.participants.length,
      })
    );

    const membershipHearthStart = await signedGroupCallStart(alice, [bob], groupId, "audio", { hearth: true });
    const membershipHearthResponse = await alice.client("/api/calls/group/start", {
      method: "POST",
      headers: json,
      body: JSON.stringify(membershipHearthStart),
    });
    const membershipHearthTokenResponse = await alice.client("/api/calls/group/token", {
      method: "POST",
      headers: json,
      body: JSON.stringify({ callId: membershipHearthStart.callId, conversationId: groupId }),
    });
    const removeHearthMemberResponse = await alice.client(`/api/groups/${groupId}/members/${bob.id}`, {
      method: "DELETE",
    });
    const removeHearthMember = await removeHearthMemberResponse.json();
    const hearthAfterMembershipResponse = await alice.client(`/api/hearth/${groupId}`);
    const hearthAfterMembership = await hearthAfterMembershipResponse.json();
    check(
      "Hearth closes when group membership rotates the encryption key",
      membershipHearthResponse.ok &&
        membershipHearthTokenResponse.ok &&
        removeHearthMemberResponse.ok &&
        removeHearthMember.rotationRequired &&
        hearthAfterMembershipResponse.ok &&
        !hearthAfterMembership.active &&
        hearthAfterMembership.invitation === null
    );
  }
}

(async () => {
  try {
    await run();
    if (fail.length) {
      console.error(`\n${fail.length} FAILURES`);
      process.exitCode = 1;
    } else console.log("\nALL SMOKE TESTS PASSED");
  } catch (error) {
    console.error("Smoke test crashed:", error);
    process.exitCode = 1;
  } finally {
    for (const socket of smokeSockets) socket.disconnect();
    await stopServer(server);
    if (localCallTurnRelay) {
      await stopServer(localCallTurnRelay.child);
      fs.rmSync(localCallTurnRelay.relayDirectory, { recursive: true, force: true });
      localCallTurnRelay = null;
    }
    for (const dir of [dataDir, uploadDir]) {
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    }
  }
})();
