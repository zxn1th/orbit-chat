require("dotenv").config();
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const http = require("http");
const helmet = require("helmet");
const session = require("express-session");
const SQLiteSessionStore = require("./session-store");
const bcrypt = require("bcryptjs");
const { rateLimit } = require("express-rate-limit");
const { Server } = require("socket.io");
const webPush = require("web-push");
const { AccessToken, RoomServiceClient } = require("livekit-server-sdk");
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} = require("@simplewebauthn/server");
const { db, run, get, all } = require("./database");
const logger = require("./logger");
const { verifyCredentials, hashPassword } = require("./auth");
const { sendMessagePushes, sendDigestPushes, sendCallPushes, DIGEST_INTERVAL_MS } = require("./notification-delivery");
const OrbitCallCore = require("./public/orbit-call-core.js");
const OrbitCryptoCore = require("./public/orbit-crypto-core.js");
const {
  originGuard, csrfProtection, issueCsrfToken, safeEqualString,
  normalizeOrigin, createConcurrencyGuard
} = require("./security");

const app = express();
app.disable("x-powered-by");
const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 1e6,
  cors: { origin: process.env.APP_ORIGIN || false, credentials: true }
});

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";
if (isProduction && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
  throw new Error("Set SESSION_SECRET to a random value at least 32 characters long in production.");
}
const SESSION_SECRET = process.env.SESSION_SECRET || "dev-only-secret-change-before-deploy-0123456789";
const vapidPublicKey = String(process.env.VAPID_PUBLIC_KEY || "").trim();
const vapidPrivateKey = String(process.env.VAPID_PRIVATE_KEY || "").trim();
const vapidSubject = String(process.env.VAPID_SUBJECT || "").trim();
const hasAnyVapidSetting = Boolean(vapidPublicKey || vapidPrivateKey || vapidSubject);
if (hasAnyVapidSetting && !(vapidPublicKey && vapidPrivateKey && /^(mailto:|https:\/\/)/.test(vapidSubject))) {
  throw new Error("Web Push needs VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY and an HTTPS or mailto: VAPID_SUBJECT.");
}
const pushEnabled = Boolean(vapidPublicKey && vapidPrivateKey && vapidSubject);
if (pushEnabled) webPush.setVapidDetails(vapidSubject, vapidPublicKey, vapidPrivateKey);
// Used only to correlate abuse events without retaining raw IP addresses.
const AUDIT_HASH_KEY = process.env.AUDIT_HASH_KEY || SESSION_SECRET;
if (isProduction && process.env.AUDIT_HASH_KEY && process.env.AUDIT_HASH_KEY.length < 32) {
  throw new Error("AUDIT_HASH_KEY must be at least 32 characters when set.");
}
const uploadDir = path.isAbsolute(process.env.UPLOAD_DIR || "")
  ? process.env.UPLOAD_DIR
  : path.join(__dirname, process.env.UPLOAD_DIR || "private-uploads");
// Encrypted attachment blobs (ciphertext only) live in a subdirectory so the
// legacy plaintext upload folder is never touched by the new system.
const attachmentsDir = path.join(uploadDir, "attachments");
fs.mkdirSync(attachmentsDir, { recursive: true });

// ---------------------------------------------------------------------------
// Attachment transfer configuration. Everything here is infrastructure
// configuration, not an arbitrary per-file application limit: the client may
// upload any file that disks, browser memory and network can sustain.
// ---------------------------------------------------------------------------
const MB = 1024 * 1024, GB = 1024 * MB;
function envNumber(name, fallback, min, max) {
  const parsed = Number(process.env[name]);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}
const attachmentConfig = {
  // 16 MB default client chunk size; server accepts chunks up to this cap.
  chunkMaxBytes: envNumber("ATTACHMENT_MAX_CHUNK_MB", 64, 1, 1024) * MB,
  minChunkBytes: 64 * 1024,
  maxChunkCount: 100_000,
  // Incomplete (pending) transfers are cleaned up this long after creation.
  staleHours: envNumber("ATTACHMENT_STALE_HOURS", 72, 1, 24 * 30),
  // Total disk budget for encrypted attachment storage (infrastructure limit).
  capBytes: envNumber("ATTACHMENT_TOTAL_CAP_GB", 50, 0.1, 1_000_000) * GB,
  // Keep this much of the disk free for the database and OS.
  minFreeBytes: envNumber("ATTACHMENT_MIN_FREE_GB", 5, 0, 1_000_000) * GB
};

// --- Registration policy ---------------------------------------------------
const REGISTRATION_MODES = new Set(["open", "invite", "closed"]);
const registrationMode = String(process.env.REGISTRATION_MODE || "open").trim().toLowerCase();
if (!REGISTRATION_MODES.has(registrationMode)) {
  throw new Error('REGISTRATION_MODE must be "open", "invite" or "closed".');
}
const registrationInviteCode = String(process.env.REGISTRATION_INVITE_CODE || "");
if (registrationMode === "invite" && (registrationInviteCode.length < 16 || registrationInviteCode.length > 128)) {
  throw new Error("REGISTRATION_MODE=invite requires REGISTRATION_INVITE_CODE of 16–128 characters.");
}
const registrationMaxAccounts = envNumber("REGISTRATION_MAX_ACCOUNTS", 0, 0, 10_000_000);

// WebRTC signaling never carries media. TURN credentials are minted per
// request and expire quickly when Coturn's REST shared-secret mode is used.
const callStunUrls = String(process.env.CALL_STUN_URLS || "stun:stun.l.google.com:19302")
  .split(",").map(value => value.trim()).filter(Boolean);
const callTurnUrls = String(process.env.CALL_TURN_URLS || "")
  .split(",").map(value => value.trim()).filter(Boolean);
const callTurnSharedSecret = String(process.env.CALL_TURN_SHARED_SECRET || "");
if (callTurnUrls.length && callTurnSharedSecret.length < 32) {
  throw new Error("CALL_TURN_URLS requires a CALL_TURN_SHARED_SECRET of at least 32 characters.");
}
const livekitUrl = String(process.env.LIVEKIT_URL || "").trim().replace(/\/$/, "");
const livekitApiKey = String(process.env.LIVEKIT_API_KEY || "").trim();
const livekitApiSecret = String(process.env.LIVEKIT_API_SECRET || "").trim();
const livekitConfigured = Boolean(livekitUrl && livekitApiKey && livekitApiSecret);
if (Boolean(livekitUrl || livekitApiKey || livekitApiSecret) && !livekitConfigured) {
  throw new Error("Group calls need LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET together.");
}
if (livekitConfigured && !/^wss?:\/\//i.test(livekitUrl)) {
  throw new Error("LIVEKIT_URL must be a ws:// or wss:// URL.");
}
const livekitRoomService = livekitConfigured
  ? new RoomServiceClient(livekitUrl.replace(/^wss:/i, "https:").replace(/^ws:/i, "http:"), livekitApiKey, livekitApiSecret)
  : null;

// --- Bounded attachment upload concurrency ---------------------------------
const attachmentConcurrency = {
  global: envNumber("ATTACHMENT_GLOBAL_CONCURRENCY", 8, 1, 256),
  perUser: envNumber("ATTACHMENT_PER_USER_CONCURRENCY", 3, 1, 64),
  maxPendingPerUser: envNumber("ATTACHMENT_MAX_PENDING_PER_USER", 25, 1, 10_000)
};
// Approximate ciphertext overhead per chunk: 4-byte index + 12-byte nonce +
// 16-byte AES-GCM tag.
const CHUNK_OVERHEAD = 32;
// Tracked storage accounting (bytes stored as encrypted chunks). Recomputed
// from disk at startup; updated in memory as chunks arrive and are removed.
let attachmentBytesUsed = 0;
async function recomputeAttachmentBytes() {
  let total = 0;
  const entries = await fs.promises.readdir(attachmentsDir, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    let usage;
    try { usage = await fs.promises.readdir(path.join(attachmentsDir, entry.name)); } catch { continue; }
    for (const file of usage) {
      try {
        total += (await fs.promises.stat(path.join(attachmentsDir, entry.name, file))).size;
      } catch { /* file may vanish between readdir and stat */ }
    }
  }
  return total;
}
async function ensureStorageCapacity(plaintextBytes, chunkCount) {
  const projected = attachmentBytesUsed + plaintextBytes + chunkCount * CHUNK_OVERHEAD;
  if (projected > attachmentConfig.capBytes) {
    const err = new Error("Attachment storage quota is full. An administrator must free disk space.");
    err.status = 507; err.expose = true;
    throw err;
  }
  try {
    const stats = await fs.promises.statfs(attachmentsDir);
    if (stats.bavail * stats.bsize < attachmentConfig.minFreeBytes + plaintextBytes) {
      const err = new Error("Server disk space is insufficient for this transfer.");
      err.status = 507; err.expose = true;
      throw err;
    }
  } catch (e) { if (e.expose) throw e; /* statfs unavailable: quota check only */ }
}
function attachmentPath(attachmentId, chunkIndex) {
  return path.join(attachmentsDir, path.basename(attachmentId), String(chunkIndex));
}
// Removes an attachment's chunk directory and its database rows, subtracting
// the directory's on-disk byte total from tracked storage usage.
async function deleteAttachmentStorage(attachmentId) {
  await run("DELETE FROM attachment_chunks WHERE attachment_id=?", [attachmentId]);
  const dir = path.join(attachmentsDir, path.basename(attachmentId));
  let removed = 0;
  let files = [];
  try { files = await fs.promises.readdir(dir); } catch { files = []; }
  for (const file of files) {
    try { removed += (await fs.promises.stat(path.join(dir, file))).size; } catch { /* vanished mid-scan */ }
  }
  await fs.promises.rm(dir, { recursive: true, force: true });
  attachmentBytesUsed = Math.max(0, attachmentBytesUsed - removed);
}
// Sweeps pending attachments whose clients never completed them, plus
// orphan directories with no matching database rows (e.g. after a crash).
async function sweepStaleAttachments() {
  try {
    const stale = await all(`SELECT a.id,(SELECT COUNT(*) FROM attachment_chunks c WHERE c.attachment_id=a.id) AS chunk_files
      FROM attachments a WHERE a.status='pending' AND a.expires_at < CURRENT_TIMESTAMP`);
    for (const row of stale) {
      try {
        await fs.promises.rm(path.join(attachmentsDir, path.basename(row.id)), { recursive: true, force: true });
      } catch {
        continue;
      }
      await run("DELETE FROM attachments WHERE id=?", [row.id]);
    }
    const directories = await fs.promises.readdir(attachmentsDir, { withFileTypes: true }).catch(() => []);
    for (const entry of directories) {
      if (!entry.isDirectory()) continue;
      const known = await get("SELECT id FROM attachments WHERE id=?", [entry.name]);
      if (!known) await fs.promises.rm(path.join(attachmentsDir, entry.name), { recursive: true, force: true }).catch(() => {});
    }
    attachmentBytesUsed = await recomputeAttachmentBytes();
    if (stale.length) logger.info("attachment_stale_swept", { count: stale.length });
  } catch (error) {
    logger.error("attachment_sweep_failed", { error });
  }
}

// Never trust X-Forwarded-* by default. A directly exposed instance (or a
// proxy that does not strip a client-supplied header) would otherwise let any
// caller choose req.ip and bypass every IP-keyed rate limit. Set TRUST_PROXY
// explicitly to the exact number of trusted hops in front of this process.
//
// On Render, TLS terminates at the platform edge and Node receives plain HTTP.
// Without trusting that first hop, req.secure is false in production and
// express-session refuses to set the Secure session cookie, breaking CSRF/session
// bootstrapping. Default to one trusted hop on Render when TRUST_PROXY is unset;
// operators can still override it explicitly (including 0/false).
const renderProxyDefault = process.env.RENDER ? 1 : false;
const trustProxyEnv = process.env.TRUST_PROXY;
app.set("trust proxy",
  trustProxyEnv !== undefined
    ? (Number.isInteger(Number(trustProxyEnv)) ? Number(trustProxyEnv) : trustProxyEnv)
    : renderProxyDefault);
if (isProduction && app.get("trust proxy") === false) {
  logger.warn("trust_proxy_unset_in_production", {
    hint: "Set TRUST_PROXY to the number of trusted reverse-proxy hops when running behind HTTPS termination; secure session cookies require req.secure."
  });
}
app.use(logger.requestMiddleware);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      // Socket.IO is served from this origin (/socket.io/socket.io.js); no CDN
      // is loaded by the application.
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "blob:"],
      mediaSrc: ["'self'", "blob:"],
      connectSrc: ["'self'", "ws:", "wss:"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: isProduction ? [] : null
    }
  },
  referrerPolicy: { policy: "no-referrer" },
  crossOriginResourcePolicy: { policy: "same-origin" }
}));
app.use(express.json({ limit: "32kb" }));
app.use(express.urlencoded({ extended: false, limit: "8kb" }));

const sessionMiddleware = session({
  store: new SQLiteSessionStore(),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  name: "orbit.sid",
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: isProduction,
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
// CSRF and Origin checks protect every state-changing HTTP route, including
// login, registration and logout. GET/HEAD/OPTIONS pass through.
app.use(originGuard);
app.use(csrfProtection);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: envNumber("AUTH_RATE_LIMIT", 30, 1, 10_000),
  standardHeaders: true,
  legacyHeaders: false
});
const uploadLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const callIceLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });
const groupCallLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });
const attentionBlobLimiter = rateLimit({ windowMs:15 * 60 * 1000, limit:60, standardHeaders:true, legacyHeaders:false });
const pushSubscriptionLimiter = rateLimit({ windowMs:60 * 60 * 1000, limit:20, standardHeaders:true, legacyHeaders:false });
const registrationLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: envNumber("REGISTRATION_PER_IP_PER_HOUR", 5, 1, 1000),
  standardHeaders: true,
  legacyHeaders: false
});

function asyncRoute(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}
function currentUser(req) { return req.session?.user || null; }
function destroySession(req) {
  return new Promise(resolve => {
    if (!req.session) return resolve();
    req.session.destroy(() => resolve());
  });
}
function clientIpHash(req) {
  const address = String(req.ip || req.socket?.remoteAddress || "");
  return crypto.createHmac("sha256", AUDIT_HASH_KEY).update(address).digest("hex").slice(0, 32);
}
// Records account lifecycle events without usernames, passwords, tokens or
// raw IP addresses. Failures are logged but never break the user request.
function auditAccount(event, userId, req) {
  try {
    run("INSERT INTO account_audit(user_id,event,request_id,ip_hash) VALUES(?,?,?,?)",
      [Number.isInteger(userId) ? userId : null, event, req?.id || null, req ? clientIpHash(req) : null]);
  } catch (error) {
    logger.error("audit_write_failed", { requestId: req?.id, event, error });
  }
}
// ORBIT_SECURITY_PATCH_V1: Re-check account status on every protected HTTP request.
async function requireAuth(req, res, next) {
  const sessionUser = currentUser(req);
  if (!sessionUser) return res.status(401).json({ error: "Please sign in." });
  try {
    const user = get("SELECT id,username,display_name,role,status FROM users WHERE id=? AND status='approved' AND account_deleted_at IS NULL", [sessionUser.id]);
    if (!user) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: "This account is no longer active. Please sign in again." });
    }
    req.session.user = cleanUser(user);
    if (req.session.deviceId) {
      await run("UPDATE devices SET last_seen_at=CURRENT_TIMESTAMP WHERE device_id=? AND user_id=?", [req.session.deviceId, user.id]);
    }
    next();
  } catch (error) { next(error); }
}
function recordDeviceSession(req, userId, label = "This browser") {
  const deviceId = crypto.randomUUID();
  req.session.deviceId = deviceId;
  run("INSERT INTO devices(device_id,user_id,session_id,label) VALUES(?,?,?,?)",
    [deviceId, userId, req.sessionID, String(label || "This browser").trim().slice(0, 48) || "This browser"]);
  return deviceId;
}
function cleanDeviceLabel(value, fallback = "This browser") {
  const label = String(value || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 48);
  return label || fallback;
}
function requireAdmin(req, res, next) {
  // ORBIT_PRODUCTION: re-check the signed-in account's role against the database,
  // not only the value cached inside the session cookie.
  const sessionId = currentUser(req)?.id;
  if (!Number.isInteger(sessionId)) return res.status(403).json({ error: "Admin access required." });
  const user = get("SELECT id,role FROM users WHERE id=? AND status='approved' AND account_deleted_at IS NULL", [sessionId]);
  if (!user || user.role !== "admin") return res.status(403).json({ error: "Admin access required." });
  next();
}
async function isMember(conversationId, userId) {
  return !!(await get("SELECT 1 FROM memberships WHERE conversation_id=? AND user_id=?", [conversationId, userId]));
}
function isMemberSync(conversationId, userId) {
  return Boolean(get("SELECT 1 FROM memberships WHERE conversation_id=? AND user_id=?", [conversationId, userId]));
}
function groupRole(conversationId, userId) {
  return get("SELECT role FROM conversation_group_roles WHERE conversation_id=? AND user_id=?", [conversationId, userId])?.role || null;
}
function isGroupAdmin(conversationId, userId) {
  return ["owner", "admin"].includes(groupRole(conversationId, userId));
}
async function approvedUserById(id) {
  return get("SELECT id,username,display_name,role,status FROM users WHERE id=? AND status='approved' AND account_deleted_at IS NULL", [id]);
}
function cleanUser(u) { return { id: u.id, username: u.username, displayName: u.display_name || u.username, role: u.role, status: u.status }; }
function safeFileName(name) {
  return path.basename(name).replace(/[^\w.\- ()]/g, "_").slice(0, 140) || "attachment";
}
const onlineUsers = new Map();
const attentionVisibilityBySocket = new Map();
const attentionCallAccessBySocket = new Map();
const attentionCallKnockBySocket = new Map();
const attentionPolicyTimes = new Map();
const activeCalls = new Map();
const activeGroupCalls = new Map();
const activeCallByUser = new Map();
function finishCall(call, reason) {
  if (!call || !activeCalls.has(call.id)) return false;
  clearTimeout(call.timeout);
  clearTimeout(call.reconnectTimeout);
  activeCalls.delete(call.id);
  if (activeCallByUser.get(call.callerId) === call.id) activeCallByUser.delete(call.callerId);
  if (activeCallByUser.get(call.calleeId) === call.id) activeCallByUser.delete(call.calleeId);
  const normalizedReason = ({ ended:"completed", disconnected:"network" })[reason] || reason;
  const event = { callId: call.id, reason: OrbitCallCore.END_REASONS.has(normalizedReason) ? normalizedReason : "failed" };
  io.to(`user:${call.callerId}`).emit("call:ended", event);
  io.to(`user:${call.calleeId}`).emit("call:ended", event);
  return true;
}
function finishGroupCall(call, reason) {
  if (!call || !activeGroupCalls.has(call.id)) return false;
  clearTimeout(call.timeout);
  clearTimeout(call.emptyTimeout);
  activeGroupCalls.delete(call.id);
  if (call.transport === "sfu" && livekitRoomService) {
    livekitRoomService.listParticipants(`orbit-${call.id}`).then(participants =>
      Promise.allSettled(participants.map(participant =>
        livekitRoomService.removeParticipant(`orbit-${call.id}`, participant.identity)
      ))
    ).catch(() => {});
  }
  const event = { callId:call.id, reason:String(reason || "completed").slice(0, 32) };
  for (const memberId of call.memberIds) io.to(`user:${memberId}`).emit("call:group-ended", event);
  if (call.hearth) io.to(`conversation:${call.conversationId}`).emit("hearth:presence", {
    conversationId:call.conversationId, participants:[]
  });
  return true;
}
function findHearthCall(conversationId) {
  return [...activeGroupCalls.values()].find(call => call.hearth && call.conversationId === Number(conversationId)) || null;
}
function finishGroupCallsForConversation(conversationId, reason = "key-rotated") {
  for (const call of [...activeGroupCalls.values()]) {
    if (call.conversationId === Number(conversationId)) finishGroupCall(call, reason);
  }
}
function hearthPresence(call) {
  const ids = [...(call?.participants || [])];
  const users = ids.length
    ? all(`SELECT id,COALESCE(display_name,username) AS name FROM users WHERE id IN (${ids.map(() => "?").join(",")})`, ids)
    : [];
  const byId = new Map(users.map(user => [Number(user.id), String(user.name || "Group member").slice(0, 48)]));
  return {
    conversationId:Number(call?.conversationId),
    participants:ids.map(userId => ({ userId, name:byId.get(userId) || "Group member" })),
  };
}
function hearthInvitation(call) {
  return {
    callId:call.id,
    conversationId:call.conversationId,
    mode:"audio",
    keyEpoch:call.keyEpoch,
    callEpoch:call.callEpoch,
    fromUserId:call.creatorId,
    transport:call.transport,
    wraps:[...call.wraps].map(([userId, wrap]) => ({ userId, wrap })),
    creatorWrap:call.creatorWrap,
    signature:call.signature,
    hearth:true,
  };
}
function emitHearthPresence(call) {
  if (!call?.hearth) return;
  io.to(`conversation:${call.conversationId}`).emit("hearth:presence", hearthPresence(call));
}
function callInvitation(call, knock = call.knock) {
  return {
    callId:call.id, conversationId:call.conversationId, mode:call.mode,
    keyEpoch:call.keyEpoch, callEpoch:call.callEpoch, mediaKeyWrap:call.mediaKeyWrap,
    nonce:call.nonce, fromUserId:call.callerId, toUserId:call.calleeId,
    signature:call.startSignature,
    knock:Boolean(knock),
  };
}
function emitIncomingCall(socketId, call, knock = call.knock) {
  io.to(socketId).emit("call:incoming", callInvitation(call, knock));
}
function validCallId(value) {
  return typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
}
async function verifyCallSignature(userId, canonicalMessage, signature) {
  if (typeof signature !== "string" || signature.length < 80 || signature.length > 100) return false;
  const account = await get("SELECT signature_public_key FROM account_keys WHERE user_id=?", [Number(userId)]);
  if (!account?.signature_public_key) return false;
  return OrbitCryptoCore.verifyDetached(account.signature_public_key, canonicalMessage, signature);
}
function sanitizeCallSignal(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  if (Object.keys(payload).length !== 1) return null;
  if (typeof payload.reaction === "string" && ["👍", "❤️", "😂", "👏"].includes(payload.reaction)) {
    return { reaction:payload.reaction };
  }
  if (typeof payload.screenShare === "boolean" && Object.keys(payload).length === 1) {
    return { screenShare:payload.screenShare };
  }
  if (payload.renegotiate === true && Object.keys(payload).length === 1) return { renegotiate:true };
  if (payload.chat && typeof payload.chat === "object" && !Array.isArray(payload.chat)) {
    const { messageId, ciphertext } = payload.chat;
    if (Object.keys(payload.chat).some(key => !["messageId", "ciphertext"].includes(key)) ||
        typeof messageId !== "string" || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(messageId) ||
        typeof ciphertext !== "string" || !ciphertext.startsWith("e2:v2:") || ciphertext.length > 16_000) return null;
    return { chat:{ messageId, ciphertext } };
  }
  if (payload.description && typeof payload.description === "object" && !Array.isArray(payload.description)) {
    const { type, sdp } = payload.description;
    if (!["offer", "answer"].includes(type) || typeof sdp !== "string" || !sdp.length || sdp.length > 80_000) return null;
    if (Object.keys(payload.description).some(key => !["type", "sdp"].includes(key))) return null;
    return { description: { type, sdp } };
  }
  const candidate = payload.candidate;
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) return null;
  if (Object.keys(candidate).some(key => !["candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"].includes(key))) return null;
  if (typeof candidate.candidate !== "string" || candidate.candidate.length > 4096) return null;
  if (candidate.sdpMid !== null && candidate.sdpMid !== undefined && (typeof candidate.sdpMid !== "string" || candidate.sdpMid.length > 128)) return null;
  if (candidate.sdpMLineIndex !== null && candidate.sdpMLineIndex !== undefined && (!Number.isInteger(candidate.sdpMLineIndex) || candidate.sdpMLineIndex < 0 || candidate.sdpMLineIndex > 255)) return null;
  if (candidate.usernameFragment !== null && candidate.usernameFragment !== undefined && (typeof candidate.usernameFragment !== "string" || candidate.usernameFragment.length > 256)) return null;
  return { candidate: {
    candidate: candidate.candidate,
    ...(candidate.sdpMid == null ? {} : { sdpMid: candidate.sdpMid }),
    ...(candidate.sdpMLineIndex == null ? {} : { sdpMLineIndex: candidate.sdpMLineIndex }),
    ...(candidate.usernameFragment == null ? {} : { usernameFragment: candidate.usernameFragment })
  } };
}
async function emitPresence() {
  try {
    const activeIds = [...onlineUsers.entries()].filter(([, sockets]) => sockets.size > 0).map(([id]) => Number(id));
    if (!activeIds.length) return;
    const activeSet = new Set(activeIds);
    // Two shared queries for all viewers instead of one query pair per viewer.
    const preferenceRows = await all("SELECT user_id,online_visibility FROM user_preferences");
    const visibilityByUser = new Map(preferenceRows.map(row => [Number(row.user_id), row.online_visibility]));
    const dmPairRows = await all(`
      SELECT a.user_id AS left_id, b.user_id AS right_id
      FROM memberships a
      JOIN memberships b ON b.conversation_id=a.conversation_id AND b.user_id<a.user_id
      JOIN conversations c ON c.id=a.conversation_id
      WHERE c.type='dm'`);
    const dmPeersByUser = new Map();
    for (const { left_id, right_id } of dmPairRows) {
      if (!dmPeersByUser.has(left_id)) dmPeersByUser.set(left_id, new Set());
      if (!dmPeersByUser.has(right_id)) dmPeersByUser.set(right_id, new Set());
      dmPeersByUser.get(left_id).add(right_id);
      dmPeersByUser.get(right_id).add(left_id);
    }
    const visibleByViewer = new Map();
    for (const viewerId of activeSet) {
      const sharedDmPeers = dmPeersByUser.get(viewerId) || new Set();
      for (const targetId of activeSet) {
        if (targetId === viewerId) continue;
        const visibility = visibilityByUser.get(targetId) || "everyone";
        if (visibility === "nobody") continue;
        if (visibility === "conversations" && !sharedDmPeers.has(targetId)) continue;
        const targetSockets = onlineUsers.get(String(targetId)) || new Set();
        const attentionStates = [...targetSockets]
          .map(socketId => attentionVisibilityBySocket.get(socketId))
          .filter(value => value instanceof Set);
        if (attentionStates.length && attentionStates.some(viewers => !viewers.has(viewerId))) continue;
        if (!visibleByViewer.has(targetId)) visibleByViewer.set(targetId, new Set());
        visibleByViewer.get(targetId).add(viewerId);
      }
    }
    for (const viewerId of activeSet) {
      const visible = [...(visibleByViewer.get(viewerId) || new Set())]
        .sort((a, b) => a - b)
        .map(userId => ({ userId, online: true }));
      io.to(`user:${viewerId}`).emit("presence", visible);
    }
  } catch (error) {
    logger.error("presence_update_failed", { error });
  }
}

// HTTP routes revalidate on every request, but a socket that is already in a
// user/conversation room keeps receiving broadcasts until it is disconnected.
// Revoke real-time access the moment an account is deleted or rejected.
function disconnectUserSockets(userId) {
  const id = Number(userId);
  let disconnected = 0;
  for (const socket of io.sockets.sockets.values()) {
    if (Number(socket.user?.id) !== id) continue;
    socket.disconnect(true);
    disconnected++;
  }
  if (onlineUsers.delete(String(id))) emitPresence().catch(() => {});
  return disconnected;
}

function validPushEndpoint(value) {
  try {
    const url = new URL(String(value || ""));
    if (url.protocol !== "https:" || url.username || url.password || url.port && url.port !== "443") return false;
    const host = url.hostname.toLowerCase();
    return /(^|\.)fcm\.googleapis\.com$/.test(host) ||
      /(^|\.)push\.services\.mozilla\.com$/.test(host) ||
      /(^|\.)push\.apple\.com$/.test(host);
  } catch { return false; }
}

async function notifyPushRecipients(message, notificationKind = "message") {
  if (!pushEnabled || !message) return;
  try {
    const recipients = await all("SELECT user_id FROM memberships WHERE conversation_id=? AND user_id!=?", [
      Number(message.conversation_id), Number(message.sender_id)
    ]);
    const userIds = recipients.map(row => Number(row.user_id));
    if (!userIds.length) return;
    const subscriptions = await all(`SELECT id,subscription_json FROM push_subscriptions
      WHERE user_id IN (${userIds.map(() => "?").join(",")})`, userIds);
    await Promise.all(subscriptions.map(async row => {
      try {
        const subscription = JSON.parse(row.subscription_json);
        const [result] = await sendMessagePushes(webPush, [subscription], {
          conversation_id:message.conversation_id, sender_id:message.sender_id,
          notificationKind:notificationKind === "knock" ? "knock" : "message"
        });
        if (result.status === "fulfilled" && result.value === false) {
          await run("DELETE FROM push_subscriptions WHERE id=?", [row.id]);
        } else if (result.status === "rejected") {
          logger.warn("web_push_delivery_failed", { statusCode:Number(result.reason?.statusCode) || null });
        }
      } catch (error) {
        logger.warn("web_push_delivery_failed", { statusCode:Number(error?.statusCode) || null });
      }
    }));
  } catch (error) {
    logger.warn("web_push_dispatch_failed", { statusCode:Number(error?.statusCode) || null });
  }
}

async function notifyPushCall(userId, call) {
  if (!pushEnabled) return false;
  try {
    const rows = await all("SELECT id,subscription_json FROM push_subscriptions WHERE user_id=?", [Number(userId)]);
    if (!rows.length) return false;
    await Promise.all(rows.map(async row => {
      try {
        const subscription = JSON.parse(row.subscription_json);
        const [result] = await sendCallPushes(webPush, [subscription], call);
        if (result.status === "fulfilled" && result.value === false) {
          await run("DELETE FROM push_subscriptions WHERE id=?", [row.id]);
        } else if (result.status === "rejected") {
          logger.warn("web_push_call_delivery_failed", { statusCode:Number(result.reason?.statusCode) || null });
        }
      } catch (error) {
        logger.warn("web_push_call_delivery_failed", { statusCode:Number(error?.statusCode) || null });
      }
    }));
    return true;
  } catch (error) {
    logger.warn("web_push_call_dispatch_failed", { statusCode:Number(error?.statusCode) || null });
    return false;
  }
}

async function deliverDueDigestTicks() {
  if (!pushEnabled) return;
  const now = Date.now();
  const due = await all("SELECT id,subscription_json FROM push_subscriptions WHERE next_digest_at_ms<=? LIMIT 500", [now]);
  await Promise.all(due.map(async row => {
    try {
      const subscription = JSON.parse(row.subscription_json);
      const [result] = await sendDigestPushes(webPush, [subscription]);
      if (result.status === "fulfilled" && result.value === false) {
        await run("DELETE FROM push_subscriptions WHERE id=?", [row.id]);
      } else {
        await run("UPDATE push_subscriptions SET next_digest_at_ms=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", [now + DIGEST_INTERVAL_MS,row.id]);
      }
    } catch (error) {
      logger.warn("web_push_digest_failed", { statusCode:Number(error?.statusCode) || null });
      await run("UPDATE push_subscriptions SET next_digest_at_ms=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", [now + DIGEST_INTERVAL_MS,row.id]);
    }
  }));
}
if (pushEnabled) setInterval(() => deliverDueDigestTicks().catch(error => {
  logger.warn("web_push_digest_scheduler_failed", { statusCode:Number(error?.statusCode) || null });
}), 60_000).unref();

app.use("/api", (req, res, next) => { res.setHeader("Cache-Control", "no-store"); next(); });
app.get("/api/health", (req, res) => res.json({ ok: true }));
app.get("/api/csrf", (req, res) => {
  res.json({ csrfToken: issueCsrfToken(req.session) });
});
app.get("/api/config", (req, res) => {
  res.json({
    registration: {
      mode: registrationMode,
      inviteRequired: registrationMode === "invite",
      enabled: registrationMode !== "closed"
    }
  });
});
app.get("/api/calls/ice-servers", requireAuth, callIceLimiter, (req, res) => {
  const iceServers = [];
  if (callStunUrls.length) iceServers.push({ urls: callStunUrls });
  if (callTurnUrls.length) {
    const expiresAt = Math.floor(Date.now() / 1000) + 10 * 60;
    const username = `${expiresAt}:${req.session.user.id}`;
    const credential = crypto.createHmac("sha1", callTurnSharedSecret).update(username).digest("base64");
    iceServers.push({ urls: callTurnUrls, username, credential });
  }
  res.json({ iceServers });
});
app.get("/api/hearth/:conversationId", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.conversationId);
  const userId = Number(req.session.user.id);
  const conversation = Number.isSafeInteger(conversationId) && conversationId > 0
    ? await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId])
    : null;
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, userId))) {
    return res.status(404).json({ error:"Hearth is only available to current group members." });
  }
  const call = findHearthCall(conversationId);
  if (call && Number(conversation.current_key_epoch || 0) !== Number(call.keyEpoch)) {
    finishGroupCall(call, "key-rotated");
    return res.json({ conversationId, active:false, participants:[], invitation:null });
  }
  res.json({
    conversationId,
    active:Boolean(call),
    participants:call ? hearthPresence(call).participants : [],
    invitation:call ? hearthInvitation(call) : null,
  });
}));
app.post("/api/calls/group/start", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const { callId, conversationId, mode, keyEpoch, fromUserId, wraps, signature } = req.body || {};
  const hearth = req.body?.hearth === true;
  const creatorWrap = hearth ? String(req.body?.creatorWrap || "") : null;
  const start = { callId, conversationId, mode, keyEpoch, fromUserId, wraps, ...(hearth ? { creatorWrap } : {}) };
  let canonical;
  try { canonical = OrbitCallCore.canonicalGroupCallStart(start); }
  catch { return res.status(400).json({ error:"The encrypted group invitation is invalid." }); }
  if (Number(fromUserId) !== Number(req.session.user.id)) return res.status(403).json({ error:"Group call identity is invalid." });
  const conversation = await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [Number(conversationId)]);
  if (!conversation || conversation.type !== "group" || !(await isMember(Number(conversationId), req.session.user.id))) {
    return res.status(404).json({ error:"Group conversation not found." });
  }
  if (Number(conversation.current_key_epoch || 0) !== Number(keyEpoch)) return res.status(409).json({ error:"The group encryption key changed. Refresh and start again." });
  if (hearth && (!/^cw:v1:/.test(creatorWrap) || creatorWrap.length > 4096)) {
    return res.status(400).json({ error:"Hearth needs an encrypted room key for the room creator." });
  }
  const memberIds = (await all("SELECT user_id FROM memberships WHERE conversation_id=? ORDER BY user_id", [Number(conversationId)])).map(row => Number(row.user_id));
  if (memberIds.length < 2 || memberIds.length > 25) return res.status(409).json({ error:"Group calls support 2–25 members." });
  const transport = memberIds.length <= 4 ? "mesh" : "sfu";
  if (transport === "sfu" && !livekitConfigured) return res.status(503).json({ error:"Groups over four people need this server's LiveKit SFU settings." });
  const expectedRecipients = memberIds.filter(id => id !== Number(fromUserId));
  const receivedRecipients = wraps.map(item => Number(item.userId)).sort((a,b) => a-b);
  if (JSON.stringify(receivedRecipients) !== JSON.stringify(expectedRecipients.slice().sort((a,b) => a-b)) ||
      expectedRecipients.some(id => !wraps.find(item => Number(item.userId) === id && /^cw:v1:/.test(item.wrap)))) {
    return res.status(400).json({ error:"The group call key must be wrapped to every current member." });
  }
  if (!await verifyCallSignature(fromUserId, canonical, signature)) return res.status(403).json({ error:"Group call identity signature could not be verified." });
  const existing = activeGroupCalls.get(callId);
  if (existing) return res.json({ ok:true, callId:existing.id, duplicate:true });
  const existingHearth = hearth ? findHearthCall(Number(conversationId)) : null;
  if (existingHearth) {
    if (Number(existingHearth.keyEpoch) !== Number(keyEpoch)) {
      finishGroupCall(existingHearth, "key-rotated");
    } else {
      if (activeCallByUser.has(Number(fromUserId)) || [...activeGroupCalls.values()].some(call => call.participants.has(Number(fromUserId)))) {
        return res.status(409).json({ error:"Leave your current call before joining this Hearth." });
      }
      return res.json({ ok:true, existing:true, invitation:hearthInvitation(existingHearth) });
    }
  }
  if (activeCallByUser.has(Number(fromUserId)) || activeCalls.has(callId) ||
      [...activeGroupCalls.values()].some(call => (call.creatorId === Number(fromUserId) && !call.hearth) || call.participants.has(Number(fromUserId)))) {
    return res.status(409).json({ error:"You are already in a call." });
  }
  const call = {
    id:callId, conversationId:Number(conversationId), mode, keyEpoch:Number(keyEpoch), creatorId:Number(fromUserId),
    transport, hearth, creatorWrap, signature,
    memberIds, wraps:new Map(wraps.map(item => [Number(item.userId), item.wrap])),
    participants:new Set(), pendingKnocks:new Map(), approvedKnocks:new Set(), callEpoch:1, createdAt:Date.now(), timeout:null,
    groupSignalSequence:new Map(), groupSignalSignatures:new Map()
  };
  activeGroupCalls.set(call.id, call);
  call.timeout = setTimeout(() => finishGroupCall(call, "expired"), hearth ? 24 * 60 * 60_000 : 4 * 60 * 60_000);
  call.timeout.unref();
  call.emptyTimeout = setTimeout(() => finishGroupCall(call, "expired"), 30_000);
  call.emptyTimeout.unref();
  const invitation = { callId:call.id, conversationId:call.conversationId, mode:call.mode,
    keyEpoch:call.keyEpoch, callEpoch:call.callEpoch, fromUserId:call.creatorId, transport, wraps, signature, hearth };
  if (!hearth) for (const memberId of memberIds) if (memberId !== call.creatorId) io.to(`user:${memberId}`).emit("call:group-incoming", invitation);
  res.json({ ok:true, callId:call.id, invited:hearth ? 0 : memberIds.length - 1, transport, hearth });
}));
app.post("/api/calls/group/knock", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const userId = Number(req.session.user.id);
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  if (!call || !call.memberIds.includes(userId) || !call.wraps.has(userId) ||
      !(await isMember(call.conversationId, userId))) {
    return res.status(404).json({ error:"This group call is no longer available." });
  }
  if (call.participants.has(userId) || call.creatorId === userId || await isGroupAdmin(call.conversationId, userId)) {
    return res.json({ ok:true, admitted:true });
  }
  if (call.approvedKnocks.has(userId)) return res.json({ ok:true, admitted:true });
  const pendingAt = Date.now();
  call.pendingKnocks.set(userId, pendingAt);
  const user = await get("SELECT COALESCE(display_name,username) AS name FROM users WHERE id=?", [userId]);
  for (const participantId of call.participants) {
    if (participantId === call.creatorId || await isGroupAdmin(call.conversationId, participantId)) {
      io.to(`user:${participantId}`).emit("call:group-knock", {
        callId, userId, name:String(user?.name || "Group member").slice(0, 48), requestedAt:pendingAt
      });
    }
  }
  res.json({ ok:true, pending:true });
}));
app.post("/api/calls/group/admit", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const userId = Number(req.body?.userId);
  const admit = req.body?.admit !== false;
  const moderatorId = Number(req.session.user.id);
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  const requestedAt = call?.pendingKnocks?.get(userId);
  if (!call || !(call.creatorId === moderatorId || await isGroupAdmin(call.conversationId, moderatorId)) ||
      !requestedAt || Date.now() - requestedAt > 120_000 || !call.memberIds.includes(userId) ||
      !(await isMember(call.conversationId, userId))) {
    return res.status(404).json({ error:"This group call request is no longer available." });
  }
  call.pendingKnocks.delete(userId);
  if (admit) call.approvedKnocks.add(userId);
  io.to(`user:${userId}`).emit(admit ? "call:group-admitted" : "call:group-knock-declined", { callId });
  res.json({ ok:true, admitted:admit });
}));
app.post("/api/calls/group/token", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const conversationId = Number(req.body?.conversationId);
  const userId = Number(req.session.user.id);
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  if (!call || call.conversationId !== conversationId || !call.memberIds.includes(userId) ||
      userId !== call.creatorId && !call.wraps.has(userId) || !(await isMember(conversationId, userId))) {
    return res.status(404).json({ error:"This group call is no longer available." });
  }
  const conversation = await get("SELECT current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || Number(conversation.current_key_epoch || 0) !== call.keyEpoch) {
    finishGroupCall(call, "key-rotated");
    return res.status(409).json({ error:"Group membership or its encryption key changed. Start a new call." });
  }
  const isModerator = userId === call.creatorId || await isGroupAdmin(conversationId, userId);
  if (!isModerator && !call.participants.has(userId) && !call.approvedKnocks.has(userId) && !call.hearth) {
    return res.status(403).json({ error:"Knock and wait for a group admin to admit you." });
  }
  call.approvedKnocks.delete(userId);
  call.pendingKnocks.delete(userId);
  if (!call.participants.has(userId)) {
    if ([...activeGroupCalls.values()].some(other => other.id !== call.id && other.participants.has(userId))) {
      return res.status(409).json({ error:"Leave your current group call before joining Hearth." });
    }
    if (call.participants.size >= 25) return res.status(409).json({ error:"This call already has 25 participants." });
    clearTimeout(call.emptyTimeout);
    call.participants.add(userId);
    call.callEpoch++;
    for (const participantId of call.participants) {
      if (participantId !== userId) io.to(`user:${participantId}`).emit("call:group-epoch", {
        callId, callEpoch:call.callEpoch, userId
      });
    }
  }
  const roster = await all(`SELECT u.id,u.username,u.display_name FROM memberships m JOIN users u ON u.id=m.user_id
    WHERE m.conversation_id=? ORDER BY u.id`, [call.conversationId]);
  const participants = roster.map(member => ({ userId:Number(member.id),
    identity:`p${crypto.createHmac("sha256", SESSION_SECRET).update(`${call.id}:${member.id}`).digest("hex").slice(0, 30)}`,
    name:String(member.display_name || member.username).slice(0, 48) }));
  for (const [knockerId, requestedAt] of call.pendingKnocks) {
    if (Date.now() - requestedAt > 120_000) call.pendingKnocks.delete(knockerId);
  }
  const pendingKnockIds = isModerator ? [...call.pendingKnocks.keys()] : [];
  const pendingKnocks = pendingKnockIds.length
    ? (await all(`SELECT id,COALESCE(display_name,username) AS name FROM users WHERE id IN (${pendingKnockIds.map(() => "?").join(",")})`, pendingKnockIds))
      .map(member => ({ userId:Number(member.id), name:String(member.name || "Group member").slice(0, 48), requestedAt:call.pendingKnocks.get(Number(member.id)) }))
    : [];
  const shared = { transport:call.transport, callEpoch:call.callEpoch, mediaKeyWrap:userId === call.creatorId ? null : call.wraps.get(userId),
    creatorId:call.creatorId, mode:call.mode, keyEpoch:call.keyEpoch, participants:[...call.participants], pendingKnocks };
  if (call.hearth && userId === call.creatorId) shared.mediaKeyWrap = call.creatorWrap;
  if (call.hearth) emitHearthPresence(call);
  if (call.transport === "mesh") return res.json(shared);
  if (!livekitConfigured) return res.status(503).json({ error:"The LiveKit SFU is not configured." });
  const identity = participants.find(member => member.userId === userId)?.identity;
  const token = new AccessToken(livekitApiKey, livekitApiSecret, { identity, ttl:"5m" });
  token.addGrant({ roomJoin:true, room:`orbit-${call.id}`, canPublish:true, canSubscribe:true, canPublishData:true });
  res.json({ serverUrl:livekitUrl, token:await token.toJwt(), callEpoch:call.callEpoch,
    mediaKeyWrap:userId === call.creatorId ? (call.hearth ? call.creatorWrap : null) : call.wraps.get(userId), creatorId:call.creatorId,
    mode:call.mode, keyEpoch:call.keyEpoch, participants, pendingKnocks, transport:call.transport });
}));
app.post("/api/calls/group/leave", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  const userId = Number(req.session.user.id);
  if (!call || call.memberIds.includes(userId) === false) return res.json({ ok:true, duplicate:true });
  call.pendingKnocks.delete(userId);
  call.approvedKnocks.delete(userId);
  if (call.participants.delete(userId)) {
    if (call.transport === "sfu" && livekitRoomService) {
      const identity = `p${crypto.createHmac("sha256", SESSION_SECRET).update(`${call.id}:${userId}`).digest("hex").slice(0, 30)}`;
      await livekitRoomService.removeParticipant(`orbit-${call.id}`, identity).catch(() => {});
    }
    call.callEpoch++;
    for (const participantId of call.participants) io.to(`user:${participantId}`).emit("call:group-epoch", {
      callId, callEpoch:call.callEpoch, leftUserId:userId
    });
    if (call.hearth) {
      clearTimeout(call.emptyTimeout);
      call.emptyTimeout = null;
    } else if (!call.participants.size) {
      clearTimeout(call.emptyTimeout);
      call.emptyTimeout = setTimeout(() => finishGroupCall(call, "completed"), 30_000);
      call.emptyTimeout.unref();
    }
    emitHearthPresence(call);
  }
  res.json({ ok:true });
}));
app.post("/api/calls/group/end", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  const userId = Number(req.session.user.id);
  if (!call || !(call.creatorId === userId || await isGroupAdmin(call.conversationId, userId))) {
    return res.status(404).json({ error:"This group call is not available to end." });
  }
  finishGroupCall(call, "completed");
  res.json({ ok:true });
}));
app.post("/api/calls/group/mute", requireAuth, groupCallLimiter, asyncRoute(async (req, res) => {
  const callId = String(req.body?.callId || "");
  const call = validCallId(callId) ? activeGroupCalls.get(callId) : null;
  const userId = Number(req.session.user.id);
  if (!call || !(call.creatorId === userId || isGroupAdmin(call.conversationId, userId)) || !livekitRoomService) {
    return res.status(404).json({ error:"Group mute is not available to this account." });
  }
  const muted = req.body?.muted !== false;
  const participants = await livekitRoomService.listParticipants(`orbit-${call.id}`);
  const operations = participants.filter(participant =>
    call.memberIds.some(memberId => participant.identity === `p${crypto.createHmac("sha256", SESSION_SECRET).update(`${call.id}:${memberId}`).digest("hex").slice(0, 30)}`) &&
    participant.identity !== `p${crypto.createHmac("sha256", SESSION_SECRET).update(`${call.id}:${userId}`).digest("hex").slice(0, 30)}`
  ).flatMap(participant => (participant.tracks || []).filter(track => Number(track.type) === 0 && Boolean(track.sid))
    .map(track => livekitRoomService.mutePublishedTrack(`orbit-${call.id}`, participant.identity, track.sid, muted)));
  const results = await Promise.allSettled(operations);
  res.json({ ok:true, muted, tracksChanged:results.filter(result => result.status === "fulfilled").length });
}));
app.get("/api/me", asyncRoute(async (req, res) => {
  const sessionUser = currentUser(req);
  if (!sessionUser) return res.json({ user: null, csrfToken: issueCsrfToken(req.session) });
  const user = await approvedUserById(sessionUser.id);
  if (!user) {
    await destroySession(req);
    return res.status(401).json({ user: null, error: "This account is no longer active. Please sign in again." });
  }
  req.session.user = cleanUser(user);
  res.json({ user: cleanUser(user), csrfToken: issueCsrfToken(req.session) });
}));

app.get("/api/settings", requireAuth, asyncRoute(async (req, res) => {
  await run("INSERT OR IGNORE INTO user_preferences(user_id) VALUES(?)", [req.session.user.id]);
  const prefs = await get("SELECT online_visibility,typing_visibility FROM user_preferences WHERE user_id=?", [req.session.user.id]);
  res.json({
    onlineVisibility: prefs?.online_visibility || "everyone",
    typingVisibility: prefs?.typing_visibility || "everyone"
  });
}));

app.patch("/api/settings", requireAuth, asyncRoute(async (req, res) => {
  const onlineVisibility = String(req.body.onlineVisibility || "");
  const typingVisibility = String(req.body.typingVisibility || "");
  if (!["everyone", "conversations", "nobody"].includes(onlineVisibility)) return res.status(400).json({ error: "Invalid online visibility setting." });
  if (!["everyone", "nobody"].includes(typingVisibility)) return res.status(400).json({ error: "Invalid typing visibility setting." });
  await run(`INSERT INTO user_preferences(user_id,online_visibility,typing_visibility,updated_at)
    VALUES(?,?,?,CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET online_visibility=excluded.online_visibility,
      typing_visibility=excluded.typing_visibility,updated_at=CURRENT_TIMESTAMP`,
    [req.session.user.id, onlineVisibility, typingVisibility]);
  await emitPresence();
  res.json({ ok: true, onlineVisibility, typingVisibility });
}));

app.get("/api/attention/settings", requireAuth, attentionBlobLimiter, asyncRoute(async (req, res) => {
  const row = await get("SELECT encrypted_blob,updated_at FROM attention_settings WHERE user_id=?", [req.session.user.id]);
  res.json({ ciphertext:row?.encrypted_blob || null, updatedAt:row?.updated_at || null });
}));

app.put("/api/attention/settings", requireAuth, attentionBlobLimiter, asyncRoute(async (req, res) => {
  const ciphertext = req.body?.ciphertext;
  if (typeof ciphertext !== "string" || ciphertext.length > 24_000 || !/^oa:v1:[A-Za-z0-9+/=]+$/.test(ciphertext)) {
    return res.status(400).json({ error:"Private Orbit settings must be a valid encrypted account blob." });
  }
  await run(`INSERT INTO attention_settings(user_id,encrypted_blob,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET encrypted_blob=excluded.encrypted_blob,updated_at=CURRENT_TIMESTAMP`,
    [req.session.user.id,ciphertext]);
  res.json({ ok:true, updatedAt:(await get("SELECT updated_at FROM attention_settings WHERE user_id=?", [req.session.user.id]))?.updated_at || null });
}));

app.get("/api/push/config", requireAuth, pushSubscriptionLimiter, asyncRoute(async (req, res) => {
  const subscribed = req.session.deviceId
    ? Boolean(await get("SELECT 1 FROM push_subscriptions WHERE device_id=? AND user_id=?", [req.session.deviceId,req.session.user.id]))
    : false;
  res.json({ enabled:pushEnabled, publicKey:pushEnabled ? vapidPublicKey : null, subscribed });
}));

app.post("/api/push/subscriptions", requireAuth, pushSubscriptionLimiter, asyncRoute(async (req, res) => {
  if (!pushEnabled) return res.status(503).json({ error:"Web Push is not configured on this Orbit server." });
  if (!req.session.deviceId) return res.status(409).json({ error:"Sign in again before enabling notifications on this device." });
  const source = req.body?.subscription;
  const endpoint = typeof source?.endpoint === "string" ? source.endpoint : "";
  const p256dh = source?.keys?.p256dh;
  const auth = source?.keys?.auth;
  if (!validPushEndpoint(endpoint) || typeof p256dh !== "string" || !/^[A-Za-z0-9_-]{80,100}$/.test(p256dh) ||
      typeof auth !== "string" || !/^[A-Za-z0-9_-]{20,40}$/.test(auth)) {
    return res.status(400).json({ error:"This browser returned an invalid push subscription." });
  }
  const existing = await get("SELECT user_id FROM push_subscriptions WHERE endpoint=?", [endpoint]);
  if (existing && Number(existing.user_id) !== Number(req.session.user.id)) {
    return res.status(409).json({ error:"This browser subscription is still linked to another account. Sign out there first." });
  }
  const count = Number((await get("SELECT COUNT(*) AS count FROM push_subscriptions WHERE user_id=?", [req.session.user.id]))?.count || 0);
  if (!existing && count >= 10) return res.status(409).json({ error:"This account already has notifications on ten devices. Remove an older device first." });
  const subscription = JSON.stringify({ endpoint, keys:{ p256dh, auth } });
  await run(`INSERT INTO push_subscriptions(user_id,device_id,endpoint,subscription_json,next_digest_at_ms)
    VALUES(?,?,?,?,?)
    ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,device_id=excluded.device_id,
      subscription_json=excluded.subscription_json,next_digest_at_ms=excluded.next_digest_at_ms,updated_at=CURRENT_TIMESTAMP`,
    [req.session.user.id,req.session.deviceId,endpoint,subscription,Date.now() + DIGEST_INTERVAL_MS]);
  res.status(201).json({ ok:true });
}));

app.delete("/api/push/subscriptions", requireAuth, pushSubscriptionLimiter, asyncRoute(async (req, res) => {
  if (req.session.deviceId) {
    await run("DELETE FROM push_subscriptions WHERE device_id=? AND user_id=?", [req.session.deviceId,req.session.user.id]);
  } else {
    await run("DELETE FROM push_subscriptions WHERE user_id=?", [req.session.user.id]);
  }
  res.json({ ok:true });
}));

// A user-facing view of metadata already held by this server. This endpoint
// deliberately returns counts and byte sizes only, never message bodies,
// ciphertext blobs, attachment manifests, session tokens, or key material.
app.get("/api/privacy/footprint", requireAuth, asyncRoute(async (req, res) => {
  const userId = Number(req.session.user.id);
  const account = await get("SELECT username,created_at FROM users WHERE id=?", [userId]);
  const totals = await get(`SELECT COUNT(*) AS message_count,
      COALESCE(SUM(CASE WHEN m.body LIKE 'e2:v1:%' OR m.body LIKE 'e2:v2:%' THEN length(CAST(m.body AS BLOB)) ELSE 0 END),0) AS encrypted_body_bytes,
      SUM(CASE WHEN m.body IS NOT NULL AND m.body NOT LIKE 'e2:v1:%' AND m.body NOT LIKE 'e2:v2:%' THEN 1 ELSE 0 END) AS legacy_plaintext_count,
      COALESCE(SUM(CASE WHEN m.body IS NOT NULL AND m.body NOT LIKE 'e2:v1:%' AND m.body NOT LIKE 'e2:v2:%' THEN length(CAST(m.body AS BLOB)) ELSE 0 END),0) AS legacy_plaintext_bytes,
      MAX(m.created_at) AS last_message_at
    FROM messages m JOIN memberships mine ON mine.conversation_id=m.conversation_id AND mine.user_id=?`, [userId]);
  const attachments = await get(`SELECT COUNT(*) AS count,COALESCE(SUM(a.total_size),0) AS encrypted_bytes,MAX(a.created_at) AS last_upload_at
    FROM attachments a JOIN memberships mine ON mine.conversation_id=a.conversation_id AND mine.user_id=?
    WHERE a.status='complete'`, [userId]);
  const conversationTotal = await get("SELECT COUNT(*) AS count FROM memberships WHERE user_id=?", [userId]);
  const conversations = await all(`SELECT c.id,c.type,c.title,c.created_at,
      (SELECT GROUP_CONCAT(u.username, ', ') FROM memberships other
        JOIN users u ON u.id=other.user_id WHERE other.conversation_id=c.id AND other.user_id!=?) AS participants,
      (SELECT COUNT(*) FROM messages m WHERE m.conversation_id=c.id) AS message_count,
      COALESCE((SELECT SUM(length(CAST(m.body AS BLOB))) FROM messages m WHERE m.conversation_id=c.id),0) AS stored_body_bytes,
      (SELECT MAX(m.created_at) FROM messages m WHERE m.conversation_id=c.id) AS last_activity_at
    FROM conversations c JOIN memberships mine ON mine.conversation_id=c.id AND mine.user_id=?
    ORDER BY COALESCE((SELECT MAX(m.created_at) FROM messages m WHERE m.conversation_id=c.id),c.created_at) DESC
    LIMIT 100`, [userId,userId]);
  const audit = await all(`SELECT event,ip_hash,created_at FROM account_audit WHERE user_id=? ORDER BY id DESC LIMIT 20`, [userId]);
  res.json({
    observedAt: new Date().toISOString(),
    account: { username: account?.username || req.session.user.username, createdAt: account?.created_at || null },
    totals: {
      conversationCount: Number(conversationTotal?.count || 0),
      messageCount: Number(totals?.message_count || 0),
      encryptedBodyBytes: Number(totals?.encrypted_body_bytes || 0),
      legacyPlaintextCount: Number(totals?.legacy_plaintext_count || 0),
      legacyPlaintextBytes: Number(totals?.legacy_plaintext_bytes || 0),
      lastMessageAt: totals?.last_message_at || null,
      attachmentCount: Number(attachments?.count || 0),
      encryptedAttachmentBytes: Number(attachments?.encrypted_bytes || 0),
      lastAttachmentAt: attachments?.last_upload_at || null
    },
    conversations: conversations.map(row => ({
      id: Number(row.id), type: row.type, title: row.type === "group" ? row.title : null,
      participants: row.participants || "", createdAt: row.created_at,
      messageCount: Number(row.message_count || 0), storedBodyBytes: Number(row.stored_body_bytes || 0),
      lastActivityAt: row.last_activity_at || null
    })),
    recentAccountEvents: audit.map(row => ({
      event: row.event, ipHashPrefix: row.ip_hash ? String(row.ip_hash).slice(0,12) : null, createdAt: row.created_at
    }))
  });
}));

app.post("/api/register", registrationLimiter, asyncRoute(async (req, res) => {
  if (registrationMode === "closed") {
    auditAccount("registration_denied_closed", null, req);
    return res.status(403).json({ error: "Registration is closed on this Orbit instance." });
  }
  if (registrationMode === "invite") {
    const supplied = String(req.body.inviteCode || "");
    if (!supplied || !safeEqualString(supplied, registrationInviteCode)) {
      auditAccount("registration_denied_invite", null, req);
      return res.status(403).json({ error: "A valid invitation code is required." });
    }
  }
  if (registrationMaxAccounts > 0) {
    const total = await get("SELECT COUNT(*) AS count FROM users");
    if (Number(total?.count || 0) >= registrationMaxAccounts) {
      auditAccount("registration_denied_capacity", null, req);
      return res.status(403).json({ error: "This Orbit instance has reached its account limit." });
    }
  }
  const username = String(req.body.username || "").trim().toLowerCase();
  const displayName = String(req.body.displayName || username).trim();
  const password = String(req.body.password || "");
  if (!/^[a-z][a-z0-9_]{2,19}$/.test(username)) return res.status(400).json({ error: "Username must be 3–20 characters, start with a letter, and contain only letters, numbers or underscores." });
  if (!displayName || displayName.length > 32) return res.status(400).json({ error: "Display name must be 1–32 characters." });
  if (password.length < 12 || password.length > 128) return res.status(400).json({ error: "Password must be 12–128 characters." });
  const hash = await hashPassword(password);
  let user;
  try {
    const result = await run("INSERT INTO users(username,display_name,password_hash,status) VALUES(?,?,?,'approved')", [username, displayName, hash]);
    user = await get("SELECT id,username,display_name,role,status FROM users WHERE id=?", [result.id]);
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) return res.status(409).json({ error: "That username is already taken." });
    throw e;
  }
  if (req.session.deviceId) await run("DELETE FROM devices WHERE device_id=?",[req.session.deviceId]);
  await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
  req.session.user = cleanUser(user);
  recordDeviceSession(req, user.id, req.body.deviceLabel);
  const csrfToken = issueCsrfToken(req.session);
  auditAccount("registration", user.id, req);
  res.status(201).json({ user: cleanUser(user), csrfToken });
}));

app.post("/api/login", authLimiter, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = await get("SELECT * FROM users WHERE username=? COLLATE NOCASE", [username]);
  // verifyCredentials performs a real cost-12 bcrypt comparison even when the
  // account does not exist, reducing username enumeration through timing.
  const verification = await verifyCredentials({ user, password });
  if (!verification.ok) {
    auditAccount(verification.reason === "inactive" ? "login_inactive" : "login_failed", user?.id, req);
    if (verification.reason === "inactive") return res.status(403).json({ error: "This account is not active." });
    return res.status(401).json({ error: "Incorrect username or password." });
  }
  if (req.session.deviceId) await run("DELETE FROM devices WHERE device_id=?",[req.session.deviceId]);
  await new Promise((resolve, reject) => req.session.regenerate(err => err ? reject(err) : resolve()));
  req.session.user = cleanUser(verification.user);
  recordDeviceSession(req, verification.user.id, req.body.deviceLabel);
  const csrfToken = issueCsrfToken(req.session);
  auditAccount("login_success", verification.user.id, req);
  res.json({ user: cleanUser(verification.user), csrfToken });
}));
app.post("/api/logout", asyncRoute(async (req, res) => {
  const userId = currentUser(req)?.id;
  if (req.session?.deviceId) await run("DELETE FROM devices WHERE device_id=? AND user_id=?", [req.session.deviceId, userId]);
  await destroySession(req);
  res.clearCookie("orbit.sid", { httpOnly: true, sameSite: "strict", secure: isProduction });
  if (Number.isInteger(userId)) auditAccount("logout", userId, req);
  res.json({ ok: true });
}));

app.patch("/api/profile", requireAuth, asyncRoute(async (req, res) => {
  const displayName = String(req.body.displayName || "").trim();
  if (!displayName || displayName.length > 32) return res.status(400).json({ error: "Display name must be 1–32 characters." });
  await run("UPDATE users SET display_name=? WHERE id=? AND account_deleted_at IS NULL", [displayName, req.session.user.id]);
  const user = await get("SELECT id,username,display_name,role,status FROM users WHERE id=?", [req.session.user.id]);
  req.session.user = cleanUser(user);
  res.json({ user: cleanUser(user) });
}));

// Soft-delete the account: remove its login credential and personal display name,
// but retain the immutable username row as a permanent reservation.
app.post("/api/account/delete", requireAuth, asyncRoute(async (req, res) => {
  const password = String(req.body.password || "");
  const user = await get("SELECT * FROM users WHERE id=? AND account_deleted_at IS NULL", [req.session.user.id]);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: "Password is incorrect." });
  if (user.role === "admin") {
    const admins = await get("SELECT COUNT(*) AS count FROM users WHERE role='admin' AND status='approved' AND account_deleted_at IS NULL");
    if (admins.count <= 1) return res.status(400).json({ error: "Promote another administrator before deleting the only admin account." });
  }
  const unusableCredential = `DELETED:${crypto.randomBytes(32).toString("hex")}`;
  await run("UPDATE users SET password_hash=?,display_name=username,status='rejected',account_deleted_at=CURRENT_TIMESTAMP WHERE id=?", [unusableCredential, user.id]);
  disconnectUserSockets(user.id);
  auditAccount("account_deleted", user.id, req);
  await destroySession(req);
  res.clearCookie("orbit.sid", { httpOnly: true, sameSite: "strict", secure: isProduction });
  res.json({ ok: true, message: `Account deactivated. Username @${user.username} remains permanently reserved.` });
}));

app.get("/api/admin/pending", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  res.json(await all("SELECT id,username,display_name,created_at FROM users WHERE status='pending' AND account_deleted_at IS NULL ORDER BY id"));
}));
app.post("/api/admin/users/:id/decision", requireAuth, requireAdmin, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  const status = req.body.status;
  if (!Number.isInteger(id) || !["approved", "rejected"].includes(status)) return res.status(400).json({ error: "Invalid decision." });
  const result = await run("UPDATE users SET status=? WHERE id=? AND role!='admin' AND account_deleted_at IS NULL", [status, id]);
  if (!result.changes) return res.status(404).json({ error: "User not found or cannot be changed." });
  if (status === "rejected") disconnectUserSockets(id);
  res.json({ ok: true });
}));
app.get("/api/users", requireAuth, asyncRoute(async (req, res) => {
  const id = req.session.user.id;
  res.json(await all(`SELECT u.id,u.username,u.display_name,k.identity_public_key AS public_key,
      k.signature_public_key AS signature_public_key
    FROM connections c
    JOIN users u ON u.id=CASE WHEN c.user_a_id=? THEN c.user_b_id ELSE c.user_a_id END
    LEFT JOIN account_keys k ON k.user_id=u.id
    WHERE (c.user_a_id=? OR c.user_b_id=?) AND u.status='approved' AND u.account_deleted_at IS NULL
    ORDER BY u.username`, [id,id,id]));
}));

app.get("/api/connection-requests", requireAuth, asyncRoute(async (req, res) => {
  const id = req.session.user.id;
  const incoming = await all(`SELECT r.id,u.username,u.display_name,r.created_at FROM connection_requests r
    JOIN users u ON u.id=r.requester_id WHERE r.recipient_id=? AND r.status='pending' ORDER BY r.id DESC`, [id]);
  const outgoing = await all(`SELECT r.id,u.username,u.display_name,r.created_at FROM connection_requests r
    JOIN users u ON u.id=r.recipient_id WHERE r.requester_id=? AND r.status='pending' ORDER BY r.id DESC`, [id]);
  res.json({ incoming, outgoing });
}));

app.post("/api/connection-requests", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const targetName = String(req.body.username || "").trim();
  const target = await get("SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='approved' AND account_deleted_at IS NULL", [targetName]);
  if (!target) return res.status(404).json({ error: "No active Orbit user has that username." });
  const me = req.session.user.id;
  if (target.id === me) return res.status(400).json({ error: "You cannot send a request to yourself." });
  const a = Math.min(me,target.id), b = Math.max(me,target.id);
  const connected = await get("SELECT 1 FROM connections WHERE user_a_id=? AND user_b_id=?", [a,b]);
  if (connected) return res.json({ connected:true, username:target.username });
  const reverse = await get("SELECT id FROM connection_requests WHERE requester_id=? AND recipient_id=? AND status='pending'", [target.id,me]);
  if (reverse) return res.status(409).json({ error: "This person has already requested to connect with you. Check your Requests." });
  const pending = await get("SELECT id FROM connection_requests WHERE requester_id=? AND recipient_id=? AND status='pending'", [me,target.id]);
  if (pending) return res.json({ ok:true, pending:true, message:"Your request is already pending." });
  try {
    await run("INSERT INTO connection_requests(requester_id,recipient_id,status) VALUES(?,?,'pending')", [me,target.id]);
  } catch (error) {
    if (String(error.message).includes("UNIQUE")) return res.status(409).json({ error:"A request between these accounts is already pending." });
    throw error;
  }
  io.to(`user:${target.id}`).emit("connection-request", { username:req.session.user.username });
  res.status(201).json({ ok:true, pending:true, message:`Connection request sent to @${target.username}.` });
}));

app.post("/api/connection-requests/:id/respond", requireAuth, asyncRoute(async (req, res) => {
  const requestId = Number(req.params.id);
  const action = String(req.body.action || "");
  if (!Number.isInteger(requestId) || !["accept","decline"].includes(action)) return res.status(400).json({ error:"Invalid request action." });
  const me = req.session.user.id;
  const request = await get("SELECT * FROM connection_requests WHERE id=? AND recipient_id=? AND status='pending'", [requestId,me]);
  if (!request) return res.status(404).json({ error:"This request is no longer available." });
  if (action === "decline") {
    await run("UPDATE connection_requests SET status='declined',responded_at=CURRENT_TIMESTAMP WHERE id=?", [requestId]);
    io.to(`user:${request.requester_id}`).emit("connection-declined", { username:req.session.user.username });
    return res.json({ ok:true });
  }
  const a = Math.min(me,request.requester_id), b = Math.max(me,request.requester_id);
  await run("INSERT OR IGNORE INTO connections(user_a_id,user_b_id) VALUES(?,?)", [a,b]);
  await run("UPDATE connection_requests SET status='accepted',responded_at=CURRENT_TIMESTAMP WHERE id=?", [requestId]);
  let conversation = await get(`SELECT c.id FROM conversations c
    JOIN memberships x ON x.conversation_id=c.id AND x.user_id=?
    JOIN memberships y ON y.conversation_id=c.id AND y.user_id=? WHERE c.type='dm' LIMIT 1`, [me,request.requester_id]);
  if (!conversation) {
    const created = await run("INSERT INTO conversations(type,created_by) VALUES('dm',?)", [me]);
    await run("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?),(?,?)", [created.id,me,created.id,request.requester_id]);
    conversation = { id:created.id };
  }
  await emitPresence();
  io.to(`user:${request.requester_id}`).emit("connection-accepted", { username:req.session.user.username, conversationId:conversation.id });
  res.json({ ok:true, conversationId:conversation.id });
}));

app.delete("/api/connection-requests/:id", requireAuth, asyncRoute(async (req, res) => {
  const requestId = Number(req.params.id);
  if (!Number.isInteger(requestId)) return res.status(400).json({ error:"Invalid request." });
  const result = await run("UPDATE connection_requests SET status='cancelled',responded_at=CURRENT_TIMESTAMP WHERE id=? AND requester_id=? AND status='pending'", [requestId,req.session.user.id]);
  if (!result.changes) return res.status(404).json({ error:"This request is no longer pending." });
  res.json({ ok:true });
}));

app.get("/api/conversations", requireAuth, asyncRoute(async (req, res) => {
  const rows = await all(`
    SELECT c.id,c.title,c.type,c.created_at,CAST(strftime('%s',c.created_at) AS INTEGER)*1000 AS created_at_ms,
      (SELECT CASE
          WHEN m.body LIKE 'e2:v1:%' OR m.body LIKE 'e2:v2:%' THEN '🔒 Encrypted message'
          WHEN m.body IS NOT NULL THEN m.body
          WHEN m.attachment_name IS NOT NULL THEN '📎 ' || m.attachment_name
          WHEN m.attachment_id IS NOT NULL THEN '📎 Attachment'
          ELSE NULL END
        FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
      (SELECT CAST(strftime('%s',m.created_at) AS INTEGER)*1000 FROM messages m
        WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message_at_ms,
      (SELECT u.username FROM memberships mm JOIN users u ON u.id=mm.user_id
        WHERE mm.conversation_id=c.id AND mm.user_id!=? LIMIT 1) AS other_user,
      (SELECT u.id FROM memberships mm JOIN users u ON u.id=mm.user_id
        WHERE mm.conversation_id=c.id AND mm.user_id!=? LIMIT 1) AS other_user_id
    FROM conversations c JOIN memberships me ON me.conversation_id=c.id
    WHERE me.user_id=? ORDER BY c.id DESC`, [req.session.user.id, req.session.user.id, req.session.user.id]);
  const keyRows = await all("SELECT DISTINCT conversation_id FROM conversation_keys");
  const keyed = new Set(keyRows.map(r => r.conversation_id));
  res.json(rows.map(row => ({ ...row, has_keys: keyed.has(row.id) })));
}));

app.post("/api/conversations/dm", requireAuth, asyncRoute(async (req, res) => {
  const targetName = String(req.body.username || "").trim();
  const target = await get("SELECT id,username FROM users WHERE username=? COLLATE NOCASE AND status='approved' AND account_deleted_at IS NULL", [targetName]);
  if (!target) return res.status(404).json({ error: "Approved user not found." });
  const me = req.session.user.id;
  if (target.id === me) return res.status(400).json({ error: "You cannot start a DM with yourself." });
  const a = Math.min(me,target.id), b = Math.max(me,target.id);
  const connected = await get("SELECT 1 FROM connections WHERE user_a_id=? AND user_b_id=?", [a,b]);
  if (!connected) return res.status(403).json({ error: "You must be connected before starting a private chat. Send a connection request first." });
  const existing = await get(`
    SELECT c.id FROM conversations c
    JOIN memberships a ON a.conversation_id=c.id AND a.user_id=?
    JOIN memberships b ON b.conversation_id=c.id AND b.user_id=?
    WHERE c.type='dm' LIMIT 1`, [me, target.id]);
  if (existing) return res.json({ id: existing.id });
  const c = await run("INSERT INTO conversations(type,created_by) VALUES('dm',?)", [me]);
  await run("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?),(?,?)", [c.id, me, c.id, target.id]);
  await run("INSERT OR IGNORE INTO conversation_key_epochs(conversation_id,epoch,created_by) VALUES(?,0,?)", [c.id, me]);
  res.status(201).json({ id: c.id });
}));

app.post("/api/conversations/group", requireAuth, asyncRoute(async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 60);
  const names = Array.isArray(req.body.usernames) ? req.body.usernames : [];
  if (title.length < 1) return res.status(400).json({ error: "Group name is required." });
  if (names.length > 49) return res.status(400).json({ error: "A group can contain at most 50 members." });
  const uniqueNames = [...new Set(names.map(n => String(n).trim().toLowerCase()).filter(Boolean))];
  const users = uniqueNames.length ? await all(`SELECT u.id,u.username FROM users u
    JOIN connections c ON ((c.user_a_id=? AND c.user_b_id=u.id) OR (c.user_b_id=? AND c.user_a_id=u.id))
    WHERE u.status='approved' AND u.account_deleted_at IS NULL AND u.username COLLATE NOCASE IN (${uniqueNames.map(() => "?").join(",")})`, [req.session.user.id,req.session.user.id,...uniqueNames]) : [];
  if (users.length !== uniqueNames.length) return res.status(403).json({ error: "Groups can only include people who have accepted your connection request." });
  const ids = [...new Set([req.session.user.id, ...users.map(u => u.id)])];
  if (ids.length < 2) return res.status(400).json({ error: "Select at least one connected person." });
  const c = await run("INSERT INTO conversations(title,type,created_by) VALUES(?,'group',?)", [title, req.session.user.id]);
  await run("INSERT OR IGNORE INTO conversation_key_epochs(conversation_id,epoch,created_by) VALUES(?,0,?)", [c.id, req.session.user.id]);
  for (const id of ids) {
    await run("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?)", [c.id, id]);
    await run("INSERT INTO conversation_group_roles(conversation_id,user_id,role) VALUES(?,?,?)",
      [c.id, id, id === req.session.user.id ? "owner" : "member"]);
  }
  res.status(201).json({ id: c.id });
}));

app.get("/api/groups/:id/management", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const conversation = await get("SELECT id,type,current_key_epoch,announcement_only FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  const members = await all(`SELECT u.id,u.username,u.display_name,COALESCE(r.role,'member') AS role
    FROM memberships m JOIN users u ON u.id=m.user_id
    LEFT JOIN conversation_group_roles r ON r.conversation_id=m.conversation_id AND r.user_id=m.user_id
    WHERE m.conversation_id=? ORDER BY CASE COALESCE(r.role,'member') WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,u.username COLLATE NOCASE`, [conversationId]);
  const pendingInvites = ["owner", "admin"].includes(groupRole(conversationId, req.session.user.id))
    ? await all(`SELECT i.token,i.created_at,i.expires_at_ms,u.id AS requester_id,u.username,u.display_name
        FROM group_invites i LEFT JOIN users u ON u.id=i.requested_by
        WHERE i.conversation_id=? AND i.status='pending' AND i.expires_at_ms>? ORDER BY i.created_at`, [conversationId, Date.now()])
    : [];
  res.json({
    conversationId,
    role: groupRole(conversationId, req.session.user.id) || "member",
    currentKeyEpoch: Number(conversation.current_key_epoch) || 0,
    announcementOnly: Boolean(conversation.announcement_only),
    members,
    pendingInvites
  });
}));

app.patch("/api/groups/:id/members/:userId/role", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const userId = Number(req.params.userId);
  const role = req.body?.role;
  const conversation = await get("SELECT type FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  if (groupRole(conversationId, req.session.user.id) !== "owner") return res.status(403).json({ error: "Only the group owner can change admin roles." });
  if (!Number.isSafeInteger(userId) || !["owner", "admin", "member"].includes(role)) return res.status(400).json({ error: "Choose owner, admin or member." });
  if (!(await isMember(conversationId, userId)) || groupRole(conversationId, userId) === "owner") {
    return res.status(404).json({ error: "Group member not found." });
  }
  if (role === "owner") {
    db.exec("BEGIN IMMEDIATE");
    try {
      run("UPDATE conversation_group_roles SET role='admin' WHERE conversation_id=? AND user_id=? AND role='owner'", [conversationId, req.session.user.id]);
      run("UPDATE conversation_group_roles SET role='owner' WHERE conversation_id=? AND user_id=?", [conversationId, userId]);
      db.exec("COMMIT");
    } catch (error) {
      try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
      throw error;
    }
  } else {
    await run("UPDATE conversation_group_roles SET role=? WHERE conversation_id=? AND user_id=?", [role, conversationId, userId]);
  }
  io.to(`conversation:${conversationId}`).emit("group-changed", { conversationId });
  res.json({ ok: true });
}));

app.patch("/api/groups/:id/settings", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const conversation = await get("SELECT type FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  if (!isGroupAdmin(conversationId, req.session.user.id)) return res.status(403).json({ error: "Only group admins can change these settings." });
  if (typeof req.body?.announcementOnly !== "boolean") return res.status(400).json({ error: "Choose whether announcements are limited to admins." });
  await run("UPDATE conversations SET announcement_only=? WHERE id=?", [Number(req.body.announcementOnly), conversationId]);
  io.to(`conversation:${conversationId}`).emit("group-changed", { conversationId });
  res.json({ ok: true });
}));

app.delete("/api/groups/:id/members/:userId", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const userId = Number(req.params.userId);
  const conversation = await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  const actorRole = groupRole(conversationId, req.session.user.id);
  const targetRole = groupRole(conversationId, userId);
  const selfLeave = userId === Number(req.session.user.id);
  if (!Number.isSafeInteger(userId) || !(await isMember(conversationId, userId)) || targetRole === "owner") {
    return res.status(404).json({ error: "Group member not found." });
  }
  if (!selfLeave && !["owner", "admin"].includes(actorRole)) return res.status(403).json({ error: "Only group admins can remove a member." });
  if (!selfLeave && actorRole !== "owner" && targetRole === "admin") return res.status(403).json({ error: "Only the owner can remove an admin." });
  let nextEpoch;
  db.exec("BEGIN IMMEDIATE");
  try {
    nextEpoch = Number(get("SELECT current_key_epoch FROM conversations WHERE id=?", [conversationId])?.current_key_epoch || 0) + 1;
    run("DELETE FROM memberships WHERE conversation_id=? AND user_id=?", [conversationId, userId]);
    run("DELETE FROM conversation_group_roles WHERE conversation_id=? AND user_id=?", [conversationId, userId]);
    run("UPDATE conversations SET current_key_epoch=? WHERE id=?", [nextEpoch, conversationId]);
    run("INSERT INTO conversation_key_epochs(conversation_id,epoch,created_by,removed_user_id) VALUES(?,?,?,?)",
      [conversationId, nextEpoch, req.session.user.id, userId]);
    db.exec("COMMIT");
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw error;
  }
  io.to(`conversation:${conversationId}`).emit("group-changed", { conversationId, currentKeyEpoch: nextEpoch });
  finishGroupCallsForConversation(conversationId, "key-rotated");
  io.to(`user:${userId}`).emit("group-removed", { conversationId });
  res.json({ ok: true, currentKeyEpoch: nextEpoch, rotationRequired: true });
}));

app.post("/api/groups/:id/invites", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const conversation = await get("SELECT type FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  if (!isGroupAdmin(conversationId, req.session.user.id)) return res.status(403).json({ error: "Only group admins can create invite links." });
  const approvalRequired = req.body?.approvalRequired !== false;
  const token = crypto.randomUUID();
  const expiresAtMs = Date.now() + 7 * 24 * 60 * 60 * 1000;
  await run("INSERT INTO group_invites(token,conversation_id,created_by,approval_required,expires_at_ms) VALUES(?,?,?,?,?)",
    [token, conversationId, req.session.user.id, Number(approvalRequired), expiresAtMs]);
  res.status(201).json({ token, approvalRequired, expiresAtMs });
}));

app.post("/api/group-invites/:token/request", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const token = String(req.params.token || "");
  if (!/^[0-9a-f-]{36}$/i.test(token)) return res.status(404).json({ error: "Invite not found." });
  const invite = await get(`SELECT i.*,c.type FROM group_invites i JOIN conversations c ON c.id=i.conversation_id WHERE i.token=?`, [token]);
  if (!invite || invite.type !== "group") return res.status(404).json({ error: "Invite not found." });
  if (invite.expires_at_ms <= Date.now()) {
    await run("UPDATE group_invites SET status='expired' WHERE token=? AND status IN ('open','pending')", [token]);
    return res.status(410).json({ error: "This invite has expired." });
  }
  const requesterId = Number(req.session.user.id);
  if (await isMember(invite.conversation_id, requesterId)) return res.json({ joined:true, alreadyMember:true, conversationId:invite.conversation_id });
  if (invite.status === "pending" && Number(invite.requested_by) === requesterId) return res.json({ pending:true });
  if (invite.status !== "open") return res.status(409).json({ error: "This invite has already been used or revoked." });
  const identity = await get("SELECT identity_public_key FROM account_keys WHERE user_id=?", [requesterId]);
  if (!identity?.identity_public_key) return res.status(409).json({ error: "Set up end-to-end encryption before joining this group." });
  const connected = await get(`SELECT 1 FROM memberships m JOIN connections c
    ON (c.user_a_id=? AND c.user_b_id=m.user_id) OR (c.user_b_id=? AND c.user_a_id=m.user_id)
    WHERE m.conversation_id=? AND m.user_id!=? LIMIT 1`, [requesterId, requesterId, invite.conversation_id, requesterId]);
  if (!connected) return res.status(403).json({ error: "You need an accepted connection with a current group member to use this invite." });
  if (invite.approval_required) {
    const updated = await run("UPDATE group_invites SET status='pending',requested_by=? WHERE token=? AND status='open' AND expires_at_ms>?",
      [requesterId, token, Date.now()]);
    if (!updated.changes) return res.status(409).json({ error: "This invite is no longer available." });
    const admins = await all("SELECT user_id FROM conversation_group_roles WHERE conversation_id=? AND role IN ('owner','admin')", [invite.conversation_id]);
    for (const admin of admins) io.to(`user:${admin.user_id}`).emit("group-invite-request", { conversationId:invite.conversation_id });
    return res.json({ pending:true });
  }
  let nextEpoch;
  db.exec("BEGIN IMMEDIATE");
  try {
    const claim = run("UPDATE group_invites SET status='approved',requested_by=?,responded_at=CURRENT_TIMESTAMP WHERE token=? AND status='open' AND expires_at_ms>?",
      [requesterId, token, Date.now()]);
    if (!claim.changes) { db.exec("ROLLBACK"); return res.status(409).json({ error: "This invite was used by another person." }); }
    if (isMemberSync(invite.conversation_id, requesterId)) { db.exec("ROLLBACK"); return res.json({ joined:true, alreadyMember:true, conversationId:invite.conversation_id }); }
    nextEpoch = Number(get("SELECT current_key_epoch FROM conversations WHERE id=?", [invite.conversation_id])?.current_key_epoch || 0) + 1;
    run("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?)", [invite.conversation_id, requesterId]);
    run("INSERT INTO conversation_group_roles(conversation_id,user_id,role) VALUES(?,?,'member')", [invite.conversation_id, requesterId]);
    run("UPDATE conversations SET current_key_epoch=? WHERE id=?", [nextEpoch, invite.conversation_id]);
    run("INSERT INTO conversation_key_epochs(conversation_id,epoch,created_by,added_user_id) VALUES(?,?,?,?)",
      [invite.conversation_id, nextEpoch, invite.created_by, requesterId]);
    db.exec("COMMIT");
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw error;
  }
  io.to(`conversation:${invite.conversation_id}`).emit("group-changed", { conversationId:invite.conversation_id, currentKeyEpoch:nextEpoch });
  finishGroupCallsForConversation(invite.conversation_id, "key-rotated");
  io.to(`user:${requesterId}`).emit("group-joined", { conversationId:invite.conversation_id, currentKeyEpoch:nextEpoch });
  res.json({ joined:true, conversationId:invite.conversation_id, currentKeyEpoch:nextEpoch, rotationRequired:true });
}));

app.post("/api/groups/:id/invites/:token/review", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const token = String(req.params.token || "");
  const decision = req.body?.decision;
  const conversation = await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  if (!isGroupAdmin(conversationId, req.session.user.id)) return res.status(403).json({ error: "Only group admins can review invite requests." });
  if (!/^[0-9a-f-]{36}$/i.test(token) || !["approve", "decline"].includes(decision)) return res.status(400).json({ error: "Invalid invite review." });
  const invite = await get("SELECT * FROM group_invites WHERE token=? AND conversation_id=? AND status='pending'", [token, conversationId]);
  if (!invite || invite.expires_at_ms <= Date.now()) return res.status(409).json({ error: "This invite request expired or changed." });
  if (decision === "decline") {
    await run("UPDATE group_invites SET status='declined',responded_at=CURRENT_TIMESTAMP WHERE token=? AND status='pending'", [token]);
    return res.json({ ok:true, approved:false });
  }
  const requesterId = Number(invite.requested_by);
  const requester = await approvedUserById(requesterId);
  const identity = await get("SELECT identity_public_key FROM account_keys WHERE user_id=?", [requesterId]);
  if (!requester || !identity?.identity_public_key) return res.status(409).json({ error: "The requester no longer has an active encrypted account." });
  if (await isMember(conversationId, requesterId)) return res.status(409).json({ error: "This requester is already a group member." });
  let nextEpoch;
  db.exec("BEGIN IMMEDIATE");
  try {
    const claim = run("UPDATE group_invites SET status='approved',responded_at=CURRENT_TIMESTAMP WHERE token=? AND status='pending' AND expires_at_ms>?", [token, Date.now()]);
    if (!claim.changes) { db.exec("ROLLBACK"); return res.status(409).json({ error: "This invite request changed before approval." }); }
    if (isMemberSync(conversationId, requesterId)) { db.exec("ROLLBACK"); return res.status(409).json({ error: "This requester is already a group member." }); }
    nextEpoch = Number(get("SELECT current_key_epoch FROM conversations WHERE id=?", [conversationId])?.current_key_epoch || 0) + 1;
    run("INSERT INTO memberships(conversation_id,user_id) VALUES(?,?)", [conversationId, requesterId]);
    run("INSERT INTO conversation_group_roles(conversation_id,user_id,role) VALUES(?,?,'member')", [conversationId, requesterId]);
    run("UPDATE conversations SET current_key_epoch=? WHERE id=?", [nextEpoch, conversationId]);
    run("INSERT INTO conversation_key_epochs(conversation_id,epoch,created_by,added_user_id) VALUES(?,?,?,?)",
      [conversationId, nextEpoch, req.session.user.id, requesterId]);
    db.exec("COMMIT");
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw error;
  }
  io.to(`conversation:${conversationId}`).emit("group-changed", { conversationId, currentKeyEpoch:nextEpoch });
  finishGroupCallsForConversation(conversationId, "key-rotated");
  io.to(`user:${requesterId}`).emit("group-joined", { conversationId, currentKeyEpoch:nextEpoch });
  res.json({ ok:true, approved:true, conversationId, currentKeyEpoch:nextEpoch, rotationRequired:true });
}));

app.get("/api/conversations/:id/messages", requireAuth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || !(await isMember(id, req.session.user.id))) return res.status(404).json({ error: "Conversation not found." });
  // ORBIT_PRODUCTION: ID-cursor pagination so history older than the newest
  // 100 messages stays reachable. `before` is the smallest message id already loaded.
  const params = [id];
  let where = "m.conversation_id=?";
  const before = Number(req.query.before);
  const after = Number(req.query.after);
  const useAfter = req.query.after !== undefined && Number.isSafeInteger(after) && after >= 0;
  if (useAfter && Number.isInteger(before) && before > 0) {
    return res.status(400).json({ error: "Choose either the before or after message cursor." });
  }
  if (useAfter) { where += " AND m.id>?"; params.push(after); }
  else if (Number.isInteger(before) && before > 0) { where += " AND m.id<?"; params.push(before); }
  const rows = await all(`
    SELECT m.id,m.conversation_id,m.sender_id,u.username,m.body,m.client_message_id,m.deleted_at,m.key_epoch,
      m.attachment_name,m.attachment_id,m.attachment_mime,m.attachment_size,m.created_at,
      k.signature_public_key,
      a.id AS att_id, a.meta_cipher AS att_meta_cipher, a.total_size AS att_total_size,
      a.chunk_size AS att_chunk_size, a.chunk_count AS att_chunk_count, a.status AS att_status,
      a.key_epoch AS att_key_epoch
    FROM messages m JOIN users u ON u.id=m.sender_id
    LEFT JOIN account_keys k ON k.user_id=m.sender_id
    LEFT JOIN attachments a ON a.id=m.attachment_id
    WHERE ${where}
    ORDER BY CASE WHEN ?=1 THEN m.id END ASC, CASE WHEN ?=0 THEN m.id END DESC LIMIT 101`, [...params, Number(useAfter), Number(useAfter)]);
  const hasMore = rows.length > 100;
  const page = useAfter
    ? (hasMore ? rows.slice(0, 100) : rows)
    : (hasMore ? rows.slice(0, 100) : rows).reverse();
  res.json({
    messages: page.map(row => row.att_meta_cipher !== undefined ? ({
      id: row.id, conversation_id: row.conversation_id, sender_id: row.sender_id,
      username: row.username, body: row.body, client_message_id: row.client_message_id,
      deleted_at: row.deleted_at, signature_public_key: row.signature_public_key, created_at: row.created_at,
      key_epoch: Number(row.key_epoch) || 0,
      attachment_name: row.attachment_name, attachment_mime: row.attachment_mime,
      attachment_size: row.attachment_size,
      attachment_id: row.att_id || row.attachment_id || null,
      attachment: row.att_id ? {
        id: row.att_id, metaCipher: row.att_meta_cipher, size: row.att_total_size,
        chunkSize: row.att_chunk_size, chunkCount: row.att_chunk_count, status: row.att_status,
        keyEpoch: Number(row.att_key_epoch) || 0
      } : null
    }) : row),
    hasMore,
    nextBefore: !useAfter && hasMore ? page[0].id : null,
    nextAfter: useAfter && hasMore ? page[page.length - 1].id : null
  });
}));

const MESSAGE_UNDO_MS = 10_000;
const messageUndoUntil = new Map();
const messageUndoTimers = new Map();
function startMessageUndoWindow(messageId) {
  const deadline = Date.now() + MESSAGE_UNDO_MS;
  messageUndoUntil.set(Number(messageId), deadline);
  const timer = setTimeout(() => {
    messageUndoUntil.delete(Number(messageId));
    messageUndoTimers.delete(Number(messageId));
  }, MESSAGE_UNDO_MS);
  timer.unref();
  messageUndoTimers.set(Number(messageId), timer);
  return deadline;
}
function clearMessageUndoWindow(messageId) {
  const id = Number(messageId);
  clearTimeout(messageUndoTimers.get(id));
  messageUndoTimers.delete(id);
  messageUndoUntil.delete(id);
}

app.delete("/api/messages/:id", requireAuth, asyncRoute(async (req, res) => {
  const messageId = Number(req.params.id);
  const mode = String(req.body?.mode || "delete");
  if (!Number.isSafeInteger(messageId) || messageId < 1 || !["undo", "delete"].includes(mode)) {
    return res.status(400).json({ error: "Invalid message deletion request." });
  }
  const row = await get("SELECT id,conversation_id,sender_id,attachment_id,deleted_at FROM messages WHERE id=?", [messageId]);
  if (!row || !(await isMember(row.conversation_id, req.session.user.id)) || Number(row.sender_id) !== Number(req.session.user.id)) {
    return res.status(404).json({ error: "Message not found." });
  }
  if (row.deleted_at) return res.json({ ok: true, deleted: true });
  if (mode === "undo" && (messageUndoUntil.get(messageId) || 0) < Date.now()) {
    return res.status(409).json({ error: "The 10-second undo window has ended. You can still delete this message for everyone." });
  }
  clearMessageUndoWindow(messageId);
  const attachmentId = row.attachment_id;
  const updated = await run(`UPDATE messages SET body=NULL,attachment_id=NULL,attachment_name=NULL,
    attachment_mime=NULL,attachment_size=NULL,deleted_at=CURRENT_TIMESTAMP WHERE id=? AND deleted_at IS NULL`, [messageId]);
  if (attachmentId) {
    await run("DELETE FROM attachments WHERE id=?", [attachmentId]);
    await deleteAttachmentStorage(attachmentId);
  }
  if (updated.changes) {
    io.to(`conversation:${row.conversation_id}`).emit("message:deleted", {
      id: messageId, conversationId: row.conversation_id, senderId: req.session.user.id
    });
  }
  res.json({ ok: true, deleted: true, mode });
}));

// ---------------------------------------------------------------------------
// End-to-end key exchange endpoints (orbit-e2ee-v1)
// ---------------------------------------------------------------------------
const BLOB_RE = /^[A-Za-z0-9+/=]+$/;
function validBlob(value, minLen, maxLen) {
  return typeof value === "string" && value.length >= minLen && value.length <= maxLen && BLOB_RE.test(value);
}
// Conversation-key wraps are "cw:v1:" + base64(JSON{pk,c}).
function validWrapBlob(value) {
  if (typeof value !== "string" || !value.startsWith("cw:v1:")) return false;
  const body = value.slice("cw:v1:".length);
  return body.length >= 60 && body.length <= 2000 && BLOB_RE.test(body);
}

app.get("/api/keys/me", requireAuth, asyncRoute(async (req, res) => {
  const row = await get("SELECT * FROM account_keys WHERE user_id=?", [req.session.user.id]);
  res.json(row ? {
    publicKey: row.identity_public_key,
    wrappedPrivateKey: row.wrapped_private_key,
    signaturePublicKey: row.signature_public_key,
    wrappedSignaturePrivateKey: row.wrapped_signature_private_key,
    salt: row.kdf_salt,
    iterations: row.kdf_iterations
  } : null);
}));

// Keys are provisioned once per account. Replacing them would permanently
// orphan every conversation-key wrap created against the previous identity,
// so this endpoint refuses to overwrite (409).
app.post("/api/keys/me", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const publicKey = String(req.body.publicKey || "");
  const wrappedPrivateKey = String(req.body.wrappedPrivateKey || "");
  const signaturePublicKey = req.body.signaturePublicKey == null ? null : String(req.body.signaturePublicKey);
  const wrappedSignaturePrivateKey = req.body.wrappedSignaturePrivateKey == null ? null : String(req.body.wrappedSignaturePrivateKey);
  const salt = String(req.body.salt || "");
  const iterations = Number(req.body.iterations);
  if (!validBlob(publicKey, 80, 400)) return res.status(400).json({ error: "Invalid identity public key." });
  if (!validBlob(wrappedPrivateKey, 100, 4000)) return res.status(400).json({ error: "Invalid wrapped private key." });
  if ((signaturePublicKey === null) !== (wrappedSignaturePrivateKey === null)) {
    return res.status(400).json({ error: "Both signing-key fields are required together." });
  }
  if (signaturePublicKey !== null && !validBlob(signaturePublicKey, 80, 400)) {
    return res.status(400).json({ error: "Invalid signing public key." });
  }
  if (wrappedSignaturePrivateKey !== null && !validBlob(wrappedSignaturePrivateKey, 100, 4000)) {
    return res.status(400).json({ error: "Invalid wrapped signing private key." });
  }
  if (!validBlob(salt, 16, 128)) return res.status(400).json({ error: "Invalid key derivation salt." });
  if (!Number.isInteger(iterations) || iterations < 50_000 || iterations > 5_000_000) {
    return res.status(400).json({ error: "Invalid key derivation cost." });
  }
  try {
    await run(`INSERT INTO account_keys(user_id,identity_public_key,wrapped_private_key,kdf_salt,kdf_iterations,
      signature_public_key,wrapped_signature_private_key) VALUES(?,?,?,?,?,?,?)`,
      [req.session.user.id, publicKey, wrappedPrivateKey, salt, iterations, signaturePublicKey, wrappedSignaturePrivateKey]);
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) return res.status(409).json({ error: "Keys already provisioned for this account." });
    throw e;
  }
  io.emit("keys-refresh", { userId: req.session.user.id });
  res.status(201).json({ ok: true });
}));

// Existing accounts may predate the separate ECDSA signing key. Provision it
// once; an account session cannot replace an already-published key.
app.post("/api/keys/signing", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const signaturePublicKey = String(req.body.signaturePublicKey || "");
  const wrappedSignaturePrivateKey = String(req.body.wrappedSignaturePrivateKey || "");
  if (!validBlob(signaturePublicKey, 80, 400)) return res.status(400).json({ error: "Invalid signing public key." });
  if (!validBlob(wrappedSignaturePrivateKey, 100, 4000)) return res.status(400).json({ error: "Invalid wrapped signing private key." });
  const updated = await run(`UPDATE account_keys SET signature_public_key=?,wrapped_signature_private_key=?,updated_at=CURRENT_TIMESTAMP
    WHERE user_id=? AND signature_public_key IS NULL AND wrapped_signature_private_key IS NULL`,
    [signaturePublicKey, wrappedSignaturePrivateKey, req.session.user.id]);
  if (!updated.changes) {
    const existing = await get("SELECT signature_public_key,wrapped_signature_private_key FROM account_keys WHERE user_id=?", [req.session.user.id]);
    if (!existing) return res.status(404).json({ error: "Provision the account identity key first." });
    return res.status(409).json({ error: "Signing key already provisioned for this account." });
  }
  io.emit("keys-refresh", { userId: req.session.user.id });
  res.status(201).json({ ok: true });
}));

const recoveryChallenges = new Map();
const RECOVERY_CHALLENGE_TTL_MS = 3 * 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [id, challenge] of recoveryChallenges) if (challenge.expiresAt <= now) recoveryChallenges.delete(id);
}, 30_000).unref();
function recoverySignaturePayload(challenge, fields) {
  return JSON.stringify([
    "orbit-password-recovery-v1", challenge.username, challenge.challengeId,
    challenge.nonce, fields.salt, fields.iterations, fields.wrappedPrivateKey,
    fields.wrappedSignaturePrivateKey, fields.password
  ]);
}
app.get("/api/recovery/status", requireAuth, asyncRoute(async (req, res) => {
  const row = await get("SELECT recovery_version FROM account_keys WHERE user_id=?", [req.session.user.id]);
  res.json({ configured: Number(row?.recovery_version || 0) === 1 });
}));
app.post("/api/recovery/setup", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const version = Number(req.body.version);
  const salt = String(req.body.salt || "");
  const ciphertext = String(req.body.ciphertext || "");
  if (version !== 1 || !validBlob(salt, 20, 32) || !validBlob(ciphertext, 200, 20_000)) {
    return res.status(400).json({ error: "Invalid encrypted Recovery Key backup." });
  }
  const stored = await run(`UPDATE account_keys SET recovery_version=1,recovery_salt=?,recovery_ciphertext=?,updated_at=CURRENT_TIMESTAMP
    WHERE user_id=? AND recovery_version IS NULL`, [salt, ciphertext, req.session.user.id]);
  if (!stored.changes) return res.status(409).json({ error: "A Recovery Key is already configured. Contact support before replacing it." });
  res.status(201).json({ ok: true });
}));
app.post("/api/recovery/challenge", authLimiter, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const account = /^[a-z][a-z0-9_]{2,19}$/.test(username)
    ? await get(`SELECT u.id,k.recovery_version,k.recovery_salt,k.recovery_ciphertext,k.signature_public_key
      FROM users u JOIN account_keys k ON k.user_id=u.id
      WHERE u.username=? COLLATE NOCASE AND u.status='approved' AND u.account_deleted_at IS NULL`, [username])
    : null;
  const challengeId = crypto.randomUUID();
  const nonce = crypto.randomBytes(32).toString("base64");
  const expiresAt = Date.now() + RECOVERY_CHALLENGE_TTL_MS;
  recoveryChallenges.set(challengeId, {
    userId:account && Number(account.recovery_version) === 1 ? Number(account.id) : null,
    username, challengeId, nonce, expiresAt
  });
  if (recoveryChallenges.size > 10_000) {
    for (const [id, item] of recoveryChallenges) if (item.expiresAt <= Date.now()) recoveryChallenges.delete(id);
    while (recoveryChallenges.size > 10_000) recoveryChallenges.delete(recoveryChallenges.keys().next().value);
  }
  const recovery = account && Number(account.recovery_version) === 1
    ? { version:1, salt:account.recovery_salt, ciphertext:account.recovery_ciphertext }
    : { version:1, salt:crypto.randomBytes(16).toString("base64"), ciphertext:crypto.randomBytes(320).toString("base64") };
  res.json({ challengeId, nonce, recovery, signaturePublicKey:account?.signature_public_key || null });
}));
app.post("/api/recovery/reset", authLimiter, asyncRoute(async (req, res) => {
  const challengeId = String(req.body.challengeId || "");
  const challenge = recoveryChallenges.get(challengeId);
  recoveryChallenges.delete(challengeId);
  const username = String(req.body.username || "").trim().toLowerCase();
  const fields = {
    salt:String(req.body.salt || ""),
    iterations:Number(req.body.iterations),
    wrappedPrivateKey:String(req.body.wrappedPrivateKey || ""),
    wrappedSignaturePrivateKey:String(req.body.wrappedSignaturePrivateKey || ""),
    password:String(req.body.password || "")
  };
  const signature = String(req.body.signature || "");
  const invalid = () => res.status(400).json({ error: "Recovery could not be verified. Check the username and Recovery Key, then try again." });
  if (!challenge || challenge.expiresAt <= Date.now() || !challenge.userId || challenge.username !== username ||
      !validBlob(fields.salt, 16, 128) || !Number.isInteger(fields.iterations) || fields.iterations < 50_000 || fields.iterations > 5_000_000 ||
      !validBlob(fields.wrappedPrivateKey, 100, 4000) || !validBlob(fields.wrappedSignaturePrivateKey, 100, 4000) ||
      fields.password.length < 12 || fields.password.length > 128 ||
      !validBlob(signature, 80, 200)) return invalid();
  const account = await get(`SELECT u.id,u.username,u.display_name,u.role,u.status,k.signature_public_key
    FROM users u JOIN account_keys k ON k.user_id=u.id
    WHERE u.id=? AND u.username=? COLLATE NOCASE AND u.status='approved' AND u.account_deleted_at IS NULL`,
    [challenge.userId, username]);
  if (!account?.signature_public_key) return invalid();
  const payload = recoverySignaturePayload(challenge, fields);
  let verified = false;
  try {
    const publicKey = await crypto.webcrypto.subtle.importKey(
      "spki", Buffer.from(account.signature_public_key, "base64"),
      { name:"ECDSA", namedCurve:"P-256" }, false, ["verify"]
    );
    verified = await crypto.webcrypto.subtle.verify(
      { name:"ECDSA", hash:"SHA-256" }, publicKey,
      Buffer.from(signature, "base64"), Buffer.from(payload, "utf8")
    );
  } catch { verified = false; }
  if (!verified) return invalid();
  const passwordHash = await hashPassword(fields.password);
  db.exec("BEGIN IMMEDIATE");
  try {
    const keysUpdated = await run(`UPDATE account_keys SET wrapped_private_key=?,wrapped_signature_private_key=?,kdf_salt=?,kdf_iterations=?,updated_at=CURRENT_TIMESTAMP
      WHERE user_id=?`,[fields.wrappedPrivateKey,fields.wrappedSignaturePrivateKey,fields.salt,fields.iterations,account.id]);
    const passwordUpdated = await run("UPDATE users SET password_hash=? WHERE id=? AND status='approved' AND account_deleted_at IS NULL",[passwordHash,account.id]);
    if (keysUpdated.changes !== 1 || passwordUpdated.changes !== 1) throw new Error("Recovery account update failed.");
    db.exec("COMMIT");
  } catch (error) { db.exec("ROLLBACK"); throw error; }
  if (req.session.deviceId) await run("DELETE FROM devices WHERE device_id=?",[req.session.deviceId]);
  await new Promise((resolve, reject) => req.session.regenerate(error => error ? reject(error) : resolve()));
  req.session.user = cleanUser(account);
  recordDeviceSession(req, account.id, "Recovered browser");
  auditAccount("password_recovered",account.id,req);
  const csrfToken = issueCsrfToken(req.session);
  res.json({ ok:true, user:cleanUser(account), csrfToken });
}));

// Passkeys authenticate an account session. The independent E2EE identity is
// still unlocked by its password or transferred from a trusted device.
const webAuthnChallenges = new Map();
const WEBAUTHN_TTL_MS = 3 * 60 * 1000;
setInterval(() => {
  const now = Date.now();
  for (const [id, item] of webAuthnChallenges) if (item.expiresAt <= now) webAuthnChallenges.delete(id);
}, 30_000).unref();
function webAuthnRelyingParty(req) {
  const configured = normalizeOrigin(process.env.APP_ORIGIN || "");
  const origin = configured || normalizeOrigin(`${req.protocol}://${req.get("host")}`);
  if (!origin) throw new Error("This Orbit server has no valid WebAuthn origin.");
  return { origin, rpID:new URL(origin).hostname };
}
function newWebAuthnChallenge(item) {
  if (webAuthnChallenges.size > 10_000) {
    for (const [id, row] of webAuthnChallenges) if (row.expiresAt <= Date.now()) webAuthnChallenges.delete(id);
    while (webAuthnChallenges.size > 10_000) webAuthnChallenges.delete(webAuthnChallenges.keys().next().value);
  }
  const id = crypto.randomUUID();
  webAuthnChallenges.set(id, { ...item, expiresAt:Date.now() + WEBAUTHN_TTL_MS });
  return id;
}
function passkeyCredentialSummary(row) {
  return {
    id:crypto.createHash("sha256").update(row.credential_id).digest("base64url"),
    label:row.label, deviceType:row.device_type, backedUp:Boolean(row.backed_up),
    createdAt:row.created_at, lastUsedAt:row.last_used_at
  };
}
app.get("/api/passkeys", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const rows = await all("SELECT * FROM passkeys WHERE user_id=? ORDER BY created_at", [req.session.user.id]);
  res.json({ passkeys:rows.map(passkeyCredentialSummary) });
}));
app.post("/api/passkeys/register/options", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const credentialCheck = await get("SELECT * FROM users WHERE id=? AND status='approved' AND account_deleted_at IS NULL", [req.session.user.id]);
  const reauth = await verifyCredentials({ user:credentialCheck,password:String(req.body.password || "") });
  if (!reauth.ok) return res.status(401).json({ error:"Enter your current account password to add a passkey." });
  const user = cleanUser(credentialCheck);
  const rp = webAuthnRelyingParty(req);
  const existing = await all("SELECT credential_id,transports FROM passkeys WHERE user_id=?", [user.id]);
  const options = await generateRegistrationOptions({
    rpName:"Orbit Chat", rpID:rp.rpID, userID:Buffer.from(String(user.id)),
    userName:user.username, userDisplayName:user.display_name || user.username,
    attestationType:"none", timeout:90_000,
    authenticatorSelection:{ residentKey:"required", userVerification:"required" },
    excludeCredentials:existing.map(row => ({ id:row.credential_id, transports:JSON.parse(row.transports || "[]") }))
  });
  const challengeId = newWebAuthnChallenge({ kind:"registration", userId:user.id, sessionId:req.sessionID, challenge:options.challenge,
    label:cleanDeviceLabel(req.body.label,"Passkey"), ...rp });
  res.json({ challengeId, options });
}));
app.post("/api/passkeys/register/verify", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const challengeId = String(req.body.challengeId || "");
  const challenge = webAuthnChallenges.get(challengeId);
  webAuthnChallenges.delete(challengeId);
  if (!challenge || challenge.kind !== "registration" || challenge.expiresAt <= Date.now() ||
      challenge.sessionId !== req.sessionID || Number(challenge.userId) !== Number(req.session.user.id)) {
    return res.status(400).json({ error:"Passkey setup expired. Start again." });
  }
  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response:req.body.response, expectedChallenge:challenge.challenge,
      expectedOrigin:challenge.origin, expectedRPID:challenge.rpID, requireUserVerification:true
    });
  } catch { return res.status(400).json({ error:"Passkey response could not be verified." }); }
  if (!verification.verified || !verification.registrationInfo?.credential) {
    return res.status(400).json({ error:"Passkey response could not be verified." });
  }
  const credential = verification.registrationInfo.credential;
  const transports = Array.isArray(credential.transports) ? credential.transports : [];
  const label = challenge.label;
  try {
    await run(`INSERT INTO passkeys(credential_id,user_id,public_key,counter,device_type,backed_up,transports,label)
      VALUES(?,?,?,?,?,?,?,?)`, [credential.id,req.session.user.id,Buffer.from(credential.publicKey).toString("base64"),
      Number(credential.counter || 0),verification.registrationInfo.credentialDeviceType,
      verification.registrationInfo.credentialBackedUp ? 1 : 0,JSON.stringify(transports),label]);
  } catch (error) {
    if (String(error.message).includes("UNIQUE")) return res.status(409).json({ error:"This passkey is already linked to an Orbit account." });
    throw error;
  }
  auditAccount("passkey_registered",req.session.user.id,req);
  res.status(201).json({ ok:true });
}));
app.post("/api/passkeys/auth/options", authLimiter, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const user = /^[a-z][a-z0-9_]{2,19}$/.test(username)
    ? await get("SELECT id FROM users WHERE username=? COLLATE NOCASE AND status='approved' AND account_deleted_at IS NULL", [username])
    : null;
  const credentials = user ? await all("SELECT credential_id,transports FROM passkeys WHERE user_id=?", [user.id]) : [];
  if (!user || !credentials.length) return res.status(400).json({ error:"Could not begin passkey sign-in. Use your password or link a trusted device." });
  const rp = webAuthnRelyingParty(req);
  const options = await generateAuthenticationOptions({
    rpID:rp.rpID, timeout:90_000, userVerification:"required",
    allowCredentials:credentials.map(row => ({ id:row.credential_id, transports:JSON.parse(row.transports || "[]") }))
  });
  const challengeId = newWebAuthnChallenge({ kind:"authentication", userId:user.id, challenge:options.challenge, ...rp });
  res.json({ challengeId, options });
}));
app.post("/api/passkeys/auth/verify", authLimiter, asyncRoute(async (req, res) => {
  const challengeId = String(req.body.challengeId || "");
  const challenge = webAuthnChallenges.get(challengeId);
  webAuthnChallenges.delete(challengeId);
  if (!challenge || challenge.kind !== "authentication" || challenge.expiresAt <= Date.now()) {
    return res.status(400).json({ error:"Passkey sign-in expired. Start again." });
  }
  const credentialId = String(req.body.response?.id || "");
  const row = credentialId.length <= 1024
    ? await get("SELECT p.*,u.username,u.display_name,u.role,u.status FROM passkeys p JOIN users u ON u.id=p.user_id WHERE p.credential_id=? AND p.user_id=? AND u.status='approved' AND u.account_deleted_at IS NULL",
      [credentialId,challenge.userId]) : null;
  if (!row) return res.status(401).json({ error:"Passkey sign-in could not be verified." });
  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response:req.body.response, expectedChallenge:challenge.challenge,
      expectedOrigin:challenge.origin, expectedRPID:challenge.rpID, requireUserVerification:true,
      credential:{ id:row.credential_id, publicKey:Buffer.from(row.public_key,"base64"), counter:Number(row.counter), transports:JSON.parse(row.transports || "[]") }
    });
  } catch { return res.status(401).json({ error:"Passkey sign-in could not be verified." }); }
  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    return res.status(401).json({ error:"Passkey sign-in could not be verified." });
  }
  await run("UPDATE passkeys SET counter=?,device_type=?,backed_up=?,last_used_at=CURRENT_TIMESTAMP WHERE credential_id=?",
    [verification.authenticationInfo.newCounter,verification.authenticationInfo.credentialDeviceType,
      verification.authenticationInfo.credentialBackedUp ? 1 : 0,row.credential_id]);
  if (req.session.deviceId) await run("DELETE FROM devices WHERE device_id=?",[req.session.deviceId]);
  await new Promise((resolve, reject) => req.session.regenerate(error => error ? reject(error) : resolve()));
  const user = cleanUser(row);
  req.session.user = user;
  recordDeviceSession(req,user.id,req.body.deviceLabel);
  const csrfToken = issueCsrfToken(req.session);
  auditAccount("passkey_login_success",user.id,req);
  res.json({ user, csrfToken });
}));
app.delete("/api/passkeys/:id", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const credentialCheck = await get("SELECT * FROM users WHERE id=? AND status='approved' AND account_deleted_at IS NULL", [req.session.user.id]);
  const reauth = await verifyCredentials({ user:credentialCheck,password:String(req.body.password || "") });
  if (!reauth.ok) return res.status(401).json({ error:"Enter your current account password to remove a passkey." });
  const rows = await all("SELECT credential_id FROM passkeys WHERE user_id=?", [req.session.user.id]);
  const match = rows.find(row => crypto.createHash("sha256").update(row.credential_id).digest("base64url") === req.params.id);
  if (!match) return res.status(404).json({ error:"Passkey not found." });
  await run("DELETE FROM passkeys WHERE credential_id=? AND user_id=?", [match.credential_id,req.session.user.id]);
  auditAccount("passkey_removed",req.session.user.id,req);
  res.json({ ok:true });
}));

// Device-link setup uses a short-lived relay. The source and target derive the
// transfer key directly from ephemeral ECDH keys; this server stores only the
// encrypted bundle and a signing challenge for the target to prove it opened it.
function deviceLinkPayload(link) {
  return JSON.stringify(["orbit-device-link-v1",link.link_id,link.target_nonce,link.target_public_key,Number(link.user_id)]);
}
async function validEcdhPublicKey(value) {
  if (!validBlob(value,80,400)) return false;
  try {
    await crypto.webcrypto.subtle.importKey("spki",Buffer.from(value,"base64"),{name:"ECDH",namedCurve:"P-256"},false,[]);
    return true;
  } catch { return false; }
}
async function deviceLinkSourceRow(req, linkId) {
  return get("SELECT * FROM device_links WHERE link_id=? AND user_id=? AND source_session_id=?",
    [linkId,req.session.user.id,req.sessionID]);
}
app.get("/api/devices", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  if (!req.session.deviceId) recordDeviceSession(req,req.session.user.id);
  const rows = await all("SELECT device_id,label,created_at,last_seen_at,session_id FROM devices WHERE user_id=? ORDER BY last_seen_at DESC",
    [req.session.user.id]);
  res.json({ devices:rows.map(row => ({ id:row.device_id,label:row.label,createdAt:row.created_at,lastSeenAt:row.last_seen_at,current:row.session_id===req.sessionID })) });
}));
app.delete("/api/devices/:id", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const device = await get("SELECT device_id,session_id FROM devices WHERE device_id=? AND user_id=?", [req.params.id,req.session.user.id]);
  if (!device) return res.status(404).json({ error:"Device not found." });
  if (device.session_id === req.sessionID) return res.status(400).json({ error:"Use Sign out on this device." });
  await run("DELETE FROM devices WHERE device_id=? AND user_id=?", [device.device_id,req.session.user.id]);
  await run("DELETE FROM sessions WHERE session_id=?", [device.session_id]);
  await run("UPDATE device_links SET status='cancelled' WHERE user_id=? AND source_session_id=? AND status IN ('waiting','claimed','approved')",
    [req.session.user.id,device.session_id]);
  for (const socket of io.sockets.sockets.values()) if (socket.request.sessionID === device.session_id) socket.disconnect(true);
  auditAccount("device_signed_out_remotely",req.session.user.id,req);
  res.json({ ok:true });
}));
app.post("/api/devices/links", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const keys = await get("SELECT identity_public_key,signature_public_key FROM account_keys WHERE user_id=?", [req.session.user.id]);
  if (!keys?.identity_public_key || !keys?.signature_public_key) return res.status(409).json({ error:"Unlock and set up account encryption before linking another device." });
  const sourcePublicKey = String(req.body.sourcePublicKey || "");
  if (!await validEcdhPublicKey(sourcePublicKey)) return res.status(400).json({ error:"Invalid temporary device-link key." });
  const linkId = crypto.randomBytes(24).toString("base64url");
  const expiresAtMs = Date.now() + 5 * 60 * 1000;
  const expiresAt = new Date(expiresAtMs).toISOString().slice(0,19).replace("T"," ");
  await run("INSERT INTO device_links(link_id,user_id,source_session_id,source_public_key,status,expires_at,expires_at_ms) VALUES(?,?,?,?,'waiting',?,?)",
    [linkId,req.session.user.id,req.sessionID,sourcePublicKey,expiresAt,expiresAtMs]);
  auditAccount("device_link_created",req.session.user.id,req);
  res.status(201).json({ linkId, expiresAt:new Date(expiresAtMs).toISOString() });
}));
app.get("/api/devices/links/:id", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const link = await deviceLinkSourceRow(req,req.params.id);
  if (!link) return res.status(404).json({ error:"Device link was not found." });
  if (Number(link.expires_at_ms || 0) <= Date.now() && !["complete","cancelled"].includes(link.status)) {
    await run("UPDATE device_links SET status='cancelled' WHERE link_id=?",[link.link_id]);
    return res.json({ status:"expired" });
  }
  res.json({ status:link.status,targetPublicKey:link.status === "claimed" || link.status === "approved" ? link.target_public_key : null,
    targetLabel:link.status === "claimed" || link.status === "approved" ? link.target_label : null });
}));
app.post("/api/devices/links/:id/approve", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const link = await deviceLinkSourceRow(req,req.params.id);
  const ciphertext = String(req.body.ciphertext || "");
  if (!link || link.status !== "claimed" || Number(link.expires_at_ms || 0) <= Date.now()) return res.status(409).json({ error:"The new device request expired or changed. Start a new link." });
  if (!ciphertext.startsWith("ol:v1:") || !validBlob(ciphertext.slice(6),120,18_000)) return res.status(400).json({ error:"Invalid encrypted device-link bundle." });
  const updated = await run("UPDATE device_links SET ciphertext=?,status='approved' WHERE link_id=? AND source_session_id=? AND status='claimed' AND expires_at_ms>?",
    [ciphertext,link.link_id,req.sessionID,Date.now()]);
  if (!updated.changes) return res.status(409).json({ error:"The new device request expired or changed. Start a new link." });
  auditAccount("device_link_approved",req.session.user.id,req);
  res.json({ ok:true });
}));
app.post("/api/devices/links/:id/cancel", requireAuth, authLimiter, asyncRoute(async (req, res) => {
  const link = await deviceLinkSourceRow(req,req.params.id);
  if (!link) return res.status(404).json({ error:"Device link was not found." });
  await run("UPDATE device_links SET status='cancelled' WHERE link_id=? AND source_session_id=? AND status IN ('waiting','claimed','approved')",
    [link.link_id,req.sessionID]);
  res.json({ ok:true });
}));
app.post("/api/device-link/:id/claim", authLimiter, asyncRoute(async (req, res) => {
  if (currentUser(req)) return res.status(409).json({ error:"Sign out on this device before linking it." });
  const targetPublicKey = String(req.body.targetPublicKey || "");
  if (!await validEcdhPublicKey(targetPublicKey)) return res.status(400).json({ error:"Invalid temporary device-link key." });
  const row = await get(`SELECT d.*,u.username,u.display_name,k.identity_public_key,k.signature_public_key
    FROM device_links d JOIN users u ON u.id=d.user_id JOIN account_keys k ON k.user_id=u.id
    WHERE d.link_id=? AND d.status='waiting' AND d.expires_at_ms>? AND u.status='approved' AND u.account_deleted_at IS NULL`,
    [req.params.id,Date.now()]);
  if (!row) return res.status(404).json({ error:"This one-time link is invalid, expired, or already used." });
  const nonce = crypto.randomBytes(32).toString("base64url");
  const label = cleanDeviceLabel(req.body.label,"New browser");
  const claimed = await run(`UPDATE device_links SET target_public_key=?,target_nonce=?,target_session_id=?,target_label=?,status='claimed'
    WHERE link_id=? AND status='waiting' AND expires_at_ms>?`,
    [targetPublicKey,nonce,req.sessionID,label,row.link_id,Date.now()]);
  if (!claimed.changes) return res.status(409).json({ error:"This one-time link has already been claimed." });
  auditAccount("device_link_claimed",row.user_id,req);
  res.json({ status:"claimed",nonce,sourcePublicKey:row.source_public_key,label:row.display_name || row.username,
    identityPublicKey:row.identity_public_key,signaturePublicKey:row.signature_public_key,userId:Number(row.user_id) });
}));
app.get("/api/device-link/:id", authLimiter, asyncRoute(async (req, res) => {
  if (currentUser(req)) return res.status(409).json({ error:"Sign out on this device before linking it." });
  const link = await get("SELECT * FROM device_links WHERE link_id=? AND target_session_id=?", [req.params.id,req.sessionID]);
  if (!link) return res.status(404).json({ error:"Device link was not found." });
  if (Number(link.expires_at_ms || 0) <= Date.now() && !["complete","cancelled"].includes(link.status)) {
    await run("UPDATE device_links SET status='cancelled' WHERE link_id=?",[link.link_id]);
    return res.json({ status:"expired" });
  }
  if (link.status === "approved") {
    const keys = await get("SELECT identity_public_key,signature_public_key FROM account_keys WHERE user_id=?",[link.user_id]);
    return res.json({ status:link.status,ciphertext:link.ciphertext,nonce:link.target_nonce,
      identityPublicKey:keys?.identity_public_key,signaturePublicKey:keys?.signature_public_key,userId:Number(link.user_id) });
  }
  res.json({ status:link.status });
}));
app.post("/api/device-link/:id/complete", authLimiter, asyncRoute(async (req, res) => {
  if (currentUser(req)) return res.status(409).json({ error:"Sign out on this device before linking it." });
  const link = await get("SELECT * FROM device_links WHERE link_id=? AND target_session_id=? AND status='approved' AND expires_at_ms>?",
    [req.params.id,req.sessionID,Date.now()]);
  const signature = String(req.body.signature || "");
  if (!link || !validBlob(signature,80,200)) return res.status(400).json({ error:"Device link could not be verified." });
  const keys = await get("SELECT signature_public_key FROM account_keys WHERE user_id=?",[link.user_id]);
  let verified = false;
  try {
    const publicKey = await crypto.webcrypto.subtle.importKey("spki",Buffer.from(keys.signature_public_key,"base64"),
      {name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
    verified = await crypto.webcrypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},publicKey,
      Buffer.from(signature,"base64"),Buffer.from(deviceLinkPayload(link),"utf8"));
  } catch { verified = false; }
  if (!verified) return res.status(400).json({ error:"Device link could not be verified." });
  const completed = await run(`UPDATE device_links SET status='complete',completed_at=CURRENT_TIMESTAMP
    WHERE link_id=? AND target_session_id=? AND status='approved' AND expires_at_ms>?`,[link.link_id,req.sessionID,Date.now()]);
  if (!completed.changes) return res.status(409).json({ error:"Device link was already completed or expired." });
  const user = await approvedUserById(link.user_id);
  if (!user) return res.status(400).json({ error:"This account is no longer active." });
  if (req.session.deviceId) await run("DELETE FROM devices WHERE device_id=?",[req.session.deviceId]);
  await new Promise((resolve,reject) => req.session.regenerate(error => error ? reject(error) : resolve()));
  req.session.user = cleanUser(user);
  recordDeviceSession(req,user.id,req.body.deviceLabel);
  auditAccount("device_link_completed",user.id,req);
  const csrfToken = issueCsrfToken(req.session);
  res.json({ ok:true,user:cleanUser(user),csrfToken });
}));
app.post("/api/device-link/:id/cancel", authLimiter, asyncRoute(async (req, res) => {
  if (currentUser(req)) return res.status(409).json({ error:"Sign out on this device before cancelling the link." });
  const result = await run(`UPDATE device_links SET status='cancelled' WHERE link_id=? AND target_session_id=?
    AND status IN ('claimed','approved')`,[req.params.id,req.sessionID]);
  if (!result.changes) return res.status(404).json({ error:"Device-link request was not found." });
  res.json({ ok:true });
}));
setInterval(() => {
  try { run("DELETE FROM device_links WHERE expires_at_ms < ?",[Date.now() - 24*60*60*1000]); }
  catch (error) { logger.error("device_link_cleanup_failed",{error}); }
},60*60*1000).unref();

const ATTACH_KEYS_LIMIT = 50;
app.post("/api/conversations/:id/keys", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const wraps = req.body.wraps;
  const conversation = await get("SELECT current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Conversation not found." });
  }
  if (Number(conversation.current_key_epoch) !== 0) return res.status(409).json({ error: "Use the current key epoch endpoint." });
  if (!Array.isArray(wraps) || !wraps.length || wraps.length > ATTACH_KEYS_LIMIT) {
    return res.status(400).json({ error: "Invalid key wraps payload." });
  }
  for (const wrap of wraps) {
    if (!wrap || !Number.isInteger(wrap.userId) || !validWrapBlob(wrap.blob)) {
      return res.status(400).json({ error: "Invalid key wrap entry." });
    }
    if (!(await isMember(conversationId, wrap.userId))) {
      return res.status(403).json({ error: "Key wrap target is not a conversation member." });
    }
  }
  // Existing member wraps are never overwritten. This prevents one member
  // from silently replacing another member's conversation key with a wrap of
  // an attacker-chosen key. New members/keys are backfilled only when absent.
  let stored = 0, skipped = 0;
  db.exec("BEGIN IMMEDIATE");
  try {
    const existing = new Set(all("SELECT user_id FROM conversation_keys WHERE conversation_id=?", [conversationId])
      .map(row => Number(row.user_id)));
    for (const wrap of wraps) {
      if (existing.has(wrap.userId)) { skipped += 1; continue; }
      run(`INSERT INTO conversation_keys(conversation_id,user_id,wrapped_key) VALUES(?,?,?)`,
        [conversationId, wrap.userId, wrap.blob]);
      existing.add(wrap.userId);
      stored += 1;
    }
    db.exec("COMMIT");
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw error;
  }
  io.to(`conversation:${conversationId}`).emit("keys-refresh", { conversationId, by: req.session.user.id });
  res.json({ ok: true, count: stored, skipped });
}));

// Returns the viewer's own wrap (or null) plus which members already have
// wraps, so a client that holds the conversation key can backfill missing
// members when they provision keys later.
app.get("/api/conversations/:id/key", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const conversation = await get("SELECT current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Conversation not found." });
  }
  const epoch = Number(conversation.current_key_epoch) || 0;
  const mine = epoch === 0
    ? await get("SELECT wrapped_key FROM conversation_keys WHERE conversation_id=? AND user_id=?", [conversationId, req.session.user.id])
    : await get("SELECT wrapped_key FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=? AND user_id=?",
      [conversationId, epoch, req.session.user.id]);
  const members = epoch === 0
    ? await all("SELECT user_id FROM conversation_keys WHERE conversation_id=?", [conversationId])
    : await all("SELECT user_id FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=?", [conversationId, epoch]);
  res.json({
    epoch,
    wrappedKey: mine?.wrapped_key || null,
    wrappedFor: members.map(m => m.user_id)
  });
}));

app.get("/api/conversations/:id/key-epochs", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  if (!Number.isInteger(conversationId) || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Conversation not found." });
  }
  const epochs = await all("SELECT epoch,created_at FROM conversation_key_epochs WHERE conversation_id=? ORDER BY epoch", [conversationId]);
  const keys = [];
  for (const item of epochs) {
    const wrap = Number(item.epoch) === 0
      ? await get("SELECT wrapped_key FROM conversation_keys WHERE conversation_id=? AND user_id=?", [conversationId, req.session.user.id])
      : await get("SELECT wrapped_key FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=? AND user_id=?",
        [conversationId, item.epoch, req.session.user.id]);
    keys.push({ epoch: Number(item.epoch), createdAt: item.created_at, wrappedKey: wrap?.wrapped_key || null });
  }
  res.json({ epochs: keys });
}));

app.post("/api/conversations/:id/epochs/:epoch/keys", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  const epoch = Number(req.params.epoch);
  const conversation = await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId]);
  if (!conversation || conversation.type !== "group" || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Group not found." });
  }
  if (!isGroupAdmin(conversationId, req.session.user.id)) return res.status(403).json({ error: "Only group admins can rotate the conversation key." });
  if (!Number.isSafeInteger(epoch) || epoch < 1 || epoch !== Number(conversation.current_key_epoch)) {
    return res.status(409).json({ error: "This key epoch is no longer current." });
  }
  const wraps = req.body?.wraps;
  if (!Array.isArray(wraps) || wraps.length < 1 || wraps.length > ATTACH_KEYS_LIMIT) {
    return res.status(400).json({ error: "A rotation must include one key wrap for every current group member." });
  }
  const members = await all(`SELECT m.user_id,k.identity_public_key FROM memberships m
    LEFT JOIN account_keys k ON k.user_id=m.user_id WHERE m.conversation_id=?`, [conversationId]);
  if (members.some(member => !member.identity_public_key)) return res.status(409).json({ error: "Every current member must set up encryption before this key can be rotated." });
  const expected = new Set(members.map(member => Number(member.user_id)));
  const supplied = new Set();
  for (const wrap of wraps) {
    if (!wrap || !Number.isSafeInteger(wrap.userId) || !validWrapBlob(wrap.blob) || supplied.has(wrap.userId)) {
      return res.status(400).json({ error: "Invalid or duplicate key wrap entry." });
    }
    supplied.add(wrap.userId);
  }
  if (supplied.size !== expected.size || [...expected].some(userId => !supplied.has(userId))) {
    return res.status(400).json({ error: "The rotation must cover every current member exactly once." });
  }
  db.exec("BEGIN IMMEDIATE");
  try {
    const fresh = get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId]);
    if (!fresh || fresh.type !== "group" || Number(fresh.current_key_epoch) !== epoch || !isMemberSync(conversationId, req.session.user.id) || !isGroupAdmin(conversationId, req.session.user.id)) {
      db.exec("ROLLBACK");
      return res.status(409).json({ error: "Group membership or key epoch changed before rotation." });
    }
    const freshMembers = all("SELECT m.user_id,k.identity_public_key FROM memberships m LEFT JOIN account_keys k ON k.user_id=m.user_id WHERE m.conversation_id=?", [conversationId]);
    const freshExpected = new Set(freshMembers.map(member => Number(member.user_id)));
    if (freshMembers.some(member => !member.identity_public_key) || supplied.size !== freshExpected.size || [...freshExpected].some(userId => !supplied.has(userId))) {
      db.exec("ROLLBACK");
      return res.status(409).json({ error: "The group roster changed. Prepare one key wrap for each current member." });
    }
    const existing = all("SELECT user_id,wrapped_key FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=?", [conversationId, epoch]);
    if (existing.length) {
      const old = new Map(existing.map(row => [Number(row.user_id), row.wrapped_key]));
      if (old.size !== wraps.length || wraps.some(wrap => old.get(wrap.userId) !== wrap.blob)) {
        db.exec("ROLLBACK");
        return res.status(409).json({ error: "This key epoch already has different wraps." });
      }
      db.exec("COMMIT");
      return res.json({ ok: true, duplicate: true, epoch });
    }
    for (const wrap of wraps) {
      run("INSERT INTO conversation_epoch_keys(conversation_id,epoch,user_id,wrapped_key) VALUES(?,?,?,?)",
        [conversationId, epoch, wrap.userId, wrap.blob]);
    }
    db.exec("COMMIT");
  } catch (error) {
    try { db.exec("ROLLBACK"); } catch { /* already rolled back */ }
    throw error;
  }
  io.to(`conversation:${conversationId}`).emit("keys-refresh", { conversationId, epoch, by: req.session.user.id });
  res.json({ ok: true, duplicate: false, epoch });
}));

// Member roster with public keys: lets any member's client backfill missing
// conversation-key wraps (e.g. after a participant upgrades from an old
// version and provisions keys for the first time).
app.get("/api/conversations/:id/members", requireAuth, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  if (!Number.isInteger(conversationId) || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Conversation not found." });
  }
  res.json(await all(`SELECT u.id,u.username,u.display_name,k.identity_public_key AS public_key,
      k.signature_public_key,COALESCE(r.role,'member') AS role
    FROM memberships mm
    JOIN users u ON u.id=mm.user_id
    LEFT JOIN account_keys k ON k.user_id=u.id
    LEFT JOIN conversation_group_roles r ON r.conversation_id=mm.conversation_id AND r.user_id=mm.user_id
    WHERE mm.conversation_id=?`, [conversationId]));
}));

// ---------------------------------------------------------------------------
// Encrypted chunked attachments (orbit-attach-v1)
//
// The server stores opaque ciphertext chunks plus minimal metadata. It can
// never read file names, contents, or keys: the attachment manifest is a
// single conversation-key-encrypted blob (meta_cipher).
//
// All routes verify session + conversation membership on every call; chunk
// uploads additionally require the uploader to be the transfer's sender.
// ---------------------------------------------------------------------------
function validateTransferShape(size, chunkSize, chunkCount, metaCipher) {
  if (!Number.isInteger(size) || size < 1 || size > Number.MAX_SAFE_INTEGER) return "Invalid file size.";
  if (!Number.isInteger(chunkSize) || chunkSize < attachmentConfig.minChunkBytes || chunkSize > attachmentConfig.chunkMaxBytes) {
    return "Chunk size outside the configured transfer limits.";
  }
  const expectedCount = Math.ceil(size / chunkSize);
  if (!Number.isInteger(chunkCount) || chunkCount !== expectedCount) {
    return "Chunk count does not match the file size and chunk size.";
  }
  if (chunkCount > attachmentConfig.maxChunkCount) return "Too many chunks for one transfer.";
  if (typeof metaCipher !== "string" || !metaCipher.startsWith("om:v1:") || metaCipher.length > 128_000) {
    return "Invalid attachment metadata blob.";
  }
  return null;
}

function attachmentMessageJson(row) {
  const attachment = row.att_id ? {
    id: row.att_id,
    metaCipher: row.att_meta_cipher,
    size: row.att_total_size,
    chunkSize: row.att_chunk_size,
    chunkCount: row.att_chunk_count,
    status: row.att_status,
    keyEpoch: Number(row.att_key_epoch) || 0
  } : null;
  return {
    id: row.m_id, conversation_id: row.m_conversation_id, sender_id: row.m_sender_id,
    username: row.m_username, body: row.m_body, client_message_id: row.m_client_message_id,
    deleted_at: row.m_deleted_at, signature_public_key: row.m_signature_public_key,
    created_at: row.m_created_at,
    key_epoch: Number(row.m_key_epoch) || 0,
    attachment_name: row.m_attachment_name, attachment_mime: row.m_attachment_mime,
    attachment_size: row.m_attachment_size, attachment_id: row.m_attachment_id || (attachment ? attachment.id : null),
    attachment
  };
}
const MESSAGE_WITH_ATTACHMENT_SQL = `
  SELECT m.id AS m_id, m.conversation_id AS m_conversation_id, m.sender_id AS m_sender_id,
    u.username AS m_username, m.body AS m_body, m.client_message_id AS m_client_message_id,
    m.deleted_at AS m_deleted_at, m.key_epoch AS m_key_epoch, k.signature_public_key AS m_signature_public_key,
    m.attachment_name AS m_attachment_name,
    m.attachment_mime AS m_attachment_mime, m.attachment_size AS m_attachment_size,
    m.attachment_id AS m_attachment_id, m.created_at AS m_created_at,
    a.id AS att_id, a.meta_cipher AS att_meta_cipher, a.total_size AS att_total_size,
    a.chunk_size AS att_chunk_size, a.chunk_count AS att_chunk_count, a.status AS att_status,
    a.key_epoch AS att_key_epoch
  FROM messages m JOIN users u ON u.id=m.sender_id
  LEFT JOIN account_keys k ON k.user_id=m.sender_id
  LEFT JOIN attachments a ON a.id=m.attachment_id
  WHERE m.id=?`;
async function createAttachmentMessage(attachment) {
  const result = await run("INSERT INTO messages(conversation_id,sender_id,attachment_id,client_message_id,key_epoch) VALUES(?,?,?,?,?)",
    [attachment.conversation_id, attachment.sender_id, attachment.id, attachment.id, Number(attachment.key_epoch) || 0]);
  const row = await get(MESSAGE_WITH_ATTACHMENT_SQL, [result.id]);
  const message = attachmentMessageJson(row);
  io.to(`conversation:${attachment.conversation_id}`).emit("new-message", message);
  return message;
}

app.post("/api/conversations/:id/attachments/init", requireAuth, uploadLimiter, asyncRoute(async (req, res) => {
  const conversationId = Number(req.params.id);
  if (!Number.isInteger(conversationId) || !(await isMember(conversationId, req.session.user.id))) {
    return res.status(404).json({ error: "Conversation not found." });
  }
  const conversation = await get("SELECT current_key_epoch,announcement_only FROM conversations WHERE id=?", [conversationId]);
  const keyEpoch = Number.isSafeInteger(req.body?.keyEpoch) ? req.body.keyEpoch : 0;
  if (keyEpoch !== Number(conversation.current_key_epoch || 0)) return res.status(409).json({ error: "The group key changed. Refresh before uploading." });
  if (Number(conversation.announcement_only) && !isGroupAdmin(conversationId, req.session.user.id)) {
    return res.status(403).json({ error: "Only group admins can post attachments while announcements are enabled." });
  }
  if (keyEpoch > 0) {
    const readyCount = await get("SELECT COUNT(*) AS count FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=?", [conversationId, keyEpoch]);
    const memberCount = await get("SELECT COUNT(*) AS count FROM memberships WHERE conversation_id=?", [conversationId]);
    if (Number(readyCount?.count) !== Number(memberCount?.count)) return res.status(409).json({ error: "The new group key is not ready on every member device yet." });
  }
  const error = validateTransferShape(Number(req.body.size), Number(req.body.chunkSize), Number(req.body.chunkCount), req.body.metaCipher);
  if (error) return res.status(400).json({ error });
  // The client generates the attachment id: chunk encryption keys derive from
  // it (HKDF), so it must exist before the first chunk is sealed.
  const attachmentId = typeof req.body.attachmentId === "string" && /^[0-9a-f-]{36}$/i.test(req.body.attachmentId)
    ? req.body.attachmentId
    : crypto.randomUUID();
  const size = Number(req.body.size), chunkCount = Number(req.body.chunkCount), chunkSize = Number(req.body.chunkSize);
  const pending = await get("SELECT COUNT(*) AS count FROM attachments WHERE sender_id=? AND status='pending' AND expires_at > CURRENT_TIMESTAMP", [req.session.user.id]);
  if (Number(pending?.count || 0) >= attachmentConcurrency.maxPendingPerUser) {
    return res.status(429).json({ error: "Too many unfinished attachment transfers. Complete or cancel one before starting another." });
  }
  await ensureStorageCapacity(size, chunkCount);
  const expiresAt = new Date(Date.now() + attachmentConfig.staleHours * 3600 * 1000)
    .toISOString().replace("T", " ").slice(0, 19);
  try {
    await run(`INSERT INTO attachments(id,conversation_id,sender_id,meta_cipher,total_size,chunk_size,chunk_count,status,expires_at,key_epoch)
      VALUES(?,?,?,?,?,?,?,'pending',?,?)`,
      [attachmentId, conversationId, req.session.user.id, req.body.metaCipher, size, chunkSize, chunkCount, expiresAt, keyEpoch]);
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) return res.status(409).json({ error: "This transfer id already exists." });
    throw e;
  }
  res.status(201).json({ id: attachmentId, chunkSize, chunkCount, size, expiresAt });
}));

// Upload one encrypted chunk. The body is streamed to a private temp file with
// backpressure and a hard byte cap; it is never buffered wholesale in memory.
// The server computes the ciphertext SHA-256, commits the chunk row, then
// atomically renames the temp file into place. A conflicting duplicate never
// overwrites bytes that were already accepted.
function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  error.expose = true;
  return error;
}
async function receiveChunkToTemp(req, tempPath, maxBytes) {
  const declared = Number(req.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw httpError(413, "Chunk exceeds the configured size cap.");
  }
  const handle = await fs.promises.open(tempPath, "wx", 0o600);
  const hash = crypto.createHash("sha256");
  let size = 0;
  let failure = null;
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBytes) throw httpError(413, "Chunk exceeds the configured size cap.");
      hash.update(chunk);
      await handle.write(chunk);
    }
  } catch (error) {
    failure = error;
  } finally {
    await handle.close().catch(() => {});
  }
  if (failure) {
    await fs.promises.unlink(tempPath).catch(() => {});
    throw failure;
  }
  if (size === 0) {
    await fs.promises.unlink(tempPath).catch(() => {});
    throw httpError(400, "Empty chunk upload.");
  }
  return { size, sha256: hash.digest("hex") };
}
const chunkUploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: envNumber("ATTACHMENT_CHUNKS_PER_WINDOW", 3000, 100, 100_000),
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: req => `user:${req.session.user.id}`
});
const chunkConcurrencyGuard = createConcurrencyGuard({
  globalLimit: attachmentConcurrency.global,
  perUserLimit: attachmentConcurrency.perUser,
  message: "Too many attachment chunks are being uploaded right now. Retry shortly."
});
app.put("/api/attachments/:id/chunks/:index", requireAuth, chunkConcurrencyGuard, chunkUploadLimiter,
  asyncRoute(async (req, res) => {
    const attachmentId = String(req.params.id || "");
    const chunkIndex = Number(req.params.index);
    if (!/^[0-9a-f-]{36}$/i.test(attachmentId) || !Number.isInteger(chunkIndex) || chunkIndex < 0) {
      return res.status(400).json({ error: "Invalid chunk request." });
    }
    const attachment = await get("SELECT * FROM attachments WHERE id=?", [attachmentId]);
    if (!attachment || !(await isMember(attachment.conversation_id, req.session.user.id))) {
      return res.status(404).json({ error: "Attachment not found." });
    }
    if (attachment.sender_id !== req.session.user.id) return res.status(403).json({ error: "Only the transfer's sender can upload chunks." });
    if (attachment.status !== "pending") return res.status(409).json({ error: "This transfer is no longer accepting chunks." });
    if (chunkIndex >= attachment.chunk_count) return res.status(400).json({ error: "Chunk index is outside the transfer." });

    const dir = path.join(attachmentsDir, attachmentId);
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
    const finalPath = attachmentPath(attachmentId, chunkIndex);
    const tempPath = path.join(dir, `${chunkIndex}.${crypto.randomUUID()}.part`);
    // Bound a chunk by the transfer's declared geometry, not just the global
    // per-PUT cap. Otherwise a 64 KiB declared transfer could store 64 MiB per
    // chunk, defeating the quota checked when the transfer was initialized.
    const declaredChunk = Number(attachment.chunk_size);
    const declaredTotal = Number(attachment.total_size);
    const remaining = declaredTotal - chunkIndex * declaredChunk;
    const chunkCap = Math.min(declaredChunk, remaining) + CHUNK_OVERHEAD;
    if (!Number.isFinite(chunkCap) || chunkCap < 1 || chunkCap > attachmentConfig.chunkMaxBytes + CHUNK_OVERHEAD) {
      return res.status(400).json({ error: "Invalid chunk geometry for this transfer." });
    }
    const received = await receiveChunkToTemp(req, tempPath, chunkCap);

    // Any error after streaming must remove the temp file; on success the
    // rename consumes it, so a final unlink is always harmless.
    try {
      const assertCapacity = () => {
        if (attachmentBytesUsed + received.size > attachmentConfig.capBytes) {
          throw httpError(507, "Attachment storage quota is full. An administrator must free disk space.");
        }
      };

      // The transfer may have completed or been cancelled while the body streamed.
      const current = await get("SELECT status FROM attachments WHERE id=?", [attachmentId]);
      if (!current || current.status !== "pending") {
        return res.status(409).json({ error: "This transfer is no longer accepting chunks." });
      }

      const commit = async () => {
        try {
          await run(`INSERT INTO attachment_chunks(attachment_id,chunk_index,ciphertext_size,ciphertext_sha256) VALUES(?,?,?,?)`,
            [attachmentId, chunkIndex, received.size, received.sha256]);
        } catch (error) {
          if (!String(error.message).includes("UNIQUE")) throw error;
          const existing = await get("SELECT ciphertext_size,ciphertext_sha256 FROM attachment_chunks WHERE attachment_id=? AND chunk_index=?", [attachmentId, chunkIndex]);
          if (!existing || existing.ciphertext_sha256 !== received.sha256 || Number(existing.ciphertext_size) !== received.size) {
            return res.status(409).json({ error: "This chunk index was already uploaded with different content." });
          }
          // Same bytes were already committed. Repair a missing file if needed.
          try {
            await fs.promises.access(finalPath, fs.constants.F_OK);
            return res.json({ ok: true, chunkIndex, size: received.size, sha256: received.sha256, duplicate: true });
          } catch {
            assertCapacity();
            await fs.promises.rename(tempPath, finalPath);
            attachmentBytesUsed += received.size;
            return res.json({ ok: true, chunkIndex, size: received.size, sha256: received.sha256, duplicate: true, repaired: true });
          }
        }
        assertCapacity();
        try {
          await fs.promises.rename(tempPath, finalPath);
        } catch (error) {
          await run("DELETE FROM attachment_chunks WHERE attachment_id=? AND chunk_index=? AND ciphertext_sha256=?", [attachmentId, chunkIndex, received.sha256]).catch(() => {});
          throw error;
        }
        attachmentBytesUsed += received.size;
        return res.json({ ok: true, chunkIndex, size: received.size, sha256: received.sha256 });
      };
      return await commit();
    } finally {
      await fs.promises.unlink(tempPath).catch(() => {});
    }
  }));

// Transfer state for resumable uploads: index list of chunks already stored.
app.get("/api/attachments/:id", requireAuth, asyncRoute(async (req, res) => {
  const attachmentId = String(req.params.id || "");
  if (!/^[0-9a-f-]{36}$/i.test(attachmentId)) return res.status(400).json({ error: "Invalid attachment id." });
  const attachment = await get("SELECT * FROM attachments WHERE id=?", [attachmentId]);
  if (!attachment || !(await isMember(attachment.conversation_id, req.session.user.id))) {
    return res.status(404).json({ error: "Attachment not found." });
  }
  const payload = {
    id: attachment.id,
    conversationId: attachment.conversation_id,
    senderId: attachment.sender_id,
    size: attachment.total_size,
    chunkSize: attachment.chunk_size,
    chunkCount: attachment.chunk_count,
    status: attachment.status,
    metaCipher: attachment.meta_cipher,
    keyEpoch: Number(attachment.key_epoch) || 0,
    createdAt: attachment.created_at,
    completedAt: attachment.completed_at
  };
  if (attachment.status === "pending" && attachment.sender_id === req.session.user.id) {
    const rows = await all("SELECT chunk_index FROM attachment_chunks WHERE attachment_id=? ORDER BY chunk_index", [attachmentId]);
    payload.uploadedChunks = rows.map(r => r.chunk_index);
  }
  res.json(payload);
}));

app.post("/api/attachments/:id/complete", requireAuth, asyncRoute(async (req, res) => {
  const attachmentId = String(req.params.id || "");
  if (!/^[0-9a-f-]{36}$/i.test(attachmentId)) return res.status(400).json({ error: "Invalid attachment id." });
  const attachment = await get("SELECT * FROM attachments WHERE id=?", [attachmentId]);
  if (!attachment || !(await isMember(attachment.conversation_id, req.session.user.id))) {
    return res.status(404).json({ error: "Attachment not found." });
  }
  if (attachment.sender_id !== req.session.user.id) return res.status(403).json({ error: "Only the transfer's sender can complete it." });
  const conversation = await get("SELECT current_key_epoch,announcement_only FROM conversations WHERE id=?", [attachment.conversation_id]);
  if (Number(attachment.key_epoch || 0) !== Number(conversation?.current_key_epoch || 0)) {
    return res.status(409).json({ error: "The group key changed while this upload was pending. Cancel it and upload again." });
  }
  if (Number(conversation?.announcement_only) && !isGroupAdmin(attachment.conversation_id, req.session.user.id)) {
    return res.status(403).json({ error: "Only group admins can post attachments while announcements are enabled." });
  }
  if (attachment.status !== "pending") return res.status(409).json({ error: "This transfer is already complete." });
  const rows = await all("SELECT chunk_index FROM attachment_chunks WHERE attachment_id=? ORDER BY chunk_index", [attachmentId]);
  const indexes = new Set(rows.map(r => r.chunk_index));
  const missing = [];
  for (let i = 0; i < attachment.chunk_count; i++) if (!indexes.has(i)) missing.push(i);
  if (missing.length) {
    return res.status(409).json({ error: `Transfer is incomplete: ${missing.length} chunk(s) missing.`, missing: missing.slice(0, 50) });
  }
  const completed = await run(`UPDATE attachments SET status='complete',completed_at=CURRENT_TIMESTAMP,expires_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'`, [attachmentId]);
  if (!completed.changes) return res.status(409).json({ error: "This transfer is already complete." });
  const message = await createAttachmentMessage(attachment);
  res.status(201).json(message);
}));

// Sender-side cancellation of an unfinished transfer.
app.post("/api/attachments/:id/cancel", requireAuth, asyncRoute(async (req, res) => {
  const attachmentId = String(req.params.id || "");
  if (!/^[0-9a-f-]{36}$/i.test(attachmentId)) return res.status(400).json({ error: "Invalid attachment id." });
  const attachment = await get("SELECT * FROM attachments WHERE id=?", [attachmentId]);
  if (!attachment || !(await isMember(attachment.conversation_id, req.session.user.id))) {
    return res.status(404).json({ error: "Attachment not found." });
  }
  if (attachment.sender_id !== req.session.user.id) return res.status(403).json({ error: "Only the transfer's sender can cancel it." });
  if (attachment.status !== "pending") return res.status(409).json({ error: "Completed transfers cannot be cancelled." });
  const removed = await run("DELETE FROM attachments WHERE id=? AND status='pending'", [attachmentId]);
  if (!removed.changes) return res.status(409).json({ error: "This transfer is no longer pending." });
  await deleteAttachmentStorage(attachmentId);
  res.json({ ok: true });
}));

// Encrypted chunk download (members only, after transfer completion). Streams
// ciphertext with byte-range support so partial downloads can resume.
app.get("/api/attachments/:id/chunks/:index", requireAuth, asyncRoute(async (req, res) => {
  const attachmentId = String(req.params.id || "");
  const chunkIndex = Number(req.params.index);
  if (!/^[0-9a-f-]{36}$/i.test(attachmentId) || !Number.isInteger(chunkIndex) || chunkIndex < 0) {
    return res.status(400).json({ error: "Invalid chunk request." });
  }
  const attachment = await get("SELECT * FROM attachments WHERE id=?", [attachmentId]);
  if (!attachment || !(await isMember(attachment.conversation_id, req.session.user.id))) {
    return res.status(404).json({ error: "Attachment not found." });
  }
  if (attachment.status !== "complete") return res.status(409).json({ error: "Attachment is not available yet." });
  if (chunkIndex >= attachment.chunk_count) return res.status(400).json({ error: "Chunk index is outside the transfer." });
  const chunkRow = await get("SELECT * FROM attachment_chunks WHERE attachment_id=? AND chunk_index=?", [attachmentId, chunkIndex]);
  const filePath = attachmentPath(attachmentId, chunkIndex);
  let stat;
  try { stat = await fs.promises.stat(filePath); } catch {
    const err = new Error("Chunk data is not available.");
    err.status = 410; err.expose = true;
    throw err;
  }
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("Accept-Ranges", "bytes");
  if (chunkRow) res.setHeader("X-Orbit-Chunk-Sha256", chunkRow.ciphertext_sha256);
  const range = req.headers.range;
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(String(range));
    if (match && (match[1] || match[2])) {
      let start = match[1] ? Number(match[1]) : Math.max(0, stat.size - Number(match[2]));
      let end = match[2] && match[1] ? Number(match[2]) : stat.size - 1;
      end = Math.min(end, stat.size - 1);
      if (Number.isSafeInteger(start) && Number.isSafeInteger(end) && start <= end && start < stat.size) {
        res.status(206);
        res.setHeader("Content-Range", `bytes ${start}-${end}/${stat.size}`);
        res.setHeader("Content-Length", end - start + 1);
        return fs.createReadStream(filePath, { start, end }).pipe(res);
      }
    }
    res.status(416);
    res.setHeader("Content-Range", `bytes */${stat.size}`);
    return res.end();
  }
  res.setHeader("Content-Length", stat.size);
  fs.createReadStream(filePath).pipe(res);
}));

// The legacy plaintext upload path is retired: attachments are now always
// encrypted client-side before upload. Old attachment downloads keep working.
app.post("/api/conversations/:id/upload", requireAuth, (req, res) => {
  res.status(410).json({ error: "This upload endpoint was replaced by encrypted chunked attachments. Update Orbit." });
});

app.get("/api/files/:fileId", requireAuth, asyncRoute(async (req, res) => {
  const row = await get("SELECT * FROM messages WHERE attachment_id=? LIMIT 1", [String(req.params.fileId)]);
  if (!row || !(await isMember(row.conversation_id, req.session.user.id))) return res.status(404).json({ error: "File not found." });
  const filePath = path.join(uploadDir, path.basename(row.attachment_id));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "File is no longer available." });
  const mime = String(row.attachment_mime || "application/octet-stream").split(";")[0].trim();
  const stat = fs.statSync(filePath);
  const disposition = /^(image|audio)\//i.test(mime) ? "inline" : "attachment";
  res.setHeader("Content-Type", mime);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Disposition", `${disposition}; filename="${safeFileName(row.attachment_name)}"`);
  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Cache-Control", "private, no-store");
  const range = req.headers.range;
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!match || (!match[1] && !match[2])) { res.status(416).setHeader("Content-Range", `bytes */${stat.size}`); return res.end(); }
    let start = match[1] ? Number(match[1]) : Math.max(0, stat.size - Number(match[2]));
    let end = match[2] && match[1] ? Number(match[2]) : stat.size - 1;
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= stat.size) {
      res.status(416).setHeader("Content-Range", `bytes */${stat.size}`); return res.end();
    }
    end = Math.min(end, stat.size - 1);
    res.status(206);
    res.setHeader("Content-Range", `bytes ${start}-${end}/${stat.size}`);
    res.setHeader("Content-Length", end - start + 1);
    return fs.createReadStream(filePath, { start, end }).pipe(res);
  }
  res.setHeader("Content-Length", stat.size);
  fs.createReadStream(filePath).pipe(res);
}));

io.use(async (socket, next) => {
  try {
    const origin = socket.request.headers.origin;
    if (origin) {
      const forwardedProto = String(socket.request.headers["x-forwarded-proto"] || "").split(",")[0].trim();
      const proto = forwardedProto || (socket.request.connection?.encrypted ? "https" : "http");
      const host = socket.request.headers.host;
      const expected = normalizeOrigin(process.env.APP_ORIGIN || `${proto}://${host}`);
      if (!expected || normalizeOrigin(origin) !== expected) return next(new Error("Cross-origin socket refused."));
    }
    const user = socket.request.session?.user;
    if (!user || user.status !== "approved") return next(new Error("Sign in with an approved account."));
    const current = await approvedUserById(user.id);
    if (!current) return next(new Error("Account is not approved."));
    socket.user = cleanUser(current);
    next();
  } catch (e) { next(e); }
});
// ORBIT_SECURITY_PATCH_V1: per-account socket message rate limit.
const SOCKET_RATE_WINDOW = 60_000;
const SOCKET_RATE_MAX = 30;
const socketMessageTimes = new Map();
const callActionTimes = new Map();
const callSignalTimes = new Map();
function allowSocketMessage(userId) {
  const now = Date.now();
  const recent = (socketMessageTimes.get(userId) || []).filter(time => now - time < SOCKET_RATE_WINDOW);
  if (recent.length >= SOCKET_RATE_MAX) {
    socketMessageTimes.set(userId, recent);
    return false;
  }
  recent.push(now);
  socketMessageTimes.set(userId, recent);
  return true;
}
function allowRate(map, key, max) {
  const now = Date.now();
  const recent = (map.get(key) || []).filter(time => now - time < SOCKET_RATE_WINDOW);
  if (recent.length >= max) { map.set(key, recent); return false; }
  recent.push(now);
  map.set(key, recent);
  return true;
}
// Periodic cleanup so the rate-limit map cannot grow without bound.
setInterval(() => {
  const now = Date.now();
  for (const map of [socketMessageTimes, callActionTimes, callSignalTimes, attentionPolicyTimes]) {
    for (const [userId, times] of map) {
      const recent = times.filter(time => now - time < SOCKET_RATE_WINDOW);
      if (recent.length) map.set(userId, recent);
      else map.delete(userId);
    }
  }
}, 10 * 60_000).unref();
async function refreshSocketUser(socket) {
  const user = await approvedUserById(socket.user.id);
  if (!user) {
    socket.disconnect(true);
    return false;
  }
  socket.user = cleanUser(user);
  return true;
}

io.on("connection", socket => {
  const uid = String(socket.user.id);
  if (!onlineUsers.has(uid)) onlineUsers.set(uid, new Set());
  onlineUsers.get(uid).add(socket.id);
  socket.join(`user:${uid}`);
  for (const call of activeCalls.values()) {
    const callerRejoined = call.callerId === Number(socket.user.id) && !call.callerSocketId;
    const calleeRejoined = call.calleeId === Number(socket.user.id) && call.status !== "ringing" && !call.calleeSocketId;
    if (!callerRejoined && !calleeRejoined) continue;
    if (callerRejoined) call.callerSocketId = socket.id;
    if (calleeRejoined) call.calleeSocketId = socket.id;
    const peerId = callerRejoined ? call.calleeId : call.callerId;
    socket.emit("call:resumed", { callId:call.id, peerId, status:call.status });
    const queued = call.pendingSignals?.get(Number(socket.user.id)) || [];
    for (const signal of queued) socket.emit("call:signal", signal);
    call.pendingSignals?.delete(Number(socket.user.id));
  }
  // Fail closed until this device publishes its private ring rules.
  attentionVisibilityBySocket.set(socket.id, new Set());
  attentionCallAccessBySocket.set(socket.id, new Set());
  attentionCallKnockBySocket.set(socket.id, new Set());
  emitPresence();

  socket.on("attention:visibility", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error:"Account is no longer active." });
      if (!allowRate(attentionPolicyTimes, socket.user.id, 30)) return ack({ error:"Attention settings are updating too quickly." });
      if (!Array.isArray(payload?.visibleTo) || payload.visibleTo.length > 500) return ack({ error:"Invalid visibility recipients." });
      if (!Array.isArray(payload?.allowCallsFrom) || payload.allowCallsFrom.length > 500 ||
          payload.knockCallsFrom !== undefined && (!Array.isArray(payload.knockCallsFrom) || payload.knockCallsFrom.length > 500)) return ack({ error:"Invalid call recipients." });
      const requested = [...new Set(payload.visibleTo.map(Number))];
      const callRequested = [...new Set(payload.allowCallsFrom.map(Number))];
      const knockRequested = [...new Set((payload.knockCallsFrom || []).map(Number))];
      if (requested.some(id => !Number.isInteger(id) || id < 1) || callRequested.some(id => !Number.isInteger(id) || id < 1) ||
          knockRequested.some(id => !Number.isInteger(id) || id < 1)) {
        return ack({ error:"Invalid attention recipient." });
      }
      const peers = await all(`SELECT DISTINCT other.user_id AS id FROM memberships mine
        JOIN memberships other ON other.conversation_id=mine.conversation_id AND other.user_id!=mine.user_id
        JOIN conversations c ON c.id=mine.conversation_id
        WHERE mine.user_id=? AND c.type='dm'`, [socket.user.id]);
      const allowed = new Set(peers.map(row => Number(row.id)));
      attentionVisibilityBySocket.set(socket.id, new Set(requested.filter(id => allowed.has(id))));
      attentionCallAccessBySocket.set(socket.id, new Set(callRequested.filter(id => allowed.has(id))));
      attentionCallKnockBySocket.set(socket.id, new Set(knockRequested.filter(id => allowed.has(id))));
      const permittedCalls = attentionCallAccessBySocket.get(socket.id);
      for (const call of activeCalls.values()) {
        if (call.calleeId === Number(socket.user.id) && call.status === "ringing") {
          const sockets = [...(onlineUsers.get(String(call.calleeId)) || new Set())];
          const hasDirectRecipient = sockets.some(id => attentionCallAccessBySocket.get(id)?.has(call.callerId));
          const isPermitted = permittedCalls.has(call.callerId);
          const isKnock = attentionCallKnockBySocket.get(socket.id).has(call.callerId);
          if (isPermitted || isKnock) {
            emitIncomingCall(socket.id, call, !isPermitted && isKnock);
          }
          const knockOnly = !hasDirectRecipient && sockets.some(id => attentionCallKnockBySocket.get(id)?.has(call.callerId));
          if (call.knock !== knockOnly) {
            call.knock = knockOnly;
            io.to(call.callerSocketId).emit("call:mode", { callId:call.id, knock:knockOnly });
          }
        }
      }
      await emitPresence();
      ack({ ok:true });
    } catch { ack({ error:"Could not update private presence rules." }); }
  });

  socket.on("call:start", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callActionTimes, socket.user.id, 12)) return ack({ error: "Too many call actions. Try again in a minute." });
      const conversationId = Number(payload?.conversationId);
      const mode = payload?.mode;
      const start = {
        callId:payload?.callId, conversationId, mode, keyEpoch:Number(payload?.keyEpoch),
        callEpoch:Number(payload?.callEpoch), mediaKeyWrap:payload?.mediaKeyWrap, nonce:payload?.nonce,
        fromUserId:Number(payload?.fromUserId), toUserId:Number(payload?.toUserId)
      };
      if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
          Object.keys(payload).some(key => !["callId", "conversationId", "mode", "keyEpoch", "callEpoch", "mediaKeyWrap", "nonce", "fromUserId", "toUserId", "signature"].includes(key)) ||
          !Number.isInteger(conversationId) || !["audio", "video"].includes(mode) || !validCallId(start.callId) ||
          start.fromUserId !== Number(socket.user.id) || start.fromUserId === start.toUserId ||
          typeof start.mediaKeyWrap !== "string" || !start.mediaKeyWrap.startsWith("cw:v1:")) return ack({ error: "Choose a valid conversation and call type." });
      let canonicalStart;
      try { canonicalStart = OrbitCallCore.canonicalCallStart(start); }
      catch { return ack({ error:"The encrypted call invitation is invalid." }); }
      if (!await verifyCallSignature(socket.user.id, canonicalStart, payload.signature)) {
        return ack({ error:"Call identity signature could not be verified." });
      }
      if (activeCalls.has(start.callId)) {
        const existing = activeCalls.get(start.callId);
        if (existing.callerId === Number(socket.user.id) && existing.conversationId === conversationId) {
          return ack({ ok:true, callId:existing.id, duplicate:true });
        }
        return ack({ error:"This call identifier is already in use." });
      }
      const conversation = await get("SELECT type,current_key_epoch FROM conversations WHERE id=?", [conversationId]);
      if (!conversation || conversation.type !== "dm") return ack({ error: "Calls are available in one-to-one conversations." });
      const members = (await all("SELECT user_id FROM memberships WHERE conversation_id=? ORDER BY user_id", [conversationId])).map(row => Number(row.user_id));
      if (members.length !== 2 || !members.includes(Number(socket.user.id))) return ack({ error: "This conversation is not available for calls." });
      const calleeId = members.find(id => id !== Number(socket.user.id));
      if (start.toUserId !== calleeId || start.keyEpoch !== Number(conversation.current_key_epoch || 0) || start.callEpoch !== 1) {
        return ack({ error:"Refresh the conversation encryption key and start a new call." });
      }
      const occupiedCallId = activeCallByUser.get(Number(socket.user.id));
      const occupiedCall = occupiedCallId ? activeCalls.get(occupiedCallId) : null;
      if (occupiedCall) {
        if (occupiedCall.status === "ringing" && occupiedCall.conversationId === conversationId &&
            occupiedCall.callerId === calleeId && occupiedCall.calleeId === Number(socket.user.id)) {
          return ack({ ok:true, glare:true, callId:occupiedCall.id, invitation:callInvitation(occupiedCall) });
        }
        return ack({ error:"You are already in a call." });
      }
      const calleeActiveCallId = activeCallByUser.get(calleeId);
      const calleeActiveCall = calleeActiveCallId ? activeCalls.get(calleeActiveCallId) : null;
      if (calleeActiveCall) return ack({ error:"They are busy right now." });
      const calleeSocketIds = [...(onlineUsers.get(String(calleeId)) || new Set())];
      const attentionStates = calleeSocketIds.map(id => attentionCallAccessBySocket.get(id)).filter(value => value instanceof Set);
      const callRecipients = attentionStates.length
        ? calleeSocketIds.filter(id => !attentionCallAccessBySocket.has(id) || attentionCallAccessBySocket.get(id).has(Number(socket.user.id)))
        : calleeSocketIds;
      const knockRecipients = calleeSocketIds.filter(id => attentionCallKnockBySocket.get(id)?.has(Number(socket.user.id)));
      if (calleeSocketIds.length && !callRecipients.length && !knockRecipients.length) return ack({ error:"This person is not accepting calls from this contact right now." });
      if (!calleeSocketIds.length) {
        const pushDevices = pushEnabled
          ? Number((await get("SELECT COUNT(*) AS count FROM push_subscriptions WHERE user_id=?", [calleeId]))?.count || 0)
          : 0;
        if (!pushDevices) return ack({ error:"They are offline and have no Web Push device for incoming calls." });
      }
      if (activeCallByUser.has(socket.user.id) || activeCallByUser.has(calleeId)) return ack({ error: activeCallByUser.has(calleeId) ? "They are busy right now." : "You are already in a call." });
      const call = {
        id: start.callId, conversationId, mode, keyEpoch:start.keyEpoch, callEpoch:start.callEpoch,
        mediaKeyWrap:start.mediaKeyWrap, nonce:start.nonce, startSignature:payload.signature,
        callerId: Number(socket.user.id), calleeId, callerSocketId: socket.id,
        calleeSocketId: null, status: "ringing", timeout: null, knock:!callRecipients.length && knockRecipients.length > 0,
        signalSequence:new Map(), signalSignatures:new Map()
      };
      activeCalls.set(call.id, call);
      activeCallByUser.set(call.callerId, call.id);
      activeCallByUser.set(call.calleeId, call.id);
      call.timeout = setTimeout(() => finishCall(call, "missed"), 45_000);
      call.timeout.unref();
      for (const socketId of callRecipients) emitIncomingCall(socketId, call);
      for (const socketId of knockRecipients) if (!callRecipients.includes(socketId)) emitIncomingCall(socketId, call, true);
      if (!calleeSocketIds.length) void notifyPushCall(calleeId, call);
      ack({ ok: true, callId: call.id, knock:call.knock });
    } catch { ack({ error: "Could not start the call." }); }
  });

  socket.on("call:accept", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callActionTimes, socket.user.id, 12)) return ack({ error: "Too many call actions. Try again in a minute." });
      const call = validCallId(payload?.callId) ? activeCalls.get(payload.callId) : null;
      if (!call || call.calleeId !== Number(socket.user.id) || call.status !== "ringing") return ack({ error: "This call is no longer available." });
      call.status = "connecting";
      call.calleeSocketId = socket.id;
      clearTimeout(call.timeout);
      call.timeout = setTimeout(() => finishCall(call, "failed"), 60_000);
      call.timeout.unref();
      socket.to(`user:${call.calleeId}`).emit("call:claimed", { callId: call.id });
      io.to(call.callerSocketId).emit("call:accepted", { callId: call.id });
      ack({ ok: true });
    } catch { ack({ error: "Could not answer the call." }); }
  });

  socket.on("call:connected", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error:"Account is no longer active." });
      const call = validCallId(payload?.callId) ? activeCalls.get(payload.callId) : null;
      if (!call || !["connecting", "connected"].includes(call.status) ||
          (call.callerSocketId !== socket.id && call.calleeSocketId !== socket.id)) {
        return ack({ error:"This call is no longer connecting." });
      }
      clearTimeout(call.timeout);
      clearTimeout(call.reconnectTimeout);
      call.timeout = null;
      call.reconnectTimeout = null;
      call.status = "connected";
      ack({ ok:true });
    } catch { ack({ error:"Could not confirm the call connection." }); }
  });

  socket.on("call:decline", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callActionTimes, socket.user.id, 12)) return ack({ error: "Too many call actions. Try again in a minute." });
      const call = validCallId(payload?.callId) ? activeCalls.get(payload.callId) : null;
      if (!call || call.calleeId !== Number(socket.user.id) || call.status !== "ringing") return ack({ error: "This call is no longer available." });
      finishCall(call, "declined");
      ack({ ok: true });
    } catch { ack({ error: "Could not decline the call." }); }
  });

  socket.on("call:cancel", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callActionTimes, socket.user.id, 12)) return ack({ error: "Too many call actions. Try again in a minute." });
      const call = validCallId(payload?.callId) ? activeCalls.get(payload.callId) : null;
      if (!call || call.callerSocketId !== socket.id || !["ringing", "connecting"].includes(call.status)) return ack({ error: "This call is no longer available." });
      finishCall(call, "cancelled");
      ack({ ok: true });
    } catch { ack({ error: "Could not cancel the call." }); }
  });

  socket.on("call:end", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callActionTimes, socket.user.id, 12)) return ack({ error: "Too many call actions. Try again in a minute." });
      const call = validCallId(payload?.callId) ? activeCalls.get(payload.callId) : null;
      if (!call || !["connecting", "connected"].includes(call.status) || (call.callerSocketId !== socket.id && call.calleeSocketId !== socket.id)) return ack({ error: "This call is no longer available." });
      const reason = payload?.reason || "completed";
      if (!OrbitCallCore.END_REASONS.has(reason) || !["completed", "failed", "network"].includes(reason)) return ack({ error:"Invalid call end reason." });
      finishCall(call, reason);
      ack({ ok: true });
    } catch { ack({ error: "Could not end the call." }); }
  });

  socket.on("call:signal", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowRate(callSignalTimes, socket.user.id, 120)) return ack({ error: "Call signaling is being sent too quickly." });
      if (!payload || typeof payload !== "object" || Array.isArray(payload) || Object.keys(payload).some(key => !["auth", "signature"].includes(key)) ||
          !payload.auth || typeof payload.auth !== "object" || Array.isArray(payload.auth) ||
          Object.keys(payload.auth).some(key => !["callId", "conversationId", "sequence", "fromUserId", "toUserId", "signal"].includes(key))) {
        return ack({ error: "Invalid call signal." });
      }
      const auth = payload.auth;
      const call = validCallId(auth.callId) ? activeCalls.get(auth.callId) : null;
      if (!call || !["connecting", "connected"].includes(call.status)) return ack({ error: "This call is no longer available." });
      const fromCaller = call.callerSocketId === socket.id;
      const fromCallee = call.calleeSocketId === socket.id;
      if (!fromCaller && !fromCallee) return ack({ error: "You are not part of this call." });
      const fromUserId = Number(socket.user.id);
      const toUserId = fromCaller ? call.calleeId : call.callerId;
      if (Number(auth.conversationId) !== call.conversationId || Number(auth.fromUserId) !== fromUserId ||
          Number(auth.toUserId) !== toUserId || !Number.isSafeInteger(Number(auth.sequence)) || Number(auth.sequence) < 1) {
        return ack({ error:"Call signal identity or sequence is invalid." });
      }
      const signal = sanitizeCallSignal(auth.signal);
      if (!signal) return ack({ error: "Invalid call signal." });
      let canonical;
      try { canonical = OrbitCallCore.canonicalCallSignal(auth); }
      catch { return ack({ error:"Call signal signature is malformed." }); }
      if (!await verifyCallSignature(fromUserId, canonical, payload.signature)) return ack({ error:"Call signal signature could not be verified." });
      const lastSequence = call.signalSequence.get(fromUserId) || 0;
      const signatureKey = `${fromUserId}:${Number(auth.sequence)}`;
      if (Number(auth.sequence) <= lastSequence) {
        if (call.signalSignatures.get(signatureKey) === payload.signature) {
          return ack({ ok:true, duplicate:true });
        }
        return ack({ error:"Stale call signal." });
      }
      call.signalSequence.set(fromUserId, Number(auth.sequence));
      call.signalSignatures.set(signatureKey, payload.signature);
      while (call.signalSignatures.size > 128) call.signalSignatures.delete(call.signalSignatures.keys().next().value);
      const targetSocketId = fromCaller ? call.calleeSocketId : call.callerSocketId;
      const envelope = { auth:{ ...auth, signal }, signature:payload.signature };
      if (targetSocketId) io.to(targetSocketId).emit("call:signal", envelope);
      else {
        call.pendingSignals ||= new Map();
        const queued = call.pendingSignals.get(toUserId) || [];
        if (queued.length < 64) queued.push(envelope);
        call.pendingSignals.set(toUserId, queued);
      }
      ack({ ok: true });
    } catch { ack({ error: "Could not relay call signal." }); }
  });

  socket.on("call:group-signal", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error:"Account is no longer active." });
      if (!allowRate(callSignalTimes, socket.user.id, 120)) return ack({ error:"Group call signaling is being sent too quickly." });
      if (!payload || typeof payload !== "object" || Array.isArray(payload) || Object.keys(payload).some(key => !["auth", "signature"].includes(key)) ||
          !payload.auth || typeof payload.auth !== "object" || Array.isArray(payload.auth) ||
          Object.keys(payload.auth).some(key => !["callId", "conversationId", "sequence", "fromUserId", "toUserId", "signal"].includes(key))) {
        return ack({ error:"Invalid group call signal." });
      }
      const auth = payload.auth;
      const call = validCallId(auth.callId) ? activeGroupCalls.get(auth.callId) : null;
      const fromUserId = Number(socket.user.id);
      const toUserId = Number(auth.toUserId);
      if (!call || call.transport !== "mesh" || !call.participants.has(fromUserId) || !call.participants.has(toUserId) ||
          fromUserId === toUserId || Number(auth.conversationId) !== call.conversationId ||
          Number(auth.fromUserId) !== fromUserId || !Number.isSafeInteger(Number(auth.sequence)) || Number(auth.sequence) < 1) {
        return ack({ error:"You are not part of this group call." });
      }
      const signal = sanitizeCallSignal(auth.signal);
      if (!signal) return ack({ error:"Invalid group call signal." });
      let canonical;
      try { canonical = OrbitCallCore.canonicalCallSignal(auth); }
      catch { return ack({ error:"Group call signal signature is malformed." }); }
      if (!await verifyCallSignature(fromUserId, canonical, payload.signature)) return ack({ error:"Group call signal signature could not be verified." });
      const previous = call.groupSignalSequence.get(fromUserId) || 0;
      const signatureKey = `${fromUserId}:${Number(auth.sequence)}`;
      if (Number(auth.sequence) <= previous) {
        if (call.groupSignalSignatures.get(signatureKey) === payload.signature) return ack({ ok:true, duplicate:true });
        return ack({ error:"Stale group call signal." });
      }
      call.groupSignalSequence.set(fromUserId, Number(auth.sequence));
      call.groupSignalSignatures.set(signatureKey, payload.signature);
      while (call.groupSignalSignatures.size > 256) call.groupSignalSignatures.delete(call.groupSignalSignatures.keys().next().value);
      io.to(`user:${toUserId}`).emit("call:group-signal", { auth:{ ...auth, signal }, signature:payload.signature });
      ack({ ok:true });
    } catch { ack({ error:"Could not relay the group call signal." }); }
  });

  socket.on("join-conversation", async (conversationId, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      const id = Number(conversationId);
      if (!Number.isInteger(id) || !(await isMember(id, socket.user.id))) return ack({ error: "Not a member of this conversation." });
      for (const room of socket.rooms) if (room.startsWith("conversation:")) socket.leave(room);
      socket.join(`conversation:${id}`);
      const hearth = findHearthCall(id);
      if (hearth) socket.emit("hearth:presence", hearthPresence(hearth));
      else socket.emit("hearth:presence", { conversationId:id, participants:[] });
      ack({ ok: true });
    } catch { ack({ error: "Could not join conversation." }); }
  });

  socket.on("typing", async payload => {
    try {
      if (!(await refreshSocketUser(socket))) return;
      const conversationId = Number(payload?.conversationId);
      if (!Number.isInteger(conversationId) || !(await isMember(conversationId, socket.user.id))) return;
      const room = `conversation:${conversationId}`;
      if (!socket.rooms.has(room)) return;
      const wantsTyping = Boolean(payload?.typing);
      const prefs = await get("SELECT typing_visibility FROM user_preferences WHERE user_id=?", [socket.user.id]);
      const canShow = (prefs?.typing_visibility || "everyone") !== "nobody";
      const status = {
        conversationId,
        userId: socket.user.id,
        username: socket.user.username,
        typing: wantsTyping && canShow
      };
      if (Array.isArray(payload?.visibleTo) && payload.visibleTo.length <= 500) {
        const members = new Set((await all("SELECT user_id FROM memberships WHERE conversation_id=?", [conversationId]))
          .map(member => Number(member.user_id)));
        const recipients = [...new Set(payload.visibleTo.map(Number))]
          .filter(id => Number.isInteger(id) && id > 0 && id !== Number(socket.user.id) && members.has(id));
        for (const userId of recipients) io.to(`user:${userId}`).emit("typing-status", status);
      } else {
        socket.to(room).emit("typing-status", status);
      }
    } catch { /* Typing status is ephemeral; ignore transient relay errors. */ }
  });

  socket.on("send-message", async (payload, ack = () => {}) => {
    if (typeof ack !== "function") ack = () => {};
    try {
      if (!(await refreshSocketUser(socket))) return ack({ error: "Account is no longer active." });
      if (!allowSocketMessage(socket.user.id)) return ack({ error: "You're sending messages too quickly. Try again in a minute." });
      const conversationId = Number(payload?.conversationId);
      const body = typeof payload?.body === "string" ? payload.body.trim() : "";
      const clientMessageId = typeof payload?.clientMessageId === "string" ? payload.clientMessageId : null;
      const requestedEpoch = Number.isSafeInteger(payload?.keyEpoch) ? payload.keyEpoch : 0;
      const encrypted = body.startsWith("e2:v1:") || body.startsWith("e2:v2:");
      // Encrypted bodies carry the signed envelope and base64 overhead.
      const maxLen = encrypted ? 12_000 : 4_000;
      if (!Number.isInteger(conversationId) || !body || body.length > maxLen) return ack({ error: "Message must be 1–4000 characters." });
      if (clientMessageId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(clientMessageId)) {
        return ack({ error: "Invalid client message ID." });
      }
      if (body.startsWith("e2:v2:") && !clientMessageId) return ack({ error: "Version 2 messages require a client message ID." });
      if (!(await isMember(conversationId, socket.user.id))) return ack({ error: "Not a member of this conversation." });
      const conversation = await get("SELECT type,current_key_epoch,announcement_only FROM conversations WHERE id=?", [conversationId]);
      const currentEpoch = Number(conversation?.current_key_epoch) || 0;
      if (requestedEpoch !== currentEpoch) return ack({ error: "The group key changed. Reload this conversation before sending." });
      if (Number(conversation?.announcement_only) && !isGroupAdmin(conversationId, socket.user.id)) {
        return ack({ error: "Only group admins can post while announcements are enabled." });
      }
      if (currentEpoch > 0 && !body.startsWith("e2:v2:")) return ack({ error: "This rotated group requires a current signed encrypted message." });
      if (body.startsWith("e2:v2:")) {
        const encoded = body.slice("e2:v2:".length);
        const divider = encoded.indexOf(":");
        const epochPrefix = divider > 0 ? encoded.slice(0, divider) : "";
        const frameEpoch = /^\d+$/.test(epochPrefix) ? Number(epochPrefix) : 0;
        if (!Number.isSafeInteger(frameEpoch)) return ack({ error: "Invalid encrypted message epoch." });
        if (frameEpoch !== requestedEpoch) return ack({ error: "Message epoch does not match its encrypted body." });
      }
      if (currentEpoch > 0) {
        const readyCount = await get("SELECT COUNT(*) AS count FROM conversation_epoch_keys WHERE conversation_id=? AND epoch=?", [conversationId, currentEpoch]);
        const memberCount = await get("SELECT COUNT(*) AS count FROM memberships WHERE conversation_id=?", [conversationId]);
        if (Number(readyCount?.count) !== Number(memberCount?.count)) return ack({ error: "The new group key is not ready on every member device yet." });
      }
      // Once a conversation has E2EE keys, refuse plaintext bodies. This stops
      // a modified client (or a stale tab) from silently downgrading a keyed
      // conversation to server-readable messages.
      const keyed = await get("SELECT 1 FROM conversation_keys WHERE conversation_id=? LIMIT 1", [conversationId]);
      if ((keyed || currentEpoch > 0) && !encrypted) {
        return ack({ error: "This conversation requires end-to-end encrypted messages. Reload Orbit and try again." });
      }
      const result = await run(`INSERT OR IGNORE INTO messages(conversation_id,sender_id,body,client_message_id,key_epoch)
        VALUES(?,?,?,?,?)`, [conversationId, socket.user.id, body, clientMessageId, requestedEpoch]);
      const message = await get(`SELECT m.id,m.conversation_id,m.sender_id,u.username,m.body,m.client_message_id,m.deleted_at,m.key_epoch,
        m.attachment_name,m.attachment_id,m.attachment_mime,m.attachment_size,m.created_at,k.signature_public_key
        FROM messages m JOIN users u ON u.id=m.sender_id LEFT JOIN account_keys k ON k.user_id=m.sender_id
        WHERE ${result.changes ? "m.id=?" : "m.conversation_id=? AND m.sender_id=? AND m.client_message_id=?"}`,
        result.changes ? [result.id] : [conversationId, socket.user.id, clientMessageId]);
      if (!message) return ack({ error: "Message could not be saved." });
      const undoUntil = body.startsWith("e2:v2:")
        ? result.changes ? startMessageUndoWindow(message.id) : messageUndoUntil.get(Number(message.id)) || null
        : null;
      io.to(`conversation:${conversationId}`).emit("new-message", message);
      if (result.changes) {
        const notificationKind = payload.notificationKind === "knock" && encrypted ? "knock" : "message";
        void notifyPushRecipients(message, notificationKind);
      }
      ack({ ok: true, id: message.id, clientMessageId: message.client_message_id, undoUntil, duplicate: !result.changes });
    } catch { ack({ error: "Message could not be sent." }); }
  });

  socket.on("disconnect", () => {
    attentionVisibilityBySocket.delete(socket.id);
    attentionCallAccessBySocket.delete(socket.id);
    attentionCallKnockBySocket.delete(socket.id);
    for (const call of activeCalls.values()) {
      let participantId = null;
      if (call.callerSocketId === socket.id) { call.callerSocketId = null; participantId = call.callerId; }
      if (call.calleeSocketId === socket.id) { call.calleeSocketId = null; participantId = call.calleeId; }
      if (participantId) {
        clearTimeout(call.reconnectTimeout);
        call.reconnectTimeout = setTimeout(() => finishCall(call, "network"), 30_000);
        call.reconnectTimeout.unref();
      }
    }
    const set = onlineUsers.get(uid);
    if (set) {
      set.delete(socket.id);
      if (!set.size) onlineUsers.delete(uid);
    }
    emitPresence();
  });
});

app.use(express.static(path.join(__dirname, "public")));
app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));
app.get("*", (req, res, next) => {
  res.sendFile(path.join(__dirname, "public", "index.html"), err => err ? next(err) : undefined);
});
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  logger.error("request_failed", {
    requestId: req.id,
    method: req.method,
    path: String(req.path || "").slice(0, 300),
    status,
    error: err
  });
  const message = status >= 500 ? "Server error. Check the server logs." : (err.expose ? err.message : "Request failed.");
  res.status(status).json({ error: message, requestId: req.id });
});

server.listen(PORT, "0.0.0.0", async () => {
  logger.info("server_started", {
    port: PORT,
    production: isProduction,
    registrationMode,
    logLevel: logger.level,
    attachmentGlobalConcurrency: attachmentConcurrency.global,
    attachmentPerUserConcurrency: attachmentConcurrency.perUser
  });
  if (!isProduction) logger.warn("development_mode", { message: "Do not expose this server publicly without production configuration." });
  // Attachment storage accounting: recompute from disk after boot, then sweep
  // incomplete transfers hourly (also runs once at startup).
  try {
    attachmentBytesUsed = await recomputeAttachmentBytes();
    logger.info("attachment_storage_scanned", { megabytes: Math.round(attachmentBytesUsed / MB * 10) / 10 });
  } catch (e) { logger.error("attachment_storage_scan_failed", { error: e }); }
  await sweepStaleAttachments();
  setInterval(sweepStaleAttachments, 60 * 60 * 1000).unref();
});

// ORBIT_PRODUCTION: flush WebSocket closures and SQLite WAL on shutdown signals.
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info("server_shutdown", { signal });
  io.disconnectSockets(true);
  server.close(() => {
    const { close } = require("./database");
    close(err => {
      if (err) logger.error("database_close_failed", { error: err });
      process.exit(err ? 1 : 0);
    });
  });
  // Force-exit if something (e.g. a keep-alive connection) refuses to end.
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
