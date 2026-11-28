"use strict";
/*
 * HTTP and Socket.IO boundary security for Orbit Chat.
 *
 * CSRF: session-bound synchronizer token. Every unsafe HTTP method must send
 * the token in X-CSRF-Token. The token lives in the HttpOnly, SameSite=Strict
 * session cookie's server-side record, so cross-origin script cannot read it.
 *
 * Origin/Referer checks are defense in depth. A missing Origin is allowed
 * because non-browser clients and some same-origin requests omit it; the CSRF
 * token is still mandatory for those requests.
 */
const crypto = require("crypto");

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const CSRF_HEADER = "x-csrf-token";

function normalizeOrigin(value) {
  if (typeof value !== "string" || !value) return null;
  try {
    const url = new URL(value);
    if (!/^https?:$/.test(url.protocol)) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function requestOrigin(req) {
  const proto =
    String(req.get("x-forwarded-proto") || "")
      .split(",")[0]
      .trim() || req.protocol;
  const host = req.get("host");
  return host ? normalizeOrigin(`${proto}://${host}`) : null;
}

function configuredOrigin() {
  return normalizeOrigin(process.env.APP_ORIGIN || "");
}

function isOriginAllowed(origin, req) {
  const normalized = normalizeOrigin(origin);
  if (!normalized) return false;
  const expected = configuredOrigin() || requestOrigin(req);
  return Boolean(expected) && normalized === expected;
}

function originGuard(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.get("origin");
  if (origin && !isOriginAllowed(origin, req)) {
    return res.status(403).json({ error: "Cross-origin request refused.", code: "ORIGIN" });
  }
  const referer = req.get("referer");
  if (referer) {
    let refererOrigin = null;
    try {
      refererOrigin = new URL(referer).origin;
    } catch {
      refererOrigin = null;
    }
    if (!refererOrigin || !isOriginAllowed(refererOrigin, req)) {
      return res.status(403).json({ error: "Cross-origin request refused.", code: "ORIGIN" });
    }
  }
  next();
}

function issueCsrfToken(session) {
  if (!session) throw new TypeError("A session is required to issue a CSRF token.");
  if (typeof session.csrfToken !== "string" || session.csrfToken.length < 32) {
    session.csrfToken = crypto.randomBytes(32).toString("base64url");
  }
  return session.csrfToken;
}

function safeEqualString(a, b) {
  const left = crypto
    .createHash("sha256")
    .update(String(a ?? ""), "utf8")
    .digest();
  const right = crypto
    .createHash("sha256")
    .update(String(b ?? ""), "utf8")
    .digest();
  return crypto.timingSafeEqual(left, right);
}

function csrfProtection(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const expected = req.session?.csrfToken;
  const supplied = req.get(CSRF_HEADER);
  if (typeof expected !== "string" || expected.length < 32 || !supplied || !safeEqualString(supplied, expected)) {
    return res.status(403).json({ error: "Invalid or missing CSRF token. Reload and try again.", code: "CSRF" });
  }
  next();
}

/*
 * Bounded concurrency guard for expensive/streamed attachment work. Requests
 * over the limit are rejected immediately with 429 instead of consuming more
 * memory or disk. Counters are per process (see README scaling notes).
 */
function createConcurrencyGuard({ globalLimit, perUserLimit, message }) {
  let activeGlobal = 0;
  const activePerUser = new Map();
  return function concurrencyGuard(req, res, next) {
    const userId = req.session?.user?.id;
    if (!Number.isInteger(userId)) return next(); // authentication decides
    const userActive = activePerUser.get(userId) || 0;
    if (activeGlobal >= globalLimit || userActive >= perUserLimit) {
      res.setHeader("Retry-After", "2");
      res.setHeader("Cache-Control", "no-store");
      return res.status(429).json({ error: message, code: "CONCURRENCY" });
    }
    activeGlobal += 1;
    activePerUser.set(userId, userActive + 1);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      activeGlobal = Math.max(0, activeGlobal - 1);
      const remaining = (activePerUser.get(userId) || 1) - 1;
      if (remaining <= 0) activePerUser.delete(userId);
      else activePerUser.set(userId, remaining);
    };
    res.on("finish", release);
    res.on("close", release);
    next();
  };
}

module.exports = {
  CSRF_HEADER,
  normalizeOrigin,
  isOriginAllowed,
  originGuard,
  issueCsrfToken,
  safeEqualString,
  csrfProtection,
  createConcurrencyGuard,
};
