"use strict";
/*
 * Small structured logger for Orbit Chat.
 *
 * Design goals:
 * - JSON lines on stdout/stderr (container/systemd friendly; rotate externally).
 * - Configurable level via LOG_LEVEL=debug|info|warn|error.
 * - Request identifiers propagated through logs and the X-Request-Id header.
 * - Defensive redaction: callers must still avoid passing secrets, but known
 *   sensitive field names are replaced before serialization.
 */
const crypto = require("crypto");

const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };
const configured = String(
  process.env.LOG_LEVEL || (process.env.NODE_ENV === "production" ? "info" : "debug")
).toLowerCase();
const threshold = Object.prototype.hasOwnProperty.call(LEVELS, configured) ? LEVELS[configured] : LEVELS.info;
const httpRequests = process.env.LOG_HTTP_REQUESTS !== "false";
const service = process.env.LOG_SERVICE || "orbit-chat";

const SENSITIVE_KEY =
  /(pass(word)?|secret|token|authorization|cookie|private|wrapped|invite|csrf|body|plaintext|content)$/i;
const MAX_DEPTH = 4;

function redactValue(value, depth = 0, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return value.length > 512 ? `${value.slice(0, 512)}…` : value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "function") return "[function]";
  if (value instanceof Error) return safeError(value);
  if (depth >= MAX_DEPTH) return "[truncated]";
  if (typeof value === "object") {
    if (seen.has(value)) return "[circular]";
    seen.add(value);
    if (Array.isArray(value)) return value.slice(0, 50).map((item) => redactValue(item, depth + 1, seen));
    const out = {};
    for (const [key, item] of Object.entries(value).slice(0, 50)) {
      out[key] = SENSITIVE_KEY.test(key) ? "[redacted]" : redactValue(item, depth + 1, seen);
    }
    return out;
  }
  return String(value);
}

function safeError(error) {
  if (!error || typeof error !== "object") return String(error);
  const safe = {
    name: String(error.name || "Error"),
    message: String(error.message || "").slice(0, 1000),
  };
  if (error.code !== undefined) safe.code = String(error.code).slice(0, 100);
  if (threshold >= LEVELS.debug && error.stack) safe.stack = String(error.stack).slice(0, 4000);
  return safe;
}

function write(level, message, meta) {
  if (LEVELS[level] > threshold) return;
  const entry = {
    ts: new Date().toISOString(),
    level,
    service,
    pid: process.pid,
    msg: String(message),
  };
  if (meta && typeof meta === "object") Object.assign(entry, redactValue(meta));
  const line = `${JSON.stringify(entry)}\n`;
  if (level === "error" || level === "warn") process.stderr.write(line);
  else process.stdout.write(line);
}

function requestMiddleware(req, res, next) {
  const supplied = req.get("x-request-id");
  req.id = typeof supplied === "string" && /^[A-Za-z0-9._-]{8,128}$/.test(supplied) ? supplied : crypto.randomUUID();
  res.setHeader("X-Request-Id", req.id);
  if (!httpRequests) return next();
  const startedAt = process.hrtime.bigint();
  let logged = false;
  const done = () => {
    if (logged) return;
    logged = true;
    const durationMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
    write("info", "http_request", {
      requestId: req.id,
      method: req.method,
      // Do not log query strings: they can contain identifiers or user input.
      path: String(req.path || "").slice(0, 300),
      status: res.statusCode,
      durationMs: Math.round(durationMs * 10) / 10,
      userId: Number.isInteger(req.session?.user?.id) ? req.session.user.id : null,
    });
  };
  res.on("finish", done);
  res.on("close", done);
  next();
}

module.exports = {
  error: (message, meta) => write("error", message, meta),
  warn: (message, meta) => write("warn", message, meta),
  info: (message, meta) => write("info", message, meta),
  debug: (message, meta) => write("debug", message, meta),
  requestMiddleware,
  safeError,
  redactValue,
  level: configured,
};
