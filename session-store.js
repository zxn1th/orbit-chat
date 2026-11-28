// express-session store backed by the Orbit SQLite database (node:sqlite).
// Replaces connect-sqlite3, which required the harder-to-install sqlite3 driver.
const session = require("express-session");
const { run, get } = require("./database");
const logger = require("./logger");

const DEFAULT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

function expiresAt(sess) {
  const cookie = sess?.cookie || {};
  if (cookie.expires instanceof Date) return cookie.expires.getTime();
  if (typeof cookie.expires === "string") {
    const parsed = Date.parse(cookie.expires);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (typeof cookie.maxAge === "number") return Date.now() + cookie.maxAge;
  return Date.now() + DEFAULT_MAX_AGE_MS;
}

class SQLiteSessionStore extends session.Store {
  get(sid, callback) {
    try {
      const row = get("SELECT session, expires FROM sessions WHERE session_id=?", [sid]);
      if (!row || row.expires <= Date.now()) {
        if (row) this.destroy(sid, () => {});
        return callback(null, null);
      }
      const parsed = JSON.parse(String(row.session));
      if (parsed?.cookie?.expires && typeof parsed.cookie.expires === "string") {
        parsed.cookie.expires = new Date(parsed.cookie.expires);
      }
      callback(null, parsed);
    } catch {
      // Corrupt or unparsable rows are treated as an absent session.
      callback(null, null);
    }
  }

  set(sid, sess = {}, callback = () => {}) {
    try {
      run(`INSERT INTO sessions(session_id,session,expires) VALUES(?,?,?)
        ON CONFLICT(session_id) DO UPDATE SET session=excluded.session, expires=excluded.expires`,
        [sid, JSON.stringify(sess), expiresAt(sess)]);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  destroy(sid, callback = () => {}) {
    try {
      run("DELETE FROM sessions WHERE session_id=?", [sid]);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  touch(sid, sess = {}, callback = () => {}) {
    try {
      run("UPDATE sessions SET expires=? WHERE session_id=?", [expiresAt(sess), sid]);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  clear(callback = () => {}) {
    try {
      run("DELETE FROM sessions");
      callback(null);
    } catch (error) {
      callback(error);
    }
  }
}

// Hourly sweep of expired rows so the table cannot grow without bound.
setInterval(() => {
  try { run("DELETE FROM sessions WHERE expires <= ?", [Date.now()]); }
  catch (error) { logger.error("session_cleanup_failed", { error }); }
}, 60 * 60 * 1000).unref();

module.exports = SQLiteSessionStore;
