"use strict";
/*
 * Authentication helpers.
 *
 * The login path deliberately performs a bcrypt comparison even when the
 * username does not exist (or belongs to a deleted/non-bcrypt account). This
 * keeps the expensive part of the request roughly constant, reducing the
 * username-enumeration signal from response timing. It is a mitigation, not a
 * proof of timing indistinguishability.
 */
const bcrypt = require("bcryptjs");

const BCRYPT_COST = 12;
// Valid cost-12 bcrypt hash of a random value that is never used as a real
// account password. It exists only to give missing-account logins real work.
const DUMMY_BCRYPT_HASH = "$2a$12$m6QLzMJRfmUv5PpyUIdikO/XU7VfXOf9OGXSpZ5xdd4se3G5JXzru";

function isUsableBcryptHash(hash) {
  return typeof hash === "string" && /^\$2[aby]\$12\$[./A-Za-z0-9]{53}$/.test(hash);
}

async function verifyCredentials({ user, password, compare = bcrypt.compare }) {
  const storedHash =
    user && !user.account_deleted_at && isUsableBcryptHash(user.password_hash) ? user.password_hash : DUMMY_BCRYPT_HASH;
  let passwordMatches = false;
  try {
    passwordMatches = await compare(String(password ?? ""), storedHash);
  } catch {
    passwordMatches = false;
  }
  if (!user || user.account_deleted_at || !passwordMatches) return { ok: false, reason: "invalid" };
  if (user.status !== "approved") return { ok: false, reason: "inactive" };
  return { ok: true, user };
}

async function hashPassword(password) {
  return bcrypt.hash(String(password), BCRYPT_COST);
}

module.exports = { BCRYPT_COST, DUMMY_BCRYPT_HASH, isUsableBcryptHash, verifyCredentials, hashPassword };
