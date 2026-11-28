"use strict";
/*
 * Pure validation rules for the administrator bootstrap.
 *
 * Kept separate from scripts/make-admin.js so the same rules can be unit
 * tested without allocating a terminal. No credentials are stored or logged.
 */
const MAX_FIELD_LENGTH = 256;
const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;
const USERNAME_RE = /^[a-z][a-z0-9_]{2,19}$/;

function validateUsername(raw) {
  const username = String(raw ?? "")
    .trim()
    .toLowerCase();
  if (username.length > MAX_FIELD_LENGTH) throw new Error("Username is too long.");
  if (!USERNAME_RE.test(username)) {
    throw new Error(
      "Username must be 3-20 characters, start with a letter, and contain only letters, numbers or underscores."
    );
  }
  return username;
}

function validatePassword(password, confirmation) {
  const value = String(password ?? "");
  const confirm = String(confirmation ?? "");
  if (value.length > MAX_FIELD_LENGTH || confirm.length > MAX_FIELD_LENGTH)
    throw new Error("Password input is too long.");
  if (value.length < MIN_PASSWORD_LENGTH || value.length > MAX_PASSWORD_LENGTH) {
    throw new Error(`Password must be ${MIN_PASSWORD_LENGTH}-${MAX_PASSWORD_LENGTH} characters.`);
  }
  if (value !== confirm) throw new Error("Passwords do not match.");
  return value;
}

function validateAdminInput({ username, password, confirmation }) {
  return { username: validateUsername(username), password: validatePassword(password, confirmation) };
}

module.exports = {
  MAX_FIELD_LENGTH,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
  USERNAME_RE,
  validateUsername,
  validatePassword,
  validateAdminInput,
};
