#!/usr/bin/env node
"use strict";
/*
 * Administrator bootstrap for Orbit Chat.
 *
 * Security properties:
 *   - Interactive TTY only. Piped/noninteractive input is refused, so no
 *     credentials can be supplied through shell history, CI logs or a pipe.
 *   - Passwords are read with echo disabled and are never printed or logged.
 *   - Input length is bounded, the username is validated, and the password is
 *     confirmed before any database write occurs.
 *   - An explicit "YES" confirmation is required after all input is validated.
 *   - Cancellation (Ctrl-C) exits safely without creating or promoting anyone.
 *
 * Usage: node scripts/make-admin.js
 */
const readline = require("readline");
const bcrypt = require("bcryptjs");
const { run, get, close } = require("../database");
const { validateAdminInput, MAX_FIELD_LENGTH } = require("../admin-policy");

function abort(message) {
  console.error(`Refusing to continue: ${message}`);
  process.exit(1);
}

if (!process.stdin.isTTY || !process.stdout.isTTY) {
  abort("administrator bootstrap requires an interactive terminal (TTY). Do not pipe passwords.");
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
let cancelled = false;
let pendingResolve = null;
rl.on("SIGINT", () => {
  cancelled = true;
  process.stdout.write("\nCancelled. No changes were made.\n");
  if (pendingResolve) { const resolve = pendingResolve; pendingResolve = null; resolve(""); }
  rl.close();
});

function checkCancelled() {
  if (cancelled) {
    const error = new Error("cancelled");
    error.cancelled = true;
    throw error;
  }
}

function askVisible(prompt) {
  return new Promise(resolve => {
    if (cancelled) return resolve("");
    pendingResolve = resolve;
    rl.question(prompt, answer => {
      if (pendingResolve === resolve) pendingResolve = null;
      resolve(String(answer || ""));
    });
  });
}

// Suppress terminal echo while the password is typed. Node's readline does not
// expose a public "hidden input" API; temporarily wrapping _writeToOutput is
// the documented pattern used by many CLIs. The original writer is restored in
// every path, including cancellation.
function askHidden(prompt) {
  return new Promise(resolve => {
    if (cancelled) return resolve("");
    const original = rl._writeToOutput;
    rl._writeToOutput = () => "";
    pendingResolve = resolve;
    rl.question(prompt, answer => {
      if (pendingResolve === resolve) pendingResolve = null;
      rl._writeToOutput = original;
      process.stdout.write("\n");
      resolve(String(answer || ""));
    });
  });
}

function bounded(value, label) {
  if (value.length > MAX_FIELD_LENGTH) throw new Error(`${label} is too long (maximum ${MAX_FIELD_LENGTH} characters).`);
  return value;
}

function closeDb() {
  return new Promise(resolve => close(() => resolve()));
}

async function main() {
  const rawUsername = bounded((await askVisible("Admin username (3-20; starts with a letter): ")).trim().toLowerCase(), "Username");
  checkCancelled();
  const rawPassword = bounded(await askHidden("Admin password (12-128 characters, hidden): "), "Password");
  checkCancelled();
  const rawConfirmation = bounded(await askHidden("Confirm admin password (hidden): "), "Confirmation");
  checkCancelled();

  const { username, password } = validateAdminInput({ username: rawUsername, password: rawPassword, confirmation: rawConfirmation });

  const existing = await get("SELECT id,account_deleted_at,role FROM users WHERE username = ? COLLATE NOCASE", [username]);
  if (existing?.account_deleted_at) throw new Error("That username is permanently reserved by a deleted account and cannot be reused.");

  const action = existing ? "promote the existing account" : "create a new account";
  process.stdout.write(`\nAbout to ${action} @${username} to administrator.\n`);
  const confirm = (await askVisible('Type YES to continue, anything else to cancel: ')).trim();
  checkCancelled();
  if (confirm !== "YES") {
    process.stdout.write("Cancelled. No changes were made.\n");
    return;
  }

  const hash = await bcrypt.hash(password, 12);
  if (existing) {
    await run("UPDATE users SET password_hash=?, role='admin', status='approved' WHERE id=?", [hash, existing.id]);
    process.stdout.write("Existing account promoted to admin.\n");
  } else {
    await run("INSERT INTO users(username,display_name,password_hash,role,status) VALUES(?,?,?,'admin','approved')", [username, username, hash]);
    process.stdout.write("Admin account created.\n");
  }
}

main()
  .catch(error => {
    if (!error.cancelled) console.error(`Could not create admin: ${error.message}`);
    process.exitCode = error.cancelled ? 0 : 1;
  })
  .finally(() => {
    rl.close();
    closeDb().then(() => process.exit(process.exitCode || 0));
  });
