#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const ROOT = path.resolve(__dirname, "..");
require("dotenv").config({ path: path.join(ROOT, ".env") });
const MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
const MAX_BACKUP_BYTES = Number(process.env.ORBIT_BACKUP_MAX_BYTES) || 100 * 1024 * 1024 * 1024;
const SQLITE_FILES = new Set(["orbit.sqlite", "orbit.sqlite-wal", "orbit.sqlite-shm", "orbit.sqlite-journal"]);

function usage() {
  console.error(`Usage:
  node scripts/backup.js create --server-stopped --output <archive.tar.gz> [--data-dir <dir>] [--upload-dir <dir>]
  node scripts/backup.js verify <archive.tar.gz>
  node scripts/backup.js restore <archive.tar.gz> --data-target <new-dir> --upload-target <new-dir>`);
  process.exit(2);
}

function parseArgs(argv) {
  const [action, ...rest] = argv;
  const positional = [];
  const options = {};
  for (let index = 0; index < rest.length; index += 1) {
    const value = rest[index];
    if (!value.startsWith("--")) {
      positional.push(value);
      continue;
    }
    const [name, inline] = value.slice(2).split("=", 2);
    if (name === "server-stopped") {
      options.serverStopped = true;
      continue;
    }
    const optionValue = inline ?? rest[++index];
    if (!optionValue || optionValue.startsWith("--")) usage();
    if (!["output", "data-dir", "upload-dir", "data-target", "upload-target"].includes(name)) usage();
    options[name] = optionValue;
  }
  return { action, positional, options };
}

function resolveFromRoot(value, fallback) {
  const candidate = value || fallback;
  return path.resolve(path.isAbsolute(candidate) ? candidate : path.join(ROOT, candidate));
}

function runTar(args, maxBuffer = 32 * 1024 * 1024) {
  const result = spawnSync("tar", args, { encoding: "utf8", maxBuffer });
  if (result.error) throw new Error(`Could not run tar: ${result.error.message}`);
  if (result.status !== 0) throw new Error(result.stderr.trim() || `tar exited with status ${result.status}`);
  return result.stdout || "";
}

function isSafeComponent(value) {
  return /^[A-Za-z0-9._-]{1,160}$/.test(value) && value !== "." && value !== "..";
}

function assertSafeTreeName(relative, bucket) {
  if (relative.includes("\\") || path.posix.isAbsolute(relative)) throw new Error(`Unsafe archive path: ${relative}`);
  const parts = relative.split("/");
  if (parts.some((part) => part === ".." || part === "." || !isSafeComponent(part)))
    throw new Error(`Unsafe archive path: ${relative}`);
  if (bucket === "data" && (parts.length !== 2 || !SQLITE_FILES.has(parts[1])))
    throw new Error(`Unexpected database file in backup: ${relative}`);
  if (bucket === "uploads" && parts.length < 2) throw new Error(`Unexpected upload entry in backup: ${relative}`);
}

function copyTree(source, destination, bucket, files, relative = "") {
  const stat = fs.lstatSync(source);
  if (stat.isSymbolicLink()) throw new Error(`Symbolic links are not allowed in backups: ${source}`);
  if (!stat.isDirectory()) throw new Error(`Expected a directory: ${source}`);
  fs.mkdirSync(destination, { recursive: true, mode: 0o700 });
  fs.chmodSync(destination, 0o700);
  for (const name of fs.readdirSync(source).sort()) {
    if (!isSafeComponent(name)) throw new Error(`Unsupported filename in ${source}: ${name}`);
    if (bucket === "data" && !SQLITE_FILES.has(name)) throw new Error(`Unexpected file in database folder: ${name}`);
    const from = path.join(source, name);
    const to = path.join(destination, name);
    const childRelative = relative ? `${relative}/${name}` : name;
    const childStat = fs.lstatSync(from);
    if (childStat.isSymbolicLink()) throw new Error(`Symbolic links are not allowed in backups: ${from}`);
    if (childStat.isDirectory()) {
      copyTree(from, to, bucket, files, childRelative);
      continue;
    }
    if (!childStat.isFile()) throw new Error(`Unsupported filesystem entry: ${from}`);
    const archivePath = `${bucket}/${childRelative}`;
    assertSafeTreeName(archivePath, bucket);
    fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(to, 0o600);
    files.push({ path: archivePath, bytes: childStat.size, sha256: sha256File(to) });
  }
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const descriptor = fs.openSync(filePath, "r");
  try {
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    let count;
    while ((count = fs.readSync(descriptor, buffer, 0, buffer.length, null)) > 0)
      hash.update(buffer.subarray(0, count));
  } finally {
    fs.closeSync(descriptor);
  }
  return hash.digest("hex");
}

function sqliteIntegrity(databasePath) {
  if (!fs.existsSync(databasePath)) throw new Error(`SQLite database is missing: ${databasePath}`);
  const database = new DatabaseSync(databasePath);
  try {
    const row = database.prepare("PRAGMA integrity_check").get();
    const result = row?.integrity_check;
    if (result !== "ok") throw new Error(`SQLite integrity check failed: ${String(result || "unknown result")}`);
    return result;
  } finally {
    database.close();
  }
}

function createBackup(options) {
  if (!options.serverStopped)
    throw new Error("Stop Orbit first, then pass --server-stopped to confirm the SQLite snapshot is quiescent.");
  if (!options.output) throw new Error("--output is required.");
  const dataDir = resolveFromRoot(options["data-dir"] || process.env.DATA_DIR, "data");
  const uploadDir = resolveFromRoot(options["upload-dir"] || process.env.UPLOAD_DIR, "private-uploads");
  const output = path.resolve(options.output);
  if (fs.existsSync(output)) throw new Error(`Refusing to overwrite an existing archive: ${output}`);
  if ([dataDir, uploadDir].some((directory) => output === directory || output.startsWith(`${directory}${path.sep}`)))
    throw new Error("Write the backup outside the live data and upload folders.");
  if (!fs.statSync(dataDir).isDirectory() || !fs.statSync(uploadDir).isDirectory())
    throw new Error("Both the data and upload directories must exist.");
  const integrity = sqliteIntegrity(path.join(dataDir, "orbit.sqlite"));
  const parent = path.dirname(output);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const staging = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-backup-create-"));
  fs.chmodSync(staging, 0o700);
  const temporaryArchive = path.join(parent, `.${path.basename(output)}.partial-${process.pid}`);
  try {
    const files = [];
    copyTree(dataDir, path.join(staging, "data"), "data", files);
    copyTree(uploadDir, path.join(staging, "uploads"), "uploads", files);
    const totalBytes = files.reduce((total, file) => total + file.bytes, 0);
    if (totalBytes > MAX_BACKUP_BYTES)
      throw new Error(`Backup is larger than the configured ${MAX_BACKUP_BYTES}-byte safety limit.`);
    files.sort((left, right) => left.path.localeCompare(right.path));
    const manifest = {
      format: "orbit-backup-v1",
      createdAt: new Date().toISOString(),
      sqliteIntegrity: integrity,
      totalBytes,
      files,
    };
    fs.writeFileSync(path.join(staging, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", {
      mode: 0o600,
      flag: "wx",
    });
    const archiveDescriptor = fs.openSync(temporaryArchive, "wx", 0o600);
    fs.closeSync(archiveDescriptor);
    runTar(["-czf", temporaryArchive, "-C", staging, "manifest.json", "data", "uploads"], 64 * 1024 * 1024);
    fs.chmodSync(temporaryArchive, 0o600);
    fs.renameSync(temporaryArchive, output);
    console.log(`Backup created: ${output} (${files.length} files, ${totalBytes} bytes).`);
    console.log("Run the verify command before storing or moving this archive.");
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
    fs.rmSync(temporaryArchive, { force: true });
  }
}

function validateArchiveEntries(archive) {
  const names = runTar(["-tzf", archive], 64 * 1024 * 1024)
    .split(/\r?\n/)
    .filter(Boolean);
  if (!names.length || names.length > 100_000) throw new Error("The archive has an invalid or excessive file list.");
  const seen = new Set();
  for (const name of names) {
    const normalized = name.replace(/\/$/, "");
    if (!normalized || seen.has(normalized)) throw new Error(`Duplicate or empty archive entry: ${name}`);
    seen.add(normalized);
    if (normalized === "manifest.json" || normalized === "data" || normalized === "uploads") continue;
    const bucket = normalized.startsWith("data/") ? "data" : normalized.startsWith("uploads/") ? "uploads" : null;
    if (!bucket) throw new Error(`Unexpected archive entry: ${name}`);
    assertSafeTreeName(normalized, bucket);
  }
  if (!seen.has("manifest.json") || !seen.has("data") || !seen.has("uploads"))
    throw new Error("The archive is missing its manifest or expected data folders.");

  const verboseLines = runTar(["-tvzf", archive], 64 * 1024 * 1024)
    .split(/\r?\n/)
    .filter(Boolean);
  if (verboseLines.length !== names.length) throw new Error("The archive contains a malformed entry list.");
  const sizes = new Map();
  const types = new Map();
  for (const [index, line] of verboseLines.entries()) {
    if (!/^[-d]/.test(line)) throw new Error("Links and special filesystem entries are not allowed in backups.");
    const bsd = /^.{10}\s+\d+\s+\S+\s+\S+\s+(\d+)\s/.exec(line);
    const gnu = /^.{10}\s+\S+\/\S+\s+(\d+)\s/.exec(line);
    const match = bsd || gnu;
    if (!match) throw new Error("Could not safely read archive entry sizes from this tar implementation.");
    const name = names[index].replace(/\/$/, "");
    sizes.set(name, Number(match[1]));
    types.set(name, line[0]);
  }
  return { names: seen, sizes, types };
}

function extractVerified(archive, staging) {
  const entries = validateArchiveEntries(archive);
  const manifestText = runTar(["-xOzf", path.resolve(archive), "manifest.json"], MAX_MANIFEST_BYTES + 1);
  if (Buffer.byteLength(manifestText) > MAX_MANIFEST_BYTES || entries.types.get("manifest.json") !== "-")
    throw new Error("The backup manifest is missing, unsafe, or too large.");
  const manifest = JSON.parse(manifestText);
  if (manifest?.format !== "orbit-backup-v1" || manifest?.sqliteIntegrity !== "ok" || !Array.isArray(manifest.files))
    throw new Error("The backup manifest format or SQLite integrity status is invalid.");
  if (manifest.files.length > 100_000) throw new Error("The manifest contains too many files.");
  const expectedPaths = new Set(["manifest.json", "data", "uploads"]);
  let totalBytes = 0;
  for (const item of manifest.files) {
    if (!item || typeof item.path !== "string" || !Number.isSafeInteger(item.bytes) || item.bytes < 0) {
      throw new Error("The backup manifest contains an invalid file record.");
    }
    const bucket = item.path.startsWith("data/") ? "data" : item.path.startsWith("uploads/") ? "uploads" : null;
    if (!bucket || expectedPaths.has(item.path)) throw new Error(`Unexpected manifest path: ${item.path}`);
    assertSafeTreeName(item.path, bucket);
    if (!/^[a-f0-9]{64}$/.test(item.sha256) || !entries.names.has(item.path) || entries.types.get(item.path) !== "-")
      throw new Error(`Manifest entry does not match the archive: ${item.path}`);
    if (entries.sizes.get(item.path) !== item.bytes)
      throw new Error(`Archive size does not match its manifest: ${item.path}`);
    expectedPaths.add(item.path);
    totalBytes += item.bytes;
    if (totalBytes > MAX_BACKUP_BYTES) throw new Error(`Backup exceeds the ${MAX_BACKUP_BYTES}-byte safety limit.`);
  }
  for (const item of manifest.files) {
    let parent = path.posix.dirname(item.path);
    while (parent !== ".") {
      expectedPaths.add(parent);
      parent = path.posix.dirname(parent);
    }
  }
  const manifestFiles = new Set(manifest.files.map((item) => item.path));
  for (const entry of expectedPaths) {
    const isFile = entry === "manifest.json" || manifestFiles.has(entry);
    if (entries.types.get(entry) !== (isFile ? "-" : "d"))
      throw new Error(`Archive entry type does not match its manifest: ${entry}`);
  }
  if (totalBytes !== manifest.totalBytes || entries.names.size !== expectedPaths.size)
    throw new Error("The backup file list does not match its manifest.");
  runTar(["-xzf", path.resolve(archive), "-C", staging], 64 * 1024 * 1024);
  for (const item of manifest.files) {
    const filePath = path.join(staging, ...item.path.split("/"));
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== item.bytes || sha256File(filePath) !== item.sha256)
      throw new Error(`Backup checksum or size mismatch: ${item.path}`);
  }
  const integrity = sqliteIntegrity(path.join(staging, "data", "orbit.sqlite"));
  if (integrity !== manifest.sqliteIntegrity) throw new Error("SQLite integrity did not match the backup manifest.");
  return { manifest, totalBytes };
}

function verifyBackup(archive) {
  if (!archive || !fs.statSync(archive).isFile()) throw new Error("A readable backup archive is required.");
  const staging = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-backup-verify-"));
  fs.chmodSync(staging, 0o700);
  try {
    const { manifest, totalBytes } = extractVerified(archive, staging);
    console.log(`Backup verified: ${manifest.files.length} files, ${totalBytes} bytes, SQLite integrity ok.`);
    return { manifest, totalBytes };
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function copyVerifiedTree(source, destination) {
  fs.mkdirSync(destination, { recursive: true, mode: 0o700 });
  fs.chmodSync(destination, 0o700);
  for (const name of fs.readdirSync(source)) {
    const from = path.join(source, name);
    const to = path.join(destination, name);
    const stat = fs.lstatSync(from);
    if (stat.isSymbolicLink()) throw new Error("Links are not allowed in verified restore data.");
    if (stat.isDirectory()) copyVerifiedTree(from, to);
    else {
      fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
      fs.chmodSync(to, 0o600);
    }
  }
}

function restoreBackup(archive, options) {
  if (!archive || !fs.statSync(archive).isFile()) throw new Error("A readable backup archive is required.");
  if (!options["data-target"] || !options["upload-target"])
    throw new Error("Both --data-target and --upload-target are required.");
  const dataTarget = path.resolve(options["data-target"]);
  const uploadTarget = path.resolve(options["upload-target"]);
  if (
    dataTarget === uploadTarget ||
    dataTarget.startsWith(`${uploadTarget}${path.sep}`) ||
    uploadTarget.startsWith(`${dataTarget}${path.sep}`)
  )
    throw new Error("Restore data and upload destinations must be separate directories.");
  if (fs.existsSync(dataTarget) || fs.existsSync(uploadTarget))
    throw new Error("Restore destinations must not already exist. Move existing data aside before restoring.");
  const staging = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-backup-restore-"));
  fs.chmodSync(staging, 0o700);
  const created = [];
  const tempTargets = [];
  try {
    const result = extractVerified(archive, staging);
    for (const [sourceName, target] of [
      ["data", dataTarget],
      ["uploads", uploadTarget],
    ]) {
      const parent = path.dirname(target);
      fs.mkdirSync(parent, { recursive: true });
      const temporaryTarget = fs.mkdtempSync(path.join(parent, `.orbit-restore-${sourceName}-`));
      tempTargets.push(temporaryTarget);
      copyVerifiedTree(path.join(staging, sourceName), temporaryTarget);
      fs.renameSync(temporaryTarget, target);
      tempTargets.pop();
      created.push(target);
    }
    console.log(`Restore verified and written to ${dataTarget} and ${uploadTarget}.`);
    console.log(`Restored ${result.manifest.files.length} files (${result.totalBytes} bytes).`);
  } catch (error) {
    for (const target of created.reverse()) fs.rmSync(target, { recursive: true, force: true });
    throw error;
  } finally {
    for (const target of tempTargets) fs.rmSync(target, { recursive: true, force: true });
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function main() {
  const { action, positional, options } = parseArgs(process.argv.slice(2));
  if (action === "create") createBackup(options);
  else if (action === "verify") verifyBackup(positional[0]);
  else if (action === "restore") restoreBackup(positional[0], options);
  else usage();
}

try {
  main();
} catch (error) {
  console.error(`Backup error: ${error.message}`);
  process.exitCode = 1;
}
