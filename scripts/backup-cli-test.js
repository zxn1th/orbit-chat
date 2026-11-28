const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(__dirname, "backup.js");
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "orbit-backup-test-"));

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: "utf8", timeout: 30_000 });
}

try {
  const data = path.join(temporary, "source-data");
  const uploads = path.join(temporary, "source-uploads");
  const archive = path.join(temporary, "orbit.tar.gz");
  fs.mkdirSync(data);
  fs.mkdirSync(path.join(uploads, "images"), { recursive: true });
  const database = new DatabaseSync(path.join(data, "orbit.sqlite"));
  database.exec("CREATE TABLE fixture(value TEXT NOT NULL); INSERT INTO fixture VALUES ('backup-check');");
  database.close();
  fs.writeFileSync(path.join(uploads, "file-1.bin"), Buffer.from([0, 1, 2, 3, 255]));
  fs.writeFileSync(path.join(uploads, "images", "file-2.webp"), "encrypted attachment fixture");

  const ungated = run(["create", "--output", archive, "--data-dir", data, "--upload-dir", uploads]);
  assert.notEqual(ungated.status, 0, "backup requires an explicit stopped-server acknowledgement");
  assert.match(ungated.stderr, /--server-stopped/);
  assert.equal(fs.existsSync(archive), false);

  const created = run(["create", "--server-stopped", "--output", archive, "--data-dir", data, "--upload-dir", uploads]);
  assert.equal(created.status, 0, created.stderr);
  assert.equal(fs.statSync(archive).mode & 0o777, 0o600, "backup archive is owner-readable only");

  const verified = run(["verify", archive]);
  assert.equal(verified.status, 0, verified.stderr);
  assert.match(verified.stdout, /SQLite integrity ok/);

  const restoredData = path.join(temporary, "restored", "data");
  const restoredUploads = path.join(temporary, "restored", "uploads");
  const restored = run(["restore", archive, "--data-target", restoredData, "--upload-target", restoredUploads]);
  assert.equal(restored.status, 0, restored.stderr);
  const restoredDatabase = new DatabaseSync(path.join(restoredData, "orbit.sqlite"));
  assert.equal(restoredDatabase.prepare("SELECT value FROM fixture").get().value, "backup-check");
  assert.equal(restoredDatabase.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  restoredDatabase.close();
  assert.deepEqual(fs.readFileSync(path.join(restoredUploads, "file-1.bin")), Buffer.from([0, 1, 2, 3, 255]));
  assert.equal(
    fs.readFileSync(path.join(restoredUploads, "images", "file-2.webp"), "utf8"),
    "encrypted attachment fixture"
  );
  const refusedOverwrite = run(["restore", archive, "--data-target", restoredData, "--upload-target", restoredUploads]);
  assert.notEqual(refusedOverwrite.status, 0, "restore must refuse existing destinations");
  assert.match(refusedOverwrite.stderr, /must not already exist/);

  const altered = path.join(temporary, "altered.tar.gz");
  const extracted = path.join(temporary, "altered-source");
  fs.mkdirSync(extracted);
  const extraction = spawnSync("tar", ["-xzf", archive, "-C", extracted], { encoding: "utf8" });
  assert.equal(extraction.status, 0, extraction.stderr);
  fs.writeFileSync(path.join(extracted, "uploads", "file-1.bin"), "tampered");
  const repacked = spawnSync("tar", ["-czf", altered, "manifest.json", "data", "uploads"], {
    cwd: extracted,
    encoding: "utf8",
  });
  assert.equal(repacked.status, 0, repacked.stderr);
  const rejectedAltered = run(["verify", altered]);
  assert.notEqual(rejectedAltered.status, 0, "checksum mismatch must fail verification");
  assert.match(rejectedAltered.stderr, /size does not match its manifest|checksum or size mismatch/);

  const linked = path.join(temporary, "linked.tar.gz");
  const linkedTree = path.join(temporary, "linked-tree");
  fs.mkdirSync(path.join(linkedTree, "data"), { recursive: true });
  fs.mkdirSync(path.join(linkedTree, "uploads"), { recursive: true });
  fs.copyFileSync(path.join(data, "orbit.sqlite"), path.join(linkedTree, "data", "orbit.sqlite"));
  fs.writeFileSync(path.join(linkedTree, "manifest.json"), "{}");
  fs.symlinkSync(temporary, path.join(linkedTree, "uploads", "outside"));
  const linkedArchive = spawnSync("tar", ["-czf", linked, "manifest.json", "data", "uploads"], {
    cwd: linkedTree,
    encoding: "utf8",
  });
  assert.equal(linkedArchive.status, 0, linkedArchive.stderr);
  const rejectedLink = run(["verify", linked]);
  assert.notEqual(rejectedLink.status, 0, "symbolic links must be rejected before extraction");
  assert.match(rejectedLink.stderr, /Links and special filesystem entries/);

  console.log(
    "BACKUP CLI CHECKS PASSED (stopped-server gate, checksummed backup, SQLite integrity, clean restore, overwrite and link rejection)"
  );
} finally {
  fs.rmSync(temporary, { recursive: true, force: true });
}
