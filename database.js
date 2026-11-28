// Data layer for Orbit Chat.
// Uses the built-in SQLite module (node:sqlite, stable in Node 24+) so the app
// needs no native compilation or platform-specific prebuilt binaries.
const path = require("path");
const fs = require("fs");
const { DatabaseSync } = require("node:sqlite");

const dataDir = path.isAbsolute(process.env.DATA_DIR || "")
  ? process.env.DATA_DIR
  : path.join(__dirname, process.env.DATA_DIR || "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, "orbit.sqlite"));

function run(sql, params = []) {
  const info = db.prepare(sql).run(...params);
  return { id: Number(info.lastInsertRowid), changes: Number(info.changes) };
}
function get(sql, params = []) {
  return db.prepare(sql).get(...params);
}
function all(sql, params = []) {
  return db.prepare(sql).all(...params);
}

// Schema creation and forward-only migrations run synchronously, so they are
// always complete before any request can reach the server.
db.exec("PRAGMA foreign_keys = ON");
db.exec("PRAGMA busy_timeout = 5000");
db.exec("PRAGMA journal_mode = WAL");
db.exec(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  account_deleted_at TEXT
)`);

{
  const columns = new Set(all("PRAGMA table_info(users)").map(column => column.name));
  if (!columns.has("display_name")) db.exec("ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''");
  if (!columns.has("account_deleted_at")) db.exec("ALTER TABLE users ADD COLUMN account_deleted_at TEXT");
}
run("UPDATE users SET display_name=username WHERE display_name IS NULL OR display_name='' ");
db.exec(`CREATE TRIGGER IF NOT EXISTS users_username_immutable
  BEFORE UPDATE OF username ON users
  WHEN NEW.username != OLD.username
  BEGIN SELECT RAISE(ABORT, 'Username is permanent and cannot be changed.'); END`);

db.exec(`CREATE TABLE IF NOT EXISTS conversations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT,
  type TEXT NOT NULL CHECK(type IN ('dm','group')),
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
db.exec(`CREATE TABLE IF NOT EXISTS memberships (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(conversation_id, user_id)
)`);
db.exec(`CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT,
  client_message_id TEXT,
  attachment_name TEXT,
  attachment_id TEXT,
  attachment_mime TEXT,
  attachment_size INTEGER,
  deleted_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
{
  const columns = new Set(all("PRAGMA table_info(messages)").map(column => column.name));
  if (!columns.has("client_message_id")) db.exec("ALTER TABLE messages ADD COLUMN client_message_id TEXT");
  if (!columns.has("deleted_at")) db.exec("ALTER TABLE messages ADD COLUMN deleted_at TEXT");
  if (!columns.has("key_epoch")) db.exec("ALTER TABLE messages ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0");
}
db.exec("CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, id)");
db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_id
  ON messages(conversation_id,sender_id,client_message_id) WHERE client_message_id IS NOT NULL`);
// Speeds up "my conversations", presence DM-pair joins and member lookups.
db.exec("CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id, conversation_id)");
db.exec(`CREATE TABLE IF NOT EXISTS user_preferences (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  online_visibility TEXT NOT NULL DEFAULT 'everyone' CHECK(online_visibility IN ('everyone','conversations','nobody')),
  typing_visibility TEXT NOT NULL DEFAULT 'everyone' CHECK(typing_visibility IN ('everyone','nobody')),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
db.exec(`CREATE TABLE IF NOT EXISTS connections (
  user_a_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_b_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(user_a_id,user_b_id),
  CHECK(user_a_id < user_b_id)
)`);
db.exec(`CREATE TABLE IF NOT EXISTS connection_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined','cancelled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  responded_at TEXT,
  CHECK(requester_id != recipient_id)
)`);
db.exec(`CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  session TEXT NOT NULL,
  expires INTEGER NOT NULL
)`);
db.exec("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires)");
// Minimal, non-secret account lifecycle trail. IP addresses are one-way
// hashed so abuse can be correlated without retaining raw client addresses.
db.exec(`CREATE TABLE IF NOT EXISTS account_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  event TEXT NOT NULL,
  request_id TEXT,
  ip_hash TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
db.exec("CREATE INDEX IF NOT EXISTS idx_account_audit_event ON account_audit(event, created_at)");
db.exec("CREATE INDEX IF NOT EXISTS idx_account_audit_user ON account_audit(user_id, created_at)");
db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(1)");
db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_connection_request_pending_pair
  ON connection_requests(MIN(requester_id,recipient_id), MAX(requester_id,recipient_id)) WHERE status='pending'`);
// Existing direct-message pairs remain connected after switching to request-based discovery.
db.exec(`INSERT OR IGNORE INTO connections(user_a_id,user_b_id)
  SELECT MIN(a.user_id,b.user_id),MAX(a.user_id,b.user_id)
  FROM conversations c
  JOIN memberships a ON a.conversation_id=c.id
  JOIN memberships b ON b.conversation_id=c.id AND a.user_id<b.user_id
  WHERE c.type='dm'`);
// Registration is now open; migrate accounts that were waiting for manual approval.
run("UPDATE users SET status='approved' WHERE status='pending' AND account_deleted_at IS NULL");

// ---------------------------------------------------------------------------
// End-to-end encryption storage (orbit-e2ee-v1).
// The server never sees the account private key (it is stored wrapped by a
// password-derived key) and never sees conversation or attachment keys.
// Attachment chunk files hold opaque ciphertext; the manifest (name, mime,
// hashes, file key) is encrypted with the conversation key before storage.
// ---------------------------------------------------------------------------
db.exec(`CREATE TABLE IF NOT EXISTS account_keys (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  identity_public_key TEXT NOT NULL,
  wrapped_private_key TEXT NOT NULL,
  kdf_salt TEXT NOT NULL,
  kdf_iterations INTEGER NOT NULL,
  signature_public_key TEXT,
  wrapped_signature_private_key TEXT,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
{
  const columns = new Set(all("PRAGMA table_info(account_keys)").map(column => column.name));
  if (!columns.has("signature_public_key")) db.exec("ALTER TABLE account_keys ADD COLUMN signature_public_key TEXT");
  if (!columns.has("wrapped_signature_private_key")) db.exec("ALTER TABLE account_keys ADD COLUMN wrapped_signature_private_key TEXT");
  if (!columns.has("recovery_ciphertext")) db.exec("ALTER TABLE account_keys ADD COLUMN recovery_ciphertext TEXT");
  if (!columns.has("recovery_salt")) db.exec("ALTER TABLE account_keys ADD COLUMN recovery_salt TEXT");
  if (!columns.has("recovery_version")) db.exec("ALTER TABLE account_keys ADD COLUMN recovery_version INTEGER");
}
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(2)");
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(3)");
db.exec(`CREATE TABLE IF NOT EXISTS attention_settings (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  encrypted_blob TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
db.exec(`CREATE TABLE IF NOT EXISTS push_subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT,
  endpoint TEXT NOT NULL UNIQUE,
  subscription_json TEXT NOT NULL,
  next_digest_at_ms INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
{
  const columns = new Set(all("PRAGMA table_info(push_subscriptions)").map(column => column.name));
  if (!columns.has("device_id")) db.exec("ALTER TABLE push_subscriptions ADD COLUMN device_id TEXT");
}
db.exec("CREATE INDEX IF NOT EXISTS idx_push_subscriptions_due_digest ON push_subscriptions(next_digest_at_ms)");
db.exec("CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(user_id)");
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(4)");
db.exec(`CREATE TABLE IF NOT EXISTS conversation_keys (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(conversation_id, user_id)
)`);
// Group administration and key epochs are additive. Epoch zero maps to the
// original conversation_keys rows, preserving every existing conversation.
{
  const columns = new Set(all("PRAGMA table_info(conversations)").map(column => column.name));
  if (!columns.has("current_key_epoch")) db.exec("ALTER TABLE conversations ADD COLUMN current_key_epoch INTEGER NOT NULL DEFAULT 0");
  if (!columns.has("announcement_only")) db.exec("ALTER TABLE conversations ADD COLUMN announcement_only INTEGER NOT NULL DEFAULT 0 CHECK(announcement_only IN (0,1))");
}
db.exec(`CREATE TABLE IF NOT EXISTS conversation_group_roles (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(conversation_id,user_id)
)`);
run(`INSERT OR IGNORE INTO conversation_group_roles(conversation_id,user_id,role)
  SELECT c.id,m.user_id,CASE WHEN c.created_by=m.user_id THEN 'owner' ELSE 'member' END
  FROM conversations c JOIN memberships m ON m.conversation_id=c.id WHERE c.type='group'`);
db.exec(`CREATE TABLE IF NOT EXISTS conversation_key_epochs (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  epoch INTEGER NOT NULL CHECK(epoch >= 0),
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  removed_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  added_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(conversation_id,epoch)
)`);
{
  const columns = new Set(all("PRAGMA table_info(conversation_key_epochs)").map(column => column.name));
  if (!columns.has("added_user_id")) db.exec("ALTER TABLE conversation_key_epochs ADD COLUMN added_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL");
}
run(`INSERT OR IGNORE INTO conversation_key_epochs(conversation_id,epoch,created_by)
  SELECT id,0,created_by FROM conversations`);
db.exec(`CREATE TABLE IF NOT EXISTS conversation_epoch_keys (
  conversation_id INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(conversation_id,epoch,user_id),
  FOREIGN KEY(conversation_id,epoch) REFERENCES conversation_key_epochs(conversation_id,epoch) ON DELETE CASCADE
)`);
db.exec(`CREATE TABLE IF NOT EXISTS group_invites (
  token TEXT PRIMARY KEY,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  approval_required INTEGER NOT NULL DEFAULT 1 CHECK(approval_required IN (0,1)),
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','pending','approved','declined','revoked','expired')),
  requested_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  expires_at_ms INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  responded_at TEXT
)`);
db.exec("CREATE INDEX IF NOT EXISTS idx_group_invites_group_status ON group_invites(conversation_id,status,created_at)");
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(6)");
run("INSERT OR IGNORE INTO schema_migrations(version) VALUES(5)");
db.exec(`CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES users(id),
  meta_cipher TEXT NOT NULL,
  total_size INTEGER NOT NULL,
  chunk_size INTEGER NOT NULL,
  chunk_count INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','complete')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at TEXT NOT NULL,
  completed_at TEXT
)`);
{
  const columns = new Set(all("PRAGMA table_info(attachments)").map(column => column.name));
  if (!columns.has("key_epoch")) db.exec("ALTER TABLE attachments ADD COLUMN key_epoch INTEGER NOT NULL DEFAULT 0");
}
db.exec("CREATE INDEX IF NOT EXISTS idx_attachments_conversation ON attachments(conversation_id, created_at)");
db.exec("CREATE INDEX IF NOT EXISTS idx_attachments_pending_expiry ON attachments(status, expires_at)");
db.exec(`CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
db.exec("CREATE INDEX IF NOT EXISTS idx_devices_user_activity ON devices(user_id,last_seen_at DESC)");
db.exec(`CREATE TRIGGER IF NOT EXISTS remove_device_push_subscriptions
  AFTER DELETE ON devices
  BEGIN DELETE FROM push_subscriptions WHERE device_id=OLD.device_id; END`);
db.exec(`CREATE TABLE IF NOT EXISTS device_links (
  link_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  source_session_id TEXT NOT NULL,
  source_public_key TEXT NOT NULL,
  target_public_key TEXT,
  target_nonce TEXT,
  target_session_id TEXT,
  target_label TEXT,
  status TEXT NOT NULL DEFAULT 'waiting' CHECK(status IN ('waiting','claimed','approved','complete','cancelled')),
  ciphertext TEXT,
  expires_at TEXT NOT NULL,
  expires_at_ms INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at TEXT
)`);
{
  const columns = new Set(all("PRAGMA table_info(device_links)").map(column => column.name));
  if (!columns.has("target_nonce")) db.exec("ALTER TABLE device_links ADD COLUMN target_nonce TEXT");
  if (!columns.has("target_session_id")) db.exec("ALTER TABLE device_links ADD COLUMN target_session_id TEXT");
  if (!columns.has("target_label")) db.exec("ALTER TABLE device_links ADD COLUMN target_label TEXT");
  if (!columns.has("expires_at_ms")) db.exec("ALTER TABLE device_links ADD COLUMN expires_at_ms INTEGER");
}
db.exec("CREATE INDEX IF NOT EXISTS idx_device_links_expiry ON device_links(expires_at)");
db.exec(`CREATE TABLE IF NOT EXISTS passkeys (
  credential_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  device_type TEXT NOT NULL DEFAULT 'singleDevice',
  backed_up INTEGER NOT NULL DEFAULT 0 CHECK(backed_up IN (0,1)),
  transports TEXT NOT NULL DEFAULT '[]',
  label TEXT NOT NULL DEFAULT 'Passkey',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at TEXT
)`);
db.exec("CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id,created_at)");
db.exec(`CREATE TABLE IF NOT EXISTS attachment_chunks (
  attachment_id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL,
  ciphertext_size INTEGER NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(attachment_id, chunk_index)
)`);

// Kept for API compatibility; migrations above are synchronous and already done.
const ready = Promise.resolve();

function close(cb = () => {}) {
  try {
    db.close();
    cb();
  } catch (error) {
    cb(error);
  }
}

module.exports = { db, run, get, all, ready, close };
