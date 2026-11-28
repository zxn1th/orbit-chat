/*
 * Orbit Chat client-side end-to-end session (orbit-e2ee-v1).
 *
 * Responsibilities:
 * - Provision / unlock the per-account identity keypair in the browser.
 * - Manage per-conversation symmetric keys (unwrap from member wraps).
 * - Encrypt/decrypt message bodies.
 * - Seal/open attachment manifests under the conversation key.
 * - Backfill missing conversation-key wraps when a member provisions keys.
 *
 * Secrets live in memory only: nothing is written to localStorage or ever
 * sent to the server unwrapped. After a page refresh the user must re-enter
 * their password once to unlock (documented trade-off).
 */
(function (root) {
  const C = root.OrbitCrypto;
  if (!C) throw new Error("orbit-e2ee.js requires orbit-crypto-core.js");

  let privateKeyB64 = null;
  let publicKeyB64 = null;
  let signaturePublicKeyB64 = null;
  let signaturePrivateKey = null;
  let signaturePrivateKeyB64 = null;
  let csrfToken = null;
  let keyEpoch = 0;
  const convKeys = new Map(); // conversationId:epoch -> raw key bytes
  const currentEpochs = new Map(); // conversationId -> current server epoch

  function setCsrfToken(token) {
    csrfToken = typeof token === "string" && token ? token : null;
  }

  function requireUnlocked() {
    if (!privateKeyB64) throw new Error("Encryption is locked. Sign in again to unlock end-to-end keys.");
  }
  function assertEpoch(epoch, allowLocked = false) {
    if (epoch !== keyEpoch || (!allowLocked && !privateKeyB64)) throw new Error("Encryption was locked while this operation was in progress.");
  }

  async function refreshCsrfToken() {
    const res = await fetch("/api/csrf", { credentials: "same-origin", cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || typeof data.csrfToken !== "string") throw new Error("Could not refresh the secure request token. Reload and try again.");
    setCsrfToken(data.csrfToken);
    return data.csrfToken;
  }

  async function api(url, options = {}, allowCsrfRetry = true) {
    const method = String(options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };
    if (method !== "GET" && method !== "HEAD" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
    const res = await fetch(url, { ...options, headers, credentials: "same-origin", cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (res.status === 403 && data.code === "CSRF" && allowCsrfRetry) {
      await refreshCsrfToken();
      return api(url, options, false);
    }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // --- Account keypair provisioning/unlock ---------------------------------
  async function provisionWithPassword(password) {
    // Drop any previous identity/conversation keys before attempting an
    // unlock. A failed unlock must not leave an older account's key active.
    lock();
    const epoch = keyEpoch;
    const existing = await api("/api/keys/me");
    assertEpoch(epoch,true);
    if (existing && existing.publicKey) {
      const wrapKeyBytes = await C.deriveWrappingKeyBytes(
        password, C.b64ToBytes(existing.salt), existing.iterations || C.PBKDF2_ITERATIONS);
      const pkcs8 = await C.openValue(wrapKeyBytes, C.b64ToBytes(existing.wrappedPrivateKey));
      assertEpoch(epoch,true);
      privateKeyB64 = C.bytesToText(pkcs8);
      publicKeyB64 = existing.publicKey;
      signaturePublicKeyB64 = existing.signaturePublicKey || null;
      try { await provisionSigningKey(wrapKeyBytes, existing); }
      catch (error) { lock(); throw error; }
      assertEpoch(epoch);
      return { password: "existing" };
    }
    const identity = await C.generateIdentityKeyPair();
    const signing = await C.generateSigningKeyPair();
    assertEpoch(epoch,true);
    const importedSigningPrivateKey = await C.importSigningPrivateKey(signing.privateKeyB64);
    const salt = C.randomBytes(16);
    const wrapKeyBytes = await C.deriveWrappingKeyBytes(password, salt, C.PBKDF2_ITERATIONS);
    const sealed = await C.sealValue(wrapKeyBytes, C.textToBytes(identity.privateKeyB64));
    const wrappedSigning = await C.sealValue(wrapKeyBytes, C.textToBytes(signing.privateKeyB64));
    await api("/api/keys/me", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        publicKey: identity.publicKeyB64,
        wrappedPrivateKey: C.bytesToB64(sealed),
        signaturePublicKey: signing.publicKeyB64,
        wrappedSignaturePrivateKey: C.bytesToB64(wrappedSigning),
        salt: C.bytesToB64(salt),
        iterations: C.PBKDF2_ITERATIONS
      })
    });
    assertEpoch(epoch,true);
    privateKeyB64 = identity.privateKeyB64;
    publicKeyB64 = identity.publicKeyB64;
    signaturePublicKeyB64 = signing.publicKeyB64;
    signaturePrivateKeyB64 = signing.privateKeyB64;
    signaturePrivateKey = importedSigningPrivateKey;
    return { password: "generated" };
  }

  async function provisionSigningKey(wrapKeyBytes, existing) {
    if (existing.signaturePublicKey && existing.wrappedSignaturePrivateKey) {
      signaturePublicKeyB64 = existing.signaturePublicKey;
      const pkcs8 = await C.openValue(wrapKeyBytes, C.b64ToBytes(existing.wrappedSignaturePrivateKey));
      requireUnlocked();
      signaturePrivateKey = await C.importSigningPrivateKey(C.bytesToText(pkcs8));
      signaturePrivateKeyB64 = C.bytesToText(pkcs8);
      return;
    }
    const signing = await C.generateSigningKeyPair();
    const wrapped = await C.sealValue(wrapKeyBytes, C.textToBytes(signing.privateKeyB64));
    try {
      await api("/api/keys/signing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ signaturePublicKey: signing.publicKeyB64, wrappedSignaturePrivateKey: C.bytesToB64(wrapped) })
      });
      requireUnlocked();
      signaturePrivateKey = await C.importSigningPrivateKey(signing.privateKeyB64);
      signaturePublicKeyB64 = signing.publicKeyB64;
      signaturePrivateKeyB64 = signing.privateKeyB64;
    } catch (error) {
      if (!/already provisioned/i.test(error.message)) throw error;
      const current = await api("/api/keys/me");
      if (!current?.signaturePublicKey || !current?.wrappedSignaturePrivateKey) throw error;
      const pkcs8 = await C.openValue(wrapKeyBytes, C.b64ToBytes(current.wrappedSignaturePrivateKey));
      requireUnlocked();
      signaturePrivateKey = await C.importSigningPrivateKey(C.bytesToText(pkcs8));
      signaturePublicKeyB64 = current.signaturePublicKey;
      signaturePrivateKeyB64 = C.bytesToText(pkcs8);
    }
  }

  function isUnlocked() { return privateKeyB64 !== null; }
  function getPublicKey() { return publicKeyB64; }
  function lock() {
    keyEpoch++;
    privateKeyB64 = null;
    publicKeyB64 = null;
    signaturePublicKeyB64 = null;
    signaturePrivateKey = null;
    signaturePrivateKeyB64 = null;
    // Best-effort zeroization of raw conversation keys. JavaScript cannot
    // guarantee physical erasure of copies made by the engine or by callers.
    for (const keyRaw of convKeys.values()) {
      if (keyRaw instanceof Uint8Array) keyRaw.fill(0);
    }
    convKeys.clear();
    currentEpochs.clear();
  }

  // --- Per-conversation keys -------------------------------------------------
  function epochKeyId(conversationId, epoch) { return Number(conversationId) + ":" + Number(epoch); }
  function wrapContext(conversationId, epoch) {
    return Number(epoch) === 0 ? String(conversationId) : `${Number(conversationId)}:epoch:${Number(epoch)}`;
  }
  async function getCurrentConversationEpoch(conversationId, refresh = false) {
    const id = Number(conversationId);
    if (!Number.isInteger(id)) throw new Error("Invalid conversation.");
    if (!refresh && currentEpochs.has(id)) return currentEpochs.get(id);
    requireUnlocked();
    const epoch = keyEpoch;
    const data = await api(`/api/conversations/${id}/key`);
    assertEpoch(epoch);
    const current = Number(data.epoch) || 0;
    currentEpochs.set(id, current);
    return current;
  }
  async function getConversationKeyRaw(conversationId, requestedEpoch = null) {
    const id = Number(conversationId);
    if (!Number.isInteger(id)) throw new Error("Invalid conversation.");
    requireUnlocked();
    const epoch = keyEpoch;
    const current = requestedEpoch == null
      ? await getCurrentConversationEpoch(id)
      : Number(requestedEpoch);
    if (!Number.isSafeInteger(current) || current < 0) throw new Error("Invalid conversation key epoch.");
    const idKey = epochKeyId(id, current);
    const cached = convKeys.get(idKey);
    if (cached) return cached;
    const accountPrivateKeyB64 = privateKeyB64;
    let wrappedKey = null;
    if (current === currentEpochs.get(id)) {
      const data = await api(`/api/conversations/${id}/key`);
      assertEpoch(epoch);
      currentEpochs.set(id, Number(data.epoch) || 0);
      if (Number(data.epoch) === current) wrappedKey = data.wrappedKey;
      else throw new Error("The conversation key epoch changed. Refresh this conversation.");
    } else {
      const data = await api(`/api/conversations/${id}/key-epochs`);
      assertEpoch(epoch);
      wrappedKey = data.epochs?.find(item => Number(item.epoch) === current)?.wrappedKey || null;
    }
    if (!wrappedKey) return null;
    const keyRaw = await C.openWrapBlob(wrappedKey, wrapContext(id, current), accountPrivateKeyB64);
    if (epoch !== keyEpoch || !privateKeyB64) { keyRaw.fill(0); throw new Error("Encryption was locked while this operation was in progress."); }
    convKeys.set(idKey, keyRaw);
    return keyRaw;
  }
  function invalidateCurrentConversationKey(conversationId) {
    currentEpochs.delete(Number(conversationId));
  }
  function discardConversationKeys(conversationId) {
    const prefix = Number(conversationId) + ":";
    for (const [id, raw] of convKeys) {
      if (!id.startsWith(prefix)) continue;
      if (raw instanceof Uint8Array) raw.fill(0);
      convKeys.delete(id);
    }
    currentEpochs.delete(Number(conversationId));
  }
  async function storeConversationKeyRaw(conversationId, keyRaw, epoch = 0) {
    requireUnlocked();
    const id = Number(conversationId);
    const keyId = epochKeyId(id, epoch);
    const previous = convKeys.get(keyId);
    if (previous instanceof Uint8Array) previous.fill(0);
    convKeys.set(keyId, keyRaw);
    currentEpochs.set(id, Number(epoch));
  }

  // Create wraps for the conversation to a list of members (with their public
  // keys) using the raw key passed in (needs the key holder, which is this
  // device only when we hold the key locally).
  async function createConversationWraps(conversationId, keyRaw, members, epoch = 0) {
    requireUnlocked();
    const lockEpoch = keyEpoch;
    const id = Number(conversationId);
    const wraps = [];
    for (const member of members) {
      if (!member.public_key || !Number.isInteger(member.id)) continue;
      if (!keyRaw) continue;
      const blob = await C.createWrapBlob(keyRaw, wrapContext(id, epoch), privateKeyB64, publicKeyB64, member.public_key);
      assertEpoch(lockEpoch);
      wraps.push({ userId: member.id, blob });
    }
    return wraps;
  }

  // Fetch members, detect missing wraps, backfill them. Only a device that
  // holds the conversation key locally can produce wraps, so backfills are
  // cryptographically harmless: they wrap exactly the key members already use.
  async function ensureConversationKeysBackfilled(conversationId) {
    const id = Number(conversationId);
    const epoch = keyEpoch;
    try {
      requireUnlocked();
      const [myKey, members] = await Promise.all([
        api(`/api/conversations/${id}/key`),
        api(`/api/conversations/${id}/members`)
      ]);
      assertEpoch(epoch);
      const currentEpoch = Number(myKey.epoch) || 0;
      currentEpochs.set(id, currentEpoch);
      let keyRaw = null;
      if (myKey.wrappedKey) {
        keyRaw = await C.openWrapBlob(myKey.wrappedKey, wrapContext(id, currentEpoch), privateKeyB64);
        assertEpoch(epoch);
        convKeys.set(epochKeyId(id, currentEpoch), keyRaw);
      }
      const membersWithKeys = members.filter(member => Boolean(member.public_key));
      if (keyRaw) {
        // Members that have no wrap recorded yet and a published public key.
        const targets = currentEpoch === 0
          ? membersWithKeys.filter(member => !myKey.wrappedFor.includes(member.id))
          : [];
        if (targets.length) {
          const wraps = await createConversationWraps(id, keyRaw, targets);
          if (wraps.length) {
            await api(`/api/conversations/${id}/keys`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ wraps })
            });
            assertEpoch(epoch);
          }
        }
      }
      const pendingKeys = members.filter(member => !member.public_key).length;
      if (!myKey.wrappedKey) {
        if (currentEpoch > 0 && pendingKeys === 0) {
          const management = await api(`/api/groups/${id}/management`).catch(() => null);
          if (["owner", "admin"].includes(management?.role)) {
            const rotated = await rotateConversationEncryption(id, { members });
            return { ...rotated, currentEpoch, members, pendingKeys };
          }
          return { status: "awaiting-rotation", keyRaw: null, members, pendingKeys, currentEpoch };
        }
        return { status: "unavailable-for-me", keyRaw: null, members, pendingKeys, currentEpoch, wrappedFor: myKey.wrappedFor || [] };
      }
      return {
        status: pendingKeys ? "awaiting-members" : "ready", currentEpoch,
        keyRaw, members, pendingKeys, wrappedFor: myKey.wrappedFor || []
      };
    } catch (error) {
      return { status: "failed", keyRaw: null, members: [], pendingKeys: 0, wrappedFor: [], error };
    }
  }

  async function createNewConversationKey() { return C.randomBytes(32); }

  async function rotateConversationEncryption(conversationId, options = {}) {
    const id = Number(conversationId);
    requireUnlocked();
    const lockEpoch = keyEpoch;
    const [current, members, management] = await Promise.all([
      api(`/api/conversations/${id}/key`),
      options.members || api(`/api/conversations/${id}/members`),
      api(`/api/groups/${id}/management`)
    ]);
    assertEpoch(lockEpoch);
    const currentEpoch = Number(current.epoch) || 0;
    currentEpochs.set(id, currentEpoch);
    if (currentEpoch < 1) return { status: "ready", keyRaw:await getConversationKeyRaw(id), members, currentEpoch };
    if (current.wrappedKey) {
      const keyRaw = await C.openWrapBlob(current.wrappedKey, wrapContext(id, currentEpoch), privateKeyB64);
      assertEpoch(lockEpoch);
      convKeys.set(epochKeyId(id, currentEpoch), keyRaw);
      return { status:"ready", keyRaw, members, currentEpoch };
    }
    if (!["owner", "admin"].includes(management?.role)) return { status:"awaiting-rotation", keyRaw:null, members, currentEpoch };
    if (members.some(member => !member.public_key)) return { status:"awaiting-members", members, currentEpoch };
    const keyRaw = await createNewConversationKey();
    try {
      const wraps = await createConversationWraps(id, keyRaw, members, currentEpoch);
      await api(`/api/conversations/${id}/epochs/${currentEpoch}/keys`, {
        method:"POST", headers:{ "Content-Type":"application/json" }, body:JSON.stringify({ wraps })
      });
      assertEpoch(lockEpoch);
      const stored = await api(`/api/conversations/${id}/key`);
      assertEpoch(lockEpoch);
      if (!stored.wrappedKey || Number(stored.epoch) !== currentEpoch) throw new Error("The rotated conversation key was not stored.");
      const authoritativeKey = await C.openWrapBlob(stored.wrappedKey, wrapContext(id, currentEpoch), privateKeyB64);
      assertEpoch(lockEpoch);
      convKeys.set(epochKeyId(id, currentEpoch), authoritativeKey);
      currentEpochs.set(id, currentEpoch);
      return { status:"ready", keyRaw:authoritativeKey, members, currentEpoch };
    } finally {
      if (keyRaw instanceof Uint8Array) keyRaw.fill(0);
    }
  }

  // Roll and publish the conversation key. Used for brand-new conversations
  // and for upgrading legacy conversations that never had keys. Requires every
  // member to have a published public key; otherwise it reports awaiting.
  async function initialiseConversationEncryption(conversationId) {
    const id = Number(conversationId);
    requireUnlocked();
    const epoch = keyEpoch;
    const current = await api(`/api/conversations/${id}/key`);
    currentEpochs.set(id, Number(current.epoch) || 0);
    if (Number(current.epoch) > 0) return rotateConversationEncryption(id);
    const members = await api(`/api/conversations/${id}/members`);
    assertEpoch(epoch);
    const withKeys = members.filter(m => m.public_key);
    if (withKeys.length !== members.length) {
      return { status: "awaiting-members", members };
    }
    const keyRaw = await createNewConversationKey();
    const wraps = [];
    for (const member of members) {
      const blob = await C.createWrapBlob(keyRaw, wrapContext(id, 0), privateKeyB64, publicKeyB64, member.public_key);
      assertEpoch(epoch);
      wraps.push({ userId: member.id, blob });
    }
    await api(`/api/conversations/${id}/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ wraps })
    });
    assertEpoch(epoch);
    // The server never overwrites an existing wrap. Re-read the authoritative
    // wrap after the write so a concurrent initializer cannot leave this device
    // using a key that differs from the one the conversation actually stored.
    const stored = await api(`/api/conversations/${id}/key`);
    assertEpoch(epoch);
    if (!stored.wrappedKey) throw new Error("The conversation key was not stored. Reload and try again.");
    const authoritativeKey = await C.openWrapBlob(stored.wrappedKey, String(id), privateKeyB64);
    assertEpoch(epoch);
    if (keyRaw instanceof Uint8Array) keyRaw.fill(0);
    convKeys.set(epochKeyId(id, 0), authoritativeKey);
    currentEpochs.set(id, 0);
    return { status: "ready", members, keyRaw: authoritativeKey };
  }

  // --- Messages ---------------------------------------------------------------
  async function encryptBody(conversationId, text) {
    requireUnlocked();
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(conversationId);
    if (!keyRaw) throw new Error("No conversation key available for this conversation.");
    const ciphertext = await C.encryptBodyText(keyRaw, text);
    assertEpoch(epoch);
    return ciphertext;
  }
  async function decryptBody(conversationId, storedBody, messageKeyEpoch = 0) {
    requireUnlocked();
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(conversationId, Number(messageKeyEpoch) || 0);
    if (!keyRaw) throw new Error("locked"); // callers render a locked placeholder
    const plaintext = await C.decryptBodyText(keyRaw, storedBody);
    assertEpoch(epoch);
    return plaintext;
  }
  async function tryDecryptBody(conversationId, storedBody, messageKeyEpoch = 0) {
    try { return { ok: true, text: await decryptBody(conversationId, storedBody, messageKeyEpoch) }; }
    catch (e) { return { ok: false, error: e }; }
  }

  // --- Signed typed message envelopes --------------------------------------
  async function encryptEnvelope(conversationId, fields) {
    requireUnlocked();
    const lockEpoch = keyEpoch;
    if (!signaturePrivateKey) throw new Error("Message signing key is unavailable.");
    const messageEpoch = fields?.keyEpoch == null
      ? await getCurrentConversationEpoch(conversationId)
      : Number(fields.keyEpoch);
    const keyRaw = await getConversationKeyRaw(conversationId, messageEpoch);
    if (!keyRaw) throw new Error("No conversation key available for this conversation.");
    const envelope = {
      v: 2,
      t: String(fields?.t || "text"),
      id: String(fields?.id || ""),
      ref: fields?.ref == null ? null : String(fields.ref),
      ts: Number(fields?.ts || Date.now()),
      keyEpoch: messageEpoch,
      sig: "",
      body: fields?.body
    };
    envelope.sig = await C.signMessageEnvelope(signaturePrivateKey, envelope, Number(fields?.authorId));
    assertEpoch(lockEpoch);
    const ciphertext = await C.encryptMessageEnvelope(keyRaw, envelope, messageEpoch);
    assertEpoch(lockEpoch);
    return ciphertext;
  }
  async function decryptEnvelope(conversationId, storedBody, authorId, signingPublicKey, clientMessageId, messageKeyEpoch = 0) {
    requireUnlocked();
    const lockEpoch = keyEpoch;
    const frameEpoch = C.readMessageEnvelopeEpoch(storedBody);
    const expectedEpoch = Number(messageKeyEpoch) || 0;
    if (frameEpoch !== expectedEpoch) throw new Error("Message key epoch does not match its server record.");
    const keyRaw = await getConversationKeyRaw(conversationId, expectedEpoch);
    if (!keyRaw) throw new Error("Encryption is locked.");
    const envelope = await C.decryptMessageEnvelope(keyRaw, storedBody, expectedEpoch);
    assertEpoch(lockEpoch);
    if (clientMessageId && envelope.id !== clientMessageId) throw new Error("Message ID does not match its envelope.");
    if (!await C.verifyMessageEnvelope(envelope, Number(authorId), signingPublicKey)) {
      throw new Error("Message signature could not be verified.");
    }
    assertEpoch(lockEpoch);
    return envelope;
  }
  async function tryDecryptEnvelope(conversationId, storedBody, authorId, signingPublicKey, clientMessageId, messageKeyEpoch = 0) {
    try {
      return { ok: true, envelope: await decryptEnvelope(conversationId, storedBody, authorId, signingPublicKey, clientMessageId, messageKeyEpoch) };
    } catch (error) { return { ok: false, error }; }
  }

  // Draft ciphertext never leaves this browser. Bind the conversation ID in
  // the encrypted value so local key/value mix-ups are detected on read.
  async function encryptDraft(conversationId, draft) {
    requireUnlocked();
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(conversationId);
    if (!keyRaw) throw new Error("No conversation key is available for this draft.");
    const payload = typeof draft === "string" ? { text:draft, reply:null } : draft;
    const value = JSON.stringify({ v:1, conversationId:Number(conversationId), text:String(payload?.text || ""), reply:payload?.reply || null });
    const sealed = await C.sealManifestBytes(keyRaw, C.textToBytes(value));
    assertEpoch(epoch);
    return "od:v1:" + sealed.slice("om:v1:".length);
  }
  async function decryptDraft(conversationId, ciphertext) {
    requireUnlocked();
    const epoch = keyEpoch;
    if (typeof ciphertext !== "string" || !ciphertext.startsWith("od:v1:")) throw new Error("Unknown local draft format.");
    const keyRaw = await getConversationKeyRaw(conversationId);
    if (!keyRaw) throw new Error("No conversation key is available for this draft.");
    const frame = "om:v1:" + ciphertext.slice("od:v1:".length);
    const value = JSON.parse(C.bytesToText(await C.openManifestBytes(keyRaw, frame)));
    assertEpoch(epoch);
    if (value?.v !== 1 || Number(value.conversationId) !== Number(conversationId) || typeof value.text !== "string") {
      throw new Error("Local draft failed validation.");
    }
    return { text:value.text, reply:value.reply && typeof value.reply === "object" ? value.reply : null };
  }

  // Other browser-local conversation data, such as the retry outbox, uses a
  // separate prefix and authenticated conversation binding. The payload stays
  // encrypted under the conversation key and is never sent to the server.
  async function encryptLocalData(conversationId, data) {
    requireUnlocked();
    const id = Number(conversationId);
    if (!Number.isInteger(id) || !data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("Invalid local conversation data.");
    }
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(id);
    if (!keyRaw) throw new Error("No conversation key is available for this local data.");
    const value = JSON.stringify({ v:1, conversationId:id, data });
    const sealed = await C.sealManifestBytes(keyRaw, C.textToBytes(value));
    assertEpoch(epoch);
    return "ol:v1:" + sealed.slice("om:v1:".length);
  }
  async function decryptLocalData(conversationId, ciphertext) {
    requireUnlocked();
    const id = Number(conversationId);
    if (!Number.isInteger(id) || typeof ciphertext !== "string" || !ciphertext.startsWith("ol:v1:")) {
      throw new Error("Unknown local conversation data format.");
    }
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(id);
    if (!keyRaw) throw new Error("No conversation key is available for this local data.");
    const frame = "om:v1:" + ciphertext.slice("ol:v1:".length);
    const value = JSON.parse(C.bytesToText(await C.openManifestBytes(keyRaw, frame)));
    assertEpoch(epoch);
    if (value?.v !== 1 || Number(value.conversationId) !== id ||
        !value.data || typeof value.data !== "object" || Array.isArray(value.data)) {
      throw new Error("Local conversation data failed validation.");
    }
    return value.data;
  }

  // Account-scoped private settings use a random AES key wrapped to the
  // account's own ECDH identity. Linked devices share that identity bundle,
  // while the server stores only this versioned opaque blob.
  async function encryptAccountData(namespace, data) {
    requireUnlocked();
    const purpose = String(namespace || "");
    if (!/^[a-z0-9-]{1,40}$/.test(purpose) || !data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("Invalid private account data.");
    }
    const epoch = keyEpoch;
    const rawKey = C.randomBytes(32);
    try {
      const context = `orbit-account-blob-v1:${purpose}:${publicKeyB64}`;
      const wrappedKey = await C.createWrapBlob(rawKey, context, privateKeyB64, publicKeyB64, publicKeyB64);
      const payload = C.textToBytes(JSON.stringify({ v:1, namespace:purpose, ownerPublicKey:publicKeyB64, data }));
      const ciphertext = await C.sealValue(rawKey, payload);
      assertEpoch(epoch);
      return "oa:v1:" + C.bytesToB64(C.textToBytes(JSON.stringify({ v:1, wrappedKey, ciphertext:C.bytesToB64(ciphertext) })));
    } finally { rawKey.fill(0); }
  }

  async function decryptAccountData(namespace, blob) {
    requireUnlocked();
    const purpose = String(namespace || "");
    if (!/^[a-z0-9-]{1,40}$/.test(purpose) || typeof blob !== "string" || !blob.startsWith("oa:v1:") || blob.length > 64_000) {
      throw new Error("Unknown private account data format.");
    }
    const epoch = keyEpoch;
    const payload = JSON.parse(C.bytesToText(C.b64ToBytes(blob.slice("oa:v1:".length))));
    if (payload?.v !== 1 || typeof payload.wrappedKey !== "string" || typeof payload.ciphertext !== "string") {
      throw new Error("Private account data is malformed.");
    }
    const context = `orbit-account-blob-v1:${purpose}:${publicKeyB64}`;
    const rawKey = await C.openWrapBlob(payload.wrappedKey, context, privateKeyB64);
    try {
      const value = JSON.parse(C.bytesToText(await C.openValue(rawKey, C.b64ToBytes(payload.ciphertext))));
      assertEpoch(epoch);
      if (value?.v !== 1 || value.namespace !== purpose || value.ownerPublicKey !== publicKeyB64 || !value.data || typeof value.data !== "object" || Array.isArray(value.data)) {
        throw new Error("Private account data failed validation.");
      }
      return value.data;
    } finally { rawKey.fill(0); }
  }

  // The message-search index stays in IndexedDB on this device. Its key is
  // derived with HKDF from the unlocked account identity private key; the
  // identity key itself is never copied into the index or sent to the server.
  async function identityLocalDataKey(purpose) {
    requireUnlocked();
    if (!/^[a-z0-9-]{1,40}$/.test(purpose)) throw new Error("Invalid local identity-data namespace.");
    const ikm = C.b64ToBytes(privateKeyB64);
    try {
      return await C.deriveHkdfBytes(
        ikm,
        `orbit-identity-local-v1:${publicKeyB64}`,
        `orbit-identity-local-v1:${purpose}:${publicKeyB64}`,
        32
      );
    } finally { ikm.fill(0); }
  }

  async function encryptIdentityLocalData(namespace, data) {
    requireUnlocked();
    const purpose = String(namespace || "");
    if (!/^[a-z0-9-]{1,40}$/.test(purpose) || !data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("Invalid local identity data.");
    }
    const epoch = keyEpoch;
    const key = await identityLocalDataKey(purpose);
    try {
      const ciphertext = await C.sealValue(key, C.textToBytes(JSON.stringify({ v:1, namespace:purpose, ownerPublicKey:publicKeyB64, data })));
      assertEpoch(epoch);
      return `osi:v1:${C.bytesToB64(ciphertext)}`;
    } finally { key.fill(0); }
  }

  async function decryptIdentityLocalData(namespace, blob) {
    requireUnlocked();
    const purpose = String(namespace || "");
    if (!/^[a-z0-9-]{1,40}$/.test(purpose) || typeof blob !== "string" || !blob.startsWith("osi:v1:") || blob.length > 32_000_000) {
      throw new Error("Unknown local identity-data format.");
    }
    const epoch = keyEpoch;
    const key = await identityLocalDataKey(purpose);
    try {
      const value = JSON.parse(C.bytesToText(await C.openValue(key, C.b64ToBytes(blob.slice("osi:v1:".length)))));
      assertEpoch(epoch);
      if (value?.v !== 1 || value.namespace !== purpose || value.ownerPublicKey !== publicKeyB64 ||
          !value.data || typeof value.data !== "object" || Array.isArray(value.data)) {
        throw new Error("Local identity data failed validation.");
      }
      return value.data;
    } finally { key.fill(0); }
  }

  // --- Attachment manifests ----------------------------------------------------
  async function sealManifest(conversationId, manifestObject, messageKeyEpoch = null) {
    requireUnlocked();
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(conversationId, messageKeyEpoch);
    if (!keyRaw) throw new Error("No conversation key available for this conversation.");
    const sealed = await C.sealManifestBytes(keyRaw, C.textToBytes(JSON.stringify(manifestObject)));
    assertEpoch(epoch);
    return sealed;
  }
  async function openManifest(conversationId, metaCipher, messageKeyEpoch = 0) {
    requireUnlocked();
    const epoch = keyEpoch;
    const keyRaw = await getConversationKeyRaw(conversationId, Number(messageKeyEpoch) || 0);
    if (!keyRaw) throw new Error("locked");
    const manifest = JSON.parse(C.bytesToText(await C.openManifestBytes(keyRaw, metaCipher)));
    assertEpoch(epoch);
    return manifest;
  }
  function recoveryPhraseEntropy(mnemonic) {
    if (!root.OrbitRecoveryWords?.validate(mnemonic)) throw new Error("Enter a valid 24-word Recovery Key.");
    const entropy = root.OrbitRecoveryWords.mnemonicToEntropy(String(mnemonic).trim().toLowerCase().split(/\s+/).join(" "));
    if (!(entropy instanceof Uint8Array) || entropy.length !== 32) throw new Error("Recovery Key must contain 256 bits of entropy.");
    return entropy;
  }
  async function verifyIdentityKeyPair(privateB64, publicB64) {
    const privateKey = await crypto.subtle.importKey("pkcs8", C.b64ToBytes(privateB64),
      { name:"ECDH", namedCurve:"P-256" }, false, ["deriveBits"]);
    const publicKey = await crypto.subtle.importKey("spki", C.b64ToBytes(publicB64),
      { name:"ECDH", namedCurve:"P-256" }, false, []);
    const peer = await crypto.subtle.generateKey({ name:"ECDH", namedCurve:"P-256" }, true, ["deriveBits"]);
    const [left,right] = await Promise.all([
      crypto.subtle.deriveBits({ name:"ECDH", public:peer.publicKey }, privateKey, 256),
      crypto.subtle.deriveBits({ name:"ECDH", public:publicKey }, peer.privateKey, 256)
    ]);
    const a = new Uint8Array(left), b = new Uint8Array(right);
    let difference = a.length ^ b.length;
    for (let index=0; index<Math.min(a.length,b.length); index++) difference |= a[index] ^ b[index];
    a.fill(0); b.fill(0);
    if (difference) throw new Error("Identity key pair does not match.");
  }
  async function verifySigningKeyPair(privateB64, publicB64) {
    const privateKey = await C.importSigningPrivateKey(privateB64);
    const message = `orbit-key-pair-check-v1:${C.bytesToB64(C.randomBytes(32))}`;
    const signature = await C.signDetached(privateKey,message);
    if (!await C.verifyDetached(publicB64,message,signature)) throw new Error("Signing key pair does not match.");
  }
  async function createRecoveryEnvelope(mnemonic) {
    requireUnlocked();
    const epoch = keyEpoch;
    if (!signaturePrivateKeyB64 || !signaturePublicKeyB64 || !publicKeyB64) throw new Error("Account signing keys are not available for recovery.");
    const entropy = recoveryPhraseEntropy(mnemonic);
    const salt = C.randomBytes(16);
    let recoveryKey;
    try {
      recoveryKey = await C.deriveHkdfBytes(entropy, C.bytesToB64(salt), "orbit-recovery-bundle-v1", 32);
      assertEpoch(epoch);
      const bundle = JSON.stringify({
        v:1,
        identityPublicKeyB64:publicKeyB64,
        identityPrivateKeyB64:privateKeyB64,
        signaturePublicKeyB64,
        signaturePrivateKeyB64
      });
      assertEpoch(epoch);
      const sealed = await C.sealValue(recoveryKey, C.textToBytes(bundle));
      assertEpoch(epoch);
      return { version:1, salt:C.bytesToB64(salt), ciphertext:C.bytesToB64(sealed) };
    } finally {
      entropy.fill(0);
      recoveryKey?.fill(0);
    }
  }
  async function openRecoveryEnvelope(mnemonic, recovery) {
    if (Number(recovery?.version) !== 1 || typeof recovery?.salt !== "string" || typeof recovery?.ciphertext !== "string") {
      throw new Error("This account does not have a usable Recovery Key backup.");
    }
    const entropy = recoveryPhraseEntropy(mnemonic);
    let recoveryKey;
    try {
      recoveryKey = await C.deriveHkdfBytes(entropy, recovery.salt, "orbit-recovery-bundle-v1", 32);
      const bytes = await C.openValue(recoveryKey, C.b64ToBytes(recovery.ciphertext));
      const bundle = JSON.parse(C.bytesToText(bytes));
      if (bundle?.v !== 1 || typeof bundle.identityPublicKeyB64 !== "string" ||
          typeof bundle.identityPrivateKeyB64 !== "string" || typeof bundle.signaturePublicKeyB64 !== "string" ||
          typeof bundle.signaturePrivateKeyB64 !== "string") {
        throw new Error("Recovery backup failed validation.");
      }
      await verifyIdentityKeyPair(bundle.identityPrivateKeyB64,bundle.identityPublicKeyB64);
      await verifySigningKeyPair(bundle.signaturePrivateKeyB64,bundle.signaturePublicKeyB64);
      return bundle;
    } finally {
      entropy.fill(0);
      recoveryKey?.fill(0);
    }
  }
  async function wrapRecoveredKeys(bundle, password) {
    if (!bundle || typeof password !== "string" || password.length < 12 || password.length > 128) {
      throw new Error("Choose a new password between 12 and 128 characters.");
    }
    const salt = C.randomBytes(16);
    const wrapKey = await C.deriveWrappingKeyBytes(password, salt, C.PBKDF2_ITERATIONS);
    try {
      const [identity, signing] = await Promise.all([
        C.sealValue(wrapKey, C.textToBytes(bundle.identityPrivateKeyB64)),
        C.sealValue(wrapKey, C.textToBytes(bundle.signaturePrivateKeyB64))
      ]);
      return {
        salt:C.bytesToB64(salt), iterations:C.PBKDF2_ITERATIONS,
        wrappedPrivateKey:C.bytesToB64(identity), wrappedSignaturePrivateKey:C.bytesToB64(signing),
        signaturePublicKey:bundle.signaturePublicKeyB64, identityPublicKey:bundle.identityPublicKeyB64
      };
    } finally { wrapKey.fill(0); }
  }
  async function signRecoveryPayload(payload) {
    requireUnlocked();
    if (!signaturePrivateKey) throw new Error("Account signing key is unavailable.");
    const epoch = keyEpoch;
    const signature = await C.signDetached(signaturePrivateKey, JSON.stringify(payload));
    assertEpoch(epoch);
    return signature;
  }
  async function signCallMessage(canonicalMessage) {
    requireUnlocked();
    if (!signaturePrivateKey || typeof canonicalMessage !== "string" || canonicalMessage.length > 100_000) {
      throw new Error("Call signing key or message is unavailable.");
    }
    const epoch = keyEpoch;
    const signature = await C.signDetached(signaturePrivateKey, canonicalMessage);
    assertEpoch(epoch);
    return signature;
  }
  async function createCallKeyWrap(rawKeyBytes, conversationId, callId, conversationEpoch, callEpoch, recipientPublicKey) {
    requireUnlocked();
    if (!(rawKeyBytes instanceof Uint8Array) || rawKeyBytes.length !== 32 ||
        !Number.isSafeInteger(Number(conversationId)) || Number(conversationId) < 1 ||
        !/^[a-f0-9]{32}$/.test(String(callId)) || !Number.isSafeInteger(Number(conversationEpoch)) || Number(conversationEpoch) < 0 ||
        !Number.isSafeInteger(Number(callEpoch)) || Number(callEpoch) < 1) {
      throw new Error("Call media key cannot be wrapped.");
    }
    const lockEpoch = keyEpoch;
    const context = `orbit-call-key-v1:${Number(conversationId)}:${Number(conversationEpoch)}:${callId}:${Number(callEpoch)}`;
    const wrapped = await C.createWrapBlob(rawKeyBytes, context, privateKeyB64, publicKeyB64, recipientPublicKey);
    assertEpoch(lockEpoch);
    return wrapped;
  }
  async function openCallKeyWrap(wrappedKey, conversationId, callId, conversationEpoch, callEpoch) {
    requireUnlocked();
    if (typeof wrappedKey !== "string" || !wrappedKey.startsWith("cw:v1:") ||
        !Number.isSafeInteger(Number(conversationId)) || Number(conversationId) < 1 ||
        !/^[a-f0-9]{32}$/.test(String(callId)) || !Number.isSafeInteger(Number(conversationEpoch)) || Number(conversationEpoch) < 0 ||
        !Number.isSafeInteger(Number(callEpoch)) || Number(callEpoch) < 1) {
      throw new Error("Call media key wrap is invalid.");
    }
    const lockEpoch = keyEpoch;
    const context = `orbit-call-key-v1:${Number(conversationId)}:${Number(conversationEpoch)}:${callId}:${Number(callEpoch)}`;
    const raw = await C.openWrapBlob(wrappedKey, context, privateKeyB64);
    assertEpoch(lockEpoch);
    return raw;
  }
  async function installLinkedKeys(bundle) {
    if (bundle?.v !== 1 || typeof bundle.identityPrivateKeyB64 !== "string" ||
        typeof bundle.identityPublicKeyB64 !== "string" || typeof bundle.signaturePrivateKeyB64 !== "string" ||
        typeof bundle.signaturePublicKeyB64 !== "string") throw new Error("Linked-device key bundle is invalid.");
    lock();
    const epoch = keyEpoch;
    await verifyIdentityKeyPair(bundle.identityPrivateKeyB64,bundle.identityPublicKeyB64);
    await verifySigningKeyPair(bundle.signaturePrivateKeyB64,bundle.signaturePublicKeyB64);
    if (epoch !== keyEpoch) throw new Error("The device link was interrupted while keys were being checked.");
    privateKeyB64 = bundle.identityPrivateKeyB64;
    publicKeyB64 = bundle.identityPublicKeyB64;
    signaturePublicKeyB64 = bundle.signaturePublicKeyB64;
    signaturePrivateKeyB64 = bundle.signaturePrivateKeyB64;
    try { signaturePrivateKey = await C.importSigningPrivateKey(signaturePrivateKeyB64); }
    catch (error) { lock(); throw error; }
    return true;
  }
  function getAccountKeyBundle() {
    requireUnlocked();
    if (!signaturePrivateKeyB64) throw new Error("Account signing key is unavailable.");
    return {
      v:1, identityPublicKeyB64:publicKeyB64, identityPrivateKeyB64:privateKeyB64,
      signaturePublicKeyB64, signaturePrivateKeyB64
    };
  }

  root.OrbitE2EE = {
    provisionWithPassword, isUnlocked, lock, getPublicKey, setCsrfToken,
    getConversationKeyRaw, storeConversationKeyRaw, getCurrentConversationEpoch, invalidateCurrentConversationKey, discardConversationKeys,
    createConversationKey: createNewConversationKey,
    createConversationWraps, ensureConversationKeysBackfilled,
    initialiseConversationEncryption, rotateConversationEncryption,
    encryptBody, decryptBody, tryDecryptBody,
    encryptEnvelope, decryptEnvelope, tryDecryptEnvelope,
    encryptDraft, decryptDraft, encryptLocalData, decryptLocalData, encryptAccountData, decryptAccountData,
    encryptIdentityLocalData, decryptIdentityLocalData,
    sealManifest, openManifest,
    createRecoveryEnvelope, openRecoveryEnvelope, wrapRecoveredKeys, signRecoveryPayload,
    signCallMessage, createCallKeyWrap, openCallKeyWrap,
    installLinkedKeys, getAccountKeyBundle
  };
})(typeof window !== "undefined" ? window : globalThis);
