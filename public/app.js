const $ = (s) => document.querySelector(s);
const initialCallParams = new URLSearchParams(window.location.search);
const state = {
  mode: "login",
  me: null,
  socket: null,
  socketHasConnected: false,
  conversations: [],
  activeId: null,
  online: new Set(),
  users: [],
  call: null,
  pendingCallPushAction: /^[a-f0-9]{32}$/.test(initialCallParams.get("call") || "")
    ? {
        callId: initialCallParams.get("call"),
        action: ["accept", "decline"].includes(initialCallParams.get("callAction"))
          ? initialCallParams.get("callAction")
          : "open",
        conversationId: Number(initialCallParams.get("conversationId")) || null,
      }
    : null,
  hearthPresence: new Map(),
  conversationFilter: "all",
  conversationQuery: "",
  unread: new Map(),
  activeHasMore: false,
  activeNextBefore: null,
  convMembers: new Map(),
  groupMemberLabels: {},
  mentionSuggestions: [],
  mentionSelection: 0,
  mentionRange: null,
  mentionRosterLoads: new Set(),
  autoLockMinutes: 5,
  lastActivityAt: Date.now(),
  autoLockTimer: null,
  recoverySetup: null,
  recoveryConfigured: false,
  socialRecoveryDraft: null,
  deviceLink: null,
  pendingDeviceLink: null,
  incomingDeviceLinkId: null,
  deviceLinkPollTimer: null,
  passkeyAction: null,
  privacy: { onlineVisibility: "everyone", typingVisibility: "everyone" },
  receiptsEnabled: false,
  delight: OrbitDelightCore.normalizeComfort(),
  chatStyles: {},
  attention: OrbitAttentionCore.defaultAttention(),
  attentionLoaded: false,
  attentionCached: false,
  attentionDirty: false,
  attentionSave: Promise.resolve(),
  attentionLoading: null,
  pushConfig: null,
  serviceWorkerRegistration: null,
  homeView: "list",
  pulseReminders: new Map(),
  autoPreviewedAttachments: new Set(),
  messageExpiryTimers: new Map(),
  messageRows: new Map(),
  messageByKey: new Map(),
  pendingMessageOps: new Map(),
  localSearchRecords: new Map(),
  localSearchWriteTimers: new Map(),
  localSearchWriteChains: new Map(),
  localSearchDirtyConversations: new Set(),
  localSearchLoaded: false,
  localSearchLoadPromise: null,
  localSearchIndexJob: null,
  loopTarget: null,
  pendingLoopUpdates: new Map(),
  decisionMarkers: new Set(),
  loopCreatedRefs: new Set(),
  constellationTarget: null,
  moons: new Map(),
  moonTarget: null,
  pendingCollaborationVotes: new Map(),
  collaborationLocationTimers: new Map(),
  replyTarget: null,
  editTarget: null,
  reactionTarget: null,
  undoMessageId: null,
  undoTimer: null,
  outboxLocks: new Map(),
  outboxFlushes: new Map(),
  outboxStatusTimer: null,
  draftTimers: new Map(),
  draftVersions: new Map(),
  draftLoadToken: 0,
  receiptSent: new Set(),
  appearance: { theme: "midnight", accent: "#9eafc9", opacity: 90, blur: null, glow: null, motion: "system" },
  typingUsers: new Map(),
  typingTimers: new Map(),
  typingStopTimer: null,
  lastTypingSentAt: 0,
  recorder: null,
  recordingStream: null,
  recordingChunks: [],
  recordingStartedAt: 0,
  recordingTimer: null,
  recordingConversationId: null,
  recordingCancelled: false,
  recordingAnalyser: null,
  recordingAudioContext: null,
  recordingAnimation: 0,
  // orbit-e2ee-v1
  convKeyStatus: new Map(), // conversationId -> 'ready' | 'awaiting-members' | 'missing-key' | 'locked' | 'failed'
  pendingDecrypt: new Map(), // messageId -> { conversationId, body }
  transfers: new Map(), // transfer handle -> rendered row
  manifestCache: new Map(), // attachmentId -> decrypted manifest
  resumableRecords: [], // interrupted uploads from IndexedDB
  unlockWaiters: null,
  // CSRF token is kept in memory only. It is delivered in a same-origin JSON
  // response and required on every state-changing request.
  csrfToken: null,
  plaintextConsent: new Set(), // conversations where the user explicitly accepted the legacy fallback
  sessionLost: false,
};
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
  );
const initials = (s) =>
  String(s || "?")
    .slice(0, 1)
    .toUpperCase();
function adoptCsrfToken(token) {
  if (typeof token !== "string" || !token) return;
  state.csrfToken = token;
  OrbitE2EE?.setCsrfToken?.(token);
  AttachmentTransfer?.setCsrfToken?.(token);
}
async function refreshCsrfToken() {
  const res = await fetch("/api/csrf", { credentials: "same-origin", cache: "no-store" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || typeof data.csrfToken !== "string")
    throw new Error("Could not establish a secure request token. Reload and try again.");
  adoptCsrfToken(data.csrfToken);
  return state.csrfToken;
}
async function api(url, options = {}, allowCsrfRetry = true) {
  const method = String(options.method || "GET").toUpperCase();
  const opts = {
    ...options,
    credentials: "same-origin",
    headers: {
      ...(options.body && !(options.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {}),
    },
  };
  if (opts.body && typeof opts.body !== "string" && !(opts.body instanceof FormData))
    opts.body = JSON.stringify(opts.body);
  if (method !== "GET" && method !== "HEAD" && state.csrfToken) opts.headers["X-CSRF-Token"] = state.csrfToken;
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.code === "CSRF" && allowCsrfRetry) {
    await refreshCsrfToken();
    return api(url, options, false);
  }
  if (res.status === 401 && url !== "/api/login" && url !== "/api/register") handleSessionLost();
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  if (typeof data.csrfToken === "string") adoptCsrfToken(data.csrfToken);
  return data;
}
function handleSessionLost() {
  if (state.sessionLost) return;
  state.sessionLost = true;
  if (state.me) clearAttentionLocalState(state.me.id).catch(() => {});
  endCall();
  lockLocalSecrets();
  if (state.socket) state.socket.disconnect();
  state.me = null;
  $("#app-screen").classList.add("hidden");
  $("#auth-screen").classList.remove("hidden");
  $("#auth-status").textContent = "Your session ended. Sign in again to unlock encrypted messages.";
  refreshCsrfToken().catch(() => {});
}
function lockLocalSecrets() {
  state.draftLoadToken++;
  dismissCallAfterCard();
  clearTimeout(state.autoLockTimer);
  state.autoLockTimer = null;
  // A session can be lost while the unlock dialog is waiting for a password.
  // Settle those promises and close the top-layer dialog so the action does not
  // hang and the modal does not remain above the sign-in screen.
  resolveUnlockWaiters(false);
  $("#e2ee-unlock-dialog")?.close?.();
  OrbitE2EE?.lock?.();
  state.groupMemberLabels = {};
  state.mentionSuggestions = [];
  state.mentionSelection = 0;
  $("#mention-suggestions")?.replaceChildren();
  $("#mention-suggestions")?.classList.add("hidden");
  if (state.socialRecoveryDraft?.codes) state.socialRecoveryDraft.codes.fill("");
  state.socialRecoveryDraft = null;
  if (state.deviceLink) cancelDeviceLink({ fromLock: true });
  if (state.pendingDeviceLink) cancelIncomingDeviceLink({ fromLock: true });
  for (const transfer of activePreviewTransfers) transfer.cancel().catch(() => {});
  activePreviewTransfers.clear();
  state.manifestCache.clear();
  for (const record of state.messageByKey.values()) {
    const attachmentCard = record.element?.querySelector(".attachment-card");
    if (attachmentCard) {
      const title = attachmentCard.querySelector(".attachment-card-title");
      const caption = attachmentCard.querySelector(".attachment-card-caption");
      if (title) title.textContent = "🔒 Encrypted attachment";
      if (caption)
        caption.textContent = `${formatBytes(record.row.attachment?.size || record.row.attachment_size || 0)} · Unlock to view`;
      attachmentCard
        .querySelectorAll(".attachment-card-actions,.attachment-card-media")
        .forEach((element) => element.remove());
      attachmentCard.classList.remove("error");
      attachmentCard.classList.add("locked");
    }
    record.element?.querySelectorAll(".e2ee-media").forEach((media) => {
      media.pause?.();
      media.removeAttribute("src");
      media.load?.();
    });
    if (!String(record.row.body || "").startsWith("e2:")) continue;
    record.text = "";
    record.quote = null;
    record.quoteAuthor = "";
    record.history = [];
    record.loopSuggestion = null;
    record.loopCreated = false;
    record.loopText = "";
    record.loopAssigneeId = null;
    record.loopDueAt = null;
    record.loopSourceRef = "";
    record.loopCompleted = false;
    record.loopCompletedBy = "";
    record.loopCompletion = false;
    record.decisionSource = "";
    record.constellationAction = "";
    record.constellationKind = "";
    record.constellationSourceRef = "";
    record.moonCreate = false;
    record.moonReply = false;
    record.moonId = "";
    record.moonTitle = "";
    record.moonParentRef = "";
    record.poll = null;
    record.pollVotes?.clear();
    record.event = null;
    record.eventRsvps?.clear();
    record.eventLocationTimer = null;
    record.intent = null;
    record.intentDueAt = null;
    record.expiresAt = null;
    record.knockReason = "";
    record.knockAnswered = false;
    record.knockReplyText = "";
    record.reactions.clear();
    record.receipts.clear();
    record.envelope = null;
    record.ready = false;
    const content = record.element?.querySelector(".bubble-content");
    const bubble = record.element?.querySelector(".bubble");
    if (content) showEncryptedPlaceholder(content, "🔒 Encrypted message — unlock encryption to read it.");
    bubble?.classList.add("bubble-locked");
    record.element?.classList.remove("message-operation");
    record.element?.removeAttribute("aria-hidden");
    record.element?.querySelector(".message-edit-history")?.classList.add("hidden");
    record.element?.querySelector(".message-reactions")?.replaceChildren();
    record.element?.querySelectorAll(".message-actions").forEach((actions) => {
      actions.open = false;
    });
  }
  for (const timer of state.localSearchWriteTimers.values()) clearTimeout(timer);
  state.localSearchWriteTimers.clear();
  state.localSearchRecords.clear();
  state.localSearchLoaded = false;
  state.localSearchLoadPromise = null;
  state.localSearchDirtyConversations.clear();
  state.decisionMarkers.clear();
  state.pendingLoopUpdates.clear();
  state.loopCreatedRefs.clear();
  state.pendingCollaborationVotes.clear();
  for (const timer of state.collaborationLocationTimers.values()) clearTimeout(timer);
  state.collaborationLocationTimers.clear();
  state.loopTarget = null;
  state.moons.clear();
  state.moonTarget = null;
  if ($("#moon-thread-dialog")?.open) $("#moon-thread-dialog").close();
  $("#moon-thread-list")?.replaceChildren();
  $("#moon-reply-text").value = "";
  $("#moon-thread-status").textContent = "";
  if (state.localSearchIndexJob) state.localSearchIndexJob.cancelled = true;
  state.localSearchIndexJob = null;
  if ($("#message-search-dialog")?.open) $("#message-search-dialog").close();
  $("#message-search-results")?.replaceChildren();
  $("#message-search-state")?.replaceChildren(
    document.createTextNode("Unlock encryption to search messages on this device.")
  );
  if ($("#loop-compose-dialog")?.open) $("#loop-compose-dialog").close();
  $("#loop-compose-text").value = "";
  $("#loop-compose-status").textContent = "";
  if ($("#poll-create-dialog")?.open) $("#poll-create-dialog").close();
  $("#poll-create-form")?.reset();
  if ($("#event-create-dialog")?.open) $("#event-create-dialog").close();
  $("#event-create-form")?.reset();
  if ($("#decision-log-dialog")?.open) $("#decision-log-dialog").close();
  $("#decision-log-list")?.replaceChildren();
  $("#decision-log-state")?.replaceChildren(
    document.createTextNode("Unlock encryption to view decisions on this device.")
  );
  if ($("#constellation-dialog")?.open) $("#constellation-dialog").close();
  $("#constellation-list")?.replaceChildren();
  $("#constellation-status")?.replaceChildren(document.createTextNode("Unlock encryption to view this group's board."));
  state.pendingMessageOps.clear();
  state.plaintextConsent.clear();
  for (const conversationId of state.convKeyStatus.keys()) state.convKeyStatus.set(conversationId, "locked");
  renderE2EEBanner();
  renderAppLockControls();
  clearReplyTarget();
  $("#message-input").value = "";
  const imageViewer = $("#image-viewer");
  if (imageViewer?.open) imageViewer.close();
  const imageViewerImage = $("#image-viewer-image");
  if (imageViewerImage) {
    imageViewerImage.removeAttribute("src");
    imageViewerImage.alt = "Shared image";
  }
  const imageViewerCaption = $("#image-viewer-caption");
  if (imageViewerCaption) imageViewerCaption.textContent = "Shared image";
  for (const url of previewObjectUrls.values()) URL.revokeObjectURL(url);
  previewObjectUrls.clear();
}
let registrationConfig = { mode: "open", inviteRequired: false, enabled: true };
function authMode(mode) {
  if (mode === "register" && !registrationConfig.enabled) {
    $("#auth-status").textContent = "Registration is closed on this Orbit instance.";
    return;
  }
  state.mode = mode;
  document.querySelectorAll("[data-auth]").forEach((b) => b.classList.toggle("active", b.dataset.auth === mode));
  $("#auth-submit").textContent = mode === "login" ? "Sign in" : "Create account";
  $("#auth-form input[name=password]").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("#display-name-label").classList.toggle("hidden", mode !== "register");
  $("#passkey-login")?.classList.toggle("hidden", mode !== "login");
  $("#invite-label")?.classList.toggle("hidden", !(mode === "register" && registrationConfig.inviteRequired));
  $("#auth-form input[name=username]").maxLength = mode === "register" ? 20 : 24;
  $("#auth-status").textContent =
    mode === "register" ? "Create an account and start connecting with people on Orbit." : "";
}
function applyRegistrationConfig(config) {
  if (config?.registration) registrationConfig = { ...registrationConfig, ...config.registration };
  const registerTab = document.querySelector('[data-auth="register"]');
  if (registerTab) {
    registerTab.disabled = !registrationConfig.enabled;
    registerTab.title = registrationConfig.enabled ? "" : "Registration is closed";
  }
  if (!$("#auth-screen")?.classList.contains("hidden") && !registrationConfig.enabled && state.mode === "login") {
    $("#auth-status").textContent = "Registration is closed on this Orbit instance. Sign in with an existing account.";
  }
  $("#invite-label")?.classList.toggle("hidden", !(state.mode === "register" && registrationConfig.inviteRequired));
}
async function loadPublicConfig() {
  try {
    const response = await fetch("/api/config", { credentials: "same-origin", cache: "no-store" });
    if (response.ok) applyRegistrationConfig(await response.json());
  } catch {}
}
document.querySelectorAll("[data-auth]").forEach((b) => b.addEventListener("click", () => authMode(b.dataset.auth)));
async function finishAuthentication(result, password = null) {
  lockLocalSecrets();
  state.sessionLost = false;
  state.me = result.user;
  if (typeof password === "string" && password) {
    try {
      await ensureE2EE({ providedPassword: password });
    } catch (e2eeError) {
      console.warn("End-to-end key setup failed:", e2eeError);
    }
  }
  await showApp();
}
// ORBIT_SECURITY_PATCH_V1: keep a stable form reference across the async request.
$("#auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const fd = new FormData(form);
  const password = String(fd.get("password") || "");
  if (state.mode === "register" && !registrationConfig.enabled) {
    $("#auth-status").textContent = "Registration is closed on this Orbit instance.";
    return;
  }
  $("#auth-status").textContent = "Please wait…";
  try {
    if (!state.csrfToken) await refreshCsrfToken();
    const payload = { username: fd.get("username"), displayName: fd.get("displayName"), password };
    if (state.mode === "register" && registrationConfig.inviteRequired)
      payload.inviteCode = String(fd.get("inviteCode") || "");
    const result = await api(`/api/${state.mode}`, { method: "POST", body: payload });
    if (state.mode === "register") form.reset();
    await finishAuthentication(result, password);
  } catch (err) {
    $("#auth-status").textContent = err.message;
  } finally {
    form.querySelector('input[name="password"]').value = "";
  }
});
function webAuthnSupported() {
  return Boolean(window.isSecureContext && navigator.credentials && window.PublicKeyCredential);
}
function base64UrlToBytes(value) {
  const base64 = String(value)
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(String(value).length / 4) * 4, "=");
  const binary = atob(base64);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}
function bytesToBase64Url(value) {
  const bytes = new Uint8Array(value);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function webAuthnPublicKeyOptions(options, ceremony) {
  const result = JSON.parse(JSON.stringify(options));
  result.challenge = base64UrlToBytes(result.challenge).buffer;
  if (ceremony === "create") result.user.id = base64UrlToBytes(result.user.id).buffer;
  for (const listName of [ceremony === "create" ? "excludeCredentials" : "allowCredentials"]) {
    for (const item of result[listName] || []) item.id = base64UrlToBytes(item.id).buffer;
  }
  return result;
}
function serializeWebAuthnCredential(credential, ceremony) {
  const response = credential.response;
  const common = {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || null,
    clientExtensionResults: credential.getClientExtensionResults?.() || {},
  };
  if (ceremony === "create") {
    return {
      ...common,
      response: {
        clientDataJSON: bytesToBase64Url(response.clientDataJSON),
        attestationObject: bytesToBase64Url(response.attestationObject),
        transports: response.getTransports?.() || [],
      },
    };
  }
  return {
    ...common,
    response: {
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
      authenticatorData: bytesToBase64Url(response.authenticatorData),
      signature: bytesToBase64Url(response.signature),
      userHandle: response.userHandle ? bytesToBase64Url(response.userHandle) : null,
    },
  };
}
$("#passkey-login")?.addEventListener("click", async () => {
  const button = $("#passkey-login");
  if (!webAuthnSupported()) {
    $("#auth-status").textContent = "Passkeys need a secure connection and a browser that supports WebAuthn.";
    return;
  }
  const username = String($("#auth-form input[name='username']").value || "")
    .trim()
    .toLowerCase();
  if (!username) {
    $("#auth-status").textContent = "Enter your username, then choose passkey sign-in.";
    $("#auth-form input[name='username']").focus();
    return;
  }
  button.disabled = true;
  button.textContent = "Waiting for passkey…";
  $("#auth-status").textContent = "Confirm with your device or passkey provider.";
  try {
    const challenge = await api("/api/passkeys/auth/options", { method: "POST", body: { username } });
    const credential = await navigator.credentials.get({
      publicKey: webAuthnPublicKeyOptions(challenge.options, "get"),
    });
    if (!credential) throw new Error("Passkey sign-in was cancelled.");
    const result = await api("/api/passkeys/auth/verify", {
      method: "POST",
      body: {
        challengeId: challenge.challengeId,
        response: serializeWebAuthnCredential(credential, "get"),
        deviceLabel: "This browser",
      },
    });
    $("#auth-status").textContent =
      "Signed in. Enter your account password when you need to unlock encrypted messages.";
    await finishAuthentication(result, null);
  } catch (error) {
    $("#auth-status").textContent =
      error.name === "NotAllowedError"
        ? "Passkey sign-in was cancelled or timed out."
        : error.message || "Passkey sign-in failed.";
  } finally {
    button.disabled = false;
    button.textContent = "Sign in with a passkey";
  }
});

// --- orbit-e2ee-v1: unlock plumbing ---------------------------------------
function ensureE2EE(options = {}) {
  if (OrbitE2EE.isUnlocked()) return Promise.resolve(true);
  if (typeof options.providedPassword === "string" && options.providedPassword) {
    return OrbitE2EE.provisionWithPassword(options.providedPassword)
      .then(() => true)
      .catch((error) => {
        throw error;
      });
  }
  return new Promise((resolve) => {
    state.unlockWaiters = [...(state.unlockWaiters || []), resolve];
    const dialog = $("#e2ee-unlock-dialog");
    if (!dialog.open) {
      $("#e2ee-unlock-status").textContent = "";
      dialog.showModal();
      $("#e2ee-unlock-form input[name=password]").focus();
    }
  }).then((result) => Boolean(result));
}
function resolveUnlockWaiters(result) {
  const waiters = state.unlockWaiters || [];
  state.unlockWaiters = null;
  waiters.forEach((waiter) => waiter(result));
}
$("#e2ee-unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const password = String(new FormData(e.currentTarget).get("password") || "");
  $("#e2ee-unlock-status").textContent = "Deriving your keys locally…";
  try {
    await OrbitE2EE.provisionWithPassword(password);
    await loadLocalGroupLabels();
    $("#e2ee-unlock-dialog").close();
    $("#e2ee-unlock-form input[name=password]").value = "";
    state.lastActivityAt = Date.now();
    scheduleAutoLock();
    renderAppLockControls();
    await loadAttentionSettings();
    resolveUnlockWaiters(true);
    if (state.activeId) {
      const conversationId = Number(state.activeId);
      state.convKeyStatus.delete(conversationId);
      await refreshConversationEncryption(conversationId, { silent: true });
      retryPendingDecrypts();
      await loadDraft(conversationId);
    }
    flushMessageOutboxes();
  } catch (error) {
    $("#e2ee-unlock-status").textContent = error.message || "Could not unlock.";
    $("#e2ee-unlock-form input[name=password]").select();
  }
});
$("#e2ee-unlock-skip").addEventListener("click", () => {
  $("#e2ee-unlock-dialog").close();
  $("#e2ee-unlock-form input[name=password]").value = "";
  resolveUnlockWaiters(false);
});
async function showApp() {
  $("#auth-screen").classList.add("hidden");
  $("#app-screen").classList.remove("hidden");
  $("#my-name").textContent = state.me.displayName || state.me.username;
  $("#my-username").textContent = `@${state.me.username}`;
  $("#my-avatar").textContent = initials(state.me.displayName || state.me.username);
  $("#mobile-profile-avatar").textContent = initials(state.me.displayName || state.me.username);
  await loadSettings();
  await loadCachedAttention();
  loadScheduledPulseReminders();
  await registerAttentionServiceWorker();
  if (OrbitE2EE.isUnlocked()) await loadAttentionSettings();
  if (OrbitE2EE.isUnlocked()) await loadLocalGroupLabels();
  state.lastActivityAt = Date.now();
  scheduleAutoLock();
  renderAppLockControls();
  if (!OrbitE2EE.isUnlocked())
    $("#app-lock-status").textContent =
      "Sign-in succeeded. Enter your account password on this device to unlock encrypted messages.";
  connectSocket();
  await Promise.all([loadConversations(), loadUsers(), loadConnectionRequests(), loadResumableRecords()]);
  syncOnboardingCard();
  refreshRecoveryStatus().then(syncOnboardingCard).catch(() => {});
  await processGroupInviteLink();
  publishAttentionRules();
  loadPushStatus();
  const openId = Number(
    new URLSearchParams(location.search).get("openConversation") || initialCallParams.get("conversationId")
  );
  if (Number.isInteger(openId) && openId > 0) {
    await openConversation(openId);
    history.replaceState(null, "", location.pathname + location.hash);
  }
}
async function processGroupInviteLink() {
  const match = location.pathname.match(/^\/join\/([0-9a-f-]{36})$/i);
  if (!match) return;
  const token = match[1];
  try {
    const result = await api(`/api/group-invites/${token}/request`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    history.replaceState(null, "", "/");
    if (result.joined) {
      await loadConversations();
      const conversation = state.conversations.find((item) => Number(item.id) === Number(result.conversationId));
      if (conversation) await openConversation(conversation.id);
      $("#welcome-status").textContent = "You joined the group. An admin is preparing the current encryption key.";
    } else {
      $("#welcome-status").textContent =
        "Your join request was sent. An admin must approve it before you can see the group.";
    }
  } catch (error) {
    history.replaceState(null, "", "/");
    $("#welcome-status").textContent = error.message || "This group invite could not be used.";
  }
}
async function boot() {
  const hashParams = new URLSearchParams(location.hash.replace(/^#/, ""));
  const incomingLinkId = hashParams.get("device-link");
  if (incomingLinkId && /^[A-Za-z0-9_-]{32}$/.test(incomingLinkId)) state.incomingDeviceLinkId = incomingLinkId;
  await loadPublicConfig();
  try {
    await refreshCsrfToken();
    const data = await api("/api/me");
    if (data.user) {
      state.me = data.user;
      state.sessionLost = false;
      await showApp();
    } else if (state.incomingDeviceLinkId) {
      authMode("login");
      $("#incoming-device-link").classList.remove("hidden");
      $("#incoming-device-link-info").textContent =
        "A one-time link was opened. Request access only while you can compare its pairing number with your trusted device.";
    }
  } catch (error) {
    if (!state.sessionLost) console.warn("Session check failed:", error.message);
  }
}
function connectSocket() {
  if (state.socket) state.socket.disconnect();
  state.socket = io();
  state.socket.on("connect", () => {
    const isReconnect = state.socketHasConnected;
    state.socketHasConnected = true;
    $("#connection-status").classList.add("connected");
    $("#connection-status").innerHTML = "<i></i> Connected";
    updateCallAvailability();
    if (state.call) clearTimeout(state.call.signalingDisconnectTimer);
    if (state.call?.groupCall && state.call.transport === "mesh") {
      for (const peerId of state.call.meshPeers?.keys?.() || [])
        restartGroupMeshPeer(state.call, peerId).catch((error) => failCall(error));
    }
    publishAttentionRules();
    publishServiceWorkerClientState();
    if (state.attentionDirty && OrbitE2EE.isUnlocked()) saveAttentionSettings().catch(() => {});
    if (state.activeId) {
      joinActiveConversation();
      if (isReconnect) fillMessageGap(state.activeId);
    }
    flushMessageOutboxes();
  });
  state.socket.on("disconnect", () => {
    $("#connection-status").classList.remove("connected");
    $("#connection-status").innerHTML = "<i></i> Reconnecting";
    updateCallAvailability();
    if (state.call) {
      const call = state.call;
      if (["connecting", "connected"].includes(call.lifecycle)) moveCallState(call, "reconnecting");
      setCallStatus("Signalling reconnecting · keeping the encrypted call for up to 30 seconds.");
      clearTimeout(call.signalingDisconnectTimer);
      call.signalingDisconnectTimer = setTimeout(() => {
        if (state.call === call && !state.socket?.connected)
          failCall(Object.assign(new Error("Call signalling did not reconnect."), { callReason: "network" }));
      }, 30_000);
    }
    state.online.clear();
    state.typingUsers.clear();
    renderConversations();
    renderTypingIndicator();
    if (state.activeId) updateSubtitle();
  });
  state.socket.on("connect_error", (error) => {
    $("#connection-status").classList.remove("connected");
    $("#connection-status").innerHTML = "<i></i> Offline";
    state.online.clear();
    renderConversations();
    if (state.activeId) updateSubtitle();
    if (/approved|sign in|account/i.test(String(error?.message || ""))) handleSessionLost();
  });
  state.socket.on("presence", (list) => {
    state.online = new Set(list.filter((x) => x.online).map((x) => Number(x.userId)));
    renderConversations();
    if (state.activeId) updateSubtitle();
  });
  state.socket.on("hearth:presence", (payload) => {
    const conversationId = Number(payload?.conversationId);
    if (!Number.isSafeInteger(conversationId) || conversationId < 1) return;
    const participants = Array.isArray(payload.participants)
      ? payload.participants
          .filter((person) => Number.isSafeInteger(Number(person.userId)) && typeof person.name === "string")
          .slice(0, 25)
          .map((person) => ({ userId: Number(person.userId), name: String(person.name).slice(0, 48) }))
      : [];
    state.hearthPresence.set(conversationId, participants);
    if (Number(state.activeId) === conversationId) updateSubtitle();
  });
  state.socket.on("typing-status", (payload) => handleTypingStatus(payload));
  state.socket.on("connection-request", () => loadConnectionRequests());
  state.socket.on("connection-accepted", async () => {
    await Promise.all([loadUsers(), loadConversations(), loadConnectionRequests()]);
  });
  state.socket.on("connection-declined", () => loadConnectionRequests());
  state.socket.on("keys-refresh", async (payload) => {
    // Someone provisioned or backfilled keys: refresh this conversation's
    // status and give undecryptable messages another chance.
    const conversationId = Number(payload?.conversationId);
    OrbitE2EE.invalidateCurrentConversationKey(conversationId);
    state.convKeyStatus.delete(conversationId);
    if (Number(state.activeId) === conversationId)
      await refreshConversationEncryption(conversationId, { silent: true });
    retryPendingDecrypts();
  });
  state.socket.on("group-changed", async (payload) => {
    const conversationId = Number(payload?.conversationId);
    const activeCall = state.call;
    if (
      activeCall?.groupCall &&
      Number(activeCall.conversationId) === conversationId &&
      Number(payload?.currentKeyEpoch) > Number(activeCall.keyEpoch || 0)
    ) {
      activeCall.captionLines = [];
      showCallFinished(activeCall.id, "Group membership changed. Start a new call.", "cancelled");
    }
    OrbitE2EE.invalidateCurrentConversationKey(conversationId);
    state.convKeyStatus.delete(conversationId);
    await loadConversations();
    if (Number(state.activeId) === conversationId)
      await refreshConversationEncryption(conversationId, { silent: true });
  });
  state.socket.on("group-removed", async (payload) => {
    const conversationId = Number(payload?.conversationId);
    OrbitE2EE.discardConversationKeys(conversationId);
    state.convKeyStatus.delete(conversationId);
    state.convMembers.delete(conversationId);
    state.conversations = state.conversations.filter((item) => Number(item.id) !== conversationId);
    if (Number(state.activeId) === conversationId) {
      state.activeId = null;
      state.messageRows.clear();
      state.messageByKey.clear();
      $("#messages").replaceChildren();
      $("#messages").classList.add("hidden");
      $("#composer").classList.add("hidden");
      $("#welcome").classList.remove("hidden");
      $("#app-screen").classList.remove("chat-open");
      $("#new-poll").classList.add("hidden");
      $("#new-event").classList.add("hidden");
    }
    await loadConversations();
  });
  state.socket.on("group-invite-request", async (payload) => {
    if (Number(state.activeId) === Number(payload?.conversationId) && $("#group-management-dialog")?.open)
      await openGroupManagement();
  });
  state.socket.on("group-joined", async () => {
    await loadConversations();
    showMessageSendStatus("You joined the group. An admin is preparing its current encryption key.", true);
  });
  state.socket.on("new-message", (msg) => {
    incomingMessageAttention(msg);
    if (Number(msg.conversation_id) === Number(state.activeId)) {
      if (!document.getElementById(`message-${msg.id}`))
        appendMessage(msg, { arrival: Number(msg.sender_id) !== Number(state.me.id) });
      scrollMessages();
    } else if (Number(msg.sender_id) !== Number(state.me.id)) {
      // ORBIT_PRODUCTION: unread badge for conversations open in the background.
      state.unread.set(Number(msg.conversation_id), (state.unread.get(Number(msg.conversation_id)) || 0) + 1);
    }
    loadConversations();
  });
  state.socket.on("message:deleted", (payload) => {
    if (Number(payload?.conversationId) !== Number(state.activeId)) return;
    const row = state.messageRows.get(Number(payload.id));
    if (!row) return;
    row.deleted_at = new Date().toISOString();
    row.body = null;
    row.attachment_id = null;
    row.attachment = null;
    row.attachment_name = null;
    const key = messageKey(row);
    state.pendingMessageOps.delete(key);
    const record = state.messageByKey.get(messageKey(row));
    if (!record) return;
    record.pendingOperations.length = 0;
    record.deleted = true;
    record.ready = true;
    record.element
      ?.querySelectorAll(
        ".attachment-card,.attachment,.attachment-download,.voice-note,.chat-image-button,.attachment-caption"
      )
      .forEach((element) => element.remove());
    refreshMessageRecord(record);
  });
  state.socket.on("call:incoming", handleIncomingCall);
  state.socket.on("call:group-incoming", (payload) =>
    handleGroupCallInvite(payload).catch((error) =>
      console.warn("Could not verify group call invitation:", error.message)
    )
  );
  state.socket.on("call:group-knock", (payload) => {
    const call = state.call;
    if (
      !call?.groupCall ||
      call.id !== payload?.callId ||
      !call.isModerator ||
      !Number.isSafeInteger(Number(payload.userId))
    )
      return;
    call.pendingKnocks ||= new Map();
    call.pendingKnocks.set(Number(payload.userId), {
      name: String(payload.name || "Group member"),
      requestedAt: Number(payload.requestedAt) || Date.now(),
    });
    renderGroupCallLobby(call);
  });
  state.socket.on("call:group-admitted", (payload) => {
    const call = state.call;
    if (!call?.groupCall || call.id !== payload?.callId || !call.waitingForAdmission) return;
    clearTimeout(call.knockTimer);
    call.admissionApproved = true;
    $("#call-waiting-status").textContent = "A group admin approved your request.";
    $("#join-admitted-group-call")?.classList.remove("hidden");
    setCallStatus("Approved · tap Join call when you’re ready.");
  });
  state.socket.on("call:group-knock-declined", (payload) => {
    if (state.call?.groupCall && state.call.id === payload?.callId)
      showCallFinished(payload.callId, "The group admin declined your request.", "declined");
  });
  state.socket.on("call:group-epoch", (payload) => {
    const call = state.call;
    if (!call?.groupCall || call.id !== payload?.callId || Number(payload.callEpoch) <= Number(call.callEpoch || 0))
      return;
    rotateGroupCallKey(call, Number(payload.callEpoch))
      .then(() => {
        if (call.transport !== "mesh") return;
        if (Number(payload.userId) > 0 && Number(payload.userId) !== Number(state.me?.id))
          ensureGroupMeshPeer(call, Number(payload.userId));
        if (Number(payload.leftUserId) > 0) removeGroupMeshPeer(call, Number(payload.leftUserId));
      })
      .catch((error) => failCall(error));
  });
  state.socket.on("call:group-ended", (payload) => {
    if (state.call?.groupCall && state.call.id === payload?.callId) {
      const reasons = {
        expired: "The group call expired.",
        completed: "The group call ended.",
        "key-rotated": "Group membership changed. Start a new call.",
      };
      const reason = ["key-rotated", "expired"].includes(payload.reason)
        ? "cancelled"
        : OrbitCallCore.END_REASONS.has(payload.reason)
          ? payload.reason
          : "completed";
      showCallFinished(payload.callId, reasons[payload.reason] || "The group call ended.", reason);
    }
  });
  state.socket.on("call:group-signal", (payload) => handleGroupCallSignal(payload).catch((error) => failCall(error)));
  state.socket.on("call:claimed", (payload) => {
    if (state.call?.id === payload?.callId && state.call.role === "incoming")
      showCallFinished(payload.callId, "Answered on another device.");
  });
  state.socket.on("call:accepted", (payload) => handleCallAccepted(payload).catch((error) => failCall(error)));
  state.socket.on("call:mode", (payload) => {
    if (state.call?.id !== payload?.callId) return;
    state.call.knock = Boolean(payload.knock);
    setCallStatus(
      state.call.knock ? "Quiet call request sent · waiting for their choice." : "Ringing · encrypted call"
    );
  });
  state.socket.on("call:resumed", (payload) => {
    const call = state.call;
    if (!call || call.id !== payload?.callId) return;
    clearTimeout(call.signalingDisconnectTimer);
    if (call.pc?.iceConnectionState === "connected" || call.pc?.iceConnectionState === "completed") {
      if (call.lifecycle === "reconnecting") moveCallState(call, "connected");
      callAck("call:connected", { callId: call.id }).catch((error) => failCall(error));
    } else if (call.pc && call.accepted) {
      try {
        call.pc.restartIce();
      } catch {}
      negotiateCall(call).catch((error) => failCall(error));
    }
    setCallStatus("Call signalling restored · checking media connection.");
  });
  state.socket.on("call:signal", (payload) => handleCallSignal(payload).catch((error) => failCall(error)));
  state.socket.on("call:ended", (payload) => {
    const messages = {
      missed: "No answer.",
      declined: "Call declined.",
      busy: "The other person is busy.",
      cancelled: "Call cancelled.",
      network: "The network connection ended the call.",
      failed: "The call could not connect.",
      completed: "Call ended.",
    };
    showCallFinished(payload?.callId, messages[payload?.reason] || "Call ended.", payload?.reason || "completed");
  });
}
async function loadUsers() {
  try {
    state.users = await api("/api/users");
    $("#group-members").innerHTML = state.users
      .map(
        (u) => `<option value="${esc(u.username)}">${esc(u.display_name || u.username)} (@${esc(u.username)})</option>`
      )
      .join("");
  } catch {}
}
async function loadConversations() {
  try {
    state.conversations = await api("/api/conversations");
    renderConversations();
    publishAttentionRules();
    flushMessageOutboxes();
  } catch (e) {
    console.error(e);
  }
}
function convName(c) {
  if (c.type === "group") return c.title || "Group";
  return c.other_user || "Private chat";
}
function conversationRing(conversation) {
  return conversation?.type === "dm"
    ? OrbitAttentionCore.ringForContact(state.attention, conversation.other_user_id)
    : "distant";
}
function sortedConversations(conversations = state.conversations) {
  return [...conversations].sort((left, right) => {
    const ringOrder = OrbitAttentionCore.compareRing(conversationRing(left), conversationRing(right));
    if (ringOrder) return ringOrder;
    return (
      Number(right.last_message_at_ms || right.created_at_ms || right.id) -
      Number(left.last_message_at_ms || left.created_at_ms || left.id)
    );
  });
}
function renderConversations() {
  const query = state.conversationQuery.trim().toLocaleLowerCase();
  const visibleConversations = sortedConversations().filter((c) => {
    if (state.conversationFilter === "unread" && !state.unread.get(Number(c.id))) return false;
    if (!query) return true;
    const name = convName(c).toLocaleLowerCase();
    const preview = String(c.last_message || "").toLocaleLowerCase();
    return name.includes(query) || preview.includes(query);
  });
  $("#conversation-list").innerHTML =
    visibleConversations
      .map((c) => {
        const peer = state.users.find((u) => u.username === c.other_user);
        const isOn = peer && state.online.has(Number(peer.id));
        const unread = state.unread.get(Number(c.id)) || 0;
        const rawPreview = String(c.last_message || "");
        const preview =
          OrbitCrypto &&
          (rawPreview.startsWith(OrbitCrypto.BODY_PREFIX) || rawPreview.startsWith(OrbitCrypto.BODY_V2_PREFIX))
            ? "Encrypted message"
            : rawPreview;
        return `<button class="conversation-item ${Number(c.id) === Number(state.activeId) ? "active" : ""}" data-conversation="${c.id}" data-ring="${conversationRing(c)}" role="listitem" ${Number(c.id) === Number(state.activeId) ? 'aria-current="true"' : ""}>
      <div class="avatar">${c.type === "group" ? "#" : esc(initials(convName(c)))}</div>
      <div class="conv-text"><strong><i class="ring-mark" data-ring="${conversationRing(c)}" aria-hidden="true"></i>${esc(convName(c))}${unread ? ` <i class="unread-badge">${unread > 99 ? "99+" : unread}</i>` : ""}</strong><span>${esc(preview || (c.type === "group" ? "Group conversation" : "Start chatting"))}</span></div>
      ${c.type === "dm" ? `<i class="online-dot ${isOn ? "on" : ""}"></i>` : ""}
    </button>`;
      })
      .join("") ||
    `<p class="conversation-empty">${state.conversationQuery ? "No conversations match your search." : state.conversationFilter === "unread" ? "You are all caught up." : "No conversations yet. Find someone to start a private chat."}</p>`;
  document
    .querySelectorAll("[data-conversation]")
    .forEach((b) => b.addEventListener("click", () => openConversation(Number(b.dataset.conversation))));
  renderOrbitHome();
  renderDriftReminders();
  updateHomeView();
  renderFocusToggle();
}
function updateHomeView() {
  const isOrbit = state.homeView === "orbit";
  $("#conversation-list").classList.toggle("hidden", isOrbit);
  $("#orbit-home").classList.toggle("hidden", !isOrbit);
  $("#orbit-home").hidden = !isOrbit;
  document.querySelectorAll("[data-home-view]").forEach((button) => {
    const selected = button.dataset.homeView === state.homeView;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
    button.tabIndex = selected ? 0 : -1;
  });
}
function openConversationFromButton(button) {
  openConversation(Number(button.dataset.conversation));
}
function renderOrbitHome() {
  const dms = sortedConversations().filter((conversation) => conversation.type === "dm");
  const grouped = Object.fromEntries(
    OrbitAttentionCore.RINGS.map((ring) => [ring, dms.filter((item) => conversationRing(item) === ring)])
  );
  const visual = [];
  for (const [ringIndex, ring] of OrbitAttentionCore.RINGS.entries()) {
    const people = grouped[ring].slice(0, 7);
    const radius = [52, 94, 136, 174][ringIndex];
    people.forEach((conversation, index) => {
      const angle = (index / Math.max(people.length, 1)) * Math.PI * 2 - Math.PI / 2;
      const left = 50 + ((Math.cos(angle) * radius) / 360) * 100;
      const top = 50 + ((Math.sin(angle) * radius) / 360) * 100;
      const label = convName(conversation);
      const unread = state.unread.get(Number(conversation.id)) || 0;
      const unreadLabel = unread ? `, ${unread} unread message${unread === 1 ? "" : "s"}` : "";
      visual.push(
        `<button type="button" class="orbit-planet" data-conversation="${conversation.id}" data-ring="${ring}" data-unread="${unread > 0}" style="left:${left.toFixed(2)}%;top:${top.toFixed(2)}%" aria-label="Open ${esc(label)}, ${OrbitAttentionCore.RING_LABELS[ring]} ring${unreadLabel}"><span class="orbit-planet-mark" aria-hidden="true"></span><span class="orbit-planet-name">${esc(label)}</span></button>`
      );
    });
  }
  $("#orbit-planets").innerHTML =
    visual.join("") ||
    `<span class="tiny muted" style="position:absolute;left:50%;top:50%;transform:translate(-50%,-50%)">Your people appear here</span>`;
  $("#orbit-ring-summary").innerHTML = OrbitAttentionCore.RINGS.map((ring) => {
    const people = grouped[ring];
    const buttonList = people
      .map(
        (conversation) =>
          `<button type="button" data-conversation="${conversation.id}" data-ring="${ring}" aria-label="Open ${esc(convName(conversation))}">${esc(convName(conversation))}</button>`
      )
      .join("");
    return `<section class="orbit-ring-group" data-ring="${ring}"><i class="ring-mark" data-ring="${ring}" aria-hidden="true"></i><strong>${OrbitAttentionCore.RING_LABELS[ring]}</strong><span>${people.length}</span><div class="orbit-ring-people">${buttonList || `<span class="tiny muted">No one yet</span>`}</div></section>`;
  }).join("");
  const groups = sortedConversations().filter((conversation) => conversation.type === "group");
  $("#orbit-groups").innerHTML = groups.length
    ? `<h3 class="attention-section-title">Groups</h3>${groups.map((conversation) => `<button type="button" data-conversation="${conversation.id}">${esc(convName(conversation))}</button>`).join("")}`
    : "";
  document
    .querySelectorAll("#orbit-home [data-conversation]")
    .forEach((openButton) => openButton.addEventListener("click", () => openConversationFromButton(openButton)));
}
function driftDismissalsKey() {
  return "orbit:drift-dismissed:v1:" + state.me?.id;
}
function readDriftDismissals() {
  try {
    const value = JSON.parse(localStorage.getItem(driftDismissalsKey()) || "{}");
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}
function renderDriftReminders() {
  const host = $("#drift-reminders");
  if (!host) return;
  if (!state.me || !state.attention.drift.enabled) {
    host.classList.add("hidden");
    host.replaceChildren();
    return;
  }
  const now = Date.now();
  const cutoff = state.attention.drift.days * 24 * 60 * 60 * 1000;
  const dismissed = readDriftDismissals();
  const candidates = sortedConversations()
    .filter((conversation) => {
      if (conversation.type !== "dm" || Number(conversation.id) === Number(state.activeId)) return false;
      if (!["core", "close"].includes(conversationRing(conversation))) return false;
      const lastActivity = Number(conversation.last_message_at_ms || conversation.created_at_ms || 0);
      return (
        lastActivity > 0 && now - lastActivity >= cutoff && Number(dismissed[conversation.other_user_id] || 0) <= now
      );
    })
    .sort((left, right) => {
      const ring = OrbitAttentionCore.compareRing(conversationRing(left), conversationRing(right));
      if (ring) return ring;
      return (
        Number(left.last_message_at_ms || left.created_at_ms) - Number(right.last_message_at_ms || right.created_at_ms)
      );
    })
    .slice(0, 3);
  host.innerHTML = candidates
    .map(
      (conversation) =>
        '<div class="drift-reminder" data-drift-user="' +
        Number(conversation.other_user_id) +
        '">' +
        "<p>A gentle reminder to check in with <strong>" +
        esc(convName(conversation)) +
        ".</strong></p>" +
        '<div class="drift-reminder-actions"><button type="button" class="secondary" data-drift-ping="' +
        Number(conversation.id) +
        '">Send a ping</button>' +
        '<button type="button" class="text-button" data-drift-dismiss="' +
        Number(conversation.other_user_id) +
        '">Not now</button></div></div>'
    )
    .join("");
  host.classList.toggle("hidden", candidates.length === 0);
}
$("#drift-reminders")?.addEventListener("click", async (event) => {
  const ping = event.target.closest("[data-drift-ping]");
  const dismiss = event.target.closest("[data-drift-dismiss]");
  if (dismiss) {
    const dismissed = readDriftDismissals();
    dismissed[dismiss.dataset.driftDismiss] = Date.now() + 7 * 24 * 60 * 60 * 1000;
    try {
      localStorage.setItem(driftDismissalsKey(), JSON.stringify(dismissed));
    } catch {}
    renderDriftReminders();
  } else if (ping) {
    ping.disabled = true;
    try {
      const conversationId = Number(ping.dataset.driftPing);
      await openConversation(conversationId);
      const result = await sendEncryptedText(conversationId, "Thinking of you.");
      const dismissed = readDriftDismissals();
      const conversation = state.conversations.find((item) => Number(item.id) === conversationId);
      if (conversation) dismissed[conversation.other_user_id] = Date.now() + 30 * 24 * 60 * 60 * 1000;
      try {
        localStorage.setItem(driftDismissalsKey(), JSON.stringify(dismissed));
      } catch {}
      showMessageSendStatus(
        result?.queued
          ? "Your encrypted ping is saved on this device and will send when you reconnect."
          : "Thinking of you was sent.",
        true
      );
      await loadConversations();
    } catch (error) {
      showMessageSendStatus(error.message || "Could not send the ping.");
      ping.disabled = false;
    }
  }
});

document.querySelectorAll("[data-home-view]").forEach((button, index, buttons) => {
  button.addEventListener("click", () => {
    state.homeView = button.dataset.homeView;
    updateHomeView();
  });
  button.addEventListener("keydown", (event) => {
    let next = index;
    if (event.key === "ArrowLeft") next = (index - 1 + buttons.length) % buttons.length;
    else if (event.key === "ArrowRight") next = (index + 1) % buttons.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = buttons.length - 1;
    else return;
    event.preventDefault();
    state.homeView = buttons[next].dataset.homeView;
    updateHomeView();
    buttons[next].focus();
  });
});
$("#conversation-search").addEventListener("input", (event) => {
  state.conversationQuery = event.currentTarget.value;
  renderConversations();
});
document.querySelectorAll("[data-conversation-filter]").forEach((button) =>
  button.addEventListener("click", () => {
    state.conversationFilter = button.dataset.conversationFilter;
    document.querySelectorAll("[data-conversation-filter]").forEach((chip) => {
      const selected = chip === button;
      chip.classList.toggle("active", selected);
      chip.setAttribute("aria-pressed", String(selected));
    });
    renderConversations();
  })
);
document.querySelectorAll("[data-mobile-action]").forEach((button) =>
  button.addEventListener("click", () => {
    const action = button.dataset.mobileAction;
    if (action === "chats") {
      $("#app-screen").classList.remove("chat-open");
      return;
    }
    button.closest(".mobile-account")?.removeAttribute("open");
    document.getElementById(action)?.click();
  })
);
$("#mobile-back").addEventListener("click", () => $("#app-screen").classList.remove("chat-open"));
document.addEventListener("keydown", (event) => {
  if (
    (event.metaKey || event.ctrlKey) &&
    event.key.toLowerCase() === "k" &&
    !$("#app-screen").classList.contains("hidden")
  ) {
    event.preventDefault();
    $("#conversation-search").focus();
  }
});
function callPeer(conversation) {
  const user = state.users.find((candidate) => candidate.username === conversation?.other_user);
  return {
    id: Number(user?.id),
    name: user?.displayName || user?.display_name || conversation?.other_user || "Orbit contact",
    publicKey: user?.public_key || null,
    signaturePublicKey: user?.signature_public_key || null,
  };
}
function updateCallAvailability(conversation) {
  const activeConversation =
    conversation || state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  const available = activeConversation?.type === "dm";
  const groupAvailable = activeConversation?.type === "group";
  $("#call-actions")?.classList.toggle("hidden", !available);
  $("#group-call-actions")?.classList.toggle("hidden", !groupAvailable);
  $("#send-knock")?.classList.toggle("hidden", !available);
  for (const button of [
    $("#audio-call"),
    $("#video-call"),
    $("#group-audio-call"),
    $("#group-video-call"),
    $("#join-hearth"),
  ]) {
    if (button) button.disabled = !state.socket?.connected || Boolean(state.call);
  }
}
function setCallStatus(message) {
  const status = $("#call-status");
  if (status) status.textContent = message;
}
function syncCallVideoOptions() {
  const lowData = Boolean($("#call-low-data")?.checked);
  const highDefinition = $("#call-hd-video");
  if (highDefinition) highDefinition.disabled = lowData;
}
function updateCallPresenterLayout(call) {
  const stage = $("#call-dialog .call-stage");
  if (!stage) return;
  stage.classList.toggle("is-presenting-local", Boolean(call?.screenShare && !call.groupCall));
  stage.classList.toggle(
    "is-presenting-remote",
    Boolean(call?.remoteScreenShare && !call.screenShare && !call.groupCall)
  );
  stage.classList.toggle("is-presenting-group", Boolean(call?.groupCall && call.screenShare));
}
function moveCallState(call, next, reason = null) {
  if (!call) return false;
  call.stateSequence = (call.stateSequence || 0) + 1;
  try {
    call.machine = call.machine || OrbitCallCore.createCallState(call.id);
    call.machine = OrbitCallCore.transitionCall(call.machine, next, { sequence: call.stateSequence, reason });
    call.lifecycle = call.machine.state;
    syncMiniCallBar(call);
    return true;
  } catch (error) {
    console.warn("Invalid local call state transition:", error.message);
    return false;
  }
}
function syncMiniCallBar(call = state.call) {
  if (!call) return;
  const lifecycleStatus = {
    ringing: "Ringing",
    connecting: "Connecting",
    connected: "Encrypted · live",
    reconnecting: "Reconnecting",
  }[call.lifecycle] || "Call in progress";
  const peerName = call.peer?.name || (call.groupCall ? "Group call" : "Call active");
  const label = $("#mini-call-label");
  const status = $("#mini-call-status");
  const restore = $("#restore-call");
  if (label) label.textContent = peerName;
  if (status) status.textContent = lifecycleStatus;
  restore?.setAttribute("aria-label", `Return to ${peerName}'s call, ${lifecycleStatus.replace(" · ", ", ")}`);
}
function setMiniCallBarVisible(visible) {
  $("#mini-call-bar")?.classList.toggle("hidden", !visible);
  $("#app-screen")?.classList.toggle("has-mini-call", visible);
}
function randomCallId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
function signCallSignal(call, signal) {
  if (!call) return Promise.reject(new Error("The call is no longer active."));
  const previous = call.signalQueue || Promise.resolve();
  const delivery = previous
    .catch(() => {})
    .then(async () => {
      const auth = {
        callId: call.id,
        conversationId: Number(call.conversationId),
        sequence: (call.localSignalSequence || 0) + 1,
        fromUserId: Number(state.me.id),
        toUserId: Number(call.peer.id),
        signal,
      };
      call.localSignalSequence = auth.sequence;
      const canonical = OrbitCallCore.canonicalCallSignal(auth);
      const signature = await OrbitE2EE.signCallMessage(canonical);
      return callAck("call:signal", { auth, signature });
    });
  call.signalQueue = delivery;
  return delivery;
}
function enableOpusResilience(description) {
  if (!description?.sdp) return description;
  const lines = description.sdp.split(/\r?\n/);
  const codec = lines.find((line) => /^a=rtpmap:\d+ opus\/48000(?:\/2)?$/i.test(line));
  if (!codec) return description;
  const payload = codec.match(/^a=rtpmap:(\d+)/i)?.[1];
  if (!payload) return description;
  const fmtp = lines.findIndex((line) => line.startsWith(`a=fmtp:${payload} `));
  if (fmtp < 0) lines.splice(lines.indexOf(codec) + 1, 0, `a=fmtp:${payload} useinbandfec=1;usedtx=1`);
  else {
    const params = new Map(
      lines[fmtp]
        .slice(lines[fmtp].indexOf(" ") + 1)
        .split(";")
        .map((pair) => {
          const [key, value] = pair.trim().split("=");
          return [key.toLowerCase(), value];
        })
        .filter(([key]) => key)
    );
    params.set("useinbandfec", "1");
    params.set("usedtx", "1");
    lines[fmtp] = `a=fmtp:${payload} ${[...params].map(([key, value]) => `${key}=${value}`).join(";")}`;
  }
  return { ...description, sdp: lines.join("\r\n") };
}
async function setCallLocalDescription(call, description) {
  try {
    await call.pc.setLocalDescription(enableOpusResilience(description));
  } catch {
    await call.pc.setLocalDescription(description);
  }
  return call.pc.localDescription;
}
async function deriveCallRoot(call, secret) {
  const source = await OrbitE2EE.getConversationKeyRaw(call.conversationId, call.keyEpoch);
  if (!(source instanceof Uint8Array) || source.length !== 32)
    throw new Error("The current conversation key is not ready for an encrypted call.");
  const conversationKey = new Uint8Array(source);
  try {
    return await OrbitCallMedia.deriveCallMediaRoot(
      conversationKey,
      secret,
      call.conversationId,
      call.keyEpoch,
      call.id,
      call.callEpoch
    );
  } finally {
    conversationKey.fill(0);
  }
}
async function installCallMedia(call, secret) {
  call.mediaRoot = await deriveCallRoot(call, secret);
  call.media = OrbitCallMedia.newMediaState({
    conversationId: call.conversationId,
    callId: call.id,
    localUserId: state.me.id,
    remoteUserId: call.peer.id,
    callEpoch: call.callEpoch,
  });
  await OrbitCallMedia.installEpochRoot(call.media, call.callEpoch, call.mediaRoot);
  call.mediaRoot.fill(0);
  call.mediaRoot = null;
}
function syncCallDeviceControls(call) {
  const editable = !["caller", "callee"].includes(call?.role);
  const activeCall = Boolean(call?.stream && ["caller", "callee"].includes(call.role));
  if ($("#call-microphone")) $("#call-microphone").disabled = !editable && !activeCall;
  if ($("#call-camera"))
    $("#call-camera").disabled = Boolean(call?.hearth || call?.screenShare) || (!editable && !activeCall);
  if ($("#call-relay-only")) $("#call-relay-only").disabled = !editable;
}
function showCallDialog(call) {
  dismissCallAfterCard();
  syncCallVideoOptions();
  $("#call-peer-name").textContent = call.peer.name;
  $("#call-peer-avatar").textContent = initials(call.peer.name);
  $("#accept-call").lastElementChild.textContent = call.hearth ? "Join Hearth" : call.knock ? "Talk now" : "Answer";
  $("#decline-call").lastElementChild.textContent = call.hearth ? "Not now" : call.knock ? "Not now" : "Decline";
  $("#group-call-gallery")?.classList.toggle("hidden", !call.groupCall);
  $("#call-waiting-actions")?.classList.toggle("hidden", !call.waitingForAdmission);
  renderGroupCallLobby(call);
  $("#call-raise-hand")?.classList.toggle("hidden", !call.groupCall || !call.accepted);
  $("#call-layout-toggle")?.classList.toggle("hidden", !call.groupCall || Boolean(call.hearth));
  $("#call-layout-toggle")?.setAttribute("aria-pressed", String(Boolean(call.spotlightEnabled)));
  if ($("#call-layout-toggle")) $("#call-layout-toggle").textContent = call.spotlightEnabled ? "Grid" : "Spotlight";
  const muteParticipantsButton = $("#call-mute-participants");
  muteParticipantsButton?.classList.toggle(
    "hidden",
    !call.groupCall || call.transport !== "sfu" || !call.accepted || !call.isModerator
  );
  if (muteParticipantsButton) {
    muteParticipantsButton.setAttribute("aria-pressed", String(Boolean(call.participantsMuted)));
    muteParticipantsButton.textContent = call.participantsMuted ? "Unmute members" : "Mute members";
  }
  if (!call.pc) {
    $("#call-remote-placeholder").classList.remove("hidden");
    $("#remote-call-video").classList.add("hidden");
    $("#remote-call-video").srcObject = null;
    $("#remote-call-audio").srcObject = null;
    $("#local-call-video").classList.add("hidden");
    if (call.groupCall) {
      $("#call-remote-placeholder").classList.toggle("hidden", Boolean(call.room?.remoteParticipants?.size));
      $("#local-call-video").classList.toggle("hidden", !call.stream?.getVideoTracks?.().length);
      if (call.stream?.getVideoTracks?.().length) {
        $("#local-call-video").srcObject = call.stream;
        $("#local-call-video")
          .play()
          .catch(() => {});
      }
    }
  } else {
    const remote = call.remoteStream;
    const hasVideo = Boolean(remote?.getVideoTracks?.().some((track) => track.readyState === "live"));
    $("#call-remote-placeholder").classList.toggle("hidden", hasVideo);
    $("#remote-call-video").classList.toggle("hidden", !hasVideo);
    $("#remote-call-video").srcObject = hasVideo ? remote : null;
    $("#remote-call-audio").srcObject = hasVideo ? null : remote || null;
    if (hasVideo)
      $("#remote-call-video")
        .play()
        .catch(() => {});
    else if (remote)
      $("#remote-call-audio")
        .play()
        .catch(() => {});
    const localStream = call.screenShare?.display || call.stream;
    const hasLocalVideo = Boolean(
      localStream?.getVideoTracks?.().some((track) => track.readyState === "live" && track.enabled)
    );
    $("#local-call-video").srcObject = hasLocalVideo ? localStream : null;
    $("#local-call-video").classList.toggle("hidden", !hasLocalVideo);
    if (hasLocalVideo)
      $("#local-call-video")
        .play()
        .catch(() => {});
  }
  $("#call-incoming-actions").classList.toggle("hidden", call.role !== "incoming" || call.lifecycle !== "ringing");
  $("#call-setup-actions")?.classList.toggle("hidden", call.role !== "setup");
  $("#call-outgoing-actions").classList.toggle("hidden", call.role !== "caller" || call.accepted);
  $("#call-connected-actions").classList.toggle(
    "hidden",
    !call.accepted && !["connected", "reconnecting"].includes(call.lifecycle)
  );
  $("#call-reactions")?.classList.toggle("hidden", !call.accepted);
  $("#call-verify-peer")?.classList.toggle("hidden", Boolean(call.groupCall));
  $("#call-verify-members")?.classList.toggle("hidden", !call.groupCall);
  $("#call-hd-toggle")?.classList.toggle("hidden", call.mode !== "video" || Boolean(call.hearth));
  $("#toggle-call-camera").classList.toggle("hidden", Boolean(call.hearth));
  $("#share-call-screen")?.classList.toggle("hidden", Boolean(call.hearth));
  $("#call-picture-in-picture")?.classList.toggle("hidden", Boolean(call.hearth));
  $("#flip-call-camera")?.classList.toggle("hidden", Boolean(call.hearth) || !call.stream?.getVideoTracks?.().length);
  syncCallDeviceControls(call);
  if (!$("#call-dialog").open) $("#call-dialog").showModal();
  if (call.groupCall) {
    $("#call-identity-status").textContent = "Encrypted group media · signed invitation";
    $("#call-verification-string").textContent = "Verify group members’ account keys in the conversation.";
  } else renderCallVerification(call).catch(() => {});
  renderCallHistory().catch(() => {});
  setMiniCallBarVisible(false);
}
async function renderCallVerification(call) {
  const code = $("#call-verification-string");
  const status = $("#call-identity-status");
  const button = $("#call-verify-peer");
  if (!code || !status || !button) return;
  if (!call?.peer?.publicKey || !OrbitE2EE.isUnlocked()) {
    code.textContent = "Unlock encryption to compare identities.";
    status.textContent = "Identity Planet · verification unavailable while locked";
    button.disabled = true;
    return;
  }
  renderCallIdentityPlanet(call).catch(() => {});
  const safety = await OrbitCrypto.safetyNumber(OrbitE2EE.getPublicKey(), call.peer.publicKey);
  const fingerprint = safety.replaceAll(" ", "");
  const shortCode = OrbitCallCore.shortVerificationCode(safety);
  let saved = null;
  try {
    saved = JSON.parse(localStorage.getItem(safetyVerificationStorageKey(call.peer.id)) || "null");
  } catch {}
  const verification = OrbitTrustCore.safetyVerificationState(saved?.fingerprint, fingerprint);
  const verified = verification.verified;
  code.textContent = `Compare aloud · ${shortCode}`;
  code.setAttribute("aria-label", `Call verification string ${shortCode.split(" ").join(", ")}`);
  status.textContent = verified
    ? "Identity Planet · verified on this device"
    : verification.changed
      ? "Identity Planet · key changed; compare again"
      : "Identity Planet · not verified on this device";
  button.disabled = false;
  button.textContent = verified ? "Clear verification" : "Mark as verified";
  button.setAttribute("aria-pressed", String(verified));
  $("#call-peer-avatar").dataset.verified = String(verified);
  button.onclick = () => {
    try {
      if (verified) localStorage.removeItem(safetyVerificationStorageKey(call.peer.id));
      else
        localStorage.setItem(
          safetyVerificationStorageKey(call.peer.id),
          JSON.stringify({ fingerprint, verifiedAt: new Date().toISOString() })
        );
      renderCallVerification(call);
    } catch {
      status.textContent = "This browser could not save the verification choice.";
    }
  };
}
async function renderCallIdentityPlanet(call) {
  const avatar = $("#call-peer-avatar");
  const fingerprint = await OrbitCrypto.sha256Hex(OrbitCrypto.b64ToBytes(call.peer.publicKey));
  const hue = parseInt(fingerprint.slice(0, 4), 16) % 360;
  const orbit = (parseInt(fingerprint.slice(4, 6), 16) % 45) - 22;
  avatar.style.setProperty("--planet-hue", `${hue}deg`);
  avatar.style.setProperty("--planet-orbit", `${orbit}deg`);
  avatar.setAttribute("aria-label", `Identity Planet for ${call.peer.name}, derived from their public key`);
}
async function openGroupCallVerification() {
  const call = state.call;
  const dialog = $("#group-call-verification-dialog");
  const host = $("#group-call-verification-list");
  const status = $("#group-call-verification-status");
  if (!call?.groupCall || !dialog || !host || !status) return;
  if (!OrbitE2EE.isUnlocked()) {
    status.textContent = "Unlock encryption before comparing group identities.";
    return;
  }
  if (!dialog.open) dialog.showModal();
  host.replaceChildren();
  status.textContent = "Loading each current member’s Identity Planet and short code…";
  try {
    const members = Array.isArray(call.members)
      ? call.members
      : await api(`/api/conversations/${call.conversationId}/members`);
    const self = members.find((member) => Number(member.id) === Number(state.me?.id));
    if (!self?.public_key) throw new Error("Your identity key is not available. Unlock and try again.");
    const peers = members.filter((member) => Number(member.id) !== Number(state.me?.id));
    if (!peers.length) {
      status.textContent = "There is nobody else in this call to compare yet.";
      return;
    }
    status.textContent = "Compare aloud over a separate trusted channel. Verification is saved only in this browser.";
    for (const peer of peers) {
      const card = document.createElement("article");
      card.className = "group-call-verification-card";
      card.setAttribute("role", "listitem");
      if (!peer.public_key) {
        const missing = document.createElement("p");
        missing.className = "tiny muted";
        missing.textContent = `${peer.display_name || peer.username || "Group member"} has no available identity key.`;
        card.append(missing);
        host.append(card);
        continue;
      }
      const safety = await OrbitCrypto.safetyNumber(self.public_key, peer.public_key);
      const fingerprint = safety.replaceAll(" ", "");
      const shortCode = OrbitCallCore.shortVerificationCode(safety);
      const digest = await OrbitCrypto.sha256Hex(OrbitCrypto.b64ToBytes(peer.public_key));
      const planet = document.createElement("div");
      planet.className = "group-call-verification-planet";
      planet.setAttribute("role", "img");
      planet.setAttribute("aria-label", `Identity Planet for ${peer.display_name || peer.username || "group member"}`);
      planet.style.setProperty("--planet-hue", `${parseInt(digest.slice(0, 4), 16) % 360}deg`);
      planet.style.setProperty("--planet-orbit", `${(parseInt(digest.slice(4, 6), 16) % 45) - 22}deg`);
      const copy = document.createElement("div");
      copy.className = "group-call-verification-copy";
      const name = document.createElement("div");
      name.className = "group-call-verification-name";
      name.textContent = peer.display_name || peer.username || "Group member";
      const code = document.createElement("div");
      code.className = "group-call-verification-code";
      code.textContent = shortCode;
      code.setAttribute("aria-label", `Compare aloud: ${shortCode.split(" ").join(", ")}`);
      const verifyState = document.createElement("div");
      verifyState.className = "group-call-verification-state";
      verifyState.setAttribute("role", "status");
      const verifyButton = document.createElement("button");
      verifyButton.type = "button";
      verifyButton.className = "secondary tiny";
      const key = safetyVerificationStorageKey(peer.id);
      let saved = null;
      try {
        saved = JSON.parse(localStorage.getItem(key) || "null");
      } catch {}
      const syncVerificationState = () => {
        const verification = OrbitTrustCore.safetyVerificationState(saved?.fingerprint, fingerprint);
        verifyState.textContent = verification.verified
          ? "Verified on this device"
          : verification.changed
            ? "Identity key changed · compare again"
            : "Not verified on this device";
        verifyButton.textContent = verification.verified ? "Clear" : "I compared";
        verifyButton.setAttribute("aria-pressed", String(verification.verified));
      };
      syncVerificationState();
      verifyButton.addEventListener("click", () => {
        try {
          if (OrbitTrustCore.safetyVerificationState(saved?.fingerprint, fingerprint).verified) {
            localStorage.removeItem(key);
            saved = null;
          } else {
            saved = { fingerprint, verifiedAt: new Date().toISOString() };
            localStorage.setItem(key, JSON.stringify(saved));
          }
          syncVerificationState();
        } catch {
          verifyState.textContent = "This browser could not save the verification choice.";
        }
      });
      copy.append(name, code, verifyState);
      card.append(planet, copy, verifyButton);
      host.append(card);
    }
  } catch (error) {
    status.textContent = error.message || "Could not load group identity codes.";
  }
}
async function loadLocalCallHistory() {
  if (!state.me || !OrbitE2EE.isUnlocked()) return [];
  const blob = localStorage.getItem(`orbit:call-history:${state.me.id}`);
  if (!blob) return [];
  try {
    const data = await OrbitE2EE.decryptIdentityLocalData("call-history", blob);
    return Array.isArray(data.entries) ? data.entries.slice(-50) : [];
  } catch {
    return [];
  }
}
async function renderCallHistory() {
  const host = $("#call-history-list");
  if (!host) return;
  host.replaceChildren();
  const entries = await loadLocalCallHistory();
  if (!entries.length) {
    host.textContent = "No call history saved on this device.";
    return;
  }
  for (const entry of entries.slice().reverse().slice(0, 8)) {
    const row = document.createElement("p");
    row.setAttribute("role", "listitem");
    row.textContent = `${entry.peerName} · ${entry.mode} · ${entry.reason} · ${formatDashboardDate(entry.endedAt)}`;
    host.append(row);
  }
}
async function saveLocalCallHistory(call, reason) {
  if (!state.me || !OrbitE2EE.isUnlocked() || !call?.peer?.id) return;
  const existing = await loadLocalCallHistory();
  existing.push({
    callId: call.id,
    conversationId: Number(call.conversationId),
    peerId: Number(call.peer.id),
    peerName: String(call.peer.name).slice(0, 80),
    mode: call.mode,
    startedAt: new Date(call.startedAt || Date.now()).toISOString(),
    endedAt: new Date().toISOString(),
    durationMs: call.connectedAt ? Math.max(0, Date.now() - call.connectedAt) : 0,
    reason,
    encryptedMedia: true,
  });
  const ciphertext = await OrbitE2EE.encryptIdentityLocalData("call-history", { entries: existing.slice(-50) });
  localStorage.setItem(`orbit:call-history:${state.me.id}`, ciphertext);
}
function callAck(eventName, payload) {
  if (!state.socket?.connected) return Promise.reject(new Error("You are offline. Reconnect and try again."));
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("The call server did not respond. Try again.")), 8000);
    state.socket.emit(eventName, payload, (result) => {
      clearTimeout(timer);
      if (result?.error) reject(new Error(result.error));
      else resolve(result || {});
    });
  });
}
function callWasAccepted(call) {
  return Boolean(call?.accepted || (call?.id && call.acceptedCallId === call.id));
}
function getCallMedia(mode) {
  if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
    return Promise.reject(new Error("Calls need a secure HTTPS connection or localhost in a supported browser."));
  }
  const audioDeviceId = $("#call-microphone")?.value || "";
  const cameraDeviceId = $("#call-camera")?.value || "";
  return navigator.mediaDevices.getUserMedia({
    audio: {
      echoCancellation: true,
      noiseSuppression: true,
      autoGainControl: true,
      ...(audioDeviceId ? { deviceId: { exact: audioDeviceId } } : {}),
    },
    video: mode === "video" ? callCameraCaptureConstraints(cameraDeviceId) : false,
  });
}
function callCameraCaptureConstraints(cameraDeviceId = $("#call-camera")?.value || "") {
  const lowData = Boolean($("#call-low-data")?.checked);
  const highDefinition = Boolean($("#call-hd-video")?.checked && !lowData);
  const width = lowData ? 640 : highDefinition ? 1280 : 960;
  const height = lowData ? 360 : highDefinition ? 720 : 540;
  const frameRate = lowData ? 10 : highDefinition ? 30 : 24;
  return {
    ...(cameraDeviceId ? { deviceId: { exact: cameraDeviceId } } : { facingMode: "user" }),
    width: { ideal: width },
    height: { ideal: height },
    frameRate: { ideal: frameRate, max: frameRate },
  };
}
function getCallVideoProfile(call, level = call.qualityLevel || "good") {
  const lowData = Boolean($("#call-low-data")?.checked);
  const profile = OrbitCallCore.mediaProfile(level, call.mode, lowData);
  if (!lowData && $("#call-hd-video")?.checked && ["good", "excellent"].includes(level) && call.mode === "video") {
    profile.width = 1280;
    profile.height = 720;
    profile.maxFramerate = 30;
    profile.maxBitrate = Math.max(profile.maxBitrate, 1_500_000);
  }
  return profile;
}
async function refreshCallDeviceOptions() {
  if (!navigator.mediaDevices?.enumerateDevices) throw new Error("This browser cannot list call devices.");
  const devices = await navigator.mediaDevices.enumerateDevices();
  for (const [id, kind, label] of [
    ["#call-microphone", "audioinput", "Default microphone"],
    ["#call-camera", "videoinput", "Default camera"],
    ["#call-speaker", "audiooutput", "Default speaker"],
  ]) {
    const select = $(id);
    if (!select) continue;
    const selected = select.value;
    select.replaceChildren(new Option(label, ""));
    devices
      .filter((device) => device.kind === kind)
      .forEach((device, index) => {
        const option = new Option(
          device.label ||
            `${kind === "audioinput" ? "Microphone" : kind === "videoinput" ? "Camera" : "Speaker"} ${index + 1}`,
          device.deviceId
        );
        select.add(option);
      });
    if ([...select.options].some((option) => option.value === selected)) select.value = selected;
  }
  return devices;
}
async function probeCallNetwork(relayOnly) {
  const configuration = await api("/api/calls/ice-servers");
  const servers = Array.isArray(configuration.iceServers) ? configuration.iceServers : [];
  const hasTurn = servers.some((server) =>
    (Array.isArray(server.urls) ? server.urls : [server.urls]).some((url) => /^turns?:/i.test(url))
  );
  if (relayOnly && !hasTurn)
    throw new Error("Hide my IP needs a TURN relay. This Orbit server has not configured one.");
  const probe = new RTCPeerConnection({ iceServers: servers, iceTransportPolicy: relayOnly ? "relay" : "all" });
  try {
    probe.createDataChannel("orbit-network-check");
    await probe.setLocalDescription(await probe.createOffer());
    await Promise.race([
      new Promise((resolve) => {
        if (probe.iceGatheringState === "complete") resolve();
        else
          probe.addEventListener("icegatheringstatechange", () => {
            if (probe.iceGatheringState === "complete") resolve();
          });
      }),
      new Promise((resolve) => setTimeout(resolve, 2200)),
    ]);
    const sdp = probe.localDescription?.sdp || "";
    const kinds = [...new Set([...sdp.matchAll(/ typ (host|srflx|relay)\b/g)].map((match) => match[1]))];
    if (!kinds.length) throw new Error("No ICE route was found. Check your connection or TURN settings and try again.");
    if (relayOnly && !kinds.includes("relay"))
      throw new Error("The TURN relay did not respond. Turn off Hide my IP or ask the server admin to check TURN.");
    return { kinds, hasTurn };
  } finally {
    probe.close();
  }
}
async function runCallDeviceCheck() {
  const call = state.call;
  if (
    !call ||
    !["setup", "incoming", "callee"].includes(call.role) ||
    call.checkingDevices ||
    (call.waitingForAdmission && !call.admissionApproved)
  )
    return;
  const button = $("#call-device-check");
  if (button) button.disabled = true;
  call.checkingDevices = true;
  setCallStatus("Checking microphone, camera and network route…");
  let temporaryStream = null;
  try {
    if (
      call.groupCall && call.transport === "sfu"
        ? !window.Worker || !globalThis.crypto?.subtle
        : !window.RTCRtpSender ||
          typeof window.RTCRtpSender.prototype.createEncodedStreams !== "function" ||
          typeof window.RTCRtpReceiver?.prototype?.createEncodedStreams !== "function"
    ) {
      throw new Error("This browser does not expose encrypted media streams. Update the browser before calling.");
    }
    if (!call.stream) {
      setCallStatus(
        "Orbit uses your microphone and selected camera only for this encrypted call. Allow access when your browser asks."
      );
      temporaryStream = await getCallMedia(call.mode);
      call.stream = temporaryStream;
      temporaryStream = null;
    }
    const audioTrack = call.stream.getAudioTracks()[0];
    const videoTrack = call.mode === "video" ? call.stream.getVideoTracks()[0] : null;
    if (
      !audioTrack ||
      audioTrack.readyState !== "live" ||
      (call.mode === "video" && (!videoTrack || videoTrack.readyState !== "live"))
    ) {
      throw new Error("The selected microphone or camera is unavailable.");
    }
    await refreshCallDeviceOptions();
    const route =
      call.groupCall && call.transport === "sfu"
        ? { kinds: ["SFU"], hasTurn: false }
        : await probeCallNetwork(Boolean($("#call-relay-only")?.checked));
    call.preflightAt = Date.now();
    call.preflightRelayOnly = Boolean($("#call-relay-only")?.checked);
    if (call.mode === "video") {
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
      $("#local-call-video")
        .play()
        .catch(() => {});
    }
    const labels = route.kinds.map((kind) => (kind === "srflx" ? "direct" : kind)).join(" + ");
    setCallStatus(
      call.groupCall && call.transport === "sfu"
        ? "Devices ready · the SFU network route will be checked when you join · preview stays on this device"
        : `Devices ready · ${labels} network route · preview stays on this device until you start`
    );
  } catch (error) {
    temporaryStream?.getTracks().forEach((track) => track.stop());
    if (call.stream && call.role === "setup") {
      call.stream.getTracks().forEach((track) => track.stop());
      call.stream = null;
    }
    setCallStatus(error.message || "Device and network check failed.");
  } finally {
    call.checkingDevices = false;
    if (button) button.disabled = false;
  }
}
function formatCallDuration(milliseconds) {
  const seconds = Math.max(0, Math.floor(milliseconds / 1000));
  return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}
async function createCallPeer(call) {
  if (!window.RTCPeerConnection) throw new Error("Real-time calling is not supported in this browser.");
  const ice = await api("/api/calls/ice-servers");
  if (state.call !== call) throw new Error("The call was closed.");
  const relayOnly = Boolean($("#call-relay-only")?.checked);
  if (
    relayOnly &&
    !(ice.iceServers || []).some((server) =>
      (Array.isArray(server.urls) ? server.urls : [server.urls]).some((url) => /^turns?:/i.test(url))
    )
  ) {
    throw new Error("Relay-only calling is enabled, but this Orbit server has no TURN relay configured.");
  }
  const peer = new RTCPeerConnection({
    iceServers: ice.iceServers || [],
    iceCandidatePoolSize: 2,
    iceTransportPolicy: relayOnly ? "relay" : "all",
    encodedInsertableStreams: true,
  });
  call.pc = peer;
  call.stream.getTracks().forEach((track) => peer.addTrack(track, call.stream));
  call.videoSender =
    peer.getSenders().find((sender) => sender.track?.kind === "video") ||
    peer.addTransceiver("video", { direction: "sendrecv" }).sender;
  call.screenAudioSender = peer.addTransceiver("audio", { direction: "sendrecv" }).sender;
  OrbitCallMedia.attachPeerConnection(call.media, peer, (error) => failCall(error));
  peer.onicecandidate = (event) => {
    if (!event.candidate || state.call !== call || !call.id || !state.socket?.connected) return;
    const candidate = event.candidate.toJSON ? event.candidate.toJSON() : event.candidate;
    signCallSignal(call, { candidate }).catch((error) => failCall(error));
  };
  peer.ontrack = (event) => {
    if (state.call !== call) return;
    const remote = event.streams?.[0] || call.remoteStream || new MediaStream();
    if (!event.streams?.[0] && !remote.getTracks().some((track) => track.id === event.track.id))
      remote.addTrack(event.track);
    call.remoteStream = remote;
    if (event.track.kind === "video") {
      $("#remote-call-video").srcObject = remote;
      $("#remote-call-video").classList.remove("hidden");
      $("#call-remote-placeholder").classList.add("hidden");
      $("#remote-call-video")
        .play()
        .then(() => $("#enable-call-audio").classList.add("hidden"))
        .catch(() => $("#enable-call-audio").classList.remove("hidden"));
      event.track.onended = () => {
        if (!call.remoteStream?.getVideoTracks?.().some((track) => track.readyState === "live")) {
          $("#remote-call-video").classList.add("hidden");
          $("#call-remote-placeholder").classList.remove("hidden");
        }
      };
    } else {
      if (remote.getVideoTracks().some((track) => track.readyState === "live")) {
        $("#remote-call-video").srcObject = remote;
        $("#remote-call-video")
          .play()
          .then(() => $("#enable-call-audio").classList.add("hidden"))
          .catch(() => $("#enable-call-audio").classList.remove("hidden"));
      } else {
        $("#remote-call-audio").srcObject = remote;
        $("#remote-call-audio")
          .play()
          .then(() => $("#enable-call-audio").classList.add("hidden"))
          .catch(() => $("#enable-call-audio").classList.remove("hidden"));
      }
    }
  };
  peer.onnegotiationneeded = () => {
    if (state.call === call && call.accepted && peer.signalingState === "stable") {
      negotiateCall(call).catch((error) => failCall(error));
    }
  };
  peer.onconnectionstatechange = () => {
    if (state.call !== call) return;
    const iceConnection = peer.iceConnectionState;
    const peerConnection = peer.connectionState;
    const connected = ["connected", "completed"].includes(iceConnection) || peerConnection === "connected";
    const disconnected = iceConnection === "disconnected" || peerConnection === "disconnected";
    const failed = iceConnection === "failed" || peerConnection === "failed";
    if (connected) {
      clearTimeout(call.disconnectTimer);
      call.disconnectTimer = null;
      if (call.lifecycle === "reconnecting") moveCallState(call, "connected");
      if (!call.connectedAt) {
        call.connectedAt = Date.now();
        moveCallState(call, "connected");
        requestCallWakeLock(call);
        startCallQualityMonitor(call);
        callAck("call:connected", { callId: call.id }).catch((error) => failCall(error));
        $("#call-incoming-actions").classList.add("hidden");
        $("#call-outgoing-actions").classList.add("hidden");
        $("#call-connected-actions").classList.remove("hidden");
        $("#call-reactions").classList.remove("hidden");
        setCallStatus(`End-to-end encrypted · ${formatCallDuration(Date.now() - (call.startedAt || Date.now()))}`);
        call.durationTimer = setInterval(() => {
          if (state.call === call && call.connectedAt) {
            const duration = Date.now() - call.connectedAt;
            const target = call.pulseDeadline
              ? ` · ${formatCallDuration(Math.max(0, call.pulseDeadline - Date.now()))} left`
              : "";
            setCallStatus(`End-to-end encrypted · ${formatCallDuration(duration)}${target}`);
            if (call.pulseDeadline && Date.now() >= call.pulseDeadline) {
              call.pulseDeadline = null;
              setCallStatus(`End-to-end encrypted · ${formatCallDuration(duration)} · 2-minute call finished`);
            }
          }
        }, 1000);
      }
    } else if (disconnected) {
      if (call.lifecycle === "connected" || call.lifecycle === "connecting") moveCallState(call, "reconnecting");
      setCallStatus("Reconnecting…");
      if (!call.disconnectTimer)
        call.disconnectTimer = setTimeout(
          () => failCall(Object.assign(new Error("The network connection was lost."), { callReason: "network" })),
          30_000
        );
      if (!call.iceRestarting) {
        call.iceRestarting = true;
        setTimeout(async () => {
          if (state.call !== call || peer.connectionState === "connected") {
            call.iceRestarting = false;
            return;
          }
          try {
            peer.restartIce();
            const restartOffer = await peer.createOffer({ iceRestart: true });
            await setCallLocalDescription(call, restartOffer);
            await signCallSignal(call, { description: peer.localDescription.toJSON() });
          } catch (error) {
            console.warn("ICE restart failed:", error.message);
          }
          call.iceRestarting = false;
        }, 1200);
      }
    } else if (failed) {
      if ((call.reconnectAttempts || 0) < 1) {
        call.reconnectAttempts = (call.reconnectAttempts || 0) + 1;
        if (call.lifecycle === "connected" || call.lifecycle === "connecting") moveCallState(call, "reconnecting");
        try {
          peer.restartIce();
        } catch {
          failCall(Object.assign(new Error("The network could not recover this call."), { callReason: "network" }));
        }
      } else
        failCall(
          Object.assign(new Error("The call could not connect. Check your network or TURN server settings."), {
            callReason: "failed",
          })
        );
    }
  };
  return peer;
}
function stopCallResources(call) {
  if (!call) return;
  clearInterval(call.durationTimer);
  clearInterval(call.qualityTimer);
  clearTimeout(call.disconnectTimer);
  clearTimeout(call.groupDisconnectTimer);
  clearTimeout(call.knockTimer);
  call.captionRecognition?.stop?.();
  Promise.resolve(call.wakeLock?.release?.()).catch(() => {});
  if (call.screenShare?.group && call.room) {
    Promise.resolve(call.room.localParticipant.setScreenShareEnabled(false)).catch(() => {});
  }
  if (call.groupCall && call.room) Promise.resolve(call.room.disconnect()).catch(() => {});
  call.groupWorker?.terminate?.();
  call.groupSecret?.fill?.(0);
  call.mediaRoot?.fill?.(0);
  call.mediaRoot = null;
  if (call.screenShare?.display) call.screenShare.display.getTracks().forEach((track) => track.stop());
  call.screenShare = null;
  for (const channel of call.meshDataChannels?.values?.() || []) {
    channel.onmessage = null;
    channel.onopen = null;
    channel.onclose = null;
    try {
      channel.close();
    } catch {}
  }
  call.meshDataChannels?.clear?.();
  for (const peer of call.meshPeers?.values?.() || []) {
    clearTimeout(peer.orbitReconnectTimer);
    clearTimeout(peer.orbitDisconnectTimer);
    peer.onicecandidate = null;
    peer.ontrack = null;
    peer.onconnectionstatechange = null;
    peer.onnegotiationneeded = null;
    peer.ondatachannel = null;
    try {
      peer.close();
    } catch {}
  }
  call.meshPeers?.clear?.();
  for (const media of call.groupMedia?.values?.() || []) OrbitCallMedia.close(media);
  call.groupMedia?.clear?.();
  for (const stream of call.groupRemoteStreams?.values?.() || []) {
    stream.getTracks().forEach((track) => track.stop());
  }
  call.groupRemoteStreams?.clear?.();
  call.remoteStream?.getTracks?.().forEach((track) => track.stop());
  call.groupKeyProvider = null;
  $("#call-caption-display")?.replaceChildren();
  $("#call-caption-display")?.classList.add("hidden");
  if (call.pc) {
    call.pc.onicecandidate = null;
    call.pc.ontrack = null;
    call.pc.onconnectionstatechange = null;
    call.pc.close();
  }
  OrbitCallMedia.close(call.media);
  call.stream?.getTracks().forEach((track) => track.stop());
  $("#remote-call-video").srcObject = null;
  $("#remote-call-audio").srcObject = null;
  $("#local-call-video").srcObject = null;
  $("#group-call-gallery")?.replaceChildren();
  $("#group-call-gallery")?.classList.add("hidden");
  $("#group-call-gallery")?.classList.remove("has-presenter", "is-spotlight");
}
function cleanupCall(closeDialog = true) {
  const call = state.call;
  stopCallResources(call);
  state.call = null;
  if ($("#group-call-verification-dialog")?.open) $("#group-call-verification-dialog").close();
  $("#call-incoming-actions")?.classList.add("hidden");
  $("#call-outgoing-actions")?.classList.add("hidden");
  $("#call-connected-actions")?.classList.add("hidden");
  $("#enable-call-audio")?.classList.add("hidden");
  $("#remote-call-video")?.classList.add("hidden");
  $("#local-call-video")?.classList.add("hidden");
  $("#call-remote-placeholder")?.classList.remove("hidden");
  $("#toggle-call-mic")?.setAttribute("aria-pressed", "false");
  $("#toggle-call-camera")?.setAttribute("aria-pressed", "false");
  $("#call-layout-toggle")?.setAttribute("aria-pressed", "false");
  if ($("#call-layout-toggle")) $("#call-layout-toggle").textContent = "Spotlight";
  $("#call-hd-video").checked = false;
  $("#call-dialog .call-stage")?.classList.remove("is-presenting-local", "is-presenting-remote", "is-presenting-group");
  setMiniCallBarVisible(false);
  $("#call-setup-actions")?.classList.add("hidden");
  $("#call-lobby")?.classList.add("hidden");
  $("#call-lobby-requests")?.replaceChildren();
  $("#call-waiting-actions")?.classList.add("hidden");
  updateCallAvailability();
  if (closeDialog && $("#call-dialog")?.open) $("#call-dialog").close();
}
function dismissCallAfterCard() {
  const card = $("#call-after-card");
  if (!card) return;
  card.classList.add("hidden");
  for (const key of [
    "conversationId",
    "callId",
    "mode",
    "groupCall",
    "constellationRef",
    "constellationText",
    "callNoteSaved",
    "saved",
  ]) {
    delete card.dataset[key];
  }
  const input = $("#call-after-note");
  if (input) {
    input.value = "";
    input.removeAttribute("readonly");
  }
  $("#call-after-suggestions")?.replaceChildren();
  const status = $("#call-after-status");
  if (status) status.textContent = "";
  for (const selector of ["#call-after-save-loop", "#call-after-save-constellation"]) {
    const button = $(selector);
    if (button) button.disabled = false;
  }
}
function renderCallAfterCard(call) {
  const card = $("#call-after-card");
  if (!card || !call?.connectedAt || !Number.isSafeInteger(Number(call.conversationId))) return;
  const conversationId = Number(call.conversationId);
  const conversation = state.conversations.find((item) => Number(item.id) === conversationId);
  const suggestions = OrbitCallCore.suggestCallFollowUps(call.captionLines || []);
  call.captionLines = [];
  card.dataset.conversationId = String(conversationId);
  card.dataset.callId = String(call.id || "").slice(0, 64);
  card.dataset.mode = call.mode === "video" ? "video" : "audio";
  card.dataset.groupCall = String(Boolean(call.groupCall));
  card.classList.remove("hidden");
  const input = $("#call-after-note");
  input.value = "";
  input.removeAttribute("readonly");
  $("#call-after-status").textContent = "";
  $("#call-after-save-loop").disabled = false;
  $("#call-after-save-constellation").disabled = false;
  $("#call-after-save-constellation").classList.toggle("hidden", conversation?.type !== "group");
  const host = $("#call-after-suggestions");
  host.replaceChildren();
  suggestions.forEach((suggestion, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = suggestion;
    button.setAttribute("aria-label", `Use suggestion ${index + 1}: ${suggestion}`);
    button.addEventListener("click", () => {
      if (input.readOnly) return;
      input.value = suggestion;
      input.focus();
    });
    host.append(button);
  });
}
async function saveCallAfterAction(destination) {
  const card = $("#call-after-card");
  const input = $("#call-after-note");
  const status = $("#call-after-status");
  const loopButton = $("#call-after-save-loop");
  const constellationButton = $("#call-after-save-constellation");
  const conversationId = Number(card?.dataset.conversationId);
  const text = String(input?.value || "")
    .trim()
    .slice(0, 500);
  if (!card || card.classList.contains("hidden") || !Number.isSafeInteger(conversationId) || conversationId < 1) return;
  if (!text) {
    status.textContent = "Choose a suggestion or add a short follow-up first.";
    input?.focus();
    return;
  }
  if (card.dataset.saved === "true") return;
  loopButton.disabled = true;
  constellationButton.disabled = true;
  status.textContent = "Encrypting your selected follow-up…";
  try {
    if (destination === "constellation") {
      if (card.dataset.groupCall !== "true") throw new Error("Constellation is available for group calls only.");
      let sourceRef = card.dataset.constellationRef;
      if (card.dataset.callNoteSaved !== "true") {
        sourceRef = crypto.randomUUID();
        const callNoteResult = await sendEncryptedEnvelope(
          conversationId,
          "call",
          {
            state: "follow-up",
            mode: card.dataset.mode === "video" ? "video" : "audio",
            callId: card.dataset.callId,
            endedAt: Date.now(),
            text,
          },
          { id: sourceRef }
        );
        card.dataset.constellationRef = sourceRef;
        card.dataset.constellationText = text;
        card.dataset.callNoteSaved = "true";
        input.value = text;
        input.readOnly = true;
        status.textContent = callNoteResult?.queued
          ? "Encrypted call note queued. Adding its board pin…"
          : "Encrypted call note saved. Adding its board pin…";
      }
      const pinResult = await sendEncryptedEnvelope(
        conversationId,
        "constellation",
        {
          action: "pin",
          kind: "call",
          label: card.dataset.constellationText || text,
          sourceRef,
        },
        { ref: sourceRef }
      );
      card.dataset.saved = "true";
      status.textContent = pinResult?.queued
        ? "Encrypted call note and Constellation pin queued on this device."
        : "Encrypted call note saved to Constellation.";
    } else if (destination === "loop") {
      const result = await sendEncryptedEnvelope(conversationId, "loop", {
        action: "create",
        text,
        assigneeId: null,
        dueAt: null,
        sourceMessageKey: null,
        createdAt: Date.now(),
      });
      card.dataset.saved = "true";
      status.textContent = result?.queued
        ? "Encrypted Open Loop queued on this device."
        : "Saved as an encrypted Open Loop.";
    } else {
      throw new Error("Choose an available follow-up destination.");
    }
    if (card.dataset.saved === "true") {
      input.value = "";
      input.removeAttribute("readonly");
      $("#call-after-suggestions").replaceChildren();
      loopButton.disabled = true;
      constellationButton.disabled = true;
    } else {
      loopButton.disabled = false;
      constellationButton.disabled = false;
    }
  } catch (error) {
    status.textContent =
      card.dataset.callNoteSaved === "true"
        ? `The encrypted call note is saved, but the Constellation pin failed. Retry to add the pin. ${error.message || ""}`.trim()
        : error.message || "Could not save this encrypted follow-up.";
    loopButton.disabled = card.dataset.callNoteSaved === "true";
    constellationButton.disabled = false;
  }
}
function showCallFinished(callId, message, reason = "completed") {
  if (!state.call || (callId && state.call.id && state.call.id !== callId)) return;
  const call = state.call;
  moveCallState(call, "ended", reason);
  if (reason === "missed" && !call.groupCall) recordMissedCallCard(call);
  if (call.groupCall && call.id) {
    const endpoint = call.hearth ? "leave" : Number(call.creatorId) === Number(state.me?.id) ? "end" : "leave";
    api(`/api/calls/group/${endpoint}`, { method: "POST", body: { callId: call.id } }).catch(() => {});
  }
  if (call.id)
    saveLocalCallHistory(call, reason)
      .then(renderCallHistory)
      .catch(() => {});
  cleanupCall(false);
  if (call.connectedAt && reason === "completed") {
    if ($("#call-dialog")?.open) $("#call-dialog").close();
    renderCallAfterCard(call);
    return;
  }
  call.captionLines = [];
  setCallStatus(message);
  $("#call-outgoing-actions").classList.remove("hidden");
  $("#cancel-call").innerHTML = "<span>Close</span>";
}
function minimizeCall() {
  const call = state.call;
  if (!call) {
    if ($("#call-dialog")?.open) $("#call-dialog").close();
    return;
  }
  if (call.role === "setup") {
    endCall();
    return;
  }
  if ($("#call-dialog")?.open) $("#call-dialog").close();
  syncMiniCallBar(call);
  setMiniCallBarVisible(true);
}
function restoreCall() {
  if (!state.call) return;
  showCallDialog(state.call);
}
function applyPendingCallPushAction(call) {
  const pending = state.pendingCallPushAction;
  if (!pending || pending.callId !== call?.id) return;
  state.pendingCallPushAction = null;
  const url = new URL(window.location.href);
  url.searchParams.delete("call");
  url.searchParams.delete("callAction");
  url.searchParams.delete("conversationId");
  window.history.replaceState({}, "", url.pathname + url.search + url.hash);
  if (pending.action === "accept") setTimeout(() => acceptCall().catch((error) => failCall(error)), 0);
  else if (pending.action === "decline") setTimeout(endCall, 0);
}
async function recordMissedCallCard(call) {
  if (!call || call.role !== "caller" || call.missedCardSent || !call.id) return;
  call.missedCardSent = true;
  try {
    await sendEncryptedEnvelope(call.conversationId, "call", {
      state: "missed",
      mode: call.mode,
      callId: call.id,
      endedAt: Date.now(),
    });
  } catch (error) {
    console.warn("Could not add the encrypted missed-call card:", error.message);
  }
}
async function handleIncomingCall(payload) {
  if (!payload || typeof payload.callId !== "string" || !["audio", "video"].includes(payload.mode)) return;
  const existingCall = state.call;
  if (existingCall?.id === payload.callId) {
    existingCall.knock = Boolean(payload.knock);
    $("#accept-call").lastElementChild.textContent = existingCall.knock ? "Talk now" : "Answer";
    $("#decline-call").lastElementChild.textContent = existingCall.knock ? "Not now" : "Decline";
    setCallStatus(existingCall.knock ? "Quiet request · talk now if you are free." : "Incoming encrypted call");
    return;
  }
  const canMergeGlare = Boolean(
    existingCall &&
    ["setup", "caller"].includes(existingCall.role) &&
    !callWasAccepted(existingCall) &&
    Number(existingCall.conversationId) === Number(payload.conversationId) &&
    Number(existingCall.peer?.id) === Number(payload.fromUserId)
  );
  if (existingCall && !canMergeGlare) {
    state.socket?.emit("call:decline", { callId: payload.callId });
    return;
  }
  let caller = state.users.find((user) => Number(user.id) === Number(payload.fromUserId));
  if (!caller?.signature_public_key || !caller?.public_key) {
    try {
      state.users = await api("/api/users");
      caller = state.users.find((user) => Number(user.id) === Number(payload.fromUserId));
    } catch {}
  }
  const start = {
    callId: payload.callId,
    conversationId: Number(payload.conversationId),
    mode: payload.mode,
    keyEpoch: Number(payload.keyEpoch),
    callEpoch: Number(payload.callEpoch),
    mediaKeyWrap: payload.mediaKeyWrap,
    nonce: payload.nonce,
    fromUserId: Number(payload.fromUserId),
    toUserId: Number(payload.toUserId),
  };
  let valid = false;
  try {
    const conversation = state.conversations.find((item) => Number(item.id) === Number(start.conversationId));
    const peer = caller && {
      id: Number(caller.id),
      name: caller.display_name || caller.username,
      publicKey: caller.public_key,
      signaturePublicKey: caller.signature_public_key,
    };
    valid = Boolean(
      conversation?.type === "dm" &&
      peer &&
      Number(start.toUserId) === Number(state.me?.id) &&
      Number(start.fromUserId) === peer.id &&
      start.mediaKeyWrap?.startsWith("cw:v1:") &&
      (await OrbitCrypto.verifyDetached(
        peer.signaturePublicKey,
        OrbitCallCore.canonicalCallStart(start),
        payload.signature
      ))
    );
    if (valid) caller = peer;
  } catch {
    valid = false;
  }
  if (!valid) {
    state.socket?.emit("call:decline", { callId: payload.callId });
    return;
  }
  if (existingCall && state.call === existingCall && canMergeGlare) {
    existingCall.callSecret?.fill(0);
    stopCallResources(existingCall);
    state.call = null;
  } else if (state.call && state.call !== existingCall) {
    state.socket?.emit("call:decline", { callId: payload.callId });
    return;
  }
  const peer = {
    id: Number(caller.id),
    name: String(caller.name || caller.display_name || caller.username || "Orbit contact"),
    publicKey: caller.publicKey || caller.public_key,
    signaturePublicKey: caller.signaturePublicKey || caller.signature_public_key,
  };
  const peerRing = OrbitAttentionCore.ringForContact(state.attention, peer.id);
  $("#call-relay-only").checked = Boolean(state.attention.rules[peerRing].relayOnly);
  const call = {
    id: payload.callId,
    conversationId: Number(payload.conversationId),
    mode: payload.mode,
    keyEpoch: Number(payload.keyEpoch),
    callEpoch: Number(payload.callEpoch),
    mediaKeyWrap: payload.mediaKeyWrap,
    nonce: payload.nonce,
    startSignature: payload.signature,
    peer,
    role: "incoming",
    knock: Boolean(payload.knock),
    pendingCandidates: [],
    machine: OrbitCallCore.createCallState(payload.callId),
    localSignalSequence: 0,
    lastRemoteSignalSequence: 0,
  };
  state.call = call;
  moveCallState(call, "ringing");
  showCallDialog(state.call);
  setCallStatus(
    call.knock
      ? "Quiet request · talk now if you are free."
      : payload.mode === "video"
        ? "Incoming encrypted video call"
        : "Incoming encrypted voice call"
  );
  if (!call.hearth && !call.knock && navigator.vibrate) navigator.vibrate([180, 90, 180]);
  updateCallAvailability();
  applyPendingCallPushAction(state.call);
}
async function startCall(mode) {
  if (state.call) return;
  if (!window.RTCPeerConnection) {
    alert("Real-time calling is not supported in this browser.");
    return;
  }
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  if (!conversation) return;
  if (conversation.type === "group") return startGroupCall(mode, conversation);
  if (conversation.type !== "dm") return;
  if (!state.socket?.connected) {
    alert("Reconnect to Orbit before starting a call.");
    return;
  }
  const call = {
    id: null,
    conversationId: Number(conversation.id),
    mode,
    peer: callPeer(conversation),
    role: "setup",
    pendingCandidates: [],
    stream: null,
    pc: null,
    callEpoch: 1,
    machine: OrbitCallCore.createCallState(),
    localSignalSequence: 0,
    lastRemoteSignalSequence: 0,
    startedAt: Date.now(),
  };
  state.call = call;
  const peerRing = OrbitAttentionCore.ringForContact(state.attention, call.peer.id);
  $("#call-relay-only").checked = Boolean(state.attention.rules[peerRing].relayOnly);
  showCallDialog(call);
  updateCallAvailability();
  $("#start-outgoing-call").textContent = mode === "video" ? "Start video call" : "Start voice call";
  setCallStatus("Check your microphone and network, then start the encrypted call.");
}
async function startGroupCall(mode, conversation, options = {}) {
  const hearth = options.hearth === true;
  if (state.call) return;
  if (!state.socket?.connected) {
    setCallStatus("Reconnect to Orbit before starting a group call.");
    return;
  }
  const members = await api(`/api/conversations/${conversation.id}/members`);
  if (members.length < 2 || members.length > 25) {
    setCallStatus("Group calls support 2–25 current members.");
    return;
  }
  const transport = members.length <= 4 ? "mesh" : "sfu";
  if (transport === "sfu" && (!window.OrbitLiveKit?.Room || !window.Worker)) {
    setCallStatus("Group calls over four people need the bundled LiveKit client. Rebuild client assets and reload.");
    return;
  }
  const call = {
    id: null,
    conversationId: Number(conversation.id),
    mode: hearth ? "audio" : mode,
    peer: { id: Number(state.me.id), name: convName(conversation) },
    role: "setup",
    groupCall: true,
    hearth,
    transport,
    members,
    conversation,
    pendingCandidates: [],
    stream: null,
    room: null,
    callEpoch: 1,
    machine: OrbitCallCore.createCallState(),
    startedAt: Date.now(),
  };
  state.call = call;
  $("#call-relay-only").checked = false;
  showCallDialog(call);
  updateCallAvailability();
  $("#start-outgoing-call").textContent = hearth
    ? "Enter Hearth"
    : mode === "video"
      ? "Start group video"
      : "Start group voice";
  setCallStatus(
    hearth
      ? "Hearth is audio-first. Check your microphone, then enter without ringing the group."
      : "Group media is encrypted in your browser. Check your devices before joining."
  );
}
async function handleGroupCallInvite(payload, options = {}) {
  if (
    !payload ||
    !/^[a-f0-9]{32}$/.test(String(payload.callId)) ||
    !["audio", "video"].includes(payload.mode) ||
    !Array.isArray(payload.wraps) ||
    !OrbitE2EE.isUnlocked()
  )
    return;
  if (state.call) return;
  let conversation = state.conversations.find((item) => Number(item.id) === Number(payload.conversationId));
  if (!conversation) {
    await loadConversations();
    conversation = state.conversations.find((item) => Number(item.id) === Number(payload.conversationId));
  }
  if (conversation?.type !== "group") return;
  let creator = state.users.find((user) => Number(user.id) === Number(payload.fromUserId));
  if (!creator?.signature_public_key || !creator.public_key) {
    state.users = await api("/api/users");
    creator = state.users.find((user) => Number(user.id) === Number(payload.fromUserId));
  }
  const isHearth = Boolean(payload.hearth || options.hearthJoin);
  const ownWrap =
    payload.wraps.find((item) => Number(item.userId) === Number(state.me?.id))?.wrap ||
    (Number(payload.fromUserId) === Number(state.me?.id) ? payload.creatorWrap : null);
  const start = {
    callId: payload.callId,
    conversationId: Number(payload.conversationId),
    mode: payload.mode,
    keyEpoch: Number(payload.keyEpoch),
    fromUserId: Number(payload.fromUserId),
    wraps: payload.wraps,
    ...(isHearth ? { creatorWrap: payload.creatorWrap } : {}),
  };
  if (
    !creator?.signature_public_key ||
    !ownWrap?.startsWith("cw:v1:") ||
    !(await OrbitCrypto.verifyDetached(
      creator.signature_public_key,
      OrbitCallCore.canonicalGroupCallStart(start),
      payload.signature
    ))
  )
    return;
  const members = await api(`/api/conversations/${conversation.id}/members`);
  if (
    !members.some((member) => Number(member.id) === Number(payload.fromUserId)) ||
    !members.some((member) => Number(member.id) === Number(state.me.id))
  )
    return;
  state.convMembers.set(Number(conversation.id), members);
  const call = {
    id: payload.callId,
    conversationId: Number(payload.conversationId),
    mode: isHearth ? "audio" : payload.mode,
    keyEpoch: Number(payload.keyEpoch),
    callEpoch: Number(payload.callEpoch) || 1,
    groupCall: true,
    hearth: isHearth,
    creatorWrap: payload.creatorWrap || null,
    transport: payload.transport === "sfu" ? "sfu" : "mesh",
    groupInvitation: payload,
    groupKeyWrap: ownWrap,
    creatorId: Number(payload.fromUserId),
    members,
    isModerator:
      Number(payload.fromUserId) === Number(state.me?.id) ||
      ["owner", "admin"].includes(members.find((member) => Number(member.id) === Number(state.me?.id))?.role),
    peer: {
      id: Number(payload.fromUserId),
      name: convName(conversation),
      publicKey: creator.public_key,
      signaturePublicKey: creator.signature_public_key,
    },
    role: "incoming",
    startedAt: Date.now(),
    machine: OrbitCallCore.createCallState(payload.callId),
  };
  state.call = call;
  moveCallState(call, "ringing");
  showCallDialog(call);
  setCallStatus(
    isHearth
      ? `${convName(conversation)} Hearth is open · join when you are ready.`
      : `${convName(conversation)} · encrypted group ${payload.mode} call`
  );
  updateCallAvailability();
}
async function joinHearth() {
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  if (conversation?.type !== "group" || state.call) return;
  if (!state.socket?.connected) {
    showMessageSendStatus("Reconnect before joining Hearth.");
    return;
  }
  const button = $("#join-hearth");
  button.disabled = true;
  try {
    const room = await api(`/api/hearth/${conversation.id}`);
    state.hearthPresence.set(Number(conversation.id), room.participants || []);
    updateSubtitle();
    if (room.active && room.invitation) {
      await handleGroupCallInvite(room.invitation, { hearthJoin: true });
    } else {
      await startGroupCall("audio", conversation, { hearth: true });
    }
  } catch (error) {
    showMessageSendStatus(error.message || "Could not open Hearth.");
  } finally {
    button.disabled = Boolean(state.call) || !state.socket?.connected;
  }
}
async function beginOutgoingGroupCall(call) {
  if (!call || !call.groupCall || call.role !== "setup") return;
  try {
    if (!call.preflightAt || Date.now() - call.preflightAt > 5 * 60_000) await runCallDeviceCheck();
    if (state.call !== call) return;
    if (!call.preflightAt || !call.stream)
      throw new Error($("#call-status")?.textContent || "Check your devices before starting the group call.");
    if (!(await ensureE2EE())) throw new Error("Unlock encryption before starting a group call.");
    const members = await api(`/api/conversations/${call.conversationId}/members`);
    if (members.length < 2 || members.length > 25) throw new Error("Group calls support 2–25 current members.");
    if (members.some((member) => !member.public_key || !member.signature_public_key)) {
      throw new Error("Every group member needs verified encryption keys before calling.");
    }
    call.members = members;
    call.keyEpoch = await OrbitE2EE.getCurrentConversationEpoch(call.conversationId, true);
    call.id = randomCallId();
    call.creatorId = Number(state.me.id);
    call.groupSecret = OrbitCrypto.randomBytes(32);
    const wraps = [];
    for (const member of members) {
      if (Number(member.id) === Number(state.me.id)) continue;
      wraps.push({
        userId: Number(member.id),
        wrap: await OrbitE2EE.createCallKeyWrap(
          call.groupSecret,
          call.conversationId,
          call.id,
          call.keyEpoch,
          1,
          member.public_key
        ),
      });
    }
    const creatorWrap = call.hearth
      ? await OrbitE2EE.createCallKeyWrap(
          call.groupSecret,
          call.conversationId,
          call.id,
          call.keyEpoch,
          1,
          members.find((member) => Number(member.id) === Number(state.me.id)).public_key
        )
      : null;
    const start = {
      callId: call.id,
      conversationId: call.conversationId,
      mode: call.mode,
      keyEpoch: call.keyEpoch,
      fromUserId: Number(state.me.id),
      wraps,
      ...(call.hearth ? { creatorWrap } : {}),
    };
    const signature = await OrbitE2EE.signCallMessage(OrbitCallCore.canonicalGroupCallStart(start));
    const result = await api("/api/calls/group/start", {
      method: "POST",
      body: {
        ...start,
        signature,
        hearth: call.hearth,
      },
    });
    if (state.call !== call) {
      await api("/api/calls/group/end", { method: "POST", body: { callId: call.id } }).catch(() => {});
      return;
    }
    if (result.existing && result.invitation) {
      const invitation = result.invitation;
      const ownWrap =
        invitation.wraps.find((item) => Number(item.userId) === Number(state.me.id))?.wrap ||
        (Number(invitation.fromUserId) === Number(state.me.id) ? invitation.creatorWrap : null);
      if (!ownWrap?.startsWith("cw:v1:"))
        throw new Error("The existing Hearth key could not be opened on this device.");
      call.groupSecret.fill(0);
      call.groupSecret = null;
      call.id = invitation.callId;
      call.keyEpoch = Number(invitation.keyEpoch);
      call.callEpoch = Number(invitation.callEpoch) || 1;
      call.groupInvitation = invitation;
      call.groupKeyWrap = ownWrap;
      call.creatorWrap = invitation.creatorWrap || null;
      call.creatorId = Number(invitation.fromUserId);
      call.transport = invitation.transport === "sfu" ? "sfu" : "mesh";
      call.role = "incoming";
      call.isModerator =
        Number(state.me.id) === call.creatorId ||
        ["owner", "admin"].includes(members.find((member) => Number(member.id) === Number(state.me.id))?.role);
      call.machine = OrbitCallCore.createCallState(call.id);
      call.stateSequence = 0;
      moveCallState(call, "ringing");
      showCallDialog(call);
      setCallStatus("Hearth is already open · tap Join Hearth when you are ready.");
      return;
    }
    call.role = "caller";
    call.transport = result.transport === "sfu" ? "sfu" : "mesh";
    call.creatorId = Number(state.me.id);
    call.members = members;
    call.groupSignature = signature;
    moveCallState(call, "ringing");
    showCallDialog(call);
    await connectGroupCall(call);
    if (state.call === call)
      setCallStatus(
        call.hearth ? "You are in Hearth · the group was not rung." : `Calling the group · ${result.invited} invited`
      );
  } catch (error) {
    if (state.call !== call) return;
    call.groupSecret?.fill(0);
    showCallFinished(call.id, error.message || "Could not start the group call.", "failed");
  }
}
async function acceptGroupCall(call) {
  if (!call || !call.groupCall || call.role !== "incoming") return;
  try {
    if (!call.preflightAt || Date.now() - call.preflightAt > 5 * 60_000) await runCallDeviceCheck();
    if (state.call !== call) return;
    if (!call.preflightAt || !call.stream)
      throw new Error($("#call-status")?.textContent || "Check your devices before joining.");
    if (!(await ensureE2EE())) throw new Error("Unlock encryption before joining this call.");
    call.role = "callee";
    moveCallState(call, "connecting");
    $("#call-incoming-actions").classList.add("hidden");
    setCallStatus("Joining the encrypted group room…");
    await connectGroupCall(call);
  } catch (error) {
    if (state.call === call) showCallFinished(call.id, error.message || "Could not join the group call.", "failed");
  }
}
async function connectGroupCall(call) {
  if (call.connectingGroupCall) return call.connectingGroupCall;
  const pending = connectGroupCallNow(call);
  call.connectingGroupCall = pending;
  try {
    return await pending;
  } finally {
    if (call.connectingGroupCall === pending) call.connectingGroupCall = null;
  }
}
async function connectGroupCallNow(call) {
  if (state.call !== call) return;
  call.members ||= await api(`/api/conversations/${call.conversationId}/members`);
  call.creatorId = Number(call.creatorId || call.groupInvitation?.fromUserId || state.me?.id);
  call.isModerator =
    Number(state.me?.id) === call.creatorId ||
    ["owner", "admin"].includes(call.members.find((member) => Number(member.id) === Number(state.me?.id))?.role);
  if (!call.isModerator && !call.hearth) {
    const admission = await api("/api/calls/group/knock", { method: "POST", body: { callId: call.id } });
    if (admission.pending) {
      call.waitingForAdmission = true;
      call.admissionApproved = false;
      call.stream?.getTracks?.().forEach((track) => track.stop());
      call.stream = null;
      call.preflightAt = null;
      $("#local-call-video")?.pause?.();
      $("#local-call-video")?.removeAttribute("src");
      $("#local-call-video")?.classList.add("hidden");
      $("#call-waiting-actions")?.classList.remove("hidden");
      $("#call-waiting-status").textContent = "Waiting for a group admin to admit you…";
      $("#join-admitted-group-call")?.classList.add("hidden");
      $("#cancel-group-knock")?.classList.remove("hidden");
      setCallStatus("Request sent · waiting for a group admin.");
      clearTimeout(call.knockTimer);
      call.knockTimer = setTimeout(() => showCallFinished(call.id, "Your request to join expired.", "missed"), 120_000);
      return;
    }
  }
  call.waitingForAdmission = false;
  $("#call-waiting-actions")?.classList.add("hidden");
  if (!call.groupSecret) {
    if (!call.groupKeyWrap?.startsWith("cw:v1:"))
      throw new Error("The encrypted group call key could not be verified.");
    const secret = await OrbitE2EE.openCallKeyWrap(call.groupKeyWrap, call.conversationId, call.id, call.keyEpoch, 1);
    if (state.call !== call) {
      secret.fill(0);
      return;
    }
    call.groupSecret = secret;
  }
  const data = await api("/api/calls/group/token", {
    method: "POST",
    body: { callId: call.id, conversationId: call.conversationId },
  });
  if (state.call !== call) return;
  call.creatorId = Number(data.creatorId);
  call.isModerator =
    Number(state.me?.id) === call.creatorId ||
    ["owner", "admin"].includes(call.members.find((member) => Number(member.id) === Number(state.me?.id))?.role);
  call.pendingKnocks = new Map(
    (data.pendingKnocks || []).map((knock) => [
      Number(knock.userId),
      {
        name: String(knock.name || "Group member"),
        requestedAt: Number(knock.requestedAt) || Date.now(),
      },
    ])
  );
  renderGroupCallLobby(call);
  if (call.groupKeyWrap && call.groupKeyWrap !== data.mediaKeyWrap) {
    call.groupSecret.fill(0);
    call.groupSecret = null;
    throw new Error("The encrypted group call key could not be verified.");
  }
  if (!(call.groupSecret instanceof Uint8Array) || call.groupSecret.length !== 32)
    throw new Error("The encrypted group call key is not ready.");
  call.callEpoch = Math.max(Number(call.callEpoch) || 1, Number(data.callEpoch) || 1);
  call.transport = data.transport === "sfu" ? "sfu" : "mesh";
  if (call.transport === "mesh") return connectGroupMesh(call, data);
  call.groupParticipants = new Map((data.participants || []).map((member) => [member.identity, member]));
  call.groupKeyProvider = new OrbitLiveKit.ExternalE2EEKeyProvider();
  const key = await deriveCallRoot(call, call.groupSecret);
  const keyBuffer = key.slice().buffer;
  key.fill(0);
  await call.groupKeyProvider.setKey(keyBuffer);
  new Uint8Array(keyBuffer).fill(0);
  call.groupWorker = new Worker("/livekit-e2ee-worker.js", { type: "module" });
  const room = new OrbitLiveKit.Room({
    adaptiveStream: true,
    dynacast: true,
    encryption: { keyProvider: call.groupKeyProvider, worker: call.groupWorker },
    videoCaptureDefaults: (() => {
      const capture = callCameraCaptureConstraints();
      return {
        resolution: { width: capture.width.ideal, height: capture.height.ideal, frameRate: capture.frameRate.ideal },
      };
    })(),
  });
  call.room = room;
  call.groupTiles = new Map();
  room.on(OrbitLiveKit.RoomEvent.TrackSubscribed, (track, publication, participant) =>
    attachGroupTrack(call, track, participant, publication)
  );
  room.on(OrbitLiveKit.RoomEvent.TrackUnsubscribed, (track, publication, participant) => {
    detachGroupTrack(call, track, participant);
    if (publication?.source === OrbitLiveKit.Track.Source.ScreenShare)
      setGroupCallPresenter(call, participant.identity, false);
  });
  room.on(OrbitLiveKit.RoomEvent.ParticipantConnected, (participant) => {
    ensureGroupParticipantTile(call, participant);
    markGroupCallConnected(call);
    announceGroupParticipant(call, participant.identity, true);
  });
  room.on(OrbitLiveKit.RoomEvent.ParticipantDisconnected, (participant) => {
    removeGroupParticipantTile(call, participant);
    updateGroupParticipantCount(call);
    announceGroupParticipant(call, participant.identity, false);
  });
  room.on(OrbitLiveKit.RoomEvent.ActiveSpeakersChanged, (participants) => {
    call.activeSpeakerId = participants[0]?.identity || null;
    setGroupActiveSpeakers(
      call,
      participants.map((participant) => participant.identity)
    );
  });
  room.on(OrbitLiveKit.RoomEvent.DataReceived, (bytes, participant) =>
    handleGroupCallData(call, bytes, participant).catch((error) =>
      console.debug("Ignored invalid group call data:", error.message)
    )
  );
  room.on(OrbitLiveKit.RoomEvent.Reconnecting, () => {
    if (state.call !== call) return;
    if (["connected", "connecting"].includes(call.lifecycle)) moveCallState(call, "reconnecting");
    clearTimeout(call.groupDisconnectTimer);
    call.groupDisconnectTimer = setTimeout(
      () =>
        failCall(Object.assign(new Error("The group media connection did not recover."), { callReason: "network" })),
      30_000
    );
    setCallStatus("Reconnecting to the encrypted group room…");
  });
  room.on(OrbitLiveKit.RoomEvent.Reconnected, () => {
    if (state.call !== call) return;
    clearTimeout(call.groupDisconnectTimer);
    call.groupDisconnectTimer = null;
    if (call.lifecycle === "reconnecting") moveCallState(call, "connected");
    setCallStatus("Encrypted group media restored.");
  });
  room.on(OrbitLiveKit.RoomEvent.Disconnected, () => {
    if (state.call !== call || call.lifecycle === "ended") return;
    clearTimeout(call.groupDisconnectTimer);
    call.groupDisconnectTimer = setTimeout(
      () => failCall(Object.assign(new Error("The group media connection was lost."), { callReason: "network" })),
      30_000
    );
    setCallStatus("Group room disconnected. Reconnecting for up to 30 seconds…");
  });
  await room.setE2EEEnabled(true);
  await room.connect(data.serverUrl, data.token, {
    rtcConfig: { iceTransportPolicy: $("#call-relay-only")?.checked ? "relay" : "all" },
  });
  if (state.call !== call) {
    await room.disconnect();
    return;
  }
  for (const track of call.stream?.getTracks?.() || []) {
    await room.localParticipant.publishTrack(track, {
      source: track.kind === "audio" ? OrbitLiveKit.Track.Source.Microphone : OrbitLiveKit.Track.Source.Camera,
      simulcast: track.kind === "video",
    });
  }
  if (call.mode === "video") {
    $("#local-call-video").srcObject = call.stream;
    $("#local-call-video").classList.remove("hidden");
  }
  for (const participant of room.remoteParticipants.values()) ensureGroupParticipantTile(call, participant);
  updateGroupParticipantCount(call);
  if (room.remoteParticipants.size) markGroupCallConnected(call);
  else setCallStatus("Connected securely · waiting for other group members");
  startGroupCallQualityMonitor(call);
}
function renderGroupCallLobby(call) {
  const panel = $("#call-lobby");
  const host = $("#call-lobby-requests");
  if (!panel || !host) return;
  host.replaceChildren();
  if (!call?.groupCall || !call.isModerator || !call.pendingKnocks?.size) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  for (const [userId, request] of call.pendingKnocks) {
    const row = document.createElement("div");
    row.className = "call-lobby-request";
    row.setAttribute("role", "listitem");
    const name = document.createElement("span");
    name.className = "call-lobby-request-name";
    name.textContent = request.name;
    const admit = document.createElement("button");
    admit.type = "button";
    admit.className = "call-control call-accept";
    admit.textContent = "Admit";
    admit.setAttribute("aria-label", `Admit ${request.name} to the call`);
    admit.addEventListener("click", () => respondToGroupCallKnock(call, userId, true));
    const decline = document.createElement("button");
    decline.type = "button";
    decline.className = "call-control";
    decline.textContent = "Decline";
    decline.setAttribute("aria-label", `Decline ${request.name}’s request to join`);
    decline.addEventListener("click", () => respondToGroupCallKnock(call, userId, false));
    row.append(name, admit, decline);
    host.append(row);
  }
}
async function respondToGroupCallKnock(call, userId, admit) {
  if (state.call !== call || !call.isModerator || !call.pendingKnocks?.has(Number(userId))) return;
  const request = call.pendingKnocks.get(Number(userId));
  try {
    await api("/api/calls/group/admit", { method: "POST", body: { callId: call.id, userId: Number(userId), admit } });
    call.pendingKnocks.delete(Number(userId));
    renderGroupCallLobby(call);
    setCallStatus(admit ? `${request.name} may join the group call.` : `Declined ${request.name}’s request.`);
  } catch (error) {
    setCallStatus(error.message || "Could not update the waiting room.");
  }
}
async function joinAdmittedGroupCall() {
  const call = state.call;
  if (!call?.groupCall || !call.waitingForAdmission || !call.admissionApproved) return;
  try {
    if (!call.preflightAt || Date.now() - call.preflightAt > 5 * 60_000 || !call.stream) await runCallDeviceCheck();
    if (state.call !== call) return;
    if (!call.preflightAt || !call.stream)
      throw new Error($("#call-status")?.textContent || "Check your devices before joining.");
    call.admissionApproved = false;
    await connectGroupCall(call);
  } catch (error) {
    if (state.call === call) showCallFinished(call.id, error.message || "Could not join the group call.", "failed");
  }
}
async function connectGroupMesh(call, data) {
  if (!call.stream) throw new Error("Choose a live microphone before joining the mesh call.");
  const configuration = await api("/api/calls/ice-servers");
  call.meshIceServers = Array.isArray(configuration.iceServers) ? configuration.iceServers : [];
  if (
    $("#call-relay-only")?.checked &&
    !call.meshIceServers.some((server) =>
      (Array.isArray(server.urls) ? server.urls : [server.urls]).some((url) => /^turns?:/i.test(url))
    )
  ) {
    throw new Error("Hide my IP needs a TURN relay. This Orbit server has not configured one.");
  }
  call.groupParticipants = new Map(
    (call.members || []).map((member) => [
      String(member.id),
      {
        userId: Number(member.id),
        name: member.display_name || member.username,
      },
    ])
  );
  call.meshPeers ||= new Map();
  call.groupMedia ||= new Map();
  call.meshDataChannels ||= new Map();
  $("#group-call-gallery")?.classList.remove("hidden");
  $("#call-remote-placeholder")?.classList.toggle("hidden", Number(data.participants?.length || 0) > 1);
  if (call.mode === "video") {
    $("#local-call-video").srcObject = call.stream;
    $("#local-call-video").classList.remove("hidden");
  }
  for (const participantId of data.participants || []) {
    if (Number(participantId) !== Number(state.me.id)) await ensureGroupMeshPeer(call, Number(participantId));
  }
  if (["ringing", "connecting"].includes(call.lifecycle)) {
    if (call.lifecycle === "ringing") moveCallState(call, "connecting");
  }
  setCallStatus(
    `Encrypted mesh · waiting for ${Math.max(0, call.meshPeers.size)} group member${call.meshPeers.size === 1 ? "" : "s"}`
  );
}
async function ensureGroupMeshPeer(call, peerId) {
  if (!call?.groupCall || call.transport !== "mesh" || state.call !== call || Number(peerId) === Number(state.me.id))
    return null;
  if (!(call.groupSecret instanceof Uint8Array) || call.groupSecret.length !== 32)
    throw new Error("The encrypted group call key is not ready.");
  call.meshPeers ||= new Map();
  if (call.meshPeers.has(Number(peerId))) return call.meshPeers.get(Number(peerId));
  const member = call.members?.find((item) => Number(item.id) === Number(peerId));
  if (!member?.public_key || !member.signature_public_key)
    throw new Error("A group member's encryption key is unavailable.");
  const peer = new RTCPeerConnection({
    iceServers: call.meshIceServers || [],
    iceTransportPolicy: $("#call-relay-only")?.checked ? "relay" : "all",
    bundlePolicy: "max-bundle",
  });
  peer.orbitReady = false;
  call.meshPeers.set(Number(peerId), peer);
  const media = OrbitCallMedia.newMediaState({
    conversationId: call.conversationId,
    callId: call.id,
    localUserId: state.me.id,
    remoteUserId: peerId,
    callEpoch: call.callEpoch,
  });
  call.groupMedia ||= new Map();
  call.groupMedia.set(Number(peerId), media);
  for (const track of call.stream.getTracks()) peer.addTrack(track, call.stream);
  peer.orbitVideoSender =
    peer.getSenders().find((sender) => sender.track?.kind === "video") ||
    peer.addTransceiver("video", { direction: "sendrecv" }).sender;
  peer.orbitScreenAudioSender = peer.addTransceiver("audio", { direction: "sendrecv" }).sender;
  const root = await deriveCallRoot(call, call.groupSecret);
  await OrbitCallMedia.installEpochRoot(media, call.callEpoch, root);
  root.fill(0);
  OrbitCallMedia.attachPeerConnection(media, peer, (error) => failCall(error));
  peer.orbitReady = true;
  ensureGroupParticipantTile(call, { identity: String(peerId) });
  if (Number(state.me.id) < Number(peerId)) {
    const channel = peer.createDataChannel("orbit-group-control", { ordered: true });
    configureGroupDataChannel(call, peerId, channel);
  } else {
    peer.ondatachannel = (event) => configureGroupDataChannel(call, peerId, event.channel);
  }
  peer.onicecandidate = (event) => {
    if (event.candidate)
      signGroupCallSignal(call, peerId, { candidate: event.candidate.toJSON() }).catch((error) => failCall(error));
  };
  peer.ontrack = (event) => {
    const stream = event.streams?.[0] || new MediaStream([event.track]);
    let remote = call.groupRemoteStreams?.get(Number(peerId));
    if (!remote) {
      call.groupRemoteStreams ||= new Map();
      remote = stream;
      call.groupRemoteStreams.set(Number(peerId), remote);
    }
    call.remoteStream ||= new MediaStream();
    if (event.track.kind === "audio" && !call.remoteStream.getTracks().includes(event.track))
      call.remoteStream.addTrack(event.track);
    const tile = ensureGroupParticipantTile(call, { identity: String(peerId) });
    const mediaElement = document.createElement(event.track.kind === "video" ? "video" : "audio");
    mediaElement.autoplay = true;
    mediaElement.playsInline = true;
    mediaElement.muted = event.track.kind === "video";
    mediaElement.className = `group-call-media${event.track.kind === "audio" ? " group-call-audio" : ""}`;
    mediaElement.srcObject = remote;
    tile.prepend(mediaElement);
    mediaElement.play().catch(() => {});
    $("#call-remote-placeholder")?.classList.add("hidden");
  };
  peer.onconnectionstatechange = () => handleGroupMeshPeerConnectionState(call, peerId, peer);
  peer.onnegotiationneeded = () => {
    if (peer.orbitReady && !peer.orbitMakingOffer && Number(state.me.id) < Number(peerId)) {
      createGroupMeshOffer(call, peerId).catch((error) => failCall(error));
    }
  };
  if (Number(state.me.id) < Number(peerId)) createGroupMeshOffer(call, peerId).catch((error) => failCall(error));
  startGroupCallQualityMonitor(call);
  return peer;
}
function handleGroupMeshPeerConnectionState(call, peerId, peer) {
  if (state.call !== call) return;
  if (["connected", "completed"].includes(peer.connectionState)) {
    clearTimeout(peer.orbitReconnectTimer);
    peer.orbitReconnectTimer = null;
    clearTimeout(peer.orbitDisconnectTimer);
    peer.orbitDisconnectTimer = null;
    markGroupCallConnected(call);
    announceGroupParticipant(call, peerId, true);
  } else if (peer.connectionState === "disconnected" || peer.connectionState === "failed") {
    if (peer.connectionState === "disconnected") {
      if (["connected", "connecting"].includes(call.lifecycle)) moveCallState(call, "reconnecting");
      setCallStatus("Reconnecting encrypted group media…");
    }
    peer.orbitDisconnectTimer ||= setTimeout(() => {
      peer.orbitDisconnectTimer = null;
      if (
        state.call !== call ||
        call.meshPeers?.get(Number(peerId)) !== peer ||
        ["connected", "closed"].includes(peer.connectionState)
      )
        return;
      failCall(
        Object.assign(new Error("Encrypted group media did not recover within 30 seconds."), {
          callReason: "network",
        })
      );
    }, 30_000);
    if (peer.connectionState === "disconnected") {
      peer.orbitReconnectTimer ||= setTimeout(() => {
        peer.orbitReconnectTimer = null;
        if (state.call === call && call.meshPeers?.get(Number(peerId)) === peer)
          restartGroupMeshPeer(call, peerId).catch((error) => failCall(error));
      }, 1200);
    } else {
      restartGroupMeshPeer(call, peerId).catch((error) => failCall(error));
    }
  }
  updateGroupParticipantCount(call);
}
function configureGroupDataChannel(call, peerId, channel) {
  call.meshDataChannels ||= new Map();
  call.meshDataChannels.set(Number(peerId), channel);
  channel.onmessage = (event) => {
    try {
      void handleGroupCallData(call, new Uint8Array(event.data), { identity: String(peerId) });
    } catch (error) {
      console.debug("Ignored invalid group call data:", error.message);
    }
  };
  channel.onopen = () => setCallStatus("Encrypted group mesh connected.");
  channel.onclose = () => call.meshDataChannels?.delete(Number(peerId));
}
async function createGroupMeshOffer(call, peerId, iceRestart = false) {
  const peer = call.meshPeers?.get(Number(peerId));
  if (
    !peer ||
    !peer.orbitReady ||
    peer.orbitMakingOffer ||
    peer.signalingState !== "stable" ||
    !state.socket?.connected
  )
    return;
  peer.orbitMakingOffer = true;
  try {
    const offer = await peer.createOffer(iceRestart ? { iceRestart: true } : undefined);
    await peer.setLocalDescription(enableOpusResilience(offer));
    await signGroupCallSignal(call, peerId, { description: peer.localDescription.toJSON() });
  } finally {
    peer.orbitMakingOffer = false;
  }
}
async function restartGroupMeshPeer(call, peerId) {
  const peer = call.meshPeers?.get(Number(peerId));
  if (!peer || state.call !== call) return;
  if (peer.restartIce) peer.restartIce();
  if (Number(state.me.id) < Number(peerId)) await createGroupMeshOffer(call, peerId, true);
}
function signGroupCallSignal(call, peerId, signal) {
  if (!call) return Promise.reject(new Error("The group call is no longer active."));
  const previous = call.groupSignalQueue || Promise.resolve();
  const delivery = previous
    .catch(() => {})
    .then(async () => {
      const auth = {
        callId: call.id,
        conversationId: Number(call.conversationId),
        sequence: (call.groupSignalSequence || 0) + 1,
        fromUserId: Number(state.me.id),
        toUserId: Number(peerId),
        signal,
      };
      call.groupSignalSequence = auth.sequence;
      const signature = await OrbitE2EE.signCallMessage(OrbitCallCore.canonicalCallSignal(auth));
      return callAck("call:group-signal", { auth, signature });
    });
  call.groupSignalQueue = delivery;
  return delivery;
}
async function handleGroupCallSignal(payload) {
  const call = state.call;
  const auth = payload?.auth;
  if (
    !call?.groupCall ||
    call.transport !== "mesh" ||
    call.id !== auth?.callId ||
    Number(auth.toUserId) !== Number(state.me.id) ||
    !Number.isSafeInteger(Number(auth.sequence))
  )
    return;
  const setup = call.connectingGroupCall;
  if (setup) await setup;
  if (state.call !== call || call.id !== auth.callId || call.transport !== "mesh") return;
  const peerId = Number(auth.fromUserId);
  const member = call.members?.find((item) => Number(item.id) === peerId);
  if (!member?.signature_public_key) return;
  const sequences = (call.groupRemoteSignalSequences ||= new Map());
  if (Number(auth.sequence) <= (sequences.get(peerId) || 0)) return;
  if (
    !(await OrbitCrypto.verifyDetached(
      member.signature_public_key,
      OrbitCallCore.canonicalCallSignal(auth),
      payload.signature
    ))
  ) {
    throw new Error("A group member's call signal signature did not verify.");
  }
  sequences.set(peerId, Number(auth.sequence));
  const peer = await ensureGroupMeshPeer(call, peerId);
  if (auth.signal?.description) {
    const description = new RTCSessionDescription(auth.signal.description);
    await peer.setRemoteDescription(description);
    for (const candidate of (peer.orbitPendingCandidates || []).splice(0))
      await peer.addIceCandidate(new RTCIceCandidate(candidate));
    if (description.type === "offer") {
      const answer = await peer.createAnswer();
      await peer.setLocalDescription(enableOpusResilience(answer));
      await signGroupCallSignal(call, peerId, { description: peer.localDescription.toJSON() });
    }
  } else if (auth.signal?.candidate) {
    if (peer.remoteDescription) await peer.addIceCandidate(new RTCIceCandidate(auth.signal.candidate));
    else (peer.orbitPendingCandidates ||= []).push(auth.signal.candidate);
  } else if (auth.signal?.renegotiate === true && Number(state.me.id) < peerId) {
    await createGroupMeshOffer(call, peerId);
  }
}
function removeGroupMeshPeer(call, peerId) {
  const peer = call.meshPeers?.get(Number(peerId));
  if (peer) {
    clearTimeout(peer.orbitReconnectTimer);
    peer.orbitReconnectTimer = null;
    clearTimeout(peer.orbitDisconnectTimer);
    peer.orbitDisconnectTimer = null;
    peer.onicecandidate = null;
    peer.ontrack = null;
    peer.onconnectionstatechange = null;
    peer.close();
    call.meshPeers.delete(Number(peerId));
  }
  const media = call.groupMedia?.get(Number(peerId));
  OrbitCallMedia.close(media);
  call.groupMedia?.delete(Number(peerId));
  call.meshDataChannels?.delete(Number(peerId));
  call.groupTiles?.get(String(peerId))?.remove();
  call.groupTiles?.delete(String(peerId));
  if (call.presenters?.delete(String(peerId)))
    $("#group-call-gallery")?.classList.toggle("has-presenter", call.presenters.size > 0);
  announceGroupParticipant(call, peerId, false);
  updateGroupParticipantCount(call);
}
function ensureGroupParticipantTile(call, participant) {
  if (!call || !participant?.identity) return null;
  call.groupTiles ||= new Map();
  if (!call.groupCallGallery) call.groupCallGallery = $("#group-call-gallery");
  if (!call.groupCallGallery || call.groupTiles?.has(participant.identity))
    return call.groupTiles?.get(participant.identity);
  const tile = document.createElement("div");
  tile.className = "group-call-tile";
  tile.dataset.participant = participant.identity;
  const name = document.createElement("span");
  name.className = "group-call-name";
  name.textContent = call.groupParticipants?.get(participant.identity)?.name || "Group member";
  tile.append(name);
  call.groupCallGallery.append(tile);
  call.groupTiles.set(participant.identity, tile);
  if (call.presenters?.has(String(participant.identity))) setGroupCallPresenter(call, participant.identity, true);
  return tile;
}
function setGroupCallPresenter(call, identity, sharing) {
  const key = String(identity);
  call.presenters ||= new Set();
  if (sharing) call.presenters.add(key);
  else call.presenters.delete(key);
  const gallery = $("#group-call-gallery");
  const tile = call.groupTiles?.get(key);
  tile?.classList.toggle("is-presenting", sharing);
  gallery?.classList.toggle("has-presenter", call.presenters.size > 0);
  gallery?.classList.toggle(
    "is-spotlight",
    Boolean(
      call.spotlightEnabled &&
      !call.presenters.size &&
      [...(call.groupTiles?.values?.() || [])].some((item) => item.classList.contains("active-speaker"))
    )
  );
  if (tile) {
    const member = call.groupParticipants?.get(key);
    const name =
      member?.name || member?.display_name || tile.querySelector(".group-call-name")?.textContent || "Group member";
    const speaking = tile.classList.contains("active-speaker");
    tile.setAttribute("role", "listitem");
    tile.setAttribute("aria-label", `${name}${sharing ? ", presenting" : ""}${speaking ? ", speaking" : ""}`);
  }
}
function setGroupActiveSpeakers(call, identities = []) {
  const active = new Set(identities.map(String));
  const gallery = call.groupCallGallery || $("#group-call-gallery");
  call.groupCallGallery = gallery;
  const activeOnStage = [...active].some((identity) => call.groupTiles?.has(identity));
  gallery?.classList.toggle("is-spotlight", Boolean(call.spotlightEnabled && activeOnStage && !call.presenters?.size));
  for (const [identity, tile] of call.groupTiles || []) {
    const speaking = active.has(String(identity));
    const member = call.groupParticipants?.get(String(identity));
    const name =
      member?.name || member?.display_name || tile.querySelector(".group-call-name")?.textContent || "Group member";
    tile.classList.toggle("active-speaker", speaking);
    tile.dataset.activeSpeaker = String(speaking);
    tile.setAttribute("role", "listitem");
    tile.setAttribute(
      "aria-label",
      `${name}${call.presenters?.has(String(identity)) ? ", presenting" : ""}${speaking ? ", speaking" : ""}`
    );
  }
}
function announceGroupParticipant(call, identity, joined) {
  const key = String(identity);
  call.announcedParticipants ||= new Set();
  if (joined) {
    if (call.announcedParticipants.has(key)) return;
    call.announcedParticipants.add(key);
  } else {
    if (!call.announcedParticipants.has(key)) return;
    call.announcedParticipants.delete(key);
  }
  const participant = call.groupParticipants?.get(key);
  const name = participant?.name || participant?.display_name || "A group member";
  const count = (call.room?.remoteParticipants?.size ?? call.meshPeers?.size ?? 0) + 1;
  setCallStatus(`${name} ${joined ? "joined" : "left"} the call · ${count} participant${count === 1 ? "" : "s"}.`);
}
function attachGroupTrack(call, track, participant, publication) {
  const tile = ensureGroupParticipantTile(call, participant);
  if (!tile) return;
  const element = track.attach();
  element.autoplay = true;
  element.playsInline = true;
  element.classList.add("group-call-media");
  if (track.kind === "audio") {
    element.classList.add("group-call-audio");
    call.remoteStream ||= new MediaStream();
    if (track.mediaStreamTrack && !call.remoteStream.getTracks().includes(track.mediaStreamTrack))
      call.remoteStream.addTrack(track.mediaStreamTrack);
  }
  tile.prepend(element);
  if (publication?.source === OrbitLiveKit.Track.Source.ScreenShare)
    setGroupCallPresenter(call, participant.identity, true);
  $("#call-remote-placeholder")?.classList.add("hidden");
}
function detachGroupTrack(call, track, participant) {
  track.detach().forEach((element) => element.remove());
  if (track.kind === "audio" && call.remoteStream && track.mediaStreamTrack)
    call.remoteStream.removeTrack(track.mediaStreamTrack);
}
function removeGroupParticipantTile(call, participant) {
  call.groupTiles?.get(participant.identity)?.remove();
  call.groupTiles?.delete(participant.identity);
  if (call.presenters?.delete(String(participant.identity)))
    $("#group-call-gallery")?.classList.toggle("has-presenter", call.presenters.size > 0);
  if (call.presenters?.size === 0) {
    const gallery = $("#group-call-gallery");
    gallery?.classList.toggle(
      "is-spotlight",
      Boolean(
        call.spotlightEnabled &&
        [...(call.groupTiles?.values?.() || [])].some((tile) => tile.classList.contains("active-speaker"))
      )
    );
  }
  announceGroupParticipant(call, participant.identity, false);
  if (!call.groupTiles?.size) $("#call-remote-placeholder")?.classList.remove("hidden");
}
function updateGroupParticipantCount(call) {
  const remoteCount =
    call.room?.remoteParticipants?.size ??
    [...(call.meshPeers?.values?.() || [])].filter((peer) => peer.connectionState === "connected").length;
  const count = remoteCount + 1;
  const duration = call.connectedAt ? ` · ${formatCallDuration(Date.now() - call.connectedAt)}` : "";
  $("#call-status").textContent =
    `${call.lifecycle === "connected" ? "Encrypted group media" : "Joining group"} · ${count} participant${count === 1 ? "" : "s"}${duration}`;
}
function markGroupCallConnected(call) {
  if (state.call !== call) return;
  if (call.connectedAt) {
    if (call.lifecycle === "reconnecting") moveCallState(call, "connected");
    clearTimeout(call.groupDisconnectTimer);
    call.groupDisconnectTimer = null;
    updateGroupParticipantCount(call);
    return;
  }
  if (call.lifecycle === "ringing") moveCallState(call, "connecting");
  if (["connecting", "reconnecting"].includes(call.lifecycle)) moveCallState(call, "connected");
  call.accepted = true;
  call.connectedAt = Date.now();
  requestCallWakeLock(call);
  $("#call-incoming-actions").classList.add("hidden");
  $("#call-outgoing-actions").classList.add("hidden");
  $("#call-connected-actions").classList.remove("hidden");
  $("#call-reactions").classList.remove("hidden");
  $("#call-raise-hand")?.classList.toggle("hidden", !call.groupCall);
  $("#call-layout-toggle")?.classList.toggle("hidden", !call.groupCall || Boolean(call.hearth));
  const muteParticipantsButton = $("#call-mute-participants");
  muteParticipantsButton?.classList.toggle("hidden", !call.groupCall || call.transport !== "sfu" || !call.isModerator);
  if (muteParticipantsButton) {
    muteParticipantsButton.setAttribute("aria-pressed", String(Boolean(call.participantsMuted)));
    muteParticipantsButton.textContent = call.participantsMuted ? "Unmute members" : "Mute members";
  }
  $("#call-layout-toggle")?.setAttribute("aria-pressed", String(Boolean(call.spotlightEnabled)));
  updateGroupParticipantCount(call);
  clearInterval(call.durationTimer);
  call.durationTimer = setInterval(() => {
    if (state.call === call && call.connectedAt) updateGroupParticipantCount(call);
  }, 1000);
}
async function rotateGroupCallKey(call, nextEpoch) {
  if (state.call !== call || !Number.isSafeInteger(nextEpoch) || nextEpoch <= call.callEpoch) return;
  call.keyRotation = (call.keyRotation || Promise.resolve()).then(async () => {
    if (state.call !== call || nextEpoch <= call.callEpoch) return;
    call.callEpoch = nextEpoch;
    if ((call.transport === "sfu" && !call.groupKeyProvider) || (call.transport === "mesh" && !call.groupMedia?.size))
      return;
    const key = await deriveCallRoot(call, call.groupSecret);
    try {
      if (call.transport === "sfu") {
        const keyBuffer = key.slice().buffer;
        await call.groupKeyProvider.setKey(keyBuffer);
        new Uint8Array(keyBuffer).fill(0);
      } else {
        for (const media of call.groupMedia.values()) await OrbitCallMedia.installEpochRoot(media, nextEpoch, key);
      }
    } finally {
      key.fill(0);
    }
    setCallStatus("Group membership changed · encrypted media key rotated.");
  });
  return call.keyRotation;
}
function startGroupCallQualityMonitor(call) {
  clearInterval(call.qualityTimer);
  call.lastMeshStats = new Map();
  call.qualityTimer = setInterval(async () => {
    if (state.call !== call) return;
    let quality;
    if (call.room) {
      const level = String(call.room.localParticipant.connectionQuality || "").toLowerCase();
      quality = { excellent: "excellent", good: "good", poor: "limited", lost: "poor" }[level] || "good";
    } else if (call.meshPeers?.size) {
      let intervalReceived = 0,
        intervalLost = 0,
        rttMs = 0,
        downlinkKbps = 0;
      const audioLevels = Object.create(null);
      for (const [peerId, peer] of call.meshPeers) {
        try {
          const report = await peer.getStats();
          let peerReceived = 0;
          let peerLost = 0;
          report.forEach((item) => {
            if (item.type === "inbound-rtp" && !item.isRemote) {
              peerReceived += Number(item.packetsReceived || 0);
              peerLost += Math.max(0, Number(item.packetsLost || 0));
              if (
                String(item.kind || item.mediaType || "").toLowerCase() === "audio" &&
                Number.isFinite(Number(item.audioLevel))
              ) {
                audioLevels[String(peerId)] = Math.max(audioLevels[String(peerId)] || 0, Number(item.audioLevel));
              }
            } else if (
              item.type === "candidate-pair" &&
              (item.selected || (item.nominated && item.state === "succeeded"))
            ) {
              rttMs = Math.max(rttMs, Number(item.currentRoundTripTime || 0) * 1000);
              downlinkKbps = Math.max(downlinkKbps, Number(item.availableIncomingBitrate || 0) / 1000);
            }
          });
          const previous = call.lastMeshStats.get(Number(peerId));
          intervalReceived += OrbitCallCore.counterDelta(peerReceived, previous?.received);
          intervalLost += OrbitCallCore.counterDelta(peerLost, previous?.lost);
          call.lastMeshStats.set(Number(peerId), { received: peerReceived, lost: peerLost });
        } catch {}
      }
      call.activeSpeakerId = OrbitCallCore.selectActiveSpeaker(audioLevels, call.activeSpeakerId);
      setGroupActiveSpeakers(call, call.activeSpeakerId ? [call.activeSpeakerId] : []);
      quality = OrbitCallCore.qualityFromStats({
        packetLossPercent: (100 * intervalLost) / Math.max(1, intervalReceived + intervalLost),
        rttMs,
        downlinkKbps,
      }).level;
    } else return;
    call.qualityLevel = quality;
    $("#call-quality-status").textContent =
      `Quality ${4 - OrbitCallCore.QUALITY_LEVELS.indexOf(quality)}/4 · ${quality}`;
    const profile = getCallVideoProfile(call, quality);
    const peers = call.room ? [] : [...(call.meshPeers?.values?.() || [])];
    for (const peer of peers) {
      const sender = peer.getSenders().find((item) => item.track?.kind === "video");
      if (!sender?.setParameters) continue;
      try {
        const parameters = sender.getParameters();
        if (parameters.encodings?.length) {
          parameters.encodings = parameters.encodings.map((encoding) => ({
            ...encoding,
            maxBitrate: profile.maxBitrate,
            maxFramerate: profile.maxFramerate,
            scaleResolutionDownBy: profile.width <= 320 ? 4 : profile.width <= 640 ? 2 : profile.width <= 960 ? 1.5 : 1,
          }));
          await sender.setParameters(parameters);
        }
      } catch {}
    }
    if (quality === "poor" && call.mode === "video" && !call.cameraOffByUser) {
      call.poorSince ||= Date.now();
      if (Date.now() - call.poorSince >= OrbitCallCore.POOR_NETWORK_AUDIO_ONLY_DELAY_MS && !call.videoQualityDisabled) {
        if (call.room) await call.room.localParticipant.setCameraEnabled(false).catch(() => {});
        else {
          for (const peer of call.meshPeers?.values?.() || []) {
            const sender = peer.getSenders().find((item) => item.track?.kind === "video") || peer.orbitVideoSender;
            await sender?.replaceTrack(null).catch(() => {});
          }
          call.stream?.getVideoTracks?.().forEach((track) => {
            track.enabled = false;
          });
        }
        call.videoQualityDisabled = true;
        $("#call-quality-status").textContent = "Quality 1/4 · audio only to keep the call going";
      }
    } else {
      call.poorSince = null;
      if (call.videoQualityDisabled && quality !== "poor" && !call.cameraOffByUser) {
        await setGroupCallVideoEnabled(call, true).catch(() => {});
        call.videoQualityDisabled = false;
      }
    }
  }, 2000);
}
async function beginOutgoingCall() {
  const call = state.call;
  if (!call || call.role !== "setup") return;
  if (call.groupCall) return beginOutgoingGroupCall(call);
  const mode = call.mode;
  setCallStatus("Checking devices and preparing encrypted media…");
  try {
    if (
      !call.preflightAt ||
      Date.now() - call.preflightAt > 5 * 60_000 ||
      call.preflightRelayOnly !== Boolean($("#call-relay-only")?.checked)
    ) {
      await runCallDeviceCheck();
    }
    if (state.call !== call) return;
    if (!call.preflightAt || !call.stream)
      throw new Error($("#call-status")?.textContent || "Run the device and network check before calling.");
    call.role = "caller";
    showCallDialog(call);
    if (!call.peer.id || !call.peer.publicKey || !call.peer.signaturePublicKey)
      throw new Error("The contact's verified call keys are not available. Refresh the conversation and try again.");
    if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) throw new Error("Unlock encryption before starting a call.");
    if (!call.stream) call.stream = await getCallMedia(mode);
    if (state.call !== call) {
      call.stream.getTracks().forEach((track) => track.stop());
      return;
    }
    if (mode === "video") {
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
      $("#local-call-video")
        .play()
        .catch(() => {});
    }
    call.id = randomCallId();
    call.keyEpoch = await OrbitE2EE.getCurrentConversationEpoch(call.conversationId, true);
    const conversationKey = await OrbitE2EE.getConversationKeyRaw(call.conversationId, call.keyEpoch);
    if (!(conversationKey instanceof Uint8Array) || conversationKey.length !== 32)
      throw new Error("Set up end-to-end encryption for this conversation before calling.");
    call.callSecret = OrbitCrypto.randomBytes(32);
    call.mediaKeyWrap = await OrbitE2EE.createCallKeyWrap(
      call.callSecret,
      call.conversationId,
      call.id,
      call.keyEpoch,
      call.callEpoch,
      call.peer.publicKey
    );
    call.nonce = randomCallId();
    const startAuth = {
      callId: call.id,
      conversationId: call.conversationId,
      mode,
      keyEpoch: call.keyEpoch,
      callEpoch: call.callEpoch,
      mediaKeyWrap: call.mediaKeyWrap,
      nonce: call.nonce,
      fromUserId: Number(state.me.id),
      toUserId: Number(call.peer.id),
    };
    const signature = await OrbitE2EE.signCallMessage(OrbitCallCore.canonicalCallStart(startAuth));
    const result = await callAck("call:start", { ...startAuth, signature });
    if (result.glare && result.invitation) {
      await handleIncomingCall(result.invitation);
      return;
    }
    if (state.call !== call) {
      state.socket?.emit("call:cancel", { callId: result.callId });
      return;
    }
    call.ringingAt = Date.now();
    call.knock = Boolean(result.knock);
    moveCallState(call, "ringing");
    await installCallMedia(call, call.callSecret);
    call.callSecret.fill(0);
    call.callSecret = null;
    await createCallPeer(call);
    if (call.acceptedCallId === call.id) {
      call.accepted = true;
      return handleCallAccepted({ callId: call.id });
    }
    setCallStatus(call.knock ? "Quiet request sent · waiting for their choice." : "Ringing · encrypted call");
  } catch (error) {
    if (state.call !== call) return;
    if (call.id && state.socket?.connected) state.socket.emit("call:cancel", { callId: call.id });
    call.callSecret?.fill(0);
    showCallFinished(
      call.id,
      error.name === "NotAllowedError"
        ? "Microphone or camera permission was denied."
        : error.message || "Could not start the call.",
      "failed"
    );
  }
}
async function acceptCall() {
  const call = state.call;
  if (!call || call.role !== "incoming") return;
  if (call.groupCall) return acceptGroupCall(call);
  if (!window.RTCPeerConnection) {
    setCallStatus("Real-time calling is not supported in this browser.");
    return;
  }
  setCallStatus("Preparing your microphone…");
  $("#call-incoming-actions").classList.add("hidden");
  try {
    if (
      !call.preflightAt ||
      Date.now() - call.preflightAt > 5 * 60_000 ||
      call.preflightRelayOnly !== Boolean($("#call-relay-only")?.checked)
    ) {
      await runCallDeviceCheck();
    }
    if (!call.preflightAt || !call.stream)
      throw new Error($("#call-status")?.textContent || "Run the device and network check before answering.");
    if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE()))
      throw new Error("Unlock encryption before answering the call.");
    call.role = "callee";
    call.polite = Number(state.me.id) > Number(call.peer.id);
    moveCallState(call, "connecting");
    if (!call.stream) call.stream = await getCallMedia(call.mode);
    if (state.call !== call) {
      call.stream.getTracks().forEach((track) => track.stop());
      return;
    }
    if (call.mode === "video") {
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
      $("#local-call-video")
        .play()
        .catch(() => {});
    }
    const callSecret = await OrbitE2EE.openCallKeyWrap(
      call.mediaKeyWrap,
      call.conversationId,
      call.id,
      call.keyEpoch,
      call.callEpoch
    );
    await installCallMedia(call, callSecret);
    callSecret.fill(0);
    await createCallPeer(call);
    call.startedAt = Date.now();
    callAck("call:accept", { callId: call.id })
      .then(() => {
        if (state.call !== call) return;
        call.accepted = true;
        if (!call.connectedAt) {
          $("#call-connected-actions").classList.remove("hidden");
          $("#call-reactions").classList.remove("hidden");
          setCallStatus("Connecting…");
        }
      })
      .catch((error) => showCallFinished(call.id, error.message));
  } catch (error) {
    if (state.call !== call) return;
    state.socket?.emit("call:decline", { callId: call.id });
    showCallFinished(
      call.id,
      error.name === "NotAllowedError"
        ? "Microphone or camera permission was denied."
        : error.message || "Could not answer the call.",
      "failed"
    );
  }
}
async function handleCallAccepted(payload) {
  const call = state.call;
  if (!call || call.role !== "caller") return;
  if (!call.id || (call.id === payload?.callId && !call.pc)) {
    call.acceptedCallId = payload?.callId;
    return;
  }
  if (!call.pc) return;
  if (call.id !== payload?.callId) return;
  call.accepted = true;
  call.polite = Number(state.me.id) > Number(call.peer.id);
  if (call.lifecycle === "ringing") moveCallState(call, "connecting");
  setCallStatus("Connecting…");
  await negotiateCall(call);
}
async function negotiateCall(call) {
  if (!call?.accepted || !call.pc || call.makingOffer || call.pc.signalingState !== "stable") return;
  call.makingOffer = true;
  try {
    const offer = await call.pc.createOffer();
    if (state.call !== call) return;
    await setCallLocalDescription(call, offer);
    await signCallSignal(call, { description: call.pc.localDescription.toJSON() });
  } finally {
    call.makingOffer = false;
  }
}
async function handleCallSignal(payload) {
  const call = state.call;
  const auth = payload?.auth;
  if (
    !call ||
    call.id !== auth?.callId ||
    !call.pc ||
    !auth.signal ||
    !call.peer.signaturePublicKey ||
    Number(auth.conversationId) !== Number(call.conversationId) ||
    Number(auth.fromUserId) !== Number(call.peer.id) ||
    Number(auth.toUserId) !== Number(state.me.id) ||
    !Number.isSafeInteger(Number(auth.sequence))
  )
    return;
  if (Number(auth.sequence) <= (call.lastRemoteSignalSequence || 0)) return;
  const valid = await OrbitCrypto.verifyDetached(
    call.peer.signaturePublicKey,
    OrbitCallCore.canonicalCallSignal(auth),
    payload.signature
  );
  if (!valid) throw new Error("The other person's call signal signature did not verify.");
  call.lastRemoteSignalSequence = Number(auth.sequence);
  if (auth.signal.description) {
    const description = new RTCSessionDescription(auth.signal.description);
    const readyForOffer =
      !call.makingOffer && (call.pc.signalingState === "stable" || call.isSettingRemoteAnswerPending);
    const offerCollision = description.type === "offer" && !readyForOffer;
    call.ignoreOffer = !call.polite && offerCollision;
    if (call.ignoreOffer) return;
    if (offerCollision && call.polite) await call.pc.setLocalDescription({ type: "rollback" });
    call.isSettingRemoteAnswerPending = description.type === "answer";
    await call.pc.setRemoteDescription(description);
    call.isSettingRemoteAnswerPending = false;
    for (const candidate of call.pendingCandidates.splice(0))
      await call.pc.addIceCandidate(new RTCIceCandidate(candidate));
    if (description.type === "offer") {
      const answer = await call.pc.createAnswer();
      await setCallLocalDescription(call, answer);
      await signCallSignal(call, { description: call.pc.localDescription.toJSON() });
    }
  } else if (auth.signal.candidate) {
    if (call.ignoreOffer) return;
    if (call.pc.remoteDescription) {
      try {
        await call.pc.addIceCandidate(new RTCIceCandidate(auth.signal.candidate));
      } catch (error) {
        if (!call.ignoreOffer) throw error;
      }
    } else call.pendingCandidates.push(auth.signal.candidate);
  } else if (auth.signal.chat) {
    const chat = auth.signal.chat;
    const result = await OrbitE2EE.tryDecryptEnvelope(
      call.conversationId,
      chat.ciphertext,
      Number(call.peer.id),
      call.peer.signaturePublicKey,
      chat.messageId,
      call.keyEpoch
    );
    if (!result.ok || result.envelope?.t !== "text") throw new Error("The in-call message could not be verified.");
    const body = result.envelope.body;
    appendCallChatMessage(call.peer.name, String(body?.text || "").slice(0, 1000));
  } else if (auth.signal.reaction) {
    const emoji = auth.signal.reaction;
    if (!["👍", "❤️", "😂", "👏"].includes(emoji)) return;
    setCallStatus(`${call.peer.name} reacted ${emoji}`);
    $("#call-status").setAttribute("aria-live", "polite");
  } else if (typeof auth.signal.screenShare === "boolean") {
    call.remoteScreenShare = auth.signal.screenShare;
    updateCallPresenterLayout(call);
    setCallStatus(
      auth.signal.screenShare ? `${call.peer.name} is presenting.` : `${call.peer.name} stopped presenting.`
    );
  }
}
async function failCall(error) {
  const call = state.call;
  if (!call) return;
  console.warn("Call ended:", error?.message || error);
  if (call.groupCall) {
    if (call.id) {
      const endpoint = Number(call.creatorId) === Number(state.me?.id) ? "end" : "leave";
      api(`/api/calls/group/${endpoint}`, { method: "POST", body: { callId: call.id } }).catch(() => {});
    }
    showCallFinished(call.id, error?.message || "The group call could not continue.", error?.callReason || "failed");
    return;
  }
  if (call.id && state.socket?.connected) {
    const event =
      call.role === "caller" && !callWasAccepted(call)
        ? "call:cancel"
        : call.role === "incoming"
          ? "call:decline"
          : "call:end";
    state.socket.emit(event, { callId: call.id, reason: error?.callReason || "failed" });
  }
  showCallFinished(call.id, error?.message || "The call could not continue.", error?.callReason || "failed");
}
async function toggleCallMicrophone() {
  const call = state.call;
  if (!call?.stream) return;
  const tracks = call.stream.getAudioTracks();
  const muted = tracks.some((track) => track.enabled);
  tracks.forEach((track) => {
    track.enabled = !muted;
  });
  if (call.groupCall)
    await call.room?.localParticipant
      ?.setMicrophoneEnabled(!muted)
      .catch((error) => setCallStatus(error.message || "Could not switch the microphone."));
  const button = $("#toggle-call-mic");
  button.setAttribute("aria-pressed", String(muted));
  button.lastElementChild.textContent = muted ? "Unmute mic" : "Mute mic";
}
function toggleCallCamera() {
  const call = state.call;
  if (call?.hearth) return;
  if (call?.groupCall) {
    const track = call.stream?.getVideoTracks?.()[0];
    setGroupCallVideoEnabled(call, Boolean(call.cameraOffByUser || !track?.enabled)).catch((error) =>
      setCallStatus(error.message || "Could not switch the camera.")
    );
    return;
  }
  if (!call?.stream || !call.pc) return;
  setCallVideoEnabled(call, call.cameraOffByUser || !call.videoSender?.track);
}
async function setGroupCallVideoEnabled(call, enabled) {
  if (state.call !== call || !call?.groupCall) return;
  let track = call.stream?.getVideoTracks?.()[0] || null;
  if (enabled && !track && call.transport === "mesh") {
    const cameraDeviceId = $("#call-camera")?.value || "";
    const camera = await navigator.mediaDevices.getUserMedia({ video: callCameraCaptureConstraints(cameraDeviceId) });
    track = camera.getVideoTracks()[0];
    if (!track) throw new Error("No camera track was returned.");
    call.stream.addTrack(track);
  }
  if (call.transport === "sfu" && call.room) {
    const capture = callCameraCaptureConstraints();
    const publication = await call.room.localParticipant.setCameraEnabled(enabled, {
      resolution: { width: capture.width.ideal, height: capture.height.ideal, frameRate: capture.frameRate.ideal },
    });
    track = publication?.track?.mediaStreamTrack || call.stream?.getVideoTracks?.()[0] || null;
    if (enabled && track && !call.stream.getTracks().includes(track)) call.stream.addTrack(track);
  } else if (call.transport === "mesh") {
    for (const [peerId, peer] of call.meshPeers || []) {
      let sender = peer.getSenders().find((item) => item.track?.kind === "video") || peer.orbitVideoSender;
      if (enabled && track && !sender) {
        sender = peer.addTrack(track, call.stream);
        peer.orbitVideoSender = sender;
        const media = call.groupMedia.get(Number(peerId));
        OrbitCallMedia.attachPeerConnection(media, peer, (error) => failCall(error));
      } else if (sender) await sender.replaceTrack(enabled ? track : null);
    }
  }
  if (track) track.enabled = Boolean(enabled);
  call.cameraOffByUser = !enabled;
  call.mode = enabled ? "video" : "audio";
  const button = $("#toggle-call-camera");
  button.setAttribute("aria-pressed", String(!enabled));
  button.lastElementChild.textContent = enabled ? "Turn camera off" : "Turn camera on";
  $("#flip-call-camera")?.classList.toggle("hidden", !enabled);
  if (enabled && call.stream) {
    $("#local-call-video").srcObject = call.screenShare?.display || call.stream;
    $("#local-call-video").classList.remove("hidden");
    $("#local-call-video")
      .play()
      .catch(() => {});
  } else if (!call.screenShare) $("#local-call-video").classList.add("hidden");
  $("#call-hd-toggle")?.classList.toggle("hidden", call.mode !== "video" || Boolean(call.hearth));
  if (enabled) await applyCallMediaProfile(call);
}
async function setCallVideoEnabled(call, enabled) {
  if (state.call !== call || !call?.pc || !call.stream) return;
  try {
    if (call.screenShare) await stopCallScreenShare(call);
    let track = call.stream.getVideoTracks()[0];
    if (enabled && !track) {
      setCallStatus("Orbit uses your camera only while video is on. Allow access when your browser asks.");
      const cameraDeviceId = $("#call-camera")?.value || "";
      const camera = await navigator.mediaDevices.getUserMedia({ video: callCameraCaptureConstraints(cameraDeviceId) });
      if (state.call !== call) {
        camera.getTracks().forEach((item) => item.stop());
        return;
      }
      track = camera.getVideoTracks()[0];
      if (!track) throw new Error("No camera track was returned.");
      call.stream.addTrack(track);
    }
    if (!track) return;
    if (enabled) {
      track.enabled = true;
      if (call.videoSender) await call.videoSender.replaceTrack(track);
      else {
        call.videoSender = call.pc.addTrack(track, call.stream);
        OrbitCallMedia.attachPeerConnection(call.media, call.pc, (error) => failCall(error));
      }
      call.cameraOffByUser = false;
      call.mode = "video";
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
      $("#local-call-video")
        .play()
        .catch(() => {});
    } else {
      track.enabled = false;
      if (call.videoSender) await call.videoSender.replaceTrack(null);
      call.cameraOffByUser = true;
      call.mode = "audio";
      $("#local-call-video").classList.add("hidden");
    }
    const button = $("#toggle-call-camera");
    button.setAttribute("aria-pressed", String(!enabled));
    button.lastElementChild.textContent = enabled ? "Turn camera off" : "Turn camera on";
    $("#flip-call-camera")?.classList.toggle("hidden", !enabled);
    $("#share-call-screen")?.classList.remove("hidden");
    $("#call-hd-toggle")?.classList.toggle("hidden", call.mode !== "video");
    if (!call.cameraOffByUser) await applyCallMediaProfile(call);
  } catch (error) {
    setCallStatus(
      error.name === "NotAllowedError" ? "Camera permission was denied." : error.message || "Could not switch video."
    );
  }
}
async function flipCallCamera() {
  const call = state.call;
  if (call?.groupCall) {
    try {
      const cameras = (await navigator.mediaDevices.enumerateDevices()).filter(
        (device) => device.kind === "videoinput"
      );
      if (cameras.length < 2) {
        setCallStatus("Only one camera is available.");
        return;
      }
      const currentId = call.stream?.getVideoTracks?.()[0]?.getSettings?.().deviceId;
      const index = cameras.findIndex((device) => device.deviceId === currentId);
      const nextId = cameras[(index + 1 + cameras.length) % cameras.length].deviceId;
      if (call.room) await call.room.switchActiveDevice("videoinput", nextId);
      else {
        const captured = await navigator.mediaDevices.getUserMedia({
          video: { deviceId: { exact: nextId }, width: { ideal: 960 }, frameRate: { ideal: 24, max: 30 } },
        });
        const replacement = captured.getVideoTracks()[0];
        const previous = call.stream.getVideoTracks()[0];
        if (previous) {
          call.stream.removeTrack(previous);
          previous.stop();
        }
        call.stream.addTrack(replacement);
        for (const [peerId, peer] of call.meshPeers || []) {
          let sender = peer.getSenders().find((item) => item.track?.kind === "video") || peer.orbitVideoSender;
          if (sender) await sender.replaceTrack(replacement);
          else {
            sender = peer.addTrack(replacement, call.stream);
            peer.orbitVideoSender = sender;
            OrbitCallMedia.attachPeerConnection(call.groupMedia.get(Number(peerId)), peer, (error) => failCall(error));
          }
          if (Number(state.me.id) > Number(peerId)) await signGroupCallSignal(call, peerId, { renegotiate: true });
        }
        call.cameraOffByUser = false;
        $("#local-call-video").srcObject = call.stream;
      }
      await refreshCallDeviceOptions();
      return;
    } catch (error) {
      setCallStatus(error.message || "Could not switch cameras.");
      return;
    }
  }
  const track = call?.stream?.getVideoTracks?.()[0];
  if (!call?.pc || !track || !navigator.mediaDevices?.enumerateDevices) return;
  try {
    const cameras = (await navigator.mediaDevices.enumerateDevices()).filter((device) => device.kind === "videoinput");
    if (cameras.length < 2) {
      setCallStatus("Only one camera is available.");
      return;
    }
    const currentId = track.getSettings?.().deviceId;
    const index = cameras.findIndex((device) => device.deviceId === currentId);
    const next = cameras[(index + 1 + cameras.length) % cameras.length];
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { deviceId: { exact: next.deviceId }, width: { ideal: 960 }, frameRate: { ideal: 24, max: 30 } },
    });
    const replacement = stream.getVideoTracks()[0];
    if (state.call !== call) {
      replacement?.stop();
      return;
    }
    await call.videoSender?.replaceTrack(replacement);
    call.stream.removeTrack(track);
    track.stop();
    call.stream.addTrack(replacement);
    $("#local-call-video").srcObject = call.stream;
    await refreshCallDeviceOptions();
    $("#call-camera").value = next.deviceId;
  } catch (error) {
    setCallStatus(error.message || "Could not switch cameras.");
  }
}
async function toggleCallScreenShare() {
  const call = state.call;
  if (call?.groupCall) {
    if (call.screenShare) {
      await stopCallScreenShare(call);
      return;
    }
    if (!navigator.mediaDevices?.getDisplayMedia) {
      setCallStatus("Screen sharing is not supported by this browser.");
      return;
    }
    try {
      if (call.room) {
        await call.room.localParticipant.setScreenShareEnabled(true, { audio: true, video: { frameRate: 15 } });
        const publication = call.room.localParticipant.getTrackPublication(OrbitLiveKit.Track.Source.ScreenShare);
        const screenTrack = publication?.track?.mediaStreamTrack;
        const preview = screenTrack ? new MediaStream([screenTrack]) : null;
        call.screenShare = { group: true, preview, screenTrack };
        syncCallDeviceControls(call);
        if (screenTrack) screenTrack.onended = () => stopCallScreenShare(call);
        if (preview) {
          $("#local-call-video").srcObject = preview;
          $("#local-call-video").classList.remove("hidden");
        }
        updateCallPresenterLayout(call);
        await publishGroupCallData(call, "presenter", { sharing: true }).catch((error) =>
          setCallStatus(error.message || "Your screen is sharing, but the presenter layout could not sync.")
        );
      } else {
        const display = await navigator.mediaDevices.getDisplayMedia({
          video: { frameRate: { ideal: 15, max: 30 } },
          audio: true,
        });
        const screenTrack = display.getVideoTracks()[0];
        if (!screenTrack) throw new Error("Choose a screen or window to share.");
        const previousTrack = call.stream.getVideoTracks().find((track) => track.enabled) || null;
        const sharedAudio = display.getAudioTracks()[0] || null;
        const audioSenders = new Map();
        for (const [peerId, peer] of call.meshPeers || []) {
          let videoSender = peer.getSenders().find((sender) => sender.track?.kind === "video") || peer.orbitVideoSender;
          if (videoSender) await videoSender.replaceTrack(screenTrack);
          else {
            videoSender = peer.addTrack(screenTrack, display);
            peer.orbitVideoSender = videoSender;
            OrbitCallMedia.attachPeerConnection(call.groupMedia.get(Number(peerId)), peer, (error) => failCall(error));
            if (Number(state.me.id) > Number(peerId)) await signGroupCallSignal(call, peerId, { renegotiate: true });
          }
          if (sharedAudio) {
            const audioSender = peer.orbitScreenAudioSender;
            if (!audioSender) throw new Error("The encrypted screen-audio path is unavailable for this participant.");
            await audioSender.replaceTrack(sharedAudio);
            audioSenders.set(Number(peerId), audioSender);
          }
        }
        call.screenShare = { mesh: true, display, screenTrack, previousTrack, sharedAudio, audioSenders };
        syncCallDeviceControls(call);
        screenTrack.onended = () => stopCallScreenShare(call);
        $("#local-call-video").srcObject = display;
        $("#local-call-video").classList.remove("hidden");
        updateCallPresenterLayout(call);
        await publishGroupCallData(call, "presenter", { sharing: true }).catch((error) =>
          setCallStatus(error.message || "Your screen is sharing, but the presenter layout could not sync.")
        );
      }
      $("#share-call-screen").setAttribute("aria-pressed", "true");
      setCallStatus("Sharing your screen. App and browser support determines whether system audio is included.");
    } catch (error) {
      setCallStatus(error.message || "Could not share the screen.");
    }
    return;
  }
  if (!call?.pc) return;
  if (call.screenShare) {
    await stopCallScreenShare(call);
    return;
  }
  if (!navigator.mediaDevices?.getDisplayMedia) {
    setCallStatus("Screen sharing is not supported by this browser.");
    return;
  }
  try {
    const display = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: 15, max: 30 } },
      audio: true,
    });
    const screenTrack = display.getVideoTracks()[0];
    if (!screenTrack) throw new Error("Choose a screen or window to share.");
    if (state.call !== call) {
      display.getTracks().forEach((track) => track.stop());
      return;
    }
    const previousTrack =
      call.videoSender?.track ||
      (!call.cameraOffByUser && !call.videoQualityDisabled ? call.stream.getVideoTracks()[0] : null) ||
      null;
    if (call.videoSender) await call.videoSender.replaceTrack(screenTrack);
    else {
      call.videoSender = call.pc.addTrack(screenTrack, display);
      OrbitCallMedia.attachPeerConnection(call.media, call.pc, (error) => failCall(error));
    }
    const sharedAudio = display.getAudioTracks()[0] || null;
    let audioSender = null;
    if (sharedAudio) {
      audioSender = call.screenAudioSender;
      if (!audioSender) throw new Error("The encrypted screen-audio path is unavailable.");
      await audioSender.replaceTrack(sharedAudio);
    }
    call.screenShare = { display, screenTrack, sharedAudio, audioSender, previousTrack };
    syncCallDeviceControls(call);
    screenTrack.onended = () => stopCallScreenShare(call);
    $("#remote-call-video").classList.remove("hidden");
    $("#local-call-video").srcObject = display;
    $("#local-call-video").classList.remove("hidden");
    updateCallPresenterLayout(call);
    $("#share-call-screen").setAttribute("aria-pressed", "true");
    signCallSignal(call, { screenShare: true }).catch((error) =>
      setCallStatus(error.message || "Your screen is sharing, but the presenter layout could not sync.")
    );
    setCallStatus(
      sharedAudio ? "Sharing screen and audio." : "Sharing screen. The selected source did not provide audio."
    );
  } catch (error) {
    setCallStatus(
      error.name === "NotAllowedError"
        ? "Screen sharing was cancelled."
        : error.message || "Could not share the screen."
    );
  }
}
async function stopCallScreenShare(call) {
  const sharing = call?.screenShare;
  if (!sharing) return;
  if (sharing.group && call.room) {
    if (sharing.screenTrack) sharing.screenTrack.onended = null;
    await call.room.localParticipant.setScreenShareEnabled(false).catch(() => {});
    await publishGroupCallData(call, "presenter", { sharing: false }).catch(() => {});
    call.screenShare = null;
    syncCallDeviceControls(call);
    updateCallPresenterLayout(call);
    if (call.stream?.getVideoTracks?.().some((track) => track.enabled)) {
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
    } else $("#local-call-video").classList.add("hidden");
    $("#share-call-screen")?.setAttribute("aria-pressed", "false");
    return;
  }
  if (sharing.mesh) {
    call.screenShare = null;
    syncCallDeviceControls(call);
    sharing.screenTrack.onended = null;
    for (const [peerId, peer] of call.meshPeers || []) {
      const videoSender = peer.getSenders().find((sender) => sender.track?.kind === "video") || peer.orbitVideoSender;
      if (videoSender)
        await videoSender
          .replaceTrack(sharing.previousTrack?.readyState === "live" ? sharing.previousTrack : null)
          .catch(() => {});
      const audioSender = sharing.audioSenders.get(Number(peerId));
      if (audioSender) await audioSender.replaceTrack(null).catch(() => {});
    }
    sharing.display.getTracks().forEach((track) => track.stop());
    await publishGroupCallData(call, "presenter", { sharing: false }).catch(() => {});
    updateCallPresenterLayout(call);
    $("#share-call-screen")?.setAttribute("aria-pressed", "false");
    const cameraTrack = call.stream?.getVideoTracks?.()[0];
    if (cameraTrack?.enabled) {
      $("#local-call-video").srcObject = call.stream;
      $("#local-call-video").classList.remove("hidden");
    } else $("#local-call-video").classList.add("hidden");
    setCallStatus("Screen sharing ended.");
    return;
  }
  call.screenShare = null;
  syncCallDeviceControls(call);
  sharing.screenTrack.onended = null;
  if (sharing.previousTrack?.readyState === "live" && call.videoSender)
    await call.videoSender.replaceTrack(sharing.previousTrack).catch(() => {});
  else if (call.videoSender) await call.videoSender.replaceTrack(null).catch(() => {});
  if (sharing.audioSender) await sharing.audioSender.replaceTrack(null).catch(() => {});
  sharing.display.getTracks().forEach((track) => track.stop());
  signCallSignal(call, { screenShare: false }).catch(() => {});
  updateCallPresenterLayout(call);
  $("#share-call-screen")?.setAttribute("aria-pressed", "false");
  const cameraTrack = call.stream?.getVideoTracks?.()[0];
  if (cameraTrack?.enabled) {
    $("#local-call-video").srcObject = call.stream;
    $("#local-call-video").classList.remove("hidden");
  } else $("#local-call-video").classList.add("hidden");
  setCallStatus("Screen sharing ended.");
}
async function toggleCallPictureInPicture() {
  const call = state.call;
  const video = call?.groupCall
    ? $("#group-call-gallery")?.querySelector("video") || $("#local-call-video")
    : $("#remote-call-video");
  try {
    if (document.pictureInPictureElement) await document.exitPictureInPicture();
    else if (video?.requestPictureInPicture && video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA)
      await video.requestPictureInPicture();
    else setCallStatus("Picture in picture is not supported by this browser.");
  } catch (error) {
    setCallStatus(error.message || "Could not open picture in picture.");
  }
}
async function toggleCallCaptions() {
  const call = state.call;
  if (!call) return;
  if (call.captionRecognition) {
    call.captionRecognition.stop();
    call.captionRecognition = null;
    $("#call-caption-display").classList.add("hidden");
    $("#call-captions-toggle").setAttribute("aria-pressed", "false");
    setCallStatus("On-device captions stopped.");
    return;
  }
  const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  const remoteAudioTrack = call.remoteStream?.getAudioTracks?.()[0];
  if (!Recognition || !remoteAudioTrack || typeof Recognition.available !== "function") {
    setCallStatus("On-device captions are not available in this browser.");
    return;
  }
  try {
    const language = navigator.language || "en-US";
    let availability = await Recognition.available({ langs: [language], processLocally: true });
    if (availability === "downloadable" && typeof Recognition.install === "function") {
      setCallStatus("Preparing the on-device language pack…");
      await Recognition.install({ langs: [language] });
      availability = await Recognition.available({ langs: [language], processLocally: true });
    }
    if (availability !== "available") throw new Error("The on-device language pack is not installed.");
    const recognition = new Recognition();
    recognition.lang = language;
    recognition.continuous = true;
    recognition.interimResults = true;
    recognition.processLocally = true;
    recognition.onresult = (event) => {
      const latest = event.results[event.results.length - 1];
      const transcript = String(latest?.[0]?.transcript || "").trim();
      if (!transcript || state.call !== call) return;
      if (latest.isFinal) {
        call.captionLines ||= [];
        call.captionLines.push(transcript.slice(0, 240));
        if (call.captionLines.length > 40) call.captionLines.splice(0, call.captionLines.length - 40);
      }
      const line = document.createElement("p");
      line.textContent = transcript;
      const host = $("#call-caption-display");
      host.append(line);
      while (host.children.length > 4) host.firstElementChild.remove();
      host.classList.remove("hidden");
    };
    recognition.onerror = (event) =>
      setCallStatus(event.error === "not-allowed" ? "Caption permission was denied." : "On-device captions stopped.");
    recognition.onend = () => {
      if (state.call === call && call.captionRecognition === recognition) {
        call.captionRecognition = null;
        $("#call-captions-toggle").setAttribute("aria-pressed", "false");
      }
    };
    call.captionRecognition = recognition;
    recognition.start(remoteAudioTrack);
    $("#call-captions-toggle").setAttribute("aria-pressed", "true");
    setCallStatus("Captions run on this device and are not saved or sent.");
  } catch (error) {
    call.captionRecognition = null;
    setCallStatus(error.message || "This browser could not start local captions.");
  }
}
async function sendCallChat(event) {
  event.preventDefault();
  const call = state.call;
  const input = $("#call-chat-input");
  const text = String(input.value || "").trim();
  if (!call || !text || !OrbitE2EE.isUnlocked()) return;
  const messageId = crypto.randomUUID();
  const ciphertext = await OrbitE2EE.encryptEnvelope(call.conversationId, {
    t: "text",
    id: messageId,
    ref: null,
    ts: Date.now(),
    body: { text },
    authorId: state.me.id,
  });
  if (call.groupCall) await publishGroupCallData(call, "chat", { messageId, ciphertext });
  else await signCallSignal(call, { chat: { messageId, ciphertext } });
  appendCallChatMessage("You", text);
  input.value = "";
}
function appendCallChatMessage(sender, text) {
  const host = $("#call-chat-history");
  const line = document.createElement("p");
  line.textContent = `${sender}: ${text}`;
  host.append(line);
  while (host.children.length > 40) host.firstElementChild.remove();
  host.scrollTop = host.scrollHeight;
}
function canonicalGroupCallData(callId, fromUserId, sequence, kind, data) {
  return JSON.stringify([
    "orbit-group-call-data-v1",
    String(callId),
    Number(fromUserId),
    Number(sequence),
    String(kind),
    OrbitCallCore.stableJson(data),
  ]);
}
async function publishGroupCallData(call, kind, data) {
  if (!call?.groupCall || !["chat", "reaction", "hand", "presenter"].includes(kind))
    throw new Error("The group call is not connected.");
  const sequence = (call.groupDataSequence || 0) + 1;
  const auth = { callId: call.id, fromUserId: Number(state.me.id), sequence, kind, data };
  const signature = await OrbitE2EE.signCallMessage(canonicalGroupCallData(call.id, state.me.id, sequence, kind, data));
  const bytes = new TextEncoder().encode(JSON.stringify({ ...auth, signature }));
  if (call.transport === "sfu" && call.room) {
    await call.room.localParticipant.publishData(bytes, { reliable: true });
  } else {
    const channels = [...(call.meshDataChannels?.values() || [])].filter((channel) => channel.readyState === "open");
    if (!channels.length) throw new Error("Wait for another group member to connect before sending call data.");
    for (const channel of channels) channel.send(bytes);
  }
  call.groupDataSequence = sequence;
}
async function handleGroupCallData(call, bytes, participant) {
  if (state.call !== call || !participant || !bytes || bytes.length > 20_000) return;
  let envelope;
  try {
    envelope = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return;
  }
  const participantInfo = call.groupParticipants?.get(participant.identity);
  const member = call.members?.find((value) => Number(value.id) === Number(participantInfo?.userId));
  if (
    !member ||
    Number(envelope.fromUserId) !== Number(member.id) ||
    envelope.callId !== call.id ||
    !Number.isSafeInteger(Number(envelope.sequence)) ||
    Number(envelope.sequence) < 1 ||
    !["chat", "reaction", "hand", "presenter"].includes(envelope.kind) ||
    !envelope.data ||
    typeof envelope.data !== "object"
  )
    return;
  const canonical = canonicalGroupCallData(call.id, member.id, envelope.sequence, envelope.kind, envelope.data);
  if (!(await OrbitCrypto.verifyDetached(member.signature_public_key, canonical, envelope.signature))) return;
  call.groupReceivedSequences ||= new Map();
  const previous = call.groupReceivedSequences.get(member.id) || 0;
  if (Number(envelope.sequence) <= previous) return;
  call.groupReceivedSequences.set(member.id, Number(envelope.sequence));
  const memberName = String(participantInfo?.name || member.display_name || member.username || "Group member").slice(
    0,
    80
  );
  member.name = memberName;
  if (envelope.kind === "chat") {
    const { messageId, ciphertext } = envelope.data;
    const result = await OrbitE2EE.tryDecryptEnvelope(
      call.conversationId,
      ciphertext,
      member.id,
      member.signature_public_key,
      messageId,
      call.keyEpoch
    );
    if (!result.ok || result.envelope?.t !== "text") return;
    appendCallChatMessage(member.name, String(result.envelope.body?.text || "").slice(0, 1000));
  } else if (envelope.kind === "reaction" && ["👍", "❤️", "😂", "👏"].includes(envelope.data.emoji)) {
    setCallStatus(`${member.name} reacted ${envelope.data.emoji}`);
  } else if (envelope.kind === "hand" && typeof envelope.data.raised === "boolean") {
    setCallStatus(envelope.data.raised ? `${member.name} raised a hand.` : `${member.name} lowered their hand.`);
  } else if (envelope.kind === "presenter" && typeof envelope.data.sharing === "boolean") {
    setGroupCallPresenter(call, participant.identity, envelope.data.sharing);
    setCallStatus(envelope.data.sharing ? `${member.name} is presenting.` : `${member.name} stopped presenting.`);
  }
}
async function sendCallReaction(emoji) {
  const call = state.call;
  if (!call || !["👍", "❤️", "😂", "👏"].includes(emoji)) return;
  if (call.groupCall) await publishGroupCallData(call, "reaction", { emoji });
  else await signCallSignal(call, { reaction: emoji });
}
async function toggleGroupCallRaiseHand() {
  const call = state.call;
  if (!call?.groupCall) return;
  call.handRaised = !call.handRaised;
  await publishGroupCallData(call, "hand", { raised: call.handRaised });
  $("#call-raise-hand").setAttribute("aria-pressed", String(call.handRaised));
  $("#call-raise-hand").textContent = call.handRaised ? "Lower hand" : "Raise hand";
}
async function muteGroupParticipants() {
  const call = state.call;
  if (!call?.groupCall || !call.isModerator) return;
  const button = $("#call-mute-participants");
  const muted = !Boolean(call.participantsMuted);
  if (button) button.disabled = true;
  try {
    const result = await api("/api/calls/group/mute", { method: "POST", body: { callId: call.id, muted } });
    call.participantsMuted = Boolean(result.muted);
    if (button) {
      button.setAttribute("aria-pressed", String(call.participantsMuted));
      button.textContent = call.participantsMuted ? "Unmute members" : "Mute members";
    }
    const verb = call.participantsMuted ? "Muted" : "Unmuted";
    const count = Number(result.tracksChanged) || 0;
    const noun = count === 1 ? "participant audio track." : "participant audio tracks.";
    setCallStatus(
      count ? verb + " " + count + " " + noun : verb + " group microphones; no other audio tracks are live."
    );
  } finally {
    if (button) button.disabled = false;
  }
}
function requestCallWakeLock(call) {
  if (!navigator.wakeLock?.request || call.wakeLock) return;
  navigator.wakeLock
    .request("screen")
    .then((lock) => {
      if (state.call !== call) return lock.release();
      call.wakeLock = lock;
      lock.addEventListener(
        "release",
        () => {
          if (call.wakeLock === lock) call.wakeLock = null;
        },
        { once: true }
      );
    })
    .catch(() => {});
}
async function applyCallMediaProfile(call, level = call.qualityLevel || "good") {
  const profile = getCallVideoProfile(call, level);
  const cameraTrack = call.stream?.getVideoTracks?.()[0];
  if (
    profile.width > 0 &&
    call.mode === "video" &&
    cameraTrack?.readyState === "live" &&
    !call.screenShare &&
    cameraTrack.applyConstraints &&
    call.captureProfileWidth !== profile.width
  ) {
    const height = profile.height || Math.round((profile.width * 9) / 16);
    try {
      await cameraTrack.applyConstraints({
        width: { ideal: profile.width },
        height: { ideal: height },
        frameRate: { ideal: profile.maxFramerate || 24, max: profile.maxFramerate || 24 },
      });
      call.captureProfileWidth = profile.width;
    } catch (error) {
      if (profile.width > 960 && $("#call-hd-video")) {
        $("#call-hd-video").checked = false;
        const fallback = callCameraCaptureConstraints();
        await cameraTrack
          .applyConstraints({
            width: { ideal: fallback.width.ideal },
            height: { ideal: fallback.height.ideal },
            frameRate: { ideal: fallback.frameRate.ideal, max: fallback.frameRate.max },
          })
          .catch(() => {});
        call.captureProfileWidth = fallback.width.ideal;
        setCallStatus("HD video is unavailable on this camera. Using standard video.");
      } else {
        call.captureProfileWidth = profile.width;
        setCallStatus(error.message || "This camera cannot use the selected video size.");
      }
    }
  }
  const sender = call.videoSender || call.pc?.getSenders?.().find((item) => item.track?.kind === "video");
  if (sender?.track && sender.setParameters) {
    try {
      const parameters = sender.getParameters();
      if (parameters.encodings?.length) {
        parameters.encodings = parameters.encodings.map((encoding) => ({
          ...encoding,
          maxBitrate: profile.maxBitrate,
          maxFramerate: profile.maxFramerate || undefined,
          scaleResolutionDownBy: profile.width <= 320 ? 4 : profile.width <= 640 ? 2 : profile.width <= 960 ? 1.5 : 1,
        }));
        await sender.setParameters(parameters);
      }
    } catch (error) {
      console.debug("Call bitrate adaptation was unavailable:", error.message);
    }
  }
  return profile;
}
async function applyCallSpeaker(deviceId = $("#call-speaker")?.value || "") {
  const call = state.call;
  if (call?.room?.switchActiveDevice) {
    try {
      const changed = await call.room.switchActiveDevice("audiooutput", deviceId || undefined, Boolean(deviceId));
      if (changed === false) throw new Error("The selected speaker could not be used.");
    } catch (error) {
      setCallStatus(
        typeof HTMLMediaElement.prototype.setSinkId !== "function"
          ? "This browser selects the call speaker through your system audio settings."
          : error.message || "Could not change the call speaker."
      );
    }
    return;
  }
  const elements = [
    $("#remote-call-audio"),
    $("#remote-call-video"),
    ...document.querySelectorAll("#group-call-gallery video, #group-call-gallery audio"),
  ].filter(Boolean);
  if (typeof HTMLMediaElement.prototype.setSinkId !== "function") {
    setCallStatus("This browser selects the call speaker through your system audio settings.");
    return;
  }
  try {
    await Promise.all(elements.map((element) => element.setSinkId(deviceId)));
  } catch (error) {
    setCallStatus(error.message || "Could not change the call speaker.");
  }
}
function callDeviceTrack(call, kind) {
  return call?.stream?.getTracks?.().find((track) => track.kind === kind) || null;
}
function syncCallStreamTrack(call, kind, replacement, stopPrevious = true) {
  if (!call?.stream || !replacement) return;
  const previous = callDeviceTrack(call, kind);
  if (previous === replacement) return;
  if (previous) {
    call.stream.removeTrack(previous);
    if (stopPrevious) previous.stop();
  }
  if (!call.stream.getTracks().includes(replacement)) call.stream.addTrack(replacement);
}
function callInputSenders(call, kind) {
  if (call.groupCall && call.transport === "mesh") {
    return [...(call.meshPeers?.values?.() || [])]
      .map((peer) => {
        const existing = peer.getSenders().find((sender) => sender.track?.kind === kind);
        return existing || (kind === "video" ? peer.orbitVideoSender : peer.orbitAudioSender) || null;
      })
      .filter(Boolean);
  }
  const existing = call.pc?.getSenders?.().find((sender) => sender.track?.kind === kind);
  const fallback = kind === "video" ? call.videoSender : call.audioSender;
  return [existing || fallback].filter(Boolean);
}
async function changeCallInputDevice(call, kind, deviceId) {
  if (state.call !== call || !call.stream || !["caller", "callee"].includes(call.role)) return;
  if (kind === "videoinput" && (call.hearth || call.screenShare)) return;
  const mediaKind = kind === "audioinput" ? "audio" : "video";
  const previous = callDeviceTrack(call, mediaKind);

  if (call.room?.switchActiveDevice) {
    const changed = await call.room.switchActiveDevice(kind, deviceId || undefined, Boolean(deviceId));
    if (changed === false) throw new Error(`The selected ${mediaKind} device could not be used.`);
    if (state.call !== call) return;
    const source = kind === "audioinput" ? OrbitLiveKit.Track.Source.Microphone : OrbitLiveKit.Track.Source.Camera;
    const publication = call.room.localParticipant.getTrackPublication(source);
    const liveTrack = publication?.track?.mediaStreamTrack;
    if (liveTrack) {
      syncCallStreamTrack(call, mediaKind, liveTrack, false);
      if (mediaKind === "video" && !call.screenShare) {
        $("#local-call-video").srcObject = call.stream;
        $("#local-call-video").classList.remove("hidden");
      }
      setCallStatus(mediaKind === "audio" ? "Microphone changed." : "Camera changed.");
      return;
    }
  }
  if (mediaKind === "video" && !previous) {
    setCallStatus("Camera selection saved for when video is turned on.");
    return;
  }

  const capture =
    kind === "audioinput"
      ? await navigator.mediaDevices.getUserMedia({
          audio: {
            echoCancellation: true,
            noiseSuppression: true,
            autoGainControl: true,
            ...(deviceId ? { deviceId: { exact: deviceId } } : {}),
          },
          video: false,
        })
      : await navigator.mediaDevices.getUserMedia({ video: callCameraCaptureConstraints(deviceId), audio: false });
  const replacement = capture.getTracks().find((track) => track.kind === mediaKind);
  if (!replacement) {
    capture.getTracks().forEach((track) => track.stop());
    throw new Error(`The selected ${mediaKind} device did not return a track.`);
  }
  if (state.call !== call) {
    capture.getTracks().forEach((track) => track.stop());
    return;
  }
  replacement.enabled = previous?.enabled ?? true;
  const senders = callInputSenders(call, mediaKind);
  const replacedSenders = [];
  try {
    for (const sender of senders) {
      await sender.replaceTrack(replacement);
      replacedSenders.push(sender);
    }
  } catch (error) {
    await Promise.all(replacedSenders.map((sender) => sender.replaceTrack(previous).catch(() => {})));
    capture.getTracks().forEach((track) => track.stop());
    throw error;
  }
  if (state.call !== call) {
    capture.getTracks().forEach((track) => track.stop());
    return;
  }
  syncCallStreamTrack(call, mediaKind, replacement);
  if (mediaKind === "video") {
    call.videoSender ||= senders[0] || null;
    $("#local-call-video").srcObject = call.stream;
    $("#local-call-video").classList.toggle("hidden", !replacement.enabled);
  }
  setCallStatus(mediaKind === "audio" ? "Microphone changed." : "Camera changed.");
}
function onCallDeviceSelection(kind, deviceId) {
  const call = state.call;
  if (kind === "audiooutput") {
    applyCallSpeaker(deviceId).catch((error) => setCallStatus(error.message || "Could not change the call speaker."));
    return;
  }
  if (!call || !["caller", "callee"].includes(call.role) || !call.stream) {
    invalidateCallPreflight();
    return;
  }
  changeCallInputDevice(call, kind, deviceId).catch((error) => {
    setCallStatus(error.message || `Could not change the ${kind === "audioinput" ? "microphone" : "camera"}.`);
  });
}
function invalidateCallPreflight() {
  const call = state.call;
  if (!call || !["setup", "incoming"].includes(call.role)) return;
  call.preflightAt = null;
  call.stream?.getTracks().forEach((track) => track.stop());
  call.stream = null;
  $("#local-call-video").srcObject = null;
  $("#local-call-video").classList.add("hidden");
  setCallStatus("Device selection changed. Check devices again before you call.");
}
function startCallQualityMonitor(call) {
  clearInterval(call.qualityTimer);
  call.lastStats = null;
  call.qualityTimer = setInterval(async () => {
    if (state.call !== call || !call.pc || !["connected", "reconnecting"].includes(call.lifecycle)) return;
    try {
      const report = await call.pc.getStats();
      let received = 0,
        lost = 0,
        rttMs = 0,
        downlinkKbps = 0; // Only the WebRTC capacity estimate counts; encoded media rate is not link capacity.
      report.forEach((item) => {
        if (item.type === "inbound-rtp" && !item.isRemote) {
          received += Number(item.packetsReceived || 0);
          lost += Math.max(0, Number(item.packetsLost || 0));
        } else if (
          item.type === "candidate-pair" &&
          (item.selected || (item.nominated && item.state === "succeeded"))
        ) {
          rttMs = Math.max(rttMs, Number(item.currentRoundTripTime || 0) * 1000);
          downlinkKbps = Math.max(downlinkKbps, Number(item.availableIncomingBitrate || 0) / 1000);
        }
      });
      const now = Date.now();
      const intervalReceived = OrbitCallCore.counterDelta(received, call.lastStats?.received);
      const intervalLost = OrbitCallCore.counterDelta(lost, call.lastStats?.lost);
      call.lastStats = { received, lost };
      const quality = OrbitCallCore.qualityFromStats({
        packetLossPercent: (100 * intervalLost) / Math.max(1, intervalReceived + intervalLost),
        rttMs,
        downlinkKbps,
      });
      call.qualityLevel = quality.level;
      const labels = { excellent: "Excellent", good: "Good", limited: "Limited", poor: "Poor" };
      $("#call-quality-status").textContent =
        `Quality ${4 - OrbitCallCore.QUALITY_LEVELS.indexOf(quality.level)}/4 · ${labels[quality.level]}${quality.reason ? ` · ${quality.reason}` : ""}`;
      await applyCallMediaProfile(call, quality.level);
      if (quality.level === "poor" && call.mode === "video" && !call.cameraOffByUser) {
        call.poorSince ||= now;
        if (now - call.poorSince >= OrbitCallCore.POOR_NETWORK_AUDIO_ONLY_DELAY_MS && !call.videoQualityDisabled) {
          const track = call.stream?.getVideoTracks?.()[0];
          track?.enabled && (track.enabled = false);
          if (call.videoSender) await call.videoSender.replaceTrack(null);
          call.videoQualityDisabled = true;
          $("#toggle-call-camera").setAttribute("aria-pressed", "true");
          $("#toggle-call-camera").lastElementChild.textContent = "Turn camera on";
          $("#local-call-video").classList.add("hidden");
          $("#call-quality-status").textContent = "Quality 1/4 · Audio only to keep the call going";
        }
      } else {
        call.poorSince = null;
        if (call.videoQualityDisabled && quality.level !== "poor" && !call.cameraOffByUser) {
          const track = call.stream?.getVideoTracks?.()[0];
          if (track?.readyState === "live" && call.videoSender) {
            track.enabled = true;
            await call.videoSender.replaceTrack(track);
          }
          call.videoQualityDisabled = false;
          $("#toggle-call-camera").setAttribute("aria-pressed", "false");
          $("#toggle-call-camera").lastElementChild.textContent = "Turn camera off";
          $("#local-call-video").classList.remove("hidden");
        }
      }
    } catch (error) {
      console.debug("Call quality stats unavailable:", error.message);
    }
  }, 2000);
}
function endCall() {
  const call = state.call;
  if (!call) {
    if ($("#call-dialog")?.open) $("#call-dialog").close();
    return;
  }
  if (call.groupCall) {
    const reason = call.role === "setup" ? "cancelled" : "completed";
    showCallFinished(call.id, call.role === "setup" ? "Group call cancelled." : "You left the group call.", reason);
    return;
  }
  if (call.id && state.socket?.connected) {
    const event =
      call.role === "incoming"
        ? "call:decline"
        : call.role === "caller" && !callWasAccepted(call)
          ? "call:cancel"
          : "call:end";
    state.socket.emit(event, { callId: call.id, reason: "completed" });
  }
  const reason =
    call.role === "setup"
      ? "cancelled"
      : call.role === "incoming"
        ? "declined"
        : call.role === "caller" && !callWasAccepted(call)
          ? "cancelled"
          : "completed";
  showCallFinished(call.id, "Call ended.", reason);
}
async function openConversation(id) {
  const c = state.conversations.find((x) => Number(x.id) === Number(id));
  if (!c) return;
  const previousId = state.activeId;
  if (previousId && Number(previousId) !== Number(id)) await persistDraft(previousId);
  stopTypingSignal();
  state.typingUsers.clear();
  for (const timer of state.typingTimers.values()) clearTimeout(timer);
  state.typingTimers.clear();
  renderTypingIndicator();
  state.activeId = id;
  applyConversationAppearance();
  syncOnboardingCard();
  state.unread.delete(Number(id));
  renderConversations();
  if ($("#moon-thread-dialog")?.open) $("#moon-thread-dialog").close();
  if ($("#constellation-dialog")?.open) $("#constellation-dialog").close();
  state.moonTarget = null;
  $("#open-decisions").classList.toggle("hidden", c.type !== "group");
  $("#open-constellation").classList.toggle("hidden", c.type !== "group");
  $("#mention-help").classList.toggle("hidden", c.type !== "group");
  $("#open-group-management").classList.toggle("hidden", c.type !== "group");
  $("#new-poll").classList.remove("hidden");
  $("#new-event").classList.remove("hidden");
  publishServiceWorkerClientState();
  $("#safety-numbers-button").classList.remove("hidden");
  state.messageRows.clear();
  state.messageByKey.clear();
  state.pendingMessageOps.clear();
  clearReplyTarget();
  hideMentionSuggestions();
  $("#message-input").value = "";
  updateTransliterationSuggestion();
  $("#message-send-status").textContent = "";
  $("#message-send-status").classList.add("hidden");
  const draftToken = ++state.draftLoadToken;
  $("#app-screen").classList.add("chat-open");
  $("#chat-avatar").textContent = c.type === "group" ? "#" : initials(convName(c));
  document.querySelectorAll('[data-mobile-action="chats"]').forEach((button) => {
    button.classList.add("active");
    button.setAttribute("aria-current", "page");
  });
  $("#welcome").classList.add("hidden");
  $("#messages").classList.remove("hidden");
  $("#composer").classList.remove("hidden");
  $("#chat-title").textContent = convName(c);
  updateSubtitle();
  updateCallAvailability(c);
  // orbit-e2ee-v1: determine this conversation's encryption status before
  // rendering, so sends decide correctly between ciphertext and legacy text.
  refreshConversationEncryption(id, { silent: true })
    .then(() => {
      loadDraft(id, draftToken);
      readMessageOutbox(id)
        .then((messages) => {
          if (Number(state.activeId) === Number(id) && messages.length) {
            showMessageSendStatus(
              `${messages.length} encrypted item${messages.length === 1 ? "" : "s"} queued on this device.`
            );
          }
        })
        .catch(() => {});
      flushMessageOutbox(id);
    })
    .catch(() => {});
  $("#messages").innerHTML = "";
  $("#messages").setAttribute("aria-live", "off");
  state.activeHasMore = false;
  state.activeNextBefore = null;
  $("#messages").append(
    (() => {
      const p = document.createElement("p");
      p.className = "muted tiny";
      p.textContent = "Loading messages…";
      return p;
    })()
  );
  try {
    joinActiveConversation();
    const data = await api(`/api/conversations/${id}/messages`);
    if (Number(state.activeId) !== Number(id)) return;
    $("#messages").innerHTML = "";
    state.activeHasMore = Boolean(data.hasMore);
    state.activeNextBefore = data.nextBefore;
    data.messages.forEach(appendMessage);
    renderOlderButton();
    $("#messages").setAttribute("aria-live", "polite");
    scrollMessages();
    if (state.receiptsEnabled && document.visibilityState === "visible") {
      sendReceipts(
        data.messages.filter(
          (message) =>
            Number(message.sender_id) !== Number(state.me.id) && String(message.body || "").startsWith("e2:v2:")
        ),
        "seen"
      );
    }
    if (state.socket?.connected) fillMessageGap(id);
  } catch (e) {
    if (Number(state.activeId) !== Number(id)) return;
    $("#messages").setAttribute("aria-live", "polite");
    $("#messages").textContent = e.message;
  }
}
// orbit-e2ee-v1: resolve how this conversation is currently encrypted and
// update the small status line under the composer.
async function refreshConversationEncryption(id, options = {}) {
  const conversationId = Number(id);
  try {
    if (!OrbitE2EE.isUnlocked()) throw Object.assign(new Error("locked"), { code: "locked" });
    const result = await OrbitE2EE.ensureConversationKeysBackfilled(conversationId);
    state.convMembers.set(conversationId, result.members || []);
    let status;
    if (result.keyRaw) {
      status = result.pendingKeys ? "awaiting-members" : "ready";
    } else if (result.status === "awaiting-rotation") {
      status = "awaiting-keys";
    } else if (result.status === "unavailable-for-me") {
      const members = result.members || [];
      const withKeys = members.filter((m) => m.public_key);
      if ((result.wrappedFor || []).length > 0) {
        // Other members already hold a wrap. Never create a second,
        // conflicting conversation key; wait for a key holder to backfill us.
        status = "missing-key";
      } else if (members.length && withKeys.length === members.length) {
        // Brand-new or legacy conversation with no keys at all: roll one.
        const init = await OrbitE2EE.initialiseConversationEncryption(conversationId);
        status = init.status;
      } else {
        status = "awaiting-keys";
      }
    } else {
      status = "awaiting-keys";
    }
    state.convKeyStatus.set(conversationId, status);
  } catch (error) {
    state.convKeyStatus.set(conversationId, error.code === "locked" ? "locked" : "failed");
  }
  renderE2EEBanner();
  const status = state.convKeyStatus.get(conversationId);
  if (status === "ready" || status === "awaiting-members") retryPendingDecrypts();
  return status;
}
function renderE2EEBanner() {
  const host = $("#e2ee-status");
  const status = state.activeId ? state.convKeyStatus.get(Number(state.activeId)) : null;
  const profiles = {
    ready: { text: "🔒 End-to-end encrypted on your device.", tone: "ok" },
    "awaiting-members": {
      text: "🔒 Encrypted. Waiting for every member to enable their keys before they can read new messages.",
      tone: "warn",
    },
    "awaiting-keys": {
      text: "Encryption is not ready for every member yet. Messages require your explicit confirmation before being sent unencrypted.",
      tone: "warn",
    },
    "missing-key": {
      text: "🔒 This conversation is encrypted. Waiting for a member who holds the key to share it with you.",
      tone: "warn",
    },
    locked: { text: "🔐 Encryption is locked on this device. Click to unlock with your password.", tone: "locked" },
    failed: {
      text: "Could not set up encryption for this conversation. Messages require explicit confirmation before being sent unencrypted.",
      tone: "warn",
    },
  };
  if (!status || status === "ready") {
    host.classList.add("hidden");
    host.className = "e2ee-status";
    host.onclick = null;
    return;
  }
  const profile = profiles[status];
  host.className = `e2ee-status tone-${profile.tone}`;
  host.textContent = profile.text;
  host.classList.remove("hidden");
  host.onclick = status === "locked" ? () => ensureE2EE() : null;
}
function retryPendingDecrypts() {
  for (const [messageId, meta] of state.pendingDecrypt) {
    const row = state.messageRows.get(Number(messageId));
    const record = row && state.messageByKey.get(messageKey(row));
    if (meta.version === 2 && row && record) decryptAndApplyMessage(row, record);
    else if (row && record) {
      const accessToken = state.draftLoadToken;
      OrbitE2EE.tryDecryptBody(
        meta.conversationId,
        meta.body,
        state.messageRows.get(Number(messageId))?.key_epoch
      ).then((result) => {
        if (
          !result.ok ||
          !OrbitE2EE.isUnlocked() ||
          accessToken !== state.draftLoadToken ||
          !record.element?.isConnected
        )
          return;
        state.pendingDecrypt.delete(messageId);
        record.text = result.text;
        record.ready = true;
        flushPendingMessageOperations(record);
        refreshMessageRecord(record);
      });
    }
  }
}
function joinActiveConversation() {
  if (!state.activeId || !state.socket?.connected) return;
  const conversationId = Number(state.activeId);
  state.socket.emit("join-conversation", state.activeId, (result) => {
    if (result?.error) console.warn("Could not join conversation:", result.error);
  });
  const conversation = state.conversations.find((item) => Number(item.id) === conversationId);
  if (conversation?.type === "group") loadHearthPresence(conversationId).catch(() => {});
}
async function loadHearthPresence(conversationId) {
  const id = Number(conversationId);
  const conversation = state.conversations.find((item) => Number(item.id) === id);
  if (conversation?.type !== "group") return;
  const result = await api(`/api/hearth/${id}`);
  const participants = Array.isArray(result.participants)
    ? result.participants
        .filter((person) => Number.isSafeInteger(Number(person.userId)) && typeof person.name === "string")
        .slice(0, 25)
        .map((person) => ({ userId: Number(person.userId), name: String(person.name).slice(0, 48) }))
    : [];
  state.hearthPresence.set(id, participants);
  if (Number(state.activeId) === id) updateSubtitle();
}
const messageGapLoads = new Map();
function fillMessageGap(conversationId) {
  const id = Number(conversationId);
  if (!Number.isInteger(id) || id < 1 || !state.socket?.connected) return Promise.resolve();
  if (messageGapLoads.has(id)) return messageGapLoads.get(id);
  const pending = (async () => {
    let cursor = 0;
    for (const messageId of state.messageRows.keys()) cursor = Math.max(cursor, Number(messageId) || 0);
    const box = $("#messages");
    const wasNearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
    let addedMessages = false;
    try {
      while (Number(state.activeId) === id && state.socket?.connected) {
        const data = await api("/api/conversations/" + id + "/messages?after=" + cursor);
        if (Number(state.activeId) !== id || !Array.isArray(data.messages)) return;
        data.messages.forEach((message) => {
          if (Number(message.id) > cursor) {
            appendMessage(message);
            addedMessages = true;
          }
        });
        if (state.receiptsEnabled && document.visibilityState === "visible") {
          sendReceipts(
            data.messages.filter(
              (message) =>
                Number(message.sender_id) !== Number(state.me.id) && String(message.body || "").startsWith("e2:v2:")
            ),
            "seen"
          );
        }
        if (!data.hasMore) break;
        const nextCursor = Number(data.nextAfter);
        if (!Number.isSafeInteger(nextCursor) || nextCursor <= cursor) break;
        cursor = nextCursor;
      }
      if (addedMessages && wasNearBottom) scrollMessages();
    } catch (error) {
      console.warn("New messages are still syncing:", error.message);
    }
  })().finally(() => messageGapLoads.delete(id));
  messageGapLoads.set(id, pending);
  return pending;
}
function updateSubtitle() {
  const c = state.conversations.find((x) => Number(x.id) === Number(state.activeId));
  if (!c) return;
  if (c.type === "group") {
    const participants = state.hearthPresence.get(Number(c.id)) || [];
    const names = participants.map((person) => person.name).filter(Boolean);
    const presence =
      names.length === 1
        ? `${names[0]} is in Hearth`
        : names.length === 2
          ? `${names[0]} and ${names[1]} are in Hearth`
          : names.length > 2
            ? `${names[0]}, ${names[1]} and ${names.length - 2} more are in Hearth`
            : "";
    $("#chat-subtitle").textContent = presence || "Group conversation";
  } else {
    const u = state.users.find((x) => x.username === c.other_user);
    $("#chat-subtitle").textContent = u && state.online.has(Number(u.id)) ? "Online now" : "Private conversation";
  }
}
function messageOutboxStorageKey(conversationId, userId = state.me?.id) {
  return `orbit:outbox:v1:${Number(userId)}:${Number(conversationId)}`;
}
function messageOutboxLockKey(conversationId, userId) {
  return `${Number(userId)}:${Number(conversationId)}`;
}
function withMessageOutboxLock(conversationId, userId, action) {
  const lockKey = messageOutboxLockKey(conversationId, userId);
  const previous = state.outboxLocks.get(lockKey) || Promise.resolve();
  const current = previous.catch(() => {}).then(action);
  state.outboxLocks.set(lockKey, current);
  return current.finally(() => {
    if (state.outboxLocks.get(lockKey) === current) state.outboxLocks.delete(lockKey);
  });
}
async function readMessageOutboxUnlocked(conversationId, userId) {
  const ciphertext = localStorage.getItem(messageOutboxStorageKey(conversationId, userId));
  if (!ciphertext) return [];
  if (!OrbitE2EE.isUnlocked() || Number(state.me?.id) !== Number(userId)) {
    throw new Error("Unlock this account to open its encrypted outbox.");
  }
  const data = await OrbitE2EE.decryptLocalData(conversationId, ciphertext);
  if (data?.version !== 1 || !OrbitMessageCore.isValidOutbox(data.messages)) {
    throw new Error("The encrypted outbox could not be validated.");
  }
  return data.messages;
}
async function writeMessageOutboxUnlocked(conversationId, userId, messages) {
  const key = messageOutboxStorageKey(conversationId, userId);
  if (!messages.length) {
    localStorage.removeItem(key);
    return;
  }
  if (!OrbitE2EE.isUnlocked() || Number(state.me?.id) !== Number(userId)) {
    throw new Error("Unlock this account to update its encrypted outbox.");
  }
  const ciphertext = await OrbitE2EE.encryptLocalData(conversationId, { version: 1, messages });
  if (!OrbitE2EE.isUnlocked() || Number(state.me?.id) !== Number(userId)) {
    throw new Error("The account changed before its encrypted outbox could be saved.");
  }
  localStorage.setItem(key, ciphertext);
}
async function readMessageOutbox(conversationId, userId = Number(state.me?.id)) {
  return withMessageOutboxLock(conversationId, userId, () => readMessageOutboxUnlocked(conversationId, userId));
}
async function enqueueMessageOutbox(conversationId, body, clientMessageId, notificationKind = null, keyEpoch = 0) {
  const userId = Number(state.me?.id);
  return withMessageOutboxLock(conversationId, userId, async () => {
    const messages = await readMessageOutboxUnlocked(conversationId, userId);
    const outboxItem = { clientMessageId, body, queuedAt: Date.now(), keyEpoch: Number(keyEpoch) || 0 };
    if (notificationKind === "knock") outboxItem.notificationKind = "knock";
    const result = OrbitMessageCore.addOutboxMessage(messages, outboxItem);
    if (!result.ok) throw new Error(result.error);
    await writeMessageOutboxUnlocked(conversationId, userId, result.items);
    return result;
  });
}
async function removeMessageOutboxItem(conversationId, clientMessageId, userId = Number(state.me?.id)) {
  return withMessageOutboxLock(conversationId, userId, async () => {
    const messages = await readMessageOutboxUnlocked(conversationId, userId);
    await writeMessageOutboxUnlocked(
      conversationId,
      userId,
      OrbitMessageCore.removeOutboxMessage(messages, clientMessageId)
    );
  });
}
function showMessageSendStatus(text, autoHide = false) {
  const status = $("#message-send-status");
  if (!status) return;
  clearTimeout(state.outboxStatusTimer);
  status.textContent = text;
  status.classList.remove("hidden");
  if (autoHide) {
    state.outboxStatusTimer = setTimeout(() => status.classList.add("hidden"), 5000);
  }
}
async function queueSocketMessage(conversationId, body, clientMessageId, notificationKind = null, keyEpoch = 0) {
  if (!String(body || "").startsWith("e2:v2:") || !clientMessageId) {
    throw new Error("This message cannot be queued without end-to-end encryption.");
  }
  await enqueueMessageOutbox(conversationId, body, clientMessageId, notificationKind, keyEpoch);
  if (Number(state.activeId) === Number(conversationId)) {
    showMessageSendStatus("Encrypted message queued on this device. It will send when you reconnect.");
  }
  return { ok: true, queued: true, clientMessageId };
}
function flushMessageOutboxes() {
  if (!state.socket?.connected || !OrbitE2EE.isUnlocked()) return;
  for (const conversation of state.conversations) flushMessageOutbox(conversation.id);
}
function flushMessageOutbox(conversationId) {
  const id = Number(conversationId);
  const userId = Number(state.me?.id);
  if (
    !Number.isInteger(id) ||
    id < 1 ||
    !Number.isInteger(userId) ||
    !state.socket?.connected ||
    !OrbitE2EE.isUnlocked()
  )
    return Promise.resolve();
  const flushKey = messageOutboxLockKey(id, userId);
  if (state.outboxFlushes.has(flushKey)) return state.outboxFlushes.get(flushKey);
  const task = (async () => {
    let status = state.convKeyStatus.get(id);
    if (!["ready", "awaiting-members"].includes(status))
      status = await refreshConversationEncryption(id, { silent: true });
    if (!["ready", "awaiting-members"].includes(status)) return;
    let sent = 0;
    let lastUndo = null;
    while (Number(state.me?.id) === userId && state.socket?.connected && OrbitE2EE.isUnlocked()) {
      const messages = await readMessageOutbox(id, userId);
      const next = messages[0];
      if (!next) break;
      const result = await sendSocketMessage(id, next.body, next.clientMessageId, {
        notificationKind: next.notificationKind,
        keyEpoch: next.keyEpoch ?? OrbitCrypto.readMessageEnvelopeEpoch(next.body),
      });
      if (result?.queued) break;
      await removeMessageOutboxItem(id, next.clientMessageId, userId);
      sent++;
      if (result.undoUntil) lastUndo = { id: result.id, undoUntil: result.undoUntil };
    }
    if (sent && Number(state.activeId) === id) {
      showMessageSendStatus(`${sent} queued message${sent === 1 ? "" : "s"} sent.`, true);
    }
    if (lastUndo && Number(state.activeId) === id) showUndoNotice(lastUndo.id, lastUndo.undoUntil);
  })()
    .catch((error) => {
      if (Number(state.activeId) === id) {
        showMessageSendStatus(
          `A queued message remains encrypted on this device: ${error.message || "delivery failed"}.`
        );
      }
    })
    .finally(() => state.outboxFlushes.delete(flushKey));
  state.outboxFlushes.set(flushKey, task);
  return task;
}
function draftStorageKey(conversationId) {
  return `orbit:draft:v1:${state.me?.id}:${Number(conversationId)}`;
}
async function persistDraft(conversationId) {
  if (!state.me || !conversationId || !OrbitE2EE.isUnlocked()) return;
  const userId = Number(state.me.id);
  const status = state.convKeyStatus.get(Number(conversationId));
  if (status && !["ready", "awaiting-members"].includes(status)) return;
  const key = draftStorageKey(conversationId);
  const active = Number(state.activeId) === Number(conversationId);
  const text = active ? $("#message-input").value : "";
  const reply = active ? state.replyTarget : null;
  const version = (state.draftVersions.get(key) || 0) + 1;
  state.draftVersions.set(key, version);
  try {
    if (!text && !reply) {
      localStorage.removeItem(key);
      return;
    }
    const ciphertext = await OrbitE2EE.encryptDraft(conversationId, { text, reply });
    if (state.draftVersions.get(key) === version && OrbitE2EE.isUnlocked() && Number(state.me?.id) === userId) {
      localStorage.setItem(key, ciphertext);
    }
  } catch (error) {
    console.warn("Encrypted draft was not saved:", error.message);
  }
}
async function loadDraft(conversationId, token = state.draftLoadToken) {
  if (
    !state.me ||
    !OrbitE2EE.isUnlocked() ||
    token !== state.draftLoadToken ||
    Number(state.activeId) !== Number(conversationId)
  )
    return;
  const key = draftStorageKey(conversationId);
  const userId = Number(state.me.id);
  const ciphertext = localStorage.getItem(key);
  if (!ciphertext) return;
  try {
    const draft = await OrbitE2EE.decryptDraft(conversationId, ciphertext);
    if (
      OrbitE2EE.isUnlocked() &&
      Number(state.me?.id) === userId &&
      token === state.draftLoadToken &&
      Number(state.activeId) === Number(conversationId) &&
      !$("#message-input").value
    ) {
      $("#message-input").value = draft.text;
      if (draft.reply && typeof draft.reply.ref === "string") showReplyContext(draft.reply);
    }
  } catch (error) {
    console.warn("This encrypted local draft could not be opened:", error.message);
  }
}
function clearDraft(conversationId) {
  clearTimeout(state.draftTimers.get(Number(conversationId)));
  state.draftTimers.delete(Number(conversationId));
  const key = draftStorageKey(conversationId);
  state.draftVersions.set(key, (state.draftVersions.get(key) || 0) + 1);
  try {
    localStorage.removeItem(key);
  } catch {}
}
function messageKey(m) {
  return m.client_message_id || `legacy:${m.id}`;
}
function pulseFiredKey() {
  return `orbit:pulse-fired:v1:${state.me?.id}`;
}
function pulseScheduledKey() {
  return `orbit:pulse-scheduled:v1:${state.me?.id}`;
}
function readFiredPulseReminders() {
  try {
    const value = JSON.parse(localStorage.getItem(pulseFiredKey()) || "{}");
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}
function writeFiredPulseReminders(value) {
  const entries = Object.entries(value).slice(-100);
  try {
    localStorage.setItem(pulseFiredKey(), JSON.stringify(Object.fromEntries(entries)));
  } catch {}
}
function writeScheduledPulseReminders() {
  const items = [...state.pulseReminders.values()].map(({ key, conversationId, dueAt, label }) => ({
    key,
    conversationId,
    dueAt,
    label,
  }));
  try {
    localStorage.setItem(pulseScheduledKey(), JSON.stringify(items.slice(-100)));
  } catch {}
}
function loadScheduledPulseReminders() {
  try {
    const items = JSON.parse(localStorage.getItem(pulseScheduledKey()) || "[]");
    if (!Array.isArray(items)) return;
    for (const item of items.slice(-100)) {
      schedulePulseReminder(item.key, item.conversationId, item.dueAt, item.label);
    }
  } catch {}
}
function renderPulseReminders() {
  const host = $("#pulse-reminders");
  if (!host) return;
  const due = [...state.pulseReminders.values()].filter((item) => item.fired);
  host.replaceChildren();
  for (const item of due) {
    const row = document.createElement("article");
    row.className = "pulse-reminder";
    const message = document.createElement("p");
    message.textContent = item.label;
    const actions = document.createElement("div");
    actions.className = "pulse-reminder-actions";
    const open = document.createElement("button");
    open.type = "button";
    open.className = "secondary";
    open.textContent = "Open chat";
    open.addEventListener("click", () => openConversation(item.conversationId));
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.className = "text-button";
    dismiss.textContent = "Dismiss";
    dismiss.addEventListener("click", () => {
      const fired = readFiredPulseReminders();
      delete fired[item.key];
      writeFiredPulseReminders(fired);
      clearTimeout(item.timer);
      state.pulseReminders.delete(item.key);
      writeScheduledPulseReminders();
      renderPulseReminders();
    });
    actions.append(open, dismiss);
    row.append(message, actions);
    host.append(row);
  }
  host.classList.toggle("hidden", due.length === 0);
}
function firePulseReminder(item, notify = true) {
  item.timer = null;
  item.fired = true;
  const fired = readFiredPulseReminders();
  fired[item.key] = Date.now();
  writeFiredPulseReminders(fired);
  renderPulseReminders();
  if (notify && document.visibilityState !== "visible" && window.Notification?.permission === "granted") {
    const registration = state.serviceWorkerRegistration;
    registration
      ?.showNotification("Orbit reminder", {
        body: "A reply reminder is due.",
        icon: "/orbit-icon.svg",
        tag: `orbit-reminder-${item.key}`,
        data: { conversationId: item.conversationId },
      })
      .catch(() => {});
  }
}
function schedulePulseReminder(key, conversationId, dueAt, label) {
  const id = String(key);
  const due = Number(dueAt);
  if (
    !Number.isSafeInteger(due) ||
    due <= 0 ||
    due > Date.now() + 366 * 24 * 60 * 60 * 1000 ||
    !Number.isInteger(Number(conversationId))
  )
    return;
  const old = state.pulseReminders.get(id);
  if (old) clearTimeout(old.timer);
  const item = {
    key: id,
    conversationId: Number(conversationId),
    dueAt: due,
    label: String(label),
    timer: null,
    fired: false,
  };
  state.pulseReminders.set(id, item);
  writeScheduledPulseReminders();
  const wasFired = Object.hasOwn(readFiredPulseReminders(), id);
  if (wasFired) {
    item.fired = true;
    renderPulseReminders();
    return;
  }
  const arm = () => {
    const remaining = due - Date.now();
    if (remaining <= 0) return firePulseReminder(item);
    item.timer = setTimeout(arm, Math.min(remaining, 2_147_000_000));
  };
  arm();
}
function scheduleMessageExpiry(record, expiresAt) {
  const due = Number(expiresAt);
  if (!Number.isSafeInteger(due) || due <= 0) return;
  record.expiresAt = due;
  const key = record.key;
  const oldTimer = state.messageExpiryTimers.get(key);
  if (oldTimer) clearTimeout(oldTimer);
  const expire = () => {
    const remaining = due - Date.now();
    if (remaining > 0) {
      state.messageExpiryTimers.set(key, setTimeout(expire, Math.min(remaining, 2_147_000_000)));
      return;
    }
    state.messageExpiryTimers.delete(key);
    record.expired = true;
    record.text = "";
    record.quote = null;
    record.quoteAuthor = "";
    record.intent = null;
    record.intentDueAt = null;
    record.knockReason = "";
    record.knockReplyText = "";
    record.history.length = 0;
    record.reactions.clear();
    record.receipts.clear();
    refreshMessageRecord(record);
  };
  expire();
}
function getMessageRecord(m) {
  const key = messageKey(m);
  if (state.messageByKey.has(key)) return state.messageByKey.get(key);
  const record = {
    key,
    row: m,
    envelope: null,
    text: "",
    quote: null,
    quoteAuthor: "",
    history: [],
    reactions: new Map(),
    receipts: new Map(),
    deleted: Boolean(m.deleted_at),
    expired: false,
    ready: false,
    element: null,
    intent: null,
    intentDueAt: null,
    expiresAt: null,
    knockReason: "",
    knockAnswered: false,
    knockReplyText: "",
    loopSuggestion: null,
    loopCompleted: false,
    loopCompletedBy: "",
    decisionSource: "",
    moonCreate: false,
    moonReply: false,
    moonId: "",
    moonTitle: "",
    moonParentRef: "",
    constellationAction: "",
    constellationKind: "",
    constellationSourceRef: "",
    poll: null,
    pollVotes: new Map(),
    event: null,
    eventRsvps: new Map(),
    eventLocationTimer: null,
    pendingOperations: [],
  };
  state.messageByKey.set(key, record);
  record.pendingOperations = state.pendingMessageOps.get(key) || [];
  state.pendingMessageOps.delete(key);
  return record;
}
function flushPendingMessageOperations(record) {
  if (!record.ready || record.deleted || !record.pendingOperations.length) return;
  const pending = record.pendingOperations.splice(0);
  pending.forEach((operation) => applyMessageOperation(operation));
}
function buildMessage(m) {
  state.messageRows.set(Number(m.id), m);
  const mine = Number(m.sender_id) === Number(state.me.id);
  const record = getMessageRecord(m);
  const wrap = document.createElement("article");
  wrap.className = `message ${mine ? "mine" : ""}`;
  wrap.id = `message-${m.id}`;
  wrap.dataset.messageKey = record.key;
  const meta = document.createElement("div");
  meta.className = "message-meta";
  const dt = m.created_at ? new Date(m.created_at.replace(" ", "T") + "Z") : new Date();
  const label = document.createElement("span");
  label.textContent = `${mine ? "You" : groupMemberName(m.conversation_id, m.sender_id)} · ${dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  meta.append(label);
  if (mine && m.body?.startsWith?.(OrbitCrypto?.BODY_V2_PREFIX || "e2:v2:")) {
    const status = document.createElement("span");
    status.className = "message-status";
    status.textContent = "Sent";
    status.setAttribute("aria-label", "Message sent");
    meta.append(status);
  }
  const bubble = document.createElement("div");
  bubble.className = "bubble";
  const content = document.createElement("div");
  content.className = "bubble-content";
  content.dir = state.delight.direction === "auto" ? "auto" : state.delight.direction;
  bubble.append(content);
  if (m.deleted_at) {
    record.deleted = true;
    record.ready = true;
    record.pendingOperations.length = 0;
    state.pendingMessageOps.delete(record.key);
    content.textContent = "This message was deleted.";
  } else buildMessageBody(content, m, record);
  if (m.attachment && m.attachment.status) buildE2eeAttachmentSync(bubble, m);
  else if (m.attachment_id && !m.attachment) buildLegacyAttachment(bubble, m, meta);
  const history = document.createElement("details");
  history.className = "message-edit-history hidden";
  const reactions = document.createElement("div");
  reactions.className = "message-reactions";
  bubble.append(history, reactions);
  const actions = buildMessageActions(record);
  wrap.append(meta, bubble, actions);
  record.element = wrap;
  refreshMessageRecord(record);
  return wrap;
}
// e2:v1 and authorized legacy plaintext remain readable alongside e2:v2.
function buildMessageBody(content, m, record) {
  if (!m.body) return;
  const body = String(m.body);
  if (body.startsWith(OrbitCrypto?.BODY_V2_PREFIX || "e2:v2:")) {
    showEncryptedPlaceholder(content, "🔒 Encrypted message — unlocking…");
    state.pendingDecrypt.set(m.id, { conversationId: m.conversation_id, body, version: 2 });
    decryptAndApplyMessage(m, record);
  } else if (body.startsWith(OrbitCrypto?.BODY_PREFIX || "e2:v1:")) {
    showEncryptedPlaceholder(content, "🔒 Encrypted message — unlocking…");
    state.pendingDecrypt.set(m.id, { conversationId: m.conversation_id, body, version: 1 });
    const accessToken = state.draftLoadToken;
    OrbitE2EE.tryDecryptBody(m.conversation_id, body, m.key_epoch).then((result) => {
      if (!result.ok || !OrbitE2EE.isUnlocked() || accessToken !== state.draftLoadToken || !record.element?.isConnected)
        return;
      state.pendingDecrypt.delete(m.id);
      record.text = result.text;
      record.ready = true;
      refreshMessageRecord(record);
      flushPendingMessageOperations(record);
    });
  } else {
    record.text = body;
    record.ready = true;
    flushPendingMessageOperations(record);
    refreshMessageRecord(record);
  }
}
function showEncryptedPlaceholder(content, text) {
  content.textContent = "";
  const pending = document.createElement("div");
  pending.className = "e2ee-pending";
  pending.textContent = text;
  content.append(pending);
}
async function decryptAndApplyMessage(m, record) {
  const accessToken = state.draftLoadToken;
  const result = await OrbitE2EE.tryDecryptEnvelope(
    m.conversation_id,
    m.body,
    m.sender_id,
    m.signature_public_key,
    m.client_message_id,
    m.key_epoch
  );
  if (!OrbitE2EE.isUnlocked() || accessToken !== state.draftLoadToken || !record.element?.isConnected) return;
  if (!result.ok) {
    const pending = record.element.querySelector(".e2ee-pending");
    if (pending)
      pending.textContent = OrbitE2EE.isUnlocked()
        ? "🔒 Could not verify this encrypted message. Its contents are hidden."
        : "🔒 Encrypted message — unlock encryption to read it.";
    return;
  }
  state.pendingDecrypt.delete(m.id);
  record.envelope = result.envelope;
  record.ready = true;
  if (["react", "edit", "delete", "receipt", "vote"].includes(result.envelope.t)) {
    if (result.envelope.t === "vote") applyCollaborationVote({ row: m, envelope: result.envelope });
    else {
      applyMessageOperation({ row: m, envelope: result.envelope });
      applyLocalSearchOperation({ row: m, envelope: result.envelope });
    }
    record.element.classList.add("message-operation");
    record.element.setAttribute("aria-hidden", "true");
  } else if (["text", "reply", "intent"].includes(result.envelope.t)) {
    const body =
      typeof result.envelope.body === "object" && result.envelope.body !== null
        ? result.envelope.body
        : { text: result.envelope.body };
    record.text = String(body.text || "");
    record.loopCreated =
      state.loopCreatedRefs.has(Number(m.conversation_id) + ":" + record.key) ||
      [...state.localSearchRecords.values()].some(
        (item) =>
          Number(item.conversationId) === Number(m.conversation_id) &&
          item.type === "loop" &&
          item.sourceRef === record.key
      );
    record.loopSuggestion = record.expired || record.loopCreated ? null : OrbitLocalSearch.loopSuggestion(record.text);
    if (result.envelope.t === "reply") {
      record.quote = String(body.quote || "");
      record.quoteAuthor = String(body.quoteAuthor || "Message");
    }
    record.intent = ["no-reply", "reply-free", "need-answer", "fyi"].includes(body.intent) ? body.intent : null;
    record.intentDueAt =
      record.intent === "need-answer" && Number.isSafeInteger(Number(body.dueAt)) ? Number(body.dueAt) : null;
    if (Number.isSafeInteger(Number(body.expiresAt)) && Number(body.expiresAt) > 0)
      scheduleMessageExpiry(record, Number(body.expiresAt));
    const conversation = state.conversations.find((item) => Number(item.id) === Number(m.conversation_id));
    if (!record.expired && Number(m.sender_id) !== Number(state.me.id) && record.intentDueAt) {
      schedulePulseReminder(
        record.key,
        m.conversation_id,
        record.intentDueAt,
        `A reply from ${m.username || "your contact"} is due.`
      );
    }
    if (!record.expired && Number(m.sender_id) !== Number(state.me.id) && Number.isSafeInteger(Number(body.remindAt))) {
      schedulePulseReminder(
        `knock-followup:${record.key}`,
        m.conversation_id,
        Number(body.remindAt),
        `A check-in in ${convName(conversation || { type: "dm" })} is due.`
      );
    }
    if (result.envelope.t === "reply" && result.envelope.ref) {
      const target = state.messageByKey.get(result.envelope.ref);
      if (target?.envelope?.t === "knock") {
        target.knockAnswered = true;
        target.knockReplyText = record.text;
        refreshMessageRecord(target);
      }
    }
  } else if (result.envelope.t === "decision") {
    const body = result.envelope.body && typeof result.envelope.body === "object" ? result.envelope.body : {};
    record.text = String(body.summary || body.text || "Decision marked");
    record.decisionSource = result.envelope.ref || "";
    if (record.decisionSource) state.decisionMarkers.add(Number(m.conversation_id) + ":" + record.decisionSource);
  } else if (result.envelope.t === "constellation") {
    const body = result.envelope.body && typeof result.envelope.body === "object" ? result.envelope.body : {};
    const action = body.action === "remove" ? "remove" : body.action === "pin" ? "pin" : "";
    const sourceRef = typeof body.sourceRef === "string" ? body.sourceRef.slice(0, 120) : "";
    if (action && sourceRef) {
      record.constellationAction = action;
      record.constellationKind = String(body.kind || "message").slice(0, 24);
      record.constellationSourceRef = sourceRef;
      record.text = String(body.label || "Pinned item").slice(0, 400);
      record.element.classList.add("message-operation");
      record.element.setAttribute("aria-hidden", "true");
    }
  } else if (result.envelope.t === "loop") {
    const body = result.envelope.body && typeof result.envelope.body === "object" ? result.envelope.body : {};
    record.loopCompletion = body.action === "complete";
    record.loopText = String(body.text || body.label || "Follow-up");
    record.text = record.loopText;
    if (record.loopCompletion) {
      record.loopSourceRef = result.envelope.ref || "";
      applyLoopCompletion({ row: m, envelope: result.envelope });
      record.element.classList.add("message-operation");
      record.element.setAttribute("aria-hidden", "true");
    } else {
      record.loopSourceRef = String(body.sourceMessageKey || result.envelope.ref || "");
      record.loopAssigneeId = Number(body.assigneeId) || null;
      record.loopDueAt = Number.isSafeInteger(Number(body.dueAt)) ? Number(body.dueAt) : null;
      record.loopCompleted = false;
      if (record.loopSourceRef) {
        const sourceKey = Number(m.conversation_id) + ":" + record.loopSourceRef;
        state.loopCreatedRefs.add(sourceKey);
        const source = state.messageByKey.get(record.loopSourceRef);
        if (source) {
          source.loopCreated = true;
          source.loopSuggestion = null;
          refreshMessageRecord(source);
        }
      }
      applyPendingLoopUpdates(record);
    }
  } else if (result.envelope.t === "poll") {
    record.poll = OrbitCollaborationCore.normalizePoll(result.envelope.body);
    record.text = record.poll?.question || "This poll could not be read.";
    applyPendingCollaborationVotes(record);
  } else if (result.envelope.t === "event") {
    record.event = OrbitCollaborationCore.normalizeEvent(result.envelope.body);
    record.text = record.event?.title || "This event could not be read.";
    applyPendingCollaborationVotes(record);
  } else if (result.envelope.t === "moon") {
    applyMoonMessage(record);
    if (record.moonReply) {
      record.element.classList.add("message-operation");
      record.element.setAttribute("aria-hidden", "true");
    }
  } else if (result.envelope.t === "knock") {
    const body = result.envelope.body;
    if (body && typeof body === "object" && body.kind === "reply") {
      record.knockReplyText = String(body.text || "A reply was sent.");
    } else {
      record.knockReason = String(body?.reason || "").slice(0, 200);
    }
  } else if (result.envelope.t === "call") {
    const body = result.envelope.body && typeof result.envelope.body === "object" ? result.envelope.body : {};
    if (body.state === "missed" && ["audio", "video"].includes(body.mode)) {
      record.callState = "missed";
      record.callMode = body.mode;
      record.text = `Missed ${body.mode === "video" ? "video" : "voice"} call`;
    } else if (body.state === "follow-up" && ["audio", "video"].includes(body.mode)) {
      record.callState = "follow-up";
      record.callMode = body.mode;
      record.text = String(body.text || "Call follow-up").slice(0, 500);
    } else record.text = "Call event";
  } else {
    record.text = "This encrypted message type (" + result.envelope.t + ") is not supported in this version yet.";
  }
  syncKnockReplyState(record);
  if (!record.element.classList.contains("message-operation")) flushPendingMessageOperations(record);
  refreshMessageRecord(record);
  if (
    !record.element.classList.contains("message-operation") &&
    canSendReceiptForMessage(m) &&
    Number(m.sender_id) !== Number(state.me.id)
  ) {
    sendReceipt(
      m,
      document.visibilityState === "visible" && Number(state.activeId) === Number(m.conversation_id)
        ? "seen"
        : "delivered"
    );
  }
}
function syncKnockReplyState(record) {
  if (record.envelope?.t === "reply" && record.envelope.ref) {
    const target = state.messageByKey.get(record.envelope.ref);
    if (target?.envelope?.t === "knock") {
      target.knockAnswered = true;
      target.knockReplyText = record.text;
      refreshMessageRecord(target);
    }
  } else if (record.envelope?.t === "knock") {
    for (const candidate of state.messageByKey.values()) {
      if (candidate.envelope?.t === "reply" && candidate.envelope.ref === record.key) {
        record.knockAnswered = true;
        record.knockReplyText = candidate.text;
        break;
      }
    }
  }
}
function moonMapKey(conversationId, moonId) {
  return Number(conversationId) + ":" + String(moonId);
}
function applyMoonMessage(record) {
  const envelope = record?.envelope;
  const body = envelope?.body && typeof envelope.body === "object" ? envelope.body : {};
  if (envelope?.t !== "moon") return false;
  const conversationId = Number(record.row.conversation_id);
  if (body.action === "create") {
    const moonId = String(record.key);
    const key = moonMapKey(conversationId, moonId);
    const prior = state.moons.get(key);
    record.moonCreate = true;
    record.moonId = moonId;
    record.moonTitle =
      String(body.title || "Moon")
        .trim()
        .slice(0, 80) || "Moon";
    record.moonParentRef = String(body.parentMessageKey || envelope.ref || "");
    record.text = record.moonTitle;
    state.moons.set(key, {
      id: moonId,
      conversationId,
      title: record.moonTitle,
      parentRef: record.moonParentRef,
      parentText: String(body.parentText || ""),
      createdBy: Number(record.row.sender_id),
      createdAt: record.row.created_at,
      entries: prior?.entries || new Map(),
      descriptor: record,
    });
  } else if (body.action === "reply" && typeof envelope.ref === "string") {
    const moonId = String(envelope.ref);
    const key = moonMapKey(conversationId, moonId);
    const thread = state.moons.get(key) || {
      id: moonId,
      conversationId,
      title: "Moon",
      parentRef: "",
      parentText: "",
      createdBy: 0,
      createdAt: "",
      entries: new Map(),
      descriptor: null,
    };
    record.moonReply = true;
    record.moonId = moonId;
    record.text = String(body.text || "").slice(0, 4000);
    thread.entries.set(String(record.key), {
      messageKey: String(record.key),
      messageId: Number(record.row.id),
      senderId: Number(record.row.sender_id),
      username: String(record.row.username || "Someone"),
      createdAt: record.row.created_at,
      text: record.text,
    });
    state.moons.set(key, thread);
  } else return false;
  if (
    state.moonTarget?.conversationId === conversationId &&
    state.moonTarget?.moonId === (record.moonCreate ? record.key : record.moonId)
  )
    renderMoonThread();
  return true;
}
function renderMoonThread() {
  const target = state.moonTarget;
  if (!target) return;
  const thread = target.moonId ? state.moons.get(moonMapKey(target.conversationId, target.moonId)) : null;
  if (thread) $("#moon-thread-title").textContent = thread.title;
  const list = $("#moon-thread-list");
  list.replaceChildren();
  for (const entry of [...(thread?.entries.values() || [])].sort((a, b) => a.messageId - b.messageId)) {
    const item = document.createElement("article");
    item.className = "moon-thread-entry";
    item.setAttribute("role", "listitem");
    const author = document.createElement("strong");
    author.textContent = groupMemberName(target.conversationId, entry.senderId);
    const time = document.createElement("time");
    const timestamp = new Date(
      String(entry.createdAt || "").replace(" ", "T") + (String(entry.createdAt || "").includes("Z") ? "" : "Z")
    );
    time.dateTime = Number.isFinite(timestamp.getTime()) ? timestamp.toISOString() : "";
    time.textContent = Number.isFinite(timestamp.getTime()) ? timestamp.toLocaleString() : "";
    const text = document.createElement("p");
    text.textContent = entry.text;
    item.append(author, time, text);
    list.append(item);
  }
  list.scrollTop = list.scrollHeight;
}
function openMoonThread(record, moonId = "") {
  const conversationId = Number(record?.row?.conversation_id || state.activeId);
  if (!conversationId) return;
  const existingId = String(moonId || (record?.moonCreate ? record.key : ""));
  if (existingId) {
    const thread = state.moons.get(moonMapKey(conversationId, existingId));
    state.moonTarget = {
      conversationId,
      moonId: existingId,
      parentRef: thread?.parentRef || "",
      parentText: thread?.parentText || "",
    };
    $("#moon-thread-title").textContent = thread?.title || "Moon thread";
    $("#moon-create-form").classList.add("hidden");
    $("#moon-thread-list").classList.remove("hidden");
    $("#moon-reply-form").classList.remove("hidden");
    $("#moon-promote-open").classList.remove("hidden");
    $("#moon-promote-form").classList.add("hidden");
    const rootText =
      thread?.parentText ||
      state.messageByKey.get(thread?.parentRef)?.text ||
      "This branch stays attached to its original message.";
    $("#moon-thread-context").textContent = rootText;
    renderMoonThread();
    $("#moon-reply-text").value = "";
    $("#moon-reply-text").focus();
  } else {
    state.moonTarget = {
      conversationId,
      moonId: "",
      parentRef: String(record.key),
      parentText: String(record.text || ""),
    };
    $("#moon-thread-title").textContent = "Start a Moon";
    $("#moon-thread-context").textContent =
      `${groupMemberName(conversationId, record.row.sender_id)}: ${record.text || "Encrypted message"}`;
    $("#moon-create-form").classList.remove("hidden");
    $("#moon-thread-list").classList.add("hidden");
    $("#moon-thread-list").replaceChildren();
    $("#moon-reply-form").classList.add("hidden");
    $("#moon-promote-open").classList.add("hidden");
    $("#moon-promote-form").classList.add("hidden");
    $("#moon-create-name").value = "";
    $("#moon-create-name").focus();
  }
  $("#moon-thread-status").textContent = "";
  if (!$("#moon-thread-dialog").open) $("#moon-thread-dialog").showModal();
}
$("#moon-promote-open")?.addEventListener("click", async () => {
  const target = state.moonTarget;
  const thread = target?.moonId ? state.moons.get(moonMapKey(target.conversationId, target.moonId)) : null;
  if (!thread) return;
  await loadUsers();
  const select = $("#moon-promote-members");
  select.replaceChildren();
  for (const member of state.users.filter((value) => Number(value.id) !== Number(state.me.id) && value.public_key)) {
    const option = document.createElement("option");
    option.value = member.username;
    option.textContent = `${member.display_name || member.username} (@${member.username})`;
    select.append(option);
  }
  $("#moon-promote-name").value = `Moon: ${thread.title}`.slice(0, 60);
  $("#moon-promote-status").textContent = select.options.length
    ? "Choose at least one connected member with encryption set up."
    : "No connected member with encryption set up is available.";
  $("#moon-promote-open").classList.add("hidden");
  $("#moon-promote-form").classList.remove("hidden");
  if (select.options.length) select.focus();
  else $("#moon-promote-name").focus();
});
$("#moon-promote-cancel")?.addEventListener("click", () => {
  $("#moon-promote-form").classList.add("hidden");
  $("#moon-promote-open").classList.remove("hidden");
});
async function readMoonThreadReplies(conversationId, moonId) {
  const replies = [];
  let before = null;
  do {
    if (!OrbitE2EE.isUnlocked()) throw new Error("Unlock encryption before promoting this Moon.");
    const url = `/api/conversations/${conversationId}/messages${before ? `?before=${before}` : ""}`;
    const page = await api(url);
    for (const row of page.messages || []) {
      if (row.deleted_at || !String(row.body || "").startsWith("e2:v2:")) continue;
      const result = await OrbitE2EE.tryDecryptEnvelope(
        conversationId,
        row.body,
        row.sender_id,
        row.signature_public_key,
        row.client_message_id,
        row.key_epoch
      );
      if (!OrbitE2EE.isUnlocked()) throw new Error("The Moon promotion stopped because encryption was locked.");
      if (!result.ok) throw new Error("Could not verify the full group history. Reopen the group and try again.");
      if (result.envelope.t === "moon" && result.envelope.ref === moonId && result.envelope.body?.action === "reply") {
        replies.push({
          messageId: Number(row.id),
          senderId: Number(row.sender_id),
          createdAt: String(row.created_at || ""),
          text: String(result.envelope.body.text || ""),
        });
      }
    }
    before = page.hasMore ? page.nextBefore : null;
  } while (before);
  return replies.sort((left, right) => left.messageId - right.messageId);
}
$("#moon-promote-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const source = state.moonTarget;
  const thread = source?.moonId ? state.moons.get(moonMapKey(source.conversationId, source.moonId)) : null;
  const title = $("#moon-promote-name").value.trim().slice(0, 60);
  const usernames = [...$("#moon-promote-members").selectedOptions].map((option) => option.value);
  if (!thread || !title || !usernames.length) {
    $("#moon-promote-status").textContent = "Choose a group name and at least one connected member.";
    return;
  }
  const button = $("#moon-promote-submit");
  button.disabled = true;
  $("#moon-promote-status").textContent = "Verifying and copying encrypted Moon replies…";
  let createdGroupId = null;
  try {
    const replies = await readMoonThreadReplies(source.conversationId, source.moonId);
    if (replies.length > 200)
      throw new Error("This Moon has more than 200 replies. Open a new group and share the source messages there.");
    const created = await api("/api/conversations/group", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title, usernames }),
    });
    createdGroupId = Number(created.id);
    await loadConversations();
    const status = await refreshConversationEncryption(created.id, { silent: true });
    if (!["ready", "awaiting-members"].includes(status))
      throw new Error(
        "The new group's encryption is not ready. The group was created; open it after members finish encryption setup."
      );
    const context = String(thread.parentText || source.parentText || "").slice(0, 500);
    const contextMessage = `Moon: ${thread.title}\nOriginal context: ${context || "Context unavailable on this device."}`;
    await sendEncryptedText(created.id, contextMessage);
    for (const reply of replies) {
      const author = groupMemberName(source.conversationId, reply.senderId);
      const originalDate = new Date(
        reply.createdAt.includes("T") ? reply.createdAt : reply.createdAt.replace(" ", "T") + "Z"
      );
      const timestamp = Number.isFinite(originalDate.getTime())
        ? originalDate.toLocaleString()
        : "original time unavailable";
      await sendEncryptedText(created.id, `${author} · ${timestamp}: ${reply.text}`.slice(0, 4000));
    }
    $("#moon-thread-dialog").close();
    await openConversation(created.id);
    showMessageSendStatus(`Moon promoted to ${title}. The original thread remains in its group.`, true);
  } catch (error) {
    const detail = error.message || "Could not promote this Moon.";
    $("#moon-promote-status").textContent = createdGroupId
      ? `${detail} Group ${title} exists; open it from your conversation list.`
      : detail;
  } finally {
    button.disabled = false;
  }
});
$("#moon-create-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const target = state.moonTarget;
  const title = $("#moon-create-name").value.trim().slice(0, 80);
  if (!target?.parentRef || !title) return;
  const button = event.currentTarget.querySelector("button[type='submit']");
  button.disabled = true;
  $("#moon-thread-status").textContent = "Creating encrypted Moon…";
  try {
    const result = await sendEncryptedEnvelope(
      target.conversationId,
      "moon",
      {
        action: "create",
        title,
        parentMessageKey: target.parentRef,
        parentText: target.parentText.slice(0, 500),
      },
      { ref: target.parentRef }
    );
    target.moonId = String(result.clientMessageId || "");
    if (!target.moonId) throw new Error("The Moon could not be identified. Reconnect and try again.");
    const key = moonMapKey(target.conversationId, target.moonId);
    const prior = state.moons.get(key);
    state.moons.set(key, {
      id: target.moonId,
      conversationId: target.conversationId,
      title,
      parentRef: target.parentRef,
      parentText: target.parentText,
      createdBy: Number(state.me.id),
      createdAt: new Date().toISOString().replace("T", " ").slice(0, 19),
      entries: prior?.entries || new Map(),
      descriptor: prior?.descriptor || null,
    });
    $("#moon-thread-title").textContent = title;
    $("#moon-create-form").classList.add("hidden");
    $("#moon-thread-list").classList.remove("hidden");
    $("#moon-reply-form").classList.remove("hidden");
    $("#moon-thread-status").textContent = result.queued ? "Moon saved in your encrypted outbox." : "Moon created.";
    renderMoonThread();
    $("#moon-reply-text").focus();
  } catch (error) {
    $("#moon-thread-status").textContent = error.message || "Could not create the Moon.";
  } finally {
    button.disabled = false;
  }
});
$("#moon-reply-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const target = state.moonTarget;
  const text = $("#moon-reply-text").value.trim();
  if (!target?.moonId || !text) return;
  const button = event.currentTarget.querySelector("button[type='submit']");
  button.disabled = true;
  $("#moon-thread-status").textContent = "Sending encrypted reply…";
  try {
    const result = await sendEncryptedEnvelope(
      target.conversationId,
      "moon",
      { action: "reply", text },
      { ref: target.moonId }
    );
    $("#moon-reply-text").value = "";
    $("#moon-thread-status").textContent = result.queued ? "Reply saved in your encrypted outbox." : "Reply sent.";
    $("#moon-reply-text").focus();
  } catch (error) {
    $("#moon-thread-status").textContent = error.message || "Could not send the reply.";
  } finally {
    button.disabled = false;
  }
});
$("#moon-thread-dialog")?.addEventListener("close", () => {
  state.moonTarget = null;
  $("#moon-thread-list").replaceChildren();
  $("#moon-thread-status").textContent = "";
  $("#moon-reply-text").value = "";
  $("#moon-promote-form").classList.add("hidden");
  $("#moon-promote-open").classList.add("hidden");
});
function applyMessageOperation(operation) {
  const envelope = operation.envelope;
  const receiptBatch = OrbitMessageCore.expandReceiptBatch(envelope);
  if (receiptBatch) {
    receiptBatch.forEach((item) => applyMessageOperation({ row: operation.row, envelope: item }));
    return;
  }
  if (!envelope?.ref) return;
  let target = state.messageByKey.get(envelope.ref);
  if (target?.expired) return;
  if (!target || !target.ready) {
    const queued = target ? target.pendingOperations : state.pendingMessageOps.get(envelope.ref) || [];
    queued.push(operation);
    if (!target) state.pendingMessageOps.set(envelope.ref, queued);
    return;
  }
  if (OrbitMessageCore.applyOperation(target, envelope, operation.row.sender_id, state.me.id)) {
    refreshMessageRecord(target);
  }
}
function groupMemberLabelKey(conversationId, userId) {
  return Number(conversationId) + ":" + Number(userId);
}
function groupLabelsStorageKey() {
  return `orbit:group-labels:v1:${Number(state.me?.id)}`;
}
async function loadLocalGroupLabels() {
  if (!OrbitE2EE.isUnlocked() || !state.me) {
    state.groupMemberLabels = {};
    return;
  }
  try {
    const blob = localStorage.getItem(groupLabelsStorageKey());
    if (!blob) {
      state.groupMemberLabels = {};
      return;
    }
    const value = await OrbitE2EE.decryptIdentityLocalData("group-labels", blob);
    const labels = {};
    for (const [key, label] of Object.entries(value)) {
      if (/^\d+:\d+$/.test(key) && typeof label === "string" && label.trim()) labels[key] = label.trim().slice(0, 50);
    }
    state.groupMemberLabels = labels;
  } catch {
    state.groupMemberLabels = {};
    try {
      localStorage.removeItem(groupLabelsStorageKey());
    } catch {}
  }
}
async function saveLocalGroupLabels() {
  if (!OrbitE2EE.isUnlocked() || !state.me) throw new Error("Unlock encryption to edit private member labels.");
  const ciphertext = await OrbitE2EE.encryptIdentityLocalData("group-labels", state.groupMemberLabels);
  localStorage.setItem(groupLabelsStorageKey(), ciphertext);
}
function groupMemberName(conversationId, userId) {
  if (Number(userId) === Number(state.me?.id)) return "You";
  const key = groupMemberLabelKey(conversationId, userId);
  if (state.groupMemberLabels[key]) return state.groupMemberLabels[key];
  const members = state.convMembers.get(Number(conversationId)) || [];
  const member = members.find((value) => Number(value.id) === Number(userId));
  return member?.display_name || member?.username || "Group member";
}
function loopMemberName(conversationId, userId) {
  if (!Number(userId)) return "Unassigned";
  return groupMemberName(conversationId, userId);
}
function hideMentionSuggestions() {
  const host = $("#mention-suggestions");
  if (host) {
    host.replaceChildren();
    host.classList.add("hidden");
  }
  state.mentionSuggestions = [];
  state.mentionRange = null;
  state.mentionSelection = 0;
}
function insertMention(member) {
  const input = $("#message-input");
  const range = state.mentionRange;
  if (!input || !range || !member?.username) return;
  input.value = input.value.slice(0, range.start) + "@" + member.username + " " + input.value.slice(range.end);
  const caret = range.start + String(member.username).length + 2;
  input.setSelectionRange(caret, caret);
  hideMentionSuggestions();
  input.focus();
  input.dispatchEvent(new Event("input", { bubbles: true }));
}
function renderMentionSuggestions() {
  const host = $("#mention-suggestions");
  const input = $("#message-input");
  const conversationId = Number(state.activeId);
  const conversation = state.conversations.find((item) => Number(item.id) === conversationId);
  if (!host || !input || conversation?.type !== "group") {
    hideMentionSuggestions();
    return;
  }
  const caret = input.selectionStart ?? input.value.length;
  const before = input.value.slice(0, caret);
  const match = before.match(/(?:^|\s)@([a-z0-9_.-]{0,24})$/i);
  if (!match) {
    hideMentionSuggestions();
    return;
  }
  const query = match[1].toLowerCase();
  const start = caret - match[0].length + match[0].lastIndexOf("@");
  state.mentionRange = { start, end: caret };
  let members = state.convMembers.get(conversationId);
  if (!members) {
    state.mentionSuggestions = [];
    state.mentionSelection = 0;
    if (!state.mentionRosterLoads.has(conversationId)) {
      state.mentionRosterLoads.add(conversationId);
      api(`/api/conversations/${conversationId}/members`)
        .then((rows) => {
          state.convMembers.set(conversationId, rows);
          renderMentionSuggestions();
        })
        .catch(() => {})
        .finally(() => state.mentionRosterLoads.delete(conversationId));
    }
    host.replaceChildren();
    host.classList.remove("hidden");
    const loading = document.createElement("span");
    loading.className = "tiny muted";
    loading.textContent = "Loading group members…";
    host.append(loading);
    return;
  }
  const matches = members
    .filter(
      (member) =>
        Number(member.id) !== Number(state.me.id) &&
        String(member.username || "")
          .toLowerCase()
          .startsWith(query)
    )
    .slice(0, 6);
  state.mentionSuggestions = matches;
  state.mentionSelection = Math.min(state.mentionSelection, Math.max(matches.length - 1, 0));
  host.replaceChildren();
  if (!matches.length) {
    hideMentionSuggestions();
    return;
  }
  host.classList.remove("hidden");
  matches.forEach((member, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.setAttribute("role", "option");
    button.setAttribute("aria-selected", String(index === state.mentionSelection));
    const username = document.createElement("strong");
    username.textContent = "@" + member.username;
    const display = document.createElement("small");
    display.textContent = member.display_name || member.username;
    button.append(username, display);
    button.addEventListener("pointerdown", (event) => event.preventDefault());
    button.addEventListener("click", () => insertMention(member));
    host.append(button);
  });
}
function appendMessageText(container, text, conversationId) {
  const source = String(text || "");
  const members = state.convMembers.get(Number(conversationId)) || [];
  const usernames = new Set(members.map((member) => String(member.username || "").toLowerCase()));
  const pattern = /@[a-z0-9_.-]{1,24}/gi;
  let cursor = 0;
  for (const match of source.matchAll(pattern)) {
    const start = match.index;
    const token = match[0];
    if (start > cursor) container.append(document.createTextNode(source.slice(cursor, start)));
    if (usernames.has(token.slice(1).toLowerCase())) {
      const mention = document.createElement("span");
      mention.className = "message-mention";
      mention.textContent = token;
      container.append(mention);
    } else container.append(document.createTextNode(token));
    cursor = start + token.length;
  }
  if (cursor < source.length) container.append(document.createTextNode(source.slice(cursor)));
}
function canCompleteLoop(record) {
  const assigneeId = Number(record.loopAssigneeId) || null;
  return (
    !record.loopCompleted &&
    (Number(record.row.sender_id) === Number(state.me?.id) || (assigneeId && assigneeId === Number(state.me?.id)))
  );
}
function applyLoopCompletion(operation) {
  const envelope = operation?.envelope;
  const row = operation?.row;
  if (envelope?.t !== "loop" || envelope.body?.action !== "complete" || typeof envelope.ref !== "string" || !row)
    return false;
  const target = state.messageByKey.get(envelope.ref);
  if (!target?.ready || target.envelope?.t !== "loop") {
    const pending = state.pendingLoopUpdates.get(envelope.ref) || [];
    pending.push(operation);
    state.pendingLoopUpdates.set(envelope.ref, pending);
    return "pending";
  }
  if (target.loopCompleted || target.loopCompletion) return false;
  const actorId = Number(row.sender_id);
  if (actorId !== Number(target.loopAssigneeId) && actorId !== Number(target.row.sender_id)) return false;
  target.loopCompleted = true;
  target.loopCompletedBy = String(row.username || "A member");
  refreshMessageRecord(target);
  return true;
}
function applyPendingLoopUpdates(record) {
  const pending = state.pendingLoopUpdates.get(record.key) || [];
  state.pendingLoopUpdates.delete(record.key);
  pending.forEach((operation) => applyLoopCompletion(operation));
}
async function completeOpenLoop(record, button) {
  if (!record || !canCompleteLoop(record)) return;
  button.disabled = true;
  try {
    await sendEncryptedEnvelope(
      record.row.conversation_id,
      "loop",
      {
        action: "complete",
        text: record.loopText || record.text,
        completedAt: Date.now(),
      },
      { ref: record.key }
    );
  } catch (error) {
    button.disabled = false;
    showMessageSendStatus(error.message || "Could not complete this loop.");
  }
}
async function openLoopComposer(record) {
  if (!record || record.deleted || record.expired) return;
  if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) return;
  const conversationId = Number(record.row.conversation_id);
  state.loopTarget = record;
  $("#loop-compose-text").value = record.loopSuggestion?.text || record.text || "";
  $("#loop-compose-due").value = "";
  $("#loop-compose-status").textContent = "Review the suggestion. Nothing is sent until you choose Create loop.";
  const assignee = $("#loop-compose-assignee");
  assignee.replaceChildren(new Option("Unassigned", ""));
  try {
    const members =
      state.convMembers.get(conversationId) || (await api("/api/conversations/" + conversationId + "/members"));
    state.convMembers.set(conversationId, members);
    members.forEach((member) => {
      const name = member.display_name || member.username || "Member";
      assignee.add(new Option(name, String(member.id)));
    });
    const suggestedAssignee = Number(record.row.sender_id);
    if (members.some((member) => Number(member.id) === suggestedAssignee)) assignee.value = String(suggestedAssignee);
  } catch {
    $("#loop-compose-status").textContent = "Member list is unavailable. You can create this loop without an assignee.";
  }
  if (!OrbitE2EE.isUnlocked() || state.loopTarget !== record || record.deleted || record.expired) return;
  $("#loop-compose-dialog").showModal();
  $("#loop-compose-text").focus();
}
$("#loop-compose-cancel")?.addEventListener("click", () => {
  $("#loop-compose-dialog").close();
  state.loopTarget = null;
});
$("#loop-compose-dialog")?.addEventListener("close", () => {
  state.loopTarget = null;
  $("#loop-compose-text").value = "";
});
$("#loop-compose-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const target = state.loopTarget;
  const text = $("#loop-compose-text").value.trim();
  if (!target || !text) return;
  const button = $("#loop-compose-submit");
  button.disabled = true;
  $("#loop-compose-status").textContent = "Sending an encrypted loop…";
  try {
    const dueValue = $("#loop-compose-due").value;
    const dueAt = dueValue ? new Date(dueValue).getTime() : null;
    const assigneeValue = $("#loop-compose-assignee").value;
    await sendEncryptedEnvelope(
      target.row.conversation_id,
      "loop",
      {
        action: "create",
        text,
        assigneeId: assigneeValue ? Number(assigneeValue) : null,
        dueAt: Number.isSafeInteger(dueAt) && dueAt > 0 ? dueAt : null,
        sourceMessageKey: target.key,
        createdAt: Date.now(),
      },
      { ref: target.key }
    );
    state.loopCreatedRefs.add(Number(target.row.conversation_id) + ":" + target.key);
    target.loopCreated = true;
    target.loopSuggestion = null;
    refreshMessageRecord(target);
    $("#loop-compose-dialog").close();
    state.loopTarget = null;
  } catch (error) {
    $("#loop-compose-status").textContent = error.message || "Could not create this encrypted loop.";
  } finally {
    button.disabled = false;
  }
});
function collectDecisionRecords(conversationId) {
  const records = new Map();
  for (const record of state.localSearchRecords.values()) {
    if (Number(record.conversationId) === Number(conversationId) && record.type === "decision") {
      records.set(record.messageKey, record);
    }
  }
  for (const record of state.messageByKey.values()) {
    if (
      Number(record.row.conversation_id) !== Number(conversationId) ||
      record.envelope?.t !== "decision" ||
      !record.ready
    )
      continue;
    const local = localSearchRecordFromMessage(record.row, { envelope: record.envelope, text: record.text });
    if (local) records.set(local.messageKey, local);
  }
  return [...records.values()].sort(
    (left, right) => right.timestamp - left.timestamp || right.messageId - left.messageId
  );
}
function renderDecisionLog() {
  const host = $("#decision-log-list");
  if (!host || !$("#decision-log-dialog")?.open) {
    host?.replaceChildren();
    return;
  }
  const conversationId = Number(state.activeId);
  host.replaceChildren();
  const records = collectDecisionRecords(conversationId);
  if (!records.length) {
    const empty = document.createElement("p");
    empty.className = "tiny muted";
    empty.textContent = "No decisions marked yet. Use a message's actions menu to add one.";
    host.append(empty);
  } else {
    records.forEach((record) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "decision-log-item";
      item.setAttribute("role", "listitem");
      const heading = document.createElement("strong");
      heading.textContent =
        groupMemberName(conversationId, record.senderId) + " · " + new Date(record.timestamp).toLocaleString();
      const summary = document.createElement("span");
      summary.textContent = record.text || "Decision marked";
      item.append(heading, summary);
      item.addEventListener("click", async () => {
        $("#decision-log-dialog").close();
        await openConversation(record.conversationId);
        await jumpToMessage(record.messageKey, record.messageId);
      });
      host.append(item);
    });
  }
  if (!state.localSearchLoaded) {
    $("#decision-log-state").textContent =
      "Showing this loaded view. Index the group history to include older decisions.";
  } else {
    $("#decision-log-state").textContent = records.length
      ? records.length.toLocaleString() + " decision(s) in the local encrypted index."
      : "No decisions are present in the indexed history.";
  }
}
async function openDecisionLog() {
  if (!state.activeId || (!OrbitE2EE.isUnlocked() && !(await ensureE2EE()))) return;
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  if (conversation?.type !== "group") return;
  $("#decision-log-dialog").showModal();
  $("#decision-log-state").textContent = "Loading encrypted decisions from this device…";
  try {
    await loadLocalSearchIndexes();
    renderDecisionLog();
  } catch (error) {
    renderDecisionLog();
    $("#decision-log-state").textContent = error.message || "Could not open the local decision log.";
  }
}
$("#open-decisions")?.addEventListener("click", openDecisionLog);
function collectConstellationItems(conversationId) {
  const operations = new Map();
  for (const record of state.localSearchRecords.values()) {
    if (Number(record.conversationId) === Number(conversationId) && record.type === "constellation") {
      operations.set(record.messageKey, record);
    }
  }
  for (const record of state.messageByKey.values()) {
    if (
      Number(record.row.conversation_id) !== Number(conversationId) ||
      record.envelope?.t !== "constellation" ||
      !record.ready
    )
      continue;
    const local = localSearchRecordFromMessage(record.row, { envelope: record.envelope, text: record.text });
    if (local) operations.set(local.messageKey, local);
  }
  const normalized = [];
  for (const operation of operations.values()) {
    const match = String(operation.sourceRef || "").match(/^(add|remove)\|([^|]+)\|(.+)$/);
    if (!match) continue;
    const [, action, kind, sourceRef] = match;
    normalized.push({
      action: action === "remove" ? "remove" : "pin",
      sourceRef,
      kind,
      label: operation.text || "Pinned item",
      senderId: operation.senderId,
      timestamp: operation.timestamp,
      messageId: operation.messageId,
    });
  }
  return OrbitConstellationCore.reduceOperations(normalized);
}
function renderConstellation() {
  const host = $("#constellation-list");
  if (!host || !$("#constellation-dialog")?.open) {
    host?.replaceChildren();
    return;
  }
  const conversationId = Number(state.activeId);
  host.replaceChildren();
  const items = collectConstellationItems(conversationId).filter((item) => {
    const source =
      state.localSearchRecords.get(`${conversationId}:${item.sourceRef}`) ||
      [...state.messageByKey.values()].find(
        (record) => Number(record.row.conversation_id) === conversationId && record.key === item.sourceRef
      );
    return !source?.deleted && !source?.expired;
  });
  if (!items.length) {
    const empty = document.createElement("p");
    empty.className = "tiny muted";
    empty.textContent = "Nothing pinned yet. Add a message from its actions menu.";
    host.append(empty);
  }
  for (const pinned of items) {
    const card = document.createElement("article");
    card.className = "constellation-item";
    card.setAttribute("role", "listitem");
    const meta = document.createElement("header");
    const kind = document.createElement("strong");
    kind.textContent = pinned.kind[0].toUpperCase() + pinned.kind.slice(1);
    const added = document.createElement("time");
    added.dateTime = new Date(pinned.timestamp).toISOString();
    added.textContent = `${groupMemberName(conversationId, pinned.senderId)} · ${new Date(pinned.timestamp).toLocaleDateString()}`;
    meta.append(kind, added);
    const label = document.createElement("p");
    label.textContent = pinned.label;
    const actions = document.createElement("div");
    actions.className = "dialog-actions";
    const source = document.createElement("button");
    source.type = "button";
    source.className = "text-button";
    source.textContent = "Open source";
    source.addEventListener("click", async () => {
      $("#constellation-dialog").close();
      if (Number(state.activeId) !== conversationId) await openConversation(conversationId);
      await jumpToMessage(
        pinned.sourceRef,
        Number(state.localSearchRecords.get(`${conversationId}:${pinned.sourceRef}`)?.messageId)
      );
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "text-button";
    remove.textContent = "Unpin";
    remove.addEventListener("click", () => setConstellationPin(conversationId, pinned, false));
    actions.append(source, remove);
    card.append(meta, label, actions);
    host.append(card);
  }
  $("#constellation-status").textContent = state.localSearchLoaded
    ? "Pinned items are signed, encrypted group messages. Older entries appear after indexing history."
    : "Showing pins from loaded messages. Index older history to find earlier items.";
}
function constellationKindFor(record) {
  if (record.envelope?.t === "decision") return "decision";
  if (record.envelope?.t === "loop") return "loop";
  if (record.envelope?.t === "event") return "event";
  if (record.envelope?.t === "poll") return "poll";
  if (record.row.attachment_id || record.row.attachment) return "file";
  if (/https?:\/\//i.test(record.text || "")) return "link";
  return "message";
}
async function setConstellationPin(conversationId, item, pin) {
  const body = {
    action: pin ? "pin" : "remove",
    kind: String(item.kind || "message").slice(0, 24),
    label: String(item.label || "Pinned item").slice(0, 400),
    sourceRef: String(item.sourceRef || "").slice(0, 120),
  };
  if (!body.sourceRef) return;
  $("#constellation-status").textContent = pin
    ? "Adding an encrypted board item…"
    : "Removing the encrypted board item…";
  try {
    const result = await sendEncryptedEnvelope(conversationId, "constellation", body, { ref: body.sourceRef });
    renderConstellation();
    if (result?.queued)
      $("#constellation-status").textContent = "This board update is encrypted in the offline outbox.";
    else $("#constellation-status").textContent = pin ? "Added to Constellation." : "Removed from Constellation.";
  } catch (error) {
    $("#constellation-status").textContent = error.message || "Could not update Constellation.";
  }
}
async function openConstellation() {
  if (!state.activeId || (!OrbitE2EE.isUnlocked() && !(await ensureE2EE()))) return;
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  if (conversation?.type !== "group") return;
  $("#constellation-dialog").showModal();
  $("#constellation-status").textContent = "Loading this device's encrypted group board…";
  try {
    await loadLocalSearchIndexes();
    renderConstellation();
  } catch (error) {
    renderConstellation();
    $("#constellation-status").textContent = error.message || "Could not open Constellation.";
  }
}
$("#open-constellation")?.addEventListener("click", openConstellation);
$("#constellation-index")?.addEventListener("click", () =>
  indexLocalMessageHistory(Number(state.activeId), $("#constellation-status"))
);
$("#constellation-cancel-index")?.addEventListener("click", () => {
  if (state.localSearchIndexJob) state.localSearchIndexJob.cancelled = true;
});
async function openGroupManagement() {
  const conversationId = Number(state.activeId);
  if (!conversationId) return;
  $("#group-management-title").textContent = "Group settings";
  $("#group-management-status").textContent = "Loading group settings…";
  $("#group-management-members").replaceChildren();
  if (!$("#group-management-dialog").open) $("#group-management-dialog").showModal();
  try {
    const data = await api(`/api/groups/${conversationId}/management`);
    if (Number(state.activeId) !== conversationId || !$("#group-management-dialog").open) return;
    const canAdmin = ["owner", "admin"].includes(data.role);
    const isOwner = data.role === "owner";
    $(".group-invite-tools").classList.toggle("hidden", !canAdmin);
    $(".group-pending-invites").classList.toggle("hidden", !canAdmin);
    $("#group-invite-status").textContent = "";
    $("#group-invite-link-row").classList.add("hidden");
    $("#group-invite-link").value = "";
    $("#group-create-invite").disabled = !canAdmin;
    const announcement = $("#group-announcement-only");
    announcement.checked = Boolean(data.announcementOnly);
    announcement.disabled = !canAdmin;
    $("#group-management-meta").textContent =
      `Your role: ${data.role} · key epoch ${data.currentKeyEpoch}. Removing a member rotates the key for new messages.`;
    $("#group-management-status").textContent = "";
    const pendingHost = $("#group-pending-invites");
    pendingHost.replaceChildren();
    if (canAdmin && data.pendingInvites?.length) {
      for (const invite of data.pendingInvites) {
        const item = document.createElement("div");
        item.className = "group-management-member group-invite-request";
        item.setAttribute("role", "listitem");
        const identity = document.createElement("span");
        identity.className = "group-management-identity";
        const name = document.createElement("strong");
        name.textContent = invite.display_name || invite.username || "Orbit member";
        const detail = document.createElement("small");
        detail.textContent = invite.username ? `@${invite.username} · requests to join` : "Account unavailable";
        identity.append(name, detail);
        item.append(identity);
        for (const [decision, label] of [
          ["approve", "Approve"],
          ["decline", "Decline"],
        ]) {
          const button = document.createElement("button");
          button.type = "button";
          button.className = decision === "approve" ? "secondary" : "text-button";
          button.textContent = label;
          button.addEventListener("click", async () => {
            button.disabled = true;
            try {
              await api(`/api/groups/${conversationId}/invites/${invite.token}/review`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ decision }),
              });
              $("#group-management-status").textContent =
                decision === "approve"
                  ? "Member approved. A new group key is being prepared."
                  : "Join request declined.";
              await openGroupManagement();
            } catch (error) {
              $("#group-management-status").textContent = error.message || "Could not review this request.";
              button.disabled = false;
            }
          });
          item.append(button);
        }
        pendingHost.append(item);
      }
    } else {
      const empty = document.createElement("p");
      empty.className = "tiny muted";
      empty.textContent = "No pending requests.";
      pendingHost.append(empty);
    }
    const list = $("#group-management-members");
    list.replaceChildren();
    for (const member of data.members) {
      const row = document.createElement("div");
      row.className = "group-management-member";
      row.setAttribute("role", "listitem");
      const identity = document.createElement("span");
      identity.className = "group-management-identity";
      const privateLabel = state.groupMemberLabels[groupMemberLabelKey(conversationId, member.id)];
      const name = document.createElement("strong");
      name.textContent = privateLabel || member.display_name || member.username;
      const username = document.createElement("small");
      username.textContent = `@${member.username} · ${member.role}`;
      identity.append(name, username);
      row.append(identity);
      if (Number(member.id) !== Number(state.me.id)) {
        const labelKey = groupMemberLabelKey(conversationId, member.id);
        const labelButton = document.createElement("button");
        labelButton.type = "button";
        labelButton.className = "text-button";
        labelButton.textContent = state.groupMemberLabels[labelKey] ? "Edit private label" : "Private label";
        labelButton.setAttribute(
          "aria-label",
          `${state.groupMemberLabels[labelKey] ? "Edit" : "Set"} your private label for ${member.display_name || member.username}`
        );
        labelButton.addEventListener("click", async () => {
          const value = prompt(
            "Private label for this member. It stays encrypted on this device.",
            state.groupMemberLabels[labelKey] || ""
          );
          if (value === null) return;
          const next = value.trim().slice(0, 50);
          if (next) state.groupMemberLabels[labelKey] = next;
          else delete state.groupMemberLabels[labelKey];
          try {
            await saveLocalGroupLabels();
            labelButton.textContent = next ? "Edit private label" : "Private label";
            labelButton.setAttribute(
              "aria-label",
              `${next ? "Edit" : "Set"} your private label for ${member.display_name || member.username}`
            );
            $("#group-management-status").textContent = next
              ? "Private label saved on this device."
              : "Private label removed.";
          } catch (error) {
            $("#group-management-status").textContent = error.message || "Could not save this private label.";
          }
        });
        row.append(labelButton);
      }
      if (isOwner && member.role !== "owner") {
        const role = document.createElement("select");
        role.setAttribute("aria-label", `Role for ${member.display_name || member.username}`);
        for (const [value, label] of [
          ["member", "Member"],
          ["admin", "Admin"],
          ["owner", "Transfer ownership"],
        ]) {
          const option = document.createElement("option");
          option.value = value;
          option.textContent = label;
          role.append(option);
        }
        role.value = member.role === "admin" ? "admin" : "member";
        role.addEventListener("change", async () => {
          role.disabled = true;
          try {
            await api(`/api/groups/${conversationId}/members/${member.id}/role`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ role: role.value }),
            });
            await openGroupManagement();
          } catch (error) {
            $("#group-management-status").textContent = error.message || "Could not update this role.";
            role.disabled = false;
          }
        });
        row.append(role);
      }
      const removable = member.role !== "owner" && (canAdmin || Number(member.id) === Number(state.me.id));
      const canRemove = removable && (isOwner || member.role !== "admin" || Number(member.id) === Number(state.me.id));
      if (canRemove) {
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "text-button";
        remove.textContent = Number(member.id) === Number(state.me.id) ? "Leave" : "Remove";
        remove.setAttribute("aria-label", `${remove.textContent} ${member.display_name || member.username}`);
        remove.addEventListener("click", async () => {
          const action =
            Number(member.id) === Number(state.me.id)
              ? "leave this group"
              : `remove ${member.display_name || member.username}`;
          if (!confirm(`Are you sure you want to ${action}? New group messages will use a rotated key.`)) return;
          remove.disabled = true;
          try {
            await api(`/api/groups/${conversationId}/members/${member.id}`, { method: "DELETE" });
            $("#group-management-status").textContent = "Membership updated. The group is preparing a new message key.";
            if (Number(member.id) === Number(state.me.id)) $("#group-management-dialog").close();
            else await openGroupManagement();
          } catch (error) {
            $("#group-management-status").textContent = error.message || "Could not update membership.";
            remove.disabled = false;
          }
        });
        row.append(remove);
      }
      list.append(row);
    }
    const leave = $("#group-management-leave");
    leave.disabled = isOwner;
    leave.title = isOwner ? "Transfer ownership before leaving this group." : "Leave this group";
  } catch (error) {
    $("#group-management-status").textContent = error.message || "Could not load group settings.";
  }
}
$("#open-group-management")?.addEventListener("click", openGroupManagement);
$("#group-create-invite")?.addEventListener("click", async () => {
  const conversationId = Number(state.activeId);
  const button = $("#group-create-invite");
  button.disabled = true;
  $("#group-invite-status").textContent = "Creating a one-use invite link…";
  try {
    const result = await api(`/api/groups/${conversationId}/invites`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approvalRequired: $("#group-invite-approval").checked }),
    });
    $("#group-invite-link").value = `${location.origin}/join/${result.token}`;
    $("#group-invite-link-row").classList.remove("hidden");
    $("#group-invite-status").textContent =
      `${result.approvalRequired ? "Admins must approve the request." : "The first eligible member to use it joins immediately."} Link expires in seven days.`;
  } catch (error) {
    $("#group-invite-status").textContent = error.message || "Could not create the invite link.";
  } finally {
    button.disabled = false;
  }
});
$("#group-copy-invite")?.addEventListener("click", async () => {
  const input = $("#group-invite-link");
  try {
    await navigator.clipboard.writeText(input.value);
    $("#group-invite-status").textContent = "Invite link copied.";
  } catch {
    input.focus();
    input.select();
    $("#group-invite-status").textContent = "Select and copy the invite link.";
  }
});
$("#group-management-leave")?.addEventListener("click", () => {
  const row = [...$("#group-management-members").children].find((item) =>
    item.querySelector("button[aria-label^='Leave']")
  );
  row?.querySelector("button")?.click();
});
$("#group-announcement-only")?.addEventListener("change", async (event) => {
  const conversationId = Number(state.activeId);
  const input = event.currentTarget;
  input.disabled = true;
  try {
    await api(`/api/groups/${conversationId}/settings`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ announcementOnly: input.checked }),
    });
    $("#group-management-status").textContent = input.checked ? "Announcement mode is on." : "All members can post.";
  } catch (error) {
    input.checked = !input.checked;
    $("#group-management-status").textContent = error.message || "Could not update group settings.";
  } finally {
    input.disabled = false;
  }
});
$("#decision-log-index")?.addEventListener("click", async () => {
  await indexLocalMessageHistory(Number(state.activeId), $("#decision-log-state"));
  renderDecisionLog();
});
$("#decision-log-cancel-index")?.addEventListener("click", () => {
  if (state.localSearchIndexJob) state.localSearchIndexJob.cancelled = true;
});
$("#decision-log-dialog")?.addEventListener("close", () => {
  $("#decision-log-list").replaceChildren();
  $("#decision-log-state").textContent = "";
});
function applyCollaborationVote(operation) {
  const envelope = operation?.envelope;
  const row = operation?.row;
  if (envelope?.t !== "vote" || typeof envelope.ref !== "string" || !row) return false;
  const target = state.messageByKey.get(envelope.ref);
  if (!target?.ready || !["poll", "event"].includes(target.envelope?.t)) {
    const pending = state.pendingCollaborationVotes.get(envelope.ref) || [];
    pending.push(operation);
    state.pendingCollaborationVotes.set(envelope.ref, pending);
    return false;
  }
  const changed =
    target.envelope.t === "poll"
      ? OrbitCollaborationCore.applyPollVote(
          target.pollVotes,
          envelope.body,
          row.sender_id,
          row.id,
          target.poll,
          row.created_at
        )
      : envelope.body?.kind === "rsvp"
        ? OrbitCollaborationCore.applyEventRsvp(target.eventRsvps, envelope.body, row.sender_id, row.id, target.event)
        : false;
  if (!changed) return false;
  if (target.envelope.t === "event") scheduleCollaborationLocationExpiry(target);
  refreshMessageRecord(target);
  return true;
}
function applyPendingCollaborationVotes(record) {
  const pending = state.pendingCollaborationVotes.get(record.key) || [];
  state.pendingCollaborationVotes.delete(record.key);
  pending.sort((left, right) => Number(left.row.id) - Number(right.row.id));
  pending.forEach((operation) => applyCollaborationVote(operation));
}
function scheduleCollaborationLocationExpiry(record) {
  const key = record.key;
  const previous = state.collaborationLocationTimers.get(key);
  if (previous) clearTimeout(previous);
  const expiries = [...record.eventRsvps.values()]
    .map((value) => value.locationShare?.expiresAt)
    .filter((value) => Number(value) > Date.now());
  if (!expiries.length) {
    state.collaborationLocationTimers.delete(key);
    record.eventLocationTimer = null;
    return;
  }
  const timer = setTimeout(
    () => {
      state.collaborationLocationTimers.delete(key);
      record.eventLocationTimer = null;
      if (!OrbitE2EE.isUnlocked() || record.deleted) return;
      refreshMessageRecord(record);
      scheduleCollaborationLocationExpiry(record);
    },
    Math.max(0, Math.min(...expiries) - Date.now() + 20)
  );
  state.collaborationLocationTimers.set(key, timer);
  record.eventLocationTimer = timer;
}
function pollOptionCounts(record) {
  const counts = new Map((record.poll?.options || []).map((option) => [option.id, 0]));
  for (const vote of record.pollVotes.values()) {
    for (const optionId of vote.optionIds) counts.set(optionId, (counts.get(optionId) || 0) + 1);
  }
  return counts;
}
async function submitPollVote(record, form, status) {
  if (!OrbitCollaborationCore.canVote(record.poll)) {
    status.textContent = "This poll is closed.";
    return;
  }
  const chosen = [...form.querySelectorAll("input:checked")].map((input) => input.value);
  if (!chosen.length) {
    status.textContent = "Choose at least one option.";
    return;
  }
  const button = form.querySelector("button[type='submit']");
  button.disabled = true;
  status.textContent = "Sending your encrypted vote…";
  try {
    await sendEncryptedEnvelope(
      record.row.conversation_id,
      "vote",
      {
        optionIds: chosen,
      },
      { ref: record.key }
    );
    status.textContent = "Vote sent.";
  } catch (error) {
    status.textContent = error.message || "Could not send your vote.";
  } finally {
    button.disabled = false;
  }
}
function getApproximateLocation() {
  if (!navigator.geolocation) return Promise.reject(new Error("Location is not available in this browser."));
  return new Promise((resolve, reject) => {
    navigator.geolocation.getCurrentPosition(
      (position) =>
        resolve({
          latitude: Number(position.coords.latitude.toFixed(2)),
          longitude: Number(position.coords.longitude.toFixed(2)),
          expiresAt: Date.now() + 30 * 60_000,
        }),
      (error) =>
        reject(
          new Error(
            error.code === error.PERMISSION_DENIED
              ? "Location permission was not granted."
              : "Could not read your current location."
          )
        ),
      { enableHighAccuracy: false, maximumAge: 60_000, timeout: 15_000 }
    );
  });
}
async function sendEventRsvp(record, statusValue, shareLocation, statusElement) {
  const button = statusElement.parentElement.querySelector("[data-rsvp='" + statusValue + "']");
  if (button) button.disabled = true;
  statusElement.textContent = shareLocation
    ? "Reading an approximate location you chose to share…"
    : "Sending your encrypted RSVP…";
  try {
    let locationShare = null;
    if (shareLocation) locationShare = await getApproximateLocation();
    await sendEncryptedEnvelope(
      record.row.conversation_id,
      "vote",
      {
        kind: "rsvp",
        status: statusValue,
        locationShare,
      },
      { ref: record.key }
    );
    const locationConsent = document.getElementById("event-location-" + record.row.id);
    if (locationConsent) locationConsent.checked = false;
    statusElement.textContent = "RSVP sent.";
  } catch (error) {
    statusElement.textContent = error.message || "Could not send your RSVP.";
  } finally {
    if (button) button.disabled = false;
  }
}
function renderPollCard(record, content) {
  if (!record.poll) {
    const text = document.createElement("p");
    text.className = "tiny muted";
    text.textContent = "This poll could not be read on this device.";
    content.append(text);
    return;
  }
  const poll = record.poll;
  const card = document.createElement("section");
  card.className = "collaboration-card poll-card";
  const label = document.createElement("span");
  label.className = "collaboration-kind";
  label.textContent = "Poll";
  const question = document.createElement("strong");
  question.textContent = poll.question;
  card.append(label, question);
  const counts = pollOptionCounts(record);
  const total = [...record.pollVotes.values()].length;
  const form = document.createElement("form");
  form.className = "poll-vote-form";
  const closed = Boolean(poll.closesAt && Date.now() >= poll.closesAt);
  for (const option of poll.options) {
    const row = document.createElement("label");
    row.className = "poll-option-row";
    const input = document.createElement("input");
    input.type = poll.allowMultiple ? "checkbox" : "radio";
    input.name = "poll-" + record.row.id;
    input.value = option.id;
    input.disabled = closed;
    input.checked = record.pollVotes.get(Number(state.me.id))?.optionIds.includes(option.id) || false;
    const copy = document.createElement("span");
    copy.className = "poll-option-copy";
    const optionName = document.createElement("span");
    optionName.textContent = option.label;
    const count = counts.get(option.id) || 0;
    const tally = document.createElement("small");
    tally.textContent = count + (count === 1 ? " vote" : " votes");
    const meter = document.createElement("i");
    meter.className = "poll-option-meter";
    meter.style.setProperty("--poll-fill", total ? String((count / total) * 100) + "%" : "0%");
    copy.append(optionName, tally, meter);
    row.append(input, copy);
    form.append(row);
  }
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "secondary";
  submit.textContent = closed ? "Poll closed" : "Vote";
  submit.disabled = closed;
  form.append(submit);
  const status = document.createElement("span");
  status.className = "tiny muted";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitPollVote(record, form, status);
  });
  card.append(form, status);
  const footer = document.createElement("span");
  footer.className = "collaboration-meta";
  footer.textContent =
    total +
    (total === 1 ? " vote" : " votes") +
    (poll.closesAt ? " · " + (closed ? "closed" : "closes") + " " + new Date(poll.closesAt).toLocaleString() : "");
  card.append(footer);
  content.append(card);
}
function renderEventCard(record, content) {
  if (!record.event) {
    const text = document.createElement("p");
    text.className = "tiny muted";
    text.textContent = "This event could not be read on this device.";
    content.append(text);
    return;
  }
  const event = record.event;
  const card = document.createElement("section");
  card.className = "collaboration-card event-card";
  const label = document.createElement("span");
  label.className = "collaboration-kind";
  label.textContent = "Event";
  const title = document.createElement("strong");
  title.textContent = event.title;
  const time = document.createElement("span");
  time.className = "collaboration-meta";
  const localTime = new Date(event.startsAt).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  time.textContent = localTime + " · entered in " + event.timeZone;
  card.append(label, title, time);
  if (event.description) {
    const description = document.createElement("p");
    description.textContent = event.description;
    card.append(description);
  }
  const current = record.eventRsvps.get(Number(state.me.id));
  if (current) {
    const mine = document.createElement("span");
    mine.className = "collaboration-meta";
    mine.textContent = "Your RSVP: " + current.status;
    card.append(mine);
  }
  const responses = document.createElement("div");
  responses.className = "event-rsvp-list";
  for (const [userId, rsvp] of record.eventRsvps) {
    const person = document.createElement("span");
    person.className = "event-rsvp-chip";
    person.textContent = loopMemberName(record.row.conversation_id, userId) + " · " + rsvp.status;
    responses.append(person);
  }
  if (responses.childElementCount) card.append(responses);
  for (const [userId, rsvp] of record.eventRsvps) {
    const location = OrbitCollaborationCore.visibleLocationShare(rsvp.locationShare);
    if (!location) continue;
    const share = document.createElement("span");
    share.className = "collaboration-location";
    share.textContent =
      loopMemberName(record.row.conversation_id, userId) +
      " shared approximate location: " +
      location.latitude.toFixed(2) +
      ", " +
      location.longitude.toFixed(2) +
      " · hidden after " +
      new Date(location.expiresAt).toLocaleTimeString();
    card.append(share);
  }
  const shareLabel = document.createElement("label");
  shareLabel.className = "collaboration-check event-location-consent";
  const share = document.createElement("input");
  share.type = "checkbox";
  share.id = "event-location-" + record.row.id;
  const shareCopy = document.createElement("span");
  shareCopy.textContent = "Share my approximate location with this conversation for 30 minutes";
  shareLabel.append(share, shareCopy);
  card.append(shareLabel);
  const locationNote = document.createElement("span");
  locationNote.className = "collaboration-meta";
  locationNote.textContent =
    "Rounded to about 1 km; this app hides it after 30 minutes, but recipients may have seen it.";
  card.append(locationNote);
  const actions = document.createElement("div");
  actions.className = "event-rsvp-actions";
  const status = document.createElement("span");
  status.className = "tiny muted";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  for (const [value, text] of [
    ["going", "Going"],
    ["maybe", "Maybe"],
    ["declined", "Can't make it"],
  ]) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.dataset.rsvp = value;
    button.textContent = text;
    button.setAttribute("aria-pressed", String(current?.status === value));
    button.addEventListener("click", () => sendEventRsvp(record, value, share.checked, status));
    actions.append(button);
  }
  card.append(actions, status);
  content.append(card);
}
$("#new-poll")?.addEventListener("click", () => {
  $("#poll-create-form").reset();
  $("#poll-create-status").textContent = "";
  $("#poll-create-dialog").showModal();
  $("#poll-create-question").focus();
});
$("#poll-create-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const question = $("#poll-create-question").value.trim();
  const labels = [...document.querySelectorAll(".poll-create-option")]
    .map((input) => input.value.trim())
    .filter(Boolean);
  const closeValue = $("#poll-create-closes").value;
  const closesAt = closeValue ? new Date(closeValue).getTime() : null;
  const body = OrbitCollaborationCore.normalizePoll({
    question,
    options: labels.map((label) => ({ id: crypto.randomUUID(), label })),
    closesAt: Number.isSafeInteger(closesAt) && closesAt > 0 ? closesAt : null,
    allowMultiple: $("#poll-create-multiple").checked,
  });
  if (!body) {
    $("#poll-create-status").textContent = "Enter a question and at least two distinct options.";
    return;
  }
  const button = $("#poll-create-submit");
  button.disabled = true;
  $("#poll-create-status").textContent = "Sending encrypted poll…";
  try {
    await sendEncryptedEnvelope(state.activeId, "poll", body);
    $("#poll-create-dialog").close();
  } catch (error) {
    $("#poll-create-status").textContent = error.message || "Could not send this poll.";
  } finally {
    button.disabled = false;
  }
});
$("#new-event")?.addEventListener("click", () => {
  $("#event-create-form").reset();
  $("#event-create-zone").textContent = "Your time zone: " + Intl.DateTimeFormat().resolvedOptions().timeZone;
  $("#event-create-status").textContent = "";
  $("#event-create-dialog").showModal();
  $("#event-create-name").focus();
});
$("#event-create-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const startsAt = new Date($("#event-create-start").value).getTime();
  const body = OrbitCollaborationCore.normalizeEvent({
    title: $("#event-create-name").value,
    description: $("#event-create-description").value,
    startsAt,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  });
  if (!body) {
    $("#event-create-status").textContent = "Enter a name and a valid start time.";
    return;
  }
  const button = $("#event-create-submit");
  button.disabled = true;
  $("#event-create-status").textContent = "Sending encrypted event…";
  try {
    await sendEncryptedEnvelope(state.activeId, "event", body);
    $("#event-create-dialog").close();
  } catch (error) {
    $("#event-create-status").textContent = error.message || "Could not send this event.";
  } finally {
    button.disabled = false;
  }
});
$("#poll-create-dialog")?.addEventListener("close", () => {
  $("#poll-create-question").value = "";
  document.querySelectorAll(".poll-create-option").forEach((input) => {
    input.value = "";
  });
});
$("#event-create-dialog")?.addEventListener("close", () => {
  $("#event-create-name").value = "";
  $("#event-create-description").value = "";
  $("#event-create-start").value = "";
});
function refreshMessageRecord(record) {
  if (!record.element) return;
  const bubble = record.element.querySelector(".bubble");
  const content = record.element.querySelector(".bubble-content");
  if (!bubble || !content) return;
  if (record.deleted || record.row.deleted_at) {
    bubble.classList.remove("bubble-locked");
    content.textContent = "This message was deleted.";
    record.element.querySelector(".message-actions")?.classList.add("hidden");
  } else if (record.expired) {
    bubble.classList.remove("bubble-locked");
    content.textContent = "Expired on this device. Encrypted server copies may remain.";
    record.element.querySelector(".message-actions")?.classList.add("hidden");
  } else if (record.ready) {
    bubble.classList.remove("bubble-locked");
    content.textContent = "";
    if (record.quote && record.envelope?.ref) {
      const quote = document.createElement("button");
      quote.type = "button";
      quote.className = "message-quote";
      quote.setAttribute("aria-label", `Jump to message from ${record.quoteAuthor}`);
      const author = document.createElement("strong");
      author.textContent = record.quoteAuthor;
      const excerpt = document.createElement("span");
      excerpt.textContent = record.quote;
      quote.append(author, excerpt);
      quote.addEventListener("click", () => jumpToMessage(record.envelope.ref));
      content.append(quote);
    }
    if (record.knockReason) {
      const card = document.createElement("section");
      card.className = "knock-card";
      const title = document.createElement("strong");
      title.textContent = `Knock from ${record.row.username || "your contact"}`;
      const reason = document.createElement("p");
      reason.textContent = record.knockReason;
      card.append(title, reason);
      if (record.knockAnswered) {
        const reply = document.createElement("p");
        reply.className = "muted";
        reply.textContent = record.knockReplyText || "You replied.";
        card.append(reply);
      } else if (Number(record.row.sender_id) !== Number(state.me.id)) {
        const actions = document.createElement("div");
        actions.className = "knock-actions";
        actions.setAttribute("role", "group");
        actions.setAttribute("aria-label", "Reply to Knock");
        const choices = [
          ["Yes", "Yes, I'm free to talk.", null],
          ["In 10 min", "I can talk in 10 minutes.", 10 * 60_000],
          ["Text me", "Please text me instead.", null],
        ];
        for (const [label, response, delay] of choices) {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = label;
          button.addEventListener("click", async () => {
            button.disabled = true;
            try {
              const remindAt = delay ? Date.now() + delay : null;
              await sendEncryptedText(record.row.conversation_id, response, {
                replyRef: record.key,
                quote: "Knock",
                quoteAuthor: record.row.username || "Orbit contact",
                remindAt,
              });
              record.knockAnswered = true;
              record.knockReplyText = response;
              refreshMessageRecord(record);
            } catch (error) {
              button.disabled = false;
              showMessageSendStatus(error.message || "Could not send this encrypted reply.");
            }
          });
          actions.append(button);
        }
        card.append(actions);
      }
      content.append(card);
    } else if (record.envelope?.t === "call" && record.callState === "follow-up") {
      const card = document.createElement("section");
      card.className = "call-event-card";
      const title = document.createElement("strong");
      title.textContent = "Call follow-up";
      const note = document.createElement("p");
      note.className = "message-text";
      note.textContent = record.text;
      card.append(title, note);
      content.append(card);
    } else if (record.envelope?.t === "call" && record.callState === "missed") {
      const card = document.createElement("section");
      card.className = "call-event-card";
      const title = document.createElement("strong");
      title.textContent = record.text;
      const actions = document.createElement("div");
      actions.className = "knock-actions";
      const callback = document.createElement("button");
      callback.type = "button";
      callback.textContent = "Call back";
      callback.addEventListener("click", async () => {
        await openConversation(record.row.conversation_id);
        await startCall(record.callMode || "audio");
      });
      const voiceNote = document.createElement("button");
      voiceNote.type = "button";
      voiceNote.textContent = "Leave a voice note";
      voiceNote.addEventListener("click", async () => {
        await openConversation(record.row.conversation_id);
        const recorder = $("#record-voice");
        recorder?.focus();
        recorder?.click();
      });
      actions.append(callback, voiceNote);
      card.append(title, actions);
      content.append(card);
    } else if (record.knockReplyText && !record.text) {
      const text = document.createElement("div");
      text.className = "message-text";
      text.textContent = record.knockReplyText;
      content.append(text);
    }
    if (record.envelope?.t === "decision") {
      const card = document.createElement("section");
      card.className = "decision-card";
      const title = document.createElement("strong");
      title.textContent = "Decision";
      const summary = document.createElement("p");
      summary.textContent = record.text || "A message was marked as a decision.";
      card.append(title, summary);
      if (record.decisionSource) {
        const source = document.createElement("button");
        source.type = "button";
        source.className = "text-button";
        source.textContent = "Open the original message";
        source.addEventListener("click", () => jumpToMessage(record.decisionSource));
        card.append(source);
      }
      content.append(card);
    } else if (record.envelope?.t === "loop" && !record.loopCompletion) {
      const card = document.createElement("section");
      card.className = "open-loop-card";
      const title = document.createElement("strong");
      title.textContent = record.loopCompleted ? "Completed loop" : "Open loop";
      const text = document.createElement("p");
      text.textContent = record.loopText || record.text || "Follow-up";
      card.append(title, text);
      const details = document.createElement("span");
      const due = record.loopDueAt ? " · due " + new Date(record.loopDueAt).toLocaleString() : "";
      details.textContent =
        "Assigned to " +
        loopMemberName(record.row.conversation_id, record.loopAssigneeId) +
        (record.loopCompleted ? " · completed by " + (record.loopCompletedBy || "a member") : due);
      card.append(details);
      if (record.loopSourceRef) {
        const source = document.createElement("button");
        source.type = "button";
        source.className = "text-button";
        source.textContent = "Open source message";
        source.addEventListener("click", () => jumpToMessage(record.loopSourceRef));
        card.append(source);
      }
      if (canCompleteLoop(record)) {
        const complete = document.createElement("button");
        complete.type = "button";
        complete.className = "secondary";
        complete.textContent = "Mark complete";
        complete.addEventListener("click", () => completeOpenLoop(record, complete));
        card.append(complete);
      }
      content.append(card);
    } else if (record.envelope?.t === "poll") {
      renderPollCard(record, content);
    } else if (record.envelope?.t === "event") {
      renderEventCard(record, content);
    } else if (record.envelope?.t === "moon" && record.moonCreate) {
      renderMoonCard(record, content);
    } else if (
      record.text &&
      record.envelope?.t !== "decision" &&
      record.envelope?.t !== "loop" &&
      !(record.envelope?.t === "call" && ["missed", "follow-up"].includes(record.callState))
    ) {
      const text = document.createElement("div");
      text.className = "message-text";
      appendMessageText(text, record.text, record.row.conversation_id);
      content.append(text);
    }
    const intentLabels = {
      "no-reply": "No reply needed",
      "reply-free": "Reply when free",
      "need-answer": "Need answer by",
      fyi: "FYI",
    };
    if (record.intent) {
      const chip = document.createElement("span");
      chip.className = "message-intent-chip";
      chip.textContent =
        record.intent === "need-answer" && record.intentDueAt
          ? `Need answer by ${new Date(record.intentDueAt).toLocaleString()}`
          : intentLabels[record.intent];
      content.append(chip);
    }
    if (record.loopSuggestion && !record.deleted && !record.expired) {
      const suggestion = document.createElement("section");
      suggestion.className = "loop-suggestion-card";
      const title = document.createElement("strong");
      title.textContent = "Possible follow-up";
      const detail = document.createElement("span");
      detail.textContent = "Only you can see this suggestion.";
      const create = document.createElement("button");
      create.type = "button";
      create.className = "text-button";
      create.textContent = "Create an open loop";
      create.addEventListener("click", () => openLoopComposer(record));
      suggestion.append(title, detail, create);
      content.append(suggestion);
    }
  }
  const history = record.element.querySelector(".message-edit-history");
  if (history) {
    history.replaceChildren();
    if (record.history.length) {
      history.classList.remove("hidden");
      const summary = document.createElement("summary");
      summary.textContent = "Edited · view history";
      history.append(summary);
      record.history.forEach((entry, index) => {
        const item = document.createElement("p");
        item.textContent = `${index + 1}. ${entry.text}`;
        history.append(item);
      });
    } else history.classList.add("hidden");
  }
  const reactions = record.element.querySelector(".message-reactions");
  if (reactions) {
    reactions.replaceChildren();
    const counts = new Map();
    for (const [, emoji] of record.reactions) counts.set(emoji, (counts.get(emoji) || 0) + 1);
    for (const [emoji, count] of counts) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "reaction-chip";
      chip.textContent = `${emoji} ${count}`;
      chip.setAttribute("aria-label", `${emoji}, ${count} reaction${count === 1 ? "" : "s"}`);
      chip.addEventListener("click", () => setReaction(record, messageReactionFor(record) === emoji ? null : emoji));
      reactions.append(chip);
    }
  }
  const status = record.element.querySelector(".message-status");
  if (status) {
    const values = [...record.receipts.values()];
    const conv = state.conversations.find((item) => Number(item.id) === Number(record.row.conversation_id));
    const seenCount = values.filter((value) => value === "seen").length;
    const deliveredCount = values.filter((value) => value === "delivered").length;
    const stateLabel = seenCount
      ? conv?.type === "group"
        ? `Seen by ${seenCount}`
        : "Seen"
      : deliveredCount
        ? conv?.type === "group"
          ? `Delivered to ${deliveredCount}`
          : "Delivered"
        : "Sent";
    status.textContent = stateLabel;
    status.setAttribute("aria-label", `Message ${stateLabel.toLowerCase()}`);
  }
  if (record.ready) queueLocalSearchRecordFromMessage(record);
  if (record.envelope?.t === "constellation" && $("#constellation-dialog")?.open) renderConstellation();
}
function renderMoonCard(record, content) {
  const thread = state.moons.get(moonMapKey(record.row.conversation_id, record.key));
  const card = document.createElement("section");
  card.className = "moon-card";
  const title = document.createElement("strong");
  title.textContent = record.moonTitle || thread?.title || "Moon";
  const summary = document.createElement("span");
  const count = thread?.entries.size || 0;
  summary.textContent = count + (count === 1 ? " reply" : " replies") + " · side thread";
  const open = document.createElement("button");
  open.type = "button";
  open.className = "secondary";
  open.textContent = "Open Moon";
  open.setAttribute("aria-label", `Open Moon: ${title.textContent}`);
  open.addEventListener("click", () => openMoonThread(record, record.key));
  card.append(title, summary, open);
  content.append(card);
}
function buildMessageActions(record) {
  const details = document.createElement("details");
  details.className = "message-actions";
  const summary = document.createElement("summary");
  summary.textContent = "•••";
  summary.setAttribute("aria-label", "Message actions");
  details.append(summary);
  const panel = document.createElement("div");
  panel.className = "message-action-panel";
  const add = (label, handler) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;
    button.addEventListener("click", () => {
      details.open = false;
      handler();
    });
    panel.append(button);
  };
  add("Reply", () => setReplyTarget(record));
  add("React", () => chooseReaction(record));
  const conversation = state.conversations.find((item) => Number(item.id) === Number(record.row.conversation_id));
  if (!record.deleted && !record.moonReply) {
    add("Open or start a Moon", () => openMoonThread(record, record.moonCreate ? record.key : ""));
  }
  if (
    conversation?.type === "group" &&
    !record.deleted &&
    !state.decisionMarkers.has(Number(conversation.id) + ":" + record.key)
  ) {
    add("Mark as decision", () => markMessageAsDecision(record));
  }
  if (conversation?.type === "group" && record.ready && !record.deleted && record.envelope?.t !== "constellation") {
    const pinned = collectConstellationItems(conversation.id).find((item) => item.sourceRef === record.key);
    const item = pinned || {
      sourceRef: record.key,
      kind: constellationKindFor(record),
      label: String(record.text || (record.row.attachment ? "Shared file" : "Shared item")).slice(0, 400),
    };
    add(pinned ? "Remove from Constellation" : "Add to Constellation", () =>
      setConstellationPin(conversation.id, item, !pinned)
    );
  }
  if (Number(record.row.sender_id) === Number(state.me.id)) {
    add("Edit", () => openMessageEdit(record));
    add("Delete for everyone", () => deleteMessageForEveryone(record));
  }
  details.append(panel);
  return details;
}
function decisionMarkerKey(conversationId, messageKey) {
  return Number(conversationId) + ":" + String(messageKey);
}
async function markMessageAsDecision(record) {
  if (!record || record.deleted) return;
  if (["decision", "loop"].includes(record.envelope?.t)) return;
  if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) return;
  if (!record.ready) {
    showMessageSendStatus("Unlock the message before marking it as a decision.");
    return;
  }
  const key = decisionMarkerKey(record.row.conversation_id, record.key);
  if (state.decisionMarkers.has(key)) return;
  state.decisionMarkers.add(key);
  refreshMessageRecord(record);
  try {
    await sendEncryptedEnvelope(
      record.row.conversation_id,
      "decision",
      {
        summary: (record.text || (record.row.attachment ? "Shared attachment" : "Message")).slice(0, 400),
        markedAt: Date.now(),
      },
      { ref: record.key }
    );
  } catch (error) {
    state.decisionMarkers.delete(key);
    refreshMessageRecord(record);
    showMessageSendStatus(error.message || "Could not mark this as a decision.");
  }
}
function setReplyTarget(record) {
  if (record.deleted) return;
  const text = record.text || (record.row.attachment ? "Encrypted attachment" : "Message");
  showReplyContext({
    ref: record.key,
    author: Number(record.row.sender_id) === Number(state.me.id) ? "You" : record.row.username || "Message",
    quote: text.slice(0, 180),
  });
  persistDraft(state.activeId);
}
function showReplyContext(reply) {
  state.replyTarget = reply;
  $("#reply-context-author").textContent = `Replying to ${state.replyTarget.author}`;
  $("#reply-context-text").textContent = state.replyTarget.quote;
  $("#reply-context").classList.remove("hidden");
  $("#message-input").focus();
}
function clearReplyTarget() {
  state.replyTarget = null;
  $("#reply-context")?.classList.add("hidden");
}
$("#reply-cancel")?.addEventListener("click", clearReplyTarget);
function messageReactionFor(record, userId = state.me.id) {
  return record.reactions.get(Number(userId)) || "";
}
async function chooseReaction(record) {
  if (record.deleted || !record.element?.isConnected) return;
  const current = messageReactionFor(record);
  const dialog = $("#message-reaction-dialog");
  $("#message-reaction-input").value = "";
  $("#message-reaction-status").textContent = "Choose a reaction, or enter a custom emoji.";
  $("#message-reaction-remove").classList.toggle("hidden", !current);
  dialog.querySelectorAll("[data-reaction]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.reaction === current));
  });
  state.reactionTarget = record;
  dialog.showModal();
  dialog.querySelector("[data-reaction]").focus();
}
async function setReaction(record, emoji, statusElement = null) {
  try {
    await sendMessageOperation("react", { emoji: emoji || null }, record.key, record.row.conversation_id);
    if (statusElement) statusElement.textContent = "Reaction saved.";
    return true;
  } catch (error) {
    const message = error.message || "Could not send this reaction.";
    if (statusElement) statusElement.textContent = message;
    else alert(message);
    return false;
  }
}
async function chooseReactionValue(emoji) {
  const record = state.reactionTarget;
  if (!record || record.deleted) return;
  const status = $("#message-reaction-status");
  const buttons = $("#message-reaction-dialog").querySelectorAll("button");
  buttons.forEach((button) => {
    button.disabled = true;
  });
  status.textContent = "Saving reaction…";
  const value = messageReactionFor(record) === emoji ? null : emoji;
  const saved = await setReaction(record, value, status);
  buttons.forEach((button) => {
    button.disabled = false;
  });
  if (saved) $("#message-reaction-dialog").close();
}
$("#message-reaction-dialog")
  ?.querySelectorAll("[data-reaction]")
  .forEach((button) => {
    button.addEventListener("click", () => chooseReactionValue(button.dataset.reaction));
  });
$("#message-reaction-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const record = state.reactionTarget;
  const emoji = [...$("#message-reaction-input").value.trim()].slice(0, 16).join("");
  if (!record || !emoji) {
    $("#message-reaction-status").textContent = "Enter an emoji to add a reaction.";
    return;
  }
  if (messageReactionFor(record) === emoji) {
    $("#message-reaction-status").textContent = "You already have this reaction.";
    return;
  }
  const submit = $("#message-reaction-submit");
  submit.disabled = true;
  const saved = await setReaction(record, emoji, $("#message-reaction-status"));
  submit.disabled = false;
  if (saved) $("#message-reaction-dialog").close();
});
$("#message-reaction-remove")?.addEventListener("click", async () => {
  const record = state.reactionTarget;
  if (!record) return;
  const remove = $("#message-reaction-remove");
  remove.disabled = true;
  const saved = await setReaction(record, null, $("#message-reaction-status"));
  remove.disabled = false;
  if (saved) $("#message-reaction-dialog").close();
});
$("#message-reaction-cancel")?.addEventListener("click", () => $("#message-reaction-dialog").close());
$("#message-reaction-dialog")?.addEventListener("close", () => {
  state.reactionTarget = null;
});
function openMessageEdit(record) {
  if (!record.ready || record.deleted || !record.text || Number(record.row.sender_id) !== Number(state.me.id)) return;
  state.editTarget = record;
  $("#message-edit-input").value = record.text;
  $("#message-edit-status").textContent = "Edits are signed and visible in message history.";
  $("#message-edit-dialog").showModal();
  $("#message-edit-input").focus();
}
$("#message-edit-cancel")?.addEventListener("click", () => $("#message-edit-dialog").close());
$("#message-edit-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const record = state.editTarget;
  const text = $("#message-edit-input").value.trim();
  if (!record || !text) return;
  const button = $("#message-edit-submit");
  button.disabled = true;
  try {
    await sendMessageOperation("edit", { text }, record.key, record.row.conversation_id);
    $("#message-edit-dialog").close();
    state.editTarget = null;
  } catch (error) {
    $("#message-edit-status").textContent = error.message || "Could not save this edit.";
  } finally {
    button.disabled = false;
  }
});
async function sendMessageOperation(type, body, ref, conversationId = state.activeId) {
  if (!OrbitE2EE.isUnlocked()) {
    const unlocked = await ensureE2EE();
    if (!unlocked) throw new Error("Unlock encryption before using message actions.");
    state.convKeyStatus.delete(Number(conversationId));
  }
  let status = state.convKeyStatus.get(Number(conversationId));
  if (!["ready", "awaiting-members"].includes(status))
    status = await refreshConversationEncryption(conversationId, { silent: true });
  if (!["ready", "awaiting-members"].includes(status))
    throw new Error("This conversation is not ready for encrypted message actions.");
  const clientMessageId = crypto.randomUUID();
  const bodyCipher = await OrbitE2EE.encryptEnvelope(conversationId, {
    t: type,
    id: clientMessageId,
    ref,
    ts: Date.now(),
    body,
    authorId: state.me.id,
  });
  return sendSocketMessage(conversationId, bodyCipher, clientMessageId);
}
function defaultExpiryForConversation(conversationId, sentAt) {
  const conversation = state.conversations.find((item) => Number(item.id) === Number(conversationId));
  if (conversation?.type !== "dm" || !Number.isInteger(Number(conversation.other_user_id))) return null;
  return OrbitAttentionCore.messageExpiry(state.attention, Number(conversation.other_user_id), sentAt);
}
async function sendEncryptedEnvelope(conversationId, type, body, options = {}) {
  const id = Number(conversationId);
  if (!OrbitE2EE.isUnlocked()) {
    const unlocked = await ensureE2EE();
    if (!unlocked) throw new Error("Unlock encryption before sending this message.");
  }
  let status = state.convKeyStatus.get(id);
  if (!["ready", "awaiting-members"].includes(status))
    status = await refreshConversationEncryption(id, { silent: true });
  if (!["ready", "awaiting-members"].includes(status))
    throw new Error("This conversation is not ready for end-to-end encryption.");
  const clientMessageId = options.id || crypto.randomUUID();
  const ts = Number(options.ts) || Date.now();
  const encryptedBody = await OrbitE2EE.encryptEnvelope(id, {
    t: type,
    id: clientMessageId,
    ref: options.ref ?? null,
    ts,
    body,
    authorId: state.me.id,
  });
  return sendSocketMessage(id, encryptedBody, clientMessageId, { notificationKind: type === "knock" ? "knock" : null });
}
async function sendEncryptedText(conversationId, text, options = {}) {
  const ts = Date.now();
  const body = { text: String(text), expiresAt: defaultExpiryForConversation(conversationId, ts) };
  let type = "text";
  let ref = null;
  if (options.replyRef) {
    type = "reply";
    ref = options.replyRef;
    body.quote = String(options.quote || "Message");
    body.quoteAuthor = String(options.quoteAuthor || "Message");
  }
  if (options.intent && ["no-reply", "reply-free", "need-answer", "fyi"].includes(options.intent)) {
    body.intent = options.intent;
    if (options.intent === "need-answer") body.dueAt = Number(options.dueAt);
    if (!options.replyRef) type = "intent";
  }
  if (Number.isSafeInteger(Number(options.remindAt)) && Number(options.remindAt) > 0)
    body.remindAt = Number(options.remindAt);
  const result = await sendEncryptedEnvelope(conversationId, type, body, { ts, ref });
  if (Number.isSafeInteger(Number(body.remindAt))) {
    const name = convName(
      state.conversations.find((item) => Number(item.id) === Number(conversationId)) || { type: "dm" }
    );
    schedulePulseReminder(
      `local-followup:${result?.id || crypto.randomUUID()}`,
      conversationId,
      body.remindAt,
      `Your follow-up with ${name} is due.`
    );
  }
  return result;
}
$("#send-knock").addEventListener("click", () => {
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  if (conversation?.type !== "dm") return;
  $("#knock-status").textContent = "The reason is encrypted with the Knock.";
  $("#knock-form").reset();
  $("#knock-dialog").showModal();
  $("#knock-form textarea[name=reason]").focus();
});
$("#knock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const conversation = state.conversations.find((item) => Number(item.id) === Number(state.activeId));
  const reason = String(new FormData(event.currentTarget).get("reason") || "").trim();
  if (conversation?.type !== "dm" || !reason) return;
  const submit = event.currentTarget.querySelector('button[type="submit"]');
  submit.disabled = true;
  $("#knock-status").textContent = "Encrypting Knock…";
  try {
    const result = await sendEncryptedEnvelope(conversation.id, "knock", { reason: reason.slice(0, 200) });
    $("#knock-dialog").close();
    event.currentTarget.reset();
    showMessageSendStatus(result?.queued ? "Encrypted Knock saved on this device." : "Encrypted Knock sent.", true);
  } catch (error) {
    $("#knock-status").textContent = error.message || "Could not send the encrypted Knock.";
  } finally {
    submit.disabled = false;
  }
});
function composerEnvelope(conversationId, text) {
  const ts = Date.now();
  const intent = $("#pulse-intent").value || null;
  let dueAt = null;
  if (intent === "need-answer") {
    dueAt = new Date($("#pulse-due").value).getTime();
    if (!Number.isSafeInteger(dueAt) || dueAt <= ts || dueAt > ts + 366 * 24 * 60 * 60 * 1000) {
      throw new Error("Choose a reply time in the next year.");
    }
  }
  const reply = state.replyTarget;
  const body = { text, expiresAt: defaultExpiryForConversation(conversationId, ts) };
  if (reply) {
    body.quote = reply.quote;
    body.quoteAuthor = reply.author;
  }
  if (intent) body.intent = intent;
  if (dueAt) body.dueAt = dueAt;
  return {
    t: reply ? "reply" : intent ? "intent" : "text",
    id: crypto.randomUUID(),
    ref: reply?.ref || null,
    ts,
    body,
    authorId: state.me.id,
  };
}
async function sendComposerEncrypted(conversationId, text) {
  const envelope = composerEnvelope(conversationId, text);
  const encryptedBody = await OrbitE2EE.encryptEnvelope(conversationId, envelope);
  return sendSocketMessage(conversationId, encryptedBody, envelope.id);
}
function sendSocketMessage(conversationId, body, clientMessageId, options = {}) {
  const queueOnFailure = options.queueOnFailure !== false;
  const notificationKind = options.notificationKind === "knock" ? "knock" : null;
  const keyEpoch = Number.isSafeInteger(options.keyEpoch)
    ? options.keyEpoch
    : String(body || "").startsWith("e2:v2:")
      ? OrbitCrypto.readMessageEnvelopeEpoch(body)
      : 0;
  const socket = state.socket;
  if (!socket?.connected) {
    return queueOnFailure
      ? queueSocketMessage(conversationId, body, clientMessageId, notificationKind, keyEpoch)
      : Promise.reject(new Error("Reconnect before sending this recovery share."));
  }
  return new Promise((resolve, reject) => {
    const payload = { conversationId, body, clientMessageId, keyEpoch };
    if (notificationKind) payload.notificationKind = notificationKind;
    socket.timeout(10000).emit("send-message", payload, (timeoutError, result) => {
      if (timeoutError) {
        if (!queueOnFailure)
          return reject(new Error("The server did not confirm this recovery share. Retry with the same share set."));
        queueSocketMessage(conversationId, body, clientMessageId, notificationKind, keyEpoch).then((queued) => {
          resolve(queued);
          if (state.socket?.connected) setTimeout(() => flushMessageOutbox(conversationId), 250);
        }, reject);
        return;
      }
      if (result?.error) return reject(new Error(result.error));
      if (!queueOnFailure && result?.ok !== true) {
        return reject(new Error("The server did not confirm this recovery share. Retry with the same share set."));
      }
      resolve(result);
    });
  });
}
async function deleteMessageForEveryone(record) {
  if (Number(record.row.sender_id) !== Number(state.me.id) || record.deleted) return;
  const accepted = confirm("Delete this message for everyone? Copies already seen cannot be recalled.");
  if (!accepted) return;
  try {
    await api(`/api/messages/${record.row.id}`, { method: "DELETE", body: { mode: "delete" } });
    try {
      await sendMessageOperation("delete", { deletedAt: Date.now() }, record.key, record.row.conversation_id);
    } catch (error) {
      console.warn("The tombstone was saved, but its signed operation could not be shared:", error.message);
    }
  } catch (error) {
    alert(error.message || "Could not delete this message for everyone.");
  }
}
$("#undo-send-button")?.addEventListener("click", async () => {
  if (!state.undoMessageId) return;
  const button = $("#undo-send-button");
  button.disabled = true;
  try {
    await api(`/api/messages/${state.undoMessageId}`, { method: "DELETE", body: { mode: "undo" } });
    $("#undo-send-notice").querySelector("span").textContent = "Message recalled.";
  } catch (error) {
    $("#undo-send-notice").querySelector("span").textContent = error.message || "Undo is no longer available.";
  } finally {
    state.undoMessageId = null;
    clearTimeout(state.undoTimer);
    button.disabled = false;
    setTimeout(() => $("#undo-send-notice")?.classList.add("hidden"), 2200);
  }
});
async function sendReceipt(message, receiptState) {
  return sendReceipts([message], receiptState);
}
function canSendReceiptForMessage(message) {
  if (!state.receiptsEnabled) return false;
  const conversation = state.conversations.find((item) => Number(item.id) === Number(message.conversation_id));
  if (conversation?.type === "dm") {
    return OrbitAttentionCore.allows(state.attention, Number(message.sender_id), "receipts");
  }
  return true;
}
async function sendReceipts(messages, receiptState) {
  if (!state.receiptsEnabled || !OrbitE2EE.isUnlocked() || !state.socket?.connected || !messages.length) return;
  const conversationId = Number(messages[0].conversation_id);
  const unique = [];
  for (const message of messages) {
    if (Number(message.conversation_id) !== conversationId) continue;
    if (!canSendReceiptForMessage(message)) continue;
    const key = `${message.id}:${receiptState}`;
    if (state.receiptSent.has(key)) continue;
    state.receiptSent.add(key);
    unique.push({ key, ref: messageKey(message) });
  }
  for (let index = 0; index < unique.length; index += 40) {
    const batch = unique.slice(index, index + 40);
    try {
      await sendMessageOperation(
        "receipt",
        { state: receiptState, refs: batch.map((item) => item.ref) },
        null,
        conversationId
      );
    } catch (error) {
      batch.forEach((item) => state.receiptSent.delete(item.key));
      console.warn("Receipt was not sent:", error.message);
    }
  }
}
async function jumpToMessage(ref, knownMessageId = null) {
  if (!ref) return;
  let id =
    Number(knownMessageId) ||
    (ref.startsWith("legacy:") ? Number(ref.slice(7)) : Number(state.messageByKey.get(ref)?.row.id));
  while ((!id || !document.getElementById("message-" + id)) && state.activeHasMore && state.activeNextBefore) {
    const previousBefore = state.activeNextBefore;
    const loaded = await loadOlderMessages();
    id =
      Number(knownMessageId) ||
      (ref.startsWith("legacy:") ? Number(ref.slice(7)) : Number(state.messageByKey.get(ref)?.row.id));
    if (!loaded || state.activeNextBefore === previousBefore) break;
  }
  const node = id ? document.getElementById("message-" + id) : null;
  if (!node) return;
  node.scrollIntoView({
    behavior: document.documentElement.dataset.motion === "off" ? "auto" : "smooth",
    block: "center",
  });
  node.classList.add("message-highlight");
  setTimeout(() => node.classList.remove("message-highlight"), 1400);
}

const LOCAL_SEARCH_CHUNK_RECORDS = 200;
function localSearchTimestamp(value) {
  if (Number.isSafeInteger(Number(value)) && Number(value) > 0) return Number(value);
  const source = String(value || "");
  const date = new Date(source.includes("T") ? source : source.replace(" ", "T") + "Z");
  const timestamp = date.getTime();
  return Number.isSafeInteger(timestamp) && timestamp >= 0 ? timestamp : 0;
}
function localSearchMapKey(record) {
  return String(record.conversationId) + ":" + record.messageKey;
}
function localSearchPersonId(conversationId, senderId) {
  const conversation = state.conversations.find((item) => Number(item.id) === Number(conversationId));
  return conversation?.type === "dm" ? Number(conversation.other_user_id) || Number(senderId) : Number(senderId);
}
function localSearchRecordFromMessage(row, values = {}) {
  const conversationId = Number(row.conversation_id);
  const senderId = Number(row.sender_id);
  const conversation = state.conversations.find((item) => Number(item.id) === conversationId);
  const envelope = values.envelope || null;
  const body = envelope?.body;
  const mergedText =
    values.text ??
    (envelope?.t === "constellation"
      ? String(body?.label || "Pinned item")
      : envelope?.t === "call" && body?.state === "missed"
        ? `Missed ${body.mode === "video" ? "video" : "voice"} call`
        : envelope?.t === "call" && body?.state === "follow-up"
          ? String(body.text || "Call follow-up")
          : OrbitLocalSearch.searchableText(body));
  const type = envelope?.t || values.type || "text";
  const constellationAction = body?.action === "remove" ? "remove" : body?.action === "pin" ? "add" : "";
  const constellationKind = String(body?.kind || "message").slice(0, 24);
  const record = {
    messageId: Number(row.id),
    conversationId,
    senderId,
    personId: localSearchPersonId(conversationId, senderId),
    timestamp: localSearchTimestamp(row.created_at),
    messageKey: messageKey(row),
    sourceRef:
      envelope?.t === "decision"
        ? String(envelope.ref || "")
        : envelope?.t === "loop" && envelope.body?.action !== "complete"
          ? String(envelope.body?.sourceMessageKey || envelope.ref || "")
          : envelope?.t === "constellation" && constellationAction && typeof body?.sourceRef === "string"
            ? `${constellationAction}|${constellationKind}|${body.sourceRef.slice(0, 120)}`
            : "",
    username: String(row.username || ""),
    conversationName: convName(conversation || { type: "dm" }),
    type,
    hasFile: Boolean(row.attachment_id || row.attachment),
    text: String(mergedText || ""),
    deleted: Boolean(row.deleted_at || values.deleted),
    expired: Boolean(values.expired),
  };
  return OrbitLocalSearch.normalizeRecord(record);
}
function queueLocalSearchRecord(record) {
  if (!record || !OrbitE2EE.isUnlocked() || !state.me) return;
  const safe = OrbitLocalSearch.normalizeRecord(record);
  if (!safe) return;
  state.localSearchRecords.set(localSearchMapKey(safe), safe);
  const conversationId = Number(safe.conversationId);
  state.localSearchDirtyConversations.add(conversationId);
  if (state.localSearchLoaded) scheduleLocalSearchWrite(conversationId);
  if ($("#message-search-dialog")?.open) {
    populateMessageSearchPeople();
    renderMessageSearch();
  }
}
function applyLocalSearchOperation(operation) {
  const envelope = operation?.envelope;
  const row = operation?.row;
  if (!["edit", "delete"].includes(envelope?.t) || typeof envelope.ref !== "string" || !row) return false;
  const key = String(Number(row.conversation_id)) + ":" + envelope.ref;
  const current = state.localSearchRecords.get(key);
  if (!current || current.deleted || current.expired) return false;
  const target = {
    row: { sender_id: current.senderId },
    text: current.text,
    history: [],
    reactions: new Map(),
    receipts: new Map(),
    deleted: current.deleted,
    ready: true,
  };
  if (!OrbitMessageCore.applyOperation(target, envelope, row.sender_id, state.me?.id)) return false;
  const updated = OrbitLocalSearch.normalizeRecord({
    ...current,
    text: target.deleted ? "" : target.text,
    deleted: target.deleted,
  });
  if (!updated) return false;
  state.localSearchRecords.set(key, updated);
  state.localSearchDirtyConversations.add(Number(updated.conversationId));
  if (state.localSearchLoaded) scheduleLocalSearchWrite(updated.conversationId);
  if ($("#message-search-dialog")?.open) renderMessageSearch();
  if ($("#constellation-dialog")?.open) renderConstellation();
  return true;
}
function queueLocalSearchRecordFromMessage(record) {
  if (
    !record?.ready ||
    (record.element?.classList.contains("message-operation") &&
      !record.moonReply &&
      record.envelope?.t !== "constellation") ||
    !OrbitE2EE.isUnlocked() ||
    !state.me
  )
    return;
  const deleted = Boolean(record.deleted || record.row.deleted_at);
  const text =
    deleted || record.expired
      ? ""
      : OrbitLocalSearch.searchableText({
          text: record.text,
          quote: record.quote,
          quoteAuthor: record.quoteAuthor,
          reason: record.knockReason,
          reply: record.knockReplyText,
        });
  queueLocalSearchRecord(
    localSearchRecordFromMessage(record.row, {
      envelope: record.envelope,
      text,
      deleted,
      expired: record.expired,
    })
  );
}
function scheduleLocalSearchWrite(conversationId) {
  if (!state.localSearchLoaded || !OrbitE2EE.isUnlocked() || !state.me) return;
  const id = Number(conversationId);
  const key = String(id);
  const previousTimer = state.localSearchWriteTimers.get(key);
  if (previousTimer) clearTimeout(previousTimer);
  const timer = setTimeout(() => {
    state.localSearchWriteTimers.delete(key);
    const previous = state.localSearchWriteChains.get(key) || Promise.resolve();
    const write = previous.catch(() => {}).then(() => persistLocalSearchConversation(id));
    state.localSearchWriteChains.set(key, write);
    write
      .catch((error) => {
        if ($("#message-search-dialog")?.open)
          $("#message-search-state").textContent =
            "Could not save the encrypted local index: " + (error.message || "storage error");
        else console.warn("Could not save the local message index:", error);
      })
      .finally(() => {
        if (state.localSearchWriteChains.get(key) === write) state.localSearchWriteChains.delete(key);
      });
  }, 350);
  state.localSearchWriteTimers.set(key, timer);
}
async function persistLocalSearchConversation(conversationId) {
  if (!OrbitE2EE.isUnlocked() || !state.me) return;
  const userId = Number(state.me.id);
  const id = Number(conversationId);
  const records = [...state.localSearchRecords.values()]
    .filter((record) => Number(record.conversationId) === id)
    .sort((left, right) => left.messageId - right.messageId);
  const ciphertexts = [];
  for (let index = 0; index < records.length; index += LOCAL_SEARCH_CHUNK_RECORDS) {
    if (!OrbitE2EE.isUnlocked() || Number(state.me?.id) !== userId) return;
    ciphertexts.push(
      await OrbitE2EE.encryptIdentityLocalData("message-search", {
        v: 1,
        conversationId: id,
        records: records.slice(index, index + LOCAL_SEARCH_CHUNK_RECORDS),
      })
    );
  }
  if (!OrbitE2EE.isUnlocked() || Number(state.me?.id) !== userId) return;
  await OrbitLocalSearch.putIndex(userId, id, ciphertexts, records.length);
  state.localSearchDirtyConversations.delete(id);
}
async function loadLocalSearchIndexes() {
  if (!state.me || !OrbitE2EE.isUnlocked())
    throw new Error("Unlock encryption before searching messages on this device.");
  if (state.localSearchLoaded) return;
  if (state.localSearchLoadPromise) return state.localSearchLoadPromise;
  const userId = Number(state.me.id);
  const accessToken = state.draftLoadToken;
  const currentRecords = [...state.localSearchRecords.values()];
  const dirtyConversations = new Set(state.localSearchDirtyConversations);
  state.localSearchLoadPromise = (async () => {
    const restored = new Map();
    let indexedCount = 0;
    let unreadableChunks = 0;
    for (const conversation of state.conversations) {
      if (!OrbitE2EE.isUnlocked() || accessToken !== state.draftLoadToken || Number(state.me?.id) !== userId) {
        throw new Error("Search stopped because encryption was locked.");
      }
      const chunks = await OrbitLocalSearch.getIndex(userId, conversation.id);
      for (const ciphertext of chunks) {
        let payload;
        try {
          payload = await OrbitE2EE.decryptIdentityLocalData("message-search", ciphertext);
        } catch (error) {
          if (!OrbitE2EE.isUnlocked() || accessToken !== state.draftLoadToken) throw error;
          unreadableChunks++;
          continue;
        }
        if (
          payload.v !== 1 ||
          Number(payload.conversationId) !== Number(conversation.id) ||
          !Array.isArray(payload.records)
        )
          continue;
        for (const item of payload.records.slice(0, LOCAL_SEARCH_CHUNK_RECORDS)) {
          const record = OrbitLocalSearch.normalizeRecord(item);
          if (!record || Number(record.conversationId) !== Number(conversation.id)) continue;
          restored.set(localSearchMapKey(record), record);
        }
      }
      indexedCount += chunks.length;
    }
    for (const record of currentRecords) restored.set(localSearchMapKey(record), record);
    state.localSearchRecords = restored;
    state.localSearchLoaded = true;
    state.localSearchDirtyConversations = dirtyConversations;
    for (const record of restored.values()) {
      if (record.type === "decision" && record.sourceRef) {
        state.decisionMarkers.add(Number(record.conversationId) + ":" + record.sourceRef);
      }
      if (record.type === "loop" && record.sourceRef) {
        state.loopCreatedRefs.add(Number(record.conversationId) + ":" + record.sourceRef);
      }
    }
    for (const operations of state.pendingMessageOps.values()) {
      for (const operation of operations) applyLocalSearchOperation(operation);
    }
    for (const message of state.messageByKey.values()) {
      if (message.envelope && ["edit", "delete"].includes(message.envelope.t)) {
        applyLocalSearchOperation({ row: message.row, envelope: message.envelope });
      }
    }
    populateMessageSearchOptions();
    renderMessageSearch();
    const totalRecords = restored.size;
    $("#message-search-state").textContent =
      (totalRecords
        ? totalRecords.toLocaleString() +
          " messages indexed across " +
          indexedCount.toLocaleString() +
          " encrypted local chunks. Search stays on this device."
        : "Local search is ready on this device.") +
      (unreadableChunks
        ? " " + unreadableChunks.toLocaleString() + " old chunk(s) could not be opened; reindex to replace them."
        : "");
    for (const id of dirtyConversations) scheduleLocalSearchWrite(id);
  })().finally(() => {
    state.localSearchLoadPromise = null;
  });
  return state.localSearchLoadPromise;
}
function populateMessageSearchOptions() {
  const conversationSelect = $("#message-search-conversation");
  const selectedConversation = conversationSelect.value || "all";
  conversationSelect.replaceChildren(new Option("All conversations", "all"));
  sortedConversations().forEach((conversation) => {
    conversationSelect.add(new Option(convName(conversation), String(conversation.id)));
  });
  if ([...conversationSelect.options].some((option) => option.value === selectedConversation))
    conversationSelect.value = selectedConversation;
  populateMessageSearchPeople();
}
function populateMessageSearchPeople() {
  const select = $("#message-search-person");
  if (!select) return;
  const selected = select.value || "all";
  const people = new Map();
  for (const record of state.localSearchRecords.values()) {
    const conversation = state.conversations.find((item) => Number(item.id) === Number(record.conversationId));
    const name = conversation?.type === "dm" ? convName(conversation) : record.username || "Group member";
    if (!people.has(Number(record.personId))) people.set(Number(record.personId), name);
  }
  select.replaceChildren(new Option("Anyone", "all"));
  [...people.entries()]
    .sort((left, right) => left[1].localeCompare(right[1]))
    .forEach(([id, name]) => {
      select.add(new Option(name, String(id)));
    });
  if ([...select.options].some((option) => option.value === selected)) select.value = selected;
}
function messageSearchFilters() {
  const day = (value) => {
    if (!value) return 0;
    const parsed = new Date(value + "T00:00:00").getTime();
    return Number.isSafeInteger(parsed) ? parsed : 0;
  };
  const after = day($("#message-search-from").value);
  const before = day($("#message-search-to").value);
  return {
    query: $("#message-search-query").value,
    conversationId:
      $("#message-search-conversation").value === "all" ? 0 : Number($("#message-search-conversation").value),
    personId: $("#message-search-person").value === "all" ? 0 : Number($("#message-search-person").value),
    ring: $("#message-search-ring").value,
    type: $("#message-search-type").value,
    hasFile: $("#message-search-has-file").value,
    from: after,
    to: before ? before + 86_400_000 - 1 : 0,
    ringForPerson: (userId) => OrbitAttentionCore.ringForContact(state.attention, userId),
    limit: 100,
  };
}
function renderMessageSearch() {
  const host = $("#message-search-results");
  if (!host || !$("#message-search-dialog")?.open) {
    host?.replaceChildren();
    return;
  }
  const results = OrbitLocalSearch.searchRecords([...state.localSearchRecords.values()], messageSearchFilters());
  host.replaceChildren();
  if (!results.length) {
    const empty = document.createElement("p");
    empty.className = "tiny muted";
    empty.textContent = state.localSearchRecords.size
      ? "No messages match these filters."
      : "No local history is indexed yet. Use “Index history on this device” to search your messages.";
    host.append(empty);
    updateMessageSearchWarp();
    return;
  }
  results.forEach((record) => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "message-search-result";
    item.setAttribute("role", "listitem");
    const heading = document.createElement("strong");
    const conversation = state.conversations.find((value) => Number(value.id) === Number(record.conversationId));
    const person = conversation?.type === "dm" ? convName(conversation) : record.username || "Group member";
    heading.textContent = person + " · " + new Date(record.timestamp).toLocaleString();
    const excerpt = document.createElement("span");
    excerpt.textContent = record.deleted
      ? "This message was deleted."
      : record.text || (record.hasFile ? "Encrypted attachment" : "Message");
    item.append(heading, excerpt);
    item.addEventListener("click", async () => {
      $("#message-search-dialog").close();
      await openConversation(record.conversationId);
      await jumpToMessage(record.messageKey, record.messageId);
    });
    host.append(item);
  });
  updateMessageSearchWarp();
}
function updateMessageSearchWarp() {
  const slider = $("#message-search-warp");
  const output = $("#message-search-warp-date");
  const open = $("#message-search-warp-open");
  if (!slider || !output || !open) return;
  const filter = $("#message-search-conversation").value;
  const records = [...state.localSearchRecords.values()].filter(
    (record) =>
      !record.deleted &&
      !record.expired &&
      (!filter || filter === "all" || Number(record.conversationId) === Number(filter))
  );
  if (!records.length) {
    slider.disabled = true;
    open.disabled = true;
    slider.min = "0";
    slider.max = "0";
    slider.value = "0";
    output.textContent = "Index a message to set the range.";
    return;
  }
  const times = records.map((record) => record.timestamp);
  const min = times.reduce((value, next) => Math.min(value, next), Number.MAX_SAFE_INTEGER);
  const max = times.reduce((value, next) => Math.max(value, next), 0);
  slider.min = String(min);
  slider.max = String(max);
  if (!slider.value || Number(slider.value) < min || Number(slider.value) > max) slider.value = String(max);
  slider.disabled = min === max;
  const nearest = OrbitLocalSearch.nearestRecord(records, Number(slider.value));
  output.textContent = nearest
    ? new Date(nearest.timestamp).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" })
    : "No message near this date.";
  open.disabled = !nearest;
  open.dataset.messageKey = nearest?.messageKey || "";
  open.dataset.conversationId = nearest ? String(nearest.conversationId) : "";
  open.dataset.messageId = nearest ? String(nearest.messageId) : "";
}
async function openMessageSearch() {
  if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) return;
  if (!state.me) return;
  $("#message-search-dialog").showModal();
  populateMessageSearchOptions();
  $("#message-search-state").textContent = "Loading the encrypted index from this device…";
  try {
    await loadLocalSearchIndexes();
    $("#message-search-query").focus();
  } catch (error) {
    $("#message-search-state").textContent = error.message || "Could not read the local search index.";
  }
}
async function indexLocalMessageHistory(targetConversationId = null, statusElement = $("#message-search-state")) {
  if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) return;
  if (state.localSearchIndexJob) return;
  const job = { cancelled: false };
  state.localSearchIndexJob = job;
  const decisionLogMode = statusElement === $("#decision-log-state");
  const constellationMode = statusElement === $("#constellation-status");
  const indexButton = decisionLogMode
    ? $("#decision-log-index")
    : constellationMode
      ? $("#constellation-index")
      : $("#message-search-index");
  const cancelButton = decisionLogMode
    ? $("#decision-log-cancel-index")
    : constellationMode
      ? $("#constellation-cancel-index")
      : $("#message-search-cancel-index");
  indexButton.disabled = true;
  cancelButton.classList.remove("hidden");
  const conversations = targetConversationId
    ? state.conversations.filter((conversation) => Number(conversation.id) === Number(targetConversationId))
    : [...state.conversations];
  let indexedMessages = 0;
  let unreadableMessages = 0;
  let failedConversations = 0;
  let cancelled = false;
  try {
    await loadLocalSearchIndexes();
    for (let conversationIndex = 0; conversationIndex < conversations.length; conversationIndex++) {
      if (job.cancelled || !OrbitE2EE.isUnlocked()) {
        cancelled = true;
        break;
      }
      const conversation = conversations[conversationIndex];
      let rows = [];
      let before = null;
      let conversationUnreadable = 0;
      try {
        do {
          if (job.cancelled || !OrbitE2EE.isUnlocked()) {
            cancelled = true;
            break;
          }
          const url = "/api/conversations/" + conversation.id + "/messages" + (before ? "?before=" + before : "");
          const page = await api(url);
          rows.push(...page.messages);
          before = page.hasMore ? page.nextBefore : null;
          statusElement.textContent =
            "Indexing " + convName(conversation) + " · " + rows.length.toLocaleString() + " messages read.";
        } while (before);
      } catch (error) {
        failedConversations++;
        statusElement.textContent =
          "Could not index " + convName(conversation) + ": " + (error.message || "network or storage error");
        continue;
      }
      rows.sort((left, right) => Number(left.id) - Number(right.id));
      const indexed = new Map();
      for (const row of rows) {
        if (job.cancelled || !OrbitE2EE.isUnlocked()) {
          cancelled = true;
          break;
        }
        if (row.deleted_at) {
          const tombstone = localSearchRecordFromMessage(row, { deleted: true });
          if (tombstone) indexed.set(localSearchMapKey(tombstone), tombstone);
          continue;
        }
        const body = String(row.body || "");
        if (body.startsWith("e2:v2:")) {
          const result = await OrbitE2EE.tryDecryptEnvelope(
            row.conversation_id,
            body,
            row.sender_id,
            row.signature_public_key,
            row.client_message_id,
            row.key_epoch
          );
          if (!OrbitE2EE.isUnlocked()) {
            cancelled = true;
            break;
          }
          if (!result.ok) {
            unreadableMessages++;
            conversationUnreadable++;
            continue;
          }
          const envelope = result.envelope;
          if (envelope.t === "vote" || (envelope.t === "loop" && envelope.body?.action === "complete")) continue;
          if (["react", "edit", "delete", "receipt"].includes(envelope.t)) {
            const operations = OrbitMessageCore.expandReceiptBatch(envelope) || [envelope];
            for (const operation of operations) {
              const target = indexed.get(operation.ref);
              if (
                target &&
                OrbitMessageCore.applyOperation(target, operation, row.sender_id, state.me.id) &&
                target.deleted
              )
                target.text = "";
            }
            continue;
          }
          const record = localSearchRecordFromMessage(row, { envelope });
          if (!record) {
            unreadableMessages++;
            conversationUnreadable++;
            continue;
          }
          const messageRecord = {
            ...record,
            row: { sender_id: record.senderId },
            text: record.text,
            history: [],
            reactions: new Map(),
            receipts: new Map(),
            deleted: record.deleted,
            ready: true,
          };
          indexed.set(record.messageKey, messageRecord);
          continue;
        }
        if (body.startsWith("e2:v1:")) {
          const result = await OrbitE2EE.tryDecryptBody(row.conversation_id, body, row.key_epoch);
          if (!OrbitE2EE.isUnlocked()) {
            cancelled = true;
            break;
          }
          if (!result.ok) {
            unreadableMessages++;
            conversationUnreadable++;
            continue;
          }
          const record = localSearchRecordFromMessage(row, { text: result.text });
          if (record) indexed.set(record.messageKey, record);
          else {
            unreadableMessages++;
            conversationUnreadable++;
          }
          continue;
        }
        const record = localSearchRecordFromMessage(row, { text: body });
        if (record) indexed.set(record.messageKey, record);
      }
      const conversationRecords = [...indexed.values()]
        .map((record) => {
          const source = { ...record, text: record.deleted ? "" : record.text };
          return OrbitLocalSearch.normalizeRecord(source);
        })
        .filter(Boolean);
      const prior = [...state.localSearchRecords.values()].filter(
        (record) => Number(record.conversationId) === Number(conversation.id)
      );
      const merged = new Map(prior.map((record) => [record.messageKey, record]));
      conversationRecords.forEach((record) => merged.set(record.messageKey, record));
      const finalRecords = cancelled || conversationUnreadable ? [...merged.values()] : conversationRecords;
      for (const [key, record] of state.localSearchRecords) {
        if (Number(record.conversationId) === Number(conversation.id)) state.localSearchRecords.delete(key);
      }
      finalRecords.forEach((record) => state.localSearchRecords.set(localSearchMapKey(record), record));
      finalRecords.forEach((record) => {
        if (record.type === "decision" && record.sourceRef) {
          state.decisionMarkers.add(Number(record.conversationId) + ":" + record.sourceRef);
        }
        if (record.type === "loop" && record.sourceRef) {
          state.loopCreatedRefs.add(Number(record.conversationId) + ":" + record.sourceRef);
        }
      });
      state.localSearchDirtyConversations.add(Number(conversation.id));
      if (OrbitE2EE.isUnlocked()) await persistLocalSearchConversation(conversation.id);
      indexedMessages += conversationRecords.length;
      populateMessageSearchPeople();
      renderMessageSearch();
      if (cancelled) break;
    }
    const suffix = unreadableMessages
      ? " " + unreadableMessages.toLocaleString() + " message(s) could not be verified or decrypted and were skipped."
      : "";
    const failures = failedConversations ? " " + failedConversations + " conversation(s) could not be fetched." : "";
    statusElement.textContent =
      (cancelled ? "Indexing stopped. " : "Local indexing complete. ") +
      indexedMessages.toLocaleString() +
      " messages processed." +
      suffix +
      failures +
      (navigator.onLine ? "" : " Offline; saved local results remain available.");
  } catch (error) {
    statusElement.textContent = "Indexing stopped: " + (error.message || "local storage or encryption error");
  } finally {
    state.localSearchIndexJob = null;
    indexButton.disabled = false;
    cancelButton.classList.add("hidden");
    populateMessageSearchPeople();
    renderMessageSearch();
    renderDecisionLog();
    renderConstellation();
  }
}
$("#open-message-search")?.addEventListener("click", openMessageSearch);
$("#message-search-cancel-index")?.addEventListener("click", () => {
  if (state.localSearchIndexJob) state.localSearchIndexJob.cancelled = true;
});
$("#message-search-index")?.addEventListener("click", () => indexLocalMessageHistory());
$("#message-search-cancel")?.addEventListener("click", () => $("#message-search-dialog").close());
$("#message-search-dialog")
  ?.querySelectorAll("[data-close='message-search-dialog']")
  .forEach((button) => {
    button.addEventListener("click", () => $("#message-search-dialog").close());
  });
$("#message-search-dialog")
  ?.querySelectorAll("input,select")
  .forEach((control) => {
    control.addEventListener("input", renderMessageSearch);
    control.addEventListener("change", renderMessageSearch);
  });
$("#message-search-warp")?.addEventListener("input", updateMessageSearchWarp);
$("#message-search-warp-open")?.addEventListener("click", async (event) => {
  const button = event.currentTarget;
  const conversationId = Number(button.dataset.conversationId);
  if (!conversationId || !button.dataset.messageKey) return;
  const messageKey = button.dataset.messageKey;
  const messageId = Number(button.dataset.messageId);
  $("#message-search-dialog").close();
  await openConversation(conversationId);
  await jumpToMessage(messageKey, messageId);
});
// Legacy (pre-encryption) attachments keep the authorized /api/files/:id path.
function buildLegacyAttachment(bubble, m) {
  const url = `/api/files/${encodeURIComponent(m.attachment_id)}`;
  const mime = String(m.attachment_mime || "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  if (mime.startsWith("image/")) {
    const imageButton = document.createElement("button");
    imageButton.type = "button";
    imageButton.className = "chat-image-button";
    imageButton.setAttribute("aria-label", `View image ${m.attachment_name || "attachment"}`);
    const img = document.createElement("img");
    img.className = "chat-image";
    img.src = url;
    img.alt = m.attachment_name || "Shared image";
    img.loading = "lazy";
    img.decoding = "async";
    img.addEventListener(
      "error",
      () => {
        imageButton.classList.add("image-load-failed");
        imageButton.textContent = `Image unavailable: ${m.attachment_name || "attachment"}`;
        imageButton.disabled = true;
      },
      { once: true }
    );
    imageButton.append(img);
    imageButton.addEventListener("click", () => openImageViewer(url, img.alt));
    bubble.append(imageButton);
    const imageName = document.createElement("div");
    imageName.className = "attachment-caption";
    imageName.textContent = `${m.attachment_name || "Image"} · ${formatBytes(m.attachment_size)}`;
    bubble.append(imageName);
  } else if (mime.startsWith("audio/")) {
    const voice = document.createElement("div");
    voice.className = "voice-note";
    const audio = document.createElement("audio");
    audio.preload = "metadata";
    audio.src = url;
    audio.setAttribute("playsinline", "");
    const play = document.createElement("button");
    play.type = "button";
    play.className = "voice-play";
    play.textContent = "▶";
    play.setAttribute("aria-label", "Play voice message");
    const progress = document.createElement("input");
    progress.type = "range";
    progress.min = "0";
    progress.max = "1000";
    progress.value = "0";
    progress.className = "voice-progress";
    progress.setAttribute("aria-label", "Voice message position");
    const time = document.createElement("span");
    time.className = "voice-time";
    time.textContent = "0:00";
    const durationText = () => (Number.isFinite(audio.duration) ? formatAudioTime(audio.duration) : "--:--");
    audio.addEventListener("loadedmetadata", () => {
      time.textContent = `0:00 / ${durationText()}`;
    });
    audio.addEventListener("durationchange", () => {
      if (!audio.paused) time.textContent = `${formatAudioTime(audio.currentTime)} / ${durationText()}`;
    });
    audio.addEventListener("timeupdate", () => {
      if (Number.isFinite(audio.duration) && audio.duration > 0)
        progress.value = String(Math.round((audio.currentTime / audio.duration) * 1000));
      time.textContent = `${formatAudioTime(audio.currentTime)} / ${durationText()}`;
    });
    audio.addEventListener("ended", () => {
      play.textContent = "▶";
      play.setAttribute("aria-label", "Play voice message");
      progress.value = "0";
    });
    audio.addEventListener("error", () => {
      time.textContent = "Audio unavailable";
      play.disabled = true;
    });
    play.addEventListener("click", async () => {
      if (audio.paused) {
        document.querySelectorAll(".voice-note audio").forEach((other) => {
          if (other !== audio) {
            other.pause();
            const b = other.parentElement.querySelector(".voice-play");
            if (b) b.textContent = "▶";
          }
        });
        try {
          await audio.play();
          play.textContent = "Ⅱ";
          play.setAttribute("aria-label", "Pause voice message");
        } catch (error) {
          time.textContent = "Tap to retry";
        }
      } else {
        audio.pause();
        play.textContent = "▶";
        play.setAttribute("aria-label", "Play voice message");
      }
    });
    progress.addEventListener("input", () => {
      if (Number.isFinite(audio.duration) && audio.duration > 0)
        audio.currentTime = (Number(progress.value) / 1000) * audio.duration;
    });
    voice.append(audio, play, progress, time);
    bubble.append(voice);
    const download = document.createElement("a");
    download.className = "attachment-download";
    download.href = url;
    download.download = m.attachment_name || "voice-message";
    download.textContent = `Download voice message (${formatBytes(m.attachment_size)})`;
    bubble.append(download);
  } else {
    const link = document.createElement("a");
    link.className = "attachment";
    link.href = url;
    link.download = m.attachment_name || "attachment";
    link.textContent = `↧ ${m.attachment_name || "Attachment"} (${formatBytes(m.attachment_size)})`;
    bubble.append(link);
  }
}
// Encrypted attachments: decrypt the manifest on demand and build a category-
// specific card. Nothing is auto-fetched inline except small media previews.
function buildE2eeAttachmentSync(bubble, m) {
  const card = document.createElement("div");
  card.className = "attachment-card";
  const title = document.createElement("div");
  title.className = "attachment-card-title";
  title.textContent = m.attachment.status === "complete" ? "🔒 Encrypted attachment" : "🔒 Uploading…";
  const caption = document.createElement("div");
  caption.className = "attachment-card-caption muted";
  caption.textContent = `${formatBytes(m.attachment.size)}`;
  card.append(title, caption);
  bubble.append(card);
  renderE2eeAttachmentCard(card, m).catch((error) => renderE2eeAttachmentCardError(card, error));
}
async function getAttachmentManifest(m) {
  const cacheKey = m.attachment.id;
  if (state.manifestCache.has(cacheKey)) return state.manifestCache.get(cacheKey);
  if (!OrbitE2EE.isUnlocked()) throw Object.assign(new Error("locked"), { code: "locked" });
  const accessToken = state.draftLoadToken;
  const manifest = await OrbitE2EE.openManifest(m.conversation_id, m.attachment.metaCipher, m.attachment.keyEpoch);
  if (!OrbitE2EE.isUnlocked() || accessToken !== state.draftLoadToken) {
    throw Object.assign(new Error("locked"), { code: "locked" });
  }
  state.manifestCache.set(cacheKey, manifest);
  return manifest;
}
const CATEGORY_ICONS = { image: "🖼", video: "🎬", audio: "🎧", document: "📄", archive: "🗜" };
async function renderE2eeAttachmentCard(card, m) {
  let manifest;
  try {
    manifest = await getAttachmentManifest(m);
  } catch (error) {
    if (error.code === "locked" || /locked/i.test(String(error.message))) {
      card.classList.add("locked");
      const retry = document.createElement("button");
      retry.type = "button";
      retry.className = "secondary tiny";
      retry.textContent = "Unlock to view";
      retry.addEventListener("click", async () => {
        const unlocked = await ensureE2EE();
        if (unlocked) {
          card.classList.remove("locked");
          renderE2eeAttachmentCard(card, m).catch((error) => renderE2eeAttachmentCardError(card, error));
        }
      });
      card.querySelector(".attachment-card-caption")?.before(retry);
      return;
    }
    throw error;
  }
  card.querySelector(".attachment-card-title").textContent =
    `${CATEGORY_ICONS[manifest.category] || "📄"} ${manifest.name || "attachment"}`;
  card.querySelector(".attachment-card-caption").textContent =
    `${manifest.mime || "file"} · ${formatBytes(manifest.size)} · encrypted`;
  const actions = document.createElement("div");
  actions.className = "attachment-card-actions";
  const canPreview =
    !manifest.downloadOnly &&
    ["image", "audio", "video"].includes(manifest.category) &&
    manifest.size <= AttachmentTransfer.CONFIG.previewMaxBytes;
  let previewButton = null;
  if (canPreview) {
    previewButton = document.createElement("button");
    previewButton.type = "button";
    previewButton.className = "secondary tiny";
    previewButton.textContent = manifest.category === "image" ? "Decrypt & view" : "Decrypt & play";
    previewButton.addEventListener("click", () => {
      previewButton.disabled = true;
      previewButton.textContent = "Decrypting…";
      startE2eePreview(m, {
        onProgress: (p) => {
          previewButton.textContent = `Decrypting ${p.percent || 0}%`;
        },
        onReady: (media) => {
          const holder = document.createElement("div");
          holder.className = "attachment-card-media";
          holder.append(media);
          actions.before(holder);
          previewButton.disabled = false;
          previewButton.textContent = "Replay";
        },
        onRestore: () => {
          previewButton.disabled = false;
          previewButton.textContent = canPreview
            ? manifest.category === "image"
              ? "Decrypt & view"
              : "Decrypt & play"
            : "Decrypt & play";
        },
      });
    });
    actions.append(previewButton);
  }
  const saveButton = document.createElement("button");
  saveButton.type = "button";
  saveButton.className = "secondary tiny";
  saveButton.textContent = manifest.size > AttachmentTransfer.CONFIG.previewMaxBytes ? "Save as…" : "Save";
  saveButton.addEventListener("click", () => startE2eeSave(m, manifest));
  actions.append(saveButton);
  card.append(actions);
  const conversation = state.conversations.find((item) => Number(item.id) === Number(m.conversation_id));
  const senderId = Number(m.sender_id);
  const contactId = senderId === Number(state.me.id) ? Number(conversation?.other_user_id) : senderId;
  const ring = OrbitAttentionCore.ringForContact(state.attention, contactId);
  const smallImage =
    manifest.category === "image" &&
    manifest.size < 2 * 1024 * 1024 &&
    !manifest.downloadOnly &&
    state.attention.rules[ring].autoDownload === "small-images";
  if (smallImage && previewButton && !state.autoPreviewedAttachments.has(m.attachment.id)) {
    state.autoPreviewedAttachments.add(m.attachment.id);
    queueMicrotask(() => previewButton?.click());
  }
}
function renderE2eeAttachmentCardError(card, error) {
  card.classList.add("error");
  card.querySelector(".attachment-card-caption").textContent = error?.message || "Attachment unavailable.";
}
function mediaElementFor(manifest, objectUrl) {
  if (manifest.category === "image") {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "chat-image-button";
    const img = document.createElement("img");
    img.className = "chat-image";
    img.src = objectUrl;
    img.alt = manifest.name || "Shared image";
    button.append(img);
    button.addEventListener("click", () => openImageViewer(objectUrl, img.alt));
    return button;
  }
  if (manifest.category === "audio" || manifest.category === "video") {
    const element = manifest.category === "audio" ? document.createElement("audio") : document.createElement("video");
    element.src = objectUrl;
    element.controls = true;
    element.preload = "metadata";
    element.className = "e2ee-media";
    if (manifest.category === "video") element.setAttribute("playsinline", "");
    return element;
  }
  return null;
}
const previewObjectUrls = new Map();
const activePreviewTransfers = new Set();
function startE2eePreview(m, callbacks = {}) {
  const existing = previewObjectUrls.get(m.attachment.id);
  if (existing) {
    callbacks.onReady?.(mediaElementFor(state.manifestCache.get(m.attachment.id), existing));
    callbacks.onRestore?.();
    return;
  }
  const manifest = state.manifestCache.get(m.attachment.id);
  const requestingUserId = Number(state.me?.id);
  const transfer = AttachmentTransfer.startDownload(m.attachment, m.conversation_id, "preview", {
    onProgress: callbacks.onProgress || (() => {}),
    onError: () => callbacks.onRestore?.(),
  });
  activePreviewTransfers.add(transfer);
  transfer.done
    .then((result) => {
      if (!result?.objectUrl) return;
      if (!OrbitE2EE.isUnlocked() || !recordIsCurrentForPreview(m, requestingUserId)) {
        URL.revokeObjectURL(result.objectUrl);
        callbacks.onRestore?.();
        return;
      }
      previewObjectUrls.set(m.attachment.id, result.objectUrl);
      const element = mediaElementFor(manifest, result.objectUrl);
      if (element) callbacks.onReady?.(element);
      callbacks.onRestore?.();
    })
    .catch(() => callbacks.onRestore?.())
    .finally(() => activePreviewTransfers.delete(transfer));
}
function recordIsCurrentForPreview(m, requestingUserId) {
  return Number(state.me?.id) === requestingUserId && Boolean(document.getElementById(`message-${m.id}`)?.isConnected);
}
async function startE2eeSave(m, manifest) {
  // Pick destination while the click's user activation is still valid.
  let fileHandle = null;
  if (window.showSaveFilePicker) {
    try {
      fileHandle = await window.showSaveFilePicker({ suggestedName: manifest.name || "attachment" });
    } catch {
      return;
    } // user cancelled the save dialog
  }
  let handleRef;
  const handle = AttachmentTransfer.startDownload(
    m.attachment,
    m.conversation_id,
    "save",
    {
      onProgress: (p) => updateTransferRow(handleRef, p),
      onError: () => {},
    },
    { fileHandle }
  );
  handleRef = handle;
}
function appendMessage(m, { arrival = false } = {}) {
  state.messageRows.set(Number(m.id), m);
  if (document.getElementById(`message-${m.id}`)) return;
  const element = buildMessage(m);
  if (arrival) element.classList.add("message-arrival");
  $("#messages").append(element);
}
function prependMessage(m) {
  state.messageRows.set(Number(m.id), m);
  if (document.getElementById(`message-${m.id}`)) return;
  const box = $("#messages"),
    olderButton = $("#older-button");
  const node = buildMessage(m);
  // Keep the "Load older" control above the newly prepended history.
  if (olderButton && olderButton.parentElement === box) box.insertBefore(node, olderButton);
  else box.insertBefore(node, box.firstChild);
}
function renderOlderButton() {
  const box = $("#messages"),
    olderButton = $("#older-button");
  if (!state.activeHasMore) {
    olderButton?.remove();
    return;
  }
  if (olderButton) {
    olderButton.disabled = false;
    olderButton.textContent = "Load older messages";
    return;
  }
  const button = document.createElement("button");
  button.type = "button";
  button.id = "older-button";
  button.className = "secondary older-button";
  button.textContent = "Load older messages";
  button.addEventListener("click", loadOlderMessages);
  box.insertBefore(button, box.firstChild);
}
async function loadOlderMessages() {
  if (!state.activeId || !state.activeNextBefore) return false;
  const box = $("#messages"),
    olderButton = $("#older-button");
  if (olderButton) {
    olderButton.disabled = true;
    olderButton.textContent = "Loading…";
  }
  const conversationId = state.activeId;
  const previousLiveMode = box.getAttribute("aria-live") || "polite";
  box.setAttribute("aria-live", "off");
  try {
    const data = await api(`/api/conversations/${conversationId}/messages?before=${state.activeNextBefore}`);
    if (Number(conversationId) !== Number(state.activeId)) return false;
    const previousHeight = box.scrollHeight;
    state.activeHasMore = Boolean(data.hasMore);
    state.activeNextBefore = data.nextBefore;
    data.messages.forEach(prependMessage);
    if (state.receiptsEnabled && document.visibilityState === "visible") {
      sendReceipts(
        data.messages.filter(
          (message) =>
            Number(message.sender_id) !== Number(state.me.id) && String(message.body || "").startsWith("e2:v2:")
        ),
        "seen"
      );
    }
    renderOlderButton();
    box.scrollTop += box.scrollHeight - previousHeight;
    return data.messages.length > 0;
  } catch (error) {
    renderOlderButton();
    console.error("Could not load older messages:", error);
    return false;
  } finally {
    if (Number(state.activeId) === Number(conversationId)) box.setAttribute("aria-live", previousLiveMode);
  }
}
function formatAudioTime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
  const whole = Math.floor(seconds);
  return `${Math.floor(whole / 60)}:${String(whole % 60).padStart(2, "0")}`;
}
function openImageViewer(src, alt) {
  const dialog = $("#image-viewer");
  if (!dialog) return;
  $("#image-viewer-image").src = src;
  $("#image-viewer-image").alt = alt || "Shared image";
  $("#image-viewer-caption").textContent = alt || "Shared image";
  if (!dialog.open) dialog.showModal();
}
$("#image-viewer-close")?.addEventListener("click", () => $("#image-viewer").close());
$("#image-viewer")?.addEventListener("click", (e) => {
  if (e.target === $("#image-viewer")) $("#image-viewer").close();
});

function formatBytes(n) {
  if (!n) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}
function scrollMessages() {
  $("#messages").scrollTop = $("#messages").scrollHeight;
}
function finishComposerSend(conversationId, result) {
  $("#message-input").value = "";
  updateTransliterationSuggestion();
  hideMentionSuggestions();
  $("#pulse-intent").value = "";
  $("#pulse-due").value = "";
  $("#pulse-due-label").classList.add("hidden");
  clearDraft(conversationId);
  clearReplyTarget();
  if (result?.queued)
    showMessageSendStatus("Encrypted message queued on this device. It will send when you reconnect.");
  else $("#message-send-status").classList.add("hidden");
  if (result?.undoUntil) showUndoNotice(result.id, result.undoUntil);
}
$("#message-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = $("#message-input"),
    body = input.value.trim();
  if (!body || !state.activeId) return;
  $("#message-send-status").textContent = "";
  $("#message-send-status").classList.add("hidden");
  stopTypingSignal();
  const conversationId = state.activeId;
  try {
    let status = state.convKeyStatus.get(Number(conversationId));
    if (!OrbitE2EE.isUnlocked()) {
      const unlocked = await ensureE2EE();
      if (!unlocked) return;
      status = await refreshConversationEncryption(conversationId);
    }
    if (!status) status = await refreshConversationEncryption(conversationId);
    if (status === "ready" || status === "awaiting-members") {
      const result = await sendComposerEncrypted(conversationId, body);
      finishComposerSend(conversationId, result);
      return;
    }
    if (status === "missing-key") {
      alert(
        "This conversation is encrypted, but your device does not have its key yet. Wait for a member who holds the key to share it, then try again."
      );
      return;
    }
    if (status === "awaiting-keys" || status === "failed") {
      if ($("#pulse-intent").value || defaultExpiryForConversation(conversationId, Date.now())) {
        showMessageSendStatus(
          "Pulse and disappearing messages need end-to-end encryption. Unlock or set up keys before sending."
        );
        return;
      }
      if (!state.socket?.connected) {
        showMessageSendStatus(
          "End-to-end encryption is not ready, so this message stays in the composer until you reconnect."
        );
        return;
      }
      // Never downgrade silently. The user must explicitly accept the legacy
      // unencrypted path once per conversation before plaintext is sent.
      if (!state.plaintextConsent.has(Number(conversationId))) {
        const replyNote = state.replyTarget ? " The reply quote will not be attached." : "";
        const accepted = confirm(
          `End-to-end encryption is not ready for this conversation. Send this message unencrypted? The server will be able to read it.${replyNote}`
        );
        if (!accepted) return;
        state.plaintextConsent.add(Number(conversationId));
      }
      const result = await sendSocketMessage(conversationId, body, null);
      finishComposerSend(conversationId, result);
      return;
    }
    if (status === "locked") {
      const unlocked = await ensureE2EE();
      if (!unlocked) return;
      const refreshed = await refreshConversationEncryption(conversationId);
      if (refreshed === "ready" || refreshed === "awaiting-members") {
        const result = await sendComposerEncrypted(conversationId, body);
        finishComposerSend(conversationId, result);
      } else {
        alert("Encryption is still locked. Unlock it before sending this message.");
      }
      return;
    }
    alert("Encryption is still being prepared for this conversation. Try again in a moment.");
  } catch (error) {
    console.error("Message send failed:", error.message);
    $("#message-send-status").textContent = `Message not sent: ${error.message}. The text is still in the composer.`;
    $("#message-send-status").classList.remove("hidden");
    input.value = body;
  }
});
function showUndoNotice(messageId, undoUntil) {
  clearTimeout(state.undoTimer);
  state.undoMessageId = Number(messageId);
  const notice = $("#undo-send-notice");
  notice.querySelector("span").textContent = "Message sent";
  notice.classList.remove("hidden");
  const remaining = Math.max(0, Number(undoUntil) - Date.now());
  state.undoTimer = setTimeout(() => {
    if (state.undoMessageId === Number(messageId)) state.undoMessageId = null;
    notice.classList.add("hidden");
  }, remaining);
}
$("#message-input").addEventListener("input", () => {
  updateTransliterationSuggestion();
  signalTyping();
  renderMentionSuggestions();
  if (!state.activeId) return;
  const conversationId = state.activeId;
  clearTimeout(state.draftTimers.get(Number(conversationId)));
  state.draftTimers.set(
    Number(conversationId),
    setTimeout(() => persistDraft(conversationId), 450)
  );
});
$("#message-input").addEventListener("keydown", (event) => {
  if (!state.mentionSuggestions.length || $("#mention-suggestions").classList.contains("hidden")) return;
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    const direction = event.key === "ArrowDown" ? 1 : -1;
    state.mentionSelection =
      (state.mentionSelection + direction + state.mentionSuggestions.length) % state.mentionSuggestions.length;
    renderMentionSuggestions();
  } else if (event.key === "Enter" || event.key === "Tab") {
    const member = state.mentionSuggestions[state.mentionSelection];
    if (!member) return;
    event.preventDefault();
    insertMention(member);
  } else if (event.key === "Escape") {
    hideMentionSuggestions();
  }
});
$("#message-input").addEventListener("click", renderMentionSuggestions);
$("#message-input").addEventListener("keyup", (event) => {
  if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) renderMentionSuggestions();
});
$("#new-dm").addEventListener("click", () => {
  $("#dm-status").textContent = "";
  $("#dm-dialog").showModal();
});
$("#open-requests").addEventListener("click", async () => {
  await loadConnectionRequests();
  $("#requests-dialog").showModal();
});
$("#new-group").addEventListener("click", async () => {
  await loadUsers();
  $("#group-status").textContent = "";
  $("#group-dialog").showModal();
});
document
  .querySelectorAll("[data-close]")
  .forEach((b) => b.addEventListener("click", () => $(`#${b.dataset.close}`).close()));
$("#dm-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const username = String(new FormData(form).get("username") || "").trim();
  $("#dm-status").textContent = "Sending…";
  try {
    const result = await api("/api/connection-requests", { method: "POST", body: { username } });
    $("#dm-dialog").close();
    form.reset();
    if (result.connected) {
      const conversation = await api("/api/conversations/dm", { method: "POST", body: { username } });
      await loadConversations();
      await openConversation(conversation.id);
    } else {
      await loadConnectionRequests();
      alert(result.message || `Connection request sent to @${username}.`);
    }
  } catch (err) {
    $("#dm-status").textContent = err.message;
  }
});
$("#group-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.currentTarget);
  const usernames = [...$("#group-members").selectedOptions].map((o) => o.value);
  try {
    const result = await api("/api/conversations/group", {
      method: "POST",
      body: { title: fd.get("title"), usernames },
    });
    $("#group-dialog").close();
    e.currentTarget.reset();
    await loadConversations();
    await openConversation(result.id);
  } catch (err) {
    $("#group-status").textContent = err.message;
  }
});
$("#logout").addEventListener("click", async () => {
  if (state.activeId) await persistDraft(state.activeId);
  try {
    await api("/api/logout", { method: "POST" });
  } catch {}
  if (state.me) await clearAttentionLocalState(state.me.id);
  lockLocalSecrets();
  if (state.socket) state.socket.disconnect();
  location.reload();
});
$("#edit-profile").addEventListener("click", async () => {
  const next = prompt(
    "Choose a display name (your username cannot be changed):",
    state.me.displayName || state.me.username
  );
  if (next === null) return;
  try {
    const result = await api("/api/profile", { method: "PATCH", body: { displayName: next } });
    state.me = result.user;
    $("#my-name").textContent = state.me.displayName;
    $("#my-avatar").textContent = initials(state.me.displayName);
    $("#mobile-profile-avatar").textContent = initials(state.me.displayName);
  } catch (err) {
    alert(err.message);
  }
});
$("#delete-account").addEventListener("click", async () => {
  if (
    !confirm(
      `Delete your account? Your username @${state.me.username} will remain permanently reserved and cannot be reused. This cannot be undone.`
    )
  )
    return;
  const password = prompt("Enter your password to confirm account deletion:");
  if (password === null) return;
  try {
    if (state.activeId) await persistDraft(state.activeId);
    await api("/api/account/delete", { method: "POST", body: { password } });
    await clearAttentionLocalState(state.me.id);
    try {
      await OrbitLocalSearch.clearAccount(state.me.id);
    } catch (error) {
      console.warn("Could not purge the encrypted local search index after account deletion:", error);
    }
    lockLocalSecrets();
    if (state.socket) state.socket.disconnect();
    alert("Account deactivated. Your username remains permanently reserved.");
    location.reload();
  } catch (err) {
    alert(err.message);
  }
});
const PALETTES = {
  midnight: {
    bg: "#0c111a",
    bgRgb: "12,17,26",
    panel: "#141b26",
    panelRgb: "20,27,38",
    panel2: "#1b2430",
    panel2Rgb: "27,36,48",
    line: "#364253",
    text: "#edf0f5",
    muted: "#a4adba",
    accent: "#9eafc9",
    accent2: "#929db6",
    green: "#8eb6a1",
    danger: "#ca8d98",
    glassRgb: "13,19,29",
    glassAlpha: 0.76,
    secondaryRgb: "24,32,44",
    secondaryAlpha: 0.62,
    borderRgb: "154,169,191",
    borderAlpha: 0.11,
    highlightRgb: "241,244,249",
    highlightAlpha: 0.035,
    reflectionRgb: "143,162,192",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 106,
    glow: 12,
    atmosphereA: "rgba(94,126,167,.055)",
    atmosphereB: "rgba(91,83,128,.035)",
    incomingRgb: "20,27,38",
    outgoingRgb: "45,56,76",
  },
  arctic: {
    bg: "#0d151b",
    bgRgb: "13,21,27",
    panel: "#151f27",
    panelRgb: "21,31,39",
    panel2: "#1c2932",
    panel2Rgb: "28,41,50",
    line: "#354751",
    text: "#edf3f4",
    muted: "#a8b8bd",
    accent: "#9cb8c4",
    accent2: "#9eafc0",
    green: "#8cb5a4",
    danger: "#c98f9a",
    glassRgb: "15,24,31",
    glassAlpha: 0.75,
    secondaryRgb: "26,38,46",
    secondaryAlpha: 0.62,
    borderRgb: "154,182,190",
    borderAlpha: 0.1,
    highlightRgb: "244,248,249",
    highlightAlpha: 0.035,
    reflectionRgb: "144,177,188",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 104,
    glow: 10,
    atmosphereA: "rgba(79,125,144,.05)",
    atmosphereB: "rgba(92,112,139,.03)",
    incomingRgb: "21,31,38",
    outgoingRgb: "44,61,71",
  },
  aurora: {
    bg: "#0d1715",
    bgRgb: "13,23,21",
    panel: "#15221f",
    panelRgb: "21,34,31",
    panel2: "#1d2c28",
    panel2Rgb: "29,44,40",
    line: "#364a43",
    text: "#eef4f1",
    muted: "#a6b6ae",
    accent: "#99b6aa",
    accent2: "#94b1b3",
    green: "#91b8a1",
    danger: "#cb8f99",
    glassRgb: "15,26,23",
    glassAlpha: 0.75,
    secondaryRgb: "27,40,36",
    secondaryAlpha: 0.62,
    borderRgb: "153,183,170",
    borderAlpha: 0.1,
    highlightRgb: "242,248,244",
    highlightAlpha: 0.035,
    reflectionRgb: "132,178,157",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 104,
    glow: 10,
    atmosphereA: "rgba(72,126,102,.05)",
    atmosphereB: "rgba(73,112,113,.035)",
    incomingRgb: "22,33,29",
    outgoingRgb: "47,68,59",
  },
  lavender: {
    bg: "#15131a",
    bgRgb: "21,19,26",
    panel: "#211e29",
    panelRgb: "33,30,41",
    panel2: "#2b2734",
    panel2Rgb: "43,39,52",
    line: "#4a4355",
    text: "#f3f0f6",
    muted: "#b7afc0",
    accent: "#b6aaca",
    accent2: "#a89db7",
    green: "#8fbaa7",
    danger: "#cc909c",
    glassRgb: "26,24,32",
    glassAlpha: 0.75,
    secondaryRgb: "40,36,47",
    secondaryAlpha: 0.62,
    borderRgb: "184,172,198",
    borderAlpha: 0.1,
    highlightRgb: "249,246,251",
    highlightAlpha: 0.035,
    reflectionRgb: "173,160,190",
    shadowAlpha: 0.25,
    blur: 11,
    saturation: 104,
    glow: 10,
    atmosphereA: "rgba(136,117,166,.05)",
    atmosphereB: "rgba(152,123,159,.035)",
    incomingRgb: "36,33,43",
    outgoingRgb: "66,57,79",
  },
  rose: {
    bg: "#191318",
    bgRgb: "25,19,24",
    panel: "#271f27",
    panelRgb: "39,31,39",
    panel2: "#322731",
    panel2Rgb: "50,39,49",
    line: "#53434e",
    text: "#f4eff2",
    muted: "#bcadb6",
    accent: "#bd9eaf",
    accent2: "#b491a6",
    green: "#92b9a6",
    danger: "#cf909a",
    glassRgb: "30,24,29",
    glassAlpha: 0.75,
    secondaryRgb: "45,35,43",
    secondaryAlpha: 0.62,
    borderRgb: "193,163,181",
    borderAlpha: 0.1,
    highlightRgb: "249,244,247",
    highlightAlpha: 0.035,
    reflectionRgb: "185,139,164",
    shadowAlpha: 0.25,
    blur: 11,
    saturation: 104,
    glow: 10,
    atmosphereA: "rgba(148,92,121,.05)",
    atmosphereB: "rgba(129,99,118,.035)",
    incomingRgb: "43,33,41",
    outgoingRgb: "74,53,68",
  },
  obsidian: {
    bg: "#0c0e12",
    bgRgb: "12,14,18",
    panel: "#171a1f",
    panelRgb: "23,26,31",
    panel2: "#22262d",
    panel2Rgb: "34,38,45",
    line: "#3b4149",
    text: "#f0f2f5",
    muted: "#adb4bf",
    accent: "#adb8c7",
    accent2: "#929eaf",
    green: "#8eb5a4",
    danger: "#c98e99",
    glassRgb: "16,18,22",
    glassAlpha: 0.75,
    secondaryRgb: "29,32,38",
    secondaryAlpha: 0.62,
    borderRgb: "192,199,208",
    borderAlpha: 0.1,
    highlightRgb: "245,246,248",
    highlightAlpha: 0.035,
    reflectionRgb: "171,180,191",
    shadowAlpha: 0.25,
    blur: 10,
    saturation: 100,
    glow: 8,
    atmosphereA: "rgba(119,128,142,.035)",
    atmosphereB: "rgba(101,109,119,.025)",
    incomingRgb: "28,31,36",
    outgoingRgb: "57,64,76",
  },
  solar: {
    bg: "#18150f",
    bgRgb: "24,21,15",
    panel: "#242119",
    panelRgb: "36,33,25",
    panel2: "#302b21",
    panel2Rgb: "48,43,33",
    line: "#51483a",
    text: "#f4f0e8",
    muted: "#beb3a0",
    accent: "#c0aa83",
    accent2: "#b29b77",
    green: "#91b6a0",
    danger: "#ce9299",
    glassRgb: "28,26,19",
    glassAlpha: 0.75,
    secondaryRgb: "43,39,29",
    secondaryAlpha: 0.62,
    borderRgb: "191,171,130",
    borderAlpha: 0.1,
    highlightRgb: "250,247,239",
    highlightAlpha: 0.035,
    reflectionRgb: "186,157,112",
    shadowAlpha: 0.25,
    blur: 11,
    saturation: 103,
    glow: 9,
    atmosphereA: "rgba(145,112,62,.05)",
    atmosphereB: "rgba(133,96,64,.03)",
    incomingRgb: "39,35,27",
    outgoingRgb: "67,58,42",
  },
  sage: {
    bg: "#111713",
    bgRgb: "17,23,19",
    panel: "#1b231e",
    panelRgb: "27,35,30",
    panel2: "#252e28",
    panel2Rgb: "37,46,40",
    line: "#414c44",
    text: "#eff3ef",
    muted: "#adb9b1",
    accent: "#a2b8a6",
    accent2: "#91ab99",
    green: "#93b8a1",
    danger: "#ca8f98",
    glassRgb: "20,28,22",
    glassAlpha: 0.75,
    secondaryRgb: "32,43,35",
    secondaryAlpha: 0.62,
    borderRgb: "164,187,169",
    borderAlpha: 0.1,
    highlightRgb: "245,249,246",
    highlightAlpha: 0.035,
    reflectionRgb: "139,169,146",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 103,
    glow: 9,
    atmosphereA: "rgba(88,131,98,.05)",
    atmosphereB: "rgba(84,110,88,.035)",
    incomingRgb: "25,34,27",
    outgoingRgb: "50,68,54",
  },
  ember: {
    bg: "#191311",
    bgRgb: "25,19,17",
    panel: "#25201d",
    panelRgb: "37,32,29",
    panel2: "#312925",
    panel2Rgb: "49,41,37",
    line: "#51443e",
    text: "#f3eeeb",
    muted: "#bdb0aa",
    accent: "#c39f8d",
    accent2: "#ad8978",
    green: "#91b6a0",
    danger: "#cb8f98",
    glassRgb: "30,23,20",
    glassAlpha: 0.75,
    secondaryRgb: "44,36,31",
    secondaryAlpha: 0.62,
    borderRgb: "199,166,147",
    borderAlpha: 0.1,
    highlightRgb: "249,245,242",
    highlightAlpha: 0.035,
    reflectionRgb: "184,141,117",
    shadowAlpha: 0.25,
    blur: 11,
    saturation: 103,
    glow: 9,
    atmosphereA: "rgba(151,94,72,.05)",
    atmosphereB: "rgba(142,96,79,.03)",
    incomingRgb: "42,32,27",
    outgoingRgb: "70,49,41",
  },
  tidepool: {
    bg: "#101719",
    bgRgb: "16,23,25",
    panel: "#1b2427",
    panelRgb: "27,36,39",
    panel2: "#263033",
    panel2Rgb: "38,48,51",
    line: "#3e4c50",
    text: "#eef3f4",
    muted: "#aab7ba",
    accent: "#98b4b8",
    accent2: "#8da7b2",
    green: "#8db6a5",
    danger: "#cb909a",
    glassRgb: "19,27,29",
    glassAlpha: 0.75,
    secondaryRgb: "32,44,46",
    secondaryAlpha: 0.62,
    borderRgb: "153,179,183",
    borderAlpha: 0.1,
    highlightRgb: "244,249,250",
    highlightAlpha: 0.035,
    reflectionRgb: "131,168,175",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 103,
    glow: 9,
    atmosphereA: "rgba(72,126,137,.05)",
    atmosphereB: "rgba(73,105,127,.03)",
    incomingRgb: "25,35,38",
    outgoingRgb: "48,67,73",
  },
  dawn: {
    bg: "#1a1517",
    bgRgb: "26,21,23",
    panel: "#282121",
    panelRgb: "40,33,33",
    panel2: "#352b2b",
    panel2Rgb: "53,43,43",
    line: "#554347",
    text: "#f4efee",
    muted: "#c0b0b0",
    accent: "#c6a09c",
    accent2: "#b59196",
    green: "#91b6a0",
    danger: "#ce8e97",
    glassRgb: "31,25,26",
    glassAlpha: 0.75,
    secondaryRgb: "47,39,40",
    secondaryAlpha: 0.62,
    borderRgb: "201,167,164",
    borderAlpha: 0.1,
    highlightRgb: "250,246,245",
    highlightAlpha: 0.035,
    reflectionRgb: "192,145,147",
    shadowAlpha: 0.24,
    blur: 11,
    saturation: 103,
    glow: 9,
    atmosphereA: "rgba(150,92,105,.05)",
    atmosphereB: "rgba(121,89,107,.03)",
    incomingRgb: "44,35,37",
    outgoingRgb: "75,53,58",
  },
};
const LEGACY_THEMES = { ocean: "arctic", forest: "aurora" };
let wallpaperObjectUrl = null;
let attentionAudioContext = null;

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}
function parseHexRgb(hex, fallback) {
  const match = /^#([\da-f]{6})$/i.exec(String(hex || ""));
  if (!match) return fallback;
  const value = Number.parseInt(match[1], 16);
  return `${value >> 16},${(value >> 8) & 255},${value & 255}`;
}
function contrastText(hex) {
  const match = /^#([\da-f]{6})$/i.exec(String(hex || ""));
  if (!match) return "#000000";
  const value = Number.parseInt(match[1], 16);
  const channels = [value >> 16, (value >> 8) & 255, value & 255].map((channel) => {
    const srgb = channel / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  });
  const luminance = channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  return luminance > 0.18 ? "#000000" : "#ffffff";
}
function normalizeAppearance() {
  const requestedTheme = String(state.appearance.theme || "midnight");
  const theme = LEGACY_THEMES[requestedTheme] || requestedTheme;
  state.appearance.theme = PALETTES[theme] ? theme : "midnight";
  const palette = PALETTES[state.appearance.theme];
  state.appearance.accent = /^#[\da-f]{6}$/i.test(String(state.appearance.accent || ""))
    ? state.appearance.accent
    : palette.accent;
  const opacity = Number(state.appearance.opacity);
  state.appearance.opacity = Number.isFinite(opacity) ? clamp(opacity, 55, 100) : 86;
  for (const [key, min, max] of [
    ["blur", 6, 28],
    ["glow", 0, 100],
  ]) {
    const value = state.appearance[key];
    state.appearance[key] =
      value === null || value === undefined || value === "" ? null : clamp(Number(value), min, max);
    if (state.appearance[key] !== null && !Number.isFinite(state.appearance[key])) state.appearance[key] = null;
  }
  if (!["system", "subtle", "off"].includes(state.appearance.motion)) state.appearance.motion = "system";
  return palette;
}
function applyAppearance() {
  const palette = normalizeAppearance();
  const root = document.documentElement;
  const accentRgb = parseHexRgb(state.appearance.accent, parseHexRgb(palette.accent, "115,168,255"));
  const opacityScale = state.appearance.opacity / 92;
  const glassAlpha = clamp(palette.glassAlpha * opacityScale, 0.42, 0.94);
  const secondaryAlpha = clamp(palette.secondaryAlpha * opacityScale, 0.34, 0.9);
  const glow = state.appearance.glow === null ? palette.glow : state.appearance.glow;
  const blur = state.appearance.blur === null ? palette.blur : state.appearance.blur;
  for (const [key, value] of Object.entries({
    "--bg": palette.bg,
    "--bg-rgb": palette.bgRgb,
    "--panel": palette.panel,
    "--panel-rgb": palette.panelRgb,
    "--panel2": palette.panel2,
    "--panel2-rgb": palette.panel2Rgb,
    "--line": palette.line,
    "--text": palette.text,
    "--muted": palette.muted,
    "--accent": state.appearance.accent,
    "--accent2": palette.accent2,
    "--accent-rgb": accentRgb,
    "--on-accent": contrastText(state.appearance.accent),
    "--on-accent2": contrastText(palette.accent2),
    "--warning": "#c5ae7f",
    "--warning-ink": "#2a261c",
    "--scrim": "rgba(2,5,14,.78)",
    "--success-soft": `color-mix(in srgb, ${palette.green} 12%, transparent)`,
    "--warning-soft": "rgba(197,174,127,.1)",
    "--danger-soft": `color-mix(in srgb, ${palette.danger} 12%, transparent)`,
    "--danger-border": `color-mix(in srgb, ${palette.danger} 45%, transparent)`,
    "--green": palette.green,
    "--danger": palette.danger,
    "--atmosphere-a": palette.atmosphereA,
    "--atmosphere-b": palette.atmosphereB,
    "--glass-primary": `rgba(${palette.glassRgb},${glassAlpha})`,
    "--glass-secondary": `rgba(${palette.secondaryRgb},${secondaryAlpha})`,
    "--glass-alpha": String(glassAlpha),
    "--glass-blur": `${blur}px`,
    "--glass-saturation": `${palette.saturation}%`,
    "--glass-border": `rgba(${palette.borderRgb},${palette.borderAlpha})`,
    "--glass-highlight": `rgba(${palette.highlightRgb},${palette.highlightAlpha})`,
    "--glass-shadow": `0 18px 46px rgba(0,0,0,${palette.shadowAlpha})`,
    "--glass-reflection": `rgba(${palette.reflectionRgb},${(glow / 100) * 0.3})`,
    "--accent-glow": `rgba(${accentRgb},${(glow / 100) * 0.28})`,
    "--focus-glow": `0 0 0 3px rgba(${accentRgb},${(glow / 100) * 0.18})`,
    "--message-incoming": `rgba(${palette.incomingRgb},.9)`,
    "--message-outgoing": `rgba(${palette.outgoingRgb},.82)`,
    "--motion-duration":
      state.appearance.motion === "subtle" ? "125ms" : state.appearance.motion === "off" ? ".01ms" : "180ms",
    "--surface-alpha": String(state.appearance.opacity / 100),
  }))
    root.style.setProperty(key, value);
  root.style.colorScheme = "dark";
  root.dataset.theme = state.appearance.theme;
  root.dataset.motion = state.appearance.motion;
  const themeColor = document.querySelector('meta[name="theme-color"]');
  if (themeColor) themeColor.content = palette.bg;
}
function saveAppearance() {
  if (!state.me) return;
  applyAppearance();
  try {
    localStorage.setItem(`orbit:appearance:${state.me.id}`, JSON.stringify(state.appearance));
  } catch {
    $("#appearance-save-status").textContent = "Could not save appearance in this browser.";
    return;
  }
  $("#appearance-save-status").textContent = "Appearance saved on this device.";
}
function openAssetsDb() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) return reject(new Error("This browser does not support local image storage."));
    const request = indexedDB.open("orbit-local-assets", 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains("assets")) request.result.createObjectStore("assets");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Could not open local storage."));
  });
}
async function storeLocalAsset(key, value) {
  const db = await openAssetsDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readwrite");
    tx.objectStore("assets").put(value, key);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}
async function readLocalAsset(key) {
  const db = await openAssetsDb();
  const value = await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readonly");
    const request = tx.objectStore("assets").get(key);
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return value;
}
async function removeLocalAsset(key) {
  const db = await openAssetsDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("assets", "readwrite");
    tx.objectStore("assets").delete(key);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}
function setWallpaper(blob) {
  if (wallpaperObjectUrl) URL.revokeObjectURL(wallpaperObjectUrl);
  wallpaperObjectUrl = blob ? URL.createObjectURL(blob) : null;
  document.documentElement.style.setProperty(
    "--wallpaper-layer",
    wallpaperObjectUrl ? `url("${wallpaperObjectUrl}")` : "none"
  );
}
function delightStorageKey() {
  return `orbit:delight:${state.me.id}`;
}
function chatStylesStorageKey() {
  return `orbit:chat-styles:${state.me.id}`;
}
function loadChatStyles() {
  state.chatStyles = {};
  try {
    const saved = JSON.parse(localStorage.getItem(chatStylesStorageKey()) || "{}");
    if (!saved || typeof saved !== "object" || Array.isArray(saved)) return;
    for (const [conversationId, style] of Object.entries(saved).slice(-250)) {
      if (!/^\d{1,10}$/.test(conversationId)) continue;
      state.chatStyles[conversationId] = OrbitDelightCore.normalizeChatStyle(style);
    }
  } catch {}
}
function activeConversationStyle() {
  return OrbitDelightCore.normalizeChatStyle(state.chatStyles[String(state.activeId)] || {});
}
function syncConversationStyleControls() {
  const accent = $("#setting-chat-accent");
  const wallpaper = $("#setting-chat-wallpaper");
  if (!accent || !wallpaper) return;
  const hasConversation = Boolean(state.activeId);
  const style = activeConversationStyle();
  accent.disabled = !hasConversation;
  wallpaper.disabled = !hasConversation;
  accent.value = style.accent;
  wallpaper.value = style.wallpaper;
  $("#chat-style-save-status").textContent = hasConversation
    ? "This chat’s appearance is stored locally."
    : "Open a chat to personalize it.";
}
function applyConversationAppearance() {
  const chatArea = $("#chat-area");
  const messages = $("#messages");
  if (!chatArea || !messages) return;
  const style = activeConversationStyle();
  chatArea.dataset.chatAccent = style.accent;
  messages.dataset.chatWallpaper = style.wallpaper;
  syncConversationStyleControls();
}
function saveConversationStyle() {
  if (!state.me || !state.activeId) return;
  const style = OrbitDelightCore.normalizeChatStyle({
    accent: $("#setting-chat-accent").value,
    wallpaper: $("#setting-chat-wallpaper").value,
  });
  state.chatStyles[String(state.activeId)] = style;
  applyConversationAppearance();
  try {
    localStorage.setItem(chatStylesStorageKey(), JSON.stringify(state.chatStyles));
    $("#chat-style-save-status").textContent = "This chat’s appearance is saved locally.";
  } catch {
    $("#chat-style-save-status").textContent = "Could not save this chat style in this browser.";
  }
}
function applyComfortSettings() {
  state.delight = OrbitDelightCore.normalizeComfort(state.delight);
  const root = document.documentElement;
  root.style.setProperty("--reading-scale", String(state.delight.fontScale / 100));
  root.dataset.readingStyle = state.delight.readingStyle;
  root.dataset.direction = state.delight.direction;
  root.dir = state.delight.direction === "rtl" ? "rtl" : "ltr";
  const textDirection = state.delight.direction === "auto" ? "auto" : state.delight.direction;
  $("#message-input").dir = textDirection;
  document.querySelectorAll(".bubble-content").forEach((element) => {
    element.dir = textDirection;
  });
  syncComfortControls();
}
function syncComfortControls() {
  if (!$("#setting-font-scale")) return;
  $("#setting-font-scale").value = String(state.delight.fontScale);
  $("#font-scale-value").textContent = `${state.delight.fontScale}%`;
  $("#setting-reading-style").value = state.delight.readingStyle;
  $("#setting-direction").value = state.delight.direction;
  $("#setting-transliteration").value = state.delight.transliteration;
  $("#setting-sound").value = state.delight.sound;
  $("#setting-haptics-enabled").checked = state.delight.hapticsEnabled;
  for (const ring of ["core", "close", "known", "distant"]) $(`#haptic-${ring}`).value = state.delight.haptics[ring];
}
function saveDelightSettings({ resumeAudio = false } = {}) {
  if (!state.me) return;
  state.delight = OrbitDelightCore.normalizeComfort({
    fontScale: $("#setting-font-scale").value,
    readingStyle: $("#setting-reading-style").value,
    direction: $("#setting-direction").value,
    transliteration: $("#setting-transliteration").value,
    sound: $("#setting-sound").value,
    hapticsEnabled: $("#setting-haptics-enabled").checked,
    haptics: Object.fromEntries(
      ["core", "close", "known", "distant"].map((ring) => [ring, $(`#haptic-${ring}`).value])
    ),
  });
  applyComfortSettings();
  try {
    localStorage.setItem(delightStorageKey(), JSON.stringify(state.delight));
    $("#comfort-save-status").textContent = "Comfort options are saved on this device.";
  } catch {
    $("#comfort-save-status").textContent = "Could not save these options in this browser.";
  }
  if (resumeAudio && state.delight.sound === "soft") resumeAttentionAudio();
  updateTransliterationSuggestion();
}
function resumeAttentionAudio() {
  try {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextClass) return false;
    attentionAudioContext ||= new AudioContextClass();
    if (attentionAudioContext.state === "suspended") attentionAudioContext.resume().catch(() => {});
    return true;
  } catch {
    return false;
  }
}
function playSoftChime() {
  if (document.hidden || !attentionAudioContext || attentionAudioContext.state !== "running") return false;
  try {
    const oscillator = attentionAudioContext.createOscillator();
    const gain = attentionAudioContext.createGain();
    const start = attentionAudioContext.currentTime;
    oscillator.type = "sine";
    oscillator.frequency.setValueAtTime(660, start);
    oscillator.frequency.linearRampToValueAtTime(784, start + 0.07);
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.linearRampToValueAtTime(0.025, start + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.22);
    oscillator.connect(gain);
    gain.connect(attentionAudioContext.destination);
    oscillator.start(start);
    oscillator.stop(start + 0.23);
    return true;
  } catch {
    return false;
  }
}
function playAttentionCue(ring, { preview = false } = {}) {
  if (document.hidden) return;
  if (state.delight.sound === "soft") playSoftChime();
  if (!state.delight.hapticsEnabled || typeof navigator.vibrate !== "function") return;
  const pattern = OrbitDelightCore.hapticPattern(ring, state.delight);
  if (!pattern.length) return;
  try {
    const played = navigator.vibrate(pattern);
    if (preview && played === false) $("#comfort-save-status").textContent = "This browser declined vibration feedback.";
  } catch {
    if (preview) $("#comfort-save-status").textContent = "Vibration is unavailable in this browser.";
  }
}
function incomingMessageAttention(message) {
  if (Number(message.sender_id) === Number(state.me?.id)) return;
  const conversation = state.conversations.find((item) => Number(item.id) === Number(message.conversation_id));
  playAttentionCue(conversationRing(conversation));
}
function updateTransliterationSuggestion() {
  const input = $("#message-input");
  const panel = $("#transliteration-suggestion");
  if (!input || !panel) return;
  const text = input.value;
  const show = state.delight.transliteration === "hi" && /[A-Za-z]/.test(text);
  panel.classList.toggle("hidden", !show);
  if (!show) return;
  $("#transliteration-preview").textContent = OrbitDelightCore.transliterateHindi(text);
}
function onboardingStorageKey() {
  return `orbit:onboarding-dismissed:${state.me.id}`;
}
function syncOnboardingCard() {
  const card = $("#onboarding-card");
  if (!card || !state.me) return;
  let dismissed = false;
  let customizedAppearance = false;
  try {
    dismissed = localStorage.getItem(onboardingStorageKey()) === "true";
    customizedAppearance = Boolean(localStorage.getItem(`orbit:appearance:${state.me.id}`));
  } catch {}
  card.classList.toggle("hidden", Boolean(state.activeId) || dismissed || customizedAppearance);
}
async function attentionLocalKey(userId, create = false) {
  const keyName = "attention-cache-key:" + Number(userId);
  let key = await readLocalAsset(keyName);
  if (key?.type === "secret" && key.algorithm?.name === "AES-GCM") return key;
  if (!create) return null;
  key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  await storeLocalAsset(keyName, key);
  return key;
}
async function cacheAttentionLocally(attention = state.attention) {
  if (!state.me) return;
  const key = await attentionLocalKey(state.me.id, true);
  await storeLocalAsset("attention:" + state.me.id, await OrbitAttentionCore.sealLocalCache(key, attention));
  await storeLocalAsset("attention-active-user", Number(state.me.id));
}
async function clearAttentionLocalState(userId) {
  const id = Number(userId);
  if (!Number.isInteger(id) || id < 1) return;
  serviceWorkerTarget()?.postMessage({ type: "attention-clear-account", userId: id });
  await Promise.allSettled([
    removeLocalAsset("attention:" + id),
    removeLocalAsset("attention-cache-key:" + id),
    removeLocalAsset("attention-dirty:" + id),
    removeLocalAsset("attention-push-queue:" + id),
  ]);
  try {
    if (Number(await readLocalAsset("attention-active-user")) === id) {
      await removeLocalAsset("attention-active-user");
    }
  } catch {}
  if (Number(state.me?.id) === id) {
    state.attention = OrbitAttentionCore.defaultAttention();
    state.attentionLoaded = false;
    state.attentionCached = false;
    state.attentionDirty = false;
    state.autoPreviewedAttachments.clear();
    for (const item of state.pulseReminders.values()) clearTimeout(item.timer);
    state.pulseReminders.clear();
    for (const timer of state.messageExpiryTimers.values()) clearTimeout(timer);
    state.messageExpiryTimers.clear();
    try {
      localStorage.removeItem(pulseFiredKey());
      localStorage.removeItem(pulseScheduledKey());
    } catch {}
  }
}
async function loadCachedAttention() {
  if (!state.me) return;
  state.attentionCached = false;
  try {
    const key = await attentionLocalKey(state.me.id);
    const ciphertext = await readLocalAsset("attention:" + state.me.id);
    if (key && ciphertext) {
      state.attention = OrbitAttentionCore.normalizeAttention(await OrbitAttentionCore.openLocalCache(key, ciphertext));
      state.attentionCached = true;
    } else state.attention = OrbitAttentionCore.defaultAttention();
    state.attentionDirty = Boolean(await readLocalAsset("attention-dirty:" + state.me.id));
  } catch {
    state.attention = OrbitAttentionCore.defaultAttention();
    state.attentionDirty = false;
  }
  try {
    await cacheAttentionLocally(state.attention);
  } catch {}
  state.attentionLoaded = false;
  renderAttentionControls();
}
function serviceWorkerTarget() {
  return state.serviceWorkerRegistration?.active || navigator.serviceWorker?.controller || null;
}
function publishServiceWorkerClientState() {
  const worker = serviceWorkerTarget();
  if (!worker) return;
  worker.postMessage({
    type: "attention-client-state",
    visible: document.visibilityState === "visible",
    activeConversationId: Number(state.activeId) || null,
  });
}
async function registerAttentionServiceWorker() {
  if (!("serviceWorker" in navigator) || !window.isSecureContext) {
    $("#attention-push-status").textContent =
      "Service workers and Web Push need HTTPS or localhost in a supported browser.";
    $("#attention-push-toggle").disabled = true;
    return null;
  }
  try {
    await navigator.serviceWorker.register("/service-worker.js", { scope: "/" });
    state.serviceWorkerRegistration = await navigator.serviceWorker.ready;
    if (!state.serviceWorkerMessageHandler) {
      navigator.serviceWorker.addEventListener("message", (event) => {
        const conversationId = Number(event.data?.conversationId);
        if (
          event.data?.type === "attention-open-conversation" &&
          Number.isInteger(conversationId) &&
          conversationId > 0
        ) {
          openConversation(conversationId);
        } else if (event.data?.type === "orbit-call-action" && /^[a-f0-9]{32}$/.test(String(event.data.callId || ""))) {
          state.pendingCallPushAction = {
            callId: event.data.callId,
            action: ["accept", "decline"].includes(event.data.action) ? event.data.action : "open",
            conversationId: Number.isInteger(conversationId) && conversationId > 0 ? conversationId : null,
          };
          if (state.call?.id === state.pendingCallPushAction.callId) applyPendingCallPushAction(state.call);
          else if (state.pendingCallPushAction.conversationId)
            openConversation(state.pendingCallPushAction.conversationId);
        }
      });
      state.serviceWorkerMessageHandler = true;
    }
    publishServiceWorkerClientState();
    return state.serviceWorkerRegistration;
  } catch (error) {
    $("#attention-push-status").textContent =
      error.message || "This browser could not register Orbit's notification worker.";
    return null;
  }
}
function publishAttentionRules() {
  if (!state.socket?.connected || !state.me) return;
  const dmPeers = [
    ...new Set(
      state.conversations
        .filter((item) => item.type === "dm")
        .map((item) => Number(item.other_user_id))
        .filter((id) => Number.isInteger(id) && id > 0)
    ),
  ];
  const visibleTo =
    state.privacy.onlineVisibility === "nobody"
      ? []
      : dmPeers.filter((id) => OrbitAttentionCore.allows(state.attention, id, "presence"));
  const allowCallsFrom = dmPeers.filter((id) => {
    const ring = OrbitAttentionCore.ringForContact(state.attention, id);
    const rule = state.attention.rules[ring];
    return Boolean(rule.calls && (!state.attention.focus || rule.focusBypass));
  });
  const knockCallsFrom = dmPeers.filter((id) => {
    const ring = OrbitAttentionCore.ringForContact(state.attention, id);
    const rule = state.attention.rules[ring];
    return Boolean(rule.calls && state.attention.focus && !rule.focusBypass);
  });
  state.socket.emit("attention:visibility", { visibleTo, allowCallsFrom, knockCallsFrom }, (result) => {
    if (result?.error) $("#attention-settings-status").textContent = result.error;
  });
}
function typingRecipients(conversationId = state.activeId) {
  const conversation = state.conversations.find((item) => Number(item.id) === Number(conversationId));
  if (state.privacy.typingVisibility === "nobody") return [];
  if (!conversation) return [];
  if (conversation.type !== "dm") return null;
  const peerId = Number(conversation.other_user_id);
  return Number.isInteger(peerId) && peerId > 0 && OrbitAttentionCore.allows(state.attention, peerId, "typing")
    ? [peerId]
    : [];
}
async function loadAttentionSettings() {
  if (!state.me) return false;
  if (!OrbitE2EE.isUnlocked()) {
    $("#attention-settings-status").textContent = "Unlock encryption to load and change private Orbit settings.";
    return false;
  }
  if (state.attentionLoading) return state.attentionLoading;
  state.attentionLoading = (async () => {
    try {
      if (state.attentionDirty) {
        state.attentionLoaded = true;
        await saveAttentionSettings();
        return true;
      }
      const response = await api("/api/attention/settings");
      state.attention = response.ciphertext
        ? OrbitAttentionCore.normalizeAttention(await OrbitE2EE.decryptAccountData("attention", response.ciphertext))
        : OrbitAttentionCore.defaultAttention();
      state.attentionLoaded = true;
      state.attentionCached = true;
      await cacheAttentionLocally();
      $("#attention-settings-status").textContent = response.ciphertext
        ? "Private Orbit settings synced and unlocked on this device."
        : "No private Orbit settings yet. Changes will sync encrypted.";
      renderAttentionControls();
      renderConversations();
      publishAttentionRules();
      serviceWorkerTarget()?.postMessage({ type: "attention-flush-focus" });
      return true;
    } catch (error) {
      if (state.attentionCached) {
        state.attentionLoaded = true;
        $("#attention-settings-status").textContent =
          "Using the encrypted settings saved on this device. Sync will retry when connected.";
        renderAttentionControls();
        renderConversations();
        publishAttentionRules();
        return true;
      }
      $("#attention-settings-status").textContent = error.message || "Could not load encrypted Orbit settings.";
      return false;
    } finally {
      state.attentionLoading = null;
    }
  })();
  return state.attentionLoading;
}
async function saveAttentionSettings() {
  if (!state.me || !OrbitE2EE.isUnlocked())
    throw new Error("Unlock encryption before changing private Orbit settings.");
  const snapshot = OrbitAttentionCore.normalizeAttention(state.attention);
  state.attentionSave = state.attentionSave
    .catch(() => {})
    .then(async () => {
      const ciphertext = await OrbitE2EE.encryptAccountData("attention", snapshot);
      await cacheAttentionLocally(snapshot);
      state.attentionDirty = true;
      await storeLocalAsset("attention-dirty:" + state.me.id, true);
      await api("/api/attention/settings", { method: "PUT", body: { ciphertext } });
      state.attentionDirty = false;
      await removeLocalAsset("attention-dirty:" + state.me.id);
      return snapshot;
    });
  try {
    await state.attentionSave;
    state.attention = OrbitAttentionCore.normalizeAttention(state.attention);
    $("#attention-settings-status").textContent = "Private Orbit settings saved and synced encrypted.";
    renderConversations();
    renderAttentionControls();
    publishAttentionRules();
    serviceWorkerTarget()?.postMessage({ type: "attention-flush-focus" });
  } catch (error) {
    $("#attention-settings-status").textContent =
      `Saved on this device; encrypted sync will retry when connected. ${error.message || ""}`.trim();
    throw error;
  }
}
function contactConversations() {
  const seen = new Set();
  return sortedConversations().filter((conversation) => {
    if (
      conversation.type !== "dm" ||
      !Number.isInteger(Number(conversation.other_user_id)) ||
      seen.has(Number(conversation.other_user_id))
    )
      return false;
    seen.add(Number(conversation.other_user_id));
    return true;
  });
}
function renderAttentionContacts() {
  const host = $("#attention-contact-list");
  if (!host) return;
  const contacts = contactConversations();
  host.innerHTML = contacts.length
    ? contacts
        .map((conversation) => {
          const userId = Number(conversation.other_user_id);
          const ring = OrbitAttentionCore.ringForContact(state.attention, userId);
          return (
            '<label class="attention-contact-row" data-ring="' +
            ring +
            '"><strong>' +
            esc(convName(conversation)) +
            '</strong><select data-attention-contact="' +
            userId +
            '" aria-label="Choose a private ring for ' +
            esc(convName(conversation)) +
            '">' +
            OrbitAttentionCore.RINGS.map(
              (option) =>
                '<option value="' +
                option +
                '"' +
                (option === ring ? " selected" : "") +
                ">" +
                OrbitAttentionCore.RING_LABELS[option] +
                "</option>"
            ).join("") +
            "</select></label>"
          );
        })
        .join("")
    : '<p class="tiny muted">Connected direct chats will appear here. Ring choices stay private.</p>';
}
function renderAttentionRules() {
  const host = $("#attention-rule-list");
  if (!host) return;
  const expiryLabels = { 0: "Off", 3600: "1 hour", 86400: "1 day", 604800: "7 days", 2592000: "30 days" };
  host.innerHTML = OrbitAttentionCore.RINGS.map((ring) => {
    const rule = state.attention.rules[ring];
    const toggle = (key, label) =>
      '<label class="attention-rule-control privacy-toggle"><input type="checkbox" data-attention-ring="' +
      ring +
      '" data-attention-rule="' +
      key +
      '"' +
      (rule[key] ? " checked" : "") +
      "> " +
      label +
      "</label>";
    const select = (key, label, options) =>
      '<label class="attention-rule-control">' +
      label +
      '<select data-attention-ring="' +
      ring +
      '" data-attention-rule="' +
      key +
      '">' +
      options
        .map(
          (option) =>
            '<option value="' +
            option.value +
            '"' +
            (String(rule[key]) === String(option.value) ? " selected" : "") +
            ">" +
            option.label +
            "</option>"
        )
        .join("") +
      "</select></label>";
    return (
      '<details class="attention-rule" data-ring="' +
      ring +
      '"' +
      (ring === "core" ? " open" : "") +
      '><summary><i class="ring-mark" data-ring="' +
      ring +
      '" aria-hidden="true"></i>' +
      OrbitAttentionCore.RING_LABELS[ring] +
      '</summary><div class="attention-rule-body">' +
      select("notifications", "Notifications", [
        { value: "immediate", label: "Immediately" },
        { value: "digest", label: "Digest" },
        { value: "off", label: "Off" },
      ]) +
      toggle("focusBypass", "Can break through Focus") +
      toggle("presence", "Share my online status") +
      toggle("typing", "Share my typing status") +
      toggle("receipts", "Send read receipts") +
      toggle("calls", "Allow calls to ring") +
      toggle("relayOnly", "Always relay calls to hide my IP") +
      select(
        "disappearingSeconds",
        "Hide new DM text on devices after",
        Object.entries(expiryLabels).map((entry) => ({ value: entry[0], label: entry[1] }))
      ) +
      select("autoDownload", "Image previews", [
        { value: "ask", label: "Ask before loading" },
        { value: "small-images", label: "Auto-preview images under 2 MB" },
      ]) +
      "</div></details>"
    );
  }).join("");
}
function renderAttentionControls() {
  state.attention = OrbitAttentionCore.normalizeAttention(state.attention);
  renderAttentionContacts();
  renderAttentionRules();
  $("#attention-focus-setting").checked = state.attention.focus;
  $("#attention-digest-setting").checked = state.attention.digest.enabled;
  $("#attention-drift-setting").checked = state.attention.drift.enabled;
  $("#attention-drift-days").value = String(state.attention.drift.days);
  renderFocusToggle();
}
function renderFocusToggle() {
  const button = $("#focus-toggle");
  if (!button) return;
  button.setAttribute("aria-pressed", String(state.attention.focus));
  button.textContent = state.attention.focus ? "Focus on" : "Focus off";
  button.title = state.attention.focus
    ? "Core can reach you; other notifications are held quietly"
    : "Pause non-Core notifications";
}
async function changeAttention(mutator) {
  if (!OrbitE2EE.isUnlocked() && !(await ensureE2EE())) return;
  if (!state.attentionLoaded && !(await loadAttentionSettings())) return;
  mutator(state.attention);
  state.attention = OrbitAttentionCore.normalizeAttention(state.attention);
  renderAttentionControls();
  renderConversations();
  try {
    await saveAttentionSettings();
  } catch {}
}
async function loadPushStatus() {
  const status = $("#attention-push-status");
  const button = $("#attention-push-toggle");
  if (!status || !button) return;
  if (
    !window.isSecureContext ||
    !("serviceWorker" in navigator) ||
    !("PushManager" in window) ||
    !("Notification" in window)
  ) {
    status.textContent = "This browser does not support Web Push here. Orbit will still show updates while open.";
    button.disabled = true;
    return;
  }
  try {
    state.pushConfig = await api("/api/push/config");
    if (!state.pushConfig.enabled) {
      status.textContent = "Web Push is not configured by this Orbit server administrator.";
      button.disabled = true;
      return;
    }
    button.disabled = false;
    button.textContent = state.pushConfig.subscribed ? "Disable notifications" : "Enable notifications";
    status.textContent = state.pushConfig.subscribed
      ? "Generic notifications are enabled on this device."
      : "Notifications are off on this device.";
  } catch (error) {
    status.textContent = error.message || "Could not check Web Push status.";
    button.disabled = true;
  }
}
async function toggleWebPush() {
  const status = $("#attention-push-status");
  const button = $("#attention-push-toggle");
  button.disabled = true;
  try {
    const config = state.pushConfig || (await api("/api/push/config"));
    if (!config.enabled) throw new Error("Web Push is not configured by this Orbit server.");
    const registration = state.serviceWorkerRegistration || (await registerAttentionServiceWorker());
    if (!registration) throw new Error("The notification worker could not start.");
    let subscription = await registration.pushManager.getSubscription();
    if (config.subscribed) {
      await api("/api/push/subscriptions", { method: "DELETE" });
      if (subscription) await subscription.unsubscribe();
      status.textContent = "Notifications are off on this device.";
    } else {
      const permission = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
      if (permission !== "granted")
        throw new Error(
          permission === "denied"
            ? "Notifications are blocked in browser settings."
            : "Notification permission was not granted."
        );
      if (!subscription)
        subscription = await registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: base64UrlToBytes(config.publicKey),
        });
      await api("/api/push/subscriptions", { method: "POST", body: { subscription: subscription.toJSON() } });
      status.textContent = "Generic notifications are enabled on this device.";
    }
    await loadPushStatus();
  } catch (error) {
    status.textContent = error.message || "Could not update Web Push.";
    button.disabled = false;
  }
}

async function loadSettings() {
  state.delight = OrbitDelightCore.normalizeComfort();
  state.chatStyles = {};
  try {
    const saved = JSON.parse(localStorage.getItem(`orbit:appearance:${state.me.id}`) || "{}");
    if (saved && typeof saved === "object" && !Array.isArray(saved))
      state.appearance = { ...state.appearance, ...saved };
  } catch {}
  applyAppearance();
  try {
    const saved = JSON.parse(localStorage.getItem(delightStorageKey()) || "{}");
    if (saved && typeof saved === "object" && !Array.isArray(saved))
      state.delight = OrbitDelightCore.normalizeComfort(saved);
  } catch {}
  loadChatStyles();
  applyComfortSettings();
  applyConversationAppearance();
  try {
    const prefs = await api("/api/settings");
    state.privacy = { onlineVisibility: prefs.onlineVisibility, typingVisibility: prefs.typingVisibility };
  } catch (error) {
    console.warn("Privacy settings could not be loaded:", error.message);
  }
  try {
    state.receiptsEnabled = localStorage.getItem(`orbit:receipts:${state.me.id}`) === "true";
  } catch {
    state.receiptsEnabled = false;
  }
  try {
    const storedAutoLock = localStorage.getItem(`orbit:auto-lock:v1:${state.me.id}`);
    state.autoLockMinutes = OrbitTrustCore.parseAutoLockMinutes(storedAutoLock);
  } catch {
    state.autoLockMinutes = 5;
  }
  try {
    setWallpaper(await readLocalAsset(`wallpaper:${state.me.id}`));
  } catch {}
}
function scheduleAutoLock() {
  clearTimeout(state.autoLockTimer);
  state.autoLockTimer = null;
  if (!state.me || !OrbitE2EE.isUnlocked() || !state.autoLockMinutes) return;
  const timeoutMs = state.autoLockMinutes * 60_000;
  const remaining = Math.max(0, timeoutMs - (Date.now() - state.lastActivityAt));
  state.autoLockTimer = setTimeout(() => {
    const stillRemaining = timeoutMs - (Date.now() - state.lastActivityAt);
    if (stillRemaining > 0) scheduleAutoLock();
    else
      lockAppNow("Orbit locked after inactivity.").catch((error) =>
        console.warn("Automatic lock failed:", error.message)
      );
  }, remaining);
}
function renderAppLockControls() {
  const unlocked = OrbitE2EE.isUnlocked();
  const lockButton = $("#lock-app-now");
  const unlockButton = $("#unlock-app");
  if (lockButton) {
    lockButton.disabled = !unlocked;
    lockButton.classList.toggle("hidden", !unlocked);
  }
  if (unlockButton) unlockButton.classList.toggle("hidden", unlocked);
  const socialRecoveryButton = $("#setup-social-recovery");
  if (socialRecoveryButton) socialRecoveryButton.disabled = !unlocked || !state.recoveryConfigured;
}
async function lockAppNow(message = "Orbit is locked on this device.") {
  if (!OrbitE2EE.isUnlocked()) return;
  if (state.activeId) await persistDraft(state.activeId);
  lockLocalSecrets();
  $("#app-lock-status").textContent = message;
}
async function unlockApp() {
  const unlocked = await ensureE2EE();
  if (!unlocked) return;
  await loadAttentionSettings();
  state.lastActivityAt = Date.now();
  if (state.activeId) {
    state.convKeyStatus.delete(Number(state.activeId));
    await refreshConversationEncryption(state.activeId, { silent: true });
    retryPendingDecrypts();
    await loadDraft(state.activeId);
  }
  scheduleAutoLock();
  renderAppLockControls();
}
$("#lock-app-now").addEventListener("click", () => lockAppNow());
$("#unlock-app").addEventListener("click", () =>
  unlockApp().catch((error) => {
    $("#app-lock-status").textContent = error.message || "Could not unlock Orbit.";
  })
);
$("#setting-auto-lock").addEventListener("change", (event) => {
  state.autoLockMinutes = Number(event.currentTarget.value);
  state.lastActivityAt = Date.now();
  try {
    localStorage.setItem(`orbit:auto-lock:v1:${state.me.id}`, String(state.autoLockMinutes));
  } catch {
    $("#app-lock-status").textContent = "This browser could not save the lock timeout.";
  }
  scheduleAutoLock();
});
const refreshLockActivity = () => {
  if (!OrbitE2EE.isUnlocked()) return;
  state.lastActivityAt = Date.now();
  scheduleAutoLock();
};
for (const eventName of ["pointerdown", "keydown", "touchstart", "wheel"]) {
  document.addEventListener(eventName, refreshLockActivity, { passive: true });
}
function formatDashboardBytes(value) {
  const bytes = Number(value) || 0;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}
function formatDashboardDate(value) {
  if (!value) return "No activity yet";
  const date = new Date(String(value).includes("T") ? value : `${String(value).replace(" ", "T")}Z`);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
function privacyReportCard(title, className = "") {
  const card = document.createElement("section");
  card.className = `privacy-report-card ${className}`.trim();
  const heading = document.createElement("h4");
  heading.textContent = title;
  card.append(heading);
  return card;
}
function privacyMetric(label, value) {
  const item = document.createElement("div");
  item.className = "privacy-metric";
  const strong = document.createElement("strong");
  strong.textContent = value;
  const caption = document.createElement("span");
  caption.textContent = label;
  item.append(strong, caption);
  return item;
}
async function refreshRecoveryStatus() {
  const status = $("#recovery-key-status");
  const button = $("#setup-recovery-key");
  try {
    const data = await api("/api/recovery/status");
    state.recoveryConfigured = Boolean(data.configured);
    status.textContent = data.configured
      ? "A Recovery Key is configured. Orbit cannot show the words again. Store your offline copy safely."
      : "No Recovery Key is configured. If you lose your password, encrypted history cannot be restored.";
    const onboardingNote = $("#onboarding-recovery-note");
    if (onboardingNote)
      onboardingNote.textContent = data.configured
        ? "Your Recovery Key is set up. Store your offline copy safely."
        : "A Recovery Key can help restore encrypted data if you lose your password.";
    button.disabled = Boolean(data.configured) || !OrbitE2EE.isUnlocked();
    button.textContent = data.configured ? "Recovery Key saved" : "Create Recovery Key";
    const socialButton = $("#setup-social-recovery");
    if (socialButton) socialButton.disabled = !data.configured || !OrbitE2EE.isUnlocked();
    const socialStatus = $("#social-recovery-status");
    if (socialStatus)
      socialStatus.textContent = !data.configured
        ? "Set up a Recovery Key first. Contact shares are optional."
        : OrbitE2EE.isUnlocked()
          ? "Share one encrypted code with each of three safety-verified contacts. Any two can recover the account."
          : "Unlock encryption on this device before creating contact shares.";
    syncOnboardingCard();
    return Boolean(data.configured);
  } catch (error) {
    status.textContent = `Could not check Recovery Key status: ${error.message}`;
    return null;
  }
}
function socialRecoveryConversations() {
  return state.conversations
    .filter((conversation) => conversation.type === "dm" && conversation.other_user)
    .sort((a, b) => String(a.other_user).localeCompare(String(b.other_user)));
}
function fillSocialRecoveryContactChoices() {
  const conversations = socialRecoveryConversations();
  for (const name of ["conversation1", "conversation2", "conversation3"]) {
    const select = $(`#social-recovery-form select[name='${name}']`);
    select.replaceChildren();
    const prompt = document.createElement("option");
    prompt.value = "";
    prompt.textContent = "Choose a private chat";
    select.append(prompt);
    for (const conversation of conversations) {
      const user = state.users.find((item) => item.username === conversation.other_user);
      const option = document.createElement("option");
      option.value = String(conversation.id);
      option.textContent = `${user?.display_name || user?.displayName || conversation.other_user} · @${conversation.other_user}`;
      select.append(option);
    }
  }
  $("#social-recovery-form-status").textContent =
    conversations.length < 3
      ? "Create encrypted direct chats with three different contacts first."
      : "Choose three different contacts. Their safety numbers must be verified on this device.";
  $("#social-recovery-submit").disabled = conversations.length < 3;
}
async function openSocialRecoverySetup() {
  if (!state.recoveryConfigured) {
    $("#social-recovery-status").textContent = "Create a Recovery Key before setting up contact shares.";
    return;
  }
  if (!OrbitE2EE.isUnlocked()) {
    const unlocked = await ensureE2EE();
    if (!unlocked) return;
  }
  fillSocialRecoveryContactChoices();
  $("#social-recovery-form").reset();
  fillSocialRecoveryContactChoices();
  $("#social-recovery-dialog").showModal();
  $("#social-recovery-form textarea[name='phrase']").focus();
}
$("#setup-social-recovery")?.addEventListener("click", () =>
  openSocialRecoverySetup().catch((error) => {
    $("#social-recovery-status").textContent = error.message || "Could not open contact recovery setup.";
  })
);
async function verifySocialRecipients(conversationIds) {
  const recipients = [];
  for (const conversationId of conversationIds) {
    const conversation = state.conversations.find((row) => Number(row.id) === Number(conversationId));
    if (!conversation || conversation.type !== "dm") throw new Error("Choose three separate encrypted direct chats.");
    const encryptionStatus = await refreshConversationEncryption(conversationId, { silent: true });
    if (encryptionStatus !== "ready")
      throw new Error(`The chat with @${conversation.other_user} is not ready for encrypted messages.`);
    const members = await api(`/api/conversations/${conversationId}/members`);
    const self = members.find((member) => Number(member.id) === Number(state.me.id));
    const peer = members.find((member) => Number(member.id) !== Number(state.me.id));
    if (!self?.public_key || !peer?.public_key)
      throw new Error(`Both identity keys must be set up in the chat with @${conversation.other_user}.`);
    const number = await OrbitCrypto.safetyNumber(self.public_key, peer.public_key);
    const fingerprint = number.replaceAll(" ", "");
    let saved = null;
    try {
      saved = JSON.parse(localStorage.getItem(safetyVerificationStorageKey(peer.id)) || "null");
    } catch {}
    if (saved?.fingerprint !== fingerprint)
      throw new Error(`Verify the safety number for @${peer.username} on this device before sending a recovery share.`);
    recipients.push({ conversationId: Number(conversationId), peerId: Number(peer.id), username: peer.username });
  }
  if (new Set(recipients.map((item) => item.peerId)).size !== 3) throw new Error("Choose three different contacts.");
  return recipients;
}
async function verifyRecoveryPhraseMatchesBackup(phrase) {
  const challenge = await api("/api/recovery/challenge", { method: "POST", body: { username: state.me.username } });
  const bundle = await OrbitE2EE.openRecoveryEnvelope(phrase, challenge.recovery);
  let current = null;
  try {
    current = OrbitE2EE.getAccountKeyBundle();
  } catch {}
  const matches =
    bundle.identityPublicKeyB64 === current?.identityPublicKeyB64 &&
    bundle.signaturePublicKeyB64 === current?.signaturePublicKeyB64 &&
    bundle.identityPrivateKeyB64 === current?.identityPrivateKeyB64 &&
    bundle.signaturePrivateKeyB64 === current?.signaturePrivateKeyB64;
  bundle.identityPrivateKeyB64 = "";
  bundle.signaturePrivateKeyB64 = "";
  if (current) {
    current.identityPrivateKeyB64 = "";
    current.signaturePrivateKeyB64 = "";
  }
  if (!matches || bundle.signaturePublicKeyB64 !== challenge.signaturePublicKey) {
    throw new Error("This Recovery Key does not unlock the current account backup.");
  }
}
async function sendSocialRecoveryShare(recipient, draft, index) {
  if (!state.socket?.connected) throw new Error("Reconnect before sending contact shares.");
  const messageId = draft.clientMessageIds[index];
  const code = draft.codes[index];
  const text = `Orbit contact recovery share for @${state.me.username}\nShare ${index + 1} of 3. Any two separate shares can restore account access; this one alone cannot.\nSave the code privately and share it back only with @${state.me.username} when they request help.\n${code}`;
  const ciphertext = await OrbitE2EE.encryptEnvelope(recipient.conversationId, {
    t: "text",
    id: messageId,
    ref: null,
    ts: Date.now(),
    body: { text },
    authorId: state.me.id,
  });
  for (let attempt = 0; attempt < 3; attempt++) {
    if (!OrbitE2EE.isUnlocked() || state.socialRecoveryDraft !== draft)
      throw new Error("Encryption was locked before all shares were sent.");
    try {
      return await sendSocketMessage(recipient.conversationId, ciphertext, messageId, { queueOnFailure: false });
    } catch (error) {
      if (attempt === 2) throw error;
    }
  }
}
$("#social-recovery-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.me || !OrbitE2EE.isUnlocked() || !state.recoveryConfigured) return;
  const values = new FormData(event.currentTarget);
  const conversationIds = ["conversation1", "conversation2", "conversation3"].map((name) => Number(values.get(name)));
  if (conversationIds.some((id) => !Number.isInteger(id) || id <= 0) || new Set(conversationIds).size !== 3) {
    $("#social-recovery-form-status").textContent = "Choose three different direct chats.";
    return;
  }
  const button = $("#social-recovery-submit");
  button.disabled = true;
  button.textContent = "Preparing encrypted shares…";
  try {
    let draft = state.socialRecoveryDraft;
    if (draft && draft.conversationIds.some((id, index) => id !== conversationIds[index])) {
      throw new Error(
        "This share set is already partly sent. Keep the same three contacts or cancel and create a new set."
      );
    }
    if (!draft) {
      const phrase = String(values.get("phrase") || "")
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .join(" ");
      if (!OrbitRecoveryWords.validate(phrase))
        throw new Error("Enter the valid 24-word Recovery Key for this account.");
      await verifyRecoveryPhraseMatchesBackup(phrase);
      const recipients = await verifySocialRecipients(conversationIds);
      const entropy = OrbitRecoveryWords.mnemonicToEntropy(phrase);
      let shares = [];
      try {
        shares = await OrbitSocialRecovery.split(entropy);
      } finally {
        entropy.fill(0);
      }
      if (!Array.isArray(shares) || shares.length !== 3) throw new Error("The 2-of-3 share set could not be created.");
      const codes = shares.map((share) => `orbit-share-v1:${OrbitCrypto.bytesToB64(share)}`);
      shares.forEach((share) => share.fill(0));
      draft = {
        conversationIds,
        recipients,
        codes,
        clientMessageIds: [crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID()],
        sent: [false, false, false],
      };
      state.socialRecoveryDraft = draft;
      $("#social-recovery-form textarea[name='phrase']").value = "";
    }
    let sentCount = draft.sent.filter(Boolean).length;
    for (let index = 0; index < 3; index++) {
      if (draft.sent[index]) continue;
      if (!OrbitE2EE.isUnlocked() || state.socialRecoveryDraft !== draft)
        throw new Error("Encryption was locked before all shares were sent.");
      await sendSocialRecoveryShare(draft.recipients[index], draft, index);
      draft.sent[index] = true;
      sentCount++;
      $("#social-recovery-form-status").textContent = `${sentCount} of 3 encrypted shares sent.`;
    }
    draft.codes.fill("");
    state.socialRecoveryDraft = null;
    $("#social-recovery-form-status").textContent =
      "All three encrypted shares were sent. Any two contacts can help restore access.";
    $("#social-recovery-dialog").close();
    $("#social-recovery-status").textContent =
      "Three encrypted contact shares are set up. Remember which trusted contacts hold them.";
    event.currentTarget.reset();
    await loadConversations();
  } catch (error) {
    const sentCount = state.socialRecoveryDraft?.sent.filter(Boolean).length || 0;
    $("#social-recovery-form-status").textContent = sentCount
      ? `${sentCount} of 3 shares were sent. Keep the same contacts and retry to finish this set. ${error.message}`
      : error.message || "Could not create contact shares.";
  } finally {
    button.disabled = false;
    button.textContent = "Split and send shares";
  }
});
$("#social-recovery-dialog")?.addEventListener("close", () => {
  $("#social-recovery-form textarea[name='phrase']").value = "";
  if (state.socialRecoveryDraft) {
    if (state.socialRecoveryDraft.codes) state.socialRecoveryDraft.codes.fill("");
    state.socialRecoveryDraft = null;
  }
});
function clearRecoverySetup() {
  state.recoverySetup = null;
  $("#recovery-setup-words").replaceChildren();
  $("#recovery-confirm-fields").replaceChildren();
  $("#recovery-confirm-fields").classList.add("hidden");
  $("#recovery-confirm-continue").classList.remove("hidden");
  $("#recovery-confirm-submit").classList.add("hidden");
}
function beginRecoveryKeySetup() {
  if (!OrbitE2EE.isUnlocked()) {
    ensureE2EE()
      .then((unlocked) => {
        if (unlocked) beginRecoveryKeySetup();
      })
      .catch((error) => {
        $("#recovery-key-status").textContent = error.message;
      });
    return;
  }
  clearRecoverySetup();
  const phrase = OrbitRecoveryWords.generate();
  const words = phrase.split(" ");
  const challengeIndexes = [];
  const random = new Uint32Array(24);
  crypto.getRandomValues(random);
  for (const value of random) {
    const index = value % words.length;
    if (!challengeIndexes.includes(index)) challengeIndexes.push(index);
    if (challengeIndexes.length === 3) break;
  }
  state.recoverySetup = { phrase, words, challengeIndexes };
  const host = $("#recovery-setup-words");
  words.forEach((word, index) => {
    const cell = document.createElement("div");
    cell.className = "recovery-word";
    const number = document.createElement("span");
    number.textContent = String(index + 1).padStart(2, "0");
    const value = document.createElement("span");
    value.textContent = word;
    cell.append(number, value);
    host.append(cell);
  });
  $("#recovery-setup-status").textContent =
    "Write these 24 words down in order and store them offline. Anyone with this key can reset your password and access your encrypted history.";
  $("#recovery-setup-dialog").showModal();
}
$("#setup-recovery-key").addEventListener("click", beginRecoveryKeySetup);
$("#recovery-confirm-continue").addEventListener("click", () => {
  if (!state.recoverySetup) return;
  const host = $("#recovery-confirm-fields");
  host.replaceChildren();
  for (const index of state.recoverySetup.challengeIndexes) {
    const label = document.createElement("label");
    label.textContent = `Word ${index + 1}`;
    const input = document.createElement("input");
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.dataset.wordIndex = String(index);
    input.required = true;
    label.append(input);
    host.append(label);
  }
  host.classList.remove("hidden");
  $("#recovery-confirm-continue").classList.add("hidden");
  $("#recovery-confirm-submit").classList.remove("hidden");
  $("#recovery-setup-status").textContent =
    "Enter the three requested words exactly as shown to verify your offline copy.";
  host.querySelector("input")?.focus();
});
$("#recovery-confirm-submit").addEventListener("click", async () => {
  const setup = state.recoverySetup;
  if (!setup) return;
  const valid = [...document.querySelectorAll("#recovery-confirm-fields input")].every(
    (input) => input.value.trim().toLocaleLowerCase() === setup.words[Number(input.dataset.wordIndex)]
  );
  if (!valid) {
    $("#recovery-setup-status").textContent = "One or more words do not match. Check the word numbers and try again.";
    return;
  }
  const button = $("#recovery-confirm-submit");
  button.disabled = true;
  button.textContent = "Saving encrypted backup…";
  try {
    const envelope = await OrbitE2EE.createRecoveryEnvelope(setup.phrase);
    await api("/api/recovery/setup", { method: "POST", body: envelope });
    $("#recovery-setup-status").textContent =
      "Recovery Key saved. Orbit cannot display it again; keep your offline copy safe.";
    $("#recovery-setup-dialog").close();
    clearRecoverySetup();
    await refreshRecoveryStatus();
  } catch (error) {
    $("#recovery-setup-status").textContent = `Could not save the encrypted backup: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Confirm and save";
  }
});
$("#recovery-setup-dialog").addEventListener("close", clearRecoverySetup);
$("#open-recovery-dialog").addEventListener("click", () => {
  $("#recovery-reset-form").reset();
  $("#recovery-reset-status").textContent = "";
  $("#recovery-reset-dialog").showModal();
});
async function recoveryPhraseFromInput(value) {
  const raw = String(value || "").trim();
  const normalized = raw.toLowerCase().split(/\s+/).join(" ");
  if (OrbitRecoveryWords.validate(normalized)) return normalized;
  const codes = raw.match(/orbit-share-v1:[A-Za-z0-9+/=]+/g) || [];
  if (codes.length !== 2 || codes[0] === codes[1]) {
    throw new Error("Enter a valid 24-word Recovery Key or two different contact share codes.");
  }
  let shares = [];
  let entropy = null;
  try {
    shares = codes.map((code) => OrbitCrypto.b64ToBytes(code.slice("orbit-share-v1:".length)));
    if (shares.some((share) => share.length !== 33)) throw new Error("Contact share format is invalid.");
    entropy = await OrbitSocialRecovery.combine(shares);
    if (entropy.length !== 32) throw new Error("Two contact shares did not reconstruct a Recovery Key.");
    const phrase = OrbitRecoveryWords.entropyToMnemonic(entropy);
    if (!OrbitRecoveryWords.validate(phrase))
      throw new Error("The contact shares did not pass the Recovery Key checksum.");
    return phrase;
  } finally {
    shares.forEach((share) => share.fill(0));
    entropy?.fill(0);
  }
}
$("#recovery-reset-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  const username = String(values.get("username") || "")
    .trim()
    .toLowerCase();
  const recoveryInput = String(values.get("mnemonic") || "");
  const password = String(values.get("password") || "");
  const confirmPassword = String(values.get("passwordConfirm") || "");
  const status = $("#recovery-reset-status");
  const button = $("#recovery-reset-submit");
  if (!/^[a-z][a-z0-9_]{2,19}$/.test(username)) {
    status.textContent = "Enter a valid username.";
    return;
  }
  if (password.length < 12 || password.length > 128 || password !== confirmPassword) {
    status.textContent = "Passwords must match and contain 12–128 characters.";
    return;
  }
  let recoveryPhrase = "";
  try {
    recoveryPhrase = await recoveryPhraseFromInput(recoveryInput);
  } catch (error) {
    status.textContent = error.message || "Enter a valid Recovery Key or two contact shares.";
    return;
  }
  button.disabled = true;
  button.textContent = "Restoring keys…";
  status.textContent = "Unlocking the encrypted backup locally…";
  let bundle = null;
  try {
    const challenge = await api("/api/recovery/challenge", { method: "POST", body: { username } });
    bundle = await OrbitE2EE.openRecoveryEnvelope(recoveryPhrase, challenge.recovery);
    if (bundle.signaturePublicKeyB64 !== challenge.signaturePublicKey)
      throw new Error("Recovery backup does not match this account.");
    const wraps = await OrbitE2EE.wrapRecoveredKeys(bundle, password);
    const payload = {
      username,
      challengeId: challenge.challengeId,
      nonce: challenge.nonce,
      salt: wraps.salt,
      iterations: wraps.iterations,
      wrappedPrivateKey: wraps.wrappedPrivateKey,
      wrappedSignaturePrivateKey: wraps.wrappedSignaturePrivateKey,
      password,
    };
    const signature = await OrbitCrypto.signDetached(
      await OrbitCrypto.importSigningPrivateKey(bundle.signaturePrivateKeyB64),
      JSON.stringify([
        "orbit-password-recovery-v1",
        payload.username,
        payload.challengeId,
        payload.nonce,
        payload.salt,
        payload.iterations,
        payload.wrappedPrivateKey,
        payload.wrappedSignaturePrivateKey,
        payload.password,
      ])
    );
    const result = await api("/api/recovery/reset", { method: "POST", body: { ...payload, signature } });
    state.me = result.user;
    state.sessionLost = false;
    adoptCsrfToken(result.csrfToken);
    await OrbitE2EE.provisionWithPassword(password);
    $("#recovery-reset-dialog").close();
    form.reset();
    await showApp();
  } catch (error) {
    status.textContent = /Recovery Key|backup|checksum|mnemonic/i.test(error.message)
      ? "Recovery could not be verified. Check the username and Recovery Key, then try again."
      : error.message || "Recovery could not be completed.";
  } finally {
    if (bundle) {
      bundle.identityPrivateKeyB64 = "";
      bundle.signaturePrivateKeyB64 = "";
    }
    recoveryPhrase = "";
    form.querySelector('textarea[name="mnemonic"]').value = "";
    button.disabled = false;
    button.textContent = "Restore account";
  }
});
async function loadPrivacyDashboard() {
  const host = $("#privacy-dashboard");
  const status = $("#privacy-dashboard-state");
  host.replaceChildren();
  status.textContent = "Loading the server-visible metadata report…";
  try {
    const report = await api("/api/privacy/footprint");
    if (
      !$("[data-settings-panel='trust']") ||
      document.querySelector("[data-settings-panel='trust']").classList.contains("hidden")
    )
      return;
    const metrics = report.totals || {};
    const account = privacyReportCard("Account and encrypted activity");
    const grid = document.createElement("div");
    grid.className = "privacy-report-metrics";
    grid.append(
      privacyMetric("Account", `@${report.account?.username || state.me.username}`),
      privacyMetric("Created", formatDashboardDate(report.account?.createdAt)),
      privacyMetric("Conversations", Number(metrics.conversationCount || 0).toLocaleString()),
      privacyMetric("Messages stored", Number(metrics.messageCount || 0).toLocaleString()),
      privacyMetric("Encrypted message bytes", formatDashboardBytes(metrics.encryptedBodyBytes)),
      privacyMetric(
        "Encrypted files / bytes",
        `${Number(metrics.attachmentCount || 0).toLocaleString()} / ${formatDashboardBytes(metrics.encryptedAttachmentBytes)}`
      ),
      privacyMetric("Last message activity", formatDashboardDate(metrics.lastMessageAt)),
      privacyMetric("Last file activity", formatDashboardDate(metrics.lastAttachmentAt))
    );
    account.append(grid);
    host.append(account);
    if (Number(metrics.legacyPlaintextCount || 0) > 0) {
      const legacy = privacyReportCard("Older unencrypted messages are still stored", "tone-warn");
      const detail = document.createElement("p");
      detail.className = "tiny muted";
      detail.textContent = `${Number(metrics.legacyPlaintextCount).toLocaleString()} message(s), ${formatDashboardBytes(metrics.legacyPlaintextBytes)}, are not e2:v1 or e2:v2 ciphertext. This report does not reveal their contents.`;
      legacy.append(detail);
      host.append(legacy);
    }
    const conversations = privacyReportCard("Conversation metadata");
    if (!report.conversations?.length) {
      const empty = document.createElement("p");
      empty.className = "tiny muted";
      empty.textContent = "No conversations are stored for this account yet.";
      conversations.append(empty);
    } else {
      const list = document.createElement("ul");
      list.className = "privacy-report-list";
      for (const item of report.conversations) {
        const row = document.createElement("li");
        const label = document.createElement("span");
        label.textContent = item.type === "group" ? item.title || "Group" : item.participants || "Private conversation";
        const detail = document.createElement("span");
        detail.textContent = `${Number(item.messageCount || 0).toLocaleString()} msgs · ${formatDashboardBytes(item.storedBodyBytes)} · ${formatDashboardDate(item.lastActivityAt)}`;
        row.append(label, detail);
        list.append(row);
      }
      conversations.append(list);
      if (Number(metrics.conversationCount || 0) > report.conversations.length) {
        const more = document.createElement("p");
        more.className = "tiny muted";
        more.textContent = `Showing ${report.conversations.length} most recent conversations.`;
        conversations.append(more);
      }
    }
    host.append(conversations);
    const events = privacyReportCard("Recent account events");
    if (!report.recentAccountEvents?.length) {
      const empty = document.createElement("p");
      empty.className = "tiny muted";
      empty.textContent = "No account events are recorded yet.";
      events.append(empty);
    } else {
      const list = document.createElement("ul");
      list.className = "privacy-report-list";
      for (const item of report.recentAccountEvents) {
        const row = document.createElement("li");
        const event = document.createElement("span");
        event.textContent = item.event;
        const detail = document.createElement("span");
        detail.textContent = `${item.ipHashPrefix ? `IP hash ${item.ipHashPrefix}… · ` : ""}${formatDashboardDate(item.createdAt)}`;
        row.append(event, detail);
        list.append(row);
      }
      events.append(list);
    }
    host.append(events);
    status.textContent = `Refreshed ${formatDashboardDate(report.observedAt)}. Conversation details show the 100 most recent.`;
  } catch (error) {
    status.textContent = `Could not load this report: ${error.message}`;
  }
}
async function refreshPasskeys() {
  const status = $("#passkey-status"),
    host = $("#passkey-list");
  host.replaceChildren();
  try {
    const data = await api("/api/passkeys");
    if (
      !document.querySelector("[data-settings-panel='trust']") ||
      document.querySelector("[data-settings-panel='trust']").classList.contains("hidden")
    )
      return;
    const passkeys = data.passkeys || [];
    status.textContent = passkeys.length
      ? `${passkeys.length} passkey${passkeys.length === 1 ? "" : "s"} linked to this account. Passkeys sign you in; the account password still unlocks encrypted history.`
      : "No passkeys are linked to this account.";
    if (!passkeys.length) return;
    const list = document.createElement("ul");
    list.className = "privacy-report-list";
    for (const item of passkeys) {
      const row = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = item.label || "Passkey";
      const details = document.createElement("span");
      details.textContent = `${item.deviceType === "multiDevice" ? "Synced passkey" : "Device passkey"} · added ${formatDashboardDate(item.createdAt)}`;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "secondary tiny";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => openPasskeyReauth({ type: "remove", id: item.id, label: item.label }));
      row.append(name, details, remove);
      list.append(row);
    }
    host.append(list);
  } catch (error) {
    status.textContent = `Could not load passkeys: ${error.message}`;
  }
}
async function refreshDevices() {
  const host = $("#device-list");
  if (!host) return;
  host.replaceChildren();
  try {
    const data = await api("/api/devices");
    if (document.querySelector("[data-settings-panel='trust']")?.classList.contains("hidden")) return;
    const devices = data.devices || [];
    if (!devices.length) {
      const empty = document.createElement("p");
      empty.className = "tiny muted";
      empty.textContent = "No active devices are listed.";
      host.append(empty);
      return;
    }
    const list = document.createElement("ul");
    list.className = "privacy-report-list";
    for (const device of devices) {
      const row = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = `${device.label}${device.current ? " · This device" : ""}`;
      const detail = document.createElement("span");
      detail.textContent = `Last active ${formatDashboardDate(device.lastSeenAt)}`;
      row.append(label, detail);
      if (!device.current) {
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.className = "secondary tiny";
        revoke.textContent = "Sign out";
        revoke.setAttribute("aria-label", `Sign out ${device.label}`);
        revoke.addEventListener("click", async () => {
          if (
            !confirm(
              `Sign out ${device.label}? Its session will stop working, but any keys already copied to that device cannot be erased.`
            )
          )
            return;
          revoke.disabled = true;
          try {
            await api(`/api/devices/${encodeURIComponent(device.id)}`, { method: "DELETE" });
            await refreshDevices();
          } catch (error) {
            alert(error.message || "Could not sign out that device.");
            revoke.disabled = false;
          }
        });
        row.append(revoke);
      }
      list.append(row);
    }
    host.append(list);
  } catch (error) {
    const message = document.createElement("p");
    message.className = "tiny muted";
    message.textContent = `Could not load devices: ${error.message}`;
    host.append(message);
  }
}
function makePairingCode(value) {
  const digits = String(value || "")
    .replaceAll(" ", "")
    .slice(0, 20);
  return digits.match(/.{1,4}/g)?.join(" ") || digits;
}
function clearDeviceLinkTimer() {
  if (state.deviceLinkPollTimer) clearTimeout(state.deviceLinkPollTimer);
  state.deviceLinkPollTimer = null;
}
function clearIncomingDeviceLinkUrl() {
  state.incomingDeviceLinkId = null;
  history.replaceState(null, "", `${location.pathname}${location.search}`);
  $("#incoming-device-link")?.classList.add("hidden");
}
function deviceLinkUrl(linkId) {
  return `${location.origin}/#device-link=${encodeURIComponent(linkId)}`;
}
async function startDeviceLink() {
  if (!state.me) return;
  const unlocked = await ensureE2EE();
  if (!unlocked) return;
  const status = $("#device-link-status"),
    host = $("#device-link-code"),
    canvas = $("#device-link-qr");
  host.replaceChildren();
  $("#device-link-request").classList.add("hidden");
  status.textContent = "Creating a one-time encrypted link…";
  $("#device-link-dialog").showModal();
  try {
    const pair = await OrbitCrypto.generateIdentityKeyPair();
    const created = await api("/api/devices/links", { method: "POST", body: { sourcePublicKey: pair.publicKeyB64 } });
    const link = { ...pair, linkId: created.linkId, expiresAt: created.expiresAt, targetPublicKey: null };
    state.deviceLink = link;
    await QRCode.toCanvas(canvas, deviceLinkUrl(link.linkId), {
      width: 232,
      margin: 2,
      errorCorrectionLevel: "M",
      color: { dark: "#182335", light: "#f4f7fb" },
    });
    const code = document.createElement("code");
    code.textContent = link.linkId;
    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "secondary tiny";
    copy.textContent = "Copy link code";
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(link.linkId);
        copy.textContent = "Copied";
      } catch {
        status.textContent = `Copy is unavailable. Use the QR code or enter this code manually: ${link.linkId}`;
      }
    });
    host.append(code, copy);
    status.textContent = `Expires ${formatDashboardDate(link.expiresAt)}. The QR contains a one-time link; approve only when the pairing number matches.`;
    pollDeviceLink();
  } catch (error) {
    status.textContent = error.message || "Could not create a device link.";
    if (state.deviceLink) cancelDeviceLink({ fromLock: true });
  }
}
async function pollDeviceLink() {
  const link = state.deviceLink;
  if (!link) return;
  clearDeviceLinkTimer();
  try {
    const info = await api(`/api/devices/links/${encodeURIComponent(link.linkId)}`);
    if (state.deviceLink !== link) return;
    if (info.status === "claimed" && info.targetPublicKey && link.targetPublicKey !== info.targetPublicKey) {
      link.targetPublicKey = info.targetPublicKey;
      const number = await OrbitCrypto.safetyNumber(link.sourcePublicKey, info.targetPublicKey);
      $("#device-link-request-label").textContent = `${info.targetLabel || "New browser"} requested access`;
      $("#device-link-compare-code").textContent =
        `Pairing number: ${makePairingCode(number)}. Check it on both devices.`;
      $("#device-link-request").classList.remove("hidden");
      $("#device-link-status").textContent = "Compare the pairing number, then approve from this trusted device.";
    } else if (info.status === "approved") {
      $("#device-link-status").textContent = "Encrypted keys sent. Waiting for the new device to finish verifying.";
    } else if (info.status === "complete") {
      state.deviceLink.sourcePrivateKeyB64 = "";
      state.deviceLink = null;
      clearDeviceLinkTimer();
      $("#device-link-status").textContent = "The new device is linked.";
      await refreshDevices();
      setTimeout(() => {
        if ($("#device-link-dialog").open) $("#device-link-dialog").close();
      }, 700);
      return;
    } else if (["expired", "cancelled"].includes(info.status)) {
      $("#device-link-status").textContent = "This one-time link expired or was cancelled. Start a new link.";
      link.sourcePrivateKeyB64 = "";
      state.deviceLink = null;
      return;
    }
  } catch (error) {
    if (state.deviceLink === link)
      $("#device-link-status").textContent = `Could not check the device link: ${error.message}`;
  }
  if (state.deviceLink === link) state.deviceLinkPollTimer = setTimeout(pollDeviceLink, 1200);
}
$("#approve-device-link")?.addEventListener("click", async () => {
  const link = state.deviceLink;
  if (!link?.targetPublicKey || !OrbitE2EE.isUnlocked()) return;
  const button = $("#approve-device-link");
  button.disabled = true;
  button.textContent = "Encrypting keys…";
  let plaintext = null;
  try {
    const bundle = OrbitE2EE.getAccountKeyBundle();
    plaintext = OrbitCrypto.textToBytes(JSON.stringify(bundle));
    bundle.identityPrivateKeyB64 = "";
    bundle.signaturePrivateKeyB64 = "";
    const ciphertext = await OrbitCrypto.sealToEphemeralPublic(
      plaintext,
      link.linkId,
      link.privateKeyB64,
      link.publicKeyB64,
      link.targetPublicKey
    );
    plaintext.fill(0);
    plaintext = null;
    await api(`/api/devices/links/${encodeURIComponent(link.linkId)}/approve`, {
      method: "POST",
      body: { ciphertext },
    });
    button.textContent = "Waiting for verification…";
    $("#device-link-status").textContent =
      "Only the new device can decrypt the key bundle. Waiting for its signed confirmation.";
    pollDeviceLink();
  } catch (error) {
    $("#device-link-status").textContent = error.message || "Could not transfer keys.";
    button.disabled = false;
    button.textContent = "Approve and transfer keys";
  } finally {
    plaintext?.fill(0);
  }
});
function cancelDeviceLink(options = {}) {
  const link = state.deviceLink;
  state.deviceLink = null;
  clearDeviceLinkTimer();
  if (link) {
    link.privateKeyB64 = "";
    link.sourcePrivateKeyB64 = "";
    api(`/api/devices/links/${encodeURIComponent(link.linkId)}/cancel`, { method: "POST" }).catch(() => {});
  }
  if (!options.fromLock && $("#device-link-dialog")?.open) $("#device-link-dialog").close();
}
$("#start-device-link")?.addEventListener("click", () =>
  startDeviceLink().catch((error) => {
    $("#device-link-status").textContent = error.message || "Could not start a device link.";
  })
);
$("#cancel-device-link")?.addEventListener("click", () => cancelDeviceLink());
$("#device-link-dialog")?.addEventListener("cancel", (event) => {
  event.preventDefault();
  cancelDeviceLink();
});
$("#device-link-dialog")?.addEventListener("close", () => {
  if (state.deviceLink) cancelDeviceLink({ fromLock: true });
});
async function beginIncomingDeviceLink() {
  const id = state.incomingDeviceLinkId;
  if (!id || state.me) return;
  $("#device-link-claim-dialog").showModal();
  $("#device-link-claim-status").textContent = "Create a temporary key for this link request…";
  const button = $("#claim-device-link");
  button.disabled = true;
  try {
    const pair = await OrbitCrypto.generateIdentityKeyPair();
    const claim = await api(`/api/device-link/${encodeURIComponent(id)}/claim`, {
      method: "POST",
      body: {
        targetPublicKey: pair.publicKeyB64,
        label: navigator.userAgentData?.platform || navigator.platform || "New browser",
      },
    });
    const number = await OrbitCrypto.safetyNumber(claim.sourcePublicKey, pair.publicKeyB64);
    state.pendingDeviceLink = {
      id,
      privateKeyB64: pair.privateKeyB64,
      publicKeyB64: pair.publicKeyB64,
      claim,
      completing: false,
    };
    $("#device-link-claim-code").textContent = `Pairing number: ${makePairingCode(number)}`;
    $("#device-link-claim-status").textContent =
      `Request sent to ${claim.label}. Compare this number on both devices; waiting for approval.`;
    button.textContent = "Request sent";
    button.disabled = true;
    pollIncomingDeviceLink();
  } catch (error) {
    $("#device-link-claim-status").textContent = error.message || "Could not request the device link.";
    button.disabled = false;
    if (/invalid|expired|already used/i.test(error.message || "")) clearIncomingDeviceLinkUrl();
  }
}
async function pollIncomingDeviceLink() {
  const pending = state.pendingDeviceLink;
  if (!pending) return;
  clearDeviceLinkTimer();
  try {
    const info = await api(`/api/device-link/${encodeURIComponent(pending.id)}`);
    if (state.pendingDeviceLink !== pending) return;
    if (info.status === "approved") {
      await completeIncomingDeviceLink(pending, info);
      return;
    }
    if (["expired", "cancelled", "complete"].includes(info.status)) {
      $("#device-link-claim-status").textContent =
        "This request expired or was cancelled. Return to the source device and create a new link.";
      pending.privateKeyB64 = "";
      state.pendingDeviceLink = null;
      clearIncomingDeviceLinkUrl();
      return;
    }
  } catch (error) {
    if (state.pendingDeviceLink === pending)
      $("#device-link-claim-status").textContent = `Could not check the request: ${error.message}`;
  }
  if (state.pendingDeviceLink === pending) state.deviceLinkPollTimer = setTimeout(pollIncomingDeviceLink, 1200);
}
async function completeIncomingDeviceLink(pending, info) {
  if (pending.completing) return;
  pending.completing = true;
  let plaintext = null,
    bundle = null;
  try {
    if (
      info.nonce !== pending.claim.nonce ||
      info.userId !== pending.claim.userId ||
      info.identityPublicKey !== pending.claim.identityPublicKey ||
      info.signaturePublicKey !== pending.claim.signaturePublicKey
    ) {
      throw new Error("The account identity changed during device linking. Cancel this request and start again.");
    }
    $("#device-link-claim-status").textContent = "Decrypting the private key transfer on this device…";
    plaintext = await OrbitCrypto.openFromEphemeralPublic(info.ciphertext, pending.id, pending.privateKeyB64);
    bundle = JSON.parse(OrbitCrypto.bytesToText(plaintext));
    if (
      bundle.identityPublicKeyB64 !== info.identityPublicKey ||
      bundle.signaturePublicKeyB64 !== info.signaturePublicKey
    ) {
      throw new Error("The decrypted keys do not match the account's published identity.");
    }
    await OrbitE2EE.installLinkedKeys(bundle);
    OrbitE2EE.lock();
    const signature = await OrbitCrypto.signDetached(
      await OrbitCrypto.importSigningPrivateKey(bundle.signaturePrivateKeyB64),
      JSON.stringify([
        "orbit-device-link-v1",
        pending.id,
        pending.claim.nonce,
        pending.publicKeyB64,
        Number(pending.claim.userId),
      ])
    );
    const result = await api(`/api/device-link/${encodeURIComponent(pending.id)}/complete`, {
      method: "POST",
      body: { signature, deviceLabel: navigator.userAgentData?.platform || navigator.platform || "Linked browser" },
    });
    state.pendingDeviceLink = null;
    pending.privateKeyB64 = "";
    clearDeviceLinkTimer();
    state.me = result.user;
    state.sessionLost = false;
    adoptCsrfToken(result.csrfToken);
    await OrbitE2EE.installLinkedKeys(bundle);
    const dialog = $("#device-link-claim-dialog");
    if (dialog.open) dialog.close();
    history.replaceState(null, "", `${location.pathname}${location.search}`);
    state.incomingDeviceLinkId = null;
    await showApp();
  } catch (error) {
    OrbitE2EE.lock();
    $("#device-link-claim-status").textContent = error.message || "Could not complete device linking.";
    pending.completing = false;
    $("#claim-device-link").textContent = "Cancel and start again";
    $("#claim-device-link").disabled = true;
  } finally {
    plaintext?.fill(0);
    if (bundle) {
      bundle.identityPrivateKeyB64 = "";
      bundle.signaturePrivateKeyB64 = "";
    }
  }
}
function cancelIncomingDeviceLink(options = {}) {
  const pending = state.pendingDeviceLink;
  state.pendingDeviceLink = null;
  clearDeviceLinkTimer();
  if (pending) {
    pending.privateKeyB64 = "";
    api(`/api/device-link/${encodeURIComponent(pending.id)}/cancel`, { method: "POST" }).catch(() => {});
    clearIncomingDeviceLinkUrl();
  }
  if (!options.fromLock && $("#device-link-claim-dialog")?.open) $("#device-link-claim-dialog").close();
}
$("#request-device-link")?.addEventListener("click", () => {
  $("#device-link-claim-dialog").showModal();
  $("#device-link-claim-status").textContent = "A trusted device will be asked to approve this one-time request.";
});
$("#claim-device-link")?.addEventListener("click", beginIncomingDeviceLink);
$("#device-link-claim-dialog")?.addEventListener("cancel", (event) => {
  event.preventDefault();
  cancelIncomingDeviceLink();
});
$("#device-link-claim-dialog")?.addEventListener("close", () => {
  if (state.pendingDeviceLink) cancelIncomingDeviceLink({ fromLock: true });
});
function openPasskeyReauth(action) {
  state.passkeyAction = action;
  const removing = action.type === "remove";
  $("#passkey-reauth-title").textContent = removing ? `Remove ${action.label || "passkey"}?` : "Add a passkey";
  $("#passkey-reauth-description").textContent = removing
    ? "Confirm your account password to remove this passkey."
    : "Confirm your account password, then follow the browser's passkey prompt. Orbit stores the credential public key and counter.";
  $("#passkey-label-field").classList.toggle("hidden", removing);
  $("#passkey-reauth-submit").textContent = removing ? "Remove passkey" : "Continue";
  $("#passkey-reauth-status").textContent = "";
  $("#passkey-reauth-form").reset();
  const label = $("#passkey-reauth-form input[name='label']");
  if (label) label.value = removing ? String(action.label || "Passkey") : "This device";
  $("#passkey-reauth-dialog").showModal();
  $("#passkey-reauth-form input[name='password']").focus();
}
$("#add-passkey")?.addEventListener("click", () => {
  if (!webAuthnSupported()) {
    $("#passkey-status").textContent = "Passkeys need a secure connection and a browser that supports WebAuthn.";
    return;
  }
  openPasskeyReauth({ type: "add" });
});
$("#passkey-reauth-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const action = state.passkeyAction;
  if (!action) return;
  const form = event.currentTarget;
  const values = new FormData(form);
  const password = String(values.get("password") || "");
  const button = $("#passkey-reauth-submit"),
    status = $("#passkey-reauth-status");
  button.disabled = true;
  status.textContent = action.type === "add" ? "Preparing a secure passkey request…" : "Removing passkey…";
  try {
    if (action.type === "add") {
      if (!webAuthnSupported()) throw new Error("This browser does not support passkeys on the current connection.");
      const label =
        String(values.get("label") || "This device")
          .trim()
          .slice(0, 48) || "Passkey";
      const challenge = await api("/api/passkeys/register/options", { method: "POST", body: { password, label } });
      status.textContent = "Confirm the passkey request with your browser or device.";
      const credential = await navigator.credentials.create({
        publicKey: webAuthnPublicKeyOptions(challenge.options, "create"),
      });
      if (!credential) throw new Error("Passkey setup was cancelled.");
      await api("/api/passkeys/register/verify", {
        method: "POST",
        body: { challengeId: challenge.challengeId, response: serializeWebAuthnCredential(credential, "create") },
      });
    } else {
      await api(`/api/passkeys/${encodeURIComponent(action.id)}`, { method: "DELETE", body: { password } });
    }
    $("#passkey-reauth-dialog").close();
    state.passkeyAction = null;
    await refreshPasskeys();
  } catch (error) {
    status.textContent =
      error.name === "NotAllowedError"
        ? "Passkey setup was cancelled or timed out."
        : error.message || "Passkey change failed.";
  } finally {
    form.querySelector('input[name="password"]').value = "";
    button.disabled = false;
  }
});
$("#passkey-reauth-dialog")?.addEventListener("close", () => {
  state.passkeyAction = null;
  $("#passkey-reauth-form")?.reset();
});
function safetyVerificationStorageKey(peerId) {
  return `orbit:safety-verified:v1:${state.me?.id}:${Number(peerId)}`;
}
async function openSafetyNumbers() {
  if (!state.activeId || !state.me) return;
  const dialog = $("#safety-number-dialog");
  if (!dialog.open) dialog.showModal();
  const host = $("#safety-number-list");
  const status = $("#safety-number-status");
  host.replaceChildren();
  status.textContent = "Loading conversation identities…";
  try {
    const conversationId = Number(state.activeId);
    const members =
      state.convMembers.get(conversationId) || (await api(`/api/conversations/${conversationId}/members`));
    state.convMembers.set(conversationId, members);
    const self = members.find((member) => Number(member.id) === Number(state.me.id));
    if (!self?.public_key) throw new Error("Your identity key is not available. Unlock encryption and try again.");
    const peers = members.filter((member) => Number(member.id) !== Number(state.me.id));
    if (!peers.length) {
      status.textContent = "There is nobody else in this conversation to compare yet.";
      return;
    }
    status.textContent =
      "Compare each code with that person using a separate trusted channel. Verification is stored only in this browser.";
    for (const peer of peers) {
      const card = document.createElement("section");
      card.className = "safety-number-card";
      const heading = document.createElement("h4");
      heading.textContent = peer.display_name || peer.username || "Conversation member";
      card.append(heading);
      if (!peer.public_key) {
        const missing = document.createElement("p");
        missing.className = "tiny muted";
        missing.textContent = "This member has not enabled an identity key yet.";
        card.append(missing);
        host.append(card);
        continue;
      }
      const safetyCode = await OrbitCrypto.safetyNumber(self.public_key, peer.public_key);
      const fingerprint = safetyCode.replaceAll(" ", "");
      const code = document.createElement("div");
      code.className = "safety-number-code";
      code.textContent = safetyCode;
      code.setAttribute("aria-label", `Safety number ${safetyCode.split(" ").join(", ")}`);
      const verifyState = document.createElement("div");
      verifyState.className = "safety-number-state";
      verifyState.setAttribute("role", "status");
      const key = safetyVerificationStorageKey(peer.id);
      let saved = null;
      try {
        saved = JSON.parse(localStorage.getItem(key) || "null");
      } catch {}
      const verification = OrbitTrustCore.safetyVerificationState(saved?.fingerprint, fingerprint);
      const isVerified = verification.verified;
      const changed = verification.changed;
      verifyState.textContent = isVerified
        ? `Verified on this device · ${formatDashboardDate(saved.verifiedAt)}`
        : changed
          ? "Identity key changed since the last verification. Compare this new code."
          : "Not verified on this device.";
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary tiny";
      button.textContent = isVerified ? "Clear local verification" : "I compared these numbers";
      button.addEventListener("click", () => {
        try {
          if (isVerified) localStorage.removeItem(key);
          else localStorage.setItem(key, JSON.stringify({ fingerprint, verifiedAt: new Date().toISOString() }));
          openSafetyNumbers();
        } catch {
          verifyState.textContent = "This browser could not save the verification choice.";
        }
      });
      card.append(code, verifyState, button);
      host.append(card);
    }
  } catch (error) {
    status.textContent = error.message || "Could not load safety numbers.";
  }
}
$("#safety-numbers-button").addEventListener("click", () => openSafetyNumbers());
function syncSettingsControls() {
  const palette = PALETTES[state.appearance.theme] || PALETTES.midnight;
  const opacity = state.appearance.opacity;
  const blur = state.appearance.blur === null ? palette.blur : state.appearance.blur;
  const glow = state.appearance.glow === null ? palette.glow : state.appearance.glow;
  $("#setting-theme").value = state.appearance.theme;
  $("#setting-accent").value = state.appearance.accent || palette.accent;
  $("#setting-opacity").value = opacity;
  $("#opacity-value").textContent = `${opacity}%`;
  $("#setting-blur").value = blur;
  $("#blur-value").textContent = `${blur} px`;
  $("#setting-glow").value = glow;
  $("#glow-value").textContent = `${glow}%`;
  $("#setting-motion").value = state.appearance.motion;
  $("#setting-online-visibility").value = state.privacy.onlineVisibility;
  $("#setting-typing-visibility").value = state.privacy.typingVisibility;
  $("#setting-receipts").checked = state.receiptsEnabled;
  $("#setting-auto-lock").value = String(state.autoLockMinutes);
  syncComfortControls();
  syncConversationStyleControls();
  renderAppLockControls();
}
const settingsTabs = [...document.querySelectorAll("[data-settings-tab]")];
const settingsPanels = [...document.querySelectorAll("[data-settings-panel]")];
const settingsTabList = $("#settings-nav");
function updateSettingsTabOrientation() {
  if (!settingsTabList) return;
  settingsTabList.setAttribute(
    "aria-orientation",
    window.matchMedia("(max-width: 760px)").matches ? "horizontal" : "vertical"
  );
}
function activateSettingsTab(button, { focus = false } = {}) {
  const target = button.dataset.settingsTab;
  settingsTabs.forEach((tab) => {
    const selected = tab === button;
    tab.classList.toggle("active", selected);
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  settingsPanels.forEach((panel) => {
    const active = panel.dataset.settingsPanel === target;
    panel.classList.toggle("hidden", !active);
    panel.hidden = !active;
  });
  if (focus) button.focus();
  if (target === "trust") {
    loadPrivacyDashboard();
    refreshRecoveryStatus();
    refreshPasskeys();
    refreshDevices();
  }
  if (target === "attention") {
    renderAttentionControls();
    if (OrbitE2EE.isUnlocked() && !state.attentionLoaded) loadAttentionSettings();
    loadPushStatus();
  }
}
updateSettingsTabOrientation();
window.addEventListener("resize", updateSettingsTabOrientation);
settingsTabs.forEach((button, index) => {
  button.addEventListener("click", () => activateSettingsTab(button));
  button.addEventListener("keydown", (event) => {
    const horizontal = settingsTabList.getAttribute("aria-orientation") === "horizontal";
    const previousKey = horizontal ? "ArrowLeft" : "ArrowUp";
    const nextKey = horizontal ? "ArrowRight" : "ArrowDown";
    let nextIndex = index;
    if (event.key === previousKey) nextIndex = (index - 1 + settingsTabs.length) % settingsTabs.length;
    else if (event.key === nextKey) nextIndex = (index + 1) % settingsTabs.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = settingsTabs.length - 1;
    else return;
    event.preventDefault();
    activateSettingsTab(settingsTabs[nextIndex], { focus: true });
  });
});
$("#open-settings").addEventListener("click", async () => {
  syncSettingsControls();
  activateSettingsTab(settingsTabs.find((tab) => tab.dataset.settingsTab === "personalization"));
  $("#settings-dialog").showModal();
});
$("#onboarding-theme").addEventListener("click", () => $("#open-settings").click());
$("#onboarding-find-people").addEventListener("click", () => $("#new-dm").click());
$("#onboarding-dismiss").addEventListener("click", () => {
  try {
    localStorage.setItem(onboardingStorageKey(), "true");
  } catch {}
  syncOnboardingCard();
});
$("#onboarding-recovery").addEventListener("click", async () => {
  syncSettingsControls();
  activateSettingsTab(settingsTabs.find((tab) => tab.dataset.settingsTab === "trust"));
  $("#settings-dialog").showModal();
  const configured = await refreshRecoveryStatus();
  if (configured === false) beginRecoveryKeySetup();
});
$("#setting-chat-accent").addEventListener("change", saveConversationStyle);
$("#setting-chat-wallpaper").addEventListener("change", saveConversationStyle);
$("#setting-font-scale").addEventListener("input", () => saveDelightSettings());
$("#setting-reading-style").addEventListener("change", () => saveDelightSettings());
$("#setting-direction").addEventListener("change", () => saveDelightSettings());
$("#setting-transliteration").addEventListener("change", () => saveDelightSettings());
$("#setting-sound").addEventListener("change", () => saveDelightSettings({ resumeAudio: true }));
$("#setting-haptics-enabled").addEventListener("change", () => saveDelightSettings());
for (const ring of ["core", "close", "known", "distant"])
  $(`#haptic-${ring}`).addEventListener("change", () => saveDelightSettings());
$("#preview-attention-cue").addEventListener("click", () => {
  if (state.delight.sound === "soft") resumeAttentionAudio();
  const hasHaptic = state.delight.hapticsEnabled && OrbitDelightCore.hapticPattern("core", state.delight).length > 0;
  if (state.delight.sound === "off" && !hasHaptic) {
    $("#comfort-save-status").textContent = "Turn on a sound or vibration cue to preview it.";
    return;
  }
  playAttentionCue(state.activeId ? conversationRing(state.conversations.find((item) => Number(item.id) === Number(state.activeId))) : "core", {
    preview: true,
  });
  if (state.delight.sound === "soft")
    setTimeout(() => {
      if (!playSoftChime()) $("#comfort-save-status").textContent = "Sound preview is unavailable in this browser.";
    }, 80);
});
$("#use-transliteration").addEventListener("click", () => {
  const input = $("#message-input");
  input.value = $("#transliteration-preview").textContent;
  input.focus();
  input.setSelectionRange(input.value.length, input.value.length);
  input.dispatchEvent(new Event("input", { bubbles: true }));
});
$("#refresh-privacy-dashboard").addEventListener("click", () => loadPrivacyDashboard());
$("#setting-theme").addEventListener("change", (e) => {
  const palette = PALETTES[e.target.value];
  if (!palette) return;
  state.appearance.theme = e.target.value;
  state.appearance.accent = palette.accent;
  saveAppearance();
  syncSettingsControls();
});
$("#setting-accent").addEventListener("input", (e) => {
  state.appearance.accent = e.target.value;
  saveAppearance();
});
$("#setting-opacity").addEventListener("input", (e) => {
  state.appearance.opacity = Number(e.target.value);
  $("#opacity-value").textContent = `${state.appearance.opacity}%`;
  saveAppearance();
});
$("#setting-blur").addEventListener("input", (e) => {
  state.appearance.blur = Number(e.target.value);
  $("#blur-value").textContent = `${state.appearance.blur} px`;
  saveAppearance();
});
$("#setting-glow").addEventListener("input", (e) => {
  state.appearance.glow = Number(e.target.value);
  $("#glow-value").textContent = `${state.appearance.glow}%`;
  saveAppearance();
});
$("#setting-motion").addEventListener("change", (e) => {
  state.appearance.motion = e.target.value;
  saveAppearance();
});
$("#reset-appearance").addEventListener("click", () => {
  state.appearance = {
    theme: "midnight",
    accent: PALETTES.midnight.accent,
    opacity: 90,
    blur: null,
    glow: null,
    motion: "system",
  };
  saveAppearance();
  syncSettingsControls();
});
$("#wallpaper-input").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  if (!/^image\/(jpeg|png|webp|gif)$/.test(file.type) || file.size > 8 * 1024 * 1024)
    return alert("Choose a JPG, PNG, WebP or GIF image up to 8 MB.");
  try {
    await storeLocalAsset(`wallpaper:${state.me.id}`, file);
    setWallpaper(file);
    $("#appearance-save-status").textContent = "Background image saved locally.";
  } catch (error) {
    alert(error.message || "Could not save this image locally.");
  }
});
$("#remove-wallpaper").addEventListener("click", async () => {
  try {
    await removeLocalAsset(`wallpaper:${state.me.id}`);
    setWallpaper(null);
    $("#appearance-save-status").textContent = "Background image removed.";
  } catch (error) {
    alert(error.message || "Could not remove the image.");
  }
});
async function savePrivacySettings() {
  const next = {
    onlineVisibility: $("#setting-online-visibility").value,
    typingVisibility: $("#setting-typing-visibility").value,
  };
  $("#privacy-save-status").textContent = "Saving…";
  try {
    const saved = await api("/api/settings", { method: "PATCH", body: next });
    state.privacy = { onlineVisibility: saved.onlineVisibility, typingVisibility: saved.typingVisibility };
    publishAttentionRules();
    if (state.activeId) stopTypingSignal();
    $("#privacy-save-status").textContent = "Privacy settings saved.";
  } catch (error) {
    $("#privacy-save-status").textContent = error.message;
  }
}
$("#setting-online-visibility").addEventListener("change", savePrivacySettings);
$("#setting-typing-visibility").addEventListener("change", savePrivacySettings);
$("#attention-contact-list").addEventListener("change", (event) => {
  const select = event.target.closest("[data-attention-contact]");
  if (!select) return;
  const userId = Number(select.dataset.attentionContact);
  const ring = select.value;
  changeAttention((attention) => {
    attention.contacts[String(userId)] = ring;
  });
});
$("#attention-rule-list").addEventListener("change", (event) => {
  const control = event.target.closest("[data-attention-rule][data-attention-ring]");
  if (!control) return;
  const ring = control.dataset.attentionRing;
  const key = control.dataset.attentionRule;
  const value =
    control.type === "checkbox"
      ? control.checked
      : key === "disappearingSeconds"
        ? Number(control.value)
        : control.value;
  changeAttention((attention) => {
    attention.rules[ring][key] = value;
  });
});
$("#attention-focus-setting").addEventListener("change", (event) => {
  const enabled = Boolean(event.currentTarget.checked);
  changeAttention((attention) => {
    attention.focus = enabled;
  });
});
$("#focus-toggle").addEventListener("click", () => {
  changeAttention((attention) => {
    attention.focus = !attention.focus;
  });
});
$("#attention-digest-setting").addEventListener("change", (event) => {
  const enabled = Boolean(event.currentTarget.checked);
  changeAttention((attention) => {
    attention.digest.enabled = enabled;
  });
});
$("#attention-drift-setting").addEventListener("change", (event) => {
  const enabled = Boolean(event.currentTarget.checked);
  changeAttention((attention) => {
    attention.drift.enabled = enabled;
  });
});
$("#attention-drift-days").addEventListener("change", (event) => {
  const days = Number(event.currentTarget.value);
  changeAttention((attention) => {
    attention.drift.days = days;
  });
});
$("#attention-push-toggle").addEventListener("click", () => toggleWebPush());
$("#pulse-intent").addEventListener("change", (event) => {
  const needsDueTime = event.currentTarget.value === "need-answer";
  $("#pulse-due-label").classList.toggle("hidden", !needsDueTime);
  if (needsDueTime) {
    const minimum = new Date(Date.now() - new Date().getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
    $("#pulse-due").min = minimum;
    $("#pulse-due").focus();
  }
});
$("#setting-receipts").addEventListener("change", (event) => {
  state.receiptsEnabled = Boolean(event.currentTarget.checked);
  try {
    localStorage.setItem(`orbit:receipts:${state.me.id}`, String(state.receiptsEnabled));
  } catch {
    state.receiptsEnabled = false;
    event.currentTarget.checked = false;
  }
  $("#privacy-save-status").textContent = state.receiptsEnabled
    ? "Receipts enabled on this device."
    : "Receipts are off on this device.";
  if (state.receiptsEnabled && state.activeId && document.visibilityState === "visible") {
    sendReceipts(
      [...state.messageRows.values()].filter(
        (message) =>
          Number(message.sender_id) !== Number(state.me.id) && String(message.body || "").startsWith("e2:v2:")
      ),
      "seen"
    );
  }
});
document.addEventListener("visibilitychange", () => {
  publishServiceWorkerClientState();
  if (document.visibilityState !== "visible") {
    if (
      state.autoLockMinutes &&
      OrbitE2EE.isUnlocked() &&
      Date.now() - state.lastActivityAt >= state.autoLockMinutes * 60_000
    ) {
      lockAppNow("Orbit locked after inactivity.").catch((error) =>
        console.warn("Automatic lock failed:", error.message)
      );
    }
    return;
  }
  if (OrbitE2EE.isUnlocked()) scheduleAutoLock();
  if (!state.receiptsEnabled || !state.activeId) return;
  sendReceipts(
    [...state.messageRows.values()].filter(
      (message) => Number(message.sender_id) !== Number(state.me.id) && String(message.body || "").startsWith("e2:v2:")
    ),
    "seen"
  );
});
window.addEventListener("pagehide", () => {
  serviceWorkerTarget()?.postMessage({ type: "attention-client-state", visible: false, activeConversationId: null });
});

function signalTyping() {
  if (!state.activeId || !state.socket?.connected) return;
  if (!$("#message-input").value) return stopTypingSignal();
  const now = Date.now();
  const visibleTo = typingRecipients();
  if ((visibleTo === null || visibleTo.length) && now - state.lastTypingSentAt > 800) {
    const payload = { conversationId: state.activeId, typing: true };
    if (visibleTo !== null) payload.visibleTo = visibleTo;
    state.socket.emit("typing", payload);
    state.lastTypingSentAt = now;
  }
  clearTimeout(state.typingStopTimer);
  state.typingStopTimer = setTimeout(stopTypingSignal, 1100);
}
function stopTypingSignal() {
  clearTimeout(state.typingStopTimer);
  state.typingStopTimer = null;
  if (state.activeId && state.socket?.connected) {
    const visibleTo = typingRecipients();
    const payload = { conversationId: state.activeId, typing: false };
    if (visibleTo !== null) payload.visibleTo = visibleTo;
    state.socket.emit("typing", payload);
  }
}
function handleTypingStatus(payload) {
  if (
    !payload ||
    Number(payload.conversationId) !== Number(state.activeId) ||
    Number(payload.userId) === Number(state.me.id)
  )
    return;
  const id = Number(payload.userId);
  clearTimeout(state.typingTimers.get(id));
  if (payload.typing) {
    state.typingUsers.set(id, String(payload.username || "Someone"));
    state.typingTimers.set(
      id,
      setTimeout(() => {
        state.typingUsers.delete(id);
        state.typingTimers.delete(id);
        renderTypingIndicator();
      }, 4200)
    );
  } else {
    state.typingUsers.delete(id);
    state.typingTimers.delete(id);
  }
  renderTypingIndicator();
}
function renderTypingIndicator() {
  const names = [...state.typingUsers.values()];
  if (!names.length) {
    $("#typing-indicator").classList.add("hidden");
    return;
  }
  const text =
    names.length === 1
      ? `${names[0]} is typing`
      : names.length === 2
        ? `${names[0]} and ${names[1]} are typing`
        : `${names.length} people are typing`;
  $("#typing-text").textContent = text;
  $("#typing-indicator").classList.remove("hidden");
}

// --- orbit-attach-v1: transfer panel ---------------------------------------
function transferPanelRow(handle, progress) {
  let row = state.transfers.get(handle);
  if (!row) {
    row = document.createElement("div");
    row.className = "transfer-row";
    const info = document.createElement("div");
    info.className = "transfer-info";
    const name = document.createElement("div");
    name.className = "transfer-name";
    const meta = document.createElement("div");
    meta.className = "transfer-meta tiny muted";
    const bar = document.createElement("div");
    bar.className = "transfer-bar";
    const fill = document.createElement("i");
    fill.className = "transfer-fill";
    bar.append(fill);
    const controls = document.createElement("div");
    controls.className = "transfer-controls";
    const pause = document.createElement("button");
    pause.type = "button";
    pause.className = "secondary tiny";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "secondary tiny";
    cancel.textContent = "Cancel";
    controls.append(pause, cancel);
    row.append(info, bar, controls);
    // hold references for trajectory updates.
    row.dataset.kind = "active";
    row._refs = { name, meta, fill, pause, cancel };
    $("#transfer-panel").append(row);
    $("#transfer-panel").classList.remove("hidden");
    row._refs.cancel.addEventListener("click", async () => {
      row._refs.pause.disabled = row._refs.cancel.disabled = true;
      try {
        await handle.cancel?.();
      } catch {}
    });
    row._refs.pause.addEventListener("click", async () => {
      if (handle?.progress?.state === "paused") {
        await handle.resume?.();
      } else handle.pause?.();
    });
    state.transfers.set(handle, row);
  }
  return row;
}
function updateTransferRow(handle, progress) {
  // Transfer classes emit "waiting" synchronously from start(), before the
  // caller can assign its handle. Ignore that first event rather than creating
  // a phantom row keyed by undefined whose controls do nothing.
  if (!progress || !handle) return;
  const row = transferPanelRow(handle, progress);
  const refs = row._refs;
  const kind = progress.transferKind === "download" ? "Sending to you" : "Uploading";
  refs.fill.style.width = `${progress.percent || 0}%`;
  refs.name.textContent = `${progress.fileName || "File"}`;
  const transferred = `${formatBytes(progress.bytesDone) || "0 B"}${progress.bytesTotal ? " / " + formatBytes(progress.bytesTotal) : ""}`;
  const stateText =
    {
      waiting: "Preparing…",
      uploading: "Uploading",
      downloading: kind === "Sending to you" ? "Downloading" : "Processing",
      paused: "Paused",
      processing: progress.state === "processing" && progress.transferKind === "upload" ? "Finishing…" : "Processing",
      completed: "Completed",
      failed: progress.error ? `Failed: ${progress.error}` : "Failed",
      cancelled: "Cancelled",
    }[progress.state] || progress.state;
  refs.meta.textContent = `${progress.transferKind === "download" ? "⇣" : "⇡"} ${transferred} · ${progress.percent || 0}% · ${stateText}`;
  row.className = `transfer-row state-${progress.state}`;
  if (progress.state === "paused") {
    refs.pause.textContent = "Resume";
  } else if (progress.state === "uploading" || progress.state === "downloading" || progress.state === "waiting") {
    refs.pause.textContent = "Pause";
  } else {
    refs.pause.textContent = "Pause";
    refs.pause.disabled = !["paused", "uploading", "downloading"].includes(progress.state);
  }
  if (["completed", "failed", "cancelled"].includes(progress.state)) {
    refs.cancel.disabled = true;
    setTimeout(
      () => {
        row.remove();
        state.transfers.delete(handle);
        if (!state.transfers.size) $("#transfer-panel").classList.add("hidden");
        renderResumableRecords();
      },
      progress.state === "failed" ? 15_000 : 6_000
    );
  }
}
// --- orbit-attach-v1: upload triggers ---------------------------------------
async function startFileTransfer(file, conversationId) {
  if (!file || !conversationId) throw new Error("No file or conversation selected.");
  const unlocked = await ensureE2EE();
  if (!unlocked) throw new Error("End-to-end encryption must be unlocked to send attachments.");
  const status = await refreshConversationEncryption(conversationId);
  if (status !== "ready" && status !== "awaiting-members") {
    throw new Error(
      "Attachments require end-to-end encryption in this conversation. Ask any member to sign in once with the updated Orbit, unlock encryption, then try again."
    );
  }
  let handleRef;
  const handle = AttachmentTransfer.startUpload(file, Number(conversationId), {
    onProgress: (p) => updateTransferRow(handleRef, p),
    onError: () => {},
  });
  handleRef = handle;
  handle.done
    .then((message) => {
      if (message && Number(message.conversation_id) === Number(state.activeId)) {
        appendMessage(message);
        scrollMessages();
      }
      loadConversations();
    })
    .catch(() => {});
  return handle;
}
$("#file-input").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file || !state.activeId) return;
  try {
    await startFileTransfer(file, state.activeId);
  } catch (error) {
    alert(error.message || "Attachment upload failed.");
  }
});
// Drag-and-drop onto the message view.
for (const eventName of ["dragover", "dragenter"]) {
  $("#messages").addEventListener(eventName, (e) => {
    e.preventDefault();
    $("#messages").classList.add("drop-target");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  $("#messages").addEventListener(eventName, (e) => {
    e.preventDefault();
    if (eventName === "dragleave" || e.dataTransfer?.types?.includes("Files"))
      $("#messages").classList.remove("drop-target");
  });
}
$("#messages").addEventListener("drop", async (e) => {
  const file = [...(e.dataTransfer?.files || [])][0];
  if (file && state.activeId) {
    try {
      await startFileTransfer(file, state.activeId);
    } catch (error) {
      alert(error.message || "Attachment upload failed.");
    }
  }
});
// --- orbit-attach-v1: resumable uploads (after refresh) ---------------------
async function loadResumableRecords() {
  try {
    state.resumableRecords = await AttachmentTransfer.listResumableUploads();
  } catch {
    state.resumableRecords = [];
  }
  renderResumableRecords();
}
function renderResumableRecords() {
  const existing = document.querySelectorAll("[data-resumable-row]");
  existing.forEach((node) => node.remove());
  for (const record of state.resumableRecords) {
    const row = document.createElement("div");
    row.className = "transfer-row resumable";
    row.dataset.resumableRow = record.attachmentId;
    const info = document.createElement("div");
    info.className = "transfer-info";
    info.innerHTML = `<div class="transfer-name"></div><div class="transfer-meta tiny muted"></div>`;
    info.querySelector(".transfer-name").textContent = `⏸ ${record.name}`;
    info.querySelector(".transfer-meta").textContent =
      `Interrupted upload · ${formatBytes(record.size)} — resumed completed chunks are kept`;
    const controls = document.createElement("div");
    controls.className = "transfer-controls";
    const runner = document.createElement("input");
    runner.type = "file";
    runner.hidden = true;
    runner.dataset.resumeFile = record.attachmentId;
    const resume = document.createElement("button");
    resume.type = "button";
    resume.className = "secondary tiny";
    resume.textContent = "Resume";
    const discard = document.createElement("button");
    discard.type = "button";
    discard.className = "secondary tiny";
    discard.textContent = "Discard";
    controls.append(resume, discard);
    runner.addEventListener("change", async (ev) => {
      const file = ev.target.files[0];
      ev.target.value = "";
      if (!file) return;
      row.remove();
      try {
        const handle = await AttachmentTransfer.resumeUpload(record, file, {
          onProgress: (p) => updateTransferRow(handleRef, p),
          onError: () => {},
        });
        handle.done
          .then((message) => {
            if (message && Number(message.conversation_id) === Number(state.activeId)) {
              appendMessage(message);
              scrollMessages();
            }
            loadConversations();
            loadResumableRecords();
          })
          .catch(async () => {
            await loadResumableRecords();
          });
      } catch (error) {
        alert(error.message);
        loadResumableRecords();
      }
    });
    resume.addEventListener("click", () => runner.click());
    discard.addEventListener("click", async () => {
      await AttachmentTransfer.dismissResumableUpload(record.attachmentId);
      await loadResumableRecords();
    });
    row.append(info, controls, runner);
    $("#transfer-panel").append(row);
    $("#transfer-panel").classList.remove("hidden");
  }
}
function formatRecordingTime(ms) {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}
function buildRecordingWaveform() {
  const host = $("#recording-waveform");
  if (!host) return;
  host.innerHTML = Array.from({ length: thirtyTwo() }, () => "<i></i>").join("");
}
function thirtyTwo() {
  return 32;
}
function stopRecordingVisuals() {
  if (state.recordingAnimation) cancelAnimationFrame(state.recordingAnimation);
  state.recordingAnimation = 0;
  if (state.recordingAudioContext) {
    state.recordingAudioContext.close().catch(() => {});
  }
  state.recordingAudioContext = null;
  state.recordingAnalyser = null;
  clearInterval(state.recordingTimer);
  state.recordingTimer = null;
  $("#recording-panel")?.classList.add("hidden");
}
function animateRecordingWaveform() {
  const host = $("#recording-waveform");
  if (!host) return;
  const bars = [...host.children];
  const analyser = state.recordingAnalyser;
  const data = analyser ? new Uint8Array(analyser.frequencyBinCount) : null;
  const draw = () => {
    if (!state.recorder || state.recorder.state !== "recording") return;
    if (analyser && data) {
      analyser.getByteFrequencyData(data);
      bars.forEach((bar, i) => {
        const value = data[Math.floor((i / bars.length) * data.length)] || 0;
        bar.style.height = `${Math.max(5, Math.min(28, 5 + (value / 255) * 23))}px`;
      });
    } else {
      bars.forEach((bar, i) => (bar.style.height = `${6 + Math.abs(Math.sin(Date.now() / 180 + i * 0.65)) * 18}px`));
    }
    state.recordingAnimation = requestAnimationFrame(draw);
  };
  draw();
}
function updateVoiceRecordButton(recording) {
  const button = $("#record-voice");
  if (!button) return;
  button.classList.toggle("recording", recording);
  button.setAttribute("aria-label", recording ? "Stop and send voice message" : "Record voice message");
  button.title = recording ? "Stop and send voice message" : "Record voice message";
}
async function startVoiceRecording() {
  if (!state.activeId) return alert("Open a conversation first.");
  if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder)
    return alert("Voice recording is not supported here. Use a recent browser over HTTPS or localhost.");
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
    const candidates = ["audio/webm;codecs=opus", "audio/ogg;codecs=opus", "audio/mp4"];
    const mimeType = candidates.find((type) => MediaRecorder.isTypeSupported?.(type));
    const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    const chunks = [];
    const conversationId = state.activeId;
    const startedAt = Date.now();
    state.recorder = recorder;
    state.recordingStream = stream;
    state.recordingChunks = chunks;
    state.recordingStartedAt = startedAt;
    state.recordingConversationId = conversationId;
    state.recordingCancelled = false;
    recorder.addEventListener("dataavailable", (event) => {
      if (event.data?.size) chunks.push(event.data);
    });
    recorder.addEventListener("error", (event) => {
      console.error("MediaRecorder error:", event.error || event);
      $("#voice-status").textContent = "Recording failed. Please try again.";
    });
    recorder.addEventListener(
      "stop",
      async () => {
        const actualMime = recorder.mimeType || chunks.find((x) => x.type)?.type || "audio/webm";
        const blob = new Blob(chunks, { type: actualMime });
        stream.getTracks().forEach((track) => track.stop());
        stopRecordingVisuals();
        state.recorder = null;
        state.recordingStream = null;
        state.recordingChunks = [];
        state.recordingConversationId = null;
        updateVoiceRecordButton(false);
        if (state.recordingCancelled) {
          state.recordingCancelled = false;
          $("#voice-status").classList.add("hidden");
          return;
        }
        if (!blob.size) {
          $("#voice-status").textContent = "No audio was captured. Check microphone permission and try again.";
          $("#voice-status").classList.remove("hidden");
          return;
        }
        const ext = actualMime.includes("ogg") ? "ogg" : actualMime.includes("mp4") ? "m4a" : "webm";
        const voiceFile = new File([blob], `voice-message-${Date.now()}.${ext}`, { type: actualMime });
        $("#voice-status").textContent = `Sending voice message (${formatBytes(blob.size)})…`;
        $("#voice-status").classList.remove("hidden");
        try {
          await startFileTransfer(voiceFile, conversationId);
          await loadConversations();
          $("#voice-status").textContent = "Voice message sent.";
          setTimeout(() => $("#voice-status").classList.add("hidden"), 1800);
        } catch (error) {
          console.error("Voice upload failed:", error);
          $("#voice-status").textContent = error.message || "Could not send the voice message.";
          $("#voice-status").classList.remove("hidden");
        }
      },
      { once: true }
    );
    // Important: no timeslice. A single finalized recording lets browsers write duration/container metadata on stop.
    recorder.start();
    updateVoiceRecordButton(true);
    $("#recording-panel")?.classList.remove("hidden");
    buildRecordingWaveform();
    $("#recording-time").textContent = "00:00";
    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      if (AudioContextClass) {
        const ctx = new AudioContextClass();
        const source = ctx.createMediaStreamSource(stream);
        const analyser = ctx.createAnalyser();
        analyser.fftSize = 128;
        source.connect(analyser);
        state.recordingAudioContext = ctx;
        state.recordingAnalyser = analyser;
        if (ctx.state === "suspended") await ctx.resume();
      }
    } catch (error) {
      console.warn("Live waveform analyser unavailable:", error);
    }
    animateRecordingWaveform();
    const refresh = () => {
      $("#recording-time").textContent = formatRecordingTime(Date.now() - startedAt);
    };
    refresh();
    state.recordingTimer = setInterval(refresh, 250);
    $("#voice-status").textContent = "Recording… press the stop button to send.";
    $("#voice-status").classList.remove("hidden");
  } catch (error) {
    if (stream) stream.getTracks().forEach((track) => track.stop());
    state.recorder = null;
    state.recordingStream = null;
    stopRecordingVisuals();
    updateVoiceRecordButton(false);
    alert(
      error.name === "NotAllowedError"
        ? "Microphone permission was denied. Allow microphone access in your browser settings."
        : `Could not start recording: ${error.message}`
    );
  }
}
function stopVoiceRecording() {
  const recorder = state.recorder;
  if (recorder && recorder.state === "recording") recorder.stop();
}
function cancelVoiceRecording() {
  if (!state.recorder || state.recorder.state !== "recording") return;
  state.recordingCancelled = true;
  state.recorder.stop();
}
$("#cancel-recording")?.addEventListener("click", cancelVoiceRecording);
$("#record-voice").addEventListener("click", () => {
  if (state.recorder?.state === "recording") stopVoiceRecording();
  else startVoiceRecording();
});
$("#audio-call").addEventListener("click", () => startCall("audio"));
$("#video-call").addEventListener("click", () => startCall("video"));
$("#group-audio-call")?.addEventListener("click", () => startCall("audio"));
$("#group-video-call")?.addEventListener("click", () => startCall("video"));
$("#join-hearth")?.addEventListener("click", () => joinHearth());
$("#start-outgoing-call")?.addEventListener("click", () => beginOutgoingCall());
$("#call-device-check")?.addEventListener("click", () => runCallDeviceCheck());
$("#cancel-call-setup")?.addEventListener("click", endCall);
$("#accept-call").addEventListener("click", acceptCall);
$("#decline-call").addEventListener("click", endCall);
$("#cancel-call").addEventListener("click", endCall);
$("#end-call").addEventListener("click", endCall);
$("#call-close").addEventListener("click", minimizeCall);
$("#toggle-call-mic").addEventListener("click", toggleCallMicrophone);
$("#toggle-call-camera").addEventListener("click", toggleCallCamera);
$("#flip-call-camera")?.addEventListener("click", flipCallCamera);
$("#share-call-screen")?.addEventListener("click", () => toggleCallScreenShare());
$("#call-picture-in-picture")?.addEventListener("click", toggleCallPictureInPicture);
$("#call-captions-toggle")?.addEventListener("click", () => toggleCallCaptions());
$("#call-verify-members")?.addEventListener("click", () => openGroupCallVerification());
$("#call-after-close")?.addEventListener("click", dismissCallAfterCard);
$("#call-after-save-loop")?.addEventListener("click", () => saveCallAfterAction("loop"));
$("#call-after-save-constellation")?.addEventListener("click", () => saveCallAfterAction("constellation"));
$("#call-raise-hand")?.addEventListener("click", () =>
  toggleGroupCallRaiseHand().catch((error) => setCallStatus(error.message || "Could not raise your hand."))
);
$("#call-layout-toggle")?.addEventListener("click", (event) => {
  const call = state.call;
  if (!call?.groupCall) return;
  call.spotlightEnabled = !call.spotlightEnabled;
  event.currentTarget.setAttribute("aria-pressed", String(call.spotlightEnabled));
  event.currentTarget.textContent = call.spotlightEnabled ? "Grid" : "Spotlight";
  setGroupActiveSpeakers(call, call.activeSpeakerId ? [call.activeSpeakerId] : []);
  setCallStatus(
    call.spotlightEnabled
      ? "Spotlight layout: the active speaker fills the stage."
      : "Grid layout: all participants share the stage."
  );
});
$("#call-mute-participants")?.addEventListener("click", () =>
  muteGroupParticipants().catch((error) => setCallStatus(error.message || "Could not mute group microphones."))
);
$("#join-admitted-group-call")?.addEventListener("click", () => joinAdmittedGroupCall());
$("#cancel-group-knock")?.addEventListener("click", () => {
  const call = state.call;
  if (call?.groupCall && call.waitingForAdmission)
    showCallFinished(call.id, "You cancelled your request to join.", "cancelled");
});
$("#call-chat-toggle")?.addEventListener("click", (event) => {
  const panel = $("#call-chat-panel");
  const open = panel.classList.toggle("hidden") === false;
  event.currentTarget.setAttribute("aria-expanded", String(open));
  if (open) $("#call-chat-input").focus();
});
$("#call-chat-form")?.addEventListener("submit", (event) =>
  sendCallChat(event).catch((error) => setCallStatus(error.message || "Could not send the in-call message."))
);
$("#call-pulse")?.addEventListener("click", (event) => {
  const call = state.call;
  if (!call) return;
  call.pulseDeadline = Date.now() + 2 * 60_000;
  event.currentTarget.setAttribute("aria-pressed", "true");
  setCallStatus("Two-minute call · both people can see the countdown.");
});
document.querySelectorAll("[data-call-reaction]").forEach((button) => {
  button.addEventListener("click", () =>
    sendCallReaction(button.dataset.callReaction).catch((error) =>
      setCallStatus(error.message || "Could not send the reaction.")
    )
  );
});
$("#restore-call")?.addEventListener("click", restoreCall);
$("#mini-call-end")?.addEventListener("click", endCall);
$("#call-low-data")?.addEventListener("change", () => {
  syncCallVideoOptions();
  if (state.call) applyCallMediaProfile(state.call).catch(() => {});
});
$("#call-hd-video")?.addEventListener("change", () => {
  if (state.call) applyCallMediaProfile(state.call).catch((error) => setCallStatus(error.message));
});
$("#call-relay-only")?.addEventListener("change", invalidateCallPreflight);
$("#call-microphone")?.addEventListener("change", (event) =>
  onCallDeviceSelection("audioinput", event.currentTarget.value)
);
$("#call-camera")?.addEventListener("change", (event) =>
  onCallDeviceSelection("videoinput", event.currentTarget.value)
);
$("#call-speaker")?.addEventListener("change", (event) =>
  onCallDeviceSelection("audiooutput", event.currentTarget.value)
);
window.addEventListener("pagehide", () => {
  const call = state.call;
  if (!call?.groupCall || !call.id) return;
  const endpoint = Number(call.creatorId) === Number(state.me?.id) ? "end" : "leave";
  const headers = { "Content-Type": "application/json" };
  if (state.csrfToken) headers["X-CSRF-Token"] = state.csrfToken;
  fetch(`/api/calls/group/${endpoint}`, {
    method: "POST",
    headers,
    body: JSON.stringify({ callId: call.id }),
    credentials: "same-origin",
    keepalive: true,
  }).catch(() => {});
});
$("#enable-call-audio").addEventListener("click", () => {
  const media = state.call?.mode === "video" ? $("#remote-call-video") : $("#remote-call-audio");
  media
    ?.play()
    .then(() => $("#enable-call-audio").classList.add("hidden"))
    .catch(() => setCallStatus("Tap Enable audio again to allow playback."));
});
$("#call-dialog").addEventListener("cancel", (event) => {
  event.preventDefault();
  minimizeCall();
});
document.addEventListener("keydown", (event) => {
  const callDialog = $("#call-dialog");
  if (event.key === "Tab" && callDialog?.open) {
    const focusable = [
      ...callDialog.querySelectorAll(
        'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])'
      ),
    ].filter((element) => {
      const style = getComputedStyle(element);
      return (
        !element.closest(".hidden,[inert]") &&
        element.getAttribute("aria-hidden") !== "true" &&
        style.display !== "none" &&
        style.visibility !== "hidden" &&
        element.getClientRects().length > 0
      );
    });
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (!first) {
      event.preventDefault();
      $("#call-close")?.focus();
      return;
    }
    if (event.shiftKey && (document.activeElement === first || !callDialog.contains(document.activeElement))) {
      event.preventDefault();
      last.focus();
      return;
    }
    if (!event.shiftKey && (document.activeElement === last || !callDialog.contains(document.activeElement))) {
      event.preventDefault();
      first.focus();
      return;
    }
  }
  const call = state.call;
  if (!call || ["INPUT", "TEXTAREA", "SELECT"].includes(event.target?.tagName) || event.target?.isContentEditable)
    return;
  if (event.key.toLowerCase() === "m" && !event.metaKey && !event.ctrlKey && !event.altKey) {
    event.preventDefault();
    toggleCallMicrophone();
  } else if (event.key.toLowerCase() === "v" && !event.metaKey && !event.ctrlKey && !event.altKey) {
    event.preventDefault();
    toggleCallCamera();
  } else if (event.code === "Space" && !event.repeat && !event.metaKey && !event.ctrlKey && !event.altKey) {
    const tracks = call.stream?.getAudioTracks() || [];
    if (tracks.length) {
      event.preventDefault();
      call.pushToTalkWasMuted = tracks.every((track) => !track.enabled);
      if (call.pushToTalkWasMuted)
        tracks.forEach((track) => {
          track.enabled = true;
        });
    }
  }
});
function releaseCallPushToTalk() {
  const call = state.call;
  if (!call?.pushToTalkWasMuted) return;
  call.stream?.getAudioTracks().forEach((track) => {
    track.enabled = false;
  });
  call.pushToTalkWasMuted = false;
}
document.addEventListener("keyup", (event) => {
  if (event.code === "Space") releaseCallPushToTalk();
});
window.addEventListener("blur", releaseCallPushToTalk);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") releaseCallPushToTalk();
  else if (state.call?.lifecycle === "connected") requestCallWakeLock(state.call);
});

navigator.mediaDevices?.addEventListener?.("devicechange", () => {
  const call = state.call;
  refreshCallDeviceOptions()
    .then(() => {
      if (state.call === call && call?.stream?.getTracks?.().some((track) => track.readyState !== "live")) {
        setCallStatus("A call device disconnected. Choose another device or reconnect it.");
      }
    })
    .catch(() => {});
});

async function loadConnectionRequests() {
  try {
    const data = await api("/api/connection-requests");
    const incoming = data.incoming || [],
      outgoing = data.outgoing || [];
    const count = $("#request-count");
    count.textContent = incoming.length;
    count.classList.toggle("hidden", incoming.length === 0);
    const mobileCount = $("#mobile-request-count");
    mobileCount.textContent = incoming.length > 99 ? "99+" : incoming.length;
    mobileCount.classList.toggle("hidden", incoming.length === 0);
    $("#incoming-request-list").innerHTML = incoming.length
      ? incoming
          .map(
            (r) => `
      <div class="request-row"><div class="request-person"><strong>${esc(r.display_name || r.username)}</strong><span>@${esc(r.username)}</span></div>
      <div class="request-actions"><button class="primary" data-request-action="accept" data-request-id="${r.id}">Accept</button><button class="secondary" data-request-action="decline" data-request-id="${r.id}">Decline</button></div></div>`
          )
          .join("")
      : `<p class="tiny muted">No new requests.</p>`;
    $("#outgoing-request-list").innerHTML = outgoing.length
      ? outgoing
          .map(
            (r) => `
      <div class="request-row"><div class="request-person"><strong>${esc(r.display_name || r.username)}</strong><span>@${esc(r.username)} · Pending</span></div>
      <button class="secondary" data-request-action="cancel" data-request-id="${r.id}">Cancel</button></div>`
          )
          .join("")
      : `<p class="tiny muted">No outgoing requests.</p>`;
    document.querySelectorAll("[data-request-action]").forEach((button) =>
      button.addEventListener("click", async () => {
        const id = button.dataset.requestId,
          action = button.dataset.requestAction;
        button.disabled = true;
        try {
          if (action === "cancel") await api(`/api/connection-requests/${id}`, { method: "DELETE" });
          else await api(`/api/connection-requests/${id}/respond`, { method: "POST", body: { action } });
          await loadConnectionRequests();
          if (action === "accept") {
            await Promise.all([loadUsers(), loadConversations()]);
          }
        } catch (error) {
          alert(error.message);
          button.disabled = false;
        }
      })
    );
  } catch (error) {
    $("#incoming-request-list").textContent = error.message;
    $("#outgoing-request-list").textContent = "";
  }
}

boot();
