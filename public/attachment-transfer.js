/*
 * Orbit Chat encrypted chunked transfer manager (orbit-attach-v1).
 *
 * Uploads:
 *   validate (extension allow-list + magic signature) → generate attachment id
 *   → hash each plaintext chunk → per-attachment file key → E2EE manifest
 *   (name, mime, hashes, file key) sealed with the conversation key → server
 *   init → chunk loop (File.slice; the full file is never held in memory) →
 *   per-chunk HKDF key + AES-GCM seal → concurrent PUTs → server-side
 *   completeness check → message created.
 *
 * Downloads:
 *   manifest decrypt → concurrent chunk fetches → AES-GCM ciphertext
 *   authentication → per-chunk plaintext SHA-256 verify → write (File System
 *   Access streaming when available, in-memory blob fallback) → done.
 *
 * Interrupted uploads persist a resume record in IndexedDB. After a page
 * refresh the sender re-selects the file; completed chunks are skipped
 * (server-reported), and every remaining chunk's plaintext hash is verified
 * against the manifest, so a different file cannot be substituted half-way.
 */
(function (root) {
  const C = root.OrbitCrypto;
  const E2EE = root.OrbitE2EE;
  if (!C || !E2EE) throw new Error("attachment-transfer.js requires orbit-crypto-core.js and orbit-e2ee.js");

  function hostMegabytes(name, fallback) {
    try {
      const parsed = Number(root.localStorage?.getItem(name));
      if (Number.isFinite(parsed) && parsed > 0) return parsed * 1024 * 1024;
    } catch {}
    return fallback * 1024 * 1024;
  }
  const CONFIG = {
    chunkBytes: 16 * 1024 * 1024,        // 16 MB default; server cap is separate
    uploadConcurrency: 3,
    downloadConcurrency: 2,
    chunkRetries: 3,
    retryBackoffMs: 1200,
    // UX/memory guard for inline previews (full in-memory decrypt -> blob URL).
    previewMaxBytes: hostMegabytes("ORBIT_PREVIEW_MAX_MB", 256),
    // In-memory fallback for Save-as when the File System Access API is
    // unavailable (e.g. iOS Safari). This reflects browser blob limits, not a
    // transfer limit; Chrome/Edge stream to disk with no such cap.
    memoryBuilderLimitBytes: hostMegabytes("ORBIT_MEMORY_SAVE_LIMIT_MB", 1024)
  };
  let csrfToken = null;
  function setCsrfToken(token) {
    csrfToken = typeof token === "string" && token ? token : null;
  }
  function csrfHeaders(method) {
    return method && method !== "GET" && method !== "HEAD" && csrfToken
      ? { "X-CSRF-Token": csrfToken }
      : {};
  }

  // --- File-type validation ---------------------------------------------------
  const TYPES = {
    jpg: { mime: "image/jpeg", sig: "jpg" },
    jpeg: { mime: "image/jpeg", sig: "jpg" },
    png: { mime: "image/png", sig: "png" },
    gif: { mime: "image/gif", sig: "gif" },
    webp: { mime: "image/webp", sig: "webp" },
    avif: { mime: "image/avif", sig: "avif" },
    mp4: { mime: "video/mp4", sig: "mp4" },
    m4v: { mime: "video/mp4", sig: "mp4" },
    mov: { mime: "video/quicktime", sig: "mov" },
    webm: { mime: "video/webm", sig: "ebml" },
    mp3: { mime: "audio/mpeg", sig: "mp3" },
    m4a: { mime: "audio/mp4", sig: "mp4" },
    aac: { mime: "audio/aac", sig: null },
    wav: { mime: "audio/wav", sig: "wav" },
    ogg: { mime: "audio/ogg", sig: "ogg" },
    opus: { mime: "audio/ogg", sig: "ogg" },
    flac: { mime: "audio/flac", sig: "flac" },
    pdf: { mime: "application/pdf", sig: "pdf" },
    docx: { mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", sig: "zip" },
    doc: { mime: "application/msword", sig: "ole" },
    xlsx: { mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", sig: "zip" },
    xls: { mime: "application/vnd.ms-excel", sig: "ole" },
    pptx: { mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation", sig: "zip" },
    ppt: { mime: "application/vnd.ms-powerpoint", sig: "ole" },
    txt: { mime: "text/plain", sig: "text" },
    rtf: { mime: "application/rtf", sig: "rtf" },
    csv: { mime: "text/csv", sig: "text" },
    zip: { mime: "application/zip", sig: "zip" },
    "7z": { mime: "application/x-7z-compressed", sig: "7z" },
    tar: { mime: "application/x-tar", sig: null },
    gz: { mime: "application/gzip", sig: "gz" },
    tgz: { mime: "application/gzip", sig: "gz" },
    js: { mime: "text/javascript", sig: "text" },
    mjs: { mime: "text/javascript", sig: "text" },
    ts: { mime: "text/plain", sig: "text" },
    html: { mime: "text/plain", sig: "text", downloadOnly: true },
    css: { mime: "text/css", sig: "text" },
    py: { mime: "text/plain", sig: "text" },
    json: { mime: "application/json", sig: "text" },
    xml: { mime: "application/xml", sig: "text" },
    sql: { mime: "text/plain", sig: "text" },
    md: { mime: "text/markdown", sig: "text" }
  };
  // Executables and installer formats are refused outright. SVG and .htm are
  // active-content formats: refused as well. .html text files use the
  // explicitly designed download-only path (never rendered inline).
  const BLOCKED_TYPES = new Set([
    "exe", "msi", "bat", "cmd", "scr", "com", "pif", "ps1", "sh", "bash", "apk", "jar",
    "dll", "so", "dylib", "vbs", "vbe", "wsf", "wsh", "hta", "cpl", "inf", "reg",
    "msp", "mst", "appx", "msix", "deb", "rpm", "dmg", "pkg", "iso", "lnk", "svg", "htm"
  ]);

  const SIGNATURES = [
    { sig: "jpg", bytes: [0xff, 0xd8, 0xff] },
    { sig: "png", bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
    { sig: "gif", options: ["GIF87a", "GIF89a"] },
    { sig: "webp", riff: "WEBP" },
    { sig: "avif", ftypBrands: ["avif", "avis", "mif1", "msf1"] },
    { sig: "mp4", ftypBrands: ["isom", "mp41", "mp42", "isml", "avc1", "dash", "m4v", "M4A ", "MSMP", "MSNV", "mj2s"] },
    { sig: "mov", ftypBrands: ["qt  ", "moov", "wide"] },
    { sig: "ebml", bytes: [0x1a, 0x45, 0xdf, 0xa3] },
    { sig: "mp3", id3Peek: true },
    { sig: "wav", riff: "WAVE" },
    { sig: "ogg", options: ["OggS"] },
    { sig: "flac", options: ["fLaC"] },
    { sig: "pdf", options: ["%PDF-"] },
    { sig: "zip", bytes: [0x50, 0x4b, 0x03, 0x04] },
    { sig: "7z", bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
    { sig: "gz", bytes: [0x1f, 0x8b] },
    { sig: "ole", bytes: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1] },
    { sig: "rtf", options: ["{\\rtf"] }
  ];

  function fileExtension(name) {
    const base = String(name || "").split(/[\\/]/).pop() || "";
    const dot = base.lastIndexOf(".");
    return dot > 0 ? base.slice(dot + 1).toLowerCase() : "";
  }
  function asciiAt(header, offset, text) {
    for (let i = 0; i < text.length; i++) {
      if (header[offset + i] !== text.charCodeAt(i)) return false;
    }
    return true;
  }
  function bytesMatch(header, bytes) {
    for (let i = 0; i < bytes.length; i++) {
      if (header[i] !== bytes[i]) return false;
    }
    return true;
  }
  function looksLikeText(header) {
    if (header.includes(0)) return false;
    try { new TextDecoder("utf-8", { fatal: true }).decode(header); }
    catch { return false; }
    return true;
  }
  function headerMatches(header, need) {
    for (const candidate of SIGNATURES) {
      if (candidate.sig !== need) continue;
      if (candidate.bytes) return bytesMatch(header, candidate.bytes);
      if (candidate.options) return candidate.options.some(text => asciiAt(header, 0, text));
      if (candidate.riff) {
        return asciiAt(header, 0, "RIFF") && asciiAt(header, 8, candidate.riff);
      }
      if (candidate.ftypBrands) {
        if (!asciiAt(header, 4, "ftyp")) return false;
        const brand = String.fromCharCode(...header.subarray(8, 12));
        return candidate.ftypBrands.includes(brand);
      }
      if (candidate.id3Peek) {
        if (asciiAt(header, 0, "ID3")) return true;
        const b0 = header[0] ?? 0, b1 = header[1] ?? 0;
        return b0 === 0xff && (b1 & 0xe0) === 0xe0 && (b1 & 0x06) !== 0x06 && !looksLikeText(header);
      }
    }
    return false;
  }
  function categoryOfMime(mime) {
    if (mime.startsWith("image/")) return "image";
    if (mime.startsWith("video/")) return "video";
    if (mime.startsWith("audio/")) return "audio";
    if (mime === "application/zip" || mime === "application/x-7z-compressed" || mime === "application/gzip") return "archive";
    return "document";
  }
  async function validateAndSniff(file) {
    const ext = fileExtension(file.name);
    if (BLOCKED_TYPES.has(ext)) {
      return { ok: false, error: `Files of type .${ext} are blocked for safety.` };
    }
    if (!ext) return { ok: false, error: "Files without a file extension cannot be verified." };
    const type = TYPES[ext];
    if (!type) return { ok: false, error: `.${ext} files are not supported yet.` };
    if (type.sig) {
      let header;
      try { header = new Uint8Array(await file.slice(0, 16).arrayBuffer()); }
      catch { return { ok: false, error: "The file could not be read." }; }
      let matches = false;
      if (type.sig === "text") matches = looksLikeText(header);
      else matches = headerMatches(header, type.sig);
      if (!matches) {
        return { ok: false, error: `“${file.name}” does not look like a real ${ext.toUpperCase()} file. Renaming a file does not change its type.` };
      }
    }
    return { ok: true, mime: type.mime, downloadOnly: Boolean(type.downloadOnly), category: categoryOfMime(type.mime) };
  }

  // --- IndexedDB resume registry ----------------------------------------------
  function openTransferDb() {
    return new Promise((resolve, reject) => {
      if (!root.indexedDB) return reject(new Error("IndexedDB unavailable in this browser."));
      const req = indexedDB.open("orbit-transfers", 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains("uploads")) req.result.createObjectStore("uploads");
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("Could not open local transfer storage."));
    });
  }
  async function idbPut(key, value) {
    const db = await openTransferDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction("uploads", "readwrite");
      tx.objectStore("uploads").put(value, key);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
    db.close();
  }
  async function idbGet(key) {
    const db = await openTransferDb();
    const value = await new Promise((resolve, reject) => {
      const tx = db.transaction("uploads", "readonly");
      const req = tx.objectStore("uploads").get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
    db.close();
    return value;
  }
  async function idbDelete(key) {
    const db = await openTransferDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction("uploads", "readwrite");
      tx.objectStore("uploads").delete(key);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  }
  async function idbAll() {
    const db = await openTransferDb();
    const values = await new Promise((resolve, reject) => {
      const tx = db.transaction("uploads", "readonly");
      const req = tx.objectStore("uploads").getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
    db.close();
    return values;
  }

  async function refreshCsrfToken() {
    const res = await fetch("/api/csrf", { credentials: "same-origin", cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || typeof data.csrfToken !== "string") throw new Error("Could not refresh the secure request token. Reload and try again.");
    setCsrfToken(data.csrfToken);
    return data.csrfToken;
  }

  async function orbitApi(url, options = {}, allowCsrfRetry = true) {
    const method = String(options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}), ...csrfHeaders(method) };
    const res = await fetch(url, { ...options, headers, credentials: "same-origin", cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (res.status === 403 && data.code === "CSRF" && allowCsrfRetry) {
      await refreshCsrfToken();
      return orbitApi(url, options, false);
    }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  // ---------------------------------------------------------------------------
  class UploadTransfer {
    constructor(file, conversationId, callbacks = {}) {
      this.file = file;
      this.conversationId = Number(conversationId);
      this.onProgress = callbacks.onProgress || (() => {});
      this.onError = callbacks.onError || (() => {});
      this.completedIndexes = new Set();
      this.bytesDone = 0;
      this.inFlight = 0;
      this.paused = false;
      this.cancelled = false;
      this.failed = false;
      this.aborting = null;
    }
    emit(state, extra = {}) {
      this.progress = {
        ...(this.progress || {}),
        transferKind: "upload",
        conversationId: this.conversationId,
        attachmentId: this.attachmentId || null,
        fileName: this.file?.name || this.resumeRecord?.name || "attachment",
        bytesDone: this.bytesDone,
        bytesTotal: this.bytesTotal || 0,
        ...extra,
        state
      };
      this.progress.percent = this.progress.bytesTotal
        ? Math.min(100, Math.floor(this.progress.bytesDone / this.progress.bytesTotal * 100))
        : 0;
      this.onProgress(this.progress);
      return this.progress;
    }
    onFail(error) {
      if (this.failed || this.cancelled) return;
      this.failed = true;
      this.emit("failed", { error: error.message || String(error) });
      this.onError?.(error);
      this.failReject?.(error); // reject .done, resolve handlers ignore if absent
      this.failReject = null;
    }
    async start() { return this.begin(null); }

    async begin(resumeRecord) {
      try {
        this.resumeRecord = resumeRecord || null;
        this.emit("waiting");
        if (!resumeRecord) {
          const validation = await validateAndSniff(this.file);
          if (!validation.ok) throw new Error(validation.error);
          this.mime = validation.mime;
          this.category = validation.category;
        }
        this.keyEpoch = await E2EE.getCurrentConversationEpoch(this.conversationId);
        const conversationKeyRaw = await E2EE.getConversationKeyRaw(this.conversationId, this.keyEpoch);
        if (!conversationKeyRaw) throw new Error("This conversation has no encryption key yet.");
        this.chunkBytes = CONFIG.chunkBytes;
        if (resumeRecord) {
          if (this.file.size !== resumeRecord.size) {
            throw new Error("The selected file does not match the interrupted transfer (size differs).");
          }
        }
        this.chunkCount = resumeRecord ? resumeRecord.chunkCount : chunkCountFor(this.file.size, this.chunkBytes);
        this.bytesTotal = this.file.size;
        if (resumeRecord) {
          // Recover file key + chunk hashes from the sealed manifest. This
          // requires the unlocked E2EE session; the caller prompts if needed.
          const meta = await orbitApi(`/api/attachments/${resumeRecord.attachmentId}`);
          if (meta.status !== "pending") {
            await idbDelete(resumeRecord.attachmentId).catch(() => {});
            throw new Error("This transfer is already completed on the server.");
          }
          const manifest = await E2EE.openManifest(this.conversationId, meta.metaCipher, meta.keyEpoch);
          this.fileKey = C.b64ToBytes(manifest.fileKey);
          this.manifest = manifest;
          this.mime = manifest.mime;
          this.category = manifest.category;
          this.attachmentId = resumeRecord.attachmentId;
          for (const index of meta.uploadedChunks || []) this.completedIndexes.add(index);
          this.bytesDone = uploadedBytesEstimate(resumeRecord, this.completedIndexes);
          this.emit("uploading");
        } else {
          // Pass 1: hash each plaintext chunk (streaming, chunk at a time).
          this.emit("processing", { progressLabel: "Verifying file integrity before upload" });
          const chunkHashes = [];
          for (let i = 0; i < this.chunkCount; i++) {
            if (this.cancelled) throw new Error("cancelled");
            const slice = this.file.slice(i * this.chunkBytes, Math.min((i + 1) * this.chunkBytes, this.file.size));
            chunkHashes.push(await C.sha256Hex(new Uint8Array(await slice.arrayBuffer())));
          }
          this.fileKey = C.randomBytes(32);
          this.attachmentId = root.crypto.randomUUID();
          // The whole-file binding hash is the hash over the ordered chunk
          // hash list; every chunk is independently authenticated anyway.
          const wholeSha = await C.sha256Hex(C.textToBytes(chunkHashes.join("")));
          this.manifest = {
            v: 1,
            name: this.file.name,
            mime: this.mime,
            category: this.category,
            size: this.file.size,
            sha256: wholeSha,
            chunkSize: this.chunkBytes,
            fileKey: C.bytesToB64(this.fileKey),
            chunks: chunkHashes.map((h, i) => ({ i, sha256: h }))
          };
          const metaCipher = await E2EE.sealManifest(this.conversationId, this.manifest, this.keyEpoch);
          const init = await orbitApi(`/api/conversations/${this.conversationId}/attachments/init`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              attachmentId: this.attachmentId,
              size: this.file.size,
              chunkSize: this.chunkBytes,
              chunkCount: this.chunkCount,
              metaCipher,
              keyEpoch:this.keyEpoch
            })
          });
          if (init.id !== this.attachmentId) throw new Error("Server rejected the transfer id.");
          await this.persistResume();
          this.emit("uploading");
        }
        this.done = this.pumpToCompletion();
        await this.done;
      } catch (error) {
        if (error.message !== "cancelled" && !this.cancelled) this.onFail(error);
      }
      return this;
    }
    async persistResume() {
      try {
        await idbPut(this.attachmentId, {
          attachmentId: this.attachmentId,
          conversationId: this.conversationId,
          name: this.file.name,
          mime: this.mime,
          size: this.file.size,
          chunkSize: this.chunkBytes,
          chunkCount: this.chunkCount,
          createdAt: Date.now()
        });
      } catch { /* resumability is best-effort */ }
    }
    chunkCountForSize() { return chunkCountFor(this.file.size, this.chunkBytes); }
    async pumpToCompletion() {
      this.failed = false;
      return new Promise((resolve, reject) => {
        this.pumpResolve = resolve;
        this.failReject = reject;
        this.runWorkers().catch(error => reject(error));
      });
    }
    async runWorkers() {
      const queue = [];
      for (let i = 0; i < this.chunkCount; i++) {
        if (!this.completedIndexes.has(i)) queue.push(i);
      }
      let cursor = 0;
      const worker = async () => {
        while (cursor < queue.length && !this.cancelled && !this.paused) {
          const index = queue[cursor++];
          try {
            await this.uploadChunk(index);
          } catch (error) {
            if (this.cancelled || this.paused) return;
            this.onFail(error);
            return; // other workers observe this.failed via onFail? keep light: they continue local chunk
          }
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONFIG.uploadConcurrency, queue.length) }, worker));
      if (this.cancelled || this.paused || this.failed) return;
      if (this.completedIndexes.size !== this.chunkCount) return;
      try {
        const message = await this.finishUpload();
        this.pumpResolve?.(message);
      } catch (error) {
        this.onFail(error);
      }
    }
    async uploadChunk(index) {
      const expected = this.manifest?.chunks?.[index]?.sha256;
      let attempt = 0;
      for (;;) {
        attempt++;
        try {
          if (this.cancelled) throw new Error("cancelled");
          const slice = this.file.slice(index * this.chunkBytes, Math.min((index + 1) * this.chunkBytes, this.file.size));
          const plaintext = new Uint8Array(await slice.arrayBuffer());
          const plaintextSha = await C.sha256Hex(plaintext);
          if (expected && plaintextSha !== expected) {
            throw new Error("The file changed between attempts (chunk hash mismatch). Cancel and re-send it.");
          }
          const frame = await C.encryptChunk(this.fileKey, this.attachmentId, index, plaintext);
          const controller = new AbortController();
          this.aborting = controller;
          const sendChunk = () => fetch(`/api/attachments/${this.attachmentId}/chunks/${index}`, {
            method: "PUT",
            headers: { "Content-Type": "application/octet-stream", ...csrfHeaders("PUT") },
            body: frame,
            signal: controller.signal,
            credentials: "same-origin"
          });
          let res = await sendChunk();
          let data = await res.json().catch(() => ({}));
          if (res.status === 403 && data.code === "CSRF") {
            await refreshCsrfToken();
            res = await sendChunk();
            data = await res.json().catch(() => ({}));
          }
          if (!res.ok) throw new Error(data.error || `Chunk upload failed (HTTP ${res.status})`);
          if (data.sha256 && (await C.sha256Hex(frame)) !== data.sha256) {
            throw new Error("Server received different ciphertext than sent; retrying chunk.");
          }
          this.completedIndexes.add(index);
          this.bytesDone += plaintext.length;
          if (!this.paused && !this.cancelled) this.emit("uploading");
          return;
        } catch (error) {
          if (this.cancelled || this.paused) throw error;
          if (attempt > CONFIG.chunkRetries) throw error;
          await sleep(CONFIG.retryBackoffMs * attempt);
        }
      }
    }
    async finishUpload() {
      this.emit("processing");
      const message = await orbitApi(`/api/attachments/${this.attachmentId}/complete`, { method: "POST" });
      await idbDelete(this.attachmentId).catch(() => {});
      this.emit("completed", { message });
      return message;
    }
    // User-visible reliability controls.
    pause() {
      if (this.paused || this.cancelled || this.failed) return;
      this.paused = true;
      this.aborting?.abort();
      this.emit("paused");
    }
    async resume() {
      if (!this.paused || this.cancelled || this.failed) return;
      this.paused = false;
      this.emit("uploading");
      // drain(): run remaining workers again on the shared completed set.
      this.runWorkers().catch(() => {});
    }
    async cancel() {
      this.cancelled = true;
      this.paused = false;
      this.aborting?.abort();
      try { if (this.attachmentId) await orbitApi(`/api/attachments/${this.attachmentId}/cancel`, { method: "POST" }); } catch {}
      if (this.attachmentId) await idbDelete(this.attachmentId).catch(() => {});
      this.emit("cancelled");
    }
  }
  function chunkCountFor(size, chunkBytes) { return Math.max(1, Math.ceil(size / chunkBytes)); }
  function uploadedBytesEstimate(record, completed) {
    let bytes = 0;
    for (const i of completed) {
      bytes += i === record.chunkCount - 1 ? record.size - i * record.chunkSize : record.chunkSize;
    }
    return bytes;
  }
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  // ---------------------------------------------------------------------------
  class DownloadTransfer {
    constructor(attachment, conversationId, intent, callbacks = {}, options = {}) {
      this.attachment = attachment;
      this.attachmentId = attachment.id;
      this.conversationId = Number(conversationId);
      this.intent = intent;                 // 'preview' | 'save'
      this.fileHandle = options.fileHandle || null;
      this.objectCache = options.objectCache || null;
      this.onProgress = callbacks.onProgress || (() => {});
      this.onError = callbacks.onError || (() => {});
      this.completedIndexes = new Set();
      this.bytesDone = 0;
      this.paused = false;
      this.cancelled = false;
      this.failed = false;
      this.parts = [];
      this.controller = null;
      // Mirrors UploadTransfer.done so callers can await completion. A no-op
      // handler is attached in start() so the 'save' path (which ignores done)
      // cannot produce an unhandled rejection on cancel/failure.
      this.done = new Promise((resolve, reject) => {
        this._doneResolve = resolve;
        this._doneReject = reject;
      });
    }
    emit(state, extra = {}) {
      this.progress = {
        ...(this.progress || {}),
        transferKind: "download",
        conversationId: this.conversationId,
        attachmentId: this.attachmentId,
        fileName: this.manifest?.name || "attachment",
        bytesDone: this.bytesDone,
        bytesTotal: this.bytesTotal || 0,
        ...extra,
        state
      };
      this.progress.percent = this.progress.bytesTotal
        ? Math.min(100, Math.floor(this.progress.bytesDone / this.progress.bytesTotal * 100))
        : 0;
      this.onProgress(this.progress);
      return this.progress;
    }
    onFail(error) {
      if (this.cancelled) { this._doneReject?.(new Error("cancelled")); return; }
      this.failed = true;
      this.emit("failed", { error: error.message || String(error) });
      this.onError?.(error);
      this._doneReject?.(error);
    }
    start() {
      this.done.catch(() => {}); // absorbed for callers that ignore done
      this._begin().catch(() => {}); // every failure path funnels through onFail
      return this;
    }
    async _begin() {
      try {
        this.emit("waiting");
        const meta = await orbitApi(`/api/attachments/${this.attachmentId}`);
        if (meta.status !== "complete") throw new Error("Attachment is not available yet.");
        this.meta = meta;
        this.chunkCount = meta.chunkCount;
        this.chunkBytes = meta.chunkSize;
        this.manifest = await E2EE.openManifest(this.conversationId, meta.metaCipher, meta.keyEpoch);
        this.fileKey = C.b64ToBytes(this.manifest.fileKey);
        this.bytesTotal = this.manifest.size;
        const chunkShaByIndex = new Map(this.manifest.chunks.map(c => [c.i, c.sha256]));
        if (chunkShaByIndex.size !== this.chunkCount) throw new Error("Manifest chunk count mismatch.");
        if (this.intent === "preview" && this.bytesTotal > CONFIG.previewMaxBytes) {
          throw new Error("Previews are limited to protect memory. Use Save as… instead.");
        }
        if (this.intent === "save" && !this.fileHandle && root.showSaveFilePicker) {
          // Requires a user gesture; startDownload() is always called from a click.
          this.fileHandle = await root.showSaveFilePicker({ suggestedName: this.manifest.name || "attachment" });
        }
        if (this.intent === "save" && !this.fileHandle && this.bytesTotal > CONFIG.memoryBuilderLimitBytes) {
          throw new Error(`This browser cannot stream downloads to disk; the in-memory fallback is capped near ${Math.round(CONFIG.memoryBuilderLimitBytes / 1024 / 1024)} MB. Use Chrome/Edge to save large files.`);
        }
        this.writer = this.fileHandle ? await this.fileHandle.createWritable() : null;
        this.chunkShas = chunkShaByIndex;
        this.emit("downloading");
        await this.downloadAll();
        if (this.failed) throw new Error(this.progress?.error || "Download failed.");
        if (this.cancelled) this._doneReject?.(new Error("cancelled"));
      } catch (error) {
        if (!this.failed) this.onFail(error);
      }
      return this;
    }
    async downloadAll() {
      const queue = [];
      for (let i = 0; i < this.chunkCount; i++) if (!this.completedIndexes.has(i)) queue.push(i);
      let cursor = 0;
      const workers = [];
      for (let w = 0; w < Math.min(CONFIG.downloadConcurrency, queue.length || 1); w++) {
        workers.push((async () => {
          while (cursor < queue.length && !this.cancelled && !this.paused && !this.failed) {
            const index = queue[cursor++];
            try { await this.downloadChunk(index); }
            catch (error) {
              if (this.cancelled || this.paused) return;
              this.onFail(error);
              return;
            }
          }
        })());
      }
      await Promise.all(workers);
      if (this.cancelled || this.paused || this.failed) return;
      if (this.completedIndexes.size < this.chunkCount) return;
      await this.finalize();
    }    async downloadChunk(index) {
      const expected = this.chunkShas.get(index);
      if (!expected) throw new Error(`Manifest is missing chunk ${index}.`);
      let attempt = 0;
      for (;;) {
        attempt++;
        try {
          this.controller = new AbortController();
          const res = await fetch(`/api/attachments/${this.attachmentId}/chunks/${index}`, {
            signal: this.controller.signal
          });
          if (!res.ok) {
            let message = `Chunk fetch failed (HTTP ${res.status})`;
            try { message = (await res.json()).error || message; } catch {}
            throw new Error(message);
          }
          const frame = new Uint8Array(await res.arrayBuffer());
          const plaintext = await C.decryptChunk(this.fileKey, this.attachmentId, index, frame);
          const actualSha = await C.sha256Hex(plaintext);
          if (actualSha !== expected) throw new Error(`Chunk ${index} failed its integrity check.`);
          if (this.writer) await this.writer.write(plaintext);
          else this.parts.push(plaintext);
          this.completedIndexes.add(index);
          this.bytesDone += plaintext.length;
          if (!this.paused && !this.failed) this.emit("downloading");
          return;
        } catch (error) {
          if (this.cancelled || this.paused) throw error;
          if (attempt > CONFIG.chunkRetries) throw error;
          await sleep(CONFIG.retryBackoffMs * attempt);
        }
      }
    }
    async finalize() {
      this.emit("processing");
      let result = null;
      if (this.writer) {
        await this.writer.close();
        this.writer = null;
      } else {
        const blob = new Blob(this.parts, { type: this.manifest.mime || "application/octet-stream" });
        this.byteBlob = blob;
        if (this.intent === "save") {
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = this.manifest.name || "attachment";
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 60_000);
        } else {
          this.objectUrl = URL.createObjectURL(blob);
          result = { objectUrl: this.objectUrl, mime: this.manifest.mime, name: this.manifest.name, size: this.manifest.size };
          if (this.objectCache) this.objectCache.set(this.attachmentId, result);
        }
        this.parts = [];
      }
      this.emit("completed", result || {});
      this._doneResolve?.(result);
      return result;
    }
    pause() {
      if (this.paused || this.cancelled || this.failed) return;
      this.paused = true;
      this.controller?.abort();
      this.emit("paused");
    }
    async resume() {
      if (!this.paused || this.cancelled || this.failed) return;
      this.paused = false;
      this.emit(this.intent === "save" ? "downloading" : "downloading");
      if (!this.writer && this.fileHandle) this.writer = await this.fileHandle.createWritable();
      this.downloadAll().catch(() => {});
    }
    async cancel() {
      this.cancelled = true;
      this.paused = false;
      try { this.controller?.abort(); } catch {}
      try { await this.writer?.abort?.(); } catch {}
      this.emit("cancelled");
      this._doneReject?.(new Error("cancelled"));
    }
  }

  // ---------------------------------------------------------------------------
  root.AttachmentTransfer = {
    CONFIG,
    setCsrfToken,
    validateAndSniff,
    fileExtension,
    isEntirelyAttachment(row) { return row?.attachment && row.attachment.status === "complete"; },
    startUpload(file, conversationId, callbacks) {
      const transfer = new UploadTransfer(file, conversationId, callbacks);
      transfer.start();
      return transfer;
    },
    async resumeUpload(record, file, callbacks) {
      if (!record?.attachmentId) throw new Error("No resumable transfer was found.");
      const transfer = new UploadTransfer(file, record.conversationId, callbacks);
      await transfer.begin({ ...record });
      return transfer;
    },
    startDownload(attachment, conversationId, intent, callbacks, options) {
      const transfer = new DownloadTransfer(attachment, conversationId, intent, callbacks, options);
      transfer.start();
      return transfer;
    },
    async listResumableUploads() {
      try { return (await idbAll()).filter(r => r && r.attachmentId); }
      catch { return []; }
    },
    async dismissResumableUpload(attachmentId) {
      try { await orbitApi(`/api/attachments/${attachmentId}/cancel`, { method: "POST" }); } catch {}
      await idbDelete(attachmentId).catch(() => {});
    },
    listResumableGet: idbGet
  };
})(typeof window !== "undefined" ? window : globalThis);
