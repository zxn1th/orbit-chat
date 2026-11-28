# Phase 7 — Hardening and release QA

**Status (2026-11-28):** Local backup/restore verification, Docker files,
security preparation and current status notes are implemented. The backup CLI
test passes. Docker Engine is not available in this workspace, so image build,
Compose validation and container health are unverified here. External audit,
deployed SFU/TURN, device coverage and screen-reader gates remain open.

## Data boundaries

| Feature                    | Server can see                                                                                                                                                                                | Server must not see                                                                                                  |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Backup CLI                 | No network request or server runtime activity. The local operator can read an archive of SQLite metadata, ciphertext, attachment files and any legacy plaintext previously accepted by users. | Backup command output or archive contents through an application endpoint. The CLI makes no network request.         |
| Backup archive             | No new server-visible data; the local operator can read file names, database metadata, ciphertext, uploaded bytes and timestamps in the copy.                                                 | `.env`, service credentials or Recovery Key words; the CLI excludes `.env`.                                          |
| Docker deployment          | Existing app metadata and routing information through normal operation.                                                                                                                       | Message text, attachment plaintext, private keys or call media plaintext under the current client-encryption design. |
| External audit preparation | No new runtime data.                                                                                                                                                                          | Real user archives, secrets, credentials or recovery phrases in the evidence package.                                |

**Nearest competitor:** Manual SQLite and upload-volume copies in a self-hosted
chat. Orbit adds a stopped-server assertion, SQLite integrity check, per-file
SHA-256 manifest, path/link validation, and refuses to restore over existing
destinations. It remains a local Node/SQLite application without an external
backup service.

## Backup and restore

The CLI uses the system `tar` utility. Stop the app and create the archive
outside the data directories:

```sh
node scripts/backup.js create --server-stopped --output /safe/offline-path/orbit.tar.gz
node scripts/backup.js verify /safe/offline-path/orbit.tar.gz
node scripts/backup.js restore /safe/offline-path/orbit.tar.gz \
  --data-target /safe/restore/orbit-data \
  --upload-target /safe/restore/orbit-uploads
```

`--server-stopped` is an operator assertion; the CLI cannot prove the server
process has stopped. It snapshots SQLite files and the configured upload
folder, rejects symlinks and special files, hashes every file, and checks
SQLite integrity. It does not archive `.env` or encrypt the archive. Store
archives on an encrypted volume with access controls. Keep deployment secrets
separately. Restores require both target directories to be absent; move any
existing directories aside before restoring, then test a new Orbit process
against the restored paths before switching production traffic.

The integration test creates a temporary database and nested upload fixture,
checks the stopped-server gate, creates and verifies an archive, restores it to
clean folders, checks SQLite integrity and bytes, refuses overwrite, rejects a
tampered file, and rejects a symbolic link before extraction:

```sh
node scripts/backup-cli-test.js
```

## Docker Compose quick start

1. Copy `.env.example` to `.env`; set a fresh `SESSION_SECRET` of at least 32
   characters, `APP_ORIGIN` to the public HTTPS origin, and closed or invite
   registration if appropriate.
2. Compose binds to `127.0.0.1:3000` by default. Put a TLS reverse proxy on the
   same host. Set `ORBIT_BIND_ADDRESS` deliberately if the proxy runs elsewhere.
3. Build and start:

   ```sh
   docker compose config
   docker compose build
   docker compose up -d
   docker compose ps
   ```

4. Check `http://127.0.0.1:3000/api/health`, register a disposable account,
   send an encrypted test message and attachment, then confirm the container
   remains healthy.
5. For named-volume backup, stop the service and run the CLI in a one-off
   maintenance container with the named volumes mounted and a protected host
   directory mounted for the archive. Restore into clean directories and run
   a separate test process against those paths before moving them into
   production volumes.

The container runs as the built-in `node` user, has a read-only root
filesystem, uses named volumes for SQLite and uploads, drops Linux capabilities,
and includes a local HTTP health check. It does not include LiveKit, TURN, TLS
termination, Redis, a database cluster, log aggregation or an admin UI. Docker
deployment has not been executed in this workspace because Docker is
unavailable.

## Automated release gate

```sh
npm run check
npm run lint
npm run format:check
npm test
npm run smoke
node scripts/performance-budget-test.js
node scripts/backup-cli-test.js
git diff --check
```

For call evidence, use the commands in [Phase 5 QA](PHASE-5-QA.md). Passing
local tests do not close the independent review, deployed network/SFU,
physical-device, screen-reader, Android performance or 10,000-message
frame-rate gates.

## Self-critique and mitigations

1. **An operator can lie about stopping the server.** The CLI requires an
   explicit assertion, writes no live lock state, and documents this limit;
   deployment tooling must stop the container before invoking it.
2. **The archive is unencrypted and may include legacy plaintext.** The CLI
   uses owner-only file mode and docs require encrypted-volume storage; a
   separate encryption/key-management design is still needed for off-site
   copies.
3. **SHA-256 proves consistency, not authenticity.** A malicious person who
   edits both archive and manifest can make another internally consistent
   bundle. Verify in a trusted local process and protect archive custody.
4. **A correct restore can still be deployed with the wrong secrets or upload
   path.** The CLI restores only data and uploads; operators must supply
   matching `DATA_DIR` and `UPLOAD_DIR` and manage `.env` separately.
5. **A local database drill does not prove Docker or disaster recovery at
   scale.** Docker is still a manual gate here; deployed volume recovery,
   external storage and operator runbooks need a production rehearsal.
