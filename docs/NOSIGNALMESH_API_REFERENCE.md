# NoSignalMesh HTTP & QUIC API Reference

Canonical endpoint reference for the consolidated Rust **`nosignalmesh-node`** server (`:8094` HTTP, `:11204/udp` QUIC) and Python **`openmapzim-node`** compatibility layer (`:8093`). All JSON endpoints return `Content-Type: application/json; charset=utf-8` with strict input validation and zero external dependencies.

For operator workflows, storage mount examples, and troubleshooting, see [`NOSIGNALMESH_GUIDE.md`](NOSIGNALMESH_GUIDE.md). For an honest architectural comparison with Traditional and Modern BitTorrent (including deliberate non-goals), see [`NOSIGNALMESH_VS_BITTORRENT.md`](NOSIGNALMESH_VS_BITTORRENT.md). For MANET split-plane isolation, mobile biometrics, and air-gapped authentication design, see [`MOBILE_CONTROL_PLANE_SECURITY_SPEC.md`](MOBILE_CONTROL_PLANE_SECURITY_SPEC.md).

### Split-Listener Mode (`--drop-listen` / `NOSIGNAL_DROP_LISTEN`)

For shared MANET, trailhead hotspot, or camp Wi-Fi deployments, bind the admin control plane and peer-facing drop plane to separate sockets:

```bash
nosignalmesh-node \
  --listen 127.0.0.1:8094 \
  --drop-listen 0.0.0.0:8095
```

Or configure the drop-only listener via environment variable:

```bash
export NOSIGNAL_DROP_LISTEN=0.0.0.0:8095
```

| Listener | Flag / Env | Mounted Routes | Blocked Routes (`404`) |
| :--- | :--- | :--- | :--- |
| **Admin (Control Plane)** | `--listen 127.0.0.1:8094` | Full API, `/mesh/` console, `/api/mesh/auth/*`, `/api/mesh/config/*`, `/api/mesh/files/*`, `/sidecar/*` | — |
| **Drop-Only (Data Plane)** | `--drop-listen 0.0.0.0:8095` / `NOSIGNAL_DROP_LISTEN` | Read-only `/drop`, `/drop/{root}`, `/drop/file/{root}/{filename}`, `/api/mesh/manifests/{root}`, `/api/mesh/blobs/{root}/range`, `/api/mesh/addr`, `/api/mesh/health` | `/mesh/`, `/api/mesh/auth/*`, `/api/mesh/config*`, `/api/mesh/files*`, `/api/mesh/summary`, `/api/mesh/storage*`, `/sidecar/*` |

---

## 1. Authentication & Session Endpoints

Operator console auth is enabled by default using `<state_dir>/admin_auth.json` (`0600`, PBKDF2-HMAC-SHA256 `600,000` iterations) and HMAC-SHA256 signed session tokens (`12 h` TTL) passed via the `nosignalmesh_session` cookie (`Path=/; HttpOnly; SameSite=Strict`) or `Authorization: Bearer <token>`.

| Endpoint | Method | Status | Description |
| :--- | :---: | :---: | :--- |
| `/api/mesh/auth/status` | `GET` | `200` | Returns `{ auth_enabled, authenticated, username, must_change_password }`. |
| `/api/mesh/auth/login` | `POST` | `200` / `400` / `401` / `429` | Body: `{ username, password }`. Sets `nosignalmesh_session` cookie and returns `{ status: "ok", username, must_change_password, token }`. Locks out after 5 consecutive failures for `60 s` (`429 AUTH_LOCKED` with `retry_after_s`). |
| `/api/mesh/auth/change-password` | `POST` | `200` / `400` / `401` / `422` | Authenticated route (also allowed while `must_change_password` is `true`). Body: `{ current_password, new_password }`. Enforces `>= 12` chars (`422 PASSWORD_TOO_SHORT`) and different password (`422 PASSWORD_UNCHANGED`), rotates `session_secret_hex`, sets a fresh cookie, returns `{ status: "password_updated", username, must_change_password: false, token }`. |
| `/api/mesh/auth/logout` | `POST` | `200` | Revokes the active session token, clears the `nosignalmesh_session` cookie (`Max-Age=0`), and returns `{ status: "logged_out" }`. |
| `/api/mesh/auth/keys` | `POST` | `201` / `400` / `401` / `403` / `422` | Full authenticated session required (`!must_change_password`). Body: `{ label, public_key_hex }` (`label`: non-empty `<= 64` chars; `public_key_hex`: 64-hex / 32-byte Ed25519 key). Derives `key_id` = first 16 hex chars of `SHA-256(pubkey)`, persists in `admin_auth.json` (`0600`), and returns `{ key_id, label, public_key_hex, created_at }`. |
| `/api/mesh/auth/keys` | `GET` | `200` / `401` / `403` | Full authenticated session required (`!must_change_password`). Lists registered Ed25519 operator keys (without private material). |
| `/api/mesh/auth/keys/{key_id}` | `DELETE` | `200` / `401` / `403` / `404` | Full authenticated session required (`!must_change_password`). Revokes the specified Ed25519 operator key (`404` if unknown). |
| `/api/mesh/auth/challenge` | `POST` | `200` / `401` / `404` | Auth-exempt. Body: `{ key_id }`. Issues a single-use **32-byte random hex `nonce`** (`60 s` TTL, stored in memory) and returns `{ key_id, nonce, expires_in_s: 60, message: "nosignalmesh-auth-v1:<nonce>:<key_id>" }`. |
| `/api/mesh/auth/verify-key` | `POST` | `200` / `400` / `401` / `429` | Auth-exempt, rate-limited by per-IP failure lockout. Body: `{ key_id, nonce, signature_hex }` (128-hex / 64-byte Ed25519 signature over `message`). Atomically consumes `nonce` (replays return `401 INVALID_CHALLENGE`), verifies strictly (`ed25519-dalek::verify_strict` in Rust; pure-stdlib RFC 8032 in Python), sets `nosignalmesh_session` cookie (`HttpOnly; SameSite=Strict`), and returns `{ status, username, token }`. |

**Auth-Exempt Routes:** `GET /api/mesh/health`, `GET /sidecar/health`, `GET /metrics`, `GET /api/mesh/addr`, `GET /sidecar/addr`, `GET /sidecar/bootstrap`, `GET/HEAD /drop`, `GET/HEAD /drop/*`, `GET/HEAD /api/mesh/manifests/{root}`, `POST /api/seed-gate/lease`, `GET /api/mesh/blobs/{root}/range`, and `/api/mesh/auth/{status,login,logout,challenge,verify-key}`. All other API routes return `401 AUTH_REQUIRED` when unauthenticated or `403 PASSWORD_CHANGE_REQUIRED` until the bootstrap password is rotated.

---

## 2. Telemetry & Monitoring Endpoints (`GET`)

| Endpoint | Status | Description |
| :--- | :---: | :--- |
| `GET /metrics` | `200` | Prometheus / OpenMetrics exposition (`nosignalmesh_*` counters and gauges, incl. Seed-Gate metrics when enabled). |
| `GET /api/mesh/health` | `200` | Node readiness, `site_name`, `endpoint_id`, `private_sync_endpoint_id`, `relay_mode`, `network_mode`, `bwprobe_allowed`/`enabled`, `active_swarms`, `seeded_blobs_count`, storage usage. |
| `GET /api/mesh/summary` | `200` | Aggregated snapshot combining node metadata, `data_shared`, `rate_limits`, `quotas`, `schedules`, `effective_policy`, `storage` (with `disk_free_bytes`, `disk_total_bytes`, `downloads_dir`), `queues`, `bwprobe`, `swarm`, and `slicer_metrics` (when paired). |
| `GET /api/mesh/stats` | `200` | Detailed byte counters (`wan_*`, `lan_*`, `wan_exempt_lan_bytes`), `LedbatState` delay-delta queuing metrics (`p50`/`p95` RTT, rolling `base_rtt_ms`, `queuing_delay_ms`, AIMD backoff), `P0`–`P2` queues, and swarm stats. |
| `GET /api/mesh/timeseries` | `200` / `422` | Query params: `window=1m\|1h\|1d` (default `1m`), `limit=1..1440` (default `60`). Returns `{ window, bucket_seconds, points: [{ bucket_unix_s, wan_upload_bytes, wan_download_bytes, lan_upload_bytes, lan_download_bytes }], summary: { total_upload_bytes, total_download_bytes, peak_bucket_bytes } }`. |
| `GET /api/mesh/inventory` | `200` | Header-only cached scan of primary downloads + read-only `extra_scan_dirs`. Each archive includes `filename`, `project`, `region`, `title`, `size_bytes`, `blake3_root`, `chunk_count`, `verified_chunks`, `idx_present`, `idx_bytes`, `idx_tile_count`, `bounds`, `path_role`, `source_dir`, `deletable`, and share ticket. `?refresh=1` forces re-scan. |
| `GET /api/mesh/storage` | `200` | Stat-only storage summary (`downloads_bytes`, `slicer_cache_bytes`, `mesh_state_bytes`, `pinned_archives_bytes`, `total_consumed_bytes`, `disk_free_bytes`, `disk_total_bytes`, `storage_budget`, `breakdown`). |
| `GET /api/mesh/peers` | `200` | Connected and discovered peers with `transport`, `exempt_from_wan_caps`, RTT, rates, and byte totals. |
| `GET /api/mesh/transfers` | `200` | Priority-queued (`P0`, `P1`, `P2`) active and recent transfers. |
| `GET /api/mesh/config` | `200` | Current `rate_limits`, `quotas`, `schedules`, `policy`, and computed `effective_policy`. |
| `GET /api/mesh/addr` | `200` | Advertised Iroh `EndpointAddr` for peer registration/bootstrapping. |
| `GET /api/mesh/qr` | `200` / `422` | Query params: `format=svg\|json` (default `svg`), `size=96..1024` (default `240`). Returns offline ISO/IEC 18004 QR SVG (`image/svg+xml; charset=utf-8`) or `{ mode: "node", uri, bytes, qr_version, svg }` encoding `nosignalmesh://node/<endpoint_id>` (plus `?relay=...` when configured). |
| `GET /api/mesh/sync/jobs` | `200` | Active and recent 3-phase swarm sync jobs with progress, phase, throughput, and status. |

---

## 3. Storage & File Manager Endpoints

| Endpoint | Method | Headers / Query | Status | Description |
| :--- | :---: | :--- | :---: | :--- |
| `/api/mesh/storage/config` | `GET` | — | `200` | Returns active `downloads_dir`, `extra_scan_dirs`, `max_storage_mib`, `exists`, `writable`, `filesystem_hint`, `disk_free_bytes`, `disk_total_bytes`, `shares[]`, and `mount_guidance`. |
| `/api/mesh/storage/config` | `PUT` | `Content-Type: application/json` | `200` / `400` / `422` | Body: `{ downloads_dir?, extra_scan_dirs?, max_storage_mib?, create_if_missing? }`. Validates absolute paths, rejects `..` traversal and system roots, persists `storage_config.json` atomically, rescans immediately. |
| `/api/mesh/files/upload` | `POST` | `X-Filename: <name>`, optional `?overwrite=1` | `201` / `403` / `409` / `422` / `507` | Streams raw file body directly to `.part` -> `fsync` -> atomic rename inside `downloads_dir` (no full-file RAM buffering in Rust). Allowlist: `.zim`, `.zim.idx`, `.mbtiles`, `.kmz`, `.zip`, `.gguf`, `.pdf`. Auto-indexes `.zim`/`.zim.idx`. |
| `/api/mesh/files/{filename}/inspect` | `GET` | — | `200` / `404` / `422` | Detailed metadata from primary downloads or read-only mounted shares: `path_role`, `source_dir`, `deletable`, `size_bytes`, `mtime_unix_s`, `project`, `title`, `region`, `bounds`, `idx_*`, `blake3_root`, `chunk_count`, `verified_chunks`, `ticket`. |
| `/api/mesh/files/{filename}/qr` | `GET` | `?mode=blob\|mission&format=svg\|json&size=240` | `200` / `404` / `409` / `422` | Generates an offline QR SVG (`image/svg+xml; charset=utf-8`) or JSON `{ filename, mode, uri, bytes, qr_version, svg }` (`size` clamped `96..1024`). `mode=blob` (default) encodes the full mesh blob ticket URI; `mode=mission` encodes a compact NoSignalDrop `nosignalmaps://m?v=1&d=...` mission URI. Returns `409 BLAKE3_PENDING` if unindexed. |
| `/api/mesh/files/{filename}` | `DELETE` | `X-Confirm-Delete: true`, optional `?delete_idx=1` | `200` / `400` / `403` / `404` / `422` | Deletes a file from **primary `downloads_dir` only** (refuses mounted shares with `403 READ_ONLY_SHARE`). Optional `?delete_idx=1` removes companion `.zim.idx`. |
| `/api/mesh/blobs/import-dir` | `POST` | — | `200` | Rescans primary downloads and read-only `extra_scan_dirs`, indexing newly added `.zim`/`.zim.idx` archives into the `16 KiB` BAO store. |
| `/api/mesh/bootstrap/import` | `POST` | `Content-Type: application/json` | `202` / `400` / `422` | Imports a `nosignalmesh://` (or legacy `openmapzim://` / `iroh://`) ticket URI or signed bootstrap catalog JSON and starts a verified swarm download job. |

---

## 4. Policy, Bandwidth & Blob Verification Endpoints

| Endpoint | Method | Status | Description |
| :--- | :---: | :---: | :--- |
| `/api/mesh/config/rate-limits` | `PUT` / `POST` / `PATCH` | `200` / `422` | Partial update: `global_{upload,download}_kib_s` (`0` = uncapped unless queuing backoff activates a temporary dynamic ceiling from observed upload throughput), `per_peer_{upload,download}_kib_s` (`per_peer <= global`), `ledbat_enabled`, `target_rtt_ms` (`10–5000`, target queuing-delay delta `rtt_ms - base_rtt_ms`), `backoff_factor` (`(0, 1)`). |
| `/api/mesh/config/quotas` | `PUT` / `POST` / `PATCH` | `200` / `422` | `daily_{upload,download}_limit_mib`, `monthly_{upload,download}_limit_gib` (`monthly * 1024 >= daily`), `reset_daily_counters`, `reset_monthly_counters`. |
| `/api/mesh/config/schedules` | `PUT` / `POST` / `PATCH` | `200` / `422` | `enabled`, `timezone` (IANA), `windows[]` (`off_peak` \| `peak` \| `paused`). Supports overnight wrap-around; rejects same-day overlaps and `paused` with nonzero rates. |
| `/api/mesh/config/policy` | `PUT` / `POST` / `PATCH` | `200` / `409` / `422` | `relay_mode`, `network_mode`, `lan_mdns_exempt`, `bwprobe_enabled`, `bwprobe_max_duration_s` (`<= 3.0`), `bwprobe_max_bytes` (`<= 8 MiB`). Returns `409` if `bwprobe_enabled: true` in restricted modes. |
| `/api/mesh/bwprobe/status` | `GET` | `200` | Lock status, block reason, caps, and last probe result. |
| `/api/mesh/bwprobe/run` | `POST` | `200` / `409` | Runs bounded active probe (`<= 3.0 s`, `<= 8 MiB`). Strictly `409` when locked/disabled. |
| `/api/mesh/blobs/{blake3_root}/verify` | `GET` | `200` / `404` / `409` | Re-hashes archive on disk outside the lock; `409` indicates corruption mismatch. |
| `/api/mesh/blobs/{blake3_root}/range` | `GET` | `206` / `400` / `404` / `416` / `429` | Query params: `offset` (`>= 0`), `length` (`1..4194304`). Raw byte-range streaming with `Content-Range` and BLAKE3 headers. |

---

## 5. R2 Seed-Gate, BYO Cloud & Leaderboard Endpoints

### Proof-of-Seeding R2 Seed-Gate

| Endpoint | Method | Status | Description |
| :--- | :---: | :---: | :--- |
| `/api/seed-gate/status` | `GET` | `200` | Public-safe status: `r2_enabled`, `bucket_name`, `presign_max_expires_s`, `saturation_threshold`, `audit_alpn`, per-pack `verified_seeders_count`, `swarm_healthy`, `r2_leases_active`, `r2_bytes_leased_30d`, `archive_org_available`. Never leaks R2 URLs or credentials. |
| `/api/seed-gate/lease` | `POST` | `200` / `403` / `503` | Ed25519-signed lease request. Returns short-lived SigV4 presigned `GET` URL (`<= 900 s`) only when eligible (`internet_mesh` + `relay_mode: default`, audit passed, and `< saturation_threshold`). Returns `403 metered_not_allowed` or `403 swarm_healthy` otherwise. |

### BYO Personal Cloud `.zim.idx` Range Slicing

| Endpoint | Method | Status | Description |
| :--- | :---: | :---: | :--- |
| `/api/remote/idx/inspect` | `POST` | `200` / `422` / `502` | Fetches and parses a remote `.zim.idx` sidecar (`<= 64 MiB`) over `HTTP 206` from S3/R2/B2, Google Drive (`drive.file`), or OneDrive. |
| `/api/remote/slice/estimate` | `POST` | `200` / `422` | Computes coalesced `HTTP 206` byte-span counts and download size estimate for a bounding box or concentric ring request. |
| `/api/remote/slice/pull` | `POST` | `200` / `422` / `502` | Streams coalesced byte spans and writes a valid OpenZIM 6.2 archive to `out_path`. |

### Opt-In Seeder Leaderboard

| Endpoint | Method | Status | Description |
| :--- | :---: | :---: | :--- |
| `/api/leaderboard/status` | `GET` | `200` | Opt-in state, anonymous `lid` / callsign, and pending `NSR1` receipt queue depth. |
| `/api/leaderboard/receipt` | `POST` | `200` / `422` | Accepts a `140 B` Ed25519 co-signed `NSR1` receipt for `16 KiB`-aligned verified bytes. |
| `/api/leaderboard/receipts/flush` | `POST` | `200` | Flushes queued signed receipts to the configured collector (no-op when opt-in is `false` or mode is restricted). |
| `/api/leaderboard/claim-sign` | `POST` | `200` / `422` | Signs a `600 s` challenge nonce + optional public handle locally using `leaderboard_key.json`. |

---

## 6. Sidecar & Private Sync Routes (`/sidecar/*`)

Mounted on `nosignalmesh-node` for orchestrators and mobile companion bridges:

- `GET /sidecar/{health,addr,bootstrap,metrics,swarm,sync/jobs,private-tracks/outbox}`
- `PUT /sidecar/policy`
- `POST /sidecar/{bootstrap/import,peers/register,bwprobe/run,blobs/import-dir,sync/pull,lan-drop/offer,lan-drop/pull,private-tracks/ingest,private-tracks/allow-peer,private-tracks/doc/create,private-tracks/doc/join}`

---

## 7. QUIC ALPN Protocols & URI Schemes

| Protocol / Scheme | Canonical | Legacy Alias (Accepted) |
| :--- | :--- | :--- |
| BAO Verified Range | `/nosignalmesh/bao-range/1` | `/openmapzim/bao-range/1` |
| Bounded Uplink Probe | `/nosignalmesh/bwprobe/1` | `/openmapzim/bwprobe/1` |
| Co-Signed Receipts | `/nosignalmesh/receipt/1` | — |
| Peer Blob Ticket URI | `nosignalmesh://blob/<endpoint_id>/<blake3_root>` | `openmapzim://blob/...` / `iroh://...` |
| Mission QR URI | `nosignalmaps://m?v=1&d=<base64url>` | `terrazim://m?v=1&d=<base64url>` |
| Transport Header | `X-NoSignal-Transport` | `X-TerraZIM-Transport` |

---

## 8. Quick `curl` Examples

```bash
# Check health & timeseries rollups
curl -fsS http://127.0.0.1:8094/api/mesh/health | jq .
curl -fsS 'http://127.0.0.1:8094/api/mesh/timeseries?window=1h&limit=24' | jq .

# Configure primary downloads + read-only NFS share + 20 GiB cap
curl -fsS -X PUT http://127.0.0.1:8094/api/mesh/storage/config \
  -H 'Content-Type: application/json' \
  -d '{"downloads_dir":"/srv/downloads","extra_scan_dirs":["/mnt/nfs-maps"],"max_storage_mib":20480}'

# Stream upload a .zim pack
curl -fsS -X POST 'http://127.0.0.1:8094/api/mesh/files/upload?overwrite=0' \
  -H 'X-Filename: nosignal_terrain_demo.zim' \
  --data-binary @nosignal_terrain_demo.zim | jq .

# Inspect & delete a pack + companion .zim.idx
curl -fsS http://127.0.0.1:8094/api/mesh/files/nosignal_terrain_demo.zim/inspect | jq .
curl -fsS -X DELETE 'http://127.0.0.1:8094/api/mesh/files/nosignal_terrain_demo.zim?delete_idx=1' \
  -H 'X-Confirm-Delete: true' | jq .
```

---

## 9. HTTP Error Code Matrix

| Status | Common Codes | Meaning |
| :---: | :--- | :--- |
| `400` | `MALFORMED_JSON`, `CONFIRM_REQUIRED`, `UPLOAD_STREAM_ERROR` | Bad JSON, missing `X-Confirm-Delete: true`, or invalid range syntax. |
| `401` | `AUTH_REQUIRED`, `INVALID_CREDENTIALS`, `INVALID_CHALLENGE` | Missing/expired session token, wrong username/password, or expired/replayed/invalid Ed25519 challenge signature. |
| `403` | `PASSWORD_CHANGE_REQUIRED`, `STORAGE_READ_ONLY`, `READ_ONLY_SHARE`, `metered_not_allowed`, `swarm_healthy` | Bootstrap password must be rotated, read-only path/share guard, or Seed-Gate policy. |
| `404` | `NOT_FOUND`, `FILE_NOT_FOUND`, `BLOB_NOT_FOUND` | Unknown endpoint, filename, or BLAKE3 root. |
| `409` | `BWPROBE_FORBIDDEN_IN_MODE`, `FILE_EXISTS`, `BLAKE3_MISMATCH`, `BLAKE3_PENDING` | Policy lock conflict, duplicate file without overwrite, disk corruption, or archive not yet indexed. |
| `416` | `RANGE_NOT_SATISFIABLE` | Requested byte offset `>=` file size. |
| `422` | `VALIDATION_ERROR`, `INVALID_WINDOW`, `OUT_OF_BOUNDS_SLICE`, `PASSWORD_TOO_SHORT`, `PASSWORD_UNCHANGED`, `QR_ENCODE_FAILED` | Path traversal, disallowed extension, invalid numeric invariant, bad window, weak/unchanged password, or QR payload overflow. |
| `429` | `AUTH_LOCKED`, `QUOTA_EXHAUSTED` | Too many failed logins (`60 s` lockout) or rolling daily/monthly WAN quota exceeded. |
| `502` | `UPSTREAM_NODE_UNREACHABLE` | Paired proxy cannot reach upstream node. |
| `503` | `SCHEDULE_PAUSED` | Active schedule window is paused (`0 KiB/s`). |
| `507` | `ENOSPC`, `STORAGE_BUDGET_EXCEEDED` | Disk full or configured storage cap exceeded. |
