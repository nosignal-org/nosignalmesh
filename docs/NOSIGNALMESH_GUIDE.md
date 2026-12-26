# NoSignalMesh Operator & Self-Hosting Guide

**NoSignalMesh** (`nosignalmesh.org`, binary `nosignalmesh-node`) is a format-agnostic, single-binary Rust P2P seeder, policy engine, and operator console built on **Iroh QUIC**, **BLAKE3 / `16 KiB` BAO** verified streaming, and embedded **`redb`** metrics. It distributes **NoSignalMaps** `.zim` + `.zim.idx` archives alongside StreetZIM, Kiwix/Wikipedia, Project N.O.M.A.D., `.mbtiles`, ATAK `.zip`, `.kmz`, `.gguf`, and PDF packs with strict residential-safe bandwidth controls and air-gap-first defaults.

For endpoint-by-endpoint HTTP and QUIC schemas, see [`NOSIGNALMESH_API_REFERENCE.md`](NOSIGNALMESH_API_REFERENCE.md). For an honest architectural comparison with Traditional and Modern BitTorrent (including deliberate non-goals and Hybrid Coexistence), see [`NOSIGNALMESH_VS_BITTORRENT.md`](NOSIGNALMESH_VS_BITTORRENT.md). For naming and legacy compatibility aliases, see [`BRAND_ARCHITECTURE.md`](BRAND_ARCHITECTURE.md).

---

## 1. Architecture Overview

The recommended production deployment consolidates P2P transport, BLAKE3 chunk verification, bandwidth/quota/schedule enforcement, header-only archive scanning, reboot-safe embedded metrics, `/api/mesh/*` dashboard APIs, and Prometheus `/metrics` inside **one Rust binary** (`nosignalmesh-node`):

- **HTTP API & Console Proxy Port:** `:8094` (`OPENMAPZIM_IROH_LISTEN`)
- **Iroh QUIC Swarm Port:** `:11204/udp` (`OPENMAPZIM_QUIC_BIND`)
- **Persistent State & Metrics:** `/srv/mesh-state` (`node_key.json`, `mesh_config.json`, `storage_config.json`, `admin_auth.json`, `metrics.redb`, optional `leaderboard_key.json`)
- **Primary Writable Downloads:** `/srv/downloads` (`.zim`, `.zim.idx`, `.mbtiles`, `.kmz`, `.zip`, `.gguf`, `.pdf`)
- **Optional Mounted Shares:** Read-only host-bound SMB/CIFS, NFS, or NAS directories (`extra_scan_dirs`)
- **Optional Air-Gapped Reader:** `kiwix-serve` on `:8090` (`--profile kiwix`, mounts `./downloads:/data:ro`)

> **Why no Parquet or Vector inside the edge seeder?** Hot counters stay in lock-free `AtomicU64` values and flush in batched ACID transactions every `10–15 s` (plus on `SIGTERM`) to pure-Rust `redb` (`< 5 MiB` RAM, `< 1 MiB/yr` fixed-size RRD rollups). Columnar Parquet analytics run exclusively in the optional central leaderboard tier.

---

## 2. Quickstart & Deployment Modes

### 2.1 Single-Container Seeder (`deploy/seeder-node/docker-compose.single.yml`)

Pre-built multi-arch OCI images (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) are published to GitHub Container Registry (`ghcr.io/nosignal-org/nosignalmesh-node`) on every release:

```bash
cd deploy/seeder-node
# Pull and run the prebuilt multi-arch image from GHCR (recommended):
docker compose -f docker-compose.single.yml up -d
# Optional air-gapped Kiwix reader on :8090
docker compose -f docker-compose.single.yml --profile kiwix up -d
```

To build the image locally without compiling Rust (~3 seconds — fetches and SHA-256 verifies the latest static-musl release binary for your architecture via `deploy/Dockerfile.nosignalmesh`):

```bash
# Using the Compose build override:
cd deploy/seeder-node
docker compose -f docker-compose.single.yml -f docker-compose.build.yml up -d --build

# Or standalone from the repo root (supports BINARY_SOURCE=release|local|source):
docker build -f deploy/Dockerfile.nosignalmesh -t nosignalmesh-node:local .
# Pin a release tag:
docker build -f deploy/Dockerfile.nosignalmesh --build-arg NOSIGNALMESH_VERSION=v0.1.0 -t nosignalmesh-node:v0.1.0 .
# Package locally built dist/nosignalmesh/*.tar.gz (zero network):
docker build -f deploy/Dockerfile.nosignalmesh --build-arg BINARY_SOURCE=local -t nosignalmesh-node:local .
```

Verify health:

```bash
curl -fsS http://127.0.0.1:8094/api/mesh/health | jq .
```

> **Dual-Stack IPv6 & LAN mDNS in Docker:** Passing `--quic-bind 0.0.0.0:11204` (or `--quic-bind [::]:11204`) automatically pairs a best-effort sibling IPv6/IPv4 UDP socket on port `11204`, and `--listen [::]:8094` binds dual-stack HTTP on Linux (`HEALTHCHECK` falls back to `http://[::1]:8094/api/mesh/health`). Because Docker's default bridge network is IPv4-only and blocks LAN mDNS multicast (`_nosignalmesh._tcp.local.`), Linux operators who want native IPv6 QUIC reachability or LAN mDNS auto-discovery inside Docker should either run with `network_mode: host` (omitting `ports:`) or attach an IPv6-enabled Docker bridge (`enable_ipv6: true`).

### 2.1.1 Operator Console Authentication (First-Boot Admin & Password Rotation)

Authentication is **enabled by default** when running the `nosignalmesh-node` server (`admin_auth.json`, mode `0600`, PBKDF2-HMAC-SHA256 `600,000` iterations).

- **First-Boot Password (Option 1):** On initial startup when `<state_dir>/admin_auth.json` does not yet exist, the node generates a random 18-character one-time `admin` password and prints it once to logs:

  ```bash
  docker logs nosignalmesh-node
  ```

- **Environment Override:** Pre-seed the initial bootstrap password (`>= 8` chars) via `NOSIGNAL_ADMIN_INIT_PASSWORD` before first boot (ignored once `admin_auth.json` exists).
- **Mandatory First-Login Rotation:** Until changed, `must_change_password` stays `true` and protected routes return `HTTP 403 PASSWORD_CHANGE_REQUIRED`. Rotating requires a new password of **`>= 12` characters** distinct from the current password and invalidates prior session tokens.
- **Sessions & Lockout:** Successful login sets an `HttpOnly; SameSite=Strict` HMAC-SHA256 cookie (`nosignalmesh_session`, `12 h` TTL) and also accepts `Authorization: Bearer <token>`. Five consecutive failed logins from the same client IP trigger a **`60 s` lockout** (`HTTP 429 AUTH_LOCKED`).
- **Local Development Opt-Out:** Pass `--auth-disabled` or set `NOSIGNAL_AUTH_DISABLED=1` (`true`/`yes`) only in isolated local dev environments.

### 2.2 Replica / Edge Node (`deploy/replica-node/`)

Replicas discover and pull verified archives from the swarm. Enable the opt-in cold-start bootstrap profile only when authorized for Seed-Gate leasing:

```bash
cd deploy/replica-node
docker compose --profile seed-bootstrap up -d
```

### 2.3 Air-Gapped LAN & NoSignalDrop

For camp routers, field kits, or fully disconnected networks, keep the default offline posture:

- `OPENMAPZIM_RELAY_MODE=disabled` (`RelayMode::Disabled`)
- `OPENMAPZIM_NETWORK_MODE=lan_mdns` (or `airgapped` for zero network discovery)
- `lan_mdns_exempt=true` (loopback, link-local, and RFC1918 peers bypass WAN rate caps, rolling quotas, and peak throttling)
- `/nosignalmesh/bwprobe/1` stays strictly locked off (`HTTP 409 Conflict`)

### 2.4 Self-Hosted DMZ Relay (`deploy/relay-dmz/`)

For operators who want private NAT-traversal metadata isolation without relying on public Iroh relays, deploy the hardened single-container relay bundle in `deploy/relay-dmz/` (TLS-ALPN-01 via Caddy + optional bearer token auth) and point nodes at it with:

```bash
OPENMAPZIM_CUSTOM_RELAY_URL=https://relay.example.org
OPENMAPZIM_CUSTOM_RELAY_TOKEN=<secret-token>
OPENMAPZIM_CUSTOM_ALPN=/nosignalmesh/bao-range/1
```

---

## 3. Storage Location & Network File Shares

Download paths and read-only network shares are managed both via CLI/env vars and directly inside the **Storage Location & Mounted Shares** card on `/mesh/` (`#controls-section`).

- **Primary Download Directory (`downloads_dir`):** Writable directory where browser uploads and swarm pulls land atomically (`.part` -> `fsync` -> `rename`). Can be created automatically when *Create directory if missing* is checked.
- **Additional Mounted Share Paths (`extra_scan_dirs`):** One absolute path per line, scanned **read-only** alongside `downloads_dir`. Archives discovered on mounted shares are tagged `path_role: "mounted_share"` and `deletable: false` — the console never uploads to or deletes from mounted shares.
- **Storage Budget Cap (`max_storage_mib`):** Drives the *Storage & Disk* radial gauge and enforces storage caps (`HTTP 507`) on new mesh pulls (`0` = unlimited).
- **Persistence:** Changes persist atomically to `<state_dir>/storage_config.json` and trigger an immediate rescan.

### Security Guards

- Only absolute paths are accepted; relative paths and `..` traversal segments return `HTTP 422`.
- Sensitive system roots (`/`, `/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/root`, `/var/run`, `/run`, `/System`, `/Library`, `/private/etc`) are blocked.
- Filenames uploaded or deleted through the console must be single basenames (no `/`, `\`, `..`, control characters, leading `.`, or `personal_tracks*`) with an allowlisted extension: `.zim`, `.zim.idx`, `.mbtiles`, `.kmz`, `.zip`, `.gguf`, `.pdf`.

### Mounting NFS & SMB/CIFS Shares (Host or Docker)

Mount network shares at the host OS or Docker Compose volume level so storage credentials never enter the browser:

```yaml
volumes:
  maps_nfs:
    driver_opts:
      type: nfs
      o: addr=nas.example.local,ro,nolock,soft
      device: ":/export/offline-maps"
  maps_smb:
    driver_opts:
      type: cifs
      o: "username=reader,ro,vers=3.0"
      device: "//nas.example.local/maps"

services:
  nosignalmesh-node:
    volumes:
      - ./downloads:/srv/downloads
      - ./mesh-state:/srv/mesh-state
      - maps_nfs:/mnt/nfs-maps:ro
```

Then add `/mnt/nfs-maps` under **Additional Mounted Share Paths** in `/mesh/` and save.

---

## 4. NoSignalMesh Console (`/mesh/`) Field Reference

The operator console (`site/mesh/`) runs **100% air-gapped** (zero external CDNs, fonts, or chart libraries). Every section includes inline `?` help tooltips (hover, keyboard focus, or tap on mobile).

1. **Top Status Strip:** Displays copyable 32-byte `Local NodeId`, active `RelayMode` and `NetworkMode` pills, `/nosignalmesh/bwprobe/1` lock indicator, active schedule window, last sync timestamp, and `5s` auto-refresh toggle.
2. **Primary Mesh Telemetry:**
   - **6 KPI Cards:** Data Shared (WAN vs. LAN-Exempt), Rate Caps (Global / LEDBAT effective), Rolling WAN Quotas, Active Schedule Window, Storage Consumed, and Connected Peers / `P0`–`P2` queue depth.
   - **3 Pure-SVG Radial Gauges:** *WAN Quota Peak*, *Storage & Disk* (`0.1%` sub-1% precision), and *Swarm & Seed-Gate* (average verified seeders vs. saturation cutoff, or connected peer ratio when standby).
   - **Network Transfer Activity Chart:** Dual-series SVG area/line chart reading `GET /api/mesh/timeseries` from embedded `redb` RRD rollups (`1m · 24h` = max `1,440` rows, `1h · 90d` = max `2,160` rows, `1d · All`). Hover any bucket for exact Upload, Download, and LAN-exempt bytes.
   - **Storage Composition Donut:** Segmented SVG ring grouping tracked bytes by pack category (`Terrain`, `Streets`, `Boundaries`, `Imagery`, `Trails`, `Marine`, `Slicer Cache`, `Node State`, `Other`).
   - **Quota Meters & LEDBAT Readout:** Daily/monthly upload & download progress bars, WAN/LAN split bar, `P0`/`P1`/`P2` queue lanes, and passive RTT (`p50`/`p95`), rolling `base_rtt_ms`, queuing-delay delta (`rtt_ms - base_rtt_ms`), and AIMD backoff readout.
3. **Runtime Control Workbench (`#controls-section`):**
   - **Rate Limits & LEDBAT:** Global and per-peer caps (`KiB/s`, `per_peer <= global`), LEDBAT target queuing-delay delta (`target_rtt_ms`, `10–5000 ms`), and AIMD backoff factor (`(0.0, 1.0)`).
   - **Rolling WAN Quotas:** Daily (`MiB`, UTC day) and monthly (`GiB`, calendar month, `monthly * 1024 >= daily`) limits plus counter reset toggles.
   - **Transport Policy & Probe Lock:** `relay_mode`, `network_mode`, `lan_mdns_exempt`, and `/nosignalmesh/bwprobe/1` lock + manual run button.
   - **Storage Location & Mounted Shares:** Primary directory, *Create if missing*, budget cap, read-only share paths, live per-path probe status, and mount snippet.
   - **Time-of-Day Bandwidth Schedules:** IANA timezone windows (`off_peak`, `peak`, `paused`) supporting overnight wrap-around (`22:00–06:00`) with same-day overlap rejection (`HTTP 422`).
4. **ZIM Pack Tool & Archive Inventory (`#inventory-section`):**
   - **Upload Local Packs:** Drag-and-drop or multi-file picker streaming raw bytes via `POST /api/mesh/files/upload` with per-file progress bars and optional overwrite toggle.
   - **Pull Ticket / Catalog:** Paste a `nosignalmesh://` (or legacy `openmapzim://` / `iroh://`) ticket URI or signed bootstrap catalog JSON to start a verified swarm download.
   - **Scan Mounted Shares:** Re-indexes files copied outside the browser into primary downloads or read-only SMB/NFS shares.
   - **Archive Table:** Instant search + category filter pills, `.zim.idx` tile count, truncated copyable 32-byte BLAKE3 root, **Verify Chunks** (non-blocking re-hash), inline **Inspect** drawer, **QR** modal, **Copy Ticket**, and 2-click inline **Delete** (arms `Confirm Delete` for 5 seconds; disabled on read-only mounted shares).
5. **Peers, Transfer Queue & Swarm Telemetry:** Live peer list with `WAN Exempt` tags, `P0`/`P1`/`P2` queues, origin upload ratio (target `~1.00×`), Endgame hedged racing with per-piece `AbortHandle` cancellation (`QUIC STOP_SENDING` on losing sibling streams once the first verified piece lands, minimizing `endgame_duplicate_bytes`), piece rarity distribution, peer backoff scores, and active sync jobs. *(Desktop/server nodes run multi-peer striped swarming; mobile clients deliberately use sequential single-peer failover for battery and thermal discipline.)*
6. **Proof-of-Seeding R2 Seed-Gate:** Live status of cold-start leasing (`nosignalmesh-seed`), presign TTL (`<= 900 s`), saturation cutoff, `GET /metrics` availability, and Archive.org mirror readiness. Enforces zero-IP signed catalogs & no public DHT broadcast and never exposes R2 URLs, credentials, or peer IP literals in catalogs/tickets *(direct QUIC peers still exchange packet-layer IPs during P2P transfers)*.

### QR Code Sharing (Node Pairing, Blob Tickets & NoSignalDrop Mission QR)

Both the console and HTTP API generate crisp, **100% offline** ISO/IEC 18004 QR SVGs (Byte mode, ECC Level L, Versions 1–15) with zero external libraries:

- **Local Node Pairing QR:** Click **QR** next to `Local NodeId` in the top status strip to encode `nosignalmesh://node/<endpoint_id>` (plus `?relay=...` when a custom relay is configured).
- **Per-Archive QR Modal:** Click **QR** on any inventory row to toggle between:
  - **Mesh Blob Ticket (`mode=blob`):** Full peer-verified download ticket URI including endpoint ID, BLAKE3 root, size, filename, and optional relay/ALPN.
  - **NoSignalDrop Mission QR (`mode=mission`):** Compact `nosignalmaps://m?v=1&d=<base64url>` payload carrying the short blob ticket, truncated title (`<= 48` chars), bounds, and project tag.
- **Actions & Standalone Endpoints:** Copy the URI or download the SVG straight from the modal, or fetch directly via `GET /api/mesh/qr?format=svg|json&size=240` and `GET /api/mesh/files/{filename}/qr?mode=blob|mission&format=svg|json&size=240`.

---

## 5. Bandwidth Controls, Quotas & Probe Safety

- **LAN/mDNS Exemption:** When behind a reverse proxy, `effective_ip` inspects `X-Real-IP` / `X-Forwarded-For` from trusted loopback/RFC1918 proxy addresses so external WAN clients cannot spoof `X-NoSignal-Transport: lan_mdns`.
- **`/nosignalmesh/bwprobe/1` Strict Lock:** Active throughput probing is capped at `<= 3.0 s` and `<= 8 MiB` and returns **`HTTP 409 Conflict`** whenever `relay_mode == "disabled"` OR `network_mode` is `airgapped`, `lan_mdns`, or `metered`.
- **Priority Preemption:** `P0` (safety alerts, revocations, tombstones) always preempts `P1` (interactive `.zim.idx` partial pulls) and `P2` (background full-archive seeding).
- **LEDBAT Delay-Delta Queuing Backoff (`LedbatState`):** Passively monitors QUIC peer RTT against a rolling minimum baseline (`base_rtt_ms`) and computes queuing delay delta (`queuing_delay_ms = max(0, rtt_ms - base_rtt_ms)`), avoiding false throttling on steady high-latency transoceanic links. When queuing delay exceeds `target_rtt_ms`, AIMD scales down multiplicatively by `backoff_factor` and recovers additively once queuing delay settles:
  - **Capped mode (`configured_kib_s > 0`):** Scales the configured WAN cap by `aimd_scale` (with a `0.10` floor).
  - **Uncapped mode (`configured_kib_s == 0`, default):** Remains unlimited when uncongested; when queuing backoff activates with observed upload throughput `> 0`, derives a temporary dynamic pacing ceiling (`observed_upload_kib_s * aimd_scale`) and releases cleanly back to unlimited (`0`) once queuing delay recovers.

---

## 6. Proof-of-Seeding R2 Seed-Gate & 3-Tier Waterfall

To avoid cold-start swarm starvation while protecting private object storage from freeloading:

1. **Tier 1 — Iroh Swarm:** Clients always prefer verified peer-to-peer `16 KiB` BAO chunk groups from other mesh nodes.
2. **Tier 2 — Private R2 Seed-Gate (`nosignalmesh-seed`):** Temporary cold-start origin gated by Ed25519 caller authentication, replay/skew protection (`<= 60 s`), `internet_mesh` + `relay_mode: default` enforcement (`403 metered_not_allowed` for metered/mobile clients), live `/nosignalmesh/bao-range/1` Proof-of-Seeding audit (`< 5 s`), short-lived single-object SigV4 URLs (`X-Amz-Expires <= 900`), and automatic shutoff (`403 swarm_healthy`) once `10` verified seeders are online.
3. **Tier 3 — Archive.org Fallback:** Long-term public mirror items (`< 70 GB` waves) sharing the exact same `.bitfield` and 32-byte BLAKE3 root for zero re-downloads across waterfall transitions. Publish sibling `<root>.outboard` files alongside `.zim` objects on R2 and Archive.org WebSeeds to preserve `16 KiB` streaming cryptographic verification parity with P2P.

> **Operational Verification Note:** Runtime Seed-Gate code (`SG-01`–`SG-13`), 3-site mesh runners, and automated NoSignalDrop gates (`FMD-V01`–`FMD-V13`) are verified offline; live production R2 bucket cutover & Archive.org waves (`SG-14`), live 3-site public-WAN soak (`T1`–`T10`), and physical-device Airplane Mode drill (`FMD-V14`) remain pending live operational verification until archived run evidence lands.

Operator secret environment variable names (values stored outside git): `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_R2_ACCESS_KEY_ID`, `CLOUDFLARE_R2_SECRET_ACCESS_KEY`, optional `OPENMAPZIM_SEED_TOKEN`.

---

## 7. BYO Personal Cloud `.zim.idx` Range Slicing

Users without a self-hosted server can extract compact regional or Bullseye `.zim` slices straight from personal cloud storage over `HTTP 206 Partial Content` via `/api/remote/*`:

- **S3-Compatible (`S3`, Backblaze B2, Cloudflare R2, MinIO, Wasabi):** Presigned `GET` URLs or SigV4 headers (`UNSIGNED-PAYLOAD`).
- **Personal Google Drive:** Strictly non-restricted `drive.file` scope + Google Picker (rejects `drive.readonly` / `drive`) with free-tier storage quota warnings.
- **Personal OneDrive:** Two-step Microsoft Graph lookup (`@microsoft.graph.downloadUrl`) followed by direct CDN `Range` requests with automatic single-retry refresh on `401`/`403`.

The Rust reader enforces strict redirect origin checks (stripping `Authorization` / `x-amz-*` cross-origin), fails closed if a server returns `200 OK` instead of `206`, caps `.zim.idx` reads at `64 MiB`, coalesces nearby tile spans (`64 KiB` gap / `4 MiB` max span), and writes valid OpenZIM 6.2 archives readable by `libzim`.

---

## 8. Opt-In Seeder Leaderboard & Claiming

Leaderboard reporting is **strictly OFF by default** (`leaderboard_opt_in = false`) and emits zero outbound packets in `airgapped`, `lan_mdns`, `metered`, or `relay_mode: disabled`.

- Opt-in nodes generate an isolated Ed25519 keypair (`<state_dir>/leaderboard_key.json`) unlinkable to the live Iroh `EndpointId`, displaying an anonymous BLAKE3 callsign by default.
- Only co-signed `140 B` `NSR1` receipts returned by downloaders after verifying `16 KiB`-aligned BAO chunks count toward rankings (self-reported upload bytes never count).
- Bind a public handle (`[A-Za-z0-9_-]{3,32}`) locally without creating accounts:

```bash
nosignalmesh-node claim-sign <nonce> --handle "trail_relay" --state-dir /srv/mesh-state --json
```

---

## 9. Prometheus `/metrics` & Grafana Dashboard

`GET /metrics` exposes standard OpenMetrics counters and gauges (`nosignalmesh_*`) ready for Prometheus, VictoriaMetrics (`vmagent`), Vector, or OpenObserve scraping. Import [`deploy/monitoring/nosignalmesh-dashboard.json`](../deploy/monitoring/nosignalmesh-dashboard.json) into Grafana for pre-built throughput, quota, LEDBAT, and Seed-Gate panels.

```yaml
scrape_configs:
  - job_name: nosignalmesh
    scrape_interval: 15s
    static_configs:
      - targets: ["nosignalmesh-node:8094"]
```

---

## 10. CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--listen` | `OPENMAPZIM_IROH_LISTEN` | `127.0.0.1:8094` | HTTP API & `/metrics` bind address |
| `--quic-bind` | `OPENMAPZIM_QUIC_BIND` | ephemeral | UDP port for Iroh QUIC swarm |
| `--state-dir` | `OPENMAPZIM_STATE_DIR` | `./mesh-state` | Keys, config, `metrics.redb`, `storage_config.json` |
| `--blobs-dir` | `OPENMAPZIM_BLOBS_DIR` | `<state-dir>/blobs` | BAO `.data` / `.outboard` / `.bitfield` store |
| `--downloads-dir` | `OPENMAPZIM_DOWNLOADS_DIR` | unset | Primary writable pack directory |
| `--cache-dir` | `NOSIGNAL_CACHE_DIR` / `OPENMAPZIM_CACHE_DIR` | unset | Optional slicer cache directory (read-only stat) |
| `--relay-mode` | `OPENMAPZIM_RELAY_MODE` | `disabled` | `disabled` or `default` |
| `--network-mode` | `OPENMAPZIM_NETWORK_MODE` | `lan_mdns` | `airgapped`, `lan_mdns`, `metered`, or `internet_mesh` |
| `--custom-relay-url` | `OPENMAPZIM_CUSTOM_RELAY_URL` | unset | Optional self-hosted relay URL |
| `--custom-relay-token` | `OPENMAPZIM_CUSTOM_RELAY_TOKEN` | unset | Optional bearer token for private relay |
| `--custom-alpn` | `OPENMAPZIM_CUSTOM_ALPN` | unset | Optional custom QUIC ALPN override |
| `--strip-private-addrs` | `OPENMAPZIM_STRIP_PRIVATE_ADDRS` | `false` | Omit private RFC1918 addresses from advertised tickets |
| `--max-storage-mib` | `OPENMAPZIM_MAX_STORAGE_MIB` | `0` | Storage budget cap in MiB (`0` = unlimited) |
| `--site-name` | `NOSIGNAL_SITE_NAME` / `OPENMAPZIM_SITE_NAME` | `local` | Operator display label for this node |
| `--leaderboard-opt-in` | `NOSIGNAL_LEADERBOARD_OPT_IN` | `false` | Opt in to co-signed receipt leaderboard reporting |
| — | `NOSIGNAL_ADMIN_INIT_PASSWORD` | random 18-char | Optional initial `admin` bootstrap password (`>= 8` chars) on first boot |
| `--auth-disabled` | `NOSIGNAL_AUTH_DISABLED` | `false` | Disable operator console authentication (local dev only) |

Subcommand:

```bash
nosignalmesh-node claim-sign <nonce> [--handle <name>] [--state-dir <dir>] [--json]
```

---

## 11. Troubleshooting Runbook

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| **`HTTP 409 BWPROBE_FORBIDDEN_IN_MODE`** | `bwprobe` enabled or run while `relay_mode: disabled` or mode is `airgapped`/`lan_mdns`/`metered`. | Switch to `relay_mode: default` + `network_mode: internet_mesh` first (only if WAN probing is intended). |
| **`HTTP 403 STORAGE_READ_ONLY` / `READ_ONLY_SHARE`** | Primary downloads folder is read-only or file resides on a mounted share. | Fix host bind-mount permissions for `downloads_dir`; manage mounted share files on the NAS directly. |
| **`HTTP 409 FILE_EXISTS` on upload** | File with matching basename already exists. | Enable *Overwrite existing files* or pass `?overwrite=1`. |
| **`HTTP 429 QUOTA_EXHAUSTED`** | Rolling daily or monthly WAN quota reached. | Wait for UTC rollover, raise limit, or reset counters in *Rolling WAN Quotas*. |
| **`HTTP 507 ENOSPC` / `STORAGE_BUDGET_EXCEEDED`** | Disk full or `max_storage_mib` reached. | Delete unused packs in primary downloads or raise volume / budget cap. |
| **No `.zim.idx` badge in Inventory** | Companion `<name>.zim.idx` sidecar missing beside the `.zim`. | Upload or copy the matching `.zim.idx` file and click *Rescan Archives*. |
| **Peers cannot connect over WAN** | UDP QUIC port blocked or `relay_mode` set to `disabled`. | Open/forward UDP `11204` or set `relay_mode: default` (or configure `--custom-relay-url`). |
| **Empty throughput chart** | No transfers flushed to `redb` yet for the selected window. | Switch between `1m · 24h`, `1h · 90d`, and `1d · All`, or wait for the `10–15 s` metrics flush interval. |
