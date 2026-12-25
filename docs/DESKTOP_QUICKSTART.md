# NoSignalMaps & NoSignalMesh Desktop Quickstart (macOS, Linux, Windows)

Run a single zero-dependency `nosignalmesh-node` binary on **macOS**, **Linux**, or **Windows** to download offline map `.zim` packs over P2P, seed to the community mesh, and **view interactive 3D/2D offline maps directly in your local browser** — with zero Python, zero Docker, and zero Kiwix installation required.

---

## 1. Download & Verify the Standalone Binary

Download the release archive for your OS and architecture from:

- **GitHub Releases:** `https://github.com/nosignal-org/nosignalmesh/releases/tag/v0.1.0`
- **Checksums:** `SHA256SUMS.txt` and `release-manifest.json` are published alongside every release.

### macOS (Apple Silicon & Intel)

```bash
# Apple Silicon (M1–M5) — or substitute universal-apple-darwin / x86_64-apple-darwin
curl -fSLO https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/nosignalmesh-node-v0.1.0-aarch64-apple-darwin.tar.gz
curl -fSLO https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
tar -xzf nosignalmesh-node-v0.1.0-aarch64-apple-darwin.tar.gz
./nosignalmesh-node --version
```

> **macOS Gatekeeper Note:** Release `v0.1.0` binaries are ad-hoc signed (not Apple Developer ID notarized). If macOS displays a quarantine warning on first launch, either right-click `Launch-NoSignalMesh.command` → **Open**, or run once inside the unpacked folder:
>
> ```bash
> xattr -dr com.apple.quarantine ./nosignalmesh-node ./Launch-NoSignalMesh.command
> ```

### Linux (x86_64, ARM64 / Raspberry Pi 4–5, ARMv7 / Raspberry Pi 2–3)

All Linux builds are 100% static musl binaries with embedded Mozilla TLS roots (`webpki-roots`) and native `statvfs` disk checks (zero glibc, zero `df`, zero host CA bundle required).

```bash
# x86_64 — or substitute aarch64-unknown-linux-musl / armv7-unknown-linux-musleabihf
curl -fSLO https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/nosignalmesh-node-v0.1.0-x86_64-unknown-linux-musl.tar.gz
curl -fSLO https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf nosignalmesh-node-v0.1.0-x86_64-unknown-linux-musl.tar.gz
chmod +x ./nosignalmesh-node
./nosignalmesh-node --version
```

### Windows (x86_64 & ARM64)

```powershell
# PowerShell — or substitute aarch64-pc-windows-gnullvm.zip
Invoke-WebRequest -Uri "https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/nosignalmesh-node-v0.1.0-x86_64-pc-windows-gnu.zip" -OutFile "nosignalmesh-node.zip"
Expand-Archive -Path "nosignalmesh-node.zip" -DestinationPath .\nosignalmesh-node -Force
.\nosignalmesh-node\nosignalmesh-node.exe --version
```

> **Windows SmartScreen Note:** Release `v0.1.0` `.exe` binaries are unsigned. If Windows Defender SmartScreen prompts *"Windows protected your PC"*, verify the SHA-256 hash against `SHA256SUMS.txt` first, then click **More info → Run anyway**.

---

## 2. Launch the Local Console (Zero-Config)

Start the node with default flags (or double-click `Launch-NoSignalMesh.command` on macOS / `Launch-NoSignalMesh.bat` on Windows):

```bash
./nosignalmesh-node
```

On startup, `nosignalmesh-node` automatically:

1. **Binds strictly to loopback (`127.0.0.1:8094`)** with automatic free-port fallback and strict DNS-rebinding `Host` protection (`403 HOST_FORBIDDEN` for non-localhost `Host` headers).
2. **Uses `localhost_trusted` mode on loopback** — no password prompt is needed when browsing from your own machine on `http://127.0.0.1:8094/`. *(Binding `0.0.0.0` or any LAN IP automatically enforces PBKDF2 admin authentication and prints a one-time first-boot password to stdout.)*
3. **Creates OS-native data directories** (override anytime with `--zim-dir` / `--downloads-dir` and `--state-dir`):
   - **macOS:** `~/Library/Application Support/NoSignalMesh/downloads`
   - **Linux:** `$XDG_DATA_HOME/nosignalmesh/downloads` (default `~/.local/share/nosignalmesh/downloads`)
   - **Windows:** `%LOCALAPPDATA%\NoSignalMesh\downloads`
4. **Verifies the Ed25519-signed bootstrap catalog** via `_nosignalmesh.nosignalmaps.com` DoH TXT discovery against the compiled-in publisher public key.
5. **Opens your default browser** to `http://127.0.0.1:8094/`. *(Pass `--no-open` on headless Linux/servers.)*

---

## 3. Download Map Packs & Open the Local Browser Map Viewer

1. In the embedded **NoSignalMesh Console** (`http://127.0.0.1:8094/`), pick a starter bundle under **Guided Downloads**:
   - **World Basemap Only (~14 MB):** Downloads `openmapzim_world_base.zim` + `openmapzim_viewer.zim` for instant offline global orientation.
   - **Single Home State:** Adds your chosen state's terrain/trails alongside the basemap and viewer core.
   - **Optional 1m UHD Terrain (z16–z17) & Marine S-102 UHD:** Open **States & Regions** and click the **`1m UHD Terrain`** or **`Marine S-102 UHD`** filter chip to opt into high-resolution z16–z17 LiDAR/bathymetry overlays (excluded from default starter bundles to protect disk budgets).
2. Confirm the **Pre-Flight Drive Space Guard** (powered by native `statvfs` / `GetDiskFreeSpaceExW`, enforcing a 2 GiB safety reserve and your storage cap) and click **Start Downloading & Seeding**.
3. Once `openmapzim_viewer.zim` finishes downloading (or if you copied `.zim` files manually into your downloads folder), click the prominent **Open Offline Map** button in the top bar!
   - `nosignalmesh-node` natively serves all downloaded `.zim` archives directly from disk via its built-in pure-Rust OpenZIM reader at:
     - **Offline Map Viewer:** `http://127.0.0.1:8094/content/openmapzim_viewer/index.html`
     - **Multi-ZIM Catalog API:** `http://127.0.0.1:8094/api/catalog.json`
     - **Archive Content & UI Routes:** `/content/<archive_id>/*`, `/zim/<archive_id>/*`, `/ui/<archive_id>/*`
   - All downloaded layers (World Basemap, State Terrain, 1m UHD Terrain overlays, Trails, Imagery, Streets, Marine, HAM-UI) composite automatically in one air-gapped WebGL tab — **disconnect Wi-Fi and reload to verify 100% offline operation**.

---

## 4. Syncing Maps to Your Phone or Tablet Over Camp / Home Wi-Fi

To share your laptop's downloaded `.zim` packs to phones or tablets on the same Wi-Fi network **without exposing admin controls on the LAN**, run in hardened **split-listener** mode:

```bash
./nosignalmesh-node \
  --listen 127.0.0.1:8094 \
  --drop-listen 0.0.0.0:8095 \
  --zim-dir ~/NoSignalMaps
```

- **Admin console (`127.0.0.1:8094`):** Remains strictly local to your laptop.
- **Read-only LAN plane (`0.0.0.0:8095`):** Exposes only `/api/catalog.json`, `/content/*`, `/downloads/*` (HTTP 206 streaming), and `/drop*` — and **automatically advertises `_nosignalmesh._tcp.local.` over LAN mDNS-SD** so the NoSignalMaps iOS/Android apps discover your laptop immediately with zero IP typing.
- Alternatively, scan the **Pair Phone QR** in the desktop console to connect via Iroh P2P.

---

## 5. Useful CLI Flags

Run `./nosignalmesh-node --help` to see all options:

| Flag | Purpose |
| :--- | :--- |
| `-h`, `--help` | Print CLI usage and exit `0` |
| `-V`, `--version` | Print binary version and exit `0` |
| `--print-version-json` | Print machine-readable target/version JSON and exit `0` |
| `--zim-dir <path>` / `--downloads-dir <path>` | Directory storing `.zim` and `.zim.idx` archives |
| `--state-dir <path>` | Directory storing keys, policy config, and `metrics.redb` |
| `--listen <host:port>` | HTTP console + viewer bind (default `127.0.0.1:8094`; non-loopback enforces auth) |
| `--drop-listen <host:port>` | Optional read-only LAN drop/catalog/viewer plane with automatic mDNS advertisement |
| `--quickstart` | Apply 50 GB default cap and begin syncing starter packs immediately |
| `--storage-cap-gb <N>` | Storage budget in GiB (`0` = unlimited) |
| `--no-open` | Skip auto-opening the browser on startup |
| `--no-mdns` | Disable LAN mDNS-SD broadcasting |
