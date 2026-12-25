# Getting Started with NoSignalMaps & NoSignalMesh (3-Minute Quickstart)

Choose your path below — every component runs **100% air-gapped offline** with zero accounts, zero subscriptions, and cryptographic BLAKE3 / Ed25519 verification on every map pack.

- [Path 1: iOS & Android Mobile App (2 min)](#path-1-ios--android-mobile-app-2-min)
- [Path 2: Raspberry Pi / Linux `nosignalmesh-node` (3 min)](#path-2-raspberry-pi--linux-nosignalmesh-node-3-min)
- [Path 3: Native Desktop App & Standalone Kiwix UI ZIMs](#path-3-native-desktop-app--standalone-kiwix-ui-zims)

---

## Path 1: iOS & Android Mobile App (2 min)

### 1. Install the App

- **iOS (TestFlight Public Beta):** Join at [`testflight.apple.com/join/SrJZzKQy`](https://testflight.apple.com/join/SrJZzKQy) (ships with the built-in Global World Base Map ready on cold launch).
- **Android (Signed Release APK — ARM64, zero Play Services):** Download from [`github.com/nosignal-org/nosignalmaps/releases/tag/v0.1.0`](https://github.com/nosignal-org/nosignalmaps/releases/tag/v0.1.0) and verify `SHA256SUMS.txt`:
  - `nosignal-android-arm64-v8a-with-basemap-v0.1.0.apk` *(recommended — bundles the offline world basemap)*
  - `nosignal-android-arm64-v8a-standard-v0.1.0.apk` *(compact installer)*

### 2. Pick Only the Layers & Area You Need in Layer Store

Open **Maps → Layer Store** to pick a ready-made preset (**Backcountry Hiker**, **TrailRig Overland**, **HAM RF**, **Marine**, **SAR / ATAK**) or mix any of the **20 modular layers** (`3D Terrain`, `1m LiDAR UHD`, `OSM Streets & Waterways`, `Turn-by-Turn Routing`, `Overture Addresses`, `Trails & MVUM`, `Satellite Imagery`, `Marine Bathymetry`, `Ham Repeaters`, `POIs & Wikivoyage`). Use **PACE Rings** or **Draw Polygon** to slice just your mission area via `.zim.idx` HTTP `206` Range requests — up to 98% smaller than full state downloads.

<p align="center">
  <img src="images/quickstart/01-mobile-layer-store.webp" alt="NoSignalMaps Mobile 20-layer Layer Store with presets and PACE area slicing" width="320" />
</p>

### 3. Explore 3D LiDAR Terrain & Offline Turn-by-Turn Drive Mode

- **3D Topo, Contours & Streets:** Tap the **3D** pill on the right rail to tilt into bare-earth 1m LiDAR relief with live contour lines, trails, and OSM streets/waterways stacked cleanly above terrain or satellite imagery. Tap **Tools** for Fresnel RF Line-of-Sight, 360° Viewshed, and offline A* route planning.
- **Turn-by-Turn Drive Mode:** Switch the top Mode dropdown to **Drive** (or tap the right-rail **Drive** button). Search 3,300+ offline US cities, parks, ZIPs, mounted POIs/trails, and downloaded state **Addresses** / **Routing** packs — or toggle **POIs** and **Tours** right above the bottom dock.

<p align="center">
  <img src="images/quickstart/02-mobile-3d-topo-streets.webp" alt="NoSignalMaps Mobile 3D LiDAR terrain with contours and OSM streets/waterways in Zion" width="300" />
  &nbsp;&nbsp;
  <img src="images/quickstart/03-mobile-drive-mode.webp" alt="NoSignalMaps Mobile Drive Mode with live search suggestions and POIs/Tours above bottom dock" width="300" />
</p>

---

## Path 2: Raspberry Pi / Linux `nosignalmesh-node` (3 min)

Turn any Raspberry Pi 3/4/5, Linux laptop, or homelab box into a self-contained **offline map server + P2P community seeder** with a single static binary (zero Python, zero Docker, zero Kiwix required).

### 1. Download & Verify the Static Binary

```bash
# Raspberry Pi 4/5 or ARM64 Linux (substitute x86_64-unknown-linux-musl or armv7-unknown-linux-musleabihf)
ARCH="aarch64-unknown-linux-musl"
curl -fSLO "https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/nosignalmesh-node-v0.1.0-${ARCH}.tar.gz"
curl -fSLO "https://github.com/nosignal-org/nosignalmesh/releases/download/v0.1.0/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf "nosignalmesh-node-v0.1.0-${ARCH}.tar.gz"
chmod +x ./nosignalmesh-node
./nosignalmesh-node --version
```

### 2. Start the Node (Zero Config, Zero Secrets)

```bash
# Local-only loopback console on http://127.0.0.1:8094/mesh/
./nosignalmesh-node --zim-dir ~/maps --no-open

# Or expose the operator console + LAN drop plane to phones/tablets on your camp Wi-Fi:
./nosignalmesh-node \
  --zim-dir ~/maps \
  --listen 0.0.0.0:8094 \
  --drop-listen 0.0.0.0:8095 \
  --site-name "field-kit-pi5" \
  --no-open
```

> **Security Note:** Binding `127.0.0.1:8094` uses `localhost_trusted` mode with zero password prompt. Binding `0.0.0.0:8094` automatically enforces PBKDF2 admin authentication and prints a one-time first-boot password to stdout.

### 3. Pull Starter Packs & Open the Browser Map Viewer

Open **`http://<pi-ip>:8094/mesh/`** in any browser on your LAN:

1. The node automatically verifies the Ed25519-signed bootstrap catalog (`655+` packs) over HTTPS/DoH with zero env vars.
2. Choose a bundle under **Guided Downloads** (*World Basemap Only*, *Single Home State*, *Regional Outdoors*, or *Coastal Mariner*), verify free drive space via native `statvfs`, and click **Start Downloading & Seeding**.
3. Packs stream concurrently via **HTTPS Range WebSeed (`packs.nosignalmaps.com`) + Iroh QUIC P2P**, verified byte-for-byte with 16 KiB BLAKE3, alongside `.zim.idx` spatial indices for mobile range slicing — and mount immediately into `/api/catalog.json` with zero restart.
4. Click **Open Offline Map** to launch the air-gapped 3D viewer right from the Pi at `http://<pi-ip>:8094/content/openmapzim_viewer/index.html`, or point the NoSignalMaps Mobile app at `http://<pi-ip>:8095` over local Wi-Fi (auto-discovered via mDNS).

<p align="center">
  <img src="images/quickstart/05-mesh-console-rpi.webp" alt="NoSignalMesh Web Console on Raspberry Pi showing Guided Downloads, local offline map viewer, and statvfs storage guard" width="760" />
</p>

> Prefer Docker? Run `docker compose -f deploy/seeder-node/docker-compose.single.yml up -d` using `ghcr.io/nosignal-org/nosignalmesh-node:v0.1.0` (`linux/amd64`, `linux/arm64`, `linux/arm/v7`). See [`NOSIGNALMESH_GUIDE.md`](NOSIGNALMESH_GUIDE.md) for systemd units, bandwidth caps, and air-gapped relay modes.

---

## Path 3: Native Desktop App & Standalone Kiwix UI ZIMs

### Native Desktop App (macOS, Windows, Linux — Tauri v2)

Download the native installer from [`github.com/nosignal-org/nosignalmaps/releases/tag/v0.1.0`](https://github.com/nosignal-org/nosignalmaps/releases/tag/v0.1.0):

- **macOS (Apple Silicon & Intel Universal):** `NoSignalMaps_0.1.0_universal.dmg`
- **Windows (x64):** `NoSignalMaps_0.1.0_x64_en-US.msi` or `NoSignalMaps_0.1.0_x64-setup.exe`
- **Linux (x64):** `NoSignalMaps_0.1.0_amd64.AppImage` or `NoSignalMaps_0.1.0_amd64.deb`

The desktop app bundles `nosignalmesh-node` automatically as a local loopback sidecar — open it, pick your offline map packs, and launch the full 3D LiDAR & tactical workbench with live NOAA solar cast shadows, slope passability, Fresnel RF LOS, 360° Viewshed, A* routing, and local-first Ed25519-signed FieldNotes.

<p align="center">
  <img src="images/quickstart/04-desktop-3d-tactical.webp" alt="NoSignalMaps Desktop 3D 1m LiDAR viewer in Yosemite with hydrography, trails, solar geometry, and MGRS telemetry" width="760" />
</p>

### Standalone Kiwix UI ZIMs (`kiwix-serve` / Kiwix Desktop / Kiwix Mobile)

Every NoSignalMaps interface is also compiled into a tiny, zero-external-request OpenZIM archive (`< 400 KB`) that mounts alongside any map data ZIMs in standard Kiwix:

| UI ZIM | Purpose |
| --- | --- |
| `openmapzim_viewer.zim` | Full 3D 1m LiDAR Terrain, Solar Shadows, Slope, LOS, Viewshed & A* Workbench |
| `nosignal_ui_drive.zim` | Automotive Turn-by-Turn Navigation (`SZCI v3`), Overture Addresses, POIs & Guided Tours |
| `nosignal_ui_topo.zim` | Minimalist 2D Backcountry Topo Field Sheet & Contours |
| `nosignal_ui_ham.zim` | Amateur Radio RF Workbench (Repeaters, Fresnel LOS, Band Tools) |

---

## Next Steps

- [Desktop Binary Quickstart (`nosignalmesh-node`)](DESKTOP_QUICKSTART.md)
- [NoSignalMesh Operator & Self-Hosting Guide](NOSIGNALMESH_GUIDE.md)
- [UHD 1m LiDAR User & App Layering Guide](UHD_LIDAR_USER_AND_APP_GUIDE.md)
- [Live Browser Demo (Yosemite 1m LiDAR)](https://nosignalmaps.com/demo.html)
