# NoSignalMesh (`nosignalmesh-node`)

**NoSignalMesh** ([nosignalmesh.org](https://nosignalmesh.org), [github.com/nosignal-org/nosignalmesh](https://github.com/nosignal-org/nosignalmesh)) is a zero-dependency, single-binary Rust peer-to-peer node for distributing, verifying, seeding, and locally serving offline OpenZIM (`.zim` + `.zim.idx`) map and knowledge packs over **Iroh QUIC**, **16 KiB BLAKE3/BAO**, and local **HTTP `206` Range** / mDNS LAN discovery.

Paired with [NoSignalMaps](https://github.com/nosignal-org/nosignalmaps), `nosignalmesh-node` runs on macOS, Linux (x86_64, ARM64, ARMv7 static musl), Raspberry Pi, Windows, and Docker — and includes both an embedded local operator console (`/mesh/`) and native `/content/<archive_id>/` offline browser viewing.

## Quickstart (v0.1.0)

Download the prebuilt binary for your platform from [Releases](https://github.com/nosignal-org/nosignalmesh/releases/tag/v0.1.0) and verify its SHA-256 checksum, or build from source:

```bash
# Run with default local data directory (auto-opens http://127.0.0.1:8094/mesh/)
./nosignalmesh-node --zim-dir ~/zims --state-dir ~/.nosignalmesh

# Print CLI help & flags
./nosignalmesh-node --help

# Run prebuilt multi-arch Docker image from GHCR (amd64 / arm64 / armv7)
docker compose -f deploy/seeder-node/docker-compose.single.yml up -d

# Or build the container locally in ~3s from the latest static-musl release binary
docker build -t nosignalmesh-node:local .

# Build binary directly from source (requires Rust 1.85+)
cargo build --release --manifest-path rust/openmapzim-iroh/Cargo.toml --bin nosignalmesh-node
```

Once running:

1. Open **`http://127.0.0.1:8094/mesh/`** in your browser.
2. Pull `openmapzim_viewer.zim`, `openmapzim_world_base.zim`, and your state or `z16–z17` 1m UHD terrain / marine packs.
3. Click **Open Offline Map** to launch the 100% air-gapped 3D MapLibre viewer directly from `/content/openmapzim_viewer/index.html`.
4. To share packs with phones over local camp Wi-Fi, expose the read-only drop plane with `--drop-listen 0.0.0.0:8095` (advertised automatically over `_nosignalmesh._tcp.local.` mDNS).

## Repository Layout

- `rust/openmapzim-iroh/` — Rust `nosignalmesh-node` binary, Iroh QUIC/BAO swarm engine, pure-Rust OpenZIM reader (`/content/`, `/zim/`, `/ui/`), mDNS broadcaster, NoSignalDrop, and UniFFI mobile bindings.
- `apps/nosignalmesh-ui/` — React/TypeScript source for the embedded zero-CDN operator console (`rust/openmapzim-iroh/assets/webui.html`).
- `Dockerfile` / `deploy/Dockerfile.nosignalmesh` — Fast multi-arch Dockerfile packaging prebuilt static-musl `nosignalmesh-node` release binaries (`BINARY_SOURCE=release|local|source`).
- `deploy/seeder-node/` — Docker Compose deployment stack for always-on seeders and home servers (`docker-compose.single.yml` pulls `ghcr.io/nosignal-org/nosignalmesh-node`; add `docker-compose.build.yml` to build locally).
- `docs/` — [Desktop Quickstart](docs/DESKTOP_QUICKSTART.md), [Operator & Self-Hosting Guide](docs/NOSIGNALMESH_GUIDE.md), and [HTTP & QUIC API Reference](docs/NOSIGNALMESH_API_REFERENCE.md).

## Running Tests

```bash
cargo test --manifest-path rust/openmapzim-iroh/Cargo.toml -- --test-threads=4
```

## Licensing & Notices

Dual-licensed under **`MIT OR Apache-2.0`** — see [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [NOTICE](NOTICE), and [TRADEMARKS.md](TRADEMARKS.md).
