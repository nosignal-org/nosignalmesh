# Contributing to NoSignalMaps & NoSignalMesh

Thank you for helping build open-source, air-gapped offline 3D terrain mapping and peer-to-peer map distribution.

## Repository Layout

- `terrazim/` — Python Forge CLI (`nosignalmaps-forge`, legacy alias `terrazim`) for building Terrain-RGB `.zim` + `.zim.idx` archives (including 1m bare-earth LiDAR UHD overlays, global basemaps, trails, boundaries, POIs, landcover, and HamZIM packs).
- `viewer/` — Air-gapped `< 1.5 MB` MapLibre GL v5 3D WebGL viewer (`openmapzim_viewer.zim`), `< 2.0 MB` 2D Topo UI (`nosignal_ui_topo.zim`), and `< 2.0 MB` HAM-UI (`nosignal_ui_ham.zim`).
- `rust/openmapzim-iroh/` — Consolidated Rust `nosignalmesh-node` P2P seeder, NoSignalDrop, and HTTP range/control plane (`MIT OR Apache-2.0`).
- `apps/mobile-companion/` — Capacitor iOS & Android companion app (`Apache-2.0`).
- `plugins/atak-terrazim/` — Android ATAK 5.3 plugin (`GPL-3.0-or-later`).
- `docs/` — Architecture, pack specifications, and user guides.

## Local Development Setup

```bash
# Python Forge & test suite
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v

# Air-gapped WebGL Viewer (3D Core, 2D Topo, HAM-UI)
cd viewer
npm ci
npm run typecheck
npm run build
npm run build:topo
npm run build:ham
```

## Required Quality & Hygiene Gates

Before opening a pull request, please verify:

1. **Zero external network requests in viewers:** `viewer/dist/`, `viewer/dist-topo/`, and `viewer/dist-ham/` must remain 100% air-gapped and within their OpenZIM size budgets (`< 1.5 MB` core viewer, `< 2.0 MB` UI profile packs).
2. **Strict data-license isolation:** Never mix Share-Alike (ODbL 1.0 / CC-BY-NC-SA 4.0) data into Public Domain federal archives, and never upsample 10m/30m DEMs into `z16–z17` 1m UHD terrain packs.
3. **Public release hygiene:** Run `pytest tests/test_public_repo_hygiene.py -v` and ensure zero secrets, credentials, personal paths, or internal hostnames are introduced.
4. **Tests pass:** Run targeted `pytest` suites (e.g., `pytest tests/test_uhd_lidar_cloud_tdd.py tests/test_public_repo_hygiene.py -v`) and viewer typecheck/build.

## Licensing & Attribution

By contributing, you agree that your contributions are licensed under the license of the component you modify (see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- Root Forge & ATAK plugin: `GPL-3.0-or-later`
- Rust `nosignalmesh-node` crate (`rust/openmapzim-iroh/`): `MIT OR Apache-2.0`
- WebGL Viewers, Mobile Companion & Leaderboard Worker: `Apache-2.0`

## Security Reporting

Please report security vulnerabilities responsibly per the organization security policy at <https://github.com/nosignal-org/.github/blob/main/SECURITY.md>.
