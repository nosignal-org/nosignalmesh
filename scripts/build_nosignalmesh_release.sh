#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.cargo/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CRATE_DIR="${REPO_ROOT}/rust/openmapzim-iroh"
OUT_DIR="${REPO_ROOT}/dist/nosignalmesh"
BIN_NAME="nosignalmesh-node"

ALL_TARGETS=(
  "aarch64-apple-darwin"
  "x86_64-apple-darwin"
  "x86_64-unknown-linux-musl"
  "aarch64-unknown-linux-musl"
  "armv7-unknown-linux-musleabihf"
  "x86_64-pc-windows-gnu"
  "aarch64-pc-windows-gnullvm"
)

VERSION=""
SELECTED_TARGETS_CSV=""
INCLUDE_UNIVERSAL=1
SKIP_BUILD=0
CHECK_ONLY=0
TEST_STATUS_FILE=""
FORCE_ZIGBUILD=0
CARGO_LOCKED=1

usage() {
  cat <<'EOF'
Usage: build_nosignalmesh_release.sh [options]

Builds, packages, and checksums standalone NoSignalMesh (nosignalmesh-node)
release archives for the 7-target cross-platform matrix plus the macOS
Universal (arm64 + x86_64) lipo binary.

Options:
  --version <ver>           Release version (default: Cargo.toml package.version)
  --targets <csv>           Comma-separated subset of target triples
  --out-dir <dir>           Output directory (default: dist/nosignalmesh)
  --no-universal            Skip building universal-apple-darwin lipo archive
  --skip-build              Package existing target/ binaries without recompiling
  --no-locked               Omit --locked when invoking cargo (dev only)
  --force-zigbuild          Use cargo-zigbuild even for host/darwin targets
  --test-status-file <path> JSON map of target -> {test_status, verification_notes}
  --check                   Verify toolchain, rustup targets, and exit
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --targets) SELECTED_TARGETS_CSV="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --no-universal) INCLUDE_UNIVERSAL=0; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-locked) CARGO_LOCKED=0; shift ;;
    --force-zigbuild) FORCE_ZIGBUILD=1; shift ;;
    --test-status-file) TEST_STATUS_FILE="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  VERSION="$(python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"^version\s*=\s*\"([^\"]+)\"", text, re.MULTILINE)
print(m.group(1) if m else "0.1.0")
' "${CRATE_DIR}/Cargo.toml")"
fi

if [[ -n "${SELECTED_TARGETS_CSV}" ]]; then
  IFS=',' read -r -a TARGETS <<< "${SELECTED_TARGETS_CSV}"
else
  TARGETS=("${ALL_TARGETS[@]}")
fi

check_env() {
  echo "=== NoSignalMesh Cross-Build Readiness Check ==="
  echo "Crate:          ${CRATE_DIR}"
  echo "Version:        ${VERSION}"
  echo "Output dir:     ${OUT_DIR}"
  echo "rustc:          $(command -v rustc >/dev/null && rustc --version || echo MISSING)"
  echo "cargo:          $(command -v cargo >/dev/null && cargo --version || echo MISSING)"
  echo "zig:            $(command -v zig >/dev/null && zig version || echo MISSING)"
  echo "cargo-zigbuild: $(command -v cargo-zigbuild >/dev/null && cargo-zigbuild --version || echo MISSING)"
  echo "lipo:           $(command -v lipo >/dev/null && command -v lipo || echo MISSING)"
  echo "codesign:       $(command -v codesign >/dev/null && command -v codesign || echo MISSING)"
  echo "zip:            $(command -v zip >/dev/null && command -v zip || echo MISSING)"
  local installed
  installed="$(rustup target list --installed 2>/dev/null || true)"
  local missing=0
  for t in "${TARGETS[@]}"; do
    if grep -qx "${t}" <<<"${installed}"; then
      echo "  [OK]      ${t}"
    else
      echo "  [MISSING] ${t}"
      missing=1
    fi
  done
  if [[ "${missing}" -ne 0 ]]; then
    echo "ERROR: install missing targets via rustup target add <target>." >&2
    exit 1
  fi
  echo "Readiness check complete."
}

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  check_env
  exit 0
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_size_bytes() {
  python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$1"
}

target_os_arch() {
  case "$1" in
    aarch64-apple-darwin)           echo "macos arm64" ;;
    x86_64-apple-darwin)            echo "macos x86_64" ;;
    universal-apple-darwin)         echo "macos universal" ;;
    x86_64-unknown-linux-musl)      echo "linux x86_64" ;;
    aarch64-unknown-linux-musl)     echo "linux arm64" ;;
    armv7-unknown-linux-musleabihf) echo "linux armv7" ;;
    x86_64-pc-windows-gnu)          echo "windows x86_64" ;;
    aarch64-pc-windows-gnullvm)     echo "windows arm64" ;;
    *)                              echo "unknown unknown" ;;
  esac
}

target_linkage() {
  case "$1" in
    aarch64-apple-darwin|x86_64-apple-darwin)
      echo "dynamic-macho-system-only" ;;
    universal-apple-darwin)
      echo "universal-macho-system-only" ;;
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl|armv7-unknown-linux-musleabihf)
      echo "static-musl" ;;
    x86_64-pc-windows-gnu)
      echo "pe32+-x64-mingw" ;;
    aarch64-pc-windows-gnullvm)
      echo "pe32+-arm64-gnullvm" ;;
    *)
      echo "unknown" ;;
  esac
}

target_bin_name() {
  case "$1" in
    *windows*) echo "${BIN_NAME}.exe" ;;
    *)         echo "${BIN_NAME}" ;;
  esac
}

write_quickstart_readme() {
  local dest="$1"
  local target="$2"
  local bin_file
  bin_file="$(target_bin_name "${target}")"
  cat > "${dest}" <<EOF
NoSignalMesh Standalone Node (v${VERSION} - ${target})
=====================================================

1-Click Quickstart
------------------
* macOS:   Double-click Launch-NoSignalMesh.command (or run ./${bin_file}).
           If Gatekeeper warns on an unsigned build, right-click -> Open or run:
             xattr -dr com.apple.quarantine .
* Linux:   Run ./${bin_file}
           (Headless / server: ./${bin_file} --no-open --listen 127.0.0.1:8094)
* Windows: Double-click Launch-NoSignalMesh.bat (or run ${bin_file}).

By default, NoSignalMesh:
  1. Binds strictly to loopback (127.0.0.1:8094, falling back to a free
     loopback port if 8094 is busy) with DNS-rebinding Host protection.
  2. Stores state and downloads in your OS-native data directory:
       macOS:   ~/Library/Application Support/NoSignalMesh
       Linux:   \$XDG_DATA_HOME/nosignalmesh (or ~/.local/share/nosignalmesh)
       Windows: %LOCALAPPDATA%\\NoSignalMesh
  3. Verifies the Ed25519-signed seed bootstrap manifest and opens the
     embedded local dashboard in your browser (http://127.0.0.1:<port>/).

Useful CLI Flags
----------------
  --no-open                     Do not launch a browser automatically
  --quickstart                  Apply default 50 GB cap & start syncing
  --storage-cap-gb <N>          Set storage budget in GiB (0 = unlimited)
  --listen <host:port>          Bind address (non-loopback enforces auth!)
  --state-dir <path>            Override state/metrics directory
  --downloads-dir <path>        Override downloads/archive directory
  --bootstrap-url <url>         Override signed bootstrap manifest URL
  --bootstrap-channel <chan>    Bootstrap channel (prod | beta)
  --print-version-json          Print build metadata JSON and exit

Security Note
-------------
Loopback binds (127.0.0.1 / ::1) skip login only for local loopback clients
with a matching Host header (localhost, 127.0.0.1, [::1]). Binding 0.0.0.0 or
any LAN/WAN IP automatically enforces PBKDF2 admin authentication.

Project: https://nosignalmesh.org
EOF
}

write_macos_launcher() {
  local dest="$1"
  cat > "${dest}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${SCRIPT_DIR}"
chmod +x "${SCRIPT_DIR}/nosignalmesh-node" 2>/dev/null || true
echo "Starting NoSignalMesh standalone node..."
echo "Close this window (or press Ctrl+C) to stop seeding and flush metrics."
exec "${SCRIPT_DIR}/nosignalmesh-node"
EOF
  chmod +x "${dest}"
}

write_windows_launcher() {
  local dest="$1"
  cat > "${dest}" <<'EOF'
@echo off
cd /d "%~dp0"
echo Starting NoSignalMesh standalone node...
echo Close this window (or press Ctrl+C) to stop seeding and flush metrics.
"%~dp0nosignalmesh-node.exe"
pause
EOF
}

build_target() {
  local target="$1"
  local locked_args=()
  if [[ "${CARGO_LOCKED}" -eq 1 ]]; then
    locked_args+=("--locked")
  fi

  local host_os
  host_os="$(uname -s)"
  local use_zigbuild=0
  if [[ "${FORCE_ZIGBUILD}" -eq 1 ]]; then
    use_zigbuild=1
  else
    case "${target}" in
      *linux-musl*|*linux-musleabihf*|*windows-gnu*|*windows-gnullvm*)
        use_zigbuild=1
        ;;
      *apple-darwin*)
        if [[ "${host_os}" != "Darwin" ]]; then
          use_zigbuild=1
        fi
        ;;
    esac
  fi

  echo "=== Building ${BIN_NAME} for ${target} (zigbuild=${use_zigbuild}) ==="
  local env_prefix=()
  case "${target}" in
    armv7-unknown-linux-musleabihf)
      # Avoid spurious clang/zig neon/thumb mismatches on musl armv7 if needed
      env_prefix+=("CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS=-C target-feature=+crt-static")
      ;;
    x86_64-unknown-linux-musl)
      env_prefix+=("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-C target-feature=+crt-static")
      ;;
    aarch64-unknown-linux-musl)
      env_prefix+=("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-C target-feature=+crt-static")
      ;;
    *windows-gnu*|*windows-gnullvm*)
      # Skip linking unused openmapzim_iroh.dll (cdylib) when building the standalone
      # Windows CLI binary so PE/COFF's 65,535 DLL export table limit is never hit.
      local win_wrapper="${STAGING_ROOT}/win-rlib-wrapper.sh"
      cat > "${win_wrapper}" <<'WEOF'
#!/usr/bin/env bash
rustc="$1"
shift
is_omz=0
for a in "$@"; do
  if [[ "$a" == "openmapzim_iroh" ]]; then
    is_omz=1
    break
  fi
done
if [[ "$is_omz" -eq 1 ]]; then
  out=()
  saw_ct=0
  for a in "$@"; do
    if [[ "$saw_ct" -eq 1 ]]; then
      saw_ct=0
      if [[ "$a" == "cdylib" || "$a" == "staticlib" ]]; then
        continue
      fi
      out+=("--crate-type" "$a")
      continue
    fi
    if [[ "$a" == "--crate-type" ]]; then
      saw_ct=1
      continue
    fi
    out+=("$a")
  done
  exec "$rustc" "${out[@]}"
else
  exec "$rustc" "$@"
fi
WEOF
      chmod +x "${win_wrapper}"
      env_prefix+=("RUSTC_WRAPPER=${win_wrapper}")
      ;;
  esac

  if [[ "${use_zigbuild}" -eq 1 ]]; then
    if ! command -v cargo-zigbuild >/dev/null 2>&1; then
      echo "ERROR: cargo-zigbuild is required for ${target}" >&2
      exit 1
    fi
    (
      cd "${CRATE_DIR}"
      if [[ "${#env_prefix[@]}" -gt 0 ]]; then
        env "${env_prefix[@]}" cargo zigbuild --release "${locked_args[@]}" --bin "${BIN_NAME}" --target "${target}"
      else
        cargo zigbuild --release "${locked_args[@]}" --bin "${BIN_NAME}" --target "${target}"
      fi
    )
  else
    (
      cd "${CRATE_DIR}"
      if [[ "${#env_prefix[@]}" -gt 0 ]]; then
        env "${env_prefix[@]}" cargo build --release "${locked_args[@]}" --bin "${BIN_NAME}" --target "${target}"
      else
        cargo build --release "${locked_args[@]}" --bin "${BIN_NAME}" --target "${target}"
      fi
    )
  fi
}

STAGING_ROOT="${OUT_DIR}/_staging"
rm -rf "${STAGING_ROOT}"
mkdir -p "${OUT_DIR}" "${STAGING_ROOT}"

ARTIFACTS_JSONL="${STAGING_ROOT}/artifacts.jsonl"
: > "${ARTIFACTS_JSONL}"

record_artifact() {
  local target="$1"
  local archive_path="$2"
  local raw_bin_path="$3"
  local os arch linkage archive_name archive_size archive_sha bin_name bin_size bin_sha
  read -r os arch <<<"$(target_os_arch "${target}")"
  linkage="$(target_linkage "${target}")"
  archive_name="$(basename "${archive_path}")"
  archive_size="$(file_size_bytes "${archive_path}")"
  archive_sha="$(sha256_file "${archive_path}")"
  bin_name="$(target_bin_name "${target}")"
  bin_size="$(file_size_bytes "${raw_bin_path}")"
  bin_sha="$(sha256_file "${raw_bin_path}")"

  python3 - "${ARTIFACTS_JSONL}" "${target}" "${os}" "${arch}" "${archive_name}" "${archive_size}" "${archive_sha}" "${bin_name}" "${bin_size}" "${bin_sha}" "${linkage}" <<'PY'
import json, sys
path, target, os_name, arch, fname, fsize, fsha, bname, bsize, bsha, linkage = sys.argv[1:]
row = {
    "target": target,
    "arch": arch,
    "os": os_name,
    "filename": fname,
    "binary_name": bname,
    "size_bytes": int(fsize),
    "sha256": fsha,
    "binary_size_bytes": int(bsize),
    "binary_sha256": bsha,
    "linkage": linkage,
    "test_status": "untested_on_hardware",
    "test_host": None,
    "notes": None,
}
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(row) + "\n")
PY
}

package_target() {
  local target="$1"
  local bin_src="$2"
  if [[ ! -f "${bin_src}" ]]; then
    echo "ERROR: built binary not found: ${bin_src}" >&2
    exit 1
  fi

  local bin_file
  bin_file="$(target_bin_name "${target}")"
  local pkg_dir_name="${BIN_NAME}-v${VERSION}-${target}"
  local pkg_dir="${STAGING_ROOT}/${pkg_dir_name}"
  rm -rf "${pkg_dir}"
  mkdir -p "${pkg_dir}"

  cp "${bin_src}" "${pkg_dir}/${bin_file}"
  if [[ "${target}" != *windows* ]]; then
    chmod +x "${pkg_dir}/${bin_file}"
  fi
  if [[ "${target}" == *apple-darwin* && "$(uname -s)" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "${pkg_dir}/${bin_file}"
  fi

  write_quickstart_readme "${pkg_dir}/README-QUICKSTART.txt" "${target}"

  local archive_path=""
  if [[ "${target}" == *windows* ]]; then
    write_windows_launcher "${pkg_dir}/Launch-NoSignalMesh.bat"
    archive_path="${OUT_DIR}/${pkg_dir_name}.zip"
    rm -f "${archive_path}"
    (cd "${STAGING_ROOT}" && zip -r -q "${archive_path}" "${pkg_dir_name}")
  else
    if [[ "${target}" == *apple-darwin* ]]; then
      write_macos_launcher "${pkg_dir}/Launch-NoSignalMesh.command"
    fi
    archive_path="${OUT_DIR}/${pkg_dir_name}.tar.gz"
    rm -f "${archive_path}"
    COPYFILE_DISABLE=1 tar -C "${STAGING_ROOT}" -czf "${archive_path}" "${pkg_dir_name}"
  fi

  echo "Packaged: ${archive_path}"
  record_artifact "${target}" "${archive_path}" "${pkg_dir}/${bin_file}"
}

BUILT_ARM64_MAC=""
BUILT_X64_MAC=""

for target in "${TARGETS[@]}"; do
  if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    build_target "${target}"
  fi
  bin_file="$(target_bin_name "${target}")"
  bin_path="${CRATE_DIR}/target/${target}/release/${bin_file}"
  package_target "${target}" "${bin_path}"
  if [[ "${target}" == "aarch64-apple-darwin" ]]; then
    BUILT_ARM64_MAC="${bin_path}"
  elif [[ "${target}" == "x86_64-apple-darwin" ]]; then
    BUILT_X64_MAC="${bin_path}"
  fi
done

if [[ "${INCLUDE_UNIVERSAL}" -eq 1 && -n "${BUILT_ARM64_MAC}" && -n "${BUILT_X64_MAC}" ]]; then
  if command -v lipo >/dev/null 2>&1; then
    echo "=== Creating Universal macOS binary (lipo) ==="
    UNIV_BIN="${STAGING_ROOT}/${BIN_NAME}-universal"
    lipo -create -output "${UNIV_BIN}" "${BUILT_ARM64_MAC}" "${BUILT_X64_MAC}"
    chmod +x "${UNIV_BIN}"
    package_target "universal-apple-darwin" "${UNIV_BIN}"
  else
    echo "WARN: lipo not available on this host; skipping universal-apple-darwin." >&2
  fi
fi

# Generate SHA256SUMS.txt across release archives
(
  cd "${OUT_DIR}"
  shasum_cmd=""
  if command -v sha256sum >/dev/null 2>&1; then
    shasum_cmd="sha256sum"
  else
    shasum_cmd="shasum -a 256"
  fi
  # shellcheck disable=SC2086
  ${shasum_cmd} "${BIN_NAME}-v${VERSION}-"*.tar.gz "${BIN_NAME}-v${VERSION}-"*.zip 2>/dev/null | sort -k2 > SHA256SUMS.txt || true
)

GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || echo "unknown")"
RUSTC_VER="$(rustc --version 2>/dev/null || echo "unknown")"
BUILT_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - "${ARTIFACTS_JSONL}" "${OUT_DIR}/release-manifest.json" "${VERSION}" "${GIT_SHA}" "${RUSTC_VER}" "${BUILT_AT}" "${TEST_STATUS_FILE}" "${CRATE_DIR}/src/bootstrap_client.rs" <<'PY'
import json, pathlib, re, sys

jsonl_path, out_path, version, git_sha, rustc_ver, built_at, status_file, bs_rs = sys.argv[1:]
artifacts = [json.loads(line) for line in pathlib.Path(jsonl_path).read_text(encoding="utf-8").splitlines() if line.strip()]

pubkey_prefix = "unset"
bs_path = pathlib.Path(bs_rs)
if bs_path.is_file():
    src = bs_path.read_text(encoding="utf-8")
    m = re.search(r'DEFAULT_BOOTSTRAP_PUBKEYS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\]', src, re.DOTALL)
    if m:
        km = re.search(r'"([0-9a-f]{64})"', m.group(1))
        if km:
            pubkey_prefix = km.group(1)[:16]

if status_file:
    overrides = json.loads(pathlib.Path(status_file).read_text(encoding="utf-8"))
    valid_statuses = {"verified_on_hardware", "verified_in_emulator", "untested_on_hardware"}
    for art in artifacts:
        ov = overrides.get(art["target"])
        if isinstance(ov, dict):
            st = ov.get("test_status")
            if st is not None:
                if st not in valid_statuses:
                    raise ValueError(f"Invalid test_status {st!r} for {art['target']}; expected one of {sorted(valid_statuses)}")
                art["test_status"] = st
            for field in ("test_host", "notes", "linkage"):
                if field in ov:
                    art[field] = ov[field]

manifest = {
    "schema": "nosignalmesh.release-manifest.v1",
    "version": version,
    "generated_at": built_at,
    "git_commit": git_sha,
    "bootstrap_dns_record": "_nosignalmesh.nosignalmaps.com",
    "bootstrap_pubkey_prefix": pubkey_prefix,
    "rustc_version": rustc_ver,
    "artifacts": artifacts,
}
pathlib.Path(out_path).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Wrote {out_path} ({len(artifacts)} artifacts)")
PY

rm -rf "${STAGING_ROOT}"
echo "=== Release bundle complete: ${OUT_DIR} ==="
ls -lh "${OUT_DIR}"
