# syntax=docker/dockerfile:1.7
# NoSignalMesh (`nosignalmesh-node`) — Fast Multi-Arch Container Image
#
# Packages the prebuilt 100% static-musl Rust binary (x86_64, arm64, armv7)
# into a minimal non-root Alpine runtime (~10-15 MB compressed, ~3s build time).
# Zero Rust toolchain or compilation is required by default.
#
# Build modes (--build-arg BINARY_SOURCE=...):
#   release (default) — Downloads the latest (or pinned NOSIGNALMESH_VERSION)
#                       static-musl release archive from GitHub Releases and
#                       verifies its SHA-256 against SHA256SUMS.txt.
#   local             — Packages prebuilt release tarballs from LOCAL_DIST_DIR
#                       (used by CI multi-arch GHCR builds and offline builds).
#   source            — Compiles nosignalmesh-node from rust/openmapzim-iroh/
#                       inside Docker when explicitly requested.
#
# Examples:
#   # Fast local build using latest GitHub Release binary (~3s):
#   docker build -f deploy/Dockerfile.nosignalmesh -t nosignalmesh-node:local .
#
#   # Pinned release version:
#   docker build -f deploy/Dockerfile.nosignalmesh \
#     --build-arg NOSIGNALMESH_VERSION=v0.1.0 -t nosignalmesh-node:v0.1.0 .
#
#   # Package locally built dist/nosignalmesh/*.tar.gz (zero network):
#   docker build -f deploy/Dockerfile.nosignalmesh \
#     --build-arg BINARY_SOURCE=local -t nosignalmesh-node:local .
#
#   # Compile from local Rust source:
#   docker build -f deploy/Dockerfile.nosignalmesh \
#     --build-arg BINARY_SOURCE=source -t nosignalmesh-node:source .

ARG BINARY_SOURCE=release
ARG ALPINE_VERSION=3.21

# ---------------------------------------------------------------------------
# Stage 1a (default): Download & SHA-256 verify prebuilt static-musl binary
# Runs on $BUILDPLATFORM so cross-arch builds need zero QEMU emulation here.
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM alpine:${ALPINE_VERSION} AS fetch-release

ARG TARGETARCH
ARG TARGETVARIANT
ARG NOSIGNALMESH_REPO=nosignal-org/nosignalmesh
ARG NOSIGNALMESH_VERSION=latest
ARG NOSIGNALMESH_RELEASE_BASE_URL=https://github.com/${NOSIGNALMESH_REPO}/releases
ARG NOSIGNALMESH_SHA256=""

RUN apk add --no-cache curl ca-certificates tar coreutils

RUN set -eu; \
    case "${TARGETARCH}${TARGETVARIANT}" in \
      amd64)  RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64)  RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      armv7)  RUST_TARGET="armv7-unknown-linux-musleabihf" ;; \
      *) echo "ERROR: unsupported target platform: ${TARGETARCH}${TARGETVARIANT}" >&2; exit 1 ;; \
    esac; \
    if [ "${NOSIGNALMESH_VERSION}" = "latest" ]; then \
      DL_BASE="${NOSIGNALMESH_RELEASE_BASE_URL}/latest/download"; \
    else \
      TAG="${NOSIGNALMESH_VERSION}"; \
      case "${TAG}" in \
        v*) ;; \
        *) TAG="v${TAG}" ;; \
      esac; \
      DL_BASE="${NOSIGNALMESH_RELEASE_BASE_URL}/download/${TAG}"; \
    fi; \
    mkdir -p /tmp/nsm /out; \
    cd /tmp/nsm; \
    curl -fsSL "${DL_BASE}/SHA256SUMS.txt" -o SHA256SUMS.txt; \
    ARCHIVE_NAME="$(awk -v tgt="-${RUST_TARGET}.tar.gz" 'index($2, tgt) == length($2) - length(tgt) + 1 { print $2; exit }' SHA256SUMS.txt)"; \
    if [ -z "${ARCHIVE_NAME}" ]; then \
      echo "ERROR: could not find archive for ${RUST_TARGET} in SHA256SUMS.txt" >&2; \
      cat SHA256SUMS.txt >&2; \
      exit 1; \
    fi; \
    curl -fsSL "${DL_BASE}/${ARCHIVE_NAME}" -o "${ARCHIVE_NAME}"; \
    if [ -n "${NOSIGNALMESH_SHA256}" ]; then \
      echo "${NOSIGNALMESH_SHA256}  ${ARCHIVE_NAME}" | sha256sum -c -; \
    else \
      EXPECTED_SHA="$(awk -v name="${ARCHIVE_NAME}" '$2 == name || $2 == "*"name { print $1; exit }' SHA256SUMS.txt)"; \
      test -n "${EXPECTED_SHA}"; \
      echo "${EXPECTED_SHA}  ${ARCHIVE_NAME}" | sha256sum -c -; \
    fi; \
    tar -xzf "${ARCHIVE_NAME}" -C /tmp/nsm; \
    BIN_PATH="$(find /tmp/nsm -maxdepth 3 -type f -name 'nosignalmesh-node' | head -n 1)"; \
    if [ -z "${BIN_PATH}" ]; then \
      echo "ERROR: nosignalmesh-node binary not found inside ${ARCHIVE_NAME}" >&2; \
      exit 1; \
    fi; \
    install -m 0755 "${BIN_PATH}" /out/nosignalmesh-node; \
    rm -rf /tmp/nsm

# ---------------------------------------------------------------------------
# Stage 1b (CI / offline): Package locally staged static-musl release tarball
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM alpine:${ALPINE_VERSION} AS fetch-local

ARG TARGETARCH
ARG TARGETVARIANT
ARG LOCAL_DIST_DIR=dist/nosignalmesh

COPY ${LOCAL_DIST_DIR} /tmp/dist/

RUN set -eu; \
    case "${TARGETARCH}${TARGETVARIANT}" in \
      amd64)  RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64)  RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      armv7)  RUST_TARGET="armv7-unknown-linux-musleabihf" ;; \
      *) echo "ERROR: unsupported target platform: ${TARGETARCH}${TARGETVARIANT}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /tmp/unpack /out; \
    ARCHIVE_PATH="$(find /tmp/dist -maxdepth 2 -type f -name "nosignalmesh-node-*-${RUST_TARGET}.tar.gz" | sort | tail -n 1)"; \
    if [ -n "${ARCHIVE_PATH}" ]; then \
      if [ -f /tmp/dist/SHA256SUMS.txt ]; then \
        ARCHIVE_BASE="$(basename "${ARCHIVE_PATH}")"; \
        EXPECTED_SHA="$(awk -v name="${ARCHIVE_BASE}" '$2 == name || $2 == "*"name { print $1; exit }' /tmp/dist/SHA256SUMS.txt)"; \
        test -n "${EXPECTED_SHA}"; \
        (cd "$(dirname "${ARCHIVE_PATH}")" && echo "${EXPECTED_SHA}  ${ARCHIVE_BASE}" | sha256sum -c -); \
      fi; \
      tar -xzf "${ARCHIVE_PATH}" -C /tmp/unpack; \
      BIN_PATH="$(find /tmp/unpack -maxdepth 3 -type f -name 'nosignalmesh-node' | head -n 1)"; \
    else \
      BIN_PATH="$(find /tmp/dist -maxdepth 3 -type f \( -path "*/${RUST_TARGET}/nosignalmesh-node" -o -path "*/${TARGETARCH}${TARGETVARIANT}/nosignalmesh-node" \) | head -n 1)"; \
    fi; \
    if [ -z "${BIN_PATH}" ] || [ ! -f "${BIN_PATH}" ]; then \
      echo "ERROR: no prebuilt nosignalmesh-node archive or binary found for ${RUST_TARGET} in ${LOCAL_DIST_DIR}" >&2; \
      ls -la /tmp/dist >&2 || true; \
      exit 1; \
    fi; \
    install -m 0755 "${BIN_PATH}" /out/nosignalmesh-node; \
    rm -rf /tmp/dist /tmp/unpack

# ---------------------------------------------------------------------------
# Stage 1c (optional fallback): Compile static-musl binary from local source
# Only executed by BuildKit when --build-arg BINARY_SOURCE=source is passed.
# ---------------------------------------------------------------------------
FROM rust:1-alpine AS fetch-source

RUN apk add --no-cache musl-dev

WORKDIR /src/rust/openmapzim-iroh

COPY rust/openmapzim-iroh/Cargo.toml rust/openmapzim-iroh/Cargo.lock ./
COPY rust/openmapzim-iroh/src ./src
COPY rust/openmapzim-iroh/assets ./assets

RUN mkdir -p /out && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --bin nosignalmesh-node && \
    install -m 0755 target/release/nosignalmesh-node /out/nosignalmesh-node

# ---------------------------------------------------------------------------
# Stage 2: Select the requested binary stage (BuildKit skips unused stages)
# ---------------------------------------------------------------------------
FROM fetch-${BINARY_SOURCE} AS binary

# ---------------------------------------------------------------------------
# Stage 3: Minimal non-root runtime image
# Static-musl binary embeds Mozilla TLS roots (webpki-roots) & IANA tzdata,
# uses native statvfs (no df), and Alpine provides busybox wget for HEALTHCHECK.
# ---------------------------------------------------------------------------
FROM alpine:${ALPINE_VERSION} AS runtime

ARG IMAGE_VERSION=0.1.0
ARG IMAGE_REVISION=unknown
ARG IMAGE_CREATED=""

LABEL org.opencontainers.image.title="NoSignalMesh Node (nosignalmesh-node)" \
      org.opencontainers.image.description="Format-agnostic Iroh QUIC + 16 KiB BLAKE3/BAO P2P seeder, NoSignalDrop server, and offline OpenZIM map viewer" \
      org.opencontainers.image.url="https://nosignalmesh.org" \
      org.opencontainers.image.source="https://github.com/nosignal-org/nosignalmesh" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.opencontainers.image.created="${IMAGE_CREATED}"

RUN addgroup -g 10001 -S nosignalmesh && \
    adduser -u 10001 -G nosignalmesh -S -H -s /sbin/nologin nosignalmesh && \
    mkdir -p /srv/mesh-state/iroh /srv/downloads /srv/cache /data/zims /data/state && \
    chown -R nosignalmesh:nosignalmesh /srv /data

COPY --from=binary --chmod=0755 /out/nosignalmesh-node /usr/local/bin/nosignalmesh-node
RUN ln -s /usr/local/bin/nosignalmesh-node /usr/local/bin/openmapzim-iroh

ENV OPENMAPZIM_IROH_LISTEN=0.0.0.0:8094 \
    OPENMAPZIM_STATE_DIR=/srv/mesh-state \
    OPENMAPZIM_DOWNLOADS_DIR=/srv/downloads \
    NOSIGNAL_CACHE_DIR=/srv/cache \
    NOSIGNAL_NO_OPEN=true \
    OPENMAPZIM_RELAY_MODE=default \
    OPENMAPZIM_NETWORK_MODE=internet_mesh \
    OPENMAPZIM_STRIP_PRIVATE_ADDRS=true

EXPOSE 8094 8095 11204/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8094/api/mesh/health >/dev/null 2>&1 || wget -qO- http://[::1]:8094/api/mesh/health >/dev/null 2>&1 || exit 1

USER nosignalmesh:nosignalmesh

ENTRYPOINT ["/usr/local/bin/nosignalmesh-node"]
