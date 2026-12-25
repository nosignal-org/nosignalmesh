//! Embedded in-process Axum HTTP servers for Android/iOS mobile:
//! 1. [`MobileLoopbackServer`] bound strictly to `127.0.0.1:<port>` for offline ZIM tile/asset
//!    serving (`/zim/{id}/{*path}` + `/content/{id}/{*path}`), swappable UI `.zim` packs
//!    (`/ui/{id}/{*path}` with loopback-only CSP), `/api/catalog.json`, and token-protected
//!    control routes (`/api/control/*` guarded by [`LoopbackSessionGuard`]).
//! 2. [`MobileDropHttpServer`] bound ephemerally to `0.0.0.0:<drop_port>` ONLY during active
//!    NoSignalDrop sessions, exposing strictly read-only `/drop*` and `/api/mesh/{health,addr,manifests,blobs}`
//!    routes with `ShareScopeAcl` enforcement and hard `403` isolation for `personal_tracks*` and `..`.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use serde_json::{json, Value};
use tokio::{
    net::TcpListener,
    sync::oneshot,
    task::JoinHandle,
};

use crate::{
    router::MeshRouter,
    ticket::MissionManifestV1,
    zim_reader::{LoopbackArchiveSummary, ZimArchive, ZimError, ZimRegistry},
};

/// Strict loopback-only Content-Security-Policy applied to mounted UI `.zim` packs.
pub const UI_ZIM_CSP: &str =
    "default-src 'self' http://127.0.0.1:* data: blob: 'unsafe-inline' 'unsafe-eval'";

/// Maximum bytes returned in a single `/api/mesh/blobs/{root}/range` request (4 MiB).
const MAX_DROP_BLOB_RANGE_BYTES: usize = 4 * 1024 * 1024;

/// Streaming chunk size for full/range file & blob downloads (256 KiB, zero OOM on multi-GB ZIMs).
const STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Constant-time byte slice comparison to prevent timing side-channels on bearer token checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates that an `Origin` header belongs strictly to loopback or local Capacitor WebView.
/// Explicitly rejects `Origin: null` (sandboxed iframe bypass) and third-party origins.
pub fn is_allowed_loopback_origin(origin: &str) -> bool {
    let o = origin.trim();
    if o.is_empty()
        || o.eq_ignore_ascii_case("null")
        || o.contains('\r')
        || o.contains('\n')
    {
        return false;
    }
    let lower = o.to_ascii_lowercase();
    lower == "https://localhost"
        || lower == "http://localhost"
        || lower == "capacitor://localhost"
        || lower == "ionic://localhost"
        || lower.starts_with("http://127.0.0.1:")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://localhost:")
        || lower.starts_with("https://localhost:")
        || lower.starts_with("http://[::1]:")
        || lower == "http://[::1]"
}

/// Validates an `Origin` header against the built-in strict loopback/Capacitor origins plus
/// any caller-supplied `extra_origins` allowlist (rejecting wildcards `*`, `"null"`, and CRLF).
pub fn is_allowed_loopback_origin_with_extras(origin: &str, extra_origins: &[String]) -> bool {
    let o = origin.trim();
    if o.is_empty()
        || o.eq_ignore_ascii_case("null")
        || o.contains('\r')
        || o.contains('\n')
    {
        return false;
    }
    if is_allowed_loopback_origin(o) {
        return true;
    }
    let lower = o.to_ascii_lowercase();
    extra_origins.iter().any(|entry| {
        let a = entry.trim().to_ascii_lowercase();
        if a.is_empty() || a == "*" || a == "null" || a.contains('\r') || a.contains('\n') {
            return false;
        }
        if let Some(prefix) = a.strip_suffix(":*") {
            lower == prefix || lower.starts_with(&format!("{prefix}:"))
        } else {
            lower == a
        }
    })
}

/// Checks whether a request path or filename contains traversal segments or `personal_tracks`.
pub fn contains_forbidden_path_or_private(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("personal_tracks")
        || lower.contains("private-tracks")
        || lower.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains('\\')
}

/// Guard enforcing loopback peer IP (`127.0.0.1` / `::1`) and constant-time Bearer token
/// matching for `/api/control/*` routes.
#[derive(Debug, Clone)]
pub struct LoopbackSessionGuard {
    session_token: String,
}

impl LoopbackSessionGuard {
    pub fn new(session_token: impl Into<String>) -> Self {
        Self {
            session_token: session_token.into(),
        }
    }

    pub fn verify_peer_and_token(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
    ) -> std::result::Result<(), (StatusCode, &'static str)> {
        match peer_ip {
            Some(ip) if ip.is_loopback() => {}
            _ => return Err((StatusCode::FORBIDDEN, "non_loopback_peer")),
        }

        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            if !is_allowed_loopback_origin(origin) {
                return Err((StatusCode::FORBIDDEN, "disallowed_origin"));
            }
        }

        if self.session_token.is_empty() {
            return Err((StatusCode::UNAUTHORIZED, "session_token_uninitialized"));
        }

        let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Err((StatusCode::UNAUTHORIZED, "missing_bearer_token"));
        };
        let Some(provided) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer "))
        else {
            return Err((StatusCode::UNAUTHORIZED, "invalid_auth_scheme"));
        };
        if !constant_time_eq(provided.trim().as_bytes(), self.session_token.as_bytes()) {
            return Err((StatusCode::UNAUTHORIZED, "invalid_bearer_token"));
        }
        Ok(())
    }
}

/// Shared state for [`MobileLoopbackServer`].
#[derive(Clone)]
pub struct MobileLoopbackState {
    pub registry: Arc<ZimRegistry>,
    pub guard: Arc<LoopbackSessionGuard>,
    pub endpoint_id: Option<String>,
    pub extra_allowed_origins: Arc<Vec<String>>,
}

/// Builds the Axum `Router` for `127.0.0.1` loopback tile/UI/catalog/control serving.
pub fn build_mobile_loopback_router(state: MobileLoopbackState) -> Router {
    let control_routes = Router::new()
        .route("/status", get(handle_control_status))
        .route("/archives", get(handle_control_archives))
        .route("/{*rest}", any(handle_control_generic))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            control_auth_middleware,
        ));

    Router::new()
        .route("/api/health", get(handle_loopback_health))
        .route("/api/catalog.json", get(handle_catalog_json))
        .route("/map-config.json", get(handle_root_map_config))
        .route("/zim/{archive_id}/", get(handle_zim_index))
        .route("/zim/{archive_id}/{*entry_path}", get(handle_zim_entry))
        .route("/content/{archive_id}/", get(handle_zim_index))
        .route("/content/{archive_id}/{*entry_path}", get(handle_zim_entry))
        .route("/ui/{archive_id}", get(handle_ui_redirect))
        .route("/ui/{archive_id}/", get(handle_ui_index))
        .route("/ui/{archive_id}/{*entry_path}", get(handle_ui_entry))
        .route("/downloads/{filename}", get(handle_download_zim))
        .nest("/api/control", control_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            loopback_cors_middleware,
        ))
        .with_state(state)
}

async fn loopback_cors_middleware(
    State(state): State<MobileLoopbackState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    if let Some(ref o) = origin {
        if !is_allowed_loopback_origin_with_extras(o, &state.extra_allowed_origins) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Origin not permitted on loopback server", "code": "FORBIDDEN_ORIGIN" })),
            )
                .into_response();
        }
    }

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_loopback_cors_headers(resp.headers_mut(), origin.as_deref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_loopback_cors_headers(resp.headers_mut(), origin.as_deref());
    resp
}

fn apply_loopback_cors_headers(headers: &mut HeaderMap, origin: Option<&str>) {
    if let Some(o) = origin {
        if let Ok(hv) = HeaderValue::from_str(o) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
        }
    } else {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("http://127.0.0.1"),
        );
    }
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, HEAD, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Range"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Content-Range, Accept-Ranges, Content-Length, ETag"),
    );
}

async fn control_auth_middleware(
    State(state): State<MobileLoopbackState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    if let Err((status, code)) = state.guard.verify_peer_and_token(peer_ip, req.headers()) {
        return (
            status,
            Json(json!({ "error": "Loopback control auth failed", "code": code })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn handle_loopback_health(State(state): State<MobileLoopbackState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "archive_count": state.registry.count(),
        "engine": "rust_openzim",
    }))
}

fn resolve_primary_ui_viewer_url(summaries: &[LoopbackArchiveSummary]) -> Option<String> {
    let ui_packs: Vec<&LoopbackArchiveSummary> = summaries.iter().filter(|s| s.is_ui_pack).collect();
    if ui_packs.is_empty() {
        return None;
    }
    let preferred = ui_packs
        .iter()
        .find(|s| s.archive_id == "openmapzim_viewer" || s.archive_id.starts_with("nosignal_viewer"))
        .or_else(|| ui_packs.iter().find(|s| s.archive_id == "nosignal_ui_topo"))
        .or_else(|| ui_packs.iter().find(|s| s.archive_id == "nosignal_ui_marine"))
        .or_else(|| ui_packs.first())
        .copied()?;
    Some(format!("/ui/{}/", preferred.archive_id))
}

fn normalize_catalog_coverage_url(archive_id: &str, raw: Option<&str>) -> Option<String> {
    let cu = raw?.trim();
    if cu.is_empty() {
        return None;
    }
    let lower = cu.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || cu.starts_with('/') {
        Some(cu.to_string())
    } else {
        Some(format!("/content/{archive_id}/{}", cu.trim_start_matches('/')))
    }
}

fn summary_to_catalog_json(s: &LoopbackArchiveSummary, primary_ui_url: Option<&str>) -> Value {
    let viewer_url = if s.is_ui_pack {
        format!("/ui/{}/", s.archive_id)
    } else if let Some(ui_url) = primary_ui_url {
        ui_url.to_string()
    } else {
        format!("/content/{}/index.html", s.archive_id)
    };
    let coverage_url = normalize_catalog_coverage_url(&s.archive_id, s.coverage_url.as_deref());
    let idx_url = if s.has_spatial_index {
        Some(format!("/downloads/{}.idx", s.filename))
    } else {
        None
    };
    let lk_lc = s.layer_kind.as_deref().map(|v| v.to_ascii_lowercase());
    let project = if lk_lc.as_deref() == Some("routing") {
        "routing"
    } else if lk_lc.as_deref() == Some("addresses") {
        "addresses"
    } else if matches!(lk_lc.as_deref(), Some("streets") | Some("streetzim"))
        || (s.tiers.iter().any(|t| t == "streets")
            && !s.tiers.iter().any(|t| t.starts_with("terrain")))
    {
        "streetzim"
    } else {
        crate::zim_scan::infer_project(&s.filename)
    };
    json!({
        "archive_id": s.archive_id,
        "archiveId": s.archive_id,
        "filename": s.filename,
        "title": s.title,
        "region": s.region,
        "project": project,
        "size_bytes": s.size_bytes,
        "sizeBytes": s.size_bytes,
        "bounds": s.bounds,
        "tile_count": s.tile_count,
        "tileCount": s.tile_count,
        "has_spatial_index": s.has_spatial_index,
        "hasSpatialIndex": s.has_spatial_index,
        "idx_url": idx_url,
        "tiers": s.tiers,
        "tier_zooms": s.tier_zooms,
        "tierZooms": s.tier_zooms,
        "layer_kind": s.layer_kind,
        "layerKind": s.layer_kind,
        "coverage_url": coverage_url,
        "coverageUrl": coverage_url,
        "coverage_boxes": s.uhd_coverage_boxes,
        "uhd_coverage_boxes": s.uhd_coverage_boxes,
        "uhdCoverageBoxes": s.uhd_coverage_boxes,
        "overlays_base_packs": s.overlays_base_packs,
        "overlaysBasePacks": s.overlays_base_packs,
        "is_ui_pack": s.is_ui_pack,
        "isUiPack": s.is_ui_pack,
        "addendum_of": s.addendum_of,
        "addendumOf": s.addendum_of,
        "addendum_seq": s.addendum_seq,
        "addendumSeq": s.addendum_seq,
        "storage_origin": s.storage_origin,
        "storageOrigin": s.storage_origin,
        "content_base": format!("/content/{}/", s.archive_id),
        "zim_base": format!("/zim/{}/", s.archive_id),
        "ui_base": if s.is_ui_pack { Some(format!("/ui/{}/", s.archive_id)) } else { None },
        "url": format!("/downloads/{}", s.filename),
        "viewer_url": viewer_url,
    })
}

async fn handle_catalog_json(State(state): State<MobileLoopbackState>) -> Response {
    let summaries = state.registry.list_summaries(false);
    let primary_ui_url = resolve_primary_ui_viewer_url(&summaries);

    let items: Vec<Value> = summaries
        .iter()
        .map(|s| summary_to_catalog_json(s, primary_ui_url.as_deref()))
        .collect();
    let ui_packs: Vec<Value> = summaries
        .iter()
        .filter(|s| s.is_ui_pack)
        .map(|s| summary_to_catalog_json(s, primary_ui_url.as_deref()))
        .collect();

    let payload = json!({
        "schema": "nosignalmaps.loopback-catalog.v1",
        "loopback_only": true,
        "engine": "rust_openzim",
        "archive_count": items.len(),
        "viewer_url": primary_ui_url,
        "archives": items,
        "packs": items,
        "ui_packs": ui_packs,
    });

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        payload.to_string(),
    )
        .into_response()
}

async fn handle_root_map_config(State(state): State<MobileLoopbackState>) -> Response {
    let summaries = state.registry.list_summaries(false);
    for s in summaries.iter().filter(|s| !s.is_ui_pack) {
        if let Some(reg) = state.registry.get(&s.archive_id) {
            if let Ok((bytes, _)) = reg.archive.get_content("map-config.json") {
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    bytes,
                )
                    .into_response();
            }
        }
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "No map-config.json available" })),
    )
        .into_response()
}

async fn handle_zim_index(
    State(state): State<MobileLoopbackState>,
    AxumPath(archive_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    serve_archive_entry(&state.registry, &archive_id, "index.html", &headers, false)
}

async fn handle_zim_entry(
    State(state): State<MobileLoopbackState>,
    AxumPath((archive_id, entry_path)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let resolved_path = if entry_path.is_empty() || entry_path.ends_with('/') {
        format!("{entry_path}index.html")
    } else {
        entry_path
    };
    serve_archive_entry(&state.registry, &archive_id, &resolved_path, &headers, false)
}

async fn handle_ui_redirect(AxumPath(archive_id): AxumPath<String>) -> Response {
    if archive_id.contains("..") || archive_id.contains('/') || archive_id.contains('\\') {
        return (StatusCode::FORBIDDEN, "Forbidden path").into_response();
    }
    Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, format!("/ui/{archive_id}/"))
        .body(Body::empty())
        .unwrap()
}

async fn handle_ui_index(
    State(state): State<MobileLoopbackState>,
    AxumPath(archive_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    serve_archive_entry(&state.registry, &archive_id, "index.html", &headers, true)
}

async fn handle_ui_entry(
    State(state): State<MobileLoopbackState>,
    AxumPath((archive_id, entry_path)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let resolved_path = if entry_path.is_empty() || entry_path.ends_with('/') {
        format!("{entry_path}index.html")
    } else {
        entry_path
    };
    serve_archive_entry(&state.registry, &archive_id, &resolved_path, &headers, true)
}

fn serve_archive_entry(
    registry: &ZimRegistry,
    archive_id: &str,
    entry_path: &str,
    headers: &HeaderMap,
    is_ui_mount: bool,
) -> Response {
    if archive_id.contains("..")
        || archive_id.contains('/')
        || entry_path.contains("..")
        || entry_path.contains('\\')
    {
        return (StatusCode::FORBIDDEN, "Forbidden path").into_response();
    }

    let clean_path = entry_path.trim_start_matches('/');
    let (reg, resolved) = match registry.resolve_content_with_addenda(archive_id, clean_path) {
        Ok(pair) => pair,
        Err(ZimError::ArchiveNotFound(_)) | Err(ZimError::NotFound(_)) => {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM read error: {e}"),
            )
                .into_response();
        }
    };

    let etag = format!(
        "\"{:x}-{}-{}\"",
        reg.archive.file_size(),
        resolved.cluster_number,
        resolved.blob_number
    );
    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());

    let mut resp = if let Some(raw_range) = range_hdr {
        serve_entry_range(&reg.archive, &resolved, raw_range, &etag)
    } else {
        match reg.archive.read_blob(&resolved) {
            Ok(bytes) => {
                let is_vector_tile = clean_path.to_ascii_lowercase().ends_with(".pbf")
                    || clean_path.to_ascii_lowercase().ends_with(".mvt")
                    || resolved.mimetype.eq_ignore_ascii_case("application/x-protobuf")
                    || resolved
                        .mimetype
                        .eq_ignore_ascii_case("application/vnd.mapbox-vector-tile");
                let is_gzip_payload = is_vector_tile
                    && bytes.len() >= 2
                    && bytes[0] == 0x1F
                    && bytes[1] == 0x8B;
                let mut builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, resolved.mimetype.as_str())
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::ETAG, etag.as_str())
                    .header(header::CONTENT_LENGTH, bytes.len())
                    .header(
                        header::CACHE_CONTROL,
                        if is_ui_mount { "no-cache" } else { "no-store" },
                    );
                if is_gzip_payload {
                    builder = builder.header(header::CONTENT_ENCODING, "gzip");
                }
                if is_ui_mount {
                    builder = builder
                        .header(header::CONTENT_SECURITY_POLICY, UI_ZIM_CSP)
                        .header("X-Content-Type-Options", "nosniff");
                }
                builder.body(Body::from(bytes)).unwrap()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM blob error: {e}"),
            )
                .into_response(),
        }
    };

    if is_ui_mount {
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(UI_ZIM_CSP),
        );
        resp.headers_mut().insert(
            header::HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
    }
    resp
}

fn serve_entry_range(
    archive: &ZimArchive,
    resolved: &crate::zim_reader::ResolvedEntry,
    raw_range: &str,
    etag: &str,
) -> Response {
    // Determine total blob size first (zero-copy for uncompressed blobs)
    let (total_len, preloaded_full) = match archive.uncompressed_blob_span(resolved) {
        Ok(Some(span)) => (span.length, None),
        Ok(None) => match archive.read_blob(resolved) {
            Ok(b) => (b.len() as u64, Some(b)),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("ZIM blob error: {e}"),
                )
                    .into_response();
            }
        },
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM cluster error: {e}"),
            )
                .into_response();
        }
    };

    match parse_http_byte_range(raw_range, total_len) {
        ParsedRange::Valid(start, end) => {
            let slice = if let Some(full) = preloaded_full {
                full[start as usize..=end as usize].to_vec()
            } else {
                match archive.read_blob_subrange(resolved, start, Some(end)) {
                    Ok((b, _)) => b,
                    Err(e) => {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("ZIM subrange error: {e}"),
                        )
                            .into_response();
                    }
                }
            };
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, resolved.mimetype.as_str())
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::ETAG, etag)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total_len}"),
                )
                .header(header::CONTENT_LENGTH, slice.len())
                .body(Body::from(slice))
                .unwrap()
        }
        ParsedRange::Unsatisfiable => Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
            .body(Body::empty())
            .unwrap(),
        ParsedRange::Ignore => {
            let bytes = preloaded_full.unwrap_or_else(|| {
                archive.read_blob(resolved).unwrap_or_default()
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, resolved.mimetype.as_str())
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::ETAG, etag)
                .header(header::CONTENT_LENGTH, bytes.len())
                .body(Body::from(bytes))
                .unwrap()
        }
    }
}

async fn handle_download_zim(
    State(state): State<MobileLoopbackState>,
    AxumPath(filename): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if filename.contains('/') || contains_forbidden_path_or_private(&filename) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let Some(reg) = state.registry.get_by_filename(&filename) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    if reg.summary.is_private {
        return (StatusCode::FORBIDDEN, "Private archive").into_response();
    }
    serve_raw_archive_file(Arc::clone(&reg.archive), &filename, &headers)
}

fn stream_archive_range(archive: Arc<ZimArchive>, start: u64, len: u64) -> Body {
    let end = start.saturating_add(len);
    let stream = futures_lite::stream::unfold((archive, start, end), |(arch, pos, end)| async move {
        if pos >= end {
            return None;
        }
        let to_read = ((end - pos) as usize).min(STREAM_CHUNK_BYTES);
        let arch_clone = Arc::clone(&arch);
        let res = tokio::task::spawn_blocking(move || arch_clone.read_raw_range(pos, to_read)).await;
        match res {
            Ok(Ok(buf)) if buf.is_empty() => None,
            Ok(Ok(buf)) => {
                let next_pos = pos + buf.len() as u64;
                Some((
                    Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(buf)),
                    (arch, next_pos, end),
                ))
            }
            Ok(Err(e)) => Some((Err(std::io::Error::other(e.to_string())), (arch, end, end))),
            Err(e) => Some((Err(std::io::Error::other(e.to_string())), (arch, end, end))),
        }
    });
    Body::from_stream(stream)
}

fn serve_raw_archive_file(archive: Arc<ZimArchive>, filename: &str, headers: &HeaderMap) -> Response {
    let total = archive.file_size();
    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let disp = format!("attachment; filename=\"{filename}\"");
    if let Some(raw_range) = range_hdr {
        match parse_http_byte_range(raw_range, total) {
            ParsedRange::Valid(start, end) => {
                let len = end - start + 1;
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_DISPOSITION, disp)
                    .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
                    .header(header::CONTENT_LENGTH, len)
                    .body(stream_archive_range(archive, start, len))
                    .unwrap()
            }
            ParsedRange::Unsatisfiable => Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                .body(Body::empty())
                .unwrap(),
            ParsedRange::Ignore => serve_raw_archive_full(archive, &disp, total),
        }
    } else {
        serve_raw_archive_full(archive, &disp, total)
    }
}

fn serve_raw_archive_full(archive: Arc<ZimArchive>, disp: &str, total: u64) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_DISPOSITION, disp)
        .header(header::CONTENT_LENGTH, total)
        .body(stream_archive_range(archive, 0, total))
        .unwrap()
}

async fn handle_control_status(State(state): State<MobileLoopbackState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "authenticated": true,
        "archive_count": state.registry.count(),
        "endpoint_id": state.endpoint_id,
    }))
}

async fn handle_control_archives(State(state): State<MobileLoopbackState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "archives": state.registry.list_summaries(true),
    }))
}

async fn handle_control_generic(State(state): State<MobileLoopbackState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "archive_count": state.registry.count(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedRange {
    Valid(u64, u64),
    Unsatisfiable,
    Ignore,
}

fn parse_http_byte_range(raw: &str, total: u64) -> ParsedRange {
    let trimmed = raw.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return ParsedRange::Ignore;
    };
    let first_part = spec.split(',').next().unwrap_or("").trim();
    let Some((start_s, end_s)) = first_part.split_once('-') else {
        return ParsedRange::Unsatisfiable;
    };
    if total == 0 {
        return ParsedRange::Unsatisfiable;
    }
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let Ok(suffix) = end_s.trim().parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if suffix == 0 {
            return ParsedRange::Unsatisfiable;
        }
        let start = total.saturating_sub(suffix);
        return ParsedRange::Valid(start, total - 1);
    }
    let Ok(start) = start_s.trim().parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if start >= total {
        return ParsedRange::Unsatisfiable;
    }
    let end = if end_s.trim().is_empty() {
        total - 1
    } else {
        match end_s.trim().parse::<u64>() {
            Ok(e) => e.min(total - 1),
            Err(_) => return ParsedRange::Unsatisfiable,
        }
    };
    if end < start {
        return ParsedRange::Unsatisfiable;
    }
    ParsedRange::Valid(start, end)
}

/// Running handle for the `127.0.0.1` loopback HTTP server.
pub struct MobileLoopbackServer {
    pub port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl MobileLoopbackServer {
    /// Spawns the loopback server bound strictly to `127.0.0.1:<preferred_port>` (or an
    /// OS-assigned ephemeral port when `preferred_port == 0`).
    pub async fn spawn(
        preferred_port: u16,
        state: MobileLoopbackState,
    ) -> Result<Self> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], preferred_port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind loopback server on {bind_addr}"))?;
        let port = listener.local_addr()?.port();
        let router = build_mobile_loopback_router(state);
        let (tx, rx) = oneshot::channel::<()>();

        let handle = tokio::spawn(async move {
            let svc = router.into_make_service_with_connect_info::<SocketAddr>();
            let _ = axum::serve(listener, svc)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(Self {
            port,
            shutdown_tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }

    /// Signals shutdown and awaits task completion (bounded to 500ms) so the underlying
    /// `127.0.0.1` `TcpListener` socket is fully dropped before callers attempt a same-port rebind.
    pub async fn shutdown_and_wait(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            h.abort();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), h).await;
        }
    }
}

impl Drop for MobileLoopbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Split Read-Only Drop HTTP Listener (0.0.0.0:<drop_port>)
// ---------------------------------------------------------------------------

/// Shared state for [`MobileDropHttpServer`].
#[derive(Clone)]
pub struct MobileDropState {
    pub state_dir: PathBuf,
    pub manifest_root: String,
    pub mesh_router: MeshRouter,
    pub registry: Arc<ZimRegistry>,
}

/// Builds the strictly read-only drop-only Axum `Router` matching `build_drop_only_router`
/// security invariants (`AND-04`):
/// - Serves ONLY `/api/mesh/health`, `/api/mesh/addr`, `/api/mesh/manifests/{root}`,
///   `/api/mesh/blobs/{root}/range`, `/drop`, `/drop/{root}`, `/drop/file/{root}/{filename}`.
/// - Admin/control routes (`/mesh/*`, `/api/mesh/{auth,config,files,summary,storage}`,
///   `/sidecar/*`) are NOT mounted and return `404 Not Found`.
/// - Any path containing `personal_tracks` (any case) or `..` returns `403 Forbidden`.
pub fn build_mobile_drop_router(state: MobileDropState) -> Router {
    Router::new()
        .route("/api/mesh/health", get(handle_drop_health))
        .route("/api/mesh/addr", get(handle_drop_addr))
        .route("/api/mesh/manifests/{root}", get(handle_drop_manifest_json))
        .route("/api/mesh/blobs/{root}/range", get(handle_drop_blob_range))
        .route("/drop", get(handle_drop_index))
        .route("/drop/{root}", get(handle_drop_manifest_page))
        .route("/drop/file/{root}/{filename}", get(handle_drop_file))
        .layer(middleware::from_fn(drop_path_guard_middleware))
        .with_state(state)
}

async fn drop_path_guard_middleware(req: Request<Body>, next: Next) -> Response {
    let raw_uri = req.uri().path();
    if contains_forbidden_path_or_private(raw_uri) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Private or traversal path denied on drop listener", "code": "DROP_FORBIDDEN" })),
        )
            .into_response();
    }
    if let Some(q) = req.uri().query() {
        if contains_forbidden_path_or_private(q) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Private or traversal query denied on drop listener", "code": "DROP_FORBIDDEN" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn load_active_manifest(state: &MobileDropState, requested_root: &str) -> Result<MissionManifestV1, StatusCode> {
    let req_lc = requested_root.trim().to_ascii_lowercase();
    if req_lc != state.manifest_root {
        return Err(StatusCode::NOT_FOUND);
    }
    let path = state
        .state_dir
        .join("manifests")
        .join(format!("{req_lc}.json"));
    let raw = std::fs::read_to_string(&path).map_err(|_| StatusCode::NOT_FOUND)?;
    serde_json::from_str::<MissionManifestV1>(&raw).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn handle_drop_health(State(state): State<MobileDropState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "mode": "drop_only",
        "manifest_root": state.manifest_root,
    }))
}

async fn handle_drop_addr(State(state): State<MobileDropState>) -> impl IntoResponse {
    let addr = state.mesh_router.addr();
    let endpoint_id = hex::encode(addr.id.as_bytes());
    let ip_addrs: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
    Json(json!({
        "endpoint_id": endpoint_id,
        "ip_addrs": ip_addrs,
        "drop_only": true,
    }))
}

async fn handle_drop_manifest_json(
    State(state): State<MobileDropState>,
    AxumPath(root): AxumPath<String>,
) -> Response {
    match load_active_manifest(&state, &root) {
        Ok(manifest) => (StatusCode::OK, Json(manifest)).into_response(),
        Err(st) => (st, Json(json!({ "error": "Manifest not found" }))).into_response(),
    }
}

async fn handle_drop_blob_range(
    State(state): State<MobileDropState>,
    AxumPath(raw_root): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let offset_raw = params.get("offset").map(String::as_str).unwrap_or("0");
    let length_raw = params.get("length").map(String::as_str).unwrap_or("65536");
    let (Ok(offset_i64), Ok(length_i64)) = (offset_raw.parse::<i64>(), length_raw.parse::<i64>())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid range params", "code": "INVALID_RANGE_PARAMS" })),
        )
            .into_response();
    };
    if offset_i64 < 0 || length_i64 <= 0 || (length_i64 as usize) > MAX_DROP_BLOB_RANGE_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid range bounds", "code": "INVALID_RANGE_BOUNDS" })),
        )
            .into_response();
    }

    let root_bytes = match hex::decode(raw_root.trim()) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid blake3 root" })),
            )
                .into_response();
        }
    };

    // Enforce ShareScopeAcl strictly on HTTP drop range endpoint!
    if let Some(acl) = state.mesh_router.share_scope_allowlist() {
        if !acl.contains(&root_bytes) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "manifest_only ACL denied", "code": "SHARE_SCOPE_DENIED" })),
            )
                .into_response();
        }
    }

    let Ok(meta) = state.mesh_router.blob_store.meta(&root_bytes) else {
        return (StatusCode::NOT_FOUND, "Blob not found").into_response();
    };
    let total = meta.size_bytes;
    let start = offset_i64 as u64;
    if start >= total {
        return Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{total}"))
            .body(Body::empty())
            .unwrap();
    }
    let actual_len = (length_i64 as u64).min(total - start) as usize;
    match state
        .mesh_router
        .blob_store
        .read_verified_range(&root_bytes, start, actual_len)
    {
        Ok(bytes) => {
            let end = start + (bytes.len() as u64).saturating_sub(1);
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
                .header(header::CONTENT_LENGTH, bytes.len())
                .body(Body::from(bytes))
                .unwrap()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_drop_index(State(state): State<MobileDropState>) -> impl IntoResponse {
    let root = &state.manifest_root;
    Html(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>NoSignalDrop</title></head>\
         <body><h1>NoSignalDrop</h1><p><a href=\"/drop/{root}\">Open Mission Drop ({root})</a></p></body></html>"
    ))
}

async fn handle_drop_manifest_page(
    State(state): State<MobileDropState>,
    AxumPath(root): AxumPath<String>,
) -> Response {
    let manifest = match load_active_manifest(&state, &root) {
        Ok(m) => m,
        Err(st) => return (st, "Manifest not found").into_response(),
    };
    let mut links = String::new();
    for pack in &manifest.packs {
        if contains_forbidden_path_or_private(&pack.filename) {
            continue;
        }
        links.push_str(&format!(
            "<li><a href=\"/drop/file/{}/{}\">{}</a> ({} bytes)</li>",
            state.manifest_root, pack.filename, pack.filename, pack.size_bytes
        ));
    }
    Html(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>NoSignalDrop — {}</title></head>\
         <body><h1>{}</h1><ul>{}</ul></body></html>",
        manifest.mission_name, manifest.mission_name, links
    ))
    .into_response()
}

async fn handle_drop_file(
    State(state): State<MobileDropState>,
    AxumPath((root, filename)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if filename.contains('/') || contains_forbidden_path_or_private(&filename) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let manifest = match load_active_manifest(&state, &root) {
        Ok(m) => m,
        Err(st) => return (st, "Manifest not found").into_response(),
    };
    let Some(pack) = manifest.packs.iter().find(|p| p.filename == filename) else {
        return (StatusCode::NOT_FOUND, "Pack not in drop manifest").into_response();
    };

    // Serve from BlobStore by BLAKE3 root first (enforces ShareScopeAcl)
    if let Ok(root_vec) = hex::decode(pack.blake3_root.trim()) {
        if root_vec.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&root_vec);
            if let Some(acl) = state.mesh_router.share_scope_allowlist() {
                if !acl.contains(&arr) {
                    return (StatusCode::FORBIDDEN, "ShareScopeAcl denied").into_response();
                }
            }
            if let Ok(meta) = state.mesh_router.blob_store.meta(&arr) {
                return serve_blob_with_range(
                    &state.mesh_router.blob_store,
                    &arr,
                    meta.size_bytes,
                    &filename,
                    &headers,
                );
            }
        }
    }

    // Fallback: serve from registered non-private archive matching filename
    if let Some(reg) = state.registry.get_by_filename(&filename) {
        if reg.summary.is_private {
            return (StatusCode::FORBIDDEN, "Private archive denied").into_response();
        }
        return serve_raw_archive_file(Arc::clone(&reg.archive), &filename, &headers);
    }

    (StatusCode::NOT_FOUND, "Pack data not available").into_response()
}

fn stream_blob_range(
    store: crate::blob_store::BlobStore,
    root: [u8; 32],
    start: u64,
    len: u64,
) -> Body {
    let end = start.saturating_add(len);
    let stream = futures_lite::stream::unfold((store, root, start, end), |(st, rt, pos, end)| async move {
        if pos >= end {
            return None;
        }
        let to_read = ((end - pos) as usize).min(STREAM_CHUNK_BYTES);
        let st_clone = st.clone();
        let res = tokio::task::spawn_blocking(move || st_clone.read_verified_range(&rt, pos, to_read)).await;
        match res {
            Ok(Ok(buf)) if buf.is_empty() => None,
            Ok(Ok(buf)) => {
                let next_pos = pos + buf.len() as u64;
                Some((
                    Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(buf)),
                    (st, rt, next_pos, end),
                ))
            }
            Ok(Err(e)) => Some((Err(std::io::Error::other(e.to_string())), (st, rt, end, end))),
            Err(e) => Some((Err(std::io::Error::other(e.to_string())), (st, rt, end, end))),
        }
    });
    Body::from_stream(stream)
}

fn serve_blob_with_range(
    store: &crate::blob_store::BlobStore,
    root: &[u8; 32],
    total: u64,
    filename: &str,
    headers: &HeaderMap,
) -> Response {
    let disp = format!("attachment; filename=\"{filename}\"");
    if let Some(raw_range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_http_byte_range(raw_range, total) {
            ParsedRange::Valid(start, end) => {
                let len = end - start + 1;
                Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_DISPOSITION, disp)
                    .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
                    .header(header::CONTENT_LENGTH, len)
                    .body(stream_blob_range(store.clone(), *root, start, len))
                    .unwrap()
            }
            ParsedRange::Unsatisfiable => Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                .body(Body::empty())
                .unwrap(),
            ParsedRange::Ignore => serve_blob_full(store, root, total, &disp),
        }
    } else {
        serve_blob_full(store, root, total, &disp)
    }
}

fn serve_blob_full(
    store: &crate::blob_store::BlobStore,
    root: &[u8; 32],
    total: u64,
    disp: &str,
) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_DISPOSITION, disp)
        .header(header::CONTENT_LENGTH, total)
        .body(stream_blob_range(store.clone(), *root, 0, total))
        .unwrap()
}

/// Running handle for the ephemeral read-only `0.0.0.0:<drop_port>` drop server.
pub struct MobileDropHttpServer {
    pub port: u16,
    pub manifest_root: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl MobileDropHttpServer {
    pub async fn spawn(port: u16, state: MobileDropState) -> Result<Self> {
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind drop HTTP listener on {bind_addr}"))?;
        let bound_port = listener.local_addr()?.port();
        let manifest_root = state.manifest_root.clone();
        let router = build_mobile_drop_router(state);
        let (tx, rx) = oneshot::channel::<()>();

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(Self {
            port: bound_port,
            manifest_root,
            shutdown_tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

impl Drop for MobileDropHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Checks if a filename is safe (no path traversal or `personal_tracks*`).
pub fn is_safe_mobile_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !contains_forbidden_path_or_private(name)
        && Path::new(name).file_name().and_then(|s| s.to_str()) == Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blob_store::BlobStore,
        policy::{PolicyConfig, PolicyEngine},
        remote_range::{write_minimal_zim, MinimalZimMetadata},
        router::{MeshRouter, RouterConfig},
        ticket::NodeIdentity,
    };
    use std::collections::HashSet;
    use tempfile::TempDir;
    use tower::ServiceExt;

    fn make_loopback_fixture() -> (TempDir, MobileLoopbackState, String) {
        let dir = TempDir::new().unwrap();
        let registry = Arc::new(ZimRegistry::new());

        let map_zim = dir.path().join("terrazim_us-ut-zion.zim");
        let cfg = serde_json::json!({
            "schema": "openmapzim.map-config.v1",
            "title": "Zion Tactical",
            "region": "us-ut-zion",
            "bounds": [-113.1, 37.1, -112.9, 37.3],
            "tiers": ["basemap", "terrain-rgb"],
            "tierZooms": { "basemap": [0, 15], "terrain-rgb": [0, 14] },
            "layerKind": "terrazim",
            "uhdCoverageBoxes": [[-113.05, 37.15, -112.95, 37.25]]
        })
        .to_string();
        write_minimal_zim(
            &map_zim,
            &MinimalZimMetadata {
                name: "terrazim_us-ut-zion".into(),
                title: "Zion Tactical".into(),
                map_config_json: Some(cfg),
                ..Default::default()
            },
            &[("basemap/12/10/20.webp".into(), b"0123456789ABCDEF_TILE_DATA".to_vec())],
        )
        .unwrap();
        std::fs::write(
            dir.path().join("terrazim_us-ut-zion.zim.idx"),
            r#"{"schema":"terrazim.zim-idx.v1","tile_count":1,"bounds":[-113.1,37.1,-112.9,37.3],"tiers":{}}"#,
        )
        .unwrap();
        registry.register_path(&map_zim, None, "internal").unwrap();

        let ui_zim = dir.path().join("nosignal_ui_ham.zim");
        write_minimal_zim(
            &ui_zim,
            &MinimalZimMetadata {
                name: "nosignal_ui_ham".into(),
                title: "HAM Field UI".into(),
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        registry.register_path(&ui_zim, None, "internal").unwrap();

        let token = "a".repeat(64);
        let state = MobileLoopbackState {
            registry,
            guard: Arc::new(LoopbackSessionGuard::new(token.clone())),
            endpoint_id: Some("abcd1234".into()),
            extra_allowed_origins: Arc::new(Vec::new()),
        };
        (dir, state, token)
    }

    #[tokio::test]
    async fn test_loopback_catalog_range_ui_csp_and_control_guard() {
        let (_dir, state, token) = make_loopback_fixture();
        let app = build_mobile_loopback_router(state);

        // 1. /api/catalog.json returns complete LoopbackArchiveSummary metadata
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/catalog.json").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let cat: Value = serde_json::from_slice(&body).unwrap();
        let zion = cat["archives"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["archive_id"] == "terrazim_us-ut-zion")
            .unwrap();
        assert_eq!(zion["bounds"], json!([-113.1, 37.1, -112.9, 37.3]));
        assert_eq!(zion["tiers"], json!(["basemap", "terrain-rgb"]));
        assert_eq!(zion["tierZooms"]["basemap"], json!([0, 15]));
        assert_eq!(zion["layerKind"], "terrazim");
        assert_eq!(zion["uhdCoverageBoxes"], json!([[-113.05, 37.15, -112.95, 37.25]]));
        assert_eq!(zion["hasSpatialIndex"], true);
        assert_eq!(zion["content_base"], "/content/terrazim_us-ut-zion/");

        // 2. /zim/{id}/{path} and /content/{id}/{path} support HTTP 200, 206, and 416
        for prefix in ["/zim/terrazim_us-ut-zion", "/content/terrazim_us-ut-zion"] {
            let r200 = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{prefix}/tiles/basemap/12/10/20.webp"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r200.status(), StatusCode::OK);
            let full = axum::body::to_bytes(r200.into_body(), 1024).await.unwrap();
            assert_eq!(&full[..], b"0123456789ABCDEF_TILE_DATA");

            let r206 = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{prefix}/tiles/basemap/12/10/20.webp"))
                        .header(header::RANGE, "bytes=10-15")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                r206.headers().get(header::CONTENT_RANGE).unwrap(),
                "bytes 10-15/26"
            );
            let sub = axum::body::to_bytes(r206.into_body(), 1024).await.unwrap();
            assert_eq!(&sub[..], b"ABCDEF");

            let r416 = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("{prefix}/tiles/basemap/12/10/20.webp"))
                        .header(header::RANGE, "bytes=999-1024")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        }

        // 3. /ui/{id} redirects (307) to /ui/{id}/, and /ui/{id}/index.html serves with loopback-only CSP
        let r_ui_redir = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/nosignal_ui_ham")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ui_redir.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            r_ui_redir.headers().get(header::LOCATION).unwrap(),
            "/ui/nosignal_ui_ham/"
        );
        // Dynamic viewer_url resolves to mounted UI pack (nosignal_ui_ham, not hardcoded openmapzim_viewer)
        assert_eq!(zion["viewer_url"], "/ui/nosignal_ui_ham/");
        assert_eq!(cat["viewer_url"], "/ui/nosignal_ui_ham/");

        // Streaming /downloads/{filename} serves full archive without whole-file RAM allocation
        let r_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/downloads/terrazim_us-ut-zion.zim")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dl.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(r_dl.into_body(), 4 * 1024 * 1024).await.unwrap();
        assert!(dl_bytes.starts_with(b"ZIM\x04"));

        let r_ui = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/nosignal_ui_ham/index.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ui.status(), StatusCode::OK);
        assert_eq!(
            r_ui.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            UI_ZIM_CSP
        );

        // 4. Control routes (/api/control/*) fail closed on missing/wrong token or non-loopback peer
        let loopback_peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321)));
        let remote_peer = ConnectInfo(SocketAddr::from(([192, 168, 43, 10], 54321)));

        // Missing token -> 401
        let mut req_no_tok = Request::builder()
            .uri("/api/control/status")
            .body(Body::empty())
            .unwrap();
        req_no_tok.extensions_mut().insert(loopback_peer);
        let r_no_tok = app.clone().oneshot(req_no_tok).await.unwrap();
        assert_eq!(r_no_tok.status(), StatusCode::UNAUTHORIZED);

        // Wrong token -> 401
        let mut req_bad_tok = Request::builder()
            .uri("/api/control/status")
            .header(header::AUTHORIZATION, format!("Bearer {}", "b".repeat(64)))
            .body(Body::empty())
            .unwrap();
        req_bad_tok.extensions_mut().insert(loopback_peer);
        let r_bad_tok = app.clone().oneshot(req_bad_tok).await.unwrap();
        assert_eq!(r_bad_tok.status(), StatusCode::UNAUTHORIZED);

        // Non-loopback peer with valid token -> 403
        let mut req_remote = Request::builder()
            .uri("/api/control/status")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req_remote.extensions_mut().insert(remote_peer);
        let r_remote = app.clone().oneshot(req_remote).await.unwrap();
        assert_eq!(r_remote.status(), StatusCode::FORBIDDEN);

        // Exact loopback peer + valid 32-byte bearer token -> 200
        let mut req_ok = Request::builder()
            .uri("/api/control/status")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req_ok.extensions_mut().insert(loopback_peer);
        let r_ok = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_drop_only_isolation() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let policy = PolicyEngine::in_memory(PolicyConfig::default());
        let router = MeshRouter::spawn(id.secret_key, store, policy, RouterConfig::default())
            .await
            .unwrap();

        let pack_bytes = b"VERIFIED_DROP_PACK_PAYLOAD_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
        let pack_root = router.import_blob(&pack_bytes).await.unwrap();
        let secret_bytes = b"UNLISTED_PRIVATE_BLOB".to_vec();
        let secret_root = router.import_blob(&secret_bytes).await.unwrap();

        let manifest_val = json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "Drop Isolation Test",
            "created_at": "2026-12-23T00:00:00Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack", "bounds": [-113.1, 37.1, -112.9, 37.3] },
            "packs": [{
                "filename": "region_drop.zim",
                "layer": "terrain",
                "format": "zim",
                "blake3_root": hex::encode(pack_root),
                "size_bytes": pack_bytes.len(),
                "required": true
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        let manifest_root = blake3::hash(&manifest_bytes).to_hex().to_string();
        let mdir = dir.path().join("manifests");
        std::fs::create_dir_all(&mdir).unwrap();
        std::fs::write(mdir.join(format!("{manifest_root}.json")), &manifest_bytes).unwrap();

        let mut acl = HashSet::new();
        acl.insert(pack_root);
        router.set_share_scope_allowlist(Some(acl));

        let drop_app = build_mobile_drop_router(MobileDropState {
            state_dir: dir.path().to_path_buf(),
            manifest_root: manifest_root.clone(),
            mesh_router: router.clone(),
            registry: Arc::new(ZimRegistry::new()),
        });

        // 1. Allowed data-plane routes -> 200
        for uri in [
            "/api/mesh/health".to_string(),
            "/api/mesh/addr".to_string(),
            format!("/api/mesh/manifests/{manifest_root}"),
            "/drop".to_string(),
            format!("/drop/{manifest_root}"),
        ] {
            let r = drop_app
                .clone()
                .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "expected 200 on {uri}");
        }

        // 2. HTTP 206 Range on /drop/file/{root}/{file} and /api/mesh/blobs/{root}/range
        let r_file = drop_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/drop/file/{manifest_root}/region_drop.zim"))
                    .header(header::RANGE, "bytes=0-15")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_file.status(), StatusCode::PARTIAL_CONTENT);
        let chunk = axum::body::to_bytes(r_file.into_body(), 1024).await.unwrap();
        assert_eq!(&chunk[..], &pack_bytes[0..16]);

        let r_blob = drop_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/mesh/blobs/{}/range?offset=9&length=10",
                        hex::encode(pack_root)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_blob.status(), StatusCode::PARTIAL_CONTENT);
        let bchunk = axum::body::to_bytes(r_blob.into_body(), 1024).await.unwrap();
        assert_eq!(&bchunk[..], &pack_bytes[9..19]);

        // Unlisted blob root denied by ShareScopeAcl -> 403
        let r_acl_deny = drop_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/mesh/blobs/{}/range?offset=0&length=8",
                        hex::encode(secret_root)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_acl_deny.status(), StatusCode::FORBIDDEN);

        // 3. Admin/control routes MUST return 404 Not Found
        for admin_uri in [
            "/mesh/",
            "/api/mesh/auth/login",
            "/api/mesh/config",
            "/api/mesh/files",
            "/api/mesh/summary",
            "/api/mesh/storage",
            "/sidecar/status",
        ] {
            let r = drop_app
                .clone()
                .oneshot(Request::builder().uri(admin_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::NOT_FOUND,
                "expected 404 on admin route {admin_uri}"
            );
        }

        // 4. personal_tracks* (any case) and .. traversal -> 403 Forbidden
        for bad_uri in [
            format!("/drop/file/{manifest_root}/personal_tracks.zim"),
            format!("/drop/file/{manifest_root}/PERSONAL_TRACKS_2026.ZIM"),
            format!("/drop/file/{manifest_root}/..%2fsecret.zim"),
            "/drop/..".to_string(),
        ] {
            let r = drop_app
                .clone()
                .oneshot(Request::builder().uri(&bad_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::FORBIDDEN,
                "expected 403 on forbidden path {bad_uri}"
            );
        }

        router.shutdown().await.unwrap();
    }

    #[test]
    fn p2_loopback_origin_rejects_null_and_empty_origins() {
        assert!(!is_allowed_loopback_origin(""));
        assert!(!is_allowed_loopback_origin("   "));
        assert!(!is_allowed_loopback_origin("null"));
        assert!(!is_allowed_loopback_origin("NULL"));
        assert!(!is_allowed_loopback_origin("https://evil.example"));
        assert!(is_allowed_loopback_origin("http://127.0.0.1:8094"));
        assert!(is_allowed_loopback_origin("http://localhost:5173"));
        assert!(is_allowed_loopback_origin("capacitor://localhost"));
        assert!(is_allowed_loopback_origin("http://[::1]:8094"));

        let guard = LoopbackSessionGuard::new("secret-token-123");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer secret-token-123"),
        );
        headers.insert(
            header::ORIGIN,
            axum::http::HeaderValue::from_static("null"),
        );
        let err = guard
            .verify_peer_and_token(Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)), &headers)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(err.1, "disallowed_origin");
    }

    #[tokio::test]
    async fn loopback_pbf_gzip_header_no_store_trailing_slash_and_catalog_parity() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let dir = TempDir::new().unwrap();
        let registry = Arc::new(ZimRegistry::new());

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"MVT_VECTOR_TILE_DATA").unwrap();
        let gzipped_pbf = gz.finish().unwrap();
        assert_eq!(&gzipped_pbf[0..2], &[0x1F, 0x8B]);

        let zim_path = dir.path().join("streetzim_us_ut.zim");
        let cfg = serde_json::json!({
            "schema": "openmapzim.streetzim.v1",
            "title": "Utah Streets",
            "region": "us-ut",
            "layerType": "terrain-uhd",
            "layerKind": "terrazim",
            "coverageUrl": "coverage.geojson",
            "overlaysBasePacks": ["us-ut"],
            "uhdCoverageBoxes": [[-113.1, 37.1, -112.9, 37.3]],
            "minZoom": 16,
            "maxZoom": 17,
            "lidarMinZoom": 16,
            "lidarMaxZoom": 17,
            "hasLidar": true,
            "sources": { "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp" }
        })
        .to_string();
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "streetzim_us_ut".into(),
                title: "Utah Streets".into(),
                map_config_json: Some(cfg),
                ..Default::default()
            },
            &[
                ("12/10/20.pbf".into(), gzipped_pbf.clone()),
                ("terrain-lidar/16/100/200.webp".into(), b"RIFF_UHD_16".to_vec()),
            ],
        )
        .unwrap();
        std::fs::write(
            dir.path().join("streetzim_us_ut.zim.idx"),
            r#"{"schema":"terrazim.zim-idx.v1","tile_count":2,"tiers":{}}"#,
        )
        .unwrap();
        registry.register_path(&zim_path, None, "internal").unwrap();

        let state = MobileLoopbackState {
            registry,
            guard: Arc::new(LoopbackSessionGuard::new(String::new())),
            endpoint_id: None,
            extra_allowed_origins: Arc::new(Vec::new()),
        };
        let app = build_mobile_loopback_router(state);

        // 1. Gzipped .pbf returns Content-Encoding: gzip AND Cache-Control: no-store
        let pbf_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/streetzim_us_ut/tiles/12/10/20.pbf")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pbf_resp.status(), StatusCode::OK);
        assert_eq!(
            pbf_resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            pbf_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        // 2. terrain-uhd alias on ZIM\x04 returns 200 OK with Cache-Control: no-store
        let uhd_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/streetzim_us_ut/tiles/terrain-uhd/16/100/200.webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(uhd_resp.status(), StatusCode::OK);
        assert_eq!(
            uhd_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(uhd_resp.headers().get(header::CONTENT_ENCODING).is_none());

        // 3. Trailing-slash /content/{id}/ and /zim/{id}/ route to index.html (200 OK)
        for idx_uri in ["/content/streetzim_us_ut/", "/zim/streetzim_us_ut/"] {
            let idx_resp = app
                .clone()
                .oneshot(Request::builder().uri(idx_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(idx_resp.status(), StatusCode::OK, "expected 200 on {idx_uri}");
        }

        // 4. /api/catalog.json parity fields: project, idx_url, coverage_boxes, overlays_base_packs, prefixed coverage_url
        let cat_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/catalog.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cat_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(cat_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let cat: Value = serde_json::from_slice(&body).unwrap();
        let item = &cat["archives"][0];
        assert_eq!(item["project"], "streetzim");
        assert_eq!(item["idx_url"], "/downloads/streetzim_us_ut.zim.idx");
        assert_eq!(
            item["coverage_url"],
            "/content/streetzim_us_ut/coverage.geojson"
        );
        assert_eq!(
            item["coverage_boxes"],
            json!([[-113.1, 37.1, -112.9, 37.3]])
        );
        assert_eq!(item["overlays_base_packs"], json!(["us-ut"]));
    }
}
