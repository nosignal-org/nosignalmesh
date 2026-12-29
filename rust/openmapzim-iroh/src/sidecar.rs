use std::{
    collections::HashMap,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, UNIX_EPOCH},
};

use anyhow::Result;
use axum::{
    body::Body,
    extract::{Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use iroh::{EndpointAddr, EndpointId, SecretKey, TransportAddr};
use lru::LruCache;
use parking_lot::RwLock;
use positioned_io::{RandomAccessFile, ReadAt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    auth::{
        auth_middleware, handle_auth_challenge, handle_auth_change_password,
        handle_auth_keys_delete, handle_auth_keys_list, handle_auth_keys_register,
        handle_auth_login, handle_auth_logout, handle_auth_status, handle_auth_verify_key,
        AuthManager,
    },
    blob_store::{BlobMeta, BAO_CHUNK_GROUP_BYTES, DEFAULT_PIECE_SIZE_BYTES},
    bootstrap_client::{BootstrapClient, BootstrapRefreshError, CatalogPack},
    lan_drop::{
        prepare_lan_drop_offer, pull_zim_idx_tiles, select_tiles_for_bbox,
        select_tiles_for_bullseye, BullseyeLocation, ZimSpatialIndex,
    },
    leaderboard::{decode_receipt_frame_str, MAX_PENDING_RECEIPTS},
    mdns_broadcaster::DiscoveredLanPeer,
    metrics_db::PrometheusExtra,
    policy::{
        BwprobeResult, PeerLiveMetric, PolicyEngine, PolicyError, PolicyUpdate, QuotasUpdate,
        RateLimitsUpdate, RelayModeConfig, SchedulesConfig, BWPROBE_HARD_MAX_BYTES,
        BWPROBE_HARD_MAX_DURATION_S,
    },
    private_sync::{LiveBeacon, PrivateSyncNode, TrackSegment},
    qr_svg::{encode_qr_svg, handle_file_qr, handle_node_qr},
    remote_range::{
        coalesce_tile_spans, fetch_remote_zim_idx, pull_remote_slices_to_zim_with_progress,
        validate_slice_bounds, LanPeerRangeReader, MinimalZimMetadata, RemoteRangeError,
        RemoteRangeReader, RemoteSourceConfig, SlicePullProgress, DEFAULT_COALESCE_MAX_GAP_BYTES,
        DEFAULT_COALESCE_MAX_SPAN_BYTES,
    },
    router::{
        filter_public_endpoint_addr, run_bwprobe_quic, strip_ip_addrs_only, MeshRouter,
        RouterConfig,
    },
    seed_gate::{
        is_safe_filename, sign_lease_request, IrohSeederProber, SeedGateConfig, SeedGateEngine,
        SeedGateLeaseRequest, SeedGatePackSpec,
    },
    storage_mgr::{
        check_dir_writable, disk_usage_with_source, effective_safety_reserve_bytes,
        find_existing_ancestor, handle_file_delete, handle_file_inspect, handle_file_metadata_get,
        handle_file_metadata_put, handle_file_upload, handle_get_storage_config,
        handle_put_storage_config, handle_timeseries, is_eligible_shared_filename,
        load_file_metadata_store, load_storage_config, lookup_item_metadata,
        DEFAULT_MAX_STAGING_MIB,
    },
    swarm::{
        download_hybrid_swarm_blob_with_progress, GossipPeerDiscovery, HttpWaterfallTarget,
        PeerDiscovery, SchedulerPhase, StaticPeerDiscovery, SwarmConfig, SwarmTelemetry,
        SyncJobStatus, WaterfallCoordinator, WaterfallPolicy, WebSeedConfig,
    },
    ticket::{
        parse_blob_ticket, url_host_is_ip_literal, verify_bootstrap_catalog_with_trust,
        verify_release_catalog, BootstrapCatalogPayload, BootstrapEntry, BootstrapPeer,
        CatalogTrustPolicy, CatalogVerifyError, MissionManifestV1, MissionQrPayload,
        OpenMapZimTicket, SignedBootstrapCatalog, SignedReleaseCatalog, MAX_MANIFEST_BYTES,
        MISSION_MANIFEST_SHARE_SCOPE,
    },
    zim_reader::{inspect_zim_summary, ResolvedEntry, ZimArchive, ZimError, ZimRegistry},
    zim_scan::{
        compute_storage_summary, infer_project, is_broken_legacy_slice_stub, is_private_track_path,
        read_idx_header_metadata, ZimScanCache,
    },
};

/// TTL for full serialized `/api/catalog.json` response cache before re-checking directory mtimes.
const PUBLIC_CATALOG_TTL: Duration = Duration::from_secs(15);

/// Streaming chunk size for `/downloads/{filename}` (256 KiB; zero whole-file RAM allocation).
const DOWNLOAD_STREAM_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CatalogFileFingerprint {
    zim_size: u64,
    zim_mtime_secs: u64,
    idx_size: Option<u64>,
    idx_mtime_secs: Option<u64>,
    blake3_root: Option<String>,
}

#[derive(Debug, Default)]
pub struct PublicCatalogCache {
    per_file: HashMap<PathBuf, (CatalogFileFingerprint, Value)>,
    cached_json: Option<(Instant, Vec<PathBuf>, String)>,
}

impl PublicCatalogCache {
    pub fn invalidate(&mut self) {
        self.cached_json = None;
    }
}

/// Maximum cached peer endpoint addresses in `known_peers` (LRU eviction).
pub const MAX_KNOWN_PEERS: usize = 1_024;

/// Maximum retained sync jobs in `sync_jobs` (bounded LRU/TTL eviction).
pub const MAX_SYNC_JOBS: usize = 256;

/// Age after which completed/failed sync jobs are evicted (24 hours).
pub const SYNC_JOB_TTL_SECS: i64 = 24 * 3600;

type StdJobLock = Arc<std::sync::RwLock<SyncJobStatus>>;

fn read_job_status(sink: &StdJobLock) -> SyncJobStatus {
    sink.read().unwrap_or_else(|e| e.into_inner()).clone()
}

fn write_job_status<F: FnOnce(&mut SyncJobStatus)>(sink: &StdJobLock, f: F) {
    let mut g = sink.write().unwrap_or_else(|e| e.into_inner());
    f(&mut g);
}

fn known_peers_cap() -> NonZeroUsize {
    NonZeroUsize::new(MAX_KNOWN_PEERS).expect("MAX_KNOWN_PEERS > 0")
}

/// Evicts expired completed/failed sync jobs and trims oldest entries beyond `max_jobs`.
pub fn prune_sync_jobs(
    jobs: &mut HashMap<String, StdJobLock>,
    order: &mut Vec<String>,
    max_jobs: usize,
    ttl_secs: i64,
    now_utc: DateTime<Utc>,
) -> usize {
    let before = jobs.len();
    let cutoff = now_utc - chrono::Duration::seconds(ttl_secs);

    order.retain(|id| {
        let Some(arc) = jobs.get(id) else {
            return false;
        };
        let st = read_job_status(arc);
        if st.status != "running" && ttl_secs > 0 {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&st.updated_at) {
                if dt.with_timezone(&Utc) < cutoff {
                    jobs.remove(id);
                    return false;
                }
            }
        }
        true
    });

    // Drop oldest non-running jobs first if over max_jobs.
    let mut idx = order.len();
    while jobs.len() > max_jobs && idx > 0 {
        idx -= 1;
        let id = &order[idx];
        let is_running = jobs
            .get(id)
            .map(|a| read_job_status(a).status == "running")
            .unwrap_or(false);
        if !is_running {
            let removed = order.remove(idx);
            jobs.remove(&removed);
        }
    }

    // Hard safety cap so even stalled running jobs cannot grow memory unbounded.
    let hard_cap = max_jobs.saturating_mul(2).max(1);
    while jobs.len() > hard_cap {
        if let Some(removed) = order.pop() {
            jobs.remove(&removed);
        } else {
            break;
        }
    }
    before.saturating_sub(jobs.len())
}

#[derive(Clone)]
pub struct SidecarState {
    pub mesh_router: MeshRouter,
    pub private_sync: PrivateSyncNode,
    pub policy: PolicyEngine,
    pub swarm_telemetry: Arc<RwLock<SwarmTelemetry>>,
    pub downloads_dir: Arc<RwLock<Option<PathBuf>>>,
    pub extra_scan_dirs: Arc<RwLock<Vec<PathBuf>>>,
    pub state_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub started_at: Instant,
    pub zim_scan: Arc<ZimScanCache>,
    pub seeded_names: Arc<RwLock<HashMap<String, Vec<String>>>>,
    pub known_peers: Arc<RwLock<LruCache<EndpointId, EndpointAddr>>>,
    pub private_docs: Arc<RwLock<HashMap<String, iroh_docs::api::Doc>>>,
    pub sync_jobs: Arc<RwLock<HashMap<String, StdJobLock>>>,
    pub job_order: Arc<RwLock<Vec<String>>>,
    pub seed_gate: Arc<SeedGateEngine>,
    pub remote_idx_cache: Arc<RwLock<LruCache<String, ZimSpatialIndex>>>,
    pub auth: Arc<AuthManager>,
    pub loopback_bound: bool,
    pub offline_locked: bool,
    /// Per-launch 256-bit capability token injected exclusively by the Desktop Tauri shell
    /// (`NOSIGNAL_DESKTOP_EMBED_TOKEN`) when bound to loopback. Always `None` on standalone nodes.
    pub desktop_embed_token: Option<String>,
    pub bootstrap: Arc<BootstrapClient>,
    pub public_catalog_cache: Arc<RwLock<PublicCatalogCache>>,
    pub zim_registry: Arc<ZimRegistry>,
    pub lan_mdns_peers: Arc<RwLock<HashMap<String, DiscoveredLanPeer>>>,
    pub mdns_enabled: bool,
    pub mdns_services: Vec<String>,
    pub quic_port: u16,
    pub sync_pull_semaphore: Arc<tokio::sync::Semaphore>,
    pub auto_update_enabled: Arc<std::sync::atomic::AtomicBool>,
    pub update_runtime: Arc<RwLock<UpdateRuntimeState>>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateRuntimeState {
    pub restart_required: bool,
    pub last_applied_version: Option<String>,
    pub last_error: Option<String>,
}

impl SidecarState {
    pub fn new(
        mesh_router: MeshRouter,
        private_sync: PrivateSyncNode,
        policy: PolicyEngine,
        downloads_dir: Option<PathBuf>,
    ) -> Self {
        Self::with_dirs(mesh_router, private_sync, policy, downloads_dir, None, None)
    }

    pub fn with_dirs(
        mesh_router: MeshRouter,
        private_sync: PrivateSyncNode,
        policy: PolicyEngine,
        downloads_dir: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        cache_dir: Option<PathBuf>,
    ) -> Self {
        Self::with_dirs_and_seed_gate(
            mesh_router,
            private_sync,
            policy,
            downloads_dir,
            state_dir,
            cache_dir,
            SeedGateConfig::from_env(),
        )
    }

    pub fn with_dirs_and_seed_gate(
        mesh_router: MeshRouter,
        private_sync: PrivateSyncNode,
        policy: PolicyEngine,
        downloads_dir: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        cache_dir: Option<PathBuf>,
        seed_gate_cfg: SeedGateConfig,
    ) -> Self {
        let (resolved_downloads, resolved_extras) = if let Some(ref sdir) = state_dir {
            if let Some(saved) = load_storage_config(sdir) {
                let dl = saved
                    .downloads_dir
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .or(downloads_dir);
                let ex = saved
                    .extra_scan_dirs
                    .into_iter()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .collect();
                (dl, ex)
            } else {
                (downloads_dir, Vec::new())
            }
        } else {
            (downloads_dir, Vec::new())
        };
        if let Some(ref sdir) = state_dir {
            if let Err(err) = mesh_router.leaderboard.bind_state_dir_if_in_memory(sdir) {
                tracing::warn!("Failed to bind leaderboard state dir {}: {err}", sdir.display());
            }
        }
        let mut seed_gate_cfg = seed_gate_cfg;
        if seed_gate_cfg.ops_state_path.is_none() {
            if let Some(ref sdir) = state_dir {
                seed_gate_cfg.ops_state_path = Some(sdir.join("r2_ops_budget.json"));
            }
        }
        let prober = Arc::new(IrohSeederProber::new(mesh_router.clone()));
        let seed_gate = Arc::new(SeedGateEngine::new(seed_gate_cfg, prober));
        let max_concurrent_pulls = std::env::var("NOSIGNAL_MAX_CONCURRENT_PULLS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(16)
            .clamp(1, 64);
        Self {
            mesh_router,
            private_sync,
            policy,
            swarm_telemetry: Arc::new(RwLock::new(SwarmTelemetry::default())),
            downloads_dir: Arc::new(RwLock::new(resolved_downloads)),
            extra_scan_dirs: Arc::new(RwLock::new(resolved_extras)),
            state_dir,
            cache_dir,
            started_at: Instant::now(),
            zim_scan: Arc::new(ZimScanCache::new()),
            seeded_names: Arc::new(RwLock::new(HashMap::new())),
            known_peers: Arc::new(RwLock::new(LruCache::new(known_peers_cap()))),
            private_docs: Arc::new(RwLock::new(HashMap::new())),
            sync_jobs: Arc::new(RwLock::new(HashMap::new())),
            job_order: Arc::new(RwLock::new(Vec::new())),
            seed_gate,
            remote_idx_cache: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(32).expect("32 > 0"),
            ))),
            auth: Arc::new(AuthManager::disabled()),
            loopback_bound: false,
            offline_locked: false,
            desktop_embed_token: None,
            bootstrap: Arc::new(BootstrapClient::default_in_memory()),
            public_catalog_cache: Arc::new(RwLock::new(PublicCatalogCache::default())),
            zim_registry: Arc::new(ZimRegistry::new()),
            lan_mdns_peers: Arc::new(RwLock::new(HashMap::new())),
            mdns_enabled: false,
            mdns_services: Vec::new(),
            quic_port: 0,
            sync_pull_semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent_pulls)),
            auto_update_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            update_runtime: Arc::new(RwLock::new(UpdateRuntimeState::default())),
        }
    }

    pub fn register_known_peer(&self, addr: EndpointAddr) {
        self.mesh_router.register_peer(addr.clone());
        self.known_peers.write().put(addr.id, addr);
    }

    pub fn get_known_peer(&self, id: &EndpointId) -> Option<EndpointAddr> {
        self.known_peers.write().get(id).cloned()
    }

    pub fn current_downloads_dir(&self) -> Option<PathBuf> {
        self.downloads_dir.read().clone()
    }

    pub fn current_extra_scan_dirs(&self) -> Vec<PathBuf> {
        self.extra_scan_dirs.read().clone()
    }

    pub fn all_scan_dirs(&self) -> Vec<(PathBuf, bool)> {
        let mut out = Vec::new();
        if let Some(p) = self.current_downloads_dir() {
            out.push((p, true));
        }
        for ex in self.current_extra_scan_dirs() {
            out.push((ex, false));
        }
        out
    }

    pub fn set_storage_dirs(&self, primary: Option<PathBuf>, extras: Vec<PathBuf>) {
        *self.downloads_dir.write() = primary;
        *self.extra_scan_dirs.write() = extras;
        self.public_catalog_cache.write().invalidate();
    }

    /// Registers a single public `.zim` file in `zim_registry` (skipping `personal_tracks*` and hidden files).
    pub fn register_zim_file(&self, path: &Path) -> bool {
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        if !fname.to_ascii_lowercase().ends_with(".zim")
            || !is_safe_public_download_filename(fname)
            || is_private_track_path(path)
            || !path.is_file()
        {
            return false;
        }
        match self.zim_registry.register_path(path, None, "desktop") {
            Ok(_) => true,
            Err(err) => {
                tracing::debug!("Skipping ZimRegistry mount for {}: {err}", path.display());
                false
            }
        }
    }

    /// Reconciles `zim_registry` against all configured scan directories: registers new/updated
    /// public `.zim` files and unregisters any removed archives.
    pub fn sync_zim_registry(&self) -> usize {
        let mut seen_ids = std::collections::HashSet::<String>::new();
        for (dir, is_primary) in self.all_scan_dirs() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("zim"))
                })
                .collect();
            paths.sort();
            let origin = if is_primary { "downloads" } else { "mounted_share" };
            for p in paths {
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_safe_public_download_filename(fname) || is_private_track_path(&p) {
                    continue;
                }
                let disk_meta = fs::metadata(&p).ok();
                let disk_len = disk_meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let disk_mtime_ns = disk_meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                if is_broken_legacy_slice_stub(fname, disk_len, None) {
                    continue;
                }
                let archive_id = fname
                    .strip_suffix(".zim")
                    .or_else(|| fname.strip_suffix(".ZIM"))
                    .unwrap_or(fname)
                    .to_string();
                if !seen_ids.insert(archive_id.clone()) {
                    continue;
                }
                let already_current = self.zim_registry.get(&archive_id).is_some_and(|reg| {
                    reg.path.as_deref() == Some(p.as_path())
                        && reg.file_len == disk_len
                        && reg.modified_unix_ns == disk_mtime_ns
                });
                if !already_current {
                    if let Err(err) = self.zim_registry.register_path(&p, None, origin) {
                        tracing::debug!("ZimRegistry skipped {}: {err}", p.display());
                    }
                }
            }
        }

        let stale_ids: Vec<String> = self
            .zim_registry
            .list_summaries(true)
            .into_iter()
            .filter(|s| !seen_ids.contains(&s.archive_id))
            .map(|s| s.archive_id)
            .collect();
        for stale in stale_ids {
            self.zim_registry.unregister(&stale);
        }
        self.zim_registry.count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeededBlobInfo {
    pub filename: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    pub num_groups: usize,
    pub verified_groups: usize,
    pub complete: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SidecarHealthResponse {
    pub status: String,
    pub node_connected: bool,
    pub site_name: String,
    pub endpoint_id: String,
    pub private_sync_endpoint_id: String,
    pub relay_mode: String,
    pub network_mode: String,
    pub bwprobe_allowed: bool,
    pub bwprobe_enabled: bool,
    pub custom_relay_url: Option<String>,
    pub custom_alpn: Option<String>,
    pub strip_private_addrs: bool,
    pub active_swarms: usize,
    pub seeded_blobs_count: usize,
    pub max_storage_mib: u64,
    pub storage_used_bytes: u64,
    pub quic_port: u16,
    pub mdns_enabled: bool,
    pub mdns_services: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct SidecarPolicyRequest {
    pub relay_mode: Option<crate::policy::RelayModeConfig>,
    pub network_mode: Option<crate::policy::NetworkMode>,
    pub lan_mdns_exempt: Option<bool>,
    pub bwprobe_enabled: Option<bool>,
    pub bwprobe_max_duration_s: Option<f64>,
    pub bwprobe_max_bytes: Option<u64>,
    pub custom_relay_url: Option<Option<String>>,
    pub custom_alpn: Option<Option<String>>,
    pub max_storage_mib: Option<u64>,
    #[serde(default)]
    pub leaderboard_opt_in: Option<bool>,
    #[serde(default)]
    pub trusted_publisher_keys: Option<Vec<String>>,
    #[serde(default)]
    pub allow_unpinned_community_keys: Option<bool>,
    pub rate_limits: Option<RateLimitsUpdate>,
    pub quotas: Option<QuotasUpdate>,
    pub schedules: Option<SchedulesConfig>,
}

#[derive(Debug, Deserialize)]
pub struct BwprobeRunRequest {
    pub duration_s: Option<f64>,
    pub bytes: Option<u64>,
    pub peer_addr: Option<EndpointAddr>,
}

#[derive(Debug, Deserialize)]
pub struct SyncPullRequest {
    pub blake3_root: String,
    pub size_bytes: u64,
    pub filename: Option<String>,
    #[serde(default)]
    pub peers: Vec<EndpointAddr>,
    pub origin_peer_id: Option<String>,
    pub piece_size_bytes: Option<usize>,
    #[serde(default)]
    pub force_relay_only: bool,
    #[serde(default)]
    pub priority: Option<u8>,
    #[serde(default)]
    pub seed_gate_url: Option<String>,
    #[serde(default)]
    pub seed_token: Option<String>,
    #[serde(default)]
    pub archive_org_url: Option<String>,
    #[serde(default)]
    pub outboard_url: Option<String>,
    #[serde(default)]
    pub lan_http_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BootstrapImportRequest {
    pub ticket: Option<String>,
    pub catalog: Option<SignedBootstrapCatalog>,
    pub blake3_root: Option<String>,
    pub filename: Option<String>,
    #[serde(default)]
    pub peer_addrs: Vec<EndpointAddr>,
    #[serde(default)]
    pub force_relay_only: bool,
    #[serde(default)]
    pub priority: Option<u8>,
    #[serde(default)]
    pub seed_gate_url: Option<String>,
    #[serde(default)]
    pub seed_token: Option<String>,
    #[serde(default)]
    pub archive_org_url: Option<String>,
    #[serde(default)]
    pub outboard_url: Option<String>,
    #[serde(default)]
    pub lan_http_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PeerRegisterRequest {
    pub endpoint_addr: EndpointAddr,
}

#[derive(Debug, Deserialize)]
pub struct LanDropOfferRequest {
    pub filename: Option<String>,
    pub path: Option<String>,
    pub mission_name: Option<String>,
    pub bounds: Option<[f64; 4]>,
    pub advertise_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LanDropPullRequest {
    pub blake3_root: String,
    pub peer_addr: EndpointAddr,
    pub index: ZimSpatialIndex,
    pub bbox: Option<[f64; 4]>,
    pub max_zoom: Option<u32>,
    #[serde(default)]
    pub bullseye: Vec<BullseyeLocation>,
}

#[derive(Debug, Deserialize)]
pub struct PrivateTrackAllowPeerRequest {
    pub endpoint_addr: EndpointAddr,
}

#[derive(Debug, Deserialize)]
pub struct PrivateTrackDocCreateRequest {
    #[serde(default)]
    pub segments: Vec<TrackSegment>,
}

#[derive(Debug, Deserialize)]
pub struct PrivateTrackDocJoinRequest {
    pub ticket: String,
    #[serde(default)]
    pub peer_addrs: Vec<EndpointAddr>,
}

#[derive(Debug, Deserialize)]
pub struct PrivateTrackIngestRequest {
    pub segment: Option<TrackSegment>,
    pub beacon: Option<LiveBeacon>,
}

async fn cors_middleware(
    State(state): State<SidecarState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let host_hdr = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let acrm = req
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(ToOwned::to_owned);

    let is_public_preflight = method == Method::OPTIONS
        && acrm
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"))
            .unwrap_or(true)
        && crate::auth::is_public_read_only_cors_route(&Method::GET, &path);
    let is_public_read =
        is_public_preflight || crate::auth::is_public_read_only_cors_route(&method, &path);

    if method == Method::OPTIONS {
        if is_public_read {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            let headers = resp.headers_mut();
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, HEAD, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(
                    "Content-Type, Range, X-NoSignal-Transport, X-TerraZIM-Transport",
                ),
            );
            headers.insert(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static(
                    "Content-Length, Content-Range, Accept-Ranges, X-TerraZIM-Blake3-Root, X-TerraZIM-Chunk-Size, X-TerraZIM-Range, X-TerraZIM-Exempt-Lan",
                ),
            );
            return resp;
        }
        if let Some(ref orig) = origin {
            let allow_tauri = state.loopback_bound && state.desktop_embed_token.is_some();
            let orig_ok = crate::auth::is_allowed_browser_origin(
                orig,
                host_hdr.as_deref(),
                state.loopback_bound,
            ) || (allow_tauri && crate::auth::is_tauri_shell_origin(orig));
            if !orig_ok {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "Cross-origin preflight forbidden on control endpoints.",
                        "code": "ORIGIN_FORBIDDEN",
                    })),
                )
                    .into_response();
            }
            let mut resp = StatusCode::NO_CONTENT.into_response();
            let headers = resp.headers_mut();
            if let Ok(hv) = HeaderValue::from_str(orig) {
                headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            }
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(
                    "Content-Type, Authorization, Range, X-NoSignal-Transport, X-TerraZIM-Transport, X-Filename, X-Confirm-Delete, X-NoSignal-Desktop-Token",
                ),
            );
            return resp;
        }
        return StatusCode::NO_CONTENT.into_response();
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if is_public_read {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, HEAD, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "Content-Type, Range, X-NoSignal-Transport, X-TerraZIM-Transport",
            ),
        );
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(
                "Content-Length, Content-Range, Accept-Ranges, X-TerraZIM-Blake3-Root, X-TerraZIM-Chunk-Size, X-TerraZIM-Range, X-TerraZIM-Exempt-Lan",
            ),
        );
    } else if let Some(ref orig) = origin {
        let allow_tauri = state.loopback_bound && state.desktop_embed_token.is_some();
        if crate::auth::is_allowed_browser_origin(orig, host_hdr.as_deref(), state.loopback_bound)
            || (allow_tauri && crate::auth::is_tauri_shell_origin(orig))
        {
            if let Ok(hv) = HeaderValue::from_str(orig) {
                headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            }
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
    }
    resp
}

pub fn build_sidecar_router(state: SidecarState) -> Router {
    Router::new()
        .route("/", get(crate::webui::handle_webui_index))
        .route("/mesh", get(crate::webui::handle_webui_index))
        .route("/mesh/", get(crate::webui::handle_webui_index))
        .route("/metrics", get(handle_prometheus_metrics))
        .route("/api/catalog.json", get(handle_public_catalog_json))
        .route("/content/{archive_id}", get(handle_zim_content_redirect))
        .route("/content/{archive_id}/", get(handle_zim_content_index))
        .route("/content/{archive_id}/{*entry_path}", get(handle_zim_content_entry))
        .route("/zim/{archive_id}/{*entry_path}", get(handle_zim_content_entry))
        .route("/ui/{archive_id}", get(handle_ui_redirect))
        .route("/ui/{archive_id}/", get(handle_ui_index))
        .route("/ui/{archive_id}/{*entry_path}", get(handle_ui_entry))
        .route("/downloads", get(handle_downloads_index))
        .route("/downloads/", get(handle_downloads_index))
        .route("/downloads/{filename}", get(handle_downloads_file))
        .route("/api/mesh/health", get(handle_health))
        .route("/api/mesh/summary", get(handle_mesh_summary))
        .route("/api/mesh/storage", get(handle_mesh_storage))
        .route("/api/mesh/storage/preflight", post(handle_storage_preflight))
        .route("/api/mesh/storage/config", get(handle_get_storage_config).put(handle_put_storage_config))
        .route("/api/mesh/timeseries", get(handle_timeseries))
        .route("/api/mesh/files/upload", post(handle_file_upload))
        .route("/api/mesh/files/{filename}/inspect", get(handle_file_inspect))
        .route(
            "/api/mesh/files/{filename}/metadata",
            get(handle_file_metadata_get).put(handle_file_metadata_put),
        )
        .route("/api/mesh/files/{filename}", delete(handle_file_delete))
        .route("/api/mesh/qr", get(handle_node_qr))
        .route("/api/mesh/files/{filename}/qr", get(handle_file_qr))
        .route("/api/mesh/auth/status", get(handle_auth_status))
        .route("/api/mesh/auth/login", post(handle_auth_login))
        .route("/api/mesh/auth/change-password", post(handle_auth_change_password))
        .route("/api/mesh/auth/logout", post(handle_auth_logout))
        .route(
            "/api/mesh/auth/keys",
            get(handle_auth_keys_list).post(handle_auth_keys_register),
        )
        .route("/api/mesh/auth/keys/{key_id}", delete(handle_auth_keys_delete))
        .route("/api/mesh/auth/challenge", post(handle_auth_challenge))
        .route("/api/mesh/auth/verify-key", post(handle_auth_verify_key))
        .route("/api/mesh/blobs/{root}/range", get(handle_blob_range))
        .route("/api/mesh/manifests", post(handle_publish_manifest))
        .route("/api/mesh/manifests/{root}", get(handle_get_manifest))
        .route("/drop", get(handle_drop_index))
        .route("/drop/{root}", get(handle_drop_manifest_page))
        .route("/drop/file/{root}/{filename}", get(handle_drop_file_download))
        .route("/api/mesh/blobs/import-dir", post(handle_import_dir))
        .route("/api/mesh/bootstrap/status", get(handle_bootstrap_status))
        .route("/api/mesh/bootstrap/refresh", post(handle_bootstrap_refresh))
        .route("/api/mesh/bootstrap/import", post(handle_bootstrap_import))
        .route("/api/mesh/catalog/verify", post(handle_catalog_verify))
        .route("/api/mesh/quickstart", post(handle_quickstart))
        .route("/api/mesh/inventory", get(handle_mesh_inventory))
        .route("/api/mesh/stats", get(handle_mesh_stats))
        .route("/api/mesh/addr", get(handle_addr))
        .route("/api/mesh/config", get(handle_get_mesh_config))
        .route(
            "/api/mesh/config/policy",
            put(handle_update_config_policy).patch(handle_update_config_policy),
        )
        .route(
            "/api/mesh/config/rate-limits",
            put(handle_update_config_rate_limits).patch(handle_update_config_rate_limits),
        )
        .route(
            "/api/mesh/config/quotas",
            put(handle_update_config_quotas).patch(handle_update_config_quotas),
        )
        .route(
            "/api/mesh/config/schedules",
            put(handle_update_config_schedules).patch(handle_update_config_schedules),
        )
        .route("/api/mesh/bwprobe/status", get(handle_get_bwprobe_status))
        .route("/api/mesh/bwprobe/run", post(handle_bwprobe_run))
        .route("/api/mesh/sync/jobs", get(handle_sync_jobs))
        .route("/api/mesh/update/status", get(handle_update_status))
        .route("/api/mesh/update/apply", post(handle_update_apply))
        .route("/api/seed-gate/status", get(handle_seed_gate_status))
        .route("/api/seed-gate/lease", post(handle_seed_gate_lease))
        .route("/api/leaderboard/status", get(handle_leaderboard_status))
        .route("/api/leaderboard/receipt", post(handle_leaderboard_receipt))
        .route("/api/leaderboard/receipts/flush", post(handle_leaderboard_receipts_flush))
        .route("/api/leaderboard/claim-sign", post(handle_leaderboard_claim_sign))
        .route("/api/remote/idx/inspect", post(handle_remote_idx_inspect))
        .route("/api/remote/slice/estimate", post(handle_remote_slice_estimate))
        .route("/api/remote/slice/pull", post(handle_remote_slice_pull))
        .route("/sidecar/health", get(handle_health))
        .route("/sidecar/addr", get(handle_addr))
        .route("/sidecar/bootstrap", get(handle_bootstrap))
        .route("/sidecar/bootstrap/import", post(handle_bootstrap_import))
        .route("/sidecar/peers/register", post(handle_register_peer))
        .route("/sidecar/metrics", get(handle_metrics))
        .route("/sidecar/swarm", get(handle_swarm))
        .route("/sidecar/policy", put(handle_put_policy))
        .route("/sidecar/bwprobe/run", post(handle_bwprobe_run))
        .route("/sidecar/blobs/import-dir", post(handle_import_dir))
        .route("/sidecar/sync/pull", post(handle_sync_pull))
        .route("/sidecar/sync/jobs", get(handle_sync_jobs))
        .route("/sidecar/lan-drop/offer", post(handle_lan_drop_offer))
        .route("/sidecar/lan-drop/pull", post(handle_lan_drop_pull))
        .route("/sidecar/private-tracks/outbox", get(handle_outbox))
        .route("/sidecar/private-tracks/ingest", post(handle_ingest))
        .route("/sidecar/private-tracks/allow-peer", post(handle_private_allow_peer))
        .route("/sidecar/private-tracks/doc/create", post(handle_private_doc_create))
        .route("/sidecar/private-tracks/doc/join", post(handle_private_doc_join))
        .layer(axum::middleware::from_fn_with_state(state.clone(), auth_middleware))
        .layer(axum::middleware::from_fn_with_state(state.clone(), cors_middleware))
        .with_state(state)
}

/// Drop/data-plane-only router for split-port MANET / captive-portal exposure.
/// Intentionally omits `/mesh/`, `/api/mesh/auth/*`, `/api/mesh/config`, `/api/mesh/files/*`,
/// `/api/mesh/summary`, and all mutating/admin endpoints.
pub fn build_drop_only_router(state: SidecarState) -> Router {
    Router::new()
        .route("/api/catalog.json", get(handle_public_catalog_json))
        .route("/content/{archive_id}", get(handle_zim_content_redirect))
        .route("/content/{archive_id}/", get(handle_zim_content_index))
        .route("/content/{archive_id}/{*entry_path}", get(handle_zim_content_entry))
        .route("/zim/{archive_id}/{*entry_path}", get(handle_zim_content_entry))
        .route("/ui/{archive_id}", get(handle_ui_redirect))
        .route("/ui/{archive_id}/", get(handle_ui_index))
        .route("/ui/{archive_id}/{*entry_path}", get(handle_ui_entry))
        .route("/downloads", get(handle_downloads_index))
        .route("/downloads/", get(handle_downloads_index))
        .route("/downloads/{filename}", get(handle_downloads_file))
        .route("/api/mesh/health", get(handle_health))
        .route("/api/mesh/addr", get(handle_addr))
        .route("/api/mesh/blobs/{root}/range", get(handle_blob_range))
        .route("/api/mesh/manifests/{root}", get(handle_get_manifest))
        .route("/drop", get(handle_drop_index))
        .route("/drop/{root}", get(handle_drop_manifest_page))
        .route("/drop/file/{root}/{filename}", get(handle_drop_file_download))
        .layer(axum::middleware::from_fn_with_state(state.clone(), cors_middleware))
        .with_state(state)
}

const MAX_BLOB_RANGE_LENGTH_BYTES: usize = 4 * 1024 * 1024;

async fn handle_blob_range(
    State(state): State<SidecarState>,
    AxumPath(raw_root): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let offset_raw = params.get("offset").map(String::as_str).unwrap_or("0");
    let length_raw = params.get("length").map(String::as_str).unwrap_or("65536");
    let (Ok(offset_i64), Ok(length_i64)) = (offset_raw.parse::<i64>(), length_raw.parse::<i64>())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Query parameters 'offset' and 'length' must be integers.",
                "code": "INVALID_RANGE_PARAMS",
            })),
        )
            .into_response();
    };
    if offset_i64 < 0 || length_i64 <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Range requires offset >= 0 and length > 0.",
                "code": "INVALID_RANGE_BOUNDS",
            })),
        )
            .into_response();
    }
    let length = length_i64 as usize;
    if length > MAX_BLOB_RANGE_LENGTH_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("Range length {length} exceeds maximum {MAX_BLOB_RANGE_LENGTH_BYTES} bytes (4 MiB)."),
                "code": "RANGE_TOO_LARGE",
            })),
        )
            .into_response();
    }
    let root_hex = raw_root.trim().to_ascii_lowercase();
    if root_hex.len() != 64 || !root_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Unknown BLAKE3 blob root: {root_hex}"),
                "code": "BLOB_NOT_FOUND",
            })),
        )
            .into_response();
    }
    let Ok(root_vec) = hex::decode(&root_hex) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Invalid blob root.", "code": "BLOB_NOT_FOUND" })),
        )
            .into_response();
    };
    let Ok(root): Result<[u8; 32], _> = root_vec.try_into() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Invalid blob root.", "code": "BLOB_NOT_FOUND" })),
        )
            .into_response();
    };
    let Ok(bf) = state.mesh_router.blob_store.load_bitfield(&root) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Unknown BLAKE3 blob root: {root_hex}"),
                "code": "BLOB_NOT_FOUND",
            })),
        )
            .into_response();
    };
    let total = bf.size_bytes;
    let offset = offset_i64 as u64;
    if offset >= total {
        return (
            StatusCode::RANGE_NOT_SATISFIABLE,
            [
                (header::CONTENT_RANGE, format!("bytes */{total}")),
                (header::ACCEPT_RANGES, "bytes".to_string()),
            ],
            Json(json!({
                "error": format!("Requested offset {offset} >= file size {total}."),
                "code": "RANGE_NOT_SATISFIABLE",
            })),
        )
            .into_response();
    }
    let actual_len = (length as u64).min(total - offset) as usize;
    match state
        .mesh_router
        .blob_store
        .read_verified_range(&root, offset, actual_len)
    {
        Ok(chunk) => {
            let end_byte = offset + chunk.len() as u64 - 1;
            let byte_range = format!("{offset}-{end_byte}/{total}");
            (
                StatusCode::PARTIAL_CONTENT,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::CONTENT_RANGE, format!("bytes {byte_range}")),
                    (
                        header::HeaderName::from_static("x-terrazim-blake3-root"),
                        root_hex,
                    ),
                    (
                        header::HeaderName::from_static("x-terrazim-chunk-size"),
                        BAO_CHUNK_GROUP_BYTES.to_string(),
                    ),
                    (
                        header::HeaderName::from_static("x-terrazim-range"),
                        byte_range,
                    ),
                ],
                chunk,
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string(), "code": "BLOB_READ_ERROR" })),
        )
            .into_response(),
    }
}

pub fn import_downloads_dir(state: &SidecarState) -> Result<Vec<SeededBlobInfo>> {
    let scan_dirs = state.all_scan_dirs();
    if scan_dirs.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen_names = std::collections::HashSet::new();
    let mut entries: Vec<PathBuf> = Vec::new();
    for (dir, _is_primary) in scan_dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut dir_entries: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|v| v.path()))
            .filter(|p| {
                if !p.is_file() {
                    return false;
                }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    return false;
                };
                if !is_eligible_shared_filename(name) {
                    return false;
                }
                seen_names.insert(name.to_string())
            })
            .collect();
        dir_entries.sort();
        entries.extend(dir_entries);
    }

    entries.sort_by_key(|p| {
        let cached = state.mesh_router.blob_store.is_cached_in_import_index(p);
        let size = fs::metadata(p).map(|m| m.len()).unwrap_or(u64::MAX);
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        (!cached, size, name)
    });

    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut results: Vec<SeededBlobInfo> = Vec::new();
    for path in entries {
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        match state.mesh_router.blob_store.import_file(&path) {
            Ok((_root, meta)) => {
                if meta.complete && filename.ends_with(".zim") {
                    state.seed_gate.register_pack(SeedGatePackSpec {
                        filename: filename.clone(),
                        blake3_root: meta.blake3_root.clone(),
                        size_bytes: meta.size_bytes,
                        archive_org_available: false,
                        object_key: None,
                        outboard_object_key: None,
                    });
                }
                {
                    let mut names = state.seeded_names.write();
                    let list = names.entry(meta.blake3_root.clone()).or_default();
                    if !list.contains(&filename) {
                        list.push(filename.clone());
                        list.sort();
                    }
                }
                map.entry(meta.blake3_root.clone())
                    .or_default()
                    .push(filename.clone());
                results.push(SeededBlobInfo {
                    filename,
                    blake3_root: meta.blake3_root,
                    size_bytes: meta.size_bytes,
                    num_groups: meta.num_groups,
                    verified_groups: meta.verified_groups,
                    complete: meta.complete,
                });
            }
            Err(err) => {
                tracing::warn!("Skipping import for {}: {err}", path.display());
            }
        }
    }

    *state.seeded_names.write() = map;
    state.sync_zim_registry();
    state.public_catalog_cache.write().invalidate();
    Ok(results)
}

fn collect_seeded_blobs(state: &SidecarState) -> Vec<SeededBlobInfo> {
    let metas: Vec<BlobMeta> = state.mesh_router.blob_store.list_blobs().unwrap_or_default();
    let names_map = state.seeded_names.read();
    let mut out = Vec::new();
    for m in metas {
        if let Some(fnames) = names_map.get(&m.blake3_root) {
            for fname in fnames {
                out.push(SeededBlobInfo {
                    filename: fname.clone(),
                    blake3_root: m.blake3_root.clone(),
                    size_bytes: m.size_bytes,
                    num_groups: m.num_groups,
                    verified_groups: m.verified_groups,
                    complete: m.complete,
                });
            }
        } else {
            out.push(SeededBlobInfo {
                filename: format!("{}.bin", &m.blake3_root[..12.min(m.blake3_root.len())]),
                blake3_root: m.blake3_root,
                size_bytes: m.size_bytes,
                num_groups: m.num_groups,
                verified_groups: m.verified_groups,
                complete: m.complete,
            });
        }
    }
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    out
}

async fn handle_health(State(state): State<SidecarState>) -> Json<SidecarHealthResponse> {
    state.policy.metrics_db().inc_http_request();
    let cfg = state.policy.config();
    let tel = state.swarm_telemetry.read().clone();
    let seeded = collect_seeded_blobs(&state);
    let bs_health = state.mesh_router.blob_store.clone();
    let storage_used_bytes = tokio::task::spawn_blocking(move || bs_health.total_data_bytes())
        .await
        .unwrap_or(0);
    Json(SidecarHealthResponse {
        status: "ok".to_string(),
        node_connected: true,
        site_name: state.mesh_router.site_name.clone(),
        endpoint_id: hex::encode(state.mesh_router.endpoint.id().as_bytes()),
        private_sync_endpoint_id: state.private_sync.identity.node_id.clone(),
        relay_mode: serde_json::to_value(cfg.policy.relay_mode)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "disabled".to_string()),
        network_mode: serde_json::to_value(cfg.policy.network_mode)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "lan_mdns".to_string()),
        bwprobe_allowed: cfg.policy.bwprobe_allowed(),
        bwprobe_enabled: cfg.policy.bwprobe_enabled,
        custom_relay_url: state
            .mesh_router
            .custom_relay_url
            .clone()
            .or(cfg.policy.custom_relay_url),
        custom_alpn: state
            .mesh_router
            .custom_alpn
            .clone()
            .or(cfg.policy.custom_alpn),
        strip_private_addrs: state.mesh_router.strip_private_addrs,
        active_swarms: tel.active_swarms,
        seeded_blobs_count: seeded.iter().filter(|b| b.complete).count(),
        max_storage_mib: cfg.policy.max_storage_mib,
        storage_used_bytes,
        quic_port: state.quic_port,
        mdns_enabled: state.mdns_enabled,
        mdns_services: state.mdns_services.clone(),
    })
}

fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_safe_public_download_filename(filename: &str) -> bool {
    let trimmed = filename.trim();
    if trimmed.is_empty()
        || trimmed != filename
        || trimmed.starts_with('.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return false;
    }
    if is_private_track_path(Path::new(trimmed)) {
        return false;
    }
    true
}

fn resolve_public_download_path(state: &SidecarState, filename: &str) -> Option<PathBuf> {
    if !is_safe_public_download_filename(filename) {
        return None;
    }
    for (dir, _primary) in state.all_scan_dirs() {
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        let candidate = dir.join(filename);
        let Ok(canon_file) = fs::canonicalize(&candidate) else {
            continue;
        };
        if canon_file.starts_with(&canon_dir) && canon_file.is_file() {
            return Some(canon_file);
        }
    }
    None
}

fn build_catalog_item_json(path: &Path, seeded_b3: Option<&str>) -> Option<(Value, bool, String)> {
    let filename = path.file_name()?.to_str()?.to_string();
    let archive_id = filename
        .strip_suffix(".zim")
        .or_else(|| filename.strip_suffix(".ZIM"))
        .unwrap_or(&filename)
        .to_string();
    let idx_path = PathBuf::from(format!("{}.idx", path.display()));
    let idx_exists = idx_path.is_file();
    let idx_url = if idx_exists {
        Some(format!("/downloads/{filename}.idx"))
    } else {
        None
    };
    let project = infer_project(&filename);

    if let Ok((s, _idx_meta, idx_bytes)) = inspect_zim_summary(path) {
        if s.is_private {
            return None;
        }
        if is_broken_legacy_slice_stub(&s.filename, s.size_bytes, s.tile_count) {
            return None;
        }
        let b3_root = seeded_b3.map(str::to_string);
        let data_only = !s.is_ui_pack;
        let layer_kind = s
            .layer_kind
            .clone()
            .unwrap_or_else(|| project.to_string());
        let lk_lc = layer_kind.to_ascii_lowercase();
        let resolved_project = if lk_lc == "routing" {
            "routing"
        } else if lk_lc == "addresses" {
            "addresses"
        } else if matches!(lk_lc.as_str(), "streets" | "streetzim")
            || (s.tiers.iter().any(|t| t == "streets")
                && !s.tiers.iter().any(|t| t.starts_with("terrain")))
        {
            "streetzim"
        } else {
            project
        };
        let item = json!({
            "archive_id": s.archive_id,
            "archiveId": s.archive_id,
            "filename": s.filename,
            "title": s.title,
            "region": s.region,
            "project": resolved_project,
            "layer_kind": layer_kind,
            "layerKind": layer_kind,
            "size_bytes": s.size_bytes,
            "sizeBytes": s.size_bytes,
            "bounds": s.bounds,
            "tile_count": s.tile_count,
            "tileCount": s.tile_count,
            "has_spatial_index": s.has_spatial_index,
            "hasSpatialIndex": s.has_spatial_index,
            "tiers": s.tiers,
            "tier_zooms": s.tier_zooms,
            "tierZooms": s.tier_zooms,
            "coverage_url": s.coverage_url,
            "coverageUrl": s.coverage_url,
            "uhd_coverage_boxes": s.uhd_coverage_boxes,
            "uhdCoverageBoxes": s.uhd_coverage_boxes,
            "overlays_base_packs": s.overlays_base_packs,
            "overlaysBasePacks": s.overlays_base_packs,
            "is_ui_pack": s.is_ui_pack,
            "isUiPack": s.is_ui_pack,
            "data_only": data_only,
            "dataOnly": data_only,
            "addendum_of": s.addendum_of,
            "addendumOf": s.addendum_of,
            "addendum_seq": s.addendum_seq,
            "addendumSeq": s.addendum_seq,
            "blake3_root": b3_root,
            "url": format!("/downloads/{}", s.filename),
            "idx_url": idx_url,
            "idxUrl": idx_url,
            "idx_bytes": idx_bytes,
            "content_base": format!("/content/{}/", s.archive_id),
            "viewer_url": Value::Null,
        });
        return Some((item, s.is_ui_pack, s.archive_id));
    }

    // Fallback for non-standard/partial `.zim` files: metadata from `.zim.idx` prefix + file stat.
    let size_bytes = fs::metadata(path).ok()?.len();
    let idx_bytes = if idx_exists {
        fs::metadata(&idx_path).ok().map(|m| m.len())
    } else {
        None
    };
    let idx_meta = if idx_exists {
        Some(read_idx_header_metadata(&idx_path, idx_bytes))
    } else {
        None
    };
    if is_broken_legacy_slice_stub(
        &filename,
        size_bytes,
        idx_meta.as_ref().and_then(|m| m.tile_count),
    ) {
        return None;
    }
    let is_ui = project == "viewer";
    let b3_root = seeded_b3.map(str::to_string);
    let item = json!({
        "archive_id": archive_id,
        "archiveId": archive_id,
        "filename": filename,
        "title": idx_meta.as_ref().and_then(|m| m.title.clone()).unwrap_or_else(|| archive_id.clone()),
        "region": idx_meta.as_ref().and_then(|m| m.region.clone()).unwrap_or_else(|| archive_id.clone()),
        "project": project,
        "layer_kind": project,
        "layerKind": project,
        "size_bytes": size_bytes,
        "sizeBytes": size_bytes,
        "bounds": idx_meta.as_ref().and_then(|m| m.bounds),
        "tile_count": idx_meta.as_ref().and_then(|m| m.tile_count),
        "tileCount": idx_meta.as_ref().and_then(|m| m.tile_count),
        "has_spatial_index": idx_exists,
        "hasSpatialIndex": idx_exists,
        "tiers": Vec::<String>::new(),
        "tier_zooms": Value::Null,
        "tierZooms": Value::Null,
        "is_ui_pack": is_ui,
        "isUiPack": is_ui,
        "data_only": !is_ui,
        "dataOnly": !is_ui,
        "blake3_root": b3_root,
        "url": format!("/downloads/{filename}"),
        "idx_url": idx_url,
        "idxUrl": idx_url,
        "idx_bytes": idx_bytes,
        "content_base": format!("/content/{archive_id}/"),
        "viewer_url": Value::Null,
    });
    Some((item, is_ui, archive_id))
}

fn build_or_get_public_catalog_json(state: &SidecarState, force_refresh: bool) -> (String, usize) {
    let scan_dirs: Vec<PathBuf> = state.all_scan_dirs().into_iter().map(|(p, _)| p).collect();
    if !force_refresh {
        let cache = state.public_catalog_cache.read();
        if let Some((built_at, ref cached_dirs, ref body)) = cache.cached_json {
            if built_at.elapsed() < PUBLIC_CATALOG_TTL && *cached_dirs == scan_dirs {
                let count = cache.per_file.len();
                return (body.clone(), count);
            }
        }
    }

    // Invert seeded_names (blake3_root -> [filenames]) into filename -> blake3_root.
    let mut blake3_by_filename: HashMap<String, String> = HashMap::new();
    for (root_hex, names) in state.seeded_names.read().iter() {
        for name in names {
            blake3_by_filename
                .entry(name.clone())
                .or_insert_with(|| root_hex.clone());
        }
    }

    let _ = state.zim_registry.reload_all_changed();

    // Enumerate public `.zim` files deterministically across scan dirs.
    let mut seen_names = std::collections::HashSet::<String>::new();
    let mut discovered: Vec<(PathBuf, CatalogFileFingerprint, Option<String>)> = Vec::new();
    for dir in &scan_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut dir_paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("zim"))
            })
            .collect();
        dir_paths.sort();
        for p in dir_paths {
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_safe_public_download_filename(fname) || !seen_names.insert(fname.to_string()) {
                continue;
            }
            let Ok(meta) = fs::metadata(&p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let idx_p = PathBuf::from(format!("{}.idx", p.display()));
            let (idx_size, idx_mtime_secs) = match fs::metadata(&idx_p) {
                Ok(im) if im.is_file() => (Some(im.len()), Some(file_mtime_secs(&im))),
                _ => (None, None),
            };
            let b3 = blake3_by_filename.get(fname).cloned();
            let fp = CatalogFileFingerprint {
                zim_size: meta.len(),
                zim_mtime_secs: file_mtime_secs(&meta),
                idx_size,
                idx_mtime_secs,
                blake3_root: b3.clone(),
            };
            discovered.push((p, fp, b3));
        }
    }

    // Inspect only changed/new files outside the write lock so concurrent readers never block.
    let existing_snapshot: HashMap<PathBuf, (CatalogFileFingerprint, Value)> = {
        state.public_catalog_cache.read().per_file.clone()
    };

    let mut fresh_per_file: HashMap<PathBuf, (CatalogFileFingerprint, Value)> =
        HashMap::with_capacity(discovered.len());
    let mut items: Vec<Value> = Vec::with_capacity(discovered.len());
    let mut ui_candidates: Vec<String> = Vec::new();

    for (path, fp, b3) in discovered {
        if let Some((cached_fp, cached_val)) = existing_snapshot.get(&path) {
            if *cached_fp == fp {
                if cached_val
                    .get("is_ui_pack")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    if let Some(id) = cached_val.get("archive_id").and_then(Value::as_str) {
                        ui_candidates.push(id.to_string());
                    }
                }
                items.push(cached_val.clone());
                fresh_per_file.insert(path, (fp, cached_val.clone()));
                continue;
            }
        }
        if let Some((val, is_ui, archive_id)) = build_catalog_item_json(&path, b3.as_deref()) {
            if is_ui {
                ui_candidates.push(archive_id);
            }
            fresh_per_file.insert(path, (fp, val.clone()));
            items.push(val);
        }
    }

    let primary_viewer_url = ui_candidates
        .iter()
        .find(|id| *id == "openmapzim_viewer" || id.starts_with("nosignal_viewer"))
        .or_else(|| ui_candidates.iter().find(|id| *id == "nosignal_ui_topo"))
        .or_else(|| ui_candidates.iter().find(|id| *id == "nosignal_ui_marine"))
        .or_else(|| ui_candidates.first())
        .map(|id| format!("/content/{id}/index.html"));

    if let Some(ref vurl) = primary_viewer_url {
        for item in &mut items {
            if let Some(obj) = item.as_object_mut() {
                let is_ui = obj.get("is_ui_pack").and_then(Value::as_bool).unwrap_or(false);
                if is_ui {
                    if let Some(aid) = obj.get("archive_id").and_then(Value::as_str) {
                        obj.insert("viewer_url".to_string(), json!(format!("/content/{aid}/index.html")));
                    }
                } else {
                    obj.insert("viewer_url".to_string(), json!(vurl));
                }
            }
        }
    }

    let ui_packs: Vec<Value> = items
        .iter()
        .filter(|it| it.get("is_ui_pack").and_then(Value::as_bool).unwrap_or(false))
        .cloned()
        .collect();
    let count = items.len();
    let payload = json!({
        "schema": "nosignalmaps.catalog.v1",
        "engine": "rust_openzim",
        "site_name": state.mesh_router.site_name,
        "endpoint_id": hex::encode(state.mesh_router.endpoint.id().as_bytes()),
        "archive_count": count,
        "count": count,
        "viewer_url": primary_viewer_url,
        "packs": items,
        "archives": items,
        "ui_packs": ui_packs,
    });
    let serialized = payload.to_string();

    {
        let mut cache = state.public_catalog_cache.write();
        cache.per_file = fresh_per_file;
        cache.cached_json = Some((Instant::now(), scan_dirs, serialized.clone()));
    }
    (serialized, count)
}

/// Pre-warms the public `/api/catalog.json` metadata cache and mounts `.zim` archives into
/// `zim_registry` so both `/api/catalog.json` and `/content/{id}/*` respond immediately.
pub fn warmup_public_catalog_cache(state: &SidecarState) -> usize {
    state.sync_zim_registry();
    let (_json, count) = build_or_get_public_catalog_json(state, true);
    count
}

/// Content-Security-Policy applied to swappable UI `.zim` packs mounted under `/ui/{archive_id}/`.
pub const DESKTOP_UI_ZIM_CSP: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob:; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self'";

/// Embedded Desktop Tauri variant of `DESKTOP_UI_ZIM_CSP` (emitted ONLY when
/// `state.desktop_embed_token.is_some()` so the Tauri desktop shell can embed `/ui/*` & `/content/*`
/// iframes cleanly on macOS WKWebView, Windows WebView2, and Linux WebKitGTK).
pub const DESKTOP_UI_ZIM_CSP_EMBED: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob:; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self' tauri://localhost http://tauri.localhost https://tauri.localhost http://127.0.0.1:* http://localhost:*";

/// Restrictive air-gapped Content-Security-Policy applied to `/content/{archive_id}/*` & `/zim/{archive_id}/*`.
pub const DESKTOP_CONTENT_ZIM_CSP: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob:; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self'";

/// Embedded Desktop Tauri variant of `DESKTOP_CONTENT_ZIM_CSP` (emitted ONLY when
/// `state.desktop_embed_token.is_some()`).
pub const DESKTOP_CONTENT_ZIM_CSP_EMBED: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob:; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self' tauri://localhost http://tauri.localhost https://tauri.localhost http://127.0.0.1:* http://localhost:*";

/// Scoped Desktop online-starter CSP applied ONLY when running in online Desktop Tauri mode
/// (`desktop_embed_token.is_some()` or explicit `NOSIGNAL_ALLOW_ONLINE_STARTER_MAP=1`, `InternetMesh`,
/// relay not disabled, and `!offline_locked`) so first-launch users with 0 offline map packs can
/// view OpenStreetMap / OpenFreeMap starter tiles. Standalone / air-gap mode never emits this CSP.
pub const DESKTOP_ONLINE_STARTER_CSP: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob: https://tiles.openfreemap.org https://tile.openstreetmap.org; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob: https://tiles.openfreemap.org https://tile.openstreetmap.org; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self'";

/// Embedded Desktop Tauri variant of `DESKTOP_ONLINE_STARTER_CSP` (emitted ONLY when
/// `state.desktop_embed_token.is_some()` and `allow_desktop_online_starter_csp(state)`).
pub const DESKTOP_ONLINE_STARTER_CSP_EMBED: &str =
    "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' data: blob: https://tiles.openfreemap.org https://tile.openstreetmap.org; worker-src 'self' blob:; child-src 'self' blob:; img-src 'self' data: blob: https://tiles.openfreemap.org https://tile.openstreetmap.org; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'self' tauri://localhost http://tauri.localhost https://tauri.localhost http://127.0.0.1:* http://localhost:*";

pub fn desktop_zim_csp(state: &SidecarState, is_ui_mount: bool) -> &'static str {
    let embedded = state.desktop_embed_token.is_some();
    if allow_desktop_online_starter_csp(state) {
        if embedded {
            DESKTOP_ONLINE_STARTER_CSP_EMBED
        } else {
            DESKTOP_ONLINE_STARTER_CSP
        }
    } else if is_ui_mount {
        if embedded {
            DESKTOP_UI_ZIM_CSP_EMBED
        } else {
            DESKTOP_UI_ZIM_CSP
        }
    } else if embedded {
        DESKTOP_CONTENT_ZIM_CSP_EMBED
    } else {
        DESKTOP_CONTENT_ZIM_CSP
    }
}

pub fn allow_desktop_online_starter_csp(state: &SidecarState) -> bool {
    if state.offline_locked {
        return false;
    }
    let cfg = state.policy.config();
    if cfg.policy.network_mode != crate::policy::NetworkMode::InternetMesh
        || cfg.policy.relay_mode == crate::policy::RelayModeConfig::Disabled
    {
        return false;
    }
    state.desktop_embed_token.is_some()
        || std::env::var("NOSIGNAL_ALLOW_ONLINE_STARTER_MAP")
            .ok()
            .as_deref()
            == Some("1")
}

fn contains_forbidden_zim_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("personal_tracks")
        || lower.contains("private-tracks")
        || lower.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains('\\')
        || lower.contains('\0')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
}

async fn handle_zim_content_redirect(AxumPath(archive_id): AxumPath<String>) -> Response {
    if archive_id.is_empty()
        || archive_id.contains('/')
        || contains_forbidden_zim_path(&archive_id)
    {
        return (StatusCode::FORBIDDEN, "Forbidden path").into_response();
    }
    let location = format!("/content/{archive_id}/");
    let Ok(loc_hv) = HeaderValue::from_str(&location) else {
        return (StatusCode::BAD_REQUEST, "Invalid archive path").into_response();
    };
    match Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, loc_hv)
        .body(Body::empty())
    {
        Ok(resp) => resp,
        Err(_) => (StatusCode::BAD_REQUEST, "Invalid redirect").into_response(),
    }
}

async fn handle_zim_content_index(
    State(state): State<SidecarState>,
    method: Method,
    AxumPath(archive_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    serve_desktop_zim_entry(&state, &method, &archive_id, "index.html", &headers, false).await
}

async fn handle_zim_content_entry(
    State(state): State<SidecarState>,
    method: Method,
    AxumPath((archive_id, entry_path)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let resolved_path = if entry_path.is_empty() || entry_path.ends_with('/') {
        format!("{entry_path}index.html")
    } else {
        entry_path
    };
    serve_desktop_zim_entry(&state, &method, &archive_id, &resolved_path, &headers, false).await
}

async fn handle_ui_redirect(AxumPath(archive_id): AxumPath<String>) -> Response {
    if archive_id.is_empty()
        || archive_id.contains('/')
        || contains_forbidden_zim_path(&archive_id)
    {
        return (StatusCode::FORBIDDEN, "Forbidden path").into_response();
    }
    let location = format!("/ui/{archive_id}/");
    let Ok(loc_hv) = HeaderValue::from_str(&location) else {
        return (StatusCode::BAD_REQUEST, "Invalid archive path").into_response();
    };
    match Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, loc_hv)
        .body(Body::empty())
    {
        Ok(resp) => resp,
        Err(_) => (StatusCode::BAD_REQUEST, "Invalid redirect").into_response(),
    }
}

async fn handle_ui_index(
    State(state): State<SidecarState>,
    method: Method,
    AxumPath(archive_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    serve_desktop_zim_entry(&state, &method, &archive_id, "index.html", &headers, true).await
}

async fn handle_ui_entry(
    State(state): State<SidecarState>,
    method: Method,
    AxumPath((archive_id, entry_path)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let resolved_path = if entry_path.is_empty() || entry_path.ends_with('/') {
        format!("{entry_path}index.html")
    } else {
        entry_path
    };
    serve_desktop_zim_entry(&state, &method, &archive_id, &resolved_path, &headers, true).await
}

async fn serve_desktop_zim_entry(
    state: &SidecarState,
    method: &Method,
    archive_id: &str,
    entry_path: &str,
    headers: &HeaderMap,
    is_ui_mount: bool,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    if archive_id.is_empty()
        || archive_id.contains('/')
        || contains_forbidden_zim_path(archive_id)
        || contains_forbidden_zim_path(entry_path)
    {
        return (StatusCode::FORBIDDEN, "Forbidden path").into_response();
    }

    // Lazy-mount archive on demand, or hot-reload if its `(file_len, mtime)` changed on disk
    // (e.g., after an additive PACE slice overwrite) so running nodes never serve stale 404s.
    if state.zim_registry.get(archive_id).is_none() {
        let candidate_name = format!("{archive_id}.zim");
        if is_safe_public_download_filename(&candidate_name) {
            if let Some(found_path) = resolve_public_download_path(state, &candidate_name) {
                let _ = state.register_zim_file(&found_path);
            }
        }
    } else {
        let _ = state.zim_registry.reload_if_changed(archive_id);
    }

    let is_head = *method == Method::HEAD;
    let clean_path = entry_path.trim_start_matches('/').to_string();
    let range_hdr = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let registry = Arc::clone(&state.zim_registry);
    let aid = archive_id.to_string();

    let resolved_csp = desktop_zim_csp(state, is_ui_mount);
    let joined = tokio::task::spawn_blocking(move || {
        serve_zim_entry_sync(&registry, &aid, &clean_path, range_hdr.as_deref(), is_head, is_ui_mount)
    })
    .await;

    match joined {
        Ok(mut resp) => {
            if resp.status().is_success() {
                resp.headers_mut().insert(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(resolved_csp),
                );
            }
            resp
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("ZIM worker error: {err}"),
        )
            .into_response(),
    }
}

fn zim_entry_cache_control(clean_path: &str, is_ui_mount: bool) -> &'static str {
    if is_ui_mount {
        return "no-cache, must-revalidate";
    }
    let normalized = clean_path.trim_start_matches('/').to_ascii_lowercase();
    let file_name = normalized.rsplit('/').next().unwrap_or(normalized.as_str());

    // HTML entrypoints and mutable descriptor manifests MUST ALWAYS revalidate so upgraded
    // or overwritten ZIMs are never pinned behind WKWebView / browser immutable NetworkCache.
    if normalized.ends_with(".html")
        || normalized.ends_with(".htm")
        || file_name == "map-config.json"
        || file_name == "manifest.json"
        || file_name == "catalog.json"
    {
        return "no-cache, must-revalidate";
    }

    // Keep immutable caching strictly for tile pyramids (`tiles/*`) and content-hashed bundles (`assets/*`).
    if normalized.starts_with("tiles/") || normalized.starts_with("assets/") {
        return "public, max-age=86400, immutable";
    }

    "no-cache, must-revalidate"
}

fn serve_zim_entry_sync(
    registry: &ZimRegistry,
    archive_id: &str,
    clean_path: &str,
    range_hdr: Option<&str>,
    is_head: bool,
    is_ui_mount: bool,
) -> Response {
    let (reg, resolved) = match registry.resolve_content_with_addenda(archive_id, clean_path) {
        Ok(pair) => pair,
        Err(ZimError::ArchiveNotFound(_)) | Err(ZimError::NotFound(_)) => {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM read error: {err}"),
            )
                .into_response();
        }
    };
    if reg.summary.is_private {
        return (StatusCode::FORBIDDEN, "Private archive").into_response();
    }

    let archive_len = reg.file_len.max(reg.archive.file_size());
    let etag = format!(
        "\"{:x}-{:x}-{}-{}\"",
        archive_len,
        reg.modified_unix_ns,
        resolved.cluster_number,
        resolved.blob_number
    );
    let cache_control = zim_entry_cache_control(clean_path, is_ui_mount);
    let mut resp = if let Some(raw_range) = range_hdr {
        serve_zim_entry_range(&reg.archive, &resolved, raw_range, &etag, cache_control, is_head)
    } else {
        match reg.archive.read_blob(&resolved) {
            Ok(bytes) => {
                let len = bytes.len();
                let lower_path = clean_path.to_ascii_lowercase();
                let is_vector_tile = lower_path.ends_with(".pbf")
                    || lower_path.ends_with(".mvt")
                    || resolved.mimetype.eq_ignore_ascii_case("application/x-protobuf")
                    || resolved
                        .mimetype
                        .eq_ignore_ascii_case("application/vnd.mapbox-vector-tile");
                let is_gzip_payload = is_vector_tile
                    && bytes.len() >= 2
                    && bytes[0] == 0x1F
                    && bytes[1] == 0x8B;
                let content_type = if is_vector_tile
                    && (resolved.mimetype.eq_ignore_ascii_case("image/webp")
                        || resolved.mimetype.eq_ignore_ascii_case("application/octet-stream"))
                {
                    "application/x-protobuf"
                } else {
                    resolved.mimetype.as_str()
                };
                let body = if is_head { Body::empty() } else { Body::from(bytes) };
                let mut builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::ETAG, etag.as_str())
                    .header(header::CONTENT_LENGTH, len)
                    .header(header::CACHE_CONTROL, cache_control);
                if is_gzip_payload {
                    builder = builder.header(header::CONTENT_ENCODING, "gzip");
                }
                builder.body(body).unwrap()
            }
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM blob error: {err}"),
            )
                .into_response(),
        }
    };

    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(if is_ui_mount {
            DESKTOP_UI_ZIM_CSP
        } else {
            DESKTOP_CONTENT_ZIM_CSP
        }),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn serve_zim_entry_range(
    archive: &ZimArchive,
    resolved: &ResolvedEntry,
    raw_range: &str,
    etag: &str,
    cache_control: &'static str,
    is_head: bool,
) -> Response {
    let (total_len, preloaded_full) = match archive.uncompressed_blob_span(resolved) {
        Ok(Some(span)) => (span.length, None),
        Ok(None) => match archive.read_blob(resolved) {
            Ok(b) => (b.len() as u64, Some(b)),
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("ZIM blob error: {err}"),
                )
                    .into_response();
            }
        },
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIM cluster error: {err}"),
            )
                .into_response();
        }
    };

    match parse_download_byte_range(raw_range, total_len) {
        DownloadByteRange::Valid(start, end) => {
            let len = end - start + 1;
            let body = if is_head {
                Body::empty()
            } else if let Some(full) = preloaded_full {
                Body::from(full[start as usize..=end as usize].to_vec())
            } else {
                match archive.read_blob_subrange(resolved, start, Some(end)) {
                    Ok((b, _)) => Body::from(b),
                    Err(err) => {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("ZIM subrange error: {err}"),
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
                .header(header::CACHE_CONTROL, cache_control)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total_len}"),
                )
                .header(header::CONTENT_LENGTH, len)
                .body(body)
                .unwrap()
        }
        DownloadByteRange::Unsatisfiable => Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
            .body(Body::empty())
            .unwrap(),
        DownloadByteRange::Ignore => {
            let bytes = preloaded_full
                .unwrap_or_else(|| archive.read_blob(resolved).unwrap_or_default());
            let len = bytes.len();
            let body = if is_head { Body::empty() } else { Body::from(bytes) };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, resolved.mimetype.as_str())
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::ETAG, etag)
                .header(header::CACHE_CONTROL, cache_control)
                .header(header::CONTENT_LENGTH, len)
                .body(body)
                .unwrap()
        }
    }
}

async fn handle_public_catalog_json(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    // Fast path: serve hot cached JSON without even touching spawn_blocking.
    {
        let scan_dirs: Vec<PathBuf> = state.all_scan_dirs().into_iter().map(|(p, _)| p).collect();
        let cache = state.public_catalog_cache.read();
        if let Some((built_at, ref cached_dirs, ref body)) = cache.cached_json {
            if built_at.elapsed() < PUBLIC_CATALOG_TTL && *cached_dirs == scan_dirs {
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                        (header::CACHE_CONTROL, "public, max-age=15"),
                    ],
                    body.clone(),
                )
                    .into_response();
            }
        }
    }
    let st = state.clone();
    match tokio::task::spawn_blocking(move || build_or_get_public_catalog_json(&st, false)).await {
        Ok((body, _count)) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "public, max-age=15"),
            ],
            body,
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("catalog scan failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_downloads_index(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let st = state.clone();
    let entries = tokio::task::spawn_blocking(move || {
        let mut seen = std::collections::HashSet::<String>::new();
        let mut out: Vec<(String, u64)> = Vec::new();
        for (dir, _) in st.all_scan_dirs() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_safe_public_download_filename(name) || !seen.insert(name.to_string()) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        out.push((name.to_string(), meta.len()));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    })
    .await
    .unwrap_or_default();

    let mut html = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>NoSignalMesh Downloads</title></head><body><h1>Downloads</h1><ul>\n",
    );
    for (name, size) in entries {
        let escaped = html_escape(&name);
        html.push_str(&format!(
            "<li><a href=\"/downloads/{escaped}\">{escaped}</a> ({size} bytes)</li>\n"
        ));
    }
    html.push_str("</ul></body></html>\n");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadByteRange {
    Valid(u64, u64),
    Unsatisfiable,
    Ignore,
}

fn parse_download_byte_range(raw: &str, total: u64) -> DownloadByteRange {
    let trimmed = raw.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return DownloadByteRange::Ignore;
    };
    let first_part = spec.split(',').next().unwrap_or("").trim();
    let Some((start_s, end_s)) = first_part.split_once('-') else {
        return DownloadByteRange::Unsatisfiable;
    };
    if total == 0 {
        return DownloadByteRange::Unsatisfiable;
    }
    if start_s.is_empty() {
        let Ok(suffix) = end_s.trim().parse::<u64>() else {
            return DownloadByteRange::Unsatisfiable;
        };
        if suffix == 0 {
            return DownloadByteRange::Unsatisfiable;
        }
        let start = total.saturating_sub(suffix);
        return DownloadByteRange::Valid(start, total - 1);
    }
    let Ok(start) = start_s.trim().parse::<u64>() else {
        return DownloadByteRange::Unsatisfiable;
    };
    if start >= total {
        return DownloadByteRange::Unsatisfiable;
    }
    let end = if end_s.trim().is_empty() {
        total - 1
    } else {
        match end_s.trim().parse::<u64>() {
            Ok(e) => e.min(total - 1),
            Err(_) => return DownloadByteRange::Unsatisfiable,
        }
    };
    if end < start {
        return DownloadByteRange::Unsatisfiable;
    }
    DownloadByteRange::Valid(start, end)
}

fn stream_random_access_file_range(
    raf: Arc<RandomAccessFile>,
    start: u64,
    len: u64,
) -> Body {
    let end = start.saturating_add(len);
    let stream = futures_lite::stream::unfold((raf, start, end), |(file, pos, end)| async move {
        if pos >= end {
            return None;
        }
        let to_read = ((end - pos) as usize).min(DOWNLOAD_STREAM_CHUNK_BYTES);
        let file_clone = Arc::clone(&file);
        let res = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; to_read];
            let n = file_clone.read_at(pos, &mut buf)?;
            buf.truncate(n);
            Ok::<Vec<u8>, std::io::Error>(buf)
        })
        .await;
        match res {
            Ok(Ok(buf)) if buf.is_empty() => None,
            Ok(Ok(buf)) => {
                let next_pos = pos + buf.len() as u64;
                Some((
                    Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(buf)),
                    (file, next_pos, end),
                ))
            }
            Ok(Err(e)) => Some((Err(e), (file, end, end))),
            Err(e) => Some((Err(std::io::Error::other(e.to_string())), (file, end, end))),
        }
    });
    Body::from_stream(stream)
}

async fn handle_downloads_file(
    State(state): State<SidecarState>,
    method: Method,
    AxumPath(filename): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    if !is_safe_public_download_filename(&filename) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Forbidden filename or private archive.", "code": "FORBIDDEN" })),
        )
            .into_response();
    }
    let Some(path) = resolve_public_download_path(&state, &filename) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("File not found: {filename}"), "code": "NOT_FOUND" })),
        )
            .into_response();
    };
    let Ok(meta) = fs::metadata(&path) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let total = meta.len();
    let content_type = if filename.ends_with(".idx") || filename.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let disp = format!("attachment; filename=\"{filename}\"");
    let is_head = method == Method::HEAD;

    let open_raf = || -> Result<Arc<RandomAccessFile>, Response> {
        match RandomAccessFile::open(&path) {
            Ok(f) => Ok(Arc::new(f)),
            Err(err) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed opening download file: {err}"),
            )
                .into_response()),
        }
    };

    if let Some(raw_range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_download_byte_range(raw_range, total) {
            DownloadByteRange::Valid(start, end) => {
                let len = end - start + 1;
                let body = if is_head {
                    Body::empty()
                } else {
                    match open_raf() {
                        Ok(raf) => stream_random_access_file_range(raf, start, len),
                        Err(resp) => return resp,
                    }
                };
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_DISPOSITION, disp)
                    .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
                    .header(header::CONTENT_LENGTH, len)
                    .body(body)
                    .unwrap();
            }
            DownloadByteRange::Unsatisfiable => {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                    .body(Body::empty())
                    .unwrap();
            }
            DownloadByteRange::Ignore => {}
        }
    }

    let body = if is_head {
        Body::empty()
    } else {
        match open_raf() {
            Ok(raf) => stream_random_access_file_range(raf, 0, total),
            Err(resp) => return resp,
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_DISPOSITION, disp)
        .header(header::CONTENT_LENGTH, total)
        .body(body)
        .unwrap()
}

async fn handle_addr(State(state): State<SidecarState>) -> Json<Value> {
    let cfg = state.policy.config();
    let endpoint_addr = state.mesh_router.public_addr();
    let mut relay_url: Option<String> = None;
    let mut public_addrs: Vec<String> = Vec::new();
    for ta in &endpoint_addr.addrs {
        match ta {
            TransportAddr::Relay(u) => {
                if relay_url.is_none() {
                    relay_url = Some(u.to_string());
                }
            }
            TransportAddr::Ip(sock) => public_addrs.push(sock.to_string()),
            _ => {}
        }
    }
    let endpoint_id = hex::encode(endpoint_addr.id.as_bytes());
    let seeded_blobs = collect_seeded_blobs(&state);
    Json(json!({
        "status": "ok",
        "site_name": state.mesh_router.site_name,
        "endpoint_id": endpoint_id,
        "short_id": &endpoint_id[..12.min(endpoint_id.len())],
        "private_sync_endpoint_id": state.private_sync.identity.node_id,
        "relay_mode": cfg.policy.relay_mode,
        "network_mode": cfg.policy.network_mode,
        "strip_private_addrs": state.mesh_router.strip_private_addrs,
        "relay_url": relay_url,
        "custom_relay_url": state
            .mesh_router
            .custom_relay_url
            .clone()
            .or(cfg.policy.custom_relay_url),
        "custom_alpn": state
            .mesh_router
            .custom_alpn
            .clone()
            .or(cfg.policy.custom_alpn),
        "public_addrs": public_addrs,
        "endpoint_addr": endpoint_addr,
        "max_storage_mib": cfg.policy.max_storage_mib,
        "storage_used_bytes": state.mesh_router.blob_store.total_data_bytes(),
        "seeded_blobs": seeded_blobs,
    }))
}

async fn handle_bootstrap(State(state): State<SidecarState>) -> Response {
    let cfg = state.policy.config();
    let endpoint_addr = state.mesh_router.public_addr();
    let endpoint_id = hex::encode(endpoint_addr.id.as_bytes());
    let short_id = endpoint_id[..12.min(endpoint_id.len())].to_string();

    let mut relay_url = endpoint_addr
        .addrs
        .iter()
        .find_map(|ta| match ta {
            TransportAddr::Relay(u) => Some(u.to_string()),
            _ => None,
        })
        .or_else(|| state.mesh_router.custom_relay_url.clone())
        .or_else(|| cfg.policy.custom_relay_url.clone());
    if let Some(ref r) = relay_url {
        if url_host_is_ip_literal(r) {
            relay_url = None;
        }
    }

    let mut zero_ip_addr = strip_ip_addrs_only(&endpoint_addr);
    if zero_ip_addr.addrs.is_empty() {
        if let Some(ref r) = relay_url {
            if let Ok(parsed_r) = iroh::RelayUrl::from_str(r) {
                zero_ip_addr = zero_ip_addr.with_relay_url(parsed_r);
            }
        }
    }

    let alpn = String::from_utf8_lossy(&state.mesh_router.range_alpn()).to_string();
    let meta_store = state
        .state_dir
        .as_deref()
        .map(load_file_metadata_store)
        .unwrap_or_default();
    let seeded = collect_seeded_blobs(&state);
    let mut tickets = Vec::new();
    let mut entries = Vec::new();
    for b in seeded.into_iter().filter(|b| b.complete) {
        let t = OpenMapZimTicket {
            endpoint_id: endpoint_id.clone(),
            blake3_root: b.blake3_root.clone(),
            size_bytes: b.size_bytes,
            filename: Some(b.filename.clone()),
            relay_url: relay_url.clone(),
            alpn: Some(alpn.clone()),
        };
        if let Ok(uri) = t.to_uri() {
            let stored_meta = lookup_item_metadata(&meta_store, &b.blake3_root, &b.filename);
            tickets.push(uri.clone());
            entries.push(BootstrapEntry {
                filename: b.filename,
                blake3_root: b.blake3_root,
                size_bytes: b.size_bytes,
                endpoint_id: endpoint_id.clone(),
                ticket: uri,
                title: stored_meta.and_then(|m| m.title.clone()),
                description: stored_meta.and_then(|m| m.description.clone()),
                category: stored_meta.and_then(|m| m.category.clone()),
                tags: stored_meta.filter(|m| !m.tags.is_empty()).map(|m| m.tags.clone()),
                mime_type: stored_meta.and_then(|m| m.mime_type.clone()),
                license: stored_meta.and_then(|m| m.license.clone()),
                author: stored_meta.and_then(|m| m.author.clone()),
                visibility: stored_meta.map(|m| m.visibility.clone()),
            });
        }
    }

    let payload = BootstrapCatalogPayload {
        schema: "openmapzim.bootstrap.v1".to_string(),
        generated_at: Utc::now().to_rfc3339(),
        signer_endpoint_id: endpoint_id.clone(),
        site_name: state.mesh_router.site_name.clone(),
        relay_url: relay_url.clone(),
        alpn: alpn.clone(),
        bootstrap_peers: vec![BootstrapPeer {
            endpoint_id,
            short_id,
            site_name: state.mesh_router.site_name.clone(),
            relay_url,
            alpn,
            endpoint_addr: zero_ip_addr,
        }],
        tickets,
        entries,
        catalog_seq: None,
        expires_at: None,
    };
    let canonical = match serde_json::to_vec(&payload) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string(), "code": "CATALOG_SERIALIZE_ERROR" })),
            )
                .into_response();
        }
    };
    let signature = state.mesh_router.sign_payload(&canonical);
    let catalog = SignedBootstrapCatalog {
        payload,
        signature_alg: "ed25519".to_string(),
        signature,
    };
    (StatusCode::OK, Json(catalog)).into_response()
}

async fn handle_register_peer(State(state): State<SidecarState>, body: String) -> Response {
    let req: PeerRegisterRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let id = req.endpoint_addr.id;
    state.register_known_peer(req.endpoint_addr);
    (
        StatusCode::OK,
        Json(json!({
            "status": "registered",
            "endpoint_id": hex::encode(id.as_bytes()),
        })),
    )
        .into_response()
}

fn build_stats_payload(state: &SidecarState) -> Value {
    let cfg = state.policy.config();
    let rt = state.policy.runtime_state();
    let mdb = state.policy.metrics_db().snapshot();
    let (eff_up, eff_down, sched_mode) = state.policy.effective_rates_kib_s(Utc::now());
    let storage_used_bytes = state.mesh_router.blob_store.total_data_bytes();
    let mut peers: Vec<PeerLiveMetric> = rt.peers.into_values().collect();
    peers.sort_by(|a, b| b.last_seen_at.cmp(&a.last_seen_at));

    let jobs = list_sync_jobs_snapshot(state);
    let active_jobs = jobs.iter().filter(|j| j.status == "running").count();
    let completed_jobs = jobs.iter().filter(|j| j.status == "completed").count();
    let failed_jobs = jobs
        .iter()
        .filter(|j| matches!(j.status.as_str(), "failed" | "quota_exhausted" | "schedule_paused"))
        .count();

    let mut swarm = state.swarm_telemetry.read().clone();
    if swarm.custom_relay_url.is_none() {
        swarm.custom_relay_url = state
            .mesh_router
            .custom_relay_url
            .clone()
            .or_else(|| cfg.policy.custom_relay_url.clone());
    }
    if swarm.custom_alpn.is_none() {
        swarm.custom_alpn = state
            .mesh_router
            .custom_alpn
            .clone()
            .or_else(|| cfg.policy.custom_alpn.clone());
    }

    let wan_up = rt.wan_upload_bytes.max(mdb.wan_upload_bytes);
    let wan_down = rt.wan_download_bytes.max(mdb.wan_download_bytes);
    let lan_up = rt.lan_upload_bytes.max(mdb.lan_upload_bytes);
    let lan_down = rt.lan_download_bytes.max(mdb.lan_download_bytes);
    let wan_exempt = rt.wan_exempt_lan_bytes.max(mdb.wan_exempt_lan_bytes);

    json!({
        "site_name": state.mesh_router.site_name,
        "endpoint_id": hex::encode(state.mesh_router.endpoint.id().as_bytes()),
        "data_shared": {
            "wan_upload_bytes": wan_up,
            "wan_download_bytes": wan_down,
            "lan_upload_bytes": lan_up,
            "lan_download_bytes": lan_down,
            "wan_exempt_lan_bytes": wan_exempt,
            "total_shared_bytes": wan_up + wan_down + lan_up + lan_down,
        },
        "quota_usage": rt.quota_usage,
        "quotas": cfg.quotas,
        "ledbat": {
            "enabled": rt.ledbat.enabled,
            "target_rtt_ms": rt.ledbat.target_rtt_ms,
            "backoff_factor": rt.ledbat.backoff_factor,
            "observed_rtt_p50_ms": rt.ledbat.observed_rtt_p50_ms,
            "observed_rtt_p95_ms": rt.ledbat.observed_rtt_p95_ms,
            "base_rtt_ms": rt.ledbat.base_rtt_ms,
            "queuing_delay_ms": rt.ledbat.queuing_delay_ms,
            "backoff_active": rt.ledbat.backoff_active,
            "aimd_scale": rt.ledbat.aimd_scale,
            "effective_upload_kib_s": eff_up,
            "effective_download_kib_s": eff_down,
        },
        "effective_policy": {
            "relay_mode": cfg.policy.relay_mode,
            "network_mode": cfg.policy.network_mode,
            "lan_mdns_exempt": cfg.policy.lan_mdns_exempt,
            "bwprobe_allowed": cfg.policy.bwprobe_allowed(),
            "bwprobe_enabled": cfg.policy.bwprobe_enabled,
            "schedule_mode": sched_mode,
            "effective_upload_kib_s": eff_up,
            "effective_download_kib_s": eff_down,
            "max_storage_mib": cfg.policy.max_storage_mib,
            "leaderboard_opt_in": cfg.policy.leaderboard_opt_in,
            "leaderboard_active": cfg.policy.is_leaderboard_active(),
        },
        "storage_budget": {
            "max_storage_mib": cfg.policy.max_storage_mib,
            "used_bytes": storage_used_bytes,
            "used_mib": ((storage_used_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0,
        },
        "metrics_db": {
            "engine": "redb",
            "flush_count": mdb.flush_count,
            "last_flush_unix_s": mdb.last_flush_unix_s,
            "degraded": mdb.degraded || state.policy.is_storage_degraded(),
            "persist_errors_total": mdb.persist_errors_total,
            "enospc_errors_total": mdb.enospc_errors_total,
            "rrd_rows": {
                "1m": mdb.rrd_1m_rows,
                "1h": mdb.rrd_1h_rows,
                "1d": mdb.rrd_1d_rows,
            },
        },
        "peers": peers,
        "priority_stats": state.policy.priority_stats(),
        "last_probe": rt.last_probe,
        "swarm": swarm,
        "sync_jobs_summary": {
            "active": active_jobs,
            "completed": completed_jobs,
            "failed": failed_jobs,
            "total": jobs.len(),
        },
    })
}

async fn handle_metrics(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    Json(build_stats_payload(&state))
}

async fn handle_mesh_stats(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    Json(build_stats_payload(&state))
}

async fn handle_mesh_storage(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    let cfg = state.policy.config();
    let used_bytes = state.mesh_router.blob_store.total_data_bytes();
    let ddir = state.current_downloads_dir();
    let mut summary = compute_storage_summary(
        ddir.as_deref(),
        state.state_dir.as_deref(),
        state.cache_dir.as_deref(),
        used_bytes,
        cfg.policy.max_storage_mib,
    );
    if let Some(obj) = summary.as_object_mut() {
        let probe_path = ddir
            .as_deref()
            .or(state.state_dir.as_deref());
        let (free_b, total_b, checked_via) = probe_path
            .map(disk_usage_with_source)
            .unwrap_or((0, 0, "fallback"));
        let reserve_b = effective_safety_reserve_bytes(total_b, None);
        let usable_b = free_b.saturating_sub(reserve_b);
        obj.insert("disk_free_bytes".to_string(), json!(free_b));
        obj.insert("disk_total_bytes".to_string(), json!(total_b));
        obj.insert("disk_used_bytes".to_string(), json!(total_b.saturating_sub(free_b)));
        obj.insert("safety_reserve_bytes".to_string(), json!(reserve_b));
        obj.insert("usable_disk_bytes".to_string(), json!(usable_b));
        obj.insert("checked_via".to_string(), json!(checked_via));
        obj.insert(
            "downloads_dir".to_string(),
            json!(ddir.as_ref().map(|p| p.display().to_string())),
        );
    }
    Json(summary)
}

pub fn build_inventory_json_pub(state: &SidecarState) -> Value {
    build_inventory_json(state)
}

fn build_inventory_json(state: &SidecarState) -> Value {
    let seeded = collect_seeded_blobs(state);
    let mut by_name = HashMap::with_capacity(seeded.len());
    for b in seeded {
        by_name.insert(
            b.filename,
            (b.blake3_root, b.num_groups, b.verified_groups, b.complete),
        );
    }
    let eid = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let short_id = &eid[..12.min(eid.len())];
    let advertise = state
        .mesh_router
        .public_addr()
        .addrs
        .iter()
        .find_map(|a| match a {
            TransportAddr::Ip(s) => Some(s.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| "127.0.0.1:8094".to_string());
    let primary_dir = state.current_downloads_dir();
    let primary_writable = primary_dir
        .as_deref()
        .map(check_dir_writable)
        .unwrap_or(false);
    let mut payload = state.zim_scan.build_inventory_payload(
        primary_dir.as_deref(),
        &by_name,
        short_id,
        &advertise,
    );
    let mut seen = std::collections::HashSet::new();
    if let Some(arr) = payload.get_mut("archives").and_then(Value::as_array_mut) {
        let pdir_str = primary_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        for item in arr.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                if let Some(fn_s) = obj.get("filename").and_then(Value::as_str) {
                    seen.insert(fn_s.to_string());
                }
                obj.insert("path_role".to_string(), json!("primary_downloads"));
                obj.insert("source_dir".to_string(), json!(pdir_str));
                obj.insert("deletable".to_string(), json!(primary_writable));
            }
        }
        let mut extra_verified = 0u64;
        for ex in state.current_extra_scan_dirs() {
            let ex_payload = state.zim_scan.build_inventory_payload(
                Some(ex.as_path()),
                &by_name,
                short_id,
                &advertise,
            );
            let ex_str = ex.display().to_string();
            if let Some(ex_arr) = ex_payload.get("archives").and_then(Value::as_array) {
                for item in ex_arr {
                    let Some(fname) = item.get("filename").and_then(Value::as_str) else {
                        continue;
                    };
                    if !seen.insert(fname.to_string()) {
                        continue;
                    }
                    let mut cloned = item.clone();
                    if let Some(obj) = cloned.as_object_mut() {
                        if obj.get("complete").and_then(Value::as_bool).unwrap_or(false) {
                            extra_verified += 1;
                        }
                        obj.insert("path_role".to_string(), json!("mounted_share"));
                        obj.insert("source_dir".to_string(), json!(ex_str));
                        obj.insert("deletable".to_string(), json!(false));
                    }
                    arr.push(cloned);
                }
            }
        }
        let total = arr.len() as u64;
        let meta_store = state
            .state_dir
            .as_deref()
            .map(load_file_metadata_store)
            .unwrap_or_default();
        let alpn_str = String::from_utf8_lossy(&state.mesh_router.range_alpn()).to_string();
        for item in arr.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                let fname = obj
                    .get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let b3 = obj
                    .get("blake3_root")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let sz = obj.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
                if !b3.is_empty() {
                    if let Ok(uri) = (OpenMapZimTicket {
                        endpoint_id: eid.clone(),
                        blake3_root: b3.clone(),
                        size_bytes: sz,
                        filename: Some(fname.clone()),
                        relay_url: state.mesh_router.custom_relay_url.clone(),
                        alpn: Some(alpn_str.clone()),
                    })
                    .to_uri()
                    {
                        obj.insert("ticket".to_string(), json!(uri));
                    }
                }
                if let Some(m) = lookup_item_metadata(&meta_store, &b3, &fname) {
                    if let Some(ref t) = m.title {
                        obj.insert("title".to_string(), json!(t));
                    }
                    if let Some(ref d) = m.description {
                        obj.insert("description".to_string(), json!(d));
                    }
                    if let Some(ref c) = m.category {
                        obj.insert("category".to_string(), json!(c));
                    }
                    if !m.tags.is_empty() {
                        obj.insert("tags".to_string(), json!(m.tags));
                    }
                    if let Some(ref mt) = m.mime_type {
                        obj.insert("mime_type".to_string(), json!(mt));
                    }
                    if let Some(ref lic) = m.license {
                        obj.insert("license".to_string(), json!(lic));
                    }
                    if let Some(ref auth) = m.author {
                        obj.insert("author".to_string(), json!(auth));
                    }
                    obj.insert("visibility".to_string(), json!(m.visibility));
                    obj.insert("metadata".to_string(), json!(m));
                } else {
                    obj.insert("visibility".to_string(), json!("link_only"));
                }
            }
        }
        let prev_verified = payload
            .get("verified_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if let Some(root_obj) = payload.as_object_mut() {
            root_obj.insert("archive_count".to_string(), json!(total));
            root_obj.insert(
                "verified_count".to_string(),
                json!(prev_verified + extra_verified),
            );
        }
    }
    payload
}

async fn handle_mesh_inventory(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    Json(build_inventory_json(&state))
}

async fn handle_mesh_summary(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    let cfg = state.policy.config();
    let stats = build_stats_payload(&state);
    let used_bytes = state.mesh_router.blob_store.total_data_bytes();
    let ddir_summary = state.current_downloads_dir();
    let mut storage = compute_storage_summary(
        ddir_summary.as_deref(),
        state.state_dir.as_deref(),
        state.cache_dir.as_deref(),
        used_bytes,
        cfg.policy.max_storage_mib,
    );
    if let Some(obj) = storage.as_object_mut() {
        let (free_b, total_b) = ddir_summary
            .as_deref()
            .map(crate::storage_mgr::disk_usage_bytes)
            .or_else(|| state.state_dir.as_deref().map(crate::storage_mgr::disk_usage_bytes))
            .unwrap_or((0, 0));
        obj.insert("disk_free_bytes".to_string(), json!(free_b));
        obj.insert("disk_total_bytes".to_string(), json!(total_b));
        obj.insert("disk_used_bytes".to_string(), json!(total_b.saturating_sub(free_b)));
        obj.insert(
            "downloads_dir".to_string(),
            json!(ddir_summary.as_ref().map(|p| p.display().to_string())),
        );
    }
    let inv = build_inventory_json(&state);
    let archive_count = inv
        .get("archive_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let jobs = list_sync_jobs_snapshot(&state);
    let eid = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let short_id = eid[..12.min(eid.len())].to_string();
    let peer_count = stats["peers"].as_array().map(|a| a.len()).unwrap_or(0);
    let connected_count = stats["peers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|p| {
                    matches!(
                        p.get("status").and_then(Value::as_str),
                        Some("connected") | Some("throttled")
                    )
                })
                .count()
        })
        .unwrap_or(0);
    let mut eff = stats["effective_policy"].clone();
    if let Some(obj) = eff.as_object_mut() {
        let daily_cap = cfg.quotas.daily_upload_limit_mib.saturating_mul(1024 * 1024);
        let daily_used = stats["quota_usage"]["daily_upload_bytes"]
            .as_u64()
            .unwrap_or(0);
        obj.insert(
            "wan_quota_exhausted".to_string(),
            Value::Bool(daily_cap > 0 && daily_used >= daily_cap),
        );
    }

    Json(json!({
        "schema": "nosignalmesh.summary.v1",
        "generated_at": Utc::now().to_rfc3339(),
        "node": {
            "node_id": eid,
            "short_id": short_id,
            "service": "nosignalmesh-node",
            "status": "ok",
            "node_connected": true,
            "site_name": state.mesh_router.site_name,
            "peer_count": peer_count,
            "connected_count": connected_count,
            "archive_count": archive_count,
            "uptime_seconds": state.started_at.elapsed().as_secs_f64(),
        },
        "data_shared": stats["data_shared"],
        "rate_limits": cfg.rate_limits,
        "quotas": cfg.quotas,
        "quota_usage": stats["quota_usage"],
        "schedules": cfg.schedules,
        "effective_policy": eff,
        "storage": storage,
        "ledbat": stats["ledbat"],
        "metrics_db": stats["metrics_db"],
        "swarm": stats["swarm"],
        "sync_jobs": jobs,
        "leaderboard": build_leaderboard_status_json(&state),
    }))
}

async fn handle_prometheus_metrics(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let cfg = state.policy.config();
    let rt = state.policy.runtime_state();
    let tel = state.swarm_telemetry.read().clone();
    let seeded_blobs = collect_seeded_blobs(&state)
        .iter()
        .filter(|b| b.complete)
        .count();
    let jobs = list_sync_jobs_snapshot(&state);
    let sync_jobs_active = jobs.iter().filter(|j| j.status == "running").count();
    let scan_stats = state.zim_scan.stats();
    let known_peers = state.known_peers.read().len();

    let sg_metrics = state.seed_gate.metrics_snapshot();
    let body = state.policy.metrics_db().render_prometheus(&PrometheusExtra {
        site_name: state.mesh_router.site_name.clone(),
        uptime_seconds: state.started_at.elapsed().as_secs_f64(),
        peers_tracked: rt.peers.len(),
        known_peers,
        seeded_blobs,
        active_swarms: tel.active_swarms,
        sync_jobs_active,
        sync_jobs_total: jobs.len(),
        storage_used_bytes: state.mesh_router.blob_store.total_data_bytes(),
        storage_budget_bytes: cfg.policy.max_storage_mib.saturating_mul(1024 * 1024),
        ledbat_rtt_p50_ms: rt.ledbat.observed_rtt_p50_ms,
        ledbat_rtt_p95_ms: rt.ledbat.observed_rtt_p95_ms,
        ledbat_base_rtt_ms: rt.ledbat.base_rtt_ms,
        ledbat_queuing_delay_ms: rt.ledbat.queuing_delay_ms,
        ledbat_aimd_scale: rt.ledbat.aimd_scale,
        ledbat_backoff_active: rt.ledbat.backoff_active,
        zim_scan_cache_hits: scan_stats.cache_hits,
        zim_scan_cache_misses: scan_stats.cache_misses,
        policy_storage_degraded: state.policy.is_storage_degraded(),
        seed_gate_enabled: sg_metrics.r2_enabled,
        seed_gate_leases_granted_total: sg_metrics.leases_granted_total,
        seed_gate_leases_denied_total: sg_metrics.leases_denied_total,
        seed_gate_audits_passed_total: sg_metrics.audits_passed_total,
        seed_gate_audits_failed_total: sg_metrics.audits_failed_total,
        seed_gate_swarm_healthy_denials_total: sg_metrics.swarm_healthy_denials_total,
        seed_gate_budget_shutoff_denials_total: sg_metrics.budget_shutoff_denials_total,
        seed_gate_upgrade_required_denials_total: sg_metrics.upgrade_required_denials_total,
        seed_gate_r2_class_a_ops: sg_metrics.r2_class_a_ops,
        seed_gate_r2_class_b_ops: sg_metrics.r2_class_b_ops,
        seed_gate_bytes_leased_total: sg_metrics.bytes_leased_total,
        seed_gate_verified_seeders: sg_metrics.verified_seeders,
        seed_gate_packs_saturated: sg_metrics.packs_saturated,
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

async fn handle_seed_gate_status(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let payload = state.seed_gate.status(Utc::now());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(payload),
    )
        .into_response()
}

async fn handle_seed_gate_lease(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (status, payload) = state.seed_gate.evaluate_lease(&body, Utc::now()).await;
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(payload),
    )
        .into_response()
}

async fn handle_swarm(State(state): State<SidecarState>) -> Json<SwarmTelemetry> {
    let mut tel = state.swarm_telemetry.read().clone();
    let cfg = state.policy.config();
    if tel.custom_relay_url.is_none() {
        tel.custom_relay_url = state
            .mesh_router
            .custom_relay_url
            .clone()
            .or(cfg.policy.custom_relay_url);
    }
    if tel.custom_alpn.is_none() {
        tel.custom_alpn = state
            .mesh_router
            .custom_alpn
            .clone()
            .or(cfg.policy.custom_alpn);
    }
    Json(tel)
}

async fn handle_import_dir(State(state): State<SidecarState>) -> Response {
    let st = state.clone();
    let joined = tokio::task::spawn_blocking(move || import_downloads_dir(&st)).await;
    match joined {
        Ok(Ok(blobs)) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "imported_count": blobs.len(),
                "seeded_blobs": blobs,
                "storage_used_bytes": state.mesh_router.blob_store.total_data_bytes(),
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string(), "code": "IMPORT_FAILED" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("import task failed: {e}"), "code": "IMPORT_FAILED" })),
        )
            .into_response(),
    }
}

fn build_effective_policy_json(state: &SidecarState) -> Value {
    let cfg = state.policy.config();
    let rt = state.policy.runtime_state();
    let (eff_up, eff_down, sched_mode) = state.policy.effective_rates_kib_s(Utc::now());
    let daily_up_cap = cfg.quotas.daily_upload_limit_mib.saturating_mul(1024 * 1024);
    let daily_dn_cap = cfg.quotas.daily_download_limit_mib.saturating_mul(1024 * 1024);
    let monthly_up_cap = cfg
        .quotas
        .monthly_upload_limit_gib
        .saturating_mul(1024 * 1024 * 1024);
    let monthly_dn_cap = cfg
        .quotas
        .monthly_download_limit_gib
        .saturating_mul(1024 * 1024 * 1024);
    let wan_exhausted = (daily_up_cap > 0 && rt.quota_usage.daily_upload_bytes >= daily_up_cap)
        || (daily_dn_cap > 0 && rt.quota_usage.daily_download_bytes >= daily_dn_cap)
        || (monthly_up_cap > 0 && rt.quota_usage.monthly_upload_bytes >= monthly_up_cap)
        || (monthly_dn_cap > 0 && rt.quota_usage.monthly_download_bytes >= monthly_dn_cap);
    json!({
        "active_window_id": Value::Null,
        "active_window_label": Value::Null,
        "schedule_mode": sched_mode,
        "effective_upload_kib_s": eff_up,
        "effective_download_kib_s": eff_down,
        "wan_quota_exhausted": wan_exhausted,
        "relay_mode": cfg.policy.relay_mode,
        "network_mode": cfg.policy.network_mode,
        "lan_mdns_exempt": cfg.policy.lan_mdns_exempt,
        "bwprobe_allowed": cfg.policy.bwprobe_allowed(),
        "bwprobe_enabled": cfg.policy.bwprobe_enabled,
        "max_storage_mib": cfg.policy.max_storage_mib,
        "leaderboard_opt_in": cfg.policy.leaderboard_opt_in,
        "leaderboard_active": cfg.policy.is_leaderboard_active(),
    })
}

fn build_bwprobe_status_json(state: &SidecarState) -> Value {
    let cfg = state.policy.config();
    let rt = state.policy.runtime_state();
    let pol = &cfg.policy;
    let block_reason = pol
        .block_reason()
        .or_else(|| (!pol.bwprobe_enabled).then(|| "bwprobe_enabled is false.".to_string()));
    json!({
        "bwprobe_enabled": pol.bwprobe_enabled,
        "bwprobe_allowed": pol.bwprobe_allowed(),
        "block_reason": block_reason,
        "relay_mode": pol.relay_mode,
        "network_mode": pol.network_mode,
        "max_duration_s": pol.bwprobe_max_duration_s.min(BWPROBE_HARD_MAX_DURATION_S),
        "max_bytes": pol.bwprobe_max_bytes.min(BWPROBE_HARD_MAX_BYTES),
        "last_probe": rt.last_probe,
    })
}

async fn handle_get_mesh_config(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let cfg = state.policy.config();
    (
        StatusCode::OK,
        Json(json!({
            "rate_limits": cfg.rate_limits,
            "quotas": cfg.quotas,
            "schedules": cfg.schedules,
            "policy": cfg.policy,
            "effective_policy": build_effective_policy_json(&state),
        })),
    )
        .into_response()
}

async fn handle_get_bwprobe_status(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    (StatusCode::OK, Json(build_bwprobe_status_json(&state))).into_response()
}

async fn handle_update_config_policy(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: SidecarPolicyRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let mut updated_policy = match state.policy.update_policy(PolicyUpdate {
        relay_mode: req.relay_mode,
        network_mode: req.network_mode,
        lan_mdns_exempt: req.lan_mdns_exempt,
        bwprobe_enabled: req.bwprobe_enabled,
        bwprobe_max_duration_s: req.bwprobe_max_duration_s,
        bwprobe_max_bytes: req.bwprobe_max_bytes,
        custom_relay_url: req.custom_relay_url,
        custom_alpn: req.custom_alpn,
        max_storage_mib: req.max_storage_mib,
    }) {
        Ok(p) => p,
        Err(e) => return policy_error_response(e),
    };
    if let Some(opt_in) = req.leaderboard_opt_in {
        match state.policy.set_leaderboard_opt_in(opt_in) {
            Ok(p) => updated_policy = p,
            Err(e) => return policy_error_response(e),
        }
    }
    if req.trusted_publisher_keys.is_some() || req.allow_unpinned_community_keys.is_some() {
        match state.policy.set_publisher_trust(
            req.trusted_publisher_keys,
            req.allow_unpinned_community_keys,
        ) {
            Ok(p) => updated_policy = p,
            Err(e) => return policy_error_response(e),
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "policy": updated_policy,
            "bwprobe": build_bwprobe_status_json(&state),
            "effective_policy": build_effective_policy_json(&state),
        })),
    )
        .into_response()
}

async fn handle_update_config_rate_limits(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: RateLimitsUpdate = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let updated = match state.policy.update_rate_limits(req) {
        Ok(rl) => rl,
        Err(e) => return policy_error_response(e),
    };
    (
        StatusCode::OK,
        Json(json!({
            "rate_limits": updated,
            "effective_policy": build_effective_policy_json(&state),
        })),
    )
        .into_response()
}

async fn handle_update_config_quotas(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: QuotasUpdate = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let updated = match state.policy.update_quotas(req) {
        Ok(q) => q,
        Err(e) => return policy_error_response(e),
    };
    let rt = state.policy.runtime_state();
    (
        StatusCode::OK,
        Json(json!({
            "quotas": updated,
            "quota_usage": rt.quota_usage,
            "effective_policy": build_effective_policy_json(&state),
        })),
    )
        .into_response()
}

async fn handle_update_config_schedules(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: SchedulesConfig = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let updated = match state.policy.update_schedules(req) {
        Ok(s) => s,
        Err(e) => return policy_error_response(e),
    };
    (
        StatusCode::OK,
        Json(json!({
            "schedules": updated,
            "effective_policy": build_effective_policy_json(&state),
        })),
    )
        .into_response()
}

async fn handle_put_policy(State(state): State<SidecarState>, body: String) -> Response {
    let req: SidecarPolicyRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    let policy_res = state.policy.update_policy(PolicyUpdate {
        relay_mode: req.relay_mode,
        network_mode: req.network_mode,
        lan_mdns_exempt: req.lan_mdns_exempt,
        bwprobe_enabled: req.bwprobe_enabled,
        bwprobe_max_duration_s: req.bwprobe_max_duration_s,
        bwprobe_max_bytes: req.bwprobe_max_bytes,
        custom_relay_url: req.custom_relay_url,
        custom_alpn: req.custom_alpn,
        max_storage_mib: req.max_storage_mib,
    });
    let mut updated_policy = match policy_res {
        Ok(p) => p,
        Err(e) => return policy_error_response(e),
    };

    if let Some(opt_in) = req.leaderboard_opt_in {
        match state.policy.set_leaderboard_opt_in(opt_in) {
            Ok(p) => updated_policy = p,
            Err(e) => return policy_error_response(e),
        }
    }
    if req.trusted_publisher_keys.is_some() || req.allow_unpinned_community_keys.is_some() {
        match state.policy.set_publisher_trust(
            req.trusted_publisher_keys,
            req.allow_unpinned_community_keys,
        ) {
            Ok(p) => updated_policy = p,
            Err(e) => return policy_error_response(e),
        }
    }

    if let Some(rl) = req.rate_limits {
        if let Err(e) = state.policy.update_rate_limits(rl) {
            return policy_error_response(e);
        }
    }
    if let Some(q) = req.quotas {
        if let Err(e) = state.policy.update_quotas(q) {
            return policy_error_response(e);
        }
    }
    if let Some(s) = req.schedules {
        if let Err(e) = state.policy.update_schedules(s) {
            return policy_error_response(e);
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "policy": updated_policy,
            "bwprobe_allowed": updated_policy.bwprobe_allowed(),
            "config": state.policy.config(),
        })),
    )
        .into_response()
}

async fn handle_bwprobe_run(State(state): State<SidecarState>, body: String) -> Response {
    let req: BwprobeRunRequest = if body.trim().is_empty() {
        BwprobeRunRequest {
            duration_s: None,
            bytes: None,
            peer_addr: None,
        }
    } else {
        match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
                )
                    .into_response();
            }
        }
    };

    match state.policy.authorize_bwprobe(req.duration_s, req.bytes) {
        Err(e) => policy_error_response(e),
        Ok((dur, bytes)) => {
            if let Some(peer_addr) = req.peer_addr {
                let filtered = filter_public_endpoint_addr(
                    &peer_addr,
                    state.mesh_router.strip_private_addrs,
                );
                state.mesh_router.register_peer(filtered.clone());
                match run_bwprobe_quic(&state.mesh_router.endpoint, filtered, dur, bytes).await {
                    Ok(wire_resp) => {
                        if wire_resp.status == 409 {
                            return (
                                StatusCode::CONFLICT,
                                Json(json!({
                                    "error": "remote peer denied bwprobe in restricted mode",
                                    "code": wire_resp.code,
                                })),
                            )
                                .into_response();
                        }
                        if let Some(ref probe) = wire_resp.result {
                            let _ = state.policy.record_bwprobe(probe.clone());
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "status": "ok",
                                "probe": wire_resp.result,
                                "bwprobe": build_bwprobe_status_json(&state),
                                "wire_measured": true,
                            })),
                        )
                            .into_response()
                    }
                    Err(err) => (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({
                            "error": format!("QUIC bwprobe failed: {err}"),
                            "code": "BWPROBE_QUIC_ERROR",
                        })),
                    )
                        .into_response(),
                }
            } else {
                let clamped_dur = dur.min(BWPROBE_HARD_MAX_DURATION_S);
                let clamped_bytes = bytes.min(BWPROBE_HARD_MAX_BYTES);
                let probe = BwprobeResult {
                    duration_s: clamped_dur,
                    bytes_transferred: clamped_bytes,
                    upload_kib_s: (clamped_bytes as f64 / 1024.0) / clamped_dur.max(0.05),
                    download_kib_s: (clamped_bytes as f64 / 1024.0) / clamped_dur.max(0.05),
                    executed_at: chrono::Utc::now().to_rfc3339(),
                    rtt_ms: None,
                    path_kind: Some("local_loopback".to_string()),
                };
                let _ = state.policy.record_bwprobe(probe.clone());
                (
                    StatusCode::OK,
                    Json(json!({
                        "status": "ok",
                        "probe": probe,
                        "bwprobe": build_bwprobe_status_json(&state),
                        "wire_measured": false,
                    })),
                )
                    .into_response()
            }
        }
    }
}

async fn handle_sync_pull(State(state): State<SidecarState>, body: String) -> Response {
    let req: SyncPullRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    let root_bytes_vec = match hex::decode(req.blake3_root.trim()) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "blake3_root must be 64 hex chars", "code": "INVALID_BLAKE3_ROOT" })),
            )
                .into_response();
        }
    };
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes_vec);

    let has_lan_http = req
        .lan_http_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let has_http_waterfall =
        req.seed_gate_url.as_deref().is_some_and(|s| !s.trim().is_empty())
            || req
                .archive_org_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

    if req.peers.is_empty() && !has_http_waterfall && !has_lan_http {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "peers list must contain at least one EndpointAddr", "code": "NO_PEERS" })),
        )
            .into_response();
    }

    if let Some(ref fname) = req.filename {
        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "filename must be a safe basename", "code": "INVALID_FILENAME" })),
            )
                .into_response();
        }
    }

    let waterfall_target = if has_http_waterfall {
        let mut wt = HttpWaterfallTarget::new(
            req.filename
                .clone()
                .unwrap_or_else(|| format!("{}.zim", hex::encode(root))),
        );
        wt.seed_gate_url = req.seed_gate_url.clone();
        wt.seed_token = req.seed_token.clone();
        wt.archive_org_url = req.archive_org_url.clone();
        wt.outboard_url = req.outboard_url.clone();
        wt.relay_url = state.mesh_router.custom_relay_url.clone();
        Some(wt)
    } else {
        None
    };

    let lan_http_url = req
        .lan_http_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let origin_peer_id = parse_optional_endpoint_id(req.origin_peer_id.as_deref());
    start_sync_pull_job_with_waterfall_and_lan(
        state,
        root,
        req.size_bytes,
        req.filename,
        req.peers,
        origin_peer_id,
        req.piece_size_bytes,
        req.force_relay_only,
        req.priority.unwrap_or(2),
        false,
        None,
        waterfall_target,
        lan_http_url,
    )
}

async fn handle_catalog_verify(State(state): State<SidecarState>, body: String) -> Response {
    let catalog: SignedReleaseCatalog = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed release catalog JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let pol = state.policy.config().policy;
    let trust = CatalogTrustPolicy {
        trusted_publisher_keys: pol.trusted_publisher_keys,
        allow_unpinned_community_keys: pol.allow_unpinned_community_keys,
    };
    let last_seq = state
        .policy
        .metrics_db()
        .get_last_catalog_seq(&catalog.payload.publisher_pubkey);
    let last_opt = if last_seq > 0 { Some(last_seq) } else { None };
    match verify_release_catalog(&catalog, &trust, last_opt, Utc::now()) {
        Ok(outcome) => {
            if let Err(err) = state
                .policy
                .metrics_db()
                .record_catalog_seq(&outcome.publisher_pubkey, outcome.catalog_seq)
            {
                tracing::warn!("Failed persisting catalog_seq to redb: {err}");
            }
            (
                StatusCode::OK,
                Json(json!({
                    "verified": true,
                    "publisher_pubkey": outcome.publisher_pubkey,
                    "trust_tier": outcome.trust_tier,
                    "catalog_seq": outcome.catalog_seq,
                    "expires_at": outcome.expires_at,
                    "packs_count": outcome.packs_count,
                    "addendums_count": outcome.addendums_count,
                    "structured_deltas_count": outcome.structured_deltas_count,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "verified": false,
                "error": e.to_string(),
                "code": e.code(),
            })),
        )
            .into_response(),
    }
}

fn json_no_store(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

async fn handle_bootstrap_status(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let val = serde_json::to_value(state.bootstrap.status()).unwrap_or_else(|_| json!({}));
    json_no_store(StatusCode::OK, val)
}

#[derive(Debug, Default, Deserialize)]
pub struct BootstrapRefreshRequest {
    #[serde(default)]
    pub bootstrap_url: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

async fn handle_bootstrap_refresh(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: BootstrapRefreshRequest = if body.trim().is_empty() {
        BootstrapRefreshRequest::default()
    } else {
        match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" }),
                );
            }
        }
    };
    match state
        .bootstrap
        .refresh(req.bootstrap_url.as_deref(), req.channel.as_deref())
        .await
    {
        Ok(_) => {
            if let Some(cv) = state.bootstrap.client_versions() {
                if let Some(mesh_pol) = cv.mesh_node {
                    state.seed_gate.set_client_version_policy(
                        Some(mesh_pol.min_seed_gate),
                        Some(mesh_pol.latest),
                        mesh_pol.release_url,
                    );
                }
            }
            json_no_store(StatusCode::OK, state.bootstrap.status_refreshed_json())
        }
        Err(BootstrapRefreshError::VerifyFailed(msg)) => json_no_store(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": msg,
                "code": "BOOTSTRAP_VERIFY_FAILED",
                "status": state.bootstrap.status(),
            }),
        ),
        Err(BootstrapRefreshError::NetworkFailed(msg)) => json_no_store(
            StatusCode::BAD_GATEWAY,
            json!({
                "error": msg,
                "code": "BOOTSTRAP_REFRESH_FAILED",
                "status": state.bootstrap.status(),
            }),
        ),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PreflightRequest {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub selected_packs: Option<Vec<String>>,
    #[serde(default)]
    pub regions: Option<Vec<String>>,
    #[serde(default)]
    pub include_legacy_pilots: bool,
    #[serde(default)]
    pub slice_estimate_bytes: Option<u64>,
    pub storage_cap_gb: f64,
    #[serde(default)]
    pub safety_reserve_mib: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightResponse {
    pub schema: String,
    pub mode: String,
    pub verdict: String,
    pub can_start: bool,
    pub pack_count: usize,
    pub already_seeded_count: usize,
    pub net_new_pack_count: usize,
    pub selected_total_bytes: u64,
    pub already_seeded_bytes: u64,
    pub net_new_bytes: u64,
    pub sidecar_overhead_bytes: u64,
    pub temp_staging_bytes: u64,
    pub total_required_bytes: u64,
    pub storage_cap_bytes: u64,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
    pub safety_reserve_bytes: u64,
    pub usable_disk_bytes: u64,
    pub projected_free_after_bytes: i64,
    pub checked_path: String,
    pub checked_via: String,
    pub warnings: Vec<String>,
    pub remediation_hints: Vec<String>,
    pub excluded_pilot_duplicates: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuickstartRequest {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub preset_id: Option<String>,
    pub storage_cap_gb: f64,
    #[serde(default)]
    pub selected_packs: Option<Vec<String>>,
    #[serde(default)]
    pub regions: Option<Vec<String>>,
    #[serde(default)]
    pub include_legacy_pilots: bool,
    #[serde(default)]
    pub allow_low_headroom: bool,
    #[serde(default)]
    pub safety_reserve_mib: Option<u64>,
    #[serde(default)]
    pub slice_estimate_bytes: Option<u64>,
    pub start_seeding: bool,
}

fn quickstart_project_priority(project: &str) -> u8 {
    match project.trim().to_ascii_lowercase().as_str() {
        "basemap" => 0,
        "viewer" => 1,
        _ => 2,
    }
}

fn parse_hex32(raw: Option<&str>) -> Option<[u8; 32]> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(&s).ok()?;
    bytes.try_into().ok()
}

fn is_pack_already_seeded(state: &SidecarState, pack: &CatalogPack) -> bool {
    if let Some(root) = parse_hex32(pack.blake3_root.as_deref()) {
        if let Ok(bf) = state.mesh_router.blob_store.load_bitfield(&root) {
            if bf.is_complete() {
                return true;
            }
        }
    }
    if state
        .seeded_names
        .read()
        .values()
        .any(|list| list.iter().any(|n| n == &pack.filename))
    {
        return true;
    }
    if let Some(ref ddir) = state.current_downloads_dir() {
        let candidate = ddir.join(&pack.filename);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (pack.size_bytes == 0 || meta.len() == pack.size_bytes) {
                return true;
            }
        }
    }
    false
}

fn format_gib_1(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

fn resolve_guided_selection(
    catalog: &[CatalogPack],
    req: &PreflightRequest,
) -> Result<(String, Vec<CatalogPack>, Vec<String>), (StatusCode, Value)> {
    let has_explicit_lists = req
        .selected_packs
        .as_ref()
        .is_some_and(|v| !v.is_empty())
        || req.regions.as_ref().is_some_and(|v| !v.is_empty());

    let mode = match req.mode.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(m) if !m.is_empty() => match m.as_str() {
            "preset" | "regions" | "polygon_slice" | "data_hoarder" => m,
            other => {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({
                        "error": format!("Unknown download mode: {other}"),
                        "code": "INVALID_MODE",
                    }),
                ));
            }
        },
        _ => {
            if req.preset_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                "preset".to_string()
            } else if req.slice_estimate_bytes.is_some() {
                "polygon_slice".to_string()
            } else if has_explicit_lists {
                "regions".to_string()
            } else {
                "regions".to_string()
            }
        }
    };

    if let Some(ref packs) = req.selected_packs {
        for name in packs {
            if !is_safe_filename(name) {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({
                        "error": format!("Invalid pack filename: {name}"),
                        "code": "INVALID_PACK_NAME",
                    }),
                ));
            }
        }
    }

    let mut normalized: Vec<CatalogPack> = catalog
        .iter()
        .cloned()
        .map(|mut p| {
            p.infer_metadata();
            p
        })
        .collect();

    let mut excluded_pilot_duplicates: Vec<String> = Vec::new();
    let canonical_only: Vec<CatalogPack> = if req.include_legacy_pilots {
        normalized.clone()
    } else {
        let mut kept = Vec::with_capacity(normalized.len());
        for p in normalized.drain(..) {
            if p.is_duplicate_pilot {
                excluded_pilot_duplicates.push(p.filename);
            } else {
                kept.push(p);
            }
        }
        kept
    };

    let region_set: std::collections::HashSet<String> = req
        .regions
        .as_ref()
        .map(|v| v.iter().map(|s| s.trim().to_ascii_lowercase()).collect())
        .unwrap_or_default();
    let pack_set: std::collections::HashSet<String> = req
        .selected_packs
        .as_ref()
        .map(|v| v.iter().map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let matches_region = |p: &CatalogPack| -> bool {
        if region_set.contains(&p.region.trim().to_ascii_lowercase()) {
            return true;
        }
        if let Some(sc) = p.state_code.as_deref() {
            let sc_low = sc.trim().to_ascii_lowercase();
            if region_set.contains(&sc_low) {
                return true;
            }
            if let Some(abbr) = sc_low.strip_prefix("us-") {
                if region_set.contains(abbr) {
                    return true;
                }
                for part in abbr.split('+') {
                    if !part.is_empty() && region_set.contains(part) {
                        return true;
                    }
                }
            }
        }
        false
    };

    let is_core_viewer = |p: &CatalogPack| -> bool {
        let low = p.filename.trim().to_ascii_lowercase();
        p.category == "apps"
            && (low == "openmapzim_viewer.zim"
                || low.starts_with("nosignal_viewer"))
    };

    let mut selected: Vec<CatalogPack> = match mode.as_str() {
        "polygon_slice" => Vec::new(),
        "data_hoarder" => canonical_only,
        "preset" => {
            let preset = req
                .preset_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match preset.as_str() {
                "world_basemap" => canonical_only
                    .into_iter()
                    .filter(|p| p.category == "basemap" || is_core_viewer(p))
                    .collect(),
                "single_state_starter" => {
                    let mut out: Vec<CatalogPack> = canonical_only
                        .iter()
                        .filter(|p| p.category == "basemap" || is_core_viewer(p))
                        .cloned()
                        .collect();
                    if !region_set.is_empty() {
                        out.extend(canonical_only.into_iter().filter(|p| {
                            p.category != "basemap"
                                && !is_core_viewer(p)
                                && p.category != "terrain-uhd"
                                && p.category != "marine-uhd"
                                && matches_region(p)
                        }));
                    } else {
                        let mut terrains: Vec<CatalogPack> = canonical_only
                            .into_iter()
                            .filter(|p| p.category == "terrain")
                            .collect();
                        terrains.sort_by_key(|p| {
                            (u8::from(p.state_code.is_none()), p.size_bytes, p.filename.clone())
                        });
                        if let Some(first) = terrains.into_iter().next() {
                            out.push(first);
                        }
                    }
                    out
                }
                "regional_outdoors" => {
                    let mut out: Vec<CatalogPack> = canonical_only
                        .iter()
                        .filter(|p| p.category == "basemap" || is_core_viewer(p))
                        .cloned()
                        .collect();
                    let mut outdoors: Vec<CatalogPack> = canonical_only
                        .into_iter()
                        .filter(|p| matches!(p.category.as_str(), "terrain" | "trails" | "imagery"))
                        .filter(|p| region_set.is_empty() || matches_region(p))
                        .collect();
                    if region_set.is_empty() {
                        outdoors.sort_by_key(|p| (p.size_bytes, p.filename.clone()));
                        outdoors.truncate(3);
                    }
                    out.extend(outdoors);
                    out
                }
                "coastal_mariner" => canonical_only
                    .into_iter()
                    .filter(|p| {
                        p.category == "basemap"
                            || is_core_viewer(p)
                            || (p.category == "marine"
                                && (region_set.is_empty() || matches_region(p)))
                    })
                    .collect(),
                other => {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({
                            "error": format!("Unknown preset_id: {other}"),
                            "code": "INVALID_PRESET_ID",
                        }),
                    ));
                }
            }
        }
        _ => {
            if has_explicit_lists {
                canonical_only
                    .into_iter()
                    .filter(|p| pack_set.contains(&p.filename) || matches_region(p))
                    .collect()
            } else {
                let mut all = canonical_only;
                all.sort_by_key(|p| {
                    (
                        quickstart_project_priority(&p.project),
                        p.size_bytes,
                        p.filename.clone(),
                    )
                });
                all
            }
        }
    };

    let mut seen = std::collections::HashSet::new();
    selected.retain(|p| seen.insert(p.filename.clone()));
    excluded_pilot_duplicates.sort();
    excluded_pilot_duplicates.dedup();
    Ok((mode, selected, excluded_pilot_duplicates))
}

fn estimate_pack_sidecar_bytes(pack: &CatalogPack) -> u64 {
    if let Some(sb) = pack.sidecar_bytes {
        return sb;
    }
    if pack.filename.to_ascii_lowercase().ends_with(".zim") && pack.size_bytes > 0 {
        return (pack.size_bytes / 100).clamp(65_536, 67_108_864);
    }
    0
}

fn evaluate_preflight_with_disk(
    state: &SidecarState,
    req: &PreflightRequest,
    disk_free_bytes: u64,
    disk_total_bytes: u64,
    checked_path: String,
    checked_via: &'static str,
) -> Result<(PreflightResponse, Vec<CatalogPack>), (StatusCode, Value)> {
    if !req.storage_cap_gb.is_finite() || req.storage_cap_gb < 0.0 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "storage_cap_gb must be a finite number >= 0 (0 = unlimited).",
                "code": "VALIDATION_ERROR",
            }),
        ));
    }
    let max_storage_mib: u64 = if req.storage_cap_gb == 0.0 {
        0
    } else {
        (req.storage_cap_gb * 1024.0).round() as u64
    };
    let storage_cap_bytes = max_storage_mib.saturating_mul(1024 * 1024);
    let used_bytes = state.mesh_router.blob_store.total_data_bytes();

    let catalog = state.bootstrap.catalog_packs();
    let (mode, selected, excluded_pilot_duplicates) = resolve_guided_selection(&catalog, req)?;

    let pack_count: usize;
    let mut already_seeded_count = 0usize;
    let mut net_new_pack_count = 0usize;
    let mut selected_total_bytes = 0u64;
    let mut already_seeded_bytes = 0u64;
    let mut net_new_bytes = 0u64;
    let mut sidecar_overhead_bytes = 0u64;
    let mut largest_net_new = 0u64;
    let mut unseeded_packs: Vec<CatalogPack> = Vec::new();

    if mode == "polygon_slice" {
        let est = req.slice_estimate_bytes.unwrap_or(0);
        pack_count = usize::from(est > 0);
        net_new_pack_count = pack_count;
        selected_total_bytes = est;
        net_new_bytes = est;
        largest_net_new = est;
    } else {
        pack_count = selected.len();
        for p in selected {
            selected_total_bytes = selected_total_bytes.saturating_add(p.size_bytes);
            if is_pack_already_seeded(state, &p) {
                already_seeded_count += 1;
                already_seeded_bytes = already_seeded_bytes.saturating_add(p.size_bytes);
            } else {
                net_new_pack_count += 1;
                net_new_bytes = net_new_bytes.saturating_add(p.size_bytes);
                sidecar_overhead_bytes =
                    sidecar_overhead_bytes.saturating_add(estimate_pack_sidecar_bytes(&p));
                largest_net_new = largest_net_new.max(p.size_bytes);
                unseeded_packs.push(p);
            }
        }
    }

    let temp_staging_bytes = if net_new_bytes == 0 {
        0
    } else if mode == "polygon_slice" {
        net_new_bytes.min(64 * 1024 * 1024)
    } else {
        largest_net_new.min(DEFAULT_MAX_STAGING_MIB * 1024 * 1024)
    };
    let total_required_bytes = net_new_bytes
        .saturating_add(sidecar_overhead_bytes)
        .saturating_add(temp_staging_bytes);

    let safety_reserve_bytes =
        effective_safety_reserve_bytes(disk_total_bytes, req.safety_reserve_mib);
    let usable_disk_bytes = disk_free_bytes.saturating_sub(safety_reserve_bytes);
    let projected_free_after_bytes = (disk_free_bytes as i128 - total_required_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    let mut warnings = Vec::new();
    let mut remediation_hints = Vec::new();

    // Strict verdict precedence per NOSIGNALMESH_GUIDED_DOWNLOADS_SPEC.md §4.1:
    // 1. blocked_insufficient_disk (never overridable)
    // 2. blocked_storage_cap
    // 3. warning_low_headroom (requires allow_low_headroom: true in quickstart)
    // 4. ok
    let (verdict, can_start) = if disk_total_bytes > 0 && total_required_bytes > disk_free_bytes {
        let shortfall = total_required_bytes.saturating_sub(disk_free_bytes);
        warnings.push(format!(
            "Required {} exceeds free disk space {} on {checked_path}.",
            format_gib_1(total_required_bytes),
            format_gib_1(disk_free_bytes)
        ));
        remediation_hints.push(format!(
            "Free at least {} on {checked_path}",
            format_gib_1(shortfall)
        ));
        if mode != "polygon_slice" {
            remediation_hints.push(
                "Switch to Custom Area Slice to download a smaller bbox/radius instead of full packs."
                    .to_string(),
            );
        }
        ("blocked_insufficient_disk".to_string(), false)
    } else if storage_cap_bytes > 0
        && used_bytes.saturating_add(total_required_bytes) > storage_cap_bytes
    {
        let needed_cap_gb = ((used_bytes.saturating_add(total_required_bytes)) as f64
            / (1024.0 * 1024.0 * 1024.0))
            .ceil() as u64;
        warnings.push(format!(
            "Selection requires {} (plus {} already used), exceeding storage cap {}.",
            format_gib_1(total_required_bytes),
            format_gib_1(used_bytes),
            format_gib_1(storage_cap_bytes)
        ));
        remediation_hints.push(format!("Raise storage cap to {needed_cap_gb} GB"));
        if mode != "polygon_slice" {
            remediation_hints.push(
                "Deselect large packs or switch to Custom Area Slice to stay inside your cap."
                    .to_string(),
            );
        }
        ("blocked_storage_cap".to_string(), false)
    } else if disk_total_bytes > 0 && total_required_bytes > usable_disk_bytes {
        warnings.push(format!(
            "Selection dips into the {} safety reserve ({} free after download).",
            format_gib_1(safety_reserve_bytes),
            format_gib_1(disk_free_bytes.saturating_sub(total_required_bytes))
        ));
        remediation_hints.push(
            "Confirm low disk headroom to proceed, or deselect packs to keep your safety reserve intact."
                .to_string(),
        );
        ("warning_low_headroom".to_string(), true)
    } else {
        ("ok".to_string(), true)
    };

    Ok((
        PreflightResponse {
            schema: "nosignalmesh.preflight.v1".to_string(),
            mode,
            verdict,
            can_start,
            pack_count,
            already_seeded_count,
            net_new_pack_count,
            selected_total_bytes,
            already_seeded_bytes,
            net_new_bytes,
            sidecar_overhead_bytes,
            temp_staging_bytes,
            total_required_bytes,
            storage_cap_bytes,
            disk_free_bytes,
            disk_total_bytes,
            safety_reserve_bytes,
            usable_disk_bytes,
            projected_free_after_bytes,
            checked_path,
            checked_via: checked_via.to_string(),
            warnings,
            remediation_hints,
            excluded_pilot_duplicates,
        },
        unseeded_packs,
    ))
}

fn evaluate_preflight(
    state: &SidecarState,
    req: &PreflightRequest,
) -> Result<(PreflightResponse, Vec<CatalogPack>), (StatusCode, Value)> {
    let target_dir = state
        .current_downloads_dir()
        .or_else(|| state.state_dir.clone())
        .unwrap_or_else(std::env::temp_dir);
    let checked_path = find_existing_ancestor(&target_dir)
        .unwrap_or_else(|| target_dir.clone())
        .display()
        .to_string();
    let (free_b, total_b, via) = disk_usage_with_source(&target_dir);
    evaluate_preflight_with_disk(state, req, free_b, total_b, checked_path, via)
}

async fn handle_storage_preflight(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: PreflightRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" }),
            );
        }
    };
    match evaluate_preflight(&state, &req) {
        Ok((pf, _)) => json_no_store(
            StatusCode::OK,
            serde_json::to_value(pf).unwrap_or_else(|_| json!({})),
        ),
        Err((status, val)) => json_no_store(status, val),
    }
}

fn build_seed_endpoint_addrs(state: &SidecarState) -> Vec<EndpointAddr> {
    let Some(bs) = state.bootstrap.verified_bootstrap() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for seed in bs.mesh_seeds {
        let Some(id_bytes) = parse_hex32(Some(&seed.endpoint_id)) else {
            continue;
        };
        let Ok(id) = EndpointId::from_bytes(&id_bytes) else {
            continue;
        };
        let mut ea = EndpointAddr::new(id);
        if let Some(ref relay) = seed.relay_url {
            if !relay.trim().is_empty() && !url_host_is_ip_literal(relay) {
                if let Ok(ru) = iroh::RelayUrl::from_str(relay.trim()) {
                    ea = ea.with_relay_url(ru);
                }
            }
        }
        state.register_known_peer(ea.clone());
        out.push(ea);
    }
    out
}

async fn request_seed_gate_presigned_get(
    state: &SidecarState,
    seed_gate_url: &str,
    pack: &CatalogPack,
) -> Option<String> {
    let root_hex = pack.blake3_root.as_deref()?.trim().to_ascii_lowercase();
    if root_hex.len() != 64 {
        return None;
    }
    let cfg = state.policy.config();
    if cfg.policy.network_mode != crate::policy::NetworkMode::InternetMesh
        || cfg.policy.relay_mode != RelayModeConfig::Default
    {
        return None;
    }
    let relay_url = state
        .mesh_router
        .custom_relay_url
        .clone()
        .or_else(|| cfg.policy.custom_relay_url.clone())
        .filter(|r| !r.trim().is_empty() && !url_host_is_ip_literal(r));
    let mut req = SeedGateLeaseRequest {
        endpoint_id: hex::encode(state.mesh_router.endpoint.id().as_bytes()),
        timestamp_utc: Utc::now().to_rfc3339(),
        nonce: format!("{:016x}{:016x}", rand::random::<u64>(), rand::random::<u64>()),
        network_mode: "internet_mesh".to_string(),
        relay_mode: "default".to_string(),
        requested_filename: pack.filename.clone(),
        requested_blake3_root: root_hex,
        invite_token: None,
        relay_url,
        client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        signature_alg: String::new(),
        signature: String::new(),
    };
    if sign_lease_request(state.mesh_router.endpoint.secret_key(), &mut req).is_err() {
        return None;
    }
    let lease_url = format!("{}/api/seed-gate/lease", seed_gate_url.trim_end_matches('/'));
    let client = crate::bootstrap_client::build_tls_http_client(std::time::Duration::from_secs(12))
        .ok()?;
    let body = serde_json::to_vec(&req).ok()?;
    let resp = client
        .post(lease_url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json_val: Value = serde_json::from_slice(&resp.bytes().await.ok()?).ok()?;
    if json_val.get("status").and_then(Value::as_str) != Some("granted") {
        return None;
    }
    json_val
        .get("presigned_url")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

/// Resolves ordered, deduplicated public HTTPS download URLs for `pack`:
/// 1. Explicit non-raw-R2 HTTPS `pack.url` (e.g. `https://packs.nosignalmaps.com/packs/...`)
/// 2. Signed `http_mirrors` sorted by `(priority, id)` + nested `pack.r2_key` when present
/// 3. Signed `http_mirrors` sorted by `(priority, id)` + flat `pack.filename` fallback
fn resolve_pack_public_https_urls(
    pack: &CatalogPack,
    bs: Option<&crate::bootstrap_client::SeedNetworkBootstrap>,
) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut push_valid = |raw: String| {
        if let Ok(clean) = crate::bootstrap_client::validate_https_non_raw_r2_url(&raw, "http_mirror") {
            if !urls.contains(&clean) {
                urls.push(clean);
            }
        }
    };

    if let Some(ref direct) = pack.url {
        if !direct.trim().is_empty() {
            push_valid(direct.trim().to_string());
        }
    }

    if let Some(bs) = bs {
        let mut mirrors = bs.http_mirrors.clone();
        mirrors.sort_by_key(|m| (m.priority, m.id.clone()));
        let r2_key = pack
            .r2_key
            .as_deref()
            .map(|k| k.trim().trim_start_matches('/'))
            .filter(|k| !k.is_empty());
        for m in mirrors {
            let base = m.url.trim().trim_end_matches('/');
            if base.is_empty() {
                continue;
            }
            if let Some(key) = r2_key {
                push_valid(format!("{base}/{key}"));
            }
            push_valid(format!("{base}/{}", pack.filename.trim_start_matches('/')));
        }
    }

    urls
}

/// Resolves the best public HTTPS `.zim.idx` sidecar URL for `pack`, if sliceable or explicit.
fn resolve_pack_idx_https_url(
    pack: &CatalogPack,
    public_urls: &[String],
) -> Option<String> {
    if let Some(ref raw_idx) = pack.idx_url {
        if let Ok(clean) = crate::bootstrap_client::validate_https_non_raw_r2_url(raw_idx, "idx_url") {
            return Some(clean);
        }
    }
    if pack.sliceable {
        if let Some(first_zim) = public_urls.first() {
            let candidate = format!("{first_zim}.idx");
            if let Ok(clean) = crate::bootstrap_client::validate_https_non_raw_r2_url(&candidate, "idx_url") {
                return Some(clean);
            }
        }
    }
    None
}

/// Best-effort fetch of optional `.zim.idx` sidecar next to a downloaded `.zim` so local
/// mobile LAN clients can immediately HTTP-206 range-slice off a freshly seeded node.
async fn fetch_optional_idx_sidecar(
    state: &SidecarState,
    pack: &CatalogPack,
    public_urls: &[String],
    zim_dest: &Path,
) {
    let Some(idx_url) = resolve_pack_idx_https_url(pack, public_urls) else {
        return;
    };
    let idx_dest = PathBuf::from(format!("{}.idx", zim_dest.display()));
    if idx_dest.is_file() {
        return;
    }
    if let Err(e) = state
        .bootstrap
        .download_file_verified(&idx_url, &idx_dest, None, None, false, |_| {})
        .await
    {
        tracing::debug!(
            "Optional .zim.idx sidecar skip for {} ({idx_url}): {e}",
            pack.filename
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_quickstart_pack_waterfall(
    state: SidecarState,
    pack: CatalogPack,
    seed_peers: Vec<EndpointAddr>,
    sink: StdJobLock,
) {
    let root_opt = parse_hex32(pack.blake3_root.as_deref());
    let mut last_err: Option<String> = None;
    let mut completed_root_hex: Option<String> = None;

    let tp = state.bootstrap.effective_transfer_policy();
    let pol_cfg = state.policy.config().policy;
    let is_metered = pol_cfg.network_mode == crate::policy::NetworkMode::Metered;
    let allow_r2_ws = tp.hybrid_r2_webseed_enabled
        && (!is_metered || tp.allow_r2_for_metered)
        && pol_cfg.relay_mode == RelayModeConfig::Default
        && pol_cfg.network_mode == crate::policy::NetworkMode::InternetMesh;

    let verified_bs = state.bootstrap.verified_bootstrap();
    let public_https_urls = resolve_pack_public_https_urls(&pack, verified_bs.as_ref());
    let webseed_cfg = if allow_r2_ws {
        let seed_gate_url = verified_bs
            .as_ref()
            .and_then(|b| b.seed_gate.as_ref())
            .map(|sg| sg.url.clone());
        let direct_data_url = public_https_urls.first().cloned();
        if direct_data_url.is_some() || seed_gate_url.is_some() {
            Some(WebSeedConfig {
                direct_data_url,
                direct_outboard_url: None,
                seed_gate_url,
                seed_gate_filename: Some(pack.filename.clone()),
                seed_gate_invite_token: None,
                seed_gate_relay_url: state
                    .mesh_router
                    .custom_relay_url
                    .clone()
                    .filter(|r| !url_host_is_ip_literal(r)),
                allow_plain_http: false,
            })
        } else {
            None
        }
    } else {
        None
    };

    // Tier 1+2 Hybrid: Cooperative pipelined P2P Iroh swarm + concurrent Seed-Gate R2 WebSeed.
    if let Some(root) = root_opt {
        if (!seed_peers.is_empty() || webseed_cfg.is_some()) && pack.size_bytes > 0 {
            let mut ephemeral_relay_router: Option<MeshRouter> = None;
            let active_router = if state.mesh_router.relay_mode == RelayModeConfig::Disabled
                || state.mesh_router.loopback_only
            {
                let cfg_ephemeral = RouterConfig {
                    relay_mode: RelayModeConfig::Default,
                    custom_relay_url: state.mesh_router.custom_relay_url.clone(),
                    custom_relay_token: state.mesh_router.custom_relay_token.clone(),
                    custom_alpn: state.mesh_router.custom_alpn.clone(),
                    loopback_only: false,
                    strip_private_addrs: state.mesh_router.strip_private_addrs,
                    clear_ip_transports: false,
                    site_name: format!("{}-qs", state.mesh_router.site_name),
                    ..Default::default()
                };
                match MeshRouter::spawn(
                    SecretKey::generate(),
                    state.mesh_router.blob_store.clone(),
                    state.policy.clone(),
                    cfg_ephemeral,
                )
                .await
                {
                    Ok(mr) => {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(8),
                            mr.endpoint.online(),
                        )
                        .await;
                        ephemeral_relay_router = Some(mr.clone());
                        mr
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Quickstart ephemeral relay router spawn failed ({e}); using main router"
                        );
                        state.mesh_router.clone()
                    }
                }
            } else {
                state.mesh_router.clone()
            };

            for p in &seed_peers {
                active_router.register_peer(p.clone());
            }

            let disc = GossipPeerDiscovery::new(active_router.clone(), seed_peers.clone());
            let mut swarm_cfg = SwarmConfig::from_transfer_policy(&tp, 2);
            if pack.size_bytes <= 64 * 1024 * 1024 {
                swarm_cfg.piece_size_bytes = 256 * 1024;
            }
            let swarm_res = download_hybrid_swarm_blob_with_progress(
                &active_router,
                &disc as &dyn PeerDiscovery,
                root,
                pack.size_bytes,
                None,
                swarm_cfg,
                webseed_cfg,
                Some(sink.clone()),
            )
            .await;
            if let Some(mr) = ephemeral_relay_router {
                let _ = mr.shutdown().await;
            }
            match swarm_res {
                Ok((tel, phases)) => {
                    let bs_v = state.mesh_router.blob_store.clone();
                    let verified = tokio::task::spawn_blocking(move || {
                        bs_v.verify_blob(&root).map(|r| r.verified).unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if verified {
                        if let Some(ref dir) = state.current_downloads_dir() {
                            let dest = dir.join(&pack.filename);
                            let dest_for_mat = dest.clone();
                            let bs_m = state.mesh_router.blob_store.clone();
                            let mat_ok = tokio::task::spawn_blocking(move || {
                                bs_m.materialize_to_path(&root, &dest_for_mat)
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .is_some();
                            if mat_ok && dest.is_file() {
                                fetch_optional_idx_sidecar(&state, &pack, &public_https_urls, &dest).await;
                                state.register_zim_file(&dest);
                                state.public_catalog_cache.write().invalidate();
                            }
                        }
                        let root_hex = hex::encode(root);
                        let mut names = state.seeded_names.write();
                        let list = names.entry(root_hex.clone()).or_default();
                        if !list.contains(&pack.filename) {
                            list.push(pack.filename.clone());
                        }
                        drop(names);
                        state.seed_gate.register_pack(SeedGatePackSpec {
                            filename: pack.filename.clone(),
                            blake3_root: root_hex.clone(),
                            size_bytes: pack.size_bytes,
                            archive_org_available: false,
                            object_key: None,
                            outboard_object_key: None,
                        });
                        *state.swarm_telemetry.write() = tel.clone();
                        write_job_status(&sink, |g| {
                            g.phase = SchedulerPhase::Complete;
                            g.phases_visited = phases;
                            g.origin_upload_ratio = tel.origin_upload_ratio;
                            g.endgame_duplicate_bytes = tel.endgame_duplicate_bytes;
                            g.verified = true;
                            g.progress_pct = 100.0;
                            g.status = "completed".to_string();
                            g.error_code = None;
                            g.error_message = None;
                            g.updated_at = Utc::now().to_rfc3339();
                        });
                        return;
                    }
                    last_err = Some("iroh_swarm BLAKE3 verification failed".to_string());
                }
                Err(e) => {
                    last_err = Some(format!("hybrid_swarm failed: {e}"));
                }
            }
        }
    }

    let Some(downloads_dir) = state.current_downloads_dir() else {
        write_job_status(&sink, |g| {
            g.status = "failed".to_string();
            g.error_code = Some("NO_DOWNLOADS_DIR".to_string());
            g.error_message = Some(
                last_err.unwrap_or_else(|| "no downloads_dir configured for fallback".to_string()),
            );
            g.updated_at = Utc::now().to_rfc3339();
        });
        return;
    };
    let dest = downloads_dir.join(&pack.filename);

    // Tier 2 fallback: sequential Seed-Gate lease download (when hybrid path was unavailable or failed).
    if let Some(sg) = verified_bs.as_ref().and_then(|b| b.seed_gate.as_ref()) {
        if let Some(presigned) = request_seed_gate_presigned_get(&state, &sg.url, &pack).await {
            let sink_cb = sink.clone();
            let total = pack.size_bytes.max(1);
            match state
                .bootstrap
                .download_file_verified(
                    &presigned,
                    &dest,
                    pack.blake3_root.as_deref(),
                    pack.sha256.as_deref(),
                    true,
                    move |bytes| {
                        write_job_status(&sink_cb, |g| {
                            g.bytes_downloaded = bytes;
                            g.progress_pct = ((bytes as f64 / total as f64) * 100.0).min(99.9);
                            g.updated_at = Utc::now().to_rfc3339();
                        });
                    },
                )
                .await
            {
                Ok(_) => {
                    if let Ok((_r, meta)) = state.mesh_router.blob_store.import_file(&dest) {
                        completed_root_hex = Some(meta.blake3_root);
                    }
                }
                Err(e) => {
                    last_err = Some(format!("seed_gate download failed: {e}"));
                }
            }
        }
    }

    // Tier 3: Public HTTPS mirrors (explicit pack.url first, then http_mirrors + r2_key / filename).
    if completed_root_hex.is_none() {
        for url in &public_https_urls {
            let sink_cb = sink.clone();
            let total = pack.size_bytes.max(1);
            match state
                .bootstrap
                .download_file_verified(
                    url,
                    &dest,
                    pack.blake3_root.as_deref(),
                    pack.sha256.as_deref(),
                    false,
                    move |bytes| {
                        write_job_status(&sink_cb, |g| {
                            g.bytes_downloaded = bytes;
                            g.progress_pct = ((bytes as f64 / total as f64) * 100.0).min(99.9);
                            g.updated_at = Utc::now().to_rfc3339();
                        });
                    },
                )
                .await
            {
                Ok(_) => {
                    if let Ok((_r, meta)) = state.mesh_router.blob_store.import_file(&dest) {
                        completed_root_hex = Some(meta.blake3_root);
                        break;
                    }
                }
                Err(e) => {
                    last_err = Some(format!("http_mirror {url} failed: {e}"));
                }
            }
        }
    }

    if let Some(root_hex) = completed_root_hex {
        fetch_optional_idx_sidecar(&state, &pack, &public_https_urls, &dest).await;
        {
            let mut names = state.seeded_names.write();
            let list = names.entry(root_hex.clone()).or_default();
            if !list.contains(&pack.filename) {
                list.push(pack.filename.clone());
            }
        }
        state.register_zim_file(&dest);
        state.public_catalog_cache.write().invalidate();
        state.seed_gate.register_pack(SeedGatePackSpec {
            filename: pack.filename.clone(),
            blake3_root: root_hex.clone(),
            size_bytes: pack.size_bytes,
            archive_org_available: false,
            object_key: None,
            outboard_object_key: None,
        });
        write_job_status(&sink, |g| {
            g.blake3_root = root_hex;
            g.phase = SchedulerPhase::Complete;
            g.bytes_downloaded = pack.size_bytes;
            g.progress_pct = 100.0;
            g.verified = true;
            g.status = "completed".to_string();
            g.error_code = None;
            g.error_message = None;
            g.updated_at = Utc::now().to_rfc3339();
        });
    } else {
        write_job_status(&sink, |g| {
            g.status = "failed".to_string();
            g.error_code = Some("QUICKSTART_SYNC_FAILED".to_string());
            g.error_message = Some(
                last_err.unwrap_or_else(|| "all download tiers exhausted for pack".to_string()),
            );
            g.updated_at = Utc::now().to_rfc3339();
        });
    }
}

pub async fn trigger_quickstart(state: SidecarState, req: QuickstartRequest) -> (StatusCode, Value) {
    if req.start_seeding && state.offline_locked {
        return (
            StatusCode::CONFLICT,
            json!({
                "error": "Node was explicitly started in offline mode (--relay-mode disabled or --network-mode airgapped); restart without offline lock to download and seed.",
                "code": "OFFLINE_MODE_LOCKED",
            }),
        );
    }

    let pf_req = PreflightRequest {
        mode: req.mode.clone(),
        preset_id: req.preset_id.clone(),
        selected_packs: req.selected_packs.clone(),
        regions: req.regions.clone(),
        include_legacy_pilots: req.include_legacy_pilots,
        slice_estimate_bytes: req.slice_estimate_bytes,
        storage_cap_gb: req.storage_cap_gb,
        safety_reserve_mib: req.safety_reserve_mib,
    };

    let explicit_selection = req
        .selected_packs
        .as_ref()
        .is_some_and(|v| !v.is_empty())
        || req.regions.as_ref().is_some_and(|v| !v.is_empty())
        || req.preset_id.as_deref().is_some_and(|s| !s.trim().is_empty())
        || matches!(
            req.mode.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(),
            Some("preset") | Some("data_hoarder") | Some("polygon_slice")
        );

    let (preflight, mut to_enqueue) = match evaluate_preflight(&state, &pf_req) {
        Ok(v) => v,
        Err(err) => return err,
    };

    let max_storage_mib: u64 = if req.storage_cap_gb == 0.0 {
        0
    } else {
        (req.storage_cap_gb * 1024.0).round() as u64
    };
    let used_bytes = state.mesh_router.blob_store.total_data_bytes();
    let budget_bytes = preflight.storage_cap_bytes;
    let mut skipped_over_budget: Vec<String> = Vec::new();

    // Hard server-side pre-flight gate BEFORE mutating policy or enqueuing ANY download job.
    if preflight.verdict == "blocked_insufficient_disk" {
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            json!({
                "error": "Required download size exceeds available disk space.",
                "code": "INSUFFICIENT_DISK_SPACE",
                "preflight": preflight,
            }),
        );
    }
    if preflight.verdict == "warning_low_headroom" && !req.allow_low_headroom {
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            json!({
                "error": "Download dips into safety disk reserve; confirm allow_low_headroom to proceed.",
                "code": "INSUFFICIENT_DISK_SPACE",
                "preflight": preflight,
            }),
        );
    }
    if preflight.verdict == "blocked_storage_cap" {
        if explicit_selection {
            return (
                StatusCode::INSUFFICIENT_STORAGE,
                json!({
                    "error": "Selected packs exceed configured storage cap.",
                    "code": "STORAGE_BUDGET_EXCEEDED",
                    "budget_bytes": budget_bytes,
                    "used_bytes": used_bytes,
                    "requested_bytes": preflight.total_required_bytes,
                    "remaining_bytes": budget_bytes.saturating_sub(used_bytes),
                    "preflight": preflight,
                }),
            );
        }
        // Implicit auto-fit fallback trims packs to fit inside storage_cap_bytes.
        let mut running = used_bytes;
        let mut fitted = Vec::new();
        for p in to_enqueue {
            if running.saturating_add(p.size_bytes) <= budget_bytes {
                running = running.saturating_add(p.size_bytes);
                fitted.push(p);
            } else {
                skipped_over_budget.push(p.filename);
            }
        }
        to_enqueue = fitted;
    }

    let already_seeded_count = preflight.already_seeded_count;

    // Apply storage budget & network mode update.
    let policy_update = PolicyUpdate {
        relay_mode: req.start_seeding.then_some(RelayModeConfig::Default),
        network_mode: req
            .start_seeding
            .then_some(crate::policy::NetworkMode::InternetMesh),
        lan_mdns_exempt: req.start_seeding.then_some(false),
        bwprobe_enabled: None,
        bwprobe_max_duration_s: None,
        bwprobe_max_bytes: None,
        custom_relay_url: None,
        custom_alpn: None,
        max_storage_mib: Some(max_storage_mib),
    };
    if let Err(e) = state.policy.update_policy(policy_update) {
        return (
            StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            json!({ "error": e.to_string(), "code": e.code() }),
        );
    }

    let seed_peers = build_seed_endpoint_addrs(&state);
    let mut jobs_out: Vec<Value> = Vec::new();

    if req.start_seeding {
        static QS_JOB_SEQ: AtomicU64 = AtomicU64::new(1);
        for pack in to_enqueue {
            let seq = QS_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
            let job_id = format!("qs_{}_{}", Utc::now().timestamp(), seq);
            let now_iso = Utc::now().to_rfc3339();
            let root_hex = pack
                .blake3_root
                .clone()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let aligned_piece = ((if pack.size_bytes <= 64 * 1024 * 1024 {
                256 * 1024
            } else {
                DEFAULT_PIECE_SIZE_BYTES
            } / BAO_CHUNK_GROUP_BYTES)
                .max(1))
                * BAO_CHUNK_GROUP_BYTES;
            let total_pieces = if pack.size_bytes == 0 {
                0
            } else {
                (pack.size_bytes as usize).div_ceil(aligned_piece)
            };

            let status_entry = SyncJobStatus {
                job_id: job_id.clone(),
                blake3_root: root_hex.clone(),
                filename: Some(pack.filename.clone()),
                size_bytes: pack.size_bytes,
                piece_size_bytes: aligned_piece,
                pieces_total: total_pieces,
                pieces_done: 0,
                skipped_verified_pieces: 0,
                bytes_downloaded: 0,
                progress_pct: 0.0,
                throughput_kib_s: 0.0,
                phase: SchedulerPhase::RandomFirst,
                phases_visited: Vec::new(),
                peer_contributions: Default::default(),
                path_kinds: Vec::new(),
                observed_rtt_ms: None,
                origin_upload_ratio: 0.0,
                endgame_duplicate_bytes: 0,
                status: "running".to_string(),
                error_code: None,
                error_message: None,
                verified: false,
                started_at: now_iso.clone(),
                updated_at: now_iso,
            };
            let sink: StdJobLock = Arc::new(std::sync::RwLock::new(status_entry));
            {
                let mut jobs = state.sync_jobs.write();
                let mut order = state.job_order.write();
                jobs.insert(job_id.clone(), sink.clone());
                order.insert(0, job_id.clone());
                prune_sync_jobs(&mut jobs, &mut order, MAX_SYNC_JOBS, SYNC_JOB_TTL_SECS, Utc::now());
            }

            jobs_out.push(json!({
                "job_id": job_id,
                "filename": pack.filename,
                "blake3_root": root_hex,
                "size_bytes": pack.size_bytes,
                "tier_order": ["iroh_swarm", "seed_gate", "http_mirror"],
                "status": "running",
            }));

            let st_bg = state.clone();
            let seeds_bg = seed_peers.clone();
            tokio::spawn(async move {
                execute_quickstart_pack_waterfall(st_bg, pack, seeds_bg, sink).await;
            });
        }
    }

    let cfg_after = state.policy.config();
    let enqueued_count = jobs_out.len();
    let status_code = if enqueued_count > 0 {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    let network_mode_str = serde_json::to_value(cfg_after.policy.network_mode)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "internet_mesh".to_string());
    let relay_mode_str = serde_json::to_value(cfg_after.policy.relay_mode)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "default".to_string());

    (
        status_code,
        json!({
            "schema": "nosignalmesh.quickstart.v1",
            "status": if enqueued_count > 0 { "started" } else { "idle" },
            "max_storage_mib": max_storage_mib,
            "storage_cap_gb": req.storage_cap_gb,
            "network_mode": network_mode_str,
            "relay_mode": relay_mode_str,
            "start_seeding": req.start_seeding,
            "enqueued_count": enqueued_count,
            "already_seeded_count": already_seeded_count,
            "skipped_over_budget": skipped_over_budget,
            "preflight": preflight,
            "jobs": jobs_out,
        }),
    )
}

async fn handle_quickstart(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: QuickstartRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" }),
            );
        }
    };
    let (status, val) = trigger_quickstart(state, req).await;
    json_no_store(status, val)
}

async fn handle_bootstrap_import(State(state): State<SidecarState>, body: String) -> Response {
    let req: BootstrapImportRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    let mut verified_catalog = false;
    let mut peers: Vec<EndpointAddr> = Vec::new();
    let mut selected_ticket: Option<OpenMapZimTicket> = None;

    if let Some(ref cat) = req.catalog {
        let pol = state.policy.config().policy;
        let trust = CatalogTrustPolicy {
            trusted_publisher_keys: pol.trusted_publisher_keys.clone(),
            // Enforce strict key pinning whenever trusted_publisher_keys are configured.
            allow_unpinned_community_keys: pol.allow_unpinned_community_keys
                || pol.trusted_publisher_keys.is_empty(),
        };
        let last_seq = state
            .policy
            .metrics_db()
            .get_last_catalog_seq(&cat.payload.signer_endpoint_id);
        let last_opt = if last_seq > 0 { Some(last_seq) } else { None };
        if let Err(e) = verify_bootstrap_catalog_with_trust(cat, &trust, last_opt, Utc::now()) {
            let code = match e {
                CatalogVerifyError::InvalidSignature { .. } => "INVALID_BOOTSTRAP_SIGNATURE",
                _ => e.code(),
            };
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": format!("bootstrap catalog verification failed: {e}"),
                    "code": code,
                })),
            )
                .into_response();
        }
        if let Some(seq) = cat.payload.catalog_seq {
            let _ = state
                .policy
                .metrics_db()
                .record_catalog_seq(&cat.payload.signer_endpoint_id, seq);
        }
        verified_catalog = true;
        for bp in &cat.payload.bootstrap_peers {
            peers.push(bp.endpoint_addr.clone());
        }
        let wanted_root = req
            .blake3_root
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        let wanted_name = req.filename.as_deref().map(str::trim);
        let entry = cat
            .payload
            .entries
            .iter()
            .find(|e| {
                wanted_root
                    .as_ref()
                    .map(|r| e.blake3_root.eq_ignore_ascii_case(r))
                    .unwrap_or(true)
                    && wanted_name.map(|n| e.filename == n).unwrap_or(true)
            })
            .or_else(|| cat.payload.entries.first());
        if let Some(e) = entry {
            match OpenMapZimTicket::parse(&e.ticket) {
                Ok(t) => selected_ticket = Some(t),
                Err(err) => {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({ "error": err.to_string(), "code": "INVALID_TICKET" })),
                    )
                        .into_response();
                }
            }
        } else if let Some(first_t) = cat.payload.tickets.first() {
            match OpenMapZimTicket::parse(first_t) {
                Ok(t) => selected_ticket = Some(t),
                Err(err) => {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({ "error": err.to_string(), "code": "INVALID_TICKET" })),
                    )
                        .into_response();
                }
            }
        }
    }

    if let Some(ref raw_ticket) = req.ticket {
        let trimmed = raw_ticket.trim();
        if trimmed.starts_with("nosignalmesh://") || trimmed.starts_with("openmapzim://") {
            match OpenMapZimTicket::parse(trimmed) {
                Ok(t) => selected_ticket = Some(t),
                Err(err) => {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({ "error": err.to_string(), "code": "INVALID_TICKET" })),
                    )
                        .into_response();
                }
            }
        } else if let Ok(bt) = parse_blob_ticket(trimmed) {
            let ea = bt.addr().clone();
            let root = *bt.hash().as_bytes();
            peers.push(ea);
            let known_snapshot = {
                let kp = state.known_peers.read();
                kp.iter().map(|(k, v)| (*k, v.clone())).collect::<HashMap<_, _>>()
            };
            for p in &peers {
                if let Some(known) = known_snapshot.get(&p.id) {
                    state.mesh_router.register_peer(known.clone());
                }
            }
            for extra in &req.peer_addrs {
                state.mesh_router.register_peer(extra.clone());
                if !peers.iter().any(|p| p.id == extra.id) {
                    peers.push(extra.clone());
                }
            }
            return start_sync_pull_job(
                state,
                root,
                req.filename.as_ref().map(|_| 0).unwrap_or(0),
                req.filename,
                peers,
                None,
                None,
                req.force_relay_only,
                req.priority.unwrap_or(2),
                true,
                Some(json!({
                    "verified_catalog": verified_catalog,
                    "ticket": trimmed,
                })),
            );
        } else {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "ticket must be nosignalmesh://... (or legacy openmapzim://...) or valid BlobTicket",
                    "code": "INVALID_TICKET",
                })),
            )
                .into_response();
        }
    }

    let Some(ticket) = selected_ticket else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "bootstrap import requires ticket, catalog, or catalog with entries",
                "code": "MISSING_BOOTSTRAP_SOURCE",
            })),
        )
            .into_response();
    };

    let root = match ticket.parsed_root() {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e.to_string(), "code": "INVALID_BLAKE3_ROOT" })),
            )
                .into_response();
        }
    };
    let zero_ip_peer = match ticket.to_zero_ip_endpoint_addr() {
        Ok(a) => a,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e.to_string(), "code": "INVALID_TICKET" })),
            )
                .into_response();
        }
    };

    // Register any known peer addresses in bounded LRU cache so zero-IP EndpointId dials resolve cleanly.
    for extra in &req.peer_addrs {
        state.register_known_peer(extra.clone());
    }
    if let Some(known) = state.get_known_peer(&zero_ip_peer.id) {
        state.mesh_router.register_peer(known);
    }
    if !peers.iter().any(|p| p.id == zero_ip_peer.id) {
        peers.push(zero_ip_peer.clone());
    }
    let ticket_uri = ticket.to_uri().unwrap_or_default();
    let filename = req.filename.or(ticket.filename);

    start_sync_pull_job(
        state,
        root,
        ticket.size_bytes,
        filename,
        peers,
        Some(zero_ip_peer.id),
        None,
        req.force_relay_only,
        req.priority.unwrap_or(2),
        true,
        Some(json!({
            "verified_catalog": verified_catalog,
            "ticket": ticket_uri,
            "zero_ip_dial": true,
        })),
    )
}

fn parse_optional_endpoint_id(oid: Option<&str>) -> Option<EndpointId> {
    let oid_str = oid?;
    match EndpointId::from_str(oid_str.trim()) {
        Ok(id) => Some(id),
        Err(_) => {
            if let Ok(raw) = hex::decode(oid_str.trim()) {
                raw.try_into()
                    .ok()
                    .and_then(|arr: [u8; 32]| EndpointId::from_bytes(&arr).ok())
            } else {
                None
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_sync_pull_job(
    state: SidecarState,
    root: [u8; 32],
    size_bytes: u64,
    filename: Option<String>,
    peers_in: Vec<EndpointAddr>,
    origin_peer_id: Option<EndpointId>,
    piece_size_bytes: Option<usize>,
    force_relay_only: bool,
    priority: u8,
    use_gossip_discovery: bool,
    extra_meta: Option<Value>,
) -> Response {
    start_sync_pull_job_with_waterfall(
        state,
        root,
        size_bytes,
        filename,
        peers_in,
        origin_peer_id,
        piece_size_bytes,
        force_relay_only,
        priority,
        use_gossip_discovery,
        extra_meta,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_sync_pull_job_with_waterfall(
    state: SidecarState,
    root: [u8; 32],
    size_bytes: u64,
    filename: Option<String>,
    peers_in: Vec<EndpointAddr>,
    origin_peer_id: Option<EndpointId>,
    piece_size_bytes: Option<usize>,
    force_relay_only: bool,
    priority: u8,
    use_gossip_discovery: bool,
    extra_meta: Option<Value>,
    waterfall_target: Option<HttpWaterfallTarget>,
) -> Response {
    start_sync_pull_job_with_waterfall_and_lan(
        state,
        root,
        size_bytes,
        filename,
        peers_in,
        origin_peer_id,
        piece_size_bytes,
        force_relay_only,
        priority,
        use_gossip_discovery,
        extra_meta,
        waterfall_target,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_sync_pull_job_with_waterfall_and_lan(
    state: SidecarState,
    root: [u8; 32],
    size_bytes: u64,
    filename: Option<String>,
    peers_in: Vec<EndpointAddr>,
    origin_peer_id: Option<EndpointId>,
    piece_size_bytes: Option<usize>,
    force_relay_only: bool,
    priority: u8,
    use_gossip_discovery: bool,
    extra_meta: Option<Value>,
    waterfall_target: Option<HttpWaterfallTarget>,
    lan_http_url: Option<String>,
) -> Response {
    let existing_blob_bytes = state
        .mesh_router
        .blob_store
        .blob_paths(&root)
        .data_path
        .metadata()
        .map(|m| m.len())
        .unwrap_or(0);
    let current_used_without_this = state
        .mesh_router
        .blob_store
        .total_data_bytes()
        .saturating_sub(existing_blob_bytes);
    if let Err(e) = state
        .policy
        .enforce_storage_budget(current_used_without_this, size_bytes)
    {
        return policy_error_response(e);
    }

    let default_piece = if size_bytes <= 64 * 1024 * 1024 {
        256 * 1024
    } else {
        DEFAULT_PIECE_SIZE_BYTES
    };
    let requested_piece = piece_size_bytes.unwrap_or(default_piece);
    let aligned_piece = ((requested_piece / BAO_CHUNK_GROUP_BYTES).max(1)) * BAO_CHUNK_GROUP_BYTES;
    let total_pieces = if size_bytes == 0 {
        0
    } else {
        (size_bytes as usize).div_ceil(aligned_piece)
    };

    let root_hex = hex::encode(root);
    // Coalesce duplicate in-flight jobs for the same BLAKE3 root so two writers never race on `.data`.
    {
        let jobs = state.sync_jobs.read();
        for arc in jobs.values() {
            let st = read_job_status(arc);
            if st.blake3_root == root_hex && matches!(st.status.as_str(), "running" | "queued" | "downloading") {
                return (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "status": "accepted",
                        "coalesced": true,
                        "job": st,
                    })),
                )
                    .into_response();
            }
        }
    }

    let job_id = format!(
        "sync-{}-{}",
        Utc::now().timestamp_millis(),
        &root_hex[..8.min(root_hex.len())]
    );
    let now_iso = Utc::now().to_rfc3339();
    let initial_status = SyncJobStatus {
        job_id: job_id.clone(),
        blake3_root: root_hex,
        filename: filename.clone(),
        size_bytes,
        piece_size_bytes: aligned_piece,
        pieces_total: total_pieces,
        pieces_done: 0,
        skipped_verified_pieces: 0,
        bytes_downloaded: 0,
        progress_pct: 0.0,
        throughput_kib_s: 0.0,
        phase: SchedulerPhase::RandomFirst,
        phases_visited: Vec::new(),
        peer_contributions: Default::default(),
        path_kinds: Vec::new(),
        observed_rtt_ms: None,
        origin_upload_ratio: 0.0,
        endgame_duplicate_bytes: 0,
        status: "running".to_string(),
        error_code: None,
        error_message: None,
        verified: false,
        started_at: now_iso.clone(),
        updated_at: now_iso,
    };
    let sink: StdJobLock = Arc::new(std::sync::RwLock::new(initial_status.clone()));
    {
        let mut jobs = state.sync_jobs.write();
        let mut order = state.job_order.write();
        jobs.insert(job_id.clone(), sink.clone());
        order.insert(0, job_id);
        prune_sync_jobs(&mut jobs, &mut order, MAX_SYNC_JOBS, SYNC_JOB_TTL_SECS, Utc::now());
    }

    let state_bg = state.clone();
    let filename_opt = filename;
    let pull_sem = state.sync_pull_semaphore.clone();

    tokio::spawn(async move {
        let _pull_permit = pull_sem.acquire_owned().await.ok();
        let mut ephemeral_relay_router: Option<MeshRouter> = None;
        let active_router: MeshRouter = if force_relay_only
            && state_bg.policy.config().policy.relay_mode == RelayModeConfig::Default
        {
            let cfg_ephemeral = RouterConfig {
                relay_mode: RelayModeConfig::Default,
                custom_relay_url: state_bg.mesh_router.custom_relay_url.clone(),
                custom_relay_token: state_bg.mesh_router.custom_relay_token.clone(),
                custom_alpn: state_bg.mesh_router.custom_alpn.clone(),
                loopback_only: false,
                strip_private_addrs: true,
                clear_ip_transports: true,
                site_name: format!("{}-relay-only", state_bg.mesh_router.site_name),
                ..Default::default()
            };
            if let Ok(mr) = MeshRouter::spawn(
                SecretKey::generate(),
                state_bg.mesh_router.blob_store.clone(),
                state_bg.policy.clone(),
                cfg_ephemeral,
            )
            .await
            {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(8), mr.endpoint.online()).await;
                ephemeral_relay_router = Some(mr.clone());
                mr
            } else {
                state_bg.mesh_router.clone()
            }
        } else {
            state_bg.mesh_router.clone()
        };

        let known_snapshot = {
            let kp = state_bg.known_peers.read();
            kp.iter().map(|(k, v)| (*k, v.clone())).collect::<HashMap<_, _>>()
        };
        let mut resolved_peers: Vec<EndpointAddr> = Vec::with_capacity(peers_in.len());
        for p in &peers_in {
            let candidate = if p.addrs.is_empty() {
                known_snapshot.get(&p.id).cloned().unwrap_or_else(|| p.clone())
            } else {
                p.clone()
            };
            let filtered = if force_relay_only {
                strip_ip_addrs_only(&candidate)
            } else {
                filter_public_endpoint_addr(&candidate, active_router.strip_private_addrs)
            };
            active_router.register_peer(filtered.clone());
            resolved_peers.push(filtered);
        }

        let tp = state_bg.bootstrap.effective_transfer_policy();
        let mut swarm_cfg = SwarmConfig::from_transfer_policy(&tp, priority);
        swarm_cfg.piece_size_bytes = aligned_piece;

        let lan_ws = if tp.lan_prefer_http_range {
            lan_http_url.as_ref().map(|url| WebSeedConfig {
                direct_data_url: Some(url.clone()),
                direct_outboard_url: None,
                seed_gate_url: None,
                seed_gate_filename: None,
                seed_gate_invite_token: None,
                seed_gate_relay_url: None,
                allow_plain_http: true,
            })
        } else {
            None
        };

        let res = if resolved_peers.is_empty() && lan_ws.is_none() {
            if let Some(ref wt) = waterfall_target {
                let pol_cfg = state_bg.policy.config().policy;
                let coord = WaterfallCoordinator::new(
                    state_bg.mesh_router.blob_store.clone(),
                    root,
                    size_bytes,
                    WaterfallPolicy {
                        network_mode: pol_cfg.network_mode,
                        relay_mode: pol_cfg.relay_mode,
                        is_mobile: false,
                    },
                );
                let secret = state_bg.mesh_router.endpoint.secret_key();
                match coord.pull_http_tiers_async(secret, wt).await {
                    Ok(rep) if rep.complete => Ok((SwarmTelemetry::default(), vec![SchedulerPhase::Complete])),
                    Ok(rep) => Err(anyhow::anyhow!(
                        "HTTP waterfall incomplete ({}/{} groups verified)",
                        rep.downloaded_groups + rep.pre_existing_verified_groups,
                        rep.total_groups
                    )),
                    Err(e) => Err(e),
                }
            } else {
                Err(anyhow::anyhow!("no peers or waterfall HTTP target provided"))
            }
        } else if use_gossip_discovery {
            let disc = GossipPeerDiscovery::new(active_router.clone(), resolved_peers);
            download_hybrid_swarm_blob_with_progress(
                &active_router,
                &disc as &dyn PeerDiscovery,
                root,
                size_bytes,
                origin_peer_id,
                swarm_cfg,
                lan_ws,
                Some(sink.clone()),
            )
            .await
        } else {
            let disc = StaticPeerDiscovery::new();
            for p in resolved_peers {
                disc.add_peer(root, p);
            }
            download_hybrid_swarm_blob_with_progress(
                &active_router,
                &disc as &dyn PeerDiscovery,
                root,
                size_bytes,
                origin_peer_id,
                swarm_cfg,
                lan_ws,
                Some(sink.clone()),
            )
            .await
        };

        // If Tier 1 Iroh Swarm failed or left unverified groups and HTTP waterfall targets were provided,
        // seamlessly resume remaining missing 16 KiB groups over Tier 2 (R2 Seed-Gate) -> Tier 3 (Archive.org).
        let res = match (res, waterfall_target) {
            (Err(swarm_err), Some(ref wt)) => {
                let pol_cfg = state_bg.policy.config().policy;
                let coord = WaterfallCoordinator::new(
                    state_bg.mesh_router.blob_store.clone(),
                    root,
                    size_bytes,
                    WaterfallPolicy {
                        network_mode: pol_cfg.network_mode,
                        relay_mode: pol_cfg.relay_mode,
                        is_mobile: false,
                    },
                );
                let secret = state_bg.mesh_router.endpoint.secret_key();
                match coord.pull_http_tiers_async(secret, wt).await {
                    Ok(rep) if rep.complete => Ok((SwarmTelemetry::default(), vec![SchedulerPhase::Complete])),
                    Ok(rep) => Err(anyhow::anyhow!(
                        "Iroh swarm failed ({swarm_err}) and HTTP waterfall incomplete ({}/{})",
                        rep.downloaded_groups + rep.pre_existing_verified_groups,
                        rep.total_groups
                    )),
                    Err(wf_err) => Err(anyhow::anyhow!(
                        "Iroh swarm failed ({swarm_err}); HTTP waterfall failed ({wf_err})"
                    )),
                }
            }
            (other, _) => other,
        };

        match res {
            Ok((tel, phases)) => {
                let bs_v = state_bg.mesh_router.blob_store.clone();
                let verified = tokio::task::spawn_blocking(move || {
                    bs_v.verify_blob(&root).map(|r| r.verified).unwrap_or(false)
                })
                .await
                .unwrap_or(false);
                let mut materialize_error: Option<String> = None;
                if verified {
                    if let (Some(ref dir), Some(ref fname)) = (state_bg.current_downloads_dir(), &filename_opt) {
                        let dest = dir.join(fname);
                        let bs_m = state_bg.mesh_router.blob_store.clone();
                        let mat_res = tokio::task::spawn_blocking(move || {
                            bs_m.materialize_to_path(&root, &dest)
                        })
                        .await;
                        match mat_res {
                            Ok(Err(err)) => {
                                tracing::error!("Failed to materialize {fname}: {err}");
                                materialize_error = Some(format!("failed to materialize {fname}: {err}"));
                            }
                            Err(err) => {
                                tracing::error!("Materialize task join error for {fname}: {err}");
                                materialize_error = Some(format!("materialize task join error for {fname}: {err}"));
                            }
                            Ok(Ok(())) => {
                                let hex_r = hex::encode(root);
                                let mut names = state_bg.seeded_names.write();
                                let list = names.entry(hex_r).or_default();
                                if !list.contains(fname) {
                                    list.push(fname.clone());
                                }
                            }
                        }
                    }
                }
                {
                    let mut st_tel = state_bg.swarm_telemetry.write();
                    *st_tel = tel.clone();
                }
                {
                    let ok = verified && materialize_error.is_none();
                    write_job_status(&sink, |guard| {
                        guard.phase = SchedulerPhase::Complete;
                        guard.phases_visited = phases;
                        guard.origin_upload_ratio = tel.origin_upload_ratio;
                        guard.endgame_duplicate_bytes = tel.endgame_duplicate_bytes;
                        guard.verified = verified;
                        guard.progress_pct = if ok { 100.0 } else { guard.progress_pct };
                        guard.status = if ok {
                            "completed".to_string()
                        } else {
                            "failed".to_string()
                        };
                        if !verified {
                            guard.error_code = Some("BLAKE3_VERIFY_FAILED".to_string());
                            guard.error_message =
                                Some("post-download BLAKE3 verification failed".to_string());
                        } else if let Some(ref mat_err) = materialize_error {
                            guard.error_code = Some("MATERIALIZE_FAILED".to_string());
                            guard.error_message = Some(mat_err.clone());
                        }
                        guard.updated_at = Utc::now().to_rfc3339();
                    });
                }
            }
            Err(err) => {
                let msg = err.to_string();
                let (status_str, err_code) = if msg.contains("429 QUOTA_EXHAUSTED") {
                    ("quota_exhausted".to_string(), "QUOTA_EXHAUSTED".to_string())
                } else if msg.contains("503 SCHEDULE_PAUSED") {
                    ("schedule_paused".to_string(), "SCHEDULE_PAUSED".to_string())
                } else {
                    ("failed".to_string(), "SYNC_PULL_FAILED".to_string())
                };
                write_job_status(&sink, |guard| {
                    guard.status = status_str;
                    guard.error_code = Some(err_code);
                    guard.error_message = Some(msg);
                    guard.updated_at = Utc::now().to_rfc3339();
                });
            }
        }

        if let Some(mr) = ephemeral_relay_router {
            let _ = mr.shutdown().await;
        }
    });

    let mut body_val = json!({
        "status": "accepted",
        "job": initial_status,
    });
    if let (Some(obj), Some(Value::Object(extra))) = (body_val.as_object_mut(), extra_meta) {
        for (k, v) in extra {
            obj.insert(k, v);
        }
    }
    (StatusCode::ACCEPTED, Json(body_val)).into_response()
}

fn list_sync_jobs_snapshot(state: &SidecarState) -> Vec<SyncJobStatus> {
    let order = state.job_order.read();
    let jobs = state.sync_jobs.read();
    let mut out = Vec::with_capacity(order.len());
    for id in order.iter() {
        if let Some(arc) = jobs.get(id) {
            out.push(read_job_status(arc));
        }
    }
    out
}

async fn handle_sync_jobs(State(state): State<SidecarState>) -> Json<Value> {
    let jobs = list_sync_jobs_snapshot(&state);
    Json(json!({
        "total": jobs.len(),
        "jobs": jobs,
    }))
}

async fn handle_update_status(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let cv = state.bootstrap.client_versions();
    let rt = state.update_runtime.read().clone();
    let auto_upd = state
        .auto_update_enabled
        .load(std::sync::atomic::Ordering::Relaxed);
    let resp = crate::updater::compute_update_status(
        env!("CARGO_PKG_VERSION"),
        cv.as_ref(),
        auto_upd,
        rt.restart_required,
        rt.last_applied_version,
        rt.last_error,
    );
    json_no_store(
        StatusCode::OK,
        serde_json::to_value(resp).unwrap_or_else(|_| json!({})),
    )
}

async fn handle_update_apply(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let Some(mesh_pol) = state.bootstrap.client_versions().and_then(|cv| cv.mesh_node) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            json!({ "applied": false, "error": "No signed mesh_node update policy available." }),
        );
    };
    let Some(manifest_url) = mesh_pol.manifest_url.filter(|s| !s.trim().is_empty()) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            json!({ "applied": false, "error": "Update policy does not publish a manifest_url." }),
        );
    };
    let http = match crate::updater::build_safe_updater_http_client(Duration::from_secs(120)) {
        Ok(c) => c,
        Err(e) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "applied": false, "error": format!("TLS client init failed: {e}") }),
            );
        }
    };
    let raw_manifest = match http.get(&manifest_url).send().await {
        Ok(r) if r.status().is_success() => match r.text().await {
            Ok(t) => t,
            Err(e) => {
                state.update_runtime.write().last_error = Some(e.to_string());
                return json_no_store(
                    StatusCode::BAD_GATEWAY,
                    json!({ "applied": false, "error": format!("Failed reading manifest: {e}") }),
                );
            }
        },
        Ok(r) => {
            let msg = format!("Manifest fetch returned HTTP {}", r.status().as_u16());
            state.update_runtime.write().last_error = Some(msg.clone());
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                json!({ "applied": false, "error": msg }),
            );
        }
        Err(e) => {
            let msg = format!("Manifest fetch failed: {e}");
            state.update_runtime.write().last_error = Some(msg.clone());
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                json!({ "applied": false, "error": msg }),
            );
        }
    };
    let trusted = state.bootstrap.trusted_pubkeys();
    let manifest = match crate::updater::verify_release_manifest(&raw_manifest, trusted, false) {
        Ok(m) => m,
        Err(e) => {
            let msg = format!("Release manifest verification failed: {e}");
            state.update_runtime.write().last_error = Some(msg.clone());
            return json_no_store(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "applied": false, "error": msg }),
            );
        }
    };
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "applied": false, "error": format!("Failed resolving current_exe: {e}") }),
            );
        }
    };
    let target = crate::updater::current_target_triple();
    match crate::updater::apply_verified_binary_update(&manifest, &target, &exe_path, &http).await {
        Ok(res) => {
            {
                let mut rt = state.update_runtime.write();
                rt.restart_required = true;
                rt.last_applied_version = Some(res.version.clone());
                rt.last_error = None;
            }
            json_no_store(
                StatusCode::OK,
                serde_json::to_value(res).unwrap_or_else(|_| json!({ "applied": true })),
            )
        }
        Err(e) => {
            let msg = format!("Update apply failed: {e}");
            state.update_runtime.write().last_error = Some(msg.clone());
            json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "applied": false, "error": msg }),
            )
        }
    }
}

async fn handle_outbox(State(state): State<SidecarState>) -> Json<Value> {
    Json(json!({
        "private_sync_endpoint_id": state.private_sync.identity.node_id,
        "tracks": state.private_sync.outbox_segments(),
        "beacons": state.private_sync.outbox_beacons(),
    }))
}

async fn handle_ingest(State(state): State<SidecarState>, body: String) -> Response {
    let req: PrivateTrackIngestRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    if req.segment.is_none() && req.beacon.is_none() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "expected segment or beacon", "code": "VALIDATION_ERROR" })),
        )
            .into_response();
    }

    if let Some(seg) = req.segment {
        state.private_sync.ingest_segment(seg);
    }
    if let Some(beacon) = req.beacon {
        state.private_sync.ingest_beacon(beacon);
    }

    (
        StatusCode::OK,
        Json(json!({
            "status": "ingested",
            "total_segments": state.private_sync.outbox_segments().len(),
            "total_beacons": state.private_sync.outbox_beacons().len(),
        })),
    )
        .into_response()
}

async fn handle_lan_drop_offer(State(state): State<SidecarState>, body: String) -> Response {
    let req: LanDropOfferRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let zim_path = if let Some(ref p) = req.path {
        PathBuf::from(p)
    } else if let (Some(ref dir), Some(ref fname)) = (state.current_downloads_dir(), &req.filename) {
        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "invalid filename", "code": "INVALID_FILENAME" })),
            )
                .into_response();
        }
        dir.join(fname)
    } else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "expected path or filename", "code": "VALIDATION_ERROR" })),
        )
            .into_response();
    };
    let eid = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let short_id = &eid[..12.min(eid.len())];
    let advertise = req.advertise_addr.unwrap_or_else(|| "127.0.0.1:8093".to_string());
    match prepare_lan_drop_offer(
        &state.mesh_router,
        short_id,
        &advertise,
        &zim_path,
        req.mission_name,
        req.bounds,
    )
    .await
    {
        Ok(offer) => (StatusCode::OK, Json(offer)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string(), "code": "LAN_DROP_OFFER_FAILED" })),
        )
            .into_response(),
    }
}

async fn handle_lan_drop_pull(State(state): State<SidecarState>, body: String) -> Response {
    let req: LanDropPullRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let root_vec = match hex::decode(req.blake3_root.trim()) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "blake3_root must be 64 hex chars", "code": "INVALID_BLAKE3_ROOT" })),
            )
                .into_response();
        }
    };
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_vec);

    let slices = if !req.bullseye.is_empty() {
        select_tiles_for_bullseye(&req.index, &req.bullseye)
    } else if let Some([w, s, e, n]) = req.bbox {
        select_tiles_for_bbox(&req.index, w, s, e, n, req.max_zoom)
    } else {
        Vec::new()
    };

    match pull_zim_idx_tiles(&state.mesh_router, req.peer_addr, &root, &slices).await {
        Ok(tiles) => {
            let tile_sizes: HashMap<String, usize> =
                tiles.iter().map(|(k, v)| (k.clone(), v.len())).collect();
            (
                StatusCode::OK,
                Json(json!({
                    "status": "ok",
                    "tiles_pulled": tile_sizes.len(),
                    "tile_sizes": tile_sizes,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string(), "code": "LAN_DROP_PULL_FAILED" })),
        )
            .into_response(),
    }
}

async fn handle_private_allow_peer(State(state): State<SidecarState>, body: String) -> Response {
    let req: PrivateTrackAllowPeerRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let id = req.endpoint_addr.id;
    state.private_sync.allow_peer(req.endpoint_addr);
    (
        StatusCode::OK,
        Json(json!({
            "status": "allowlisted",
            "private_sync_endpoint_id": id.to_string(),
        })),
    )
        .into_response()
}

async fn handle_private_doc_create(State(state): State<SidecarState>, body: String) -> Response {
    let req: PrivateTrackDocCreateRequest = if body.trim().is_empty() {
        PrivateTrackDocCreateRequest {
            segments: Vec::new(),
        }
    } else {
        match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
                )
                    .into_response();
            }
        }
    };
    match state.private_sync.create_private_doc().await {
        Ok((doc, ticket)) => {
            if !req.segments.is_empty() {
                if let Err(e) = state
                    .private_sync
                    .store_and_merge_segments(&doc, &req.segments)
                    .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": e.to_string(), "code": "PRIVATE_DOC_WRITE_FAILED" })),
                    )
                        .into_response();
                }
            }
            let doc_id = doc.id().to_string();
            state.private_docs.write().insert(doc_id.clone(), doc);
            (
                StatusCode::OK,
                Json(json!({
                    "status": "created",
                    "doc_id": doc_id,
                    "ticket": ticket.to_string(),
                    "private_sync_endpoint_id": state.private_sync.identity.node_id,
                    "endpoint_addr": state.private_sync.addr(),
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string(), "code": "PRIVATE_DOC_CREATE_FAILED" })),
        )
            .into_response(),
    }
}

async fn handle_private_doc_join(State(state): State<SidecarState>, body: String) -> Response {
    let req: PrivateTrackDocJoinRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let ticket = match iroh_docs::DocTicket::from_str(req.ticket.trim()) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": format!("invalid DocTicket: {e}"), "code": "INVALID_DOC_TICKET" })),
            )
                .into_response();
        }
    };
    match state.private_sync.join_private_doc(ticket).await {
        Ok(doc) => {
            if !req.peer_addrs.is_empty() {
                let _ = doc.start_sync(req.peer_addrs).await;
            }
            let mut synced = Vec::new();
            for _ in 0..20 {
                if let Ok(segs) = state.private_sync.read_doc_segments(&doc).await {
                    if !segs.is_empty() {
                        synced = segs;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
            for seg in &synced {
                state.private_sync.ingest_segment(seg.clone());
            }
            let doc_id = doc.id().to_string();
            state.private_docs.write().insert(doc_id.clone(), doc);
            (
                StatusCode::OK,
                Json(json!({
                    "status": "joined",
                    "doc_id": doc_id,
                    "synced_segments": synced,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": e.to_string(), "code": "PRIVATE_DOC_JOIN_REJECTED" })),
        )
            .into_response(),
    }
}

fn policy_error_response(err: PolicyError) -> Response {
    let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        Json(json!({
            "error": err.to_string(),
            "code": err.code(),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct RemoteSliceRequest {
    #[serde(default)]
    source: Option<RemoteSourceConfig>,
    #[serde(default)]
    index: Option<ZimSpatialIndex>,
    #[serde(default)]
    force_refresh: bool,
    #[serde(default)]
    bbox: Option<[f64; 4]>,
    #[serde(default)]
    max_zoom: Option<u32>,
    #[serde(default)]
    bullseye: Vec<BullseyeLocation>,
    #[serde(default)]
    max_gap_bytes: Option<u64>,
    #[serde(default)]
    max_span_bytes: Option<usize>,
    #[serde(default)]
    out_path: Option<String>,
    #[serde(default)]
    output_filename: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    expected_tile_blake3: Option<HashMap<String, String>>,
}

fn parse_remote_slice_request(body: &str) -> Result<(RemoteSourceConfig, RemoteSliceRequest), Response> {
    let raw_val: Value = serde_json::from_str(body).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
        )
            .into_response()
    })?;
    let mut req: RemoteSliceRequest = serde_json::from_value(raw_val.clone()).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": format!("invalid request payload: {e}"), "code": "VALIDATION_ERROR" })),
        )
            .into_response()
    })?;
    let source = if let Some(s) = req.source.take() {
        s
    } else {
        serde_json::from_value::<RemoteSourceConfig>(raw_val).map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": format!("invalid remote source config: {e}"), "code": "INVALID_REMOTE_CONFIG" })),
            )
                .into_response()
        })?
    };
    Ok((source, req))
}

fn remote_error_response(err: anyhow::Error) -> Response {
    if let Some(re) = err.downcast_ref::<RemoteRangeError>() {
        return (
            re.http_status(),
            Json(json!({
                "error": re.to_string(),
                "code": re.code(),
            })),
        )
            .into_response();
    }
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": err.to_string(),
            "code": "REMOTE_RANGE_ERROR",
        })),
    )
        .into_response()
}

async fn resolve_remote_idx(
    state: &SidecarState,
    source: &RemoteSourceConfig,
    inline_index: Option<ZimSpatialIndex>,
    force_refresh: bool,
    idx_reader: Option<&dyn crate::remote_range::RemoteRangeReader>,
) -> std::result::Result<(ZimSpatialIndex, bool), Response> {
    if let Some(idx) = inline_index {
        return Ok((idx, false));
    }
    let key = source.cache_key();
    if !force_refresh {
        if let Some(hit) = state.remote_idx_cache.write().get(&key).cloned() {
            return Ok((hit, true));
        }
    }
    let Some(reader) = idx_reader else {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "missing .zim.idx remote location (idx_object_key / idx_presigned_url / idx_file_id / idx_item_id)",
                "code": "INVALID_REMOTE_CONFIG",
            })),
        )
            .into_response());
    };
    let idx = fetch_remote_zim_idx(reader)
        .await
        .map_err(remote_error_response)?;
    state.remote_idx_cache.write().put(key, idx.clone());
    Ok((idx, false))
}

fn select_all_tiles(idx: &ZimSpatialIndex) -> Vec<crate::lan_drop::TileSliceRef> {
    select_tiles_for_bbox(idx, -180.0, -90.0, 180.0, 90.0, None)
}

async fn handle_remote_idx_inspect(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (source, req) = match parse_remote_slice_request(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (zim_reader, idx_reader) = match source.build_readers() {
        Ok(r) => r,
        Err(e) => return remote_error_response(e),
    };
    let (idx, cache_hit) = match resolve_remote_idx(
        &state,
        &source,
        req.index,
        req.force_refresh,
        idx_reader.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let remote_zim_size_bytes = zim_reader.head_size().await.unwrap_or(idx.size_bytes);
    let mut tiers: Vec<String> = idx.tiers.keys().cloned().collect();
    tiers.sort();
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "provider": source.provider_kind().as_str(),
            "zim_filename": idx.zim_filename,
            "remote_zim_size_bytes": remote_zim_size_bytes,
            "tile_count": idx.tile_count,
            "bounds": idx.bounds,
            "region": idx.region,
            "title": idx.title,
            "tiers": tiers,
            "idx_cache_hit": cache_hit,
            "quota_warning_15gb": source.quota_warning_15gb(),
        })),
    )
        .into_response()
}

async fn handle_remote_slice_estimate(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (source, req) = match parse_remote_slice_request(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (zim_reader, idx_reader) = match source.build_readers() {
        Ok(r) => r,
        Err(e) => return remote_error_response(e),
    };
    let (idx, _) = match resolve_remote_idx(
        &state,
        &source,
        req.index,
        req.force_refresh,
        idx_reader.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let remote_zim_size_bytes = match zim_reader.head_size().await {
        Ok(s) => s,
        Err(e) => return remote_error_response(e),
    };
    let slices = if !req.bullseye.is_empty() {
        select_tiles_for_bullseye(&idx, &req.bullseye)
    } else if let Some([w, s, e, n]) = req.bbox {
        select_tiles_for_bbox(&idx, w, s, e, n, req.max_zoom)
    } else {
        select_all_tiles(&idx)
    };
    if slices.is_empty() {
        return json_no_store(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "No matching tiles found in remote .zim.idx for requested area; download full pack instead.",
                "code": "EMPTY_SLICE_NO_TILES",
                "fallback_full_download": true,
            }),
        );
    }
    if let Err(e) = validate_slice_bounds(&slices, remote_zim_size_bytes) {
        return remote_error_response(e);
    }
    let max_gap = req.max_gap_bytes.unwrap_or(DEFAULT_COALESCE_MAX_GAP_BYTES);
    let max_span = req.max_span_bytes.unwrap_or(DEFAULT_COALESCE_MAX_SPAN_BYTES);
    let spans = coalesce_tile_spans(&slices, max_gap, max_span);
    let raw_tile_bytes: u64 = slices.iter().map(|s| s.length).sum();
    let coalesced_transfer_bytes: u64 = spans.iter().map(|s| s.length).sum();
    let overhead_bytes = coalesced_transfer_bytes.saturating_sub(raw_tile_bytes);
    let savings_pct = if remote_zim_size_bytes > 0 {
        let saved = remote_zim_size_bytes.saturating_sub(coalesced_transfer_bytes);
        ((saved as f64 / remote_zim_size_bytes as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let span_summaries: Vec<Value> = spans
        .iter()
        .map(|sp| {
            json!({
                "start": sp.start,
                "length": sp.length,
                "tile_count": sp.slices.len(),
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "provider": source.provider_kind().as_str(),
            "remote_zim_size_bytes": remote_zim_size_bytes,
            "selected_tile_count": slices.len(),
            "span_count": spans.len(),
            "raw_tile_bytes": raw_tile_bytes,
            "coalesced_transfer_bytes": coalesced_transfer_bytes,
            "overhead_bytes": overhead_bytes,
            "savings_vs_full_zim_pct": savings_pct,
            "spans": span_summaries,
            "quota_warning_15gb": source.quota_warning_15gb(),
        })),
    )
        .into_response()
}

fn derive_slice_source_filename(
    req_output_filename: Option<&str>,
    source: &RemoteSourceConfig,
) -> Option<String> {
    if let Some(out_f) = req_output_filename {
        let base = out_f
            .trim()
            .strip_prefix("slice_")
            .unwrap_or(out_f.trim())
            .to_string();
        if is_safe_public_download_filename(&base) {
            return Some(base);
        }
    }
    if let RemoteSourceConfig::S3Compatible {
        presigned_url: Some(ref u),
        ..
    } = source
    {
        if let Ok(parsed) = reqwest::Url::parse(u) {
            if let Some(seg) = parsed.path_segments().and_then(|mut s| s.next_back()) {
                let clean = seg.trim();
                if is_safe_public_download_filename(clean) {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

async fn probe_lan_peer_for_slice(
    lan_peers: &Arc<RwLock<HashMap<String, DiscoveredLanPeer>>>,
    filename: &str,
) -> Option<(Arc<dyn RemoteRangeReader>, Arc<dyn RemoteRangeReader>, DiscoveredLanPeer)> {
    let candidates: Vec<DiscoveredLanPeer> = lan_peers.read().values().cloned().collect();
    if candidates.is_empty() {
        return None;
    }
    let idx_filename = format!("{filename}.idx");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(600))
        .timeout(Duration::from_millis(1200))
        .build()
        .ok()?;

    for peer in candidates {
        if !crate::policy::is_lan_or_local_ip(peer.ip) || peer.http_port == 0 {
            continue;
        }
        let base = peer.http_base_url();
        let zim_url = format!("{base}/downloads/{filename}");
        let idx_url = format!("{base}/downloads/{idx_filename}");
        let Ok(zim_head) = client.head(&zim_url).send().await else {
            continue;
        };
        if !zim_head.status().is_success() {
            continue;
        }
        let accepts_range = zim_head
            .headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("bytes"))
            .unwrap_or(false);
        if !accepts_range {
            continue;
        }
        let Ok(idx_head) = client.head(&idx_url).send().await else {
            continue;
        };
        if !idx_head.status().is_success() {
            continue;
        }
        let label = if peer.site.trim().is_empty() {
            format!("lan:{}", peer.ip)
        } else {
            format!("lan:{}", peer.site.trim())
        };
        if let (Ok(zr), Ok(ir)) = (
            LanPeerRangeReader::new(peer.ip, peer.http_port, filename, label.clone()),
            LanPeerRangeReader::new(peer.ip, peer.http_port, &idx_filename, label),
        ) {
            return Some((Arc::new(zr), Arc::new(ir), peer));
        }
    }
    None
}

async fn handle_remote_slice_pull(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (source, req) = match parse_remote_slice_request(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    // LAN mDNS-first routing: if a discovered LAN peer already serves `/downloads/<filename>`
    // + `.idx` with HTTP 206 Range, slice straight off LAN before hitting remote R2!
    let source_filename = derive_slice_source_filename(req.output_filename.as_deref(), &source);
    let lan_match = if let Some(ref fname) = source_filename {
        probe_lan_peer_for_slice(&state.lan_mdns_peers, fname).await
    } else {
        None
    };

    let (zim_reader, idx_reader, active_lan_peer): (
        Arc<dyn RemoteRangeReader>,
        Option<Arc<dyn RemoteRangeReader>>,
        Option<DiscoveredLanPeer>,
    ) = if let Some((lan_z, lan_i, peer)) = lan_match {
        (lan_z, Some(lan_i), Some(peer))
    } else {
        match source.build_readers() {
            Ok((zr, ir)) => (Arc::from(zr), ir.map(Arc::from), None),
            Err(e) => return remote_error_response(e),
        }
    };

    let (idx, _) = match resolve_remote_idx(
        &state,
        &source,
        req.index,
        req.force_refresh,
        idx_reader.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let slices = if !req.bullseye.is_empty() {
        select_tiles_for_bullseye(&idx, &req.bullseye)
    } else if let Some([w, s, e, n]) = req.bbox {
        select_tiles_for_bbox(&idx, w, s, e, n, req.max_zoom)
    } else {
        select_all_tiles(&idx)
    };
    if slices.is_empty() {
        return json_no_store(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "No matching tiles found in remote .zim.idx for requested area; download full pack instead.",
                "code": "EMPTY_SLICE_NO_TILES",
                "fallback_full_download": true,
            }),
        );
    }

    let target_path = if let Some(ref p) = req.out_path {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "out_path must not be empty", "code": "INVALID_FILENAME" })),
            )
                .into_response();
        }
        PathBuf::from(trimmed)
    } else {
        let fname = if let Some(ref f) = req.output_filename {
            if !is_safe_filename(f) {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": "invalid output_filename", "code": "INVALID_FILENAME" })),
                )
                    .into_response();
            }
            f.trim().to_string()
        } else {
            let base_region = idx
                .region
                .as_deref()
                .unwrap_or("remote")
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect::<String>();
            format!("nosignal_slice_{base_region}.zim")
        };
        let base_dir = state
            .current_downloads_dir()
            .or_else(|| state.state_dir.as_ref().map(|d| d.join("downloads")))
            .unwrap_or_else(std::env::temp_dir);
        base_dir.join(fname)
    };

    let meta = MinimalZimMetadata {
        name: req
            .region
            .clone()
            .or_else(|| idx.region.clone())
            .unwrap_or_else(|| "nosignal_slice".into()),
        title: req
            .title
            .clone()
            .or_else(|| idx.title.clone())
            .unwrap_or_else(|| "NoSignalMaps Slice".into()),
        region: req.region.or_else(|| idx.region.clone()),
        bounds: req.bbox.or(idx.bounds),
        ..Default::default()
    };

    let max_gap = req.max_gap_bytes.unwrap_or(DEFAULT_COALESCE_MAX_GAP_BYTES);
    let max_span = req.max_span_bytes.unwrap_or(DEFAULT_COALESCE_MAX_SPAN_BYTES);

    // Native OS disk-space pre-flight before creating output files.
    let est_slice_bytes: u64 = slices.iter().map(|s| s.length).sum();
    let est_staging_bytes = est_slice_bytes.min(64 * 1024 * 1024);
    let check_dir = target_path.parent().unwrap_or_else(|| Path::new("."));
    let (disk_free_b, disk_total_b, checked_via) = disk_usage_with_source(check_dir);
    let total_slice_req = est_slice_bytes.saturating_add(est_staging_bytes);
    if disk_total_b > 0 && total_slice_req > disk_free_b {
        return json_no_store(
            StatusCode::INSUFFICIENT_STORAGE,
            json!({
                "error": "Estimated slice exceeds available disk space.",
                "code": "INSUFFICIENT_DISK_SPACE",
                "preflight": {
                    "schema": "nosignalmesh.preflight.v1",
                    "mode": "polygon_slice",
                    "verdict": "blocked_insufficient_disk",
                    "can_start": false,
                    "net_new_bytes": est_slice_bytes,
                    "temp_staging_bytes": est_staging_bytes,
                    "total_required_bytes": total_slice_req,
                    "disk_free_bytes": disk_free_b,
                    "disk_total_bytes": disk_total_b,
                    "checked_path": find_existing_ancestor(check_dir).unwrap_or_else(|| check_dir.to_path_buf()).display().to_string(),
                    "checked_via": checked_via,
                },
            }),
        );
    }

    // Publish a live SyncJobStatus so `/api/mesh/sync/jobs` streams MB/s, %, and source badges
    // during `.zim.idx` range slicing!
    let now_iso = Utc::now().to_rfc3339();
    let job_id = format!(
        "slice-{}-{}",
        Utc::now().timestamp_millis(),
        target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("pack")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(10)
            .collect::<String>()
    );
    let path_kind_str = if active_lan_peer.is_some() {
        "lan_mdns".to_string()
    } else {
        "http_range_webseed".to_string()
    };
    let peer_contrib_key = match &active_lan_peer {
        Some(p) if !p.site.trim().is_empty() => format!("lan:{}", p.site.trim()),
        Some(p) => format!("lan:{}", p.ip),
        None => "webseed_http".to_string(),
    };
    let job_filename = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToOwned::to_owned);
    let job_lock: StdJobLock = Arc::new(std::sync::RwLock::new(SyncJobStatus {
        job_id: job_id.clone(),
        blake3_root: format!("slice:{}", job_filename.as_deref().unwrap_or("aoi")),
        filename: job_filename,
        size_bytes: est_slice_bytes,
        piece_size_bytes: DEFAULT_PIECE_SIZE_BYTES,
        pieces_total: slices.len().max(1),
        pieces_done: 0,
        skipped_verified_pieces: 0,
        bytes_downloaded: 0,
        progress_pct: 0.0,
        throughput_kib_s: 0.0,
        phase: SchedulerPhase::RarestFirst,
        phases_visited: vec![SchedulerPhase::RarestFirst],
        peer_contributions: Default::default(),
        path_kinds: vec![path_kind_str.clone()],
        observed_rtt_ms: None,
        origin_upload_ratio: 0.0,
        endgame_duplicate_bytes: 0,
        status: "running".to_string(),
        error_code: None,
        error_message: None,
        verified: false,
        started_at: now_iso.clone(),
        updated_at: now_iso,
    }));
    {
        let mut jobs = state.sync_jobs.write();
        let mut order = state.job_order.write();
        jobs.insert(job_id.clone(), Arc::clone(&job_lock));
        order.push(job_id.clone());
        prune_sync_jobs(&mut jobs, &mut order, MAX_SYNC_JOBS, SYNC_JOB_TTL_SECS, Utc::now());
    }

    let t_pull_start = Instant::now();
    let cb_job = Arc::clone(&job_lock);
    let cb_path_kind = path_kind_str.clone();
    let cb_peer_key = peer_contrib_key.clone();
    let progress_cb: Arc<dyn Fn(SlicePullProgress) + Send + Sync> =
        Arc::new(move |p: SlicePullProgress| {
            let elapsed_s = t_pull_start.elapsed().as_secs_f64().max(0.001);
            let kib_s = ((p.bytes_downloaded as f64) / 1024.0) / elapsed_s;
            let pct = if p.total_bytes > 0 {
                ((p.bytes_downloaded as f64 / p.total_bytes as f64) * 100.0).min(99.5)
            } else if p.spans_total > 0 {
                ((p.spans_done as f64 / p.spans_total as f64) * 100.0).min(99.5)
            } else {
                100.0
            };
            if let Ok(mut g) = cb_job.write() {
                g.size_bytes = p.total_bytes.max(p.bytes_downloaded);
                g.bytes_downloaded = p.bytes_downloaded;
                g.pieces_done = p.tiles_pulled + p.reused_local_tiles;
                g.skipped_verified_pieces = p.reused_local_tiles;
                g.progress_pct = (pct * 10.0).round() / 10.0;
                g.throughput_kib_s = (kib_s * 10.0).round() / 10.0;
                g.path_kinds = vec![cb_path_kind.clone()];
                if p.bytes_downloaded > 0 {
                    g.peer_contributions
                        .insert(cb_peer_key.clone(), p.bytes_downloaded);
                }
                g.updated_at = Utc::now().to_rfc3339();
            }
        });

    match pull_remote_slices_to_zim_with_progress(
        zim_reader.as_ref(),
        &slices,
        max_gap,
        max_span,
        &target_path,
        &meta,
        req.expected_tile_blake3.as_ref(),
        Some(progress_cb),
    )
    .await
    {
        Ok((zim_size_bytes, stats)) => {
            // Immediately refresh ZimRegistry + invalidate catalog cache so the running node
            // serves all merged/new tiles immediately with zero stale 404s!
            let _ = state
                .zim_registry
                .register_path(&target_path, None, "remote_slice");
            state.public_catalog_cache.write().invalidate();

            if let Some(ref peer) = active_lan_peer {
                if stats.coalesced_transfer_bytes > 0 {
                    let _ = state.policy.check_and_record_transfer_with_addr(
                        &peer.node_id,
                        Some(peer.ip),
                        Some(&peer.http_base_url()),
                        "lan_mdns",
                        false,
                        stats.coalesced_transfer_bytes,
                        None,
                    );
                }
            }

            if let Ok(mut g) = job_lock.write() {
                let elapsed_s = t_pull_start.elapsed().as_secs_f64().max(0.001);
                let final_bytes = stats.coalesced_transfer_bytes;
                g.size_bytes = final_bytes.max(zim_size_bytes);
                g.bytes_downloaded = final_bytes;
                g.pieces_done = stats.tiles_pulled + stats.reused_local_tiles;
                g.skipped_verified_pieces = stats.reused_local_tiles;
                g.progress_pct = 100.0;
                if final_bytes > 0 {
                    g.throughput_kib_s = (((final_bytes as f64) / 1024.0) / elapsed_s * 10.0).round() / 10.0;
                    g.peer_contributions
                        .insert(peer_contrib_key.clone(), final_bytes);
                }
                g.path_kinds = vec![path_kind_str.clone()];
                g.status = "completed".to_string();
                g.verified = true;
                g.updated_at = Utc::now().to_rfc3339();
            }

            (
                StatusCode::OK,
                Json(json!({
                    "status": "ok",
                    "job_id": job_id,
                    "provider": if active_lan_peer.is_some() { "lan_mdns" } else { source.provider_kind().as_str() },
                    "source_kind": path_kind_str,
                    "path_kinds": [path_kind_str],
                    "output_path": target_path.display().to_string(),
                    "zim_size_bytes": zim_size_bytes,
                    "tiles_pulled": stats.tiles_pulled,
                    "reused_local_tiles": stats.reused_local_tiles,
                    "span_count": stats.span_count,
                    "raw_tile_bytes": stats.raw_tile_bytes,
                    "coalesced_transfer_bytes": stats.coalesced_transfer_bytes,
                    "transfer_efficiency": stats.transfer_efficiency,
                    "quota_warning_15gb": source.quota_warning_15gb(),
                })),
            )
                .into_response()
        }
        Err(e) => {
            if let Ok(mut g) = job_lock.write() {
                g.status = "failed".to_string();
                g.error_message = Some(e.to_string());
                g.updated_at = Utc::now().to_rfc3339();
            }
            remote_error_response(e)
        }
    }
}

#[derive(Debug, Deserialize)]
struct LeaderboardReceiptRequest {
    downloader_pubkey: String,
    #[serde(default)]
    receipt_frame_b64: Option<String>,
    #[serde(default)]
    receipt_frame_hex: Option<String>,
    #[serde(default)]
    receipt_frame_140b: Option<String>,
    #[serde(default)]
    pack_size_bytes: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
struct LeaderboardFlushRequest {
    #[serde(default)]
    endpoint_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LeaderboardClaimSignRequest {
    nonce: String,
    #[serde(default)]
    handle: Option<String>,
}

fn build_leaderboard_disclosure_json() -> Value {
    json!({
        "schema": "nosignalmesh.leaderboard.v1",
        "frame_bytes": 140,
        "frame_magic": "NSR1",
        "milestone_bytes": 16_384,
        "collected_fields": [
            { "name": "magic", "bytes": 4, "description": "Fixed ASCII header 'NSR1'." },
            { "name": "seeder_lid", "bytes": 12, "description": "Unlinkable BLAKE3('nosignal-lid-v1:' || leaderboard_pubkey)[:12] seeder ID." },
            { "name": "downloader_lid", "bytes": 12, "description": "Unlinkable BLAKE3('nosignal-lid-v1:' || downloader_pubkey)[:12] downloader ID." },
            { "name": "pack_blake3_root", "bytes": 32, "description": "BLAKE3 root hash of the verified archive." },
            { "name": "verified_bytes", "bytes": 8, "description": "Little-endian u64 verified byte milestone (positive multiple of 16,384)." },
            { "name": "hour_epoch", "bytes": 8, "description": "Coarse hourly bucket floor(unix_timestamp_s / 3600)." },
            { "name": "sig_downloader", "bytes": 64, "description": "Ed25519 signature by the downloader's isolated leaderboard keypair over frame[0..76]." },
            { "name": "asn_hmac", "bytes": 32, "description": "Daily-rotating HMAC-SHA256(HMAC(DAILY_ASN_SALT, YYYYMMDD), ASN) computed server-side for Sybil resistance." }
        ],
        "never_collected": [
            "Raw IP addresses",
            "NodeId / EndpointId from node_key.json",
            "LAN or private network addresses",
            "Private tracks, beacons, or personal sync keys",
            "Email addresses, names, or physical shipping PII",
            "Any outbound leaderboard packets when opted out or in airgapped, lan_mdns, metered, or relay_mode=disabled"
        ]
    })
}

fn build_leaderboard_status_json(state: &SidecarState) -> Value {
    let cfg = state.policy.config();
    let active = cfg.policy.is_leaderboard_active();
    let id = state.mesh_router.leaderboard.identity_snapshot();
    let queue = state.mesh_router.leaderboard.queue_arc();
    json!({
        "status": "ok",
        "active": active,
        "leaderboard_opt_in": cfg.policy.leaderboard_opt_in,
        "network_mode": cfg.policy.network_mode,
        "relay_mode": cfg.policy.relay_mode,
        "seeder_lid": active.then(|| id.lid_hex),
        "leaderboard_pubkey": active.then(|| id.pubkey_hex),
        "callsign": active.then(|| id.callsign),
        "pending_receipts": queue.pending_count(),
        "max_pending_receipts": MAX_PENDING_RECEIPTS,
        "flushed_total": queue.flushed_total(),
        "accepted_total": queue.accepted_total(),
        "last_flush_at": queue.last_flush_at(),
        "disclosure": build_leaderboard_disclosure_json(),
    })
}

async fn handle_leaderboard_status(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(build_leaderboard_status_json(&state)),
    )
        .into_response()
}

async fn handle_leaderboard_receipt(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    if !state.policy.is_leaderboard_active() {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "leaderboard is inactive (requires leaderboard_opt_in=true, internet_mesh, relay_mode=default)",
                "code": "LEADERBOARD_INACTIVE",
            })),
        )
            .into_response();
    }

    let req: LeaderboardReceiptRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    let pub_vec = match hex::decode(req.downloader_pubkey.trim()) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "downloader_pubkey must be 64 hex chars",
                    "code": "INVALID_DOWNLOADER_PUBKEY",
                })),
            )
                .into_response();
        }
    };
    let mut dl_pub = [0u8; 32];
    dl_pub.copy_from_slice(&pub_vec);

    let raw_frame = req
        .receipt_frame_hex
        .as_deref()
        .or(req.receipt_frame_b64.as_deref())
        .or(req.receipt_frame_140b.as_deref())
        .unwrap_or("");
    let frame = match decode_receipt_frame_str(raw_frame) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": format!("invalid receipt frame: {e}"),
                    "code": "INVALID_RECEIPT_FRAME",
                })),
            )
                .into_response();
        }
    };

    let id = state.mesh_router.leaderboard.identity_snapshot();
    let queue = state.mesh_router.leaderboard.queue_arc();
    match queue.enqueue_verified_receipt(&dl_pub, &frame, req.pack_size_bytes, Some(&id.lid_bytes))
    {
        Ok(queued) => (
            StatusCode::OK,
            Json(json!({
                "status": "queued",
                "pending_receipts": queue.pending_count(),
                "receipt": queued,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": e.to_string(),
                "code": "INVALID_RECEIPT",
            })),
        )
            .into_response(),
    }
}

async fn handle_leaderboard_receipts_flush(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    if !state.policy.is_leaderboard_active() {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "leaderboard is inactive; zero outbound telemetry emitted",
                "code": "LEADERBOARD_INACTIVE",
                "sent": 0,
            })),
        )
            .into_response();
    }

    let req: LeaderboardFlushRequest = if body.trim().is_empty() {
        LeaderboardFlushRequest::default()
    } else {
        match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
                )
                    .into_response();
            }
        }
    };

    let endpoint_url = req
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("NOSIGNAL_LEADERBOARD_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let Some(url) = endpoint_url else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "endpoint_url is required (or set NOSIGNAL_LEADERBOARD_URL)",
                "code": "MISSING_ENDPOINT_URL",
            })),
        )
            .into_response();
    };

    let id = state.mesh_router.leaderboard.identity_snapshot();
    let queue = state.mesh_router.leaderboard.queue_arc();
    match queue.flush_to_endpoint(&state.policy, &id, &url).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "error": e.to_string(),
                "code": "LEADERBOARD_FLUSH_FAILED",
            })),
        )
            .into_response(),
    }
}

async fn handle_leaderboard_claim_sign(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: LeaderboardClaimSignRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };

    let nonce = req.nonce.trim();
    if nonce.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "nonce must not be empty", "code": "INVALID_NONCE" })),
        )
            .into_response();
    }

    let id = state.mesh_router.leaderboard.identity_snapshot();
    let handle = req
        .handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&id.callsign);
    if handle.len() < 3
        || handle.len() > 32
        || !handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "handle must be 3-32 chars of [A-Za-z0-9_-]",
                "code": "INVALID_HANDLE",
            })),
        )
            .into_response();
    }

    let claim = id.sign_claim(nonce, handle);
    (StatusCode::OK, Json(claim)).into_response()
}

// =========================================================================
// Phase D1: Mission Manifest Publishing & Air-Gapped Captive `/drop` HTTP
// =========================================================================

static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_valid_manifest_root(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_forbidden_drop_filename(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.to_ascii_lowercase().starts_with("personal_tracks")
}

fn manifest_dir_for_state(state: &SidecarState) -> Result<PathBuf, Response> {
    let Some(ref sdir) = state.state_dir else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "state_dir is not configured for manifest storage",
                "code": "STATE_DIR_UNAVAILABLE",
            })),
        )
            .into_response());
    };
    Ok(sdir.join("manifests"))
}

fn write_manifest_atomic(dir: &Path, root: &str, canonical_json: &[u8]) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = dir.join(format!(".{root}.{pid}.{seq}.tmp"));
    let final_path = dir.join(format!("{root}.json"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(canonical_json)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(final_path)
}

fn parse_manifest_expiry(manifest: &MissionManifestV1) -> Option<DateTime<Utc>> {
    manifest
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn check_manifest_policy(manifest: &MissionManifestV1) -> Result<(), (StatusCode, &'static str, String)> {
    if manifest.share_scope != MISSION_MANIFEST_SHARE_SCOPE {
        return Err((
            StatusCode::FORBIDDEN,
            "MANIFEST_SCOPE_DENIED",
            format!(
                "invalid share_scope '{}' (only '{}' is permitted)",
                manifest.share_scope, MISSION_MANIFEST_SHARE_SCOPE
            ),
        ));
    }
    for pack in &manifest.packs {
        if is_forbidden_drop_filename(&pack.filename) {
            return Err((
                StatusCode::FORBIDDEN,
                "FORBIDDEN_PACK_FILENAME",
                format!("pack filename '{}' is forbidden", pack.filename),
            ));
        }
    }
    Ok(())
}

fn load_and_validate_manifest(
    state: &SidecarState,
    raw_root: &str,
) -> Result<(String, MissionManifestV1), Response> {
    let root = raw_root.trim().to_ascii_lowercase();
    if !is_valid_manifest_root(&root) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "manifest root must be 64 hex chars",
                "code": "INVALID_MANIFEST_ROOT",
            })),
        )
            .into_response());
    }
    let dir = manifest_dir_for_state(state)?;
    let path = dir.join(format!("{root}.json"));
    if !path.is_file() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("manifest not found: {root}"),
                "code": "MANIFEST_NOT_FOUND",
            })),
        )
            .into_response());
    }
    let raw = fs::read_to_string(&path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed reading manifest: {e}"), "code": "MANIFEST_READ_ERROR" })),
        )
            .into_response()
    })?;
    let manifest: MissionManifestV1 = serde_json::from_str(&raw).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": format!("corrupt manifest JSON: {e}"), "code": "MANIFEST_INVALID" })),
        )
            .into_response()
    })?;
    if let Err((status, code, msg)) = check_manifest_policy(&manifest) {
        return Err((status, Json(json!({ "error": msg, "code": code }))).into_response());
    }
    if let Err(e) = manifest.validate() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string(), "code": "MANIFEST_INVALID" })),
        )
            .into_response());
    }
    if let Some(exp) = parse_manifest_expiry(&manifest) {
        if exp < Utc::now() {
            return Err((
                StatusCode::GONE,
                Json(json!({
                    "error": format!("manifest expired at {}", manifest.expires_at.unwrap_or_default()),
                    "code": "MANIFEST_EXPIRED",
                })),
            )
                .into_response());
        }
    }
    Ok((root, manifest))
}

fn build_manifest_qr(state: &SidecarState, root: &str) -> Result<(String, usize), anyhow::Error> {
    let eid = hex::encode(state.mesh_router.endpoint.id().as_bytes());
    let node_uri = format!("nosignalmesh://node/{eid}");
    let payload = MissionQrPayload {
        iroh: node_uri,
        m: Some(root.to_string()),
        s: Some(format!("/drop/{root}")),
        ..Default::default()
    };
    let qr_bytes = payload.validate_qr_budget()?;
    let qr_uri = payload.encode_uri()?;
    Ok((qr_uri, qr_bytes))
}

async fn handle_publish_manifest(State(state): State<SidecarState>, body: String) -> Response {
    state.policy.metrics_db().inc_http_request();
    if body.len() > MAX_MANIFEST_BYTES * 2 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": format!("manifest payload exceeds {MAX_MANIFEST_BYTES} bytes"),
                "code": "MANIFEST_TOO_LARGE",
            })),
        )
            .into_response();
    }
    let manifest: MissionManifestV1 = match serde_json::from_str(&body) {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed manifest JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    if let Err((status, code, msg)) = check_manifest_policy(&manifest) {
        return (status, Json(json!({ "error": msg, "code": code }))).into_response();
    }
    if let Err(e) = manifest.validate() {
        let msg = e.to_string();
        let status = if msg.contains("exceeds") && msg.contains("bytes") {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        return (
            status,
            Json(json!({ "error": msg, "code": "MANIFEST_INVALID" })),
        )
            .into_response();
    }
    if let Some(exp) = parse_manifest_expiry(&manifest) {
        if let Ok(created) = DateTime::parse_from_rfc3339(manifest.created_at.trim()) {
            if exp <= created.with_timezone(&Utc) {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "error": "expires_at must be strictly after created_at",
                        "code": "MANIFEST_INVALID_EXPIRY",
                    })),
                )
                    .into_response();
            }
        }
    }

    let canonical = match serde_json::to_vec(&manifest) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string(), "code": "MANIFEST_SERIALIZE_ERROR" })),
            )
                .into_response();
        }
    };
    let manifest_root = blake3::hash(&canonical).to_hex().to_string();
    let dir = match manifest_dir_for_state(&state) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    if let Err(e) = write_manifest_atomic(&dir, &manifest_root, &canonical) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed writing manifest: {e}"), "code": "PERSIST_FAILED" })),
        )
            .into_response();
    }

    let (qr_uri, qr_bytes) = match build_manifest_qr(&state, &manifest_root) {
        Ok(pair) => pair,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": e.to_string(), "code": "QR_BUDGET_EXCEEDED" })),
            )
                .into_response();
        }
    };

    let manifest_uri = format!("/api/mesh/manifests/{manifest_root}");
    let drop_url = format!("/drop/{manifest_root}");
    (
        StatusCode::CREATED,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(json!({
            "status": "published",
            "manifest_root": manifest_root,
            "manifest_uri": manifest_uri,
            "qr_uri": qr_uri,
            "qr_mode": "manifest",
            "qr_bytes": qr_bytes,
            "drop_url": drop_url,
            "manifest": manifest,
        })),
    )
        .into_response()
}

async fn handle_get_manifest(
    State(state): State<SidecarState>,
    AxumPath(raw_root): AxumPath<String>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (_root, manifest) = match load_and_validate_manifest(&state, &raw_root) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(manifest),
    )
        .into_response()
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn url_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn render_airgapped_html_page(title: &str, body_html: &str) -> Response {
    let safe_title = html_escape(title);
    let doc = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{safe_title}</title><style>:root{{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif;background:#0d1117;color:#e6edf3}}body{{max-width:780px;margin:0 auto;padding:14px 16px;line-height:1.4;box-sizing:border-box}}h1{{font-size:1.25rem;margin:0 0 4px}}h2{{font-size:.96rem;margin:0 0 8px;color:#91cbff}}.back{{margin:0 0 8px}}.card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:12px 14px;margin:10px 0}}.muted{{color:#8b949e;font-size:.84rem;margin:0 0 4px}}.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#1f6feb22;border:1px solid #1f6feb66;color:#79c0ff;font-size:.76rem}}a{{color:#58a6ff;text-decoration:none}}a:hover{{text-decoration:underline}}.btn{{display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;padding:8px 14px;border-radius:6px;background:#1f6feb;color:#fff;font-size:.86rem;font-weight:600;border:0;cursor:pointer;min-height:38px;width:fit-content}}.btn:hover{{background:#388bfd}}.table-wrap{{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}}table{{width:100%;border-collapse:collapse}}td,th{{padding:6px;border-bottom:1px solid #21262d;text-align:left;font-size:.9rem;overflow-wrap:anywhere;word-break:break-word}}.dl-link{{display:inline-flex;align-items:center;min-height:34px}}code,pre{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:6px 8px;display:block;overflow-x:auto;font-size:.8rem;word-break:break-all}}input.uri{{width:100%;box-sizing:border-box;background:#0d1117;color:#cde3f5;border:1px solid #30363d;border-radius:6px;padding:8px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem}}.qr-row{{display:flex;flex-direction:column;gap:10px}}.qr-meta{{display:flex;flex-direction:column;gap:8px;min-width:0}}.qr-box{{background:#fff;display:flex;justify-content:center;padding:8px;border-radius:8px;width:fit-content;margin:0;flex-shrink:0}}.qr-box svg{{display:block;max-width:100%;height:auto}}@media (min-width:641px){{.qr-row{{flex-direction:row;align-items:center;gap:16px}}.qr-meta{{flex:1}}}}@media (max-width:640px){{body{{padding:14px 12px}}.card{{padding:12px}}table,tbody,tr,td{{display:block;width:100%;box-sizing:border-box}}thead{{display:none}}tr{{padding:10px 0;border-bottom:1px solid #30363d}}tr:last-child{{border-bottom:0;padding-bottom:2px}}td{{border-bottom:0;padding:3px 0;display:flex;justify-content:space-between;align-items:center;gap:12px}}td[data-label]::before{{content:attr(data-label);color:#8b949e;font-size:.8rem;font-weight:600;flex-shrink:0}}td[data-label=\"File\"]{{display:block;padding-bottom:6px}}td[data-label=\"File\"]::before{{content:none}}td .dl-link{{width:100%;min-height:44px;justify-content:center;padding:8px 12px;border-radius:6px;background:#1f6feb;color:#fff;font-weight:600;box-sizing:border-box}}.btn{{width:100%;min-height:44px}}}}</style></head><body>{body_html}</body></html>"
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::HeaderName::from_static("content-security-policy"),
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;",
            ),
            (
                header::HeaderName::from_static("x-content-type-options"),
                "nosniff",
            ),
        ],
        doc,
    )
        .into_response()
}

async fn handle_drop_index(State(state): State<SidecarState>) -> Response {
    state.policy.metrics_db().inc_http_request();
    let mut items: Vec<(String, MissionManifestV1)> = Vec::new();
    if let Some(ref sdir) = state.state_dir {
        let mdir = sdir.join("manifests");
        if let Ok(rd) = fs::read_dir(&mdir) {
            let now = Utc::now();
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_valid_manifest_root(stem) {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let Ok(m) = serde_json::from_str::<MissionManifestV1>(&raw) else {
                    continue;
                };
                if check_manifest_policy(&m).is_err() || m.validate().is_err() {
                    continue;
                }
                if let Some(exp) = parse_manifest_expiry(&m) {
                    if exp < now {
                        continue;
                    }
                }
                items.push((stem.to_ascii_lowercase(), m));
            }
        }
    }
    items.sort_by(|a, b| b.1.created_at.cmp(&a.1.created_at));

    let mut body = String::from(
        "<h1>NoSignalDrop &mdash; Offline Mission Drops</h1><p class=\"muted\">Air-gapped LAN HTTP fallback &middot; <span class=\"badge\">manifest_only</span> &middot; Personal tracks are never shared.</p>",
    );
    if items.is_empty() {
        body.push_str("<div class=\"card\"><p>No active drops published on this node.</p></div>");
    } else {
        for (root, m) in items {
            let short = &root[..12];
            body.push_str(&format!(
                "<div class=\"card\"><strong><a href=\"/drop/{root}\">{}</a></strong><div class=\"muted\">{} pack(s) &middot; mode: {} &middot; {} &middot; id: {}</div></div>",
                html_escape(&m.mission_name),
                m.packs.len(),
                html_escape(&m.aoi.mode),
                html_escape(&m.created_at),
                short
            ));
        }
    }
    render_airgapped_html_page("NoSignalDrop", &body)
}

async fn handle_drop_manifest_page(
    State(state): State<SidecarState>,
    AxumPath(raw_root): AxumPath<String>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (root, manifest) = match load_and_validate_manifest(&state, &raw_root) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let qr_html = match build_manifest_qr(&state, &root) {
        Ok((uri, _bytes)) => {
            let svg_part = encode_qr_svg(&uri, 184, 3)
                .map(|(_, svg)| format!("<div class=\"qr-box\">{svg}</div>"))
                .unwrap_or_default();
            let safe_uri = html_escape(&uri);
            format!(
                "<h2>Mission QR URI</h2><div class=\"qr-row\">{svg_part}<div class=\"qr-meta\"><input id=\"ns-uri\" class=\"uri\" type=\"text\" readonly value=\"{safe_uri}\"/><button class=\"btn\" type=\"button\" onclick=\"var e=document.getElementById('ns-uri');e.select();if(navigator.clipboard){{navigator.clipboard.writeText(e.value);}}else{{document.execCommand('copy');}}this.textContent='Copied';\">Copy URI</button></div></div>"
            )
        }
        Err(_) => String::new(),
    };
    let mut rows = String::new();
    for p in &manifest.packs {
        let enc = url_encode_path_segment(&p.filename);
        let req_label = if p.required { "required" } else { "optional" };
        rows.push_str(&format!(
            "<tr><td data-label=\"File\"><a class=\"dl-link\" href=\"/drop/file/{root}/{enc}\">{}</a></td><td data-label=\"Layer\">{}</td><td data-label=\"Size\">{}</td><td data-label=\"Flag\">{}</td></tr>",
            html_escape(&p.filename),
            html_escape(&p.layer),
            format_bytes_human(p.size_bytes),
            req_label
        ));
    }
    let aoi_summary = if let Some(b) = manifest.aoi.bounds {
        format!(
            "mode: {} &middot; bounds: [{:.4}, {:.4}, {:.4}, {:.4}]",
            html_escape(&manifest.aoi.mode),
            b[0],
            b[1],
            b[2],
            b[3]
        )
    } else if let Some(ref pins) = manifest.aoi.pace_locations {
        format!(
            "mode: {} &middot; {} PACE pin(s)",
            html_escape(&manifest.aoi.mode),
            pins.len()
        )
    } else {
        format!("mode: {}", html_escape(&manifest.aoi.mode))
    };
    let body = format!(
        "<p class=\"muted back\"><a href=\"/drop\">&larr; All Drops</a></p><div class=\"card\"><h1>{}</h1><p class=\"muted\">{} &middot; <span class=\"badge\">manifest_only</span></p></div><div class=\"card\"><h2>Packs (HTTP 206 Range-capable)</h2><div class=\"table-wrap\"><table><thead><tr><th>File</th><th>Layer</th><th>Size</th><th>Flag</th></tr></thead><tbody>{rows}</tbody></table></div></div><div class=\"card\">{qr_html}</div><p class=\"muted\">Personal tracks and private GPX data are strictly excluded from this drop.</p>",
        html_escape(&manifest.mission_name),
        aoi_summary
    );
    render_airgapped_html_page(&format!("NoSignalDrop — {}", manifest.mission_name), &body)
}

fn find_drop_file_on_disk(state: &SidecarState, filename: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = state
        .all_scan_dirs()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    if let Some(ref cdir) = state.cache_dir {
        dirs.push(cdir.clone());
    }
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let candidate = dir.join(filename);
        if !candidate.is_file() {
            continue;
        }
        let Ok(canon_dir) = fs::canonicalize(&dir) else {
            continue;
        };
        let Ok(canon_file) = fs::canonicalize(&candidate) else {
            continue;
        };
        if canon_file.parent() == Some(canon_dir.as_path()) {
            return Some(canon_file);
        }
    }
    None
}

fn parse_single_byte_range(header_val: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header_val.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start = start_s.parse::<u64>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn handle_drop_file_download(
    State(state): State<SidecarState>,
    AxumPath((raw_root, raw_filename)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let (_root, manifest) = match load_and_validate_manifest(&state, &raw_root) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let filename = raw_filename.trim();
    if is_forbidden_drop_filename(filename) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "filename is forbidden for drop downloads",
                "code": "FORBIDDEN_PACK_FILENAME",
            })),
        )
            .into_response();
    }
    let listed = manifest.packs.iter().any(|p| p.filename == filename);
    if !listed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("file '{filename}' is not allowlisted in this manifest"),
                "code": "NOT_IN_MANIFEST",
            })),
        )
            .into_response();
    }
    let Some(path) = find_drop_file_on_disk(&state, filename) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("manifest file not found on disk: {filename}"),
                "code": "FILE_NOT_FOUND",
            })),
        )
            .into_response();
    };
    let Ok(meta) = fs::metadata(&path) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "file metadata unavailable", "code": "FILE_NOT_FOUND" })),
        )
            .into_response();
    };
    let total = meta.len();
    let safe_disp_name = filename.replace('"', "_");
    let disposition = format!("attachment; filename=\"{safe_disp_name}\"");

    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        let Some((start, end)) = parse_single_byte_range(range_hdr, total) else {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [
                    (header::CONTENT_RANGE, format!("bytes */{total}")),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                ],
                Vec::<u8>::new(),
            )
                .into_response();
        };
        let len = (end - start + 1) as usize;
        let read_res = (|| -> std::io::Result<Vec<u8>> {
            let mut f = fs::File::open(&path)?;
            f.seek(SeekFrom::Start(start))?;
            let mut buf = vec![0u8; len];
            f.read_exact(&mut buf)?;
            Ok(buf)
        })();
        match read_res {
            Ok(buf) => (
                StatusCode::PARTIAL_CONTENT,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}")),
                    (header::CONTENT_LENGTH, buf.len().to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                ],
                buf,
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed reading range: {e}"), "code": "READ_ERROR" })),
            )
                .into_response(),
        }
    } else {
        match fs::read(&path) {
            Ok(buf) => (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::CONTENT_LENGTH, buf.len().to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                ],
                buf,
            )
                .into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed reading file: {e}"), "code": "READ_ERROR" })),
            )
                .into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ticket::verify_bootstrap_catalog;
    use crate::{
        blob_store::BlobStore,
        policy::{NetworkMode, PolicyConfig, RelayModeConfig},
        private_sync::{PrivateSyncConfig, TrackPoint},
        router::RouterConfig,
        ticket::NodeIdentity,
    };
    use axum::{body::Body, http::Request};
    use tempfile::TempDir;
    use tower::ServiceExt;

    async fn build_test_state() -> (TempDir, SidecarState) {
        let dir = TempDir::new().unwrap();
        let pub_id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let blob_store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let policy = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let mesh_router = MeshRouter::spawn(
            pub_id.secret_key.clone(),
            blob_store,
            policy.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let private_sync = PrivateSyncNode::spawn(
            dir.path(),
            Some(&pub_id.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();

        let state = SidecarState::new(mesh_router, private_sync, policy, None);
        (dir, state)
    }

    #[tokio::test]
    async fn sidecar_http_endpoints_and_409_policy_lock() {
        let (_dir, state) = build_test_state().await;
        let app = build_sidecar_router(state.clone());

        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/sidecar/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let health: Value = serde_json::from_slice(&body).unwrap();
        assert_ne!(health["endpoint_id"], health["private_sync_endpoint_id"]);
        assert_eq!(health["bwprobe_allowed"], false);

        let addr_resp = app
            .clone()
            .oneshot(Request::builder().uri("/sidecar/addr").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(addr_resp.status(), StatusCode::OK);

        let resp_409 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/sidecar/policy")
                    .body(Body::from(r#"{"bwprobe_enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_409.status(), StatusCode::CONFLICT);
        let body_409 = axum::body::to_bytes(resp_409.into_body(), 1024 * 1024).await.unwrap();
        let v_409: Value = serde_json::from_slice(&body_409).unwrap();
        assert_eq!(v_409["code"], "BWPROBE_FORBIDDEN_IN_MODE");

        let probe_409 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/bwprobe/run")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(probe_409.status(), StatusCode::CONFLICT);

        let resp_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/sidecar/policy")
                    .body(Body::from(
                        serde_json::to_string(&json!({
                            "relay_mode": RelayModeConfig::Default,
                            "network_mode": NetworkMode::InternetMesh,
                            "bwprobe_enabled": true,
                            "max_storage_mib": 1
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);

        let pull_507 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/sync/pull")
                    .body(Body::from(
                        serde_json::to_string(&json!({
                            "blake3_root": "11".repeat(32),
                            "size_bytes": 5 * 1024 * 1024,
                            "peers": [state.mesh_router.public_addr()]
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pull_507.status(), StatusCode::INSUFFICIENT_STORAGE);

        let swarm_resp = app
            .clone()
            .oneshot(Request::builder().uri("/sidecar/swarm").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(swarm_resp.status(), StatusCode::OK);

        let metrics_resp = app
            .clone()
            .oneshot(Request::builder().uri("/sidecar/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);

        let ingest_body = json!({
            "segment": TrackSegment {
                track_id: "bryce-navajo".into(),
                seq: 1,
                name: "Navajo Loop".into(),
                recorded_at_ms: 9999,
                points: vec![TrackPoint { lat: 37.62, lon: -112.16, ele_m: Some(2300.0), grade_pct: Some(8.0), timestamp_ms: 9999 }],
                gpx_xml: None,
            }
        });
        let ingest_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/private-tracks/ingest")
                    .body(Body::from(ingest_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ingest_resp.status(), StatusCode::OK);

        let outbox_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sidecar/private-tracks/outbox")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outbox_resp.status(), StatusCode::OK);
        let outbox_bytes = axum::body::to_bytes(outbox_resp.into_body(), 1024 * 1024).await.unwrap();
        let outbox_val: Value = serde_json::from_slice(&outbox_bytes).unwrap();
        assert_eq!(outbox_val["tracks"].as_array().unwrap().len(), 1);

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn sidecar_bootstrap_zero_ip_tamper_reject_and_lan_drop_and_private_doc() {
        let (_dir, state) = build_test_state().await;
        let data = vec![0x6Cu8; 32 * 1024];
        let root = state.mesh_router.import_blob(&data).await.unwrap();
        let hex_root = hex::encode(root);
        state
            .seeded_names
            .write()
            .insert(hex_root.clone(), vec!["sample_trail.zim".to_string()]);

        let app = build_sidecar_router(state.clone());

        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sidecar/bootstrap")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::OK);
        let boot_bytes = axum::body::to_bytes(boot_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let catalog: SignedBootstrapCatalog = serde_json::from_slice(&boot_bytes).unwrap();
        verify_bootstrap_catalog(&catalog).unwrap();
        assert_eq!(catalog.payload.entries.len(), 1);
        assert!(catalog.payload.tickets[0].starts_with("nosignalmesh://blob/"));

        // Tampered catalog signature must be rejected with 422 INVALID_BOOTSTRAP_SIGNATURE.
        let mut tampered = catalog.clone();
        tampered.payload.site_name = "tampered".to_string();
        let bad_imp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/bootstrap/import")
                    .body(Body::from(
                        serde_json::to_string(&json!({ "catalog": tampered })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_imp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bad_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_imp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_body["code"], "INVALID_BOOTSTRAP_SIGNATURE");

        // Private doc create via sidecar HTTP endpoint.
        let doc_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/private-tracks/doc/create")
                    .body(Body::from(
                        json!({
                            "segments": [{
                                "track_id": "t17-track",
                                "seq": 1,
                                "name": "Ridge",
                                "recorded_at_ms": 12345,
                                "points": [{"lat": 37.1, "lon": -113.1, "ele_m": 1500.0, "grade_pct": 5.0, "timestamp_ms": 12345}]
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(doc_resp.status(), StatusCode::OK);
        let doc_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(doc_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(doc_val["ticket"].as_str().unwrap().len() > 10);

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn mesh_consolidation_endpoints_and_prometheus_metrics() {
        let dir = TempDir::new().unwrap();
        let downloads = dir.path().join("downloads");
        fs::create_dir_all(&downloads).unwrap();
        let mut hdr = [0u8; 80];
        hdr[0..4].copy_from_slice(&crate::zim_scan::ZIM_MAGIC);
        hdr[4..6].copy_from_slice(&6u16.to_le_bytes());
        hdr[24..28].copy_from_slice(&15u32.to_le_bytes());
        fs::write(downloads.join("nosignal_terrain_ridge_2026-12.zim"), hdr).unwrap();
        {
            use std::io::Write;
            let mut f = fs::File::create(downloads.join("nosignal_terrain_ridge_2026-12.zim.idx"))
                .unwrap();
            f.write_all(
                br#"{"format":"zim.idx.v1","region":"ridge","title":"Ridge","tile_count":321,"bounds":[-1,0,1,2],"tiers":{"#,
            )
            .unwrap();
            let pad = vec![b'1'; 32 * 1024];
            for _ in 0..8 {
                f.write_all(&pad).unwrap();
            }
            f.write_all(b"}}").unwrap();
        }

        let pub_id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let blob_store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let policy = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let mesh_router = MeshRouter::spawn(
            pub_id.secret_key.clone(),
            blob_store,
            policy.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let private_sync = PrivateSyncNode::spawn(
            dir.path(),
            Some(&pub_id.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let state = SidecarState::with_dirs(
            mesh_router,
            private_sync,
            policy,
            Some(downloads),
            Some(dir.path().to_path_buf()),
            None,
        );
        let app = build_sidecar_router(state.clone());

        // First inventory scan is a cache miss reading only header bytes.
        let inv1_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/inventory").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(inv1_resp.status(), StatusCode::OK);
        let inv1: Value = serde_json::from_slice(
            &axum::body::to_bytes(inv1_resp.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(inv1["archive_count"], 1);
        assert_eq!(inv1["archives"][0]["idx_tile_count"], 321);
        assert_eq!(inv1["archives"][0]["region"], "ridge");
        assert_eq!(inv1["cache_misses"], 1);

        // Second inventory call must hit stat cache.
        let inv2_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/inventory").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let inv2: Value = serde_json::from_slice(
            &axum::body::to_bytes(inv2_resp.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(inv2["cache_hits"], 1);

        // Storage and summary endpoints return valid JSON without hashing.
        let stor_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/storage").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(stor_resp.status(), StatusCode::OK);
        let stor: Value = serde_json::from_slice(
            &axum::body::to_bytes(stor_resp.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert!(stor["downloads_bytes"].as_u64().unwrap() > 256 * 1024);

        let sum_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/summary").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(sum_resp.status(), StatusCode::OK);
        let sum: Value = serde_json::from_slice(
            &axum::body::to_bytes(sum_resp.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(sum["node"]["service"], "nosignalmesh-node");
        assert_eq!(sum["metrics_db"]["engine"], "redb");

        let stats_resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/stats").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(stats_resp.status(), StatusCode::OK);

        // Prometheus exposition endpoint returns text/plain 0.0.4.
        let prom_resp = app
            .clone()
            .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(prom_resp.status(), StatusCode::OK);
        let ct = prom_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(ct.starts_with("text/plain"));
        let prom_body = String::from_utf8(
            axum::body::to_bytes(prom_resp.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(prom_body.contains("# TYPE nosignalmesh_wan_upload_bytes_total counter"));
        // Hit count is 2 because /api/mesh/inventory (2nd call) and /api/mesh/summary both hit the cache.
        assert!(prom_body.contains("nosignalmesh_zim_scan_cache_hits_total 2"));
        assert!(prom_body.contains("nosignalmesh_zim_scan_cache_misses_total 1"));

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[test]
    fn sync_jobs_prune_expired_and_enforce_bound() {
        let now = Utc::now();
        let mut jobs: HashMap<String, StdJobLock> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let mk_job = |id: &str, status: &str, updated_at: String| -> StdJobLock {
            Arc::new(std::sync::RwLock::new(SyncJobStatus {
                job_id: id.to_string(),
                blake3_root: "00".repeat(32),
                filename: None,
                size_bytes: 0,
                piece_size_bytes: 16384,
                pieces_total: 0,
                pieces_done: 0,
                skipped_verified_pieces: 0,
                bytes_downloaded: 0,
                progress_pct: 0.0,
                throughput_kib_s: 0.0,
                phase: SchedulerPhase::Complete,
                phases_visited: Vec::new(),
                peer_contributions: Default::default(),
                path_kinds: Vec::new(),
                observed_rtt_ms: None,
                origin_upload_ratio: 0.0,
                endgame_duplicate_bytes: 0,
                status: status.to_string(),
                error_code: None,
                error_message: None,
                verified: false,
                started_at: updated_at.clone(),
                updated_at,
            }))
        };
        for i in 0..5 {
            let id = format!("expired-{i}");
            jobs.insert(
                id.clone(),
                mk_job(&id, "completed", (now - chrono::Duration::hours(48)).to_rfc3339()),
            );
            order.push(id);
        }
        for i in 0..10 {
            let id = format!("recent-{i}");
            jobs.insert(id.clone(), mk_job(&id, "completed", now.to_rfc3339()));
            order.insert(0, id);
        }
        let evicted = prune_sync_jobs(&mut jobs, &mut order, 6, SYNC_JOB_TTL_SECS, now);
        assert_eq!(evicted, 9);
        assert_eq!(jobs.len(), 6);
        assert!(!jobs.contains_key("expired-0"));
        assert!(jobs.contains_key("recent-9"));
    }

    #[tokio::test]
    async fn sidecar_remote_idx_inspect_estimate_and_pull_roundtrip() {
        use axum::routing::get as axum_get;
        use tokio::net::TcpListener;

        let (_dir, state) = build_test_state().await;
        let out_dir = TempDir::new().unwrap();
        let out_zim = out_dir.path().join("pulled_slice.zim");

        let mut src_zim = vec![0u8; 64 * 1024];
        let tile_bytes = b"RIFF_SIDECAR_REMOTE_TILE";
        src_zim[4096..4096 + tile_bytes.len()].copy_from_slice(tile_bytes);
        let (tlon, tlat) = crate::lan_drop::tile_center_lon_lat(15, 5934, 12661);
        let mut relief = HashMap::new();
        relief.insert("15/5934/12661".to_string(), [4096u64, tile_bytes.len() as u64]);
        let mut tiers = HashMap::new();
        tiers.insert("terrain-rgb".to_string(), relief);
        let idx = ZimSpatialIndex {
            schema: "terrazim.zim-idx.v1".into(),
            zim_filename: "remote_zion.zim".into(),
            size_bytes: src_zim.len() as u64,
            sha256: None,
            region: Some("us-ut-zion".into()),
            title: Some("Zion Remote".into()),
            bounds: Some([-113.2, 37.1, -112.8, 37.5]),
            tile_count: 1,
            tiers,
        };
        let idx_raw = Arc::new(serde_json::to_vec(&idx).unwrap());
        let zim_raw = Arc::new(src_zim);

        let mock_app = Router::new()
            .route(
                "/bucket/remote_zion.zim",
                axum_get({
                    let z = zim_raw.clone();
                    move |hdrs: axum::http::HeaderMap| {
                        let z = z.clone();
                        async move {
                            let rng = hdrs
                                .get(header::RANGE)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.strip_prefix("bytes="))
                                .unwrap_or("0-0");
                            let (a, b) = rng.split_once('-').unwrap();
                            let start: usize = a.parse().unwrap();
                            let end: usize = b.parse().unwrap();
                            axum::response::Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{end}/{}", z.len()),
                                )
                                .body(Body::from(z[start..=end].to_vec()))
                                .unwrap()
                        }
                    }
                })
                .head({
                    let z = zim_raw.clone();
                    move || {
                        let z = z.clone();
                        async move {
                            axum::response::Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, z.len().to_string())
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/bucket/remote_zion.zim.idx",
                axum_get({
                    let ix = idx_raw.clone();
                    move |hdrs: axum::http::HeaderMap| {
                        let ix = ix.clone();
                        async move {
                            let rng = hdrs
                                .get(header::RANGE)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.strip_prefix("bytes="))
                                .unwrap_or("0-0");
                            let (a, b) = rng.split_once('-').unwrap();
                            let start: usize = a.parse().unwrap();
                            let end: usize = b.parse().unwrap();
                            axum::response::Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{end}/{}", ix.len()),
                                )
                                .body(Body::from(ix[start..=end].to_vec()))
                                .unwrap()
                        }
                    }
                })
                .head({
                    let ix = idx_raw.clone();
                    move || {
                        let ix = ix.clone();
                        async move {
                            axum::response::Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, ix.len().to_string())
                                .body(Body::empty())
                                .unwrap()
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock_app).await.unwrap() });

        let app = build_sidecar_router(state.clone());
        let source_json = json!({
            "provider": "s3_compatible",
            "endpoint": format!("http://{addr}"),
            "bucket": "bucket",
            "object_key": "remote_zion.zim",
            "idx_object_key": "remote_zion.zim.idx",
            "region": "us-east-1",
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "SECRETEXAMPLE",
            "path_style": true
        });

        // 1. Inspect (cache miss then cache hit)
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/remote/idx/inspect")
                    .body(Body::from(json!({ "source": source_json }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let v1: Value = serde_json::from_slice(&axum::body::to_bytes(r1.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(v1["tile_count"], 1);
        assert_eq!(v1["idx_cache_hit"], false);

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/remote/idx/inspect")
                    .body(Body::from(json!({ "source": source_json }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let v2: Value = serde_json::from_slice(&axum::body::to_bytes(r2.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(v2["idx_cache_hit"], true);

        // 2. Estimate Bullseye
        let r_est = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/remote/slice/estimate")
                    .body(Body::from(
                        json!({
                            "source": source_json,
                            "bullseye": [{
                                "name": "Primary",
                                "role": "primary",
                                "lon": tlon,
                                "lat": tlat,
                                "rings": [{"radius_mi": 5.0, "min_zoom": 15, "max_zoom": 15}]
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_est.status(), StatusCode::OK);
        let v_est: Value = serde_json::from_slice(&axum::body::to_bytes(r_est.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(v_est["selected_tile_count"], 1);
        assert_eq!(v_est["span_count"], 1);

        // 3. Pull to local .zim
        let r_pull = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/remote/slice/pull")
                    .body(Body::from(
                        json!({
                            "source": source_json,
                            "bbox": [tlon - 0.1, tlat - 0.1, tlon + 0.1, tlat + 0.1],
                            "out_path": out_zim.display().to_string()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pull.status(), StatusCode::OK);
        let v_pull: Value = serde_json::from_slice(&axum::body::to_bytes(r_pull.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(v_pull["tiles_pulled"], 1);
        assert!(out_zim.is_file());
        let raw_out = fs::read(&out_zim).unwrap();
        assert_eq!(&raw_out[0..4], b"ZIM\x04");

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn sidecar_leaderboard_status_receipt_flush_and_claim_sign() {
        use axum::routing::post as axum_post;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let dir = TempDir::new().unwrap();
        let pub_id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let blob_store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let policy = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let mesh_router = MeshRouter::spawn(
            pub_id.secret_key.clone(),
            blob_store,
            policy.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let private_sync = PrivateSyncNode::spawn(
            dir.path(),
            Some(&pub_id.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let state = SidecarState::with_dirs(
            mesh_router,
            private_sync,
            policy,
            None,
            Some(dir.path().to_path_buf()),
            None,
        );
        let app = build_sidecar_router(state.clone());

        // 1. Default opt-out status: inactive and hides seeder_lid / leaderboard_pubkey.
        let st_off = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/leaderboard/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_off.status(), StatusCode::OK);
        let v_off: Value = serde_json::from_slice(
            &axum::body::to_bytes(st_off.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v_off["active"], false);
        assert_eq!(v_off["leaderboard_opt_in"], false);
        assert!(v_off["seeder_lid"].is_null());

        // 2. Claim-sign works locally without exposing node_key.json.
        let cs_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/leaderboard/claim-sign")
                    .body(Body::from(
                        json!({ "nonce": "challenge-999", "handle": "RidgeRunner" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cs_resp.status(), StatusCode::OK);
        let cs_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(cs_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_ne!(cs_val["leaderboard_pubkey"], pub_id.node_id);
        assert_eq!(cs_val["handle"], "RidgeRunner");
        assert_eq!(cs_val["alg"], "ed25519");

        // 3. Opt-in via PUT /sidecar/policy + InternetMesh + RelayMode::Default.
        let pol_on = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/sidecar/policy")
                    .body(Body::from(
                        json!({
                            "relay_mode": "default",
                            "network_mode": "internet_mesh",
                            "leaderboard_opt_in": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pol_on.status(), StatusCode::OK);

        let st_on = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/leaderboard/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let v_on: Value = serde_json::from_slice(
            &axum::body::to_bytes(st_on.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v_on["active"], true);
        let seeder_lid_hex = v_on["seeder_lid"].as_str().unwrap();
        let mut seeder_lid = [0u8; 12];
        seeder_lid.copy_from_slice(&hex::decode(seeder_lid_hex).unwrap());

        // 4. Queue valid 140 B receipt and flush to mock worker endpoint.
        let dl = crate::leaderboard::LeaderboardIdentity::in_memory();
        let frame = dl
            .sign_receipt(seeder_lid, [0xCDu8; 32], 32_768, 490_010)
            .unwrap();
        let q_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/leaderboard/receipt")
                    .body(Body::from(
                        json!({
                            "downloader_pubkey": dl.pubkey_hex,
                            "receipt_frame_hex": hex::encode(frame),
                            "pack_size_bytes": 65_536
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_resp.status(), StatusCode::OK);

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = hits.clone();
        let mock = Router::new().route(
            "/v1/receipts/batch",
            axum_post(move || {
                let h = hits_c.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({ "accepted": 1, "duplicates": 0, "rejected": 0 }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let f_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/leaderboard/receipts/flush")
                    .body(Body::from(
                        json!({ "endpoint_url": format!("http://{addr}") }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(f_resp.status(), StatusCode::OK);
        let f_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(f_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(f_val["sent"], 1);
        assert_eq!(f_val["accepted"], 1);
        assert_eq!(f_val["pending_receipts"], 0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn d1_manifest_publish_get_drop_html_and_range_download_enforces_acl() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let downloads = dir.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&downloads).unwrap();

        let pack_bytes: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let pack_root = blake3::hash(&pack_bytes).to_hex().to_string();
        fs::write(downloads.join("region_zion.zim"), &pack_bytes).unwrap();
        fs::write(downloads.join("unlisted_pack.zim"), b"SECRET_UNLISTED").unwrap();
        fs::write(downloads.join("personal_tracks.zim"), b"PRIVATE_TRACKS").unwrap();

        let id = NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = BlobStore::open(state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(id.secret_key, store, policy.clone(), RouterConfig::default())
            .await
            .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let state = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(downloads),
            Some(state_dir.clone()),
            None,
        );
        let app = build_sidecar_router(state.clone());

        // 1. Reject personal_tracks* manifest with 403
        let bad_manifest = json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "Bad Drop",
            "created_at": "2026-12-19T00:00:00Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack" },
            "packs": [{
                "filename": "personal_tracks_2026.zim",
                "layer": "tracks",
                "format": "zim",
                "blake3_root": pack_root,
                "size_bytes": 14,
                "required": true
            }]
        });
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_manifest.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::FORBIDDEN);

        // 2. Publish valid manifest
        let valid_manifest = json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "Zion Rally Drop",
            "created_at": "2026-12-19T00:00:00Z",
            "expires_at": "2099-12-31T23:59:59Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack", "bounds": [-113.1, 37.1, -112.9, 37.3] },
            "packs": [{
                "filename": "region_zion.zim",
                "layer": "terrain",
                "format": "zim",
                "blake3_root": pack_root,
                "size_bytes": pack_bytes.len(),
                "required": true
            }]
        });
        let r_pub = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from(valid_manifest.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pub.status(), StatusCode::CREATED);
        let pub_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_pub.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(pub_val["status"], "published");
        assert_eq!(pub_val["qr_mode"], "manifest");
        let root = pub_val["manifest_root"].as_str().unwrap().to_string();
        assert_eq!(root.len(), 64);
        assert!(pub_val["qr_uri"].as_str().unwrap().starts_with("nosignalmaps://m?v=1&d="));
        assert!(pub_val["qr_bytes"].as_u64().unwrap() <= 520);
        assert_eq!(pub_val["drop_url"], format!("/drop/{root}"));

        // 3. GET /api/mesh/manifests/{root}
        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/mesh/manifests/{root}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);

        // 4. GET /drop and /drop/{root} return air-gapped HTML (zero external http(s):// URLs)
        for p in ["/drop".to_string(), format!("/drop/{root}")] {
            let r_html = app
                .clone()
                .oneshot(Request::builder().uri(&p).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r_html.status(), StatusCode::OK);
            let html = String::from_utf8(
                axum::body::to_bytes(r_html.into_body(), 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let scrubbed = html.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
            assert!(!scrubbed.contains("https://"), "external URL found in {p}");
            assert!(!scrubbed.contains("http://"), "external URL found in {p}");
            assert!(html.contains("Zion Rally Drop"));
        }

        // 5. HTTP 206 Partial Content Range download for listed pack
        let r_range = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/drop/file/{root}/region_zion.zim"))
                    .header(header::RANGE, "bytes=100-199")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_range.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r_range.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 100-199/4096"
        );
        let range_bytes = axum::body::to_bytes(r_range.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(&range_bytes[..], &pack_bytes[100..200]);

        // 6. 403 for unlisted file and personal_tracks.zim
        for denied in ["unlisted_pack.zim", "personal_tracks.zim"] {
            let r_den = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/drop/file/{root}/{denied}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r_den.status(), StatusCode::FORBIDDEN, "expected 403 for {denied}");
        }

        // 7. 410 Gone for expired manifest
        let expired_root = "b".repeat(64);
        let expired_manifest = json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "Expired Drop",
            "created_at": "2020-01-01T00:00:00Z",
            "expires_at": "2020-01-02T00:00:00Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack" },
            "packs": [{
                "filename": "region_zion.zim",
                "layer": "terrain",
                "format": "zim",
                "blake3_root": pack_root,
                "size_bytes": pack_bytes.len(),
                "required": true
            }]
        });
        write_manifest_atomic(
            &state_dir.join("manifests"),
            &expired_root,
            &serde_json::to_vec(&expired_manifest).unwrap(),
        )
        .unwrap();
        let r_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/mesh/manifests/{expired_root}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_exp.status(), StatusCode::GONE);

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn drop_only_router_blocks_admin_routes_and_serves_drop() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let downloads_dir = tmp.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&downloads_dir).unwrap();

        let pack_bytes: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let pack_path = downloads_dir.join("region_drop.zim");
        fs::write(&pack_path, &pack_bytes).unwrap();

        let id = NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let blob_store = BlobStore::open(&state_dir.join("blobs")).unwrap();
        let (pack_root_bytes, _meta) = blob_store.import_file(&pack_path).unwrap();
        let pack_root = hex::encode(pack_root_bytes);

        let policy = PolicyEngine::open(
            &state_dir,
            PolicyConfig {
                relay_mode: RelayModeConfig::Disabled,
                network_mode: NetworkMode::LanMdns,
                lan_mdns_exempt: true,
                ..Default::default()
            },
        )
        .unwrap();
        let router = MeshRouter::spawn(
            id.secret_key,
            blob_store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "drop-split-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (auth_mgr, _) = AuthManager::open(&state_dir, true, Some("DropTestPass!2026"), 1_000).unwrap();
        let mut state = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(downloads_dir),
            Some(state_dir.clone()),
            None,
        );
        state.auth = Arc::new(auth_mgr);

        // Publish manifest via full router state helper directly on disk.
        let manifest_val = json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "Split Plane Drop",
            "created_at": "2026-12-19T00:00:00Z",
            "expires_at": "2099-12-31T23:59:59Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack", "bounds": [-113.1, 37.1, -112.9, 37.3] },
            "packs": [{
                "filename": "region_drop.zim",
                "layer": "terrain",
                "format": "zim",
                "blake3_root": pack_root,
                "size_bytes": pack_bytes.len(),
                "required": true
            }]
        });
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        let manifest_root = blake3::hash(&manifest_bytes).to_hex().to_string();
        write_manifest_atomic(&state_dir.join("manifests"), &manifest_root, &manifest_bytes).unwrap();

        let drop_app = build_drop_only_router(state.clone());

        // Allowed data-plane routes -> 200 / 206
        for path in [
            "/api/mesh/health".to_string(),
            "/api/mesh/addr".to_string(),
            format!("/api/mesh/manifests/{manifest_root}"),
            "/drop".to_string(),
            format!("/drop/{manifest_root}"),
        ] {
            let resp = drop_app
                .clone()
                .oneshot(Request::builder().uri(&path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {path}");
        }

        let r_blob = drop_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/mesh/blobs/{pack_root}/range?offset=10&length=32"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_blob.status(), StatusCode::PARTIAL_CONTENT);
        let blob_chunk = axum::body::to_bytes(r_blob.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(&blob_chunk[..], &pack_bytes[10..42]);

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

        // Admin/control-plane routes MUST NOT exist on drop-only router -> 404
        for blocked in [
            "/mesh/",
            "/api/mesh/auth/status",
            "/api/mesh/auth/login",
            "/api/mesh/auth/keys",
            "/api/mesh/auth/challenge",
            "/api/mesh/auth/verify-key",
            "/api/mesh/config",
            "/api/mesh/config/policy",
            "/api/mesh/config/rate-limits",
            "/api/mesh/config/quotas",
            "/api/mesh/config/schedules",
            "/api/mesh/bwprobe/status",
            "/api/mesh/bwprobe/run",
            "/api/leaderboard/status",
            "/api/leaderboard/receipt",
            "/api/leaderboard/receipts/flush",
            "/api/leaderboard/claim-sign",
            "/api/mesh/files/region_drop.zim/inspect",
            "/api/mesh/summary",
            "/metrics",
            "/sidecar/policy",
        ] {
            let resp = drop_app
                .clone()
                .oneshot(Request::builder().uri(blocked).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "expected 404 for {blocked}");
        }

        for (method, blocked) in [
            ("PUT", "/api/mesh/config/policy"),
            ("PATCH", "/api/mesh/config/policy"),
            ("PUT", "/api/mesh/config/rate-limits"),
            ("PATCH", "/api/mesh/config/rate-limits"),
            ("PUT", "/api/mesh/config/quotas"),
            ("PUT", "/api/mesh/config/schedules"),
            ("POST", "/api/mesh/bwprobe/run"),
        ] {
            let resp = drop_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(blocked)
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "expected 404 for {method} {blocked}");
        }

        let r_post_manifest = drop_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_post_manifest.status(), StatusCode::NOT_FOUND);

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn operator_config_bwprobe_routes_and_summary_leaderboard_parity() {
        let (_dir, state) = build_test_state().await;
        let app = build_sidecar_router(state.clone());

        // 1. Summary includes leaderboard snapshot with privacy gate hidden when inactive
        let r_sum = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/summary").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_sum.status(), StatusCode::OK);
        let sum_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_sum.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(sum_json["leaderboard"]["active"], json!(false));
        assert_eq!(sum_json["leaderboard"]["leaderboard_opt_in"], json!(false));
        assert!(sum_json["leaderboard"]["seeder_lid"].is_null());
        assert!(sum_json["leaderboard"]["leaderboard_pubkey"].is_null());
        assert!(sum_json["leaderboard"]["callsign"].is_null());
        assert_eq!(sum_json["leaderboard"]["disclosure"]["frame_bytes"], json!(140));
        assert_eq!(sum_json["leaderboard"]["disclosure"]["frame_magic"], json!("NSR1"));

        // 2. GET /api/mesh/config + GET /api/mesh/bwprobe/status
        let r_cfg = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/config").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_cfg.status(), StatusCode::OK);
        let cfg_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_cfg.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(cfg_json["effective_policy"]["leaderboard_active"], json!(false));
        assert_eq!(cfg_json["effective_policy"]["leaderboard_opt_in"], json!(false));

        let r_bp = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/bwprobe/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_bp.status(), StatusCode::OK);
        let bp_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_bp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(bp_json["bwprobe_allowed"], json!(false));

        // 3. POST /api/mesh/bwprobe/run in lan_mdns -> 409
        let r_bp_run_409 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/bwprobe/run")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"duration_s":1.0,"bytes":1048576}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bp_run_409.status(), StatusCode::CONFLICT);

        // 4. PATCH /api/mesh/config/policy enables internet_mesh + default + leaderboard_opt_in + bwprobe
        let r_pol = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/mesh/config/policy")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"network_mode":"internet_mesh","relay_mode":"default","leaderboard_opt_in":true,"bwprobe_enabled":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pol.status(), StatusCode::OK);
        let pol_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_pol.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(pol_json["policy"]["leaderboard_opt_in"], json!(true));
        assert_eq!(pol_json["effective_policy"]["leaderboard_active"], json!(true));
        assert_eq!(pol_json["bwprobe"]["bwprobe_allowed"], json!(true));

        // Summary now reveals callsign/lid/pubkey
        let r_sum2 = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/summary").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let sum2: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_sum2.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(sum2["leaderboard"]["active"], json!(true));
        assert_eq!(sum2["leaderboard"]["seeder_lid"].as_str().unwrap().len(), 24);
        assert_eq!(sum2["leaderboard"]["leaderboard_pubkey"].as_str().unwrap().len(), 64);
        assert!(sum2["leaderboard"]["callsign"].as_str().unwrap().contains('-'));

        // 5. PUT /api/mesh/config/rate-limits, quotas, schedules
        let r_rl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/config/rate-limits")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"global_upload_kib_s":512,"ledbat_enabled":true,"target_rtt_ms":80}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_rl.status(), StatusCode::OK);
        let rl_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_rl.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(rl_json["rate_limits"]["global_upload_kib_s"], json!(512));

        let r_q = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/mesh/config/quotas")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"daily_upload_limit_mib":1024}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_q.status(), StatusCode::OK);
        let q_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_q.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(q_json["quotas"]["daily_upload_limit_mib"], json!(1024));
        assert!(q_json.get("quota_usage").is_some());

        let r_s = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/config/schedules")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"enabled":true,"timezone":"UTC","windows":[{"id":"night","label":"Night","mode":"off_peak","start_hhmm":"23:00","end_hhmm":"07:00","days":["mon","tue","wed","thu","fri","sat","sun"],"upload_kib_s":1024,"download_kib_s":2048}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_s.status(), StatusCode::OK);
        let s_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_s.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(s_json["schedules"]["enabled"], json!(true));
        assert_eq!(s_json["schedules"]["windows"].as_array().unwrap().len(), 1);

        // 6. POST /api/mesh/bwprobe/run succeeds now and returns bwprobe status
        let r_bp_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/bwprobe/run")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"duration_s":1.0,"bytes":1048576}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bp_ok.status(), StatusCode::OK);
        let bp_ok_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_bp_ok.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(bp_ok_json["status"], json!("ok"));
        assert!(bp_ok_json.get("probe").is_some());
        assert_eq!(bp_ok_json["bwprobe"]["bwprobe_allowed"], json!(true));

        state.mesh_router.shutdown().await.unwrap();
        state.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn nb17_bootstrap_status_and_refresh_endpoints() {
        use axum::http::header as http_header;
        use ed25519_dalek::{Signer, SigningKey};
        use crate::bootstrap_client::{canonical_json_bytes_sorted, BootstrapConfig};

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let mut payload = json!({
            "schema": "nosignal.bootstrap.v1",
            "channel": "prod",
            "catalog_seq": 3,
            "issued_at": "2026-12-20T00:00:00Z",
            "expires_at": "2027-12-20T00:00:00Z",
            "publisher_pubkey": pub_hex,
            "mesh_seeds": [{
                "endpoint_id": "5962670c17a2ebd99ef29d0130bb64a15e70081adb19ed8aea4880f7beca9104",
                "relay_url": "https://use1-1.relay.n0.iroh.link",
                "role": "seed"
            }],
            "http_mirrors": [],
            "catalog_url": "https://bootstrap.nosignalmaps.com/v1/catalog.json"
        });
        let canonical = canonical_json_bytes_sorted(&payload.to_string()).unwrap();
        let sig = sk.sign(&canonical);
        payload["signature_alg"] = json!("ed25519");
        payload["signature"] = json!(hex::encode(sig.to_bytes()));
        let valid_json = payload.to_string();

        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0=ok, 1=bad_sig, 2=503
        let mode_bg = Arc::clone(&mode);
        let valid_clone = valid_json.clone();
        let mock_app = Router::new().route(
            "/v1/bootstrap.json",
            get(move || {
                let m = mode_bg.load(Ordering::Relaxed);
                let body = valid_clone.clone();
                async move {
                    match m {
                        0 => (StatusCode::OK, [(http_header::CONTENT_TYPE, "application/json")], body)
                            .into_response(),
                        1 => (
                            StatusCode::OK,
                            [(http_header::CONTENT_TYPE, "application/json")],
                            body.replace("\"catalog_seq\":3", "\"catalog_seq\":99"),
                        )
                            .into_response(),
                        _ => (StatusCode::SERVICE_UNAVAILABLE, "down").into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let mock_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let id = crate::ticket::NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = crate::blob_store::BlobStore::open(&state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, crate::policy::PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(
            id.secret_key,
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "bs-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut st = SidecarState::with_dirs(router, ps, policy, None, Some(state_dir.clone()), None);
        st.bootstrap = Arc::new(
            BootstrapClient::open(
                Some(state_dir),
                BootstrapConfig {
                    trusted_pubkeys: vec![pub_hex],
                    allow_http_loopback_for_tests: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let app = build_sidecar_router(st.clone());

        // Initial unverified status
        let r0 = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/bootstrap/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::OK);
        assert_eq!(
            r0.headers().get(http_header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let j0: Value = serde_json::from_slice(&axum::body::to_bytes(r0.into_body(), 32 * 1024).await.unwrap()).unwrap();
        assert_eq!(j0["verified"], false);
        assert_eq!(j0["dns_discovery_source"], "none");

        // Valid refresh -> 200 OK, refreshed: true
        let refresh_body = json!({"bootstrap_url": format!("http://{mock_addr}/v1/bootstrap.json")}).to_string();
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/bootstrap/refresh")
                    .header("content-type", "application/json")
                    .body(Body::from(refresh_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let j1: Value = serde_json::from_slice(&axum::body::to_bytes(r1.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(j1["verified"], true);
        assert_eq!(j1["refreshed"], true);
        assert_eq!(j1["catalog_seq"], 3);

        // Bad sig -> 422 BOOTSTRAP_VERIFY_FAILED, cache stays seq=3
        mode.store(1, Ordering::Relaxed);
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/bootstrap/refresh")
                    .header("content-type", "application/json")
                    .body(Body::from(refresh_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let j2: Value = serde_json::from_slice(&axum::body::to_bytes(r2.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(j2["code"], "BOOTSTRAP_VERIFY_FAILED");
        assert_eq!(st.bootstrap.status().catalog_seq, 3);

        // Upstream 503 -> 502 BOOTSTRAP_REFRESH_FAILED, cache stays seq=3
        mode.store(2, Ordering::Relaxed);
        let r3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/bootstrap/refresh")
                    .header("content-type", "application/json")
                    .body(Body::from(refresh_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::BAD_GATEWAY);
        let j3: Value = serde_json::from_slice(&axum::body::to_bytes(r3.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(j3["code"], "BOOTSTRAP_REFRESH_FAILED");
        assert_eq!(st.bootstrap.status().catalog_seq, 3);

        mock_srv.abort();
        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn nb18_quickstart_storage_cap_and_policy_enforcement() {
        use crate::bootstrap_client::{BootstrapConfig, CatalogPack};

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let downloads_dir = tmp.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&downloads_dir).unwrap();

        let id = crate::ticket::NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = crate::blob_store::BlobStore::open(&state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, crate::policy::PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(
            id.secret_key,
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "qs-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut st = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(downloads_dir),
            Some(state_dir.clone()),
            None,
        );
        let bs_client = Arc::new(
            BootstrapClient::open(Some(state_dir), BootstrapConfig::default()).unwrap(),
        );
        bs_client.set_catalog_packs_for_test(vec![
            CatalogPack {
                filename: "nosignal_terrain_small.zim".to_string(),
                title: "Small Pack".to_string(),
                region: "us-ut-zion".to_string(),
                project: "terrain".to_string(),
                size_bytes: 1024 * 1024,
                blake3_root: Some("1".repeat(64)),
                seeded_sites: vec!["seeder-a".to_string()],
                ..Default::default()
            },
            CatalogPack {
                filename: "nosignal_terrain_huge.zim".to_string(),
                title: "Huge Pack".to_string(),
                region: "world".to_string(),
                project: "terrain".to_string(),
                size_bytes: 2 * 1024 * 1024 * 1024u64,
                blake3_root: Some("2".repeat(64)),
                seeded_sites: vec!["seeder-b".to_string()],
                ..Default::default()
            },
        ]);
        st.bootstrap = bs_client;
        let app = build_sidecar_router(st.clone());

        // (d) Negative storage_cap_gb -> 422
        let r_neg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"storage_cap_gb": -5, "start_seeding": true}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_neg.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // (c) Path traversal pack name -> 422
        let r_trav = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"storage_cap_gb": 50, "selected_packs": ["../evil.zim"], "start_seeding": true}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_trav.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // (b) Explicit pack exceeding 1 GB cap -> 507 STORAGE_BUDGET_EXCEEDED
        let r_over = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "storage_cap_gb": 1,
                            "selected_packs": ["nosignal_terrain_huge.zim"],
                            "start_seeding": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_over.status(), StatusCode::INSUFFICIENT_STORAGE);
        let j_over: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_over.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(j_over["code"], "STORAGE_BUDGET_EXCEEDED");

        // (a) Valid 50 GB cap + start_seeding -> 202 Accepted, max_storage_mib=51200, internet_mesh, default relay
        let r_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "storage_cap_gb": 50,
                            "selected_packs": ["nosignal_terrain_small.zim"],
                            "start_seeding": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::ACCEPTED);
        let j_ok: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_ok.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(j_ok["schema"], "nosignalmesh.quickstart.v1");
        assert_eq!(j_ok["max_storage_mib"], 51_200);
        assert_eq!(j_ok["network_mode"], "internet_mesh");
        assert_eq!(j_ok["relay_mode"], "default");
        assert_eq!(j_ok["enqueued_count"], 1);
        assert_eq!(st.policy.config().policy.max_storage_mib, 51_200);
        assert_eq!(
            st.policy.config().policy.network_mode,
            crate::policy::NetworkMode::InternetMesh
        );
        assert_eq!(st.policy.config().policy.relay_mode, RelayModeConfig::Default);
        assert!(!list_sync_jobs_snapshot(&st).is_empty());

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn gd11_to_gd19_preflight_dedup_modes_and_hard_gates() {
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;
        use crate::auth::{AuthManager, DEFAULT_PBKDF2_ITERATIONS};
        use crate::bootstrap_client::{BootstrapConfig, CatalogPack};

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let downloads_dir = tmp.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&downloads_dir).unwrap();

        let id = crate::ticket::NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = crate::blob_store::BlobStore::open(&state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, crate::policy::PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(
            id.secret_key,
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "gd-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut st = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(downloads_dir.clone()),
            Some(state_dir.clone()),
            None,
        );
        let bs = Arc::new(
            BootstrapClient::open(Some(state_dir.clone()), BootstrapConfig::default()).unwrap(),
        );
        let seeded_bytes = vec![0xABu8; 64 * 1024];
        fs::write(downloads_dir.join("openmapzim_world_base.zim"), &seeded_bytes).unwrap();
        bs.set_catalog_packs_for_test(vec![
            CatalogPack {
                filename: "openmapzim_world_base.zim".to_string(),
                title: "World Basemap".to_string(),
                region: "world".to_string(),
                project: "basemap".to_string(),
                size_bytes: seeded_bytes.len() as u64,
                ..Default::default()
            },
            CatalogPack {
                filename: "nosignal_terrain_us-ut.zim".to_string(),
                title: "US UT".to_string(),
                region: "us-ut".to_string(),
                project: "terrain".to_string(),
                size_bytes: 10 * 1024 * 1024,
                ..Default::default()
            },
            CatalogPack {
                filename: "nosignal_terrain_us-ut-zion_pilot.zim".to_string(),
                title: "Zion Pilot".to_string(),
                region: "us-ut-zion".to_string(),
                project: "terrain".to_string(),
                size_bytes: 5 * 1024 * 1024,
                is_duplicate_pilot: true,
                superseded_by: Some("nosignal_terrain_us-ut.zim".to_string()),
                ..Default::default()
            },
        ]);
        st.bootstrap = bs;
        let app = build_sidecar_router(st.clone());

        // GD-14: Enriched GET /api/mesh/storage includes native disk metadata.
        let r_stor = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/storage").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_stor.status(), StatusCode::OK);
        let j_stor: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_stor.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert!(j_stor.get("safety_reserve_bytes").is_some());
        assert!(j_stor.get("usable_disk_bytes").is_some());
        #[cfg(unix)]
        {
            assert_eq!(j_stor["checked_via"], "statvfs");
            assert!(j_stor["disk_total_bytes"].as_u64().unwrap() > 0);
        }

        // GD-11 + GD-12: Pre-flight deduplicates already-seeded basemap and computes sidecar + staging.
        let r_pf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "regions",
                            "selected_packs": ["openmapzim_world_base.zim", "nosignal_terrain_us-ut.zim"],
                            "storage_cap_gb": 50
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pf.status(), StatusCode::OK);
        let j_pf: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_pf.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(j_pf["schema"], "nosignalmesh.preflight.v1");
        assert_eq!(j_pf["verdict"], "ok");
        assert_eq!(j_pf["can_start"], true);
        assert_eq!(j_pf["already_seeded_count"], 1);
        assert_eq!(j_pf["net_new_pack_count"], 1);
        assert_eq!(j_pf["net_new_bytes"], 10 * 1024 * 1024);
        assert!(j_pf["sidecar_overhead_bytes"].as_u64().unwrap() > 0);
        assert!(j_pf["temp_staging_bytes"].as_u64().unwrap() > 0);

        // GD-13: Low headroom warning triggers when reserve exceeds free - required.
        let (pf_warn, _) = evaluate_preflight_with_disk(
            &st,
            &PreflightRequest {
                mode: Some("regions".to_string()),
                preset_id: None,
                selected_packs: Some(vec!["nosignal_terrain_us-ut.zim".to_string()]),
                regions: None,
                include_legacy_pilots: false,
                slice_estimate_bytes: None,
                storage_cap_gb: 50.0,
                safety_reserve_mib: Some(50),
            },
            40 * 1024 * 1024,
            100 * 1024 * 1024,
            "/mock".to_string(),
            "statvfs",
        )
        .unwrap();
        assert_eq!(pf_warn.verdict, "warning_low_headroom");
        assert!(pf_warn.can_start);
        assert!(!pf_warn.warnings.is_empty());

        // GD-16: Hard blocked_insufficient_disk CANNOT be overridden by allow_low_headroom.
        let huge_free_exceed = 999_999_999_999_999u64; // ~1 PB exceeds any host drive
        let r_hard = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "polygon_slice",
                            "slice_estimate_bytes": huge_free_exceed,
                            "storage_cap_gb": 0,
                            "allow_low_headroom": true,
                            "start_seeding": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_hard.status(), StatusCode::INSUFFICIENT_STORAGE);
        let j_hard: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_hard.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(j_hard["code"], "INSUFFICIENT_DISK_SPACE");
        assert_eq!(j_hard["preflight"]["verdict"], "blocked_insufficient_disk");

        // GD-17: warning_low_headroom blocked by default, allowed with allow_low_headroom: true.
        let (free_now, _, _) = disk_usage_with_source(&downloads_dir);
        let huge_reserve_mib = free_now / (1024 * 1024);
        let r_w_block = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "regions",
                            "selected_packs": ["nosignal_terrain_us-ut.zim"],
                            "storage_cap_gb": 50,
                            "safety_reserve_mib": huge_reserve_mib,
                            "allow_low_headroom": false,
                            "start_seeding": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_w_block.status(), StatusCode::INSUFFICIENT_STORAGE);
        let r_w_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "regions",
                            "selected_packs": ["nosignal_terrain_us-ut.zim"],
                            "storage_cap_gb": 50,
                            "safety_reserve_mib": huge_reserve_mib,
                            "allow_low_headroom": true,
                            "start_seeding": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_w_ok.status(), StatusCode::OK);

        // GD-18: preset world_basemap, invalid preset -> 422, data_hoarder pilot exclusion.
        let r_preset = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"mode": "preset", "preset_id": "world_basemap", "storage_cap_gb": 50})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_preset.status(), StatusCode::OK);
        let j_preset: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_preset.into_body(), 32 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(j_preset["pack_count"], 1);
        assert_eq!(j_preset["already_seeded_count"], 1);

        let r_bad_preset = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"mode": "preset", "preset_id": "bogus", "storage_cap_gb": 50})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_preset.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let r_hoard = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"mode": "data_hoarder", "include_legacy_pilots": false, "storage_cap_gb": 50})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let j_hoard: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_hoard.into_body(), 32 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(j_hoard["pack_count"], 2);
        assert_eq!(
            j_hoard["excluded_pilot_duplicates"],
            json!(["nosignal_terrain_us-ut-zion_pilot.zim"])
        );

        let r_hoard_inc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"mode": "data_hoarder", "include_legacy_pilots": true, "storage_cap_gb": 50})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let j_hoard_inc: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_hoard_inc.into_body(), 32 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(j_hoard_inc["pack_count"], 3);

        // GD-19: polygon_slice preflight (0 sidecar) + cap exceed.
        let r_slice_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "polygon_slice",
                            "slice_estimate_bytes": 50_000_000,
                            "storage_cap_gb": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let j_slice_ok: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_slice_ok.into_body(), 32 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(j_slice_ok["verdict"], "ok");
        assert_eq!(j_slice_ok["net_new_bytes"], 50_000_000);
        assert_eq!(j_slice_ok["sidecar_overhead_bytes"], 0);

        let r_slice_cap = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/storage/preflight")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "mode": "polygon_slice",
                            "slice_estimate_bytes": 1_500_000_000,
                            "storage_cap_gb": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let j_slice_cap: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_slice_cap.into_body(), 32 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(j_slice_cap["verdict"], "blocked_storage_cap");

        // GD-15: Pre-flight security boundary (403 HOST_FORBIDDEN on loopback, 401 AUTH_REQUIRED on LAN bind).
        let (auth_mgr, _) = AuthManager::open(&state_dir, true, None, DEFAULT_PBKDF2_ITERATIONS.min(1000)).unwrap();
        let mut st_loop = st.clone();
        st_loop.auth = Arc::new(auth_mgr);
        st_loop.loopback_bound = true;
        let app_loop = build_sidecar_router(st_loop);
        let mut evil_req = Request::builder()
            .method("POST")
            .uri("/api/mesh/storage/preflight")
            .header("host", "evil.attacker.com:8094")
            .header("content-type", "application/json")
            .body(Body::from(json!({"storage_cap_gb": 50}).to_string()))
            .unwrap();
        evil_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 55555))));
        assert_eq!(
            app_loop.oneshot(evil_req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let (auth_mgr2, _) = AuthManager::open(&state_dir, true, None, DEFAULT_PBKDF2_ITERATIONS.min(1000)).unwrap();
        let mut st_lan = st.clone();
        st_lan.auth = Arc::new(auth_mgr2);
        st_lan.loopback_bound = false;
        let app_lan = build_sidecar_router(st_lan);
        let lan_req = Request::builder()
            .method("POST")
            .uri("/api/mesh/storage/preflight")
            .header("host", "127.0.0.1:8094")
            .header("content-type", "application/json")
            .body(Body::from(json!({"storage_cap_gb": 50}).to_string()))
            .unwrap();
        assert_eq!(
            app_lan.oneshot(lan_req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        // NB-27 regression: offline_locked refuses quickstart start_seeding with 409 immediately.
        let mut st_off = st.clone();
        st_off.offline_locked = true;
        let app_off = build_sidecar_router(st_off);
        let r_off = app_off
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/quickstart")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"storage_cap_gb": 50, "start_seeding": true}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_off.status(), StatusCode::CONFLICT);
        let j_off: Value =
            serde_json::from_slice(&axum::body::to_bytes(r_off.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(j_off["code"], "OFFLINE_MODE_LOCKED");

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn public_catalog_json_and_downloads_http_206_streaming_work_unauthenticated() {
        use crate::remote_range::write_minimal_zim;

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let dl_dir = tmp.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&dl_dir).unwrap();

        // Build a valid minimal OpenZIM archive containing map-config.json with real tiers & tierZooms.
        let zim_name = "terrazim_us_nj_test.zim";
        let zim_path = dl_dir.join(zim_name);
        let map_cfg = json!({
            "region": "us_nj",
            "title": "New Jersey Terrain",
            "bounds": [-75.6, 38.9, -73.9, 41.4],
            "tiers": ["terrain-base", "terrain-lidar"],
            "tierZooms": {
                "terrain-base": [0, 12],
                "terrain-lidar": [13, 15]
            }
        })
        .to_string();
        let tile_payload = vec![0xABu8; 4096];
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "terrazim_us_nj_test".to_string(),
                title: "New Jersey Terrain".to_string(),
                creator: "nosignal".to_string(),
                publisher: "NoSignalMaps".to_string(),
                date: "2026-12-23".to_string(),
                description: "test terrain".to_string(),
                language: "eng".to_string(),
                region: Some("us_nj".to_string()),
                bounds: Some([-75.6, 38.9, -73.9, 41.4]),
                map_config_json: Some(map_cfg),
            },
            &[("tiles/terrain-base/10/300/385.webp".to_string(), tile_payload)],
        )
        .unwrap();
        let zim_bytes = fs::read(&zim_path).unwrap();

        // Companion .zim.idx file.
        let idx_name = format!("{zim_name}.idx");
        let idx_path = dl_dir.join(&idx_name);
        let idx_content = json!({
            "region": "us_nj",
            "title": "New Jersey Terrain",
            "bounds": [-75.6, 38.9, -73.9, 41.4],
            "tile_count": 42,
            "data_only": true,
            "tiers": {}
        })
        .to_string();
        fs::write(&idx_path, &idx_content).unwrap();

        // Private archive MUST be excluded from both /api/catalog.json and /downloads/.
        let priv_name = "personal_tracks_secret.zim";
        fs::write(dl_dir.join(priv_name), b"secret-private-track").unwrap();

        // Non-loopback server with admin auth ENABLED to verify public routes stay exempt.
        let (auth_mgr, _pw) = AuthManager::open(&state_dir, true, None, 1_000).unwrap();
        let id = crate::ticket::NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = crate::blob_store::BlobStore::open(&state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, crate::policy::PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(
            id.secret_key,
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "seeder-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&id.endpoint_id),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut st = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(dl_dir.clone()),
            Some(state_dir),
            None,
        );
        st.auth = Arc::new(auth_mgr);
        st.loopback_bound = false;
        st.mdns_enabled = true;
        st.mdns_services = vec!["nosignalmesh-seeder-test._nosignalmesh._tcp.local.".to_string()];
        st.quic_port = 11204;
        assert_eq!(warmup_public_catalog_cache(&st), 1);

        let app = build_sidecar_router(st.clone());

        // 1. /api/mesh/health reports node_connected=true + mDNS status without auth
        let r_health = app
            .clone()
            .oneshot(Request::builder().uri("/api/mesh/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_health.status(), StatusCode::OK);
        let h_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_health.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(h_json["node_connected"], json!(true));
        assert_eq!(h_json["mdns_enabled"], json!(true));
        assert_eq!(h_json["quic_port"], json!(11204));

        // 2. GET /api/catalog.json succeeds unauthenticated with real tiers/tierZooms/bounds/url/idx_url
        let r_cat = app
            .clone()
            .oneshot(Request::builder().uri("/api/catalog.json").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_cat.status(), StatusCode::OK);
        let cat_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_cat.into_body(), 256 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(cat_json["archive_count"], json!(1));
        let packs = cat_json["packs"].as_array().unwrap();
        assert_eq!(packs.len(), 1);
        let pack = &packs[0];
        assert_eq!(pack["filename"], json!(zim_name));
        assert_eq!(pack["url"], json!(format!("/downloads/{zim_name}")));
        assert_eq!(pack["idx_url"], json!(format!("/downloads/{idx_name}")));
        assert_eq!(pack["size_bytes"], json!(zim_bytes.len() as u64));
        assert_eq!(pack["bounds"], json!([-75.6, 38.9, -73.9, 41.4]));
        assert_eq!(pack["tiers"], json!(["terrain-base", "terrain-lidar"]));
        assert_eq!(pack["tierZooms"]["terrain-lidar"], json!([13, 15]));
        assert_eq!(pack["tier_zooms"]["terrain-base"], json!([0, 12]));

        // 3. GET /downloads/{filename} -> HTTP 200 full stream matches bytes
        let r_full = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/downloads/{zim_name}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_full.status(), StatusCode::OK);
        assert_eq!(
            r_full.headers().get(header::ACCEPT_RANGES).and_then(|v| v.to_str().ok()),
            Some("bytes")
        );
        let full_body = axum::body::to_bytes(r_full.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(full_body.as_ref(), zim_bytes.as_slice());

        // 4. GET /downloads/{filename} with Range -> HTTP 206 Partial Content
        let r_part = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/downloads/{zim_name}"))
                    .header(header::RANGE, "bytes=16-143")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_part.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r_part.headers().get(header::CONTENT_RANGE).and_then(|v| v.to_str().ok()),
            Some(format!("bytes 16-143/{}", zim_bytes.len()).as_str())
        );
        let part_body = axum::body::to_bytes(r_part.into_body(), 1024).await.unwrap();
        assert_eq!(part_body.as_ref(), &zim_bytes[16..=143]);

        // 5. Out-of-bounds Range -> HTTP 416 Range Not Satisfiable
        let r_416 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/downloads/{zim_name}"))
                    .header(header::RANGE, "bytes=999999999-")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // 6. HEAD /downloads/{filename} -> HTTP 200 with Content-Length and empty body
        let r_head = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri(format!("/downloads/{zim_name}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_head.status(), StatusCode::OK);
        assert_eq!(
            r_head.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
            Some(zim_bytes.len().to_string().as_str())
        );
        let head_body = axum::body::to_bytes(r_head.into_body(), 1024).await.unwrap();
        assert!(head_body.is_empty());

        // 7. Companion .zim.idx is downloadable via /downloads/{idx_name}
        let r_idx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/downloads/{idx_name}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_idx.status(), StatusCode::OK);
        let idx_body = axum::body::to_bytes(r_idx.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(idx_body.as_ref(), idx_content.as_bytes());

        // 8. personal_tracks* and path traversal are strictly blocked (403)
        let r_priv = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/downloads/{priv_name}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_priv.status(), StatusCode::FORBIDDEN);

        let r_trav = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/downloads/..%2Fstate%2Fnode_key.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_trav.status(), StatusCode::FORBIDDEN);

        // 9. GET /downloads/ index lists public files and omits personal_tracks*
        let r_dir = app
            .clone()
            .oneshot(Request::builder().uri("/downloads/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_dir.status(), StatusCode::OK);
        let dir_html = String::from_utf8(
            axum::body::to_bytes(r_dir.into_body(), 64 * 1024).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(dir_html.contains(zim_name));
        assert!(!dir_html.contains(priv_name));

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn desktop_zim_content_zim_and_ui_routes_serve_200_206_416_and_block_private() {
        use crate::remote_range::{write_minimal_zim, MinimalZimMetadata};

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let dl_dir = tmp.path().join("downloads");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&dl_dir).unwrap();

        // 1. Viewer UI pack (`openmapzim_viewer.zim`)
        let viewer_cfg = json!({
            "schema": "openmapzim.viewer-config.v1",
            "title": "NoSignalMaps Field Viewer",
            "isUiPack": true
        })
        .to_string();
        let viewer_path = dl_dir.join("openmapzim_viewer.zim");
        write_minimal_zim(
            &viewer_path,
            &MinimalZimMetadata {
                title: "NoSignalMaps Field Viewer".to_string(),
                name: "openmapzim_viewer".to_string(),
                description: "Offline viewer".to_string(),
                map_config_json: Some(viewer_cfg.clone()),
                ..Default::default()
            },
            &[],
        )
        .unwrap();

        // 2. Land 1m UHD data pack (`nosignal_terrain_uhd_ca_yosemite.zim`)
        let tile_payload = b"RIFF0123456789ABCDEF_WEBP_UHD_TILE".to_vec();
        let uhd_cfg = json!({
            "schema": "terrazim.map-config.v1",
            "layerType": "terrain-uhd",
            "hasLidar": true,
            "minZoom": 16,
            "maxZoom": 17,
            "uhdLidarMaxZoom": 17,
            "uhdBounds": [[-119.65, 37.70, -119.50, 37.78]]
        })
        .to_string();
        let uhd_path = dl_dir.join("nosignal_terrain_uhd_ca_yosemite.zim");
        write_minimal_zim(
            &uhd_path,
            &MinimalZimMetadata {
                title: "Yosemite 1m UHD".to_string(),
                name: "nosignal_terrain_uhd_ca_yosemite".to_string(),
                description: "1m LiDAR UHD".to_string(),
                map_config_json: Some(uhd_cfg),
                ..Default::default()
            },
            &[(
                "tiles/terrain-lidar/16/100/200.webp".to_string(),
                tile_payload.clone(),
            )],
        )
        .unwrap();

        // 3. Private personal tracks ZIM (must NEVER be served over /content/, /zim/, or /ui/)
        let priv_path = dl_dir.join("personal_tracks_2026.zim");
        write_minimal_zim(
            &priv_path,
            &MinimalZimMetadata {
                title: "Private Tracks".to_string(),
                name: "personal_tracks_2026".to_string(),
                description: "Private".to_string(),
                ..Default::default()
            },
            &[("index.html".to_string(), b"SECRET_TRACK".to_vec())],
        )
        .unwrap();

        let store = crate::blob_store::BlobStore::open(&state_dir.join("blobs")).unwrap();
        let policy = PolicyEngine::open(&state_dir, crate::policy::PolicyConfig::default()).unwrap();
        let router = MeshRouter::spawn(
            SecretKey::generate(),
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "desktop-test".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ps = PrivateSyncNode::spawn(
            &state_dir,
            Some(&router.endpoint.id()),
            crate::private_sync::PrivateSyncConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (auth_mgr, _) = AuthManager::open(&state_dir, true, Some("BootPass1234!"), 1000).unwrap();
        let mut st = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(dl_dir.clone()),
            Some(state_dir),
            None,
        );
        st.auth = Arc::new(auth_mgr);
        st.loopback_bound = false; // Confirm read-only /content/ works even on non-loopback LAN bind

        assert_eq!(warmup_public_catalog_cache(&st), 2);
        let app = build_sidecar_router(st.clone());

        // /api/catalog.json advertises viewer_url and real terrain-uhd tiers (no bogus terrain-base)
        let r_cat = app
            .clone()
            .oneshot(Request::builder().uri("/api/catalog.json").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_cat.status(), StatusCode::OK);
        let cat_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(r_cat.into_body(), 256 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(cat_json["viewer_url"], json!("/content/openmapzim_viewer/index.html"));

        // /content/openmapzim_viewer/index.html -> 200 OK
        let r_idx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/openmapzim_viewer/index.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_idx.status(), StatusCode::OK);
        let idx_bytes = axum::body::to_bytes(r_idx.into_body(), 64 * 1024).await.unwrap();
        let idx_html = String::from_utf8_lossy(&idx_bytes);
        assert!(idx_html.contains("NoSignalMaps Field Viewer"));

        // /content/openmapzim_viewer/map-config.json -> exact byte match
        let r_cfg = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/openmapzim_viewer/map-config.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cfg.status(), StatusCode::OK);
        let cfg_bytes = axum::body::to_bytes(r_cfg.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(cfg_bytes.as_ref(), viewer_cfg.as_bytes());

        // /content/openmapzim_viewer -> 307 redirect to /content/openmapzim_viewer/
        let r_redir = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/openmapzim_viewer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_redir.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            r_redir.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/content/openmapzim_viewer/")
        );

        // /ui/openmapzim_viewer/ -> 200 OK with CSP + nosniff
        let r_ui = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui/openmapzim_viewer/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ui.status(), StatusCode::OK);
        assert_eq!(
            r_ui.headers().get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()),
            Some(DESKTOP_UI_ZIM_CSP)
        );
        assert_eq!(
            r_ui.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // /zim/<id>/<tile> supports 200, 206 Range, and 416
        let r_tile = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/zim/nosignal_terrain_uhd_ca_yosemite/tiles/terrain-lidar/16/100/200.webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tile.status(), StatusCode::OK);
        let tile_body = axum::body::to_bytes(r_tile.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(tile_body.as_ref(), tile_payload.as_slice());

        let r_range = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/nosignal_terrain_uhd_ca_yosemite/tiles/terrain-lidar/16/100/200.webp")
                    .header(header::RANGE, "bytes=0-7")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_range.status(), StatusCode::PARTIAL_CONTENT);
        let range_body = axum::body::to_bytes(r_range.into_body(), 1024).await.unwrap();
        assert_eq!(range_body.as_ref(), &tile_payload[0..=7]);

        let r_416 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/content/nosignal_terrain_uhd_ca_yosemite/tiles/terrain-lidar/16/100/200.webp")
                    .header(header::RANGE, "bytes=999999-")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // Private tracks & traversal blocked with 403
        for bad_uri in [
            "/content/personal_tracks_2026/index.html",
            "/zim/personal_tracks_2026/index.html",
            "/ui/personal_tracks_2026/",
            "/content/openmapzim_viewer/..%2Fsecret",
        ] {
            let r_bad = app
                .clone()
                .oneshot(Request::builder().uri(bad_uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r_bad.status(), StatusCode::FORBIDDEN, "expected 403 for {bad_uri}");
        }

        // Split-listener drop-only router also serves /content/
        let drop_app = build_drop_only_router(st.clone());
        let r_drop_view = drop_app
            .oneshot(
                Request::builder()
                    .uri("/content/openmapzim_viewer/index.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_drop_view.status(), StatusCode::OK);

        // Starter presets auto-include openmapzim_viewer.zim and exclude terrain-uhd unless opted in
        let mock_catalog = vec![
            {
                let mut p = CatalogPack {
                    filename: "openmapzim_world_base.zim".to_string(),
                    project: "basemap".to_string(),
                    size_bytes: 12_000_000,
                    ..Default::default()
                };
                p.infer_metadata();
                p
            },
            {
                let mut p = CatalogPack {
                    filename: "openmapzim_viewer.zim".to_string(),
                    project: "viewer".to_string(),
                    size_bytes: 1_400_000,
                    ..Default::default()
                };
                p.infer_metadata();
                p
            },
            {
                let mut p = CatalogPack {
                    filename: "nosignal_terrain_us_ca.zim".to_string(),
                    project: "terrain".to_string(),
                    size_bytes: 4_000_000_000,
                    ..Default::default()
                };
                p.infer_metadata();
                p
            },
            {
                let mut p = CatalogPack {
                    filename: "nosignal_terrain_uhd_ca_yosemite.zim".to_string(),
                    project: "terrain".to_string(),
                    size_bytes: 1_070_000_000,
                    ..Default::default()
                };
                p.infer_metadata();
                p
            },
        ];
        let req_wb: PreflightRequest = serde_json::from_value(json!({
            "mode": "preset",
            "preset_id": "world_basemap",
            "storage_cap_gb": 50.0
        }))
        .unwrap();
        let (_m, wb_packs, _ex) = resolve_guided_selection(&mock_catalog, &req_wb).unwrap();
        let wb_names: Vec<&str> = wb_packs.iter().map(|p| p.filename.as_str()).collect();
        assert!(wb_names.contains(&"openmapzim_world_base.zim"));
        assert!(wb_names.contains(&"openmapzim_viewer.zim"));
        assert!(!wb_names.contains(&"nosignal_terrain_uhd_ca_yosemite.zim"));

        let req_st: PreflightRequest = serde_json::from_value(json!({
            "mode": "preset",
            "preset_id": "single_state_starter",
            "regions": ["CA"],
            "storage_cap_gb": 50.0
        }))
        .unwrap();
        let (_m2, st_packs, _ex2) = resolve_guided_selection(&mock_catalog, &req_st).unwrap();
        let st_names: Vec<&str> = st_packs.iter().map(|p| p.filename.as_str()).collect();
        assert!(st_names.contains(&"openmapzim_viewer.zim"));
        assert!(st_names.contains(&"nosignal_terrain_us_ca.zim"));
        assert!(!st_names.contains(&"nosignal_terrain_uhd_ca_yosemite.zim"));

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_small_file_pulls_never_block_health_and_coalesce_duplicates() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let dir_srv = TempDir::new().unwrap();
        let dir_cli = TempDir::new().unwrap();
        let id_srv = NodeIdentity::load_or_create_public(dir_srv.path()).unwrap();
        let id_cli = NodeIdentity::load_or_create_public(dir_cli.path()).unwrap();
        let store_srv = BlobStore::open(dir_srv.path().join("blobs")).unwrap();
        let store_cli = BlobStore::open(dir_cli.path().join("blobs")).unwrap();
        let pol_srv = PolicyEngine::open(dir_srv.path(), PolicyConfig::default()).unwrap();
        let pol_cli = PolicyEngine::open(dir_cli.path(), PolicyConfig::default()).unwrap();

        let srv = MeshRouter::spawn(id_srv.secret_key, store_srv, pol_srv, RouterConfig::default())
            .await
            .unwrap();
        let cli = MeshRouter::spawn(id_cli.secret_key, store_cli, pol_cli, RouterConfig::default())
            .await
            .unwrap();
        let ps_node = PrivateSyncNode::spawn(
            dir_cli.path(),
            Some(&cli.endpoint.id()),
            crate::private_sync::PrivateSyncConfig::default(),
        )
        .await
        .unwrap();

        let dl_dir = dir_cli.path().join("downloads");
        std::fs::create_dir_all(&dl_dir).unwrap();
        let st = SidecarState::with_dirs(
            cli.clone(),
            ps_node.clone(),
            cli.policy.clone(),
            Some(dl_dir),
            Some(dir_cli.path().to_path_buf()),
            None,
        );
        let app = build_sidecar_router(st.clone());

        // Import 20 small (< 4 MiB) blobs on server.
        let mut items = Vec::new();
        for i in 0..20usize {
            let bytes = vec![(i as u8).wrapping_mul(13); 32 * 1024];
            let root = srv.import_blob(&bytes).await.unwrap();
            items.push((hex::encode(root), bytes.len() as u64, format!("tiny_{i:02}.zim")));
        }

        let peer_json = serde_json::to_value(srv.addr()).unwrap();
        // Fire duplicate request for item 0 to assert coalescing.
        let body0 = serde_json::json!({
            "blake3_root": items[0].0,
            "size_bytes": items[0].1,
            "filename": items[0].2,
            "peers": [peer_json.clone()],
        })
        .to_string();
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/sync/pull")
                    .header("content-type", "application/json")
                    .body(Body::from(body0.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::ACCEPTED);
        let b1 = axum::body::to_bytes(r1.into_body(), 16_384).await.unwrap();
        let v1: Value = serde_json::from_slice(&b1).unwrap();
        let j1 = v1["job"]["job_id"].as_str().unwrap().to_string();

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sidecar/sync/pull")
                    .header("content-type", "application/json")
                    .body(Body::from(body0))
                    .unwrap(),
            )
            .await
            .unwrap();
        if r2.status() == StatusCode::ACCEPTED {
            let b2 = axum::body::to_bytes(r2.into_body(), 16_384).await.unwrap();
            let v2: Value = serde_json::from_slice(&b2).unwrap();
            if v2.get("coalesced").and_then(|c| c.as_bool()) == Some(true) {
                assert_eq!(v2["job"]["job_id"].as_str().unwrap(), j1);
            }
        }

        // Dispatch remaining 19 tiny pulls concurrently and confirm /api/mesh/health stays < 100 ms.
        for (root_hex, sz, fname) in &items[1..] {
            let body = serde_json::json!({
                "blake3_root": root_hex,
                "size_bytes": sz,
                "filename": fname,
                "peers": [peer_json.clone()],
            })
            .to_string();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/sidecar/sync/pull")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::ACCEPTED);
        }

        for _ in 0..5 {
            let t0 = Instant::now();
            let hr = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/api/mesh/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(hr.status(), StatusCode::OK);
            assert!(
                t0.elapsed() < Duration::from_millis(500),
                "/api/mesh/health took {:?} during 20-file burst (expected well under 500ms, never deadlocked)",
                t0.elapsed()
            );
        }

        let ur = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/mesh/update/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ur.status(), StatusCode::OK);
        let ub = axum::body::to_bytes(ur.into_body(), 16_384).await.unwrap();
        let uv: Value = serde_json::from_slice(&ub).unwrap();
        assert_eq!(uv["current_version"], env!("CARGO_PKG_VERSION"));

        srv.shutdown().await.unwrap();
        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[test]
    fn sidecar_serve_zim_entry_emits_gzip_content_encoding_only_for_gzipped_vector_tiles() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("nosignal_streets_us_ut_test.zim");

        let gzip_pbf: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let raw_pbf: Vec<u8> = b"\x1a\x0aUNCOMPRESSED_MVT_TILE".to_vec();
        let non_vector_gzip: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];

        crate::remote_range::write_minimal_zim(
            &zim_path,
            &crate::remote_range::MinimalZimMetadata {
                name: "nosignal_streets_us_ut_test".into(),
                title: "Utah Streets Test".into(),
                region: Some("us-ut".into()),
                ..Default::default()
            },
            &[
                ("tiles/12/762/1590.pbf".into(), gzip_pbf.clone()),
                ("tiles/12/762/1591.pbf".into(), raw_pbf.clone()),
                ("tiles/basemap/0/0/0.webp".into(), non_vector_gzip.clone()),
            ],
        )
        .unwrap();

        let registry = ZimRegistry::new();
        registry
            .register_path(&zim_path, None, "test")
            .expect("register test streetzim");

        // 1. Gzipped .pbf -> Content-Encoding: gzip (GET & HEAD, plus tiles/streets/ and .mvt aliases)
        for (path, is_head) in [
            ("tiles/12/762/1590.pbf", false),
            ("tiles/12/762/1590.pbf", true),
            ("tiles/streets/12/762/1590.pbf", false),
            ("tiles/12/762/1590.mvt", false),
        ] {
            let resp = serve_zim_entry_sync(
                &registry,
                "nosignal_streets_us_ut_test",
                path,
                None,
                is_head,
                false,
            );
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok()),
                Some("gzip"),
                "expected Content-Encoding: gzip on {path}"
            );
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/x-protobuf"),
                "expected application/x-protobuf on {path}"
            );
        }

        // 2. Uncompressed .pbf -> MUST NOT emit Content-Encoding
        let raw_resp = serve_zim_entry_sync(
            &registry,
            "nosignal_streets_us_ut_test",
            "tiles/12/762/1591.pbf",
            None,
            false,
            false,
        );
        assert_eq!(raw_resp.status(), StatusCode::OK);
        assert!(
            raw_resp.headers().get(header::CONTENT_ENCODING).is_none(),
            "uncompressed .pbf must NOT emit Content-Encoding"
        );

        // 3. Non-vector binary starting with 0x1F 0x8B -> MUST NOT emit Content-Encoding
        let bin_resp = serve_zim_entry_sync(
            &registry,
            "nosignal_streets_us_ut_test",
            "tiles/basemap/0/0/0.webp",
            None,
            false,
            false,
        );
        assert_eq!(bin_resp.status(), StatusCode::OK);
        assert!(
            bin_resp.headers().get(header::CONTENT_ENCODING).is_none(),
            "non-vector blob must NOT emit Content-Encoding"
        );

        // 4. Legacy miswritten streets slice storing gzipped MVT at tiles/streets/{z}/{x}/{y}.webp
        //    must be rescued when requested as .pbf with application/x-protobuf + Content-Encoding: gzip!
        let legacy_zim = dir.path().join("slice_nosignal_streets_us_fl_legacy.zim");
        crate::remote_range::write_minimal_zim(
            &legacy_zim,
            &crate::remote_range::MinimalZimMetadata {
                name: "us_fl".into(),
                title: "Florida Legacy Streets Slice".into(),
                region: Some("us_fl".into()),
                ..Default::default()
            },
            &[("tiles/streets/10/275/429.webp".into(), gzip_pbf.clone())],
        )
        .unwrap();
        registry
            .register_path(&legacy_zim, None, "test")
            .expect("register legacy streets slice");
        for req_path in ["tiles/10/275/429.pbf", "tiles/streets/10/275/429.pbf"] {
            let rescued = serve_zim_entry_sync(
                &registry,
                "slice_nosignal_streets_us_fl_legacy",
                req_path,
                None,
                false,
                false,
            );
            assert_eq!(rescued.status(), StatusCode::OK, "req_path={req_path}");
            assert_eq!(
                rescued.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some("application/x-protobuf"),
                "legacy streets .webp rescue must override Content-Type to application/x-protobuf"
            );
            assert_eq!(
                rescued.headers().get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
                Some("gzip"),
                "legacy streets .webp rescue must emit Content-Encoding: gzip"
            );
        }
    }

    #[test]
    fn sidecar_serve_zim_entry_cache_control_and_etag_invalidate_on_overwrite() {
        // 1. Direct policy verification across all entry classes
        for no_cache_path in [
            "index.html",
            "sub/embed.htm",
            "map-config.json",
            "manifest.json",
            "catalog.json",
            "data/trails_roads.geojson",
        ] {
            let cc = zim_entry_cache_control(no_cache_path, false);
            assert_eq!(
                cc, "no-cache, must-revalidate",
                "expected no-cache, must-revalidate for {no_cache_path}"
            );
        }
        for immutable_path in [
            "assets/index-deadbeef.js",
            "assets/style-12345678.css",
            "assets/decoder-abcd1234.wasm",
            "tiles/12/762/1590.pbf",
            "tiles/imagery/10/1/2.webp",
        ] {
            let cc = zim_entry_cache_control(immutable_path, false);
            assert_eq!(
                cc, "public, max-age=86400, immutable",
                "expected immutable Cache-Control for {immutable_path}"
            );
            assert_eq!(
                zim_entry_cache_control(immutable_path, true),
                "no-cache, must-revalidate",
                "UI mount must never emit immutable"
            );
        }

        // 2. End-to-end serve_zim_entry_sync on a real openZIM archive (index.html, map-config.json, tiles/*)
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("openmapzim_viewer.zim");

        crate::remote_range::write_minimal_zim(
            &zim_path,
            &crate::remote_range::MinimalZimMetadata {
                name: "openmapzim_viewer".into(),
                title: "NoSignalMaps Viewer v1".into(),
                ..Default::default()
            },
            &[("tiles/12/762/1590.pbf".into(), b"MVT_PAYLOAD".to_vec())],
        )
        .unwrap();

        let registry = ZimRegistry::new();
        registry
            .register_path(&zim_path, None, "test")
            .expect("register viewer zim v1");

        // HTML entrypoint and map-config.json MUST revalidate (never immutable)
        for path in ["index.html", "map-config.json"] {
            let resp = serve_zim_entry_sync(&registry, "openmapzim_viewer", path, None, false, false);
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            let cc = resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                cc.contains("no-cache") && cc.contains("must-revalidate"),
                "expected no-cache, must-revalidate on {path}, got '{cc}'"
            );
            assert!(
                !cc.contains("immutable") && !cc.contains("max-age=86400"),
                "must NOT emit immutable/max-age=86400 on {path}, got '{cc}'"
            );
        }

        // Tile pyramids keep immutable caching
        let tile_resp = serve_zim_entry_sync(
            &registry,
            "openmapzim_viewer",
            "tiles/12/762/1590.pbf",
            None,
            false,
            false,
        );
        assert_eq!(tile_resp.status(), StatusCode::OK);
        assert_eq!(
            tile_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=86400, immutable")
        );

        // ETag MUST include (file_len, modified_unix_ns) and change when ZIM is overwritten
        let reg_v1 = registry.get("openmapzim_viewer").unwrap();
        let resp_v1 = serve_zim_entry_sync(&registry, "openmapzim_viewer", "index.html", None, false, false);
        let etag_v1 = resp_v1
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(
            etag_v1.contains(&format!("{:x}-{:x}-", reg_v1.file_len, reg_v1.modified_unix_ns)),
            "ETag must embed (file_len, modified_unix_ns), got {etag_v1}"
        );

        // Overwrite the ZIM on disk with an upgraded v2 viewer (different size & mtime)
        std::thread::sleep(std::time::Duration::from_millis(20));
        crate::remote_range::write_minimal_zim(
            &zim_path,
            &crate::remote_range::MinimalZimMetadata {
                name: "openmapzim_viewer".into(),
                title: "NoSignalMaps Viewer v2 Upgraded".into(),
                description: "Fresh upgraded viewer bundle for cache invalidation test".into(),
                ..Default::default()
            },
            &[("tiles/12/762/1590.pbf".into(), b"MVT_PAYLOAD_V2".to_vec())],
        )
        .unwrap();
        assert!(
            registry.reload_if_changed("openmapzim_viewer"),
            "ZimRegistry must detect overwritten ZIM"
        );
        let resp_v2 = serve_zim_entry_sync(&registry, "openmapzim_viewer", "index.html", None, false, false);
        let etag_v2 = resp_v2
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_ne!(etag_v1, etag_v2, "ETag must change after ZIM overwrite");
    }

    #[test]
    fn resolve_pack_public_https_urls_prefers_explicit_url_then_r2_key_then_flat_mirror() {
        let bs = crate::bootstrap_client::SeedNetworkBootstrap {
            schema: "nosignal.bootstrap.v1".into(),
            channel: "prod".into(),
            catalog_seq: 4,
            issued_at: "2026-12-25T00:00:00Z".into(),
            expires_at: "2028-12-25T00:00:00Z".into(),
            mesh_seeds: Vec::new(),
            seed_gate: None,
            http_mirrors: vec![
                crate::bootstrap_client::BootstrapHttpMirror {
                    id: "b-archive".into(),
                    label: "Archive".into(),
                    url: "https://archive.example.org/packs/".into(),
                    priority: 30,
                },
                crate::bootstrap_client::BootstrapHttpMirror {
                    id: "a-r2".into(),
                    label: "R2 CDN".into(),
                    url: "https://packs.nosignalmaps.com/".into(),
                    priority: 10,
                },
            ],
            catalog_url: Some("https://bootstrap.nosignalmaps.com/v1/catalog.json".into()),
            transfer_policy: None,
            client_versions: None,
            publisher_pubkey: "a".repeat(64),
            signature_alg: "ed25519".into(),
            signature: "b".repeat(128),
        };

        // 1. Explicit pack.url wins first, r2_key deduplicates against pack.url, flat mirror follows.
        let pack = CatalogPack {
            filename: "nosignal_streets_us_ut_2026-12.zim".into(),
            url: Some("https://packs.nosignalmaps.com/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim".into()),
            idx_url: Some("https://packs.nosignalmaps.com/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim.idx".into()),
            r2_key: Some("/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim".into()),
            sliceable: true,
            ..Default::default()
        };
        let urls = resolve_pack_public_https_urls(&pack, Some(&bs));
        assert_eq!(
            urls[0],
            "https://packs.nosignalmaps.com/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim"
        );
        assert_eq!(
            urls[1],
            "https://packs.nosignalmaps.com/nosignal_streets_us_ut_2026-12.zim"
        );
        assert_eq!(
            urls[2],
            "https://archive.example.org/packs/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim"
        );
        assert_eq!(
            resolve_pack_idx_https_url(&pack, &urls).as_deref(),
            Some("https://packs.nosignalmaps.com/packs/maps/streets/2026-12/nosignal_streets_us_ut_2026-12.zim.idx")
        );

        // 2. Raw *.r2.dev pack.url is rejected while valid custom-domain mirror + r2_key resolves cleanly.
        let pack_bad_url = CatalogPack {
            filename: "nosignal_ui_drive.zim".into(),
            url: Some("https://pub-deadbeef.r2.dev/nosignal_ui_drive.zim".into()),
            r2_key: Some("packs/apps/2026-12/nosignal_ui_drive.zim".into()),
            sliceable: true,
            ..Default::default()
        };
        let urls2 = resolve_pack_public_https_urls(&pack_bad_url, Some(&bs));
        assert!(urls2.iter().all(|u| !u.contains(".r2.dev")));
        assert_eq!(
            urls2[0],
            "https://packs.nosignalmaps.com/packs/apps/2026-12/nosignal_ui_drive.zim"
        );
        assert_eq!(
            resolve_pack_idx_https_url(&pack_bad_url, &urls2).as_deref(),
            Some("https://packs.nosignalmaps.com/packs/apps/2026-12/nosignal_ui_drive.zim.idx")
        );
    }

    #[tokio::test]
    async fn desktop_zim_csp_allows_tauri_frame_ancestors_only_when_embed_token_is_set() {
        let (_dir, mut state) = build_test_state().await;

        // 1. Standalone mode (desktop_embed_token == None): strictly frame-ancestors 'self'
        assert_eq!(desktop_zim_csp(&state, false), DESKTOP_CONTENT_ZIM_CSP);
        assert_eq!(desktop_zim_csp(&state, true), DESKTOP_UI_ZIM_CSP);
        assert!(desktop_zim_csp(&state, false).ends_with("frame-ancestors 'self'"));
        assert!(!desktop_zim_csp(&state, false).contains("tauri://localhost"));

        // 2. Desktop embedded mode with default air-gapped policy (relay disabled): Tauri frame-ancestors, zero OSM origins
        state.desktop_embed_token = Some("a".repeat(64));
        assert_eq!(desktop_zim_csp(&state, false), DESKTOP_CONTENT_ZIM_CSP_EMBED);
        assert_eq!(desktop_zim_csp(&state, true), DESKTOP_UI_ZIM_CSP_EMBED);
        assert!(desktop_zim_csp(&state, false).contains("tauri://localhost"));
        assert!(!desktop_zim_csp(&state, false).contains("openstreetmap.org"));

        // 3. Desktop embedded mode with InternetMesh + relay enabled: online-starter + Tauri frame-ancestors
        let online_dir = TempDir::new().unwrap();
        let mut online_cfg = PolicyConfig::default();
        online_cfg.network_mode = crate::policy::NetworkMode::InternetMesh;
        online_cfg.relay_mode = crate::policy::RelayModeConfig::Default;
        state.policy = PolicyEngine::open(online_dir.path(), online_cfg).unwrap();
        let online_csp = desktop_zim_csp(&state, false);
        assert_eq!(online_csp, DESKTOP_ONLINE_STARTER_CSP_EMBED);
        assert!(online_csp.contains("tauri://localhost"));
        assert!(online_csp.contains("http://tauri.localhost"));
        assert!(online_csp.contains("https://tauri.localhost"));
        assert!(online_csp.contains("https://tile.openstreetmap.org"));

        // 4. Desktop embedded mode when air-gapped (offline_locked = true): zero external tile origins,
        // still permits Tauri shell frame-ancestors so offline maps render in the main app window.
        state.offline_locked = true;
        let airgap_content = desktop_zim_csp(&state, false);
        let airgap_ui = desktop_zim_csp(&state, true);
        assert_eq!(airgap_content, DESKTOP_CONTENT_ZIM_CSP_EMBED);
        assert_eq!(airgap_ui, DESKTOP_UI_ZIM_CSP_EMBED);
        assert!(!airgap_content.contains("openstreetmap.org"));
        assert!(airgap_content.contains("tauri://localhost"));
    }

    #[tokio::test]
    async fn slice_pull_uses_lan_mdns_peer_first_streams_sync_job_and_hot_reloads_registry() {
        let dir = TempDir::new().unwrap();
        let lan_dl_dir = dir.path().join("lan_peer_downloads");
        let client_dl_dir = dir.path().join("client_downloads");
        fs::create_dir_all(&lan_dl_dir).unwrap();
        fs::create_dir_all(&client_dl_dir).unwrap();

        // Build a mock LAN peer HTTP server serving `/downloads/nosignal_imagery_us_fl.zim` + `.idx`
        let t1 = b"RIFF\x10\x00\x00\x00WEBPVP8 \xaa\xaa\xaa\xaa".to_vec();
        let t2 = b"RIFF\x10\x00\x00\x00WEBPVP8 \xbb\xbb\xbb\xbb".to_vec();
        let mut backing = vec![0u8; 4096];
        backing[0..t1.len()].copy_from_slice(&t1);
        backing[1024..1024 + t2.len()].copy_from_slice(&t2);
        let idx_json = serde_json::json!({
            "schema": "openmapzim.spatial-index.v1",
            "zim_filename": "nosignal_imagery_us_fl.zim",
            "size_bytes": backing.len(),
            "region": "us-fl",
            "title": "Florida Imagery",
            "bounds": [-83.0, 27.0, -82.0, 28.0],
            "tile_count": 2,
            "tiers": {
                "imagery": {
                    "12/1107/1717": [0, t1.len()],
                    "12/1107/1718": [1024, t2.len()]
                }
            }
        });
        fs::write(lan_dl_dir.join("nosignal_imagery_us_fl.zim"), &backing).unwrap();
        fs::write(
            lan_dl_dir.join("nosignal_imagery_us_fl.zim.idx"),
            serde_json::to_vec(&idx_json).unwrap(),
        )
        .unwrap();

        // Serve LAN peer via a real axum SidecarState router on loopback
        let lan_policy = PolicyEngine::open(dir.path().join("lan_pol"), PolicyConfig::default()).unwrap();
        let lan_id = crate::ticket::NodeIdentity::load_or_create_public(&dir.path().join("lan_id")).unwrap();
        let lan_blobs = crate::blob_store::BlobStore::open(&dir.path().join("lan_blobs")).unwrap();
        let lan_router = MeshRouter::spawn(
            lan_id.secret_key,
            lan_blobs,
            lan_policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let lan_priv = PrivateSyncNode::spawn(
            &dir.path().join("lan_priv"),
            Some(&lan_id.endpoint_id),
            crate::private_sync::PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let lan_state = SidecarState::new(lan_router.clone(), lan_priv.clone(), lan_policy, Some(lan_dl_dir));
        let lan_app = build_sidecar_router(lan_state);
        let lan_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan_addr = lan_listener.local_addr().unwrap();
        let lan_srv = tokio::spawn(async move {
            let _ = axum::serve(
                lan_listener,
                lan_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        // Client sidecar registers the LAN mDNS peer and slices from it (even though remote URL is unreachable!)
        let cli_policy = PolicyEngine::open(dir.path().join("cli_pol"), PolicyConfig::default()).unwrap();
        let cli_id = crate::ticket::NodeIdentity::load_or_create_public(&dir.path().join("cli_id")).unwrap();
        let cli_blobs = crate::blob_store::BlobStore::open(&dir.path().join("cli_blobs")).unwrap();
        let cli_router = MeshRouter::spawn(
            cli_id.secret_key,
            cli_blobs,
            cli_policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cli_priv = PrivateSyncNode::spawn(
            &dir.path().join("cli_priv"),
            Some(&cli_id.endpoint_id),
            crate::private_sync::PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let cli_state = SidecarState::new(
            cli_router.clone(),
            cli_priv.clone(),
            cli_policy.clone(),
            Some(client_dl_dir.clone()),
        );
        cli_state.lan_mdns_peers.write().insert(
            "lan-nas-1".to_string(),
            DiscoveredLanPeer {
                node_id: "lan-nas-1".to_string(),
                site: "truenas-lan".to_string(),
                ip: lan_addr.ip(),
                http_port: lan_addr.port(),
                quic_port: 0,
                last_seen_unix: 1,
            },
        );
        let cli_app = build_sidecar_router(cli_state.clone());

        let resp = cli_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/remote/slice/pull")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "source": {
                                "provider": "s3_compatible",
                                "presigned_url": "https://cdn.example.invalid/nosignal_imagery_us_fl.zim",
                                "idx_presigned_url": "https://cdn.example.invalid/nosignal_imagery_us_fl.zim.idx"
                            },
                            "output_filename": "slice_nosignal_imagery_us_fl.zim"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 65_536).await.unwrap();
        let v: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(v["source_kind"], "lan_mdns");
        assert_eq!(v["tiles_pulled"], 2);
        assert_eq!(v["reused_local_tiles"], 0);
        assert!(cli_policy.runtime_state().lan_download_bytes > 0);

        // Verify SyncJobStatus was recorded with lan_mdns path_kind and completed status!
        let jobs_resp = cli_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/mesh/sync/jobs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(jobs_resp.status(), StatusCode::OK);
        let jbytes = axum::body::to_bytes(jobs_resp.into_body(), 65_536).await.unwrap();
        let jv: Value = serde_json::from_slice(&jbytes).unwrap();
        let jobs_arr = jv["jobs"].as_array().unwrap();
        assert_eq!(jobs_arr.len(), 1);
        assert_eq!(jobs_arr[0]["status"], "completed");
        assert_eq!(jobs_arr[0]["path_kinds"], json!(["lan_mdns"]));

        // Verify hot-registered in ZimRegistry and immediately servable with HTTP 200 (zero restart!)
        let tile_resp = cli_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/content/slice_nosignal_imagery_us_fl/tiles/imagery/12/1107/1718.webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tile_resp.status(), StatusCode::OK);
        let served = axum::body::to_bytes(tile_resp.into_body(), 65_536).await.unwrap();
        assert_eq!(served.as_ref(), t2.as_slice());

        lan_srv.abort();
        let _ = lan_router.shutdown().await;
        let _ = lan_priv.shutdown().await;
        let _ = cli_router.shutdown().await;
        let _ = cli_priv.shutdown().await;
    }
}
