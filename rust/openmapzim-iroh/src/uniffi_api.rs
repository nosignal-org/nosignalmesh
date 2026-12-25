use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Once,
    },
    time::{Duration, Instant},
};

use iroh::{EndpointAddr, EndpointId, RelayUrl};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

use crate::{
    blob_store::{BlobStore, BAO_CHUNK_GROUP_BYTES, MAX_RANGE_LENGTH_BYTES},
    lan_drop::{
        prepare_lan_drop_offer, pull_zim_idx_tiles, select_tiles_for_bbox,
        select_tiles_for_bullseye, BullseyeLocation, ZimSpatialIndex,
    },
    mobile_http::{
        LoopbackSessionGuard, MobileDropHttpServer, MobileDropState, MobileLoopbackServer,
        MobileLoopbackState,
    },
    policy::{NetworkMode, PolicyConfig, PolicyEngine, RelayModeConfig},
    private_sync::{
        merge_track_segments, LiveBeacon, PrivateSyncConfig, PrivateSyncNode, TrackSegment,
    },
    qr_svg::encode_qr_svg,
    remote_range::{
        fetch_remote_zim_idx, pull_remote_slices_to_zim, MinimalZimMetadata, RemoteSourceConfig,
    },
    router::{MeshRouter, RouterConfig},
    seed_gate::{sign_lease_request, SeedGateLeaseRequest},
    ticket::{
        parse_blob_ticket, verify_bootstrap_catalog_with_trust,
        verify_nosignal_bootstrap_json_with_trust, verify_release_catalog, CatalogTrustPolicy,
        CompactIrohUri, MissionManifestV1, MissionQrPayload, NodeIdentity, SignedBootstrapCatalog,
        SignedReleaseCatalog, INLINE_QR_PIVOT_BYTES, NOSIGNAL_BOOTSTRAP_SCHEMA,
        RELEASE_DELTAS_SCHEMA,
    },
    zim_reader::{LoopbackArchiveSummary, ZimRegistry},
};

static UNIFFI_MANIFEST_SEQ: AtomicU64 = AtomicU64::new(1);
static RUSTLS_RING_INIT: Once = Once::new();
#[cfg(target_os = "android")]
static ANDROID_CONTEXT_INIT: Once = Once::new();

/// Initializes `ndk-context` with the Android `JavaVM` and application `Context` global ref
/// before `iroh` (`netwatch` / `netdev`) queries Android network interfaces.
/// Idempotent: subsequent calls after the first successful initialization are no-ops.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_org_nosignalmaps_app_NoSignalMeshBridge_nativeInitAndroidContext(
    env: jni::JNIEnv<'_>,
    _class: jni::objects::JClass<'_>,
    context: jni::objects::JObject<'_>,
) {
    ANDROID_CONTEXT_INIT.call_once(|| {
        if let (Ok(vm), Ok(global_ref)) = (env.get_java_vm(), env.new_global_ref(context)) {
            let vm_ptr = vm.get_java_vm_pointer().cast();
            let ctx_ptr = global_ref.as_raw().cast();
            // SAFETY: `vm_ptr` is the process-global Android JavaVM pointer and `ctx_ptr` is
            // a JNI GlobalRef leaked via `std::mem::forget` below so it lives for `'static`;
            // `ANDROID_CONTEXT_INIT.call_once` guarantees single initialization.
            unsafe {
                ndk_context::initialize_android_context(vm_ptr, ctx_ptr);
            }
            // Keep the GlobalRef alive for process lifetime so ndk_context's raw pointer stays valid.
            std::mem::forget(global_ref);
        }
    });
}

fn ensure_rustls_provider() {
    RUSTLS_RING_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn build_mobile_http_client() -> Result<reqwest::Client, IrohFfiError> {
    ensure_rustls_provider();
    crate::webpki_reqwest_client_builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| IrohFfiError::Failure {
            msg: format!("reqwest client init failed: {e}"),
        })
}

fn build_mobile_download_client() -> Result<reqwest::Client, IrohFfiError> {
    ensure_rustls_provider();
    crate::webpki_reqwest_client_builder()
        .connect_timeout(Duration::from_secs(20))
        .read_timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(8))
        .build()
        .map_err(|e| IrohFfiError::Failure {
            msg: format!("reqwest download client init failed: {e}"),
        })
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum IrohFfiError {
    #[error("Iroh node error: {msg}")]
    Failure { msg: String },
}

impl From<anyhow::Error> for IrohFfiError {
    fn from(err: anyhow::Error) -> Self {
        Self::Failure {
            msg: format!("{err:#}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct LanDropResult {
    pub blake3_root: String,
    pub size_bytes: u64,
    pub blob_ticket: String,
    pub compact_uri: String,
    pub qr_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct RangePullResult {
    pub blake3_root: String,
    pub tiles_extracted: u32,
    pub bytes_extracted: u64,
    pub out_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct SyncSummary {
    pub private_sync_endpoint_id: String,
    pub total_segments: u32,
    pub merged_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct EncodedMissionQr {
    pub uri: String,
    pub bytes: u32,
    pub mode: String,
    pub qr_svg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct StoredManifestInfo {
    pub manifest_root: String,
    pub manifest_uri: String,
    pub qr_uri: String,
    pub qr_bytes: u32,
    pub drop_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DropSessionInfo {
    pub session_id: String,
    pub manifest_root: String,
    pub active: bool,
    pub allowed_roots_count: u32,
    pub idle_timeout_secs: u64,
    pub min_battery_pct: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct GuardrailDecision {
    pub should_stop: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct TransportRecommendation {
    pub mode: String,
    pub prompt_hotspot: bool,
    pub supports_one_scan_qr: bool,
    pub fallback_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct ArchiveSummaryFfi {
    pub archive_id: String,
    pub filename: String,
    pub title: String,
    pub region: String,
    pub size_bytes: u64,
    pub bounds_json: Option<String>,
    pub tile_count: Option<u64>,
    pub has_spatial_index: bool,
    pub tiers: Vec<String>,
    pub tier_zooms_json: Option<String>,
    pub layer_kind: Option<String>,
    pub coverage_url: Option<String>,
    pub uhd_coverage_boxes_json: Option<String>,
    pub overlays_base_packs: Vec<String>,
    pub is_ui_pack: bool,
    pub storage_origin: String,
    pub addendum_of: Option<String>,
    pub addendum_seq: Option<u64>,
}

impl From<LoopbackArchiveSummary> for ArchiveSummaryFfi {
    fn from(s: LoopbackArchiveSummary) -> Self {
        let coverage_url = s.coverage_url.and_then(|raw| {
            let cu = raw.trim();
            if cu.is_empty() {
                None
            } else {
                let lower = cu.to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") || cu.starts_with('/') {
                    Some(cu.to_string())
                } else {
                    Some(format!("/content/{}/{}", s.archive_id, cu.trim_start_matches('/')))
                }
            }
        });
        Self {
            archive_id: s.archive_id,
            filename: s.filename,
            title: s.title,
            region: s.region,
            size_bytes: s.size_bytes,
            bounds_json: s.bounds.and_then(|b| serde_json::to_string(&b).ok()),
            tile_count: s.tile_count,
            has_spatial_index: s.has_spatial_index,
            tiers: s.tiers,
            tier_zooms_json: s.tier_zooms.and_then(|v| serde_json::to_string(&v).ok()),
            layer_kind: s.layer_kind,
            coverage_url,
            uhd_coverage_boxes_json: s
                .uhd_coverage_boxes
                .and_then(|v| serde_json::to_string(&v).ok()),
            overlays_base_packs: s.overlays_base_packs.unwrap_or_default(),
            is_ui_pack: s.is_ui_pack,
            storage_origin: s.storage_origin,
            addendum_of: s.addendum_of,
            addendum_seq: s.addendum_seq,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct LoopbackStatusFfi {
    pub base_url: String,
    pub port: u16,
    pub archive_count: u32,
    pub rust_zim_engine: bool,
    pub archives: Vec<ArchiveSummaryFfi>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct DropHttpStatusFfi {
    pub active: bool,
    pub port: u16,
    pub manifest_root: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct CloudSliceResultFfi {
    pub output_path: String,
    pub zim_size_bytes: u64,
    pub tiles_pulled: u32,
    pub span_count: u32,
    pub raw_tile_bytes: u64,
    pub coalesced_transfer_bytes: u64,
    pub quota_warning_15gb: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct MeshBlobPullResultFfi {
    pub output_path: String,
    pub bytes_written: u64,
    pub blake3_root: String,
    pub transport_path: String,
    pub peer_endpoint_id: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, uniffi::Record)]
pub struct HttpDownloadResultFfi {
    pub output_path: String,
    pub bytes_written: u64,
    pub total_bytes: u64,
    pub resumed_from_bytes: u64,
    pub http_status: u16,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferProgressSnapshot {
    transfer_id: String,
    state: String,
    bytes_done: u64,
    bytes_total: u64,
    percent: f64,
    speed_bps: u64,
    transport_path: String,
    peer_endpoint_id: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SeedPeerInput {
    #[serde(alias = "endpointId")]
    endpoint_id: String,
    #[serde(default, alias = "relayUrl")]
    relay_url: Option<String>,
    #[serde(default, alias = "directAddrs")]
    direct_addrs: Vec<String>,
}

fn normalize_relay_mode_str(relay_mode: &str) -> (&'static str, RelayModeConfig, NetworkMode) {
    match relay_mode.trim().to_ascii_lowercase().as_str() {
        "default" | "public_relay" => ("default", RelayModeConfig::Default, NetworkMode::InternetMesh),
        _ => ("disabled", RelayModeConfig::Disabled, NetworkMode::LanMdns),
    }
}

fn normalize_transport_path(path_kind: &str) -> String {
    match path_kind.trim().to_ascii_lowercase().as_str() {
        "lan_mdns" | "lan_direct" => "lan_direct".to_string(),
        "quic_direct" | "iroh_direct" | "direct" => "iroh_direct".to_string(),
        "iroh_relay" | "relay" => "iroh_relay".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "iroh_p2p".to_string(),
    }
}

fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_part) = header_val.trim().rsplit_once('/')?;
    if total_part.trim() == "*" {
        return None;
    }
    total_part.trim().parse::<u64>().ok()
}

fn build_seed_peer_candidates(peers: &[SeedPeerInput]) -> Result<Vec<(String, EndpointAddr, bool)>, IrohFfiError> {
    let mut direct_candidates: Vec<(String, EndpointAddr, bool)> = Vec::new();
    let mut relay_candidates: Vec<(String, EndpointAddr, bool)> = Vec::new();

    for p in peers {
        let eid_hex = p.endpoint_id.trim().to_ascii_lowercase();
        let raw = hex::decode(&eid_hex).map_err(|e| IrohFfiError::Failure {
            msg: format!("invalid seed peer endpoint_id '{eid_hex}': {e}"),
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| IrohFfiError::Failure {
            msg: format!("seed peer endpoint_id must be 32 bytes: '{eid_hex}'"),
        })?;
        let eid = EndpointId::from_bytes(&arr).map_err(|e| IrohFfiError::Failure {
            msg: format!("invalid EndpointId '{eid_hex}': {e}"),
        })?;

        let parsed_socks: Vec<SocketAddr> = p
            .direct_addrs
            .iter()
            .filter_map(|s| SocketAddr::from_str(s.trim()).ok())
            .collect();
        let parsed_relay = p
            .relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|u| RelayUrl::from_str(u).ok());

        if !parsed_socks.is_empty() {
            let mut ea = EndpointAddr::new(eid);
            for sock in &parsed_socks {
                ea = ea.with_ip_addr(*sock);
            }
            direct_candidates.push((eid_hex.clone(), ea, true));
        }

        if parsed_relay.is_some() || parsed_socks.is_empty() {
            let mut ea = EndpointAddr::new(eid);
            for sock in &parsed_socks {
                ea = ea.with_ip_addr(*sock);
            }
            if let Some(ru) = parsed_relay {
                ea = ea.with_relay_url(ru);
            }
            relay_candidates.push((eid_hex, ea, false));
        }
    }

    direct_candidates.extend(relay_candidates);
    if direct_candidates.is_empty() {
        return Err(IrohFfiError::Failure {
            msg: "seed_peers_json contained no usable peers".to_string(),
        });
    }
    Ok(direct_candidates)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BootstrapTrustState {
    last_bootstrap_seq: Option<u64>,
    last_release_seq: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CloudSliceRequestJson {
    pub source: RemoteSourceConfig,
    #[serde(default)]
    pub bbox: Option<[f64; 4]>,
    #[serde(default)]
    pub max_zoom: Option<u32>,
    #[serde(default)]
    pub bullseye_locations: Vec<BullseyeLocation>,
    #[serde(default)]
    pub metadata: Option<MinimalZimMetadata>,
    #[serde(default)]
    pub max_gap_bytes: Option<u64>,
    #[serde(default)]
    pub max_span_bytes: Option<usize>,
    #[serde(default)]
    pub expected_tile_blake3: Option<HashMap<String, String>>,
    #[serde(default)]
    pub inline_zim_idx_json: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SeedGateLeaseCallJson {
    pub seed_gate_url: String,
    #[serde(default)]
    pub lease_request: Option<SeedGateLeaseRequest>,
    #[serde(default)]
    pub requested_filename: Option<String>,
    #[serde(default)]
    pub requested_blake3_root: Option<String>,
    #[serde(default)]
    pub invite_token: Option<String>,
    #[serde(default)]
    pub network_mode: Option<String>,
    #[serde(default)]
    pub relay_mode: Option<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
}

#[uniffi::export]
pub fn encode_mission_qr_ffi(payload_json: String) -> Result<EncodedMissionQr, IrohFfiError> {
    let payload: MissionQrPayload =
        serde_json::from_str(&payload_json).map_err(|e| IrohFfiError::Failure {
            msg: format!("invalid MissionQrPayload JSON: {e}"),
        })?;
    let bytes = payload.validate_qr_budget()?;
    let uri = payload.encode_uri()?;
    let mode = if payload.m.is_some() || bytes > INLINE_QR_PIVOT_BYTES {
        "manifest".to_string()
    } else {
        "inline".to_string()
    };
    let (_ver, qr_svg) = encode_qr_svg(&uri, 240, 4).map_err(|e| IrohFfiError::Failure {
        msg: format!("QR SVG encode failed: {e}"),
    })?;
    Ok(EncodedMissionQr {
        uri,
        bytes: bytes as u32,
        mode,
        qr_svg,
    })
}

#[uniffi::export]
pub fn decode_mission_qr_ffi(uri: String) -> Result<String, IrohFfiError> {
    let payload = MissionQrPayload::decode_uri(&uri)?;
    let _ = payload.validate_qr_budget()?;
    serde_json::to_string(&payload).map_err(|e| IrohFfiError::Failure {
        msg: format!("serialize MissionQrPayload: {e}"),
    })
}

#[uniffi::export]
pub fn evaluate_guardrails_ffi(
    idle_secs: u64,
    battery_pct: u8,
    charging: bool,
) -> GuardrailDecision {
    if idle_secs >= 600 {
        return GuardrailDecision {
            should_stop: true,
            reason: "idle_timeout_600s".to_string(),
        };
    }
    if !charging && battery_pct < 20 {
        return GuardrailDecision {
            should_stop: true,
            reason: "low_battery_under_20pct".to_string(),
        };
    }
    if charging && battery_pct < 20 {
        return GuardrailDecision {
            should_stop: false,
            reason: "low_battery_charging".to_string(),
        };
    }
    GuardrailDecision {
        should_stop: false,
        reason: "ok".to_string(),
    }
}

#[uniffi::export]
pub fn select_transport_ffi(
    platform: String,
    on_shared_lan: bool,
    has_cell_signal: bool,
) -> TransportRecommendation {
    let plat = platform.trim().to_ascii_lowercase();
    if plat == "server" || on_shared_lan {
        return TransportRecommendation {
            mode: "lan_direct".to_string(),
            prompt_hotspot: false,
            supports_one_scan_qr: true,
            fallback_mode: "http_drop".to_string(),
        };
    }
    match plat.as_str() {
        "android" => TransportRecommendation {
            mode: "android_local_only_hotspot".to_string(),
            prompt_hotspot: true,
            supports_one_scan_qr: true,
            fallback_mode: "http_drop".to_string(),
        },
        "ios" => TransportRecommendation {
            mode: "ios_guided_hotspot_or_multipeer".to_string(),
            prompt_hotspot: true,
            supports_one_scan_qr: true,
            fallback_mode: if has_cell_signal {
                "personal_hotspot_or_http_drop".to_string()
            } else {
                "http_drop".to_string()
            },
        },
        _ => TransportRecommendation {
            mode: "http_drop".to_string(),
            prompt_hotspot: false,
            supports_one_scan_qr: false,
            fallback_mode: "http_drop".to_string(),
        },
    }
}

/// Lightweight standalone `127.0.0.1` loopback HTTP/ZIM server backed ONLY by a minimal
/// Tokio runtime, [`ZimRegistry`], and [`MobileLoopbackServer`].
///
/// Intentionally initializes **ZERO** `iroh::Endpoint`, **ZERO** `netwatch` interface probes,
/// **ZERO** UDP sockets, and **ZERO** filesystem state so mobile cold-launch (especially iOS
/// App Store Guideline 5.1.1 compliance) never triggers a Local Network privacy prompt.
#[derive(uniffi::Object)]
pub struct StandaloneLoopbackServer {
    zim_registry: Arc<ZimRegistry>,
    /// Declared before `rt` so `MobileLoopbackServer::drop` aborts the Axum task while the
    /// Tokio runtime is still alive.
    server: Mutex<Option<MobileLoopbackServer>>,
    origin_allowlist: RwLock<Vec<String>>,
    rt: Arc<Runtime>,
}

#[uniffi::export]
impl StandaloneLoopbackServer {
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, IrohFfiError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_name("nosignal-loopback")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("standalone loopback tokio runtime init failed: {e}"),
            })?;

        Ok(Arc::new(Self {
            zim_registry: Arc::new(ZimRegistry::new()),
            server: Mutex::new(None),
            origin_allowlist: RwLock::new(Vec::new()),
            rt: Arc::new(rt),
        }))
    }

    pub fn start(
        &self,
        port: u16,
        origin_allowlist: Vec<String>,
    ) -> Result<LoopbackStatusFfi, IrohFfiError> {
        let sanitized_origins: Vec<String> = origin_allowlist
            .into_iter()
            .map(|o| o.trim().to_string())
            .filter(|o| {
                !o.is_empty()
                    && o != "*"
                    && !o.eq_ignore_ascii_case("null")
                    && !o.contains('\r')
                    && !o.contains('\n')
            })
            .collect();

        let mut slot = self.server.lock();
        if let Some(ref existing) = *slot {
            if port == 0 || port == existing.port {
                let archives = self.list_registered_zims();
                return Ok(LoopbackStatusFfi {
                    base_url: existing.base_url(),
                    port: existing.port,
                    archive_count: archives.len() as u32,
                    rust_zim_engine: true,
                    archives,
                });
            }
            if let Some(mut old) = slot.take() {
                self.rt.block_on(old.shutdown_and_wait());
            }
        }

        *self.origin_allowlist.write() = sanitized_origins.clone();
        let state = MobileLoopbackState {
            registry: Arc::clone(&self.zim_registry),
            // Standalone loopback has no mesh control token, so /api/control/* fails closed (401).
            guard: Arc::new(LoopbackSessionGuard::new(String::new())),
            endpoint_id: None,
            extra_allowed_origins: Arc::new(sanitized_origins),
        };
        let spawned = self
            .rt
            .block_on(MobileLoopbackServer::spawn(port, state))?;
        let base_url = spawned.base_url();
        let bound_port = spawned.port;
        *slot = Some(spawned);

        let archives = self.list_registered_zims();
        Ok(LoopbackStatusFfi {
            base_url,
            port: bound_port,
            archive_count: archives.len() as u32,
            rust_zim_engine: true,
            archives,
        })
    }

    pub fn stop(&self) {
        let mut slot = self.server.lock();
        if let Some(mut srv) = slot.take() {
            self.rt.block_on(srv.shutdown_and_wait());
        }
    }

    pub fn status(&self) -> LoopbackStatusFfi {
        let slot = self.server.lock();
        let archives = self.list_registered_zims();
        match slot.as_ref() {
            Some(srv) => LoopbackStatusFfi {
                base_url: srv.base_url(),
                port: srv.port,
                archive_count: archives.len() as u32,
                rust_zim_engine: true,
                archives,
            },
            None => LoopbackStatusFfi {
                base_url: String::new(),
                port: 0,
                archive_count: archives.len() as u32,
                rust_zim_engine: true,
                archives,
            },
        }
    }

    pub fn register_zim_path(
        &self,
        archive_id: String,
        path: String,
    ) -> Result<ArchiveSummaryFfi, IrohFfiError> {
        let id_override = if archive_id.trim().is_empty() {
            None
        } else {
            Some(archive_id.as_str())
        };
        let summary = self
            .zim_registry
            .register_path_with_id(id_override, Path::new(&path), None, "internal")
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("standalone register_zim_path failed: {e}"),
            })?;
        Ok(ArchiveSummaryFfi::from(summary))
    }

    pub fn unregister_zim(&self, archive_id: String) -> bool {
        self.zim_registry.unregister(&archive_id)
    }

    pub fn list_registered_zims(&self) -> Vec<ArchiveSummaryFfi> {
        self.zim_registry
            .list_summaries(false)
            .into_iter()
            .map(ArchiveSummaryFfi::from)
            .collect()
    }
}

#[derive(uniffi::Object)]
pub struct NoSignalMeshNode {
    rt: Arc<Runtime>,
    state_dir: PathBuf,
    blobs_dir: PathBuf,
    relay_mode: RwLock<String>,
    mesh_router: RwLock<MeshRouter>,
    private_sync: RwLock<Arc<PrivateSyncNode>>,
    pub_identity: NodeIdentity,
    active_drop_session: RwLock<Option<DropSessionInfo>>,
    zim_registry: Arc<ZimRegistry>,
    loopback_server: Mutex<Option<MobileLoopbackServer>>,
    drop_http_server: Mutex<Option<MobileDropHttpServer>>,
    active_transfer_cancels: Mutex<Vec<Arc<AtomicBool>>>,
    named_transfer_cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    transfer_progress: RwLock<HashMap<String, TransferProgressSnapshot>>,
}

pub type TerraZimIrohNode = NoSignalMeshNode;

impl NoSignalMeshNode {
    fn current_mesh_router(&self) -> MeshRouter {
        self.mesh_router.read().clone()
    }

    fn current_private_sync(&self) -> Arc<PrivateSyncNode> {
        Arc::clone(&self.private_sync.read())
    }

    fn register_transfer_cancel(&self, keys: &[String], flag: &Arc<AtomicBool>) {
        self.active_transfer_cancels.lock().push(Arc::clone(flag));
        let mut named = self.named_transfer_cancels.lock();
        for k in keys {
            if !k.is_empty() {
                named.insert(k.clone(), Arc::clone(flag));
            }
        }
    }

    fn unregister_transfer_cancel(&self, keys: &[String], flag: &Arc<AtomicBool>) {
        self.active_transfer_cancels
            .lock()
            .retain(|c| !Arc::ptr_eq(c, flag));
        let mut named = self.named_transfer_cancels.lock();
        for k in keys {
            if let Some(existing) = named.get(k) {
                if Arc::ptr_eq(existing, flag) {
                    named.remove(k);
                }
            }
        }
    }

    fn update_transfer_progress(&self, keys: &[String], snap: TransferProgressSnapshot) {
        let mut map = self.transfer_progress.write();
        for k in keys {
            if !k.is_empty() {
                map.insert(k.clone(), snap.clone());
            }
        }
    }
}

#[uniffi::export]
impl NoSignalMeshNode {
    #[uniffi::constructor]
    pub fn new(
        state_dir: String,
        blobs_dir: String,
        relay_mode: String,
    ) -> Result<Arc<Self>, IrohFfiError> {
        ensure_rustls_provider();
        // Bound Tokio worker threads to 2 (max_blocking_threads = 4) per ANDROID_APP_TDD §6
        // to avoid thread oversubscription on 2+6 big.LITTLE Snapdragon 480 cores.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("tokio runtime: {e}"),
            })?;
        let state_path = PathBuf::from(state_dir);
        let blobs_path = PathBuf::from(blobs_dir);

        let (norm_relay, rm, nm) = normalize_relay_mode_str(&relay_mode);
        let use_loopback_only = cfg!(test) && rm == RelayModeConfig::Disabled;

        let pub_identity = NodeIdentity::load_or_create_public(&state_path)?;
        let blob_store = BlobStore::open(&blobs_path)?;
        let policy = PolicyEngine::open(
            &state_path,
            PolicyConfig {
                relay_mode: rm,
                network_mode: nm,
                ..Default::default()
            },
        )
        .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;

        let (mesh_router, private_sync) = rt.block_on(async {
            let mr = MeshRouter::spawn(
                pub_identity.secret_key.clone(),
                blob_store,
                policy,
                RouterConfig {
                    relay_mode: rm,
                    custom_relay_url: None,
                    custom_alpn: None,
                    loopback_only: use_loopback_only,
                    ..Default::default()
                },
            )
            .await?;
            let ps = PrivateSyncNode::spawn(
                &state_path,
                Some(&pub_identity.endpoint_id),
                PrivateSyncConfig {
                    relay_mode: rm,
                    loopback_only: use_loopback_only,
                    ..Default::default()
                },
            )
            .await?;
            Ok::<_, anyhow::Error>((mr, ps))
        })?;

        Ok(Arc::new(Self {
            rt: Arc::new(rt),
            state_dir: state_path,
            blobs_dir: blobs_path,
            relay_mode: RwLock::new(norm_relay.to_string()),
            mesh_router: RwLock::new(mesh_router),
            private_sync: RwLock::new(Arc::new(private_sync)),
            pub_identity,
            active_drop_session: RwLock::new(None),
            zim_registry: Arc::new(ZimRegistry::new()),
            loopback_server: Mutex::new(None),
            drop_http_server: Mutex::new(None),
            active_transfer_cancels: Mutex::new(Vec::new()),
            named_transfer_cancels: Mutex::new(HashMap::new()),
            transfer_progress: RwLock::new(HashMap::new()),
        }))
    }

    /// Hot-swaps the Iroh router's relay mode (`"disabled"` <-> `"default"`) WITHOUT tearing down
    /// `MobileLoopbackServer` or clearing `ZimRegistry`.
    pub fn set_relay_mode(&self, relay_mode: String) -> Result<String, IrohFfiError> {
        let (norm_relay, rm, nm) = normalize_relay_mode_str(&relay_mode);
        if self.relay_mode.read().as_str() == norm_relay {
            return Ok(norm_relay.to_string());
        }

        let use_loopback_only = cfg!(test) && rm == RelayModeConfig::Disabled;
        let existing_acl = self.current_mesh_router().share_scope_allowlist();
        let blob_store = BlobStore::open(&self.blobs_dir)?;
        let policy = PolicyEngine::open(
            &self.state_dir,
            PolicyConfig {
                relay_mode: rm,
                network_mode: nm,
                ..Default::default()
            },
        )
        .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;

        let (new_mr, new_ps) = self.rt.block_on(async {
            let mr = MeshRouter::spawn(
                self.pub_identity.secret_key.clone(),
                blob_store,
                policy,
                RouterConfig {
                    relay_mode: rm,
                    custom_relay_url: None,
                    custom_alpn: None,
                    loopback_only: use_loopback_only,
                    ..Default::default()
                },
            )
            .await?;
            let ps = PrivateSyncNode::spawn(
                &self.state_dir,
                Some(&self.pub_identity.endpoint_id),
                PrivateSyncConfig {
                    relay_mode: rm,
                    loopback_only: use_loopback_only,
                    ..Default::default()
                },
            )
            .await?;
            Ok::<_, anyhow::Error>((mr, ps))
        })?;

        if let Some(acl) = existing_acl {
            new_mr.set_share_scope_allowlist(Some(acl));
        }

        let old_mr = {
            let mut guard = self.mesh_router.write();
            std::mem::replace(&mut *guard, new_mr)
        };
        {
            let mut ps_guard = self.private_sync.write();
            *ps_guard = Arc::new(new_ps);
        }
        *self.relay_mode.write() = norm_relay.to_string();

        // Gracefully shut down the replaced router in the background without blocking callers.
        self.rt.spawn(async move {
            let _ = old_mr.shutdown().await;
        });

        Ok(norm_relay.to_string())
    }

    pub fn get_relay_mode(&self) -> String {
        self.relay_mode.read().clone()
    }

    pub fn get_endpoint_id(&self) -> String {
        self.pub_identity.node_id.clone()
    }

    pub fn get_private_sync_endpoint_id(&self) -> String {
        self.current_private_sync().identity.node_id.clone()
    }

    // --- Pure-Rust ZIM Registry & Loopback Server ---

    pub fn start_loopback_server(
        &self,
        preferred_port: u16,
        session_token: String,
    ) -> Result<LoopbackStatusFfi, IrohFfiError> {
        let mut slot = self.loopback_server.lock();
        if let Some(ref existing) = *slot {
            let archives: Vec<ArchiveSummaryFfi> = self
                .zim_registry
                .list_summaries(false)
                .into_iter()
                .map(ArchiveSummaryFfi::from)
                .collect();
            return Ok(LoopbackStatusFfi {
                base_url: existing.base_url(),
                port: existing.port,
                archive_count: archives.len() as u32,
                rust_zim_engine: true,
                archives,
            });
        }

        let state = MobileLoopbackState {
            registry: Arc::clone(&self.zim_registry),
            guard: Arc::new(LoopbackSessionGuard::new(session_token)),
            endpoint_id: Some(self.pub_identity.node_id.clone()),
            extra_allowed_origins: Arc::new(Vec::new()),
        };
        let server = self
            .rt
            .block_on(MobileLoopbackServer::spawn(preferred_port, state))?;
        let base_url = server.base_url();
        let port = server.port;
        *slot = Some(server);

        let archives: Vec<ArchiveSummaryFfi> = self
            .zim_registry
            .list_summaries(false)
            .into_iter()
            .map(ArchiveSummaryFfi::from)
            .collect();
        Ok(LoopbackStatusFfi {
            base_url,
            port,
            archive_count: archives.len() as u32,
            rust_zim_engine: true,
            archives,
        })
    }

    pub fn stop_loopback_server(&self) {
        let mut slot = self.loopback_server.lock();
        if let Some(mut srv) = slot.take() {
            srv.shutdown();
        }
    }

    pub fn register_zim_path(
        &self,
        path: String,
        idx_path: Option<String>,
        storage_origin: String,
    ) -> Result<ArchiveSummaryFfi, IrohFfiError> {
        let idx_pb = idx_path.map(PathBuf::from);
        let summary = self
            .zim_registry
            .register_path(Path::new(&path), idx_pb.as_deref(), storage_origin)
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("register_zim_path failed: {e}"),
            })?;
        Ok(ArchiveSummaryFfi::from(summary))
    }

    pub fn register_zim_fd(
        &self,
        fd: i32,
        filename: String,
        idx_fd: Option<i32>,
        storage_origin: String,
    ) -> Result<ArchiveSummaryFfi, IrohFfiError> {
        #[cfg(unix)]
        {
            if fd < 0 {
                return Err(IrohFfiError::Failure {
                    msg: format!("invalid POSIX fd: {fd}"),
                });
            }
            if let Some(ifd) = idx_fd {
                if ifd < 0 {
                    return Err(IrohFfiError::Failure {
                        msg: format!("invalid POSIX idx_fd: {ifd}"),
                    });
                }
            }
            // SAFETY: `fd` and optional `idx_fd` were validated `>= 0` above and originate from
            // detached POSIX file descriptors whose ownership transfers to `ZimRegistry`.
            let summary = unsafe {
                self.zim_registry
                    .register_fd(fd, filename, idx_fd, storage_origin)
            }
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("register_zim_fd failed: {e}"),
            })?;
            Ok(ArchiveSummaryFfi::from(summary))
        }
        #[cfg(not(unix))]
        {
            let _ = (fd, filename, idx_fd, storage_origin);
            Err(IrohFfiError::Failure {
                msg: "register_zim_fd is only supported on Unix/Android/iOS targets".to_string(),
            })
        }
    }

    pub fn unregister_zim(&self, archive_id: String) -> bool {
        self.zim_registry.unregister(&archive_id)
    }

    pub fn list_registered_zims(&self) -> Vec<ArchiveSummaryFfi> {
        self.zim_registry
            .list_summaries(false)
            .into_iter()
            .map(ArchiveSummaryFfi::from)
            .collect()
    }

    // --- Read-Only Hotspot Drop HTTP Listener (0.0.0.0:<port>) ---

    pub fn start_drop_http_listener(
        &self,
        port: u16,
        manifest_root: String,
    ) -> Result<DropHttpStatusFfi, IrohFfiError> {
        let root_lc = manifest_root.trim().to_ascii_lowercase();
        if root_lc.len() != 64 || !root_lc.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(IrohFfiError::Failure {
                msg: "manifest_root must be 64 hex chars".to_string(),
            });
        }
        let mut slot = self.drop_http_server.lock();
        if let Some(mut old) = slot.take() {
            old.shutdown();
        }
        let state = MobileDropState {
            state_dir: self.state_dir.clone(),
            manifest_root: root_lc.clone(),
            mesh_router: self.current_mesh_router(),
            registry: Arc::clone(&self.zim_registry),
        };
        let srv = self.rt.block_on(MobileDropHttpServer::spawn(port, state))?;
        let bound_port = srv.port;
        *slot = Some(srv);
        Ok(DropHttpStatusFfi {
            active: true,
            port: bound_port,
            manifest_root: Some(root_lc),
        })
    }

    pub fn stop_drop_http_listener(&self) {
        let mut slot = self.drop_http_server.lock();
        if let Some(mut srv) = slot.take() {
            srv.shutdown();
        }
    }

    // --- Online-Optional: Signed Bootstrap/Catalog + Seed-Gate + BYO Cloud ---

    pub fn verify_and_fetch_bootstrap(
        &self,
        bootstrap_url: String,
        trusted_pubkeys_hex: Vec<String>,
    ) -> Result<String, IrohFfiError> {
        let client = build_mobile_http_client()?;
        let raw_body = self.rt.block_on(async {
            let resp = client
                .get(bootstrap_url.trim())
                .send()
                .await
                .map_err(|e| IrohFfiError::Failure {
                    msg: format!("bootstrap HTTP fetch failed: {e}"),
                })?;
            if !resp.status().is_success() {
                return Err(IrohFfiError::Failure {
                    msg: format!("bootstrap HTTP status {}", resp.status()),
                });
            }
            resp.text().await.map_err(|e| IrohFfiError::Failure {
                msg: format!("bootstrap body read failed: {e}"),
            })
        })?;

        let trust_policy = CatalogTrustPolicy {
            trusted_publisher_keys: trusted_pubkeys_hex.clone(),
            allow_unpinned_community_keys: trusted_pubkeys_hex.is_empty(),
        };
        let trust_state_path = self.state_dir.join("bootstrap_trust_state.json");
        let mut trust_state: BootstrapTrustState = fs::read_to_string(&trust_state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        let now = chrono::Utc::now();
        let val: serde_json::Value =
            serde_json::from_str(&raw_body).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid signed catalog JSON: {e}"),
            })?;
        // Signed* structs use #[serde(flatten)] so `schema` lives at top level.
        let schema = val
            .get("schema")
            .and_then(|s| s.as_str())
            .or_else(|| {
                val.get("payload")
                    .and_then(|p| p.get("schema"))
                    .and_then(|s| s.as_str())
            })
            .unwrap_or("");

        if schema == NOSIGNAL_BOOTSTRAP_SCHEMA {
            let (_tier, parsed) = verify_nosignal_bootstrap_json_with_trust(
                &val,
                &trust_policy,
                trust_state.last_bootstrap_seq,
                now,
            )
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("nosignal bootstrap verification failed ({}): {e}", e.code()),
            })?;
            if let Some(seq) = parsed.payload.catalog_seq {
                trust_state.last_bootstrap_seq = Some(seq);
            }
            let _ = fs::create_dir_all(&self.state_dir);
            let _ = fs::write(
                &trust_state_path,
                serde_json::to_vec_pretty(&trust_state).unwrap_or_default(),
            );
            serde_json::to_string(&val).map_err(|e| IrohFfiError::Failure {
                msg: format!("serialize verified nosignal bootstrap: {e}"),
            })
        } else if schema == RELEASE_DELTAS_SCHEMA
            || schema == "openmapzim.catalog.v1"
            || schema == "nosignal.catalog.v1"
        {
            let catalog: SignedReleaseCatalog =
                serde_json::from_value(val).map_err(|e| IrohFfiError::Failure {
                    msg: format!("invalid SignedReleaseCatalog: {e}"),
                })?;
            let outcome = verify_release_catalog(
                &catalog,
                &trust_policy,
                trust_state.last_release_seq,
                now,
            )
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("release catalog verification failed ({}): {e}", e.code()),
            })?;
            trust_state.last_release_seq = Some(outcome.catalog_seq);
            let _ = fs::create_dir_all(&self.state_dir);
            let _ = fs::write(
                &trust_state_path,
                serde_json::to_vec_pretty(&trust_state).unwrap_or_default(),
            );
            serde_json::to_string(&catalog).map_err(|e| IrohFfiError::Failure {
                msg: format!("serialize verified release catalog: {e}"),
            })
        } else {
            let catalog: SignedBootstrapCatalog =
                serde_json::from_value(val).map_err(|e| IrohFfiError::Failure {
                    msg: format!("invalid SignedBootstrapCatalog: {e}"),
                })?;
            verify_bootstrap_catalog_with_trust(
                &catalog,
                &trust_policy,
                trust_state.last_bootstrap_seq,
                now,
            )
            .map_err(|e| IrohFfiError::Failure {
                msg: format!("bootstrap catalog verification failed ({}): {e}", e.code()),
            })?;
            if let Some(seq) = catalog.payload.catalog_seq {
                trust_state.last_bootstrap_seq = Some(seq);
            }
            let _ = fs::create_dir_all(&self.state_dir);
            let _ = fs::write(
                &trust_state_path,
                serde_json::to_vec_pretty(&trust_state).unwrap_or_default(),
            );
            serde_json::to_string(&catalog).map_err(|e| IrohFfiError::Failure {
                msg: format!("serialize verified bootstrap catalog: {e}"),
            })
        }
    }

    pub fn fetch_remote_catalog_json(&self, base_url: String) -> Result<String, IrohFfiError> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let url = if trimmed.ends_with(".json") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/api/catalog.json")
        };
        let client = build_mobile_http_client()?;
        let text = self.rt.block_on(async {
            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| IrohFfiError::Failure {
                    msg: format!("remote catalog fetch failed: {e}"),
                })?;
            if !resp.status().is_success() {
                return Err(IrohFfiError::Failure {
                    msg: format!("remote catalog HTTP status {}", resp.status()),
                });
            }
            resp.text().await.map_err(|e| IrohFfiError::Failure {
                msg: format!("remote catalog body read failed: {e}"),
            })
        })?;
        // Validate JSON syntax before returning across FFI
        let _: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| IrohFfiError::Failure {
                msg: format!("remote catalog is not valid JSON: {e}"),
            })?;
        Ok(text)
    }

    pub fn request_seed_gate_lease_json(&self, req_json: String) -> Result<String, IrohFfiError> {
        let parsed: SeedGateLeaseCallJson =
            serde_json::from_str(&req_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid seed-gate lease request JSON: {e}"),
            })?;

        let mut lease_req = match parsed.lease_request {
            Some(r) => r,
            None => SeedGateLeaseRequest {
                endpoint_id: self.pub_identity.node_id.clone(),
                timestamp_utc: chrono::Utc::now().to_rfc3339(),
                nonce: format!(
                    "{:016x}{:016x}",
                    rand::random::<u64>(),
                    rand::random::<u64>()
                ),
                network_mode: parsed
                    .network_mode
                    .unwrap_or_else(|| "internet_mesh".to_string()),
                relay_mode: parsed.relay_mode.unwrap_or_else(|| "default".to_string()),
                requested_filename: parsed.requested_filename.ok_or_else(|| {
                    IrohFfiError::Failure {
                        msg: "requested_filename is required".to_string(),
                    }
                })?,
                requested_blake3_root: parsed.requested_blake3_root.unwrap_or_default(),
                invite_token: parsed.invite_token,
                relay_url: parsed.relay_url,
                client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                signature_alg: "ed25519".to_string(),
                signature: String::new(),
            },
        };
        if lease_req.endpoint_id.trim().is_empty() {
            lease_req.endpoint_id = self.pub_identity.node_id.clone();
        }
        sign_lease_request(&self.pub_identity.secret_key, &mut lease_req)?;

        let trimmed = parsed.seed_gate_url.trim().trim_end_matches('/');
        let endpoint = if trimmed.ends_with("/lease") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/api/seed-gate/lease")
        };

        let client = build_mobile_http_client()?;
        let body_bytes = serde_json::to_vec(&lease_req).map_err(|e| IrohFfiError::Failure {
            msg: format!("serialize lease request: {e}"),
        })?;
        self.rt.block_on(async {
            let resp = client
                .post(&endpoint)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body_bytes)
                .send()
                .await
                .map_err(|e| IrohFfiError::Failure {
                    msg: format!("seed-gate POST failed: {e}"),
                })?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| IrohFfiError::Failure {
                msg: format!("seed-gate response read failed: {e}"),
            })?;
            if !status.is_success() {
                return Err(IrohFfiError::Failure {
                    msg: format!("seed-gate lease denied ({status}): {text}"),
                });
            }
            Ok(text)
        })
    }

    pub fn pull_remote_range_slice(
        &self,
        req_json: String,
        output_zim_path: String,
    ) -> Result<CloudSliceResultFfi, IrohFfiError> {
        let req: CloudSliceRequestJson =
            serde_json::from_str(&req_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid CloudSliceRequestJson: {e}"),
            })?;
        let quota_warning_15gb = req.source.quota_warning_15gb().is_some();
        let (zim_reader, idx_reader_opt) = req.source.build_readers()?;

        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.active_transfer_cancels
            .lock()
            .push(Arc::clone(&cancel_flag));

        let result = self.rt.block_on(async {
            if cancel_flag.load(Ordering::SeqCst) {
                return Err(IrohFfiError::Failure {
                    msg: "transfer cancelled".to_string(),
                });
            }
            let idx: ZimSpatialIndex = if let Some(ref inline_json) = req.inline_zim_idx_json {
                serde_json::from_str(inline_json).map_err(|e| IrohFfiError::Failure {
                    msg: format!("invalid inline_zim_idx_json: {e}"),
                })?
            } else if let Some(idx_reader) = idx_reader_opt {
                fetch_remote_zim_idx(idx_reader.as_ref()).await?
            } else {
                return Err(IrohFfiError::Failure {
                    msg: "remote .zim.idx reader or inline_zim_idx_json is required".to_string(),
                });
            };

            if cancel_flag.load(Ordering::SeqCst) {
                return Err(IrohFfiError::Failure {
                    msg: "transfer cancelled".to_string(),
                });
            }

            let slices = if !req.bullseye_locations.is_empty() {
                select_tiles_for_bullseye(&idx, &req.bullseye_locations)
            } else if let Some([w, s, e, n]) = req.bbox {
                select_tiles_for_bbox(&idx, w, s, e, n, req.max_zoom)
            } else {
                select_tiles_for_bbox(&idx, -180.0, -90.0, 180.0, 90.0, req.max_zoom)
            };

            let meta = req.metadata.unwrap_or_else(|| MinimalZimMetadata {
                name: idx
                    .zim_filename
                    .strip_suffix(".zim")
                    .unwrap_or(&idx.zim_filename)
                    .to_string(),
                title: idx
                    .title
                    .clone()
                    .unwrap_or_else(|| "NoSignalMaps Cloud Slice".to_string()),
                region: idx.region.clone(),
                bounds: req.bbox.or(idx.bounds),
                ..Default::default()
            });

            let max_gap = req.max_gap_bytes.unwrap_or(64 * 1024);
            let max_span = req.max_span_bytes.unwrap_or(4 * 1024 * 1024);
            let out_path = Path::new(&output_zim_path);

            let (zim_size_bytes, stats) = pull_remote_slices_to_zim(
                zim_reader.as_ref(),
                &slices,
                max_gap,
                max_span,
                out_path,
                &meta,
                req.expected_tile_blake3.as_ref(),
            )
            .await?;

            Ok(CloudSliceResultFfi {
                output_path: output_zim_path.clone(),
                zim_size_bytes,
                tiles_pulled: stats.tiles_pulled as u32,
                span_count: stats.span_count as u32,
                raw_tile_bytes: stats.raw_tile_bytes,
                coalesced_transfer_bytes: stats.coalesced_transfer_bytes,
                quota_warning_15gb,
            })
        });

        self.active_transfer_cancels
            .lock()
            .retain(|c| !Arc::ptr_eq(c, &cancel_flag));
        result
    }

    /// Pulls a complete BLAKE3/BAO-verified pack over Iroh QUIC from one or more seed peers
    /// (`direct_addrs` tried first, then relay), persisting verified 16 KiB BAO chunks for
    /// crash/cancel resume and atomically renaming `<output_path>.part` -> `output_path`.
    pub fn pull_mesh_blob_to_file(
        &self,
        blake3_root: String,
        expected_size: u64,
        seed_peers_json: String,
        output_path: String,
    ) -> Result<MeshBlobPullResultFfi, IrohFfiError> {
        let root_lc = blake3_root.trim().to_ascii_lowercase();
        let raw_root = hex::decode(&root_lc).map_err(|e| IrohFfiError::Failure {
            msg: format!("invalid blake3_root hex: {e}"),
        })?;
        let root_arr: [u8; 32] = raw_root.try_into().map_err(|_| IrohFfiError::Failure {
            msg: "blake3_root must be 32 bytes (64 hex chars)".to_string(),
        })?;

        let peers: Vec<SeedPeerInput> =
            serde_json::from_str(&seed_peers_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid seed_peers_json: {e}"),
            })?;
        let candidates = build_seed_peer_candidates(&peers)?;

        let progress_keys = vec![root_lc.clone(), output_path.clone()];
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.register_transfer_cancel(&progress_keys, &cancel_flag);
        self.update_transfer_progress(
            &progress_keys,
            TransferProgressSnapshot {
                transfer_id: root_lc.clone(),
                state: "running".to_string(),
                bytes_done: 0,
                bytes_total: expected_size,
                percent: 0.0,
                speed_bps: 0,
                transport_path: "iroh_p2p".to_string(),
                peer_endpoint_id: None,
                error: None,
            },
        );

        let router = self.current_mesh_router();
        let t_start = Instant::now();
        let result = self.rt.block_on(async {
            let chunk_size: u64 = if expected_size > 16 * 1024 * 1024 {
                (2 * 1024 * 1024).min(MAX_RANGE_LENGTH_BYTES as u64)
            } else {
                (1024 * 1024).min(MAX_RANGE_LENGTH_BYTES as u64)
            };
            let chunk_size = ((chunk_size / BAO_CHUNK_GROUP_BYTES as u64).max(1))
                * BAO_CHUNK_GROUP_BYTES as u64;

            let mut total_size = expected_size;
            let mut active_peer_idx: Option<usize> = None;
            let mut transport_path = "iroh_p2p".to_string();
            let mut peer_endpoint_id = String::new();
            let mut offset: u64 = 0;

            loop {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(IrohFfiError::Failure {
                        msg: "transfer cancelled".to_string(),
                    });
                }
                if total_size > 0 && offset >= total_size {
                    break;
                }

                let req_len = if total_size > 0 {
                    (total_size - offset).min(chunk_size)
                } else {
                    chunk_size
                };

                // Skip network fetch if this range is already verified in local BlobStore (resume).
                let already_verified = total_size > 0
                    && router
                        .blob_store
                        .load_bitfield(&root_arr)
                        .ok()
                        .map(|bf| {
                            bf.size_bytes == total_size && bf.is_byte_range_verified(offset, req_len)
                        })
                        .unwrap_or(false);

                if !already_verified {
                    let mut order: Vec<usize> = Vec::with_capacity(candidates.len());
                    if let Some(idx) = active_peer_idx {
                        order.push(idx);
                    }
                    for i in 0..candidates.len() {
                        if Some(i) != active_peer_idx {
                            order.push(i);
                        }
                    }

                    let mut last_err = String::new();
                    let mut fetched = false;
                    for idx in order {
                        if cancel_flag.load(Ordering::SeqCst) {
                            return Err(IrohFfiError::Failure {
                                msg: "transfer cancelled".to_string(),
                            });
                        }
                        let (ref eid_hex, ref ea, is_direct_only) = candidates[idx];
                        let timeout_dur = if is_direct_only {
                            Duration::from_secs(5)
                        } else {
                            Duration::from_secs(30)
                        };
                        match tokio::time::timeout(
                            timeout_dur,
                            router.fetch_verified_bao_range_detailed(
                                ea.clone(),
                                &root_arr,
                                offset,
                                req_len,
                                1,
                            ),
                        )
                        .await
                        {
                            Ok(Ok((sz, _groups, path_kind, _rtt))) => {
                                if total_size == 0 {
                                    total_size = sz;
                                } else if sz != total_size {
                                    return Err(IrohFfiError::Failure {
                                        msg: format!(
                                            "remote blob size mismatch: expected {total_size}, got {sz}"
                                        ),
                                    });
                                }
                                active_peer_idx = Some(idx);
                                peer_endpoint_id = eid_hex.clone();
                                transport_path = normalize_transport_path(&path_kind);
                                fetched = true;
                                break;
                            }
                            Ok(Err(e)) => {
                                last_err = format!("peer {} failed: {e}", &eid_hex[..eid_hex.len().min(12)]);
                            }
                            Err(_) => {
                                last_err = format!("peer {} timed out", &eid_hex[..eid_hex.len().min(12)]);
                            }
                        }
                    }
                    if !fetched {
                        return Err(IrohFfiError::Failure {
                            msg: format!("all mesh seed peers failed at offset {offset}: {last_err}"),
                        });
                    }
                }

                let advance = if total_size > 0 {
                    (total_size - offset).min(req_len)
                } else {
                    break;
                };
                offset = offset.saturating_add(advance);
                let elapsed_s = t_start.elapsed().as_secs_f64().max(0.001);
                let pct = if total_size > 0 {
                    ((offset as f64 / total_size as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                self.update_transfer_progress(
                    &progress_keys,
                    TransferProgressSnapshot {
                        transfer_id: root_lc.clone(),
                        state: "running".to_string(),
                        bytes_done: offset,
                        bytes_total: total_size,
                        percent: pct,
                        speed_bps: (offset as f64 / elapsed_s) as u64,
                        transport_path: transport_path.clone(),
                        peer_endpoint_id: if peer_endpoint_id.is_empty() {
                            None
                        } else {
                            Some(peer_endpoint_id.clone())
                        },
                        error: None,
                    },
                );
            }

            if cancel_flag.load(Ordering::SeqCst) {
                return Err(IrohFfiError::Failure {
                    msg: "transfer cancelled".to_string(),
                });
            }

            // Stream-copy from verified BlobStore into <output_path>.part while verifying full BLAKE3.
            let out_pb = PathBuf::from(&output_path);
            if let Some(parent) = out_pb.parent() {
                fs::create_dir_all(parent).map_err(|e| IrohFfiError::Failure {
                    msg: format!("create output parent dir: {e}"),
                })?;
            }
            let part_pb = PathBuf::from(format!("{output_path}.part"));
            let paths = router.blob_store.blob_paths(&root_arr);
            let mut src = File::open(&paths.data_path).map_err(|e| IrohFfiError::Failure {
                msg: format!("open verified blob data: {e}"),
            })?;
            let mut dst = File::create(&part_pb).map_err(|e| IrohFfiError::Failure {
                msg: format!("create part file: {e}"),
            })?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut written: u64 = 0;
            while written < total_size {
                let to_read = ((total_size - written) as usize).min(buf.len());
                let n = src.read(&mut buf[..to_read]).map_err(|e| IrohFfiError::Failure {
                    msg: format!("read verified blob data: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                dst.write_all(&buf[..n]).map_err(|e| IrohFfiError::Failure {
                    msg: format!("write part file: {e}"),
                })?;
                written += n as u64;
            }
            dst.sync_all().map_err(|e| IrohFfiError::Failure {
                msg: format!("sync part file: {e}"),
            })?;
            drop(dst);

            let computed = hasher.finalize();
            if computed.as_bytes() != &root_arr || written != total_size {
                let _ = fs::remove_file(&part_pb);
                return Err(IrohFfiError::Failure {
                    msg: format!(
                        "BLAKE3 verification failed on output: expected {root_lc} ({total_size} B), got {} ({written} B)",
                        computed.to_hex()
                    ),
                });
            }

            fs::rename(&part_pb, &out_pb).map_err(|e| IrohFfiError::Failure {
                msg: format!("atomic rename .part -> output_path failed: {e}"),
            })?;

            Ok(MeshBlobPullResultFfi {
                output_path: output_path.clone(),
                bytes_written: written,
                blake3_root: root_lc.clone(),
                transport_path: transport_path.clone(),
                peer_endpoint_id: peer_endpoint_id.clone(),
                elapsed_ms: t_start.elapsed().as_millis() as u64,
            })
        });

        self.unregister_transfer_cancel(&progress_keys, &cancel_flag);
        match &result {
            Ok(res) => {
                let elapsed_s = (res.elapsed_ms as f64 / 1000.0).max(0.001);
                self.update_transfer_progress(
                    &progress_keys,
                    TransferProgressSnapshot {
                        transfer_id: root_lc,
                        state: "completed".to_string(),
                        bytes_done: res.bytes_written,
                        bytes_total: res.bytes_written,
                        percent: 100.0,
                        speed_bps: (res.bytes_written as f64 / elapsed_s) as u64,
                        transport_path: res.transport_path.clone(),
                        peer_endpoint_id: if res.peer_endpoint_id.is_empty() {
                            None
                        } else {
                            Some(res.peer_endpoint_id.clone())
                        },
                        error: None,
                    },
                );
            }
            Err(err) => {
                let cancelled = cancel_flag.load(Ordering::SeqCst);
                self.update_transfer_progress(
                    &progress_keys,
                    TransferProgressSnapshot {
                        transfer_id: root_lc,
                        state: if cancelled { "cancelled" } else { "failed" }.to_string(),
                        bytes_done: 0,
                        bytes_total: expected_size,
                        percent: 0.0,
                        speed_bps: 0,
                        transport_path: "iroh_p2p".to_string(),
                        peer_endpoint_id: None,
                        error: Some(err.to_string()),
                    },
                );
            }
        }
        result
    }

    /// Streams an HTTP/HTTPS download directly via Rust `reqwest` (supporting cleartext RFC1918
    /// LAN/hotspot URLs without Android WebView cleartext restrictions, HTTP 206 `.part` resume,
    /// automatic HTTP 416 stale-`.part` reset, progress polling, and cooperative cancellation).
    pub fn download_http_to_file(
        &self,
        url: String,
        output_path: String,
        transfer_id: String,
    ) -> Result<HttpDownloadResultFfi, IrohFfiError> {
        let tid = if transfer_id.trim().is_empty() {
            output_path.clone()
        } else {
            transfer_id.trim().to_string()
        };
        let progress_keys = vec![tid.clone(), output_path.clone()];
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.register_transfer_cancel(&progress_keys, &cancel_flag);
        let client = build_mobile_download_client()?;
        let t_start = Instant::now();

        let out_pb = PathBuf::from(&output_path);
        if let Some(parent) = out_pb.parent() {
            fs::create_dir_all(parent).map_err(|e| IrohFfiError::Failure {
                msg: format!("create download parent dir: {e}"),
            })?;
        }
        let part_pb = PathBuf::from(format!("{output_path}.part"));

        let result = self.rt.block_on(async {
            let mut existing_bytes = fs::metadata(&part_pb).map(|m| m.len()).unwrap_or(0);
            let mut attempt = 0u8;
            let mut resp = loop {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Err(IrohFfiError::Failure {
                        msg: "transfer cancelled".to_string(),
                    });
                }
                let mut req = client.get(url.trim());
                if existing_bytes > 0 {
                    req = req.header(reqwest::header::RANGE, format!("bytes={existing_bytes}-"));
                }
                let r = req.send().await.map_err(|e| IrohFfiError::Failure {
                    msg: format!("HTTP download request failed: {e}"),
                })?;
                if r.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                    && existing_bytes > 0
                    && attempt == 0
                {
                    let _ = fs::remove_file(&part_pb);
                    existing_bytes = 0;
                    attempt += 1;
                    continue;
                }
                break r;
            };

            let status = resp.status();
            let status_code = status.as_u16();
            if !status.is_success() && status != reqwest::StatusCode::PARTIAL_CONTENT {
                return Err(IrohFfiError::Failure {
                    msg: format!("HTTP download failed with status {status_code}"),
                });
            }

            let is_partial = status == reqwest::StatusCode::PARTIAL_CONTENT && existing_bytes > 0;
            let resumed_from_bytes = if is_partial { existing_bytes } else { 0 };
            let content_len = resp.content_length();
            let content_range_total = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total);
            let total_bytes = if is_partial {
                content_range_total
                    .or_else(|| content_len.map(|cl| resumed_from_bytes.saturating_add(cl)))
                    .unwrap_or(0)
            } else {
                content_len.unwrap_or(0)
            };

            let mut file = if is_partial {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .open(&part_pb)
                    .map_err(|e| IrohFfiError::Failure {
                        msg: format!("open .part for resume: {e}"),
                    })?;
                f.seek(SeekFrom::End(0)).map_err(|e| IrohFfiError::Failure {
                    msg: format!("seek .part end: {e}"),
                })?;
                f
            } else {
                File::create(&part_pb).map_err(|e| IrohFfiError::Failure {
                    msg: format!("create .part file: {e}"),
                })?
            };

            let mut bytes_written = resumed_from_bytes;
            let mut last_progress_update = Instant::now();
            self.update_transfer_progress(
                &progress_keys,
                TransferProgressSnapshot {
                    transfer_id: tid.clone(),
                    state: "running".to_string(),
                    bytes_done: bytes_written,
                    bytes_total: total_bytes,
                    percent: if total_bytes > 0 {
                        ((bytes_written as f64 / total_bytes as f64) * 100.0).min(100.0)
                    } else {
                        0.0
                    },
                    speed_bps: 0,
                    transport_path: "http_direct".to_string(),
                    peer_endpoint_id: None,
                    error: None,
                },
            );

            while let Some(chunk) = resp.chunk().await.map_err(|e| IrohFfiError::Failure {
                msg: format!("HTTP stream read error: {e}"),
            })? {
                if cancel_flag.load(Ordering::SeqCst) {
                    let _ = file.flush();
                    return Err(IrohFfiError::Failure {
                        msg: "transfer cancelled".to_string(),
                    });
                }
                file.write_all(&chunk).map_err(|e| IrohFfiError::Failure {
                    msg: format!("write .part chunk: {e}"),
                })?;
                bytes_written = bytes_written.saturating_add(chunk.len() as u64);

                if last_progress_update.elapsed() >= Duration::from_millis(200) {
                    last_progress_update = Instant::now();
                    let session_bytes = bytes_written.saturating_sub(resumed_from_bytes);
                    let elapsed_s = t_start.elapsed().as_secs_f64().max(0.001);
                    let pct = if total_bytes > 0 {
                        ((bytes_written as f64 / total_bytes as f64) * 100.0).min(100.0)
                    } else {
                        0.0
                    };
                    self.update_transfer_progress(
                        &progress_keys,
                        TransferProgressSnapshot {
                            transfer_id: tid.clone(),
                            state: "running".to_string(),
                            bytes_done: bytes_written,
                            bytes_total: total_bytes,
                            percent: pct,
                            speed_bps: (session_bytes as f64 / elapsed_s) as u64,
                            transport_path: "http_direct".to_string(),
                            peer_endpoint_id: None,
                            error: None,
                        },
                    );
                }
            }

            file.sync_all().map_err(|e| IrohFfiError::Failure {
                msg: format!("sync .part file: {e}"),
            })?;
            drop(file);

            fs::rename(&part_pb, &out_pb).map_err(|e| IrohFfiError::Failure {
                msg: format!("atomic rename .part -> output_path: {e}"),
            })?;

            let final_total = if total_bytes > 0 {
                total_bytes
            } else {
                bytes_written
            };
            Ok(HttpDownloadResultFfi {
                output_path: output_path.clone(),
                bytes_written,
                total_bytes: final_total,
                resumed_from_bytes,
                http_status: status_code,
                elapsed_ms: t_start.elapsed().as_millis() as u64,
            })
        });

        self.unregister_transfer_cancel(&progress_keys, &cancel_flag);
        match &result {
            Ok(res) => {
                let elapsed_s = (res.elapsed_ms as f64 / 1000.0).max(0.001);
                let session_bytes = res.bytes_written.saturating_sub(res.resumed_from_bytes);
                self.update_transfer_progress(
                    &progress_keys,
                    TransferProgressSnapshot {
                        transfer_id: tid,
                        state: "completed".to_string(),
                        bytes_done: res.bytes_written,
                        bytes_total: res.total_bytes,
                        percent: 100.0,
                        speed_bps: (session_bytes as f64 / elapsed_s) as u64,
                        transport_path: "http_direct".to_string(),
                        peer_endpoint_id: None,
                        error: None,
                    },
                );
            }
            Err(err) => {
                let cancelled = cancel_flag.load(Ordering::SeqCst);
                self.update_transfer_progress(
                    &progress_keys,
                    TransferProgressSnapshot {
                        transfer_id: tid,
                        state: if cancelled { "cancelled" } else { "failed" }.to_string(),
                        bytes_done: 0,
                        bytes_total: 0,
                        percent: 0.0,
                        speed_bps: 0,
                        transport_path: "http_direct".to_string(),
                        peer_endpoint_id: None,
                        error: Some(err.to_string()),
                    },
                );
            }
        }
        result
    }

    /// Returns JSON progress snapshot for an active or recently finished transfer keyed by
    /// `transfer_id`, `blake3_root`, or `output_path`.
    pub fn get_active_transfer_progress_json(&self, transfer_id: String) -> Option<String> {
        let key = transfer_id.trim();
        let guard = self.transfer_progress.read();
        let snap = guard
            .get(key)
            .or_else(|| guard.get(&key.to_ascii_lowercase()))?;
        serde_json::to_string(snap).ok()
    }

    /// Cooperatively cancels a specific active transfer by `transfer_id`, `blake3_root`, or `output_path`.
    pub fn cancel_transfer(&self, transfer_id: String) -> bool {
        let key = transfer_id.trim();
        let guard = self.named_transfer_cancels.lock();
        if let Some(flag) = guard
            .get(key)
            .or_else(|| guard.get(&key.to_ascii_lowercase()))
        {
            return !flag.swap(true, Ordering::SeqCst);
        }
        false
    }

    pub fn cancel_active_transfers(&self) -> u32 {
        let mut guard = self.active_transfer_cancels.lock();
        let mut count = 0u32;
        for flag in guard.iter() {
            if !flag.swap(true, Ordering::SeqCst) {
                count += 1;
            }
        }
        guard.clear();
        self.named_transfer_cancels.lock().clear();
        count
    }

    // --- Existing Mesh / LAN Drop / Private Sync / Manifest / Drop Session APIs ---

    pub fn start_lan_drop(
        &self,
        zim_path: String,
        mission_name: Option<String>,
    ) -> Result<LanDropResult, IrohFfiError> {
        let p = PathBuf::from(&zim_path);
        let router = self.current_mesh_router();
        let advertise = router
            .addr()
            .ip_addrs()
            .next()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "127.0.0.1:8093".to_string());
        let offer = self.rt.block_on(prepare_lan_drop_offer(
            &router,
            &self.pub_identity.short_id,
            &advertise,
            &p,
            mission_name,
            None,
        ))?;
        Ok(LanDropResult {
            blake3_root: offer.blake3_root,
            size_bytes: offer.size_bytes,
            blob_ticket: offer.blob_ticket,
            compact_uri: offer.compact_uri,
            qr_uri: offer.qr_uri,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pull_zim_idx_ranges(
        &self,
        ticket_or_uri: String,
        zim_idx_json: String,
        west: f64,
        south: f64,
        east: f64,
        north: f64,
        max_zoom: Option<u32>,
        out_dir: String,
    ) -> Result<RangePullResult, IrohFfiError> {
        let idx: ZimSpatialIndex =
            serde_json::from_str(&zim_idx_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid zim_idx_json: {e}"),
            })?;
        let slices = select_tiles_for_bbox(&idx, west, south, east, north, max_zoom);
        let ticket = parse_blob_ticket(&ticket_or_uri).map_err(|e| {
            let extra = CompactIrohUri::parse(&ticket_or_uri)
                .map(|c| format!("compact URI requires peer EndpointAddr ({})", c.short_id))
                .unwrap_or_default();
            IrohFfiError::Failure {
                msg: format!("{e}; {extra}"),
            }
        })?;
        let root = *ticket.hash().as_bytes();
        let peer_addr = ticket.addr().clone();
        let router = self.current_mesh_router();
        let tiles = self
            .rt
            .block_on(pull_zim_idx_tiles(&router, peer_addr, &root, &slices))?;

        let out_path = Path::new(&out_dir);
        fs::create_dir_all(out_path).map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
        let mut bytes_extracted = 0u64;
        for (rel, data) in &tiles {
            let dest = out_path.join(rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
            }
            fs::write(&dest, data).map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
            bytes_extracted += data.len() as u64;
        }
        Ok(RangePullResult {
            blake3_root: hex::encode(root),
            tiles_extracted: tiles.len() as u32,
            bytes_extracted,
            out_dir,
        })
    }

    pub fn sync_private_tracks(&self, tracks_json: String) -> Result<SyncSummary, IrohFfiError> {
        let incoming: Vec<TrackSegment> =
            serde_json::from_str(&tracks_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid tracks_json: {e}"),
            })?;
        let ps = self.current_private_sync();
        let existing = ps.outbox_segments();
        let merged = merge_track_segments(&existing, &incoming);
        for seg in incoming {
            ps.ingest_segment(seg);
        }
        let merged_json = serde_json::to_string(&merged)
            .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
        let _ = fs::create_dir_all(&self.state_dir);
        Ok(SyncSummary {
            private_sync_endpoint_id: ps.identity.node_id.clone(),
            total_segments: merged.len() as u32,
            merged_json,
        })
    }

    pub fn send_live_beacon(
        &self,
        lat: f64,
        lon: f64,
        alt_m: f32,
        speed_mps: f32,
        heading_deg: f32,
        battery_pct: u8,
        callsign: String,
    ) -> Result<Vec<u8>, IrohFfiError> {
        let ps = self.current_private_sync();
        let mut short_bytes = [0u8; 8];
        let id_bytes = ps.identity.endpoint_id.as_bytes();
        short_bytes.copy_from_slice(&id_bytes[..8]);
        let beacon = LiveBeacon {
            sender_short_id: short_bytes,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            lat,
            lon,
            alt_m,
            speed_mps,
            heading_deg,
            battery_pct,
            callsign,
        };
        let frame = beacon.encode()?;
        ps.ingest_beacon(beacon);
        Ok(frame)
    }

    pub fn build_and_store_manifest(
        &self,
        manifest_json: String,
    ) -> Result<StoredManifestInfo, IrohFfiError> {
        let manifest: MissionManifestV1 =
            serde_json::from_str(&manifest_json).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid manifest JSON: {e}"),
            })?;
        let _ = manifest.validate()?;
        let canonical = serde_json::to_vec(&manifest).map_err(|e| IrohFfiError::Failure {
            msg: format!("serialize canonical manifest: {e}"),
        })?;
        let root = blake3::hash(&canonical).to_hex().to_string();

        let mdir = self.state_dir.join("manifests");
        fs::create_dir_all(&mdir).map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
        let seq = UNIFFI_MANIFEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = mdir.join(format!(".{root}.{}.{seq}.tmp", std::process::id()));
        let final_path = mdir.join(format!("{root}.json"));
        {
            let mut f = fs::File::create(&tmp)
                .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
            f.write_all(&canonical)
                .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
            f.sync_all()
                .map_err(|e| IrohFfiError::Failure { msg: e.to_string() })?;
        }
        if let Err(e) = fs::rename(&tmp, &final_path) {
            let _ = fs::remove_file(&tmp);
            return Err(IrohFfiError::Failure { msg: e.to_string() });
        }

        let qr_payload = MissionQrPayload {
            iroh: format!("nosignalmesh://node/{}", self.pub_identity.node_id),
            m: Some(root.clone()),
            s: Some(format!("/drop/{root}")),
            ..Default::default()
        };
        let qr_bytes = qr_payload.validate_qr_budget()? as u32;
        let qr_uri = qr_payload.encode_uri()?;

        Ok(StoredManifestInfo {
            manifest_uri: format!("/api/mesh/manifests/{root}"),
            drop_url: format!("/drop/{root}"),
            manifest_root: root,
            qr_uri,
            qr_bytes,
        })
    }

    pub fn start_drop_session(
        &self,
        manifest_root: String,
        idle_timeout_secs: u64,
        min_battery_pct: u8,
    ) -> Result<DropSessionInfo, IrohFfiError> {
        let root_lc = manifest_root.trim().to_ascii_lowercase();
        if root_lc.len() != 64 || !root_lc.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(IrohFfiError::Failure {
                msg: "manifest_root must be 64 hex chars".to_string(),
            });
        }
        let path = self
            .state_dir
            .join("manifests")
            .join(format!("{root_lc}.json"));
        let raw = fs::read_to_string(&path).map_err(|e| IrohFfiError::Failure {
            msg: format!("manifest not found for {root_lc}: {e}"),
        })?;
        let manifest: MissionManifestV1 =
            serde_json::from_str(&raw).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid stored manifest: {e}"),
            })?;
        let _ = manifest.validate()?;

        let mut allowlist: HashSet<[u8; 32]> = HashSet::new();
        for pack in &manifest.packs {
            let bytes = hex::decode(pack.blake3_root.trim()).map_err(|e| IrohFfiError::Failure {
                msg: format!("invalid pack blake3_root: {e}"),
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| IrohFfiError::Failure {
                msg: "pack blake3_root must be 32 bytes".to_string(),
            })?;
            allowlist.insert(arr);
            if let Some(ref idx_hex) = pack.idx_blake3_root {
                let ib = hex::decode(idx_hex.trim()).map_err(|e| IrohFfiError::Failure {
                    msg: format!("invalid pack idx_blake3_root: {e}"),
                })?;
                let iarr: [u8; 32] = ib.try_into().map_err(|_| IrohFfiError::Failure {
                    msg: "pack idx_blake3_root must be 32 bytes".to_string(),
                })?;
                allowlist.insert(iarr);
            }
        }
        let allowed_count = allowlist.len() as u32;
        self.current_mesh_router()
            .set_share_scope_allowlist(Some(allowlist));

        let info = DropSessionInfo {
            session_id: format!("drop-{}", &root_lc[..12]),
            manifest_root: root_lc,
            active: true,
            allowed_roots_count: allowed_count,
            idle_timeout_secs,
            min_battery_pct,
        };
        *self.active_drop_session.write() = Some(info.clone());
        Ok(info)
    }

    pub fn stop_drop_session(&self) {
        self.current_mesh_router().set_share_scope_allowlist(None);
        *self.active_drop_session.write() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan_drop::tile_center_lon_lat;
    use crate::remote_range::write_minimal_zim;
    use crate::ticket::{sign_bootstrap_catalog, BootstrapCatalogPayload};
    use axum::{routing::get, Router};
    use std::collections::HashMap;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    #[test]
    fn uniffi_node_lan_drop_range_pull_tracks_and_beacon_offline() {
        let dir_src = TempDir::new().unwrap();
        let dir_dst = TempDir::new().unwrap();
        let out_tiles = TempDir::new().unwrap();

        let src_node = TerraZimIrohNode::new(
            dir_src.path().to_string_lossy().to_string(),
            dir_src.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();
        let dst_node = TerraZimIrohNode::new(
            dir_dst.path().to_string_lossy().to_string(),
            dir_dst.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();

        assert_ne!(
            src_node.get_endpoint_id(),
            src_node.get_private_sync_endpoint_id()
        );

        let mut zim_bytes = vec![0u8; 32 * 1024];
        let payload = b"OFFLINE_UNIFFI_TILE_BYTES";
        zim_bytes[2048..2048 + payload.len()].copy_from_slice(payload);
        let zim_path = dir_src.path().join("test.zim");
        fs::write(&zim_path, &zim_bytes).unwrap();

        let offer = src_node
            .start_lan_drop(zim_path.to_string_lossy().to_string(), Some("Zion".into()))
            .unwrap();
        assert!(offer.qr_uri.starts_with("nosignalmaps://m?v=1&d="));

        let (lon, lat) = tile_center_lon_lat(14, 2967, 6330);
        let mut tiers = HashMap::new();
        let mut relief = HashMap::new();
        relief.insert("14/2967/6330".to_string(), [2048u64, payload.len() as u64]);
        tiers.insert("terrain-rgb".to_string(), relief);
        let idx = ZimSpatialIndex {
            schema: "terrazim.zim-idx.v1".into(),
            zim_filename: "test.zim".into(),
            size_bytes: zim_bytes.len() as u64,
            sha256: None,
            region: None,
            title: None,
            bounds: None,
            tile_count: 1,
            tiers,
        };

        let pull = dst_node
            .pull_zim_idx_ranges(
                offer.blob_ticket,
                serde_json::to_string(&idx).unwrap(),
                lon - 0.1,
                lat - 0.1,
                lon + 0.1,
                lat + 0.1,
                Some(16),
                out_tiles.path().to_string_lossy().to_string(),
            )
            .unwrap();
        assert_eq!(pull.tiles_extracted, 1);
        assert_eq!(
            fs::read(out_tiles.path().join("terrain-rgb/14/2967/6330")).unwrap(),
            payload
        );

        let sync = dst_node
            .sync_private_tracks(
                serde_json::to_string(&vec![TrackSegment {
                    track_id: "t1".into(),
                    seq: 1,
                    name: "Ridge".into(),
                    recorded_at_ms: 100,
                    points: vec![],
                    gpx_xml: None,
                }])
                .unwrap(),
            )
            .unwrap();
        assert_eq!(sync.total_segments, 1);

        let beacon = dst_node
            .send_live_beacon(37.2, -113.0, 1400.0, 1.5, 45.0, 90, "SAR-2".into())
            .unwrap();
        assert!(beacon.len() <= 128);
    }

    #[test]
    fn uniffi_qr_guardrails_transport_and_scoped_acl_session() {
        let payload_json = serde_json::json!({
            "iroh": "nosignalmesh://node/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "n": "Zion-Drop",
            "b": [-113.1, 37.1, -112.9, 37.3],
            "w": ["FieldDrop", "trailpass123", "WPA2"],
            "s": "/drop/abc"
        })
        .to_string();
        let encoded = encode_mission_qr_ffi(payload_json).unwrap();
        assert!(encoded.uri.starts_with("nosignalmaps://m?v=1&d="));
        assert!(encoded.bytes <= 520);
        assert!(encoded.qr_svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        let decoded_json = decode_mission_qr_ffi(encoded.uri.clone()).unwrap();
        let decoded: MissionQrPayload = serde_json::from_str(&decoded_json).unwrap();
        assert_eq!(decoded.n.as_deref(), Some("Zion-Drop"));
        assert_eq!(
            decoded.w,
            Some(vec!["FieldDrop".into(), "trailpass123".into(), "WPA2".into()])
        );

        // Legacy terrazim://m?v=1&d=... decode parity (AND-05)
        let legacy_uri = encoded.uri.replacen("nosignalmaps://", "terrazim://", 1);
        let legacy_dec: MissionQrPayload =
            serde_json::from_str(&decode_mission_qr_ffi(legacy_uri).unwrap()).unwrap();
        assert_eq!(legacy_dec.n.as_deref(), Some("Zion-Drop"));

        // Auto-pivot to manifest mode above 260 B & reject > 520 B (AND-05)
        let pivot_json = serde_json::json!({
            "iroh": "nosignalmesh://node/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "n": "Large-Mission-Payload-Exceeding-260-Bytes-Threshold-Pivot",
            "b": [-113.12345, 37.12345, -112.91234, 37.31234],
            "l": ["terrain", "imagery", "trails", "marine", "ham"],
            "w": ["FieldDropHotspotSSID", "supersecurepassphrase123", "WPA2"],
            "s": "/drop/0123456789abcdef0123456789abcdef"
        })
        .to_string();
        let pivoted = encode_mission_qr_ffi(pivot_json).unwrap();
        assert!(pivoted.bytes as usize > INLINE_QR_PIVOT_BYTES);
        assert_eq!(pivoted.mode, "manifest");

        // Incompressible payload exceeding 520 B encoded QR URI cap MUST fail closed
        let mut incompressible = String::new();
        for i in 0..40u32 {
            incompressible.push_str(&blake3::hash(&i.to_le_bytes()).to_hex());
        }
        let huge_json = serde_json::json!({
            "iroh": "nosignalmesh://node/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "n": incompressible
        })
        .to_string();
        assert!(encode_mission_qr_ffi(huge_json).is_err());

        // Guardrails: idle >= 600s, battery < 20% unplugged, charging override
        let g_ok = evaluate_guardrails_ffi(120, 80, false);
        assert!(!g_ok.should_stop);
        assert_eq!(g_ok.reason, "ok");

        let g_idle = evaluate_guardrails_ffi(600, 90, true);
        assert!(g_idle.should_stop);
        assert_eq!(g_idle.reason, "idle_timeout_600s");

        let g_low = evaluate_guardrails_ffi(10, 19, false);
        assert!(g_low.should_stop);
        assert_eq!(g_low.reason, "low_battery_under_20pct");

        let g_chg = evaluate_guardrails_ffi(10, 15, true);
        assert!(!g_chg.should_stop);
        assert_eq!(g_chg.reason, "low_battery_charging");

        // Transport recommendations
        let t_lan = select_transport_ffi("android".into(), true, false);
        assert_eq!(t_lan.mode, "lan_direct");
        assert!(!t_lan.prompt_hotspot);
        assert!(t_lan.supports_one_scan_qr);

        let t_and = select_transport_ffi("android".into(), false, false);
        assert_eq!(t_and.mode, "android_local_only_hotspot");
        assert!(t_and.prompt_hotspot);
        assert!(t_and.supports_one_scan_qr);
        assert_eq!(t_and.fallback_mode, "http_drop");

        let t_ios = select_transport_ffi("ios".into(), false, true);
        assert_eq!(t_ios.mode, "ios_guided_hotspot_or_multipeer");
        assert!(t_ios.prompt_hotspot);
        assert_eq!(t_ios.fallback_mode, "personal_hotspot_or_http_drop");

        // Scoped share_scope_acl activation and enforcement across two nodes
        let d_src = TempDir::new().unwrap();
        let d_dst = TempDir::new().unwrap();
        let src = TerraZimIrohNode::new(
            d_src.path().to_string_lossy().to_string(),
            d_src.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();
        let dst = TerraZimIrohNode::new(
            d_dst.path().to_string_lossy().to_string(),
            d_dst.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();

        let allowed_bytes = vec![0x11u8; 32 * 1024];
        let denied_bytes = vec![0x22u8; 32 * 1024];
        let src_router = src.current_mesh_router();
        let dst_router = dst.current_mesh_router();
        let allowed_root = src.rt.block_on(src_router.import_blob(&allowed_bytes)).unwrap();
        let denied_root = src.rt.block_on(src_router.import_blob(&denied_bytes)).unwrap();

        let manifest_json = serde_json::json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "ACL Drop Test",
            "created_at": "2026-12-19T00:00:00Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack", "bounds": [-113.1, 37.1, -112.9, 37.3] },
            "packs": [{
                "filename": "allowed_region.zim",
                "layer": "terrain",
                "format": "zim",
                "blake3_root": hex::encode(allowed_root),
                "size_bytes": allowed_bytes.len(),
                "required": true
            }]
        })
        .to_string();
        let stored = src.build_and_store_manifest(manifest_json).unwrap();
        assert_eq!(stored.manifest_root.len(), 64);
        assert!(stored.qr_uri.starts_with("nosignalmaps://m?v=1&d="));
        assert!(stored.drop_url.starts_with("/drop/"));

        let session = src.start_drop_session(stored.manifest_root.clone(), 600, 20).unwrap();
        assert!(session.active);
        assert_eq!(session.allowed_roots_count, 1);

        // Start & stop ephemeral drop HTTP listener via UniFFI
        let drop_http = src.start_drop_http_listener(0, stored.manifest_root).unwrap();
        assert!(drop_http.active);
        assert!(drop_http.port > 0);
        src.stop_drop_http_listener();

        // Allowlisted root succeeds
        dst.rt
            .block_on(dst_router.fetch_verified_bao_range(
                src_router.addr(),
                &allowed_root,
                0,
                16 * 1024,
                1,
            ))
            .unwrap();

        // Non-allowlisted root MUST be rejected with "manifest_only ACL denied"
        let err = dst
            .rt
            .block_on(dst_router.fetch_verified_bao_range(
                src_router.addr(),
                &denied_root,
                0,
                16 * 1024,
                1,
            ))
            .unwrap_err();
        assert!(
            err.to_string().contains("manifest_only ACL denied"),
            "expected manifest_only ACL denied error, got: {err}"
        );

        // Stopping the session clears the ACL so the second blob is accessible again
        src.stop_drop_session();
        assert!(src.current_mesh_router().share_scope_allowlist().is_none());
        dst.rt
            .block_on(dst_router.fetch_verified_bao_range(
                src_router.addr(),
                &denied_root,
                0,
                16 * 1024,
                1,
            ))
            .unwrap();
    }

    #[test]
    fn uniffi_loopback_zim_registry_and_signed_bootstrap_anti_rollback() {
        let dir = TempDir::new().unwrap();
        let node = NoSignalMeshNode::new(
            dir.path().to_string_lossy().to_string(),
            dir.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();

        let zim_path = dir.path().join("terrazim_us-ca-yosemite.zim");
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "terrazim_us-ca-yosemite".into(),
                title: "Yosemite Valley".into(),
                region: Some("us-ca-yosemite".into()),
                bounds: Some([-119.7, 37.6, -119.4, 37.9]),
                ..Default::default()
            },
            &[("basemap/12/689/1587.webp".into(), b"YOSEMITE_TILE".to_vec())],
        )
        .unwrap();

        let summary = node
            .register_zim_path(
                zim_path.to_string_lossy().to_string(),
                None,
                "internal".to_string(),
            )
            .unwrap();
        assert_eq!(summary.archive_id, "terrazim_us-ca-yosemite");
        assert_eq!(summary.title, "Yosemite Valley");
        assert_eq!(node.list_registered_zims().len(), 1);

        let token = "f".repeat(64);
        let status = node.start_loopback_server(0, token).unwrap();
        assert!(status.rust_zim_engine);
        assert!(status.port > 0);
        assert_eq!(status.archive_count, 1);

        // Fetch catalog from live loopback HTTP server via fetch_remote_catalog_json
        let cat_str = node.fetch_remote_catalog_json(status.base_url.clone()).unwrap();
        assert!(cat_str.contains("terrazim_us-ca-yosemite"));
        node.stop_loopback_server();

        // Signed bootstrap catalog fetch + anti-rollback enforcement
        let signer_dir = TempDir::new().unwrap();
        let signer = NodeIdentity::load_or_create_public(signer_dir.path()).unwrap();
        let make_signed = |seq: u64| {
            let now = chrono::Utc::now();
            let payload = BootstrapCatalogPayload {
                schema: "openmapzim.bootstrap.v1".to_string(),
                generated_at: now.to_rfc3339(),
                expires_at: Some((now + chrono::Duration::hours(24)).to_rfc3339()),
                catalog_seq: Some(seq),
                signer_endpoint_id: signer.node_id.clone(),
                site_name: "test-site".to_string(),
                relay_url: None,
                alpn: "/nosignalmesh/bao-range/1".to_string(),
                bootstrap_peers: vec![],
                tickets: vec![],
                entries: vec![],
            };
            serde_json::to_string(&sign_bootstrap_catalog(&signer.secret_key, payload).unwrap())
                .unwrap()
        };

        let signed_seq5 = make_signed(5);
        let signed_seq4 = make_signed(4);

        let (port, handle) = node.rt.block_on(async move {
            let s5 = signed_seq5.clone();
            let s4 = signed_seq4.clone();
            let app = Router::new()
                .route("/boot5.json", get(move || { let b = s5.clone(); async move { b } }))
                .route("/boot4.json", get(move || { let b = s4.clone(); async move { b } }));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (port, h)
        });

        let ok_json = node
            .verify_and_fetch_bootstrap(
                format!("http://127.0.0.1:{port}/boot5.json"),
                vec![signer.node_id.clone()],
            )
            .unwrap();
        assert!(ok_json.contains("\"catalog_seq\":5"));

        // Idempotent refresh (seq 5 == prev 5) MUST succeed!
        let same_json = node
            .verify_and_fetch_bootstrap(
                format!("http://127.0.0.1:{port}/boot5.json"),
                vec![signer.node_id.clone()],
            )
            .unwrap();
        assert!(same_json.contains("\"catalog_seq\":5"));

        // Rollback to seq 4 MUST fail closed!
        let rb_err = node
            .verify_and_fetch_bootstrap(
                format!("http://127.0.0.1:{port}/boot4.json"),
                vec![signer.node_id.clone()],
            )
            .unwrap_err();
        assert!(
            rb_err.to_string().contains("STALE_CATALOG_SEQ"),
            "expected STALE_CATALOG_SEQ rollback rejection, got: {rb_err}"
        );

        handle.abort();
        assert!(node.unregister_zim("terrazim_us-ca-yosemite".into()));
        assert_eq!(node.cancel_active_transfers(), 0);
    }

    #[test]
    fn uniffi_pull_mesh_blob_http_resume_and_relay_mode_preserves_loopback() {
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;

        let dir_src = TempDir::new().unwrap();
        let dir_dst = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();

        let src = NoSignalMeshNode::new(
            dir_src.path().to_string_lossy().to_string(),
            dir_src.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();
        let dst = NoSignalMeshNode::new(
            dir_dst.path().to_string_lossy().to_string(),
            dir_dst.path().join("blobs").to_string_lossy().to_string(),
            "disabled".to_string(),
        )
        .unwrap();

        // 1. Register a ZIM + start loopback, then hot-swap relay_mode -> loopback & registry survive!
        let zim_path = dir_dst.path().join("openmapzim_world_base.zim");
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "openmapzim_world_base".into(),
                title: "World Base".into(),
                ..Default::default()
            },
            &[("basemap/0/0/0.webp".into(), b"BASE_TILE".to_vec())],
        )
        .unwrap();
        dst.register_zim_path(
            zim_path.to_string_lossy().to_string(),
            None,
            "internal".to_string(),
        )
        .unwrap();
        let lb_before = dst.start_loopback_server(0, "c".repeat(64)).unwrap();
        assert_eq!(lb_before.archive_count, 1);

        let new_mode = dst.set_relay_mode("disabled".to_string()).unwrap();
        assert_eq!(new_mode, "disabled");
        assert_eq!(dst.get_relay_mode(), "disabled");
        let lb_after = dst.start_loopback_server(0, "c".repeat(64)).unwrap();
        assert_eq!(lb_after.port, lb_before.port);
        assert_eq!(dst.list_registered_zims().len(), 1);

        // 2. pull_mesh_blob_to_file over Iroh QUIC direct addr + progress map + BLAKE3 verify
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let src_router = src.current_mesh_router();
        let root = src.rt.block_on(src_router.import_blob(&payload)).unwrap();
        let root_hex = hex::encode(root);
        let direct_addrs: Vec<String> = src_router.addr().ip_addrs().map(|a| a.to_string()).collect();
        let seed_peers_json = serde_json::json!([{
            "endpoint_id": src.get_endpoint_id(),
            "direct_addrs": direct_addrs,
        }])
        .to_string();

        let pulled_file = out_dir.path().join("pulled_pack.zim");
        let pull_res = dst
            .pull_mesh_blob_to_file(
                root_hex.clone(),
                payload.len() as u64,
                seed_peers_json,
                pulled_file.to_string_lossy().to_string(),
            )
            .unwrap();
        assert_eq!(pull_res.bytes_written, payload.len() as u64);
        assert_eq!(pull_res.blake3_root, root_hex);
        assert_eq!(pull_res.peer_endpoint_id, src.get_endpoint_id());
        assert_eq!(fs::read(&pulled_file).unwrap(), payload);
        let prog_json = dst
            .get_active_transfer_progress_json(root_hex)
            .expect("progress snapshot recorded");
        assert!(prog_json.contains("\"state\":\"completed\""));

        // 3. download_http_to_file with HTTP 206 resume and HTTP 416 stale-.part reset
        let http_payload = Arc::new((0..(96 * 1024)).map(|i| ((i * 13 + 3) % 253) as u8).collect::<Vec<u8>>());
        let http_payload_srv = Arc::clone(&http_payload);
        let (http_port, http_handle) = dst.rt.block_on(async move {
            let app = Router::new().route(
                "/pack.zim",
                get(move |headers: HeaderMap| {
                    let data = Arc::clone(&http_payload_srv);
                    async move {
                        let total = data.len();
                        if let Some(r) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                            if let Some(start_s) = r.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-')) {
                                if let Ok(start) = start_s.parse::<usize>() {
                                    if start >= total {
                                        return (
                                            StatusCode::RANGE_NOT_SATISFIABLE,
                                            [(header::CONTENT_RANGE, format!("bytes */{total}"))],
                                            Vec::new(),
                                        )
                                            .into_response();
                                    }
                                    return (
                                        StatusCode::PARTIAL_CONTENT,
                                        [(
                                            header::CONTENT_RANGE,
                                            format!("bytes {start}-{}/{total}", total - 1),
                                        )],
                                        data[start..].to_vec(),
                                    )
                                        .into_response();
                                }
                            }
                        }
                        (StatusCode::OK, (*data).clone()).into_response()
                    }
                }),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (port, h)
        });

        // 3a. HTTP 206 resume from half-written .part
        let resume_out = out_dir.path().join("resumed.zim");
        let resume_part = PathBuf::from(format!("{}.part", resume_out.display()));
        fs::write(&resume_part, &http_payload[..32 * 1024]).unwrap();
        let dl_res = dst
            .download_http_to_file(
                format!("http://127.0.0.1:{http_port}/pack.zim"),
                resume_out.to_string_lossy().to_string(),
                "job-resume-1".to_string(),
            )
            .unwrap();
        assert_eq!(dl_res.http_status, 206);
        assert_eq!(dl_res.resumed_from_bytes, 32 * 1024);
        assert_eq!(dl_res.bytes_written, http_payload.len() as u64);
        assert_eq!(fs::read(&resume_out).unwrap(), *http_payload);

        // 3b. HTTP 416 stale oversized .part auto-resets and downloads cleanly from byte 0
        let stale_out = out_dir.path().join("stale_reset.zim");
        let stale_part = PathBuf::from(format!("{}.part", stale_out.display()));
        fs::write(&stale_part, vec![0xEEu8; http_payload.len() + 4096]).unwrap();
        let dl_reset = dst
            .download_http_to_file(
                format!("http://127.0.0.1:{http_port}/pack.zim"),
                stale_out.to_string_lossy().to_string(),
                "job-reset-1".to_string(),
            )
            .unwrap();
        assert_eq!(dl_reset.http_status, 200);
        assert_eq!(dl_reset.resumed_from_bytes, 0);
        assert_eq!(dl_reset.bytes_written, http_payload.len() as u64);
        assert_eq!(fs::read(&stale_out).unwrap(), *http_payload);

        http_handle.abort();
        dst.stop_loopback_server();
    }

    #[test]
    fn standalone_loopback_serves_health_catalog_zims_cors_without_iroh() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("terrazim_us-ut-moab.zim");
        let map_cfg = serde_json::json!({
            "schema": "openmapzim.map-config.v1",
            "title": "Moab Backcountry",
            "region": "us-ut-moab",
            "bounds": [-109.7, 38.4, -109.4, 38.7],
            "tiers": ["basemap"],
            "tierZooms": { "basemap": [0, 14] },
            "layerKind": "terrazim"
        })
        .to_string();
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "terrazim_us-ut-moab".into(),
                title: "Moab Backcountry".into(),
                map_config_json: Some(map_cfg),
                ..Default::default()
            },
            &[("basemap/10/100/200.webp".into(), b"MOAB_STANDALONE_TILE".to_vec())],
        )
        .unwrap();

        // 1. Construct StandaloneLoopbackServer with zero state_dir, zero blobs_dir, zero Iroh/UDP.
        let srv = StandaloneLoopbackServer::new().unwrap();
        let initial = srv.status();
        assert_eq!(initial.port, 0);
        assert!(initial.base_url.is_empty());
        assert_eq!(initial.archive_count, 0);
        assert!(initial.rust_zim_engine);

        // 2. Register ZIM path (explicit archive_id) before starting.
        let summary = srv
            .register_zim_path(
                "moab_custom_id".to_string(),
                zim_path.to_string_lossy().to_string(),
            )
            .unwrap();
        assert_eq!(summary.archive_id, "moab_custom_id");
        assert_eq!(summary.title, "Moab Backcountry");
        assert_eq!(srv.list_registered_zims().len(), 1);

        // 3. Start on 127.0.0.1:0 with Capacitor/iOS origin allowlist.
        let allowlist = vec![
            "capacitor://localhost".to_string(),
            "ionic://localhost".to_string(),
            "nosignal://localhost".to_string(),
            "*".to_string(),    // must be ignored/sanitized
            "null".to_string(), // must be ignored/sanitized
        ];
        let started = srv.start(0, allowlist.clone()).unwrap();
        assert!(started.port > 0);
        assert_eq!(started.base_url, format!("http://127.0.0.1:{}", started.port));
        assert_eq!(started.archive_count, 1);
        assert!(started.rust_zim_engine);

        // 4. Verify real HTTP over 127.0.0.1: /api/health, /api/catalog.json, /content/..., CORS, and control fail-closed.
        let client = crate::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base = started.base_url.clone();

        srv.rt.block_on(async {
            // /api/health with capacitor://localhost Origin
            let health_resp = client
                .get(format!("{base}/api/health"))
                .header("Origin", "capacitor://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                health_resp
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("capacitor://localhost")
            );
            assert!(
                health_resp
                    .headers()
                    .get("access-control-expose-headers")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .contains("Content-Range")
            );
            let health_text = health_resp.text().await.unwrap();
            let health_json: serde_json::Value = serde_json::from_str(&health_text).unwrap();
            assert_eq!(health_json["ok"], true);
            assert_eq!(health_json["engine"], "rust_openzim");
            assert_eq!(health_json["archive_count"], 1);

            // /api/catalog.json with custom allowlisted origin
            let cat_resp = client
                .get(format!("{base}/api/catalog.json"))
                .header("Origin", "nosignal://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(cat_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                cat_resp
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("nosignal://localhost")
            );
            let cat_text = cat_resp.text().await.unwrap();
            let cat_json: serde_json::Value = serde_json::from_str(&cat_text).unwrap();
            assert_eq!(cat_json["loopback_only"], true);
            assert_eq!(cat_json["engine"], "rust_openzim");
            assert_eq!(cat_json["archive_count"], 1);
            assert_eq!(cat_json["archives"][0]["archive_id"], "moab_custom_id");

            // Tile serving from registered ZIM
            let tile_resp = client
                .get(format!("{base}/content/moab_custom_id/tiles/basemap/10/100/200.webp"))
                .header("Origin", "capacitor://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(tile_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(tile_resp.bytes().await.unwrap().as_ref(), b"MOAB_STANDALONE_TILE");

            // Disallowed external Origin & null Origin MUST be rejected with 403
            let evil_resp = client
                .get(format!("{base}/api/health"))
                .header("Origin", "https://evil.example")
                .send()
                .await
                .unwrap();
            assert_eq!(evil_resp.status(), reqwest::StatusCode::FORBIDDEN);

            let null_resp = client
                .get(format!("{base}/api/health"))
                .header("Origin", "null")
                .send()
                .await
                .unwrap();
            assert_eq!(null_resp.status(), reqwest::StatusCode::FORBIDDEN);

            // /api/control/status MUST fail closed (401) because standalone has no mesh token
            let ctrl_resp = client
                .get(format!("{base}/api/control/status"))
                .send()
                .await
                .unwrap();
            assert_eq!(ctrl_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        });

        // 5. Stop, verify status resets to port 0, then restart (simulating iOS foreground socket recovery).
        let prev_port = started.port;
        srv.stop();
        let stopped = srv.status();
        assert_eq!(stopped.port, 0);
        assert!(stopped.base_url.is_empty());
        assert_eq!(stopped.archive_count, 1);

        let restarted = srv.start(prev_port, allowlist).unwrap();
        assert_eq!(restarted.port, prev_port);
        assert_eq!(restarted.archive_count, 1);

        srv.rt.block_on(async {
            // Use a fresh HTTP client after stop/start on the same port so idle keep-alive
            // connections from the closed server instance cannot trigger IncompleteMessage on Linux.
            let client_after = reqwest::Client::new();
            let health_after = client_after
                .get(format!("{}/api/health", restarted.base_url))
                .send()
                .await
                .unwrap();
            assert_eq!(health_after.status(), reqwest::StatusCode::OK);
        });

        // 6. Unregister ZIM and verify empty archive list.
        assert!(srv.unregister_zim("moab_custom_id".to_string()));
        assert!(!srv.unregister_zim("moab_custom_id".to_string()));
        assert!(srv.list_registered_zims().is_empty());

        srv.stop();
    }

    #[test]
    fn standalone_loopback_auto_derives_id_and_rejects_traversal() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("openmapzim_zion_pack.zim");
        write_minimal_zim(
            &zim_path,
            &MinimalZimMetadata {
                name: "openmapzim_zion_pack".into(),
                title: "Zion Pack".into(),
                ..Default::default()
            },
            &[("basemap/0/0/0.webp".into(), b"ZION_TILE".to_vec())],
        )
        .unwrap();

        let srv = StandaloneLoopbackServer::new().unwrap();

        // Path traversal in explicit archive_id MUST be rejected.
        let err = srv
            .register_zim_path(
                "../escape".to_string(),
                zim_path.to_string_lossy().to_string(),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid archive_id"),
            "expected invalid archive_id error, got: {err}"
        );

        // Empty archive_id auto-derives canonical id from filename.
        let summary = srv
            .register_zim_path(String::new(), zim_path.to_string_lossy().to_string())
            .unwrap();
        assert_eq!(summary.archive_id, "openmapzim_zion_pack");

        // Starting with empty allowlist still honors default Capacitor/loopback origins.
        let st = srv.start(0, Vec::new()).unwrap();
        assert!(st.port > 0);
        assert!(st.base_url.starts_with("http://127.0.0.1:"));

        // Calling start again with port 0 is idempotent and preserves bound port.
        let st2 = srv.start(0, Vec::new()).unwrap();
        assert_eq!(st2.port, st.port);
        assert_eq!(st2.archive_count, 1);

        srv.stop();
        assert_eq!(srv.status().port, 0);
    }

    #[test]
    fn standalone_loopback_serves_nsmslic1_area_slice_archive() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("ut_slice_abcd1234.zim");
        let idx_path = dir.path().join("ut_slice_abcd1234.zim.idx");

        // Byte-for-byte NSMSLIC1 fixture matching iOS ZimRangeSliceDownloader.swift (<80 bytes total).
        let imagery_payload = b"RIFF_FAKE_WEBP_TILE".to_vec();
        let terrain_payload = b"RIFF_TERRAIN_DEM_8".to_vec();
        let mut archive_bytes = b"NSMSLIC1".to_vec();
        let imagery_offset = archive_bytes.len() as u64;
        archive_bytes.extend_from_slice(&imagery_payload);
        let terrain_offset = archive_bytes.len() as u64;
        archive_bytes.extend_from_slice(&terrain_payload);
        fs::write(&zim_path, &archive_bytes).unwrap();

        let idx_json = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "zim_filename": "ut_slice_abcd1234.zim",
            "zim_version": "6.3",
            "size_bytes": archive_bytes.len(),
            "region": "us-ut",
            "title": "Utah Area Slice",
            "bounds": [-113.1, 37.2, -112.9, 37.4],
            "tile_count": 2,
            "layer_kind": "terrazim",
            "uhd_coverage_boxes": [[-113.1, 37.2, -112.9, 37.4]],
            "tiers": {
                "imagery": {
                    "12/762/1590": [imagery_offset, imagery_payload.len()]
                },
                "terrain-base": {
                    "8/47/99": [terrain_offset, terrain_payload.len()]
                }
            }
        });
        fs::write(&idx_path, serde_json::to_vec(&idx_json).unwrap()).unwrap();

        let srv = StandaloneLoopbackServer::new().unwrap();
        let summary = srv
            .register_zim_path(String::new(), zim_path.to_string_lossy().to_string())
            .unwrap();
        assert_eq!(summary.archive_id, "ut_slice_abcd1234");
        assert_eq!(summary.title, "Utah Area Slice");
        assert_eq!(summary.region, "us-ut");
        assert!(summary.has_spatial_index);

        let started = srv
            .start(0, vec!["capacitor://localhost".to_string()])
            .unwrap();
        assert!(started.port > 0);
        assert_eq!(started.archive_count, 1);

        let client = crate::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base = started.base_url.clone();

        srv.rt.block_on(async {
            // 1. /api/catalog.json lists the NSMSLIC1 archive with metadata
            let cat_resp = client
                .get(format!("{base}/api/catalog.json"))
                .header("Origin", "capacitor://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(cat_resp.status(), reqwest::StatusCode::OK);
            let cat_json: serde_json::Value =
                serde_json::from_str(&cat_resp.text().await.unwrap()).unwrap();
            assert_eq!(cat_json["archive_count"], 1);
            let item = &cat_json["archives"][0];
            assert_eq!(item["archive_id"], "ut_slice_abcd1234");
            assert_eq!(item["title"], "Utah Area Slice");
            assert_eq!(item["has_spatial_index"], true);
            assert_eq!(item["bounds"], serde_json::json!([-113.1, 37.2, -112.9, 37.4]));

            // 2. GET /zim/<id>/<path> returns HTTP 200 with exact tile payload & MIME type
            let tile_resp = client
                .get(format!(
                    "{base}/zim/ut_slice_abcd1234/tiles/imagery/12/762/1590.webp"
                ))
                .header("Origin", "capacitor://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(tile_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                tile_resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("image/webp")
            );
            assert_eq!(
                tile_resp.bytes().await.unwrap().as_ref(),
                imagery_payload.as_slice()
            );

            // 3. GET /content/<id>/<path> serves terrain-base tile identically
            let dem_resp = client
                .get(format!(
                    "{base}/content/ut_slice_abcd1234/tiles/terrain-base/8/47/99.webp"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(dem_resp.status(), reqwest::StatusCode::OK);
            assert_eq!(
                dem_resp.bytes().await.unwrap().as_ref(),
                terrain_payload.as_slice()
            );

            // 4. HTTP 206 Partial Content byte-range read on NSMSLIC1 tile
            let range_resp = client
                .get(format!(
                    "{base}/zim/ut_slice_abcd1234/tiles/imagery/12/762/1590.webp"
                ))
                .header("Range", "bytes=0-3")
                .send()
                .await
                .unwrap();
            assert_eq!(range_resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                range_resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok()),
                Some("bytes 0-3/19")
            );
            assert_eq!(range_resp.bytes().await.unwrap().as_ref(), b"RIFF");

            // 5. Synthesized map-config.json served at /zim/<id>/map-config.json
            let cfg_resp = client
                .get(format!("{base}/zim/ut_slice_abcd1234/map-config.json"))
                .send()
                .await
                .unwrap();
            assert_eq!(cfg_resp.status(), reqwest::StatusCode::OK);
            let cfg_json: serde_json::Value =
                serde_json::from_str(&cfg_resp.text().await.unwrap()).unwrap();
            assert_eq!(cfg_json["title"], "Utah Area Slice");
        });

        srv.stop();
    }

    #[test]
    fn standalone_loopback_z16_z17_nsmslic1_emits_uhd_tiers_and_aliases_both_paths() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("zion_slice_1c9e6152.zim");
        let idx_path = dir.path().join("zion_slice_1c9e6152.zim.idx");

        let uhd_tile = b"RIFF_UHD_Z16_LIDAR_SLICE".to_vec();
        let mut archive_bytes = b"NSMSLIC1".to_vec();
        let off = archive_bytes.len() as u64;
        archive_bytes.extend_from_slice(&uhd_tile);
        fs::write(&zim_path, &archive_bytes).unwrap();

        // Deliberately omit `layer_kind` and `terrain_uhd` from filename to verify auto-inference!
        let idx_json = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "zim_filename": "zion_slice_1c9e6152.zim",
            "zim_version": "6.3",
            "size_bytes": archive_bytes.len(),
            "region": "ut-zion-bryce",
            "title": "Zion Bryce UHD Slice",
            "bounds": [-113.01, 37.26, -112.82, 37.41],
            "tile_count": 2,
            "uhd_coverage_boxes": [[-113.01, 37.26, -112.82, 37.41]],
            "tiers": {
                "terrain-lidar": {
                    "16/12220/25436": [off, uhd_tile.len()],
                    "17/24440/50872": [off, uhd_tile.len()]
                }
            }
        });
        fs::write(&idx_path, serde_json::to_vec(&idx_json).unwrap()).unwrap();

        let srv = StandaloneLoopbackServer::new().unwrap();
        let summary = srv
            .register_zim_path(String::new(), zim_path.to_string_lossy().to_string())
            .unwrap();
        assert_eq!(summary.layer_kind.as_deref(), Some("terrain-uhd"));
        assert!(summary.tiers.contains(&"terrain-uhd".to_string()));
        assert!(summary.tiers.contains(&"terrain-lidar".to_string()));
        let tz: serde_json::Value =
            serde_json::from_str(summary.tier_zooms_json.as_deref().unwrap()).unwrap();
        assert_eq!(tz["terrain-uhd"], serde_json::json!([16, 17]));
        assert_eq!(tz["terrain-lidar"], serde_json::json!([16, 17]));

        let started = srv
            .start(0, vec!["capacitor://localhost".to_string()])
            .unwrap();
        let client = crate::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base = started.base_url.clone();

        srv.rt.block_on(async {
            for path in [
                "/zim/zion_slice_1c9e6152/tiles/terrain-lidar/16/12220/25436.webp",
                "/zim/zion_slice_1c9e6152/tiles/terrain-uhd/16/12220/25436.webp",
                "/content/zion_slice_1c9e6152/tiles/terrain-uhd/17/24440/50872.webp",
            ] {
                let resp = client
                    .get(format!("{base}{path}"))
                    .header("Origin", "capacitor://localhost")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::OK, "expected 200 on {path}");
                assert_eq!(
                    resp.headers()
                        .get("cache-control")
                        .and_then(|v| v.to_str().ok()),
                    Some("no-store")
                );
                assert_eq!(resp.bytes().await.unwrap().as_ref(), uhd_tile.as_slice());
            }

            let cfg_resp = client
                .get(format!("{base}/zim/zion_slice_1c9e6152/map-config.json"))
                .send()
                .await
                .unwrap();
            assert_eq!(cfg_resp.status(), reqwest::StatusCode::OK);
            let cfg: serde_json::Value =
                serde_json::from_str(&cfg_resp.text().await.unwrap()).unwrap();
            assert_eq!(cfg["layerType"], "terrain-uhd");
            assert_eq!(cfg["minZoom"], 16);
            assert_eq!(cfg["maxZoom"], 17);
            assert_eq!(cfg["uhdLidarMaxZoom"], 17);
            assert_eq!(cfg["tilePathTemplate"], "tiles/terrain-lidar/{z}/{x}/{y}.webp");
        });

        srv.stop();
    }

    #[test]
    fn standalone_loopback_serves_streetzim_nsmslic1_pbf_with_gzip_and_aliases() {
        let dir = TempDir::new().unwrap();
        // Deliberately use a generic slice filename (no `streetzim`/`osm-` prefix) to verify
        // layer_kind & project auto-inference from the `streets` tier.
        let zim_path = dir.path().join("zion_area_slice_9a1b2c3d.zim");
        let idx_path = dir.path().join("zion_area_slice_9a1b2c3d.zim.idx");

        // Real gzip-framed payload starting with 0x1F 0x8B magic bytes.
        let gzip_pbf: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut archive_bytes = b"NSMSLIC1".to_vec();
        let off = archive_bytes.len() as u64;
        archive_bytes.extend_from_slice(&gzip_pbf);
        fs::write(&zim_path, &archive_bytes).unwrap();

        let idx_json = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "zim_filename": "zion_area_slice_9a1b2c3d.zim",
            "zim_version": "6.3",
            "size_bytes": archive_bytes.len(),
            "region": "us-ut",
            "title": "Zion OSM Streets Slice",
            "bounds": [-113.1, 37.1, -112.8, 37.4],
            "tile_count": 2,
            "tiers": {
                "streets": {
                    "8/47/99": [off, gzip_pbf.len()],
                    "12/762/1590": [off, gzip_pbf.len()]
                }
            }
        });
        fs::write(&idx_path, serde_json::to_vec(&idx_json).unwrap()).unwrap();

        let srv = StandaloneLoopbackServer::new().unwrap();
        let summary = srv
            .register_zim_path(String::new(), zim_path.to_string_lossy().to_string())
            .unwrap();
        assert_eq!(summary.layer_kind.as_deref(), Some("streets"));
        assert!(summary.tiers.contains(&"streets".to_string()));

        let started = srv
            .start(0, vec!["capacitor://localhost".to_string()])
            .unwrap();
        let client = crate::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let base = started.base_url.clone();

        srv.rt.block_on(async {
            // 1. /api/catalog.json advertises project="streetzim", layer_kind="streets", tiers=["streets"]
            let cat_resp = client
                .get(format!("{base}/api/catalog.json"))
                .header("Origin", "capacitor://localhost")
                .send()
                .await
                .unwrap();
            assert_eq!(cat_resp.status(), reqwest::StatusCode::OK);
            let cat_json: serde_json::Value =
                serde_json::from_str(&cat_resp.text().await.unwrap()).unwrap();
            let item = &cat_json["archives"][0];
            assert_eq!(item["project"], "streetzim");
            assert_eq!(item["layer_kind"], "streets");
            assert_eq!(item["tiers"], serde_json::json!(["streets"]));

            // 2. Both 4-segment `tiles/{z}/{x}/{y}.pbf` (picker_map.ts) and 5-segment
            // `tiles/streets/{z}/{x}/{y}.pbf` / `.mvt` return 200 OK + protobuf + gzip!
            for path in [
                "/content/zion_area_slice_9a1b2c3d/tiles/12/762/1590.pbf",
                "/content/zion_area_slice_9a1b2c3d/tiles/streets/12/762/1590.pbf",
                "/zim/zion_area_slice_9a1b2c3d/tiles/8/47/99.mvt",
            ] {
                let resp = client
                    .get(format!("{base}{path}"))
                    .header("Origin", "capacitor://localhost")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::OK, "expected 200 on {path}");
                assert_eq!(
                    resp.headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok()),
                    Some("application/x-protobuf")
                );
                assert_eq!(
                    resp.headers()
                        .get("content-encoding")
                        .and_then(|v| v.to_str().ok()),
                    Some("gzip")
                );
                assert_eq!(resp.bytes().await.unwrap().as_ref(), gzip_pbf.as_slice());
            }

            // 3. Synthesized map-config.json advertises project="streetzim" and streets tile template
            let cfg_resp = client
                .get(format!("{base}/content/zion_area_slice_9a1b2c3d/map-config.json"))
                .send()
                .await
                .unwrap();
            assert_eq!(cfg_resp.status(), reqwest::StatusCode::OK);
            let cfg: serde_json::Value =
                serde_json::from_str(&cfg_resp.text().await.unwrap()).unwrap();
            assert_eq!(cfg["project"], "streetzim");
            assert_eq!(cfg["layerKind"], "streets");
            assert_eq!(cfg["tilePathTemplate"], "tiles/{z}/{x}/{y}.pbf");
        });

        srv.stop();
    }
}
