//! Dynamic zero-config bootstrap discovery and Ed25519 verification (`nosignal.bootstrap.v1`).
//!
//! Discovery precedence:
//! 1. CLI override (`--bootstrap-url`) -> `cli_override`
//! 2. Env override (`NOSIGNAL_BOOTSTRAP_URL`) -> `env_override`
//! 3. DNS TXT pointer (`_nosignalmesh.nosignalmaps.com` / `_nosignalmesh-beta.nosignalmaps.com`)
//!    over HTTPS DoH JSON (`doh_json`) with RFC 8484 wire-format fallback (`doh_wire`)
//! 4. Built-in default HTTPS URL (`default_url`)
//! 5. Verified offline cache fallback (`cache_fallback`, `stale = true`)
//!
//! Security invariant: DNS and URL overrides can ONLY point to a candidate HTTPS URL.
//! They can NEVER bypass Ed25519 signature verification against pinned publisher public keys.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Once,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use futures_lite::StreamExt;
use parking_lot::RwLock;
use rustls::{ClientConfig, RootCertStore};
use serde::{ser::SerializeMap, Deserialize, Serialize, Serializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::ticket::url_host_is_ip_literal;

#[cfg(feature = "server")]
use crate::metrics_db::is_enospc_io;

#[cfg(not(feature = "server"))]
fn is_enospc_io(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::StorageFull
        || matches!(err.raw_os_error(), Some(28) | Some(122) | Some(112))
}

pub const BOOTSTRAP_SCHEMA: &str = "nosignal.bootstrap.v1";
pub const CATALOG_SCHEMA: &str = "nosignal.catalog.v1";
pub const BOOTSTRAP_STATUS_SCHEMA: &str = "nosignalmesh.bootstrap-status.v1";
pub const BOOTSTRAP_CACHE_SCHEMA: &str = "nosignalmesh.bootstrap-cache.v1";
pub const BOOTSTRAP_CACHE_FILE: &str = "bootstrap_cache.json";

pub const DEFAULT_BOOTSTRAP_DNS_PROD: &str = "_nosignalmesh.nosignalmaps.com";
pub const DEFAULT_BOOTSTRAP_DNS_BETA: &str = "_nosignalmesh-beta.nosignalmaps.com";
pub const DEFAULT_BOOTSTRAP_URL_PROD: &str = "https://bootstrap.nosignalmaps.com/v1/bootstrap.json";
pub const DEFAULT_BOOTSTRAP_URL_BETA: &str = "https://bootstrap.nosignalmaps.com/v1/beta.json";
pub const DEFAULT_DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// Compiled-in pinned Ed25519 publisher public keys (64 lowercase hex chars each).
/// Populated with the live release publisher key from `dns-bootstrap-ops`.
pub const DEFAULT_BOOTSTRAP_PUBKEYS: &[&str] = &[
    "8ac279054ac5f08f94328fdd5aac058a05aff1a33f081aae2d594afff7561545",
];

const FORBIDDEN_R2_SUFFIXES: &[&str] = &[".r2.cloudflarestorage.com", ".r2.dev"];
const MAX_BOOTSTRAP_BYTES: usize = 256 * 1024;
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;
const DOH_TIMEOUT: Duration = Duration::from_secs(8);
const BOOTSTRAP_FETCH_TIMEOUT: Duration = Duration::from_secs(12);
const CATALOG_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

static RUSTLS_RING_INIT: Once = Once::new();
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    RUSTLS_RING_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Builds a `reqwest::Client` using `rustls` + `ring` + compiled-in Mozilla `webpki-roots`.
/// Requires zero host CA certificate files (works in static musl, `scratch` containers, and Windows).
#[allow(deprecated)]
pub fn build_tls_http_client(timeout: Duration) -> Result<reqwest::Client> {
    ensure_rustls_ring_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(timeout)
        .build()
        .context("failed to build reqwest client with embedded webpki-roots")
}

/// Builds a TLS HTTP client tuned for large streaming Range downloads (`128–256 MiB`) with
/// per-socket connect and idle-read timeouts (no total-body cutoff while bytes keep flowing).
#[allow(deprecated)]
pub fn build_streaming_tls_http_client(
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<reqwest::Client> {
    ensure_rustls_ring_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .pool_max_idle_per_host(16)
        .tcp_nodelay(true)
        .build()
        .context("failed to build streaming reqwest client with embedded webpki-roots")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapMeshSeed {
    pub endpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default = "default_seed_role")]
    pub role: String,
}

fn default_seed_role() -> String {
    "seed".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapSeedGate {
    pub url: String,
    #[serde(default)]
    pub requires_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapHttpMirror {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub url: String,
    #[serde(default = "default_mirror_priority")]
    pub priority: i32,
}

fn default_mirror_priority() -> i32 {
    20
}

fn default_p2p_piece_size_bytes() -> usize {
    4 * 1024 * 1024
}

fn default_wan_max_per_peer_inflight() -> usize {
    8
}

fn default_lan_max_per_peer_inflight() -> usize {
    16
}

fn default_true() -> bool {
    true
}

fn default_lan_max_rtt_ms() -> u32 {
    15
}

fn default_r2_range_chunk_bytes() -> usize {
    128 * 1024 * 1024
}

fn default_r2_max_concurrent_streams() -> usize {
    4
}

fn default_stall_timeout_s() -> u64 {
    90
}

/// Signed dynamic transfer tuning policy carried inside `nosignal.bootstrap.v1`.
/// All numeric fields are integers so canonical JSON matches Python `json.dumps` byte-for-byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapTransferPolicy {
    #[serde(default = "default_p2p_piece_size_bytes")]
    pub p2p_piece_size_bytes: usize,
    #[serde(default = "default_wan_max_per_peer_inflight")]
    pub wan_max_per_peer_inflight: usize,
    #[serde(default = "default_lan_max_per_peer_inflight")]
    pub lan_max_per_peer_inflight: usize,
    #[serde(default = "default_true")]
    pub lan_prefer_http_range: bool,
    #[serde(default = "default_lan_max_rtt_ms")]
    pub lan_max_rtt_ms: u32,
    #[serde(default = "default_true")]
    pub hybrid_r2_webseed_enabled: bool,
    #[serde(default = "default_r2_range_chunk_bytes")]
    pub r2_range_chunk_bytes: usize,
    #[serde(default = "default_r2_max_concurrent_streams")]
    pub r2_max_concurrent_streams: usize,
    #[serde(default = "default_stall_timeout_s")]
    pub stall_timeout_s: u64,
    #[serde(default)]
    pub allow_r2_for_metered: bool,
}

impl Default for BootstrapTransferPolicy {
    fn default() -> Self {
        Self {
            p2p_piece_size_bytes: default_p2p_piece_size_bytes(),
            wan_max_per_peer_inflight: default_wan_max_per_peer_inflight(),
            lan_max_per_peer_inflight: default_lan_max_per_peer_inflight(),
            lan_prefer_http_range: default_true(),
            lan_max_rtt_ms: default_lan_max_rtt_ms(),
            hybrid_r2_webseed_enabled: default_true(),
            r2_range_chunk_bytes: default_r2_range_chunk_bytes(),
            r2_max_concurrent_streams: default_r2_max_concurrent_streams(),
            stall_timeout_s: default_stall_timeout_s(),
            allow_r2_for_metered: false,
        }
    }
}

impl BootstrapTransferPolicy {
    pub fn validated(&self) -> Self {
        let round_16k = |val: usize, lo: usize, hi: usize| -> usize {
            let clamped = val.clamp(lo, hi);
            ((clamped / 16_384).max(1)) * 16_384
        };
        Self {
            p2p_piece_size_bytes: round_16k(self.p2p_piece_size_bytes, 262_144, 16_777_216),
            wan_max_per_peer_inflight: self.wan_max_per_peer_inflight.clamp(1, 32),
            lan_max_per_peer_inflight: self.lan_max_per_peer_inflight.clamp(1, 64),
            lan_prefer_http_range: self.lan_prefer_http_range,
            lan_max_rtt_ms: self.lan_max_rtt_ms.clamp(1, 100),
            hybrid_r2_webseed_enabled: self.hybrid_r2_webseed_enabled,
            r2_range_chunk_bytes: round_16k(self.r2_range_chunk_bytes, 4_194_304, 268_435_456),
            r2_max_concurrent_streams: self.r2_max_concurrent_streams.clamp(1, 8),
            stall_timeout_s: self.stall_timeout_s.clamp(15, 600),
            allow_r2_for_metered: self.allow_r2_for_metered,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientVersionPolicy {
    pub latest: String,
    pub min_recommended: String,
    pub min_seed_gate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapClientVersions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_node: Option<ClientVersionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_ios: Option<ClientVersionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_android: Option<ClientVersionPolicy>,
}

/// Strictly parses `MAJOR.MINOR.PATCH[-prerelease]` (rejecting empty/malformed values).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => {
            if p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                || p.split('.').any(|seg| seg.is_empty())
            {
                return None;
            }
            (c, Some(p.to_string()))
        }
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    Some((parse_num(major_s)?, parse_num(minor_s)?, parse_num(patch_s)?, pre))
}

/// Compares two SemVer strings; stable releases sort greater than prereleases of the same core.
pub fn compare_semver(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (a_maj, a_min, a_pat, a_pre) = parse_semver(a)?;
    let (b_maj, b_min, b_pat, b_pre) = parse_semver(b)?;
    match (a_maj, a_min, a_pat).cmp(&(b_maj, b_min, b_pat)) {
        std::cmp::Ordering::Equal => match (a_pre, b_pre) {
            (None, None) => Some(std::cmp::Ordering::Equal),
            (None, Some(_)) => Some(std::cmp::Ordering::Greater),
            (Some(_), None) => Some(std::cmp::Ordering::Less),
            (Some(ap), Some(bp)) => {
                let mut ai = ap.split('.');
                let mut bi = bp.split('.');
                loop {
                    match (ai.next(), bi.next()) {
                        (None, None) => return Some(std::cmp::Ordering::Equal),
                        (None, Some(_)) => return Some(std::cmp::Ordering::Less),
                        (Some(_), None) => return Some(std::cmp::Ordering::Greater),
                        (Some(x), Some(y)) if x == y => continue,
                        (Some(x), Some(y)) => {
                            let xn = x.bytes().all(|b| b.is_ascii_digit()).then(|| x.parse::<u64>().ok()).flatten();
                            let yn = y.bytes().all(|b| b.is_ascii_digit()).then(|| y.parse::<u64>().ok()).flatten();
                            return Some(match (xn, yn) {
                                (Some(xi), Some(yi)) => xi.cmp(&yi),
                                (Some(_), None) => std::cmp::Ordering::Less,
                                (None, Some(_)) => std::cmp::Ordering::Greater,
                                (None, None) => x.cmp(y),
                            });
                        }
                    }
                }
            }
        },
        ord => Some(ord),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedNetworkBootstrap {
    pub schema: String,
    pub channel: String,
    pub catalog_seq: u64,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub mesh_seeds: Vec<BootstrapMeshSeed>,
    #[serde(default)]
    pub seed_gate: Option<BootstrapSeedGate>,
    #[serde(default)]
    pub http_mirrors: Vec<BootstrapHttpMirror>,
    #[serde(default)]
    pub catalog_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_policy: Option<BootstrapTransferPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_versions: Option<BootstrapClientVersions>,
    pub publisher_pubkey: String,
    pub signature_alg: String,
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CatalogPack {
    pub filename: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub idx_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_key: Option<String>,
    pub size_bytes: u64,
    #[serde(default)]
    pub tiers: Vec<String>,
    #[serde(default)]
    pub bounds: Option<Vec<f64>>,
    #[serde(default)]
    pub tile_count: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub blake3_root: Option<String>,
    #[serde(default)]
    pub seeded_sites: Vec<String>,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub region_group: String,
    #[serde(default)]
    pub state_code: Option<String>,
    #[serde(default)]
    pub bbox: Option<[f64; 4]>,
    #[serde(default)]
    pub is_duplicate_pilot: bool,
    #[serde(default)]
    pub superseded_by: Option<String>,
    #[serde(default)]
    pub sliceable: bool,
    #[serde(default)]
    pub sidecar_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays_base_packs: Vec<String>,
}

const VALID_CATEGORIES: &[&str] = &[
    "basemap",
    "terrain",
    "terrain-uhd",
    "imagery",
    "marine",
    "marine-uhd",
    "trails",
    "streets",
    "routing",
    "addresses",
    "knowledge",
    "apps",
];

fn is_uhd_terrain_filename_or_project(project: &str, filename: &str) -> bool {
    let p = project.trim().to_ascii_lowercase();
    let f = filename.trim().to_ascii_lowercase();
    matches!(p.as_str(), "terrain-uhd" | "terrain_uhd" | "uhd-terrain" | "uhd_terrain")
        || f.contains("terrain_uhd")
        || f.contains("terrain-uhd")
}

fn is_uhd_marine_filename_or_project(project: &str, filename: &str) -> bool {
    let p = project.trim().to_ascii_lowercase();
    let f = filename.trim().to_ascii_lowercase();
    matches!(
        p.as_str(),
        "marine-uhd" | "marine_uhd" | "marine-s102-uhd" | "marine_s102_uhd" | "s102-uhd"
    ) || f.contains("s102_uhd")
        || f.contains("s102-uhd")
        || f.contains("marine_uhd")
        || f.contains("marine-uhd")
        || f.contains("marine_bathy_uhd")
}

fn normalize_category(project: &str, filename: &str) -> String {
    let p = project.trim().to_ascii_lowercase();
    let f = filename.trim().to_ascii_lowercase();
    if is_uhd_terrain_filename_or_project(&p, &f) {
        return "terrain-uhd".to_string();
    }
    if is_uhd_marine_filename_or_project(&p, &f) {
        return "marine-uhd".to_string();
    }
    if VALID_CATEGORIES.contains(&p.as_str()) {
        return p;
    }
    match p.as_str() {
        "viewer" | "app" | "ui" => return "apps".to_string(),
        "marinezim" => return "marine".to_string(),
        "streetzim" => return "streets".to_string(),
        "routing-szci" | "szci-routing" => return "routing".to_string(),
        "address" | "addresses-overture" => return "addresses".to_string(),
        "hamzim" | "wikipedia" | "kiwix" | "manual" | "reference" => {
            return "knowledge".to_string();
        }
        _ => {}
    }
    if f.contains("world_base") || f.contains("basemap") {
        "basemap".to_string()
    } else if f.contains("marinezim") || f.contains("marine") {
        "marine".to_string()
    } else if f.contains("imagery") {
        "imagery".to_string()
    } else if f.contains("trails") {
        "trails".to_string()
    } else if f.starts_with("nosignal_routing")
        || f.starts_with("routing_")
        || f.contains("_routing_")
    {
        "routing".to_string()
    } else if f.starts_with("nosignal_addresses")
        || f.starts_with("addresses_")
        || f.starts_with("overture_addresses")
        || f.contains("_addresses_")
    {
        "addresses".to_string()
    } else if f.starts_with("nosignal_streets")
        || f.starts_with("osm-")
        || f.contains("streetzim")
        || f.contains("_streets_")
        || f.contains("streets")
    {
        "streets".to_string()
    } else if f.contains("viewer") || f.contains("_ui_") {
        "apps".to_string()
    } else if f.contains("wikipedia")
        || f.contains("ifixit")
        || f.contains("hamzim")
        || f.contains("field-manual")
        || f.contains("kiwix")
    {
        "knowledge".to_string()
    } else {
        "terrain".to_string()
    }
}

fn is_us_state_code(code: &str) -> bool {
    matches!(
        code,
        "AL" | "AK"
            | "AZ"
            | "AR"
            | "CA"
            | "CO"
            | "CT"
            | "DE"
            | "DC"
            | "FL"
            | "GA"
            | "HI"
            | "ID"
            | "IL"
            | "IN"
            | "IA"
            | "KS"
            | "KY"
            | "LA"
            | "ME"
            | "MD"
            | "MA"
            | "MI"
            | "MN"
            | "MS"
            | "MO"
            | "MT"
            | "NE"
            | "NV"
            | "NH"
            | "NJ"
            | "NM"
            | "NY"
            | "NC"
            | "ND"
            | "OH"
            | "OK"
            | "OR"
            | "PA"
            | "PR"
            | "RI"
            | "SC"
            | "SD"
            | "TN"
            | "TX"
            | "UT"
            | "VT"
            | "VA"
            | "WA"
            | "WV"
            | "WI"
            | "WY"
    )
}

fn extract_us_state_code(region: &str, filename: &str) -> Option<String> {
    for src in [region, filename] {
        let norm = src.to_ascii_lowercase().replace('-', "_");
        let parts: Vec<&str> = norm
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect();
        for w in parts.windows(2) {
            if (w[0] == "us" || w[0] == "uhd") && w[1].len() == 2 {
                let up = w[1].to_ascii_uppercase();
                if is_us_state_code(&up) {
                    return Some(up);
                }
            }
        }
        for w in parts.windows(3) {
            if w[0] == "us" && w[2].len() == 2 {
                let up = w[2].to_ascii_uppercase();
                if is_us_state_code(&up) {
                    return Some(up);
                }
            }
        }
        if let Some(first) = parts.first() {
            if first.len() == 2 {
                let up = first.to_ascii_uppercase();
                if is_us_state_code(&up) {
                    return Some(up);
                }
            }
        }
    }
    None
}

fn infer_region_group(category: &str, state_code: Option<&str>) -> String {
    if let Some(st) = state_code {
        return match st {
            "WA" | "OR" | "CA" | "ID" | "MT" | "WY" | "NV" | "UT" | "CO" | "AK" | "HI" => {
                "us-west".to_string()
            }
            "AZ" | "NM" | "TX" | "OK" => "us-southwest".to_string(),
            "FL" | "GA" | "AL" | "MS" | "LA" | "SC" | "NC" | "VA" | "TN" | "KY" | "AR" | "WV"
            | "PR" => "us-southeast".to_string(),
            "ME" | "NH" | "VT" | "MA" | "RI" | "CT" | "NY" | "NJ" | "PA" | "DE" | "MD" | "DC" => {
                "us-northeast".to_string()
            }
            "OH" | "IN" | "IL" | "MI" | "WI" | "MN" | "IA" | "MO" | "ND" | "SD" | "NE" | "KS" => {
                "us-midwest".to_string()
            }
            _ => "other".to_string(),
        };
    }
    if matches!(category, "basemap" | "knowledge" | "apps") {
        "global".to_string()
    } else if matches!(category, "marine" | "marine-uhd") {
        "us-coastal".to_string()
    } else {
        "other".to_string()
    }
}

fn filename_looks_pilot_duplicate(filename: &str) -> bool {
    let low = filename.trim().to_ascii_lowercase();
    if low.contains("_uhd_") || low.contains("-uhd-") || low.contains("terrain_uhd") || low.contains("s102_uhd") {
        return false;
    }
    low.contains("_pilot")
        || low.contains("-pilot")
        || low.contains("_test")
        || low.contains("-test")
        || low.starts_with("sample_")
        || low.ends_with(".incomplete")
        || low.ends_with(".partial")
        || low.ends_with(".tmp")
}

impl CatalogPack {
    /// Populates optional Phase 2 guided-download metadata deterministically when absent in older catalogs.
    pub fn infer_metadata(&mut self) {
        let lt = self
            .layer_type
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if lt == "terrain-uhd" || lt == "terrain_uhd" {
            self.category = "terrain-uhd".to_string();
        } else if matches!(lt.as_str(), "marine-uhd" | "marine_uhd" | "marine-s102-uhd") {
            self.category = "marine-uhd".to_string();
        } else if self.category.trim().is_empty()
            || !VALID_CATEGORIES.contains(&self.category.trim().to_ascii_lowercase().as_str())
        {
            self.category = normalize_category(&self.project, &self.filename);
        } else {
            let cat_low = self.category.trim().to_ascii_lowercase();
            if cat_low == "terrain" && is_uhd_terrain_filename_or_project(&self.project, &self.filename) {
                self.category = "terrain-uhd".to_string();
            } else if cat_low == "marine" && is_uhd_marine_filename_or_project(&self.project, &self.filename) {
                self.category = "marine-uhd".to_string();
            } else {
                self.category = cat_low;
            }
        }
        if self.layer_type.is_none() {
            if self.category == "terrain-uhd" {
                self.layer_type = Some("terrain-uhd".to_string());
            } else if self.category == "marine-uhd" {
                self.layer_type = Some("marine-s102-uhd".to_string());
            }
        }
        if self.state_code.is_none() {
            self.state_code = extract_us_state_code(&self.region, &self.filename);
        } else if let Some(ref mut sc) = self.state_code {
            let up = sc.trim().to_ascii_uppercase();
            if up.is_empty() {
                self.state_code = None;
            } else {
                *sc = up;
            }
        }
        if self.region_group.trim().is_empty() {
            self.region_group = infer_region_group(&self.category, self.state_code.as_deref());
        }
        if self.bbox.is_none() {
            if let Some(ref b) = self.bounds {
                if b.len() == 4 && b.iter().all(|v| v.is_finite()) {
                    self.bbox = Some([b[0], b[1], b[2], b[3]]);
                }
            }
        }
        if !self.is_duplicate_pilot && filename_looks_pilot_duplicate(&self.filename) {
            self.is_duplicate_pilot = true;
        }
        let is_spatial = matches!(
            self.category.as_str(),
            "basemap" | "terrain" | "terrain-uhd" | "imagery" | "marine" | "marine-uhd" | "trails" | "streets"
        );
        if !self.sliceable {
            let has_idx = self
                .idx_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if has_idx || (is_spatial && !self.tiers.is_empty()) {
                self.sliceable = true;
            }
        }
        if !is_spatial && self.idx_url.as_deref().map(str::trim).unwrap_or("").is_empty() {
            self.sliceable = false;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteCatalog {
    pub schema: String,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub packs: Vec<CatalogPack>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxtPointer {
    pub version: String,
    pub url: String,
    pub pk: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapCacheRecord {
    pub schema: String,
    pub bootstrap_url: String,
    pub raw_json: String,
    pub bootstrap: SeedNetworkBootstrap,
    #[serde(default)]
    pub catalog_packs: Vec<CatalogPack>,
    pub dns_discovery_source: String,
    #[serde(default)]
    pub dns_txt_url: Option<String>,
    #[serde(default)]
    pub dns_txt_pk_match: Option<bool>,
    pub fetched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapStatusResponse {
    pub schema: String,
    pub verified: bool,
    pub stale: bool,
    pub channel: String,
    pub catalog_seq: u64,
    pub issued_at: Option<String>,
    pub expires_at: Option<String>,
    pub publisher_pubkey: Option<String>,
    pub bootstrap_url: Option<String>,
    pub dns_discovery_source: String,
    pub dns_txt_record: String,
    pub dns_txt_url: Option<String>,
    pub dns_txt_pk_match: Option<bool>,
    pub mesh_seeds: Vec<BootstrapMeshSeed>,
    pub seed_gate: Option<BootstrapSeedGate>,
    pub http_mirrors: Vec<BootstrapHttpMirror>,
    pub catalog_url: Option<String>,
    pub catalog_packs: Vec<CatalogPack>,
    pub transfer_policy: BootstrapTransferPolicy,
    pub client_versions: Option<BootstrapClientVersions>,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BootstrapConfig {
    pub channel: String,
    pub url_override: Option<String>,
    pub url_override_source: Option<String>, // "cli_override" | "env_override"
    pub trusted_pubkeys: Vec<String>,
    pub doh_endpoint: String,
    #[cfg(test)]
    pub allow_http_loopback_for_tests: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            channel: "prod".to_string(),
            url_override: None,
            url_override_source: None,
            trusted_pubkeys: DEFAULT_BOOTSTRAP_PUBKEYS
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            doh_endpoint: DEFAULT_DOH_ENDPOINT.to_string(),
            #[cfg(test)]
            allow_http_loopback_for_tests: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum BootstrapVerifyError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("unsupported bootstrap schema: {0}")]
    UnsupportedSchema(String),
    #[error("unsupported signature_alg: {0}")]
    UnsupportedSignatureAlg(String),
    #[error("rollback detected: catalog_seq {seq} < minimum {min_seq}")]
    Rollback { seq: u64, min_seq: u64 },
    #[error("bootstrap manifest expired at {0}")]
    Expired(String),
    #[error("invalid publisher_pubkey")]
    InvalidPublicKey,
    #[error("no trusted publisher pubkeys configured")]
    NoTrustedKeys,
    #[error("publisher_pubkey is not in trusted_pubkeys")]
    UntrustedPublisher,
    #[error("invalid Ed25519 signature format")]
    InvalidSignatureFormat,
    #[error("Ed25519 signature verification failed")]
    SignatureFailed,
    #[error("zero-IP invariant violated: {0}")]
    ZeroIpViolation(String),
    #[error("forbidden raw R2 URL: {0}")]
    ForbiddenRawR2Url(String),
    #[error("invalid URL for {field}: {url}")]
    InvalidUrl { field: &'static str, url: String },
    #[error("invalid DNS TXT pointer: {0}")]
    InvalidDnsTxt(String),
}

#[derive(Debug, Error)]
pub enum BootstrapRefreshError {
    #[error("{0}")]
    VerifyFailed(String),
    #[error("{0}")]
    NetworkFailed(String),
}

fn is_hex_lower(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn host_is_forbidden_r2(host_lower: &str) -> bool {
    FORBIDDEN_R2_SUFFIXES.iter().any(|suffix| {
        let bare = suffix.trim_start_matches('.');
        host_lower == bare || host_lower.ends_with(suffix)
    })
}

/// Validates a public HTTPS URL (non-raw-R2: rejects `*.r2.dev` and `*.r2.cloudflarestorage.com`).
pub fn validate_https_non_raw_r2_url(
    raw: &str,
    field: &'static str,
) -> Result<String, BootstrapVerifyError> {
    let clean = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(clean).map_err(|_| BootstrapVerifyError::InvalidUrl {
        field,
        url: raw.to_string(),
    })?;
    if parsed.scheme() != "https" {
        return Err(BootstrapVerifyError::InvalidUrl {
            field,
            url: raw.to_string(),
        });
    }
    let Some(host) = parsed.host_str() else {
        return Err(BootstrapVerifyError::InvalidUrl {
            field,
            url: raw.to_string(),
        });
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(BootstrapVerifyError::InvalidUrl {
            field,
            url: raw.to_string(),
        });
    }
    if host_is_forbidden_r2(&host_lower) {
        return Err(BootstrapVerifyError::ForbiddenRawR2Url(host_lower));
    }
    Ok(clean.to_string())
}

/// Validates a DNS-discovered or overridden bootstrap fetch URL: HTTPS, non-IP-literal, non-raw-R2.
pub fn validate_bootstrap_fetch_url(
    raw: &str,
    field: &'static str,
) -> Result<String, BootstrapVerifyError> {
    let clean = validate_https_non_raw_r2_url(raw, field)?;
    if url_host_is_ip_literal(&clean) {
        return Err(BootstrapVerifyError::ZeroIpViolation(format!(
            "{field} must not use an IP literal host"
        )));
    }
    Ok(clean)
}

/// Validates a `mesh_seeds[].relay_url`: HTTPS and non-IP-literal host.
pub fn validate_relay_url(raw: &str) -> Result<String, BootstrapVerifyError> {
    let clean = raw.trim();
    let parsed = Url::parse(clean).map_err(|_| BootstrapVerifyError::InvalidUrl {
        field: "relay_url",
        url: raw.to_string(),
    })?;
    if parsed.scheme() != "https" || parsed.host_str().map(str::is_empty).unwrap_or(true) {
        return Err(BootstrapVerifyError::InvalidUrl {
            field: "relay_url",
            url: raw.to_string(),
        });
    }
    if url_host_is_ip_literal(clean) {
        return Err(BootstrapVerifyError::ZeroIpViolation(format!(
            "relay_url embeds IP literal: {clean}"
        )));
    }
    Ok(clean.to_string())
}

/// Immune to `serde_json/preserve_order`: always emits object keys sorted lexicographically by `BTreeMap`.
struct SortedJsonValue<'a>(&'a Value);

impl<'a> Serialize for SortedJsonValue<'a> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self.0 {
            Value::Null => serializer.serialize_none(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => n.serialize(serializer),
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(arr) => {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for elem in arr {
                    seq.serialize_element(&SortedJsonValue(elem))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let ordered: BTreeMap<&str, &Value> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                let mut out = serializer.serialize_map(Some(ordered.len()))?;
                for (k, v) in ordered {
                    out.serialize_entry(k, &SortedJsonValue(v))?;
                }
                out.end()
            }
        }
    }
}

/// Produces canonical recursively sorted compact UTF-8 JSON bytes excluding `signature_alg` and `signature`.
/// Matches `scripts/sign_bootstrap_catalog.py::canonical_json_bytes` and Swift `SeedBootstrapVerifier` byte-for-byte.
pub fn canonical_json_bytes_sorted(raw_json: &str) -> Result<Vec<u8>, BootstrapVerifyError> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| BootstrapVerifyError::InvalidJson(e.to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(BootstrapVerifyError::InvalidJson(
            "root JSON value must be an object".to_string(),
        ));
    };
    let mut filtered = serde_json::Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k == "signature_alg" || k == "signature" {
            continue;
        }
        filtered.insert(k.clone(), v.clone());
    }
    let filtered_val = Value::Object(filtered);
    serde_json::to_vec(&SortedJsonValue(&filtered_val))
        .map_err(|e| BootstrapVerifyError::InvalidJson(e.to_string()))
}

/// Verifies a signed `nosignal.bootstrap.v1` JSON string against all cryptographic and zero-IP/R2 invariants.
pub fn verify_bootstrap_manifest(
    raw_json: &str,
    trusted_pubkeys: &[String],
    min_seq: u64,
    now_utc: DateTime<Utc>,
) -> Result<SeedNetworkBootstrap, BootstrapVerifyError> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| BootstrapVerifyError::InvalidJson(e.to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(BootstrapVerifyError::InvalidJson(
            "root JSON value must be an object".to_string(),
        ));
    };

    // Strict check on catalog_seq type (must be non-negative JSON integer, not bool/float/string).
    let Some(seq_val) = obj.get("catalog_seq") else {
        return Err(BootstrapVerifyError::InvalidJson(
            "missing catalog_seq".to_string(),
        ));
    };
    let Some(seq_u64) = seq_val.as_u64() else {
        return Err(BootstrapVerifyError::InvalidJson(
            "catalog_seq must be a non-negative integer".to_string(),
        ));
    };

    let decoded: SeedNetworkBootstrap = serde_json::from_value(val.clone())
        .map_err(|e| BootstrapVerifyError::InvalidJson(e.to_string()))?;

    if decoded.schema != BOOTSTRAP_SCHEMA {
        return Err(BootstrapVerifyError::UnsupportedSchema(decoded.schema));
    }
    if decoded.signature_alg != "ed25519" {
        return Err(BootstrapVerifyError::UnsupportedSignatureAlg(
            decoded.signature_alg,
        ));
    }
    if seq_u64 < min_seq {
        return Err(BootstrapVerifyError::Rollback {
            seq: seq_u64,
            min_seq,
        });
    }

    let expires_dt = DateTime::parse_from_rfc3339(decoded.expires_at.trim())
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| BootstrapVerifyError::InvalidJson("invalid expires_at timestamp".to_string()))?;
    if now_utc > expires_dt {
        return Err(BootstrapVerifyError::Expired(decoded.expires_at));
    }

    let pub_hex = decoded.publisher_pubkey.as_str();
    if !is_hex_lower(pub_hex, 64) {
        return Err(BootstrapVerifyError::InvalidPublicKey);
    }

    let normalized_trusted: Vec<String> = trusted_pubkeys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    if normalized_trusted.is_empty() {
        return Err(BootstrapVerifyError::NoTrustedKeys);
    }
    if !normalized_trusted.iter().any(|k| k == pub_hex) {
        return Err(BootstrapVerifyError::UntrustedPublisher);
    }

    let sig_hex = decoded.signature.as_str();
    if !is_hex_lower(sig_hex, 128) {
        return Err(BootstrapVerifyError::InvalidSignatureFormat);
    }

    for seed in &decoded.mesh_seeds {
        if !is_hex_lower(&seed.endpoint_id, 64) {
            return Err(BootstrapVerifyError::ZeroIpViolation(format!(
                "invalid mesh_seeds endpoint_id: {}",
                seed.endpoint_id
            )));
        }
        if let Some(ref relay) = seed.relay_url {
            if !relay.trim().is_empty() {
                validate_relay_url(relay)?;
            }
        }
    }

    if let Some(ref cat_url) = decoded.catalog_url {
        if !cat_url.trim().is_empty() {
            validate_https_non_raw_r2_url(cat_url, "catalog_url")?;
        }
    }

    if let Some(ref sg) = decoded.seed_gate {
        validate_https_non_raw_r2_url(&sg.url, "seed_gate.url")?;
    }

    for mirror in &decoded.http_mirrors {
        validate_https_non_raw_r2_url(&mirror.url, "http_mirrors.url")?;
    }

    if let Some(ref cv) = decoded.client_versions {
        for (label, opt_pol) in [
            ("mesh_node", &cv.mesh_node),
            ("map_ios", &cv.map_ios),
            ("map_android", &cv.map_android),
        ] {
            if let Some(pol) = opt_pol {
                for (field, ver) in [
                    ("latest", &pol.latest),
                    ("min_recommended", &pol.min_recommended),
                    ("min_seed_gate", &pol.min_seed_gate),
                ] {
                    if parse_semver(ver).is_none() {
                        return Err(BootstrapVerifyError::InvalidJson(format!(
                            "invalid SemVer for client_versions.{label}.{field}: {ver}"
                        )));
                    }
                }
                if let Some(ref ru) = pol.release_url {
                    if !ru.trim().is_empty() {
                        validate_https_non_raw_r2_url(ru, "client_versions.release_url")?;
                    }
                }
                if let Some(ref mu) = pol.manifest_url {
                    if !mu.trim().is_empty() {
                        validate_https_non_raw_r2_url(mu, "client_versions.manifest_url")?;
                    }
                }
            }
        }
    }

    let pub_bytes: [u8; 32] = hex::decode(pub_hex)
        .map_err(|_| BootstrapVerifyError::InvalidPublicKey)?
        .try_into()
        .map_err(|_| BootstrapVerifyError::InvalidPublicKey)?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|_| BootstrapVerifyError::InvalidPublicKey)?;

    let sig_bytes: [u8; 64] = hex::decode(sig_hex)
        .map_err(|_| BootstrapVerifyError::InvalidSignatureFormat)?
        .try_into()
        .map_err(|_| BootstrapVerifyError::InvalidSignatureFormat)?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical = canonical_json_bytes_sorted(raw_json)?;
    vk.verify_strict(&canonical, &sig)
        .map_err(|_| BootstrapVerifyError::SignatureFailed)?;

    Ok(decoded)
}

/// Strips outer RFC 1035 TXT quoting and concatenates multi-string chunks like `"part1" "part2"`.
pub fn unquote_dns_txt_data(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains('"') {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            c if in_quotes => out.push(c),
            c if !c.is_ascii_whitespace() => out.push(c),
            _ => {}
        }
    }
    out
}

/// Strict parser for `_nosignalmesh.nosignalmaps.com` TXT record:
/// `v=nsm1;url=https://bootstrap.nosignalmaps.com/v1/bootstrap.json;pk=<64-lowercase-hex>`
pub fn parse_dns_txt_pointer(raw: &str) -> Result<DnsTxtPointer, BootstrapVerifyError> {
    let unquoted = unquote_dns_txt_data(raw);
    let mut seen: HashSet<String> = HashSet::new();
    let mut version: Option<String> = None;
    let mut url: Option<String> = None;
    let mut pk: Option<String> = None;

    for part in unquoted.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(BootstrapVerifyError::InvalidDnsTxt(format!(
                "malformed token: {trimmed}"
            )));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if !seen.insert(key.clone()) {
            return Err(BootstrapVerifyError::InvalidDnsTxt(format!(
                "duplicate key: {key}"
            )));
        }
        match key.as_str() {
            "v" => version = Some(val.to_string()),
            "url" => url = Some(val.to_string()),
            "pk" => {
                if !is_hex_lower(val, 64) {
                    return Err(BootstrapVerifyError::InvalidDnsTxt(
                        "pk must be 64 lowercase hex chars".to_string(),
                    ));
                }
                pk = Some(val.to_string());
            }
            _ => {}
        }
    }

    let Some(v) = version else {
        return Err(BootstrapVerifyError::InvalidDnsTxt(
            "missing v field".to_string(),
        ));
    };
    if v != "nsm1" {
        return Err(BootstrapVerifyError::InvalidDnsTxt(format!(
            "unsupported TXT version: {v}"
        )));
    }
    let Some(raw_url) = url else {
        return Err(BootstrapVerifyError::InvalidDnsTxt(
            "missing url field".to_string(),
        ));
    };
    let clean_url = validate_bootstrap_fetch_url(&raw_url, "dns_txt.url")?;

    Ok(DnsTxtPointer {
        version: v,
        url: clean_url,
        pk,
    })
}

/// Encodes an RFC 1035 / RFC 8484 DNS query packet for `QTYPE=TXT (16)`, `QCLASS=IN (1)`.
pub fn encode_dns_txt_query(domain: &str) -> Result<Vec<u8>> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        bail!("DNS query domain must not be empty");
    }
    let mut pkt = Vec::with_capacity(clean.len() + 18);
    // Header: ID=0 (recommended by RFC 8484 for HTTP caching), Flags=0x0100 (RD=1), QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            bail!("invalid DNS label: {label}");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize> {
    let mut hops = 0usize;
    loop {
        if offset >= packet.len() {
            bail!("truncated DNS name");
        }
        let len = packet[offset];
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(offset + 2);
        }
        if len == 0 {
            return Ok(offset + 1);
        }
        if len & 0xC0 != 0 {
            bail!("invalid DNS label flag");
        }
        offset += 1 + (len as usize);
        hops += 1;
        if hops > 128 {
            bail!("DNS name exceeded max label depth");
        }
    }
}

/// Decodes TXT answer records from an RFC 8484 DNS wire-format response packet.
pub fn decode_dns_txt_response(packet: &[u8]) -> Result<Vec<String>> {
    if packet.len() < 12 {
        bail!("DNS wire response too short");
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        bail!("DNS wire packet is not a response");
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        bail!("DNS wire response returned RCODE={rcode}");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            bail!("truncated DNS question section");
        }
        offset += 4;
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            bail!("truncated DNS answer header");
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            bail!("truncated DNS answer RDATA");
        }
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;

        if rtype == 16 && rclass == 1 {
            let mut pos = 0usize;
            let mut joined = String::new();
            while pos < rdata.len() {
                let slen = rdata[pos] as usize;
                pos += 1;
                if pos + slen > rdata.len() {
                    bail!("truncated TXT character-string in RDATA");
                }
                if let Ok(chunk) = std::str::from_utf8(&rdata[pos..pos + slen]) {
                    joined.push_str(chunk);
                }
                pos += slen;
            }
            if !joined.is_empty() {
                out.push(joined);
            }
        }
    }
    Ok(out)
}

pub fn default_dns_record_for_channel(channel: &str) -> &'static str {
    if channel.eq_ignore_ascii_case("beta") {
        DEFAULT_BOOTSTRAP_DNS_BETA
    } else {
        DEFAULT_BOOTSTRAP_DNS_PROD
    }
}

pub fn default_bootstrap_url_for_channel(channel: &str) -> &'static str {
    if channel.eq_ignore_ascii_case("beta") {
        DEFAULT_BOOTSTRAP_URL_BETA
    } else {
        DEFAULT_BOOTSTRAP_URL_PROD
    }
}

fn compute_pk_match(pk_hint: Option<&str>, trusted: &[String]) -> Option<bool> {
    let hint = pk_hint?.trim().to_ascii_lowercase();
    if hint.is_empty() {
        return None;
    }
    Some(trusted.iter().any(|k| k == &hint))
}

fn write_cache_atomic(state_dir: &Path, rec: &BootstrapCacheRecord) -> std::io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = state_dir.join(format!(".{BOOTSTRAP_CACHE_FILE}.{pid}.{seq}.tmp"));
    let final_path = state_dir.join(BOOTSTRAP_CACHE_FILE);
    let bytes = serde_json::to_vec_pretty(rec)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

struct BootstrapRuntimeState {
    channel: String,
    verified_bootstrap: Option<SeedNetworkBootstrap>,
    verified_raw_json: Option<String>,
    catalog_packs: Vec<CatalogPack>,
    bootstrap_url: Option<String>,
    dns_discovery_source: String,
    dns_txt_url: Option<String>,
    dns_txt_pk_match: Option<bool>,
    stale: bool,
    last_sync_at: Option<String>,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct BootstrapClient {
    config: Arc<BootstrapConfig>,
    state_dir: Option<PathBuf>,
    http: reqwest::Client,
    state: Arc<RwLock<BootstrapRuntimeState>>,
}

impl BootstrapClient {
    pub fn default_in_memory() -> Self {
        let cfg = BootstrapConfig::default();
        let http = build_tls_http_client(BOOTSTRAP_FETCH_TIMEOUT)
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            state: Arc::new(RwLock::new(BootstrapRuntimeState {
                channel: cfg.channel.clone(),
                verified_bootstrap: None,
                verified_raw_json: None,
                catalog_packs: Vec::new(),
                bootstrap_url: None,
                dns_discovery_source: "none".to_string(),
                dns_txt_url: None,
                dns_txt_pk_match: None,
                stale: false,
                last_sync_at: None,
                last_error: None,
            })),
            config: Arc::new(cfg),
            state_dir: None,
            http,
        }
    }

    pub fn open(state_dir: Option<PathBuf>, mut config: BootstrapConfig) -> Result<Self> {
        if config.channel != "beta" {
            config.channel = "prod".to_string();
        }
        config.trusted_pubkeys = config
            .trusted_pubkeys
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();

        let http = build_tls_http_client(BOOTSTRAP_FETCH_TIMEOUT)?;
        let mut runtime = BootstrapRuntimeState {
            channel: config.channel.clone(),
            verified_bootstrap: None,
            verified_raw_json: None,
            catalog_packs: Vec::new(),
            bootstrap_url: None,
            dns_discovery_source: "none".to_string(),
            dns_txt_url: None,
            dns_txt_pk_match: None,
            stale: false,
            last_sync_at: None,
            last_error: None,
        };

        // Load and cryptographically re-verify cached bootstrap manifest (discard if tampered).
        if let Some(ref dir) = state_dir {
            let cache_path = dir.join(BOOTSTRAP_CACHE_FILE);
            if cache_path.is_file() {
                if let Ok(raw_file) = fs::read_to_string(&cache_path) {
                    if let Ok(rec) = serde_json::from_str::<BootstrapCacheRecord>(&raw_file) {
                        // Use Unix epoch as `now` for offline cache load so a previously verified
                        // manifest still boots offline, while still enforcing signature, pinned key,
                        // zero-IP, and non-raw-R2 checks.
                        match verify_bootstrap_manifest(
                            &rec.raw_json,
                            &config.trusted_pubkeys,
                            0,
                            DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now),
                        ) {
                            Ok(verified) => {
                                let mut packs = rec.catalog_packs;
                                for p in &mut packs {
                                    p.infer_metadata();
                                }
                                runtime.verified_bootstrap = Some(verified);
                                runtime.verified_raw_json = Some(rec.raw_json);
                                runtime.catalog_packs = packs;
                                runtime.bootstrap_url = Some(rec.bootstrap_url);
                                runtime.dns_discovery_source = "cache_fallback".to_string();
                                runtime.dns_txt_url = rec.dns_txt_url;
                                runtime.dns_txt_pk_match = rec.dns_txt_pk_match;
                                runtime.stale = true;
                                runtime.last_sync_at = Some(rec.fetched_at);
                            }
                            Err(err) => {
                                tracing::warn!(
                                    "Discarding invalid/tampered bootstrap cache {}: {err}",
                                    cache_path.display()
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            config: Arc::new(config),
            state_dir,
            http,
            state: Arc::new(RwLock::new(runtime)),
        })
    }

    pub fn trusted_pubkeys(&self) -> &[String] {
        &self.config.trusted_pubkeys
    }

    pub fn channel(&self) -> String {
        self.state.read().channel.clone()
    }

    pub fn status(&self) -> BootstrapStatusResponse {
        let g = self.state.read();
        let dns_record = default_dns_record_for_channel(&g.channel).to_string();
        if let Some(ref b) = g.verified_bootstrap {
            BootstrapStatusResponse {
                schema: BOOTSTRAP_STATUS_SCHEMA.to_string(),
                verified: true,
                stale: g.stale,
                channel: b.channel.clone(),
                catalog_seq: b.catalog_seq,
                issued_at: Some(b.issued_at.clone()),
                expires_at: Some(b.expires_at.clone()),
                publisher_pubkey: Some(b.publisher_pubkey.clone()),
                bootstrap_url: g.bootstrap_url.clone(),
                dns_discovery_source: g.dns_discovery_source.clone(),
                dns_txt_record: dns_record,
                dns_txt_url: g.dns_txt_url.clone(),
                dns_txt_pk_match: g.dns_txt_pk_match,
                mesh_seeds: b.mesh_seeds.clone(),
                seed_gate: b.seed_gate.clone(),
                http_mirrors: b.http_mirrors.clone(),
                catalog_url: b.catalog_url.clone(),
                catalog_packs: g.catalog_packs.clone(),
                transfer_policy: b
                    .transfer_policy
                    .as_ref()
                    .map(BootstrapTransferPolicy::validated)
                    .unwrap_or_default(),
                client_versions: b.client_versions.clone(),
                last_sync_at: g.last_sync_at.clone(),
                last_error: g.last_error.clone(),
            }
        } else {
            BootstrapStatusResponse {
                schema: BOOTSTRAP_STATUS_SCHEMA.to_string(),
                verified: false,
                stale: false,
                channel: g.channel.clone(),
                catalog_seq: 0,
                issued_at: None,
                expires_at: None,
                publisher_pubkey: None,
                bootstrap_url: g.bootstrap_url.clone(),
                dns_discovery_source: g.dns_discovery_source.clone(),
                dns_txt_record: dns_record,
                dns_txt_url: g.dns_txt_url.clone(),
                dns_txt_pk_match: g.dns_txt_pk_match,
                mesh_seeds: Vec::new(),
                seed_gate: None,
                http_mirrors: Vec::new(),
                catalog_url: None,
                catalog_packs: Vec::new(),
                transfer_policy: BootstrapTransferPolicy::default(),
                client_versions: None,
                last_sync_at: g.last_sync_at.clone(),
                last_error: g.last_error.clone(),
            }
        }
    }

    pub fn verified_bootstrap(&self) -> Option<SeedNetworkBootstrap> {
        self.state.read().verified_bootstrap.clone()
    }

    pub fn effective_transfer_policy(&self) -> BootstrapTransferPolicy {
        self.state
            .read()
            .verified_bootstrap
            .as_ref()
            .and_then(|b| b.transfer_policy.as_ref())
            .map(BootstrapTransferPolicy::validated)
            .unwrap_or_default()
    }

    pub fn client_versions(&self) -> Option<BootstrapClientVersions> {
        self.state
            .read()
            .verified_bootstrap
            .as_ref()
            .and_then(|b| b.client_versions.clone())
    }

    pub fn catalog_packs(&self) -> Vec<CatalogPack> {
        self.state.read().catalog_packs.clone()
    }

    #[cfg(test)]
    pub fn set_catalog_packs_for_test(&self, mut packs: Vec<CatalogPack>) {
        for p in &mut packs {
            p.infer_metadata();
        }
        self.state.write().catalog_packs = packs;
    }

    fn validate_candidate_url(&self, raw: &str, field: &'static str) -> Result<String, BootstrapVerifyError> {
        #[cfg(test)]
        if self.config.allow_http_loopback_for_tests {
            if let Ok(parsed) = Url::parse(raw.trim()) {
                if parsed.scheme() == "http"
                    && matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost") | Some("[::1]"))
                {
                    return Ok(raw.trim().trim_end_matches('/').to_string());
                }
            }
        }
        validate_bootstrap_fetch_url(raw, field)
    }

    async fn resolve_doh_json(&self, dns_record: &str) -> Result<DnsTxtPointer> {
        let mut doh_url = Url::parse(&self.config.doh_endpoint)?;
        doh_url
            .query_pairs_mut()
            .append_pair("name", dns_record)
            .append_pair("type", "TXT");
        let resp = self
            .http
            .get(doh_url)
            .header("Accept", "application/dns-json")
            .timeout(DOH_TIMEOUT)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("DoH JSON HTTP {}", resp.status());
        }
        let raw_bytes = resp.bytes().await?;
        let body: Value = serde_json::from_slice(&raw_bytes)?;
        if body.get("Status").and_then(Value::as_i64).unwrap_or(-1) != 0 {
            bail!("DoH JSON DNS status != 0");
        }
        let Some(answers) = body.get("Answer").and_then(Value::as_array) else {
            bail!("DoH JSON missing Answer array");
        };
        let mut last_err = None;
        for ans in answers {
            if ans.get("type").and_then(Value::as_u64) != Some(16) {
                continue;
            }
            let Some(data) = ans.get("data").and_then(Value::as_str) else {
                continue;
            };
            match parse_dns_txt_pointer(data) {
                Ok(ptr) => return Ok(ptr),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        if let Some(err) = last_err {
            bail!("no valid nsm1 TXT record in DoH JSON ({err})");
        }
        bail!("no TXT record found in DoH JSON answer")
    }

    async fn resolve_doh_wire(&self, dns_record: &str) -> Result<DnsTxtPointer> {
        let query_pkt = encode_dns_txt_query(dns_record)?;
        let encoded = URL_SAFE_NO_PAD.encode(&query_pkt);
        let mut doh_url = Url::parse(&self.config.doh_endpoint)?;
        doh_url.query_pairs_mut().append_pair("dns", &encoded);
        let resp = self
            .http
            .get(doh_url)
            .header("Accept", "application/dns-message")
            .timeout(DOH_TIMEOUT)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("DoH wire HTTP {}", resp.status());
        }
        let bytes = resp.bytes().await?;
        let txts = decode_dns_txt_response(&bytes)?;
        let mut last_err = None;
        for txt in txts {
            match parse_dns_txt_pointer(&txt) {
                Ok(ptr) => return Ok(ptr),
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        if let Some(err) = last_err {
            bail!("no valid nsm1 TXT record in DoH wire ({err})");
        }
        bail!("no TXT record found in DoH wire response")
    }

    async fn fetch_text_bounded(&self, url: &str, timeout: Duration, max_bytes: usize) -> Result<String> {
        let resp = self.http.get(url).timeout(timeout).send().await?;
        if !resp.status().is_success() {
            bail!("HTTP {}", resp.status().as_u16());
        }
        if let Some(cl) = resp.content_length() {
            if cl as usize > max_bytes {
                bail!("response exceeds max size ({cl} > {max_bytes})");
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            if buf.len() + chunk.len() > max_bytes {
                bail!("response stream exceeded max size ({max_bytes})");
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).context("response body is not valid UTF-8")
    }

    /// Refreshes the signed bootstrap manifest and catalog. On any error, prior verified cache is untouched.
    pub async fn refresh(
        &self,
        url_override: Option<&str>,
        channel_override: Option<&str>,
    ) -> Result<BootstrapStatusResponse, BootstrapRefreshError> {
        let channel = channel_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| if s.eq_ignore_ascii_case("beta") { "beta" } else { "prod" })
            .unwrap_or_else(|| {
                if self.config.channel == "beta" {
                    "beta"
                } else {
                    "prod"
                }
            })
            .to_string();

        let dns_record = default_dns_record_for_channel(&channel);
        let (candidate_url, source, dns_txt_url, dns_txt_pk_match) =
            if let Some(ov) = url_override.map(str::trim).filter(|s| !s.is_empty()) {
                let valid = self
                    .validate_candidate_url(ov, "bootstrap_url")
                    .map_err(|e| {
                        self.record_failure(&e.to_string());
                        BootstrapRefreshError::VerifyFailed(e.to_string())
                    })?;
                (valid, "cli_override".to_string(), None, None)
            } else if let Some(ref ov) = self.config.url_override {
                let valid = self
                    .validate_candidate_url(ov, "bootstrap_url")
                    .map_err(|e| {
                        self.record_failure(&e.to_string());
                        BootstrapRefreshError::VerifyFailed(e.to_string())
                    })?;
                let src = self
                    .config
                    .url_override_source
                    .clone()
                    .unwrap_or_else(|| "env_override".to_string());
                (valid, src, None, None)
            } else {
                match self.resolve_doh_json(dns_record).await {
                    Ok(ptr) => {
                        let pk_match = compute_pk_match(ptr.pk.as_deref(), &self.config.trusted_pubkeys);
                        (ptr.url.clone(), "doh_json".to_string(), Some(ptr.url), pk_match)
                    }
                    Err(json_err) => {
                        tracing::debug!("DoH JSON discovery failed for {dns_record}: {json_err}");
                        match self.resolve_doh_wire(dns_record).await {
                            Ok(ptr) => {
                                let pk_match =
                                    compute_pk_match(ptr.pk.as_deref(), &self.config.trusted_pubkeys);
                                (ptr.url.clone(), "doh_wire".to_string(), Some(ptr.url), pk_match)
                            }
                            Err(wire_err) => {
                                tracing::debug!("DoH wire discovery failed for {dns_record}: {wire_err}");
                                (
                                    default_bootstrap_url_for_channel(&channel).to_string(),
                                    "default_url".to_string(),
                                    None,
                                    None,
                                )
                            }
                        }
                    }
                }
            };

        let raw_json = match self
            .fetch_text_bounded(&candidate_url, BOOTSTRAP_FETCH_TIMEOUT, MAX_BOOTSTRAP_BYTES)
            .await
        {
            Ok(text) => text,
            Err(net_err) => {
                let msg = format!("failed to fetch bootstrap manifest from {candidate_url}: {net_err}");
                self.record_failure(&msg);
                return Err(BootstrapRefreshError::NetworkFailed(msg));
            }
        };

        // Anti-rollback min_seq is only enforced against the highest previously verified seq for the same publisher.
        let (min_seq, cached_pub, prev_catalog) = {
            let g = self.state.read();
            if let Some(ref b) = g.verified_bootstrap {
                (b.catalog_seq, Some(b.publisher_pubkey.clone()), g.catalog_packs.clone())
            } else {
                (0, None, Vec::new())
            }
        };

        let effective_min_seq = if let Ok(v) = serde_json::from_str::<Value>(&raw_json) {
            let incoming_pub = v.get("publisher_pubkey").and_then(Value::as_str);
            if cached_pub.is_some() && incoming_pub == cached_pub.as_deref() {
                min_seq
            } else {
                0
            }
        } else {
            min_seq
        };

        let verified = verify_bootstrap_manifest(
            &raw_json,
            &self.config.trusted_pubkeys,
            effective_min_seq,
            Utc::now(),
        )
        .map_err(|e| {
            let msg = format!("bootstrap verification failed: {e}");
            self.record_failure_with_dns(&msg, dns_txt_url.clone(), dns_txt_pk_match);
            BootstrapRefreshError::VerifyFailed(msg)
        })?;

        // Fetch catalog best-effort; retain previous catalog_packs on failure.
        let mut catalog_packs = prev_catalog;
        let mut catalog_err: Option<String> = None;
        if let Some(ref cat_url) = verified.catalog_url {
            if !cat_url.trim().is_empty() {
                match self
                    .fetch_text_bounded(cat_url, CATALOG_FETCH_TIMEOUT, MAX_CATALOG_BYTES)
                    .await
                {
                    Ok(cat_raw) => match serde_json::from_str::<RemoteCatalog>(&cat_raw) {
                        Ok(mut parsed) if parsed.schema == CATALOG_SCHEMA => {
                            for p in &mut parsed.packs {
                                p.infer_metadata();
                            }
                            catalog_packs = parsed.packs;
                        }
                        Ok(parsed) => {
                            catalog_err = Some(format!("unexpected catalog schema: {}", parsed.schema));
                        }
                        Err(e) => {
                            catalog_err = Some(format!("invalid catalog JSON: {e}"));
                        }
                    },
                    Err(e) => {
                        catalog_err = Some(format!("catalog fetch failed: {e}"));
                    }
                }
            }
        }

        let fetched_at = Utc::now().to_rfc3339();
        let rec = BootstrapCacheRecord {
            schema: BOOTSTRAP_CACHE_SCHEMA.to_string(),
            bootstrap_url: candidate_url.clone(),
            raw_json: raw_json.clone(),
            bootstrap: verified.clone(),
            catalog_packs: catalog_packs.clone(),
            dns_discovery_source: source.clone(),
            dns_txt_url: dns_txt_url.clone(),
            dns_txt_pk_match,
            fetched_at: fetched_at.clone(),
        };

        if let Some(ref dir) = self.state_dir {
            if let Err(err) = write_cache_atomic(dir, &rec) {
                if is_enospc_io(&err) {
                    tracing::warn!("Skipping bootstrap cache persist due to ENOSPC: {err}");
                } else {
                    tracing::warn!("Failed to persist bootstrap cache: {err}");
                }
            }
        }

        {
            let mut g = self.state.write();
            g.channel = verified.channel.clone();
            g.verified_bootstrap = Some(verified);
            g.verified_raw_json = Some(raw_json);
            g.catalog_packs = catalog_packs;
            g.bootstrap_url = Some(candidate_url);
            g.dns_discovery_source = source;
            g.dns_txt_url = dns_txt_url;
            g.dns_txt_pk_match = dns_txt_pk_match;
            g.stale = false;
            g.last_sync_at = Some(fetched_at);
            g.last_error = catalog_err;
        }

        Ok(self.status())
    }

    fn record_failure(&self, err: &str) {
        let mut g = self.state.write();
        g.last_error = Some(err.to_string());
        if g.verified_bootstrap.is_some() {
            g.stale = true;
            g.dns_discovery_source = "cache_fallback".to_string();
        }
    }

    fn record_failure_with_dns(
        &self,
        err: &str,
        dns_txt_url: Option<String>,
        dns_txt_pk_match: Option<bool>,
    ) {
        let mut g = self.state.write();
        g.last_error = Some(err.to_string());
        g.dns_txt_url = dns_txt_url;
        g.dns_txt_pk_match = dns_txt_pk_match;
        if g.verified_bootstrap.is_some() {
            g.stale = true;
            g.dns_discovery_source = "cache_fallback".to_string();
        }
    }

    /// Streams an HTTPS download to `dest_path` (atomic temp rename), verifying optional BLAKE3 & SHA-256.
    pub async fn download_file_verified(
        &self,
        url: &str,
        dest_path: &Path,
        expected_blake3: Option<&str>,
        expected_sha256: Option<&str>,
        allow_presigned_r2: bool,
        mut on_progress: impl FnMut(u64),
    ) -> Result<u64> {
        if !allow_presigned_r2 {
            validate_https_non_raw_r2_url(url, "http_mirror")
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        } else {
            let parsed = Url::parse(url).context("invalid presigned Seed-Gate URL")?;
            if parsed.scheme() != "https" {
                bail!("presigned Seed-Gate URL must be HTTPS");
            }
        }
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dest_path.with_extension(format!("part.{}.{seq}", std::process::id()));

        let resp = self
            .http
            .get(url)
            .timeout(Duration::from_secs(600))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("HTTP download failed with status {}", resp.status().as_u16());
        }

        let mut file = File::create(&tmp_path)?;
        let mut sha_hasher = Sha256::new();
        let mut b3_hasher = blake3::Hasher::new();
        let mut downloaded = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e.into());
                }
            };
            if let Err(e) = file.write_all(&chunk) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
            sha_hasher.update(&chunk);
            b3_hasher.update(&chunk);
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            on_progress(downloaded);
        }
        file.sync_all()?;
        drop(file);

        if let Some(exp_b3) = expected_blake3.map(str::trim).filter(|s| !s.is_empty()) {
            let actual_b3 = b3_hasher.finalize().to_hex().to_string();
            if !actual_b3.eq_ignore_ascii_case(exp_b3) {
                let _ = fs::remove_file(&tmp_path);
                bail!("BLAKE3 mismatch: expected {exp_b3}, got {actual_b3}");
            }
        }
        if let Some(exp_sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            let actual_sha = hex::encode(sha_hasher.finalize());
            if !actual_sha.eq_ignore_ascii_case(exp_sha) {
                let _ = fs::remove_file(&tmp_path);
                bail!("SHA-256 mismatch: expected {exp_sha}, got {actual_sha}");
            }
        }

        if let Err(e) = fs::rename(&tmp_path, dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(downloaded)
    }

    /// Returns a JSON snapshot suitable for `POST /api/mesh/bootstrap/refresh` responses.
    pub fn status_refreshed_json(&self) -> Value {
        let mut val = serde_json::to_value(self.status()).unwrap_or_else(|_| json!({}));
        if let Some(obj) = val.as_object_mut() {
            obj.insert("refreshed".to_string(), Value::Bool(true));
        }
        val
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Query,
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    // Exact cross-language vector from LoopbackCoreTests.swift:379 (generated by scripts/sign_bootstrap_catalog.py).
    const CROSS_LANG_PUBKEY: &str =
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    const CROSS_LANG_SIGNED_JSON: &str = r#"{"catalog_seq":7,"catalog_url":"https://bootstrap.nosignalmaps.com/v1/catalog.json","channel":"prod","expires_at":"2027-12-20T16:00:00Z","http_mirrors":[{"id":"public-r2","label":"Public R2","priority":10,"url":"https://maps.nosignalmaps.com"},{"id":"archive-org","label":"Archive Org","priority":30,"url":"https://archive.org/download/nosignalmaps-flagship-packs"}],"issued_at":"2026-12-20T16:00:00Z","mesh_seeds":[{"endpoint_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","relay_url":"https://relay.example.org","role":"seed"}],"publisher_pubkey":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","schema":"nosignal.bootstrap.v1","seed_gate":{"requires_token":true,"url":"https://seed.nosignalmaps.com"},"signature":"03fd5be7083a6aed4fba219ea56dbcec37fe7685e47b4c0d3c49887316c807f95ac99d4514af75973a32aa0f06f4d9dcb2dcb32730fe3a8abfdaf7e257e3a80d","signature_alg":"ed25519"}"#;

    fn sign_test_manifest(seed: [u8; 32], mut body: Value) -> (String, String) {
        let sk = SigningKey::from_bytes(&seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        body.as_object_mut()
            .unwrap()
            .insert("publisher_pubkey".to_string(), Value::String(pub_hex.clone()));
        let raw_unsigned = serde_json::to_string(&body).unwrap();
        let canonical = canonical_json_bytes_sorted(&raw_unsigned).unwrap();
        let sig = sk.sign(&canonical);
        let map = body.as_object_mut().unwrap();
        map.insert("signature_alg".to_string(), Value::String("ed25519".to_string()));
        map.insert("signature".to_string(), Value::String(hex::encode(sig.to_bytes())));
        (serde_json::to_string(&body).unwrap(), pub_hex)
    }

    fn base_payload(seq: u64, expires_at: &str) -> Value {
        json!({
            "schema": "nosignal.bootstrap.v1",
            "channel": "prod",
            "catalog_seq": seq,
            "issued_at": "2026-12-20T16:00:00Z",
            "expires_at": expires_at,
            "mesh_seeds": [
                {
                    "endpoint_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "relay_url": "https://use1-1.relay.iroh.network",
                    "role": "seed"
                }
            ],
            "seed_gate": { "url": "https://seed.nosignalmaps.com", "requires_token": false },
            "http_mirrors": [
                { "id": "archive-org", "label": "Archive Org", "url": "https://archive.org/download/nsm", "priority": 20 }
            ],
            "catalog_url": "https://bootstrap.nosignalmaps.com/v1/catalog.json"
        })
    }

    fn encode_test_dns_txt_reply(txt: &str) -> Vec<u8> {
        let mut pkt = vec![
            0x00, 0x00, // ID
            0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: _nosignalmesh.nosignalmaps.com TXT IN
        for lbl in ["_nosignalmesh", "nosignalmaps", "com"] {
            pkt.push(lbl.len() as u8);
            pkt.extend_from_slice(lbl.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer pointing to question name (0xC00C)
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let rdlen = (txt.len() + 1) as u16;
        pkt.extend_from_slice(&rdlen.to_be_bytes());
        pkt.push(txt.len() as u8);
        pkt.extend_from_slice(txt.as_bytes());
        pkt
    }

    #[test]
    fn nb01_live_default_bootstrap_pubkey_verifies_production_manifest() {
        const LIVE_BOOTSTRAP_JSON: &str = r#"{"catalog_seq":1,"catalog_url":"https://bootstrap.nosignalmaps.com/v1/catalog.json","channel":"prod","expires_at":"2027-03-22T22:55:53Z","http_mirrors":[],"issued_at":"2026-12-22T22:55:53Z","mesh_seeds":[{"endpoint_id":"5962670c17a2ebd99ef29d0130bb64a15e70081adb19ed8aea4880f7beca9104","relay_url":"https://use1-1.relay.n0.iroh.link","role":"seed"},{"endpoint_id":"a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3","relay_url":"https://use1-1.relay.n0.iroh.link","role":"seed"},{"endpoint_id":"8517a4af0cf6ddafb669de66eb82fbd49de293c7246ab4adfc7d71e0bae9dd48","relay_url":"https://use1-1.relay.n0.iroh.link","role":"seed"}],"publisher_pubkey":"8ac279054ac5f08f94328fdd5aac058a05aff1a33f081aae2d594afff7561545","schema":"nosignal.bootstrap.v1","signature":"5bee6aadb20caa6971c273ac56e18a6243105c87c6dd83b25b920c02364f5f90c22b438db03681dc43c0854c465b9e475f3b451c04bb2de867cf702995668d0a","signature_alg":"ed25519"}"#;
        let trusted: Vec<String> = DEFAULT_BOOTSTRAP_PUBKEYS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!trusted.is_empty());
        let now = DateTime::parse_from_rfc3339("2026-12-23T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let verified = verify_bootstrap_manifest(LIVE_BOOTSTRAP_JSON, &trusted, 1, now)
            .expect("live Cloudflare Pages bootstrap.json must verify against DEFAULT_BOOTSTRAP_PUBKEYS");
        assert_eq!(verified.mesh_seeds.len(), 3);
        assert_eq!(verified.catalog_seq, 1);

        // Live catalog pack with omitted `url` and `seeded_sites` deserializes cleanly.
        let sample_cat = r#"{"schema":"nosignal.catalog.v1","generated_at":"2026-12-22T22:55:53Z","packs":[{"blake3_root":"a87574ffd298a0582c995f8fbecb7412fbeea49bce03b2fde86a072a11be59c3","filename":"marinezim_us_se_fl_keys_20261214.zim","project":"marinezim","region":"us_se_fl_keys_20261214","seeded_sites":["seeder-a","seeder-b"],"size_bytes":606847000,"tiers":[],"title":"US SE FL Keys 20261214"}]}"#;
        let parsed: RemoteCatalog = serde_json::from_str(sample_cat).unwrap();
        assert_eq!(parsed.packs.len(), 1);
        assert_eq!(parsed.packs[0].url, None);
        assert_eq!(parsed.packs[0].seeded_sites, vec!["seeder-a", "seeder-b"]);
    }

    #[test]
    fn nb01_cross_language_ed25519_and_canonical_json_parity() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let verified = verify_bootstrap_manifest(
            CROSS_LANG_SIGNED_JSON,
            &[CROSS_LANG_PUBKEY.to_string()],
            7,
            now,
        )
        .expect("exact Python/Swift signed vector must verify in Rust");
        assert_eq!(verified.catalog_seq, 7);
        assert_eq!(verified.channel, "prod");
        assert_eq!(verified.mesh_seeds.len(), 1);
        assert_eq!(verified.http_mirrors.len(), 2);
        assert!(verified.seed_gate.unwrap().requires_token);

        // Verify unsorted input keys & no slash escaping produce identical canonical bytes.
        let canonical = String::from_utf8(canonical_json_bytes_sorted(CROSS_LANG_SIGNED_JSON).unwrap()).unwrap();
        assert!(!canonical.contains("\\/"));
        assert!(canonical.starts_with(r#"{"catalog_seq":7,"catalog_url":"https://"#));
        assert!(!canonical.contains("signature_alg"));
        assert!(!canonical.contains("\"signature\":"));
    }

    #[test]
    fn nb02_tampered_payload_rejected() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        for (from, to) in [
            (r#""catalog_seq":7"#, r#""catalog_seq":99"#),
            (
                "https://seed.nosignalmaps.com",
                "https://evil.nosignalmaps.com",
            ),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (r#""priority":10"#, r#""priority":99"#),
        ] {
            let tampered = CROSS_LANG_SIGNED_JSON.replace(from, to);
            assert!(
                verify_bootstrap_manifest(&tampered, &[CROSS_LANG_PUBKEY.to_string()], 0, now)
                    .is_err(),
                "tamper {from} -> {to} must be rejected"
            );
        }
    }

    #[test]
    fn nb03_untrusted_publisher_key_rejected() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (signed, _other_pub) = sign_test_manifest([0x42; 32], base_payload(10, "2027-12-21T00:00:00Z"));
        let err = verify_bootstrap_manifest(&signed, &[CROSS_LANG_PUBKEY.to_string()], 0, now)
            .unwrap_err();
        assert!(matches!(err, BootstrapVerifyError::UntrustedPublisher));

        let err_empty = verify_bootstrap_manifest(&signed, &[], 0, now).unwrap_err();
        assert!(matches!(err_empty, BootstrapVerifyError::NoTrustedKeys));
    }

    #[test]
    fn nb04_rollback_rejected() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let err = verify_bootstrap_manifest(
            CROSS_LANG_SIGNED_JSON,
            &[CROSS_LANG_PUBKEY.to_string()],
            8,
            now,
        )
        .unwrap_err();
        assert!(matches!(err, BootstrapVerifyError::Rollback { seq: 7, min_seq: 8 }));
    }

    #[test]
    fn nb05_expired_manifest_rejected() {
        let now = DateTime::parse_from_rfc3339("2028-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let err = verify_bootstrap_manifest(
            CROSS_LANG_SIGNED_JSON,
            &[CROSS_LANG_PUBKEY.to_string()],
            0,
            now,
        )
        .unwrap_err();
        assert!(matches!(err, BootstrapVerifyError::Expired(_)));
    }

    #[test]
    fn nb06_zero_ip_relay_and_invalid_endpoint_rejected() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        for bad_relay in [
            "https://1.2.3.4:8443",
            "https://[2001:db8::1]/",
            "http://relay.example.org",
        ] {
            let mut p = base_payload(1, "2027-12-21T00:00:00Z");
            p["mesh_seeds"][0]["relay_url"] = Value::String(bad_relay.to_string());
            let (signed, pubkey) = sign_test_manifest([0x11; 32], p);
            assert!(
                verify_bootstrap_manifest(&signed, &[pubkey], 0, now).is_err(),
                "relay {bad_relay} must be rejected"
            );
        }
        let mut bad_eid = base_payload(1, "2027-12-21T00:00:00Z");
        bad_eid["mesh_seeds"][0]["endpoint_id"] = Value::String("not-hex".to_string());
        let (signed, pubkey) = sign_test_manifest([0x11; 32], bad_eid);
        assert!(verify_bootstrap_manifest(&signed, &[pubkey], 0, now).is_err());
    }

    #[test]
    fn nb07_raw_r2_urls_rejected_everywhere() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        for bad_url in [
            "https://pub-1234.r2.dev/catalog.json",
            "https://acct.r2.cloudflarestorage.com/bucket",
        ] {
            let mut p1 = base_payload(1, "2027-12-21T00:00:00Z");
            p1["catalog_url"] = Value::String(bad_url.to_string());
            let (s1, pk1) = sign_test_manifest([0x22; 32], p1);
            assert!(matches!(
                verify_bootstrap_manifest(&s1, &[pk1], 0, now),
                Err(BootstrapVerifyError::ForbiddenRawR2Url(_))
            ));

            let mut p2 = base_payload(1, "2027-12-21T00:00:00Z");
            p2["seed_gate"]["url"] = Value::String(bad_url.to_string());
            let (s2, pk2) = sign_test_manifest([0x22; 32], p2);
            assert!(matches!(
                verify_bootstrap_manifest(&s2, &[pk2], 0, now),
                Err(BootstrapVerifyError::ForbiddenRawR2Url(_))
            ));

            let mut p3 = base_payload(1, "2027-12-21T00:00:00Z");
            p3["http_mirrors"][0]["url"] = Value::String(bad_url.to_string());
            let (s3, pk3) = sign_test_manifest([0x22; 32], p3);
            assert!(matches!(
                verify_bootstrap_manifest(&s3, &[pk3], 0, now),
                Err(BootstrapVerifyError::ForbiddenRawR2Url(_))
            ));
        }
    }

    #[test]
    fn nb08_nb10_dns_txt_parser_and_safety_boundary() {
        let valid_txt = format!(
            r#""v=nsm1;url=https://bootstrap.nosignalmaps.com" "/v1/bootstrap.json;pk={CROSS_LANG_PUBKEY}""#
        );
        let parsed = parse_dns_txt_pointer(&valid_txt).unwrap();
        assert_eq!(parsed.version, "nsm1");
        assert_eq!(
            parsed.url,
            "https://bootstrap.nosignalmaps.com/v1/bootstrap.json"
        );
        assert_eq!(parsed.pk.as_deref(), Some(CROSS_LANG_PUBKEY));

        for bad in [
            "v=nsm1;url=http://bootstrap.nosignalmaps.com/v1/bootstrap.json",
            "v=nsm1;url=https://192.0.2.1/v1/bootstrap.json",
            "v=nsm1;url=https://[2001:db8::1]/v1/bootstrap.json",
            "v=nsm1;url=https://pub-abc.r2.dev/v1/bootstrap.json",
            "v=nsm1;url=https://acct.r2.cloudflarestorage.com/v1/bootstrap.json",
            "v=nsm2;url=https://bootstrap.nosignalmaps.com/v1/bootstrap.json",
            "v=nsm1;url=https://a.example;url=https://b.example",
        ] {
            assert!(parse_dns_txt_pointer(bad).is_err(), "TXT {bad} must fail");
        }
        assert_eq!(
            compute_pk_match(Some(&"f".repeat(64)), &[CROSS_LANG_PUBKEY.to_string()]),
            Some(false)
        );
        assert_eq!(
            compute_pk_match(Some(CROSS_LANG_PUBKEY), &[CROSS_LANG_PUBKEY.to_string()]),
            Some(true)
        );
    }

    #[test]
    fn nb09_dns_wire_query_and_txt_response_roundtrip() {
        let query = encode_dns_txt_query("_nosignalmesh.nosignalmaps.com").unwrap();
        assert!(query.len() > 20);
        let txt = format!(
            "v=nsm1;url=https://bootstrap.nosignalmaps.com/v1/bootstrap.json;pk={CROSS_LANG_PUBKEY}"
        );
        let reply = encode_test_dns_txt_reply(&txt);
        let decoded = decode_dns_txt_response(&reply).unwrap();
        assert_eq!(decoded, vec![txt]);
        let ptr = parse_dns_txt_pointer(&decoded[0]).unwrap();
        assert_eq!(
            ptr.url,
            "https://bootstrap.nosignalmaps.com/v1/bootstrap.json"
        );
    }

    #[tokio::test]
    async fn nb08_nb09_nb10_nb11_doh_fallback_and_offline_cache() {
        let tmp = TempDir::new().unwrap();
        let (signed_v5, pub_hex) =
            sign_test_manifest([0x55; 32], base_payload(5, "2027-12-21T00:00:00Z"));
        let (attacker_signed, _att_pk) =
            sign_test_manifest([0x99; 32], base_payload(99, "2027-12-21T00:00:00Z"));
        let fail_bootstrap = Arc::new(AtomicBool::new(false));
        let fail_bs_clone = Arc::clone(&fail_bootstrap);
        let doh_wire_mode = Arc::new(AtomicBool::new(false));
        let doh_wire_clone = Arc::clone(&doh_wire_mode);
        let bs_body = Arc::new(RwLock::new(signed_v5.clone()));
        let bs_body_clone = Arc::clone(&bs_body);
        let txt_record_val = Arc::new(RwLock::new(format!(
            "v=nsm1;url=https://bootstrap.nosignalmaps.com/v1/bootstrap.json;pk={pub_hex}"
        )));
        let txt_clone = Arc::clone(&txt_record_val);

        let app = Router::new()
            .route(
                "/dns-query",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let wire_on = doh_wire_clone.load(Ordering::Relaxed);
                    let txt = txt_clone.read().clone();
                    async move {
                        if q.contains_key("dns") {
                            let pkt = encode_test_dns_txt_reply(&txt);
                            return (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/dns-message")],
                                pkt,
                            )
                                .into_response();
                        }
                        if wire_on {
                            return StatusCode::BAD_GATEWAY.into_response();
                        }
                        let body = json!({
                            "Status": 0,
                            "Answer": [{ "type": 16, "data": format!("\"{txt}\"") }]
                        });
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/dns-json")],
                            body.to_string(),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/bootstrap.json",
                get(move || {
                    let fail = fail_bs_clone.load(Ordering::Relaxed);
                    let body = bs_body_clone.read().clone();
                    async move {
                        if fail {
                            (StatusCode::SERVICE_UNAVAILABLE, "down").into_response()
                        } else {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/json")],
                                body,
                            )
                                .into_response()
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = BootstrapConfig {
            channel: "prod".to_string(),
            url_override: None,
            url_override_source: None,
            trusted_pubkeys: vec![pub_hex.clone()],
            doh_endpoint: format!("http://{addr}/dns-query"),
            allow_http_loopback_for_tests: true,
        };
        let client = BootstrapClient::open(Some(tmp.path().to_path_buf()), cfg).unwrap();

        // NB-08: DoH JSON parses valid TXT pointer.
        let ptr_json = client.resolve_doh_json(DEFAULT_BOOTSTRAP_DNS_PROD).await.unwrap();
        assert_eq!(ptr_json.pk.as_deref(), Some(pub_hex.as_str()));

        // NB-09: DoH wire fallback decodes TXT RDATA.
        doh_wire_mode.store(true, Ordering::Relaxed);
        assert!(client.resolve_doh_json(DEFAULT_BOOTSTRAP_DNS_PROD).await.is_err());
        let ptr_wire = client.resolve_doh_wire(DEFAULT_BOOTSTRAP_DNS_PROD).await.unwrap();
        assert_eq!(
            ptr_wire.url,
            "https://bootstrap.nosignalmaps.com/v1/bootstrap.json"
        );

        // Fetch and cache seq=5 via override URL on mock loopback server.
        let bs_url = format!("http://{addr}/bootstrap.json");
        let st = client.refresh(Some(&bs_url), Some("prod")).await.unwrap();
        assert!(st.verified);
        assert!(!st.stale);
        assert_eq!(st.catalog_seq, 5);
        assert!(tmp.path().join(BOOTSTRAP_CACHE_FILE).is_file());

        // NB-10: Attacker-signed manifest rejected even from valid URL; cache stays seq=5.
        *bs_body.write() = attacker_signed;
        let verify_err = client.refresh(Some(&bs_url), Some("prod")).await.unwrap_err();
        assert!(matches!(verify_err, BootstrapRefreshError::VerifyFailed(_)));
        let st_after_att = client.status();
        assert_eq!(st_after_att.catalog_seq, 5);
        assert!(st_after_att.stale);
        assert_eq!(st_after_att.dns_discovery_source, "cache_fallback");

        // NB-11: Upstream 503 preserves cached seq=5 with stale=true and cache_fallback.
        fail_bootstrap.store(true, Ordering::Relaxed);
        let net_err = client.refresh(Some(&bs_url), Some("prod")).await.unwrap_err();
        assert!(matches!(net_err, BootstrapRefreshError::NetworkFailed(_)));
        let st_offline = client.status();
        assert!(st_offline.verified);
        assert!(st_offline.stale);
        assert_eq!(st_offline.catalog_seq, 5);
        assert_eq!(st_offline.dns_discovery_source, "cache_fallback");
        assert!(st_offline.last_error.is_some());

        // Restarting client from same state_dir loads verified cache cleanly.
        let reloaded = BootstrapClient::open(
            Some(tmp.path().to_path_buf()),
            BootstrapConfig {
                trusted_pubkeys: vec![pub_hex],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(reloaded.status().catalog_seq, 5);
        assert!(reloaded.status().verified);
        assert!(reloaded.status().stale);

        // Verify TLS client builds cleanly with embedded webpki-roots.
        assert!(build_tls_http_client(Duration::from_secs(5)).is_ok());

        srv.abort();
    }

    #[test]
    fn gd06_to_gd10_catalog_metadata_and_fallback_inference() {
        // GD-06: Explicit Phase 2 fields deserialize verbatim.
        let explicit_json = json!({
            "filename": "nosignal_terrain_us-ut-zion.zim",
            "title": "US UT Zion",
            "region": "us-ut-zion",
            "project": "terrain",
            "url": "https://bootstrap.nosignalmaps.com/packs/nosignal_terrain_us-ut-zion.zim",
            "idx_url": "https://bootstrap.nosignalmaps.com/packs/nosignal_terrain_us-ut-zion.zim.idx",
            "size_bytes": 23068672,
            "tiers": ["contours", "dem"],
            "bounds": [-113.2, 37.1, -112.8, 37.5],
            "category": "terrain",
            "region_group": "us-west",
            "state_code": "UT",
            "bbox": [-113.2, 37.1, -112.8, 37.5],
            "is_duplicate_pilot": true,
            "superseded_by": "nosignal_terrain_us-ut.zim",
            "sliceable": true,
            "sidecar_bytes": 262144
        });
        let mut p_exp: CatalogPack = serde_json::from_value(explicit_json).unwrap();
        p_exp.infer_metadata();
        assert_eq!(p_exp.category, "terrain");
        assert_eq!(p_exp.region_group, "us-west");
        assert_eq!(p_exp.state_code.as_deref(), Some("UT"));
        assert_eq!(p_exp.bbox, Some([-113.2, 37.1, -112.8, 37.5]));
        assert!(p_exp.is_duplicate_pilot);
        assert_eq!(p_exp.superseded_by.as_deref(), Some("nosignal_terrain_us-ut.zim"));
        assert!(p_exp.sliceable);
        assert_eq!(p_exp.sidecar_bytes, Some(262144));

        // GD-07: Legacy pack omitting all 8 fields gets deterministic defaults.
        let legacy_json = json!({
            "filename": "nosignal_terrain_us-ut-zion.zim",
            "region": "us-ut-zion",
            "project": "terrain",
            "idx_url": "https://bootstrap.nosignalmaps.com/packs/nosignal_terrain_us-ut-zion.zim.idx",
            "size_bytes": 23068672,
            "bounds": [-113.2, 37.1, -112.8, 37.5]
        });
        let mut p_leg: CatalogPack = serde_json::from_value(legacy_json).unwrap();
        p_leg.infer_metadata();
        assert_eq!(p_leg.category, "terrain");
        assert_eq!(p_leg.state_code.as_deref(), Some("UT"));
        assert_eq!(p_leg.region_group, "us-west");
        assert_eq!(p_leg.bbox, Some([-113.2, 37.1, -112.8, 37.5]));
        assert!(p_leg.sliceable);
        assert!(!p_leg.is_duplicate_pilot);

        // GD-08: Category normalization across all 8 canonical buckets.
        for (project, fname, expected_cat) in [
            ("basemap", "openmapzim_world_base.zim", "basemap"),
            ("terrain", "nosignal_terrain_us-co.zim", "terrain"),
            ("imagery", "nosignal_imagery_us_fl_z13.zim", "imagery"),
            ("marinezim", "marinezim_us_se_fl_keys.zim", "marine"),
            ("trails", "nosignal_trails_us_ut.zim", "trails"),
            ("streetzim", "streetzim_us_tx.zim", "streets"),
            ("hamzim", "hamzim_en_all.zim", "knowledge"),
            ("viewer", "nosignal_ui_viewer.zim", "apps"),
        ] {
            let mut p = CatalogPack {
                filename: fname.to_string(),
                project: project.to_string(),
                size_bytes: 1024,
                ..Default::default()
            };
            p.infer_metadata();
            assert_eq!(p.category, expected_cat, "project={project} fname={fname}");
        }

        // GD-09: Pilot duplicate fallback detection.
        for pilot_name in ["zion_pilot.zim", "sample_region.zim", "area_test.zim"] {
            let mut p = CatalogPack {
                filename: pilot_name.to_string(),
                project: "terrain".to_string(),
                size_bytes: 1024,
                ..Default::default()
            };
            p.infer_metadata();
            assert!(p.is_duplicate_pilot, "expected duplicate flag for {pilot_name}");
        }

        // GD-10: Non-spatial packs without idx_url are not sliceable.
        let mut p_know = CatalogPack {
            filename: "ifixit_en_all_2026-12.zim".to_string(),
            project: "knowledge".to_string(),
            size_bytes: 4_000_000,
            ..Default::default()
        };
        p_know.infer_metadata();
        assert!(!p_know.sliceable);
        assert_eq!(p_know.region_group, "global");
    }

    #[test]
    fn uhd_terrain_and_marine_classification_never_hidden_as_pilot() {
        for (fname, expected_cat, expected_state, expected_group) in [
            ("nosignal_terrain_uhd_ca_yosemite.zim", "terrain-uhd", Some("CA"), "us-west"),
            ("nosignal_terrain_uhd_ut_zion_bryce.zim", "terrain-uhd", Some("UT"), "us-west"),
            ("nosignal_terrain_uhd_nc_smokies_pisgah.zim", "terrain-uhd", Some("NC"), "us-southeast"),
            ("marinezim_s102_uhd_fl_keys.zim", "marine-uhd", Some("FL"), "us-southeast"),
        ] {
            let mut p: CatalogPack = serde_json::from_value(serde_json::json!({
                "filename": fname,
                "title": fname,
                "project": "terrain",
                "size_bytes": 1_070_000_000u64,
                "tiers": ["terrain-lidar"],
                "overlays_base_packs": ["terrazim_us_ca.zim"]
            }))
            .unwrap();
            p.infer_metadata();
            assert_eq!(p.category, expected_cat, "category for {fname}");
            assert_eq!(p.state_code.as_deref(), expected_state, "state_code for {fname}");
            assert_eq!(p.region_group, expected_group, "region_group for {fname}");
            assert!(!p.is_duplicate_pilot, "UHD pack must NEVER be hidden as pilot: {fname}");
            assert!(p.sliceable, "UHD pack must remain sliceable: {fname}");
            assert_eq!(p.overlays_base_packs, vec!["terrazim_us_ca.zim"]);
        }
    }

    #[test]
    fn semver_parse_and_compare_handles_stable_and_prerelease() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0, None)));
        assert_eq!(
            parse_semver("1.2.3-beta.2"),
            Some((1, 2, 3, Some("beta.2".to_string())))
        );
        assert!(parse_semver("").is_none());
        assert!(parse_semver("1.2").is_none());
        assert!(parse_semver("v1.2.3").is_none());
        assert!(parse_semver("1.2.x").is_none());
        assert!(parse_semver("1.2.3-").is_none());

        assert_eq!(compare_semver("0.1.0", "0.1.1"), Some(std::cmp::Ordering::Less));
        assert_eq!(compare_semver("0.2.0", "0.1.9"), Some(std::cmp::Ordering::Greater));
        assert_eq!(
            compare_semver("1.0.0-alpha.1", "1.0.0"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_semver("1.0.0-beta.2", "1.0.0-beta.10"),
            Some(std::cmp::Ordering::Less)
        );
    }

    #[test]
    fn transfer_policy_and_client_versions_verify_and_clamp() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let mut payload = base_payload(42, "2027-12-21T00:00:00Z");
        payload.as_object_mut().unwrap().insert(
            "transfer_policy".to_string(),
            json!({
                "p2p_piece_size_bytes": 4_194_304,
                "wan_max_per_peer_inflight": 8,
                "lan_max_per_peer_inflight": 16,
                "lan_prefer_http_range": true,
                "lan_max_rtt_ms": 15,
                "hybrid_r2_webseed_enabled": true,
                "r2_range_chunk_bytes": 33_554_432,
                "r2_max_concurrent_streams": 2,
                "stall_timeout_s": 90,
                "allow_r2_for_metered": false
            }),
        );
        payload.as_object_mut().unwrap().insert(
            "client_versions".to_string(),
            json!({
                "mesh_node": {
                    "latest": "0.2.0",
                    "min_recommended": "0.1.5",
                    "min_seed_gate": "0.1.0",
                    "release_url": "https://bootstrap.nosignalmaps.com/releases/mesh",
                    "manifest_url": "https://bootstrap.nosignalmaps.com/releases/mesh/release-manifest.json",
                    "notes": "Hybrid swarm + R2 budget cap"
                }
            }),
        );
        let (signed, pub_hex) = sign_test_manifest([0x77; 32], payload);
        let verified = verify_bootstrap_manifest(&signed, &[pub_hex], 42, now).unwrap();
        assert_eq!(verified.transfer_policy.as_ref().unwrap().wan_max_per_peer_inflight, 8);
        assert_eq!(verified.transfer_policy.as_ref().unwrap().lan_max_rtt_ms, 15);
        assert_eq!(
            verified
                .client_versions
                .as_ref()
                .unwrap()
                .mesh_node
                .as_ref()
                .unwrap()
                .latest,
            "0.2.0"
        );

        // Out-of-bounds values clamp cleanly on .validated()
        let extreme = BootstrapTransferPolicy {
            p2p_piece_size_bytes: 123,
            wan_max_per_peer_inflight: 999,
            lan_max_per_peer_inflight: 0,
            lan_prefer_http_range: true,
            lan_max_rtt_ms: 500,
            hybrid_r2_webseed_enabled: true,
            r2_range_chunk_bytes: 300_000_000,
            r2_max_concurrent_streams: 12,
            stall_timeout_s: 2,
            allow_r2_for_metered: false,
        }
        .validated();
        assert_eq!(extreme.p2p_piece_size_bytes, 262_144);
        assert_eq!(extreme.wan_max_per_peer_inflight, 32);
        assert_eq!(extreme.lan_max_per_peer_inflight, 1);
        assert_eq!(extreme.lan_max_rtt_ms, 100);
        assert_eq!(extreme.r2_range_chunk_bytes, 268_435_456);
        assert_eq!(extreme.r2_max_concurrent_streams, 8);
        assert_eq!(extreme.stall_timeout_s, 15);

        // Raw R2 URL inside manifest_url must be rejected
        let mut bad_r2 = base_payload(43, "2027-12-21T00:00:00Z");
        bad_r2.as_object_mut().unwrap().insert(
            "client_versions".to_string(),
            json!({
                "mesh_node": {
                    "latest": "0.2.0",
                    "min_recommended": "0.1.0",
                    "min_seed_gate": "0.1.0",
                    "manifest_url": "https://acct.r2.cloudflarestorage.com/release-manifest.json"
                }
            }),
        );
        let (bad_signed, bad_pub) = sign_test_manifest([0x77; 32], bad_r2);
        assert!(verify_bootstrap_manifest(&bad_signed, &[bad_pub], 0, now).is_err());

        // Invalid SemVer must be rejected
        let mut bad_ver = base_payload(44, "2027-12-21T00:00:00Z");
        bad_ver.as_object_mut().unwrap().insert(
            "client_versions".to_string(),
            json!({
                "map_ios": {
                    "latest": "not-a-semver",
                    "min_recommended": "0.1.0",
                    "min_seed_gate": "0.1.0"
                }
            }),
        );
        let (bad_ver_signed, bad_ver_pub) = sign_test_manifest([0x77; 32], bad_ver);
        assert!(verify_bootstrap_manifest(&bad_ver_signed, &[bad_ver_pub], 0, now).is_err());
    }

    #[test]
    fn streetzim_routing_and_addresses_catalog_categorization() {
        for (project, fname, expected_cat, expected_state, expected_group) in [
            (
                "streetzim",
                "nosignal_streets_us_ut_2026-12.zim",
                "streets",
                Some("UT"),
                "us-west",
            ),
            (
                "",
                "nosignal_streets_us_ut_2026-12.zim",
                "streets",
                Some("UT"),
                "us-west",
            ),
            (
                "",
                "osm-us-ut.zim",
                "streets",
                Some("UT"),
                "us-west",
            ),
            (
                "routing",
                "nosignal_routing_us_ut_2026-12.zim",
                "routing",
                Some("UT"),
                "us-west",
            ),
            (
                "",
                "nosignal_routing_us_ut_2026-12.zim",
                "routing",
                Some("UT"),
                "us-west",
            ),
            (
                "routing",
                "nosignal_routing_us_highways_2026-12.zim",
                "routing",
                None,
                "other",
            ),
            (
                "",
                "nosignal_routing_us_highways_2026-12.zim",
                "routing",
                None,
                "other",
            ),
            (
                "addresses",
                "nosignal_addresses_us_ut_2026-12.zim",
                "addresses",
                Some("UT"),
                "us-west",
            ),
            (
                "address",
                "nosignal_addresses_us_ut_2026-12.zim",
                "addresses",
                Some("UT"),
                "us-west",
            ),
            (
                "",
                "nosignal_addresses_us_ut_2026-12.zim",
                "addresses",
                Some("UT"),
                "us-west",
            ),
            (
                "",
                "overture_addresses_us_ut_2026-12.zim",
                "addresses",
                Some("UT"),
                "us-west",
            ),
        ] {
            let mut pack = CatalogPack {
                filename: fname.to_string(),
                project: project.to_string(),
                size_bytes: 1_048_576,
                ..Default::default()
            };
            pack.infer_metadata();
            assert_eq!(pack.category, expected_cat, "project={project} fname={fname}");
            assert_eq!(
                pack.state_code.as_deref(),
                expected_state,
                "state_code for {fname}"
            );
            assert_eq!(
                pack.region_group, expected_group,
                "region_group for {fname}"
            );
            assert!(!pack.is_duplicate_pilot, "unexpected pilot flag for {fname}");
        }

        // Explicit valid categories "routing" and "addresses" survive infer_metadata verbatim.
        for (cat, fname) in [
            ("routing", "nosignal_routing_us_ut_2026-12.zim"),
            ("addresses", "nosignal_addresses_us_ut_2026-12.zim"),
        ] {
            let mut pack = CatalogPack {
                filename: fname.to_string(),
                category: cat.to_string(),
                size_bytes: 512_000,
                ..Default::default()
            };
            pack.infer_metadata();
            assert_eq!(pack.category, cat);
            assert!(!pack.sliceable);
        }
    }
}
