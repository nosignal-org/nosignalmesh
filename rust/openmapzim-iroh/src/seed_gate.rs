//! Proof-of-Seeding R2 Seed-Gate (`openmapzim.seed-gate.v1`).
//!
//! Provides a zero-Worker, coordinator-gated control plane for private Cloudflare R2
//! cold-start seeding (`nosignalmesh-seed`, prefix `packs/maps/terrain/<YYYY-MM>`):
//! - Pure local RFC 2104 HMAC-SHA256 AWS SigV4 presigner (`GET` only, `X-Amz-Expires <= 900`).
//! - Ed25519 request authentication over canonical sorted compact JSON.
//! - Clock-skew guard (`<= 60 s`) and bounded `(endpoint_id, nonce)` replay cache (`>= 120 s`).
//! - Metered / mobile / non-default relay exclusion (`403 metered_not_allowed`).
//! - Optional `OPENMAPZIM_SEED_TOKEN` revocation (`403 token_revoked`) & 30-day rolling quota (`429 quota_exceeded`).
//! - 3-stage state machine:
//!   1. Starter Lease (1 pack only, 15–30 min window, live QUIC reachability check -> `503 seeder_unreachable`).
//!   2. Proof-of-Seeding audit (`2–3` random `16 KiB` BAO chunk groups over `/nosignalmesh/bao-range/1`
//!      or legacy `/openmapzim/bao-range/1`, `< 5.0 s` deadline -> `403 seeder_audit_failed`).
//!   3. Swarm-saturation auto-shutoff (`>= R2_MAX_VERIFIED_SEEDERS_PER_PACK` -> `403 swarm_healthy` + zero-IP `active_peers`).
//! - `< 70 GB` `archive.org` wave validator and R2 sunset-gate readiness evaluator.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    future::Future,
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use axum::http::StatusCode;
use bao_tree::{
    blake3,
    io::{
        outboard::PreOrderMemOutboard,
        sync::{decode_ranges, outboard as build_bao_outboard},
    },
    BaoTree, ChunkNum, ChunkRanges,
};
use chrono::{DateTime, Datelike, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
use parking_lot::Mutex;
use rand::{seq::SliceRandom, thread_rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    blob_store::{BAO_BLOCK_SIZE, BAO_CHUNK_BYTES, BAO_CHUNK_GROUP_BYTES},
    bootstrap_client::{build_tls_http_client, compare_semver},
    router::{strip_ip_addrs_only, MeshRouter, BAO_RANGE_ALPN, NOSIGNAL_BAO_RANGE_ALPN},
    ticket::url_host_is_ip_literal,
};

pub const SEED_GATE_SCHEMA: &str = "openmapzim.seed-gate.v1";
pub const DEFAULT_R2_BUCKET: &str = "nosignalmesh-seed";
pub const DEFAULT_R2_PREFIX: &str = "packs/maps/terrain/2026-12";
pub const R2_PRESIGN_MAX_EXPIRES_S: u64 = 900;
pub const R2_STARTER_LEASE_MIN_TTL_S: u64 = 900;
pub const R2_STARTER_LEASE_DEFAULT_TTL_S: u64 = 1800;
pub const R2_STARTER_LEASE_MAX_TTL_S: u64 = 1800;
pub const R2_MAX_VERIFIED_SEEDERS_PER_PACK: usize = 10;
pub const SEED_GATE_REPLAY_WINDOW_S: i64 = 60;
pub const SEED_GATE_REPLAY_CACHE_TTL_S: i64 = 120;
pub const SEED_GATE_REPLAY_CACHE_MAX_ENTRIES: usize = 10_000;
pub const SEED_GATE_AUDIT_CHUNK_COUNT: usize = 3;
pub const SEED_GATE_AUDIT_TIMEOUT_MS: u64 = 4_900;
pub const SEED_GATE_AUDIT_TIMEOUT_S: f64 = 5.0;
pub const ARCHIVE_WAVE_MAX_BYTES: u64 = 70_000_000_000; // strict < 70 GB (decimal and binary)
pub const SUNSET_REQUIRED_SOAK_DAYS: u32 = 14;
pub const DEFAULT_R2_MAX_CLASS_A_OPS_MONTHLY: u64 = 800_000;
pub const DEFAULT_R2_MAX_CLASS_B_OPS_MONTHLY: u64 = 8_500_000;
pub const DEFAULT_R2_OPS_SAFETY_MULTIPLIER: f64 = 1.25;
pub const DEFAULT_R2_ESTIMATE_RANGE_CHUNK_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_R2_MAX_LEASES_PER_PEER_HOUR: usize = 60;
pub const DEFAULT_R2_CF_ANALYTICS_ENDPOINT: &str = "https://api.cloudflare.com/client/v4/graphql";
pub const DEFAULT_R2_CF_ANALYTICS_SYNC_INTERVAL_S: u64 = 900;
const ROLLING_30D_SECONDS: i64 = 30 * 24 * 3600;
static OPS_BUDGET_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const CF_R2_CLASS_A_ACTIONS: &[&str] = &[
    "PutObject",
    "CopyObject",
    "ListBuckets",
    "ListObjects",
    "ListObjectsV2",
    "CreateMultipartUpload",
    "CompleteMultipartUpload",
    "UploadPart",
    "PutBucketLifecycleConfiguration",
    "PutBucketCors",
];
const CF_R2_CLASS_B_ACTIONS: &[&str] = &["GetObject", "HeadObject", "HeadBucket"];

/// Returns `YYYY-MM` UTC month key.
pub fn utc_month_key(now_utc: DateTime<Utc>) -> String {
    format!("{:04}-{:02}", now_utc.year(), now_utc.month())
}

/// Returns `YYYY-MM-01T00:00:00Z` for the start of the following UTC month.
pub fn next_month_reset_utc(now_utc: DateTime<Utc>) -> String {
    let (year, month) = if now_utc.month() == 12 {
        (now_utc.year() + 1, 1)
    } else {
        (now_utc.year(), now_utc.month() + 1)
    };
    format!("{year:04}-{month:02}-01T00:00:00Z")
}

/// Conservative Class B operation estimate for a leased pack (`GET` ranges + `HEAD` + retry multiplier).
pub fn estimate_lease_class_b_ops(size_bytes: u64, chunk_bytes: u64, multiplier: f64) -> u64 {
    let safe_chunk = chunk_bytes.max(1);
    let safe_mult = if multiplier.is_finite() {
        multiplier.clamp(1.0, 5.0)
    } else {
        DEFAULT_R2_OPS_SAFETY_MULTIPLIER
    };
    let raw_ops = size_bytes.div_ceil(safe_chunk).max(1).saturating_add(1);
    ((raw_ops as f64) * safe_mult).ceil().max(1.0) as u64
}

/// Persisted monthly Cloudflare R2 Class A / Class B operation budget tracker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct R2OpsBudgetState {
    pub month_utc: String,
    pub local_class_a_ops: u64,
    pub local_class_b_ops: u64,
    pub cf_billed_class_a_ops: u64,
    pub cf_billed_class_b_ops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_last_synced_utc: Option<String>,
}

impl R2OpsBudgetState {
    pub fn new_for(now_utc: DateTime<Utc>) -> Self {
        Self {
            month_utc: utc_month_key(now_utc),
            local_class_a_ops: 0,
            local_class_b_ops: 0,
            cf_billed_class_a_ops: 0,
            cf_billed_class_b_ops: 0,
            cf_last_synced_utc: None,
        }
    }

    pub fn rollover_if_needed(&mut self, now_utc: DateTime<Utc>) -> bool {
        let key = utc_month_key(now_utc);
        if self.month_utc != key {
            self.month_utc = key;
            self.local_class_a_ops = 0;
            self.local_class_b_ops = 0;
            self.cf_billed_class_a_ops = 0;
            self.cf_billed_class_b_ops = 0;
            self.cf_last_synced_utc = None;
            true
        } else {
            false
        }
    }

    pub fn effective_class_a(&self) -> u64 {
        self.local_class_a_ops.max(self.cf_billed_class_a_ops)
    }

    pub fn effective_class_b(&self) -> u64 {
        self.local_class_b_ops.max(self.cf_billed_class_b_ops)
    }
}

fn load_ops_budget_state(path: &Path, now_utc: DateTime<Utc>) -> R2OpsBudgetState {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(mut parsed) = serde_json::from_str::<R2OpsBudgetState>(&raw) {
            parsed.rollover_if_needed(now_utc);
            return parsed;
        }
    }
    R2OpsBudgetState::new_for(now_utc)
}

fn save_ops_budget_state_atomic(path: &Path, state: &R2OpsBudgetState) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = OPS_BUDGET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R2OpsBudgetSnapshot {
    pub month_utc: String,
    pub resets_at_utc: String,
    pub class_a_used: u64,
    pub class_a_local: u64,
    pub class_a_cf_billed: u64,
    pub class_a_cap: u64,
    pub class_b_used: u64,
    pub class_b_local: u64,
    pub class_b_cf_billed: u64,
    pub class_b_cap: u64,
    pub shutoff_active: bool,
    pub cf_last_synced_utc: Option<String>,
}

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256` (zero extra crates).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Validates a pack filename is a safe single path segment (no `/`, `\`, `..`, or NUL).
pub fn is_safe_filename(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("..")
        && !trimmed.contains('\0')
        && trimmed != "."
}

/// Validates a multi-segment R2 object key (e.g., `packs/maps/marine/2026-12/foo.zim`)
/// with zero path traversal, leading slash, backslashes, empty segments, or NUL bytes.
pub fn is_safe_object_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return false;
    }
    trimmed
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(".."))
}

/// RFC 3986 percent-encoding required for AWS SigV4 canonical URI / query parameters.
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Private Cloudflare R2 object-read credentials (never serialized or logged).
#[derive(Clone)]
pub struct R2Credentials {
    pub account_id: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub bucket: String,
    pub prefix: String,
}

impl std::fmt::Debug for R2Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2Credentials")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

impl R2Credentials {
    pub fn from_env() -> Option<Self> {
        let account_id = std::env::var("CLOUDFLARE_ACCOUNT_ID").ok()?.trim().to_string();
        let access_key_id = std::env::var("CLOUDFLARE_R2_ACCESS_KEY_ID")
            .ok()?
            .trim()
            .to_string();
        let secret_access_key = std::env::var("CLOUDFLARE_R2_SECRET_ACCESS_KEY")
            .ok()?
            .trim()
            .to_string();
        if account_id.is_empty() || access_key_id.is_empty() || secret_access_key.is_empty() {
            return None;
        }
        let bucket = std::env::var("R2_BUCKET_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_R2_BUCKET.to_string());
        let prefix = std::env::var("R2_OBJECT_PREFIX")
            .ok()
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_R2_PREFIX.to_string());
        Some(Self {
            account_id,
            access_key_id,
            secret_access_key,
            bucket,
            prefix,
        })
    }

    pub fn object_key(&self, filename: &str) -> Result<String> {
        if !is_safe_filename(filename) {
            bail!("unsafe filename for R2 object key");
        }
        let clean_prefix = self.prefix.trim_matches('/');
        if clean_prefix.is_empty() {
            Ok(filename.trim().to_string())
        } else {
            Ok(format!("{clean_prefix}/{}", filename.trim()))
        }
    }

    /// Resolves either a single basename (prefixed with `self.prefix`) or an explicit safe
    /// multi-prefix object key (e.g., `packs/maps/marine/2026-12/nosignal_marine_bathy_fl_2026-12.zim`).
    pub fn resolve_object_key(&self, filename_or_key: &str) -> Result<String> {
        let trimmed = filename_or_key.trim();
        if trimmed.contains('/') {
            if !is_safe_object_key(trimmed) {
                bail!("unsafe multi-prefix R2 object key");
            }
            return Ok(trimmed.to_string());
        }
        self.object_key(trimmed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedGet {
    pub url: String,
    pub http_method: String,
    pub expires_in_seconds: u64,
    pub expires_at_utc: DateTime<Utc>,
    pub object_key: String,
}

/// Pure local AWS SigV4 query-string presigner for private Cloudflare R2 `GET` requests.
///
/// Always uses `AWS4-HMAC-SHA256`, region `auto`, service `s3`, payload `UNSIGNED-PAYLOAD`,
/// and hard-clamps `X-Amz-Expires` to `1..=900`.
pub fn presign_r2_get(
    creds: &R2Credentials,
    filename: &str,
    requested_ttl_s: u64,
    now_utc: DateTime<Utc>,
) -> Result<PresignedGet> {
    let key = creds.object_key(filename)?;
    presign_r2_get_resolved_key(creds, &key, requested_ttl_s, now_utc)
}

/// Presigns a `GET` URL for an explicit safe multi-prefix object key (e.g., `packs/maps/marine/2026-12/foo.zim`)
/// or a single basename resolved under `creds.prefix`.
pub fn presign_r2_get_key(
    creds: &R2Credentials,
    filename_or_object_key: &str,
    requested_ttl_s: u64,
    now_utc: DateTime<Utc>,
) -> Result<PresignedGet> {
    let key = creds.resolve_object_key(filename_or_object_key)?;
    presign_r2_get_resolved_key(creds, &key, requested_ttl_s, now_utc)
}

fn presign_r2_get_resolved_key(
    creds: &R2Credentials,
    key: &str,
    requested_ttl_s: u64,
    now_utc: DateTime<Utc>,
) -> Result<PresignedGet> {
    let account = creds.account_id.trim();
    if account.is_empty() || account.contains('/') || account.contains(':') {
        bail!("invalid Cloudflare account identifier");
    }
    let bucket = creds.bucket.trim().trim_matches('/');
    if bucket.is_empty() {
        bail!("bucket name must not be empty");
    }

    let expires = requested_ttl_s.clamp(1, R2_PRESIGN_MAX_EXPIRES_S);
    let expires_at_utc = now_utc + chrono::Duration::seconds(expires as i64);

    let host = format!("{account}.r2.cloudflarestorage.com");
    let date_stamp = now_utc.format("%Y%m%d").to_string();
    let amz_date = now_utc.format("%Y%m%dT%H%M%SZ").to_string();
    let credential_scope = format!("{date_stamp}/auto/s3/aws4_request");
    let credential = format!("{}/{credential_scope}", creds.access_key_id.trim());

    let raw_path = format!("/{bucket}/{key}");
    let canonical_uri = aws_uri_encode(&raw_path, false);

    let mut query_params: BTreeMap<String, String> = BTreeMap::new();
    query_params.insert("X-Amz-Algorithm".to_string(), "AWS4-HMAC-SHA256".to_string());
    query_params.insert("X-Amz-Credential".to_string(), credential);
    query_params.insert("X-Amz-Date".to_string(), amz_date.clone());
    query_params.insert("X-Amz-Expires".to_string(), expires.to_string());
    query_params.insert("X-Amz-SignedHeaders".to_string(), "host".to_string());

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{host}\n");
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{}", creds.secret_access_key.trim());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, b"auto");
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let url = format!("https://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}");
    Ok(PresignedGet {
        url,
        http_method: "GET".to_string(),
        expires_in_seconds: expires,
        expires_at_utc,
        object_key: key.to_string(),
    })
}

/// Exact `bao-tree` pre-order `.outboard` byte length (without size prefix) for `BAO_CHUNK_GROUP_LOG = 4` (`16 KiB`).
///
/// Formula: `(max(1, ceil(size_bytes / 16_384)) - 1) * 64`.
/// Strictly non-empty (`>= 64` bytes) for every file larger than `16_384` bytes.
pub fn expected_bao_outboard_size(size_bytes: u64) -> u64 {
    BaoTree::new(size_bytes, BAO_BLOCK_SIZE).outboard_size()
}

/// Validates that an `.outboard` byte length matches the exact 16 KiB Bao tree size for `size_bytes`.
pub fn validate_outboard_size(size_bytes: u64, outboard_size_bytes: u64) -> Result<()> {
    let expected = expected_bao_outboard_size(size_bytes);
    if size_bytes > BAO_CHUNK_GROUP_BYTES as u64 && outboard_size_bytes == 0 {
        bail!(
            "outboard is empty for {size_bytes}-byte archive (> {BAO_CHUNK_GROUP_BYTES} B); expected {expected} bytes"
        );
    }
    if outboard_size_bytes != expected {
        bail!(
            "outboard size mismatch: got {outboard_size_bytes} bytes, expected {expected} bytes for {size_bytes}-byte archive"
        );
    }
    Ok(())
}

/// Result of verifying an on-disk archive + sibling `.outboard` pair against BLAKE3/Bao (`16 KiB` groups).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboardPreflightReport {
    pub blake3_root: String,
    pub size_bytes: u64,
    pub expected_outboard_bytes: u64,
    pub actual_outboard_bytes: u64,
    pub chunk_group_bytes: usize,
    pub verified: bool,
}

/// Verifies an on-disk archive and its sibling `.outboard` file against exact 16 KiB Bao tree structure and root.
pub fn verify_archive_and_outboard_files(
    archive_path: &Path,
    outboard_path: &Path,
    expected_root_hex: Option<&str>,
) -> Result<OutboardPreflightReport> {
    let archive_meta = fs::metadata(archive_path)
        .with_context(|| format!("missing archive file {}", archive_path.display()))?;
    if !archive_meta.is_file() {
        bail!("archive path is not a regular file: {}", archive_path.display());
    }
    let size_bytes = archive_meta.len();
    let expected_ob_bytes = expected_bao_outboard_size(size_bytes);

    let ob_meta = fs::metadata(outboard_path).with_context(|| {
        format!(
            "missing required sibling outboard file {} for archive {} (expected {} bytes)",
            outboard_path.display(),
            archive_path.display(),
            expected_ob_bytes
        )
    })?;
    if !ob_meta.is_file() {
        bail!("outboard path is not a regular file: {}", outboard_path.display());
    }
    let actual_ob_bytes = ob_meta.len();
    validate_outboard_size(size_bytes, actual_ob_bytes)?;

    let actual_ob = fs::read(outboard_path)
        .with_context(|| format!("reading outboard {}", outboard_path.display()))?;
    let tree = BaoTree::new(size_bytes, BAO_BLOCK_SIZE);
    let mut computed_ob = vec![0u8; expected_ob_bytes as usize];
    let mut mem_ob = PreOrderMemOutboard {
        root: blake3::Hash::from([0u8; 32]),
        tree,
        data: computed_ob.as_mut_slice(),
    };
    let mut archive_file = fs::File::open(archive_path)
        .with_context(|| format!("opening archive {}", archive_path.display()))?;
    let root_hash = build_bao_outboard(&mut archive_file, tree, &mut mem_ob)
        .with_context(|| format!("computing 16 KiB Bao outboard for {}", archive_path.display()))?;
    let root_hex = hex::encode(root_hash.as_bytes());

    if let Some(exp) = expected_root_hex {
        let exp_norm = exp.trim().to_ascii_lowercase();
        if exp_norm.len() != 64 || hex::decode(&exp_norm).is_err() {
            bail!("invalid expected BLAKE3 root '{exp}'");
        }
        if root_hex != exp_norm {
            bail!("BLAKE3 root mismatch: computed {root_hex}, expected {exp_norm}");
        }
    }

    if actual_ob != computed_ob {
        bail!(
            "sibling outboard {} failed cryptographic Bao tree comparison against {}",
            outboard_path.display(),
            archive_path.display()
        );
    }

    Ok(OutboardPreflightReport {
        blake3_root: root_hex,
        size_bytes,
        expected_outboard_bytes: expected_ob_bytes,
        actual_outboard_bytes: actual_ob_bytes,
        chunk_group_bytes: BAO_CHUNK_GROUP_BYTES,
        verified: true,
    })
}

/// Validates that a [`SeedGatePackSpec`] carries a safe, properly suffixed `.outboard` object key.
pub fn validate_pack_outboard_spec(spec: &SeedGatePackSpec) -> Result<String> {
    let raw = spec
        .outboard_object_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("pack is missing required sibling outboard_object_key")?;
    let safe = if raw.contains('/') {
        is_safe_object_key(raw)
    } else {
        is_safe_filename(raw)
    };
    if !safe {
        bail!("unsafe outboard_object_key '{raw}'");
    }
    if !raw.ends_with(".outboard") {
        bail!("outboard_object_key '{raw}' must end with '.outboard'");
    }
    Ok(raw.to_string())
}

/// Presigns BOTH a pack archive and its required sibling `.outboard` object key for R2 WebSeed parity.
pub fn presign_r2_pack_with_outboard(
    creds: &R2Credentials,
    spec: &SeedGatePackSpec,
    requested_ttl_s: u64,
    now_utc: DateTime<Utc>,
) -> Result<(PresignedGet, PresignedGet)> {
    let ob_key = validate_pack_outboard_spec(spec)?;
    let target_key = spec
        .object_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&spec.filename);
    let archive_presigned = presign_r2_get_key(creds, target_key, requested_ttl_s, now_utc)?;
    let outboard_presigned = presign_r2_get_key(creds, &ob_key, requested_ttl_s, now_utc)?;
    Ok((archive_presigned, outboard_presigned))
}

/// Runtime Seed-Gate configuration.
#[derive(Clone)]
pub struct SeedGateConfig {
    pub r2_creds: Option<R2Credentials>,
    pub bucket_name: String,
    pub object_prefix: String,
    pub presign_max_expires_s: u64,
    pub starter_lease_ttl_s: u64,
    pub saturation_threshold: usize,
    pub audit_alpn: String,
    pub audit_chunk_count: usize,
    pub audit_timeout_ms: u64,
    pub replay_window_s: i64,
    pub replay_cache_ttl_s: i64,
    pub sunset: bool,
    pub require_outboard: bool,
    pub token_quota_bytes_30d: u64,
    pub seed_tokens: Vec<String>,
    pub max_class_a_ops_monthly: u64,
    pub max_class_b_ops_monthly: u64,
    pub ops_safety_multiplier: f64,
    pub estimate_range_chunk_bytes: u64,
    pub max_leases_per_peer_hour: usize,
    pub ops_state_path: Option<PathBuf>,
    pub cf_analytics_api_token: Option<String>,
    pub cf_analytics_endpoint: String,
    pub cf_analytics_sync_interval_s: u64,
    pub min_client_version: Option<String>,
    pub latest_client_version: Option<String>,
    pub client_release_url: Option<String>,
}

impl std::fmt::Debug for SeedGateConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedGateConfig")
            .field("bucket_name", &self.bucket_name)
            .field("object_prefix", &self.object_prefix)
            .field("max_class_a_ops_monthly", &self.max_class_a_ops_monthly)
            .field("max_class_b_ops_monthly", &self.max_class_b_ops_monthly)
            .field("max_leases_per_peer_hour", &self.max_leases_per_peer_hour)
            .field("cf_analytics_api_token", &self.cf_analytics_api_token.as_ref().map(|_| "<redacted>"))
            .field("min_client_version", &self.min_client_version)
            .field("require_outboard", &self.require_outboard)
            .finish()
    }
}

impl Default for SeedGateConfig {
    fn default() -> Self {
        Self {
            r2_creds: None,
            bucket_name: DEFAULT_R2_BUCKET.to_string(),
            object_prefix: DEFAULT_R2_PREFIX.to_string(),
            presign_max_expires_s: R2_PRESIGN_MAX_EXPIRES_S,
            starter_lease_ttl_s: R2_STARTER_LEASE_DEFAULT_TTL_S,
            saturation_threshold: R2_MAX_VERIFIED_SEEDERS_PER_PACK,
            audit_alpn: String::from_utf8_lossy(NOSIGNAL_BAO_RANGE_ALPN).to_string(),
            audit_chunk_count: SEED_GATE_AUDIT_CHUNK_COUNT,
            audit_timeout_ms: SEED_GATE_AUDIT_TIMEOUT_MS,
            replay_window_s: SEED_GATE_REPLAY_WINDOW_S,
            replay_cache_ttl_s: SEED_GATE_REPLAY_CACHE_TTL_S,
            sunset: false,
            require_outboard: false,
            token_quota_bytes_30d: 0,
            seed_tokens: Vec::new(),
            max_class_a_ops_monthly: DEFAULT_R2_MAX_CLASS_A_OPS_MONTHLY,
            max_class_b_ops_monthly: DEFAULT_R2_MAX_CLASS_B_OPS_MONTHLY,
            ops_safety_multiplier: DEFAULT_R2_OPS_SAFETY_MULTIPLIER,
            estimate_range_chunk_bytes: DEFAULT_R2_ESTIMATE_RANGE_CHUNK_BYTES,
            max_leases_per_peer_hour: DEFAULT_R2_MAX_LEASES_PER_PEER_HOUR,
            ops_state_path: None,
            cf_analytics_api_token: None,
            cf_analytics_endpoint: DEFAULT_R2_CF_ANALYTICS_ENDPOINT.to_string(),
            cf_analytics_sync_interval_s: DEFAULT_R2_CF_ANALYTICS_SYNC_INTERVAL_S,
            min_client_version: None,
            latest_client_version: None,
            client_release_url: None,
        }
    }
}

impl SeedGateConfig {
    pub fn from_env() -> Self {
        let r2_creds = R2Credentials::from_env();
        let bucket_name = r2_creds
            .as_ref()
            .map(|c| c.bucket.clone())
            .or_else(|| {
                std::env::var("R2_BUCKET_NAME")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| DEFAULT_R2_BUCKET.to_string());
        let object_prefix = r2_creds
            .as_ref()
            .map(|c| c.prefix.clone())
            .or_else(|| {
                std::env::var("R2_OBJECT_PREFIX")
                    .ok()
                    .map(|s| s.trim().trim_matches('/').to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| DEFAULT_R2_PREFIX.to_string());

        let presign_max_expires_s = std::env::var("R2_PRESIGN_EXPIRES_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(R2_PRESIGN_MAX_EXPIRES_S)
            .clamp(1, R2_PRESIGN_MAX_EXPIRES_S);

        let starter_lease_ttl_s = std::env::var("R2_STARTER_LEASE_TTL_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(R2_STARTER_LEASE_DEFAULT_TTL_S)
            .clamp(R2_STARTER_LEASE_MIN_TTL_S, R2_STARTER_LEASE_MAX_TTL_S);

        let saturation_threshold = std::env::var("R2_MAX_VERIFIED_SEEDERS_PER_PACK")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(R2_MAX_VERIFIED_SEEDERS_PER_PACK)
            .max(1);

        let audit_chunk_count = std::env::var("SEED_GATE_AUDIT_CHUNK_COUNT")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(SEED_GATE_AUDIT_CHUNK_COUNT)
            .clamp(2, 3);

        let audit_timeout_ms = std::env::var("SEED_GATE_AUDIT_TIMEOUT_S")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .map(|secs| ((secs * 1000.0).round() as u64).clamp(200, SEED_GATE_AUDIT_TIMEOUT_MS))
            .unwrap_or(SEED_GATE_AUDIT_TIMEOUT_MS);

        let token_quota_bytes_30d = std::env::var("SEED_GATE_TOKEN_QUOTA_BYTES_30D")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let seed_tokens = std::env::var("OPENMAPZIM_SEED_TOKEN")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let sunset = matches!(
            std::env::var("R2_SEED_GATE_SUNSET")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        );
        let require_outboard = matches!(
            std::env::var("R2_SEED_GATE_REQUIRE_OUTBOARD")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes"
        );

        let max_class_a_ops_monthly = std::env::var("R2_MAX_CLASS_A_OPS_MONTHLY")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_R2_MAX_CLASS_A_OPS_MONTHLY);
        let max_class_b_ops_monthly = std::env::var("R2_MAX_CLASS_B_OPS_MONTHLY")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_R2_MAX_CLASS_B_OPS_MONTHLY);
        let ops_safety_multiplier = std::env::var("R2_OPS_SAFETY_MULTIPLIER")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .map(|v| v.clamp(1.0, 5.0))
            .unwrap_or(DEFAULT_R2_OPS_SAFETY_MULTIPLIER);
        let estimate_range_chunk_bytes = std::env::var("R2_ESTIMATE_RANGE_CHUNK_BYTES")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_R2_ESTIMATE_RANGE_CHUNK_BYTES)
            .clamp(1_048_576, 134_217_728);
        let max_leases_per_peer_hour = std::env::var("R2_MAX_LEASES_PER_PEER_HOUR")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_R2_MAX_LEASES_PER_PEER_HOUR);
        let ops_state_path = std::env::var("R2_OPS_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let cf_analytics_api_token = std::env::var("CLOUDFLARE_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cf_analytics_endpoint = std::env::var("R2_CF_ANALYTICS_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_R2_CF_ANALYTICS_ENDPOINT.to_string());
        let cf_analytics_sync_interval_s = std::env::var("R2_CF_ANALYTICS_SYNC_INTERVAL_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_R2_CF_ANALYTICS_SYNC_INTERVAL_S)
            .max(30);
        let min_client_version = std::env::var("SEED_GATE_MIN_CLIENT_VERSION")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let latest_client_version = std::env::var("SEED_GATE_LATEST_CLIENT_VERSION")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_release_url = std::env::var("SEED_GATE_CLIENT_RELEASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            r2_creds,
            bucket_name,
            object_prefix,
            presign_max_expires_s,
            starter_lease_ttl_s,
            saturation_threshold,
            audit_alpn: String::from_utf8_lossy(NOSIGNAL_BAO_RANGE_ALPN).to_string(),
            audit_chunk_count,
            audit_timeout_ms,
            replay_window_s: SEED_GATE_REPLAY_WINDOW_S,
            replay_cache_ttl_s: SEED_GATE_REPLAY_CACHE_TTL_S,
            sunset,
            require_outboard,
            token_quota_bytes_30d,
            seed_tokens,
            max_class_a_ops_monthly,
            max_class_b_ops_monthly,
            ops_safety_multiplier,
            estimate_range_chunk_bytes,
            max_leases_per_peer_hour,
            ops_state_path,
            cf_analytics_api_token,
            cf_analytics_endpoint,
            cf_analytics_sync_interval_s,
            min_client_version,
            latest_client_version,
            client_release_url,
        }
    }

    pub fn r2_enabled(&self) -> bool {
        self.r2_creds.is_some() && !self.sunset
    }
}

/// Signed `POST /api/seed-gate/lease` request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedGateLeaseRequest {
    pub endpoint_id: String,
    pub timestamp_utc: String,
    pub nonce: String,
    pub network_mode: String,
    pub relay_mode: String,
    pub requested_filename: String,
    pub requested_blake3_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    pub signature_alg: String,
    pub signature: String,
}

/// Serializes any JSON value with sorted object keys and compact `,` / `:` separators.
fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Produces canonical sorted compact JSON bytes excluding `signature_alg` and `signature`.
pub fn canonical_lease_bytes_from_value(raw: &Value) -> Result<Vec<u8>> {
    let obj = raw
        .as_object()
        .context("lease request payload must be a JSON object")?;
    let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in obj {
        if k == "signature_alg" || k == "signature" {
            continue;
        }
        sorted.insert(k.clone(), canonicalize_json_value(v));
    }
    let mut map = serde_json::Map::with_capacity(sorted.len());
    for (k, v) in sorted {
        map.insert(k, v);
    }
    Ok(serde_json::to_vec(&Value::Object(map))?)
}

/// Signs a [`SeedGateLeaseRequest`] using a node's public mesh Ed25519 `SecretKey`.
pub fn sign_lease_request(secret_key: &SecretKey, req: &mut SeedGateLeaseRequest) -> Result<()> {
    let val = serde_json::to_value(&*req)?;
    let canonical = canonical_lease_bytes_from_value(&val)?;
    let signing_key = SigningKey::from_bytes(&secret_key.to_bytes());
    let sig = signing_key.sign(&canonical);
    req.signature_alg = "ed25519".to_string();
    req.signature = hex::encode(sig.to_bytes());
    Ok(())
}

/// Metadata entry for a pack eligible for Seed-Gate leasing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedGatePackSpec {
    pub filename: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub archive_org_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outboard_object_key: Option<String>,
}

/// Zero-IP verified peer entry returned inside `403 swarm_healthy`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveVerifiedPeer {
    pub endpoint_id: String,
    pub short_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub alpn: String,
    pub last_audit_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedGatePackStatus {
    pub filename: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    pub verified_seeders_count: usize,
    pub swarm_healthy: bool,
    pub r2_leases_active: usize,
    pub r2_bytes_leased_30d: u64,
    pub archive_org_available: bool,
    pub outboard_configured: bool,
    pub expected_outboard_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedGateStatusResponse {
    pub schema: String,
    pub r2_enabled: bool,
    pub bucket_name: String,
    pub object_prefix: String,
    pub presign_max_expires_s: u64,
    pub saturation_threshold: usize,
    pub starter_lease_ttl_s: u64,
    pub audit_alpn: String,
    pub audit_chunk_count: usize,
    pub audit_timeout_s: f64,
    pub min_client_version: Option<String>,
    pub r2_ops_budget: R2OpsBudgetSnapshot,
    pub packs: Vec<SeedGatePackStatus>,
}

/// Atomic counter snapshot for Prometheus `/metrics`.
#[derive(Debug, Clone, Default)]
pub struct SeedGateMetricsSnapshot {
    pub r2_enabled: bool,
    pub leases_granted_total: u64,
    pub leases_denied_total: u64,
    pub audits_passed_total: u64,
    pub audits_failed_total: u64,
    pub swarm_healthy_denials_total: u64,
    pub budget_shutoff_denials_total: u64,
    pub upgrade_required_denials_total: u64,
    pub r2_class_a_ops: u64,
    pub r2_class_b_ops: u64,
    pub bytes_leased_total: u64,
    pub verified_seeders: usize,
    pub packs_saturated: usize,
}

/// Hook for Stage 1 QUIC reachability checks and Stage 2 `/nosignalmesh/bao-range/1` audits.
pub trait SeederProber: Send + Sync + 'static {
    fn check_reachable<'a>(
        &'a self,
        endpoint_addr: EndpointAddr,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    fn audit_bao_chunks<'a>(
        &'a self,
        endpoint_addr: EndpointAddr,
        root: [u8; 32],
        total_size: u64,
        chunk_groups: Vec<usize>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

/// Live QUIC prober using `MeshRouter` and `/nosignalmesh/bao-range/1` (legacy `/openmapzim/bao-range/1` fallback).
#[derive(Clone)]
pub struct IrohSeederProber {
    router: MeshRouter,
}

impl IrohSeederProber {
    pub fn new(router: MeshRouter) -> Self {
        Self { router }
    }

    async fn connect_bao(&self, peer: EndpointAddr) -> Result<iroh::endpoint::Connection> {
        self.router.register_peer(peer.clone());
        match self.router.endpoint.connect(peer.clone(), NOSIGNAL_BAO_RANGE_ALPN).await {
            Ok(c) => Ok(c),
            Err(primary_err) => self
                .router
                .endpoint
                .connect(peer, BAO_RANGE_ALPN)
                .await
                .map_err(|_| anyhow::anyhow!("QUIC connect failed: {primary_err}")),
        }
    }
}

/// Verifies a BAO-encoded chunk group range in memory against the 32-byte `BLAKE3` root.
fn verify_bao_range_in_memory(
    root: &[u8; 32],
    total_size: u64,
    offset: u64,
    len: u64,
    encoded: &[u8],
) -> Result<()> {
    if total_size == 0 || len == 0 {
        bail!("cannot audit empty range");
    }
    let clamped_len = len.min(total_size.saturating_sub(offset));
    if clamped_len == 0 {
        bail!("audit offset out of range");
    }
    let first_group = offset / BAO_CHUNK_GROUP_BYTES as u64;
    let last_group = (offset + clamped_len - 1) / BAO_CHUNK_GROUP_BYTES as u64;
    let start_chunk = ChunkNum(first_group * (BAO_CHUNK_GROUP_BYTES / BAO_CHUNK_BYTES) as u64);
    let end_chunk_excl = ((last_group + 1) * (BAO_CHUNK_GROUP_BYTES / BAO_CHUNK_BYTES) as u64)
        .min(total_size.div_ceil(BAO_CHUNK_BYTES as u64));
    let ranges = ChunkRanges::from(start_chunk..ChunkNum(end_chunk_excl));
    let tree = BaoTree::new(total_size, BAO_BLOCK_SIZE);

    struct InMemOutboard {
        root: blake3::Hash,
        tree: BaoTree,
        nodes: HashMap<bao_tree::TreeNode, (blake3::Hash, blake3::Hash)>,
    }
    impl bao_tree::io::sync::Outboard for InMemOutboard {
        fn root(&self) -> blake3::Hash {
            self.root
        }
        fn tree(&self) -> BaoTree {
            self.tree
        }
        fn load(&self, node: bao_tree::TreeNode) -> io::Result<Option<(blake3::Hash, blake3::Hash)>> {
            Ok(self.nodes.get(&node).copied())
        }
    }
    impl bao_tree::io::sync::OutboardMut for InMemOutboard {
        fn save(&mut self, node: bao_tree::TreeNode, pair: &(blake3::Hash, blake3::Hash)) -> io::Result<()> {
            self.nodes.insert(node, *pair);
            Ok(())
        }
        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct SinkWriter {
        base_offset: u64,
        buf: Vec<u8>,
    }
    impl positioned_io::WriteAt for SinkWriter {
        fn write_at(&mut self, pos: u64, data: &[u8]) -> io::Result<usize> {
            let rel = pos.saturating_sub(self.base_offset) as usize;
            let end = rel.saturating_add(data.len());
            if end > self.buf.len() {
                self.buf.resize(end, 0);
            }
            self.buf[rel..end].copy_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut ob = InMemOutboard {
        root: blake3::Hash::from(*root),
        tree,
        nodes: HashMap::new(),
    };
    let mut writer = SinkWriter {
        base_offset: first_group * BAO_CHUNK_GROUP_BYTES as u64,
        buf: Vec::new(),
    };
    decode_ranges(io::Cursor::new(encoded), &ranges, &mut writer, &mut ob)
        .context("BAO Merkle proof verification failed")?;
    Ok(())
}

impl SeederProber for IrohSeederProber {
    fn check_reachable<'a>(
        &'a self,
        endpoint_addr: EndpointAddr,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let conn = tokio::time::timeout(timeout, self.connect_bao(endpoint_addr))
                .await
                .map_err(|_| anyhow::anyhow!("QUIC reachability dial timed out"))??;
            conn.close(0u32.into(), b"sg-probe");
            Ok(())
        })
    }

    fn audit_bao_chunks<'a>(
        &'a self,
        endpoint_addr: EndpointAddr,
        root: [u8; 32],
        total_size: u64,
        chunk_groups: Vec<usize>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if chunk_groups.is_empty() {
                bail!("no chunk groups selected for audit");
            }
            let fut = async {
                let conn = self.connect_bao(endpoint_addr).await?;
                for g in chunk_groups {
                    let offset = (g as u64) * (BAO_CHUNK_GROUP_BYTES as u64);
                    if offset >= total_size {
                        bail!("audit group offset {offset} >= total_size {total_size}");
                    }
                    let len = (BAO_CHUNK_GROUP_BYTES as u64).min(total_size - offset);
                    let (mut send, mut recv) = conn
                        .open_bi()
                        .await
                        .map_err(|e| anyhow::anyhow!("open_bi failed: {e}"))?;
                    let mut req = Vec::with_capacity(49);
                    req.extend_from_slice(&root);
                    req.extend_from_slice(&offset.to_le_bytes());
                    req.extend_from_slice(&len.to_le_bytes());
                    req.push(0); // P0 audit priority
                    send.write_all(&req).await?;
                    send.finish()?;

                    let mut hdr = [0u8; 17];
                    recv.read_exact(&mut hdr).await?;
                    let status = hdr[0];
                    let reported_total = u64::from_le_bytes(hdr[1..9].try_into().unwrap());
                    let payload_len = u64::from_le_bytes(hdr[9..17].try_into().unwrap()) as usize;
                    if status != 0 {
                        bail!("peer returned error status {status} during audit");
                    }
                    if reported_total != total_size {
                        bail!("peer reported mismatched size {reported_total} != {total_size}");
                    }
                    if payload_len == 0 || payload_len > 2 * 1024 * 1024 {
                        bail!("peer returned empty or oversized audit payload ({payload_len} B)");
                    }
                    let mut encoded = vec![0u8; payload_len];
                    recv.read_exact(&mut encoded).await?;
                    verify_bao_range_in_memory(&root, total_size, offset, len, &encoded)?;
                }
                conn.close(0u32.into(), b"sg-audit-ok");
                Ok(())
            };

            tokio::time::timeout(timeout, fut)
                .await
                .map_err(|_| anyhow::anyhow!("Proof-of-Seeding audit exceeded timeout deadline"))?
        })
    }
}

#[derive(Debug, Clone)]
struct VerifiedSeederRecord {
    endpoint_id: String,
    relay_url: Option<String>,
    last_audit_utc: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    filename: String,
    size_bytes: u64,
    granted_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct NodeLeaseState {
    starter_pack: Option<String>,
    starter_window_expires_at: Option<DateTime<Utc>>,
    starter_refreshes: usize,
    verified_packs: HashSet<String>,
    last_leased_pack: Option<String>,
    relay_url: Option<String>,
}

#[derive(Debug, Clone)]
struct TokenState {
    quota_bytes_30d: u64,
    revoked: bool,
    leases: Vec<(DateTime<Utc>, u64)>,
}

struct SeedGateInner {
    cfg: SeedGateConfig,
    packs: BTreeMap<String, SeedGatePackSpec>,
    verified_seeders: HashMap<String, HashMap<String, VerifiedSeederRecord>>,
    node_states: HashMap<String, NodeLeaseState>,
    leases: Vec<LeaseRecord>,
    replay_cache: HashMap<(String, String), DateTime<Utc>>,
    tokens: HashMap<String, TokenState>,
    peer_addr_overrides: HashMap<EndpointId, EndpointAddr>,
    ops_budget: R2OpsBudgetState,
    peer_hourly_leases: HashMap<String, Vec<DateTime<Utc>>>,
}

struct SeedGateCounters {
    leases_granted_total: AtomicU64,
    leases_denied_total: AtomicU64,
    audits_passed_total: AtomicU64,
    audits_failed_total: AtomicU64,
    swarm_healthy_denials_total: AtomicU64,
    budget_shutoff_denials_total: AtomicU64,
    upgrade_required_denials_total: AtomicU64,
    bytes_leased_total: AtomicU64,
}

impl Default for SeedGateCounters {
    fn default() -> Self {
        Self {
            leases_granted_total: AtomicU64::new(0),
            leases_denied_total: AtomicU64::new(0),
            audits_passed_total: AtomicU64::new(0),
            audits_failed_total: AtomicU64::new(0),
            swarm_healthy_denials_total: AtomicU64::new(0),
            budget_shutoff_denials_total: AtomicU64::new(0),
            upgrade_required_denials_total: AtomicU64::new(0),
            bytes_leased_total: AtomicU64::new(0),
        }
    }
}

/// Thread-safe Proof-of-Seeding R2 Seed-Gate coordinator engine.
#[derive(Clone)]
pub struct SeedGateEngine {
    inner: Arc<Mutex<SeedGateInner>>,
    counters: Arc<SeedGateCounters>,
    prober: Arc<dyn SeederProber>,
}

impl SeedGateEngine {
    pub fn new(cfg: SeedGateConfig, prober: Arc<dyn SeederProber>) -> Self {
        let mut tokens = HashMap::new();
        for tok in &cfg.seed_tokens {
            tokens.insert(
                tok.clone(),
                TokenState {
                    quota_bytes_30d: cfg.token_quota_bytes_30d,
                    revoked: false,
                    leases: Vec::new(),
                },
            );
        }
        let now_utc = Utc::now();
        let ops_budget = cfg
            .ops_state_path
            .as_deref()
            .map(|p| load_ops_budget_state(p, now_utc))
            .unwrap_or_else(|| R2OpsBudgetState::new_for(now_utc));
        Self {
            inner: Arc::new(Mutex::new(SeedGateInner {
                cfg,
                packs: BTreeMap::new(),
                verified_seeders: HashMap::new(),
                node_states: HashMap::new(),
                leases: Vec::new(),
                replay_cache: HashMap::new(),
                tokens,
                peer_addr_overrides: HashMap::new(),
                ops_budget,
                peer_hourly_leases: HashMap::new(),
            })),
            counters: Arc::new(SeedGateCounters::default()),
            prober,
        }
    }

    pub fn set_client_version_policy(
        &self,
        min_seed_gate: Option<String>,
        latest: Option<String>,
        release_url: Option<String>,
    ) {
        let mut g = self.inner.lock();
        g.cfg.min_client_version = min_seed_gate.filter(|s| !s.trim().is_empty());
        g.cfg.latest_client_version = latest.filter(|s| !s.trim().is_empty());
        g.cfg.client_release_url = release_url.filter(|s| !s.trim().is_empty());
    }

    pub fn record_class_a_ops(&self, ops: u64, now_utc: DateTime<Utc>) {
        let mut g = self.inner.lock();
        g.ops_budget.rollover_if_needed(now_utc);
        g.ops_budget.local_class_a_ops = g.ops_budget.local_class_a_ops.saturating_add(ops);
        if let Some(ref p) = g.cfg.ops_state_path {
            if let Err(err) = save_ops_budget_state_atomic(p, &g.ops_budget) {
                tracing::warn!("Failed persisting R2 ops budget state: {err}");
            }
        }
    }

    pub fn cf_analytics_sync_config(&self) -> Option<(String, u64)> {
        let g = self.inner.lock();
        if g.cfg.r2_creds.is_some() && g.cfg.cf_analytics_api_token.is_some() {
            Some((
                g.cfg.cf_analytics_endpoint.clone(),
                g.cfg.cf_analytics_sync_interval_s,
            ))
        } else {
            None
        }
    }

    /// Queries Cloudflare GraphQL Analytics `r2OperationsAdaptiveGroups` for the current UTC month
    /// and reconciles `cf_billed_class_a_ops` / `cf_billed_class_b_ops`.
    pub async fn sync_cloudflare_analytics_once(
        &self,
        now_utc: DateTime<Utc>,
    ) -> Result<(u64, u64)> {
        let (account_id, bucket_name, token, endpoint) = {
            let g = self.inner.lock();
            let creds = g
                .cfg
                .r2_creds
                .as_ref()
                .context("R2 credentials not configured for Cloudflare Analytics sync")?;
            let token = g
                .cfg
                .cf_analytics_api_token
                .as_ref()
                .context("CLOUDFLARE_API_TOKEN not configured")?;
            (
                creds.account_id.clone(),
                g.cfg.bucket_name.clone(),
                token.clone(),
                g.cfg.cf_analytics_endpoint.clone(),
            )
        };
        let start_iso = format!("{:04}-{:02}-01T00:00:00Z", now_utc.year(), now_utc.month());
        let end_iso = now_utc.to_rfc3339();
        let query = r#"query($accountTag:String!,$bucketName:String!,$start:Time!,$end:Time!){viewer{accounts(filter:{accountTag:$accountTag}){r2OperationsAdaptiveGroups(limit:100,filter:{bucketName:$bucketName,datetime_geq:$start,datetime_leq:$end}){sum{requests}dimensions{actionType}}}}}"#;
        let payload = json!({
            "query": query,
            "variables": {
                "accountTag": account_id,
                "bucketName": bucket_name,
                "start": start_iso,
                "end": end_iso,
            }
        });
        let http = build_tls_http_client(Duration::from_secs(15))?;
        let resp = http
            .post(&endpoint)
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&payload)?)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!(
                "Cloudflare GraphQL Analytics returned HTTP {}",
                resp.status().as_u16()
            );
        }
        let body: Value = serde_json::from_slice(&resp.bytes().await?)?;
        if let Some(errs) = body.get("errors").and_then(Value::as_array) {
            if !errs.is_empty() {
                bail!("Cloudflare GraphQL Analytics returned errors: {errs:?}");
            }
        }
        let mut class_a = 0u64;
        let mut class_b = 0u64;
        if let Some(groups) = body
            .pointer("/data/viewer/accounts/0/r2OperationsAdaptiveGroups")
            .and_then(Value::as_array)
        {
            for grp in groups {
                let reqs = grp
                    .pointer("/sum/requests")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let action = grp
                    .pointer("/dimensions/actionType")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if CF_R2_CLASS_A_ACTIONS.contains(&action) {
                    class_a = class_a.saturating_add(reqs);
                } else if CF_R2_CLASS_B_ACTIONS.contains(&action) {
                    class_b = class_b.saturating_add(reqs);
                }
            }
        }
        {
            let mut g = self.inner.lock();
            g.ops_budget.rollover_if_needed(now_utc);
            g.ops_budget.cf_billed_class_a_ops = class_a;
            g.ops_budget.cf_billed_class_b_ops = class_b;
            g.ops_budget.cf_last_synced_utc = Some(now_utc.to_rfc3339());
            if let Some(ref p) = g.cfg.ops_state_path {
                if let Err(err) = save_ops_budget_state_atomic(p, &g.ops_budget) {
                    tracing::warn!("Failed persisting reconciled R2 ops budget state: {err}");
                }
            }
        }
        Ok((class_a, class_b))
    }

    pub fn register_pack(&self, spec: SeedGatePackSpec) {
        if !is_safe_filename(&spec.filename) {
            return;
        }
        let mut g = self.inner.lock();
        g.packs.insert(spec.filename.clone(), spec);
    }

    /// Preflights an on-disk archive + sibling `.outboard` pair against BLAKE3/Bao (`16 KiB` groups),
    /// guarantees a valid `outboard_object_key`, and registers the pack only if verification passes.
    pub fn register_pack_verified(
        &self,
        mut spec: SeedGatePackSpec,
        archive_path: &Path,
        outboard_path: &Path,
    ) -> Result<OutboardPreflightReport> {
        if !is_safe_filename(&spec.filename) {
            bail!("unsafe filename '{}' for Seed-Gate pack", spec.filename);
        }
        let report = verify_archive_and_outboard_files(
            archive_path,
            outboard_path,
            Some(&spec.blake3_root),
        )?;
        if report.size_bytes != spec.size_bytes {
            bail!(
                "pack '{}' size mismatch: manifest={} bytes, disk={} bytes",
                spec.filename,
                spec.size_bytes,
                report.size_bytes
            );
        }
        if spec
            .outboard_object_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            let base_key = spec
                .object_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.filename);
            spec.outboard_object_key = Some(format!("{base_key}.outboard"));
        }
        let _ = validate_pack_outboard_spec(&spec)?;
        let mut g = self.inner.lock();
        g.packs.insert(spec.filename.clone(), spec);
        Ok(report)
    }

    pub fn register_token(&self, token: impl Into<String>, quota_bytes_30d: u64) {
        let mut g = self.inner.lock();
        g.tokens.insert(
            token.into(),
            TokenState {
                quota_bytes_30d,
                revoked: false,
                leases: Vec::new(),
            },
        );
    }

    pub fn revoke_token(&self, token: &str) {
        let mut g = self.inner.lock();
        let entry = g.tokens.entry(token.to_string()).or_insert_with(|| TokenState {
            quota_bytes_30d: 0,
            revoked: true,
            leases: Vec::new(),
        });
        entry.revoked = true;
    }

    /// Registers a verified seeder directly (used by periodic re-audit sync or saturation tests).
    pub fn record_verified_seeder(
        &self,
        filename: &str,
        endpoint_id: &str,
        relay_url: Option<String>,
        audit_utc: DateTime<Utc>,
    ) {
        let clean_relay = relay_url.filter(|r| !url_host_is_ip_literal(r));
        let mut g = self.inner.lock();
        let map = g.verified_seeders.entry(filename.to_string()).or_default();
        map.insert(
            endpoint_id.to_string(),
            VerifiedSeederRecord {
                endpoint_id: endpoint_id.to_string(),
                relay_url: clean_relay.clone(),
                last_audit_utc: audit_utc,
            },
        );
        let ns = g.node_states.entry(endpoint_id.to_string()).or_insert_with(|| NodeLeaseState {
            starter_pack: None,
            starter_window_expires_at: None,
            starter_refreshes: 0,
            verified_packs: HashSet::new(),
            last_leased_pack: None,
            relay_url: clean_relay,
        });
        ns.verified_packs.insert(filename.to_string());
    }

    /// Removes a verified seeder (e.g., churn or failed periodic re-audit), reopening the gate if below threshold.
    pub fn drop_verified_seeder(&self, filename: &str, endpoint_id: &str) {
        let mut g = self.inner.lock();
        if let Some(map) = g.verified_seeders.get_mut(filename) {
            map.remove(endpoint_id);
        }
        if let Some(ns) = g.node_states.get_mut(endpoint_id) {
            ns.verified_packs.remove(filename);
        }
    }

    /// Registers an explicit dial address for a peer (useful for loopback integration tests while keeping HTTP responses zero-IP).
    pub fn register_peer_dial_addr(&self, addr: EndpointAddr) {
        self.inner.lock().peer_addr_overrides.insert(addr.id, addr);
    }

    /// Public telemetry snapshot for `GET /api/seed-gate/status` (zero URLs, zero secrets, zero IPs).
    pub fn status(&self, now_utc: DateTime<Utc>) -> SeedGateStatusResponse {
        let g = self.inner.lock();
        let cutoff_30d = now_utc - chrono::Duration::seconds(ROLLING_30D_SECONDS);
        let mut packs_out = Vec::with_capacity(g.packs.len());
        for spec in g.packs.values() {
            let verified_count = g
                .verified_seeders
                .get(&spec.filename)
                .map(|m| m.len())
                .unwrap_or(0);
            let active_leases = g
                .leases
                .iter()
                .filter(|l| l.filename == spec.filename && l.expires_at > now_utc)
                .count();
            let bytes_30d: u64 = g
                .leases
                .iter()
                .filter(|l| l.filename == spec.filename && l.granted_at >= cutoff_30d)
                .map(|l| l.size_bytes)
                .fold(0u64, u64::saturating_add);
            packs_out.push(SeedGatePackStatus {
                filename: spec.filename.clone(),
                blake3_root: spec.blake3_root.clone(),
                size_bytes: spec.size_bytes,
                verified_seeders_count: verified_count,
                swarm_healthy: verified_count >= g.cfg.saturation_threshold,
                r2_leases_active: active_leases,
                r2_bytes_leased_30d: bytes_30d,
                archive_org_available: spec.archive_org_available,
                outboard_configured: validate_pack_outboard_spec(spec).is_ok(),
                expected_outboard_size_bytes: expected_bao_outboard_size(spec.size_bytes),
            });
        }
        let eff_a = g.ops_budget.effective_class_a();
        let eff_b = g.ops_budget.effective_class_b();
        let shutoff_active = (g.cfg.max_class_a_ops_monthly > 0 && eff_a >= g.cfg.max_class_a_ops_monthly)
            || (g.cfg.max_class_b_ops_monthly > 0 && eff_b >= g.cfg.max_class_b_ops_monthly);
        SeedGateStatusResponse {
            schema: SEED_GATE_SCHEMA.to_string(),
            r2_enabled: g.cfg.r2_enabled(),
            bucket_name: g.cfg.bucket_name.clone(),
            object_prefix: g.cfg.object_prefix.clone(),
            presign_max_expires_s: g.cfg.presign_max_expires_s,
            saturation_threshold: g.cfg.saturation_threshold,
            starter_lease_ttl_s: g.cfg.starter_lease_ttl_s,
            audit_alpn: g.cfg.audit_alpn.clone(),
            audit_chunk_count: g.cfg.audit_chunk_count,
            audit_timeout_s: SEED_GATE_AUDIT_TIMEOUT_S,
            min_client_version: g.cfg.min_client_version.clone(),
            r2_ops_budget: R2OpsBudgetSnapshot {
                month_utc: g.ops_budget.month_utc.clone(),
                resets_at_utc: next_month_reset_utc(now_utc),
                class_a_used: eff_a,
                class_a_local: g.ops_budget.local_class_a_ops,
                class_a_cf_billed: g.ops_budget.cf_billed_class_a_ops,
                class_a_cap: g.cfg.max_class_a_ops_monthly,
                class_b_used: eff_b,
                class_b_local: g.ops_budget.local_class_b_ops,
                class_b_cf_billed: g.ops_budget.cf_billed_class_b_ops,
                class_b_cap: g.cfg.max_class_b_ops_monthly,
                shutoff_active,
                cf_last_synced_utc: g.ops_budget.cf_last_synced_utc.clone(),
            },
            packs: packs_out,
        }
    }

    pub fn metrics_snapshot(&self) -> SeedGateMetricsSnapshot {
        let g = self.inner.lock();
        let mut verified_seeders = 0usize;
        let mut packs_saturated = 0usize;
        for spec in g.packs.values() {
            let count = g
                .verified_seeders
                .get(&spec.filename)
                .map(|m| m.len())
                .unwrap_or(0);
            verified_seeders += count;
            if count >= g.cfg.saturation_threshold {
                packs_saturated += 1;
            }
        }
        SeedGateMetricsSnapshot {
            r2_enabled: g.cfg.r2_enabled(),
            leases_granted_total: self.counters.leases_granted_total.load(Ordering::Relaxed),
            leases_denied_total: self.counters.leases_denied_total.load(Ordering::Relaxed),
            audits_passed_total: self.counters.audits_passed_total.load(Ordering::Relaxed),
            audits_failed_total: self.counters.audits_failed_total.load(Ordering::Relaxed),
            swarm_healthy_denials_total: self
                .counters
                .swarm_healthy_denials_total
                .load(Ordering::Relaxed),
            budget_shutoff_denials_total: self
                .counters
                .budget_shutoff_denials_total
                .load(Ordering::Relaxed),
            upgrade_required_denials_total: self
                .counters
                .upgrade_required_denials_total
                .load(Ordering::Relaxed),
            r2_class_a_ops: g.ops_budget.effective_class_a(),
            r2_class_b_ops: g.ops_budget.effective_class_b(),
            bytes_leased_total: self.counters.bytes_leased_total.load(Ordering::Relaxed),
            verified_seeders,
            packs_saturated,
        }
    }

    fn deny(&self, status: StatusCode, reason: &str, message: impl Into<String>) -> (StatusCode, Value) {
        self.counters.leases_denied_total.fetch_add(1, Ordering::Relaxed);
        let status_label = if status.is_server_error() { "error" } else { "denied" };
        (
            status,
            json!({
                "schema": SEED_GATE_SCHEMA,
                "status": status_label,
                "reason": reason,
                "message": message.into(),
            }),
        )
    }

    fn build_swarm_healthy_response(
        &self,
        spec: &SeedGatePackSpec,
        threshold: usize,
        alpn: &str,
        peers: Vec<ActiveVerifiedPeer>,
    ) -> (StatusCode, Value) {
        self.counters.leases_denied_total.fetch_add(1, Ordering::Relaxed);
        self.counters
            .swarm_healthy_denials_total
            .fetch_add(1, Ordering::Relaxed);
        let count = peers.len();
        (
            StatusCode::FORBIDDEN,
            json!({
                "schema": SEED_GATE_SCHEMA,
                "status": "denied",
                "reason": "swarm_healthy",
                "message": format!("Pack already has {count} verified seeders (threshold {threshold}); join the Iroh swarm instead."),
                "requested_filename": spec.filename,
                "requested_blake3_root": spec.blake3_root,
                "verified_seeders_count": count,
                "saturation_threshold": threshold,
                "audit_alpn": alpn,
                "active_peers": peers,
            }),
        )
    }

    fn collect_active_peers(g: &SeedGateInner, filename: &str) -> Vec<ActiveVerifiedPeer> {
        let Some(map) = g.verified_seeders.get(filename) else {
            return Vec::new();
        };
        let mut peers: Vec<ActiveVerifiedPeer> = map
            .values()
            .map(|r| ActiveVerifiedPeer {
                endpoint_id: r.endpoint_id.clone(),
                short_id: r.endpoint_id[..12.min(r.endpoint_id.len())].to_string(),
                relay_url: r.relay_url.clone().filter(|u| !url_host_is_ip_literal(u)),
                alpn: g.cfg.audit_alpn.clone(),
                last_audit_utc: r.last_audit_utc.to_rfc3339(),
            })
            .collect();
        peers.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        peers
    }

    /// Evaluates a raw JSON `POST /api/seed-gate/lease` body end-to-end.
    pub async fn evaluate_lease(&self, raw_body: &str, now_utc: DateTime<Utc>) -> (StatusCode, Value) {
        let raw_val: Value = match serde_json::from_str::<Value>(raw_body) {
            Ok(v) if v.is_object() => v,
            _ => {
                return self.deny(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Request body must be a valid JSON object.",
                );
            }
        };

        let req: SeedGateLeaseRequest = match serde_json::from_value(raw_val.clone()) {
            Ok(v) => v,
            Err(e) => {
                return self.deny(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("Missing or malformed lease request field: {e}"),
                );
            }
        };

        // 1. Structural & safety validation (400 invalid_request).
        let endpoint_id_hex = req.endpoint_id.trim().to_ascii_lowercase();
        let Ok(pk_vec) = hex::decode(&endpoint_id_hex) else {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "endpoint_id must be valid hex.");
        };
        let Ok(pk_bytes): Result<[u8; 32], _> = pk_vec.try_into() else {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "endpoint_id must be 64 hex characters.");
        };
        let Ok(endpoint_id_typed) = EndpointId::from_bytes(&pk_bytes) else {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "endpoint_id is not a valid Ed25519 key.");
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "endpoint_id is not a valid Ed25519 verifying key.");
        };

        let root_hex = req.requested_blake3_root.trim().to_ascii_lowercase();
        let Ok(root_vec) = hex::decode(&root_hex) else {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "requested_blake3_root must be valid hex.");
        };
        if root_vec.len() != 32 {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "requested_blake3_root must be 64 hex characters.");
        }

        if !is_safe_filename(&req.requested_filename) {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "requested_filename must be a safe basename.");
        }

        let nonce = req.nonce.trim().to_string();
        if nonce.len() < 16
            || nonce.len() > 128
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "nonce must be 16-128 URL-safe characters.");
        }

        let ts_parsed = match DateTime::parse_from_rfc3339(req.timestamp_utc.trim()) {
            Ok(dt) => dt.with_timezone(&Utc),
            Err(_) => {
                return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "timestamp_utc must be valid RFC 3339 UTC.");
            }
        };

        let relay_url_clean = match req.relay_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => {
                if url_host_is_ip_literal(r) {
                    return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "relay_url must not embed an IP literal.");
                }
                let Ok(parsed) = Url::parse(r) else {
                    return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "relay_url is not a valid URL.");
                };
                if parsed.scheme() != "https" {
                    return self.deny(StatusCode::BAD_REQUEST, "invalid_request", "relay_url must use https://.");
                }
                Some(r.to_string())
            }
            None => None,
        };

        // 2. Ed25519 signature verification (401 invalid_signature).
        if req.signature_alg.trim() != "ed25519" {
            return self.deny(StatusCode::UNAUTHORIZED, "invalid_signature", "signature_alg must be 'ed25519'.");
        }
        let Ok(sig_vec) = hex::decode(req.signature.trim()) else {
            return self.deny(StatusCode::UNAUTHORIZED, "invalid_signature", "signature must be 128 lowercase hex characters.");
        };
        let Ok(sig_bytes): Result<[u8; 64], _> = sig_vec.try_into() else {
            return self.deny(StatusCode::UNAUTHORIZED, "invalid_signature", "signature must be 64 bytes (128 hex chars).");
        };
        let canonical = match canonical_lease_bytes_from_value(&raw_val) {
            Ok(b) => b,
            Err(e) => return self.deny(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()),
        };
        let sig = Signature::from_bytes(&sig_bytes);
        if verifying_key.verify(&canonical, &sig).is_err() {
            return self.deny(
                StatusCode::UNAUTHORIZED,
                "invalid_signature",
                "Ed25519 signature verification failed.",
            );
        }

        // 3. Clock skew (<= 60 s) and bounded nonce replay cache (>= 120 s) -> 401 replay_detected.
        let (replay_window_s, replay_cache_ttl_s) = {
            let g = self.inner.lock();
            (g.cfg.replay_window_s, g.cfg.replay_cache_ttl_s)
        };
        if (now_utc - ts_parsed).num_seconds().abs() > replay_window_s {
            return self.deny(
                StatusCode::UNAUTHORIZED,
                "replay_detected",
                format!("timestamp_utc skew exceeds {replay_window_s} seconds."),
            );
        }
        {
            let mut g = self.inner.lock();
            let cache_cutoff = now_utc - chrono::Duration::seconds(replay_cache_ttl_s);
            g.replay_cache.retain(|_, seen_at| *seen_at >= cache_cutoff);
            let key = (endpoint_id_hex.clone(), nonce.clone());
            if g.replay_cache.contains_key(&key) {
                return self.deny(
                    StatusCode::UNAUTHORIZED,
                    "replay_detected",
                    "Duplicate (endpoint_id, nonce) detected within replay window.",
                );
            }
            if g.replay_cache.len() >= SEED_GATE_REPLAY_CACHE_MAX_ENTRIES {
                if let Some(oldest_key) = g
                    .replay_cache
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(k, _)| k.clone())
                {
                    g.replay_cache.remove(&oldest_key);
                }
            }
            g.replay_cache.insert(key, now_utc);
        }

        // 3b. Client version gate (426 upgrade_required). Offline maps and LAN/WiFi P2P are never gated.
        {
            let g = self.inner.lock();
            if let Some(ref min_ver) = g.cfg.min_client_version {
                let ok = req
                    .client_version
                    .as_deref()
                    .and_then(|cv| compare_semver(cv, min_ver))
                    .map(|ord| ord != std::cmp::Ordering::Less)
                    .unwrap_or(false);
                if !ok {
                    let latest = g.cfg.latest_client_version.clone();
                    let rel_url = g.cfg.client_release_url.clone();
                    let min_v = min_ver.clone();
                    drop(g);
                    self.counters.leases_denied_total.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .upgrade_required_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::UPGRADE_REQUIRED,
                        json!({
                            "schema": SEED_GATE_SCHEMA,
                            "status": "denied",
                            "granted": false,
                            "reason": "upgrade_required",
                            "min_version": min_v,
                            "latest_version": latest,
                            "release_url": rel_url,
                            "message": format!("Client version >= {min_v} is required for R2 Seed-Gate leases. Offline maps and local P2P remain available."),
                        }),
                    );
                }
            }
        }

        // 4. Metered / mobile / non-default relay exclusion (403 metered_not_allowed).
        if req.network_mode.trim() != "internet_mesh" || req.relay_mode.trim() != "default" {
            return self.deny(
                StatusCode::FORBIDDEN,
                "metered_not_allowed",
                "R2 Seed-Gate leases are restricted to internet_mesh nodes with relay_mode='default'.",
            );
        }

        // 5. Token revocation check (403 token_revoked).
        let invite_tok = req
            .invite_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref tok) = invite_tok {
            let g = self.inner.lock();
            if let Some(ts) = g.tokens.get(tok) {
                if ts.revoked {
                    return self.deny(
                        StatusCode::FORBIDDEN,
                        "token_revoked",
                        "Supplied invite_token has been revoked.",
                    );
                }
            } else if !g.tokens.is_empty() {
                return self.deny(
                    StatusCode::FORBIDDEN,
                    "token_revoked",
                    "Supplied invite_token is not recognized on the active allowlist.",
                );
            }
        }

        // 6. R2 enabled check (503 seed_gate_disabled).
        let (r2_creds, presign_max_s, starter_ttl_s, saturation_threshold, audit_alpn, audit_chunk_count, audit_timeout, require_outboard) = {
            let g = self.inner.lock();
            if !g.cfg.r2_enabled() {
                return self.deny(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "seed_gate_disabled",
                    "R2 Seed-Gate is disabled or has been sunset; use Iroh swarm or archive.org.",
                );
            }
            (
                g.cfg.r2_creds.clone().unwrap(),
                g.cfg.presign_max_expires_s,
                g.cfg.starter_lease_ttl_s,
                g.cfg.saturation_threshold,
                g.cfg.audit_alpn.clone(),
                g.cfg.audit_chunk_count,
                Duration::from_millis(g.cfg.audit_timeout_ms),
                g.cfg.require_outboard,
            )
        };

        // 7. Pack lookup & BLAKE3 root verification (404 pack_not_found).
        let spec = {
            let g = self.inner.lock();
            match g.packs.get(req.requested_filename.trim()) {
                Some(p) if p.blake3_root.eq_ignore_ascii_case(&root_hex) => p.clone(),
                _ => {
                    return self.deny(
                        StatusCode::NOT_FOUND,
                        "pack_not_found",
                        "Requested pack or BLAKE3 root is not present in Seed-Gate manifest.",
                    );
                }
            }
        };

        // 7a. Sibling `.outboard` key preflight (fail-fast before dialing/presigning).
        let validated_outboard_key: Option<String> = match spec
            .outboard_object_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(_) => match validate_pack_outboard_spec(&spec) {
                Ok(key) => Some(key),
                Err(e) => {
                    return self.deny(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_outboard_key",
                        format!("Pack outboard_object_key failed preflight: {e}"),
                    );
                }
            },
            None if require_outboard => {
                return self.deny(
                    StatusCode::PRECONDITION_FAILED,
                    "outboard_missing",
                    "Pack is missing required sibling .outboard object key for 16 KiB Bao WebSeed verification.",
                );
            }
            None => None,
        };

        // 7b. Monthly Cloudflare R2 Class A / Class B hard-cap shutoff (503 r2_ops_budget_exceeded).
        let est_class_b_ops = {
            let mut g = self.inner.lock();
            let rolled = g.ops_budget.rollover_if_needed(now_utc);
            if rolled {
                if let Some(ref p) = g.cfg.ops_state_path {
                    let _ = save_ops_budget_state_atomic(p, &g.ops_budget);
                }
            }
            let est_b = estimate_lease_class_b_ops(
                spec.size_bytes,
                g.cfg.estimate_range_chunk_bytes,
                g.cfg.ops_safety_multiplier,
            );
            let eff_a = g.ops_budget.effective_class_a();
            let eff_b = g.ops_budget.effective_class_b();
            let cap_a = g.cfg.max_class_a_ops_monthly;
            let cap_b = g.cfg.max_class_b_ops_monthly;
            let a_exceeded = cap_a > 0 && eff_a >= cap_a;
            let b_exceeded = cap_b > 0 && eff_b.saturating_add(est_b) > cap_b;
            if a_exceeded || b_exceeded {
                let peers = Self::collect_active_peers(&g, &spec.filename);
                drop(g);
                self.counters.leases_denied_total.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .budget_shutoff_denials_total
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "schema": SEED_GATE_SCHEMA,
                        "status": "error",
                        "granted": false,
                        "reason": "r2_ops_budget_exceeded",
                        "message": "Monthly Cloudflare R2 operations budget reached; R2 Seed-Gate is paused until the next UTC month. Use the Iroh P2P swarm instead.",
                        "resets_at_utc": next_month_reset_utc(now_utc),
                        "class_a_used": eff_a,
                        "class_a_cap": cap_a,
                        "class_b_used": eff_b,
                        "class_b_cap": cap_b,
                        "active_peers": peers,
                    }),
                );
            }
            est_b
        };

        // 7c. Per-peer hourly lease rate limit (429 peer_rate_limited).
        {
            let mut g = self.inner.lock();
            let limit = g.cfg.max_leases_per_peer_hour;
            if limit > 0 {
                let cutoff = now_utc - chrono::Duration::seconds(3600);
                let entries = g
                    .peer_hourly_leases
                    .entry(endpoint_id_hex.clone())
                    .or_default();
                entries.retain(|t| *t >= cutoff);
                if entries.len() >= limit {
                    let retry_after_s = entries
                        .iter()
                        .min()
                        .map(|oldest| ((*oldest + chrono::Duration::seconds(3600)) - now_utc).num_seconds().max(1))
                        .unwrap_or(60);
                    drop(g);
                    self.counters.leases_denied_total.fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        json!({
                            "schema": SEED_GATE_SCHEMA,
                            "status": "denied",
                            "granted": false,
                            "reason": "peer_rate_limited",
                            "retry_after_s": retry_after_s,
                            "message": "Per-peer hourly R2 lease rate limit exceeded; retry with backoff or pull from P2P peers.",
                        }),
                    );
                }
            }
        }

        // 8. Token 30-day rolling quota check (429 quota_exceeded).
        let quota_remaining_opt = if let Some(ref tok) = invite_tok {
            let mut g = self.inner.lock();
            if let Some(ts) = g.tokens.get_mut(tok) {
                let cutoff = now_utc - chrono::Duration::seconds(ROLLING_30D_SECONDS);
                ts.leases.retain(|(t, _)| *t >= cutoff);
                if ts.quota_bytes_30d > 0 {
                    let used: u64 = ts.leases.iter().map(|(_, b)| *b).fold(0u64, u64::saturating_add);
                    if used.saturating_add(spec.size_bytes) > ts.quota_bytes_30d {
                        return self.deny(
                            StatusCode::TOO_MANY_REQUESTS,
                            "quota_exceeded",
                            "Per-token 30-day leased volume cap reached.",
                        );
                    }
                    Some(ts.quota_bytes_30d.saturating_sub(used.saturating_add(spec.size_bytes)))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        // 9. Swarm saturation check before dialing (403 swarm_healthy).
        {
            let g = self.inner.lock();
            let peers = Self::collect_active_peers(&g, &spec.filename);
            if peers.len() >= saturation_threshold {
                return self.build_swarm_healthy_response(&spec, saturation_threshold, &audit_alpn, peers);
            }
        }

        // Resolve dial address (zero-IP by default; test override only when explicitly registered).
        let dial_addr = {
            let g = self.inner.lock();
            if let Some(override_addr) = g.peer_addr_overrides.get(&endpoint_id_typed) {
                override_addr.clone()
            } else {
                let mut ea = EndpointAddr::new(endpoint_id_typed);
                if let Some(ref r) = relay_url_clean {
                    if let Ok(ru) = RelayUrl::from_str(r) {
                        ea = ea.with_relay_url(ru);
                    }
                }
                strip_ip_addrs_only(&ea)
            }
        };

        // 10. 3-stage Proof-of-Seeding state machine.
        enum Action {
            StarterReachability,
            StarterRefresh,
            Audit {
                audit_spec: SeedGatePackSpec,
            },
        }

        let action = {
            let g = self.inner.lock();
            match g.node_states.get(&endpoint_id_hex) {
                None => Action::StarterReachability,
                Some(ns) => {
                    let is_verified = !ns.verified_packs.is_empty();
                    let same_as_starter = ns.starter_pack.as_deref() == Some(spec.filename.as_str());
                    let starter_active = ns
                        .starter_window_expires_at
                        .map(|exp| exp > now_utc)
                        .unwrap_or(false);

                    if !is_verified && same_as_starter && starter_active && ns.starter_refreshes < 1 {
                        Action::StarterRefresh
                    } else {
                        let audit_name = if let Some(ref sp) = ns.starter_pack {
                            if !ns.verified_packs.contains(sp) {
                                sp.clone()
                            } else {
                                // Prefer re-auditing a pack already proven seeded rather than one still downloading.
                                ns.verified_packs
                                    .iter()
                                    .next()
                                    .cloned()
                                    .or_else(|| ns.last_leased_pack.clone())
                                    .unwrap_or_else(|| sp.clone())
                            }
                        } else {
                            ns.verified_packs
                                .iter()
                                .next()
                                .cloned()
                                .or_else(|| ns.last_leased_pack.clone())
                                .unwrap_or_else(|| spec.filename.clone())
                        };
                        if let Some(audit_spec) = g.packs.get(&audit_name).cloned() {
                            Action::Audit { audit_spec }
                        } else {
                            Action::StarterReachability
                        }
                    }
                }
            }
        };

        let (stage, audit_required_next, starter_window_expires_at) = match action {
            Action::StarterReachability => {
                if let Err(e) = self.prober.check_reachable(dial_addr, audit_timeout).await {
                    return self.deny(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "seeder_unreachable",
                        format!("Stage 1 QUIC reachability dial failed: {e}"),
                    );
                }
                let win_exp = now_utc + chrono::Duration::seconds(starter_ttl_s as i64);
                ("starter_lease", true, Some(win_exp))
            }
            Action::StarterRefresh => {
                let win_exp = {
                    let g = self.inner.lock();
                    g.node_states
                        .get(&endpoint_id_hex)
                        .and_then(|ns| ns.starter_window_expires_at)
                };
                ("starter_lease", true, win_exp)
            }
            Action::Audit { audit_spec } => {
                let Ok(root_arr): Result<[u8; 32], _> =
                    hex::decode(audit_spec.blake3_root.trim())
                        .unwrap_or_default()
                        .try_into()
                else {
                    return self.deny(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_manifest",
                        "Manifest BLAKE3 root invalid.",
                    );
                };
                let num_groups = audit_spec
                    .size_bytes
                    .div_ceil(BAO_CHUNK_GROUP_BYTES as u64)
                    .max(1) as usize;
                let mut indices: Vec<usize> = (0..num_groups).collect();
                indices.shuffle(&mut thread_rng());
                indices.truncate(audit_chunk_count.min(num_groups).max(1));

                if let Err(e) = self
                    .prober
                    .audit_bao_chunks(
                        dial_addr,
                        root_arr,
                        audit_spec.size_bytes,
                        indices,
                        audit_timeout,
                    )
                    .await
                {
                    self.counters.audits_failed_total.fetch_add(1, Ordering::Relaxed);
                    // Exclude failing node from verified_seeders_count for the audited pack.
                    self.drop_verified_seeder(&audit_spec.filename, &endpoint_id_hex);
                    return self.deny(
                        StatusCode::FORBIDDEN,
                        "seeder_audit_failed",
                        format!("Stage 2 Proof-of-Seeding audit failed: {e}"),
                    );
                }
                self.counters.audits_passed_total.fetch_add(1, Ordering::Relaxed);
                self.record_verified_seeder(
                    &audit_spec.filename,
                    &endpoint_id_hex,
                    relay_url_clean.clone(),
                    now_utc,
                );

                // Re-check saturation on requested pack after updating verified seeders.
                let g = self.inner.lock();
                let peers = Self::collect_active_peers(&g, &spec.filename);
                if peers.len() >= saturation_threshold {
                    drop(g);
                    return self.build_swarm_healthy_response(&spec, saturation_threshold, &audit_alpn, peers);
                }
                ("verified_seeder", false, None)
            }
        };

        // 11. Generate pure local SigV4 presigned GET URL (X-Amz-Expires <= 900).
        let target_key = spec
            .object_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&spec.filename);
        let presigned = match presign_r2_get_key(&r2_creds, target_key, presign_max_s, now_utc) {
            Ok(p) => p,
            Err(e) => {
                return self.deny(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "presign_error",
                    format!("Failed to generate SigV4 presigned URL: {e}"),
                );
            }
        };
        let outboard_presigned = match validated_outboard_key.as_deref() {
            Some(ok) => match presign_r2_get_key(&r2_creds, ok, presign_max_s, now_utc) {
                Ok(p) => Some(p),
                Err(e) => {
                    return self.deny(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_outboard_key",
                        format!("Failed to presign sibling .outboard object key: {e}"),
                    );
                }
            },
            None => None,
        };

        let mut lease_rand = [0u8; 10];
        thread_rng().fill_bytes(&mut lease_rand);
        let lease_id = format!("sg_{}", hex::encode(lease_rand));

        let verified_count_now = {
            let mut g = self.inner.lock();
            g.leases.push(LeaseRecord {
                filename: spec.filename.clone(),
                size_bytes: spec.size_bytes,
                granted_at: now_utc,
                expires_at: presigned.expires_at_utc,
            });
            let ns = g
                .node_states
                .entry(endpoint_id_hex.clone())
                .or_insert_with(|| NodeLeaseState {
                    starter_pack: None,
                    starter_window_expires_at: None,
                    starter_refreshes: 0,
                    verified_packs: HashSet::new(),
                    last_leased_pack: None,
                    relay_url: relay_url_clean.clone(),
                });
            if stage == "starter_lease" {
                if ns.starter_pack.as_deref() == Some(spec.filename.as_str()) {
                    ns.starter_refreshes += 1;
                } else {
                    ns.starter_pack = Some(spec.filename.clone());
                    ns.starter_window_expires_at = starter_window_expires_at;
                    ns.starter_refreshes = 0;
                }
            }
            ns.last_leased_pack = Some(spec.filename.clone());
            ns.relay_url = relay_url_clean;

            if let Some(ref tok) = invite_tok {
                if let Some(ts) = g.tokens.get_mut(tok) {
                    ts.leases.push((now_utc, spec.size_bytes));
                }
            }

            g.ops_budget.rollover_if_needed(now_utc);
            g.ops_budget.local_class_b_ops = g
                .ops_budget
                .local_class_b_ops
                .saturating_add(est_class_b_ops);
            if let Some(ref p) = g.cfg.ops_state_path {
                if let Err(err) = save_ops_budget_state_atomic(p, &g.ops_budget) {
                    tracing::warn!("Failed persisting R2 ops budget state: {err}");
                }
            }
            g.peer_hourly_leases
                .entry(endpoint_id_hex.clone())
                .or_default()
                .push(now_utc);

            g.verified_seeders
                .get(&spec.filename)
                .map(|m| m.len())
                .unwrap_or(0)
        };

        self.counters.leases_granted_total.fetch_add(1, Ordering::Relaxed);
        self.counters
            .bytes_leased_total
            .fetch_add(spec.size_bytes, Ordering::Relaxed);

        let mut resp = json!({
            "schema": SEED_GATE_SCHEMA,
            "status": "granted",
            "stage": stage,
            "lease_id": lease_id,
            "endpoint_id": endpoint_id_hex,
            "requested_filename": spec.filename,
            "requested_blake3_root": spec.blake3_root,
            "size_bytes": spec.size_bytes,
            "presigned_url": presigned.url,
            "http_method": presigned.http_method,
            "expires_in_seconds": presigned.expires_in_seconds,
            "expires_at_utc": presigned.expires_at_utc.to_rfc3339(),
            "audit_required_before_next_pack": audit_required_next,
            "verified_seeders_count": verified_count_now,
            "saturation_threshold": saturation_threshold,
        });
        if let Some(ref ob_p) = outboard_presigned {
            resp["outboard_presigned_url"] = json!(ob_p.url);
            resp["outboard_object_key"] = json!(ob_p.object_key);
        }
        if let Some(win_exp) = starter_window_expires_at {
            resp["starter_window_expires_at_utc"] = json!(win_exp.to_rfc3339());
        }
        if let Some(rem) = quota_remaining_opt {
            resp["quota_remaining_bytes_30d"] = json!(rem);
        }
        (StatusCode::OK, resp)
    }
}

/// Entry inside an `archive.org` release wave manifest (`< 70 GB` per wave).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveWaveEntry {
    pub filename: String,
    pub idx_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outboard_filename: Option<String>,
    pub blake3_root: String,
    pub size_bytes: u64,
    pub idx_size_bytes: u64,
    #[serde(default)]
    pub outboard_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveWave {
    pub wave_id: String,
    pub entries: Vec<ArchiveWaveEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveValidationReport {
    pub valid: bool,
    pub wave_count: usize,
    pub max_wave_bytes: u64,
    pub errors: Vec<String>,
}

/// Validates that every `archive.org` wave item is strictly `< 70 GB`, pairs `.zim` + `.zim.idx` +
/// exact 16 KiB Bao sibling `.outboard`, and carries a valid 64-hex `BLAKE3` root.
pub fn validate_archive_waves(waves: &[ArchiveWave]) -> WaveValidationReport {
    let mut errors = Vec::new();
    let mut max_wave_bytes = 0u64;

    if waves.is_empty() {
        errors.push("wave manifest must contain at least one wave".to_string());
    }

    for wave in waves {
        if wave.entries.is_empty() {
            errors.push(format!("wave '{}' has no entries", wave.wave_id));
            continue;
        }
        let mut total = 0u64;
        for entry in &wave.entries {
            if !is_safe_filename(&entry.filename) {
                errors.push(format!("wave '{}': unsafe filename '{}'", wave.wave_id, entry.filename));
            }
            if entry.size_bytes == 0 {
                errors.push(format!("wave '{}': '{}' has zero size", wave.wave_id, entry.filename));
            }
            let expected_idx = format!("{}.idx", entry.filename);
            match entry.idx_filename.as_deref() {
                Some(idx) if idx == expected_idx && entry.idx_size_bytes > 0 => {}
                _ => {
                    errors.push(format!(
                        "wave '{}': '{}' missing paired non-empty '{}'",
                        wave.wave_id, entry.filename, expected_idx
                    ));
                }
            }
            let expected_ob_name = format!("{}.outboard", entry.filename);
            let expected_ob_size = expected_bao_outboard_size(entry.size_bytes);
            match entry.outboard_filename.as_deref() {
                Some(ob) if ob == expected_ob_name => {
                    if let Err(err) = validate_outboard_size(entry.size_bytes, entry.outboard_size_bytes) {
                        errors.push(format!(
                            "wave '{}': '{}' invalid sibling '{}': {}",
                            wave.wave_id, entry.filename, expected_ob_name, err
                        ));
                    }
                }
                _ => {
                    errors.push(format!(
                        "wave '{}': '{}' missing paired sibling '{}' (expected {} bytes)",
                        wave.wave_id, entry.filename, expected_ob_name, expected_ob_size
                    ));
                }
            }
            if entry.blake3_root.len() != 64 || hex::decode(&entry.blake3_root).is_err() {
                errors.push(format!(
                    "wave '{}': '{}' has invalid 64-hex BLAKE3 root",
                    wave.wave_id, entry.filename
                ));
            }
            total = total
                .saturating_add(entry.size_bytes)
                .saturating_add(entry.idx_size_bytes)
                .saturating_add(entry.outboard_size_bytes);
        }
        if total > max_wave_bytes {
            max_wave_bytes = total;
        }
        if total >= ARCHIVE_WAVE_MAX_BYTES {
            errors.push(format!(
                "wave '{}' total {} bytes exceeds strict < {} byte limit",
                wave.wave_id, total, ARCHIVE_WAVE_MAX_BYTES
            ));
        }
    }

    WaveValidationReport {
        valid: errors.is_empty(),
        wave_count: waves.len(),
        max_wave_bytes,
        errors,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SunsetReadinessInput {
    pub total_flagship_packs: usize,
    pub archive_org_ready_packs: usize,
    pub all_waves_under_70gb: bool,
    pub packs_at_saturation: usize,
    pub consecutive_zero_r2_lease_days: u32,
    pub required_soak_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SunsetReadinessReport {
    pub ready: bool,
    pub blocking_checks: Vec<String>,
}

/// Evaluates whether Phase SG-4 R2 Seed-Gate sunset conditions are satisfied.
pub fn evaluate_sunset_readiness(input: &SunsetReadinessInput) -> SunsetReadinessReport {
    let mut blocking = Vec::new();
    let req_soak = input.required_soak_days.max(SUNSET_REQUIRED_SOAK_DAYS);
    if input.total_flagship_packs == 0 {
        blocking.push("no flagship packs registered".to_string());
    }
    if input.archive_org_ready_packs < input.total_flagship_packs {
        blocking.push(format!(
            "archive.org coverage incomplete ({}/{})",
            input.archive_org_ready_packs, input.total_flagship_packs
        ));
    }
    if !input.all_waves_under_70gb {
        blocking.push("one or more archive.org waves are not strictly < 70 GB".to_string());
    }
    if input.packs_at_saturation < input.total_flagship_packs {
        blocking.push(format!(
            "verified seeder saturation incomplete ({}/{})",
            input.packs_at_saturation, input.total_flagship_packs
        ));
    }
    if input.consecutive_zero_r2_lease_days < req_soak {
        blocking.push(format!(
            "zero-R2-lease soak window incomplete ({}/{} days)",
            input.consecutive_zero_r2_lease_days, req_soak
        ));
    }
    SunsetReadinessReport {
        ready: blocking.is_empty(),
        blocking_checks: blocking,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blob_store::BlobStore,
        policy::{PolicyConfig, PolicyEngine},
        router::RouterConfig,
        ticket::{
            sign_bootstrap_catalog, verify_bootstrap_catalog, BootstrapCatalogPayload,
            BootstrapEntry, BootstrapPeer, NodeIdentity, OpenMapZimTicket,
        },
    };
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    fn sample_creds() -> R2Credentials {
        R2Credentials {
            account_id: "00112233445566778899aabbccddeeff".to_string(),
            access_key_id: "EXAMPLEKEYID00000001".to_string(),
            secret_access_key: "EXAMPLESECRETKEY000000000000000000000001".to_string(),
            bucket: DEFAULT_R2_BUCKET.to_string(),
            prefix: DEFAULT_R2_PREFIX.to_string(),
        }
    }

    fn make_signed_request(
        id: &NodeIdentity,
        filename: &str,
        root_hex: &str,
        nonce: &str,
        ts: DateTime<Utc>,
        network_mode: &str,
        relay_mode: &str,
        invite_token: Option<&str>,
    ) -> SeedGateLeaseRequest {
        let mut req = SeedGateLeaseRequest {
            endpoint_id: id.node_id.clone(),
            timestamp_utc: ts.to_rfc3339(),
            nonce: nonce.to_string(),
            network_mode: network_mode.to_string(),
            relay_mode: relay_mode.to_string(),
            requested_filename: filename.to_string(),
            requested_blake3_root: root_hex.to_string(),
            invite_token: invite_token.map(str::to_string),
            relay_url: Some("https://relay.example.org".to_string()),
            client_version: None,
            signature_alg: String::new(),
            signature: String::new(),
        };
        sign_lease_request(&id.secret_key, &mut req).unwrap();
        req
    }

    struct MockProber {
        reachable: AtomicBool,
        audit_ok: AtomicBool,
    }

    impl SeederProber for MockProber {
        fn check_reachable<'a>(
            &'a self,
            _endpoint_addr: EndpointAddr,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            let ok = self.reachable.load(Ordering::Relaxed);
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    bail!("mock peer unreachable")
                }
            })
        }

        fn audit_bao_chunks<'a>(
            &'a self,
            _endpoint_addr: EndpointAddr,
            _root: [u8; 32],
            _total_size: u64,
            _chunk_groups: Vec<usize>,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            let ok = self.audit_ok.load(Ordering::Relaxed);
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    bail!("mock audit failed")
                }
            })
        }
    }

    fn test_engine(prober: Arc<dyn SeederProber>) -> SeedGateEngine {
        let cfg = SeedGateConfig {
            r2_creds: Some(sample_creds()),
            ..Default::default()
        };
        let eng = SeedGateEngine::new(cfg, prober);
        eng.register_pack(SeedGatePackSpec {
            filename: "nosignal_terrain_alpha_2026-12.zim".to_string(),
            blake3_root: "aa".repeat(32),
            size_bytes: 32_768,
            archive_org_available: true,
            object_key: None,
            outboard_object_key: None,
        });
        eng.register_pack(SeedGatePackSpec {
            filename: "nosignal_terrain_beta_2026-12.zim".to_string(),
            blake3_root: "bb".repeat(32),
            size_bytes: 65_536,
            archive_org_available: true,
            object_key: None,
            outboard_object_key: None,
        });
        eng
    }

    #[test]
    fn sg01_sigv4_presigning_and_ttl_clamp() {
        let creds = sample_creds();
        let now = DateTime::parse_from_rfc3339("2026-12-18T19:30:00Z")
            .unwrap()
            .with_timezone(&Utc);

        for (req_ttl, exp_ttl) in [(300u64, 300u64), (900, 900), (7200, 900), (0, 1)] {
            let p = presign_r2_get(&creds, "nosignal_terrain_alpha_2026-12.zim", req_ttl, now).unwrap();
            assert_eq!(p.http_method, "GET");
            assert_eq!(p.expires_in_seconds, exp_ttl);
            let parsed = Url::parse(&p.url).unwrap();
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(
                parsed.host_str(),
                Some("00112233445566778899aabbccddeeff.r2.cloudflarestorage.com")
            );
            assert!(parsed
                .path()
                .starts_with("/nosignalmesh-seed/packs/maps/terrain/2026-12/"));
            let qp: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(qp.get("X-Amz-Algorithm").map(String::as_str), Some("AWS4-HMAC-SHA256"));
            assert_eq!(qp.get("X-Amz-Expires").map(String::as_str), Some(exp_ttl.to_string().as_str()));
            assert!(qp.get("X-Amz-Credential").unwrap().contains("/20261218/auto/s3/aws4_request"));
            assert_eq!(qp.get("X-Amz-Signature").unwrap().len(), 64);
        }

        // Unsafe filenames must fail.
        assert!(presign_r2_get(&creds, "../secret.zim", 300, now).is_err());
        assert!(presign_r2_get(&creds, "sub/pack.zim", 300, now).is_err());
    }

    #[tokio::test]
    async fn sg02_ed25519_verification_and_invalid_signature_rejection() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let other = NodeIdentity::load_or_create(dir.path(), "other_key.json").unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        let now = Utc::now();

        let valid = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_valid_0001_abcd",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&valid).unwrap(), now).await;
        assert_eq!(st, StatusCode::OK, "body={val}");

        // Tampered filename -> 401 invalid_signature.
        let mut tampered = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_tamp_0002_abcd",
            now,
            "internet_mesh",
            "default",
            None,
        );
        tampered.requested_filename = "nosignal_terrain_beta_2026-12.zim".to_string();
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&tampered).unwrap(), now).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(val["reason"], "invalid_signature");

        // Wrong signing key -> 401 invalid_signature.
        let mut wrong_key = make_signed_request(
            &other,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_wkey_0003_abcd",
            now,
            "internet_mesh",
            "default",
            None,
        );
        wrong_key.endpoint_id = id.node_id.clone();
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&wrong_key).unwrap(), now).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(val["reason"], "invalid_signature");

        // Unsupported signature_alg -> 401 invalid_signature.
        let mut alg_none = valid.clone();
        alg_none.signature_alg = "none".to_string();
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&alg_none).unwrap(), now).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(val["reason"], "invalid_signature");
    }

    #[tokio::test]
    async fn sg03_nonce_replay_and_clock_skew_rejection() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        let now = Utc::now();

        let req = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_replay_0001_xyz",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let raw = serde_json::to_string(&req).unwrap();
        let (st1, _) = eng.evaluate_lease(&raw, now).await;
        assert_eq!(st1, StatusCode::OK);
        let (st2, val2) = eng.evaluate_lease(&raw, now + chrono::Duration::seconds(30)).await;
        assert_eq!(st2, StatusCode::UNAUTHORIZED);
        assert_eq!(val2["reason"], "replay_detected");

        // Clock skew -90 s and +90 s -> 401 replay_detected.
        for offset_s in [-90i64, 90i64] {
            let skewed = make_signed_request(
                &id,
                "nosignal_terrain_alpha_2026-12.zim",
                &"aa".repeat(32),
                &format!("nonce_skew_{}_{}", offset_s.abs(), "abcdef12"),
                now + chrono::Duration::seconds(offset_s),
                "internet_mesh",
                "default",
                None,
            );
            let (st, val) = eng.evaluate_lease(&serde_json::to_string(&skewed).unwrap(), now).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED);
            assert_eq!(val["reason"], "replay_detected");
        }
    }

    #[tokio::test]
    async fn sg04_starter_lease_single_pack_and_offline_503() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let prober = Arc::new(MockProber {
            reachable: AtomicBool::new(false),
            audit_ok: AtomicBool::new(false),
        });
        let eng = test_engine(prober.clone());
        let now = Utc::now();

        let r1 = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg04_0001_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r1).unwrap(), now).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(val["reason"], "seeder_unreachable");

        // Bring node online -> Starter Lease granted for pack A.
        prober.reachable.store(true, Ordering::Relaxed);
        let r2 = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg04_0002_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r2).unwrap(), now).await;
        assert_eq!(st, StatusCode::OK, "body={val}");
        assert_eq!(val["stage"], "starter_lease");
        assert_eq!(val["audit_required_before_next_pack"], true);
        assert!(val["expires_in_seconds"].as_u64().unwrap() <= 900);
        assert!(val["starter_window_expires_at_utc"].as_str().is_some());

        // Immediately requesting pack B triggers Stage 2 audit (fails because audit_ok == false).
        let r3 = make_signed_request(
            &id,
            "nosignal_terrain_beta_2026-12.zim",
            &"bb".repeat(32),
            "nonce_sg04_0003_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r3).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(val["reason"], "seeder_audit_failed");
        assert!(val.get("presigned_url").is_none());
    }

    #[tokio::test]
    async fn sg05_sg06_live_loopback_bao_audit_and_four_fault_subcases() {
        let dir = TempDir::new().unwrap();
        let coord_id = NodeIdentity::load_or_create(dir.path(), "coord_key.json").unwrap();
        let peer_id = NodeIdentity::load_or_create(dir.path(), "peer_key.json").unwrap();

        let coord_store = BlobStore::open(dir.path().join("coord_blobs")).unwrap();
        let coord_pol = PolicyEngine::open(dir.path().join("coord_pol"), PolicyConfig::default()).unwrap();
        let coord_router = MeshRouter::spawn(
            coord_id.secret_key.clone(),
            coord_store,
            coord_pol,
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let peer_store = BlobStore::open(dir.path().join("peer_blobs")).unwrap();
        let peer_pol = PolicyEngine::open(dir.path().join("peer_pol"), PolicyConfig::default()).unwrap();
        let peer_router = MeshRouter::spawn(
            peer_id.secret_key.clone(),
            peer_store.clone(),
            peer_pol.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let payload_a = vec![0x5Au8; 64 * 1024]; // 4 x 16 KiB groups
        let root_a = peer_router.import_blob(&payload_a).await.unwrap();
        let root_a_hex = hex::encode(root_a);

        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                audit_chunk_count: 3,
                audit_timeout_ms: 4_500,
                ..Default::default()
            },
            Arc::new(IrohSeederProber::new(coord_router.clone())),
        );
        eng.register_pack(SeedGatePackSpec {
            filename: "pack_a.zim".to_string(),
            blake3_root: root_a_hex.clone(),
            size_bytes: payload_a.len() as u64,
            archive_org_available: true,
            object_key: None,
            outboard_object_key: None,
        });
        eng.register_pack(SeedGatePackSpec {
            filename: "pack_b.zim".to_string(),
            blake3_root: "cc".repeat(32),
            size_bytes: 32_768,
            archive_org_available: true,
            object_key: None,
            outboard_object_key: None,
        });
        eng.register_peer_dial_addr(peer_router.addr());

        let now = Utc::now();
        // Starter lease pack A (live QUIC reachability dial succeeds).
        let r1 = make_signed_request(&peer_id, "pack_a.zim", &root_a_hex, "nonce_sg05_0001_aaaa", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r1).unwrap(), now).await;
        assert_eq!(st, StatusCode::OK, "starter={val}");
        assert_eq!(val["stage"], "starter_lease");

        // SG-05: Pack B request triggers live /nosignalmesh/bao-range/1 audit -> passes!
        let r2 = make_signed_request(&peer_id, "pack_b.zim", &"cc".repeat(32), "nonce_sg05_0002_aaaa", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r2).unwrap(), now).await;
        assert_eq!(st, StatusCode::OK, "sg05={val}");
        assert_eq!(val["stage"], "verified_seeder");
        assert_eq!(val["verified_seeders_count"], 0); // pack_b has 0, pack_a now has 1
        assert_eq!(eng.status(now).packs[0].verified_seeders_count, 1);

        // SG-06(c): Corrupted chunk on disk -> 403 seeder_audit_failed.
        let paths = peer_store.blob_paths(&root_a);
        let mut raw_data = std::fs::read(&paths.data_path).unwrap();
        let orig_data = raw_data.clone();
        for g in 0..4 {
            raw_data[g * BAO_CHUNK_GROUP_BYTES + 10] ^= 0xFF;
        }
        std::fs::write(&paths.data_path, &raw_data).unwrap();
        let r3 = make_signed_request(&peer_id, "pack_b.zim", &"cc".repeat(32), "nonce_sg06_corrupt_1", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r3).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "corrupt={val}");
        assert_eq!(val["reason"], "seeder_audit_failed");
        assert_eq!(eng.status(now).packs[0].verified_seeders_count, 0);
        std::fs::write(&paths.data_path, &orig_data).unwrap();

        // SG-06(b): Deleted blob -> 403 seeder_audit_failed.
        std::fs::remove_file(&paths.bitfield_path).unwrap();
        let r4 = make_signed_request(&peer_id, "pack_b.zim", &"cc".repeat(32), "nonce_sg06_missing_1", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r4).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "missing={val}");
        assert_eq!(val["reason"], "seeder_audit_failed");

        // SG-06(d): Zero-upload / quota-exhausted refusal -> 403 seeder_audit_failed.
        let peer_store_d = BlobStore::open(dir.path().join("peer_d_blobs")).unwrap();
        let peer_pol_d = PolicyEngine::open(
            dir.path().join("peer_d_pol"),
            PolicyConfig {
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        let peer_id_d = NodeIdentity::load_or_create(dir.path(), "peer_d_key.json").unwrap();
        let peer_router_d = MeshRouter::spawn(
            peer_id_d.secret_key.clone(),
            peer_store_d,
            peer_pol_d.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        // Force daily upload quota exhaustion by filling the 1 MiB cap with two valid chunks.
        peer_pol_d
            .update_quotas(crate::policy::QuotasUpdate {
                daily_upload_limit_mib: Some(1),
                daily_download_limit_mib: None,
                monthly_upload_limit_gib: None,
                monthly_download_limit_gib: None,
                reset_daily_counters: Some(true),
                reset_monthly_counters: Some(false),
            })
            .unwrap();
        peer_pol_d
            .check_and_record_transfer("sim", None, "wan", true, 1024 * 1024, None)
            .unwrap();
        let _ = peer_router_d.import_blob(&payload_a).await.unwrap();
        eng.register_peer_dial_addr(peer_router_d.addr());
        let rd1 = make_signed_request(&peer_id_d, "pack_a.zim", &root_a_hex, "nonce_sg06_zero_cap1", now, "internet_mesh", "default", None);
        let _ = eng.evaluate_lease(&serde_json::to_string(&rd1).unwrap(), now).await;
        let rd2 = make_signed_request(&peer_id_d, "pack_b.zim", &"cc".repeat(32), "nonce_sg06_zero_cap2", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&rd2).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "zero_cap={val}");
        assert_eq!(val["reason"], "seeder_audit_failed");

        // SG-06(a): Stopped node -> 403 seeder_audit_failed.
        peer_router.shutdown().await.unwrap();
        let r5 = make_signed_request(&peer_id, "pack_b.zim", &"cc".repeat(32), "nonce_sg06_stopped_1", now, "internet_mesh", "default", None);
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&r5).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "stopped={val}");
        assert_eq!(val["reason"], "seeder_audit_failed");

        peer_router_d.shutdown().await.unwrap();
        coord_router.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn sg07_swarm_saturation_cutoff_and_reopen_on_drop() {
        let dir = TempDir::new().unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        let now = Utc::now();
        let mut peer_ids = Vec::new();
        for i in 0..10 {
            let pid = NodeIdentity::load_or_create(dir.path(), &format!("seeder_{i}.json")).unwrap();
            eng.record_verified_seeder(
                "nosignal_terrain_alpha_2026-12.zim",
                &pid.node_id,
                Some("https://relay.example.org".to_string()),
                now,
            );
            peer_ids.push(pid);
        }

        let st_resp = eng.status(now);
        assert!(st_resp.packs[0].swarm_healthy);
        assert_eq!(st_resp.packs[0].verified_seeders_count, 10);

        let eleventh = NodeIdentity::load_or_create(dir.path(), "seeder_11.json").unwrap();
        let req = make_signed_request(
            &eleventh,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg07_eleventh1",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng.evaluate_lease(&serde_json::to_string(&req).unwrap(), now).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(val["reason"], "swarm_healthy");
        assert_eq!(val["verified_seeders_count"], 10);
        assert_eq!(val["saturation_threshold"], 10);
        assert_eq!(val["active_peers"].as_array().unwrap().len(), 10);
        let peers_json = val["active_peers"].to_string();
        assert!(!peers_json.contains("r2.cloudflarestorage.com"));
        assert!(!peers_json.contains("X-Amz-Signature"));

        // Dropping one verified seeder below threshold reopens the gate.
        eng.drop_verified_seeder("nosignal_terrain_alpha_2026-12.zim", &peer_ids[0].node_id);
        assert!(!eng.status(now).packs[0].swarm_healthy);
        let req_reopen = make_signed_request(
            &eleventh,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg07_reopen_01",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st2, val2) = eng.evaluate_lease(&serde_json::to_string(&req_reopen).unwrap(), now).await;
        assert_eq!(st2, StatusCode::OK, "reopen={val2}");
    }

    #[tokio::test]
    async fn sg09_metered_and_non_default_relay_excluded() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        let now = Utc::now();

        for (i, (net, rel)) in [
            ("metered", "default"),
            ("lan_mdns", "default"),
            ("airgapped", "disabled"),
            ("internet_mesh", "disabled"),
        ]
        .iter()
        .enumerate()
        {
            let req = make_signed_request(
                &id,
                "nosignal_terrain_alpha_2026-12.zim",
                &"aa".repeat(32),
                &format!("nonce_sg09_{i}_abcdef"),
                now,
                net,
                rel,
                None,
            );
            let (st, val) = eng.evaluate_lease(&serde_json::to_string(&req).unwrap(), now).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{net}/{rel}: {val}");
            assert_eq!(val["reason"], "metered_not_allowed");
            assert!(val.get("presigned_url").is_none());
        }
    }

    #[tokio::test]
    async fn sg10_token_revocation_and_30d_quota_cap() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        eng.register_token("tok_small", 40_000);
        eng.register_token("tok_revoked", 1_000_000);
        eng.revoke_token("tok_revoked");
        let now = Utc::now();

        // First lease (32,768 <= 40,000) succeeds.
        let r1 = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg10_0001_aaaa",
            now,
            "internet_mesh",
            "default",
            Some("tok_small"),
        );
        let (st1, _) = eng.evaluate_lease(&serde_json::to_string(&r1).unwrap(), now).await;
        assert_eq!(st1, StatusCode::OK);

        // Second lease exceeds 40,000 byte 30-day rolling cap -> 429 quota_exceeded.
        let r2 = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg10_0002_aaaa",
            now,
            "internet_mesh",
            "default",
            Some("tok_small"),
        );
        let (st2, val2) = eng.evaluate_lease(&serde_json::to_string(&r2).unwrap(), now).await;
        assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(val2["reason"], "quota_exceeded");

        // Revoked token -> 403 token_revoked.
        let r3 = make_signed_request(
            &id,
            "nosignal_terrain_alpha_2026-12.zim",
            &"aa".repeat(32),
            "nonce_sg10_0003_aaaa",
            now,
            "internet_mesh",
            "default",
            Some("tok_revoked"),
        );
        let (st3, val3) = eng.evaluate_lease(&serde_json::to_string(&r3).unwrap(), now).await;
        assert_eq!(st3, StatusCode::FORBIDDEN);
        assert_eq!(val3["reason"], "token_revoked");
    }

    #[test]
    fn sg11_zero_r2_leak_in_bootstrap_and_status() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let eng = test_engine(Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        }));
        let status_json = serde_json::to_string(&eng.status(Utc::now())).unwrap();
        for forbidden in ["r2.cloudflarestorage.com", "X-Amz-Signature", "X-Amz-Expires", "EXAMPLESECRETKEY"] {
            assert!(!status_json.contains(forbidden), "status leaked {forbidden}");
        }

        let ticket = OpenMapZimTicket {
            endpoint_id: id.node_id.clone(),
            blake3_root: "aa".repeat(32),
            size_bytes: 32_768,
            filename: Some("nosignal_terrain_alpha_2026-12.zim".to_string()),
            relay_url: Some("https://relay.example.org".to_string()),
            alpn: Some("/nosignalmesh/bao-range/1".to_string()),
        };
        let uri = ticket.to_uri().unwrap();
        let cat = sign_bootstrap_catalog(
            &id.secret_key,
            BootstrapCatalogPayload {
                schema: "openmapzim.bootstrap.v1".to_string(),
                generated_at: Utc::now().to_rfc3339(),
                signer_endpoint_id: id.node_id.clone(),
                site_name: "edge".to_string(),
                relay_url: Some("https://relay.example.org".to_string()),
                alpn: "/nosignalmesh/bao-range/1".to_string(),
                bootstrap_peers: vec![BootstrapPeer {
                    endpoint_id: id.node_id.clone(),
                    short_id: id.short_id.clone(),
                    site_name: "edge".to_string(),
                    relay_url: Some("https://relay.example.org".to_string()),
                    alpn: "/nosignalmesh/bao-range/1".to_string(),
                    endpoint_addr: ticket.to_zero_ip_endpoint_addr().unwrap(),
                }],
                tickets: vec![uri.clone()],
                entries: vec![BootstrapEntry {
                    filename: "nosignal_terrain_alpha_2026-12.zim".to_string(),
                    blake3_root: "aa".repeat(32),
                    size_bytes: 32_768,
                    endpoint_id: id.node_id,
                    ticket: uri,
                    ..Default::default()
                }],
                catalog_seq: None,
                expires_at: None,
            },
        )
        .unwrap();
        verify_bootstrap_catalog(&cat).unwrap();
        let cat_json = serde_json::to_string(&cat).unwrap();
        for forbidden in ["r2.cloudflarestorage.com", "X-Amz-Signature", "X-Amz-Expires", "nosignalmesh-seed"] {
            assert!(!cat_json.contains(forbidden), "bootstrap leaked {forbidden}");
        }
    }

    #[test]
    fn sg12_archive_wave_validator_and_sunset_readiness() {
        let valid_size = 40_000_000_000u64;
        let valid_waves = vec![ArchiveWave {
            wave_id: "wave-01".to_string(),
            entries: vec![ArchiveWaveEntry {
                filename: "nosignal_terrain_alpha_2026-12.zim".to_string(),
                idx_filename: Some("nosignal_terrain_alpha_2026-12.zim.idx".to_string()),
                outboard_filename: Some("nosignal_terrain_alpha_2026-12.zim.outboard".to_string()),
                blake3_root: "aa".repeat(32),
                size_bytes: valid_size,
                idx_size_bytes: 50_000_000,
                outboard_size_bytes: expected_bao_outboard_size(valid_size),
            }],
        }];
        let rep = validate_archive_waves(&valid_waves);
        assert!(rep.valid, "errors={:?}", rep.errors);

        let oversized_size = 70_000_000_000u64;
        let oversized_waves = vec![ArchiveWave {
            wave_id: "wave-big".to_string(),
            entries: vec![ArchiveWaveEntry {
                filename: "nosignal_terrain_big_2026-12.zim".to_string(),
                idx_filename: Some("nosignal_terrain_big_2026-12.zim.idx".to_string()),
                outboard_filename: Some("nosignal_terrain_big_2026-12.zim.outboard".to_string()),
                blake3_root: "bb".repeat(32),
                size_bytes: oversized_size,
                idx_size_bytes: 1_024,
                outboard_size_bytes: expected_bao_outboard_size(oversized_size),
            }],
        }];
        assert!(!validate_archive_waves(&oversized_waves).valid);

        let ready = evaluate_sunset_readiness(&SunsetReadinessInput {
            total_flagship_packs: 4,
            archive_org_ready_packs: 4,
            all_waves_under_70gb: true,
            packs_at_saturation: 4,
            consecutive_zero_r2_lease_days: 14,
            required_soak_days: 14,
        });
        assert!(ready.ready);

        let not_ready = evaluate_sunset_readiness(&SunsetReadinessInput {
            total_flagship_packs: 4,
            archive_org_ready_packs: 3,
            all_waves_under_70gb: true,
            packs_at_saturation: 2,
            consecutive_zero_r2_lease_days: 5,
            required_soak_days: 14,
        });
        assert!(!not_ready.ready);
        assert!(not_ready.blocking_checks.len() >= 3);
    }

    #[tokio::test]
    async fn up10_seed_gate_multi_prefix_object_keys_and_outboard_presign() {
        let dir = TempDir::new().unwrap();
        let peer_id = NodeIdentity::load_or_create(dir.path(), "peer_up10.json").unwrap();
        let prober = Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        });
        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                ..Default::default()
            },
            prober,
        );
        eng.register_pack(SeedGatePackSpec {
            filename: "nosignal_marine_bathy_us_se_fl_keys_2026-12.zim".to_string(),
            blake3_root: "dd".repeat(32),
            size_bytes: 65_536,
            archive_org_available: true,
            object_key: Some(
                "packs/maps/marine/2026-12/nosignal_marine_bathy_us_se_fl_keys_2026-12.zim"
                    .to_string(),
            ),
            outboard_object_key: Some(
                "packs/maps/marine/2026-12/nosignal_marine_bathy_us_se_fl_keys_2026-12.zim.outboard"
                    .to_string(),
            ),
        });

        let now = Utc::now();
        let req = make_signed_request(
            &peer_id,
            "nosignal_marine_bathy_us_se_fl_keys_2026-12.zim",
            &"dd".repeat(32),
            "nonce_up10_0001_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st, val) = eng
            .evaluate_lease(&serde_json::to_string(&req).unwrap(), now)
            .await;
        assert_eq!(st, StatusCode::OK, "unexpected response: {val}");
        let presigned_url = val["presigned_url"].as_str().unwrap();
        assert!(presigned_url.contains("/packs/maps/marine/2026-12/nosignal_marine_bathy_us_se_fl_keys_2026-12.zim?"));
        let ob_url = val["outboard_presigned_url"].as_str().unwrap();
        assert!(ob_url.contains(".zim.outboard?"));

        // Path traversal in multi-prefix key must still fail.
        assert!(presign_r2_get_key(&sample_creds(), "packs/../secret.zim", 300, now).is_err());
        assert!(presign_r2_get_key(&sample_creds(), "/leading/slash.zim", 300, now).is_err());
    }

    #[tokio::test]
    async fn r2_budget_class_a_and_b_shutoff_persistence_and_rollover() {
        let dir = TempDir::new().unwrap();
        let state_path = dir.path().join("r2_ops_budget.json");
        let peer_a = NodeIdentity::load_or_create(dir.path(), "peer_ba.json").unwrap();
        let peer_b = NodeIdentity::load_or_create(dir.path(), "peer_bb.json").unwrap();
        let prober = Arc::new(MockProber {
            reachable: AtomicBool::new(true),
            audit_ok: AtomicBool::new(true),
        });
        let pack = SeedGatePackSpec {
            filename: "budget_test.zim".to_string(),
            blake3_root: "aa".repeat(32),
            size_bytes: 32 * 1024 * 1024, // 1 range + 1 head = 2 * 1.25 -> 3 est Class B ops
            archive_org_available: false,
            object_key: None,
            outboard_object_key: None,
        };
        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                max_class_a_ops_monthly: 5,
                max_class_b_ops_monthly: 5,
                ops_safety_multiplier: 1.25,
                estimate_range_chunk_bytes: 32 * 1024 * 1024,
                ops_state_path: Some(state_path.clone()),
                ..Default::default()
            },
            prober.clone(),
        );
        eng.register_pack(pack.clone());
        eng.record_verified_seeder(
            &pack.filename,
            &peer_b.node_id,
            Some("https://use1-1.relay.iroh.network".to_string()),
            Utc::now(),
        );

        let now = DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let req1 = make_signed_request(
            &peer_a,
            &pack.filename,
            &pack.blake3_root,
            "nonce_budget_0001",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st1, _) = eng
            .evaluate_lease(&serde_json::to_string(&req1).unwrap(), now)
            .await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(eng.status(now).r2_ops_budget.class_b_local, 3);

        // Reload engine from disk to verify persistence across restarts.
        let eng2 = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                max_class_a_ops_monthly: 5,
                max_class_b_ops_monthly: 5,
                ops_safety_multiplier: 1.25,
                estimate_range_chunk_bytes: 32 * 1024 * 1024,
                ops_state_path: Some(state_path.clone()),
                ..Default::default()
            },
            prober.clone(),
        );
        eng2.register_pack(pack.clone());
        eng2.record_verified_seeder(
            &pack.filename,
            &peer_b.node_id,
            Some("https://use1-1.relay.iroh.network".to_string()),
            now,
        );

        // Second lease needs 3 + 3 = 6 > cap 5 -> 503 r2_ops_budget_exceeded with active_peers + resets_at_utc.
        let req2 = make_signed_request(
            &peer_a,
            &pack.filename,
            &pack.blake3_root,
            "nonce_budget_0002",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st2, val2) = eng2
            .evaluate_lease(&serde_json::to_string(&req2).unwrap(), now)
            .await;
        assert_eq!(st2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(val2["reason"], "r2_ops_budget_exceeded");
        assert_eq!(val2["resets_at_utc"], "2027-01-01T00:00:00Z");
        assert_eq!(val2["active_peers"].as_array().unwrap().len(), 1);

        // Month rollover resets budget to 0 and allows lease again.
        let next_month = DateTime::parse_from_rfc3339("2027-01-01T00:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let req3 = make_signed_request(
            &peer_a,
            &pack.filename,
            &pack.blake3_root,
            "nonce_budget_0003",
            next_month,
            "internet_mesh",
            "default",
            None,
        );
        let (st3, _) = eng2
            .evaluate_lease(&serde_json::to_string(&req3).unwrap(), next_month)
            .await;
        assert_eq!(st3, StatusCode::OK);

        // Class A cap shutoff also triggers 503 r2_ops_budget_exceeded.
        eng2.record_class_a_ops(5, next_month);
        let req4 = make_signed_request(
            &peer_a,
            &pack.filename,
            &pack.blake3_root,
            "nonce_budget_0004",
            next_month,
            "internet_mesh",
            "default",
            None,
        );
        let (st4, val4) = eng2
            .evaluate_lease(&serde_json::to_string(&req4).unwrap(), next_month)
            .await;
        assert_eq!(st4, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(val4["reason"], "r2_ops_budget_exceeded");
    }

    #[tokio::test]
    async fn cloudflare_graphql_analytics_sync_reconciles_max_with_local() {
        use axum::{routing::post, Json, Router};
        let mock = Router::new().route(
            "/graphql",
            post(|| async {
                Json(json!({
                    "data": {
                        "viewer": {
                            "accounts": [{
                                "r2OperationsAdaptiveGroups": [
                                    { "sum": { "requests": 120 }, "dimensions": { "actionType": "PutObject" } },
                                    { "sum": { "requests": 80 },  "dimensions": { "actionType": "ListObjectsV2" } },
                                    { "sum": { "requests": 9500 }, "dimensions": { "actionType": "GetObject" } },
                                    { "sum": { "requests": 50 },  "dimensions": { "actionType": "HeadObject" } }
                                ]
                            }]
                        }
                    }
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });

        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                cf_analytics_api_token: Some("test-token".to_string()),
                cf_analytics_endpoint: format!("http://{addr}/graphql"),
                ..Default::default()
            },
            Arc::new(MockProber {
                reachable: AtomicBool::new(true),
                audit_ok: AtomicBool::new(true),
            }),
        );
        let now = Utc::now();
        eng.record_class_a_ops(10, now);
        let (a, b) = eng.sync_cloudflare_analytics_once(now).await.unwrap();
        assert_eq!(a, 200);
        assert_eq!(b, 9550);
        let snap = eng.status(now).r2_ops_budget;
        assert_eq!(snap.class_a_used, 200);
        assert_eq!(snap.class_b_used, 9550);
        srv.abort();
    }

    #[tokio::test]
    async fn seed_gate_enforces_426_upgrade_required_and_429_peer_rate_limit() {
        let dir = TempDir::new().unwrap();
        let peer = NodeIdentity::load_or_create(dir.path(), "peer_426.json").unwrap();
        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                min_client_version: Some("0.2.0".to_string()),
                latest_client_version: Some("0.3.0".to_string()),
                client_release_url: Some("https://bootstrap.nosignalmaps.com/releases".to_string()),
                max_leases_per_peer_hour: 1,
                ..Default::default()
            },
            Arc::new(MockProber {
                reachable: AtomicBool::new(true),
                audit_ok: AtomicBool::new(true),
            }),
        );
        eng.register_pack(SeedGatePackSpec {
            filename: "gate426.zim".to_string(),
            blake3_root: "cc".repeat(32),
            size_bytes: 65_536,
            archive_org_available: false,
            object_key: None,
            outboard_object_key: None,
        });
        let now = Utc::now();

        // Missing client_version -> 426
        let req_missing = make_signed_request(
            &peer,
            "gate426.zim",
            &"cc".repeat(32),
            "nonce_426_0001_aa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st_missing, val_missing) = eng
            .evaluate_lease(&serde_json::to_string(&req_missing).unwrap(), now)
            .await;
        assert_eq!(st_missing, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(val_missing["reason"], "upgrade_required");
        assert_eq!(val_missing["min_version"], "0.2.0");

        // Old client_version -> 426
        let mut req_old = make_signed_request(
            &peer,
            "gate426.zim",
            &"cc".repeat(32),
            "nonce_426_0002_aa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        req_old.client_version = Some("0.1.9".to_string());
        sign_lease_request(&peer.secret_key, &mut req_old).unwrap();
        let (st_old, _) = eng
            .evaluate_lease(&serde_json::to_string(&req_old).unwrap(), now)
            .await;
        assert_eq!(st_old, StatusCode::UPGRADE_REQUIRED);

        // Compliant client_version -> 200
        let mut req_ok = make_signed_request(
            &peer,
            "gate426.zim",
            &"cc".repeat(32),
            "nonce_426_0003_aa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        req_ok.client_version = Some("0.2.0".to_string());
        sign_lease_request(&peer.secret_key, &mut req_ok).unwrap();
        let (st_ok, _) = eng
            .evaluate_lease(&serde_json::to_string(&req_ok).unwrap(), now)
            .await;
        assert_eq!(st_ok, StatusCode::OK);

        // Second lease within same hour -> 429 peer_rate_limited
        let mut req_rl = make_signed_request(
            &peer,
            "gate426.zim",
            &"cc".repeat(32),
            "nonce_426_0004_aa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        req_rl.client_version = Some("0.2.0".to_string());
        sign_lease_request(&peer.secret_key, &mut req_rl).unwrap();
        let (st_rl, val_rl) = eng
            .evaluate_lease(&serde_json::to_string(&req_rl).unwrap(), now)
            .await;
        assert_eq!(st_rl, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(val_rl["reason"], "peer_rate_limited");
    }

    #[test]
    fn outboard_size_formula_and_file_preflight_verification() {
        // Exact 16 KiB Bao outboard length formula: (max(1, ceil(size / 16384)) - 1) * 64
        for (size, expected) in [
            (0u64, 0u64),
            (1, 0),
            (16_384, 0),
            (16_385, 64),
            (32_768, 64),
            (48_000, 128),
            (65_536, 192),
            (81_920, 256),
            (114_689, 448),
            (1_048_576, 63 * 64),
        ] {
            assert_eq!(
                expected_bao_outboard_size(size),
                expected,
                "outboard formula mismatch for size={size}"
            );
            assert!(validate_outboard_size(size, expected).is_ok());
            if size > BAO_CHUNK_GROUP_BYTES as u64 {
                assert!(validate_outboard_size(size, 0).is_err());
                assert!(validate_outboard_size(size, expected - 1).is_err());
                assert!(validate_outboard_size(size, expected + 64).is_err());
            }
        }

        let dir = TempDir::new().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        // Deterministic multi-group payload (non-power-of-2: 5 groups = 81_920 B -> 256 B outboard)
        let payload: Vec<u8> = (0..81_920usize)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let (root, _meta) = store.import_bytes(&payload).unwrap();
        let root_hex = hex::encode(root);
        let paths = store.blob_paths(&root);

        let zim_path = dir.path().join("nosignal_terrain_test_2026-12.zim");
        let ob_path = dir.path().join("nosignal_terrain_test_2026-12.zim.outboard");
        fs::write(&zim_path, &payload).unwrap();
        fs::copy(&paths.outboard_path, &ob_path).unwrap();

        let report =
            verify_archive_and_outboard_files(&zim_path, &ob_path, Some(&root_hex)).unwrap();
        assert!(report.verified);
        assert_eq!(report.blake3_root, root_hex);
        assert_eq!(report.expected_outboard_bytes, 256);
        assert_eq!(report.actual_outboard_bytes, 256);

        // Wrong expected BLAKE3 root -> rejected loudly.
        assert!(verify_archive_and_outboard_files(&zim_path, &ob_path, Some(&"00".repeat(32))).is_err());

        // Single-bit corrupted outboard -> rejected loudly.
        let mut corrupt_ob = fs::read(&ob_path).unwrap();
        corrupt_ob[12] ^= 0x01;
        let corrupt_path = dir.path().join("corrupt.outboard");
        fs::write(&corrupt_path, &corrupt_ob).unwrap();
        assert!(verify_archive_and_outboard_files(&zim_path, &corrupt_path, Some(&root_hex)).is_err());

        // Truncated outboard -> rejected loudly.
        let trunc_path = dir.path().join("trunc.outboard");
        fs::write(&trunc_path, &corrupt_ob[..128]).unwrap();
        assert!(verify_archive_and_outboard_files(&zim_path, &trunc_path, Some(&root_hex)).is_err());

        // Missing outboard -> rejected loudly.
        let missing_path = dir.path().join("does_not_exist.outboard");
        assert!(verify_archive_and_outboard_files(&zim_path, &missing_path, Some(&root_hex)).is_err());

        // Cross-language byte-for-byte parity vectors with Python `terrazim.mesh.outboard_verify`
        // across 1, 2, 3, 5, and 8 chunk groups (both aligned and partial final chunks/groups).
        let parity_vectors = [
            (
                16_384usize,
                0usize,
                "7f79dfa26b7aab81e5ba47e572ea3bba6dc966cd19fe430dd358705628d086c5",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                16_385usize,
                64usize,
                "7c8f7a745accdbc3e52d9b3753600a6e6b6abb0f247a5bbd7be19b982965b184",
                "f9d63f738ba766b348bbac6d0d8cc58344315f64b43fdbe54760e23d4f57e6e9",
            ),
            (
                32_768usize,
                64usize,
                "9ee770735bbd3b9c7e430aa3328561b3ffccb416b0d51de98bc83808f08c8102",
                "2a773481c74e27db47905e9cab33f8448b22ad0d99df2c2e1361b2a717dd14d0",
            ),
            (
                48_000usize,
                128usize,
                "08b8da4cd9df410e0117d95590f995c544f08646300684db34d97f60aaa0ac4b",
                "0ee21cf9043815143a72b76b4466fedd1ae7c6b0fbd28d0edd86d62d29978752",
            ),
            (
                81_920usize,
                256usize,
                "145a2fff19578967443c66fb625111eab61ebb2ff94ba64a69f88054e77750ff",
                "48debfc7888debd42f5ab4150000c3fc7f0bb7a94ad4449841709b33eca29cd7",
            ),
            (
                114_689usize,
                448usize,
                "a3386cae1a0ba12e3d7e48649017bb9af998bd4e986cfe21cd6415f7cc5e1b0c",
                "f33dff954fe5f6a332226e996b8d096f53fe5c1e6553126e29c7a052fb2264dc",
            ),
        ];
        for (len, exp_ob_len, exp_root, exp_ob_sha256) in parity_vectors {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
                .collect();
            let (vec_root, _) = store.import_bytes(&data).unwrap();
            assert_eq!(hex::encode(vec_root), exp_root, "root mismatch for len={len}");
            let ob_bytes = fs::read(store.blob_paths(&vec_root).outboard_path).unwrap();
            assert_eq!(ob_bytes.len(), exp_ob_len, "outboard len mismatch for len={len}");
            let actual_ob_sha = hex::encode(Sha256::digest(&ob_bytes));
            assert_eq!(
                actual_ob_sha, exp_ob_sha256,
                "pre-order outboard byte parity mismatch for len={len}"
            );
        }
    }

    #[tokio::test]
    async fn seed_gate_require_outboard_enforces_preflight_and_presigns_sibling() {
        let dir = TempDir::new().unwrap();
        let peer = NodeIdentity::load_or_create(dir.path(), "peer_ob.json").unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let payload: Vec<u8> = (0..49_152usize)
            .map(|i| ((i.wrapping_mul(13).wrapping_add(7)) & 0xff) as u8)
            .collect();
        let (root, _meta) = store.import_bytes(&payload).unwrap();
        let root_hex = hex::encode(root);
        let paths = store.blob_paths(&root);

        let zim_path = dir.path().join("verified_pack.zim");
        let ob_path = dir.path().join("verified_pack.zim.outboard");
        fs::write(&zim_path, &payload).unwrap();
        fs::copy(&paths.outboard_path, &ob_path).unwrap();

        let eng = SeedGateEngine::new(
            SeedGateConfig {
                r2_creds: Some(sample_creds()),
                require_outboard: true,
                ..Default::default()
            },
            Arc::new(MockProber {
                reachable: AtomicBool::new(true),
                audit_ok: AtomicBool::new(true),
            }),
        );

        // Pack registered WITHOUT outboard_object_key -> 412 outboard_missing when require_outboard=true.
        eng.register_pack(SeedGatePackSpec {
            filename: "missing_ob_pack.zim".to_string(),
            blake3_root: root_hex.clone(),
            size_bytes: payload.len() as u64,
            archive_org_available: false,
            object_key: None,
            outboard_object_key: None,
        });
        let now = Utc::now();
        let req_missing = make_signed_request(
            &peer,
            "missing_ob_pack.zim",
            &root_hex,
            "nonce_ob_0001_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st_m, val_m) = eng
            .evaluate_lease(&serde_json::to_string(&req_missing).unwrap(), now)
            .await;
        assert_eq!(st_m, StatusCode::PRECONDITION_FAILED, "body={val_m}");
        assert_eq!(val_m["reason"], "outboard_missing");
        assert!(val_m.get("presigned_url").is_none());

        // Pack registered with unsafe outboard_object_key -> 500 invalid_outboard_key (never silently ignored).
        eng.register_pack(SeedGatePackSpec {
            filename: "unsafe_ob_pack.zim".to_string(),
            blake3_root: root_hex.clone(),
            size_bytes: payload.len() as u64,
            archive_org_available: false,
            object_key: None,
            outboard_object_key: Some("../escape.outboard".to_string()),
        });
        let req_unsafe = make_signed_request(
            &peer,
            "unsafe_ob_pack.zim",
            &root_hex,
            "nonce_ob_0002_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st_u, val_u) = eng
            .evaluate_lease(&serde_json::to_string(&req_unsafe).unwrap(), now)
            .await;
        assert_eq!(st_u, StatusCode::INTERNAL_SERVER_ERROR, "body={val_u}");
        assert_eq!(val_u["reason"], "invalid_outboard_key");

        // Verified registration rejects missing/corrupted outboard on disk.
        let missing_ob_disk = dir.path().join("nope.outboard");
        assert!(eng
            .register_pack_verified(
                SeedGatePackSpec {
                    filename: "verified_pack.zim".to_string(),
                    blake3_root: root_hex.clone(),
                    size_bytes: payload.len() as u64,
                    archive_org_available: true,
                    object_key: Some("packs/maps/terrain/2026-12/verified_pack.zim".to_string()),
                    outboard_object_key: None,
                },
                &zim_path,
                &missing_ob_disk,
            )
            .is_err());

        // Verified registration succeeds, auto-derives sibling `.outboard` key, and lease presigns BOTH URLs.
        let report = eng
            .register_pack_verified(
                SeedGatePackSpec {
                    filename: "verified_pack.zim".to_string(),
                    blake3_root: root_hex.clone(),
                    size_bytes: payload.len() as u64,
                    archive_org_available: true,
                    object_key: Some("packs/maps/terrain/2026-12/verified_pack.zim".to_string()),
                    outboard_object_key: None,
                },
                &zim_path,
                &ob_path,
            )
            .unwrap();
        assert!(report.verified);
        assert_eq!(report.actual_outboard_bytes, 128);

        let status = eng.status(now);
        let verified_status = status
            .packs
            .iter()
            .find(|p| p.filename == "verified_pack.zim")
            .unwrap();
        assert!(verified_status.outboard_configured);
        assert_eq!(verified_status.expected_outboard_size_bytes, 128);

        let req_ok = make_signed_request(
            &peer,
            "verified_pack.zim",
            &root_hex,
            "nonce_ob_0003_aaaa",
            now,
            "internet_mesh",
            "default",
            None,
        );
        let (st_ok, val_ok) = eng
            .evaluate_lease(&serde_json::to_string(&req_ok).unwrap(), now)
            .await;
        assert_eq!(st_ok, StatusCode::OK, "body={val_ok}");
        assert!(val_ok["presigned_url"]
            .as_str()
            .unwrap()
            .contains("/packs/maps/terrain/2026-12/verified_pack.zim?"));
        assert!(val_ok["outboard_presigned_url"]
            .as_str()
            .unwrap()
            .contains("/packs/maps/terrain/2026-12/verified_pack.zim.outboard?"));
        assert_eq!(
            val_ok["outboard_object_key"].as_str(),
            Some("packs/maps/terrain/2026-12/verified_pack.zim.outboard")
        );

        // presign_r2_pack_with_outboard rejects missing outboard_object_key and succeeds when present.
        let bad_spec = SeedGatePackSpec {
            filename: "verified_pack.zim".to_string(),
            blake3_root: root_hex.clone(),
            size_bytes: payload.len() as u64,
            archive_org_available: true,
            object_key: Some("packs/maps/terrain/2026-12/verified_pack.zim".to_string()),
            outboard_object_key: None,
        };
        assert!(presign_r2_pack_with_outboard(&sample_creds(), &bad_spec, 300, now).is_err());
        let good_spec = SeedGatePackSpec {
            outboard_object_key: Some(
                "packs/maps/terrain/2026-12/verified_pack.zim.outboard".to_string(),
            ),
            ..bad_spec
        };
        let (p_arc, p_ob) =
            presign_r2_pack_with_outboard(&sample_creds(), &good_spec, 300, now).unwrap();
        assert_eq!(p_arc.object_key, "packs/maps/terrain/2026-12/verified_pack.zim");
        assert_eq!(
            p_ob.object_key,
            "packs/maps/terrain/2026-12/verified_pack.zim.outboard"
        );
    }

    #[test]
    fn archive_wave_validator_rejects_missing_and_truncated_outboard() {
        let size = 65_536u64;
        let expected_ob = expected_bao_outboard_size(size); // 192 bytes

        // Missing outboard_filename -> rejected.
        let missing = vec![ArchiveWave {
            wave_id: "wave-missing-ob".to_string(),
            entries: vec![ArchiveWaveEntry {
                filename: "pack.zim".to_string(),
                idx_filename: Some("pack.zim.idx".to_string()),
                outboard_filename: None,
                blake3_root: "aa".repeat(32),
                size_bytes: size,
                idx_size_bytes: 1_024,
                outboard_size_bytes: 0,
            }],
        }];
        let rep_missing = validate_archive_waves(&missing);
        assert!(!rep_missing.valid);
        assert!(rep_missing
            .errors
            .iter()
            .any(|e| e.contains("pack.zim.outboard")));

        // Truncated outboard_size_bytes -> rejected.
        let truncated = vec![ArchiveWave {
            wave_id: "wave-trunc-ob".to_string(),
            entries: vec![ArchiveWaveEntry {
                filename: "pack.zim".to_string(),
                idx_filename: Some("pack.zim.idx".to_string()),
                outboard_filename: Some("pack.zim.outboard".to_string()),
                blake3_root: "aa".repeat(32),
                size_bytes: size,
                idx_size_bytes: 1_024,
                outboard_size_bytes: expected_ob - 64,
            }],
        }];
        let rep_trunc = validate_archive_waves(&truncated);
        assert!(!rep_trunc.valid);
        assert!(rep_trunc
            .errors
            .iter()
            .any(|e| e.contains("outboard size mismatch")));

        // Valid sibling .outboard -> accepted and included in max_wave_bytes.
        let valid = vec![ArchiveWave {
            wave_id: "wave-valid-ob".to_string(),
            entries: vec![ArchiveWaveEntry {
                filename: "pack.zim".to_string(),
                idx_filename: Some("pack.zim.idx".to_string()),
                outboard_filename: Some("pack.zim.outboard".to_string()),
                blake3_root: "aa".repeat(32),
                size_bytes: size,
                idx_size_bytes: 1_024,
                outboard_size_bytes: expected_ob,
            }],
        }];
        let rep_valid = validate_archive_waves(&valid);
        assert!(rep_valid.valid, "errors={:?}", rep_valid.errors);
        assert_eq!(rep_valid.max_wave_bytes, size + 1_024 + expected_ob);
    }
}
