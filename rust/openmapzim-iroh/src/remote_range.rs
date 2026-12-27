//! Rust-native BYO Personal Cloud `.zim.idx` HTTP `Range` reader, PACE Bullseye span coalescer,
//! and pure-Rust OpenZIM 6.2/6.3 minimal `.zim` packager.
//!
//! Supports three BYO remote storage providers behind a unified [`RemoteRangeReader`] trait:
//! - [`RemoteProviderKind::S3Compatible`] (AWS S3 / Cloudflare R2 / Backblaze B2 / MinIO / Wasabi)
//!   via presigned `GET` URLs or AWS SigV4 (`AWS4-HMAC-SHA256`, `UNSIGNED-PAYLOAD`).
//! - [`RemoteProviderKind::GoogleDrive`] using strictly CASA-safe `drive.file` scope + file ID.
//! - [`RemoteProviderKind::OneDrive`] using Microsoft Graph's required 2-step resolution
//!   (`@microsoft.graph.downloadUrl` -> unauthenticated CDN `Range` fetch).

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    fs::{self, File},
    future::Future,
    io::{BufWriter, Write},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    pin::Pin,
    sync::{Arc, Once},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use chrono::Utc;
use parking_lot::RwLock;
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    lan_drop::{TileSliceRef, ZimSpatialIndex},
    seed_gate::hmac_sha256,
};

/// Maximum permitted `.zim.idx` remote fetch size (64 MiB).
pub const MAX_REMOTE_IDX_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum gap between adjacent tiles coalesced into a single `HTTP 206` request (64 KiB).
pub const DEFAULT_COALESCE_MAX_GAP_BYTES: u64 = 64 * 1024;

/// Default maximum single `HTTP 206` coalesced span size (4 MiB).
pub const DEFAULT_COALESCE_MAX_SPAN_BYTES: usize = 4 * 1024 * 1024;

/// Hard maximum redirect hops allowed while preserving `Range` headers.
pub const MAX_REDIRECT_HOPS: usize = 5;

/// Default CASA-safe Google Drive OAuth scope.
pub const GOOGLE_DRIVE_SAFE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// Default Microsoft Graph scope for user-selected OneDrive items.
pub const ONEDRIVE_SAFE_SCOPE: &str = "Files.Read.Selected";

static RUSTLS_RING_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    RUSTLS_RING_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn build_no_redirect_http_client() -> Result<reqwest::Client> {
    ensure_rustls_ring_provider();
    crate::webpki_reqwest_client_builder()
        .redirect(RedirectPolicy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build HTTP Range client")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteProviderKind {
    #[serde(alias = "s3", alias = "r2", alias = "b2", alias = "minio", alias = "wasabi")]
    S3Compatible,
    #[serde(alias = "gdrive", alias = "google_drive")]
    GoogleDrive,
    #[serde(alias = "onedrive")]
    OneDrive,
}

impl RemoteProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::S3Compatible => "s3_compatible",
            Self::GoogleDrive => "google_drive",
            Self::OneDrive => "one_drive",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RemoteRangeError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error("insufficient_scope: {0}")]
    InsufficientScope(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("downloadQuotaExceeded: {0}")]
    DownloadQuotaExceeded(String),
    #[error("redirect limit ({MAX_REDIRECT_HOPS} hops) exceeded")]
    RedirectLimitExceeded,
    #[error("server returned HTTP 200 full-file payload when HTTP 206 Partial Content was requested")]
    FullFileReturnedInsteadOfPartial,
    #[error("invalid Content-Range header: {0}")]
    InvalidContentRange(String),
    #[error("remote .zim.idx size {size} bytes exceeds MAX_REMOTE_IDX_BYTES ({max} bytes)")]
    IdxTooLarge { size: u64, max: u64 },
    #[error("out-of-bounds slice (offset={offset}, length={length}, remote_total_size={total_size})")]
    OutOfBoundsSlice {
        offset: u64,
        length: u64,
        total_size: u64,
    },
    #[error("checksum mismatch (expected={expected}, actual={actual})")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("HTTP {status} ({code}): {message}")]
    HttpStatus {
        status: u16,
        code: String,
        message: String,
    },
}

impl RemoteRangeError {
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::InvalidConfig(_) | Self::OutOfBoundsSlice { .. } => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::InsufficientScope(_) | Self::DownloadQuotaExceeded(_) => StatusCode::FORBIDDEN,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::IdxTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RedirectLimitExceeded
            | Self::FullFileReturnedInsteadOfPartial
            | Self::InvalidContentRange(_)
            | Self::ChecksumMismatch { .. } => StatusCode::BAD_GATEWAY,
            Self::HttpStatus { status, .. } => {
                StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY)
            }
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_REMOTE_CONFIG",
            Self::InsufficientScope(_) => "insufficient_scope",
            Self::Unauthorized(_) => "unauthorized",
            Self::DownloadQuotaExceeded(_) => "downloadQuotaExceeded",
            Self::RedirectLimitExceeded => "REDIRECT_LIMIT_EXCEEDED",
            Self::FullFileReturnedInsteadOfPartial => "PARTIAL_CONTENT_REQUIRED",
            Self::InvalidContentRange(_) => "INVALID_CONTENT_RANGE",
            Self::IdxTooLarge { .. } => "REMOTE_IDX_TOO_LARGE",
            Self::OutOfBoundsSlice { .. } => "OUT_OF_BOUNDS_SLICE",
            Self::ChecksumMismatch { .. } => "CHECKSUM_MISMATCH",
            Self::HttpStatus { status, .. } if *status == 401 => "unauthorized",
            Self::HttpStatus { status, .. } if *status == 403 => "forbidden",
            Self::HttpStatus { .. } => "REMOTE_HTTP_ERROR",
        }
    }
}

fn default_s3_region() -> String {
    "us-east-1".to_string()
}

fn default_gdrive_api_base() -> String {
    "https://www.googleapis.com".to_string()
}

fn default_gdrive_scope() -> String {
    GOOGLE_DRIVE_SAFE_SCOPE.to_string()
}

fn default_onedrive_graph_base() -> String {
    "https://graph.microsoft.com".to_string()
}

fn default_onedrive_scope() -> String {
    ONEDRIVE_SAFE_SCOPE.to_string()
}

/// Configuration for a BYO personal cloud `.zim` + `.zim.idx` origin.
///
/// All secret tokens, access keys, and presigned URLs are marked `#[serde(skip_serializing)]`
/// and redacted in [`fmt::Debug`] so credentials are never emitted to logs, metrics, or HTTP responses.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum RemoteSourceConfig {
    #[serde(alias = "s3", alias = "r2", alias = "b2", alias = "minio", alias = "wasabi")]
    S3Compatible {
        #[serde(default, skip_serializing)]
        presigned_url: Option<String>,
        #[serde(default, skip_serializing)]
        idx_presigned_url: Option<String>,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        bucket: Option<String>,
        #[serde(default)]
        object_key: Option<String>,
        #[serde(default)]
        idx_object_key: Option<String>,
        #[serde(default = "default_s3_region")]
        region: String,
        #[serde(default, skip_serializing)]
        access_key_id: Option<String>,
        #[serde(default, skip_serializing)]
        secret_access_key: Option<String>,
        #[serde(default, skip_serializing)]
        session_token: Option<String>,
        #[serde(default)]
        path_style: Option<bool>,
    },
    #[serde(alias = "gdrive")]
    GoogleDrive {
        file_id: String,
        #[serde(default)]
        idx_file_id: Option<String>,
        #[serde(default = "default_gdrive_api_base")]
        api_base: String,
        #[serde(default, skip_serializing)]
        access_token: String,
        #[serde(default = "default_gdrive_scope")]
        scope: String,
        #[serde(default)]
        account_plan_gb: Option<u64>,
    },
    #[serde(alias = "onedrive")]
    OneDrive {
        #[serde(default)]
        item_id: Option<String>,
        #[serde(default)]
        idx_item_id: Option<String>,
        #[serde(default)]
        share_id: Option<String>,
        #[serde(default)]
        idx_share_id: Option<String>,
        #[serde(default = "default_onedrive_graph_base")]
        graph_base: String,
        #[serde(default, skip_serializing)]
        access_token: String,
        #[serde(default = "default_onedrive_scope")]
        scope: String,
    },
}

impl fmt::Debug for RemoteSourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3Compatible {
                presigned_url,
                idx_presigned_url,
                endpoint,
                bucket,
                object_key,
                idx_object_key,
                region,
                path_style,
                ..
            } => f
                .debug_struct("S3Compatible")
                .field("has_presigned_url", &presigned_url.is_some())
                .field("has_idx_presigned_url", &idx_presigned_url.is_some())
                .field("endpoint", endpoint)
                .field("bucket", bucket)
                .field("object_key", object_key)
                .field("idx_object_key", idx_object_key)
                .field("region", region)
                .field("access_key_id", &"<redacted>")
                .field("secret_access_key", &"<redacted>")
                .field("session_token", &"<redacted>")
                .field("path_style", path_style)
                .finish(),
            Self::GoogleDrive {
                file_id,
                idx_file_id,
                api_base,
                scope,
                account_plan_gb,
                ..
            } => f
                .debug_struct("GoogleDrive")
                .field("file_id", file_id)
                .field("idx_file_id", idx_file_id)
                .field("api_base", api_base)
                .field("access_token", &"<redacted>")
                .field("scope", scope)
                .field("account_plan_gb", account_plan_gb)
                .finish(),
            Self::OneDrive {
                item_id,
                idx_item_id,
                share_id,
                idx_share_id,
                graph_base,
                scope,
                ..
            } => f
                .debug_struct("OneDrive")
                .field("item_id", item_id)
                .field("idx_item_id", idx_item_id)
                .field("share_id", share_id)
                .field("idx_share_id", idx_share_id)
                .field("graph_base", graph_base)
                .field("access_token", &"<redacted>")
                .field("scope", scope)
                .finish(),
        }
    }
}

impl RemoteSourceConfig {
    pub fn provider_kind(&self) -> RemoteProviderKind {
        match self {
            Self::S3Compatible { .. } => RemoteProviderKind::S3Compatible,
            Self::GoogleDrive { .. } => RemoteProviderKind::GoogleDrive,
            Self::OneDrive { .. } => RemoteProviderKind::OneDrive,
        }
    }

    pub fn cache_key(&self) -> String {
        match self {
            Self::S3Compatible {
                presigned_url,
                idx_presigned_url,
                endpoint,
                bucket,
                object_key,
                idx_object_key,
                ..
            } => {
                let raw = format!(
                    "s3:{}:{}:{}:{}:{}:{}",
                    endpoint.as_deref().unwrap_or(""),
                    bucket.as_deref().unwrap_or(""),
                    object_key.as_deref().unwrap_or(""),
                    idx_object_key.as_deref().unwrap_or(""),
                    presigned_url.as_deref().unwrap_or(""),
                    idx_presigned_url.as_deref().unwrap_or(""),
                );
                hex::encode(Sha256::digest(raw.as_bytes()))
            }
            Self::GoogleDrive {
                file_id,
                idx_file_id,
                api_base,
                ..
            } => {
                let raw = format!(
                    "gdrive:{}:{}:{}",
                    api_base.trim_end_matches('/'),
                    file_id.trim(),
                    idx_file_id.as_deref().unwrap_or("")
                );
                hex::encode(Sha256::digest(raw.as_bytes()))
            }
            Self::OneDrive {
                item_id,
                idx_item_id,
                share_id,
                idx_share_id,
                graph_base,
                ..
            } => {
                let raw = format!(
                    "onedrive:{}:{}:{}:{}:{}",
                    graph_base.trim_end_matches('/'),
                    item_id.as_deref().unwrap_or(""),
                    idx_item_id.as_deref().unwrap_or(""),
                    share_id.as_deref().unwrap_or(""),
                    idx_share_id.as_deref().unwrap_or("")
                );
                hex::encode(Sha256::digest(raw.as_bytes()))
            }
        }
    }

    pub fn quota_warning_15gb(&self) -> Option<&'static str> {
        match self {
            Self::GoogleDrive {
                account_plan_gb: Some(gb),
                ..
            } if *gb <= 15 => Some(
                "Free 15 GB Google account detected: multi-GB regional .zim packs may exhaust Drive quota; consider a smaller region or Google One / S3-compatible bucket.",
            ),
            _ => None,
        }
    }

    /// Validates scope / credential configuration and returns the `.zim` reader and optional `.zim.idx` reader.
    pub fn build_readers(
        &self,
    ) -> Result<(Arc<dyn RemoteRangeReader>, Option<Arc<dyn RemoteRangeReader>>)> {
        match self {
            Self::S3Compatible {
                presigned_url,
                idx_presigned_url,
                endpoint,
                bucket,
                object_key,
                idx_object_key,
                region,
                access_key_id,
                secret_access_key,
                session_token,
                path_style,
            } => {
                let zim_reader: Arc<dyn RemoteRangeReader> = if let Some(purl) = presigned_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Arc::new(S3RangeReader::from_presigned_url(purl)?)
                } else {
                    let ep = endpoint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RemoteRangeError::InvalidConfig(
                                "S3Compatible requires presigned_url or endpoint+bucket+object_key"
                                    .into(),
                            )
                        })?;
                    let bkt = bucket
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RemoteRangeError::InvalidConfig("S3Compatible missing bucket".into())
                        })?;
                    let key = object_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RemoteRangeError::InvalidConfig("S3Compatible missing object_key".into())
                        })?;
                    let ak = access_key_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RemoteRangeError::InvalidConfig(
                                "S3Compatible missing access_key_id".into(),
                            )
                        })?;
                    let sk = secret_access_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            RemoteRangeError::InvalidConfig(
                                "S3Compatible missing secret_access_key".into(),
                            )
                        })?;
                    Arc::new(S3RangeReader::with_sigv4(
                        ep,
                        bkt,
                        key,
                        region,
                        ak,
                        sk,
                        session_token.clone(),
                        path_style.unwrap_or(true),
                    )?)
                };

                let idx_reader: Option<Arc<dyn RemoteRangeReader>> = if let Some(ipurl) =
                    idx_presigned_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    Some(Arc::new(S3RangeReader::from_presigned_url(ipurl)?))
                } else if let (Some(ep), Some(bkt), Some(ak), Some(sk)) = (
                    endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    bucket.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    access_key_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    secret_access_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    let derived_idx = idx_object_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            object_key
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|k| format!("{k}.idx"))
                        });
                    if let Some(ik) = derived_idx {
                        Some(Arc::new(S3RangeReader::with_sigv4(
                            ep,
                            bkt,
                            &ik,
                            region,
                            ak,
                            sk,
                            session_token.clone(),
                            path_style.unwrap_or(true),
                        )?))
                    } else {
                        None
                    }
                } else {
                    None
                };

                Ok((zim_reader, idx_reader))
            }
            Self::GoogleDrive {
                file_id,
                idx_file_id,
                api_base,
                access_token,
                scope,
                ..
            } => {
                let zim_reader = Arc::new(GoogleDriveRangeReader::new(
                    api_base,
                    file_id,
                    access_token,
                    scope,
                )?);
                let idx_reader = if let Some(idx_id) =
                    idx_file_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    Some(Arc::new(GoogleDriveRangeReader::new(
                        api_base,
                        idx_id,
                        access_token,
                        scope,
                    )?) as Arc<dyn RemoteRangeReader>)
                } else {
                    None
                };
                Ok((zim_reader, idx_reader))
            }
            Self::OneDrive {
                item_id,
                idx_item_id,
                share_id,
                idx_share_id,
                graph_base,
                access_token,
                scope,
            } => {
                let zim_target = if let Some(id) =
                    item_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    OneDriveTarget::DriveItem(id.to_string())
                } else if let Some(sid) =
                    share_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    OneDriveTarget::ShareItem(sid.to_string())
                } else {
                    return Err(RemoteRangeError::InvalidConfig(
                        "OneDrive requires item_id or share_id".into(),
                    )
                    .into());
                };
                let zim_reader: Arc<dyn RemoteRangeReader> = Arc::new(OneDriveRangeReader::new(
                    graph_base,
                    zim_target,
                    access_token,
                    scope,
                )?);

                let idx_reader = if let Some(id) = idx_item_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(Arc::new(OneDriveRangeReader::new(
                        graph_base,
                        OneDriveTarget::DriveItem(id.to_string()),
                        access_token,
                        scope,
                    )?) as Arc<dyn RemoteRangeReader>)
                } else if let Some(sid) = idx_share_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(Arc::new(OneDriveRangeReader::new(
                        graph_base,
                        OneDriveTarget::ShareItem(sid.to_string()),
                        access_token,
                        scope,
                    )?) as Arc<dyn RemoteRangeReader>)
                } else {
                    None
                };
                Ok((zim_reader, idx_reader))
            }
        }
    }
}

/// Unified asynchronous HTTP `Range` reader across BYO personal cloud providers.
pub trait RemoteRangeReader: Send + Sync {
    fn provider_kind(&self) -> RemoteProviderKind;
    fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>>;
    fn read_range<'a>(
        &'a self,
        offset: u64,
        length: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str().map(|h| h.to_ascii_lowercase())
            == b.host_str().map(|h| h.to_ascii_lowercase())
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        301 | 302 | 303 | 307 | 308
    )
}

/// Parses `Content-Range: bytes <start>-<end>/<total_or_star>`.
pub fn parse_content_range(header_val: &str) -> Result<(u64, u64, Option<u64>)> {
    let trimmed = header_val.trim();
    let rest = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("BYTES "))
        .ok_or_else(|| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?;
    let (span_part, total_part) = rest
        .split_once('/')
        .ok_or_else(|| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?;
    let (start_s, end_s) = span_part
        .split_once('-')
        .ok_or_else(|| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?;
    let start: u64 = start_s
        .trim()
        .parse()
        .map_err(|_| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?;
    let end: u64 = end_s
        .trim()
        .parse()
        .map_err(|_| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?;
    if end < start {
        return Err(RemoteRangeError::InvalidContentRange(trimmed.to_string()).into());
    }
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(
            total_part
                .trim()
                .parse::<u64>()
                .map_err(|_| RemoteRangeError::InvalidContentRange(trimmed.to_string()))?,
        )
    };
    Ok((start, end, total))
}

/// Returns `true` if `ip` belongs to a non-public/internal range that MUST NOT be targeted
/// by BYO Cloud remote fetches (loopback, RFC1918, link-local/cloud metadata, CGNAT, ULA,
/// unspecified/broadcast/multicast, or IPv4-mapped IPv6 equivalents).
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ssrf_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_ipv4(mapped);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local
        }
    }
}

fn is_blocked_ssrf_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn allow_loopback_remote_for_tests() -> bool {
    if cfg!(test) {
        return true;
    }
    matches!(
        std::env::var("NOSIGNAL_ALLOW_LOOPBACK_REMOTE_FOR_TESTS")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

/// Validates a remote URL against SSRF rules: HTTPS-only, non-private/non-metadata IP literal,
/// and non-private/non-metadata DNS resolution across all A/AAAA records.
pub async fn validate_remote_url_ssrf(
    url: &Url,
    allow_loopback_for_tests: bool,
) -> Result<()> {
    let scheme = url.scheme();
    let host_str = url
        .host_str()
        .ok_or_else(|| RemoteRangeError::InvalidConfig("remote URL missing host".into()))?;
    let clean_host = host_str.trim_start_matches('[').trim_end_matches(']');

    let is_loopback_host_literal = clean_host.eq_ignore_ascii_case("localhost")
        || clean_host
            .parse::<IpAddr>()
            .map(|ip| match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => {
                    v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback())
                }
            })
            .unwrap_or(false);

    if scheme != "https"
        && !(allow_loopback_for_tests && scheme == "http" && is_loopback_host_literal)
    {
        return Err(RemoteRangeError::InvalidConfig(format!(
            "remote URL must use https:// (rejected scheme '{scheme}')"
        ))
        .into());
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        let allowed_test_loopback = allow_loopback_for_tests && ip.is_loopback();
        if !allowed_test_loopback && is_blocked_ssrf_ip(ip) {
            return Err(RemoteRangeError::InvalidConfig(format!(
                "remote URL targets forbidden non-public IP address: {ip}"
            ))
            .into());
        }
        return Ok(());
    }

    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((clean_host, port))
        .await
        .map_err(|e| {
            RemoteRangeError::InvalidConfig(format!(
                "failed resolving remote host '{clean_host}': {e}"
            ))
        })?;
    let mut resolved_any = false;
    for sock in addrs {
        resolved_any = true;
        let ip = sock.ip();
        let allowed_test_loopback = allow_loopback_for_tests && ip.is_loopback();
        if !allowed_test_loopback && is_blocked_ssrf_ip(ip) {
            return Err(RemoteRangeError::InvalidConfig(format!(
                "remote host '{clean_host}' resolved to forbidden non-public IP: {ip}"
            ))
            .into());
        }
    }
    if !resolved_any {
        return Err(RemoteRangeError::InvalidConfig(format!(
            "remote host '{clean_host}' resolved to zero IP addresses"
        ))
        .into());
    }
    Ok(())
}

/// Executes an HTTP request with an explicit max-5-hop redirect loop (`Policy::none()`),
/// enforcing HTTPS + anti-SSRF IP/DNS validation on both initial URL and every redirect hop,
/// preserving `Range` across redirects and stripping `Authorization` and `x-amz-*` headers on cross-origin hops.
async fn send_with_range_redirects(
    client: &reqwest::Client,
    method: Method,
    initial_url: Url,
    range: Option<(u64, u64)>,
    initial_headers: HeaderMap,
) -> Result<reqwest::Response> {
    let allow_loopback = allow_loopback_remote_for_tests();
    let mut current_url = initial_url.clone();
    let mut keep_auth = true;

    for hop in 0..=MAX_REDIRECT_HOPS {
        validate_remote_url_ssrf(&current_url, allow_loopback).await?;
        let mut req = client.request(method.clone(), current_url.clone());
        if let Some((start, end_incl)) = range {
            req = req.header("Range", format!("bytes={start}-{end_incl}"));
        }
        for (name, val) in &initial_headers {
            let lower = name.as_str().to_ascii_lowercase();
            if !keep_auth && (lower == "authorization" || lower.starts_with("x-amz-")) {
                continue;
            }
            req = req.header(name, val);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("HTTP request to {} failed", current_url.host_str().unwrap_or("remote")))?;

        if is_redirect_status(resp.status()) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(RemoteRangeError::RedirectLimitExceeded.into());
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    RemoteRangeError::HttpStatus {
                        status: resp.status().as_u16(),
                        code: "MISSING_REDIRECT_LOCATION".into(),
                        message: "redirect response missing Location header".into(),
                    }
                })?;
            let next_url = current_url
                .join(loc)
                .context("invalid redirect Location URL")?;
            if !is_same_origin(&initial_url, &next_url) {
                keep_auth = false;
            }
            current_url = next_url;
            continue;
        }

        return Ok(resp);
    }

    Err(RemoteRangeError::RedirectLimitExceeded.into())
}

fn classify_remote_error(
    provider: RemoteProviderKind,
    status: StatusCode,
    body_text: &str,
) -> anyhow::Error {
    let lower = body_text.to_ascii_lowercase();
    if provider == RemoteProviderKind::GoogleDrive {
        if lower.contains("downloadquotaexceeded") {
            return RemoteRangeError::DownloadQuotaExceeded(
                "Google Drive 24-hour downloadQuotaExceeded lock on file".into(),
            )
            .into();
        }
        if lower.contains("insufficient_scope")
            || lower.contains("insufficientpermissions")
            || lower.contains("insufficient authentication scopes")
        {
            return RemoteRangeError::InsufficientScope(
                "Google Drive token lacks drive.file permission for selected file".into(),
            )
            .into();
        }
    }
    if status == StatusCode::UNAUTHORIZED {
        return RemoteRangeError::Unauthorized(format!(
            "{} returned 401 Unauthorized",
            provider.as_str()
        ))
        .into();
    }
    if status == StatusCode::FORBIDDEN {
        return RemoteRangeError::HttpStatus {
            status: 403,
            code: "forbidden".into(),
            message: format!("{} returned 403 Forbidden", provider.as_str()),
        }
        .into();
    }
    RemoteRangeError::HttpStatus {
        status: status.as_u16(),
        code: "REMOTE_HTTP_ERROR".into(),
        message: format!("{} returned HTTP {}", provider.as_str(), status.as_u16()),
    }
    .into()
}

async fn execute_partial_get(
    client: &reqwest::Client,
    provider: RemoteProviderKind,
    url: Url,
    offset: u64,
    length: u64,
    headers: HeaderMap,
) -> Result<Vec<u8>> {
    if length == 0 {
        return Err(RemoteRangeError::InvalidConfig("range length must be > 0".into()).into());
    }
    let end_incl = offset
        .checked_add(length - 1)
        .ok_or_else(|| RemoteRangeError::InvalidConfig("range offset + length overflow".into()))?;

    let resp = send_with_range_redirects(client, Method::GET, url, Some((offset, end_incl)), headers)
        .await?;
    let status = resp.status();

    if status == StatusCode::OK {
        return Err(RemoteRangeError::FullFileReturnedInsteadOfPartial.into());
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        return Err(RemoteRangeError::OutOfBoundsSlice {
            offset,
            length,
            total_size: offset,
        }
        .into());
    }
    if status != StatusCode::PARTIAL_CONTENT {
        let txt = resp.text().await.unwrap_or_default();
        return Err(classify_remote_error(provider, status, &txt));
    }

    if let Some(cr_hdr) = resp
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
    {
        let (cr_start, cr_end, cr_total) = parse_content_range(cr_hdr)?;
        if cr_start != offset || cr_end != end_incl {
            return Err(RemoteRangeError::InvalidContentRange(format!(
                "expected bytes {offset}-{end_incl}, got {cr_start}-{cr_end}"
            ))
            .into());
        }
        if let Some(total) = cr_total {
            if end_incl >= total {
                return Err(RemoteRangeError::OutOfBoundsSlice {
                    offset,
                    length,
                    total_size: total,
                }
                .into());
            }
        }
    }

    let body = resp.bytes().await.context("failed to read HTTP 206 body")?;
    if body.len() as u64 != length {
        return Err(RemoteRangeError::InvalidContentRange(format!(
            "expected {length} bytes in HTTP 206 body, got {}",
            body.len()
        ))
        .into());
    }
    Ok(body.to_vec())
}

// ---------------------------------------------------------------------------
// Provider 1: S3-Compatible (S3 / Cloudflare R2 / Backblaze B2 / MinIO / Wasabi)
// ---------------------------------------------------------------------------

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

#[derive(Clone)]
struct S3SigV4Creds {
    region: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

/// Computes AWS SigV4 `Authorization` header headers (`host`, `x-amz-date`, `x-amz-content-sha256`,
/// optional `x-amz-security-token`, and `Authorization`) with `UNSIGNED-PAYLOAD`.
fn build_sigv4_headers(
    method: &Method,
    url: &Url,
    creds: &S3SigV4Creds,
    now_utc: chrono::DateTime<Utc>,
) -> Result<HeaderMap> {
    let host = url
        .host_str()
        .ok_or_else(|| RemoteRangeError::InvalidConfig("S3 URL missing host".into()))?;
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let date_stamp = now_utc.format("%Y%m%d").to_string();
    let amz_date = now_utc.format("%Y%m%dT%H%M%SZ").to_string();
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", creds.region);

    let canonical_uri = aws_uri_encode(url.path(), false);
    let mut query_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, true), aws_uri_encode(&v, true)))
        .collect();
    query_pairs.sort();
    let canonical_query = query_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut signed_headers_list: Vec<(&str, String)> = vec![
        ("host", host_header.clone()),
        ("x-amz-content-sha256", "UNSIGNED-PAYLOAD".to_string()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(ref st) = creds.session_token {
        if !st.trim().is_empty() {
            signed_headers_list.push(("x-amz-security-token", st.trim().to_string()));
        }
    }
    signed_headers_list.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(signed_headers_list.len());
    for (k, v) in &signed_headers_list {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
        signed_header_names.push(*k);
    }
    let signed_headers_str = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\nUNSIGNED-PAYLOAD",
        method.as_str()
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, creds.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={signature}",
        creds.access_key_id
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_static("UNSIGNED-PAYLOAD"),
    );
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)?,
    );
    if let Some(ref st) = creds.session_token {
        if !st.trim().is_empty() {
            headers.insert(
                HeaderName::from_static("x-amz-security-token"),
                HeaderValue::from_str(st.trim())?,
            );
        }
    }
    headers.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_str(&auth_value)?,
    );
    Ok(headers)
}

#[derive(Clone)]
pub struct S3RangeReader {
    client: reqwest::Client,
    target_url: Url,
    sigv4: Option<S3SigV4Creds>,
}

impl S3RangeReader {
    pub fn from_presigned_url(presigned_url: &str) -> Result<Self> {
        let parsed = Url::parse(presigned_url.trim())
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid presigned URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RemoteRangeError::InvalidConfig(
                "presigned URL must use http or https".into(),
            )
            .into());
        }
        Ok(Self {
            client: build_no_redirect_http_client()?,
            target_url: parsed,
            sigv4: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_sigv4(
        endpoint: &str,
        bucket: &str,
        object_key: &str,
        region: &str,
        access_key_id: &str,
        secret_access_key: &str,
        session_token: Option<String>,
        path_style: bool,
    ) -> Result<Self> {
        let mut ep = Url::parse(endpoint.trim())
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid S3 endpoint: {e}")))?;
        if !matches!(ep.scheme(), "http" | "https") {
            return Err(RemoteRangeError::InvalidConfig(
                "S3 endpoint must use http or https".into(),
            )
            .into());
        }
        let clean_bucket = bucket.trim().trim_matches('/');
        let clean_key = object_key.trim().trim_start_matches('/');
        if clean_bucket.is_empty() || clean_key.is_empty() {
            return Err(RemoteRangeError::InvalidConfig(
                "S3 bucket and object_key must be non-empty".into(),
            )
            .into());
        }

        if path_style {
            let base_path = ep.path().trim_end_matches('/');
            ep.set_path(&format!("{base_path}/{clean_bucket}/{clean_key}"));
        } else {
            let host = ep
                .host_str()
                .ok_or_else(|| RemoteRangeError::InvalidConfig("S3 endpoint missing host".into()))?
                .to_string();
            ep.set_host(Some(&format!("{clean_bucket}.{host}")))
                .map_err(|_| RemoteRangeError::InvalidConfig("invalid virtual-host bucket".into()))?;
            let base_path = ep.path().trim_end_matches('/');
            ep.set_path(&format!("{base_path}/{clean_key}"));
        }

        Ok(Self {
            client: build_no_redirect_http_client()?,
            target_url: ep,
            sigv4: Some(S3SigV4Creds {
                region: if region.trim().is_empty() {
                    default_s3_region()
                } else {
                    region.trim().to_string()
                },
                access_key_id: access_key_id.trim().to_string(),
                secret_access_key: secret_access_key.trim().to_string(),
                session_token,
            }),
        })
    }

    fn headers_for(&self, method: &Method) -> Result<HeaderMap> {
        match &self.sigv4 {
            Some(creds) => build_sigv4_headers(method, &self.target_url, creds, Utc::now()),
            None => Ok(HeaderMap::new()),
        }
    }
}

/// Strictly scoped HTTP `206 Range` reader for a verified LAN mDNS peer serving
/// `/downloads/<safe_filename>` (zero redirects, strictly RFC1918/ULA/loopback non-metadata IPs).
#[derive(Clone)]
pub struct LanPeerRangeReader {
    client: reqwest::Client,
    target_url: Url,
    peer_ip: IpAddr,
    peer_label: String,
}

impl LanPeerRangeReader {
    pub fn new(peer_ip: IpAddr, http_port: u16, filename: &str, peer_label: String) -> Result<Self> {
        if !crate::policy::is_lan_or_local_ip(peer_ip) || is_cloud_metadata_ip(peer_ip) {
            return Err(RemoteRangeError::InvalidConfig(format!(
                "LAN peer IP {peer_ip} is not a permitted private/local LAN address"
            ))
            .into());
        }
        if http_port == 0 {
            return Err(RemoteRangeError::InvalidConfig("LAN peer http_port must be > 0".into()).into());
        }
        let clean = filename.trim();
        if clean.is_empty()
            || clean.contains('/')
            || clean.contains('\\')
            || clean.contains("..")
            || clean.contains('?')
            || clean.contains('#')
        {
            return Err(RemoteRangeError::InvalidConfig(format!(
                "unsafe LAN download filename '{filename}'"
            ))
            .into());
        }
        let raw = match peer_ip {
            IpAddr::V4(v4) => format!("http://{v4}:{http_port}/downloads/{clean}"),
            IpAddr::V6(v6) => format!("http://[{v6}]:{http_port}/downloads/{clean}"),
        };
        let target_url = Url::parse(&raw)
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid LAN peer URL: {e}")))?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(1200))
            .timeout(Duration::from_secs(30))
            .build()
            .context("building LAN peer HTTP client")?;
        Ok(Self {
            client,
            target_url,
            peer_ip,
            peer_label,
        })
    }

    pub fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    pub fn peer_label(&self) -> &str {
        &self.peer_label
    }
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets() == [169, 254, 169, 254],
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.octets() == [169, 254, 169, 254])
            .unwrap_or(false),
    }
}

impl RemoteRangeReader for LanPeerRangeReader {
    fn provider_kind(&self) -> RemoteProviderKind {
        RemoteProviderKind::S3Compatible
    }

    fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            let resp = self
                .client
                .head(self.target_url.clone())
                .send()
                .await
                .context("LAN HEAD failed")?;
            if resp.status().is_redirection() {
                return Err(RemoteRangeError::InvalidConfig(
                    "LAN peer redirect rejected".into(),
                )
                .into());
            }
            if !resp.status().is_success() {
                return Err(RemoteRangeError::HttpStatus {
                    status: resp.status().as_u16(),
                    code: "LAN_HEAD_FAILED".into(),
                    message: format!("LAN HEAD returned {}", resp.status()),
                }
                .into());
            }
            if let Some(len) = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Ok(len);
            }
            Err(RemoteRangeError::InvalidContentRange(
                "LAN peer HEAD response missing Content-Length".into(),
            )
            .into())
        })
    }

    fn read_range<'a>(
        &'a self,
        offset: u64,
        length: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            if length == 0 {
                return Ok(Vec::new());
            }
            let end_incl = offset
                .checked_add(length - 1)
                .ok_or_else(|| RemoteRangeError::InvalidConfig("range overflow".into()))?;
            let resp = self
                .client
                .get(self.target_url.clone())
                .header(reqwest::header::RANGE, format!("bytes={offset}-{end_incl}"))
                .send()
                .await
                .context("LAN Range GET failed")?;
            if resp.status() == StatusCode::OK {
                return Err(RemoteRangeError::FullFileReturnedInsteadOfPartial.into());
            }
            if resp.status() != StatusCode::PARTIAL_CONTENT {
                return Err(RemoteRangeError::HttpStatus {
                    status: resp.status().as_u16(),
                    code: "LAN_RANGE_FAILED".into(),
                    message: format!(
                        "LAN peer returned HTTP {} instead of 206 Partial Content",
                        resp.status().as_u16()
                    ),
                }
                .into());
            }
            let bytes = resp.bytes().await.context("LAN Range body read failed")?;
            Ok(bytes.to_vec())
        })
    }
}

impl RemoteRangeReader for S3RangeReader {
    fn provider_kind(&self) -> RemoteProviderKind {
        RemoteProviderKind::S3Compatible
    }

    fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            let hdrs = self.headers_for(&Method::HEAD)?;
            let resp = send_with_range_redirects(
                &self.client,
                Method::HEAD,
                self.target_url.clone(),
                None,
                hdrs,
            )
            .await?;

            if resp.status().is_success() {
                if let Some(len) = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                {
                    return Ok(len);
                }
            } else if resp.status() == StatusCode::UNAUTHORIZED {
                return Err(RemoteRangeError::Unauthorized(
                    "S3/R2/B2 HEAD returned 401 Unauthorized".into(),
                )
                .into());
            }

            // Presigned GET URLs often disallow HEAD (403/405); probe byte 0-0 to read Content-Range total.
            let get_hdrs = self.headers_for(&Method::GET)?;
            let probe = send_with_range_redirects(
                &self.client,
                Method::GET,
                self.target_url.clone(),
                Some((0, 0)),
                get_hdrs,
            )
            .await?;
            let status = probe.status();
            if status == StatusCode::PARTIAL_CONTENT {
                if let Some(cr) = probe
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                {
                    let (_, _, total) = parse_content_range(cr)?;
                    if let Some(t) = total {
                        return Ok(t);
                    }
                }
            }
            let txt = probe.text().await.unwrap_or_default();
            Err(classify_remote_error(
                RemoteProviderKind::S3Compatible,
                status,
                &txt,
            ))
        })
    }

    fn read_range<'a>(
        &'a self,
        offset: u64,
        length: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let hdrs = self.headers_for(&Method::GET)?;
            execute_partial_get(
                &self.client,
                RemoteProviderKind::S3Compatible,
                self.target_url.clone(),
                offset,
                length,
                hdrs,
            )
            .await
        })
    }
}

// ---------------------------------------------------------------------------
// Provider 2: Google Drive (`drive.file` + Picker file_id — CASA-Safe)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct GoogleDriveRangeReader {
    client: reqwest::Client,
    media_url: Url,
    meta_url: Url,
    access_token: String,
}

impl GoogleDriveRangeReader {
    pub fn new(api_base: &str, file_id: &str, access_token: &str, scope: &str) -> Result<Self> {
        let lower_scope = scope.to_ascii_lowercase();
        if lower_scope.contains("drive.readonly") {
            return Err(RemoteRangeError::InsufficientScope(
                "restricted scope drive.readonly is disallowed; use drive.file".into(),
            )
            .into());
        }
        if !lower_scope.contains("drive.file") {
            return Err(RemoteRangeError::InsufficientScope(
                "Google Drive reader requires CASA-safe drive.file scope".into(),
            )
            .into());
        }
        let fid = file_id.trim();
        if fid.is_empty() || fid.contains('/') || fid.contains("..") {
            return Err(
                RemoteRangeError::InvalidConfig("invalid Google Drive file_id".into()).into(),
            );
        }
        let tok = access_token.trim();
        if tok.is_empty() {
            return Err(
                RemoteRangeError::Unauthorized("missing Google Drive access_token".into()).into(),
            );
        }
        let base = api_base.trim().trim_end_matches('/');
        let media_url = Url::parse(&format!("{base}/drive/v3/files/{fid}?alt=media"))
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid api_base: {e}")))?;
        let meta_url = Url::parse(&format!("{base}/drive/v3/files/{fid}?fields=id,name,size"))
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid api_base: {e}")))?;

        Ok(Self {
            client: build_no_redirect_http_client()?,
            media_url,
            meta_url,
            access_token: tok.to_string(),
        })
    }

    fn bearer_headers(&self) -> Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&format!("Bearer {}", self.access_token))?,
        );
        Ok(h)
    }
}

impl RemoteRangeReader for GoogleDriveRangeReader {
    fn provider_kind(&self) -> RemoteProviderKind {
        RemoteProviderKind::GoogleDrive
    }

    fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            let hdrs = self.bearer_headers()?;
            // Try metadata endpoint first (returns {"size": "..."}), then fallback to Range 0-0 on alt=media.
            if let Ok(resp) = send_with_range_redirects(
                &self.client,
                Method::GET,
                self.meta_url.clone(),
                None,
                hdrs.clone(),
            )
            .await
            {
                let st = resp.status();
                if st.is_success() {
                    if let Ok(raw) = resp.bytes().await {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                            if let Some(sz) = val.get("size").and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            }) {
                                return Ok(sz);
                            }
                        }
                    }
                } else if st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN {
                    let txt = resp.text().await.unwrap_or_default();
                    return Err(classify_remote_error(
                        RemoteProviderKind::GoogleDrive,
                        st,
                        &txt,
                    ));
                }
            }

            let probe = send_with_range_redirects(
                &self.client,
                Method::GET,
                self.media_url.clone(),
                Some((0, 0)),
                hdrs,
            )
            .await?;
            let st = probe.status();
            if st == StatusCode::PARTIAL_CONTENT {
                if let Some(cr) = probe
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                {
                    let (_, _, total) = parse_content_range(cr)?;
                    if let Some(t) = total {
                        return Ok(t);
                    }
                }
            }
            let txt = probe.text().await.unwrap_or_default();
            Err(classify_remote_error(
                RemoteProviderKind::GoogleDrive,
                st,
                &txt,
            ))
        })
    }

    fn read_range<'a>(
        &'a self,
        offset: u64,
        length: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let hdrs = self.bearer_headers()?;
            execute_partial_get(
                &self.client,
                RemoteProviderKind::GoogleDrive,
                self.media_url.clone(),
                offset,
                length,
                hdrs,
            )
            .await
        })
    }
}

// ---------------------------------------------------------------------------
// Provider 3: Microsoft OneDrive (Graph 2-step @microsoft.graph.downloadUrl)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum OneDriveTarget {
    DriveItem(String),
    ShareItem(String),
}

#[derive(Clone)]
struct CachedOneDriveDownload {
    download_url: Url,
    size_bytes: Option<u64>,
}

#[derive(Clone)]
pub struct OneDriveRangeReader {
    client: reqwest::Client,
    graph_item_url: Url,
    access_token: String,
    cached: Arc<RwLock<Option<CachedOneDriveDownload>>>,
}

impl OneDriveRangeReader {
    pub fn new(
        graph_base: &str,
        target: OneDriveTarget,
        access_token: &str,
        scope: &str,
    ) -> Result<Self> {
        let lower_scope = scope.to_ascii_lowercase();
        if !lower_scope.contains("files.read") {
            return Err(RemoteRangeError::InsufficientScope(
                "OneDrive reader requires Files.Read.Selected or Files.Read scope".into(),
            )
            .into());
        }
        let tok = access_token.trim();
        if tok.is_empty() {
            return Err(
                RemoteRangeError::Unauthorized("missing OneDrive Graph access_token".into()).into(),
            );
        }
        let base = graph_base.trim().trim_end_matches('/');
        let raw_url = match target {
            OneDriveTarget::DriveItem(id) => {
                let clean = id.trim();
                if clean.is_empty() || clean.contains('/') || clean.contains("..") {
                    return Err(RemoteRangeError::InvalidConfig(
                        "invalid OneDrive item_id".into(),
                    )
                    .into());
                }
                format!("{base}/v1.0/me/drive/items/{clean}?$select=id,name,size,@microsoft.graph.downloadUrl")
            }
            OneDriveTarget::ShareItem(sid) => {
                let clean = sid.trim();
                if clean.is_empty() || clean.contains('/') || clean.contains("..") {
                    return Err(RemoteRangeError::InvalidConfig(
                        "invalid OneDrive share_id".into(),
                    )
                    .into());
                }
                format!("{base}/v1.0/shares/{clean}/driveItem?$select=id,name,size,@microsoft.graph.downloadUrl")
            }
        };
        let graph_item_url = Url::parse(&raw_url)
            .map_err(|e| RemoteRangeError::InvalidConfig(format!("invalid graph_base: {e}")))?;
        Ok(Self {
            client: build_no_redirect_http_client()?,
            graph_item_url,
            access_token: tok.to_string(),
            cached: Arc::new(RwLock::new(None)),
        })
    }

    async fn resolve_download_target(&self, force_refresh: bool) -> Result<CachedOneDriveDownload> {
        if !force_refresh {
            if let Some(hit) = self.cached.read().clone() {
                return Ok(hit);
            }
        }

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&format!("Bearer {}", self.access_token))?,
        );
        let resp = send_with_range_redirects(
            &self.client,
            Method::GET,
            self.graph_item_url.clone(),
            None,
            hdrs,
        )
        .await?;

        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(classify_remote_error(
                RemoteProviderKind::OneDrive,
                status,
                &txt,
            ));
        }

        let raw_body = resp
            .bytes()
            .await
            .context("failed to read Microsoft Graph item metadata")?;
        let payload: serde_json::Value = serde_json::from_slice(&raw_body)
            .context("invalid JSON from Microsoft Graph item metadata")?;
        let dl_str = payload
            .get("@microsoft.graph.downloadUrl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RemoteRangeError::InvalidConfig(
                    "OneDrive metadata missing @microsoft.graph.downloadUrl".into(),
                )
            })?;
        let download_url = Url::parse(dl_str).map_err(|e| {
            RemoteRangeError::InvalidConfig(format!("invalid @microsoft.graph.downloadUrl: {e}"))
        })?;
        let size_bytes = payload.get("size").and_then(|v| v.as_u64());
        let resolved = CachedOneDriveDownload {
            download_url,
            size_bytes,
        };
        *self.cached.write() = Some(resolved.clone());
        Ok(resolved)
    }
}

impl RemoteRangeReader for OneDriveRangeReader {
    fn provider_kind(&self) -> RemoteProviderKind {
        RemoteProviderKind::OneDrive
    }

    fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(async move {
            let resolved = self.resolve_download_target(false).await?;
            if let Some(sz) = resolved.size_bytes {
                return Ok(sz);
            }
            // Fallback probe without Authorization against pre-authenticated downloadUrl.
            let probe = send_with_range_redirects(
                &self.client,
                Method::GET,
                resolved.download_url,
                Some((0, 0)),
                HeaderMap::new(),
            )
            .await?;
            let st = probe.status();
            if st == StatusCode::PARTIAL_CONTENT {
                if let Some(cr) = probe
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                {
                    let (_, _, total) = parse_content_range(cr)?;
                    if let Some(t) = total {
                        return Ok(t);
                    }
                }
            }
            let txt = probe.text().await.unwrap_or_default();
            Err(classify_remote_error(
                RemoteProviderKind::OneDrive,
                st,
                &txt,
            ))
        })
    }

    fn read_range<'a>(
        &'a self,
        offset: u64,
        length: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            // Step 2: NEVER send Authorization header to pre-authenticated @microsoft.graph.downloadUrl!
            let target = self.resolve_download_target(false).await?;
            match execute_partial_get(
                &self.client,
                RemoteProviderKind::OneDrive,
                target.download_url,
                offset,
                length,
                HeaderMap::new(),
            )
            .await
            {
                Ok(bytes) => Ok(bytes),
                Err(err) => {
                    // Refresh expired downloadUrl once on 401/403.
                    let should_refresh = matches!(
                        err.downcast_ref::<RemoteRangeError>(),
                        Some(RemoteRangeError::Unauthorized(_))
                            | Some(RemoteRangeError::HttpStatus { status: 403, .. })
                    );
                    if !should_refresh {
                        return Err(err);
                    }
                    let refreshed = self.resolve_download_target(true).await?;
                    execute_partial_get(
                        &self.client,
                        RemoteProviderKind::OneDrive,
                        refreshed.download_url,
                        offset,
                        length,
                        HeaderMap::new(),
                    )
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// `.zim.idx` Bounds Validation, Fetching & PACE Bullseye Span Coalescing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedSpan {
    pub start: u64,
    pub length: u64,
    pub slices: Vec<TileSliceRef>,
}

/// Validates every requested [`TileSliceRef`] against `remote_total_size` before issuing range fetches.
pub fn validate_slice_bounds(slices: &[TileSliceRef], remote_total_size: u64) -> Result<()> {
    for s in slices {
        if s.length == 0 {
            return Err(RemoteRangeError::OutOfBoundsSlice {
                offset: s.offset,
                length: s.length,
                total_size: remote_total_size,
            }
            .into());
        }
        let end = s.offset.checked_add(s.length);
        if end.is_none() || end.unwrap() > remote_total_size {
            return Err(RemoteRangeError::OutOfBoundsSlice {
                offset: s.offset,
                length: s.length,
                total_size: remote_total_size,
            }
            .into());
        }
    }
    Ok(())
}

/// Coalesces nearby tile byte ranges into batched `HTTP 206` spans bounded by
/// `max_gap_bytes` (default `64 KiB`) and `max_span_bytes` (default `4 MiB`).
pub fn coalesce_tile_spans(
    slices: &[TileSliceRef],
    max_gap_bytes: u64,
    max_span_bytes: usize,
) -> Vec<CoalescedSpan> {
    if slices.is_empty() {
        return Vec::new();
    }
    let mut sorted = slices.to_vec();
    sorted.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.length.cmp(&b.length))
            .then_with(|| a.tier.cmp(&b.tier))
            .then_with(|| a.z.cmp(&b.z))
            .then_with(|| a.x.cmp(&b.x))
            .then_with(|| a.y.cmp(&b.y))
    });

    let cap = max_span_bytes.max(1) as u64;
    let mut spans: Vec<CoalescedSpan> = Vec::new();

    for slice in sorted {
        let slice_end = match slice.offset.checked_add(slice.length) {
            Some(e) if slice.length > 0 => e,
            _ => continue,
        };
        if let Some(last) = spans.last_mut() {
            let last_end = last.start + last.length;
            let new_end = last_end.max(slice_end);
            let new_len = new_end - last.start;
            if slice.offset <= last_end.saturating_add(max_gap_bytes) && new_len <= cap {
                last.length = new_len;
                last.slices.push(slice);
                continue;
            }
        }
        spans.push(CoalescedSpan {
            start: slice.offset,
            length: slice.length,
            slices: vec![slice],
        });
    }
    spans
}

/// Fetches and parses a remote `.zim.idx` file via `HTTP 206` while enforcing [`MAX_REMOTE_IDX_BYTES`].
pub async fn fetch_remote_zim_idx(reader: &dyn RemoteRangeReader) -> Result<ZimSpatialIndex> {
    let idx_size = reader.head_size().await?;
    if idx_size == 0 {
        return Err(
            RemoteRangeError::InvalidConfig("remote .zim.idx is empty (0 bytes)".into()).into(),
        );
    }
    if idx_size > MAX_REMOTE_IDX_BYTES {
        return Err(RemoteRangeError::IdxTooLarge {
            size: idx_size,
            max: MAX_REMOTE_IDX_BYTES,
        }
        .into());
    }

    let mut raw = Vec::with_capacity(idx_size as usize);
    let chunk_cap = DEFAULT_COALESCE_MAX_SPAN_BYTES as u64;
    let mut off = 0u64;
    while off < idx_size {
        let len = (idx_size - off).min(chunk_cap);
        let part = reader.read_range(off, len).await?;
        raw.extend_from_slice(&part);
        off += len;
    }

    let idx: ZimSpatialIndex = serde_json::from_slice(&raw)
        .context("failed to parse remote .zim.idx JSON payload")?;
    Ok(idx)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSlicePullStats {
    pub remote_zim_size_bytes: u64,
    pub tiles_pulled: usize,
    #[serde(default)]
    pub reused_local_tiles: usize,
    pub span_count: usize,
    pub raw_tile_bytes: u64,
    pub coalesced_transfer_bytes: u64,
    pub transfer_efficiency: f64,
}

#[derive(Debug, Clone)]
pub struct SlicePullProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub tiles_pulled: usize,
    pub reused_local_tiles: usize,
    pub spans_done: usize,
    pub spans_total: usize,
}

fn normalize_tile_dedup_key(raw_key: &str) -> String {
    let mut s = raw_key.trim_start_matches('/').to_string();
    if let Some(rest) = s.strip_prefix("tiles/") {
        s = rest.to_string();
    }
    for ext in [".webp", ".png", ".jpg", ".jpeg", ".pbf", ".mvt"] {
        if let Some(stem) = s.strip_suffix(ext) {
            s = stem.to_string();
            break;
        }
    }
    s
}

fn union_bounds(a: Option<[f64; 4]>, b: Option<[f64; 4]>) -> Option<[f64; 4]> {
    match (a, b) {
        (Some(x), Some(y)) => Some([
            x[0].min(y[0]),
            x[1].min(y[1]),
            x[2].max(y[2]),
            x[3].max(y[3]),
        ]),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Executes coalesced `HTTP 206` reads for `slices`, validates bounds and optional BLAKE3/SHA-256
/// expectations, and writes a self-contained openZIM 6.2/6.3 `.zim` archive via [`write_minimal_zim`].
/// When `out_path` already exists as a valid `.zim`, performs an **additive delta-merge** (skipping
/// already-cached local tiles and atomically writing the merged union via temp file + rename).
pub async fn pull_remote_slices_to_zim(
    reader: &dyn RemoteRangeReader,
    slices: &[TileSliceRef],
    max_gap_bytes: u64,
    max_span_bytes: usize,
    out_path: &Path,
    metadata: &MinimalZimMetadata,
    expected_tile_blake3: Option<&HashMap<String, String>>,
) -> Result<(u64, RemoteSlicePullStats)> {
    pull_remote_slices_to_zim_with_progress(
        reader,
        slices,
        max_gap_bytes,
        max_span_bytes,
        out_path,
        metadata,
        expected_tile_blake3,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn pull_remote_slices_to_zim_with_progress(
    reader: &dyn RemoteRangeReader,
    slices: &[TileSliceRef],
    max_gap_bytes: u64,
    max_span_bytes: usize,
    out_path: &Path,
    metadata: &MinimalZimMetadata,
    expected_tile_blake3: Option<&HashMap<String, String>>,
    on_progress: Option<Arc<dyn Fn(SlicePullProgress) + Send + Sync>>,
) -> Result<(u64, RemoteSlicePullStats)> {
    if slices.is_empty() {
        bail!(
            "empty slice: 0 matching tiles found in remote .zim.idx for requested area (refusing to write empty stub .zim; download full pack instead)"
        );
    }

    // Additive delta-merge: if `out_path` already exists and is a valid readable OpenZIM archive,
    // load its existing local tiles so overlapping PACE slices only fetch missing delta spans.
    let mut existing_tiles: Vec<(String, Vec<u8>)> = Vec::new();
    let mut existing_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut existing_bounds: Option<[f64; 4]> = None;
    if out_path.is_file() {
        if let Ok(existing_arch) = crate::zim_reader::ZimArchive::open(out_path) {
            if let Ok((cfg_bytes, _)) = existing_arch.get_content("map-config.json") {
                if let Ok(cfg_val) = serde_json::from_slice::<serde_json::Value>(&cfg_bytes) {
                    if let Some(arr) = cfg_val.get("bounds").and_then(|v| v.as_array()) {
                        if arr.len() == 4 {
                            if let (Some(w), Some(s), Some(e), Some(n)) = (
                                arr[0].as_f64(),
                                arr[1].as_f64(),
                                arr[2].as_f64(),
                                arr[3].as_f64(),
                            ) {
                                existing_bounds = Some([w, s, e, n]);
                            }
                        }
                    }
                }
            }
            if let Ok(loaded) = existing_arch.iter_content_tiles() {
                for (path, bytes) in loaded {
                    existing_keys.insert(normalize_tile_dedup_key(&path));
                    existing_tiles.push((path, bytes));
                }
            }
        }
    }

    let mut missing_slices: Vec<TileSliceRef> = Vec::with_capacity(slices.len());
    let mut reused_local_tiles = 0usize;
    for s in slices {
        let key = format!("{}/{}/{}/{}", s.tier, s.z, s.x, s.y);
        if existing_keys.contains(&normalize_tile_dedup_key(&key)) {
            reused_local_tiles += 1;
        } else {
            missing_slices.push(s.clone());
        }
    }

    // Short-circuit if 100% of requested tiles are already present locally!
    if missing_slices.is_empty() && !existing_tiles.is_empty() {
        let existing_len = fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
        if let Some(ref cb) = on_progress {
            cb(SlicePullProgress {
                bytes_downloaded: 0,
                total_bytes: 0,
                tiles_pulled: 0,
                reused_local_tiles,
                spans_done: 0,
                spans_total: 0,
            });
        }
        return Ok((
            existing_len,
            RemoteSlicePullStats {
                remote_zim_size_bytes: existing_len,
                tiles_pulled: 0,
                reused_local_tiles,
                span_count: 0,
                raw_tile_bytes: 0,
                coalesced_transfer_bytes: 0,
                transfer_efficiency: 1.0,
            },
        ));
    }

    let remote_total_size = reader.head_size().await?;
    validate_slice_bounds(&missing_slices, remote_total_size)?;

    let spans = coalesce_tile_spans(&missing_slices, max_gap_bytes, max_span_bytes);
    let total_expected_bytes: u64 = spans.iter().map(|sp| sp.length).sum();
    let spans_total = spans.len();
    let mut newly_fetched: Vec<(String, Vec<u8>)> = Vec::with_capacity(missing_slices.len());
    let mut raw_tile_bytes = 0u64;
    let mut coalesced_transfer_bytes = 0u64;

    if let Some(ref cb) = on_progress {
        cb(SlicePullProgress {
            bytes_downloaded: 0,
            total_bytes: total_expected_bytes,
            tiles_pulled: 0,
            reused_local_tiles,
            spans_done: 0,
            spans_total,
        });
    }

    for (span_idx, span) in spans.iter().enumerate() {
        let buf = reader.read_range(span.start, span.length).await?;
        coalesced_transfer_bytes = coalesced_transfer_bytes.saturating_add(buf.len() as u64);
        for s in &span.slices {
            let rel_start = (s.offset - span.start) as usize;
            let rel_end = rel_start + (s.length as usize);
            if rel_end > buf.len() {
                bail!("internal span slice bounds error");
            }
            let tile_bytes = buf[rel_start..rel_end].to_vec();
            let tile_key = format!("{}/{}/{}/{}", s.tier, s.z, s.x, s.y);
            if let Some(expected_map) = expected_tile_blake3 {
                if let Some(expected_hex) = expected_map.get(&tile_key) {
                    let actual_hex = blake3::hash(&tile_bytes).to_hex().to_string();
                    if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
                        return Err(RemoteRangeError::ChecksumMismatch {
                            expected: expected_hex.clone(),
                            actual: actual_hex,
                        }
                        .into());
                    }
                }
            }
            raw_tile_bytes = raw_tile_bytes.saturating_add(tile_bytes.len() as u64);
            newly_fetched.push((tile_key, tile_bytes));
        }
        if let Some(ref cb) = on_progress {
            cb(SlicePullProgress {
                bytes_downloaded: coalesced_transfer_bytes,
                total_bytes: total_expected_bytes,
                tiles_pulled: newly_fetched.len(),
                reused_local_tiles,
                spans_done: span_idx + 1,
                spans_total,
            });
        }
    }

    let tiles_pulled = newly_fetched.len();
    let mut merged_tiles: Vec<(String, Vec<u8>)> =
        Vec::with_capacity(existing_tiles.len() + newly_fetched.len());
    merged_tiles.extend(existing_tiles);
    merged_tiles.extend(newly_fetched);

    let mut merged_meta = metadata.clone();
    merged_meta.bounds = union_bounds(existing_bounds, metadata.bounds);

    // Atomic write via sibling temp file + rename so concurrent readers never observe a half-written ZIM.
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        out_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("slice.zim"),
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = out_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    let write_res = write_minimal_zim(&tmp_path, &merged_meta, &merged_tiles);
    let zim_size = match write_res {
        Ok(sz) => {
            if let Err(err) = fs::rename(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err.into());
            }
            sz
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    let efficiency = if coalesced_transfer_bytes > 0 {
        (raw_tile_bytes as f64 / coalesced_transfer_bytes as f64).min(1.0)
    } else {
        1.0
    };

    Ok((
        zim_size,
        RemoteSlicePullStats {
            remote_zim_size_bytes: remote_total_size,
            tiles_pulled,
            reused_local_tiles,
            span_count: spans.len(),
            raw_tile_bytes,
            coalesced_transfer_bytes,
            transfer_efficiency: (efficiency * 10000.0).round() / 10000.0,
        },
    ))
}

// ---------------------------------------------------------------------------
// Inline RFC 1321 MD5 Helper + Pure-Rust Minimal OpenZIM 6.2/6.3 Writer
// ---------------------------------------------------------------------------

/// Computes a 16-byte RFC 1321 MD5 digest for the OpenZIM `checksumPos` trailer.
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);

    for chunk in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinimalZimMetadata {
    pub name: String,
    pub title: String,
    pub creator: String,
    pub publisher: String,
    pub date: String,
    pub description: String,
    pub language: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub bounds: Option<[f64; 4]>,
    #[serde(default)]
    pub map_config_json: Option<String>,
}

impl Default for MinimalZimMetadata {
    fn default() -> Self {
        Self {
            name: "nosignal_slice".to_string(),
            title: "NoSignalMaps Slice".to_string(),
            creator: "NoSignalMaps".to_string(),
            publisher: "NoSignalMaps".to_string(),
            date: Utc::now().format("%Y-%m-%d").to_string(),
            description: "Partial OpenZIM tile slice".to_string(),
            language: "eng".to_string(),
            region: None,
            bounds: None,
            map_config_json: None,
        }
    }
}

struct ZimRawEntry {
    namespace: u8,
    url: String,
    title: String,
    mime: String,
    payload: Vec<u8>,
}

fn infer_tile_path_and_mime(tile_key: &str, payload: &[u8]) -> (String, String) {
    let clean = tile_key.trim_start_matches('/');
    let has_ext = clean.ends_with(".webp")
        || clean.ends_with(".png")
        || clean.ends_with(".jpg")
        || clean.ends_with(".jpeg")
        || clean.ends_with(".pbf")
        || clean.ends_with(".mvt");

    let is_png = payload.starts_with(b"\x89PNG\r\n\x1a\n");
    let is_jpg = payload.starts_with(&[0xFF, 0xD8, 0xFF]);
    let is_webp = payload.len() >= 12 && &payload[0..4] == b"RIFF" && &payload[8..12] == b"WEBP";
    let is_gzip = payload.len() >= 2 && payload[0] == 0x1F && payload[1] == 0x8B;
    let is_vector_tier = clean.starts_with("streets/")
        || clean.starts_with("tiles/streets/")
        || clean.starts_with("streetzim/")
        || clean.starts_with("tiles/streetzim/")
        || clean.starts_with("land-tiles/")
        || clean.starts_with("vector/")
        || clean.starts_with("tiles/vector/")
        || clean.starts_with("contours/")
        || clean.starts_with("tiles/contours/");

    let infer_ext = || -> &'static str {
        if is_png {
            "png"
        } else if is_jpg {
            "jpg"
        } else if is_webp {
            "webp"
        } else if is_vector_tier || is_gzip {
            "pbf"
        } else {
            "webp"
        }
    };

    let path = if clean.starts_with("tiles/") || clean.starts_with("land-tiles/") {
        if has_ext {
            clean.to_string()
        } else {
            format!("{clean}.{}", infer_ext())
        }
    } else if has_ext {
        format!("tiles/{clean}")
    } else {
        format!("tiles/{clean}.{}", infer_ext())
    };

    let mime = if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".pbf") || path.ends_with(".mvt") {
        "application/x-protobuf"
    } else {
        "image/webp"
    };
    (path, mime.to_string())
}

fn build_inferred_slice_map_config(
    out_path: &Path,
    meta: &MinimalZimMetadata,
    resolved_tiles: &[(String, String)],
) -> String {
    let fname = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&meta.name);
    let mut project = crate::zim_scan::infer_project(fname);
    if project == "other" || project == "terrazim" {
        let fallback_proj = crate::zim_scan::infer_project(&format!("{}.zim", meta.name));
        if fallback_proj != "terrazim" && fallback_proj != "other" {
            project = fallback_proj;
        }
    }

    let mut sources = serde_json::Map::new();
    let mut has_imagery = false;
    let mut has_streets = false;
    let mut has_terrain_base = false;
    let mut has_terrain_lidar = false;
    let mut has_marine = false;
    let mut min_zoom: Option<u32> = None;
    let mut max_zoom: Option<u32> = None;

    for (path, _) in resolved_tiles {
        let ext = path
            .rsplit('.')
            .next()
            .filter(|e| matches!(*e, "webp" | "png" | "jpg" | "jpeg" | "pbf" | "mvt"))
            .unwrap_or("webp");
        let parts: Vec<&str> = path.split('/').collect();
        // Extract zoom from tiles/<tier>/<z>/<x>/<y> or tiles/<z>/<x>/<y>
        let z_opt = if parts.len() >= 5 && parts[0] == "tiles" {
            parts[2].parse::<u32>().ok()
        } else if parts.len() >= 4 && parts[0] == "tiles" {
            parts[1].parse::<u32>().ok()
        } else {
            None
        };
        if let Some(z) = z_opt {
            min_zoom = Some(min_zoom.map_or(z, |cur| cur.min(z)));
            max_zoom = Some(max_zoom.map_or(z, |cur| cur.max(z)));
        }

        if path.starts_with("tiles/imagery/") {
            has_imagery = true;
            sources
                .entry("imagery".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("tiles/imagery/{{z}}/{{x}}/{{y}}.{ext}")));
        } else if path.starts_with("tiles/streets/") {
            has_streets = true;
            let tmpl = format!("tiles/streets/{{z}}/{{x}}/{{y}}.{ext}");
            sources
                .entry("vector".to_string())
                .or_insert_with(|| serde_json::Value::String(tmpl.clone()));
            sources
                .entry("openmaptiles".to_string())
                .or_insert_with(|| serde_json::Value::String(tmpl.clone()));
            sources
                .entry("tiles".to_string())
                .or_insert_with(|| serde_json::Value::String(tmpl));
        } else if path.starts_with("tiles/terrain-base/") {
            has_terrain_base = true;
            sources
                .entry("terrainBase".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("tiles/terrain-base/{{z}}/{{x}}/{{y}}.{ext}")));
        } else if path.starts_with("tiles/terrain-lidar/") {
            has_terrain_lidar = true;
            sources
                .entry("terrainLidar".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("tiles/terrain-lidar/{{z}}/{{x}}/{{y}}.{ext}")));
        } else if path.starts_with("tiles/terrain-uhd/") {
            has_terrain_lidar = true;
            sources
                .entry("terrainLidar".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("tiles/terrain-uhd/{{z}}/{{x}}/{{y}}.{ext}")));
        } else if path.starts_with("tiles/terrain-30m-compare/") {
            sources
                .entry("terrain30m".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("tiles/terrain-30m-compare/{{z}}/{{x}}/{{y}}.{ext}")));
        } else if path.starts_with("tiles/marine/") || path.starts_with("tiles/terrain-s102/") {
            has_marine = true;
            let prefix = if path.starts_with("tiles/terrain-s102/") {
                "tiles/terrain-s102"
            } else {
                "tiles/marine"
            };
            sources
                .entry("marine".to_string())
                .or_insert_with(|| serde_json::Value::String(format!("{prefix}/{{z}}/{{x}}/{{y}}.{ext}")));
        }
    }

    if project == "terrazim" {
        if has_imagery && !has_terrain_base && !has_terrain_lidar {
            project = "imagery";
        } else if has_streets && !has_terrain_base && !has_terrain_lidar {
            project = "streetzim";
        } else if has_marine && !has_terrain_base && !has_terrain_lidar {
            project = "marinezim";
        }
    }

    let layer_kind = match project {
        "streetzim" => "streetzim",
        "imagery" => "imagery",
        "trails" => "trails",
        "pois" => "pois",
        "marinezim" => "marinezim",
        "boundaries" => "boundaries",
        "landcover" => "landcover",
        "basemap" => "basemap",
        "routing" => "routing",
        "addresses" => "addresses",
        _ => {
            if has_terrain_lidar && !has_terrain_base && min_zoom.unwrap_or(0) >= 16 {
                "terrain-uhd"
            } else {
                "terrazim"
            }
        }
    };

    let mut cfg = serde_json::json!({
        "schema": "openmapzim.map-config.v1",
        "dataOnly": true,
        "project": project,
        "layerKind": layer_kind,
        "region": meta.region.as_deref().unwrap_or(&meta.name),
        "title": meta.title,
        "bounds": meta.bounds,
        "tileCount": resolved_tiles.len(),
        "sources": serde_json::Value::Object(sources),
    });
    if let Some(obj) = cfg.as_object_mut() {
        if let Some(z) = min_zoom {
            obj.insert("minZoom".to_string(), serde_json::json!(z));
        }
        if let Some(z) = max_zoom {
            obj.insert("maxZoom".to_string(), serde_json::json!(z));
        }
    }
    cfg.to_string()
}

/// Writes a structurally valid openZIM 6.2 archive (`ZIM\x04`, uncompressed cluster,
/// lexicographically sorted `urlPtrPos`/`titlePtrPos`, required `M/` metadata, and trailing
/// 16-byte MD5 checksum at `checksumPos`) readable directly by `libzim.reader.Archive`.
pub fn write_minimal_zim(
    out_path: &Path,
    meta: &MinimalZimMetadata,
    tiles: &[(String, Vec<u8>)],
) -> Result<u64> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut entries: Vec<ZimRawEntry> = Vec::with_capacity(tiles.len() + 9);
    let mut seen_keys: BTreeMap<(u8, String), ()> = BTreeMap::new();

    let mut push_entry = |ns: u8, url: String, title: String, mime: String, payload: Vec<u8>| {
        if seen_keys.insert((ns, url.clone()), ()).is_none() {
            entries.push(ZimRawEntry {
                namespace: ns,
                url,
                title,
                mime,
                payload,
            });
        }
    };

    // Required openZIM M/ metadata entries
    push_entry(
        b'M',
        "Creator".into(),
        String::new(),
        "text/plain".into(),
        meta.creator.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Date".into(),
        String::new(),
        "text/plain".into(),
        meta.date.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Description".into(),
        String::new(),
        "text/plain".into(),
        meta.description.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Language".into(),
        String::new(),
        "text/plain".into(),
        meta.language.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Name".into(),
        String::new(),
        "text/plain".into(),
        meta.name.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Publisher".into(),
        String::new(),
        "text/plain".into(),
        meta.publisher.as_bytes().to_vec(),
    );
    push_entry(
        b'M',
        "Title".into(),
        String::new(),
        "text/plain".into(),
        meta.title.as_bytes().to_vec(),
    );

    // Minimal C/index.html & C/map-config.json
    let stub_html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        meta.title, meta.title, meta.description
    );
    push_entry(
        b'C',
        "index.html".into(),
        meta.title.clone(),
        "text/html".into(),
        stub_html.into_bytes(),
    );

    let resolved_tiles: Vec<(String, String)> = tiles
        .iter()
        .map(|(tile_key, bytes)| infer_tile_path_and_mime(tile_key, bytes))
        .collect();

    let cfg_json = match &meta.map_config_json {
        Some(s) if !s.trim().is_empty() => s.clone(),
        _ => build_inferred_slice_map_config(out_path, meta, &resolved_tiles),
    };
    push_entry(
        b'C',
        "map-config.json".into(),
        String::new(),
        "application/json".into(),
        cfg_json.into_bytes(),
    );

    for ((path, mime), (_, bytes)) in resolved_tiles.into_iter().zip(tiles.iter()) {
        push_entry(b'C', path, String::new(), mime, bytes.clone());
    }

    // Sort lexicographically by (namespace_byte, url_bytes) for urlPtrPos invariant.
    entries.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.url.as_bytes().cmp(b.url.as_bytes()))
    });

    // Build MIME list sorted deterministically
    let mut mime_set: BTreeMap<String, u16> = BTreeMap::new();
    for e in &entries {
        mime_set.entry(e.mime.clone()).or_insert(0);
    }
    let mut mime_list: Vec<String> = Vec::with_capacity(mime_set.len());
    for (idx, (m, slot)) in mime_set.iter_mut().enumerate() {
        *slot = idx as u16;
        mime_list.push(m.clone());
    }

    let mut mime_blob = Vec::new();
    for m in &mime_list {
        mime_blob.extend_from_slice(m.as_bytes());
        mime_blob.push(0);
    }
    mime_blob.push(0); // final \0\0 terminator

    let entry_count = entries.len();
    let total_payload_bytes: u64 = entries.iter().map(|e| e.payload.len() as u64).sum();
    let use_extended = total_payload_bytes
        .saturating_add(((entry_count + 1) * 4) as u64)
        >= u32::MAX as u64;
    let offset_elem_size: u64 = if use_extended { 8 } else { 4 };
    let cluster_info_byte: u8 = if use_extended { 0x10 } else { 0x00 };

    let mime_list_pos: u64 = 80;
    let dir_start_pos: u64 = mime_list_pos + mime_blob.len() as u64;

    let mut dir_records: Vec<Vec<u8>> = Vec::with_capacity(entry_count);
    let mut dir_offsets: Vec<u64> = Vec::with_capacity(entry_count);
    let mut cursor = dir_start_pos;

    for (blob_idx, e) in entries.iter().enumerate() {
        dir_offsets.push(cursor);
        let mime_idx = *mime_set.get(&e.mime).unwrap();
        let mut rec = Vec::with_capacity(16 + e.url.len() + e.title.len() + 2);
        rec.extend_from_slice(&mime_idx.to_le_bytes());
        rec.push(0u8); // parameter_len = 0
        rec.push(e.namespace);
        rec.extend_from_slice(&0u32.to_le_bytes()); // revision = 0
        rec.extend_from_slice(&0u32.to_le_bytes()); // cluster_number = 0
        rec.extend_from_slice(&(blob_idx as u32).to_le_bytes()); // blob_number
        rec.extend_from_slice(e.url.as_bytes());
        rec.push(0);
        rec.extend_from_slice(e.title.as_bytes());
        rec.push(0);
        cursor += rec.len() as u64;
        dir_records.push(rec);
    }

    let url_ptr_pos = cursor;
    let title_ptr_pos = url_ptr_pos + (entry_count as u64) * 8;
    let cluster_ptr_pos = title_ptr_pos + (entry_count as u64) * 4;
    let cluster_pos = cluster_ptr_pos + 8; // 1 cluster

    let cluster_table_bytes = (entry_count as u64 + 1) * offset_elem_size;
    let checksum_pos = cluster_pos + 1 + cluster_table_bytes + total_payload_bytes;

    // titlePtrPos entries: u32 indices into urlPtrPos sorted lexicographically by (namespace, title-or-url).
    let mut title_indices: Vec<usize> = (0..entry_count).collect();
    title_indices.sort_by(|&ia, &ib| {
        let a = &entries[ia];
        let b = &entries[ib];
        let ta = if a.title.is_empty() {
            a.url.as_bytes()
        } else {
            a.title.as_bytes()
        };
        let tb = if b.title.is_empty() {
            b.url.as_bytes()
        } else {
            b.title.as_bytes()
        };
        a.namespace.cmp(&b.namespace).then_with(|| ta.cmp(tb))
    });

    let main_page_idx = entries
        .iter()
        .position(|e| e.namespace == b'C' && e.url == "index.html")
        .map(|i| i as u32)
        .unwrap_or(u32::MAX);

    let uuid_seed = Sha256::digest(
        format!("{}:{}:{}", meta.name, meta.date, entries.len()).as_bytes(),
    );
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&uuid_seed[..16]);

    // Assemble entire archive buffer so we can stream-hash MD5 over [0..checksumPos] accurately
    let mut prefix_buf = Vec::with_capacity(cluster_pos as usize);
    // 80-byte OpenZIM 6.2 Header
    prefix_buf.extend_from_slice(&[b'Z', b'I', b'M', 0x04]);
    prefix_buf.extend_from_slice(&6u16.to_le_bytes()); // majorVersion = 6
    prefix_buf.extend_from_slice(&2u16.to_le_bytes()); // minorVersion = 2
    prefix_buf.extend_from_slice(&uuid);
    prefix_buf.extend_from_slice(&(entry_count as u32).to_le_bytes());
    prefix_buf.extend_from_slice(&1u32.to_le_bytes()); // clusterCount = 1
    prefix_buf.extend_from_slice(&url_ptr_pos.to_le_bytes());
    prefix_buf.extend_from_slice(&title_ptr_pos.to_le_bytes());
    prefix_buf.extend_from_slice(&cluster_ptr_pos.to_le_bytes());
    prefix_buf.extend_from_slice(&mime_list_pos.to_le_bytes());
    prefix_buf.extend_from_slice(&main_page_idx.to_le_bytes());
    prefix_buf.extend_from_slice(&u32::MAX.to_le_bytes()); // layoutPage = none
    prefix_buf.extend_from_slice(&checksum_pos.to_le_bytes());
    debug_assert_eq!(prefix_buf.len(), 80);

    prefix_buf.extend_from_slice(&mime_blob);
    for rec in &dir_records {
        prefix_buf.extend_from_slice(rec);
    }
    for off in &dir_offsets {
        prefix_buf.extend_from_slice(&off.to_le_bytes());
    }
    for idx in &title_indices {
        prefix_buf.extend_from_slice(&(*idx as u32).to_le_bytes());
    }
    prefix_buf.extend_from_slice(&cluster_pos.to_le_bytes());
    debug_assert_eq!(prefix_buf.len() as u64, cluster_pos);

    // Cluster 0: info byte + (N+1) monotonic offsets + payloads
    let mut full_buf = Vec::with_capacity(checksum_pos as usize + 16);
    full_buf.extend_from_slice(&prefix_buf);
    full_buf.push(cluster_info_byte);

    let mut rel_off = cluster_table_bytes;
    for e in &entries {
        if use_extended {
            full_buf.extend_from_slice(&rel_off.to_le_bytes());
        } else {
            full_buf.extend_from_slice(&(rel_off as u32).to_le_bytes());
        }
        rel_off += e.payload.len() as u64;
    }
    if use_extended {
        full_buf.extend_from_slice(&rel_off.to_le_bytes());
    } else {
        full_buf.extend_from_slice(&(rel_off as u32).to_le_bytes());
    }
    for e in &entries {
        full_buf.extend_from_slice(&e.payload);
    }
    debug_assert_eq!(full_buf.len() as u64, checksum_pos);

    let md5 = md5_digest(&full_buf);
    full_buf.extend_from_slice(&md5);

    let tmp_path = out_path.with_extension(format!("zim.tmp.{}", std::process::id()));
    {
        let f = File::create(&tmp_path)?;
        let mut bw = BufWriter::new(f);
        bw.write_all(&full_buf)?;
        bw.flush()?;
    }
    fs::rename(&tmp_path, out_path)?;
    Ok(full_buf.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lan_drop::{
        select_tiles_for_bbox, select_tiles_for_bullseye, tile_center_lon_lat, BullseyeLocation,
        BullseyeRing,
    };
    use axum::{
        body::Body,
        extract::State,
        http::{header, HeaderMap as AxumHeaderMap},
        response::Response,
        routing::get,
        Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    #[test]
    fn md5_rfc1321_test_vectors() {
        assert_eq!(
            hex::encode(md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex::encode(md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex::encode(md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn coalesce_tile_spans_respects_gap_and_max_span() {
        let slices = vec![
            TileSliceRef {
                tier: "terrain-rgb".into(),
                z: 15,
                x: 1,
                y: 1,
                offset: 1000,
                length: 500,
            },
            TileSliceRef {
                tier: "terrain-rgb".into(),
                z: 15,
                x: 1,
                y: 2,
                offset: 2000,
                length: 500,
            },
            // Gap of 100 KiB > 64 KiB -> separate span
            TileSliceRef {
                tier: "terrain-rgb".into(),
                z: 15,
                x: 2,
                y: 1,
                offset: 110_000,
                length: 1000,
            },
        ];
        let spans = coalesce_tile_spans(&slices, 64 * 1024, 4 * 1024 * 1024);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].start, 1000);
        assert_eq!(spans[0].length, 1500);
        assert_eq!(spans[0].slices.len(), 2);
        assert_eq!(spans[1].start, 110_000);
        assert_eq!(spans[1].length, 1000);

        // Now force max_span_bytes = 1000 -> cannot merge first two
        let tight = coalesce_tile_spans(&slices, 64 * 1024, 1000);
        assert_eq!(tight.len(), 3);
    }

    #[test]
    fn google_drive_rejects_drive_readonly_scope_and_secrets_never_serialize() {
        let err = GoogleDriveRangeReader::new(
            "https://www.googleapis.com",
            "file123",
            "secret-tok",
            "https://www.googleapis.com/auth/drive.readonly",
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("insufficient_scope"));

        let cfg = RemoteSourceConfig::GoogleDrive {
            file_id: "file123".into(),
            idx_file_id: None,
            api_base: "https://www.googleapis.com".into(),
            access_token: "super-secret-oauth-bearer".into(),
            scope: GOOGLE_DRIVE_SAFE_SCOPE.into(),
            account_plan_gb: Some(15),
        };
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(!serialized.contains("super-secret-oauth-bearer"));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-oauth-bearer"));
        assert!(cfg.quota_warning_15gb().is_some());
    }

    #[test]
    fn write_minimal_zim_produces_valid_openzim_6_2_structure() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("slice.zim");
        let meta = MinimalZimMetadata {
            name: "test_slice".into(),
            title: "Test Slice".into(),
            ..Default::default()
        };
        let tiles = vec![
            ("terrain-rgb/15/5934/12661".to_string(), b"RIFF_TILE_A".to_vec()),
            ("terrain-rgb/15/5935/12661".to_string(), b"RIFF_TILE_B".to_vec()),
        ];
        let written_len = write_minimal_zim(&out, &meta, &tiles).unwrap();
        let raw = fs::read(&out).unwrap();
        assert_eq!(raw.len() as u64, written_len);
        assert_eq!(&raw[0..4], b"ZIM\x04");
        let maj = u16::from_le_bytes([raw[4], raw[5]]);
        let min = u16::from_le_bytes([raw[6], raw[7]]);
        assert_eq!((maj, min), (6, 2));
        let checksum_pos = u64::from_le_bytes(raw[72..80].try_into().unwrap()) as usize;
        assert_eq!(checksum_pos + 16, raw.len());
        assert_eq!(&raw[checksum_pos..], &md5_digest(&raw[..checksum_pos]));
    }

    #[derive(Clone)]
    struct MockCloudState {
        zim_bytes: Arc<Vec<u8>>,
        idx_bytes: Arc<Vec<u8>>,
        expected_s3_ak: Option<String>,
        range_calls: Arc<AtomicUsize>,
        saw_auth_on_cdn: Arc<AtomicUsize>,
        saw_range_on_cdn: Arc<AtomicUsize>,
        force_http_200: bool,
        force_gdrive_quota_403: bool,
        base_url: String,
    }

    fn serve_range_slice(data: &[u8], hdrs: &AxumHeaderMap, force_200: bool) -> Response {
        if force_200 {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, data.len().to_string())
                .body(Body::from(data.to_vec()))
                .unwrap();
        }
        let Some(range_hdr) = hdrs.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, data.len().to_string())
                .body(Body::from(data.to_vec()))
                .unwrap();
        };
        let span = range_hdr.strip_prefix("bytes=").unwrap_or("");
        let (s_str, e_str) = span.split_once('-').unwrap();
        let start: usize = s_str.parse().unwrap();
        let end: usize = e_str.parse().unwrap();
        if start >= data.len() || end >= data.len() || end < start {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .body(Body::empty())
                .unwrap();
        }
        let slice = data[start..=end].to_vec();
        Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_LENGTH, slice.len().to_string())
            .header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{}", data.len()),
            )
            .body(Body::from(slice))
            .unwrap()
    }

    #[tokio::test]
    async fn mock_http_206_s3_gdrive_onedrive_redirect_and_bounds_guards() {
        // Build synthetic source archive and .zim.idx with 3 tiles
        let mut src_zim = vec![0u8; 256 * 1024];
        let tile1 = b"RIFF_ZION_15_5934_12661";
        let tile2 = b"RIFF_ZION_15_5934_12662";
        let tile3 = b"RIFF_FAR_12_100_100";
        src_zim[4096..4096 + tile1.len()].copy_from_slice(tile1);
        src_zim[8192..8192 + tile2.len()].copy_from_slice(tile2);
        src_zim[200_000..200_000 + tile3.len()].copy_from_slice(tile3);

        let (lon1, lat1) = tile_center_lon_lat(15, 5934, 12661);
        let mut relief = HashMap::new();
        relief.insert("15/5934/12661".into(), [4096, tile1.len() as u64]);
        relief.insert("15/5934/12662".into(), [8192, tile2.len() as u64]);
        relief.insert("12/100/100".into(), [200_000, tile3.len() as u64]);
        let mut tiers = HashMap::new();
        tiers.insert("terrain-rgb".into(), relief);
        let idx_obj = ZimSpatialIndex {
            schema: "terrazim.zim-idx.v1".into(),
            zim_filename: "zion.zim".into(),
            size_bytes: src_zim.len() as u64,
            sha256: None,
            region: Some("us-ut-zion".into()),
            title: Some("Zion".into()),
            bounds: Some([-113.2, 37.1, -112.8, 37.5]),
            tile_count: 3,
            tiers,
        };
        let idx_bytes = serde_json::to_vec(&idx_obj).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdn_addr = cdn_listener.local_addr().unwrap();

        let state = MockCloudState {
            zim_bytes: Arc::new(src_zim),
            idx_bytes: Arc::new(idx_bytes),
            expected_s3_ak: Some("AKIAUNITTEST".into()),
            range_calls: Arc::new(AtomicUsize::new(0)),
            saw_auth_on_cdn: Arc::new(AtomicUsize::new(0)),
            saw_range_on_cdn: Arc::new(AtomicUsize::new(0)),
            force_http_200: false,
            force_gdrive_quota_403: false,
            base_url: format!("http://{cdn_addr}"),
        };

        // Main mock server handling S3 SigV4, S3 presigned, Google Drive, OneDrive Graph step 1, and cross-origin redirector
        let app = Router::new()
            .route(
                "/bucket/zion.zim",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    if let Some(auth) = hdrs.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAUNITTEST/"));
                        assert!(hdrs.contains_key("x-amz-content-sha256"));
                        assert!(hdrs.contains_key("x-amz-date"));
                    } else if let Some(ref expected) = st.expected_s3_ak {
                        // Presigned requests don't need Authorization header, checked on another path; require SigV4 here.
                        let _ = expected;
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Body::empty())
                            .unwrap();
                    }
                    st.range_calls.fetch_add(1, Ordering::Relaxed);
                    serve_range_slice(&st.zim_bytes, &hdrs, st.force_http_200)
                })
                .head(|State(st): State<MockCloudState>| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, st.zim_bytes.len().to_string())
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/bucket/zion.zim.idx",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    serve_range_slice(&st.idx_bytes, &hdrs, false)
                })
                .head(|State(st): State<MockCloudState>| async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, st.idx_bytes.len().to_string())
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/presigned/zion.zim",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    serve_range_slice(&st.zim_bytes, &hdrs, false)
                })
                .head(|| async {
                    Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/drive/v3/files/gdf1",
                get(
                    |State(st): State<MockCloudState>,
                     axum::extract::RawQuery(q): axum::extract::RawQuery,
                     hdrs: AxumHeaderMap| async move {
                        let auth = hdrs
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer tok-123" {
                            return Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Body::empty())
                                .unwrap();
                        }
                        if q.as_deref().unwrap_or("").contains("alt=media") {
                            if st.force_gdrive_quota_403 {
                                return Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Body::from(r#"{"error":{"errors":[{"reason":"downloadQuotaExceeded"}]}}"#))
                                    .unwrap();
                            }
                            serve_range_slice(&st.zim_bytes, &hdrs, false)
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(
                                    serde_json::json!({"id":"gdf1","name":"zion.zim","size":st.zim_bytes.len().to_string()})
                                        .to_string(),
                                ))
                                .unwrap()
                        }
                    },
                ),
            )
            .route(
                "/drive/v3/files/gdf1_quota",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Body::from(r#"{"error":{"errors":[{"reason":"downloadQuotaExceeded"}]}}"#))
                        .unwrap()
                }),
            )
            .route(
                "/v1.0/me/drive/items/od1",
                get(move |State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    let auth = hdrs
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok-123" {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Body::empty())
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from(
                            serde_json::json!({
                                "id": "od1",
                                "name": "zion.zim",
                                "size": st.zim_bytes.len(),
                                "@microsoft.graph.downloadUrl": format!("http://{}/od-redirect", addr)
                            })
                            .to_string(),
                        ))
                        .unwrap()
                }),
            )
            .route(
                "/od-redirect",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    // Step 2 must NEVER send Authorization to downloadUrl!
                    assert!(!hdrs.contains_key(header::AUTHORIZATION));
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, format!("{}/cdn/zion.zim", st.base_url))
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/cross-origin-auth-strip",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    assert!(hdrs.contains_key(header::AUTHORIZATION));
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header(header::LOCATION, format!("{}/cdn/zion.zim", st.base_url))
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/bad-200",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    serve_range_slice(&st.zim_bytes, &hdrs, true)
                }),
            )
            .with_state(state.clone());

        let cdn_app = Router::new()
            .route(
                "/cdn/zion.zim",
                get(|State(st): State<MockCloudState>, hdrs: AxumHeaderMap| async move {
                    if hdrs.contains_key(header::AUTHORIZATION) {
                        st.saw_auth_on_cdn.fetch_add(1, Ordering::Relaxed);
                    }
                    if hdrs.contains_key(header::RANGE) {
                        st.saw_range_on_cdn.fetch_add(1, Ordering::Relaxed);
                    }
                    serve_range_slice(&st.zim_bytes, &hdrs, false)
                }),
            )
            .with_state(state.clone());

        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::spawn(async move { axum::serve(cdn_listener, cdn_app).await.unwrap() });

        // 1. S3 SigV4: fetch .zim.idx + Bullseye pull + coalescing (2 nearby tiles -> 1 span!)
        let s3_cfg = RemoteSourceConfig::S3Compatible {
            presigned_url: None,
            idx_presigned_url: None,
            endpoint: Some(format!("http://{addr}")),
            bucket: Some("bucket".into()),
            object_key: Some("zion.zim".into()),
            idx_object_key: Some("zion.zim.idx".into()),
            region: "us-east-1".into(),
            access_key_id: Some("AKIAUNITTEST".into()),
            secret_access_key: Some("secret-key".into()),
            session_token: None,
            path_style: Some(true),
        };
        let (zim_reader, idx_reader) = s3_cfg.build_readers().unwrap();
        let idx = fetch_remote_zim_idx(idx_reader.unwrap().as_ref())
            .await
            .unwrap();
        assert_eq!(idx.tile_count, 3);

        let selected = select_tiles_for_bullseye(
            &idx,
            &[BullseyeLocation {
                name: Some("Primary".into()),
                role: Some("primary".into()),
                lon: lon1,
                lat: lat1,
                rings: vec![BullseyeRing {
                    radius_mi: 5.0,
                    min_zoom: 15,
                    max_zoom: 15,
                    layers: None,
                }],
            }],
        );
        assert_eq!(selected.len(), 2);

        let tmp_dir = TempDir::new().unwrap();
        let out_zim = tmp_dir.path().join("s3_slice.zim");
        let (_sz, pull_stats) = pull_remote_slices_to_zim(
            zim_reader.as_ref(),
            &selected,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_SPAN_BYTES,
            &out_zim,
            &MinimalZimMetadata::default(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(pull_stats.tiles_pulled, 2);
        assert_eq!(pull_stats.span_count, 1);
        assert_eq!(state.range_calls.load(Ordering::Relaxed), 1);
        assert!(out_zim.is_file());

        // 2. Presigned S3 URL where HEAD returns 403 -> falls back to Range 0-0 for head_size()
        let presigned_reader =
            S3RangeReader::from_presigned_url(&format!("http://{addr}/presigned/zion.zim")).unwrap();
        assert_eq!(presigned_reader.head_size().await.unwrap(), 256 * 1024);

        // 3. Google Drive drive.file read + downloadQuotaExceeded 403 error
        let gd_reader = GoogleDriveRangeReader::new(
            &format!("http://{addr}"),
            "gdf1",
            "tok-123",
            GOOGLE_DRIVE_SAFE_SCOPE,
        )
        .unwrap();
        assert_eq!(gd_reader.head_size().await.unwrap(), 256 * 1024);
        assert_eq!(
            gd_reader.read_range(4096, tile1.len() as u64).await.unwrap(),
            tile1
        );

        let gd_quota = GoogleDriveRangeReader::new(
            &format!("http://{addr}"),
            "gdf1_quota",
            "tok-123",
            GOOGLE_DRIVE_SAFE_SCOPE,
        )
        .unwrap();
        let qerr = gd_quota.read_range(0, 16).await.unwrap_err();
        assert!(qerr.to_string().contains("downloadQuotaExceeded"));

        // 4. OneDrive 2-step + 302 cross-origin redirect preserving Range and omitting Authorization
        let od_reader = OneDriveRangeReader::new(
            &format!("http://{addr}"),
            OneDriveTarget::DriveItem("od1".into()),
            "tok-123",
            ONEDRIVE_SAFE_SCOPE,
        )
        .unwrap();
        assert_eq!(od_reader.head_size().await.unwrap(), 256 * 1024);
        assert_eq!(
            od_reader.read_range(8192, tile2.len() as u64).await.unwrap(),
            tile2
        );
        assert_eq!(state.saw_auth_on_cdn.load(Ordering::Relaxed), 0);
        assert_eq!(state.saw_range_on_cdn.load(Ordering::Relaxed), 1);

        // 5. Cross-origin redirect with Authorization header MUST strip Authorization and preserve Range
        let client = build_no_redirect_http_client().unwrap();
        let mut auth_hdr = HeaderMap::new();
        auth_hdr.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer should-be-stripped"),
        );
        let redir_bytes = execute_partial_get(
            &client,
            RemoteProviderKind::S3Compatible,
            Url::parse(&format!("http://{addr}/cross-origin-auth-strip")).unwrap(),
            4096,
            tile1.len() as u64,
            auth_hdr,
        )
        .await
        .unwrap();
        assert_eq!(redir_bytes, tile1);
        assert_eq!(state.saw_auth_on_cdn.load(Ordering::Relaxed), 0);
        assert_eq!(state.saw_range_on_cdn.load(Ordering::Relaxed), 2);

        // 6. Reject silent HTTP 200 when HTTP 206 was requested
        let bad200 = S3RangeReader::from_presigned_url(&format!("http://{addr}/bad-200")).unwrap();
        let err200 = bad200.read_range(0, 16).await.unwrap_err();
        assert!(err200.to_string().contains("HTTP 200"));

        // 7. Reject adversarial out-of-bounds .zim.idx slices before reading
        let bad_slices = select_tiles_for_bbox(&idx, -180.0, -90.0, 180.0, 90.0, None);
        assert_eq!(bad_slices.len(), 3);
        let mut oob = bad_slices.clone();
        oob[0].offset = 999_999_999;
        let oob_err = validate_slice_bounds(&oob, 256 * 1024).unwrap_err();
        assert!(oob_err.to_string().contains("out-of-bounds"));
    }

    #[tokio::test]
    async fn p2_ssrf_blocks_http_private_metadata_and_ipv4_mapped_ipv6() {
        // Blocked URLs (strict production mode: allow_loopback_for_tests = false)
        let blocked_urls = [
            "http://example.com/map.zim",
            "https://127.0.0.1/map.zim",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/map.zim",
            "https://172.16.0.5/map.zim",
            "https://192.168.1.1/map.zim",
            "https://100.64.0.1/map.zim",
            "https://0.0.0.0/map.zim",
            "https://[::1]/map.zim",
            "https://[::ffff:127.0.0.1]/map.zim",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:10.0.0.2]/map.zim",
            "https://[fe80::1]/map.zim",
            "https://[fc00::1]/map.zim",
            "https://[fd12:3456::1]/map.zim",
        ];
        for raw in blocked_urls {
            let u = Url::parse(raw).unwrap();
            assert!(
                validate_remote_url_ssrf(&u, false).await.is_err(),
                "expected SSRF rejection for {raw}"
            );
        }

        // Public global IPs are allowed by IP classifier
        let public_v4: std::net::IpAddr = "1.1.1.1".parse().unwrap();
        let public_v6: std::net::IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(!is_blocked_ssrf_ip(public_v4));
        assert!(!is_blocked_ssrf_ip(public_v6));
        assert!(validate_remote_url_ssrf(&Url::parse("https://1.1.1.1/map.zim").unwrap(), false)
            .await
            .is_ok());

        // Test loopback override only permits loopback, never cloud metadata or RFC1918
        assert!(validate_remote_url_ssrf(&Url::parse("http://127.0.0.1:8080/a").unwrap(), true)
            .await
            .is_ok());
        assert!(validate_remote_url_ssrf(
            &Url::parse("https://169.254.169.254/latest/meta-data/").unwrap(),
            true
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn slice_writer_infers_pbf_mime_map_config_sources_and_rejects_empty_slices() {
        let dir = TempDir::new().unwrap();

        // 1. Gzipped MVT streets tile must become .pbf + application/x-protobuf (never .webp!)
        let gzip_mvt: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        let (st_path, st_mime) = infer_tile_path_and_mime("streets/10/275/429", &gzip_mvt);
        assert_eq!(st_path, "tiles/streets/10/275/429.pbf");
        assert_eq!(st_mime, "application/x-protobuf");

        // 2. Real RIFF/WEBP imagery tile keeps .webp + image/webp
        let webp_bytes: Vec<u8> = b"RIFF\x10\x00\x00\x00WEBPVP8 \x00\x00\x00\x00".to_vec();
        let (img_path, img_mime) = infer_tile_path_and_mime("imagery/12/1107/1717", &webp_bytes);
        assert_eq!(img_path, "tiles/imagery/12/1107/1717.webp");
        assert_eq!(img_mime, "image/webp");

        // 3. write_minimal_zim emits project, layerKind, and sources for imagery & streets slices
        let img_out = dir.path().join("slice_nosignal_imagery_us_fl_z13_2026-12.zim");
        write_minimal_zim(
            &img_out,
            &MinimalZimMetadata {
                name: "us-fl".into(),
                title: "Florida · Satellite & Aerial Imagery".into(),
                region: Some("us-fl".into()),
                bounds: Some([-87.63, 24.5, -80.03, 31.0]),
                ..Default::default()
            },
            &[("imagery/12/1107/1717".into(), webp_bytes.clone())],
        )
        .unwrap();
        let img_arch = crate::zim_reader::ZimArchive::open(&img_out).unwrap();
        let (cfg_bytes, _) = img_arch.get_content("map-config.json").unwrap();
        let cfg: serde_json::Value = serde_json::from_slice(&cfg_bytes).unwrap();
        assert_eq!(cfg["project"], "imagery");
        assert_eq!(cfg["layerKind"], "imagery");
        assert_eq!(cfg["sources"]["imagery"], "tiles/imagery/{z}/{x}/{y}.webp");
        assert_eq!(cfg["minZoom"], 12);
        assert_eq!(cfg["maxZoom"], 12);

        let st_out = dir.path().join("slice_nosignal_streets_us_fl_2026-12.zim");
        write_minimal_zim(
            &st_out,
            &MinimalZimMetadata {
                name: "us_fl".into(),
                title: "OSM Streets & Waterways — Florida".into(),
                region: Some("us_fl".into()),
                ..Default::default()
            },
            &[("streets/10/275/429".into(), gzip_mvt.clone())],
        )
        .unwrap();
        let st_arch = crate::zim_reader::ZimArchive::open(&st_out).unwrap();
        let (st_cfg_bytes, _) = st_arch.get_content("map-config.json").unwrap();
        let st_cfg: serde_json::Value = serde_json::from_slice(&st_cfg_bytes).unwrap();
        assert_eq!(st_cfg["project"], "streetzim");
        assert_eq!(st_cfg["layerKind"], "streetzim");
        assert_eq!(st_cfg["sources"]["vector"], "tiles/streets/{z}/{x}/{y}.pbf");
        assert!(st_arch.has_content("tiles/streets/10/275/429.pbf"));

        // 4. pull_remote_slices_to_zim rejects 0-tile pulls without writing empty 1 KB stub
        struct DummyEmptyReader;
        impl RemoteRangeReader for DummyEmptyReader {
            fn provider_kind(&self) -> RemoteProviderKind {
                RemoteProviderKind::S3Compatible
            }
            fn head_size<'a>(
                &'a self,
            ) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
                Box::pin(async { Ok(64) })
            }
            fn read_range<'a>(
                &'a self,
                _offset: u64,
                _length: u64,
            ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
                Box::pin(async { unreachable!("must not read remote ranges when slices is empty") })
            }
        }
        let empty_out = dir.path().join("slice_nosignal_trails_fed_us_fl_2026-12.zim");
        let err = pull_remote_slices_to_zim(
            &DummyEmptyReader,
            &[],
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_SPAN_BYTES,
            &empty_out,
            &MinimalZimMetadata::default(),
            None,
        )
        .await
        .expect_err("0-tile slice pull must fail instead of writing empty stub");
        assert!(err.to_string().contains("empty slice"));
        assert!(!empty_out.exists(), "must not write empty stub .zim on disk");
    }

    #[tokio::test]
    async fn additive_delta_merge_reuses_local_tiles_and_fetches_only_missing_spans() {
        let dir = TempDir::new().unwrap();
        let out_path = dir
            .path()
            .join("slice_nosignal_imagery_us_fl_z13_2026-12.zim");

        let t1 = b"RIFF\x10\x00\x00\x00WEBPVP8 \x11\x11\x11\x11".to_vec();
        let t2 = b"RIFF\x10\x00\x00\x00WEBPVP8 \x22\x22\x22\x22".to_vec();
        let t3 = b"RIFF\x10\x00\x00\x00WEBPVP8 \x33\x33\x33\x33".to_vec();

        // Seed existing slice with t1 + t2
        write_minimal_zim(
            &out_path,
            &MinimalZimMetadata {
                name: "us-fl".into(),
                title: "Florida Imagery".into(),
                region: Some("us-fl".into()),
                bounds: Some([-83.0, 27.0, -82.0, 28.0]),
                ..Default::default()
            },
            &[
                ("imagery/12/1107/1717".into(), t1.clone()),
                ("imagery/12/1107/1718".into(), t2.clone()),
            ],
        )
        .unwrap();

        // Remote backing buffer holds t1 at 0, t2 at 1024, t3 at 2048
        let mut backing = vec![0u8; 4096];
        backing[0..t1.len()].copy_from_slice(&t1);
        backing[1024..1024 + t2.len()].copy_from_slice(&t2);
        backing[2048..2048 + t3.len()].copy_from_slice(&t3);

        struct RecordingReader {
            data: Vec<u8>,
            reads: Arc<std::sync::Mutex<Vec<(u64, u64)>>>,
        }
        impl RemoteRangeReader for RecordingReader {
            fn provider_kind(&self) -> RemoteProviderKind {
                RemoteProviderKind::S3Compatible
            }
            fn head_size<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<u64>> + Send + 'a>> {
                let len = self.data.len() as u64;
                Box::pin(async move { Ok(len) })
            }
            fn read_range<'a>(
                &'a self,
                offset: u64,
                length: u64,
            ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>> {
                let s = offset as usize;
                let e = (offset + length) as usize;
                let slice = self.data[s..e].to_vec();
                self.reads.lock().unwrap().push((offset, length));
                Box::pin(async move { Ok(slice) })
            }
        }

        let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reader = RecordingReader {
            data: backing,
            reads: Arc::clone(&reads),
        };
        let requested = vec![
            TileSliceRef {
                tier: "imagery".into(),
                z: 12,
                x: 1107,
                y: 1717,
                offset: 0,
                length: t1.len() as u64,
            },
            TileSliceRef {
                tier: "imagery".into(),
                z: 12,
                x: 1107,
                y: 1718,
                offset: 1024,
                length: t2.len() as u64,
            },
            TileSliceRef {
                tier: "imagery".into(),
                z: 12,
                x: 1107,
                y: 1719,
                offset: 2048,
                length: t3.len() as u64,
            },
        ];

        let progress_events = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
        let pe = Arc::clone(&progress_events);
        let (_sz, stats) = pull_remote_slices_to_zim_with_progress(
            &reader,
            &requested,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_SPAN_BYTES,
            &out_path,
            &MinimalZimMetadata {
                name: "us-fl".into(),
                title: "Florida Imagery".into(),
                region: Some("us-fl".into()),
                bounds: Some([-82.5, 27.5, -81.5, 28.5]),
                ..Default::default()
            },
            None,
            Some(Arc::new(move |p| {
                pe.lock().unwrap().push(p.spans_done);
            })),
        )
        .await
        .unwrap();

        assert_eq!(stats.reused_local_tiles, 2, "must reuse both existing tiles");
        assert_eq!(stats.tiles_pulled, 1, "must fetch ONLY the 1 missing delta tile");
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(2048, t3.len() as u64)],
            "HTTP 206 Range must fetch ONLY missing tile t3"
        );
        assert!(progress_events.lock().unwrap().contains(&1));

        // Verify merged archive contains ALL 3 tiles + unioned bounds!
        let merged = crate::zim_reader::ZimArchive::open(&out_path).unwrap();
        assert_eq!(merged.get_content("tiles/imagery/12/1107/1717.webp").unwrap().0, t1);
        assert_eq!(merged.get_content("tiles/imagery/12/1107/1718.webp").unwrap().0, t2);
        assert_eq!(merged.get_content("tiles/imagery/12/1107/1719.webp").unwrap().0, t3);
        let (cfg_raw, _) = merged.get_content("map-config.json").unwrap();
        let cfg: serde_json::Value = serde_json::from_slice(&cfg_raw).unwrap();
        assert_eq!(cfg["tileCount"], 3);
        assert_eq!(cfg["bounds"], serde_json::json!([-83.0, 27.0, -81.5, 28.5]));

        // Second identical pull must hit 100% local reuse with ZERO HTTP range reads!
        reads.lock().unwrap().clear();
        let (_sz2, stats2) = pull_remote_slices_to_zim(
            &reader,
            &requested,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_SPAN_BYTES,
            &out_path,
            &MinimalZimMetadata::default(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(stats2.reused_local_tiles, 3);
        assert_eq!(stats2.tiles_pulled, 0);
        assert!(reads.lock().unwrap().is_empty());
    }
}
