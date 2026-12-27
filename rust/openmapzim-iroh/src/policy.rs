use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File},
    io::Write,
    net::IpAddr,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Datelike, Timelike, Utc};
#[cfg(feature = "server")]
use chrono_tz::Tz;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;

#[cfg(feature = "server")]
use crate::metrics_db::{is_enospc_io, MetricsDb};

#[cfg(not(feature = "server"))]
mod mobile_metrics_fallback {
    use std::path::Path;
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    use chrono::{DateTime, Utc};

    #[derive(Debug, Clone, Default)]
    #[allow(dead_code)]
    pub struct MobileMetricsSnapshot {
        pub wan_upload_bytes: u64,
        pub wan_download_bytes: u64,
        pub lan_upload_bytes: u64,
        pub lan_download_bytes: u64,
        pub wan_exempt_lan_bytes: u64,
        pub chunks_served_total: u64,
        pub chunks_downloaded_total: u64,
        pub policy_denials_total: u64,
    }

    #[derive(Debug, Default)]
    struct Inner {
        wan_upload_bytes: AtomicU64,
        wan_download_bytes: AtomicU64,
        lan_upload_bytes: AtomicU64,
        lan_download_bytes: AtomicU64,
        wan_exempt_lan_bytes: AtomicU64,
        chunks_served_total: AtomicU64,
        chunks_downloaded_total: AtomicU64,
        policy_denials_total: AtomicU64,
        persist_errors: AtomicU64,
        enospc_errors: AtomicU64,
    }

    #[derive(Debug, Clone, Default)]
    pub struct MetricsDb {
        inner: Arc<Inner>,
    }

    impl MetricsDb {
        pub fn in_memory() -> Self {
            Self::default()
        }

        pub fn open_or_degraded(_dir: &Path) -> Self {
            Self::default()
        }

        pub fn seed_floor_from_legacy(
            &self,
            wan_up: u64,
            wan_down: u64,
            lan_up: u64,
            lan_down: u64,
            wan_exempt_lan: u64,
        ) {
            self.inner.wan_upload_bytes.fetch_max(wan_up, Ordering::Relaxed);
            self.inner.wan_download_bytes.fetch_max(wan_down, Ordering::Relaxed);
            self.inner.lan_upload_bytes.fetch_max(lan_up, Ordering::Relaxed);
            self.inner.lan_download_bytes.fetch_max(lan_down, Ordering::Relaxed);
            self.inner.wan_exempt_lan_bytes.fetch_max(wan_exempt_lan, Ordering::Relaxed);
        }

        pub fn snapshot(&self) -> MobileMetricsSnapshot {
            MobileMetricsSnapshot {
                wan_upload_bytes: self.inner.wan_upload_bytes.load(Ordering::Relaxed),
                wan_download_bytes: self.inner.wan_download_bytes.load(Ordering::Relaxed),
                lan_upload_bytes: self.inner.lan_upload_bytes.load(Ordering::Relaxed),
                lan_download_bytes: self.inner.lan_download_bytes.load(Ordering::Relaxed),
                wan_exempt_lan_bytes: self.inner.wan_exempt_lan_bytes.load(Ordering::Relaxed),
                chunks_served_total: self.inner.chunks_served_total.load(Ordering::Relaxed),
                chunks_downloaded_total: self.inner.chunks_downloaded_total.load(Ordering::Relaxed),
                policy_denials_total: self.inner.policy_denials_total.load(Ordering::Relaxed),
            }
        }

        pub fn record_persist_error(&self, is_enospc: bool) {
            self.inner.persist_errors.fetch_add(1, Ordering::Relaxed);
            if is_enospc {
                self.inner.enospc_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        pub fn reset_daily_quota(&self) {}
        pub fn reset_monthly_quota(&self) {}
        pub fn roll_windows_if_needed(&self, _now_utc: DateTime<Utc>) {}

        pub fn inc_policy_denial(&self) {
            self.inner.policy_denials_total.fetch_add(1, Ordering::Relaxed);
        }

        pub fn inc_chunks_served(&self, delta: u64) {
            self.inner.chunks_served_total.fetch_add(delta, Ordering::Relaxed);
        }

        pub fn inc_chunks_downloaded(&self, delta: u64) {
            self.inner.chunks_downloaded_total.fetch_add(delta, Ordering::Relaxed);
        }

        pub fn record_transfer(&self, is_lan: bool, upload: bool, bytes: u64) {
            if is_lan {
                if upload {
                    self.inner.lan_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
                } else {
                    self.inner.lan_download_bytes.fetch_add(bytes, Ordering::Relaxed);
                }
                self.inner.wan_exempt_lan_bytes.fetch_add(bytes, Ordering::Relaxed);
            } else if upload {
                self.inner.wan_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
            } else {
                self.inner.wan_download_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn is_enospc_io(err: &std::io::Error) -> bool {
        if err.kind() == std::io::ErrorKind::StorageFull {
            return true;
        }
        matches!(err.raw_os_error(), Some(28) | Some(122))
    }
}

#[cfg(not(feature = "server"))]
use mobile_metrics_fallback::{is_enospc_io, MetricsDb};

/// Maximum number of live peer metric entries retained in memory and `mesh_state.json`.
pub const MAX_TRACKED_PEERS: usize = 512;

/// Maximum age of an idle peer metric entry before TTL eviction (24 hours).
pub const PEER_TTL_SECS: i64 = 24 * 3600;

/// RFC 6817 Section 3.4.1 rolling baseline history: 10 one-minute minimum RTT buckets.
pub const LEDBAT_BASE_HISTORY_MINUTES: usize = 10;

/// Duration of each rolling baseline bucket in seconds (RFC 6817 one-minute granularity).
pub const LEDBAT_BASE_BUCKET_SECS: i64 = 60;

/// Minimum dynamic pacing floor (KiB/s) when LEDBAT backoff engages on an uncapped (`0 KiB/s`)
/// uplink (one 16 KiB Bao chunk group per second) so transfers yield without completely stalling.
pub const LEDBAT_UNCAPPED_FLOOR_KIB_S: u64 = 16;

/// Sliding window duration (seconds) for estimating observed WAN upload throughput on uncapped nodes.
const WAN_UPLOAD_RATE_WINDOW_SECS: u64 = 5;

/// Coalescing granularity (ms) for WAN upload rate samples to keep memory O(1).
const WAN_UPLOAD_RATE_COALESCE_MS: u128 = 100;

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

pub const BWPROBE_HARD_MAX_DURATION_S: f64 = 3.0;
pub const BWPROBE_HARD_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const BWPROBE_ALPN: &[u8] = b"/openmapzim/bwprobe/1";
pub const NOSIGNAL_BWPROBE_ALPN: &[u8] = b"/nosignalmesh/bwprobe/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayModeConfig {
    Disabled,
    Default,
}

impl Default for RelayModeConfig {
    fn default() -> Self {
        Self::Disabled
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Airgapped,
    LanMdns,
    Metered,
    InternetMesh,
}

impl Default for NetworkMode {
    fn default() -> Self {
        Self::LanMdns
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PriorityTier {
    P0 = 0,
    P1 = 1,
    P2 = 2,
}

impl PriorityTier {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::P0,
            1 => Self::P1,
            _ => Self::P2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    OffPeak,
    Peak,
    Paused,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("bandwidth probe is forbidden in current relay_mode/network_mode")]
    BwprobeForbiddenInMode { reason: String },
    #[error("WAN quota exhausted")]
    QuotaExhausted { detail: String },
    #[error("transfers paused by active schedule window")]
    SchedulePaused { reason: String },
    #[error("storage budget exceeded")]
    StorageBudgetExceeded { detail: String },
    #[error("validation error on field '{field}': {message}")]
    Validation { field: String, message: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PolicyError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::BwprobeForbiddenInMode { .. } => 409,
            Self::QuotaExhausted { .. } => 429,
            Self::SchedulePaused { .. } => 503,
            Self::StorageBudgetExceeded { .. } => 507,
            Self::Validation { .. } => 422,
            Self::Io(_) | Self::Json(_) => 500,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::BwprobeForbiddenInMode { .. } => "BWPROBE_FORBIDDEN_IN_MODE",
            Self::QuotaExhausted { .. } => "QUOTA_EXHAUSTED",
            Self::SchedulePaused { .. } => "SCHEDULE_PAUSED",
            Self::StorageBudgetExceeded { .. } => "STORAGE_BUDGET_EXCEEDED",
            Self::Validation { .. } => "VALIDATION_ERROR",
            Self::Io(_) | Self::Json(_) => "INTERNAL_ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub relay_mode: RelayModeConfig,
    pub network_mode: NetworkMode,
    pub lan_mdns_exempt: bool,
    pub bwprobe_enabled: bool,
    pub bwprobe_max_duration_s: f64,
    pub bwprobe_max_bytes: u64,
    #[serde(default)]
    pub custom_relay_url: Option<String>,
    #[serde(default)]
    pub custom_alpn: Option<String>,
    #[serde(default)]
    pub max_storage_mib: u64,
    #[serde(default)]
    pub leaderboard_opt_in: bool,
    #[serde(default)]
    pub trusted_publisher_keys: Vec<String>,
    #[serde(default)]
    pub allow_unpinned_community_keys: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            relay_mode: RelayModeConfig::Disabled,
            network_mode: NetworkMode::LanMdns,
            lan_mdns_exempt: true,
            bwprobe_enabled: false,
            bwprobe_max_duration_s: BWPROBE_HARD_MAX_DURATION_S,
            bwprobe_max_bytes: BWPROBE_HARD_MAX_BYTES,
            custom_relay_url: None,
            custom_alpn: None,
            max_storage_mib: 0,
            leaderboard_opt_in: false,
            trusted_publisher_keys: Vec::new(),
            allow_unpinned_community_keys: false,
        }
    }
}

impl PolicyConfig {
    pub fn bwprobe_allowed(&self) -> bool {
        self.relay_mode == RelayModeConfig::Default
            && self.network_mode == NetworkMode::InternetMesh
    }

    pub fn is_leaderboard_active(&self) -> bool {
        self.leaderboard_opt_in
            && self.network_mode == NetworkMode::InternetMesh
            && self.relay_mode == RelayModeConfig::Default
    }

    pub fn block_reason(&self) -> Option<String> {
        if self.relay_mode == RelayModeConfig::Disabled {
            return Some("bwprobe blocked: relay_mode is disabled".to_string());
        }
        match self.network_mode {
            NetworkMode::InternetMesh => None,
            NetworkMode::Airgapped => Some("bwprobe blocked: network_mode is airgapped".to_string()),
            NetworkMode::LanMdns => Some("bwprobe blocked: network_mode is lan_mdns".to_string()),
            NetworkMode::Metered => Some("bwprobe blocked: network_mode is metered".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitsConfig {
    pub global_upload_kib_s: u64,
    pub global_download_kib_s: u64,
    pub per_peer_upload_kib_s: u64,
    pub per_peer_download_kib_s: u64,
    pub ledbat_enabled: bool,
    pub target_rtt_ms: f64,
    pub backoff_factor: f64,
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        Self {
            global_upload_kib_s: 0,
            global_download_kib_s: 0,
            per_peer_upload_kib_s: 0,
            per_peer_download_kib_s: 0,
            ledbat_enabled: true,
            target_rtt_ms: 100.0,
            backoff_factor: 0.7,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotasConfig {
    pub daily_upload_limit_mib: u64,
    pub daily_download_limit_mib: u64,
    pub monthly_upload_limit_gib: u64,
    pub monthly_download_limit_gib: u64,
}

impl Default for QuotasConfig {
    fn default() -> Self {
        Self {
            daily_upload_limit_mib: 0,
            daily_download_limit_mib: 0,
            monthly_upload_limit_gib: 0,
            monthly_download_limit_gib: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleWindow {
    pub id: String,
    pub label: String,
    pub mode: ScheduleMode,
    pub start_hhmm: String,
    pub end_hhmm: String,
    pub days: Vec<String>,
    pub upload_kib_s: u64,
    pub download_kib_s: u64,
    #[serde(default)]
    pub require_unmetered_ac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulesConfig {
    pub enabled: bool,
    pub timezone: String,
    pub windows: Vec<ScheduleWindow>,
}

impl Default for SchedulesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timezone: "UTC".to_string(),
            windows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshConfig {
    pub policy: PolicyConfig,
    pub rate_limits: RateLimitsConfig,
    pub quotas: QuotasConfig,
    pub schedules: SchedulesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuotaUsage {
    pub daily_window_start: String,
    pub monthly_window_start: String,
    pub daily_upload_bytes: u64,
    pub daily_download_bytes: u64,
    pub monthly_upload_bytes: u64,
    pub monthly_download_bytes: u64,
}

impl Default for QuotaUsage {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            daily_window_start: format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day()),
            monthly_window_start: format!("{:04}-{:02}", now.year(), now.month()),
            daily_upload_bytes: 0,
            daily_download_bytes: 0,
            monthly_upload_bytes: 0,
            monthly_download_bytes: 0,
        }
    }
}

/// One-minute minimum RTT bucket for RFC 6817-style rolling baseline tracking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaseRttBucket {
    /// Minute bucket index (`unix_timestamp_secs.div_euclid(LEDBAT_BASE_BUCKET_SECS)`).
    pub bucket_minute: i64,
    /// Minimum RTT (ms) observed during this minute bucket.
    pub min_rtt_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LedbatState {
    pub enabled: bool,
    pub target_rtt_ms: f64,
    pub backoff_factor: f64,
    pub observed_rtt_p50_ms: f64,
    pub observed_rtt_p95_ms: f64,
    #[serde(default)]
    pub base_rtt_ms: f64,
    #[serde(default)]
    pub queuing_delay_ms: f64,
    pub backoff_active: bool,
    pub aimd_scale: f64,
    pub samples: VecDeque<f64>,
    #[serde(default)]
    pub base_rtt_buckets: VecDeque<BaseRttBucket>,
}

impl Default for LedbatState {
    fn default() -> Self {
        Self {
            enabled: true,
            target_rtt_ms: 100.0,
            backoff_factor: 0.7,
            observed_rtt_p50_ms: 0.0,
            observed_rtt_p95_ms: 0.0,
            base_rtt_ms: 0.0,
            queuing_delay_ms: 0.0,
            backoff_active: false,
            aimd_scale: 1.0,
            samples: VecDeque::with_capacity(64),
            base_rtt_buckets: VecDeque::with_capacity(LEDBAT_BASE_HISTORY_MINUTES),
        }
    }
}

impl LedbatState {
    /// Records an RTT sample at the current wall-clock time using RFC 6817-style queuing-delay
    /// delta (`queuing_delay_ms = (rtt_ms - base_rtt_ms).max(0.0) > target_rtt_ms`).
    pub fn record_rtt(
        &mut self,
        rtt_ms: f64,
        target_rtt_ms: f64,
        backoff_factor: f64,
        enabled: bool,
    ) {
        self.record_rtt_at(
            rtt_ms,
            target_rtt_ms,
            backoff_factor,
            enabled,
            Utc::now().timestamp(),
        );
    }

    /// Deterministic timestamped variant of [`Self::record_rtt`].
    ///
    /// Tracks a rolling 10-minute minimum baseline (`base_rtt_ms`) across one-minute buckets
    /// (RFC 6817 Section 3.4.1) so stale baselines expire gracefully when routing changes while
    /// sustained multi-second bufferbloat does not poison the baseline.
    pub fn record_rtt_at(
        &mut self,
        rtt_ms: f64,
        target_rtt_ms: f64,
        backoff_factor: f64,
        enabled: bool,
        now_unix_s: i64,
    ) {
        self.enabled = enabled;
        let eff_target = if target_rtt_ms.is_finite() && target_rtt_ms > 0.0 {
            target_rtt_ms
        } else {
            100.0
        };
        let eff_bf = if backoff_factor.is_finite() && backoff_factor > 0.0 && backoff_factor < 1.0 {
            backoff_factor
        } else {
            0.7
        };
        self.target_rtt_ms = eff_target;
        self.backoff_factor = eff_bf;

        if !rtt_ms.is_finite() || rtt_ms < 0.0 {
            return;
        }

        let bucket_minute = now_unix_s.div_euclid(LEDBAT_BASE_BUCKET_SECS);
        let min_valid_minute = bucket_minute - (LEDBAT_BASE_HISTORY_MINUTES as i64 - 1);

        // Migrate legacy persisted LedbatState (missing `base_rtt_buckets`) without losing baseline.
        if self.base_rtt_buckets.is_empty() {
            let seed_min = self
                .samples
                .iter()
                .copied()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .min_by(|a, b| a.total_cmp(b))
                .or_else(|| {
                    if self.base_rtt_ms.is_finite() && self.base_rtt_ms > 0.0 {
                        Some(self.base_rtt_ms)
                    } else {
                        None
                    }
                });
            if let Some(legacy_min) = seed_min {
                self.base_rtt_buckets.push_back(BaseRttBucket {
                    bucket_minute,
                    min_rtt_ms: legacy_min,
                });
            }
        }

        // Retain only valid buckets within the rolling [min_valid_minute, bucket_minute] window.
        self.base_rtt_buckets.retain(|b| {
            b.bucket_minute >= min_valid_minute
                && b.bucket_minute <= bucket_minute
                && b.min_rtt_ms.is_finite()
                && b.min_rtt_ms >= 0.0
        });

        if let Some(back) = self.base_rtt_buckets.back_mut() {
            if back.bucket_minute == bucket_minute {
                if rtt_ms < back.min_rtt_ms {
                    back.min_rtt_ms = rtt_ms;
                }
            } else {
                self.base_rtt_buckets.push_back(BaseRttBucket {
                    bucket_minute,
                    min_rtt_ms: rtt_ms,
                });
            }
        } else {
            self.base_rtt_buckets.push_back(BaseRttBucket {
                bucket_minute,
                min_rtt_ms: rtt_ms,
            });
        }
        while self.base_rtt_buckets.len() > LEDBAT_BASE_HISTORY_MINUTES {
            self.base_rtt_buckets.pop_front();
        }

        let base_rtt = self
            .base_rtt_buckets
            .iter()
            .map(|b| b.min_rtt_ms)
            .min_by(|a, b| a.total_cmp(b))
            .unwrap_or(rtt_ms);
        self.base_rtt_ms = base_rtt;
        self.queuing_delay_ms = (rtt_ms - base_rtt).max(0.0);

        if self.samples.len() >= 64 {
            self.samples.pop_front();
        }
        self.samples.push_back(rtt_ms);

        let mut sorted: Vec<f64> = self
            .samples
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        if !sorted.is_empty() {
            self.observed_rtt_p50_ms = sorted[sorted.len() / 2];
            let p95_idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
            self.observed_rtt_p95_ms = sorted[p95_idx.saturating_sub(1).min(sorted.len() - 1)];
        }

        if enabled && self.queuing_delay_ms > eff_target {
            self.backoff_active = true;
            self.aimd_scale = (self.aimd_scale * eff_bf).max(0.1);
        } else if enabled {
            self.aimd_scale = (self.aimd_scale + 0.05).min(1.0);
            if self.aimd_scale >= 0.99 {
                self.backoff_active = false;
                self.aimd_scale = 1.0;
            }
        } else {
            self.backoff_active = false;
            self.aimd_scale = 1.0;
        }
    }

    /// Backward-compatible rate scaling for explicitly configured caps (`configured_kib_s > 0`).
    /// For uncapped nodes (`configured_kib_s == 0`), use [`Self::apply_scale_with_observed`] to
    /// derive a temporary dynamic pacing ceiling while congestion backoff is active.
    pub fn apply_scale(&self, configured_kib_s: u64) -> u64 {
        if configured_kib_s == 0 || !self.enabled {
            return configured_kib_s;
        }
        ((configured_kib_s as f64) * self.aimd_scale)
            .round()
            .max(1.0) as u64
    }

    /// Applies LEDBAT AIMD scaling to `configured_kib_s`, or—when `configured_kib_s == 0`
    /// (uncapped default) and `backoff_active` is true with `observed_upload_kib_s > 0.0`—derives
    /// a temporary dynamic pacing ceiling `(observed_upload_kib_s * aimd_scale).max(LEDBAT_UNCAPPED_FLOOR_KIB_S)`
    /// that releases cleanly back to `0` (unlimited) once `backoff_active` clears or LEDBAT is disabled.
    pub fn apply_scale_with_observed(
        &self,
        configured_kib_s: u64,
        observed_upload_kib_s: f64,
    ) -> u64 {
        if !self.enabled {
            return configured_kib_s;
        }
        if configured_kib_s > 0 {
            return ((configured_kib_s as f64) * self.aimd_scale)
                .round()
                .max(1.0) as u64;
        }
        if !self.backoff_active
            || !observed_upload_kib_s.is_finite()
            || observed_upload_kib_s <= 0.0
        {
            return 0;
        }
        ((observed_upload_kib_s * self.aimd_scale)
            .round()
            .max(LEDBAT_UNCAPPED_FLOOR_KIB_S as f64)) as u64
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwprobeResult {
    pub duration_s: f64,
    pub bytes_transferred: u64,
    pub upload_kib_s: f64,
    pub download_kib_s: f64,
    pub executed_at: String,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub path_kind: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerLiveMetric {
    pub node_id: String,
    pub addr: String,
    pub transport: String,
    pub exempt_from_wan_caps: bool,
    pub rtt_ms: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub status: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MeshRuntimeState {
    pub wan_upload_bytes: u64,
    pub wan_download_bytes: u64,
    pub lan_upload_bytes: u64,
    pub lan_download_bytes: u64,
    pub wan_exempt_lan_bytes: u64,
    pub quota_usage: QuotaUsage,
    pub ledbat: LedbatState,
    pub last_probe: Option<BwprobeResult>,
    #[serde(default)]
    pub peers: HashMap<String, PeerLiveMetric>,
}

/// Returns `true` iff `ip` is RFC1918 private, link-local, loopback, IPv6 ULA,
/// or an IPv4-mapped IPv6 (`::ffff:x.x.x.x`) equivalent of those ranges.
pub fn is_lan_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_private() || v4.is_link_local();
            }
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Returns `true` if `ip` is non-public (RFC1918, loopback, link-local, IPv6 ULA,
/// CGNAT/Tailscale `100.64.0.0/10`, unspecified, multicast, broadcast, or IPv4-mapped IPv6 equivalents).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_lan_or_local_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 0b0100_0000)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            v6.is_unspecified() || v6.is_multicast()
        }
    }
}

/// Evaluates LAN/mDNS exemption strictly: requires `policy.lan_mdns_exempt` AND a genuine LAN/local IP.
pub fn is_lan_exempt(policy: &PolicyConfig, peer_ip: Option<IpAddr>, transport: &str) -> bool {
    if !policy.lan_mdns_exempt {
        return false;
    }
    match peer_ip {
        Some(ip) => is_lan_or_local_ip(ip),
        None => transport == "lan_mdns",
    }
}

/// Token bucket rate limiter (`0` KiB/s = unlimited).
#[derive(Debug)]
pub struct TokenBucket {
    rate_bytes_per_sec: f64,
    capacity_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(kib_per_sec: u64) -> Self {
        let bps = (kib_per_sec as f64) * 1024.0;
        let cap = if bps <= 0.0 { f64::INFINITY } else { bps.max(16_384.0) };
        Self {
            rate_bytes_per_sec: bps,
            capacity_bytes: cap,
            tokens: cap,
            last_refill: Instant::now(),
        }
    }

    pub fn set_rate_kib_s(&mut self, kib_per_sec: u64) {
        self.refill();
        let prev_bps = self.rate_bytes_per_sec;
        self.rate_bytes_per_sec = (kib_per_sec as f64) * 1024.0;
        self.capacity_bytes = if self.rate_bytes_per_sec <= 0.0 {
            f64::INFINITY
        } else {
            self.rate_bytes_per_sec.max(16_384.0)
        };
        if self.rate_bytes_per_sec <= 0.0 {
            self.tokens = f64::INFINITY;
        } else if prev_bps <= 0.0 || self.rate_bytes_per_sec > prev_bps {
            self.tokens = self.tokens.max(0.0).min(self.capacity_bytes);
        } else if self.tokens > self.capacity_bytes {
            self.tokens = self.capacity_bytes;
        }
    }

    fn refill(&mut self) {
        if self.rate_bytes_per_sec <= 0.0 {
            self.tokens = f64::INFINITY;
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.capacity_bytes);
    }

    /// Consumes `bytes` immediately if available; otherwise returns how many seconds to wait.
    pub fn try_consume(&mut self, bytes: usize) -> Result<(), f64> {
        if self.rate_bytes_per_sec <= 0.0 {
            return Ok(());
        }
        self.refill();
        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            Ok(())
        } else {
            let deficit = needed - self.tokens;
            Err(deficit / self.rate_bytes_per_sec)
        }
    }

    /// Reserves `bytes` in the token bucket (allowing bounded debt) and returns the pace delay.
    pub fn consume_and_wait(&mut self, bytes: usize) -> f64 {
        self.consume_and_wait_priority(bytes, PriorityTier::P2)
    }

    /// Reserves `bytes` in the token bucket with priority preemption semantics (`P0` fast-lane, `P1` debt-free over `P2`).
    pub fn consume_and_wait_priority(&mut self, bytes: usize, priority: PriorityTier) -> f64 {
        if self.rate_bytes_per_sec <= 0.0 || bytes == 0 {
            return 0.0;
        }
        if priority == PriorityTier::P0 {
            return 0.0;
        }
        self.refill();
        if priority == PriorityTier::P1 && self.tokens < 0.0 {
            // Do not force P1 interactive traffic to pay off debt accumulated by P2 background backlog.
            self.tokens = 0.0;
        }
        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            return 0.0;
        }
        let deficit = needed - self.tokens;
        let max_debt = self.rate_bytes_per_sec * 0.25;
        self.tokens = (self.tokens - needed).max(-max_debt);
        (deficit / self.rate_bytes_per_sec).min(0.25)
    }
}

/// 3-tier `P0`/`P1`/`P2` priority queue ensuring safety alerts (`P0`) and interactive `.zim.idx` pulls (`P1`)
/// are never starved by background seeding (`P2`).
#[derive(Debug, Default)]
pub struct PriorityQueue<T> {
    p0: VecDeque<T>,
    p1: VecDeque<T>,
    p2: VecDeque<T>,
}

impl<T> PriorityQueue<T> {
    pub fn push(&mut self, tier: PriorityTier, item: T) {
        match tier {
            PriorityTier::P0 => self.p0.push_back(item),
            PriorityTier::P1 => self.p1.push_back(item),
            PriorityTier::P2 => self.p2.push_back(item),
        }
    }

    pub fn pop(&mut self) -> Option<(PriorityTier, T)> {
        if let Some(item) = self.p0.pop_front() {
            return Some((PriorityTier::P0, item));
        }
        if let Some(item) = self.p1.pop_front() {
            return Some((PriorityTier::P1, item));
        }
        self.p2.pop_front().map(|item| (PriorityTier::P2, item))
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (self.p0.len(), self.p1.len(), self.p2.len())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyUpdate {
    pub relay_mode: Option<RelayModeConfig>,
    pub network_mode: Option<NetworkMode>,
    pub lan_mdns_exempt: Option<bool>,
    pub bwprobe_enabled: Option<bool>,
    pub bwprobe_max_duration_s: Option<f64>,
    pub bwprobe_max_bytes: Option<u64>,
    pub custom_relay_url: Option<Option<String>>,
    pub custom_alpn: Option<Option<String>>,
    #[serde(default)]
    pub max_storage_mib: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitsUpdate {
    pub global_upload_kib_s: Option<u64>,
    pub global_download_kib_s: Option<u64>,
    pub per_peer_upload_kib_s: Option<u64>,
    pub per_peer_download_kib_s: Option<u64>,
    pub ledbat_enabled: Option<bool>,
    pub target_rtt_ms: Option<f64>,
    pub backoff_factor: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QuotasUpdate {
    pub daily_upload_limit_mib: Option<u64>,
    pub daily_download_limit_mib: Option<u64>,
    pub monthly_upload_limit_gib: Option<u64>,
    pub monthly_download_limit_gib: Option<u64>,
    pub reset_daily_counters: Option<bool>,
    pub reset_monthly_counters: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PriorityStats {
    pub p0_active: usize,
    pub p1_active: usize,
    pub p2_active: usize,
    pub p0_dispatched: u64,
    pub p1_dispatched: u64,
    pub p2_dispatched: u64,
    pub preemption_yields: u64,
}

#[derive(Debug, Default)]
struct PriorityGate {
    stats: Mutex<PriorityStats>,
    notify: Notify,
}

impl PriorityGate {
    fn stats(&self) -> PriorityStats {
        self.stats.lock().clone()
    }

    fn is_preempted(&self, tier: PriorityTier) -> bool {
        let g = self.stats.lock();
        match tier {
            PriorityTier::P0 => false,
            PriorityTier::P1 => g.p0_active > 0,
            PriorityTier::P2 => g.p0_active > 0 || g.p1_active > 0,
        }
    }

    async fn wait_if_preempted(&self, tier: PriorityTier) {
        if tier == PriorityTier::P0 {
            return;
        }
        loop {
            let notified = self.notify.notified();
            {
                let mut g = self.stats.lock();
                let preempted = match tier {
                    PriorityTier::P0 => false,
                    PriorityTier::P1 => g.p0_active > 0,
                    PriorityTier::P2 => g.p0_active > 0 || g.p1_active > 0,
                };
                if !preempted {
                    return;
                }
                g.preemption_yields += 1;
            }
            notified.await;
        }
    }

    async fn enter(self: &Arc<Self>, tier: PriorityTier) -> PriorityStreamGuard {
        {
            let mut g = self.stats.lock();
            match tier {
                PriorityTier::P0 => {
                    g.p0_active += 1;
                    g.p0_dispatched += 1;
                }
                PriorityTier::P1 => {
                    g.p1_active += 1;
                }
                PriorityTier::P2 => {
                    g.p2_active += 1;
                }
            }
        }
        if tier != PriorityTier::P0 {
            self.wait_if_preempted(tier).await;
            let mut g = self.stats.lock();
            match tier {
                PriorityTier::P1 => g.p1_dispatched += 1,
                PriorityTier::P2 => g.p2_dispatched += 1,
                PriorityTier::P0 => {}
            }
        }
        PriorityStreamGuard {
            gate: Arc::clone(self),
            tier,
        }
    }
}

pub struct PriorityStreamGuard {
    gate: Arc<PriorityGate>,
    tier: PriorityTier,
}

impl Drop for PriorityStreamGuard {
    fn drop(&mut self) {
        let mut g = self.gate.stats.lock();
        match self.tier {
            PriorityTier::P0 => g.p0_active = g.p0_active.saturating_sub(1),
            PriorityTier::P1 => g.p1_active = g.p1_active.saturating_sub(1),
            PriorityTier::P2 => g.p2_active = g.p2_active.saturating_sub(1),
        }
        drop(g);
        self.gate.notify.notify_waiters();
    }
}

fn bucket_cache_cap() -> NonZeroUsize {
    NonZeroUsize::new(MAX_TRACKED_PEERS).expect("MAX_TRACKED_PEERS > 0")
}

/// Evicts peer entries older than `ttl_secs` and trims the oldest remaining entries so
/// `peers.len() <= max_peers`.
pub fn evict_stale_peers(
    peers: &mut HashMap<String, PeerLiveMetric>,
    max_peers: usize,
    ttl_secs: i64,
    now_utc: DateTime<Utc>,
) -> usize {
    let before = peers.len();
    if ttl_secs > 0 {
        let cutoff = now_utc - chrono::Duration::seconds(ttl_secs);
        peers.retain(|_, metric| {
            DateTime::parse_from_rfc3339(&metric.last_seen_at)
                .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                .unwrap_or(false)
        });
    }
    if peers.len() > max_peers {
        let mut ordered: Vec<(String, String)> = peers
            .iter()
            .map(|(k, v)| (v.last_seen_at.clone(), k.clone()))
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let to_drop = peers.len() - max_peers;
        for (_, key) in ordered.into_iter().take(to_drop) {
            peers.remove(&key);
        }
    }
    before.saturating_sub(peers.len())
}

#[derive(Debug, Default)]
struct WanUploadRateTracker {
    samples: VecDeque<(Instant, u64)>,
    total_bytes: u64,
}

impl WanUploadRateTracker {
    fn prune(&mut self, now: Instant) {
        let window = Duration::from_secs(WAN_UPLOAD_RATE_WINDOW_SECS);
        while let Some(&(ts, bytes)) = self.samples.front() {
            if now.saturating_duration_since(ts) > window {
                self.samples.pop_front();
                self.total_bytes = self.total_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    fn record(&mut self, now: Instant, bytes: u64) {
        self.prune(now);
        if bytes == 0 {
            return;
        }
        if let Some((last_ts, last_bytes)) = self.samples.back_mut() {
            if now.saturating_duration_since(*last_ts).as_millis() < WAN_UPLOAD_RATE_COALESCE_MS {
                *last_bytes = last_bytes.saturating_add(bytes);
                self.total_bytes = self.total_bytes.saturating_add(bytes);
                return;
            }
        }
        self.samples.push_back((now, bytes));
        self.total_bytes = self.total_bytes.saturating_add(bytes);
    }

    fn observed_kib_s(&self, now: Instant) -> f64 {
        let window = Duration::from_secs(WAN_UPLOAD_RATE_WINDOW_SECS);
        let mut total_bytes: u64 = 0;
        let mut oldest: Option<Instant> = None;
        for &(ts, bytes) in &self.samples {
            if now.saturating_duration_since(ts) <= window {
                if oldest.is_none() {
                    oldest = Some(ts);
                }
                total_bytes = total_bytes.saturating_add(bytes);
            }
        }
        if total_bytes == 0 {
            return 0.0;
        }
        let span_s = now
            .saturating_duration_since(oldest.unwrap_or(now))
            .as_secs_f64()
            .clamp(1.0, WAN_UPLOAD_RATE_WINDOW_SECS as f64);
        (total_bytes as f64 / 1024.0) / span_s
    }
}

struct EngineInner {
    state_dir: Option<PathBuf>,
    config: MeshConfig,
    runtime: MeshRuntimeState,
    global_up_bucket: TokenBucket,
    global_down_bucket: TokenBucket,
    peer_up_buckets: LruCache<String, TokenBucket>,
    peer_down_buckets: LruCache<String, TokenBucket>,
    wan_upload_rate: WanUploadRateTracker,
    /// Latched WAN upload rate (KiB/s) at congestion onset for uncapped (`0 KiB/s`) LEDBAT pacing,
    /// preventing downward self-throttling spirals during AIMD recovery and clearing when backoff ends.
    ledbat_uncapped_ref_upload_kib_s: Option<f64>,
}

#[derive(Clone)]
pub struct PolicyEngine {
    inner: Arc<RwLock<EngineInner>>,
    persist_lock: Arc<Mutex<()>>,
    priority_gate: Arc<PriorityGate>,
    metrics_db: MetricsDb,
    storage_degraded: Arc<AtomicBool>,
    persist_errors: Arc<AtomicU64>,
    enospc_errors: Arc<AtomicU64>,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine").finish_non_exhaustive()
    }
}

impl PolicyEngine {
    pub fn in_memory(default_policy: PolicyConfig) -> Self {
        let mut config = MeshConfig::default();
        config.policy = default_policy;
        Self {
            inner: Arc::new(RwLock::new(EngineInner {
                state_dir: None,
                global_up_bucket: TokenBucket::new(config.rate_limits.global_upload_kib_s),
                global_down_bucket: TokenBucket::new(config.rate_limits.global_download_kib_s),
                peer_up_buckets: LruCache::new(bucket_cache_cap()),
                peer_down_buckets: LruCache::new(bucket_cache_cap()),
                wan_upload_rate: WanUploadRateTracker::default(),
                ledbat_uncapped_ref_upload_kib_s: None,
                config,
                runtime: MeshRuntimeState::default(),
            })),
            persist_lock: Arc::new(Mutex::new(())),
            priority_gate: Arc::new(PriorityGate::default()),
            metrics_db: MetricsDb::in_memory(),
            storage_degraded: Arc::new(AtomicBool::new(false)),
            persist_errors: Arc::new(AtomicU64::new(0)),
            enospc_errors: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn open(state_dir: impl AsRef<Path>, default_policy: PolicyConfig) -> Result<Self, PolicyError> {
        let dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let cfg_path = dir.join("mesh_config.json");
        let config = if cfg_path.is_file() {
            let raw = fs::read_to_string(&cfg_path)?;
            serde_json::from_str::<MeshConfig>(&raw).unwrap_or_else(|_| {
                let mut c = MeshConfig::default();
                c.policy = default_policy.clone();
                c
            })
        } else {
            let mut c = MeshConfig::default();
            c.policy = default_policy;
            c
        };

        let state_path = dir.join("mesh_state.json");
        let mut runtime = if state_path.is_file() {
            let raw = fs::read_to_string(&state_path)?;
            serde_json::from_str::<MeshRuntimeState>(&raw).unwrap_or_default()
        } else {
            MeshRuntimeState::default()
        };

        // Open embedded redb metrics store and monotonically seed from any legacy JSON totals.
        let metrics_db = MetricsDb::open_or_degraded(&dir);
        metrics_db.seed_floor_from_legacy(
            runtime.wan_upload_bytes,
            runtime.wan_download_bytes,
            runtime.lan_upload_bytes,
            runtime.lan_download_bytes,
            runtime.wan_exempt_lan_bytes,
        );
        let snap = metrics_db.snapshot();
        runtime.wan_upload_bytes = runtime.wan_upload_bytes.max(snap.wan_upload_bytes);
        runtime.wan_download_bytes = runtime.wan_download_bytes.max(snap.wan_download_bytes);
        runtime.lan_upload_bytes = runtime.lan_upload_bytes.max(snap.lan_upload_bytes);
        runtime.lan_download_bytes = runtime.lan_download_bytes.max(snap.lan_download_bytes);
        runtime.wan_exempt_lan_bytes = runtime.wan_exempt_lan_bytes.max(snap.wan_exempt_lan_bytes);
        evict_stale_peers(&mut runtime.peers, MAX_TRACKED_PEERS, PEER_TTL_SECS, Utc::now());

        let engine = Self {
            inner: Arc::new(RwLock::new(EngineInner {
                state_dir: Some(dir),
                global_up_bucket: TokenBucket::new(config.rate_limits.global_upload_kib_s),
                global_down_bucket: TokenBucket::new(config.rate_limits.global_download_kib_s),
                peer_up_buckets: LruCache::new(bucket_cache_cap()),
                peer_down_buckets: LruCache::new(bucket_cache_cap()),
                wan_upload_rate: WanUploadRateTracker::default(),
                ledbat_uncapped_ref_upload_kib_s: None,
                config,
                runtime,
            })),
            persist_lock: Arc::new(Mutex::new(())),
            priority_gate: Arc::new(PriorityGate::default()),
            metrics_db,
            storage_degraded: Arc::new(AtomicBool::new(false)),
            persist_errors: Arc::new(AtomicU64::new(0)),
            enospc_errors: Arc::new(AtomicU64::new(0)),
        };
        engine.persist_locked()?;
        Ok(engine)
    }

    #[cfg(feature = "server")]
    pub fn metrics_db(&self) -> &MetricsDb {
        &self.metrics_db
    }

    pub fn is_storage_degraded(&self) -> bool {
        self.storage_degraded.load(Ordering::Relaxed)
    }

    pub fn persist_error_count(&self) -> u64 {
        self.persist_errors.load(Ordering::Relaxed)
    }

    pub fn enospc_error_count(&self) -> u64 {
        self.enospc_errors.load(Ordering::Relaxed)
    }

    fn record_persist_io_err(&self, err: &std::io::Error) -> Result<(), PolicyError> {
        self.persist_errors.fetch_add(1, Ordering::Relaxed);
        let enospc = is_enospc_io(err);
        if enospc {
            self.enospc_errors.fetch_add(1, Ordering::Relaxed);
            self.storage_degraded.store(true, Ordering::Relaxed);
            self.metrics_db.record_persist_error(true);
            tracing::warn!(
                "ENOSPC/disk-quota error while persisting policy state ({err}); degrading gracefully with in-memory state"
            );
            return Ok(());
        }
        self.storage_degraded.store(true, Ordering::Relaxed);
        self.metrics_db.record_persist_error(false);
        Err(PolicyError::Io(std::io::Error::new(
            err.kind(),
            err.to_string(),
        )))
    }

    fn persist_locked(&self) -> Result<(), PolicyError> {
        // Serialize concurrent persists so older snapshots never overwrite newer state and
        // temp files never collide within the same process.
        let _pguard = self.persist_lock.lock();
        let (state_dir, config, runtime) = {
            let guard = self.inner.read();
            (
                guard.state_dir.clone(),
                guard.config.clone(),
                guard.runtime.clone(),
            )
        };
        if let Some(dir) = state_dir {
            let res_cfg = atomic_write_json(&dir.join("mesh_config.json"), &config);
            let res_state = atomic_write_json(&dir.join("mesh_state.json"), &runtime);
            match (res_cfg, res_state) {
                (Ok(()), Ok(())) => {
                    self.storage_degraded.store(false, Ordering::Relaxed);
                }
                (Err(PolicyError::Io(e)), _) | (_, Err(PolicyError::Io(e))) => {
                    return self.record_persist_io_err(&e);
                }
                (Err(e), _) | (_, Err(e)) => {
                    self.persist_errors.fetch_add(1, Ordering::Relaxed);
                    self.storage_degraded.store(true, Ordering::Relaxed);
                    self.metrics_db.record_persist_error(false);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub fn config(&self) -> MeshConfig {
        self.inner.read().config.clone()
    }

    pub fn runtime_state(&self) -> MeshRuntimeState {
        self.inner.read().runtime.clone()
    }

    pub fn update_policy(&self, update: PolicyUpdate) -> Result<PolicyConfig, PolicyError> {
        let mut guard = self.inner.write();
        let mut next = guard.config.policy.clone();

        if let Some(rm) = update.relay_mode {
            next.relay_mode = rm;
        }
        if let Some(nm) = update.network_mode {
            next.network_mode = nm;
        }
        if let Some(exempt) = update.lan_mdns_exempt {
            next.lan_mdns_exempt = exempt;
        }
        if let Some(dur) = update.bwprobe_max_duration_s {
            if !dur.is_finite() || dur <= 0.0 || dur > BWPROBE_HARD_MAX_DURATION_S {
                return Err(PolicyError::Validation {
                    field: "bwprobe_max_duration_s".to_string(),
                    message: format!("must be in (0, {BWPROBE_HARD_MAX_DURATION_S}]"),
                });
            }
            next.bwprobe_max_duration_s = dur;
        }
        if let Some(bytes) = update.bwprobe_max_bytes {
            if bytes == 0 || bytes > BWPROBE_HARD_MAX_BYTES {
                return Err(PolicyError::Validation {
                    field: "bwprobe_max_bytes".to_string(),
                    message: format!("must be in (0, {BWPROBE_HARD_MAX_BYTES}]"),
                });
            }
            next.bwprobe_max_bytes = bytes;
        }
        if let Some(url) = update.custom_relay_url {
            next.custom_relay_url = url;
        }
        if let Some(alpn) = update.custom_alpn {
            next.custom_alpn = alpn;
        }
        if let Some(max_mib) = update.max_storage_mib {
            next.max_storage_mib = max_mib;
        }

        if let Some(true) = update.bwprobe_enabled {
            if !next.bwprobe_allowed() {
                return Err(PolicyError::BwprobeForbiddenInMode {
                    reason: next.block_reason().unwrap_or_else(|| "probe forbidden".to_string()),
                });
            }
            next.bwprobe_enabled = true;
        } else if let Some(false) = update.bwprobe_enabled {
            next.bwprobe_enabled = false;
        } else if !next.bwprobe_allowed() {
            next.bwprobe_enabled = false;
        }

        guard.config.policy = next.clone();
        drop(guard);
        self.persist_locked()?;
        Ok(next)
    }

    pub fn update_rate_limits(&self, update: RateLimitsUpdate) -> Result<RateLimitsConfig, PolicyError> {
        let mut guard = self.inner.write();
        let mut next = guard.config.rate_limits.clone();
        if let Some(v) = update.global_upload_kib_s {
            next.global_upload_kib_s = v;
        }
        if let Some(v) = update.global_download_kib_s {
            next.global_download_kib_s = v;
        }
        if let Some(v) = update.per_peer_upload_kib_s {
            next.per_peer_upload_kib_s = v;
        }
        if let Some(v) = update.per_peer_download_kib_s {
            next.per_peer_download_kib_s = v;
        }
        if next.global_upload_kib_s > 0 && next.per_peer_upload_kib_s > next.global_upload_kib_s {
            return Err(PolicyError::Validation {
                field: "per_peer_upload_kib_s".to_string(),
                message: "per_peer_upload_kib_s cannot exceed global_upload_kib_s".to_string(),
            });
        }
        if next.global_download_kib_s > 0 && next.per_peer_download_kib_s > next.global_download_kib_s {
            return Err(PolicyError::Validation {
                field: "per_peer_download_kib_s".to_string(),
                message: "per_peer_download_kib_s cannot exceed global_download_kib_s".to_string(),
            });
        }
        if let Some(v) = update.ledbat_enabled {
            next.ledbat_enabled = v;
        }
        if let Some(rtt) = update.target_rtt_ms {
            if !rtt.is_finite() || !(10.0..=5000.0).contains(&rtt) {
                return Err(PolicyError::Validation {
                    field: "target_rtt_ms".to_string(),
                    message: "must be in [10.0, 5000.0]".to_string(),
                });
            }
            next.target_rtt_ms = rtt;
        }
        if let Some(bf) = update.backoff_factor {
            if !bf.is_finite() || bf <= 0.0 || bf >= 1.0 {
                return Err(PolicyError::Validation {
                    field: "backoff_factor".to_string(),
                    message: "must be in (0.0, 1.0)".to_string(),
                });
            }
            next.backoff_factor = bf;
        }

        guard.global_up_bucket.set_rate_kib_s(next.global_upload_kib_s);
        guard.global_down_bucket.set_rate_kib_s(next.global_download_kib_s);
        guard.runtime.ledbat.enabled = next.ledbat_enabled;
        guard.runtime.ledbat.target_rtt_ms = next.target_rtt_ms;
        guard.runtime.ledbat.backoff_factor = next.backoff_factor;
        if !next.ledbat_enabled {
            guard.runtime.ledbat.backoff_active = false;
            guard.runtime.ledbat.aimd_scale = 1.0;
            guard.ledbat_uncapped_ref_upload_kib_s = None;
        }
        guard.config.rate_limits = next.clone();
        drop(guard);
        self.persist_locked()?;
        Ok(next)
    }

    pub fn update_quotas(&self, update: QuotasUpdate) -> Result<QuotasConfig, PolicyError> {
        let mut guard = self.inner.write();
        let mut next = guard.config.quotas.clone();
        if let Some(v) = update.daily_upload_limit_mib {
            next.daily_upload_limit_mib = v;
        }
        if let Some(v) = update.daily_download_limit_mib {
            next.daily_download_limit_mib = v;
        }
        if let Some(v) = update.monthly_upload_limit_gib {
            next.monthly_upload_limit_gib = v;
        }
        if let Some(v) = update.monthly_download_limit_gib {
            next.monthly_download_limit_gib = v;
        }
        if next.monthly_upload_limit_gib > 0
            && next.daily_upload_limit_mib > 0
            && next.monthly_upload_limit_gib * 1024 < next.daily_upload_limit_mib
        {
            return Err(PolicyError::Validation {
                field: "monthly_upload_limit_gib".to_string(),
                message: "monthly * 1024 must be >= daily".to_string(),
            });
        }
        if next.monthly_download_limit_gib > 0
            && next.daily_download_limit_mib > 0
            && next.monthly_download_limit_gib * 1024 < next.daily_download_limit_mib
        {
            return Err(PolicyError::Validation {
                field: "monthly_download_limit_gib".to_string(),
                message: "monthly * 1024 must be >= daily".to_string(),
            });
        }
        if update.reset_daily_counters == Some(true) {
            guard.runtime.quota_usage.daily_upload_bytes = 0;
            guard.runtime.quota_usage.daily_download_bytes = 0;
            self.metrics_db.reset_daily_quota();
        }
        if update.reset_monthly_counters == Some(true) {
            guard.runtime.quota_usage.monthly_upload_bytes = 0;
            guard.runtime.quota_usage.monthly_download_bytes = 0;
            self.metrics_db.reset_monthly_quota();
        }
        guard.config.quotas = next.clone();
        drop(guard);
        self.persist_locked()?;
        Ok(next)
    }

    pub fn update_schedules(&self, schedules: SchedulesConfig) -> Result<SchedulesConfig, PolicyError> {
        #[cfg(feature = "server")]
        {
            let _tz: Tz = schedules.timezone.parse().map_err(|_| PolicyError::Validation {
                field: "timezone".to_string(),
                message: format!("invalid IANA timezone: {}", schedules.timezone),
            })?;
        }
        #[cfg(not(feature = "server"))]
        {
            let tz = schedules.timezone.trim();
            if tz.is_empty() || (!tz.eq_ignore_ascii_case("UTC") && !tz.eq_ignore_ascii_case("Etc/UTC") && !tz.contains('/')) {
                return Err(PolicyError::Validation {
                    field: "timezone".to_string(),
                    message: format!("invalid timezone for mobile UTC schedule engine: {}", schedules.timezone),
                });
            }
        }
        validate_schedule_windows(&schedules.windows)?;
        let mut guard = self.inner.write();
        guard.config.schedules = schedules.clone();
        drop(guard);
        self.persist_locked()?;
        Ok(schedules)
    }

    /// Evaluates `/nosignalmesh/bwprobe/1` (and legacy `/openmapzim/bwprobe/1`) permission, returning `409 Conflict` if locked/disabled.
    pub fn authorize_bwprobe(
        &self,
        requested_duration_s: Option<f64>,
        requested_bytes: Option<u64>,
    ) -> Result<(f64, u64), PolicyError> {
        let guard = self.inner.read();
        let p = &guard.config.policy;
        if !p.bwprobe_allowed() || !p.bwprobe_enabled {
            self.metrics_db.inc_policy_denial();
            return Err(PolicyError::BwprobeForbiddenInMode {
                reason: p
                    .block_reason()
                    .unwrap_or_else(|| "bwprobe is disabled in policy".to_string()),
            });
        }
        let max_d = p.bwprobe_max_duration_s.min(BWPROBE_HARD_MAX_DURATION_S);
        let max_b = p.bwprobe_max_bytes.min(BWPROBE_HARD_MAX_BYTES);
        let dur = requested_duration_s.unwrap_or(max_d).clamp(0.1, max_d);
        let bytes = requested_bytes.unwrap_or(max_b).clamp(1024, max_b);
        Ok((dur, bytes))
    }

    pub fn record_bwprobe(&self, result: BwprobeResult) -> Result<(), PolicyError> {
        {
            let mut guard = self.inner.write();
            guard.runtime.last_probe = Some(result);
        }
        self.persist_locked()
    }

    pub fn enforce_storage_budget(&self, current_bytes: u64, incoming_bytes: u64) -> Result<(), PolicyError> {
        let max_mib = self.inner.read().config.policy.max_storage_mib;
        if max_mib > 0 {
            let max_bytes = max_mib.saturating_mul(1024 * 1024);
            if current_bytes.saturating_add(incoming_bytes) > max_bytes {
                self.metrics_db.inc_policy_denial();
                return Err(PolicyError::StorageBudgetExceeded {
                    detail: format!(
                        "incoming {} bytes + used {} bytes exceeds cap {} MiB ({} bytes)",
                        incoming_bytes, current_bytes, max_mib, max_bytes
                    ),
                });
            }
        }
        Ok(())
    }

    pub async fn enter_priority_stream(&self, tier: PriorityTier) -> PriorityStreamGuard {
        self.priority_gate.enter(tier).await
    }

    pub async fn wait_if_preempted(&self, tier: PriorityTier) {
        self.priority_gate.wait_if_preempted(tier).await;
    }

    pub fn is_priority_preempted(&self, tier: PriorityTier) -> bool {
        self.priority_gate.is_preempted(tier)
    }

    pub fn priority_stats(&self) -> PriorityStats {
        self.priority_gate.stats()
    }

    /// Pre-flight check for schedule pause & rolling WAN quotas without mutating counters.
    pub fn check_transfer_pre_flight(
        &self,
        peer_ip: Option<IpAddr>,
        transport: &str,
        upload: bool,
        bytes: u64,
    ) -> Result<(), PolicyError> {
        let now_utc = Utc::now();
        let mut guard = self.inner.write();
        if is_lan_exempt(&guard.config.policy, peer_ip, transport) {
            return Ok(());
        }
        roll_quota_windows(&mut guard.runtime.quota_usage, now_utc);
        let (_, _, sched_mode) = effective_rates_locked(&guard, now_utc);
        if sched_mode == "paused" {
            return Err(PolicyError::SchedulePaused {
                reason: "WAN transfers paused during active schedule window".to_string(),
            });
        }
        let q = &guard.config.quotas;
        let u = &guard.runtime.quota_usage;
        if upload {
            if q.daily_upload_limit_mib > 0
                && u.daily_upload_bytes + bytes > q.daily_upload_limit_mib * 1024 * 1024
            {
                return Err(PolicyError::QuotaExhausted {
                    detail: "daily WAN upload quota exhausted".to_string(),
                });
            }
            if q.monthly_upload_limit_gib > 0
                && u.monthly_upload_bytes + bytes > q.monthly_upload_limit_gib * 1024 * 1024 * 1024
            {
                return Err(PolicyError::QuotaExhausted {
                    detail: "monthly WAN upload quota exhausted".to_string(),
                });
            }
        } else {
            if q.daily_download_limit_mib > 0
                && u.daily_download_bytes + bytes > q.daily_download_limit_mib * 1024 * 1024
            {
                return Err(PolicyError::QuotaExhausted {
                    detail: "daily WAN download quota exhausted".to_string(),
                });
            }
            if q.monthly_download_limit_gib > 0
                && u.monthly_download_bytes + bytes > q.monthly_download_limit_gib * 1024 * 1024 * 1024
            {
                return Err(PolicyError::QuotaExhausted {
                    detail: "monthly WAN download quota exhausted".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Evaluates active schedule mode and returns any token-bucket sleep duration required to pace `bytes`.
    pub fn acquire_pace_delay(
        &self,
        peer_id: &str,
        peer_ip: Option<IpAddr>,
        transport: &str,
        upload: bool,
        bytes: usize,
        now_utc: DateTime<Utc>,
    ) -> Result<Duration, PolicyError> {
        self.acquire_pace_delay_with_priority(
            peer_id,
            peer_ip,
            transport,
            upload,
            bytes,
            now_utc,
            PriorityTier::P2,
        )
    }

    pub fn acquire_pace_delay_with_priority(
        &self,
        peer_id: &str,
        peer_ip: Option<IpAddr>,
        transport: &str,
        upload: bool,
        bytes: usize,
        now_utc: DateTime<Utc>,
        priority: PriorityTier,
    ) -> Result<Duration, PolicyError> {
        let mut guard = self.inner.write();
        if is_lan_exempt(&guard.config.policy, peer_ip, transport) {
            return Ok(Duration::ZERO);
        }

        let (eff_global_up, eff_global_down, sched_mode) = effective_rates_locked(&guard, now_utc);
        if sched_mode == "paused" {
            self.metrics_db.inc_policy_denial();
            return Err(PolicyError::SchedulePaused {
                reason: "WAN transfers paused during active schedule window".to_string(),
            });
        }

        let (global_cap, per_peer_cap) = if upload {
            (eff_global_up, guard.config.rate_limits.per_peer_upload_kib_s)
        } else {
            (eff_global_down, guard.config.rate_limits.per_peer_download_kib_s)
        };
        let eff_peer_cap = if per_peer_cap > 0 {
            guard.runtime.ledbat.apply_scale(per_peer_cap)
        } else {
            0
        };

        let mut wait_s = 0.0f64;
        if upload {
            guard.global_up_bucket.set_rate_kib_s(global_cap);
            wait_s = wait_s.max(
                guard
                    .global_up_bucket
                    .consume_and_wait_priority(bytes, priority),
            );
            let pb = guard
                .peer_up_buckets
                .get_or_insert_mut(peer_id.to_string(), || TokenBucket::new(eff_peer_cap));
            pb.set_rate_kib_s(eff_peer_cap);
            wait_s = wait_s.max(pb.consume_and_wait_priority(bytes, priority));
        } else {
            guard.global_down_bucket.set_rate_kib_s(global_cap);
            wait_s = wait_s.max(
                guard
                    .global_down_bucket
                    .consume_and_wait_priority(bytes, priority),
            );
            let pb = guard
                .peer_down_buckets
                .get_or_insert_mut(peer_id.to_string(), || TokenBucket::new(eff_peer_cap));
            pb.set_rate_kib_s(eff_peer_cap);
            wait_s = wait_s.max(pb.consume_and_wait_priority(bytes, priority));
        }

        if wait_s > 0.0 {
            Ok(Duration::from_secs_f64(wait_s))
        } else {
            Ok(Duration::ZERO)
        }
    }

    /// Checks and records transfer bytes under LAN exemption, rolling WAN quotas, and LEDBAT RTT.
    pub fn check_and_record_transfer(
        &self,
        peer_id: &str,
        peer_ip: Option<IpAddr>,
        transport: &str,
        upload: bool,
        bytes: u64,
        rtt_ms: Option<f64>,
    ) -> Result<bool, PolicyError> {
        self.check_and_record_transfer_with_addr(
            peer_id, peer_ip, None, transport, upload, bytes, rtt_ms,
        )
    }

    pub fn check_and_record_transfer_with_addr(
        &self,
        peer_id: &str,
        peer_ip: Option<IpAddr>,
        remote_addr_str: Option<&str>,
        transport: &str,
        upload: bool,
        bytes: u64,
        rtt_ms: Option<f64>,
    ) -> Result<bool, PolicyError> {
        let now_utc = Utc::now();
        let mut guard = self.inner.write();
        let exempt = is_lan_exempt(&guard.config.policy, peer_ip, transport);
        roll_quota_windows(&mut guard.runtime.quota_usage, now_utc);
        self.metrics_db.roll_windows_if_needed(now_utc);

        let now_instant = Instant::now();
        if let Some(rtt) = rtt_ms {
            let target = guard.config.rate_limits.target_rtt_ms;
            let bf = guard.config.rate_limits.backoff_factor;
            let enabled = guard.config.rate_limits.ledbat_enabled;
            guard.runtime.ledbat.record_rtt_at(
                rtt,
                target,
                bf,
                enabled,
                now_utc.timestamp(),
            );
            sync_uncapped_ledbat_ref_locked(&mut guard, now_instant);
        }

        let peer_addr_display = remote_addr_str
            .map(str::to_string)
            .or_else(|| peer_ip.map(|ip| ip.to_string()))
            .unwrap_or_else(|| "relay".to_string());
        let now_iso = now_utc.to_rfc3339();
        let prev_rtt = rtt_ms.unwrap_or(0.0);

        if exempt {
            if upload {
                guard.runtime.lan_upload_bytes += bytes;
            } else {
                guard.runtime.lan_download_bytes += bytes;
            }
            guard.runtime.wan_exempt_lan_bytes += bytes;
            let entry = guard
                .runtime
                .peers
                .entry(peer_id.to_string())
                .or_insert_with(|| PeerLiveMetric {
                    node_id: peer_id.to_string(),
                    addr: peer_addr_display.clone(),
                    transport: transport.to_string(),
                    exempt_from_wan_caps: true,
                    rtt_ms: prev_rtt,
                    bytes_sent: 0,
                    bytes_received: 0,
                    status: "connected".to_string(),
                    last_seen_at: now_iso.clone(),
                });
            entry.addr = peer_addr_display;
            entry.transport = transport.to_string();
            entry.exempt_from_wan_caps = true;
            if prev_rtt > 0.0 {
                entry.rtt_ms = prev_rtt;
            }
            if upload {
                entry.bytes_sent += bytes;
            } else {
                entry.bytes_received += bytes;
            }
            entry.status = "connected".to_string();
            entry.last_seen_at = now_iso;
            if guard.runtime.peers.len() > MAX_TRACKED_PEERS {
                evict_stale_peers(&mut guard.runtime.peers, MAX_TRACKED_PEERS, PEER_TTL_SECS, now_utc);
            }
            drop(guard);
            self.metrics_db.record_transfer(true, upload, bytes);
            if upload {
                self.metrics_db.inc_chunks_served(1);
            } else {
                self.metrics_db.inc_chunks_downloaded(1);
            }
            self.persist_locked()?;
            return Ok(true);
        }

        let (_, _, sched_mode) = effective_rates_locked(&guard, now_utc);
        if sched_mode == "paused" {
            self.metrics_db.inc_policy_denial();
            return Err(PolicyError::SchedulePaused {
                reason: "WAN transfers paused during active schedule window".to_string(),
            });
        }

        // Enforce rolling WAN quotas on non-exempt peers.
        let q = &guard.config.quotas;
        let u = &guard.runtime.quota_usage;
        if upload {
            if q.daily_upload_limit_mib > 0
                && u.daily_upload_bytes + bytes > q.daily_upload_limit_mib * 1024 * 1024
            {
                self.metrics_db.inc_policy_denial();
                return Err(PolicyError::QuotaExhausted {
                    detail: "daily WAN upload quota exhausted".to_string(),
                });
            }
            if q.monthly_upload_limit_gib > 0
                && u.monthly_upload_bytes + bytes > q.monthly_upload_limit_gib * 1024 * 1024 * 1024
            {
                self.metrics_db.inc_policy_denial();
                return Err(PolicyError::QuotaExhausted {
                    detail: "monthly WAN upload quota exhausted".to_string(),
                });
            }
        } else {
            if q.daily_download_limit_mib > 0
                && u.daily_download_bytes + bytes > q.daily_download_limit_mib * 1024 * 1024
            {
                self.metrics_db.inc_policy_denial();
                return Err(PolicyError::QuotaExhausted {
                    detail: "daily WAN download quota exhausted".to_string(),
                });
            }
            if q.monthly_download_limit_gib > 0
                && u.monthly_download_bytes + bytes > q.monthly_download_limit_gib * 1024 * 1024 * 1024
            {
                self.metrics_db.inc_policy_denial();
                return Err(PolicyError::QuotaExhausted {
                    detail: "monthly WAN download quota exhausted".to_string(),
                });
            }
        }

        let is_lan_traffic =
            transport == "lan_mdns" || peer_ip.map(is_lan_or_local_ip).unwrap_or(false);
        if upload {
            if is_lan_traffic {
                guard.runtime.lan_upload_bytes += bytes;
            } else {
                guard.runtime.wan_upload_bytes += bytes;
            }
            guard.runtime.quota_usage.daily_upload_bytes += bytes;
            guard.runtime.quota_usage.monthly_upload_bytes += bytes;
            guard.wan_upload_rate.record(now_instant, bytes);
            sync_uncapped_ledbat_ref_locked(&mut guard, now_instant);
        } else {
            if is_lan_traffic {
                guard.runtime.lan_download_bytes += bytes;
            } else {
                guard.runtime.wan_download_bytes += bytes;
            }
            guard.runtime.quota_usage.daily_download_bytes += bytes;
            guard.runtime.quota_usage.monthly_download_bytes += bytes;
        }

        let entry = guard
            .runtime
            .peers
            .entry(peer_id.to_string())
            .or_insert_with(|| PeerLiveMetric {
                node_id: peer_id.to_string(),
                addr: peer_addr_display.clone(),
                transport: transport.to_string(),
                exempt_from_wan_caps: false,
                rtt_ms: prev_rtt,
                bytes_sent: 0,
                bytes_received: 0,
                status: "connected".to_string(),
                last_seen_at: now_iso.clone(),
            });
        entry.addr = peer_addr_display;
        entry.transport = transport.to_string();
        entry.exempt_from_wan_caps = false;
        if prev_rtt > 0.0 {
            entry.rtt_ms = prev_rtt;
        }
        if upload {
            entry.bytes_sent += bytes;
        } else {
            entry.bytes_received += bytes;
        }
        entry.status = "connected".to_string();
        entry.last_seen_at = now_iso;
        if guard.runtime.peers.len() > MAX_TRACKED_PEERS {
            evict_stale_peers(&mut guard.runtime.peers, MAX_TRACKED_PEERS, PEER_TTL_SECS, now_utc);
        }

        drop(guard);
        self.metrics_db.record_transfer(is_lan_traffic, upload, bytes);
        if upload {
            self.metrics_db.inc_chunks_served(1);
        } else {
            self.metrics_db.inc_chunks_downloaded(1);
        }
        self.persist_locked()?;
        Ok(false)
    }

    pub fn effective_rates_kib_s(&self, now_utc: DateTime<Utc>) -> (u64, u64, String) {
        let guard = self.inner.read();
        effective_rates_locked(&guard, now_utc)
    }

    pub fn observed_wan_upload_kib_s(&self) -> f64 {
        let guard = self.inner.read();
        guard.wan_upload_rate.observed_kib_s(Instant::now())
    }

    pub fn is_leaderboard_active(&self) -> bool {
        self.inner.read().config.policy.is_leaderboard_active()
    }

    pub fn set_leaderboard_opt_in(&self, opt_in: bool) -> Result<PolicyConfig, PolicyError> {
        let next = {
            let mut guard = self.inner.write();
            guard.config.policy.leaderboard_opt_in = opt_in;
            guard.config.policy.clone()
        };
        self.persist_locked()?;
        Ok(next)
    }

    pub fn set_publisher_trust(
        &self,
        trusted_keys: Option<Vec<String>>,
        allow_unpinned: Option<bool>,
    ) -> Result<PolicyConfig, PolicyError> {
        let mut normalized_keys: Option<Vec<String>> = None;
        if let Some(keys) = trusted_keys {
            let mut out = Vec::with_capacity(keys.len());
            for raw in keys {
                let k = raw.trim().to_ascii_lowercase();
                if k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(PolicyError::Validation {
                        field: "trusted_publisher_keys".to_string(),
                        message: format!("expected 64-hex Ed25519 public key, got '{raw}'"),
                    });
                }
                if !out.contains(&k) {
                    out.push(k);
                }
            }
            normalized_keys = Some(out);
        }
        let next = {
            let mut guard = self.inner.write();
            if let Some(keys) = normalized_keys {
                guard.config.policy.trusted_publisher_keys = keys;
            }
            if let Some(allow) = allow_unpinned {
                guard.config.policy.allow_unpinned_community_keys = allow;
            }
            guard.config.policy.clone()
        };
        self.persist_locked()?;
        Ok(next)
    }
}

fn sync_uncapped_ledbat_ref_locked(guard: &mut EngineInner, now: Instant) {
    if !guard.runtime.ledbat.enabled || !guard.runtime.ledbat.backoff_active {
        guard.ledbat_uncapped_ref_upload_kib_s = None;
        return;
    }
    let observed = guard.wan_upload_rate.observed_kib_s(now);
    if observed > 0.0 {
        guard.ledbat_uncapped_ref_upload_kib_s = Some(match guard.ledbat_uncapped_ref_upload_kib_s {
            Some(prev) => prev.max(observed),
            None => observed,
        });
    }
}

fn effective_rates_locked(guard: &EngineInner, now_utc: DateTime<Utc>) -> (u64, u64, String) {
    let mut up = guard.config.rate_limits.global_upload_kib_s;
    let mut down = guard.config.rate_limits.global_download_kib_s;
    let mut mode = "unscheduled".to_string();

    if guard.config.schedules.enabled {
        #[cfg(feature = "server")]
        let local_opt = guard
            .config
            .schedules
            .timezone
            .parse::<Tz>()
            .ok()
            .map(|tz| {
                let local = now_utc.with_timezone(&tz);
                (
                    local.weekday().num_days_from_monday() as usize,
                    local.hour() * 60 + local.minute(),
                )
            });
        #[cfg(not(feature = "server"))]
        let local_opt = Some((
            now_utc.weekday().num_days_from_monday() as usize,
            now_utc.hour() * 60 + now_utc.minute(),
        ));
        if let Some((day_idx, minute_of_day)) = local_opt {
            if let Some(w) = match_schedule_window(&guard.config.schedules.windows, day_idx, minute_of_day) {
                up = w.upload_kib_s;
                down = w.download_kib_s;
                mode = match w.mode {
                    ScheduleMode::OffPeak => "off_peak",
                    ScheduleMode::Peak => "peak",
                    ScheduleMode::Paused => "paused",
                }
                .to_string();
            }
        }
    }
    let observed_up = guard.ledbat_uncapped_ref_upload_kib_s.unwrap_or(0.0);
    (
        guard.runtime.ledbat.apply_scale_with_observed(up, observed_up),
        guard.runtime.ledbat.apply_scale(down),
        mode,
    )
}

fn roll_quota_windows(usage: &mut QuotaUsage, now: DateTime<Utc>) {
    let day_key = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());
    let month_key = format!("{:04}-{:02}", now.year(), now.month());
    if usage.daily_window_start != day_key {
        usage.daily_window_start = day_key;
        usage.daily_upload_bytes = 0;
        usage.daily_download_bytes = 0;
    }
    if usage.monthly_window_start != month_key {
        usage.monthly_window_start = month_key;
        usage.monthly_upload_bytes = 0;
        usage.monthly_download_bytes = 0;
    }
}

fn day_name_to_idx(day: &str) -> Option<usize> {
    match day.to_ascii_lowercase().as_str() {
        "mon" => Some(0),
        "tue" => Some(1),
        "wed" => Some(2),
        "thu" => Some(3),
        "fri" => Some(4),
        "sat" => Some(5),
        "sun" => Some(6),
        _ => None,
    }
}

fn parse_hhmm(hhmm: &str) -> Result<u32, PolicyError> {
    let parts: Vec<&str> = hhmm.split(':').collect();
    if parts.len() != 2 {
        return Err(PolicyError::Validation {
            field: "hhmm".to_string(),
            message: format!("invalid HH:MM '{hhmm}'"),
        });
    }
    let h: u32 = parts[0].parse().map_err(|_| PolicyError::Validation {
        field: "hhmm".to_string(),
        message: format!("invalid hour in '{hhmm}'"),
    })?;
    let m: u32 = parts[1].parse().map_err(|_| PolicyError::Validation {
        field: "hhmm".to_string(),
        message: format!("invalid minute in '{hhmm}'"),
    })?;
    if h >= 24 || m >= 60 {
        return Err(PolicyError::Validation {
            field: "hhmm".to_string(),
            message: format!("time out of range '{hhmm}'"),
        });
    }
    Ok(h * 60 + m)
}

fn validate_schedule_windows(windows: &[ScheduleWindow]) -> Result<(), PolicyError> {
    let mut day_slots: [Vec<(u32, u32)>; 7] = Default::default();
    for w in windows {
        if w.mode == ScheduleMode::Paused && (w.upload_kib_s > 0 || w.download_kib_s > 0) {
            return Err(PolicyError::Validation {
                field: "windows".to_string(),
                message: "paused window must have zero upload_kib_s and download_kib_s".to_string(),
            });
        }
        let start = parse_hhmm(&w.start_hhmm)?;
        let end = parse_hhmm(&w.end_hhmm)?;
        if start == end {
            return Err(PolicyError::Validation {
                field: "windows".to_string(),
                message: "start_hhmm and end_hhmm cannot be equal".to_string(),
            });
        }
        for d in &w.days {
            let idx = day_name_to_idx(d).ok_or_else(|| PolicyError::Validation {
                field: "days".to_string(),
                message: format!("invalid weekday '{d}'"),
            })?;
            if start < end {
                day_slots[idx].push((start, end));
            } else {
                // Overnight wrap-around: [start, 1440) on idx and [0, end) on (idx+1)%7.
                day_slots[idx].push((start, 1440));
                day_slots[(idx + 1) % 7].push((0, end));
            }
        }
    }
    for slots in &mut day_slots {
        slots.sort_by_key(|s| s.0);
        for pair in slots.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(PolicyError::Validation {
                    field: "windows".to_string(),
                    message: "overlapping schedule windows detected".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn match_schedule_window(
    windows: &[ScheduleWindow],
    day_idx: usize,
    minute_of_day: u32,
) -> Option<&ScheduleWindow> {
    let prev_day_idx = (day_idx + 6) % 7;
    for w in windows {
        let Ok(start) = parse_hhmm(&w.start_hhmm) else {
            continue;
        };
        let Ok(end) = parse_hhmm(&w.end_hhmm) else {
            continue;
        };
        let has_today = w.days.iter().any(|d| day_name_to_idx(d) == Some(day_idx));
        let has_prev = w.days.iter().any(|d| day_name_to_idx(d) == Some(prev_day_idx));
        if start < end {
            if has_today && minute_of_day >= start && minute_of_day < end {
                return Some(w);
            }
        } else if (has_today && minute_of_day >= start) || (has_prev && minute_of_day < end) {
            return Some(w);
        }
    }
    None
}

fn atomic_write_json(path: &Path, val: &impl Serialize) -> Result<(), PolicyError> {
    let json = serde_json::to_string_pretty(val)?;
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(PolicyError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(PolicyError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn bwprobe_strict_lock_409_in_restricted_modes() {
        let engine = PolicyEngine::in_memory(PolicyConfig::default());
        assert!(!engine.config().policy.bwprobe_allowed());
        let err = engine
            .update_policy(PolicyUpdate {
                relay_mode: None,
                network_mode: None,
                lan_mdns_exempt: None,
                bwprobe_enabled: Some(true),
                bwprobe_max_duration_s: None,
                bwprobe_max_bytes: None,
                custom_relay_url: None,
                custom_alpn: None,
                max_storage_mib: None,
            })
            .unwrap_err();
        assert_eq!(err.http_status(), 409);
        assert_eq!(err.code(), "BWPROBE_FORBIDDEN_IN_MODE");

        for nm in [NetworkMode::Airgapped, NetworkMode::LanMdns, NetworkMode::Metered] {
            let err2 = engine
                .update_policy(PolicyUpdate {
                    relay_mode: Some(RelayModeConfig::Default),
                    network_mode: Some(nm),
                    lan_mdns_exempt: None,
                    bwprobe_enabled: Some(true),
                    bwprobe_max_duration_s: None,
                    bwprobe_max_bytes: None,
                    custom_relay_url: None,
                    custom_alpn: None,
                    max_storage_mib: None,
                })
                .unwrap_err();
            assert_eq!(err2.http_status(), 409);
        }

        // Allowed only in RelayMode::Default + NetworkMode::InternetMesh.
        let p = engine
            .update_policy(PolicyUpdate {
                relay_mode: Some(RelayModeConfig::Default),
                network_mode: Some(NetworkMode::InternetMesh),
                lan_mdns_exempt: None,
                bwprobe_enabled: Some(true),
                bwprobe_max_duration_s: Some(2.5),
                bwprobe_max_bytes: Some(4_194_304),
                custom_relay_url: None,
                custom_alpn: None,
                max_storage_mib: None,
            })
            .unwrap();
        assert!(p.bwprobe_allowed());
        assert!(p.bwprobe_enabled);
        let (dur, bytes) = engine.authorize_bwprobe(Some(10.0), Some(100_000_000)).unwrap();
        assert!((dur - 2.5).abs() < 1e-6);
        assert_eq!(bytes, 4_194_304);
    }

    #[test]
    fn bl08_lan_exemption_and_wan_quota_and_priority_queue() {
        let engine = PolicyEngine::in_memory(PolicyConfig::default());
        engine
            .update_quotas(QuotasUpdate {
                daily_upload_limit_mib: Some(1),
                daily_download_limit_mib: Some(1),
                monthly_upload_limit_gib: Some(1),
                monthly_download_limit_gib: Some(1),
                reset_daily_counters: None,
                reset_monthly_counters: None,
            })
            .unwrap();

        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let lo_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let link_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 10, 2));
        let v6_lo = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let wan_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        assert!(is_lan_or_local_ip(lan_ip));
        assert!(is_lan_or_local_ip(lo_ip));
        assert!(is_lan_or_local_ip(link_ip));
        assert!(is_lan_or_local_ip(v6_lo));
        assert!(!is_lan_or_local_ip(wan_ip));

        // IPv4-mapped IPv6 addresses (arriving on dual-stack [::] sockets) must unwrap cleanly.
        let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_10: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let mapped_192: IpAddr = "::ffff:192.168.1.5".parse().unwrap();
        let mapped_cgnat: IpAddr = "::ffff:100.64.0.5".parse().unwrap();
        let mapped_pub: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        assert!(is_lan_or_local_ip(mapped_lo));
        assert!(is_lan_or_local_ip(mapped_10));
        assert!(is_lan_or_local_ip(mapped_192));
        assert!(!is_lan_or_local_ip(mapped_pub));
        assert!(is_non_public_ip(mapped_lo));
        assert!(is_non_public_ip(mapped_10));
        assert!(is_non_public_ip(mapped_192));
        assert!(is_non_public_ip(mapped_cgnat));
        assert!(!is_non_public_ip(mapped_pub));

        // LAN transfer > 1 MiB never hits WAN quota!
        let exempt = engine
            .check_and_record_transfer("peer-lan", Some(lan_ip), "lan_mdns", false, 5 * 1024 * 1024, Some(4.0))
            .unwrap();
        assert!(exempt);

        // Spoofed lan_mdns header from a WAN IP must NOT be exempt and hits 429 quota!
        let err = engine
            .check_and_record_transfer("peer-wan", Some(wan_ip), "lan_mdns", false, 2 * 1024 * 1024, Some(250.0))
            .unwrap_err();
        assert_eq!(err.http_status(), 429);
        assert!(engine.runtime_state().ledbat.backoff_active);

        // Priority queue strictly orders P0 > P1 > P2.
        let mut q = PriorityQueue::default();
        q.push(PriorityTier::P2, "seed");
        q.push(PriorityTier::P1, "idx");
        q.push(PriorityTier::P0, "alert");
        assert_eq!(q.pop().unwrap(), (PriorityTier::P0, "alert"));
        assert_eq!(q.pop().unwrap(), (PriorityTier::P1, "idx"));
        assert_eq!(q.pop().unwrap(), (PriorityTier::P2, "seed"));
    }

    #[test]
    fn schedule_overnight_wrap_and_overlap_rejection() {
        let engine = PolicyEngine::in_memory(PolicyConfig::default());
        let bad = SchedulesConfig {
            enabled: true,
            timezone: "America/Denver".to_string(),
            windows: vec![
                ScheduleWindow {
                    id: "w1".into(),
                    label: "Overnight".into(),
                    mode: ScheduleMode::OffPeak,
                    start_hhmm: "22:00".into(),
                    end_hhmm: "06:00".into(),
                    days: vec!["mon".into()],
                    upload_kib_s: 5000,
                    download_kib_s: 5000,
                    require_unmetered_ac: false,
                },
                ScheduleWindow {
                    id: "w2".into(),
                    label: "Overlap Tuesday Morning".into(),
                    mode: ScheduleMode::Peak,
                    start_hhmm: "05:00".into(),
                    end_hhmm: "08:00".into(),
                    days: vec!["tue".into()],
                    upload_kib_s: 100,
                    download_kib_s: 100,
                    require_unmetered_ac: false,
                },
            ],
        };
        let err = engine.update_schedules(bad).unwrap_err();
        assert_eq!(err.http_status(), 422);
    }

    #[test]
    fn concurrent_persist_has_zero_rename_races() {
        let dir = tempfile::TempDir::new().unwrap();
        let engine = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let mut handles = Vec::new();
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

        for t in 0..12 {
            let eng = engine.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..30 {
                    let peer = format!("peer-{t}-{}", i % 4);
                    let _ = eng
                        .check_and_record_transfer(&peer, Some(lan_ip), "lan_mdns", i % 2 == 0, 512, Some(10.0))
                        .expect("concurrent persist must not race");
                    if i % 10 == 0 {
                        let _ = eng
                            .update_policy(PolicyUpdate {
                                relay_mode: None,
                                network_mode: None,
                                lan_mdns_exempt: Some(true),
                                bwprobe_enabled: None,
                                bwprobe_max_duration_s: None,
                                bwprobe_max_bytes: None,
                                custom_relay_url: None,
                                custom_alpn: None,
                                max_storage_mib: Some(0),
                            })
                            .expect("concurrent policy update must not race");
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Verify valid JSON on disk and zero leftover .tmp. files.
        let state_raw = fs::read_to_string(dir.path().join("mesh_state.json")).unwrap();
        let parsed: MeshRuntimeState = serde_json::from_str(&state_raw).unwrap();
        assert_eq!(parsed.lan_upload_bytes + parsed.lan_download_bytes, 12 * 30 * 512);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn enospc_degrades_gracefully_without_losing_counters() {
        let engine = PolicyEngine::in_memory(PolicyConfig::default());
        let err_kind = std::io::Error::new(std::io::ErrorKind::StorageFull, "disk full");
        assert!(engine.record_persist_io_err(&err_kind).is_ok());
        assert!(engine.is_storage_degraded());
        assert_eq!(engine.enospc_error_count(), 1);
        assert_eq!(engine.persist_error_count(), 1);

        let err_raw = std::io::Error::from_raw_os_error(28);
        assert!(engine.record_persist_io_err(&err_raw).is_ok());
        assert_eq!(engine.enospc_error_count(), 2);

        // In-memory accounting continues cleanly even while storage is degraded.
        let lan_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert!(engine
            .check_and_record_transfer("peer-after-enospc", Some(lan_ip), "lan_mdns", true, 2048, Some(5.0))
            .unwrap());
        assert_eq!(engine.runtime_state().lan_upload_bytes, 2048);
    }

    #[test]
    fn peer_map_evicts_expired_ttl_and_enforces_lru_cap() {
        let now = Utc::now();
        let mut peers = HashMap::new();
        // Insert 10 expired peers and 20 fresh peers; cap at 12.
        for i in 0..10 {
            peers.insert(
                format!("old-{i}"),
                PeerLiveMetric {
                    node_id: format!("old-{i}"),
                    last_seen_at: (now - chrono::Duration::hours(48)).to_rfc3339(),
                    ..Default::default()
                },
            );
        }
        for i in 0..20 {
            peers.insert(
                format!("fresh-{i:02}"),
                PeerLiveMetric {
                    node_id: format!("fresh-{i:02}"),
                    last_seen_at: (now - chrono::Duration::seconds((20 - i) * 10)).to_rfc3339(),
                    ..Default::default()
                },
            );
        }
        let evicted = evict_stale_peers(&mut peers, 12, PEER_TTL_SECS, now);
        assert_eq!(evicted, 18);
        assert_eq!(peers.len(), 12);
        assert!(!peers.contains_key("old-0"));
        assert!(!peers.contains_key("fresh-00"));
        assert!(peers.contains_key("fresh-19"));
    }

    #[cfg(feature = "server")]
    #[test]
    fn metrics_db_persists_counters_across_policy_engine_reopen() {
        let dir = tempfile::TempDir::new().unwrap();
        let wan_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        {
            let engine = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
            engine
                .check_and_record_transfer("peer-wan-1", Some(wan_ip), "iroh_relay", true, 4096, Some(40.0))
                .unwrap();
            engine.metrics_db().flush_now().unwrap();
        }
        let reopened = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let snap = reopened.metrics_db().snapshot();
        assert_eq!(snap.wan_upload_bytes, 4096);
        assert_eq!(snap.chunks_served_total, 1);
    }

    #[test]
    fn leaderboard_opt_in_defaults_false_and_respects_restricted_modes() {
        // Legacy mesh_config.json without leaderboard_opt_in must deserialize cleanly to false.
        let legacy_json = r#"{
            "policy": {
                "relay_mode": "default",
                "network_mode": "internet_mesh",
                "lan_mdns_exempt": false,
                "bwprobe_enabled": false,
                "bwprobe_max_duration_s": 3.0,
                "bwprobe_max_bytes": 8388608
            },
            "rate_limits": {
                "global_upload_kib_s": 0,
                "global_download_kib_s": 0,
                "per_peer_upload_kib_s": 0,
                "per_peer_download_kib_s": 0,
                "ledbat_enabled": true,
                "target_rtt_ms": 100.0,
                "backoff_factor": 0.7
            },
            "quotas": {
                "daily_upload_limit_mib": 0,
                "daily_download_limit_mib": 0,
                "monthly_upload_limit_gib": 0,
                "monthly_download_limit_gib": 0
            },
            "schedules": {
                "enabled": false,
                "timezone": "UTC",
                "windows": []
            }
        }"#;
        let parsed: MeshConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(!parsed.policy.leaderboard_opt_in);
        assert!(!parsed.policy.is_leaderboard_active());

        let mut cfg = parsed.policy.clone();
        cfg.leaderboard_opt_in = true;
        assert!(cfg.is_leaderboard_active());

        for nm in [NetworkMode::Airgapped, NetworkMode::LanMdns, NetworkMode::Metered] {
            let mut restricted = cfg.clone();
            restricted.network_mode = nm;
            assert!(!restricted.is_leaderboard_active());
        }
        let mut relay_disabled = cfg.clone();
        relay_disabled.relay_mode = RelayModeConfig::Disabled;
        assert!(!relay_disabled.is_leaderboard_active());
    }

    #[test]
    fn lan_download_bytes_credited_for_private_ip_even_when_lan_exempt_disabled() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = PolicyConfig::default();
        cfg.network_mode = NetworkMode::InternetMesh;
        cfg.lan_mdns_exempt = false;
        let engine = PolicyEngine::open(dir.path(), cfg).unwrap();

        let lan_ip: IpAddr = "192.168.1.50".parse().unwrap();
        let exempt = engine
            .check_and_record_transfer_with_addr(
                "lan-peer-1",
                Some(lan_ip),
                Some("192.168.1.50:8093"),
                "lan_mdns",
                false,
                262_144,
                Some(2.0),
            )
            .unwrap();
        assert!(!exempt);
        let rt = engine.runtime_state();
        assert_eq!(rt.lan_download_bytes, 262_144);
        assert_eq!(rt.wan_download_bytes, 0);
        assert_eq!(engine.metrics_db().snapshot().lan_download_bytes, 262_144);
    }
}
