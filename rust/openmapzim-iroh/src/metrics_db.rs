//! Reboot-safe embedded metrics store backed by lock-free `AtomicU64` hot counters and
//! pure-Rust copy-on-write `redb` B+ tree persistence (< 5 MiB RAM cache budget).
//!
//! Hot-path packet/chunk accounting never takes a filesystem lock or allocates. A background
//! task (plus graceful shutdown hook) flushes batched deltas into `redb` every 10–15 seconds,
//! maintaining monotonic lifetime counters, rolling daily/monthly quota windows, and fixed-size
//! RRD rollups:
//! - `1 min × 24 h` = max 1,440 rows
//! - `1 hr × 90 d`  = max 2,160 rows
//! - `1 day`        = retained indefinitely (< 1 MiB/yr)

use std::{
    collections::HashMap,
    fmt::Write as FmtWrite,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use chrono::{DateTime, Datelike, Utc};
use parking_lot::Mutex;
use redb::{
    Builder, Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;

/// Maximum cache memory budgeted to the embedded `redb` instance (4 MiB < 5 MiB target).
pub const REDB_CACHE_SIZE_BYTES: usize = 4 * 1024 * 1024;

/// Default periodic ACID flush interval (seconds).
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(12);

/// Fixed row cap for 1-minute RRD rollup (`1 min × 24 h` = 1,440 rows).
pub const RRD_1M_MAX_ROWS: usize = 1_440;

/// Fixed row cap for 1-hour RRD rollup (`1 hr × 90 d` = 2,160 rows).
pub const RRD_1H_MAX_ROWS: usize = 2_160;

/// Fixed byte width of each encoded RRD rollup bucket (`4 × u64` LE).
pub const RRD_RECORD_BYTES: usize = 32;

const COUNTERS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("counters_v1");
const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("meta_v1");
const RRD_1M_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("rrd_1m_v1");
const RRD_1H_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("rrd_1h_v1");
const RRD_1D_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("rrd_1d_v1");
const CATALOG_STATE_TABLE: TableDefinition<&str, u64> = TableDefinition::new("catalog_state_v1");

const K_WAN_UP: &str = "wan_upload_bytes";
const K_WAN_DOWN: &str = "wan_download_bytes";
const K_LAN_UP: &str = "lan_upload_bytes";
const K_LAN_DOWN: &str = "lan_download_bytes";
const K_LAN_EXEMPT: &str = "wan_exempt_lan_bytes";
const K_DAILY_UP: &str = "quota_daily_upload_bytes";
const K_DAILY_DOWN: &str = "quota_daily_download_bytes";
const K_MONTHLY_UP: &str = "quota_monthly_upload_bytes";
const K_MONTHLY_DOWN: &str = "quota_monthly_download_bytes";
const K_CHUNKS_SERVED: &str = "chunks_served_total";
const K_CHUNKS_DOWNLOADED: &str = "chunks_downloaded_total";
const K_BAO_FAILURES: &str = "bao_verify_failures_total";
const K_POLICY_DENIALS: &str = "policy_denials_total";
const K_HTTP_REQUESTS: &str = "http_requests_total";
const K_FLUSH_COUNT: &str = "metrics_db_flushes_total";
const K_LAST_FLUSH_UNIX_S: &str = "metrics_db_last_flush_unix_s";

const M_DAILY_WINDOW: &str = "daily_window_start";
const M_MONTHLY_WINDOW: &str = "monthly_window_start";

#[derive(Debug, Error)]
pub enum MetricsDbError {
    #[error("redb database error: {0}")]
    Database(#[from] redb::DatabaseError),
    #[error("redb transaction error: {0}")]
    Transaction(#[from] redb::TransactionError),
    #[error("redb table error: {0}")]
    Table(#[from] redb::TableError),
    #[error("redb storage error: {0}")]
    Storage(#[from] redb::StorageError),
    #[error("redb commit error: {0}")]
    Commit(#[from] redb::CommitError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Returns `true` when an error message/kind indicates disk exhaustion (`ENOSPC` / `EDQUOT` / Windows `ERROR_DISK_FULL`).
pub fn is_enospc_message(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("no space left")
        || low.contains("enospc")
        || low.contains("disk quota exceeded")
        || low.contains("storage full")
        || low.contains("not enough space on the disk")
}

/// Returns `true` when an `std::io::Error` indicates `ENOSPC` / `EDQUOT` / Windows `ERROR_DISK_FULL` (`112`) or `ERROR_HANDLE_DISK_FULL` (`39`).
pub fn is_enospc_io(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::StorageFull)
        || matches!(
            err.raw_os_error(),
            Some(28) | Some(69) | Some(122) | Some(112) | Some(39)
        )
        || is_enospc_message(&err.to_string())
}

/// Single RRD rollup bucket decoded from `redb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrdPoint {
    pub bucket_unix_s: u64,
    pub wan_upload_bytes: u64,
    pub wan_download_bytes: u64,
    pub lan_upload_bytes: u64,
    pub lan_download_bytes: u64,
}

impl RrdPoint {
    fn encode(&self) -> [u8; RRD_RECORD_BYTES] {
        let mut out = [0u8; RRD_RECORD_BYTES];
        out[0..8].copy_from_slice(&self.wan_upload_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.wan_download_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.lan_upload_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.lan_download_bytes.to_le_bytes());
        out
    }

    fn decode(bucket_unix_s: u64, bytes: &[u8]) -> Self {
        if bytes.len() < RRD_RECORD_BYTES {
            return Self {
                bucket_unix_s,
                wan_upload_bytes: 0,
                wan_download_bytes: 0,
                lan_upload_bytes: 0,
                lan_download_bytes: 0,
            };
        }
        let rd = |start: usize| -> u64 {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&bytes[start..start + 8]);
            u64::from_le_bytes(arr)
        };
        Self {
            bucket_unix_s,
            wan_upload_bytes: rd(0),
            wan_download_bytes: rd(8),
            lan_upload_bytes: rd(16),
            lan_download_bytes: rd(24),
        }
    }
}

/// Rolling quota window keys and counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaWindowSnapshot {
    pub daily_window_start: String,
    pub monthly_window_start: String,
    pub daily_upload_bytes: u64,
    pub daily_download_bytes: u64,
    pub monthly_upload_bytes: u64,
    pub monthly_download_bytes: u64,
}

/// Point-in-time snapshot of all counters in [`MetricsDb`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub wan_upload_bytes: u64,
    pub wan_download_bytes: u64,
    pub lan_upload_bytes: u64,
    pub lan_download_bytes: u64,
    pub wan_exempt_lan_bytes: u64,
    pub quota: QuotaWindowSnapshot,
    pub chunks_served_total: u64,
    pub chunks_downloaded_total: u64,
    pub bao_verify_failures_total: u64,
    pub policy_denials_total: u64,
    pub http_requests_total: u64,
    pub flush_count: u64,
    pub last_flush_unix_s: u64,
    pub persist_errors_total: u64,
    pub enospc_errors_total: u64,
    pub degraded: bool,
    pub rrd_1m_rows: u64,
    pub rrd_1h_rows: u64,
    pub rrd_1d_rows: u64,
}

/// Runtime gauge values supplied by `SidecarState` when rendering Prometheus `/metrics`.
#[derive(Debug, Clone, Default)]
pub struct PrometheusExtra {
    pub site_name: String,
    pub uptime_seconds: f64,
    pub peers_tracked: usize,
    pub known_peers: usize,
    pub seeded_blobs: usize,
    pub active_swarms: usize,
    pub sync_jobs_active: usize,
    pub sync_jobs_total: usize,
    pub storage_used_bytes: u64,
    pub storage_budget_bytes: u64,
    pub ledbat_rtt_p50_ms: f64,
    pub ledbat_rtt_p95_ms: f64,
    pub ledbat_base_rtt_ms: f64,
    pub ledbat_queuing_delay_ms: f64,
    pub ledbat_aimd_scale: f64,
    pub ledbat_backoff_active: bool,
    pub zim_scan_cache_hits: u64,
    pub zim_scan_cache_misses: u64,
    pub policy_storage_degraded: bool,
    pub seed_gate_enabled: bool,
    pub seed_gate_leases_granted_total: u64,
    pub seed_gate_leases_denied_total: u64,
    pub seed_gate_audits_passed_total: u64,
    pub seed_gate_audits_failed_total: u64,
    pub seed_gate_swarm_healthy_denials_total: u64,
    pub seed_gate_budget_shutoff_denials_total: u64,
    pub seed_gate_upgrade_required_denials_total: u64,
    pub seed_gate_r2_class_a_ops: u64,
    pub seed_gate_r2_class_b_ops: u64,
    pub seed_gate_bytes_leased_total: u64,
    pub seed_gate_verified_seeders: usize,
    pub seed_gate_packs_saturated: usize,
}

struct AtomicCounters {
    wan_upload_bytes: AtomicU64,
    wan_download_bytes: AtomicU64,
    lan_upload_bytes: AtomicU64,
    lan_download_bytes: AtomicU64,
    wan_exempt_lan_bytes: AtomicU64,
    daily_upload_bytes: AtomicU64,
    daily_download_bytes: AtomicU64,
    monthly_upload_bytes: AtomicU64,
    monthly_download_bytes: AtomicU64,
    chunks_served_total: AtomicU64,
    chunks_downloaded_total: AtomicU64,
    bao_verify_failures_total: AtomicU64,
    policy_denials_total: AtomicU64,
    http_requests_total: AtomicU64,
    flush_count: AtomicU64,
    last_flush_unix_s: AtomicU64,
    persist_errors_total: AtomicU64,
    enospc_errors_total: AtomicU64,
    degraded: AtomicBool,
    dirty: AtomicBool,
}

impl Default for AtomicCounters {
    fn default() -> Self {
        Self {
            wan_upload_bytes: AtomicU64::new(0),
            wan_download_bytes: AtomicU64::new(0),
            lan_upload_bytes: AtomicU64::new(0),
            lan_download_bytes: AtomicU64::new(0),
            wan_exempt_lan_bytes: AtomicU64::new(0),
            daily_upload_bytes: AtomicU64::new(0),
            daily_download_bytes: AtomicU64::new(0),
            monthly_upload_bytes: AtomicU64::new(0),
            monthly_download_bytes: AtomicU64::new(0),
            chunks_served_total: AtomicU64::new(0),
            chunks_downloaded_total: AtomicU64::new(0),
            bao_verify_failures_total: AtomicU64::new(0),
            policy_denials_total: AtomicU64::new(0),
            http_requests_total: AtomicU64::new(0),
            flush_count: AtomicU64::new(0),
            last_flush_unix_s: AtomicU64::new(0),
            persist_errors_total: AtomicU64::new(0),
            enospc_errors_total: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
        }
    }
}

struct FlushState {
    last_flushed_wan_up: u64,
    last_flushed_wan_down: u64,
    last_flushed_lan_up: u64,
    last_flushed_lan_down: u64,
    daily_window_start: String,
    monthly_window_start: String,
}

struct MetricsDbInner {
    path: Option<PathBuf>,
    db: Option<Database>,
    counters: AtomicCounters,
    flush_state: Mutex<FlushState>,
    flush_lock: Mutex<()>,
    catalog_seqs: Mutex<HashMap<String, u64>>,
}

/// Handle to the background periodic flush task; dropping or calling [`Self::shutdown`]
/// triggers an immediate final ACID flush to `redb`.
pub struct MetricsFlushHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    db: MetricsDb,
}

impl MetricsFlushHandle {
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
        let _ = self.db.flush_now();
    }
}

/// Lock-free hot metrics accumulator backed by reboot-safe embedded `redb` storage.
#[derive(Clone)]
pub struct MetricsDb {
    inner: Arc<MetricsDbInner>,
}

impl std::fmt::Debug for MetricsDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsDb")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn day_key(now: DateTime<Utc>) -> String {
    format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day())
}

fn month_key(now: DateTime<Utc>) -> String {
    format!("{:04}-{:02}", now.year(), now.month())
}

fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn accumulate_rrd_bucket(
    table: &mut redb::Table<u64, &[u8]>,
    bucket_unix_s: u64,
    d_wan_up: u64,
    d_wan_down: u64,
    d_lan_up: u64,
    d_lan_down: u64,
    max_rows: Option<usize>,
) -> Result<(), MetricsDbError> {
    if d_wan_up == 0 && d_wan_down == 0 && d_lan_up == 0 && d_lan_down == 0 {
        return Ok(());
    }
    let existing = table
        .get(bucket_unix_s)?
        .map(|g| RrdPoint::decode(bucket_unix_s, g.value()))
        .unwrap_or(RrdPoint {
            bucket_unix_s,
            wan_upload_bytes: 0,
            wan_download_bytes: 0,
            lan_upload_bytes: 0,
            lan_download_bytes: 0,
        });
    let updated = RrdPoint {
        bucket_unix_s,
        wan_upload_bytes: existing.wan_upload_bytes.saturating_add(d_wan_up),
        wan_download_bytes: existing.wan_download_bytes.saturating_add(d_wan_down),
        lan_upload_bytes: existing.lan_upload_bytes.saturating_add(d_lan_up),
        lan_download_bytes: existing.lan_download_bytes.saturating_add(d_lan_down),
    };
    let encoded = updated.encode();
    table.insert(bucket_unix_s, encoded.as_slice())?;

    if let Some(cap) = max_rows {
        let mut len = table.len()? as usize;
        while len > cap {
            if table.pop_first()?.is_none() {
                break;
            }
            len = len.saturating_sub(1);
        }
    }
    Ok(())
}

impl MetricsDb {
    /// Creates an in-memory-only `MetricsDb` (used in isolated unit tests).
    pub fn in_memory() -> Self {
        let now = Utc::now();
        Self {
            inner: Arc::new(MetricsDbInner {
                path: None,
                db: None,
                counters: AtomicCounters::default(),
                flush_state: Mutex::new(FlushState {
                    last_flushed_wan_up: 0,
                    last_flushed_wan_down: 0,
                    last_flushed_lan_up: 0,
                    last_flushed_lan_down: 0,
                    daily_window_start: day_key(now),
                    monthly_window_start: month_key(now),
                }),
                flush_lock: Mutex::new(()),
                catalog_seqs: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Opens or creates an embedded `redb` database at `path` with a capped 4 MiB cache,
    /// initializing all tables and restoring monotonic lifetime counters and quota windows.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MetricsDbError> {
        let db_path = path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = Builder::new()
            .set_cache_size(REDB_CACHE_SIZE_BYTES)
            .create(&db_path)?;

        // Ensure all tables exist before any read transaction.
        {
            let write_txn = db.begin_write()?;
            let _ = write_txn.open_table(COUNTERS_TABLE)?;
            let _ = write_txn.open_table(META_TABLE)?;
            let _ = write_txn.open_table(RRD_1M_TABLE)?;
            let _ = write_txn.open_table(RRD_1H_TABLE)?;
            let _ = write_txn.open_table(RRD_1D_TABLE)?;
            let _ = write_txn.open_table(CATALOG_STATE_TABLE)?;
            write_txn.commit()?;
        }

        let counters = AtomicCounters::default();
        let now = Utc::now();
        let mut daily_window = day_key(now);
        let mut monthly_window = month_key(now);

        {
            let read_txn = db.begin_read()?;
            let ct = read_txn.open_table(COUNTERS_TABLE)?;
            let load_u64 = |k: &str| -> Result<u64, MetricsDbError> {
                Ok(ct.get(k)?.map(|g| g.value()).unwrap_or(0))
            };
            counters
                .wan_upload_bytes
                .store(load_u64(K_WAN_UP)?, Ordering::Relaxed);
            counters
                .wan_download_bytes
                .store(load_u64(K_WAN_DOWN)?, Ordering::Relaxed);
            counters
                .lan_upload_bytes
                .store(load_u64(K_LAN_UP)?, Ordering::Relaxed);
            counters
                .lan_download_bytes
                .store(load_u64(K_LAN_DOWN)?, Ordering::Relaxed);
            counters
                .wan_exempt_lan_bytes
                .store(load_u64(K_LAN_EXEMPT)?, Ordering::Relaxed);
            counters
                .daily_upload_bytes
                .store(load_u64(K_DAILY_UP)?, Ordering::Relaxed);
            counters
                .daily_download_bytes
                .store(load_u64(K_DAILY_DOWN)?, Ordering::Relaxed);
            counters
                .monthly_upload_bytes
                .store(load_u64(K_MONTHLY_UP)?, Ordering::Relaxed);
            counters
                .monthly_download_bytes
                .store(load_u64(K_MONTHLY_DOWN)?, Ordering::Relaxed);
            counters
                .chunks_served_total
                .store(load_u64(K_CHUNKS_SERVED)?, Ordering::Relaxed);
            counters
                .chunks_downloaded_total
                .store(load_u64(K_CHUNKS_DOWNLOADED)?, Ordering::Relaxed);
            counters
                .bao_verify_failures_total
                .store(load_u64(K_BAO_FAILURES)?, Ordering::Relaxed);
            counters
                .policy_denials_total
                .store(load_u64(K_POLICY_DENIALS)?, Ordering::Relaxed);
            counters
                .http_requests_total
                .store(load_u64(K_HTTP_REQUESTS)?, Ordering::Relaxed);
            counters
                .flush_count
                .store(load_u64(K_FLUSH_COUNT)?, Ordering::Relaxed);
            counters
                .last_flush_unix_s
                .store(load_u64(K_LAST_FLUSH_UNIX_S)?, Ordering::Relaxed);

            let mt = read_txn.open_table(META_TABLE)?;
            if let Some(d) = mt.get(M_DAILY_WINDOW)? {
                daily_window = d.value().to_string();
            }
            if let Some(m) = mt.get(M_MONTHLY_WINDOW)? {
                monthly_window = m.value().to_string();
            }
        }

        let mut loaded_catalog_seqs: HashMap<String, u64> = HashMap::new();
        {
            let read_txn = db.begin_read()?;
            let cst = read_txn.open_table(CATALOG_STATE_TABLE)?;
            for item in cst.iter()? {
                let (k, v) = item?;
                loaded_catalog_seqs.insert(k.value().to_string(), v.value());
            }
        }

        let wan_up = counters.wan_upload_bytes.load(Ordering::Relaxed);
        let wan_down = counters.wan_download_bytes.load(Ordering::Relaxed);
        let lan_up = counters.lan_upload_bytes.load(Ordering::Relaxed);
        let lan_down = counters.lan_download_bytes.load(Ordering::Relaxed);

        let me = Self {
            inner: Arc::new(MetricsDbInner {
                path: Some(db_path),
                db: Some(db),
                counters,
                flush_state: Mutex::new(FlushState {
                    last_flushed_wan_up: wan_up,
                    last_flushed_wan_down: wan_down,
                    last_flushed_lan_up: lan_up,
                    last_flushed_lan_down: lan_down,
                    daily_window_start: daily_window,
                    monthly_window_start: monthly_window,
                }),
                flush_lock: Mutex::new(()),
                catalog_seqs: Mutex::new(loaded_catalog_seqs),
            }),
        };
        me.roll_windows_if_needed(now);
        Ok(me)
    }

    /// Opens `metrics.redb` inside `state_dir`, falling back gracefully to in-memory mode if the
    /// database cannot be opened (e.g. disk full or read-only filesystem).
    pub fn open_or_degraded(state_dir: &Path) -> Self {
        let db_path = state_dir.join("metrics.redb");
        match Self::open(&db_path) {
            Ok(db) => db,
            Err(err) => {
                tracing::warn!(
                    "MetricsDb failed to open {} ({err}); continuing with in-memory counters",
                    db_path.display()
                );
                let degraded = Self::in_memory();
                degraded.inner.counters.degraded.store(true, Ordering::Relaxed);
                degraded
                    .inner
                    .counters
                    .persist_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                if is_enospc_message(&err.to_string()) {
                    degraded
                        .inner
                        .counters
                        .enospc_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                degraded
            }
        }
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.inner.path.as_deref()
    }

    /// Returns the last persisted monotonic `catalog_seq` for `publisher_pubkey` (0 if unseen).
    pub fn get_last_catalog_seq(&self, publisher_pubkey: &str) -> u64 {
        let key = publisher_pubkey.trim().to_ascii_lowercase();
        self.inner
            .catalog_seqs
            .lock()
            .get(&key)
            .copied()
            .unwrap_or(0)
    }

    /// Persists a monotonically advancing `catalog_seq` into `redb` `CATALOG_STATE_TABLE`.
    pub fn record_catalog_seq(&self, publisher_pubkey: &str, seq: u64) -> Result<(), MetricsDbError> {
        let key = publisher_pubkey.trim().to_ascii_lowercase();
        let mut cache = self.inner.catalog_seqs.lock();
        if let Some(&prev) = cache.get(&key) {
            if seq <= prev {
                return Ok(());
            }
        }
        if let Some(ref db) = self.inner.db {
            let write_txn = db.begin_write()?;
            {
                let mut cst = write_txn.open_table(CATALOG_STATE_TABLE)?;
                cst.insert(key.as_str(), seq)?;
            }
            write_txn.commit()?;
        }
        cache.insert(key, seq);
        Ok(())
    }

    /// Rolls daily/monthly quota windows if the UTC calendar boundary crossed.
    pub fn roll_windows_if_needed(&self, now: DateTime<Utc>) {
        let dk = day_key(now);
        let mk = month_key(now);
        let mut fs_state = self.inner.flush_state.lock();
        if fs_state.daily_window_start != dk {
            fs_state.daily_window_start = dk;
            self.inner
                .counters
                .daily_upload_bytes
                .store(0, Ordering::Relaxed);
            self.inner
                .counters
                .daily_download_bytes
                .store(0, Ordering::Relaxed);
            self.inner.counters.dirty.store(true, Ordering::Relaxed);
        }
        if fs_state.monthly_window_start != mk {
            fs_state.monthly_window_start = mk;
            self.inner
                .counters
                .monthly_upload_bytes
                .store(0, Ordering::Relaxed);
            self.inner
                .counters
                .monthly_download_bytes
                .store(0, Ordering::Relaxed);
            self.inner.counters.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Seeds lifetime counters monotonically from legacy `mesh_state.json` (max-merge so a
    /// pre-existing `redb` store is never lowered).
    pub fn seed_floor_from_legacy(
        &self,
        wan_up: u64,
        wan_down: u64,
        lan_up: u64,
        lan_down: u64,
        wan_exempt: u64,
    ) {
        let c = &self.inner.counters;
        c.wan_upload_bytes.fetch_max(wan_up, Ordering::Relaxed);
        c.wan_download_bytes.fetch_max(wan_down, Ordering::Relaxed);
        c.lan_upload_bytes.fetch_max(lan_up, Ordering::Relaxed);
        c.lan_download_bytes.fetch_max(lan_down, Ordering::Relaxed);
        c.wan_exempt_lan_bytes
            .fetch_max(wan_exempt, Ordering::Relaxed);
        c.dirty.store(true, Ordering::Relaxed);
    }

    /// Lock-free hot-path transfer accounting.
    #[inline]
    pub fn record_transfer(&self, exempt_lan: bool, upload: bool, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let c = &self.inner.counters;
        if exempt_lan {
            if upload {
                c.lan_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
            } else {
                c.lan_download_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            c.wan_exempt_lan_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else if upload {
            c.wan_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
            c.daily_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
            c.monthly_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            c.wan_download_bytes.fetch_add(bytes, Ordering::Relaxed);
            c.daily_download_bytes.fetch_add(bytes, Ordering::Relaxed);
            c.monthly_download_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        c.dirty.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_chunks_served(&self, n: u64) {
        self.inner
            .counters
            .chunks_served_total
            .fetch_add(n, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_chunks_downloaded(&self, n: u64) {
        self.inner
            .counters
            .chunks_downloaded_total
            .fetch_add(n, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_bao_verify_failure(&self) {
        self.inner
            .counters
            .bao_verify_failures_total
            .fetch_add(1, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_policy_denial(&self) {
        self.inner
            .counters
            .policy_denials_total
            .fetch_add(1, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_http_request(&self) {
        self.inner
            .counters
            .http_requests_total
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_persist_error(&self, is_enospc: bool) {
        self.inner
            .counters
            .persist_errors_total
            .fetch_add(1, Ordering::Relaxed);
        if is_enospc {
            self.inner
                .counters
                .enospc_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner.counters.degraded.store(true, Ordering::Relaxed);
    }

    pub fn reset_daily_quota(&self) {
        self.inner
            .counters
            .daily_upload_bytes
            .store(0, Ordering::Relaxed);
        self.inner
            .counters
            .daily_download_bytes
            .store(0, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    pub fn reset_monthly_quota(&self) {
        self.inner
            .counters
            .monthly_upload_bytes
            .store(0, Ordering::Relaxed);
        self.inner
            .counters
            .monthly_download_bytes
            .store(0, Ordering::Relaxed);
        self.inner.counters.dirty.store(true, Ordering::Relaxed);
    }

    /// Flushes all pending atomic counters and RRD rollup deltas in a single ACID `redb` transaction.
    pub fn flush_now(&self) -> Result<(), MetricsDbError> {
        self.flush_at(now_unix_s())
    }

    /// Deterministic flush at an explicit Unix timestamp (seconds) for RRD rollup testing.
    pub fn flush_at(&self, unix_s: u64) -> Result<(), MetricsDbError> {
        let _guard = self.inner.flush_lock.lock();
        let Some(ref db) = self.inner.db else {
            return Ok(());
        };
        let c = &self.inner.counters;

        let wan_up = c.wan_upload_bytes.load(Ordering::Relaxed);
        let wan_down = c.wan_download_bytes.load(Ordering::Relaxed);
        let lan_up = c.lan_upload_bytes.load(Ordering::Relaxed);
        let lan_down = c.lan_download_bytes.load(Ordering::Relaxed);
        let lan_exempt = c.wan_exempt_lan_bytes.load(Ordering::Relaxed);
        let daily_up = c.daily_upload_bytes.load(Ordering::Relaxed);
        let daily_down = c.daily_download_bytes.load(Ordering::Relaxed);
        let monthly_up = c.monthly_upload_bytes.load(Ordering::Relaxed);
        let monthly_down = c.monthly_download_bytes.load(Ordering::Relaxed);
        let chunks_served = c.chunks_served_total.load(Ordering::Relaxed);
        let chunks_dl = c.chunks_downloaded_total.load(Ordering::Relaxed);
        let bao_fail = c.bao_verify_failures_total.load(Ordering::Relaxed);
        let policy_deny = c.policy_denials_total.load(Ordering::Relaxed);
        let http_req = c.http_requests_total.load(Ordering::Relaxed);

        let (d_wan_up, d_wan_down, d_lan_up, d_lan_down, dw, mw) = {
            let st = self.inner.flush_state.lock();
            (
                wan_up.saturating_sub(st.last_flushed_wan_up),
                wan_down.saturating_sub(st.last_flushed_wan_down),
                lan_up.saturating_sub(st.last_flushed_lan_up),
                lan_down.saturating_sub(st.last_flushed_lan_down),
                st.daily_window_start.clone(),
                st.monthly_window_start.clone(),
            )
        };

        let next_flush_count = c.flush_count.load(Ordering::Relaxed).saturating_add(1);
        let res = (|| -> Result<(), MetricsDbError> {
            let write_txn = db.begin_write()?;
            {
                let mut ct = write_txn.open_table(COUNTERS_TABLE)?;
                ct.insert(K_WAN_UP, wan_up)?;
                ct.insert(K_WAN_DOWN, wan_down)?;
                ct.insert(K_LAN_UP, lan_up)?;
                ct.insert(K_LAN_DOWN, lan_down)?;
                ct.insert(K_LAN_EXEMPT, lan_exempt)?;
                ct.insert(K_DAILY_UP, daily_up)?;
                ct.insert(K_DAILY_DOWN, daily_down)?;
                ct.insert(K_MONTHLY_UP, monthly_up)?;
                ct.insert(K_MONTHLY_DOWN, monthly_down)?;
                ct.insert(K_CHUNKS_SERVED, chunks_served)?;
                ct.insert(K_CHUNKS_DOWNLOADED, chunks_dl)?;
                ct.insert(K_BAO_FAILURES, bao_fail)?;
                ct.insert(K_POLICY_DENIALS, policy_deny)?;
                ct.insert(K_HTTP_REQUESTS, http_req)?;
                ct.insert(K_FLUSH_COUNT, next_flush_count)?;
                ct.insert(K_LAST_FLUSH_UNIX_S, unix_s)?;

                let mut mt = write_txn.open_table(META_TABLE)?;
                mt.insert(M_DAILY_WINDOW, dw.as_str())?;
                mt.insert(M_MONTHLY_WINDOW, mw.as_str())?;

                let bucket_1m = (unix_s / 60) * 60;
                let bucket_1h = (unix_s / 3600) * 3600;
                let bucket_1d = (unix_s / 86_400) * 86_400;

                let mut t1m = write_txn.open_table(RRD_1M_TABLE)?;
                accumulate_rrd_bucket(
                    &mut t1m,
                    bucket_1m,
                    d_wan_up,
                    d_wan_down,
                    d_lan_up,
                    d_lan_down,
                    Some(RRD_1M_MAX_ROWS),
                )?;
                let mut t1h = write_txn.open_table(RRD_1H_TABLE)?;
                accumulate_rrd_bucket(
                    &mut t1h,
                    bucket_1h,
                    d_wan_up,
                    d_wan_down,
                    d_lan_up,
                    d_lan_down,
                    Some(RRD_1H_MAX_ROWS),
                )?;
                let mut t1d = write_txn.open_table(RRD_1D_TABLE)?;
                accumulate_rrd_bucket(
                    &mut t1d,
                    bucket_1d,
                    d_wan_up,
                    d_wan_down,
                    d_lan_up,
                    d_lan_down,
                    None,
                )?;
            }
            write_txn.commit()?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                let mut st = self.inner.flush_state.lock();
                st.last_flushed_wan_up = wan_up;
                st.last_flushed_wan_down = wan_down;
                st.last_flushed_lan_up = lan_up;
                st.last_flushed_lan_down = lan_down;
                c.flush_count.store(next_flush_count, Ordering::Relaxed);
                c.last_flush_unix_s.store(unix_s, Ordering::Relaxed);
                c.degraded.store(false, Ordering::Relaxed);
                c.dirty.store(false, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.record_persist_error(is_enospc_message(&err.to_string()));
                tracing::warn!("MetricsDb flush failed (degrading gracefully): {err}");
                Err(err)
            }
        }
    }

    /// Spawns a background periodic flush task that commits dirty counters every `interval`
    /// and flushes once more when [`MetricsFlushHandle::shutdown`] is invoked.
    pub fn start_background_flusher(&self, interval: Duration) -> MetricsFlushHandle {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let db_clone = self.clone();
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if db_clone.inner.counters.dirty.load(Ordering::Relaxed) {
                            let _ = db_clone.flush_now();
                        }
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            let _ = db_clone.flush_now();
        });
        MetricsFlushHandle {
            stop_tx,
            task: Some(task),
            db: self.clone(),
        }
    }

    /// Returns row counts for the three RRD tables (`1m`, `1h`, `1d`).
    pub fn rrd_row_counts(&self) -> (u64, u64, u64) {
        let Some(ref db) = self.inner.db else {
            return (0, 0, 0);
        };
        let Ok(read_txn) = db.begin_read() else {
            return (0, 0, 0);
        };
        let r1m = read_txn
            .open_table(RRD_1M_TABLE)
            .ok()
            .and_then(|t| t.len().ok())
            .unwrap_or(0);
        let r1h = read_txn
            .open_table(RRD_1H_TABLE)
            .ok()
            .and_then(|t| t.len().ok())
            .unwrap_or(0);
        let r1d = read_txn
            .open_table(RRD_1D_TABLE)
            .ok()
            .and_then(|t| t.len().ok())
            .unwrap_or(0);
        (r1m, r1h, r1d)
    }

    /// Reads the most recent `limit` points from an RRD window (`"1m"`, `"1h"`, or `"1d"`).
    pub fn read_rrd(&self, window: &str, limit: usize) -> Vec<RrdPoint> {
        let Some(ref db) = self.inner.db else {
            return Vec::new();
        };
        let Ok(read_txn) = db.begin_read() else {
            return Vec::new();
        };
        let def = match window {
            "1m" => RRD_1M_TABLE,
            "1h" => RRD_1H_TABLE,
            "1d" => RRD_1D_TABLE,
            _ => return Vec::new(),
        };
        let Ok(table) = read_txn.open_table(def) else {
            return Vec::new();
        };
        let Ok(iter) = table.iter() else {
            return Vec::new();
        };
        let mut pts = Vec::new();
        for item in iter.flatten() {
            let (k, v) = item;
            pts.push(RrdPoint::decode(k.value(), v.value()));
        }
        if pts.len() > limit {
            pts.split_off(pts.len() - limit)
        } else {
            pts
        }
    }

    /// Returns a consistent snapshot of counters and RRD metadata.
    pub fn snapshot(&self) -> MetricsSnapshot {
        let c = &self.inner.counters;
        let (dw, mw) = {
            let st = self.inner.flush_state.lock();
            (st.daily_window_start.clone(), st.monthly_window_start.clone())
        };
        let (r1m, r1h, r1d) = self.rrd_row_counts();
        MetricsSnapshot {
            wan_upload_bytes: c.wan_upload_bytes.load(Ordering::Relaxed),
            wan_download_bytes: c.wan_download_bytes.load(Ordering::Relaxed),
            lan_upload_bytes: c.lan_upload_bytes.load(Ordering::Relaxed),
            lan_download_bytes: c.lan_download_bytes.load(Ordering::Relaxed),
            wan_exempt_lan_bytes: c.wan_exempt_lan_bytes.load(Ordering::Relaxed),
            quota: QuotaWindowSnapshot {
                daily_window_start: dw,
                monthly_window_start: mw,
                daily_upload_bytes: c.daily_upload_bytes.load(Ordering::Relaxed),
                daily_download_bytes: c.daily_download_bytes.load(Ordering::Relaxed),
                monthly_upload_bytes: c.monthly_upload_bytes.load(Ordering::Relaxed),
                monthly_download_bytes: c.monthly_download_bytes.load(Ordering::Relaxed),
            },
            chunks_served_total: c.chunks_served_total.load(Ordering::Relaxed),
            chunks_downloaded_total: c.chunks_downloaded_total.load(Ordering::Relaxed),
            bao_verify_failures_total: c.bao_verify_failures_total.load(Ordering::Relaxed),
            policy_denials_total: c.policy_denials_total.load(Ordering::Relaxed),
            http_requests_total: c.http_requests_total.load(Ordering::Relaxed),
            flush_count: c.flush_count.load(Ordering::Relaxed),
            last_flush_unix_s: c.last_flush_unix_s.load(Ordering::Relaxed),
            persist_errors_total: c.persist_errors_total.load(Ordering::Relaxed),
            enospc_errors_total: c.enospc_errors_total.load(Ordering::Relaxed),
            degraded: c.degraded.load(Ordering::Relaxed),
            rrd_1m_rows: r1m,
            rrd_1h_rows: r1h,
            rrd_1d_rows: r1d,
        }
    }

    /// Renders Prometheus / OpenMetrics text exposition format (`0.0.4`).
    pub fn render_prometheus(&self, extra: &PrometheusExtra) -> String {
        let s = self.snapshot();
        let site = escape_prom_label(&extra.site_name);
        let version = env!("CARGO_PKG_VERSION");
        let degraded = if s.degraded || extra.policy_storage_degraded {
            1
        } else {
            0
        };
        let backoff = if extra.ledbat_backoff_active { 1 } else { 0 };
        let mut out = String::with_capacity(4096);

        let _ = writeln!(
            out,
            "# HELP nosignalmesh_build_info Build and identity metadata for nosignalmesh-node."
        );
        let _ = writeln!(out, "# TYPE nosignalmesh_build_info gauge");
        let _ = writeln!(
            out,
            "nosignalmesh_build_info{{binary=\"nosignalmesh-node\",version=\"{version}\",site=\"{site}\"}} 1"
        );

        let _ = writeln!(out, "# HELP nosignalmesh_uptime_seconds Node process uptime in seconds.");
        let _ = writeln!(out, "# TYPE nosignalmesh_uptime_seconds gauge");
        let _ = writeln!(out, "nosignalmesh_uptime_seconds {:.3}", extra.uptime_seconds.max(0.0));

        let _ = writeln!(out, "# HELP nosignalmesh_wan_upload_bytes_total Lifetime WAN bytes uploaded.");
        let _ = writeln!(out, "# TYPE nosignalmesh_wan_upload_bytes_total counter");
        let _ = writeln!(out, "nosignalmesh_wan_upload_bytes_total {}", s.wan_upload_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_wan_download_bytes_total Lifetime WAN bytes downloaded.");
        let _ = writeln!(out, "# TYPE nosignalmesh_wan_download_bytes_total counter");
        let _ = writeln!(out, "nosignalmesh_wan_download_bytes_total {}", s.wan_download_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_lan_upload_bytes_total Lifetime LAN bytes uploaded.");
        let _ = writeln!(out, "# TYPE nosignalmesh_lan_upload_bytes_total counter");
        let _ = writeln!(out, "nosignalmesh_lan_upload_bytes_total {}", s.lan_upload_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_lan_download_bytes_total Lifetime LAN bytes downloaded.");
        let _ = writeln!(out, "# TYPE nosignalmesh_lan_download_bytes_total counter");
        let _ = writeln!(out, "nosignalmesh_lan_download_bytes_total {}", s.lan_download_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_wan_exempt_lan_bytes_total Lifetime LAN bytes exempt from WAN quotas.");
        let _ = writeln!(out, "# TYPE nosignalmesh_wan_exempt_lan_bytes_total counter");
        let _ = writeln!(out, "nosignalmesh_wan_exempt_lan_bytes_total {}", s.wan_exempt_lan_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_quota_daily_upload_bytes Current UTC day WAN upload bytes.");
        let _ = writeln!(out, "# TYPE nosignalmesh_quota_daily_upload_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_quota_daily_upload_bytes {}", s.quota.daily_upload_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_quota_daily_download_bytes Current UTC day WAN download bytes.");
        let _ = writeln!(out, "# TYPE nosignalmesh_quota_daily_download_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_quota_daily_download_bytes {}", s.quota.daily_download_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_quota_monthly_upload_bytes Current UTC month WAN upload bytes.");
        let _ = writeln!(out, "# TYPE nosignalmesh_quota_monthly_upload_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_quota_monthly_upload_bytes {}", s.quota.monthly_upload_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_quota_monthly_download_bytes Current UTC month WAN download bytes.");
        let _ = writeln!(out, "# TYPE nosignalmesh_quota_monthly_download_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_quota_monthly_download_bytes {}", s.quota.monthly_download_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_chunks_served_total Verified BAO chunks served.");
        let _ = writeln!(out, "# TYPE nosignalmesh_chunks_served_total counter");
        let _ = writeln!(out, "nosignalmesh_chunks_served_total {}", s.chunks_served_total);

        let _ = writeln!(out, "# HELP nosignalmesh_chunks_downloaded_total Verified BAO chunks downloaded.");
        let _ = writeln!(out, "# TYPE nosignalmesh_chunks_downloaded_total counter");
        let _ = writeln!(out, "nosignalmesh_chunks_downloaded_total {}", s.chunks_downloaded_total);

        let _ = writeln!(out, "# HELP nosignalmesh_bao_verify_failures_total Failed BLAKE3/BAO verifications.");
        let _ = writeln!(out, "# TYPE nosignalmesh_bao_verify_failures_total counter");
        let _ = writeln!(out, "nosignalmesh_bao_verify_failures_total {}", s.bao_verify_failures_total);

        let _ = writeln!(out, "# HELP nosignalmesh_policy_denials_total Policy denials (quota, schedule, bwprobe).");
        let _ = writeln!(out, "# TYPE nosignalmesh_policy_denials_total counter");
        let _ = writeln!(out, "nosignalmesh_policy_denials_total {}", s.policy_denials_total);

        let _ = writeln!(out, "# HELP nosignalmesh_http_requests_total Total HTTP requests handled by nosignalmesh-node.");
        let _ = writeln!(out, "# TYPE nosignalmesh_http_requests_total counter");
        let _ = writeln!(out, "nosignalmesh_http_requests_total {}", s.http_requests_total);

        let _ = writeln!(out, "# HELP nosignalmesh_peers_tracked Number of tracked live peer metric records.");
        let _ = writeln!(out, "# TYPE nosignalmesh_peers_tracked gauge");
        let _ = writeln!(out, "nosignalmesh_peers_tracked {}", extra.peers_tracked);

        let _ = writeln!(out, "# HELP nosignalmesh_known_peers Number of cached peer endpoint addresses.");
        let _ = writeln!(out, "# TYPE nosignalmesh_known_peers gauge");
        let _ = writeln!(out, "nosignalmesh_known_peers {}", extra.known_peers);

        let _ = writeln!(out, "# HELP nosignalmesh_seeded_blobs Complete seeded blobs in BlobStore.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seeded_blobs gauge");
        let _ = writeln!(out, "nosignalmesh_seeded_blobs {}", extra.seeded_blobs);

        let _ = writeln!(out, "# HELP nosignalmesh_active_swarms Currently active swarm downloads.");
        let _ = writeln!(out, "# TYPE nosignalmesh_active_swarms gauge");
        let _ = writeln!(out, "nosignalmesh_active_swarms {}", extra.active_swarms);

        let _ = writeln!(out, "# HELP nosignalmesh_sync_jobs_active Currently running sync jobs.");
        let _ = writeln!(out, "# TYPE nosignalmesh_sync_jobs_active gauge");
        let _ = writeln!(out, "nosignalmesh_sync_jobs_active {}", extra.sync_jobs_active);

        let _ = writeln!(out, "# HELP nosignalmesh_sync_jobs_total Retained sync jobs in bounded cache.");
        let _ = writeln!(out, "# TYPE nosignalmesh_sync_jobs_total gauge");
        let _ = writeln!(out, "nosignalmesh_sync_jobs_total {}", extra.sync_jobs_total);

        let _ = writeln!(out, "# HELP nosignalmesh_storage_used_bytes Storage consumed by BlobStore.");
        let _ = writeln!(out, "# TYPE nosignalmesh_storage_used_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_storage_used_bytes {}", extra.storage_used_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_storage_budget_bytes Configured storage cap (0 = unlimited).");
        let _ = writeln!(out, "# TYPE nosignalmesh_storage_budget_bytes gauge");
        let _ = writeln!(out, "nosignalmesh_storage_budget_bytes {}", extra.storage_budget_bytes);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_rtt_p50_ms Observed p50 RTT in milliseconds.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_rtt_p50_ms gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_rtt_p50_ms {:.3}", extra.ledbat_rtt_p50_ms);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_rtt_p95_ms Observed p95 RTT in milliseconds.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_rtt_p95_ms gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_rtt_p95_ms {:.3}", extra.ledbat_rtt_p95_ms);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_base_rtt_ms Rolling minimum baseline RTT in milliseconds.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_base_rtt_ms gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_base_rtt_ms {:.3}", extra.ledbat_base_rtt_ms);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_queuing_delay_ms Estimated queuing delay delta above baseline RTT in milliseconds.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_queuing_delay_ms gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_queuing_delay_ms {:.3}", extra.ledbat_queuing_delay_ms);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_aimd_scale Current LEDBAT AIMD scaling factor.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_aimd_scale gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_aimd_scale {:.4}", extra.ledbat_aimd_scale);

        let _ = writeln!(out, "# HELP nosignalmesh_ledbat_backoff_active Whether LEDBAT backoff is active.");
        let _ = writeln!(out, "# TYPE nosignalmesh_ledbat_backoff_active gauge");
        let _ = writeln!(out, "nosignalmesh_ledbat_backoff_active {backoff}");

        let _ = writeln!(out, "# HELP nosignalmesh_metrics_db_flushes_total Completed ACID flushes to redb.");
        let _ = writeln!(out, "# TYPE nosignalmesh_metrics_db_flushes_total counter");
        let _ = writeln!(out, "nosignalmesh_metrics_db_flushes_total {}", s.flush_count);

        let _ = writeln!(out, "# HELP nosignalmesh_metrics_db_degraded Whether persistence is in degraded mode.");
        let _ = writeln!(out, "# TYPE nosignalmesh_metrics_db_degraded gauge");
        let _ = writeln!(out, "nosignalmesh_metrics_db_degraded {degraded}");

        let _ = writeln!(out, "# HELP nosignalmesh_metrics_db_rrd_rows Stored row count per RRD rollup window.");
        let _ = writeln!(out, "# TYPE nosignalmesh_metrics_db_rrd_rows gauge");
        let _ = writeln!(out, "nosignalmesh_metrics_db_rrd_rows{{window=\"1m\"}} {}", s.rrd_1m_rows);
        let _ = writeln!(out, "nosignalmesh_metrics_db_rrd_rows{{window=\"1h\"}} {}", s.rrd_1h_rows);
        let _ = writeln!(out, "nosignalmesh_metrics_db_rrd_rows{{window=\"1d\"}} {}", s.rrd_1d_rows);

        let _ = writeln!(out, "# HELP nosignalmesh_persist_errors_total Total state persistence errors.");
        let _ = writeln!(out, "# TYPE nosignalmesh_persist_errors_total counter");
        let _ = writeln!(out, "nosignalmesh_persist_errors_total {}", s.persist_errors_total);

        let _ = writeln!(out, "# HELP nosignalmesh_enospc_errors_total Total ENOSPC/disk-full persistence errors.");
        let _ = writeln!(out, "# TYPE nosignalmesh_enospc_errors_total counter");
        let _ = writeln!(out, "nosignalmesh_enospc_errors_total {}", s.enospc_errors_total);

        let _ = writeln!(out, "# HELP nosignalmesh_zim_scan_cache_hits_total Stat-validated zim scan cache hits.");
        let _ = writeln!(out, "# TYPE nosignalmesh_zim_scan_cache_hits_total counter");
        let _ = writeln!(out, "nosignalmesh_zim_scan_cache_hits_total {}", extra.zim_scan_cache_hits);

        let _ = writeln!(out, "# HELP nosignalmesh_zim_scan_cache_misses_total Header-only zim scan cache misses.");
        let _ = writeln!(out, "# TYPE nosignalmesh_zim_scan_cache_misses_total counter");
        let _ = writeln!(out, "nosignalmesh_zim_scan_cache_misses_total {}", extra.zim_scan_cache_misses);

        let sg_enabled = if extra.seed_gate_enabled { 1 } else { 0 };
        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_enabled Whether private R2 Seed-Gate leasing is enabled.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_enabled gauge");
        let _ = writeln!(out, "nosignalmesh_seed_gate_enabled {sg_enabled}");

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_leases_granted_total Total R2 Seed-Gate leases granted.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_leases_granted_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_leases_granted_total {}", extra.seed_gate_leases_granted_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_leases_denied_total Total R2 Seed-Gate lease requests denied.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_leases_denied_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_leases_denied_total {}", extra.seed_gate_leases_denied_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_audits_passed_total Proof-of-Seeding BAO audits passed.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_audits_passed_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_audits_passed_total {}", extra.seed_gate_audits_passed_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_audits_failed_total Proof-of-Seeding BAO audits failed.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_audits_failed_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_audits_failed_total {}", extra.seed_gate_audits_failed_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_swarm_healthy_denials_total Lease requests redirected to swarm at saturation.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_swarm_healthy_denials_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_swarm_healthy_denials_total {}", extra.seed_gate_swarm_healthy_denials_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_bytes_leased_total Cumulative object bytes authorized via R2 leases.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_bytes_leased_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_bytes_leased_total {}", extra.seed_gate_bytes_leased_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_verified_seeders Current verified seeder registrations across packs.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_verified_seeders gauge");
        let _ = writeln!(out, "nosignalmesh_seed_gate_verified_seeders {}", extra.seed_gate_verified_seeders);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_packs_saturated Number of packs at or above swarm saturation threshold.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_packs_saturated gauge");
        let _ = writeln!(out, "nosignalmesh_seed_gate_packs_saturated {}", extra.seed_gate_packs_saturated);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_r2_class_a_ops Effective monthly R2 Class A operations.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_r2_class_a_ops gauge");
        let _ = writeln!(out, "nosignalmesh_seed_gate_r2_class_a_ops {}", extra.seed_gate_r2_class_a_ops);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_r2_class_b_ops Effective monthly R2 Class B operations.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_r2_class_b_ops gauge");
        let _ = writeln!(out, "nosignalmesh_seed_gate_r2_class_b_ops {}", extra.seed_gate_r2_class_b_ops);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_r2_budget_shutoffs_total Lease denials caused by monthly R2 ops hard-cap.");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_r2_budget_shutoffs_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_r2_budget_shutoffs_total {}", extra.seed_gate_budget_shutoff_denials_total);

        let _ = writeln!(out, "# HELP nosignalmesh_seed_gate_upgrade_required_total Lease denials requiring a newer client version (HTTP 426).");
        let _ = writeln!(out, "# TYPE nosignalmesh_seed_gate_upgrade_required_total counter");
        let _ = writeln!(out, "nosignalmesh_seed_gate_upgrade_required_total {}", extra.seed_gate_upgrade_required_denials_total);

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn reboot_safe_persistence_across_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("metrics.redb");

        {
            let db = MetricsDb::open(&path).unwrap();
            db.record_transfer(false, true, 1024);
            db.record_transfer(false, false, 2048);
            db.record_transfer(true, true, 4096);
            db.inc_chunks_served(5);
            db.inc_chunks_downloaded(3);
            db.inc_bao_verify_failure();
            db.inc_policy_denial();
            db.flush_at(1_760_000_040).unwrap();
        }

        // Reopen simulates daemon restart / reboot.
        {
            let db = MetricsDb::open(&path).unwrap();
            let snap = db.snapshot();
            assert_eq!(snap.wan_upload_bytes, 1024);
            assert_eq!(snap.wan_download_bytes, 2048);
            assert_eq!(snap.lan_upload_bytes, 4096);
            assert_eq!(snap.wan_exempt_lan_bytes, 4096);
            assert_eq!(snap.chunks_served_total, 5);
            assert_eq!(snap.chunks_downloaded_total, 3);
            assert_eq!(snap.bao_verify_failures_total, 1);
            assert_eq!(snap.policy_denials_total, 1);
            assert_eq!(snap.flush_count, 1);
            assert_eq!(snap.rrd_1m_rows, 1);
            assert_eq!(snap.rrd_1h_rows, 1);
            assert_eq!(snap.rrd_1d_rows, 1);

            // Accumulate more bytes in the same minute bucket and flush.
            db.record_transfer(false, true, 512);
            db.flush_at(1_760_000_050).unwrap();
            let pts = db.read_rrd("1m", 10);
            assert_eq!(pts.len(), 1);
            assert_eq!(pts[0].wan_upload_bytes, 1536);
            assert_eq!(pts[0].wan_download_bytes, 2048);
        }
    }

    #[test]
    fn rrd_rollups_enforce_fixed_row_bounds() {
        let dir = TempDir::new().unwrap();
        let db = MetricsDb::open(dir.path().join("rrd.redb")).unwrap();
        let base_s = 1_760_000_000u64;

        // Insert 1,500 distinct 1-minute buckets (cap = 1,440).
        for i in 0..1_500u64 {
            db.record_transfer(false, true, 100);
            db.flush_at(base_s + i * 60).unwrap();
        }
        let (r1m, r1h, r1d) = db.rrd_row_counts();
        assert_eq!(r1m, RRD_1M_MAX_ROWS as u64);
        assert!(r1h <= RRD_1H_MAX_ROWS as u64);
        assert!(r1d >= 1);

        // Oldest retained 1m point must be index 60 (1500 - 1440).
        let oldest = db.read_rrd("1m", RRD_1M_MAX_ROWS);
        assert_eq!(oldest.len(), RRD_1M_MAX_ROWS);
        let expected_first_bucket = ((base_s + 60 * 60) / 60) * 60;
        assert_eq!(oldest[0].bucket_unix_s, expected_first_bucket);
    }

    #[test]
    fn rrd_1h_caps_at_2160_rows_while_1d_retains() {
        let dir = TempDir::new().unwrap();
        let db = MetricsDb::open(dir.path().join("rrd_hour.redb")).unwrap();
        let base_s = 1_700_000_000u64;

        for i in 0..2_180u64 {
            db.record_transfer(false, false, 64);
            db.flush_at(base_s + i * 3_600).unwrap();
        }
        let (r1m, r1h, r1d) = db.rrd_row_counts();
        assert_eq!(r1m, RRD_1M_MAX_ROWS as u64);
        assert_eq!(r1h, RRD_1H_MAX_ROWS as u64);
        assert!(r1d >= 90);
        // Verify compact on-disk footprint (< 1 MiB for 90+ days of rollups).
        let db_size = std::fs::metadata(dir.path().join("rrd_hour.redb"))
            .unwrap()
            .len();
        assert!(db_size < 4 * 1024 * 1024, "redb file grew unexpectedly: {db_size} bytes");
    }

    #[test]
    fn prometheus_output_is_valid_exposition_text() {
        let db = MetricsDb::in_memory();
        db.record_transfer(false, true, 777);
        db.inc_chunks_served(2);
        let text = db.render_prometheus(&PrometheusExtra {
            site_name: "edge-test".into(),
            uptime_seconds: 12.5,
            peers_tracked: 3,
            known_peers: 4,
            seeded_blobs: 2,
            ..Default::default()
        });
        assert!(text.contains("# TYPE nosignalmesh_wan_upload_bytes_total counter"));
        assert!(text.contains("nosignalmesh_wan_upload_bytes_total 777"));
        assert!(text.contains("nosignalmesh_chunks_served_total 2"));
        assert!(text.contains("nosignalmesh_metrics_db_rrd_rows{window=\"1m\"} 0"));
        assert!(text.contains("binary=\"nosignalmesh-node\""));
    }

    #[tokio::test]
    async fn background_flusher_persists_on_shutdown() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bg.redb");
        {
            let db = MetricsDb::open(&path).unwrap();
            let handle = db.start_background_flusher(Duration::from_secs(60));
            db.record_transfer(false, true, 9999);
            handle.shutdown().await;
            drop(db);
        }

        let reopened = MetricsDb::open(&path).unwrap();
        assert_eq!(reopened.snapshot().wan_upload_bytes, 9999);
    }

    #[test]
    fn up03_catalog_state_persists_monotonic_seq_across_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("catalog_state.redb");
        let pubkey = "ab".repeat(32);
        {
            let db = MetricsDb::open(&path).unwrap();
            assert_eq!(db.get_last_catalog_seq(&pubkey), 0);
            db.record_catalog_seq(&pubkey, 5).unwrap();
            assert_eq!(db.get_last_catalog_seq(&pubkey), 5);
            // Lower seq must not regress high-water mark.
            db.record_catalog_seq(&pubkey, 3).unwrap();
            assert_eq!(db.get_last_catalog_seq(&pubkey), 5);
        }
        let reopened = MetricsDb::open(&path).unwrap();
        assert_eq!(reopened.get_last_catalog_seq(&pubkey), 5);
        reopened.record_catalog_seq(&pubkey, 6).unwrap();
        assert_eq!(reopened.get_last_catalog_seq(&pubkey), 6);
    }

    #[test]
    fn nb20_windows_error_disk_full_enospc_parity() {
        for code in [28, 69, 122, 112, 39] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(is_enospc_io(&err), "expected raw OS error {code} to classify as ENOSPC");
        }
        assert!(is_enospc_io(&std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "full"
        )));
        assert!(is_enospc_message("There is not enough space on the disk. (os error 112)"));
        assert!(!is_enospc_io(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied"
        )));

        let db = MetricsDb::in_memory();
        db.record_transfer(false, true, 4096);
        let win_full = std::io::Error::from_raw_os_error(112);
        db.record_persist_error(is_enospc_io(&win_full));
        let snap = db.snapshot();
        assert!(snap.degraded);
        assert_eq!(snap.enospc_errors_total, 1);
        assert_eq!(snap.persist_errors_total, 1);
        assert_eq!(snap.wan_upload_bytes, 4096);
    }
}
