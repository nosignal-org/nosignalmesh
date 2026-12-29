//! Pure-Rust OpenZIM 6.2/6.3 reader with `positioned-io` `pread` over both filesystem paths
//! and duplicated Android SAF POSIX file descriptors (`RawFd`), zero-copy uncompressed cluster
//! slicing, bounded Zstd (`comp=5`) cluster LRU cache, `TileAliaser` redirect resolution,
//! Base + Addendum precedence, and `personal_tracks*` isolation.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use positioned_io::{RandomAccessFile, ReadAt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::zim_scan::{
    infer_project, is_private_track_path, parse_idx_header_from_bytes, IdxHeaderMetadata,
    IDX_FALLBACK_MAX_BYTES, IDX_HEADER_READ_BYTES, ZIM_HEADER_BYTES, ZIM_MAGIC,
};

/// Default memory budget for the bounded Zstd (`comp=5`) cluster cache (32 MiB).
pub const DEFAULT_ZSTD_CACHE_BUDGET_BYTES: usize = 32 * 1024 * 1024;

/// 8-byte magic header written by iOS `ZimRangeSliceDownloader.swift` for compact area-sliced `.zim` files.
pub const NSMSLIC1_MAGIC: [u8; 8] = *b"NSMSLIC1";

/// Standard 4-byte Zstd frame magic (`0xFD2FB528` LE).
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Maximum `.zim.idx` sidecar size permitted when loading an `NSMSLIC1` slice index (64 MiB).
const MAX_SLICE_IDX_BYTES: u64 = 64 * 1024 * 1024;

/// Synthetic cluster sentinels for `NSMSLIC1` entries inside [`ResolvedEntry`].
const SLICE_TILE_CLUSTER: u32 = u32::MAX - 1;
const SLICE_SYNTH_CLUSTER: u32 = u32::MAX;

/// Maximum redirect chain hops before failing closed.
pub const MAX_REDIRECT_DEPTH: usize = 8;

/// Maximum bytes read when scanning a single directory entry record.
const DIR_ENTRY_READ_WINDOW: usize = 4096;

/// Maximum bytes read when parsing the MIME type list.
const MAX_MIME_LIST_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ZimError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid ZIM header: {0}")]
    InvalidHeader(String),
    #[error("corrupt ZIM structure: {0}")]
    Corrupt(String),
    #[error("unsupported ZIM cluster compression type: {0}")]
    UnsupportedCompression(u8),
    #[error("ZIM redirect cycle detected at entry {0}")]
    RedirectCycle(u32),
    #[error("ZIM redirect depth exceeded limit ({MAX_REDIRECT_DEPTH})")]
    RedirectDepthExceeded,
    #[error("ZIM entry not found: {0}")]
    NotFound(String),
    #[error("Zstd decompression failed: {0}")]
    Decompress(String),
    #[error("archive not registered: {0}")]
    ArchiveNotFound(String),
}

pub type ZimResult<T> = std::result::Result<T, ZimError>;

/// Parsed 80-byte OpenZIM 6.2/6.3 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZimHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub uuid: [u8; 16],
    pub entry_count: u32,
    pub cluster_count: u32,
    pub url_ptr_pos: u64,
    pub title_ptr_pos: u64,
    pub cluster_ptr_pos: u64,
    pub mime_list_pos: u64,
    pub main_page: u32,
    pub layout_page: u32,
    pub checksum_pos: u64,
}

#[derive(Debug, Clone)]
enum DirEntryKind {
    Content {
        mimetype_idx: u16,
        cluster_number: u32,
        blob_number: u32,
    },
    Redirect {
        redirect_index: u32,
    },
    Special,
}

#[derive(Debug, Clone)]
struct DirEntry {
    namespace: u8,
    url: String,
    #[allow(dead_code)]
    title: String,
    kind: DirEntryKind,
}

/// Resolved content entry pointing to a specific cluster and blob index.
#[derive(Debug, Clone)]
pub struct ResolvedEntry {
    pub namespace: u8,
    pub url: String,
    pub mimetype: String,
    pub cluster_number: u32,
    pub blob_number: u32,
    pub redirect_hops: usize,
}

/// Byte location of an uncompressed blob inside the archive file for zero-copy `pread`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UncompressedBlobSpan {
    pub file_offset: u64,
    pub length: u64,
}

/// Bounded byte-budget LRU cache for decompressed Zstd (`comp=5`) clusters.
struct BoundedClusterCache {
    cache: LruCache<u32, Arc<Vec<u8>>>,
    current_bytes: usize,
    max_bytes: usize,
    hits: u64,
    misses: u64,
}

impl BoundedClusterCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(256).unwrap()),
            current_bytes: 0,
            max_bytes,
            hits: 0,
            misses: 0,
        }
    }

    fn get(&mut self, cluster_idx: u32) -> Option<Arc<Vec<u8>>> {
        if let Some(v) = self.cache.get(&cluster_idx) {
            self.hits += 1;
            Some(Arc::clone(v))
        } else {
            self.misses += 1;
            None
        }
    }

    fn insert(&mut self, cluster_idx: u32, data: Arc<Vec<u8>>) {
        let len = data.len();
        if len > self.max_bytes {
            // Single cluster exceeds cache budget; serve without storing so we never breach cap.
            return;
        }
        if let Some(prev) = self.cache.pop(&cluster_idx) {
            self.current_bytes = self.current_bytes.saturating_sub(prev.len());
        }
        while self.current_bytes + len > self.max_bytes {
            if let Some((_, evicted)) = self.cache.pop_lru() {
                self.current_bytes = self.current_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
        if let Some((_, evicted)) = self.cache.push(cluster_idx, data) {
            self.current_bytes = self.current_bytes.saturating_sub(evicted.len());
        }
        self.current_bytes += len;
    }
}

#[derive(Debug, Clone, Copy)]
struct SliceEntryRecord {
    file_offset: u64,
    length: u64,
}

#[derive(Debug)]
struct SliceArchiveData {
    tiers: HashMap<String, HashMap<String, u32>>,
    entries: Vec<SliceEntryRecord>,
    map_config_bytes: Vec<u8>,
    title: Option<String>,
    region: Option<String>,
}

#[derive(Debug)]
enum ArchiveBackend {
    OpenZim,
    Slice(SliceArchiveData),
}

/// Thread-safe, lock-free `pread`-backed OpenZIM 6.2/6.3 and `NSMSLIC1` area-slice reader.
pub struct ZimArchive {
    file: RandomAccessFile,
    file_size: u64,
    header: ZimHeader,
    mime_types: Vec<String>,
    backend: ArchiveBackend,
    zstd_cache: Mutex<BoundedClusterCache>,
}

impl std::fmt::Debug for ZimArchive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZimArchive")
            .field("file_size", &self.file_size)
            .field("entry_count", &self.header.entry_count)
            .field("cluster_count", &self.header.cluster_count)
            .field("is_slice", &self.is_slice_archive())
            .finish()
    }
}

impl ZimArchive {
    /// Opens a `.zim` archive (standard `ZIM\x04` or area-sliced `NSMSLIC1` with companion
    /// `<path>.idx`) from a filesystem path with the default 32 MiB Zstd cluster cache.
    pub fn open(path: impl AsRef<Path>) -> ZimResult<Self> {
        Self::open_with_cache_budget(path, DEFAULT_ZSTD_CACHE_BUDGET_BYTES)
    }

    /// Opens a `.zim` archive from a filesystem path with a custom Zstd cluster cache byte budget.
    pub fn open_with_cache_budget(
        path: impl AsRef<Path>,
        max_cache_bytes: usize,
    ) -> ZimResult<Self> {
        let p = path.as_ref();
        let candidate = PathBuf::from(format!("{}.idx", p.display()));
        let idx_opt = if candidate.is_file() {
            Some(candidate.as_path())
        } else {
            None
        };
        Self::open_with_idx(p, idx_opt, max_cache_bytes)
    }

    /// Opens a `.zim` archive (standard `ZIM\x04` or `NSMSLIC1` slice) with an explicit optional
    /// companion `.zim.idx` path.
    pub fn open_with_idx(
        path: impl AsRef<Path>,
        idx_path: Option<&Path>,
        max_cache_bytes: usize,
    ) -> ZimResult<Self> {
        let p = path.as_ref();
        let file = File::open(p)?;
        let file_size = file.metadata()?.len();

        // Peek up to 8 bytes to detect `NSMSLIC1` area-sliced archives before reading any `.idx`.
        let mut magic8 = [0u8; 8];
        let is_slice = if file_size >= NSMSLIC1_MAGIC.len() as u64 {
            let raf_probe = RandomAccessFile::try_new(file.try_clone()?)?;
            raf_probe.read_exact_at(0, &mut magic8)?;
            magic8 == NSMSLIC1_MAGIC
        } else {
            false
        };

        if is_slice {
            let resolved_idx = match idx_path {
                Some(ip) if ip.is_file() => Some(ip.to_path_buf()),
                _ => {
                    let candidate = PathBuf::from(format!("{}.idx", p.display()));
                    if candidate.is_file() {
                        Some(candidate)
                    } else {
                        None
                    }
                }
            };
            let Some(ip) = resolved_idx else {
                return Err(ZimError::InvalidHeader(
                    "NSMSLIC1 slice archive requires a companion .zim.idx sidecar".into(),
                ));
            };
            let idx_len = std::fs::metadata(&ip)?.len();
            if idx_len > MAX_SLICE_IDX_BYTES {
                return Err(ZimError::InvalidHeader(format!(
                    "NSMSLIC1 companion .zim.idx size {idx_len} exceeds limit {MAX_SLICE_IDX_BYTES}"
                )));
            }
            let idx_bytes = std::fs::read(&ip)?;
            return Self::from_file_with_idx_bytes(file, Some(&idx_bytes), max_cache_bytes);
        }

        Self::from_file_with_cache_budget(file, max_cache_bytes)
    }

    /// Opens a `.zim` archive by taking ownership of a POSIX file descriptor (e.g. from Android
    /// SAF `ParcelFileDescriptor.detachFd()`). The descriptor is closed cleanly on `Drop`.
    ///
    /// # Safety
    /// Caller must transfer exclusive ownership of an open, valid, non-negative POSIX file
    /// descriptor `fd` that will not be closed or mutated concurrently elsewhere.
    #[cfg(unix)]
    pub unsafe fn from_raw_fd(fd: std::os::unix::io::RawFd) -> ZimResult<Self> {
        use std::os::unix::io::FromRawFd;
        // SAFETY: Caller guarantees `fd` is a valid exclusively owned POSIX file descriptor.
        let file = File::from_raw_fd(fd);
        Self::from_file_with_cache_budget(file, DEFAULT_ZSTD_CACHE_BUDGET_BYTES)
    }

    /// Opens a `.zim` archive from an owned `std::fs::File`.
    pub fn from_file(file: File) -> ZimResult<Self> {
        Self::from_file_with_cache_budget(file, DEFAULT_ZSTD_CACHE_BUDGET_BYTES)
    }

    /// Opens a `.zim` archive from an owned `std::fs::File` with a custom Zstd cache budget.
    pub fn from_file_with_cache_budget(file: File, max_cache_bytes: usize) -> ZimResult<Self> {
        Self::from_file_with_idx_bytes(file, None, max_cache_bytes)
    }

    /// Opens either a standard OpenZIM `ZIM\x04` file or an `NSMSLIC1` area-sliced archive
    /// (using `idx_bytes` for the `NSMSLIC1` tile table).
    pub fn from_file_with_idx_bytes(
        file: File,
        idx_bytes: Option<&[u8]>,
        max_cache_bytes: usize,
    ) -> ZimResult<Self> {
        let file_size = file.metadata()?.len();
        let raf = RandomAccessFile::try_new(file)?;

        if file_size >= NSMSLIC1_MAGIC.len() as u64 {
            let mut magic8 = [0u8; 8];
            raf.read_exact_at(0, &mut magic8)?;
            if magic8 == NSMSLIC1_MAGIC {
                let raw_idx = idx_bytes.ok_or_else(|| {
                    ZimError::InvalidHeader(
                        "NSMSLIC1 slice archive requires companion .zim.idx bytes".into(),
                    )
                })?;
                let slice_data = parse_nsmslic1_idx(raw_idx, file_size)?;
                let header = ZimHeader {
                    major_version: 6,
                    minor_version: 3,
                    uuid: [0u8; 16],
                    entry_count: slice_data.entries.len() as u32,
                    cluster_count: 1,
                    url_ptr_pos: 0,
                    title_ptr_pos: 0,
                    cluster_ptr_pos: 0,
                    mime_list_pos: 0,
                    main_page: u32::MAX,
                    layout_page: u32::MAX,
                    checksum_pos: file_size,
                };
                return Ok(Self {
                    file: raf,
                    file_size,
                    header,
                    mime_types: Vec::new(),
                    backend: ArchiveBackend::Slice(slice_data),
                    zstd_cache: Mutex::new(BoundedClusterCache::new(max_cache_bytes)),
                });
            }
        }

        if file_size < ZIM_HEADER_BYTES as u64 {
            return Err(ZimError::InvalidHeader(format!(
                "file too small ({file_size} bytes < {ZIM_HEADER_BYTES})"
            )));
        }

        let mut hdr_buf = [0u8; ZIM_HEADER_BYTES];
        raf.read_exact_at(0, &mut hdr_buf)?;
        let header = parse_header(&hdr_buf, file_size)?;
        let mime_types = parse_mime_list(&raf, header.mime_list_pos, file_size)?;

        Ok(Self {
            file: raf,
            file_size,
            header,
            mime_types,
            backend: ArchiveBackend::OpenZim,
            zstd_cache: Mutex::new(BoundedClusterCache::new(max_cache_bytes)),
        })
    }

    pub fn is_slice_archive(&self) -> bool {
        matches!(self.backend, ArchiveBackend::Slice(_))
    }

    pub fn header(&self) -> &ZimHeader {
        &self.header
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn mime_types(&self) -> &[String] {
        &self.mime_types
    }

    /// Returns `(cached_bytes, cache_hits, cache_misses)` for the Zstd cluster LRU cache.
    pub fn cache_stats(&self) -> (usize, u64, u64) {
        let guard = self.zstd_cache.lock();
        (guard.current_bytes, guard.hits, guard.misses)
    }

    /// Reads raw bytes from the underlying file at `offset` via lock-free `pread`
    /// without mutating the kernel seek cursor.
    pub fn read_raw_range(&self, offset: u64, len: usize) -> ZimResult<Vec<u8>> {
        if offset > self.file_size || offset.saturating_add(len as u64) > self.file_size {
            return Err(ZimError::Corrupt(format!(
                "read_raw_range [{offset}..+{len}] exceeds file_size {}",
                self.file_size
            )));
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            self.file.read_exact_at(offset, &mut buf)?;
        }
        Ok(buf)
    }

    fn read_u64_at(&self, offset: u64) -> ZimResult<u64> {
        let mut b = [0u8; 8];
        self.file.read_exact_at(offset, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_u32_at(&self, offset: u64) -> ZimResult<u32> {
        let mut b = [0u8; 4];
        self.file.read_exact_at(offset, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_url_ptr(&self, index: u32) -> ZimResult<u64> {
        if index >= self.header.entry_count {
            return Err(ZimError::Corrupt(format!(
                "entry index {index} >= entry_count {}",
                self.header.entry_count
            )));
        }
        let ptr_off = self
            .header
            .url_ptr_pos
            .checked_add((index as u64) * 8)
            .ok_or_else(|| ZimError::Corrupt("url_ptr_pos overflow".into()))?;
        self.read_u64_at(ptr_off)
    }

    fn read_dir_entry(&self, index: u32) -> ZimResult<DirEntry> {
        let dir_pos = self.read_url_ptr(index)?;
        if dir_pos >= self.file_size {
            return Err(ZimError::Corrupt(format!(
                "dir entry offset {dir_pos} >= file_size {}",
                self.file_size
            )));
        }
        let avail = (self.file_size - dir_pos).min(DIR_ENTRY_READ_WINDOW as u64) as usize;
        if avail < 12 {
            return Err(ZimError::Corrupt("truncated directory entry".into()));
        }
        let mut buf = vec![0u8; avail];
        self.file.read_exact_at(dir_pos, &mut buf)?;
        parse_dir_entry(&buf)
    }

    /// Binary-searches `url_ptr_pos` for `(namespace, url)` using `O(log N)` `pread` calls.
    fn find_entry_index(&self, namespace: u8, url: &str) -> ZimResult<Option<u32>> {
        let mut lo: u32 = 0;
        let mut hi: u32 = self.header.entry_count;
        let target_bytes = url.as_bytes();

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = self.read_dir_entry(mid)?;
            let cmp = (entry.namespace, entry.url.as_bytes()).cmp(&(namespace, target_bytes));
            match cmp {
                std::cmp::Ordering::Equal => return Ok(Some(mid)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        Ok(None)
    }

    /// Resolves an entry index, following `TileAliaser` redirects (`mimetype == 0xFFFF`)
    /// up to `MAX_REDIRECT_DEPTH` while guarding against cycles.
    fn resolve_index(&self, start_index: u32) -> ZimResult<ResolvedEntry> {
        let mut cur = start_index;
        let mut visited = HashSet::with_capacity(MAX_REDIRECT_DEPTH + 1);

        for hops in 0..=MAX_REDIRECT_DEPTH {
            if !visited.insert(cur) {
                return Err(ZimError::RedirectCycle(cur));
            }
            let entry = self.read_dir_entry(cur)?;
            match entry.kind {
                DirEntryKind::Content {
                    mimetype_idx,
                    cluster_number,
                    blob_number,
                } => {
                    let mimetype = self
                        .mime_types
                        .get(mimetype_idx as usize)
                        .cloned()
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    return Ok(ResolvedEntry {
                        namespace: entry.namespace,
                        url: entry.url,
                        mimetype,
                        cluster_number,
                        blob_number,
                        redirect_hops: hops,
                    });
                }
                DirEntryKind::Redirect { redirect_index } => {
                    if hops == MAX_REDIRECT_DEPTH {
                        return Err(ZimError::RedirectDepthExceeded);
                    }
                    cur = redirect_index;
                }
                DirEntryKind::Special => {
                    return Err(ZimError::NotFound(format!(
                        "{}/{}",
                        entry.namespace as char, entry.url
                    )));
                }
            }
        }
        Err(ZimError::RedirectDepthExceeded)
    }

    /// Resolves an entry in an explicit OpenZIM namespace (e.g., `b'C'` or `b'M'`).
    pub fn resolve_entry_in_ns(&self, namespace: u8, url: &str) -> ZimResult<ResolvedEntry> {
        if let ArchiveBackend::Slice(ref slice) = self.backend {
            if namespace == b'C' {
                return slice.resolve_content_path(url);
            }
            return Err(ZimError::NotFound(format!(
                "{}/{}",
                namespace as char,
                url.trim_start_matches('/')
            )));
        }
        let clean = url.trim_start_matches('/');
        let Some(idx) = self.find_entry_index(namespace, clean)? else {
            return Err(ZimError::NotFound(format!(
                "{}/{}",
                namespace as char, clean
            )));
        };
        self.resolve_index(idx)
    }

    /// Resolves a content entry by path (OpenZIM 6.x `C/` namespace, `NSMSLIC1` slice index,
    /// with fallback for legacy `A/` / `I/` / `-/` namespaces and `terrain-uhd` ↔ `terrain-lidar`
    /// tile path aliasing).
    pub fn resolve_content_entry(&self, path: &str) -> ZimResult<ResolvedEntry> {
        if let ArchiveBackend::Slice(ref slice) = self.backend {
            return slice.resolve_content_path(path);
        }
        let clean = path.trim_start_matches('/');
        if let Some(entry) = self.resolve_openzim_path(clean)? {
            return Ok(entry);
        }
        // Alias `tiles/terrain-uhd/...` <-> `tiles/terrain-lidar/...` so UHD overlays
        // stored under `tiles/terrain-lidar/` serve 200 OK on both URL prefixes, and
        // alias StreetZIM vector tile paths `tiles/{z}/{x}/{y}.{pbf,mvt}` <->
        // `tiles/streets/{z}/{x}/{y}.{pbf,mvt}` so both picker and viewer paths return 200 OK.
        for alt in openzim_tile_path_aliases(clean) {
            if let Some(entry) = self.resolve_openzim_path(&alt)? {
                return Ok(entry);
            }
        }
        Err(ZimError::NotFound(clean.to_string()))
    }

    fn resolve_openzim_path(&self, clean: &str) -> ZimResult<Option<ResolvedEntry>> {
        if let Some(idx) = self.find_entry_index(b'C', clean)? {
            return Ok(Some(self.resolve_index(idx)?));
        }
        if let Some(stripped) = clean.strip_prefix("C/") {
            if let Some(idx) = self.find_entry_index(b'C', stripped)? {
                return Ok(Some(self.resolve_index(idx)?));
            }
        }
        for legacy_ns in [b'A', b'I', b'-'] {
            if let Some(idx) = self.find_entry_index(legacy_ns, clean)? {
                return Ok(Some(self.resolve_index(idx)?));
            }
        }
        Ok(None)
    }

    /// Reads an `M/<key>` metadata entry as UTF-8 string.
    pub fn get_metadata(&self, key: &str) -> ZimResult<String> {
        if let ArchiveBackend::Slice(ref slice) = self.backend {
            return match key {
                "Title" => slice
                    .title
                    .clone()
                    .ok_or_else(|| ZimError::NotFound("M/Title".into())),
                "Name" => slice
                    .region
                    .clone()
                    .ok_or_else(|| ZimError::NotFound("M/Name".into())),
                other => Err(ZimError::NotFound(format!("M/{other}"))),
            };
        }
        let entry = self.resolve_entry_in_ns(b'M', key)?;
        let bytes = self.read_blob(&entry)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_string())
    }

    /// Reads a content entry's full payload and MIME type.
    pub fn get_content(&self, path: &str) -> ZimResult<(Vec<u8>, String)> {
        let entry = self.resolve_content_entry(path)?;
        let bytes = self.read_blob(&entry)?;
        Ok((bytes, entry.mimetype))
    }

    /// Checks whether a content path exists (via binary search only, zero cluster decode).
    pub fn has_content(&self, path: &str) -> bool {
        self.resolve_content_entry(path).is_ok()
    }

    /// Reads all tile content entries (`tiles/*` and `land-tiles/*`) from an OpenZIM archive
    /// so additive delta-merge slicing can reuse existing local tiles without re-fetching them.
    pub fn iter_content_tiles(&self) -> ZimResult<Vec<(String, Vec<u8>)>> {
        if matches!(self.backend, ArchiveBackend::Slice(_)) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for idx in 0..self.header.entry_count {
            let entry = self.read_dir_entry(idx)?;
            if entry.namespace != b'C' {
                continue;
            }
            if !entry.url.starts_with("tiles/") && !entry.url.starts_with("land-tiles/") {
                continue;
            }
            if let Ok(resolved) = self.resolve_index(idx) {
                if let Ok(bytes) = self.read_blob(&resolved) {
                    out.push((entry.url, bytes));
                }
            }
        }
        Ok(out)
    }

    fn cluster_bounds(&self, cluster_number: u32) -> ZimResult<(u64, u64)> {
        if cluster_number >= self.header.cluster_count {
            return Err(ZimError::Corrupt(format!(
                "cluster_number {cluster_number} >= cluster_count {}",
                self.header.cluster_count
            )));
        }
        let ptr_pos = self
            .header
            .cluster_ptr_pos
            .checked_add((cluster_number as u64) * 8)
            .ok_or_else(|| ZimError::Corrupt("cluster_ptr_pos overflow".into()))?;
        let start = self.read_u64_at(ptr_pos)?;
        let end = if cluster_number + 1 < self.header.cluster_count {
            self.read_u64_at(ptr_pos + 8)?
        } else if self.header.checksum_pos > start && self.header.checksum_pos <= self.file_size {
            self.header.checksum_pos
        } else {
            self.file_size
        };
        if start >= self.file_size || end <= start || end > self.file_size {
            return Err(ZimError::Corrupt(format!(
                "invalid cluster {cluster_number} bounds [{start}..{end}] (file_size={})",
                self.file_size
            )));
        }
        Ok((start, end))
    }

    /// Inspects cluster info and, if uncompressed (`comp=0` or `comp=1`) or an uncompressed
    /// `NSMSLIC1` slice entry, returns the direct file offset & length of the blob for
    /// zero-copy `pread` (including HTTP 206 sub-ranges).
    pub fn uncompressed_blob_span(
        &self,
        entry: &ResolvedEntry,
    ) -> ZimResult<Option<UncompressedBlobSpan>> {
        if let ArchiveBackend::Slice(ref slice) = self.backend {
            if entry.cluster_number == SLICE_SYNTH_CLUSTER {
                return Ok(None);
            }
            if entry.cluster_number != SLICE_TILE_CLUSTER {
                return Err(ZimError::Corrupt(format!(
                    "unexpected slice cluster_number {}",
                    entry.cluster_number
                )));
            }
            let rec = slice
                .entries
                .get(entry.blob_number as usize)
                .ok_or_else(|| {
                    ZimError::Corrupt(format!(
                        "slice blob_number {} out of bounds",
                        entry.blob_number
                    ))
                })?;
            if rec.file_offset < NSMSLIC1_MAGIC.len() as u64
                || rec.file_offset.saturating_add(rec.length) > self.file_size
            {
                return Err(ZimError::Corrupt(format!(
                    "slice entry [{}+{}] out of bounds (file_size={})",
                    rec.file_offset, rec.length, self.file_size
                )));
            }
            // If payload starts with Zstd frame magic, decompress via `read_blob` instead of raw span.
            if rec.length >= ZSTD_FRAME_MAGIC.len() as u64 {
                let mut head4 = [0u8; 4];
                self.file.read_exact_at(rec.file_offset, &mut head4)?;
                if head4 == ZSTD_FRAME_MAGIC {
                    return Ok(None);
                }
            }
            return Ok(Some(UncompressedBlobSpan {
                file_offset: rec.file_offset,
                length: rec.length,
            }));
        }

        let (cluster_start, cluster_end) = self.cluster_bounds(entry.cluster_number)?;
        let mut info = [0u8; 1];
        self.file.read_exact_at(cluster_start, &mut info)?;
        let comp = info[0] & 0x0F;
        let extended = (info[0] & 0x10) != 0;

        match comp {
            0 | 1 => {
                let data_base = cluster_start + 1;
                let data_len = cluster_end - data_base;
                let off_size: u64 = if extended { 8 } else { 4 };
                if data_len < off_size * 2 {
                    return Err(ZimError::Corrupt("uncompressed cluster too small".into()));
                }
                let first_off = self.read_cluster_offset_file(data_base, extended)?;
                if first_off < off_size * 2 || first_off % off_size != 0 || first_off > data_len {
                    return Err(ZimError::Corrupt(format!(
                        "invalid uncompressed cluster first offset {first_off}"
                    )));
                }
                let blob_count = (first_off / off_size) - 1;
                if (entry.blob_number as u64) >= blob_count {
                    return Err(ZimError::Corrupt(format!(
                        "blob_number {} >= blob_count {blob_count}",
                        entry.blob_number
                    )));
                }
                let idx_pos = data_base + (entry.blob_number as u64) * off_size;
                let blob_start = self.read_cluster_offset_file(idx_pos, extended)?;
                let blob_end = self.read_cluster_offset_file(idx_pos + off_size, extended)?;
                if blob_end < blob_start || blob_end > data_len {
                    return Err(ZimError::Corrupt(format!(
                        "invalid blob range [{blob_start}..{blob_end}] in cluster len {data_len}"
                    )));
                }
                Ok(Some(UncompressedBlobSpan {
                    file_offset: data_base + blob_start,
                    length: blob_end - blob_start,
                }))
            }
            5 => Ok(None),
            other => Err(ZimError::UnsupportedCompression(other)),
        }
    }

    fn read_cluster_offset_file(&self, file_pos: u64, extended: bool) -> ZimResult<u64> {
        if extended {
            self.read_u64_at(file_pos)
        } else {
            Ok(self.read_u32_at(file_pos)? as u64)
        }
    }

    /// Reads the full blob bytes for a resolved entry.
    /// - `comp == 0 | 1` (uncompressed) or raw `NSMSLIC1` slice tile: direct zero-copy `pread`.
    /// - `comp == 5` (Zstd) or Zstd-framed `NSMSLIC1` payload: decompresses into bounded LRU cache (`<= 32 MiB`).
    /// - `comp == 4` (legacy LZMA) or unknown: returns `Err(ZimError::UnsupportedCompression(comp))`.
    pub fn read_blob(&self, entry: &ResolvedEntry) -> ZimResult<Vec<u8>> {
        if let ArchiveBackend::Slice(ref slice) = self.backend {
            if entry.cluster_number == SLICE_SYNTH_CLUSTER {
                return Ok(slice.map_config_bytes.clone());
            }
            if let Some(span) = self.uncompressed_blob_span(entry)? {
                return self.read_raw_range(span.file_offset, span.length as usize);
            }
            let rec = slice
                .entries
                .get(entry.blob_number as usize)
                .ok_or_else(|| {
                    ZimError::Corrupt(format!(
                        "slice blob_number {} out of bounds",
                        entry.blob_number
                    ))
                })?;
            let data_end = rec
                .file_offset
                .checked_add(rec.length)
                .ok_or_else(|| ZimError::Corrupt("slice entry offset overflow".into()))?;
            // Attempt Zstd decompression (cached by entry index); fall back to raw bytes if
            // a non-Zstd payload happened to begin with the 4-byte Zstd magic.
            return match self.load_or_decompress_zstd_cluster(
                entry.blob_number,
                rec.file_offset,
                data_end,
            ) {
                Ok(dec) => Ok((*dec).clone()),
                Err(_) => self.read_raw_range(rec.file_offset, rec.length as usize),
            };
        }

        if let Some(span) = self.uncompressed_blob_span(entry)? {
            return self.read_raw_range(span.file_offset, span.length as usize);
        }

        // Compressed cluster (`comp == 5`, Zstd)
        let (cluster_start, cluster_end) = self.cluster_bounds(entry.cluster_number)?;
        let mut info = [0u8; 1];
        self.file.read_exact_at(cluster_start, &mut info)?;
        let comp = info[0] & 0x0F;
        let extended = (info[0] & 0x10) != 0;
        if comp != 5 {
            return Err(ZimError::UnsupportedCompression(comp));
        }

        let decompressed = self.load_or_decompress_zstd_cluster(
            entry.cluster_number,
            cluster_start + 1,
            cluster_end,
        )?;
        extract_blob_from_cluster_buf(&decompressed, entry.blob_number, extended)
    }

    /// Reads a byte sub-range `[start..=end_inclusive]` of a resolved entry, returning
    /// `(slice_bytes, total_blob_len)`. Uses zero-copy `pread` for uncompressed blobs!
    pub fn read_blob_subrange(
        &self,
        entry: &ResolvedEntry,
        start: u64,
        end_inclusive: Option<u64>,
    ) -> ZimResult<(Vec<u8>, u64)> {
        if let Some(span) = self.uncompressed_blob_span(entry)? {
            let total = span.length;
            if total == 0 {
                return Ok((Vec::new(), 0));
            }
            if start >= total {
                return Err(ZimError::Corrupt(format!(
                    "range start {start} >= blob length {total}"
                )));
            }
            let end = end_inclusive.unwrap_or(total - 1).min(total - 1);
            if end < start {
                return Err(ZimError::Corrupt(format!(
                    "range end {end} < start {start}"
                )));
            }
            let len = (end - start + 1) as usize;
            let bytes = self.read_raw_range(span.file_offset + start, len)?;
            return Ok((bytes, total));
        }

        let full = self.read_blob(entry)?;
        let total = full.len() as u64;
        if total == 0 {
            return Ok((Vec::new(), 0));
        }
        if start >= total {
            return Err(ZimError::Corrupt(format!(
                "range start {start} >= blob length {total}"
            )));
        }
        let end = end_inclusive.unwrap_or(total - 1).min(total - 1);
        if end < start {
            return Err(ZimError::Corrupt(format!(
                "range end {end} < start {start}"
            )));
        }
        Ok((full[start as usize..=end as usize].to_vec(), total))
    }

    fn load_or_decompress_zstd_cluster(
        &self,
        cluster_number: u32,
        data_start: u64,
        data_end: u64,
    ) -> ZimResult<Arc<Vec<u8>>> {
        const MAX_ZSTD_COMPRESSED_CLUSTER_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_ZSTD_DECOMPRESSED_CLUSTER_BYTES: u64 = 128 * 1024 * 1024;

        if let Some(hit) = self.zstd_cache.lock().get(cluster_number) {
            return Ok(hit);
        }
        if data_end < data_start {
            return Err(ZimError::Corrupt(format!(
                "invalid zstd cluster bounds: start {data_start} > end {data_end}"
            )));
        }
        let comp_len_u64 = data_end - data_start;
        if comp_len_u64 > MAX_ZSTD_COMPRESSED_CLUSTER_BYTES {
            return Err(ZimError::Corrupt(format!(
                "zstd cluster compressed size {comp_len_u64} exceeds limit {MAX_ZSTD_COMPRESSED_CLUSTER_BYTES}"
            )));
        }
        let comp_len = comp_len_u64 as usize;
        let compressed = self.read_raw_range(data_start, comp_len)?;
        let mut cursor = io::Cursor::new(compressed.as_slice());
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(&mut cursor)
            .map_err(|e| ZimError::Decompress(e.to_string()))?;
        let mut decompressed = Vec::new();
        io::Read::take(&mut decoder, MAX_ZSTD_DECOMPRESSED_CLUSTER_BYTES + 1)
            .read_to_end(&mut decompressed)
            .map_err(|e| ZimError::Decompress(e.to_string()))?;
        if (decompressed.len() as u64) > MAX_ZSTD_DECOMPRESSED_CLUSTER_BYTES {
            return Err(ZimError::Decompress(format!(
                "zstd cluster exceeded max decompressed size limit ({MAX_ZSTD_DECOMPRESSED_CLUSTER_BYTES} bytes)"
            )));
        }

        let arc = Arc::new(decompressed);
        self.zstd_cache.lock().insert(cluster_number, Arc::clone(&arc));
        Ok(arc)
    }

    /// Reads the `C/map-config.json` entry if present and parses it as JSON.
    pub fn read_map_config_json(&self) -> Option<Value> {
        let (bytes, _) = self.get_content("map-config.json").ok()?;
        serde_json::from_slice::<Value>(&bytes).ok()
    }
}

fn parse_header(buf: &[u8; ZIM_HEADER_BYTES], file_size: u64) -> ZimResult<ZimHeader> {
    if buf[0..4] != ZIM_MAGIC {
        return Err(ZimError::InvalidHeader(format!(
            "bad magic {:02x?}, expected ZIM\\x04",
            &buf[0..4]
        )));
    }
    let major_version = u16::from_le_bytes([buf[4], buf[5]]);
    let minor_version = u16::from_le_bytes([buf[6], buf[7]]);
    if major_version != 6 {
        return Err(ZimError::InvalidHeader(format!(
            "unsupported OpenZIM major version {major_version} (expected 6)"
        )));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[8..24]);
    let entry_count = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let cluster_count = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let url_ptr_pos = u64::from_le_bytes(buf[32..40].try_into().unwrap());
    let title_ptr_pos = u64::from_le_bytes(buf[40..48].try_into().unwrap());
    let cluster_ptr_pos = u64::from_le_bytes(buf[48..56].try_into().unwrap());
    let mime_list_pos = u64::from_le_bytes(buf[56..64].try_into().unwrap());
    let main_page = u32::from_le_bytes([buf[64], buf[65], buf[66], buf[67]]);
    let layout_page = u32::from_le_bytes([buf[68], buf[69], buf[70], buf[71]]);
    let checksum_pos = u64::from_le_bytes(buf[72..80].try_into().unwrap());

    if mime_list_pos < ZIM_HEADER_BYTES as u64 || mime_list_pos >= file_size {
        return Err(ZimError::InvalidHeader(format!(
            "mime_list_pos {mime_list_pos} out of bounds"
        )));
    }
    if entry_count > 0
        && url_ptr_pos.saturating_add((entry_count as u64) * 8) > file_size
    {
        return Err(ZimError::InvalidHeader(
            "url_ptr_pos table exceeds file size".into(),
        ));
    }
    if cluster_count > 0
        && cluster_ptr_pos.saturating_add((cluster_count as u64) * 8) > file_size
    {
        return Err(ZimError::InvalidHeader(
            "cluster_ptr_pos table exceeds file size".into(),
        ));
    }

    Ok(ZimHeader {
        major_version,
        minor_version,
        uuid,
        entry_count,
        cluster_count,
        url_ptr_pos,
        title_ptr_pos,
        cluster_ptr_pos,
        mime_list_pos,
        main_page,
        layout_page,
        checksum_pos,
    })
}

fn parse_mime_list(raf: &RandomAccessFile, pos: u64, file_size: u64) -> ZimResult<Vec<String>> {
    let max_read = (file_size - pos).min(MAX_MIME_LIST_BYTES as u64) as usize;
    let mut buf = vec![0u8; max_read];
    raf.read_exact_at(pos, &mut buf)?;

    let mut mimes = Vec::new();
    let mut cursor = 0usize;
    while cursor < buf.len() {
        if buf[cursor] == 0 {
            break;
        }
        let rel_end = buf[cursor..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| ZimError::Corrupt("unterminated MIME type string".into()))?;
        let s = String::from_utf8_lossy(&buf[cursor..cursor + rel_end]).to_string();
        mimes.push(s);
        cursor += rel_end + 1;
    }
    Ok(mimes)
}

fn parse_dir_entry(buf: &[u8]) -> ZimResult<DirEntry> {
    let mimetype = u16::from_le_bytes([buf[0], buf[1]]);
    let _param_len = buf[2];
    let namespace = buf[3];
    // bytes 4..8 are revision

    let (kind, str_start) = match mimetype {
        0xFFFF => {
            if buf.len() < 12 {
                return Err(ZimError::Corrupt("truncated redirect entry".into()));
            }
            let redirect_index = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
            (DirEntryKind::Redirect { redirect_index }, 12usize)
        }
        0xFFFE | 0xFFFD => (DirEntryKind::Special, 8usize),
        idx => {
            if buf.len() < 16 {
                return Err(ZimError::Corrupt("truncated content entry".into()));
            }
            let cluster_number = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
            let blob_number = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
            (
                DirEntryKind::Content {
                    mimetype_idx: idx,
                    cluster_number,
                    blob_number,
                },
                16usize,
            )
        }
    };

    let url_end = buf[str_start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ZimError::Corrupt("unterminated directory URL".into()))?;
    let url = String::from_utf8_lossy(&buf[str_start..str_start + url_end]).to_string();

    let title_start = str_start + url_end + 1;
    let title = if title_start < buf.len() {
        let title_end = buf[title_start..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(buf.len() - title_start);
        String::from_utf8_lossy(&buf[title_start..title_start + title_end]).to_string()
    } else {
        String::new()
    };

    Ok(DirEntry {
        namespace,
        url,
        title,
        kind,
    })
}

fn extract_blob_from_cluster_buf(
    buf: &[u8],
    blob_number: u32,
    extended: bool,
) -> ZimResult<Vec<u8>> {
    let off_size = if extended { 8usize } else { 4usize };
    if buf.len() < off_size * 2 {
        return Err(ZimError::Corrupt("decompressed cluster too small".into()));
    }
    let read_off = |pos: usize| -> ZimResult<usize> {
        if pos + off_size > buf.len() {
            return Err(ZimError::Corrupt("cluster offset table out of bounds".into()));
        }
        if extended {
            Ok(u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap()) as usize)
        } else {
            Ok(u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize)
        }
    };
    let first_off = read_off(0)?;
    if first_off < off_size * 2 || first_off % off_size != 0 || first_off > buf.len() {
        return Err(ZimError::Corrupt(format!(
            "invalid decompressed cluster first_off {first_off}"
        )));
    }
    let blob_count = (first_off / off_size) - 1;
    if (blob_number as usize) >= blob_count {
        return Err(ZimError::Corrupt(format!(
            "blob_number {blob_number} >= blob_count {blob_count}"
        )));
    }
    let start = read_off((blob_number as usize) * off_size)?;
    let end = read_off(((blob_number as usize) + 1) * off_size)?;
    if end < start || end > buf.len() {
        return Err(ZimError::Corrupt(format!(
            "invalid decompressed blob slice [{start}..{end}] in cluster len {}",
            buf.len()
        )));
    }
    Ok(buf[start..end].to_vec())
}

impl SliceArchiveData {
    fn resolve_content_path(&self, raw_path: &str) -> ZimResult<ResolvedEntry> {
        if raw_path.contains("..") || raw_path.contains('\\') || raw_path.contains('\0') {
            return Err(ZimError::NotFound(raw_path.to_string()));
        }
        let clean = raw_path
            .trim_start_matches('/')
            .strip_prefix("C/")
            .unwrap_or_else(|| raw_path.trim_start_matches('/'));

        if clean == "map-config.json" {
            return Ok(ResolvedEntry {
                namespace: b'C',
                url: "map-config.json".to_string(),
                mimetype: "application/json; charset=utf-8".to_string(),
                cluster_number: SLICE_SYNTH_CLUSTER,
                blob_number: 0,
                redirect_hops: 0,
            });
        }

        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        let entry_idx = match parts.as_slice() {
            // tiles/<tier>/<z>/<x>/<y>.<ext>
            ["tiles", tier, z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                self.lookup_tier_with_aliases(tier, &zxy)
            }
            // tiles/<z>/<x>/<y>.<ext>
            ["tiles", z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                let lower = y_raw.to_ascii_lowercase();
                if lower.ends_with(".pbf") || lower.ends_with(".mvt") {
                    self.lookup_tiers(&["marine-enc", "streets", "imagery", "basemap"], &zxy)
                } else {
                    self.lookup_tiers(&["imagery", "basemap", "marine-enc"], &zxy)
                }
            }
            // terrain-s102/<z>/<x>/<y>.<ext>
            ["terrain-s102", z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                self.lookup_tiers(&["terrain-s102", "marine-s102"], &zxy)
            }
            // terrain/<z>/<x>/<y>.<ext>
            ["terrain", z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                self.lookup_tiers(&["terrain", "marine-bathy", "terrain-base"], &zxy)
            }
            // land-tiles/<z>/<x>/<y>.<ext>
            ["land-tiles", z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                self.lookup_tiers(&["land-tiles"], &zxy)
            }
            // <tier>/<z>/<x>/<y>.<ext>
            [tier, z, x, y_raw] => {
                let zxy = parse_zxy_key(z, x, y_raw)?;
                self.lookup_tier_with_aliases(tier, &zxy)
            }
            _ => None,
        };

        let Some(blob_idx) = entry_idx else {
            return Err(ZimError::NotFound(clean.to_string()));
        };

        Ok(ResolvedEntry {
            namespace: b'C',
            url: clean.to_string(),
            mimetype: guess_slice_mime_type(clean).to_string(),
            cluster_number: SLICE_TILE_CLUSTER,
            blob_number: blob_idx,
            redirect_hops: 0,
        })
    }

    fn lookup_tiers(&self, candidates: &[&str], zxy: &str) -> Option<u32> {
        for tier in candidates {
            if let Some(idx) = self.tiers.get(*tier).and_then(|m| m.get(zxy)).copied() {
                return Some(idx);
            }
        }
        None
    }

    fn lookup_tier_with_aliases(&self, tier: &str, zxy: &str) -> Option<u32> {
        if let Some(idx) = self.tiers.get(tier).and_then(|m| m.get(zxy)).copied() {
            return Some(idx);
        }
        match tier {
            "terrain-uhd" => self.lookup_tiers(&["terrain-lidar"], zxy),
            "terrain-lidar" => self.lookup_tiers(&["terrain-uhd"], zxy),
            "streets" => self.lookup_tiers(&["streetzim"], zxy),
            "streetzim" => self.lookup_tiers(&["streets"], zxy),
            "marine-s102" | "marine-s102-uhd" => self.lookup_tiers(&["terrain-s102", "marine-s102"], zxy),
            "terrain-s102" => self.lookup_tiers(&["marine-s102", "marine-s102-uhd"], zxy),
            "marine-bathy" => self.lookup_tiers(&["terrain"], zxy),
            "terrain" => self.lookup_tiers(&["marine-bathy"], zxy),
            _ => None,
        }
    }
}

fn openzim_tile_path_aliases(clean: &str) -> Vec<String> {
    let mut alts = Vec::new();
    if let Some(rest) = clean.strip_prefix("tiles/terrain-uhd/") {
        alts.push(format!("tiles/terrain-lidar/{rest}"));
        return alts;
    }
    if let Some(rest) = clean.strip_prefix("tiles/terrain-lidar/") {
        alts.push(format!("tiles/terrain-uhd/{rest}"));
        return alts;
    }
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        ["tiles", "streets", z, x, y_raw] => {
            let lower = y_raw.to_ascii_lowercase();
            if lower.ends_with(".pbf") {
                let stem = &y_raw[..y_raw.len() - 4];
                alts.push(format!("tiles/{z}/{x}/{y_raw}"));
                alts.push(format!("tiles/{z}/{x}/{stem}.mvt"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.mvt"));
                // Rescue legacy slices written before infer_tile_path_and_mime detected MVT .pbf
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.webp"));
            } else if lower.ends_with(".mvt") {
                let stem = &y_raw[..y_raw.len() - 4];
                alts.push(format!("tiles/{z}/{x}/{y_raw}"));
                alts.push(format!("tiles/{z}/{x}/{stem}.pbf"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.pbf"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.webp"));
            }
        }
        ["tiles", z, x, y_raw] if z.parse::<u32>().is_ok() => {
            let lower = y_raw.to_ascii_lowercase();
            if lower.ends_with(".pbf") {
                let stem = &y_raw[..y_raw.len() - 4];
                alts.push(format!("tiles/streets/{z}/{x}/{y_raw}"));
                alts.push(format!("tiles/{z}/{x}/{stem}.mvt"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.mvt"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.webp"));
            } else if lower.ends_with(".mvt") {
                let stem = &y_raw[..y_raw.len() - 4];
                alts.push(format!("tiles/streets/{z}/{x}/{y_raw}"));
                alts.push(format!("tiles/{z}/{x}/{stem}.pbf"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.pbf"));
                alts.push(format!("tiles/streets/{z}/{x}/{stem}.webp"));
            }
        }
        _ => {}
    }
    alts
}

fn parse_zxy_key(z: &str, x: &str, y_raw: &str) -> ZimResult<String> {
    let y = y_raw.split('.').next().unwrap_or(y_raw);
    if z.parse::<u32>().is_err() || x.parse::<u32>().is_err() || y.parse::<u32>().is_err() {
        return Err(ZimError::NotFound(format!("{z}/{x}/{y_raw}")));
    }
    Ok(format!("{z}/{x}/{y}"))
}

fn guess_slice_mime_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".json") || lower.ends_with(".geojson") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".avif") {
        "image/avif"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".pbf") || lower.ends_with(".mvt") {
        "application/x-protobuf"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

fn parse_nsmslic1_idx(raw_idx: &[u8], file_size: u64) -> ZimResult<SliceArchiveData> {
    if (raw_idx.len() as u64) > MAX_SLICE_IDX_BYTES {
        return Err(ZimError::InvalidHeader(format!(
            "NSMSLIC1 .zim.idx size {} exceeds limit {MAX_SLICE_IDX_BYTES}",
            raw_idx.len()
        )));
    }
    let val: Value = serde_json::from_slice(raw_idx)
        .map_err(|e| ZimError::InvalidHeader(format!("invalid NSMSLIC1 .zim.idx JSON: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| ZimError::InvalidHeader("NSMSLIC1 .zim.idx root must be a JSON object".into()))?;

    let str_field = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(s) = obj.get(*k).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    };

    let title = str_field(&["title"]);
    let region = str_field(&["region"]);
    let layer_kind = str_field(&["layer_type", "layerType", "layer_kind", "layerKind"]);
    let coverage_url = str_field(&["coverage_url", "coverageUrl"]);
    let zim_filename = str_field(&["zim_filename", "zimFilename"]);
    let tile_count = obj
        .get("tile_count")
        .or_else(|| obj.get("tileCount"))
        .and_then(Value::as_u64);

    let bounds = obj.get("bounds").and_then(Value::as_array).and_then(|arr| {
        if arr.len() != 4 {
            return None;
        }
        Some([
            arr[0].as_f64()?,
            arr[1].as_f64()?,
            arr[2].as_f64()?,
            arr[3].as_f64()?,
        ])
    });

    let uhd_coverage_boxes = obj
        .get("uhd_coverage_boxes")
        .or_else(|| obj.get("uhdCoverageBoxes"))
        .or_else(|| obj.get("coverage_boxes"))
        .or_else(|| obj.get("coverageBoxes"))
        .cloned();

    let tiers_obj = obj
        .get("tiers")
        .and_then(Value::as_object)
        .ok_or_else(|| ZimError::InvalidHeader("NSMSLIC1 .zim.idx missing 'tiers' object".into()))?;

    let mut tiers: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let mut entries: Vec<SliceEntryRecord> = Vec::new();
    let mut tier_zooms = serde_json::Map::new();
    let mut tier_set: HashSet<String> = HashSet::new();

    for (tier_name, tiles_val) in tiers_obj {
        if tier_name.is_empty()
            || tier_name.contains("..")
            || tier_name.contains('/')
            || tier_name.contains('\\')
            || tier_name.contains('\0')
        {
            return Err(ZimError::Corrupt(format!(
                "invalid tier name '{tier_name}' in NSMSLIC1 .zim.idx"
            )));
        }
        let tiles_obj = tiles_val.as_object().ok_or_else(|| {
            ZimError::InvalidHeader(format!(
                "NSMSLIC1 .zim.idx tier '{tier_name}' must be a JSON object"
            ))
        })?;
        let mut mapped: HashMap<String, u32> = HashMap::with_capacity(tiles_obj.len());
        let mut min_z = u64::MAX;
        let mut max_z = 0u64;

        for (zxy, span_val) in tiles_obj {
            if zxy.contains("..") || zxy.contains('\\') || zxy.contains('\0') {
                return Err(ZimError::Corrupt(format!(
                    "invalid tile key '{zxy}' in NSMSLIC1 .zim.idx"
                )));
            }
            let arr = span_val.as_array().ok_or_else(|| {
                ZimError::Corrupt(format!(
                    "NSMSLIC1 tile '{tier_name}/{zxy}' value must be [offset, length]"
                ))
            })?;
            if arr.len() != 2 {
                return Err(ZimError::Corrupt(format!(
                    "NSMSLIC1 tile '{tier_name}/{zxy}' span must have 2 elements"
                )));
            }
            let offset = arr[0].as_u64().ok_or_else(|| {
                ZimError::Corrupt(format!("NSMSLIC1 tile '{tier_name}/{zxy}' invalid offset"))
            })?;
            let length = arr[1].as_u64().ok_or_else(|| {
                ZimError::Corrupt(format!("NSMSLIC1 tile '{tier_name}/{zxy}' invalid length"))
            })?;
            let end = offset.checked_add(length).ok_or_else(|| {
                ZimError::Corrupt(format!("NSMSLIC1 tile '{tier_name}/{zxy}' offset overflow"))
            })?;
            if offset < NSMSLIC1_MAGIC.len() as u64 || length == 0 || end > file_size {
                return Err(ZimError::Corrupt(format!(
                    "NSMSLIC1 tile '{tier_name}/{zxy}' span [{offset}..{end}] outside valid payload [8..{file_size}]"
                )));
            }
            let idx = u32::try_from(entries.len()).map_err(|_| {
                ZimError::Corrupt("NSMSLIC1 tile count exceeds u32::MAX".into())
            })?;
            entries.push(SliceEntryRecord {
                file_offset: offset,
                length,
            });
            mapped.insert(zxy.clone(), idx);

            if let Some(z_val) = zxy.split('/').next().and_then(|s| s.parse::<u64>().ok()) {
                min_z = min_z.min(z_val);
                max_z = max_z.max(z_val);
            }
        }

        if !mapped.is_empty() {
            tier_set.insert(tier_name.clone());
            if min_z <= max_z {
                tier_zooms.insert(tier_name.clone(), serde_json::json!([min_z, max_z]));
                if tier_name == "terrain-s102" {
                    tier_set.insert("marine-s102".to_string());
                    tier_zooms
                        .entry("marine-s102".to_string())
                        .or_insert_with(|| serde_json::json!([min_z, max_z]));
                } else if tier_name == "terrain"
                    && (layer_kind
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains("marine"))
                        .unwrap_or(false)
                        || zim_filename
                            .as_deref()
                            .map(|s| s.to_ascii_lowercase().contains("marine"))
                            .unwrap_or(false))
                {
                    tier_set.insert("marine-bathy".to_string());
                    tier_zooms
                        .entry("marine-bathy".to_string())
                        .or_insert_with(|| serde_json::json!([min_z, max_z]));
                }
            }
        }
        tiers.insert(tier_name.clone(), mapped);
    }

    // Auto-infer `terrain-uhd` on z16-z17-only NSMSLIC1 slices (and always emit BOTH
    // `terrain-uhd` and `terrain-lidar` tiers + full map-config metadata so MapLibre and
    // Desktop/Mobile viewers recognize UHD LiDAR slices identically to full ZIM\x04 UHD packs).
    let lidar_zoom_pair = tier_zooms
        .get("terrain-lidar")
        .or_else(|| tier_zooms.get("terrain-uhd"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            if arr.len() == 2 {
                Some((arr[0].as_u64()?, arr[1].as_u64()?))
            } else {
                None
            }
        });
    let explicit_lk_lc = layer_kind.as_deref().map(|s| s.to_ascii_lowercase());
    let has_base_tier = tier_set.contains("terrain-base");
    let is_uhd_slice = matches!(
        explicit_lk_lc.as_deref(),
        Some("terrain-uhd") | Some("terrain_uhd")
    ) || (!has_base_tier && lidar_zoom_pair.map(|(z0, _)| z0 >= 16).unwrap_or(false));
    let is_streets_slice = !is_uhd_slice
        && (matches!(explicit_lk_lc.as_deref(), Some("streets") | Some("streetzim"))
            || ((tier_set.contains("streets") || tier_set.contains("streetzim"))
                && !has_base_tier
                && lidar_zoom_pair.is_none())
            || zim_filename
                .as_deref()
                .map(|s| {
                    let mut l = s.to_ascii_lowercase();
                    while let Some(rest) = l.strip_prefix("slice_") {
                        l = rest.to_string();
                    }
                    l.starts_with("streetzim")
                        || l.starts_with("osm-")
                        || l.starts_with("nosignal_streets")
                })
                .unwrap_or(false));

    let effective_layer_kind = if is_uhd_slice {
        Some("terrain-uhd".to_string())
    } else if is_streets_slice {
        Some("streets".to_string())
    } else {
        layer_kind
    };

    if is_uhd_slice {
        let (z0, z1) = lidar_zoom_pair.unwrap_or((16, 17));
        tier_set.insert("terrain-uhd".to_string());
        tier_set.insert("terrain-lidar".to_string());
        tier_zooms
            .entry("terrain-uhd".to_string())
            .or_insert_with(|| serde_json::json!([z0, z1]));
        tier_zooms
            .entry("terrain-lidar".to_string())
            .or_insert_with(|| serde_json::json!([z0, z1]));
    } else if is_streets_slice {
        tier_set.insert("streets".to_string());
        if let Some(sz) = tier_zooms.get("streetzim").cloned() {
            tier_zooms.entry("streets".to_string()).or_insert(sz);
        }
    }

    let mut sorted_tiers: Vec<String> = tier_set.into_iter().collect();
    sorted_tiers.sort();

    let mut overall_min_z = u64::MAX;
    let mut overall_max_z = 0u64;
    for val in tier_zooms.values() {
        if let Some(arr) = val.as_array() {
            if arr.len() == 2 {
                if let (Some(a), Some(b)) = (arr[0].as_u64(), arr[1].as_u64()) {
                    overall_min_z = overall_min_z.min(a);
                    overall_max_z = overall_max_z.max(b);
                }
            }
        }
    }

    let effective_tile_count = tile_count.unwrap_or(entries.len() as u64);
    let mut cfg_map = serde_json::Map::new();
    cfg_map.insert(
        "schema".to_string(),
        Value::String("nosignalmaps.slice-config.v1".to_string()),
    );
    if let Some(ref t) = title {
        cfg_map.insert("title".to_string(), Value::String(t.clone()));
    }
    if let Some(ref r) = region {
        cfg_map.insert("region".to_string(), Value::String(r.clone()));
    }
    if let Some(b) = bounds {
        cfg_map.insert("bounds".to_string(), serde_json::json!(b));
    }
    cfg_map.insert("tileCount".to_string(), serde_json::json!(effective_tile_count));
    if !sorted_tiers.is_empty() {
        cfg_map.insert("tiers".to_string(), serde_json::json!(sorted_tiers));
    }
    if overall_min_z <= overall_max_z {
        cfg_map.insert("minZoom".to_string(), serde_json::json!(overall_min_z));
        cfg_map.insert("maxZoom".to_string(), serde_json::json!(overall_max_z));
    }
    if is_uhd_slice {
        let (z0, z1) = lidar_zoom_pair.unwrap_or((16, 17));
        cfg_map.insert("layerType".to_string(), Value::String("terrain-uhd".to_string()));
        cfg_map.insert("hasLidar".to_string(), Value::Bool(true));
        cfg_map.insert("lidarMinZoom".to_string(), serde_json::json!(z0));
        cfg_map.insert("lidarMaxZoom".to_string(), serde_json::json!(z1));
        cfg_map.insert("uhdLidarMaxZoom".to_string(), serde_json::json!(z1));
        cfg_map.insert(
            "tilePathTemplate".to_string(),
            Value::String("tiles/terrain-lidar/{z}/{x}/{y}.webp".to_string()),
        );
        cfg_map.insert(
            "sources".to_string(),
            serde_json::json!({ "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp" }),
        );
    } else if is_streets_slice {
        cfg_map.insert("project".to_string(), Value::String("streetzim".to_string()));
        cfg_map.insert("layerType".to_string(), Value::String("streets".to_string()));
        cfg_map.insert(
            "tilePathTemplate".to_string(),
            Value::String("tiles/{z}/{x}/{y}.pbf".to_string()),
        );
        cfg_map.insert(
            "sources".to_string(),
            serde_json::json!({ "streets": "tiles/{z}/{x}/{y}.pbf" }),
        );
    }
    if !tier_zooms.is_empty() {
        cfg_map.insert("tierZooms".to_string(), Value::Object(tier_zooms));
    }
    if let Some(ref lk) = effective_layer_kind {
        cfg_map.insert("layerKind".to_string(), Value::String(lk.clone()));
    }
    if let Some(ref cu) = coverage_url {
        cfg_map.insert("coverageUrl".to_string(), Value::String(cu.clone()));
    }
    if let Some(ref boxes) = uhd_coverage_boxes {
        cfg_map.insert("uhdCoverageBoxes".to_string(), boxes.clone());
    }
    let map_config_bytes = serde_json::to_vec(&Value::Object(cfg_map)).unwrap_or_default();

    Ok(SliceArchiveData {
        tiers,
        entries,
        map_config_bytes,
        title,
        region,
    })
}

// ---------------------------------------------------------------------------
// Archive Metadata Discovery & Registry (Path + SAF RawFd + Base/Addendum)
// ---------------------------------------------------------------------------

/// Complete metadata summary for a mounted ZIM archive, matching `/api/catalog.json`
/// and UniFFI `ArchiveSummaryFfi`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopbackArchiveSummary {
    pub archive_id: String,
    pub filename: String,
    pub title: String,
    pub region: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tile_count: Option<u64>,
    pub has_spatial_index: bool,
    #[serde(default)]
    pub tiers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_zooms: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uhd_coverage_boxes: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlays_base_packs: Option<Vec<String>>,
    pub is_ui_pack: bool,
    pub is_private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addendum_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addendum_seq: Option<u64>,
    pub storage_origin: String,
}

fn file_len_and_mtime_ns(path: &Path) -> (u64, u128) {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (meta.len(), mtime_ns)
        }
        Err(_) => (0, 0),
    }
}

#[derive(Debug)]
pub struct RegisteredZim {
    pub archive: Arc<ZimArchive>,
    pub summary: LoopbackArchiveSummary,
    pub path: Option<PathBuf>,
    pub idx_path: Option<PathBuf>,
    pub file_len: u64,
    pub modified_unix_ns: u128,
}

impl RegisteredZim {
    /// Returns `true` if this disk-backed `.zim` changed size or mtime since it was opened.
    pub fn is_stale_on_disk(&self) -> bool {
        let Some(ref p) = self.path else {
            return false;
        };
        let (len, mtime_ns) = file_len_and_mtime_ns(p);
        len != self.file_len || mtime_ns != self.modified_unix_ns
    }
}

/// Thread-safe registry of mounted `.zim` archives supporting filesystem paths,
/// Android SAF `RawFd` handles, Base + Addendum resolution, and private track isolation.
#[derive(Debug, Default)]
pub struct ZimRegistry {
    archives: RwLock<HashMap<String, Arc<RegisteredZim>>>,
}

impl ZimRegistry {
    pub fn new() -> Self {
        Self {
            archives: RwLock::new(HashMap::new()),
        }
    }

    /// Registers a `.zim` archive by filesystem path and optional companion `.zim.idx` path.
    pub fn register_path(
        &self,
        path: impl AsRef<Path>,
        idx_path: Option<&Path>,
        storage_origin: impl Into<String>,
    ) -> ZimResult<LoopbackArchiveSummary> {
        self.register_path_with_id(None, path, idx_path, storage_origin)
    }

    /// Registers a `.zim` archive by filesystem path with an optional caller-specified
    /// `archive_id` override (when `Some` and non-empty). Falls back to deriving `archive_id`
    /// from the filename when `None` or empty.
    pub fn register_path_with_id(
        &self,
        archive_id_override: Option<&str>,
        path: impl AsRef<Path>,
        idx_path: Option<&Path>,
        storage_origin: impl Into<String>,
    ) -> ZimResult<LoopbackArchiveSummary> {
        let custom_id = match archive_id_override.map(str::trim) {
            Some("") | None => None,
            Some(id) => {
                if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
                    return Err(ZimError::InvalidHeader(format!(
                        "invalid archive_id '{id}': path separators and traversal are forbidden"
                    )));
                }
                Some(id.to_string())
            }
        };

        let path_buf = path.as_ref().to_path_buf();
        let filename = path_buf
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive.zim")
            .to_string();

        // Auto-detect companion `<path>.idx` before opening so `NSMSLIC1` slices can resolve it.
        let resolved_idx_path = match idx_path {
            Some(p) if p.is_file() => Some(p.to_path_buf()),
            _ => {
                let candidate = PathBuf::from(format!("{}.idx", path_buf.display()));
                if candidate.is_file() {
                    Some(candidate)
                } else {
                    None
                }
            }
        };
        let archive = Arc::new(ZimArchive::open_with_idx(
            &path_buf,
            resolved_idx_path.as_deref(),
            DEFAULT_ZSTD_CACHE_BUDGET_BYTES,
        )?);
        let idx_meta = resolved_idx_path
            .as_deref()
            .and_then(read_idx_header_from_path);
        let idx_tier_zooms = if !archive.is_slice_archive() {
            resolved_idx_path
                .as_deref()
                .and_then(read_small_idx_tier_zooms)
        } else {
            None
        };

        let is_private = is_private_track_path(&path_buf);
        let mut summary = build_archive_summary(
            &archive,
            &filename,
            idx_meta.as_ref(),
            idx_tier_zooms.as_ref(),
            resolved_idx_path.is_some(),
            is_private,
            storage_origin.into(),
        );
        if let Some(id) = custom_id {
            summary.archive_id = id;
        }
        let (file_len, modified_unix_ns) = file_len_and_mtime_ns(&path_buf);
        let reg = Arc::new(RegisteredZim {
            archive,
            summary: summary.clone(),
            path: Some(path_buf),
            idx_path: resolved_idx_path,
            file_len,
            modified_unix_ns,
        });
        self.archives
            .write()
            .insert(summary.archive_id.clone(), reg);
        Ok(summary)
    }

    /// Registers a `.zim` archive by taking ownership of a POSIX `RawFd` (e.g. Android SAF
    /// `ParcelFileDescriptor.detachFd()`) and optional companion `.zim.idx` `RawFd`.
    ///
    /// # Safety
    /// Caller must transfer exclusive ownership of valid, open, non-negative POSIX file
    /// descriptors `fd` (and `idx_fd` if `Some`) that will not be closed elsewhere.
    #[cfg(unix)]
    pub unsafe fn register_fd(
        &self,
        fd: std::os::unix::io::RawFd,
        filename: String,
        idx_fd: Option<std::os::unix::io::RawFd>,
        storage_origin: impl Into<String>,
    ) -> ZimResult<LoopbackArchiveSummary> {
        use std::os::unix::io::FromRawFd;

        let has_idx = idx_fd.is_some();
        let idx_raw_bytes: Option<Vec<u8>> = idx_fd.and_then(|ifd| {
            let mut idx_file = File::from_raw_fd(ifd);
            let mut buf = Vec::new();
            let _ = io::Read::take(&mut idx_file, MAX_SLICE_IDX_BYTES + 1).read_to_end(&mut buf);
            if (buf.len() as u64) <= MAX_SLICE_IDX_BYTES {
                Some(buf)
            } else {
                None
            }
        });
        let idx_meta = idx_raw_bytes.as_deref().and_then(|bytes| {
            let prefix_len = bytes.len().min(IDX_HEADER_READ_BYTES);
            parse_idx_header_from_bytes(&bytes[..prefix_len]).or_else(|| {
                if (bytes.len() as u64) <= IDX_FALLBACK_MAX_BYTES {
                    parse_idx_header_from_bytes(bytes)
                } else {
                    None
                }
            })
        });
        let zim_file = File::from_raw_fd(fd);
        let archive = Arc::new(ZimArchive::from_file_with_idx_bytes(
            zim_file,
            idx_raw_bytes.as_deref(),
            DEFAULT_ZSTD_CACHE_BUDGET_BYTES,
        )?);
        let is_private = is_private_track_path(Path::new(&filename));
        let idx_tier_zooms = if !archive.is_slice_archive() {
            idx_raw_bytes
                .as_deref()
                .and_then(parse_small_idx_tier_zooms_bytes)
        } else {
            None
        };
        let summary = build_archive_summary(
            &archive,
            &filename,
            idx_meta.as_ref(),
            idx_tier_zooms.as_ref(),
            has_idx,
            is_private,
            storage_origin.into(),
        );
        let reg = Arc::new(RegisteredZim {
            archive,
            summary: summary.clone(),
            path: None,
            idx_path: None,
            file_len: summary.size_bytes,
            modified_unix_ns: 0,
        });
        self.archives
            .write()
            .insert(summary.archive_id.clone(), reg);
        Ok(summary)
    }

    /// Unregisters an archive by `archive_id`, dropping its `ZimArchive` and closing any `RawFd`.
    pub fn unregister(&self, archive_id: &str) -> bool {
        self.archives.write().remove(archive_id).is_some()
    }

    pub fn count(&self) -> usize {
        self.archives.read().len()
    }

    pub fn get(&self, archive_id: &str) -> Option<Arc<RegisteredZim>> {
        self.archives.read().get(archive_id).cloned()
    }

    /// Re-opens and atomically replaces a disk-backed `.zim` entry if its `(len, mtime)` changed
    /// on disk (e.g. after an additive PACE slice overwrite). Returns `true` if reloaded.
    pub fn reload_if_changed(&self, archive_id: &str) -> bool {
        let Some(reg) = self.get(archive_id) else {
            return false;
        };
        if !reg.is_stale_on_disk() {
            return false;
        }
        let Some(ref path) = reg.path else {
            return false;
        };
        if !path.is_file() {
            return false;
        }
        self.register_path_with_id(
            Some(archive_id),
            path,
            reg.idx_path.as_deref(),
            reg.summary.storage_origin.clone(),
        )
        .is_ok()
    }

    /// Reloads all disk-backed registered `.zim` entries whose `(len, mtime)` changed on disk.
    pub fn reload_all_changed(&self) -> usize {
        let stale: Vec<(String, PathBuf, Option<PathBuf>, String)> = self
            .archives
            .read()
            .iter()
            .filter_map(|(id, reg)| {
                if reg.is_stale_on_disk() {
                    reg.path.as_ref().filter(|p| p.is_file()).map(|p| {
                        (
                            id.clone(),
                            p.clone(),
                            reg.idx_path.clone(),
                            reg.summary.storage_origin.clone(),
                        )
                    })
                } else {
                    None
                }
            })
            .collect();
        let mut reloaded = 0usize;
        for (id, path, idx_path, origin) in stale {
            if self
                .register_path_with_id(Some(&id), &path, idx_path.as_deref(), origin)
                .is_ok()
            {
                reloaded += 1;
            }
        }
        reloaded
    }

    pub fn get_by_filename(&self, filename: &str) -> Option<Arc<RegisteredZim>> {
        self.archives
            .read()
            .values()
            .find(|r| r.summary.filename == filename)
            .cloned()
    }

    /// Lists summaries sorted by filename. When `include_private` is `false`, `personal_tracks*`
    /// archives are excluded.
    pub fn list_summaries(&self, include_private: bool) -> Vec<LoopbackArchiveSummary> {
        let mut out: Vec<LoopbackArchiveSummary> = self
            .archives
            .read()
            .values()
            .filter(|r| include_private || !r.summary.is_private)
            .map(|r| r.summary.clone())
            .collect();
        out.sort_by(|a, b| a.filename.cmp(&b.filename));
        out
    }

    /// Resolves `(archive, resolved_entry)` for `archive_id` and `entry_path`, applying
    /// Base + Addendum precedence: registered addenda with `addendum_of == Some(archive_id)`
    /// are consulted from highest `addendum_seq` downward before falling through to the base.
    pub fn resolve_content_with_addenda(
        &self,
        archive_id: &str,
        entry_path: &str,
    ) -> ZimResult<(Arc<RegisteredZim>, ResolvedEntry)> {
        let (base_opt, mut addenda) = {
            let guard = self.archives.read();
            let base = guard.get(archive_id).cloned();
            let mut adds: Vec<Arc<RegisteredZim>> = guard
                .values()
                .filter(|r| r.summary.addendum_of.as_deref() == Some(archive_id))
                .cloned()
                .collect();
            adds.sort_by(|a, b| {
                b.summary
                    .addendum_seq
                    .unwrap_or(0)
                    .cmp(&a.summary.addendum_seq.unwrap_or(0))
            });
            (base, adds)
        };

        let base = base_opt.ok_or_else(|| ZimError::ArchiveNotFound(archive_id.to_string()))?;

        for add in addenda.drain(..) {
            if let Ok(resolved) = add.archive.resolve_content_entry(entry_path) {
                return Ok((add, resolved));
            }
        }

        let resolved = base.archive.resolve_content_entry(entry_path)?;
        Ok((base, resolved))
    }
}

fn read_idx_header_from_path(path: &Path) -> Option<IdxHeaderMetadata> {
    let mut f = File::open(path).ok()?;
    read_idx_header_from_file(&mut f)
}

fn read_idx_header_from_file(file: &mut File) -> Option<IdxHeaderMetadata> {
    let file_len = file.metadata().ok().map(|m| m.len()).unwrap_or(0);
    let read_cap = if file_len > 0 && file_len <= IDX_FALLBACK_MAX_BYTES {
        file_len.min(IDX_HEADER_READ_BYTES as u64) as usize
    } else {
        IDX_HEADER_READ_BYTES
    };
    let mut head = vec![0u8; read_cap];
    let n = file.read(&mut head).ok()?;
    head.truncate(n);
    if let Some(meta) = parse_idx_header_from_bytes(&head) {
        return Some(meta);
    }
    if file_len > 0 && file_len <= IDX_FALLBACK_MAX_BYTES && (n as u64) < file_len {
        let mut rest = Vec::new();
        let _ = file.read_to_end(&mut rest);
        head.extend_from_slice(&rest);
        return parse_idx_header_from_bytes(&head);
    }
    None
}

fn archive_id_from_filename(filename: &str) -> String {
    let base = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    base.strip_suffix(".zim")
        .or_else(|| base.strip_suffix(".ZIM"))
        .unwrap_or(base)
        .to_string()
}

/// Opens a `.zim` archive transiently (minimal cache budget, immediately closed on return),
/// parses its OpenZIM header / `map-config.json` / companion `.zim.idx` header prefix, and
/// returns the complete [`LoopbackArchiveSummary`] (with synthesized `tiers` & `tier_zooms`)
/// plus optional [`IdxHeaderMetadata`] and companion `.idx` byte length.
pub fn inspect_zim_summary(
    path: &Path,
) -> ZimResult<(LoopbackArchiveSummary, Option<IdxHeaderMetadata>, Option<u64>)> {
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.zim")
        .to_string();
    let archive = ZimArchive::open_with_cache_budget(path, 512 * 1024)?;
    let idx_candidate = PathBuf::from(format!("{}.idx", path.display()));
    let (idx_meta, idx_bytes, idx_tier_zooms) = if idx_candidate.is_file() {
        let sz = std::fs::metadata(&idx_candidate).ok().map(|m| m.len());
        let tz = if !archive.is_slice_archive() {
            read_small_idx_tier_zooms(&idx_candidate)
        } else {
            None
        };
        (read_idx_header_from_path(&idx_candidate), sz, tz)
    } else {
        (None, None, None)
    };
    let is_private = is_private_track_path(path);
    let summary = build_archive_summary(
        &archive,
        &filename,
        idx_meta.as_ref(),
        idx_tier_zooms.as_ref(),
        idx_bytes.is_some(),
        is_private,
        "server".to_string(),
    );
    Ok((summary, idx_meta, idx_bytes))
}

fn read_small_idx_tier_zooms(path: &Path) -> Option<serde_json::Map<String, Value>> {
    let sz = std::fs::metadata(path).ok()?.len();
    if sz == 0 || sz > IDX_FALLBACK_MAX_BYTES {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    parse_small_idx_tier_zooms_bytes(&raw)
}

fn parse_small_idx_tier_zooms_bytes(raw: &[u8]) -> Option<serde_json::Map<String, Value>> {
    if raw.is_empty() || (raw.len() as u64) > IDX_FALLBACK_MAX_BYTES {
        return None;
    }
    let val: Value = serde_json::from_slice(raw).ok()?;
    let tiers_obj = val.get("tiers")?.as_object()?;
    let mut zooms = serde_json::Map::new();
    for (tier_name, tiles_val) in tiers_obj {
        let Some(tiles_map) = tiles_val.as_object() else {
            continue;
        };
        let mut min_z = u64::MAX;
        let mut max_z = 0u64;
        for zxy in tiles_map.keys() {
            if let Some(z) = zxy.split('/').next().and_then(|s| s.parse::<u64>().ok()) {
                min_z = min_z.min(z);
                max_z = max_z.max(z);
            }
        }
        if min_z <= max_z {
            zooms.insert(tier_name.clone(), serde_json::json!([min_z, max_z]));
        }
    }
    if zooms.is_empty() {
        None
    } else {
        Some(zooms)
    }
}

fn build_archive_summary(
    archive: &ZimArchive,
    filename: &str,
    idx_meta: Option<&IdxHeaderMetadata>,
    idx_tier_zooms: Option<&serde_json::Map<String, Value>>,
    has_spatial_index: bool,
    is_private: bool,
    storage_origin: String,
) -> LoopbackArchiveSummary {
    let archive_id = archive_id_from_filename(filename);
    let map_cfg = archive.read_map_config_json();

    let meta_title = archive.get_metadata("Title").ok().filter(|s| !s.is_empty());
    let meta_name = archive.get_metadata("Name").ok().filter(|s| !s.is_empty());

    let cfg_str = |keys: &[&str]| -> Option<String> {
        let obj = map_cfg.as_ref()?.as_object()?;
        for k in keys {
            if let Some(s) = obj.get(*k).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    };

    let cfg_u64 = |keys: &[&str]| -> Option<u64> {
        let obj = map_cfg.as_ref()?.as_object()?;
        for k in keys {
            if let Some(v) = obj.get(*k).and_then(Value::as_u64) {
                return Some(v);
            }
        }
        None
    };

    let cfg_bool = |keys: &[&str]| -> Option<bool> {
        let obj = map_cfg.as_ref()?.as_object()?;
        for k in keys {
            if let Some(v) = obj.get(*k).and_then(Value::as_bool) {
                return Some(v);
            }
        }
        None
    };

    let parse_bbox4 = |val: &Value| -> Option<[f64; 4]> {
        let arr = val.as_array()?;
        if arr.len() != 4 {
            return None;
        }
        Some([
            arr[0].as_f64()?,
            arr[1].as_f64()?,
            arr[2].as_f64()?,
            arr[3].as_f64()?,
        ])
    };
    let parse_bbox_envelope = |val: &Value| -> Option<[f64; 4]> {
        if let Some(b) = parse_bbox4(val) {
            return Some(b);
        }
        let arr = val.as_array()?;
        let mut env: Option<[f64; 4]> = None;
        for item in arr {
            if let Some(b) = parse_bbox4(item) {
                env = Some(match env {
                    None => b,
                    Some(cur) => [
                        cur[0].min(b[0]),
                        cur[1].min(b[1]),
                        cur[2].max(b[2]),
                        cur[3].max(b[3]),
                    ],
                });
            }
        }
        env
    };

    let cfg_bounds = map_cfg.as_ref().and_then(|v| {
        v.get("bounds")
            .and_then(parse_bbox4)
            .or_else(|| v.get("bbox").and_then(parse_bbox4))
            .or_else(|| v.get("uhdBounds").and_then(parse_bbox_envelope))
            .or_else(|| v.get("uhd_bounds").and_then(parse_bbox_envelope))
            .or_else(|| v.get("boxes").and_then(parse_bbox_envelope))
    });

    let bounds = cfg_bounds.or_else(|| idx_meta.and_then(|m| m.bounds));
    let tile_count = cfg_u64(&["tileCount", "tile_count"])
        .or_else(|| idx_meta.and_then(|m| m.tile_count));

    let title = cfg_str(&["title"])
        .or(meta_title)
        .or_else(|| idx_meta.and_then(|m| m.title.clone()))
        .unwrap_or_else(|| archive_id.clone());

    let region = cfg_str(&["region"])
        .or_else(|| idx_meta.and_then(|m| m.region.clone()))
        .or(meta_name)
        .unwrap_or_else(|| archive_id.clone());

    let schema_lc = cfg_str(&["schema"]).map(|s| s.to_ascii_lowercase());
    let cfg_project_lc = cfg_str(&["project"]).map(|s| s.to_ascii_lowercase());
    let inferred_project = infer_project(filename);
    let low_filename = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_ascii_lowercase();
    let sources_obj = map_cfg
        .as_ref()
        .and_then(|v| v.get("sources"))
        .and_then(Value::as_object);
    let has_source = |key: &str| -> bool {
        sources_obj
            .and_then(|s| s.get(key))
            .and_then(Value::as_str)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    };
    let source_str = |keys: &[&str]| -> Option<String> {
        let s = sources_obj?;
        for k in keys {
            if let Some(v) = s.get(*k).and_then(Value::as_str) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
        None
    };

    let cfg_is_ui_pack = cfg_bool(&["isUiPack", "is_ui_pack"]);
    let is_ui_pack = cfg_is_ui_pack.unwrap_or_else(|| {
        inferred_project == "viewer"
            || matches!(
                cfg_project_lc.as_deref(),
                Some("viewer") | Some("ui-profile") | Some("ui_profile")
            )
            || schema_lc.as_deref() == Some("openmapzim.viewer-config.v1")
    });

    // Check `layerType` / `layer_type` BEFORE `layerKind` / `layer_kind` (matching Swift
    // `ZimArchiveReader.swift` and `terrazim/uhd_lidar.py`, which writes both
    // `"layerType": "terrain-uhd"` AND `"layerKind": "terrazim"`).
    let explicit_layer_type = cfg_str(&["layerType", "layer_type"]);
    let explicit_layer_kind = explicit_layer_type
        .or_else(|| cfg_str(&["layerKind", "layer_kind", "layer"]))
        .or_else(|| idx_meta.and_then(|m| m.layer_kind.clone()));
    let explicit_layer_kind_lc = explicit_layer_kind.as_deref().map(|s| s.to_ascii_lowercase());
    let is_marine_s102_uhd = low_filename.starts_with("marinezim_s102_uhd")
        || low_filename.starts_with("nosignal_marine_s102_uhd")
        || low_filename.starts_with("nosignal_marine_bathy_uhd")
        || matches!(
            explicit_layer_kind_lc.as_deref(),
            Some("marine-s102-uhd") | Some("marine_s102_uhd") | Some("s102-uhd") | Some("marine-uhd")
        );
    let idx_has_terrain_base = idx_tier_zooms
        .map(|m| m.contains_key("terrain-base"))
        .unwrap_or(false);
    let idx_lidar_min_z = idx_tier_zooms
        .and_then(|m| m.get("terrain-lidar").or_else(|| m.get("terrain-uhd")))
        .and_then(Value::as_array)
        .and_then(|a| a.first()?.as_u64());
    let is_terrain_uhd = !is_marine_s102_uhd
        && (low_filename.contains("terrain_uhd")
            || low_filename.contains("terrain-uhd")
            || matches!(
                explicit_layer_kind_lc.as_deref(),
                Some("terrain-uhd") | Some("terrain_uhd")
            )
            || matches!(
                cfg_project_lc.as_deref(),
                Some("terrain-uhd") | Some("terrain_uhd")
            )
            || (!has_source("terrainBase")
                && !has_source("terrain_base")
                && !idx_has_terrain_base
                && ((cfg_bool(&["hasLidar", "has_lidar"]) == Some(true)
                    && (cfg_u64(&["uhdLidarMaxZoom", "uhd_lidar_max_zoom"]).is_some()
                        || cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0) >= 16))
                    || idx_lidar_min_z.map(|z| z >= 16).unwrap_or(false))));
    let is_rf_clutter = schema_lc.as_deref() == Some("openmapzim.rf-clutter-config.v1")
        || matches!(
            cfg_project_lc.as_deref(),
            Some("rf_clutter") | Some("rf-clutter") | Some("landcover")
        )
        || matches!(
            explicit_layer_kind_lc.as_deref(),
            Some("rf_clutter") | Some("rf-clutter") | Some("landcover")
        )
        || inferred_project == "rf_clutter"
        || has_source("rfClutter")
        || has_source("rf_clutter");
    let is_basemap = schema_lc.as_deref() == Some("openmapzim.basemap-config.v1")
        || cfg_project_lc.as_deref() == Some("basemap")
        || inferred_project == "basemap"
        || has_source("basemap");
    let is_imagery = schema_lc.as_deref() == Some("terrazim.imagery-config.v1")
        || cfg_project_lc.as_deref() == Some("imagery")
        || inferred_project == "imagery"
        || has_source("imagery");
    let is_marine = !is_marine_s102_uhd
        && (inferred_project == "marinezim"
            || matches!(cfg_project_lc.as_deref(), Some("marinezim") | Some("marine"))
            || has_source("terrainS102")
            || cfg_bool(&["hasS102", "has_s102"]).is_some());
    let is_routing = inferred_project == "routing"
        || matches!(cfg_project_lc.as_deref(), Some("routing"))
        || matches!(explicit_layer_kind_lc.as_deref(), Some("routing"));
    let is_addresses = inferred_project == "addresses"
        || matches!(cfg_project_lc.as_deref(), Some("addresses"))
        || matches!(explicit_layer_kind_lc.as_deref(), Some("addresses"));
    let is_streets = !is_routing
        && !is_addresses
        && (inferred_project == "streetzim"
            || matches!(cfg_project_lc.as_deref(), Some("streetzim") | Some("streets"))
            || matches!(
                explicit_layer_kind_lc.as_deref(),
                Some("streets") | Some("streetzim")
            )
            || idx_tier_zooms
                .map(|m| m.contains_key("streets") || m.contains_key("streetzim"))
                .unwrap_or(false)
            || map_cfg
                .as_ref()
                .and_then(|v| v.get("tileLanguages").or_else(|| v.get("tile_languages")))
                .is_some());
    let is_routing = is_routing
        || (!is_streets
            && !is_addresses
            && !is_marine
            && !is_marine_s102_uhd
            && cfg_bool(&["hasRouting", "has_routing"]) == Some(true));
    let has_terrain_sources = !is_marine_s102_uhd
        && !is_marine
        && !is_routing
        && !is_addresses
        && (is_terrain_uhd
            || schema_lc.as_deref() == Some("terrazim.map-config.v1")
            || cfg_project_lc.as_deref() == Some("terrazim")
            || has_source("terrainBase")
            || has_source("terrain_base")
            || has_source("terrainLidar")
            || has_source("terrain_lidar")
            || has_source("terrainCompare30m")
            || has_source("terrain_compare_30m")
            || cfg_bool(&["hasLidar", "has_lidar"]) == Some(true)
            || cfg_u64(&[
                "terrainMaxZoom",
                "terrain_max_zoom",
                "baseMaxZoom",
                "base_max_zoom",
                "lidarMaxZoom",
                "lidar_max_zoom",
            ])
            .is_some()
            || idx_has_terrain_base
            || idx_lidar_min_z.is_some());
    // Terrain/Marine/Imagery/Basemap/Streets packs frequently bundle secondary `pois` or `trails`
    // GeoJSON; never let secondary overlays hijack their primary `layer_kind` or terrain tiers.
    let is_trails = !has_terrain_sources
        && !is_marine
        && !is_marine_s102_uhd
        && !is_routing
        && !is_addresses
        && (inferred_project == "trails"
            || cfg_project_lc.as_deref() == Some("trails")
            || has_source("trails")
            || has_source("trailsRoads"));
    let is_pois = !has_terrain_sources
        && !is_marine
        && !is_marine_s102_uhd
        && !is_basemap
        && !is_imagery
        && !is_streets
        && !is_routing
        && !is_addresses
        && !is_trails
        && (inferred_project == "pois"
            || cfg_project_lc.as_deref() == Some("pois")
            || has_source("pois"));

    let layer_kind = if is_terrain_uhd {
        Some("terrain-uhd".to_string())
    } else if is_marine_s102_uhd {
        Some("marine-s102-uhd".to_string())
    } else {
        explicit_layer_kind.or_else(|| {
            let synthesized = if is_ui_pack {
                "viewer"
            } else if is_rf_clutter {
                "rf_clutter"
            } else if is_basemap {
                "basemap"
            } else if is_imagery {
                "imagery"
            } else if is_marine {
                "marinezim"
            } else if is_routing {
                "routing"
            } else if is_addresses {
                "addresses"
            } else if has_terrain_sources {
                "terrazim"
            } else if is_streets {
                "streets"
            } else if is_trails {
                "trails"
            } else if is_pois {
                "pois"
            } else {
                inferred_project
            };
            Some(synthesized.to_string())
        })
    };

    let explicit_tiers: Vec<String> = map_cfg
        .as_ref()
        .and_then(|v| v.get("tiers"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let explicit_tier_zooms = map_cfg
        .as_ref()
        .and_then(|v| v.get("tierZooms").or_else(|| v.get("tier_zooms")))
        .cloned();

    let mut synth_tiers: Vec<String> = Vec::new();
    let mut synth_zooms = serde_json::Map::new();
    let mut push_tier = |name: &str, min_z: Option<u64>, max_z: Option<u64>| {
        if !synth_tiers.iter().any(|t| t == name) {
            synth_tiers.push(name.to_string());
        }
        if let (Some(z0), Some(z1)) = (min_z, max_z) {
            synth_zooms.insert(name.to_string(), serde_json::json!([z0, z1]));
        }
    };

    if explicit_tiers.is_empty() && !is_ui_pack {
        if is_marine_s102_uhd {
            let z0 = cfg_u64(&["s102MinZoom", "s102_min_zoom", "minZoom", "min_zoom"]).unwrap_or(16);
            let z1 = cfg_u64(&["s102MaxZoom", "s102_max_zoom", "maxZoom", "max_zoom"]).unwrap_or(17);
            push_tier("marine-s102-uhd", Some(z0), Some(z1));
            push_tier("marine-s102", Some(z0), Some(z1));
        } else if is_terrain_uhd {
            // Land z16-z17 1m LiDAR UHD overlay: strictly terrain-lidar / terrain-uhd (never bogus terrain-base [16,17]).
            let z0 = cfg_u64(&["lidarMinZoom", "lidar_min_zoom", "minZoom", "min_zoom"])
                .or(idx_lidar_min_z)
                .unwrap_or(16);
            let z1 = cfg_u64(&[
                "uhdLidarMaxZoom",
                "uhd_lidar_max_zoom",
                "lidarMaxZoom",
                "lidar_max_zoom",
                "maxZoom",
                "max_zoom",
            ])
            .unwrap_or(17);
            push_tier("terrain-uhd", Some(z0), Some(z1));
            push_tier("terrain-lidar", Some(z0), Some(z1));
        } else if is_marine {
            let has_vector = has_source("vector")
                || cfg_u64(&["vectorMaxZoom", "vector_max_zoom"]).is_some();
            let has_bathy = has_source("terrain")
                || has_source("terrainBathy")
                || cfg_u64(&["terrainMaxZoom", "terrain_max_zoom"]).is_some();
            let has_s102 = cfg_bool(&["hasS102", "has_s102"]).unwrap_or(false)
                || has_source("terrainS102")
                || cfg_u64(&["s102MaxZoom", "s102_max_zoom"]).is_some();

            if has_vector || (!has_bathy && !has_s102) {
                let z0 = cfg_u64(&["vectorMinZoom", "vector_min_zoom", "minZoom", "min_zoom"]).unwrap_or(0);
                let z1 = cfg_u64(&["vectorMaxZoom", "vector_max_zoom", "maxZoom", "max_zoom"]).unwrap_or(14);
                push_tier("marine-enc", Some(z0), Some(z1));
            }
            if has_bathy || (!has_vector && !has_s102) {
                let z0 = cfg_u64(&["terrainMinZoom", "terrain_min_zoom", "minZoom", "min_zoom"]).unwrap_or(0);
                let z1 = cfg_u64(&["terrainMaxZoom", "terrain_max_zoom", "maxZoom", "max_zoom"]).unwrap_or(13);
                push_tier("marine-bathy", Some(z0), Some(z1));
            }
            if has_s102 {
                let z0 = cfg_u64(&["s102MinZoom", "s102_min_zoom"]).unwrap_or(14);
                let z1 = cfg_u64(&["s102MaxZoom", "s102_max_zoom"]).unwrap_or(15);
                push_tier("marine-s102", Some(z0), Some(z1));
            }
        } else if is_basemap {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(6);
            push_tier("basemap", Some(z0), Some(z1));
        } else if is_imagery {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(13);
            push_tier("imagery", Some(z0), Some(z1));
        } else if is_rf_clutter {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(12);
            push_tier("rf-clutter", Some(z0), Some(z1));
        } else if is_routing {
            push_tier("routing", None, None);
        } else if is_addresses {
            push_tier("addresses", None, None);
        } else if is_streets {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(14);
            push_tier("streets", Some(z0), Some(z1));
        } else if has_terrain_sources || inferred_project == "terrazim" {
            let has_lidar = match cfg_bool(&["hasLidar", "has_lidar"]) {
                Some(explicit) => {
                    explicit
                        || has_source("terrainLidar")
                        || has_source("terrain_lidar")
                        || idx_lidar_min_z.is_some()
                }
                None => {
                    has_source("terrainLidar")
                        || has_source("terrain_lidar")
                        || cfg_u64(&["lidarMaxZoom", "lidar_max_zoom"]).is_some()
                        || idx_lidar_min_z.is_some()
                }
            };
            let lidar_min = cfg_u64(&["lidarMinZoom", "lidar_min_zoom"])
                .or(idx_lidar_min_z)
                .unwrap_or(14);
            let lidar_max = cfg_u64(&["lidarMaxZoom", "lidar_max_zoom"])
                .unwrap_or(15)
                .max(cfg_u64(&["uhdLidarMaxZoom", "uhd_lidar_max_zoom"]).unwrap_or(0));

            let base_min = cfg_u64(&[
                "terrainMinZoom",
                "terrain_min_zoom",
                "baseMinZoom",
                "base_min_zoom",
                "minZoom",
                "min_zoom",
            ])
            .unwrap_or(8);
            // Never synthesize bogus `terrain-base [8, 15]` when `terrain-lidar` owns z14–z15.
            let base_max = cfg_u64(&[
                "terrainMaxZoom",
                "terrain_max_zoom",
                "baseMaxZoom",
                "base_max_zoom",
            ])
            .unwrap_or_else(|| {
                let raw_max = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(13);
                if has_lidar && raw_max >= lidar_min {
                    lidar_min.saturating_sub(1).max(base_min)
                } else {
                    raw_max
                }
            });
            let has_base = has_source("terrainBase")
                || has_source("terrain_base")
                || idx_has_terrain_base
                || cfg_u64(&[
                    "terrainMaxZoom",
                    "terrain_max_zoom",
                    "baseMaxZoom",
                    "base_max_zoom",
                    "terrainMinZoom",
                    "minZoom",
                ])
                .is_some()
                || !has_source("terrainLidar");
            if has_base {
                push_tier("terrain-base", Some(base_min), Some(base_max));
            }
            if has_lidar {
                push_tier("terrain-lidar", Some(lidar_min), Some(lidar_max));
            }
            let has_compare = cfg_bool(&["hasCompare30m", "has_compare_30m"]).unwrap_or(false)
                || has_source("terrainCompare30m")
                || has_source("terrain_compare_30m");
            if has_compare {
                push_tier("terrain-30m-compare", Some(lidar_min), Some(lidar_max));
            }
            // Preserve secondary bundled overlays (POIs / Trails) without overriding primary terrain.
            if has_source("pois") {
                push_tier("pois", None, None);
            }
            if has_source("trails")
                || has_source("trailsRoads")
                || archive.has_content("data/trails_roads.geojson")
            {
                push_tier("trails", None, None);
            }
        } else if is_trails {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(16);
            push_tier("trails", Some(z0), Some(z1));
        } else if is_pois {
            let z0 = cfg_u64(&["minZoom", "min_zoom"]).unwrap_or(0);
            let z1 = cfg_u64(&["maxZoom", "max_zoom"]).unwrap_or(16);
            push_tier("pois", Some(z0), Some(z1));
        }
    }

    // Merge actual tiers & zoom bounds from companion `.zim.idx` (if parsed) on standard ZIM\x04.
    if let Some(idx_tz) = idx_tier_zooms {
        for (tier_name, zval) in idx_tz {
            if explicit_tiers.is_empty() && !synth_tiers.iter().any(|t| t == tier_name) {
                synth_tiers.push(tier_name.clone());
            }
            synth_zooms.entry(tier_name.clone()).or_insert_with(|| zval.clone());
        }
    }

    let mut tiers = if !explicit_tiers.is_empty() {
        explicit_tiers
    } else {
        synth_tiers
    };
    if is_terrain_uhd {
        if !tiers.iter().any(|t| t == "terrain-uhd") {
            tiers.push("terrain-uhd".to_string());
        }
        if !tiers.iter().any(|t| t == "terrain-lidar") {
            tiers.push("terrain-lidar".to_string());
        }
    }

    let tier_zooms = match (explicit_tier_zooms, synth_zooms.is_empty()) {
        (Some(Value::Object(explicit_map)), false) => {
            let mut merged = synth_zooms;
            for (k, v) in explicit_map {
                merged.insert(k, v);
            }
            Some(Value::Object(merged))
        }
        (Some(explicit_val), _) => Some(explicit_val),
        (None, false) => Some(Value::Object(synth_zooms)),
        (None, true) => None,
    };

    let coverage_url = cfg_str(&["coverageUrl", "coverage_url"])
        .or_else(|| source_str(&["coverage", "coverageGeojson", "coverage_geojson"]))
        .or_else(|| idx_meta.and_then(|m| m.coverage_url.clone()))
        .or_else(|| {
            if archive.has_content("coverage.geojson") {
                Some("coverage.geojson".to_string())
            } else {
                None
            }
        });
    let uhd_coverage_boxes = map_cfg
        .as_ref()
        .and_then(|v| {
            v.get("uhdCoverageBoxes")
                .or_else(|| v.get("uhd_coverage_boxes"))
                .or_else(|| v.get("coverageBoxes"))
                .or_else(|| v.get("coverage_boxes"))
                .or_else(|| v.get("boxes"))
                .or_else(|| v.get("uhdBounds"))
                .or_else(|| v.get("uhd_bounds"))
        })
        .map(|val| {
            // Normalize single 4-tuple [w,s,e,n] into [[w,s,e,n]] so consumers always receive a list of boxes.
            if parse_bbox4(val).is_some() {
                Value::Array(vec![val.clone()])
            } else {
                val.clone()
            }
        })
        .or_else(|| idx_meta.and_then(|m| m.uhd_coverage_boxes.clone()));

    let overlays_base_packs = map_cfg
        .as_ref()
        .and_then(|v| {
            v.get("overlaysBasePacks")
                .or_else(|| v.get("overlays_base_packs"))
                .or_else(|| v.get("parent_states"))
        })
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .or_else(|| idx_meta.and_then(|m| m.overlays_base_packs.clone()));

    let addendum_of = cfg_str(&["addendumOf", "addendum_of"]);
    let addendum_seq = cfg_u64(&["addendumSeq", "addendum_seq"]);

    LoopbackArchiveSummary {
        archive_id,
        filename: filename.to_string(),
        title,
        region,
        size_bytes: archive.file_size(),
        bounds,
        tile_count,
        has_spatial_index,
        tiers,
        tier_zooms,
        layer_kind,
        coverage_url,
        uhd_coverage_boxes,
        overlays_base_packs,
        is_ui_pack,
        is_private,
        addendum_of,
        addendum_seq,
        storage_origin,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_range::{md5_digest, write_minimal_zim, MinimalZimMetadata};
    use std::collections::BTreeMap;
    use std::io::{Seek, SeekFrom, Write};
    use tempfile::TempDir;

    /// Helper to synthesize an OpenZIM 6.2 archive with customizable cluster compression,
    /// multiple clusters, and redirect entries (`mimetype == 0xFFFF`).
    fn build_synthetic_zim(
        path: &Path,
        content_entries: Vec<(u8, String, String, Vec<u8>, u32)>, // (ns, url, mime, payload, cluster_idx)
        redirects: Vec<(u8, String, String)>,                     // (ns, url, target_url_in_same_ns)
        cluster_compressions: &[u8],                              // 1=uncomp, 4=lzma, 5=zstd
    ) {
        // Combine and sort all entries by (ns, url)
        enum RawSpec {
            Content {
                mime: String,
                payload: Vec<u8>,
                cluster_idx: u32,
            },
            Redirect {
                target_ns: u8,
                target_url: String,
            },
        }
        struct EntryRec {
            ns: u8,
            url: String,
            spec: RawSpec,
            blob_num: u32,
        }

        let mut all: Vec<EntryRec> = Vec::new();
        for (ns, url, mime, payload, cluster_idx) in content_entries {
            all.push(EntryRec {
                ns,
                url,
                spec: RawSpec::Content {
                    mime,
                    payload,
                    cluster_idx,
                },
                blob_num: 0,
            });
        }
        for (ns, url, target_url) in redirects {
            all.push(EntryRec {
                ns,
                url,
                spec: RawSpec::Redirect {
                    target_ns: ns,
                    target_url,
                },
                blob_num: 0,
            });
        }
        all.sort_by(|a, b| a.ns.cmp(&b.ns).then_with(|| a.url.as_bytes().cmp(b.url.as_bytes())));

        // Assign blob numbers per cluster
        let mut cluster_blobs: Vec<Vec<Vec<u8>>> = vec![Vec::new(); cluster_compressions.len()];
        let mut mime_map: BTreeMap<String, u16> = BTreeMap::new();
        for rec in &mut all {
            if let RawSpec::Content {
                mime,
                payload,
                cluster_idx,
            } = &rec.spec
            {
                mime_map.entry(mime.clone()).or_insert(0);
                let cvec = &mut cluster_blobs[*cluster_idx as usize];
                rec.blob_num = cvec.len() as u32;
                cvec.push(payload.clone());
            }
        }
        let mut mime_blob = Vec::new();
        for (i, (m, slot)) in mime_map.iter_mut().enumerate() {
            *slot = i as u16;
            mime_blob.extend_from_slice(m.as_bytes());
            mime_blob.push(0);
        }
        mime_blob.push(0);

        let entry_count = all.len();
        let cluster_count = cluster_compressions.len();

        // Find index of (ns, url) after sorting
        let find_idx = |ns: u8, url: &str| -> u32 {
            all.iter()
                .position(|r| r.ns == ns && r.url == url)
                .expect("redirect target must exist") as u32
        };

        let mime_list_pos: u64 = 80;
        let dir_start = mime_list_pos + mime_blob.len() as u64;
        let mut dir_records = Vec::with_capacity(entry_count);
        let mut dir_offsets = Vec::with_capacity(entry_count);
        let mut cursor = dir_start;

        for rec in &all {
            dir_offsets.push(cursor);
            let mut d = Vec::new();
            match &rec.spec {
                RawSpec::Content {
                    mime, cluster_idx, ..
                } => {
                    let midx = *mime_map.get(mime).unwrap();
                    d.extend_from_slice(&midx.to_le_bytes());
                    d.push(0u8);
                    d.push(rec.ns);
                    d.extend_from_slice(&0u32.to_le_bytes());
                    d.extend_from_slice(&cluster_idx.to_le_bytes());
                    d.extend_from_slice(&rec.blob_num.to_le_bytes());
                }
                RawSpec::Redirect {
                    target_ns,
                    target_url,
                } => {
                    let target_idx = find_idx(*target_ns, target_url);
                    d.extend_from_slice(&0xFFFFu16.to_le_bytes());
                    d.push(0u8);
                    d.push(rec.ns);
                    d.extend_from_slice(&0u32.to_le_bytes());
                    d.extend_from_slice(&target_idx.to_le_bytes());
                }
            }
            d.extend_from_slice(rec.url.as_bytes());
            d.push(0);
            d.push(0); // empty title
            cursor += d.len() as u64;
            dir_records.push(d);
        }

        let url_ptr_pos = cursor;
        let title_ptr_pos = url_ptr_pos + (entry_count as u64) * 8;
        let cluster_ptr_pos = title_ptr_pos + (entry_count as u64) * 4;
        let clusters_start = cluster_ptr_pos + (cluster_count as u64) * 8;

        // Build cluster payloads
        let mut encoded_clusters: Vec<Vec<u8>> = Vec::with_capacity(cluster_count);
        let mut cluster_offsets: Vec<u64> = Vec::with_capacity(cluster_count);
        let mut cpos = clusters_start;

        for (ci, &comp) in cluster_compressions.iter().enumerate() {
            cluster_offsets.push(cpos);
            let blobs = &cluster_blobs[ci];
            let table_bytes = (blobs.len() + 1) * 4;
            let mut raw_cluster = Vec::new();
            let mut off = table_bytes as u32;
            for b in blobs {
                raw_cluster.extend_from_slice(&off.to_le_bytes());
                off += b.len() as u32;
            }
            raw_cluster.extend_from_slice(&off.to_le_bytes());
            for b in blobs {
                raw_cluster.extend_from_slice(b);
            }

            let mut cbuf = Vec::new();
            cbuf.push(comp);
            match comp {
                0 | 1 => cbuf.extend_from_slice(&raw_cluster),
                5 => {
                    // Valid Zstd uncompressed-block frame (RFC 8878) — decodable by ruzstd & libzstd!
                    let zstd_frame = encode_zstd_raw_frame(&raw_cluster);
                    cbuf.extend_from_slice(&zstd_frame);
                }
                4 => cbuf.extend_from_slice(b"FAKE_LZMA_PAYLOAD"),
                _ => cbuf.extend_from_slice(&raw_cluster),
            }
            cpos += cbuf.len() as u64;
            encoded_clusters.push(cbuf);
        }

        let checksum_pos = cpos;

        let mut full = Vec::with_capacity(checksum_pos as usize + 16);
        full.extend_from_slice(&ZIM_MAGIC);
        full.extend_from_slice(&6u16.to_le_bytes());
        full.extend_from_slice(&2u16.to_le_bytes());
        full.extend_from_slice(&[0x42u8; 16]);
        full.extend_from_slice(&(entry_count as u32).to_le_bytes());
        full.extend_from_slice(&(cluster_count as u32).to_le_bytes());
        full.extend_from_slice(&url_ptr_pos.to_le_bytes());
        full.extend_from_slice(&title_ptr_pos.to_le_bytes());
        full.extend_from_slice(&cluster_ptr_pos.to_le_bytes());
        full.extend_from_slice(&mime_list_pos.to_le_bytes());
        full.extend_from_slice(&u32::MAX.to_le_bytes());
        full.extend_from_slice(&u32::MAX.to_le_bytes());
        full.extend_from_slice(&checksum_pos.to_le_bytes());
        full.extend_from_slice(&mime_blob);
        for d in &dir_records {
            full.extend_from_slice(d);
        }
        for o in &dir_offsets {
            full.extend_from_slice(&o.to_le_bytes());
        }
        for i in 0..entry_count {
            full.extend_from_slice(&(i as u32).to_le_bytes());
        }
        for o in &cluster_offsets {
            full.extend_from_slice(&o.to_le_bytes());
        }
        for c in &encoded_clusters {
            full.extend_from_slice(c);
        }
        let md5 = md5_digest(&full);
        full.extend_from_slice(&md5);

        let mut f = File::create(path).unwrap();
        f.write_all(&full).unwrap();
    }

    /// Minimal RFC 8878 Zstd frame encoder using raw (uncompressed) blocks so unit tests
    /// exercise `ruzstd::decoding::StreamingDecoder` end-to-end without any C zstd dev-dep.
    fn encode_zstd_raw_frame(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // Magic number: 0xFD2FB528 (LE)
        out.extend_from_slice(&0xFD2FB528u32.to_le_bytes());
        // Frame Header Descriptor: Single_Segment_Flag=1 (bit 5), Frame_Content_Size_flag=0 (1 byte if <= 255, or 2 bytes -> flag=1, or 4 bytes -> flag=2)
        // Use Single_Segment_Flag=1 (0x20) + FCS_Field_Size=4 bytes (0x80) => FHD = 0xA0
        out.push(0xA0);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());

        // Emit chunks of <= 128 KiB as Raw_Block (Block_Type = 0)
        const MAX_BLOCK: usize = 64 * 1024;
        if data.is_empty() {
            // Last_Block = 1, Block_Type = 0, Block_Size = 0
            let hdr: u32 = 1;
            out.extend_from_slice(&hdr.to_le_bytes()[0..3]);
        } else {
            let mut offset = 0usize;
            while offset < data.len() {
                let end = (offset + MAX_BLOCK).min(data.len());
                let is_last = end == data.len();
                let chunk = &data[offset..end];
                let block_hdr: u32 =
                    (if is_last { 1 } else { 0 }) | ((chunk.len() as u32) << 3);
                out.extend_from_slice(&block_hdr.to_le_bytes()[0..3]);
                out.extend_from_slice(chunk);
                offset = end;
            }
        }
        out
    }

    #[test]
    fn test_openzim_uncompressed_zstd_redirects_cache_and_lzma_rejection() {
        let dir = TempDir::new().unwrap();

        // 1. Round-trip against write_minimal_zim with >= 100 entries (AND-01)
        let min_path = dir.path().join("minimal_120.zim");
        let mut tiles = Vec::new();
        for i in 0..120u32 {
            let payload = format!("WEBP_TILE_PAYLOAD_{i:04}_DATA_CHECK").into_bytes();
            tiles.push((format!("basemap/12/{i}/500.webp"), payload));
        }
        let meta = MinimalZimMetadata {
            name: "zion_test".into(),
            title: "Zion Mini Pack".into(),
            region: Some("us-ut-zion".into()),
            bounds: Some([-113.1, 37.1, -112.9, 37.3]),
            ..Default::default()
        };
        write_minimal_zim(&min_path, &meta, &tiles).unwrap();

        let archive = ZimArchive::open(&min_path).unwrap();
        assert_eq!(archive.get_metadata("Title").unwrap(), "Zion Mini Pack");
        assert_eq!(archive.get_metadata("Name").unwrap(), "zion_test");
        for i in 0..120u32 {
            let path = format!("tiles/basemap/12/{i}/500.webp");
            let (got, mime) = archive.get_content(&path).unwrap();
            assert_eq!(mime, "image/webp");
            assert_eq!(
                got,
                format!("WEBP_TILE_PAYLOAD_{i:04}_DATA_CHECK").into_bytes()
            );
            // Verify zero-copy sub-range slicing on uncompressed blob
            let resolved = archive.resolve_content_entry(&path).unwrap();
            assert!(archive.uncompressed_blob_span(&resolved).unwrap().is_some());
            let (sub, total) = archive.read_blob_subrange(&resolved, 5, Some(15)).unwrap();
            assert_eq!(total as usize, got.len());
            assert_eq!(sub, got[5..=15]);
        }

        // 2. Multi-cluster ZIM with comp=1 (uncompressed), comp=5 (Zstd), comp=4 (LZMA),
        //    and TileAliaser redirect chains + cycle guard
        let multi_path = dir.path().join("multi.zim");
        let zstd_payload_a = vec![b'P'; 8192];
        let zstd_payload_b = vec![b'Q'; 8192];
        build_synthetic_zim(
            &multi_path,
            vec![
                (b'M', "Title".into(), "text/plain".into(), b"Multi Cluster".to_vec(), 0),
                (b'C', "tiles/raw/0/0/0.webp".into(), "image/webp".into(), b"RIFF_WEBP_RAW".to_vec(), 0),
                (b'C', "tiles/vec/12/1/2.pbf".into(), "application/x-protobuf".into(), zstd_payload_a.clone(), 1),
                (b'C', "index.html".into(), "text/html".into(), b"<h1>NoSignal</h1>".to_vec(), 1),
                (b'C', "tiles/vec/12/3/4.pbf".into(), "application/x-protobuf".into(), zstd_payload_b.clone(), 2),
                (b'C', "legacy/lzma.bin".into(), "application/octet-stream".into(), b"LZMA".to_vec(), 3),
            ],
            vec![
                (b'C', "tiles/alias/1.webp".into(), "tiles/raw/0/0/0.webp".into()),
                (b'C', "tiles/alias/2.webp".into(), "tiles/alias/1.webp".into()),
                (b'C', "tiles/cycle/a".into(), "tiles/cycle/b".into()),
                (b'C', "tiles/cycle/b".into(), "tiles/cycle/a".into()),
            ],
            &[1, 5, 5, 4],
        );

        // Use a tiny 10 KiB cache budget so cluster 2 evicts cluster 1 and proves bounded cache
        let multi = ZimArchive::open_with_cache_budget(&multi_path, 10 * 1024).unwrap();

        // Uncompressed entry
        let (raw, mime) = multi.get_content("tiles/raw/0/0/0.webp").unwrap();
        assert_eq!(raw, b"RIFF_WEBP_RAW");
        assert_eq!(mime, "image/webp");

        // Redirect chain (2 hops)
        let resolved_alias = multi.resolve_content_entry("tiles/alias/2.webp").unwrap();
        assert_eq!(resolved_alias.redirect_hops, 2);
        assert_eq!(multi.read_blob(&resolved_alias).unwrap(), b"RIFF_WEBP_RAW");

        // Redirect cycle fails closed
        let cyc_err = multi.resolve_content_entry("tiles/cycle/a").unwrap_err();
        assert!(matches!(cyc_err, ZimError::RedirectCycle(_)));

        // Zstd comp=5 cluster 1 -> miss then hit
        let (vec_a, mime_a) = multi.get_content("tiles/vec/12/1/2.pbf").unwrap();
        assert_eq!(mime_a, "application/x-protobuf");
        assert_eq!(vec_a, zstd_payload_a);
        let (html, _) = multi.get_content("index.html").unwrap();
        assert_eq!(html, b"<h1>NoSignal</h1>");
        let (cached_bytes, hits, misses) = multi.cache_stats();
        assert!(cached_bytes <= 10 * 1024);
        assert_eq!(misses, 1);
        assert_eq!(hits, 1);

        // Zstd comp=5 cluster 2 evicts cluster 1 to respect cache budget
        let (vec_b, _) = multi.get_content("tiles/vec/12/3/4.pbf").unwrap();
        assert_eq!(vec_b, zstd_payload_b);
        let (cached_after, _, _) = multi.cache_stats();
        assert!(cached_after <= 10 * 1024);

        // Legacy LZMA comp=4 rejected with typed UnsupportedCompression(4)
        let lzma_err = multi.get_content("legacy/lzma.bin").unwrap_err();
        assert!(
            matches!(lzma_err, ZimError::UnsupportedCompression(4)),
            "expected UnsupportedCompression(4), got {lzma_err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_raw_fd_and_addendum() {
        use std::os::unix::io::IntoRawFd;

        let dir = TempDir::new().unwrap();

        // Base archive
        let base_path = dir.path().join("terrazim_us-ut-zion.zim");
        let base_cfg = serde_json::json!({
            "schema": "openmapzim.map-config.v1",
            "title": "Zion Base",
            "region": "us-ut-zion",
            "bounds": [-113.1, 37.1, -112.9, 37.3],
            "tiers": ["basemap", "terrain-rgb"],
            "tierZooms": { "basemap": [0, 14] },
            "layerKind": "terrazim",
            "uhdCoverageBoxes": [[-113.05, 37.15, -112.95, 37.25]]
        })
        .to_string();
        write_minimal_zim(
            &base_path,
            &MinimalZimMetadata {
                name: "terrazim_us-ut-zion".into(),
                title: "Zion Base".into(),
                map_config_json: Some(base_cfg),
                ..Default::default()
            },
            &[
                ("basemap/12/1/1.webp".into(), b"BASE_TILE_1".to_vec()),
                ("basemap/12/1/2.webp".into(), b"BASE_TILE_2".to_vec()),
            ],
        )
        .unwrap();

        // Companion .zim.idx
        let idx_path = dir.path().join("terrazim_us-ut-zion.zim.idx");
        std::fs::write(
            &idx_path,
            r#"{"schema":"terrazim.zim-idx.v1","tile_count":2,"bounds":[-113.1,37.1,-112.9,37.3],"tiers":{}}"#,
        )
        .unwrap();

        // Addendum seq 2 overriding tile 1/1 only
        let add_path = dir.path().join("terrazim_us-ut-zion_add2.zim");
        let add_cfg = serde_json::json!({
            "schema": "openmapzim.map-config.v1",
            "title": "Zion Addendum 2",
            "addendumOf": "terrazim_us-ut-zion",
            "addendumSeq": 2
        })
        .to_string();
        write_minimal_zim(
            &add_path,
            &MinimalZimMetadata {
                name: "terrazim_us-ut-zion_add2".into(),
                title: "Zion Addendum 2".into(),
                map_config_json: Some(add_cfg),
                ..Default::default()
            },
            &[("basemap/12/1/1.webp".into(), b"ADDENDUM_SEQ2_TILE_1".to_vec())],
        )
        .unwrap();

        // Private personal tracks archive
        let priv_path = dir.path().join("personal_tracks_2026.zim");
        write_minimal_zim(
            &priv_path,
            &MinimalZimMetadata {
                name: "personal_tracks_2026".into(),
                title: "Personal Tracks".into(),
                ..Default::default()
            },
            &[("basemap/12/9/9.webp".into(), b"PRIVATE_TRACK_DATA".to_vec())],
        )
        .unwrap();

        // Simulate Android SAF ParcelFileDescriptor.detachFd(): set an arbitrary cursor offset
        // on a separate handle to verify pread never mutates seek position across 16 threads.
        let mut base_file = File::open(&base_path).unwrap();
        base_file.seek(SeekFrom::Start(42)).unwrap();
        let dup_base = base_file.try_clone().unwrap();
        let idx_file = File::open(&idx_path).unwrap();

        let registry = Arc::new(ZimRegistry::new());
        let summary = unsafe {
            registry
                .register_fd(
                    dup_base.into_raw_fd(),
                    "terrazim_us-ut-zion.zim".to_string(),
                    Some(idx_file.into_raw_fd()),
                    "microsd_saf",
                )
                .unwrap()
        };
        assert_eq!(summary.storage_origin, "microsd_saf");
        assert!(summary.has_spatial_index);
        assert_eq!(summary.tile_count, Some(2));
        assert!(!summary.is_private);

        // Register addendum & private tracks
        let add_sum = registry.register_path(&add_path, None, "microsd_saf").unwrap();
        assert_eq!(add_sum.addendum_of.as_deref(), Some("terrazim_us-ut-zion"));
        assert_eq!(add_sum.addendum_seq, Some(2));

        let priv_sum = registry.register_path(&priv_path, None, "internal").unwrap();
        assert!(priv_sum.is_private);

        // Public listing excludes personal_tracks*
        let public_list = registry.list_summaries(false);
        assert!(!public_list.iter().any(|s| s.filename.contains("personal_tracks")));

        // 16 concurrent reader threads exercising pread + Base/Addendum precedence
        let mut handles = Vec::new();
        for _ in 0..16 {
            let reg = Arc::clone(&registry);
            handles.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    // Updated tile -> served from addendum seq 2
                    let (src1, e1) = reg
                        .resolve_content_with_addenda(
                            "terrazim_us-ut-zion",
                            "tiles/basemap/12/1/1.webp",
                        )
                        .unwrap();
                    assert_eq!(src1.archive.read_blob(&e1).unwrap(), b"ADDENDUM_SEQ2_TILE_1");

                    // Untouched tile -> falls through to base SAF fd
                    let (src2, e2) = reg
                        .resolve_content_with_addenda(
                            "terrazim_us-ut-zion",
                            "tiles/basemap/12/1/2.webp",
                        )
                        .unwrap();
                    assert_eq!(src2.archive.read_blob(&e2).unwrap(), b"BASE_TILE_2");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Seek cursor on the shared open file description was untouched by pread!
        assert_eq!(base_file.stream_position().unwrap(), 42);

        // Unregister drops SAF fd cleanly
        assert!(registry.unregister("terrazim_us-ut-zion"));
        assert!(!registry.unregister("terrazim_us-ut-zion"));
    }

    #[test]
    fn test_synthesize_tiers_and_zooms_for_all_production_schemas() {
        let dir = TempDir::new().unwrap();
        let registry = ZimRegistry::new();

        let register_fixture = |fname: &str, cfg: serde_json::Value| -> LoopbackArchiveSummary {
            let p = dir.path().join(fname);
            write_minimal_zim(
                &p,
                &MinimalZimMetadata {
                    name: fname.trim_end_matches(".zim").to_string(),
                    title: fname.to_string(),
                    map_config_json: Some(cfg.to_string()),
                    ..Default::default()
                },
                &[],
            )
            .unwrap();
            registry.register_path(&p, None, "internal").unwrap()
        };

        // 1. TerraZIM (terrazim.map-config.v1 with LiDAR & compare30m)
        let tz = register_fixture(
            "terrazim_us-ca-yosemite.zim",
            serde_json::json!({
                "schema": "terrazim.map-config.v1",
                "region": "us-ca-yosemite",
                "bounds": [-119.65, 37.7, -119.5, 37.78],
                "terrainMinZoom": 8,
                "terrainMaxZoom": 13,
                "lidarMinZoom": 14,
                "lidarMaxZoom": 15,
                "hasLidar": true,
                "hasCompare30m": true,
                "sources": {
                    "terrainBase": "tiles/terrain-base/{z}/{x}/{y}.webp",
                    "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp"
                }
            }),
        );
        assert!(tz.tiers.contains(&"terrain-base".to_string()));
        assert!(tz.tiers.contains(&"terrain-lidar".to_string()));
        assert!(tz.tiers.contains(&"terrain-30m-compare".to_string()));
        assert_eq!(tz.tier_zooms.as_ref().unwrap()["terrain-base"], serde_json::json!([8, 13]));
        assert_eq!(tz.tier_zooms.as_ref().unwrap()["terrain-lidar"], serde_json::json!([14, 15]));
        assert_eq!(tz.bounds, Some([-119.65, 37.7, -119.5, 37.78]));

        // 2. Basemap (openmapzim.basemap-config.v1)
        let bm = register_fixture(
            "openmapzim_world_base.zim",
            serde_json::json!({
                "schema": "openmapzim.basemap-config.v1",
                "project": "basemap",
                "minZoom": 0,
                "maxZoom": 6,
                "bounds": [-180.0, -85.0511, 180.0, 85.0511],
                "sources": { "basemap": "tiles/basemap/{z}/{x}/{y}.webp" }
            }),
        );
        assert_eq!(bm.tiers, vec!["basemap"]);
        assert_eq!(bm.tier_zooms.as_ref().unwrap()["basemap"], serde_json::json!([0, 6]));
        assert_eq!(bm.layer_kind.as_deref(), Some("basemap"));

        // 3. MarineZIM (ENC + bathy + S-102)
        let mz = register_fixture(
            "marinezim_us-ca-monterey.zim",
            serde_json::json!({
                "vectorMaxZoom": 14,
                "terrainMaxZoom": 13,
                "s102MinZoom": 14,
                "s102MaxZoom": 15,
                "hasS102": true,
                "sources": {
                    "vector": "tiles/vector/{z}/{x}/{y}.pbf",
                    "terrain": "terrain/{z}/{x}/{y}.webp",
                    "terrainS102": "terrain-s102/{z}/{x}/{y}.webp"
                }
            }),
        );
        assert!(mz.tiers.contains(&"marine-enc".to_string()));
        assert!(mz.tiers.contains(&"marine-bathy".to_string()));
        assert!(mz.tiers.contains(&"marine-s102".to_string()));
        assert_eq!(mz.tier_zooms.as_ref().unwrap()["marine-enc"], serde_json::json!([0, 14]));
        assert_eq!(mz.tier_zooms.as_ref().unwrap()["marine-bathy"], serde_json::json!([0, 13]));
        assert_eq!(mz.tier_zooms.as_ref().unwrap()["marine-s102"], serde_json::json!([14, 15]));

        // 4. MarineZIM S-102 UHD overlay (must NOT include marine-enc!)
        let uhd = register_fixture(
            "marinezim_s102_uhd_sfbay.zim",
            serde_json::json!({
                "layerKind": "marine-s102-uhd",
                "s102MinZoom": 16,
                "s102MaxZoom": 17,
                "hasS102": true,
                "uhdCoverageBoxes": [[-122.55, 37.70, -122.35, 37.85]]
            }),
        );
        assert!(uhd.tiers.contains(&"marine-s102-uhd".to_string()));
        assert!(uhd.tiers.contains(&"marine-s102".to_string()));
        assert!(!uhd.tiers.contains(&"marine-enc".to_string()));
        assert_eq!(uhd.layer_kind.as_deref(), Some("marine-s102-uhd"));
        assert_eq!(
            uhd.uhd_coverage_boxes,
            Some(serde_json::json!([[-122.55, 37.70, -122.35, 37.85]]))
        );

        // 5. ImageryZIM
        let img = register_fixture(
            "nosignal_imagery_us_hi.zim",
            serde_json::json!({
                "schema": "terrazim.imagery-config.v1",
                "project": "imagery",
                "minZoom": 0,
                "maxZoom": 14
            }),
        );
        assert_eq!(img.tiers, vec!["imagery"]);
        assert_eq!(img.tier_zooms.as_ref().unwrap()["imagery"], serde_json::json!([0, 14]));

        // 6. StreetZIM
        let st = register_fixture(
            "osm-us-ca.zim",
            serde_json::json!({
                "minZoom": 0,
                "maxZoom": 14,
                "tileLanguages": ["en"]
            }),
        );
        assert_eq!(st.tiers, vec!["streets"]);
        assert_eq!(st.layer_kind.as_deref(), Some("streets"));

        // 7. RF Clutter / Landcover
        let rf = register_fixture(
            "nosignal_landcover_us_ca.zim",
            serde_json::json!({
                "schema": "openmapzim.rf-clutter-config.v1",
                "layerKind": "rf_clutter",
                "minZoom": 6,
                "maxZoom": 12,
                "sources": { "rfClutter": "tiles/rf-clutter/{z}/{x}/{y}.png" }
            }),
        );
        assert_eq!(rf.tiers, vec!["rf-clutter"]);
        assert_eq!(rf.layer_kind.as_deref(), Some("rf_clutter"));

        // 8. Trails & POIs
        let tr = register_fixture(
            "trails_us_ca.zim",
            serde_json::json!({ "minZoom": 8, "maxZoom": 16 }),
        );
        assert_eq!(tr.tiers, vec!["trails"]);
        let pois = register_fixture(
            "pois_us_ca.zim",
            serde_json::json!({ "minZoom": 8, "maxZoom": 16 }),
        );
        assert_eq!(pois.tiers, vec!["pois"]);

        // 9. Explicit tiers & tierZooms MUST be preserved
        let custom = register_fixture(
            "terrazim_custom.zim",
            serde_json::json!({
                "tiers": ["custom-tier"],
                "tierZooms": { "custom-tier": [5, 11] }
            }),
        );
        assert_eq!(custom.tiers, vec!["custom-tier"]);
        assert_eq!(custom.tier_zooms.as_ref().unwrap()["custom-tier"], serde_json::json!([5, 11]));

        // 10. Real local ZIMs if present via NOSIGNAL_TEST_DIST_DIR or repo dist/
        let dist_dir = std::env::var("NOSIGNAL_TEST_DIST_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist"));
        for (filename, expected_tier, expected_ui) in [
            ("openmapzim_world_base.zim", Some("basemap"), false),
            ("terrazim_us-ca-yosemite.zim", Some("terrain-lidar"), false),
            ("nosignal_ui_topo.zim", None, true),
        ] {
            let p = dist_dir.join(filename);
            if p.is_file() {
                let s = registry.register_path(&p, None, "local_dist").unwrap();
                assert_eq!(s.is_ui_pack, expected_ui, "is_ui_pack mismatch for {}", p.display());
                if let Some(t) = expected_tier {
                    assert!(
                        s.tiers.iter().any(|x| x == t),
                        "expected tier {t} in {:?} for {}",
                        s.tiers,
                        p.display()
                    );
                }
            }
        }
    }

    #[test]
    fn terrain_uhd_summary_synthesizes_z16_z17_lidar_without_bogus_terrain_base() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nosignal_terrain_uhd_ca_yosemite.zim");
        let map_cfg = serde_json::json!({
            "schema": "terrazim.map-config.v1",
            "layerKind": "terrazim",
            "layerType": "terrain-uhd",
            "hasLidar": true,
            "minZoom": 16,
            "maxZoom": 17,
            "uhdLidarMaxZoom": 17,
            "overlaysBasePacks": ["us-ca"],
            "uhdBounds": [
                [-119.65, 37.70, -119.50, 37.78],
                [-119.45, 37.72, -119.35, 37.80]
            ]
        });
        let entries = vec![(
            b'C',
            "map-config.json".to_string(),
            "application/json".to_string(),
            serde_json::to_vec(&map_cfg).unwrap(),
            0,
        )];
        build_synthetic_zim(&path, entries, vec![], &[1]);

        let (summary, _, _) = inspect_zim_summary(&path).unwrap();
        assert_eq!(summary.layer_kind.as_deref(), Some("terrain-uhd"));
        assert!(!summary.is_ui_pack);
        assert!(
            !summary.tiers.iter().any(|t| t == "terrain-base"),
            "terrain-uhd must NOT synthesize bogus terrain-base tier: {:?}",
            summary.tiers
        );
        assert!(summary.tiers.iter().any(|t| t == "terrain-uhd"));
        assert!(summary.tiers.iter().any(|t| t == "terrain-lidar"));
        let tz = summary.tier_zooms.expect("tier_zooms present");
        assert_eq!(tz["terrain-lidar"], serde_json::json!([16, 17]));
        assert_eq!(tz["terrain-uhd"], serde_json::json!([16, 17]));
        assert_eq!(summary.bounds, Some([-119.65, 37.70, -119.35, 37.80]));
        let boxes = summary
            .uhd_coverage_boxes
            .expect("uhd_coverage_boxes preserved")
            .as_array()
            .unwrap()
            .len();
        assert_eq!(boxes, 2);
        assert_eq!(summary.overlays_base_packs, Some(vec!["us-ca".to_string()]));
    }

    #[test]
    fn p0_zstd_cluster_rejects_underflow_and_oversized_bounds() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("zstd_guard_test.zim");
        let entries = vec![(
            b'C',
            "hello.txt".to_string(),
            "text/plain".to_string(),
            b"hello world".to_vec(),
            0,
        )];
        build_synthetic_zim(&path, entries, vec![], &[1]);
        let archive = ZimArchive::open(&path).unwrap();

        // Inverted cluster bounds (data_end < data_start) must return Err, never underflow/panic
        let err = archive.load_or_decompress_zstd_cluster(0, 100, 50);
        assert!(err.is_err());

        // Compressed cluster > 64 MiB must be rejected before allocation
        let err_big = archive.load_or_decompress_zstd_cluster(0, 0, 65 * 1024 * 1024);
        assert!(err_big.is_err());
    }

    #[test]
    fn nsmslic1_slice_opens_serves_tiles_ranges_metadata_and_zstd() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("ut_slice_abcd1234.zim");
        let idx_path = dir.path().join("ut_slice_abcd1234.zim.idx");

        // Build byte-for-byte NSMSLIC1 archive matching ZimRangeSliceDownloader.swift:
        // 8-byte "NSMSLIC1" magic followed by concatenated tile payloads.
        let imagery_tile = b"RIFF_FAKE_WEBP_TILE_12_762_1590".to_vec();
        let terrain_tile = b"RIFF_TERRAIN_RGB_8_47_99".to_vec();
        let lidar_tile = b"RIFF_LIDAR_14_3048_6360".to_vec();
        let s102_tile = b"RIFF_S102_BATHY_16_100_200".to_vec();
        let zstd_plain = b"ZSTD_DECOMPRESSED_TILE_PAYLOAD_OK".to_vec();
        let zstd_frame = encode_zstd_raw_frame(&zstd_plain);

        let mut raw = Vec::new();
        raw.extend_from_slice(&NSMSLIC1_MAGIC);
        let off_imagery = raw.len() as u64;
        raw.extend_from_slice(&imagery_tile);
        let off_terrain = raw.len() as u64;
        raw.extend_from_slice(&terrain_tile);
        let off_lidar = raw.len() as u64;
        raw.extend_from_slice(&lidar_tile);
        let off_s102 = raw.len() as u64;
        raw.extend_from_slice(&s102_tile);
        let off_zstd = raw.len() as u64;
        raw.extend_from_slice(&zstd_frame);
        std::fs::write(&zim_path, &raw).unwrap();

        let idx_json = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "zim_filename": "ut_slice_abcd1234.zim",
            "zim_version": "6.3",
            "size_bytes": raw.len(),
            "region": "us-ut",
            "title": "Utah Slice Test",
            "bounds": [-113.1, 37.2, -112.9, 37.4],
            "tile_count": 5,
            "layer_kind": "terrazim",
            "uhd_coverage_boxes": [[-113.1, 37.2, -112.9, 37.4]],
            "tiers": {
                "imagery": {
                    "12/762/1590": [off_imagery, imagery_tile.len()],
                    "13/1524/3180": [off_zstd, zstd_frame.len()]
                },
                "terrain-base": {
                    "8/47/99": [off_terrain, terrain_tile.len()]
                },
                "terrain-lidar": {
                    "14/3048/6360": [off_lidar, lidar_tile.len()]
                },
                "terrain-s102": {
                    "16/100/200": [off_s102, s102_tile.len()]
                }
            }
        });
        std::fs::write(&idx_path, serde_json::to_vec_pretty(&idx_json).unwrap()).unwrap();

        let archive = ZimArchive::open(&zim_path).unwrap();
        assert!(archive.is_slice_archive());
        assert_eq!(archive.file_size(), raw.len() as u64);
        assert_eq!(archive.get_metadata("Title").unwrap(), "Utah Slice Test");
        assert_eq!(archive.get_metadata("Name").unwrap(), "us-ut");

        // 1. 5-segment tiles/<tier>/<z>/<x>/<y>.webp + 4-segment tiles/<z>/<x>/<y>.webp
        let (b1, m1) = archive.get_content("tiles/imagery/12/762/1590.webp").unwrap();
        assert_eq!(b1, imagery_tile);
        assert_eq!(m1, "image/webp");

        let (b1_short, _) = archive.get_content("tiles/12/762/1590.webp").unwrap();
        assert_eq!(b1_short, imagery_tile);

        // 2. Terrain-base, terrain-lidar, and marine-s102 alias paths
        assert_eq!(
            archive.get_content("tiles/terrain-base/8/47/99.webp").unwrap().0,
            terrain_tile
        );
        assert_eq!(
            archive.get_content("tiles/terrain-lidar/14/3048/6360.webp").unwrap().0,
            lidar_tile
        );
        assert_eq!(
            archive.get_content("terrain-s102/16/100/200.webp").unwrap().0,
            s102_tile
        );
        assert_eq!(
            archive.get_content("tiles/marine-s102/16/100/200.webp").unwrap().0,
            s102_tile
        );

        // 3. Uncompressed span + zero-copy subrange (HTTP 206)
        let resolved = archive.resolve_content_entry("tiles/imagery/12/762/1590.webp").unwrap();
        let span = archive.uncompressed_blob_span(&resolved).unwrap().expect("raw tile span");
        assert_eq!(span.file_offset, off_imagery);
        assert_eq!(span.length, imagery_tile.len() as u64);
        let (sub, total) = archive.read_blob_subrange(&resolved, 5, Some(13)).unwrap();
        assert_eq!(total, imagery_tile.len() as u64);
        assert_eq!(sub, b"FAKE_WEBP");

        // 4. Zstd-framed tile decompresses cleanly via ruzstd
        let (b_zstd, _) = archive.get_content("tiles/imagery/13/1524/3180.webp").unwrap();
        assert_eq!(b_zstd, zstd_plain);

        // 5. Synthesized map-config.json & ZimRegistry summary
        let cfg = archive.read_map_config_json().expect("synthesized map-config.json");
        assert_eq!(cfg["title"], "Utah Slice Test");
        assert_eq!(cfg["region"], "us-ut");
        assert_eq!(cfg["tierZooms"]["imagery"], serde_json::json!([12, 13]));
        assert_eq!(cfg["tierZooms"]["terrain-base"], serde_json::json!([8, 8]));
        assert_eq!(cfg["tierZooms"]["marine-s102"], serde_json::json!([16, 16]));

        let reg = ZimRegistry::new();
        let summary = reg.register_path(&zim_path, None, "internal").unwrap();
        assert_eq!(summary.archive_id, "ut_slice_abcd1234");
        assert_eq!(summary.title, "Utah Slice Test");
        assert_eq!(summary.region, "us-ut");
        assert_eq!(summary.bounds, Some([-113.1, 37.2, -112.9, 37.4]));
        assert_eq!(summary.tile_count, Some(5));
        assert!(summary.has_spatial_index);
        assert_eq!(summary.layer_kind.as_deref(), Some("terrazim"));
        assert!(summary.tiers.contains(&"imagery".to_string()));
        assert!(summary.tiers.contains(&"terrain-base".to_string()));
        assert!(summary.tiers.contains(&"terrain-lidar".to_string()));
        assert!(summary.tiers.contains(&"marine-s102".to_string()));
    }

    #[test]
    fn nsmslic1_slice_rejects_missing_idx_oob_offsets_and_traversal() {
        let dir = TempDir::new().unwrap();

        // 1. Tiny valid NSMSLIC1 (< 80 bytes, matching LoopbackCoreTests.swift) works when .idx exists,
        //    and rejects cleanly when .idx is missing.
        let tiny_zim = dir.path().join("tiny_slice.zim");
        let tiny_idx = dir.path().join("tiny_slice.zim.idx");
        let mut tiny_bytes = NSMSLIC1_MAGIC.to_vec();
        tiny_bytes.extend_from_slice(b"RIFF_WEBP_19_BYTES!");
        assert!(tiny_bytes.len() < ZIM_HEADER_BYTES);
        std::fs::write(&tiny_zim, &tiny_bytes).unwrap();

        assert!(matches!(
            ZimArchive::open(&tiny_zim),
            Err(ZimError::InvalidHeader(_))
        ));

        // 2. Offset overlapping the 8-byte header MUST fail closed with Corrupt.
        let bad_hdr_idx = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "tiers": { "imagery": { "10/1/2": [4, 10] } }
        });
        std::fs::write(&tiny_idx, serde_json::to_vec(&bad_hdr_idx).unwrap()).unwrap();
        assert!(matches!(
            ZimArchive::open(&tiny_zim),
            Err(ZimError::Corrupt(_))
        ));

        // 3. Offset + length exceeding file_size MUST fail closed with Corrupt.
        let bad_oob_idx = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "tiers": { "imagery": { "10/1/2": [8, 9999] } }
        });
        std::fs::write(&tiny_idx, serde_json::to_vec(&bad_oob_idx).unwrap()).unwrap();
        assert!(matches!(
            ZimArchive::open(&tiny_zim),
            Err(ZimError::Corrupt(_))
        ));

        // 4. Traversal in tier name MUST fail closed with Corrupt.
        let bad_tier_idx = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "tiers": { "../evil": { "10/1/2": [8, 19] } }
        });
        std::fs::write(&tiny_idx, serde_json::to_vec(&bad_tier_idx).unwrap()).unwrap();
        assert!(matches!(
            ZimArchive::open(&tiny_zim),
            Err(ZimError::Corrupt(_))
        ));

        // 5. Valid tiny idx opens cleanly, and traversal paths in resolve_content_entry return NotFound.
        let good_idx = serde_json::json!({
            "schema": "terrazim.zim-idx.v1",
            "title": "Tiny Slice",
            "tiers": { "imagery": { "10/1/2": [8, 19] } }
        });
        std::fs::write(&tiny_idx, serde_json::to_vec(&good_idx).unwrap()).unwrap();
        let ok_arch = ZimArchive::open(&tiny_zim).unwrap();
        assert_eq!(
            ok_arch.get_content("tiles/imagery/10/1/2.webp").unwrap().0,
            b"RIFF_WEBP_19_BYTES!"
        );
        assert!(matches!(
            ok_arch.resolve_content_entry("../etc/passwd"),
            Err(ZimError::NotFound(_))
        ));
        assert!(matches!(
            ok_arch.resolve_content_entry("tiles/imagery/10/1/..\\2.webp"),
            Err(ZimError::NotFound(_))
        ));
    }

    #[test]
    fn terrain_with_embedded_pois_never_misclassified_and_uhd_aliases_work() {
        let dir = TempDir::new().unwrap();

        // 1. Exact production Zion/UT/CA ZIM\x04 schema: terrainBase + terrainLidar + pois!
        let zion_path = dir.path().join("terrazim_us-ut-zion.zim");
        let zion_cfg = serde_json::json!({
            "schema": "terrazim.map-config.v1",
            "title": "Zion National Park",
            "region": "us-ut-zion",
            "bounds": [-113.22, 37.14, -112.82, 37.50],
            "terrainMinZoom": 8,
            "terrainMaxZoom": 13,
            "lidarMinZoom": 14,
            "lidarMaxZoom": 15,
            "uhdLidarMaxZoom": 17,
            "hasLidar": true,
            "sources": {
                "terrainBase": "tiles/terrain-base/{z}/{x}/{y}.webp",
                "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp",
                "pois": "data/backcountry_pois.geojson"
            }
        });
        let zion_entries = vec![
            (
                b'C',
                "map-config.json".to_string(),
                "application/json".to_string(),
                serde_json::to_vec(&zion_cfg).unwrap(),
                0,
            ),
            (
                b'C',
                "coverage.geojson".to_string(),
                "application/geo+json".to_string(),
                b"{\"type\":\"FeatureCollection\",\"features\":[]}".to_vec(),
                0,
            ),
            (
                b'C',
                "tiles/terrain-lidar/16/12220/25436.webp".to_string(),
                "image/webp".to_string(),
                b"RIFF_UHD_Z16_TILE".to_vec(),
                0,
            ),
        ];
        build_synthetic_zim(&zion_path, zion_entries, vec![], &[1]);

        let (summary, _, _) = inspect_zim_summary(&zion_path).unwrap();
        assert_ne!(
            summary.layer_kind.as_deref(),
            Some("pois"),
            "Terrain pack with embedded POIs MUST NEVER be misclassified as pois"
        );
        assert_eq!(summary.layer_kind.as_deref(), Some("terrazim"));
        assert!(summary.tiers.contains(&"terrain-base".to_string()));
        assert!(summary.tiers.contains(&"terrain-lidar".to_string()));
        assert!(summary.tiers.contains(&"pois".to_string()));
        let tz = summary.tier_zooms.expect("tier_zooms");
        assert_eq!(tz["terrain-base"], serde_json::json!([8, 13]));
        assert_eq!(tz["terrain-lidar"], serde_json::json!([14, 17]));
        assert_eq!(summary.coverage_url.as_deref(), Some("coverage.geojson"));

        // Standard ZIM\x04 must also alias tiles/terrain-uhd/... -> tiles/terrain-lidar/...
        let zion_arch = ZimArchive::open(&zion_path).unwrap();
        assert_eq!(
            zion_arch
                .get_content("tiles/terrain-uhd/16/12220/25436.webp")
                .unwrap()
                .0,
            b"RIFF_UHD_Z16_TILE"
        );

        // 2. Multi-tier terrain pack with maxZoom=15 (no terrainMaxZoom) MUST NOT synthesize terrain-base [8,15]
        let state_path = dir.path().join("terrazim_us_ut.zim");
        let state_cfg = serde_json::json!({
            "schema": "terrazim.map-config.v1",
            "title": "Utah Terrain",
            "minZoom": 8,
            "maxZoom": 15,
            "hasLidar": true,
            "sources": {
                "terrainBase": "tiles/terrain-base/{z}/{x}/{y}.webp",
                "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp",
                "pois": "data/backcountry_pois.geojson"
            }
        });
        build_synthetic_zim(
            &state_path,
            vec![(
                b'C',
                "map-config.json".to_string(),
                "application/json".to_string(),
                serde_json::to_vec(&state_cfg).unwrap(),
                0,
            )],
            vec![],
            &[1],
        );
        let (st_sum, _, _) = inspect_zim_summary(&state_path).unwrap();
        assert_eq!(st_sum.layer_kind.as_deref(), Some("terrazim"));
        assert_eq!(
            st_sum.tier_zooms.as_ref().unwrap()["terrain-base"],
            serde_json::json!([8, 13])
        );
        assert_eq!(
            st_sum.tier_zooms.as_ref().unwrap()["terrain-lidar"],
            serde_json::json!([14, 15])
        );

        // 3. UHD pack with BOTH "layerType": "terrain-uhd" AND "layerKind": "terrazim" (uhd_lidar.py)
        //    under a custom filename must classify as "terrain-uhd", NOT "terrazim"!
        let custom_uhd = dir.path().join("custom_zion_pack.zim");
        let uhd_cfg = serde_json::json!({
            "schema": "terrazim.map-config.v1",
            "layerType": "terrain-uhd",
            "layerKind": "terrazim",
            "title": "Zion UHD",
            "minZoom": 16,
            "maxZoom": 17,
            "lidarMinZoom": 16,
            "lidarMaxZoom": 17,
            "uhdLidarMaxZoom": 17,
            "hasLidar": true,
            "sources": { "terrainLidar": "tiles/terrain-lidar/{z}/{x}/{y}.webp" }
        });
        build_synthetic_zim(
            &custom_uhd,
            vec![(
                b'C',
                "map-config.json".to_string(),
                "application/json".to_string(),
                serde_json::to_vec(&uhd_cfg).unwrap(),
                0,
            )],
            vec![],
            &[1],
        );
        let (uhd_sum, _, _) = inspect_zim_summary(&custom_uhd).unwrap();
        assert_eq!(uhd_sum.layer_kind.as_deref(), Some("terrain-uhd"));
        assert!(uhd_sum.tiers.contains(&"terrain-uhd".to_string()));
        assert!(uhd_sum.tiers.contains(&"terrain-lidar".to_string()));
        assert!(!uhd_sum.tiers.contains(&"terrain-base".to_string()));
    }

    #[test]
    fn streetzim_openzim_and_nsmslic1_alias_pbf_and_mvt_paths() {
        let dir = TempDir::new().unwrap();

        // 1. Standard ZIM\x04 StreetZIM storing tiles at `tiles/{z}/{x}/{y}.pbf`
        let zim_path = dir.path().join("nosignal_streets_us_ut_2026-12.zim");
        let tile_bytes = b"\x1f\x8b\x08\x00FAKE_GZIP_MVT_Z12".to_vec();
        let cfg = serde_json::json!({
            "title": "Utah OSM Streets",
            "region": "us-ut",
            "layerKind": "streets",
            "bounds": [-114.06, 36.99, -109.04, 42.01],
            "minZoom": 0,
            "maxZoom": 14
        });
        build_synthetic_zim(
            &zim_path,
            vec![
                (
                    b'C',
                    "map-config.json".to_string(),
                    "application/json".to_string(),
                    serde_json::to_vec(&cfg).unwrap(),
                    0,
                ),
                (
                    b'C',
                    "tiles/12/762/1590.pbf".to_string(),
                    "application/x-protobuf".to_string(),
                    tile_bytes.clone(),
                    0,
                ),
                (
                    b'C',
                    "tiles/streets/14/3050/6360.pbf".to_string(),
                    "application/x-protobuf".to_string(),
                    b"\x1f\x8b\x08\x00FAKE_GZIP_MVT_Z14".to_vec(),
                    0,
                ),
            ],
            vec![],
            &[1],
        );

        let (sum, _, _) = inspect_zim_summary(&zim_path).unwrap();
        assert_eq!(sum.layer_kind.as_deref(), Some("streets"));
        assert!(sum.tiers.contains(&"streets".to_string()));

        let arch = ZimArchive::open(&zim_path).unwrap();
        // Both `tiles/12/762/1590.pbf`, `tiles/streets/12/762/1590.pbf`, and `.mvt` alias work!
        assert_eq!(arch.get_content("tiles/12/762/1590.pbf").unwrap().0, tile_bytes);
        assert_eq!(
            arch.get_content("tiles/streets/12/762/1590.pbf").unwrap().0,
            tile_bytes
        );
        assert_eq!(
            arch.get_content("tiles/12/762/1590.mvt").unwrap().0,
            tile_bytes
        );
        // Reverse alias: `tiles/streets/14/...` resolves when requested via `tiles/14/...`!
        assert_eq!(
            arch.get_content("tiles/14/3050/6360.pbf").unwrap().0,
            b"\x1f\x8b\x08\x00FAKE_GZIP_MVT_Z14"
        );
    }

    #[test]
    fn routing_and_addresses_archives_classify_layer_kind_and_tiers() {
        let dir = TempDir::new().unwrap();

        let routing_path = dir.path().join("nosignal_routing_us_ut_2026-12.zim");
        let routing_cfg = serde_json::json!({
            "title": "OSM Offline Routing — Utah",
            "region": "us_ut",
            "project": "routing",
            "layerKind": "routing",
            "hasRouting": true,
            "routingModes": ["drive", "walk", "bike"],
            "bounds": [-114.053, 36.9979, -109.0411, 42.0016],
            "dataOnly": true
        });
        build_synthetic_zim(
            &routing_path,
            vec![(
                b'C',
                "map-config.json".to_string(),
                "application/json".to_string(),
                serde_json::to_vec(&routing_cfg).unwrap(),
                0,
            )],
            vec![],
            &[1],
        );
        let (r_sum, _, _) = inspect_zim_summary(&routing_path).unwrap();
        assert_eq!(r_sum.layer_kind.as_deref(), Some("routing"));
        assert!(r_sum.tiers.contains(&"routing".to_string()));
        assert!(!r_sum.tiers.contains(&"terrain-base".to_string()));

        let addr_path = dir.path().join("nosignal_addresses_us_ut_2026-12.zim");
        let addr_cfg = serde_json::json!({
            "title": "Overture Addresses — Utah",
            "region": "us_ut",
            "project": "addresses",
            "layerKind": "addresses",
            "bounds": [-114.053, 36.9979, -109.0411, 42.0016],
            "dataOnly": true
        });
        build_synthetic_zim(
            &addr_path,
            vec![(
                b'C',
                "map-config.json".to_string(),
                "application/json".to_string(),
                serde_json::to_vec(&addr_cfg).unwrap(),
                0,
            )],
            vec![],
            &[1],
        );
        let (a_sum, _, _) = inspect_zim_summary(&addr_path).unwrap();
        assert_eq!(a_sum.layer_kind.as_deref(), Some("addresses"));
        assert!(a_sum.tiers.contains(&"addresses".to_string()));
        assert!(!a_sum.tiers.contains(&"terrain-base".to_string()));
    }

    #[test]
    fn zim_registry_reloads_overwritten_archive_on_size_or_mtime_change() {
        let dir = TempDir::new().unwrap();
        let path = dir
            .path()
            .join("slice_nosignal_imagery_us_fl_z13_2026-12.zim");
        let tile1 = b"RIFF\x10\x00\x00\x00WEBPVP8 \x01\x02\x03\x04".to_vec();
        let tile2 = b"RIFF\x10\x00\x00\x00WEBPVP8 \x05\x06\x07\x08".to_vec();

        write_minimal_zim(
            &path,
            &MinimalZimMetadata {
                name: "us-fl".into(),
                title: "Florida Imagery".into(),
                region: Some("us-fl".into()),
                ..Default::default()
            },
            &[("imagery/12/1107/1717".into(), tile1.clone())],
        )
        .unwrap();

        let reg = ZimRegistry::new();
        reg.register_path(&path, None, "downloads").unwrap();
        let aid = "slice_nosignal_imagery_us_fl_z13_2026-12";
        assert!(reg
            .resolve_content_with_addenda(aid, "tiles/imagery/12/1107/1717.webp")
            .is_ok());
        assert!(reg
            .resolve_content_with_addenda(aid, "tiles/imagery/12/1107/1718.webp")
            .is_err());

        // Overwrite with expanded merged archive containing tile1 + tile2
        write_minimal_zim(
            &path,
            &MinimalZimMetadata {
                name: "us-fl".into(),
                title: "Florida Imagery".into(),
                region: Some("us-fl".into()),
                ..Default::default()
            },
            &[
                ("imagery/12/1107/1717".into(), tile1.clone()),
                ("imagery/12/1107/1718".into(), tile2.clone()),
            ],
        )
        .unwrap();

        assert!(reg.reload_if_changed(aid), "must detect overwrite and reload");
        assert!(
            !reg.reload_if_changed(aid),
            "subsequent check with unchanged file must be a no-op"
        );
        let (reloaded, entry) = reg
            .resolve_content_with_addenda(aid, "tiles/imagery/12/1107/1718.webp")
            .expect("newly added tile must resolve immediately after reload");
        assert_eq!(reloaded.archive.read_blob(&entry).unwrap(), tile2);
    }

    #[test]
    fn guess_slice_mime_type_supports_avif_and_tile_formats() {
        assert_eq!(guess_slice_mime_type("tiles/imagery/17/35432/55812.avif"), "image/avif");
        assert_eq!(guess_slice_mime_type("tiles/17/1/2.AVIF"), "image/avif");
        assert_eq!(guess_slice_mime_type("tiles/17/1/2.webp"), "image/webp");
        assert_eq!(guess_slice_mime_type("tiles/17/1/2.png"), "image/png");
        assert_eq!(guess_slice_mime_type("tiles/17/1/2.jpg"), "image/jpeg");
        assert_eq!(guess_slice_mime_type("tiles/17/1/2.jpeg"), "image/jpeg");
        assert_eq!(guess_slice_mime_type("tiles/14/1/2.pbf"), "application/x-protobuf");
        assert_eq!(guess_slice_mime_type("tiles/14/1/2.mvt"), "application/x-protobuf");
        assert_eq!(guess_slice_mime_type("map-config.json"), "application/json; charset=utf-8");
        assert_eq!(guess_slice_mime_type("blob.bin"), "application/octet-stream");
    }
}
