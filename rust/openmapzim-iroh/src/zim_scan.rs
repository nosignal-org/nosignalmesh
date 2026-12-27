//! Header-only `.zim` and `.zim.idx` metadata scanner with stat-validated caching.
//!
//! Avoids loading multi-megabyte `"tiers"` index payloads or hashing uncached archives
//! during summary, inventory, and storage API requests.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::UNIX_EPOCH,
};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Maximum prefix read from a `.zim.idx` file before the `"tiers"` boundary (8 KiB).
pub const IDX_HEADER_READ_BYTES: usize = 8 * 1024;

/// Maximum `.zim.idx` size allowed for a full-file fallback parse when `"tiers"` is absent
/// or appears after the 8 KiB prefix (2 MiB).
pub const IDX_FALLBACK_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Fixed ZIM binary header length (bytes).
pub const ZIM_HEADER_BYTES: usize = 80;

/// ZIM format magic bytes (`"ZIM\x04"`).
pub const ZIM_MAGIC: [u8; 4] = [b'Z', b'I', b'M', 0x04];

/// Parsed top-level metadata from a `.zim.idx` JSON file (excluding `"tiers"`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IdxHeaderMetadata {
    pub bounds: Option<[f64; 4]>,
    pub tile_count: Option<u64>,
    pub region: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uhd_coverage_boxes: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlays_base_packs: Option<Vec<String>>,
    pub used_fallback: bool,
    pub skipped_oversize: bool,
    pub bytes_read: u64,
}

/// Parsed 80-byte binary header of a `.zim` archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZimBinaryHeader {
    pub valid_zim_header: bool,
    pub major_version: u16,
    pub minor_version: u16,
    pub entry_count: u32,
    pub cluster_count: u32,
    pub checksum_pos: u64,
}

/// Cached stat-validated metadata for one shared file/archive and its optional `.zim.idx` sidecar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedArchiveMeta {
    pub filename: String,
    pub project: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub file_kind: String,
    pub size_bytes: u64,
    pub mtime_ns: u128,
    pub zim_header: ZimBinaryHeader,
    pub idx_present: bool,
    pub idx_filename: Option<String>,
    pub idx_bytes: u64,
    pub idx_mtime_ns: u128,
    pub idx_tile_count: Option<u64>,
    pub bounds: Option<[f64; 4]>,
    pub region: Option<String>,
    pub title: Option<String>,
}

/// Snapshot of scanner cache efficiency counters.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ZimScanStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub header_bytes_read: u64,
    pub files_scanned: u64,
}

/// Storage breakdown category matching `/api/mesh/storage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageBreakdownItem {
    pub category: String,
    pub label: String,
    pub bytes: u64,
    pub item_count: u64,
}

/// Storage summary payload matching `/api/mesh/storage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSummary {
    pub downloads_bytes: u64,
    pub regions_tiles_bytes: u64,
    pub slicer_cache_bytes: u64,
    pub slicer_cache_count: u64,
    pub mesh_state_bytes: u64,
    pub pinned_archives_bytes: u64,
    pub total_consumed_bytes: u64,
    pub disk_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_free_bytes: u64,
    pub breakdown: Vec<StorageBreakdownItem>,
}

/// Returns `true` if `path` belongs to private personal tracks excluded from public inventory.
pub fn is_private_track_path(path: &Path) -> bool {
    for component in path.components() {
        if let Some(s) = component.as_os_str().to_str() {
            if s.eq_ignore_ascii_case("private-tracks") {
                return true;
            }
        }
    }
    path.file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase().starts_with("personal_tracks"))
        .unwrap_or(false)
}

/// Returns `true` if `filename` is an internal reserved temp/sidecar suffix excluded from sharing.
pub fn is_reserved_internal_filename(filename: &str) -> bool {
    let low = filename.to_ascii_lowercase();
    low.ends_with(".part") || low.ends_with(".tmp") || low.ends_with(".nosignal.json")
}

/// Lightweight zero-dependency MIME type inference from filename extension.
pub fn infer_mime_type(filename: &str) -> &'static str {
    let low = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_ascii_lowercase();
    if low.ends_with(".zim.idx") {
        return "application/json";
    }
    if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
        return "application/gzip";
    }
    if low.ends_with(".tar.zst") || low.ends_with(".tzst") {
        return "application/zstd";
    }
    match Path::new(&low).extension().and_then(|e| e.to_str()) {
        Some("zim") => "application/x-zim",
        Some("pdf") => "application/pdf",
        Some("epub") => "application/epub+zip",
        Some("md") | Some("markdown") => "text/markdown",
        Some("txt") | Some("log") => "text/plain",
        Some("csv") => "text/csv",
        Some("json") | Some("geojson") => "application/json",
        Some("html") | Some("htm") => "text/html",
        Some("xml") => "application/xml",
        Some("mp4") | Some("m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mkv") => "video/x-matroska",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("ogg") | Some("opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("m4a") => "audio/mp4",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("tif") | Some("tiff") => "image/tiff",
        Some("gguf") | Some("onnx") | Some("safetensors") | Some("ggml") => {
            "application/octet-stream"
        }
        Some("zip") => "application/zip",
        Some("tar") => "application/x-tar",
        Some("gz") => "application/gzip",
        Some("zst") => "application/zstd",
        Some("xz") => "application/x-xz",
        Some("7z") => "application/x-7z-compressed",
        Some("gpx") => "application/gpx+xml",
        Some("kml") => "application/vnd.google-earth.kml+xml",
        Some("kmz") => "application/vnd.google-earth.kmz",
        Some("mbtiles") => "application/vnd.mapbox-vector-tile",
        Some("pmtiles") => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

/// Classifies any shared file into a canonical Tier 1 `file_kind`:
/// `zim`, `document`, `media`, `model`, `archive`, `geodata`, or `other`.
pub fn infer_file_kind(filename: &str) -> &'static str {
    let low = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_ascii_lowercase();
    if low.ends_with(".zim") {
        return "zim";
    }
    if low.ends_with(".tar.gz")
        || low.ends_with(".tgz")
        || low.ends_with(".tar.zst")
        || low.ends_with(".tzst")
        || low.ends_with(".tar.xz")
    {
        return "archive";
    }
    match Path::new(&low).extension().and_then(|e| e.to_str()) {
        Some("pdf" | "epub" | "txt" | "md" | "markdown" | "doc" | "docx" | "odt" | "rtf" | "csv" | "html" | "htm") => {
            "document"
        }
        Some("mp4" | "m4v" | "webm" | "mkv" | "mov" | "avi" | "mp3" | "ogg" | "opus" | "wav" | "flac" | "m4a" | "jpg" | "jpeg" | "png" | "webp" | "gif" | "svg" | "bmp" | "tif" | "tiff") => {
            "media"
        }
        Some("gguf" | "ggml" | "onnx" | "safetensors" | "pt" | "pth" | "ckpt" | "tflite") => {
            "model"
        }
        Some("zip" | "tar" | "gz" | "zst" | "xz" | "bz2" | "7z" | "rar" | "iso" | "dmg" | "deb" | "rpm" | "appimage" | "apk" | "ipa") => {
            "archive"
        }
        Some("gpx" | "kml" | "kmz" | "geojson" | "mbtiles" | "pmtiles" | "shp" | "gpkg" | "dem" | "hgt") => {
            "geodata"
        }
        _ => "other",
    }
}

/// Classifies an archive filename into a canonical project/category using both
/// `NoSignalMaps`/`NoSignalMesh` canonical names and legacy aliases.
pub fn infer_project(filename: &str) -> &'static str {
    let mut low = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_ascii_lowercase();
    while let Some(rest) = low.strip_prefix("slice_") {
        low = rest.to_string();
    }
    if low.starts_with("nosignal_viewer")
        || low.starts_with("nosignal_ui_")
        || low.starts_with("openmapzim_viewer")
        || low.starts_with("openmapzim_ui_")
    {
        return "viewer";
    }
    if low.starts_with("nosignal_landcover_")
        || low.starts_with("terrazim_landcover_")
        || low.starts_with("landcover_")
    {
        return "landcover";
    }
    if low.starts_with("rf_clutter_") {
        return "rf_clutter";
    }
    if low.starts_with("ham_live_")
        || low.starts_with("ham_callsigns_")
        || low.starts_with("ham_static_")
        || low.starts_with("rf_cell_deadzones_")
        || low.starts_with("nosignal_ham_")
    {
        return "ham";
    }
    if low.starts_with("nosignal_basemap")
        || low.starts_with("openmapzim_world_base")
        || low.starts_with("openmapzim_basemap")
        || low.contains("basemap")
    {
        return "basemap";
    }
    if low.starts_with("nosignal_trails")
        || low.starts_with("terrazim_trails")
        || low.starts_with("trails_")
    {
        return "trails";
    }
    if low.starts_with("pois_") || low.starts_with("nosignal_pois") {
        return "pois";
    }
    if low.starts_with("nosignal_imagery") || low.starts_with("terrazim_imagery") {
        return "imagery";
    }
    if low.starts_with("nosignal_lands") || low.starts_with("terrazim_public_lands") {
        return "boundaries";
    }
    if low.starts_with("nosignal_marine") || low.starts_with("marinezim") {
        return "marinezim";
    }
    if low.starts_with("nosignal_routing") || low.starts_with("routing_") || low.contains("_routing_") {
        return "routing";
    }
    if low.starts_with("nosignal_addresses")
        || low.starts_with("addresses_")
        || low.starts_with("overture_addresses")
        || low.contains("_addresses_")
    {
        return "addresses";
    }
    if low.starts_with("streetzim")
        || low.starts_with("osm-")
        || low.starts_with("nosignal_streets")
        || low.contains("_streets_")
    {
        return "streetzim";
    }
    if low.starts_with("nosignal_tak") {
        return "tak";
    }
    if !low.ends_with(".zim") {
        return infer_file_kind(&low);
    }
    "terrazim"
}

/// Returns `true` for broken legacy `< 4 KiB` 0-tile `slice_nosignal_{trails,pois}_*.zim`
/// empty stub archives created before tile-pyramid slicing was restricted. Filtering these
/// prevents stale 1 KB stubs from duplicating real full packs in the Layer Composer.
pub fn is_broken_legacy_slice_stub(
    filename: &str,
    size_bytes: u64,
    tile_count: Option<u64>,
) -> bool {
    if size_bytes >= 4096 {
        return false;
    }
    if tile_count.unwrap_or(0) > 0 {
        return false;
    }
    let low = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_ascii_lowercase();
    low.ends_with(".zim")
        && (low.starts_with("slice_nosignal_trails") || low.starts_with("slice_nosignal_pois"))
}

fn file_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Reads at most 80 bytes from a `.zim` file to inspect its binary header.
pub fn read_zim_binary_header(path: &Path) -> (ZimBinaryHeader, u64) {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return (ZimBinaryHeader::default(), 0),
    };
    let mut buf = [0u8; ZIM_HEADER_BYTES];
    let mut total = 0usize;
    while total < ZIM_HEADER_BYTES {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return (ZimBinaryHeader::default(), total as u64),
        }
    }
    if total < ZIM_HEADER_BYTES || buf[0..4] != ZIM_MAGIC {
        return (ZimBinaryHeader::default(), total as u64);
    }
    let major_version = u16::from_le_bytes([buf[4], buf[5]]);
    let minor_version = u16::from_le_bytes([buf[6], buf[7]]);
    let entry_count = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let cluster_count = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let checksum_pos = u64::from_le_bytes([
        buf[72], buf[73], buf[74], buf[75], buf[76], buf[77], buf[78], buf[79],
    ]);
    (
        ZimBinaryHeader {
            valid_zim_header: true,
            major_version,
            minor_version,
            entry_count,
            cluster_count,
            checksum_pos,
        },
        total as u64,
    )
}

/// Locate the byte offset of the comma preceding a top-level `"tiers"` field in a JSON prefix.
/// Ignores occurrences inside quoted string values and respects brace nesting depth.
fn find_top_level_tiers_boundary(head: &str) -> Option<usize> {
    let bytes = head.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut last_comma_at_depth1: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                if depth == 1 && head[i..].starts_with("\"tiers\"") {
                    // Confirm optional whitespace followed by ':'
                    let mut j = i + "\"tiers\"".len();
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        if let Some(comma_pos) = last_comma_at_depth1 {
                            return Some(comma_pos);
                        }
                        // "tiers" was the first key in the object -> empty header object.
                        return Some(0);
                    }
                }
                in_string = true;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 1 => last_comma_at_depth1 = Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_meta_fields(val: &Value) -> IdxHeaderMetadata {
    let mut out = IdxHeaderMetadata::default();
    let Some(obj) = val.as_object() else {
        return out;
    };
    if let Some(arr) = obj.get("bounds").and_then(Value::as_array) {
        if arr.len() == 4 {
            if let (Some(w), Some(s), Some(e), Some(n)) = (
                arr[0].as_f64(),
                arr[1].as_f64(),
                arr[2].as_f64(),
                arr[3].as_f64(),
            ) {
                out.bounds = Some([w, s, e, n]);
            }
        }
    }
    for key in ["tile_count", "tileCount", "entry_count", "total_tiles"] {
        if let Some(tc) = obj.get(key).and_then(Value::as_u64) {
            out.tile_count = Some(tc);
            break;
        }
    }
    out.region = obj
        .get("region")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    out.title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    out.version = obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    out.format = obj
        .get("format")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    for key in ["layer_type", "layerType", "layer_kind", "layerKind"] {
        if let Some(s) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.layer_kind = Some(s.to_string());
            break;
        }
    }
    for key in ["coverage_url", "coverageUrl"] {
        if let Some(s) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.coverage_url = Some(s.to_string());
            break;
        }
    }
    for key in [
        "uhd_coverage_boxes",
        "uhdCoverageBoxes",
        "coverage_boxes",
        "coverageBoxes",
        "boxes",
        "uhd_bounds",
        "uhdBounds",
    ] {
        if let Some(raw) = obj.get(key) {
            if let Some(arr) = raw.as_array() {
                if arr.len() == 4 && arr.iter().all(|v| v.as_f64().is_some()) {
                    out.uhd_coverage_boxes = Some(Value::Array(vec![raw.clone()]));
                    break;
                } else if !arr.is_empty() {
                    out.uhd_coverage_boxes = Some(raw.clone());
                    break;
                }
            }
        }
    }
    for key in ["overlays_base_packs", "overlaysBasePacks", "parent_states"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            let parsed: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !parsed.is_empty() {
                out.overlays_base_packs = Some(parsed);
                break;
            }
        }
    }
    out
}

/// Parses `.zim.idx` top-level metadata from an already-read byte prefix (e.g. from a SAF `RawFd`),
/// slicing before `"tiers"` so large tile maps are never allocated.
pub fn parse_idx_header_from_bytes(buf: &[u8]) -> Option<IdxHeaderMetadata> {
    let head = String::from_utf8_lossy(buf);
    if let Some(boundary) = find_top_level_tiers_boundary(&head) {
        if boundary == 0 {
            return Some(IdxHeaderMetadata {
                bytes_read: buf.len() as u64,
                ..Default::default()
            });
        }
        let mut prefix = String::with_capacity(boundary + 1);
        prefix.push_str(&head[..boundary]);
        prefix.push('}');
        if let Ok(val) = serde_json::from_str::<Value>(&prefix) {
            let mut meta = extract_meta_fields(&val);
            meta.bytes_read = buf.len() as u64;
            return Some(meta);
        }
    }
    if let Ok(val) = serde_json::from_slice::<Value>(buf) {
        let mut meta = extract_meta_fields(&val);
        meta.used_fallback = true;
        meta.bytes_read = buf.len() as u64;
        return Some(meta);
    }
    None
}

/// Read top-level metadata from a `.zim.idx` JSON file without loading large `"tiers"` maps.
///
/// Strategy:
/// 1. Read at most [`IDX_HEADER_READ_BYTES`] (8 KiB) and slice before `"tiers"`.
/// 2. If `"tiers"` is not present in the 8 KiB prefix and `file_size <= 2 MiB`, fall back to
///    parsing the whole JSON document and discarding `"tiers"` immediately.
/// 3. If `file_size > 2 MiB` and `"tiers"` was not in the first 8 KiB, return empty metadata
///    with `skipped_oversize = true` so callers never allocate or block on huge index files.
pub fn read_idx_header_metadata(idx_path: &Path, known_size: Option<u64>) -> IdxHeaderMetadata {
    let file_size = match known_size {
        Some(sz) => sz,
        None => match fs::metadata(idx_path) {
            Ok(m) => m.len(),
            Err(_) => return IdxHeaderMetadata::default(),
        },
    };
    let mut f = match File::open(idx_path) {
        Ok(f) => f,
        Err(_) => return IdxHeaderMetadata::default(),
    };
    let mut buf = vec![0u8; IDX_HEADER_READ_BYTES.min(file_size as usize)];
    let mut n_read = 0usize;
    while n_read < buf.len() {
        match f.read(&mut buf[n_read..]) {
            Ok(0) => break,
            Ok(n) => n_read += n,
            Err(_) => return IdxHeaderMetadata::default(),
        }
    }
    buf.truncate(n_read);
    let head = String::from_utf8_lossy(&buf);

    if let Some(boundary) = find_top_level_tiers_boundary(&head) {
        if boundary == 0 {
            return IdxHeaderMetadata {
                bytes_read: n_read as u64,
                ..Default::default()
            };
        }
        let mut prefix = String::with_capacity(boundary + 1);
        prefix.push_str(&head[..boundary]);
        prefix.push('}');
        if let Ok(val) = serde_json::from_str::<Value>(&prefix) {
            let mut meta = extract_meta_fields(&val);
            meta.bytes_read = n_read as u64;
            return meta;
        }
    }

    if file_size <= IDX_FALLBACK_MAX_BYTES {
        drop(f);
        if let Ok(raw) = fs::read(idx_path) {
            let total_read = (n_read + raw.len()) as u64;
            if let Ok(val) = serde_json::from_slice::<Value>(&raw) {
                let mut meta = extract_meta_fields(&val);
                meta.used_fallback = true;
                meta.bytes_read = total_read;
                return meta;
            }
        }
        return IdxHeaderMetadata {
            bytes_read: n_read as u64,
            ..Default::default()
        };
    }

    IdxHeaderMetadata {
        skipped_oversize: true,
        bytes_read: n_read as u64,
        ..Default::default()
    }
}

/// Thread-safe, stat-validated cache of header-only `.zim` and `.zim.idx` metadata.
pub struct ZimScanCache {
    entries: RwLock<HashMap<PathBuf, CachedArchiveMeta>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    header_bytes_read: AtomicU64,
    files_scanned: AtomicU64,
}

impl Default for ZimScanCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ZimScanCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            header_bytes_read: AtomicU64::new(0),
            files_scanned: AtomicU64::new(0),
        }
    }

    pub fn stats(&self) -> ZimScanStats {
        ZimScanStats {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            header_bytes_read: self.header_bytes_read.load(Ordering::Relaxed),
            files_scanned: self.files_scanned.load(Ordering::Relaxed),
        }
    }

    /// Scans `downloads_dir` using cached `(size, mtime_ns)` metadata, reading only small
    /// binary/JSON headers for new or modified `.zim` archives and lightweight stat/MIME metadata
    /// for any other eligible non-private shared file. Never hashes file contents.
    pub fn scan_dir(&self, downloads_dir: &Path) -> Vec<CachedArchiveMeta> {
        if !downloads_dir.is_dir() {
            return Vec::new();
        }
        let mut item_paths: Vec<PathBuf> = match fs::read_dir(downloads_dir) {
            Ok(rd) => rd
                .filter_map(|e| e.ok().map(|v| v.path()))
                .filter(|p| {
                    if !p.is_file() || is_private_track_path(p) {
                        return false;
                    }
                    let name = match p.file_name().and_then(|s| s.to_str()) {
                        Some(n) => n,
                        None => return false,
                    };
                    let low = name.to_ascii_lowercase();
                    !name.starts_with('.')
                        && !is_reserved_internal_filename(&low)
                        && !low.ends_with(".zim.idx")
                })
                .collect(),
            Err(_) => return Vec::new(),
        };
        item_paths.sort();

        let mut results = Vec::with_capacity(item_paths.len());
        let mut next_cache: HashMap<PathBuf, CachedArchiveMeta> =
            HashMap::with_capacity(item_paths.len());

        for zpath in item_paths {
            let zmeta = match fs::metadata(&zpath) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let size_bytes = zmeta.len();
            let mtime_ns = file_mtime_ns(&zmeta);
            let filename = zpath
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let is_zim = filename.to_ascii_lowercase().ends_with(".zim");

            let idx_path = PathBuf::from(format!("{}.idx", zpath.display()));
            let (idx_present, idx_bytes, idx_mtime_ns) = if is_zim {
                match fs::metadata(&idx_path) {
                    Ok(im) if im.is_file() => (true, im.len(), file_mtime_ns(&im)),
                    _ => (false, 0, 0),
                }
            } else {
                (false, 0, 0)
            };

            if let Some(cached) = self.entries.read().get(&zpath) {
                if cached.size_bytes == size_bytes
                    && cached.mtime_ns == mtime_ns
                    && cached.idx_present == idx_present
                    && cached.idx_bytes == idx_bytes
                    && cached.idx_mtime_ns == idx_mtime_ns
                {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let cloned = cached.clone();
                    next_cache.insert(zpath, cloned.clone());
                    results.push(cloned);
                    continue;
                }
            }

            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            self.files_scanned.fetch_add(1, Ordering::Relaxed);

            let (zim_header, z_bytes_read) = if is_zim {
                read_zim_binary_header(&zpath)
            } else {
                (ZimBinaryHeader::default(), 0)
            };
            let idx_meta = if idx_present {
                read_idx_header_metadata(&idx_path, Some(idx_bytes))
            } else {
                IdxHeaderMetadata::default()
            };
            if is_zim && is_broken_legacy_slice_stub(&filename, size_bytes, idx_meta.tile_count) {
                continue;
            }
            self.header_bytes_read
                .fetch_add(z_bytes_read + idx_meta.bytes_read, Ordering::Relaxed);

            let mime_type = infer_mime_type(&filename).to_string();
            let file_kind = infer_file_kind(&filename).to_string();
            let entry = CachedArchiveMeta {
                project: infer_project(&filename).to_string(),
                mime_type,
                file_kind,
                idx_filename: if idx_present {
                    Some(format!("{filename}.idx"))
                } else {
                    None
                },
                filename,
                size_bytes,
                mtime_ns,
                zim_header,
                idx_present,
                idx_bytes,
                idx_mtime_ns,
                idx_tile_count: idx_meta.tile_count,
                bounds: idx_meta.bounds,
                region: idx_meta.region,
                title: idx_meta.title,
            };
            next_cache.insert(zpath, entry.clone());
            results.push(entry);
        }

        {
            let mut guard = self.entries.write();
            guard.retain(|p, _| !p.starts_with(downloads_dir) || next_cache.contains_key(p));
            guard.extend(next_cache);
        }
        results
    }

    /// Returns the `/api/mesh/inventory` JSON payload using cached header-only metadata and any
    /// already-known BLAKE3 roots from the node's `BlobStore` index (never hashes uncached files).
    pub fn build_inventory_payload(
        &self,
        downloads_dir: Option<&Path>,
        known_roots_by_filename: &HashMap<String, (String, usize, usize, bool)>,
        short_id: &str,
        advertise_addr: &str,
    ) -> Value {
        let scanned = downloads_dir.map(|d| self.scan_dir(d)).unwrap_or_default();
        let mut archives = Vec::with_capacity(scanned.len());
        let mut verified_count = 0usize;

        for meta in scanned {
            let (blake3_root, chunk_count, verified_chunks, complete) = known_roots_by_filename
                .get(&meta.filename)
                .cloned()
                .unwrap_or_else(|| (String::new(), 0, 0, false));
            if complete {
                verified_count += 1;
            }
            let ticket = if !blake3_root.is_empty() {
                let addr = if advertise_addr.trim().is_empty() {
                    "127.0.0.1:8094"
                } else {
                    advertise_addr.trim()
                };
                format!("nosignalmesh://{short_id}@{addr}/{blake3_root}")
            } else {
                String::new()
            };
            archives.push(json!({
                "filename": meta.filename,
                "project": meta.project,
                "mime_type": meta.mime_type,
                "file_kind": meta.file_kind,
                "region": meta.region,
                "title": meta.title,
                "size_bytes": meta.size_bytes,
                "blake3_root": blake3_root,
                "chunk_count": chunk_count,
                "verified_chunks": verified_chunks,
                "idx_present": meta.idx_present,
                "idx_filename": meta.idx_filename,
                "idx_bytes": meta.idx_bytes,
                "idx_tile_count": meta.idx_tile_count,
                "bounds": meta.bounds,
                "valid_zim_header": meta.zim_header.valid_zim_header,
                "pinned": true,
                "complete": complete,
                "ticket": ticket,
                "download_url": format!("/downloads/{}", meta.filename),
            }));
        }

        let stats = self.stats();
        json!({
            "schema": "nosignalmesh.inventory.v1",
            "archive_count": archives.len(),
            "verified_count": verified_count,
            "cache_hits": stats.cache_hits,
            "cache_misses": stats.cache_misses,
            "archives": archives,
        })
    }
}

/// Stat-only recursive directory size and file count (never reads file contents).
pub fn dir_size_and_count(root: &Path, excludes: &[&Path]) -> (u64, u64) {
    if !root.is_dir() {
        return (0, 0);
    }
    let canon_excludes: Vec<PathBuf> = excludes
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();
    let mut total_bytes = 0u64;
    let mut item_count = 0u64;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if let Ok(canon) = fs::canonicalize(&dir) {
            if canon_excludes.iter().any(|ex| canon.starts_with(ex)) {
                continue;
            }
        }
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    item_count = item_count.saturating_add(1);
                }
            }
        }
    }
    (total_bytes, item_count)
}

/// Computes `/api/mesh/storage` summary purely from filesystem stat metadata (zero hashing).
pub fn compute_storage_summary(
    downloads_dir: Option<&Path>,
    state_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    blob_store_used_bytes: u64,
    max_storage_mib: u64,
) -> Value {
    let (downloads_bytes, downloads_count) = downloads_dir
        .map(|d| dir_size_and_count(d, &[]))
        .unwrap_or((0, 0));
    let (mesh_state_bytes, mesh_state_count) = state_dir
        .map(|d| dir_size_and_count(d, &[]))
        .unwrap_or((0, 0));
    let (slicer_cache_bytes, slicer_cache_count) = cache_dir
        .map(|d| dir_size_and_count(d, &[]))
        .unwrap_or((0, 0));

    let mut pinned_archives_bytes = 0u64;
    if let Some(ddir) = downloads_dir {
        if let Ok(rd) = fs::read_dir(ddir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file()
                    && !is_private_track_path(&p)
                    && p.extension().and_then(|s| s.to_str()) == Some("zim")
                {
                    if let Ok(m) = fs::metadata(&p) {
                        pinned_archives_bytes = pinned_archives_bytes.saturating_add(m.len());
                    }
                }
            }
        }
    }

    let regions_tiles_bytes = 0u64;
    let total_consumed_bytes = downloads_bytes
        .saturating_add(regions_tiles_bytes)
        .saturating_add(slicer_cache_bytes)
        .saturating_add(mesh_state_bytes);

    let used_bytes = blob_store_used_bytes.max(downloads_bytes);
    let used_mib = ((used_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0;
    let used_pct = if max_storage_mib > 0 {
        ((used_mib / max_storage_mib as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    json!({
        "downloads_bytes": downloads_bytes,
        "regions_tiles_bytes": regions_tiles_bytes,
        "slicer_cache_bytes": slicer_cache_bytes,
        "slicer_cache_count": slicer_cache_count,
        "mesh_state_bytes": mesh_state_bytes,
        "pinned_archives_bytes": pinned_archives_bytes,
        "total_consumed_bytes": total_consumed_bytes,
        "storage_budget": {
            "max_storage_mib": max_storage_mib,
            "used_bytes": used_bytes,
            "used_mib": used_mib,
            "used_pct": used_pct,
        },
        "breakdown": [
            {
                "category": "downloads",
                "label": "ZIM & .zim.idx Archives",
                "bytes": downloads_bytes,
                "item_count": downloads_count,
            },
            {
                "category": "regions_tiles",
                "label": "Terrain & Region Tiles",
                "bytes": regions_tiles_bytes,
                "item_count": 0,
            },
            {
                "category": "slicer_cache",
                "label": "Mission Slicer Cache",
                "bytes": slicer_cache_bytes,
                "item_count": slicer_cache_count,
            },
            {
                "category": "mesh_state",
                "label": "Mesh Node State & Cache",
                "bytes": mesh_state_bytes,
                "item_count": mesh_state_count,
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn idx_header_scan_stops_before_huge_tiers_payload() {
        let dir = TempDir::new().unwrap();
        let idx_path = dir.path().join("nosignal_terrain_demo.zim.idx");
        {
            let mut f = File::create(&idx_path).unwrap();
            let header = r#"{"format":"zim.idx.v1","region":"demo-ridge","title":"Demo Ridge","bounds":[-112.2,37.5,-112.0,37.7],"tile_count":42100,"note":"mentions \"tiers\": inside string","tiers":{"#;
            f.write_all(header.as_bytes()).unwrap();
            // Append > 3 MiB of synthetic tiers entries to exceed IDX_FALLBACK_MAX_BYTES.
            let chunk = vec![b'0'; 64 * 1024];
            for _ in 0..52 {
                f.write_all(&chunk).unwrap();
            }
            f.write_all(b"}}").unwrap();
        }
        let file_len = fs::metadata(&idx_path).unwrap().len();
        assert!(file_len > 3 * 1024 * 1024);

        let meta = read_idx_header_metadata(&idx_path, None);
        assert_eq!(meta.region.as_deref(), Some("demo-ridge"));
        assert_eq!(meta.title.as_deref(), Some("Demo Ridge"));
        assert_eq!(meta.tile_count, Some(42100));
        assert_eq!(meta.bounds, Some([-112.2, 37.5, -112.0, 37.7]));
        assert!(!meta.used_fallback);
        assert!(!meta.skipped_oversize);
        assert!(meta.bytes_read <= IDX_HEADER_READ_BYTES as u64);
    }

    #[test]
    fn idx_fallback_respects_2mib_cap() {
        let dir = TempDir::new().unwrap();
        // Small JSON without "tiers" uses fallback.
        let small = dir.path().join("small.zim.idx");
        fs::write(&small, r#"{"region":"tiny","tile_count":7}"#).unwrap();
        let meta_small = read_idx_header_metadata(&small, None);
        assert_eq!(meta_small.region.as_deref(), Some("tiny"));
        assert_eq!(meta_small.tile_count, Some(7));
        assert!(meta_small.used_fallback);

        // Oversize file (> 2 MiB) without "tiers" in prefix is skipped safely.
        let huge = dir.path().join("huge.zim.idx");
        {
            let mut f = File::create(&huge).unwrap();
            f.write_all(b"{\"pad\":\"").unwrap();
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..40 {
                f.write_all(&chunk).unwrap();
            }
            f.write_all(b"\",\"tile_count\":99}").unwrap();
        }
        let meta_huge = read_idx_header_metadata(&huge, None);
        assert!(meta_huge.skipped_oversize);
        assert!(meta_huge.bytes_read <= IDX_HEADER_READ_BYTES as u64);
        assert_eq!(meta_huge.tile_count, None);
    }

    #[test]
    fn zim_scan_cache_reuses_stat_metadata_and_reads_80b_header() {
        let dir = TempDir::new().unwrap();
        let zim_path = dir.path().join("nosignal_terrain_sample_2026-12.zim");
        let mut hdr = [0u8; 80];
        hdr[0..4].copy_from_slice(&ZIM_MAGIC);
        hdr[4..6].copy_from_slice(&6u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&2u16.to_le_bytes());
        hdr[24..28].copy_from_slice(&123u32.to_le_bytes());
        hdr[28..32].copy_from_slice(&9u32.to_le_bytes());
        fs::write(&zim_path, hdr).unwrap();
        fs::write(
            dir.path().join("nosignal_terrain_sample_2026-12.zim.idx"),
            r#"{"region":"sample","tile_count":50,"bounds":[-1,0,1,2],"tiers":{"0":{}}}"#,
        )
        .unwrap();

        let cache = ZimScanCache::new();
        let first = cache.scan_dir(dir.path());
        assert_eq!(first.len(), 1);
        assert!(first[0].zim_header.valid_zim_header);
        assert_eq!(first[0].zim_header.major_version, 6);
        assert_eq!(first[0].zim_header.entry_count, 123);
        assert_eq!(first[0].idx_tile_count, Some(50));
        assert_eq!(cache.stats().cache_misses, 1);
        assert_eq!(cache.stats().cache_hits, 0);
        let bytes_after_first = cache.stats().header_bytes_read;
        assert!(bytes_after_first > 0);

        let second = cache.scan_dir(dir.path());
        assert_eq!(second.len(), 1);
        assert_eq!(cache.stats().cache_hits, 1);
        assert_eq!(cache.stats().header_bytes_read, bytes_after_first);
    }

    #[test]
    fn infer_project_supports_canonical_and_legacy_names() {
        assert_eq!(infer_project("nosignal_terrain_west_1m_2026-12.zim"), "terrazim");
        assert_eq!(infer_project("nosignal_viewer_core_2026-12.zim"), "viewer");
        assert_eq!(infer_project("nosignal_ui_marine_2026-12.zim"), "viewer");
        assert_eq!(infer_project("openmapzim_viewer.zim"), "viewer");
        assert_eq!(infer_project("nosignal_basemap_world_2026-12.zim"), "basemap");
        assert_eq!(infer_project("nosignal_marine_pacific_2026-12.zim"), "marinezim");
        assert_eq!(infer_project("osm-united-states-2026-11-05.zim"), "streetzim");
        assert_eq!(infer_project("nosignal_tak_aoi_2026-12.zip"), "tak");
        assert_eq!(infer_project("nosignal_ui_ham_2026-12.zim"), "viewer");
        assert_eq!(infer_project("openmapzim_ui_ham_2026-12.zim"), "viewer");
        assert_eq!(infer_project("ham_live_na_2026-12.zim"), "ham");
        assert_eq!(infer_project("ham_callsigns_na.zim"), "ham");
        assert_eq!(infer_project("ham_static_na_2026-12.zim"), "ham");
        assert_eq!(infer_project("rf_cell_deadzones_us.zim"), "ham");
        assert_eq!(infer_project("nosignal_ham_na_2026-12.zim"), "ham");
        assert_eq!(infer_project("rf_clutter_na_2026-12.zim"), "rf_clutter");
        assert_eq!(infer_project("nosignal_landcover_us_ca.zim"), "landcover");
        assert_eq!(infer_project("nosignal_routing_us_ut_2026-12.zim"), "routing");
        assert_eq!(infer_project("nosignal_routing_us_highways_2026-12.zim"), "routing");
        assert_eq!(infer_project("nosignal_addresses_us_ut_2026-12.zim"), "addresses");
        // Sliced archive prefixes (`slice_*`) must preserve exact underlying project
        assert_eq!(infer_project("slice_nosignal_imagery_us_fl_z13_2026-12.zim"), "imagery");
        assert_eq!(infer_project("slice_nosignal_trails_fed_us_fl_2026-12.zim"), "trails");
        assert_eq!(infer_project("slice_nosignal_trails_osm_us_fl_2026-12.zim"), "trails");
        assert_eq!(infer_project("slice_nosignal_pois_core_us_fl_2026-12.zim"), "pois");
        assert_eq!(infer_project("slice_nosignal_pois_osm_us_fl_2026-12.zim"), "pois");
        assert_eq!(infer_project("slice_nosignal_streets_us_fl_2026-12.zim"), "streetzim");
        assert_eq!(infer_project("slice_terrazim_us_fl.zim"), "terrazim");
        assert_eq!(infer_project("slice_nosignal_lands_us_fl_2026-12.zim"), "boundaries");
        assert_eq!(infer_project("slice_nosignal_marine_us_fl_2026-12.zim"), "marinezim");

        assert!(is_broken_legacy_slice_stub(
            "slice_nosignal_trails_fed_us_fl_2026-12.zim",
            1026,
            Some(0)
        ));
        assert!(is_broken_legacy_slice_stub(
            "slice_nosignal_pois_core_us_fl_2026-12.zim",
            999,
            None
        ));
        assert!(!is_broken_legacy_slice_stub(
            "slice_nosignal_trails_fed_us_fl_2026-12.zim",
            8192,
            Some(0)
        ));
        assert!(!is_broken_legacy_slice_stub(
            "nosignal_trails_fed_us_fl_2026-12.zim",
            1026,
            Some(0)
        ));
        assert!(!is_broken_legacy_slice_stub(
            "slice_nosignal_imagery_us_fl_z13_2026-12.zim",
            1026,
            Some(0)
        ));
    }
}
