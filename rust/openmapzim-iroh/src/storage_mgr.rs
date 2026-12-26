use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use futures_lite::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    metrics_db::is_enospc_io,
    policy::PolicyUpdate,
    sidecar::{import_downloads_dir, SidecarState},
    ticket::OpenMapZimTicket,
    zim_scan::{
        dir_size_and_count, infer_file_kind, infer_mime_type, is_private_track_path,
        is_reserved_internal_filename,
    },
};

const STORAGE_CONFIG_FILE: &str = "storage_config.json";
pub const FILE_METADATA_FILE: &str = "file_metadata.json";
pub const ITEM_META_SCHEMA_V1: &str = "nosignalmesh.item-meta.v1";
pub const MAX_ITEM_METADATA_BYTES: usize = 4096;
pub const MAX_ITEM_METADATA_TAGS: usize = 12;
pub const MAX_ITEM_METADATA_TAG_LEN: usize = 32;
const FORBIDDEN_ROOTS: &[&str] = &[
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/var/run",
    "/run",
    "/System",
    "/Library",
    "/private/etc",
    "/private/var/run",
];
const FORBIDDEN_WINDOWS_PREFIXES: &[&str] = &[
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
];
/// Hard single-file upload ceiling (16 GiB) to prevent unbounded disk exhaustion.
pub const MAX_SINGLE_UPLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;

static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageConfigFile {
    pub downloads_dir: Option<String>,
    #[serde(default)]
    pub extra_scan_dirs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareDirStatus {
    pub path: String,
    pub role: String,
    pub exists: bool,
    pub writable: bool,
    pub filesystem_hint: String,
    pub archive_count: u64,
    pub bytes: u64,
    pub disk_free_bytes: u64,
    pub disk_total_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct TimeseriesQuery {
    pub window: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct StorageConfigUpdateRequest {
    pub downloads_dir: Option<String>,
    pub extra_scan_dirs: Option<Vec<String>>,
    pub max_storage_mib: Option<u64>,
    #[serde(default)]
    pub create_if_missing: bool,
}

#[derive(Debug, Deserialize)]
pub struct UploadQuery {
    pub overwrite: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteQuery {
    pub delete_idx: Option<String>,
}

/// Human-readable sidecar metadata for any shared file (`nosignalmesh.item-meta.v1`),
/// persisted outside blob bytes in `<state_dir>/file_metadata.json` (`0600`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemMetadataV1 {
    pub schema: String,
    #[serde(default)]
    pub blake3_root: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default = "default_item_visibility")]
    pub visibility: String,
    pub created_at: String,
    pub updated_at: String,
}

fn default_item_visibility() -> String {
    "link_only".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileMetadataStoreFile {
    #[serde(default)]
    pub items: HashMap<String, ItemMetadataV1>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ItemMetadataUpdateRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub tags: Option<Vec<String>>,
    pub mime_type: Option<String>,
    pub license: Option<String>,
    pub author: Option<String>,
    pub visibility: Option<String>,
}

pub fn load_file_metadata_store(state_dir: &Path) -> FileMetadataStoreFile {
    let path = state_dir.join(FILE_METADATA_FILE);
    let Ok(raw) = fs::read_to_string(path) else {
        return FileMetadataStoreFile::default();
    };
    serde_json::from_str::<FileMetadataStoreFile>(&raw).unwrap_or_default()
}

pub fn lookup_item_metadata<'a>(
    store: &'a FileMetadataStoreFile,
    blake3_root: &str,
    filename: &str,
) -> Option<&'a ItemMetadataV1> {
    if !blake3_root.is_empty() {
        if let Some(m) = store.items.get(blake3_root) {
            return Some(m);
        }
    }
    if let Some(m) = store.items.get(filename) {
        return Some(m);
    }
    store.items.values().find(|m| m.filename == filename)
}

pub fn save_file_metadata_store_atomic(
    state_dir: &Path,
    store: &FileMetadataStoreFile,
) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = state_dir.join(format!(".{FILE_METADATA_FILE}.{pid}.{seq}.tmp"));
    let final_path = state_dir.join(FILE_METADATA_FILE);
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    {
        let mut f = File::create(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn clean_opt_field(
    raw: Option<String>,
    field: &str,
    max_len: usize,
) -> Result<Option<String>, (StatusCode, String)> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_len {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Field '{field}' exceeds {max_len} characters."),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Field '{field}' contains invalid control characters."),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn build_validated_item_metadata(
    existing: Option<&ItemMetadataV1>,
    filename: &str,
    blake3_root: &str,
    req: ItemMetadataUpdateRequest,
) -> Result<ItemMetadataV1, (StatusCode, String)> {
    let visibility = match req.visibility {
        Some(v) => {
            let norm = v.trim().to_ascii_lowercase();
            if norm != "link_only" && norm != "catalog" {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Field 'visibility' must be 'link_only' or 'catalog'.".to_string(),
                ));
            }
            norm
        }
        None => existing
            .map(|e| e.visibility.clone())
            .unwrap_or_else(default_item_visibility),
    };

    let tags = match req.tags {
        Some(raw_tags) => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for t in raw_tags {
                let cleaned = t.trim();
                if cleaned.is_empty() {
                    continue;
                }
                if cleaned.chars().count() > MAX_ITEM_METADATA_TAG_LEN {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!(
                            "Tag '{cleaned}' exceeds {MAX_ITEM_METADATA_TAG_LEN} characters."
                        ),
                    ));
                }
                if cleaned.chars().any(|c| c.is_control()) {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Tags must not contain control characters.".to_string(),
                    ));
                }
                let key = cleaned.to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(cleaned.to_string());
                }
            }
            if out.len() > MAX_ITEM_METADATA_TAGS {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("At most {MAX_ITEM_METADATA_TAGS} tags are allowed."),
                ));
            }
            out
        }
        None => existing.map(|e| e.tags.clone()).unwrap_or_default(),
    };

    let title = if req.title.is_some() {
        clean_opt_field(req.title, "title", 200)?
    } else {
        existing.and_then(|e| e.title.clone())
    };
    let description = if req.description.is_some() {
        clean_opt_field(req.description, "description", 1024)?
    } else {
        existing.and_then(|e| e.description.clone())
    };
    let category = if req.category.is_some() {
        clean_opt_field(req.category, "category", 64)?
    } else {
        existing
            .and_then(|e| e.category.clone())
            .or_else(|| Some(infer_file_kind(filename).to_string()))
    };
    let mime_type = if req.mime_type.is_some() {
        clean_opt_field(req.mime_type, "mime_type", 128)?
    } else {
        existing
            .and_then(|e| e.mime_type.clone())
            .or_else(|| Some(infer_mime_type(filename).to_string()))
    };
    let license = if req.license.is_some() {
        clean_opt_field(req.license, "license", 64)?
    } else {
        existing.and_then(|e| e.license.clone())
    };
    let author = if req.author.is_some() {
        clean_opt_field(req.author, "author", 128)?
    } else {
        existing.and_then(|e| e.author.clone())
    };

    let now = Utc::now().to_rfc3339();
    let item = ItemMetadataV1 {
        schema: ITEM_META_SCHEMA_V1.to_string(),
        blake3_root: blake3_root.to_string(),
        filename: filename.to_string(),
        title,
        description,
        category,
        tags,
        mime_type,
        license,
        author,
        visibility,
        created_at: existing
            .map(|e| e.created_at.clone())
            .unwrap_or_else(|| now.clone()),
        updated_at: now,
    };

    let encoded_len = serde_json::to_vec(&item)
        .map(|b| b.len())
        .unwrap_or(MAX_ITEM_METADATA_BYTES + 1);
    if encoded_len > MAX_ITEM_METADATA_BYTES {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "Item metadata JSON exceeds {MAX_ITEM_METADATA_BYTES} bytes ({encoded_len} bytes)."
            ),
        ));
    }
    Ok(item)
}

fn json_err(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": msg.into(),
            "code": code,
        })),
    )
        .into_response()
}

pub fn load_storage_config(state_dir: &Path) -> Option<StorageConfigFile> {
    let path = state_dir.join(STORAGE_CONFIG_FILE);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<StorageConfigFile>(&raw).ok()
}

pub fn save_storage_config_atomic(state_dir: &Path, cfg: &StorageConfigFile) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = state_dir.join(format!(".{STORAGE_CONFIG_FILE}.{pid}.{seq}.tmp"));
    let final_path = state_dir.join(STORAGE_CONFIG_FILE);
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn check_forbidden_root(normalized_str: &str) -> Result<(), (StatusCode, String)> {
    let slash_lower = normalized_str.replace('\\', "/").to_ascii_lowercase();
    for forbidden in FORBIDDEN_ROOTS {
        let f_low = forbidden.to_ascii_lowercase();
        if *forbidden == "/" {
            if slash_lower == "/" {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "System root '/' is not allowed as a storage directory.".to_string(),
                ));
            }
        } else if slash_lower == f_low || slash_lower.starts_with(&format!("{f_low}/")) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Sensitive system directory '{forbidden}' is not allowed."),
            ));
        }
    }
    for win_prefix in FORBIDDEN_WINDOWS_PREFIXES {
        if slash_lower == *win_prefix || slash_lower.starts_with(&format!("{win_prefix}/")) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Sensitive Windows system directory '{win_prefix}' is not allowed."),
            ));
        }
    }
    Ok(())
}

pub fn validate_directory_path(raw: &str, create_if_missing: bool) -> Result<PathBuf, (StatusCode, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Directory path must not be empty.".to_string(),
        ));
    }
    if trimmed.contains('\0') {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Directory path must not contain NUL bytes.".to_string(),
        ));
    }

    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Directory path must be absolute: {trimmed}"),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "Directory path must not contain '..' traversal segments.".to_string(),
            ));
        }
    }

    let normalized_str = normalize_path_str(&path);
    check_forbidden_root(&normalized_str)?;

    if path.exists() {
        if !path.is_dir() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Path exists but is not a directory: {trimmed}"),
            ));
        }
        // Canonicalize BEFORE final forbidden-root check so symlinks to /etc, /System, etc. cannot bypass.
        let canon = fs::canonicalize(&path).map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Failed to canonicalize directory '{trimmed}': {e}"),
            )
        })?;
        check_forbidden_root(&normalize_path_str(&canon))?;
        return Ok(canon);
    }

    if create_if_missing {
        let mut ancestor = path.parent();
        let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
        if let Some(name) = path.file_name() {
            missing_tail.push(name.to_os_string());
        }
        while let Some(p) = ancestor {
            if p.exists() {
                if !p.is_dir() {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Parent path is not a directory: {}", p.display()),
                    ));
                }
                let canon_anc = fs::canonicalize(p).map_err(|e| {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Failed to canonicalize ancestor '{}': {e}", p.display()),
                    )
                })?;
                let mut resolved = canon_anc;
                for seg in missing_tail.iter().rev() {
                    resolved.push(seg);
                }
                check_forbidden_root(&normalize_path_str(&resolved))?;
                if !check_dir_writable(p) {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Parent directory is not writable: {}", p.display()),
                    ));
                }
                break;
            }
            if let Some(name) = p.file_name() {
                missing_tail.push(name.to_os_string());
            }
            ancestor = p.parent();
        }
        fs::create_dir_all(&path).map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Failed to create directory '{trimmed}': {e}"),
            )
        })?;
        let canon = fs::canonicalize(&path).unwrap_or(path);
        check_forbidden_root(&normalize_path_str(&canon))?;
        return Ok(canon);
    }

    Err((
        StatusCode::UNPROCESSABLE_ENTITY,
        format!("Directory does not exist: {trimmed} (enable 'Create if missing' to create it)"),
    ))
}

fn normalize_path_str(path: &Path) -> String {
    let mut out = PathBuf::new();
    for c in path.components() {
        out.push(c);
    }
    let s = out.to_string_lossy().to_string();
    if s.len() > 1 && s.ends_with('/') {
        s.trim_end_matches('/').to_string()
    } else {
        s
    }
}

pub fn validate_safe_pack_filename(raw: &str) -> Result<String, (StatusCode, String)> {
    let name = raw.trim();
    if name.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Filename must not be empty.".to_string(),
        ));
    }
    if name.len() > 240 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Filename exceeds 240 characters.".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains('\0') {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Filename must be a basename without path separators or '..'.".to_string(),
        ));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Filename contains invalid control characters.".to_string(),
        ));
    }
    if name.starts_with('.') {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Hidden filenames starting with '.' are not allowed.".to_string(),
        ));
    }
    let low = name.to_ascii_lowercase();
    if low.starts_with("personal_tracks") || low == "private-tracks" || low.starts_with("private-tracks") {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Personal track filenames are reserved and cannot be uploaded or shared here."
                .to_string(),
        ));
    }
    if is_reserved_internal_filename(&low) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Reserved temporary/internal sidecar suffixes (.part, .tmp, .nosignal.json) are not allowed."
                .to_string(),
        ));
    }
    Ok(name.to_string())
}

/// Returns `true` if `name` passes the Tier 1 safety denylist for shared/indexed files.
pub fn is_eligible_shared_filename(name: &str) -> bool {
    validate_safe_pack_filename(name).is_ok()
}

pub fn check_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let probe = dir.join(format!(".nosignal-write-probe-{pid}-{seq}"));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn detect_filesystem_hint(path: &Path) -> String {
    if !path.exists() {
        return "unknown".to_string();
    }
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let mut best_len = 0usize;
        let mut best_fs = String::new();
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let _dev = parts.next();
            let Some(mnt_point) = parts.next() else {
                continue;
            };
            let Some(fstype) = parts.next() else {
                continue;
            };
            let mnt_path = Path::new(mnt_point);
            if target.starts_with(mnt_path) && mnt_point.len() >= best_len {
                best_len = mnt_point.len();
                best_fs = fstype.to_ascii_lowercase();
            }
        }
        if !best_fs.is_empty() {
            if best_fs.starts_with("nfs") {
                return "nfs".to_string();
            }
            if best_fs == "cifs" || best_fs == "smb3" || best_fs == "smbfs" {
                return "smb/cifs".to_string();
            }
            if best_fs.contains("fuse") {
                return "fuse".to_string();
            }
            return "local".to_string();
        }
    }
    "local".to_string()
}

pub const DEFAULT_SAFETY_RESERVE_MIB: u64 = 2048;
pub const DEFAULT_MAX_STAGING_MIB: u64 = 256;

/// Walks `path.ancestors()` to locate the nearest existing directory.
pub fn find_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    for ancestor in path.ancestors() {
        if ancestor.is_dir() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Computes the effective safety reserve bytes.
/// When `safety_reserve_mib_override` is supplied, uses it verbatim.
/// Otherwise clamps default `2048 MiB` to `<= 10%` of `disk_total_bytes` (when known).
pub fn effective_safety_reserve_bytes(
    disk_total_bytes: u64,
    safety_reserve_mib_override: Option<u64>,
) -> u64 {
    if let Some(mib) = safety_reserve_mib_override {
        return mib.saturating_mul(1024 * 1024);
    }
    let default_bytes = DEFAULT_SAFETY_RESERVE_MIB.saturating_mul(1024 * 1024);
    if disk_total_bytes > 0 {
        default_bytes.min(disk_total_bytes / 10)
    } else {
        default_bytes
    }
}

/// Returns `(disk_free_bytes, disk_total_bytes, checked_via)` via native OS syscalls (zero `df` subprocess).
/// - Unix (`#[cfg(unix)]`): `libc::statvfs` (`"statvfs"`)
/// - Windows (`#[cfg(windows)]`): `kernel32.dll` `GetDiskFreeSpaceExW` (`"win32_get_disk_free_space_ex"`)
/// - Unresolvable / error: `(0, 0, "fallback")`
pub fn disk_usage_with_source(path: &Path) -> (u64, u64, &'static str) {
    let Some(ancestor) = find_existing_ancestor(path) else {
        return (0, 0, "fallback");
    };

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(ancestor.as_os_str().as_bytes()) else {
            return (0, 0, "fallback");
        };
        // SAFETY: `libc::statvfs` is a POD C struct that is valid when zero-initialized,
        // and `c_path` is a NUL-terminated CString living for the duration of the syscall.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return (0, 0, "fallback");
        }
        // Cast explicitly to u64 before multiplying so 32-bit targets (armv7) cannot overflow.
        let frsize = stat.f_frsize as u64;
        let bsize = stat.f_bsize as u64;
        let unit = if frsize > 0 { frsize } else { bsize };
        let free_bytes = (stat.f_bavail as u64).saturating_mul(unit);
        let total_bytes = (stat.f_blocks as u64).saturating_mul(unit);
        (free_bytes, total_bytes, "statvfs")
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lp_directory_name: *const u16,
                lp_free_bytes_available_to_caller: *mut u64,
                lp_total_number_of_bytes: *mut u64,
                lp_total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }
        let mut wide: Vec<u16> = ancestor.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let mut total_free = 0u64;
        // SAFETY: `wide` is NUL-terminated UTF-16 living across the call, and all three output
        // pointers point to valid, aligned stack-allocated `u64` locals.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 {
            return (0, 0, "fallback");
        }
        (free_avail, total_bytes, "win32_get_disk_free_space_ex")
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = ancestor;
        (0, 0, "fallback")
    }
}

/// Returns `(disk_free_bytes, disk_total_bytes)` via native OS syscalls (delegates to [`disk_usage_with_source`]).
pub fn disk_usage_bytes(path: &Path) -> (u64, u64) {
    let (free, total, _) = disk_usage_with_source(path);
    (free, total)
}

fn count_archives_in_dir(dir: &Path) -> u64 {
    if !dir.is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| {
            let p = e.path();
            p.is_file()
                && !is_private_track_path(&p)
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| !n.starts_with('.') && n.to_ascii_lowercase().ends_with(".zim"))
                    .unwrap_or(false)
        })
        .count() as u64
}

pub fn probe_directory(path: &Path, role: &str) -> ShareDirStatus {
    let exists = path.is_dir();
    let writable = if exists { check_dir_writable(path) } else { false };
    let filesystem_hint = detect_filesystem_hint(path);
    let (bytes, _) = if exists {
        dir_size_and_count(path, &[])
    } else {
        (0, 0)
    };
    let archive_count = if exists { count_archives_in_dir(path) } else { 0 };
    let (disk_free_bytes, disk_total_bytes) = if exists {
        disk_usage_bytes(path)
    } else {
        (0, 0)
    };
    ShareDirStatus {
        path: path.display().to_string(),
        role: role.to_string(),
        exists,
        writable,
        filesystem_hint,
        archive_count,
        bytes,
        disk_free_bytes,
        disk_total_bytes,
    }
}

pub fn build_storage_config_json(state: &SidecarState) -> Value {
    let primary = state.current_downloads_dir();
    let extras = state.current_extra_scan_dirs();
    let cfg = state.policy.config();

    let mut shares = Vec::new();
    let (exists, writable, fs_hint, disk_free, disk_total) = if let Some(ref p) = primary {
        let st = probe_directory(p, "primary_downloads");
        let tuple = (
            st.exists,
            st.writable,
            st.filesystem_hint.clone(),
            st.disk_free_bytes,
            st.disk_total_bytes,
        );
        shares.push(st);
        tuple
    } else {
        (false, false, "unconfigured".to_string(), 0, 0)
    };

    for ex in &extras {
        shares.push(probe_directory(ex, "mounted_share"));
    }

    json!({
        "downloads_dir": primary.map(|p| p.display().to_string()),
        "extra_scan_dirs": extras.into_iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "max_storage_mib": cfg.policy.max_storage_mib,
        "exists": exists,
        "writable": writable,
        "filesystem_hint": fs_hint,
        "disk_free_bytes": disk_free,
        "disk_total_bytes": disk_total,
        "shares": shares,
        "mount_guidance": {
            "container_downloads_path": "/srv/downloads",
            "supports_smb_nfs_bind_mounts": true,
        }
    })
}

pub async fn handle_timeseries(
    State(state): State<SidecarState>,
    Query(q): Query<TimeseriesQuery>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let window = q.window.as_deref().unwrap_or("1m").trim();
    let (norm_window, bucket_seconds) = match window {
        "1m" => ("1m", 60u64),
        "1h" => ("1h", 3600u64),
        "1d" => ("1d", 86400u64),
        _ => {
            return json_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "INVALID_WINDOW",
                "Query param 'window' must be one of: 1m, 1h, 1d",
            );
        }
    };
    let limit = q.limit.unwrap_or(60).clamp(1, 1440);
    let points = state.policy.metrics_db().read_rrd(norm_window, limit);
    let mut total_up = 0u64;
    let mut total_down = 0u64;
    let mut peak_bucket = 0u64;
    for pt in &points {
        let up = pt.wan_upload_bytes.saturating_add(pt.lan_upload_bytes);
        let down = pt.wan_download_bytes.saturating_add(pt.lan_download_bytes);
        total_up = total_up.saturating_add(up);
        total_down = total_down.saturating_add(down);
        peak_bucket = peak_bucket.max(up).max(down);
    }
    (
        StatusCode::OK,
        Json(json!({
            "window": norm_window,
            "bucket_seconds": bucket_seconds,
            "points": points,
            "summary": {
                "total_upload_bytes": total_up,
                "total_download_bytes": total_down,
                "peak_bucket_bytes": peak_bucket,
            }
        })),
    )
        .into_response()
}

pub async fn handle_get_storage_config(State(state): State<SidecarState>) -> Json<Value> {
    state.policy.metrics_db().inc_http_request();
    Json(build_storage_config_json(&state))
}

pub async fn handle_put_storage_config(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let req: StorageConfigUpdateRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "MALFORMED_JSON",
                format!("malformed JSON: {e}"),
            );
        }
    };

    let next_primary = if let Some(ref raw_dl) = req.downloads_dir {
        match validate_directory_path(raw_dl, req.create_if_missing) {
            Ok(p) => Some(p),
            Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
        }
    } else {
        state.current_downloads_dir()
    };

    let next_extras = if let Some(ref raw_list) = req.extra_scan_dirs {
        let mut dedup = HashSet::new();
        if let Some(ref prim) = next_primary {
            dedup.insert(prim.clone());
        }
        let mut parsed = Vec::new();
        for raw_item in raw_list {
            let trimmed = raw_item.trim();
            if trimmed.is_empty() {
                continue;
            }
            match validate_directory_path(trimmed, false) {
                Ok(p) => {
                    if dedup.insert(p.clone()) {
                        parsed.push(p);
                    }
                }
                Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
            }
        }
        parsed
    } else {
        state.current_extra_scan_dirs()
    };

    if let Some(max_mib) = req.max_storage_mib {
        if let Err(e) = state.policy.update_policy(PolicyUpdate {
            relay_mode: None,
            network_mode: None,
            lan_mdns_exempt: None,
            bwprobe_enabled: None,
            bwprobe_max_duration_s: None,
            bwprobe_max_bytes: None,
            custom_relay_url: None,
            custom_alpn: None,
            max_storage_mib: Some(max_mib),
        }) {
            return json_err(
                StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
                e.code(),
                e.to_string(),
            );
        }
    }

    state.set_storage_dirs(next_primary.clone(), next_extras.clone());

    if let Some(ref sdir) = state.state_dir {
        let persisted = StorageConfigFile {
            downloads_dir: next_primary.map(|p| p.display().to_string()),
            extra_scan_dirs: next_extras
                .into_iter()
                .map(|p| p.display().to_string())
                .collect(),
        };
        if let Err(e) = save_storage_config_atomic(sdir, &persisted) {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PERSIST_FAILED",
                format!("Failed to persist storage_config.json: {e}"),
            );
        }
    }

    let _ = import_downloads_dir(&state);
    (StatusCode::OK, Json(build_storage_config_json(&state))).into_response()
}

pub async fn handle_file_upload(
    State(state): State<SidecarState>,
    headers: HeaderMap,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let Some(downloads_dir) = state.current_downloads_dir() else {
        return json_err(
            StatusCode::FORBIDDEN,
            "STORAGE_READ_ONLY",
            "Primary downloads_dir is not configured.",
        );
    };
    if !downloads_dir.is_dir() || !check_dir_writable(&downloads_dir) {
        return json_err(
            StatusCode::FORBIDDEN,
            "STORAGE_READ_ONLY",
            format!(
                "Primary downloads directory is not writable: {}",
                downloads_dir.display()
            ),
        );
    }

    let raw_name = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let filename = match validate_safe_pack_filename(raw_name) {
        Ok(n) => n,
        Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
    };

    let overwrite = matches!(
        q.overwrite.as_deref().map(str::trim),
        Some("1") | Some("true") | Some("yes")
    );
    let final_path = downloads_dir.join(&filename);
    if final_path.exists() && !overwrite {
        return json_err(
            StatusCode::CONFLICT,
            "FILE_EXISTS",
            format!("File '{filename}' already exists. Enable overwrite to replace it."),
        );
    }

    let max_storage_mib = state.policy.config().policy.max_storage_mib;
    let remaining_budget_bytes: Option<u64> = if max_storage_mib > 0 {
        let cap_bytes = max_storage_mib.saturating_mul(1024 * 1024);
        let (used_bytes, _) = dir_size_and_count(&downloads_dir, &[]);
        let existing_bytes = if overwrite {
            fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        let net_used = used_bytes.saturating_sub(existing_bytes);
        if net_used >= cap_bytes {
            return json_err(
                StatusCode::INSUFFICIENT_STORAGE,
                "STORAGE_BUDGET_EXCEEDED",
                format!(
                    "Storage cap of {max_storage_mib} MiB is already reached ({net_used} bytes used)."
                ),
            );
        }
        Some(cap_bytes.saturating_sub(net_used))
    } else {
        None
    };
    let effective_upload_limit = remaining_budget_bytes
        .map(|rem| rem.min(MAX_SINGLE_UPLOAD_BYTES))
        .unwrap_or(MAX_SINGLE_UPLOAD_BYTES);

    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let part_path = downloads_dir.join(format!(".nosignal-upload-{pid}-{seq}.part"));

    let mut file = match File::create(&part_path) {
        Ok(f) => f,
        Err(e) => {
            if is_enospc_io(&e) {
                return json_err(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "ENOSPC",
                    "Insufficient disk space to start upload.",
                );
            }
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IO_ERROR",
                format!("Failed to create temporary upload file: {e}"),
            );
        }
    };

    let mut size_bytes = 0u64;
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(b) => b,
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "UPLOAD_STREAM_ERROR",
                    format!("Failed while reading upload stream: {e}"),
                );
            }
        };
        let next_size = size_bytes.saturating_add(chunk.len() as u64);
        if next_size > effective_upload_limit {
            drop(file);
            let _ = fs::remove_file(&part_path);
            let (status, code, msg) = if remaining_budget_bytes.is_some()
                && next_size <= MAX_SINGLE_UPLOAD_BYTES
            {
                (
                    StatusCode::INSUFFICIENT_STORAGE,
                    "STORAGE_BUDGET_EXCEEDED",
                    format!("Upload exceeds configured storage cap ({max_storage_mib} MiB)."),
                )
            } else {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "UPLOAD_TOO_LARGE",
                    format!("Upload exceeds hard single-file limit ({MAX_SINGLE_UPLOAD_BYTES} bytes)."),
                )
            };
            return json_err(status, code, msg);
        }
        if let Err(e) = file.write_all(&chunk) {
            drop(file);
            let _ = fs::remove_file(&part_path);
            if is_enospc_io(&e) {
                return json_err(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "ENOSPC",
                    "Insufficient disk space during upload.",
                );
            }
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IO_ERROR",
                format!("Failed while writing upload: {e}"),
            );
        }
        size_bytes = next_size;
    }

    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&part_path);
        if is_enospc_io(&e) {
            return json_err(
                StatusCode::INSUFFICIENT_STORAGE,
                "ENOSPC",
                "Insufficient disk space while flushing upload.",
            );
        }
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IO_ERROR",
            format!("Failed to sync upload: {e}"),
        );
    }
    drop(file);

    if let Err(e) = fs::rename(&part_path, &final_path) {
        let _ = fs::remove_file(&part_path);
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IO_ERROR",
            format!("Failed to finalize upload: {e}"),
        );
    }

    let low = filename.to_ascii_lowercase();
    let mime_type = infer_mime_type(&filename).to_string();
    let file_kind = infer_file_kind(&filename).to_string();
    let (blake3_root, ticket) = {
        let st_bg = state.clone();
        let fp_bg = final_path.clone();
        let dl_bg = downloads_dir.clone();
        let fn_bg = filename.clone();
        let is_zim = low.ends_with(".zim");
        tokio::task::spawn_blocking(move || {
            let mut b3 = String::new();
            let mut tkt = String::new();
            if let Ok((_root, meta)) = st_bg.mesh_router.blob_store.import_file(&fp_bg) {
                b3 = meta.blake3_root.clone();
                {
                    let mut names = st_bg.seeded_names.write();
                    let list = names.entry(meta.blake3_root.clone()).or_default();
                    if !list.contains(&fn_bg) {
                        list.push(fn_bg.clone());
                    }
                }
                let eid = hex::encode(st_bg.mesh_router.endpoint.id().as_bytes());
                let alpn = String::from_utf8_lossy(&st_bg.mesh_router.range_alpn()).to_string();
                let zero_ip_ticket = OpenMapZimTicket {
                    endpoint_id: eid,
                    blake3_root: b3.clone(),
                    size_bytes: meta.size_bytes,
                    filename: Some(fn_bg),
                    relay_url: st_bg.mesh_router.custom_relay_url.clone(),
                    alpn: Some(alpn),
                };
                tkt = zero_ip_ticket.to_uri().unwrap_or_default();
            }
            let _ = st_bg.zim_scan.scan_dir(&dl_bg);
            if is_zim {
                let _ = st_bg.register_zim_file(&fp_bg);
            }
            (b3, tkt)
        })
        .await
        .unwrap_or_else(|_| (String::new(), String::new()))
    };
    state.public_catalog_cache.write().invalidate();

    let idx_present = if low.ends_with(".zim") {
        downloads_dir.join(format!("{filename}.idx")).is_file()
    } else {
        false
    };

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "uploaded",
            "filename": filename,
            "size_bytes": size_bytes,
            "mime_type": mime_type,
            "file_kind": file_kind,
            "blake3_root": blake3_root,
            "ticket": ticket,
            "idx_present": idx_present,
        })),
    )
        .into_response()
}

pub async fn handle_file_inspect(
    State(state): State<SidecarState>,
    AxumPath(raw_filename): AxumPath<String>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let filename = match validate_safe_pack_filename(&raw_filename) {
        Ok(n) => n,
        Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
    };

    let dirs = state.all_scan_dirs();
    let mut found: Option<(PathBuf, PathBuf, bool)> = None;
    for (dir, is_primary) in dirs {
        let cand = dir.join(&filename);
        if cand.is_file() {
            found = Some((dir, cand, is_primary));
            break;
        }
    }
    let Some((source_dir, file_path, is_primary)) = found else {
        return json_err(
            StatusCode::NOT_FOUND,
            "FILE_NOT_FOUND",
            format!("Archive not found: {filename}"),
        );
    };

    let meta = match fs::metadata(&file_path) {
        Ok(m) => m,
        Err(e) => {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IO_ERROR",
                format!("Failed to stat '{filename}': {e}"),
            );
        }
    };
    let size_bytes = meta.len();
    let mtime_unix_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let inv = crate::sidecar::build_inventory_json_pub(&state);
    let inv_match = inv
        .get("archives")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|a| a.get("filename").and_then(Value::as_str) == Some(filename.as_str()))
        })
        .cloned();

    let (idx_present, idx_bytes, idx_tile_count, bounds, region, title, project, blake3_root, chunk_count, verified_chunks, ticket) =
        if let Some(ref a) = inv_match {
            (
                a.get("idx_present").and_then(Value::as_bool).unwrap_or(false),
                a.get("idx_bytes").and_then(Value::as_u64).unwrap_or(0),
                a.get("idx_tile_count").and_then(Value::as_u64),
                a.get("bounds").cloned().unwrap_or(Value::Null),
                a.get("region").and_then(Value::as_str).unwrap_or("").to_string(),
                a.get("title").and_then(Value::as_str).unwrap_or(&filename).to_string(),
                a.get("project").and_then(Value::as_str).unwrap_or("other").to_string(),
                a.get("blake3_root").and_then(Value::as_str).unwrap_or("").to_string(),
                a.get("chunk_count").and_then(Value::as_u64).unwrap_or(0),
                a.get("verified_chunks").and_then(Value::as_u64).unwrap_or(0),
                a.get("ticket").and_then(Value::as_str).unwrap_or("").to_string(),
            )
        } else {
            let idx_path = source_dir.join(format!("{filename}.idx"));
            let (ip, ib) = match fs::metadata(&idx_path) {
                Ok(im) if im.is_file() => (true, im.len()),
                _ => (false, 0),
            };
            (
                ip,
                ib,
                None,
                Value::Null,
                String::new(),
                filename.clone(),
                "other".to_string(),
                String::new(),
                0,
                0,
                String::new(),
            )
        };

    let deletable = is_primary && check_dir_writable(&source_dir);
    let path_role = if is_primary {
        "primary_downloads"
    } else {
        "mounted_share"
    };
    let stored_meta = state
        .state_dir
        .as_deref()
        .map(load_file_metadata_store)
        .and_then(|s| lookup_item_metadata(&s, &blake3_root, &filename).cloned());
    let mime_type = stored_meta
        .as_ref()
        .and_then(|m| m.mime_type.clone())
        .unwrap_or_else(|| infer_mime_type(&filename).to_string());
    let file_kind = infer_file_kind(&filename).to_string();
    let effective_title = stored_meta
        .as_ref()
        .and_then(|m| m.title.clone())
        .unwrap_or(title);
    let visibility = stored_meta
        .as_ref()
        .map(|m| m.visibility.clone())
        .unwrap_or_else(default_item_visibility);

    (
        StatusCode::OK,
        Json(json!({
            "filename": filename,
            "path_role": path_role,
            "source_dir": source_dir.display().to_string(),
            "deletable": deletable,
            "size_bytes": size_bytes,
            "mtime_unix_s": mtime_unix_s,
            "project": project,
            "mime_type": mime_type,
            "file_kind": file_kind,
            "title": effective_title,
            "description": stored_meta.as_ref().and_then(|m| m.description.clone()),
            "category": stored_meta.as_ref().and_then(|m| m.category.clone()).unwrap_or_else(|| file_kind.clone()),
            "tags": stored_meta.as_ref().map(|m| m.tags.clone()).unwrap_or_default(),
            "license": stored_meta.as_ref().and_then(|m| m.license.clone()),
            "author": stored_meta.as_ref().and_then(|m| m.author.clone()),
            "visibility": visibility,
            "metadata": stored_meta,
            "region": region,
            "bounds": bounds,
            "idx_present": idx_present,
            "idx_bytes": idx_bytes,
            "idx_tile_count": idx_tile_count,
            "blake3_root": blake3_root,
            "chunk_count": chunk_count,
            "verified_chunks": verified_chunks,
            "ticket": ticket,
        })),
    )
        .into_response()
}

pub async fn handle_file_metadata_get(
    State(state): State<SidecarState>,
    AxumPath(raw_filename): AxumPath<String>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let filename = match validate_safe_pack_filename(&raw_filename) {
        Ok(n) => n,
        Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
    };
    let exists = state
        .all_scan_dirs()
        .into_iter()
        .any(|(d, _)| d.join(&filename).is_file());
    if !exists {
        return json_err(
            StatusCode::NOT_FOUND,
            "FILE_NOT_FOUND",
            format!("File not found: {filename}"),
        );
    }
    let inv = crate::sidecar::build_inventory_json_pub(&state);
    let blake3_root = inv
        .get("archives")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|a| a.get("filename").and_then(Value::as_str) == Some(filename.as_str()))
        })
        .and_then(|a| a.get("blake3_root").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();

    let stored = state
        .state_dir
        .as_deref()
        .map(load_file_metadata_store)
        .and_then(|s| lookup_item_metadata(&s, &blake3_root, &filename).cloned());

    match stored {
        Some(item) => (StatusCode::OK, Json(json!(item))).into_response(),
        None => {
            let now = Utc::now().to_rfc3339();
            let default_item = ItemMetadataV1 {
                schema: ITEM_META_SCHEMA_V1.to_string(),
                blake3_root,
                filename: filename.clone(),
                title: None,
                description: None,
                category: Some(infer_file_kind(&filename).to_string()),
                tags: Vec::new(),
                mime_type: Some(infer_mime_type(&filename).to_string()),
                license: None,
                author: None,
                visibility: default_item_visibility(),
                created_at: now.clone(),
                updated_at: now,
            };
            (StatusCode::OK, Json(json!(default_item))).into_response()
        }
    }
}

pub async fn handle_file_metadata_put(
    State(state): State<SidecarState>,
    AxumPath(raw_filename): AxumPath<String>,
    body: String,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let filename = match validate_safe_pack_filename(&raw_filename) {
        Ok(n) => n,
        Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
    };
    let Some(state_dir) = state.state_dir.as_deref() else {
        return json_err(
            StatusCode::FORBIDDEN,
            "STATE_DIR_UNAVAILABLE",
            "State directory is not configured for metadata persistence.",
        );
    };
    let exists = state
        .all_scan_dirs()
        .into_iter()
        .any(|(d, _)| d.join(&filename).is_file());
    if !exists {
        return json_err(
            StatusCode::NOT_FOUND,
            "FILE_NOT_FOUND",
            format!("File not found: {filename}"),
        );
    }

    let req: ItemMetadataUpdateRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "MALFORMED_JSON",
                format!("Invalid metadata JSON: {e}"),
            );
        }
    };

    let inv = crate::sidecar::build_inventory_json_pub(&state);
    let blake3_root = inv
        .get("archives")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|a| a.get("filename").and_then(Value::as_str) == Some(filename.as_str()))
        })
        .and_then(|a| a.get("blake3_root").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();

    let mut store = load_file_metadata_store(state_dir);
    let existing = lookup_item_metadata(&store, &blake3_root, &filename).cloned();
    let validated =
        match build_validated_item_metadata(existing.as_ref(), &filename, &blake3_root, req) {
            Ok(v) => v,
            Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
        };

    // Remove any stale filename-keyed entry once blake3_root is known.
    store.items.retain(|_, v| v.filename != filename);
    let key = if !blake3_root.is_empty() {
        blake3_root
    } else {
        filename
    };
    store.items.insert(key, validated.clone());

    if let Err(e) = save_file_metadata_store_atomic(state_dir, &store) {
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IO_ERROR",
            format!("Failed to persist file metadata: {e}"),
        );
    }
    state.public_catalog_cache.write().invalidate();
    (StatusCode::OK, Json(json!(validated))).into_response()
}

pub async fn handle_file_delete(
    State(state): State<SidecarState>,
    AxumPath(raw_filename): AxumPath<String>,
    headers: HeaderMap,
    Query(q): Query<DeleteQuery>,
) -> Response {
    state.policy.metrics_db().inc_http_request();
    let confirmed = headers
        .get("x-confirm-delete")
        .and_then(|v| v.to_str().ok())
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);
    if !confirmed {
        return json_err(
            StatusCode::BAD_REQUEST,
            "CONFIRM_REQUIRED",
            "Missing required 'X-Confirm-Delete: true' header.",
        );
    }

    let filename = match validate_safe_pack_filename(&raw_filename) {
        Ok(n) => n,
        Err((st, msg)) => return json_err(st, "VALIDATION_ERROR", msg),
    };

    let Some(downloads_dir) = state.current_downloads_dir() else {
        return json_err(
            StatusCode::FORBIDDEN,
            "STORAGE_READ_ONLY",
            "Primary downloads_dir is not configured.",
        );
    };

    let target = downloads_dir.join(&filename);
    if !target.is_file() {
        for ex in state.current_extra_scan_dirs() {
            if ex.join(&filename).is_file() {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "READ_ONLY_SHARE",
                    format!("'{filename}' lives on a read-only mounted share and cannot be deleted from the console."),
                );
            }
        }
        return json_err(
            StatusCode::NOT_FOUND,
            "FILE_NOT_FOUND",
            format!("File not found in primary downloads directory: {filename}"),
        );
    }

    if !check_dir_writable(&downloads_dir) {
        return json_err(
            StatusCode::FORBIDDEN,
            "STORAGE_READ_ONLY",
            "Primary downloads directory is read-only.",
        );
    }

    if let (Ok(canon_dir), Ok(canon_target)) = (fs::canonicalize(&downloads_dir), fs::canonicalize(&target)) {
        if !canon_target.starts_with(&canon_dir) {
            return json_err(
                StatusCode::FORBIDDEN,
                "PATH_OUTSIDE_DOWNLOADS",
                "Target path resolves outside primary downloads directory.",
            );
        }
    }

    if let Err(e) = fs::remove_file(&target) {
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DELETE_FAILED",
            format!("Failed to delete '{filename}': {e}"),
        );
    }
    if filename.to_ascii_lowercase().ends_with(".zim") {
        let stem = filename
            .strip_suffix(".zim")
            .or_else(|| filename.strip_suffix(".ZIM"))
            .unwrap_or(&filename);
        state.zim_registry.unregister(stem);
    }
    state.public_catalog_cache.write().invalidate();

    let delete_idx = matches!(
        q.delete_idx.as_deref().map(str::trim),
        Some("1") | Some("true") | Some("yes")
    );
    let mut deleted_idx = false;
    if delete_idx && !filename.to_ascii_lowercase().ends_with(".idx") {
        let idx_path = downloads_dir.join(format!("{filename}.idx"));
        if idx_path.is_file() {
            if fs::remove_file(&idx_path).is_ok() {
                deleted_idx = true;
            }
        }
    }

    {
        let mut names = state.seeded_names.write();
        names.retain(|_root, list| {
            list.retain(|n| {
                n != &filename && !(deleted_idx && n == &format!("{filename}.idx"))
            });
            !list.is_empty()
        });
    }
    let _ = state.zim_scan.scan_dir(&downloads_dir);

    (
        StatusCode::OK,
        Json(json!({
            "status": "deleted",
            "filename": filename,
            "deleted_idx": deleted_idx,
        })),
    )
        .into_response()
}

pub fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use tempfile::TempDir;
    use tower::ServiceExt;

    use crate::{
        blob_store::BlobStore,
        policy::{NetworkMode, PolicyConfig, PolicyEngine, RelayModeConfig},
        private_sync::{PrivateSyncConfig, PrivateSyncNode},
        router::{MeshRouter, RouterConfig},
        sidecar::build_sidecar_router,
        ticket::NodeIdentity,
    };

    async fn make_test_state(tmp: &TempDir) -> (SidecarState, PathBuf, PathBuf) {
        let state_dir = tmp.path().join("state");
        let downloads_dir = tmp.path().join("downloads");
        let share_dir = tmp.path().join("share");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&downloads_dir).unwrap();
        fs::create_dir_all(&share_dir).unwrap();

        let id = NodeIdentity::load_or_create_public(&state_dir).unwrap();
        let store = BlobStore::open(&state_dir.join("blobs")).unwrap();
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
            store,
            policy.clone(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                site_name: "test-node".to_string(),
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
        let st = SidecarState::with_dirs(
            router,
            ps,
            policy,
            Some(downloads_dir.clone()),
            Some(state_dir),
            None,
        );
        (st, downloads_dir, share_dir)
    }

    #[tokio::test]
    async fn timeseries_returns_recorded_rrd_buckets() {
        let tmp = TempDir::new().unwrap();
        let (st, _, _) = make_test_state(&tmp).await;
        st.policy.metrics_db().record_transfer(false, true, 2048);
        st.policy.metrics_db().record_transfer(false, false, 4096);
        st.policy.metrics_db().record_transfer(true, true, 1024);
        st.policy.metrics_db().flush_now().unwrap();

        let app = build_sidecar_router(st);
        for (win, expected_sec) in [("1m", 60), ("1h", 3600), ("1d", 86400)] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/mesh/timeseries?window={win}&limit=10"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["window"], win);
            assert_eq!(v["bucket_seconds"], expected_sec);
            assert!(!v["points"].as_array().unwrap().is_empty());
            assert_eq!(v["summary"]["total_upload_bytes"], 3072);
            assert_eq!(v["summary"]["total_download_bytes"], 4096);
        }

        let bad = app
            .oneshot(
                Request::builder()
                    .uri("/api/mesh/timeseries?window=99y")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn storage_config_validates_persists_and_scans_shares() {
        let tmp = TempDir::new().unwrap();
        let (st, dl, share) = make_test_state(&tmp).await;
        let share_zim = share.join("nosignal_marine_bay.zim");
        fs::write(&share_zim, b"ZIM\x04dummy-share-data").unwrap();
        let app = build_sidecar_router(st.clone());

        // Traversal and system root rejected
        for bad_dir in ["/etc", "/etc/ssh", "relative/path", "/tmp/../etc"] {
            let body = serde_json::to_string(&json!({ "downloads_dir": bad_dir })).unwrap();
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri("/api/mesh/storage/config")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "expected 422 for {bad_dir}");
        }

        // Valid update persists and scans extra read-only share
        let body = serde_json::to_string(&json!({
            "downloads_dir": dl.display().to_string(),
            "extra_scan_dirs": [share.display().to_string()],
            "max_storage_mib": 2048,
        }))
        .unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/storage/config")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(v["max_storage_mib"], 2048);
        assert_eq!(v["extra_scan_dirs"].as_array().unwrap().len(), 1);
        assert_eq!(v["shares"].as_array().unwrap().len(), 2);

        let loaded = load_storage_config(st.state_dir.as_deref().unwrap()).unwrap();
        assert_eq!(loaded.extra_scan_dirs.len(), 1);

        // Mounted share archive cannot be deleted
        let del_share = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/mesh/files/nosignal_marine_bay.zim")
                    .header("x-confirm-delete", "true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_share.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn file_upload_inspect_delete_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let (st, dl, _share) = make_test_state(&tmp).await;
        let app = build_sidecar_router(st);

        // Reject traversal, hidden, private-track, and reserved internal sidecar/temp filenames
        for bad_name in [
            "../evil.zim",
            "sub/a.zim",
            ".hidden.zim",
            "personal_tracks_secret.zim",
            "private-tracks",
            "partial.part",
            "scratch.tmp",
            "sidecar.nosignal.json",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mesh/files/upload")
                        .header("x-filename", bad_name)
                        .body(Body::from("abc"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY, "expected 422 for {bad_name}");
        }

        // Upload .zim + companion .zim.idx
        let zim_bytes = b"ZIM\x04\x06\x00\x00\x00nosignal-test-pack-payload-0123456789";
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "nosignal_terrain_demo.zim")
                    .body(Body::from(zim_bytes.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let up_v: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(up_v["status"], "uploaded");
        assert!(!up_v["blake3_root"].as_str().unwrap().is_empty());

        // Duplicate rejected with 409
        let dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "nosignal_terrain_demo.zim")
                    .body(Body::from(zim_bytes.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        // Overwrite allowed
        let ovw = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload?overwrite=1")
                    .header("x-filename", "nosignal_terrain_demo.zim")
                    .body(Body::from(zim_bytes.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ovw.status(), StatusCode::CREATED);

        // Upload .zim.idx
        let idx_bytes = br#"{"tile_count":42,"region":"demo","title":"Demo Pack","bounds":[-120.0,37.0,-119.0,38.0],"tiers":{}}"#;
        let idx_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "nosignal_terrain_demo.zim.idx")
                    .body(Body::from(idx_bytes.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(idx_up.status(), StatusCode::CREATED);

        // Inspect returns paired metadata
        let insp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mesh/files/nosignal_terrain_demo.zim/inspect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(insp.status(), StatusCode::OK);
        let iv: Value = serde_json::from_slice(&to_bytes(insp.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(iv["idx_present"], true);
        assert_eq!(iv["idx_tile_count"], 42);
        assert_eq!(iv["deletable"], true);
        assert_eq!(iv["path_role"], "primary_downloads");

        // Delete without confirm header rejected with 400
        let del_nc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/mesh/files/nosignal_terrain_demo.zim")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_nc.status(), StatusCode::BAD_REQUEST);

        // Delete with confirm header + delete_idx=1 removes both files
        let del_ok = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/mesh/files/nosignal_terrain_demo.zim?delete_idx=1")
                    .header("x-confirm-delete", "true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::OK);
        assert!(!dl.join("nosignal_terrain_demo.zim").exists());
        assert!(!dl.join("nosignal_terrain_demo.zim.idx").exists());
    }

    #[test]
    fn gd01_gd02_gd04_gd05_native_disk_usage_and_ancestor_walk() {
        let tmp = TempDir::new().unwrap();
        // GD-01: Native Unix statvfs returns real disk space (no df subprocess).
        let (free, total, source) = disk_usage_with_source(tmp.path());
        #[cfg(unix)]
        {
            assert_eq!(source, "statvfs");
            assert!(total > 0);
            assert!(free > 0);
            assert!(free <= total);
        }

        // GD-02: Non-existent deeply nested path walks ancestors to existing dir.
        let nested = tmp.path().join("a").join("b").join("c").join("downloads");
        assert!(!nested.exists());
        let ancestor = find_existing_ancestor(&nested).unwrap();
        assert_eq!(ancestor, tmp.path());
        let (n_free, n_total, n_src) = disk_usage_with_source(&nested);
        assert_eq!(n_src, source);
        assert_eq!(n_total, total);
        assert!(n_free > 0);

        // GD-05: Unresolvable relative/empty path falls back without panic.
        let (fb_free, fb_total, fb_src) = disk_usage_with_source(Path::new(""));
        assert_eq!((fb_free, fb_total, fb_src), (0, 0, "fallback"));
        let (fb2_free, fb2_total, fb2_src) =
            disk_usage_with_source(Path::new("nonexistent_rel_dir_99887766/child"));
        assert_eq!((fb2_free, fb2_total, fb2_src), (0, 0, "fallback"));

        // Safety reserve defaults to min(2 GiB, total/10) and honors explicit override.
        assert_eq!(
            effective_safety_reserve_bytes(10 * 1024 * 1024 * 1024, None),
            1024 * 1024 * 1024
        );
        assert_eq!(
            effective_safety_reserve_bytes(100 * 1024 * 1024 * 1024, None),
            DEFAULT_SAFETY_RESERVE_MIB * 1024 * 1024
        );
        assert_eq!(
            effective_safety_reserve_bytes(100 * 1024 * 1024 * 1024, Some(512)),
            512 * 1024 * 1024
        );
    }

    #[tokio::test]
    async fn p2_storage_rejects_symlink_to_system_root_windows_root_and_upload_over_budget() {
        let tmp = TempDir::new().unwrap();

        // 1. Windows forbidden root prefix check (cross-platform string check)
        assert!(check_forbidden_root("C:/Windows/System32").is_err());
        assert!(check_forbidden_root("C:\\Program Files\\Test").is_err());
        assert!(check_forbidden_root("/etc/ssh").is_err());

        // 2. Unix symlink pointing to /etc must be rejected after canonicalization
        #[cfg(unix)]
        {
            let link = tmp.path().join("sneaky_etc");
            std::os::unix::fs::symlink("/etc", &link).unwrap();
            let err = validate_directory_path(&link.display().to_string(), false).unwrap_err();
            assert!(
                err.1.contains("Sensitive system directory"),
                "expected Sensitive system directory error, got: {err:?}"
            );
        }

        // 3. Streaming upload exceeding max_storage_mib budget returns 507 & deletes .part file
        let (st, dl, _share) = make_test_state(&tmp).await;
        let app = build_sidecar_router(st);

        let cfg_body = serde_json::to_string(&json!({
            "downloads_dir": dl.display().to_string(),
            "max_storage_mib": 1,
        }))
        .unwrap();
        let cfg_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/storage/config")
                    .header("content-type", "application/json")
                    .body(Body::from(cfg_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cfg_resp.status(), StatusCode::OK);

        let over_budget = vec![0xABu8; 1_500_000]; // ~1.43 MiB > 1 MiB
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "oversized_pack.zim")
                    .body(Body::from(over_budget))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert!(!dl.join("oversized_pack.zim").exists());
        assert!(!dl.join(".oversized_pack.zim.part").exists());
    }

    #[tokio::test]
    async fn tier1_any_file_upload_metadata_qr_bootstrap_and_drop_any_format() {
        let tmp = TempDir::new().unwrap();
        let (st, dl, _share) = make_test_state(&tmp).await;
        let state_dir = st.state_dir.clone().unwrap();
        let app = build_sidecar_router(st);

        // 1. Upload arbitrary non-ZIM files (.pdf and .txt) -> both auto-indexed into BlobStore
        let pdf_bytes = b"%PDF-1.7\nBackcountry First Aid Field Reference payload 0123456789\n%%EOF";
        let up_pdf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "field_first_aid_2026.pdf")
                    .body(Body::from(pdf_bytes.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_pdf.status(), StatusCode::CREATED);
        let pdf_v: Value =
            serde_json::from_slice(&to_bytes(up_pdf.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let pdf_root = pdf_v["blake3_root"].as_str().unwrap().to_string();
        assert_eq!(pdf_root.len(), 64);
        assert_eq!(pdf_v["mime_type"], "application/pdf");
        assert_eq!(pdf_v["file_kind"], "document");
        assert!(
            pdf_v["ticket"]
                .as_str()
                .unwrap()
                .starts_with("nosignalmesh://blob/"),
            "expected zero-IP nosignalmesh://blob/ ticket, got {:?}",
            pdf_v["ticket"]
        );

        let txt_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/files/upload")
                    .header("x-filename", "radio_frequencies.txt")
                    .body(Body::from("146.520 MHz 2m Simplex\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(txt_up.status(), StatusCode::CREATED);
        assert!(dl.join("radio_frequencies.txt").is_file());

        // 2. PUT /api/mesh/files/{filename}/metadata validation & atomic 0600 persistence
        let bad_vis = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/files/field_first_aid_2026.pdf/metadata")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"visibility":"everyone"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_vis.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let too_many_tags = serde_json::to_string(&json!({
            "tags": (0..13).map(|i| format!("t{i}")).collect::<Vec<_>>()
        }))
        .unwrap();
        let bad_tags = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/files/field_first_aid_2026.pdf/metadata")
                    .header("content-type", "application/json")
                    .body(Body::from(too_many_tags))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_tags.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let meta_body = serde_json::to_string(&json!({
            "title": "Backcountry First Aid Field Reference",
            "description": "Offline trauma, hypothermia, and water purification handbook.",
            "category": "document",
            "tags": ["medical", "first-aid", "offline-manual"],
            "license": "CC-BY-SA-4.0",
            "author": "Community Contributor",
            "visibility": "catalog"
        }))
        .unwrap();
        let put_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mesh/files/field_first_aid_2026.pdf/metadata")
                    .header("content-type", "application/json")
                    .body(Body::from(meta_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_ok.status(), StatusCode::OK);
        let saved_meta: Value =
            serde_json::from_slice(&to_bytes(put_ok.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(saved_meta["schema"], ITEM_META_SCHEMA_V1);
        assert_eq!(saved_meta["blake3_root"], pdf_root);
        assert_eq!(saved_meta["visibility"], "catalog");
        assert_eq!(saved_meta["tags"].as_array().unwrap().len(), 3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state_dir.join(FILE_METADATA_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "file_metadata.json must have 0600 permissions");
        }

        // 3. Verify inventory, inspect, and /sidecar/bootstrap all merge metadata + file_kind + mime_type
        let inv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mesh/inventory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inv_resp.status(), StatusCode::OK);
        let inv_v: Value =
            serde_json::from_slice(&to_bytes(inv_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let pdf_inv = inv_v["archives"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["filename"] == "field_first_aid_2026.pdf")
            .expect("uploaded PDF must appear in /api/mesh/inventory");
        assert_eq!(pdf_inv["file_kind"], "document");
        assert_eq!(pdf_inv["mime_type"], "application/pdf");
        assert_eq!(pdf_inv["title"], "Backcountry First Aid Field Reference");
        assert_eq!(pdf_inv["visibility"], "catalog");
        assert_eq!(pdf_inv["blake3_root"], pdf_root);

        let txt_inv = inv_v["archives"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["filename"] == "radio_frequencies.txt")
            .expect("uploaded TXT must appear in /api/mesh/inventory");
        assert_eq!(txt_inv["visibility"], "link_only");

        let insp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mesh/files/field_first_aid_2026.pdf/inspect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(insp_resp.status(), StatusCode::OK);
        let insp_v: Value =
            serde_json::from_slice(&to_bytes(insp_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(insp_v["title"], "Backcountry First Aid Field Reference");
        assert_eq!(insp_v["license"], "CC-BY-SA-4.0");
        assert_eq!(insp_v["mime_type"], "application/pdf");

        let bs_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sidecar/bootstrap")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bs_resp.status(), StatusCode::OK);
        let bs_v: Value =
            serde_json::from_slice(&to_bytes(bs_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let bs_pdf = bs_v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["filename"] == "field_first_aid_2026.pdf")
            .expect("PDF entry in /sidecar/bootstrap");
        assert_eq!(bs_pdf["title"], "Backcountry First Aid Field Reference");
        assert_eq!(bs_pdf["visibility"], "catalog");

        // 4. Non-ZIM QR SVG generation works out of the box
        let qr_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mesh/files/field_first_aid_2026.pdf/qr?mode=blob&format=json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(qr_resp.status(), StatusCode::OK);
        let qr_v: Value =
            serde_json::from_slice(&to_bytes(qr_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(qr_v["uri"].as_str().unwrap().starts_with("nosignalmesh://blob/"));
        assert!(qr_v["svg"].as_str().unwrap().starts_with("<svg"));

        // 5. NoSignalDrop manifest with format="any" publishes cleanly & serves attachment download
        let drop_manifest = serde_json::to_string(&json!({
            "schema": "nosignalmaps.mission-manifest.v1",
            "manifest_version": 1,
            "mission_name": "First Aid Field Reference Drop",
            "created_at": "2026-12-26T00:00:00Z",
            "expires_at": "2099-12-31T23:59:59Z",
            "share_scope": "manifest_only",
            "aoi": { "mode": "full_pack" },
            "packs": [{
                "filename": "field_first_aid_2026.pdf",
                "layer": "document",
                "format": "any",
                "blake3_root": pdf_root,
                "size_bytes": pdf_bytes.len()
            }]
        }))
        .unwrap();
        let pub_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mesh/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from(drop_manifest))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pub_resp.status(), StatusCode::CREATED);
        let pub_v: Value =
            serde_json::from_slice(&to_bytes(pub_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let mroot = pub_v["manifest_root"].as_str().unwrap();

        let dl_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/drop/file/{mroot}/field_first_aid_2026.pdf"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        assert_eq!(
            dl_resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert!(
            dl_resp
                .headers()
                .get("content-disposition")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .starts_with("attachment;")
        );
    }
}
