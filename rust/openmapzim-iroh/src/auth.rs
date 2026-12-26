//! Built-in Operator Console authentication (Option 1: random one-time first-boot
//! `admin` password + mandatory password change on first login) using pure PBKDF2-HMAC-SHA256
//! and HMAC-SHA256 signed `HttpOnly; SameSite=Strict` session cookies with zero new crates.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, Extensions, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::sidecar::SidecarState;

pub const AUTH_CONFIG_FILE: &str = "admin_auth.json";
pub const SESSION_COOKIE_NAME: &str = "nosignalmesh_session";
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
pub const SESSION_TTL_SECS: u64 = 12 * 3600;
pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_LOGIN_FAILURES: u32 = 5;
pub const LOCKOUT_SECS: u64 = 60;
pub const CHALLENGE_TTL_SECS: u64 = 60;
pub const MAX_KEY_LABEL_LEN: usize = 64;
pub const MAX_PENDING_CHALLENGES: usize = 1024;
pub const MAX_FAILURE_TRACKED_CLIENTS: usize = 4_096;
pub const CHALLENGE_DOMAIN_PREFIX: &str = "nosignalmesh-auth-v1";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorKeyEntry {
    pub key_id: String,
    pub label: String,
    pub public_key_hex: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuthFile {
    pub schema: String,
    pub username: String,
    pub password_salt_hex: String,
    pub password_hash_hex: String,
    pub pbkdf2_iterations: u32,
    pub must_change_password: bool,
    pub session_secret_hex: String,
    pub updated_at: String,
    #[serde(default)]
    pub operator_keys: Vec<OperatorKeyEntry>,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    key_id: String,
    message: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct LoginFailureState {
    count: u32,
    locked_until: Option<Instant>,
}

pub struct AuthManager {
    enabled: bool,
    state_dir: Option<PathBuf>,
    record: RwLock<Option<AdminAuthFile>>,
    auth_mtime: RwLock<Option<SystemTime>>,
    revoked_tokens: RwLock<HashSet<String>>,
    failures: RwLock<HashMap<String, LoginFailureState>>,
    pending_challenges: RwLock<HashMap<String, PendingChallenge>>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterOperatorKeyRequest {
    pub label: String,
    pub public_key_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub key_id: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyKeyRequest {
    pub key_id: String,
    pub nonce: String,
    pub signature_hex: String,
}

fn derive_key_id(public_key_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    hex::encode(&digest[..8])
}

fn parse_ed25519_pubkey_hex(raw: &str) -> Result<([u8; 32], VerifyingKey, String), &'static str> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("public_key_hex must be 64 hexadecimal characters (32 bytes).");
    }
    let bytes = hex::decode(&clean).map_err(|_| "public_key_hex is not valid hex.")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "public_key_hex must decode to 32 bytes.")?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|_| "public_key_hex is not a valid Ed25519 public key.")?;
    Ok((arr, vk, clean))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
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
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Pure RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_bootstrap_password() -> String {
    // Easy-to-read high-entropy alphabet (no ambiguous 0/O/1/l/I).
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut raw = [0u8; 18];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw.iter()
        .map(|&b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_auth_file_atomic(state_dir: &Path, rec: &AdminAuthFile) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = state_dir.join(format!(".{AUTH_CONFIG_FILE}.{pid}.{seq}.tmp"));
    let final_path = state_dir.join(AUTH_CONFIG_FILE);
    let bytes = serde_json::to_vec_pretty(rec)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    {
        let mut f = File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, &final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

impl AuthManager {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            state_dir: None,
            record: RwLock::new(None),
            auth_mtime: RwLock::new(None),
            revoked_tokens: RwLock::new(HashSet::new()),
            failures: RwLock::new(HashMap::new()),
            pending_challenges: RwLock::new(HashMap::new()),
        }
    }

    pub fn open(
        state_dir: &Path,
        enabled: bool,
        init_password_override: Option<&str>,
        iterations: u32,
    ) -> anyhow::Result<(Self, Option<String>)> {
        if !enabled {
            return Ok((Self::disabled(), None));
        }
        let path = state_dir.join(AUTH_CONFIG_FILE);
        if path.is_file() {
            let mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
            let raw = fs::read_to_string(&path)?;
            let parsed: AdminAuthFile = serde_json::from_str(&raw)?;
            return Ok((
                Self {
                    enabled: true,
                    state_dir: Some(state_dir.to_path_buf()),
                    record: RwLock::new(Some(parsed)),
                    auth_mtime: RwLock::new(mtime),
                    revoked_tokens: RwLock::new(HashSet::new()),
                    failures: RwLock::new(HashMap::new()),
                    pending_challenges: RwLock::new(HashMap::new()),
                },
                None,
            ));
        }

        let bootstrap_pw = init_password_override
            .map(str::trim)
            .filter(|s| s.len() >= 8)
            .map(ToOwned::to_owned)
            .unwrap_or_else(generate_bootstrap_password);
        let salt_hex = random_hex(16);
        let salt_bytes = hex::decode(&salt_hex)?;
        let hash = pbkdf2_hmac_sha256(bootstrap_pw.as_bytes(), &salt_bytes, iterations);
        let rec = AdminAuthFile {
            schema: "nosignalmesh.auth.v1".to_string(),
            username: "admin".to_string(),
            password_salt_hex: salt_hex,
            password_hash_hex: hex::encode(hash),
            pbkdf2_iterations: iterations,
            must_change_password: true,
            session_secret_hex: random_hex(32),
            updated_at: Utc::now().to_rfc3339(),
            operator_keys: Vec::new(),
        };
        write_auth_file_atomic(state_dir, &rec)?;
        let mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
        Ok((
            Self {
                enabled: true,
                state_dir: Some(state_dir.to_path_buf()),
                record: RwLock::new(Some(rec)),
                auth_mtime: RwLock::new(mtime),
                revoked_tokens: RwLock::new(HashSet::new()),
                failures: RwLock::new(HashMap::new()),
                pending_challenges: RwLock::new(HashMap::new()),
            },
            Some(bootstrap_pw),
        ))
    }

    /// Reloads `admin_auth.json` when updated externally (e.g., by paired `openmapzim-node`).
    pub fn reload_from_disk_if_changed(&self) {
        if !self.enabled {
            return;
        }
        let Some(ref sdir) = self.state_dir else {
            return;
        };
        let path = sdir.join(AUTH_CONFIG_FILE);
        let Ok(meta) = fs::metadata(&path) else {
            return;
        };
        let Ok(disk_mtime) = meta.modified() else {
            return;
        };
        let needs_reload = match *self.auth_mtime.read() {
            Some(cached) => disk_mtime != cached,
            None => true,
        };
        if !needs_reload {
            return;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<AdminAuthFile>(&raw) {
                *self.record.write() = Some(parsed);
                *self.auth_mtime.write() = Some(disk_mtime);
                self.revoked_tokens.write().clear();
            }
        }
    }

    fn note_persisted(&self, state_dir: &Path) {
        let mtime = fs::metadata(state_dir.join(AUTH_CONFIG_FILE))
            .and_then(|m| m.modified())
            .ok();
        if mtime.is_some() {
            *self.auth_mtime.write() = mtime;
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn username(&self) -> String {
        self.record
            .read()
            .as_ref()
            .map(|r| r.username.clone())
            .unwrap_or_else(|| "admin".to_string())
    }

    pub fn must_change_password(&self) -> bool {
        self.reload_from_disk_if_changed();
        self.record
            .read()
            .as_ref()
            .map(|r| r.must_change_password)
            .unwrap_or(false)
    }

    fn check_lockout(&self, client_key: &str) -> Option<u64> {
        let mut map = self.failures.write();
        if let Some(st) = map.get_mut(client_key) {
            if let Some(until) = st.locked_until {
                let now = Instant::now();
                if now < until {
                    return Some((until - now).as_secs().max(1));
                }
                st.count = 0;
                st.locked_until = None;
            }
        }
        None
    }

    fn record_failure(&self, client_key: &str) {
        let mut map = self.failures.write();
        let now = Instant::now();
        if map.len() >= MAX_FAILURE_TRACKED_CLIENTS && !map.contains_key(client_key) {
            // First evict expired lockouts; if still full, evict a non-locked or oldest entry.
            map.retain(|_, st| {
                st.locked_until.map(|u| u > now).unwrap_or(st.count > 0)
            });
            while map.len() >= MAX_FAILURE_TRACKED_CLIENTS {
                let victim = map
                    .iter()
                    .find(|(_, st)| st.locked_until.is_none())
                    .or_else(|| map.iter().min_by_key(|(_, st)| st.locked_until))
                    .map(|(k, _)| k.clone());
                if let Some(k) = victim {
                    map.remove(&k);
                } else {
                    break;
                }
            }
        }
        let st = map.entry(client_key.to_string()).or_default();
        st.count = st.count.saturating_add(1);
        if st.count >= MAX_LOGIN_FAILURES {
            st.locked_until = Some(now + std::time::Duration::from_secs(LOCKOUT_SECS));
            st.count = 0;
        }
    }

    fn clear_failures(&self, client_key: &str) {
        self.failures.write().remove(client_key);
    }

    fn verify_password_raw(rec: &AdminAuthFile, password: &str) -> bool {
        let Ok(salt) = hex::decode(&rec.password_salt_hex) else {
            return false;
        };
        let Ok(expected) = hex::decode(&rec.password_hash_hex) else {
            return false;
        };
        let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, rec.pbkdf2_iterations);
        ct_eq(&actual, &expected)
    }

    fn issue_token(rec: &AdminAuthFile) -> Option<String> {
        let secret = hex::decode(&rec.session_secret_hex).ok()?;
        let expires = now_unix_s().saturating_add(SESSION_TTL_SECS);
        let nonce = random_hex(12);
        let payload = format!("v1.{expires}.{nonce}");
        let sig = hmac_sha256(&secret, payload.as_bytes());
        Some(format!("{payload}.{}", hex::encode(sig)))
    }

    pub fn verify_token(&self, token: &str) -> bool {
        if !self.enabled {
            return true;
        }
        let t = token.trim();
        if t.is_empty() || self.revoked_tokens.read().contains(t) {
            return false;
        }
        let parts: Vec<&str> = t.split('.').collect();
        if parts.len() != 4 || parts[0] != "v1" {
            return false;
        }
        let Ok(expires) = parts[1].parse::<u64>() else {
            return false;
        };
        if now_unix_s() >= expires {
            return false;
        }
        let Ok(sig_bytes) = hex::decode(parts[3]) else {
            return false;
        };
        let sig_ok = (|| {
            let guard = self.record.read();
            let Some(ref rec) = *guard else {
                return false;
            };
            let Ok(secret) = hex::decode(&rec.session_secret_hex) else {
                return false;
            };
            let payload = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
            let expected = hmac_sha256(&secret, payload.as_bytes());
            ct_eq(&sig_bytes, &expected)
        })();
        if sig_ok {
            return true;
        }
        // Retry once after reloading admin_auth.json in case the paired node rotated it.
        self.reload_from_disk_if_changed();
        let guard = self.record.read();
        let Some(ref rec) = *guard else {
            return false;
        };
        let Ok(secret) = hex::decode(&rec.session_secret_hex) else {
            return false;
        };
        let payload = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
        let expected = hmac_sha256(&secret, payload.as_bytes());
        ct_eq(&sig_bytes, &expected)
    }

    pub fn revoke_token(&self, token: &str) {
        let t = token.trim();
        if t.is_empty() {
            return;
        }
        let mut set = self.revoked_tokens.write();
        if set.len() > 2048 {
            set.clear();
        }
        set.insert(t.to_string());
    }

    pub fn extract_token_from_headers(headers: &HeaderMap) -> Option<String> {
        if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            let trimmed = auth_val.trim();
            if let Some(bearer) = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")) {
                let tok = bearer.trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
        if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for part in cookie_hdr.split(';') {
                let trimmed = part.trim();
                if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
                    let tok = val.trim();
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
        None
    }
}

fn build_session_cookie(token: &str, max_age_s: u64) -> String {
    format!("{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_s}")
}

fn is_trusted_proxy_ip(ip: std::net::IpAddr) -> bool {
    let Ok(raw) = std::env::var("NOSIGNAL_TRUSTED_PROXIES") else {
        return false;
    };
    for item in raw.split(',') {
        if let Some((net, prefix)) = crate::router::parse_cidr(item) {
            if crate::router::ip_matches_cidr(ip, net, prefix) {
                return true;
            }
        }
    }
    false
}

/// Resolves the rate-limit / lockout client key.
/// Never blindly trusts client-supplied `X-Real-IP` from arbitrary peers; honors `X-Real-IP`
/// ONLY when the TCP peer IP matches an explicit `NOSIGNAL_TRUSTED_PROXIES` entry.
fn client_ip_key(peer_addr: Option<SocketAddr>, headers: &HeaderMap) -> String {
    if let Some(peer) = peer_addr {
        if is_trusted_proxy_ip(peer.ip()) {
            if let Some(fwd) = headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_ok())
            {
                return fwd.to_string();
            }
        }
        return peer.ip().to_string();
    }
    "direct".to_string()
}

/// Returns `true` when the request carries reverse-proxy forwarding headers, indicating it
/// arrived via a proxy (e.g. `terrazim-slicer` on `0.0.0.0:8092` or nginx) rather than a
/// direct local browser session.
pub fn has_proxy_forwarding_headers(headers: &HeaderMap) -> bool {
    for name in [
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "x-nosignal-forwarded",
    ] {
        if headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_some_and(|v| !v.is_empty())
        {
            return true;
        }
    }
    false
}

/// Public read-only data routes that may safely carry `Access-Control-Allow-Origin: *`
/// and accept cross-origin `GET`/`HEAD` reads from offline viewers or LAN peers.
pub fn is_public_read_only_cors_route(method: &Method, path: &str) -> bool {
    let is_read = *method == Method::GET || *method == Method::HEAD;
    if !is_read {
        return false;
    }
    matches!(
        path,
        "/api/catalog.json"
            | "/api/mesh/health"
            | "/sidecar/health"
            | "/api/mesh/addr"
            | "/sidecar/addr"
            | "/drop"
            | "/downloads"
            | "/downloads/"
    ) || path.starts_with("/content/")
        || path.starts_with("/zim/")
        || path.starts_with("/ui/")
        || path.starts_with("/downloads/")
        || path.starts_with("/drop/")
        || (path.starts_with("/api/mesh/blobs/") && path.ends_with("/range"))
        || (path.starts_with("/api/mesh/manifests/")
            && path.len() > "/api/mesh/manifests/".len())
}

/// Custom header carrying the per-launch Desktop Tauri embed capability token.
pub const DESKTOP_EMBED_TOKEN_HEADER: &str = "x-nosignal-desktop-token";

/// Returns `true` iff `origin` is one of the built-in Tauri v2 WebView shell origins
/// across macOS/Linux (`tauri://localhost`) and Windows (`http(s)://tauri.localhost`).
pub fn is_tauri_shell_origin(origin: &str) -> bool {
    let trimmed = origin.trim().trim_end_matches('/');
    trimmed.eq_ignore_ascii_case("tauri://localhost")
        || trimmed.eq_ignore_ascii_case("http://tauri.localhost")
        || trimmed.eq_ignore_ascii_case("https://tauri.localhost")
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_desktop_token_from_query(query: Option<&str>) -> Option<&str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("desktop_token=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Verifies the per-launch Desktop Tauri embed capability token strictly on loopback listeners.
/// Accepts `X-NoSignal-Desktop-Token` on any route, or `?desktop_token=` strictly on `GET`
/// document navigation to `/`, `/mesh`, or `/mesh/`.
pub fn has_valid_desktop_embed_token(
    state: &SidecarState,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    query: Option<&str>,
    uri_authority: Option<&str>,
    peer_addr: Option<SocketAddr>,
) -> bool {
    if !state.loopback_bound || has_proxy_forwarding_headers(headers) {
        return false;
    }
    let Some(expected) = state.desktop_embed_token.as_deref() else {
        return false;
    };
    if expected.len() < 32 {
        return false;
    }
    if !peer_addr.is_some_and(|a| a.ip().is_loopback()) {
        return false;
    }
    if check_loopback_host_header(headers, uri_authority).is_err() {
        return false;
    }
    if let Some(hdr_tok) = headers
        .get(DESKTOP_EMBED_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if constant_time_eq_str(hdr_tok, expected) {
            return true;
        }
    }
    if (*method == Method::GET || *method == Method::HEAD)
        && matches!(path, "/" | "/mesh" | "/mesh/")
    {
        if let Some(q_tok) = extract_desktop_token_from_query(query) {
            if constant_time_eq_str(q_tok, expected) {
                return true;
            }
        }
    }
    false
}

/// Validates a browser `Origin` header against loopback or same-host rules.
/// Rejects `"null"` origins and arbitrary third-party sites.
pub fn is_allowed_browser_origin(
    origin: &str,
    host_header: Option<&str>,
    loopback_bound: bool,
) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if trimmed.eq_ignore_ascii_case("capacitor://localhost") {
        return true;
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if is_allowed_loopback_host(authority) {
        return true;
    }
    if loopback_bound {
        return false;
    }
    host_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .is_some_and(|h| h.eq_ignore_ascii_case(authority))
}

fn is_valid_port_str(port_str: &str) -> bool {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(1..=65535))
}

/// Strict validator for HTTP `Host` header values permitted on a loopback-bound listener.
/// Accepts ONLY `localhost`, `127.0.0.1`, or `[::1]` with an optional `:1..=65535` port.
pub fn is_allowed_loopback_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if ipv6 != "::1" {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        return after.strip_prefix(':').is_some_and(is_valid_port_str);
    }
    match trimmed.split_once(':') {
        Some((host, port)) => {
            (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1")
                && is_valid_port_str(port)
        }
        None => trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1",
    }
}

/// Validates request `Host` header (or HTTP/2 URI authority fallback) against loopback allowlist.
/// Rejects multiple `Host` headers, missing `Host`, and non-loopback domains (DNS rebinding).
pub fn check_loopback_host_header(
    headers: &HeaderMap,
    uri_authority: Option<&str>,
) -> Result<(), &'static str> {
    let mut vals = headers.get_all(header::HOST).iter();
    let Some(first) = vals.next() else {
        let Some(auth) = uri_authority else {
            return Err("missing Host header");
        };
        return if is_allowed_loopback_host(auth) {
            Ok(())
        } else {
            Err("disallowed authority")
        };
    };
    if vals.next().is_some() {
        return Err("multiple Host headers");
    }
    let Ok(host_str) = first.to_str() else {
        return Err("non-UTF-8 Host header");
    };
    if is_allowed_loopback_host(host_str) {
        Ok(())
    } else {
        Err("disallowed Host header")
    }
}

pub fn resolve_trust_mode(
    state: &SidecarState,
    headers: &HeaderMap,
    uri_authority: Option<&str>,
    peer_addr: Option<SocketAddr>,
) -> &'static str {
    if !state.auth.is_enabled() {
        return "auth_disabled";
    }
    if state.loopback_bound
        && !has_proxy_forwarding_headers(headers)
        && peer_addr.is_some_and(|a| a.ip().is_loopback())
        && check_loopback_host_header(headers, uri_authority).is_ok()
    {
        return "localhost_trusted";
    }
    "auth_required"
}

fn is_auth_exempt_request(method: &Method, path: &str) -> bool {
    let read_only = *method == Method::GET || *method == Method::HEAD;
    if read_only
        && (path == "/"
            || path == "/mesh"
            || path == "/drop"
            || path.starts_with("/drop/")
            || path == "/api/catalog.json"
            || path == "/downloads"
            || path == "/downloads/"
            || path.starts_with("/downloads/")
            || path.starts_with("/content/")
            || path.starts_with("/zim/")
            || path.starts_with("/ui/")
            || (path.starts_with("/api/mesh/manifests/")
                && path.len() > "/api/mesh/manifests/".len()))
    {
        return true;
    }
    matches!(
        path,
        "/api/mesh/health"
            | "/sidecar/health"
            | "/metrics"
            | "/api/mesh/addr"
            | "/sidecar/addr"
            | "/sidecar/bootstrap"
            | "/api/seed-gate/lease"
            | "/api/mesh/auth/status"
            | "/api/mesh/auth/login"
            | "/api/mesh/auth/logout"
            | "/api/mesh/auth/challenge"
            | "/api/mesh/auth/verify-key"
            | "/mesh"
    ) || path.starts_with("/mesh/")
        || (path.starts_with("/api/mesh/blobs/") && path.ends_with("/range"))
}

pub async fn auth_middleware(
    State(state): State<SidecarState>,
    req: Request,
    next: Next,
) -> Response {
    let uri_authority = req.uri().authority().map(|a| a.as_str().to_string());
    // Step 1: DNS rebinding gate runs on ALL requests whenever bound strictly to loopback.
    if state.loopback_bound
        && check_loopback_host_header(req.headers(), uri_authority.as_deref()).is_err()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Forbidden Host header on loopback listener (DNS rebinding protection).",
                "code": "HOST_FORBIDDEN",
            })),
        )
            .into_response();
    }

    // Step 1b: Cross-site browser CSRF/Origin protection on all non-public-read-only routes.
    // Runs BEFORE `localhost_trusted` so arbitrary websites cannot control a loopback node.
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let desktop_embed_ok = has_valid_desktop_embed_token(
        &state,
        req.headers(),
        &method,
        &path,
        query.as_deref(),
        uri_authority.as_deref(),
        peer_addr,
    );
    let is_public_read = is_public_read_only_cors_route(&method, &path);
    if !is_public_read {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            if sfs.eq_ignore_ascii_case("cross-site") && !desktop_embed_ok {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "Cross-site browser requests are forbidden on control endpoints.",
                        "code": "CROSS_ORIGIN_FORBIDDEN",
                    })),
                )
                    .into_response();
            }
        }
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let host_hdr = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .or(uri_authority.as_deref());
            let origin_allowed = is_allowed_browser_origin(origin, host_hdr, state.loopback_bound)
                || (desktop_embed_ok && is_tauri_shell_origin(origin));
            if !origin_allowed {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "Origin is not permitted on control endpoints.",
                        "code": "ORIGIN_FORBIDDEN",
                    })),
                )
                    .into_response();
            }
        }
        // Reject preflight-less simple-request MIME types (e.g. text/plain, form-urlencoded)
        // on JSON mutating endpoints while allowing binary stream uploads (/api/mesh/files/upload).
        if matches!(method, Method::POST | Method::PUT | Method::PATCH)
            && path != "/api/mesh/files/upload"
        {
            if let Some(ct) = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
            {
                let media_type = ct.split(';').next().unwrap_or("").trim();
                if !media_type.is_empty() && !media_type.eq_ignore_ascii_case("application/json") {
                    return (
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        Json(json!({
                            "error": "Mutating control endpoints require Content-Type: application/json.",
                            "code": "UNSUPPORTED_MEDIA_TYPE",
                        })),
                    )
                        .into_response();
                }
            }
        }
    }

    // Step 2: Determine trust mode (fail closed if ConnectInfo<SocketAddr> is missing or proxied).
    let trust_mode = resolve_trust_mode(&state, req.headers(), uri_authority.as_deref(), peer_addr);
    if trust_mode == "auth_disabled" || trust_mode == "localhost_trusted" {
        return next.run(req).await;
    }

    // Step 3: Auth-exempt paths & bearer/cookie session verification.
    if is_auth_exempt_request(&method, &path) {
        return next.run(req).await;
    }
    let Some(token) = AuthManager::extract_token_from_headers(req.headers()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Authentication required.", "code": "AUTH_REQUIRED" })),
        )
            .into_response();
    };
    if !state.auth.verify_token(&token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or expired session.", "code": "AUTH_REQUIRED" })),
        )
            .into_response();
    }
    if path != "/api/mesh/auth/change-password" && state.auth.must_change_password() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Default bootstrap password must be changed before accessing operator controls.",
                "code": "PASSWORD_CHANGE_REQUIRED",
            })),
        )
            .into_response();
    }
    next.run(req).await
}

pub async fn handle_auth_status(
    State(state): State<SidecarState>,
    headers: HeaderMap,
    exts: Extensions,
) -> Json<Value> {
    let peer_addr = exts.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let trust_mode = resolve_trust_mode(&state, &headers, None, peer_addr);
    if !state.auth.is_enabled() {
        return Json(json!({
            "auth_enabled": false,
            "authenticated": true,
            "username": "admin",
            "must_change_password": false,
            "trust_mode": "auth_disabled",
            "loopback_bound": state.loopback_bound,
        }));
    }
    if trust_mode == "localhost_trusted" {
        return Json(json!({
            "auth_enabled": true,
            "authenticated": true,
            "username": state.auth.username(),
            "must_change_password": false,
            "trust_mode": "localhost_trusted",
            "loopback_bound": true,
        }));
    }
    state.auth.reload_from_disk_if_changed();
    let authenticated = AuthManager::extract_token_from_headers(&headers)
        .map(|t| state.auth.verify_token(&t))
        .unwrap_or(false);
    Json(json!({
        "auth_enabled": true,
        "authenticated": authenticated,
        "username": if authenticated { state.auth.username() } else { String::new() },
        "must_change_password": authenticated && state.auth.must_change_password(),
        "trust_mode": "auth_required",
        "loopback_bound": state.loopback_bound,
    }))
}

pub async fn handle_auth_login(
    State(state): State<SidecarState>,
    headers: HeaderMap,
    exts: Extensions,
    body: String,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "auth_enabled": false,
                "username": "admin",
                "must_change_password": false,
            })),
        )
            .into_response();
    }
    let peer_addr = exts.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let ip_key = client_ip_key(peer_addr, &headers);
    if let Some(retry_s) = state.auth.check_lockout(&ip_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": format!("Too many failed login attempts. Retry in {retry_s}s."),
                "code": "AUTH_LOCKED",
                "retry_after_s": retry_s,
            })),
        )
            .into_response();
    }
    let req: LoginRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    state.auth.reload_from_disk_if_changed();
    let rec_opt = state.auth.record.read().clone();
    let Some(rec) = rec_opt else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Auth state missing.", "code": "AUTH_UNAVAILABLE" })),
        )
            .into_response();
    };
    let username_ok = req.username.trim() == rec.username;
    let pw_ok = if username_ok {
        let rec_clone = rec.clone();
        let pw_clone = req.password.clone();
        tokio::task::spawn_blocking(move || AuthManager::verify_password_raw(&rec_clone, &pw_clone))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    if !username_ok || !pw_ok {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid username or password.", "code": "INVALID_CREDENTIALS" })),
        )
            .into_response();
    }
    state.auth.clear_failures(&ip_key);
    let Some(token) = AuthManager::issue_token(&rec) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Failed to issue session token.", "code": "AUTH_TOKEN_ERROR" })),
        )
            .into_response();
    };
    let cookie = build_session_cookie(&token, SESSION_TTL_SECS);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({
            "status": "ok",
            "username": rec.username,
            "must_change_password": rec.must_change_password,
            "token": token,
        })),
    )
        .into_response()
}

pub async fn handle_auth_change_password(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Authentication is disabled.", "code": "AUTH_DISABLED" })),
        )
            .into_response();
    }
    let req: ChangePasswordRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    if req.new_password.len() < MIN_PASSWORD_LEN {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": format!("New password must be at least {MIN_PASSWORD_LEN} characters."),
                "code": "PASSWORD_TOO_SHORT",
            })),
        )
            .into_response();
    }
    if req.new_password == req.current_password {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "New password must differ from current password.",
                "code": "PASSWORD_UNCHANGED",
            })),
        )
            .into_response();
    }
    let current = match state.auth.record.read().clone() {
        Some(r) => r,
        None => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Auth state missing.", "code": "AUTH_UNAVAILABLE" })),
            )
                .into_response();
        }
    };
    let cur_clone = current.clone();
    let cur_pw = req.current_password.clone();
    let cur_ok = tokio::task::spawn_blocking(move || AuthManager::verify_password_raw(&cur_clone, &cur_pw))
        .await
        .unwrap_or(false);
    if !cur_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Current password is incorrect.", "code": "INVALID_CREDENTIALS" })),
        )
            .into_response();
    }

    let new_salt_hex = random_hex(16);
    let Ok(salt_bytes) = hex::decode(&new_salt_hex) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Salt encoding error.", "code": "AUTH_ERROR" })),
        )
            .into_response();
    };
    let new_pw_bytes = req.new_password.as_bytes().to_vec();
    let iters = current.pbkdf2_iterations;
    let Ok(new_hash) = tokio::task::spawn_blocking(move || {
        pbkdf2_hmac_sha256(&new_pw_bytes, &salt_bytes, iters)
    })
    .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Password hashing failed.", "code": "AUTH_ERROR" })),
        )
            .into_response();
    };
    let updated = AdminAuthFile {
        schema: "nosignalmesh.auth.v1".to_string(),
        username: current.username,
        password_salt_hex: new_salt_hex,
        password_hash_hex: hex::encode(new_hash),
        pbkdf2_iterations: current.pbkdf2_iterations,
        must_change_password: false,
        session_secret_hex: random_hex(32),
        updated_at: Utc::now().to_rfc3339(),
        operator_keys: current.operator_keys,
    };
    if let Some(ref sdir) = state.auth.state_dir {
        if let Err(e) = write_auth_file_atomic(sdir, &updated) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to persist admin_auth.json: {e}"), "code": "PERSIST_FAILED" })),
            )
                .into_response();
        }
        state.auth.note_persisted(sdir);
    }
    *state.auth.record.write() = Some(updated.clone());
    state.auth.revoked_tokens.write().clear();

    let Some(new_token) = AuthManager::issue_token(&updated) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Failed to issue session token.", "code": "AUTH_TOKEN_ERROR" })),
        )
            .into_response();
    };
    let cookie = build_session_cookie(&new_token, SESSION_TTL_SECS);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({
            "status": "password_updated",
            "username": updated.username,
            "must_change_password": false,
            "token": new_token,
        })),
    )
        .into_response()
}

pub async fn handle_auth_logout(
    State(state): State<SidecarState>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = AuthManager::extract_token_from_headers(&headers) {
        state.auth.revoke_token(&tok);
    }
    let cookie = build_session_cookie("", 0);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "logged_out" })),
    )
        .into_response()
}

pub async fn handle_auth_keys_list(State(state): State<SidecarState>) -> Response {
    if !state.auth.is_enabled() {
        return (StatusCode::OK, Json(json!({ "keys": [] }))).into_response();
    }
    let keys = state
        .auth
        .record
        .read()
        .as_ref()
        .map(|r| r.operator_keys.clone())
        .unwrap_or_default();
    (StatusCode::OK, Json(json!({ "keys": keys }))).into_response()
}

pub async fn handle_auth_keys_register(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Authentication is disabled.", "code": "AUTH_DISABLED" })),
        )
            .into_response();
    }
    let req: RegisterOperatorKeyRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let label = req.label.trim();
    if label.is_empty() || label.chars().count() > MAX_KEY_LABEL_LEN {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": format!("label must be 1-{MAX_KEY_LABEL_LEN} characters."),
                "code": "INVALID_LABEL",
            })),
        )
            .into_response();
    }
    let (pk_bytes, _vk, pk_hex) = match parse_ed25519_pubkey_hex(&req.public_key_hex) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": msg, "code": "INVALID_PUBLIC_KEY" })),
            )
                .into_response();
        }
    };
    let key_id = derive_key_id(&pk_bytes);
    let entry = OperatorKeyEntry {
        key_id: key_id.clone(),
        label: label.to_string(),
        public_key_hex: pk_hex,
        created_at: Utc::now().to_rfc3339(),
    };
    let mut guard = state.auth.record.write();
    let Some(ref mut rec) = *guard else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Auth state missing.", "code": "AUTH_UNAVAILABLE" })),
        )
            .into_response();
    };
    if rec.operator_keys.iter().any(|k| k.key_id == key_id) {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!("Operator key {key_id} is already registered."),
                "code": "KEY_ALREADY_EXISTS",
            })),
        )
            .into_response();
    }
    let mut next_rec = rec.clone();
    next_rec.operator_keys.push(entry.clone());
    next_rec.updated_at = Utc::now().to_rfc3339();
    if let Some(ref sdir) = state.auth.state_dir {
        if let Err(e) = write_auth_file_atomic(sdir, &next_rec) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to persist admin_auth.json: {e}"), "code": "PERSIST_FAILED" })),
            )
                .into_response();
        }
        state.auth.note_persisted(sdir);
    }
    *rec = next_rec;
    (StatusCode::CREATED, Json(entry)).into_response()
}

pub async fn handle_auth_keys_delete(
    State(state): State<SidecarState>,
    axum::extract::Path(raw_key_id): axum::extract::Path<String>,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Authentication is disabled.", "code": "AUTH_DISABLED" })),
        )
            .into_response();
    }
    let key_id = raw_key_id.trim().to_ascii_lowercase();
    let mut guard = state.auth.record.write();
    let Some(ref mut rec) = *guard else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Auth state missing.", "code": "AUTH_UNAVAILABLE" })),
        )
            .into_response();
    };
    let before = rec.operator_keys.len();
    let mut next_rec = rec.clone();
    next_rec
        .operator_keys
        .retain(|k| k.key_id.to_ascii_lowercase() != key_id);
    if next_rec.operator_keys.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Operator key not found: {key_id}"),
                "code": "KEY_NOT_FOUND",
            })),
        )
            .into_response();
    }
    next_rec.updated_at = Utc::now().to_rfc3339();
    if let Some(ref sdir) = state.auth.state_dir {
        if let Err(e) = write_auth_file_atomic(sdir, &next_rec) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Failed to persist admin_auth.json: {e}"), "code": "PERSIST_FAILED" })),
            )
                .into_response();
        }
        state.auth.note_persisted(sdir);
    }
    *rec = next_rec;
    state
        .auth
        .pending_challenges
        .write()
        .retain(|_, ch| ch.key_id != key_id);
    (
        StatusCode::OK,
        Json(json!({ "status": "deleted", "key_id": key_id })),
    )
        .into_response()
}

pub async fn handle_auth_challenge(
    State(state): State<SidecarState>,
    body: String,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Authentication is disabled.", "code": "AUTH_DISABLED" })),
        )
            .into_response();
    }
    let req: ChallengeRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let key_id = req.key_id.trim().to_ascii_lowercase();
    let exists = state
        .auth
        .record
        .read()
        .as_ref()
        .map(|r| r.operator_keys.iter().any(|k| k.key_id.to_ascii_lowercase() == key_id))
        .unwrap_or(false);
    if !exists {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": format!("Unknown operator key: {key_id}"),
                "code": "KEY_NOT_FOUND",
            })),
        )
            .into_response();
    }
    let nonce = random_hex(32);
    let message = format!("{CHALLENGE_DOMAIN_PREFIX}:{nonce}:{key_id}");
    let now = Instant::now();
    {
        let mut ch_map = state.auth.pending_challenges.write();
        ch_map.retain(|_, ch| ch.expires_at > now);
        if ch_map.len() >= MAX_PENDING_CHALLENGES {
            if let Some(evict) = ch_map
                .iter()
                .min_by_key(|(_, ch)| ch.expires_at)
                .map(|(k, _)| k.clone())
            {
                ch_map.remove(&evict);
            }
        }
        ch_map.insert(
            nonce.clone(),
            PendingChallenge {
                key_id: key_id.clone(),
                message: message.clone(),
                expires_at: now + std::time::Duration::from_secs(CHALLENGE_TTL_SECS),
            },
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "key_id": key_id,
            "nonce": nonce,
            "expires_in_s": CHALLENGE_TTL_SECS,
            "message": message,
        })),
    )
        .into_response()
}

pub async fn handle_auth_verify_key(
    State(state): State<SidecarState>,
    headers: HeaderMap,
    exts: Extensions,
    body: String,
) -> Response {
    if !state.auth.is_enabled() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Authentication is disabled.", "code": "AUTH_DISABLED" })),
        )
            .into_response();
    }
    let peer_addr = exts.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    let ip_key = client_ip_key(peer_addr, &headers);
    if let Some(retry_s) = state.auth.check_lockout(&ip_key) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": format!("Too many failed login attempts. Retry in {retry_s}s."),
                "code": "AUTH_LOCKED",
                "retry_after_s": retry_s,
            })),
        )
            .into_response();
    }
    let req: VerifyKeyRequest = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("malformed JSON: {e}"), "code": "MALFORMED_JSON" })),
            )
                .into_response();
        }
    };
    let key_id = req.key_id.trim().to_ascii_lowercase();
    let nonce = req.nonce.trim().to_ascii_lowercase();
    let sig_hex = req.signature_hex.trim().to_ascii_lowercase();

    state.auth.reload_from_disk_if_changed();
    let now = Instant::now();
    let challenge = {
        let mut ch_map = state.auth.pending_challenges.write();
        ch_map.retain(|_, ch| ch.expires_at > now);
        ch_map.remove(&nonce)
    };
    let Some(ch) = challenge else {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Invalid, expired, or already-used challenge nonce.",
                "code": "INVALID_CHALLENGE",
            })),
        )
            .into_response();
    };
    if ch.key_id != key_id || ch.expires_at <= now {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Challenge does not match key_id or has expired.",
                "code": "INVALID_CHALLENGE",
            })),
        )
            .into_response();
    }

    state.auth.reload_from_disk_if_changed();
    let rec_opt = state.auth.record.read().clone();
    let Some(rec) = rec_opt else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Auth state missing.", "code": "AUTH_UNAVAILABLE" })),
        )
            .into_response();
    };
    let Some(key_entry) = rec
        .operator_keys
        .iter()
        .find(|k| k.key_id.to_ascii_lowercase() == key_id)
    else {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Operator key is unknown or has been revoked.",
                "code": "UNKNOWN_KEY",
            })),
        )
            .into_response();
    };

    let Ok((_, vk, _)) = parse_ed25519_pubkey_hex(&key_entry.public_key_hex) else {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Stored operator public key is invalid.",
                "code": "INVALID_SIGNATURE",
            })),
        )
            .into_response();
    };
    let sig_valid = if sig_hex.len() == 128 && sig_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(&sig_hex)
            .ok()
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .map(|arr| {
                let sig = Signature::from_bytes(&arr);
                vk.verify_strict(ch.message.as_bytes(), &sig).is_ok()
            })
            .unwrap_or(false)
    } else {
        false
    };
    if !sig_valid {
        state.auth.record_failure(&ip_key);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Invalid Ed25519 signature.",
                "code": "INVALID_SIGNATURE",
            })),
        )
            .into_response();
    }

    state.auth.clear_failures(&ip_key);
    let Some(token) = AuthManager::issue_token(&rec) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Failed to issue session token.", "code": "AUTH_TOKEN_ERROR" })),
        )
            .into_response();
    };
    let cookie = build_session_cookie(&token, SESSION_TTL_SECS);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({
            "status": "ok",
            "username": rec.username,
            "key_id": key_id,
            "must_change_password": rec.must_change_password,
            "token": token,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request as HttpRequest,
    };
    use std::sync::Arc;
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

    #[tokio::test]
    async fn first_boot_auth_rotation_lockout_and_exempt_routes() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let (auth_mgr, boot_pw_opt) = AuthManager::open(&state_dir, true, None, 2_000).unwrap();
        let boot_pw = boot_pw_opt.expect("random bootstrap password returned on first boot");
        assert_eq!(boot_pw.len(), 18);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state_dir.join(AUTH_CONFIG_FILE)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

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
                site_name: "auth-test".to_string(),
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
        let mut st = SidecarState::with_dirs(router, ps, policy, None, Some(state_dir.clone()), None);
        st.auth = Arc::new(auth_mgr);
        let app = build_sidecar_router(st);

        // Exempt routes stay accessible without auth
        let dummy_root = "a".repeat(64);
        let manifest_get = format!("/api/mesh/manifests/{dummy_root}");
        let drop_get = format!("/drop/{dummy_root}");
        for exempt in ["/api/mesh/health", "/metrics", "/drop", drop_get.as_str(), manifest_get.as_str()] {
            let r = app
                .clone()
                .oneshot(HttpRequest::builder().uri(exempt).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert!(
                r.status() != StatusCode::UNAUTHORIZED && r.status() != StatusCode::FORBIDDEN,
                "expected exempt {exempt} not blocked by auth, got {}",
                r.status()
            );
        }

        // POST /api/mesh/manifests MUST require operator auth
        let unauth_manifest_post = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/manifests")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_manifest_post.status(), StatusCode::UNAUTHORIZED);

        // Protected route rejected with 401
        let unauth = app
            .clone()
            .oneshot(HttpRequest::builder().uri("/api/mesh/inventory").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 5 failed logins trigger 429 lockout for that TCP peer IP (spoofed X-Real-IP ignored)
        for i in 0..5 {
            let mut req = HttpRequest::builder()
                .method("POST")
                .uri("/api/mesh/auth/login")
                .header("x-real-ip", format!("198.51.100.{}", 10 + i))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"admin","password":"wrong"}"#))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 7], 40000))));
            let bad = app.clone().oneshot(req).await.unwrap();
            assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        }
        let mut locked_req = HttpRequest::builder()
            .method("POST")
            .uri("/api/mesh/auth/login")
            .header("x-real-ip", "198.51.100.99")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"wrong"}"#))
            .unwrap();
        locked_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 7], 40001))));
        let locked = app.clone().oneshot(locked_req).await.unwrap();
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

        // Login with random bootstrap password from another TCP peer IP
        let mut login_req = HttpRequest::builder()
            .method("POST")
            .uri("/api/mesh/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(json!({"username":"admin","password":boot_pw}).to_string()))
            .unwrap();
        login_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 8], 40002))));
        let login = app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let lv: serde_json::Value = serde_json::from_slice(&to_bytes(login.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(lv["must_change_password"], true);
        let old_tok = lv["token"].as_str().unwrap().to_string();

        // Protected route returns 403 PASSWORD_CHANGE_REQUIRED before rotation
        let blocked = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/inventory")
                    .header("authorization", format!("Bearer {old_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        // Change password rotates secret and returns fresh token
        let chg = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/change-password")
                    .header("authorization", format!("Bearer {old_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"current_password":boot_pw,"new_password":"StrongNewPassword!2026"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chg.status(), StatusCode::OK);
        let cv: serde_json::Value = serde_json::from_slice(&to_bytes(chg.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(cv["must_change_password"], false);
        let new_tok = cv["token"].as_str().unwrap().to_string();

        // Old token invalidated immediately
        let old_check = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/inventory")
                    .header("authorization", format!("Bearer {old_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_check.status(), StatusCode::UNAUTHORIZED);

        // New token unlocks protected route
        let ok_check = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/inventory")
                    .header("authorization", format!("Bearer {new_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_check.status(), StatusCode::OK);

        // Logout revokes token
        let lo = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/logout")
                    .header("authorization", format!("Bearer {new_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lo.status(), StatusCode::OK);

        let after_lo = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/inventory")
                    .header("authorization", format!("Bearer {new_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_lo.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn ed25519_operator_key_challenge_verify_replay_and_revoke() {
        use ed25519_dalek::{Signer, SigningKey};

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        // Backward compat: write legacy admin_auth.json WITHOUT operator_keys field.
        let legacy_salt = random_hex(16);
        let legacy_pw = "LegacyBootstrap!2026";
        let legacy_hash =
            pbkdf2_hmac_sha256(legacy_pw.as_bytes(), &hex::decode(&legacy_salt).unwrap(), 1_000);
        let legacy_json = json!({
            "schema": "nosignalmesh.auth.v1",
            "username": "admin",
            "password_salt_hex": legacy_salt,
            "password_hash_hex": hex::encode(legacy_hash),
            "pbkdf2_iterations": 1_000,
            "must_change_password": false,
            "session_secret_hex": random_hex(32),
            "updated_at": Utc::now().to_rfc3339(),
        });
        fs::write(
            state_dir.join(AUTH_CONFIG_FILE),
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let (auth_mgr, boot_pw) = AuthManager::open(&state_dir, true, None, 1_000).unwrap();
        assert!(boot_pw.is_none());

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
                site_name: "auth-key-test".to_string(),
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
        let mut st = SidecarState::with_dirs(router, ps, policy, None, Some(state_dir.clone()), None);
        st.auth = Arc::new(auth_mgr);
        let app = build_sidecar_router(st.clone());

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());

        // 1. Unauth key registration -> 401
        let unauth_reg = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/keys")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"label":"field-yubikey","public_key_hex":pub_hex}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_reg.status(), StatusCode::UNAUTHORIZED);

        // 2. Password login to obtain operator session
        let login = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username":"admin","password":legacy_pw}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let login_val: Value =
            serde_json::from_slice(&to_bytes(login.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let admin_tok = login_val["token"].as_str().unwrap().to_string();

        // 3. Register key -> 201 and persists with 0600 mode
        let reg = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/keys")
                    .header("authorization", format!("Bearer {admin_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"label":"field-yubikey","public_key_hex":pub_hex}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::CREATED);
        let reg_val: Value =
            serde_json::from_slice(&to_bytes(reg.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        let key_id = reg_val["key_id"].as_str().unwrap().to_string();
        assert_eq!(key_id.len(), 16);
        assert_eq!(reg_val["label"], "field-yubikey");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state_dir.join(AUTH_CONFIG_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 4. List keys -> contains registered key
        let list = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/auth/keys")
                    .header("authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let list_val: Value =
            serde_json::from_slice(&to_bytes(list.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(list_val["keys"].as_array().unwrap().len(), 1);

        // 5. Exempt challenge endpoint -> 200
        let chal = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/challenge")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"key_id": key_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chal.status(), StatusCode::OK);
        let chal_val: Value =
            serde_json::from_slice(&to_bytes(chal.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        let nonce = chal_val["nonce"].as_str().unwrap().to_string();
        let message = chal_val["message"].as_str().unwrap().to_string();
        assert_eq!(chal_val["expires_in_s"], 60);
        assert_eq!(message, format!("nosignalmesh-auth-v1:{nonce}:{key_id}"));

        // 6. Sign & verify -> 200 + session cookie + Bearer token unlocks /api/mesh/summary
        let sig_hex = hex::encode(signing_key.sign(message.as_bytes()).to_bytes());
        let ver = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/verify-key")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"key_id":key_id,"nonce":nonce,"signature_hex":sig_hex}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ver.status(), StatusCode::OK);
        let set_cookie = ver
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let ver_val: Value =
            serde_json::from_slice(&to_bytes(ver.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        let key_tok = ver_val["token"].as_str().unwrap().to_string();

        let sum = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/summary")
                    .header("authorization", format!("Bearer {key_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sum.status(), StatusCode::OK);

        // 7. Replay of same nonce -> 401 INVALID_CHALLENGE
        let replay = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/verify-key")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"key_id":key_id,"nonce":nonce,"signature_hex":sig_hex}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        let replay_val: Value =
            serde_json::from_slice(&to_bytes(replay.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(replay_val["code"], "INVALID_CHALLENGE");

        // 8. Tampered signature -> 401 INVALID_SIGNATURE and lockout after 5 failures
        for _ in 0..5 {
            let c2 = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .method("POST")
                        .uri("/api/mesh/auth/challenge")
                        .header("content-type", "application/json")
                        .body(Body::from(json!({"key_id": key_id}).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let cv2: Value =
                serde_json::from_slice(&to_bytes(c2.into_body(), 1024 * 1024).await.unwrap())
                    .unwrap();
            let n2 = cv2["nonce"].as_str().unwrap().to_string();
            let m2 = cv2["message"].as_str().unwrap().to_string();
            let mut bad_sig = signing_key.sign(m2.as_bytes()).to_bytes();
            bad_sig[0] ^= 0xff;
            let mut vreq = HttpRequest::builder()
                .method("POST")
                .uri("/api/mesh/auth/verify-key")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"key_id":key_id,"nonce":n2,"signature_hex":hex::encode(bad_sig)})
                        .to_string(),
                ))
                .unwrap();
            vreq.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 41000))));
            let vr = app.clone().oneshot(vreq).await.unwrap();
            assert_eq!(vr.status(), StatusCode::UNAUTHORIZED);
        }
        let mut lreq = HttpRequest::builder()
            .method("POST")
            .uri("/api/mesh/auth/verify-key")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"key_id":key_id,"nonce":"00","signature_hex":"00"}).to_string(),
            ))
            .unwrap();
        lreq.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 41001))));
        let locked = app.clone().oneshot(lreq).await.unwrap();
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

        // 9. Revoke key -> 200, subsequent challenge -> 404
        let del = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("DELETE")
                    .uri(format!("/api/mesh/auth/keys/{key_id}"))
                    .header("authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);
        let chal_after = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/challenge")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"key_id": key_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chal_after.status(), StatusCode::NOT_FOUND);

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[test]
    fn reload_from_disk_picks_up_rotated_password_and_secret() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let (auth_mgr, boot_pw) = AuthManager::open(&state_dir, true, None, 1_000).unwrap();
        let boot_pw = boot_pw.unwrap();
        assert!(auth_mgr.must_change_password());
        let old_rec = auth_mgr.record.read().clone().unwrap();
        let old_tok = AuthManager::issue_token(&old_rec).unwrap();
        assert!(auth_mgr.verify_token(&old_tok));

        // Sleep slightly so filesystem mtime advances even on coarse clocks.
        std::thread::sleep(std::time::Duration::from_millis(20));

        // Externally rotate password and session_secret_hex (simulating openmapzim-node).
        let new_salt = random_hex(16);
        let new_secret = random_hex(32);
        let new_hash = pbkdf2_hmac_sha256(
            b"RotatedSecurePass!99",
            &hex::decode(&new_salt).unwrap(),
            1_000,
        );
        let rotated = AdminAuthFile {
            schema: "nosignalmesh.auth.v1".to_string(),
            username: "admin".to_string(),
            password_salt_hex: new_salt,
            password_hash_hex: hex::encode(new_hash),
            pbkdf2_iterations: 1_000,
            must_change_password: false,
            session_secret_hex: new_secret,
            updated_at: Utc::now().to_rfc3339(),
            operator_keys: Vec::new(),
        };
        write_auth_file_atomic(&state_dir, &rotated).unwrap();
        let new_tok = AuthManager::issue_token(&rotated).unwrap();

        // Without restarting AuthManager, verify_token reloads disk and accepts new_tok.
        assert!(auth_mgr.verify_token(&new_tok));
        assert!(!auth_mgr.must_change_password());
        assert!(!auth_mgr.verify_token(&old_tok));
        let reloaded = auth_mgr.record.read().clone().unwrap();
        assert!(!AuthManager::verify_password_raw(&reloaded, &boot_pw));
        assert!(AuthManager::verify_password_raw(&reloaded, "RotatedSecurePass!99"));
    }

    async fn spawn_test_sidecar(loopback_bound: bool) -> (SidecarState, String, TempDir) {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let (auth_mgr, boot_pw_opt) = AuthManager::open(&state_dir, true, None, 2_000).unwrap();
        let boot_pw = boot_pw_opt.unwrap();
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
                site_name: "boundary-test".to_string(),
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
        let mut st = crate::sidecar::SidecarState::with_dirs(
            router,
            ps,
            policy,
            None,
            Some(state_dir),
            None,
        );
        st.auth = Arc::new(auth_mgr);
        st.loopback_bound = loopback_bound;
        (st, boot_pw, tmp)
    }

    #[test]
    fn nb12_nb13_host_header_validator() {
        for ok_host in [
            "127.0.0.1",
            "127.0.0.1:8094",
            "localhost",
            "localhost:8094",
            "LOCALHOST:80",
            "[::1]",
            "[::1]:8094",
        ] {
            assert!(is_allowed_loopback_host(ok_host), "expected allowed: {ok_host}");
        }
        for bad_host in [
            "",
            "evil.attacker.com:8094",
            "127.0.0.1.nip.io:8094",
            "192.168.1.10:8094",
            "0.0.0.0:8094",
            "localhost.localdomain",
            "localhost:0",
            "localhost:99999",
            "user@localhost:8094",
            "localhost/evil",
        ] {
            assert!(!is_allowed_loopback_host(bad_host), "expected rejected: {bad_host}");
        }
    }

    #[tokio::test]
    async fn nb12_nb13_loopback_trusted_and_dns_rebinding_rejected() {
        let (st, _pw, _tmp) = spawn_test_sidecar(true).await;
        let app = build_sidecar_router(st.clone());
        let loop_ci = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678)));

        // NB-12: Loopback bind + loopback peer + valid Host bypasses login.
        for host in ["127.0.0.1:8094", "localhost:8094", "LOCALHOST", "[::1]:8094"] {
            let mut req = HttpRequest::builder()
                .uri("/api/mesh/bootstrap/status")
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(loop_ci);
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "host={host}");
        }
        let mut auth_req = HttpRequest::builder()
            .uri("/api/mesh/auth/status")
            .header("host", "127.0.0.1:8094")
            .body(Body::empty())
            .unwrap();
        auth_req.extensions_mut().insert(loop_ci);
        let auth_resp = app.clone().oneshot(auth_req).await.unwrap();
        let auth_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(auth_resp.into_body(), 16 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(auth_json["trust_mode"], "localhost_trusted");
        assert_eq!(auth_json["loopback_bound"], true);
        assert_eq!(auth_json["authenticated"], true);

        // Fail closed if ConnectInfo is missing even when Host is localhost.
        let no_ci_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/bootstrap/status")
                    .header("host", "127.0.0.1:8094")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_ci_resp.status(), StatusCode::UNAUTHORIZED);

        // NB-13: DNS rebinding Host rejected with 403 HOST_FORBIDDEN on / and /api/mesh/*.
        for bad_host in ["evil.attacker.com:8094", "127.0.0.1.nip.io:8094", "192.168.1.10:8094"] {
            for path in ["/", "/api/mesh/bootstrap/status", "/api/mesh/health"] {
                let mut req = HttpRequest::builder()
                    .uri(path)
                    .header("host", bad_host)
                    .body(Body::empty())
                    .unwrap();
                req.extensions_mut().insert(loop_ci);
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={bad_host} path={path}");
                let body: Value = serde_json::from_slice(
                    &axum::body::to_bytes(resp.into_body(), 16 * 1024).await.unwrap(),
                )
                .unwrap();
                assert_eq!(body["code"], "HOST_FORBIDDEN");
            }
        }
        // Missing Host header rejected with 403 HOST_FORBIDDEN.
        let mut missing_host = HttpRequest::builder()
            .uri("/api/mesh/bootstrap/status")
            .body(Body::empty())
            .unwrap();
        missing_host.extensions_mut().insert(loop_ci);
        let resp_missing = app.clone().oneshot(missing_host).await.unwrap();
        assert_eq!(resp_missing.status(), StatusCode::FORBIDDEN);

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn nb14_nb15_non_loopback_bind_enforces_auth_and_rotation() {
        let (st, boot_pw, _tmp) = spawn_test_sidecar(false).await;
        let app = build_sidecar_router(st.clone());
        let loop_ci = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45678)));

        // NB-14: Even loopback peer + Host: 127.0.0.1:8094 gets 401 when bound non-loopback.
        for (method, path) in [
            ("GET", "/api/mesh/bootstrap/status"),
            ("POST", "/api/mesh/bootstrap/refresh"),
            ("POST", "/api/mesh/quickstart"),
            ("GET", "/api/mesh/summary"),
        ] {
            let mut req = HttpRequest::builder()
                .method(method)
                .uri(path)
                .header("host", "127.0.0.1:8094")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            req.extensions_mut().insert(loop_ci);
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }

        let mut auth_req = HttpRequest::builder()
            .uri("/api/mesh/auth/status")
            .header("host", "127.0.0.1:8094")
            .body(Body::empty())
            .unwrap();
        auth_req.extensions_mut().insert(loop_ci);
        let auth_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(app.clone().oneshot(auth_req).await.unwrap().into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(auth_json["trust_mode"], "auth_required");
        assert_eq!(auth_json["loopback_bound"], false);

        // NB-15: Login returns must_change_password=true; protected endpoint returns 403 until rotated.
        let login_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"username": "admin", "password": boot_pw}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let login_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(login_resp.into_body(), 16 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(login_json["must_change_password"], true);
        let old_tok = login_json["token"].as_str().unwrap().to_string();

        let blocked = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/bootstrap/status")
                    .header("authorization", format!("Bearer {old_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        let rot_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/mesh/auth/change-password")
                    .header("authorization", format!("Bearer {old_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "current_password": boot_pw,
                            "new_password": "StrongMeshPassword!2026"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_resp.status(), StatusCode::OK);
        let new_tok = serde_json::from_slice::<Value>(
            &axum::body::to_bytes(rot_resp.into_body(), 16 * 1024).await.unwrap(),
        )
        .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();

        let ok_after = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/mesh/bootstrap/status")
                    .header("authorization", format!("Bearer {new_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_after.status(), StatusCode::OK);

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn p0_cross_origin_csrf_and_proxy_forwarding_blocked_on_loopback() {
        let (st, _boot_pw, _tmp) = spawn_test_sidecar(true).await;
        let app = build_sidecar_router(st.clone());

        // 1. Third-party Origin on loopback control endpoint -> 403 ORIGIN_FORBIDDEN, no ACAO: *
        let mut cross_origin_get = HttpRequest::builder()
            .method("GET")
            .uri("/api/mesh/config")
            .header(header::HOST, "127.0.0.1:8094")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap();
        cross_origin_get
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51001))));
        let resp = app.clone().oneshot(cross_origin_get).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // 2. Sec-Fetch-Site: cross-site on loopback control endpoint -> 403 CROSS_ORIGIN_FORBIDDEN
        let mut sfs_post = HttpRequest::builder()
            .method("POST")
            .uri("/api/mesh/quickstart")
            .header(header::HOST, "127.0.0.1:8094")
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        sfs_post
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51002))));
        let resp_sfs = app.clone().oneshot(sfs_post).await.unwrap();
        assert_eq!(resp_sfs.status(), StatusCode::FORBIDDEN);

        // 3. Preflight-less text/plain CSRF on JSON mutating endpoint -> 415 UNSUPPORTED_MEDIA_TYPE
        let mut plain_post = HttpRequest::builder()
            .method("POST")
            .uri("/api/mesh/quickstart")
            .header(header::HOST, "127.0.0.1:8094")
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from("{}"))
            .unwrap();
        plain_post
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51003))));
        let resp_plain = app.clone().oneshot(plain_post).await.unwrap();
        assert_eq!(resp_plain.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 4. OPTIONS preflight from https://evil.example on control route -> 403 (no ACAO: *)
        let mut evil_opt = HttpRequest::builder()
            .method("OPTIONS")
            .uri("/api/mesh/auth/keys")
            .header(header::HOST, "127.0.0.1:8094")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap();
        evil_opt
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51004))));
        let resp_opt = app.clone().oneshot(evil_opt).await.unwrap();
        assert_eq!(resp_opt.status(), StatusCode::FORBIDDEN);
        assert!(resp_opt.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // 5. Public read-only /api/mesh/health still emits ACAO: *
        let mut health_req = HttpRequest::builder()
            .method("GET")
            .uri("/api/mesh/health")
            .header(header::HOST, "127.0.0.1:8094")
            .header(header::ORIGIN, "https://viewer.example")
            .body(Body::empty())
            .unwrap();
        health_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51005))));
        let resp_health = app.clone().oneshot(health_req).await.unwrap();
        assert_eq!(resp_health.status(), StatusCode::OK);
        assert_eq!(
            resp_health
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );

        // 6. Proxied request over loopback carrying X-Forwarded-For / X-NoSignal-Forwarded
        //    MUST NOT inherit localhost_trusted -> 401 AUTH_REQUIRED
        for (hdr_name, hdr_val) in [
            ("x-forwarded-for", "203.0.113.50"),
            ("x-real-ip", "203.0.113.50"),
            ("x-nosignal-forwarded", "1"),
            ("forwarded", "for=203.0.113.50"),
        ] {
            let mut proxied = HttpRequest::builder()
                .method("GET")
                .uri("/api/mesh/config")
                .header(header::HOST, "127.0.0.1:8094")
                .header(hdr_name, hdr_val)
                .body(Body::empty())
                .unwrap();
            proxied
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51006))));
            let r = app.clone().oneshot(proxied).await.unwrap();
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "proxied header {hdr_name} must disable localhost_trusted"
            );
        }

        // 7. Invalid redirect archive_id control chars return 403/400 without panicking
        let mut bad_redir = HttpRequest::builder()
            .method("GET")
            .uri("/content/bad%0d%0aheader")
            .header(header::HOST, "127.0.0.1:8094")
            .body(Body::empty())
            .unwrap();
        bad_redir
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51007))));
        let r_bad = app.clone().oneshot(bad_redir).await.unwrap();
        assert!(
            r_bad.status() == StatusCode::FORBIDDEN || r_bad.status() == StatusCode::BAD_REQUEST,
            "got {}",
            r_bad.status()
        );

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }

    #[test]
    fn p1_failures_map_is_bounded_and_spoofed_x_real_ip_ignored() {
        let dir = TempDir::new().unwrap();
        let (mgr, _) = AuthManager::open(dir.path(), true, Some("BootPass123!"), 1_000).unwrap();

        // Untrusted TCP peer rotating X-Real-IP maps to its real peer IP, not the header
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-real-ip", "198.51.100.1".parse().unwrap());
        let peer = SocketAddr::from(([203, 0, 113, 44], 55555));
        assert_eq!(client_ip_key(Some(peer), &hdrs), "203.0.113.44");

        // Bounded HashMap prevents unbounded memory growth under rotating peer IPs
        for i in 0..(MAX_FAILURE_TRACKED_CLIENTS + 200) {
            mgr.record_failure(&format!("10.0.{}.{}", (i / 256) % 256, i % 256));
        }
        assert!(mgr.failures.read().len() <= MAX_FAILURE_TRACKED_CLIENTS);
    }

    #[tokio::test]
    async fn p0_desktop_embed_token_allows_tauri_iframe_and_blocks_evil_origins() {
        let (mut st, _pw, _tmp) = spawn_test_sidecar(true).await;
        st.loopback_bound = true;

        // A. Standalone mode (desktop_embed_token = None): Sec-Fetch-Site: cross-site is 403
        let app_standalone = build_sidecar_router(st.clone());
        let mut req_standalone = HttpRequest::builder()
            .method("GET")
            .uri("/mesh/")
            .header(header::HOST, "127.0.0.1:8094")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-dest", "iframe")
            .body(Body::empty())
            .unwrap();
        req_standalone
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52001))));
        let resp = app_standalone.oneshot(req_standalone).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // B. Embedded Desktop Tauri mode with 64-hex capability token
        let tok = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string();
        st.desktop_embed_token = Some(tok.clone());
        let app = build_sidecar_router(st.clone());

        // B1. Initial iframe GET /mesh/?desktop_token=<tok> with Sec-Fetch-Site: cross-site -> 200
        //     and emits Tauri frame-ancestors CSP!
        let mut req_mesh = HttpRequest::builder()
            .method("GET")
            .uri(format!("/mesh/?desktop_token={tok}"))
            .header(header::HOST, "127.0.0.1:8094")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-dest", "iframe")
            .body(Body::empty())
            .unwrap();
        req_mesh
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52002))));
        let resp_mesh = app.clone().oneshot(req_mesh).await.unwrap();
        assert_eq!(resp_mesh.status(), StatusCode::OK);
        let csp = resp_mesh
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("tauri://localhost"));
        assert!(csp.contains("http://tauri.localhost"));
        assert!(csp.contains("https://tauri.localhost"));

        // B2. Wrong or missing token on GET /mesh/ with Sec-Fetch-Site: cross-site -> 403
        for uri in ["/mesh/", "/mesh/?desktop_token=0000000000000000000000000000000000000000000000000000000000000000"] {
            let mut bad_mesh = HttpRequest::builder()
                .method("GET")
                .uri(uri)
                .header(header::HOST, "127.0.0.1:8094")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap();
            bad_mesh
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52003))));
            let r = app.clone().oneshot(bad_mesh).await.unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "uri={uri} must be blocked");
        }

        // B3. API requests from inside iframe (same-origin 127.0.0.1 + cross-site fetch metadata)
        //     and from macOS/Linux/Windows Tauri origins with X-NoSignal-Desktop-Token -> 200
        for origin in [
            "http://127.0.0.1:8094",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ] {
            let mut api_req = HttpRequest::builder()
                .method("GET")
                .uri("/api/mesh/summary")
                .header(header::HOST, "127.0.0.1:8094")
                .header(header::ORIGIN, origin)
                .header("sec-fetch-site", "cross-site")
                .header(DESKTOP_EMBED_TOKEN_HEADER, &tok)
                .body(Body::empty())
                .unwrap();
            api_req
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52004))));
            let r = app.clone().oneshot(api_req).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK, "origin={origin} with valid token should pass");
        }

        // B4. Mutating POST with valid token + Sec-Fetch-Site: cross-site succeeds, while evil Origin -> 403
        let mut evil_origin = HttpRequest::builder()
            .method("GET")
            .uri("/api/mesh/summary")
            .header(header::HOST, "127.0.0.1:8094")
            .header(header::ORIGIN, "https://evil.example")
            .header("sec-fetch-site", "cross-site")
            .header(DESKTOP_EMBED_TOKEN_HEADER, &tok)
            .body(Body::empty())
            .unwrap();
        evil_origin
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52005))));
        let r_evil = app.clone().oneshot(evil_origin).await.unwrap();
        assert_eq!(r_evil.status(), StatusCode::FORBIDDEN);

        st.mesh_router.shutdown().await.unwrap();
        st.private_sync.shutdown().await.unwrap();
    }
}
