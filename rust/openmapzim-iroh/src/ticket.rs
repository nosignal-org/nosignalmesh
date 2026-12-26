use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    str::FromStr,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey, TransportAddr};
use iroh_blobs::{ticket::BlobTicket, BlobFormat, Hash};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedNodeKey {
    pub node_id: String,
    pub short_id: String,
    pub secret_hex: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NodeIdentity {
    pub secret_key: SecretKey,
    pub endpoint_id: EndpointId,
    pub node_id: String,
    pub short_id: String,
    pub created_at: String,
}

impl NodeIdentity {
    /// Load or generate a persistent Ed25519 `EndpointId` keypair in `state_dir/<filename>`.
    pub fn load_or_create(state_dir: &Path, filename: &str) -> Result<Self> {
        fs::create_dir_all(state_dir)?;
        let path = state_dir.join(filename);
        if path.is_file() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(persisted) = serde_json::from_str::<PersistedNodeKey>(&raw) {
                    if let Ok(sec_bytes) = hex::decode(persisted.secret_hex.trim()) {
                        if sec_bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&sec_bytes);
                            let secret_key = SecretKey::from_bytes(&arr);
                            let endpoint_id = secret_key.public();
                            let node_id = hex::encode(endpoint_id.as_bytes());
                            let short_id = node_id[..12].to_string();
                            return Ok(Self {
                                secret_key,
                                endpoint_id,
                                node_id,
                                short_id,
                                created_at: persisted.created_at,
                            });
                        }
                    }
                }
            }
        }

        let mut secret_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut secret_bytes);
        let secret_key = SecretKey::from_bytes(&secret_bytes);
        let endpoint_id = secret_key.public();
        let node_id = hex::encode(endpoint_id.as_bytes());
        let short_id = node_id[..12].to_string();
        let created_at = Utc::now().to_rfc3339();

        let persisted = PersistedNodeKey {
            node_id: node_id.clone(),
            short_id: short_id.clone(),
            secret_hex: hex::encode(secret_bytes),
            created_at: created_at.clone(),
        };
        let json = serde_json::to_string_pretty(&persisted)?;
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        {
            let mut f = File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }

        Ok(Self {
            secret_key,
            endpoint_id,
            node_id,
            short_id,
            created_at,
        })
    }

    /// Loads or creates the public mesh identity (`node_key.json`).
    pub fn load_or_create_public(state_dir: &Path) -> Result<Self> {
        Self::load_or_create(state_dir, "node_key.json")
    }

    /// Loads or creates the isolated private track sync identity (`private_sync_key.json`),
    /// asserting it is strictly distinct from the public mesh `EndpointId`.
    pub fn load_or_create_private_sync(state_dir: &Path, public_id: Option<&EndpointId>) -> Result<Self> {
        let mut id = Self::load_or_create(state_dir, "private_sync_key.json")?;
        if let Some(pub_id) = public_id {
            if &id.endpoint_id == pub_id {
                // Guarantee distinctness even if a caller somehow copied the key file.
                let _ = fs::remove_file(state_dir.join("private_sync_key.json"));
                id = Self::load_or_create(state_dir, "private_sync_key.json")?;
            }
        }
        Ok(id)
    }
}

/// Compact QR-compatible URI (`iroh://<short_id>@<addr>/<blake3_root>`), matching `MESH_API_SPEC.md` §2.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactIrohUri {
    pub short_id: String,
    pub addr: String,
    pub blake3_root: String,
}

impl CompactIrohUri {
    pub fn new(short_id: impl Into<String>, addr: impl Into<String>, blake3_root: impl Into<String>) -> Self {
        Self {
            short_id: short_id.into(),
            addr: addr.into(),
            blake3_root: blake3_root.into(),
        }
    }

    pub fn to_uri(&self) -> String {
        let addr = if self.addr.trim().is_empty() {
            "127.0.0.1:8093"
        } else {
            self.addr.trim()
        };
        format!("iroh://{}@{}/{}", self.short_id, addr, self.blake3_root)
    }

    pub fn parse(uri: &str) -> Result<Self> {
        let rest = uri
            .strip_prefix("iroh://")
            .context("URI must start with iroh://")?;
        let (left, root) = rest
            .split_once('/')
            .context("URI missing /<blake3_root>")?;
        let (short_id, addr) = left
            .split_once('@')
            .context("URI missing <short_id>@<addr>")?;
        if short_id.is_empty() || addr.is_empty() || root.len() != 64 {
            bail!("invalid compact iroh URI fields");
        }
        Ok(Self {
            short_id: short_id.to_string(),
            addr: addr.to_string(),
            blake3_root: root.to_string(),
        })
    }
}

/// Standard `iroh-blobs` `BlobTicket` helper.
pub fn make_blob_ticket(addr: EndpointAddr, blake3_root: &[u8; 32]) -> BlobTicket {
    BlobTicket::new(addr, Hash::from_bytes(*blake3_root), BlobFormat::Raw)
}

pub fn parse_blob_ticket(raw: &str) -> Result<BlobTicket> {
    BlobTicket::from_str(raw.trim()).map_err(|e| anyhow::anyhow!("invalid BlobTicket: {e}"))
}

pub const MAX_QR_URI_BYTES: usize = 520;
pub const INLINE_QR_PIVOT_BYTES: usize = 260;
pub const MAX_MANIFEST_BYTES: usize = 4096;
pub const MISSION_MANIFEST_SCHEMA: &str = "nosignalmaps.mission-manifest.v1";
pub const MISSION_MANIFEST_SHARE_SCOPE: &str = "manifest_only";

fn default_true() -> bool {
    true
}

fn is_valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_forbidden_pack_filename(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return true;
    }
    trimmed.to_ascii_lowercase().starts_with("personal_tracks")
}

fn validate_wifi_tuple(w: &[String]) -> Result<()> {
    if w.len() != 2 && w.len() != 3 {
        bail!("Wi-Fi hotspot tuple `w` must have 2 or 3 elements: [ssid, pass] or [ssid, pass, sec]");
    }
    let ssid = &w[0];
    let pass = &w[1];
    let sec = w.get(2).map(|s| s.as_str()).unwrap_or("WPA2");

    if ssid.is_empty() || ssid.chars().count() > 32 || ssid.len() > 32 {
        bail!("Wi-Fi SSID must be 1..=32 bytes/chars");
    }
    if ssid.chars().any(|c| c.is_control() || c == ';') {
        bail!("Wi-Fi SSID contains disallowed control characters or semicolon");
    }
    if pass.chars().any(|c| c.is_control() || c == ';') {
        bail!("Wi-Fi password contains disallowed control characters or semicolon");
    }
    if !matches!(sec, "WPA2" | "WPA3" | "WPA" | "nopass") {
        bail!("Wi-Fi security must be one of WPA2, WPA3, WPA, nopass");
    }
    if sec == "nopass" {
        if !pass.is_empty() {
            bail!("Wi-Fi password must be empty when security is nopass");
        }
    } else {
        let pass_len = pass.chars().count();
        if pass_len != 0 && !(8..=63).contains(&pass_len) {
            bail!("Wi-Fi password must be empty or 8..=63 chars");
        }
    }
    Ok(())
}

/// Compact Offline Mission QR payload (`nosignalmaps://m?v=1&d=<base64url(deflate-JSON)>`, legacy `terrazim://` accepted).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MissionQrPayload {
    #[serde(default)]
    pub iroh: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub m: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b: Option<[f64; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<Vec<[f64; 4]>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub w: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<String>,
}

impl MissionQrPayload {
    pub fn encode_uri(&self) -> Result<String> {
        let json_bytes = serde_json::to_vec(self)?;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&json_bytes)?;
        let deflated = encoder.finish()?;
        let b64 = URL_SAFE_NO_PAD.encode(deflated);
        Ok(format!("nosignalmaps://m?v=1&d={b64}"))
    }

    pub fn decode_uri(uri: &str) -> Result<Self> {
        let trimmed = uri.trim();
        let b64 = trimmed
            .strip_prefix("nosignalmaps://m?v=1&d=")
            .or_else(|| trimmed.strip_prefix("terrazim://m?v=1&d="))
            .context("URI must start with nosignalmaps://m?v=1&d= (or legacy terrazim://m?v=1&d=)")?;
        let compressed = URL_SAFE_NO_PAD
            .decode(b64)
            .context("decoding base64url QR payload")?;
        let mut decoder = ZlibDecoder::new(&compressed[..]);
        let mut json_bytes = Vec::new();
        decoder
            .read_to_end(&mut json_bytes)
            .context("inflating zlib QR payload")?;
        let payload = serde_json::from_slice(&json_bytes)?;
        Ok(payload)
    }

    /// Validates optional hotspot credentials `w`, manifest root `m`, and enforces the 520-byte QR URI hard cap.
    pub fn validate_qr_budget(&self) -> Result<usize> {
        if let Some(ref w) = self.w {
            validate_wifi_tuple(w)?;
        }
        if let Some(ref m) = self.m {
            if !is_valid_hex_64(m) {
                bail!("mission manifest root `m` must be 64 hex chars");
            }
        }
        let uri = self.encode_uri()?;
        if uri.len() > MAX_QR_URI_BYTES {
            bail!(
                "Mission QR URI exceeds hard budget: {} > {} bytes",
                uri.len(),
                MAX_QR_URI_BYTES
            );
        }
        Ok(uri.len())
    }
}

/// Compact PACE pin specification inside a `MissionManifestV1` AOI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacePinSpec {
    pub role_idx: u8,
    pub lat: f64,
    pub lon: f64,
    pub rings_bitmask: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Area of Interest descriptor for `MissionManifestV1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MissionManifestAoi {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polygon_geojson: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pace_locations: Option<Vec<PacePinSpec>>,
}

/// Content-addressed pack reference inside `MissionManifestV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionManifestPack {
    pub filename: String,
    pub layer: String,
    pub format: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_blake3_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_size_bytes: Option<u64>,
    #[serde(default = "default_true")]
    pub required: bool,
}

/// Mission Manifest v1 (`nosignalmaps.mission-manifest.v1`, `<= 4096` bytes JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MissionManifestV1 {
    pub schema: String,
    pub manifest_version: u32,
    pub mission_name: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub share_scope: String,
    pub aoi: MissionManifestAoi,
    pub packs: Vec<MissionManifestPack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_http_url: Option<String>,
}

impl MissionManifestV1 {
    /// Validates schema, scope, JSON byte budget, BLAKE3 roots, AOI fields, and private-track exclusion.
    pub fn validate(&self) -> Result<usize> {
        if self.schema != MISSION_MANIFEST_SCHEMA {
            bail!(
                "unsupported mission manifest schema: {} (expected {})",
                self.schema,
                MISSION_MANIFEST_SCHEMA
            );
        }
        if self.manifest_version != 1 {
            bail!("unsupported manifest_version: {} (expected 1)", self.manifest_version);
        }
        if self.share_scope != MISSION_MANIFEST_SHARE_SCOPE {
            bail!(
                "invalid share_scope: {} (expected {})",
                self.share_scope,
                MISSION_MANIFEST_SHARE_SCOPE
            );
        }
        if self.mission_name.trim().is_empty() {
            bail!("mission_name must be non-empty");
        }
        if !matches!(self.aoi.mode.as_str(), "full_pack" | "polygon" | "pace_bullseye") {
            bail!("invalid aoi.mode: {}", self.aoi.mode);
        }
        if let Some(ref pins) = self.aoi.pace_locations {
            if pins.len() > 4 {
                bail!("aoi.pace_locations supports at most 4 PACE pins");
            }
            for pin in pins {
                if pin.role_idx > 3 {
                    bail!("PACE role_idx must be 0..=3, got {}", pin.role_idx);
                }
                if !(-90.0..=90.0).contains(&pin.lat) || !(-180.0..=180.0).contains(&pin.lon) {
                    bail!("PACE pin coordinates out of range: ({}, {})", pin.lat, pin.lon);
                }
            }
        }
        if self.packs.is_empty() {
            bail!("mission manifest must include at least one pack");
        }
        for pack in &self.packs {
            if is_forbidden_pack_filename(&pack.filename) {
                bail!("forbidden pack filename in manifest: {}", pack.filename);
            }
            if !matches!(
                pack.format.as_str(),
                "zim" | "mbtiles" | "tak_zip" | "gpx" | "kml" | "any"
            ) {
                bail!("unsupported pack format: {}", pack.format);
            }
            if !is_valid_hex_64(&pack.blake3_root) {
                bail!(
                    "pack `{}` blake3_root must be 64 hex chars",
                    pack.filename
                );
            }
            if let Some(ref idx_root) = pack.idx_blake3_root {
                if !is_valid_hex_64(idx_root) {
                    bail!(
                        "pack `{}` idx_blake3_root must be 64 hex chars",
                        pack.filename
                    );
                }
            }
        }
        let json_len = serde_json::to_vec(self)?.len();
        if json_len > MAX_MANIFEST_BYTES {
            bail!(
                "Mission manifest JSON exceeds {} bytes: {} bytes",
                MAX_MANIFEST_BYTES,
                json_len
            );
        }
        Ok(json_len)
    }
}

pub fn endpoint_addr_with_direct(id: EndpointId, addrs: impl IntoIterator<Item = SocketAddr>) -> EndpointAddr {
    let mut ea = EndpointAddr::new(id);
    for a in addrs {
        ea = ea.with_ip_addr(a);
    }
    ea
}

/// Returns `true` if `raw` embeds an IPv4 or IPv6 literal host.
pub fn url_host_is_ip_literal(raw: &str) -> bool {
    if let Ok(parsed) = Url::parse(raw.trim()) {
        if let Some(host) = parsed.host_str() {
            let trimmed = host.trim_matches(|c| c == '[' || c == ']');
            return trimmed.parse::<std::net::IpAddr>().is_ok();
        }
    }
    false
}

/// Zero-IP `nosignalmesh://blob/<endpoint_id>/<blake3_root>?size=<bytes>[&name=...][&relay=...][&alpn=...]` ticket
/// (legacy `openmapzim://blob/...` also accepted on parse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenMapZimTicket {
    pub endpoint_id: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
}

/// Canonical brand alias for `OpenMapZimTicket`.
pub type NoSignalMeshTicket = OpenMapZimTicket;

impl OpenMapZimTicket {
    pub fn to_uri(&self) -> Result<String> {
        let mut url = Url::parse(&format!(
            "nosignalmesh://blob/{}/{}",
            self.endpoint_id.trim().to_ascii_lowercase(),
            self.blake3_root.trim().to_ascii_lowercase()
        ))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("size", &self.size_bytes.to_string());
            if let Some(ref name) = self.filename {
                let clean = name.trim();
                if !clean.is_empty() {
                    qp.append_pair("name", clean);
                }
            }
            if let Some(ref relay) = self.relay_url {
                let clean = relay.trim();
                if !clean.is_empty() && !url_host_is_ip_literal(clean) {
                    qp.append_pair("relay", clean);
                }
            }
            if let Some(ref alpn) = self.alpn {
                let clean = alpn.trim();
                if !clean.is_empty() {
                    qp.append_pair("alpn", clean);
                }
            }
        }
        Ok(url.to_string())
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let parsed = Url::parse(raw.trim()).context("invalid nosignalmesh:// / openmapzim:// ticket URL")?;
        if parsed.scheme() != "nosignalmesh" && parsed.scheme() != "openmapzim" {
            bail!("ticket scheme must be nosignalmesh:// (or legacy openmapzim://)");
        }
        if parsed.host_str() != Some("blob") {
            bail!("ticket host must be 'blob'");
        }
        let segs: Vec<&str> = parsed
            .path_segments()
            .context("ticket missing path segments")?
            .filter(|s| !s.is_empty())
            .collect();
        if segs.len() != 2 {
            bail!("ticket must have /<endpoint_id>/<blake3_root>");
        }
        let endpoint_id = segs[0].trim().to_ascii_lowercase();
        let blake3_root = segs[1].trim().to_ascii_lowercase();
        let id_bytes = hex::decode(&endpoint_id).context("invalid endpoint_id hex")?;
        if id_bytes.len() != 32 {
            bail!("endpoint_id must be 64 hex chars");
        }
        let id_arr: [u8; 32] = id_bytes.try_into().unwrap();
        let _ = EndpointId::from_bytes(&id_arr).context("invalid Ed25519 endpoint_id")?;
        let root_bytes = hex::decode(&blake3_root).context("invalid blake3_root hex")?;
        if root_bytes.len() != 32 {
            bail!("blake3_root must be 64 hex chars");
        }

        let mut size_bytes: Option<u64> = None;
        let mut filename: Option<String> = None;
        let mut relay_url: Option<String> = None;
        let mut alpn: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "size" => {
                    size_bytes = Some(v.parse::<u64>().context("invalid ticket size")?);
                }
                "name" => {
                    let s = v.trim();
                    if s.contains('/') || s.contains('\\') || s.contains("..") {
                        bail!("unsafe filename in ticket");
                    }
                    if !s.is_empty() {
                        filename = Some(s.to_string());
                    }
                }
                "relay" => {
                    let s = v.trim();
                    if !s.is_empty() {
                        if url_host_is_ip_literal(s) {
                            bail!("zero-IP ticket cannot embed IP-literal relay URL");
                        }
                        let _ = RelayUrl::from_str(s).context("invalid relay URL in ticket")?;
                        relay_url = Some(s.to_string());
                    }
                }
                "alpn" => {
                    let s = v.trim();
                    if !s.is_empty() {
                        alpn = Some(s.to_string());
                    }
                }
                _ => {}
            }
        }
        let size_bytes = size_bytes.context("ticket missing size query param")?;
        Ok(Self {
            endpoint_id,
            blake3_root,
            size_bytes,
            filename,
            relay_url,
            alpn,
        })
    }

    pub fn parsed_endpoint_id(&self) -> Result<EndpointId> {
        let raw = hex::decode(self.endpoint_id.trim())?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("endpoint_id must be 32 bytes"))?;
        EndpointId::from_bytes(&arr).map_err(|e| anyhow::anyhow!("invalid endpoint_id: {e}"))
    }

    pub fn parsed_root(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(self.blake3_root.trim())?;
        raw.try_into()
            .map_err(|_| anyhow::anyhow!("blake3_root must be 32 bytes"))
    }

    /// Returns a strictly zero-IP `EndpointAddr` containing only `EndpointId` and optional `RelayUrl`.
    pub fn to_zero_ip_endpoint_addr(&self) -> Result<EndpointAddr> {
        let id = self.parsed_endpoint_id()?;
        let mut ea = EndpointAddr::new(id);
        if let Some(ref relay) = self.relay_url {
            if !url_host_is_ip_literal(relay) {
                if let Ok(ru) = RelayUrl::from_str(relay) {
                    ea = ea.with_relay_url(ru);
                }
            }
        }
        Ok(ea)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapPeer {
    pub endpoint_id: String,
    pub short_id: String,
    pub site_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub alpn: String,
    pub endpoint_addr: EndpointAddr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapEntry {
    pub filename: String,
    pub blake3_root: String,
    pub size_bytes: u64,
    pub endpoint_id: String,
    pub ticket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCatalogPayload {
    pub schema: String,
    pub generated_at: String,
    pub signer_endpoint_id: String,
    pub site_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub alpn: String,
    pub bootstrap_peers: Vec<BootstrapPeer>,
    pub tickets: Vec<String>,
    pub entries: Vec<BootstrapEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBootstrapCatalog {
    #[serde(flatten)]
    pub payload: BootstrapCatalogPayload,
    pub signature_alg: String,
    pub signature: String,
}

pub const NOSIGNAL_BOOTSTRAP_SCHEMA: &str = "nosignal.bootstrap.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshSeedPeer {
    pub endpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_addrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoSignalBootstrapPayload {
    pub schema: String,
    pub issued_at: String,
    pub publisher_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default)]
    pub mesh_seeds: Vec<MeshSeedPeer>,
    #[serde(default)]
    pub http_mirrors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_gate: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedNoSignalBootstrap {
    #[serde(flatten)]
    pub payload: NoSignalBootstrapPayload,
    pub signature_alg: String,
    pub signature: String,
}

pub const RELEASE_DELTAS_SCHEMA: &str = "nosignal.deltas.v1";

/// Typed verification errors for release/delta and bootstrap catalogs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogVerifyError {
    #[error("untrusted publisher key: {pubkey}")]
    UntrustedPublisherKey { pubkey: String },
    #[error("stale catalog_seq: incoming {incoming} <= last accepted {last_accepted}")]
    StaleCatalogSeq { incoming: u64, last_accepted: u64 },
    #[error("catalog expired at {expires_at}")]
    ExpiredCatalog { expires_at: String },
    #[error("invalid Ed25519 signature: {detail}")]
    InvalidSignature { detail: String },
    #[error("unsupported catalog schema: {schema}")]
    UnsupportedSchema { schema: String },
    #[error("zero-IP invariant violation: {detail}")]
    ZeroIpViolation { detail: String },
    #[error("malformed catalog payload: {detail}")]
    MalformedPayload { detail: String },
}

impl CatalogVerifyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UntrustedPublisherKey { .. } => "UNTRUSTED_PUBLISHER_KEY",
            Self::StaleCatalogSeq { .. } => "STALE_CATALOG_SEQ",
            Self::ExpiredCatalog { .. } => "EXPIRED_CATALOG",
            Self::InvalidSignature { .. } => "INVALID_SIGNATURE",
            Self::UnsupportedSchema { .. } => "UNSUPPORTED_SCHEMA",
            Self::ZeroIpViolation { .. } => "ZERO_IP_VIOLATION",
            Self::MalformedPayload { .. } => "MALFORMED_CATALOG",
        }
    }
}

/// Trust policy governing pinned Ed25519 publisher keys.
#[derive(Debug, Clone, Default)]
pub struct CatalogTrustPolicy {
    pub trusted_publisher_keys: Vec<String>,
    pub allow_unpinned_community_keys: bool,
}

impl CatalogTrustPolicy {
    pub fn check_publisher(&self, pubkey_hex: &str) -> Result<&'static str, CatalogVerifyError> {
        let norm = pubkey_hex.trim().to_ascii_lowercase();
        if self
            .trusted_publisher_keys
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&norm))
        {
            return Ok("official");
        }
        if self.allow_unpinned_community_keys {
            return Ok("community");
        }
        Err(CatalogVerifyError::UntrustedPublisherKey { pubkey: norm })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleasePackEntry {
    pub id: String,
    pub filename: String,
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_blake3_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outboard_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outboard_object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddendumPackEntry {
    pub id: String,
    pub filename: String,
    pub layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub addendum_of: String,
    pub addendum_seq: u64,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idx_blake3_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outboard_object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f64; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstones: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredDeltaEntry {
    pub id: String,
    pub filename: String,
    pub format: String,
    pub base_version: String,
    pub target_version: String,
    pub sequence: u64,
    pub blake3_root: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseCatalogPayload {
    pub schema: String,
    pub publisher_pubkey: String,
    pub catalog_seq: u64,
    pub generated_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub packs: Vec<ReleasePackEntry>,
    #[serde(default)]
    pub addendums: Vec<AddendumPackEntry>,
    #[serde(default)]
    pub structured_deltas: Vec<StructuredDeltaEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedReleaseCatalog {
    #[serde(flatten)]
    pub payload: ReleaseCatalogPayload,
    pub signature_alg: String,
    pub signature: String,
}

pub type SignedDeltaManifest = SignedReleaseCatalog;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogVerifyOutcome {
    pub publisher_pubkey: String,
    pub trust_tier: String,
    pub catalog_seq: u64,
    pub expires_at: String,
    pub packs_count: usize,
    pub addendums_count: usize,
    pub structured_deltas_count: usize,
}

fn canonicalize_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

pub fn canonical_release_catalog_bytes(payload: &ReleaseCatalogPayload) -> Result<Vec<u8>> {
    let val = serde_json::to_value(payload)?;
    let canon = canonicalize_json_value(&val);
    Ok(serde_json::to_vec(&canon)?)
}

pub fn sign_release_catalog(
    secret_key: &SecretKey,
    mut payload: ReleaseCatalogPayload,
) -> Result<SignedReleaseCatalog> {
    if payload.schema.trim().is_empty() {
        payload.schema = RELEASE_DELTAS_SCHEMA.to_string();
    }
    let pub_hex = hex::encode(secret_key.public().as_bytes());
    payload.publisher_pubkey = pub_hex;
    let canonical = canonical_release_catalog_bytes(&payload)?;
    let signing_key = SigningKey::from_bytes(&secret_key.to_bytes());
    let sig = signing_key.sign(&canonical);
    Ok(SignedReleaseCatalog {
        payload,
        signature_alg: "ed25519".to_string(),
        signature: hex::encode(sig.to_bytes()),
    })
}

pub fn verify_release_catalog(
    catalog: &SignedReleaseCatalog,
    trust: &CatalogTrustPolicy,
    last_accepted_seq: Option<u64>,
    now_utc: DateTime<Utc>,
) -> std::result::Result<CatalogVerifyOutcome, CatalogVerifyError> {
    if catalog.payload.schema != RELEASE_DELTAS_SCHEMA {
        return Err(CatalogVerifyError::UnsupportedSchema {
            schema: catalog.payload.schema.clone(),
        });
    }
    if catalog.signature_alg != "ed25519" {
        return Err(CatalogVerifyError::InvalidSignature {
            detail: format!("unsupported signature_alg: {}", catalog.signature_alg),
        });
    }

    let pub_hex = catalog.payload.publisher_pubkey.trim().to_ascii_lowercase();
    let pk_vec = hex::decode(&pub_hex).map_err(|e| CatalogVerifyError::MalformedPayload {
        detail: format!("invalid publisher_pubkey hex: {e}"),
    })?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::MalformedPayload {
            detail: "publisher_pubkey must be 32 bytes (64 hex chars)".to_string(),
        })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("invalid Ed25519 verifying key: {e}"),
        }
    })?;

    let sig_vec = hex::decode(catalog.signature.trim()).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("invalid signature hex: {e}"),
        }
    })?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::InvalidSignature {
            detail: "signature must be 64 bytes (128 hex chars)".to_string(),
        })?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical = canonical_release_catalog_bytes(&catalog.payload).map_err(|e| {
        CatalogVerifyError::MalformedPayload {
            detail: format!("canonicalization error: {e}"),
        }
    })?;
    verifying_key
        .verify(&canonical, &sig)
        .map_err(|e| CatalogVerifyError::InvalidSignature {
            detail: format!("Ed25519 signature verification failed: {e}"),
        })?;

    // Check publisher trust pin AFTER verifying cryptographic integrity (or before; both return 422).
    let trust_tier = trust.check_publisher(&pub_hex)?;

    // Enforce catalog expiry.
    let exp_dt = DateTime::parse_from_rfc3339(catalog.payload.expires_at.trim())
        .map_err(|e| CatalogVerifyError::MalformedPayload {
            detail: format!("invalid expires_at RFC3339 timestamp: {e}"),
        })?
        .with_timezone(&Utc);
    if now_utc > exp_dt {
        return Err(CatalogVerifyError::ExpiredCatalog {
            expires_at: catalog.payload.expires_at.clone(),
        });
    }

    // Enforce monotonic catalog_seq anti-rollback.
    if catalog.payload.catalog_seq == 0 {
        return Err(CatalogVerifyError::StaleCatalogSeq {
            incoming: 0,
            last_accepted: last_accepted_seq.unwrap_or(0),
        });
    }
    if let Some(prev) = last_accepted_seq {
        if prev > 0 && catalog.payload.catalog_seq <= prev {
            return Err(CatalogVerifyError::StaleCatalogSeq {
                incoming: catalog.payload.catalog_seq,
                last_accepted: prev,
            });
        }
    }

    // Validate pack filenames are safe basenames.
    for p in &catalog.payload.packs {
        if is_forbidden_pack_filename(&p.filename) || !is_valid_hex_64(&p.blake3_root) {
            return Err(CatalogVerifyError::MalformedPayload {
                detail: format!("invalid pack entry '{}'", p.filename),
            });
        }
    }
    for a in &catalog.payload.addendums {
        if is_forbidden_pack_filename(&a.filename) || !is_valid_hex_64(&a.blake3_root) {
            return Err(CatalogVerifyError::MalformedPayload {
                detail: format!("invalid addendum entry '{}'", a.filename),
            });
        }
    }

    Ok(CatalogVerifyOutcome {
        publisher_pubkey: pub_hex,
        trust_tier: trust_tier.to_string(),
        catalog_seq: catalog.payload.catalog_seq,
        expires_at: catalog.payload.expires_at.clone(),
        packs_count: catalog.payload.packs.len(),
        addendums_count: catalog.payload.addendums.len(),
        structured_deltas_count: catalog.payload.structured_deltas.len(),
    })
}

pub fn canonical_json_bytes_excluding_signature(raw: &serde_json::Value) -> Result<Vec<u8>> {
    let mut stripped = raw.clone();
    if let Some(obj) = stripped.as_object_mut() {
        obj.remove("signature");
        obj.remove("signature_alg");
    }
    let canon = canonicalize_json_value(&stripped);
    Ok(serde_json::to_vec(&canon)?)
}

pub fn sign_nosignal_bootstrap(
    secret_key: &SecretKey,
    mut payload: NoSignalBootstrapPayload,
) -> Result<SignedNoSignalBootstrap> {
    if payload.schema.trim().is_empty() {
        payload.schema = NOSIGNAL_BOOTSTRAP_SCHEMA.to_string();
    }
    payload.publisher_pubkey = hex::encode(secret_key.public().as_bytes());
    let val = serde_json::to_value(&payload)?;
    let canonical = canonical_json_bytes_excluding_signature(&val)?;
    let signing_key = SigningKey::from_bytes(&secret_key.to_bytes());
    let sig = signing_key.sign(&canonical);
    Ok(SignedNoSignalBootstrap {
        payload,
        signature_alg: "ed25519".to_string(),
        signature: hex::encode(sig.to_bytes()),
    })
}

pub fn verify_nosignal_bootstrap_json_with_trust(
    raw_val: &serde_json::Value,
    trust: &CatalogTrustPolicy,
    last_accepted_seq: Option<u64>,
    now_utc: DateTime<Utc>,
) -> std::result::Result<(&'static str, SignedNoSignalBootstrap), CatalogVerifyError> {
    let parsed: SignedNoSignalBootstrap =
        serde_json::from_value(raw_val.clone()).map_err(|e| CatalogVerifyError::MalformedPayload {
            detail: format!("invalid nosignal.bootstrap.v1 JSON: {e}"),
        })?;
    if parsed.payload.schema != NOSIGNAL_BOOTSTRAP_SCHEMA {
        return Err(CatalogVerifyError::UnsupportedSchema {
            schema: parsed.payload.schema.clone(),
        });
    }
    if !parsed.signature_alg.eq_ignore_ascii_case("ed25519") {
        return Err(CatalogVerifyError::InvalidSignature {
            detail: format!("unsupported bootstrap signature_alg: {}", parsed.signature_alg),
        });
    }
    for seed in &parsed.payload.mesh_seeds {
        if let Some(ref relay) = seed.relay_url {
            if url_host_is_ip_literal(relay) {
                return Err(CatalogVerifyError::ZeroIpViolation {
                    detail: "bootstrap mesh_seed relay_url embeds IP literal".to_string(),
                });
            }
        }
    }

    let pub_hex = parsed.payload.publisher_pubkey.trim().to_ascii_lowercase();
    let pk_vec = hex::decode(&pub_hex).map_err(|e| CatalogVerifyError::MalformedPayload {
        detail: format!("invalid publisher_pubkey hex: {e}"),
    })?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::MalformedPayload {
            detail: "publisher_pubkey must be 32 bytes (64 hex chars)".to_string(),
        })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("invalid Ed25519 verifying key: {e}"),
        }
    })?;

    let sig_vec = hex::decode(parsed.signature.trim()).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("decoding bootstrap signature: {e}"),
        }
    })?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::InvalidSignature {
            detail: "signature must be 64 bytes (128 hex chars)".to_string(),
        })?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical = canonical_json_bytes_excluding_signature(raw_val).map_err(|e| {
        CatalogVerifyError::MalformedPayload {
            detail: format!("canonicalizing bootstrap JSON: {e}"),
        }
    })?;
    verifying_key.verify(&canonical, &sig).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("nosignal.bootstrap.v1 Ed25519 signature verification failed: {e}"),
        }
    })?;

    let tier = trust.check_publisher(&pub_hex)?;

    if let Some(ref exp_str) = parsed.payload.expires_at {
        let exp_dt = DateTime::parse_from_rfc3339(exp_str.trim())
            .map_err(|e| CatalogVerifyError::MalformedPayload {
                detail: format!("invalid expires_at timestamp: {e}"),
            })?
            .with_timezone(&Utc);
        if now_utc > exp_dt {
            return Err(CatalogVerifyError::ExpiredCatalog {
                expires_at: exp_str.clone(),
            });
        }
    }

    // Allow idempotent refresh when seq == prev; reject ONLY strict rollback (seq < prev).
    if let Some(seq) = parsed.payload.catalog_seq {
        if let Some(prev) = last_accepted_seq {
            if prev > 0 && seq < prev {
                return Err(CatalogVerifyError::StaleCatalogSeq {
                    incoming: seq,
                    last_accepted: prev,
                });
            }
        }
    }

    Ok((tier, parsed))
}

pub fn sign_bootstrap_catalog(
    secret_key: &SecretKey,
    payload: BootstrapCatalogPayload,
) -> Result<SignedBootstrapCatalog> {
    let val = serde_json::to_value(&payload)?;
    let canonical = canonical_json_bytes_excluding_signature(&val)?;
    let signing_key = SigningKey::from_bytes(&secret_key.to_bytes());
    let sig = signing_key.sign(&canonical);
    Ok(SignedBootstrapCatalog {
        payload,
        signature_alg: "ed25519".to_string(),
        signature: hex::encode(sig.to_bytes()),
    })
}

pub fn verify_bootstrap_catalog(catalog: &SignedBootstrapCatalog) -> Result<()> {
    verify_bootstrap_catalog_with_trust(
        catalog,
        &CatalogTrustPolicy {
            trusted_publisher_keys: Vec::new(),
            allow_unpinned_community_keys: true,
        },
        None,
        Utc::now(),
    )
    .map(|_| ())
    .map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn verify_bootstrap_catalog_with_trust(
    catalog: &SignedBootstrapCatalog,
    trust: &CatalogTrustPolicy,
    last_accepted_seq: Option<u64>,
    now_utc: DateTime<Utc>,
) -> std::result::Result<&'static str, CatalogVerifyError> {
    if catalog.payload.schema != "openmapzim.bootstrap.v1" {
        return Err(CatalogVerifyError::UnsupportedSchema {
            schema: catalog.payload.schema.clone(),
        });
    }
    if catalog.signature_alg != "ed25519" {
        return Err(CatalogVerifyError::InvalidSignature {
            detail: format!("unsupported bootstrap signature_alg: {}", catalog.signature_alg),
        });
    }
    for peer in &catalog.payload.bootstrap_peers {
        for ta in &peer.endpoint_addr.addrs {
            if matches!(ta, TransportAddr::Ip(_)) {
                return Err(CatalogVerifyError::ZeroIpViolation {
                    detail: "bootstrap catalog violates zero-IP invariant".to_string(),
                });
            }
        }
        if let Some(ref relay) = peer.relay_url {
            if url_host_is_ip_literal(relay) {
                return Err(CatalogVerifyError::ZeroIpViolation {
                    detail: "bootstrap peer relay_url embeds IP literal".to_string(),
                });
            }
        }
    }
    let pk_vec = hex::decode(catalog.payload.signer_endpoint_id.trim()).map_err(|e| {
        CatalogVerifyError::MalformedPayload {
            detail: format!("decoding signer_endpoint_id: {e}"),
        }
    })?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::MalformedPayload {
            detail: "signer_endpoint_id must be 32 bytes".to_string(),
        })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("invalid Ed25519 verifying key: {e}"),
        }
    })?;
    let sig_vec = hex::decode(catalog.signature.trim()).map_err(|e| {
        CatalogVerifyError::InvalidSignature {
            detail: format!("decoding catalog signature: {e}"),
        }
    })?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| CatalogVerifyError::InvalidSignature {
            detail: "signature must be 64 bytes".to_string(),
        })?;
    let sig = Signature::from_bytes(&sig_bytes);
    let canonical = serde_json::to_value(&catalog.payload)
        .and_then(|v| Ok(canonicalize_json_value(&v)))
        .and_then(|c| serde_json::to_vec(&c))
        .map_err(|e| CatalogVerifyError::MalformedPayload {
            detail: format!("canonicalizing bootstrap payload: {e}"),
        })?;
    if verifying_key.verify(&canonical, &sig).is_err() {
        // Fallback for legacy struct-order signatures produced before canonical key sorting.
        let legacy_bytes = serde_json::to_vec(&catalog.payload).map_err(|e| {
            CatalogVerifyError::MalformedPayload {
                detail: format!("serializing bootstrap payload: {e}"),
            }
        })?;
        verifying_key.verify(&legacy_bytes, &sig).map_err(|e| {
            CatalogVerifyError::InvalidSignature {
                detail: format!("bootstrap catalog Ed25519 signature verification failed: {e}"),
            }
        })?;
    }

    let tier = trust.check_publisher(&catalog.payload.signer_endpoint_id)?;

    if let Some(ref exp_str) = catalog.payload.expires_at {
        let exp_dt = DateTime::parse_from_rfc3339(exp_str.trim())
            .map_err(|e| CatalogVerifyError::MalformedPayload {
                detail: format!("invalid expires_at timestamp: {e}"),
            })?
            .with_timezone(&Utc);
        if now_utc > exp_dt {
            return Err(CatalogVerifyError::ExpiredCatalog {
                expires_at: exp_str.clone(),
            });
        }
    }
    if let Some(seq) = catalog.payload.catalog_seq {
        if let Some(prev) = last_accepted_seq {
            // Allow idempotent refresh (seq == prev); reject ONLY rollback (seq < prev).
            if prev > 0 && seq < prev {
                return Err(CatalogVerifyError::StaleCatalogSeq {
                    incoming: seq,
                    last_accepted: prev,
                });
            }
        }
    }
    Ok(tier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    #[test]
    fn persistent_keys_and_distinct_private_sync_identity() {
        let dir = TempDir::new().unwrap();
        let pub1 = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let pub2 = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        assert_eq!(pub1.endpoint_id, pub2.endpoint_id);
        assert_eq!(pub1.node_id.len(), 64);
        assert_eq!(pub1.short_id.len(), 12);

        let priv1 = NodeIdentity::load_or_create_private_sync(dir.path(), Some(&pub1.endpoint_id)).unwrap();
        let priv2 = NodeIdentity::load_or_create_private_sync(dir.path(), Some(&pub1.endpoint_id)).unwrap();
        assert_eq!(priv1.endpoint_id, priv2.endpoint_id);
        assert_ne!(pub1.endpoint_id, priv1.endpoint_id);
    }

    #[test]
    fn blob_ticket_and_compact_qr_uri_roundtrip() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let addr = endpoint_addr_with_direct(
            id.endpoint_id,
            [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8093)],
        );
        let root = [0x42u8; 32];
        let ticket = make_blob_ticket(addr, &root);
        let parsed_ticket = parse_blob_ticket(&ticket.to_string()).unwrap();
        assert_eq!(parsed_ticket.hash(), ticket.hash());
        assert_eq!(parsed_ticket.addr().id, id.endpoint_id);

        let compact = CompactIrohUri::new(&id.short_id, "127.0.0.1:8093", hex::encode(root));
        let uri_str = compact.to_uri();
        assert!(uri_str.len() < 120);
        assert_eq!(CompactIrohUri::parse(&uri_str).unwrap(), compact);

        let qr = MissionQrPayload {
            iroh: uri_str,
            n: Some("Zion-Narrows".to_string()),
            b: Some([-113.05, 37.18, -112.92, 37.31]),
            l: Some(vec!["lidar".into(), "trails".into()]),
            z: Some(16),
            r: None,
            s: Some("http://192.168.4.1:8088".into()),
            t: None,
            ..Default::default()
        };
        let qr_uri = qr.encode_uri().unwrap();
        assert!(qr_uri.starts_with("nosignalmaps://m?v=1&d="));
        assert!(qr_uri.len() <= 450, "QR URI too large: {}", qr_uri.len());
        let decoded = MissionQrPayload::decode_uri(&qr_uri).unwrap();
        assert_eq!(decoded, qr);
        let legacy_uri = qr_uri.replacen("nosignalmaps://", "terrazim://", 1);
        assert_eq!(MissionQrPayload::decode_uri(&legacy_uri).unwrap(), qr);
    }

    #[test]
    fn openmapzim_ticket_and_signed_zero_ip_bootstrap_catalog_roundtrip() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let root = [0x7Au8; 32];
        let ticket = OpenMapZimTicket {
            endpoint_id: id.node_id.clone(),
            blake3_root: hex::encode(root),
            size_bytes: 524_288,
            filename: Some("sample_region.zim".to_string()),
            relay_url: Some("https://relay.example.org".to_string()),
            alpn: Some("/nosignalmesh/bao-range/1".to_string()),
        };
        let uri = ticket.to_uri().unwrap();
        assert!(uri.starts_with("nosignalmesh://blob/"));
        let parsed = OpenMapZimTicket::parse(&uri).unwrap();
        assert_eq!(parsed, ticket);
        let legacy_uri = uri.replacen("nosignalmesh://", "openmapzim://", 1);
        assert_eq!(OpenMapZimTicket::parse(&legacy_uri).unwrap(), ticket);
        let zero_ip_addr = parsed.to_zero_ip_endpoint_addr().unwrap();
        assert!(zero_ip_addr
            .addrs
            .iter()
            .all(|a| !matches!(a, TransportAddr::Ip(_))));

        let payload = BootstrapCatalogPayload {
            schema: "openmapzim.bootstrap.v1".to_string(),
            generated_at: Utc::now().to_rfc3339(),
            signer_endpoint_id: id.node_id.clone(),
            site_name: "edge-node".to_string(),
            relay_url: Some("https://relay.example.org".to_string()),
            alpn: "/openmapzim/bao-range/1".to_string(),
            bootstrap_peers: vec![BootstrapPeer {
                endpoint_id: id.node_id.clone(),
                short_id: id.short_id.clone(),
                site_name: "edge-node".to_string(),
                relay_url: Some("https://relay.example.org".to_string()),
                alpn: "/openmapzim/bao-range/1".to_string(),
                endpoint_addr: zero_ip_addr,
            }],
            tickets: vec![uri.clone()],
            entries: vec![BootstrapEntry {
                filename: "sample_region.zim".to_string(),
                blake3_root: hex::encode(root),
                size_bytes: 524_288,
                endpoint_id: id.node_id.clone(),
                ticket: uri,
                ..Default::default()
            }],
            catalog_seq: None,
            expires_at: None,
        };
        let signed = sign_bootstrap_catalog(&id.secret_key, payload).unwrap();
        verify_bootstrap_catalog(&signed).unwrap();

        let mut tampered = signed.clone();
        tampered.payload.site_name = "evil-node".to_string();
        assert!(verify_bootstrap_catalog(&tampered).is_err());
    }

    #[test]
    fn mission_qr_with_wifi_hotspot_and_pace_roundtrip() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let manifest_root = "ab".repeat(32);
        let compact = format!("iroh://{}@192.168.49.1:8093/{}", id.short_id, "cd".repeat(16));
        let qr = MissionQrPayload {
            iroh: compact,
            m: Some(manifest_root.clone()),
            n: Some("Cascade-SAR".to_string()),
            b: Some([-121.85, 46.75, -121.62, 46.92]),
            g: Some("_p~iF~ps|U_ulLnnqC".to_string()),
            p: Some(vec![
                [0.0, 46.8523, -121.7603, 7.0],
                [1.0, 46.7860, -121.7350, 3.0],
            ]),
            l: Some(vec!["terrain".into(), "trails".into()]),
            z: Some(16),
            w: Some(vec!["NSM-A1B2".into(), "trailpass1".into(), "WPA2".into()]),
            s: Some("http://192.168.49.1:8094/drop".into()),
            t: Some("4821".into()),
            ..Default::default()
        };
        let uri_len = qr.validate_qr_budget().unwrap();
        assert!(uri_len <= 350, "Expected typical QR URI <= 350 bytes, got {}", uri_len);
        assert!(uri_len <= MAX_QR_URI_BYTES);

        let uri = qr.encode_uri().unwrap();
        let decoded = MissionQrPayload::decode_uri(&uri).unwrap();
        assert_eq!(decoded, qr);
        assert_eq!(decoded.m.as_deref(), Some(manifest_root.as_str()));
        assert_eq!(
            decoded.w.as_deref(),
            Some(&["NSM-A1B2".to_string(), "trailpass1".to_string(), "WPA2".to_string()][..])
        );
        assert_eq!(decoded.p.as_ref().map(|v| v.len()), Some(2));

        // Legacy payload JSON omitting m/g/p/w must still decode cleanly.
        let legacy_json = serde_json::json!({
            "iroh": "iroh://0123456789ab@127.0.0.1:8093/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "n": "Legacy-Drop",
            "l": ["trails"],
            "z": 15
        });
        let raw_legacy = serde_json::to_vec(&legacy_json).unwrap();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&raw_legacy).unwrap();
        let b64 = URL_SAFE_NO_PAD.encode(enc.finish().unwrap());
        let legacy_uri = format!("terrazim://m?v=1&d={b64}");
        let legacy_decoded = MissionQrPayload::decode_uri(&legacy_uri).unwrap();
        assert_eq!(legacy_decoded.n.as_deref(), Some("Legacy-Drop"));
        assert!(legacy_decoded.m.is_none());
        assert!(legacy_decoded.g.is_none());
        assert!(legacy_decoded.p.is_none());
        assert!(legacy_decoded.w.is_none());

        // Invalid Wi-Fi hotspot credentials must fail validate_qr_budget().
        let mut bad_ssid = qr.clone();
        bad_ssid.w = Some(vec!["BAD;SSID".into(), "trailpass1".into(), "WPA2".into()]);
        assert!(bad_ssid.validate_qr_budget().is_err());

        let mut short_pw = qr.clone();
        short_pw.w = Some(vec!["NSM-OK".into(), "short".into(), "WPA2".into()]);
        assert!(short_pw.validate_qr_budget().is_err());

        let mut bad_sec = qr.clone();
        bad_sec.w = Some(vec!["NSM-OK".into(), "trailpass1".into(), "WEP".into()]);
        assert!(bad_sec.validate_qr_budget().is_err());

        let mut nopass_with_pw = qr.clone();
        nopass_with_pw.w = Some(vec!["NSM-OPEN".into(), "trailpass1".into(), "nopass".into()]);
        assert!(nopass_with_pw.validate_qr_budget().is_err());

        // Open network with empty password and nopass is valid.
        let mut open_ok = qr;
        open_ok.w = Some(vec!["NSM-OPEN".into(), "".into(), "nopass".into()]);
        assert!(open_ok.validate_qr_budget().is_ok());
    }

    #[test]
    fn mission_manifest_v1_rejects_private_tracks_and_oversized_payload() {
        let valid_root = "11".repeat(32);
        let idx_root = "22".repeat(32);
        let base_manifest = MissionManifestV1 {
            schema: MISSION_MANIFEST_SCHEMA.to_string(),
            manifest_version: 1,
            mission_name: "Rainier-North".to_string(),
            created_at: "2026-12-19T12:00:00Z".to_string(),
            expires_at: Some("2026-12-20T12:00:00Z".to_string()),
            share_scope: MISSION_MANIFEST_SHARE_SCOPE.to_string(),
            aoi: MissionManifestAoi {
                mode: "pace_bullseye".to_string(),
                bounds: Some([-121.9, 46.7, -121.5, 47.0]),
                polygon_geojson: None,
                pace_locations: Some(vec![
                    PacePinSpec {
                        role_idx: 0,
                        lat: 46.8523,
                        lon: -121.7603,
                        rings_bitmask: 0x0F,
                        label: Some("Primary".into()),
                    },
                ]),
            },
            packs: vec![MissionManifestPack {
                filename: "rainier_terrain.zim".to_string(),
                layer: "terrain".to_string(),
                format: "zim".to_string(),
                blake3_root: valid_root.clone(),
                size_bytes: 12_345_678,
                idx_blake3_root: Some(idx_root),
                idx_size_bytes: Some(4096),
                required: true,
            }],
            routes: None,
            alerts: None,
            fallback_http_url: Some("http://192.168.49.1:8094/drop".to_string()),
        };

        let len = base_manifest.validate().unwrap();
        assert!(len <= MAX_MANIFEST_BYTES);

        // Wrong schema or share_scope must fail.
        let mut wrong_schema = base_manifest.clone();
        wrong_schema.schema = "legacy.manifest.v0".to_string();
        assert!(wrong_schema.validate().is_err());

        let mut wrong_scope = base_manifest.clone();
        wrong_scope.share_scope = "full_node".to_string();
        assert!(wrong_scope.validate().is_err());

        // personal_tracks* (case-insensitive) and path traversal must be hard-rejected.
        for bad_name in [
            "personal_tracks.zim",
            "PERSONAL_TRACKS_2026.zim",
            "../rainier_terrain.zim",
            "sub/rainier_terrain.zim",
            "sub\\rainier_terrain.zim",
        ] {
            let mut m = base_manifest.clone();
            m.packs[0].filename = bad_name.to_string();
            assert!(
                m.validate().is_err(),
                "expected manifest validation to reject filename `{bad_name}`"
            );
        }

        // Invalid BLAKE3 root must fail.
        let mut bad_root = base_manifest.clone();
        bad_root.packs[0].blake3_root = "not-a-hex-root".to_string();
        assert!(bad_root.validate().is_err());

        // Oversized (> 4096 B) manifest must fail.
        let mut oversized = base_manifest;
        oversized.alerts = Some(serde_json::json!({ "blob": "x".repeat(4200) }));
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn up01_to_up05_release_catalog_pinned_keys_anti_rollback_expiry_and_tamper() {
        let dir = TempDir::new().unwrap();
        let official_id = NodeIdentity::load_or_create(dir.path(), "release_key.json").unwrap();
        let rogue_id = NodeIdentity::load_or_create(dir.path(), "rogue_key.json").unwrap();
        let now = Utc::now();
        let future_exp = (now + chrono::Duration::hours(24)).to_rfc3339();
        let past_exp = (now - chrono::Duration::seconds(60)).to_rfc3339();

        let make_payload = |seq: u64, exp: String| ReleaseCatalogPayload {
            schema: RELEASE_DELTAS_SCHEMA.to_string(),
            publisher_pubkey: String::new(),
            catalog_seq: seq,
            generated_at: now.to_rfc3339(),
            expires_at: exp,
            packs: vec![ReleasePackEntry {
                id: "terrain-zion".to_string(),
                filename: "nosignal_terrain_us_ut_zion_2026-12.zim".to_string(),
                layer: "terrain".to_string(),
                region: Some("us-ut-zion".to_string()),
                blake3_root: "aa".repeat(32),
                size_bytes: 1_048_576,
                idx_filename: Some("nosignal_terrain_us_ut_zion_2026-12.zim.idx".to_string()),
                idx_blake3_root: Some("bb".repeat(32)),
                idx_size_bytes: Some(4096),
                outboard_filename: Some("nosignal_terrain_us_ut_zion_2026-12.zim.outboard".to_string()),
                object_key: Some("packs/maps/terrain/2026-12/nosignal_terrain_us_ut_zion_2026-12.zim".to_string()),
                outboard_object_key: Some("packs/maps/terrain/2026-12/nosignal_terrain_us_ut_zion_2026-12.zim.outboard".to_string()),
                archive_url: None,
                supersedes: None,
                bounds: Some([-113.2, 37.1, -112.8, 37.5]),
            }],
            addendums: vec![AddendumPackEntry {
                id: "terrain-zion-add1".to_string(),
                filename: "nosignal_terrain_us_ut_zion_2026-12_add1.zim".to_string(),
                layer: "terrain".to_string(),
                region: Some("us-ut-zion".to_string()),
                addendum_of: "aa".repeat(32),
                addendum_seq: 1,
                blake3_root: "cc".repeat(32),
                size_bytes: 65_536,
                idx_filename: Some("nosignal_terrain_us_ut_zion_2026-12_add1.zim.idx".to_string()),
                idx_blake3_root: None,
                object_key: None,
                outboard_object_key: None,
                bounds: Some([-113.1, 37.2, -112.9, 37.4]),
                tombstones: None,
            }],
            structured_deltas: vec![],
        };

        let trust_strict = CatalogTrustPolicy {
            trusted_publisher_keys: vec![official_id.node_id.clone()],
            allow_unpinned_community_keys: false,
        };

        // UP-01: Rogue key rejected with UNTRUSTED_PUBLISHER_KEY.
        let rogue_signed =
            sign_release_catalog(&rogue_id.secret_key, make_payload(5, future_exp.clone())).unwrap();
        let err_untrusted =
            verify_release_catalog(&rogue_signed, &trust_strict, None, now).unwrap_err();
        assert_eq!(err_untrusted.code(), "UNTRUSTED_PUBLISHER_KEY");

        // UP-01 opt-in: allow_unpinned_community_keys permits community tier.
        let trust_community = CatalogTrustPolicy {
            trusted_publisher_keys: vec![official_id.node_id.clone()],
            allow_unpinned_community_keys: true,
        };
        let comm_ok = verify_release_catalog(&rogue_signed, &trust_community, None, now).unwrap();
        assert_eq!(comm_ok.trust_tier, "community");

        // Official key accepted (seq=5).
        let official_seq5 =
            sign_release_catalog(&official_id.secret_key, make_payload(5, future_exp.clone())).unwrap();
        let ok5 = verify_release_catalog(&official_seq5, &trust_strict, None, now).unwrap();
        assert_eq!(ok5.trust_tier, "official");
        assert_eq!(ok5.catalog_seq, 5);

        // UP-03: Rollback (seq=4) and replay (seq=5) rejected with STALE_CATALOG_SEQ; seq=6 succeeds.
        let official_seq4 =
            sign_release_catalog(&official_id.secret_key, make_payload(4, future_exp.clone())).unwrap();
        assert_eq!(
            verify_release_catalog(&official_seq4, &trust_strict, Some(5), now)
                .unwrap_err()
                .code(),
            "STALE_CATALOG_SEQ"
        );
        assert_eq!(
            verify_release_catalog(&official_seq5, &trust_strict, Some(5), now)
                .unwrap_err()
                .code(),
            "STALE_CATALOG_SEQ"
        );
        let official_seq6 =
            sign_release_catalog(&official_id.secret_key, make_payload(6, future_exp.clone())).unwrap();
        assert_eq!(
            verify_release_catalog(&official_seq6, &trust_strict, Some(5), now)
                .unwrap()
                .catalog_seq,
            6
        );

        // UP-04: Expired catalog rejected with EXPIRED_CATALOG.
        let expired_cat =
            sign_release_catalog(&official_id.secret_key, make_payload(7, past_exp)).unwrap();
        assert_eq!(
            verify_release_catalog(&expired_cat, &trust_strict, Some(6), now)
                .unwrap_err()
                .code(),
            "EXPIRED_CATALOG"
        );

        // UP-05: Tampered payload rejected with INVALID_SIGNATURE.
        let mut tampered = official_seq6.clone();
        tampered.payload.packs[0].blake3_root = "ff".repeat(32);
        assert_eq!(
            verify_release_catalog(&tampered, &trust_strict, Some(5), now)
                .unwrap_err()
                .code(),
            "INVALID_SIGNATURE"
        );
    }

    #[test]
    fn verify_live_nosignal_bootstrap_v1_schema_and_idempotent_refresh() {
        // Exact live payload captured from https://bootstrap.nosignalmaps.com/v1/bootstrap.json
        let live_json = r#"{
          "catalog_seq": 1,
          "catalog_url": "https://bootstrap.nosignalmaps.com/v1/catalog.json",
          "channel": "prod",
          "expires_at": "2027-03-22T22:55:53Z",
          "http_mirrors": [],
          "issued_at": "2026-12-22T22:55:53Z",
          "mesh_seeds": [
            {
              "endpoint_id": "5962670c17a2ebd99ef29d0130bb64a15e70081adb19ed8aea4880f7beca9104",
              "relay_url": "https://use1-1.relay.n0.iroh.link",
              "role": "seed"
            },
            {
              "endpoint_id": "a815eb3d00e1e248aa5e21fa07efc9ff4969013ba42f0cb1a98fc201697569d3",
              "relay_url": "https://use1-1.relay.n0.iroh.link",
              "role": "seed"
            },
            {
              "endpoint_id": "8517a4af0cf6ddafb669de66eb82fbd49de293c7246ab4adfc7d71e0bae9dd48",
              "relay_url": "https://use1-1.relay.n0.iroh.link",
              "role": "seed"
            }
          ],
          "publisher_pubkey": "8ac279054ac5f08f94328fdd5aac058a05aff1a33f081aae2d594afff7561545",
          "schema": "nosignal.bootstrap.v1",
          "signature": "5bee6aadb20caa6971c273ac56e18a6243105c87c6dd83b25b920c02364f5f90c22b438db03681dc43c0854c465b9e475f3b451c04bb2de867cf702995668d0a",
          "signature_alg": "ed25519"
        }"#;
        let val: serde_json::Value = serde_json::from_str(live_json).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-23T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let trust = CatalogTrustPolicy {
            trusted_publisher_keys: vec![
                "8ac279054ac5f08f94328fdd5aac058a05aff1a33f081aae2d594afff7561545".to_string(),
            ],
            allow_unpinned_community_keys: false,
        };

        // Initial verification passes with official trust tier.
        let (tier, parsed) =
            verify_nosignal_bootstrap_json_with_trust(&val, &trust, None, now).unwrap();
        assert_eq!(tier, "official");
        assert_eq!(parsed.payload.catalog_seq, Some(1));
        assert_eq!(parsed.payload.mesh_seeds.len(), 3);
        assert_eq!(
            parsed.payload.catalog_url.as_deref(),
            Some("https://bootstrap.nosignalmaps.com/v1/catalog.json")
        );

        // Idempotent refresh (seq == prev_seq == 1) MUST succeed!
        let (tier_same, _) =
            verify_nosignal_bootstrap_json_with_trust(&val, &trust, Some(1), now).unwrap();
        assert_eq!(tier_same, "official");

        // Rollback (seq 1 < prev_seq 2) MUST be rejected with STALE_CATALOG_SEQ!
        let err_rb = verify_nosignal_bootstrap_json_with_trust(&val, &trust, Some(2), now)
            .unwrap_err();
        assert_eq!(err_rb.code(), "STALE_CATALOG_SEQ");

        // Untrusted key MUST be rejected.
        let wrong_trust = CatalogTrustPolicy {
            trusted_publisher_keys: vec!["00".repeat(32)],
            allow_unpinned_community_keys: false,
        };
        let err_untrusted =
            verify_nosignal_bootstrap_json_with_trust(&val, &wrong_trust, None, now).unwrap_err();
        assert_eq!(err_untrusted.code(), "UNTRUSTED_PUBLISHER_KEY");

        // Tampered payload MUST fail signature check.
        let mut tampered = val.clone();
        tampered["channel"] = serde_json::json!("staging");
        let err_tampered =
            verify_nosignal_bootstrap_json_with_trust(&tampered, &trust, None, now).unwrap_err();
        assert_eq!(err_tampered.code(), "INVALID_SIGNATURE");
    }

    #[cfg(unix)]
    #[test]
    fn p1_node_and_private_sync_keys_written_with_0600_perms() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let pub_id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let _priv_id =
            NodeIdentity::load_or_create_private_sync(dir.path(), Some(&pub_id.endpoint_id))
                .unwrap();
        for fname in ["node_key.json", "private_sync_key.json"] {
            let mode = fs::metadata(dir.path().join(fname)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{fname} must have 0600 permissions, got {:o}", mode);
        }
    }
}
