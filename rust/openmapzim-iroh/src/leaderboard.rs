//! Privacy-preserving co-signed-receipt Seeder Leaderboard primitives (`nosignalmesh.leaderboard.v1`).
//!
//! Provides:
//! - Isolated Ed25519 identity (`<state_dir>/leaderboard_key.json`) strictly distinct from
//!   `node_key.json` (`EndpointId`) and `private_sync_key.json`.
//! - Spec-exact `BLAKE3("nosignal-lid-v1:" || leaderboard_pubkey)[:12]` LID and callsign badge.
//! - Fixed `140`-byte `NSR1` downloader-signed `16 KiB` BAO milestone receipt frames.
//! - Bounded persistent receipt queue (`<state_dir>/leaderboard_receipts.json`, max 4096 entries).
//! - Mockable HTTPS JSON batch submitter (`POST <endpoint>/v1/receipts/batch`), strictly
//!   gated on `PolicyConfig::is_leaderboard_active()`.
//! - Cryptographic handle claim signing (`"nosignal-claim-v1:" || nonce || "\0" || handle`).

use std::{
    collections::{HashSet, VecDeque},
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
use axum::http::header::CONTENT_TYPE;
use bao_tree::blake3;
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use parking_lot::RwLock;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::policy::PolicyEngine;

/// Dedicated QUIC ALPN for opt-in co-signed milestone receipt exchange.
pub const NOSIGNAL_RECEIPT_ALPN: &[u8] = b"/nosignalmesh/receipt/1";

/// Binary receipt frame magic (`"NSR1"`).
pub const RECEIPT_MAGIC: &[u8; 4] = b"NSR1";

/// Fixed binary length of a co-signed `NSR1` receipt frame (`140` bytes).
pub const RECEIPT_FRAME_BYTES: usize = 140;

/// Byte length of the signed prefix covered by `sig_downloader` (`frame[0..76]`).
pub const RECEIPT_SIGNED_PREFIX_BYTES: usize = 76;

/// BAO chunk-group alignment unit (`16 KiB`).
pub const BAO_MILESTONE_BYTES: u64 = 16_384;

/// Domain separation prefix for deriving 12-byte leaderboard IDs (`lid`).
pub const LID_DOMAIN_PREFIX: &str = "nosignal-lid-v1:";

/// Domain separation prefix for cryptographic handle claiming (`claim-sign`).
pub const CLAIM_DOMAIN_PREFIX: &str = "nosignal-claim-v1:";

/// Maximum queued receipts persisted in `leaderboard_receipts.json`.
pub const MAX_PENDING_RECEIPTS: usize = 4096;

/// Maximum receipts per Worker batch POST (`DEFAULT_MAX_BATCH`).
pub const MAX_RECEIPTS_PER_BATCH: usize = 256;

/// Default periodic flush interval (15 minutes).
pub const DEFAULT_RECEIPT_FLUSH_INTERVAL_S: u64 = 900;

/// Persisted identity filename inside `<state_dir>`.
pub const LEADERBOARD_KEY_FILENAME: &str = "leaderboard_key.json";

/// Persisted receipt queue filename inside `<state_dir>`.
pub const LEADERBOARD_RECEIPTS_FILENAME: &str = "leaderboard_receipts.json";

const CALLSIGN_ADJECTIVES: &[&str] = &[
    "Ridge", "Alpine", "Granite", "Timber", "Canyon", "Summit", "Beacon", "Valley",
    "Harbor", "Sierra", "Basalt", "Glacier", "Cedar", "Prairie", "Horizon", "Meadow",
];

const CALLSIGN_NOUNS: &[&str] = &[
    "Relay", "Beacon", "Trail", "Signal", "Anchor", "Pass", "Cairn", "Lookout",
    "Spire", "Bridge", "Compass", "Outpost", "Channel", "Crest", "Range", "Station",
];

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static RUSTLS_RING_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    RUSTLS_RING_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn build_leaderboard_http_client() -> Result<reqwest::Client> {
    ensure_rustls_ring_provider();
    crate::webpki_reqwest_client_builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("failed to build leaderboard HTTP client")
}

/// Derives the 12-byte leaderboard ID: `BLAKE3("nosignal-lid-v1:" || pubkey_32bytes)[..12]`.
pub fn derive_lid_bytes(pubkey_bytes: &[u8; 32]) -> [u8; 12] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LID_DOMAIN_PREFIX.as_bytes());
    hasher.update(pubkey_bytes);
    let digest = hasher.finalize();
    let mut lid = [0u8; 12];
    lid.copy_from_slice(&digest.as_bytes()[..12]);
    lid
}

/// Derives the 24-char lowercase hex leaderboard ID from a 32-byte Ed25519 public key.
pub fn derive_lid_hex(pubkey_bytes: &[u8; 32]) -> String {
    hex::encode(derive_lid_bytes(pubkey_bytes))
}

/// Derives the deterministic human-readable callsign badge (e.g. `Ridge-Relay-7F9A`).
pub fn derive_callsign(lid_bytes: &[u8; 12]) -> String {
    let adj = CALLSIGN_ADJECTIVES[(lid_bytes[0] as usize) % CALLSIGN_ADJECTIVES.len()];
    let noun = CALLSIGN_NOUNS[(lid_bytes[1] as usize) % CALLSIGN_NOUNS.len()];
    let suffix = hex::encode(&lid_bytes[10..12]).to_ascii_uppercase();
    format!("{adj}-{noun}-{suffix}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedLeaderboardKey {
    pub leaderboard_pubkey: String,
    pub lid: String,
    pub callsign: String,
    pub secret_hex: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
struct ForeignIdentityHint {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    secret_hex: Option<String>,
}

fn read_foreign_identity_hints(state_dir: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut pub_hexes = HashSet::new();
    let mut sec_hexes = HashSet::new();
    for fname in ["node_key.json", "private_sync_key.json"] {
        let p = state_dir.join(fname);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(hint) = serde_json::from_str::<ForeignIdentityHint>(&raw) {
                if let Some(nid) = hint.node_id {
                    let clean = nid.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        pub_hexes.insert(clean);
                    }
                }
                if let Some(sec) = hint.secret_hex {
                    let clean = sec.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        sec_hexes.insert(clean);
                    }
                }
            }
        }
    }
    (pub_hexes, sec_hexes)
}

fn atomic_write_json<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    atomic_write_json_with_mode(path, val, None)
}

fn atomic_write_secret_json<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    atomic_write_json_with_mode(path, val, Some(0o600))
}

fn atomic_write_json_with_mode<T: Serialize>(
    path: &Path,
    val: &T,
    unix_mode: Option<u32>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(val)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
    {
        let mut f = File::create(&tmp)?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    Ok(())
}

/// Isolated Ed25519 identity used exclusively for seeder leaderboard receipts and handle claims.
#[derive(Debug, Clone)]
pub struct LeaderboardIdentity {
    pub signing_key: SigningKey,
    pub pubkey_bytes: [u8; 32],
    pub pubkey_hex: String,
    pub lid_bytes: [u8; 12],
    pub lid_hex: String,
    pub callsign: String,
    pub created_at: String,
}

impl LeaderboardIdentity {
    /// Generates an ephemeral in-memory identity (used in-memory when no `state_dir` is provided).
    pub fn in_memory() -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let signing_key = SigningKey::from_bytes(&secret);
        Self::from_signing_key(signing_key, Utc::now().to_rfc3339())
    }

    pub fn from_signing_key(signing_key: SigningKey, created_at: String) -> Self {
        let pubkey_bytes = signing_key.verifying_key().to_bytes();
        let pubkey_hex = hex::encode(pubkey_bytes);
        let lid_bytes = derive_lid_bytes(&pubkey_bytes);
        let lid_hex = hex::encode(lid_bytes);
        let callsign = derive_callsign(&lid_bytes);
        Self {
            signing_key,
            pubkey_bytes,
            pubkey_hex,
            lid_bytes,
            lid_hex,
            callsign,
            created_at,
        }
    }

    /// Loads or generates `<state_dir>/leaderboard_key.json`, strictly guaranteeing distinctness
    /// from `node_key.json` (`EndpointId`) and `private_sync_key.json`.
    pub fn load_or_create(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)?;
        let (foreign_pubs, foreign_secs) = read_foreign_identity_hints(state_dir);
        let path = state_dir.join(LEADERBOARD_KEY_FILENAME);

        if path.is_file() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(persisted) = serde_json::from_str::<PersistedLeaderboardKey>(&raw) {
                    if let Ok(sec_vec) = hex::decode(persisted.secret_hex.trim()) {
                        if sec_vec.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&sec_vec);
                            let signing_key = SigningKey::from_bytes(&arr);
                            let candidate =
                                Self::from_signing_key(signing_key, persisted.created_at);
                            let sec_hex = hex::encode(arr);
                            if !foreign_pubs.contains(&candidate.pubkey_hex)
                                && !foreign_secs.contains(&sec_hex)
                            {
                                return Ok(candidate);
                            }
                        }
                    }
                }
            }
        }

        loop {
            let mut secret = [0u8; 32];
            OsRng.fill_bytes(&mut secret);
            let signing_key = SigningKey::from_bytes(&secret);
            let sec_hex = hex::encode(signing_key.to_bytes());
            let candidate = Self::from_signing_key(signing_key, Utc::now().to_rfc3339());
            if foreign_pubs.contains(&candidate.pubkey_hex) || foreign_secs.contains(&sec_hex) {
                continue;
            }
            let persisted = PersistedLeaderboardKey {
                leaderboard_pubkey: candidate.pubkey_hex.clone(),
                lid: candidate.lid_hex.clone(),
                callsign: candidate.callsign.clone(),
                secret_hex: sec_hex,
                created_at: candidate.created_at.clone(),
            };
            atomic_write_secret_json(&path, &persisted)?;
            return Ok(candidate);
        }
    }

    /// Signs a handle-claim challenge over `"nosignal-claim-v1:" || nonce || "\0" || handle`.
    pub fn sign_claim(&self, nonce: &str, handle: &str) -> ClaimSignOutput {
        let msg = format!("{CLAIM_DOMAIN_PREFIX}{nonce}\0{handle}");
        let sig = self.signing_key.sign(msg.as_bytes());
        ClaimSignOutput {
            leaderboard_pubkey: self.pubkey_hex.clone(),
            lid: self.lid_hex.clone(),
            callsign: self.callsign.clone(),
            nonce: nonce.to_string(),
            handle: handle.to_string(),
            signature: hex::encode(sig.to_bytes()),
            alg: "ed25519".to_string(),
        }
    }

    /// Builds and signs a `140`-byte `NSR1` downloader milestone receipt.
    pub fn sign_receipt(
        &self,
        seeder_lid: [u8; 12],
        pack_blake3_root: [u8; 32],
        verified_bytes: u64,
        hour_epoch: u64,
    ) -> Result<[u8; RECEIPT_FRAME_BYTES]> {
        if seeder_lid == self.lid_bytes {
            bail!("self_seeding_forbidden: seeder_lid matches downloader_lid");
        }
        if verified_bytes == 0 || verified_bytes % BAO_MILESTONE_BYTES != 0 {
            bail!(
                "unaligned_bao_milestone: verified_bytes={verified_bytes} must be positive multiple of {BAO_MILESTONE_BYTES}"
            );
        }
        let mut frame = [0u8; RECEIPT_FRAME_BYTES];
        frame[0..4].copy_from_slice(RECEIPT_MAGIC);
        frame[4..16].copy_from_slice(&seeder_lid);
        frame[16..28].copy_from_slice(&self.lid_bytes);
        frame[28..60].copy_from_slice(&pack_blake3_root);
        frame[60..68].copy_from_slice(&verified_bytes.to_le_bytes());
        frame[68..76].copy_from_slice(&hour_epoch.to_le_bytes());

        let sig = self.signing_key.sign(&frame[0..RECEIPT_SIGNED_PREFIX_BYTES]);
        frame[RECEIPT_SIGNED_PREFIX_BYTES..RECEIPT_FRAME_BYTES].copy_from_slice(&sig.to_bytes());
        Ok(frame)
    }
}

/// Output JSON structure emitted by `nosignalmesh-node claim-sign` and `POST /api/leaderboard/claim-sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimSignOutput {
    pub leaderboard_pubkey: String,
    pub lid: String,
    pub callsign: String,
    pub nonce: String,
    pub handle: String,
    pub signature: String,
    pub alg: String,
}

/// Parsed fields of a `140`-byte `NSR1` binary receipt frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReceiptFrame {
    pub seeder_lid: [u8; 12],
    pub downloader_lid: [u8; 12],
    pub pack_blake3_root: [u8; 32],
    pub verified_bytes: u64,
    pub hour_epoch: u64,
    pub signature: [u8; 64],
}

impl ParsedReceiptFrame {
    pub fn parse(frame: &[u8]) -> Result<Self> {
        if frame.len() != RECEIPT_FRAME_BYTES {
            bail!(
                "invalid_frame: expected {RECEIPT_FRAME_BYTES} bytes, got {}",
                frame.len()
            );
        }
        if &frame[0..4] != RECEIPT_MAGIC {
            bail!("invalid_frame_header: bad magic");
        }
        let mut seeder_lid = [0u8; 12];
        seeder_lid.copy_from_slice(&frame[4..16]);
        let mut downloader_lid = [0u8; 12];
        downloader_lid.copy_from_slice(&frame[16..28]);
        let mut pack_blake3_root = [0u8; 32];
        pack_blake3_root.copy_from_slice(&frame[28..60]);
        let verified_bytes = u64::from_le_bytes(frame[60..68].try_into().unwrap());
        let hour_epoch = u64::from_le_bytes(frame[68..76].try_into().unwrap());
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&frame[76..140]);

        Ok(Self {
            seeder_lid,
            downloader_lid,
            pack_blake3_root,
            verified_bytes,
            hour_epoch,
            signature,
        })
    }
}

/// Verifies a `140`-byte `NSR1` binary receipt frame against `downloader_pubkey`.
pub fn verify_receipt_frame(
    frame: &[u8],
    downloader_pubkey: &[u8; 32],
) -> Result<ParsedReceiptFrame> {
    let parsed = ParsedReceiptFrame::parse(frame)?;
    if parsed.seeder_lid == parsed.downloader_lid {
        bail!("self_seeding_forbidden: seeder_lid == downloader_lid");
    }
    if parsed.verified_bytes == 0 || parsed.verified_bytes % BAO_MILESTONE_BYTES != 0 {
        bail!(
            "unaligned_bao_milestone: verified_bytes={} is not a positive multiple of {BAO_MILESTONE_BYTES}",
            parsed.verified_bytes
        );
    }
    let expected_dl_lid = derive_lid_bytes(downloader_pubkey);
    if expected_dl_lid != parsed.downloader_lid {
        bail!("downloader_lid_mismatch: downloader_lid does not match downloader_pubkey");
    }
    let vk = VerifyingKey::from_bytes(downloader_pubkey)
        .map_err(|_| anyhow::anyhow!("invalid_downloader_pubkey"))?;
    let sig = Signature::from_bytes(&parsed.signature);
    vk.verify(&frame[0..RECEIPT_SIGNED_PREFIX_BYTES], &sig)
        .map_err(|_| anyhow::anyhow!("invalid_signature"))?;
    Ok(parsed)
}

/// Decodes a `140`-byte receipt frame from base64, base64url, or 280-char hex.
pub fn decode_receipt_frame_str(raw: &str) -> Result<[u8; RECEIPT_FRAME_BYTES]> {
    let trimmed = raw.trim();
    if trimmed.len() == RECEIPT_FRAME_BYTES * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).context("decoding hex receipt frame")?;
        if bytes.len() == RECEIPT_FRAME_BYTES {
            let mut out = [0u8; RECEIPT_FRAME_BYTES];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    let normalized = trimmed.replace('-', "+").replace('_', "/");
    let padded_len = (4 - (normalized.len() % 4)) % 4;
    let padded = format!("{normalized}{}", "=".repeat(padded_len));
    let bytes = B64_STANDARD
        .decode(padded.as_bytes())
        .context("decoding base64 receipt frame")?;
    if bytes.len() != RECEIPT_FRAME_BYTES {
        bail!(
            "invalid receipt frame length: expected {RECEIPT_FRAME_BYTES}, got {}",
            bytes.len()
        );
    }
    let mut out = [0u8; RECEIPT_FRAME_BYTES];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Single queued receipt persisted in `<state_dir>/leaderboard_receipts.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedReceipt {
    pub downloader_pubkey: String,
    pub receipt_frame_b64: String,
    pub receipt_frame_hex: String,
    pub seeder_lid: String,
    pub downloader_lid: String,
    pub pack_blake3_root: String,
    pub verified_bytes: u64,
    pub hour_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_size_bytes: Option<u64>,
    pub received_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedReceiptQueue {
    #[serde(default)]
    receipts: VecDeque<QueuedReceipt>,
    #[serde(default)]
    flushed_total: u64,
    #[serde(default)]
    accepted_total: u64,
    #[serde(default)]
    last_flush_at: Option<String>,
}

/// Result returned by [`LeaderboardReceiptQueue::flush_to_endpoint`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptFlushSummary {
    pub status: String,
    pub sent: usize,
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub pending_receipts: usize,
}

/// Thread-safe, bounded persistent queue of co-signed `140 B` milestone receipts.
pub struct LeaderboardReceiptQueue {
    path: Option<PathBuf>,
    state: RwLock<PersistedReceiptQueue>,
}

impl std::fmt::Debug for LeaderboardReceiptQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaderboardReceiptQueue")
            .field("path", &self.path)
            .field("pending", &self.pending_count())
            .finish()
    }
}

impl LeaderboardReceiptQueue {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: RwLock::new(PersistedReceiptQueue::default()),
        }
    }

    pub fn open(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)?;
        let path = state_dir.join(LEADERBOARD_RECEIPTS_FILENAME);
        let mut persisted = if path.is_file() {
            fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<PersistedReceiptQueue>(&raw).ok())
                .unwrap_or_default()
        } else {
            PersistedReceiptQueue::default()
        };
        while persisted.receipts.len() > MAX_PENDING_RECEIPTS {
            persisted.receipts.pop_front();
        }
        Ok(Self {
            path: Some(path),
            state: RwLock::new(persisted),
        })
    }

    pub fn pending_count(&self) -> usize {
        self.state.read().receipts.len()
    }

    pub fn flushed_total(&self) -> u64 {
        self.state.read().flushed_total
    }

    pub fn accepted_total(&self) -> u64 {
        self.state.read().accepted_total
    }

    pub fn last_flush_at(&self) -> Option<String> {
        self.state.read().last_flush_at.clone()
    }

    pub fn list_pending(&self) -> Vec<QueuedReceipt> {
        self.state.read().receipts.iter().cloned().collect()
    }

    fn persist_locked(&self, guard: &PersistedReceiptQueue) -> Result<()> {
        if let Some(ref path) = self.path {
            atomic_write_json(path, guard)?;
        }
        Ok(())
    }

    /// Verifies and enqueues a `140 B` `NSR1` frame, enforcing `MAX_PENDING_RECEIPTS = 4096`.
    pub fn enqueue_verified_receipt(
        &self,
        downloader_pubkey: &[u8; 32],
        frame: &[u8; RECEIPT_FRAME_BYTES],
        pack_size_bytes: Option<u64>,
        expected_seeder_lid: Option<&[u8; 12]>,
    ) -> Result<QueuedReceipt> {
        let parsed = verify_receipt_frame(frame, downloader_pubkey)?;
        if let Some(expected) = expected_seeder_lid {
            if &parsed.seeder_lid != expected {
                bail!("seeder_lid_mismatch: receipt seeder_lid does not match local identity");
            }
        }
        let frame_hex = hex::encode(frame);
        let entry = QueuedReceipt {
            downloader_pubkey: hex::encode(downloader_pubkey),
            receipt_frame_b64: B64_STANDARD.encode(frame),
            receipt_frame_hex: frame_hex.clone(),
            seeder_lid: hex::encode(parsed.seeder_lid),
            downloader_lid: hex::encode(parsed.downloader_lid),
            pack_blake3_root: hex::encode(parsed.pack_blake3_root),
            verified_bytes: parsed.verified_bytes,
            hour_epoch: parsed.hour_epoch,
            pack_size_bytes,
            received_at: Utc::now().to_rfc3339(),
        };

        let mut guard = self.state.write();
        if let Some(existing) = guard
            .receipts
            .iter()
            .find(|r| r.receipt_frame_hex == frame_hex)
            .cloned()
        {
            return Ok(existing);
        }
        while guard.receipts.len() >= MAX_PENDING_RECEIPTS {
            guard.receipts.pop_front();
        }
        guard.receipts.push_back(entry.clone());
        self.persist_locked(&guard)?;
        Ok(entry)
    }

    /// Flushes queued receipts to `<endpoint>/v1/receipts/batch`.
    ///
    /// Privacy invariant: if `policy.is_leaderboard_active()` is `false`, returns an error
    /// immediately and performs **zero** outbound HTTP requests.
    pub async fn flush_to_endpoint(
        &self,
        policy: &PolicyEngine,
        identity: &LeaderboardIdentity,
        endpoint_url: &str,
    ) -> Result<ReceiptFlushSummary> {
        if !policy.is_leaderboard_active() {
            bail!("leaderboard_inactive: outbound telemetry suppressed when leaderboard is inactive");
        }

        let batch: Vec<QueuedReceipt> = {
            let guard = self.state.read();
            guard
                .receipts
                .iter()
                .take(MAX_RECEIPTS_PER_BATCH)
                .cloned()
                .collect()
        };
        if batch.is_empty() {
            return Ok(ReceiptFlushSummary {
                status: "ok".to_string(),
                sent: 0,
                accepted: 0,
                duplicates: 0,
                rejected: 0,
                pending_receipts: self.pending_count(),
            });
        }

        let target_url = normalize_batch_endpoint_url(endpoint_url)?;
        let receipts_json: Vec<Value> = batch
            .iter()
            .map(|r| {
                let mut obj = json!({
                    "downloader_pubkey": r.downloader_pubkey,
                    "receipt_frame_b64": r.receipt_frame_b64,
                });
                if let Some(sz) = r.pack_size_bytes {
                    obj["pack_size_bytes"] = json!(sz);
                }
                obj
            })
            .collect();
        let payload = json!({
            "seeder_pubkey": identity.pubkey_hex,
            "receipts": receipts_json,
        });
        let body_bytes = serde_json::to_vec(&payload)?;

        let client = build_leaderboard_http_client()?;
        let resp = client
            .post(target_url)
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .context("sending receipt batch")?;
        let status = resp.status();
        let resp_bytes = resp.bytes().await.context("reading batch response")?;
        if !status.is_success() {
            bail!(
                "receipt batch HTTP {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&resp_bytes)
            );
        }

        let parsed: Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| json!({}));
        let accepted = parsed
            .get("accepted")
            .and_then(Value::as_u64)
            .unwrap_or(batch.len() as u64) as usize;
        let duplicates = parsed
            .get("duplicates")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let rejected = parsed
            .get("rejected")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        let sent_frames: HashSet<String> = batch.iter().map(|r| r.receipt_frame_hex.clone()).collect();
        let pending_after = {
            let mut guard = self.state.write();
            guard
                .receipts
                .retain(|r| !sent_frames.contains(&r.receipt_frame_hex));
            guard.flushed_total = guard.flushed_total.saturating_add(batch.len() as u64);
            guard.accepted_total = guard.accepted_total.saturating_add(accepted as u64);
            guard.last_flush_at = Some(Utc::now().to_rfc3339());
            self.persist_locked(&guard)?;
            guard.receipts.len()
        };

        Ok(ReceiptFlushSummary {
            status: "ok".to_string(),
            sent: batch.len(),
            accepted,
            duplicates,
            rejected,
            pending_receipts: pending_after,
        })
    }
}

fn normalize_batch_endpoint_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("endpoint_url must not be empty");
    }
    let full = if trimmed.ends_with("/v1/receipts/batch") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/receipts/batch")
    };
    Url::parse(&full).context("invalid leaderboard endpoint_url")
}

/// Shared runtime context attached to `MeshRouter` and `SidecarState`.
#[derive(Debug)]
pub struct LeaderboardContext {
    pub identity: RwLock<LeaderboardIdentity>,
    pub queue: RwLock<Arc<LeaderboardReceiptQueue>>,
    has_persistent_dir: RwLock<bool>,
}

impl LeaderboardContext {
    pub fn in_memory() -> Arc<Self> {
        Arc::new(Self {
            identity: RwLock::new(LeaderboardIdentity::in_memory()),
            queue: RwLock::new(Arc::new(LeaderboardReceiptQueue::in_memory())),
            has_persistent_dir: RwLock::new(false),
        })
    }

    pub fn from_parts(
        identity: LeaderboardIdentity,
        queue: Arc<LeaderboardReceiptQueue>,
        persistent: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity: RwLock::new(identity),
            queue: RwLock::new(queue),
            has_persistent_dir: RwLock::new(persistent),
        })
    }

    pub fn open_dir(state_dir: &Path) -> Result<Arc<Self>> {
        let id = LeaderboardIdentity::load_or_create(state_dir)?;
        let queue = Arc::new(LeaderboardReceiptQueue::open(state_dir)?);
        Ok(Self::from_parts(id, queue, true))
    }

    /// Binds `<state_dir>/leaderboard_key.json` and `<state_dir>/leaderboard_receipts.json`
    /// if the context was originally initialized in-memory.
    pub fn bind_state_dir_if_in_memory(&self, state_dir: &Path) -> Result<()> {
        if *self.has_persistent_dir.read() {
            return Ok(());
        }
        let id = LeaderboardIdentity::load_or_create(state_dir)?;
        let queue = Arc::new(LeaderboardReceiptQueue::open(state_dir)?);
        *self.identity.write() = id;
        *self.queue.write() = queue;
        *self.has_persistent_dir.write() = true;
        Ok(())
    }

    pub fn identity_snapshot(&self) -> LeaderboardIdentity {
        self.identity.read().clone()
    }

    pub fn queue_arc(&self) -> Arc<LeaderboardReceiptQueue> {
        self.queue.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        policy::{NetworkMode, PolicyConfig, PolicyEngine, RelayModeConfig},
        ticket::NodeIdentity,
    };
    use tempfile::TempDir;

    #[test]
    fn isolated_leaderboard_keypair_is_distinct_from_node_and_private_sync_keys() {
        let dir = TempDir::new().unwrap();
        let pub_id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let priv_id =
            NodeIdentity::load_or_create_private_sync(dir.path(), Some(&pub_id.endpoint_id))
                .unwrap();

        let lb_id = LeaderboardIdentity::load_or_create(dir.path()).unwrap();
        assert_ne!(lb_id.pubkey_hex, pub_id.node_id);
        assert_ne!(lb_id.pubkey_hex, priv_id.node_id);
        assert_eq!(lb_id.lid_hex.len(), 24);
        assert_eq!(lb_id.lid_bytes, derive_lid_bytes(&lb_id.pubkey_bytes));
        assert_eq!(lb_id.callsign, derive_callsign(&lb_id.lid_bytes));

        // Re-loading from disk returns the identical keypair and LID.
        let lb_reloaded = LeaderboardIdentity::load_or_create(dir.path()).unwrap();
        assert_eq!(lb_reloaded.pubkey_hex, lb_id.pubkey_hex);
        assert_eq!(lb_reloaded.lid_hex, lb_id.lid_hex);
        assert_eq!(lb_reloaded.callsign, lb_id.callsign);
    }

    #[test]
    fn nsr1_receipt_frame_roundtrip_tamper_and_self_seeding_rejection() {
        let seeder = LeaderboardIdentity::in_memory();
        let downloader = LeaderboardIdentity::in_memory();
        let pack_root = [0xABu8; 32];

        let frame = downloader
            .sign_receipt(seeder.lid_bytes, pack_root, 65_536, 490_000)
            .unwrap();
        assert_eq!(&frame[0..4], b"NSR1");
        assert_eq!(frame.len(), 140);

        let parsed = verify_receipt_frame(&frame, &downloader.pubkey_bytes).unwrap();
        assert_eq!(parsed.seeder_lid, seeder.lid_bytes);
        assert_eq!(parsed.downloader_lid, downloader.lid_bytes);
        assert_eq!(parsed.pack_blake3_root, pack_root);
        assert_eq!(parsed.verified_bytes, 65_536);
        assert_eq!(parsed.hour_epoch, 490_000);

        // Tamper payload byte -> signature verification fails.
        let mut bad_payload = frame;
        bad_payload[60] ^= 0x01;
        assert!(verify_receipt_frame(&bad_payload, &downloader.pubkey_bytes).is_err());

        // Tamper signature byte -> signature verification fails.
        let mut bad_sig = frame;
        bad_sig[139] ^= 0x80;
        assert!(verify_receipt_frame(&bad_sig, &downloader.pubkey_bytes).is_err());

        // Self-seeding and unaligned byte milestones are rejected.
        assert!(downloader
            .sign_receipt(downloader.lid_bytes, pack_root, 16_384, 490_000)
            .is_err());
        assert!(downloader
            .sign_receipt(seeder.lid_bytes, pack_root, 16_385, 490_000)
            .is_err());
    }

    #[test]
    fn claim_sign_signs_canonical_domain_message() {
        let id = LeaderboardIdentity::in_memory();
        let claim = id.sign_claim("nonce-abc-123", "AlpineOperator_7");
        assert_eq!(claim.alg, "ed25519");
        assert_eq!(claim.lid, id.lid_hex);
        assert_eq!(claim.leaderboard_pubkey, id.pubkey_hex);

        let sig_bytes: [u8; 64] = hex::decode(&claim.signature).unwrap().try_into().unwrap();
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = b"nosignal-claim-v1:nonce-abc-123\0AlpineOperator_7";
        id.signing_key.verifying_key().verify(msg, &sig).unwrap();
    }

    #[tokio::test]
    async fn receipt_queue_is_bounded_and_flush_is_suppressed_when_inactive() {
        use axum::{routing::post, Router};
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let dir = TempDir::new().unwrap();
        let seeder = LeaderboardIdentity::load_or_create(dir.path()).unwrap();
        let downloader = LeaderboardIdentity::in_memory();
        let queue = LeaderboardReceiptQueue::open(dir.path()).unwrap();

        let frame = downloader
            .sign_receipt(seeder.lid_bytes, [0x44u8; 32], 32_768, 490_001)
            .unwrap();
        queue
            .enqueue_verified_receipt(
                &downloader.pubkey_bytes,
                &frame,
                Some(65_536),
                Some(&seeder.lid_bytes),
            )
            .unwrap();
        assert_eq!(queue.pending_count(), 1);

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let mock = Router::new().route(
            "/v1/receipts/batch",
            post(move || {
                let h = hits_clone.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::Json(json!({ "accepted": 1, "duplicates": 0, "rejected": 0 }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let url = format!("http://{addr}");

        // Opt-out (default): zero HTTP requests emitted.
        let pol_off = PolicyEngine::in_memory(PolicyConfig::default());
        assert!(!pol_off.is_leaderboard_active());
        assert!(queue.flush_to_endpoint(&pol_off, &seeder, &url).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // Opt-in + InternetMesh + RelayMode::Default: flushes cleanly.
        let pol_on = PolicyEngine::in_memory(PolicyConfig {
            leaderboard_opt_in: true,
            network_mode: NetworkMode::InternetMesh,
            relay_mode: RelayModeConfig::Default,
            ..Default::default()
        });
        assert!(pol_on.is_leaderboard_active());
        let summary = queue.flush_to_endpoint(&pol_on, &seeder, &url).await.unwrap();
        assert_eq!(summary.sent, 1);
        assert_eq!(summary.accepted, 1);
        assert_eq!(summary.pending_receipts, 0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn p1_leaderboard_key_written_with_0600_perms() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let _id = LeaderboardIdentity::load_or_create(dir.path()).unwrap();
        let mode = fs::metadata(dir.path().join(LEADERBOARD_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "leaderboard_key.json must have 0600 permissions");
    }
}
