//! Opt-in Ed25519 + SHA-256 verified self-updater for `nosignalmesh-node`.
//!
//! Security invariants:
//! - Release manifests MUST verify with a pinned Ed25519 publisher key (`nosignal.release-manifest.v1`).
//! - Artifact URLs MUST be HTTPS and must NOT point to raw `.r2.cloudflarestorage.com` / `.r2.dev` endpoints.
//! - Downloaded binaries are streamed through SHA-256 verification before any swap.
//! - Existing binary is backed up to `.bak` and restored on swap error.
//! - Opt-in only: never runs automatically unless `--auto-update` / `NOSIGNAL_AUTO_UPDATE=1` or user calls `POST /api/mesh/update/apply`.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bootstrap_client::{
    canonical_json_bytes_sorted, compare_semver, validate_https_non_raw_r2_url,
    BootstrapClientVersions,
};

pub const RELEASE_MANIFEST_SCHEMA: &str = "nosignal.release-manifest.v1";
/// Hard upper bound on downloaded release binary size (128 MiB) to prevent disk exhaustion.
pub const MAX_UPDATE_BINARY_BYTES: u64 = 128 * 1024 * 1024;
static UPDATER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseArtifact {
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedReleaseManifest {
    pub schema: String,
    pub version: String,
    pub published_at: String,
    pub artifacts: BTreeMap<String, ReleaseArtifact>,
    pub publisher_pubkey: String,
    pub signature_alg: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatusResponse {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub min_recommended_version: Option<String>,
    pub min_seed_gate_version: Option<String>,
    pub update_available: bool,
    pub upgrade_recommended: bool,
    pub upgrade_required: bool,
    pub release_url: Option<String>,
    pub manifest_url: Option<String>,
    pub notes: Option<String>,
    pub auto_update_enabled: bool,
    pub restart_required: bool,
    pub last_applied_version: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyUpdateResult {
    pub applied: bool,
    pub version: String,
    pub artifact_key: String,
    pub sha256: String,
    pub restart_required: bool,
}

fn is_hex_lower(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns the artifact target triple key matching the running binary and `nosignalmesh-release.yml`.
pub fn current_target_triple() -> String {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    match (os, arch) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl".to_string(),
        ("linux", "aarch64") => "aarch64-unknown-linux-musl".to_string(),
        ("linux", "arm") => "armv7-unknown-linux-musleabihf".to_string(),
        ("macos", "aarch64") => "aarch64-apple-darwin".to_string(),
        ("macos", "x86_64") => "x86_64-apple-darwin".to_string(),
        ("windows", "x86_64") => "x86_64-pc-windows-gnu".to_string(),
        ("windows", "aarch64") => "aarch64-pc-windows-gnullvm".to_string(),
        _ => format!("{arch}-{os}"),
    }
}

/// Builds a hardened TLS HTTP client for self-update fetches that enforces HTTPS-only
/// and rejects redirects to plaintext HTTP, raw R2 endpoints, or private/loopback IPs.
pub fn build_safe_updater_http_client(timeout: std::time::Duration) -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("updater redirect limit (5) exceeded");
        }
        let next = attempt.url();
        if let Err(msg) = validate_https_non_raw_r2_url(next.as_str(), "updater.redirect") {
            return attempt.error(msg);
        }
        if let Some(host) = next.host_str() {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            if clean.eq_ignore_ascii_case("localhost") {
                return attempt.error("updater redirect to localhost forbidden");
            }
            if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
                if crate::remote_range::is_blocked_ssrf_ip(ip) {
                    return attempt.error("updater redirect to non-public IP forbidden");
                }
            }
        }
        attempt.follow()
    });
    crate::webpki_reqwest_client_builder()
        .timeout(timeout)
        .redirect(policy)
        .build()
        .context("failed building updater HTTP client")
}

/// Enforces monotonic SemVer upgrade: rejects equal or older versions to prevent downgrade attacks.
pub fn ensure_manifest_not_downgrade(
    manifest: &SignedReleaseManifest,
    current_version: &str,
) -> Result<()> {
    match compare_semver(&manifest.version, current_version) {
        Some(std::cmp::Ordering::Greater) => Ok(()),
        Some(_) => bail!(
            "release manifest version {} is not newer than current version {current_version} (downgrade/replay rejected)",
            manifest.version
        ),
        None => bail!(
            "unable to compare SemVer manifest={} current={current_version}",
            manifest.version
        ),
    }
}

/// Verifies a signed `nosignal.release-manifest.v1` JSON string against pinned Ed25519 keys.
pub fn verify_release_manifest(
    raw_json: &str,
    trusted_pubkeys: &[String],
    allow_loopback_http_for_tests: bool,
) -> Result<SignedReleaseManifest> {
    let parsed: SignedReleaseManifest =
        serde_json::from_str(raw_json).context("invalid release manifest JSON")?;
    if parsed.schema != RELEASE_MANIFEST_SCHEMA {
        bail!("unsupported release manifest schema: {}", parsed.schema);
    }
    if parsed.signature_alg != "ed25519" {
        bail!("unsupported signature_alg: {}", parsed.signature_alg);
    }
    if compare_semver(&parsed.version, &parsed.version).is_none() {
        bail!("invalid release version SemVer: {}", parsed.version);
    }
    if !is_hex_lower(&parsed.publisher_pubkey, 64) {
        bail!("invalid publisher_pubkey hex");
    }
    let trusted: Vec<String> = trusted_pubkeys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    if trusted.is_empty() || !trusted.iter().any(|k| k == &parsed.publisher_pubkey) {
        bail!("release manifest publisher_pubkey is not trusted");
    }
    if !is_hex_lower(&parsed.signature, 128) {
        bail!("invalid Ed25519 signature format");
    }
    for (target, art) in &parsed.artifacts {
        if !is_hex_lower(&art.sha256, 64) {
            bail!("artifact '{target}' has invalid sha256");
        }
        let allow_test = allow_loopback_http_for_tests
            && (art.url.starts_with("http://127.0.0.1:")
                || art.url.starts_with("http://localhost:"));
        if !allow_test {
            validate_https_non_raw_r2_url(&art.url, "release_manifest.artifact.url")
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }

    let pk_bytes: [u8; 32] = hex::decode(&parsed.publisher_pubkey)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("publisher_pubkey length mismatch"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)?;
    let sig_bytes: [u8; 64] = hex::decode(&parsed.signature)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature length mismatch"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical =
        canonical_json_bytes_sorted(raw_json).map_err(|e| anyhow::anyhow!("{e}"))?;
    vk.verify_strict(&canonical, &sig)
        .context("release manifest Ed25519 signature verification failed")?;
    Ok(parsed)
}

/// Computes update availability against verified `bootstrap.client_versions.mesh_node`.
pub fn compute_update_status(
    current_version: &str,
    client_versions: Option<&BootstrapClientVersions>,
    auto_update_enabled: bool,
    restart_required: bool,
    last_applied_version: Option<String>,
    last_error: Option<String>,
) -> UpdateStatusResponse {
    let pol = client_versions.and_then(|cv| cv.mesh_node.as_ref());
    let Some(p) = pol else {
        return UpdateStatusResponse {
            current_version: current_version.to_string(),
            latest_version: None,
            min_recommended_version: None,
            min_seed_gate_version: None,
            update_available: false,
            upgrade_recommended: false,
            upgrade_required: false,
            release_url: None,
            manifest_url: None,
            notes: None,
            auto_update_enabled,
            restart_required,
            last_applied_version,
            last_error,
        };
    };

    let update_available =
        compare_semver(current_version, &p.latest) == Some(std::cmp::Ordering::Less);
    let upgrade_recommended =
        compare_semver(current_version, &p.min_recommended) == Some(std::cmp::Ordering::Less);
    let upgrade_required =
        compare_semver(current_version, &p.min_seed_gate) == Some(std::cmp::Ordering::Less);

    UpdateStatusResponse {
        current_version: current_version.to_string(),
        latest_version: Some(p.latest.clone()),
        min_recommended_version: Some(p.min_recommended.clone()),
        min_seed_gate_version: Some(p.min_seed_gate.clone()),
        update_available,
        upgrade_recommended,
        upgrade_required,
        release_url: p.release_url.clone(),
        manifest_url: p.manifest_url.clone(),
        notes: p.notes.clone(),
        auto_update_enabled,
        restart_required,
        last_applied_version,
        last_error,
    }
}

/// Downloads, SHA-256 verifies, and atomically swaps `target_exe_path` with `.bak` rollback safety.
/// Enforces SemVer downgrade protection against `env!("CARGO_PKG_VERSION")` and `MAX_UPDATE_BINARY_BYTES`.
pub async fn apply_verified_binary_update(
    manifest: &SignedReleaseManifest,
    target_triple: &str,
    target_exe_path: &Path,
    http_client: &reqwest::Client,
) -> Result<ApplyUpdateResult> {
    apply_verified_binary_update_for_version(
        manifest,
        env!("CARGO_PKG_VERSION"),
        target_triple,
        target_exe_path,
        http_client,
    )
    .await
}

pub async fn apply_verified_binary_update_for_version(
    manifest: &SignedReleaseManifest,
    current_version: &str,
    target_triple: &str,
    target_exe_path: &Path,
    http_client: &reqwest::Client,
) -> Result<ApplyUpdateResult> {
    ensure_manifest_not_downgrade(manifest, current_version)?;
    let artifact = manifest
        .artifacts
        .get(target_triple)
        .with_context(|| format!("release manifest has no artifact for target '{target_triple}'"))?;
    if artifact.size_bytes > MAX_UPDATE_BINARY_BYTES {
        bail!(
            "artifact size {} exceeds hard maximum {MAX_UPDATE_BINARY_BYTES} bytes",
            artifact.size_bytes
        );
    }

    let seq = UPDATER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let parent = target_exe_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = target_exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("nosignalmesh-node");
    let staged_path = parent.join(format!(".{fname}.new.{pid}.{seq}"));
    let bak_path = parent.join(format!("{fname}.bak"));

    let mut resp = http_client.get(&artifact.url).send().await?;
    if !resp.status().is_success() {
        bail!("artifact download failed with HTTP {}", resp.status().as_u16());
    }
    if let Some(cl) = resp.content_length() {
        if cl > MAX_UPDATE_BINARY_BYTES {
            bail!("artifact Content-Length {cl} exceeds hard maximum {MAX_UPDATE_BINARY_BYTES} bytes");
        }
    }

    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let max_allowed = if artifact.size_bytes > 0 {
        artifact.size_bytes.min(MAX_UPDATE_BINARY_BYTES)
    } else {
        MAX_UPDATE_BINARY_BYTES
    };
    let write_res = async {
        let mut f = File::create(&staged_path)?;
        while let Some(chunk) = resp.chunk().await? {
            written = written.saturating_add(chunk.len() as u64);
            if written > max_allowed {
                bail!(
                    "artifact download exceeded allowed limit ({max_allowed} bytes)"
                );
            }
            hasher.update(&chunk);
            f.write_all(&chunk)?;
        }
        f.sync_all()?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(err) = write_res {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(&artifact.sha256) {
        let _ = fs::remove_file(&staged_path);
        bail!(
            "SHA-256 mismatch for '{target_triple}': expected {}, got {actual_sha}",
            artifact.sha256
        );
    }
    if artifact.size_bytes > 0 && written != artifact.size_bytes {
        let _ = fs::remove_file(&staged_path);
        bail!(
            "artifact size mismatch for '{target_triple}': expected {}, got {written}",
            artifact.size_bytes
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&staged_path, perms)?;
    }

    let had_existing = target_exe_path.exists();
    if had_existing {
        if bak_path.exists() {
            let _ = fs::remove_file(&bak_path);
        }
        fs::rename(target_exe_path, &bak_path)
            .with_context(|| "failed backing up existing binary before swap")?;
    }

    if let Err(err) = fs::rename(&staged_path, target_exe_path) {
        let _ = fs::remove_file(&staged_path);
        if had_existing && bak_path.exists() {
            let _ = fs::rename(&bak_path, target_exe_path);
        }
        return Err(err.into());
    }

    Ok(ApplyUpdateResult {
        applied: true,
        version: manifest.version.clone(),
        artifact_key: target_triple.to_string(),
        sha256: actual_sha,
        restart_required: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use tempfile::TempDir;

    fn sign_manifest(seed: [u8; 32], mut body: Value) -> (String, String) {
        let sk = SigningKey::from_bytes(&seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        body.as_object_mut()
            .unwrap()
            .insert("publisher_pubkey".to_string(), Value::String(pub_hex.clone()));
        let raw_unsigned = serde_json::to_string(&body).unwrap();
        let canonical = canonical_json_bytes_sorted(&raw_unsigned).unwrap();
        let sig = sk.sign(&canonical);
        body.as_object_mut()
            .unwrap()
            .insert("signature_alg".to_string(), Value::String("ed25519".to_string()));
        body.as_object_mut()
            .unwrap()
            .insert("signature".to_string(), Value::String(hex::encode(sig.to_bytes())));
        (serde_json::to_string(&body).unwrap(), pub_hex)
    }

    #[test]
    fn verify_release_manifest_checks_signature_key_and_raw_r2() {
        let payload = json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "version": "0.2.0",
            "published_at": "2026-12-24T00:00:00Z",
            "artifacts": {
                "x86_64-unknown-linux-musl": {
                    "url": "https://bootstrap.nosignalmaps.com/releases/0.2.0/nosignalmesh-node",
                    "sha256": "aa".repeat(32),
                    "size_bytes": 1234
                }
            }
        });
        let (signed, pub_hex) = sign_manifest([0x33; 32], payload);
        let ok = verify_release_manifest(&signed, &[pub_hex.clone()], false).unwrap();
        assert_eq!(ok.version, "0.2.0");

        // Untrusted key rejected
        assert!(verify_release_manifest(&signed, &["ff".repeat(32)], false).is_err());

        // Tampered version rejected
        let tampered = signed.replace("0.2.0", "0.9.9");
        assert!(verify_release_manifest(&tampered, &[pub_hex], false).is_err());

        // Raw R2 URL rejected
        let r2_payload = json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "version": "0.2.0",
            "published_at": "2026-12-24T00:00:00Z",
            "artifacts": {
                "x86_64-unknown-linux-musl": {
                    "url": "https://acct.r2.cloudflarestorage.com/nosignalmesh-node",
                    "sha256": "aa".repeat(32),
                    "size_bytes": 1234
                }
            }
        });
        let (r2_signed, r2_pub) = sign_manifest([0x33; 32], r2_payload);
        assert!(verify_release_manifest(&r2_signed, &[r2_pub], false).is_err());
    }

    #[tokio::test]
    async fn apply_verified_binary_update_swaps_atomically_and_rejects_bad_sha() {
        use axum::{routing::get, Router};
        let bytes = b"NEW_BINARY_PAYLOAD_V020".to_vec();
        let good_sha = hex::encode(Sha256::digest(&bytes));
        let bytes_srv = bytes.clone();
        let app = Router::new().route(
            "/bin",
            get(move || {
                let b = bytes_srv.clone();
                async move { b }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let exe_path = dir.path().join("nosignalmesh-node");
        fs::write(&exe_path, b"OLD_BINARY_V010").unwrap();
        let client = reqwest::Client::new();

        // Bad SHA leaves existing binary untouched.
        let bad_manifest = SignedReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_string(),
            version: "0.2.0".to_string(),
            published_at: "2026-12-24T00:00:00Z".to_string(),
            artifacts: BTreeMap::from([(
                "test-target".to_string(),
                ReleaseArtifact {
                    url: format!("http://{addr}/bin"),
                    sha256: "bb".repeat(32),
                    size_bytes: bytes.len() as u64,
                },
            )]),
            publisher_pubkey: "cc".repeat(32),
            signature_alg: "ed25519".to_string(),
            signature: "dd".repeat(64),
        };
        assert!(apply_verified_binary_update(&bad_manifest, "test-target", &exe_path, &client)
            .await
            .is_err());
        assert_eq!(fs::read(&exe_path).unwrap(), b"OLD_BINARY_V010");

        // Good SHA swaps atomically and leaves backup.
        let good_manifest = SignedReleaseManifest {
            artifacts: BTreeMap::from([(
                "test-target".to_string(),
                ReleaseArtifact {
                    url: format!("http://{addr}/bin"),
                    sha256: good_sha,
                    size_bytes: bytes.len() as u64,
                },
            )]),
            ..bad_manifest
        };
        let res = apply_verified_binary_update(&good_manifest, "test-target", &exe_path, &client)
            .await
            .unwrap();
        assert!(res.applied);
        assert!(res.restart_required);
        assert_eq!(fs::read(&exe_path).unwrap(), bytes);
        assert_eq!(fs::read(dir.path().join("nosignalmesh-node.bak")).unwrap(), b"OLD_BINARY_V010");

        srv.abort();
    }

    #[tokio::test]
    async fn p2_updater_blocks_downgrade_oversized_manifest_and_stream_overflow() {
        use axum::{routing::get, Router};
        use sha2::{Digest, Sha256};

        // 1. Safe HTTP client builds cleanly
        let _safe_client = build_safe_updater_http_client(std::time::Duration::from_secs(5))
            .expect("safe updater client");

        // 2. Downgrade / equal-version rejection
        let mut manifest = SignedReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_string(),
            version: "0.1.0".to_string(),
            published_at: "2026-12-24T00:00:00Z".to_string(),
            artifacts: BTreeMap::new(),
            publisher_pubkey: "cc".repeat(32),
            signature_alg: "ed25519".to_string(),
            signature: "dd".repeat(64),
        };
        assert!(ensure_manifest_not_downgrade(&manifest, "0.1.0").is_err());
        manifest.version = "0.0.9".to_string();
        assert!(ensure_manifest_not_downgrade(&manifest, "0.1.0").is_err());
        manifest.version = "0.1.1".to_string();
        assert!(ensure_manifest_not_downgrade(&manifest, "0.1.0").is_ok());

        // 3. Reject declared artifact size > MAX_UPDATE_BINARY_BYTES and streaming overflow
        let overflow_payload = vec![0x5Au8; 64 * 1024];
        let payload_sha = hex::encode(Sha256::digest(&overflow_payload));
        let srv_payload = overflow_payload.clone();
        let app = Router::new().route(
            "/overflow",
            get(move || {
                let b = srv_payload.clone();
                async move { b }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let exe_path = dir.path().join("nosignalmesh-node");
        fs::write(&exe_path, b"CURRENT_V010").unwrap();
        let client = reqwest::Client::new();

        // Downgrade rejected by apply_verified_binary_update_for_version
        let downgrade_manifest = SignedReleaseManifest {
            version: "0.1.0".to_string(),
            artifacts: BTreeMap::from([(
                "test-target".to_string(),
                ReleaseArtifact {
                    url: format!("http://{addr}/overflow"),
                    sha256: payload_sha.clone(),
                    size_bytes: overflow_payload.len() as u64,
                },
            )]),
            ..manifest.clone()
        };
        assert!(apply_verified_binary_update_for_version(
            &downgrade_manifest,
            "test-target",
            "0.1.0",
            &exe_path,
            &client,
        )
        .await
        .is_err());

        // Artifact claiming > MAX_UPDATE_BINARY_BYTES rejected before download
        let huge_manifest = SignedReleaseManifest {
            version: "0.2.0".to_string(),
            artifacts: BTreeMap::from([(
                "test-target".to_string(),
                ReleaseArtifact {
                    url: format!("http://{addr}/overflow"),
                    sha256: payload_sha.clone(),
                    size_bytes: MAX_UPDATE_BINARY_BYTES + 1,
                },
            )]),
            ..manifest.clone()
        };
        assert!(apply_verified_binary_update_for_version(
            &huge_manifest,
            "test-target",
            "0.1.0",
            &exe_path,
            &client,
        )
        .await
        .is_err());

        // Server streams 64 KiB when manifest declared 1024 bytes -> rejected & staged file removed
        let lying_manifest = SignedReleaseManifest {
            version: "0.2.0".to_string(),
            artifacts: BTreeMap::from([(
                "test-target".to_string(),
                ReleaseArtifact {
                    url: format!("http://{addr}/overflow"),
                    sha256: payload_sha,
                    size_bytes: 1024,
                },
            )]),
            ..manifest
        };
        assert!(apply_verified_binary_update_for_version(
            &lying_manifest,
            "test-target",
            "0.1.0",
            &exe_path,
            &client,
        )
        .await
        .is_err());
        assert_eq!(fs::read(&exe_path).unwrap(), b"CURRENT_V010");
        assert!(!dir.path().join("nosignalmesh-node.new").exists());

        srv.abort();
    }
}
