use std::{net::{IpAddr, SocketAddr}, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{bail, Result};
use tokio::net::TcpListener;

use openmapzim_iroh::{
    auth::{AuthManager, DEFAULT_PBKDF2_ITERATIONS},
    blob_store::BlobStore,
    bootstrap_client::{
        BootstrapClient, BootstrapConfig, DEFAULT_BOOTSTRAP_DNS_PROD, DEFAULT_BOOTSTRAP_PUBKEYS,
    },
    leaderboard::{LeaderboardContext, LeaderboardIdentity, DEFAULT_RECEIPT_FLUSH_INTERVAL_S},
    mdns_broadcaster::{MdnsBroadcastConfig, MdnsBroadcaster, MdnsLanPeerBrowser},
    metrics_db::DEFAULT_FLUSH_INTERVAL,
    policy::{NetworkMode, PolicyConfig, PolicyEngine, RelayModeConfig},
    private_sync::{PrivateSyncConfig, PrivateSyncNode},
    router::{MeshRouter, RouterConfig},
    sidecar::{
        build_drop_only_router, build_sidecar_router, import_downloads_dir, trigger_quickstart,
        warmup_public_catalog_cache, QuickstartRequest, SidecarState,
    },
    swarm::{HttpWaterfallTarget, WaterfallCoordinator, WaterfallPolicy},
    ticket::{
        sign_release_catalog, verify_release_catalog, CatalogTrustPolicy, NodeIdentity,
        ReleaseCatalogPayload, SignedReleaseCatalog,
    },
};

const DEFAULT_STORAGE_CAP_GB: f64 = 50.0;

fn current_target_triple() -> &'static str {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    match (arch, os) {
        ("aarch64", "macos") => "aarch64-apple-darwin",
        ("x86_64", "macos") => "x86_64-apple-darwin",
        ("x86_64", "linux") => "x86_64-unknown-linux-musl",
        ("aarch64", "linux") => "aarch64-unknown-linux-musl",
        ("arm", "linux") => "armv7-unknown-linux-musleabihf",
        ("x86_64", "windows") => "x86_64-pc-windows-gnu",
        ("aarch64", "windows") => "aarch64-pc-windows-gnullvm",
        _ => "unknown",
    }
}

fn version_json_string() -> String {
    serde_json::json!({
        "binary": "nosignalmesh-node",
        "version": env!("CARGO_PKG_VERSION"),
        "target": current_target_triple(),
        "arch": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "schema_version": 1,
        "default_bootstrap_dns": DEFAULT_BOOTSTRAP_DNS_PROD,
        "default_storage_cap_gb": DEFAULT_STORAGE_CAP_GB as u64,
    })
    .to_string()
}

fn cli_help_text() -> String {
    format!(
        "NoSignalMesh Standalone Node (nosignalmesh-node v{ver})\n\
\n\
USAGE:\n\
  nosignalmesh-node [OPTIONS]\n\
  nosignalmesh-node <SUBCOMMAND> [ARGS...]\n\
\n\
SUBCOMMANDS:\n\
  claim-sign <nonce> [--handle <name>] [--state-dir <dir>] [--json]\n\
  sign-catalog <...>\n\
  seed-bootstrap --manifest <url-or-path> [--downloads-dir <dir>] [--state-dir <dir>]\n\
\n\
OPTIONS:\n\
  -h, --help                     Print this help message and exit\n\
  -V, --version                  Print binary version and exit\n\
      --print-version-json       Print build metadata JSON and exit\n\
      --listen <host:port>       HTTP console, /api/catalog.json & /content/ bind (default: 127.0.0.1:8094)\n\
      --drop-listen <host:port>  Optional read-only LAN drop/catalog/viewer plane (e.g. 0.0.0.0:8095)\n\
      --quic-bind <host:port>    UDP bind address for Iroh QUIC swarm\n\
      --state-dir <path>         State, keys, config, and metrics.redb directory\n\
      --downloads-dir <path>     Primary writable .zim downloads directory\n\
      --zim-dir <path>           Alias for --downloads-dir\n\
      --blobs-dir <path>         BAO verified blob store directory\n\
      --cache-dir <path>         Optional slicer cache directory\n\
      --quickstart               Apply default 50 GB cap & start syncing starter packs\n\
      --storage-cap-gb <N>       Storage budget in GiB (0 = unlimited)\n\
      --max-storage-mib <N>      Storage budget in MiB (0 = unlimited)\n\
      --no-open                  Do not auto-open the local browser UI on startup\n\
      --no-mdns                  Disable LAN mDNS-SD advertisement\n\
      --relay-mode <mode>        Iroh relay mode: default | disabled\n\
      --network-mode <mode>      Network mode: internet_mesh | lan_mdns | metered | airgapped\n\
      --bootstrap-url <url>      Override signed bootstrap manifest HTTPS URL\n\
      --bootstrap-channel <ch>   Bootstrap channel: prod | beta\n\
      --bootstrap-pubkey <hex>   Pinned 64-hex Ed25519 publisher pubkey (repeatable)\n\
      --custom-relay-url <url>   Self-hosted Iroh relay URL\n\
      --custom-relay-token <tok> Bearer token for self-hosted relay\n\
      --custom-alpn <alpn>       Custom QUIC ALPN string\n\
      --strip-private-addrs      Omit RFC1918 addresses from advertised tickets\n\
      --exclude-cidr <cidr>      Exclude CIDR from advertised/dialed peer IPs (repeatable)\n\
      --auto-update              Opt in to Ed25519+SHA256 verified auto-update checks\n\
      --site-name <name>         Operator display label for this node\n\
      --leaderboard-opt-in       Opt in to co-signed receipt leaderboard reporting\n\
      --auth-disabled            Disable operator console auth (local dev only)\n",
        ver = env!("CARGO_PKG_VERSION")
    )
}

#[derive(Debug, PartialEq, Eq)]
enum EarlyCliAction {
    PrintHelp,
    PrintVersion,
    PrintVersionJson,
    Continue,
}

fn check_early_cli_action(raw_cli_args: &[String]) -> EarlyCliAction {
    if raw_cli_args.iter().any(|s| s == "--print-version-json") {
        return EarlyCliAction::PrintVersionJson;
    }
    // Only intercept top-level -h/--help/-V/--version (not subcommand help flags).
    let is_subcommand = matches!(
        raw_cli_args.first().map(String::as_str),
        Some("claim-sign") | Some("sign-catalog") | Some("seed-bootstrap")
    );
    if !is_subcommand {
        if raw_cli_args.iter().any(|s| s == "-h" || s == "--help") {
            return EarlyCliAction::PrintHelp;
        }
        if raw_cli_args.iter().any(|s| s == "-V" || s == "--version") {
            return EarlyCliAction::PrintVersion;
        }
    }
    EarlyCliAction::Continue
}

/// Validates top-level server CLI arguments, rejecting unknown flags or missing option values.
fn validate_server_cli_args(raw_cli_args: &[String]) -> std::result::Result<(), String> {
    let mut i = 0usize;
    while i < raw_cli_args.len() {
        let arg = raw_cli_args[i].as_str();
        match arg {
            "--listen"
            | "--drop-listen"
            | "--quic-bind"
            | "--state-dir"
            | "--blobs-dir"
            | "--downloads-dir"
            | "--zim-dir"
            | "--relay-mode"
            | "--network-mode"
            | "--custom-relay-url"
            | "--custom-relay-token"
            | "--custom-alpn"
            | "--exclude-cidr"
            | "--max-storage-mib"
            | "--bootstrap-url"
            | "--bootstrap-channel"
            | "--bootstrap-pubkey"
            | "--storage-cap-gb"
            | "--cache-dir"
            | "--site-name" => {
                if i + 1 >= raw_cli_args.len() {
                    return Err(format!("option '{arg}' requires a value"));
                }
                i += 2;
            }
            "--strip-private-addrs"
            | "--auto-update"
            | "--quickstart"
            | "--no-open"
            | "--leaderboard-opt-in"
            | "--auth-disabled"
            | "--no-mdns"
            | "-h"
            | "--help"
            | "-V"
            | "--version"
            | "--print-version-json" => {
                i += 1;
            }
            unknown => {
                return Err(format!("unknown argument '{unknown}'"));
            }
        }
    }
    Ok(())
}

/// Selects the non-loopback HTTP port and optional explicit interface IP to advertise over LAN
/// mDNS-SD. Supports both direct LAN bind (`--listen 0.0.0.0:8094`) and hardened split-listener
/// mode (`--listen 127.0.0.1:8094 --drop-listen 0.0.0.0:8095`).
fn resolve_mdns_advertise_target(
    no_mdns: bool,
    actual_listen: SocketAddr,
    drop_listen: Option<SocketAddr>,
) -> Option<(u16, Option<IpAddr>)> {
    if no_mdns {
        return None;
    }
    let chosen = if !actual_listen.ip().is_loopback() {
        Some(actual_listen)
    } else {
        drop_listen.filter(|d| !d.ip().is_loopback())
    }?;
    let explicit_ip = if chosen.ip().is_unspecified() {
        None
    } else {
        Some(chosen.ip())
    };
    Some((chosen.port(), explicit_ip))
}

/// Builds an actionable startup hint when the HTTP listener is loopback-only and no LAN
/// `--drop-listen` is configured, guiding headless Raspberry Pi / Linux operators to bind
/// `0.0.0.0:<port>` for LAN console access (with automatic password-protected `auth_required`
/// login) and mobile mDNS-SD discovery.
fn format_headless_lan_bind_hint(
    actual_listen: SocketAddr,
    drop_actual_listen: Option<SocketAddr>,
) -> Option<String> {
    if actual_listen.ip().is_loopback() && drop_actual_listen.is_none() {
        Some(format!(
            "Headless Raspberry Pi / Linux LAN hint: HTTP console is bound to loopback {actual_listen} only. Pass `--listen 0.0.0.0:{port}` to reach http://<host-ip>:{port}/mesh/ from another device on your LAN (non-loopback bind automatically enforces password-protected `auth_required` login with a printed one-time bootstrap password and enables mobile mDNS-SD discovery).",
            port = actual_listen.port()
        ))
    } else {
        None
    }
}

fn resolve_default_state_dir_for_os(
    os: &str,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
    local_app_data: Option<&str>,
    user_profile: Option<&str>,
) -> PathBuf {
    match os {
        "macos" => home
            .filter(|s| !s.trim().is_empty())
            .map(|h| PathBuf::from(h).join("Library/Application Support/NoSignalMesh"))
            .unwrap_or_else(|| PathBuf::from("./mesh-state")),
        "windows" => local_app_data
            .filter(|s| !s.trim().is_empty())
            .map(|d| PathBuf::from(d).join("NoSignalMesh"))
            .or_else(|| {
                user_profile
                    .filter(|s| !s.trim().is_empty())
                    .map(|u| PathBuf::from(u).join("AppData").join("Local").join("NoSignalMesh"))
            })
            .unwrap_or_else(|| PathBuf::from("./mesh-state")),
        _ => xdg_data_home
            .filter(|s| !s.trim().is_empty())
            .map(|x| PathBuf::from(x).join("nosignalmesh"))
            .or_else(|| {
                home.filter(|s| !s.trim().is_empty())
                    .map(|h| PathBuf::from(h).join(".local/share/nosignalmesh"))
            })
            .unwrap_or_else(|| PathBuf::from("./mesh-state")),
    }
}

fn default_state_dir() -> PathBuf {
    let home = std::env::var("HOME").ok();
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let local_app = std::env::var("LOCALAPPDATA").ok();
    let user_prof = std::env::var("USERPROFILE").ok();
    resolve_default_state_dir_for_os(
        std::env::consts::OS,
        home.as_deref(),
        xdg.as_deref(),
        local_app.as_deref(),
        user_prof.as_deref(),
    )
}

/// Binds a TCP listener cleanly across platforms. When binding the unspecified IPv6 address
/// (`[::]:<port>`), uses `socket2` with best-effort `IPV6_V6ONLY=false` so macOS, Windows, and
/// Linux all accept both IPv4 (mapped) and native IPv6 clients on the same port.
async fn bind_tcp_dual_stack(addr: SocketAddr) -> std::io::Result<TcpListener> {
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            let _ = sock.set_reuse_address(true);
            if let Err(err) = sock.set_only_v6(false) {
                tracing::warn!(
                    "Could not disable IPV6_V6ONLY on {addr} ({err}); continuing IPv6-only"
                );
            }
            sock.set_nonblocking(true)?;
            sock.bind(&socket2::SockAddr::from(v6))?;
            sock.listen(1024)?;
            let std_listener: std::net::TcpListener = sock.into();
            return TcpListener::from_std(std_listener);
        }
    }
    TcpListener::bind(addr).await
}

async fn bind_listen_with_fallback(
    requested: SocketAddr,
    explicit_listen: bool,
) -> Result<(TcpListener, SocketAddr)> {
    match bind_tcp_dual_stack(requested).await {
        Ok(listener) => {
            let actual = listener.local_addr()?;
            Ok((listener, actual))
        }
        Err(err)
            if !explicit_listen
                && requested.ip().is_loopback()
                && err.kind() == std::io::ErrorKind::AddrInUse =>
        {
            tracing::warn!(
                "Default loopback port {requested} is busy; falling back to an OS-assigned free loopback port"
            );
            let fallback_addr = SocketAddr::new(requested.ip(), 0);
            let listener = bind_tcp_dual_stack(fallback_addr).await?;
            let actual = listener.local_addr()?;
            Ok((listener, actual))
        }
        Err(err) => Err(err.into()),
    }
}

fn should_auto_open_browser(
    no_open: bool,
    actual_addr: SocketAddr,
    os: &str,
    ci_env: Option<&str>,
    display: Option<&str>,
    wayland_display: Option<&str>,
) -> bool {
    if no_open || !actual_addr.ip().is_loopback() {
        return false;
    }
    if ci_env.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")) {
        return false;
    }
    if os == "linux"
        && display.map(str::trim).unwrap_or("").is_empty()
        && wayland_display.map(str::trim).unwrap_or("").is_empty()
    {
        return false;
    }
    true
}

fn format_browser_url(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("http://127.0.0.1:{}/", v4.port()),
        SocketAddr::V6(v6) => format!("http://[::1]:{}/", v6.port()),
    }
}

fn spawn_browser_open(url: &str) {
    #[cfg(target_os = "macos")]
    let res = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let res = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let res = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported OS for browser launch",
    ));
    if let Err(err) = res {
        tracing::warn!("Could not auto-open browser at {url}: {err}");
    }
}

fn is_env_truthy(name: &str) -> bool {
    matches!(
        std::env::var(name)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

fn run_claim_sign_cli(raw_args: &[String]) -> Result<()> {
    let mut state_dir = std::env::var("NOSIGNAL_STATE_DIR")
        .or_else(|_| std::env::var("OPENMAPZIM_STATE_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./mesh-state"));
    let mut nonce: Option<String> = None;
    let mut handle: Option<String> = None;
    let mut _json_flag = false;

    let mut idx = 0usize;
    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        match arg.as_str() {
            "--handle" => {
                idx += 1;
                if idx >= raw_args.len() {
                    bail!("--handle requires a value");
                }
                handle = Some(raw_args[idx].clone());
            }
            "--state-dir" => {
                idx += 1;
                if idx >= raw_args.len() {
                    bail!("--state-dir requires a value");
                }
                state_dir = PathBuf::from(&raw_args[idx]);
            }
            "--json" => {
                _json_flag = true;
            }
            other if !other.starts_with('-') => {
                if nonce.is_none() {
                    nonce = Some(other.to_string());
                } else {
                    bail!("unexpected positional argument: {other}");
                }
            }
            other => {
                bail!("unknown claim-sign option: {other}");
            }
        }
        idx += 1;
    }

    let nonce_val = nonce
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("usage: nosignalmesh-node claim-sign <nonce> [--handle <name>] [--state-dir <dir>] [--json]"))?;

    let lb_id = LeaderboardIdentity::load_or_create(&state_dir)?;
    let chosen_handle = handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&lb_id.callsign)
        .to_string();
    if chosen_handle.len() < 3
        || chosen_handle.len() > 32
        || !chosen_handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("handle must be 3-32 chars of [A-Za-z0-9_-]");
    }

    let claim = lb_id.sign_claim(&nonce_val, &chosen_handle);
    println!("{}", serde_json::to_string_pretty(&claim)?);
    Ok(())
}

/// Offline release catalog signing subcommand (`UP-02`):
/// `nosignalmesh-node sign-catalog --key <release_key.json> --in <unsigned.json> --out <signed.json>`
fn run_sign_catalog_cli(raw_args: &[String]) -> Result<()> {
    let mut key_path: Option<PathBuf> = None;
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0usize;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--key" => {
                idx += 1;
                key_path = Some(PathBuf::from(
                    raw_args.get(idx).ok_or_else(|| anyhow::anyhow!("--key requires a path"))?,
                ));
            }
            "--in" => {
                idx += 1;
                in_path = Some(PathBuf::from(
                    raw_args.get(idx).ok_or_else(|| anyhow::anyhow!("--in requires a path"))?,
                ));
            }
            "--out" => {
                idx += 1;
                out_path = Some(PathBuf::from(
                    raw_args.get(idx).ok_or_else(|| anyhow::anyhow!("--out requires a path"))?,
                ));
            }
            other => bail!("unknown sign-catalog option: {other}"),
        }
        idx += 1;
    }

    let key_file = key_path.ok_or_else(|| {
        anyhow::anyhow!("usage: nosignalmesh-node sign-catalog --key <release_key.json> --in <unsigned.json> --out <signed.json>")
    })?;
    let input_file = in_path.ok_or_else(|| anyhow::anyhow!("--in is required"))?;
    let output_file = out_path.ok_or_else(|| anyhow::anyhow!("--out is required"))?;

    let key_dir = key_file.parent().unwrap_or_else(|| std::path::Path::new("."));
    let key_name = key_file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid --key filename"))?;
    let release_id = NodeIdentity::load_or_create(key_dir, key_name)?;

    let raw_in = std::fs::read_to_string(&input_file)?;
    let payload: ReleaseCatalogPayload = serde_json::from_str(&raw_in)?;
    let signed = sign_release_catalog(&release_id.secret_key, payload)?;

    if let Some(parent) = output_file.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&output_file, serde_json::to_string_pretty(&signed)?)?;
    println!(
        "{}",
        serde_json::json!({
            "signed": true,
            "publisher_pubkey": signed.payload.publisher_pubkey,
            "catalog_seq": signed.payload.catalog_seq,
            "output": output_file.to_string_lossy(),
        })
    );
    Ok(())
}

/// One-shot Seed-Gate / Archive.org HTTP `206` bootstrap subcommand (`UP-11`):
/// `nosignalmesh-node seed-bootstrap --manifest <url-or-path> [--seed-gate-url <url>] [--seed-token <tok>] [--state-dir <dir>] [--downloads-dir <dir>] [--trusted-key <64-hex>]`
async fn run_seed_bootstrap_cli(raw_args: &[String]) -> Result<()> {
    let mut manifest_arg: Option<String> = std::env::var("NOSIGNAL_BOOTSTRAP_MANIFEST")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut seed_gate_url: Option<String> = std::env::var("OPENMAPZIM_SEED_GATE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut seed_token: Option<String> = std::env::var("OPENMAPZIM_SEED_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut state_dir = std::env::var("OPENMAPZIM_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./mesh-state/iroh"));
    let mut downloads_dir = std::env::var("OPENMAPZIM_DOWNLOADS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./downloads"));
    let mut trusted_keys: Vec<String> = Vec::new();
    let mut allow_unpinned = false;

    let mut idx = 0usize;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--manifest" => {
                idx += 1;
                manifest_arg = Some(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--manifest requires a value"))?
                        .clone(),
                );
            }
            "--seed-gate-url" => {
                idx += 1;
                seed_gate_url = Some(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--seed-gate-url requires a value"))?
                        .clone(),
                );
            }
            "--seed-token" => {
                idx += 1;
                seed_token = Some(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--seed-token requires a value"))?
                        .clone(),
                );
            }
            "--state-dir" => {
                idx += 1;
                state_dir = PathBuf::from(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--state-dir requires a value"))?,
                );
            }
            "--downloads-dir" => {
                idx += 1;
                downloads_dir = PathBuf::from(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--downloads-dir requires a value"))?,
                );
            }
            "--trusted-key" => {
                idx += 1;
                trusted_keys.push(
                    raw_args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("--trusted-key requires a 64-hex key"))?
                        .clone(),
                );
            }
            "--allow-unpinned" => {
                allow_unpinned = true;
            }
            other => bail!("unknown seed-bootstrap option: {other}"),
        }
        idx += 1;
    }

    let manifest_src = manifest_arg.ok_or_else(|| {
        anyhow::anyhow!("usage: nosignalmesh-node seed-bootstrap --manifest <url-or-path> [--seed-gate-url <url>] [--seed-token <tok>] [--state-dir <dir>] [--downloads-dir <dir>]")
    })?;

    let raw_manifest = if manifest_src.starts_with("http://") || manifest_src.starts_with("https://")
    {
        openmapzim_iroh::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(30))
            .build()?
            .get(&manifest_src)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?
    } else {
        std::fs::read_to_string(&manifest_src)?
    };

    let catalog: SignedReleaseCatalog = serde_json::from_str(&raw_manifest)?;
    let trust = CatalogTrustPolicy {
        trusted_publisher_keys: trusted_keys,
        allow_unpinned_community_keys: allow_unpinned,
    };
    let outcome = verify_release_catalog(&catalog, &trust, None, chrono::Utc::now())
        .map_err(|e| anyhow::anyhow!("manifest verification failed ({}): {e}", e.code()))?;

    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&downloads_dir)?;
    let node_id = NodeIdentity::load_or_create_public(&state_dir)?;
    let blob_store = BlobStore::open(state_dir.join("blobs"))?;

    let mut completed = 0usize;
    let mut failed = 0usize;
    for pack in &catalog.payload.packs {
        let root_vec = hex::decode(pack.blake3_root.trim())?;
        let root: [u8; 32] = root_vec
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid blake3_root for {}", pack.filename))?;
        let mut target = HttpWaterfallTarget::new(&pack.filename);
        target.seed_gate_url = seed_gate_url.clone();
        target.seed_token = seed_token.clone();
        target.archive_org_url = pack.archive_url.clone();

        let coord = WaterfallCoordinator::new(
            blob_store.clone(),
            root,
            pack.size_bytes,
            WaterfallPolicy {
                network_mode: NetworkMode::InternetMesh,
                relay_mode: RelayModeConfig::Default,
                is_mobile: false,
            },
        );
        match coord
            .pull_http_tiers_async(&node_id.secret_key, &target)
            .await
        {
            Ok(rep) if rep.complete => {
                blob_store.materialize_to_path(&root, &downloads_dir.join(&pack.filename))?;
                completed += 1;
            }
            Ok(rep) => {
                eprintln!(
                    "seed-bootstrap incomplete for {}: {}/{} groups",
                    pack.filename,
                    rep.downloaded_groups + rep.pre_existing_verified_groups,
                    rep.total_groups
                );
                failed += 1;
            }
            Err(err) => {
                eprintln!("seed-bootstrap failed for {}: {err}", pack.filename);
                failed += 1;
            }
        }
    }

    println!(
        "{}",
        serde_json::json!({
            "bootstrap": true,
            "catalog_seq": outcome.catalog_seq,
            "trust_tier": outcome.trust_tier,
            "packs_completed": completed,
            "packs_failed": failed,
        })
    );
    if failed > 0 {
        bail!("seed-bootstrap finished with {failed} failed pack(s)");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_cli_args: Vec<String> = std::env::args().skip(1).collect();
    match check_early_cli_action(&raw_cli_args) {
        EarlyCliAction::PrintVersionJson => {
            println!("{}", version_json_string());
            return Ok(());
        }
        EarlyCliAction::PrintHelp => {
            print!("{}", cli_help_text());
            return Ok(());
        }
        EarlyCliAction::PrintVersion => {
            println!("nosignalmesh-node {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        EarlyCliAction::Continue => {}
    }
    if raw_cli_args.first().map(|s| s.as_str()) == Some("claim-sign") {
        return run_claim_sign_cli(&raw_cli_args[1..]);
    }
    if raw_cli_args.first().map(|s| s.as_str()) == Some("sign-catalog") {
        return run_sign_catalog_cli(&raw_cli_args[1..]);
    }
    if raw_cli_args.first().map(|s| s.as_str()) == Some("seed-bootstrap") {
        return run_seed_bootstrap_cli(&raw_cli_args[1..]).await;
    }
    if let Err(err) = validate_server_cli_args(&raw_cli_args) {
        eprintln!("error: {err}\nRun 'nosignalmesh-node --help' for usage.");
        std::process::exit(2);
    }

    tracing_subscriber::fmt().init();

    let env_listen_raw = std::env::var("OPENMAPZIM_IROH_LISTEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut explicit_listen = env_listen_raw.is_some();
    let mut listen: SocketAddr = env_listen_raw
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| "127.0.0.1:8094".parse().unwrap());
    let mut drop_listen: Option<SocketAddr> = std::env::var("NOSIGNAL_DROP_LISTEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse())
        .transpose()?;
    let mut quic_bind: Option<SocketAddr> = std::env::var("OPENMAPZIM_QUIC_BIND")
        .ok()
        .and_then(|s| s.parse().ok());
    let mut explicit_state_dir = std::env::var("NOSIGNAL_STATE_DIR")
        .or_else(|_| std::env::var("OPENMAPZIM_STATE_DIR"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut blobs_dir: Option<PathBuf> = std::env::var("OPENMAPZIM_BLOBS_DIR")
        .ok()
        .map(PathBuf::from);
    let mut downloads_dir: Option<PathBuf> = std::env::var("OPENMAPZIM_DOWNLOADS_DIR")
        .or_else(|_| std::env::var("NOSIGNAL_DOWNLOADS_DIR"))
        .or_else(|_| std::env::var("NOSIGNAL_ZIM_DIR"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut quickstart = is_env_truthy("NOSIGNAL_QUICKSTART");
    let mut no_open = is_env_truthy("NOSIGNAL_NO_OPEN");
    let mut bootstrap_url_override = std::env::var("NOSIGNAL_BOOTSTRAP_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut bootstrap_url_source = bootstrap_url_override.as_ref().map(|_| "env_override".to_string());
    let mut bootstrap_channel = std::env::var("NOSIGNAL_BOOTSTRAP_CHANNEL")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "prod" || s == "beta")
        .unwrap_or_else(|| "prod".to_string());
    let mut bootstrap_pubkeys: Vec<String> = std::env::var("NOSIGNAL_BOOTSTRAP_PUBKEY")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut storage_cap_gb: Option<f64> = std::env::var("NOSIGNAL_STORAGE_CAP_GB")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let mut explicit_max_storage_mib = std::env::var("OPENMAPZIM_MAX_STORAGE_MIB")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_some();
    let env_relay_raw = std::env::var("OPENMAPZIM_RELAY_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut explicit_relay_mode = env_relay_raw.is_some();
    let mut relay_mode = match env_relay_raw.as_deref() {
        Some("disabled") => RelayModeConfig::Disabled,
        Some("default") => RelayModeConfig::Default,
        _ => RelayModeConfig::Default,
    };
    let env_net_raw = std::env::var("OPENMAPZIM_NETWORK_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut explicit_network_mode = env_net_raw.is_some();
    let mut network_mode = match env_net_raw.as_deref() {
        Some("airgapped") => NetworkMode::Airgapped,
        Some("metered") => NetworkMode::Metered,
        Some("internet_mesh") => NetworkMode::InternetMesh,
        Some("lan_mdns") => NetworkMode::LanMdns,
        _ => NetworkMode::InternetMesh,
    };
    let mut custom_relay_url: Option<String> = std::env::var("OPENMAPZIM_CUSTOM_RELAY_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut custom_relay_token: Option<String> = std::env::var("OPENMAPZIM_CUSTOM_RELAY_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut custom_alpn: Option<String> = std::env::var("OPENMAPZIM_CUSTOM_ALPN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut strip_private_addrs = matches!(
        std::env::var("OPENMAPZIM_STRIP_PRIVATE_ADDRS")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let mut max_storage_mib: u64 = std::env::var("OPENMAPZIM_MAX_STORAGE_MIB")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut cache_dir: Option<PathBuf> = std::env::var("NOSIGNAL_CACHE_DIR")
        .or_else(|_| std::env::var("OPENMAPZIM_CACHE_DIR"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut site_name = std::env::var("NOSIGNAL_SITE_NAME")
        .or_else(|_| std::env::var("OPENMAPZIM_SITE_NAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local".to_string());
    let env_leaderboard_opt_in = matches!(
        std::env::var("NOSIGNAL_LEADERBOARD_OPT_IN")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let mut leaderboard_opt_in_override: Option<bool> = if env_leaderboard_opt_in {
        Some(true)
    } else {
        None
    };
    let mut auth_disabled = matches!(
        std::env::var("NOSIGNAL_AUTH_DISABLED")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let mut no_mdns = matches!(
        std::env::var("NOSIGNAL_NO_MDNS")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let mut exclude_cidrs: Vec<String> = std::env::var("NOSIGNAL_EXCLUDE_CIDRS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut auto_update_enabled = matches!(
        std::env::var("NOSIGNAL_AUTO_UPDATE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let admin_init_password = std::env::var("NOSIGNAL_ADMIN_INIT_PASSWORD")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let mut args = raw_cli_args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v.parse()?;
                    explicit_listen = true;
                }
            }
            "--drop-listen" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        drop_listen = Some(v.trim().parse()?);
                    }
                }
            }
            "--quic-bind" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        quic_bind = Some(v.parse()?);
                    }
                }
            }
            "--state-dir" => {
                if let Some(v) = args.next() {
                    explicit_state_dir = Some(PathBuf::from(v));
                }
            }
            "--blobs-dir" => {
                if let Some(v) = args.next() {
                    blobs_dir = Some(PathBuf::from(v));
                }
            }
            "--downloads-dir" | "--zim-dir" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        downloads_dir = Some(PathBuf::from(v));
                    }
                }
            }
            "--relay-mode" => {
                if let Some(v) = args.next() {
                    explicit_relay_mode = true;
                    relay_mode = match v.trim().to_ascii_lowercase().as_str() {
                        "default" => RelayModeConfig::Default,
                        _ => RelayModeConfig::Disabled,
                    };
                }
            }
            "--network-mode" => {
                if let Some(v) = args.next() {
                    explicit_network_mode = true;
                    network_mode = match v.trim().to_ascii_lowercase().as_str() {
                        "airgapped" => NetworkMode::Airgapped,
                        "metered" => NetworkMode::Metered,
                        "internet_mesh" => NetworkMode::InternetMesh,
                        _ => NetworkMode::LanMdns,
                    };
                }
            }
            "--custom-relay-url" => {
                custom_relay_url = args.next().filter(|s| !s.trim().is_empty());
            }
            "--custom-relay-token" => {
                custom_relay_token = args.next().filter(|s| !s.trim().is_empty());
            }
            "--custom-alpn" => {
                custom_alpn = args.next().filter(|s| !s.trim().is_empty());
            }
            "--strip-private-addrs" => {
                strip_private_addrs = true;
            }
            "--max-storage-mib" => {
                if let Some(v) = args.next() {
                    max_storage_mib = v.parse()?;
                    explicit_max_storage_mib = true;
                }
            }
            "--quickstart" => {
                quickstart = true;
            }
            "--no-open" => {
                no_open = true;
            }
            "--bootstrap-url" => {
                if let Some(v) = args.next() {
                    let clean = v.trim().to_string();
                    if !clean.is_empty() {
                        bootstrap_url_override = Some(clean);
                        bootstrap_url_source = Some("cli_override".to_string());
                    }
                }
            }
            "--bootstrap-channel" => {
                if let Some(v) = args.next() {
                    let clean = v.trim().to_ascii_lowercase();
                    if clean != "prod" && clean != "beta" {
                        bail!("--bootstrap-channel must be 'prod' or 'beta'");
                    }
                    bootstrap_channel = clean;
                }
            }
            "--bootstrap-pubkey" => {
                if let Some(v) = args.next() {
                    let clean = v.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        bootstrap_pubkeys.push(clean);
                    }
                }
            }
            "--storage-cap-gb" => {
                if let Some(v) = args.next() {
                    let cap: f64 = v.parse()?;
                    if !cap.is_finite() || cap < 0.0 {
                        bail!("--storage-cap-gb must be a finite number >= 0");
                    }
                    storage_cap_gb = Some(cap);
                }
            }
            "--cache-dir" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        cache_dir = Some(PathBuf::from(v));
                    }
                }
            }
            "--site-name" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        site_name = v;
                    }
                }
            }
            "--leaderboard-opt-in" => {
                leaderboard_opt_in_override = Some(true);
            }
            "--auth-disabled" => {
                auth_disabled = true;
            }
            "--no-mdns" => {
                no_mdns = true;
            }
            "--exclude-cidr" => {
                if let Some(v) = args.next() {
                    if !v.trim().is_empty() {
                        exclude_cidrs.push(v.trim().to_string());
                    }
                }
            }
            "--auto-update" => {
                auto_update_enabled = true;
            }
            _ => {}
        }
    }

    let state_dir = explicit_state_dir.unwrap_or_else(default_state_dir);
    let downloads_dir = downloads_dir.or_else(|| Some(state_dir.join("downloads")));
    if let Some(ref dl) = downloads_dir {
        let _ = std::fs::create_dir_all(dl);
    }
    if let Some(cap_gb) = storage_cap_gb {
        max_storage_mib = if cap_gb == 0.0 {
            0
        } else {
            (cap_gb * 1024.0).round() as u64
        };
    } else if quickstart && !explicit_max_storage_mib {
        max_storage_mib = (DEFAULT_STORAGE_CAP_GB * 1024.0).round() as u64;
    }
    let explicit_offline_lock = (explicit_relay_mode && relay_mode == RelayModeConfig::Disabled)
        || (explicit_network_mode && network_mode == NetworkMode::Airgapped);
    if explicit_network_mode && network_mode == NetworkMode::Airgapped && !explicit_relay_mode {
        relay_mode = RelayModeConfig::Disabled;
    }
    if quickstart && !explicit_offline_lock {
        network_mode = NetworkMode::InternetMesh;
        relay_mode = RelayModeConfig::Default;
    }
    let effective_pubkeys = if bootstrap_pubkeys.is_empty() {
        DEFAULT_BOOTSTRAP_PUBKEYS
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        bootstrap_pubkeys
    };
    let bootstrap_client = Arc::new(BootstrapClient::open(
        Some(state_dir.clone()),
        BootstrapConfig {
            channel: bootstrap_channel,
            url_override: bootstrap_url_override,
            url_override_source: bootstrap_url_source,
            trusted_pubkeys: effective_pubkeys,
            ..Default::default()
        },
    )?);

    let resolved_blobs_dir = blobs_dir.unwrap_or_else(|| state_dir.join("blobs"));
    let pub_id = NodeIdentity::load_or_create_public(&state_dir)?;
    let lb_ctx = LeaderboardContext::open_dir(&state_dir)?;
    let blob_store = BlobStore::open(&resolved_blobs_dir)?;
    let default_policy = PolicyConfig {
        relay_mode,
        network_mode,
        lan_mdns_exempt: network_mode != NetworkMode::InternetMesh,
        custom_relay_url: custom_relay_url.clone(),
        custom_alpn: custom_alpn.clone(),
        max_storage_mib,
        leaderboard_opt_in: leaderboard_opt_in_override.unwrap_or(false),
        ..Default::default()
    };
    let policy = PolicyEngine::open(&state_dir, default_policy)?;
    if let Some(opt_in) = leaderboard_opt_in_override {
        policy.set_leaderboard_opt_in(opt_in)?;
    }

    let cfg_now = policy.config();
    let active_relay_mode = if explicit_offline_lock {
        RelayModeConfig::Disabled
    } else if explicit_relay_mode {
        relay_mode
    } else {
        cfg_now.policy.relay_mode
    };
    let mesh_router = MeshRouter::spawn(
        pub_id.secret_key.clone(),
        blob_store,
        policy.clone(),
        RouterConfig {
            relay_mode: active_relay_mode,
            custom_relay_url: custom_relay_url.clone(),
            custom_relay_token: custom_relay_token.clone(),
            custom_alpn: custom_alpn.clone(),
            loopback_only: explicit_offline_lock
                || (active_relay_mode == RelayModeConfig::Disabled && !strip_private_addrs),
            quic_bind_addr: quic_bind,
            strip_private_addrs,
            clear_ip_transports: false,
            exclude_cidrs,
            site_name: site_name.clone(),
            leaderboard: Some(Arc::clone(&lb_ctx)),
        },
    )
    .await?;

    if active_relay_mode == RelayModeConfig::Default {
        let mr_warm = mesh_router.clone();
        let sn_warm = site_name.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(10), mr_warm.endpoint.online()).await {
                Ok(_) => tracing::info!(
                    "openmapzim-iroh ({}) online on relay; public_addr={:?}",
                    sn_warm,
                    mr_warm.public_addr()
                ),
                Err(_) => tracing::warn!(
                    "openmapzim-iroh ({}) relay warmup timed out; continuing",
                    sn_warm
                ),
            }
        });
    }

    let private_sync = PrivateSyncNode::spawn(
        &state_dir,
        Some(&pub_id.endpoint_id),
        PrivateSyncConfig {
            relay_mode: active_relay_mode,
            custom_relay_url,
            custom_relay_token,
            loopback_only: active_relay_mode == RelayModeConfig::Disabled && !strip_private_addrs,
            ..Default::default()
        },
    )
    .await?;

    let (auth_mgr, bootstrap_pw_opt) = AuthManager::open(
        &state_dir,
        !auth_disabled,
        admin_init_password.as_deref(),
        DEFAULT_PBKDF2_ITERATIONS,
    )?;
    if let Some(ref boot_pw) = bootstrap_pw_opt {
        tracing::warn!(
            "========================================================================"
        );
        tracing::warn!(
            "NoSignalMesh FIRST-BOOT ADMIN PASSWORD (username: admin): {boot_pw}"
        );
        tracing::warn!(
            "You MUST change this password on first login to /mesh/."
        );
        tracing::warn!(
            "This one-time password will NOT be printed again on future restarts."
        );
        tracing::warn!(
            "========================================================================"
        );
    }

    let mut state = SidecarState::with_dirs(
        mesh_router.clone(),
        private_sync.clone(),
        policy.clone(),
        downloads_dir.clone(),
        Some(state_dir.clone()),
        cache_dir,
    );
    state.auth = Arc::new(auth_mgr);
    state.offline_locked = explicit_offline_lock;
    state.bootstrap = bootstrap_client.clone();
    state
        .auto_update_enabled
        .store(auto_update_enabled, std::sync::atomic::Ordering::Relaxed);
    if let Some(cv) = state.bootstrap.client_versions() {
        if let Some(mesh_pol) = cv.mesh_node {
            state.seed_gate.set_client_version_policy(
                Some(mesh_pol.min_seed_gate),
                Some(mesh_pol.latest),
                mesh_pol.release_url,
            );
        }
    }
    if let Some((_endpoint, sync_interval_s)) = state.seed_gate.cf_analytics_sync_config() {
        let sg_sync = state.seed_gate.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(sync_interval_s.max(30)));
            loop {
                interval.tick().await;
                if let Err(err) = sg_sync.sync_cloudflare_analytics_once(chrono::Utc::now()).await {
                    tracing::debug!("Cloudflare R2 analytics reconciliation failed: {err}");
                }
            }
        });
    }
    {
        let bs_gc = state.mesh_router.blob_store.clone();
        let state_gc = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(24 * 3600));
            loop {
                interval.tick().await;
                let active_roots: std::collections::HashSet<[u8; 32]> = state_gc
                    .sync_jobs
                    .read()
                    .values()
                    .filter_map(|arc| {
                        let g = arc.read().ok()?;
                        if matches!(g.status.as_str(), "running" | "queued" | "downloading") {
                            let bytes = hex::decode(&g.blake3_root).ok()?;
                            bytes.try_into().ok()
                        } else {
                            None
                        }
                    })
                    .collect();
                let bs = bs_gc.clone();
                if let Ok(Ok((removed, freed))) = tokio::task::spawn_blocking(move || {
                    bs.gc_stale_partials(Duration::from_secs(7 * 24 * 3600), &active_roots)
                })
                .await
                {
                    if removed > 0 {
                        tracing::info!("GC removed {removed} stale partial blob(s), freed {freed} bytes");
                    }
                }
            }
        });
    }
    if auto_update_enabled {
        let state_upd = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Some(mesh_pol) = state_upd
                    .bootstrap
                    .client_versions()
                    .and_then(|cv| cv.mesh_node)
                {
                    let needs_update = openmapzim_iroh::bootstrap_client::compare_semver(
                        env!("CARGO_PKG_VERSION"),
                        &mesh_pol.latest,
                    ) == Some(std::cmp::Ordering::Less);
                    if needs_update {
                        if let Some(manifest_url) = mesh_pol.manifest_url.filter(|s| !s.trim().is_empty()) {
                            if let Ok(http) = openmapzim_iroh::bootstrap_client::build_tls_http_client(
                                Duration::from_secs(120),
                            ) {
                                if let Ok(resp) = http.get(&manifest_url).send().await {
                                    if let Ok(raw) = resp.text().await {
                                        if let Ok(manifest) = openmapzim_iroh::updater::verify_release_manifest(
                                            &raw,
                                            state_upd.bootstrap.trusted_pubkeys(),
                                            false,
                                        ) {
                                            if let Ok(exe_path) = std::env::current_exe() {
                                                let target = openmapzim_iroh::updater::current_target_triple();
                                                match openmapzim_iroh::updater::apply_verified_binary_update(
                                                    &manifest,
                                                    &target,
                                                    &exe_path,
                                                    &http,
                                                )
                                                .await
                                                {
                                                    Ok(res) => {
                                                        tracing::info!(
                                                            "Auto-update staged v{} ({}); restart required",
                                                            res.version,
                                                            res.artifact_key
                                                        );
                                                        let mut rt = state_upd.update_runtime.write();
                                                        rt.restart_required = true;
                                                        rt.last_applied_version = Some(res.version);
                                                        rt.last_error = None;
                                                    }
                                                    Err(e) => {
                                                        state_upd.update_runtime.write().last_error =
                                                            Some(e.to_string());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }
    {
        let cached = mesh_router.blob_store.cached_seeded_names();
        if !cached.is_empty() {
            let count: usize = cached.values().map(|v| v.len()).sum();
            *state.seeded_names.write() = cached;
            tracing::info!("Loaded {} cached archive mapping(s) from import_index.json", count);
        }
    }

    let flush_handle = policy.metrics_db().start_background_flusher(DEFAULT_FLUSH_INTERVAL);

    let leaderboard_url = std::env::var("NOSIGNAL_LEADERBOARD_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let lb_flusher_task = leaderboard_url.map(|endpoint_url| {
        let pol = policy.clone();
        let ctx = Arc::clone(&lb_ctx);
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(DEFAULT_RECEIPT_FLUSH_INTERVAL_S));
            interval.tick().await;
            loop {
                interval.tick().await;
                if !pol.is_leaderboard_active() {
                    continue;
                }
                let queue = ctx.queue_arc();
                if queue.pending_count() == 0 {
                    continue;
                }
                let id = ctx.identity_snapshot();
                if let Err(err) = queue.flush_to_endpoint(&pol, &id, &endpoint_url).await {
                    tracing::debug!("Periodic leaderboard receipt flush skipped/failed: {err}");
                }
            }
        })
    });

    let (drop_actual_listen, drop_task) = if let Some(drop_addr) = drop_listen {
        let drop_app = build_drop_only_router(state.clone());
        let drop_listener = bind_tcp_dual_stack(drop_addr).await?;
        let bound_drop = drop_listener.local_addr()?;
        tracing::info!("nosignalmesh-node ({site_name}) drop-only plane listening on http://{bound_drop}");
        (
            Some(bound_drop),
            Some(tokio::spawn(async move {
                let _ = axum::serve(drop_listener, drop_app)
                    .with_graceful_shutdown(shutdown_signal())
                    .await;
            })),
        )
    } else {
        (None, None)
    };

    let (listener, actual_listen) = bind_listen_with_fallback(listen, explicit_listen).await?;
    state.loopback_bound = actual_listen.ip().is_loopback();
    if state.loopback_bound {
        state.desktop_embed_token = std::env::var("NOSIGNAL_DESKTOP_EMBED_TOKEN")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| v.len() >= 32);
    }

    let bound_sockets = mesh_router.endpoint.bound_sockets();
    let bound_quic_port = bound_sockets
        .iter()
        .find(|s| s.is_ipv4())
        .or_else(|| bound_sockets.first())
        .map(|s| s.port())
        .or_else(|| quic_bind.map(|s| s.port()))
        .unwrap_or(0);
    state.quic_port = bound_quic_port;

    let mdns_broadcaster = if no_mdns {
        tracing::info!("mDNS-SD LAN broadcaster disabled via --no-mdns");
        None
    } else if let Some((advertise_port, explicit_bind_ip)) =
        resolve_mdns_advertise_target(no_mdns, actual_listen, drop_actual_listen)
    {
        let mdns_cfg = MdnsBroadcastConfig {
            enabled: true,
            endpoint_id: hex::encode(pub_id.endpoint_id.as_bytes()),
            site_name: site_name.clone(),
            http_port: advertise_port,
            quic_port: bound_quic_port,
            version: env!("CARGO_PKG_VERSION").to_string(),
            explicit_bind_ip,
        };
        match MdnsBroadcaster::start(mdns_cfg) {
            Ok(Some(handle)) => {
                state.mdns_enabled = true;
                state.mdns_services = handle.registered_fullnames().to_vec();
                Some(handle)
            }
            Ok(None) => None,
            Err(err) => {
                tracing::warn!("mDNS-SD LAN broadcaster failed to start (continuing without mDNS): {err:#}");
                None
            }
        }
    } else {
        tracing::info!(
            "mDNS-SD LAN broadcaster skipped (HTTP listener bound to loopback {actual_listen} and no LAN --drop-listen; bind 0.0.0.0:<port> or --drop-listen 0.0.0.0:8095 to advertise on LAN)"
        );
        None
    };

    let mdns_browser = if !no_mdns && network_mode != NetworkMode::Airgapped {
        match MdnsLanPeerBrowser::start(
            hex::encode(pub_id.endpoint_id.as_bytes()),
            state.lan_mdns_peers.clone(),
        ) {
            Ok(browser) => {
                tracing::info!("mDNS-SD LAN peer browser listening for _nosignalmesh._tcp.local.");
                Some(browser)
            }
            Err(err) => {
                tracing::warn!("mDNS-SD LAN peer browser failed to start (continuing): {err:#}");
                None
            }
        }
    } else {
        None
    };

    let bg_import_state = if downloads_dir.is_some() {
        Some(state.clone())
    } else {
        None
    };
    let app = build_sidecar_router(state.clone());
    tracing::info!("nosignalmesh-node ({site_name}) listening on http://{actual_listen}");
    if let Some(hint) = format_headless_lan_bind_hint(actual_listen, drop_actual_listen) {
        tracing::info!("{hint}");
    }

    if let Some(bg_state) = bg_import_state {
        let cat_state = bg_state.clone();
        tokio::task::spawn_blocking(move || {
            let count = warmup_public_catalog_cache(&cat_state);
            tracing::info!("Warmed public /api/catalog.json cache ({count} archive(s))");
        });
        tokio::task::spawn_blocking(move || match import_downloads_dir(&bg_state) {
            Ok(imported) => tracing::info!(
                "Background scan indexed {} archive(s) into 16 KiB BAO BlobStore",
                imported.len()
            ),
            Err(err) => tracing::warn!("Background downloads scan failed: {err}"),
        });
    }

    if should_auto_open_browser(
        no_open,
        actual_listen,
        std::env::consts::OS,
        std::env::var("CI").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
    ) {
        let ui_url = format_browser_url(actual_listen);
        spawn_browser_open(&ui_url);
    }

    let bs_startup = bootstrap_client.clone();
    let st_startup = state.clone();
    let qs_cap_gb = storage_cap_gb.unwrap_or(DEFAULT_STORAGE_CAP_GB);
    tokio::spawn(async move {
        if let Err(err) = bs_startup.refresh(None, None).await {
            tracing::warn!("Initial signed bootstrap refresh failed: {err}");
        }
        if quickstart {
            let (status, summary) = trigger_quickstart(
                st_startup,
                QuickstartRequest {
                    storage_cap_gb: qs_cap_gb,
                    selected_packs: None,
                    regions: None,
                    start_seeding: true,
                    ..Default::default()
                },
            )
            .await;
            tracing::info!("Startup --quickstart result ({status}): {summary}");
        }
    });

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    if let Some(browser) = mdns_browser {
        browser.shutdown();
    }

    if let Some(mdns) = mdns_broadcaster {
        mdns.shutdown();
    }

    if let Some(handle) = drop_task {
        handle.abort();
    }

    if let Some(handle) = lb_flusher_task {
        handle.abort();
    }

    tracing::info!("Shutting down nosignalmesh-node ({site_name}); flushing embedded metrics database");
    flush_handle.shutdown().await;
    let _ = mesh_router.shutdown().await;
    let _ = private_sync.shutdown().await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nb19_standalone_defaults_version_json_and_browser_skip() {
        let v: serde_json::Value = serde_json::from_str(&version_json_string()).unwrap();
        assert_eq!(v["binary"], "nosignalmesh-node");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["default_bootstrap_dns"], "_nosignalmesh.nosignalmaps.com");
        assert_eq!(v["default_storage_cap_gb"], 50);

        // OS-native default paths
        assert_eq!(
            resolve_default_state_dir_for_os("macos", Some("/Users/alice"), None, None, None),
            PathBuf::from("/Users/alice/Library/Application Support/NoSignalMesh")
        );
        assert_eq!(
            resolve_default_state_dir_for_os("linux", Some("/home/alice"), Some("/tmp/xdg"), None, None),
            PathBuf::from("/tmp/xdg/nosignalmesh")
        );
        assert_eq!(
            resolve_default_state_dir_for_os("linux", Some("/home/alice"), None, None, None),
            PathBuf::from("/home/alice/.local/share/nosignalmesh")
        );
        assert_eq!(
            resolve_default_state_dir_for_os(
                "windows",
                None,
                None,
                Some(r"C:\Users\Alice\AppData\Local"),
                None
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local").join("NoSignalMesh")
        );

        // Auto-open guards
        let loop_addr: SocketAddr = "127.0.0.1:8094".parse().unwrap();
        let lan_addr: SocketAddr = "0.0.0.0:8094".parse().unwrap();
        assert!(!should_auto_open_browser(true, loop_addr, "macos", None, None, None));
        assert!(!should_auto_open_browser(false, lan_addr, "macos", None, None, None));
        assert!(!should_auto_open_browser(false, loop_addr, "macos", Some("true"), None, None));
        assert!(!should_auto_open_browser(false, loop_addr, "linux", None, None, None));
        assert!(should_auto_open_browser(false, loop_addr, "linux", None, Some(":0"), None));
        assert!(should_auto_open_browser(false, loop_addr, "macos", None, None, None));
    }

    #[tokio::test]
    async fn nb19_loopback_port_fallback_vs_explicit_fail_fast() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_addr = holder.local_addr().unwrap();

        // Implicit/default mode falls back to another free loopback port.
        let (fb_listener, fb_addr) = bind_listen_with_fallback(busy_addr, false).await.unwrap();
        assert!(fb_addr.ip().is_loopback());
        assert_ne!(fb_addr.port(), busy_addr.port());
        drop(fb_listener);

        // Explicit --listen fails fast on busy port.
        assert!(bind_listen_with_fallback(busy_addr, true).await.is_err());
        drop(holder);
    }

    #[test]
    fn cli_help_version_zim_dir_unknown_flags_and_split_listener_mdns() {
        let to_vec = |items: &[&str]| -> Vec<String> { items.iter().map(|s| s.to_string()).collect() };

        assert_eq!(check_early_cli_action(&to_vec(&["--help"])), EarlyCliAction::PrintHelp);
        assert_eq!(check_early_cli_action(&to_vec(&["-h"])), EarlyCliAction::PrintHelp);
        assert_eq!(check_early_cli_action(&to_vec(&["--version"])), EarlyCliAction::PrintVersion);
        assert_eq!(check_early_cli_action(&to_vec(&["-V"])), EarlyCliAction::PrintVersion);
        assert_eq!(
            check_early_cli_action(&to_vec(&["--print-version-json"])),
            EarlyCliAction::PrintVersionJson
        );
        // Subcommands keep their own flags rather than triggering top-level help
        assert_eq!(
            check_early_cli_action(&to_vec(&["claim-sign", "--help"])),
            EarlyCliAction::Continue
        );
        let help = cli_help_text();
        assert!(help.contains("--zim-dir"));
        assert!(help.contains("--downloads-dir"));
        assert!(help.contains("--drop-listen"));

        // Valid flags (including --zim-dir alias) pass; unknown flags & missing values fail.
        assert!(validate_server_cli_args(&to_vec(&[
            "--zim-dir",
            "/tmp/zims",
            "--listen",
            "127.0.0.1:8094",
            "--drop-listen",
            "0.0.0.0:8095",
            "--no-open",
        ]))
        .is_ok());
        assert!(validate_server_cli_args(&to_vec(&["--unknown-flag"])).is_err());
        assert!(validate_server_cli_args(&to_vec(&["--zim-dir"])).is_err());

        // Split-listener mDNS resolution
        let loop_8094: SocketAddr = "127.0.0.1:8094".parse().unwrap();
        let lan_8094: SocketAddr = "0.0.0.0:8094".parse().unwrap();
        let drop_8095: SocketAddr = "0.0.0.0:8095".parse().unwrap();
        let drop_explicit: SocketAddr = "192.0.2.5:8095".parse().unwrap();

        assert_eq!(resolve_mdns_advertise_target(false, loop_8094, None), None);
        assert_eq!(resolve_mdns_advertise_target(false, lan_8094, None), Some((8094, None)));
        assert_eq!(
            resolve_mdns_advertise_target(false, loop_8094, Some(drop_8095)),
            Some((8095, None))
        );
        assert_eq!(
            resolve_mdns_advertise_target(false, loop_8094, Some(drop_explicit)),
            Some((8095, Some("192.0.2.5".parse().unwrap())))
        );
        assert_eq!(resolve_mdns_advertise_target(true, loop_8094, Some(drop_8095)), None);

        // Headless LAN bind startup hint
        let hint = format_headless_lan_bind_hint(loop_8094, None)
            .expect("loopback listener without --drop-listen should emit LAN bind hint");
        assert!(hint.contains("--listen 0.0.0.0:8094"));
        assert!(hint.contains("auth_required"));
        assert!(hint.contains("mDNS-SD"));
        assert_eq!(format_headless_lan_bind_hint(lan_8094, None), None);
        assert_eq!(format_headless_lan_bind_hint(loop_8094, Some(drop_8095)), None);
    }

    #[tokio::test]
    async fn dual_stack_http_bind_accepts_both_ipv4_and_ipv6_loopback() {
        let requested: SocketAddr = "[::]:0".parse().unwrap();
        let listener = match bind_tcp_dual_stack(requested).await {
            Ok(l) => l,
            Err(err) => {
                // Skip gracefully on IPv6-disabled kernels.
                eprintln!("skipping dual-stack HTTP test (no IPv6 support): {err}");
                return;
            }
        };
        let actual = listener.local_addr().unwrap();
        assert!(actual.is_ipv6());
        let port = actual.port();

        let accept_task = tokio::spawn(async move {
            let mut accepted_ips = Vec::new();
            for _ in 0..2 {
                let (_stream, peer) = listener.accept().await.unwrap();
                accepted_ips.push(peer.ip());
            }
            accepted_ips
        });

        let c_v6 = tokio::net::TcpStream::connect(format!("[::1]:{port}"))
            .await
            .expect("IPv6 loopback [::1] connect failed");
        let c_v4 = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("IPv4 loopback 127.0.0.1 connect to [::] dual-stack socket failed");
        drop(c_v6);
        drop(c_v4);

        let peers = accept_task.await.unwrap();
        assert_eq!(peers.len(), 2);
        assert!(peers.iter().all(|ip| openmapzim_iroh::policy::is_lan_or_local_ip(*ip)));
    }
}
