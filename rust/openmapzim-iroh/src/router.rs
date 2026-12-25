use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use iroh::{
    address_lookup::memory::MemoryLookup,
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
};
use iroh_blobs::{store::mem::MemStore, BlobsProtocol};
use iroh_gossip::net::Gossip;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use crate::leaderboard::{
    verify_receipt_frame, LeaderboardContext, NOSIGNAL_RECEIPT_ALPN, RECEIPT_FRAME_BYTES,
};
use crate::{
    blob_store::{BlobStore, MAX_BAO_ENCODED_RANGE_BYTES, MAX_BLOB_SIZE_BYTES, MAX_RANGE_LENGTH_BYTES},
    policy::{
        is_lan_or_local_ip, is_non_public_ip, BwprobeResult, PolicyEngine, PolicyError,
        PriorityTier, RelayModeConfig, BWPROBE_ALPN, BWPROBE_HARD_MAX_BYTES,
        BWPROBE_HARD_MAX_DURATION_S, NOSIGNAL_BWPROBE_ALPN,
    },
};

pub const BAO_RANGE_ALPN: &[u8] = b"/openmapzim/bao-range/1";
pub const NOSIGNAL_BAO_RANGE_ALPN: &[u8] = b"/nosignalmesh/bao-range/1";
/// Maximum concurrent inbound BAO range streams processed per node.
pub const MAX_CONCURRENT_BAO_STREAMS: usize = 64;
/// Hard per-read/header timeout on inbound `/openmapzim/bwprobe/1` streams (Slowloris defense).
pub const BWPROBE_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    pub relay_mode: RelayModeConfig,
    pub custom_relay_url: Option<String>,
    #[serde(default, skip_serializing)]
    pub custom_relay_token: Option<String>,
    pub custom_alpn: Option<String>,
    /// Bind exclusively to `127.0.0.1:0` with `MemoryLookup` (no DNS/pkarr calls).
    pub loopback_only: bool,
    #[serde(default)]
    pub quic_bind_addr: Option<SocketAddr>,
    #[serde(default)]
    pub strip_private_addrs: bool,
    #[serde(default)]
    pub clear_ip_transports: bool,
    #[serde(default)]
    pub exclude_cidrs: Vec<String>,
    #[serde(default)]
    pub site_name: String,
    #[cfg(feature = "server")]
    #[serde(skip)]
    pub leaderboard: Option<Arc<LeaderboardContext>>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: None,
            custom_relay_token: None,
            custom_alpn: None,
            loopback_only: true,
            quic_bind_addr: None,
            strip_private_addrs: false,
            clear_ip_transports: false,
            exclude_cidrs: Vec::new(),
            site_name: "local".to_string(),
            #[cfg(feature = "server")]
            leaderboard: None,
        }
    }
}

pub const MAX_PEER_ADVERTISED_IPS: usize = 16;

/// Parses IPv4/IPv6 CIDR notation (e.g. `172.200.0.0/16` or `fd00::/8`).
pub fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, prefix_str) = match trimmed.split_once('/') {
        Some((i, p)) => (i.trim(), p.trim()),
        None => {
            let ip: IpAddr = trimmed.parse().ok()?;
            let max_p = if ip.is_ipv4() { 32 } else { 128 };
            return Some((ip, max_p));
        }
    };
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    let max_p = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_p {
        return None;
    }
    Some((ip, prefix))
}

pub fn ip_matches_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 32 {
                return false;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V4(b)) => {
            let Some(mapped) = a.to_ipv4_mapped() else {
                return false;
            };
            ip_matches_cidr(IpAddr::V4(mapped), IpAddr::V4(b), prefix_len)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 128 {
                return false;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct MeshRouter {
    pub endpoint: Endpoint,
    pub router: Router,
    pub mem_lookup: MemoryLookup,
    pub mem_blobs: MemStore,
    pub blob_store: BlobStore,
    pub gossip: Gossip,
    pub policy: PolicyEngine,
    #[cfg(feature = "server")]
    pub leaderboard: Arc<LeaderboardContext>,
    pub custom_relay_url: Option<String>,
    #[allow(dead_code)]
    pub(crate) custom_relay_token: Option<String>,
    pub custom_alpn: Option<String>,
    pub strip_private_addrs: bool,
    pub exclude_cidrs: Vec<(IpAddr, u8)>,
    pub relay_mode: RelayModeConfig,
    pub loopback_only: bool,
    pub site_name: String,
    pub share_scope_acl: Arc<RwLock<Option<HashSet<[u8; 32]>>>>,
    conn_pool: Arc<tokio::sync::RwLock<std::collections::HashMap<(iroh::EndpointId, Vec<u8>), Connection>>>,
    signing_key: SigningKey,
}

/// Builds a [`RelayMap`] from a relay URL and optional bearer auth token.
pub(crate) fn build_custom_relay_map(url_str: &str, token: Option<&str>) -> Result<RelayMap> {
    let url = RelayUrl::from_str(url_str)
        .with_context(|| format!("invalid custom_relay_url: {url_str}"))?;
    let mut map = RelayMap::from(url);
    if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
        map = map.with_auth_token(tok.to_string());
    }
    Ok(map)
}

pub fn filter_endpoint_addr_with_excludes(
    addr: &EndpointAddr,
    strip_private: bool,
    exclude_cidrs: &[(IpAddr, u8)],
) -> EndpointAddr {
    let mut out = EndpointAddr::new(addr.id);
    let mut kept_ips = 0usize;
    for ta in &addr.addrs {
        match ta {
            TransportAddr::Ip(sock) => {
                if kept_ips >= MAX_PEER_ADVERTISED_IPS {
                    continue;
                }
                let ip = sock.ip();
                if strip_private && is_non_public_ip(ip) {
                    continue;
                }
                if exclude_cidrs
                    .iter()
                    .any(|(net, prefix)| ip_matches_cidr(ip, *net, *prefix))
                {
                    continue;
                }
                out = out.with_ip_addr(*sock);
                kept_ips += 1;
            }
            TransportAddr::Relay(url) => {
                out = out.with_relay_url(url.clone());
            }
            _ => {}
        }
    }
    out
}

pub fn filter_public_endpoint_addr(addr: &EndpointAddr, strip_private: bool) -> EndpointAddr {
    filter_endpoint_addr_with_excludes(addr, strip_private, &[])
}

pub fn strip_ip_addrs_only(addr: &EndpointAddr) -> EndpointAddr {
    let mut out = EndpointAddr::new(addr.id);
    for ta in &addr.addrs {
        if let TransportAddr::Relay(url) = ta {
            out = out.with_relay_url(url.clone());
        }
    }
    out
}

/// Returns `true` when `addr` advertises at least one relay URL and zero direct IP endpoints.
pub fn endpoint_addr_is_relay_only(addr: &EndpointAddr) -> bool {
    let mut has_relay = false;
    for ta in &addr.addrs {
        match ta {
            TransportAddr::Ip(_) => return false,
            TransportAddr::Relay(_) => has_relay = true,
            _ => {}
        }
    }
    has_relay
}

impl MeshRouter {
    pub async fn spawn(
        secret_key: SecretKey,
        blob_store: BlobStore,
        policy: PolicyEngine,
        cfg: RouterConfig,
    ) -> Result<Self> {
        let signing_key = SigningKey::from_bytes(&secret_key.to_bytes());
        let mem_lookup = MemoryLookup::new();

        let mut builder = if !cfg.loopback_only
            && cfg.relay_mode == RelayModeConfig::Default
            && cfg.custom_relay_url.is_none()
        {
            Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .address_lookup(mem_lookup.clone())
        } else {
            let relay_mode = match cfg.relay_mode {
                RelayModeConfig::Disabled => RelayMode::Disabled,
                RelayModeConfig::Default => {
                    if let Some(ref url_str) = cfg.custom_relay_url {
                        RelayMode::Custom(build_custom_relay_map(
                            url_str,
                            cfg.custom_relay_token.as_deref(),
                        )?)
                    } else {
                        RelayMode::Default
                    }
                }
            };
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .relay_mode(relay_mode)
                .address_lookup(mem_lookup.clone())
        };

        if cfg.loopback_only {
            builder = builder
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")?;
        } else if cfg.clear_ip_transports {
            builder = builder.clear_ip_transports();
        } else if let Some(bind_addr) = cfg.quic_bind_addr {
            builder = builder.bind_addr(bind_addr)?;
            match bind_addr {
                SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                    let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
                        std::net::Ipv6Addr::UNSPECIFIED,
                        v4.port(),
                        0,
                        0,
                    ));
                    builder = builder.bind_addr_with_opts(
                        v6,
                        iroh::endpoint::BindOpts::default().set_is_required(false),
                    )?;
                }
                SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                    let v4 = SocketAddr::V4(std::net::SocketAddrV4::new(
                        std::net::Ipv4Addr::UNSPECIFIED,
                        v6.port(),
                    ));
                    builder = builder.bind_addr_with_opts(
                        v4,
                        iroh::endpoint::BindOpts::default().set_is_required(false),
                    )?;
                }
                _ => {}
            }
        }

        let endpoint = builder.bind().await?;
        let mem_blobs = MemStore::new();
        let blobs_proto = BlobsProtocol::new(&mem_blobs, None);

        let gossip_builder = Gossip::builder();
        let gossip = gossip_builder.spawn(endpoint.clone());

        let share_scope_acl: Arc<RwLock<Option<HashSet<[u8; 32]>>>> =
            Arc::new(RwLock::new(None));
        let bao_handler = BaoRangeHandler {
            blob_store: blob_store.clone(),
            policy: policy.clone(),
            share_scope_acl: share_scope_acl.clone(),
            stream_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BAO_STREAMS)),
        };
        let bwprobe_handler = BwProbeHandler {
            policy: policy.clone(),
        };
        #[cfg(feature = "server")]
        let leaderboard_ctx = cfg
            .leaderboard
            .unwrap_or_else(LeaderboardContext::in_memory);
        #[cfg(feature = "server")]
        let receipt_handler = ReceiptHandler {
            policy: policy.clone(),
            leaderboard: leaderboard_ctx.clone(),
        };

        let custom_range_alpn = cfg
            .custom_alpn
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());

        let mut builder = Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, blobs_proto.clone())
            .accept(iroh_gossip::ALPN, gossip.clone())
            .accept(BWPROBE_ALPN, bwprobe_handler.clone())
            .accept(NOSIGNAL_BWPROBE_ALPN, bwprobe_handler);
        #[cfg(feature = "server")]
        {
            builder = builder.accept(NOSIGNAL_RECEIPT_ALPN, receipt_handler);
        }

        builder = if let Some(custom) = custom_range_alpn {
            builder.accept(custom, bao_handler)
        } else {
            builder
                .accept(BAO_RANGE_ALPN, bao_handler.clone())
                .accept(NOSIGNAL_BAO_RANGE_ALPN, bao_handler)
        };

        let router = builder.spawn();

        let exclude_cidrs: Vec<(IpAddr, u8)> = cfg
            .exclude_cidrs
            .iter()
            .filter_map(|s| parse_cidr(s))
            .collect();

        Ok(Self {
            endpoint,
            router,
            mem_lookup,
            mem_blobs,
            blob_store,
            gossip,
            policy,
            #[cfg(feature = "server")]
            leaderboard: leaderboard_ctx,
            custom_relay_url: cfg.custom_relay_url,
            custom_relay_token: cfg.custom_relay_token,
            custom_alpn: cfg.custom_alpn,
            strip_private_addrs: cfg.strip_private_addrs,
            exclude_cidrs,
            relay_mode: cfg.relay_mode,
            loopback_only: cfg.loopback_only,
            site_name: if cfg.site_name.trim().is_empty() {
                "local".to_string()
            } else {
                cfg.site_name
            },
            share_scope_acl,
            conn_pool: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
            signing_key,
        })
    }

    pub async fn get_or_connect_range(&self, peer: EndpointAddr) -> Result<Connection> {
        let primary_alpn = self.range_alpn();
        let has_custom = self
            .custom_alpn
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some();
        {
            let pool = self.conn_pool.read().await;
            if let Some(conn) = pool.get(&(peer.id, primary_alpn.clone())) {
                if conn.close_reason().is_none() {
                    return Ok(conn.clone());
                }
            }
            if !has_custom {
                if let Some(conn) = pool.get(&(peer.id, BAO_RANGE_ALPN.to_vec())) {
                    if conn.close_reason().is_none() {
                        return Ok(conn.clone());
                    }
                }
            }
        }

        self.register_peer(peer.clone());
        let filtered_peer =
            filter_endpoint_addr_with_excludes(&peer, self.strip_private_addrs, &self.exclude_cidrs);
        let (used_alpn, conn) = match self.endpoint.connect(filtered_peer.clone(), &primary_alpn).await {
            Ok(c) => (primary_alpn.clone(), c),
            Err(primary_err) if !has_custom => match self.endpoint.connect(filtered_peer, BAO_RANGE_ALPN).await {
                Ok(c) => (BAO_RANGE_ALPN.to_vec(), c),
                Err(_) => return Err(primary_err.into()),
            },
            Err(err) => return Err(err.into()),
        };

        let mut pool = self.conn_pool.write().await;
        pool.retain(|_, c| c.close_reason().is_none());
        pool.insert((peer.id, used_alpn), conn.clone());
        Ok(conn)
    }

    pub async fn invalidate_peer_connection(&self, peer_id: iroh::EndpointId) {
        let mut pool = self.conn_pool.write().await;
        pool.retain(|(id, _), _| *id != peer_id);
    }

    pub fn pooled_connection_count(&self) -> usize {
        self.conn_pool
            .try_read()
            .map(|p| p.values().filter(|c| c.close_reason().is_none()).count())
            .unwrap_or(0)
    }

    /// Returns `Some(true)` if we already hold a live pooled connection to `peer_id`
    /// whose currently selected path is `iroh_relay`, `Some(false)` if direct, or `None` if uncached.
    pub async fn cached_peer_is_relayed(&self, peer_id: iroh::EndpointId) -> Option<bool> {
        let guard = self.conn_pool.read().await;
        let conn = guard.get(&(peer_id, self.range_alpn()))?;
        if conn.close_reason().is_some() {
            return None;
        }
        let (_ip, _rtt, path_kind, _label) = extract_path_telemetry(conn);
        Some(path_kind == "iroh_relay")
    }

    pub fn set_share_scope_allowlist(&self, roots: Option<HashSet<[u8; 32]>>) {
        *self.share_scope_acl.write() = roots;
    }

    pub fn share_scope_allowlist(&self) -> Option<HashSet<[u8; 32]>> {
        self.share_scope_acl.read().clone()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub fn public_addr(&self) -> EndpointAddr {
        filter_endpoint_addr_with_excludes(
            &self.endpoint.addr(),
            self.strip_private_addrs,
            &self.exclude_cidrs,
        )
    }

    pub fn register_peer(&self, addr: EndpointAddr) {
        let filtered = filter_endpoint_addr_with_excludes(
            &addr,
            self.strip_private_addrs,
            &self.exclude_cidrs,
        );
        self.mem_lookup.add_endpoint_info(filtered);
    }

    pub fn sign_payload(&self, bytes: &[u8]) -> String {
        let sig = self.signing_key.sign(bytes);
        hex::encode(sig.to_bytes())
    }

    pub fn range_alpn(&self) -> Vec<u8> {
        if let Some(ref alpn) = self.custom_alpn {
            let trimmed = alpn.trim();
            if !trimmed.is_empty() {
                return trimmed.as_bytes().to_vec();
            }
        }
        NOSIGNAL_BAO_RANGE_ALPN.to_vec()
    }

    /// Imports bytes into both the 3-file BAO `BlobStore` and the `iroh-blobs` `MemStore`.
    pub async fn import_blob(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        let (root, _meta) = self.blob_store.import_bytes(bytes)?;
        self.mem_blobs
            .blobs()
            .add_bytes(bytes.to_vec())
            .await
            .map_err(|e| anyhow::anyhow!("mem_blobs add_bytes: {e}"))?;
        Ok(root)
    }

    /// Fetches a BAO-verified byte range from a remote peer over QUIC (`/openmapzim/bao-range/1` or `custom_alpn`)
    /// and verifies + writes it to local 3-file `BlobStore`.
    pub async fn fetch_verified_bao_range(
        &self,
        peer: EndpointAddr,
        root: &[u8; 32],
        offset: u64,
        len: u64,
        priority: u8,
    ) -> Result<(u64, usize)> {
        let (sz, groups, _path, _rtt) = self
            .fetch_verified_bao_range_detailed(peer, root, offset, len, priority)
            .await?;
        Ok((sz, groups))
    }

    pub async fn fetch_verified_bao_range_detailed(
        &self,
        peer: EndpointAddr,
        root: &[u8; 32],
        offset: u64,
        len: u64,
        priority: u8,
    ) -> Result<(u64, usize, String, Option<f64>)> {
        self.fetch_verified_bao_range_detailed_with_progress(peer, root, offset, len, priority, None)
            .await
    }

    /// Fetches a BAO-verified byte range from `peer`, optionally ticking `progress_heartbeat`
    /// (milliseconds since `t_start`) on response header arrival and every 16 KiB stream chunk
    /// so slow-but-active `iroh_relay` streams never trip the swarm stall watchdog.
    pub async fn fetch_verified_bao_range_detailed_with_progress(
        &self,
        peer: EndpointAddr,
        root: &[u8; 32],
        offset: u64,
        len: u64,
        priority: u8,
        progress_heartbeat: Option<(std::time::Instant, Arc<std::sync::atomic::AtomicU64>)>,
    ) -> Result<(u64, usize, String, Option<f64>)> {
        if len == 0 || len as usize > MAX_RANGE_LENGTH_BYTES {
            bail!("invalid range length {len} (max {MAX_RANGE_LENGTH_BYTES})");
        }
        let peer_id = peer.id;
        let conn = self.get_or_connect_range(peer.clone()).await?;
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(pair) => pair,
            Err(_) => {
                self.invalidate_peer_connection(peer_id).await;
                let fresh = self.get_or_connect_range(peer).await?;
                fresh
                    .open_bi()
                    .await
                    .map_err(|e| anyhow::anyhow!("open_bi: {e}"))?
            }
        };

        let mut req = Vec::with_capacity(49);
        req.extend_from_slice(root);
        req.extend_from_slice(&offset.to_le_bytes());
        req.extend_from_slice(&len.to_le_bytes());
        req.push(priority);
        send.write_all(&req).await?;
        send.finish()?;

        let mut hdr = [0u8; 17];
        recv.read_exact(&mut hdr).await?;
        if let Some((t0, ref hb)) = progress_heartbeat {
            hb.store(
                t0.elapsed().as_millis() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        let status = hdr[0];
        let total_size = u64::from_le_bytes(hdr[1..9].try_into().unwrap());
        let payload_len_u64 = u64::from_le_bytes(hdr[9..17].try_into().unwrap());

        if status == 2 {
            bail!("remote returned 429 QUOTA_EXHAUSTED");
        }
        if status == 3 {
            bail!("remote returned 503 SCHEDULE_PAUSED");
        }
        if status != 0 {
            let err_len = payload_len_u64.min(4096) as usize;
            let mut err_buf = vec![0u8; err_len];
            let _ = recv.read_exact(&mut err_buf).await;
            bail!(
                "remote range error (status {status}): {}",
                String::from_utf8_lossy(&err_buf)
            );
        }

        if total_size > MAX_BLOB_SIZE_BYTES {
            bail!(
                "remote total_size {total_size} exceeds hard maximum {MAX_BLOB_SIZE_BYTES} bytes"
            );
        }
        if let Ok(existing_bf) = self.blob_store.load_bitfield(root) {
            if existing_bf.size_bytes != total_size {
                bail!(
                    "remote total_size mismatch: expected {} bytes, peer sent {total_size}",
                    existing_bf.size_bytes
                );
            }
        }
        if payload_len_u64 > MAX_BAO_ENCODED_RANGE_BYTES as u64 {
            bail!(
                "remote payload_len {payload_len_u64} exceeds hard maximum {MAX_BAO_ENCODED_RANGE_BYTES} bytes"
            );
        }
        let payload_len = payload_len_u64 as usize;

        let (peer_ip, rtt_ms, path_kind, remote_label) = extract_path_telemetry(&conn);
        let peer_id_str = conn.remote_id().to_string();
        if let Err(e) = self.policy.check_transfer_pre_flight(
            peer_ip,
            &path_kind,
            false,
            payload_len as u64,
        ) {
            match e {
                PolicyError::QuotaExhausted { detail } => {
                    bail!("local 429 QUOTA_EXHAUSTED: {detail}");
                }
                PolicyError::SchedulePaused { reason } => {
                    bail!("local 503 SCHEDULE_PAUSED: {reason}");
                }
                other => return Err(other.into()),
            }
        }

        let tier = PriorityTier::from_u8(priority);
        let mut encoded = vec![0u8; payload_len];
        let mut read_off = 0usize;
        while read_off < payload_len {
            let chunk_len = (payload_len - read_off).min(16_384);
            match self.policy.acquire_pace_delay_with_priority(
                &peer_id_str,
                peer_ip,
                &path_kind,
                false,
                chunk_len,
                chrono::Utc::now(),
                tier,
            ) {
                Ok(delay) if !delay.is_zero() => {
                    tokio::time::sleep(delay).await;
                }
                Ok(_) => {}
                Err(PolicyError::SchedulePaused { reason }) => {
                    bail!("local 503 SCHEDULE_PAUSED: {reason}");
                }
                Err(e) => return Err(e.into()),
            }
            recv.read_exact(&mut encoded[read_off..read_off + chunk_len])
                .await?;
            read_off += chunk_len;
            if let Some((t0, ref hb)) = progress_heartbeat {
                hb.store(
                    t0.elapsed().as_millis() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
        }

        if let Err(e) = self.policy.check_and_record_transfer_with_addr(
            &peer_id_str,
            peer_ip,
            Some(&remote_label),
            &path_kind,
            false,
            encoded.len() as u64,
            rtt_ms,
        ) {
            match e {
                PolicyError::QuotaExhausted { detail } => {
                    bail!("local 429 QUOTA_EXHAUSTED: {detail}");
                }
                PolicyError::SchedulePaused { reason } => {
                    bail!("local 503 SCHEDULE_PAUSED: {reason}");
                }
                other => return Err(other.into()),
            }
        }

        let bs = self.blob_store.clone();
        let root_copy = *root;
        let groups = tokio::task::spawn_blocking(move || {
            bs.decode_and_verify_bao_range(&root_copy, total_size, offset, len, &encoded)
        })
        .await
        .map_err(|e| anyhow::anyhow!("verify join error: {e}"))??;
        Ok((total_size, groups, path_kind, rtt_ms))
    }

    pub async fn shutdown(self) -> Result<()> {
        self.router
            .shutdown()
            .await
            .map_err(|e| anyhow::anyhow!("router shutdown: {e}"))
    }

    /// Queries a peer's `/nosignalmesh/receipt/1` attestation (returns `active = false` and
    /// `seeder_lid = None` if the peer has not opted in or is in a restricted mode).
    #[cfg(feature = "server")]
    pub async fn query_peer_leaderboard_attestation(
        &self,
        peer: EndpointAddr,
    ) -> Result<PeerLeaderboardAttestation> {
        self.register_peer(peer.clone());
        let filtered_peer = filter_public_endpoint_addr(&peer, self.strip_private_addrs);
        let conn = self
            .endpoint
            .connect(filtered_peer, NOSIGNAL_RECEIPT_ALPN)
            .await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| anyhow::anyhow!("open_bi: {e}"))?;
        send.write_all(&[RECEIPT_OP_ATTESTATION]).await?;
        send.finish()?;

        let (_status, raw) = read_receipt_wire_response(&mut recv).await?;
        let parsed: PeerLeaderboardAttestation = serde_json::from_slice(&raw)?;
        Ok(parsed)
    }

    /// Sends a downloader-signed `140 B` `NSR1` receipt to a peer over `/nosignalmesh/receipt/1`.
    ///
    /// Suppressed when the local node's `policy.is_leaderboard_active()` is `false`.
    #[cfg(feature = "server")]
    pub async fn submit_receipt_to_peer(
        &self,
        peer: EndpointAddr,
        frame: [u8; RECEIPT_FRAME_BYTES],
    ) -> Result<PeerReceiptAck> {
        if !self.policy.is_leaderboard_active() {
            bail!("leaderboard_inactive: local node is not active for leaderboard telemetry");
        }
        let local_id = self.leaderboard.identity_snapshot();
        verify_receipt_frame(&frame, &local_id.pubkey_bytes)?;

        self.register_peer(peer.clone());
        let filtered_peer = filter_public_endpoint_addr(&peer, self.strip_private_addrs);
        let conn = self
            .endpoint
            .connect(filtered_peer, NOSIGNAL_RECEIPT_ALPN)
            .await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| anyhow::anyhow!("open_bi: {e}"))?;

        let mut req = Vec::with_capacity(1 + 32 + RECEIPT_FRAME_BYTES);
        req.push(RECEIPT_OP_SUBMIT);
        req.extend_from_slice(&local_id.pubkey_bytes);
        req.extend_from_slice(&frame);
        send.write_all(&req).await?;
        send.finish()?;

        let (_status, raw) = read_receipt_wire_response(&mut recv).await?;
        let parsed: PeerReceiptAck = serde_json::from_slice(&raw)?;
        Ok(parsed)
    }
}

#[cfg(feature = "server")]
const RECEIPT_OP_ATTESTATION: u8 = 0x01;
#[cfg(feature = "server")]
const RECEIPT_OP_SUBMIT: u8 = 0x02;

#[cfg(feature = "server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerLeaderboardAttestation {
    pub active: bool,
    #[serde(default)]
    pub seeder_lid: Option<String>,
    #[serde(default)]
    pub leaderboard_pubkey: Option<String>,
    #[serde(default)]
    pub callsign: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(feature = "server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerReceiptAck {
    pub accepted: bool,
    #[serde(default)]
    pub seeder_lid: Option<String>,
    #[serde(default)]
    pub pending_receipts: Option<usize>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[cfg(feature = "server")]
async fn write_receipt_wire_response(
    send: &mut iroh::endpoint::SendStream,
    status: u8,
    val: &impl Serialize,
) {
    if let Ok(json) = serde_json::to_vec(val) {
        let mut frame = Vec::with_capacity(5 + json.len());
        frame.push(status);
        frame.extend_from_slice(&(json.len() as u32).to_le_bytes());
        frame.extend_from_slice(&json);
        let _ = send.write_all(&frame).await;
    }
    let _ = send.finish();
}

#[cfg(feature = "server")]
async fn read_receipt_wire_response(recv: &mut iroh::endpoint::RecvStream) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    recv.read_exact(&mut hdr).await?;
    let status = hdr[0];
    let len = (u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize).min(64 * 1024);
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok((status, buf))
}

#[cfg(feature = "server")]
#[derive(Debug, Clone)]
struct ReceiptHandler {
    policy: PolicyEngine,
    leaderboard: Arc<LeaderboardContext>,
}

#[cfg(feature = "server")]
impl ProtocolHandler for ReceiptHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        loop {
            let (mut send, mut recv) = match connection.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };

            let policy = self.policy.clone();
            let leaderboard = self.leaderboard.clone();
            tokio::spawn(async move {
                let mut op = [0u8; 1];
                if recv.read_exact(&mut op).await.is_err() {
                    return;
                }

                if !policy.is_leaderboard_active() {
                    match op[0] {
                        RECEIPT_OP_ATTESTATION => {
                            write_receipt_wire_response(
                                &mut send,
                                0x00,
                                &PeerLeaderboardAttestation {
                                    active: false,
                                    seeder_lid: None,
                                    leaderboard_pubkey: None,
                                    callsign: None,
                                    error: Some("leaderboard_inactive".to_string()),
                                },
                            )
                            .await;
                        }
                        _ => {
                            write_receipt_wire_response(
                                &mut send,
                                0x00,
                                &PeerReceiptAck {
                                    accepted: false,
                                    seeder_lid: None,
                                    pending_receipts: None,
                                    reason: Some("leaderboard_inactive".to_string()),
                                },
                            )
                            .await;
                        }
                    }
                    return;
                }

                let id = leaderboard.identity_snapshot();
                match op[0] {
                    RECEIPT_OP_ATTESTATION => {
                        write_receipt_wire_response(
                            &mut send,
                            0x01,
                            &PeerLeaderboardAttestation {
                                active: true,
                                seeder_lid: Some(id.lid_hex),
                                leaderboard_pubkey: Some(id.pubkey_hex),
                                callsign: Some(id.callsign),
                                error: None,
                            },
                        )
                        .await;
                    }
                    RECEIPT_OP_SUBMIT => {
                        let mut payload = [0u8; 32 + RECEIPT_FRAME_BYTES];
                        if recv.read_exact(&mut payload).await.is_err() {
                            write_receipt_wire_response(
                                &mut send,
                                0x02,
                                &PeerReceiptAck {
                                    accepted: false,
                                    seeder_lid: None,
                                    pending_receipts: None,
                                    reason: Some("invalid_frame_payload".to_string()),
                                },
                            )
                            .await;
                            return;
                        }
                        let mut dl_pub = [0u8; 32];
                        dl_pub.copy_from_slice(&payload[0..32]);
                        let mut frame = [0u8; RECEIPT_FRAME_BYTES];
                        frame.copy_from_slice(&payload[32..32 + RECEIPT_FRAME_BYTES]);

                        let queue = leaderboard.queue_arc();
                        match queue.enqueue_verified_receipt(
                            &dl_pub,
                            &frame,
                            None,
                            Some(&id.lid_bytes),
                        ) {
                            Ok(_) => {
                                write_receipt_wire_response(
                                    &mut send,
                                    0x01,
                                    &PeerReceiptAck {
                                        accepted: true,
                                        seeder_lid: Some(id.lid_hex),
                                        pending_receipts: Some(queue.pending_count()),
                                        reason: None,
                                    },
                                )
                                .await;
                            }
                            Err(err) => {
                                write_receipt_wire_response(
                                    &mut send,
                                    0x02,
                                    &PeerReceiptAck {
                                        accepted: false,
                                        seeder_lid: None,
                                        pending_receipts: None,
                                        reason: Some(err.to_string()),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    _ => {
                        write_receipt_wire_response(
                            &mut send,
                            0x02,
                            &PeerReceiptAck {
                                accepted: false,
                                seeder_lid: None,
                                pending_receipts: None,
                                reason: Some("unknown_op".to_string()),
                            },
                        )
                        .await;
                    }
                }
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct BaoRangeHandler {
    blob_store: BlobStore,
    policy: PolicyEngine,
    share_scope_acl: Arc<RwLock<Option<HashSet<[u8; 32]>>>>,
    stream_semaphore: Arc<tokio::sync::Semaphore>,
}

impl ProtocolHandler for BaoRangeHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer_id = connection.remote_id().to_string();

        loop {
            let stream = connection.accept_bi().await;
            let (mut send, mut recv) = match stream {
                Ok(pair) => pair,
                Err(_) => break,
            };

            let permit = match tokio::time::timeout(
                Duration::from_secs(10),
                self.stream_semaphore.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                _ => {
                    let _ = write_error_frame(&mut send, 2, b"server busy: too many concurrent range streams").await;
                    continue;
                }
            };

            let store = self.blob_store.clone();
            let policy = self.policy.clone();
            let share_scope_acl = self.share_scope_acl.clone();
            let peer_id_cloned = peer_id.clone();
            let conn_cloned = connection.clone();

            tokio::spawn(async move {
                let _sem_permit = permit;
                let mut req = [0u8; 49];
                if tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut req))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_none()
                {
                    return;
                }
                let mut root = [0u8; 32];
                root.copy_from_slice(&req[0..32]);
                let offset = u64::from_le_bytes(req[32..40].try_into().unwrap());
                let len = u64::from_le_bytes(req[40..48].try_into().unwrap());
                let priority = PriorityTier::from_u8(req[48]);
                let _prio_guard = policy.enter_priority_stream(priority).await;

                let denied = share_scope_acl
                    .read()
                    .as_ref()
                    .map(|allowlist| !allowlist.contains(&root))
                    .unwrap_or(false);
                if denied {
                    let _ = write_error_frame(&mut send, 4, b"manifest_only ACL denied").await;
                    return;
                }

                if len == 0 || len as usize > MAX_RANGE_LENGTH_BYTES {
                    let msg = b"invalid range length";
                    let _ = write_error_frame(&mut send, 1, msg).await;
                    return;
                }

                // Enforce quota & schedule pre-flight BEFORE doing blocking disk I/O + BAO encoding.
                let (peer_ip, rtt_ms, path_kind, remote_label) = extract_path_telemetry(&conn_cloned);
                let transport = if policy.config().policy.relay_mode == RelayModeConfig::Disabled {
                    if path_kind == "lan_mdns" || peer_ip.map(is_lan_or_local_ip).unwrap_or(false) {
                        "lan_mdns"
                    } else {
                        path_kind.as_str()
                    }
                } else {
                    path_kind.as_str()
                };

                if let Err(e) = policy.check_transfer_pre_flight(peer_ip, transport, true, len) {
                    let status = match e.http_status() {
                        429 => 2,
                        503 => 3,
                        _ => 1,
                    };
                    let _ = write_error_frame(&mut send, status, e.to_string().as_bytes()).await;
                    return;
                }

                let store_bg = store.clone();
                let encode_res = tokio::task::spawn_blocking(move || {
                    let meta = store_bg.meta(&root)?;
                    let encoded = store_bg.encode_bao_range(&root, offset, len)?;
                    Ok::<_, anyhow::Error>((meta, encoded))
                })
                .await;
                let (meta, encoded) = match encode_res {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(e)) => {
                        let _ = write_error_frame(&mut send, 1, e.to_string().as_bytes()).await;
                        return;
                    }
                    Err(e) => {
                        let _ = write_error_frame(&mut send, 1, e.to_string().as_bytes()).await;
                        return;
                    }
                };

                if let Err(e) = policy.check_and_record_transfer_with_addr(
                    &peer_id_cloned,
                    peer_ip,
                    Some(&remote_label),
                    transport,
                    true,
                    encoded.len() as u64,
                    rtt_ms,
                ) {
                    let status = match e.http_status() {
                        429 => 2,
                        503 => 3,
                        _ => 1,
                    };
                    let _ = write_error_frame(&mut send, status, e.to_string().as_bytes()).await;
                    return;
                }

                let mut hdr = Vec::with_capacity(17);
                hdr.push(0u8);
                hdr.extend_from_slice(&meta.size_bytes.to_le_bytes());
                hdr.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
                if send.write_all(&hdr).await.is_err() {
                    return;
                }
                // Stream in 16 KiB chunks, enforcing P0/P1/P2 preemption + token-bucket + schedule pacing on the wire.
                for chunk in encoded.chunks(16_384) {
                    policy.wait_if_preempted(priority).await;
                    match policy.acquire_pace_delay_with_priority(
                        &peer_id_cloned,
                        peer_ip,
                        transport,
                        true,
                        chunk.len(),
                        chrono::Utc::now(),
                        priority,
                    ) {
                        Ok(delay) if !delay.is_zero() => {
                            tokio::time::sleep(delay).await;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            // Schedule transitioned to paused mid-stream: abort write cleanly.
                            return;
                        }
                    }
                    if send.write_all(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = send.finish();
            });
        }
        Ok(())
    }
}

async fn write_error_frame(
    send: &mut iroh::endpoint::SendStream,
    status: u8,
    msg: &[u8],
) -> Result<()> {
    let mut hdr = Vec::with_capacity(17 + msg.len());
    hdr.push(status);
    hdr.extend_from_slice(&0u64.to_le_bytes());
    hdr.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    hdr.extend_from_slice(msg);
    send.write_all(&hdr).await?;
    send.finish()?;
    Ok(())
}

#[derive(Debug, Clone)]
struct BwProbeHandler {
    policy: PolicyEngine,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BwProbeWireResponse {
    pub status: u16,
    pub code: String,
    pub result: Option<BwprobeResult>,
}

impl ProtocolHandler for BwProbeHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let mut req_buf = [0u8; 16];
        match tokio::time::timeout(BWPROBE_READ_TIMEOUT, recv.read_exact(&mut req_buf)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(AcceptError::from_err(e)),
            Err(_) => {
                return Err(AcceptError::from_err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "bwprobe header read timed out",
                )));
            }
        }
        let requested_dur = f64::from_le_bytes(req_buf[0..8].try_into().unwrap());
        let requested_bytes = u64::from_le_bytes(req_buf[8..16].try_into().unwrap());

        match self.policy.authorize_bwprobe(
            if requested_dur > 0.0 { Some(requested_dur) } else { None },
            if requested_bytes > 0 { Some(requested_bytes) } else { None },
        ) {
            Err(e) => {
                let resp = BwProbeWireResponse {
                    status: 409,
                    code: e.code().to_string(),
                    result: None,
                };
                let json = serde_json::to_vec(&resp).map_err(AcceptError::from_err)?;
                let mut frame = Vec::with_capacity(5 + json.len());
                frame.push(0u8);
                frame.extend_from_slice(&(json.len() as u32).to_le_bytes());
                frame.extend_from_slice(&json);
                send.write_all(&frame).await.map_err(AcceptError::from_err)?;
                send.finish().map_err(AcceptError::from_err)?;
            }
            Ok((dur, bytes_limit)) => {
                let clamped_dur = dur.min(BWPROBE_HARD_MAX_DURATION_S);
                let clamped_bytes = bytes_limit.min(BWPROBE_HARD_MAX_BYTES);
                let mut ack = [0u8; 17];
                ack[0] = 1u8;
                ack[1..9].copy_from_slice(&clamped_dur.to_le_bytes());
                ack[9..17].copy_from_slice(&clamped_bytes.to_le_bytes());
                send.write_all(&ack).await.map_err(AcceptError::from_err)?;

                // Measure real bidirectional wire bytes:
                // 1) Read client->server upload burst with strict Slowloris deadline
                let t_up = Instant::now();
                let up_deadline = t_up
                    + Duration::from_secs_f64((clamped_dur * 0.75).max(1.0))
                        .min(BWPROBE_READ_TIMEOUT);
                let mut up_bytes: u64 = 0;
                let mut scratch = vec![0u8; 64 * 1024];
                while let Some(rem) = up_deadline.checked_duration_since(Instant::now()) {
                    match tokio::time::timeout(rem, recv.read(&mut scratch)).await {
                        Ok(Ok(Some(n))) => {
                            up_bytes += n as u64;
                            if up_bytes >= clamped_bytes {
                                break;
                            }
                        }
                        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
                    }
                }
                let up_elapsed = t_up.elapsed().max(Duration::from_millis(1));
                let up_us = up_elapsed.as_micros() as u64;

                // 2) Stream server->client download burst (bounded by clamped_bytes & remaining deadline)
                let down_target = clamped_bytes;
                let mut hdr2 = [0u8; 24];
                hdr2[0..8].copy_from_slice(&up_bytes.to_le_bytes());
                hdr2[8..16].copy_from_slice(&up_us.to_le_bytes());
                hdr2[16..24].copy_from_slice(&down_target.to_le_bytes());
                send.write_all(&hdr2).await.map_err(AcceptError::from_err)?;

                let t_down = Instant::now();
                let half_budget = Duration::from_secs_f64((clamped_dur * 0.5).max(0.15));
                let payload_chunk = vec![0x5Au8; 32 * 1024];
                let mut sent_down: u64 = 0;
                while sent_down < down_target {
                    let rem = (down_target - sent_down) as usize;
                    let n = rem.min(payload_chunk.len());
                    if send.write_all(&payload_chunk[..n]).await.is_err() {
                        break;
                    }
                    sent_down += n as u64;
                    if t_down.elapsed() >= half_budget && sent_down >= 64 * 1024 {
                        break;
                    }
                }
                send.finish().map_err(AcceptError::from_err)?;

                let (_, rtt_ms, path_kind, _) = extract_path_telemetry(&connection);
                let total_dur = (up_elapsed + t_down.elapsed()).as_secs_f64().min(clamped_dur);
                let result = BwprobeResult {
                    duration_s: total_dur,
                    bytes_transferred: (up_bytes + sent_down).min(BWPROBE_HARD_MAX_BYTES * 2),
                    upload_kib_s: (up_bytes as f64 / 1024.0) / up_elapsed.as_secs_f64().max(0.001),
                    download_kib_s: (sent_down as f64 / 1024.0)
                        / t_down.elapsed().as_secs_f64().max(0.001),
                    executed_at: chrono::Utc::now().to_rfc3339(),
                    rtt_ms,
                    path_kind: Some(path_kind),
                };
                let _ = self.policy.record_bwprobe(result);
            }
        }
        connection.closed().await;
        Ok(())
    }
}

/// Calls `/openmapzim/bwprobe/1` over QUIC against a peer endpoint with real bidirectional wire streaming.
pub async fn run_bwprobe_quic(
    endpoint: &Endpoint,
    peer: EndpointAddr,
    duration_s: f64,
    bytes: u64,
) -> Result<BwProbeWireResponse> {
    let conn = endpoint.connect(peer, BWPROBE_ALPN).await?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("open_bi: {e}"))?;
    let mut req = [0u8; 16];
    req[0..8].copy_from_slice(&duration_s.to_le_bytes());
    req[8..16].copy_from_slice(&bytes.to_le_bytes());
    send.write_all(&req).await?;

    let mut flag = [0u8; 1];
    recv.read_exact(&mut flag).await?;
    if flag[0] == 0 {
        let _ = send.finish();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await?;
        let json_len = (u32::from_le_bytes(len_buf) as usize).min(64 * 1024);
        let mut raw = vec![0u8; json_len];
        recv.read_exact(&mut raw).await?;
        let resp: BwProbeWireResponse = serde_json::from_slice(&raw)?;
        return Ok(resp);
    }

    let mut ack_rest = [0u8; 16];
    recv.read_exact(&mut ack_rest).await?;
    let clamped_dur = f64::from_le_bytes(ack_rest[0..8].try_into().unwrap()).min(BWPROBE_HARD_MAX_DURATION_S);
    let clamped_bytes = u64::from_le_bytes(ack_rest[8..16].try_into().unwrap()).min(BWPROBE_HARD_MAX_BYTES);

    // 1. Stream upload burst (client -> server) bounded by half duration & clamped_bytes.
    let half_budget = Duration::from_secs_f64((clamped_dur * 0.5).max(0.15));
    let up_chunk = vec![0xA5u8; 32 * 1024];
    let t_up = Instant::now();
    let mut sent_up: u64 = 0;
    while sent_up < clamped_bytes {
        let n = ((clamped_bytes - sent_up) as usize).min(up_chunk.len());
        if send.write_all(&up_chunk[..n]).await.is_err() {
            break;
        }
        sent_up += n as u64;
        if t_up.elapsed() >= half_budget && sent_up >= 64 * 1024 {
            break;
        }
    }
    send.finish()?;

    // 2. Read server upload measurement + server->client download burst.
    let mut hdr2 = [0u8; 24];
    recv.read_exact(&mut hdr2).await?;
    let srv_up_bytes = u64::from_le_bytes(hdr2[0..8].try_into().unwrap());
    let srv_up_us = u64::from_le_bytes(hdr2[8..16].try_into().unwrap()).max(1000);
    let _down_target = u64::from_le_bytes(hdr2[16..24].try_into().unwrap());

    let t_down = Instant::now();
    let mut recv_down: u64 = 0;
    let mut scratch = vec![0u8; 64 * 1024];
    loop {
        match recv.read(&mut scratch).await {
            Ok(Some(n)) => recv_down += n as u64,
            Ok(None) | Err(_) => break,
        }
    }
    let down_elapsed = t_down.elapsed().max(Duration::from_millis(1));
    let (_, rtt_ms, path_kind, _) = extract_path_telemetry(&conn);
    let total_dur = ((srv_up_us as f64 / 1_000_000.0) + down_elapsed.as_secs_f64()).min(clamped_dur);
    let bytes_measured = srv_up_bytes.max(recv_down).min(clamped_bytes);

    Ok(BwProbeWireResponse {
        status: 200,
        code: "OK".to_string(),
        result: Some(BwprobeResult {
            duration_s: (total_dur * 1000.0).round() / 1000.0,
            bytes_transferred: bytes_measured,
            upload_kib_s: ((srv_up_bytes as f64 / 1024.0) / (srv_up_us as f64 / 1_000_000.0) * 100.0).round()
                / 100.0,
            download_kib_s: ((recv_down as f64 / 1024.0) / down_elapsed.as_secs_f64() * 100.0).round()
                / 100.0,
            executed_at: chrono::Utc::now().to_rfc3339(),
            rtt_ms,
            path_kind: Some(path_kind),
        }),
    })
}

pub fn classify_ip_path_kind(ip: IpAddr, rtt_ms: Option<f64>, lan_max_rtt_ms: f64) -> String {
    if is_lan_or_local_ip(ip) && rtt_ms.map(|r| r <= lan_max_rtt_ms).unwrap_or(true) {
        "lan_mdns".to_string()
    } else {
        "quic_direct".to_string()
    }
}

pub fn extract_path_telemetry_with_lan_rtt(
    conn: &Connection,
    lan_max_rtt_ms: f64,
) -> (Option<IpAddr>, Option<f64>, String, String) {
    let mut fallback: Option<(Option<IpAddr>, Option<f64>, String, String)> = None;
    for p in conn.paths().into_iter() {
        let rtt_dur = p.rtt();
        let rtt_ms = if rtt_dur.as_secs_f64() > 0.0 {
            Some(((rtt_dur.as_secs_f64() * 1000.0) * 100.0).round() / 100.0)
        } else {
            None
        };
        let entry = match p.remote_addr() {
            TransportAddr::Ip(sock) => {
                let kind = classify_ip_path_kind(sock.ip(), rtt_ms, lan_max_rtt_ms);
                (Some(sock.ip()), rtt_ms, kind, sock.to_string())
            }
            TransportAddr::Relay(url) => (None, rtt_ms, "iroh_relay".to_string(), url.to_string()),
            _ => (None, rtt_ms, "iroh_relay".to_string(), "relay".to_string()),
        };
        if p.is_selected() {
            return entry;
        }
        if fallback.is_none() {
            fallback = Some(entry);
        }
    }
    fallback.unwrap_or((None, None, "iroh_relay".to_string(), "relay".to_string()))
}

pub fn extract_path_telemetry(conn: &Connection) -> (Option<IpAddr>, Option<f64>, String, String) {
    extract_path_telemetry_with_lan_rtt(conn, 15.0)
}

pub fn new_arc_policy(policy: PolicyEngine) -> Arc<PolicyEngine> {
    Arc::new(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        policy::{NetworkMode, PolicyConfig, PolicyUpdate},
        ticket::NodeIdentity,
    };
    use tempfile::TempDir;

    #[tokio::test]
    async fn bwprobe_alpn_returns_409_in_disabled_mode() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();

        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();

        let store_a = BlobStore::open(dir_a.path().join("blobs")).unwrap();
        let store_b = BlobStore::open(dir_b.path().join("blobs")).unwrap();

        let policy_a = PolicyEngine::open(dir_a.path(), PolicyConfig::default()).unwrap();
        let policy_b = PolicyEngine::open(dir_b.path(), PolicyConfig::default()).unwrap();

        let router_a = MeshRouter::spawn(id_a.secret_key, store_a, policy_a, RouterConfig::default())
            .await
            .unwrap();
        let router_b = MeshRouter::spawn(id_b.secret_key, store_b, policy_b, RouterConfig::default())
            .await
            .unwrap();

        router_b.register_peer(router_a.addr());
        let resp = run_bwprobe_quic(&router_b.endpoint, router_a.addr(), 1.0, 65536)
            .await
            .unwrap();
        assert_eq!(resp.status, 409);
        assert_eq!(resp.code, "BWPROBE_FORBIDDEN_IN_MODE");

        // Now unlock in InternetMesh + Default (still loopback_only transport for offline test).
        router_a
            .policy
            .update_policy(PolicyUpdate {
                relay_mode: Some(RelayModeConfig::Default),
                network_mode: Some(NetworkMode::InternetMesh),
                lan_mdns_exempt: None,
                bwprobe_enabled: Some(true),
                bwprobe_max_duration_s: Some(2.0),
                bwprobe_max_bytes: Some(1_048_576),
                custom_relay_url: None,
                custom_alpn: None,
                max_storage_mib: None,
            })
            .unwrap();

        let ok_resp = run_bwprobe_quic(&router_b.endpoint, router_a.addr(), 10.0, 50_000_000)
            .await
            .unwrap();
        assert_eq!(ok_resp.status, 200);
        let res = ok_resp.result.unwrap();
        assert!(res.duration_s <= 2.0);
        assert!(res.bytes_transferred <= 1_048_576);

        router_a.shutdown().await.unwrap();
        router_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn custom_alpn_and_iroh_blobs_protocol_loopback_transfer() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();

        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();

        let cfg = RouterConfig {
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: Some("https://relay.example.local:3340".to_string()),
            custom_alpn: Some("/openmapzim/custom-blobs/1".to_string()),
            loopback_only: true,
            ..Default::default()
        };

        let router_a = MeshRouter::spawn(
            id_a.secret_key,
            BlobStore::open(dir_a.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_a.path(), PolicyConfig::default()).unwrap(),
            cfg.clone(),
        )
        .await
        .unwrap();
        let router_b = MeshRouter::spawn(
            id_b.secret_key,
            BlobStore::open(dir_b.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_b.path(), PolicyConfig::default()).unwrap(),
            cfg,
        )
        .await
        .unwrap();

        let data = vec![0x5Au8; 64 * 1024];
        let root = router_a.import_blob(&data).await.unwrap();

        // 1. Custom ALPN BAO range transfer
        let (sz, groups) = router_b
            .fetch_verified_bao_range(router_a.addr(), &root, 0, 32 * 1024, 1)
            .await
            .unwrap();
        assert_eq!(sz, data.len() as u64);
        assert_eq!(groups, 2);

        // 2. Standard iroh-blobs ALPN transfer over the same multiplexed Router
        let conn = router_b
            .endpoint
            .connect(router_a.addr(), iroh_blobs::ALPN)
            .await
            .unwrap();
        let got = iroh_blobs::get::request::get_blob(
            conn,
            iroh_blobs::Hash::from_bytes(root),
        )
        .bytes()
        .await
        .unwrap();
        assert_eq!(got.as_ref(), data.as_slice());

        router_a.shutdown().await.unwrap();
        router_b.shutdown().await.unwrap();
    }

    #[test]
    fn strip_private_addrs_keeps_public_and_relay_only() {
        let id = SecretKey::generate().public();
        let relay: RelayUrl = "https://usw1-1.relay.n0.iroh-canary.iroh.link/".parse().unwrap();
        let ea = EndpointAddr::new(id)
            .with_relay_url(relay.clone())
            .with_ip_addr("10.0.0.5:11204".parse().unwrap())
            .with_ip_addr("100.64.0.65:11204".parse().unwrap())
            .with_ip_addr("192.168.1.20:11204".parse().unwrap())
            .with_ip_addr("127.0.0.1:11204".parse().unwrap())
            .with_ip_addr("198.51.100.204:11204".parse().unwrap());

        let filtered = filter_public_endpoint_addr(&ea, true);
        let addrs: Vec<String> = filtered.addrs.iter().map(|a| format!("{a:?}")).collect();
        assert!(addrs.iter().any(|s| s.contains("198.51.100.204:11204")));
        assert!(filtered.addrs.iter().any(|a| matches!(a, TransportAddr::Relay(_))));
        assert!(!addrs.iter().any(|s| s.contains("10.0.0.5")));
        assert!(!addrs.iter().any(|s| s.contains("100.64.0.65")));
        assert!(!addrs.iter().any(|s| s.contains("192.168.1.20")));
        assert!(!addrs.iter().any(|s| s.contains("127.0.0.1")));

        let relay_only = strip_ip_addrs_only(&ea);
        assert!(relay_only.addrs.iter().all(|a| matches!(a, TransportAddr::Relay(_))));
        assert_eq!(relay_only.addrs.len(), 1);
    }

    #[test]
    fn strip_private_addrs_keeps_global_ipv6_and_strips_ula_link_local_loopback() {
        let id = SecretKey::generate().public();
        let ea = EndpointAddr::new(id)
            .with_ip_addr("198.51.100.11:11204".parse().unwrap())
            .with_ip_addr("10.0.0.11:11204".parse().unwrap())
            .with_ip_addr("[2001:db8::11]:11204".parse().unwrap())
            .with_ip_addr("[fd42::1]:11204".parse().unwrap())
            .with_ip_addr("[fe80::1]:11204".parse().unwrap())
            .with_ip_addr("[::1]:11204".parse().unwrap())
            .with_ip_addr("[::ffff:127.0.0.1]:11204".parse().unwrap())
            .with_ip_addr("[::ffff:10.0.0.1]:11204".parse().unwrap())
            .with_ip_addr("[::ffff:192.168.1.5]:11204".parse().unwrap());

        let filtered = filter_public_endpoint_addr(&ea, true);
        let addrs: Vec<String> = filtered.addrs.iter().map(|a| format!("{a:?}")).collect();
        assert!(addrs.iter().any(|s| s.contains("198.51.100.11:11204")));
        assert!(addrs.iter().any(|s| s.contains("[2001:db8::11]:11204")));
        assert!(!addrs.iter().any(|s| s.contains("10.0.0.11")));
        assert!(!addrs.iter().any(|s| s.contains("fd42::1")));
        assert!(!addrs.iter().any(|s| s.contains("fe80::1")));
        assert!(!addrs.iter().any(|s| s.contains("[::1]:11204")));
        assert!(!addrs.iter().any(|s| s.contains("127.0.0.1")));
        assert!(!addrs.iter().any(|s| s.contains("10.0.0.1")));
        assert!(!addrs.iter().any(|s| s.contains("192.168.1.5")));
    }

    #[test]
    fn ip_matches_cidr_unwraps_ipv4_mapped_ipv6() {
        let (net_lo, p_lo) = parse_cidr("127.0.0.0/8").unwrap();
        let (net_10, p_10) = parse_cidr("10.0.0.0/8").unwrap();
        let (net_192, p_192) = parse_cidr("192.168.1.0/24").unwrap();
        assert!(ip_matches_cidr("::ffff:127.0.0.1".parse().unwrap(), net_lo, p_lo));
        assert!(ip_matches_cidr("::ffff:10.0.0.1".parse().unwrap(), net_10, p_10));
        assert!(ip_matches_cidr("::ffff:192.168.1.5".parse().unwrap(), net_192, p_192));
        assert!(!ip_matches_cidr("::ffff:8.8.8.8".parse().unwrap(), net_10, p_10));
        assert!(!ip_matches_cidr("2001:db8::1".parse().unwrap(), net_10, p_10));
    }

    #[tokio::test]
    async fn dual_stack_best_effort_quic_bind_spawns_cleanly() {
        let dir = TempDir::new().unwrap();
        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();
        let policy = PolicyEngine::open(dir.path(), PolicyConfig::default()).unwrap();
        let r = MeshRouter::spawn(
            id.secret_key,
            store,
            policy,
            RouterConfig {
                loopback_only: false,
                relay_mode: RelayModeConfig::Disabled,
                quic_bind_addr: Some("0.0.0.0:0".parse().unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        r.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn token_bucket_pacing_throttles_and_paused_schedule_returns_503() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();

        let policy_a = PolicyEngine::open(
            dir_a.path(),
            PolicyConfig {
                relay_mode: RelayModeConfig::Disabled,
                network_mode: NetworkMode::InternetMesh,
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        let policy_b = PolicyEngine::open(dir_b.path(), PolicyConfig::default()).unwrap();

        // Throttle server A to 128 KiB/s global upload cap.
        policy_a
            .update_rate_limits(crate::policy::RateLimitsUpdate {
                global_upload_kib_s: Some(128),
                global_download_kib_s: None,
                per_peer_upload_kib_s: Some(128),
                per_peer_download_kib_s: None,
                ledbat_enabled: Some(false),
                target_rtt_ms: None,
                backoff_factor: None,
            })
            .unwrap();

        let router_a = MeshRouter::spawn(
            id_a.secret_key,
            BlobStore::open(dir_a.path().join("blobs")).unwrap(),
            policy_a.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let router_b = MeshRouter::spawn(
            id_b.secret_key,
            BlobStore::open(dir_b.path().join("blobs")).unwrap(),
            policy_b,
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 192 KiB payload (~12 x 16 KiB chunks): bucket starts with 128 KiB burst, remaining 64 KiB takes ~0.5s!
        let data = vec![0x33u8; 192 * 1024];
        let root = router_a.import_blob(&data).await.unwrap();
        let t0 = Instant::now();
        let (sz, _) = router_b
            .fetch_verified_bao_range(router_a.addr(), &root, 0, data.len() as u64, 1)
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(sz, data.len() as u64);
        assert!(
            elapsed >= Duration::from_millis(350),
            "expected real pacing delay >= 350ms, got {:?}",
            elapsed
        );

        // Now enable a Paused schedule covering all 24h UTC on every day -> must return 503 SCHEDULE_PAUSED.
        policy_a
            .update_schedules(crate::policy::SchedulesConfig {
                enabled: true,
                timezone: "UTC".to_string(),
                windows: vec![crate::policy::ScheduleWindow {
                    id: "allday-pause".into(),
                    label: "Paused Test".into(),
                    mode: crate::policy::ScheduleMode::Paused,
                    start_hhmm: "00:00".into(),
                    end_hhmm: "23:59".into(),
                    days: vec!["mon".into(), "tue".into(), "wed".into(), "thu".into(), "fri".into(), "sat".into(), "sun".into()],
                    upload_kib_s: 0,
                    download_kib_s: 0,
                    require_unmetered_ac: false,
                }],
            })
            .unwrap();

        let err = router_b
            .fetch_verified_bao_range(router_a.addr(), &root, 0, 16 * 1024, 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("503 SCHEDULE_PAUSED"), "got: {err}");

        router_a.shutdown().await.unwrap();
        router_b.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn lan_mdns_exempt_bypasses_wan_cap_while_non_exempt_is_throttled() {
        let dir_a = TempDir::new().unwrap();
        let dir_exempt = TempDir::new().unwrap();
        let dir_wan = TempDir::new().unwrap();

        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_exempt = NodeIdentity::load_or_create_public(dir_exempt.path()).unwrap();
        let id_wan = NodeIdentity::load_or_create_public(dir_wan.path()).unwrap();

        let pol_exempt = PolicyEngine::open(
            dir_exempt.path(),
            PolicyConfig {
                relay_mode: RelayModeConfig::Disabled,
                network_mode: NetworkMode::LanMdns,
                lan_mdns_exempt: true,
                ..Default::default()
            },
        )
        .unwrap();
        pol_exempt
            .update_rate_limits(crate::policy::RateLimitsUpdate {
                global_upload_kib_s: None,
                global_download_kib_s: Some(128),
                per_peer_upload_kib_s: None,
                per_peer_download_kib_s: Some(128),
                ledbat_enabled: Some(false),
                target_rtt_ms: None,
                backoff_factor: None,
            })
            .unwrap();

        let pol_wan = PolicyEngine::open(
            dir_wan.path(),
            PolicyConfig {
                relay_mode: RelayModeConfig::Disabled,
                network_mode: NetworkMode::InternetMesh,
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        pol_wan
            .update_rate_limits(crate::policy::RateLimitsUpdate {
                global_upload_kib_s: None,
                global_download_kib_s: Some(128),
                per_peer_upload_kib_s: None,
                per_peer_download_kib_s: Some(128),
                ledbat_enabled: Some(false),
                target_rtt_ms: None,
                backoff_factor: None,
            })
            .unwrap();

        let r_a = MeshRouter::spawn(
            id_a.secret_key,
            BlobStore::open(dir_a.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_a.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_exempt = MeshRouter::spawn(
            id_exempt.secret_key,
            BlobStore::open(dir_exempt.path().join("blobs")).unwrap(),
            pol_exempt.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_wan = MeshRouter::spawn(
            id_wan.secret_key,
            BlobStore::open(dir_wan.path().join("blobs")).unwrap(),
            pol_wan.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let data = vec![0x42u8; 256 * 1024];
        let root = r_a.import_blob(&data).await.unwrap();

        // Exempt LAN/loopback client completes immediately without 128 KiB/s throttle and records wan_exempt_lan_bytes > 0.
        let t_lan = Instant::now();
        let (sz_lan, _) = r_exempt
            .fetch_verified_bao_range(r_a.addr(), &root, 0, data.len() as u64, 1)
            .await
            .unwrap();
        let lan_elapsed = t_lan.elapsed();
        assert_eq!(sz_lan, data.len() as u64);
        assert!(pol_exempt.runtime_state().wan_exempt_lan_bytes >= data.len() as u64);
        assert!(lan_elapsed < Duration::from_millis(1200), "LAN exempt should bypass cap, took {:?}", lan_elapsed);

        // Non-exempt client on same 128 KiB/s download cap is paced (~1.0s for 256 KiB after 128 KiB burst).
        let t_wan = Instant::now();
        let (sz_wan, _) = r_wan
            .fetch_verified_bao_range(r_a.addr(), &root, 0, data.len() as u64, 1)
            .await
            .unwrap();
        let wan_elapsed = t_wan.elapsed();
        assert_eq!(sz_wan, data.len() as u64);
        assert_eq!(pol_wan.runtime_state().wan_exempt_lan_bytes, 0);
        assert!(wan_elapsed >= Duration::from_millis(750), "non-exempt client should be throttled, took {:?}", wan_elapsed);

        r_a.shutdown().await.unwrap();
        r_exempt.shutdown().await.unwrap();
        r_wan.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn priority_p0_and_p1_preempt_p2_under_throttled_contention() {
        let dir_srv = TempDir::new().unwrap();
        let dir_cli = TempDir::new().unwrap();
        let id_srv = NodeIdentity::load_or_create_public(dir_srv.path()).unwrap();
        let id_cli = NodeIdentity::load_or_create_public(dir_cli.path()).unwrap();

        let pol_srv = PolicyEngine::open(
            dir_srv.path(),
            PolicyConfig {
                relay_mode: RelayModeConfig::Disabled,
                network_mode: NetworkMode::InternetMesh,
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        pol_srv
            .update_rate_limits(crate::policy::RateLimitsUpdate {
                global_upload_kib_s: Some(64),
                global_download_kib_s: None,
                per_peer_upload_kib_s: Some(64),
                per_peer_download_kib_s: None,
                ledbat_enabled: Some(false),
                target_rtt_ms: None,
                backoff_factor: None,
            })
            .unwrap();

        let r_srv = MeshRouter::spawn(
            id_srv.secret_key,
            BlobStore::open(dir_srv.path().join("blobs")).unwrap(),
            pol_srv.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_cli = MeshRouter::spawn(
            id_cli.secret_key,
            BlobStore::open(dir_cli.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_cli.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 256 KiB payload: at 64 KiB/s (64 KiB initial burst + 192 KiB paced = ~3.0s) for P2.
        let p2_data = vec![0x11u8; 256 * 1024];
        let p2_root = r_srv.import_blob(&p2_data).await.unwrap();
        let p1_data = vec![0x22u8; 32 * 1024];
        let p1_root = r_srv.import_blob(&p1_data).await.unwrap();
        let p0_data = vec![0x33u8; 16 * 1024];
        let p0_root = r_srv.import_blob(&p0_data).await.unwrap();

        let srv_addr = r_srv.addr();
        let cli_p2 = r_cli.clone();
        let p2_handle = tokio::spawn(async move {
            let t = Instant::now();
            cli_p2
                .fetch_verified_bao_range(srv_addr, &p2_root, 0, p2_data.len() as u64, 2)
                .await
                .unwrap();
            t.elapsed()
        });

        // Wait briefly so P2 is mid-stream in the throttled loop.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let t_p1 = Instant::now();
        r_cli
            .fetch_verified_bao_range(r_srv.addr(), &p1_root, 0, p1_data.len() as u64, 1)
            .await
            .unwrap();
        let p1_elapsed = t_p1.elapsed();

        let t_p0 = Instant::now();
        r_cli
            .fetch_verified_bao_range(r_srv.addr(), &p0_root, 0, p0_data.len() as u64, 0)
            .await
            .unwrap();
        let p0_elapsed = t_p0.elapsed();

        let p2_elapsed = p2_handle.await.unwrap();
        assert!(p0_elapsed < p2_elapsed, "P0 ({:?}) must finish well before P2 ({:?})", p0_elapsed, p2_elapsed);
        assert!(p1_elapsed < p2_elapsed, "P1 ({:?}) must finish well before P2 ({:?})", p1_elapsed, p2_elapsed);
        let pstats = pol_srv.priority_stats();
        assert!(pstats.p0_dispatched >= 1);
        assert!(pstats.p1_dispatched >= 1);
        assert!(pstats.p2_dispatched >= 1);
        assert!(pstats.preemption_yields >= 1, "expected P2 to yield under contention: {:?}", pstats);

        r_srv.shutdown().await.unwrap();
        r_cli.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn custom_alpn_mismatch_fails_cleanly_and_custom_relay_url_configures_relay_map() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let dir_c = TempDir::new().unwrap();
        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();
        let id_c = NodeIdentity::load_or_create_public(dir_c.path()).unwrap();

        let custom_relay = "https://relay.example.org:3340".to_string();
        let cfg_a = RouterConfig {
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: Some(custom_relay.clone()),
            custom_alpn: Some("/openmapzim/custom-alpha/1".to_string()),
            loopback_only: true,
            ..Default::default()
        };
        let cfg_mismatch = RouterConfig {
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: Some(custom_relay.clone()),
            custom_alpn: Some("/openmapzim/custom-beta/1".to_string()),
            loopback_only: true,
            ..Default::default()
        };
        let cfg_default_alpn = RouterConfig {
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: None,
            custom_alpn: None,
            loopback_only: true,
            ..Default::default()
        };

        let r_a = MeshRouter::spawn(
            id_a.secret_key,
            BlobStore::open(dir_a.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_a.path(), PolicyConfig::default()).unwrap(),
            cfg_a,
        )
        .await
        .unwrap();
        let r_mismatch = MeshRouter::spawn(
            id_b.secret_key,
            BlobStore::open(dir_b.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_b.path(), PolicyConfig::default()).unwrap(),
            cfg_mismatch,
        )
        .await
        .unwrap();
        let r_default = MeshRouter::spawn(
            id_c.secret_key,
            BlobStore::open(dir_c.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_c.path(), PolicyConfig::default()).unwrap(),
            cfg_default_alpn,
        )
        .await
        .unwrap();

        let data = vec![0x5Au8; 32 * 1024];
        let root = r_a.import_blob(&data).await.unwrap();

        // Both mismatched custom ALPN and default ALPN must fail cleanly against r_a's custom ALPN.
        assert!(r_mismatch
            .fetch_verified_bao_range(r_a.addr(), &root, 0, 16 * 1024, 1)
            .await
            .is_err());
        assert!(r_default
            .fetch_verified_bao_range(r_a.addr(), &root, 0, 16 * 1024, 1)
            .await
            .is_err());

        // Verify RelayMode::Default + invalid custom_relay_url fails cleanly at spawn.
        let dir_bad = TempDir::new().unwrap();
        let id_bad = NodeIdentity::load_or_create_public(dir_bad.path()).unwrap();
        let bad_res = MeshRouter::spawn(
            id_bad.secret_key,
            BlobStore::open(dir_bad.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_bad.path(), PolicyConfig::default()).unwrap(),
            RouterConfig {
                relay_mode: RelayModeConfig::Default,
                custom_relay_url: Some("not a valid url".to_string()),
                loopback_only: true,
                ..Default::default()
            },
        )
        .await;
        assert!(bad_res.is_err());

        // Verify RelayMode::Default + valid custom_relay_url + token configures RelayMap cleanly without leaking token.
        let dir_rel = TempDir::new().unwrap();
        let id_rel = NodeIdentity::load_or_create_public(dir_rel.path()).unwrap();
        let tok = "unit-test-relay-token";
        let map = build_custom_relay_map(&custom_relay, Some(tok)).unwrap();
        let relays: Vec<_> = map.relays();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].auth_token.as_deref(), Some(tok));

        let r_rel = MeshRouter::spawn(
            id_rel.secret_key,
            BlobStore::open(dir_rel.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_rel.path(), PolicyConfig::default()).unwrap(),
            RouterConfig {
                relay_mode: RelayModeConfig::Default,
                custom_relay_url: Some(custom_relay.clone()),
                custom_relay_token: Some(tok.to_string()),
                custom_alpn: Some("/openmapzim/custom-alpha/1".to_string()),
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r_rel.custom_relay_url.as_deref(), Some(custom_relay.as_str()));
        let addr_dbg = format!("{:?}", r_rel.public_addr());
        assert!(!addr_dbg.contains(tok), "relay token must never appear in EndpointAddr");

        r_rel.shutdown().await.unwrap();
        r_a.shutdown().await.unwrap();
        r_mismatch.shutdown().await.unwrap();
        r_default.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dual_alpn_accepts_nosignalmesh_and_legacy_openmapzim() {
        let dir_srv = TempDir::new().unwrap();
        let dir_cli = TempDir::new().unwrap();
        let id_srv = NodeIdentity::load_or_create_public(dir_srv.path()).unwrap();
        let id_cli = NodeIdentity::load_or_create_public(dir_cli.path()).unwrap();
        let srv = MeshRouter::spawn(
            id_srv.secret_key,
            BlobStore::open(dir_srv.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_srv.path(), PolicyConfig::default()).unwrap(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cli = MeshRouter::spawn(
            id_cli.secret_key,
            BlobStore::open(dir_cli.path().join("blobs")).unwrap(),
            PolicyEngine::open(dir_cli.path(), PolicyConfig::default()).unwrap(),
            RouterConfig {
                relay_mode: RelayModeConfig::Disabled,
                loopback_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        cli.register_peer(srv.addr());
        let c_new = cli.endpoint.connect(srv.addr(), NOSIGNAL_BAO_RANGE_ALPN).await;
        assert!(c_new.is_ok(), "canonical ALPN dial failed: {:?}", c_new.err());
        let c_leg = cli.endpoint.connect(srv.addr(), BAO_RANGE_ALPN).await;
        assert!(c_leg.is_ok(), "legacy ALPN dial failed: {:?}", c_leg.err());
        let b_new = cli.endpoint.connect(srv.addr(), NOSIGNAL_BWPROBE_ALPN).await;
        assert!(b_new.is_ok(), "canonical bwprobe ALPN dial failed: {:?}", b_new.err());
        let b_leg = cli.endpoint.connect(srv.addr(), BWPROBE_ALPN).await;
        assert!(b_leg.is_ok(), "legacy bwprobe ALPN dial failed: {:?}", b_leg.err());
        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn receipt_alpn_suppresses_lid_when_inactive_and_exchanges_140b_receipt_when_active() {
        let dir_srv = TempDir::new().unwrap();
        let dir_cli = TempDir::new().unwrap();
        let id_srv = NodeIdentity::load_or_create_public(dir_srv.path()).unwrap();
        let id_cli = NodeIdentity::load_or_create_public(dir_cli.path()).unwrap();

        let pol_srv = PolicyEngine::open(dir_srv.path(), PolicyConfig::default()).unwrap();
        let pol_cli = PolicyEngine::open(
            dir_cli.path(),
            PolicyConfig {
                leaderboard_opt_in: true,
                network_mode: NetworkMode::InternetMesh,
                relay_mode: RelayModeConfig::Default,
                ..Default::default()
            },
        )
        .unwrap();

        let lb_srv = LeaderboardContext::open_dir(dir_srv.path()).unwrap();
        let lb_cli = LeaderboardContext::open_dir(dir_cli.path()).unwrap();

        let srv = MeshRouter::spawn(
            id_srv.secret_key,
            BlobStore::open(dir_srv.path().join("blobs")).unwrap(),
            pol_srv.clone(),
            RouterConfig {
                leaderboard: Some(lb_srv.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cli = MeshRouter::spawn(
            id_cli.secret_key,
            BlobStore::open(dir_cli.path().join("blobs")).unwrap(),
            pol_cli.clone(),
            RouterConfig {
                leaderboard: Some(lb_cli.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let data = vec![0x77u8; 32 * 1024];
        let root = srv.import_blob(&data).await.unwrap();
        let (sz, groups) = cli
            .fetch_verified_bao_range(srv.addr(), &root, 0, 16 * 1024, 1)
            .await
            .unwrap();
        assert_eq!(sz, data.len() as u64);
        assert_eq!(groups, 1);

        // When seeder is opt-out (default), attestation reveals zero seeder_lid / pubkey.
        let att_off = cli.query_peer_leaderboard_attestation(srv.addr()).await.unwrap();
        assert!(!att_off.active);
        assert!(att_off.seeder_lid.is_none());
        assert!(att_off.leaderboard_pubkey.is_none());

        // Activate seeder (opt-in + InternetMesh + RelayMode::Default).
        pol_srv
            .update_policy(PolicyUpdate {
                relay_mode: Some(RelayModeConfig::Default),
                network_mode: Some(NetworkMode::InternetMesh),
                lan_mdns_exempt: None,
                bwprobe_enabled: None,
                bwprobe_max_duration_s: None,
                bwprobe_max_bytes: None,
                custom_relay_url: None,
                custom_alpn: None,
                max_storage_mib: None,
            })
            .unwrap();
        pol_srv.set_leaderboard_opt_in(true).unwrap();

        let att_on = cli.query_peer_leaderboard_attestation(srv.addr()).await.unwrap();
        assert!(att_on.active);
        let seeder_lid_hex = att_on.seeder_lid.unwrap();
        let mut seeder_lid = [0u8; 12];
        seeder_lid.copy_from_slice(&hex::decode(&seeder_lid_hex).unwrap());

        let frame = lb_cli
            .identity_snapshot()
            .sign_receipt(seeder_lid, root, 16 * 1024, 490_005)
            .unwrap();
        let ack = cli.submit_receipt_to_peer(srv.addr(), frame).await.unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.pending_receipts, Some(1));
        assert_eq!(lb_srv.queue_arc().pending_count(), 1);

        // Restricted mode (Metered) disables receipt exchange again without leaking LID.
        pol_srv
            .update_policy(PolicyUpdate {
                relay_mode: None,
                network_mode: Some(NetworkMode::Metered),
                lan_mdns_exempt: None,
                bwprobe_enabled: None,
                bwprobe_max_duration_s: None,
                bwprobe_max_bytes: None,
                custom_relay_url: None,
                custom_alpn: None,
                max_storage_mib: None,
            })
            .unwrap();
        let att_metered = cli.query_peer_leaderboard_attestation(srv.addr()).await.unwrap();
        assert!(!att_metered.active);
        assert!(att_metered.seeder_lid.is_none());

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[test]
    fn path_telemetry_checks_lan_rtt_and_exclude_cidrs_filter_bridge_ips() {
        let lan_ip: IpAddr = "10.0.0.5".parse().unwrap();
        let pub_ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(classify_ip_path_kind(lan_ip, Some(4.0), 15.0), "lan_mdns");
        assert_eq!(classify_ip_path_kind(lan_ip, Some(51.0), 15.0), "quic_direct");
        assert_eq!(classify_ip_path_kind(pub_ip, Some(3.0), 15.0), "quic_direct");

        let cidrs = vec![parse_cidr("172.200.0.0/16").unwrap()];
        let id = NodeIdentity::load_or_create_public(TempDir::new().unwrap().path()).unwrap();
        let addr = EndpointAddr::new(id.endpoint_id)
            .with_ip_addr("172.200.0.1:11204".parse().unwrap())
            .with_ip_addr("203.0.113.9:11204".parse().unwrap());
        let filtered = filter_endpoint_addr_with_excludes(&addr, false, &cidrs);
        let ips: Vec<IpAddr> = filtered
            .addrs
            .iter()
            .filter_map(|ta| match ta {
                TransportAddr::Ip(s) => Some(s.ip()),
                _ => None,
            })
            .collect();
        assert_eq!(ips, vec![pub_ip]);
    }

    #[tokio::test]
    async fn quic_connection_pool_reuses_single_connection_across_ranges() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let id_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let id_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();
        let store_a = BlobStore::open(dir_a.path().join("blobs")).unwrap();
        let store_b = BlobStore::open(dir_b.path().join("blobs")).unwrap();
        let pol_a = PolicyEngine::open(dir_a.path(), PolicyConfig::default()).unwrap();
        let pol_b = PolicyEngine::open(dir_b.path(), PolicyConfig::default()).unwrap();

        let srv = MeshRouter::spawn(id_a.secret_key, store_a, pol_a, RouterConfig::default())
            .await
            .unwrap();
        let cli = MeshRouter::spawn(id_b.secret_key, store_b, pol_b, RouterConfig::default())
            .await
            .unwrap();

        let payload = vec![0x5Au8; 65_536];
        let root = srv.import_blob(&payload).await.unwrap();
        cli.blob_store.init_partial(&root, payload.len() as u64).unwrap();

        let _ = cli
            .fetch_verified_bao_range(srv.addr(), &root, 0, 16_384, 2)
            .await
            .unwrap();
        let pooled_after_1 = cli.pooled_connection_count();
        assert_eq!(pooled_after_1, 1);

        let _ = cli
            .fetch_verified_bao_range(srv.addr(), &root, 16_384, 16_384, 2)
            .await
            .unwrap();
        assert_eq!(cli.pooled_connection_count(), 1);

        cli.invalidate_peer_connection(srv.endpoint.id()).await;
        assert_eq!(cli.pooled_connection_count(), 0);
        let _ = cli
            .fetch_verified_bao_range(srv.addr(), &root, 32_768, 16_384, 2)
            .await
            .unwrap();
        assert_eq!(cli.pooled_connection_count(), 1);

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }
}
