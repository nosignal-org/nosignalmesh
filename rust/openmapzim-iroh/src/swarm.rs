use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use chrono::Utc;
use iroh::{EndpointAddr, EndpointId};
use iroh_gossip::{api::Event as GossipEvent, proto::TopicId};
use n0_future::StreamExt;
use rand::{seq::SliceRandom, thread_rng};
use serde::{Deserialize, Serialize};
use tokio::task::{AbortHandle, Id as TaskId, JoinSet};

use crate::{
    blob_store::{align_piece_size, BAO_CHUNK_GROUP_BYTES, DEFAULT_PIECE_SIZE_BYTES},
    router::{endpoint_addr_is_relay_only, MeshRouter},
};

/// Smaller BAO-aligned piece size used when all discovered P2P peers are relayed
/// (e.g., rate-limited `iroh_relay` at ~18 KiB/s) so verified progress checkpoints
/// every ~14–20s instead of risking >200s per 4 MiB piece.
pub const RELAY_PIECE_SIZE_BYTES: usize = 256 * 1024;

/// Throughput threshold below which a peer is treated as slow and capped to 1 in-flight piece.
pub const SLOW_PEER_BPS_THRESHOLD: f64 = 128.0 * 1024.0;

/// Cold-start per-peer in-flight cap before a peer proves direct throughput with its first piece.
pub const UNPROVEN_PEER_MAX_INFLIGHT: usize = 2;

/// Chooses a BAO-group-aligned piece size, shrinking to `RELAY_PIECE_SIZE_BYTES` (256 KiB)
/// when all P2P peers are relayed so slow relays checkpoint frequently and survive drops.
pub fn select_adaptive_piece_size(configured_piece_size: usize, all_peers_relayed: bool) -> usize {
    let aligned = ((configured_piece_size / BAO_CHUNK_GROUP_BYTES).max(1)) * BAO_CHUNK_GROUP_BYTES;
    if all_peers_relayed {
        aligned.min(RELAY_PIECE_SIZE_BYTES)
    } else {
        aligned
    }
}

/// Computes effective idle duration across whole-piece verification, WebSeed streaming ticks,
/// and P2P BAO 16 KiB streaming ticks so slow-but-active streams never trip the stall watchdog.
pub fn compute_effective_stall_idle(
    t_start: std::time::Instant,
    last_verified_progress: std::time::Instant,
    last_ws_progress_ms: u64,
    last_p2p_progress_ms: u64,
) -> Duration {
    let elapsed = t_start.elapsed();
    let ws_idle = elapsed.saturating_sub(Duration::from_millis(last_ws_progress_ms));
    let p2p_idle = elapsed.saturating_sub(Duration::from_millis(last_p2p_progress_ms));
    last_verified_progress.elapsed().min(ws_idle).min(p2p_idle)
}

/// Pluggable peer discovery trait (manifest/coordinator, gossip, or DHT).
pub trait PeerDiscovery: Send + Sync + 'static {
    fn discover_peers<'a>(
        &'a self,
        blake3_root: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Vec<EndpointAddr>> + Send + 'a>>;
}

#[derive(Debug, Clone, Default)]
pub struct StaticPeerDiscovery {
    peers: Arc<RwLock<HashMap<[u8; 32], Vec<EndpointAddr>>>>,
}

impl StaticPeerDiscovery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_peer(&self, root: [u8; 32], addr: EndpointAddr) {
        let mut guard = self.peers.write().unwrap();
        let list = guard.entry(root).or_default();
        if !list.iter().any(|p| p.id == addr.id) {
            list.push(addr);
        }
    }
}

impl PeerDiscovery for StaticPeerDiscovery {
    fn discover_peers<'a>(
        &'a self,
        blake3_root: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Vec<EndpointAddr>> + Send + 'a>> {
        Box::pin(async move {
            self.peers
                .read()
                .unwrap()
                .get(&blake3_root)
                .cloned()
                .unwrap_or_default()
        })
    }
}

/// Pluggable peer discovery backed by `iroh-gossip` (`PeerAnnounce` + `Bitfield` + seeders).
#[derive(Clone)]
pub struct GossipPeerDiscovery {
    router: MeshRouter,
    seed_peers: Arc<RwLock<Vec<EndpointAddr>>>,
    discovered: Arc<RwLock<HashMap<[u8; 32], Vec<EndpointAddr>>>>,
    listen_window: Duration,
}

impl GossipPeerDiscovery {
    pub fn new(router: MeshRouter, seed_peers: Vec<EndpointAddr>) -> Self {
        Self {
            router,
            seed_peers: Arc::new(RwLock::new(seed_peers)),
            discovered: Arc::new(RwLock::new(HashMap::new())),
            listen_window: Duration::from_millis(250),
        }
    }

    pub fn with_listen_window(mut self, window: Duration) -> Self {
        self.listen_window = window;
        self
    }

    pub fn add_seed_peer(&self, addr: EndpointAddr) {
        let mut g = self.seed_peers.write().unwrap();
        if !g.iter().any(|p| p.id == addr.id) {
            g.push(addr);
        }
    }

    pub fn record_discovered(&self, root: [u8; 32], addr: EndpointAddr) {
        self.router.register_peer(addr.clone());
        let mut g = self.discovered.write().unwrap();
        let list = g.entry(root).or_default();
        if !list.iter().any(|p| p.id == addr.id) {
            list.push(addr);
        }
    }
}

impl PeerDiscovery for GossipPeerDiscovery {
    fn discover_peers<'a>(
        &'a self,
        blake3_root: [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Vec<EndpointAddr>> + Send + 'a>> {
        Box::pin(async move {
            let seeds = self.seed_peers.read().unwrap().clone();
            for s in &seeds {
                self.router.register_peer(s.clone());
            }
            let bootstrap_ids: Vec<EndpointId> = seeds.iter().map(|s| s.id).collect();
            let topic_id = TopicId::from_bytes(blake3_root);
            if !bootstrap_ids.is_empty() {
                if let Ok(topic) = self.router.gossip.subscribe(topic_id, bootstrap_ids).await {
                    let (tx, mut rx) = topic.split();
                    let _ = tokio::time::timeout(Duration::from_millis(120), rx.joined()).await;
                    let announce = SwarmGossipMessage::PeerAnnounce {
                        addr: self.router.public_addr(),
                    };
                    if let Ok(encoded) = serde_json::to_vec(&announce) {
                        let _ = tx.broadcast(Bytes::from(encoded)).await;
                    }
                    let deadline = tokio::time::Instant::now() + self.listen_window;
                    while tokio::time::Instant::now() < deadline {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        match tokio::time::timeout(rem.min(Duration::from_millis(40)), rx.next()).await {
                            Ok(Some(Ok(GossipEvent::Received(msg)))) => {
                                if let Ok(SwarmGossipMessage::PeerAnnounce { addr }) =
                                    serde_json::from_slice::<SwarmGossipMessage>(&msg.content)
                                {
                                    self.record_discovered(blake3_root, addr);
                                }
                            }
                            Ok(Some(Ok(_))) => continue,
                            _ => break,
                        }
                    }
                }
            }
            let mut merged = seeds;
            if let Some(extra) = self.discovered.read().unwrap().get(&blake3_root) {
                for a in extra {
                    if !merged.iter().any(|m| m.id == a.id) {
                        merged.push(a.clone());
                    }
                }
            }
            merged
        })
    }
}

/// Gossip wire payload keyed by `TopicId = blake3_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SwarmGossipMessage {
    Bitfield {
        peer_id: EndpointId,
        piece_size_bytes: usize,
        total_bytes: u64,
        /// Packed LSB-first piece bitfield (`~3.2 KiB` for `100 GB` at `4 MiB` pieces).
        bitmap: Vec<u8>,
    },
    Have {
        peer_id: EndpointId,
        piece_idx: usize,
    },
    PeerAnnounce {
        addr: EndpointAddr,
    },
}

pub fn encode_piece_bitmap(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            out[i / 8] |= 1u8 << (i % 8);
        }
    }
    out
}

pub fn decode_piece_bitmap(raw: &[u8], num_pieces: usize) -> Vec<bool> {
    (0..num_pieces)
        .map(|i| {
            let byte_idx = i / 8;
            if byte_idx >= raw.len() {
                false
            } else {
                (raw[byte_idx] & (1u8 << (i % 8))) != 0
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerPhase {
    RandomFirst,
    RarestFirst,
    Endgame,
    Complete,
}

fn default_swarm_priority() -> u8 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmConfig {
    pub piece_size_bytes: usize,
    pub endgame_threshold_pct: f64,
    pub max_per_peer_inflight: usize,
    #[serde(default = "default_lan_inflight")]
    pub lan_max_per_peer_inflight: usize,
    #[serde(default = "default_lan_rtt_ms")]
    pub lan_max_rtt_ms: u32,
    #[serde(default = "default_true_swarm")]
    pub lan_prefer_http_range: bool,
    #[serde(default = "default_stall_timeout_s")]
    pub stall_timeout_s: u64,
    #[serde(default = "default_r2_chunk_bytes")]
    pub r2_range_chunk_bytes: usize,
    #[serde(default = "default_r2_streams")]
    pub r2_max_concurrent_streams: usize,
    pub endgame_hedge_peers: usize,
    #[serde(default = "default_swarm_priority")]
    pub priority: u8,
}

fn default_lan_inflight() -> usize {
    16
}
fn default_lan_rtt_ms() -> u32 {
    15
}
fn default_true_swarm() -> bool {
    true
}
fn default_stall_timeout_s() -> u64 {
    90
}
fn default_r2_chunk_bytes() -> usize {
    32 * 1024 * 1024
}
fn default_r2_streams() -> usize {
    2
}

impl Default for SwarmConfig {
    fn default() -> Self {
        Self {
            piece_size_bytes: DEFAULT_PIECE_SIZE_BYTES,
            endgame_threshold_pct: 0.05,
            max_per_peer_inflight: 8,
            lan_max_per_peer_inflight: 16,
            lan_max_rtt_ms: 15,
            lan_prefer_http_range: true,
            stall_timeout_s: 90,
            r2_range_chunk_bytes: 128 * 1024 * 1024,
            r2_max_concurrent_streams: 4,
            endgame_hedge_peers: 2,
            priority: 2,
        }
    }
}

impl SwarmConfig {
    pub fn from_transfer_policy(
        policy: &crate::bootstrap_client::BootstrapTransferPolicy,
        priority: u8,
    ) -> Self {
        let p = policy.validated();
        Self {
            piece_size_bytes: p.p2p_piece_size_bytes,
            endgame_threshold_pct: 0.05,
            max_per_peer_inflight: p.wan_max_per_peer_inflight,
            lan_max_per_peer_inflight: p.lan_max_per_peer_inflight,
            lan_max_rtt_ms: p.lan_max_rtt_ms,
            lan_prefer_http_range: p.lan_prefer_http_range,
            stall_timeout_s: p.stall_timeout_s,
            r2_range_chunk_bytes: p.r2_range_chunk_bytes,
            r2_max_concurrent_streams: p.r2_max_concurrent_streams,
            endgame_hedge_peers: 2,
            priority,
        }
    }

    pub fn aligned_piece_size(&self) -> usize {
        align_piece_size(self.piece_size_bytes)
    }

    /// For compact test fixtures while keeping `16 KiB` BAO chunk-group alignment.
    pub fn with_group_aligned_piece_size(mut self, bytes: usize) -> Self {
        let groups = (bytes / BAO_CHUNK_GROUP_BYTES).max(1);
        self.piece_size_bytes = groups * BAO_CHUNK_GROUP_BYTES;
        self
    }
}

#[derive(Debug, Clone)]
struct PeerState {
    addr: EndpointAddr,
    has_pieces: Vec<bool>,
    inflight: usize,
    backoff_score: f64,
    consecutive_failures: u32,
    bytes_uploaded_to_us: u64,
    observed_rtt_ms: Option<f64>,
    completed_pieces: u64,
    is_relayed: bool,
    ewma_bps: Option<f64>,
}

/// Cooperative 3-phase swarm state & telemetry tracker.
#[derive(Debug)]
pub struct SwarmCoordinator {
    root: [u8; 32],
    total_size: u64,
    piece_size: usize,
    num_pieces: usize,
    endgame_threshold_pct: f64,
    origin_peer_id: Option<EndpointId>,
    local_pieces: Vec<bool>,
    peers: HashMap<EndpointId, PeerState>,
    endgame_duplicate_bytes: u64,
    endgame_cancelled_streams: u64,
    phases_visited: Vec<SchedulerPhase>,
    custom_relay_url: Option<String>,
    custom_alpn: Option<String>,
}

impl SwarmCoordinator {
    pub fn new(
        root: [u8; 32],
        total_size: u64,
        piece_size_raw: usize,
        endgame_threshold_pct: f64,
        origin_peer_id: Option<EndpointId>,
        custom_relay_url: Option<String>,
        custom_alpn: Option<String>,
    ) -> Self {
        let piece_size = ((piece_size_raw / BAO_CHUNK_GROUP_BYTES).max(1)) * BAO_CHUNK_GROUP_BYTES;
        let num_pieces = if total_size == 0 {
            0
        } else {
            (total_size as usize).div_ceil(piece_size)
        };
        Self {
            root,
            total_size,
            piece_size,
            num_pieces,
            endgame_threshold_pct: endgame_threshold_pct.clamp(0.01, 0.05),
            origin_peer_id,
            local_pieces: vec![false; num_pieces],
            peers: HashMap::new(),
            endgame_duplicate_bytes: 0,
            endgame_cancelled_streams: 0,
            phases_visited: Vec::new(),
            custom_relay_url,
            custom_alpn,
        }
    }

    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    pub fn set_local_bitfield(&mut self, bits: Vec<bool>) {
        if bits.len() == self.num_pieces {
            self.local_pieces = bits;
        }
    }

    pub fn upsert_peer_bitfield(&mut self, addr: EndpointAddr, bits: Vec<bool>) {
        let id = addr.id;
        let relay_only = endpoint_addr_is_relay_only(&addr);
        let entry = self.peers.entry(id).or_insert_with(|| PeerState {
            addr,
            has_pieces: vec![false; self.num_pieces],
            inflight: 0,
            backoff_score: 1.0,
            consecutive_failures: 0,
            bytes_uploaded_to_us: 0,
            observed_rtt_ms: None,
            completed_pieces: 0,
            is_relayed: relay_only,
            ewma_bps: None,
        });
        if bits.len() == self.num_pieces {
            entry.has_pieces = bits;
        }
    }

    pub fn inc_peer_inflight(&mut self, peer_id: EndpointId) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.inflight = p.inflight.saturating_add(1);
        }
    }

    pub fn dec_peer_inflight(&mut self, peer_id: EndpointId) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.inflight = p.inflight.saturating_sub(1);
        }
    }

    pub fn peer_inflight(&self, peer_id: EndpointId) -> usize {
        self.peers.get(&peer_id).map(|p| p.inflight).unwrap_or(0)
    }

    pub fn total_peer_inflight(&self) -> usize {
        self.peers.values().map(|p| p.inflight).sum()
    }

    pub fn record_endgame_cancelled_stream(&mut self) {
        self.endgame_cancelled_streams = self.endgame_cancelled_streams.saturating_add(1);
    }

    pub fn record_peer_rtt(&mut self, peer_id: EndpointId, rtt_ms: f64) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.observed_rtt_ms = Some(rtt_ms);
        }
    }

    pub fn mark_peer_relayed(&mut self, peer_id: EndpointId, is_relayed: bool) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.is_relayed = is_relayed;
        }
    }

    pub fn record_peer_transfer_sample(
        &mut self,
        peer_id: EndpointId,
        path_kind: &str,
        bytes: u64,
        duration_s: f64,
    ) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.completed_pieces = p.completed_pieces.saturating_add(1);
            p.is_relayed = path_kind == "iroh_relay";
            let dt = duration_s.max(0.001);
            let sample_bps = (bytes as f64) / dt;
            p.ewma_bps = Some(match p.ewma_bps {
                Some(prev) => 0.35 * sample_bps + 0.65 * prev,
                None => sample_bps,
            });
        }
    }

    fn peer_inflight_cap(
        &self,
        p: &PeerState,
        wan_max_per_peer_inflight: usize,
        lan_max_per_peer_inflight: usize,
        lan_max_rtt_ms: f64,
        bonus: usize,
    ) -> usize {
        let is_slow = p
            .ewma_bps
            .map(|bps| bps < SLOW_PEER_BPS_THRESHOLD)
            .unwrap_or(false);
        if p.is_relayed || is_slow {
            // Relayed or slow peers are strictly capped to 1 in-flight piece so they
            // can never pin 8 pieces while fast direct peers sit idle.
            return 1;
        }
        let is_lan = p
            .observed_rtt_ms
            .map(|r| r <= lan_max_rtt_ms)
            .unwrap_or(false);
        let full_cap = if is_lan {
            lan_max_per_peer_inflight
        } else {
            wan_max_per_peer_inflight
        }
        .saturating_add(bonus)
        .max(1);

        // Slow-start: cap unproven peers to <= 2 pieces until they prove direct throughput,
        // ramping 2 -> 4 -> full_cap over the first 3 verified completions.
        if p.completed_pieces == 0 {
            full_cap.min(UNPROVEN_PEER_MAX_INFLIGHT)
        } else if p.completed_pieces == 1 {
            full_cap.min(4)
        } else {
            full_cap
        }
    }

    pub fn next_piece_plan_adaptive(
        &mut self,
        inflight_pieces: &HashSet<usize>,
        wan_max_per_peer_inflight: usize,
        lan_max_per_peer_inflight: usize,
        lan_max_rtt_ms: f64,
        hedge_peers: usize,
    ) -> Option<(SchedulerPhase, usize, Vec<EndpointAddr>)> {
        let phase = self.current_phase();
        if phase == SchedulerPhase::Complete {
            return None;
        }
        if self.phases_visited.last() != Some(&phase) {
            self.phases_visited.push(phase);
        }
        let missing: Vec<usize> = (0..self.num_pieces)
            .filter(|i| !self.local_pieces[*i] && !inflight_pieces.contains(i))
            .collect();
        if missing.is_empty() {
            return None;
        }
        let eligible_for = |piece_idx: usize, bonus: usize| -> Vec<EndpointAddr> {
            // Do not spin-retry backed-off peers while at least one healthy peer has this piece;
            // wait for healthy peers' in-flight requests to complete instead of letting a fast-failing
            // peer exhaust consecutive_failures before healthy responses arrive.
            let has_healthy_provider = self.peers.values().any(|p| {
                p.backoff_score >= 0.8 && piece_idx < p.has_pieces.len() && p.has_pieces[piece_idx]
            });
            let mut list: Vec<&PeerState> = self
                .peers
                .values()
                .filter(|p| {
                    if has_healthy_provider && p.backoff_score < 0.8 {
                        return false;
                    }
                    let cap = self.peer_inflight_cap(
                        p,
                        wan_max_per_peer_inflight,
                        lan_max_per_peer_inflight,
                        lan_max_rtt_ms,
                        bonus,
                    );
                    piece_idx < p.has_pieces.len() && p.has_pieces[piece_idx] && p.inflight < cap
                })
                .collect();
            list.sort_by(|a, b| {
                let a_healthy = a.backoff_score >= 0.8;
                let b_healthy = b.backoff_score >= 0.8;
                b_healthy
                    .cmp(&a_healthy)
                    .then_with(|| a.is_relayed.cmp(&b.is_relayed))
                    .then_with(|| a.inflight.cmp(&b.inflight))
                    .then_with(|| {
                        b.ewma_bps
                            .unwrap_or(0.0)
                            .total_cmp(&a.ewma_bps.unwrap_or(0.0))
                    })
                    .then_with(|| {
                        let a_origin = self.origin_peer_id == Some(a.addr.id);
                        let b_origin = self.origin_peer_id == Some(b.addr.id);
                        a_origin.cmp(&b_origin)
                    })
                    .then_with(|| b.backoff_score.total_cmp(&a.backoff_score))
            });
            list.into_iter().map(|p| p.addr.clone()).collect()
        };

        match phase {
            SchedulerPhase::RandomFirst => {
                let mut candidates: Vec<(usize, Vec<EndpointAddr>)> = missing
                    .into_iter()
                    .filter_map(|p| {
                        let providers = eligible_for(p, 0);
                        (!providers.is_empty()).then_some((p, providers))
                    })
                    .collect();
                let mut rng = thread_rng();
                candidates.shuffle(&mut rng);
                candidates.into_iter().next().map(|(p, addrs)| (phase, p, vec![addrs[0].clone()]))
            }
            SchedulerPhase::RarestFirst => {
                let mut ranked: Vec<(usize, usize, Vec<EndpointAddr>)> = missing
                    .into_iter()
                    .filter_map(|p| {
                        let providers = eligible_for(p, 0);
                        (!providers.is_empty()).then_some((self.piece_rarity(p), p, providers))
                    })
                    .collect();
                ranked.sort_by_key(|(rarity, p, _)| (*rarity, *p));
                ranked.into_iter().next().map(|(_, p, addrs)| (phase, p, vec![addrs[0].clone()]))
            }
            SchedulerPhase::Endgame => {
                for p in missing {
                    let mut providers = eligible_for(p, 2);
                    if !providers.is_empty() {
                        providers.truncate(hedge_peers.max(1));
                        return Some((phase, p, providers));
                    }
                }
                None
            }
            SchedulerPhase::Complete => None,
        }
    }

    /// Endgame straggler work-stealing / hedging: whenever 0 unassigned pieces remain
    /// (even if a slow/relayed peer has pinned multiple in-flight pieces!), immediately
    /// duplicate-assigns the slowest straggler piece onto any healthy idle peer with free
    /// capacity. First verified response commits and immediately aborts losing sibling
    /// in-flight P2P tasks (dropping their QUIC `RecvStream` to emit `STOP_SENDING`).
    #[allow(clippy::too_many_arguments)]
    pub fn next_straggler_hedge_plan(
        &mut self,
        p2p_inflight_peers: &HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &HashMap<usize, std::time::Instant>,
        ws_inflight: &HashSet<usize>,
        wan_max_per_peer_inflight: usize,
        lan_max_per_peer_inflight: usize,
        lan_max_rtt_ms: f64,
        max_hedges_per_piece: usize,
    ) -> Option<(usize, EndpointAddr)> {
        if self.current_phase() == SchedulerPhase::Complete {
            return None;
        }
        // Only hedge when 0 unassigned pieces remain so fresh work always takes priority.
        let has_unassigned = (0..self.num_pieces).any(|i| {
            !self.local_pieces[i]
                && !ws_inflight.contains(&i)
                && !p2p_inflight_peers
                    .get(&i)
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
        });
        if has_unassigned {
            return None;
        }

        let hedge_limit = max_hedges_per_piece.max(2);
        // Rank in-flight straggler pieces: relayed/slow/unproven owners first, then oldest started.
        let mut candidates: Vec<(bool, u64, usize, usize)> = p2p_inflight_peers
            .iter()
            .filter_map(|(&piece_idx, owners)| {
                if piece_idx >= self.num_pieces
                    || self.local_pieces[piece_idx]
                    || ws_inflight.contains(&piece_idx)
                    || owners.is_empty()
                    || owners.len() >= hedge_limit
                {
                    return None;
                }
                let has_slow_owner = owners.iter().any(|oid| {
                    self.peers
                        .get(oid)
                        .map(|p| {
                            p.is_relayed
                                || p.completed_pieces == 0
                                || p.ewma_bps
                                    .map(|bps| bps < SLOW_PEER_BPS_THRESHOLD)
                                    .unwrap_or(false)
                        })
                        .unwrap_or(true)
                });
                let age_ms = p2p_inflight_started
                    .get(&piece_idx)
                    .map(|t| t.elapsed().as_millis() as u64)
                    .unwrap_or(0);
                Some((has_slow_owner, age_ms, owners.len(), piece_idx))
            })
            .collect();

        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.3.cmp(&b.3))
        });

        for (has_slow_owner, _age_ms, _owners_len, piece_idx) in candidates {
            let owners = &p2p_inflight_peers[&piece_idx];
            let mut eligible: Vec<&PeerState> = self
                .peers
                .values()
                .filter(|p| {
                    if p.backoff_score < 0.8
                        || owners.contains(&p.addr.id)
                        || piece_idx >= p.has_pieces.len()
                        || !p.has_pieces[piece_idx]
                    {
                        return false;
                    }
                    // Never hedge a fast direct peer's piece onto a slow relayed peer.
                    let cand_is_slow = p.is_relayed
                        || p.ewma_bps
                            .map(|bps| bps < SLOW_PEER_BPS_THRESHOLD)
                            .unwrap_or(false);
                    if cand_is_slow && !has_slow_owner {
                        return false;
                    }
                    let cap = self.peer_inflight_cap(
                        p,
                        wan_max_per_peer_inflight,
                        lan_max_per_peer_inflight,
                        lan_max_rtt_ms,
                        2,
                    );
                    p.inflight < cap
                })
                .collect();

            if eligible.is_empty() {
                continue;
            }
            eligible.sort_by(|a, b| {
                a.is_relayed
                    .cmp(&b.is_relayed)
                    .then_with(|| {
                        b.ewma_bps
                            .unwrap_or(0.0)
                            .total_cmp(&a.ewma_bps.unwrap_or(0.0))
                    })
                    .then_with(|| a.inflight.cmp(&b.inflight))
                    .then_with(|| b.backoff_score.total_cmp(&a.backoff_score))
            });
            if self.phases_visited.last() != Some(&SchedulerPhase::Endgame) {
                self.phases_visited.push(SchedulerPhase::Endgame);
            }
            return Some((piece_idx, eligible[0].addr.clone()));
        }
        None
    }

    pub fn mark_peer_have(&mut self, peer_id: EndpointId, piece_idx: usize) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            if piece_idx < p.has_pieces.len() {
                p.has_pieces[piece_idx] = true;
            }
        }
    }

    pub fn mark_local_have(&mut self, piece_idx: usize, from_peer: Option<EndpointId>, bytes: u64) {
        if piece_idx < self.local_pieces.len() {
            if self.local_pieces[piece_idx] {
                self.endgame_duplicate_bytes += bytes;
            } else {
                self.local_pieces[piece_idx] = true;
            }
        }
        if let Some(pid) = from_peer {
            if let Some(p) = self.peers.get_mut(&pid) {
                p.bytes_uploaded_to_us += bytes;
                p.consecutive_failures = 0;
                p.backoff_score = (p.backoff_score + 0.1).min(1.0);
            }
        }
    }

    pub fn record_peer_failure(&mut self, peer_id: EndpointId) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.consecutive_failures += 1;
            let penalty = 0.5f64.powi(p.consecutive_failures.min(6) as i32);
            p.backoff_score = penalty.max(0.05);
        }
    }

    pub fn completed_count(&self) -> usize {
        self.local_pieces.iter().filter(|&&b| b).count()
    }

    pub fn current_phase(&self) -> SchedulerPhase {
        let done = self.completed_count();
        if done >= self.num_pieces {
            return SchedulerPhase::Complete;
        }
        if done == 0 {
            return SchedulerPhase::RandomFirst;
        }
        let remaining = self.num_pieces - done;
        let endgame_count = ((self.num_pieces as f64) * self.endgame_threshold_pct)
            .ceil()
            .max(1.0) as usize;
        if remaining <= endgame_count {
            SchedulerPhase::Endgame
        } else {
            SchedulerPhase::RarestFirst
        }
    }

    /// Selects the next `(piece_idx, peer_addrs)` according to the 3-phase cooperative scheduler.
    pub fn next_piece_plan(
        &mut self,
        inflight_pieces: &HashSet<usize>,
        max_per_peer_inflight: usize,
        hedge_peers: usize,
    ) -> Option<(SchedulerPhase, usize, Vec<EndpointAddr>)> {
        let phase = self.current_phase();
        if phase == SchedulerPhase::Complete {
            return None;
        }
        if self.phases_visited.last() != Some(&phase) {
            self.phases_visited.push(phase);
        }

        let missing: Vec<usize> = (0..self.num_pieces)
            .filter(|i| !self.local_pieces[*i] && !inflight_pieces.contains(i))
            .collect();
        if missing.is_empty() {
            return None;
        }

        match phase {
            SchedulerPhase::RandomFirst => {
                let mut candidates: Vec<(usize, Vec<EndpointAddr>)> = missing
                    .into_iter()
                    .filter_map(|p| {
                        let providers = self.available_providers_for_piece(p, max_per_peer_inflight);
                        if providers.is_empty() {
                            None
                        } else {
                            Some((p, providers))
                        }
                    })
                    .collect();
                let mut rng = thread_rng();
                candidates.shuffle(&mut rng);
                candidates.into_iter().next().map(|(p, mut addrs)| {
                    addrs.shuffle(&mut rng);
                    (phase, p, vec![addrs[0].clone()])
                })
            }
            SchedulerPhase::RarestFirst => {
                let mut ranked: Vec<(usize, usize, Vec<EndpointAddr>)> = missing
                    .into_iter()
                    .filter_map(|p| {
                        let providers = self.available_providers_for_piece(p, max_per_peer_inflight);
                        if providers.is_empty() {
                            None
                        } else {
                            let rarity = self.piece_rarity(p);
                            Some((rarity, p, providers))
                        }
                    })
                    .collect();
                ranked.sort_by_key(|(rarity, p, _)| (*rarity, *p));
                ranked.into_iter().next().map(|(_, p, addrs)| {
                    // Prefer highest backoff_score (and non-origin when available to approach ~1.0x origin ratio).
                    (phase, p, vec![addrs[0].clone()])
                })
            }
            SchedulerPhase::Endgame => {
                for p in missing {
                    let mut providers = self.available_providers_for_piece(p, max_per_peer_inflight + 2);
                    if !providers.is_empty() {
                        providers.truncate(hedge_peers.max(1));
                        return Some((phase, p, providers));
                    }
                }
                None
            }
            SchedulerPhase::Complete => None,
        }
    }

    fn piece_rarity(&self, piece_idx: usize) -> usize {
        self.peers
            .values()
            .filter(|p| piece_idx < p.has_pieces.len() && p.has_pieces[piece_idx])
            .count()
    }

    fn available_providers_for_piece(
        &self,
        piece_idx: usize,
        max_inflight: usize,
    ) -> Vec<EndpointAddr> {
        let mut list: Vec<&PeerState> = self
            .peers
            .values()
            .filter(|p| {
                piece_idx < p.has_pieces.len()
                    && p.has_pieces[piece_idx]
                    && p.inflight < max_inflight
            })
            .collect();
        // Prefer healthy peers first (>= 0.8), then non-origin peers to keep origin upload ratio near 1.0x,
        // then higher backoff score so penalized/corrupted peers fail over cleanly.
        list.sort_by(|a, b| {
            let a_healthy = a.backoff_score >= 0.8;
            let b_healthy = b.backoff_score >= 0.8;
            b_healthy
                .cmp(&a_healthy)
                .then_with(|| {
                    let a_origin = self.origin_peer_id == Some(a.addr.id);
                    let b_origin = self.origin_peer_id == Some(b.addr.id);
                    a_origin.cmp(&b_origin)
                })
                .then_with(|| b.backoff_score.total_cmp(&a.backoff_score))
        });
        list.into_iter().map(|p| p.addr.clone()).collect()
    }

    pub fn piece_byte_range(&self, piece_idx: usize) -> (u64, u64) {
        let offset = (piece_idx as u64) * (self.piece_size as u64);
        let len = (self.total_size.saturating_sub(offset)).min(self.piece_size as u64);
        (offset, len)
    }

    pub fn phases_visited(&self) -> &[SchedulerPhase] {
        &self.phases_visited
    }

    pub fn telemetry(&self, active_swarms: usize) -> SwarmTelemetry {
        let mut rarity_dist: BTreeMap<String, usize> = BTreeMap::new();
        for p in 0..self.num_pieces {
            let r = self.piece_rarity(p);
            let bucket = match r {
                0 => "0".to_string(),
                1 => "1".to_string(),
                2 => "2".to_string(),
                _ => "3+".to_string(),
            };
            *rarity_dist.entry(bucket).or_insert(0) += 1;
        }

        let origin_bytes = self
            .origin_peer_id
            .and_then(|oid| self.peers.get(&oid))
            .map(|p| p.bytes_uploaded_to_us)
            .unwrap_or(0);
        let origin_upload_ratio = if self.total_size == 0 {
            0.0
        } else {
            origin_bytes as f64 / self.total_size as f64
        };

        let mut peer_scores = BTreeMap::new();
        for (pid, st) in &self.peers {
            peer_scores.insert(pid.to_string(), st.backoff_score);
        }

        SwarmTelemetry {
            piece_rarity_distribution: rarity_dist,
            origin_upload_ratio,
            endgame_duplicate_bytes: self.endgame_duplicate_bytes,
            endgame_cancelled_streams: self.endgame_cancelled_streams,
            peer_backoff_scores: peer_scores,
            custom_relay_url: self.custom_relay_url.clone(),
            custom_alpn: self.custom_alpn.clone(),
            active_swarms,
        }
    }
}

/// Live progress & telemetry snapshot for a running or finished `sync/pull` swarm job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncJobStatus {
    pub job_id: String,
    pub blake3_root: String,
    pub filename: Option<String>,
    pub size_bytes: u64,
    pub piece_size_bytes: usize,
    pub pieces_total: usize,
    pub pieces_done: usize,
    pub skipped_verified_pieces: usize,
    pub bytes_downloaded: u64,
    pub progress_pct: f64,
    pub throughput_kib_s: f64,
    pub phase: SchedulerPhase,
    pub phases_visited: Vec<SchedulerPhase>,
    pub peer_contributions: BTreeMap<String, u64>,
    pub path_kinds: Vec<String>,
    pub observed_rtt_ms: Option<f64>,
    pub origin_upload_ratio: f64,
    pub endgame_duplicate_bytes: u64,
    pub status: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub verified: bool,
    pub started_at: String,
    pub updated_at: String,
}

/// Runs a complete cooperative 3-phase swarm download for `root` across discovered peers,
/// broadcasting incremental `HAVE` notifications over `iroh-gossip` (`TopicId = blake3_root`).
pub async fn download_swarm_blob(
    router: &MeshRouter,
    discovery: &dyn PeerDiscovery,
    root: [u8; 32],
    total_size: u64,
    origin_peer_id: Option<EndpointId>,
    cfg: SwarmConfig,
) -> Result<(SwarmTelemetry, Vec<SchedulerPhase>)> {
    download_swarm_blob_with_progress(
        router,
        discovery,
        root,
        total_size,
        origin_peer_id,
        cfg,
        None,
    )
    .await
}

pub async fn download_swarm_blob_with_progress(
    router: &MeshRouter,
    discovery: &dyn PeerDiscovery,
    root: [u8; 32],
    total_size: u64,
    origin_peer_id: Option<EndpointId>,
    cfg: SwarmConfig,
    progress_sink: Option<Arc<RwLock<SyncJobStatus>>>,
) -> Result<(SwarmTelemetry, Vec<SchedulerPhase>)> {
    download_hybrid_swarm_blob_with_progress(
        router,
        discovery,
        root,
        total_size,
        origin_peer_id,
        cfg,
        None,
        progress_sink,
    )
    .await
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SwarmTelemetry {
    pub piece_rarity_distribution: BTreeMap<String, usize>,
    pub origin_upload_ratio: f64,
    pub endgame_duplicate_bytes: u64,
    #[serde(default)]
    pub endgame_cancelled_streams: u64,
    pub peer_backoff_scores: BTreeMap<String, f64>,
    pub custom_relay_url: Option<String>,
    pub custom_alpn: Option<String>,
    pub active_swarms: usize,
}

/// Tracks active P2P `JoinSet` tasks and their `AbortHandle`s per `(piece_idx, peer_id)` so
/// winning completions (from P2P or WebSeed) immediately cancel losing hedged siblings
/// (dropping their `iroh::endpoint::RecvStream` to emit QUIC `STOP_SENDING`) while keeping
/// per-peer inflight accounting 100% leak-free even when aborted tasks race with completion.
#[derive(Debug, Default)]
struct P2pInflightTracker {
    handles: HashMap<usize, HashMap<EndpointId, AbortHandle>>,
    accounted_tasks: HashMap<TaskId, (usize, EndpointId)>,
    aborted_task_ids: HashSet<TaskId>,
}

impl P2pInflightTracker {
    #[allow(clippy::too_many_arguments)]
    fn register(
        &mut self,
        piece_idx: usize,
        peer_id: EndpointId,
        handle: AbortHandle,
        coord: &mut SwarmCoordinator,
        p2p_inflight: &mut HashSet<usize>,
        p2p_inflight_peers: &mut HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &mut HashMap<usize, std::time::Instant>,
    ) {
        let task_id = handle.id();
        if let Some(prev) = self
            .handles
            .entry(piece_idx)
            .or_default()
            .insert(peer_id, handle)
        {
            let prev_id = prev.id();
            prev.abort();
            self.aborted_task_ids.insert(prev_id);
            if let Some((_, prev_pid)) = self.accounted_tasks.remove(&prev_id) {
                coord.dec_peer_inflight(prev_pid);
            }
        }
        coord.inc_peer_inflight(peer_id);
        self.accounted_tasks.insert(task_id, (piece_idx, peer_id));
        p2p_inflight.insert(piece_idx);
        p2p_inflight_peers
            .entry(piece_idx)
            .or_default()
            .insert(peer_id);
        p2p_inflight_started
            .entry(piece_idx)
            .or_insert_with(std::time::Instant::now);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_task_finished(
        &mut self,
        task_id: TaskId,
        piece_idx: usize,
        peer_id: EndpointId,
        coord: &mut SwarmCoordinator,
        p2p_inflight: &mut HashSet<usize>,
        p2p_inflight_peers: &mut HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &mut HashMap<usize, std::time::Instant>,
    ) {
        // Task finished before cancellation took effect, so it was not cancelled on the wire.
        self.aborted_task_ids.remove(&task_id);
        if let Some(by_peer) = self.handles.get_mut(&piece_idx) {
            if by_peer.get(&peer_id).map(AbortHandle::id) == Some(task_id) {
                by_peer.remove(&peer_id);
            }
            if by_peer.is_empty() {
                self.handles.remove(&piece_idx);
            }
        }
        if let Some((_, pid)) = self.accounted_tasks.remove(&task_id) {
            coord.dec_peer_inflight(pid);
        }
        let still_has_handle_for_peer = self
            .handles
            .get(&piece_idx)
            .map(|m| m.contains_key(&peer_id))
            .unwrap_or(false);
        if !still_has_handle_for_peer {
            let mut piece_still_inflight = false;
            if let Some(owners) = p2p_inflight_peers.get_mut(&piece_idx) {
                owners.remove(&peer_id);
                piece_still_inflight = !owners.is_empty();
            }
            if !piece_still_inflight {
                p2p_inflight.remove(&piece_idx);
                p2p_inflight_peers.remove(&piece_idx);
                p2p_inflight_started.remove(&piece_idx);
            }
        }
    }

    /// Immediately aborts all remaining in-flight P2P sibling tasks for `piece_idx`,
    /// dropping their `iroh::endpoint::RecvStream` (emitting QUIC `STOP_SENDING`) and
    /// immediately releasing their peer inflight slots.
    fn abort_piece(
        &mut self,
        piece_idx: usize,
        coord: &mut SwarmCoordinator,
        p2p_inflight: &mut HashSet<usize>,
        p2p_inflight_peers: &mut HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &mut HashMap<usize, std::time::Instant>,
    ) -> usize {
        let mut aborted = 0usize;
        if let Some(siblings) = self.handles.remove(&piece_idx) {
            for (_pid, handle) in siblings {
                let tid = handle.id();
                handle.abort();
                self.aborted_task_ids.insert(tid);
                if let Some((_, accounted_pid)) = self.accounted_tasks.remove(&tid) {
                    coord.dec_peer_inflight(accounted_pid);
                }
                aborted += 1;
            }
        }
        p2p_inflight.remove(&piece_idx);
        p2p_inflight_peers.remove(&piece_idx);
        p2p_inflight_started.remove(&piece_idx);
        aborted
    }

    fn on_task_error(
        &mut self,
        task_id: TaskId,
        is_cancelled: bool,
        coord: &mut SwarmCoordinator,
        p2p_inflight: &mut HashSet<usize>,
        p2p_inflight_peers: &mut HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &mut HashMap<usize, std::time::Instant>,
    ) {
        let was_endgame_abort = self.aborted_task_ids.remove(&task_id);
        if is_cancelled && was_endgame_abort {
            coord.record_endgame_cancelled_stream();
        }
        if let Some((piece_idx, pid)) = self.accounted_tasks.remove(&task_id) {
            coord.dec_peer_inflight(pid);
            if let Some(by_peer) = self.handles.get_mut(&piece_idx) {
                if by_peer.get(&pid).map(AbortHandle::id) == Some(task_id) {
                    by_peer.remove(&pid);
                }
                if by_peer.is_empty() {
                    self.handles.remove(&piece_idx);
                }
            }
            let still_has_handle_for_peer = self
                .handles
                .get(&piece_idx)
                .map(|m| m.contains_key(&pid))
                .unwrap_or(false);
            if !still_has_handle_for_peer {
                let mut piece_still_inflight = false;
                if let Some(owners) = p2p_inflight_peers.get_mut(&piece_idx) {
                    owners.remove(&pid);
                    piece_still_inflight = !owners.is_empty();
                }
                if !piece_still_inflight {
                    p2p_inflight.remove(&piece_idx);
                    p2p_inflight_peers.remove(&piece_idx);
                    p2p_inflight_started.remove(&piece_idx);
                }
            }
        }
    }

    fn release_all_remaining(
        &mut self,
        coord: &mut SwarmCoordinator,
        p2p_inflight: &mut HashSet<usize>,
        p2p_inflight_peers: &mut HashMap<usize, HashSet<EndpointId>>,
        p2p_inflight_started: &mut HashMap<usize, std::time::Instant>,
    ) {
        for (_, siblings) in self.handles.drain() {
            for (_, h) in siblings {
                h.abort();
            }
        }
        for (_, (_piece_idx, pid)) in self.accounted_tasks.drain() {
            coord.dec_peer_inflight(pid);
        }
        self.aborted_task_ids.clear();
        p2p_inflight.clear();
        p2p_inflight_peers.clear();
        p2p_inflight_started.clear();
    }
}

fn abort_satisfied_webseed_tasks(
    ws_handles: &mut HashMap<TaskId, (usize, usize, AbortHandle)>,
    ws_inflight: &mut HashSet<usize>,
    local_pieces: &[bool],
) -> usize {
    let satisfied_ids: Vec<TaskId> = ws_handles
        .iter()
        .filter_map(|(&tid, &(start_p, end_p, _))| {
            let all_done = (start_p..=end_p)
                .all(|p| local_pieces.get(p).copied().unwrap_or(false));
            all_done.then_some(tid)
        })
        .collect();
    let mut aborted = 0usize;
    for tid in satisfied_ids {
        if let Some((start_p, end_p, handle)) = ws_handles.remove(&tid) {
            handle.abort();
            for p_idx in start_p..=end_p {
                ws_inflight.remove(&p_idx);
            }
            aborted += 1;
        }
    }
    aborted
}

/// Optional BEP-19 concurrent HTTP Range WebSeed source running alongside P2P QUIC workers.
#[derive(Debug, Clone, Default)]
pub struct WebSeedConfig {
    /// Direct HTTP Range URL (e.g. Archive.org mirror or LAN peer `/api/mesh/blobs/<root>/range`).
    pub direct_data_url: Option<String>,
    pub direct_outboard_url: Option<String>,
    /// Dynamic Seed-Gate endpoint that issues short-lived presigned R2 GET leases.
    pub seed_gate_url: Option<String>,
    pub seed_gate_filename: Option<String>,
    pub seed_gate_invite_token: Option<String>,
    pub seed_gate_relay_url: Option<String>,
    /// Allow plain HTTP loopback/LAN URLs (e.g. `lan_prefer_http_range` or local tests).
    pub allow_plain_http: bool,
}

#[derive(Debug)]
enum LeaseFetchOutcome {
    Granted {
        presigned_url: String,
        outboard_url: Option<String>,
        expires_at: Option<chrono::DateTime<Utc>>,
    },
    RedirectToPeers {
        reason: String,
        peers: Vec<EndpointAddr>,
    },
    UpgradeRequired {
        min_version: Option<String>,
        release_url: Option<String>,
    },
    Denied(String),
}

fn parse_active_peers_from_json(body: &serde_json::Value) -> Vec<EndpointAddr> {
    let mut out = Vec::new();
    if let Some(arr) = body.get("active_peers").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(eid_hex) = item.get("endpoint_id").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(raw) = hex::decode(eid_hex.trim()) else {
                continue;
            };
            let Ok(bytes): Result<[u8; 32], _> = raw.try_into() else {
                continue;
            };
            let Ok(eid) = EndpointId::from_bytes(&bytes) else {
                continue;
            };
            let mut ea = EndpointAddr::new(eid);
            if let Some(relay_s) = item.get("relay_url").and_then(|v| v.as_str()) {
                if let Ok(ru) = relay_s.parse::<iroh::RelayUrl>() {
                    ea = ea.with_relay_url(ru);
                }
            }
            out.push(ea);
        }
    }
    out
}

async fn request_seed_gate_lease_detailed(
    client: &reqwest::Client,
    secret_key: &iroh::SecretKey,
    seed_gate_url: &str,
    filename: &str,
    blake3_root_hex: &str,
    invite_token: Option<&str>,
    relay_url: Option<&str>,
) -> LeaseFetchOutcome {
    let endpoint_id = hex::encode(secret_key.public().as_bytes());
    let mut nonce_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
    let mut req = crate::seed_gate::SeedGateLeaseRequest {
        endpoint_id,
        timestamp_utc: Utc::now().to_rfc3339(),
        nonce: hex::encode(nonce_bytes),
        network_mode: "internet_mesh".to_string(),
        relay_mode: "default".to_string(),
        requested_filename: filename.to_string(),
        requested_blake3_root: blake3_root_hex.to_string(),
        invite_token: invite_token.map(str::to_string),
        relay_url: relay_url.map(str::to_string),
        client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        signature_alg: String::new(),
        signature: String::new(),
    };
    if let Err(e) = crate::seed_gate::sign_lease_request(secret_key, &mut req) {
        return LeaseFetchOutcome::Denied(format!("sign lease request failed: {e}"));
    }
    let lease_url = if seed_gate_url.trim_end_matches('/').ends_with("/api/seed-gate/lease") {
        seed_gate_url.to_string()
    } else {
        format!("{}/api/seed-gate/lease", seed_gate_url.trim_end_matches('/'))
    };
    let Ok(req_body) = serde_json::to_string(&req) else {
        return LeaseFetchOutcome::Denied("failed serializing lease request".to_string());
    };
    let resp = match client
        .post(&lease_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(req_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return LeaseFetchOutcome::Denied(format!("POST {lease_url} failed: {e}")),
    };
    let status = resp.status();
    let Ok(resp_bytes) = resp.bytes().await else {
        return LeaseFetchOutcome::Denied("failed reading lease response bytes".to_string());
    };
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) else {
        return LeaseFetchOutcome::Denied(format!("invalid JSON from seed-gate ({status})"));
    };
    if status == reqwest::StatusCode::UPGRADE_REQUIRED {
        return LeaseFetchOutcome::UpgradeRequired {
            min_version: body.get("min_version").and_then(|v| v.as_str()).map(str::to_string),
            release_url: body.get("release_url").and_then(|v| v.as_str()).map(str::to_string),
        };
    }
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("lease_denied");
    if !status.is_success() {
        if reason == "swarm_healthy" || reason == "r2_ops_budget_exceeded" {
            return LeaseFetchOutcome::RedirectToPeers {
                reason: reason.to_string(),
                peers: parse_active_peers_from_json(&body),
            };
        }
        return LeaseFetchOutcome::Denied(format!("seed-gate lease denied ({status} {reason})"));
    }
    let Some(presigned_url) = body
        .get("presigned_url")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return LeaseFetchOutcome::Denied("seed-gate response missing presigned_url".to_string());
    };
    let outboard_url = body
        .get("outboard_presigned_url")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let expires_at = body
        .get("expires_at_utc")
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    LeaseFetchOutcome::Granted {
        presigned_url,
        outboard_url,
        expires_at,
    }
}

fn claim_contiguous_piece_run(
    local_pieces: &[bool],
    inflight: &mut HashSet<usize>,
    max_pieces: usize,
) -> Option<(usize, usize)> {
    let cap = max_pieces.max(1);
    let start = (0..local_pieces.len()).find(|i| !local_pieces[*i] && !inflight.contains(i))?;
    let mut end = start;
    inflight.insert(start);
    while (end - start + 1) < cap && (end + 1) < local_pieces.len() {
        let next = end + 1;
        if !local_pieces[next] && !inflight.contains(&next) {
            inflight.insert(next);
            end = next;
        } else {
            break;
        }
    }
    Some((start, end))
}

const WEBSEED_WRITE_BATCH_BYTES: usize = 4 * 1024 * 1024; // 256 x 16 KiB BAO chunk groups

#[allow(clippy::too_many_arguments)]
async fn fetch_webseed_coalesced_range(
    client: &reqwest::Client,
    blob_store: &crate::blob_store::BlobStore,
    root: [u8; 32],
    total_size: u64,
    data_url: &str,
    use_outboard: bool,
    start_byte: u64,
    end_byte_incl: u64,
    t_start: std::time::Instant,
    last_ws_progress_ms: Arc<AtomicU64>,
    ws_streamed_bytes: Arc<AtomicU64>,
    progress_sink: Option<Arc<RwLock<SyncJobStatus>>>,
) -> std::result::Result<(u64, usize), (Option<reqwest::StatusCode>, anyhow::Error)> {
    let range_hdr = format!("bytes={start_byte}-{end_byte_incl}");
    let expected_len = (end_byte_incl - start_byte + 1) as usize;
    let mut resp = client
        .get(data_url)
        .header(reqwest::header::RANGE, &range_hdr)
        .send()
        .await
        .map_err(|e| (None, anyhow::anyhow!("HTTP Range GET failed ({range_hdr}): {e}")))?;
    let status = resp.status();
    if status != reqwest::StatusCode::PARTIAL_CONTENT && status != reqwest::StatusCode::OK {
        return Err((
            Some(status),
            anyhow::anyhow!("HTTP Range GET returned {status} for {range_hdr}"),
        ));
    }
    let full_body_response = status == reqwest::StatusCode::OK && start_byte > 0;
    let mut buf = Vec::with_capacity(WEBSEED_WRITE_BATCH_BYTES + 65_536);
    let mut skip_remaining = if full_body_response { start_byte } else { 0 };
    let mut write_off = start_byte;
    let mut written_end = start_byte;
    let mut rx_bytes = 0u64;

    let bump_progress = |added: u64| {
        let now_ms = t_start.elapsed().as_millis() as u64;
        last_ws_progress_ms.fetch_max(now_ms, Ordering::Relaxed);
        let total_ws = ws_streamed_bytes.fetch_add(added, Ordering::Relaxed) + added;
        if let Some(ref sink) = progress_sink {
            if let Ok(mut guard) = sink.write() {
                if total_ws > guard.bytes_downloaded {
                    guard.bytes_downloaded = total_ws;
                }
                let elapsed_s = t_start.elapsed().as_secs_f64().max(0.01);
                guard.throughput_kib_s =
                    (((guard.bytes_downloaded as f64) / 1024.0) / elapsed_s * 100.0).round() / 100.0;
                guard.updated_at = chrono::Utc::now().to_rfc3339();
            }
        }
    };

    let flush_partial_best_effort = |bs: &crate::blob_store::BlobStore, end_off: u64| {
        let bs_c = bs.clone();
        async move {
            if end_off > start_byte && use_outboard {
                let span = end_off - start_byte;
                let _ = tokio::task::spawn_blocking(move || {
                    bs_c.flush_raw_range_commit(&root, total_size, Some((start_byte, span)))
                })
                .await;
            }
        }
    };

    while rx_bytes < expected_len as u64 {
        let maybe_chunk = match resp.chunk().await {
            Ok(c) => c,
            Err(e) => {
                flush_partial_best_effort(blob_store, written_end).await;
                return Err((Some(status), anyhow::anyhow!("HTTP stream read error: {e}")));
            }
        };
        let Some(chunk) = maybe_chunk else {
            break;
        };
        let mut slice: &[u8] = &chunk;
        if skip_remaining > 0 {
            let take = skip_remaining.min(slice.len() as u64) as usize;
            skip_remaining -= take as u64;
            slice = &slice[take..];
        }
        let need = (expected_len as u64).saturating_sub(rx_bytes) as usize;
        if slice.len() > need {
            slice = &slice[..need];
        }
        if slice.is_empty() {
            continue;
        }
        buf.extend_from_slice(slice);
        rx_bytes += slice.len() as u64;

        if buf.len() >= WEBSEED_WRITE_BATCH_BYTES {
            let batch_len = (buf.len() / BAO_CHUNK_GROUP_BYTES) * BAO_CHUNK_GROUP_BYTES;
            if batch_len > 0 {
                let frame: Vec<u8> = buf.drain(..batch_len).collect();
                let bs = blob_store.clone();
                let off = write_off;
                let frame_len = frame.len() as u64;
                let res = tokio::task::spawn_blocking(move || -> Result<()> {
                    if use_outboard {
                        let _ = bs.write_raw_range_verified_nosync(&root, total_size, off, &frame)?;
                    } else {
                        bs.write_raw_range_unverified_nosync(&root, total_size, off, &frame)?;
                    }
                    Ok(())
                })
                .await;
                match res {
                    Ok(Ok(())) => {
                        write_off += frame_len;
                        written_end = write_off;
                        bump_progress(frame_len);
                    }
                    Ok(Err(e)) => {
                        flush_partial_best_effort(blob_store, written_end).await;
                        return Err((Some(status), e));
                    }
                    Err(e) => {
                        flush_partial_best_effort(blob_store, written_end).await;
                        return Err((Some(status), anyhow::anyhow!("webseed write join error: {e}")));
                    }
                }
            }
        }
    }

    if !buf.is_empty() {
        let tail = std::mem::take(&mut buf);
        let tail_len = tail.len() as u64;
        let bs = blob_store.clone();
        let off = write_off;
        let res = tokio::task::spawn_blocking(move || -> Result<()> {
            if use_outboard {
                let _ = bs.write_raw_range_verified_nosync(&root, total_size, off, &tail)?;
            } else {
                bs.write_raw_range_unverified_nosync(&root, total_size, off, &tail)?;
            }
            Ok(())
        })
        .await;
        match res {
            Ok(Ok(())) => {
                write_off += tail_len;
                written_end = write_off;
                bump_progress(tail_len);
            }
            Ok(Err(e)) => {
                flush_partial_best_effort(blob_store, written_end).await;
                return Err((Some(status), e));
            }
            Err(e) => {
                flush_partial_best_effort(blob_store, written_end).await;
                return Err((Some(status), anyhow::anyhow!("webseed tail join error: {e}")));
            }
        }
    }

    if rx_bytes as usize != expected_len {
        flush_partial_best_effort(blob_store, written_end).await;
        return Err((
            Some(status),
            anyhow::anyhow!(
                "short HTTP Range body for {range_hdr}: got {rx_bytes}, expected {expected_len}"
            ),
        ));
    }

    let bs = blob_store.clone();
    let verified_range = if use_outboard {
        Some((start_byte, rx_bytes))
    } else {
        None
    };
    let newly_verified = tokio::task::spawn_blocking(move || {
        bs.flush_raw_range_commit(&root, total_size, verified_range)
    })
    .await
    .map_err(|e| (Some(status), anyhow::anyhow!("webseed commit join error: {e}")))?
    .map_err(|e| (Some(status), e))?;

    Ok((rx_bytes, newly_verified))
}

/// Downloads a blob via pipelined P2P Iroh QUIC swarm with an optional concurrent BEP-19
/// HTTP Range WebSeed worker (Seed-Gate R2 presigned leases or LAN/Archive.org direct HTTP 206).
#[allow(clippy::too_many_arguments)]
pub async fn download_hybrid_swarm_blob_with_progress(
    router: &MeshRouter,
    discovery: &dyn PeerDiscovery,
    root: [u8; 32],
    total_size: u64,
    origin_peer_id: Option<EndpointId>,
    cfg: SwarmConfig,
    webseed: Option<WebSeedConfig>,
    progress_sink: Option<Arc<RwLock<SyncJobStatus>>>,
) -> Result<(SwarmTelemetry, Vec<SchedulerPhase>)> {
    let t_start = std::time::Instant::now();
    {
        let bs = router.blob_store.clone();
        tokio::task::spawn_blocking(move || bs.init_partial(&root, total_size))
            .await
            .map_err(|e| anyhow::anyhow!("init_partial join: {e}"))??;
    }

    let peers = discovery.discover_peers(root).await;
    if peers.is_empty() && webseed.is_none() {
        bail!("no peers or WebSeed source discovered for swarm {}", hex::encode(root));
    }
    let mut initial_relayed_flags: Vec<bool> = Vec::with_capacity(peers.len());
    for p in &peers {
        router.register_peer(p.clone());
        let is_rel = router
            .cached_peer_is_relayed(p.id)
            .await
            .unwrap_or_else(|| endpoint_addr_is_relay_only(p));
        initial_relayed_flags.push(is_rel);
    }
    let all_peers_relayed = !peers.is_empty() && initial_relayed_flags.iter().all(|&r| r);
    let piece_size = select_adaptive_piece_size(cfg.piece_size_bytes, all_peers_relayed);

    let bootstrap_ids: Vec<EndpointId> = peers.iter().map(|p| p.id).collect();
    let topic_id = TopicId::from_bytes(root);
    let gossip_sub = if !bootstrap_ids.is_empty() {
        router.gossip.subscribe(topic_id, bootstrap_ids).await.ok()
    } else {
        None
    };
    let (gossip_tx, mut gossip_rx) = match gossip_sub {
        Some(t) => {
            let (tx, rx) = t.split();
            (Some(tx), Some(rx))
        }
        None => (None, None),
    };

    let mut coord = SwarmCoordinator::new(
        root,
        total_size,
        piece_size,
        cfg.endgame_threshold_pct,
        origin_peer_id,
        router.custom_relay_url.clone(),
        router.custom_alpn.clone(),
    );

    let initial_bf = {
        let bs = router.blob_store.clone();
        tokio::task::spawn_blocking(move || bs.load_bitfield(&root))
            .await
            .map_err(|e| anyhow::anyhow!("load_bitfield join: {e}"))??
            .to_piece_bitfield(piece_size)
    };
    let skipped_verified_pieces = initial_bf.iter().filter(|&&b| b).count();
    coord.set_local_bitfield(initial_bf.clone());

    let mut peer_contribs: BTreeMap<String, u64> = BTreeMap::new();
    let mut path_kinds_set: HashSet<String> = HashSet::new();
    let mut last_rtt_ms: Option<f64> = None;
    let mut bytes_downloaded_this_job: u64 = 0;

    if let Some(ref sink) = progress_sink {
        let mut guard = sink.write().unwrap();
        guard.pieces_total = coord.num_pieces;
        guard.pieces_done = skipped_verified_pieces;
        guard.skipped_verified_pieces = skipped_verified_pieces;
        guard.progress_pct = if coord.num_pieces == 0 {
            100.0
        } else {
            (skipped_verified_pieces as f64 / coord.num_pieces as f64) * 100.0
        };
        guard.updated_at = chrono::Utc::now().to_rfc3339();
    }

    if let Some(ref tx) = gossip_tx {
        let bf_msg = SwarmGossipMessage::Bitfield {
            peer_id: router.endpoint.id(),
            piece_size_bytes: piece_size,
            total_bytes: total_size,
            bitmap: encode_piece_bitmap(&initial_bf),
        };
        if let Ok(encoded) = serde_json::to_vec(&bf_msg) {
            let _ = tx.broadcast(Bytes::from(encoded)).await;
        }
    }

    let full_bits = vec![true; coord.num_pieces];
    for (p, is_rel) in peers.into_iter().zip(initial_relayed_flags) {
        let pid = p.id;
        coord.upsert_peer_bitfield(p, full_bits.clone());
        coord.mark_peer_relayed(pid, is_rel);
    }

    type P2pTaskOutput = (
        TaskId,
        usize,
        EndpointId,
        std::time::Instant,
        Result<(u64, usize, String, Option<f64>)>,
    );
    type WsTaskOutput = (
        TaskId,
        usize,
        usize,
        std::result::Result<(u64, usize), (Option<reqwest::StatusCode>, anyhow::Error)>,
    );

    let mut p2p_inflight: HashSet<usize> = HashSet::new();
    let mut p2p_inflight_peers: HashMap<usize, HashSet<EndpointId>> = HashMap::new();
    let mut p2p_inflight_started: HashMap<usize, std::time::Instant> = HashMap::new();
    let mut p2p_tracker = P2pInflightTracker::default();
    let mut ws_inflight: HashSet<usize> = HashSet::new();
    let mut ws_handles: HashMap<TaskId, (usize, usize, AbortHandle)> = HashMap::new();
    let mut p2p_set: JoinSet<P2pTaskOutput> = JoinSet::new();
    let mut ws_set: JoinSet<WsTaskOutput> = JoinSet::new();

    let http_client = crate::bootstrap_client::build_streaming_tls_http_client(
        Duration::from_secs(15),
        Duration::from_secs(45),
    )
    .ok();
    let mut ws_active = webseed.is_some() && http_client.is_some();
    let mut ws_data_url = webseed.as_ref().and_then(|w| w.direct_data_url.clone());
    let mut ws_outboard_url = webseed.as_ref().and_then(|w| w.direct_outboard_url.clone());
    let mut ws_lease_expires: Option<chrono::DateTime<Utc>> = None;
    let mut ws_outboard_ready = false;
    let mut ws_used_unverified_raw = false;
    let mut ws_failures: usize = 0;
    let mut ws_needs_lease = webseed
        .as_ref()
        .map(|w| w.direct_data_url.is_none() && w.seed_gate_url.is_some())
        .unwrap_or(false);
    let ws_pieces_per_req = (cfg.r2_range_chunk_bytes / piece_size).max(1);
    let ws_max_streams = cfg.r2_max_concurrent_streams.clamp(1, 8);
    let last_ws_progress_ms = Arc::new(AtomicU64::new(0));
    let ws_streamed_bytes = Arc::new(AtomicU64::new(0));
    let last_p2p_progress_ms = Arc::new(AtomicU64::new(0));

    let mut consecutive_failures: usize = 0;
    let mut last_error_msg: Option<String> = None;
    let mut last_progress_at = std::time::Instant::now();
    let stall_timeout = Duration::from_secs(cfg.stall_timeout_s.max(15));
    let root_hex = hex::encode(root);

    while coord.current_phase() != SchedulerPhase::Complete {
        if ws_active {
            let expiring_soon = ws_lease_expires
                .map(|exp| Utc::now() + chrono::Duration::seconds(120) >= exp)
                .unwrap_or(false);
            if (ws_needs_lease || expiring_soon)
                && webseed.as_ref().and_then(|w| w.seed_gate_url.as_ref()).is_some()
            {
                if let (Some(ref client), Some(ref ws_cfg)) = (&http_client, &webseed) {
                    let sg_url = ws_cfg.seed_gate_url.as_deref().unwrap_or_default();
                    let fname = ws_cfg
                        .seed_gate_filename
                        .clone()
                        .unwrap_or_else(|| format!("{root_hex}.zim"));
                    match request_seed_gate_lease_detailed(
                        client,
                        router.endpoint.secret_key(),
                        sg_url,
                        &fname,
                        &root_hex,
                        ws_cfg.seed_gate_invite_token.as_deref(),
                        ws_cfg.seed_gate_relay_url.as_deref(),
                    )
                    .await
                    {
                        LeaseFetchOutcome::Granted {
                            presigned_url,
                            outboard_url,
                            expires_at,
                        } => {
                            ws_data_url = Some(presigned_url);
                            if outboard_url.is_some() {
                                ws_outboard_url = outboard_url;
                                ws_outboard_ready = false;
                            }
                            ws_lease_expires = expires_at;
                            ws_needs_lease = false;
                            ws_failures = 0;
                        }
                        LeaseFetchOutcome::RedirectToPeers { reason, peers: new_peers } => {
                            tracing::info!("Seed-Gate redirected to P2P swarm ({reason}, {} peers)", new_peers.len());
                            for np in new_peers {
                                router.register_peer(np.clone());
                                coord.upsert_peer_bitfield(np, full_bits.clone());
                            }
                            ws_active = false;
                        }
                        LeaseFetchOutcome::UpgradeRequired { min_version, release_url } => {
                            tracing::warn!(
                                "Seed-Gate requires client upgrade (min_version={min_version:?}, release_url={release_url:?}); continuing via P2P only"
                            );
                            ws_active = false;
                        }
                        LeaseFetchOutcome::Denied(err) => {
                            ws_failures += 1;
                            last_error_msg = Some(err.clone());
                            if ws_failures >= 3 {
                                tracing::warn!("Disabling WebSeed after repeated lease errors: {err}");
                                ws_active = false;
                            } else {
                                let backoff_ms = (250u64 << ws_failures.min(4))
                                    + (rand::random::<u64>() % 150);
                                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            }
                        }
                    }
                }
            }
        }

        if ws_active && !ws_outboard_ready {
            if let (Some(ref client), Some(ref ob_url)) = (&http_client, &ws_outboard_url) {
                if let Ok(resp) = client.get(ob_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(ob_bytes) = resp.bytes().await {
                            let bs = router.blob_store.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                bs.install_outboard_bytes(&root, total_size, &ob_bytes).is_ok()
                            })
                            .await
                            .unwrap_or(false);
                            if ok {
                                ws_outboard_ready = true;
                            }
                        }
                    }
                }
                if !ws_outboard_ready {
                    ws_outboard_url = None;
                }
            }
        }

        let mut combined_inflight: HashSet<usize> = p2p_inflight.union(&ws_inflight).copied().collect();
        while let Some((phase, piece_idx, target_peers)) = coord.next_piece_plan_adaptive(
            &combined_inflight,
            cfg.max_per_peer_inflight.max(1),
            cfg.lan_max_per_peer_inflight.max(1),
            cfg.lan_max_rtt_ms as f64,
            cfg.endgame_hedge_peers,
        ) {
            combined_inflight.insert(piece_idx);
            let (offset, len) = coord.piece_byte_range(piece_idx);
            if phase == SchedulerPhase::Endgame && target_peers.len() >= 2 {
                for p in target_peers.iter().take(cfg.endgame_hedge_peers.max(2)) {
                    let peer = p.clone();
                    let pid = peer.id;
                    let r = router.clone();
                    let prio = cfg.priority;
                    let hb = last_p2p_progress_ms.clone();
                    let handle = p2p_set.spawn(async move {
                        let task_id = tokio::task::id();
                        let piece_t0 = std::time::Instant::now();
                        let res = r
                            .fetch_verified_bao_range_detailed_with_progress(
                                peer,
                                &root,
                                offset,
                                len,
                                prio,
                                Some((t_start, hb)),
                            )
                            .await;
                        (task_id, piece_idx, pid, piece_t0, res)
                    });
                    p2p_tracker.register(
                        piece_idx,
                        pid,
                        handle,
                        &mut coord,
                        &mut p2p_inflight,
                        &mut p2p_inflight_peers,
                        &mut p2p_inflight_started,
                    );
                }
                break;
            } else {
                let p = target_peers[0].clone();
                let pid = p.id;
                let r = router.clone();
                let prio = cfg.priority;
                let hb = last_p2p_progress_ms.clone();
                let handle = p2p_set.spawn(async move {
                    let task_id = tokio::task::id();
                    let piece_t0 = std::time::Instant::now();
                    let res = r
                        .fetch_verified_bao_range_detailed_with_progress(
                            p,
                            &root,
                            offset,
                            len,
                            prio,
                            Some((t_start, hb)),
                        )
                        .await;
                    (task_id, piece_idx, pid, piece_t0, res)
                });
                p2p_tracker.register(
                    piece_idx,
                    pid,
                    handle,
                    &mut coord,
                    &mut p2p_inflight,
                    &mut p2p_inflight_peers,
                    &mut p2p_inflight_started,
                );
            }
        }

        // Endgame straggler stealing: when 0 unassigned pieces remain and a healthy peer is
        // idle, immediately hedge slow/pinned in-flight pieces onto the idle fast peer.
        while let Some((piece_idx, hedge_peer)) = coord.next_straggler_hedge_plan(
            &p2p_inflight_peers,
            &p2p_inflight_started,
            &ws_inflight,
            cfg.max_per_peer_inflight.max(1),
            cfg.lan_max_per_peer_inflight.max(1),
            cfg.lan_max_rtt_ms as f64,
            cfg.endgame_hedge_peers.max(2),
        ) {
            let pid = hedge_peer.id;
            let (offset, len) = coord.piece_byte_range(piece_idx);
            let r = router.clone();
            let prio = cfg.priority;
            let hb = last_p2p_progress_ms.clone();
            let handle = p2p_set.spawn(async move {
                let task_id = tokio::task::id();
                let piece_t0 = std::time::Instant::now();
                let res = r
                    .fetch_verified_bao_range_detailed_with_progress(
                        hedge_peer,
                        &root,
                        offset,
                        len,
                        prio,
                        Some((t_start, hb)),
                    )
                    .await;
                (task_id, piece_idx, pid, piece_t0, res)
            });
            p2p_tracker.register(
                piece_idx,
                pid,
                handle,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        // Give healthy LAN mDNS / private-LAN peers priority over R2 WebSeed so local LAN
        // transfers carry the download first without wasting WAN egress, falling back seamlessly
        // to WebSeed if LAN peers fail or stall.
        let has_private_lan_peer = path_kinds_set.contains("lan_mdns")
            || coord.peers.values().any(|ps| {
                ps.addr.addrs.iter().any(|a| match a {
                    iroh::TransportAddr::Ip(sock) => {
                        let ip = sock.ip();
                        !ip.is_loopback() && crate::policy::is_lan_or_local_ip(ip)
                    }
                    _ => false,
                })
            });
        let p2p_hb_ms = last_p2p_progress_ms.load(Ordering::Relaxed);
        let elapsed_ms = t_start.elapsed().as_millis() as u64;
        let p2p_recent_ok =
            p2p_hb_ms > 0 && elapsed_ms.saturating_sub(p2p_hb_ms) <= 1500;
        let defer_webseed_for_lan = has_private_lan_peer
            && consecutive_failures == 0
            && !p2p_set.is_empty()
            && (elapsed_ms < 1200 || p2p_recent_ok);

        if ws_active && !defer_webseed_for_lan && ws_set.len() < ws_max_streams {
            if let (Some(ref client), Some(ref data_url)) = (&http_client, &ws_data_url) {
                while ws_set.len() < ws_max_streams {
                    let Some((start_p, end_p)) = claim_contiguous_piece_run(
                        &coord.local_pieces,
                        &mut combined_inflight,
                        ws_pieces_per_req,
                    ) else {
                        break;
                    };
                    for p_idx in start_p..=end_p {
                        ws_inflight.insert(p_idx);
                    }
                    let start_byte = (start_p as u64) * (piece_size as u64);
                    let end_byte_incl = (((end_p + 1) as u64) * (piece_size as u64))
                        .min(total_size)
                        .saturating_sub(1);
                    let cl = client.clone();
                    let bs = router.blob_store.clone();
                    let url = data_url.clone();
                    let use_ob = ws_outboard_ready;
                    let hb = last_ws_progress_ms.clone();
                    let sb = ws_streamed_bytes.clone();
                    let ps = progress_sink.clone();
                    let ws_handle = ws_set.spawn(async move {
                        let task_id = tokio::task::id();
                        let res = fetch_webseed_coalesced_range(
                            &cl,
                            &bs,
                            root,
                            total_size,
                            &url,
                            use_ob,
                            start_byte,
                            end_byte_incl,
                            t_start,
                            hb,
                            sb,
                            ps,
                        )
                        .await;
                        (task_id, start_p, end_p, res)
                    });
                    ws_handles.insert(ws_handle.id(), (start_p, end_p, ws_handle));
                }
            }
        }

        if p2p_set.is_empty() && ws_set.is_empty() {
            if !ws_active || !ws_needs_lease {
                break;
            }
            continue;
        }

        let effective_idle = compute_effective_stall_idle(
            t_start,
            last_progress_at,
            last_ws_progress_ms.load(Ordering::Relaxed),
            last_p2p_progress_ms.load(Ordering::Relaxed),
        );
        let remaining_stall = stall_timeout.saturating_sub(effective_idle);
        if remaining_stall.is_zero() {
            last_error_msg = Some(format!(
                "swarm stalled with no verified progress for {}s",
                cfg.stall_timeout_s
            ));
            break;
        }

        tokio::select! {
            Some(joined) = p2p_set.join_next(), if !p2p_set.is_empty() => {
                match joined {
                    Ok((task_id, piece_idx, pid, piece_t0, outcome)) => {
                        p2p_tracker.on_task_finished(
                            task_id,
                            piece_idx,
                            pid,
                            &mut coord,
                            &mut p2p_inflight,
                            &mut p2p_inflight_peers,
                            &mut p2p_inflight_started,
                        );
                        match outcome {
                            Ok((_sz, _groups, path_kind, rtt_ms)) => {
                                let was_done = coord.local_pieces.get(piece_idx).copied().unwrap_or(false);
                                let (_, len) = coord.piece_byte_range(piece_idx);
                                coord.record_peer_transfer_sample(
                                    pid,
                                    &path_kind,
                                    len,
                                    piece_t0.elapsed().as_secs_f64(),
                                );
                                if was_done {
                                    coord.endgame_duplicate_bytes = coord.endgame_duplicate_bytes.saturating_add(len);
                                } else {
                                    consecutive_failures = 0;
                                    last_progress_at = std::time::Instant::now();
                                    // Immediately abort all losing in-flight sibling P2P tasks for this
                                    // piece (dropping their QUIC RecvStream emits STOP_SENDING).
                                    p2p_tracker.abort_piece(
                                        piece_idx,
                                        &mut coord,
                                        &mut p2p_inflight,
                                        &mut p2p_inflight_peers,
                                        &mut p2p_inflight_started,
                                    );
                                    coord.mark_local_have(piece_idx, Some(pid), len);
                                    abort_satisfied_webseed_tasks(
                                        &mut ws_handles,
                                        &mut ws_inflight,
                                        &coord.local_pieces,
                                    );
                                    bytes_downloaded_this_job += len;
                                    *peer_contribs.entry(pid.to_string()).or_insert(0) += len;
                                    path_kinds_set.insert(path_kind);
                                    if let Some(rtt) = rtt_ms {
                                        last_rtt_ms = Some(rtt);
                                        coord.record_peer_rtt(pid, rtt);
                                    }
                                    if let Some(ref tx) = gossip_tx {
                                        let have_msg = SwarmGossipMessage::Have {
                                            peer_id: router.endpoint.id(),
                                            piece_idx,
                                        };
                                        if let Ok(encoded) = serde_json::to_vec(&have_msg) {
                                            let _ = tx.broadcast(Bytes::from(encoded)).await;
                                        }
                                    }
                                    update_job_progress(
                                        &progress_sink,
                                        &coord,
                                        bytes_downloaded_this_job,
                                        &peer_contribs,
                                        &path_kinds_set,
                                        last_rtt_ms,
                                        t_start,
                                    );
                                }
                            }
                            Err(e) => {
                                consecutive_failures += 1;
                                let msg = e.to_string();
                                last_error_msg = Some(msg.clone());
                                coord.record_peer_failure(pid);
                                router.invalidate_peer_connection(pid).await;
                                let refreshed = discovery.discover_peers(root).await;
                                for rp in refreshed {
                                    router.register_peer(rp.clone());
                                    coord.upsert_peer_bitfield(rp, full_bits.clone());
                                }
                                let local_terminal = msg.contains("local 429 QUOTA_EXHAUSTED")
                                    || msg.contains("local 503 SCHEDULE_PAUSED");
                                if local_terminal {
                                    p2p_set.abort_all();
                                    ws_set.abort_all();
                                    p2p_tracker.release_all_remaining(
                                        &mut coord,
                                        &mut p2p_inflight,
                                        &mut p2p_inflight_peers,
                                        &mut p2p_inflight_started,
                                    );
                                    ws_handles.clear();
                                    ws_inflight.clear();
                                    drop(gossip_tx);
                                    drop(gossip_rx);
                                    bail!(msg);
                                }
                                if !ws_active && consecutive_failures >= coord.peers.len().max(1) * 4 {
                                    // Drain any already-in-flight valid piece responses so verified chunks
                                    // are preserved on disk for seamless resume after 429/503/network errors.
                                    while let Ok(Some(joined_drain)) =
                                        tokio::time::timeout(Duration::from_millis(500), p2p_set.join_next()).await
                                    {
                                        match joined_drain {
                                            Ok((d_tid, d_idx, d_pid, _dt0, d_out)) => {
                                                p2p_tracker.on_task_finished(
                                                    d_tid,
                                                    d_idx,
                                                    d_pid,
                                                    &mut coord,
                                                    &mut p2p_inflight,
                                                    &mut p2p_inflight_peers,
                                                    &mut p2p_inflight_started,
                                                );
                                                if d_out.is_ok() {
                                                    let (_, len) = coord.piece_byte_range(d_idx);
                                                    if !coord.local_pieces.get(d_idx).copied().unwrap_or(false) {
                                                        p2p_tracker.abort_piece(
                                                            d_idx,
                                                            &mut coord,
                                                            &mut p2p_inflight,
                                                            &mut p2p_inflight_peers,
                                                            &mut p2p_inflight_started,
                                                        );
                                                        coord.mark_local_have(d_idx, Some(d_pid), len);
                                                    }
                                                }
                                            }
                                            Err(join_err) => {
                                                p2p_tracker.on_task_error(
                                                    join_err.id(),
                                                    join_err.is_cancelled(),
                                                    &mut coord,
                                                    &mut p2p_inflight,
                                                    &mut p2p_inflight_peers,
                                                    &mut p2p_inflight_started,
                                                );
                                            }
                                        }
                                    }
                                    p2p_set.abort_all();
                                    p2p_tracker.release_all_remaining(
                                        &mut coord,
                                        &mut p2p_inflight,
                                        &mut p2p_inflight_peers,
                                        &mut p2p_inflight_started,
                                    );
                                    drop(gossip_tx);
                                    drop(gossip_rx);
                                    bail!(msg);
                                }
                            }
                        }
                    }
                    Err(join_err) => {
                        p2p_tracker.on_task_error(
                            join_err.id(),
                            join_err.is_cancelled(),
                            &mut coord,
                            &mut p2p_inflight,
                            &mut p2p_inflight_peers,
                            &mut p2p_inflight_started,
                        );
                    }
                }
            }
            Some(joined) = ws_set.join_next(), if !ws_set.is_empty() => {
                match joined {
                    Ok((ws_tid, start_p, end_p, outcome)) => {
                        ws_handles.remove(&ws_tid);
                        for p_idx in start_p..=end_p {
                            ws_inflight.remove(&p_idx);
                        }
                        match outcome {
                            Ok((rx_bytes, _vg)) => {
                                ws_failures = 0;
                                last_progress_at = std::time::Instant::now();
                                if !ws_outboard_ready {
                                    ws_used_unverified_raw = true;
                                }
                                bytes_downloaded_this_job += rx_bytes;
                                *peer_contribs.entry("webseed_http".to_string()).or_insert(0) += rx_bytes;
                                path_kinds_set.insert("http_range_webseed".to_string());
                                for p_idx in start_p..=end_p {
                                    if !coord.local_pieces[p_idx] {
                                        // Abort any redundant in-flight P2P tasks covering this piece.
                                        p2p_tracker.abort_piece(
                                            p_idx,
                                            &mut coord,
                                            &mut p2p_inflight,
                                            &mut p2p_inflight_peers,
                                            &mut p2p_inflight_started,
                                        );
                                        let (_, plen) = coord.piece_byte_range(p_idx);
                                        coord.mark_local_have(p_idx, None, plen);
                                    }
                                }
                                update_job_progress(
                                    &progress_sink,
                                    &coord,
                                    bytes_downloaded_this_job,
                                    &peer_contribs,
                                    &path_kinds_set,
                                    last_rtt_ms,
                                    t_start,
                                );
                            }
                            Err((status_opt, e)) => {
                                ws_failures += 1;
                                last_error_msg = Some(e.to_string());
                                if status_opt == Some(reqwest::StatusCode::FORBIDDEN)
                                    && webseed.as_ref().and_then(|w| w.seed_gate_url.as_ref()).is_some()
                                {
                                    ws_needs_lease = true;
                                } else if ws_failures >= 3 {
                                    tracing::warn!("Disabling WebSeed after {ws_failures} errors: {e}");
                                    ws_active = false;
                                }
                            }
                        }
                    }
                    Err(join_err) => {
                        if let Some((start_p, end_p, _)) = ws_handles.remove(&join_err.id()) {
                            for p_idx in start_p..=end_p {
                                ws_inflight.remove(&p_idx);
                            }
                        }
                    }
                }
            }
            ev_opt = async {
                match gossip_rx.as_mut() {
                    Some(rx) => rx.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(Ok(GossipEvent::Received(msg))) = ev_opt {
                    if let Ok(parsed) = serde_json::from_slice::<SwarmGossipMessage>(&msg.content) {
                        match parsed {
                            SwarmGossipMessage::Bitfield { peer_id, bitmap, .. } => {
                                let bits = decode_piece_bitmap(&bitmap, coord.num_pieces);
                                if let Some(existing) = coord.peers.get(&peer_id).map(|p| p.addr.clone()) {
                                    coord.upsert_peer_bitfield(existing, bits);
                                }
                            }
                            SwarmGossipMessage::Have { peer_id, piece_idx } => {
                                coord.mark_peer_have(peer_id, piece_idx);
                            }
                            SwarmGossipMessage::PeerAnnounce { addr } => {
                                router.register_peer(addr.clone());
                                coord.upsert_peer_bitfield(addr, full_bits.clone());
                            }
                        }
                    }
                }
            }
            _ = tokio::time::sleep(remaining_stall) => {
                // Re-check streaming heartbeats: if P2P 16 KiB chunks or WebSeed bytes
                // actively arrived during the sleep, reset the watchdog instead of stalling.
                let latest_idle = compute_effective_stall_idle(
                    t_start,
                    last_progress_at,
                    last_ws_progress_ms.load(Ordering::Relaxed),
                    last_p2p_progress_ms.load(Ordering::Relaxed),
                );
                if latest_idle < stall_timeout {
                    continue;
                }
                last_error_msg = Some(format!(
                    "swarm stalled with no verified progress for {}s",
                    cfg.stall_timeout_s
                ));
                break;
            }
        }
    }

    p2p_set.abort_all();
    ws_set.abort_all();

    // Drain aborted P2P tasks so every losing QUIC `RecvStream` is dropped immediately
    // (emitting `STOP_SENDING`), every `JoinError::is_cancelled()` increments
    // `endgame_cancelled_streams`, and all peer inflight counters settle cleanly to 0.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !p2p_set.is_empty() {
        let rem = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, p2p_set.join_next()).await {
            Ok(Some(Ok((task_id, piece_idx, pid, _piece_t0, outcome)))) => {
                p2p_tracker.on_task_finished(
                    task_id,
                    piece_idx,
                    pid,
                    &mut coord,
                    &mut p2p_inflight,
                    &mut p2p_inflight_peers,
                    &mut p2p_inflight_started,
                );
                if outcome.is_ok()
                    && coord.local_pieces.get(piece_idx).copied().unwrap_or(false)
                {
                    let (_, len) = coord.piece_byte_range(piece_idx);
                    coord.endgame_duplicate_bytes =
                        coord.endgame_duplicate_bytes.saturating_add(len);
                }
            }
            Ok(Some(Err(join_err))) => {
                p2p_tracker.on_task_error(
                    join_err.id(),
                    join_err.is_cancelled(),
                    &mut coord,
                    &mut p2p_inflight,
                    &mut p2p_inflight_peers,
                    &mut p2p_inflight_started,
                );
            }
            Ok(None) | Err(_) => break,
        }
    }
    p2p_tracker.release_all_remaining(
        &mut coord,
        &mut p2p_inflight,
        &mut p2p_inflight_peers,
        &mut p2p_inflight_started,
    );
    ws_handles.clear();
    ws_inflight.clear();
    drop(gossip_tx);
    drop(gossip_rx);

    if coord.current_phase() != SchedulerPhase::Complete {
        bail!(
            "{}",
            last_error_msg.unwrap_or_else(|| "swarm download incomplete".to_string())
        );
    }

    if ws_used_unverified_raw {
        let bs = router.blob_store.clone();
        tokio::task::spawn_blocking(move || bs.finalize_and_verify_raw(&root, total_size))
            .await
            .map_err(|e| anyhow::anyhow!("finalize join error: {e}"))??;
    }

    let phases = coord.phases_visited().to_vec();
    let telemetry = coord.telemetry(1);
    Ok((telemetry, phases))
}

fn update_job_progress(
    progress_sink: &Option<Arc<RwLock<SyncJobStatus>>>,
    coord: &SwarmCoordinator,
    bytes_downloaded_this_job: u64,
    peer_contribs: &BTreeMap<String, u64>,
    path_kinds_set: &HashSet<String>,
    last_rtt_ms: Option<f64>,
    t_start: std::time::Instant,
) {
    if let Some(ref sink) = progress_sink {
        let elapsed_s = t_start.elapsed().as_secs_f64().max(0.01);
        let tel = coord.telemetry(1);
        let mut guard = sink.write().unwrap();
        guard.pieces_done = coord.completed_count();
        guard.bytes_downloaded = bytes_downloaded_this_job;
        guard.progress_pct = if coord.num_pieces == 0 {
            100.0
        } else {
            ((guard.pieces_done as f64 / coord.num_pieces as f64) * 100.0 * 100.0).round() / 100.0
        };
        guard.throughput_kib_s =
            (((bytes_downloaded_this_job as f64) / 1024.0) / elapsed_s * 100.0).round() / 100.0;
        guard.phase = coord.current_phase();
        guard.phases_visited = coord.phases_visited().to_vec();
        guard.peer_contributions = peer_contribs.clone();
        guard.path_kinds = path_kinds_set.iter().cloned().collect();
        guard.path_kinds.sort();
        guard.observed_rtt_ms = last_rtt_ms;
        guard.origin_upload_ratio = tel.origin_upload_ratio;
        guard.endgame_duplicate_bytes = tel.endgame_duplicate_bytes;
        guard.updated_at = chrono::Utc::now().to_rfc3339();
    }
}

/// Download tier inside the 3-tier Seed-Gate waterfall (`Iroh Swarm -> R2 Seed-Gate -> Archive.org`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaterfallTier {
    IrohSwarm,
    R2SeedGate,
    ArchiveOrg,
}

/// Node transport policy controlling Tier 2 (`R2SeedGate`) eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaterfallPolicy {
    pub network_mode: crate::policy::NetworkMode,
    pub relay_mode: crate::policy::RelayModeConfig,
    pub is_mobile: bool,
}

impl WaterfallPolicy {
    pub fn tier2_allowed(&self) -> bool {
        !self.is_mobile
            && self.network_mode == crate::policy::NetworkMode::InternetMesh
            && self.relay_mode == crate::policy::RelayModeConfig::Default
    }
}

/// Per-tier transfer summary inside a waterfall execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaterfallTierSummary {
    pub tier: WaterfallTier,
    pub groups_requested: usize,
    pub groups_verified: usize,
    pub bytes_received: u64,
    pub error: Option<String>,
}

/// Aggregate result of a 3-tier waterfall pull sharing one `.data`/`.outboard`/`.bitfield` tracker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaterfallReport {
    pub blake3_root: String,
    pub total_size: u64,
    pub total_groups: usize,
    pub tiers_attempted: Vec<WaterfallTier>,
    pub tier2_skipped_reason: Option<String>,
    pub pre_existing_verified_groups: usize,
    pub downloaded_groups: usize,
    pub redownloaded_verified_groups: usize,
    pub complete: bool,
    pub tier_summaries: Vec<WaterfallTierSummary>,
}

/// Coordinates `Iroh Swarm -> R2 Seed-Gate -> Archive.org` pulls sharing one 3-file BAO `BlobStore`.
///
/// Guarantees:
/// - Skips `WaterfallTier::R2SeedGate` unconditionally for metered, non-default-relay, or mobile nodes.
/// - Queries `<root>.bitfield` before every tier attempt and fetches ONLY unverified `16 KiB` chunk groups
///   (`redownloaded_verified_groups == 0`).
pub struct WaterfallCoordinator {
    blob_store: crate::blob_store::BlobStore,
    root: [u8; 32],
    total_size: u64,
    policy: WaterfallPolicy,
}

impl WaterfallCoordinator {
    pub fn new(
        blob_store: crate::blob_store::BlobStore,
        root: [u8; 32],
        total_size: u64,
        policy: WaterfallPolicy,
    ) -> Self {
        Self {
            blob_store,
            root,
            total_size,
            policy,
        }
    }

    /// Returns ordered tiers allowed under `policy` and an optional explanation when Tier 2 is skipped.
    pub fn allowed_tiers(&self) -> (Vec<WaterfallTier>, Option<String>) {
        if self.policy.tier2_allowed() {
            (
                vec![
                    WaterfallTier::IrohSwarm,
                    WaterfallTier::R2SeedGate,
                    WaterfallTier::ArchiveOrg,
                ],
                None,
            )
        } else {
            let reason = if self.policy.is_mobile {
                "mobile client excluded from R2 Seed-Gate".to_string()
            } else if self.policy.network_mode != crate::policy::NetworkMode::InternetMesh {
                format!("network_mode {:?} excluded from R2 Seed-Gate", self.policy.network_mode)
            } else {
                format!("relay_mode {:?} excluded from R2 Seed-Gate", self.policy.relay_mode)
            };
            (
                vec![WaterfallTier::IrohSwarm, WaterfallTier::ArchiveOrg],
                Some(reason),
            )
        }
    }

    /// Returns the list of unverified `16 KiB` chunk-group indices from the shared `<root>.bitfield`.
    pub fn missing_group_indices(&self) -> Result<Vec<usize>> {
        self.blob_store.init_partial(&self.root, self.total_size)?;
        let bf = self.blob_store.load_bitfield(&self.root)?;
        Ok((0..bf.num_groups as usize)
            .filter(|&g| !bf.get(g))
            .collect())
    }

    /// Executes the 3-tier waterfall using caller-supplied chunk-group fetchers.
    /// Each fetcher receives `(tier, missing_groups)` and returns `(group_idx, bao_encoded_bytes)` pairs
    /// (or an error to trigger seamless fallback to the next tier while preserving verified `.bitfield` bits).
    pub fn pull_with_fetchers<F>(&self, mut fetch_tier: F) -> Result<WaterfallReport>
    where
        F: FnMut(WaterfallTier, &[usize]) -> Result<Vec<(usize, Vec<u8>)>>,
    {
        self.blob_store.init_partial(&self.root, self.total_size)?;
        let initial_bf = self.blob_store.load_bitfield(&self.root)?;
        let total_groups = initial_bf.num_groups as usize;
        let pre_existing_verified = initial_bf.verified_count();

        let (tiers, tier2_skipped_reason) = self.allowed_tiers();
        let mut tiers_attempted = Vec::new();
        let mut tier_summaries = Vec::new();
        let mut downloaded_groups = 0usize;
        let mut redownloaded_verified_groups = 0usize;

        for tier in tiers {
            let missing = self.missing_group_indices()?;
            if missing.is_empty() {
                break;
            }
            tiers_attempted.push(tier);
            let missing_set: HashSet<usize> = missing.iter().copied().collect();

            match fetch_tier(tier, &missing) {
                Ok(chunks) => {
                    let mut verified_this_tier = 0usize;
                    let mut bytes_this_tier = 0u64;
                    let mut tier_err: Option<String> = None;

                    for (g, encoded) in chunks {
                        if !missing_set.contains(&g) {
                            redownloaded_verified_groups += 1;
                            continue;
                        }
                        let offset = (g as u64) * (BAO_CHUNK_GROUP_BYTES as u64);
                        let len = (BAO_CHUNK_GROUP_BYTES as u64).min(self.total_size.saturating_sub(offset));
                        if len == 0 {
                            continue;
                        }
                        bytes_this_tier = bytes_this_tier.saturating_add(encoded.len() as u64);
                        match self.blob_store.decode_and_verify_bao_range(
                            &self.root,
                            self.total_size,
                            offset,
                            len,
                            &encoded,
                        ) {
                            Ok(newly) => {
                                verified_this_tier += newly;
                                downloaded_groups += newly;
                            }
                            Err(e) => {
                                tier_err = Some(e.to_string());
                            }
                        }
                    }

                    tier_summaries.push(WaterfallTierSummary {
                        tier,
                        groups_requested: missing.len(),
                        groups_verified: verified_this_tier,
                        bytes_received: bytes_this_tier,
                        error: tier_err,
                    });
                }
                Err(e) => {
                    tier_summaries.push(WaterfallTierSummary {
                        tier,
                        groups_requested: missing.len(),
                        groups_verified: 0,
                        bytes_received: 0,
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        let final_bf = self.blob_store.load_bitfield(&self.root)?;
        Ok(WaterfallReport {
            blake3_root: hex::encode(self.root),
            total_size: self.total_size,
            total_groups,
            tiers_attempted,
            tier2_skipped_reason,
            pre_existing_verified_groups: pre_existing_verified,
            downloaded_groups,
            redownloaded_verified_groups,
            complete: final_bf.is_complete(),
            tier_summaries,
        })
    }

    /// Executes live HTTP `206` Tier 2 (`R2SeedGate`) and/or Tier 3 (`ArchiveOrg`) pulls over the
    /// shared `<root>.data`/`.outboard`/`.bitfield` tracker. Prefers sibling `.outboard` for
    /// immediate per-`16 KiB` chunk verification and falls back to `write_raw_range_unverified` +
    /// `finalize_and_verify_raw` when `.outboard` returns `404`.
    pub async fn pull_http_tiers_async(
        &self,
        secret_key: &iroh::SecretKey,
        target: &HttpWaterfallTarget,
    ) -> Result<WaterfallReport> {
        self.blob_store.init_partial(&self.root, self.total_size)?;
        let initial_bf = self.blob_store.load_bitfield(&self.root)?;
        let total_groups = initial_bf.num_groups as usize;
        let pre_existing_verified = initial_bf.verified_count();

        let (tiers, tier2_skipped_reason) = self.allowed_tiers();
        let mut tiers_attempted = Vec::new();
        let mut tier_summaries = Vec::new();
        let mut downloaded_groups = 0usize;

        let client = crate::webpki_reqwest_client_builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("building waterfall HTTP client")?;

        for tier in tiers {
            if tier == WaterfallTier::IrohSwarm {
                continue;
            }
            let missing = self.missing_group_indices()?;
            if missing.is_empty() {
                break;
            }
            match tier {
                WaterfallTier::R2SeedGate => {
                    let Some(ref sg_url) = target.seed_gate_url else {
                        continue;
                    };
                    tiers_attempted.push(tier);
                    match request_seed_gate_lease_http(
                        &client,
                        secret_key,
                        sg_url,
                        &target.filename,
                        &hex::encode(self.root),
                        target.seed_token.as_deref(),
                        target.relay_url.as_deref(),
                    )
                    .await
                    {
                        Ok((presigned_url, outboard_url)) => {
                            let ob_url = outboard_url.or_else(|| target.outboard_url.clone());
                            match pull_http_range_with_outboard_fallback(
                                &client,
                                &self.blob_store,
                                &self.root,
                                self.total_size,
                                &presigned_url,
                                ob_url.as_deref(),
                                &missing,
                                target.chunk_span_bytes,
                            )
                            .await
                            {
                                Ok((verified_cnt, bytes_rx)) => {
                                    downloaded_groups += verified_cnt;
                                    tier_summaries.push(WaterfallTierSummary {
                                        tier,
                                        groups_requested: missing.len(),
                                        groups_verified: verified_cnt,
                                        bytes_received: bytes_rx,
                                        error: None,
                                    });
                                }
                                Err(e) => {
                                    tier_summaries.push(WaterfallTierSummary {
                                        tier,
                                        groups_requested: missing.len(),
                                        groups_verified: 0,
                                        bytes_received: 0,
                                        error: Some(e.to_string()),
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            tier_summaries.push(WaterfallTierSummary {
                                tier,
                                groups_requested: missing.len(),
                                groups_verified: 0,
                                bytes_received: 0,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                WaterfallTier::ArchiveOrg => {
                    let Some(ref arch_url) = target.archive_org_url else {
                        continue;
                    };
                    tiers_attempted.push(tier);
                    let ob_url = target
                        .outboard_url
                        .clone()
                        .unwrap_or_else(|| format!("{arch_url}.outboard"));
                    match pull_http_range_with_outboard_fallback(
                        &client,
                        &self.blob_store,
                        &self.root,
                        self.total_size,
                        arch_url,
                        Some(&ob_url),
                        &missing,
                        target.chunk_span_bytes,
                    )
                    .await
                    {
                        Ok((verified_cnt, bytes_rx)) => {
                            downloaded_groups += verified_cnt;
                            tier_summaries.push(WaterfallTierSummary {
                                tier,
                                groups_requested: missing.len(),
                                groups_verified: verified_cnt,
                                bytes_received: bytes_rx,
                                error: None,
                            });
                        }
                        Err(e) => {
                            tier_summaries.push(WaterfallTierSummary {
                                tier,
                                groups_requested: missing.len(),
                                groups_verified: 0,
                                bytes_received: 0,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                WaterfallTier::IrohSwarm => {}
            }
        }

        let final_bf = self.blob_store.load_bitfield(&self.root)?;
        Ok(WaterfallReport {
            blake3_root: hex::encode(self.root),
            total_size: self.total_size,
            total_groups,
            tiers_attempted,
            tier2_skipped_reason,
            pre_existing_verified_groups: pre_existing_verified,
            downloaded_groups,
            redownloaded_verified_groups: 0,
            complete: final_bf.is_complete(),
            tier_summaries,
        })
    }
}

/// Target descriptors for live Tier 2 (`R2SeedGate`) and Tier 3 (`ArchiveOrg`) HTTP `206` pulls.
#[derive(Debug, Clone)]
pub struct HttpWaterfallTarget {
    pub filename: String,
    pub seed_gate_url: Option<String>,
    pub seed_token: Option<String>,
    pub archive_org_url: Option<String>,
    pub outboard_url: Option<String>,
    pub relay_url: Option<String>,
    pub chunk_span_bytes: usize,
}

impl HttpWaterfallTarget {
    pub fn new(filename: impl Into<String>) -> Self {
        Self {
            filename: filename.into(),
            seed_gate_url: None,
            seed_token: None,
            archive_org_url: None,
            outboard_url: None,
            relay_url: None,
            chunk_span_bytes: crate::blob_store::DEFAULT_PIECE_SIZE_BYTES,
        }
    }
}

/// Signs a `POST /api/seed-gate/lease` request with `secret_key` and returns `(presigned_url, outboard_presigned_url)`.
pub async fn request_seed_gate_lease_http(
    client: &reqwest::Client,
    secret_key: &iroh::SecretKey,
    seed_gate_url: &str,
    filename: &str,
    blake3_root_hex: &str,
    invite_token: Option<&str>,
    relay_url: Option<&str>,
) -> Result<(String, Option<String>)> {
    let endpoint_id = hex::encode(secret_key.public().as_bytes());
    let mut nonce_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
    let mut req = crate::seed_gate::SeedGateLeaseRequest {
        endpoint_id,
        timestamp_utc: Utc::now().to_rfc3339(),
        nonce: hex::encode(nonce_bytes),
        network_mode: "internet_mesh".to_string(),
        relay_mode: "default".to_string(),
        requested_filename: filename.to_string(),
        requested_blake3_root: blake3_root_hex.to_string(),
        invite_token: invite_token.map(str::to_string),
        relay_url: relay_url.map(str::to_string),
        client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        signature_alg: String::new(),
        signature: String::new(),
    };
    crate::seed_gate::sign_lease_request(secret_key, &mut req)?;

    let lease_url = if seed_gate_url.trim_end_matches('/').ends_with("/api/seed-gate/lease") {
        seed_gate_url.to_string()
    } else {
        format!("{}/api/seed-gate/lease", seed_gate_url.trim_end_matches('/'))
    };
    let req_body = serde_json::to_string(&req)?;
    let resp = client
        .post(&lease_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(req_body)
        .send()
        .await
        .with_context(|| format!("POST {lease_url} failed"))?;
    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .await
        .context("reading seed-gate lease response bytes")?;
    let body: serde_json::Value = serde_json::from_slice(&resp_bytes)
        .context("decoding seed-gate lease response JSON")?;
    if !status.is_success() {
        let reason = body
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("lease_denied");
        bail!("seed-gate lease denied ({status} {reason})");
    }
    let presigned_url = body
        .get("presigned_url")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .context("seed-gate lease response missing presigned_url")?;
    let outboard_url = body
        .get("outboard_presigned_url")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok((presigned_url, outboard_url))
}

/// Groups contiguous missing `16 KiB` chunk-group indices into HTTP `Range` spans capped at `max_span_bytes`.
fn coalesce_missing_groups_to_spans(
    missing_groups: &[usize],
    total_size: u64,
    max_span_bytes: usize,
) -> Vec<(u64, u64)> {
    if missing_groups.is_empty() || total_size == 0 {
        return Vec::new();
    }
    let max_groups = (max_span_bytes / BAO_CHUNK_GROUP_BYTES).max(1);
    let mut sorted = missing_groups.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut spans = Vec::new();
    let mut run_start = sorted[0];
    let mut run_end = sorted[0];
    for &g in &sorted[1..] {
        let contiguous = g == run_end + 1;
        let within_cap = (g - run_start + 1) <= max_groups;
        if contiguous && within_cap {
            run_end = g;
        } else {
            let off = (run_start as u64) * (BAO_CHUNK_GROUP_BYTES as u64);
            let end_incl = (((run_end + 1) as u64) * (BAO_CHUNK_GROUP_BYTES as u64))
                .min(total_size)
                .saturating_sub(1);
            spans.push((off, end_incl));
            run_start = g;
            run_end = g;
        }
    }
    let off = (run_start as u64) * (BAO_CHUNK_GROUP_BYTES as u64);
    let end_incl = (((run_end + 1) as u64) * (BAO_CHUNK_GROUP_BYTES as u64))
        .min(total_size)
        .saturating_sub(1);
    spans.push((off, end_incl));
    spans
}

/// Pulls missing `16 KiB` groups over HTTP `206` from `data_url`.
/// If `outboard_url` returns `200 OK`, verifies every span immediately against `.outboard` (`UP-09`);
/// if `outboard_url` is `None` or returns `404`, falls back to `write_raw_range_unverified` +
/// `finalize_and_verify_raw` once all bytes are present.
#[allow(clippy::too_many_arguments)]
pub async fn pull_http_range_with_outboard_fallback(
    client: &reqwest::Client,
    blob_store: &crate::blob_store::BlobStore,
    root: &[u8; 32],
    total_size: u64,
    data_url: &str,
    outboard_url: Option<&str>,
    missing_groups: &[usize],
    chunk_span_bytes: usize,
) -> Result<(usize, u64)> {
    let mut use_outboard = false;
    if let Some(ob_url) = outboard_url {
        if let Ok(resp) = client.get(ob_url).send().await {
            if resp.status().is_success() {
                let ob_bytes = resp.bytes().await?;
                if blob_store
                    .install_outboard_bytes(root, total_size, &ob_bytes)
                    .is_ok()
                {
                    use_outboard = true;
                }
            } else if resp.status() != reqwest::StatusCode::NOT_FOUND {
                bail!("unexpected outboard HTTP status {} for {}", resp.status(), ob_url);
            }
        }
    }

    let spans = coalesce_missing_groups_to_spans(missing_groups, total_size, chunk_span_bytes);
    let mut total_rx = 0u64;
    let mut newly_verified = 0usize;

    for (start, end_incl) in spans {
        let expected_len = (end_incl - start + 1) as usize;
        let range_hdr = format!("bytes={start}-{end_incl}");
        let resp = client
            .get(data_url)
            .header(reqwest::header::RANGE, &range_hdr)
            .send()
            .await
            .with_context(|| format!("HTTP Range GET {data_url} ({range_hdr}) failed"))?;
        let status = resp.status();
        if status != reqwest::StatusCode::PARTIAL_CONTENT && status != reqwest::StatusCode::OK {
            bail!("HTTP Range GET {data_url} returned {status}");
        }
        let body = resp.bytes().await?;
        let slice: &[u8] = if status == reqwest::StatusCode::OK && body.len() as u64 == total_size {
            let s = start as usize;
            let e = (end_incl + 1) as usize;
            &body[s..e]
        } else {
            &body[..]
        };
        if slice.len() != expected_len {
            bail!(
                "HTTP Range length mismatch for {range_hdr}: expected {expected_len}, got {}",
                slice.len()
            );
        }
        total_rx = total_rx.saturating_add(slice.len() as u64);

        if use_outboard {
            newly_verified += blob_store.write_raw_range_verified_against_outboard(
                root,
                total_size,
                start,
                slice,
            )?;
        } else {
            blob_store.write_raw_range_unverified(root, total_size, start, slice)?;
        }
    }

    if !use_outboard {
        let meta = blob_store.finalize_and_verify_raw(root, total_size)?;
        newly_verified = meta.verified_groups;
    }

    Ok((newly_verified, total_rx))
}

/// Assigns `0..num_chunks` round-robin across `receiver_count` receivers so an origin
/// uploads each `16 KiB` BAO chunk group at most once during the initial rally seed stripe.
pub fn build_disjoint_chunk_stripes(num_chunks: usize, receiver_count: usize) -> Vec<Vec<usize>> {
    if receiver_count == 0 {
        return Vec::new();
    }
    let mut stripes = vec![Vec::new(); receiver_count];
    for chunk_idx in 0..num_chunks {
        stripes[chunk_idx % receiver_count].push(chunk_idx);
    }
    stripes
}

/// Selects the least-loaded non-self receiver that already holds `chunk_idx` (rarest/load-balanced).
pub fn select_rally_peer_for_chunk(
    receiver_idx: usize,
    chunk_idx: usize,
    peer_has: &[Vec<bool>],
    peer_upload_load: &[u64],
) -> Option<usize> {
    peer_has
        .iter()
        .enumerate()
        .filter(|(idx, bits)| *idx != receiver_idx && bits.get(chunk_idx).copied().unwrap_or(false))
        .min_by_key(|(idx, _)| (peer_upload_load.get(*idx).copied().unwrap_or(0), *idx))
        .map(|(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blob_store::BlobStore,
        policy::{PolicyConfig, PolicyEngine},
        router::RouterConfig,
        ticket::NodeIdentity,
    };
    use tempfile::TempDir;

    #[test]
    fn scheduler_exercises_all_three_phases_and_rarest_first_order() {
        let root = [0x11u8; 32];
        let piece_size = 16 * 1024;
        // 25 pieces -> endgame at <= 2 pieces (5% ceil = 2)
        let total_size = (25 * piece_size) as u64;
        let origin = NodeIdentity::load_or_create_public(TempDir::new().unwrap().path())
            .unwrap()
            .endpoint_id;
        let peer_b = NodeIdentity::load_or_create_public(TempDir::new().unwrap().path())
            .unwrap()
            .endpoint_id;

        let mut coord = SwarmCoordinator::new(
            root,
            total_size,
            piece_size,
            0.05,
            Some(origin),
            None,
            None,
        );

        coord.upsert_peer_bitfield(EndpointAddr::new(origin), vec![true; 25]);
        let mut b_bits = vec![false; 25];
        for bit in b_bits.iter_mut().take(20) {
            *bit = true;
        }
        coord.upsert_peer_bitfield(EndpointAddr::new(peer_b), b_bits);

        let inflight = HashSet::new();
        let (p0, _, _) = coord.next_piece_plan(&inflight, 2, 2).unwrap();
        assert_eq!(p0, SchedulerPhase::RandomFirst);
        coord.mark_local_have(0, Some(origin), piece_size as u64);

        // Now in RarestFirst: pieces 20..25 only exist on origin (rarity=1), while 1..20 have rarity=2!
        let (p1, piece_idx, _) = coord.next_piece_plan(&inflight, 2, 2).unwrap();
        assert_eq!(p1, SchedulerPhase::RarestFirst);
        assert!(piece_idx >= 20, "rarest piece >= 20 should be picked before common pieces, got {piece_idx}");

        for i in 1..23 {
            coord.mark_local_have(i, Some(peer_b), piece_size as u64);
        }
        let (p2, _, _) = coord.next_piece_plan(&inflight, 2, 2).unwrap();
        assert_eq!(p2, SchedulerPhase::Endgame);

        let tel = coord.telemetry(1);
        assert!(tel.piece_rarity_distribution.contains_key("1"));
        assert!(tel.piece_rarity_distribution.contains_key("2"));
    }

    #[tokio::test]
    async fn three_phase_swarm_loopback_end_to_end_with_gossip_and_hedged_endgame() {
        let d_origin = TempDir::new().unwrap();
        let d_helper = TempDir::new().unwrap();
        let d_leech = TempDir::new().unwrap();

        let id_o = NodeIdentity::load_or_create_public(d_origin.path()).unwrap();
        let id_h = NodeIdentity::load_or_create_public(d_helper.path()).unwrap();
        let id_l = NodeIdentity::load_or_create_public(d_leech.path()).unwrap();

        let r_origin = MeshRouter::spawn(
            id_o.secret_key,
            BlobStore::open(d_origin.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_origin.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_helper = MeshRouter::spawn(
            id_h.secret_key,
            BlobStore::open(d_helper.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_helper.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_leech = MeshRouter::spawn(
            id_l.secret_key,
            BlobStore::open(d_leech.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_leech.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 22 x 16 KiB = 352 KiB payload -> exercises RandomFirst -> RarestFirst -> Endgame.
        let mut data = vec![0u8; 22 * 16 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 17 + 3) % 253) as u8;
        }
        let root = r_origin.import_blob(&data).await.unwrap();
        let _ = r_helper.import_blob(&data).await.unwrap();

        let disc = StaticPeerDiscovery::new();
        disc.add_peer(root, r_origin.addr());
        disc.add_peer(root, r_helper.addr());

        let cfg = SwarmConfig::default().with_group_aligned_piece_size(16 * 1024);
        let (telemetry, phases) = download_swarm_blob(
            &r_leech,
            &disc,
            root,
            data.len() as u64,
            Some(r_origin.endpoint.id()),
            cfg,
        )
        .await
        .unwrap();

        assert!(phases.contains(&SchedulerPhase::RandomFirst));
        assert!(phases.contains(&SchedulerPhase::RarestFirst));
        assert!(phases.contains(&SchedulerPhase::Endgame));
        assert!(telemetry.origin_upload_ratio <= 1.0);
        assert!(r_leech.blob_store.verify_blob(&root).unwrap().verified);

        r_origin.shutdown().await.unwrap();
        r_helper.shutdown().await.unwrap();
        r_leech.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn swarm_resume_after_429_quota_skips_verified_pieces() {
        let d_origin = TempDir::new().unwrap();
        let d_leech = TempDir::new().unwrap();
        let id_o = NodeIdentity::load_or_create_public(d_origin.path()).unwrap();
        let id_l = NodeIdentity::load_or_create_public(d_leech.path()).unwrap();

        let pol_o = PolicyEngine::open(
            d_origin.path(),
            PolicyConfig {
                network_mode: crate::policy::NetworkMode::InternetMesh,
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        // Allow only 1 MiB daily WAN upload so 2 MiB download aborts halfway with 429 QUOTA_EXHAUSTED.
        pol_o
            .update_quotas(crate::policy::QuotasUpdate {
                daily_upload_limit_mib: Some(1),
                daily_download_limit_mib: None,
                monthly_upload_limit_gib: None,
                monthly_download_limit_gib: None,
                reset_daily_counters: Some(true),
                reset_monthly_counters: None,
            })
            .unwrap();

        let r_origin = MeshRouter::spawn(
            id_o.secret_key,
            BlobStore::open(d_origin.path().join("blobs")).unwrap(),
            pol_o.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r_leech = MeshRouter::spawn(
            id_l.secret_key,
            BlobStore::open(d_leech.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_leech.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 2.25 MiB = 9 x 256 KiB pieces -> ~4 pieces succeed, then 429 halts.
        let piece_sz = 256 * 1024;
        let data = vec![0x7Bu8; 9 * piece_sz];
        let root = r_origin.import_blob(&data).await.unwrap();
        let disc = StaticPeerDiscovery::new();
        disc.add_peer(root, r_origin.addr());
        let cfg = SwarmConfig::default().with_group_aligned_piece_size(piece_sz);

        let err = download_swarm_blob_with_progress(
            &r_leech,
            &disc,
            root,
            data.len() as u64,
            Some(r_origin.endpoint.id()),
            cfg.clone(),
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("429 QUOTA_EXHAUSTED"), "got: {err}");

        let partial = r_leech.blob_store.meta(&root).unwrap();
        assert!(partial.verified_groups > 0 && !partial.complete);

        // Lift quota and resume using SyncJobStatus sink -> skipped_verified_pieces must be > 0!
        pol_o
            .update_quotas(crate::policy::QuotasUpdate {
                daily_upload_limit_mib: Some(0),
                daily_download_limit_mib: None,
                monthly_upload_limit_gib: None,
                monthly_download_limit_gib: None,
                reset_daily_counters: None,
                reset_monthly_counters: None,
            })
            .unwrap();

        let sink = Arc::new(RwLock::new(SyncJobStatus {
            job_id: "test-resume".into(),
            blake3_root: hex::encode(root),
            filename: None,
            size_bytes: data.len() as u64,
            piece_size_bytes: piece_sz,
            pieces_total: 9,
            pieces_done: 0,
            skipped_verified_pieces: 0,
            bytes_downloaded: 0,
            progress_pct: 0.0,
            throughput_kib_s: 0.0,
            phase: SchedulerPhase::RandomFirst,
            phases_visited: Vec::new(),
            peer_contributions: Default::default(),
            path_kinds: Vec::new(),
            observed_rtt_ms: None,
            origin_upload_ratio: 0.0,
            endgame_duplicate_bytes: 0,
            status: "running".into(),
            error_code: None,
            error_message: None,
            verified: false,
            started_at: String::new(),
            updated_at: String::new(),
        }));
        download_swarm_blob_with_progress(
            &r_leech,
            &disc,
            root,
            data.len() as u64,
            Some(r_origin.endpoint.id()),
            cfg,
            Some(sink.clone()),
        )
        .await
        .unwrap();

        assert!(sink.read().unwrap().skipped_verified_pieces > 0);
        assert!(r_leech.blob_store.verify_blob(&root).unwrap().verified);

        r_origin.shutdown().await.unwrap();
        r_leech.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn rogue_peer_corrupted_16kib_chunk_rejected_backoff_and_failover_to_healthy_seeder() {
        use iroh::{
            address_lookup::memory::MemoryLookup,
            endpoint::{presets, Connection},
            protocol::{AcceptError, ProtocolHandler, Router},
            Endpoint, RelayMode,
        };

        #[derive(Debug, Clone)]
        struct RogueBaoHandler {
            blob_store: BlobStore,
        }

        impl ProtocolHandler for RogueBaoHandler {
            async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
                loop {
                    let stream = connection.accept_bi().await;
                    let (mut send, mut recv) = match stream {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let store = self.blob_store.clone();
                    tokio::spawn(async move {
                        let mut req = [0u8; 49];
                        if recv.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let mut root = [0u8; 32];
                        root.copy_from_slice(&req[0..32]);
                        let offset = u64::from_le_bytes(req[32..40].try_into().unwrap());
                        let len = u64::from_le_bytes(req[40..48].try_into().unwrap());
                        let meta = store.meta(&root).unwrap();
                        let mut encoded = store.encode_bao_range(&root, offset, len).unwrap();
                        // Flip 1 byte in the 16 KiB BAO chunk payload to simulate rogue corruption.
                        let idx = encoded.len().saturating_sub(17);
                        encoded[idx] ^= 0x01;
                        let mut hdr = Vec::with_capacity(17);
                        hdr.push(0u8);
                        hdr.extend_from_slice(&meta.size_bytes.to_le_bytes());
                        hdr.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
                        let _ = send.write_all(&hdr).await;
                        let _ = send.write_all(&encoded).await;
                        let _ = send.finish();
                    });
                }
                Ok(())
            }
        }

        let d_healthy = TempDir::new().unwrap();
        let d_rogue = TempDir::new().unwrap();
        let d_leech = TempDir::new().unwrap();
        let id_h = NodeIdentity::load_or_create_public(d_healthy.path()).unwrap();
        let id_r = NodeIdentity::load_or_create_public(d_rogue.path()).unwrap();
        let id_l = NodeIdentity::load_or_create_public(d_leech.path()).unwrap();

        let r_healthy = MeshRouter::spawn(
            id_h.secret_key,
            BlobStore::open(d_healthy.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_healthy.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let rogue_store = BlobStore::open(d_rogue.path().join("blobs")).unwrap();
        let rogue_ep = Endpoint::builder(presets::Minimal)
            .secret_key(id_r.secret_key)
            .relay_mode(RelayMode::Disabled)
            .address_lookup(MemoryLookup::new())
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .bind()
            .await
            .unwrap();
        let rogue_router = Router::builder(rogue_ep.clone())
            .accept(
                crate::router::BAO_RANGE_ALPN,
                RogueBaoHandler {
                    blob_store: rogue_store.clone(),
                },
            )
            .spawn();

        let r_leech = MeshRouter::spawn(
            id_l.secret_key,
            BlobStore::open(d_leech.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_leech.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 4 x 16 KiB = 64 KiB payload.
        let mut data = vec![0u8; 4 * 16 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 13 + 5) % 251) as u8;
        }
        let root = r_healthy.import_blob(&data).await.unwrap();
        let _ = rogue_store.import_bytes(&data).unwrap();

        let disc = StaticPeerDiscovery::new();
        disc.add_peer(root, rogue_ep.addr());
        disc.add_peer(root, r_healthy.addr());

        // Set healthy as origin so rogue (non-origin) is tried FIRST, gets penalized (< 1.0),
        // and failover completes 100% verified from healthy seeder!
        let cfg = SwarmConfig::default().with_group_aligned_piece_size(16 * 1024);
        let (tel, _) = download_swarm_blob(
            &r_leech,
            &disc,
            root,
            data.len() as u64,
            Some(r_healthy.endpoint.id()),
            cfg,
        )
        .await
        .unwrap();

        let rogue_score = tel
            .peer_backoff_scores
            .get(&rogue_ep.id().to_string())
            .copied()
            .unwrap();
        assert!(rogue_score < 1.0, "rogue peer score must drop < 1.0, got {rogue_score}");
        assert!(r_leech.blob_store.verify_blob(&root).unwrap().verified);

        rogue_router.shutdown().await.unwrap();
        r_healthy.shutdown().await.unwrap();
        r_leech.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn gossip_peer_discovery_and_client_download_rate_and_quota() {
        let d_seed = TempDir::new().unwrap();
        let d_cli = TempDir::new().unwrap();
        let id_s = NodeIdentity::load_or_create_public(d_seed.path()).unwrap();
        let id_c = NodeIdentity::load_or_create_public(d_cli.path()).unwrap();

        let r_seed = MeshRouter::spawn(
            id_s.secret_key,
            BlobStore::open(d_seed.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_seed.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let pol_c = PolicyEngine::open(
            d_cli.path(),
            PolicyConfig {
                network_mode: crate::policy::NetworkMode::InternetMesh,
                lan_mdns_exempt: false,
                ..Default::default()
            },
        )
        .unwrap();
        // Client-side global download cap = 128 KiB/s
        pol_c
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

        let r_cli = MeshRouter::spawn(
            id_c.secret_key,
            BlobStore::open(d_cli.path().join("blobs")).unwrap(),
            pol_c.clone(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        let data = vec![0x99u8; 256 * 1024];
        let root = r_seed.import_blob(&data).await.unwrap();

        // Test GossipPeerDiscovery exchanging PeerAnnounce over iroh-gossip topic.
        let topic_id = TopicId::from_bytes(root);
        r_seed.register_peer(r_cli.addr());
        r_cli.register_peer(r_seed.addr());
        let mut seed_topic = r_seed
            .gossip
            .subscribe(topic_id, vec![r_cli.endpoint.id()])
            .await
            .unwrap();
        let gossip_disc = GossipPeerDiscovery::new(r_cli.clone(), vec![r_seed.addr()])
            .with_listen_window(Duration::from_millis(200));

        let announce = SwarmGossipMessage::PeerAnnounce {
            addr: r_seed.addr(),
        };
        let disc_fut = gossip_disc.discover_peers(root);
        let broadcast_fut = async {
            let _ = tokio::time::timeout(Duration::from_millis(120), seed_topic.joined()).await;
            let _ = seed_topic
                .broadcast(Bytes::from(serde_json::to_vec(&announce).unwrap()))
                .await;
        };
        let (discovered, _) = tokio::join!(disc_fut, broadcast_fut);
        assert!(discovered.iter().any(|p| p.id == r_seed.endpoint.id()));

        // Download 256 KiB under client-side 128 KiB/s global_download_kib_s -> paced >= 750ms.
        let t0 = std::time::Instant::now();
        let cfg = SwarmConfig::default().with_group_aligned_piece_size(64 * 1024);
        download_swarm_blob(&r_cli, &gossip_disc, root, data.len() as u64, None, cfg.clone())
            .await
            .unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(700),
            "client global_download_kib_s pacing took {:?}",
            t0.elapsed()
        );

        // Now enforce client-side daily_download_limit_mib = 1 MiB and pull a 2 MiB blob -> local 429 QUOTA_EXHAUSTED!
        pol_c
            .update_quotas(crate::policy::QuotasUpdate {
                daily_upload_limit_mib: None,
                daily_download_limit_mib: Some(1),
                monthly_upload_limit_gib: None,
                monthly_download_limit_gib: None,
                reset_daily_counters: Some(true),
                reset_monthly_counters: None,
            })
            .unwrap();
        pol_c
            .update_rate_limits(crate::policy::RateLimitsUpdate {
                global_upload_kib_s: None,
                global_download_kib_s: Some(0),
                per_peer_upload_kib_s: None,
                per_peer_download_kib_s: Some(0),
                ledbat_enabled: Some(false),
                target_rtt_ms: None,
                backoff_factor: None,
            })
            .unwrap();

        let big_data = vec![0xA1u8; 2 * 1024 * 1024];
        let big_root = r_seed.import_blob(&big_data).await.unwrap();
        let disc2 = StaticPeerDiscovery::new();
        disc2.add_peer(big_root, r_seed.addr());
        let err = download_swarm_blob(
            &r_cli,
            &disc2,
            big_root,
            big_data.len() as u64,
            None,
            SwarmConfig::default().with_group_aligned_piece_size(512 * 1024),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("429 QUOTA_EXHAUSTED"), "got: {err}");

        r_seed.shutdown().await.unwrap();
        r_cli.shutdown().await.unwrap();
    }

    #[test]
    fn sg08_three_tier_waterfall_resumes_shared_bitfield_with_zero_redownload() {
        use crate::policy::{NetworkMode, RelayModeConfig};

        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        let dst_store = BlobStore::open(dir.path().join("dst")).unwrap();

        let data: Vec<u8> = (0..(6 * BAO_CHUNK_GROUP_BYTES))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        let (root, _meta) = src_store.import_bytes(&data).unwrap();

        let encode_group = |g: usize| -> (usize, Vec<u8>) {
            let off = (g as u64) * (BAO_CHUNK_GROUP_BYTES as u64);
            let enc = src_store
                .encode_bao_range(&root, off, BAO_CHUNK_GROUP_BYTES as u64)
                .unwrap();
            (g, enc)
        };

        // Eligible desktop/replica node: Tier 1 fails, Tier 2 yields groups 0..3 then expires,
        // Tier 3 (archive.org) finishes ONLY remaining groups 3..6 with zero re-download.
        let coord = WaterfallCoordinator::new(
            dst_store.clone(),
            root,
            data.len() as u64,
            WaterfallPolicy {
                network_mode: NetworkMode::InternetMesh,
                relay_mode: RelayModeConfig::Default,
                is_mobile: false,
            },
        );
        let rep = coord
            .pull_with_fetchers(|tier, missing| match tier {
                WaterfallTier::IrohSwarm => bail!("no swarm peers"),
                WaterfallTier::R2SeedGate => {
                    assert_eq!(missing, &[0, 1, 2, 3, 4, 5]);
                    Ok(vec![encode_group(0), encode_group(1), encode_group(2)])
                }
                WaterfallTier::ArchiveOrg => {
                    // Must skip verified groups 0, 1, 2!
                    assert_eq!(missing, &[3, 4, 5]);
                    Ok(missing.iter().copied().map(encode_group).collect())
                }
            })
            .unwrap();
        assert!(rep.complete);
        assert_eq!(rep.redownloaded_verified_groups, 0);
        assert_eq!(rep.downloaded_groups, 6);
        assert_eq!(
            rep.tiers_attempted,
            vec![
                WaterfallTier::IrohSwarm,
                WaterfallTier::R2SeedGate,
                WaterfallTier::ArchiveOrg,
            ]
        );
        assert!(rep.tier2_skipped_reason.is_none());
        let recovered = dst_store.read_verified_range(&root, 0, data.len()).unwrap();
        assert_eq!(recovered, data);

        // Metered / mobile node MUST skip Tier 2 unconditionally.
        let dst_metered = BlobStore::open(dir.path().join("dst_metered")).unwrap();
        let coord_metered = WaterfallCoordinator::new(
            dst_metered.clone(),
            root,
            data.len() as u64,
            WaterfallPolicy {
                network_mode: NetworkMode::Metered,
                relay_mode: RelayModeConfig::Default,
                is_mobile: true,
            },
        );
        let rep_m = coord_metered
            .pull_with_fetchers(|tier, missing| match tier {
                WaterfallTier::R2SeedGate => panic!("Tier 2 must never be attempted for metered/mobile"),
                WaterfallTier::IrohSwarm => Ok(vec![encode_group(missing[0]), encode_group(missing[1])]),
                WaterfallTier::ArchiveOrg => Ok(missing.iter().copied().map(encode_group).collect()),
            })
            .unwrap();
        assert!(rep_m.complete);
        assert_eq!(rep_m.redownloaded_verified_groups, 0);
        assert_eq!(
            rep_m.tiers_attempted,
            vec![WaterfallTier::IrohSwarm, WaterfallTier::ArchiveOrg]
        );
        assert!(rep_m.tier2_skipped_reason.is_some());
    }

    #[tokio::test]
    async fn up09_http_waterfall_outboard_verified_and_404_fallback_loopback() {
        use axum::{
            extract::State,
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use tokio::net::TcpListener;

        let dir = TempDir::new().unwrap();
        let src_store = BlobStore::open(dir.path().join("src")).unwrap();
        let payload: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 17) & 0xFF) as u8).collect();
        let (root, _) = src_store.import_bytes(&payload).unwrap();
        let ob_bytes = std::fs::read(src_store.blob_paths(&root).outboard_path).unwrap();

        #[derive(Clone)]
        struct MockBlobSrv {
            data: Arc<Vec<u8>>,
            outboard: Option<Arc<Vec<u8>>>,
        }

        async fn serve_data(State(s): State<MockBlobSrv>, headers: HeaderMap) -> impl IntoResponse {
            if let Some(rng) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                if let Some(rest) = rng.strip_prefix("bytes=") {
                    if let Some((a, b)) = rest.split_once('-') {
                        if let (Ok(st), Ok(en)) = (a.parse::<usize>(), b.parse::<usize>()) {
                            let end_excl = (en + 1).min(s.data.len());
                            return (
                                StatusCode::PARTIAL_CONTENT,
                                s.data[st..end_excl].to_vec(),
                            )
                                .into_response();
                        }
                    }
                }
            }
            (StatusCode::OK, (*s.data).clone()).into_response()
        }

        async fn serve_ob(State(s): State<MockBlobSrv>) -> impl IntoResponse {
            match &s.outboard {
                Some(ob) => (StatusCode::OK, (**ob).clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }

        // Case 1: .outboard present (200 OK)
        let app1 = Router::new()
            .route("/pack.zim", get(serve_data))
            .route("/pack.zim.outboard", get(serve_ob))
            .with_state(MockBlobSrv {
                data: Arc::new(payload.clone()),
                outboard: Some(Arc::new(ob_bytes)),
            });
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener1, app1).await;
        });

        let id = NodeIdentity::load_or_create_public(dir.path()).unwrap();
        let dst1 = BlobStore::open(dir.path().join("dst1")).unwrap();
        let coord1 = WaterfallCoordinator::new(
            dst1.clone(),
            root,
            payload.len() as u64,
            WaterfallPolicy {
                network_mode: crate::policy::NetworkMode::InternetMesh,
                relay_mode: crate::policy::RelayModeConfig::Default,
                is_mobile: false,
            },
        );
        let mut target1 = HttpWaterfallTarget::new("pack.zim");
        target1.archive_org_url = Some(format!("http://{addr1}/pack.zim"));
        target1.chunk_span_bytes = 32 * 1024;
        let rep1 = coord1
            .pull_http_tiers_async(&id.secret_key, &target1)
            .await
            .unwrap();
        assert!(rep1.complete);
        assert!(dst1.verify_blob(&root).unwrap().verified);

        // Case 2: .outboard returns 404 -> fallback write_raw_range_unverified + finalize_and_verify_raw.
        let app2 = Router::new()
            .route("/pack.zim", get(serve_data))
            .route("/pack.zim.outboard", get(serve_ob))
            .with_state(MockBlobSrv {
                data: Arc::new(payload.clone()),
                outboard: None,
            });
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener2, app2).await;
        });
        let dst2 = BlobStore::open(dir.path().join("dst2")).unwrap();
        let coord2 = WaterfallCoordinator::new(
            dst2.clone(),
            root,
            payload.len() as u64,
            WaterfallPolicy {
                network_mode: crate::policy::NetworkMode::InternetMesh,
                relay_mode: crate::policy::RelayModeConfig::Default,
                is_mobile: false,
            },
        );
        let mut target2 = HttpWaterfallTarget::new("pack.zim");
        target2.archive_org_url = Some(format!("http://{addr2}/pack.zim"));
        target2.chunk_span_bytes = 32 * 1024;
        let rep2 = coord2
            .pull_http_tiers_async(&id.secret_key, &target2)
            .await
            .unwrap();
        assert!(rep2.complete);
        assert!(dst2.verify_blob(&root).unwrap().verified);
    }

    #[tokio::test]
    async fn hybrid_swarm_coalesces_range_and_handles_seed_gate_403_renewal_and_503_redirect() {
        use axum::{
            extract::State as AxState,
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
            Json, Router,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let dir_srv = TempDir::new().unwrap();
        let dir_cli = TempDir::new().unwrap();
        let id_srv = NodeIdentity::load_or_create_public(dir_srv.path()).unwrap();
        let id_cli = NodeIdentity::load_or_create_public(dir_cli.path()).unwrap();
        let store_srv = BlobStore::open(dir_srv.path().join("blobs")).unwrap();
        let store_cli = BlobStore::open(dir_cli.path().join("blobs")).unwrap();
        let pol_srv = PolicyEngine::open(dir_srv.path(), PolicyConfig::default()).unwrap();
        let pol_cli = PolicyEngine::open(dir_cli.path(), PolicyConfig::default()).unwrap();

        let srv = MeshRouter::spawn(id_srv.secret_key, store_srv, pol_srv, RouterConfig::default())
            .await
            .unwrap();
        let cli = MeshRouter::spawn(id_cli.secret_key, store_cli, pol_cli, RouterConfig::default())
            .await
            .unwrap();

        // 8 x 16 KiB = 128 KiB payload -> test coalesced HTTP Range requests with outboard.
        let payload: Vec<u8> = (0..(8 * 16_384)).map(|i| ((i * 31) & 0xff) as u8).collect();
        let root = srv.import_blob(&payload).await.unwrap();
        let ob_bytes = std::fs::read(srv.blob_store.blob_paths(&root).outboard_path).unwrap();

        #[derive(Clone)]
        struct WsMock {
            data: Arc<Vec<u8>>,
            ob: Arc<Vec<u8>>,
            ranges_seen: Arc<std::sync::Mutex<Vec<String>>>,
            lease_calls: Arc<AtomicUsize>,
            first_403: Arc<AtomicUsize>,
            base_url: String,
        }

        let ranges_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let lease_calls = Arc::new(AtomicUsize::new(0));
        let first_403 = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let state = WsMock {
            data: Arc::new(payload.clone()),
            ob: Arc::new(ob_bytes),
            ranges_seen: ranges_seen.clone(),
            lease_calls: lease_calls.clone(),
            first_403: first_403.clone(),
            base_url: base_url.clone(),
        };

        let app = Router::new()
            .route(
                "/api/seed-gate/lease",
                post(|AxState(st): AxState<WsMock>| async move {
                    let n = st.lease_calls.fetch_add(1, Ordering::SeqCst);
                    let exp = (Utc::now() + chrono::Duration::seconds(600)).to_rfc3339();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "presigned_url": format!("{}/pack?v={n}", st.base_url),
                            "outboard_presigned_url": format!("{}/pack.ob", st.base_url),
                            "expires_at_utc": exp,
                        })),
                    )
                }),
            )
            .route(
                "/pack.ob",
                get(|AxState(st): AxState<WsMock>| async move {
                    (StatusCode::OK, (*st.ob).clone())
                }),
            )
            .route(
                "/pack",
                get(|AxState(st): AxState<WsMock>, headers: HeaderMap| async move {
                    if st.first_403.fetch_add(1, Ordering::SeqCst) == 0 {
                        return (StatusCode::FORBIDDEN, Vec::new()).into_response();
                    }
                    let range_hdr = headers
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    st.ranges_seen.lock().unwrap().push(range_hdr.clone());
                    if let Some(rest) = range_hdr.strip_prefix("bytes=") {
                        if let Some((a, b)) = rest.split_once('-') {
                            let s: usize = a.parse().unwrap_or(0);
                            let e: usize = b.parse().unwrap_or(st.data.len() - 1).min(st.data.len() - 1);
                            return (StatusCode::PARTIAL_CONTENT, st.data[s..=e].to_vec()).into_response();
                        }
                    }
                    (StatusCode::OK, (*st.data).clone()).into_response()
                }),
            )
            .with_state(state);

        let mock_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let disc = StaticPeerDiscovery::new();
        let cfg = SwarmConfig {
            piece_size_bytes: 16_384,
            r2_range_chunk_bytes: 64 * 1024, // coalesce 4 pieces per HTTP Range request
            r2_max_concurrent_streams: 1,
            max_per_peer_inflight: 8,
            ..Default::default()
        };
        let ws = WebSeedConfig {
            seed_gate_url: Some(base_url),
            seed_gate_filename: Some("hybrid.zim".to_string()),
            allow_plain_http: true,
            ..Default::default()
        };
        let (_tel, _phases) = download_hybrid_swarm_blob_with_progress(
            &cli,
            &disc,
            root,
            payload.len() as u64,
            None,
            cfg.clone(),
            Some(ws),
            None,
        )
        .await
        .unwrap();

        assert!(cli.blob_store.verify_blob(&root).unwrap().verified);
        assert!(lease_calls.load(Ordering::SeqCst) >= 2, "403 should trigger automatic lease renewal");
        let seen = ranges_seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "128 KiB with 64 KiB coalesced chunk should make exactly 2 Range GETs: {seen:?}");
        mock_task.abort();

        // Verify 503 r2_ops_budget_exceeded and 426 upgrade_required gracefully fall back to P2P peer.
        for (status, reason) in [
            (StatusCode::SERVICE_UNAVAILABLE, "r2_ops_budget_exceeded"),
            (StatusCode::UPGRADE_REQUIRED, "upgrade_required"),
        ] {
            let dir_cli2 = TempDir::new().unwrap();
            let id_cli2 = NodeIdentity::load_or_create_public(dir_cli2.path()).unwrap();
            let store_cli2 = BlobStore::open(dir_cli2.path().join("blobs")).unwrap();
            let pol_cli2 = PolicyEngine::open(dir_cli2.path(), PolicyConfig::default()).unwrap();
            let cli2 = MeshRouter::spawn(id_cli2.secret_key, store_cli2, pol_cli2, RouterConfig::default())
                .await
                .unwrap();

            let r_reason = reason.to_string();
            let gate_app = Router::new().route(
                "/api/seed-gate/lease",
                post(move || {
                    let rr = r_reason.clone();
                    async move {
                        (
                            status,
                            Json(serde_json::json!({
                                "granted": false,
                                "reason": rr,
                                "min_version": "9.9.9",
                                "active_peers": []
                            })),
                        )
                    }
                }),
            );
            let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a2 = l2.local_addr().unwrap();
            let t2 = tokio::spawn(async move {
                let _ = axum::serve(l2, gate_app).await;
            });

            let disc2 = StaticPeerDiscovery::new();
            disc2.add_peer(root, srv.addr());
            let ws2 = WebSeedConfig {
                seed_gate_url: Some(format!("http://{a2}")),
                seed_gate_filename: Some("hybrid.zim".to_string()),
                allow_plain_http: true,
                ..Default::default()
            };
            download_hybrid_swarm_blob_with_progress(
                &cli2,
                &disc2,
                root,
                payload.len() as u64,
                Some(srv.endpoint.id()),
                cfg.clone(),
                Some(ws2),
                None,
            )
            .await
            .unwrap();
            assert!(cli2.blob_store.verify_blob(&root).unwrap().verified);
            t2.abort();
            cli2.shutdown().await.unwrap();
        }

        cli.shutdown().await.unwrap();
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn batched_webseed_single_get_10mib_verified_and_unverified() {
        use axum::{
            extract::State,
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let dir_srv = TempDir::new().unwrap();
        let store_srv = BlobStore::open(dir_srv.path().join("blobs")).unwrap();
        let payload: Vec<u8> = (0..(10 * 1024 * 1024))
            .map(|i| ((i * 131 + 17) % 256) as u8)
            .collect();
        let src_path = dir_srv.path().join("ten_mib.zim");
        std::fs::write(&src_path, &payload).unwrap();
        let (root, _) = store_srv.import_file(&src_path).unwrap();
        let ob_bytes = std::fs::read(store_srv.blob_paths(&root).outboard_path).unwrap();

        let req_count = Arc::new(AtomicUsize::new(0));
        #[derive(Clone)]
        struct RangeSrvState {
            data: Arc<Vec<u8>>,
            ob: Arc<Vec<u8>>,
            hits: Arc<AtomicUsize>,
        }
        let st = RangeSrvState {
            data: Arc::new(payload.clone()),
            ob: Arc::new(ob_bytes),
            hits: req_count.clone(),
        };
        let app = Router::new()
            .route(
                "/data.zim",
                get(|State(s): State<RangeSrvState>, headers: HeaderMap| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    let range_hdr = headers
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if let Some(rest) = range_hdr.strip_prefix("bytes=") {
                        if let Some((a, b)) = rest.split_once('-') {
                            let start: usize = a.parse().unwrap_or(0);
                            let end: usize = b.parse().unwrap_or(s.data.len() - 1).min(s.data.len() - 1);
                            return (StatusCode::PARTIAL_CONTENT, s.data[start..=end].to_vec()).into_response();
                        }
                    }
                    (StatusCode::OK, (*s.data).clone()).into_response()
                }),
            )
            .route(
                "/data.outboard",
                get(|State(s): State<RangeSrvState>| async move {
                    (StatusCode::OK, (*s.ob).clone()).into_response()
                }),
            )
            .with_state(st);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = SwarmConfig {
            piece_size_bytes: 4 * 1024 * 1024,
            r2_range_chunk_bytes: 128 * 1024 * 1024,
            r2_max_concurrent_streams: 4,
            ..Default::default()
        };

        // Case 1: With outboard (verified batched path) -> single Range GET
        let dir_c1 = TempDir::new().unwrap();
        let id_c1 = NodeIdentity::load_or_create_public(dir_c1.path()).unwrap();
        let store_c1 = BlobStore::open(dir_c1.path().join("blobs")).unwrap();
        let pol_c1 = PolicyEngine::open(dir_c1.path(), PolicyConfig::default()).unwrap();
        let cli1 = MeshRouter::spawn(id_c1.secret_key, store_c1, pol_c1, RouterConfig::default())
            .await
            .unwrap();
        let disc = StaticPeerDiscovery::new();
        req_count.store(0, Ordering::SeqCst);
        download_hybrid_swarm_blob_with_progress(
            &cli1,
            &disc,
            root,
            payload.len() as u64,
            None,
            cfg.clone(),
            Some(WebSeedConfig {
                direct_data_url: Some(format!("http://{addr}/data.zim")),
                direct_outboard_url: Some(format!("http://{addr}/data.outboard")),
                allow_plain_http: true,
                ..Default::default()
            }),
            None,
        )
        .await
        .unwrap();
        assert_eq!(req_count.load(Ordering::SeqCst), 1, "10 MiB blob with 128 MiB chunk must issue exactly 1 Range GET");
        assert!(cli1.blob_store.verify_blob(&root).unwrap().verified);
        assert_eq!(std::fs::read(cli1.blob_store.blob_paths(&root).data_path).unwrap(), payload);
        cli1.shutdown().await.unwrap();

        // Case 2: Without outboard (unverified batched fallback + finalize_and_verify_raw) -> single Range GET
        let dir_c2 = TempDir::new().unwrap();
        let id_c2 = NodeIdentity::load_or_create_public(dir_c2.path()).unwrap();
        let store_c2 = BlobStore::open(dir_c2.path().join("blobs")).unwrap();
        let pol_c2 = PolicyEngine::open(dir_c2.path(), PolicyConfig::default()).unwrap();
        let cli2 = MeshRouter::spawn(id_c2.secret_key, store_c2, pol_c2, RouterConfig::default())
            .await
            .unwrap();
        req_count.store(0, Ordering::SeqCst);
        download_hybrid_swarm_blob_with_progress(
            &cli2,
            &disc,
            root,
            payload.len() as u64,
            None,
            cfg,
            Some(WebSeedConfig {
                direct_data_url: Some(format!("http://{addr}/data.zim")),
                allow_plain_http: true,
                ..Default::default()
            }),
            None,
        )
        .await
        .unwrap();
        assert_eq!(req_count.load(Ordering::SeqCst), 1, "10 MiB blob without outboard must issue exactly 1 Range GET");
        assert!(cli2.blob_store.verify_blob(&root).unwrap().verified);
        assert_eq!(std::fs::read(cli2.blob_store.blob_paths(&root).data_path).unwrap(), payload);
        cli2.shutdown().await.unwrap();

        srv_task.abort();
    }

    #[test]
    fn adaptive_piece_size_shrinks_for_relay_only_and_preserves_direct() {
        assert_eq!(
            select_adaptive_piece_size(4 * 1024 * 1024, true),
            RELAY_PIECE_SIZE_BYTES
        );
        assert_eq!(
            select_adaptive_piece_size(4 * 1024 * 1024, false),
            4 * 1024 * 1024
        );
        // Never inflate already-small piece sizes (e.g. unit tests)
        assert_eq!(select_adaptive_piece_size(64 * 1024, true), 64 * 1024);
    }

    #[test]
    fn streaming_p2p_heartbeat_prevents_stall_watchdog_false_positive() {
        let t_start = std::time::Instant::now() - Duration::from_secs(120);
        let last_verified = std::time::Instant::now() - Duration::from_secs(120);
        let stall_timeout = Duration::from_secs(90);

        // No streaming ticks at all -> 120s idle >= 90s stall timeout (correctly trips)
        let stalled = compute_effective_stall_idle(t_start, last_verified, 0, 0);
        assert!(stalled >= stall_timeout);

        // Active P2P streaming chunk tick 1s ago (at 119s since start) -> 1s idle << 90s (never trips!)
        let active = compute_effective_stall_idle(t_start, last_verified, 0, 119_000);
        assert!(
            active < Duration::from_secs(5),
            "expected active P2P streaming heartbeat to keep idle <5s, got {active:?}"
        );
    }

    #[test]
    fn slow_start_and_relay_cap_prevent_unproven_or_relayed_peer_from_pinning_8_pieces() {
        let root = [0x5Au8; 32];
        let piece_size = 4 * 1024 * 1024;
        let total_size = (46 * piece_size) as u64;
        let mut coord = SwarmCoordinator::new(root, total_size, piece_size, 0.03, None, None, None);

        let fast_peer = iroh::SecretKey::generate().public();
        let relay_peer = iroh::SecretKey::generate().public();
        let full_bits = vec![true; 46];
        coord.upsert_peer_bitfield(EndpointAddr::new(fast_peer), full_bits.clone());
        coord.upsert_peer_bitfield(EndpointAddr::new(relay_peer), full_bits);

        // Mark relay_peer as relayed (or slow 18 KiB/s)
        coord.mark_peer_relayed(relay_peer, true);

        let mut inflight: HashSet<usize> = HashSet::new();
        let mut assigned_fast = 0usize;
        let mut assigned_relay = 0usize;
        while let Some((_ph, piece_idx, addrs)) =
            coord.next_piece_plan_adaptive(&inflight, 8, 16, 15.0, 2)
        {
            let pid = addrs[0].id;
            inflight.insert(piece_idx);
            coord.inc_peer_inflight(pid);
            if pid == fast_peer {
                assigned_fast += 1;
            } else if pid == relay_peer {
                assigned_relay += 1;
            }
        }
        // Cold-start unproven direct peer is capped at <=2; relayed peer is strictly capped at 1!
        assert_eq!(assigned_fast, UNPROVEN_PEER_MAX_INFLIGHT);
        assert_eq!(assigned_relay, 1);

        // Once fast_peer proves 5 MB/s over quic_direct across 2 pieces, it ramps to full 8 inflight!
        for _ in 0..2 {
            coord.dec_peer_inflight(fast_peer);
            coord.record_peer_transfer_sample(fast_peer, "quic_direct", piece_size as u64, 0.8);
        }
        let mut ramped = 0usize;
        while let Some((_ph, piece_idx, addrs)) =
            coord.next_piece_plan_adaptive(&inflight, 8, 16, 15.0, 2)
        {
            let pid = addrs[0].id;
            inflight.insert(piece_idx);
            coord.inc_peer_inflight(pid);
            if pid == fast_peer {
                ramped += 1;
            }
        }
        assert_eq!(ramped, 8, "proven fast direct peer should ramp cleanly to 8 inflight");
    }

    #[test]
    fn straggler_hedge_steals_pinned_pieces_from_slow_relay_peer_for_idle_fast_peer() {
        // Reproduction of multi-peer straggler pinning:
        // 46 pieces; fast peer (5 MB/s quic_direct) completed 38/46, while slow relay peer
        // (18 KiB/s iroh_relay) holds the remaining 8 pieces in flight.
        let root = [0x9Bu8; 32];
        let piece_size = 4 * 1024 * 1024;
        let total_size = (46 * piece_size) as u64;
        let mut coord = SwarmCoordinator::new(root, total_size, piece_size, 0.03, None, None, None);

        let fast_direct = iroh::SecretKey::generate().public();
        let slow_relay = iroh::SecretKey::generate().public();
        let full_bits = vec![true; 46];
        coord.upsert_peer_bitfield(EndpointAddr::new(fast_direct), full_bits.clone());
        coord.upsert_peer_bitfield(EndpointAddr::new(slow_relay), full_bits);

        for p in 0..38 {
            coord.mark_local_have(p, Some(fast_direct), piece_size as u64);
            coord.record_peer_transfer_sample(fast_direct, "quic_direct", piece_size as u64, 0.8);
        }
        coord.mark_peer_relayed(slow_relay, true);

        let mut p2p_inflight_peers: HashMap<usize, HashSet<EndpointId>> = HashMap::new();
        let mut p2p_inflight_started: HashMap<usize, std::time::Instant> = HashMap::new();
        let ws_inflight: HashSet<usize> = HashSet::new();
        for p in 38..46 {
            coord.inc_peer_inflight(slow_relay);
            p2p_inflight_peers.entry(p).or_default().insert(slow_relay);
            p2p_inflight_started.insert(p, std::time::Instant::now() - Duration::from_secs(20));
        }

        // 0 unassigned pieces remain -> next_piece_plan_adaptive returns None,
        // and next_straggler_hedge_plan MUST immediately steal all 8 pinned pieces for idle fast_direct!
        let mut stolen: Vec<usize> = Vec::new();
        while let Some((piece_idx, target_addr)) = coord.next_straggler_hedge_plan(
            &p2p_inflight_peers,
            &p2p_inflight_started,
            &ws_inflight,
            8,
            16,
            15.0,
            2,
        ) {
            assert_eq!(target_addr.id, fast_direct, "straggler must be hedged onto fast_direct");
            coord.inc_peer_inflight(fast_direct);
            p2p_inflight_peers.entry(piece_idx).or_default().insert(fast_direct);
            stolen.push(piece_idx);
        }
        stolen.sort();
        assert_eq!(stolen, (38..46).collect::<Vec<_>>());

        // Fast peer completes all 8 stolen pieces -> swarm completes cleanly!
        for p in stolen {
            coord.mark_local_have(p, Some(fast_direct), piece_size as u64);
        }
        assert_eq!(coord.current_phase(), SchedulerPhase::Complete);
    }

    #[tokio::test]
    async fn endgame_abort_cancels_losing_siblings_immediately_and_zeroes_inflight() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use tokio::sync::Notify;

        struct DropFlag {
            dropped: Arc<AtomicBool>,
            notify: Arc<Notify>,
        }
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.dropped.store(true, AtomicOrdering::SeqCst);
                self.notify.notify_waiters();
            }
        }

        let root = [0x42u8; 32];
        let piece_size = 64 * 1024;
        let total_size = (2 * piece_size) as u64;
        let mut coord = SwarmCoordinator::new(root, total_size, piece_size, 0.05, None, None, None);

        let peer_fast = iroh::SecretKey::generate().public();
        let peer_slow_1 = iroh::SecretKey::generate().public();
        let peer_slow_2 = iroh::SecretKey::generate().public();
        for p in [peer_fast, peer_slow_1, peer_slow_2] {
            coord.upsert_peer_bitfield(EndpointAddr::new(p), vec![true; 2]);
        }

        let mut p2p_inflight: HashSet<usize> = HashSet::new();
        let mut p2p_inflight_peers: HashMap<usize, HashSet<EndpointId>> = HashMap::new();
        let mut p2p_inflight_started: HashMap<usize, std::time::Instant> = HashMap::new();
        let mut tracker = P2pInflightTracker::default();
        let mut set: JoinSet<(TaskId, usize, EndpointId)> = JoinSet::new();

        let slow1_dropped = Arc::new(AtomicBool::new(false));
        let slow1_completed = Arc::new(AtomicBool::new(false));
        let slow1_notify = Arc::new(Notify::new());

        let slow2_dropped = Arc::new(AtomicBool::new(false));
        let slow2_completed = Arc::new(AtomicBool::new(false));
        let slow2_notify = Arc::new(Notify::new());

        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel::<()>(2);
        let release_fast = Arc::new(Notify::new());
        let release_piece1 = Arc::new(Notify::new());

        // Spawn 3 hedged siblings for piece 0 (fast + 2 stalled slow siblings).
        {
            let rf = release_fast.clone();
            let h_fast = set.spawn(async move {
                rf.notified().await;
                (tokio::task::id(), 0usize, peer_fast)
            });
            tracker.register(
                0,
                peer_fast,
                h_fast,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        {
            let d = slow1_dropped.clone();
            let c = slow1_completed.clone();
            let n = slow1_notify.clone();
            let stx = started_tx.clone();
            let h_s1 = set.spawn(async move {
                let _guard = DropFlag {
                    dropped: d,
                    notify: n,
                };
                let _ = stx.send(()).await;
                std::future::pending::<()>().await;
                c.store(true, AtomicOrdering::SeqCst);
                (tokio::task::id(), 0usize, peer_slow_1)
            });
            tracker.register(
                0,
                peer_slow_1,
                h_s1,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        {
            let d = slow2_dropped.clone();
            let c = slow2_completed.clone();
            let n = slow2_notify.clone();
            let stx = started_tx.clone();
            let h_s2 = set.spawn(async move {
                let _guard = DropFlag {
                    dropped: d,
                    notify: n,
                };
                let _ = stx.send(()).await;
                std::future::pending::<()>().await;
                c.store(true, AtomicOrdering::SeqCst);
                (tokio::task::id(), 0usize, peer_slow_2)
            });
            tracker.register(
                0,
                peer_slow_2,
                h_s2,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        // Also spawn piece 1 on peer_slow_1 so we prove aborting piece 0 does NOT corrupt piece 1's slot.
        {
            let rel = release_piece1.clone();
            let h_p1 = set.spawn(async move {
                rel.notified().await;
                (tokio::task::id(), 1usize, peer_slow_1)
            });
            tracker.register(
                1,
                peer_slow_1,
                h_p1,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        // Ensure both slow siblings have actively entered their in-flight wait before fast wins.
        let _ = started_rx.recv().await;
        let _ = started_rx.recv().await;
        release_fast.notify_one();

        assert_eq!(coord.peer_inflight(peer_fast), 1);
        assert_eq!(coord.peer_inflight(peer_slow_1), 2);
        assert_eq!(coord.peer_inflight(peer_slow_2), 1);

        // Fast sibling wins piece 0.
        let (tid, p_idx, pid) = set.join_next().await.unwrap().unwrap();
        assert_eq!((p_idx, pid), (0, peer_fast));
        tracker.on_task_finished(
            tid,
            p_idx,
            pid,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        let aborted_cnt = tracker.abort_piece(
            0,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        assert_eq!(aborted_cnt, 2);
        coord.mark_local_have(0, Some(peer_fast), piece_size as u64);

        // Slots for piece 0 are released immediately while piece 1 on peer_slow_1 remains accounted!
        assert_eq!(coord.peer_inflight(peer_fast), 0);
        assert_eq!(coord.peer_inflight(peer_slow_1), 1);
        assert_eq!(coord.peer_inflight(peer_slow_2), 0);
        assert!(!p2p_inflight.contains(&0));
        assert!(p2p_inflight.contains(&1));

        // Drain the 2 cancelled tasks and verify both drop guards fired without completing.
        let mut cancelled_observed = 0usize;
        while cancelled_observed < 2 {
            let res = tokio::time::timeout(Duration::from_secs(2), set.join_next())
                .await
                .expect("aborted sibling tasks must resolve immediately")
                .unwrap();
            let err = res.expect_err("losing hedged siblings must resolve as JoinError::is_cancelled()");
            assert!(err.is_cancelled());
            tracker.on_task_error(
                err.id(),
                err.is_cancelled(),
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
            cancelled_observed += 1;
        }
        assert!(slow1_dropped.load(AtomicOrdering::SeqCst));
        assert!(slow2_dropped.load(AtomicOrdering::SeqCst));
        assert!(!slow1_completed.load(AtomicOrdering::SeqCst));
        assert!(!slow2_completed.load(AtomicOrdering::SeqCst));

        // Complete piece 1 and confirm exact zero inflight across all peers.
        release_piece1.notify_one();
        let (tid1, p1_idx, p1_pid) = set.join_next().await.unwrap().unwrap();
        tracker.on_task_finished(
            tid1,
            p1_idx,
            p1_pid,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        coord.mark_local_have(1, Some(p1_pid), piece_size as u64);

        assert_eq!(coord.total_peer_inflight(), 0);
        assert!(p2p_inflight.is_empty());
        assert!(p2p_inflight_peers.is_empty());
        assert!(p2p_inflight_started.is_empty());
        let tel = coord.telemetry(1);
        assert_eq!(tel.endgame_cancelled_streams, 2);
        assert_eq!(tel.endgame_duplicate_bytes, 0);
    }

    #[tokio::test]
    async fn endgame_abort_race_with_already_completed_sibling_never_double_decrements_inflight() {
        use tokio::sync::Notify;

        let root = [0x55u8; 32];
        let piece_size = 64 * 1024;
        let total_size = (2 * piece_size) as u64;
        let mut coord = SwarmCoordinator::new(root, total_size, piece_size, 0.05, None, None, None);

        let peer_a = iroh::SecretKey::generate().public();
        let peer_b = iroh::SecretKey::generate().public();
        coord.upsert_peer_bitfield(EndpointAddr::new(peer_a), vec![true; 2]);
        coord.upsert_peer_bitfield(EndpointAddr::new(peer_b), vec![true; 2]);

        let mut p2p_inflight: HashSet<usize> = HashSet::new();
        let mut p2p_inflight_peers: HashMap<usize, HashSet<EndpointId>> = HashMap::new();
        let mut p2p_inflight_started: HashMap<usize, std::time::Instant> = HashMap::new();
        let mut tracker = P2pInflightTracker::default();
        let mut set: JoinSet<(TaskId, usize, EndpointId)> = JoinSet::new();

        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<EndpointId>(2);
        let hold_piece1 = Arc::new(Notify::new());

        // Both peer_a and peer_b finish piece 0 BEFORE we poll JoinSet (simulating microsecond race).
        for pid in [peer_a, peer_b] {
            let tx = done_tx.clone();
            let h = set.spawn(async move {
                let tid = tokio::task::id();
                let _ = tx.send(pid).await;
                (tid, 0usize, pid)
            });
            tracker.register(
                0,
                pid,
                h,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        // peer_b also holds piece 1 in flight -> peer_b inflight == 2.
        {
            let hold = hold_piece1.clone();
            let h = set.spawn(async move {
                hold.notified().await;
                (tokio::task::id(), 1usize, peer_b)
            });
            tracker.register(
                1,
                peer_b,
                h,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }

        // Wait until BOTH piece-0 tasks have completed and yielded back into the runtime.
        let _ = done_rx.recv().await;
        let _ = done_rx.recv().await;
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        assert_eq!(coord.peer_inflight(peer_a), 1);
        assert_eq!(coord.peer_inflight(peer_b), 2);

        // Pop first completion for piece 0 -> commit -> abort sibling (which already finished!).
        let (tid_first, p_first, pid_first) = set.join_next().await.unwrap().unwrap();
        assert_eq!(p_first, 0);
        tracker.on_task_finished(
            tid_first,
            p_first,
            pid_first,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        tracker.abort_piece(
            0,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        coord.mark_local_have(0, Some(pid_first), piece_size as u64);

        // peer_b must have inflight == 1 (only piece 1), peer_a == 0.
        assert_eq!(coord.peer_inflight(peer_a), 0);
        assert_eq!(coord.peer_inflight(peer_b), 1);

        // Pop the racing sibling from JoinSet: it may arrive as Ok(...) (finished before abort)
        // or Err(cancelled) if runtime scheduled abort first. Either way, peer_b MUST stay == 1!
        let second = set.join_next().await.unwrap();
        match second {
            Ok((tid_sec, p_sec, pid_sec)) => {
                assert_eq!(p_sec, 0);
                tracker.on_task_finished(
                    tid_sec,
                    p_sec,
                    pid_sec,
                    &mut coord,
                    &mut p2p_inflight,
                    &mut p2p_inflight_peers,
                    &mut p2p_inflight_started,
                );
                coord.endgame_duplicate_bytes += piece_size as u64;
                assert_eq!(coord.telemetry(1).endgame_cancelled_streams, 0);
                assert_eq!(coord.telemetry(1).endgame_duplicate_bytes, piece_size as u64);
            }
            Err(join_err) => {
                assert!(join_err.is_cancelled());
                tracker.on_task_error(
                    join_err.id(),
                    join_err.is_cancelled(),
                    &mut coord,
                    &mut p2p_inflight,
                    &mut p2p_inflight_peers,
                    &mut p2p_inflight_started,
                );
                assert_eq!(coord.telemetry(1).endgame_cancelled_streams, 1);
            }
        }
        // CRITICAL: peer_b MUST NOT have been double-decremented!
        assert_eq!(coord.peer_inflight(peer_b), 1);

        // Finish piece 1 -> total inflight settles cleanly to 0.
        hold_piece1.notify_one();
        let (tid_p1, p1_idx, p1_pid) = set.join_next().await.unwrap().unwrap();
        tracker.on_task_finished(
            tid_p1,
            p1_idx,
            p1_pid,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        assert_eq!(coord.total_peer_inflight(), 0);
        assert!(p2p_inflight.is_empty());
        assert!(p2p_inflight_peers.is_empty());
        assert!(p2p_inflight_started.is_empty());
    }

    #[tokio::test]
    async fn webseed_completion_aborts_redundant_p2p_and_vice_versa_with_zero_leaks() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        struct FlagDrop(Arc<AtomicBool>);
        impl Drop for FlagDrop {
            fn drop(&mut self) {
                self.0.store(true, AtomicOrdering::SeqCst);
            }
        }

        let root = [0x77u8; 32];
        let piece_size = 64 * 1024;
        let total_size = (4 * piece_size) as u64;
        let mut coord = SwarmCoordinator::new(root, total_size, piece_size, 0.05, None, None, None);
        let peer_slow = iroh::SecretKey::generate().public();
        coord.upsert_peer_bitfield(EndpointAddr::new(peer_slow), vec![true; 4]);

        let mut p2p_inflight: HashSet<usize> = HashSet::new();
        let mut p2p_inflight_peers: HashMap<usize, HashSet<EndpointId>> = HashMap::new();
        let mut p2p_inflight_started: HashMap<usize, std::time::Instant> = HashMap::new();
        let mut tracker = P2pInflightTracker::default();
        let mut p2p_set: JoinSet<(TaskId, usize, EndpointId)> = JoinSet::new();

        // Direction 1: WebSeed wins piece 0 while slow P2P task is in flight -> P2P task aborted!
        let p2p_dropped = Arc::new(AtomicBool::new(false));
        let (p2p_started_tx, mut p2p_started_rx) = tokio::sync::mpsc::channel::<()>(1);
        {
            let flag = p2p_dropped.clone();
            let h = p2p_set.spawn(async move {
                let _g = FlagDrop(flag);
                let _ = p2p_started_tx.send(()).await;
                std::future::pending::<()>().await;
                (tokio::task::id(), 0usize, peer_slow)
            });
            tracker.register(
                0,
                peer_slow,
                h,
                &mut coord,
                &mut p2p_inflight,
                &mut p2p_inflight_peers,
                &mut p2p_inflight_started,
            );
        }
        let _ = p2p_started_rx.recv().await;
        assert_eq!(coord.peer_inflight(peer_slow), 1);

        let aborted = tracker.abort_piece(
            0,
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        assert_eq!(aborted, 1);
        coord.mark_local_have(0, None, piece_size as u64);

        let err = p2p_set.join_next().await.unwrap().unwrap_err();
        assert!(err.is_cancelled());
        tracker.on_task_error(
            err.id(),
            err.is_cancelled(),
            &mut coord,
            &mut p2p_inflight,
            &mut p2p_inflight_peers,
            &mut p2p_inflight_started,
        );
        assert!(p2p_dropped.load(AtomicOrdering::SeqCst));
        assert_eq!(coord.total_peer_inflight(), 0);
        assert!(p2p_inflight.is_empty());
        assert_eq!(coord.telemetry(1).endgame_cancelled_streams, 1);

        // Direction 2: P2P completes all pieces [2..=3] covered by a slow WebSeed task -> WebSeed aborted!
        let mut ws_set: JoinSet<(TaskId, usize, usize)> = JoinSet::new();
        let mut ws_handles: HashMap<TaskId, (usize, usize, AbortHandle)> = HashMap::new();
        let mut ws_inflight: HashSet<usize> = [2, 3].into_iter().collect();
        let ws_dropped = Arc::new(AtomicBool::new(false));
        let (ws_started_tx, mut ws_started_rx) = tokio::sync::mpsc::channel::<()>(1);
        {
            let flag = ws_dropped.clone();
            let h = ws_set.spawn(async move {
                let _g = FlagDrop(flag);
                let _ = ws_started_tx.send(()).await;
                std::future::pending::<()>().await;
                (tokio::task::id(), 2usize, 3usize)
            });
            ws_handles.insert(h.id(), (2, 3, h));
        }
        let _ = ws_started_rx.recv().await;

        // Only piece 2 done so far -> WebSeed still needed for piece 3.
        coord.mark_local_have(2, Some(peer_slow), piece_size as u64);
        assert_eq!(
            abort_satisfied_webseed_tasks(&mut ws_handles, &mut ws_inflight, &coord.local_pieces),
            0
        );
        assert!(!ws_dropped.load(AtomicOrdering::SeqCst));

        // Now piece 3 done -> entire [2..=3] span satisfied -> WebSeed task aborted immediately!
        coord.mark_local_have(3, Some(peer_slow), piece_size as u64);
        assert_eq!(
            abort_satisfied_webseed_tasks(&mut ws_handles, &mut ws_inflight, &coord.local_pieces),
            1
        );
        let ws_err = ws_set.join_next().await.unwrap().unwrap_err();
        assert!(ws_err.is_cancelled());
        assert!(ws_dropped.load(AtomicOrdering::SeqCst));
        assert!(ws_inflight.is_empty());
        assert!(ws_handles.is_empty());
    }

    #[test]
    fn swarm_telemetry_deserializes_legacy_json_without_endgame_cancelled_streams() {
        let legacy_json = r#"{
            "piece_rarity_distribution": {"2": 10},
            "origin_upload_ratio": 0.5,
            "endgame_duplicate_bytes": 16384,
            "peer_backoff_scores": {},
            "custom_relay_url": null,
            "custom_alpn": null,
            "active_swarms": 1
        }"#;
        let parsed: SwarmTelemetry = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.endgame_duplicate_bytes, 16384);
        assert_eq!(parsed.endgame_cancelled_streams, 0);
        assert_eq!(parsed.active_swarms, 1);
    }
}
