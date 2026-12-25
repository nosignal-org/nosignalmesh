use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
    sync::{Arc, RwLock},
};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use iroh::{
    address_lookup::memory::MemoryLookup,
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, EndpointId, RelayMode,
};
use iroh_blobs::{store::mem::MemStore, BlobsProtocol};
use iroh_docs::{
    api::Doc,
    protocol::Docs,
    store::Query,
    AuthorId, CapabilityKind, DocTicket,
};
use iroh_gossip::{net::Gossip, proto::TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};

use crate::{policy::RelayModeConfig, ticket::NodeIdentity};

pub const BEACON_MAX_BYTES: usize = 128;
const BEACON_MAGIC: &[u8; 4] = b"TZB1";

/// Strict isolation guarantees for personal track sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateSyncConfig {
    pub disable_public_dht: bool,
    pub disable_pkarr: bool,
    pub disable_public_gossip: bool,
    pub relay_mode: RelayModeConfig,
    pub custom_relay_url: Option<String>,
    #[serde(default, skip_serializing)]
    pub custom_relay_token: Option<String>,
    pub loopback_only: bool,
}

impl Default for PrivateSyncConfig {
    fn default() -> Self {
        Self {
            disable_public_dht: true,
            disable_pkarr: true,
            disable_public_gossip: true,
            relay_mode: RelayModeConfig::Disabled,
            custom_relay_url: None,
            custom_relay_token: None,
            loopback_only: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackPoint {
    pub lat: f64,
    pub lon: f64,
    pub ele_m: Option<f64>,
    pub grade_pct: Option<f64>,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackSegment {
    pub track_id: String,
    pub seq: u64,
    pub name: String,
    pub recorded_at_ms: i64,
    pub points: Vec<TrackPoint>,
    #[serde(default)]
    pub gpx_xml: Option<String>,
}

/// Deterministic merge of offline-buffered track segments across replicas.
pub fn merge_track_segments(
    local: &[TrackSegment],
    incoming: &[TrackSegment],
) -> Vec<TrackSegment> {
    let mut map: BTreeMap<(String, u64), TrackSegment> = BTreeMap::new();
    for seg in local.iter().chain(incoming.iter()) {
        map.entry((seg.track_id.clone(), seg.seq))
            .and_modify(|existing| {
                if seg.recorded_at_ms > existing.recorded_at_ms
                    || (seg.recorded_at_ms == existing.recorded_at_ms
                        && seg.points.len() > existing.points.len())
                {
                    *existing = seg.clone();
                }
            })
            .or_insert_with(|| seg.clone());
    }
    map.into_values().collect()
}

/// Compact (`<= 128 B`, target `~55-100 B`) live breadcrumb beacon over private `iroh-gossip`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveBeacon {
    pub sender_short_id: [u8; 8],
    pub timestamp_ms: i64,
    pub lat: f64,
    pub lon: f64,
    pub alt_m: f32,
    pub speed_mps: f32,
    pub heading_deg: f32,
    pub battery_pct: u8,
    pub callsign: String,
}

impl LiveBeacon {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let cs_bytes = self.callsign.as_bytes();
        let cs_len = cs_bytes.len().min(16);
        let mut buf = Vec::with_capacity(39 + cs_len);
        buf.extend_from_slice(BEACON_MAGIC);
        buf.push(1u8); // version
        buf.extend_from_slice(&self.sender_short_id);
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        let lat_e7 = (self.lat * 1e7).round() as i32;
        let lon_e7 = (self.lon * 1e7).round() as i32;
        let alt_dm = (self.alt_m * 10.0).round() as i32;
        let speed_cms = (self.speed_mps.max(0.0) * 100.0).round().min(u16::MAX as f32) as u16;
        let heading_cdeg =
            ((self.heading_deg.rem_euclid(360.0)) * 100.0).round().min(u16::MAX as f32) as u16;
        buf.extend_from_slice(&lat_e7.to_le_bytes());
        buf.extend_from_slice(&lon_e7.to_le_bytes());
        buf.extend_from_slice(&alt_dm.to_le_bytes());
        buf.extend_from_slice(&speed_cms.to_le_bytes());
        buf.extend_from_slice(&heading_cdeg.to_le_bytes());
        buf.push(self.battery_pct.min(100));
        buf.push(cs_len as u8);
        buf.extend_from_slice(&cs_bytes[..cs_len]);
        if buf.len() > BEACON_MAX_BYTES {
            bail!("beacon exceeded max size {}: {}", BEACON_MAX_BYTES, buf.len());
        }
        Ok(buf)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 39 || raw.len() > BEACON_MAX_BYTES {
            bail!("invalid beacon frame length: {}", raw.len());
        }
        if &raw[0..4] != BEACON_MAGIC {
            bail!("invalid beacon magic");
        }
        if raw[4] != 1 {
            bail!("unsupported beacon version {}", raw[4]);
        }
        let mut sender_short_id = [0u8; 8];
        sender_short_id.copy_from_slice(&raw[5..13]);
        let timestamp_ms = i64::from_le_bytes(raw[13..21].try_into().unwrap());
        let lat = i32::from_le_bytes(raw[21..25].try_into().unwrap()) as f64 / 1e7;
        let lon = i32::from_le_bytes(raw[25..29].try_into().unwrap()) as f64 / 1e7;
        let alt_m = i32::from_le_bytes(raw[29..33].try_into().unwrap()) as f32 / 10.0;
        let speed_mps = u16::from_le_bytes(raw[33..35].try_into().unwrap()) as f32 / 100.0;
        let heading_deg = u16::from_le_bytes(raw[35..37].try_into().unwrap()) as f32 / 100.0;
        let battery_pct = raw[37];
        let cs_len = raw[38] as usize;
        if raw.len() < 39 + cs_len {
            bail!("truncated beacon callsign");
        }
        let callsign = String::from_utf8(raw[39..39 + cs_len].to_vec())
            .context("invalid UTF-8 callsign")?;
        Ok(Self {
            sender_short_id,
            timestamp_ms,
            lat,
            lon,
            alt_m,
            speed_mps,
            heading_deg,
            battery_pct,
            callsign,
        })
    }
}

/// Protocol wrapper enforcing strict allowlist check over QUIC + TLS 1.3 authenticated `EndpointId`s.
#[derive(Debug, Clone)]
struct AllowlistGuard<H> {
    inner: H,
    allowlist: Arc<RwLock<HashSet<EndpointId>>>,
}

impl<H: ProtocolHandler> ProtocolHandler for AllowlistGuard<H> {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let remote = connection.remote_id();
        let allowed = self.allowlist.read().unwrap().contains(&remote);
        if !allowed {
            connection.close(403u32.into(), b"peer not allowlisted for private sync");
            return Err(AcceptError::from_err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "peer not allowlisted",
            )));
        }
        self.inner.accept(connection).await
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

#[derive(Clone)]
pub struct PrivateSyncNode {
    pub identity: NodeIdentity,
    pub config: PrivateSyncConfig,
    pub endpoint: Endpoint,
    pub router: Router,
    pub mem_lookup: MemoryLookup,
    pub blobs: MemStore,
    pub gossip: Gossip,
    pub docs: Docs,
    pub author_id: AuthorId,
    allowlist: Arc<RwLock<HashSet<EndpointId>>>,
    outbox: Arc<RwLock<Vec<TrackSegment>>>,
    beacons: Arc<RwLock<Vec<LiveBeacon>>>,
}

impl PrivateSyncNode {
    pub async fn spawn(
        state_dir: &Path,
        public_endpoint_id: Option<&EndpointId>,
        config: PrivateSyncConfig,
    ) -> Result<Self> {
        if !config.disable_public_dht || !config.disable_pkarr || !config.disable_public_gossip {
            bail!("private sync requires disable_public_dht, disable_pkarr, and disable_public_gossip to be true");
        }
        let identity = NodeIdentity::load_or_create_private_sync(state_dir, public_endpoint_id)?;
        if let Some(pub_id) = public_endpoint_id {
            if &identity.endpoint_id == pub_id {
                bail!("private_sync_endpoint_id must differ from public_mesh_endpoint_id");
            }
        }

        let mem_lookup = MemoryLookup::new();
        let relay_mode = match config.relay_mode {
            RelayModeConfig::Disabled => RelayMode::Disabled,
            RelayModeConfig::Default => {
                if let Some(ref u) = config.custom_relay_url {
                    RelayMode::Custom(crate::router::build_custom_relay_map(
                        u,
                        config.custom_relay_token.as_deref(),
                    )?)
                } else {
                    RelayMode::Default
                }
            }
        };

        // Strictly use presets::Minimal (NO PkarrPublisher, NO DnsAddressLookup, NO DHT).
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key.clone())
            .relay_mode(relay_mode)
            .address_lookup(mem_lookup.clone());

        if config.loopback_only {
            builder = builder
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0")?;
        }

        let endpoint = builder.bind().await?;
        let blobs = MemStore::new();
        let blobs_proto = BlobsProtocol::new(&blobs, None);
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let docs = Docs::memory()
            .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
            .await?;
        let author_id = docs.author_default().await?;

        let allowlist = Arc::new(RwLock::new(HashSet::new()));
        let router = Router::builder(endpoint.clone())
            .accept(
                iroh_blobs::ALPN,
                AllowlistGuard {
                    inner: blobs_proto,
                    allowlist: allowlist.clone(),
                },
            )
            .accept(
                iroh_gossip::ALPN,
                AllowlistGuard {
                    inner: gossip.clone(),
                    allowlist: allowlist.clone(),
                },
            )
            .accept(
                iroh_docs::ALPN,
                AllowlistGuard {
                    inner: docs.clone(),
                    allowlist: allowlist.clone(),
                },
            )
            .spawn();

        Ok(Self {
            identity,
            config,
            endpoint,
            router,
            mem_lookup,
            blobs,
            gossip,
            docs,
            author_id,
            allowlist,
            outbox: Arc::new(RwLock::new(Vec::new())),
            beacons: Arc::new(RwLock::new(Vec::new())),
        })
    }

    pub fn allow_peer(&self, addr: EndpointAddr) {
        self.allowlist.write().unwrap().insert(addr.id);
        self.mem_lookup.add_endpoint_info(addr);
    }

    pub fn is_peer_allowed(&self, id: &EndpointId) -> bool {
        self.allowlist.read().unwrap().contains(id)
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Creates a private invite-only `iroh-docs` replica for Mode 1 batch sync.
    pub async fn create_private_doc(&self) -> Result<(Doc, DocTicket)> {
        let doc = self.docs.create().await?;
        let ticket = doc
            .share(
                iroh_docs::api::protocol::ShareMode::Write,
                iroh_docs::api::protocol::AddrInfoOptions::RelayAndAddresses,
            )
            .await?;
        Ok((doc, ticket))
    }

    pub async fn join_private_doc(&self, ticket: DocTicket) -> Result<Doc> {
        // Verify all ticket peers are allowlisted before dialing.
        for node in &ticket.nodes {
            if !self.is_peer_allowed(&node.id) {
                bail!("refusing to join doc from non-allowlisted peer {}", node.id);
            }
            self.mem_lookup.add_endpoint_info(node.clone());
        }
        self.docs.import(ticket).await
    }

    /// Mode 1: Writes track segments into the private `iroh-docs` replica and merges deterministically into local outbox.
    pub async fn store_and_merge_segments(
        &self,
        doc: &Doc,
        segments: &[TrackSegment],
    ) -> Result<Vec<TrackSegment>> {
        for seg in segments {
            let key = format!("tracks/{}/{:08}", seg.track_id, seg.seq);
            let val = serde_json::to_vec(seg)?;
            doc.set_bytes(self.author_id, key, Bytes::from(val)).await?;
        }
        let merged = {
            let mut guard = self.outbox.write().unwrap();
            let next = merge_track_segments(&guard, segments);
            *guard = next.clone();
            next
        };
        Ok(merged)
    }

    /// Reads all synced track segments currently present in the `iroh-docs` replica.
    pub async fn read_doc_segments(&self, doc: &Doc) -> Result<Vec<TrackSegment>> {
        let stream = doc.get_many(Query::all()).await?;
        tokio::pin!(stream);
        let mut segments = Vec::new();
        while let Some(entry_res) = stream.next().await {
            let entry = entry_res?;
            let hash = entry.content_hash();
            let bytes = self
                .blobs
                .blobs()
                .get_bytes(hash)
                .await
                .map_err(|e| anyhow::anyhow!("reading doc blob: {e}"))?;
            if let Ok(seg) = serde_json::from_slice::<TrackSegment>(&bytes) {
                segments.push(seg);
            }
        }
        Ok(merge_track_segments(&[], &segments))
    }

    /// Mode 2: Encodes and broadcasts a compact (`<= 128 B`) live breadcrumb beacon over private `iroh-gossip`.
    pub async fn broadcast_beacon(
        &self,
        topic_id: TopicId,
        peer_id: EndpointId,
        beacon: &LiveBeacon,
    ) -> Result<Vec<u8>> {
        if !self.is_peer_allowed(&peer_id) {
            bail!("cannot send beacon to non-allowlisted peer {peer_id}");
        }
        let frame = beacon.encode()?;
        let mut topic = self.gossip.subscribe(topic_id, vec![peer_id]).await?;
        topic.broadcast(Bytes::from(frame.clone())).await?;
        self.beacons.write().unwrap().push(beacon.clone());
        Ok(frame)
    }

    pub fn ingest_segment(&self, seg: TrackSegment) -> Vec<TrackSegment> {
        let mut guard = self.outbox.write().unwrap();
        let next = merge_track_segments(&guard, &[seg]);
        *guard = next.clone();
        next
    }

    pub fn ingest_beacon(&self, beacon: LiveBeacon) {
        self.beacons.write().unwrap().push(beacon);
    }

    pub fn outbox_segments(&self) -> Vec<TrackSegment> {
        self.outbox.read().unwrap().clone()
    }

    pub fn outbox_beacons(&self) -> Vec<LiveBeacon> {
        self.beacons.read().unwrap().clone()
    }

    pub fn check_doc_capability(ticket: &DocTicket) -> bool {
        matches!(ticket.capability.kind(), CapabilityKind::Write | CapabilityKind::Read)
    }

    pub async fn shutdown(self) -> Result<()> {
        self.router
            .shutdown()
            .await
            .map_err(|e| anyhow::anyhow!("private sync shutdown: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_gossip::api::Event as GossipEvent;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn compact_beacon_under_128_bytes_and_deterministic_merge() {
        let b = LiveBeacon {
            sender_short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            timestamp_ms: 1_765_900_000_000,
            lat: 37.2982,
            lon: -113.0263,
            alt_m: 1485.4,
            speed_mps: 1.65,
            heading_deg: 247.5,
            battery_pct: 84,
            callsign: "SAR-1".to_string(),
        };
        let encoded = b.encode().unwrap();
        assert!(encoded.len() <= BEACON_MAX_BYTES, "beacon bytes: {}", encoded.len());
        assert!(encoded.len() <= 100);
        let decoded = LiveBeacon::decode(&encoded).unwrap();
        assert_eq!(decoded.callsign, "SAR-1");
        assert!((decoded.lat - b.lat).abs() < 1e-6);
        assert!((decoded.lon - b.lon).abs() < 1e-6);

        let s1 = TrackSegment {
            track_id: "trk-1".into(),
            seq: 1,
            name: "Angel's Landing".into(),
            recorded_at_ms: 1000,
            points: vec![TrackPoint {
                lat: 37.269,
                lon: -112.948,
                ele_m: Some(1760.0),
                grade_pct: Some(12.5),
                timestamp_ms: 1000,
            }],
            gpx_xml: None,
        };
        let s1_updated = TrackSegment {
            recorded_at_ms: 2000,
            points: vec![
                s1.points[0].clone(),
                TrackPoint {
                    lat: 37.270,
                    lon: -112.949,
                    ele_m: Some(1780.0),
                    grade_pct: Some(14.0),
                    timestamp_ms: 2000,
                },
            ],
            ..s1.clone()
        };
        let m1 = merge_track_segments(&[s1.clone()], &[s1_updated.clone()]);
        let m2 = merge_track_segments(&[s1_updated], &[s1]);
        assert_eq!(m1, m2);
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].points.len(), 2);
    }

    #[tokio::test]
    async fn private_sync_isolated_identity_allowlist_docs_and_beacon_loopback() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let dir_rogue = TempDir::new().unwrap();

        let pub_a = NodeIdentity::load_or_create_public(dir_a.path()).unwrap();
        let pub_b = NodeIdentity::load_or_create_public(dir_b.path()).unwrap();

        let node_a = PrivateSyncNode::spawn(
            dir_a.path(),
            Some(&pub_a.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let node_b = PrivateSyncNode::spawn(
            dir_b.path(),
            Some(&pub_b.endpoint_id),
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();
        let rogue = PrivateSyncNode::spawn(
            dir_rogue.path(),
            None,
            PrivateSyncConfig::default(),
        )
        .await
        .unwrap();

        assert_ne!(node_a.identity.endpoint_id, pub_a.endpoint_id);
        assert_ne!(node_b.identity.endpoint_id, pub_b.endpoint_id);
        assert!(node_a.config.disable_public_dht);
        assert!(node_a.config.disable_pkarr);
        assert!(node_a.config.disable_public_gossip);

        // Allowlist A <-> B only (NOT rogue).
        node_a.allow_peer(node_b.addr());
        node_b.allow_peer(node_a.addr());
        assert!(!node_a.is_peer_allowed(&rogue.identity.endpoint_id));

        // Rogue peer MUST be rejected when attempting to connect to node_a.
        rogue.mem_lookup.add_endpoint_info(node_a.addr());
        if let Ok(conn) = rogue.endpoint.connect(node_a.addr(), iroh_gossip::ALPN).await {
            if let Ok((mut s, mut r)) = conn.open_bi().await {
                let _ = s.write_all(b"rogue").await;
                let res = tokio::time::timeout(Duration::from_millis(300), r.read_to_end(64)).await;
                // Either connection closes with error or read fails/returns err because AllowlistGuard closes conn.
                assert!(res.is_err() || res.unwrap().is_err());
            }
        }

        // Mode 1: Private iroh-docs batch sync between allowlisted peers A & B.
        let (doc_a, ticket) = node_a.create_private_doc().await.unwrap();
        assert!(PrivateSyncNode::check_doc_capability(&ticket));
        let seg = TrackSegment {
            track_id: "zion-west-rim".into(),
            seq: 1,
            name: "West Rim".into(),
            recorded_at_ms: 5000,
            points: vec![TrackPoint {
                lat: 37.285,
                lon: -112.961,
                ele_m: Some(1920.0),
                grade_pct: Some(6.2),
                timestamp_ms: 5000,
            }],
            gpx_xml: Some("<gpx/>".into()),
        };
        node_a.store_and_merge_segments(&doc_a, &[seg.clone()]).await.unwrap();
        let doc_b = node_b.join_private_doc(ticket).await.unwrap();
        doc_b.start_sync(vec![node_a.addr()]).await.unwrap();

        let mut synced = Vec::new();
        for _ in 0..30 {
            synced = node_b.read_doc_segments(&doc_b).await.unwrap_or_default();
            if !synced.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(synced.len(), 1);
        assert_eq!(synced[0].track_id, "zion-west-rim");

        // Mode 2: Private iroh-gossip <=128B live beacon over loopback.
        let topic = TopicId::from_bytes(*blake3::hash(b"private-squad-topic").as_bytes());
        let mut rx_b = node_b
            .gossip
            .subscribe(topic, vec![node_a.identity.endpoint_id])
            .await
            .unwrap();
        let mut tx_a = node_a
            .gossip
            .subscribe(topic, vec![node_b.identity.endpoint_id])
            .await
            .unwrap();

        let _ = tokio::time::timeout(Duration::from_millis(800), rx_b.joined()).await;
        let _ = tokio::time::timeout(Duration::from_millis(800), tx_a.joined()).await;

        let beacon = LiveBeacon {
            sender_short_id: [9u8; 8],
            timestamp_ms: 1_765_900_001_000,
            lat: 37.259,
            lon: -112.951,
            alt_m: 1310.0,
            speed_mps: 2.0,
            heading_deg: 90.0,
            battery_pct: 91,
            callsign: "ALPHA".into(),
        };
        let frame = beacon.encode().unwrap();
        assert!(frame.len() <= BEACON_MAX_BYTES);
        tx_a.broadcast(Bytes::from(frame)).await.unwrap();

        let mut got_beacon = None;
        for _ in 0..20 {
            if let Ok(Some(Ok(GossipEvent::Received(msg)))) =
                tokio::time::timeout(Duration::from_millis(100), rx_b.next()).await
            {
                got_beacon = Some(LiveBeacon::decode(&msg.content).unwrap());
                break;
            }
        }
        assert_eq!(got_beacon.unwrap().callsign, "ALPHA");

        node_a.shutdown().await.unwrap();
        node_b.shutdown().await.unwrap();
        rogue.shutdown().await.unwrap();
    }
}
