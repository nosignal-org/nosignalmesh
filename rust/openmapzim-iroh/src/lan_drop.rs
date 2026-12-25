use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    f64::consts::PI,
    path::Path,
    sync::Arc,
};

use anyhow::{bail, Result};
use iroh::EndpointAddr;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::{
    blob_store::{BAO_CHUNK_GROUP_BYTES, MAX_RANGE_LENGTH_BYTES},
    router::MeshRouter,
    swarm::{build_disjoint_chunk_stripes, select_rally_peer_for_chunk},
    ticket::{make_blob_ticket, CompactIrohUri, MissionQrPayload},
};

/// Matches `terrazim.zim-idx.v1` produced by `terrazim/zim/zim_index.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZimSpatialIndex {
    pub schema: String,
    pub zim_filename: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub bounds: Option<[f64; 4]>,
    pub tile_count: usize,
    pub tiers: HashMap<String, HashMap<String, [u64; 2]>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TileSliceRef {
    pub tier: String,
    pub z: u32,
    pub x: u32,
    pub y: u32,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BullseyeRing {
    pub radius_mi: f64,
    pub min_zoom: u32,
    pub max_zoom: u32,
    #[serde(default)]
    pub layers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BullseyeLocation {
    pub name: Option<String>,
    pub role: Option<String>,
    pub lon: f64,
    pub lat: f64,
    #[serde(default)]
    pub rings: Vec<BullseyeRing>,
}

pub fn default_pace_rings() -> Vec<BullseyeRing> {
    vec![
        BullseyeRing {
            radius_mi: 1.0,
            min_zoom: 15,
            max_zoom: 19,
            layers: None,
        },
        BullseyeRing {
            radius_mi: 5.0,
            min_zoom: 14,
            max_zoom: 17,
            layers: None,
        },
        BullseyeRing {
            radius_mi: 25.0,
            min_zoom: 12,
            max_zoom: 13,
            layers: None,
        },
        BullseyeRing {
            radius_mi: 100.0,
            min_zoom: 8,
            max_zoom: 11,
            layers: None,
        },
    ]
}

/// Converts Slippy Map tile `(z, x, y)` center to `(lon, lat)` degrees.
pub fn tile_center_lon_lat(z: u32, x: u32, y: u32) -> (f64, f64) {
    let n = (1u64 << z) as f64;
    let lon = ((x as f64 + 0.5) / n) * 360.0 - 180.0;
    let lat_rad = (PI * (1.0 - 2.0 * (y as f64 + 0.5) / n)).sinh().atan();
    let lat = lat_rad.to_degrees();
    (lon, lat)
}

/// Haversine distance in statute miles.
pub fn haversine_miles(lon1: f64, lat1: f64, lon2: f64, lat2: f64) -> f64 {
    const EARTH_RADIUS_MI: f64 = 3958.7613;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_MI * c
}

/// Selects matching tiles from `.zim.idx` inside bounding box `[west, south, east, north]`.
pub fn select_tiles_for_bbox(
    idx: &ZimSpatialIndex,
    west: f64,
    south: f64,
    east: f64,
    north: f64,
    max_zoom: Option<u32>,
) -> Vec<TileSliceRef> {
    let mut out = Vec::new();
    for (tier, coords) in &idx.tiers {
        for (key, &[offset, length]) in coords {
            let Some((z, x, y)) = parse_zxy(key) else {
                continue;
            };
            if let Some(mz) = max_zoom {
                if z > mz {
                    continue;
                }
            }
            let (lon, lat) = tile_center_lon_lat(z, x, y);
            if lon >= west && lon <= east && lat >= south && lat <= north && length > 0 {
                out.push(TileSliceRef {
                    tier: tier.clone(),
                    z,
                    x,
                    y,
                    offset,
                    length,
                });
            }
        }
    }
    out.sort();
    out
}

/// Deduplicated PACE Bullseye ring tile selector across 1-4 locations.
pub fn select_tiles_for_bullseye(
    idx: &ZimSpatialIndex,
    locations: &[BullseyeLocation],
) -> Vec<TileSliceRef> {
    let mut seen: BTreeSet<(String, u32, u32, u32)> = BTreeSet::new();
    let mut out = Vec::new();

    for loc in locations.iter().take(4) {
        let rings = if loc.rings.is_empty() {
            default_pace_rings()
        } else {
            loc.rings.clone()
        };
        for (tier, coords) in &idx.tiers {
            for (key, &[offset, length]) in coords {
                if length == 0 {
                    continue;
                }
                let Some((z, x, y)) = parse_zxy(key) else {
                    continue;
                };
                let (tlon, tlat) = tile_center_lon_lat(z, x, y);
                let dist_mi = haversine_miles(loc.lon, loc.lat, tlon, tlat);
                let matched = rings.iter().any(|r| {
                    let tier_ok = r
                        .layers
                        .as_ref()
                        .map(|ls| ls.iter().any(|l| l == tier))
                        .unwrap_or(true);
                    tier_ok && z >= r.min_zoom && z <= r.max_zoom && dist_mi <= r.radius_mi
                });
                if matched && seen.insert((tier.clone(), z, x, y)) {
                    out.push(TileSliceRef {
                        tier: tier.clone(),
                        z,
                        x,
                        y,
                        offset,
                        length,
                    });
                }
            }
        }
    }
    out.sort();
    out
}

fn parse_zxy(key: &str) -> Option<(u32, u32, u32)> {
    let mut parts = key.split('/');
    let z = parts.next()?.parse().ok()?;
    let x = parts.next()?.parse().ok()?;
    let y = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((z, x, y))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDropOffer {
    pub blake3_root: String,
    pub size_bytes: u64,
    pub blob_ticket: String,
    pub compact_uri: String,
    pub qr_uri: String,
}

/// Maximum blob size eligible for optional in-memory `iroh-blobs` `MemStore` seeding (8 MiB).
/// Larger `.zim` packs (up to tens of GB) are served exclusively via the disk-backed streaming
/// 3-file BAO `BlobStore` (`BaoRangeHandler`) to prevent OOM on mobile devices.
const MAX_MEM_STORE_SEED_BYTES: u64 = 8 * 1024 * 1024;

/// Starts serving a local `.zim` archive over `RelayMode::Disabled` LAN Drop.
pub async fn prepare_lan_drop_offer(
    router: &MeshRouter,
    short_id: &str,
    advertise_addr: &str,
    zim_path: &Path,
    mission_name: Option<String>,
    bounds: Option<[f64; 4]>,
) -> Result<LanDropOffer> {
    let (root, meta) = router.blob_store.import_file(zim_path)?;
    // Avoid whole-file RAM allocation on multi-GB packs: only seed in-memory MemStore for small blobs.
    if meta.size_bytes <= MAX_MEM_STORE_SEED_BYTES {
        if let Ok(raw) = router
            .blob_store
            .read_verified_range(&root, 0, meta.size_bytes as usize)
        {
            let _ = router.mem_blobs.blobs().add_bytes(raw).await;
        }
    }
    let root_hex = hex::encode(root);
    let ticket = make_blob_ticket(router.addr(), &root);
    let compact = CompactIrohUri::new(short_id, advertise_addr, &root_hex).to_uri();
    let qr = MissionQrPayload {
        iroh: compact.clone(),
        n: mission_name,
        b: bounds,
        l: Some(vec!["lidar".into(), "trails".into()]),
        z: Some(16),
        r: None,
        s: None,
        t: None,
        ..Default::default()
    }
    .encode_uri()?;

    Ok(LanDropOffer {
        blake3_root: root_hex,
        size_bytes: meta.size_bytes,
        blob_ticket: ticket.to_string(),
        compact_uri: compact,
        qr_uri: qr,
    })
}

/// Coalesces tile byte ranges into aligned `16 KiB` BAO chunk-group fetches (`<= 4 MiB`),
/// pulls them over QUIC (`RelayMode::Disabled`), verifies every chunk group, and extracts tiles.
pub async fn pull_zim_idx_tiles(
    router: &MeshRouter,
    peer: EndpointAddr,
    root: &[u8; 32],
    slices: &[TileSliceRef],
) -> Result<BTreeMap<String, Vec<u8>>> {
    if slices.is_empty() {
        return Ok(BTreeMap::new());
    }

    // Coalesce byte ranges into <= MAX_RANGE_LENGTH_BYTES windows aligned to 16 KiB BAO chunk groups.
    let mut intervals: Vec<(u64, u64)> = slices
        .iter()
        .map(|s| {
            let start = (s.offset / BAO_CHUNK_GROUP_BYTES as u64) * BAO_CHUNK_GROUP_BYTES as u64;
            let end = (s.offset + s.length).div_ceil(BAO_CHUNK_GROUP_BYTES as u64)
                * BAO_CHUNK_GROUP_BYTES as u64;
            (start, end)
        })
        .collect();
    intervals.sort_by_key(|x| x.0);

    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 && (e - last.0) as usize <= MAX_RANGE_LENGTH_BYTES {
                last.1 = last.1.max(e);
                continue;
            }
        }
        // Split any single range larger than MAX_RANGE_LENGTH_BYTES cleanly.
        let mut cur = s;
        while cur < e {
            let chunk_end = (cur + MAX_RANGE_LENGTH_BYTES as u64).min(e);
            merged.push((cur, chunk_end));
            cur = chunk_end;
        }
    }

    for (start, end) in merged {
        let len = end - start;
        if len == 0 {
            continue;
        }
        router
            .fetch_verified_bao_range(peer.clone(), root, start, len, 1)
            .await?;
    }

    let mut out = BTreeMap::new();
    for s in slices {
        let bytes = router
            .blob_store
            .read_verified_range(root, s.offset, s.length as usize)?;
        if bytes.len() != s.length as usize {
            bail!("short tile read for {}/{}/{}/{}", s.tier, s.z, s.x, s.y);
        }
        out.insert(format!("{}/{}/{}/{}", s.tier, s.z, s.x, s.y), bytes);
    }
    Ok(out)
}

/// Telemetry summary for a trailhead 1-to-many LAN Rally Swarm distribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RallySwarmReport {
    pub blake3_root: String,
    pub total_bytes: u64,
    pub chunk_size_bytes: usize,
    pub total_chunks: usize,
    pub receiver_count: usize,
    pub origin_bytes_uploaded: u64,
    pub origin_wire_bytes_uploaded: u64,
    pub peer_bytes_uploaded: u64,
    pub origin_upload_ratio: f64,
    pub per_receiver_origin_bytes: Vec<u64>,
    pub per_receiver_peer_bytes: Vec<u64>,
    pub all_verified: bool,
}

/// Distributes a blob from 1 origin to `N >= 2` local LAN/loopback receivers using disjoint
/// `16 KiB` BAO chunk-group stripes in phase 1, followed by peer-to-peer chunk sharing in phase 2
/// so origin egress stays bounded well below `N * file_size`.
pub async fn run_lan_rally_swarm_distribution(
    origin: &MeshRouter,
    receivers: &[&MeshRouter],
    root: [u8; 32],
    total_size: u64,
) -> Result<RallySwarmReport> {
    let n_recv = receivers.len();
    if n_recv < 2 {
        bail!("run_lan_rally_swarm_distribution requires at least 2 receivers, got {n_recv}");
    }
    if total_size == 0 {
        bail!("total_size must be > 0");
    }

    let chunk_size = BAO_CHUNK_GROUP_BYTES as u64;
    let num_chunks = total_size.div_ceil(chunk_size) as usize;
    let origin_addr = origin.addr();

    let origin_rt_before = origin.policy.runtime_state();
    let origin_wire_before = origin_rt_before
        .lan_upload_bytes
        .saturating_add(origin_rt_before.wan_upload_bytes);

    // Pre-register every peer with every other peer for loopback/LAN discovery without external lookup.
    for (i, r_i) in receivers.iter().enumerate() {
        r_i.blob_store.init_partial(&root, total_size)?;
        r_i.register_peer(origin_addr.clone());
        origin.register_peer(r_i.addr());
        for (j, r_j) in receivers.iter().enumerate() {
            if i != j {
                r_i.register_peer(r_j.addr());
            }
        }
    }

    let peer_has: Arc<RwLock<Vec<Vec<bool>>>> =
        Arc::new(RwLock::new(vec![vec![false; num_chunks]; n_recv]));
    // Seed local bitfield state for resume support.
    {
        let mut guard = peer_has.write();
        for (i, r) in receivers.iter().enumerate() {
            let bf = r.blob_store.load_bitfield(&root)?;
            for c in 0..num_chunks {
                if bf.get(c) {
                    guard[i][c] = true;
                }
            }
        }
    }

    let mut per_receiver_origin_bytes = vec![0u64; n_recv];
    let mut per_receiver_peer_bytes = vec![0u64; n_recv];
    let mut peer_upload_load = vec![0u64; n_recv];

    // Phase 1: disjoint round-robin seed stripe from origin (uploads each chunk once!).
    let stripes = build_disjoint_chunk_stripes(num_chunks, n_recv);
    let mut phase1_tasks = JoinSet::new();
    for (r_idx, chunk_indices) in stripes.into_iter().enumerate() {
        let router = receivers[r_idx].clone();
        let o_addr = origin_addr.clone();
        let has_ref = peer_has.clone();
        phase1_tasks.spawn(async move {
            let mut fetched = 0u64;
            for c_idx in chunk_indices {
                let already = has_ref.read()[r_idx][c_idx];
                if already {
                    continue;
                }
                let offset = (c_idx as u64) * chunk_size;
                let len = total_size.saturating_sub(offset).min(chunk_size);
                router
                    .fetch_verified_bao_range(o_addr.clone(), &root, offset, len, 1)
                    .await?;
                has_ref.write()[r_idx][c_idx] = true;
                fetched += len;
            }
            Ok::<_, anyhow::Error>((r_idx, fetched))
        });
    }
    while let Some(joined) = phase1_tasks.join_next().await {
        let (r_idx, fetched) = joined??;
        per_receiver_origin_bytes[r_idx] += fetched;
    }

    // Phase 2: peer-to-peer LAN exchange so receivers pull remaining 16 KiB chunks from each other.
    let recv_addrs: Vec<EndpointAddr> = receivers.iter().map(|r| r.addr()).collect();
    for _round in 0..(num_chunks * n_recv + 4) {
        let mut plan: Vec<(usize, usize, Option<usize>)> = Vec::new();
        {
            let has_guard = peer_has.read();
            for r_idx in 0..n_recv {
                for c_idx in 0..num_chunks {
                    if !has_guard[r_idx][c_idx] {
                        let peer_opt =
                            select_rally_peer_for_chunk(r_idx, c_idx, &has_guard, &peer_upload_load);
                        plan.push((r_idx, c_idx, peer_opt));
                    }
                }
            }
        }
        if plan.is_empty() {
            break;
        }
        // Account tentative load across this wave to spread uploads evenly among receivers.
        for &(_r_idx, c_idx, peer_opt) in &plan {
            if let Some(p_idx) = peer_opt {
                let offset = (c_idx as u64) * chunk_size;
                let len = total_size.saturating_sub(offset).min(chunk_size);
                peer_upload_load[p_idx] += len;
            }
        }

        let mut wave_tasks = JoinSet::new();
        for (r_idx, c_idx, peer_opt) in plan {
            let router = receivers[r_idx].clone();
            let offset = (c_idx as u64) * chunk_size;
            let len = total_size.saturating_sub(offset).min(chunk_size);
            let target_addr = match peer_opt {
                Some(p_idx) => recv_addrs[p_idx].clone(),
                None => origin_addr.clone(),
            };
            let from_origin = peer_opt.is_none();
            let has_ref = peer_has.clone();
            wave_tasks.spawn(async move {
                router
                    .fetch_verified_bao_range(target_addr, &root, offset, len, 1)
                    .await?;
                has_ref.write()[r_idx][c_idx] = true;
                Ok::<_, anyhow::Error>((r_idx, len, from_origin))
            });
        }
        while let Some(joined) = wave_tasks.join_next().await {
            let (r_idx, len, from_origin) = joined??;
            if from_origin {
                per_receiver_origin_bytes[r_idx] += len;
            } else {
                per_receiver_peer_bytes[r_idx] += len;
            }
        }
    }

    let mut all_verified = origin.blob_store.verify_blob(&root)?.verified;
    for r in receivers {
        let rep = r.blob_store.verify_blob(&root)?;
        if !rep.verified {
            all_verified = false;
        }
    }

    let origin_rt_after = origin.policy.runtime_state();
    let origin_wire_after = origin_rt_after
        .lan_upload_bytes
        .saturating_add(origin_rt_after.wan_upload_bytes);
    let origin_wire_bytes_uploaded = origin_wire_after.saturating_sub(origin_wire_before);
    let origin_bytes_uploaded: u64 = per_receiver_origin_bytes.iter().sum();
    let peer_bytes_uploaded: u64 = per_receiver_peer_bytes.iter().sum();
    let origin_upload_ratio = origin_bytes_uploaded as f64 / total_size as f64;

    Ok(RallySwarmReport {
        blake3_root: hex::encode(root),
        total_bytes: total_size,
        chunk_size_bytes: BAO_CHUNK_GROUP_BYTES,
        total_chunks: num_chunks,
        receiver_count: n_recv,
        origin_bytes_uploaded,
        origin_wire_bytes_uploaded,
        peer_bytes_uploaded,
        origin_upload_ratio,
        per_receiver_origin_bytes,
        per_receiver_peer_bytes,
        all_verified,
    })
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

    #[tokio::test]
    async fn lan_drop_loopback_zim_idx_and_bullseye_pull() {
        let dir_src = TempDir::new().unwrap();
        let dir_dst = TempDir::new().unwrap();

        let id_src = NodeIdentity::load_or_create_public(dir_src.path()).unwrap();
        let id_dst = NodeIdentity::load_or_create_public(dir_dst.path()).unwrap();

        let store_src = BlobStore::open(dir_src.path().join("blobs")).unwrap();
        let store_dst = BlobStore::open(dir_dst.path().join("blobs")).unwrap();

        let policy_src = PolicyEngine::open(dir_src.path(), PolicyConfig::default()).unwrap();
        let policy_dst = PolicyEngine::open(dir_dst.path(), PolicyConfig::default()).unwrap();

        let router_src = MeshRouter::spawn(id_src.secret_key, store_src, policy_src, RouterConfig::default())
            .await
            .unwrap();
        let router_dst = MeshRouter::spawn(id_dst.secret_key, store_dst, policy_dst, RouterConfig::default())
            .await
            .unwrap();

        // Build synthetic uncompressed ZIM-like payload (128 KiB) with 3 tile slices at different offsets.
        let mut archive_bytes = vec![0u8; 128 * 1024];
        let tile_a = b"WEBP_TILE_15_5934_12661_ZION_CORE";
        let tile_b = b"WEBP_TILE_12_741_1582_ZION_RING";
        let tile_far = b"WEBP_TILE_15_9000_12000_FAR_AWAY";

        archive_bytes[4096..4096 + tile_a.len()].copy_from_slice(tile_a);
        archive_bytes[49152..49152 + tile_b.len()].copy_from_slice(tile_b);
        archive_bytes[98304..98304 + tile_far.len()].copy_from_slice(tile_far);

        let root = router_src.import_blob(&archive_bytes).await.unwrap();

        // Construct .zim.idx with Zion tile coords: (15, 5934, 12661) ~ (-113.0, 37.2)
        let (lon_a, lat_a) = tile_center_lon_lat(15, 5934, 12661);
        let mut tiers = HashMap::new();
        let mut relief = HashMap::new();
        relief.insert("15/5934/12661".to_string(), [4096, tile_a.len() as u64]);
        relief.insert("12/741/1582".to_string(), [49152, tile_b.len() as u64]);
        relief.insert("15/9000/12000".to_string(), [98304, tile_far.len() as u64]);
        tiers.insert("terrain-rgb".to_string(), relief);

        let idx = ZimSpatialIndex {
            schema: "terrazim.zim-idx.v1".to_string(),
            zim_filename: "terrazim_us-ut-zion.zim".to_string(),
            size_bytes: archive_bytes.len() as u64,
            sha256: None,
            region: Some("us-ut-zion".to_string()),
            title: Some("Zion".to_string()),
            bounds: None,
            tile_count: 3,
            tiers,
        };

        let slices = select_tiles_for_bullseye(
            &idx,
            &[BullseyeLocation {
                name: Some("Primary".into()),
                role: Some("primary".into()),
                lon: lon_a,
                lat: lat_a,
                rings: vec![BullseyeRing {
                    radius_mi: 1.0,
                    min_zoom: 15,
                    max_zoom: 16,
                    layers: None,
                }],
            }],
        );
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].x, 5934);

        let pulled = pull_zim_idx_tiles(&router_dst, router_src.addr(), &root, &slices)
            .await
            .unwrap();
        assert_eq!(pulled.get("terrain-rgb/15/5934/12661").unwrap(), tile_a);
        // Partial pull did NOT download the unrelated far-away chunk group at 98304!
        let dst_bf = router_dst.blob_store.load_bitfield(&root).unwrap();
        assert!(dst_bf.get(0));
        assert!(!dst_bf.get(6));

        router_src.shutdown().await.unwrap();
        router_dst.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn lan_rally_swarm_three_peers_converge_and_bound_origin_egress() {
        let d_origin = TempDir::new().unwrap();
        let d_r1 = TempDir::new().unwrap();
        let d_r2 = TempDir::new().unwrap();

        let id_o = NodeIdentity::load_or_create_public(d_origin.path()).unwrap();
        let id_1 = NodeIdentity::load_or_create_public(d_r1.path()).unwrap();
        let id_2 = NodeIdentity::load_or_create_public(d_r2.path()).unwrap();

        let origin = MeshRouter::spawn(
            id_o.secret_key,
            BlobStore::open(d_origin.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_origin.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r1 = MeshRouter::spawn(
            id_1.secret_key,
            BlobStore::open(d_r1.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_r1.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();
        let r2 = MeshRouter::spawn(
            id_2.secret_key,
            BlobStore::open(d_r2.path().join("blobs")).unwrap(),
            PolicyEngine::open(d_r2.path(), PolicyConfig::default()).unwrap(),
            RouterConfig::default(),
        )
        .await
        .unwrap();

        // 16 x 16 KiB = 256 KiB deterministic archive payload.
        let file_size = 16 * BAO_CHUNK_GROUP_BYTES;
        let data: Vec<u8> = (0..file_size)
            .map(|i| ((i * 37 + 11) % 251) as u8)
            .collect();
        let expected_hash = *blake3::hash(&data).as_bytes();
        let root = origin.import_blob(&data).await.unwrap();
        assert_eq!(root, expected_hash);

        let report = run_lan_rally_swarm_distribution(&origin, &[&r1, &r2], root, file_size as u64)
            .await
            .unwrap();
        assert!(report.all_verified, "all 3 peers must verify BLAKE3 root");
        assert_eq!(report.receiver_count, 2);
        assert_eq!(report.total_chunks, 16);

        // Origin uploads strictly less than N_receivers * file_size (in fact ~1.0x file_size!).
        let max_naive_egress = 2 * file_size as u64;
        assert!(
            report.origin_bytes_uploaded < max_naive_egress,
            "expected origin_bytes_uploaded ({}) < {max_naive_egress}",
            report.origin_bytes_uploaded
        );
        assert!(
            report.origin_wire_bytes_uploaded < max_naive_egress,
            "expected origin_wire_bytes_uploaded ({}) < {max_naive_egress}",
            report.origin_wire_bytes_uploaded
        );
        assert!(
            report.origin_upload_ratio <= 1.05,
            "expected origin_upload_ratio <= 1.05, got {}",
            report.origin_upload_ratio
        );
        assert!(
            report.peer_bytes_uploaded > 0,
            "receivers must exchange chunks peer-to-peer"
        );

        // Verify all 3 peers hold identical BLAKE3-verified bytes.
        for peer in [&origin, &r1, &r2] {
            let got = peer.blob_store.read_verified_range(&root, 0, file_size).unwrap();
            assert_eq!(got.len(), file_size);
            assert_eq!(*blake3::hash(&got).as_bytes(), expected_hash);
            assert_eq!(got, data);
        }

        origin.shutdown().await.unwrap();
        r1.shutdown().await.unwrap();
        r2.shutdown().await.unwrap();
    }
}
