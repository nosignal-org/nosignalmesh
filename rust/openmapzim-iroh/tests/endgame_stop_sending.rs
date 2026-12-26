use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use iroh::{
    address_lookup::memory::MemoryLookup,
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, RelayMode,
};
use openmapzim_iroh::{
    blob_store::BlobStore,
    policy::{PolicyConfig, PolicyEngine},
    router::{MeshRouter, RouterConfig, BAO_RANGE_ALPN},
    swarm::{download_swarm_blob, SchedulerPhase, StaticPeerDiscovery, SwarmConfig},
    ticket::NodeIdentity,
};
use tempfile::TempDir;

/// Custom `/nosignalmesh/bao-range/1` peer that trickles responses on selected piece offsets
/// and listens for QUIC `STOP_SENDING` frames via `SendStream::stopped()` / `WriteError::Stopped`.
#[derive(Debug, Clone)]
struct SlowStopObservingBaoHandler {
    blob_store: BlobStore,
    piece_size: usize,
    /// Pieces with `piece_idx >= stall_from_piece_idx` trickle slowly instead of completing fast.
    stall_from_piece_idx: usize,
    streams_started: Arc<AtomicUsize>,
    stalled_streams_started: Arc<AtomicUsize>,
    streams_stopped_by_peer: Arc<AtomicUsize>,
    stalled_streams_completed_full: Arc<AtomicUsize>,
    stalled_bytes_sent: Arc<AtomicU64>,
}

impl ProtocolHandler for SlowStopObservingBaoHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        loop {
            let (mut send, mut recv) = match connection.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let h = self.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 49];
                if recv.read_exact(&mut req).await.is_err() {
                    return;
                }
                let mut root = [0u8; 32];
                root.copy_from_slice(&req[0..32]);
                let offset = u64::from_le_bytes(req[32..40].try_into().unwrap());
                let len = u64::from_le_bytes(req[40..48].try_into().unwrap());
                let meta = match h.blob_store.meta(&root) {
                    Ok(m) => m,
                    Err(_) => return,
                };
                let encoded = match h.blob_store.encode_bao_range(&root, offset, len) {
                    Ok(e) => e,
                    Err(_) => return,
                };

                h.streams_started.fetch_add(1, Ordering::SeqCst);
                let piece_idx = (offset as usize) / h.piece_size;

                let mut hdr = Vec::with_capacity(17);
                hdr.push(0u8);
                hdr.extend_from_slice(&meta.size_bytes.to_le_bytes());
                hdr.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
                if send.write_all(&hdr).await.is_err() {
                    h.streams_stopped_by_peer.fetch_add(1, Ordering::SeqCst);
                    return;
                }

                if piece_idx < h.stall_from_piece_idx {
                    if send.write_all(&encoded).await.is_ok() {
                        let _ = send.finish();
                    }
                    return;
                }

                // Stalled/slow stream: send one small chunk so the receiver is actively reading
                // mid-stream, then trickle slowly while watching for QUIC STOP_SENDING.
                h.stalled_streams_started.fetch_add(1, Ordering::SeqCst);
                let chunk_sz = 4 * 1024;
                let mut sent = 0usize;
                while sent < encoded.len() {
                    let end = (sent + chunk_sz).min(encoded.len());
                    match send.write_all(&encoded[sent..end]).await {
                        Ok(()) => {
                            let n = (end - sent) as u64;
                            sent = end;
                            h.stalled_bytes_sent.fetch_add(n, Ordering::SeqCst);
                        }
                        Err(_) => {
                            h.streams_stopped_by_peer.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    }
                    if sent < encoded.len() {
                        tokio::select! {
                            stopped = send.stopped() => {
                                // Remote dropped RecvStream -> QUIC STOP_SENDING arrived on the wire!
                                let _ = stopped;
                                h.streams_stopped_by_peer.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
                if send.finish().is_ok() {
                    h.stalled_streams_completed_full
                        .fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        Ok(())
    }
}

#[tokio::test]
async fn endgame_straggler_hedge_emits_quic_stop_sending_to_slow_peer() {
    let d_fast = TempDir::new().unwrap();
    let d_slow = TempDir::new().unwrap();
    let d_leech = TempDir::new().unwrap();

    let id_f = NodeIdentity::load_or_create_public(d_fast.path()).unwrap();
    let id_s = NodeIdentity::load_or_create_public(d_slow.path()).unwrap();
    let id_l = NodeIdentity::load_or_create_public(d_leech.path()).unwrap();

    let r_fast = MeshRouter::spawn(
        id_f.secret_key,
        BlobStore::open(d_fast.path().join("blobs")).unwrap(),
        PolicyEngine::open(d_fast.path(), PolicyConfig::default()).unwrap(),
        RouterConfig::default(),
    )
    .await
    .unwrap();

    let piece_size = 64 * 1024;
    let slow_store = BlobStore::open(d_slow.path().join("blobs")).unwrap();
    let slow_ep = Endpoint::builder(presets::Minimal)
        .secret_key(id_s.secret_key)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(MemoryLookup::new())
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();

    let handler = SlowStopObservingBaoHandler {
        blob_store: slow_store.clone(),
        piece_size,
        stall_from_piece_idx: 0, // Slow on every piece so straggler hedging always steals from it
        streams_started: Arc::new(AtomicUsize::new(0)),
        stalled_streams_started: Arc::new(AtomicUsize::new(0)),
        streams_stopped_by_peer: Arc::new(AtomicUsize::new(0)),
        stalled_streams_completed_full: Arc::new(AtomicUsize::new(0)),
        stalled_bytes_sent: Arc::new(AtomicU64::new(0)),
    };
    let slow_router = Router::builder(slow_ep.clone())
        .accept(BAO_RANGE_ALPN, handler.clone())
        .spawn();

    let r_leech = MeshRouter::spawn(
        id_l.secret_key,
        BlobStore::open(d_leech.path().join("blobs")).unwrap(),
        PolicyEngine::open(d_leech.path(), PolicyConfig::default()).unwrap(),
        RouterConfig::default(),
    )
    .await
    .unwrap();

    // 6 x 64 KiB = 384 KiB payload: slow peer trickles at 16 KiB/s (~4s per piece),
    // while fast peer completes in ms and straggler-hedges slow peer's pinned piece(s).
    let data: Vec<u8> = (0..(6 * piece_size))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let root = r_fast.import_blob(&data).await.unwrap();
    let _ = slow_store.import_bytes(&data).unwrap();

    let disc = StaticPeerDiscovery::new();
    disc.add_peer(root, slow_ep.addr());
    disc.add_peer(root, r_fast.addr());

    // Mark fast peer as origin so non-origin slow peer gets picked alongside fast peer initially,
    // guaranteeing slow peer starts at least 1 stream that fast peer steals and aborts via STOP_SENDING.
    let cfg = SwarmConfig::default().with_group_aligned_piece_size(piece_size);
    let t0 = Instant::now();
    let (telemetry, phases) = download_swarm_blob(
        &r_leech,
        &disc,
        root,
        data.len() as u64,
        Some(r_fast.endpoint.id()),
        cfg,
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();

    // Wait briefly for the QUIC STOP_SENDING packet to be processed on the loopback receiver task.
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while handler.streams_stopped_by_peer.load(Ordering::SeqCst) == 0
        && Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(r_leech.blob_store.verify_blob(&root).unwrap().verified);
    assert!(
        phases.contains(&SchedulerPhase::Endgame),
        "expected Endgame phase to be entered, phases={phases:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "swarm should complete rapidly via fast peer + STOP_SENDING abort instead of waiting for slow peer, took {elapsed:?}"
    );
    assert!(
        handler.stalled_streams_started.load(Ordering::SeqCst) >= 1,
        "slow peer must have started at least 1 stalled stream"
    );
    assert!(
        handler.streams_stopped_by_peer.load(Ordering::SeqCst) >= 1,
        "slow peer must receive genuine QUIC STOP_SENDING when fast peer wins"
    );
    assert_eq!(
        handler.stalled_streams_completed_full.load(Ordering::SeqCst),
        0,
        "slow peer must be aborted mid-stream, never allowed to run to completion"
    );
    assert!(
        telemetry.endgame_cancelled_streams >= 1,
        "telemetry must count cancelled endgame streams, got {}",
        telemetry.endgame_cancelled_streams
    );
    assert_eq!(
        telemetry.endgame_duplicate_bytes, 0,
        "aborted slow streams must not complete duplicate pieces"
    );

    slow_router.shutdown().await.unwrap();
    r_fast.shutdown().await.unwrap();
    r_leech.shutdown().await.unwrap();
}

#[tokio::test]
async fn endgame_phase_dual_hedge_emits_quic_stop_sending_on_final_pieces() {
    let d_fast = TempDir::new().unwrap();
    let d_slow = TempDir::new().unwrap();
    let d_leech = TempDir::new().unwrap();

    let id_f = NodeIdentity::load_or_create_public(d_fast.path()).unwrap();
    let id_s = NodeIdentity::load_or_create_public(d_slow.path()).unwrap();
    let id_l = NodeIdentity::load_or_create_public(d_leech.path()).unwrap();

    let r_fast = MeshRouter::spawn(
        id_f.secret_key,
        BlobStore::open(d_fast.path().join("blobs")).unwrap(),
        PolicyEngine::open(d_fast.path(), PolicyConfig::default()).unwrap(),
        RouterConfig::default(),
    )
    .await
    .unwrap();

    let piece_size = 64 * 1024;
    let num_pieces = 22usize; // 5% ceil = 2 Endgame pieces (guaranteed to hit pieces 19..22)
    let slow_store = BlobStore::open(d_slow.path().join("blobs")).unwrap();
    let slow_ep = Endpoint::builder(presets::Minimal)
        .secret_key(id_s.secret_key)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(MemoryLookup::new())
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();

    // Serve pieces 0..19 fast so both peers prove direct speed and enter SchedulerPhase::Endgame
    // eligible for dual-hedging; then trickle pieces 19..22 so fast peer wins the Endgame race
    // and emits QUIC STOP_SENDING to abort the slow sibling!
    let handler = SlowStopObservingBaoHandler {
        blob_store: slow_store.clone(),
        piece_size,
        stall_from_piece_idx: 19,
        streams_started: Arc::new(AtomicUsize::new(0)),
        stalled_streams_started: Arc::new(AtomicUsize::new(0)),
        streams_stopped_by_peer: Arc::new(AtomicUsize::new(0)),
        stalled_streams_completed_full: Arc::new(AtomicUsize::new(0)),
        stalled_bytes_sent: Arc::new(AtomicU64::new(0)),
    };
    let slow_router = Router::builder(slow_ep.clone())
        .accept(BAO_RANGE_ALPN, handler.clone())
        .spawn();

    let r_leech = MeshRouter::spawn(
        id_l.secret_key,
        BlobStore::open(d_leech.path().join("blobs")).unwrap(),
        PolicyEngine::open(d_leech.path(), PolicyConfig::default()).unwrap(),
        RouterConfig::default(),
    )
    .await
    .unwrap();

    let data: Vec<u8> = (0..(num_pieces * piece_size))
        .map(|i| ((i * 37 + 11) % 253) as u8)
        .collect();
    let root = r_fast.import_blob(&data).await.unwrap();
    let _ = slow_store.import_bytes(&data).unwrap();

    let disc = StaticPeerDiscovery::new();
    disc.add_peer(root, slow_ep.addr());
    disc.add_peer(root, r_fast.addr());

    let mut cfg = SwarmConfig::default().with_group_aligned_piece_size(piece_size);
    cfg.max_per_peer_inflight = 2;
    cfg.lan_max_per_peer_inflight = 2;
    let t0 = Instant::now();
    let (telemetry, phases) = download_swarm_blob(
        &r_leech,
        &disc,
        root,
        data.len() as u64,
        Some(r_fast.endpoint.id()),
        cfg,
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while handler.streams_stopped_by_peer.load(Ordering::SeqCst) == 0
        && Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let stalled_started = handler.stalled_streams_started.load(Ordering::SeqCst);
    let stalled_sent = handler.stalled_bytes_sent.load(Ordering::SeqCst);
    assert!(r_leech.blob_store.verify_blob(&root).unwrap().verified);
    assert!(phases.contains(&SchedulerPhase::RandomFirst));
    assert!(phases.contains(&SchedulerPhase::RarestFirst));
    assert!(phases.contains(&SchedulerPhase::Endgame));
    assert!(
        elapsed < Duration::from_secs(3),
        "Endgame dual-hedge must complete rapidly instead of waiting on slow sibling, took {elapsed:?}"
    );
    assert!(
        stalled_started >= 1,
        "slow peer must have started at least 1 Endgame hedged stream"
    );
    assert!(
        handler.streams_stopped_by_peer.load(Ordering::SeqCst) >= 1,
        "slow peer must observe QUIC STOP_SENDING on losing Endgame stream"
    );
    assert_eq!(
        handler.stalled_streams_completed_full.load(Ordering::SeqCst),
        0,
        "losing Endgame sibling must be cancelled mid-stream"
    );
    assert!(
        stalled_sent < (stalled_started as u64) * (piece_size as u64),
        "QUIC STOP_SENDING must cut off slow peer mid-transfer (sent {stalled_sent} bytes across {stalled_started} streams)"
    );
    assert!(
        telemetry.endgame_cancelled_streams >= 1,
        "telemetry.endgame_cancelled_streams must be >= 1, got {}",
        telemetry.endgame_cancelled_streams
    );
    assert!(
        telemetry.endgame_duplicate_bytes <= piece_size as u64,
        "cancelled Endgame streams must keep duplicate bytes minimal, got {}",
        telemetry.endgame_duplicate_bytes
    );

    slow_router.shutdown().await.unwrap();
    r_fast.shutdown().await.unwrap();
    r_leech.shutdown().await.unwrap();
}
