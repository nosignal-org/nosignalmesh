import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyJobSources,
  detectDeltaMergeFilenames,
  formatLiveEta,
  formatLiveSpeed,
  formatPackShortLabel,
  isActiveTransferStatus,
  isCompletedTransferStatus,
  summarizeActiveTransfers,
} from "../src/lib/transfers.ts";

test("classifyJobSources classifies LAN mDNS, P2P Peers (N), and R2 CDN accurately", () => {
  // Pure LAN mDNS job
  const lanJob = classifyJobSources({
    path_kinds: ["lan_mdns"],
    peer_contributions: { "lan_peer:192.168.1.42": 45_000_000 },
  });
  assert.equal(lanJob.badges.length, 1);
  assert.equal(lanJob.badges[0].kind, "lan");
  assert.equal(lanJob.badges[0].label, "LAN mDNS");
  assert.equal(lanJob.badges[0].bytes, 45_000_000);
  assert.equal(lanJob.badges[0].pct, 100);

  // Hybrid LAN + 2 P2P Iroh peers + R2 CDN webseed
  const hybrid = classifyJobSources({
    path_kinds: ["lan_mdns", "quic_direct", "iroh_relay", "http_range_webseed"],
    peer_contributions: {
      "192.168.1.15": 50_000_000,
      "peer-alpha-9f1a": 20_000_000,
      "peer-bravo-4c2d": 10_000_000,
      webseed_http: 20_000_000,
    },
  });
  assert.deepEqual(
    hybrid.badges.map((b) => [b.kind, b.label, b.pct]),
    [
      ["lan", "LAN mDNS", 50],
      ["p2p", "P2P Peers (2)", 30],
      ["r2", "R2 CDN", 20],
    ]
  );
  assert.equal(hybrid.p2pPeerCount, 2);
  assert.equal(hybrid.totalBytes, 100_000_000);

  // Path-kind only (before first peer bytes arrive)
  const r2Only = classifyJobSources({
    path_kinds: ["http_range_webseed"],
    peer_contributions: {},
  });
  assert.equal(r2Only.badges.length, 1);
  assert.equal(r2Only.badges[0].kind, "r2");
  assert.equal(r2Only.badges[0].label, "R2 CDN");
  assert.equal(r2Only.badges[0].pct, null);
});

test("formatLiveSpeed and formatLiveEta format MB/s, KB/s, live ETA, and static fallback", () => {
  assert.equal(formatLiveSpeed(0), "0 KB/s");
  assert.equal(formatLiveSpeed(6.4), "6.4 KB/s");
  assert.equal(formatLiveSpeed(640), "640 KB/s");
  assert.equal(formatLiveSpeed(2048), "2.00 MB/s");
  assert.equal(formatLiveSpeed(18_944), "18.5 MB/s");
  assert.equal(formatLiveSpeed(145_408), "142 MB/s");

  // Live ETA from actual throughput (no tilde)
  assert.equal(formatLiveEta(10 * 1024 * 1024, 1024), "10s");
  assert.equal(formatLiveEta(125 * 1024 * 1024, 1024), "2m 5s");
  assert.equal(formatLiveEta(0, 1024), "Done");

  // Static fallback before throughput starts (with tilde)
  const fallback = formatLiveEta(125_000_000, 0, 100);
  assert.ok(fallback.startsWith("~"), `Expected static fallback with ~, got ${fallback}`);
});

test("summarizeActiveTransfers aggregates live MB/s, bytes, overall pct, ETA, and sources across active jobs only", () => {
  const jobs = [
    {
      job_id: "j1",
      filename: "nosignal_routing_us_fl_2026-12.zim",
      size_bytes: 200 * 1024 * 1024,
      bytes_downloaded: 100 * 1024 * 1024,
      progress_pct: 50,
      throughput_kib_s: 10_240, // 10 MB/s
      status: "running",
      path_kinds: ["lan_mdns", "http_range_webseed"],
      peer_contributions: { "lan_peer:node1": 80_000_000, webseed_http: 20_000_000 },
    },
    {
      job_id: "j2",
      filename: "nosignal_addresses_us_fl_2026-12.zim",
      size_bytes: 100 * 1024 * 1024,
      bytes_downloaded: 50 * 1024 * 1024,
      progress_pct: 50,
      throughput_kib_s: 5_120, // 5 MB/s
      status: "running",
      path_kinds: ["quic_direct"],
      peer_contributions: { "iroh-peer-1": 50_000_000 },
    },
    {
      job_id: "j3",
      filename: "nosignal_pois_core_us_fl_2026-12.zim",
      size_bytes: 20 * 1024 * 1024,
      bytes_downloaded: 20 * 1024 * 1024,
      progress_pct: 100,
      throughput_kib_s: 99_999, // completed job must NOT inflate active speed!
      status: "completed",
    },
  ];

  assert.equal(isActiveTransferStatus("running"), true);
  assert.equal(isActiveTransferStatus("verifying"), true);
  assert.equal(isCompletedTransferStatus("completed"), true);

  const summary = summarizeActiveTransfers(jobs);
  assert.equal(summary.activeCount, 2);
  assert.equal(summary.totalThroughputKibS, 15_360);
  assert.equal(summary.speedLabel, "15.0 MB/s");
  assert.equal(summary.overallPct, 50);
  assert.equal(summary.hasLiveThroughput, true);
  // 150 MiB remaining at 15 MiB/s = 10s
  assert.equal(summary.etaLabel, "10s");
  assert.deepEqual(
    summary.sources.badges.map((b) => b.kind),
    ["lan", "p2p", "r2"]
  );
});

test("detectDeltaMergeFilenames and formatPackShortLabel detect overlapping slices and resolve titles", () => {
  const catalog = [
    {
      filename: "nosignal_terrain_us_fl_2026-12.zim",
      title: "Florida 30m Terrain Baseline",
      size_bytes: 900_000_000,
    },
  ];
  const plans = [
    { pack: catalog[0] },
    { pack: { filename: "nosignal_imagery_us_fl_z13_2026-12.zim", size_bytes: 1_400_000_000 } },
  ];
  const seeded = new Set(["slice_nosignal_terrain_us_fl_2026-12.zim"]);

  const merges = detectDeltaMergeFilenames(plans, seeded);
  assert.deepEqual(merges, ["slice_nosignal_terrain_us_fl_2026-12.zim"]);
  assert.equal(
    formatPackShortLabel("slice_nosignal_terrain_us_fl_2026-12.zim", catalog),
    "Florida 30m Terrain Baseline (Slice)"
  );
  assert.equal(
    formatPackShortLabel("nosignal_terrain_us_fl_2026-12.zim", catalog),
    "Florida 30m Terrain Baseline"
  );
});
