import type { CatalogPack, SyncJob } from "../types.ts";
import type { PackSlicePlan } from "./layerStore.ts";

export type TransferSourceKind = "lan" | "p2p" | "r2";

export interface JobSourceBadge {
  kind: TransferSourceKind;
  label: string;
  bytes: number;
  pct: number | null;
  peerCount?: number;
}

export interface JobSourceBreakdown {
  badges: JobSourceBadge[];
  lanBytes: number;
  p2pBytes: number;
  p2pPeerCount: number;
  r2Bytes: number;
  totalBytes: number;
}

export interface ActiveTransfersSummary {
  activeJobs: SyncJob[];
  activeCount: number;
  totalThroughputKibS: number;
  totalBytesDownloaded: number;
  totalSizeBytes: number;
  remainingBytes: number;
  overallPct: number;
  hasLiveThroughput: boolean;
  speedLabel: string;
  etaLabel: string;
  sources: JobSourceBreakdown;
}

const ACTIVE_STATUSES = new Set(["running", "queued", "verifying"]);
const COMPLETED_STATUSES = new Set(["completed", "verified", "done", "seeded"]);

export function isActiveTransferStatus(status: string | undefined | null): boolean {
  return ACTIVE_STATUSES.has(String(status || "").trim().toLowerCase());
}

export function isCompletedTransferStatus(status: string | undefined | null): boolean {
  return COMPLETED_STATUSES.has(String(status || "").trim().toLowerCase());
}

function isPrivateLanKey(keyLow: string): boolean {
  if (
    keyLow.includes("lan_mdns") ||
    keyLow.includes("lan_peer") ||
    keyLow.startsWith("lan:") ||
    keyLow.startsWith("lan-") ||
    keyLow.startsWith("lan_") ||
    keyLow === "lan" ||
    keyLow.includes(".local")
  ) {
    return true;
  }
  const ipMatch = keyLow.match(/(?:^|[^0-9])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?:$|[^0-9])/);
  return Boolean(ipMatch);
}

function isR2WebseedKey(keyLow: string): boolean {
  return (
    keyLow === "webseed_http" ||
    keyLow === "http_range_webseed" ||
    keyLow.startsWith("webseed") ||
    keyLow.startsWith("http_range") ||
    keyLow.startsWith("r2_") ||
    keyLow === "r2" ||
    keyLow === "cdn" ||
    keyLow.startsWith("cdn_")
  );
}

function buildBadgesFromTotals(
  lanBytes: number,
  p2pBytes: number,
  p2pPeerCount: number,
  r2Bytes: number,
  hasLanPath: boolean,
  hasP2pPath: boolean,
  hasR2Path: boolean
): JobSourceBreakdown {
  const totalBytes = lanBytes + p2pBytes + r2Bytes;
  const badges: JobSourceBadge[] = [];

  if (lanBytes > 0 || hasLanPath) {
    badges.push({
      kind: "lan",
      label: "LAN mDNS",
      bytes: lanBytes,
      pct: totalBytes > 0 && lanBytes > 0 ? Math.round((lanBytes / totalBytes) * 100) : null,
    });
  }

  if (p2pBytes > 0 || p2pPeerCount > 0 || hasP2pPath) {
    const count = p2pPeerCount > 0 ? p2pPeerCount : undefined;
    badges.push({
      kind: "p2p",
      label: count ? `P2P Peers (${count})` : "P2P Peers",
      bytes: p2pBytes,
      pct: totalBytes > 0 && p2pBytes > 0 ? Math.round((p2pBytes / totalBytes) * 100) : null,
      peerCount: count,
    });
  }

  if (r2Bytes > 0 || hasR2Path) {
    badges.push({
      kind: "r2",
      label: "R2 CDN",
      bytes: r2Bytes,
      pct: totalBytes > 0 && r2Bytes > 0 ? Math.round((r2Bytes / totalBytes) * 100) : null,
    });
  }

  return {
    badges,
    lanBytes,
    p2pBytes,
    p2pPeerCount,
    r2Bytes,
    totalBytes,
  };
}

export function classifyJobSources(job: Pick<SyncJob, "path_kinds" | "peer_contributions">): JobSourceBreakdown {
  const pathKinds = Array.isArray(job.path_kinds)
    ? job.path_kinds.map((k) => String(k || "").trim().toLowerCase())
    : [];
  const hasLanPath = pathKinds.some((k) => k.includes("lan"));
  const hasP2pPath = pathKinds.some(
    (k) => k.includes("quic") || k.includes("iroh") || k.includes("p2p") || k.includes("relay")
  );
  const hasR2Path = pathKinds.some(
    (k) => k.includes("webseed") || k.includes("r2") || k.includes("cdn")
  );

  let lanBytes = 0;
  let p2pBytes = 0;
  let p2pPeerCount = 0;
  let r2Bytes = 0;

  if (job.peer_contributions && typeof job.peer_contributions === "object") {
    for (const [peerKey, rawBytes] of Object.entries(job.peer_contributions)) {
      const bytes = Number(rawBytes);
      if (!Number.isFinite(bytes) || bytes <= 0) continue;
      const keyLow = String(peerKey || "").trim().toLowerCase();
      if (isR2WebseedKey(keyLow)) {
        r2Bytes += bytes;
      } else if (isPrivateLanKey(keyLow)) {
        lanBytes += bytes;
      } else if (hasLanPath && !hasP2pPath) {
        lanBytes += bytes;
      } else {
        p2pBytes += bytes;
        p2pPeerCount += 1;
      }
    }
  }

  return buildBadgesFromTotals(
    lanBytes,
    p2pBytes,
    p2pPeerCount,
    r2Bytes,
    hasLanPath,
    hasP2pPath,
    hasR2Path
  );
}

export function formatLiveSpeed(kibPerSec: number | undefined | null): string {
  const n = Number(kibPerSec);
  if (!Number.isFinite(n) || n <= 0) return "0 KB/s";
  if (n >= 1024) {
    const mb = n / 1024;
    const digits = mb >= 100 ? 0 : mb >= 10 ? 1 : 2;
    return `${mb.toFixed(digits)} MB/s`;
  }
  const digits = n >= 10 ? 0 : 1;
  return `${n.toFixed(digits)} KB/s`;
}

export function formatLiveEta(
  remainingBytes: number,
  throughputKibS: number | undefined | null,
  fallbackMbps = 100
): string {
  const rem = Number(remainingBytes);
  if (!Number.isFinite(rem) || rem <= 0) return "Done";
  const kib = Number(throughputKibS);
  if (Number.isFinite(kib) && kib > 0.5) {
    const secs = Math.max(1, Math.round(rem / (kib * 1024)));
    if (secs < 60) return `${secs}s`;
    const mins = Math.floor(secs / 60);
    const remSecs = secs % 60;
    if (mins < 10) return remSecs > 0 ? `${mins}m ${remSecs}s` : `${mins}m`;
    if (mins < 60) return `${Math.round(secs / 60)}m`;
    return `${(secs / 3600).toFixed(1)}h`;
  }
  if (fallbackMbps <= 0) return "—";
  const estSecs = Math.round((rem * 8) / (fallbackMbps * 1_000_000));
  if (estSecs < 60) return `~${Math.max(1, estSecs)}s`;
  const estMins = Math.round(estSecs / 60);
  if (estMins < 60) return `~${estMins}m`;
  return `~${(estSecs / 3600).toFixed(1)}h`;
}

export function summarizeActiveTransfers(jobs: readonly SyncJob[]): ActiveTransfersSummary {
  const activeJobs = jobs.filter((j) => isActiveTransferStatus(j.status));
  let totalThroughputKibS = 0;
  let totalBytesDownloaded = 0;
  let totalSizeBytes = 0;
  let pctSum = 0;

  let aggLanBytes = 0;
  let aggP2pBytes = 0;
  let aggR2Bytes = 0;
  let aggHasLan = false;
  let aggHasP2p = false;
  let aggHasR2 = false;
  const p2pPeers = new Set<string>();

  for (const job of activeJobs) {
    const kib = Number(job.throughput_kib_s || 0);
    if (Number.isFinite(kib) && kib > 0) totalThroughputKibS += kib;

    const dl = Math.max(0, Number(job.bytes_downloaded || 0));
    const sz = Math.max(0, Number(job.size_bytes || 0));
    totalBytesDownloaded += dl;
    totalSizeBytes += sz;
    pctSum += Math.max(0, Math.min(100, Number(job.progress_pct || 0)));

    const src = classifyJobSources(job);
    aggLanBytes += src.lanBytes;
    aggP2pBytes += src.p2pBytes;
    aggR2Bytes += src.r2Bytes;
    if (src.badges.some((b) => b.kind === "lan")) aggHasLan = true;
    if (src.badges.some((b) => b.kind === "p2p")) aggHasP2p = true;
    if (src.badges.some((b) => b.kind === "r2")) aggHasR2 = true;

    if (job.peer_contributions && typeof job.peer_contributions === "object") {
      const pathKinds = (job.path_kinds || []).map((k) => String(k || "").toLowerCase());
      const onlyLan = pathKinds.some((k) => k.includes("lan")) && !pathKinds.some((k) => k.includes("quic") || k.includes("iroh") || k.includes("p2p") || k.includes("relay"));
      for (const [peerKey, rawBytes] of Object.entries(job.peer_contributions)) {
        if (Number(rawBytes) <= 0) continue;
        const low = peerKey.toLowerCase();
        if (!isR2WebseedKey(low) && !isPrivateLanKey(low) && !onlyLan) {
          p2pPeers.add(peerKey);
        }
      }
    }
  }

  const remainingBytes = Math.max(0, totalSizeBytes - totalBytesDownloaded);
  const overallPct =
    totalSizeBytes > 0
      ? Math.max(0, Math.min(100, (totalBytesDownloaded / totalSizeBytes) * 100))
      : activeJobs.length > 0
        ? pctSum / activeJobs.length
        : 0;
  const hasLiveThroughput = totalThroughputKibS > 0.5;

  return {
    activeJobs,
    activeCount: activeJobs.length,
    totalThroughputKibS,
    totalBytesDownloaded,
    totalSizeBytes,
    remainingBytes,
    overallPct,
    hasLiveThroughput,
    speedLabel: formatLiveSpeed(totalThroughputKibS),
    etaLabel: formatLiveEta(remainingBytes, totalThroughputKibS),
    sources: buildBadgesFromTotals(
      aggLanBytes,
      aggP2pBytes,
      p2pPeers.size,
      aggR2Bytes,
      aggHasLan,
      aggHasP2p,
      aggHasR2
    ),
  };
}

export function formatPackShortLabel(
  filename: string | undefined | null,
  catalogPacks?: readonly CatalogPack[]
): string {
  const raw = String(filename || "").trim();
  if (!raw) return "Map pack";
  const isSlice = raw.toLowerCase().startsWith("slice_");
  const base = isSlice ? raw.slice(6) : raw;
  if (catalogPacks) {
    const hit = catalogPacks.find((p) => p.filename === base || p.filename === raw);
    if (hit?.title) {
      return isSlice ? `${hit.title} (Slice)` : hit.title;
    }
  }
  return raw;
}

export function detectDeltaMergeFilenames(
  slicePlans: readonly PackSlicePlan[],
  seededFilenames: ReadonlySet<string>
): string[] {
  const matches: string[] = [];
  for (const plan of slicePlans) {
    const sliceName = `slice_${plan.pack.filename}`;
    if (seededFilenames.has(sliceName)) {
      matches.push(sliceName);
    }
  }
  return matches;
}
