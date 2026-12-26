import { useRef, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import {
  IconClock,
  IconCopy,
  IconDatabase,
  IconQr,
  IconRefresh,
  IconServer,
  IconShare,
  IconShieldCheck,
  IconTerminal,
  IconUpload,
} from "@/components/icons";
import { cn, formatBytes, formatShortTime, formatSpeed, formatUptime, truncateId } from "@/lib/utils";
import { withDesktopTokenHeaders } from "@/lib/desktopToken";
import type {
  BootstrapStatus,
  InventoryArchive,
  StatsPayload,
  SummaryPayload,
  SyncJob,
} from "@/types";

export function KpiStrip({
  summary,
  stats,
}: {
  summary: SummaryPayload | null;
  stats: StatsPayload | null;
}) {
  const ds = summary?.data_shared || {};
  const node = summary?.node || {};
  const eff = summary?.effective_policy || {};
  const ledbat = summary?.ledbat || {};
  const mdb = summary?.metrics_db || {};
  const swarm = summary?.swarm || {};
  const totalPeers = node.peer_count ?? (Array.isArray(stats?.peers) ? stats.peers.length : 0);
  const connected = node.connected_count ?? 0;
  const blobs = node.archive_count ?? swarm.seeded_blobs_count ?? 0;
  const rtt = ledbat.observed_rtt_p50_ms;
  const degraded = Boolean(mdb.degraded);
  const enospc = Number(mdb.enospc_errors_total || 0);

  return (
    <section
      aria-label="Live swarm telemetry"
      className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 bg-card border border-border rounded-[10px] overflow-hidden"
    >
      <div className="p-3.5 border-b md:border-b xl:border-b-0 border-r border-border min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">WAN Served</div>
        <div className="text-[18px] font-semibold num text-foreground mt-0.5 truncate">
          {formatBytes(ds.wan_upload_bytes)}
        </div>
        <div className="text-[11.5px] text-prose num truncate">
          Down: {formatBytes(ds.wan_download_bytes)}
        </div>
      </div>

      <div className="p-3.5 border-b md:border-b xl:border-b-0 xl:border-r border-border min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">LAN Served</div>
        <div className="text-[18px] font-semibold num text-foreground mt-0.5 truncate">
          {formatBytes(ds.lan_upload_bytes)}
        </div>
        <div className="text-[11.5px] text-prose num truncate">
          Down: {formatBytes(ds.lan_download_bytes)}
        </div>
      </div>

      <div className="p-3.5 border-b xl:border-b-0 border-r border-border min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">Uptime</div>
        <div className="text-[18px] font-semibold num text-foreground mt-0.5 truncate">
          {formatUptime(node.uptime_seconds)}
        </div>
        <div className="text-[11.5px] text-prose truncate">
          Schedule: {eff.schedule_mode || "normal"}
        </div>
      </div>

      <div className="p-3.5 border-b xl:border-b-0 xl:border-r border-border min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">LEDBAT RTT</div>
        <div className="text-[18px] font-semibold num text-foreground mt-0.5 truncate">
          {rtt != null && Number.isFinite(Number(rtt)) ? `${Number(rtt).toFixed(1)} ms` : "—"}
        </div>
        <div
          className={cn(
            "text-[11.5px] truncate",
            ledbat.backoff_active
              ? "text-warning"
              : ledbat.enabled
                ? "text-success"
                : "text-muted-foreground"
          )}
        >
          {ledbat.backoff_active
            ? `Backoff (${Number(ledbat.aimd_scale || 1).toFixed(2)}x)`
            : ledbat.enabled
              ? `Healthy · target ${ledbat.target_rtt_ms ?? "—"} ms`
              : "Disabled"}
        </div>
      </div>

      <div className="p-3.5 border-r border-border min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">Swarm Peers</div>
        <div className="text-[18px] font-semibold num text-foreground mt-0.5 truncate">
          {connected} / {totalPeers}
        </div>
        <div className="text-[11.5px] text-prose num truncate">
          {blobs} {blobs === 1 ? "archive" : "archives"}
        </div>
      </div>

      <div className="p-3.5 min-w-0">
        <div className="text-[11.5px] font-medium text-muted-foreground">Metrics DB</div>
        <div className="mt-1">
          <Badge variant={degraded ? "destructive-light" : "success-light"} size="sm">
            {degraded ? "Degraded" : "Healthy"}
          </Badge>
        </div>
        <div className="text-[11.5px] text-prose num mt-1 truncate">
          {mdb.engine || "redb"} · flushes: {mdb.flush_count || 0}
          {enospc > 0 ? ` · ENOSPC:${enospc}` : ""}
        </div>
      </div>
    </section>
  );
}

export function SyncJobsCard({ jobs }: { jobs: SyncJob[] }) {
  const activeCount = jobs.filter((j) => j.status === "running" || j.status === "queued").length;
  return (
    <Card aria-labelledby="jobs-heading">
      <CardHeader>
        <CardTitle id="jobs-heading">
          <IconTerminal className="size-4 text-primary" />
          Active Downloads &amp; Sync Jobs
        </CardTitle>
        <Badge variant="outline" size="sm" radius="full" className="num">
          {activeCount} active · {jobs.length} total
        </Badge>
      </CardHeader>
      {jobs.length === 0 ? (
        <div className="p-6 text-center text-[13px] text-muted-foreground">
          No sync jobs queued yet. Use Guided Downloads above to start.
        </div>
      ) : (
        <div className="divide-y divide-border/70">
          {jobs.map((j) => {
            const pct = Math.max(0, Math.min(100, Number(j.progress_pct || 0)));
            const badgeVar =
              j.status === "completed"
                ? "success-light"
                : j.status === "running"
                  ? "info-light"
                  : j.status === "failed" || j.status === "quota_exhausted"
                    ? "destructive-light"
                    : "warning-light";
            const tone =
              j.status === "completed"
                ? "success"
                : j.status === "failed"
                  ? "destructive"
                  : "primary";
            const peerCount = j.peer_contributions ? Object.keys(j.peer_contributions).length : 0;
            return (
              <div key={j.job_id} className="px-4 py-3 flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[13px] font-medium text-foreground truncate max-w-[440px]">
                    {j.filename || truncateId(j.blake3_root || j.job_id)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {j.phase ? (
                      <Badge variant="outline" size="xs">
                        {j.phase}
                      </Badge>
                    ) : null}
                    <Badge variant={badgeVar} size="xs">
                      {j.status}
                    </Badge>
                  </div>
                </div>
                <Progress value={pct} tone={tone} label={`Progress for ${j.filename || j.job_id}`} />
                <div className="flex items-center justify-between gap-2 text-[11.5px] text-muted-foreground num flex-wrap">
                  <span>
                    {formatBytes(j.bytes_downloaded)} / {formatBytes(j.size_bytes)} ({pct.toFixed(1)}%)
                  </span>
                  <span>
                    {formatSpeed(j.throughput_kib_s)}
                    {peerCount > 0 ? ` · ${peerCount} peer(s)` : ""}
                  </span>
                </div>
                {j.error_message || j.error_code ? (
                  <div className="text-[12px] text-destructive">
                    {j.error_message || j.error_code}
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

export function InventoryCard({
  archives,
  verifiedCount,
  apiFetch,
  onShareFile,
  onRefreshLive,
}: {
  archives: InventoryArchive[];
  verifiedCount: number;
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  onShareFile: (archive: InventoryArchive) => void;
  onRefreshLive: () => void;
}) {
  const [filter, setFilter] = useState("");
  const [uploading, setUploading] = useState(false);
  const [uploadMsg, setUploadMsg] = useState<{ text: string; tone: "ok" | "err" } | null>(null);
  const [lastUploaded, setLastUploaded] = useState<InventoryArchive | null>(null);
  const [descTitle, setDescTitle] = useState("");
  const [descText, setDescText] = useState("");
  const [descTags, setDescTags] = useState("");
  const [descVisibility, setDescVisibility] = useState<"link_only" | "catalog">("link_only");
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const q = filter.trim().toLowerCase();
  const filtered = !q
    ? archives
    : archives.filter((a) =>
        [a.title, a.filename, a.region, a.project, a.file_kind, a.mime_type, (a.tags || []).join(" ")]
          .join(" ")
          .toLowerCase()
          .includes(q)
      );

  async function handleUploadFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setUploading(true);
    setUploadMsg(null);
    setLastUploaded(null);
    let last: InventoryArchive | null = null;
    try {
      for (const file of Array.from(fileList)) {
        const resp = await fetch("/api/mesh/files/upload?overwrite=1", {
          method: "POST",
          credentials: "same-origin",
          headers: withDesktopTokenHeaders({ "X-Filename": file.name }),
          body: file,
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setUploadMsg({
            text: String(data.error || `Upload failed for ${file.name} (HTTP ${resp.status})`),
            tone: "err",
          });
          continue;
        }
        const tags = descTags
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 12);
        if (descTitle.trim() || descText.trim() || tags.length > 0 || descVisibility !== "link_only") {
          await apiFetch(`/api/mesh/files/${encodeURIComponent(file.name)}/metadata`, {
            method: "PUT",
            body: JSON.stringify({
              title: descTitle.trim() || undefined,
              description: descText.trim() || undefined,
              tags,
              visibility: descVisibility,
            }),
          }).catch(() => {});
        }
        last = {
          filename: String(data.filename || file.name),
          title: descTitle.trim() || String(data.filename || file.name),
          size_bytes: Number(data.size_bytes || file.size),
          blake3_root: data.blake3_root ? String(data.blake3_root) : undefined,
          ticket: data.ticket ? String(data.ticket) : undefined,
          mime_type: data.mime_type ? String(data.mime_type) : undefined,
          file_kind: data.file_kind ? String(data.file_kind) : undefined,
          visibility: descVisibility,
          tags,
          complete: Boolean(data.indexed),
        };
      }
      if (last) {
        setLastUploaded(last);
        setUploadMsg({
          text: `Uploaded & BLAKE3-indexed ${last.filename} — ready to share via zero-IP ticket or QR.`,
          tone: "ok",
        });
        setDescTitle("");
        setDescText("");
        setDescTags("");
        onRefreshLive();
      }
    } catch {
      setUploadMsg({ text: "Network error uploading file.", tone: "err" });
    } finally {
      setUploading(false);
    }
  }

  return (
    <Card aria-labelledby="inv-heading">
      <CardHeader>
        <CardTitle id="inv-heading">
          <IconDatabase className="size-4 text-primary" />
          Seeded Files &amp; Archives
        </CardTitle>
        <div className="flex items-center gap-2 flex-wrap">
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter files or tags…"
            aria-label="Filter seeded inventory"
            className="h-7 w-[180px] rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary"
          />
          <input
            ref={fileInputRef}
            id="any-file-upload-input"
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              handleUploadFiles(e.target.files);
              e.target.value = "";
            }}
          />
          <Button
            id="btn-upload-any-file"
            size="xs"
            variant="default"
            disabled={uploading}
            onClick={() => fileInputRef.current?.click()}
          >
            <IconUpload /> {uploading ? "Uploading…" : "Upload Any File"}
          </Button>
          <Badge variant="outline" size="sm" radius="full" className="num">
            {archives.length} items{verifiedCount > 0 ? ` · ${verifiedCount} verified` : ""}
          </Badge>
        </div>
      </CardHeader>

      <div className="px-4 py-2.5 border-b border-border bg-elevated/35 flex flex-col gap-2">
        <details className="text-[12px]">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
            Optional: Describe file before upload (title, description, tags, link-only vs catalog)
          </summary>
          <div className="mt-2 grid grid-cols-1 sm:grid-cols-4 gap-2">
            <input
              type="text"
              value={descTitle}
              onChange={(e) => setDescTitle(e.target.value)}
              placeholder="Title (optional)"
              className="h-7 rounded-[6px] border border-border bg-input px-2 text-[12px] text-foreground"
            />
            <input
              type="text"
              value={descText}
              onChange={(e) => setDescText(e.target.value)}
              placeholder="Short description"
              className="h-7 rounded-[6px] border border-border bg-input px-2 text-[12px] text-foreground"
            />
            <input
              type="text"
              value={descTags}
              onChange={(e) => setDescTags(e.target.value)}
              placeholder="Tags (comma-separated)"
              className="h-7 rounded-[6px] border border-border bg-input px-2 text-[12px] text-foreground"
            />
            <select
              value={descVisibility}
              onChange={(e) =>
                setDescVisibility(e.target.value === "catalog" ? "catalog" : "link_only")
              }
              className="h-7 rounded-[6px] border border-border bg-input px-2 text-[12px] text-foreground"
            >
              <option value="link_only">Link Only</option>
              <option value="catalog">Catalog</option>
            </select>
          </div>
        </details>

        {uploadMsg ? (
          <div className="flex items-center justify-between gap-2 flex-wrap text-[12px]">
            <span className={uploadMsg.tone === "err" ? "text-destructive" : "text-success"}>
              {uploadMsg.text}
            </span>
            {lastUploaded ? (
              <Button size="xs" variant="secondary" onClick={() => onShareFile(lastUploaded)}>
                <IconShare /> Share Now
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-[12.5px]">
          <thead className="bg-elevated border-b border-border text-[11.5px] text-muted-foreground">
            <tr>
              <th className="px-4 py-2 text-left font-semibold">File / Archive</th>
              <th className="px-4 py-2 text-right font-semibold">Size</th>
              <th className="px-4 py-2 text-right font-semibold">Tiles / Chunks</th>
              <th className="px-4 py-2 text-left font-semibold">Type &amp; Status</th>
              <th className="px-4 py-2 text-right font-semibold">Share</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-7 text-center text-muted-foreground">
                  {archives.length > 0
                    ? "No archives match your filter."
                    : "No seeded files yet. Upload any file or use Guided Downloads above."}
                </td>
              </tr>
            ) : (
              filtered.map((a) => {
                const isZim = a.filename.toLowerCase().endsWith(".zim");
                const tiles =
                  a.idx_tile_count != null
                    ? `${Number(a.idx_tile_count).toLocaleString()} tiles`
                    : "";
                const chunks = a.chunk_count ? `${a.verified_chunks || 0}/${a.chunk_count} chunks` : "";
                const countText = tiles && chunks ? `${tiles} · ${chunks}` : tiles || chunks || "—";
                return (
                  <tr
                    key={a.filename}
                    className="border-b border-border/60 last:border-b-0 hover:bg-elevated/45"
                  >
                    <td className="px-4 py-2.5 max-w-[320px]">
                      <div className="font-medium text-foreground truncate">
                        {a.title || a.filename}
                      </div>
                      <div className="text-[11px] font-mono text-muted-foreground truncate">
                        {a.filename}
                      </div>
                      {a.tags && a.tags.length > 0 ? (
                        <div className="flex items-center gap-1 mt-1 flex-wrap">
                          {a.tags.slice(0, 3).map((tag) => (
                            <Badge key={tag} variant="outline" size="xs">
                              {tag}
                            </Badge>
                          ))}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-4 py-2.5 text-right num text-prose whitespace-nowrap">
                      {formatBytes(a.size_bytes)}
                    </td>
                    <td className="px-4 py-2.5 text-right num text-muted-foreground whitespace-nowrap">
                      {countText}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1 flex-wrap">
                        <Badge
                          variant={isZim ? (a.valid_zim_header ? "success-light" : "warning-light") : "secondary"}
                          size="xs"
                          title={a.mime_type || ""}
                        >
                          {isZim ? (a.valid_zim_header ? "ZIM OK" : "ZIM ?") : a.file_kind || "file"}
                        </Badge>
                        <Badge variant={a.complete ? "info-light" : "outline"} size="xs">
                          {a.complete ? "Seeded" : "Indexing"}
                        </Badge>
                        {a.visibility === "catalog" ? (
                          <Badge variant="success-light" size="xs">Catalog</Badge>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <Button
                        size="xs"
                        variant="outline"
                        data-testid="btn-share-file"
                        onClick={() => onShareFile(a)}
                      >
                        <IconShare /> Share
                      </Button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function BootstrapStatusCard({
  bootstrap,
  refreshing,
  onRefresh,
}: {
  bootstrap: BootstrapStatus | null;
  refreshing: boolean;
  onRefresh: () => void;
}) {
  const verified = bootstrap?.verified === true;
  const stale = Boolean(bootstrap?.stale);
  const seeds = bootstrap?.mesh_seeds || [];
  const mirrors = bootstrap?.http_mirrors || [];
  const pkHint =
    bootstrap?.dns_txt_pk_match === true
      ? " (pk match)"
      : bootstrap?.dns_txt_pk_match === false
        ? " (pk mismatch)"
        : "";

  return (
    <Card aria-labelledby="bs-heading">
      <CardHeader className="py-2.5">
        <CardTitle id="bs-heading" className="text-[13.5px]">
          <IconShieldCheck className="size-4 text-primary" />
          Signed Bootstrap
        </CardTitle>
        <div className="flex items-center gap-1.5">
          {verified && stale ? (
            <Badge variant="warning-light" size="sm">Cached</Badge>
          ) : verified ? (
            <Badge variant="success-light" size="sm">Ed25519 OK</Badge>
          ) : bootstrap?.last_error ? (
            <Badge variant="destructive-light" size="sm">Error</Badge>
          ) : (
            <Badge variant="warning-light" size="sm">Pending</Badge>
          )}
          <Button
            id="btn-refresh-bootstrap"
            size="xs"
            variant="outline"
            disabled={refreshing}
            onClick={onRefresh}
            aria-label="Refresh signed bootstrap catalog"
          >
            <IconRefresh className={refreshing ? "animate-spin" : ""} /> Refresh
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-[12px]">
        <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 items-baseline">
          <span className="text-muted-foreground">Channel</span>
          <span className="text-right font-mono text-prose">{bootstrap?.channel || "prod"}</span>
          <span className="text-muted-foreground">Catalog seq</span>
          <span className="text-right font-mono num text-foreground">
            {bootstrap?.catalog_seq != null ? bootstrap.catalog_seq : "—"}
          </span>
          <span className="text-muted-foreground">Publisher</span>
          <span
            className={cn(
              "text-right font-mono truncate",
              verified ? "text-success" : "text-muted-foreground"
            )}
            title={bootstrap?.publisher_pubkey || ""}
          >
            {bootstrap?.publisher_pubkey ? truncateId(bootstrap.publisher_pubkey) : "—"}
          </span>
          <span className="text-muted-foreground">Discovery</span>
          <span className="text-right font-mono text-prose truncate">
            {(bootstrap?.dns_discovery_source || "none") + pkHint}
          </span>
          <span className="text-muted-foreground">Last sync</span>
          <span className="text-right num text-prose">
            {formatShortTime(bootstrap?.last_sync_at || bootstrap?.issued_at)}
          </span>
          <span className="text-muted-foreground">R2 Seed-Gate</span>
          <span className="text-right font-mono text-prose truncate">
            {bootstrap?.seed_gate?.url
              ? bootstrap.seed_gate.url.replace(/^https:\/\//, "")
              : "Not advertised"}
          </span>
        </div>

        {bootstrap?.last_error ? (
          <div className="text-[11.5px] text-destructive break-words">{bootstrap.last_error}</div>
        ) : null}

        <div className="pt-2 border-t border-border">
          <div className="flex items-center justify-between mb-1.5 text-[11.5px] font-semibold text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <IconServer className="size-3.5" /> Mesh Seeds
            </span>
            <span className="num">{seeds.length}</span>
          </div>
          {seeds.length === 0 ? (
            <div className="text-muted-foreground text-[11.5px]">No seeds advertised yet.</div>
          ) : (
            <div className="divide-y divide-border/50">
              {seeds.map((s, i) => (
                <div key={s.endpoint_id || i} className="py-1.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-medium text-foreground inline-flex items-center gap-1.5">
                      <span className="size-1.5 rounded-full bg-success" />
                      {s.site_name || s.name || s.role || `seed-${i + 1}`}
                    </div>
                    <div className="text-[11px] font-mono text-muted-foreground truncate">
                      {truncateId(s.endpoint_id)}
                    </div>
                  </div>
                  <span className="text-[10.5px] font-mono text-muted-foreground truncate max-w-[130px]">
                    {s.relay_url ? s.relay_url.replace(/^https:\/\//, "") : "default relay"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="pt-2 border-t border-border">
          <div className="flex items-center justify-between mb-1 text-[11.5px] font-semibold text-muted-foreground">
            <span>HTTP Mirrors</span>
            <span className="num">{mirrors.length}</span>
          </div>
          {mirrors.length === 0 ? (
            <div className="text-muted-foreground text-[11.5px]">None advertised.</div>
          ) : (
            mirrors.map((m, i) => (
              <div key={m.id || i} className="py-1 flex items-center justify-between gap-2">
                <span className="text-prose truncate">{m.label || m.id}</span>
                {m.priority != null ? (
                  <Badge variant="outline" size="xs" className="num">
                    P{m.priority}
                  </Badge>
                ) : null}
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}

export function QrPairingCard({
  svgMarkup,
  uri,
  error,
  onRefresh,
}: {
  svgMarkup: string;
  uri: string;
  error: string;
  onRefresh: () => void;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    if (!uri || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(uri);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // clipboard denied
    }
  }

  return (
    <Card aria-labelledby="qr-heading">
      <CardHeader className="py-2.5">
        <CardTitle id="qr-heading" className="text-[13.5px]">
          <IconQr className="size-4 text-primary" />
          Pair Phone QR
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div
          id="qr-svg-container"
          className="w-[204px] h-[204px] mx-auto p-2.5 rounded-[8px] bg-white flex items-center justify-center"
        >
          {svgMarkup ? (
            <div
              className="w-full h-full [&>svg]:w-full [&>svg]:h-full [&>svg]:block"
              dangerouslySetInnerHTML={{ __html: svgMarkup }}
            />
          ) : (
            <span className="text-[12px] text-[#334155] text-center">
              {error || "Loading QR code…"}
            </span>
          )}
        </div>
        <div className="p-2 rounded-[6px] border border-border bg-input font-mono text-[10.5px] leading-snug text-prose break-all max-h-[86px] overflow-y-auto">
          {uri || "nosignalmesh://node/—"}
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" className="flex-1" onClick={handleCopy}>
            <IconCopy /> {copied ? "Copied" : "Copy URI"}
          </Button>
          <Button size="sm" variant="secondary" className="flex-1" onClick={onRefresh}>
            <IconRefresh /> Refresh
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export function PolicyCard({ summary }: { summary: SummaryPayload | null }) {
  const eff = summary?.effective_policy || {};
  const quotas = summary?.quotas || {};
  const qUsage = summary?.quota_usage || {};
  const usedBytes = Number(summary?.storage?.used_bytes || 0);
  const maxMib = Number(eff.max_storage_mib || summary?.storage?.max_storage_mib || 0);
  const dailyLimitMib = Number(quotas.daily_upload_limit_mib || 0);

  return (
    <Card aria-labelledby="policy-heading">
      <CardHeader className="py-2.5">
        <CardTitle id="policy-heading" className="text-[13.5px]">
          <IconClock className="size-4 text-primary" />
          Policy &amp; Quotas
        </CardTitle>
      </CardHeader>
      <CardContent className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[12px] items-baseline">
        <span className="text-muted-foreground">Relay mode</span>
        <span className="text-right font-mono text-prose">{eff.relay_mode || "—"}</span>
        <span className="text-muted-foreground">Upload cap</span>
        <span className="text-right num text-prose">
          {eff.effective_upload_kib_s ? formatSpeed(eff.effective_upload_kib_s) : "Unlimited"}
        </span>
        <span className="text-muted-foreground">Download cap</span>
        <span className="text-right num text-prose">
          {eff.effective_download_kib_s ? formatSpeed(eff.effective_download_kib_s) : "Unlimited"}
        </span>
        <span className="text-muted-foreground">Daily WAN used</span>
        <span className="text-right num text-prose">
          {formatBytes(qUsage.daily_upload_bytes)}
          {dailyLimitMib > 0 ? ` / ${formatBytes(dailyLimitMib * 1024 * 1024)}` : ""}
        </span>
        <span className="text-muted-foreground">Storage budget</span>
        <span className="text-right num text-prose">
          {formatBytes(usedBytes)}
          {maxMib > 0 ? ` / ${formatBytes(maxMib * 1024 * 1024)}` : " / Unlimited"}
        </span>
        <span className="text-muted-foreground">Active swarms</span>
        <span className="text-right num text-prose">{summary?.swarm?.active_swarms || 0}</span>
      </CardContent>
    </Card>
  );
}
