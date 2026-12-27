import { Badge } from "@/components/ui/badge";
import { IconCheck, IconDownload } from "@/components/icons";
import {
  classifyJobSources,
  formatLiveSpeed,
  formatPackShortLabel,
  isCompletedTransferStatus,
  summarizeActiveTransfers,
  type JobSourceBadge,
} from "@/lib/transfers";
import { cn, formatBytes } from "@/lib/utils";
import type { CatalogPack, SyncJob } from "@/types";

export interface ActiveSliceProgress {
  index: number;
  total: number;
  filename: string;
  label: string;
  isDeltaMerge: boolean;
}

interface ActiveTransfersPanelProps {
  compact?: boolean;
  downloadBusy: boolean;
  jobs: SyncJob[];
  recentCompletedJobs: SyncJob[];
  activeSliceProgress: ActiveSliceProgress | null;
  catalogPacks: CatalogPack[];
  onDismissCompleted?: () => void;
}

function sourceBadgeClass(kind: JobSourceBadge["kind"]): string {
  if (kind === "lan") {
    return "bg-emerald-500/15 border-emerald-500/45 text-emerald-300";
  }
  if (kind === "p2p") {
    return "bg-sky-500/15 border-sky-500/45 text-sky-300";
  }
  return "bg-amber-500/15 border-amber-500/45 text-amber-300";
}

function formatBadgeText(badge: JobSourceBadge, compact: boolean): string {
  if (badge.pct != null && badge.bytes > 0) {
    return compact
      ? `${badge.label} ${badge.pct}%`
      : `${badge.label} · ${formatBytes(badge.bytes)} (${badge.pct}%)`;
  }
  if (badge.bytes > 0) {
    return `${badge.label} · ${formatBytes(badge.bytes)}`;
  }
  return badge.label;
}

export function ActiveTransfersPanel({
  compact = false,
  downloadBusy,
  jobs,
  recentCompletedJobs,
  activeSliceProgress,
  catalogPacks,
  onDismissCompleted,
}: ActiveTransfersPanelProps) {
  const summary = summarizeActiveTransfers(jobs);
  const hasVisibleWork =
    downloadBusy ||
    summary.activeCount > 0 ||
    activeSliceProgress !== null ||
    recentCompletedJobs.length > 0;

  if (!hasVisibleWork) return null;

  const activeJobIds = new Set(summary.activeJobs.map((j) => j.job_id));
  const completedRows = recentCompletedJobs.filter((j) => !activeJobIds.has(j.job_id));
  const rowsToRender = [...summary.activeJobs, ...completedRows].slice(0, compact ? 5 : 8);
  const isActivelyTransferring = downloadBusy || summary.activeCount > 0 || activeSliceProgress !== null;

  const overallPctDisplay =
    summary.activeCount > 0
      ? Math.round(summary.overallPct)
      : activeSliceProgress
        ? Math.max(
            6,
            Math.round(((activeSliceProgress.index - 0.5) / Math.max(1, activeSliceProgress.total)) * 100)
          )
        : completedRows.length > 0
          ? 100
          : 5;

  return (
    <section
      data-testid="active-transfers-panel"
      aria-label="Active downloads and live transfer telemetry"
      className={cn(
        "rounded-[9px] border bg-card flex flex-col gap-2",
        isActivelyTransferring ? "border-primary/55 bg-primary/[0.04]" : "border-border",
        compact ? "p-2.5" : "p-3.5"
      )}
    >
      {/* Header: Status + Aggregate Live Speed + Live ETA */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-1.5 min-w-0">
          {isActivelyTransferring ? (
            <span className="size-2 rounded-full bg-primary animate-pulse shrink-0" />
          ) : (
            <span className="size-4 rounded-full bg-emerald-500/20 text-emerald-300 flex items-center justify-center shrink-0">
              <IconCheck className="size-2.5" />
            </span>
          )}
          <span className={cn("font-semibold text-foreground truncate", compact ? "text-[12px]" : "text-[13px]")}>
            {isActivelyTransferring
              ? `Active Downloads${summary.activeCount > 0 ? ` (${summary.activeCount})` : ""}`
              : `Transfers Complete (${completedRows.length})`}
          </span>
        </div>

        <div className="flex items-center gap-1.5 shrink-0 num">
          {isActivelyTransferring ? (
            <>
              <span
                data-testid="active-transfers-speed"
                className="px-1.5 py-0.5 rounded bg-primary/15 border border-primary/35 text-primary font-mono text-[10.5px] font-semibold"
              >
                {summary.hasLiveThroughput
                  ? summary.speedLabel
                  : activeSliceProgress
                    ? "Slicing…"
                    : "Starting…"}
              </span>
              {summary.activeCount > 0 && summary.totalSizeBytes > 0 ? (
                <span
                  data-testid="active-transfers-eta"
                  className="text-[10.5px] text-muted-foreground font-mono"
                >
                  ETA {summary.etaLabel}
                </span>
              ) : null}
            </>
          ) : onDismissCompleted ? (
            <button
              type="button"
              onClick={onDismissCompleted}
              className="text-[10.5px] text-muted-foreground hover:text-foreground cursor-pointer bg-transparent border-0 px-1"
            >
              Dismiss
            </button>
          ) : null}
        </div>
      </div>

      {/* Aggregate Progress Bar */}
      {isActivelyTransferring && (summary.activeCount > 0 || activeSliceProgress) ? (
        <div className="flex flex-col gap-1" data-testid="active-transfers-overall-bar">
          <div className="flex items-center justify-between text-[10.5px] text-muted-foreground num gap-2">
            <span>
              {summary.totalSizeBytes > 0
                ? `${formatBytes(summary.totalBytesDownloaded)} / ${formatBytes(summary.totalSizeBytes)}`
                : activeSliceProgress
                  ? `Slice ${activeSliceProgress.index} of ${activeSliceProgress.total}`
                  : "Preparing transfer…"}
            </span>
            <span className="font-mono font-semibold text-foreground">{overallPctDisplay}%</span>
          </div>
          <div className="h-1.5 rounded-full bg-input overflow-hidden border border-border/70">
            <div
              className="h-full bg-primary transition-all duration-300"
              style={{ width: `${Math.max(4, Math.min(100, overallPctDisplay))}%` }}
            />
          </div>
        </div>
      ) : null}

      {/* Synchronous .zim.idx Slice Status Row */}
      {activeSliceProgress ? (
        <div
          data-testid="active-slice-status"
          className="rounded-[7px] border border-primary/40 bg-input/70 px-2 py-1.5 flex flex-col gap-1"
        >
          <div className="flex items-center justify-between gap-1.5 text-[11px]">
            <span className="font-medium text-foreground truncate flex items-center gap-1.5">
              <IconDownload className="size-3 text-primary shrink-0" />
              Slicing {activeSliceProgress.index}/{activeSliceProgress.total}: {activeSliceProgress.label}…
            </span>
            {activeSliceProgress.isDeltaMerge ? (
              <span className="px-1.5 py-0.2 rounded border border-emerald-500/45 bg-emerald-500/15 text-emerald-300 text-[9.5px] font-semibold shrink-0">
                Delta-Merge
              </span>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Per-Pack Transfer Rows with Source Breakdown Badges */}
      {rowsToRender.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          {rowsToRender.map((job) => {
            const pct = Math.max(0, Math.min(100, Number(job.progress_pct || 0)));
            const done = isCompletedTransferStatus(job.status);
            const sources = classifyJobSources(job);
            const label = formatPackShortLabel(job.filename || job.job_id, catalogPacks);
            const hasJobSpeed = Number(job.throughput_kib_s || 0) > 0.5;

            return (
              <div
                key={job.job_id}
                data-testid="transfer-job-row"
                className="rounded-[7px] border border-border/80 bg-input/55 px-2 py-1.5 flex flex-col gap-1"
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="text-[11px] font-medium text-foreground truncate" title={job.filename || job.job_id}>
                    {label}
                  </span>
                  <div className="flex items-center gap-1 shrink-0 num">
                    {!done && hasJobSpeed ? (
                      <span className="text-[10px] font-mono text-primary font-semibold">
                        {formatLiveSpeed(job.throughput_kib_s)}
                      </span>
                    ) : null}
                    <Badge
                      variant={done ? "success-light" : job.status === "verifying" ? "warning-light" : "info-light"}
                      size="xs"
                    >
                      {done ? "Done" : job.status}
                    </Badge>
                  </div>
                </div>

                <div className={cn("rounded-full bg-card overflow-hidden", compact ? "h-1" : "h-1.5")}>
                  <div
                    className={cn(
                      "h-full transition-all duration-300",
                      done ? "bg-emerald-500" : "bg-primary"
                    )}
                    style={{ width: `${done ? 100 : Math.max(4, pct)}%` }}
                  />
                </div>

                <div className="flex items-center justify-between gap-1.5 flex-wrap">
                  <span className="text-[10px] text-muted-foreground font-mono num">
                    {Number(job.size_bytes || 0) > 0
                      ? `${formatBytes(job.bytes_downloaded)} / ${formatBytes(job.size_bytes)} (${Math.round(pct)}%)`
                      : `${Math.round(pct)}%`}
                  </span>

                  {sources.badges.length > 0 ? (
                    <div className="flex items-center gap-1 flex-wrap">
                      {sources.badges.map((b) => (
                        <span
                          key={b.kind}
                          data-testid={`transfer-source-badge-${b.kind}`}
                          className={cn(
                            "px-1.5 py-0.2 rounded border text-[9.5px] font-semibold num leading-tight",
                            sourceBadgeClass(b.kind)
                          )}
                        >
                          {formatBadgeText(b, compact)}
                        </span>
                      ))}
                    </div>
                  ) : null}
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
    </section>
  );
}
