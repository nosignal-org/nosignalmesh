import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import {
  IconAlert,
  IconCheck,
  IconCrosshair,
  IconHardDrive,
  IconXCircle,
} from "@/components/icons";
import { cn, formatBytes } from "@/lib/utils";
import type { PreflightResult } from "@/types";

const PRESET_CAPS_GB = [25, 50, 100, 250, 500, 1000, 2000];

interface PreflightDriveBarProps {
  preflight: PreflightResult | null;
  loading: boolean;
  storageCapGb: number;
  storageUnlimited: boolean;
  onStorageCapChange: (gb: number) => void;
  onUnlimitedChange: (unlimited: boolean) => void;
  allowLowHeadroom: boolean;
  onAllowLowHeadroomChange: (allowed: boolean) => void;
  onSwitchToSlice: () => void;
  onStart?: () => void;
  startLabel?: string;
  startDisabled?: boolean;
  busy?: boolean;
  feedback?: { text: string; tone: "ok" | "err" | "info" } | null;
}

export function PreflightDriveBar({
  preflight,
  loading,
  storageCapGb,
  storageUnlimited,
  onStorageCapChange,
  onUnlimitedChange,
  allowLowHeadroom,
  onAllowLowHeadroomChange,
  onSwitchToSlice,
  onStart,
  startLabel = "Start Downloading & Seeding",
  startDisabled = false,
  busy = false,
  feedback,
}: PreflightDriveBarProps) {
  const diskTotal = preflight?.disk_total_bytes || 0;
  const diskFree = preflight?.disk_free_bytes || 0;
  const usedOnNode = preflight?.already_seeded_bytes || 0;
  const netNew = preflight?.net_new_bytes || 0;
  const overhead = (preflight?.sidecar_overhead_bytes || 0) + (preflight?.temp_staging_bytes || 0);
  const reserve = preflight?.safety_reserve_bytes || 0;
  const totalRequired = preflight?.total_required_bytes || 0;
  const capBytes = storageUnlimited ? 0 : storageCapGb * 1024 * 1024 * 1024;
  const verdict = preflight?.verdict || "ok";

  // Bar scale: total drive capacity if known, else budget or required * 1.15
  const barDenom =
    diskTotal > 0
      ? diskTotal
      : Math.max(capBytes, usedOnNode + totalRequired + reserve, 1);
  const otherUsedOnDisk = diskTotal > 0 ? Math.max(0, diskTotal - diskFree - usedOnNode) : 0;

  const pct = (val: number) => `${Math.max(0, Math.min(100, (val / barDenom) * 100)).toFixed(2)}%`;

  const neededCapGb =
    verdict === "blocked_storage_cap"
      ? Math.min(
          2000,
          Math.max(
            5,
            Math.ceil(((usedOnNode + totalRequired) / (1024 * 1024 * 1024)) / 5) * 5
          )
        )
      : storageCapGb;
  const canRaiseCap =
    verdict === "blocked_storage_cap" && usedOnNode + totalRequired <= 2000 * 1024 * 1024 * 1024;
  const shortfallBytes = Math.max(0, totalRequired - diskFree);

  const pctTrack = Math.max(0, Math.min(100, ((storageCapGb - 5) / (2000 - 5)) * 100));

  const ctaBlocked =
    busy ||
    startDisabled ||
    verdict === "blocked_insufficient_disk" ||
    verdict === "blocked_storage_cap" ||
    (verdict === "warning_low_headroom" && !allowLowHeadroom);

  return (
    <Card id="preflight-drive-guard" aria-labelledby="preflight-heading">
      <CardHeader className="py-2.5 bg-elevated/45">
        <CardTitle id="preflight-heading" className="text-[13.5px]">
          <IconHardDrive className="size-4 text-primary" />
          Pre-Flight Drive Space &amp; Storage Cap
        </CardTitle>
        <div className="flex items-center gap-2 flex-wrap">
          {preflight?.checked_via ? (
            <Badge variant="outline" size="sm" className="font-mono">
              {preflight.checked_via}
            </Badge>
          ) : null}
          {loading ? (
            <Badge variant="info-light" size="sm">Checking…</Badge>
          ) : verdict === "ok" ? (
            <Badge variant="success-light" size="sm">
              <IconCheck /> Ready to Download
            </Badge>
          ) : verdict === "warning_low_headroom" ? (
            <Badge variant="warning-light" size="sm">
              <IconAlert /> Low Headroom
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm">
              <IconXCircle />{" "}
              {verdict === "blocked_storage_cap" ? "Storage Cap Exceeded" : "Insufficient Disk"}
            </Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-3.5">
        {/* Segmented drive-space allocation bar */}
        <div>
          <div className="flex items-baseline justify-between gap-2 flex-wrap mb-1.5 text-[12px]">
            <span className="font-medium text-prose num">
              {diskTotal > 0
                ? `${formatBytes(diskFree)} free of ${formatBytes(diskTotal)} drive`
                : `Required: ${formatBytes(totalRequired)} net-new`}
            </span>
            <span className="text-muted-foreground num">
              {preflight
                ? `Projected free: ${formatBytes(Math.max(0, preflight.projected_free_after_bytes))}`
                : "Calculating space…"}
            </span>
          </div>

          <div
            className="w-full h-3.5 rounded-[6px] bg-input border border-border overflow-hidden flex"
            role="img"
            aria-label="Segmented drive space allocation bar"
          >
            {otherUsedOnDisk > 0 ? (
              <div
                className="h-full bg-[#38443d]"
                style={{ width: pct(otherUsedOnDisk) }}
                title={`Other files on drive: ${formatBytes(otherUsedOnDisk)}`}
              />
            ) : null}
            {usedOnNode > 0 ? (
              <div
                className="h-full bg-info/80"
                style={{ width: pct(usedOnNode) }}
                title={`Already used by node: ${formatBytes(usedOnNode)}`}
              />
            ) : null}
            {netNew > 0 ? (
              <div
                className={cn(
                  "h-full",
                  verdict === "blocked_insufficient_disk" || verdict === "blocked_storage_cap"
                    ? "bg-destructive"
                    : "bg-primary"
                )}
                style={{ width: pct(netNew) }}
                title={`Net-new selection: ${formatBytes(netNew)}`}
              />
            ) : null}
            {overhead > 0 ? (
              <div
                className="h-full bg-warning/85"
                style={{ width: pct(overhead) }}
                title={`Sidecars & staging: ${formatBytes(overhead)}`}
              />
            ) : null}
            {reserve > 0 ? (
              <div
                className="h-full bg-[#52432a]"
                style={{ width: pct(reserve) }}
                title={`Safety reserve: ${formatBytes(reserve)}`}
              />
            ) : null}
            <div className="h-full flex-1 bg-success/12" title="Free remaining" />
          </div>

          {/* Legend */}
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground num">
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[2px] bg-info/80" /> Already Used:{" "}
              <strong className="text-prose font-medium">{formatBytes(usedOnNode)}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                className={cn(
                  "size-2 rounded-[2px]",
                  verdict === "blocked_insufficient_disk" || verdict === "blocked_storage_cap"
                    ? "bg-destructive"
                    : "bg-primary"
                )}
              />{" "}
              Net-New Selection:{" "}
              <strong className="text-prose font-medium">{formatBytes(netNew)}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[2px] bg-warning/85" /> Sidecars / Staging:{" "}
              <strong className="text-prose font-medium">{formatBytes(overhead)}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[2px] bg-[#52432a] border border-warning/40" />{" "}
              Safety Reserve:{" "}
              <strong className="text-prose font-medium">{formatBytes(reserve)}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-[2px] bg-success/40 border border-success/50" />{" "}
              Free Remaining:{" "}
              <strong className="text-success font-medium">
                {preflight ? formatBytes(Math.max(0, preflight.projected_free_after_bytes)) : "—"}
              </strong>
            </span>
          </div>
        </div>

        {/* Storage Cap Slider */}
        <div className="pt-2.5 border-t border-border flex flex-col gap-2">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-baseline gap-2.5">
              <label
                htmlFor="storage-cap-slider"
                className="text-[12px] font-semibold text-muted-foreground"
              >
                Storage Cap
              </label>
              <span className="text-[17px] font-semibold text-foreground num tracking-[-0.02em]">
                {storageUnlimited
                  ? "Unlimited"
                  : storageCapGb >= 1000
                    ? `${(storageCapGb / 1000).toFixed(storageCapGb % 1000 === 0 ? 0 : 2)} TB`
                    : `${storageCapGb} GB`}
              </span>
            </div>
            <Switch
              id="storage-unlimited-toggle"
              checked={storageUnlimited}
              onCheckedChange={onUnlimitedChange}
              label="Unlimited"
            />
          </div>

          <input
            type="range"
            id="storage-cap-slider"
            className="nsm-slider"
            min={5}
            max={2000}
            step={5}
            value={storageCapGb}
            disabled={storageUnlimited}
            onChange={(e) => onStorageCapChange(Number(e.target.value) || 50)}
            style={{
              background: storageUnlimited
                ? "var(--color-input)"
                : `linear-gradient(to right, var(--color-primary) 0%, var(--color-primary) ${pctTrack.toFixed(1)}%, var(--color-input) ${pctTrack.toFixed(1)}%, var(--color-input) 100%)`,
            }}
          />

          <div className="flex items-center gap-1.5 flex-wrap" role="group" aria-label="Storage cap presets">
            {PRESET_CAPS_GB.map((cap) => {
              const active = !storageUnlimited && storageCapGb === cap;
              return (
                <button
                  key={cap}
                  type="button"
                  disabled={storageUnlimited}
                  onClick={() => onStorageCapChange(cap)}
                  className={cn(
                    "h-6 px-2.5 rounded-full border text-[11.5px] font-medium num cursor-pointer transition-colors disabled:opacity-45 disabled:cursor-not-allowed",
                    active
                      ? "bg-primary/15 border-primary/45 text-primary"
                      : "bg-input border-border text-muted-foreground hover:border-border-strong hover:text-foreground"
                  )}
                >
                  {cap >= 1000 ? `${cap / 1000} TB` : `${cap} GB`}
                </button>
              );
            })}
          </div>
        </div>

        {/* Semantic ReUI Alerts for warning/blocked states */}
        {verdict === "warning_low_headroom" ? (
          <Alert variant="warning">
            <IconAlert />
            <AlertTitle>Low disk headroom after download</AlertTitle>
            <AlertDescription>
              <p className="m-0">
                {preflight?.warnings[0] ||
                  `This selection dips into your ${formatBytes(reserve)} safety reserve (${formatBytes(Math.max(0, preflight?.projected_free_after_bytes || 0))} left after completion).`}
              </p>
              <label className="mt-1 inline-flex items-center gap-2 text-[12.5px] font-medium text-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  id="low-headroom-confirm"
                  checked={allowLowHeadroom}
                  onChange={(e) => onAllowLowHeadroomChange(e.target.checked)}
                  className="size-4 accent-warning cursor-pointer"
                />
                Proceed with low disk headroom
              </label>
            </AlertDescription>
          </Alert>
        ) : null}

        {verdict === "blocked_storage_cap" ? (
          <Alert variant="destructive">
            <IconXCircle />
            <AlertTitle>Selection exceeds your {storageCapGb} GB storage cap</AlertTitle>
            <AlertDescription>
              <p className="m-0">
                Total footprint ({formatBytes(usedOnNode + totalRequired)}) exceeds the configured
                budget by{" "}
                <strong className="num text-foreground">
                  {formatBytes(Math.max(0, usedOnNode + totalRequired - capBytes))}
                </strong>
                . Raise the cap, switch to a smaller area slice, or deselect packs.
              </p>
            </AlertDescription>
            <AlertAction>
              {canRaiseCap ? (
                <Button
                  size="sm"
                  variant="default"
                  onClick={() => onStorageCapChange(neededCapGb)}
                >
                  Raise cap to {neededCapGb} GB
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="default"
                  onClick={() => onUnlimitedChange(true)}
                >
                  Set Unlimited Cap
                </Button>
              )}
              <Button size="sm" variant="outline" onClick={onSwitchToSlice}>
                <IconCrosshair /> Switch to Custom Area Slice
              </Button>
            </AlertAction>
          </Alert>
        ) : null}

        {verdict === "blocked_insufficient_disk" ? (
          <Alert variant="destructive">
            <IconXCircle />
            <AlertTitle>Insufficient physical disk space — download blocked</AlertTitle>
            <AlertDescription>
              <p className="m-0">
                Requires{" "}
                <strong className="num text-foreground">{formatBytes(totalRequired)}</strong>{" "}
                (including sidecars and staging), but only{" "}
                <strong className="num text-foreground">{formatBytes(diskFree)}</strong> is free on{" "}
                <code className="font-mono text-[11.5px]">
                  {preflight?.checked_path || "downloads drive"}
                </code>
                . Free at least{" "}
                <strong className="num text-foreground">{formatBytes(shortfallBytes)}</strong> or
                slice a smaller area.
              </p>
            </AlertDescription>
            <AlertAction>
              <Badge variant="destructive-light" size="lg" className="num">
                Free {formatBytes(shortfallBytes)} on drive
              </Badge>
              <Button size="sm" variant="outline" onClick={onSwitchToSlice}>
                <IconCrosshair /> Switch to Custom Area Slice
              </Button>
            </AlertAction>
          </Alert>
        ) : null}

        {/* Action Footer */}
        {onStart ? (
          <div className="pt-2 border-t border-border flex items-center justify-between gap-3 flex-wrap">
            <div className="text-[12.5px] text-muted-foreground num">
              {preflight ? (
                <>
                  <strong className="text-foreground">{preflight.net_new_pack_count}</strong> net-new
                  pack{preflight.net_new_pack_count === 1 ? "" : "s"} ({formatBytes(totalRequired)}
                  {preflight.already_seeded_count > 0
                    ? ` · ${preflight.already_seeded_count} already on disk`
                    : ""}
                  )
                </>
              ) : (
                "Select packs or a starter bundle to continue"
              )}
            </div>
            <Button
              id="quickstart-btn"
              variant="default"
              size="lg"
              disabled={ctaBlocked}
              onClick={onStart}
            >
              {busy ? "Starting…" : startLabel}
            </Button>
          </div>
        ) : null}

        {feedback ? (
          <p
            role="status"
            aria-live="polite"
            className={cn(
              "m-0 text-[12.5px]",
              feedback.tone === "ok"
                ? "text-success"
                : feedback.tone === "err"
                  ? "text-destructive"
                  : "text-muted-foreground"
            )}
          >
            {feedback.text}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
