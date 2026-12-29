import { useEffect, useMemo, useRef, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  ActiveTransfersPanel,
  type ActiveSliceProgress,
} from "@/components/ActiveTransfersPanel";
import {
  IconAlert,
  IconCheck,
  IconCrosshair,
  IconDownload,
  IconHardDrive,
  IconMap,
  IconRefresh,
  IconSearch,
} from "@/components/icons";
import { isEmbeddedInDesktopApp, openInDesktopOrBlank } from "@/lib/desktopToken";
import {
  detectDeltaMergeFilenames,
  formatPackShortLabel,
  isActiveTransferStatus,
  isCompletedTransferStatus,
  summarizeActiveTransfers,
} from "@/lib/transfers";
import {
  bboxAreaKm2,
  buildPresetLayerSets,
  buildSliceRequestBody,
  canRemoteSlicePack,
  clampInnerRadiusMi,
  clampOuterRadiusMi,
  classifyPackToStoreLayer,
  computeConcentricSelection,
  computeSelectionStorage,
  DEFAULT_INNER_RADIUS_MI,
  DEFAULT_OUTER_RADIUS_MI,
  defaultSelectedLayerIds,
  defaultUseSliceMode,
  DRAWER_QUICK_PLACES,
  evaluateAreaLayers,
  evaluateConcentricPaceAreas,
  getActiveAreaBbox,
  HERO_3D_OUTER_LAYERS,
  MAX_INNER_RADIUS_MI,
  MAX_OUTER_RADIUS_MI,
  MIN_INNER_RADIUS_MI,
  MIN_OUTER_RADIUS_MI,
  paceRadiusToBbox,
  partitionDownloadPlans,
  QUICK_PLACES,
  ringsForLayerAndScope,
  statesIntersectingBbox,
  STORE_LAYER_GROUPS,
  US_STATES,
  type AreaSelection,
  type AreaUpdatedPayload,
  type BBox,
  type ConcentricLayerSummary,
  type ConcentricPaceConfig,
  type StoreIntentPayload,
  type StoreLayerId,
} from "@/lib/layerStore";
import { cn, formatBytes, formatEta } from "@/lib/utils";
import type {
  CatalogPack,
  DrawerPresetId,
  PreflightResult,
  SliceEstimateResult,
  StoreAreaMode,
  StoreEmbedMode,
  SummaryPayload,
  SyncJob,
} from "@/types";

interface LayerStoreWizardProps {
  embedMode?: StoreEmbedMode;
  storePayload: StoreIntentPayload;
  intentSignalSeq: number;
  areaUpdatePayload?: AreaUpdatedPayload | null;
  areaUpdateSeq?: number;
  catalogPacks: CatalogPack[];
  seededFilenames: Set<string>;
  summary: SummaryPayload | null;
  jobs: SyncJob[];
  onJobsUpdate?: (jobs: SyncJob[]) => void;
  localViewerUrl: string | null;
  storageCapGb: number;
  storageUnlimited: boolean;
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  onRefreshBootstrap: () => void;
  refreshingBootstrap: boolean;
  onRefreshLive: () => void;
  onCatalogSync?: () => void;
  onOpenConsole?: () => void;
}

interface PendingDownloadTracker {
  queuedFiles: string[];
  slicedFiles: string[];
  hasTerrain: boolean;
  bbox: BBox;
  emitted: boolean;
}

const DRAWER_PRIMARY_LAYER_ORDER: readonly StoreLayerId[] = [
  "terrain_uhd",
  "terrain_base",
  "imagery",
  "streets",
  "trails",
  "pois",
  "routing",
  "addresses",
];

const DRAWER_SECONDARY_LAYER_ORDER: readonly StoreLayerId[] = [
  "boundaries",
  "landcover",
  "marine",
  "ham",
  "apps",
];

function radiusFromZoom(zoom: number | null | undefined): number {
  if (zoom == null || !Number.isFinite(zoom)) return 35;
  if (zoom >= 11) return 15;
  if (zoom >= 9) return 25;
  if (zoom >= 7) return 40;
  return 50;
}

function postParentMessage(payload: Record<string, unknown>): boolean {
  if (typeof window === "undefined" || window.parent === window) return false;
  try {
    window.parent.postMessage(payload, "*");
    return true;
  } catch {
    return false;
  }
}

export function LayerStoreWizard({
  embedMode = "page",
  storePayload,
  intentSignalSeq,
  areaUpdatePayload = null,
  areaUpdateSeq = 0,
  catalogPacks,
  seededFilenames,
  summary,
  jobs,
  onJobsUpdate,
  localViewerUrl,
  storageCapGb,
  storageUnlimited,
  apiFetch,
  onRefreshBootstrap,
  refreshingBootstrap,
  onRefreshLive,
  onCatalogSync,
  onOpenConsole,
}: LayerStoreWizardProps) {
  const isDrawer = embedMode === "drawer";
  const intent = storePayload.intent;
  const initialMode: StoreAreaMode = storePayload.areaMode ?? "pace";
  const initialPreset: DrawerPresetId = storePayload.preset ?? "hero-3d";

  const [step, setStep] = useState<1 | 2>(() => (isDrawer ? 2 : storePayload.step));
  const [preset, setPreset] = useState<DrawerPresetId>(initialPreset);
  const [areaMode, setAreaMode] = useState<StoreAreaMode>(initialMode);
  const [centerLon, setCenterLon] = useState<number>(() =>
    storePayload.center ? storePayload.center[0] : -112.95
  );
  const [centerLat, setCenterLat] = useState<number>(() =>
    storePayload.center ? storePayload.center[1] : 37.25
  );
  const [radiusMi, setRadiusMi] = useState<number>(() =>
    storePayload.radiusMiles ?? radiusFromZoom(storePayload.zoom)
  );
  const [innerRadiusMi, setInnerRadiusMi] = useState<number>(() =>
    storePayload.innerRadiusMiles != null
      ? clampInnerRadiusMi(storePayload.innerRadiusMiles)
      : DEFAULT_INNER_RADIUS_MI
  );
  const [outerRadiusMi, setOuterRadiusMi] = useState<number>(() =>
    storePayload.outerRadiusMiles != null
      ? clampOuterRadiusMi(storePayload.outerRadiusMiles)
      : DEFAULT_OUTER_RADIUS_MI
  );
  const [outerEnabled, setOuterEnabled] = useState<boolean>(() =>
    storePayload.outerEnabled != null
      ? storePayload.outerEnabled
      : initialPreset !== "lightweight-topo"
  );
  const [explicitBbox, setExplicitBbox] = useState<BBox | null>(() => storePayload.bbox ?? null);
  const [innerBboxOverride, setInnerBboxOverride] = useState<BBox | null>(
    () => storePayload.innerBbox ?? null
  );
  const [outerBboxOverride, setOuterBboxOverride] = useState<BBox | null>(
    () => storePayload.outerBbox ?? null
  );
  const [polygonBbox, setPolygonBbox] = useState<BBox>(() =>
    storePayload.bbox ?? [-113.5, 37.0, -110.5, 41.2]
  );
  const [polygonVertices, setPolygonVertices] = useState<Array<[number, number]> | null>(
    () => storePayload.polygon ?? null
  );
  const [selectedStates, setSelectedStates] = useState<string[]>(() => {
    const refBbox = storePayload.innerBbox ?? storePayload.bbox;
    if (refBbox) {
      const st = statesIntersectingBbox(refBbox);
      if (st.length > 0) return [st[0]];
    }
    return ["UT"];
  });
  const [stateFilter, setStateFilter] = useState("");
  const [showMoreLayers, setShowMoreLayers] = useState(false);

  // Page-mode selection
  const [selectedLayerIds, setSelectedLayerIds] = useState<Set<StoreLayerId>>(() =>
    defaultSelectedLayerIds(intent)
  );

  // Drawer-mode concentric Inner + Outer layer selections
  const [innerLayerIds, setInnerLayerIds] = useState<Set<StoreLayerId>>(
    () => buildPresetLayerSets(initialPreset, false, initialPreset !== "lightweight-topo").innerLayers
  );
  const [outerLayerIds, setOuterLayerIds] = useState<Set<StoreLayerId>>(
    () => buildPresetLayerSets(initialPreset, false, initialPreset !== "lightweight-topo").outerLayers
  );
  const [uhdManuallyToggled, setUhdManuallyToggled] = useState(false);

  // Default Slice .zim.idx area ON whenever coming from PACE Bullseye or Draw Polygon
  const [useSliceMode, setUseSliceMode] = useState<boolean>(() => defaultUseSliceMode(initialMode));

  // Live /api/remote/slice/estimate cache (estimateKey -> coalesced_transfer_bytes)
  const [liveSliceEstimates, setLiveSliceEstimates] = useState<Map<string, number>>(() => new Map());
  const attemptedEstimateKeysRef = useRef<Set<string>>(new Set());

  // Live preflight, download, active-slice & completion tracker
  const [storePreflight, setStorePreflight] = useState<PreflightResult | null>(null);
  const [downloadBusy, setDownloadBusy] = useState(false);
  const [downloadMsg, setDownloadMsg] = useState<{ text: string; tone: "ok" | "err" | "info" } | null>(null);
  const [hasTriggeredDownload, setHasTriggeredDownload] = useState(false);
  const [pendingTracker, setPendingTracker] = useState<PendingDownloadTracker | null>(null);
  const [activeSliceProgress, setActiveSliceProgress] = useState<ActiveSliceProgress | null>(null);
  const [liveJobs, setLiveJobs] = useState<SyncJob[]>(() => jobs);
  const [recentCompletedJobs, setRecentCompletedJobs] = useState<SyncJob[]>([]);
  const prevActiveJobMapRef = useRef<Map<string, SyncJob>>(new Map());

  // Keep local liveJobs synced whenever parent App poll updates jobs
  useEffect(() => {
    setLiveJobs(jobs);
  }, [jobs]);

  // Sync live postMessage store-intent updates from parent Tauri shell (zero iframe reload)
  useEffect(() => {
    if (intentSignalSeq === 0) return;

    const nextMode: StoreAreaMode =
      storePayload.areaMode ?? (storePayload.polygon ? "polygon" : storePayload.bbox ? "pace" : areaMode);

    setAreaMode(nextMode);
    setUseSliceMode(defaultUseSliceMode(nextMode));

    if (storePayload.preset) {
      setPreset(storePayload.preset);
      const nextOuter = storePayload.outerEnabled ?? storePayload.preset !== "lightweight-topo";
      setOuterEnabled(nextOuter);
      const sets = buildPresetLayerSets(storePayload.preset, false, nextOuter);
      setInnerLayerIds(sets.innerLayers);
      setOuterLayerIds(sets.outerLayers);
      setUhdManuallyToggled(false);
    } else if (storePayload.outerEnabled != null) {
      setOuterEnabled(storePayload.outerEnabled);
    }

    if (storePayload.innerRadiusMiles != null) {
      setInnerRadiusMi(clampInnerRadiusMi(storePayload.innerRadiusMiles));
    }
    if (storePayload.outerRadiusMiles != null) {
      setOuterRadiusMi(clampOuterRadiusMi(storePayload.outerRadiusMiles));
    }

    if (storePayload.innerBbox) {
      setInnerBboxOverride(storePayload.innerBbox);
    } else {
      setInnerBboxOverride(null);
    }
    if (storePayload.outerBbox) {
      setOuterBboxOverride(storePayload.outerBbox);
    } else {
      setOuterBboxOverride(null);
    }

    if (storePayload.bbox) {
      setExplicitBbox(storePayload.bbox);
      setPolygonBbox(storePayload.bbox);
      const st = statesIntersectingBbox(storePayload.bbox);
      if (st.length > 0) setSelectedStates([st[0]]);
    } else {
      setExplicitBbox(null);
    }

    setPolygonVertices(storePayload.polygon ?? null);

    if (storePayload.center) {
      setCenterLon(Number(storePayload.center[0].toFixed(4)));
      setCenterLat(Number(storePayload.center[1].toFixed(4)));
      if (!storePayload.bbox) {
        const st = statesIntersectingBbox([
          storePayload.center[0] - 0.1,
          storePayload.center[1] - 0.1,
          storePayload.center[0] + 0.1,
          storePayload.center[1] + 0.1,
        ]);
        if (st.length > 0) setSelectedStates([st[0]]);
      }
    }

    if (storePayload.radiusMiles && Number.isFinite(storePayload.radiusMiles)) {
      setRadiusMi(Math.round(storePayload.radiusMiles));
    } else if (storePayload.zoom != null && Number.isFinite(storePayload.zoom)) {
      setRadiusMi(radiusFromZoom(storePayload.zoom));
    }

    if (storePayload.intent === "3d") {
      setSelectedLayerIds((prev) => {
        const next = new Set(prev);
        next.add("terrain_base");
        return next;
      });
      setInnerLayerIds((prev) => {
        const next = new Set(prev);
        next.add("terrain_base");
        return next;
      });
    }

    setStep(isDrawer ? 2 : storePayload.step);
  }, [storePayload, intentSignalSeq, isDrawer]);

  // Sync live two-way `nosignal:area-updated` messages from the real MapLibre canvas
  useEffect(() => {
    if (areaUpdateSeq === 0 || !areaUpdatePayload) return;

    if (areaUpdatePayload.areaMode) {
      setAreaMode(areaUpdatePayload.areaMode);
      setUseSliceMode(defaultUseSliceMode(areaUpdatePayload.areaMode));
      if (areaUpdatePayload.areaMode === "polygon") {
        setPreset("custom");
      }
    }
    if (areaUpdatePayload.center) {
      setCenterLon(Number(areaUpdatePayload.center[0].toFixed(4)));
      setCenterLat(Number(areaUpdatePayload.center[1].toFixed(4)));
    }
    if (areaUpdatePayload.innerRadiusMiles != null) {
      setInnerRadiusMi(clampInnerRadiusMi(areaUpdatePayload.innerRadiusMiles));
    }
    if (areaUpdatePayload.outerRadiusMiles != null) {
      setOuterRadiusMi(clampOuterRadiusMi(areaUpdatePayload.outerRadiusMiles));
    }
    if (areaUpdatePayload.outerEnabled != null) {
      setOuterEnabled(areaUpdatePayload.outerEnabled);
    }
    if (areaUpdatePayload.innerBbox) {
      setInnerBboxOverride(areaUpdatePayload.innerBbox);
    } else if (areaUpdatePayload.center || areaUpdatePayload.innerRadiusMiles != null) {
      setInnerBboxOverride(null);
    }
    if (areaUpdatePayload.outerBbox) {
      setOuterBboxOverride(areaUpdatePayload.outerBbox);
    } else if (areaUpdatePayload.center || areaUpdatePayload.outerRadiusMiles != null) {
      setOuterBboxOverride(null);
    }
    if (areaUpdatePayload.bbox) {
      setExplicitBbox(areaUpdatePayload.bbox);
      setPolygonBbox(areaUpdatePayload.bbox);
      const st = statesIntersectingBbox(areaUpdatePayload.bbox);
      if (st.length > 0) setSelectedStates([st[0]]);
    }
    if (areaUpdatePayload.polygon) {
      setPolygonVertices(areaUpdatePayload.polygon);
    } else if (areaUpdatePayload.areaMode === "pace") {
      setPolygonVertices(null);
    }
  }, [areaUpdatePayload, areaUpdateSeq]);

  // Concentric evaluation (used in drawer mode)
  const concentricConfig: ConcentricPaceConfig = useMemo(
    () => ({
      preset,
      areaMode,
      centerLon,
      centerLat,
      innerRadiusMi,
      outerRadiusMi: Math.max(innerRadiusMi + 5, outerRadiusMi),
      outerEnabled,
      innerBbox: innerBboxOverride ?? (areaMode === "polygon" ? explicitBbox : null),
      outerBbox: outerBboxOverride,
      polygonBbox,
      selectedStates,
    }),
    [
      preset,
      areaMode,
      centerLon,
      centerLat,
      innerRadiusMi,
      outerRadiusMi,
      outerEnabled,
      innerBboxOverride,
      outerBboxOverride,
      explicitBbox,
      polygonBbox,
      selectedStates,
    ]
  );

  const concentricEval = useMemo(
    () => evaluateConcentricPaceAreas(catalogPacks, concentricConfig, seededFilenames),
    [catalogPacks, concentricConfig, seededFilenames]
  );

  // Auto-enable 1m LiDAR UHD in Hero 3D Slice whenever packs exist in Inner Ring!
  useEffect(() => {
    if (!isDrawer || preset !== "hero-3d" || uhdManuallyToggled) return;
    setInnerLayerIds((prev) => {
      const hasUhd = prev.has("terrain_uhd");
      if (concentricEval.hasInnerUhdPacks && !hasUhd) {
        const next = new Set(prev);
        next.add("terrain_uhd");
        return next;
      }
      if (!concentricEval.hasInnerUhdPacks && hasUhd) {
        const next = new Set(prev);
        next.delete("terrain_uhd");
        return next;
      }
      return prev;
    });
  }, [isDrawer, preset, concentricEval.hasInnerUhdPacks, uhdManuallyToggled]);

  // Page-mode single-ring evaluation
  const areaSelection: AreaSelection = useMemo(
    () => ({
      mode: areaMode,
      centerLon,
      centerLat,
      radiusMi,
      polygonBbox,
      selectedStates,
      explicitBbox,
    }),
    [areaMode, centerLon, centerLat, radiusMi, polygonBbox, selectedStates, explicitBbox]
  );

  const activeBbox = useMemo(
    () => (isDrawer ? concentricEval.effectiveBbox : getActiveAreaBbox(areaSelection)),
    [isDrawer, concentricEval.effectiveBbox, areaSelection]
  );
  const activeStates = useMemo(
    () =>
      isDrawer
        ? concentricEval.activeStates
        : areaMode === "state"
          ? selectedStates
          : statesIntersectingBbox(activeBbox),
    [isDrawer, concentricEval.activeStates, areaMode, selectedStates, activeBbox]
  );
  const activeAreaKm2 = useMemo(
    () => (isDrawer ? concentricEval.innerAreaKm2 : bboxAreaKm2(activeBbox)),
    [isDrawer, concentricEval.innerAreaKm2, activeBbox]
  );

  const layerSummaries = useMemo(
    () => evaluateAreaLayers(catalogPacks, areaSelection, seededFilenames),
    [catalogPacks, areaSelection, seededFilenames]
  );

  const areaPackSummary = useMemo(() => {
    let totalPacks = 0;
    let totalFull = 0;
    let totalEst = 0;
    for (const s of layerSummaries) {
      totalPacks += s.packs.length;
      totalFull += s.fullBytes;
      totalEst += s.estimatedBytes;
    }
    const savingsPct = totalFull > 0 ? Math.max(0, ((totalFull - totalEst) / totalFull) * 100) : 0;
    return { totalPacks, totalFull, totalEst, savingsPct };
  }, [layerSummaries]);

  const diskFreeBytes =
    Number(storePreflight?.disk_free_bytes) || Number(summary?.storage?.disk_free_bytes) || 0;
  const diskTotalBytes =
    Number(storePreflight?.disk_total_bytes) || Number(summary?.storage?.disk_total_bytes) || 0;

  const pageStorage = useMemo(
    () => computeSelectionStorage(layerSummaries, selectedLayerIds, diskFreeBytes, diskTotalBytes),
    [layerSummaries, selectedLayerIds, diskFreeBytes, diskTotalBytes]
  );

  const concentricSelection = useMemo(
    () =>
      computeConcentricSelection(
        concentricEval,
        concentricConfig,
        innerLayerIds,
        outerLayerIds,
        useSliceMode,
        diskFreeBytes,
        diskTotalBytes,
        liveSliceEstimates
      ),
    [
      concentricEval,
      concentricConfig,
      innerLayerIds,
      outerLayerIds,
      useSliceMode,
      diskFreeBytes,
      diskTotalBytes,
      liveSliceEstimates,
    ]
  );

  const activeNetNewFilenames = isDrawer
    ? concentricSelection.netNewFilenames
    : pageStorage.netNewFilenames;
  const activeNetNewPacks = isDrawer ? concentricSelection.netNewPacks : pageStorage.netNewPacks;

  // Debounced live POST /api/remote/slice/estimate for sliceable tile-pyramid packs in drawer mode (graceful fallback)
  useEffect(() => {
    if (!isDrawer || !useSliceMode || areaMode === "state") return;
    const candidates = concentricSelection.packPlans
      .filter(
        (plan) =>
          plan.sliceable &&
          canRemoteSlicePack(plan.pack, plan.layerId) &&
          plan.pack.idx_url &&
          !attemptedEstimateKeysRef.current.has(plan.estimateKey)
      )
      .slice(0, 3);
    if (candidates.length === 0) return;

    let cancelled = false;
    const timer = setTimeout(async () => {
      for (const plan of candidates) {
        if (cancelled) return;
        attemptedEstimateKeysRef.current.add(plan.estimateKey);
        try {
          const body = buildSliceRequestBody(
            plan,
            concentricConfig,
            concentricEval.effectiveBbox,
            polygonVertices,
            false
          );
          const resp = await apiFetch("/api/remote/slice/estimate", {
            method: "POST",
            body: JSON.stringify(body),
          });
          if (!cancelled && resp.ok) {
            const data = (await resp.json()) as SliceEstimateResult;
            const bytes = Number(data?.coalesced_transfer_bytes);
            if (Number.isFinite(bytes) && bytes > 0) {
              setLiveSliceEstimates((prev) => {
                const next = new Map(prev);
                next.set(plan.estimateKey, bytes);
                return next;
              });
            }
          }
        } catch {
          // Graceful fallback to local overlap estimate
        }
      }
    }, 350);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [
    isDrawer,
    useSliceMode,
    areaMode,
    concentricSelection.packPlans,
    concentricConfig,
    concentricEval.effectiveBbox,
    polygonVertices,
    apiFetch,
  ]);

  // Query live /api/mesh/storage/preflight whenever selection changes
  useEffect(() => {
    let cancelled = false;
    const filenames = activeNetNewFilenames;
    const timer = setTimeout(async () => {
      try {
        const resp = await apiFetch("/api/mesh/storage/preflight", {
          method: "POST",
          body: JSON.stringify({
            mode: "regions",
            selected_packs: filenames,
            storage_cap_gb: storageUnlimited ? 0 : storageCapGb,
          }),
        });
        if (!cancelled && resp.ok) {
          setStorePreflight((await resp.json()) as PreflightResult);
        }
      } catch {
        // Fallback to summary.storage already handled
      }
    }, 150);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [apiFetch, activeNetNewFilenames, storageCapGb, storageUnlimited]);

  // Track job transitions (active -> completed) to show session completions & refresh catalog/bootstrap
  useEffect(() => {
    const prevActive = prevActiveJobMapRef.current;
    const nextActive = new Map<string, SyncJob>();
    const newlyCompleted: SyncJob[] = [];

    for (const j of liveJobs) {
      if (isActiveTransferStatus(j.status)) {
        nextActive.set(j.job_id, j);
      } else if (isCompletedTransferStatus(j.status) && prevActive.has(j.job_id)) {
        newlyCompleted.push(j);
      }
    }

    prevActiveJobMapRef.current = nextActive;

    if (newlyCompleted.length > 0) {
      setRecentCompletedJobs((prev) => {
        const byId = new Map<string, SyncJob>();
        for (const item of [...newlyCompleted, ...prev]) {
          byId.set(item.job_id, item);
        }
        return Array.from(byId.values()).slice(0, 6);
      });
      if (onCatalogSync) onCatalogSync();
      else onRefreshLive();
    }
  }, [liveJobs, onCatalogSync, onRefreshLive]);

  const activeTransfers = useMemo(() => summarizeActiveTransfers(liveJobs), [liveJobs]);
  const hasActiveJobs = activeTransfers.activeCount > 0;

  // Fast 1000ms poll of GET /api/mesh/sync/jobs while downloading or any job is running/queued/verifying
  useEffect(() => {
    if (!downloadBusy && !hasActiveJobs) return;
    let cancelled = false;

    const pollSyncJobs = async () => {
      try {
        const resp = await apiFetch("/api/mesh/sync/jobs");
        if (!cancelled && resp.ok) {
          const data = await resp.json().catch(() => null);
          if (data && Array.isArray(data.jobs)) {
            setLiveJobs(data.jobs as SyncJob[]);
            onJobsUpdate?.(data.jobs as SyncJob[]);
          }
        }
      } catch {
        // non-fatal, next tick retries
      }
    };

    pollSyncJobs();
    const timer = setInterval(pollSyncJobs, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [downloadBusy, hasActiveJobs, apiFetch, onJobsUpdate]);

  // Emit `nosignal:download-complete` when tracked async P2P/CDN jobs finish
  useEffect(() => {
    if (!pendingTracker || pendingTracker.emitted || pendingTracker.queuedFiles.length === 0) return;

    const jobByFile = new Map<string, SyncJob>();
    for (const j of liveJobs) {
      if (j.filename) jobByFile.set(j.filename, j);
    }

    let stillActive = false;
    let finishedCount = 0;
    for (const fn of pendingTracker.queuedFiles) {
      if (seededFilenames.has(fn)) {
        finishedCount += 1;
        continue;
      }
      const j = jobByFile.get(fn);
      if (!j) {
        stillActive = true;
        continue;
      }
      if (isCompletedTransferStatus(j.status)) {
        finishedCount += 1;
      } else if (isActiveTransferStatus(j.status)) {
        stillActive = true;
      }
    }

    if (!stillActive && finishedCount > 0) {
      const downloadedFiles = Array.from(
        new Set([...pendingTracker.slicedFiles, ...pendingTracker.queuedFiles])
      );
      postParentMessage({
        type: "nosignal:download-complete",
        downloadedFiles,
        hasTerrain: pendingTracker.hasTerrain,
        bbox: pendingTracker.bbox,
      });
      setPendingTracker((prev) => (prev ? { ...prev, emitted: true } : null));
    }
  }, [pendingTracker, liveJobs, seededFilenames]);

  const filteredStates = useMemo(() => {
    const q = stateFilter.trim().toLowerCase();
    if (!q) return US_STATES;
    return US_STATES.filter(
      (s) => s.code.toLowerCase().includes(q) || s.name.toLowerCase().includes(q)
    );
  }, [stateFilter]);

  const deltaMergeFiles = useMemo(() => {
    if (!useSliceMode || areaMode === "state") return [];
    if (isDrawer) {
      const { slicePlans } = partitionDownloadPlans(concentricSelection.packPlans, useSliceMode, areaMode);
      return detectDeltaMergeFilenames(slicePlans, seededFilenames);
    }
    return pageStorage.netNewPacks
      .filter((p) => canRemoteSlicePack(p) && seededFilenames.has(`slice_${p.filename}`))
      .map((p) => `slice_${p.filename}`);
  }, [
    useSliceMode,
    areaMode,
    isDrawer,
    concentricSelection.packPlans,
    pageStorage.netNewPacks,
    seededFilenames,
  ]);

  const viewerHref = localViewerUrl || "/content/openmapzim_viewer/index.html";

  function notifyPaceRingsChange(nextInner: number, nextOuter: number, nextOuterEnabled: boolean) {
    postParentMessage({
      type: "nosignal:pace-rings-change",
      innerRadiusMiles: nextInner,
      outerRadiusMiles: nextOuter,
      outerEnabled: nextOuterEnabled,
    });
  }

  function requestLiveMapPicker(mode: "pace" | "polygon") {
    const payload = {
      type: "nosignal:pick-area",
      intent,
      mode,
      center: [centerLon, centerLat] as [number, number],
      radiusMiles: isDrawer ? (outerEnabled ? outerRadiusMi : innerRadiusMi) : radiusMi,
      innerRadiusMiles: innerRadiusMi,
      outerRadiusMiles: outerRadiusMi,
      outerEnabled,
      bbox: activeBbox,
    };
    if (postParentMessage(payload)) {
      return;
    }
    if (!isEmbeddedInDesktopApp() && typeof window !== "undefined") {
      const q = new URLSearchParams({
        pick: mode,
        intent,
        lat: String(centerLat),
        lon: String(centerLon),
        radius: String(isDrawer ? innerRadiusMi : radiusMi),
      });
      window.location.href = `${viewerHref}?${q.toString()}`;
    }
  }

  function handleSelectPreset(nextPreset: DrawerPresetId) {
    const prevMode = areaMode;
    setPreset(nextPreset);
    setUhdManuallyToggled(false);
    if (nextPreset === "hero-3d") {
      const nextOuter = Math.max(innerRadiusMi + 5, outerRadiusMi);
      setAreaMode("pace");
      setOuterEnabled(true);
      setOuterRadiusMi(nextOuter);
      setUseSliceMode(true);
      setPolygonVertices(null);
      setInnerBboxOverride(null);
      setOuterBboxOverride(null);
      const sets = buildPresetLayerSets("hero-3d", concentricEval.hasInnerUhdPacks, true);
      setInnerLayerIds(sets.innerLayers);
      setOuterLayerIds(sets.outerLayers);
      notifyPaceRingsChange(innerRadiusMi, nextOuter, true);
      if (prevMode !== "pace") {
        requestLiveMapPicker("pace");
      }
    } else if (nextPreset === "lightweight-topo") {
      setAreaMode("pace");
      setOuterEnabled(false);
      setUseSliceMode(true);
      setPolygonVertices(null);
      setInnerBboxOverride(null);
      setOuterBboxOverride(null);
      const sets = buildPresetLayerSets("lightweight-topo", false, false);
      setInnerLayerIds(sets.innerLayers);
      setOuterLayerIds(sets.outerLayers);
      notifyPaceRingsChange(innerRadiusMi, outerRadiusMi, false);
      if (prevMode !== "pace") {
        requestLiveMapPicker("pace");
      }
    } else {
      setShowMoreLayers(true);
    }
  }

  function handleInnerRadiusSlider(raw: number) {
    const nextInner = clampInnerRadiusMi(raw);
    const nextOuter = Math.max(nextInner + 5, outerRadiusMi);
    setInnerRadiusMi(nextInner);
    setOuterRadiusMi(nextOuter);
    setInnerBboxOverride(null);
    setOuterBboxOverride(null);
    notifyPaceRingsChange(nextInner, nextOuter, outerEnabled);
  }

  function handleOuterRadiusSlider(raw: number) {
    const nextOuter = Math.max(innerRadiusMi + 5, clampOuterRadiusMi(raw));
    setOuterRadiusMi(nextOuter);
    setOuterBboxOverride(null);
    notifyPaceRingsChange(innerRadiusMi, nextOuter, outerEnabled);
  }

  function handleOuterRingToggle(checked: boolean) {
    setOuterEnabled(checked);
    setOuterBboxOverride(null);
    if (checked && outerLayerIds.size === 0) {
      setOuterLayerIds(new Set<StoreLayerId>(HERO_3D_OUTER_LAYERS));
    }
    notifyPaceRingsChange(innerRadiusMi, outerRadiusMi, checked);
  }

  function handleDrawerFlyTo(lon: number, lat: number, stateCode: string) {
    setAreaMode("pace");
    setCenterLon(lon);
    setCenterLat(lat);
    setInnerBboxOverride(null);
    setOuterBboxOverride(null);
    setExplicitBbox(null);
    setPolygonVertices(null);
    setSelectedStates([stateCode]);
    setUseSliceMode(true);
    postParentMessage({
      type: "nosignal:fly-to",
      center: [lon, lat],
      zoom: 10,
    });
  }

  function toggleState(code: string) {
    setSelectedStates((prev) => {
      if (prev.includes(code)) {
        return prev.length > 1 ? prev.filter((c) => c !== code) : prev;
      }
      return [...prev, code];
    });
  }

  function toggleLayer(id: StoreLayerId) {
    if (isDrawer) {
      if (id === "terrain_uhd") setUhdManuallyToggled(true);
      const isOuterOnlyHero =
        outerEnabled &&
        areaMode === "pace" &&
        (id === "routing" || id === "addresses") &&
        !innerLayerIds.has(id);

      if (isOuterOnlyHero) {
        setOuterLayerIds((prev) => {
          const next = new Set(prev);
          if (next.has(id)) next.delete(id);
          else next.add(id);
          return next;
        });
        return;
      }

      const currentlyOn = innerLayerIds.has(id) || (outerEnabled && outerLayerIds.has(id));
      if (currentlyOn) {
        setInnerLayerIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
        setOuterLayerIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      } else {
        setInnerLayerIds((prev) => {
          const next = new Set(prev);
          next.add(id);
          return next;
        });
        if (outerEnabled && areaMode === "pace" && (id === "terrain_base" || id === "streets")) {
          setOuterLayerIds((prev) => {
            const next = new Set(prev);
            next.add(id);
            return next;
          });
        }
      }
      return;
    }

    setSelectedLayerIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function ensureIntentSelection() {
    if (intent === "3d") {
      setSelectedLayerIds((prev) => {
        const next = new Set(prev);
        next.add("terrain_base");
        return next;
      });
    }
  }

  function handleContinueWithStates() {
    setAreaMode("state");
    setExplicitBbox(null);
    setPolygonVertices(null);
    setUseSliceMode(false);
    ensureIntentSelection();
    setStep(2);
  }

  function handleQuickDestinationPreset(lon: number, lat: number, radMi: number, stateCode: string) {
    setAreaMode("pace");
    setCenterLon(lon);
    setCenterLat(lat);
    setRadiusMi(radMi);
    setExplicitBbox(paceRadiusToBbox(lat, lon, radMi));
    setPolygonVertices(null);
    setSelectedStates([stateCode]);
    setUseSliceMode(true);
    ensureIntentSelection();
    setStep(2);
  }

  async function handleDownloadSelected() {
    if (activeNetNewPacks.length === 0) {
      setDownloadMsg({ text: "All packs for the selected layers are already installed.", tone: "ok" });
      return;
    }
    setDownloadBusy(true);
    setRecentCompletedJobs([]);
    setDownloadMsg(null);
    try {
      let queuedCount = 0;
      let slicedCount = 0;
      let reusedLocalTilesTotal = 0;
      const queuedFiles: string[] = [];
      const slicedFiles: string[] = [];

      if (isDrawer) {
        const { slicePlans, fullPackFilenames: initialFullPacks } = partitionDownloadPlans(
          concentricSelection.packPlans,
          useSliceMode,
          areaMode
        );
        const fullPackFilenames = [...initialFullPacks];

        for (let i = 0; i < slicePlans.length; i++) {
          const plan = slicePlans[i];
          const sliceLabel = formatPackShortLabel(plan.pack.filename, catalogPacks);
          const isDeltaMerge = seededFilenames.has(`slice_${plan.pack.filename}`);
          setActiveSliceProgress({
            index: i + 1,
            total: slicePlans.length,
            filename: plan.pack.filename,
            label: sliceLabel,
            isDeltaMerge,
          });
          const body = buildSliceRequestBody(
            plan,
            concentricConfig,
            concentricEval.effectiveBbox,
            polygonVertices,
            true
          );
          const resp = await apiFetch("/api/remote/slice/pull", {
            method: "POST",
            body: JSON.stringify(body),
          });
          const sliceData = resp.ok ? await resp.json().catch(() => ({})) : null;
          if (resp.ok && Number(sliceData?.tiles_pulled ?? 1) > 0) {
            slicedCount += 1;
            reusedLocalTilesTotal += Math.max(0, Number(sliceData?.reused_local_tiles || 0));
            slicedFiles.push(`slice_${plan.pack.filename}`);
          } else {
            // Fallback to full-pack download if slicing fails or yields 0 tiles
            fullPackFilenames.push(plan.pack.filename);
          }
        }
        setActiveSliceProgress(null);

        if (fullPackFilenames.length > 0) {
          const resp = await apiFetch("/api/mesh/quickstart", {
            method: "POST",
            body: JSON.stringify({
              mode: "regions",
              selected_packs: fullPackFilenames,
              storage_cap_gb: storageUnlimited ? 0 : storageCapGb,
              start_seeding: true,
            }),
          });
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setDownloadMsg({
              text: data.error || `Download request failed (HTTP ${resp.status}).`,
              tone: "err",
            });
            return;
          }
          queuedCount += Number(data.enqueued_count ?? (data.jobs?.length || fullPackFilenames.length));
          queuedFiles.push(...fullPackFilenames);
        }
      } else {
        const sliceableQueue =
          useSliceMode && areaMode !== "state"
            ? pageStorage.netNewPacks.filter((p) => canRemoteSlicePack(p))
            : [];
        const sliceableSet = new Set(sliceableQueue.map((p) => p.filename));
        const fullPackFilenames = pageStorage.netNewPacks
          .filter((p) => !sliceableSet.has(p.filename))
          .map((p) => p.filename);

        for (let i = 0; i < sliceableQueue.length; i++) {
          const p = sliceableQueue[i];
          const sliceLabel = formatPackShortLabel(p.filename, catalogPacks);
          const isDeltaMerge = seededFilenames.has(`slice_${p.filename}`);
          setActiveSliceProgress({
            index: i + 1,
            total: sliceableQueue.length,
            filename: p.filename,
            label: sliceLabel,
            isDeltaMerge,
          });
          const pageLayer = classifyPackToStoreLayer(p) ?? "terrain_base";
          const { rings: pageRings, maxZoom: pageMaxZoom } = ringsForLayerAndScope(
            pageLayer,
            "inner",
            radiusMi,
            radiusMi + 10,
            p
          );
          const body: Record<string, unknown> = {
            source: {
              provider: "s3_compatible",
              presigned_url: p.url,
              idx_presigned_url: p.idx_url,
            },
            max_zoom: pageMaxZoom,
            output_filename: `slice_${p.filename}`,
          };
          if (areaMode === "pace" && !polygonVertices) {
            body.bullseye = [
              {
                name: "PACE AOI",
                lat: centerLat,
                lon: centerLon,
                rings: pageRings.map((r) => ({ ...r, radius_mi: radiusMi })),
              },
            ];
          } else {
            body.bbox = activeBbox;
          }
          const resp = await apiFetch("/api/remote/slice/pull", {
            method: "POST",
            body: JSON.stringify(body),
          });
          const sliceData = resp.ok ? await resp.json().catch(() => ({})) : null;
          if (resp.ok && Number(sliceData?.tiles_pulled ?? 1) > 0) {
            slicedCount += 1;
            reusedLocalTilesTotal += Math.max(0, Number(sliceData?.reused_local_tiles || 0));
            slicedFiles.push(`slice_${p.filename}`);
          } else {
            fullPackFilenames.push(p.filename);
          }
        }
        setActiveSliceProgress(null);

        if (fullPackFilenames.length > 0) {
          const resp = await apiFetch("/api/mesh/quickstart", {
            method: "POST",
            body: JSON.stringify({
              mode: "regions",
              selected_packs: fullPackFilenames,
              storage_cap_gb: storageUnlimited ? 0 : storageCapGb,
              start_seeding: true,
            }),
          });
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setDownloadMsg({
              text: data.error || `Download request failed (HTTP ${resp.status}).`,
              tone: "err",
            });
            return;
          }
          queuedCount += Number(data.enqueued_count ?? (data.jobs?.length || fullPackFilenames.length));
          queuedFiles.push(...fullPackFilenames);
        }
      }

      setHasTriggeredDownload(true);
      const summaryParts: string[] = [];
      if (slicedCount > 0) {
        const reuseNote =
          reusedLocalTilesTotal > 0
            ? ` (reused ${reusedLocalTilesTotal.toLocaleString()} local tiles)`
            : "";
        summaryParts.push(`${slicedCount} area slice${slicedCount === 1 ? "" : "s"} ready${reuseNote}`);
      }
      if (queuedCount > 0) {
        summaryParts.push(`${queuedCount} pack${queuedCount === 1 ? "" : "s"} queued via LAN / P2P / R2`);
      }
      setDownloadMsg({
        text: `${summaryParts.join(" · ") || "Download started"}. Maps mount automatically as each pack completes.`,
        tone: "ok",
      });

      const hasTerrain = isDrawer
        ? innerLayerIds.has("terrain_base") ||
          innerLayerIds.has("terrain_uhd") ||
          outerLayerIds.has("terrain_base")
        : selectedLayerIds.has("terrain_base") || selectedLayerIds.has("terrain_uhd");
      const targetBbox = isDrawer ? concentricEval.innerBbox : activeBbox;

      if (slicedFiles.length > 0 && queuedFiles.length === 0) {
        postParentMessage({
          type: "nosignal:download-complete",
          downloadedFiles: slicedFiles,
          hasTerrain,
          bbox: targetBbox,
        });
        setPendingTracker(null);
      } else if (queuedFiles.length > 0) {
        setPendingTracker({
          queuedFiles,
          slicedFiles,
          hasTerrain,
          bbox: targetBbox,
          emitted: false,
        });
      }

      if (onCatalogSync) onCatalogSync();
      else onRefreshLive();
    } catch {
      setActiveSliceProgress(null);
      setDownloadMsg({ text: "Network error starting download.", tone: "err" });
    } finally {
      setActiveSliceProgress(null);
      setDownloadBusy(false);
    }
  }

  // =========================================================================
  // COMPACT SLIDE-OVER DRAWER MODE (?view=store&embed=drawer, 380-400px wide)
  // =========================================================================
  if (isDrawer) {
    const summaryById = new Map<StoreLayerId, ConcentricLayerSummary>(
      concentricSelection.summaries.map((s) => [s.def.id, s])
    );
    const primaryItems = DRAWER_PRIMARY_LAYER_ORDER.map((id) => summaryById.get(id)).filter(
      Boolean
    ) as ConcentricLayerSummary[];
    const secondaryItems = DRAWER_SECONDARY_LAYER_ORDER.map((id) => summaryById.get(id)).filter(
      Boolean
    ) as ConcentricLayerSummary[];

    const displayBytes =
      useSliceMode && areaMode !== "state"
        ? concentricSelection.estimatedBytes
        : concentricSelection.fullBytes;
    const hasTerrainSelected =
      innerLayerIds.has("terrain_base") ||
      innerLayerIds.has("terrain_uhd") ||
      (outerEnabled && outerLayerIds.has("terrain_base"));

    const renderDrawerLayerRow = (item: ConcentricLayerSummary) => {
      const checked = item.ringScope !== "none";
      const empty = item.packs.length === 0;
      const showSliced = item.slicedEstimate && areaMode !== "state" && useSliceMode;
      const rowSize = showSliced ? item.estimatedBytes : item.fullBytes;

      return (
        <button
          key={item.def.id}
          type="button"
          data-testid={`store-layer-${item.def.id}`}
          aria-pressed={checked}
          onClick={() => toggleLayer(item.def.id)}
          className={cn(
            "w-full text-left rounded-[8px] border px-2.5 py-2 flex items-center justify-between gap-2 cursor-pointer transition-colors",
            checked
              ? "bg-plate border-primary/75"
              : "bg-input/50 border-border hover:bg-elevated/70 hover:border-border-strong",
            empty && !checked ? "opacity-60" : ""
          )}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={cn(
                "size-4 rounded-[4px] border flex items-center justify-center shrink-0",
                checked
                  ? "bg-primary border-primary text-primary-foreground"
                  : "bg-card border-border-strong text-transparent"
              )}
            >
              <IconCheck className="size-3" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-[12.5px] font-semibold text-foreground leading-tight truncate">
                  {item.def.name}
                </span>
                {checked && areaMode === "pace" && outerEnabled ? (
                  <span
                    className={cn(
                      "px-1.5 py-0.2 rounded text-[9.5px] font-semibold uppercase tracking-wide border",
                      item.ringScope === "both"
                        ? "bg-primary/15 border-primary/40 text-primary"
                        : item.ringScope === "inner"
                          ? "bg-[#d97757]/15 border-[#d97757]/45 text-[#f2a285]"
                          : "bg-[#38bdf8]/15 border-[#38bdf8]/45 text-[#7dd3fc]"
                    )}
                  >
                    {item.ringScope === "both"
                      ? "Inner+Outer"
                      : item.ringScope === "inner"
                        ? "Inner"
                        : "Outer"}
                  </span>
                ) : null}
                {item.allInstalled ? (
                  <Badge variant="success-light" size="xs">
                    Installed
                  </Badge>
                ) : null}
              </div>
              <div className="text-[10.5px] text-muted-foreground leading-tight mt-0.5 num truncate">
                {empty
                  ? "No packs in area"
                  : `${item.packs.length} pack${item.packs.length === 1 ? "" : "s"}${
                      item.installedCount > 0 ? ` · ${item.installedCount} ready` : ""
                    }${item.exactEstimateCount > 0 ? " · exact .idx" : ""}`}
              </div>
            </div>
          </div>

          <div className="text-right shrink-0 num">
            <div className="text-[11.5px] font-semibold text-foreground">
              {item.allInstalled
                ? "0 B"
                : empty
                  ? "—"
                  : showSliced
                    ? `~${formatBytes(rowSize)}`
                    : formatBytes(rowSize)}
            </div>
            {showSliced && !item.allInstalled && !empty && item.fullBytes > rowSize * 1.15 ? (
              <div className="text-[9.5px] text-muted-foreground">full {formatBytes(item.fullBytes)}</div>
            ) : null}
          </div>
        </button>
      );
    };

    return (
      <div
        id="layer-store-wizard"
        data-testid="layer-store-wizard"
        data-embed="drawer"
        className="flex flex-col gap-2.5 pb-32"
      >
        {/* Compact Drawer Title Bar */}
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <h2 className="m-0 text-[14px] font-semibold text-foreground leading-tight">
              Download Offline Area
            </h2>
            <div className="text-[11px] text-muted-foreground num">
              {catalogPacks.length} signed packs · live map sync
            </div>
          </div>
          <Button
            size="xs"
            variant="outline"
            disabled={refreshingBootstrap}
            onClick={onRefreshBootstrap}
            title="Refresh signed catalog"
          >
            <IconRefresh className="size-3.5" />
          </Button>
        </div>

        {/* 3D Intent Guided Banner */}
        {intent === "3d" ? (
          <div
            data-testid="store-intent-3d-banner"
            className="rounded-[8px] border border-primary/50 bg-primary/10 px-2.5 py-2 flex items-center gap-2 text-[11.5px] text-foreground leading-snug"
          >
            <IconMap className="size-3.5 text-primary shrink-0" />
            <span>
              <strong>3D Setup:</strong> Hero 3D Slice pre-selects Terrain, 1m LiDAR &amp; Satellite in your Inner Ring.
            </span>
          </div>
        ) : null}

        {/* 3 Crystal-Clear Presets */}
        <div data-testid="drawer-presets" className="grid grid-cols-3 gap-1.5">
          <button
            type="button"
            data-testid="drawer-preset-hero-3d"
            aria-pressed={preset === "hero-3d"}
            onClick={() => handleSelectPreset("hero-3d")}
            className={cn(
              "rounded-[8px] border px-2 py-2 text-left cursor-pointer transition-colors flex flex-col gap-0.5",
              preset === "hero-3d"
                ? "bg-primary/15 border-primary text-foreground"
                : "bg-card border-border text-muted-foreground hover:text-foreground"
            )}
          >
            <span className="text-[11.5px] font-semibold leading-tight text-foreground">
              Hero 3D Slice
            </span>
            <span className="text-[10px] text-primary font-medium leading-tight">
              Wow 3D · Best
            </span>
          </button>

          <button
            type="button"
            data-testid="drawer-preset-lightweight-topo"
            aria-pressed={preset === "lightweight-topo"}
            onClick={() => handleSelectPreset("lightweight-topo")}
            className={cn(
              "rounded-[8px] border px-2 py-2 text-left cursor-pointer transition-colors flex flex-col gap-0.5",
              preset === "lightweight-topo"
                ? "bg-primary/15 border-primary text-foreground"
                : "bg-card border-border text-muted-foreground hover:text-foreground"
            )}
          >
            <span className="text-[11.5px] font-semibold leading-tight text-foreground">
              Lightweight Topo
            </span>
            <span className="text-[10px] text-muted-foreground leading-tight">
              Tiny · 1 Ring
            </span>
          </button>

          <button
            type="button"
            data-testid="drawer-preset-custom"
            aria-pressed={preset === "custom"}
            onClick={() => handleSelectPreset("custom")}
            className={cn(
              "rounded-[8px] border px-2 py-2 text-left cursor-pointer transition-colors flex flex-col gap-0.5",
              preset === "custom"
                ? "bg-primary/15 border-primary text-foreground"
                : "bg-card border-border text-muted-foreground hover:text-foreground"
            )}
          >
            <span className="text-[11.5px] font-semibold leading-tight text-foreground">
              Custom / State
            </span>
            <span className="text-[10px] text-muted-foreground leading-tight">
              Polygon · State
            </span>
          </button>
        </div>

        {/* Quick Destination Jump Chips */}
        <div className="flex items-center gap-1 flex-wrap" data-testid="drawer-quick-places">
          {DRAWER_QUICK_PLACES.map((p) => (
            <button
              key={p.id}
              type="button"
              data-testid={`store-preset-${p.id}`}
              onClick={() => handleDrawerFlyTo(p.lon, p.lat, p.state)}
              className="h-6 px-2 rounded-full border border-border bg-card hover:bg-elevated hover:border-primary/60 text-[10.5px] font-medium text-prose hover:text-foreground cursor-pointer transition-colors"
            >
              {p.label}
            </button>
          ))}
        </div>

        {/* Area & Concentric PACE Controls Card */}
        <div className="rounded-[9px] border border-border bg-card p-2.5 flex flex-col gap-2.5">
          {/* Custom Mode Sub-Switcher */}
          {preset === "custom" ? (
            <div className="grid grid-cols-3 gap-1">
              <Button
                size="xs"
                variant={areaMode === "pace" ? "default" : "outline"}
                data-testid="store-pick-on-map-btn"
                onClick={() => {
                  setAreaMode("pace");
                  setUseSliceMode(true);
                  requestLiveMapPicker("pace");
                }}
              >
                <IconCrosshair className="size-3" /> PACE
              </Button>
              <Button
                size="xs"
                variant={areaMode === "polygon" ? "default" : "outline"}
                data-testid="store-draw-polygon-btn"
                onClick={() => {
                  setAreaMode("polygon");
                  setUseSliceMode(true);
                  requestLiveMapPicker("polygon");
                }}
              >
                <IconMap className="size-3" /> Polygon
              </Button>
              <Button
                size="xs"
                variant={areaMode === "state" ? "default" : "outline"}
                data-testid="drawer-mode-state-btn"
                onClick={() => {
                  setAreaMode("state");
                  setUseSliceMode(false);
                }}
              >
                Full State
              </Button>
            </div>
          ) : null}

          {/* Coordinates / States / Slice Toggle Header */}
          <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]">
            <span className="font-mono text-prose num">
              {areaMode === "state"
                ? `States: ${selectedStates.join(", ")}`
                : `${centerLat.toFixed(2)}°N, ${Math.abs(centerLon).toFixed(2)}°W${
                    activeStates.length > 0 ? ` · ${activeStates.slice(0, 3).join(",")}` : ""
                  }`}
            </span>
            {areaMode !== "state" ? (
              <label className="inline-flex items-center gap-1.5 text-[11px] text-prose cursor-pointer select-none">
                <input
                  type="checkbox"
                  data-testid="store-slice-toggle"
                  checked={useSliceMode}
                  onChange={(e) => setUseSliceMode(e.target.checked)}
                  className="size-3.5 accent-primary cursor-pointer"
                />
                Slice <span className="font-mono text-[10px]">.zim.idx</span>
              </label>
            ) : null}
          </div>

          {/* PACE Inner + Outer Sliders */}
          {areaMode === "pace" ? (
            <div className="flex flex-col gap-2">
              {/* Inner PACE Ring */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between text-[11.5px]">
                  <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
                    <span className="size-2 rounded-full bg-[#d97757] inline-block" />
                    Inner 3D Ring
                  </span>
                  <span className="font-mono text-[11px] text-foreground num">
                    {innerRadiusMi} mi · ~{formatBytes(concentricSelection.innerEstimatedBytes)}
                  </span>
                </div>
                <input
                  type="range"
                  min={MIN_INNER_RADIUS_MI}
                  max={MAX_INNER_RADIUS_MI}
                  step={1}
                  value={innerRadiusMi}
                  data-testid="drawer-inner-radius-slider"
                  aria-label="Inner PACE ring radius in miles"
                  onChange={(e) => handleInnerRadiusSlider(Number(e.target.value))}
                  className="w-full accent-[#d97757] cursor-pointer h-1.5"
                />
              </div>

              {/* Outer PACE Ring Toggle + Slider */}
              <div className="flex flex-col gap-1 pt-1 border-t border-border/60">
                <div className="flex items-center justify-between text-[11.5px]">
                  <label className="inline-flex items-center gap-1.5 font-medium text-foreground cursor-pointer select-none">
                    <input
                      type="checkbox"
                      data-testid="drawer-outer-ring-toggle"
                      checked={outerEnabled}
                      onChange={(e) => handleOuterRingToggle(e.target.checked)}
                      className="size-3.5 accent-[#38bdf8] cursor-pointer"
                    />
                    <span className="size-2 rounded-full bg-[#38bdf8] inline-block" />
                    Outer Regional Ring
                  </label>
                  <span className="font-mono text-[11px] text-muted-foreground num">
                    {outerEnabled
                      ? `${Math.max(innerRadiusMi + 5, outerRadiusMi)} mi · ~${formatBytes(concentricSelection.outerEstimatedBytes)}`
                      : "Off"}
                  </span>
                </div>
                {outerEnabled ? (
                  <input
                    type="range"
                    min={MIN_OUTER_RADIUS_MI}
                    max={MAX_OUTER_RADIUS_MI}
                    step={5}
                    value={Math.max(innerRadiusMi + 5, outerRadiusMi)}
                    data-testid="drawer-outer-radius-slider"
                    aria-label="Outer PACE ring radius in miles"
                    onChange={(e) => handleOuterRadiusSlider(Number(e.target.value))}
                    className="w-full accent-[#38bdf8] cursor-pointer h-1.5"
                  />
                ) : null}
              </div>
            </div>
          ) : null}

          {/* Polygon Mode Summary */}
          {areaMode === "polygon" ? (
            <div className="flex items-center justify-between gap-2 text-[11.5px]">
              <span className="text-prose num">
                Polygon{polygonVertices ? ` (${polygonVertices.length} pts)` : ""} · ~
                {Math.round(activeAreaKm2).toLocaleString()} km²
              </span>
              <Button
                size="xs"
                variant="outline"
                onClick={() => requestLiveMapPicker("polygon")}
              >
                Redraw on Map
              </Button>
            </div>
          ) : null}

          {/* Full State Multi-Select */}
          {areaMode === "state" ? (
            <div className="flex flex-col gap-1.5">
              <div className="relative">
                <IconSearch className="size-3 text-muted-foreground absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="search"
                  data-testid="store-state-filter"
                  value={stateFilter}
                  onChange={(e) => setStateFilter(e.target.value)}
                  placeholder="Filter states (UT, CO, CA)…"
                  className="w-full h-7 rounded-[6px] border border-border bg-input pl-7 pr-2 text-[11.5px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary"
                />
              </div>
              <div className="flex flex-wrap gap-1 max-h-[115px] overflow-y-auto pr-0.5">
                {filteredStates.map((s) => {
                  const active = selectedStates.includes(s.code);
                  return (
                    <button
                      key={s.code}
                      type="button"
                      data-testid={`store-state-${s.code}`}
                      onClick={() => toggleState(s.code)}
                      className={cn(
                        "h-6 px-1.5 rounded-[5px] text-[10.5px] font-medium border cursor-pointer transition-colors",
                        active
                          ? "bg-primary/20 border-primary text-foreground font-semibold"
                          : "bg-input border-border text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {s.code}
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}
        </div>

        {/* Delta-Merge Hint when overlapping an existing local slice */}
        {deltaMergeFiles.length > 0 ? (
          <div
            data-testid="delta-merge-hint"
            className="rounded-[8px] border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] text-emerald-200 leading-snug"
          >
            <strong>Delta-Merge ({deltaMergeFiles.length}):</strong> Merges with existing slice — downloads missing tiles only.
          </div>
        ) : null}

        {/* Live Active Downloads Panel (Speed, Progress, Source Badges, Slicing Status) */}
        <ActiveTransfersPanel
          compact
          downloadBusy={downloadBusy}
          jobs={liveJobs}
          recentCompletedJobs={recentCompletedJobs}
          activeSliceProgress={activeSliceProgress}
          catalogPacks={catalogPacks}
          onDismissCompleted={() => setRecentCompletedJobs([])}
        />

        {/* Feedback Alert */}
        {downloadMsg ? (
          <Alert variant={downloadMsg.tone === "err" ? "destructive" : downloadMsg.tone === "ok" ? "success" : "info"}>
            <IconAlert />
            <AlertDescription className="text-[11.5px] leading-snug">{downloadMsg.text}</AlertDescription>
          </Alert>
        ) : null}

        {/* Compact Primary Layer Stack */}
        <div className="flex flex-col gap-1.5" data-testid="drawer-layers-list">
          {primaryItems.map(renderDrawerLayerRow)}
        </div>

        {/* Expandable More Layers Accordion */}
        <div className="flex flex-col gap-1.5">
          <button
            type="button"
            data-testid="drawer-more-layers-toggle"
            onClick={() => setShowMoreLayers((v) => !v)}
            className="w-full h-7 px-2.5 rounded-[7px] border border-border bg-card/70 hover:bg-elevated text-[11.5px] font-medium text-muted-foreground hover:text-foreground flex items-center justify-between cursor-pointer transition-colors"
          >
            <span>More Layers (Public Lands, Marine, HAM, UI)</span>
            <span>{showMoreLayers ? "▴" : "▾"}</span>
          </button>
          {showMoreLayers ? (
            <div className="flex flex-col gap-1.5">{secondaryItems.map(renderDrawerLayerRow)}</div>
          ) : null}
        </div>

        {/* Sticky Drawer Bottom Storage & Download Bar */}
        <div
          data-testid="store-storage-bar"
          className="fixed bottom-0 left-0 right-0 z-30 border-t border-border-strong bg-[#141a17]/95 backdrop-blur px-3 py-2.5 flex flex-col gap-2"
        >
          <div className="flex items-center justify-between gap-2 text-[11.5px] num">
            <div className="flex items-center gap-1.5 min-w-0">
              <IconHardDrive className="size-3.5 text-primary shrink-0" />
              <span className="font-semibold text-foreground truncate">
                {useSliceMode && areaMode !== "state" && concentricSelection.hasSliceableSelected ? "~" : ""}
                {formatBytes(displayBytes)}
                {outerEnabled && areaMode === "pace" && useSliceMode
                  ? ` (${formatBytes(concentricSelection.innerEstimatedBytes)} + ${formatBytes(concentricSelection.outerEstimatedBytes)})`
                  : ""}
              </span>
            </div>
            <span className="text-[10.5px] text-muted-foreground shrink-0">
              {hasActiveJobs && activeTransfers.hasLiveThroughput
                ? `${activeTransfers.speedLabel} · ${activeTransfers.etaLabel}`
                : formatEta(displayBytes, 100)}
            </span>
          </div>

          {/* statvfs Free Drive Space Bar */}
          <div className="flex flex-col gap-0.5">
            <div className="flex items-center justify-between text-[10.5px] num">
              <span className="text-muted-foreground">
                {concentricSelection.netNewPacks.length} net-new pack
                {concentricSelection.netNewPacks.length === 1 ? "" : "s"}
                {concentricSelection.savingsPct >= 8 && useSliceMode && areaMode !== "state"
                  ? ` · saves ${Math.round(concentricSelection.savingsPct)}%`
                  : ""}
              </span>
              <span
                className={cn(
                  "font-semibold",
                  concentricSelection.capacityTone === "danger"
                    ? "text-destructive"
                    : concentricSelection.capacityTone === "warn"
                      ? "text-warning"
                      : "text-success"
                )}
              >
                {diskFreeBytes > 0 ? `${formatBytes(diskFreeBytes)} free` : "Checking disk…"}
              </span>
            </div>
            <div className="h-1.5 rounded-full bg-input overflow-hidden border border-border">
              <div
                className={cn(
                  "h-full transition-all",
                  concentricSelection.capacityTone === "danger"
                    ? "bg-destructive"
                    : concentricSelection.capacityTone === "warn"
                      ? "bg-warning"
                      : "bg-success"
                )}
                style={{
                  width: `${Math.max(
                    diskFreeBytes > 0 && displayBytes > 0 ? 3 : 0,
                    concentricSelection.usedRatioPct
                  )}%`,
                }}
              />
            </div>
          </div>

          <Button
            size="default"
            variant="default"
            data-testid="store-download-btn"
            disabled={
              downloadBusy ||
              concentricSelection.netNewPacks.length === 0 ||
              concentricSelection.capacityTone === "danger"
            }
            onClick={handleDownloadSelected}
            className="w-full justify-center"
          >
            <IconDownload className="size-4" />
            {downloadBusy
              ? activeSliceProgress
                ? `Slicing ${activeSliceProgress.index}/${activeSliceProgress.total}…`
                : hasActiveJobs && activeTransfers.hasLiveThroughput
                  ? `Downloading (${activeTransfers.speedLabel})…`
                  : "Downloading…"
              : concentricSelection.netNewPacks.length === 0
                ? "Selected Layers Installed"
                : hasTerrainSelected
                  ? `Download & Open in 3D (${
                      useSliceMode && areaMode !== "state" && concentricSelection.hasSliceableSelected ? "~" : ""
                    }${formatBytes(displayBytes)})`
                  : `Download Offline Area (${
                      useSliceMode && areaMode !== "state" && concentricSelection.hasSliceableSelected ? "~" : ""
                    }${formatBytes(displayBytes)})`}
          </Button>
        </div>
      </div>
    );
  }

  // =========================================================================
  // STANDALONE 2-STEP PAGE MODE (?view=store)
  // =========================================================================
  const areaSummaryLabel =
    areaMode === "pace"
      ? `PACE ${radiusMi} mi around ${centerLat.toFixed(2)}°N, ${Math.abs(centerLon).toFixed(2)}°W`
      : areaMode === "polygon"
        ? `Custom Polygon${polygonVertices ? ` (${polygonVertices.length} pts)` : ""} [${activeBbox.map((v) => v.toFixed(2)).join(", ")}]`
        : `States: ${selectedStates.join(", ")}`;

  const displayBytes = useSliceMode && areaMode !== "state" ? pageStorage.estimatedBytes : pageStorage.fullBytes;

  return (
    <div id="layer-store-wizard" data-testid="layer-store-wizard" className="flex flex-col gap-4 pb-24">
      {/* Focused 2-Step Header */}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            data-testid="store-step1-tab"
            onClick={() => setStep(1)}
            className={cn(
              "h-8 px-3 rounded-full text-[12.5px] font-semibold border inline-flex items-center gap-2 cursor-pointer transition-colors",
              step === 1
                ? "bg-primary/15 border-primary text-foreground"
                : "bg-card border-border text-muted-foreground hover:text-foreground"
            )}
          >
            <span
              className={cn(
                "size-5 rounded-full text-[11px] flex items-center justify-center font-bold",
                step === 1 ? "bg-primary text-primary-foreground" : "bg-elevated text-foreground"
              )}
            >
              1
            </span>
            1. Pick Area
          </button>
          <span className="text-muted-foreground text-[12px]">→</span>
          <button
            type="button"
            data-testid="store-step2-tab"
            onClick={() => {
              ensureIntentSelection();
              setStep(2);
            }}
            className={cn(
              "h-8 px-3 rounded-full text-[12.5px] font-semibold border inline-flex items-center gap-2 cursor-pointer transition-colors",
              step === 2
                ? "bg-primary/15 border-primary text-foreground"
                : "bg-card border-border text-muted-foreground hover:text-foreground"
            )}
          >
            <span
              className={cn(
                "size-5 rounded-full text-[11px] flex items-center justify-center font-bold",
                step === 2 ? "bg-primary text-primary-foreground" : "bg-elevated text-foreground"
              )}
            >
              2
            </span>
            2. Choose Layers &amp; Download
          </button>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <Badge variant="outline" size="sm" className="num">
            {catalogPacks.length} signed catalog packs
          </Badge>
          <Button
            size="xs"
            variant="outline"
            disabled={refreshingBootstrap}
            onClick={onRefreshBootstrap}
          >
            <IconRefresh className="size-3.5" />
            {refreshingBootstrap ? "Refreshing…" : "Refresh Catalog"}
          </Button>
          {onOpenConsole ? (
            <Button size="xs" variant="ghost" onClick={onOpenConsole}>
              Mesh Console
            </Button>
          ) : null}
        </div>
      </div>

      {/* 3D Intent Guided Banner */}
      {intent === "3d" ? (
        <div
          data-testid="store-intent-3d-banner"
          className="rounded-[10px] border border-primary/50 bg-primary/10 px-4 py-3 flex items-center gap-3"
        >
          <span className="size-8 rounded-[8px] bg-primary/20 border border-primary/40 text-primary flex items-center justify-center shrink-0">
            <IconMap className="size-4" />
          </span>
          <div className="text-[13px] text-foreground leading-snug">
            <strong>3D View Setup:</strong> Pick your area on the live zoomable map (or choose a state below), and we&apos;ll pre-select{" "}
            <strong>30m Terrain Baseline</strong> (plus optional <strong>1m LiDAR UHD</strong> &amp; map layers).
          </div>
        </div>
      ) : null}

      {/* STEP 1: DELEGATE TO REAL ZOOMABLE MAP OR PICK STATE / PRESET */}
      {step === 1 ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
          <Card className="border-primary/55 bg-primary/[0.04]">
            <CardContent className="p-5 flex flex-col justify-between gap-4 h-full">
              <div className="flex flex-col gap-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2.5">
                    <span className="size-9 rounded-[8px] bg-primary/20 border border-primary/40 text-primary flex items-center justify-center shrink-0">
                      <IconCrosshair className="size-5" />
                    </span>
                    <div>
                      <h2 className="m-0 text-[16px] font-semibold text-foreground">
                        Pick Area on the Live Zoomable Map
                      </h2>
                      <p className="m-0 text-[12px] text-muted-foreground">
                        Uses your real offline World Base Map &amp; Online OSM Starter
                      </p>
                    </div>
                  </div>
                  <Badge variant="primary-light" size="sm">
                    Recommended
                  </Badge>
                </div>

                <p className="m-0 text-[13px] leading-relaxed text-prose">
                  Pan and zoom all the way into any city, canyon, or trailhead on the real map canvas, then drop concentric{" "}
                  <strong className="text-foreground">PACE Bullseye</strong> rings or click a{" "}
                  <strong className="text-foreground">Custom Polygon</strong>. Only the tiles intersecting your area are downloaded via{" "}
                  <code className="font-mono text-[11.5px]">.zim.idx</code> byte-range slicing.
                </p>

                <div className="rounded-[8px] border border-border bg-input/60 p-3 grid grid-cols-2 gap-2.5 text-[12px]">
                  <div>
                    <div className="text-[11px] text-muted-foreground">Current Focus</div>
                    <div className="font-mono text-foreground num mt-0.5">
                      {centerLat.toFixed(2)}°N, {Math.abs(centerLon).toFixed(2)}°W
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-muted-foreground">Default PACE Radius</div>
                    <div className="font-semibold text-foreground num mt-0.5">{radiusMi} miles</div>
                  </div>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row gap-2.5 pt-1">
                <Button
                  size="lg"
                  variant="default"
                  data-testid="store-pick-on-map-btn"
                  onClick={() => requestLiveMapPicker("pace")}
                  className="flex-1 justify-center"
                >
                  <IconCrosshair className="size-4" />
                  Pick PACE Bullseye or Draw Polygon on Live Map →
                </Button>
                <Button
                  size="lg"
                  variant="outline"
                  data-testid="store-draw-polygon-btn"
                  onClick={() => requestLiveMapPicker("polygon")}
                >
                  <IconMap className="size-4" />
                  Draw Custom Polygon on Map
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex flex-col justify-between gap-4 h-full">
              <div className="flex flex-col gap-3">
                <div>
                  <h2 className="m-0 text-[15.5px] font-semibold text-foreground">
                    Or Pick Whole State(s) / Quick Destination
                  </h2>
                  <p className="m-0 mt-0.5 text-[12px] text-muted-foreground">
                    Skip drawing for fast whole-state archives or jump straight into a popular area.
                  </p>
                </div>

                <div className="flex flex-col gap-1.5">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Quick Destination Presets (PACE Slice)
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap">
                    {QUICK_PLACES.map((p) => (
                      <Button
                        key={p.id}
                        size="xs"
                        variant="outline"
                        data-testid={`store-preset-${p.id}`}
                        onClick={() => handleQuickDestinationPreset(p.lon, p.lat, p.radiusMi, p.state)}
                      >
                        {p.label}
                      </Button>
                    ))}
                  </div>
                </div>

                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                      Full State(s) ({selectedStates.join(", ")})
                    </div>
                    <div className="relative w-[210px]">
                      <IconSearch className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="search"
                        data-testid="store-state-filter"
                        value={stateFilter}
                        onChange={(e) => setStateFilter(e.target.value)}
                        placeholder="Filter states (e.g. UT, CO)…"
                        className="w-full h-7 rounded-[6px] border border-border bg-input pl-8 pr-2.5 text-[12px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5 max-h-[155px] overflow-y-auto pr-1">
                    {filteredStates.map((s) => {
                      const active = selectedStates.includes(s.code);
                      return (
                        <button
                          key={s.code}
                          type="button"
                          data-testid={`store-state-${s.code}`}
                          onClick={() => toggleState(s.code)}
                          className={cn(
                            "h-7 px-2 rounded-[5px] text-[11.5px] font-medium border cursor-pointer transition-colors",
                            active
                              ? "bg-primary/20 border-primary text-foreground font-semibold"
                              : "bg-input border-border text-muted-foreground hover:text-foreground"
                          )}
                        >
                          {s.code} · {s.name}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <Button
                size="default"
                variant="secondary"
                data-testid="store-next-step2"
                onClick={handleContinueWithStates}
                className="w-full justify-center"
              >
                Next: Choose Layers for {selectedStates.join(", ")} →
              </Button>
            </CardContent>
          </Card>
        </div>
      ) : null}

      {/* STEP 2: AREA LAYER CATALOG & LIVE STORAGE PREVIEW */}
      {step === 2 ? (
        <div className="flex flex-col gap-4">
          <div className="rounded-[10px] border border-border bg-card px-4 py-2.5 flex items-center justify-between gap-3 flex-wrap">
            <div className="flex items-center gap-2.5 flex-wrap">
              <Badge variant="primary-light" size="sm">
                {areaMode === "pace" ? "PACE Bullseye" : areaMode === "polygon" ? "Custom Polygon" : "Full State"}
              </Badge>
              <span className="text-[13px] font-medium text-foreground">{areaSummaryLabel}</span>
              <span className="text-[12px] text-muted-foreground num">
                (~{Math.round(activeAreaKm2).toLocaleString()} km² · {areaPackSummary.totalPacks} pack
                {areaPackSummary.totalPacks === 1 ? "" : "s"} matched
                {activeStates.length > 0 ? ` · ${activeStates.slice(0, 5).join(", ")}` : ""})
              </span>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {areaMode !== "state" && pageStorage.hasSliceableSelected ? (
                <label className="inline-flex items-center gap-1.5 text-[12px] text-prose cursor-pointer select-none">
                  <input
                    type="checkbox"
                    data-testid="store-slice-toggle"
                    checked={useSliceMode}
                    onChange={(e) => setUseSliceMode(e.target.checked)}
                    className="size-3.5 accent-primary cursor-pointer"
                  />
                  Slice <span className="font-mono text-[11px]">.zim.idx</span> area
                </label>
              ) : null}
              <Button
                size="xs"
                variant="outline"
                data-testid="store-change-area-map-btn"
                onClick={() => requestLiveMapPicker(areaMode === "polygon" ? "polygon" : "pace")}
              >
                ← Adjust Area on Live Map
              </Button>
              <Button
                size="xs"
                variant="ghost"
                data-testid="store-back-step1"
                onClick={() => setStep(1)}
              >
                States / Presets
              </Button>
            </div>
          </div>

          {deltaMergeFiles.length > 0 ? (
            <div
              data-testid="delta-merge-hint"
              className="rounded-[9px] border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-[12px] text-emerald-200 leading-snug"
            >
              <strong>Delta-Merge ({deltaMergeFiles.length} existing slice{deltaMergeFiles.length === 1 ? "" : "s"}):</strong>{" "}
              Merges with existing slice — downloads missing tiles only.
            </div>
          ) : null}

          <ActiveTransfersPanel
            downloadBusy={downloadBusy}
            jobs={liveJobs}
            recentCompletedJobs={recentCompletedJobs}
            activeSliceProgress={activeSliceProgress}
            catalogPacks={catalogPacks}
            onDismissCompleted={() => setRecentCompletedJobs([])}
          />

          {downloadMsg ? (
            <Alert variant={downloadMsg.tone === "err" ? "destructive" : downloadMsg.tone === "ok" ? "success" : "info"}>
              <IconAlert />
              <AlertDescription className="flex items-center justify-between gap-3 flex-wrap w-full">
                <span>{downloadMsg.text}</span>
                {hasTriggeredDownload || downloadMsg.tone === "ok" ? (
                  <a
                    href={viewerHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid="store-open-map-btn"
                    onClick={(e) => openInDesktopOrBlank(e, viewerHref, "NoSignalMaps Offline Viewer")}
                    className="h-7 px-3 rounded-[6px] bg-primary text-primary-foreground text-[12px] font-semibold inline-flex items-center gap-1.5 no-underline hover:opacity-90"
                  >
                    <IconMap className="size-3.5" /> Open in Map Viewer →
                  </a>
                ) : null}
              </AlertDescription>
            </Alert>
          ) : null}

          {STORE_LAYER_GROUPS.map((group) => {
            const groupItems = layerSummaries.filter((s) => s.def.group === group.id);
            return (
              <section
                key={group.id}
                data-testid={`store-group-${group.id}`}
                className={cn(
                  "rounded-[10px] border p-4 flex flex-col gap-3",
                  group.highlighted
                    ? "border-primary/45 bg-primary/[0.04]"
                    : "border-border bg-card/60"
                )}
              >
                <div>
                  <h2 className="m-0 text-[14.5px] font-semibold text-foreground">{group.title}</h2>
                  <p className="m-0 mt-0.5 text-[12px] text-muted-foreground">{group.subtitle}</p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                  {groupItems.map((item) => {
                    const checked = selectedLayerIds.has(item.def.id);
                    const empty = item.packs.length === 0;
                    const showSliced = item.slicedEstimate && areaMode !== "state" && useSliceMode;
                    const cardSize = showSliced ? item.estimatedBytes : item.fullBytes;

                    return (
                      <button
                        key={item.def.id}
                        type="button"
                        data-testid={`store-layer-${item.def.id}`}
                        aria-pressed={checked}
                        onClick={() => toggleLayer(item.def.id)}
                        className={cn(
                          "text-left rounded-[8px] border p-3.5 flex flex-col gap-2 cursor-pointer transition-colors",
                          checked
                            ? "bg-plate border-primary/80"
                            : "bg-input/60 border-border hover:bg-elevated/70 hover:border-border-strong",
                          empty && !checked ? "opacity-70" : ""
                        )}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={cn(
                                "size-4.5 rounded-[4px] border flex items-center justify-center shrink-0",
                                checked
                                  ? "bg-primary border-primary text-primary-foreground"
                                  : "bg-card border-border-strong text-transparent"
                              )}
                            >
                              <IconCheck className="size-3" />
                            </span>
                            <span className="text-[13.5px] font-semibold text-foreground leading-tight">
                              {item.def.name}
                            </span>
                          </div>

                          <div className="flex items-center gap-1 shrink-0 flex-wrap justify-end">
                            {item.allInstalled ? (
                              <Badge variant="success-light" size="xs">
                                Already Installed
                              </Badge>
                            ) : null}
                            <Badge
                              variant={
                                item.def.badgeTone === "required3d"
                                  ? "primary-light"
                                  : item.def.badgeTone === "uhd3d"
                                    ? "warning-light"
                                    : "outline"
                              }
                              size="xs"
                            >
                              {item.def.badge}
                            </Badge>
                          </div>
                        </div>

                        <p className="m-0 text-[12px] leading-snug text-muted-foreground">
                          {item.def.description}
                        </p>

                        <div className="mt-auto pt-2 border-t border-border/60 flex items-center justify-between gap-2 text-[11.5px] num">
                          <span className="text-prose">
                            {empty
                              ? "No packs in this area"
                              : `${item.packs.length} pack${item.packs.length === 1 ? "" : "s"}${
                                  item.installedCount > 0 ? ` · ${item.installedCount} installed` : ""
                                }`}
                          </span>
                          <span className="font-semibold text-foreground">
                            {item.allInstalled
                              ? "0 B new"
                              : empty
                                ? "—"
                                : showSliced
                                  ? `~${formatBytes(cardSize)} slice (full ${formatBytes(item.fullBytes)})`
                                  : formatBytes(cardSize)}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </section>
            );
          })}
        </div>
      ) : null}

      {/* Sticky Bottom Storage & Download Bar */}
      <div
        data-testid="store-storage-bar"
        className="fixed bottom-0 left-0 right-0 z-30 border-t border-border-strong bg-[#141a17]/95 backdrop-blur px-5 py-3"
      >
        <div className="max-w-[1400px] mx-auto flex items-center justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-4 flex-wrap min-w-0 flex-1">
            <div className="flex items-center gap-2 text-[12.5px]">
              <IconHardDrive className="size-4 text-primary shrink-0" />
              <div className="leading-tight">
                <div className="font-semibold text-foreground num">
                  {pageStorage.selectedLayerCount} layer{pageStorage.selectedLayerCount === 1 ? "" : "s"} ·{" "}
                  {useSliceMode && areaMode !== "state" && pageStorage.hasSliceableSelected ? "~" : ""}
                  {formatBytes(displayBytes)} needed
                  {useSliceMode && areaMode !== "state" && pageStorage.savingsPct >= 8
                    ? ` (saves ~${Math.round(pageStorage.savingsPct)}% vs full)`
                    : ""}
                </div>
                <div className="text-[11.5px] text-muted-foreground num">
                  {hasActiveJobs && activeTransfers.hasLiveThroughput
                    ? `${activeTransfers.activeCount} active · ${activeTransfers.speedLabel} · ETA ${activeTransfers.etaLabel}`
                    : `${pageStorage.netNewPacks.length} net-new pack${pageStorage.netNewPacks.length === 1 ? "" : "s"} · Est. ${formatEta(displayBytes, 100)} @100 Mbps`}
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-1 min-w-[190px] max-w-[280px] flex-1">
              <div className="flex items-center justify-between text-[11px] num">
                <span className="text-muted-foreground">Free Drive Space</span>
                <span
                  className={cn(
                    "font-semibold",
                    pageStorage.capacityTone === "danger"
                      ? "text-destructive"
                      : pageStorage.capacityTone === "warn"
                        ? "text-warning"
                        : "text-success"
                  )}
                >
                  {diskFreeBytes > 0 ? `${formatBytes(diskFreeBytes)} free` : "Checking disk…"}
                </span>
              </div>
              <div className="h-2 rounded-full bg-input overflow-hidden border border-border">
                <div
                  className={cn(
                    "h-full transition-all",
                    pageStorage.capacityTone === "danger"
                      ? "bg-destructive"
                      : pageStorage.capacityTone === "warn"
                        ? "bg-warning"
                        : "bg-success"
                  )}
                  style={{ width: `${Math.max(diskFreeBytes > 0 && displayBytes > 0 ? 3 : 0, pageStorage.usedRatioPct)}%` }}
                />
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {step === 1 ? (
              <Button
                size="default"
                variant="default"
                onClick={() => requestLiveMapPicker("pace")}
              >
                <IconCrosshair className="size-4" />
                Pick Area on Live Map →
              </Button>
            ) : (
              <Button
                size="default"
                variant="default"
                data-testid="store-download-btn"
                disabled={downloadBusy || pageStorage.netNewPacks.length === 0 || pageStorage.capacityTone === "danger"}
                onClick={handleDownloadSelected}
              >
                <IconDownload className="size-4" />
                {downloadBusy
                  ? activeSliceProgress
                    ? `Slicing ${activeSliceProgress.index}/${activeSliceProgress.total}…`
                    : "Downloading…"
                  : pageStorage.netNewPacks.length === 0
                    ? "Selected Layers Installed"
                    : `Download Selected Layers (${
                        useSliceMode && areaMode !== "state" && pageStorage.hasSliceableSelected ? "~" : ""
                      }${formatBytes(displayBytes)})`}
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
