import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { LoginModal, PasswordModal } from "@/components/AuthModals";
import { GuidedDownloads } from "@/components/GuidedDownloads";
import { LayerStoreWizard } from "@/components/LayerStoreWizard";
import { ShareFileModal } from "@/components/ShareFileModal";
import {
  BootstrapStatusCard,
  InventoryCard,
  KpiStrip,
  PolicyCard,
  QrPairingCard,
  SyncJobsCard,
} from "@/components/LivePanels";
import { PreflightDriveBar } from "@/components/PreflightDriveBar";
import { BrandMark, IconAlert, IconGlobe, IconMap, IconServer, IconShieldCheck } from "@/components/icons";
import { estimateSidecarBytes, inferIsDuplicatePilot, isCoreViewerPack, PRESET_DEFINITIONS } from "@/lib/catalog";
import { openInDesktopOrBlank, withDesktopTokenHeaders } from "@/lib/desktopToken";
import {
  normalizeAreaUpdatedPayload,
  normalizeStoreIntentPayload,
  parseStoreLaunchState,
  type AreaUpdatedPayload,
  type StoreIntentPayload,
} from "@/lib/layerStore";
import { cn, formatBytes } from "@/lib/utils";
import type {
  AuthStatus,
  BootstrapStatus,
  GuidedMode,
  InventoryArchive,
  InventoryPayload,
  LocalCatalogPayload,
  PreflightResult,
  PresetId,
  SliceEstimateResult,
  StatsPayload,
  SummaryPayload,
  SyncJob,
  UpdateStatus,
} from "@/types";

const POLL_INTERVAL_MS = 3000;
const DEFAULT_CAP_GB = 50;

function sanitizeSvg(raw: string): string {
  try {
    const parsed = new DOMParser().parseFromString(raw, "image/svg+xml");
    const root = parsed.documentElement;
    if (!root || root.tagName.toLowerCase() !== "svg") return "";
    root.setAttribute("role", "img");
    root.setAttribute("aria-label", "NoSignalMesh node pairing QR code");
    root.querySelectorAll("script, foreignObject").forEach((el) => el.remove());
    return new XMLSerializer().serializeToString(root);
  } catch {
    return "";
  }
}

export function App() {
  const [auth, setAuth] = useState<AuthStatus>({
    auth_enabled: false,
    authenticated: true,
    username: "admin",
    must_change_password: false,
    trust_mode: "localhost_trusted",
    loopback_bound: true,
  });
  const [loginOpen, setLoginOpen] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const [pwForced, setPwForced] = useState(false);
  const [lastLoginPw, setLastLoginPw] = useState("");
  const [banner, setBanner] = useState<{ text: string; tone: "warn" | "err" | "ok" } | null>(null);

  const [bootstrap, setBootstrap] = useState<BootstrapStatus | null>(null);
  const [refreshingBs, setRefreshingBs] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [summary, setSummary] = useState<SummaryPayload | null>(null);
  const [stats, setStats] = useState<StatsPayload | null>(null);
  const [jobs, setJobs] = useState<SyncJob[]>([]);
  const [inventory, setInventory] = useState<InventoryPayload>({ archives: [] });
  const [shareArchive, setShareArchive] = useState<InventoryArchive | null>(null);
  const [localCatalog, setLocalCatalog] = useState<LocalCatalogPayload | null>(null);
  const [downloadingViewer, setDownloadingViewer] = useState(false);
  const [qrSvg, setQrSvg] = useState("");
  const [qrUri, setQrUri] = useState("");
  const [qrErr, setQrErr] = useState("");
  const [pollState, setPollState] = useState<"ok" | "paused" | "err">("ok");
  const [lastUpdated, setLastUpdated] = useState("—");
  const [copiedId, setCopiedId] = useState(false);

  const initialStore = useMemo(
    () =>
      parseStoreLaunchState(
        typeof window !== "undefined" ? window.location.search : ""
      ),
    []
  );
  const [activeView, setActiveView] = useState<"console" | "store">(initialStore.view);
  const [embedMode, setEmbedMode] = useState<"page" | "drawer">(initialStore.embed);
  const [storePayload, setStorePayload] = useState<StoreIntentPayload>(() => ({
    intent: initialStore.intent,
    embed: initialStore.embed,
    preset: initialStore.preset,
    step: initialStore.step,
    areaMode: initialStore.areaMode,
    bbox: initialStore.bbox,
    innerBbox: initialStore.innerBbox,
    outerBbox: initialStore.outerBbox,
    center: initialStore.center,
    radiusMiles: initialStore.radiusMiles,
    innerRadiusMiles: initialStore.innerRadiusMiles,
    outerRadiusMiles: initialStore.outerRadiusMiles,
    outerEnabled: initialStore.outerEnabled,
    zoom: initialStore.zoom,
    polygon: initialStore.polygon,
  }));
  const [intentSignalSeq, setIntentSignalSeq] = useState(0);
  const [areaUpdatePayload, setAreaUpdatePayload] = useState<AreaUpdatedPayload | null>(null);
  const [areaUpdateSeq, setAreaUpdateSeq] = useState(0);

  // Listen for live parent Tauri shell store-intent & area-updated messages (zero iframe reload required)
  useEffect(() => {
    function handleStoreMessage(event: MessageEvent) {
      const areaUpdate = normalizeAreaUpdatedPayload(event.data);
      if (areaUpdate) {
        setAreaUpdatePayload(areaUpdate);
        setAreaUpdateSeq((n) => n + 1);
        return;
      }
      const normalized = normalizeStoreIntentPayload(event.data);
      if (!normalized) return;
      if (normalized.embed) {
        setEmbedMode(normalized.embed);
      }
      setStorePayload(normalized);
      setActiveView("store");
      setIntentSignalSeq((n) => n + 1);
    }
    window.addEventListener("message", handleStoreMessage);
    return () => window.removeEventListener("message", handleStoreMessage);
  }, []);

  // Guided Downloads state
  const [mode, setMode] = useState<GuidedMode>("preset");
  const [presetId, setPresetId] = useState<PresetId>("world_basemap");
  const [homeState, setHomeState] = useState("FL");
  const [selectedPacks, setSelectedPacks] = useState<Set<string>>(() => new Set());
  const [includeLegacyPilots, setIncludeLegacyPilots] = useState(false);
  const [hoarderConfirmed, setHoarderConfirmed] = useState(false);
  const [sliceEstimate, setSliceEstimate] = useState<SliceEstimateResult | null>(null);

  // Storage cap & preflight state
  const [storageCapGb, setStorageCapGb] = useState(DEFAULT_CAP_GB);
  const [storageUnlimited, setStorageUnlimited] = useState(false);
  const [allowLowHeadroom, setAllowLowHeadroom] = useState(false);
  const [preflight, setPreflight] = useState<PreflightResult | null>(null);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [quickstartBusy, setQuickstartBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; tone: "ok" | "err" | "info" } | null>(null);

  const authBlocked = auth.trust_mode === "auth_required" && !auth.authenticated;
  const authBlockedRef = useRef(authBlocked);
  authBlockedRef.current = authBlocked;

  const catalogPacks = bootstrap?.catalog_packs || [];
  const seededFilenames = useMemo(
    () => new Set((inventory.archives || []).map((a) => a.filename)),
    [inventory.archives]
  );

  const apiFetch = useCallback(async (url: string, options?: RequestInit) => {
    const headers = withDesktopTokenHeaders(options?.headers);
    if (options?.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, {
      ...options,
      credentials: "same-origin",
      headers,
    });
    if (resp.status === 401 && url !== "/api/mesh/auth/login") {
      setAuth((prev) => ({ ...prev, authenticated: false, trust_mode: "auth_required" }));
      setLoginOpen(true);
      const err = new Error("Authentication required") as Error & { status?: number };
      err.status = 401;
      throw err;
    }
    if (resp.status === 403) {
      let msg = "Access denied (403 Forbidden). Verify Host header and node bind policy.";
      try {
        const body = await resp.clone().json();
        if (body?.code === "HOST_FORBIDDEN") {
          msg =
            "DNS rebinding protection blocked this request (HOST_FORBIDDEN). Access via localhost, 127.0.0.1, or [::1].";
        } else if (body?.error) {
          msg = String(body.error);
        }
      } catch {
        // default msg
      }
      setBanner({ text: msg, tone: "err" });
    }
    return resp;
  }, []);

  const loadUpdateStatus = useCallback(async () => {
    try {
      const resp = await apiFetch("/api/mesh/update/status");
      if (!resp.ok) return;
      const data = (await resp.json()) as UpdateStatus;
      setUpdateStatus(data);
    } catch {
      // non-fatal
    }
  }, [apiFetch]);

  const loadBootstrap = useCallback(async () => {
    try {
      const resp = await apiFetch("/api/mesh/bootstrap/status");
      if (!resp.ok) return;
      const data = (await resp.json()) as BootstrapStatus;
      setBootstrap(data);
      await loadUpdateStatus();
    } catch {
      // handled gracefully
    }
  }, [apiFetch, loadUpdateStatus]);

  const handleApplyNodeUpdate = useCallback(async () => {
    setApplyingUpdate(true);
    try {
      const resp = await apiFetch("/api/mesh/update/apply", { method: "POST" });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data.applied) {
        setBanner({
          text: String(data.error || `Node update failed (HTTP ${resp.status}).`),
          tone: "err",
        });
      } else {
        setBanner({
          text: `Update v${data.version || "latest"} verified and staged — restart nosignalmesh-node to activate.`,
          tone: "ok",
        });
      }
      await loadUpdateStatus();
    } catch {
      setBanner({ text: "Network error applying node update.", tone: "err" });
    } finally {
      setApplyingUpdate(false);
    }
  }, [apiFetch, loadUpdateStatus]);

  const refreshBootstrap = useCallback(async () => {
    setRefreshingBs(true);
    try {
      const resp = await apiFetch("/api/mesh/bootstrap/refresh", { method: "POST" });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setBootstrap((prev) => ({
          ...(prev || {}),
          last_error: `${data.error || `Bootstrap refresh failed (HTTP ${resp.status})`}${data.code ? ` [${data.code}]` : ""}`,
        }));
      } else {
        setBootstrap(data as BootstrapStatus);
        await loadUpdateStatus();
        setFeedback({
          text: `Catalog refreshed (seq ${data.catalog_seq ?? "—"}, ${(data.catalog_packs || []).length} packs).`,
          tone: "ok",
        });
      }
    } catch {
      // handled
    } finally {
      setRefreshingBs(false);
    }
  }, [apiFetch, loadUpdateStatus]);

  const loadQr = useCallback(async () => {
    setQrErr("");
    try {
      const resp = await apiFetch("/api/mesh/qr?format=json&size=220");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      if (data.uri) setQrUri(String(data.uri));
      if (data.svg) {
        const clean = sanitizeSvg(String(data.svg));
        if (clean) {
          setQrSvg(clean);
          return;
        }
      }
      const raw = await apiFetch("/api/mesh/qr?size=220");
      if (raw.ok) {
        const clean = sanitizeSvg(await raw.text());
        if (clean) {
          setQrSvg(clean);
          return;
        }
      }
      setQrErr("QR unavailable");
    } catch (e: unknown) {
      if ((e as { status?: number })?.status === 401) return;
      setQrErr("Failed to load QR");
    }
  }, [apiFetch]);

  const pollLive = useCallback(async () => {
    if (authBlockedRef.current) {
      setPollState("paused");
      return;
    }
    const results = await Promise.allSettled([
      apiFetch("/api/mesh/summary"),
      apiFetch("/api/mesh/stats"),
      apiFetch("/api/mesh/sync/jobs"),
      apiFetch("/api/mesh/inventory"),
      apiFetch("/api/catalog.json"),
    ]);
    let anyOk = false;
    if (results[0].status === "fulfilled" && results[0].value.ok) {
      const s = (await results[0].value.json().catch(() => null)) as SummaryPayload | null;
      if (s) {
        setSummary(s);
        anyOk = true;
        if (s.metrics_db?.degraded) {
          setBanner({
            text:
              Number(s.metrics_db.enospc_errors_total || 0) > 0
                ? "Disk full (ENOSPC): metrics_db entered degraded mode. Free disk space or lower storage cap."
                : "metrics_db reported degraded persistence state. Check writable state directory.",
            tone: "err",
          });
        }
      }
    }
    if (results[1].status === "fulfilled" && results[1].value.ok) {
      const st = (await results[1].value.json().catch(() => null)) as StatsPayload | null;
      if (st) {
        setStats(st);
        anyOk = true;
      }
    }
    if (results[2].status === "fulfilled" && results[2].value.ok) {
      const j = await results[2].value.json().catch(() => null);
      if (j && Array.isArray(j.jobs)) setJobs(j.jobs);
      anyOk = true;
    }
    if (results[3].status === "fulfilled" && results[3].value.ok) {
      const inv = (await results[3].value.json().catch(() => null)) as InventoryPayload | null;
      if (inv) setInventory(inv);
      anyOk = true;
    }
    if (results[4].status === "fulfilled" && results[4].value.ok) {
      const cat = (await results[4].value.json().catch(() => null)) as LocalCatalogPayload | null;
      if (cat) setLocalCatalog(cat);
      anyOk = true;
    }
    if (anyOk) {
      setPollState("ok");
      setLastUpdated(new Date().toLocaleTimeString(undefined, { hour12: false }));
    } else if (!authBlockedRef.current) {
      setPollState("err");
    }
  }, [apiFetch]);

  // Initial load + 3s poll
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const resp = await fetch("/api/mesh/auth/status", {
          credentials: "same-origin",
          headers: withDesktopTokenHeaders(),
        });
        if (resp.ok && active) {
          const data = (await resp.json()) as AuthStatus;
          const trustMode =
            data.trust_mode || (data.auth_enabled ? "auth_required" : "localhost_trusted");
          const nextAuth: AuthStatus = {
            ...data,
            trust_mode: trustMode,
            loopback_bound: data.loopback_bound !== false,
          };
          setAuth(nextAuth);
          if (trustMode === "auth_required" && !data.authenticated) {
            setLoginOpen(true);
            setPollState("paused");
            return;
          }
          if (trustMode === "auth_required" && data.must_change_password) {
            setPwForced(true);
            setPwOpen(true);
          }
        }
      } catch {
        // continue
      }
      if (active) {
        await Promise.all([loadBootstrap(), pollLive(), loadQr()]);
      }
    })();
    const id = setInterval(pollLive, POLL_INTERVAL_MS);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [loadBootstrap, pollLive, loadQr]);

  // Debounced server-side Pre-Flight Drive Space check (+ safe fallback estimate if 404 during dev)
  const requestBodyForMode = useMemo(() => {
    const capGb = storageUnlimited ? 0 : storageCapGb;
    const base: Record<string, unknown> = {
      mode,
      storage_cap_gb: capGb,
      include_legacy_pilots: includeLegacyPilots,
    };
    if (mode === "preset") {
      base.preset_id = presetId;
      if (presetId === "single_state_starter") base.regions = [homeState];
    } else if (mode === "regions") {
      base.selected_packs = Array.from(selectedPacks);
    } else if (mode === "polygon_slice") {
      base.slice_estimate_bytes = sliceEstimate?.coalesced_transfer_bytes || 0;
    }
    return base;
  }, [
    mode,
    presetId,
    homeState,
    selectedPacks,
    includeLegacyPilots,
    sliceEstimate,
    storageCapGb,
    storageUnlimited,
  ]);

  useEffect(() => {
    if (authBlocked) return;
    let cancelled = false;
    const t = setTimeout(async () => {
      setPreflightLoading(true);
      try {
        const resp = await apiFetch("/api/mesh/storage/preflight", {
          method: "POST",
          body: JSON.stringify(requestBodyForMode),
        });
        if (resp.ok && !cancelled) {
          const data = (await resp.json()) as PreflightResult;
          setPreflight(data);
          return;
        }
      } catch {
        // fallback below if endpoint temporarily unavailable
      } finally {
        if (!cancelled) setPreflightLoading(false);
      }

      if (cancelled) return;
      // Client-side preview fallback (never bypasses server gate on quickstart)
      const packs = catalogPacks.filter((p) => {
        if (!includeLegacyPilots && inferIsDuplicatePilot(p)) return false;
        if (mode === "data_hoarder") return true;
        if (mode === "regions") return selectedPacks.has(p.filename);
        if (mode === "preset") {
          const def = PRESET_DEFINITIONS.find((d) => d.id === presetId);
          return def ? def.match(p, homeState) : false;
        }
        return false;
      });
      const seededBytes = Number(
        summary?.storage?.used_bytes || stats?.storage_budget?.used_bytes || 0
      );
      const diskFree = Number(summary?.storage?.disk_free_bytes || 0);
      const diskTotal = Number(summary?.storage?.disk_total_bytes || 0);
      const reserve =
        Number(summary?.storage?.safety_reserve_bytes) ||
        (diskTotal > 0 ? Math.min(2048 * 1024 * 1024, Math.floor(diskTotal / 10)) : 0);
      const netNewPacks = packs.filter((p) => !seededFilenames.has(p.filename));
      const netNewBytes =
        mode === "polygon_slice"
          ? sliceEstimate?.coalesced_transfer_bytes || 0
          : netNewPacks.reduce((acc, p) => acc + Number(p.size_bytes || 0), 0);
      const sidecar =
        mode === "polygon_slice"
          ? 0
          : netNewPacks.reduce((acc, p) => acc + estimateSidecarBytes(Number(p.size_bytes || 0), p), 0);
      const staging =
        netNewBytes === 0
          ? 0
          : mode === "polygon_slice"
            ? Math.min(netNewBytes, 64 * 1024 * 1024)
            : Math.min(
                Math.max(0, ...netNewPacks.map((p) => Number(p.size_bytes || 0))),
                256 * 1024 * 1024
              );
      const totalReq = netNewBytes + sidecar + staging;
      const capBytes = storageUnlimited ? 0 : storageCapGb * 1024 * 1024 * 1024;
      const usable = Math.max(0, diskFree - reserve);
      let verdict: PreflightResult["verdict"] = "ok";
      let canStart = true;
      if (diskTotal > 0 && totalReq > diskFree) {
        verdict = "blocked_insufficient_disk";
        canStart = false;
      } else if (capBytes > 0 && seededBytes + totalReq > capBytes) {
        verdict = "blocked_storage_cap";
        canStart = false;
      } else if (diskTotal > 0 && totalReq > usable) {
        verdict = "warning_low_headroom";
      }
      setPreflight({
        mode,
        verdict,
        can_start: canStart,
        pack_count: packs.length,
        already_seeded_count: packs.length - netNewPacks.length,
        net_new_pack_count: mode === "polygon_slice" ? (netNewBytes > 0 ? 1 : 0) : netNewPacks.length,
        selected_total_bytes: packs.reduce((acc, p) => acc + Number(p.size_bytes || 0), 0),
        already_seeded_bytes: seededBytes,
        net_new_bytes: netNewBytes,
        sidecar_overhead_bytes: sidecar,
        temp_staging_bytes: staging,
        total_required_bytes: totalReq,
        storage_cap_bytes: capBytes,
        disk_free_bytes: diskFree,
        disk_total_bytes: diskTotal,
        safety_reserve_bytes: reserve,
        usable_disk_bytes: usable,
        projected_free_after_bytes: diskTotal > 0 ? diskFree - totalReq : 0,
        checked_via: summary?.storage?.checked_via,
        warnings: [],
        remediation_hints: [],
        excluded_pilot_duplicates: [],
      });
    }, 180);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [
    authBlocked,
    apiFetch,
    requestBodyForMode,
    catalogPacks,
    includeLegacyPilots,
    mode,
    presetId,
    homeState,
    selectedPacks,
    seededFilenames,
    sliceEstimate,
    storageCapGb,
    storageUnlimited,
    summary,
    stats,
  ]);

  async function handleStartQuickstart() {
    setQuickstartBusy(true);
    setFeedback({ text: "Checking disk pre-flight and queuing downloads…", tone: "info" });
    try {
      const payload: Record<string, unknown> = {
        ...requestBodyForMode,
        start_seeding: true,
        allow_low_headroom: allowLowHeadroom,
      };
      const resp = await apiFetch("/api/mesh/quickstart", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const data = await resp.json().catch(() => ({}));
      if (data.preflight) {
        setPreflight(data.preflight as PreflightResult);
      }
      if (!resp.ok) {
        if (resp.status === 507) {
          setFeedback({
            text: `${data.error || "Storage check blocked download."} (${data.code || "507"})`,
            tone: "err",
          });
        } else {
          setFeedback({
            text: data.error || `Quickstart failed (HTTP ${resp.status}).`,
            tone: "err",
          });
        }
        return;
      }
      const queued = Number(data.enqueued_count ?? (data.jobs?.length || 0));
      const already = Number(data.already_seeded_count || 0);
      const skipped = Array.isArray(data.skipped_over_budget) ? data.skipped_over_budget.length : 0;
      const capLabel = storageUnlimited ? "Unlimited" : `${storageCapGb} GB`;
      const parts = [`Applied (${capLabel} cap)`, `${queued} queued`];
      if (already > 0) parts.push(`${already} already seeded`);
      if (skipped > 0) parts.push(`${skipped} skipped over budget`);
      setFeedback({ text: `${parts.join(" · ")}.`, tone: skipped > 0 ? "info" : "ok" });
      await pollLive();
    } catch {
      setFeedback({ text: "Network error starting quickstart.", tone: "err" });
    } finally {
      setQuickstartBusy(false);
    }
  }

  const localViewerUrl = localCatalog?.viewer_url || null;
  const localArchiveCount = Number(localCatalog?.archive_count ?? (inventory.archives || []).length);
  const catalogViewerPack = useMemo(
    () => catalogPacks.find((p) => isCoreViewerPack(p)) || null,
    [catalogPacks]
  );

  async function handleDownloadViewerOnly() {
    if (!catalogViewerPack) {
      setBanner({
        text: "Offline viewer pack (openmapzim_viewer.zim) not yet in verified catalog. Click Refresh under Signed Bootstrap or copy openmapzim_viewer.zim into your downloads directory.",
        tone: "warn",
      });
      return;
    }
    setDownloadingViewer(true);
    try {
      const resp = await apiFetch("/api/mesh/quickstart", {
        method: "POST",
        body: JSON.stringify({
          mode: "regions",
          selected_packs: [catalogViewerPack.filename],
          storage_cap_gb: storageUnlimited ? 0 : storageCapGb,
          start_seeding: true,
          allow_low_headroom: allowLowHeadroom,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setBanner({
          text: data.error || `Could not queue ${catalogViewerPack.filename} (HTTP ${resp.status}).`,
          tone: "err",
        });
      } else {
        setBanner({
          text: `Queued ${catalogViewerPack.filename} (${formatBytes(catalogViewerPack.size_bytes)}). "Open Offline Map" will activate automatically when download finishes.`,
          tone: "ok",
        });
        await pollLive();
      }
    } catch {
      setBanner({ text: "Network error queuing offline map viewer pack.", tone: "err" });
    } finally {
      setDownloadingViewer(false);
    }
  }

  const nodeId = summary?.node?.node_id || stats?.endpoint_id || "";
  const shortId = summary?.node?.short_id || (nodeId ? nodeId.slice(0, 12) : "—");
  const siteName = summary?.node?.site_name || stats?.site_name || "—";
  const netMode = summary?.effective_policy?.network_mode || "—";

  const authBadgeLabel =
    auth.trust_mode === "localhost_trusted"
      ? "Localhost Trusted"
      : auth.trust_mode === "auth_disabled"
        ? auth.loopback_bound
          ? "Localhost Trusted"
          : "Auth Disabled"
        : !auth.authenticated
          ? "Auth Required"
          : auth.must_change_password
            ? "Rotate Password"
            : "Signed In";

  const authBadgeVariant =
    auth.trust_mode === "auth_required" && (!auth.authenticated || auth.must_change_password)
      ? "warning-light"
      : auth.trust_mode === "auth_disabled" && !auth.loopback_bound
        ? "warning-light"
        : "success-light";

  const startBlockedByMode =
    mode === "polygon_slice" ||
    (mode === "regions" && selectedPacks.size === 0) ||
    (mode === "data_hoarder" && !hoarderConfirmed);

  if (activeView === "store") {
    const isDrawer = embedMode === "drawer";
    return (
      <div
        data-embed={embedMode}
        className={cn(
          "min-h-screen flex flex-col bg-background text-foreground",
          isDrawer ? "overflow-x-hidden" : ""
        )}
      >
        {!isDrawer ? (
          <header className="sticky top-0 z-30 bg-[#141a17] border-b border-border">
            <div className="max-w-[1400px] mx-auto px-5 py-2.5 flex items-center justify-between gap-3 flex-wrap">
              <div className="flex items-center gap-2.5">
                <BrandMark className="size-7 text-primary shrink-0" />
                <div className="leading-tight">
                  <h1 className="m-0 text-[15.5px] font-semibold tracking-[-0.02em] text-foreground">
                    NoSignalMaps Layer Store
                  </h1>
                  <span className="text-[11.5px] text-muted-foreground">
                    Pick your area &amp; download verified offline map layers
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                {localViewerUrl ? (
                  <a
                    href={localViewerUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={(e) => openInDesktopOrBlank(e, localViewerUrl, "NoSignalMaps Offline Viewer")}
                    className="h-7 px-3 rounded-[6px] bg-primary text-primary-foreground text-[12px] font-semibold inline-flex items-center gap-1.5 no-underline hover:opacity-90 transition-opacity"
                  >
                    <IconMap className="size-3.5" /> Open Map Viewer
                  </a>
                ) : null}
                <Button
                  size="xs"
                  variant="outline"
                  data-testid="btn-switch-to-console"
                  onClick={() => setActiveView("console")}
                >
                  Mesh Console
                </Button>
              </div>
            </div>
          </header>
        ) : null}

        <main
          className={cn(
            "flex-1 w-full flex flex-col",
            isDrawer ? "px-3 py-3 gap-2.5" : "max-w-[1400px] mx-auto px-5 py-4 gap-4"
          )}
        >
          {banner ? (
            <Alert variant={banner.tone === "err" ? "destructive" : banner.tone === "ok" ? "success" : "warning"}>
              <IconAlert />
              <AlertDescription>{banner.text}</AlertDescription>
            </Alert>
          ) : null}

          <LayerStoreWizard
            embedMode={embedMode}
            storePayload={storePayload}
            intentSignalSeq={intentSignalSeq}
            areaUpdatePayload={areaUpdatePayload}
            areaUpdateSeq={areaUpdateSeq}
            catalogPacks={catalogPacks}
            seededFilenames={seededFilenames}
            summary={summary}
            jobs={jobs}
            onJobsUpdate={setJobs}
            localViewerUrl={localViewerUrl}
            storageCapGb={storageCapGb}
            storageUnlimited={storageUnlimited}
            apiFetch={apiFetch}
            onRefreshBootstrap={refreshBootstrap}
            refreshingBootstrap={refreshingBs}
            onRefreshLive={() => {
              pollLive();
            }}
            onCatalogSync={() => {
              pollLive();
              loadBootstrap();
            }}
            onOpenConsole={isDrawer ? undefined : () => setActiveView("console")}
          />
        </main>

        <LoginModal
          open={loginOpen}
          onSuccess={async (pw, mustChange) => {
            setLoginOpen(false);
            setLastLoginPw(pw);
            setAuth((prev) => ({
              ...prev,
              authenticated: true,
              must_change_password: mustChange,
            }));
            if (mustChange) {
              setPwForced(true);
              setPwOpen(true);
            } else {
              setLastLoginPw("");
              await Promise.all([loadBootstrap(), pollLive(), loadQr()]);
            }
          }}
        />

        <PasswordModal
          open={pwOpen}
          forced={pwForced}
          prefillCurrent={lastLoginPw}
          onClose={() => setPwOpen(false)}
          onSuccess={async () => {
            setPwOpen(false);
            setPwForced(false);
            setLastLoginPw("");
            setAuth((prev) => ({ ...prev, must_change_password: false }));
            await Promise.all([loadBootstrap(), pollLive(), loadQr()]);
          }}
        />
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      {/* Top Header Bar */}
      <header className="sticky top-0 z-30 bg-[#141a17] border-b border-border">
        <div className="max-w-[1400px] mx-auto px-5 py-2.5 flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2.5">
            <BrandMark className="size-7 text-primary shrink-0" />
            <div className="leading-tight">
              <h1 className="m-0 text-[15.5px] font-semibold tracking-[-0.02em] text-foreground">
                NoSignalMesh
              </h1>
              <span className="text-[11.5px] text-muted-foreground">P2P Node Console</span>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <Button
              id="btn-open-guided-store"
              data-testid="btn-open-guided-store"
              size="xs"
              variant="outline"
              onClick={() => {
                setStorePayload((prev) => ({ ...prev, intent: "default", step: 1 }));
                setIntentSignalSeq((n) => n + 1);
                setActiveView("store");
              }}
            >
              <IconMap className="size-3.5" /> Guided Layer Store
            </Button>

            {localViewerUrl ? (
              <a
                id="btn-open-offline-map"
                href={localViewerUrl}
                target="_blank"
                rel="noopener noreferrer"
                onClick={(e) => openInDesktopOrBlank(e, localViewerUrl, "NoSignalMaps Offline Viewer")}
                className="h-7 px-3 rounded-[6px] bg-primary text-primary-foreground text-[12px] font-semibold inline-flex items-center gap-1.5 no-underline hover:opacity-90 transition-opacity"
              >
                <IconMap className="size-3.5" /> Open Offline Map
              </a>
            ) : (
              <Button
                id="btn-download-viewer"
                size="xs"
                variant="default"
                disabled={downloadingViewer}
                onClick={handleDownloadViewerOnly}
              >
                <IconMap className="size-3.5" />
                {downloadingViewer ? "Queuing Viewer…" : "Get Offline Map Viewer"}
              </Button>
            )}

            <button
              type="button"
              id="node-id-pill"
              title={nodeId ? `Endpoint ID: ${nodeId} (click to copy)` : "Node ID"}
              onClick={() => {
                if (!nodeId || !navigator.clipboard) return;
                navigator.clipboard
                  .writeText(nodeId)
                  .then(() => {
                    setCopiedId(true);
                    setTimeout(() => setCopiedId(false), 1200);
                  })
                  .catch(() => {});
              }}
              className="h-7 px-2.5 rounded-full border border-border bg-card text-[11.5px] font-mono num text-prose inline-flex items-center gap-1.5 cursor-pointer hover:bg-elevated"
            >
              {copiedId ? "Copied ID" : `id: ${shortId}`}
            </button>

            <Badge variant="secondary" size="lg" radius="full">
              <IconServer /> {siteName}
            </Badge>

            <Badge variant="info-light" size="lg" radius="full">
              {netMode.replace(/_/g, " ")}
            </Badge>

            <button
              type="button"
              id="auth-status-pill"
              onClick={() => {
                if (auth.trust_mode === "auth_required" && !auth.authenticated) setLoginOpen(true);
                else if (auth.trust_mode === "auth_required" && auth.must_change_password) {
                  setPwForced(true);
                  setPwOpen(true);
                }
              }}
              className="border-0 bg-transparent p-0 cursor-pointer"
            >
              <Badge variant={authBadgeVariant} size="lg" radius="full">
                <IconShieldCheck /> {authBadgeLabel}
              </Badge>
            </button>

            {auth.trust_mode === "auth_required" && auth.authenticated ? (
              <>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={() => {
                    setPwForced(false);
                    setPwOpen(true);
                  }}
                >
                  Change Password
                </Button>
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={async () => {
                    try {
                      await fetch("/api/mesh/auth/logout", {
                        method: "POST",
                        credentials: "same-origin",
                        headers: withDesktopTokenHeaders(),
                      });
                    } catch {
                      // ignore
                    }
                    setAuth((p) => ({ ...p, authenticated: false }));
                    setLastLoginPw("");
                    setLoginOpen(true);
                  }}
                >
                  Sign Out
                </Button>
              </>
            ) : null}
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-[1400px] mx-auto px-5 py-4 flex flex-col gap-4">
        {banner ? (
          <Alert variant={banner.tone === "err" ? "destructive" : banner.tone === "ok" ? "success" : "warning"}>
            <IconAlert />
            <AlertDescription>{banner.text}</AlertDescription>
          </Alert>
        ) : null}

        {updateStatus &&
        (updateStatus.update_available || updateStatus.upgrade_required || updateStatus.restart_required) ? (
          <section
            id="node-update-banner"
            aria-label="Node software update available"
            className="rounded-[10px] border border-amber-500/40 bg-amber-500/10 px-4 py-3 flex items-center justify-between gap-3 flex-wrap"
          >
            <div className="min-w-0">
              <div className="text-[13px] font-semibold text-foreground">
                {updateStatus.restart_required
                  ? `Update v${updateStatus.last_applied_version || updateStatus.latest_version || ""} Staged — Restart Required`
                  : updateStatus.upgrade_required
                    ? `Required Update for R2 Seeding (v${updateStatus.current_version} → v${updateStatus.latest_version || updateStatus.min_seed_gate_version || ""})`
                    : `NoSignalMesh Update Available (v${updateStatus.current_version} → v${updateStatus.latest_version || ""})`}
              </div>
              <div className="text-[12px] text-muted-foreground">
                {updateStatus.restart_required
                  ? "The verified binary has been atomically swapped. Restart nosignalmesh-node to activate."
                  : updateStatus.upgrade_required
                    ? "Offline maps and local LAN P2P continue working. Update to re-enable R2 Seed-Gate leases."
                    : updateStatus.notes || "Signed Ed25519 + SHA-256 verified update ready."}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {updateStatus.release_url ? (
                <a
                  href={updateStatus.release_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(e) =>
                    openInDesktopOrBlank(
                      e,
                      updateStatus.release_url as string,
                      "NoSignalMesh Release Notes"
                    )
                  }
                  className="h-8 px-3 rounded-[6px] border border-border text-[12px] font-medium inline-flex items-center no-underline text-foreground hover:bg-muted/40"
                >
                  Release Notes
                </a>
              ) : null}
              {!updateStatus.restart_required && updateStatus.manifest_url ? (
                <Button
                  id="btn-update-node"
                  size="sm"
                  variant="default"
                  disabled={applyingUpdate}
                  onClick={handleApplyNodeUpdate}
                >
                  {applyingUpdate ? "Updating…" : "Update Node"}
                </Button>
              ) : null}
            </div>
          </section>
        ) : null}

        {/* Local Browser Offline Map Viewer Launcher */}
        <section
          id="offline-map-launcher"
          aria-label="Local browser offline map viewer"
          className="rounded-[10px] border border-border bg-card px-4 py-3 flex items-center justify-between gap-3 flex-wrap"
        >
          <div className="flex items-center gap-3 min-w-0">
            <span className="size-8 rounded-[8px] border border-primary/40 bg-primary/15 text-primary flex items-center justify-center shrink-0">
              <IconGlobe className="size-4" />
            </span>
            <div className="min-w-0">
              <div className="text-[13.5px] font-semibold text-foreground">
                {localViewerUrl
                  ? "Local Offline Map Viewer Ready"
                  : "View Downloaded Maps Directly in Your Browser"}
              </div>
              <div className="text-[12px] text-muted-foreground">
                {localViewerUrl
                  ? `${localArchiveCount} local .zim archive${localArchiveCount === 1 ? "" : "s"} mounted and served natively at ${localViewerUrl} — zero external apps required.`
                  : "Download openmapzim_viewer.zim (~1.4 MB) once to explore all downloaded terrain, trails, imagery, and marine packs offline in this browser."}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {localViewerUrl ? (
              <a
                id="btn-launcher-open-offline-map"
                href={localViewerUrl}
                target="_blank"
                rel="noopener noreferrer"
                onClick={(e) => openInDesktopOrBlank(e, localViewerUrl, "NoSignalMaps Offline Viewer")}
                className="h-8 px-3.5 rounded-[6px] bg-primary text-primary-foreground text-[12.5px] font-semibold inline-flex items-center gap-1.5 no-underline hover:opacity-90 transition-opacity"
              >
                <IconMap className="size-3.5" /> Open Offline Map
              </a>
            ) : (
              <Button
                size="sm"
                variant="default"
                disabled={downloadingViewer}
                onClick={handleDownloadViewerOnly}
              >
                <IconMap className="size-3.5" />
                {downloadingViewer
                  ? "Downloading Viewer…"
                  : catalogViewerPack
                    ? `Download Offline Viewer (${formatBytes(catalogViewerPack.size_bytes)})`
                    : "Download Offline Viewer (~1.4 MB)"}
              </Button>
            )}
          </div>
        </section>

        {/* 4-Mode Guided Downloads */}
        <GuidedDownloads
          mode={mode}
          onModeChange={(next) => {
            setMode(next);
            setAllowLowHeadroom(false);
          }}
          presetId={presetId}
          onPresetChange={setPresetId}
          homeState={homeState}
          onHomeStateChange={setHomeState}
          catalogPacks={catalogPacks}
          selectedPacks={selectedPacks}
          onTogglePack={(fn) =>
            setSelectedPacks((prev) => {
              const next = new Set(prev);
              if (next.has(fn)) next.delete(fn);
              else next.add(fn);
              return next;
            })
          }
          onSetPacks={(fns) => setSelectedPacks(new Set(fns))}
          seededFilenames={seededFilenames}
          includeLegacyPilots={includeLegacyPilots}
          onIncludeLegacyPilotsChange={setIncludeLegacyPilots}
          hoarderConfirmed={hoarderConfirmed}
          onHoarderConfirmedChange={setHoarderConfirmed}
          sliceEstimate={sliceEstimate}
          onSliceEstimateChange={setSliceEstimate}
          apiFetch={apiFetch}
          onRefreshLive={pollLive}
        />

        {/* Persistent Pre-Flight Drive Space & Storage Cap Guard */}
        <PreflightDriveBar
          preflight={preflight}
          loading={preflightLoading}
          storageCapGb={storageCapGb}
          storageUnlimited={storageUnlimited}
          onStorageCapChange={(gb) => {
            setStorageUnlimited(false);
            setStorageCapGb(gb);
          }}
          onUnlimitedChange={setStorageUnlimited}
          allowLowHeadroom={allowLowHeadroom}
          onAllowLowHeadroomChange={setAllowLowHeadroom}
          onSwitchToSlice={() => setMode("polygon_slice")}
          onStart={mode === "polygon_slice" ? undefined : handleStartQuickstart}
          startLabel={
            mode === "data_hoarder"
              ? `Download All Canonical (${formatBytes(preflight?.total_required_bytes)})`
              : "Start Downloading & Seeding"
          }
          startDisabled={startBlockedByMode}
          busy={quickstartBusy}
          feedback={feedback}
        />

        {/* Live Telemetry KPI Strip */}
        <KpiStrip summary={summary} stats={stats} />

        {/* Lower Operations Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_316px] gap-4 items-start">
          <div className="flex flex-col gap-4 min-w-0">
            <SyncJobsCard jobs={jobs} />
            <InventoryCard
              archives={inventory.archives || []}
              verifiedCount={inventory.verified_count || 0}
              apiFetch={apiFetch}
              onShareFile={(arch) => setShareArchive(arch)}
              onRefreshLive={() => {
                pollLive();
              }}
            />
          </div>

          <aside className="flex flex-col gap-4 min-w-0">
            <BootstrapStatusCard
              bootstrap={bootstrap}
              refreshing={refreshingBs}
              onRefresh={refreshBootstrap}
            />
            <QrPairingCard
              svgMarkup={qrSvg}
              uri={qrUri}
              error={qrErr}
              onRefresh={loadQr}
            />
            <PolicyCard summary={summary} />
          </aside>
        </div>
      </main>

      <footer className="max-w-[1400px] w-full mx-auto px-5 pb-6 pt-2 flex items-center justify-between gap-3 text-[12px] text-muted-foreground flex-wrap">
        <div className="flex items-center gap-2">
          <span
            className={cn(
              "size-2 rounded-full",
              pollState === "ok"
                ? "bg-success"
                : pollState === "paused"
                  ? "bg-warning"
                  : "bg-destructive"
            )}
          />
          <span>
            {pollState === "ok"
              ? "Polling every 3s"
              : pollState === "paused"
                ? "Polling paused (sign in required)"
                : "Connection interrupted — retrying"}
          </span>
          <span>·</span>
          <span className="num">Last update: {lastUpdated}</span>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="xs"
            variant="ghost"
            onClick={() => {
              pollLive();
              loadBootstrap();
            }}
          >
            Refresh Now
          </Button>
          <span>NoSignalMesh embedded local console</span>
        </div>
      </footer>

      <ShareFileModal
        archive={shareArchive}
        endpointId={nodeId}
        apiFetch={apiFetch}
        onClose={() => setShareArchive(null)}
        onMetadataSaved={() => {
          pollLive();
        }}
      />

      <LoginModal
        open={loginOpen}
        onSuccess={async (pw, mustChange) => {
          setLoginOpen(false);
          setLastLoginPw(pw);
          setAuth((prev) => ({
            ...prev,
            authenticated: true,
            must_change_password: mustChange,
          }));
          if (mustChange) {
            setPwForced(true);
            setPwOpen(true);
          } else {
            setLastLoginPw("");
            await Promise.all([loadBootstrap(), pollLive(), loadQr()]);
          }
        }}
      />

      <PasswordModal
        open={pwOpen}
        forced={pwForced}
        prefillCurrent={lastLoginPw}
        onClose={() => setPwOpen(false)}
        onSuccess={async () => {
          setPwOpen(false);
          setPwForced(false);
          setLastLoginPw("");
          setAuth((prev) => ({ ...prev, must_change_password: false }));
          setBanner({ text: "Administrator password updated.", tone: "ok" });
          setTimeout(() => setBanner(null), 4000);
          await Promise.all([loadBootstrap(), pollLive(), loadQr()]);
        }}
      />
    </div>
  );
}
