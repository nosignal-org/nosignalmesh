import { useMemo, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  IconAlert,
  IconAnchor,
  IconCheck,
  IconCompass,
  IconCrosshair,
  IconDatabase,
  IconGlobe,
  IconMap,
  IconSearch,
  IconSort,
  IconZap,
} from "@/components/icons";
import {
  CATEGORY_LABELS,
  CATEGORY_ORDER,
  inferCategory,
  inferIsDuplicatePilot,
  inferSliceable,
  inferStateLabel,
  PRESET_DEFINITIONS,
  SLICE_AOI_PRESETS,
} from "@/lib/catalog";
import { cn, formatBytes, formatEta } from "@/lib/utils";
import type {
  CatalogPack,
  GuidedMode,
  PresetId,
  SliceEstimateResult,
  SliceInspectResult,
} from "@/types";

interface GuidedDownloadsProps {
  mode: GuidedMode;
  onModeChange: (mode: GuidedMode) => void;
  presetId: PresetId;
  onPresetChange: (id: PresetId) => void;
  homeState: string;
  onHomeStateChange: (code: string) => void;
  catalogPacks: CatalogPack[];
  selectedPacks: Set<string>;
  onTogglePack: (filename: string) => void;
  onSetPacks: (filenames: string[]) => void;
  seededFilenames: Set<string>;
  includeLegacyPilots: boolean;
  onIncludeLegacyPilotsChange: (include: boolean) => void;
  hoarderConfirmed: boolean;
  onHoarderConfirmedChange: (confirmed: boolean) => void;
  sliceEstimate: SliceEstimateResult | null;
  onSliceEstimateChange: (est: SliceEstimateResult | null) => void;
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  onRefreshLive: () => void;
}

type SortField = "name" | "size" | "state";

export function GuidedDownloads({
  mode,
  onModeChange,
  presetId,
  onPresetChange,
  homeState,
  onHomeStateChange,
  catalogPacks,
  selectedPacks,
  onTogglePack,
  onSetPacks,
  seededFilenames,
  includeLegacyPilots,
  onIncludeLegacyPilotsChange,
  hoarderConfirmed,
  onHoarderConfirmedChange,
  sliceEstimate,
  onSliceEstimateChange,
  apiFetch,
  onRefreshLive,
}: GuidedDownloadsProps) {
  const [search, setSearch] = useState("");
  const [catFilter, setCatFilter] = useState("all");
  const [sortField, setSortField] = useState<SortField>("name");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  // Custom Area Slice state
  const [sliceShape, setSliceShape] = useState<"radius" | "bbox">("radius");
  const [sliceUrl, setSliceUrl] = useState("");
  const [sliceIdxUrl, setSliceIdxUrl] = useState("");
  const [sliceLat, setSliceLat] = useState("37.7456");
  const [sliceLon, setSliceLon] = useState("-119.5936");
  const [sliceRadiusMi, setSliceRadiusMi] = useState("15");
  const [sliceBbox, setSliceBbox] = useState(["-119.86", "37.53", "-119.32", "37.96"]);
  const [sliceMaxZoom, setSliceMaxZoom] = useState("14");
  const [sliceOutputName, setSliceOutputName] = useState("nosignal_slice_custom.zim");
  const [sliceInspect, setSliceInspect] = useState<SliceInspectResult | null>(null);
  const [sliceBusy, setSliceBusy] = useState(false);
  const [sliceMsg, setSliceMsg] = useState<{ text: string; tone: "ok" | "err" | "info" } | null>(null);

  const pilotCount = useMemo(
    () => catalogPacks.filter((p) => inferIsDuplicatePilot(p)).length,
    [catalogPacks]
  );

  const canonicalPacks = useMemo(
    () => catalogPacks.filter((p) => includeLegacyPilots || !inferIsDuplicatePilot(p)),
    [catalogPacks, includeLegacyPilots]
  );

  const uhdPacks = useMemo(
    () =>
      canonicalPacks.filter((p) => {
        const c = inferCategory(p);
        return c === "terrain-uhd" || c === "marine-uhd";
      }),
    [canonicalPacks]
  );

  const availableStates = useMemo(() => {
    const s = new Set<string>();
    for (const p of canonicalPacks) {
      const code = p.state_code?.toUpperCase() || inferStateLabel(p);
      if (/^[A-Z]{2}$/.test(code)) s.add(code);
    }
    if (s.size === 0) ["CA", "FL", "NC", "CO", "UT"].forEach((c) => s.add(c));
    return Array.from(s).sort();
  }, [canonicalPacks]);

  const categoriesPresent = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const p of canonicalPacks) {
      const c = inferCategory(p);
      counts[c] = (counts[c] || 0) + 1;
    }
    return CATEGORY_ORDER.filter((c) => counts[c] > 0).map((c) => ({ key: c, count: counts[c] }));
  }, [canonicalPacks]);

  const filteredGridPacks = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = canonicalPacks.filter((p) => {
      if (catFilter !== "all" && inferCategory(p) !== catFilter) return false;
      if (!q) return true;
      const hay = [
        p.title,
        p.filename,
        p.region,
        p.state_code,
        p.region_group,
        inferCategory(p),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === "size") {
        cmp = Number(a.size_bytes || 0) - Number(b.size_bytes || 0);
      } else if (sortField === "state") {
        cmp = inferStateLabel(a).localeCompare(inferStateLabel(b));
      } else {
        cmp = String(a.title || a.filename).localeCompare(String(b.title || b.filename));
      }
      return sortDir === "asc" ? cmp : -cmp;
    });
    return list;
  }, [canonicalPacks, catFilter, search, sortField, sortDir]);

  const sliceablePacks = useMemo(
    () => canonicalPacks.filter((p) => inferSliceable(p) && p.url),
    [canonicalPacks]
  );

  const hoarderStats = useMemo(() => {
    const totalBytes = canonicalPacks.reduce((acc, p) => acc + Number(p.size_bytes || 0), 0);
    const netNew = canonicalPacks.filter((p) => !seededFilenames.has(p.filename));
    const netNewBytes = netNew.reduce((acc, p) => acc + Number(p.size_bytes || 0), 0);
    return {
      totalCount: canonicalPacks.length,
      totalBytes,
      netNewCount: netNew.length,
      netNewBytes,
    };
  }, [canonicalPacks, seededFilenames]);

  function toggleSort(field: SortField) {
    if (sortField === field) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortField(field);
      setSortDir(field === "size" ? "desc" : "asc");
    }
  }

  function buildSliceBody() {
    const source: Record<string, unknown> = {
      provider: "s3_compatible",
      presigned_url: sliceUrl.trim() || undefined,
      idx_presigned_url: sliceIdxUrl.trim() || undefined,
    };
    const body: Record<string, unknown> = {
      source,
      max_zoom: Number(sliceMaxZoom) || 14,
      output_filename: sliceOutputName.trim() || undefined,
    };
    if (sliceShape === "radius") {
      body.bullseye = [
        {
          name: "Custom AOI",
          lat: Number(sliceLat),
          lon: Number(sliceLon),
          rings: [
            {
              radius_mi: Number(sliceRadiusMi) || 15,
              min_zoom: 0,
              max_zoom: Number(sliceMaxZoom) || 14,
            },
          ],
        },
      ];
    } else {
      body.bbox = sliceBbox.map((v) => Number(v));
    }
    return body;
  }

  async function handleInspectIdx() {
    if (!sliceIdxUrl.trim()) {
      setSliceMsg({ text: "Enter a remote .zim.idx URL (or choose a sliceable pack) first.", tone: "err" });
      return;
    }
    setSliceBusy(true);
    setSliceMsg({ text: "Inspecting remote spatial index…", tone: "info" });
    try {
      const resp = await apiFetch("/api/remote/idx/inspect", {
        method: "POST",
        body: JSON.stringify(buildSliceBody()),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setSliceMsg({ text: data.error || `Inspect failed (HTTP ${resp.status}).`, tone: "err" });
        return;
      }
      setSliceInspect(data as SliceInspectResult);
      setSliceMsg({
        text: `Indexed ${Number(data.tile_count || 0).toLocaleString()} tiles (${formatBytes(data.remote_zim_size_bytes)} full archive).`,
        tone: "ok",
      });
    } catch {
      setSliceMsg({ text: "Network error inspecting remote index.", tone: "err" });
    } finally {
      setSliceBusy(false);
    }
  }

  async function handleEstimateSlice() {
    if (!sliceUrl.trim() || !sliceIdxUrl.trim()) {
      setSliceMsg({ text: "Enter both remote .zim and .zim.idx URLs to estimate slice savings.", tone: "err" });
      return;
    }
    setSliceBusy(true);
    setSliceMsg({ text: "Estimating byte ranges against remote .zim.idx…", tone: "info" });
    try {
      const resp = await apiFetch("/api/remote/slice/estimate", {
        method: "POST",
        body: JSON.stringify(buildSliceBody()),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setSliceMsg({ text: data.error || `Estimate failed (HTTP ${resp.status}).`, tone: "err" });
        return;
      }
      onSliceEstimateChange(data as SliceEstimateResult);
      setSliceMsg({
        text: `Estimate ready: ${formatBytes(data.coalesced_transfer_bytes)} slice (${Number(data.savings_vs_full_zim_pct || 0).toFixed(1)}% saved vs full pack).`,
        tone: "ok",
      });
    } catch {
      setSliceMsg({ text: "Network error estimating remote slice.", tone: "err" });
    } finally {
      setSliceBusy(false);
    }
  }

  async function handlePullSlice() {
    if (!sliceUrl.trim() || !sliceIdxUrl.trim()) {
      setSliceMsg({ text: "Enter both remote .zim and .zim.idx URLs before pulling.", tone: "err" });
      return;
    }
    setSliceBusy(true);
    setSliceMsg({ text: "Pulling coalesced byte ranges into local downloads…", tone: "info" });
    try {
      const resp = await apiFetch("/api/remote/slice/pull", {
        method: "POST",
        body: JSON.stringify(buildSliceBody()),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setSliceMsg({
          text:
            resp.status === 507
              ? data.error || "Insufficient disk space for this slice."
              : data.error || `Slice pull failed (HTTP ${resp.status}).`,
          tone: "err",
        });
        return;
      }
      setSliceMsg({
        text: `Saved ${data.output_path || sliceOutputName} (${formatBytes(data.zim_size_bytes)}, ${Number(data.tiles_pulled || 0).toLocaleString()} tiles).`,
        tone: "ok",
      });
      onRefreshLive();
    } catch {
      setSliceMsg({ text: "Network error pulling remote slice.", tone: "err" });
    } finally {
      setSliceBusy(false);
    }
  }

  return (
    <Card id="guided-downloads-card" aria-labelledby="guided-heading">
      <CardHeader>
        <CardTitle id="guided-heading">
          <IconZap className="size-4 text-primary" />
          Guided Downloads
        </CardTitle>
        <TabsList aria-label="Download mode">
          <TabsTrigger active={mode === "preset"} onClick={() => onModeChange("preset")}>
            <IconZap /> Quick Start
          </TabsTrigger>
          <TabsTrigger active={mode === "regions"} onClick={() => onModeChange("regions")}>
            <IconMap /> States &amp; Regions
          </TabsTrigger>
          <TabsTrigger
            active={mode === "polygon_slice"}
            onClick={() => onModeChange("polygon_slice")}
          >
            <IconCrosshair /> Custom Area Slice
          </TabsTrigger>
          <TabsTrigger
            active={mode === "data_hoarder"}
            onClick={() => onModeChange("data_hoarder")}
          >
            <IconDatabase /> Data Hoarder
          </TabsTrigger>
        </TabsList>
      </CardHeader>

      <CardContent>
        {/* Mode 1: Quick Start (Novice 1-Click Starter Bundles) */}
        {mode === "preset" ? (
          <div className="flex flex-col gap-3">
            <p className="m-0 text-[13px] text-prose">
              Pick a ready-made starter bundle. Pre-flight below verifies your actual drive space before anything downloads.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
              {PRESET_DEFINITIONS.map((preset) => {
                const matched = canonicalPacks.filter((p) => preset.match(p, homeState));
                const bytes = matched.reduce((acc, p) => acc + Number(p.size_bytes || 0), 0);
                const active = presetId === preset.id;
                const Icon =
                  preset.id === "world_basemap"
                    ? IconGlobe
                    : preset.id === "single_state_starter"
                      ? IconMap
                      : preset.id === "regional_outdoors"
                        ? IconCompass
                        : IconAnchor;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    data-preset-card={preset.id}
                    onClick={() => onPresetChange(preset.id)}
                    className={cn(
                      "text-left rounded-[8px] border p-3.5 flex flex-col gap-2 cursor-pointer transition-colors",
                      active
                        ? "bg-plate border-primary/70"
                        : "bg-input/60 border-border hover:bg-elevated/70 hover:border-border-strong"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={cn(
                          "size-7 rounded-[6px] border flex items-center justify-center",
                          active
                            ? "bg-primary/15 border-primary/40 text-primary"
                            : "bg-elevated border-border text-muted-foreground"
                        )}
                      >
                        <Icon className="size-4" />
                      </span>
                      <Badge variant={active ? "primary-light" : "outline"} size="sm" className="num">
                        {matched.length > 0 ? formatBytes(bytes) : preset.typicalLabel}
                      </Badge>
                    </div>
                    <div>
                      <div className="text-[13.5px] font-semibold text-foreground">
                        {preset.title}
                      </div>
                      <p className="m-0 mt-1 text-[12px] leading-snug text-muted-foreground">
                        {preset.subtitle}
                      </p>
                    </div>
                    <div className="mt-auto pt-1 text-[11.5px] text-prose num">
                      {matched.length > 0
                        ? `${matched.length} canonical pack${matched.length === 1 ? "" : "s"}`
                        : "Resolved from verified catalog"}
                    </div>
                  </button>
                );
              })}
            </div>

            {presetId === "single_state_starter" ? (
              <div className="flex items-center gap-2.5 pt-1 flex-wrap">
                <label
                  htmlFor="home-state-select"
                  className="text-[12.5px] font-medium text-muted-foreground"
                >
                  Home State:
                </label>
                <select
                  id="home-state-select"
                  value={homeState}
                  onChange={(e) => onHomeStateChange(e.target.value)}
                  className="h-8 rounded-[6px] border border-border-strong bg-input px-2.5 text-[13px] text-foreground focus:outline-none focus:border-primary"
                >
                  {availableStates.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            {uhdPacks.length > 0 ? (
              <div className="flex items-center justify-between gap-3 flex-wrap rounded-[8px] border border-border bg-input/50 px-3 py-2 text-[12px]">
                <div className="flex items-center gap-2 flex-wrap">
                  <Badge variant="primary-light" size="xs">
                    1m UHD · z16–z17
                  </Badge>
                  <span className="text-prose">
                    {uhdPacks.length} optional high-resolution 1m LiDAR / S-102 UHD add-on pack
                    {uhdPacks.length === 1 ? "" : "s"} available (excluded from starter presets by default).
                  </span>
                </div>
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    setCatFilter("terrain-uhd");
                    onModeChange("regions");
                  }}
                >
                  Browse 1m UHD Terrain
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Mode 2: States & Regions (ReUI Data Grid) */}
        {mode === "regions" ? (
          <div className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2.5 flex-wrap">
              <div className="relative flex-1 min-w-[200px] max-w-[360px]">
                <IconSearch className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="search"
                  id="regions-search-input"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search packs, states, regions…"
                  className="w-full h-8 rounded-[6px] border border-border bg-input pl-8 pr-3 text-[12.5px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex items-center gap-3 flex-wrap">
                <div className="flex items-center gap-2">
                  <Switch
                    id="hide-duplicates-switch"
                    checked={!includeLegacyPilots}
                    onCheckedChange={(hide) => onIncludeLegacyPilotsChange(!hide)}
                    label="Hide early test duplicates"
                  />
                  {pilotCount > 0 ? (
                    <Badge variant="outline" size="xs" className="num">
                      {!includeLegacyPilots ? `${pilotCount} hidden` : `${pilotCount} shown`}
                    </Badge>
                  ) : null}
                </div>
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    const next = new Set(selectedPacks);
                    for (const p of filteredGridPacks) next.add(p.filename);
                    onSetPacks(Array.from(next));
                  }}
                >
                  Select Visible
                </Button>
                <Button size="xs" variant="ghost" onClick={() => onSetPacks([])}>
                  Clear
                </Button>
              </div>
            </div>

            {/* Category filter chips */}
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                type="button"
                onClick={() => setCatFilter("all")}
                className={cn(
                  "h-6 px-2.5 rounded-full border text-[11.5px] font-medium cursor-pointer transition-colors",
                  catFilter === "all"
                    ? "bg-primary/15 border-primary/45 text-primary"
                    : "bg-input border-border text-muted-foreground hover:text-foreground"
                )}
              >
                All ({canonicalPacks.length})
              </button>
              {categoriesPresent.map(({ key, count }) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setCatFilter(key)}
                  className={cn(
                    "h-6 px-2.5 rounded-full border text-[11.5px] font-medium cursor-pointer transition-colors",
                    catFilter === key
                      ? "bg-primary/15 border-primary/45 text-primary"
                      : "bg-input border-border text-muted-foreground hover:text-foreground"
                  )}
                >
                  {CATEGORY_LABELS[key] || key} ({count})
                </button>
              ))}
            </div>

            {/* ReUI Data Grid */}
            <div className="border border-border rounded-[8px] overflow-hidden bg-input/40">
              <div className="max-h-[344px] overflow-auto">
                <table className="w-full border-collapse text-[12.5px]">
                  <thead className="sticky top-0 z-10 bg-elevated border-b border-border text-[11.5px] text-muted-foreground">
                    <tr>
                      <th className="w-9 px-3 py-2 text-left" />
                      <th className="px-3 py-2 text-left">
                        <button
                          type="button"
                          onClick={() => toggleSort("name")}
                          className="inline-flex items-center gap-1 font-semibold text-muted-foreground hover:text-foreground cursor-pointer bg-transparent border-0 p-0"
                        >
                          Pack <IconSort className="size-3" />
                        </button>
                      </th>
                      <th className="px-3 py-2 text-left">Category</th>
                      <th className="px-3 py-2 text-left">
                        <button
                          type="button"
                          onClick={() => toggleSort("state")}
                          className="inline-flex items-center gap-1 font-semibold text-muted-foreground hover:text-foreground cursor-pointer bg-transparent border-0 p-0"
                        >
                          Region / State <IconSort className="size-3" />
                        </button>
                      </th>
                      <th className="px-3 py-2 text-right">
                        <button
                          type="button"
                          onClick={() => toggleSort("size")}
                          className="inline-flex items-center gap-1 font-semibold text-muted-foreground hover:text-foreground cursor-pointer bg-transparent border-0 p-0"
                        >
                          Size <IconSort className="size-3" />
                        </button>
                      </th>
                      <th className="px-3 py-2 text-left">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredGridPacks.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-8 text-center text-muted-foreground">
                          {catalogPacks.length === 0
                            ? "No verified catalog packs loaded yet. Click Refresh Catalog to fetch."
                            : "No packs match your current filter."}
                        </td>
                      </tr>
                    ) : (
                      filteredGridPacks.map((p) => {
                        const cat = inferCategory(p);
                        const isPilot = inferIsDuplicatePilot(p);
                        const onDisk = seededFilenames.has(p.filename);
                        const checked = selectedPacks.has(p.filename);
                        const sliceable = inferSliceable(p);
                        return (
                          <tr
                            key={p.filename}
                            onClick={() => onTogglePack(p.filename)}
                            className={cn(
                              "border-b border-border/60 last:border-b-0 cursor-pointer transition-colors",
                              checked ? "bg-primary/8" : "hover:bg-elevated/55"
                            )}
                          >
                            <td className="px-3 py-2">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => onTogglePack(p.filename)}
                                onClick={(e) => e.stopPropagation()}
                                aria-label={`Select ${p.title || p.filename}`}
                                className="size-4 accent-primary cursor-pointer"
                              />
                            </td>
                            <td className="px-3 py-2 max-w-[300px]">
                              <div className="font-medium text-foreground truncate">
                                {p.title || p.filename}
                              </div>
                              <div className="text-[11px] font-mono text-muted-foreground truncate">
                                {p.filename}
                              </div>
                              {p.overlays_base_packs && p.overlays_base_packs.length > 0 ? (
                                <div className="text-[10.5px] text-muted-foreground truncate">
                                  Overlays: {p.overlays_base_packs.join(", ")}
                                </div>
                              ) : null}
                            </td>
                            <td className="px-3 py-2">
                              <Badge
                                variant={
                                  cat === "terrain-uhd" || cat === "marine-uhd"
                                    ? "primary-light"
                                    : "outline"
                                }
                                size="xs"
                              >
                                {CATEGORY_LABELS[cat] || cat}
                              </Badge>
                            </td>
                            <td className="px-3 py-2 text-prose whitespace-nowrap">
                              {inferStateLabel(p)}
                            </td>
                            <td className="px-3 py-2 text-right font-medium text-prose num whitespace-nowrap">
                              {formatBytes(p.size_bytes)}
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex items-center gap-1 flex-wrap">
                                {cat === "terrain-uhd" || cat === "marine-uhd" ? (
                                  <Badge variant="primary-light" size="xs">
                                    z16–z17 UHD
                                  </Badge>
                                ) : null}
                                {onDisk ? (
                                  <Badge variant="success-light" size="xs">
                                    <IconCheck /> Already on disk
                                  </Badge>
                                ) : null}
                                {sliceable ? (
                                  <Badge variant="info-light" size="xs">
                                    Sliceable
                                  </Badge>
                                ) : null}
                                {isPilot ? (
                                  <Badge variant="warning-light" size="xs">
                                    Pilot
                                  </Badge>
                                ) : null}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        ) : null}

        {/* Mode 3: Custom Area Slice (Polygon / Radius) */}
        {mode === "polygon_slice" ? (
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.15fr)_minmax(280px,0.85fr)] gap-4">
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-[12px] font-medium text-muted-foreground">Area Presets:</span>
                {SLICE_AOI_PRESETS.map((aoi) => (
                  <Button
                    key={aoi.label}
                    size="xs"
                    variant="outline"
                    onClick={() => {
                      setSliceLat(String(aoi.lat));
                      setSliceLon(String(aoi.lon));
                      setSliceRadiusMi(String(aoi.radiusMi));
                      setSliceBbox(aoi.bbox.map(String));
                      setSliceOutputName(
                        `nosignal_slice_${aoi.label.toLowerCase().replace(/[^a-z0-9]+/g, "_")}.zim`
                      );
                    }}
                  >
                    {aoi.label}
                  </Button>
                ))}
              </div>

              {sliceablePacks.length > 0 ? (
                <label className="flex flex-col gap-1 text-[12px] font-medium text-muted-foreground">
                  Source Pack (optional shortcut)
                  <select
                    onChange={(e) => {
                      const p = sliceablePacks.find((x) => x.filename === e.target.value);
                      if (p) {
                        setSliceUrl(p.url || "");
                        setSliceIdxUrl(p.idx_url || (p.url ? `${p.url}.idx` : ""));
                      }
                    }}
                    defaultValue=""
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] text-foreground focus:outline-none focus:border-primary"
                  >
                    <option value="">Choose a sliceable catalog pack…</option>
                    {sliceablePacks.map((p) => (
                      <option key={p.filename} value={p.filename}>
                        {p.title || p.filename} ({formatBytes(p.size_bytes)})
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <label className="flex flex-col gap-1 text-[12px] font-medium text-muted-foreground">
                  Remote .zim URL (presigned / HTTPS)
                  <input
                    type="url"
                    value={sliceUrl}
                    onChange={(e) => setSliceUrl(e.target.value)}
                    placeholder="https://…/region.zim"
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] text-foreground font-mono focus:outline-none focus:border-primary"
                  />
                </label>
                <label className="flex flex-col gap-1 text-[12px] font-medium text-muted-foreground">
                  Remote .zim.idx URL
                  <input
                    type="url"
                    value={sliceIdxUrl}
                    onChange={(e) => setSliceIdxUrl(e.target.value)}
                    placeholder="https://…/region.zim.idx"
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] text-foreground font-mono focus:outline-none focus:border-primary"
                  />
                </label>
              </div>

              <div className="flex items-center gap-2">
                <Button
                  size="xs"
                  variant={sliceShape === "radius" ? "default" : "outline"}
                  onClick={() => setSliceShape("radius")}
                >
                  PACE Radius (Center + Miles)
                </Button>
                <Button
                  size="xs"
                  variant={sliceShape === "bbox" ? "default" : "outline"}
                  onClick={() => setSliceShape("bbox")}
                >
                  Bounding Box [W, S, E, N]
                </Button>
              </div>

              {sliceShape === "radius" ? (
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    Latitude
                    <input
                      value={sliceLat}
                      onChange={(e) => setSliceLat(e.target.value)}
                      className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] font-mono num text-foreground focus:outline-none focus:border-primary"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    Longitude
                    <input
                      value={sliceLon}
                      onChange={(e) => setSliceLon(e.target.value)}
                      className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] font-mono num text-foreground focus:outline-none focus:border-primary"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    Radius (mi)
                    <input
                      value={sliceRadiusMi}
                      onChange={(e) => setSliceRadiusMi(e.target.value)}
                      className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] font-mono num text-foreground focus:outline-none focus:border-primary"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    Max Zoom
                    <input
                      value={sliceMaxZoom}
                      onChange={(e) => setSliceMaxZoom(e.target.value)}
                      className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12.5px] font-mono num text-foreground focus:outline-none focus:border-primary"
                    />
                  </label>
                </div>
              ) : (
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {["West", "South", "East", "North"].map((lbl, idx) => (
                    <label key={lbl} className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                      {lbl}
                      <input
                        value={sliceBbox[idx]}
                        onChange={(e) =>
                          setSliceBbox((prev) => prev.map((v, i) => (i === idx ? e.target.value : v)))
                        }
                        className="h-8 rounded-[6px] border border-border bg-input px-2 text-[12px] font-mono num text-foreground focus:outline-none focus:border-primary"
                      />
                    </label>
                  ))}
                  <label className="flex flex-col gap-1 text-[12px] text-muted-foreground">
                    Max Zoom
                    <input
                      value={sliceMaxZoom}
                      onChange={(e) => setSliceMaxZoom(e.target.value)}
                      className="h-8 rounded-[6px] border border-border bg-input px-2 text-[12px] font-mono num text-foreground focus:outline-none focus:border-primary"
                    />
                  </label>
                </div>
              )}

              <div className="flex items-center gap-2 flex-wrap pt-1">
                <Button size="sm" variant="outline" disabled={sliceBusy} onClick={handleInspectIdx}>
                  Inspect .zim.idx
                </Button>
                <Button size="sm" variant="secondary" disabled={sliceBusy} onClick={handleEstimateSlice}>
                  Estimate Slice Savings
                </Button>
                <Button size="sm" variant="default" disabled={sliceBusy} onClick={handlePullSlice}>
                  Pull Custom Slice
                </Button>
              </div>
              {sliceMsg ? (
                <p
                  className={cn(
                    "m-0 text-[12px]",
                    sliceMsg.tone === "ok"
                      ? "text-success"
                      : sliceMsg.tone === "err"
                        ? "text-destructive"
                        : "text-muted-foreground"
                  )}
                >
                  {sliceMsg.text}
                </p>
              ) : null}
            </div>

            <div className="rounded-[8px] border border-border bg-input/60 p-3.5 flex flex-col justify-between gap-3">
              <div>
                <div className="text-[12px] font-semibold text-muted-foreground mb-2">
                  Slice Savings Estimate
                </div>
                {sliceEstimate ? (
                  <div className="flex flex-col gap-2">
                    <div className="text-[19px] font-semibold text-foreground num tracking-[-0.02em]">
                      {formatBytes(sliceEstimate.coalesced_transfer_bytes)} slice{" "}
                      <span className="text-muted-foreground text-[13px] font-normal">
                        vs {formatBytes(sliceEstimate.remote_zim_size_bytes)} full state
                      </span>
                    </div>
                    <Badge variant="success-light" size="lg" className="num">
                      {Number(sliceEstimate.savings_vs_full_zim_pct || 0).toFixed(1)}% saved
                    </Badge>
                    <div className="pt-2 mt-1 border-t border-border grid grid-cols-2 gap-y-1.5 text-[12px]">
                      <span className="text-muted-foreground">Selected tiles</span>
                      <span className="text-right text-foreground num">
                        {Number(sliceEstimate.selected_tile_count || 0).toLocaleString()}
                      </span>
                      <span className="text-muted-foreground">HTTP Range spans</span>
                      <span className="text-right text-foreground num">
                        {sliceEstimate.span_count}
                      </span>
                      <span className="text-muted-foreground">Output file</span>
                      <span className="text-right font-mono text-[11px] text-prose truncate">
                        {sliceOutputName}
                      </span>
                    </div>
                  </div>
                ) : (
                  <p className="m-0 text-[12.5px] text-muted-foreground leading-relaxed">
                    Run <strong className="text-prose">Estimate Slice Savings</strong> to inspect how
                    many megabytes a radius or bounding box needs compared to downloading the full
                    state archive. The estimate feeds straight into your Pre-Flight Drive Space bar.
                  </p>
                )}
              </div>
              {sliceInspect ? (
                <div className="pt-2 border-t border-border text-[11.5px] text-muted-foreground num">
                  Remote archive: <strong className="text-prose">{sliceInspect.zim_filename || "—"}</strong>{" "}
                  ({Number(sliceInspect.tile_count || 0).toLocaleString()} total tiles)
                </div>
              ) : null}
            </div>
          </div>
        ) : null}

        {/* Mode 4: Data Hoarder (Download All Canonical) */}
        {mode === "data_hoarder" ? (
          <div className="flex flex-col gap-3">
            <Alert variant="warning">
              <IconAlert />
              <AlertTitle>Full canonical archive mirror</AlertTitle>
              <AlertDescription>
                <p className="m-0">
                  Queues every canonical non-duplicate pack verified in the signed catalog for
                  maximum offline resilience and P2P swarm seeding.
                </p>
              </AlertDescription>
            </Alert>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="rounded-[8px] border border-border bg-input/60 p-3.5">
                <div className="text-[12px] text-muted-foreground">Canonical Packs</div>
                <div className="text-[20px] font-semibold num text-foreground mt-0.5">
                  {hoarderStats.totalCount}
                </div>
                <div className="text-[11.5px] text-muted-foreground num">
                  {hoarderStats.netNewCount} net-new to download
                </div>
              </div>
              <div className="rounded-[8px] border border-border bg-input/60 p-3.5">
                <div className="text-[12px] text-muted-foreground">Total Archive Footprint</div>
                <div className="text-[20px] font-semibold num text-foreground mt-0.5">
                  {formatBytes(hoarderStats.totalBytes)}
                </div>
                <div className="text-[11.5px] text-muted-foreground num">
                  Net-new: {formatBytes(hoarderStats.netNewBytes)}
                </div>
              </div>
              <div className="rounded-[8px] border border-border bg-input/60 p-3.5">
                <div className="text-[12px] text-muted-foreground">Est. Transfer Time</div>
                <div className="text-[20px] font-semibold num text-foreground mt-0.5">
                  {formatEta(hoarderStats.netNewBytes, 100)}
                </div>
                <div className="text-[11.5px] text-muted-foreground num">
                  @100 Mbps ({formatEta(hoarderStats.netNewBytes, 500)} @500 Mbps)
                </div>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
              <Switch
                id="hoarder-include-pilots"
                checked={includeLegacyPilots}
                onCheckedChange={onIncludeLegacyPilotsChange}
                label={`Include ${pilotCount} legacy early-test / pilot duplicates`}
              />
              <label className="inline-flex items-center gap-2 text-[12.5px] font-medium text-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  id="hoarder-confirm-checkbox"
                  checked={hoarderConfirmed}
                  onChange={(e) => onHoarderConfirmedChange(e.target.checked)}
                  className="size-4 accent-primary cursor-pointer"
                />
                I understand this downloads {formatBytes(hoarderStats.netNewBytes)} of net-new data
              </label>
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
