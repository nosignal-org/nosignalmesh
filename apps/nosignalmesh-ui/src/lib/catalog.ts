import type { CatalogPack, PresetId } from "@/types";

export const CATEGORY_ORDER = [
  "basemap",
  "terrain",
  "terrain-uhd",
  "imagery",
  "marine",
  "marine-uhd",
  "trails",
  "streets",
  "routing",
  "addresses",
  "pois",
  "boundaries",
  "landcover",
  "knowledge",
  "apps",
] as const;

export const CATEGORY_LABELS: Record<string, string> = {
  basemap: "Basemap",
  terrain: "Terrain",
  "terrain-uhd": "1m UHD Terrain",
  imagery: "Imagery",
  marine: "Marine",
  "marine-uhd": "Marine S-102 UHD",
  trails: "Trails",
  streets: "Streets",
  routing: "Road Routing",
  addresses: "Street Addresses",
  pois: "Points of Interest",
  boundaries: "Public Lands",
  landcover: "Landcover & RF",
  knowledge: "Knowledge",
  apps: "Apps & Viewer",
};

const PILOT_HINTS = ["yosemite", "zion", "bryce", "pisgah", "pilot", "sample", "smoke", "test_"];

export function isUhdPackFilename(filename: string): boolean {
  const fn = filename.toLowerCase();
  return (
    fn.includes("_uhd_") ||
    fn.includes("-uhd-") ||
    fn.includes("terrain_uhd") ||
    fn.includes("s102_uhd") ||
    fn.includes("marine_uhd")
  );
}

export function isCoreViewerPack(pack: CatalogPack): boolean {
  const fn = pack.filename.toLowerCase();
  return fn === "openmapzim_viewer.zim" || fn.startsWith("nosignal_viewer");
}

export function inferCategory(pack: CatalogPack): string {
  const lt = String(pack.layer_type || "").trim().toLowerCase();
  const lk = String(pack.layer_kind || "").trim().toLowerCase();
  const raw = String(pack.category || pack.project || "").trim().toLowerCase();
  const fn = pack.filename.toLowerCase();

  if (
    lt === "terrain-uhd" ||
    lt === "terrain_uhd" ||
    lk === "terrain-uhd" ||
    lk === "terrain_uhd" ||
    raw === "terrain-uhd" ||
    raw === "terrain_uhd" ||
    fn.includes("terrain_uhd") ||
    fn.includes("terrain-uhd")
  ) {
    return "terrain-uhd";
  }
  if (
    lt === "marine-uhd" ||
    lt === "marine-s102-uhd" ||
    lk === "marine-uhd" ||
    lk === "marine-s102-uhd" ||
    raw === "marine-uhd" ||
    raw === "marine_uhd" ||
    raw === "marine-s102-uhd" ||
    fn.includes("s102_uhd") ||
    fn.includes("s102-uhd") ||
    fn.includes("marine_uhd") ||
    fn.includes("marine_bathy_uhd")
  ) {
    return "marine-uhd";
  }

  // Routing & Addresses MUST be matched before generic "route"/"trail" or default "terrain" fallback.
  if (
    lk === "routing" ||
    lt === "routing" ||
    raw === "routing" ||
    raw.includes("routing") ||
    fn.startsWith("nosignal_routing") ||
    fn.startsWith("routing_") ||
    fn.includes("_routing_")
  ) {
    return "routing";
  }
  if (
    lk === "addresses" ||
    lt === "addresses" ||
    raw === "addresses" ||
    raw.includes("address") ||
    fn.startsWith("nosignal_addresses") ||
    fn.startsWith("addresses_") ||
    fn.startsWith("overture_addresses") ||
    fn.includes("_addresses_")
  ) {
    return "addresses";
  }
  if (
    lk === "streets" ||
    lk === "streetzim" ||
    lt === "streets" ||
    lt === "streetzim" ||
    raw === "streets" ||
    raw === "streetzim" ||
    raw.includes("street") ||
    raw.includes("osm") ||
    raw.includes("road") ||
    fn.startsWith("nosignal_streets") ||
    fn.includes("_streets_") ||
    fn.includes("street") ||
    fn.includes("osm-")
  ) {
    return "streets";
  }
  if (lk === "pois" || lt === "pois" || raw === "pois" || fn.startsWith("nosignal_pois") || fn.startsWith("pois_")) {
    return "pois";
  }
  if (
    lk === "boundaries" ||
    lt === "boundaries" ||
    raw === "boundaries" ||
    raw.includes("public_land") ||
    fn.startsWith("nosignal_lands") ||
    fn.includes("public_lands")
  ) {
    return "boundaries";
  }
  if (
    lk === "landcover" ||
    lt === "landcover" ||
    raw === "landcover" ||
    raw === "rf_clutter" ||
    fn.includes("landcover") ||
    fn.startsWith("rf_clutter_")
  ) {
    return "landcover";
  }

  if (raw.includes("basemap") || raw.includes("world_base")) return "basemap";
  if (raw.includes("terrain") || raw.includes("dem") || raw.includes("lidar")) return "terrain";
  if (raw.includes("imagery") || raw.includes("naip") || raw.includes("sat")) return "imagery";
  if (raw.includes("marine") || raw.includes("bathy") || raw.includes("s102")) return "marine";
  if (raw.includes("trail") || raw.includes("route")) return "trails";
  if (raw.includes("knowledge") || raw.includes("wiki") || raw.includes("nomad") || raw.includes("ham")) {
    return "knowledge";
  }
  if (raw.includes("app") || raw.includes("viewer") || raw === "ui") return "apps";

  if (fn.includes("world_base") || fn.includes("basemap")) return "basemap";
  if (fn.includes("marine")) return "marine";
  if (fn.includes("imagery")) return "imagery";
  if (fn.includes("trail")) return "trails";
  if (fn.includes("wikipedia") || fn.includes("zimgit") || fn.includes("ham")) return "knowledge";
  if (fn.includes("viewer") || fn.includes("_ui_")) return "apps";
  return "terrain";
}

export function inferIsDuplicatePilot(pack: CatalogPack): boolean {
  if (pack.superseded_by) return true;
  const cat = inferCategory(pack);
  // 1m UHD overlays (e.g. nosignal_terrain_uhd_ca_yosemite.zim, ut_zion_bryce, smokies_pisgah)
  // are canonical opt-in high-resolution add-ons — NEVER hide them as legacy test pilots.
  if (cat === "terrain-uhd" || cat === "marine-uhd" || isUhdPackFilename(pack.filename)) {
    return false;
  }
  if (typeof pack.is_duplicate_pilot === "boolean") return pack.is_duplicate_pilot;
  const fn = pack.filename.toLowerCase();
  const sz = Number(pack.size_bytes || 0);
  if (PILOT_HINTS.some((h) => fn.includes(h)) && sz > 0 && sz < 1_500_000_000) return true;
  return false;
}

export function inferSliceable(pack: CatalogPack): boolean {
  if (typeof pack.sliceable === "boolean") return pack.sliceable;
  const cat = inferCategory(pack);
  if (
    cat === "routing" ||
    cat === "addresses" ||
    cat === "trails" ||
    cat === "pois" ||
    cat === "boundaries" ||
    cat === "landcover" ||
    cat === "knowledge" ||
    cat === "apps"
  ) {
    return false;
  }
  return (
    cat === "terrain" ||
    cat === "terrain-uhd" ||
    cat === "imagery" ||
    cat === "streets" ||
    cat === "marine" ||
    cat === "marine-uhd"
  );
}

export function inferStateLabel(pack: CatalogPack): string {
  if (pack.state_code) return pack.state_code.toUpperCase();
  const fn = pack.filename.toLowerCase();
  const mUs = fn.match(/_us_([a-z]{2})(?:_|$)/);
  if (mUs) return mUs[1].toUpperCase();
  const mUhd = fn.match(/_uhd_([a-z]{2})(?:_|$)/);
  if (mUhd) return mUhd[1].toUpperCase();
  if (pack.region_group) return pack.region_group;
  const cat = inferCategory(pack);
  if (cat === "basemap") return "Global";
  if (cat === "apps") return "Core";
  return pack.region || "General";
}

export interface PresetDefinition {
  id: PresetId;
  title: string;
  subtitle: string;
  typicalLabel: string;
  match: (pack: CatalogPack, homeState: string) => boolean;
}

export const PRESET_DEFINITIONS: PresetDefinition[] = [
  {
    id: "world_basemap",
    title: "World Basemap Only",
    subtitle: "Global offline basemap + browser map viewer core for instant orientation anywhere on Earth.",
    typicalLabel: "~14 MB",
    match: (p) => inferCategory(p) === "basemap" || isCoreViewerPack(p),
  },
  {
    id: "single_state_starter",
    title: "Single Home State",
    subtitle: "World basemap, browser viewer core, and terrain/trails for your selected state.",
    typicalLabel: "2–12 GB",
    match: (p, stateCode) => {
      const cat = inferCategory(p);
      if (cat === "basemap" || isCoreViewerPack(p)) return true;
      const st = inferStateLabel(p);
      return st === stateCode.toUpperCase() && (cat === "terrain" || cat === "trails");
    },
  },
  {
    id: "regional_outdoors",
    title: "Regional Outdoors",
    subtitle: "Basemap, viewer core, terrain, and trails ready for multi-day backcountry trips (1m UHD opt-in).",
    typicalLabel: "8–35 GB",
    match: (p) => {
      const cat = inferCategory(p);
      if (cat === "basemap" || isCoreViewerPack(p) || cat === "trails") return true;
      return cat === "terrain" && !inferIsDuplicatePilot(p);
    },
  },
  {
    id: "coastal_mariner",
    title: "Coastal Mariner",
    subtitle: "Offline world basemap, viewer core, and marine charts/bathymetry (S-102 UHD opt-in).",
    typicalLabel: "5–25 GB",
    match: (p) => {
      const cat = inferCategory(p);
      return cat === "basemap" || isCoreViewerPack(p) || cat === "marine";
    },
  },
];

export const SLICE_AOI_PRESETS = [
  {
    label: "Yosemite Valley",
    lat: 37.7456,
    lon: -119.5936,
    radiusMi: 15,
    bbox: [-119.86, 37.53, -119.32, 37.96] as [number, number, number, number],
  },
  {
    label: "Florida Keys Reefs",
    lat: 24.6669,
    lon: -81.1489,
    radiusMi: 25,
    bbox: [-81.9, 24.4, -80.25, 25.25] as [number, number, number, number],
  },
  {
    label: "Pisgah / Asheville",
    lat: 35.335,
    lon: -82.775,
    radiusMi: 20,
    bbox: [-83.12, 35.04, -82.42, 35.63] as [number, number, number, number],
  },
];

export function estimateSidecarBytes(sizeBytes: number, pack?: CatalogPack): number {
  if (pack?.sidecar_bytes != null && Number.isFinite(pack.sidecar_bytes)) {
    return pack.sidecar_bytes;
  }
  return Math.min(Math.max(Math.floor(sizeBytes / 100), 65_536), 67_108_864);
}
