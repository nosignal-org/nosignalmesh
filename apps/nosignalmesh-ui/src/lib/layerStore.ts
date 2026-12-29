import type {
  CatalogPack,
  DrawerPresetId,
  StoreAreaMode,
  StoreEmbedMode,
  StoreIntent,
} from "../types.ts";
import { inferCategory, inferIsDuplicatePilot, inferStateLabel } from "./catalog.ts";

export type BBox = [number, number, number, number]; // [west, south, east, north]

export type StoreLayerGroupId = "terrain_3d" | "navigation" | "backcountry_tactical";

export type StoreLayerId =
  | "terrain_base"
  | "terrain_uhd"
  | "streets"
  | "routing"
  | "addresses"
  | "trails"
  | "imagery"
  | "pois"
  | "boundaries"
  | "landcover"
  | "marine"
  | "ham"
  | "apps";

export interface StoreLayerDef {
  id: StoreLayerId;
  group: StoreLayerGroupId;
  name: string;
  badge: string;
  badgeTone: "required3d" | "uhd3d" | "optional";
  description: string;
  detailNote: string;
}

export interface UsStateMeta {
  code: string;
  name: string;
  center: [number, number]; // [lon, lat]
  bbox: BBox;
}

export interface QuickPlacePreset {
  id: string;
  label: string;
  state: string;
  lon: number;
  lat: number;
  radiusMi: number;
}

export const US_STATES: readonly UsStateMeta[] = [
  { code: "AL", name: "Alabama", center: [-86.8, 32.8], bbox: [-88.47, 30.22, -84.89, 35.01] },
  { code: "AK", name: "Alaska", center: [-152.4, 64.2], bbox: [-179.15, 51.21, -129.98, 71.39] },
  { code: "AZ", name: "Arizona", center: [-111.7, 34.3], bbox: [-114.82, 31.33, -109.04, 37.0] },
  { code: "AR", name: "Arkansas", center: [-92.4, 34.9], bbox: [-94.62, 33.0, -89.64, 36.5] },
  { code: "CA", name: "California", center: [-119.5, 37.2], bbox: [-124.41, 32.53, -114.13, 42.01] },
  { code: "CO", name: "Colorado", center: [-105.5, 39.0], bbox: [-109.06, 36.99, -102.04, 41.0] },
  { code: "CT", name: "Connecticut", center: [-72.7, 41.6], bbox: [-73.73, 40.98, -71.79, 42.05] },
  { code: "DE", name: "Delaware", center: [-75.5, 39.0], bbox: [-75.79, 38.45, -75.05, 39.84] },
  { code: "DC", name: "District of Columbia", center: [-77.03, 38.9], bbox: [-77.12, 38.79, -76.91, 38.99] },
  { code: "FL", name: "Florida", center: [-81.7, 28.1], bbox: [-87.63, 24.52, -80.03, 31.0] },
  { code: "GA", name: "Georgia", center: [-83.4, 32.7], bbox: [-85.61, 30.36, -80.84, 35.0] },
  { code: "HI", name: "Hawaii", center: [-156.3, 20.6], bbox: [-160.25, 18.91, -154.81, 22.24] },
  { code: "ID", name: "Idaho", center: [-114.5, 44.4], bbox: [-117.24, 41.99, -111.04, 49.0] },
  { code: "IL", name: "Illinois", center: [-89.2, 40.0], bbox: [-91.51, 36.97, -87.49, 42.51] },
  { code: "IN", name: "Indiana", center: [-86.3, 39.9], bbox: [-88.1, 37.77, -84.78, 41.76] },
  { code: "IA", name: "Iowa", center: [-93.5, 42.0], bbox: [-96.64, 40.38, -90.14, 43.5] },
  { code: "KS", name: "Kansas", center: [-98.4, 38.5], bbox: [-102.05, 36.99, -94.59, 40.0] },
  { code: "KY", name: "Kentucky", center: [-85.3, 37.5], bbox: [-89.57, 36.5, -81.96, 39.15] },
  { code: "LA", name: "Louisiana", center: [-91.9, 31.1], bbox: [-94.04, 28.93, -88.82, 33.02] },
  { code: "ME", name: "Maine", center: [-69.2, 45.3], bbox: [-71.08, 43.06, -66.95, 47.46] },
  { code: "MD", name: "Maryland", center: [-76.8, 39.0], bbox: [-79.49, 37.91, -75.05, 39.72] },
  { code: "MA", name: "Massachusetts", center: [-71.8, 42.3], bbox: [-73.51, 41.24, -69.93, 42.89] },
  { code: "MI", name: "Michigan", center: [-84.8, 44.3], bbox: [-90.42, 41.7, -82.41, 48.26] },
  { code: "MN", name: "Minnesota", center: [-94.3, 46.3], bbox: [-97.24, 43.5, -89.49, 49.38] },
  { code: "MS", name: "Mississippi", center: [-89.7, 32.7], bbox: [-91.66, 30.17, -88.1, 35.0] },
  { code: "MO", name: "Missouri", center: [-92.5, 38.4], bbox: [-95.77, 35.99, -89.1, 40.61] },
  { code: "MT", name: "Montana", center: [-109.6, 46.9], bbox: [-116.05, 44.36, -104.04, 49.0] },
  { code: "NE", name: "Nebraska", center: [-99.8, 41.5], bbox: [-104.05, 40.0, -95.31, 43.0] },
  { code: "NV", name: "Nevada", center: [-116.8, 39.3], bbox: [-120.01, 35.0, -114.04, 42.0] },
  { code: "NH", name: "New Hampshire", center: [-71.6, 43.7], bbox: [-72.56, 42.7, -70.61, 45.31] },
  { code: "NJ", name: "New Jersey", center: [-74.6, 40.1], bbox: [-75.56, 38.93, -73.89, 41.36] },
  { code: "NM", name: "New Mexico", center: [-106.1, 34.4], bbox: [-109.05, 31.33, -103.0, 37.0] },
  { code: "NY", name: "New York", center: [-75.5, 42.9], bbox: [-79.76, 40.5, -71.86, 45.02] },
  { code: "NC", name: "North Carolina", center: [-79.4, 35.5], bbox: [-84.32, 33.84, -75.46, 36.59] },
  { code: "ND", name: "North Dakota", center: [-100.4, 47.4], bbox: [-104.05, 45.94, -96.55, 49.0] },
  { code: "OH", name: "Ohio", center: [-82.8, 40.4], bbox: [-84.82, 38.4, -80.52, 42.33] },
  { code: "OK", name: "Oklahoma", center: [-97.5, 35.5], bbox: [-103.0, 33.62, -94.43, 37.0] },
  { code: "OR", name: "Oregon", center: [-120.6, 43.9], bbox: [-124.57, 41.99, -116.46, 46.29] },
  { code: "PA", name: "Pennsylvania", center: [-77.8, 40.9], bbox: [-80.52, 39.72, -74.69, 42.27] },
  { code: "RI", name: "Rhode Island", center: [-71.5, 41.7], bbox: [-71.86, 41.15, -71.12, 42.02] },
  { code: "SC", name: "South Carolina", center: [-80.9, 33.9], bbox: [-83.35, 32.03, -78.54, 35.22] },
  { code: "SD", name: "South Dakota", center: [-100.2, 44.4], bbox: [-104.06, 42.48, -96.44, 45.95] },
  { code: "TN", name: "Tennessee", center: [-86.3, 35.8], bbox: [-90.31, 34.98, -81.65, 36.68] },
  { code: "TX", name: "Texas", center: [-99.3, 31.5], bbox: [-106.65, 25.84, -93.51, 36.5] },
  { code: "UT", name: "Utah", center: [-111.7, 39.3], bbox: [-114.05, 37.0, -109.04, 42.0] },
  { code: "VT", name: "Vermont", center: [-72.7, 44.0], bbox: [-73.44, 42.73, -71.46, 45.02] },
  { code: "VA", name: "Virginia", center: [-78.8, 37.5], bbox: [-83.68, 36.54, -75.24, 39.47] },
  { code: "WA", name: "Washington", center: [-120.5, 47.4], bbox: [-124.76, 45.54, -116.92, 49.0] },
  { code: "WV", name: "West Virginia", center: [-80.6, 38.6], bbox: [-82.64, 37.2, -77.72, 40.64] },
  { code: "WI", name: "Wisconsin", center: [-89.8, 44.6], bbox: [-92.89, 42.49, -86.25, 47.08] },
  { code: "WY", name: "Wyoming", center: [-107.5, 43.0], bbox: [-111.06, 40.99, -104.05, 45.01] },
];

export const US_STATE_BY_CODE: Record<string, UsStateMeta> = Object.fromEntries(
  US_STATES.map((s) => [s.code, s])
);

export const QUICK_PLACES: readonly QuickPlacePreset[] = [
  { id: "yosemite", label: "Yosemite", state: "CA", lon: -119.59, lat: 37.75, radiusMi: 12 },
  { id: "zion", label: "Zion / SLC", state: "UT", lon: -112.95, lat: 37.25, radiusMi: 12 },
  { id: "denver", label: "Rockies", state: "CO", lon: -105.68, lat: 39.64, radiusMi: 15 },
  { id: "pisgah", label: "Pisgah", state: "NC", lon: -82.78, lat: 35.34, radiusMi: 12 },
  { id: "cascades", label: "Cascades", state: "WA", lon: -121.4, lat: 47.45, radiusMi: 15 },
  { id: "keys", label: "Florida / Keys", state: "FL", lon: -81.15, lat: 25.4, radiusMi: 25 },
];

export const DRAWER_QUICK_PLACES: readonly QuickPlacePreset[] = QUICK_PLACES.slice(0, 5);

export const DEFAULT_INNER_RADIUS_MI = 12;
export const DEFAULT_OUTER_RADIUS_MI = 40;
export const MIN_INNER_RADIUS_MI = 5;
export const MAX_INNER_RADIUS_MI = 30;
export const MIN_OUTER_RADIUS_MI = 20;
export const MAX_OUTER_RADIUS_MI = 100;

export const HERO_3D_INNER_BASE_LAYERS: readonly StoreLayerId[] = [
  "terrain_base",
  "imagery",
  "streets",
  "trails",
  "pois",
];
export const HERO_3D_OUTER_LAYERS: readonly StoreLayerId[] = [
  "terrain_base",
  "streets",
  "routing",
  "addresses",
];
export const LIGHTWEIGHT_TOPO_LAYERS: readonly StoreLayerId[] = [
  "terrain_base",
  "streets",
  "trails",
  "pois",
];

export const STORE_LAYER_GROUPS: readonly {
  id: StoreLayerGroupId;
  title: string;
  subtitle: string;
  highlighted?: boolean;
}[] = [
  {
    id: "terrain_3d",
    title: "3D Terrain & Elevation",
    subtitle: "Required for 3D Topo, 3D View (62°), hillshade, slope, solar shadows & RF line-of-sight.",
    highlighted: true,
  },
  {
    id: "navigation",
    title: "Navigation & Streets",
    subtitle: "Offline street maps, Drive/Walk/Bike turn-by-turn routing, and rooftop address lookup.",
  },
  {
    id: "backcountry_tactical",
    title: "Backcountry, Marine & Tactical",
    subtitle: "Trails, satellite imagery, backcountry POIs, public lands, marine charts, HAM RF & UI packs.",
  },
];

export const STORE_LAYERS: readonly StoreLayerDef[] = [
  {
    id: "terrain_base",
    group: "terrain_3d",
    name: "30m Terrain Baseline",
    badge: "Required for 3D",
    badgeTone: "required3d",
    description: "Enables 3D Topo & 3D View (62°), live hillshade, slope shading, solar shadows & viewshed.",
    detailNote: "Lossless 0.1m Terrain-RGB elevation tiles (30m/10m + regional 1m corridors).",
  },
  {
    id: "terrain_uhd",
    group: "terrain_3d",
    name: "1m LiDAR UHD (z16–z17)",
    badge: "Optional · Ultra-HD 3D",
    badgeTone: "uhd3d",
    description: "Ultra-high-resolution bare-earth USGS 3DEP 1m LiDAR for alpine cliffs, canyons & climbing approaches.",
    detailNote: "Optional z16–z17 overlay where 1m LiDAR packs cover your chosen area.",
  },
  {
    id: "streets",
    group: "navigation",
    name: "OSM Streets & Water",
    badge: "Optional",
    badgeTone: "optional",
    description: "Vector roads, highways, 3D buildings, rivers, and place labels across all 51 US states.",
    detailNote: "Compact state-level vector tiles with crisp overzoom to z19.",
  },
  {
    id: "routing",
    group: "navigation",
    name: "Turn-by-Turn Routing",
    badge: "Optional",
    badgeTone: "optional",
    description: "Offline Drive, Walk & Bike routing graphs (auto-includes CONUS us_highways backbone).",
    detailNote: "Powers Drive Nav turn-by-turn routes with zero internet.",
  },
  {
    id: "addresses",
    group: "navigation",
    name: "Street Addresses",
    badge: "Optional",
    badgeTone: "optional",
    description: "Offline Overture rooftop address search across US states without cell service.",
    detailNote: "Enables instant house-number search in Map Viewer & Drive Nav.",
  },
  {
    id: "trails",
    group: "backcountry_tactical",
    name: "Trails & Fire Roads",
    badge: "Optional",
    badgeTone: "optional",
    description: "USFS, NPS, BLM, and OSM backcountry trails, trailheads, and forest roads.",
    detailNote: "Pairs cleanly with 30m Terrain Baseline and 1m LiDAR.",
  },
  {
    id: "imagery",
    group: "backcountry_tactical",
    name: "Satellite Imagery",
    badge: "Optional",
    badgeTone: "optional",
    description: "Cloud-free Sentinel-2 & USGS NAIP aerial imagery draped directly over 3D terrain.",
    detailNote: "Sliceable via .zim.idx for compact trip areas.",
  },
  {
    id: "pois",
    group: "backcountry_tactical",
    name: "Backcountry POIs",
    badge: "Optional",
    badgeTone: "optional",
    description: "Peaks, campgrounds, water sources, trailheads, clinics, and emergency landing zones.",
    detailNote: "Searchable offline SQLite/FTS5 points of interest.",
  },
  {
    id: "boundaries",
    group: "backcountry_tactical",
    name: "Public Lands & Parcels",
    badge: "Optional",
    badgeTone: "optional",
    description: "BLM, USFS, NPS, wilderness, and state public land ownership boundaries.",
    detailNote: "Color-coded land agency overlay with offline tooltips.",
  },
  {
    id: "landcover",
    group: "backcountry_tactical",
    name: "Land Cover / RF Clutter",
    badge: "Optional",
    badgeTone: "optional",
    description: "Vegetation canopy, forest density, and ITU-R RF clutter attenuation grids.",
    detailNote: "Used for overland camp scouting and RF propagation modeling.",
  },
  {
    id: "marine",
    group: "backcountry_tactical",
    name: "Marine Charts & Bathymetry",
    badge: "Optional",
    badgeTone: "optional",
    description: "NOAA ENC vector nautical charts, depth contours, and S-102 UHD bathymetry.",
    detailNote: "Coastal and inland waterway navigation layers.",
  },
  {
    id: "ham",
    group: "backcountry_tactical",
    name: "HAM / RF Packs",
    badge: "Optional",
    badgeTone: "optional",
    description: "SOTA/POTA stations, Winlink gateways, repeaters, and North America FCC/ISED callsigns.",
    detailNote: "Auto-includes bounds-less ham_callsigns_na.zim when present in catalog.",
  },
  {
    id: "apps",
    group: "backcountry_tactical",
    name: "UI Packs",
    badge: "Optional",
    badgeTone: "optional",
    description: "Swappable offline map interfaces (Core Viewer, Drive Nav, HAM RF, Topo & community UIs).",
    detailNote: "Lightweight (< 500 KB) offline browser interfaces.",
  },
];

const CONUS_BBOX: BBox = [-125.0, 24.0, -66.5, 49.5];

export function clampBbox(raw: BBox): BBox {
  const w = Math.max(-180, Math.min(180, Math.min(raw[0], raw[2])));
  const e = Math.max(-180, Math.min(180, Math.max(raw[0], raw[2])));
  const s = Math.max(-85, Math.min(85, Math.min(raw[1], raw[3])));
  const n = Math.max(-85, Math.min(85, Math.max(raw[1], raw[3])));
  return [Number(w.toFixed(4)), Number(s.toFixed(4)), Number(e.toFixed(4)), Number(n.toFixed(4))];
}

export function paceRadiusToBbox(lat: number, lon: number, radiusMi: number): BBox {
  const safeRadius = Math.max(5, Math.min(250, Number(radiusMi) || 25));
  const dLat = safeRadius / 69.0;
  const cosLat = Math.max(0.15, Math.cos((lat * Math.PI) / 180));
  const dLon = safeRadius / (69.0 * cosLat);
  return clampBbox([lon - dLon, lat - dLat, lon + dLon, lat + dLat]);
}

export function bboxesIntersect(a: BBox, b: BBox): boolean {
  return a[0] <= b[2] && a[2] >= b[0] && a[1] <= b[3] && a[3] >= b[1];
}

export function bboxAreaKm2(b: BBox): number {
  const latMid = ((b[1] + b[3]) / 2) * (Math.PI / 180);
  const kmLat = Math.abs(b[3] - b[1]) * 111.32;
  const kmLon = Math.abs(b[2] - b[0]) * 111.32 * Math.max(0.1, Math.cos(latMid));
  return Math.max(1, kmLat * kmLon);
}

export function bboxIntersectionAreaKm2(a: BBox, b: BBox): number {
  if (!bboxesIntersect(a, b)) return 0;
  const inter: BBox = [
    Math.max(a[0], b[0]),
    Math.max(a[1], b[1]),
    Math.min(a[2], b[2]),
    Math.min(a[3], b[3]),
  ];
  return bboxAreaKm2(inter);
}

export function extractPackBbox(pack: CatalogPack): BBox | null {
  const candidate = Array.isArray(pack.bbox) && pack.bbox.length === 4
    ? pack.bbox
    : Array.isArray(pack.bounds) && pack.bounds.length === 4
      ? pack.bounds
      : null;
  if (candidate && candidate.every((n) => typeof n === "number" && Number.isFinite(n))) {
    return clampBbox([candidate[0], candidate[1], candidate[2], candidate[3]]);
  }
  const st = (pack.state_code || inferStateLabel(pack)).toUpperCase();
  if (US_STATE_BY_CODE[st]) {
    return US_STATE_BY_CODE[st].bbox;
  }
  return null;
}

export function statesIntersectingBbox(bbox: BBox): string[] {
  return US_STATES.filter((s) => bboxesIntersect(bbox, s.bbox)).map((s) => s.code);
}

export function unionStateBboxes(codes: string[]): BBox {
  const metas = codes.map((c) => US_STATE_BY_CODE[c.toUpperCase()]).filter(Boolean);
  if (metas.length === 0) return [-121.0, 36.5, -118.0, 39.0];
  let w = Infinity;
  let s = Infinity;
  let e = -Infinity;
  let n = -Infinity;
  for (const m of metas) {
    w = Math.min(w, m.bbox[0]);
    s = Math.min(s, m.bbox[1]);
    e = Math.max(e, m.bbox[2]);
    n = Math.max(n, m.bbox[3]);
  }
  return clampBbox([w, s, e, n]);
}

export function isConusHighwayRoutingPack(pack: CatalogPack): boolean {
  const fn = pack.filename.toLowerCase();
  return inferCategory(pack) === "routing" && (fn.includes("us_highways") || fn.includes("conus"));
}

export function isHamPack(pack: CatalogPack): boolean {
  const fn = pack.filename.toLowerCase();
  const raw = String(pack.category || pack.project || pack.layer_kind || "").toLowerCase();
  return (
    raw === "ham" ||
    raw.includes("hamzim") ||
    fn.startsWith("ham_") ||
    fn.includes("_ham_") ||
    fn.startsWith("rf_cell_deadzones") ||
    fn.includes("ham_callsigns")
  );
}

export function isGlobalHamHelperPack(pack: CatalogPack): boolean {
  const fn = pack.filename.toLowerCase();
  return isHamPack(pack) && (fn.includes("callsigns_na") || fn.includes("ham_static") || extractPackBbox(pack) === null);
}

export function classifyPackToStoreLayer(pack: CatalogPack): StoreLayerId | null {
  if (isHamPack(pack)) return "ham";
  const cat = inferCategory(pack);
  switch (cat) {
    case "terrain":
      return "terrain_base";
    case "terrain-uhd":
      return "terrain_uhd";
    case "streets":
      return "streets";
    case "routing":
      return "routing";
    case "addresses":
      return "addresses";
    case "trails":
      return "trails";
    case "imagery":
      return "imagery";
    case "pois":
      return "pois";
    case "boundaries":
      return "boundaries";
    case "landcover":
      return "landcover";
    case "marine":
    case "marine-uhd":
      return "marine";
    case "apps":
      return "apps";
    default:
      return null;
  }
}

export interface AreaSelection {
  mode: StoreAreaMode;
  centerLon: number;
  centerLat: number;
  radiusMi: number;
  polygonBbox: BBox;
  selectedStates: string[];
  explicitBbox?: BBox | null;
}

export interface StoreIntentPayload {
  intent: StoreIntent;
  step: 1 | 2;
  embed?: StoreEmbedMode;
  preset?: DrawerPresetId;
  areaMode?: StoreAreaMode;
  bbox?: BBox | null;
  innerBbox?: BBox | null;
  outerBbox?: BBox | null;
  center?: [number, number] | null; // [lon, lat]
  radiusMiles?: number | null;
  innerRadiusMiles?: number | null;
  outerRadiusMiles?: number | null;
  outerEnabled?: boolean | null;
  zoom?: number | null;
  polygon?: Array<[number, number]> | null;
}

export interface AreaUpdatedPayload {
  areaMode?: StoreAreaMode;
  center?: [number, number] | null;
  innerRadiusMiles?: number | null;
  outerRadiusMiles?: number | null;
  outerEnabled?: boolean | null;
  innerBbox?: BBox | null;
  outerBbox?: BBox | null;
  bbox?: BBox | null;
  polygon?: Array<[number, number]> | null;
  areaKm2?: number | null;
}

export interface ParsedStoreLaunchState extends StoreIntentPayload {
  view: "console" | "store";
  embed: StoreEmbedMode;
}

export function clampInnerRadiusMi(val: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return DEFAULT_INNER_RADIUS_MI;
  return Math.max(MIN_INNER_RADIUS_MI, Math.min(MAX_INNER_RADIUS_MI, Math.round(n)));
}

export function clampOuterRadiusMi(val: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return DEFAULT_OUTER_RADIUS_MI;
  return Math.max(MIN_OUTER_RADIUS_MI, Math.min(MAX_OUTER_RADIUS_MI, Math.round(n)));
}

export function defaultUseSliceMode(areaMode: StoreAreaMode): boolean {
  return areaMode === "pace" || areaMode === "polygon";
}

function parseOptionalBool(raw: unknown): boolean | null {
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    const s = raw.trim().toLowerCase();
    if (s === "true" || s === "1" || s === "yes") return true;
    if (s === "false" || s === "0" || s === "no") return false;
  }
  return null;
}

function parsePresetId(raw: unknown): DrawerPresetId | undefined {
  const s = String(raw ?? "").trim().toLowerCase();
  if (s === "hero-3d" || s === "lightweight-topo" || s === "custom") {
    return s;
  }
  return undefined;
}

function parseBboxCsv(raw: string | null): BBox | null {
  if (!raw) return null;
  const parts = raw.split(",").map((s) => Number(s.trim()));
  if (parts.length !== 4 || !parts.every((n) => Number.isFinite(n))) return null;
  return clampBbox([parts[0], parts[1], parts[2], parts[3]]);
}

function parseBboxArray(raw: unknown): BBox | null {
  if (!Array.isArray(raw) || raw.length !== 4) return null;
  const nums = raw.map((v) => Number(v));
  if (!nums.every((n) => Number.isFinite(n))) return null;
  return clampBbox([nums[0], nums[1], nums[2], nums[3]]);
}

function parsePolygonCoords(raw: unknown): Array<[number, number]> | null {
  if (!Array.isArray(raw) || raw.length < 3) return null;
  const pts: Array<[number, number]> = [];
  for (const item of raw) {
    if (
      Array.isArray(item) &&
      item.length >= 2 &&
      Number.isFinite(Number(item[0])) &&
      Number.isFinite(Number(item[1]))
    ) {
      pts.push([Number(item[0]), Number(item[1])]);
    }
  }
  return pts.length >= 3 ? pts : null;
}

export function parseStoreLaunchState(search: string): ParsedStoreLaunchState {
  const params = new URLSearchParams(search || "");
  const view: "console" | "store" = params.get("view") === "store" ? "store" : "console";
  const embed: StoreEmbedMode = params.get("embed") === "drawer" ? "drawer" : "page";
  const intent: StoreIntent = params.get("intent") === "3d" ? "3d" : "default";
  const preset = parsePresetId(params.get("preset"));
  const rawMode = (params.get("areaMode") || params.get("mode") || "").trim().toLowerCase();
  const areaMode: StoreAreaMode | undefined =
    rawMode === "pace" || rawMode === "polygon" || rawMode === "state"
      ? (rawMode as StoreAreaMode)
      : undefined;
  const bbox = parseBboxCsv(params.get("bbox"));
  const innerBbox = parseBboxCsv(params.get("innerBbox"));
  const outerBbox = parseBboxCsv(params.get("outerBbox"));
  const lat = params.has("lat") ? Number(params.get("lat")) : NaN;
  const lon = params.has("lon")
    ? Number(params.get("lon"))
    : params.has("lng")
      ? Number(params.get("lng"))
      : NaN;
  const center: [number, number] | null =
    Number.isFinite(lon) && Number.isFinite(lat) ? [lon, lat] : null;
  const rawRadius = params.get("radius") ?? params.get("radiusMiles");
  const radiusNum = rawRadius != null ? Number(rawRadius) : NaN;
  const radiusMiles = Number.isFinite(radiusNum) && radiusNum > 0 ? radiusNum : null;
  const rawInner = params.get("innerRadius") ?? params.get("innerRadiusMiles");
  const innerNum = rawInner != null ? Number(rawInner) : NaN;
  const innerRadiusMiles =
    Number.isFinite(innerNum) && innerNum > 0 ? clampInnerRadiusMi(innerNum) : null;
  const rawOuter = params.get("outerRadius") ?? params.get("outerRadiusMiles");
  const outerNum = rawOuter != null ? Number(rawOuter) : NaN;
  const outerRadiusMiles =
    Number.isFinite(outerNum) && outerNum > 0 ? clampOuterRadiusMi(outerNum) : null;
  const parsedOuterEnabled = parseOptionalBool(params.get("outerEnabled"));
  const outerEnabled =
    parsedOuterEnabled !== null ? parsedOuterEnabled : rawOuter === "0" ? false : null;
  const zoomNum = params.has("zoom") ? Number(params.get("zoom")) : NaN;
  const zoom = Number.isFinite(zoomNum) ? zoomNum : null;
  const rawStep = params.get("step");
  const step: 1 | 2 =
    embed === "drawer" || rawStep === "2" || (bbox !== null && rawStep !== "1") ? 2 : 1;

  return {
    view,
    embed,
    intent,
    preset,
    step,
    areaMode: areaMode ?? (bbox || embed === "drawer" ? "pace" : undefined),
    bbox,
    innerBbox,
    outerBbox,
    center,
    radiusMiles,
    innerRadiusMiles,
    outerRadiusMiles,
    outerEnabled,
    zoom,
    polygon: null,
  };
}

export function normalizeStoreIntentPayload(raw: unknown): StoreIntentPayload | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.type !== "nosignal:store-intent") return null;

  const intent: StoreIntent = obj.intent === "3d" ? "3d" : "default";
  const embed: StoreEmbedMode | undefined =
    obj.embed === "drawer" ? "drawer" : obj.embed === "page" ? "page" : undefined;
  const preset = parsePresetId(obj.preset);
  const rawMode = String(obj.areaMode ?? obj.mode ?? "").trim().toLowerCase();
  const areaMode: StoreAreaMode | undefined =
    rawMode === "pace" || rawMode === "polygon" || rawMode === "state"
      ? (rawMode as StoreAreaMode)
      : undefined;
  const bbox = parseBboxArray(obj.bbox);
  const innerBbox = parseBboxArray(obj.innerBbox);
  const outerBbox = parseBboxArray(obj.outerBbox);
  const polygon = parsePolygonCoords(obj.polygon);

  let center: [number, number] | null = null;
  const refBbox = innerBbox ?? bbox;
  if (
    Array.isArray(obj.center) &&
    obj.center.length >= 2 &&
    Number.isFinite(Number(obj.center[0])) &&
    Number.isFinite(Number(obj.center[1]))
  ) {
    center = [Number(obj.center[0]), Number(obj.center[1])];
  } else if (refBbox) {
    center = [
      Number(((refBbox[0] + refBbox[2]) / 2).toFixed(4)),
      Number(((refBbox[1] + refBbox[3]) / 2).toFixed(4)),
    ];
  }

  const rawRadius = Number(obj.radiusMiles ?? obj.radius);
  const radiusMiles = Number.isFinite(rawRadius) && rawRadius > 0 ? rawRadius : null;
  const rawInner = Number(obj.innerRadiusMiles ?? obj.innerRadius);
  const innerRadiusMiles =
    Number.isFinite(rawInner) && rawInner > 0 ? clampInnerRadiusMi(rawInner) : null;
  const rawOuter = Number(obj.outerRadiusMiles ?? obj.outerRadius);
  const outerRadiusMiles =
    Number.isFinite(rawOuter) && rawOuter > 0 ? clampOuterRadiusMi(rawOuter) : null;
  const parsedOuterEnabled = parseOptionalBool(obj.outerEnabled);
  const outerEnabled =
    parsedOuterEnabled !== null ? parsedOuterEnabled : rawOuter === 0 ? false : null;
  const rawZoom = Number(obj.zoom);
  const zoom = Number.isFinite(rawZoom) ? rawZoom : null;
  const step: 1 | 2 =
    embed === "drawer" || obj.step === 2 || ((bbox !== null || innerBbox !== null) && obj.step !== 1)
      ? 2
      : 1;

  return {
    intent,
    embed,
    preset,
    step,
    areaMode: areaMode ?? (polygon ? "polygon" : bbox || innerBbox ? "pace" : undefined),
    bbox,
    innerBbox,
    outerBbox,
    center,
    radiusMiles,
    innerRadiusMiles,
    outerRadiusMiles,
    outerEnabled,
    zoom,
    polygon,
  };
}

export function normalizeAreaUpdatedPayload(raw: unknown): AreaUpdatedPayload | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (obj.type !== "nosignal:area-updated") return null;

  const rawMode = String(obj.areaMode ?? obj.mode ?? "").trim().toLowerCase();
  const areaMode: StoreAreaMode | undefined =
    rawMode === "pace" || rawMode === "polygon" || rawMode === "state"
      ? (rawMode as StoreAreaMode)
      : undefined;
  const bbox = parseBboxArray(obj.bbox);
  const innerBbox = parseBboxArray(obj.innerBbox);
  const outerBbox = parseBboxArray(obj.outerBbox);
  const polygon = parsePolygonCoords(obj.polygon);

  let center: [number, number] | null = null;
  const refBbox = innerBbox ?? bbox;
  if (
    Array.isArray(obj.center) &&
    obj.center.length >= 2 &&
    Number.isFinite(Number(obj.center[0])) &&
    Number.isFinite(Number(obj.center[1]))
  ) {
    center = [Number(obj.center[0]), Number(obj.center[1])];
  } else if (refBbox) {
    center = [
      Number(((refBbox[0] + refBbox[2]) / 2).toFixed(4)),
      Number(((refBbox[1] + refBbox[3]) / 2).toFixed(4)),
    ];
  }

  const rawInner = Number(obj.innerRadiusMiles ?? obj.innerRadius);
  const innerRadiusMiles =
    Number.isFinite(rawInner) && rawInner > 0 ? clampInnerRadiusMi(rawInner) : null;
  const rawOuter = Number(obj.outerRadiusMiles ?? obj.outerRadius);
  const outerRadiusMiles =
    Number.isFinite(rawOuter) && rawOuter > 0 ? clampOuterRadiusMi(rawOuter) : null;
  const parsedOuterEnabled = parseOptionalBool(obj.outerEnabled);
  const outerEnabled =
    parsedOuterEnabled !== null ? parsedOuterEnabled : rawOuter === 0 ? false : null;
  const rawArea = Number(obj.areaKm2);
  const areaKm2 = Number.isFinite(rawArea) && rawArea > 0 ? rawArea : null;

  return {
    areaMode: areaMode ?? (polygon ? "polygon" : "pace"),
    center,
    innerRadiusMiles,
    outerRadiusMiles,
    outerEnabled,
    innerBbox,
    outerBbox,
    bbox,
    polygon,
    areaKm2,
  };
}

export function getActiveAreaBbox(area: AreaSelection): BBox {
  if (area.mode === "state") {
    return unionStateBboxes(area.selectedStates);
  }
  if (area.explicitBbox) {
    return clampBbox(area.explicitBbox);
  }
  if (area.mode === "pace") {
    return paceRadiusToBbox(area.centerLat, area.centerLon, area.radiusMi);
  }
  return clampBbox(area.polygonBbox);
}

export interface StoreLayerMatchSummary {
  def: StoreLayerDef;
  packs: CatalogPack[];
  installedCount: number;
  netNewPacks: CatalogPack[];
  allInstalled: boolean;
  fullBytes: number;
  estimatedBytes: number;
  slicedEstimate: boolean;
}

export const SLICEABLE_TILE_PYRAMID_LAYERS: ReadonlySet<StoreLayerId> = new Set<StoreLayerId>([
  "terrain_base",
  "terrain_uhd",
  "imagery",
  "streets",
  "marine",
]);

export function isTilePyramidLayer(layerId: StoreLayerId | null | undefined): boolean {
  return layerId != null && SLICEABLE_TILE_PYRAMID_LAYERS.has(layerId);
}

export function isMarineUhdPack(pack: CatalogPack | null | undefined): boolean {
  if (!pack) return false;
  if (inferCategory(pack) === "marine-uhd") return true;
  const fn = String(pack.filename || "").toLowerCase();
  const lt = String(pack.layer_type || pack.layer_kind || "").toLowerCase();
  return (
    lt === "marine-uhd" ||
    lt === "marine-s102-uhd" ||
    fn.includes("s102_uhd") ||
    fn.includes("s102-uhd") ||
    fn.includes("marine_uhd") ||
    fn.includes("marine-uhd") ||
    fn.includes("marine_bathy_uhd")
  );
}

export function hasSpatialIndexUrl(pack: CatalogPack | null | undefined): boolean {
  return typeof pack?.idx_url === "string" && pack.idx_url.trim().length > 0;
}

/**
 * Only raster/MVT tile-pyramid packs (terrain, 1m UHD terrain, imagery, streets, marine)
 * that publish an actual non-empty `.zim.idx` sidecar URL (`pack.idx_url`) support
 * tile-range slicing via `/api/remote/slice/pull`.
 * Non-indexed packs (e.g. NOAA ENC `marinezim_*` with `idx_url: null`) and compact
 * non-tile packs (trails, POIs, routing, addresses, boundaries, landcover, HAM, UI)
 * report honest full-pack sizes and ALWAYS download whole via `/api/mesh/quickstart`.
 */
export function isTilePyramidSliceablePack(
  pack: CatalogPack,
  layerId?: StoreLayerId | null
): boolean {
  const resolved = layerId ?? classifyPackToStoreLayer(pack);
  if (!isTilePyramidLayer(resolved)) return false;
  return hasSpatialIndexUrl(pack);
}

export function canRemoteSlicePack(
  pack: CatalogPack,
  layerId?: StoreLayerId | null
): boolean {
  return Boolean(pack.url) && isTilePyramidSliceablePack(pack, layerId);
}

export function estimatePackBytesForArea(
  pack: CatalogPack,
  areaMode: StoreAreaMode,
  aoiBbox: BBox
): { bytes: number; sliced: boolean } {
  const full = Math.max(0, Number(pack.size_bytes || 0));
  if (full === 0) return { bytes: 0, sliced: false };
  if (areaMode === "state" || !isTilePyramidSliceablePack(pack)) {
    return { bytes: full, sliced: false };
  }
  const pb = extractPackBbox(pack);
  if (!pb) return { bytes: full, sliced: false };
  const packArea = bboxAreaKm2(pb);
  const overlapArea = bboxIntersectionAreaKm2(aoiBbox, pb);
  if (overlapArea <= 0 || overlapArea >= packArea * 0.85) {
    return { bytes: full, sliced: false };
  }
  const ratio = Math.max(0.03, Math.min(0.85, (overlapArea / packArea) * 1.15));
  const est = Math.min(full, Math.max(4 * 1024 * 1024, Math.round(full * ratio)));
  return { bytes: est, sliced: est < full * 0.92 };
}

export function evaluateAreaLayers(
  catalogPacks: readonly CatalogPack[],
  area: AreaSelection,
  seededFilenames: ReadonlySet<string>
): StoreLayerMatchSummary[] {
  const aoiBbox = getActiveAreaBbox(area);
  const stateSet = new Set(
    area.mode === "state"
      ? area.selectedStates.map((s) => s.toUpperCase())
      : statesIntersectingBbox(aoiBbox)
  );
  const areaTouchesConus = bboxesIntersect(aoiBbox, CONUS_BBOX) || stateSet.size > 0;

  const byLayer: Record<StoreLayerId, CatalogPack[]> = {
    terrain_base: [],
    terrain_uhd: [],
    streets: [],
    routing: [],
    addresses: [],
    trails: [],
    imagery: [],
    pois: [],
    boundaries: [],
    landcover: [],
    marine: [],
    ham: [],
    apps: [],
  };

  for (const pack of catalogPacks) {
    if (inferIsDuplicatePilot(pack)) continue;
    const layerId = classifyPackToStoreLayer(pack);
    if (!layerId) continue;

    // Global & bounds-less helper inclusion rules
    if (layerId === "apps") {
      byLayer.apps.push(pack);
      continue;
    }
    if (layerId === "routing" && isConusHighwayRoutingPack(pack)) {
      if (areaTouchesConus) byLayer.routing.push(pack);
      continue;
    }
    if (layerId === "ham" && isGlobalHamHelperPack(pack)) {
      byLayer.ham.push(pack);
      continue;
    }

    const packState = (pack.state_code || inferStateLabel(pack)).toUpperCase();
    const pb = extractPackBbox(pack);

    let matches = false;
    if (area.mode === "state") {
      if (stateSet.has(packState)) {
        matches = true;
      } else if (pb && bboxesIntersect(aoiBbox, pb)) {
        // Regional multi-state or UHD packs whose bbox covers the chosen state
        matches = !/^[A-Z]{2}$/.test(packState) || stateSet.has(packState);
      }
    } else if (pb) {
      matches = bboxesIntersect(aoiBbox, pb);
    } else if (stateSet.has(packState)) {
      matches = true;
    }

    if (matches) {
      byLayer[layerId].push(pack);
    }
  }

  return STORE_LAYERS.map((def) => {
    const packs = byLayer[def.id];
    const netNewPacks = packs.filter((p) => !seededFilenames.has(p.filename));
    const installedCount = packs.length - netNewPacks.length;
    let fullBytes = 0;
    let estimatedBytes = 0;
    let slicedEstimate = false;

    for (const p of netNewPacks) {
      const full = Math.max(0, Number(p.size_bytes || 0));
      fullBytes += full;
      const est = estimatePackBytesForArea(p, area.mode, aoiBbox);
      estimatedBytes += est.bytes;
      if (est.sliced) slicedEstimate = true;
    }

    return {
      def,
      packs,
      installedCount,
      netNewPacks,
      allInstalled: packs.length > 0 && netNewPacks.length === 0,
      fullBytes,
      estimatedBytes,
      slicedEstimate,
    };
  });
}

export function defaultSelectedLayerIds(
  intent: StoreIntent,
  summaries?: readonly StoreLayerMatchSummary[]
): Set<StoreLayerId> {
  const next = new Set<StoreLayerId>();
  if (intent === "3d") {
    // 30m Terrain Baseline is Required for 3D; 1m LiDAR stays opt-in
    next.add("terrain_base");
    return next;
  }
  next.add("terrain_base");
  if (!summaries || summaries.some((s) => s.def.id === "streets" && s.packs.length > 0)) {
    next.add("streets");
  }
  return next;
}

export interface SelectionStorageSummary {
  selectedLayerCount: number;
  netNewPacks: CatalogPack[];
  netNewFilenames: string[];
  estimatedBytes: number;
  fullBytes: number;
  savingsBytes: number;
  savingsPct: number;
  hasSliceableSelected: boolean;
  diskFreeBytes: number;
  diskTotalBytes: number;
  usedRatioPct: number;
  capacityTone: "ok" | "warn" | "danger";
}

export function computeSelectionStorage(
  summaries: readonly StoreLayerMatchSummary[],
  selectedIds: ReadonlySet<StoreLayerId>,
  diskFreeBytes: number,
  diskTotalBytes: number
): SelectionStorageSummary {
  const seen = new Set<string>();
  const netNewPacks: CatalogPack[] = [];
  let estimatedBytes = 0;
  let fullBytes = 0;
  let hasSliceableSelected = false;
  let selectedLayerCount = 0;

  for (const s of summaries) {
    if (!selectedIds.has(s.def.id)) continue;
    selectedLayerCount += 1;
    if (s.slicedEstimate) hasSliceableSelected = true;
    estimatedBytes += s.estimatedBytes;
    fullBytes += s.fullBytes;
    for (const p of s.netNewPacks) {
      if (!seen.has(p.filename)) {
        seen.add(p.filename);
        netNewPacks.push(p);
      }
    }
  }

  const savingsBytes = Math.max(0, fullBytes - estimatedBytes);
  const savingsPct = fullBytes > 0 ? (savingsBytes / fullBytes) * 100 : 0;

  const free = Math.max(0, Number(diskFreeBytes || 0));
  const total = Math.max(0, Number(diskTotalBytes || 0));
  const usedRatioPct =
    free > 0 ? Math.min(100, Math.round((estimatedBytes / free) * 100)) : 0;

  let capacityTone: "ok" | "warn" | "danger" = "ok";
  if (free > 0 && estimatedBytes > free) {
    capacityTone = "danger";
  } else if (free > 0 && estimatedBytes > free * 0.8) {
    capacityTone = "warn";
  }

  return {
    selectedLayerCount,
    netNewPacks,
    netNewFilenames: Array.from(seen),
    estimatedBytes,
    fullBytes,
    savingsBytes,
    savingsPct,
    hasSliceableSelected,
    diskFreeBytes: free,
    diskTotalBytes: total,
    usedRatioPct,
    capacityTone,
  };
}

export function searchQuickPlacesAndStates(query: string): Array<{
  id: string;
  label: string;
  kind: "place" | "state";
  code: string;
  lon: number;
  lat: number;
  radiusMi: number;
}> {
  const q = query.trim().toLowerCase();
  if (!q) {
    return QUICK_PLACES.map((p) => ({
      id: p.id,
      label: p.label,
      kind: "place" as const,
      code: p.state,
      lon: p.lon,
      lat: p.lat,
      radiusMi: p.radiusMi,
    }));
  }
  const out: Array<{
    id: string;
    label: string;
    kind: "place" | "state";
    code: string;
    lon: number;
    lat: number;
    radiusMi: number;
  }> = [];
  for (const p of QUICK_PLACES) {
    if (p.label.toLowerCase().includes(q) || p.state.toLowerCase() === q) {
      out.push({
        id: p.id,
        label: p.label,
        kind: "place",
        code: p.state,
        lon: p.lon,
        lat: p.lat,
        radiusMi: p.radiusMi,
      });
    }
  }
  for (const s of US_STATES) {
    if (s.code.toLowerCase() === q || s.name.toLowerCase().includes(q)) {
      out.push({
        id: `state-${s.code}`,
        label: `${s.name} (${s.code})`,
        kind: "state",
        code: s.code,
        lon: s.center[0],
        lat: s.center[1],
        radiusMi: 45,
      });
    }
  }
  return out.slice(0, 8);
}

export interface BullseyeRingSpec {
  radius_mi: number;
  min_zoom: number;
  max_zoom: number;
  layers?: string[];
}

export interface ConcentricPaceConfig {
  preset: DrawerPresetId;
  areaMode: StoreAreaMode;
  centerLon: number;
  centerLat: number;
  innerRadiusMi: number;
  outerRadiusMi: number;
  outerEnabled: boolean;
  innerBbox?: BBox | null;
  outerBbox?: BBox | null;
  polygonBbox?: BBox | null;
  selectedStates: string[];
}

export type LayerRingScope = "inner" | "outer" | "both" | "none";

export interface ConcentricLayerSummary extends StoreLayerMatchSummary {
  ringScope: LayerRingScope;
  innerPackCount: number;
  outerPackCount: number;
  innerEstimatedBytes: number;
  outerEstimatedBytes: number;
  exactEstimateCount: number;
}

export interface PackSlicePlan {
  pack: CatalogPack;
  layerId: StoreLayerId;
  scope: "inner" | "outer" | "both";
  rings: BullseyeRingSpec[];
  maxZoom: number;
  sliceable: boolean;
  estimatedBytes: number;
  innerBytes: number;
  outerBytes: number;
  fullBytes: number;
  exactEstimate: boolean;
  estimateKey: string;
}

export interface ConcentricEvaluationResult {
  innerBbox: BBox;
  outerBbox: BBox | null;
  effectiveBbox: BBox;
  innerAreaKm2: number;
  outerAreaKm2: number;
  activeStates: string[];
  innerSummaries: StoreLayerMatchSummary[];
  outerSummaries: StoreLayerMatchSummary[];
  hasInnerUhdPacks: boolean;
}

export interface ConcentricSelectionResult {
  summaries: ConcentricLayerSummary[];
  packPlans: PackSlicePlan[];
  selectedLayerCount: number;
  netNewPacks: CatalogPack[];
  netNewFilenames: string[];
  innerEstimatedBytes: number;
  outerEstimatedBytes: number;
  estimatedBytes: number;
  fullBytes: number;
  savingsBytes: number;
  savingsPct: number;
  hasSliceableSelected: boolean;
  exactEstimateCount: number;
  diskFreeBytes: number;
  diskTotalBytes: number;
  usedRatioPct: number;
  capacityTone: "ok" | "warn" | "danger";
}

export function ringsForLayerAndScope(
  layerId: StoreLayerId,
  scope: "inner" | "outer" | "both",
  innerRadiusMi: number,
  outerRadiusMi: number,
  pack?: CatalogPack | null
): { rings: BullseyeRingSpec[]; maxZoom: number } {
  const safeInner = clampInnerRadiusMi(innerRadiusMi);
  const safeOuter = Math.max(safeInner + 5, clampOuterRadiusMi(outerRadiusMi));

  if (layerId === "terrain_uhd") {
    return {
      rings: [{ radius_mi: safeInner, min_zoom: 14, max_zoom: 17 }],
      maxZoom: 17,
    };
  }
  if (layerId === "marine" && isMarineUhdPack(pack)) {
    const rad = scope === "outer" ? safeOuter : safeInner;
    return {
      rings: [{ radius_mi: rad, min_zoom: 0, max_zoom: 18 }],
      maxZoom: 18,
    };
  }
  if (layerId === "imagery") {
    return {
      rings: [{ radius_mi: safeInner, min_zoom: 12, max_zoom: 16 }],
      maxZoom: 16,
    };
  }
  if (layerId === "streets") {
    if (scope === "both") {
      return {
        rings: [
          { radius_mi: safeInner, min_zoom: 0, max_zoom: 15 },
          { radius_mi: safeOuter, min_zoom: 0, max_zoom: 14 },
        ],
        maxZoom: 15,
      };
    }
    if (scope === "outer") {
      return {
        rings: [{ radius_mi: safeOuter, min_zoom: 0, max_zoom: 14 }],
        maxZoom: 14,
      };
    }
    return {
      rings: [{ radius_mi: safeInner, min_zoom: 0, max_zoom: 15 }],
      maxZoom: 15,
    };
  }
  if (layerId === "terrain_base") {
    if (scope === "both") {
      return {
        rings: [
          { radius_mi: safeInner, min_zoom: 0, max_zoom: 15 },
          { radius_mi: safeOuter, min_zoom: 0, max_zoom: 13 },
        ],
        maxZoom: 15,
      };
    }
    if (scope === "outer") {
      return {
        rings: [{ radius_mi: safeOuter, min_zoom: 0, max_zoom: 13 }],
        maxZoom: 13,
      };
    }
    return {
      rings: [{ radius_mi: safeInner, min_zoom: 0, max_zoom: 15 }],
      maxZoom: 15,
    };
  }
  const rad = scope === "outer" ? safeOuter : safeInner;
  const maxZoom = scope === "outer" ? 13 : 15;
  return {
    rings: [{ radius_mi: rad, min_zoom: 0, max_zoom: maxZoom }],
    maxZoom,
  };
}

export function buildPresetLayerSets(
  preset: DrawerPresetId,
  hasInnerUhdPacks: boolean,
  outerEnabled: boolean
): { innerLayers: Set<StoreLayerId>; outerLayers: Set<StoreLayerId> } {
  if (preset === "hero-3d") {
    const inner = new Set<StoreLayerId>(HERO_3D_INNER_BASE_LAYERS);
    if (hasInnerUhdPacks) inner.add("terrain_uhd");
    const outer = outerEnabled ? new Set<StoreLayerId>(HERO_3D_OUTER_LAYERS) : new Set<StoreLayerId>();
    return { innerLayers: inner, outerLayers: outer };
  }
  if (preset === "lightweight-topo") {
    return {
      innerLayers: new Set<StoreLayerId>(LIGHTWEIGHT_TOPO_LAYERS),
      outerLayers: new Set<StoreLayerId>(),
    };
  }
  const inner = new Set<StoreLayerId>(["terrain_base", "streets"]);
  if (hasInnerUhdPacks) inner.add("terrain_uhd");
  const outer = outerEnabled ? new Set<StoreLayerId>(["terrain_base", "streets"]) : new Set<StoreLayerId>();
  return { innerLayers: inner, outerLayers: outer };
}

export function evaluateConcentricPaceAreas(
  catalogPacks: readonly CatalogPack[],
  config: ConcentricPaceConfig,
  seededFilenames: ReadonlySet<string>
): ConcentricEvaluationResult {
  const innerRadiusMi = clampInnerRadiusMi(config.innerRadiusMi);
  const outerRadiusMi = Math.max(innerRadiusMi + 5, clampOuterRadiusMi(config.outerRadiusMi));

  const innerArea: AreaSelection = {
    mode: config.areaMode,
    centerLon: config.centerLon,
    centerLat: config.centerLat,
    radiusMi: innerRadiusMi,
    polygonBbox: config.polygonBbox ?? paceRadiusToBbox(config.centerLat, config.centerLon, innerRadiusMi),
    selectedStates: config.selectedStates,
    explicitBbox: config.areaMode === "state" ? null : config.innerBbox ?? null,
  };
  const innerBbox = getActiveAreaBbox(innerArea);
  const innerSummaries = evaluateAreaLayers(catalogPacks, innerArea, seededFilenames);

  const useOuter = config.outerEnabled && config.areaMode === "pace";
  let outerBbox: BBox | null = null;
  let outerSummaries: StoreLayerMatchSummary[] = [];

  if (useOuter) {
    const outerArea: AreaSelection = {
      mode: "pace",
      centerLon: config.centerLon,
      centerLat: config.centerLat,
      radiusMi: outerRadiusMi,
      polygonBbox: innerBbox,
      selectedStates: config.selectedStates,
      explicitBbox: config.outerBbox ?? null,
    };
    outerBbox = getActiveAreaBbox(outerArea);
    outerSummaries = evaluateAreaLayers(catalogPacks, outerArea, seededFilenames);
  }

  const effectiveBbox = outerBbox ?? innerBbox;
  const activeStates =
    config.areaMode === "state" ? config.selectedStates : statesIntersectingBbox(effectiveBbox);
  const hasInnerUhdPacks = innerSummaries.some((s) => s.def.id === "terrain_uhd" && s.packs.length > 0);

  return {
    innerBbox,
    outerBbox,
    effectiveBbox,
    innerAreaKm2: bboxAreaKm2(innerBbox),
    outerAreaKm2: outerBbox ? bboxAreaKm2(outerBbox) : 0,
    activeStates,
    innerSummaries,
    outerSummaries,
    hasInnerUhdPacks,
  };
}

export function computeConcentricSelection(
  evalResult: ConcentricEvaluationResult,
  config: ConcentricPaceConfig,
  innerSelectedIds: ReadonlySet<StoreLayerId>,
  outerSelectedIds: ReadonlySet<StoreLayerId>,
  useSliceMode: boolean,
  diskFreeBytes: number,
  diskTotalBytes: number,
  liveSliceEstimates?: ReadonlyMap<string, number>
): ConcentricSelectionResult {
  const outerById = new Map<StoreLayerId, StoreLayerMatchSummary>(
    evalResult.outerSummaries.map((s) => [s.def.id, s])
  );
  const useOuter = Boolean(evalResult.outerBbox) && config.outerEnabled && config.areaMode === "pace";
  const allowSlice = useSliceMode && config.areaMode !== "state";

  const seenNetNew = new Set<string>();
  const netNewPacks: CatalogPack[] = [];
  const packPlans: PackSlicePlan[] = [];
  let innerEstimatedBytes = 0;
  let outerEstimatedBytes = 0;
  let estimatedBytes = 0;
  let fullBytes = 0;
  let hasSliceableSelected = false;
  let exactEstimateCount = 0;
  let selectedLayerCount = 0;

  const summaries: ConcentricLayerSummary[] = evalResult.innerSummaries.map((inner) => {
    const layerId = inner.def.id;
    const outer = useOuter ? outerById.get(layerId) : undefined;
    const inInner = innerSelectedIds.has(layerId);
    const inOuter = useOuter && outerSelectedIds.has(layerId);
    const ringScope: LayerRingScope =
      inInner && inOuter ? "both" : inInner ? "inner" : inOuter ? "outer" : "none";

    // Merge candidate packs across inner + outer (deduplicated by filename)
    const packMap = new Map<string, { pack: CatalogPack; inInner: boolean; inOuter: boolean; isNetNew: boolean }>();
    const innerNetSet = new Set(inner.netNewPacks.map((p) => p.filename));
    for (const p of inner.packs) {
      packMap.set(p.filename, { pack: p, inInner: true, inOuter: false, isNetNew: innerNetSet.has(p.filename) });
    }
    if (outer) {
      const outerNetSet = new Set(outer.netNewPacks.map((p) => p.filename));
      for (const p of outer.packs) {
        const existing = packMap.get(p.filename);
        if (existing) {
          existing.inOuter = true;
          existing.isNetNew = existing.isNetNew || outerNetSet.has(p.filename);
        } else {
          packMap.set(p.filename, { pack: p, inInner: false, inOuter: true, isNetNew: outerNetSet.has(p.filename) });
        }
      }
    }

    // Active packs for this layer according to its ringScope (or inner+outer preview when unchecked)
    const displayScope: "inner" | "outer" | "both" =
      ringScope === "none" ? (useOuter && outer ? "both" : "inner") : ringScope;

    const mergedPacks: CatalogPack[] = [];
    const mergedNetNew: CatalogPack[] = [];
    let layerFull = 0;
    let layerEst = 0;
    let layerInnerEst = 0;
    let layerOuterEst = 0;
    let layerSliced = false;
    let layerExactCount = 0;

    for (const entry of packMap.values()) {
      const includePack =
        displayScope === "both"
          ? entry.inInner || entry.inOuter
          : displayScope === "inner"
            ? entry.inInner
            : entry.inOuter;
      if (!includePack) continue;

      mergedPacks.push(entry.pack);
      if (!entry.isNetNew) continue;
      mergedNetNew.push(entry.pack);

      const full = Math.max(0, Number(entry.pack.size_bytes || 0));
      layerFull += full;

      const packScope: "inner" | "outer" | "both" =
        displayScope === "both" && entry.inInner && entry.inOuter
          ? "both"
          : displayScope === "outer" || (!entry.inInner && entry.inOuter)
            ? "outer"
            : "inner";

      const sliceable = allowSlice && isTilePyramidSliceablePack(entry.pack, layerId);
      const { rings, maxZoom } = ringsForLayerAndScope(
        layerId,
        packScope,
        config.innerRadiusMi,
        config.outerRadiusMi,
        entry.pack
      );
      const ringSig =
        config.areaMode === "pace"
          ? `${config.centerLat.toFixed(3)},${config.centerLon.toFixed(3)}:${rings.map((r) => `${r.radius_mi}@${r.min_zoom}-${r.max_zoom}`).join("+")}`
          : `bbox:${evalResult.innerBbox.join(",")}@${maxZoom}`;
      const estimateKey = `${entry.pack.filename}|${ringSig}`;

      let packInnerBytes = 0;
      let packOuterBytes = 0;
      let packEstBytes = full;
      let exactEstimate = false;

      const liveBytes = sliceable ? liveSliceEstimates?.get(estimateKey) : undefined;
      if (liveBytes != null && Number.isFinite(liveBytes) && liveBytes > 0) {
        packEstBytes = Math.min(full || liveBytes, Math.round(liveBytes));
        exactEstimate = true;
        layerExactCount += 1;
        layerSliced = true;
        if (packScope === "inner") {
          packInnerBytes = packEstBytes;
        } else if (packScope === "outer") {
          packOuterBytes = packEstBytes;
        } else {
          packInnerBytes = Math.round(packEstBytes * 0.65);
          packOuterBytes = Math.max(0, packEstBytes - packInnerBytes);
        }
      } else if (sliceable) {
        if (packScope === "inner") {
          const est = estimatePackBytesForArea(entry.pack, config.areaMode, evalResult.innerBbox);
          packInnerBytes = est.bytes;
          packEstBytes = est.bytes;
          if (est.sliced) layerSliced = true;
        } else if (packScope === "outer" && evalResult.outerBbox) {
          const est = estimatePackBytesForArea(entry.pack, "pace", evalResult.outerBbox);
          const leanOuter = Math.min(full, Math.max(4 * 1024 * 1024, Math.round(est.bytes * 0.45)));
          packOuterBytes = leanOuter;
          packEstBytes = leanOuter;
          if (leanOuter < full * 0.92) layerSliced = true;
        } else if (evalResult.outerBbox) {
          const innerEst = estimatePackBytesForArea(entry.pack, "pace", evalResult.innerBbox);
          const outerEst = estimatePackBytesForArea(entry.pack, "pace", evalResult.outerBbox);
          const outerDelta = Math.round(Math.max(0, outerEst.bytes - innerEst.bytes) * 0.35);
          packInnerBytes = innerEst.bytes;
          packOuterBytes = Math.min(Math.max(0, full - innerEst.bytes), outerDelta);
          packEstBytes = Math.min(full, packInnerBytes + packOuterBytes);
          if (packEstBytes < full * 0.92) layerSliced = true;
        } else {
          const est = estimatePackBytesForArea(entry.pack, config.areaMode, evalResult.innerBbox);
          packInnerBytes = est.bytes;
          packEstBytes = est.bytes;
          if (est.sliced) layerSliced = true;
        }
      } else {
        if (packScope === "outer") packOuterBytes = full;
        else packInnerBytes = full;
        packEstBytes = full;
      }

      layerInnerEst += packInnerBytes;
      layerOuterEst += packOuterBytes;
      layerEst += packEstBytes;

      if (ringScope !== "none" && !seenNetNew.has(entry.pack.filename)) {
        seenNetNew.add(entry.pack.filename);
        netNewPacks.push(entry.pack);
        packPlans.push({
          pack: entry.pack,
          layerId,
          scope: packScope,
          rings,
          maxZoom,
          sliceable,
          estimatedBytes: packEstBytes,
          innerBytes: packInnerBytes,
          outerBytes: packOuterBytes,
          fullBytes: full,
          exactEstimate,
          estimateKey,
        });
        innerEstimatedBytes += packInnerBytes;
        outerEstimatedBytes += packOuterBytes;
        estimatedBytes += packEstBytes;
        fullBytes += full;
        if (sliceable) hasSliceableSelected = true;
        if (exactEstimate) exactEstimateCount += 1;
      }
    }

    if (ringScope !== "none") {
      selectedLayerCount += 1;
    }

    return {
      def: inner.def,
      packs: mergedPacks,
      installedCount: mergedPacks.length - mergedNetNew.length,
      netNewPacks: mergedNetNew,
      allInstalled: mergedPacks.length > 0 && mergedNetNew.length === 0,
      fullBytes: layerFull,
      estimatedBytes: layerEst,
      slicedEstimate: layerSliced,
      ringScope,
      innerPackCount: inner.packs.length,
      outerPackCount: outer ? outer.packs.length : 0,
      innerEstimatedBytes: layerInnerEst,
      outerEstimatedBytes: layerOuterEst,
      exactEstimateCount: layerExactCount,
    };
  });

  const savingsBytes = Math.max(0, fullBytes - estimatedBytes);
  const savingsPct = fullBytes > 0 ? (savingsBytes / fullBytes) * 100 : 0;
  const free = Math.max(0, Number(diskFreeBytes || 0));
  const total = Math.max(0, Number(diskTotalBytes || 0));
  const usedRatioPct = free > 0 ? Math.min(100, Math.round((estimatedBytes / free) * 100)) : 0;
  let capacityTone: "ok" | "warn" | "danger" = "ok";
  if (free > 0 && estimatedBytes > free) capacityTone = "danger";
  else if (free > 0 && estimatedBytes > free * 0.8) capacityTone = "warn";

  return {
    summaries,
    packPlans,
    selectedLayerCount,
    netNewPacks,
    netNewFilenames: Array.from(seenNetNew),
    innerEstimatedBytes,
    outerEstimatedBytes,
    estimatedBytes,
    fullBytes,
    savingsBytes,
    savingsPct,
    hasSliceableSelected,
    exactEstimateCount,
    diskFreeBytes: free,
    diskTotalBytes: total,
    usedRatioPct,
    capacityTone,
  };
}

export function buildSliceRequestBody(
  plan: PackSlicePlan,
  config: ConcentricPaceConfig,
  effectiveBbox: BBox,
  polygonVertices?: Array<[number, number]> | null,
  includeOutputFilename = true
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    source: {
      provider: "s3_compatible",
      presigned_url: plan.pack.url,
      idx_presigned_url: plan.pack.idx_url || `${plan.pack.url}.idx`,
    },
    max_zoom: plan.maxZoom,
  };
  if (includeOutputFilename) {
    body.output_filename = `slice_${plan.pack.filename}`;
  }
  if (config.areaMode === "pace" && !polygonVertices) {
    body.bullseye = [
      {
        name: "PACE AOI",
        lat: config.centerLat,
        lon: config.centerLon,
        rings: plan.rings,
      },
    ];
  } else {
    body.bbox = clampBbox(effectiveBbox);
  }
  return body;
}

export function partitionDownloadPlans(
  packPlans: readonly PackSlicePlan[],
  useSliceMode: boolean,
  areaMode: StoreAreaMode
): { slicePlans: PackSlicePlan[]; fullPackFilenames: string[] } {
  const slicePlans: PackSlicePlan[] = [];
  const fullPackFilenames: string[] = [];
  const allowSlice = useSliceMode && areaMode !== "state";

  for (const plan of packPlans) {
    if (allowSlice && plan.sliceable && canRemoteSlicePack(plan.pack, plan.layerId)) {
      slicePlans.push(plan);
    } else {
      fullPackFilenames.push(plan.pack.filename);
    }
  }
  return { slicePlans, fullPackFilenames };
}
