import test from "node:test";
import assert from "node:assert/strict";
import {
  bboxAreaKm2,
  bboxesIntersect,
  buildPresetLayerSets,
  buildSliceRequestBody,
  canRemoteSlicePack,
  classifyPackToStoreLayer,
  computeConcentricSelection,
  computeSelectionStorage,
  defaultSelectedLayerIds,
  defaultUseSliceMode,
  estimatePackBytesForArea,
  evaluateAreaLayers,
  evaluateConcentricPaceAreas,
  getActiveAreaBbox,
  hasSpatialIndexUrl,
  isMarineUhdPack,
  isTilePyramidSliceablePack,
  normalizeAreaUpdatedPayload,
  normalizeStoreIntentPayload,
  paceRadiusToBbox,
  parseStoreLaunchState,
  partitionDownloadPlans,
  ringsForLayerAndScope,
  searchQuickPlacesAndStates,
  STORE_LAYER_GROUPS,
  STORE_LAYERS,
} from "../src/lib/layerStore.ts";

const SAMPLE_CATALOG = [
  {
    filename: "nosignal_terrain_us_ut_2026-12.zim",
    title: "Utah 30m/10m Terrain Baseline",
    project: "terrain",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 1_800_000_000,
    sliceable: true,
    url: "https://packs.example/nosignal_terrain_us_ut_2026-12.zim",
    idx_url: "https://packs.example/nosignal_terrain_us_ut_2026-12.zim.idx",
  },
  {
    filename: "nosignal_terrain_uhd_ut_zion_bryce.zim",
    title: "Utah Zion & Bryce 1m LiDAR UHD",
    layer_type: "terrain-uhd",
    state_code: "UT",
    bbox: [-113.2, 37.1, -112.0, 37.8],
    size_bytes: 420_000_000,
    sliceable: true,
    url: "https://packs.example/nosignal_terrain_uhd_ut_zion_bryce.zim",
    idx_url: "https://packs.example/nosignal_terrain_uhd_ut_zion_bryce.zim.idx",
  },
  {
    filename: "nosignal_streets_us_ut_2026-12.zim",
    title: "Utah OSM Streets & Water",
    project: "streets",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 210_000_000,
  },
  {
    filename: "nosignal_routing_us_ut_2026-12.zim",
    title: "Utah Road Routing",
    project: "routing",
    layer_kind: "routing",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 95_000_000,
  },
  {
    filename: "nosignal_routing_us_highways_2026-12.zim",
    title: "CONUS Interstate & Highway Routing Backbone",
    project: "routing",
    layer_kind: "routing",
    size_bytes: 126_000_000,
  },
  {
    filename: "nosignal_addresses_us_ut_2026-12.zim",
    title: "Utah Overture Addresses",
    project: "addresses",
    layer_kind: "addresses",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 18_000_000,
  },
  {
    filename: "nosignal_trails_us_ut_2026-12.zim",
    title: "Utah Backcountry Trails",
    project: "trails",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 64_000_000,
    sliceable: true,
  },
  {
    filename: "nosignal_imagery_us_ut_2026-12.zim",
    title: "Utah Satellite Imagery",
    project: "imagery",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 3_200_000_000,
    sliceable: true,
    url: "https://packs.example/nosignal_imagery_us_ut_2026-12.zim",
    idx_url: "https://packs.example/nosignal_imagery_us_ut_2026-12.zim.idx",
  },
  {
    filename: "nosignal_pois_us_ut_2026-12.zim",
    title: "Utah Backcountry POIs",
    project: "pois",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 12_000_000,
  },
  {
    filename: "nosignal_lands_us_ut_2026-12.zim",
    title: "Utah Public Lands",
    project: "boundaries",
    state_code: "UT",
    bounds: [-114.05, 37.0, -109.04, 42.0],
    size_bytes: 28_000_000,
  },
  {
    filename: "ham_callsigns_na.zim",
    title: "North America FCC/ISED Callsigns",
    project: "ham",
    size_bytes: 25_000_000,
  },
  {
    filename: "nosignal_streets_us_fl_2026-12.zim",
    title: "Florida OSM Streets",
    project: "streets",
    state_code: "FL",
    bounds: [-87.63, 24.52, -80.03, 31.0],
    size_bytes: 310_000_000,
  },
  {
    filename: "openmapzim_viewer.zim",
    title: "Core 3D Map Viewer",
    project: "apps",
    size_bytes: 416_782,
  },
];

test("STORE_LAYER_GROUPS and STORE_LAYERS put 3D Terrain & Elevation first with Required for 3D badge", () => {
  assert.equal(STORE_LAYER_GROUPS[0].id, "terrain_3d");
  assert.equal(STORE_LAYER_GROUPS[0].highlighted, true);
  const terrainBase = STORE_LAYERS.find((l) => l.id === "terrain_base");
  const terrainUhd = STORE_LAYERS.find((l) => l.id === "terrain_uhd");
  assert.equal(terrainBase?.badge, "Required for 3D");
  assert.equal(terrainUhd?.badge, "Optional · Ultra-HD 3D");
});

test("defaultSelectedLayerIds pre-selects 30m Terrain Baseline for intent=3d while keeping 1m LiDAR optional", () => {
  const selected3d = defaultSelectedLayerIds("3d");
  assert.ok(selected3d.has("terrain_base"));
  assert.ok(!selected3d.has("terrain_uhd"));
  assert.equal(selected3d.size, 1);

  const selectedDefault = defaultSelectedLayerIds("default");
  assert.ok(selectedDefault.has("terrain_base"));
  assert.ok(selectedDefault.has("streets"));
});

test("paceRadiusToBbox and area intersection filter Utah Zion PACE Bullseye accurately", () => {
  const zionArea = {
    mode: "pace",
    centerLon: -112.95,
    centerLat: 37.25,
    radiusMi: 25,
    polygonBbox: [-113.5, 37.0, -112.0, 38.0],
    selectedStates: ["UT"],
  };
  const bbox = getActiveAreaBbox(zionArea);
  assert.ok(bboxAreaKm2(bbox) > 4_000 && bboxAreaKm2(bbox) < 12_000);
  assert.ok(bboxesIntersect(bbox, [-114.05, 37.0, -109.04, 42.0]));
  assert.ok(!bboxesIntersect(bbox, [-87.63, 24.52, -80.03, 31.0]));

  const summaries = evaluateAreaLayers(SAMPLE_CATALOG, zionArea, new Set(["openmapzim_viewer.zim"]));
  const byId = Object.fromEntries(summaries.map((s) => [s.def.id, s]));

  // Utah terrain + Zion 1m LiDAR UHD match; Florida streets excluded
  assert.equal(byId.terrain_base.packs.length, 1);
  assert.equal(byId.terrain_base.slicedEstimate, true);
  assert.ok(byId.terrain_base.estimatedBytes < byId.terrain_base.fullBytes);

  assert.equal(byId.terrain_uhd.packs.length, 1);
  assert.equal(byId.streets.packs.length, 1);
  assert.equal(byId.streets.packs[0].filename, "nosignal_streets_us_ut_2026-12.zim");

  // Routing matches Utah + bounds-less CONUS us_highways backbone
  assert.equal(byId.routing.packs.length, 2);
  assert.ok(byId.routing.packs.some((p) => p.filename.includes("us_highways")));

  // Addresses & HAM bounds-less callsigns match
  assert.equal(byId.addresses.packs.length, 1);
  assert.equal(byId.ham.packs.length, 1);
  assert.equal(byId.ham.packs[0].filename, "ham_callsigns_na.zim");

  // Installed detection marks openmapzim_viewer.zim as Already Installed with 0 B net-new
  assert.equal(byId.apps.allInstalled, true);
  assert.equal(byId.apps.netNewPacks.length, 0);
  assert.equal(byId.apps.fullBytes, 0);
});

test("Full State mode uses full pack sizes without slice estimation and excludes other states", () => {
  const flArea = {
    mode: "state",
    centerLon: -81.7,
    centerLat: 28.1,
    radiusMi: 25,
    polygonBbox: [-85, 25, -80, 30],
    selectedStates: ["FL"],
  };
  const summaries = evaluateAreaLayers(SAMPLE_CATALOG, flArea, new Set());
  const byId = Object.fromEntries(summaries.map((s) => [s.def.id, s]));

  assert.equal(byId.streets.packs.length, 1);
  assert.equal(byId.streets.packs[0].filename, "nosignal_streets_us_fl_2026-12.zim");
  assert.equal(byId.streets.fullBytes, 310_000_000);
  assert.equal(byId.streets.slicedEstimate, false);
  assert.equal(byId.terrain_base.packs.length, 0);
  assert.equal(byId.terrain_uhd.packs.length, 0);
});

test("computeSelectionStorage accurately totals bytes, savings, and disk capacity tones", () => {
  const zionArea = {
    mode: "pace",
    centerLon: -112.95,
    centerLat: 37.25,
    radiusMi: 25,
    polygonBbox: [-113.5, 37.0, -112.0, 38.0],
    selectedStates: ["UT"],
  };
  const summaries = evaluateAreaLayers(SAMPLE_CATALOG, zionArea, new Set());
  const selected = new Set(["terrain_base", "streets", "routing", "addresses"]);

  const okStorage = computeSelectionStorage(summaries, selected, 50_000_000_000, 250_000_000_000);
  assert.equal(okStorage.selectedLayerCount, 4);
  assert.equal(okStorage.netNewPacks.length, 5); // terrain + streets + ut routing + us_highways + addresses
  assert.equal(okStorage.capacityTone, "ok");
  assert.ok(okStorage.savingsBytes > 0);
  assert.equal(okStorage.hasSliceableSelected, true);

  const warnStorage = computeSelectionStorage(summaries, selected, Math.round(okStorage.estimatedBytes / 0.85), 10_000_000_000);
  assert.equal(warnStorage.capacityTone, "warn");

  const dangerStorage = computeSelectionStorage(summaries, selected, 10_000_000, 10_000_000_000);
  assert.equal(dangerStorage.capacityTone, "danger");
});

test("classifyPackToStoreLayer and searchQuickPlacesAndStates cover core cases", () => {
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[0]), "terrain_base");
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[1]), "terrain_uhd");
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[2]), "streets");
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[3]), "routing");
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[5]), "addresses");
  assert.equal(classifyPackToStoreLayer(SAMPLE_CATALOG[10]), "ham");

  const utahHits = searchQuickPlacesAndStates("utah");
  assert.ok(utahHits.some((h) => h.code === "UT"));
  const yosBbox = paceRadiusToBbox(37.75, -119.59, 15);
  assert.ok(yosBbox[0] < -119.59 && yosBbox[2] > -119.59);
});

test("parseStoreLaunchState and normalizeStoreIntentPayload jump straight to Step 2 with live bbox & default slice ON", () => {
  const fromUrl = parseStoreLaunchState(
    "?view=store&step=2&intent=3d&areaMode=pace&bbox=-113.5,37.0,-112.0,38.0&lat=37.25&lon=-112.95&radius=35"
  );
  assert.equal(fromUrl.view, "store");
  assert.equal(fromUrl.step, 2);
  assert.equal(fromUrl.intent, "3d");
  assert.equal(fromUrl.areaMode, "pace");
  assert.deepEqual(fromUrl.bbox, [-113.5, 37, -112, 38]);
  assert.deepEqual(fromUrl.center, [-112.95, 37.25]);
  assert.equal(fromUrl.radiusMiles, 35);
  assert.equal(defaultUseSliceMode(fromUrl.areaMode), true);

  const fromMsg = normalizeStoreIntentPayload({
    type: "nosignal:store-intent",
    intent: "3d",
    step: 2,
    areaMode: "polygon",
    bbox: [-113.2, 37.1, -112.1, 37.9],
    polygon: [
      [-113.2, 37.1],
      [-112.1, 37.1],
      [-112.1, 37.9],
      [-113.2, 37.9],
    ],
  });
  assert.ok(fromMsg);
  assert.equal(fromMsg.step, 2);
  assert.equal(fromMsg.areaMode, "polygon");
  assert.deepEqual(fromMsg.bbox, [-113.2, 37.1, -112.1, 37.9]);
  assert.equal(fromMsg.polygon.length, 4);
  assert.equal(defaultUseSliceMode("polygon"), true);
  assert.equal(defaultUseSliceMode("state"), false);

  // Explicit live bbox overrides radius calculation cleanly
  const explicitArea = {
    mode: "pace",
    centerLon: -112.95,
    centerLat: 37.25,
    radiusMi: 35,
    polygonBbox: [-114, 37, -110, 41],
    selectedStates: ["UT"],
    explicitBbox: [-113.2, 37.1, -112.1, 37.9],
  };
  assert.deepEqual(getActiveAreaBbox(explicitArea), [-113.2, 37.1, -112.1, 37.9]);
});

test("parseStoreLaunchState and normalizeAreaUpdatedPayload handle ?view=store&embed=drawer and live area-updated sync", () => {
  const drawerLaunch = parseStoreLaunchState(
    "?view=store&embed=drawer&intent=3d&innerRadius=12&outerRadius=40&outerEnabled=true&lat=37.25&lon=-112.95"
  );
  assert.equal(drawerLaunch.view, "store");
  assert.equal(drawerLaunch.embed, "drawer");
  assert.equal(drawerLaunch.step, 2);
  assert.equal(drawerLaunch.intent, "3d");
  assert.equal(drawerLaunch.areaMode, "pace");
  assert.equal(drawerLaunch.innerRadiusMiles, 12);
  assert.equal(drawerLaunch.outerRadiusMiles, 40);
  assert.equal(drawerLaunch.outerEnabled, true);
  assert.deepEqual(drawerLaunch.center, [-112.95, 37.25]);

  const paceUpdate = normalizeAreaUpdatedPayload({
    type: "nosignal:area-updated",
    areaMode: "pace",
    center: [-112.95, 37.25],
    innerRadiusMiles: 15,
    outerRadiusMiles: 50,
    innerBbox: [-113.2, 37.05, -112.7, 37.45],
    outerBbox: [-113.8, 36.55, -112.1, 37.95],
    bbox: [-113.8, 36.55, -112.1, 37.95],
    areaKm2: 1820,
  });
  assert.ok(paceUpdate);
  assert.equal(paceUpdate.areaMode, "pace");
  assert.equal(paceUpdate.innerRadiusMiles, 15);
  assert.equal(paceUpdate.outerRadiusMiles, 50);
  assert.deepEqual(paceUpdate.innerBbox, [-113.2, 37.05, -112.7, 37.45]);
  assert.deepEqual(paceUpdate.outerBbox, [-113.8, 36.55, -112.1, 37.95]);
  assert.equal(paceUpdate.areaKm2, 1820);

  const outerDisabledUpdate = normalizeAreaUpdatedPayload({
    type: "nosignal:area-updated",
    areaMode: "pace",
    center: [-119.59, 37.75],
    innerRadiusMiles: 10,
    outerRadiusMiles: 0,
  });
  assert.ok(outerDisabledUpdate);
  assert.equal(outerDisabledUpdate.outerEnabled, false);
  assert.equal(outerDisabledUpdate.outerRadiusMiles, null);
});

test("Hero 3D Slice evaluates concentric Inner + Outer PACE rings, auto-enables 1m LiDAR UHD, and builds multi-ring Bullseye payloads", () => {
  const zionConfig = {
    preset: "hero-3d",
    areaMode: "pace",
    centerLon: -112.95,
    centerLat: 37.25,
    innerRadiusMi: 12,
    outerRadiusMi: 40,
    outerEnabled: true,
    selectedStates: ["UT"],
  };

  const evalRes = evaluateConcentricPaceAreas(SAMPLE_CATALOG, zionConfig, new Set());
  assert.equal(evalRes.hasInnerUhdPacks, true);
  assert.ok(evalRes.outerBbox !== null);
  assert.ok(evalRes.outerAreaKm2 > evalRes.innerAreaKm2 * 5);

  const { innerLayers, outerLayers } = buildPresetLayerSets("hero-3d", evalRes.hasInnerUhdPacks, true);
  assert.ok(innerLayers.has("terrain_uhd"));
  assert.ok(innerLayers.has("terrain_base"));
  assert.ok(innerLayers.has("imagery"));
  assert.ok(innerLayers.has("streets"));
  assert.ok(innerLayers.has("trails"));
  assert.ok(innerLayers.has("pois"));
  assert.ok(outerLayers.has("terrain_base"));
  assert.ok(outerLayers.has("streets"));
  assert.ok(outerLayers.has("routing"));
  assert.ok(outerLayers.has("addresses"));

  const sel = computeConcentricSelection(
    evalRes,
    zionConfig,
    innerLayers,
    outerLayers,
    true,
    100_000_000_000,
    500_000_000_000
  );

  // Deduplicated net-new packs across Inner + Outer (terrain_base + terrain_uhd + imagery + streets + trails + pois + ut routing + us_highways + addresses = 9)
  assert.equal(sel.netNewPacks.length, 9);
  assert.ok(sel.innerEstimatedBytes > 0);
  assert.ok(sel.outerEstimatedBytes > 0);
  assert.equal(sel.estimatedBytes, sel.innerEstimatedBytes + sel.outerEstimatedBytes);
  assert.ok(sel.estimatedBytes < sel.fullBytes);
  assert.equal(sel.hasSliceableSelected, true);

  // Verify multi-ring Bullseye payload for terrain_base (Inner 12 mi z0-15 + Outer 40 mi z0-13)
  const terrainPlan = sel.packPlans.find((p) => p.layerId === "terrain_base");
  assert.ok(terrainPlan);
  assert.equal(terrainPlan.scope, "both");
  assert.equal(terrainPlan.rings.length, 2);
  assert.deepEqual(terrainPlan.rings[0], { radius_mi: 12, min_zoom: 0, max_zoom: 15 });
  assert.deepEqual(terrainPlan.rings[1], { radius_mi: 40, min_zoom: 0, max_zoom: 13 });

  const pullBody = buildSliceRequestBody(terrainPlan, zionConfig, evalRes.effectiveBbox, null, true);
  assert.equal(pullBody.output_filename, "slice_nosignal_terrain_us_ut_2026-12.zim");
  assert.equal(pullBody.bullseye.length, 1);
  assert.equal(pullBody.bullseye[0].rings.length, 2);

  // Verify Inner-only 1m LiDAR UHD ring (12 mi z14-17)
  const uhdPlan = sel.packPlans.find((p) => p.layerId === "terrain_uhd");
  assert.ok(uhdPlan);
  assert.equal(uhdPlan.scope, "inner");
  assert.deepEqual(uhdPlan.rings, [{ radius_mi: 12, min_zoom: 14, max_zoom: 17 }]);

  // Verify live /api/remote/slice/estimate override updates exactEstimateCount and bytes
  const liveOverrides = new Map([[terrainPlan.estimateKey, 24_000_000]]);
  const selWithLive = computeConcentricSelection(
    evalRes,
    zionConfig,
    innerLayers,
    outerLayers,
    true,
    100_000_000_000,
    500_000_000_000,
    liveOverrides
  );
  assert.equal(selWithLive.exactEstimateCount, 1);
  const updatedTerrain = selWithLive.packPlans.find((p) => p.layerId === "terrain_base");
  assert.equal(updatedTerrain?.estimatedBytes, 24_000_000);
  assert.equal(updatedTerrain?.exactEstimate, true);
});

test("Lightweight Topo selects single ring without Imagery/UHD and is much smaller than Hero 3D Slice", () => {
  const heroConfig = {
    preset: "hero-3d",
    areaMode: "pace",
    centerLon: -112.95,
    centerLat: 37.25,
    innerRadiusMi: 12,
    outerRadiusMi: 40,
    outerEnabled: true,
    selectedStates: ["UT"],
  };
  const topoConfig = {
    ...heroConfig,
    preset: "lightweight-topo",
    outerEnabled: false,
  };

  const heroEval = evaluateConcentricPaceAreas(SAMPLE_CATALOG, heroConfig, new Set());
  const heroSets = buildPresetLayerSets("hero-3d", heroEval.hasInnerUhdPacks, true);
  const heroSel = computeConcentricSelection(
    heroEval,
    heroConfig,
    heroSets.innerLayers,
    heroSets.outerLayers,
    true,
    100_000_000_000,
    500_000_000_000
  );

  const topoEval = evaluateConcentricPaceAreas(SAMPLE_CATALOG, topoConfig, new Set());
  const topoSets = buildPresetLayerSets("lightweight-topo", topoEval.hasInnerUhdPacks, false);
  assert.equal(topoEval.outerBbox, null);
  assert.ok(topoSets.innerLayers.has("terrain_base"));
  assert.ok(topoSets.innerLayers.has("streets"));
  assert.ok(topoSets.innerLayers.has("trails"));
  assert.ok(topoSets.innerLayers.has("pois"));
  assert.ok(!topoSets.innerLayers.has("imagery"));
  assert.ok(!topoSets.innerLayers.has("terrain_uhd"));
  assert.equal(topoSets.outerLayers.size, 0);

  const topoSel = computeConcentricSelection(
    topoEval,
    topoConfig,
    topoSets.innerLayers,
    topoSets.outerLayers,
    true,
    100_000_000_000,
    500_000_000_000
  );

  assert.equal(topoSel.outerEstimatedBytes, 0);
  assert.ok(topoSel.estimatedBytes < heroSel.estimatedBytes);

  // Area without 1m LiDAR UHD (Florida) should not auto-select terrain_uhd in Hero 3D Slice
  const flEval = evaluateConcentricPaceAreas(
    SAMPLE_CATALOG,
    { ...heroConfig, centerLon: -81.7, centerLat: 28.1, selectedStates: ["FL"] },
    new Set()
  );
  assert.equal(flEval.hasInnerUhdPacks, false);
  const flSets = buildPresetLayerSets("hero-3d", flEval.hasInnerUhdPacks, true);
  assert.ok(!flSets.innerLayers.has("terrain_uhd"));
});

test("only tile-pyramid packs (terrain, terrain_uhd, imagery, streets, marine) are sliced via .zim.idx; trails/pois/routing/addresses/boundaries/landcover/ham/apps ALWAYS download whole", () => {
  const flBounds = [-87.63, 24.52, -80.03, 31.0];
  const flCatalog = [
    {
      filename: "nosignal_terrain_us_fl_2026-12.zim",
      project: "terrain",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 900_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_terrain_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_terrain_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_imagery_us_fl_z13_2026-12.zim",
      project: "imagery",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 1_400_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_imagery_us_fl_z13_2026-12.zim",
      idx_url: "https://packs.example/nosignal_imagery_us_fl_z13_2026-12.zim.idx",
    },
    {
      filename: "nosignal_streets_us_fl_2026-12.zim",
      project: "streets",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 310_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_streets_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_streets_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_marine_us_fl_2026-12.zim",
      project: "marine",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 220_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_marine_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_marine_us_fl_2026-12.zim.idx",
    },
    // Non-tile packs that STILL carry sliceable:true + idx_url in R2 catalog must NEVER be sliced!
    {
      filename: "nosignal_trails_fed_us_fl_2026-12.zim",
      project: "trails",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 14_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_trails_fed_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_trails_fed_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_trails_osm_us_fl_2026-12.zim",
      project: "trails",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 22_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_trails_osm_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_trails_osm_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_pois_core_us_fl_2026-12.zim",
      project: "pois",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 9_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_pois_core_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_pois_core_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_pois_osm_us_fl_2026-12.zim",
      project: "pois",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 16_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_pois_osm_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_pois_osm_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_routing_us_fl_2026-12.zim",
      project: "routing",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 215_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_routing_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_routing_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_addresses_us_fl_2026-12.zim",
      project: "addresses",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 71_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_addresses_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_addresses_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_lands_us_fl_2026-12.zim",
      project: "boundaries",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 18_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_lands_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_lands_us_fl_2026-12.zim.idx",
    },
    {
      filename: "nosignal_landcover_us_fl_2026-12.zim",
      project: "landcover",
      state_code: "FL",
      bounds: flBounds,
      size_bytes: 25_000_000,
      sliceable: true,
      url: "https://packs.example/nosignal_landcover_us_fl_2026-12.zim",
      idx_url: "https://packs.example/nosignal_landcover_us_fl_2026-12.zim.idx",
    },
    {
      filename: "ham_callsigns_na.zim",
      project: "ham",
      size_bytes: 25_000_000,
      sliceable: true,
      url: "https://packs.example/ham_callsigns_na.zim",
      idx_url: "https://packs.example/ham_callsigns_na.zim.idx",
    },
    {
      filename: "openmapzim_viewer.zim",
      project: "apps",
      size_bytes: 422_000,
      sliceable: true,
      url: "https://packs.example/openmapzim_viewer.zim",
      idx_url: "https://packs.example/openmapzim_viewer.zim.idx",
    },
  ];

  // Verify tile-pyramid gate directly
  for (const p of flCatalog.slice(0, 4)) {
    assert.equal(isTilePyramidSliceablePack(p), true, `${p.filename} should be tile-sliceable`);
    assert.equal(canRemoteSlicePack(p), true, `${p.filename} should be remote-sliceable`);
  }
  for (const p of flCatalog.slice(4)) {
    assert.equal(isTilePyramidSliceablePack(p), false, `${p.filename} MUST NOT be tile-sliceable`);
    assert.equal(canRemoteSlicePack(p), false, `${p.filename} MUST NOT be remote-sliceable`);
    const est = estimatePackBytesForArea(p, "pace", [-82.0, 27.5, -81.0, 28.5]);
    assert.equal(est.sliced, false);
    assert.equal(est.bytes, p.size_bytes);
  }

  // Verify concentric Hero 3D + all extra layers partition cleanly into slicePlans vs fullPackFilenames
  const flConfig = {
    preset: "hero-3d",
    areaMode: "pace",
    centerLon: -81.5,
    centerLat: 28.1,
    innerRadiusMi: 12,
    outerRadiusMi: 40,
    outerEnabled: true,
    selectedStates: ["FL"],
  };
  const allLayers = new Set([
    "terrain_base",
    "imagery",
    "streets",
    "marine",
    "trails",
    "pois",
    "routing",
    "addresses",
    "boundaries",
    "landcover",
    "ham",
    "apps",
  ]);
  const flEval = evaluateConcentricPaceAreas(flCatalog, flConfig, new Set());
  const flSel = computeConcentricSelection(
    flEval,
    flConfig,
    allLayers,
    new Set(["terrain_base", "streets", "routing", "addresses"]),
    true,
    100_000_000_000,
    500_000_000_000
  );

  const { slicePlans, fullPackFilenames } = partitionDownloadPlans(flSel.packPlans, true, "pace");
  const slicedNames = slicePlans.map((p) => p.pack.filename).sort();
  assert.deepEqual(slicedNames, [
    "nosignal_imagery_us_fl_z13_2026-12.zim",
    "nosignal_marine_us_fl_2026-12.zim",
    "nosignal_streets_us_fl_2026-12.zim",
    "nosignal_terrain_us_fl_2026-12.zim",
  ]);
  for (const expectedFull of [
    "nosignal_trails_fed_us_fl_2026-12.zim",
    "nosignal_trails_osm_us_fl_2026-12.zim",
    "nosignal_pois_core_us_fl_2026-12.zim",
    "nosignal_pois_osm_us_fl_2026-12.zim",
    "nosignal_routing_us_fl_2026-12.zim",
    "nosignal_addresses_us_fl_2026-12.zim",
    "nosignal_lands_us_fl_2026-12.zim",
    "nosignal_landcover_us_fl_2026-12.zim",
    "ham_callsigns_na.zim",
    "openmapzim_viewer.zim",
  ]) {
    assert.ok(
      fullPackFilenames.includes(expectedFull),
      `${expectedFull} MUST route to /api/mesh/quickstart whole-pack download`
    );
  }
});

test("marinezim_s102_uhd_* / marine-uhd PACE slicing requests maxZoom=18 (capturing z16-z17) when idx_url is present", () => {
  const s102UhdPack = {
    filename: "marinezim_s102_uhd_us_gulf_20261214.zim",
    title: "US Gulf Coast 1m S-102 UHD Bathymetry",
    layer_type: "marine-s102-uhd",
    state_code: "FL",
    bounds: [-97.8, 24.3, -80.0, 31.0],
    size_bytes: 1_980_000_000,
    sliceable: true,
    url: "https://packs.example/marinezim_s102_uhd_us_gulf_20261214.zim",
    idx_url: "https://packs.example/marinezim_s102_uhd_us_gulf_20261214.zim.idx",
  };

  assert.equal(isMarineUhdPack(s102UhdPack), true);
  assert.equal(hasSpatialIndexUrl(s102UhdPack), true);
  assert.equal(isTilePyramidSliceablePack(s102UhdPack), true);
  assert.equal(canRemoteSlicePack(s102UhdPack), true);

  const ringSpec = ringsForLayerAndScope("marine", "inner", 12, 40, s102UhdPack);
  assert.equal(ringSpec.maxZoom, 18);
  assert.deepEqual(ringSpec.rings, [{ radius_mi: 12, min_zoom: 0, max_zoom: 18 }]);

  const tampaConfig = {
    preset: "custom",
    areaMode: "pace",
    centerLon: -82.75,
    centerLat: 27.61,
    innerRadiusMi: 12,
    outerRadiusMi: 40,
    outerEnabled: false,
    selectedStates: ["FL"],
  };
  const evalRes = evaluateConcentricPaceAreas([s102UhdPack], tampaConfig, new Set());
  const sel = computeConcentricSelection(
    evalRes,
    tampaConfig,
    new Set(["marine"]),
    new Set(),
    true,
    100_000_000_000,
    500_000_000_000
  );

  assert.equal(sel.packPlans.length, 1);
  const plan = sel.packPlans[0];
  assert.equal(plan.sliceable, true);
  assert.equal(plan.maxZoom, 18);
  assert.deepEqual(plan.rings, [{ radius_mi: 12, min_zoom: 0, max_zoom: 18 }]);
  assert.ok(
    plan.estimatedBytes < s102UhdPack.size_bytes * 0.25,
    `Expected compact coastal slice estimate, got ${plan.estimatedBytes}`
  );

  const { slicePlans, fullPackFilenames } = partitionDownloadPlans(sel.packPlans, true, "pace");
  assert.equal(slicePlans.length, 1);
  assert.equal(fullPackFilenames.length, 0);

  const pullBody = buildSliceRequestBody(plan, tampaConfig, evalRes.effectiveBbox, null, true);
  assert.equal(pullBody.max_zoom, 18);
  assert.equal(pullBody.bullseye[0].rings[0].max_zoom, 18);
  assert.equal(pullBody.source.idx_presigned_url, s102UhdPack.idx_url);
});

test("marinezim_* NOAA ENC packs with idx_url: null/empty are NOT sliceable and report honest full-pack byte estimates", () => {
  const gulfEncNoIdx = {
    filename: "marinezim_us_gulf_20261214.zim",
    title: "NOAA ENC US Gulf Coast",
    project: "marine",
    state_code: "FL",
    bounds: [-97.8, 25.8, -82.5, 31.0],
    size_bytes: 1_850_000_000,
    sliceable: true, // Even if catalog flag is stale/true, missing idx_url must force full-pack!
    url: "https://packs.example/marinezim_us_gulf_20261214.zim",
    idx_url: null,
  };
  const flKeysEncBlankIdx = {
    filename: "marinezim_us_se_fl_keys_20261214.zim",
    title: "NOAA ENC US Southeast & Florida Keys",
    project: "marine",
    state_code: "FL",
    bounds: [-83.6, 24.3, -79.8, 28.6],
    size_bytes: 1_750_000_000,
    url: "https://packs.example/marinezim_us_se_fl_keys_20261214.zim",
    idx_url: "   ",
  };

  for (const encPack of [gulfEncNoIdx, flKeysEncBlankIdx]) {
    assert.equal(hasSpatialIndexUrl(encPack), false);
    assert.equal(isTilePyramidSliceablePack(encPack), false);
    assert.equal(canRemoteSlicePack(encPack), false);
    const est = estimatePackBytesForArea(encPack, "pace", [-82.95, 27.4, -82.55, 27.8]);
    assert.equal(est.sliced, false);
    assert.equal(est.bytes, encPack.size_bytes);
  }

  const tampaConfig = {
    preset: "custom",
    areaMode: "pace",
    centerLon: -82.75,
    centerLat: 27.61,
    innerRadiusMi: 12,
    outerRadiusMi: 40,
    outerEnabled: false,
    selectedStates: ["FL"],
  };
  const evalRes = evaluateConcentricPaceAreas(
    [gulfEncNoIdx, flKeysEncBlankIdx],
    tampaConfig,
    new Set()
  );
  const sel = computeConcentricSelection(
    evalRes,
    tampaConfig,
    new Set(["marine"]),
    new Set(),
    true,
    100_000_000_000,
    500_000_000_000
  );

  // Honest full-pack total: 1.85 GB + 1.75 GB = 3.60 GB (NOT a misleading ~182 MB slice estimate!)
  assert.equal(sel.estimatedBytes, 3_600_000_000);
  assert.equal(sel.fullBytes, 3_600_000_000);
  assert.equal(sel.hasSliceableSelected, false);

  const { slicePlans, fullPackFilenames } = partitionDownloadPlans(sel.packPlans, true, "pace");
  assert.equal(slicePlans.length, 0);
  assert.deepEqual(fullPackFilenames.sort(), [
    "marinezim_us_gulf_20261214.zim",
    "marinezim_us_se_fl_keys_20261214.zim",
  ]);
});
