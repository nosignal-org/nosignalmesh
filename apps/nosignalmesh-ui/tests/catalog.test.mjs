import test from "node:test";
import assert from "node:assert/strict";
import {
  CATEGORY_LABELS,
  CATEGORY_ORDER,
  inferCategory,
  inferSliceable,
} from "../src/lib/catalog.ts";

test("CATEGORY_ORDER and CATEGORY_LABELS include routing and addresses", () => {
  assert.ok(CATEGORY_ORDER.includes("routing"));
  assert.ok(CATEGORY_ORDER.includes("addresses"));
  assert.equal(CATEGORY_LABELS.routing, "Road Routing");
  assert.equal(CATEGORY_LABELS.addresses, "Street Addresses");
});

test("inferCategory and inferSliceable classify routing packs accurately", () => {
  const fromR2 = {
    filename: "nosignal_routing_us_ut_2026-12.zim",
    project: "routing",
    size_bytes: 120_000_000,
  };
  assert.equal(inferCategory(fromR2), "routing");
  assert.equal(inferSliceable(fromR2), false);

  const byLayerKind = {
    filename: "custom_graph_pack.zim",
    layer_kind: "routing",
  };
  assert.equal(inferCategory(byLayerKind), "routing");
  assert.equal(inferSliceable(byLayerKind), false);

  const explicitSliceable = {
    filename: "nosignal_routing_us_ut_2026-12.zim",
    project: "routing",
    sliceable: true,
  };
  assert.equal(inferSliceable(explicitSliceable), true);

  const bareFilename = { filename: "nosignal_routing_us_highways_2026-12.zim" };
  assert.equal(inferCategory(bareFilename), "routing");
  assert.equal(inferSliceable(bareFilename), false);
});

test("inferCategory and inferSliceable classify addresses packs accurately", () => {
  const fromR2 = {
    filename: "nosignal_addresses_us_ut_2026-12.zim",
    project: "addresses",
    size_bytes: 15_000_000,
  };
  assert.equal(inferCategory(fromR2), "addresses");
  assert.equal(inferSliceable(fromR2), false);

  const byLayerKind = {
    filename: "custom_addr_pack.zim",
    layer_kind: "addresses",
  };
  assert.equal(inferCategory(byLayerKind), "addresses");
  assert.equal(inferSliceable(byLayerKind), false);

  const explicitSliceable = {
    filename: "nosignal_addresses_us_ut_2026-12.zim",
    sliceable: true,
  };
  assert.equal(inferSliceable(explicitSliceable), true);
});

test("inferCategory classifies streets packs from both R2 ('streets') and local node ('streetzim')", () => {
  assert.equal(
    inferCategory({
      filename: "nosignal_streets_us_ut_2026-12.zim",
      project: "streets",
    }),
    "streets"
  );
  assert.equal(
    inferCategory({
      filename: "nosignal_streets_us_ut_2026-12.zim",
      project: "streetzim",
    }),
    "streets"
  );
  assert.equal(
    inferCategory({
      filename: "nosignal_streets_us_ut_2026-12.zim",
    }),
    "streets"
  );
});

test("inferCategory preserves terrain-uhd, marine-uhd, pois, boundaries, and landcover", () => {
  assert.equal(
    inferCategory({ filename: "nosignal_terrain_uhd_ut_zion_bryce.zim" }),
    "terrain-uhd"
  );
  assert.equal(
    inferCategory({ filename: "marinezim_s102_uhd_us_west.zim" }),
    "marine-uhd"
  );
  assert.equal(
    inferCategory({ filename: "nosignal_pois_us_ut_2026-12.zim", project: "pois" }),
    "pois"
  );
  assert.equal(
    inferCategory({ filename: "nosignal_lands_us_ut_2026-12.zim", project: "boundaries" }),
    "boundaries"
  );
  assert.equal(
    inferCategory({ filename: "nosignal_landcover_us_ut.zim", project: "landcover" }),
    "landcover"
  );
});
