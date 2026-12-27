export type GuidedMode = "preset" | "regions" | "polygon_slice" | "data_hoarder";

export type StoreIntent = "default" | "3d";
export type StoreAreaMode = "pace" | "polygon" | "state";
export type StoreEmbedMode = "page" | "drawer";
export type DrawerPresetId = "hero-3d" | "lightweight-topo" | "custom";

export type PresetId =
  | "world_basemap"
  | "single_state_starter"
  | "regional_outdoors"
  | "coastal_mariner";

export type PreflightVerdict =
  | "ok"
  | "warning_low_headroom"
  | "blocked_storage_cap"
  | "blocked_insufficient_disk";

export type CheckedVia = "statvfs" | "win32_get_disk_free_space_ex" | "fallback";

export interface CatalogPack {
  filename: string;
  title?: string;
  region?: string;
  project?: string;
  category?: string;
  region_group?: string;
  state_code?: string | null;
  bbox?: [number, number, number, number] | null;
  bounds?: number[] | null;
  is_duplicate_pilot?: boolean;
  superseded_by?: string | null;
  sliceable?: boolean;
  sidecar_bytes?: number | null;
  size_bytes?: number;
  tiers?: string[];
  url?: string | null;
  idx_url?: string | null;
  blake3_root?: string;
  seeded_sites?: string[];
  layer_type?: string | null;
  layer_kind?: string | null;
  overlays_base_packs?: string[];
}

export interface LocalCatalogPack {
  archive_id?: string;
  filename?: string;
  title?: string;
  is_ui_pack?: boolean;
  viewer_url?: string | null;
  content_base?: string;
}

export interface LocalCatalogPayload {
  schema?: string;
  archive_count?: number;
  viewer_url?: string | null;
  packs?: LocalCatalogPack[];
  ui_packs?: LocalCatalogPack[];
}

export interface MeshSeed {
  site_name?: string;
  name?: string;
  label?: string;
  role?: string;
  endpoint_id?: string;
  relay_url?: string | null;
}

export interface HttpMirror {
  id?: string;
  label?: string;
  url?: string;
  priority?: number;
}

export interface BootstrapTransferPolicy {
  p2p_piece_size_bytes: number;
  wan_max_per_peer_inflight: number;
  lan_max_per_peer_inflight: number;
  lan_prefer_http_range: boolean;
  lan_max_rtt_ms: number;
  hybrid_r2_webseed_enabled: boolean;
  r2_range_chunk_bytes: number;
  r2_max_concurrent_streams: number;
  stall_timeout_s: number;
  allow_r2_for_metered: boolean;
}

export interface ClientVersionPolicy {
  latest: string;
  min_recommended: string;
  min_seed_gate: string;
  release_url?: string | null;
  manifest_url?: string | null;
  notes?: string | null;
}

export interface BootstrapClientVersions {
  mesh_node?: ClientVersionPolicy | null;
  map_ios?: ClientVersionPolicy | null;
  map_android?: ClientVersionPolicy | null;
}

export interface UpdateStatus {
  current_version: string;
  latest_version?: string | null;
  min_recommended_version?: string | null;
  min_seed_gate_version?: string | null;
  update_available: boolean;
  upgrade_recommended: boolean;
  upgrade_required: boolean;
  release_url?: string | null;
  manifest_url?: string | null;
  notes?: string | null;
  auto_update_enabled: boolean;
  restart_required: boolean;
  last_applied_version?: string | null;
  last_error?: string | null;
}

export interface BootstrapStatus {
  schema?: string;
  verified?: boolean;
  stale?: boolean;
  channel?: string;
  catalog_seq?: number;
  issued_at?: string;
  expires_at?: string;
  publisher_pubkey?: string;
  bootstrap_url?: string;
  dns_discovery_source?: string;
  dns_txt_record?: string | null;
  dns_txt_url?: string | null;
  dns_txt_pk_match?: boolean | null;
  mesh_seeds?: MeshSeed[];
  seed_gate?: { url?: string; enabled?: boolean; requires_token?: boolean } | null;
  http_mirrors?: HttpMirror[];
  catalog_url?: string | null;
  catalog_packs?: CatalogPack[];
  transfer_policy?: BootstrapTransferPolicy;
  client_versions?: BootstrapClientVersions | null;
  last_sync_at?: string | null;
  last_error?: string | null;
  refreshed?: boolean;
}

export interface PreflightResult {
  schema?: string;
  mode: GuidedMode;
  verdict: PreflightVerdict;
  can_start: boolean;
  pack_count: number;
  already_seeded_count: number;
  net_new_pack_count: number;
  selected_total_bytes: number;
  already_seeded_bytes: number;
  net_new_bytes: number;
  sidecar_overhead_bytes: number;
  temp_staging_bytes: number;
  total_required_bytes: number;
  storage_cap_bytes: number;
  disk_free_bytes: number;
  disk_total_bytes: number;
  safety_reserve_bytes: number;
  usable_disk_bytes: number;
  projected_free_after_bytes: number;
  checked_path?: string;
  checked_via?: CheckedVia;
  warnings: string[];
  remediation_hints: string[];
  excluded_pilot_duplicates: string[];
}

export interface AuthStatus {
  auth_enabled: boolean;
  authenticated: boolean;
  username: string;
  must_change_password: boolean;
  trust_mode?: "localhost_trusted" | "auth_required" | "auth_disabled";
  loopback_bound?: boolean;
}

export interface SyncJob {
  job_id: string;
  blake3_root?: string;
  filename?: string;
  size_bytes?: number;
  bytes_downloaded?: number;
  progress_pct?: number;
  throughput_kib_s?: number;
  phase?: string;
  status: string;
  error_code?: string | null;
  error_message?: string | null;
  peer_contributions?: Record<string, number>;
  path_kinds?: string[];
  verified?: boolean;
  started_at?: string;
  updated_at?: string;
}

export interface ItemMetadataV1 {
  schema?: string;
  filename: string;
  title?: string;
  description?: string;
  category?: string;
  tags?: string[];
  mime_type?: string;
  license?: string;
  author?: string;
  visibility?: "link_only" | "catalog";
  updated_at?: string;
}

export interface InventoryArchive {
  filename: string;
  title?: string;
  region?: string;
  project?: string;
  size_bytes?: number;
  blake3_root?: string;
  chunk_count?: number;
  verified_chunks?: number;
  idx_tile_count?: number | null;
  valid_zim_header?: boolean;
  complete?: boolean;
  mime_type?: string;
  file_kind?: string;
  description?: string;
  category?: string;
  tags?: string[];
  license?: string;
  author?: string;
  visibility?: "link_only" | "catalog" | string;
  ticket?: string;
  download_url?: string;
}

export interface InventoryPayload {
  archive_count?: number;
  verified_count?: number;
  archives?: InventoryArchive[];
}

export interface SummaryPayload {
  node?: {
    node_id?: string;
    short_id?: string;
    site_name?: string;
    peer_count?: number;
    connected_count?: number;
    archive_count?: number;
    uptime_seconds?: number;
  };
  data_shared?: {
    wan_upload_bytes?: number;
    wan_download_bytes?: number;
    lan_upload_bytes?: number;
    lan_download_bytes?: number;
  };
  quotas?: { daily_upload_limit_mib?: number };
  quota_usage?: { daily_upload_bytes?: number };
  effective_policy?: {
    network_mode?: string;
    relay_mode?: string;
    schedule_mode?: string;
    effective_upload_kib_s?: number;
    effective_download_kib_s?: number;
    max_storage_mib?: number;
  };
  storage?: {
    used_bytes?: number;
    max_storage_mib?: number;
    disk_free_bytes?: number;
    disk_total_bytes?: number;
    safety_reserve_bytes?: number;
    usable_disk_bytes?: number;
    checked_via?: CheckedVia;
  };
  ledbat?: {
    enabled?: boolean;
    target_rtt_ms?: number;
    observed_rtt_p50_ms?: number;
    backoff_active?: boolean;
    aimd_scale?: number;
  };
  metrics_db?: {
    engine?: string;
    flush_count?: number;
    degraded?: boolean;
    enospc_errors_total?: number;
  };
  swarm?: {
    active_swarms?: number;
    seeded_blobs_count?: number;
  };
}

export interface StatsPayload {
  endpoint_id?: string;
  site_name?: string;
  peers?: unknown[];
  storage_budget?: { used_bytes?: number; max_storage_mib?: number };
}

export interface SliceEstimateResult {
  status?: string;
  provider?: string;
  remote_zim_size_bytes: number;
  selected_tile_count: number;
  span_count: number;
  raw_tile_bytes: number;
  coalesced_transfer_bytes: number;
  overhead_bytes: number;
  savings_vs_full_zim_pct: number;
  quota_warning_15gb?: boolean;
}

export interface SliceInspectResult {
  status?: string;
  zim_filename?: string;
  remote_zim_size_bytes: number;
  tile_count: number;
  bounds?: [number, number, number, number] | null;
  region?: string | null;
  title?: string | null;
  tiers?: string[];
  idx_cache_hit?: boolean;
}
