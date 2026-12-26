export interface Source {
  node_count?: number
  managed_name?: boolean
  updated_at?: string
  id: string
  name?: string
  enabled: boolean
  source_kind: 'nodes' | 'subscription'
  url: string
}

export interface Config {
  subscriptions: Source[]
  subscription_url: string
  v2rayn_subscription_url: string
  subscription_api_auth: { cookie_name: string; cookie_value: string }
  score_ingest_api_auth: { header_name: string; token: string }
  check_front: { configured: boolean; name?: string; type?: string; server?: string; port?: number }
  check_front_enabled: boolean
  connectivity_enabled: boolean
  exit_policy: 'fixed' | 'subnet' | 'any'
  exit_verification: 'strict' | 'relaxed' | 'optional'
  exit_dedup_enabled: boolean
  connectivity_url: string
  connectivity_timeout_ms: number
  connectivity_rounds: number
  connectivity_batch_size: number
  connectivity_skip_keywords: string[]
  available_countries: Record<string, string>
  included_countries: string[]
  front_scope: 'all' | 'country' | 'keyword'
  front_countries: string[]
  front_keywords: string[]
  available_protocols: string[]
  exit_sites?: Record<string, string[]>
  ipinfo_configured?: boolean
  excluded_protocols: string[]
  purity_enabled: boolean
  purity_threshold: number
  purity_filter_enabled: boolean
  purity_workers: number
  purity_delay_screen: boolean
  purity_attr_mode?: 'shadow' | 'dual_track' | 'exit_only'
  attribute_ttl_hours?: number
  attribute_filter_enabled?: boolean
  attribute_require_residential?: boolean
  attribute_forbid_broadcast?: boolean
  attribute_group_enabled?: boolean
  decision_retention_runs?: number
  ini_url: string
  subconverter_base: string
  output_path: string
  interval_seconds: number
  min_interval_seconds: number
  execution_start: string
  execution_end: string
  notify_enabled: boolean
  wechat_webhook: string
  fetch_proxy_url: string
  fetch_direct_fallback: boolean
  min_nodes_per_subscription: number
}

export interface PurityIssue {
  ip_only?: boolean
  name: string
  reason: string
  exit_ip?: string | null
  retries?: number
  outcome?: string
  cooldown?: { reason: string; seconds: number } | null
  failures?: {
    attempt: number
    stage: string
    reason: string
    status: number | null
    exit_ip?: string | null
    error: string
    response?: string
    retry_after?: string
    wait_seconds?: number
    global_seconds?: number
  }[]
}

export interface Report {
  kind?: string
  started_at: string
  finished_at?: string
  duration_seconds?: number
  ok: boolean
  error?: string
  failed_step?: string
  proxies_out?: number
  ordinary_nodes_out?: number
  static_nodes_out?: number
  backend_total?: number
  sources_total?: number
  sources_ok?: number
  sources_failed_count?: number
  sources_failed?: { source: string; error: string }[]
  purity_error_groups?: { reason: string; count: number }[]
  purity_error_nodes?: number
  exit_error_groups?: { reason: string; count: number }[]
  exit_error_nodes?: number
  exit_lookup_total?: number
  exit_ipquery_success?: number
  exit_ipinfo_requests?: number
  exit_ipinfo_success?: number
  exit_site_stats?: Record<string, Record<string, number>>
  cn_exit_attempted?: number
  cn_exit_recovered?: number
  exit_trace_success?: number
  exit_ipsb_success?: number
  exit_lookup_failed?: number
  exit_missing_ip?: number
  exit_missing_country?: number
  cf_error_groups?: { reason: string; count: number }[]
  cf_error_nodes?: number
  ig_error_groups?: { reason: string; count: number }[]
  ig_error_nodes?: number
  source_routes?: { id: string; route: string }[]
  included_countries?: string[]
  total_in?: number
  country_kept?: number
  country_unknown?: number
  country_review_kept?: number
  country_recovered?: number
  country_corrected?: number
  country_not_selected?: number
  country_unresolved?: number
  internal_server_kept?: number
  dedup_kept?: number
  prefilter_kept?: number
  protocol_input?: number
  protocol_kept?: number
  connectivity_enabled?: boolean
  connectivity_passed?: number
  connectivity_retested?: number
  connectivity_recovered?: number
  exit_history_kept?: number
  fixed_exit_kept?: number
  exit_verification?: Config['exit_verification']
  exit_policy?: Config['exit_policy']
  exit_dedup_enabled?: boolean
  exit_unverified_count?: number
  exit_dedup_kept?: number
  rejection_counts?: Record<string, number>
  review_id?: string
  rejections?: Record<string, string[]>
  purity_delay_screen?: boolean
  connectivity_batch_size?: number
  connectivity_batches?: number
  connectivity_batch_max?: number
  connectivity_batch_errors?: number
  connectivity_direct_sampled?: number
  connectivity_direct_successes?: number[]
  step_timings?: Record<string, number>
  check_timings?: Record<string, number>
  purity_filter_kept?: number
  attribute_filter_kept?: number
  renamed_keyword_kept?: number
  chain_dependency_kept?: number
  excluded_protocols?: string[]
  [field: string]: unknown
}

export interface Status {
  running: boolean
  next_run?: string
  runs_started: number
  runs_skipped_overlap: number
  last_error?: string
  last_run?: Report
  current_run?: {
    elapsed_seconds: number
    estimated_total_seconds?: number
    estimate_basis: string
    phase: string
    completed_units: number
    total_units: number
    run_id?: string
    total_nodes?: number
    completed_nodes?: number
    connectivity_samples?: number | null
    remaining_nodes?: number
    can_finish?: boolean
    can_cancel?: boolean
    cancel_requested?: boolean
    finish_requested?: boolean
  }
}

export interface RunMetrics {
  unique_exit_ips?: number
  unique_ips?: number
  ippure_requests_total?: number
  requests?: number
  coalesced_count?: number
  coalesced?: number
  cache_hits?: number
  rate_limited_count?: number
  http_429?: number
  total_in?: number
  proxies_out?: number
  [key: string]: number | string | boolean | null | undefined
}

export interface FunnelStage {
  stage: string
  label: string
  input: number
  kept: number
  rejected: number
}

export interface FunnelResponse {
  run_id: string
  mode: string
  stages: FunnelStage[]
}

export interface FinishPreviewResponse {
  running: boolean
  completed_nodes: number
  total_nodes: number
  skipped_nodes: number
  previous_published_proxies: number
  guard_risk: boolean
  warning?: string | null
}

export interface ExitAttributeRow {
  ip: string
  ip_family?: 'ipv4' | 'ipv6' | null
  score?: number | null
  score_checked_at?: string | null
  score_fresh?: boolean
  country?: string | null
  attr_status?: AttrStatus | string | null
  is_residential?: boolean | null
  is_broadcast?: boolean | null
  asn?: number | null
  as_organization?: string | null
  checked_at?: string | null
  expires_at?: string | null
  updated?: string | null
  sources: string[]
  names: string[]
}

export interface ExitAttributesResponse {
  items: ExitAttributeRow[]
  total: number
  page: number
  size: number
  countries: string[]
}

export interface ClearAttributesPreview {
  scope: 'ip' | 'expired' | 'all'
  affected_exits: number
  affected_score_rows: number
  affected_attribute_rows: number
  affected_history_nodes: number
}

export interface ClearAttributesResult {
  ok: boolean
  error?: string
  cleared_scores: number
  cleared_attributes: number
  cleared_history: number
}

export interface PolicyPreviewRequest {
  purity_enabled?: boolean
  purity_attr_mode?: 'shadow' | 'dual_track' | 'exit_only'
  purity_filter_enabled?: boolean
  purity_threshold?: number
  attribute_filter_enabled?: boolean
  attribute_require_residential?: boolean
  attribute_forbid_broadcast?: boolean
  attribute_group_enabled?: boolean
}

export interface PolicyPreviewGroup {
  name: string
  current_count: number
  projected_count: number
  emptied: boolean
}

export interface PolicyPreviewResponse {
  has_baseline: boolean
  run_id?: string | null
  current_published_count: number
  projected_published_count: number
  added_nodes: string[]
  removed_nodes: string[]
  groups: PolicyPreviewGroup[]
  guard_warning?: string | null
}

export interface RunSummary {
  run_id: string
  kind: 'full' | 'exit_only' | 'reapply' | string
  mode: 'dual_track' | 'shadow' | 'exit_only' | string
  started_at: string
  finished_at?: string | null
  ok: boolean
  early_finish: boolean
  publish_version?: string | null
  metrics?: RunMetrics | null
}

export interface RunsResponse {
  items: RunSummary[]
}

export type DecisionRole = 'winner' | 'standby' | 'rejected'
export type NodeRoleFilter = 'all' | DecisionRole | 'ip_mismatch' | 'attr_incomplete'
export type TriStateFilter = 'all' | 'true' | 'false' | 'unknown'
export type AttrStatus = 'valid' | 'partial' | 'expired' | 'failed' | 'disabled' | 'ip_mismatch'

export interface CachedScore {
  score: number
  checked_at: string
  fresh: boolean
}

export interface NodeListItem {
  delay_ms?: number | null
  connectivity_passed?: boolean | null
  config_id: string
  display_name: string
  protocol: string
  server_masked: string
  exit_ip: string | null
  ip_family: 'ipv4' | 'ipv6' | null
  exit_status: string
  country_code: string | null
  purity_score: number | null
  purity_source: 'current' | 'daily' | 'history' | 'expired_cache' | 'ipquery_fallback' | 'none' | string | null
  cached_score?: CachedScore
  attr_status: AttrStatus | string | null
  is_residential: boolean | null
  is_broadcast: boolean | null
  asn: number | null
  as_organization: string | null
  network_source?: string | null
  decision_role: DecisionRole
  standby_rank: number | null
  reject_stage: string | null
  reject_reason: string | null
  tie_break_basis: string | null
  assigned_groups: string[]
  source_count: number
  has_mcii_source: boolean
}

export interface NodesFacets {
  by_role: Record<string, number>
  by_source?: Array<{ source_id: string } & Record<NodeRoleFilter, number>>
  by_attr_status: Record<string, number>
  countries: { code: string; count: number }[]
}

export interface NodesListResponse {
  run_id: string | null
  mode: string | null
  total: number
  page: number
  size: number
  facets: NodesFacets
  items: NodeListItem[]
}

export interface ExitObservation {
  id?: number
  site_url: string
  source_group: string
  round_no: number
  observed_ip: string | null
  ip_family: 'ipv4' | 'ipv6' | null
  status: string
  error_detail?: string | null
  observed_at?: string | null
}

export interface NodePeer {
  config_id: string
  display_name: string
  protocol: string
  decision_role: DecisionRole
  standby_rank: number | null
  successes?: number | null
  attempts?: number | null
  delay_ms?: number | null
  exit_elapsed_ms?: number | null
  purity_score?: number | null
  tie_break_basis?: string | null
}

export interface NodeSourceRef {
  source_id: string
  source_type: string
  source_origin: 'local_measured' | 'upstream_mcii' | string
  alias_name: string
  upstream_exit_ip?: string | null
  imported_at?: string | null
}

export interface NodeProbeInfo {
  probe_id?: string | null
  chain_id?: string | null
  front_chain?: string[]
  front_config_id?: string | null
  front_display_name?: string | null
  core_version?: string | null
  ip_family?: 'ipv4' | 'ipv6' | null
  exit_only?: boolean
  connectivity_skipped?: boolean
  targets?: Array<{
    host: string
    retest?: boolean
    attempts: number
    successes: number
    required: number
    failures: Record<string, number>
  }>
  attempts?: number
  successes?: number
  delay_ms?: number | null
  exit_elapsed_ms?: number | null
  connected?: boolean
  error_reason?: string | null
}

export interface NodeRetest {
  connected: boolean
  delay_ms: number | null
  targets: NonNullable<NodeProbeInfo['targets']>
}

export interface NodeDetailResponse {
  run_id: string
  mode: string
  evidence_started_at?: string | null
  node: NodeListItem & {
    winner_config_id?: string | null
    front_config_id?: string | null
    transport?: string | null
  }
  exit: {
    exit_ip: string | null
    ip_family: 'ipv4' | 'ipv6' | null
    exit_status: string
    exit_group_key?: string | null
    observations: ExitObservation[]
  }
  purity: {
    fraud_score: number | null
    source: NodeListItem['purity_source']
    cached_score?: CachedScore
    in_low_purity_group: boolean
    threshold: number | null
  }
  attributes: {
    source: string | null
    status: AttrStatus | string | null
    is_residential: boolean | null
    is_broadcast: boolean | null
    asn: number | null
    as_organization: string | null
    network_source?: string | null
    country_code: string | null
    checked_at?: string | null
    expires_at?: string | null
    error_reason?: string | null
  }
  probe: NodeProbeInfo | null
  group_peers: NodePeer[]
  sources: NodeSourceRef[]
}

export interface Result {
  ok: boolean
  error?: string
  note?: string
  run_started?: boolean
  saved_only?: boolean
  outside_execution_window?: boolean
  next_run?: string
  added_subscriptions?: number
  imported_nodes?: number
  skipped_entries?: number
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

export async function api<ResponseType = Result>(path: string, method = 'GET', data?: unknown): Promise<ResponseType> {
  const response = await fetch(`/api/${path}`, {
    method,
    credentials: 'same-origin',
    headers: {
      'X-Requested-With': 'XMLHttpRequest',
      ...(data !== undefined && { 'Content-Type': 'application/json' })
    },
    body: JSON.stringify(data)
  })
  const result = await response.json().catch(() => null)
  if (response.status === 401 && location.origin === 'https://xiuyuan.9527653.xyz') {
    location.replace('/admin')
  }
  if (!response.ok || !result) {
    const reason = result?.errors?.join('，') || result?.detail
    const message = reason === 'subscription already exists' ? '该来源已存在，请检查后再保存。'
      : typeof reason === 'string' ? reason : `服务请求失败（${response.status}）`
    throw new ApiError(response.status, message)
  }
  return result
}

export function runStartedText(result: Result, message: string) {
  return result.note ? `${message}。${result.note}` : message
}

export function resultText(result: Result, action: string) {
  if (!result.ok) return result.error === 'a round is already running' ? '已有任务在执行' : result.error || '操作失败'
  if (result.saved_only) return `${action}，下轮生效`
  if (result.run_started) return runStartedText(result, `${action}，已启动检测`)
  if (result.outside_execution_window) return `${action}，当前不在执行时段内，下次执行 ${result.next_run || '待安排'}`
  return `${action}，当前任务结束后于下轮生效`
}

export function formatDuration(seconds?: number | null) {
  if (seconds == null) return '—'
  const rounded = Math.round(seconds)
  return rounded < 60 ? `${rounded} 秒` : `${Math.floor(rounded / 60)} 分 ${rounded % 60} 秒`
}
