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
  desktop: {
    enabled: boolean
    autorun: boolean
    core_available: boolean
    data_dir: string
    resources?: {
      available: boolean
      recommended_workers: number
      available_memory_gib: number
      total_memory_gib: number
      cpu_percent: number
      logical_cpus: number
      memory_tight: boolean
      reason?: string
    }
  }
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
  excluded_protocols: string[]
  purity_enabled: boolean
  purity_threshold: number
  purity_filter_enabled: boolean
  purity_workers: number
  purity_delay_screen: boolean
  cloudflare_enabled: boolean
  cloudflare_ig_enabled: boolean
  linuxdo_purity_threshold: number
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
