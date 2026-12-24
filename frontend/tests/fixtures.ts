import type { Config, Status } from '@/api'

export function fixture(): Config {
  return {
    subscriptions: Array.from({ length: 11 }, (_, index) => ({
      id: `sub-${index}`,
      name: index === 1 ? '本地节点' : `线路 ${index}`,
      enabled: index !== 10,
      source_kind: index === 1 ? 'nodes' : 'subscription',
      url: index === 1 ? '{"password":"node-secret"}' : `https://user:pass@site${index}.example.org/sub?token=private-${index}`
    })),
    subscription_url: 'https://example.org/subscription/very-private/jay_filtered.yaml',
    v2rayn_subscription_url: '',
    subscription_api_auth: { cookie_name: 'clash_merge_source_auth', cookie_value: 'a'.repeat(43) },
    score_ingest_api_auth: { header_name: 'X-IPPure-Ingest-Token', token: 'b'.repeat(43) },
    check_front: { configured: false },
    check_front_enabled: false,
    front_scope: 'all',
    front_countries: [],
    front_keywords: [],
    connectivity_enabled: true,
    exit_policy: 'subnet',
    exit_verification: 'strict',
    exit_dedup_enabled: true,
    exit_sites: { 'IPv6 站点': ['https://api6.ipify.org'] },
    connectivity_url: 'https://example.org/test',
    connectivity_timeout_ms: 10000,
    connectivity_rounds: 3,
    connectivity_batch_size: 50,
    connectivity_skip_keywords: ['test'],
    available_countries: { US: '美国', KR: '韩国', JP: '日本', SG: '新加坡', HK: '香港', TW: '台湾', CN: '中国大陆', GB: '英国' },
    included_countries: [],
    available_protocols: ['ss', 'http'],
    excluded_protocols: [],
    purity_enabled: true,
    purity_filter_enabled: true,
    purity_threshold: 15,
    purity_workers: 2,
    purity_delay_screen: true,
    purity_attr_mode: 'shadow',
    attribute_ttl_hours: 24,
    attribute_filter_enabled: false,
    attribute_require_residential: false,
    attribute_forbid_broadcast: false,
    attribute_group_enabled: false,
    decision_retention_runs: 30,
    ini_url: 'https://example.org/rules.ini',
    subconverter_base: '',
    output_path: 'output/result.yaml',
    interval_seconds: 3600,
    min_interval_seconds: 300,
    execution_start: '08:00',
    execution_end: '23:59',
    notify_enabled: false,
    wechat_webhook: '',
    fetch_proxy_url: '',
    fetch_direct_fallback: true,
    min_nodes_per_subscription: 5
  }
}

export function idle(): Status {
  return { running: false, runs_started: 0, runs_skipped_overlap: 0 }
}

export function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status })
}
