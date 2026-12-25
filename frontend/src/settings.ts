import { reactive } from 'vue'
import type { Config } from './api'

export const tabs = {
  connectivity: '连通与出口验证',
  purity: 'IPPure 评分',
  attributes: '出口属性与模式',
  front: '前置节点'
}
export type Tab = keyof typeof tabs
export type SettingsPage = 'detection' | 'rules' | 'system'

const samplingFields = ['connectivity_url', 'connectivity_timeout_ms', 'connectivity_rounds', 'purity_delay_screen', 'connectivity_batch_size'] as const
const groups = {
  connectivity: ['connectivity_enabled', 'exit_verification', 'exit_policy', 'exit_dedup_enabled', ...samplingFields,
    'included_countries', 'excluded_protocols', 'connectivity_skip_keywords'],
  purity: ['purity_enabled', 'purity_filter_enabled', 'purity_threshold', 'purity_workers'],
  attributes: ['purity_attr_mode', 'attribute_ttl_hours', 'attribute_filter_enabled', 'attribute_require_residential', 'attribute_forbid_broadcast'],
  front: ['front_scope', 'front_countries', 'front_keywords', 'check_front_enabled', 'frontJson', 'clearFront'],
  rules: ['ini_url', 'subconverter_base', 'attribute_group_enabled'],
  system: ['interval_seconds', 'execution_start', 'execution_end', 'notify_enabled',
    'wechat_webhook', 'fetch_proxy_url', 'fetch_direct_fallback', 'min_nodes_per_subscription', 'decision_retention_runs']
} as const
type Field = typeof groups[keyof typeof groups][number]
type Draft = Omit<Pick<Config, Exclude<Field, 'frontJson' | 'clearFront' | 'connectivity_skip_keywords' | 'front_keywords'>>,
  'purity_attr_mode' | 'attribute_ttl_hours' | 'attribute_filter_enabled' | 'attribute_require_residential' | 'attribute_forbid_broadcast' | 'attribute_group_enabled' | 'decision_retention_runs'> & {
  purity_attr_mode: 'shadow' | 'dual_track' | 'exit_only'
  attribute_ttl_hours: number
  attribute_filter_enabled: boolean
  attribute_require_residential: boolean
  attribute_forbid_broadcast: boolean
  attribute_group_enabled: boolean
  decision_retention_runs: number
  front_keywords: string
  frontJson: string
  clearFront: boolean
  connectivity_skip_keywords: string
}
const sections = {
  ...groups,
  detection: [...groups.connectivity, ...groups.purity, ...groups.attributes, ...groups.front]
}

export const draft = reactive({} as Draft)
const baseline = reactive({} as Draft)
const same = (left: unknown, right: unknown) => JSON.stringify(left) === JSON.stringify(right)

export function dirty(section: keyof typeof sections) {
  return sections[section].some(key => !same(draft[key], baseline[key]))
}

export function updateSettings(config: Config, discard?: SettingsPage) {
  const values = {
    ...config,
    connectivity_enabled: config.connectivity_enabled ?? true,
    exit_policy: config.exit_policy ?? 'subnet',
    exit_verification: config.exit_verification ?? 'strict',
    exit_dedup_enabled: config.exit_dedup_enabled ?? true,
    purity_attr_mode: config.purity_attr_mode ?? 'shadow',
    attribute_ttl_hours: config.attribute_ttl_hours ?? 24,
    attribute_filter_enabled: config.attribute_filter_enabled ?? false,
    attribute_require_residential: config.attribute_require_residential ?? false,
    attribute_forbid_broadcast: config.attribute_forbid_broadcast ?? false,
    attribute_group_enabled: config.attribute_group_enabled ?? false,
    decision_retention_runs: config.decision_retention_runs ?? 30,
    front_scope: config.front_scope ?? 'all',
    front_countries: [...(config.front_countries ?? [])],
    front_keywords: (config.front_keywords ?? []).join('，'),
    connectivity_skip_keywords: (config.connectivity_skip_keywords ?? []).join('，'),
    included_countries: [...(config.included_countries ?? [])],
    excluded_protocols: [...(config.excluded_protocols ?? [])],
    wechat_webhook: '',
    frontJson: '',
    clearFront: false
  }
  for (const section of ['detection', 'rules', 'system'] as const) {
    if (section !== discard && dirty(section)) continue
    for (const key of sections[section]) {
      Reflect.set(baseline, key, values[key])
      Reflect.set(draft, key, Array.isArray(values[key]) ? [...values[key]] : values[key])
    }
  }
}

export class FieldError extends Error {
  constructor(readonly field: Field, message: string) {
    super(message)
  }
}

export function prepareSave(page: SettingsPage, runNow: boolean, config: Config) {
  const snapshot = Object.fromEntries(sections[page].map(key => {
    const value = draft[key]
    return [key, Array.isArray(value) ? [...value] : value]
  }))
  const body: Record<string, unknown> = { run_now: runNow }
  for (const key of sections[page]) {
    if (key === 'frontJson' || key === 'clearFront' || same(snapshot[key], baseline[key])) continue
    const value = snapshot[key]
    body[key] = typeof value === 'string' ? value.trim() : value
  }
  if (page === 'detection') {
    if (draft.exit_verification === 'optional' && !draft.connectivity_enabled) {
      throw new FieldError('connectivity_enabled', '不强制出口验证时必须开启独立连通性检测。')
    }
    const ttl = Number(draft.attribute_ttl_hours)
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 720) {
      throw new FieldError('attribute_ttl_hours', '属性缓存有效期须为 1–720 之间的整数小时。')
    }
    const fronts = [...new Set(draft.front_keywords.split(/[,，]/).map(word => word.trim().toLowerCase()).filter(Boolean))]
    if (draft.front_scope === 'keyword' && !fronts.length) {
      throw new FieldError('front_keywords', '请填写至少一个前置关键字。')
    }
    if (fronts.length > 50 || fronts.some(word => word.length > 64)) {
      throw new FieldError('front_keywords', '前置关键字最多 50 个，每个不超过 64 个字符。')
    }
    if ('front_keywords' in body) body.front_keywords = fronts
    if (draft.front_scope === 'country' && !draft.front_countries.length) {
      throw new FieldError('front_countries', '请选择至少一个前置国家或地区。')
    }
    const keywords = draft.connectivity_skip_keywords.split(/[,，]/).map(word => word.trim()).filter(Boolean)
    if (keywords.length > 50 || keywords.some(word => word.length > 64)) {
      throw new FieldError('connectivity_skip_keywords', '最多 50 个关键字，每个不超过 64 个字符。')
    }
    if ('connectivity_skip_keywords' in body) body.connectivity_skip_keywords = keywords
    if (!draft.purity_enabled && draft.purity_filter_enabled) {
      throw new FieldError('purity_enabled', '按风险评分筛选时，请先开启「查询 IPPure 评分」。')
    }
    if (draft.purity_attr_mode === 'dual_track' && draft.attribute_filter_enabled && !draft.purity_enabled) {
      throw new FieldError('attribute_filter_enabled', '启用出口属性筛选时，请先开启「查询 IPPure 评分」。')
    }
    if (!draft.purity_filter_enabled) delete body.purity_threshold
    if (!draft.connectivity_enabled) {
      for (const field of samplingFields) delete body[field]
    } else if (!draft.purity_delay_screen) delete body.connectivity_batch_size
    if (draft.clearFront) {
      body.check_front = null
      body.check_front_enabled = false
    } else if (draft.frontJson.trim()) {
      try {
        const node = JSON.parse(draft.frontJson)
        if (!node || Array.isArray(node) || typeof node !== 'object') throw Error()
        if (!['name', 'type', 'server', 'port'].every(key => node[key])) {
          throw new FieldError('frontJson', '前置节点需要包含 name、type、server 和 port。')
        }
        body.check_front = node
      } catch (error) {
        if (error instanceof FieldError) throw error
        throw new FieldError('frontJson', '请填写一个完整的 JSON 节点对象。')
      }
    } else if (draft.check_front_enabled && !config.check_front?.configured) {
      throw new FieldError('frontJson', '请填写自定义前置节点配置。')
    }
  }
  if (page === 'system') {
    if (draft.execution_start === draft.execution_end) {
      throw new FieldError('execution_end', '开始和结束时间不能相同，全天执行请设为 00:00 至 23:59。')
    }
    const retention = Number(draft.decision_retention_runs)
    if (!Number.isInteger(retention) || retention < 5 || retention > 200) {
      throw new FieldError('decision_retention_runs', '历史决策保留批次数须为 5–200 之间的整数。')
    }
    if (draft.notify_enabled && !config.wechat_webhook && !draft.wechat_webhook.trim()) {
      throw new FieldError('wechat_webhook', '请填写企业微信 Webhook 地址。')
    }
    if (!body.wechat_webhook) delete body.wechat_webhook
  }
  function accept() {
    for (const key of sections[page]) {
      let value = snapshot[key]
      if (key === 'frontJson' || key === 'wechat_webhook') value = ''
      if (key === 'clearFront' || (key === 'check_front_enabled' && snapshot.clearFront)) value = false
      if (key === 'purity_threshold' && !snapshot.purity_filter_enabled) value = baseline[key]
      if (key === 'connectivity_batch_size' && !snapshot.purity_delay_screen) value = baseline[key]
      if (!snapshot.connectivity_enabled && samplingFields.some(field => field === key)) value = baseline[key]
      if (same(draft[key], snapshot[key])) Reflect.set(draft, key, value)
      Reflect.set(baseline, key, Array.isArray(value) ? [...value] : value)
    }
  }
  return { body, accept }
}

export function fieldTab(field: string) {
  return (Object.keys(tabs) as Tab[]).find(tab => groups[tab].some(key => key === field))
}

export function errorField(page: SettingsPage, message: string) {
  const field = sections[page].find(key => message.startsWith(key))
  if (field) return field
  if (page === 'detection') {
    if (/前置关键字/.test(message)) return 'front_keywords'
    if (/前置国家/.test(message)) return 'front_countries'
    if (/check_front|前置/.test(message)) return 'frontJson'
    if (/保留国家/.test(message)) return 'included_countries'
    if (/排除协议/.test(message)) return 'excluded_protocols'
    if (/关键字/.test(message)) return 'connectivity_skip_keywords'
    if (/连通性检测次数/.test(message)) return 'connectivity_rounds'
    if (/连通性每批节点数/.test(message)) return 'connectivity_batch_size'
    if (/连通性超时/.test(message)) return 'connectivity_timeout_ms'
    if (/连通性测试地址/.test(message)) return 'connectivity_url'
    if (/纯净度预留|风险评分上限/.test(message)) return 'purity_threshold'
    if (/纯净度过滤|风险评分筛选/.test(message)) return 'purity_enabled'
    if (/出口属性|attribute_filter/.test(message)) return 'attribute_filter_enabled'
    if (/属性缓存|TTL|ttl/i.test(message)) return 'attribute_ttl_hours'
    if (/运行模式|purity_attr_mode/.test(message)) return 'purity_attr_mode'
  }
  if (page === 'system' && /拉取代理/.test(message)) return 'fetch_proxy_url'
  if (page === 'system' && /最少节点数/.test(message)) return 'min_nodes_per_subscription'
  if (page === 'system' && /interval_seconds|执行间隔/.test(message)) return 'interval_hours'
  if (page === 'system' && /保留批次|decision_retention/.test(message)) return 'decision_retention_runs'
}
