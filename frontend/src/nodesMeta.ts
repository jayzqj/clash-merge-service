import type { CachedScore, DecisionRole } from './api'

export type Tone = 'good' | 'amber' | 'danger' | 'blue' | 'neutral'

export interface BadgeInfo {
  label: string
  tone: Tone
}

export function roleBadge(role: DecisionRole, standbyRank?: number | null): BadgeInfo {
  if (role === 'winner') return { label: '已发布主选', tone: 'good' }
  if (role === 'standby') {
    const suffix = standbyRank && standbyRank > 0 ? ` #${standbyRank}` : ''
    return { label: `同出口候补${suffix}`, tone: 'amber' }
  }
  return { label: '已淘汰', tone: 'danger' }
}

export function modeLabel(mode?: string | null): string {
  switch (mode) {
    case 'dual_track': return '应用出口属性规则'
    case 'shadow': return '预览出口属性规则'
    case 'exit_only': return '仅验证出口'
    default: return mode || '未知模式'
  }
}

export function runKindLabel(kind?: string | null): string {
  switch (kind) {
    case 'full': return '完整检测'
    case 'exit_only': return '仅出口'
    case 'reapply': return '重应用规则'
    default: return kind || '未知类型'
  }
}

export function exitStatusBadge(status?: string | null): BadgeInfo {
  switch (status) {
    case 'fixed': return { label: '固定出口', tone: 'good' }
    case 'subnet_rotated': return { label: '网段轮换', tone: 'blue' }
    case 'unverified': return { label: '未核实出口', tone: 'amber' }
    case 'dynamic': return { label: '动态出口', tone: 'danger' }
    case 'changed': return { label: '出口变化', tone: 'danger' }
    case 'insufficient': return { label: '样本不足', tone: 'amber' }
    case 'not_probed': return { label: '未探测', tone: 'neutral' }
    default: return { label: status || '未知', tone: 'neutral' }
  }
}

export function attrStatusBadge(status?: string | null, mode?: string | null): BadgeInfo {
  if (mode === 'exit_only' || status === 'disabled') {
    return { label: '未启用', tone: 'neutral' }
  }
  switch (status) {
    case 'valid': return { label: '完整有效', tone: 'good' }
    case 'partial': return { label: '部分缺失', tone: 'amber' }
    case 'expired': return { label: '已过期', tone: 'amber' }
    case 'failed': return { label: '查询失败', tone: 'danger' }
    case 'ip_mismatch': return { label: '出口不匹配', tone: 'danger' }
    default: return { label: '待采集', tone: 'neutral' }
  }
}

export function residentialBadge(value: boolean | null | undefined, disabled = false): BadgeInfo {
  if (disabled) return { label: '未启用', tone: 'neutral' }
  if (value === true) return { label: '住宅', tone: 'good' }
  if (value === false) return { label: '非住宅', tone: 'neutral' }
  return { label: '未知', tone: 'amber' }
}

export function broadcastBadge(value: boolean | null | undefined, disabled = false): BadgeInfo {
  if (disabled) return { label: '未启用', tone: 'neutral' }
  if (value === true) return { label: '广播', tone: 'amber' }
  if (value === false) return { label: '非广播', tone: 'good' }
  return { label: '未知', tone: 'amber' }
}

export function cachedScoreLabel(cache: CachedScore) {
  return `IPPure 缓存 ${cache.score}% · ${cache.fresh ? '当前有效' : '已过期'}`
}

export function scoreInfo(source?: string | null) {
  switch (source) {
    case 'current': return { label: 'IPPure 评分', note: '本次实测' }
    case 'daily': return { label: 'IPPure 评分', note: '24 小时缓存' }
    case 'history': return { label: 'IPPure 评分', note: '历史记录' }
    case 'expired_cache': return { label: 'IPPure 评分', note: '过期缓存兜底' }
    case 'ipquery_fallback': return { label: 'IPQuery 备用评分', note: 'IPPure 无评分' }
    default: return { label: '风险评分', note: '来源未记录' }
  }
}

export function rejectStageLabel(stage?: string | null): string {
  if (!stage) return '未分类'
  const map: Record<string, string> = {
    country_initial: '地区名称初筛',
    country_prefilter: '地区名称初筛',
    internal_server: '内网地址排除',
    dedup: '配置去重',
    config_dedup: '配置去重',
    prefilter: '规则关键词排除',
    ini_prefilter: '规则关键词排除',
    ini_protocol: '关键词与协议排除',
    protocol_filter: '协议排除',
    early_finish: '提前结束未检测',
    exit_history: '历史动态预排除',
    connectivity: '连通性检测',
    fixed_exit: '固定出口验证',
    country_review: '出口地区复核',
    purity_filter: '风险评分筛选',
    attribute_filter: '出口属性筛选',
    renamed_filter: '改名后关键词排除',
    renamed_keyword: '改名后关键词排除',
    exit_dedup: '同出口择优落选',
    best_per_exit: '同出口择优落选',
    chain_precheck: '链式前置预检',
    chain_filter: '链式前置依赖',
    chain_dependency: '链式前置依赖'
  }
  return map[stage] ?? stage
}

export function observationStatusBadge(status?: string | null): BadgeInfo {
  switch (status) {
    case 'ok': return { label: '一致', tone: 'good' }
    case 'ip_mismatch': return { label: '不匹配', tone: 'danger' }
    case 'local_ip': return { label: '本机 IP', tone: 'danger' }
    case 'invalid': return { label: '无效', tone: 'danger' }
    case 'timeout': return { label: '超时', tone: 'amber' }
    case 'http_err': return { label: 'HTTP 异常', tone: 'danger' }
    default: return { label: status || '未知', tone: 'neutral' }
  }
}

export function networkSourceLabel(source?: string | null): string {
  if (source === 'ipquery') return 'IPQuery'
  if (source === 'ipinfo') return 'IPinfo'
  return ''
}

export function sourceGroupLabel(group?: string | null): string {
  switch (group) {
    case 'primary_v4': return '主站 IPv4'
    case 'ipquery': return 'IPQuery 主查询'
    case 'ipinfo': return 'IPinfo 备用查询'
    case 'cn_v4': return '大陆站 IPv4'
    case 'backup_v4': return '备用站 IPv4'
    case 'v6': return 'IPv6 站'
    case 'trace': return 'Trace 辅助'
    case 'ipsb': return 'ip.sb 辅助'
    case 'ippure': return 'IPPure 回显'
    default: return group || '站点'
  }
}

export function formatTime(value?: string | null): string {
  if (!value) return '—'
  return value.replace('T', ' ').slice(0, 19)
}

export function countryDisplay(code?: string | null, map?: Record<string, string>): string {
  if (!code) return '未知'
  const name = map?.[code]
  return name ? `${name} (${code})` : code
}
