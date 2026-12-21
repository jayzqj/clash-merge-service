import { computed, ref, shallowRef } from 'vue'
import { api, runStartedText, type Config, type Status } from './api'
import { dirty, updateSettings, type SettingsPage } from './settings'

export const domainOrder = ['运行', '节点', '来源', '策略', '系统'] as const
export type NavDomain = typeof domainOrder[number]

export const links = [
  { id: 'overview', label: '运行概览', icon: 'grid', group: '运行' as NavDomain },
  { id: 'report', label: '执行报告', icon: 'report', group: '运行' as NavDomain },
  { id: 'nodes', label: '节点与出口', icon: 'nodes', group: '节点' as NavDomain },
  { id: 'dynamic-exits', label: '动态出口', icon: 'pulse', group: '节点' as NavDomain },
  { id: 'score-cache', label: '属性与评分缓存', icon: 'clock', group: '节点' as NavDomain },
  { id: 'sources', label: '订阅源', icon: 'link', group: '来源' as NavDomain },
  { id: 'mcii', label: 'MCII', icon: 'globe', group: '来源' as NavDomain },
  { id: 'detection', label: '检测策略', icon: 'pulse', group: '策略' as NavDomain },
  { id: 'rules', label: '规则与转换', icon: 'sliders', group: '策略' as NavDomain },
  { id: 'system', label: '系统设置', icon: 'gear', group: '系统' as NavDomain }
] as const

export type NavLink = typeof links[number]
export type Page = NavLink['id']

export const navGroups = domainOrder.map(domain => ({
  label: domain,
  items: links.filter(link => link.group === domain)
}))

export function parseHash(rawHash: string): { page: NavLink; query: Record<string, string> } {
  const trimmed = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash
  const qIndex = trimmed.indexOf('?')
  const pageId = (qIndex === -1 ? trimmed : trimmed.slice(0, qIndex)).trim()
  const search = qIndex === -1 ? '' : trimmed.slice(qIndex + 1)
  const page = links.find(link => link.id === pageId) ?? links[0]
  const query: Record<string, string> = {}
  if (search) {
    for (const [key, value] of new URLSearchParams(search).entries()) {
      query[key] = value
    }
  }
  return { page, query }
}

const initialRoute = parseHash(typeof location !== 'undefined' ? location.hash : '')
export const current = ref<NavLink>(initialRoute.page)
export const routeQuery = ref<Record<string, string>>(initialRoute.query)

export function syncHash(rawHash = typeof location !== 'undefined' ? location.hash : '') {
  const parsed = parseHash(rawHash)
  current.value = parsed.page
  routeQuery.value = parsed.query
}

export function navigateTo(pageId: Page, query?: Record<string, string | number | boolean | null | undefined>) {
  const params = new URLSearchParams()
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value != null && value !== '') params.set(key, String(value))
    }
  }
  const suffix = params.toString()
  const nextHash = `#${pageId}${suffix ? `?${suffix}` : ''}`
  if (typeof location !== 'undefined' && location.hash !== nextHash) {
    location.hash = nextHash
  }
  syncHash(nextHash)
}

export function changed(page: Page) {
  return (page === 'detection' || page === 'rules' || page === 'system') && dirty(page)
}

export type Theme = 'light' | 'dark'
export const THEME_STORAGE_KEY = 'clash-merge-theme'
export const theme = ref<Theme>('light')

function applyTheme(next: Theme) {
  theme.value = next
  if (typeof document !== 'undefined') {
    document.documentElement.classList.toggle('dark', next === 'dark')
    document.documentElement.dataset.theme = next
  }
}

export function initTheme() {
  let resolved: Theme = 'light'
  try {
    const saved = typeof localStorage !== 'undefined' ? localStorage.getItem(THEME_STORAGE_KEY) : null
    if (saved === 'light' || saved === 'dark') {
      resolved = saved
    } else if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
      resolved = 'dark'
    }
  } catch {
    resolved = 'light'
  }
  applyTheme(resolved)
}

export function setTheme(next: Theme) {
  applyTheme(next)
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next)
  } catch {
    // Ignore storage quota or private mode restrictions
  }
}

export function toggleTheme() {
  setTheme(theme.value === 'dark' ? 'light' : 'dark')
}

export const mobileOpen = ref(false)
export const collapsed = ref(false)
export const config = shallowRef<Config>()
export const status = shallowRef<Status>()
export const report = computed(() => status.value?.last_run)
export const refreshing = ref(false)
export const refreshed = ref('')
export const connectionError = ref('')
export const busy = ref(false)
export const toasts = ref<{ id: number; type: 'info' | 'success' | 'error'; message: string }[]>([])
let toastId = 0
export function removeToast(id: number) {
  toasts.value = toasts.value.filter(item => item.id !== id)
}
export function notify(message: string, type: 'info' | 'success' | 'error' = 'success') {
  const id = ++toastId
  toasts.value.push({ id, type, message })
  window.setTimeout(() => removeToast(id), type === 'error' ? 8000 : 4000)
}
export function errorText(error: unknown) {
  return error instanceof Error ? error.message : '请求失败，请重试'
}

let refreshId = 0
let timer: number
export async function refresh(discard?: SettingsPage) {
  const id = ++refreshId
  window.clearTimeout(timer)
  refreshing.value = true
  try {
    const [nextStatus, nextConfig] = await Promise.all([
      api<Status>('status?summary=true'), api<Config>('config?summary=true')
    ])
    if (id !== refreshId) return false
    for (const source of nextConfig.subscriptions) source.enabled ??= true
    updateSettings(nextConfig, discard)
    config.value = nextConfig
    status.value = nextStatus
    connectionError.value = ''
    refreshed.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
    return true
  } catch (error) {
    if (id === refreshId) connectionError.value = errorText(error)
    return false
  } finally {
    if (id === refreshId) {
      refreshing.value = false
      timer = window.setTimeout(refresh, status.value?.running ? 5000 : 30000)
    }
  }
}
export function stopPolling() {
  refreshId++
  window.clearTimeout(timer)
}

export async function runTask(type: 'run' | 'reapply') {
  if (busy.value || status.value?.running) return
  busy.value = true
  try {
    const result = await api(type, 'POST')
    if (!result.ok) notify(result.error === 'a round is already running' ? '已有任务在执行' : result.error || '启动失败', 'error')
    else notify(type === 'run' ? runStartedText(result, '已启动完整检测') : '正在重新应用已保存的规则')
    await refresh()
  } catch (error) {
    notify(errorText(error), 'error')
  } finally {
    busy.value = false
  }
}

export async function copyText(text: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
  } catch {
    const field = document.createElement('textarea')
    field.value = text
    field.className = 'sr-only'
    document.body.append(field)
    try {
      field.select()
      if (!document.execCommand('copy')) throw Error()
    } catch {
      notify('无法访问剪贴板，请允许复制权限后重试。', 'error')
      return
    } finally {
      field.remove()
    }
  }
  notify('已复制到剪贴板')
}
