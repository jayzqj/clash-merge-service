<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, provide, reactive, ref, watch } from 'vue'
import {
  api,
  ApiError,
  type Config,
  type NodeDetailResponse,
  type NodeListItem,
  type NodeRoleFilter,
  type NodesFacets,
  type NodesListResponse,
  type RunSummary,
  type RunsResponse,
  type TriStateFilter
} from '@/api'
import { busy, errorText, routeQuery, runTask } from '@/state'
import {
  attrStatusBadge,
  broadcastBadge,
  cachedScoreLabel,
  countryDisplay,
  exitStatusBadge,
  formatTime,
  modeLabel,
  networkSourceLabel,
  rejectStageLabel,
  residentialBadge,
  roleBadge,
  runKindLabel,
  scoreInfo
} from '@/nodesMeta'
import Icon from '@/components/icons/Icon.vue'
import Pagination from '@/components/common/Pagination.vue'
import SearchInput from '@/components/common/SearchInput.vue'
import NodeEvidenceDrawer from '@/components/NodeEvidenceDrawer.vue'
import NodeDelay from '@/components/NodeDelay.vue'

const props = defineProps<{ config: Config; running: boolean }>()
provide('nodeRetests', reactive(new Map()))

const runs = ref<RunSummary[]>([])
const runsLoading = ref(false)
const runsError = ref('')
const selectedRunId = ref('latest')

const role = ref<NodeRoleFilter>('all')
const rejectStage = ref('')
const attrStatus = ref('')
const isResidential = ref<TriStateFilter>('all')
const isBroadcast = ref<TriStateFilter>('all')
const country = ref('')
const asn = ref('')
const scoreMin = ref<number | ''>('')
const scoreMax = ref<number | ''>('')
const unscoredOnly = ref(false)
const sourceId = ref('')
const query = ref('')
const page = ref(1)
const size = ref(50)

const activeRunId = ref<string | null>(null)
const activeMode = ref<string | null>(null)
const emptyScoreLabel = computed(() => activeMode.value === 'exit_only' ? '未启用评分' : '无评分')
const items = ref<NodeListItem[]>([])
const total = ref(0)
const facets = ref<NodesFacets>({ by_role: {}, by_attr_status: {}, countries: [] })
const loading = ref(false)
const listError = ref('')

const selectedConfigId = ref<string | null>(null)
const detail = ref<NodeDetailResponse | null>(null)
const detailLoading = ref(false)
const detailError = ref('')

const isDesktop = ref(typeof window !== 'undefined' ? window.innerWidth >= 1024 : true)
let savedScrollY = 0
let listReqId = 0
let detailReqId = 0
let debounceTimer: number | undefined
let syncingRoute = false

const activeRun = computed<RunSummary | null>(() => {
  if (!runs.value.length) return null
  if (selectedRunId.value === 'latest') {
    return runs.value.find(item => item.run_id === activeRunId.value) ?? runs.value[0]
  }
  return runs.value.find(item => item.run_id === selectedRunId.value) ?? null
})

const runMetrics = computed(() => {
  const m = activeRun.value?.metrics
  if (!m) return null
  return {
    uniqueExitIps: m.unique_exit_ips ?? m.unique_ips ?? null,
    ippureRequests: m.ippure_requests_total ?? m.requests ?? null,
    coalesced: m.coalesced_count ?? m.coalesced ?? null,
    rateLimited: Number(m.rate_limited_count ?? m.http_429 ?? 0)
  }
})

const normalizedAsn = computed(() => {
  const cleaned = asn.value.trim().replace(/^AS/i, '')
  return /^[1-9]\d*$/.test(cleaned) ? cleaned : ''
})

const asnInvalid = computed(() => !!asn.value.trim() && !normalizedAsn.value)

const hasAnyRun = computed(() => runs.value.length > 0 || activeRunId.value != null || total.value > 0)

const hasActiveFilters = computed(() => (
  role.value !== 'all' ||
  !!rejectStage.value ||
  !!attrStatus.value ||
  isResidential.value !== 'all' ||
  isBroadcast.value !== 'all' ||
  !!country.value ||
  !!asn.value.trim() ||
  scoreMin.value !== '' ||
  scoreMax.value !== '' ||
  unscoredOnly.value ||
  !!sourceId.value ||
  !!query.value.trim()
))

const roleTabs = computed<{ id: NodeRoleFilter; label: string; count?: number }[]>(() => {
  const byRole = facets.value.by_role ?? {}
  const byAttr = facets.value.by_attr_status ?? {}
  const allCount = byRole.all ?? (
    (byRole.winner ?? 0) + (byRole.standby ?? 0) + (byRole.rejected ?? 0)
  )
  return [
    { id: 'all', label: '全部', count: allCount },
    { id: 'winner', label: '已发布主选', count: byRole.winner },
    { id: 'standby', label: '同出口候补', count: byRole.standby },
    { id: 'rejected', label: '已淘汰', count: byRole.rejected },
    { id: 'ip_mismatch', label: '出口不匹配', count: byRole.ip_mismatch ?? byAttr.ip_mismatch },
    { id: 'attr_incomplete', label: '属性待补充', count: byRole.attr_incomplete ?? byAttr.partial }
  ]
})

const sourceRows = computed(() => {
  const names = new Map(props.config.subscriptions.map(src => [src.id, src.name || src.id]))
  const counts = new Map(facets.value.by_source?.map(row => [row.source_id, row]))
  for (const id of counts.keys()) {
    if (!names.has(id)) names.set(id, id)
  }
  if (sourceId.value && !names.has(sourceId.value)) names.set(sourceId.value, sourceId.value)
  return Array.from(names, ([id, name]) => ({ id, name, counts: counts.get(id) }))
})

function selectSourceRole(id: string, tab: NodeRoleFilter) {
  if (sourceId.value === id && role.value === tab) void loadNodes(1)
  sourceId.value = id
  role.value = tab
}

const validRoles = ['all', 'winner', 'standby', 'rejected', 'ip_mismatch', 'attr_incomplete']
const validTriStates = ['all', 'true', 'false', 'unknown']

function applyRouteQuery(params: Record<string, string>) {
  selectedRunId.value = params.run_id || 'latest'
  role.value = (params.role && validRoles.includes(params.role)) ? params.role as NodeRoleFilter : 'all'
  rejectStage.value = params.reject_stage ?? ''
  attrStatus.value = params.attr_status ?? ''
  isResidential.value = (params.is_residential && validTriStates.includes(params.is_residential))
    ? params.is_residential as TriStateFilter : 'all'
  isBroadcast.value = (params.is_broadcast && validTriStates.includes(params.is_broadcast))
    ? params.is_broadcast as TriStateFilter : 'all'
  country.value = params.country ?? ''
  asn.value = params.asn ?? ''
  scoreMin.value = params.score_min != null && params.score_min !== '' ? Number(params.score_min) : ''
  scoreMax.value = params.score_max != null && params.score_max !== '' ? Number(params.score_max) : ''
  unscoredOnly.value = params.unscored_only === 'true' || params.unscored_only === '1'
  sourceId.value = params.source_id ?? ''
  query.value = params.q ?? ''
}

function buildNodesQuery(targetPage: number) {
  const params = new URLSearchParams()
  params.set('run_id', selectedRunId.value || 'latest')
  if (role.value !== 'all') params.set('role', role.value)
  if (rejectStage.value) params.set('reject_stage', rejectStage.value)
  if (attrStatus.value) params.set('attr_status', attrStatus.value)
  if (isResidential.value !== 'all') params.set('is_residential', isResidential.value)
  if (isBroadcast.value !== 'all') params.set('is_broadcast', isBroadcast.value)
  if (country.value) params.set('country', country.value)
  if (normalizedAsn.value) params.set('asn', normalizedAsn.value)
  if (!unscoredOnly.value) {
    if (scoreMin.value !== '') params.set('score_min', String(scoreMin.value))
    if (scoreMax.value !== '') params.set('score_max', String(scoreMax.value))
  } else {
    params.set('unscored_only', 'true')
  }
  if (sourceId.value) params.set('source_id', sourceId.value)
  if (query.value.trim()) params.set('q', query.value.trim())
  params.set('page', String(targetPage))
  params.set('size', String(size.value))
  return params
}

async function loadRuns() {
  runsLoading.value = true
  runsError.value = ''
  try {
    const res = await api<RunsResponse>('runs?limit=20')
    runs.value = res.items ?? []
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      runs.value = []
    } else {
      runsError.value = errorText(error)
    }
  } finally {
    runsLoading.value = false
  }
}

async function loadNodes(targetPage = page.value) {
  window.clearTimeout(debounceTimer)
  const reqId = ++listReqId
  loading.value = true
  listError.value = ''
  try {
    const params = buildNodesQuery(targetPage)
    const res = await api<NodesListResponse>(`nodes?${params.toString()}`)
    if (reqId !== listReqId) return
    activeRunId.value = res.run_id
    activeMode.value = res.mode
    items.value = res.items ?? []
    total.value = res.total ?? 0
    page.value = res.page ?? targetPage
    facets.value = res.facets ?? { by_role: {}, by_attr_status: {}, countries: [] }
  } catch (error) {
    if (reqId !== listReqId) return
    if (error instanceof ApiError && error.status === 404) {
      activeRunId.value = null
      items.value = []
      total.value = 0
      facets.value = { by_role: {}, by_attr_status: {}, countries: [] }
    } else {
      listError.value = errorText(error)
    }
  } finally {
    if (reqId === listReqId) loading.value = false
  }
}

async function loadDetail(configId: string, autoCloseOn404 = false) {
  const reqId = ++detailReqId
  detailLoading.value = true
  detailError.value = ''
  try {
    const targetRun = selectedRunId.value === 'latest'
      ? (activeRunId.value || 'latest')
      : selectedRunId.value
    const res = await api<NodeDetailResponse>(`nodes/${encodeURIComponent(configId)}?run_id=${encodeURIComponent(targetRun)}`)
    if (reqId !== detailReqId) return
    detail.value = res
  } catch (error) {
    if (reqId !== detailReqId) return
    if (autoCloseOn404 && error instanceof ApiError && error.status === 404) {
      selectedConfigId.value = null
      detail.value = null
      detailError.value = ''
    } else {
      detailError.value = errorText(error)
      detail.value = null
    }
  } finally {
    if (reqId === detailReqId) detailLoading.value = false
  }
}

function selectNode(configId: string) {
  if (!isDesktop.value && !selectedConfigId.value) {
    savedScrollY = window.scrollY
  }
  selectedConfigId.value = configId
  void loadDetail(configId)
  if (!isDesktop.value) {
    window.scrollTo(0, 0)
  }
}

async function closeDetail() {
  selectedConfigId.value = null
  detail.value = null
  detailError.value = ''
  if (!isDesktop.value) {
    await nextTick()
    window.scrollTo(0, savedScrollY)
  }
}

function resetFilters() {
  role.value = 'all'
  rejectStage.value = ''
  attrStatus.value = ''
  isResidential.value = 'all'
  isBroadcast.value = 'all'
  country.value = ''
  asn.value = ''
  scoreMin.value = ''
  scoreMax.value = ''
  unscoredOnly.value = false
  sourceId.value = ''
  query.value = ''
  void loadNodes(1)
}

async function refreshAll() {
  await Promise.all([loadRuns(), loadNodes(page.value)])
  if (selectedConfigId.value) {
    await loadDetail(selectedConfigId.value, true)
  }
}

function isAttrDisabled(row: NodeListItem) {
  return activeMode.value === 'exit_only' || row.attr_status === 'disabled'
}

function handleResize() {
  isDesktop.value = window.innerWidth >= 1024
}

function handleKeydown(event: KeyboardEvent) {
  const tag = (document.activeElement as HTMLElement | null)?.tagName
  if (event.key === 'Escape' && selectedConfigId.value) {
    event.preventDefault()
    void closeDetail()
    return
  }
  if (!isDesktop.value || !items.value.length || (tag && ['INPUT', 'SELECT', 'TEXTAREA'].includes(tag))) return
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault()
    const currentIndex = items.value.findIndex(item => item.config_id === selectedConfigId.value)
    const nextIndex = event.key === 'ArrowDown'
      ? Math.min(items.value.length - 1, currentIndex + 1)
      : Math.max(0, currentIndex <= 0 ? 0 : currentIndex - 1)
    const target = items.value[nextIndex]
    if (target) selectNode(target.config_id)
  }
}

watch(selectedRunId, async () => {
  if (syncingRoute) return
  if (!isDesktop.value) selectedConfigId.value = null
  await loadNodes(1)
  if (isDesktop.value && selectedConfigId.value) {
    await loadDetail(selectedConfigId.value, true)
  }
})

watch([role, rejectStage, attrStatus, isResidential, isBroadcast, country, unscoredOnly, sourceId, size], () => {
  if (syncingRoute) return
  if (selectedConfigId.value && !isDesktop.value) selectedConfigId.value = null
  void loadNodes(1)
})

watch([query, asn, scoreMin, scoreMax], () => {
  if (syncingRoute) return
  window.clearTimeout(debounceTimer)
  debounceTimer = window.setTimeout(() => {
    void loadNodes(1)
  }, 220)
})

watch(routeQuery, async next => {
  const prevRunId = selectedRunId.value
  syncingRoute = true
  window.clearTimeout(debounceTimer)
  applyRouteQuery(next)
  await nextTick()
  syncingRoute = false
  if (!isDesktop.value) selectedConfigId.value = null
  await loadNodes(1)
  if (isDesktop.value && selectedConfigId.value && prevRunId !== selectedRunId.value) {
    await loadDetail(selectedConfigId.value, true)
  }
})

watch(() => props.running, (now, prev) => {
  if (prev && !now) refreshAll()
})

onMounted(() => {
  syncingRoute = true
  applyRouteQuery(routeQuery.value)
  syncingRoute = false
  window.addEventListener('resize', handleResize)
  window.addEventListener('keydown', handleKeydown)
  void loadRuns()
  void loadNodes(1)
})

onUnmounted(() => {
  window.clearTimeout(debounceTimer)
  window.removeEventListener('resize', handleResize)
  window.removeEventListener('keydown', handleKeydown)
})
</script>

<template>
  <!-- 移动端整页详情模式 -->
  <NodeEvidenceDrawer
    v-if="!isDesktop && selectedConfigId"
    :detail="detail"
    :loading="detailLoading"
    :error="detailError"
    :countries="config.available_countries"
    :mobile="true"
    @close="closeDetail"
    @select-peer="selectNode"
    @retry="selectedConfigId && loadDetail(selectedConfigId)"
  />

  <template v-else>
    <div class="page-title">
      <div class="flex flex-wrap items-center gap-3">
        <h1>节点与出口</h1>
        <span v-if="activeMode" class="badge neutral">{{ modeLabel(activeMode) }}</span>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <label class="sr-only" for="nodes-run-select">选择运行批次</label>
        <select
          id="nodes-run-select"
          v-model="selectedRunId"
          class="run-select"
          aria-label="选择运行批次"
          :disabled="runsLoading || !runs.length"
        >
          <option value="latest">最新批次{{ runs[0] ? ` · ${formatTime(runs[0].started_at)}` : '' }}</option>
          <option v-for="run in runs" :key="run.run_id" :value="run.run_id">
            {{ formatTime(run.started_at) }} · {{ runKindLabel(run.kind) }} · {{ modeLabel(run.mode) }}
          </option>
        </select>
        <button type="button" class="btn btn-secondary" :disabled="loading || runsLoading" @click="refreshAll">
          <Icon name="refresh" size="sm" :class="{ 'animate-spin': loading || runsLoading }" />刷新
        </button>
      </div>
    </div>

    <!-- 批次摘要指标条 -->
    <div v-if="activeRun" class="run-strip panel mb-4">
      <div class="run-strip-item">
        <span class="hint">批次编号</span>
        <span class="mono text-xs font-medium">{{ activeRun.run_id }}</span>
      </div>
      <span v-if="activeRun.kind === 'reapply'" class="hint">
        本批次重新应用了规则。出口、属性和延迟取自上次检测中节点、前置和出口 IP 均相同的记录。
      </span>
      <template v-else>
        <div class="run-strip-item">
          <span class="hint">唯一出口 IP</span>
          <strong class="tabular">{{ runMetrics?.uniqueExitIps ?? '—' }}</strong>
        </div>
        <div class="run-strip-item">
          <span class="hint">IPPure 请求</span>
          <strong class="tabular">{{ runMetrics?.ippureRequests ?? '—' }}</strong>
        </div>
        <div class="run-strip-item">
          <span class="hint">单飞合并</span>
          <strong class="tabular">{{ runMetrics?.coalesced ?? '—' }}</strong>
        </div>
        <div class="run-strip-item">
          <span class="hint">429 限流</span>
          <strong class="tabular" :class="{ 'error-text': (runMetrics?.rateLimited ?? 0) > 0 }">
            {{ runMetrics?.rateLimited ?? 0 }}
          </strong>
        </div>
      </template>
    </div>

    <div v-if="runsError" class="alert mb-4" role="alert">
      读取批次列表失败：{{ runsError }}
    </div>

    <!-- 无批次空状态引导 -->
    <section v-if="!loading && !listError && !hasAnyRun" class="panel block-panel empty-guide" data-testid="nodes-empty-no-runs">
      <div class="empty-icon"><Icon name="nodes" size="xl" /></div>
      <h2 class="justify-center mt-3">暂无检测批次记录</h2>
      <p class="hint mt-2 max-w-lg mx-auto">
        运行检测后，可查看每个节点的风险评分、出口 IP 属性和去留原因。
      </p>
      <div class="flex flex-wrap justify-center gap-3 mt-5">
        <button type="button" class="btn btn-primary" :disabled="busy || running" @click="runTask('run')">
          <Icon name="run" size="sm" />{{ running ? '检测执行中…' : '立即执行检测' }}
        </button>
        <a href="#overview" class="btn btn-secondary">前往运行概览</a>
      </div>
    </section>

    <template v-else>
      <!-- 角色快筛与筛选工具栏 -->
      <section class="panel mb-4 overflow-hidden">
        <div class="role-tabs" role="tablist" aria-label="节点决策角色筛选">
          <button
            v-for="tab in roleTabs"
            :key="tab.id"
            type="button"
            role="tab"
            class="role-tab tabular"
            :aria-selected="role === tab.id"
            @click="role = tab.id"
          >
            <span>{{ tab.label }}</span>
            <span v-if="tab.count != null" class="role-count">{{ tab.count }}</span>
          </button>
          <span v-if="rejectStage" class="badge danger ml-auto">
            淘汰阶段：{{ rejectStageLabel(rejectStage) }}
            <button type="button" class="ml-1 underline" aria-label="清除淘汰阶段筛选" @click="rejectStage = ''">×</button>
          </span>
        </div>

        <div class="nodes-filters">
          <SearchInput v-model="query" placeholder="搜索节点名称、出口 IP、ASN 或运营商" />

          <select v-model="isResidential" aria-label="住宅属性筛选">
            <option value="all">住宅属性：全部</option>
            <option value="true">住宅 IP</option>
            <option value="false">非住宅</option>
            <option value="unknown">住宅未知</option>
          </select>

          <select v-model="isBroadcast" aria-label="广播属性筛选">
            <option value="all">广播属性：全部</option>
            <option value="true">广播 IP</option>
            <option value="false">非广播</option>
            <option value="unknown">广播未知</option>
          </select>

          <select v-model="attrStatus" aria-label="出口属性状态筛选">
            <option value="">属性状态：全部</option>
            <option value="valid">完整有效</option>
            <option value="partial">部分缺失</option>
            <option value="expired">已过期</option>
            <option value="failed">查询失败</option>
            <option value="disabled">未启用</option>
            <option value="ip_mismatch">出口不匹配</option>
          </select>

          <select v-model="country" aria-label="国家或地区筛选">
            <option value="">国家/地区：全部</option>
            <option v-for="c in facets.countries" :key="c.code" :value="c.code">
              {{ countryDisplay(c.code, config.available_countries) }} ({{ c.count }})
            </option>
          </select>

          <select v-if="sourceRows.length" v-model="sourceId" aria-label="订阅来源筛选">
            <option value="">来源：全部</option>
            <option v-for="src in sourceRows" :key="src.id" :value="src.id">
              {{ src.name }}（{{ src.counts?.all ?? 0 }}）
            </option>
          </select>

          <div class="asn-field">
            <input
              v-model="asn"
              type="text"
              inputmode="numeric"
              class="filter-input mono tabular"
              :class="{ 'input-invalid': asnInvalid }"
              aria-label="ASN 筛选"
              :aria-invalid="asnInvalid"
              placeholder="ASN（如 13335）"
            />
            <span v-if="asnInvalid" class="error-text text-xs" role="status">ASN 需为正整数</span>
          </div>

          <div class="score-range" aria-label="风险评分区间">
            <span class="text-xs text-[var(--muted)] whitespace-nowrap">风险评分</span>
            <input
              v-model.number="scoreMin"
              type="number"
              min="0"
              max="100"
              class="filter-input score-input tabular"
              aria-label="风险评分下限"
              placeholder="0"
              :disabled="unscoredOnly"
            />
            <span class="text-xs text-[var(--muted)]">–</span>
            <input
              v-model.number="scoreMax"
              type="number"
              min="0"
              max="100"
              class="filter-input score-input tabular"
              aria-label="风险评分上限"
              placeholder="100"
              :disabled="unscoredOnly"
            />
          </div>

          <label class="protocol" title="仅显示 IPPure 评分和 IPQuery 备用评分都为空的节点">
            <input v-model="unscoredOnly" type="checkbox" name="unscored_only" />
            <span>仅看未评分</span>
          </label>

          <select v-model.number="size" aria-label="每页条数">
            <option :value="20">每页 20 条</option>
            <option :value="50">每页 50 条</option>
            <option :value="100">每页 100 条</option>
          </select>

          <button v-if="hasActiveFilters" type="button" class="text-link" @click="resetFilters">
            重置筛选
          </button>
        </div>
        <details v-if="sourceRows.length && facets.by_source" class="source-summary">
          <summary>按来源统计</summary>
          <div class="overflow-x-auto">
            <table class="tabular" aria-label="各来源节点统计">
              <thead>
                <tr>
                  <th scope="col">来源</th>
                  <th v-for="tab in roleTabs" :key="tab.id" scope="col">{{ tab.label }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="src in sourceRows" :key="src.id" :class="{ selected: src.id === sourceId }">
                  <th scope="row">{{ src.name }}</th>
                  <td v-for="tab in roleTabs" :key="tab.id">
                    <button
                      type="button"
                      :aria-label="`${src.name} ${tab.label} ${src.counts?.[tab.id] ?? 0} 个`"
                      :aria-pressed="src.id === sourceId && tab.id === role"
                      @click="selectSourceRole(src.id, tab.id)"
                    >{{ src.counts?.[tab.id] ?? 0 }}</button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p class="py-2 text-xs text-[var(--muted)]">同一节点在每个来源内只计一次。出口不匹配、属性待补充可与主选、候补或淘汰重叠。</p>
        </details>
      </section>

      <div v-if="listError" class="alert mb-4" role="alert">
        读取节点列表失败：{{ listError }}
        <button type="button" class="text-link ml-2" @click="loadNodes()">重试</button>
      </div>

      <!-- 主从工作区：宽屏左表右抽屉，窄屏卡片列表 -->
      <div class="workbench" :class="{ 'has-drawer': isDesktop && !!selectedConfigId }">
        <section class="panel overflow-hidden min-w-0">
          <div v-if="loading" class="empty" role="status">正在读取节点观测记录…</div>
          <div v-else-if="!items.length" class="empty" data-testid="nodes-empty-filtered">
            <p>当前筛选条件下没有匹配的节点。</p>
            <button v-if="hasActiveFilters" type="button" class="btn btn-secondary mt-3" @click="resetFilters">
              重置全部筛选
            </button>
          </div>

          <!-- 宽屏：固定表头服务端分页表 -->
          <div v-else-if="isDesktop" class="nodes-table-wrap">
            <table class="nodes-table tabular" aria-label="节点与实测出口列表">
              <thead>
                <tr>
                  <th>节点 / 协议 / 延迟</th>
                  <th>实测出口</th>
                  <th>风险评分</th>
                  <th>出口 IP 属性</th>
                  <th>去留结论</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="row in items"
                  :key="row.config_id"
                  class="node-row"
                  :class="{ selected: row.config_id === selectedConfigId }"
                  tabindex="0"
                  :aria-selected="row.config_id === selectedConfigId"
                  @click="selectNode(row.config_id)"
                  @keydown.enter.prevent="selectNode(row.config_id)"
                  @keydown.space.prevent="selectNode(row.config_id)"
                >
                  <td>
                    <div class="font-medium text-[var(--ink)] break-words">{{ row.display_name }}</div>
                    <div class="flex flex-wrap items-center gap-1.5 mt-1">
                      <span class="chip mono">{{ row.protocol }}</span>
                      <NodeDelay :run-id="activeRunId" :node="row" />
                      <span class="text-xs mono text-[var(--muted)]">{{ row.server_masked }}</span>
                      <span v-if="row.has_mcii_source" class="badge blue">MCII</span>
                    </div>
                  </td>
                  <td>
                    <div class="mono text-xs font-semibold text-[var(--ink)] break-all">
                      {{ row.exit_ip || '—' }}
                    </div>
                    <div class="flex flex-wrap items-center gap-1.5 mt-1">
                      <span class="badge" :class="exitStatusBadge(row.exit_status).tone">
                        {{ exitStatusBadge(row.exit_status).label }}
                      </span>
                      <span v-if="row.country_code" class="text-xs text-[var(--muted)]">{{ row.country_code }}</span>
                    </div>
                  </td>
                  <td>
                    <template v-if="row.purity_score != null">
                      {{ scoreInfo(row.purity_source).label }}
                      <strong class="tabular text-sm text-[var(--ink)]">{{ row.purity_score }}</strong>
                      <small>{{ scoreInfo(row.purity_source).note }}</small>
                    </template>
                    <template v-else>
                      <small>{{ emptyScoreLabel }}</small>
                      <small v-if="row.cached_score" class="block" :title="formatTime(row.cached_score.checked_at)">
                        {{ cachedScoreLabel(row.cached_score) }}
                      </small>
                    </template>
                  </td>
                  <td>
                    <div class="flex flex-wrap items-center gap-1">
                      <span class="badge" :class="residentialBadge(row.is_residential, isAttrDisabled(row)).tone">
                        {{ residentialBadge(row.is_residential, isAttrDisabled(row)).label }}
                      </span>
                      <span class="badge" :class="broadcastBadge(row.is_broadcast, isAttrDisabled(row)).tone">
                        {{ broadcastBadge(row.is_broadcast, isAttrDisabled(row)).label }}
                      </span>
                      <span
                        v-if="row.attr_status && row.attr_status !== 'valid'"
                        class="badge"
                        :class="attrStatusBadge(row.attr_status, activeMode).tone"
                      >
                        {{ attrStatusBadge(row.attr_status, activeMode).label }}
                      </span>
                    </div>
                    <small v-if="row.asn || row.as_organization" class="truncate max-w-[220px]">
                      <span v-if="networkSourceLabel(row.network_source)">{{ networkSourceLabel(row.network_source) }} · </span>
                      {{ row.asn ? `AS${row.asn}` : '' }}{{ row.asn && row.as_organization ? ' · ' : '' }}{{ row.as_organization || '' }}
                    </small>
                  </td>
                  <td>
                    <span class="badge" :class="roleBadge(row.decision_role, row.standby_rank).tone">
                      <i class="dot"></i>{{ roleBadge(row.decision_role, row.standby_rank).label }}
                    </span>
                    <small v-if="row.decision_role === 'rejected' && (row.reject_stage || row.reject_reason)" class="mt-1">
                      {{ row.reject_reason || rejectStageLabel(row.reject_stage) }}
                    </small>
                    <small v-else-if="row.tie_break_basis" class="mt-1">{{ row.tie_break_basis }}</small>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <!-- 窄屏：紧凑信息卡片列表 -->
          <div v-else class="mobile-cards">
            <article
              v-for="row in items"
              :key="row.config_id"
              class="mobile-card text-left"
            >
              <div class="flex items-start justify-between gap-2">
                <div class="min-w-0">
                  <button type="button" class="card-select font-semibold text-sm text-[var(--ink)] break-words text-left" @click="selectNode(row.config_id)">
                    {{ row.display_name }}
                  </button>
                  <div class="text-xs mono text-[var(--muted)] mt-0.5">
                    {{ row.protocol }} · {{ row.exit_ip || '无实测出口' }}
                  </div>
                </div>
                <span class="badge shrink-0" :class="roleBadge(row.decision_role, row.standby_rank).tone">
                  {{ roleBadge(row.decision_role, row.standby_rank).label }}
                </span>
              </div>
              <div class="flex flex-wrap items-center gap-1.5 mt-2.5">
                <NodeDelay :run-id="activeRunId" :node="row" />
                <span class="chip tabular">
                  <template v-if="row.purity_score != null">
                    {{ scoreInfo(row.purity_source).label }} {{ row.purity_score }}
                    <small v-if="row.purity_source === 'expired_cache'"> · {{ scoreInfo(row.purity_source).note }}</small>
                  </template>
                  <template v-else>{{ emptyScoreLabel }}</template>
                </span>
                <span v-if="row.attr_status === 'ip_mismatch'" class="badge danger">出口不匹配</span>
                <span v-if="row.cached_score" class="text-xs text-[var(--muted)]">{{ cachedScoreLabel(row.cached_score) }}</span>
                <span class="badge" :class="residentialBadge(row.is_residential, isAttrDisabled(row)).tone">
                  {{ residentialBadge(row.is_residential, isAttrDisabled(row)).label }}
                </span>
                <span class="badge" :class="broadcastBadge(row.is_broadcast, isAttrDisabled(row)).tone">
                  {{ broadcastBadge(row.is_broadcast, isAttrDisabled(row)).label }}
                </span>
                <span v-if="row.country_code" class="chip">{{ row.country_code }}</span>
              </div>
              <p v-if="row.reject_reason || row.tie_break_basis" class="hint mt-2 text-xs">
                {{ row.reject_reason || row.tie_break_basis }}
              </p>
            </article>
          </div>

          <div v-if="!listError && total > 0" class="pager">
            <Pagination :page="page" :total="total" :page-size="size" @update:page="loadNodes" />
          </div>
        </section>

        <!-- 宽屏右侧五段式证据详情抽屉 -->
        <NodeEvidenceDrawer
          v-if="isDesktop && selectedConfigId"
          :detail="detail"
          :loading="detailLoading"
          :error="detailError"
          :countries="config.available_countries"
          @close="closeDetail"
          @select-peer="selectNode"
          @retry="selectedConfigId && loadDetail(selectedConfigId)"
        />
      </div>
    </template>
  </template>
</template>

<style scoped>
.run-select {
  width: auto;
  min-width: 210px;
  max-width: 340px;
  min-height: 36px;
  font-size: 13px;
}
.run-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 28px;
  padding: 12px var(--pad);
}
.run-strip-item {
  display: flex;
  align-items: baseline;
  gap: 8px;
}
.empty-guide {
  text-align: center;
  padding: 48px 24px;
}
.empty-icon {
  display: inline-grid;
  place-items: center;
  width: 64px;
  height: 64px;
  border-radius: 16px;
  color: var(--green);
  background: var(--green-soft);
}
.role-tabs {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 12px var(--pad);
  border-bottom: 1px solid var(--line-soft);
  background: var(--surface-subtle);
}
.role-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: 8px;
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
  border: 1px solid transparent;
  transition: background-color .14s, color .14s, border-color .14s;
}
.role-tab:hover {
  color: var(--ink);
  background: var(--surface-hover);
}
.role-tab[aria-selected=true] {
  color: var(--good-ink);
  background: var(--surface);
  border-color: var(--green-border);
  font-weight: 650;
}
.role-count {
  font-size: 11px;
  padding: 0 6px;
  border-radius: 99px;
  background: var(--neutral-bg);
  color: var(--neutral-ink);
}
.source-summary {
  border-top: 1px solid var(--line-soft);
  padding: 0 var(--pad);
  font-size: 13px;
}
.source-summary summary {
  padding: 12px 0;
  cursor: pointer;
  color: var(--good-ink);
  font-weight: 600;
}
.source-summary table { width: 100%; white-space: nowrap; }
.source-summary th, .source-summary td {
  padding: 4px 10px;
  text-align: right;
  border-bottom: 1px solid var(--line-soft);
}
.source-summary th:first-child {
  position: sticky;
  left: 0;
  background: var(--surface);
  text-align: left;
  max-width: min(32vw, 300px);
  white-space: normal;
  overflow-wrap: anywhere;
}
.source-summary thead th { color: var(--muted); padding-block: 10px; }
.source-summary button { min-width: 40px; padding: 6px 8px; border-radius: 6px; }
.source-summary .selected > *, .source-summary button:hover { background: var(--green-soft); }
.source-summary button:hover { text-decoration: underline; }
.source-summary button[aria-pressed=true] { color: var(--good-ink); font-weight: 700; outline: 1px solid var(--green-border); }
.nodes-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 14px var(--pad);
}
.nodes-filters .search-input {
  flex: 1 1 240px;
  max-width: 340px;
}
.nodes-filters select {
  width: auto;
  min-height: 38px;
  font-size: 13px;
}
.filter-input {
  min-height: 38px;
  border: 1px solid var(--input-border);
  border-radius: 8px;
  padding: 6px 10px;
  background: var(--input-bg);
  color: var(--ink);
  font-size: 13px;
  width: 130px;
}
.filter-input:focus {
  outline: none;
  border-color: var(--green);
  box-shadow: 0 0 0 3px var(--focus-ring);
}
.asn-field {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.input-invalid {
  border-color: var(--danger-ink);
}
.score-range {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.score-input {
  width: 68px;
}

.workbench {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}
.workbench.has-drawer {
  grid-template-columns: minmax(0, 1fr) minmax(380px, 460px);
}
@media (min-width: 1360px) {
  .workbench.has-drawer {
    grid-template-columns: minmax(0, 1fr) 480px;
  }
}

.nodes-table-wrap {
  overflow-x: auto;
  max-height: calc(100dvh - 220px);
  overflow-y: auto;
}
.nodes-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  text-align: left;
}
.nodes-table thead th {
  position: sticky;
  top: 0;
  z-index: 2;
  background: var(--surface-subtle);
  color: var(--muted);
  font-weight: 600;
  font-size: 12px;
  padding: 11px 14px;
  border-bottom: 1px solid var(--line);
  white-space: nowrap;
}
.nodes-table tbody td {
  padding: 11px 14px;
  vertical-align: top;
  border-bottom: 1px solid var(--line-soft);
}
.node-row {
  cursor: pointer;
  transition: background-color .12s;
}
.node-row:hover {
  background: var(--surface-hover);
}
.node-row.selected {
  background: var(--green-soft);
}
.node-row:focus-visible {
  outline: 2px solid var(--green);
  outline-offset: -2px;
}

.mobile-cards {
  display: flex;
  flex-direction: column;
}
.mobile-card {
  position: relative;
  width: 100%;
  padding: 14px var(--pad);
  border-bottom: 1px solid var(--line-soft);
  background: transparent;
}
.card-select::after {
  content: '';
  position: absolute;
  inset: 0;
}
.mobile-card:hover {
  background: var(--surface-hover);
}
</style>
