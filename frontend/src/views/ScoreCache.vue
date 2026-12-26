<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import {
  api,
  type ClearAttributesPreview,
  type ClearAttributesResult,
  type ExitAttributeRow,
  type ExitAttributesResponse,
  type TriStateFilter
} from '@/api'
import { busy, config, errorText, notify } from '@/state'
import {
  attrStatusBadge,
  broadcastBadge,
  countryDisplay,
  formatTime,
  residentialBadge
} from '@/nodesMeta'
import BaseDialog from '@/components/common/BaseDialog.vue'
import DataTable from '@/components/common/DataTable.vue'
import Pagination from '@/components/common/Pagination.vue'
import SearchInput from '@/components/common/SearchInput.vue'
import ClearScoreCache from '@/components/ClearScoreCache.vue'
import Icon from '@/components/icons/Icon.vue'
import SourceApi from './SourceApi.vue'

const props = defineProps<{ running: boolean }>()
const showApi = ref(false)

const columns = [
  { key: 'ip', label: '出口 IP / 订阅来源' },
  { key: 'score', label: 'IPPure 评分' },
  { key: 'attributes', label: '出口 IP 属性' },
  { key: 'updated', label: '最近更新' },
  { key: 'actions', label: '操作' }
]

const rows = ref<ExitAttributeRow[]>([])
const query = ref('')
const countries = ref<string[]>([])
const country = ref('')
const asn = ref('')
const isResidential = ref<TriStateFilter>('all')
const isBroadcast = ref<TriStateFilter>('all')
const attrStatus = ref('')
const comparison = ref<'lt' | 'gt'>('lt')
const threshold = ref<number | ''>('')
const page = ref(1)
const size = ref(20)
const total = ref(0)
const loading = ref(false)
const failure = ref('')

let requestId = 0
let timer: number | undefined

const normalizedAsn = computed(() => {
  const cleaned = asn.value.trim().replace(/^AS/i, '')
  return /^[1-9]\d*$/.test(cleaned) ? cleaned : ''
})
const asnInvalid = computed(() => !!asn.value.trim() && !normalizedAsn.value)

const hasFilters = computed(() => (
  !!query.value.trim() ||
  !!country.value ||
  !!asn.value.trim() ||
  isResidential.value !== 'all' ||
  isBroadcast.value !== 'all' ||
  !!attrStatus.value ||
  threshold.value !== ''
))

async function load(target = page.value) {
  window.clearTimeout(timer)
  const id = ++requestId
  loading.value = true
  failure.value = ''
  try {
    const params = new URLSearchParams({
      page: String(target),
      size: String(size.value),
      q: query.value.trim()
    })
    if (country.value) params.set('country', country.value)
    if (normalizedAsn.value) params.set('asn', normalizedAsn.value)
    if (isResidential.value !== 'all') params.set('is_residential', isResidential.value)
    if (isBroadcast.value !== 'all') params.set('is_broadcast', isBroadcast.value)
    if (attrStatus.value) params.set('attr_status', attrStatus.value)
    if (threshold.value !== '') {
      if (threshold.value < 0 || threshold.value > 100) throw new Error('IPPure 评分筛选值需在 0 到 100 之间')
      params.set('comparison', comparison.value)
      params.set('threshold', String(threshold.value))
    }
    const result = await api<ExitAttributesResponse>(`exit-attributes?${params.toString()}`)
    if (id !== requestId) return
    countries.value = [...(result.countries ?? [])]
    if (country.value && !countries.value.includes(country.value)) countries.value.push(country.value)
    rows.value = result.items ?? []
    total.value = result.total ?? 0
    page.value = result.page ?? target
  } catch (error) {
    if (id === requestId) failure.value = errorText(error)
  } finally {
    if (id === requestId) loading.value = false
  }
}

function resetFilters() {
  query.value = ''
  country.value = ''
  asn.value = ''
  isResidential.value = 'all'
  isBroadcast.value = 'all'
  attrStatus.value = ''
  comparison.value = 'lt'
  threshold.value = ''
  void load(1)
}

watch([query, threshold, asn], () => {
  if (!query.value && threshold.value === '' && !asn.value) return void load(1)
  requestId++
  loading.value = true
  window.clearTimeout(timer)
  timer = window.setTimeout(() => void load(1), 240)
})
watch([country, isResidential, isBroadcast, attrStatus, comparison, size], () => void load(1))
watch(() => props.running, (running, prevRunning) => {
  if (!running) void load()
  if (mode.value === 'remove') {
    if (running) {
      removePreviewReqId++
      removePreview.value = null
      removePreviewIp.value = ''
      removePreviewLoading.value = false
    } else if (prevRunning && draft.value.ip.trim()) {
      void loadRemovePreview(draft.value.ip.trim())
    }
  }
})
onUnmounted(() => window.clearTimeout(timer))
void load()

const titles = { add: '新增 IPPure 评分', edit: '编辑 IPPure 评分', remove: '删除出口缓存' }
const mode = ref<keyof typeof titles>()
const draft = ref<{ ip: string; score?: number | '' }>({ ip: '' })
const editingHasScore = ref(false)
const message = ref('')
const removePreview = ref<ClearAttributesPreview | null>(null)
const removePreviewIp = ref('')
const removePreviewLoading = ref(false)
const removePreviewError = ref('')
let removePreviewReqId = 0

const canConfirmRemove = computed(() => (
  !props.running &&
  !busy.value &&
  !removePreviewLoading.value &&
  !!removePreview.value &&
  removePreviewIp.value === draft.value.ip.trim()
))

async function loadRemovePreview(ip: string) {
  const reqId = ++removePreviewReqId
  removePreview.value = null
  removePreviewIp.value = ''
  removePreviewError.value = ''
  removePreviewLoading.value = true
  try {
    const res = await api<ClearAttributesPreview>('exit-attributes/clear-preview', 'POST', {
      scope: 'ip',
      ip
    })
    if (reqId !== removePreviewReqId) return
    removePreview.value = res
    removePreviewIp.value = ip
  } catch (error) {
    if (reqId !== removePreviewReqId) return
    removePreviewError.value = errorText(error)
  } finally {
    if (reqId === removePreviewReqId) removePreviewLoading.value = false
  }
}

async function open(action: keyof typeof titles, row?: ExitAttributeRow) {
  draft.value = { ip: row?.ip ?? '', score: row?.score ?? '' }
  editingHasScore.value = row?.score != null
  message.value = ''
  removePreview.value = null
  removePreviewIp.value = ''
  removePreviewError.value = ''
  mode.value = action
  if (action === 'remove' && row?.ip) {
    await loadRemovePreview(row.ip)
  }
}

async function save() {
  if (busy.value || props.running || !mode.value) return
  const action = mode.value
  const ip = draft.value.ip.trim()
  if (action === 'remove' && !canConfirmRemove.value) return
  message.value = ''
  if (action !== 'remove') {
    const rawScore = draft.value.score
    const numeric = Number(rawScore)
    if (rawScore === '' || rawScore == null || !Number.isInteger(numeric) || numeric < 0 || numeric > 100) {
      message.value = 'IPPure 评分须为 0 到 100 之间的整数'
      return
    }
  }
  busy.value = true
  try {
    if (action === 'remove') {
      const res = await api<ClearAttributesResult>('exit-attributes/clear', 'POST', { scope: 'ip', ip })
      if (!res.ok) throw new Error(res.error || '删除失败')
    } else {
      const method = (action === 'add' || !editingHasScore.value) ? 'POST' : 'PUT'
      await api('score-cache', method, { ip, score: Number(draft.value.score) })
    }
    mode.value = undefined
    notify(action === 'remove' ? '已删除该出口的 IPPure 评分、出口 IP 属性和节点历史' : 'IPPure 评分已保存，下次检测时生效')
    if (action === 'add') query.value = ''
    await load(action === 'add' ? 1 : page.value)
  } catch (error) {
    message.value = errorText(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="page-title">
    <h1>属性与评分缓存</h1>
    <div class="actions">
      <button type="button" class="btn btn-secondary" :disabled="!config" @click="showApi = true">
        <Icon name="book" size="sm" />API 文档
      </button>
      <ClearScoreCache :running="running" @cleared="load(1)" />
      <button type="button" class="btn btn-primary" :disabled="busy || running" @click="open('add')">
        <Icon name="plus" size="sm" />新增 IPPure 评分
      </button>
    </div>
  </div>
  <p class="hint mb-4">
    IPPure 评分越低，风险越低。采集后 24 小时内直接复用，过期后检测时重新查询。未取得新分时，沿用同一出口 IP 的过期评分。{{ running ? '检测中，结束后可修改或清理缓存。' : '' }}
  </p>
  <SourceApi v-if="showApi && config" :config="config" scores-only @close="showApi = false" />

  <section class="panel overflow-hidden scores">
    <div class="filter-bar flex-wrap">
      <SearchInput v-model="query" placeholder="搜索订阅名、节点名、IP、ASN 或运营商" />
      <select v-model="isResidential" aria-label="住宅属性筛选">
        <option value="all">住宅属性：全部</option>
        <option value="true">住宅</option>
        <option value="false">非住宅</option>
        <option value="unknown">未知</option>
      </select>
      <select v-model="isBroadcast" aria-label="广播属性筛选">
        <option value="all">广播属性：全部</option>
        <option value="true">广播</option>
        <option value="false">非广播</option>
        <option value="unknown">未知</option>
      </select>
      <select v-model="attrStatus" aria-label="属性状态筛选">
        <option value="">属性状态：全部</option>
        <option value="valid">完整有效</option>
        <option value="partial">部分缺失</option>
        <option value="expired">已过期</option>
        <option value="failed">查询失败</option>
        <option value="disabled">未启用</option>
        <option value="ip_mismatch">出口不匹配</option>
      </select>
      <select v-model="country" aria-label="国家或地区">
        <option value="">全部国家或地区</option>
        <option v-for="code in countries" :key="code" :value="code">
          {{ code === 'unknown' ? '未知地区' : countryDisplay(code, config?.available_countries) }}
        </option>
      </select>
      <div class="inline-flex items-center gap-1.5">
        <input v-model="asn" type="text" inputmode="numeric" class="asn-input mono tabular"
          :class="{ 'input-invalid': asnInvalid }" aria-label="ASN 筛选" placeholder="ASN" />
        <span v-if="asnInvalid" class="error-text text-xs">需正整数</span>
      </div>
      <div class="flex items-center gap-2">
        <span class="text-sm text-[var(--muted)] whitespace-nowrap">IPPure 评分</span>
        <select v-model="comparison" aria-label="IPPure 评分比较方式">
          <option value="lt">小于</option>
          <option value="gt">大于</option>
        </select>
        <input v-model.number="threshold" type="number" min="0" max="100" step="any" aria-label="IPPure 评分阈值" placeholder="不限" />
        <span class="text-xs text-[var(--muted)]">%</span>
      </div>
      <button v-if="hasFilters" type="button" class="text-link" @click="resetFilters">重置筛选</button>
      <select v-model.number="size" aria-label="每页条数">
        <option v-for="count in [20, 50, 100]" :key="count" :value="count">每页 {{ count }} 条</option>
      </select>
      <button type="button" class="btn btn-secondary" :disabled="loading" @click="load()">刷新列表</button>
    </div>

    <div v-if="failure" class="alert mx-5 mb-4" role="alert">
      {{ failure }} <button type="button" class="text-link" @click="load()">重试</button>
    </div>

    <DataTable v-else :columns="columns" :data="rows" :loading="loading">
      <template #empty>{{ hasFilters ? '没有匹配的出口缓存' : '暂无属性与评分缓存' }}</template>
      <template #cell-ip="{ row }">
        <div class="break-all">
          <div class="flex flex-wrap items-center gap-1.5">
            <strong class="mono tabular">{{ row.ip }}</strong>
            <span v-if="row.ip_family" class="chip mono">{{ row.ip_family.toUpperCase() }}</span>
            <span v-if="row.country" class="chip">{{ row.country }}</span>
          </div>
          <small class="block">{{ row.sources?.join('、') || '暂无订阅来源' }}</small>
          <details v-if="row.names?.length" :key="row.ip">
            <summary class="text-link cursor-pointer">{{ row.names.length }} 个节点</summary>
            <small>{{ row.names.join('、') }}</small>
          </details>
        </div>
      </template>
      <template #cell-score="{ row }">
        <span v-if="row.score == null" class="text-[var(--muted)]">无评分</span>
        <template v-else>
          <span class="mono tabular font-semibold">{{ row.score }}%</span>
          <span v-if="row.score_fresh === false" class="badge amber ml-1">已过期</span>
          <small v-if="row.score_checked_at" class="block tabular">{{ formatTime(row.score_checked_at) }} 采集</small>
        </template>
      </template>
      <template #cell-attributes="{ row }">
        <div class="flex flex-wrap items-center gap-1">
          <span class="badge" :class="residentialBadge(row.is_residential, row.attr_status === 'disabled').tone">
            {{ residentialBadge(row.is_residential, row.attr_status === 'disabled').label }}
          </span>
          <span class="badge" :class="broadcastBadge(row.is_broadcast, row.attr_status === 'disabled').tone">
            {{ broadcastBadge(row.is_broadcast, row.attr_status === 'disabled').label }}
          </span>
          <span v-if="row.attr_status" class="badge" :class="attrStatusBadge(row.attr_status).tone">
            {{ attrStatusBadge(row.attr_status).label }}
          </span>
        </div>
        <small v-if="row.asn || row.as_organization" class="mt-1">
          {{ row.asn ? `AS${row.asn}` : '' }}{{ row.asn && row.as_organization ? ' · ' : '' }}{{ row.as_organization || '' }}
        </small>
        <small v-if="row.expires_at" class="mono tabular">属性过期：{{ formatTime(row.expires_at) }}</small>
      </template>
      <template #cell-updated="{ row }">
        <span class="mono tabular text-xs text-[var(--muted)]">{{ formatTime(row.updated || row.checked_at) }}</span>
      </template>
      <template #cell-actions="{ row }">
        <div class="flex gap-3">
          <button type="button" class="text-link disabled:opacity-50" :disabled="busy || running" @click="open('edit', row)">编辑</button>
          <button type="button" class="error-text disabled:opacity-50" :disabled="busy || running" @click="open('remove', row)">删除</button>
        </div>
      </template>
    </DataTable>

    <div v-if="!failure" class="pager"><Pagination :page="page" :total="total" :page-size="size" @update:page="load" /></div>
  </section>

  <BaseDialog :show="!!mode" :title="mode ? titles[mode] : ''" width="narrow" @close="!busy && (mode = undefined)">
    <form id="score-form" class="space-y-4" novalidate @submit.prevent="save">
      <template v-if="mode === 'remove'">
        <p class="break-all">确认删除 <strong class="mono">{{ draft.ip }}</strong> 的 IPPure 评分、出口 IP 属性和节点历史？此操作无法撤销。</p>
        <div v-if="removePreviewLoading" class="hint" role="status">正在计算影响范围…</div>
        <p v-else-if="removePreviewError" class="alert" role="alert">
          影响预览加载失败：{{ removePreviewError }}
          <button type="button" class="text-link ml-2" @click="loadRemovePreview(draft.ip)">重试预览</button>
        </p>
        <dl v-else-if="removePreview" class="impact-grid tabular" data-testid="row-delete-preview">
          <div><dt>IPPure 评分</dt><dd>{{ removePreview.affected_score_rows }}</dd></div>
          <div><dt>出口 IP 属性</dt><dd>{{ removePreview.affected_attribute_rows }}</dd></div>
          <div><dt>节点历史</dt><dd>{{ removePreview.affected_history_nodes }}</dd></div>
        </dl>
      </template>
      <template v-else>
        <label class="field">出口 IP
          <input v-model="draft.ip" name="ip" required maxlength="64" placeholder="精确 IPv4 或 IPv6" :disabled="busy || mode !== 'add'" />
        </label>
        <label class="field">IPPure 评分（0–100 的整数，分数越低风险越低）
          <input v-model.number="draft.score" type="number" name="score" required min="0" max="100" step="1" placeholder="填写 0–100 整数" :disabled="busy" />
        </label>
        <p class="hint">修改后的 IPPure 评分供同一出口 IP 的节点优先复用 24 小时。如需移除该出口缓存，请关闭弹窗后点击该行的「删除」。</p>
      </template>
      <p v-if="running || message" class="alert" role="alert">{{ running ? '请等待检测结束' : message }}</p>
    </form>
    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="busy" @click="mode = undefined">取消</button>
      <button type="submit" form="score-form" class="btn" :class="mode === 'remove' ? 'bg-red-600 text-white' : 'btn-primary'"
        :disabled="mode === 'remove' ? !canConfirmRemove : (running || busy)">{{ mode === 'remove' ? '确认删除' : '保存评分' }}</button>
    </template>
  </BaseDialog>
</template>

<style scoped>
.scores .filter-bar input[type=number] { width: 84px; }
.scores .filter-bar .asn-input {
  width: 96px;
  min-height: 38px;
  border: 1px solid var(--input-border);
  border-radius: 8px;
  padding: 6px 10px;
  background: var(--input-bg);
  color: var(--ink);
  font-size: 13px;
}
.scores .filter-bar .input-invalid { border-color: var(--danger-ink); }
.scores .filter-bar div select { width: auto; }
.scores .filter-bar > div { flex-wrap: wrap; }
.impact-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.impact-grid dt { font-size: 12px; color: var(--muted); }
.impact-grid dd { font-size: 15px; font-weight: 700; color: var(--ink); }
@media (min-width: 768px) {
  .scores :deep(th:first-child) { width: 28%; }
  .scores :deep(th:nth-child(2)) { width: 112px; }
  .scores :deep(th:nth-child(3)) { width: 32%; }
  .scores :deep(th:nth-child(4)) { width: 154px; }
  .scores :deep(th:last-child) { width: 110px; }
}
</style>
