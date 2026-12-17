<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { api } from '@/api'
import { busy, config, errorText, notify } from '@/state'
import BaseDialog from '@/components/common/BaseDialog.vue'
import DataTable from '@/components/common/DataTable.vue'
import Pagination from '@/components/common/Pagination.vue'
import SearchInput from '@/components/common/SearchInput.vue'
import ClearScoreCache from '@/components/ClearScoreCache.vue'
import Icon from '@/components/icons/Icon.vue'

const props = defineProps<{ running: boolean }>()
const metrics = [
  { key: 'score', label: '纯净度', min: 0, max: 100 },
  { key: 'cf_score', label: 'CF', min: 0, max: 100 },
  { key: 'ig_score', label: 'IG', min: 1, max: 99 }
] as const
type Metric = typeof metrics[number]['key']
type Row = { ip: string; sources: string[]; names: string[]; country?: string; updated: string } & Partial<Record<Metric, number>>
const columns = [{ key: 'ip', label: '出口 IP / 订阅来源' }, { key: 'score', label: '纯净度 ↑' }, ...metrics.slice(1),
  { key: 'updated', label: '最近更新（北京）' }, { key: 'actions', label: '操作' }]
const rows = ref<Row[]>([])
const query = ref('')
const countries = ref<string[]>([])
const country = ref('')
const comparison = ref('lt')
const threshold = ref<number | ''>('')
const page = ref(1)
const size = ref(20)
const total = ref(0)
const loading = ref(false)
const failure = ref('')
let requestId = 0
let timer: number

async function load(target = page.value) {
  window.clearTimeout(timer)
  const id = ++requestId
  loading.value = true
  failure.value = ''
  try {
    const params = new URLSearchParams({ page: String(target), size: String(size.value), q: query.value.trim() })
    if (country.value) params.set('country', country.value)
    if (threshold.value !== '') {
      if (threshold.value < 0 || threshold.value > 100) throw new Error('纯净度筛选值需在 0 到 100 之间')
      params.set('comparison', comparison.value)
      params.set('threshold', String(threshold.value))
    }
    const result = await api<{ items: Row[]; total: number; page: number; countries: string[] }>(`score-cache?${params}`)
    if (id !== requestId) return
    countries.value = result.countries
    if (country.value && !countries.value.includes(country.value)) countries.value.push(country.value)
    rows.value = result.items
    total.value = result.total
    page.value = result.page
  } catch (error) {
    if (id === requestId) failure.value = errorText(error)
  } finally {
    if (id === requestId) loading.value = false
  }
}
watch([query, threshold], () => {
  if (!query.value && threshold.value === '') return void load(1)
  requestId++
  loading.value = true
  window.clearTimeout(timer)
  timer = window.setTimeout(() => load(1), 250)
})
watch([country, comparison, size], () => load(1))
watch(() => props.running, running => { if (!running) load() })
onUnmounted(() => window.clearTimeout(timer))
load()

const titles = { add: '新增评分', edit: '编辑评分', remove: '删除评分' }
const mode = ref<keyof typeof titles>()
const draft = ref<{ ip: string } & Partial<Record<Metric, number | ''>>>({ ip: '' })
const message = ref('')
function open(action: keyof typeof titles, row?: Row) {
  draft.value = { ip: row?.ip ?? '', score: row?.score, cf_score: row?.cf_score, ig_score: row?.ig_score }
  message.value = ''
  mode.value = action
}
async function save() {
  if (busy.value || props.running || !mode.value) return
  const action = mode.value
  const ip = draft.value.ip.trim()
  busy.value = true
  message.value = ''
  try {
    if (action === 'remove') {
      await api('score-cache/clear', 'POST', { scope: 'ip', ip })
    } else {
      const data = { ...draft.value, ip }
      for (const { key } of metrics) if (data[key] === '') delete data[key]
      await api('score-cache', action === 'add' ? 'POST' : 'PUT', data)
    }
    mode.value = undefined
    notify(action === 'remove' ? '已删除该出口的评分和节点历史' : '评分已保存，下次检测时生效')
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
    <h1>评分缓存</h1>
    <div class="actions">
      <ClearScoreCache :running="running" @cleared="load(1)" />
      <button class="btn btn-primary" :disabled="busy || running" @click="open('add')"><Icon name="plus" size="sm" />新增评分</button>
    </div>
  </div>
  <p class="hint mb-4">同一出口的节点共享评分。按纯净度从低到高排列，未评分的出口排在最后。{{ running ? '检测中，结束后可修改评分。' : '' }}</p>
  <section class="panel overflow-hidden scores">
    <div class="filter-bar flex-wrap">
      <SearchInput v-model="query" placeholder="搜索订阅名、节点名、IP 或分数" />
      <select v-model="country" aria-label="国家或地区">
        <option value="">全部国家或地区</option>
        <option v-for="code in countries" :key="code" :value="code">
          {{ code === 'unknown' ? '未知地区' : [config?.available_countries[code], code].filter(Boolean).join(' · ') }}
        </option>
      </select>
      <div class="flex items-center gap-2">
        <span class="text-sm">纯净度</span>
        <select v-model="comparison" aria-label="纯净度比较方式">
          <option value="lt">小于</option><option value="gt">大于</option>
        </select>
        <input v-model.number="threshold" type="number" min="0" max="100" step="any" aria-label="纯净度阈值" placeholder="不限" />
        <span>%</span>
      </div>
      <button v-if="query || country || threshold !== ''" class="text-link" @click="query = ''; country = ''; threshold = ''; comparison = 'lt'">重置筛选</button>
      <select v-model.number="size" aria-label="每页条数">
        <option v-for="count in [20, 50, 100]" :key="count" :value="count">每页 {{ count }} 条</option>
      </select>
      <button class="btn btn-secondary" :disabled="loading" @click="load()">刷新列表</button>
    </div>
    <div v-if="failure" class="alert" role="alert">{{ failure }} <button class="text-link" @click="load()">重试</button></div>
    <DataTable v-else :columns="columns" :data="rows" :loading="loading">
      <template #empty>{{ query ? '没有匹配的评分' : '暂无评分缓存' }}</template>
      <template #cell-ip="{ row }">
        <div class="break-all"><strong>{{ row.ip }}</strong> {{ row.country }}
          <small class="block">{{ row.sources.join('、') || '暂无订阅来源' }}</small>
          <details v-if="row.names.length" :key="row.ip"><summary class="text-link cursor-pointer">{{ row.names.length }} 个节点</summary>
            <small>{{ row.names.join('、') }}</small>
          </details>
        </div>
      </template>
      <template #cell-score="{ row }">{{ row.score == null ? '—' : `${row.score}%` }}</template>
      <template #cell-updated="{ row }"><span class="text-gray-500">{{ row.updated.slice(0, 19).replace('T', ' ') }}</span></template>
      <template #cell-actions="{ row }">
        <div class="flex gap-3">
          <button class="text-link disabled:opacity-50" :disabled="busy || running" @click="open('edit', row)">编辑</button>
          <button class="text-red-600 disabled:opacity-50" :disabled="busy || running" @click="open('remove', row)">删除</button>
        </div>
      </template>
    </DataTable>
    <div v-if="!failure" class="pager"><Pagination :page="page" :total="total" :page-size="size" @update:page="load" /></div>
  </section>
  <BaseDialog :show="!!mode" :title="mode ? titles[mode] : ''" width="narrow" @close="!busy && (mode = undefined)">
    <form id="score-form" class="space-y-4" @submit.prevent="save">
      <p v-if="mode === 'remove'" class="break-all">确认删除 {{ draft.ip }} 的全部评分和关联节点历史？此操作无法撤销。</p>
      <template v-else>
        <label class="field">出口 IP<input v-model="draft.ip" name="ip" required maxlength="64" placeholder="IPv4 或 IPv6" :disabled="busy || mode !== 'add'" /></label>
        <div class="grid grid-cols-3 gap-3">
          <label v-for="item in metrics" :key="item.key" class="field">{{ item.label }}
            <input v-model.number="draft[item.key]" type="number" :name="item.key" :min="item.min" :max="item.max"
              :placeholder="`${item.min}–${item.max}`" :disabled="busy" />
          </label>
        </div>
        <p class="hint">至少填写一项。留空会移除该项评分。修改会影响共用此出口的所有节点，修改过的分数当天优先复用。</p>
      </template>
      <p v-if="running || message" class="alert" role="alert">{{ running ? '请等待检测结束' : message }}</p>
    </form>
    <template #footer>
      <button class="btn btn-secondary" :disabled="busy" @click="mode = undefined">取消</button>
      <button type="submit" form="score-form" class="btn" :class="mode === 'remove' ? 'bg-red-600 text-white' : 'btn-primary'"
        :disabled="running || busy">{{ mode === 'remove' ? '确认删除' : '保存评分' }}</button>
    </template>
  </BaseDialog>
</template>

<style scoped>
.scores .filter-bar input[type=number] { width: 88px; }
.scores .filter-bar div select { width: auto; }
.scores .filter-bar > div { flex-wrap: wrap; }
@media (min-width: 768px) {
  .scores :deep(th:nth-child(n+2):nth-child(-n+4)) { width: 78px; }
  .scores :deep(th:nth-child(2)) { width: 104px; }
  .scores :deep(th:first-child) { width: auto; }
  .scores :deep(th:nth-child(5)) { width: 162px; }
  .scores :deep(th:last-child) { width: 120px; }
}
</style>
