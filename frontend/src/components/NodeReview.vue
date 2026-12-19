<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, type Status } from '@/api'
import { copyText, errorText, notify } from '@/state'
import Pagination from './common/Pagination.vue'
import SearchInput from './common/SearchInput.vue'

type Row = { id: number; reason: string; label: string; protocol?: string; server?: string; port?: string; blocked?: string }
type Link = { id: string; url: string; count: number; expires: number }
const props = defineProps<{ counts: Record<string, number>; snapshot?: string; started: string }>()
const rows = ref<Row[]>([])
const links = ref<Link[]>([])
const selected = ref(new Set<number>())
const step = ref('')
const query = ref('')
const protocol = ref('')
const page = ref(1)
const size = 20
const loading = ref(false)
const saving = ref(false)
const failure = ref('')
const total = computed(() => Object.values(props.counts).reduce((sum, count) => sum + count, 0))
const protocols = computed(() => [...new Set(rows.value.map(row => row.protocol).filter(Boolean))].sort())
const matches = computed(() => {
  const term = query.value.trim().toLowerCase()
  return rows.value.filter(row => (step.value === '*' ? selected.value.has(row.id) : !step.value || step.value === row.reason)
    && (!protocol.value || protocol.value === row.protocol)
    && (!term || `${row.label} ${row.server || ''} ${row.port || ''} ${row.reason}`.toLowerCase().includes(term)))
})
const visible = computed(() => matches.value.slice((page.value - 1) * size, page.value * size))
const selectable = computed(() => matches.value.filter(row => !row.blocked))
const all = computed(() => selectable.value.length > 0 && selectable.value.every(row => selected.value.has(row.id)))
watch([step, query, protocol], () => { page.value = 1 })
watch(matches, list => { page.value = Math.min(page.value, Math.max(1, Math.ceil(list.length / size))) })

async function load() {
  loading.value = true
  failure.value = ''
  try {
    if (props.snapshot) {
      rows.value = (await api<{ rows: Row[] }>(`node-review?snapshot=${props.snapshot}`)).rows
    } else {
      const last = (await api<Status>('status')).last_run
      if (!last?.rejections || last.started_at !== props.started) throw Error('报告已更新，请刷新页面')
      let id = 0
      rows.value = Object.entries(last.rejections).flatMap(([reason, labels]) =>
        labels.map(label => ({ id: id++, reason, label })))
    }
  } catch (error) { failure.value = errorText(error) }
  finally { loading.value = false }
}
onMounted(load)

function toggleMatches() {
  const next = new Set(selected.value)
  const remove = all.value
  for (const row of selectable.value) {
    if (remove) next.delete(row.id)
    else next.add(row.id)
  }
  selected.value = next
}

async function generate() {
  saving.value = true
  try {
    const link = await api<Link>('node-review', 'POST', { snapshot: props.snapshot, ids: [...selected.value] })
    link.url = new URL(link.url, window.location.origin).href
    links.value.unshift(link)
  } catch (error) { notify(errorText(error), 'error') }
  finally { saving.value = false }
}
async function revoke(link: Link) {
  try {
    await api(`node-review/${link.id}`, 'DELETE')
    links.value = links.value.filter(item => item.id !== link.id)
    notify('核对订阅已撤销')
  } catch (error) { notify(errorText(error), 'error') }
}
</script>

<template>
  <section class="panel block-panel">
    <div class="split">
      <h2>筛选排除明细 · {{ total }} 个</h2>
      <div v-if="snapshot" class="flex gap-3 items-center flex-wrap">
        <button class="text-link" :disabled="!selected.size" @click="selected.clear()">清空选择</button>
        <button class="btn btn-primary" :disabled="saving || !selected.size" @click="generate">
          {{ saving ? '生成中…' : `生成 Clash 订阅（${selected.size}）` }}
        </button>
      </div>
    </div>
    <p v-if="snapshot" class="hint mt-2">可跨步骤、跨页勾选。核对订阅只含选中节点，不附加前置，不影响正式订阅。链接有效期 24 小时，含节点凭据，请勿分享。</p>
    <p v-else class="info mt-3">本轮仅有排除名称，可查看和搜索。下一轮检测保存节点配置后即可勾选生成订阅。</p>
    <div v-for="link in links" :key="link.id" class="info split mt-3">
      <span>核对订阅 · {{ link.count }} 个节点 · {{ new Date(link.expires * 1000).toLocaleString() }} 到期</span>
      <div class="flex gap-3">
        <button class="btn btn-secondary" @click="copyText(link.url)">复制订阅地址</button>
        <button class="text-link" @click="revoke(link)">撤销链接</button>
      </div>
    </div>
    <div class="review mt-4">
      <nav aria-label="筛选步骤">
        <button :aria-pressed="step === ''" @click="step = ''">全部步骤 <span>{{ total }}</span></button>
        <button v-if="snapshot" :aria-pressed="step === '*'" @click="step = '*'">已选择 <span>{{ selected.size }}</span></button>
        <button v-for="(count, reason) in counts" :key="reason" :aria-pressed="step === reason"
          @click="step = String(reason)">{{ reason }} <span>{{ count }}</span></button>
      </nav>
      <div class="min-w-0">
        <div class="flex flex-wrap gap-3 items-center mb-3">
          <SearchInput v-model="query" placeholder="搜索节点、入口、出口 IP 或步骤" />
          <select v-if="snapshot" v-model="protocol" aria-label="筛选排除协议">
            <option value="">全部协议</option><option v-for="item in protocols" :key="item">{{ item }}</option>
          </select>
          <button v-if="snapshot" class="text-link" :disabled="!selectable.length" @click="toggleMatches">
            {{ all ? '取消全选' : '全选筛选结果' }}（{{ selectable.length }}）
          </button>
        </div>
        <p v-if="loading" class="hint">正在加载排除明细…</p>
        <div v-else-if="failure" class="alert">{{ failure }} <button class="text-link" @click="load">重试</button></div>
        <p v-else-if="!visible.length" class="empty">没有符合条件的节点</p>
        <template v-else>
          <div class="max-h-[32rem] overflow-auto">
            <label v-for="row in visible" :key="row.id" class="node">
              <input v-if="snapshot" v-model="selected" type="checkbox" :value="row.id" :disabled="!!row.blocked" />
              <span class="flex-1 break-all">{{ row.label }}
                <small v-if="snapshot">{{ row.protocol }} · {{ row.server }}{{ row.port ? `:${row.port}` : '' }}
                  <span v-if="row.blocked" class="error-text"> · {{ row.blocked }}，仅供查看</span>
                </small>
              </span>
              <span class="hint">{{ row.reason }}</span>
            </label>
          </div>
          <Pagination v-model:page="page" class="mt-3" :total="matches.length" :page-size="size" />
        </template>
      </div>
    </div>
  </section>
</template>

<style scoped>
.review { display: grid; grid-template-columns: 13rem minmax(0, 1fr); gap: 1.5rem; }
nav { max-height: 38rem; overflow: auto; }
nav button { display: flex; justify-content: space-between; width: 100%; padding: 9px 12px; border-radius: 8px; font-size: 14px; }
nav button:hover, .node:hover { background: var(--paper); }
nav button[aria-pressed=true] { color: var(--green); background: #e6f3ed; font-weight: 600; }
.node { display: flex; align-items: center; gap: 10px; padding: 10px 6px; border-top: 1px solid var(--line); font-size: 14px; cursor: pointer; }
.node input { flex: none; width: 16px; height: 16px; }
.search-input { flex: 1 1 220px; min-width: 0; }
select { width: auto; }
@media (max-width: 900px) {
  .review { grid-template-columns: minmax(0, 1fr); gap: 1rem; }
  nav { display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); max-height: 11rem; }
  nav button { padding: 8px; font-size: 13px; }
  .node .hint { max-width: 6rem; }
}
</style>
