<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { api } from '@/api'
import { busy, errorText, notify } from '@/state'
import BaseDialog from '@/components/common/BaseDialog.vue'
import DataTable from '@/components/common/DataTable.vue'
import Pagination from '@/components/common/Pagination.vue'
import SearchInput from '@/components/common/SearchInput.vue'

const props = defineProps<{ running: boolean }>()
type Row = { id: string; name: string; server: string; protocol: string; ips: string[]; marked: string; seen: string }
const columns = [{ key: 'name', label: '节点 / 入口' }, { key: 'protocol', label: '协议' },
  { key: 'ips', label: '已观测出口 IP' }, { key: 'count', label: '出口 IP 数量' },
  { key: 'seen', label: '最近出现 / 首次标记（北京）' }, { key: 'actions', label: '操作' }]
const rows = ref<Row[]>([])
const query = ref('')
const page = ref(1)
const size = ref(20)
const total = ref(0)
const loading = ref(false)
const failure = ref('')
const target = ref<Row | 'all'>()
let requestId = 0
let timer: number

async function load(next = page.value) {
  window.clearTimeout(timer)
  const id = ++requestId
  loading.value = true
  failure.value = ''
  try {
    const params = new URLSearchParams({ page: String(next), size: String(size.value), q: query.value.trim() })
    const result = await api<{ items: Row[]; total: number; page: number }>(`dynamic-exits?${params}`)
    if (id !== requestId) return
    rows.value = result.items.map(row => ({ ...row, ips: [...new Set(row.ips)] }))
    total.value = result.total
    page.value = result.page
  } catch (error) {
    if (id === requestId) failure.value = errorText(error)
  } finally {
    if (id === requestId) loading.value = false
  }
}
watch(query, () => {
  requestId++
  window.clearTimeout(timer)
  timer = window.setTimeout(() => load(1), 250)
})
watch(size, () => load(1))
watch(() => props.running, running => { if (!running) load() })
onUnmounted(() => window.clearTimeout(timer))
load()

async function clear() {
  if (!target.value || props.running || busy.value) return
  busy.value = true
  try {
    const payload = target.value === 'all' ? { scope: 'all' } : { scope: 'node', id: target.value.id }
    const result = await api<{ cleared: number }>('dynamic-exits/clear', 'POST', payload)
    target.value = undefined
    notify(`已解除 ${result.cleared} 条动态标记`)
    await load()
  } catch (error) {
    notify(errorText(error), 'error')
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <div class="page-title">
    <h1>动态出口</h1>
    <button class="btn btn-secondary" :disabled="busy || running || loading || !!query || !total || !!failure" @click="target = 'all'">解除全部动态标记</button>
  </div>
  <p class="hint mb-4">这里记录观察到出口变化的节点，是否排除取决于出口策略。旧记录在再次检测到节点时补充名称和入口，未保存的 IP 无法追溯。{{ running ? '检测结束后可解除标记。' : '' }}</p>
  <section class="panel overflow-hidden scores dynamic-exits">
    <div class="filter-bar flex-wrap">
      <SearchInput v-model="query" placeholder="搜索节点名、协议、入口、出口 IP 或指纹" />
      <select v-model.number="size" aria-label="每页条数"><option v-for="count in [20, 50, 100]" :key="count" :value="count">每页 {{ count }} 条</option></select>
      <button class="btn btn-secondary" :disabled="loading" @click="load()">刷新列表</button>
    </div>
    <div v-if="failure" class="alert" role="alert">{{ failure }}</div>
    <DataTable v-else :columns="columns" :data="rows" :loading="loading">
      <template #empty>{{ query ? '没有匹配的动态节点' : '暂无动态出口记录' }}</template>
      <template #cell-name="{ row }"><div class="break-all"><strong>{{ row.name || '旧记录' }}</strong><small class="block">{{ row.server || '入口未知' }} · {{ row.id.slice(0, 12) }}</small></div></template>
      <template #cell-protocol="{ row }">{{ row.protocol || '未知' }}</template>
      <template #cell-ips="{ row }"><div><div v-for="ip in row.ips" :key="ip">{{ ip }}</div><span v-if="!row.ips.length">未记录</span></div></template>
      <template #cell-count="{ row }">{{ row.ips.length || '—' }}</template>
      <template #cell-seen="{ row }"><div class="whitespace-nowrap">{{ row.seen || '未知' }}<small class="block">{{ row.marked || '未知' }}</small></div></template>
      <template #cell-actions="{ row }"><button class="text-link" :disabled="busy || running" @click="target = row">解除标记</button></template>
    </DataTable>
    <div v-if="!failure" class="pager"><Pagination :page="page" :total="total" :page-size="size" @update:page="load" /></div>
  </section>
  <BaseDialog :show="!!target" title="解除动态标记" width="narrow" @close="!busy && (target = undefined)">
    <p class="break-all">{{ target === 'all' ? `将解除全部 ${total} 条动态标记` : `将解除 ${target?.name || '旧记录'}（${target?.id.slice(0, 12)}）的动态标记` }}，并删除对应的动态出口记录。下次完整检测时重新验证，当前订阅和固定出口缓存保持不变。</p>
    <template #footer>
      <button class="btn btn-secondary" :disabled="busy" @click="target = undefined">取消</button>
      <button class="btn btn-primary" :disabled="busy || running" @click="clear">确认解除</button>
    </template>
  </BaseDialog>
</template>
