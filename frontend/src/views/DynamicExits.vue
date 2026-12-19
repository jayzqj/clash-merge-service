<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { api } from '@/api'
import { busy, copyText, errorText, notify } from '@/state'
import ExitSite from '@/components/ExitSite.vue'
import Icon from '@/components/icons/Icon.vue'
import BaseDialog from '@/components/common/BaseDialog.vue'
import DataTable from '@/components/common/DataTable.vue'
import Pagination from '@/components/common/Pagination.vue'
import SearchInput from '@/components/common/SearchInput.vue'

const props = defineProps<{ running: boolean; sites?: Record<string, string[]> }>()
type Row = { id: string; name: string; server: string; protocol: string; ips: string[]; ip_sites?: Record<string, string[]>; marked: string; seen: string }
const columns = [{ key: 'name', label: '节点 / 入口' }, { key: 'protocol', label: '协议' },
  { key: 'ips', label: '已观测出口 IP / 查询网站' }, { key: 'count', label: '出口 IP 数量' },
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
  <p class="hint mb-3">每个 IP 下方列出曾观测到该地址的网站。点击链接会在当前浏览器打开，请先在本机切换到要测试的节点。{{ running ? '检测结束后可解除标记。' : '' }}</p>
  <details v-if="sites" class="panel block-panel mb-4">
    <summary>手动测试 · 全部出口查询站</summary>
    <p class="hint mt-2">旧记录未保存来源时，可用这些站点自行复测。</p>
    <div v-for="(urls, label) in sites" :key="label" class="flex flex-wrap items-center gap-x-4 mt-2">
      <strong class="text-sm">{{ label }}</strong>
      <ExitSite v-for="url in urls" :key="url" :url="url" />
    </div>
  </details>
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
      <template #cell-ips="{ row }">
        <div class="min-w-0 space-y-3">
          <div v-for="ip in row.ips" :key="ip" class="flex flex-col items-start">
            <div class="flex items-center gap-1 max-w-full">
              <strong class="break-all">{{ ip }}</strong>
              <button class="text-link shrink-0 p-1" :aria-label="`复制 IP ${ip}`" title="复制 IP" @click="copyText(ip)">
                <Icon name="copy" size="sm" />
              </button>
            </div>
            <ExitSite v-for="url in row.ip_sites?.[ip]" :key="url" :url="url" />
            <small v-if="!row.ip_sites?.[ip]?.length">来源未记录</small>
          </div>
          <span v-if="!row.ips.length">未记录</span>
        </div>
      </template>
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
