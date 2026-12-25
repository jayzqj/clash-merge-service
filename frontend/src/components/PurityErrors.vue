<script setup lang="ts">
import { ref, shallowRef } from 'vue'
import { api, type PurityIssue } from '@/api'
import { errorText } from '@/state'
import Icon from './icons/Icon.vue'

const props = defineProps<{ metric: 'purity' | 'cf' | 'ig' | 'exit'; startedAt: string; total: number; groups: { reason: string; count: number }[] }>()
const labels = { purity: 'IPPure 评分', cf: 'CF（IPPure）评分', ig: 'IG Systems评分', exit: '出口查询' }
const selected = ref('')
const loading = ref(false)
const error = ref('')
const page = ref(1)
const pages = ref(1)
const items = shallowRef<PurityIssue[]>([])
let requestId = 0

async function load(reason: string, number = 1) {
  const id = ++requestId
  selected.value = reason
  page.value = number
  items.value = []
  error.value = ''
  loading.value = !!reason
  if (!reason) return
  try {
    const params = new URLSearchParams({ started_at: props.startedAt, metric: props.metric, reason, page: String(number) })
    const result = await api<{ items: PurityIssue[]; total: number; page_size: number }>(`purity-errors?${params}`)
    if (id !== requestId) return
    items.value = result.items
    pages.value = Math.ceil(result.total / result.page_size)
  } catch (caught) {
    if (id === requestId) error.value = errorText(caught)
  } finally {
    if (id === requestId) loading.value = false
  }
}
</script>

<template>
  <section class="panel block-panel purity-errors">
    <div class="split">
      <h2><Icon name="pulse" />{{ labels[metric] }}失败统计</h2>
      <span class="badge" :class="total ? 'amber' : 'good'">{{ total ? `涉及 ${total} 个节点` : '本轮无异常' }}</span>
    </div>
    <template v-if="total">
      <p v-if="metric === 'exit'" class="hint mt-2">点击原因查看未取得完整出口信息的节点。已由 ip.sb 补回的节点不计入失败。</p>
      <p v-else class="hint mt-2">点击原因查看节点和每次请求的明细。同一节点在每类中只计一次，可能涉及多类。统计包含重试成功、采用缓存和冷却跳过的节点。</p>
      <div class="mt-4 flex flex-wrap gap-2">
        <button v-for="group in groups" :key="group.reason" class="btn btn-secondary reason"
          :aria-pressed="selected === group.reason" @click="load(selected === group.reason ? '' : group.reason)">
          <span>{{ group.reason }}</span><strong>{{ group.count }} 个</strong>
        </button>
      </div>
      <p v-if="loading" class="hint mt-4" role="status">正在读取节点明细…</p>
      <div v-else-if="error" class="alert mt-4" role="alert">{{ error }}
        <button class="text-link" @click="load(selected, page)">重试</button>
      </div>
      <template v-else-if="selected">
        <div class="split pager my-4">
          <h3>{{ selected }}</h3>
          <div v-if="pages > 1" class="flex items-center gap-2">
            <button class="btn btn-secondary" :disabled="page === 1" @click="load(selected, page - 1)">上一页</button>
            <span class="hint">{{ page }} / {{ pages }}</span>
            <button class="btn btn-secondary" :disabled="page === pages" @click="load(selected, page + 1)">下一页</button>
          </div>
        </div>
        <article v-for="item in items" :key="item.name" class="py-3 border-t border-slate-100">
          <div class="split">
            <strong>{{ item.name }}</strong>
            <span v-if="item.outcome" class="badge" :class="item.outcome === '无分数' ? 'amber' : 'good'">{{ item.outcome }}</span>
          </div>
          <p v-if="metric === 'exit'" class="hint mt-1">{{ item.ip_only ? '取得 IP，但缺少有效地区' : '未取得有效 IP' }}</p>
          <p v-else-if="item.retries == null" class="hint mt-1">旧报告仅记录了失败原因。</p>
          <p v-else class="hint mt-1">出口 IP {{ item.exit_ip || '未确认' }} · 重试 {{ item.retries }} 次</p>
          <p v-if="item.cooldown" class="hint mt-1">{{ item.cooldown.reason }} · 当时剩余 {{ item.cooldown.seconds }} 秒</p>
          <details v-for="failure in item.failures" :key="failure.attempt" class="mt-2">
            <summary class="cursor-pointer text-sm">第 {{ failure.attempt }} 次 · {{ failure.stage }} · {{ failure.reason }}</summary>
            <div class="mt-2 rounded-lg bg-slate-50 p-3 text-sm">
              <p>已确认的节点出口 IP {{ failure.exit_ip || '未确认' }} · {{ failure.status == null ? '未收到 HTTP 响应' : `HTTP ${failure.status}` }}</p>
              <p v-if="failure.retry_after">Retry-After {{ failure.retry_after }}</p>
              <p v-if="failure.wait_seconds">此出口等待 {{ failure.wait_seconds }} 秒</p>
              <p v-if="failure.global_seconds">此项评分全局冷却 {{ failure.global_seconds }} 秒</p>
              <p class="mt-1">{{ failure.error }}</p>
              <template v-if="failure.response != null">
                <p class="hint mt-3">响应原文（未脱敏）</p>
                <pre class="mt-1 max-h-64 overflow-auto whitespace-pre-wrap">{{ failure.response || '（空响应体）' }}</pre>
              </template>
            </div>
          </details>
        </article>
      </template>
    </template>
  </section>
</template>

<style scoped>
.purity-errors { margin-top: var(--gap); overflow-wrap: anywhere; }
.reason { white-space: normal; text-align: left; max-width: 100%; }
.reason strong { flex-shrink: 0; font-variant-numeric: tabular-nums; }
.reason[aria-pressed=true] { border-color: var(--green); color: var(--green); background: #edf9f3; }
.split { flex-wrap: wrap; }
</style>
