<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { api } from '@/api'
import { copyText } from '@/state'

const props = defineProps<{ runId: string; configId: string }>()
const fields = ref<Record<string, unknown> | null>(null)
const pending = ref<'view' | 'json' | 'link' | null>(null)
let active = true
onBeforeUnmount(() => { active = false })
const error = ref('')
const labels: Record<string, string> = {
  name: '名称', type: '协议', server: '服务器', port: '端口', uuid: 'UUID', username: '用户名',
  password: '密码', cipher: '加密方式', network: '传输方式', flow: 'Flow',
  tls: 'TLS', servername: 'SNI (servername)', sni: 'SNI', 'client-fingerprint': '客户端指纹',
  'skip-cert-verify': '跳过证书验证', alpn: 'ALPN', udp: 'UDP'
}
const rows = computed(() => {
  const data = fields.value ?? {}
  const keys = new Set([...Object.keys(labels), ...Object.keys(data)])
  return [...keys].filter(key => Object.hasOwnProperty.call(data, key)).map(key => {
    const value = data[key]
    return {
      key,
      label: Object.hasOwnProperty.call(labels, key) ? labels[key] : key,
      text: typeof value === 'string' && value ? value : JSON.stringify(value, null, 2)
    }
  })
})

async function handleProtocol(action: 'view' | 'json' | 'link') {
  error.value = ''
  if (action === 'view' && fields.value) {
    fields.value = null
    return
  }
  pending.value = action
  const path = `nodes/${props.configId}/protocol?run_id=${encodeURIComponent(props.runId)}`
  try {
    if (action === 'link') {
      const { link } = await api<{ link: string }>(path + '&format=link', 'POST')
      if (!link) throw new Error('未获取到协议链接，请刷新页面重试')
      if (active) await copyText(link)
      return
    }
    const node = fields.value ?? await api<Record<string, unknown>>(path, 'POST')
    if (!active) return
    if (action === 'json') await copyText(JSON.stringify(node, null, 2))
    else fields.value = node
  } catch (err) {
    error.value = err instanceof Error ? err.message : '读取协议参数失败'
  } finally {
    pending.value = null
  }
}
</script>

<template>
  <section class="evidence-section" aria-label="协议参数">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="text-sm font-bold">协议参数</h3>
      <button type="button" class="text-link text-xs" :aria-expanded="!!fields" :disabled="!!pending" @click="handleProtocol('view')">
        {{ pending === 'view' ? '正在读取…' : fields ? '收起并隐藏' : '查看完整参数' }}
      </button>
    </div>
    <div class="mt-2 flex flex-wrap gap-2">
      <button type="button" class="btn btn-secondary" :disabled="!!pending" @click="handleProtocol('json')">
        {{ pending === 'json' ? '复制中…' : '复制 JSON' }}
      </button>
      <button type="button" class="btn btn-secondary" :disabled="!!pending" @click="handleProtocol('link')">
        {{ pending === 'link' ? '生成中…' : '复制协议链接' }}
      </button>
    </div>
    <p v-if="error" role="alert" class="mt-2 text-xs text-[var(--danger-ink)]">{{ error }}</p>
    <dl v-if="fields" class="mt-3 text-xs">
      <div v-for="row in rows" :key="row.key" class="field">
        <dt class="text-[var(--muted)]">{{ row.label }}</dt>
        <dd class="mono whitespace-pre-wrap">{{ row.text }}</dd>
        <dd v-if="row.key === 'uuid'">
          <button type="button" class="text-link" @click="copyText(row.text)">复制 UUID</button>
        </dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.field {
  display: grid;
  grid-template-columns: 30% minmax(0, 1fr);
  gap: 4px 12px;
  padding: 8px 0;
  border-top: 1px solid var(--line-soft);
  overflow-wrap: anywhere;
}
.field dd { grid-column: 2; }
</style>
