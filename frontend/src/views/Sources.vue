<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { api, ApiError, resultText, type Config, type Source, type MciiInfo } from '@/api'
import { copyText, errorText, notify, refresh } from '@/state'
import Icon from '@/components/icons/Icon.vue'
import BaseDialog from '@/components/common/BaseDialog.vue'
import ConfirmDialog from '@/components/common/ConfirmDialog.vue'
import SearchInput from '@/components/common/SearchInput.vue'
import Pagination from '@/components/common/Pagination.vue'
import DataTable from '@/components/common/DataTable.vue'
import Toggle from '@/components/common/Toggle.vue'
import SourceApi from './SourceApi.vue'

const props = defineProps<{ config: Config }>()
const columns = [
  { key: 'name', label: '订阅名称' }, { key: 'type', label: '来源类型' },
  { key: 'preview', label: '来源摘要' }, { key: 'follow', label: '跟随来源' }, { key: 'enabled', label: '启用状态' },
  { key: 'actions', label: '操作' }
]
const query = ref('')
const filter = ref('all')
const page = ref(1)
const pageSize = 10
const sources = computed(() => props.config.subscriptions)
const enabled = computed(() => sources.value.filter(source => source.enabled).length)
function summary(source: Source) {
  if (source.source_kind === 'nodes') return '节点配置已隐藏'
  if (source.url.endsWith('…') && !/^https?:\/\/[^/]+[/?#]/i.test(source.url)) return '地址已隐藏'
  try {
    const url = new URL(source.url)
    if (['https:', 'http:'].includes(url.protocol)) return `${url.hostname}/••••`
  } catch {}
  return '地址已隐藏'
}
const filtered = computed(() => {
  const keyword = query.value.trim().toLowerCase()
  return sources.value.filter(source =>
    (filter.value === 'all' || source.enabled === (filter.value === 'enabled')) &&
    [source.name || '未命名', source.id, summary(source), ...(source.mcii?.follows || []).map(item => `${item.name} #${item.source_id}`)]
      .some(value => value.toLowerCase().includes(keyword)))
})
const rows = computed(() => filtered.value.slice((page.value - 1) * pageSize, page.value * pageSize))
watch([query, filter], () => { page.value = 1 })
watch(filtered, items => { page.value = Math.min(page.value, Math.max(1, Math.ceil(items.length / pageSize))) })

type Mode = 'add' | 'edit' | 'view' | 'delete' | 'api'
const titles = { add: '新增订阅', edit: '编辑订阅源', view: '完整来源内容', delete: '删除订阅源', api: '订阅源接口文档' }
const mode = ref<Mode>()
const target = ref<Source>()
const name = ref('')
const url = ref('')
const setup = ref(false)
const matches = ref<MciiInfo[]>([])
const cookie = ref('')
const clearCookie = ref(false)
const checking = ref(false)
const login = computed(() => ({ mcii_cookie: cookie.value.trim(), mcii_clear: clearCookie.value }))
const mciiUrls = computed(() => url.value.split(/[|\r\n]+/).map(value => value.trim()).filter(value => value.startsWith('https://proxy.mcii.cc/')))
let lookupId = 0
let timer: number
async function checkSources() {
  const id = ++lookupId
  window.clearTimeout(timer)
  checking.value = true
  failure.value = ''
  try {
    const result = await api<{ items: MciiInfo[]; confirmation: string }>('mcii/preview', 'POST',
      { urls: mciiUrls.value, exclude: target.value?.id || '', ...login.value })
    if (id === lookupId) matches.value = result.items
    return result
  } finally {
    if (id === lookupId) checking.value = false
  }
}
function previewSources() {
  const request = checkSources()
  const id = lookupId
  request.catch(error => { if (id === lookupId) failure.value = errorText(error) })
}
watch([url, cookie, clearCookie], () => {
  ++lookupId
  checking.value = false
  matches.value = []
  window.clearTimeout(timer)
  if (mciiUrls.value.length && mode.value !== 'view') timer = window.setTimeout(previewSources, 500)
})
async function copyKey() {
  try { await copyText((await api<{ key: string }>('mcii/key')).key) }
  catch (error) { notify(errorText(error), 'error') }
}
onUnmounted(() => window.clearTimeout(timer))
const preview = computed(() => {
  if (!/^\s*[\[{]/.test(url.value)) return url.value
  try {
    return JSON.stringify(JSON.parse(url.value), null, 2)
  } catch {
    return url.value
  }
})
const loading = ref(false)
const pending = ref(false)
const failure = ref('')
let requestId = 0
const sourcePath = (id: string) => `subscriptions/${encodeURIComponent(id)}`
function reset() {
  requestId++
  mode.value = undefined
  target.value = undefined
  name.value = ''
  cookie.value = ''
  clearCookie.value = false
  url.value = ''
  loading.value = false
  failure.value = ''
}
function close() {
  if (!pending.value) reset()
}
onUnmounted(reset)
watch(sources, items => {
  if (target.value && !pending.value && !items.some(item => item.id === target.value?.id)) {
    reset()
    notify('该订阅源已被删除', 'info')
  }
})
async function open(action: Mode, item?: Source) {
  reset()
  mode.value = action
  target.value = item
  if (!item || (action !== 'view' && action !== 'edit')) return
  const request = requestId
  loading.value = true
  try {
    const full = await api<Source>(sourcePath(item.id))
    if (request !== requestId) return
    target.value = { ...full, mcii: item.mcii }
    name.value = full.name || ''
    url.value = full.url
  } catch (error) {
    if (request !== requestId) return
    reset()
    notify(error instanceof ApiError && error.status === 404 ? '该订阅源已不存在' : errorText(error), 'error')
    await refresh()
  } finally {
    if (request === requestId) loading.value = false
  }
}
async function mutate(action: 'add' | 'edit' | 'delete' | 'toggle', source?: Source, runNow = false) {
  if (pending.value || loading.value) return
  const path = source ? sourcePath(source.id) : 'subscriptions'
  const content = url.value.trim()
  if ((action === 'add' || action === 'edit') && !content) {
    failure.value = '请填写订阅链接或节点配置。'
    return
  }
  pending.value = true
  failure.value = ''
  try {
    let message: string
    let options = {}
    if ((action === 'add' || action === 'edit') && mciiUrls.value.length) {
      const { items, confirmation } = await checkSources()
      options = { ...login.value, mcii_confirm: confirmation }
      const warnings = items.flatMap(item => item.follows.flatMap(follow => follow.owners.map(owner =>
        `【${owner}】已经包含了「${follow.name}」订阅源（#${follow.source_id}）`)))
      if (items.some(item => !item.configured || item.missing || item.error)) warnings.push('部分 MCII 订阅未配置登录 Cookie 或刷新失败，查重结果不完整。')
      if (warnings.length && !window.confirm(warnings.join('\n') + '\n\n仍要保存吗？')) return
    }
    if (action === 'add') {
      const result = await api(path, 'POST', { name: name.value.trim(), url: content, run_now: runNow, ...options })
      message = resultText(result, result.imported_nodes == null ? `已新增 ${result.added_subscriptions ?? 1} 个订阅源`
        : `已导入 ${result.imported_nodes} 个节点，跳过 ${result.skipped_entries ?? 0} 项`)
      query.value = ''
      filter.value = 'all'
    } else if (action === 'delete') {
      message = resultText(await api(`${path}?run_now=true`, 'DELETE'), '已删除')
    } else if (action === 'toggle') {
      message = resultText(await api(path, 'PATCH', { enabled: !source?.enabled }), source?.enabled ? '已停用' : '已启用')
    } else {
      const patch: {name?: string; url?: string} = { ...options }
      if (name.value.trim() !== (source?.name || '')) patch.name = name.value.trim()
      if (content !== source?.url.trim()) patch.url = content
      if (!Object.keys(patch).length) return reset()
      const result = await api(path, 'PATCH', patch)
      message = patch.url ? resultText(result, '来源已更新') : mciiUrls.value.length ? '订阅和跟随来源已保存' : '名称已保存，执行计划保持不变'
    }
    reset()
    notify(message)
    if (await refresh() && action === 'add') page.value = Math.max(1, Math.ceil(sources.value.length / pageSize))
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      reset()
      notify('该订阅源已不存在，正在刷新列表。', 'info')
      await refresh()
    } else if (action === 'edit' || action === 'add') failure.value = errorText(error)
    else notify(errorText(error), 'error')
  } finally {
    pending.value = false
  }
}
</script>
<template>
  <div class="page-title">
    <div class="flex items-center gap-3"><h1>订阅源</h1><span class="hint">{{ enabled }} / {{ sources.length }} 已启用</span></div>
    <div class="actions">
      <button class="btn btn-secondary" @click="setup = true">MCII 查重</button>
      <button class="btn btn-secondary" :disabled="pending" @click="open('api')"><Icon name="book" size="sm" />API 文档</button>
      <button class="btn btn-primary" :disabled="pending" @click="open('add')"><Icon name="plus" size="sm" />新增订阅</button>
    </div>
  </div>
  <section class="panel overflow-hidden subscription-list">
    <div class="filter-bar">
      <SearchInput v-model="query" placeholder="搜索名称、ID、域名或跟随来源" />
      <select v-model="filter" aria-label="启用状态筛选">
        <option value="all">全部状态</option><option value="enabled">已启用</option><option value="disabled">已停用</option>
      </select>
    </div>
    <DataTable :columns="columns" :data="rows">
      <template #empty>{{ sources.length ? '没有符合条件的订阅源' : '还没有订阅源，点击「新增订阅」导入链接或节点。' }}</template>
      <template #cell-name="{ row }"><div><strong>{{ row.name || '未命名' }}</strong><small>{{ row.id }}</small></div></template>
      <template #cell-type="{ row }">
        <span class="badge" :class="row.source_kind === 'nodes' ? 'violet' : 'blue'">{{ row.source_kind === 'nodes' ? '本地节点' : '远程订阅' }}</span>
      </template>
      <template #cell-preview="{ row }"><span class="hint">{{ summary(row) }}</span></template>
      <template #cell-follow="{ row }">
        <span v-if="!row.mcii" class="hint">—</span>
        <button v-else-if="!row.mcii.configured" class="text-link" @click="open('edit', row)">配置登录 Cookie</button>
        <div v-else>
          <div v-for="item in row.mcii.follows" :key="item.source_id">
            {{ item.name }} <span class="hint">#{{ item.source_id }}</span>
            <small v-if="item.owners.length" class="error-text">重复 · {{ item.owners.join('、') }}</small>
          </div>
          <span v-if="!row.mcii.follows.length">未跟随</span>
          <small>{{ row.mcii.updated }} 更新</small>
          <button v-if="row.mcii.error" class="error-text" @click="open('edit', row)">{{ row.mcii.error }}，当前显示上次结果</button>
        </div>
      </template>
      <template #cell-enabled="{ row }">
        <Toggle :model-value="row.enabled" :disabled="pending" :aria-label="`${row.enabled ? '停用' : '启用'} ${row.name || row.id}`"
          @update:model-value="mutate('toggle', row)" />
      </template>
      <template #cell-actions="{ row }">
        <div class="flex gap-1">
          <button class="icon-btn" title="查看完整内容" :aria-label="`查看 ${row.name || row.id}`" :disabled="pending" @click="open('view', row)"><Icon name="eye" /></button>
          <button class="icon-btn" title="编辑" :aria-label="`编辑 ${row.name || row.id}`" :disabled="pending" @click="open('edit', row)"><Icon name="edit" /></button>
          <button class="icon-btn destructive" title="删除" :aria-label="`删除 ${row.name || row.id}`" :disabled="pending" @click="open('delete', row)"><Icon name="delete" /></button>
        </div>
      </template>
    </DataTable>
    <div class="pager"><Pagination v-model:page="page" :total="filtered.length" :page-size="pageSize" /></div>
  </section>
  <BaseDialog :show="setup" title="MCII 查重" @close="setup = false">
    <div class="space-y-4">
      <p>1. 在装有 Tampermonkey 的浏览器中，<a class="text-link" href="/api/mcii/follow.user.js" target="_blank" rel="noopener">安装跟随来源查重脚本</a>。</p>
      <p>2. <button class="text-link" @click="copyKey">复制只读查重码</button>，在 MCII 网站打开油猴菜单，选择「配置查重码」并粘贴。查重码可读取来源和订阅名称，请勿分享。</p>
      <p>3. 在这里编辑每条 MCII 订阅，填写对应账号的登录 Cookie。服务器约每 5 分钟刷新一次，脚本在点击「跟随来源」时按来源 ID 查重。</p>
      <a class="text-link" href="https://proxy.mcii.cc/subscriptions" target="_blank" rel="noreferrer">前往 MCII 订阅页</a>
    </div>
    <template #footer><button class="btn btn-primary" @click="setup = false; refresh()">刷新列表</button></template>
  </BaseDialog>
  <BaseDialog :show="mode === 'view' || mode === 'edit' || mode === 'add'" :title="mode ? titles[mode] : ''"
    :show-close-button="!pending" @close="close">
    <div v-if="loading" role="status">正在读取来源…</div>
    <div v-else-if="mode === 'view'">
      <strong>{{ target?.name || '未命名' }} · {{ target?.id }}</strong>
      <pre class="code mt-3" tabindex="0">{{ preview }}</pre>
    </div>
    <div v-else class="space-y-4">
      <label class="field">订阅名称<input v-model="name" placeholder="选填，最多 100 个字符" maxlength="100" :disabled="pending" autocomplete="off" /></label>
      <label class="field">订阅链接或节点配置
        <textarea v-model="url" :disabled="pending" rows="7" maxlength="1048576" spellcheck="false" autocomplete="off"
          :placeholder="mode === 'edit' ? '填写单个来源的完整内容' : '粘贴订阅链接、节点分享链接、YAML、JSON 或 Base64'"></textarea>
      </label>
      <div v-if="mciiUrls.length" class="space-y-2">
        <label class="field">登录 Cookie
          <input v-model="cookie" type="password" autocomplete="new-password" maxlength="16384" :disabled="pending || clearCookie"
            :placeholder="target?.mcii?.configured ? '已保存，留空沿用，填写可替换' : 'nodepool_session=…'" />
        </label>
        <p class="hint">从对应账号的 F12 请求头粘贴 Cookie。服务器仅加密保存 nodepool_session，批量链接须属于同一账号。</p>
        <label v-if="target?.mcii?.configured"><input v-model="clearCookie" type="checkbox" :disabled="pending" @change="cookie = ''" /> 清除登录 Cookie 和来源记录</label>
        <div><strong>跟随来源</strong>
          <button class="text-link ml-3" :disabled="pending || checking" @click="previewSources">{{ checking ? '查询中…' : '重新查重' }}</button>
        </div>
        <div v-for="(item, index) in matches" :key="index">
          <small>MCII {{ index + 1 }} · {{ item.updated || '未配置登录 Cookie' }}</small>
          <div v-for="follow in item.follows" :key="follow.source_id">{{ follow.name }} #{{ follow.source_id }}
            <span v-if="follow.owners.length" class="error-text">已包含在 {{ follow.owners.join('、') }}</span>
          </div>
          <span v-if="item.updated && !item.follows.length">未跟随</span>
        </div>
      </div>
      <p v-if="mode === 'add'" class="hint">多条订阅链接用换行或竖线分隔，共用同一名称。节点配置请单独提交，支持 Markdown 代码块。最多 200 个来源，每次可导入 5000 个节点。</p>
      <p v-else class="hint">仅改名不会启动检测。替换来源内容后会尝试执行完整检测。</p>
      <p v-if="failure" class="alert" role="alert">{{ failure }}</p>
    </div>
    <template #footer>
      <button class="btn btn-secondary" :disabled="pending" @click="close">{{ mode === 'view' ? '关闭' : '取消' }}</button>
      <button v-if="mode === 'view'" class="btn btn-primary" :disabled="loading || !url" @click="copyText(url)">复制完整内容</button>
      <template v-else-if="mode === 'add'">
        <button class="btn btn-secondary" :disabled="pending" @click="mutate('add')">仅保存</button>
        <button class="btn btn-primary" :disabled="pending" @click="mutate('add', undefined, true)">新增并立即执行</button>
      </template>
      <button v-else class="btn btn-primary" :disabled="pending || loading" @click="mutate('edit', target)">保存修改</button>
    </template>
  </BaseDialog>
  <ConfirmDialog :show="mode === 'delete'" title="删除订阅源" :busy="pending" :danger="true"
    :message="`确认删除「${target?.name || '未命名'}」（${target?.id}）？删除后会尝试按新列表执行一轮。`"
    confirm-text="确认删除" @cancel="close" @confirm="mutate('delete', target)" />
  <SourceApi v-if="mode === 'api'" :config="config" @close="close" />
</template>
