<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api } from '@/api'
import { notify, errorText, refresh } from '@/state'
import Pagination from '@/components/common/Pagination.vue'
import MciiCountries from '@/components/MciiCountries.vue'

type NodeRow = {
  id: number; exit_ip: string; type: string; name: string; country: string; region: string
  sources: {id: number; name: string}[]; latency_ms: number | null; last_checked_at: string
}
type Account = {
  id: string; name: string; manual: boolean; auto: boolean; paused: boolean; valid: boolean
  capacity: number; limit: number; used?: number | null; email?: string; remote?: string; previous?: string; previousName?: string
  items: {id: string; name: string; count: number}[]
  backups: {id: string; time: string; first: boolean}[]
}
type Counts = Record<string, number>
type Job = {
  id: string; start: string; scheduled: boolean; mode: string; status: string; reason?: string
  progress: Record<string, {page: number; count: number; missing: number; complete: boolean; account: string}>
  errors: Record<string,string>; done: Record<string,string>; failed: Record<string,string>
  warnings: string[]; history: Record<string,string>
  preview?: {total: number; count: number; confirm: string; rules: Counts; details: {
    id: string; name: string; countries: Counts; count: number; added: number; removed: number; capacity: number
  }[]}
}
type Settings = {times: string[]; enabled: boolean; notify: boolean}
type Model = {
  countries: {code: string; name: string}[]
  protocols: string[]; visible_countries: string[]; options_time?: string
  accounts: Account[]; nodes: NodeRow[]; rules: Record<string,string>; owners: Record<string,string>
  settings: Settings; jobs: Job[]; migration: Counts; snapshots: Record<string,string>
}
type Backup = {name: string; nodes: {node_id: number; source_id: number}[]; rule_profile_id: number | null
  source_ids: number[]; follow_source_ids: number[]}
type Reply = {confirm?: string; rows?: {line: number; name: string; id: string; action: string}[]
  saved?: number; original?: Backup; plan?: Backup}
const tabs = ['节点列表', '账号管理', '同步设置', '任务记录', '国家管理']
const taskActions = [
  {mode: 'sync', help: '按同步范围拉取源站节点，只刷新列表，不改订阅。'},
  {mode: 'generate', help: '使用所选国家已同步的全部合格节点，确认预览后更新订阅。额度不足时保留原订阅，不会立即启动检测。'},
  {mode: 'both', help: '先同步所选国家的全部节点，再按账号额度分配。确认预览后更新订阅，不会立即启动检测。'}
]
const activeHelp = ref('')
const helpPosition = ref({})
const helpBelow = ref(false)
let pinned = false
function closeHelp() {
  activeHelp.value = ''
  pinned = false
}
function dismissOutside(event: Event) {
  if (!(event.target instanceof Element && event.target.closest('.task-help'))) closeHelp()
}
function showHelp(mode: string, event: Event, pin = false) {
  if (activeHelp.value === mode && pinned) {
    if (pin) closeHelp()
    return
  }
  const anchor = (event.currentTarget as HTMLElement).getBoundingClientRect()
  const width = Math.min(264, window.innerWidth - 24)
  const center = anchor.left + anchor.width / 2
  const left = Math.max(12, Math.min(center - width / 2, window.innerWidth - width - 12))
  helpBelow.value = anchor.top < 130
  helpPosition.value = {width: `${width}px`, left: `${left - anchor.left}px`, '--arrow': `${center - left}px`}
  activeHelp.value = mode
  pinned = pin
}
function escapeHelp(event: KeyboardEvent) {
  if (event.key === 'Escape') closeHelp()
}
const labels: Record<string,string> = { sync: '同步节点', generate: '生成订阅', both: '一键同步并生成',
  running: '执行中', queued: '排队中', failed: '有异常', finished: '已完成', paused: '已暂停',
  review: '待确认', cancelled: '已取消', skipped: '已跳过', keep: '强制保留', exclude: '排除', normal: '普通' }
const tab = ref(0)
watch(tab, closeHelp)
const data = ref<Model>()
const busy = ref(false)
const failure = ref('')
const settings = ref<Settings>()
const visibility = ref<string[]>()
const defaults = ['CN','US','JP','KR','SG','HK','TW']
const countryNames = computed(() => new Map(data.value?.countries?.map(row => [row.code, row.name])))
const options = computed(() => (data.value?.visible_countries ?? []).flatMap(code => {
  const name = countryNames.value.get(code)
  return name ? [{code, name}] : []
}))
function countryLabel(code: string) {
  const name = countryNames.value.get(code)
  return name ? `${name}(${code})` : code
}
watch(options, rows => {
  const kept = filters.countries.filter(code => rows.some(row => row.code === code))
  if (kept.length !== filters.countries.length) filters.countries = kept
})
const time = ref('08:00')
const selected = ref(new Set<string>())
const page = ref(1)
const cookies = ref('')
const updating = ref('')
const review = ref<Reply>()
const restore = ref<{id: string; backup: string; result: Reply}>()
const filters = reactive({countries: [] as string[], protocol: '', owner: '', assigned: '',
  min: '', max: '', rule: '', sort: 'latency', selected: false})
const size = 40
let timer: number
let requestId = 0
function windowScroll() { window.scrollTo(0, 0) }
async function load() {
  const current = ++requestId
  try {
    const result = await api<Model>('mcii/manager')
    if (current !== requestId) return
    failure.value = ''
    data.value = result
    if (result.countries?.length && !visibility.value) {
      visibility.value = result.visible_countries.filter(code => countryNames.value.has(code))
    }
    settings.value ??= structuredClone(result.settings)
    const ips = new Set(result.nodes.map(node => node.exit_ip))
    const before = selected.value.size
    for (const ip of selected.value) if (!ips.has(ip)) selected.value.delete(ip)
    if (before > selected.value.size) notify(`取消了 ${before - selected.value.size} 个已消失出口的勾选`, 'info')
    page.value = Math.min(page.value, Math.max(1, Math.ceil(filtered.value.length / size)))
  } catch (error) { failure.value = errorText(error) }
}
onMounted(() => {
  document.addEventListener('pointerdown', dismissOutside)
  document.addEventListener('focusin', dismissOutside)
  document.addEventListener('keydown', escapeHelp)
  window.addEventListener('resize', closeHelp)
  load()
  timer = window.setInterval(() => {
    if (!busy.value && !document.hidden) load()
  }, 5000)
})
onUnmounted(() => {
  window.clearInterval(timer)
  document.removeEventListener('pointerdown', dismissOutside)
  document.removeEventListener('focusin', dismissOutside)
  document.removeEventListener('keydown', escapeHelp)
  window.removeEventListener('resize', closeHelp)
})
async function run(action: string, body: object = {}) {
  if (busy.value) return
  busy.value = true
  try {
    const reply = await api<Reply>('mcii/manager/' + action, 'POST', body)
    if (action === 'start') tab.value = 3
    if (action === 'settings') notify('同步设置已保存')
    if (action === 'visibility') notify('同步范围已保存')
    if (action === 'countries') notify('国家和协议已同步')
    if (action === 'verify') notify('登录有效，已刷新组合')
    if (['remove','restore','rebind'].includes(action)) refresh()
    return reply
  } catch (error) { notify(errorText(error), 'error') }
  finally { await load(); busy.value = false }
}
function resetImport(id = '') {
  cookies.value = ''
  review.value = undefined
  updating.value = id
}
async function importRows() {
  const reply = await run('import', {cookies: cookies.value, id: updating.value, confirm: review.value?.confirm})
  if (reply?.saved != null) {
    notify(`已保存 ${reply.saved} 个账号`)
    resetImport()
  } else review.value = reply
}
async function restoreBackup(id: string, backup: string, confirm?: string) {
  const result = await run('restore', {id, backup, confirm})
  if (result) restore.value = result.confirm ? {id, backup, result} : undefined
}
function approve(message: string, action: string, id: string, remote?: string) {
  if (window.confirm(message)) run(action, {id, remote})
}
const scope = computed(() => data.value?.visible_countries ?? [])
const nodes = computed(() => data.value?.nodes ?? [])
const accounts = computed(() => new Map(data.value?.accounts.map(account => [account.id, account.email || `账号 #${account.id}`])))
const owner = (node: NodeRow) => accounts.value.get(data.value!.owners[node.exit_ip]) || '未分配'
const rule = (node: NodeRow) => data.value!.rules[node.exit_ip] || 'normal'
const filtered = computed(() => {
  return nodes.value.filter(node => {
    const address = node.exit_ip
    const assigned = accounts.value.has(data.value!.owners[address])
    return (!filters.countries.length || filters.countries.includes(node.country)) &&
      (!filters.protocol || filters.protocol === node.type) &&
      (!filters.owner || filters.owner === data.value!.owners[address]) &&
      (!filters.assigned || assigned === (filters.assigned === 'yes')) &&
      (!filters.rule || filters.rule === rule(node)) &&
      (filters.min === '' || node.latency_ms != null && node.latency_ms >= Number(filters.min)) &&
      (filters.max === '' || node.latency_ms != null && node.latency_ms <= Number(filters.max)) &&
      (!filters.selected || selected.value.has(address))
  }).sort((left, right) => {
    if (filters.sort === 'country') return left.country.localeCompare(right.country)
    if (filters.sort === 'owner') return owner(left).localeCompare(owner(right))
    if (filters.sort === 'checked') return (right.last_checked_at || '').localeCompare(left.last_checked_at || '')
    return (left.latency_ms ?? Infinity) - (right.latency_ms ?? Infinity)
  })
})
watch(filters, () => page.value = 1)
const visible = computed(() => filtered.value.slice((page.value - 1) * size, page.value * size))
const counts = computed(() => {
  const result: Counts = {}
  for (const node of nodes.value) if (selected.value.has(node.exit_ip)) result[node.country] = (result[node.country] || 0) + 1
  return result
})
function summary(values: Counts) { return Object.entries(values).map(([key, value]) => `${countryLabel(key)} ${value}`).join(' · ') }
function choose(rows: NodeRow[]) { for (const row of rows) selected.value.add(row.exit_ip) }
async function copy() {
  try { await navigator.clipboard.writeText([...selected.value].join('\n')); notify('出口 IP 已复制') }
  catch { notify('浏览器不允许访问剪贴板', 'error') }
}
</script>
<template>
  <div class="page-title"><h1>MCII</h1><button class="btn btn-secondary" @click="load">刷新</button></div>
  <div class="tab-strip flex-wrap">
    <button v-for="(name,index) in tabs" :key="name" :aria-pressed="tab === index" @click="tab = index">{{ name }}</button>
  </div>
  <p v-if="failure" class="alert">{{ failure }}</p>
  <fieldset v-if="data && settings" class="space-y-4 mt-4 min-w-0" :disabled="busy">
    <template v-if="tab === 0">
      <section class="panel block-panel space-y-3">
        <div class="actions">
          <strong>{{ nodes.length }} 个出口</strong>
          <span class="hint" :title="scope.map(countryLabel).join('、')">同步范围 {{ scope.length > 7 ? `${scope.length} 个国家和地区` : scope.map(countryLabel).join('、') || '尚未设置' }}</span>
          <button class="text-link mr-auto" @click="tab = 4">修改范围</button>
          <div v-for="{mode,help} in taskActions" :key="mode" class="task-action">
            <button class="btn" :disabled="!scope.length"
              :class="mode === 'both' ? 'btn-primary' : 'btn-secondary'" @click="run('start',{mode})">{{ labels[mode] }}</button>
            <span class="task-help" @pointerenter="$event.pointerType === 'mouse' && showHelp(mode, $event)"
              @pointerleave="!pinned && activeHelp === mode && closeHelp()">
              <button type="button" :aria-label="`${labels[mode]}说明`" :aria-expanded="activeHelp === mode"
                :aria-controls="`mcii-help-${mode}`" :aria-describedby="`mcii-help-${mode}`"
                @focus="showHelp(mode, $event)" @click="showHelp(mode, $event, true)">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true">
                  <circle cx="12" cy="12" r="9.5"/><path d="M9.3 9a2.8 2.8 0 1 1 4.3 2.4c-1.1.7-1.6 1.1-1.6 2.1M12 17h.01"/>
                </svg>
              </button>
              <span v-show="activeHelp === mode" role="tooltip" :id="`mcii-help-${mode}`"
                :class="{below:helpBelow}" :style="helpPosition">{{ help }}</span>
            </span>
          </div>
        </div>
        <div class="filters">
          <select v-model="filters.protocol" aria-label="协议"><option value="">全部协议</option>
            <option v-for="protocol in data.protocols?.length ? data.protocols : new Set(nodes.map(node => node.type))" :key="protocol">{{ protocol }}</option></select>
          <MciiCountries v-model="filters.countries" :options="options" />
          <select v-model="filters.owner" aria-label="账号"><option value="">全部账号</option>
            <option v-for="[id,name] in accounts" :key="id" :value="id">{{ name }}</option></select>
          <select v-model="filters.assigned" aria-label="分配状态"><option value="">全部状态</option><option value="yes">已分配</option><option value="no">未分配</option></select>
          <select v-model="filters.rule" aria-label="规则"><option value="">全部规则</option>
            <option v-for="value in ['keep','exclude','normal']" :key="value" :value="value">{{ labels[value] }}</option></select>
          <label class="field"><input v-model="filters.min" type="number" min="0" placeholder="最低延迟 ms"></label>
          <label class="field"><input v-model="filters.max" type="number" min="0" placeholder="最高延迟 ms"></label>
          <select v-model="filters.sort" aria-label="排序"><option value="latency">延迟升序</option><option value="checked">最近检测</option><option value="country">国家</option><option value="owner">所属账号</option></select>
        </div>
        <div v-if="filters.countries.length" class="actions">
          <button v-for="country in filters.countries" :key="country" class="text-link"
            @click="filters.countries = filters.countries.filter(value => value !== country)">{{ countryLabel(country) }} ×</button>
        </div>
      </section>
      <section class="panel overflow-hidden">
        <div class="filter-bar actions">
          <strong>已选 {{ selected.size }}</strong><span>{{ summary(counts) }}</span>
          <button class="text-link" @click="choose(visible)">全选本页</button>
          <button class="text-link" @click="choose(filtered)">全选筛选结果</button>
          <label><input v-model="filters.selected" type="checkbox"> 查看已选</label>
          <button class="text-link" @click="selected.clear(); filters.selected = false">清空选择</button>
          <button v-for="value in ['keep','exclude','normal']" :key="value" class="btn btn-secondary"
            :disabled="!selected.size" @click="run('rules',{ips:[...selected],rule:value})">{{ value === 'normal' ? '恢复默认' : labels[value] }}</button>
          <button class="text-link" :disabled="!selected.size" @click="copy">复制出口 IP</button>
        </div>
        <div class="overflow-x-auto"><table class="w-full">
          <thead><tr><th>节点 / 协议</th><th>出口 IP / 地区</th><th>延迟</th><th>来源</th><th>最近检测</th><th>所属账号</th><th>规则</th></tr></thead>
          <tbody><tr v-for="node in visible" :key="node.exit_ip">
            <td><label><input v-model="selected" type="checkbox" :value="node.exit_ip"> {{ node.name }}</label><small>{{ node.type }}</small></td>
            <td>{{ node.exit_ip }}<small>{{ countryLabel(node.country) }} {{ node.region }}</small></td>
            <td>{{ node.latency_ms ?? '—' }} ms</td><td>{{ node.sources.map(source => source.name).join('、') }}</td>
            <td>{{ node.last_checked_at }}</td><td>{{ owner(node) }}</td><td>{{ labels[rule(node)] }}</td>
          </tr></tbody>
        </table></div>
        <p v-if="!visible.length" class="empty">{{ nodes.length ? '没有符合筛选条件的节点' : '请在账号管理中验证登录，再到同步设置选择国家并同步。' }}</p>
        <div class="pager"><Pagination v-model:page="page" :total="filtered.length" :page-size="size" /></div>
      </section>
    </template>
    <template v-if="tab === 1">
      <section class="panel block-panel space-y-3">
        <p class="hint">首次迁移已导入 {{ data.migration.imported }} · 重复 {{ data.migration.duplicate }} · 已失效 {{ data.migration.invalid }} · 待验证 {{ data.migration.pending }}</p>
        <label class="field">{{ updating ? `更新账号 #${updating}` : '新增账号 · 支持批量粘贴' }}
          <textarea v-model="cookies" autocomplete="off" spellcheck="false" placeholder="每行一个 nodepool_session=…" @input="review = undefined"></textarea>
        </label>
        <p v-for="row in review?.rows" :key="row.line">第 {{ row.line }} 行 {{ row.name }} {{ row.id }} · {{ row.action }}</p>
        <div class="actions"><button class="btn btn-primary" :disabled="!cookies.trim()" @click="importRows">{{ review ? '确认保存' : '验证 Cookie' }}</button>
          <button v-if="cookies || updating" class="btn btn-secondary" @click="resetImport()">取消</button></div>
      </section>
      <section v-if="restore" class="panel block-panel space-y-2">
        <h2>恢复预览 · {{ restore.result.original?.name }}</h2>
        <p>可恢复 {{ restore.result.plan?.nodes.length }} / {{ restore.result.original?.nodes.length }} 个节点。失效项目将跳过，恢复后暂停托管。</p>
        <div v-for="(entry,index) in [restore.result.original,restore.result.plan]" :key="index">
          <strong>{{ index ? '可恢复内容' : '原始备份' }}</strong>
          <p>跟随来源 {{ entry?.follow_source_ids?.join('、') || '无' }} · 来源 {{ entry?.source_ids?.join('、') || '无' }} · 规则 {{ entry?.rule_profile_id ?? '无' }}</p>
          <details><summary>节点 / 来源</summary>{{ entry?.nodes.map(node => `${node.node_id}/${node.source_id}`).join('、') }}</details>
        </div>
        <button class="btn btn-primary" @click="restoreBackup(restore.id,restore.backup,restore.result.confirm)">确认恢复</button>
        <button class="btn btn-secondary" @click="restore = undefined">取消</button>
      </section>
      <section v-for="account in data.accounts" :key="account.id" class="panel block-panel space-y-3">
        <div class="actions"><strong class="break-all">{{ account.email || (account.email === '' ? '未绑定邮箱' : '邮箱待刷新') }} #{{ account.id }}</strong>
          <span>{{ account.valid ? '登录有效' : '需更新 Cookie' }}</span>
          <span v-if="account.manual">手动禁用</span><span v-if="account.auto">自动停用</span>
          <button class="text-link" @click="run('verify',{id:account.id})">验证登录</button>
          <button class="text-link" @click="resetImport(account.id); windowScroll()">更新 Cookie</button>
          <button class="text-link" @click="approve('清除该账号的登录凭据？','clear',account.id)">清除 Cookie</button>
          <button class="text-red-700" @click="approve('移除账号并禁用本地订阅源？原站组合会保留。','remove',account.id)">移除账号</button>
        </div>
        <div class="quota">
          <div class="actions"><span>源站节点用量</span><strong>{{ account.used ?? '—' }} / {{ account.email == null ? '—' : account.limit }}</strong>
            <span class="hint ml-auto">托管可分配 {{ account.capacity }} 个</span></div>
          <progress v-if="account.used != null && account.limit > 0" aria-label="源站节点用量" :value="account.used" :max="account.limit"></progress>
        </div>
        <div v-for="item in account.items" :key="item.id" class="actions">{{ item.name }} · {{ item.count }} 个节点
          <template v-if="account.remote === item.id">{{ account.paused ? '已暂停托管' : '托管中' }}
            <button v-if="account.paused" class="text-link" @click="approve('允许后续生成操作更新此组合？','manage',account.id)">恢复托管</button>
          </template>
          <template v-else-if="!account.remote">
            <button v-if="account.previous === item.id" class="text-link" @click="approve('恢复关联并复用原订阅源？','rebind',account.id,item.id)">恢复关联 {{ account.previousName }}</button>
            <button v-else class="text-link" @click="approve(`确认备份并接管「${item.name}」？生成时会替换节点、清空跟随来源，并关联匹配的本地订阅源。`,'takeover',account.id,item.id)">备份并接管</button>
          </template>
        </div>
        <details v-if="account.backups.length"><summary>组合备份（{{ account.backups.length }}）</summary>
          <p v-for="backup in account.backups" :key="backup.id">{{ backup.time }} · {{ backup.first ? '首次接管' : '变更前' }}
            <button class="text-link" @click="restoreBackup(account.id,backup.id); windowScroll()">预览恢复</button></p>
        </details>
      </section>
    </template>
    <template v-if="tab === 2">
      <section class="panel block-panel space-y-4">
        <div class="actions">
          <h2>同步范围 · {{ scope.length }} 个国家和地区</h2>
          <button class="text-link" @click="tab = 4">前往国家管理</button>
        </div>
        <p v-if="scope.length">{{ scope.map(countryLabel).join('、') }}</p>
        <p v-else class="hint">尚未选择国家，已暂停同步和生成。</p>
        <p class="hint">手动和定时同步都会读取所选国家的全部健康节点，筛选不限人数的来源，再按出口 IP 去重。账号额度只影响订阅生成，额度不足时保留原订阅。</p>
      </section>
      <section class="panel block-panel space-y-4">
        <label><input v-model="settings.enabled" type="checkbox"> 每日同步并生成（北京时间）</label>
        <div class="actions"><label class="field"><input v-model="time" type="time"></label>
          <button class="btn btn-secondary" :disabled="!time" @click="settings.times = [...new Set([...settings.times,time])].sort()">添加时间</button>
          <button v-for="value in settings.times" :key="value" class="btn btn-secondary" @click="settings.times = settings.times.filter(item => item !== value)">{{ value }} ×</button></div>
        <label><input v-model="settings.notify" type="checkbox"> 异常时发送微信通知（沿用系统通知开关和渠道）</label>
        <p class="hint">生成后只保存订阅源，沿用原检测计划。</p>
        <button class="btn btn-primary" @click="run('settings',settings)">保存同步设置</button>
      </section>
    </template>
    <template v-if="tab === 3">
      <p class="hint">已结束任务保留 72 小时。手动生成需确认预览。</p>
      <section v-for="job in data.jobs" :key="job.id" class="panel block-panel space-y-2">
        <div class="actions"><strong>{{ job.scheduled ? '定时' : '手动' }} · {{ labels[job.mode] }}</strong>
          {{ job.start }} · {{ labels[job.status] }}
          <button v-if="['running','queued'].includes(job.status) && !job.preview" class="text-link" @click="run('pause',{id:job.id})">暂停</button>
          <button v-if="job.status === 'paused'" class="text-link" @click="run('resume',{id:job.id})">继续</button>
          <button v-if="['review','paused','queued'].includes(job.status)" class="text-link" @click="run('cancel',{id:job.id})">取消任务</button>
        </div>
        <p v-if="job.reason" class="alert">{{ job.reason }}</p>
        <p v-for="warning in job.warnings" :key="warning">{{ warning }}</p>
        <p v-for="(progress,country) in job.progress" :key="country">{{ countryLabel(country) }} · {{ progress.complete ? '完成' : '已处理' }} {{ progress.page - 1 }} 页 · {{ progress.count }} 个出口 · 缺少 IP {{ progress.missing }}
          <span v-if="job.errors[country]" class="text-red-700">{{ job.errors[country] }}
            <button class="text-link" @click="run('country',{id:job.id,country})">重试该国</button></span>
          <span v-if="job.history[country]">沿用 {{ job.history[country] }} 的结果</span></p>
        <div v-if="job.preview" class="space-y-2">
          <strong>分配预览 · 入选 {{ job.preview.count }} / {{ job.preview.total }} · 强制保留 {{ job.preview.rules.keep || 0 }} · 排除 {{ job.preview.rules.exclude || 0 }}</strong>
          <p v-for="row in job.preview.details" :key="row.id">{{ accounts.get(row.id) || `账号 #${row.id}` }} · {{ row.count ? summary(row.countries) : '停用本地订阅源' }} · 配额 {{ row.count }}/{{ row.capacity }} · 新增 {{ row.added }} · 移除 {{ row.removed }}
            {{ job.done[row.id] }} {{ job.failed[row.id] }}</p>
          <button v-if="job.status === 'review'" class="btn btn-primary" @click="run('confirm',{id:job.id,confirm:job.preview.confirm})">确认生成并保存订阅源</button>
          <button v-if="job.status === 'failed' && Object.keys(job.failed).length" class="btn btn-secondary" @click="run('retry',{id:job.id})">仅重试失败账号</button>
        </div>
      </section>
    </template>
    <section v-if="tab === 4" class="panel block-panel space-y-4">
      <div class="actions">
        <h2 class="mr-auto">国家管理</h2>
        <button class="btn btn-secondary" @click="run('countries')">同步国家和协议</button>
      </div>
      <p class="hint">已同步 {{ data.countries.length }} 个国家和地区、{{ data.protocols.length }} 种协议。{{ data.options_time ? `上次同步 ${data.options_time}` : '请确认有可用账号，或手动同步目录。' }}</p>
      <p>保存后，节点列表、手动同步、定时同步和订阅生成共用所选国家。取消选择会保留历史节点，清空后暂停同步和生成。</p>
      <template v-if="visibility">
        <MciiCountries v-model="visibility" :options="data.countries" inline />
        <div class="actions">
          <button class="btn btn-primary" @click="run('visibility',{countries:visibility})">保存同步范围</button>
          <button class="btn btn-secondary" @click="visibility = defaults.filter(code => countryNames.has(code))">恢复默认七个</button>
          <button class="text-link" @click="visibility = [...data.visible_countries]">撤销更改</button>
        </div>
      </template>
    </section>
  </fieldset>
</template>
<style scoped>
.actions { display:flex; align-items:center; flex-wrap:wrap; gap:12px; font-size:14px }
.quota { max-width:520px }
.quota progress { display:block; margin-top:6px; width:100%; height:7px; border:0; border-radius:8px; overflow:hidden; background:#e5ebf2; accent-color:var(--green) }
.quota progress::-webkit-progress-bar { background:#e5ebf2 }
.quota progress::-webkit-progress-value { background:var(--green); border-radius:8px }
.task-action { display:inline-flex; align-items:center; gap:2px }
.task-help { position:relative; display:inline-flex }
.task-help button { display:grid; place-items:center; width:28px; height:32px; color:#74869a; border-radius:8px }
.task-help button:hover,.task-help button[aria-expanded=true] { color:var(--green); background:#edf7f3 }
.task-help [role=tooltip] { position:absolute; z-index:40; background:#223349; border-radius:9px; color:white; font-size:13px; line-height:1.65; padding:10px 13px; box-shadow:0 5px 18px #0c213026 }
.task-help [role=tooltip]::after { content:''; position:absolute; left:var(--arrow); top:100%; transform:translate(-50%,-50%) rotate(45deg); width:9px; height:9px; background:inherit }
.task-help [role=tooltip]:not(.below) { bottom:100% }
.task-help .below { top:100% }
.task-help [role=tooltip].below::after { top:0 }
.filters { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(140px,44%),1fr)); gap:10px }
.filters > * { min-width:0 }
label:not(.field) { display:inline-flex; align-items:center; gap:6px }
td, th { padding:12px 16px; text-align:left; font-size:13px; border-bottom:1px solid #e9eef4; min-width:110px }
td:first-child { min-width:200px }
td { overflow-wrap:anywhere }
small { display:block; color:var(--muted) }
summary { cursor:pointer }
</style>
