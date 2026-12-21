<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { notify } from '@/state'
import BaseDialog from './common/BaseDialog.vue'
import Icon from './icons/Icon.vue'

export type Account = {
  id: string; manual: boolean; auto: boolean; paused: boolean; valid: boolean
  capacity: number; limit: number; slots?: number; used?: number | null; email?: string
  remote?: string; managed?: boolean; previous?: string; previousName?: string
  items: {id: string; name: string; count: number}[]
  backups: {id: string; time: string; first: boolean}[]
}
type Backup = {name: string; nodes: {node_id: number; source_id: number}[]; rule_profile_id: number | null
  source_ids: number[]; follow_source_ids: number[]}
export type Reply = {confirm?: string; rows?: {line: number; name?: string; id?: string; action: string}[]
  saved?: number; original?: Backup; plan?: Backup}
const props = defineProps<{
  accounts: Account[]; migration: Record<string, number>; busy: boolean
  run: (action: string, body: object) => Promise<Reply | undefined>
}>()
const query = ref('')
const expiredOnly = ref(false)
const expired = computed(() => props.accounts.filter(account => !account.valid))
const available = computed(() => props.accounts.reduce((total, account) => total + account.capacity, 0))
const eligible = computed(() => props.accounts.filter(account => account.valid && !account.manual))
function manageAll() {
  if (window.confirm(`托管全部 ${eligible.value.length} 个可用账号？已暂停的将恢复托管，登录失效和手动禁用的将跳过。\n未绑定的单个组合会先备份再接管。项目订阅生成并保存后，将删除同账号其他旧组合和对应本地订阅源，旧链接会失效。`)) {
    props.run('manage-all', {})
  }
}
const rows = computed(() => {
  const search = query.value.trim().toLowerCase()
  return props.accounts.filter(account => (!expiredOnly.value || !account.valid) &&
    `${account.email || ''} #${account.id}`.toLowerCase().includes(search))
    .sort((left, right) => Number(left.valid) - Number(right.valid))
})
function email(account: Account) {
  return account.email || (account.email === '' ? '未绑定邮箱' : '邮箱待刷新')
}
const menu = ref('')
const above = ref(false)
function toggleMenu(id: string, event: MouseEvent) {
  const bounds = (event.currentTarget as HTMLElement).getBoundingClientRect()
  above.value = bounds.bottom + 200 > window.innerHeight && bounds.top > 200
  menu.value = menu.value === id ? '' : id
}
function outside(event: Event) {
  if (!(event.target instanceof Element && event.target.closest('.account-actions'))) menu.value = ''
}
function escape(event: KeyboardEvent) {
  if (event.key === 'Escape' && menu.value) {
    document.querySelector<HTMLButtonElement>('.account-actions [aria-expanded=true]')?.focus()
    menu.value = ''
  }
}
onMounted(() => {
  document.addEventListener('pointerdown', outside)
  document.addEventListener('focusin', outside)
  document.addEventListener('keydown', escape)
})
onUnmounted(() => {
  document.removeEventListener('pointerdown', outside)
  document.removeEventListener('focusin', outside)
  document.removeEventListener('keydown', escape)
})
const dialog = ref('')
const selected = ref('')
const current = computed(() => props.accounts.find(account => account.id === selected.value))
const cookies = ref('')
const review = ref<Reply>()
const restore = ref<{backup: string; result: Reply}>()
function open(title = '', id = '') {
  if (props.busy) return
  menu.value = ''
  selected.value = id
  dialog.value = title
  cookies.value = ''
  review.value = undefined
  restore.value = undefined
}
async function importRows() {
  const reply = await props.run('import', {cookies: cookies.value, id: selected.value, confirm: review.value?.confirm})
  if (reply?.saved != null) {
    notify(`已保存 ${reply.saved} 个账号`)
    open()
  } else review.value = reply
}
async function restoreBackup(backup: string, confirm?: string) {
  const result = await props.run('restore', {id: selected.value, backup, confirm})
  if (result) restore.value = result.confirm ? {backup, result} : undefined
}
function approve(message: string, action: string, account: Account, remote?: string) {
  if (window.confirm(`${email(account)} #${account.id}\n${message}`)) props.run(action, {id: account.id, remote})
}
</script>

<template>
  <section class="accounts">
    <div class="tools">
      <div class="flex items-center gap-3">
        <button :aria-pressed="!expiredOnly" class="filter" @click="expiredOnly = false">全部账号 <b>{{ accounts.length }}</b></button>
        <button :aria-pressed="expiredOnly" class="filter" :class="{'error-text': expired.length}" @click="expiredOnly = true">登录失效 <b>{{ expired.length }}</b></button>
      </div>
      <span class="hint mr-auto">可分配 {{ available.toLocaleString() }} 个节点</span>
      <label class="search"><Icon name="search" size="sm" /><input v-model="query" type="search" placeholder="搜索邮箱或 ID" aria-label="搜索邮箱或 ID"></label>
      <button class="btn btn-secondary" :disabled="busy || !eligible.length" @click="manageAll"><Icon name="layers" size="sm" />一键全部托管</button>
      <button class="btn btn-primary" @click="open('新增账号')"><Icon name="plus" size="sm" />新增账号</button>
    </div>
    <div v-if="migration.invalid" class="history">
      <Icon name="clock" size="sm" />首次迁移时有 {{ migration.invalid }} 条登录凭据失效，未获取到账号信息
      <button class="text-link" @click="open('新增账号')">重新导入</button>
    </div>
    <div class="cards">
      <article v-for="account in rows" :key="account.id" class="panel account" :class="{expired: !account.valid}">
        <header>
          <span class="avatar" :class="account.valid ? ['good','blue','violet','amber'][Number(account.id) % 4] : 'danger'" aria-hidden="true">{{ account.email?.[0]?.toUpperCase() || '#' }}</span>
          <div class="min-w-0 flex-1">
            <h3 :title="email(account)">{{ email(account) }}</h3>
            <div class="identity"><span>#{{ account.id }}</span>
              <span class="status" :class="account.valid ? 'good' : 'danger'">{{ account.valid ? '登录有效' : '登录失效' }}</span>
            </div>
          </div>
          <div class="account-actions">
            <button class="icon-btn" title="更多操作" :aria-label="`更多操作 #${account.id}`" :aria-expanded="menu === account.id" @click="toggleMenu(account.id, $event)">
              <svg width="20" height="20" fill="currentColor" aria-hidden="true"><circle v-for="center in [4,10,16]" :key="center" :cx="center" cy="10" r="1.6"/></svg>
            </button>
            <div v-if="menu === account.id" class="dropdown" :class="{above}" @click="menu = ''">
              <button @click="run('verify',{id:account.id})"><Icon name="shield" size="sm"/>验证登录</button>
              <button v-if="account.valid" @click="open('更新 Cookie',account.id)"><Icon name="edit" size="sm"/>更新 Cookie</button>
              <button v-else @click="open('管理组合',account.id)"><Icon name="layers" size="sm"/>管理组合</button>
              <button @click="approve('清除该账号的登录凭据？','clear',account)"><Icon name="x" size="sm"/>清除 Cookie</button>
              <button class="error-text" @click="approve('移除账号并禁用本地订阅源？原站组合会保留。','remove',account)"><Icon name="delete" size="sm"/>移除账号</button>
            </div>
          </div>
        </header>
        <div class="metrics">
          <div class="line"><span>{{ account.valid ? '源站节点用量' : '上次节点用量' }}</span><strong>{{ account.used ?? '—' }} / {{ account.email == null ? '—' : account.limit }}</strong></div>
          <progress
            class="quota-progress"
            :aria-label="`节点用量 ${account.used ?? 0} / ${account.limit || 0}`"
            :value="account.limit ? Math.min(account.limit, account.used ?? 0) : 0"
            :max="account.limit || 1"
          ></progress>
          <div class="line">
            <span>组合 <strong>{{ account.items.length }} / {{ account.slots ?? '—' }}</strong>
              <small v-if="!account.remote && account.slots != null && account.items.length >= account.slots">已满</small></span>
            <span>可分配 <strong :class="{'text-emerald-700':account.capacity}">{{ account.capacity }}</strong></span>
          </div>
        </div>
        <footer>
          <span><Icon name="layers" size="sm"/>{{ account.manual ? '手动禁用' : account.auto ? '自动停用' : account.paused ? '已暂停托管' : account.remote ? '托管中' : account.managed ? '托管中 · 待生成' : '未托管' }}</span>
          <button v-if="account.valid" class="text-link" @click="open('管理组合',account.id)">管理组合<Icon name="chevronRight" size="sm"/></button>
          <button v-else class="renew" @click="open('更新 Cookie',account.id)">更新 Cookie</button>
        </footer>
      </article>
    </div>
    <p v-if="!rows.length" class="panel empty">{{ query ? '没有匹配的账号' : expiredOnly ? '没有登录失效的账号' : '暂无账号，请点击「新增账号」导入 Cookie' }}</p>
    <details class="hint"><summary>首次迁移记录</summary>
      已导入 {{ migration.imported }} · 重复 {{ migration.duplicate }} · 已失效 {{ migration.invalid }} · 待验证 {{ migration.pending }}
    </details>
    <BaseDialog :show="!!dialog" :title="restore ? '恢复预览' : dialog" :show-close-button="!busy" close-on-click-outside @close="open()">
      <fieldset :disabled="busy" class="min-w-0 space-y-4">
        <strong v-if="current" class="break-all">{{ email(current) }} #{{ current.id }}</strong>
        <p v-if="selected && !current" class="alert">账号已移除</p>
        <template v-else-if="restore">
          <p>{{ restore.result.original?.name }} · 可恢复 {{ restore.result.plan?.nodes.length }} / {{ restore.result.original?.nodes.length }} 个节点。失效项目将跳过，恢复后暂停托管。</p>
          <div v-for="(entry,index) in [restore.result.original,restore.result.plan]" :key="index" class="break-all">
            <strong>{{ index ? '可恢复内容' : '原始备份' }}</strong>
            <p>跟随来源 {{ entry?.follow_source_ids?.join('、') || '无' }} · 来源 {{ entry?.source_ids?.join('、') || '无' }} · 规则 {{ entry?.rule_profile_id ?? '无' }}</p>
            <details><summary>节点 / 来源</summary>{{ entry?.nodes.map(node => `${node.node_id}/${node.source_id}`).join('、') }}</details>
          </div>
        </template>
        <template v-else-if="dialog === '管理组合' && current">
          <p v-if="!current.items.length" class="hint">暂无组合</p>
          <div v-for="item in current.items" :key="item.id" class="entry">
            <div class="break-all">{{ item.name }}<p class="hint">{{ item.count }} 个节点</p></div>
            <template v-if="current.remote === item.id">
              <button v-if="current.paused" class="text-link" @click="approve('允许后续生成操作更新此组合？','manage',current)">恢复托管</button>
              <span v-else class="badge good">托管中</span>
            </template>
            <template v-else-if="!current.remote">
              <button v-if="current.previous === item.id" class="text-link" @click="approve('恢复关联并复用原订阅源？','rebind',current,item.id)">恢复关联 {{ current.previousName }}</button>
              <button v-else class="text-link" @click="approve(`确认备份并接管「${item.name}」？生成时会替换节点、清空跟随来源，并关联匹配的本地订阅源。`,'takeover',current,item.id)">备份并接管</button>
            </template>
          </div>
          <details v-if="current.backups.length"><summary>组合备份（{{ current.backups.length }}）</summary>
            <div v-for="backup in current.backups" :key="backup.id" class="entry hint">{{ backup.time }} · {{ backup.first ? '首次接管' : '变更前' }}
              <button class="text-link" @click="restoreBackup(backup.id)">预览恢复</button>
            </div>
          </details>
        </template>
        <template v-else>
          <label class="field">{{ selected ? '粘贴该账号的新 Cookie' : '每行一个 Cookie，最多 100 行' }}
            <textarea v-model="cookies" autocomplete="off" spellcheck="false" placeholder="nodepool_session=…" @input="review = undefined"></textarea>
          </label>
          <p v-for="row in review?.rows" :key="row.line" class="break-all" :class="{'error-text': !row.id}">第 {{ row.line }} 行 {{ row.name }} {{ row.id }} · {{ row.action }}</p>
        </template>
      </fieldset>
      <template #footer>
        <button class="btn btn-secondary" :disabled="busy" @click="restore ? restore = undefined : open()">{{ restore ? '返回' : dialog === '管理组合' ? '完成' : '取消' }}</button>
        <button v-if="restore && current" class="btn btn-primary" :disabled="busy" @click="restoreBackup(restore.backup,restore.result.confirm)">确认恢复</button>
        <button v-else-if="dialog !== '管理组合' && (!selected || current)" class="btn btn-primary" :disabled="busy || !cookies.trim() || (review && !review.rows?.some(row => row.id))" @click="importRows">{{ review ? '确认保存' : '验证 Cookie' }}</button>
      </template>
    </BaseDialog>
  </section>
</template>

<style scoped>
.accounts { container-type:inline-size; font-variant-numeric:tabular-nums }
.tools,.history,header,.identity,.line,footer,footer span,.entry { display:flex; align-items:center; gap:10px }
.tools,.history,.entry { flex-wrap:wrap }
.tools { gap:12px; margin-bottom:14px }
.filter { padding:7px 10px; border-radius:9px; font-size:14px }
.filter b { margin-left:4px }
.filter[aria-pressed=true] { background:white; box-shadow:0 1px 4px #22375016; color:var(--green) }
.filter.error-text[aria-pressed=true] { background:#ffe5e6; color:#ae2834 }
.search { position:relative; width:212px }
.search svg { position:absolute; left:12px; top:50%; transform:translateY(-50%); color:var(--muted) }
.search input { width:100%; height:39px; padding:0 10px 0 36px; border-radius:9px; border:1px solid #d2dce7; background:white }
.history { font-size:13px; color:#915116; margin:0 0 14px; gap:6px }
.cards { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px }
.account { padding:18px 19px 12px; font-size:13px; color:#5a6e85 }
.expired { border-color:#efabae; background:linear-gradient(#fff4f4,white 48%) }
.avatar { display:grid; place-items:center; width:42px; height:42px; border-radius:14px; font-size:19px; font-weight:700 }
h3 { font-size:15px; font-weight:650; overflow-wrap:anywhere; color:#172d45 }
.identity { margin-top:3px; font-size:12px }
.status { display:inline-flex; align-items:center; gap:5px; border-radius:20px; font-weight:600; padding:2px 8px }
.status::before { content:''; width:6px; height:6px; border-radius:50%; background:currentColor }
.expired .status,.renew { background:#bf3443; color:white }
.renew { padding:5px 11px; border-radius:7px; font-weight:600 }
.account-actions { position:relative; align-self:flex-start; margin:-3px -6px 0 0 }
.icon-btn:hover,.icon-btn[aria-expanded=true],.dropdown button:hover { background:#edf3f8 }
.dropdown { position:absolute; z-index:15; top:100%; right:0; width:154px; border-radius:12px; padding:5px; background:white; border:1px solid var(--line); box-shadow:0 8px 26px #13294521 }
.dropdown.above { top:auto; bottom:100% }
.dropdown button { display:flex; align-items:center; width:100%; padding:9px 10px; gap:9px; border-radius:7px }
.dropdown button:last-child { border-top:1px solid var(--line) }
.metrics { margin:18px 0 14px }
.line,footer,.entry { justify-content:space-between }
.line strong { color:#233850; font-weight:600 }
.line strong.text-emerald-700 { color:var(--green) }
.line small { display:inline; color:#975812; margin-left:5px; font-size:12px }
.quota-progress { display:block; margin:7px 0 10px; width:100%; height:6px; border:0; border-radius:8px; background:var(--surface-subtle); overflow:hidden }
.quota-progress::-webkit-progress-bar { background:var(--surface-subtle) }
.quota-progress::-webkit-progress-value { background:var(--green); border-radius:8px }
.quota-progress::-moz-progress-bar { background:var(--green); border-radius:8px }
footer,.entry { border-top:1px solid #e9eef4; padding-top:10px; min-height:41px }
footer span { gap:6px }
summary { cursor:pointer; margin-top:14px }
@container (max-width:940px) { .cards { grid-template-columns:repeat(2,minmax(0,1fr)) } }
@container (max-width:740px) {
  .tools .hint { display:none }
  .search { flex:1; min-width:140px }
}
@container (max-width:610px) {
  .cards { grid-template-columns:1fr; gap:12px }
  .tools > div { width:100% }
  .tools .hint { display:block; margin-top:-4px; width:100% }
  .account { padding:15px 16px 10px }
}
</style>
