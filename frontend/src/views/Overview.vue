<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import type { Config, FinishPreviewResponse, FunnelResponse, Status } from '@/api'
import { api, ApiError, formatDuration } from '@/api'
import { busy, copyText, errorText, notify, refresh, report, runTask } from '@/state'
import { modeLabel } from '@/nodesMeta'
import BaseDialog from '@/components/common/BaseDialog.vue'
import ClearScoreCache from '@/components/ClearScoreCache.vue'
import Icon from '@/components/icons/Icon.vue'
import StatCard from '@/components/common/StatCard.vue'

const props = defineProps<{ config: Config; status: Status }>()
const live = computed(() => props.status.current_run)
const confirming = ref<string>()
const finishPreview = ref<FinishPreviewResponse | null>(null)
const finishPreviewLoading = ref(false)
const finishPreviewError = ref('')

const funnel = ref<FunnelResponse | null>(null)
let funnelReqId = 0
let finishPreviewReqId = 0

function closeFinishDialog() {
  finishPreviewReqId++
  confirming.value = undefined
  finishPreview.value = null
  finishPreviewError.value = ''
  finishPreviewLoading.value = false
}

async function loadFunnel() {
  const reqId = ++funnelReqId
  try {
    const res = await api<FunnelResponse>('runs/latest/funnel')
    if (reqId !== funnelReqId) return
    funnel.value = res?.stages?.length ? res : null
  } catch (error) {
    if (reqId !== funnelReqId) return
    if (error instanceof ApiError && error.status === 404) {
      funnel.value = null
    }
  }
}

async function openFinishPreview(runId?: string) {
  if (!runId || busy.value || !live.value?.can_finish) return
  const reqId = ++finishPreviewReqId
  confirming.value = runId
  finishPreview.value = null
  finishPreviewError.value = ''
  finishPreviewLoading.value = true
  try {
    const res = await api<FinishPreviewResponse>('run/finish-preview', 'POST')
    if (reqId !== finishPreviewReqId || confirming.value !== runId) return
    finishPreview.value = res
  } catch (error) {
    if (reqId !== finishPreviewReqId || confirming.value !== runId) return
    finishPreviewError.value = errorText(error)
  } finally {
    if (reqId === finishPreviewReqId) finishPreviewLoading.value = false
  }
}

async function stopRun(action: 'finish' | 'cancel', runId?: string) {
  if (busy.value || !runId || runId !== live.value?.run_id) return
  if (action === 'finish' ? (!live.value.can_finish || finishPreviewLoading.value || !finishPreview.value) : !live.value.can_cancel) return
  busy.value = true
  try {
    await api(`run/${action}?run_id=${encodeURIComponent(runId)}`, 'POST')
    notify(action === 'cancel' ? '正在终止本次任务，保留当前订阅。' : '已请求提前结束，正在等待当前节点完成。')
  } catch (error) {
    notify(errorText(error), 'error')
  } finally {
    confirming.value = undefined
    finishPreview.value = null
    await refresh()
    busy.value = false
  }
}

const progress = computed(() => {
  const run = live.value
  if (run?.total_nodes) return Math.min(100, Math.floor(100 * (run.completed_nodes ?? 0) / run.total_nodes))
  if (!run?.total_units) return null
  return Math.min(100, Math.floor(100 * run.completed_units / run.total_units))
})
const failures = computed(() => report.value?.sources_failed_count ?? report.value?.sources_failed?.length ?? 0)
const bad = computed(() => report.value?.ok === false || !!props.status.last_error)
const next = computed(() => props.status.next_run?.split(' ') ?? [])
const total = computed(() => {
  const last = report.value
  if (!last?.ok) return '—'
  return last.proxies_out ?? (last.ordinary_nodes_out == null ? '—' : last.ordinary_nodes_out + (last.static_nodes_out ?? 0))
})
const funnelMax = computed(() => {
  if (!funnel.value?.stages?.length) return 1
  return Math.max(1, ...funnel.value.stages.map(item => Math.max(item.input, item.kept)))
})
const addresses = computed(() => [
  { name: 'Clash', url: props.config.subscription_url, type: 'YAML', icon: 'layers', tone: 'blue' },
  { name: 'v2rayN', url: props.config.v2rayn_subscription_url, type: 'Base64', icon: 'send', tone: 'violet' }
])
function masked(value: string) {
  if (!value) return '尚未配置订阅地址'
  const match = value.match(/^(https?:\/\/[^/@?#]+)\/subscription\/[^/]+\/(jay_filtered\.(?:yaml|txt))$/)
  return match ? `${match[1]}/subscription/••••••••/${match[2]}` : '••••••••'
}

function nodesLink(params: Record<string, string | undefined>) {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value) query.set(key, value)
  }
  if (funnel.value?.run_id) query.set('run_id', funnel.value.run_id)
  const qs = query.toString()
  return qs ? `#nodes?${qs}` : '#nodes'
}

function stageDrillLink(stage: string) {
  if (stage === 'exit_dedup') return nodesLink({ role: 'standby' })
  return nodesLink({ role: 'rejected', reject_stage: stage })
}

watch(
  () => [props.status.running, report.value?.finished_at, report.value?.started_at],
  ([running, finishedAt, startedAt], [prevRunning, prevFinishedAt, prevStartedAt]) => {
    if ((prevRunning && !running) || finishedAt !== prevFinishedAt || startedAt !== prevStartedAt) {
      void loadFunnel()
    }
  }
)

onMounted(() => {
  void loadFunnel()
})
</script>
<template>
  <div class="page-title">
    <div class="flex flex-wrap items-center gap-3">
      <h1>运行概览</h1>
      <span class="badge" role="status" :class="status.running ? 'blue' : bad ? 'danger' : 'good'">
        <i class="dot"></i>{{ status.running ? '执行中' : bad ? '上次失败' : '空闲' }}
      </span>
    </div>
    <ClearScoreCache :running="status.running" />
    <div class="actions">
      <button class="btn btn-secondary" :disabled="busy || status.running" @click="runTask('reapply')"
        title="更新分组、规则和节点评分前缀，不重新拉取订阅或检测节点"><Icon name="sliders" size="sm" />重新应用规则</button>
      <button class="btn btn-primary" :disabled="busy || status.running" @click="runTask('run')"><Icon name="run" size="sm" />立即执行</button>
    </div>
  </div>
  <div class="stats">
    <StatCard title="上轮输出节点" icon="layers" tone="good" :value="total">
      <template v-if="report?.ok && report.ordinary_nodes_out != null">普通 {{ report.ordinary_nodes_out }} · 后置 {{ report.backend_total ?? report.static_nodes_out ?? '—' }}</template>
      <template v-else>{{ bad ? '上轮未发布新结果' : report?.ok ? '已发布' : '暂无发布记录' }}</template>
    </StatCard>
    <StatCard title="订阅源" icon="link" tone="blue" :value="config.subscriptions.length">
      <a class="sub-link" href="#sources">已启用 {{ config.subscriptions.filter(source => source.enabled).length }} 个 <Icon name="chevronRight" size="sm" /></a>
    </StatCard>
    <StatCard title="检测进度" icon="pulse" tone="violet" :value="status.running ? progress == null ? '进行中' : `${progress}%` : '待执行'">
      {{ status.running ? live?.phase || '正在启动' : report?.kind === 'reapply' ? '上轮仅更新规则' : report ? `上轮用时 ${formatDuration(report.duration_seconds)}` : '尚未开始检测' }}
    </StatCard>
    <StatCard title="下次自动执行" icon="clock" tone="amber" :value="next[1] || '待安排'">
      {{ next[0] || '按计划执行' }} · 北京时间
    </StatCard>
  </div>

  <!-- 值守状态条（运行中） -->
  <section v-if="live" class="panel block-panel duty-bar" aria-live="polite">
    <div class="split">
      <div class="flex flex-wrap items-center gap-2.5">
        <span class="badge blue"><i class="dot"></i>值守中</span>
        <h2>{{ live.phase }}</h2>
      </div>
      <span class="hint tabular">
        已用 {{ formatDuration(live.elapsed_seconds) }}
        <template v-if="live.estimated_total_seconds != null"> · 预计总用时 {{ formatDuration(live.estimated_total_seconds) }}</template>
      </span>
    </div>
    <progress v-if="progress != null" aria-label="检测进度" max="100" :value="progress"></progress>
    <div v-if="live.total_nodes || live.can_cancel || live.cancel_requested" class="duty-controls mt-4">
      <div v-if="live.total_nodes" class="tabular">
        剩余 <strong>{{ live.remaining_nodes }}</strong> / {{ live.total_nodes }} 个节点
        <span class="hint"> · 已完成 {{ live.completed_nodes }} 个</span>
      </div>
      <span v-if="live.cancel_requested" class="badge amber">已请求终止，本轮不发布，保留当前订阅</span>
      <div v-else class="duty-actions">
        <div v-if="live.finish_requested || live.remaining_nodes" class="duty-action-group">
          <span v-if="live.finish_requested" class="badge amber">正在提前结束并准备发布</span>
          <button v-else-if="live.remaining_nodes" type="button" class="btn btn-secondary" :disabled="busy || !live.can_finish"
            title="跳过剩余节点，先预览影响后再决定是否以已完成节点发布"
            @click="openFinishPreview(live.run_id)">提前结束并发布</button>
        </div>
        <div v-if="live.can_cancel" class="duty-action-group duty-action-danger">
          <button type="button" class="btn danger" :disabled="busy" title="立即停止本轮，不发布新结果，保留当前订阅"
            @click="stopRun('cancel', live.run_id)">终止本次任务</button>
        </div>
      </div>
    </div>
    <p v-if="live.total_nodes" class="hint mt-2">
      <span v-if="live.connectivity_samples != null">已采样 {{ live.connectivity_samples }} 次 · </span>
      节点完成检测或被排除后计入进度。后置节点更换前置重试时，剩余数可能暂时不变。
    </p>
    <p v-if="live.estimated_total_seconds != null" class="hint mt-1">{{ live.estimate_basis }}</p>
  </section>

  <!-- 提前结束并发布：实时影响预览确认弹窗 -->
  <BaseDialog :show="!!confirming && confirming === live?.run_id && !!live?.can_finish"
    title="提前结束并发布 · 影响预览" width="normal" @close="closeFinishDialog">
    <div class="space-y-3">
      <p>当前节点完成后将跳过剩余未检测节点，仅使用已完成且合格的节点替换现有订阅。若需放弃本轮并保留现有订阅，请点击外侧「终止本次任务」。</p>
      <div v-if="finishPreviewLoading" class="hint" role="status">正在评估提前发布影响…</div>
      <div v-else-if="finishPreviewError" class="alert" role="alert">
        无法获取实时影响预览：{{ finishPreviewError }}
        <button type="button" class="text-link ml-2" @click="openFinishPreview(confirming)">重新获取预览</button>
      </div>
      <template v-else-if="finishPreview">
        <dl class="preview-grid tabular" data-testid="finish-preview-metrics">
          <div>
            <dt>已完成检测</dt>
            <dd>{{ finishPreview.completed_nodes }} / {{ finishPreview.total_nodes }}</dd>
          </div>
          <div>
            <dt>将跳过未检测</dt>
            <dd>{{ finishPreview.skipped_nodes }}</dd>
          </div>
          <div>
            <dt>当前线上节点</dt>
            <dd>{{ finishPreview.previous_published_proxies }}</dd>
          </div>
        </dl>
        <p v-if="finishPreview.guard_risk || finishPreview.warning" class="alert" role="alert">
          {{ finishPreview.warning || '已完成节点数明显少于当前线上订阅，提前发布可能触发输出保护或导致可用节点大幅减少。' }}
        </p>
      </template>
      <p class="hint">若没有合格节点或发布前校验失败，系统将自动保留当前订阅。下轮仍按计划完整检测。</p>
    </div>
    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="busy" @click="closeFinishDialog">继续检测</button>
      <button type="button" class="btn btn-primary" :disabled="busy || finishPreviewLoading || !finishPreview" @click="stopRun('finish', confirming)">确认提前结束</button>
    </template>
  </BaseDialog>

  <!-- 全链路筛选漏斗（可点击下钻至 #nodes） -->
  <section v-if="funnel?.stages?.length" class="panel block-panel mt-5" data-testid="overview-funnel" aria-label="全链路筛选漏斗">
    <div class="split mb-3">
      <div class="flex flex-wrap items-center gap-2.5">
        <h2><Icon name="filter" />最近批次筛选漏斗</h2>
        <span class="badge neutral">{{ modeLabel(funnel.mode) }}</span>
      </div>
      <div class="flex flex-wrap items-center gap-3 text-xs">
        <a :href="nodesLink({ role: 'winner' })" class="text-link">查看已发布主选</a>
        <a :href="nodesLink({ role: 'standby' })" class="text-link">查看同出口候补</a>
        <a :href="nodesLink({})" class="text-link">全部节点</a>
      </div>
    </div>
    <p class="hint mb-3">点击任一阶段的淘汰或候补数量，可直接下钻至「节点与出口」查看该批次的逐条原因。</p>
    <ol class="funnel-list tabular">
      <li v-for="stage in funnel.stages" :key="stage.stage" class="funnel-row">
        <div class="funnel-meta">
          <strong class="text-sm">{{ stage.label }}</strong>
          <span class="text-xs text-[var(--muted)]">输入 {{ stage.input }} → 保留 {{ stage.kept }}</span>
        </div>
        <progress class="funnel-bar" :aria-label="`${stage.label} 保留 ${stage.kept}`" :value="stage.kept" :max="funnelMax"></progress>
        <div class="funnel-action">
          <a
            v-if="stage.rejected > 0"
            :href="stageDrillLink(stage.stage)"
            class="badge funnel-link"
            :class="stage.stage === 'exit_dedup' ? 'amber' : 'danger'"
          >
            {{ stage.stage === 'exit_dedup' ? `候补 ${stage.rejected}` : `淘汰 ${stage.rejected}` }}
          </a>
          <span v-else class="badge neutral">淘汰 0</span>
        </div>
      </li>
    </ol>
  </section>

  <section class="panel addresses">
    <div class="panel-title">
      <h2><Icon name="link" />订阅地址</h2>
      <span class="hint flex items-center gap-1"><Icon name="shield" size="sm" />令牌已隐藏</span>
    </div>
    <div v-for="item in addresses" :key="item.name" class="address">
      <div class="flex items-center gap-3">
        <span :class="['app-icon',item.tone]"><Icon :name="item.icon" /></span>
        <div><strong>{{ item.name }}</strong><small>{{ item.type }}</small></div>
      </div>
      <code>{{ masked(item.url) }}</code>
      <button class="btn btn-secondary" :disabled="!item.url" :aria-label="'复制 ' + item.name + ' 订阅地址'" @click="copyText(item.url)">
        <Icon name="copy" size="sm" />复制
      </button>
    </div>
    <div class="note">v2rayN 仅导出兼容节点，跳过前置链路，不含分组和规则。</div>
  </section>
  <a href="#report" class="panel summary" :class="{ attention: bad || failures }">
    <div class="panel-title">
      <h2><Icon name="report" />最近一次执行</h2>
      <span class="text-link">查看报告 <Icon name="chevronRight" size="sm" /></span>
    </div>
    <div v-if="report || bad" class="summary-body">
      <span :class="['badge',bad ? 'danger' : failures ? 'amber' : 'good']">
        <Icon :name="bad || failures ? 'alert' : 'finished'" size="sm" />{{ bad ? '执行失败' : failures ? '部分来源失败' : '执行成功' }}
      </span>
      <span>{{ report?.kind === 'reapply' ? '重新应用规则' : report?.early_finish ? `提前结束，跳过 ${report.skipped_nodes} 个节点` : '完整检测' }}</span>
      <span v-if="bad" class="error-text">{{ report?.failed_step || '请查看失败原因' }}</span>
      <span v-if="failures" class="error-text">{{ failures }} 个来源拉取失败</span>
      <span v-else-if="report?.kind === 'reapply'">未重新拉取或检测</span>
      <span v-else-if="report?.sources_ok != null && report.sources_total != null">成功拉取 {{ report.sources_ok }} / {{ report.sources_total }} 个来源</span>
      <span class="hint sm:ml-auto">{{ report?.finished_at || report?.started_at }}</span>
    </div>
    <p v-else class="summary-body hint">暂无执行记录，完成首次检测后可查看结果。</p>
  </a>
</template>

<style scoped>
.duty-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.duty-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-left: auto;
}
.duty-action-danger {
  padding-left: 12px;
  border-left: 1px solid var(--line);
}
@media (max-width: 639px) {
  .duty-actions {
    width: 100%;
    flex-direction: column;
    align-items: stretch;
  }
  .duty-action-danger {
    padding-left: 0;
    padding-top: 10px;
    border-left: 0;
    border-top: 1px solid var(--line);
  }
  .duty-action-group .btn {
    width: 100%;
  }
}
.preview-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  padding: 12px;
  border-radius: 10px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.preview-grid dt {
  font-size: 12px;
  color: var(--muted);
}
.preview-grid dd {
  margin-top: 3px;
  font-size: 16px;
  font-weight: 700;
  color: var(--ink);
}
.funnel-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.funnel-row {
  display: grid;
  grid-template-columns: minmax(180px, 240px) minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 8px 10px;
  border-radius: 9px;
  background: var(--surface-subtle);
}
.funnel-meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.funnel-bar {
  margin-top: 0;
  height: 7px;
}
.funnel-link:hover {
  text-decoration: underline;
}
@media (max-width: 767px) {
  .funnel-row {
    grid-template-columns: 1fr auto;
  }
  .funnel-bar {
    grid-column: 1 / -1;
    order: 3;
  }
  .preview-grid {
    grid-template-columns: 1fr;
  }
}
</style>
