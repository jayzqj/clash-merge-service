<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Config, Status } from '@/api'
import { api, formatDuration } from '@/api'
import { busy, copyText, errorText, notify, refresh, report, runTask } from '@/state'
import BaseDialog from '@/components/common/BaseDialog.vue'
import ClearScoreCache from '@/components/ClearScoreCache.vue'
import Icon from '@/components/icons/Icon.vue'
import StatCard from '@/components/common/StatCard.vue'

const props = defineProps<{ config: Config; status: Status }>()
const live = computed(() => props.status.current_run)
const confirming = ref<string>()
async function stopRun(action: 'finish' | 'cancel', runId?: string) {
  if (busy.value || !runId || runId !== live.value?.run_id) return
  if (action === 'finish' ? !live.value.can_finish : !live.value.can_cancel) return
  busy.value = true
  try {
    await api(`run/${action}?run_id=${encodeURIComponent(runId)}`, 'POST')
    notify(action === 'cancel' ? '正在终止本次任务，保留当前订阅。' : '已请求提前结束，正在等待当前节点完成。')
  } catch (error) {
    notify(errorText(error), 'error')
  } finally {
    confirming.value = undefined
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
const addresses = computed(() => [
  { name: 'Clash', url: props.config.subscription_url, type: 'YAML', icon: 'layers', tone: 'blue' },
  { name: 'v2rayN', url: props.config.v2rayn_subscription_url, type: 'Base64', icon: 'send', tone: 'violet' }
])
function masked(value: string) {
  if (!value) return '尚未配置订阅地址'
  const match = value.match(/^(https?:\/\/[^/@?#]+)\/subscription\/[^/]+\/(jay_filtered\.(?:yaml|txt))$/)
  return match ? `${match[1]}/subscription/••••••••/${match[2]}` : '••••••••'
}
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
  <section v-if="live" class="panel block-panel" aria-live="polite">
    <div class="split"><h2>{{ live.phase }}</h2><span class="hint">已用 {{ formatDuration(live.elapsed_seconds) }}<template v-if="live.estimated_total_seconds != null"> · 预计总用时 {{ formatDuration(live.estimated_total_seconds) }}</template></span></div>
    <progress v-if="progress != null" aria-label="检测进度" max="100" :value="progress"></progress>
    <div v-if="live.total_nodes || live.can_cancel || live.cancel_requested" class="split mt-3">
      <div v-if="live.total_nodes">剩余 {{ live.remaining_nodes }} / {{ live.total_nodes }} 个节点
        <span class="hint"> · 已完成 {{ live.completed_nodes }} 个</span>
      </div>
      <span v-if="live.cancel_requested" class="hint">本轮不发布，保留当前订阅</span>
      <div v-else class="actions ml-auto flex-wrap items-center">
        <span v-if="live.finish_requested" class="badge amber">正在提前结束</span>
        <button v-else-if="live.remaining_nodes" class="btn btn-secondary" :disabled="busy || !live.can_finish"
          @click="confirming = live.run_id">提前结束并发布</button>
        <button v-if="live.can_cancel" class="btn danger" :disabled="busy" title="立即停止本轮，不发布新结果，保留当前订阅"
          @click="stopRun('cancel', live.run_id)">终止本次任务</button>
      </div>
    </div>
    <p v-if="live.total_nodes" class="hint mt-2">
      <span v-if="live.connectivity_samples != null">已采样 {{ live.connectivity_samples }} 次 · </span>
      节点完成检测或被排除后计入进度。后置节点更换前置重试时，剩余数可能暂时不变。
    </p>
    <p v-if="live.estimated_total_seconds != null" class="hint mt-2">{{ live.estimate_basis }}</p>
  </section>
  <BaseDialog :show="!!confirming && confirming === live?.run_id && !!live?.can_finish"
    title="提前结束本轮检测？" width="narrow" @close="confirming = undefined">
    <p>当前节点完成后，将跳过剩余节点的检测和评分。仅用本轮已完成且通过筛选的节点替换当前订阅，节点数可能大幅减少。</p>
    <p class="hint mt-2">若没有合格节点或校验失败，将保留当前订阅。下轮仍按计划完整检测。</p>
    <template #footer>
      <button class="btn btn-secondary" :disabled="busy" @click="confirming = undefined">继续检测</button>
      <button class="btn btn-primary" :disabled="busy" @click="stopRun('finish', confirming)">确认提前结束</button>
    </template>
  </BaseDialog>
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
    <div class="note">{{ config.desktop.enabled ? '地址仅供本机使用。' : '' }}v2rayN 仅导出兼容节点，跳过前置链路，不含分组和规则。</div>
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
