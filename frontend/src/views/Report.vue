<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, formatDuration, type Status } from '@/api'
import ClearScoreCache from '@/components/ClearScoreCache.vue'
import Icon from '@/components/icons/Icon.vue'
import NodeCounts from '@/components/NodeCounts.vue'
import PurityErrors from '@/components/PurityErrors.vue'

const props = defineProps<{ status: Status; countries: Record<string, string> }>()
const last = computed(() => props.status.last_run)
const rejected = ref<Record<string, string[]>>()
const loading = ref(false)
const failed = ref(false)
watch(() => last.value?.started_at, () => { rejected.value = undefined; failed.value = false })
async function loadRejected() {
  if (loading.value || rejected.value) return
  loading.value = true
  failed.value = false
  try {
    const result = (await api<Status>('status')).last_run
    if (!result?.rejections || result.started_at !== last.value?.started_at) throw new Error()
    rejected.value = result.rejections
  } catch { failed.value = true }
  finally { loading.value = false }
}
const diagnosticMetrics = ['exit', 'purity', 'cf', 'ig'] as const
const stepLabels: Record<string, string> = {
  'country-filter': '读取地区设置', fetch: '拉取订阅', merge: '地区初筛、内网过滤与去重',
  'fetch-ini': '拉取规则', prefilter: '关键词预过滤', 'protocol-filter': '协议过滤',
  connectivity: '节点检测合计', 'score-history': '汇总评分与缓存结果',
  availability: '更新可用性记录', 'country-review': '地区复核', 'purity-filter': '纯净度过滤',
  'normalize-names': '规范化节点名称', 'renamed-filter': '改名后再次过滤关键词',
  'chain-filter': '移除失效链路', sort: '排序与添加评分',
  convert: '生成分组与规则', 'dialer-proxy': '固定已验证的前置链路',
  'low-purity-group': '生成优选分组', 'output-names': '补充 IP 与更新分组',
  guard: '发布前校验', write: '写入订阅文件',
  load: '读取已发布订阅'
}
const checkLabels = {
  direct: '独立检测（含静态 UDP）', chain: '前置到后置链路（含重试）',
  connectivity: '连通性采样', exit: '查询出口 IP 和地区', purity: '纯净度实测',
  cf: 'CF（IPPure）实测', ig: 'IG Systems 实测'
}
function stepDuration(seconds: number) {
  if (seconds < 0.001) return '不足 1 毫秒'
  if (seconds < 1) return `${Math.round(seconds * 1000)} 毫秒`
  if (seconds < 60) return `${seconds.toFixed(1)} 秒`
  return formatDuration(seconds)
}
const stepTimingRows = computed(() => Object.entries(last.value?.step_timings ?? {})
  .map(([name, seconds]) => [stepLabels[name] ?? name, stepDuration(seconds)]))
const checkTimingRows = computed(() => {
  const timings = last.value?.check_timings ?? {}
  return Object.entries(checkLabels).filter(([name]) => timings[name] != null)
    .map(([name, label]) => [label, stepDuration(timings[name])])
})
const routes: Record<string, string> = {
  proxy: '代理', direct: '直连', 'direct-fallback': '代理失败后直连', failed: '下载失败', local: '本地导入'
}
const groups = computed(() => {
  const result = last.value
  if (!result) return []
  const field = (key: string) => result[key] ?? '—'
  const hasCache = result.cache_fallback_nodes != null
  const exitOnly = result.connectivity_enabled === false
  const cacheDetail = (metric: string, enabled: unknown) => !hasCache || !enabled ? null :
    `当日命中 ${field(metric + '_cache_hit')} · 失败回退 ${field(metric + '_cache_fallback')}`
  const sections = [
    { title: '执行概况', icon: 'clock', rows: [
      ['开始时间', result.started_at], ['结束时间', result.finished_at],
      ['执行用时', formatDuration(result.duration_seconds)],
      ['订阅源拉取', result.sources_total == null ? null : `成功 ${field('sources_ok')} / ${result.sources_total}`],
      ['累计启动', `${props.status.runs_started} 轮`], ['跳过重叠任务', `${props.status.runs_skipped_overlap} 次`]
    ] },
    { title: '节点检测耗时明细', icon: 'clock', rows: checkTimingRows.value,
      note: '独立检测和后置链路用时已包含各项检测。同一项目并行时只计一次，不同项目可能同时进行，耗时不能相加。评分只统计实际发起的检测。' },
    { title: '各步耗时', icon: 'clock', rows: stepTimingRows.value, wide: true },
    { title: '节点处理', icon: 'layers', rows: [
      ['合并输入', result.included_countries ? null : result.total_in ?? result.proxies_in],
      ['去重移除', result.included_countries ? null : result.dedup_removed],
      ['预过滤排除', result.included_countries ? null : result.prefilter_excluded],
      ['协议排除', result.protocol_excluded == null ? null : `${result.protocol_excluded} 个 · ${result.excluded_protocols?.join('、') || '未排除协议'}`],
      ['上版节点', result.guard_previous_proxies], ['发布节点', result.ok ? result.proxies_out : null],
      ['普通节点', result.ordinary_nodes_out], ['后置中的静态节点', result.static_nodes_out],
      ['未通过而隐藏', result.availability_omitted], ['自动前置候选', result.kind === 'reapply' ? null : result.front_candidates_count],
      ['已固定链路', result.kind === 'reapply' ? null : result.tested_chains_count],
      ['后置节点', result.backend_total == null ? null : `${result.backend_total} 个 · TCP 已注入 ${field('backend_tcp_injected')} · UDP 未注入 ${field('backend_udp_no_dialer')}`]
    ] },
    { title: '出口验证站点', icon: 'pulse', wide: true, rows: [
      ['大陆站补测（含地区未知）', result.cn_exit_attempted == null ? null : `参与 ${result.cn_exit_attempted} 个节点 · 补测通过 ${result.cn_exit_recovered ?? '—'} 个`],
      ...Object.entries(result.exit_site_stats ?? {}).map(([url, counts]) => [
        url.replace('https://', ''), Object.entries(counts).map(([reason, count]) => `${reason} ${count}`).join(' · ')
      ])
    ], note: '各站按节点最后一次链路检测中的请求次数统计，包含两轮采样。补测通过仅表示通过出口验证，后续仍需地区复核和去重。' },
    { title: '出口 IP 与地区查询', icon: 'pulse', rows: [
      ['查询节点', result.exit_lookup_total],
      ['Cloudflare Trace 成功', result.exit_trace_success],
      ['ip.sb 补回', result.exit_ipsb_success],
      ['最终查询失败', result.exit_lookup_failed],
      ['未取得有效 IP', result.exit_missing_ip],
      ['取得 IP 但缺少地区', result.exit_missing_country]
    ], note: '仅在主接口未返回完整 IP 和地区时使用 ip.sb。统计包含评分时的出口查询，地区筛选结果另计。' },
    { title: '检测与评分', icon: 'pulse', rows: [
      ['连通性规则', exitOnly ? '仅验证出口可用性，未单独测速' : result.connectivity_rounds ? `每条链路检测 ${result.connectivity_rounds} 次，至少通过 ${Math.floor(Number(result.connectivity_rounds) / 2) + 1} 次` : null],
      ['检测方式', exitOnly ? '两轮出口验证，至少 2 站连续返回有效公网 IP' : result.purity_delay_screen == null ? null : result.purity_delay_screen ? `每进程每批最多 ${field('connectivity_batch_size')} 个 · ${field('purity_workers')} 个并行进程` : '逐个检测'],
      ['IPv6 出口节点', result.ipv6_named],
      ['实际批次', !exitOnly && result.purity_delay_screen ? `共 ${field('connectivity_batches')} 批（含链路重试） · 最大一批 ${field('connectivity_batch_max')} 个` : null],
      ['批量请求异常', !exitOnly && result.purity_delay_screen ? `${field('connectivity_batch_errors')} 次` : null],
      ['直连各次成功数', result.connectivity_direct_successes?.length ? `${result.connectivity_direct_successes.join(' / ')}（每次 ${result.connectivity_direct_sampled} 个，不含豁免和后置链路）` : null],
      ['连通性', exitOnly ? null : result.connectivity_passed == null ? result.kind !== 'reapply' && result.ok ? '此记录没有独立连通性结果' : null : `通过 ${result.connectivity_passed} / ${field('connectivity_total')} · 排除 ${field('connectivity_excluded')}`],
      ['出口预验证排除', result.exit_precheck_rejected],
      ['后置链路尝试', result.backend_attempts == null ? null : `${result.backend_attempts} 次 · 使用 ${field('backend_fronts_tried')} 个前置`],
      ['跳过连通性', result.connectivity_skipped_count],
      ['纯净度检测', result.purity_measured == null ? null : result.purity_enabled === false ? '已关闭' : `已测 ${result.purity_measured} · 连通但未评分 ${result.purity_unscored_connected ?? field('purity_unmeasured')}`],
      ['沿用历史分数', hasCache ? null : result.purity_reused], ['出口 IP 不符', result.purity_mismatched_exit_ip],
      ['纯净度过滤', result.purity_filter_enabled == null ? null : result.purity_filter_enabled ? `≤ ${field('purity_threshold')}% · 保留 ${field('purity_filter_kept')} · 排除 ${field('purity_filter_excluded')}` : '已关闭'],
      ['IPPure 风险', result.cloudflare_enabled == null ? null : result.cloudflare_enabled ? `实测 ${field('cloudflare_measured')} · 无分数 ${field('cloudflare_unmeasured')}${hasCache ? '' : ' · 沿用 ' + field('cf_reused')} · IP 不符 ${field('cloudflare_ip_mismatched')}` : '已关闭'],
      ['IG Systems 风险', result.cloudflare_ig_enabled == null ? null : result.cloudflare_ig_enabled ? `实测 ${field('ig_measured')} · 无分数 ${field('ig_unmeasured')} · IP 不符 ${field('ig_ip_mismatched')}${result.ig_paused ? ' · 站点限流，已暂停' : ''}` : '已关闭']
    ] },
    { title: '出口 IP 评分缓存', icon: 'clock', cache: true, rows: [
      ['缓存状态', result.score_cache_failed ? '数据库不可用，已转为实时检测' : null],
      ['当日命中节点', hasCache ? `${field('cache_hit_nodes')} 个（北京时间）` : null],
      ['失败回退节点', hasCache ? `${field('cache_fallback_nodes')} 个（按节点去重）` : null],
      ['纯净度', cacheDetail('purity', result.purity_enabled)],
      ['CF 风险', cacheDetail('cf', result.cloudflare_enabled)],
      ['IG 风险', cacheDetail('ig', result.cloudflare_ig_enabled)],
      ['统计范围', hasCache ? '仅统计已连通或获豁免的节点。失败回退包含检测暂停后沿用旧分数的节点。' : null]
    ] },
    { title: '分组与规则', icon: 'sliders', rows: [
      ['分组数', result.groups], ['规则数', result.rules], ['规则集', result.rule_providers],
      ['优选分组', result.low_purity_group ? `${result.low_purity_group} · ${field('low_purity_members')} 个节点` : null],
      ['LinuxDo 分组', result.linuxdo_group ? `${result.linuxdo_group} · ≤ ${field('linuxdo_threshold')}% · ${field('linuxdo_members')} 个节点${result.linuxdo_members ? '' : '（REJECT，请手动切换）'}` : null]
    ] }
  ]
  return sections.map(group => ({ ...group, rows: group.rows.filter(row => row[1] != null) })).filter(group => group.rows.length)
})
</script>
<template>
  <div class="page-title"><h1>执行报告</h1><a class="btn btn-secondary" href="#overview">返回概览</a></div>
  <div v-if="status.running" class="info mb-4">当前任务执行中，报告将在任务结束后更新。</div>
  <div v-if="!last" class="panel empty">{{ status.last_error || '暂无执行记录' }}</div>
  <template v-else>
    <section class="panel block-panel">
      <div class="split">
        <h2>上次{{ last.kind === 'reapply' ? '重新应用规则' : last.early_finish ? '检测提前结束' : '完整检测' }}<span class="badge" :class="last.ok ? 'good' : 'danger'">{{ last.ok ? '成功' : '失败' }}</span></h2>
        <span v-if="last.early_finish">已完成 {{ last.completed_nodes }} / {{ last.total_nodes }} 个节点，跳过 {{ last.skipped_nodes }} 个</span>
        <span class="hint">北京时间 · {{ last.finished_at || last.started_at }}</span>
      </div>
      <p v-if="!last.ok" class="alert mt-4">{{ last.failed_step }} {{ last.error || status.last_error || '未返回失败原因' }}</p>
      <p v-if="last.kind === 'reapply'" class="hint mt-3">仅重新生成分组与规则，本轮未拉取来源或重新检测节点。</p>
      <template v-else-if="last.sources_failed?.length">
        <h3 class="mt-4 error-text">拉取失败的订阅源 · {{ last.sources_failed_count ?? last.sources_failed.length }} 个（最多展示 10 条）</h3>
        <div v-for="(item, index) in last.sources_failed" :key="index" class="report-row"><strong>{{ item.source }}</strong>{{ item.error }}</div>
      </template>
      <p v-else-if="last.sources_total != null" class="hint mt-3">本轮没有拉取失败的订阅源。</p>
    </section>
    <NodeCounts v-if="last.included_countries && last.total_in != null" :report="last" :countries="countries" />
    <section v-if="last.rejection_counts" class="panel block-panel">
      <h2>筛选排除明细 · {{ Object.values(last.rejection_counts).reduce((total, count) => total + count, 0) }} 个</h2>
      <p class="hint mt-2">每个节点只计入首次排除原因。至少两个相同站点两轮均须返回公网 IPv4 或均返回公网 IPv6，出口变化按本轮策略判断。同出口同协议优先保留检测表现更好的节点。</p>
      <details v-for="(count, reason) in last.rejection_counts" :key="`${last.started_at}-${reason}`" class="mt-3" @toggle="count && loadRejected()">
        <summary>{{ reason }} · {{ count }} 个</summary>
        <p v-if="!count" class="hint">无排除节点</p>
        <button v-else-if="failed" class="btn btn-secondary" @click="loadRejected">加载失败，重试</button>
        <p v-else-if="!rejected" class="hint">正在加载…</p>
        <div v-else class="max-h-80 overflow-auto break-all"><p v-for="(name, index) in rejected[reason]" :key="index" class="mt-2">{{ index + 1 }}. {{ name }}</p></div>
      </details>
    </section>
    <template v-for="metric in diagnosticMetrics" :key="`${last.started_at}-${metric}`">
      <PurityErrors v-if="last[`${metric}_error_groups`]" :metric="metric" :started-at="last.started_at"
        :groups="last[`${metric}_error_groups`] ?? []" :total="last[`${metric}_error_nodes`] ?? 0" />
    </template>
    <div class="report-grid">
      <section v-for="group in groups" :key="group.title" class="panel block-panel" :class="{ 'col-span-full': group.wide }">
        <div class="split">
          <h2><Icon :name="group.icon" />{{ group.title }}</h2>
          <ClearScoreCache v-if="group.cache" :running="status.running" />
        </div>
        <dl class="mt-3" :class="{ 'md:columns-2 md:gap-x-12': group.wide }">
          <div v-for="row in group.rows" :key="String(row[0])" class="report-row break-inside-avoid">
            <dt>{{ row[0] }}</dt><dd>{{ row[1] }}</dd>
          </div>
        </dl>
        <p v-if="group.note" class="hint mt-2">{{ group.note }}</p>
      </section>
    </div>
    <section v-if="last.source_routes?.length" class="panel block-panel">
      <h2><Icon name="download" />订阅下载链路</h2>
      <div class="flex flex-wrap gap-2 mt-4">
        <span v-for="source in last.source_routes" :key="source.id" class="chip">{{ source.id }} · {{ routes[source.route] || source.route }}</span>
      </div>
    </section>
  </template>
</template>
