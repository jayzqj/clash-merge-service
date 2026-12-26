<script setup lang="ts">
import { computed } from 'vue'
import type { ExitObservation, NodeDetailResponse } from '@/api'
import { copyText } from '@/state'
import {
  attrStatusBadge,
  broadcastBadge,
  cachedScoreLabel,
  countryDisplay,
  exitStatusBadge,
  formatTime,
  networkSourceLabel,
  observationStatusBadge,
  rejectStageLabel,
  residentialBadge,
  roleBadge,
  scoreInfo,
  sourceGroupLabel
} from '@/nodesMeta'
import Icon from '@/components/icons/Icon.vue'
import NodeProtocol from './NodeProtocol.vue'
import NodeDelay from './NodeDelay.vue'

const props = defineProps<{
  detail: NodeDetailResponse | null
  loading: boolean
  error: string
  countries?: Record<string, string>
  mobile?: boolean
}>()

const emit = defineEmits<{
  close: []
  selectPeer: [configId: string]
  retry: []
}>()

const networkSource = computed(() => networkSourceLabel(props.detail?.attributes.network_source))
const score = computed(() => scoreInfo(props.detail?.purity.source))
const ippureExit = computed(() => {
  const exit = props.detail?.exit
  return exit?.observations.find(item =>
    item.source_group === 'ippure' && item.observed_ip && item.observed_ip !== exit.exit_ip
  )?.observed_ip
})

const isDisabledAttr = computed(() => {
  const mode = props.detail?.mode
  const status = props.detail?.attributes.status
  return mode === 'exit_only' || status === 'disabled'
})

const roleInfo = computed(() => {
  const node = props.detail?.node
  return node ? roleBadge(node.decision_role, node.standby_rank) : null
})

const exitInfo = computed(() => exitStatusBadge(props.detail?.exit.exit_status))
const attrInfo = computed(() => attrStatusBadge(props.detail?.attributes.status, props.detail?.mode))
const resInfo = computed(() => residentialBadge(props.detail?.attributes.is_residential, isDisabledAttr.value))
const bcastInfo = computed(() => broadcastBadge(props.detail?.attributes.is_broadcast, isDisabledAttr.value))

interface GroupedObservation {
  key: string
  site: string
  group: string
  r1?: ExitObservation
  r2?: ExitObservation
  aux: ExitObservation[]
}

const observationRows = computed<GroupedObservation[]>(() => {
  const list = props.detail?.exit.observations ?? []
  const bySite = new Map<string, GroupedObservation>()
  for (const item of list) {
    const key = `${item.source_group}|${item.site_url}`
    let row = bySite.get(key)
    if (!row) {
      row = { key, site: item.site_url, group: item.source_group, aux: [] }
      bySite.set(key, row)
    }
    if (item.round_no === 1) row.r1 = item
    else if (item.round_no === 2) row.r2 = item
    else row.aux.push(item)
  }
  return [...bySite.values()]
})

function shortSite(url: string) {
  return url.replace(/^https?:\/\//, '')
}
</script>

<template>
  <aside
    class="evidence-drawer panel"
    :class="{ 'is-mobile': mobile }"
    aria-label="节点证据详情"
  >
    <div class="drawer-topbar">
      <button v-if="mobile" type="button" class="btn btn-secondary" @click="emit('close')">
        <Icon name="arrowLeft" size="sm" />返回列表
      </button>
      <div v-else class="flex items-center gap-2 min-w-0">
        <span class="text-xs font-semibold text-[var(--muted)]">节点证据详情</span>
        <span v-if="detail" class="text-xs mono text-[var(--muted)] truncate" :title="detail.node.config_id">
          {{ detail.node.config_id.slice(0, 12) }}
        </span>
      </div>
      <button
        v-if="!mobile"
        type="button"
        class="icon-btn"
        aria-label="关闭详情面板"
        title="关闭（Esc）"
        @click="emit('close')"
      >
        <Icon name="x" size="sm" />
      </button>
    </div>

    <div v-if="loading" class="p-8 text-center text-sm text-[var(--muted)]" role="status">
      正在加载节点证据…
    </div>
    <div v-else-if="error" class="p-5">
      <div class="alert" role="alert">
        {{ error }}
        <button type="button" class="text-link ml-2" @click="emit('retry')">重试</button>
      </div>
    </div>
    <div v-else-if="detail" class="drawer-body space-y-5">
      <!-- 1. 去留结论头 -->
      <section class="evidence-section" aria-label="去留结论">
        <div class="flex flex-wrap items-start justify-between gap-2">
          <div class="min-w-0">
            <h2 class="text-base font-bold break-words leading-snug">{{ detail.node.display_name }}</h2>
            <div class="flex flex-wrap items-center gap-2 mt-1.5 text-xs text-[var(--muted)]">
              <span class="chip mono">{{ detail.node.protocol }}</span>
              <NodeDelay :run-id="detail.run_id" :node="detail.node" :probe="detail.probe" />
              <span v-if="detail.node.transport" class="chip mono">{{ detail.node.transport }}</span>
              <span class="mono tabular break-all">{{ detail.node.server_masked }}</span>
            </div>
          </div>
          <span v-if="roleInfo" class="badge shrink-0" :class="roleInfo.tone">
            <i class="dot"></i>{{ roleInfo.label }}
          </span>
        </div>

        <p v-if="detail.evidence_started_at" class="hint text-xs mt-2">
          出口、属性和延迟来自 {{ formatTime(detail.evidence_started_at) }} 开始的检测。
        </p>
        <div class="conclusion-box mt-3">
          <div v-if="detail.node.decision_role === 'rejected'" class="space-y-1">
            <div class="text-xs text-[var(--muted)]">
              淘汰阶段：<strong class="text-[var(--ink)]">{{ rejectStageLabel(detail.node.reject_stage) }}</strong>
            </div>
            <p class="text-sm text-[var(--danger-ink)]">
              {{ detail.node.reject_reason || '未通过当前阶段筛选条件' }}
            </p>
          </div>
          <div v-else class="space-y-1">
            <div class="text-xs text-[var(--muted)]">
              {{ detail.node.decision_role === 'winner' ? '胜出依据' : '候补说明' }}
            </div>
            <p class="text-sm text-[var(--ink)]">
              {{ detail.node.tie_break_basis || (detail.node.decision_role === 'winner' ? '同出口同协议组内最优候选' : '同出口同协议组内候补节点') }}
            </p>
          </div>
          <div v-if="detail.node.assigned_groups?.length" class="flex flex-wrap items-center gap-1.5 mt-2.5 pt-2.5 border-t border-[var(--line-soft)]">
            <span class="text-xs text-[var(--muted)]">进入策略组：</span>
            <span v-for="group in detail.node.assigned_groups" :key="group" class="badge good">{{ group }}</span>
          </div>
        </div>
      </section>

      <NodeProtocol
        :key="detail.run_id + detail.node.config_id"
        :run-id="detail.run_id"
        :config-id="detail.node.config_id"
      />

      <section v-if="detail.probe?.targets?.length" class="evidence-section" aria-label="批次连通性检测">
        <div class="section-head">
          <h3>批次连通性检测</h3>
          <span class="text-xs text-[var(--muted)]">同一轮、同一目标至少成功 {{ detail.probe.targets[0].required }} 次</span>
        </div>
        <div v-for="(target, index) in detail.probe.targets" :key="index" class="mt-2 text-xs">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="break-all">{{ target.retest ? '自动复测' : index ? '备用' : '主测' }} · {{ target.host }}</span>
            <span class="badge tabular" :class="target.successes >= target.required ? 'good' : 'danger'">
              {{ target.successes }}/{{ target.attempts }} 次成功
            </span>
          </div>
          <p v-for="(count, reason) in target.failures" :key="reason" class="mt-1 text-[var(--muted)]">
            {{ reason }} × {{ count }}
          </p>
        </div>
      </section>

      <!-- 2. 实测出口与多站两轮观测 -->
      <section class="evidence-section" aria-label="实测出口与多站观测">
        <div class="section-head">
          <h3>实测出口与多站观测</h3>
          <span class="badge" :class="exitInfo.tone">{{ exitInfo.label }}</span>
        </div>
        <div class="exit-hero mt-2.5">
          <div class="min-w-0">
            <div class="exit-ip mono tabular">{{ detail.exit.exit_ip || '未取得实测出口 IP' }}</div>
            <div class="flex flex-wrap items-center gap-2 mt-1 text-xs text-[var(--muted)]">
              <span v-if="detail.exit.ip_family" class="chip mono">{{ detail.exit.ip_family.toUpperCase() }}</span>
              <span>国家/地区：{{ countryDisplay(detail.attributes.country_code || detail.node.country_code, countries) }}</span>
            </div>
          </div>
          <button
            v-if="detail.exit.exit_ip"
            type="button"
            class="btn btn-secondary shrink-0"
            :aria-label="'复制实测出口 ' + detail.exit.exit_ip"
            @click="copyText(detail.exit.exit_ip)"
          >
            <Icon name="copy" size="sm" />复制
          </button>
        </div>

        <details class="obs-details mt-3" :open="observationRows.length > 0 && observationRows.length <= 6">
          <summary class="text-xs font-medium">
            站点 × 轮次观测明细（{{ detail.exit.observations.length }} 条记录）
          </summary>
          <div v-if="observationRows.length" class="obs-table-wrap mt-2">
            <table class="obs-table tabular">
              <thead>
                <tr>
                  <th>站点</th>
                  <th>第 1 轮</th>
                  <th>第 2 轮 / 辅助</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in observationRows" :key="row.key">
                  <td>
                    <div class="font-medium text-xs break-all">{{ shortSite(row.site) }}</div>
                    <small>{{ sourceGroupLabel(row.group) }}</small>
                  </td>
                  <td>
                    <template v-if="row.r1">
                      <div class="mono text-xs break-all">{{ row.r1.observed_ip || '—' }}</div>
                      <span class="badge mt-1" :class="observationStatusBadge(row.r1.status).tone">
                        {{ observationStatusBadge(row.r1.status).label }}
                      </span>
                      <small v-if="row.r1.error_detail">{{ row.r1.error_detail }}</small>
                    </template>
                    <span v-else class="text-xs text-[var(--muted)]">—</span>
                  </td>
                  <td>
                    <template v-if="row.r2">
                      <div class="mono text-xs break-all">{{ row.r2.observed_ip || '—' }}</div>
                      <span class="badge mt-1" :class="observationStatusBadge(row.r2.status).tone">
                        {{ observationStatusBadge(row.r2.status).label }}
                      </span>
                      <small v-if="row.r2.error_detail">{{ row.r2.error_detail }}</small>
                    </template>
                    <template v-else-if="row.aux.length">
                      <div v-for="(item, idx) in row.aux" :key="idx" class="mb-1 last:mb-0">
                        <div class="mono text-xs break-all">{{ item.observed_ip || '—' }}</div>
                        <span class="badge mt-0.5" :class="observationStatusBadge(item.status).tone">
                          {{ observationStatusBadge(item.status).label }}
                        </span>
                        <small v-if="item.error_detail">{{ item.error_detail }}</small>
                      </div>
                    </template>
                    <span v-else class="text-xs text-[var(--muted)]">—</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p v-else class="hint mt-2">本轮未记录多站出口观测明细。</p>
        </details>
      </section>

      <section class="evidence-section" aria-label="风险评分和出口 IP 属性">
        <div class="dual-tracks">
          <article class="track-card" data-testid="track-a-purity">
            <header class="track-card-head">
              <h3>{{ detail.purity.fraud_score == null ? 'IPPure 评分' : score.label }}</h3>
            </header>
            <div class="track-score-row">
              <span class="track-score mono tabular">
                {{ detail.purity.fraud_score != null ? detail.purity.fraud_score : '—' }}
              </span>
              <span class="text-xs text-[var(--muted)]">
                {{ detail.purity.fraud_score != null ? '分数越低，风险越低' : (detail.mode === 'exit_only' ? '未启用评分' : '无评分') }}
              </span>
            </div>
            <p v-if="detail.attributes.status === 'ip_mismatch'" class="hint text-xs break-all">
              IPPure 返回的 IP{{ ippureExit ? ' ' + ippureExit : '' }} 与实测出口 {{ detail.exit.exit_ip }} 不一致。
            </p>
            <dl class="kv-list">
              <div v-if="detail.purity.fraud_score != null">
                <dt>{{ detail.purity.source === 'ipquery_fallback' ? '备用原因' : '评分来源' }}</dt>
                <dd>{{ score.note }}</dd>
              </div>
              <div v-if="detail.purity.cached_score">
                <dt>同出口参考</dt>
                <dd>
                  {{ cachedScoreLabel(detail.purity.cached_score) }}
                  <small class="block tabular">{{ formatTime(detail.purity.cached_score.checked_at) }} 采集</small>
                </dd>
              </div>
              <div>
                <dt>纯净优选组</dt>
                <dd>
                  <span class="badge" :class="detail.purity.in_low_purity_group ? 'good' : 'neutral'">
                    {{ detail.purity.in_low_purity_group ? '已入 🎯 纯净优选' : '未入选' }}
                  </span>
                </dd>
              </div>
              <div v-if="detail.purity.threshold != null">
                <dt>入选阈值</dt>
                <dd class="mono tabular">≤ {{ detail.purity.threshold }}</dd>
              </div>
            </dl>
          </article>

          <article class="track-card" data-testid="track-b-attributes">
            <header class="track-card-head">
              <h3>出口 IP 属性</h3>
              <span class="badge ml-auto" :class="attrInfo.tone">{{ attrInfo.label }}</span>
            </header>
            <dl class="kv-list mt-2">
              <div>
                <dt>住宅属性</dt>
                <dd>
                  <span class="badge" :class="resInfo.tone" data-testid="attr-residential">{{ resInfo.label }}</span>
                </dd>
              </div>
              <div>
                <dt>广播属性</dt>
                <dd>
                  <span class="badge" :class="bcastInfo.tone" data-testid="attr-broadcast">{{ bcastInfo.label }}</span>
                </dd>
              </div>
              <div>
                <dt>ASN<template v-if="networkSource">（{{ networkSource }}）</template></dt>
                <dd class="mono tabular">{{ detail.attributes.asn != null ? `AS${detail.attributes.asn}` : '未知' }}</dd>
              </div>
              <div>
                <dt>运营商<template v-if="networkSource">（{{ networkSource }}）</template></dt>
                <dd class="break-words">{{ detail.attributes.as_organization || '未知' }}</dd>
              </div>
              <div>
                <dt>国家/地区</dt>
                <dd>{{ countryDisplay(detail.attributes.country_code, countries) }}</dd>
              </div>
              <div>
                <dt>采集时间</dt>
                <dd class="mono tabular text-xs">{{ formatTime(detail.attributes.checked_at) }}</dd>
              </div>
              <div>
                <dt>过期时间</dt>
                <dd class="mono tabular text-xs">{{ formatTime(detail.attributes.expires_at) }}</dd>
              </div>
            </dl>
            <p v-if="detail.attributes.error_reason" class="text-xs text-[var(--danger-ink)] mt-2 pt-2 border-t border-[var(--line-soft)]">
              异常说明：{{ detail.attributes.error_reason }}
            </p>
          </article>
        </div>
      </section>

      <!-- 4. 同出口同协议主选与候补对比表 -->
      <section class="evidence-section" aria-label="同出口同协议对比">
        <div class="section-head">
          <h3>同出口同协议主选与候补</h3>
          <span class="text-xs tabular text-[var(--muted)]">{{ detail.group_peers.length }} 个候选</span>
        </div>
        <div v-if="detail.group_peers.length" class="obs-table-wrap mt-2.5">
          <table class="obs-table tabular">
            <thead>
              <tr>
                <th>排名 / 角色</th>
                <th>节点</th>
                <th>成功率</th>
                <th>延迟</th>
                <th>风险评分</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="peer in detail.group_peers"
                :key="peer.config_id"
                class="peer-row"
                :class="{
                  'is-current': peer.config_id === detail.node.config_id,
                  'is-winner': peer.decision_role === 'winner'
                }"
              >
                <td>
                  <span class="badge" :class="roleBadge(peer.decision_role, peer.standby_rank).tone">
                    {{ peer.decision_role === 'winner' ? '主选' : peer.decision_role === 'standby' ? `候补 #${peer.standby_rank ?? ''}` : '淘汰' }}
                  </span>
                </td>
                <td>
                  <button
                    v-if="peer.config_id !== detail.node.config_id"
                    type="button"
                    class="text-link text-left break-all"
                    @click="emit('selectPeer', peer.config_id)"
                  >
                    {{ peer.display_name }}
                  </button>
                  <strong v-else class="text-xs break-all">{{ peer.display_name }}（当前）</strong>
                  <small v-if="peer.tie_break_basis">{{ peer.tie_break_basis }}</small>
                </td>
                <td class="mono text-xs">
                  {{ peer.attempts ? `${peer.successes ?? 0}/${peer.attempts}` : '—' }}
                </td>
                <td class="mono text-xs">
                  {{ peer.delay_ms != null ? `${peer.delay_ms} ms` : peer.exit_elapsed_ms != null ? `${Math.round(peer.exit_elapsed_ms)} ms` : '—' }}
                </td>
                <td class="mono text-xs">
                  {{ peer.purity_score != null ? peer.purity_score : '—' }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="hint mt-2">该节点无同出口同协议竞品候选。</p>
      </section>

      <!-- 5. 来源关系与链式依赖 -->
      <section class="evidence-section" aria-label="来源关系与链式依赖">
        <div class="section-head">
          <h3>来源关系与链式依赖</h3>
          <span class="text-xs tabular text-[var(--muted)]">{{ detail.sources.length }} 条来源</span>
        </div>

        <ul v-if="detail.sources.length" class="source-ref-list mt-2.5">
          <li v-for="(src, idx) in detail.sources" :key="`${src.source_id}-${idx}`" class="source-ref-item">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <strong class="text-xs break-all">{{ src.alias_name }}</strong>
              <span class="badge" :class="src.source_origin === 'upstream_mcii' ? 'blue' : 'good'">
                {{ src.source_origin === 'upstream_mcii' ? 'MCII 上游上报' : '本地实测' }}
              </span>
            </div>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1 mt-1 text-xs text-[var(--muted)]">
              <span>来源 ID：<code class="mono">{{ src.source_id }}</code></span>
              <span>类型：{{ src.source_type }}</span>
              <span v-if="src.upstream_exit_ip" class="mono">
                上游参考出口：{{ src.upstream_exit_ip }}（非本地实测）
              </span>
            </div>
          </li>
        </ul>
        <p v-else class="hint mt-2">未记录关联订阅源信息。</p>

        <div v-if="detail.probe" class="chain-box mt-3">
          <div class="text-xs font-semibold text-[var(--ink-soft)] mb-1.5">链路实测与前置依赖</div>
          <dl class="kv-list">
            <div>
              <dt>连通结果</dt>
              <dd>
                <span class="badge" :class="detail.probe.connected ? 'good' : 'danger'">
                  {{ detail.probe.connected ? '已连通' : '未连通' }}
                </span>
                <span v-if="detail.probe.connectivity_skipped" class="badge neutral ml-1">豁免测速</span>
              </dd>
            </div>
            <div>
              <dt>采样与延迟</dt>
              <dd class="mono tabular text-xs">
                {{ detail.probe.attempts ? `${detail.probe.successes ?? 0}/${detail.probe.attempts}` : '—' }}
                <template v-if="detail.probe.delay_ms != null"> · {{ detail.probe.delay_ms }} ms</template>
              </dd>
            </div>
            <div>
              <dt>前置链路</dt>
              <dd class="text-xs">
                <template v-if="detail.probe.front_display_name">
                  {{ detail.probe.front_display_name }}
                </template>
                <template v-else-if="detail.probe.front_chain?.length">
                  <span class="mono">{{ detail.probe.front_chain.map(id => id.slice(0, 10)).join(' -> ') }}</span>
                </template>
                <template v-else>直连（无前置节点）</template>
              </dd>
            </div>
            <div v-if="detail.probe.core_version">
              <dt>检测内核</dt>
              <dd class="mono text-xs">{{ detail.probe.core_version }}</dd>
            </div>
          </dl>
          <p v-if="detail.probe.error_reason" class="text-xs text-[var(--danger-ink)] mt-2">
            链路异常：{{ detail.probe.error_reason }}
          </p>
        </div>
      </section>
    </div>
  </aside>
</template>

<style scoped>
.evidence-drawer {
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow: hidden;
}
.evidence-drawer:not(.is-mobile) {
  position: sticky;
  top: 76px;
  max-height: calc(100dvh - 96px);
}
.drawer-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--line);
  background: var(--surface-subtle);
}
.drawer-body {
  overflow-y: auto;
  padding: 16px;
  overscroll-behavior: contain;
}
.evidence-section + .evidence-section {
  padding-top: 16px;
  border-top: 1px solid var(--line-soft);
}
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.conclusion-box {
  padding: 11px 13px;
  border-radius: 9px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.exit-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 14px;
  border-radius: 9px;
  background: var(--code-bg);
  border: 1px solid var(--line);
}
.exit-ip {
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--ink);
  word-break: break-all;
}
.dual-tracks {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 1279px) {
  .dual-tracks {
    grid-template-columns: 1fr;
  }
}
@media (min-width: 640px) and (max-width: 1023px) {
  .dual-tracks {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.track-card {
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--line);
  background: var(--surface-subtle);
}
.track-card-head {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--line-soft);
}
.track-score-row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin: 10px 0 8px;
}
.track-score {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.1;
  color: var(--ink);
}
.kv-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12.5px;
}
.kv-list > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
}
.kv-list dt {
  color: var(--muted);
  flex: none;
}
.kv-list dd {
  text-align: right;
  color: var(--ink);
  min-width: 0;
}
.obs-table-wrap {
  overflow-x: auto;
  border: 1px solid var(--line);
  border-radius: 8px;
}
.obs-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.obs-table th,
.obs-table td {
  padding: 7px 9px;
  text-align: left;
  vertical-align: top;
}
.obs-table thead {
  background: var(--surface-subtle);
  color: var(--muted);
}
.obs-table tbody tr {
  border-top: 1px solid var(--line-soft);
}
.peer-row.is-current {
  background: var(--green-soft);
}
.peer-row.is-winner:not(.is-current) {
  background: var(--surface-subtle);
}
.source-ref-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.source-ref-item {
  padding: 9px 11px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--surface-subtle);
}
.chain-box {
  padding: 11px 12px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--surface-subtle);
}
</style>
