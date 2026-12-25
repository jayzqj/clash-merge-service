<script setup lang="ts">
import { computed } from 'vue'
import type { Report } from '@/api'
import Icon from './icons/Icon.vue'

const props = defineProps<{ report: Report; countries: Record<string, string> }>()
const selected = computed(() => props.report.included_countries?.map(code => props.countries[code] ?? code).join('、'))
const stages = computed(() => {
  const run = props.report
  const counts = [
    ['总加载节点', run.total_in],
    [run.country_review_kept == null ? '国家或地区筛选后' : '地区名称初筛后', run.country_kept],
    ['排除内网地址后', run.internal_server_excluded ? run.internal_server_kept : undefined],
    ['去重后', run.dedup_kept],
    ['排除关键词后', run.prefilter_kept],
    ['加入自定义前置后', run.custom_front_added ? run.protocol_input : undefined],
    ['排除协议后', run.protocol_kept],
    ['历史动态出口预排除后', run.exit_history_kept],
    ['连通性筛选后', run.connectivity_enabled === false ? undefined : run.connectivity_passed],
    [run.exit_verification === 'relaxed' ? '宽松出口验证后' : run.exit_verification === 'optional' ? '出口检查后（不强制）' : '出口验证后', run.fixed_exit_kept],
    ['地区复核后', run.country_review_kept],
    ['风险评分筛选后', run.purity_filter_kept],
    ['出口属性过滤后', run.attribute_filter_kept],
    ['改名后再次排除关键词', run.renamed_keyword_excluded ? run.renamed_keyword_kept : undefined],
    ['同出口同协议去重后', run.exit_dedup_enabled === false ? undefined : run.exit_dedup_kept],
    ['移除失效链路后', run.chain_dependency_excluded ? run.chain_dependency_kept : undefined],
    [run.ok ? '最终发布' : '规则转换后', run.proxies_out]
  ] as const
  const rows = []
  let previous: number | undefined
  for (const [label, count] of counts) {
    if (count == null) continue
    const delta = previous == null ? 0 : count - previous
    rows.push({ label, count, change: delta > 0 ? `新增 ${delta}` : delta < 0 ? `移除 ${-delta}` : '—' })
    previous = count
  }
  return rows
})
</script>

<template>
  <section class="panel block-panel node-counts">
    <h2><Icon name="layers" />各步节点数量</h2>
    <p class="hint mt-2">
      {{ selected ? `本轮只保留 ${selected}` : '本轮不限国家或地区' }}<template v-if="report.country_unknown">，初筛时有 {{ report.country_unknown }} 个未识别地区的节点</template>。
      <template v-if="report.custom_front_country_excluded">自定义前置未通过地区筛选。</template>
      <template v-if="report.connectivity_enabled === false">本轮仅用出口验证可用性，未单独测速。</template>
      <template v-else-if="report.connectivity_skipped_count">连通性筛选结果包含 {{ report.connectivity_skipped_count }} 个豁免节点。</template>
    </p>
    <p v-if="report.country_review_kept != null" class="hint mt-1">
      地区复核：补识别 {{ report.country_recovered ?? 0 }} 个，纠正 {{ report.country_corrected ?? 0 }} 个。排除未选地区 {{ report.country_not_selected ?? 0 }} 个、仍无法识别 {{ report.country_unresolved ?? 0 }} 个。
    </p>
    <table class="w-full mt-3" aria-label="各步节点数量">
      <thead><tr><th>处理步骤</th><th>剩余节点</th><th>本步变化</th></tr></thead>
      <tbody>
        <tr v-for="stage in stages" :key="stage.label">
          <th scope="row">{{ stage.label }}</th>
          <td>
            <div class="flex items-center justify-end gap-3">
              <progress aria-hidden="true" :value="stage.count" :max="Math.max(1, report.total_in ?? 0, report.protocol_input ?? 0)"></progress>
              <strong>{{ stage.count }}</strong>
            </div>
          </td>
          <td class="hint">{{ stage.change }}</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
