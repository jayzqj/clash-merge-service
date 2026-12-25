<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, type Config, type PolicyPreviewRequest, type PolicyPreviewResponse } from '@/api'
import { busy, errorText, report, runTask, status } from '@/state'
import { dirty, draft } from '@/settings'
import { modeLabel } from '@/nodesMeta'
import OptionRow from '@/components/OptionRow.vue'
import Icon from '@/components/icons/Icon.vue'

const props = defineProps<{ config: Config }>()
const loading = ref(false)
const failure = ref('')
const pattern = ref('')
const stamp = ref('')
const regex = computed(() => /[()[\]\\]/.test(pattern.value))
const keywords = computed(() => regex.value ? [] : pattern.value.split('|').filter(Boolean))
let requestId = 0

async function load(force = false) {
  const request = ++requestId
  loading.value = true
  failure.value = ''
  try {
    const result = await api<{ ok: boolean; error?: string; exclude_remarks?: string }>(
      'ini?summary=true' + (force ? '&refresh=1' : ''))
    if (request !== requestId) return
    if (!result.ok) throw Error(result.error || '获取规则失败')
    pattern.value = result.exclude_remarks ?? ''
    stamp.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
  } catch (error) {
    if (request === requestId) failure.value = errorText(error)
  } finally {
    if (request === requestId) loading.value = false
  }
}

const previewLoading = ref(false)
const previewError = ref('')
const preview = ref<PolicyPreviewResponse | null>(null)
const previewStale = ref(false)
let previewReqId = 0

const publishedDelta = computed(() => {
  if (!preview.value?.has_baseline) return 0
  return preview.value.projected_published_count - preview.value.current_published_count
})

async function runPreview() {
  const reqId = ++previewReqId
  previewLoading.value = true
  previewError.value = ''
  previewStale.value = false
  try {
    const payload: PolicyPreviewRequest = {
      purity_enabled: draft.purity_enabled,
      purity_attr_mode: draft.purity_attr_mode,
      purity_filter_enabled: draft.purity_filter_enabled,
      purity_threshold: draft.purity_threshold,
      attribute_filter_enabled: draft.attribute_filter_enabled,
      attribute_require_residential: draft.attribute_require_residential,
      attribute_forbid_broadcast: draft.attribute_forbid_broadcast,
      attribute_group_enabled: draft.attribute_group_enabled
    }
    const res = await api<PolicyPreviewResponse>('policy/preview', 'POST', payload)
    if (reqId !== previewReqId) return
    preview.value = res
  } catch (error) {
    if (reqId !== previewReqId) return
    previewError.value = errorText(error)
    preview.value = null
  } finally {
    if (reqId === previewReqId) previewLoading.value = false
  }
}

watch(
  [
    () => draft.purity_enabled,
    () => draft.purity_attr_mode,
    () => draft.purity_filter_enabled,
    () => draft.purity_threshold,
    () => draft.attribute_filter_enabled,
    () => draft.attribute_require_residential,
    () => draft.attribute_forbid_broadcast,
    () => draft.attribute_group_enabled,
    () => report.value?.finished_at
  ],
  () => {
    const hadPreview = preview.value != null || previewLoading.value
    previewReqId++
    previewLoading.value = false
    preview.value = null
    previewError.value = ''
    if (hadPreview) previewStale.value = true
  }
)

watch([() => props.config.ini_url, () => report.value?.finished_at], () => void load(), { immediate: true })
</script>
<template>
  <section class="panel block-panel">
    <div class="split">
      <h2><Icon name="sliders" />规则与分组</h2>
      <button type="button" class="btn btn-secondary" :disabled="busy || status?.running || dirty('rules')" @click="runTask('reapply')">重新应用规则</button>
    </div>
    <p class="hint mt-2">重新应用规则会更新现有订阅的分组和规则，并按已保存的检测开关和缓存刷新节点评分前缀，无需重新检测。</p>
    <div class="fields">
      <label class="field wide">自定义规则 INI 地址
        <input v-model="draft.ini_url" name="ini_url" required type="url" pattern="https://.+" maxlength="2048" spellcheck="false" />
      </label>
      <label class="field">转换服务地址
        <input v-model="draft.subconverter_base" type="url" name="subconverter_base" maxlength="2048" spellcheck="false" />
        <small>当前服务使用本地规则转换。</small>
      </label>
      <label class="field wide">输出文件路径（只读）
        <input :value="config.output_path" readonly /><small>如需更改，请编辑 config.json。</small>
      </label>
    </div>
    <OptionRow v-model="draft.attribute_group_enabled" name="attribute_group_enabled" label="启用独立出口属性优选组（🏠 住宅非广播优选）">
      在「检测策略」选择「{{ modeLabel('dual_track') }}」后，系统会将住宅且非广播的非 HTTP 节点加入「🏠 住宅非广播优选」。该组会加入「🚀 手动选择」与「🤖 国外AI」，为空时使用 REJECT。
    </OptionRow>
  </section>

  <!-- 策略变更差异预览 -->
  <section class="panel block-panel" data-testid="policy-preview-section">
    <div class="split">
      <div>
        <h2><Icon name="eye" />策略变更差异预览</h2>
        <p class="hint mt-1">基于最近一次有效检测批次执行模拟计算（Dry-run），不改写当前线上订阅。</p>
      </div>
      <button type="button" class="btn btn-secondary" :disabled="previewLoading" @click="runPreview">
        <Icon name="refresh" size="sm" :class="{ 'animate-spin': previewLoading }" />预览对最近批次的影响
      </button>
    </div>

    <p v-if="previewError" class="alert mt-4" role="alert">{{ previewError }}</p>
    <div v-else-if="previewStale && !previewLoading" class="info mt-4" data-testid="policy-preview-stale">
      策略草稿或最近检测批次已变更，请重新点击「预览对最近批次的影响」获取最新差异。
    </div>
    <div v-else-if="preview && !preview.has_baseline" class="info mt-4" data-testid="policy-preview-no-baseline">
      暂无可用的历史检测批次基线，请先在「运行概览」完成一轮检测后再预览策略变更差异。
    </div>
    <div v-else-if="preview && preview.has_baseline" class="mt-4 space-y-4" data-testid="policy-preview-result">
      <div class="preview-summary tabular">
        <div>
          <span class="hint block">当前已发布</span>
          <strong class="text-xl">{{ preview.current_published_count }}</strong>
        </div>
        <span class="hint">→</span>
        <div>
          <span class="hint block">预计发布</span>
          <strong class="text-xl">{{ preview.projected_published_count }}</strong>
        </div>
        <span class="badge" :class="publishedDelta > 0 ? 'good' : publishedDelta < 0 ? 'amber' : 'neutral'">
          {{ publishedDelta > 0 ? `+${publishedDelta}` : publishedDelta < 0 ? `${publishedDelta}` : '无数量变化' }}
        </span>
        <span v-if="preview.run_id" class="hint mono text-xs ml-auto">对照批次 {{ preview.run_id }}</span>
      </div>

      <p v-if="preview.guard_warning" class="alert" role="alert">{{ preview.guard_warning }}</p>

      <div v-if="preview.groups.length" class="group-diff-wrap">
        <table class="group-diff-table tabular">
          <thead>
            <tr>
              <th>策略分组</th>
              <th>当前成员</th>
              <th>预计成员</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="group in preview.groups" :key="group.name">
              <td class="font-medium">{{ group.name }}</td>
              <td>{{ group.current_count }}</td>
              <td>{{ group.projected_count }}</td>
              <td>
                <span
                  class="badge"
                  :class="group.emptied ? 'danger' : group.projected_count === 0 ? 'amber' : 'good'"
                >
                  {{ group.emptied ? '将变为空组（REJECT）' : group.projected_count === 0 ? '无匹配成员（REJECT）' : '正常' }}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="grid gap-3 md:grid-cols-2">
        <details v-if="preview.added_nodes.length" class="diff-box" open>
          <summary class="text-xs font-semibold">预计新增成员（{{ preview.added_nodes.length }}）</summary>
          <ul class="mt-2 space-y-1 text-xs text-[var(--good-ink)]">
            <li v-for="name in preview.added_nodes" :key="name">+ {{ name }}</li>
          </ul>
        </details>
        <details v-if="preview.removed_nodes.length" class="diff-box" open>
          <summary class="text-xs font-semibold">预计移除成员（{{ preview.removed_nodes.length }}）</summary>
          <ul class="mt-2 space-y-1 text-xs text-[var(--danger-ink)]">
            <li v-for="name in preview.removed_nodes" :key="name">- {{ name }}</li>
          </ul>
        </details>
      </div>
    </div>
  </section>

  <section class="panel block-panel">
    <div class="split">
      <h2><Icon name="report" />过滤规则<span class="badge neutral">只读</span></h2>
      <button type="button" class="btn btn-secondary" :disabled="loading" @click="load(true)">
        <Icon name="refresh" size="sm" :class="{ 'animate-spin': loading }" />重新读取 INI
      </button>
    </div>
    <p class="hint mt-3">从已保存的 INI 读取 exclude_remarks，匹配的节点会在检测前排除。服务端缓存 5 分钟。</p>
    <p v-if="loading" class="hint mt-4" role="status">正在读取…</p>
    <p v-else-if="failure" class="alert mt-4" role="alert">{{ failure }}</p>
    <template v-else>
      <div class="split my-4"><strong>{{ regex ? '正则表达式' : `排除关键词 · ${keywords.length}` }}</strong><small>读取于 {{ stamp }}</small></div>
      <pre v-if="regex" class="code">{{ pattern }}</pre>
      <div v-else-if="keywords.length" class="flex flex-wrap gap-2"><span v-for="(word, index) in keywords" :key="index" class="chip">{{ word }}</span></div>
      <p v-else class="hint">未设置排除关键词。</p>
    </template>
  </section>
</template>

<style scoped>
.preview-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px 20px;
  padding: 13px 16px;
  border-radius: 10px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.group-diff-wrap {
  overflow-x: auto;
  border: 1px solid var(--line);
  border-radius: 9px;
}
.group-diff-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  text-align: left;
}
.group-diff-table th,
.group-diff-table td {
  padding: 9px 12px;
}
.group-diff-table thead {
  background: var(--surface-subtle);
  color: var(--muted);
  font-size: 12px;
}
.group-diff-table tbody tr {
  border-top: 1px solid var(--line-soft);
}
.diff-box {
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
</style>
