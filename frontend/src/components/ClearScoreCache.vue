<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { api, type ClearAttributesPreview, type ClearAttributesResult } from '@/api'
import { busy, errorText, notify } from '@/state'
import BaseDialog from './common/BaseDialog.vue'
import Icon from './icons/Icon.vue'

const props = defineProps<{ running: boolean }>()
const emit = defineEmits<{ cleared: [] }>()
const show = ref(false)
const scope = ref<'all' | 'expired' | 'ip'>('all')
const ip = ref('')
const failure = ref('')
const preview = ref<ClearAttributesPreview | null>(null)
const previewKey = ref('')
const previewLoading = ref(false)
const previewError = ref('')

let previewReqId = 0
let previewTimer: number | undefined

const currentPreviewKey = computed(() => (
  scope.value === 'ip' ? `ip:${ip.value.trim()}` : scope.value
))

const canConfirm = computed(() => (
  !busy.value &&
  !props.running &&
  !previewLoading.value &&
  !!preview.value &&
  previewKey.value === currentPreviewKey.value &&
  (scope.value !== 'ip' || !!ip.value.trim())
))

async function loadPreview() {
  window.clearTimeout(previewTimer)
  if (!show.value) return
  const targetScope = scope.value
  const trimmedIp = ip.value.trim()
  const targetKey = targetScope === 'ip' ? `ip:${trimmedIp}` : targetScope
  if (targetScope === 'ip' && !trimmedIp) {
    previewReqId++
    preview.value = null
    previewKey.value = ''
    previewError.value = ''
    previewLoading.value = false
    return
  }
  const reqId = ++previewReqId
  preview.value = null
  previewKey.value = ''
  previewLoading.value = true
  previewError.value = ''
  try {
    const body = targetScope === 'ip' ? { scope: 'ip', ip: trimmedIp } : { scope: targetScope }
    const res = await api<ClearAttributesPreview>('exit-attributes/clear-preview', 'POST', body)
    if (reqId !== previewReqId) return
    preview.value = res
    previewKey.value = targetKey
  } catch (error) {
    if (reqId !== previewReqId) return
    preview.value = null
    previewKey.value = ''
    previewError.value = errorText(error)
  } finally {
    if (reqId === previewReqId) previewLoading.value = false
  }
}

function open() {
  scope.value = 'all'
  ip.value = ''
  failure.value = ''
  preview.value = null
  previewKey.value = ''
  previewError.value = ''
  show.value = true
  void loadPreview()
}

watch(scope, () => {
  failure.value = ''
  preview.value = null
  previewKey.value = ''
  previewError.value = ''
  if (show.value) void loadPreview()
})

watch(() => props.running, (running, prevRunning) => {
  if (!show.value) return
  if (running) {
    previewReqId++
    preview.value = null
    previewKey.value = ''
    previewLoading.value = false
  } else if (prevRunning) {
    void loadPreview()
  }
})

watch(ip, () => {
  failure.value = ''
  if (!show.value || scope.value !== 'ip') return
  previewReqId++
  preview.value = null
  previewKey.value = ''
  previewError.value = ''
  window.clearTimeout(previewTimer)
  if (!ip.value.trim()) {
    previewLoading.value = false
    return
  }
  previewLoading.value = true
  previewTimer = window.setTimeout(() => void loadPreview(), 220)
})

onUnmounted(() => window.clearTimeout(previewTimer))

async function clearCache() {
  if (!canConfirm.value) return
  busy.value = true
  failure.value = ''
  try {
    const target = scope.value === 'ip' ? { scope: 'ip', ip: ip.value.trim() } : { scope: scope.value }
    const result = await api<ClearAttributesResult>('exit-attributes/clear', 'POST', target)
    if (!result.ok) throw new Error(result.error || '清理缓存失败')
    show.value = false
    emit('cleared')
    const totalCleared = (result.cleared_scores ?? 0) + (result.cleared_attributes ?? 0) + (result.cleared_history ?? 0)
    if (totalCleared > 0) {
      notify(`已清除 ${result.cleared_scores} 条 IPPure 评分、${result.cleared_attributes} 条出口 IP 属性和 ${result.cleared_history} 条节点历史。`)
    } else {
      notify('没有匹配的缓存记录。', 'info')
    }
  } catch (error) {
    failure.value = errorText(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <button type="button" class="btn btn-secondary ml-auto" :disabled="busy || running" @click="open"
    :title="running ? '任务结束后可清理缓存' : '按范围预览并清理 IPPure 评分、出口 IP 属性和历史记录'">
    <Icon name="delete" size="sm" />清理缓存
  </button>
  <BaseDialog :show="show" title="清理属性与评分缓存" width="narrow" @close="!busy && (show = false)">
    <div class="space-y-4">
      <fieldset class="flex flex-wrap gap-x-5 gap-y-2" :disabled="busy">
        <legend class="mb-2 font-medium">清理范围</legend>
        <label class="flex items-center gap-2"><input v-model="scope" type="radio" name="cacheScope" value="all" />全部出口</label>
        <label class="flex items-center gap-2"><input v-model="scope" type="radio" name="cacheScope" value="expired" />仅过期属性</label>
        <label class="flex items-center gap-2"><input v-model="scope" type="radio" name="cacheScope" value="ip" />指定出口 IP</label>
      </fieldset>
      <label v-if="scope === 'ip'" class="field">出口 IP
        <input v-model="ip" type="text" name="exitIp" required maxlength="64" autocomplete="off" :disabled="busy"
          placeholder="输入精确 IPv4 或 IPv6 地址" />
        <small>共用该精确出口的节点将在下次检测时重新采集。</small>
      </label>

      <div v-if="previewLoading" class="hint" role="status">正在计算清理影响范围…</div>
      <p v-else-if="previewError" class="alert" role="alert">
        影响预览加载失败：{{ previewError }}
        <button type="button" class="text-link ml-2" @click="loadPreview()">重试预览</button>
      </p>
      <dl v-else-if="preview" class="impact-grid tabular" data-testid="clear-cache-preview">
        <div><dt>影响出口</dt><dd>{{ preview.affected_exits }}</dd></div>
        <div><dt>IPPure 评分</dt><dd>{{ preview.affected_score_rows }}</dd></div>
        <div><dt>出口 IP 属性</dt><dd>{{ preview.affected_attribute_rows }}</dd></div>
        <div><dt>节点历史</dt><dd>{{ preview.affected_history_nodes }}</dd></div>
      </dl>

      <p class="hint">下次完整检测时会重新获取已清理的 IPPure 评分和出口 IP 属性。</p>
      <p v-if="running || failure" class="alert" role="alert">{{ running ? '任务执行中，请在结束后清理缓存' : failure }}</p>
    </div>
    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="busy" @click="show = false">取消</button>
      <button type="button" class="btn bg-red-600 text-white hover:bg-red-700"
        :disabled="!canConfirm" @click="clearCache">
        {{ busy ? '清理中…' : scope === 'all' ? '确认清理全部' : scope === 'expired' ? '确认清理过期属性' : '确认清理该 IP' }}
      </button>
    </template>
  </BaseDialog>
</template>

<style scoped>
.impact-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  padding: 11px 12px;
  border-radius: 9px;
  background: var(--surface-subtle);
  border: 1px solid var(--line);
}
.impact-grid dt {
  font-size: 12px;
  color: var(--muted);
}
.impact-grid dd {
  font-size: 15px;
  font-weight: 700;
  color: var(--ink);
}
</style>
