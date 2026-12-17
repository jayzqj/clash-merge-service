<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, type Config } from '@/api'
import { busy, errorText, report, runTask, status } from '@/state'
import { dirty, draft } from '@/settings'
import Icon from '@/components/icons/Icon.vue'

const props = defineProps<{ config: Config }>()
const loading = ref(false)
const failure = ref('')
const pattern = ref('')
const hasLinuxDoGroup = ref(false)
const stamp = ref('')
const regex = computed(() => /[()[\]\\]/.test(pattern.value))
const keywords = computed(() => regex.value ? [] : pattern.value.split('|').filter(Boolean))
let requestId = 0
async function load(force = false) {
  const request = ++requestId
  loading.value = true
  failure.value = ''
  try {
    const result = await api<{ok: boolean; error?: string; exclude_remarks?: string; has_linuxdo_group?: boolean}>(
      'ini?summary=true' + (force ? '&refresh=1' : ''))
    if (request !== requestId) return
    if (!result.ok) throw Error(result.error || '获取规则失败')
    pattern.value = result.exclude_remarks ?? ''
    hasLinuxDoGroup.value = result.has_linuxdo_group === true
    stamp.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
  } catch (error) {
    if (request === requestId) failure.value = errorText(error)
  } finally {
    if (request === requestId) loading.value = false
  }
}
watch([() => props.config.ini_url, () => report.value?.finished_at], () => load(), { immediate: true })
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
      <label v-if="hasLinuxDoGroup" class="field">LinuxDo 分组纯净度上限（%）
        <input v-model="draft.linuxdo_purity_threshold" name="linuxdo_purity_threshold" type="number" min="0" max="100" step="any" required />
        <small>从已输出的非 HTTP 节点中筛选评分不高于该值的成员，空组使用 REJECT。独立于纯净度过滤。</small>
      </label>
      <label class="field">转换服务地址
        <input v-model="draft.subconverter_base" type="url" name="subconverter_base" maxlength="2048" spellcheck="false" />
        <small>当前服务使用本地规则转换。</small>
      </label>
      <label class="field wide">输出文件路径（只读）
        <input :value="config.output_path" readonly /><small>如需更改，请编辑 config.json。</small>
      </label>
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
