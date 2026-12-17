<script setup lang="ts">
import { ref } from 'vue'
import { api, type Result } from '@/api'
import { busy, errorText, notify } from '@/state'
import BaseDialog from './common/BaseDialog.vue'
import Icon from './icons/Icon.vue'

const props = defineProps<{ running: boolean }>()
const emit = defineEmits<{ cleared: [] }>()
const show = ref(false)
const scope = ref<'all' | 'ip'>('all')
const ip = ref('')
const failure = ref('')

function open() {
  scope.value = 'all'
  ip.value = ''
  failure.value = ''
  show.value = true
}

async function clearCache() {
  if (busy.value || props.running || (scope.value === 'ip' && !ip.value.trim())) return
  busy.value = true
  failure.value = ''
  try {
    const target = scope.value === 'ip' ? { scope: 'ip', ip: ip.value.trim() } : { scope: 'all' }
    const result = await api<Result & { cleared: number; history_cleared: number }>('score-cache/clear', 'POST', target)
    if (!result.ok) throw new Error(result.error || '清空评分缓存失败')
    show.value = false
    emit('cleared')
    if (result.cleared || result.history_cleared) {
      notify(`已清除 ${result.cleared} 条评分和 ${result.history_cleared} 条节点历史。下次完整检测会重新评分。`)
    } else {
      notify('没有匹配的评分缓存。', 'info')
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
    :title="running ? '任务结束后可清空评分缓存' : '清除全部或指定出口的评分和历史记录'">
    <Icon name="delete" size="sm" />清空评分缓存
  </button>
  <BaseDialog :show="show" title="清空评分缓存" width="narrow" @close="!busy && (show = false)">
    <div class="space-y-4">
      <fieldset class="flex flex-wrap gap-x-6 gap-y-2" :disabled="busy" @change="failure = ''">
        <legend class="mb-2 font-medium">清理范围</legend>
        <label class="flex items-center gap-2"><input v-model="scope" type="radio" name="cacheScope" value="all" />全部出口</label>
        <label class="flex items-center gap-2"><input v-model="scope" type="radio" name="cacheScope" value="ip" />指定出口 IP</label>
      </fieldset>
      <label v-if="scope === 'ip'" class="field">出口 IP
        <input v-model="ip" type="text" name="exitIp" required maxlength="64" autocomplete="off" :disabled="busy"
          placeholder="输入 IPv4 或 IPv6 地址" @input="failure = ''" />
        <small>共用该出口的节点都会重新评分。</small>
      </label>
      <p>将删除{{ scope === 'all' ? '全部出口' : '该出口' }}的纯净度、CF 和 IG 评分及对应的节点历史，清空后无法恢复。</p>
      <p class="hint">当前订阅和执行计划保持不变。下次完整检测时重新评分，如需现在重测，请在运行概览点「立即执行」。</p>
      <p v-if="running || failure" class="alert" role="alert">{{ running ? '任务执行中，请在结束后清空评分缓存' : failure }}</p>
    </div>
    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="busy" @click="show = false">取消</button>
      <button type="button" class="btn bg-red-600 text-white hover:bg-red-700"
        :disabled="busy || running || (scope === 'ip' && !ip.trim())" @click="clearCache">
        {{ busy ? '清空中…' : scope === 'all' ? '确认清空全部' : '确认清空该 IP' }}
      </button>
    </template>
  </BaseDialog>
</template>
