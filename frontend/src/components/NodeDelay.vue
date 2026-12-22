<script setup lang="ts">
import { computed, inject } from 'vue'
import { api, type NodeListItem, type NodeProbeInfo, type NodeRetest } from '@/api'
import { errorText, notify } from '@/state'
import Icon from './icons/Icon.vue'

const props = defineProps<{
  runId: string | null
  node: NodeListItem
  probe?: NodeProbeInfo | null
}>()

// Both the row and its evidence drawer reflect the same in-flight request.
const retests = inject<Map<string, NodeRetest | 'pending'>>('nodeRetests')!
const key = computed(() => `${props.runId}/${props.node.config_id}`)
const retest = computed(() => retests.get(key.value))
const pending = computed(() => retest.value === 'pending')
const result = computed(() => typeof retest.value === 'object' ? retest.value : null)
const delay = computed(() => result.value ? result.value.delay_ms : props.probe?.delay_ms ?? props.node.delay_ms)
const failed = computed(() => {
  if (result.value) return !result.value.connected
  if (props.probe) {
    return !props.probe.exit_only && !props.probe.connectivity_skipped &&
      !!props.probe.attempts && props.probe.connected === false
  }
  return props.node.connectivity_passed === false
})
const label = computed(() => {
  if (pending.value) return '测速中…'
  if (failed.value) return '失败'
  return delay.value != null ? `${delay.value} ms` : '未测速'
})
const title = computed(() => {
  if (pending.value) return '服务器正在测速'
  const targets = result.value?.targets.map(t => `${t.host} ${t.successes}/${t.attempts}`).join(' · ')
  return targets ? `本次重测 ${targets}，点击重测` : '点击重测'
})

async function retestDelay() {
  if (!props.runId || pending.value) return
  const id = key.value
  const previous = result.value
  retests.set(id, 'pending')
  try {
    const path = `nodes/${encodeURIComponent(props.node.config_id)}/retest?run_id=${encodeURIComponent(props.runId)}`
    const response = await api<NodeRetest>(path, 'POST')
    retests.set(id, response)
  } catch (error) {
    if (previous) retests.set(id, previous)
    else retests.delete(id)
    notify(errorText(error), 'error')
  }
}
</script>

<template>
  <button
    type="button"
    class="badge node-delay"
    :class="pending ? 'blue' : failed ? 'danger' : delay != null ? 'good' : 'neutral'"
    :title="title"
    :aria-label="`${node.display_name}，${label}，${title}`"
    :aria-busy="pending"
    :disabled="pending || !runId"
    @click.stop="retestDelay"
    @keydown.enter.stop
    @keydown.space.stop
  >
    <Icon name="refresh" size="sm" :class="{ 'animate-spin': pending }" />
    <span aria-live="polite">{{ result ? '重测 ' : '' }}{{ label }}</span>
  </button>
</template>

<style scoped>
.node-delay {
  position: relative;
  min-height: 26px;
  gap: 5px;
  font-weight: 600;
  cursor: pointer;
}
.node-delay:disabled { cursor: wait; }
.node-delay:hover:enabled, .node-delay:focus-visible {
  box-shadow: inset 0 0 0 1px currentColor;
}
</style>
