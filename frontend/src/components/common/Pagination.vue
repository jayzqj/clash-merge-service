<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/Pagination.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ total: number; page: number; pageSize: number }>()
defineEmits<{ 'update:page': [value: number] }>()
const pages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)))
</script>
<template>
  <div class="flex items-center justify-between gap-3 text-sm tabular text-[var(--muted)]">
    <span>共 {{ total }} 条</span>
    <div class="flex items-center gap-3">
      <button
        class="btn btn-secondary"
        :disabled="page <= 1"
        @click="$emit('update:page', page - 1)"
      >
        上一页</button
      ><span>{{ page }} / {{ pages }}</span
      ><button
        class="btn btn-secondary"
        :disabled="page >= pages"
        @click="$emit('update:page', page + 1)"
      >
        下一页
      </button>
    </div>
  </div>
</template>
