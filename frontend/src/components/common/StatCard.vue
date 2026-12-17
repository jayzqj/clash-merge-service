<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/StatCard.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import { computed } from 'vue'
import Icon from '@/components/icons/Icon.vue'
const props = defineProps<{ title: string; value: number | string; icon: string; tone: string }>()
const formattedValue = computed(() => typeof props.value === 'number' ? props.value.toLocaleString() : props.value)
</script>
<template>
  <div class="panel stat-card">
    <div class="flex items-center gap-2.5">
      <div class="stat-icon" :class="tone"><Icon :name="icon" /></div>
      <span class="stat-label">{{ title }}</span>
    </div>
    <div class="stat-value">{{ formattedValue }}</div>
    <div class="hint"><slot /></div>
  </div>
</template>
