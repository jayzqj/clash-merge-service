<script setup lang="ts">
import Toggle from './common/Toggle.vue'
defineProps<{label: string; name: string; disabled?: boolean}>()
const value = defineModel<boolean>({required: true})
</script>
<template>
  <div class="option-row">
    <div><strong>{{ label }}</strong><p class="hint mt-1"><slot /></p></div>
    <Toggle v-model="value" :aria-label="label" :name="name" :disabled="disabled" />
  </div>
</template>
