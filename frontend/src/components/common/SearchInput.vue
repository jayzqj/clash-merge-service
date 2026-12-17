<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/SearchInput.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<template>
  <div class="search-input">
    <div class="search-input-icon">
      <Icon name="search" size="sm" class="text-gray-400" />
    </div>
    <input v-model="value" type="search" :aria-label="placeholder" class="search-input-field" :placeholder="placeholder" />
  </div>
</template>

<script setup lang="ts">
import Icon from '@/components/icons/Icon.vue'
const value = defineModel<string>({ required: true })
defineProps<{ placeholder: string }>()
</script>

<style scoped>
.search-input {
  @apply relative w-full;
}

.search-input-icon {
  @apply pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3;
}

.search-input-field {
  @apply h-10 w-full rounded-lg border border-gray-200 bg-white px-10 py-2 text-sm;
  @apply text-gray-900 placeholder:text-gray-400;
  @apply transition-all duration-200;
  @apply focus:border-primary-500 focus:outline-none focus:ring-2 focus:ring-primary-500/30;
  @apply hover:border-gray-300;
}
</style>
