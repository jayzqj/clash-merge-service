<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/SearchInput.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<template>
  <div class="search-input">
    <div class="search-input-icon">
      <Icon name="search" size="sm" />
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
  position: relative;
  width: 100%;
}

.search-input-icon {
  pointer-events: none;
  position: absolute;
  inset-block: 0;
  left: 0;
  display: flex;
  align-items: center;
  padding-left: 11px;
  color: var(--muted);
}

.search-input-field {
  height: 38px;
  width: 100%;
  border-radius: 8px;
  border: 1px solid var(--input-border);
  background: var(--input-bg);
  padding: 7px 12px 7px 34px;
  font-size: 14px;
  color: var(--ink);
  transition: border-color .14s, box-shadow .14s;
}

.search-input-field::placeholder {
  color: var(--muted);
}

.search-input-field:hover {
  border-color: var(--green-border);
}

.search-input-field:focus {
  outline: none;
  border-color: var(--green);
  box-shadow: 0 0 0 3px var(--focus-ring);
}
</style>
