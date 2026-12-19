<script setup lang="ts">
import { copyText } from '@/state'
import Icon from './icons/Icon.vue'

defineProps<{ url: string }>()
</script>
<template>
  <span v-if="url.startsWith('https://')" class="inline-flex items-center gap-1 min-w-0 max-w-full">
    <a class="text-link underline underline-offset-2 break-all" :href="url" :title="url"
      target="_blank" rel="noopener noreferrer">{{ url.slice(8) }}</a>
    <button class="text-link shrink-0 p-1" :aria-label="`复制网址 ${url}`" title="复制网址" @click="copyText(url)">
      <Icon name="copy" size="sm" />
    </button>
  </span>
</template>
