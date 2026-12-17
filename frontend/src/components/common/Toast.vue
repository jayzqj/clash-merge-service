<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/Toast.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import { toasts, removeToast } from '@/state'
const border = { success: 'border-emerald-500', info: 'border-primary-500', error: 'border-red-500' }
</script>
<template>
  <Teleport to="body"
    ><div
      class="pointer-events-none fixed inset-x-0 bottom-4 z-[100] flex flex-col items-center gap-2 px-4 sm:bottom-6"
      role="status"
      aria-live="polite"
      data-testid="toast-region"
    >
      <div
        v-for="toast in toasts"
        :key="toast.id"
        class="pointer-events-none flex w-full max-w-md animate-slide-up items-start justify-between gap-3 rounded-xl border-l-4 bg-white px-4 py-3 text-sm shadow-lg ring-1 ring-black/5"
        :class="border[toast.type]"
      >
        <p class="min-w-0 break-words">{{ toast.message }}</p>
        <button
          class="pointer-events-auto -my-1 -mr-1 px-1 text-gray-400 hover:text-gray-700"
          aria-label="关闭消息"
          @click="removeToast(toast.id)"
        >
          ×
        </button>
      </div>
    </div></Teleport
  >
</template>
