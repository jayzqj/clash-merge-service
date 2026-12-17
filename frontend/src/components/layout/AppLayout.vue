<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/layout/AppLayout.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import { nextTick, watch } from 'vue'
import AppSidebar from './AppSidebar.vue'
import AppHeader from './AppHeader.vue'
import { collapsed, current, mobileOpen } from '@/state'

watch(current, async () => {
  mobileOpen.value = false
  await nextTick()
  window.scrollTo(0, 0)
  document.getElementById('content')?.focus({ preventScroll: true })
})
</script>
<template>
  <div class="min-h-screen" :class="{ compact: collapsed }" @keydown.esc="mobileOpen = false">
    <AppSidebar />
    <div class="workspace" :inert="mobileOpen">
      <AppHeader />
      <main id="content" tabindex="-1"><slot /></main>
    </div>
  </div>
</template>
