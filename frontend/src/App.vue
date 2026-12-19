<script setup lang="ts">
import { onMounted, onUnmounted, watch } from 'vue'
import AppLayout from './components/layout/AppLayout.vue'
import Toast from './components/common/Toast.vue'
import Overview from './views/Overview.vue'
import Sources from './views/Sources.vue'
import Mcii from './views/Mcii.vue'
import ScoreCache from './views/ScoreCache.vue'
import DynamicExits from './views/DynamicExits.vue'
import Report from './views/Report.vue'
import Settings from './views/Settings.vue'
import { config, status, changed, connectionError, current, links, mobileOpen, refresh, stopPolling } from './state'

function navigate() {
  current.value = links.find(link => link.id === location.hash.slice(1)) ?? links[0]
}
function checkDrafts(event: BeforeUnloadEvent) {
  if (links.some(link => changed(link.id))) {
    event.preventDefault()
    event.returnValue = true
  }
}
function resize() {
  if (window.innerWidth >= 1024) mobileOpen.value = false
}
watch(current, page => { document.title = `${page.label} · Clash 合并订阅` }, { immediate: true })
onMounted(() => {
  window.addEventListener('hashchange', navigate)
  window.addEventListener('beforeunload', checkDrafts)
  window.addEventListener('resize', resize)
  refresh()
})
onUnmounted(() => {
  window.removeEventListener('hashchange', navigate)
  window.removeEventListener('beforeunload', checkDrafts)
  window.removeEventListener('resize', resize)
  stopPolling()
})
</script>
<template>
  <AppLayout>
    <div v-if="connectionError" class="alert mb-5" role="alert">
      刷新失败，{{ config ? '当前显示上次读取的数据。' : '' }}{{ connectionError }}
      <button class="text-link" @click="refresh()">重试</button>
    </div>
    <template v-if="config && status">
      <Overview v-if="current.id === 'overview'" :config="config" :status="status" />
      <Sources v-else-if="current.id === 'sources'" :config="config" />
      <Mcii v-else-if="current.id === 'mcii'" />
      <ScoreCache v-else-if="current.id === 'score-cache'" :running="status.running" />
      <DynamicExits v-else-if="current.id === 'dynamic-exits'" :running="status.running" :sites="config.exit_sites" />
      <Report v-else-if="current.id === 'report'" :status="status" :countries="config.available_countries" />
      <Settings v-else :key="current.id" :page="current.id" :config="config" />
    </template>
    <div v-else-if="!connectionError" class="panel empty" role="status">正在读取运行状态…</div>
  </AppLayout>
  <Toast />
</template>
