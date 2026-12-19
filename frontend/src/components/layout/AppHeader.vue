<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/layout/AppHeader.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import Icon from '@/components/icons/Icon.vue'
import { current, status, mobileOpen, collapsed, refreshed, refresh, refreshing, notify } from '@/state'
import { api } from '@/api'
const shared = location.origin === 'https://xiuyuan.9527653.xyz'
async function logout() {
  try {
    const result = await api<{ logout: string }>('logout', 'POST')
    location.replace(`https://autocheckin.9527653.xyz/login#logout=${result.logout}`)
  } catch {
    notify('未能完成两站退出，请重试', 'error')
  }
}
</script>
<template>
  <header class="topbar">
    <div class="flex items-center gap-2 sm:gap-3">
      <button id="drawer-open" class="icon-btn lg:hidden" aria-label="打开导航" aria-controls="sidebar"
        :aria-expanded="mobileOpen" @click="mobileOpen = true"><Icon name="menu" /></button>
      <button class="icon-btn hidden lg:inline-flex" :aria-label="collapsed ? '展开侧栏' : '收起侧栏'"
        :title="collapsed ? '展开侧栏' : '收起侧栏'" @click="collapsed = !collapsed"><Icon name="sidebar" /></button>
      <span class="hidden sm:inline">工作空间</span><span class="hidden sm:inline text-slate-300">/</span>
      <span class="font-medium text-slate-800">{{ current.label }}</span>
    </div>
    <div class="flex items-center gap-3">
      <a v-if="status?.running && current.id !== 'overview'" href="#overview" class="badge good"><i class="dot"></i>执行中</a>
      <span v-if="refreshed" class="hidden text-xs lg:inline">更新于 {{ refreshed }}</span>
      <a v-if="shared" class="font-medium text-primary-700" href="https://autocheckin.9527653.xyz/">自动签到</a>
      <button v-if="shared" @click="logout">退出登录</button>
      <button class="btn btn-secondary" aria-label="刷新状态" :disabled="refreshing" @click="refresh()">
        <Icon name="refresh" size="sm" :class="{ 'animate-spin': refreshing }" /><span class="hidden sm:inline">刷新</span>
      </button>
    </div>
  </header>
</template>
