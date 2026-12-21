<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/layout/AppHeader.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import Icon from '@/components/icons/Icon.vue'
import { current, status, mobileOpen, collapsed, refreshed, refresh, refreshing, notify, theme, toggleTheme } from '@/state'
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
    <div class="flex items-center gap-2 sm:gap-3 min-w-0">
      <button id="drawer-open" class="icon-btn lg:hidden" aria-label="打开导航" aria-controls="sidebar"
        :aria-expanded="mobileOpen" @click="mobileOpen = true"><Icon name="menu" /></button>
      <button class="icon-btn hidden lg:inline-flex" :aria-label="collapsed ? '展开侧栏' : '收起侧栏'"
        :title="collapsed ? '展开侧栏' : '收起侧栏'" @click="collapsed = !collapsed"><Icon name="sidebar" /></button>
      <span class="hidden sm:inline text-xs">{{ current.group }}</span>
      <span class="hidden sm:inline opacity-40">/</span>
      <span class="font-medium text-[var(--ink)] truncate">{{ current.label }}</span>
    </div>
    <div class="flex items-center gap-2 sm:gap-3">
      <a v-if="status?.running && current.id !== 'overview'" href="#overview" class="badge good"><i class="dot"></i>执行中</a>
      <span v-if="refreshed" class="hidden text-xs tabular lg:inline">更新于 {{ refreshed }}</span>
      <a v-if="shared" class="font-medium text-[var(--green)]" href="https://autocheckin.9527653.xyz/">自动签到</a>
      <button v-if="shared" class="text-xs hover:text-[var(--ink)]" @click="logout">退出登录</button>
      <button
        type="button"
        class="icon-btn"
        :aria-label="theme === 'dark' ? '切换至浅色主题' : '切换至深色主题'"
        :title="theme === 'dark' ? '切换至浅色主题' : '切换至深色主题'"
        @click="toggleTheme"
      >
        <Icon :name="theme === 'dark' ? 'sun' : 'moon'" size="sm" />
      </button>
      <button class="btn btn-secondary" aria-label="刷新状态" :disabled="refreshing" @click="refresh()">
        <Icon name="refresh" size="sm" :class="{ 'animate-spin': refreshing }" /><span class="hidden sm:inline">刷新</span>
      </button>
    </div>
  </header>
</template>
