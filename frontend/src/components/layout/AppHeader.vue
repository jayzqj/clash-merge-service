<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/layout/AppHeader.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import Icon from '@/components/icons/Icon.vue'
import { current, status, mobileOpen, collapsed, refreshed, refresh, refreshing } from '@/state'
</script>
<template>
  <header class="topbar">
    <div class="flex items-center gap-3">
      <button id="drawer-open" class="icon-btn lg:hidden" aria-label="打开导航" aria-controls="sidebar"
        :aria-expanded="mobileOpen" @click="mobileOpen = true"><Icon name="menu" /></button>
      <button class="icon-btn hidden lg:inline-flex" :aria-label="collapsed ? '展开侧栏' : '收起侧栏'"
        :title="collapsed ? '展开侧栏' : '收起侧栏'" @click="collapsed = !collapsed"><Icon name="sidebar" /></button>
      <span class="hidden sm:inline">工作空间</span><span class="hidden sm:inline text-slate-300">/</span>
      <span class="font-medium text-slate-800">{{ current.label }}</span>
    </div>
    <div class="flex items-center gap-3">
      <a v-if="status?.running && current.id !== 'overview'" href="#overview" class="badge good"><i class="dot"></i>执行中</a>
      <span v-if="refreshed" class="hidden text-xs sm:inline">更新于 {{ refreshed }}</span>
      <button class="btn btn-secondary" aria-label="刷新状态" :disabled="refreshing" @click="refresh()">
        <Icon name="refresh" size="sm" :class="{ 'animate-spin': refreshing }" /><span class="hidden sm:inline">刷新</span>
      </button>
    </div>
  </header>
</template>
