<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/layout/AppSidebar.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts">
import { nextTick, watch } from 'vue'
import Icon from '@/components/icons/Icon.vue'
import { navGroups, mobileOpen, changed, current, config, connectionError } from '@/state'

watch(mobileOpen, async open => {
  document.body.classList.toggle('drawer-open', open)
  await nextTick()
  document.getElementById(open ? 'drawer-close' : 'drawer-open')?.focus()
})
</script>
<template>
  <button v-if="mobileOpen" class="fixed inset-0 z-30 bg-slate-950/45 lg:hidden"
    aria-label="关闭导航" @click="mobileOpen = false" tabindex="-1" />
  <aside id="sidebar" class="fixed inset-y-0 left-0 z-40 flex flex-col border-r"
    :class="{ opened: mobileOpen }" aria-label="工作空间">
    <div class="brand-row">
      <a href="#overview" class="brand" aria-label="Clash 合并订阅" @click="mobileOpen = false">
        <span class="brand-logo"><Icon name="merge" /></span>
        <span class="nav-text">Clash 合并订阅<small>出口观测与订阅治理</small></span>
      </a>
      <button id="drawer-close" aria-label="关闭菜单" class="icon-btn lg:hidden" @click="mobileOpen = false"><Icon name="x" /></button>
    </div>
    <nav class="nav-groups" aria-label="主导航">
      <section v-for="group in navGroups" :key="group.label" class="nav-group" :aria-label="group.label">
        <div class="nav-group-label nav-text">{{ group.label }}</div>
        <a v-for="link in group.items" :key="link.id" :href="'#' + link.id" :title="link.label"
          :aria-current="link.id === current.id ? 'page' : undefined"
          :aria-label="link.label + (changed(link.id) ? '，有未保存修改' : '')"
          class="nav-item" @click="mobileOpen = false">
          <Icon :name="link.icon" /><span class="nav-text">{{ link.label }}</span>
          <span v-if="changed(link.id)" class="dirty-dot" title="有未保存修改"></span>
        </a>
      </section>
    </nav>
    <div class="mt-auto pt-6">
      <div class="host" title="合并服务">
        <Icon name="server" />
        <div class="nav-text">合并服务
          <small><i class="dot" :class="{ fail: connectionError, idle: !config }"></i>
            {{ connectionError ? '连接中断' : config ? '服务已连接' : '正在连接' }}</small>
        </div>
      </div>
    </div>
  </aside>
</template>
