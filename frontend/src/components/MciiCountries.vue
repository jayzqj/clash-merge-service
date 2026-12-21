<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref } from 'vue'

import { flag } from './mciiFlags'
const props = defineProps<{ options: {code: string; name: string}[]; inline?: boolean }>()
const selected = defineModel<string[]>({ required: true })
const open = ref(false)
const trigger = ref<HTMLButtonElement>()
const panel = ref<HTMLElement>()
const search = ref<HTMLInputElement>()
const query = ref('')
const popupPlacement = ref<'below' | 'above' | 'center'>('below')
const alignRight = ref(false)
const matches = computed(() => props.options.filter(row =>
  `${row.name} ${row.code}`.toLowerCase().includes(query.value.trim().toLowerCase())))
const chosen = computed(() => props.options.filter(row => selected.value.includes(row.code)))
const text = computed(() => chosen.value.map(row => `${row.name}(${row.code})`).join('、'))
function toggle(code: string) {
  selected.value = selected.value.includes(code)
    ? selected.value.filter(value => value !== code) : [...selected.value, code]
}
const allSelected = computed(() => props.inline
  ? !!props.options.length && chosen.value.length === props.options.length : !chosen.value.length)
function selectAll() {
  selected.value = props.inline
    ? [...new Set([...selected.value, ...props.options.map(row => row.code)])] : []
}
function place() {
  if (!trigger.value) return
  const rect = trigger.value.getBoundingClientRect()
  const below = window.innerHeight - rect.bottom - 18
  const above = rect.top - 18
  const needed = 320
  alignRight.value = rect.left > window.innerWidth / 2
  if (Math.max(above, below) < 260) {
    popupPlacement.value = 'center'
  } else if (below < needed && above > below) {
    popupPlacement.value = 'above'
  } else {
    popupPlacement.value = 'below'
  }
}
function outside(event: Event) {
  if (!event.composedPath().some(target => target === trigger.value || target === panel.value)) close()
}
function close() {
  open.value = false
  query.value = ''
  document.removeEventListener('pointerdown', outside, true)
  document.removeEventListener('focusin', outside, true)
  window.removeEventListener('resize', place)
  window.removeEventListener('scroll', place, true)
}
async function show() {
  if (open.value) return close()
  place()
  open.value = true
  document.addEventListener('pointerdown', outside, true)
  document.addEventListener('focusin', outside, true)
  window.addEventListener('resize', place)
  window.addEventListener('scroll', place, true)
  await nextTick()
  if (!window.matchMedia?.('(pointer: coarse)').matches) search.value?.focus({preventScroll: true})
}
onUnmounted(close)
</script>
<template>
  <div class="country-picker" :class="{ 'is-inline': inline }">
    <button v-if="!inline" ref="trigger" class="country-trigger" :class="{active: chosen.length}"
      aria-label="国家 / 地区" :aria-expanded="open" :title="text" @click="show" @keydown.esc="close">
      <span>{{ text || '国家 / 地区' }}</span>
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m3 6 5 5 5-5" stroke="currentColor" stroke-width="1.5"/></svg>
    </button>
    <div v-if="inline || open" ref="panel" class="country-panel"
      :class="{ popup: !inline, 'popup-above': !inline && popupPlacement === 'above', 'popup-center': !inline && popupPlacement === 'center', 'popup-right': !inline && alignRight }"
      :role="inline ? 'group' : 'dialog'" aria-label="国家 / 地区"
      @keydown.esc="close(); trigger?.focus()">
    <div class="country-head">
      <strong>国家 / 地区</strong>
      <button :disabled="!selected.length" @click="selected = []">清空</button>
    </div>
    <div v-if="!inline && chosen.length" class="tags">
      <button v-for="row in chosen" :key="row.code" @click="toggle(row.code)">{{ row.name }}({{ row.code }}) ×</button>
    </div>
    <label class="country-search">
      <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></svg>
      <input ref="search" v-model="query" type="search" placeholder="搜索国家、地区或代码" aria-label="搜索国家、地区或代码">
    </label>
    <div class="country-grid">
      <button v-if="!query.trim() && options.length" :aria-pressed="allSelected" @click="selectAll">
        <svg class="grid-icon" viewBox="0 0 20 20" aria-hidden="true"><path d="M2 2h6v6H2zM12 2h6v6h-6zM2 12h6v6H2zM12 12h6v6h-6z"/></svg>
        全部
        <svg v-if="allSelected" class="check" viewBox="0 0 24 24" aria-hidden="true"><path d="m4 12 5 5 11-11"/></svg>
      </button>
      <button v-for="row in matches" :key="row.code" :aria-pressed="selected.includes(row.code)"
        :title="`${row.name}(${row.code})`" :aria-label="`${row.name}(${row.code})`" @click="toggle(row.code)">
        <img v-if="flag(row.code)" :src="flag(row.code)" width="20" height="15" alt="">
        <span>{{ row.name }}</span>
        <svg v-if="selected.includes(row.code)" class="check" viewBox="0 0 24 24" aria-hidden="true"><path d="m4 12 5 5 11-11"/></svg>
      </button>
    </div>
    <p v-if="!matches.length" class="hint">{{ options.length ? '没有匹配的国家或地区' : '暂无选项，请在国家管理中同步并选择国家' }}</p>
    <div class="country-footer">
      <span role="status">{{ !inline && !chosen.length ? '当前显示全部地区' : `已选 ${chosen.length} / ${options.length} 个地区` }}</span>
      <button v-if="inline && query" class="text-link" @click="selected = [...new Set([...selected, ...matches.map(row => row.code)])]">全选匹配项</button>
      <button v-if="!inline" class="done" @click="close(); trigger?.focus()">完成</button>
    </div>
    </div>
  </div>
</template>
<style scoped>
.country-picker { position:relative; min-width:0 }
.country-picker.is-inline { width:100% }
.country-trigger { display:flex; align-items:center; justify-content:space-between; gap:8px; width:100%; min-width:0; min-height:38px; padding:7px 12px; font-size:14px; background:var(--input-bg); color:var(--ink-soft); border:1px solid var(--input-border); border-radius:8px }
.country-trigger span { overflow:hidden; white-space:nowrap; text-overflow:ellipsis }
.country-trigger svg { flex:none }
.country-trigger.active,.country-trigger[aria-expanded=true] { color:var(--green); border-color:var(--green-border) }
.country-panel { container-type:inline-size; display:flex; flex-direction:column; font-size:13px; color:var(--ink); overflow:auto; overscroll-behavior:contain; scrollbar-width:thin }
.popup { position:absolute; z-index:45; top:calc(100% + 6px); left:0; width:min(720px, calc(100vw - 24px)); max-height:min(440px, 70dvh); padding:14px; border-radius:12px; border:1px solid var(--line); background:var(--surface); box-shadow:var(--shadow-float) }
.popup.popup-right { left:auto; right:0 }
.popup.popup-above { top:auto; bottom:calc(100% + 6px) }
.popup.popup-center { position:fixed; top:50%; left:50%; right:auto; bottom:auto; transform:translate(-50%, -50%) }
.country-head,.country-footer { display:flex; align-items:center; justify-content:space-between; gap:12px; flex:none }
.country-head { margin-bottom:12px; min-height:22px }
.country-head button { color:var(--green) }
.country-head button:disabled { color:var(--muted) }
.country-panel svg { width:16px; height:16px; fill:none; stroke:currentColor; stroke-width:1.7; stroke-linecap:round; stroke-linejoin:round; flex:none }
.country-panel .grid-icon { width:12px; height:12px; margin-right:1px }
.country-panel .check { width:17px; height:17px; margin-left:auto; color:var(--green) }
.country-search { display:flex; align-items:center; flex:none; gap:9px; height:38px; padding:0 12px; border:1px solid var(--input-border); border-radius:7px; margin-bottom:10px; background:var(--input-bg); color:var(--muted) }
.country-search input { width:100%; min-width:0; outline:none; background:none; color:var(--ink) }
.country-search input::placeholder { color:var(--muted) }
.country-search:focus-within { border-color:var(--green) }
.country-grid { display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); grid-auto-rows:40px; gap:5px; overflow-y:auto; max-height:280px; min-height:40px; scrollbar-width:thin; scrollbar-color:var(--line) transparent; overscroll-behavior:contain }
.country-panel:not(.popup) .country-grid { max-height:50vh }
.country-grid button,.tags button { display:flex; align-items:center; text-align:left; gap:6px; padding:9px 6px; border:1px solid var(--line); border-radius:8px; color:var(--ink-soft); font-size:12px; line-height:20px }
.country-grid button span { overflow:hidden; text-overflow:ellipsis; white-space:nowrap }
.country-grid img { width:20px; height:15px; flex:none; object-fit:cover; border-radius:2px }
.country-grid button:hover { background:var(--surface-hover) }
.country-grid button[aria-pressed=true] { background:var(--green-soft); box-shadow:inset 0 0 0 1px var(--green); font-weight:700; color:var(--good-ink) }
.tags { display:flex; gap:6px; flex-wrap:wrap; max-height:66px; overflow:auto; flex:none; margin-bottom:12px }
.tags button { padding:4px 8px; color:var(--good-ink); background:var(--green-soft); border-color:var(--green-border); font-size:11px }
.country-footer { margin-top:12px; padding-top:12px; border-top:1px solid var(--line-soft); color:var(--muted); font-size:12px }
.done { border-radius:8px; height:30px; padding:0 12px; font-weight:600; color:white; background:var(--green) }
.done:hover { background:var(--green-hover) }
@container (max-width:640px) { .country-grid { grid-template-columns:repeat(3,minmax(0,1fr)) } }
@container (max-width:440px) { .country-grid { grid-template-columns:repeat(2,minmax(0,1fr)); grid-auto-rows:44px } }
</style>
