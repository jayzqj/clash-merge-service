<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref } from 'vue'

const props = defineProps<{ options: {code: string; name: string}[]; inline?: boolean }>()
const selected = defineModel<string[]>({ required: true })
const open = ref(false)
const trigger = ref<HTMLButtonElement>()
const panel = ref<HTMLElement>()
const search = ref<HTMLInputElement>()
const query = ref('')
const position = ref({})
const matches = computed(() => props.options.filter(row =>
  `${row.name} ${row.code}`.toLowerCase().includes(query.value.trim().toLowerCase())))
const chosen = computed(() => props.options.filter(row => selected.value.includes(row.code)))
const text = computed(() => chosen.value.map(row => `${row.name}(${row.code})`).join('、'))
function toggle(code: string) {
  selected.value = selected.value.includes(code)
    ? selected.value.filter(value => value !== code) : [...selected.value, code]
}
function flag(code: string) {
  return String.fromCodePoint(...Array.from(code, letter => letter.charCodeAt(0) + 127397))
}
function place() {
  if (!trigger.value) return
  const rect = trigger.value.getBoundingClientRect()
  const width = Math.min(430, window.innerWidth - 24)
  const below = window.innerHeight - rect.bottom - 18
  const above = rect.top - 18
  const flip = below < 340 && above > below
  position.value = {
    width: `${width}px`, left: `${Math.max(12, Math.min(rect.left, window.innerWidth - width - 12))}px`,
    maxHeight: `${Math.min(440, flip ? above : below)}px`,
    ...(flip ? {bottom: `${window.innerHeight - rect.top + 6}px`} : {top: `${rect.bottom + 6}px`})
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
  search.value?.focus({preventScroll: true})
}
onUnmounted(close)
</script>
<template>
  <button v-if="!inline" ref="trigger" class="country-trigger" :class="{active: chosen.length}"
    aria-label="国家 / 地区" :aria-expanded="open" :title="text" @click="show" @keydown.esc="close">
    <span>{{ text || '国家 / 地区' }}</span>
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="m3 6 5 5 5-5" stroke="currentColor" stroke-width="1.5"/></svg>
  </button>
  <div v-if="inline || open" ref="panel" class="country-panel" :class="{popup: !inline}" :style="position"
    @keydown.esc="close(); trigger?.focus()">
    <div v-if="!inline && chosen.length" class="tags">
      <button v-for="row in chosen" :key="row.code" @click="toggle(row.code)">{{ row.name }}({{ row.code }}) ×</button>
    </div>
    <label class="field"><input ref="search" v-model="query" type="search" placeholder="搜索国家、地区或代码" aria-label="搜索国家、地区或代码"></label>
    <div class="country-grid">
      <button v-for="row in matches" :key="row.code" :aria-pressed="selected.includes(row.code)" @click="toggle(row.code)">
        <span aria-hidden="true">{{ flag(row.code) }}</span>{{ row.name }}({{ row.code }})
        <span v-if="selected.includes(row.code)" class="ml-auto" aria-hidden="true">✓</span>
      </button>
    </div>
    <p v-if="!matches.length" class="hint">{{ options.length ? '没有匹配的国家或地区' : '暂无选项，请在国家管理中同步并选择国家' }}</p>
    <div class="flex flex-wrap gap-3 items-center text-sm">
      <span role="status" class="mr-auto">已选 {{ chosen.length }} / {{ options.length }}</span>
      <button class="text-link" @click="selected = [...new Set([...selected, ...matches.map(row => row.code)])]">{{ query ? '全选匹配项' : '全选' }}</button>
      <button class="text-link" @click="selected = []">清空</button>
      <button v-if="!inline" class="text-link" @click="close(); trigger?.focus()">完成</button>
    </div>
  </div>
</template>
<style scoped>
.country-trigger { display:flex; align-items:center; justify-content:space-between; gap:8px; width:100%; min-width:0; min-height:40px; padding:8px 12px; font-size:14px; background:white; color:#52647b; border:1px solid #d3dde7; border-radius:8px }
.country-trigger span { overflow:hidden; white-space:nowrap; text-overflow:ellipsis }
.country-trigger svg { flex:none }
.country-trigger.active,.country-trigger[aria-expanded=true] { color:var(--green); border-color:#78b9a5 }
.country-panel { display:flex; flex-direction:column; gap:12px; font-size:14px; overflow:auto }
.popup { position:fixed; z-index:60; padding:14px; border-radius:12px; border:1px solid #dae2ec; background:white; box-shadow:0 12px 30px #172e4926 }
.country-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(min(160px,100%),1fr)); gap:6px; overflow:auto; max-height:50vh; min-height:44px }
.country-grid button,.tags button { display:flex; align-items:center; text-align:left; gap:7px; padding:8px; border:1px solid transparent; border-radius:7px; color:#344861 }
.country-grid button:hover { background:#f1f5f9 }
.country-grid [aria-pressed=true],.tags button { color:var(--green); background:#edf9f4; border-color:#b3dfce }
.tags { display:flex; gap:5px; flex-wrap:wrap; max-height:75px; overflow:auto; flex:none }
.tags button { padding:3px 7px; font-size:13px }
</style>
