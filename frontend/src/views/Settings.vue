<script setup lang="ts">
import { nextTick, ref } from 'vue'
import { type Config, api, resultText } from '@/api'
import { busy, current, refresh, notify, errorText, changed, autorunDraft } from '@/state'
import { dirty, errorField, FieldError, fieldTab, prepareSave, type Tab, type SettingsPage } from '@/settings'
import Detection from './Detection.vue'
import Rules from './Rules.vue'
import System from './System.vue'
import Icon from '@/components/icons/Icon.vue'

const props = defineProps<{ page: SettingsPage; config: Config }>()
const tab = ref<Tab>('connectivity')
const form = ref<HTMLFormElement>()
const failure = ref('')
const reloading = ref(false)

async function locate(field: string, message: string) {
  failure.value = message
  if (props.page === 'detection') tab.value = fieldTab(field) ?? tab.value
  await nextTick()
  const element = form.value?.querySelector<HTMLElement>(`[name="${field}"]`)
  element?.focus()
  element?.scrollIntoView({ block: 'center' })
}
async function save(runNow: boolean) {
  if (busy.value || reloading.value || !dirty(props.page)) return
  failure.value = ''
  const invalid = form.value?.querySelector<HTMLInputElement>('[name]:invalid')
  if (invalid) return locate(invalid.name, invalid.validationMessage)
  busy.value = true
  try {
    const { body, accept } = prepareSave(props.page, runNow, props.config)
    const result = await api('config', 'PUT', body)
    if (!result.ok) throw new Error(result.error || '设置保存失败')
    accept()
    notify(resultText(result, '设置已保存'))
    await refresh()
  } catch (error) {
    const message = errorText(error)
    const field = error instanceof FieldError ? error.field : errorField(props.page, message)
    if (!form.value) notify(`设置保存失败，${message}`, 'error')
    else if (field) await locate(field, message)
    else failure.value = message
  } finally {
    busy.value = false
  }
}
async function reload() {
  if (changed(props.page) && !window.confirm('放弃当前页面未保存的修改？其他页面的草稿会保留。')) return
  reloading.value = true
  if (await refresh(props.page)) {
    failure.value = ''
    notify('已重新载入本页配置', 'info')
  }
  reloading.value = false
}
</script>
<template>
  <div class="page-title">
    <h1>{{ current.label }}</h1>
    <button class="btn btn-secondary" :disabled="busy || reloading" @click="reload">
      <Icon name="refresh" size="sm" />{{ changed(page) ? '放弃本页修改' : '重新载入' }}
    </button>
  </div>
  <form ref="form" novalidate autocomplete="off" @submit.prevent="save(false)">
    <fieldset :disabled="reloading" class="min-w-0 space-y-5">
      <Detection v-if="page === 'detection'" v-model:tab="tab" :config="config" />
      <Rules v-else-if="page === 'rules'" :config="config" />
      <System v-else :config="config" />
    </fieldset>
    <div class="save-bar" :class="{ pending: dirty(page) || failure }">
      <p v-if="failure" class="alert w-full" role="alert">{{ failure }}</p>
      <span class="hint inline-flex items-center gap-2">
        <i v-if="changed(page)" class="dirty-dot"></i>
        {{ page === 'system' && autorunDraft != null ? '开机启动需单独保存' : dirty(page) ? '本页有未保存的修改' : '本页设置已同步' }}
      </span>
      <div class="actions">
        <button class="btn btn-secondary" type="submit" :disabled="busy || reloading || !dirty(page)">仅保存</button>
        <button class="btn btn-primary" type="button" :disabled="busy || reloading || !dirty(page)" @click="save(true)">
          <Icon name="run" size="sm" />保存并立即执行
        </button>
      </div>
    </div>
  </form>
</template>
