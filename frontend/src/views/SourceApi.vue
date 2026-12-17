<script setup lang="ts">
import { computed } from 'vue'
import type { Config } from '@/api'
import { copyText } from '@/state'
import BaseDialog from '@/components/common/BaseDialog.vue'

const props = defineProps<{ config: Config }>()
defineEmits<{ close: [] }>()
const ready = computed(() => /^[A-Za-z0-9_-]{32,128}$/.test(props.config.subscription_api_auth?.cookie_value || ''))
const origin = location.origin
const intro = computed(() => [
  `服务地址 ${origin}。${props.config.desktop.enabled ? '桌面版仅限本机访问。' : ''}`,
  '两个接口均使用固定 Cookie 鉴权，无需 HTTP Basic。示例和下载文档包含当前凭据，请妥善保管。重启服务后凭据仍然有效。',
  '请求必须包含 Content-Type: application/json 和 X-Requested-With: XMLHttpRequest。错误信息由 detail 或 errors 返回。',
  '来源内容决定唯一性。忽略首尾空白和本地配置的 JSON 字段顺序，保留订阅路径、查询参数及令牌。名称和启用状态不影响判重。'
])
const examples = computed(() => {
  const token = ready.value ? props.config.subscription_api_auth.cookie_value : 'SOURCE_API_TOKEN'
  const url = 'https://example.com/sub?token=YOUR_TOKEN'
  return [
    {
      method: 'POST', name: '新增', data: { url, name: '备用订阅' },
      notes: [
        'url 必填，支持 HTTP(S) 订阅链接、分享链接或 Clash YAML/JSON。多个订阅地址按换行或 | 分隔，不能与本地配置混用。批量新增遇到无效或重复来源时整批拒绝。',
        'name 可选，最多 100 字符，批量新增沿用同一名称。新增来源默认启用。run_now 默认 false，仅保存且不变更计划。设为 true 时按手动执行处理，不受时段限制。已有任务运行时不会重复启动。',
        '最多 200 个来源，每条订阅地址最多 2048 字符，输入总长最多 1,048,576 字符，最多 5000 个本地节点。导入时会返回 imported_nodes 和 skipped_entries。'
      ],
      response: { added_subscriptions: 1 }
    },
    {
      method: 'DELETE', name: '删除', data: { url },
      notes: ['url 必填，每次传一个完整来源。本地节点可用原始输入或已保存内容。删除全部匹配的旧记录，仅保存，保持原执行计划。'],
      response: { deleted_subscriptions: 1 }
    }
  ].map(example => ({
    ...example,
    command: [
      `curl --request ${example.method} '${origin}/api/subscriptions'`,
      `  --cookie 'clash_merge_source_auth=${token}'`,
      "  --header 'Content-Type: application/json'",
      "  --header 'X-Requested-With: XMLHttpRequest'",
      `  --data '${JSON.stringify(example.data)}'`
    ].join(' \\\n'),
    reply: JSON.stringify({ ok: true, run_started: false, saved_only: true, ...example.response, next_run: '...' }, null, 2)
  }))
})
const errors = '400 参数、格式、重复或数量错误。401 Cookie 无效。403 请求头缺失或来源校验失败。404 来源不存在。503 凭据不可用。'
function download() {
  const text = ['# 订阅源接口文档', ...intro.value, ...examples.value.flatMap(example => [
    `## ${example.name} · ${example.method} /api/subscriptions`, ...example.notes,
    '```bash\n' + example.command + '\n```', '```json\n' + example.reply + '\n```'
  ]), '## 错误响应', errors].join('\n\n')
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }))
  link.download = 'subscription-api.md'
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
</script>
<template>
  <BaseDialog :show="true" title="订阅源接口文档" width="wide" @close="$emit('close')">
    <div class="space-y-3">
      <p v-for="line in intro" :key="line">{{ line }}</p>
      <template v-for="example in examples" :key="example.method">
        <div class="split">
          <h3>{{ example.name }} · {{ example.method }} /api/subscriptions</h3>
          <button class="text-link" :disabled="!ready" @click="copyText(example.command)">复制{{ example.name }}示例</button>
        </div>
        <p v-for="note in example.notes" :key="note">{{ note }}</p>
        <pre class="code">{{ example.command }}</pre>
        <details><summary>成功响应示例</summary><pre class="code">{{ example.reply }}</pre></details>
      </template>
      <h3>错误响应</h3><p>{{ errors }}</p>
    </div>
    <template #footer>
      <button class="btn btn-secondary" @click="$emit('close')">关闭</button>
      <button class="btn btn-primary" :disabled="!ready" @click="download">下载 Markdown</button>
    </template>
  </BaseDialog>
</template>
