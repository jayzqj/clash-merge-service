<script setup lang="ts">
import { computed } from 'vue'
import type { Config } from '@/api'
import { draft } from '@/settings'
import OptionRow from '@/components/OptionRow.vue'
import Icon from '@/components/icons/Icon.vue'

defineProps<{ config: Config }>()
const intervalHours = computed({
  get: () => Number(draft.interval_seconds || 0) / 3600,
  set: value => { draft.interval_seconds = Math.round(Number(value || 0) * 3600) }
})
</script>
<template>
  <section class="panel block-panel">
    <h2><Icon name="clock" />执行计划<span class="badge neutral">北京时间</span></h2>
    <div class="fields triple">
      <label class="field">执行间隔（小时）
        <input v-model.number="intervalHours" type="number" name="interval_hours" :min="(config.min_interval_seconds || 300) / 3600" max="24" step="any" required />
      </label>
      <label class="field">每天开始时间<input v-model="draft.execution_start" name="execution_start" type="time" required /></label>
      <label class="field">每天结束时间<input v-model="draft.execution_end" name="execution_end" type="time" required /></label>
    </div>
    <p class="hint mt-3">时段仅限制自动任务的启动，手动执行不受限制。已开始的任务会继续执行。间隔 {{ ((config.min_interval_seconds || 300) / 3600).toFixed(2) }}–24 小时。开始晚于结束表示跨天，全天执行可填 00:00 至 23:59。</p>
  </section>
  <section class="panel block-panel">
    <h2><Icon name="bell" />通知设置</h2>
    <OptionRow v-model="draft.notify_enabled" label="企业微信通知" name="notify_enabled">
      成功和失败都会发送通知。{{ config.wechat_webhook ? '已配置 Webhook。' : '尚未配置 Webhook。' }}
    </OptionRow>
    <label class="field mt-4">企业微信 Webhook
      <input v-model="draft.wechat_webhook" name="wechat_webhook" type="url" pattern="https://.+" maxlength="2048" spellcheck="false" placeholder="填写 HTTPS 地址，留空保持不变" />
    </label>
  </section>
  <section class="panel block-panel">
    <h2><Icon name="download" />订阅与规则下载</h2>
    <div class="fields">
      <label class="field">下载代理
        <input v-model="draft.fetch_proxy_url" name="fetch_proxy_url" type="url" maxlength="2048" pattern="https?://.+" placeholder="http://127.0.0.1:7897" />
        <small>留空使用服务环境代理，不影响节点检测链路。</small>
      </label>
      <label class="field">订阅地址最少节点数
        <input v-model="draft.min_nodes_per_subscription" name="min_nodes_per_subscription" type="number" required min="0" max="5000" />
        <small>少于该数量视为拉取失败。0 表示不限制，直接导入的节点不受影响。</small>
      </label>
    </div>
    <OptionRow v-model="draft.fetch_direct_fallback" name="fetch_direct_fallback" label="代理失败后直连重试">仅用于下载订阅和规则。</OptionRow>
  </section>
  <section class="panel block-panel">
    <h2><Icon name="report" />决策记录保留</h2>
    <div class="fields">
      <label class="field">保留历史决策批次数
        <input v-model.number="draft.decision_retention_runs" name="decision_retention_runs" type="number" min="5" max="200" step="1" required />
        <small>范围 5–200 轮（默认 30 轮）。超出保留数量的历史观测与决策快照会在批次完成后自动裁剪。</small>
      </label>
    </div>
  </section>
</template>
