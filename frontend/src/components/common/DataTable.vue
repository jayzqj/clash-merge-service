<!-- Adapted from Wei-Shaw/sub2api frontend/src/components/common/DataTable.vue @ f53641e53c8da5efd959595c1eac696bdc0a3a57; LGPL-3.0. See THIRD_PARTY.md. -->
<script setup lang="ts" generic="T extends object">
defineProps<{ columns: { key: string; label: string }[]; data: T[]; loading?: boolean }>()
function value(row: T, key: string) {
  return (row as Record<string, unknown>)[key]
}
</script>
<template>
  <div v-if="loading" class="flex justify-center p-12" role="status">正在读取…</div>
  <div v-else-if="!data.length" class="empty"><slot name="empty">暂无数据</slot></div>
  <div v-else class="data-table">
    <table class="w-full text-left text-sm">
      <thead class="bg-gray-50 text-xs text-gray-500">
        <tr>
          <th v-for="column in columns" :key="column.key" class="whitespace-nowrap px-5 py-3 font-medium">
            {{ column.label }}
          </th>
        </tr>
      </thead>
      <tbody class="divide-y divide-gray-100">
        <tr
          v-for="(row, index) in data"
          :key="String(value(row, 'id') ?? index)"
          class="hover:bg-gray-50/60"
        >
          <td v-for="column in columns" :key="column.key" :data-label="column.label" class="px-5 py-4 align-middle">
            <slot :name="`cell-${column.key}`" :row="row" :value="value(row, column.key)">{{
              value(row, column.key) ?? '—'
            }}</slot>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
