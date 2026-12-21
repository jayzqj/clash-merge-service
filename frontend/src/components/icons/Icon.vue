<script setup lang="ts">
withDefaults(defineProps<{ name: string; size?: string }>(), { size: 'md' })
const paths: Record<string, string> = {
  merge: 'M5 4.5a2 2 0 1 0 4 0a2 2 0 0 0-4 0 M7 6.5v11M5 19.5a2 2 0 1 0 4 0a2 2 0 0 0-4 0M7 9c0 4 10 2 10 8.5M15 19.5a2 2 0 1 0 4 0a2 2 0 0 0-4 0',
  link: 'M9 15l6-6M10 6l2-2a5.66 5.66 0 0 1 8 8l-2 2M14 18l-2 2a5.66 5.66 0 0 1-8-8l2-2',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  nodes: 'M12 4.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5ZM5.5 15a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5ZM18.5 15a2.5 2.5 0 1 0 0 5a2.5 2.5 0 0 0 0-5ZM10.4 8.9l-3.6 6.5M13.6 8.9l3.6 6.5M8 17.5h8',
  sliders: 'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h6m4 0h8M7 6a2 2 0 1 0 4 0a2 2 0 1 0-4 0M14 12a2 2 0 1 0 4 0a2 2 0 1 0-4 0M9 18a2 2 0 1 0 4 0a2 2 0 1 0-4 0',
  report: 'M6 3h9l4 4v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM14 3v5h5M9 16v-2m3 2v-5m3 5v-3',
  gear: 'M10 2h4l.6 2.4 2.4 1.4 2.4-.6 2 3.5-1.8 1.9v2.8l1.8 1.9-2 3.5-2.4-.6-2.4 1.4L14 22h-4l-.6-2.4L7 18.2l-2.4.6-2-3.5 1.8-1.9v-2.8L2.6 8.7l2-3.5 2.4.6 2.4-1.4zM9 12a3 3 0 1 0 6 0a3 3 0 1 0-6 0',
  sidebar: 'M3 4h18v16H3zM9 4v16',
  refresh: 'M20 4v5h-5M4 20v-5h5M4.3 9A8 8 0 0 1 20 9M3.9 15A8.2 8.2 0 0 0 20 15',
  monitor: 'M2 4h20v13H2zM8 21h8m-4-4v4',
  server: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.1M7 17h.1',
  clock: 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 7v5l3 2',
  layers: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  run: 'M6 4.5Q6 3 7.5 4l12 7q1.5 1 0 2l-12 7Q6 21 6 19.5Z',
  copy: 'M9 8h10a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2ZM4 15H3V4q0-1 1-1h10v2',
  shield: 'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM9 12l2 2 4-5',
  plus: 'M5 12h14M12 5v14',
  book: 'M12 6C9 4 6 4 2 5v14q5-2 10 0 5-2 10 0V5q-6-1.5-10 1v13',
  eye: 'M2 12q10-15 20 0-10 15-20 0M9 12a3 3 0 1 0 6 0a3 3 0 1 0-6 0',
  edit: 'M14 5l5 5M4 16 17 3l4 4L8 20l-5 1z',
  delete: 'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
  finished: 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M8 12l3 3 5-6',
  download: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
  bell: 'M5 17h14l-1-3V9a6 6 0 0 0-12 0v5zM10 20q2 2 4 0',
  check: 'm5 12 4 4L19 6',
  x: 'm6 6 12 12M6 18 18 6',
  menu: 'M4 6h16M4 12h16M4 18h16',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  globe: 'M3 12h18M12 3c6 5 6 13 0 18-6-5-6-13 0-18',
  users: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M16 4a4 4 0 0 1 0 8M22 21v-2a4 4 0 0 0-3-4',
  settings:
    'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2',
  search: 'M21 21l-5-5M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14',
  chat: 'M21 12a8 8 0 0 1-11.6 7.1L3 21l1.9-6.4A8 8 0 1 1 21 12z',
  send: 'M22 2 11 13M22 2l-7 20-4-9-9-4z',
  sun: 'M12 3v2M12 19v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M3 12h2M19 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z',
  moon: 'M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11Z',
  arrowLeft: 'M19 12H5M12 19l-7-7 7-7',
  filter: 'M3 5h18l-7 8v5l-4 2v-7Z',
  chevronDown: 'm6 9 6 6 6-6',
  chevronUp: 'm6 15 6-6 6 6',
  chevronLeft: 'm15 6-6 6 6 6',
  chevronRight: 'm9 6 6 6-6 6'
}
</script>
<template>
  <svg
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.6"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    class="shrink-0"
    :class="size === 'xl' ? 'h-12 w-12' : size === 'sm' ? 'h-4 w-4' : 'h-5 w-5'"
  >
    <circle v-if="name === 'globe'" cx="12" cy="12" r="9" />
    <circle v-if="name === 'users'" cx="9" cy="7" r="4" />
    <path :d="paths[name] || 'M12 8v4M12 16h.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18'" />
  </svg>
</template>
