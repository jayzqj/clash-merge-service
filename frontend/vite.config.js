import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  define: { 'process.env.NODE_ENV': JSON.stringify(process.env.NODE_ENV || 'production') },
  build: {
    lib: { entry: 'src/main.ts', name: 'ClashMerge', formats: ['iife'], fileName: () => 'admin.js' },
    cssCodeSplit: false,
    target: 'es2020'
  },
  test: { environment: 'jsdom' }
})
