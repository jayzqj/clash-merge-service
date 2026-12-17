import { expect, it, vi } from 'vitest'
import { createApp } from 'vue'
import script from '../../app/static/follow.user.js?raw'

it('跟随前只查汇总，按 ID 区分同名来源，允许取消或继续', async () => {
  document.body.innerHTML = '<div id="app"></div>'
  const rows = [8, 7].map(id => ({ id, name: '订阅', provider_name: 'yuanyuan' }))
  const app = createApp({
    data: () => ({ rows }),
    template: `<section class="source-gallery"><div class="gallery-grid">
      <article v-for="row in rows" :key="row.id" class="gallery-card">
        <header><strong>{{ row.name }}</strong><small>{{ row.provider_name }}</small></header><button>跟随来源</button>
      </article></div></section>`
  })
  app.mount('#app')
  const [other, button] = document.querySelectorAll('button')
  const follow = vi.fn()
  button.addEventListener('click', follow)
  const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true)
  const fetch = vi.fn()
  const items = [{ source_id: 7, name: '订阅', owners: ['甲'] }, { source_id: 8, name: '订阅', owners: ['乙'] }]
  const request = vi.fn(options => options.onload({ status: 200, responseText: JSON.stringify({ items, missing: 0 }) }))
  const install = new Function('GM_registerMenuCommand', 'GM_getValue', 'GM_xmlhttpRequest', 'fetch', 'confirm', 'unsafeWindow', script)
  const page = { document }
  let storedKey = null
  const skip = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true)
  install(vi.fn(), () => storedKey, request, fetch, message => storedKey ? confirm(message) : skip(message), page)
  button.click()
  expect(skip).toHaveBeenCalledWith(expect.stringContaining('尚未配置查重码'))
  expect(follow).not.toHaveBeenCalled()
  storedKey = ''
  button.click()
  expect(skip).toHaveBeenLastCalledWith(expect.stringContaining('查重已停用'))
  expect(follow).toHaveBeenCalledTimes(1)
  follow.mockClear()
  storedKey = 'readonly'
  expect(request).not.toHaveBeenCalled()
  button.click()
  await vi.waitFor(() => expect(confirm).toHaveBeenCalledTimes(1))
  expect(confirm.mock.calls[0][0]).toContain('【甲】已经包含了「订阅」订阅源')
  expect(confirm.mock.calls[0][0]).not.toContain('乙')
  expect(follow).not.toHaveBeenCalled()
  button.click()
  await vi.waitFor(() => expect(follow).toHaveBeenCalledTimes(1))
  items.shift()
  button.click()
  await vi.waitFor(() => expect(follow).toHaveBeenCalledTimes(2))
  expect(confirm).toHaveBeenCalledTimes(2)
  expect(request).toHaveBeenCalledWith(expect.objectContaining({ method: 'GET', url: '__ORIGIN__/api/mcii/summary' }))
  page.document = { getElementById: () => null }
  const key = 'np-cache:v1:u1:/sources/catalog?page=2&sort=new'
  sessionStorage.setItem(key, JSON.stringify({ at: Date.now(), data: { items: rows } }))
  other.click()
  await vi.waitFor(() => expect(confirm).toHaveBeenCalledTimes(3))
  expect(confirm.mock.calls[2][0]).toContain('【乙】已经包含了「订阅」订阅源（#8）')
  sessionStorage.removeItem(key)
  other.click()
  expect(confirm.mock.calls[3][0]).toContain('未完成查重')
  expect(fetch).not.toHaveBeenCalled()
  app.unmount()
})
