import { expect, it, vi } from 'vitest'
import script from '../../app/static/follow.user.js?raw'

it('跟随前只查汇总，按 ID 区分同名来源，允许取消或继续', async () => {
  document.body.innerHTML = `<article class="gallery-card"><header><strong>订阅</strong><small>yuanyuan</small></header><button>跟随来源</button></article>`
  const button = document.querySelector('button')
  const follow = vi.fn()
  button.addEventListener('click', follow)
  const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true)
  const fetch = vi.fn(async () => ({ ok: true, json: () => ({
    items: [{ id: 7, name: '订阅', provider_name: 'yuanyuan' }], total: 1
  }) }))
  const items = [{ source_id: 7, name: '订阅', owners: ['甲'] }, { source_id: 8, name: '订阅', owners: ['乙'] }]
  const request = vi.fn(options => options.onload({ status: 200, responseText: JSON.stringify({ items, missing: 0 }) }))
  const install = new Function('GM_registerMenuCommand', 'GM_getValue', 'GM_xmlhttpRequest', 'fetch', 'confirm', script)
  install(vi.fn(), () => 'readonly', request, fetch, confirm)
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
})
