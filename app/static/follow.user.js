// ==UserScript==
// @name         MCII 跟随来源查重
// @namespace    __ORIGIN__
// @version      1.0.0
// @match        https://proxy.mcii.cc/*
// @connect      __HOST__
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_registerMenuCommand
// @noframes
// ==/UserScript==

(() => {
  'use strict'
  const base = '__ORIGIN__/api/mcii/'
  const storage = base + 'key'
  function request(path, data) {
    return new Promise((resolve, reject) => {
      const fail = () => reject(new Error('服务器查重失败，请检查同步码或网络'))
      GM_xmlhttpRequest({
        url: base + path, method: data ? 'POST' : 'GET', anonymous: true, redirect: 'error', timeout: 12000,
        headers: { Authorization: 'Bearer ' + GM_getValue(storage, ''), 'X-Requested-With': 'XMLHttpRequest', 'Content-Type': 'application/json' },
        data: data ? JSON.stringify(data) : undefined,
        onload(response) {
          if (response.status !== 200) return fail()
          try { resolve(JSON.parse(response.responseText)) } catch { fail() }
        }, onerror: fail, ontimeout: fail
      })
    })
  }
  async function site(path) {
    const response = await fetch('/api/v1/' + path, { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000) })
    if (!response.ok) throw new Error('请确认 MCII 已登录')
    return response.json()
  }
  async function snapshot(item) {
    const url = new URL(item.url, location.origin)
    if (url.origin !== location.origin || !item.url) throw new Error('订阅地址无法匹配')
    url.searchParams.delete('format')
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(url.pathname + url.search))
    const fingerprint = Array.from(new Uint8Array(bytes), value => value.toString(16).padStart(2, '0')).join('')
    const names = new Map((item.follow_details || []).map(row => [Number(row.source_id), row.name]))
    const ids = new Set([...(item.follow_source_ids || []).map(Number), ...names.keys()])
    return { fingerprint, follows: Array.from(ids, source_id => ({ source_id, name: names.get(source_id) || `来源 #${source_id}` })) }
  }
  async function sync() {
    const data = await site('subscriptions')
    const items = await Promise.all(data.items.map(snapshot))
    const result = await request('sync', items)
    return `已同步 ${items.length} 条，匹配本服务 ${result.matched} 条订阅`
  }
  function manual() { sync().then(message => alert(message)).catch(error => alert(error.message)) }
  GM_registerMenuCommand('配置同步码', () => {
    const key = prompt('粘贴管理页「订阅源 → MCII 同步」的同步码。留空可停用同步。')
    if (key == null) return
    if (key.trim() && !/^[a-f0-9]{64}$/.test(key.trim())) return alert('同步码格式不正确')
    GM_setValue(storage, key.trim())
    if (key.trim()) manual()
  })
  GM_registerMenuCommand('立即同步跟随来源', manual)
  function auto() {
    if (GM_getValue(storage, '') && !document.hidden) sync().catch(error => console.warn('MCII 同步未完成', error.message))
  }
  auto()
  window.addEventListener('focus', auto)
  setInterval(auto, 120000)

  async function identify(card, name) {
    const provider = card.querySelector('header small')?.textContent.trim()
    const matches = new Set()
    for (let page = 1; page <= 5; page++) {
      const params = new URLSearchParams({ page, page_size: 12, sort: 'recommend', q: name })
      const data = await site('sources/catalog?' + params)
      const rows = data.items || data.sources
      for (const row of rows) {
        if (row.name === name && (!provider || provider === (row.provider_name || row.provider_username || '提供方'))) matches.add(row.id)
      }
      if (page * 12 >= data.total || rows.length < 12) {
        if (matches.size === 1) return [...matches][0]
        break
      }
    }
    throw new Error('无法唯一确定来源 ID')
  }
  const pending = new WeakSet()
  const approved = new WeakSet()
  document.addEventListener('click', async event => {
    const button = event.target.closest?.('button')
    if (!button || approved.has(button) || !GM_getValue(storage, '')) return
    if (/保存组合|保存修改/.test(button.textContent)) setTimeout(auto, 2000)
    if (!/跟随来源|已单选\s*\d+/.test(button.textContent)) return
    const card = button.closest('article.gallery-card')
    const name = card?.querySelector('header strong')?.textContent.trim()
    event.preventDefault()
    event.stopImmediatePropagation()
    if (pending.has(button)) return
    pending.add(button)
    try {
      let warning = ''
      try {
        if (!name) throw new Error('无法读取来源卡片')
        const id = await identify(card, name)
        const result = await request('check/' + encodeURIComponent(id))
        warning = result.owners.map(owner => `【${owner}】已经包含了「${name}」订阅源（#${id}）`).join('\n')
        if (result.missing) warning += `\n还有 ${result.missing} 个订阅未同步，查重不完整。`
      } catch (error) { warning = '未完成查重。' + error.message }
      if (warning && !confirm(warning.trim() + '\n\n仍要跟随吗？')) return
      if (!button.isConnected || button.disabled || button.textContent.includes('已跟随') || card?.querySelector('header strong')?.textContent.trim() !== name) return
      approved.add(button)
      button.click()
    } finally {
      approved.delete(button)
      pending.delete(button)
    }
  }, true)
})()
