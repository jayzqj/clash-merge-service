// ==UserScript==
// @name         MCII 跟随来源查重
// @namespace    __ORIGIN__
// @version      2.0.0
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
  const storage = base + 'readonly'
  function summary() {
    return new Promise((resolve, reject) => {
      const fail = () => reject(new Error('服务器查重失败，请检查查重码或网络'))
      GM_xmlhttpRequest({
        url: base + 'summary', method: 'GET', anonymous: true, redirect: 'error', timeout: 12000,
        headers: { Authorization: 'Bearer ' + GM_getValue(storage, '') },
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
  GM_registerMenuCommand('配置查重码', () => {
    const key = prompt('粘贴管理页「订阅源 → MCII 查重」的只读查重码，留空停用。')
    if (key == null) return
    if (key.trim() && !/^[a-f0-9]{64}$/.test(key.trim())) return alert('查重码格式不正确')
    GM_setValue(storage, key.trim())
    if (key.trim()) summary().then(result => alert('查重已开启，服务器共有 ' + result.items.length + ' 个来源')).catch(error => alert(error.message))
  })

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
        const [id, result] = await Promise.all([identify(card, name), summary()])
        const found = result.items.find(item => String(item.source_id) === String(id))
        warning = (found?.owners || []).map(owner => `【${owner}】已经包含了「${name}」订阅源（#${id}）`).join('\n')
        if (result.missing) warning += `\n还有 ${result.missing} 个订阅未配置或刷新失败，查重不完整。`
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
