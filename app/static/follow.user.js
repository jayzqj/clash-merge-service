// ==UserScript==
// @name         MCII 跟随来源查重
// @namespace    __ORIGIN__
// @version      2.1.1
// @match        https://proxy.mcii.cc/*
// @connect      __HOST__
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_registerMenuCommand
// @grant        unsafeWindow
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
  GM_registerMenuCommand('配置查重码', () => {
    const key = prompt('粘贴管理页「订阅源 → MCII 查重」的只读查重码，留空停用。')
    if (key == null) return
    if (key.trim() && !/^[a-f0-9]{64}$/.test(key.trim())) return alert('查重码格式不正确')
    GM_setValue(storage, key.trim())
    if (!key.trim()) return alert('查重码已清除，查重已停用。')
    summary().then(result => alert('查重已开启，服务器共有 ' + result.items.length + ' 个来源')).catch(error => alert(error.message))
  })

  function sourceId(card) {
    if (!card) return
    const stack = [unsafeWindow.document.getElementById('app')?._vnode]
    while (stack.length) {
      const node = stack.pop()
      if (!node) continue
      if (node.type === 'article' && node.el === card && /^[1-9]\d*$/.test(node.key)) return String(node.key)
      if (node.component) stack.push(node.component.subTree)
      else if (node.suspense) stack.push(node.suspense.activeBranch)
      else if (Array.isArray(node.children)) stack.push(...node.children)
    }
    return catalogId(card)
  }
  function catalogId(card) {
    const cards = Array.from(card.parentElement.querySelectorAll(':scope > article.gallery-card'))
    const index = cards.indexOf(card)
    const compact = !!card.closest('.source-gallery.compact')
    const ids = new Set()
    try {
      for (const key of Object.keys(sessionStorage)) {
        if (!/^np-cache:v1:(?:u\d+|guest):\/sources\/catalog\?/.test(key)) continue
        const { at, data } = JSON.parse(sessionStorage.getItem(key))
        if (!(Date.now() - at < 1800000) || !Array.isArray(data?.items)) continue
        const rows = compact ? data.items.filter(row => row.fresh) : data.items
        if (rows.length !== cards.length || !rows.every((row, pos) =>
          row.name?.trim() === cards[pos].querySelector('header strong')?.textContent.trim() &&
          (row.provider_name || row.provider_username || '提供方').trim() === cards[pos].querySelector('header small')?.textContent.trim()
        )) continue
        const id = rows[index]?.source_id ?? rows[index]?.id
        if (/^[1-9]\d*$/.test(id)) ids.add(String(id))
      }
    } catch { return }
    if (ids.size === 1) return [...ids][0]
  }
  const pending = new WeakSet()
  const approved = new WeakSet()
  document.addEventListener('click', async event => {
    const button = event.target.closest?.('button')
    if (!button || approved.has(button)) return
    if (!/跟随来源|已单选\s*\d+/.test(button.textContent)) return
    const key = GM_getValue(storage, null)
    if (!key) {
      const reason = key === '' ? '查重码已清除，查重已停用。' : '尚未配置查重码。'
      if (!confirm(`${reason}本次未检查重复来源。\n请在油猴菜单选择「配置查重码」。\n\n仍要跳过查重，直接跟随吗？`)) {
        event.preventDefault()
        event.stopImmediatePropagation()
      }
      return
    }
    const card = button.closest('article.gallery-card')
    const name = card?.querySelector('header strong')?.textContent.trim()
    event.preventDefault()
    event.stopImmediatePropagation()
    if (pending.has(button)) return
    pending.add(button)
    try {
      const id = sourceId(card)
      let warning = ''
      try {
        if (!id) throw new Error('没有读到当前卡片的来源 ID，请刷新来源列表后重试。')
        const result = await summary()
        const found = result.items.find(item => String(item.source_id) === String(id))
        warning = (found?.owners || []).map(owner => `【${owner}】已经包含了「${name}」订阅源（#${id}）`).join('\n')
        if (result.missing) warning += `\n有 ${result.missing} 个订阅刷新失败，查重结果可能已过期。`
      } catch (error) { warning = '未完成查重。' + error.message }
      if (!button.isConnected || button.disabled || button.textContent.includes('已跟随') ||
          button.closest('article.gallery-card') !== card || sourceId(card) !== id ||
          card?.querySelector('header strong')?.textContent.trim() !== name) return
      if (warning && !confirm(warning.trim() + '\n\n仍要跟随吗？')) return
      approved.add(button)
      button.click()
    } finally {
      approved.delete(button)
      pending.delete(button)
    }
  }, true)
})()
