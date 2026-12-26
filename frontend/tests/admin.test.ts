import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { nextTick } from 'vue'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App.vue'
import { busy, changed, current, links, parseHash, refresh, routeQuery, setTheme, status, syncHash, THEME_STORAGE_KEY, theme, toasts, toggleTheme } from '@/state'
import { dirty, draft, prepareSave, updateSettings } from '@/settings'
import { fixture, idle, json } from './fixtures'

let wrapper: VueWrapper
let config: ReturnType<typeof fixture>
const request = vi.fn()
const submit = vi.fn()
const manualNotice = '本次手动执行已跳过时段限制，自动任务仍只在北京时间 07:00–23:59 启动。'

async function visit(page: typeof links[number]['id']) {
  current.value = links.find(link => link.id === page)!
  routeQuery.value = {}
  await nextTick()
  await vi.waitFor(() => {
    expect(wrapper.get('#content').element.children.length).toBeGreaterThan(0)
  }, { timeout: 4000 })
  await flushPromises()
  await nextTick()
}

async function click(label: string) {
  const button = [...document.querySelectorAll('button')].find(item => item.textContent?.trim() === label)
  expect(button, label).toBeDefined()
  button!.click()
  await flushPromises()
}

function input(selector: string, value: string) {
  const element = document.querySelector<HTMLInputElement>(selector)!
  element.value = value
  element.dispatchEvent(new Event('input', { bubbles: true }))
}

beforeEach(async () => {
  config = fixture()
  for (const page of ['detection', 'system', 'rules'] as const) updateSettings(config, page)
  current.value = links[0]
  routeQuery.value = {}
  busy.value = false
  toasts.value = []
  submit.mockReset().mockImplementation(() => json({ ok: true, saved_only: true }))
  request.mockReset().mockImplementation((path: string, init: RequestInit) => {
    if (init.method !== 'GET') return submit(path, init.method, init.body && JSON.parse(String(init.body)))
    if (path === '/api/config?summary=true') return json(config)
    if (path === '/api/status?summary=true') return json(idle())
    const source = config.subscriptions.find(item => path === `/api/subscriptions/${item.id}`)
    return source ? json(source) : json({ detail: 'not found' }, 404)
  })
  vi.stubGlobal('fetch', request)
  vi.stubGlobal('scrollTo', vi.fn())
  HTMLElement.prototype.scrollIntoView = vi.fn()
  wrapper = mount(App, { attachTo: document.body })
  await flushPromises()
})

afterEach(() => {
  wrapper.unmount()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('评分录入 API 文档', () => {
  it('评分缓存可打开独立文档，示例携带评分 Token 并说明生效时机', async () => {
    await visit('score-cache')
    await click('API 文档')
    const dialog = document.querySelector('[role="dialog"]')!
    expect(dialog.querySelector('.modal-title')?.textContent).toContain('IPPure 评分录入 API')
    const examples = Array.from(dialog.querySelectorAll('pre.code')).map(item => item.textContent || '')
    expect(examples).toHaveLength(2)
    for (const command of examples) {
      expect(command).toContain('/api/ippure-scores')
      expect(command).toContain('X-IPPure-Ingest-Token: ' + config.score_ingest_api_auth.token)
      expect(command).toContain('X-Requested-With: XMLHttpRequest')
      expect(command).toContain('updated_at')
      expect(command).not.toContain('clash_merge_source_auth')
    }
    expect(examples[1]).toContain('"score":0')
    expect(dialog.textContent).toContain('出口 IP')
    expect(dialog.textContent).toContain('refresh_on_subscription_pull')
    expect(dialog.textContent).toContain('expires_at')
    expect(dialog.textContent).toContain('下次拉取时检查分数')
    const download = Array.from(dialog.querySelectorAll('button')).find(button => button.textContent?.trim() === '下载 Markdown')
    expect(download?.disabled).toBe(false)
  })
})

describe('MCII 节点管理', () => {
  it('全部托管需确认，并显示当前账号及进度', async () => {
    const account = {id:'1',email:'user@example.org',items:[],valid:true,capacity:200,limit:200,backups:[]}
    const model = {nodes:[],jobs:[],accounts:[account],owners:{},rules:{},migration:{},settings:{times:[]}}
    request.mockResolvedValueOnce(json(model))
    await visit('mcii')
    await click('账号管理')
    const approve = vi.spyOn(window, 'confirm').mockReturnValue(false)
    await click('一键全部托管')
    expect(submit).not.toHaveBeenCalled()
    approve.mockReturnValue(true)
    request.mockResolvedValueOnce(json({})).mockResolvedValueOnce(json({...model,jobs:[{
      mode:'manage-all',batch:['2','1'],status:'running',current:'1',done:{'2':'已托管'},failed:{},warnings:[],progress:{}
    }]}))
    await click('一键全部托管')
    expect(wrapper.text()).toContain('账号进度 1 / 2')
    expect(wrapper.text()).toContain('当前执行 user@example.org')
    expect(wrapper.get('progress').attributes('max')).toBe('2')
  })

  it('来源列只显示首项和剩余数量，点击查看全部同名来源', async () => {
    const sources = [{id:1,name:'示例来源'}, {id:2,name:'示例来源'}, {id:3,name:'末尾来源'}]
    const nodes = [sources, sources.slice(0,1), []].map((items,index) => ({
      country:'US', exit_ip:`192.0.2.${index + 1}`, sources:items
    }))
    request.mockResolvedValueOnce(json({nodes, jobs:[], accounts:[], owners:{}, rules:{}, settings:{times:[]}}))
    await visit('mcii')
    expect(wrapper.findAll('.source-preview').map(button => button.text())).toEqual(['示例来源当前+2','示例来源当前'])
    expect(wrapper.get('tbody').text()).not.toContain('末尾来源')
    await wrapper.get('.source-preview').trigger('click')
    expect(document.querySelectorAll('.source-list li')).toHaveLength(3)
    expect(document.querySelector('.source-list')?.textContent).toContain('末尾来源')
    expect(document.querySelector('.source-list li.primary')?.textContent).toContain('实际归属')
    document.dispatchEvent(new KeyboardEvent('keydown', {key:'Escape'}))
    await nextTick()
    expect(document.querySelector('.source-list')).toBeNull()
  })

  it('显示国家、检测时间、完整同步统计，置顶失效账号并隔离凭据', async () => {
    const account = {id:'1', email:'user@example.org', items:[{id:'22',name:'组合 A',count:2}],
      slots:1, backups:[], used:12, limit:350, capacity:0, valid:true}
    const model = {nodes:[{country:'US', exit_ip:'192.0.2.1', sources:[], last_checked_at:'2026-12-18T10:57:35.123'}],
      jobs:[], accounts:[account,{...account,id:'2',valid:false,email:'old@example.org'}],
      snapshots:{US:'2026-12-18 12:02:01'}, last_sync:'2026-12-18 12:02:03', fetched:{US:3}, owners:{}, rules:{}, migration:{invalid:1},
      settings:{times:[]}, protocols:['ss'], visible_countries:['US'], countries:[{code:'US',name:'美国'}]}
    request.mockResolvedValueOnce(json(model))
    await visit('mcii')
    expect(wrapper.get('thead th:first-child').text()).toBe('节点 / 协议')
    expect(wrapper.get('thead th:nth-child(2)').text()).toBe('国家')
    expect(wrapper.get('tbody td:nth-child(2)').text()).toBe('美国(US)')
    expect(wrapper.get('tbody td:first-child input').attributes('type')).toBe('checkbox')
    expect(wrapper.get('tbody').text()).toContain('2026/12/18 10:57:35')
    expect(wrapper.get('.country-stats').text()).toContain('3 去重前→1 去重后')
    expect(wrapper.text()).toContain('上次同步完成 2026-12-18 12:02:03')
    await wrapper.get('[aria-label="同步统计说明"]').trigger('click')
    expect(wrapper.get('#stats-help').isVisible()).toBe(true)
    expect(wrapper.get('#stats-help').text()).toContain('出口 IP')
    await click('账号管理')
    expect(wrapper.get('.account').text()).toContain('登录失效')
    await click('更新 Cookie')
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('old@example.org')
    input('[role=dialog] textarea','private')
    await click('取消')
    await click('新增账号')
    expect(document.querySelector<HTMLTextAreaElement>('[role=dialog] textarea')?.value).toBe('')
    await click('取消')
    await wrapper.get('.search input').setValue('#1')
    expect(wrapper.findAll('.account')).toHaveLength(1)
    await wrapper.get('.account-actions button').trigger('click')
    expect(wrapper.get('.dropdown').text()).toContain('移除账号')
    await wrapper.get('h1').trigger('pointerdown')
    expect(wrapper.find('.dropdown').exists()).toBe(false)
    await click('管理组合')
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('组合 A')
    expect(submit).not.toHaveBeenCalled()
  })

  it('国家管理统一同步范围，账号展示邮箱和源站实际额度', async () => {
    const model = {nodes: [], jobs: [], accounts: [{id:'1', email:'user@example.org', name:'昵称', items:[],
      backups:[], used:12, limit:350, capacity:338, valid:true}], snapshots: {}, owners: {}, rules: {}, migration: {},
      settings: {times: []}, protocols: ['ss', 'vless'], visible_countries: ['US'],
      countries: [{code: 'US', name: '美国'}, {code: 'DE', name: '德国'}]}
    request.mockResolvedValueOnce(json(model))
    await visit('mcii')
    expect(wrapper.get('select[aria-label="协议"]').text()).toContain('vless')
    expect(wrapper.findAll('.task-action .btn')).toHaveLength(3)
    for (const button of wrapper.findAll('.task-action .task-help button')) {
      const tooltip = wrapper.get(`#${button.attributes('aria-describedby')}`)
      expect(tooltip.text()).toContain('订阅')
      expect(tooltip.isVisible()).toBe(false)
      await button.trigger('click')
      expect(tooltip.isVisible()).toBe(true)
      await button.trigger('click')
      expect(tooltip.isVisible()).toBe(false)
    }
    const icon = wrapper.get('.task-action .task-help')
    await icon.trigger('pointerenter', {pointerType:'mouse'})
    expect(icon.get('[role=tooltip]').isVisible()).toBe(true)
    await icon.trigger('pointerleave')
    expect(icon.get('[role=tooltip]').isVisible()).toBe(false)
    await icon.get('button').trigger('click')
    await wrapper.get('h1').trigger('pointerdown')
    expect(icon.get('[role=tooltip]').isVisible()).toBe(false)
    await icon.get('button').trigger('focus')
    await icon.get('button').trigger('keydown', {key:'Escape'})
    expect(icon.get('[role=tooltip]').isVisible()).toBe(false)
    expect(submit).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('不会立即启动检测')
    expect(wrapper.find('.filters input[type=search], .filters select[aria-label="来源"]').exists()).toBe(false)
    await wrapper.get('.country-trigger').trigger('click')
    expect(wrapper.get('.country-grid').text()).not.toContain('德国')
    expect(wrapper.get('.country-grid button').attributes('aria-pressed')).toBe('true')
    expect(wrapper.get('.country-grid img').attributes('src')).toContain('us.svg')
    await wrapper.get('.country-grid [aria-label="美国(US)"]').trigger('click')
    expect(wrapper.get('.country-trigger').text()).toBe('美国(US)')
    await click('清空')
    expect(wrapper.get('.country-trigger').text()).toBe('国家 / 地区')
    await click('完成')
    expect(wrapper.find('.country-panel').exists()).toBe(false)
    await click('同步设置')
    expect(wrapper.find('.country-trigger').exists()).toBe(false)
    expect(wrapper.text()).toContain('美国(US)')
    expect(wrapper.text()).not.toContain('目标节点数')
    await click('账号管理')
    expect(wrapper.text()).toContain('user@example.org')
    expect(wrapper.text()).not.toContain('昵称')
    expect(wrapper.text()).toContain('12 / 350')
    await click('国家管理')
    await wrapper.get('.country-panel input').setValue('de')
    expect(wrapper.get('.country-grid').text()).toBe('德国')
    await wrapper.get('.country-grid button').trigger('click')
    request.mockResolvedValueOnce(json({})).mockResolvedValueOnce(json({...model, visible_countries:['US','DE']}))
    await click('保存同步范围')
    expect(request).toHaveBeenCalledWith('/api/mcii/manager/visibility', expect.objectContaining({
      method:'POST', body:JSON.stringify({countries:['US','DE']})
    }))
    await click('节点列表')
    await wrapper.get('.country-trigger').trigger('click')
    expect(wrapper.get('.country-grid').text()).toContain('德国')
  })

  it('跨页选择后按出口批量设置规则，筛选保留选择', async () => {
    const nodes = Array.from({length: 41}, (_, index) => ({
      name: `服务器${index}`, exit_ip: `192.0.2.${index}`, country: 'US', sources: [], latency_ms: index
    }))
    const model = {nodes, jobs: [], accounts: [], snapshots: {US:'today'}, owners: {}, rules: {}, migration: {},
      settings: {times: []}, visible_countries: ['US']}
    request.mockResolvedValueOnce(json(model))
    await visit('mcii')
    await click('全选本页')
    await click('下一页')
    await click('全选本页')
    await wrapper.get('select[aria-label="分配状态"]').setValue('yes')
    expect(wrapper.text()).toContain('已选 41')
    request.mockResolvedValueOnce(json({})).mockResolvedValueOnce(json(model))
    await click('强制保留')
    expect(request).toHaveBeenCalledWith('/api/mcii/manager/rules', expect.objectContaining({
      method: 'POST', body: JSON.stringify({ips:nodes.map(node => node.exit_ip), rule:'keep'})
    }))
    await click('同步设置')
    expect(wrapper.text()).toContain('保存同步设置')
  })
})

describe('运行概览与报告', () => {
  it('报告仅展示已启用的出口与纯净度诊断，不渲染已退役的 CF/IG 错误面板', async () => {
    const groups = [{ reason: 'HTTP 429', count: 1 }]
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '10:00',
      purity_error_nodes: 1, purity_error_groups: groups,
      cf_error_nodes: 2, cf_error_groups: groups,
      ig_error_nodes: 3, ig_error_groups: groups
    } }
    await visit('report')
    const panels = wrapper.findAll('.purity-errors')
    expect(panels).toHaveLength(1)
    request.mockResolvedValueOnce(json({ total: 1, page_size: 20, items: [{ name: '纯净度节点' }] }))
    await panels[0].get('.reason').trigger('click')
    await flushPromises()
    expect(request.mock.calls.at(-1)![0]).toContain('metric=purity')
    expect(panels[0].text()).toContain('纯净度节点')
  })

  it('运行概览展示可点击下钻漏斗并锁定批次，exit_dedup 跳转 standby，短任务完成自动刷新漏斗', async () => {
    wrapper.unmount()
    let funnelCount = 0
    request.mockImplementation((path: string, init: RequestInit) => {
      if (init.method !== 'GET') return submit(path, init.method, init.body && JSON.parse(String(init.body)))
      if (path === '/api/config?summary=true') return json(config)
      if (path === '/api/status?summary=true') return json(idle())
      if (path === '/api/runs/latest/funnel') {
        funnelCount++
        return json({
          run_id: `20261220-210000-funnel-${funnelCount}`,
          mode: 'dual_track',
          stages: [
            { stage: 'connectivity', label: '连通性检测', input: 100, kept: 75, rejected: 25 },
            { stage: 'fixed_exit', label: '固定出口验证', input: 75, kept: 60, rejected: 15 },
            { stage: 'exit_dedup', label: '同出口同协议择优', input: 60, kept: 50, rejected: 10 }
          ]
        })
      }
      return json({ detail: 'not found' }, 404)
    })
    wrapper = mount(App, { attachTo: document.body })
    await flushPromises()
    const funnel = wrapper.get('[data-testid="overview-funnel"]')
    expect(funnel.text()).toContain('应用出口属性规则')
    expect(funnel.get('.funnel-list a[href="#nodes?role=rejected&reject_stage=fixed_exit&run_id=20261220-210000-funnel-1"]').text()).toContain('淘汰 15')
    expect(funnel.get('.funnel-list a[href="#nodes?role=standby&run_id=20261220-210000-funnel-1"]').text()).toContain('候补 10')
    expect(funnel.get('a[href="#nodes?role=winner&run_id=20261220-210000-funnel-1"]').text()).toContain('查看已发布主选')
    // 未观测到 running=true 的短任务完成后，finished_at 变化也会刷新漏斗
    status.value = { ...idle(), last_run: { ok: true, started_at: '2026-12-20 21:05:00', finished_at: '2026-12-20 21:05:10' } }
    await flushPromises()
    expect(funnelCount).toBe(2)
    expect(funnel.find('a[href="#nodes?role=winner&run_id=20261220-210000-funnel-2"]').exists()).toBe(true)
  })

  it('按需分页查看评分异常，原始响应只作为文本显示', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '2026-12-13 07:00:00', purity_error_nodes: 21,
      purity_error_groups: [{ reason: '评分接口 · HTTP 503', count: 21 }, { reason: '代理节点 · ProxyError', count: 1 }]
    } }
    await visit('report')
    expect(wrapper.text()).toContain('涉及 21 个节点')
    expect(request.mock.calls.some(([url]) => url.startsWith('/api/purity-errors'))).toBe(false)
    const raw = '<img src=x onerror=alert(1)>出口 192.0.2.1\n原始响应'
    request.mockResolvedValueOnce(json({ total: 21, page_size: 20, items: [{
      name: '节点一', exit_ip: '192.0.2.1', retries: 1, outcome: '采用缓存',
      failures: [{ stage: '请求评分', attempt: 1, reason: '评分接口 · HTTP 503', status: 503,
        error: 'busy', response: raw, retry_after: '30' }]
    }] }))
    await wrapper.get('.purity-errors .reason').trigger('click')
    await flushPromises()
    const params = new URL(request.mock.calls.at(-1)![0], 'https://fixture.invalid').searchParams
    expect(params.get('started_at')).toBe('2026-12-13 07:00:00')
    expect(params.get('reason')).toBe('评分接口 · HTTP 503')
    expect(wrapper.get('.purity-errors pre').text()).toBe(raw)
    expect(wrapper.find('.purity-errors img').exists()).toBe(false)
    expect(wrapper.text()).toContain('重试 1 次')
    expect(wrapper.text()).toContain('采用缓存')
    request.mockResolvedValueOnce(json({ total: 21, page_size: 20, items: [{ name: '节点二' }] }))
    await click('下一页')
    expect(request.mock.calls.at(-1)![0]).toContain('page=2')
    expect(wrapper.text()).toContain('节点二')
    expect(wrapper.text()).toContain('旧报告')
    expect(wrapper.text()).not.toContain(raw)
    status.value = { ...idle(), last_run: { ok: true, started_at: '09:00', purity_error_groups: [] } }
    await nextTick()
    expect(wrapper.text()).toContain('本轮无异常')
    expect(wrapper.text()).not.toContain('节点二')
  })

  it('首页只显示摘要，遮蔽令牌且复制完整地址，未配置时禁用复制', async () => {
    expect(wrapper.findAll('nav a')).toHaveLength(10)
    expect(wrapper.findAll('nav .nav-group-label').map(item => item.text())).toEqual(['运行', '节点', '来源', '策略', '系统'])
    expect(wrapper.get('nav a[href="#nodes"]').text()).toContain('节点与出口')
    expect(wrapper.get('nav a[href="#mcii"]').text()).toContain('MCII')
    expect(wrapper.findAll('.stat-card')).toHaveLength(4)
    expect(wrapper.find('table, form').exists()).toBe(false)
    expect(wrapper.text()).toContain('暂无执行记录')
    expect(wrapper.html()).not.toContain('very-private')
    expect(wrapper.get('[aria-label="复制 v2rayN 订阅地址"]').attributes('disabled')).toBeDefined()
    const writeText = vi.fn()
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    await wrapper.get('[aria-label="复制 Clash 订阅地址"]').trigger('click')
    expect(writeText).toHaveBeenCalledWith(config.subscription_url)
  })

  it('区分上次结果、本轮进度、来源部分失败和重新应用规则', async () => {
    status.value = {
      ...idle(), running: true,
      current_run: { phase: '检测中', completed_units: 23, total_units: 50, elapsed_seconds: 10, estimate_basis: '' },
      last_run: { ok: true, started_at: '08:00', proxies_out: 65, sources_failed_count: 1, sources_failed: [{ source: '示例', error: '超时' }] }
    }
    await nextTick()
    expect(wrapper.text()).toContain('46%')
    expect(wrapper.text()).toContain('65')
    expect(wrapper.get('.summary').text()).toContain('部分来源失败')
    expect(wrapper.get('.btn-primary').attributes('disabled')).toBeDefined()
    await visit('report')
    expect(wrapper.text()).toContain('超时')
    status.value = { ...idle(), last_run: { kind: 'reapply', ok: true, started_at: '09:00' } }
    await nextTick()
    expect(wrapper.text()).toContain('本轮未拉取来源')
    expect(wrapper.text()).not.toContain('连通性')
  })

  it('首个节点完成前也能一键终止当前轮次，不请求发布', async () => {
    status.value = { ...idle(), running: true, current_run: {
      phase: '检测中', completed_units: 0, total_units: 100, elapsed_seconds: 1, estimate_basis: '',
      total_nodes: 50, completed_nodes: 0, remaining_nodes: 50, can_cancel: true, run_id: 'round2'
    } }
    await nextTick()
    await click('终止本次任务')
    expect(submit).toHaveBeenCalledWith('/api/run/cancel?run_id=round2', 'POST', undefined)
    expect(submit).toHaveBeenCalledTimes(1)
  })

  it('显示节点进度并在确认前预览提前结束影响，确认后只结束指定轮次', async () => {
    status.value = { ...idle(), running: true, current_run: {
      phase: '评分', completed_units: 80, total_units: 100, elapsed_seconds: 20, estimate_basis: '',
      total_nodes: 50, completed_nodes: 26, remaining_nodes: 24, connectivity_samples: 120, can_finish: true, run_id: 'round1'
    } }
    await nextTick()
    expect(wrapper.text()).toContain('剩余 24 / 50 个节点')
    expect(wrapper.text()).toContain('52%')
    expect(wrapper.get('progress').attributes('value')).toBe('52')
    expect(wrapper.text()).toContain('已采样 120 次')
    submit.mockReturnValueOnce(json({ detail: '预览服务不可用' }, 503))
    await click('提前结束并发布')
    const confirmBtnFail = [...document.querySelectorAll('button')].find(item => item.textContent?.trim() === '确认提前结束') as HTMLButtonElement
    expect(confirmBtnFail.disabled).toBe(true)
    submit.mockReturnValueOnce(json({
      running: true, completed_nodes: 26, total_nodes: 50, skipped_nodes: 24,
      previous_published_proxies: 60, guard_risk: true, warning: '预计输出远低于当前线上节点数'
    }))
    await click('重新获取预览')
    expect(submit).toHaveBeenCalledWith('/api/run/finish-preview', 'POST', undefined)
    expect(document.querySelector('[data-testid="finish-preview-metrics"]')?.textContent).toContain('26 / 50')
    expect(document.querySelector('[role=dialog]')?.textContent).toContain('预计输出远低于当前线上节点数')
    await click('继续检测')
    expect(submit).not.toHaveBeenCalledWith('/api/run/finish?run_id=round1', 'POST', undefined)
    submit.mockReturnValueOnce(json({
      running: true, completed_nodes: 26, total_nodes: 50, skipped_nodes: 24,
      previous_published_proxies: 60, guard_risk: false
    }))
    await click('提前结束并发布')
    await click('确认提前结束')
    expect(submit).toHaveBeenCalledWith('/api/run/finish?run_id=round1', 'POST', undefined)
  })

  it('时段外立即执行只弹出一条带自动时段说明的成功提示', async () => {
    submit.mockReturnValueOnce(json({ ok: true, run_started: true, note: manualNotice }))
    await click('立即执行')
    expect(submit).toHaveBeenCalledWith('/api/run', 'POST', undefined)
    expect(toasts.value).toHaveLength(1)
    expect(toasts.value[0]).toMatchObject({ type: 'success', message: `已启动完整检测。${manualNotice}` })
    expect(document.querySelector('[data-testid=toast-region]')?.textContent).toContain(manualNotice)
  })

  it('时段内执行和已有任务运行时都不显示跳过时段的提示', async () => {
    submit.mockReturnValueOnce(json({ ok: true, run_started: true }))
    await click('立即执行')
    expect(toasts.value[0]).toMatchObject({ type: 'success', message: '已启动完整检测' })
    submit.mockReturnValueOnce(json({ ok: false, error: 'a round is already running' }))
    await click('立即执行')
    expect(toasts.value[1]).toMatchObject({ type: 'error', message: '已有任务在执行' })
  })

  it('动态出口仅在确认后解除对应节点标记', async () => {
    const id = 'a'.repeat(64)
    const result = { page: 1, total: 1, items: [{ id, name: '动态节点甲', protocol: 'http',
      seen: '2026-12-18 22:29:40', marked: '2026-12-18 22:20:00', ips: ['1.1.1.1', '8.8.8.8', '1.1.1.1'],
      ip_sites: { '1.1.1.1': ['https://api.ipify.org', 'https://ipv4.ip.sb/ip'] } }] }
    request.mockImplementation((path: string, init: RequestInit) => init.method === 'GET'
      ? json(result) : submit(path, init.method, JSON.parse(String(init.body))))
    await visit('dynamic-exits')
    expect(wrapper.text()).toContain('动态节点甲')
    expect(wrapper.text()).toContain('8.8.8.8')
    const site = wrapper.get('.dynamic-exits a[href="https://ipv4.ip.sb/ip"]')
    expect(site.attributes('target')).toBe('_blank')
    expect(wrapper.text()).toContain('来源未记录')
    const writeText = vi.fn()
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    await wrapper.get('[aria-label="复制网址 https://ipv4.ip.sb/ip"]').trigger('click')
    await wrapper.get('[aria-label="复制 IP 1.1.1.1"]').trigger('click')
    expect(writeText.mock.calls).toEqual([['https://ipv4.ip.sb/ip'], ['1.1.1.1']])
    expect(wrapper.get('[data-label="出口 IP 数量"]').text()).toBe('2')
    const times = wrapper.get('.dynamic-exits td .whitespace-nowrap')
    expect(times.text()).toContain('2026-12-18 22:29:40')
    expect(times.get('small').text()).toBe('2026-12-18 22:20:00')
    await click('解除标记')
    expect(submit).not.toHaveBeenCalled()
    await click('确认解除')
    expect(submit).toHaveBeenCalledWith('/api/dynamic-exits/clear', 'POST', { scope: 'node', id })
  })

  it('分页查看出口属性与 IPPure 评分，编辑无评分行发 POST，校验整数评分与删除前影响预览', async () => {
    const ip = '192.0.2.7'
    const attrOnlyIp = '192.0.2.8'
    const result = {
      page: 1, size: 20, total: 21, countries: ['JP'],
      items: [
        {
          ip, ip_family: 'ipv4', country: 'JP', sources: ['订阅甲', '订阅乙'], names: ['节点七'],
          score: 0, score_fresh: false, score_checked_at: '2026-12-11T21:43:00+08:00',
          attr_status: 'partial', is_residential: true, is_broadcast: null,
          asn: 2516, as_organization: 'KDDI', updated: '2026-12-13T00:00:00'
        },
        {
          ip: attrOnlyIp, ip_family: 'ipv4', country: 'JP', sources: ['订阅丙'], names: ['无分属性节点'],
          score: null, attr_status: 'valid', is_residential: true, is_broadcast: false,
          asn: 2516, as_organization: 'KDDI', updated: '2026-12-13T00:00:00'
        }
      ]
    }
    request.mockImplementation((path: string, init: RequestInit) => init.method === 'GET'
      ? json(result) : submit(path, init.method, JSON.parse(String(init.body))))
    await visit('score-cache')
    expect(wrapper.get('.scores thead').text()).toContain('IPPure 评分')
    expect(wrapper.get('.scores thead').text()).toContain('出口 IP 属性')
    expect(wrapper.text()).toContain('沿用同一出口 IP 的过期评分')
    const scoreCells = wrapper.findAll('td[data-label="IPPure 评分"]')
    expect(scoreCells[0].text()).toContain('0%')
    expect(scoreCells[0].text()).toContain('已过期')
    expect(scoreCells[0].text()).toContain('2026-12-11 21:43:00 采集')
    expect(scoreCells[1].text()).toBe('无评分')
    expect(wrapper.text()).not.toMatch(/轨道|双轨/)
    expect(wrapper.text()).toContain('节点七')
    expect(wrapper.text()).toContain('订阅甲、订阅乙')
    expect(wrapper.text()).toContain('住宅')
    expect(wrapper.text()).toContain('未知')
    expect(wrapper.text()).not.toContain('CF')
    expect(wrapper.text()).not.toContain('IG')
    await click('下一页')
    expect(request.mock.calls.at(-1)?.[0]).toContain('/api/exit-attributes?')
    expect(request.mock.calls.at(-1)?.[0]).toContain('page=2')
    await wrapper.get('[aria-label="住宅属性筛选"]').setValue('true')
    await wrapper.get('[aria-label="国家或地区"]').setValue('JP')
    await wrapper.get('[aria-label="IPPure 评分阈值"]').setValue('0')
    await wrapper.get('[aria-label="IPPure 评分比较方式"]').setValue('gt')
    await flushPromises()
    const filteredUrl = String(request.mock.calls.at(-1)?.[0])
    expect(filteredUrl).toContain('country=JP')
    expect(filteredUrl).toContain('is_residential=true')
    expect(filteredUrl).toContain('comparison=gt&threshold=0')
    await click('重置筛选')
    expect(request.mock.calls.at(-1)?.[0]).toBe('/api/exit-attributes?page=1&size=20&q=')
    // 已有评分行编辑发 PUT
    const getEditButtons = () => wrapper.findAll('button').filter(btn => btn.text().trim() === '编辑')
    await getEditButtons()[0].trigger('click')
    await flushPromises()
    input('[name=score]', '0')
    await click('保存评分')
    expect(submit).toHaveBeenCalledWith('/api/score-cache', 'PUT', { ip, score: 0 })
    // 无评分的属性独有行编辑发 POST（避免 409），且拒绝留空提交
    await getEditButtons()[1].trigger('click')
    await flushPromises()
    await click('保存评分')
    expect(document.querySelector('[role=dialog] [role=alert]')?.textContent).toContain('0 到 100 之间的整数')
    input('[name=score]', '18')
    await click('保存评分')
    expect(submit).toHaveBeenCalledWith('/api/score-cache', 'POST', { ip: attrOnlyIp, score: 18 })
    await click('新增 IPPure 评分')
    input('[name=ip]', '::1')
    input('[name=score]', '12')
    await click('保存评分')
    expect(submit).toHaveBeenCalledWith('/api/score-cache', 'POST', { ip: '::1', score: 12 })
    // 删除前预览失败时禁用确认按钮，重试成功后允许删除
    submit.mockReturnValueOnce(json({ detail: '预览异常' }, 500))
    const deleteButtons = wrapper.findAll('button').filter(btn => btn.text().trim() === '删除')
    await deleteButtons[0].trigger('click')
    await flushPromises()
    const delConfirmFail = [...document.querySelectorAll('button')].find(item => item.textContent?.trim() === '确认删除') as HTMLButtonElement
    expect(delConfirmFail.disabled).toBe(true)
    submit.mockReturnValueOnce(json({
      scope: 'ip', affected_exits: 1, affected_score_rows: 1, affected_attribute_rows: 1, affected_history_nodes: 2
    }))
    await click('重试预览')
    expect(submit).toHaveBeenCalledWith('/api/exit-attributes/clear-preview', 'POST', { scope: 'ip', ip })
    expect(document.querySelector('[data-testid="row-delete-preview"]')?.textContent).toContain('2')
    submit.mockReturnValueOnce(json({ ok: true, cleared_scores: 1, cleared_attributes: 1, cleared_history: 2 }))
    await click('确认删除')
    expect(submit).toHaveBeenCalledWith('/api/exit-attributes/clear', 'POST', { scope: 'ip', ip })
  })

  it('清理缓存先展示影响预览，确认后清理全部或过期属性，不启动任务也不改上轮报告', async () => {
    status.value = { ...idle(), last_run: { ok: true, started_at: '09:00', cache_hit_nodes: 7, cache_fallback_nodes: 0 } }
    submit.mockReturnValueOnce(json({
      scope: 'all', affected_exits: 5, affected_score_rows: 6, affected_attribute_rows: 5, affected_history_nodes: 3
    }))
    await click('清理缓存')
    expect(submit).toHaveBeenCalledWith('/api/exit-attributes/clear-preview', 'POST', { scope: 'all' })
    expect(document.querySelector('[data-testid="clear-cache-preview"]')?.textContent).toContain('6')
    await click('取消')
    expect(submit).not.toHaveBeenCalledWith('/api/exit-attributes/clear', 'POST', expect.anything())
    await visit('report')
    submit.mockReturnValueOnce(json({
      scope: 'all', affected_exits: 5, affected_score_rows: 6, affected_attribute_rows: 5, affected_history_nodes: 3
    }))
    await click('清理缓存')
    submit.mockReturnValueOnce(json({ ok: true, cleared_scores: 6, cleared_attributes: 5, cleared_history: 3 }))
    await click('确认清理全部')
    expect(submit).toHaveBeenCalledWith('/api/exit-attributes/clear', 'POST', { scope: 'all' })
    expect(document.querySelector('[role=dialog]')).toBeNull()
    expect(toasts.value[0].message).toContain('6 条 IPPure 评分、5 条出口 IP 属性和 3 条节点历史')
    expect(wrapper.text()).toContain('24 小时缓存命中节点7 个')
  })

  it('按 IP 清理时防抖预览完成前禁用提交，失败保留输入，成功仅发送所选出口', async () => {
    submit.mockReturnValueOnce(json({
      scope: 'all', affected_exits: 2, affected_score_rows: 2, affected_attribute_rows: 2, affected_history_nodes: 1
    }))
    await click('清理缓存')
    document.querySelector<HTMLInputElement>('input[name=cacheScope][value=ip]')!.click()
    await nextTick()
    const getConfirmBtn = () => [...document.querySelectorAll('button')].find(item => item.textContent?.trim() === '确认清理该 IP') as HTMLButtonElement
    expect(getConfirmBtn().disabled).toBe(true)
    vi.useFakeTimers()
    try {
      input('input[name=exitIp]', ' 203.0.113.5 ')
      await nextTick()
      // 防抖期间确认按钮必须禁用，禁止未预览即提交
      expect(getConfirmBtn().disabled).toBe(true)
      submit.mockReturnValueOnce(json({
        scope: 'ip', affected_exits: 1, affected_score_rows: 1, affected_attribute_rows: 1, affected_history_nodes: 1
      }))
      vi.advanceTimersByTime(250)
      await flushPromises()
      expect(submit).toHaveBeenLastCalledWith('/api/exit-attributes/clear-preview', 'POST', { scope: 'ip', ip: '203.0.113.5' })
      expect(getConfirmBtn().disabled).toBe(false)
    } finally {
      vi.useRealTimers()
    }
    submit.mockReturnValueOnce(json({ detail: '任务执行中' }, 409))
    await click('确认清理该 IP')
    expect(document.querySelector('[role=dialog] [role=alert]')?.textContent).toBe('任务执行中')
    expect(busy.value).toBe(false)
    submit.mockReturnValueOnce(json({ ok: true, cleared_scores: 0, cleared_attributes: 0, cleared_history: 0 }))
    await click('确认清理该 IP')
    expect(submit).toHaveBeenLastCalledWith('/api/exit-attributes/clear', 'POST', { scope: 'ip', ip: '203.0.113.5' })
    expect(toasts.value[0].type).toBe('info')
  })

  it('执行期间禁用清理，打开确认框后任务启动也不能提交', async () => {
    submit.mockReturnValueOnce(json({
      scope: 'all', affected_exits: 1, affected_score_rows: 1, affected_attribute_rows: 1, affected_history_nodes: 1
    }))
    await click('清理缓存')
    status.value = { ...idle(), running: true }
    await nextTick()
    await click('确认清理全部')
    expect(submit).not.toHaveBeenCalledWith('/api/exit-attributes/clear', 'POST', expect.anything())
    await click('取消')
    await click('清理缓存')
    expect(document.querySelector('[role=dialog]')).toBeNull()
  })

  it('区分名称初筛与出口复核，未识别数不直接计为移除', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '08:00', included_countries: ['JP'], total_in: 12, country_kept: 10,
      country_unknown: 5, connectivity_passed: 8, country_review_kept: 5, country_recovered: 3,
      country_corrected: 1, country_not_selected: 2, country_unresolved: 1, purity_filter_kept: 5,
      attribute_filter_kept: 4, renamed_keyword_excluded: 1, renamed_keyword_kept: 3, proxies_out: 3
    } }
    await visit('report')
    const counts = wrapper.get('.node-counts').text()
    expect(counts).toContain('地区名称初筛后10移除 2')
    expect(counts).toContain('地区复核后5移除 3')
    expect(counts).toContain('补识别 3 个，纠正 1 个')
    expect(counts).toContain('排除未选地区 2 个、仍无法识别 1 个')
    expect(counts).toContain('出口属性过滤后4移除 1')
    expect(counts).toContain('改名后再次排除关键词3移除 1')
  })

  it('按节点去重展示回退数量，仅保留 IPPure 评分缓存统计（无 CF/IG 残留）', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '09:00', purity_enabled: true,
      cache_hit_nodes: 7, cache_fallback_nodes: 2, purity_cache_hit: 6, purity_cache_fallback: 0
    } }
    await visit('report')
    const text = wrapper.get('.report-grid').text()
    expect(text).toContain('出口 IP 评分缓存')
    expect(text).toContain('24 小时缓存命中节点7 个')
    expect(text).toContain('失败回退节点2 个（按节点去重）')
    expect(text).toContain('IPPure 评分24 小时缓存命中 6 · 失败回退 0')
    expect(text).not.toContain('CF 风险')
    expect(text).not.toContain('IG 风险')
    status.value = { ...idle(), last_run: { ok: true, started_at: '08:00' } }
    await nextTick()
    expect(wrapper.text()).not.toContain('出口 IP 评分缓存')
  })

  it('按本轮配置展示每步剩余量和增减，保留零值，失败时只显示已完成步骤', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '08:00', included_countries: ['JP', 'SG'], total_in: 8000, country_kept: 3000,
      country_unknown: 230, dedup_kept: 2000, prefilter_kept: 1000, protocol_kept: 500,
      connectivity_passed: 350, purity_filter_kept: 0, proxies_out: 0
    } }
    await visit('report')
    expect(wrapper.get('.node-counts').text()).toContain('本轮只保留 日本、新加坡')
    expect(wrapper.get('.node-counts').text()).toContain('230 个未识别地区')
    expect(wrapper.findAll('.node-counts tbody tr').map(row => row.text())).toEqual([
      '总加载节点8000—', '国家或地区筛选后3000移除 5000', '去重后2000移除 1000',
      '排除关键词后1000移除 1000', '排除协议后500移除 500', '连通性筛选后350移除 150',
      '风险评分筛选后0移除 350', '最终发布0—'
    ])
    status.value = { ...idle(), last_run: {
      ok: false, started_at: '09:00', included_countries: [], total_in: 4, country_kept: 4,
      internal_server_excluded: 1, internal_server_kept: 3, dedup_kept: 3, prefilter_kept: 2,
      custom_front_added: 1, protocol_input: 3, protocol_kept: 2, failed_step: 'connectivity'
    } }
    await nextTick()
    const counts = wrapper.get('.node-counts').text()
    expect(counts).toContain('本轮不限国家或地区')
    expect(counts).toContain('排除内网地址后3移除 1')
    expect(counts).toContain('加入自定义前置后3新增 1')
    expect(counts).toContain('排除协议后2移除 1')
    expect(counts).not.toContain('连通性筛选后')
    expect(counts).not.toContain('最终发布')
  })
})

describe('订阅源管理', () => {
  beforeEach(() => visit('sources'))

  it('节点数量区分零和未知，刷新只请求计数', async () => {
    Object.assign(config.subscriptions[0], {node_count: 0})
    Object.assign(config.subscriptions[1], {node_count: 200})
    submit.mockReturnValueOnce(json({updated:2, failed:0}))
    await click('刷新节点数量')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions/refresh-counts', 'POST', {})
    const counts = wrapper.findAll('td[data-label="节点数量"]').map(cell => cell.text())
    expect(counts.slice(0, 3)).toEqual(['0', '200', '—'])
  })

  it('显示更新时间，新增 MCII 订阅直接保存', async () => {
    expect(wrapper.text()).toContain('更新时间')
    expect(wrapper.text()).not.toMatch(/跟随来源|MCII 查重/)
    await click('新增订阅')
    input('.modal-body textarea', 'https://proxy.mcii.cc/sub/example?format=clash')
    await click('仅保存')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions', 'POST', expect.objectContaining({run_now:false}))
    expect(submit).toHaveBeenCalledTimes(1)
  })

  it('新增并立即执行在时段外同时提示新增结果和自动时段', async () => {
    await click('新增订阅')
    input('.modal-body textarea', 'https://extra.example.org/sub')
    submit.mockReturnValueOnce(json({ ok: true, run_started: true, note: manualNotice }))
    await click('新增并立即执行')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions', 'POST', expect.objectContaining({ run_now: true }))
    expect(toasts.value[0].message).toBe(`已新增 1 个订阅源，已启动检测。${manualNotice}`)
  })

  it('列表隐藏链接路径、凭据和本地配置，先全量搜索与筛选再分页', async () => {
    expect(wrapper.html()).not.toMatch(/private-|user:pass|node-secret/)
    expect(wrapper.findAll('tbody tr')).toHaveLength(10)
    await click('下一页')
    expect(wrapper.findAll('tbody tr')).toHaveLength(1)
    await wrapper.get('input[type=search]').setValue('site0')
    expect(wrapper.text()).toContain('线路 0')
    await wrapper.get('select').setValue('disabled')
    expect(wrapper.text()).toContain('没有符合条件')
    await wrapper.get('input[type=search]').setValue('')
    expect(wrapper.text()).toContain('线路 10')
  })

  it('只改名时按 ID 读取原文并只提交 name', async () => {
    const original = config.subscriptions[0].url
    config.subscriptions[0].url += 'extra-full-content'
    await wrapper.get('[aria-label="编辑 线路 0"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('textarea')?.value).toBe(original + 'extra-full-content')
    input('.modal-body input', '主线路')
    await click('保存修改')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions/sub-0', 'PATCH', { name: '主线路' })
    expect(submit).toHaveBeenCalledTimes(1)
  })

  it('替换已停用来源时不更改启用状态，服务端拒绝重复内容时保留输入', async () => {
    await click('下一页')
    await wrapper.get('[aria-label="编辑 线路 10"]').trigger('click')
    await flushPromises()
    const url = 'https://new.example.org/sub'
    input('.modal-body textarea', url)
    submit.mockReturnValueOnce(json({ detail: 'subscription already exists' }, 400))
    await click('保存修改')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions/sub-10', 'PATCH', { url })
    expect(document.querySelector('textarea')?.value).toBe(url)
    expect(document.querySelector('.modal-body')?.textContent).toContain('来源已存在')
  })

  it('取消删除不发送请求，删除末页唯一条目后回到有效页', async () => {
    await click('下一页')
    await wrapper.get('[aria-label="删除 线路 10"]').trigger('click')
    await click('取消')
    expect(submit).not.toHaveBeenCalled()
    await wrapper.get('[aria-label="删除 线路 10"]').trigger('click')
    config.subscriptions.pop()
    await click('确认删除')
    expect(submit).toHaveBeenCalledWith('/api/subscriptions/sub-10?run_now=true', 'DELETE', undefined)
    expect(wrapper.findAll('tbody tr')).toHaveLength(10)
    expect(wrapper.get('.pager').text()).toContain('1 / 1')
  })

  it('关闭详情后忽略晚到的原始内容，已删除的目标不转为新增', async () => {
    let resolve!: (response: Response) => void
    request.mockReturnValueOnce(new Promise<Response>(done => { resolve = done }))
    await wrapper.get('[aria-label="查看 线路 0"]').trigger('click')
    await click('关闭')
    await wrapper.get('[aria-label="查看 本地节点"]').trigger('click')
    await flushPromises()
    resolve(json(config.subscriptions[0]))
    await flushPromises()
    expect(document.querySelector('pre')?.textContent).toContain('node-secret')
    await click('关闭')
    config.subscriptions.shift()
    await wrapper.get('[aria-label="编辑 线路 0"]').trigger('click')
    await flushPromises()
    expect(document.querySelector('[role=dialog]')).toBeNull()
    expect(submit).not.toHaveBeenCalled()
    expect(toasts.value[0].message).toContain('不存在')
  })
})

describe('配置视图', () => {
  it('保存并立即执行按服务端返回的时段提醒，不使用本地旧配置', async () => {
    await visit('system')
    expect(wrapper.text()).toContain('手动执行不受限制')
    await wrapper.get('[name=execution_start]').setValue('07:00')
    submit.mockReturnValueOnce(json({ ok: true, run_started: true, note: manualNotice }))
    await click('保存并立即执行')
    expect(submit).toHaveBeenCalledWith('/api/config', 'PUT', { run_now: true, execution_start: '07:00' })
    expect(toasts.value[0].message).toBe(`设置已保存，已启动检测。${manualNotice}`)
  })

  it('执行间隔按小时显示，保存时转换为秒数', async () => {
    await visit('system')
    const input = wrapper.get<HTMLInputElement>('[name=interval_hours]')
    expect(input.element.value).toBe('1')
    expect(wrapper.text()).toContain('间隔 0.08–24 小时')
    await input.setValue('3')
    expect(input.element.validity.valid).toBe(true)
    expect(draft.interval_seconds).toBe(10800)
    expect(dirty('system')).toBe(true)
    expect(prepareSave('system', false, config).body).toEqual({ run_now: false, interval_seconds: 10800 })
    await input.setValue('0.01')
    expect(input.element.validity.rangeUnderflow).toBe(true)
    await input.setValue('25')
    expect(input.element.validity.rangeOverflow).toBe(true)
  })

  it('仅出口模式隐藏独立采样设置，切回时恢复保存过的值', async () => {
    await visit('detection')
    const toggle = wrapper.get('[name=connectivity_enabled]')
    expect(wrapper.get('a[href="https://api6.ipify.org"]').text()).toBe('api6.ipify.org')
    expect(toggle.attributes('aria-checked')).toBe('true')
    await wrapper.get('[name=connectivity_timeout_ms]').setValue('100')
    await toggle.trigger('click')
    expect(wrapper.text()).toContain('仅验证出口可用性')
    expect(wrapper.find('[name=connectivity_timeout_ms]').exists()).toBe(false)
    expect(wrapper.find('[name=purity_delay_screen]').exists()).toBe(false)
    expect(wrapper.find('[name=connectivity_skip_keywords]').exists()).toBe(true)
    await wrapper.get('[name=exit_policy]').setValue('any')
    config.exit_policy = 'any'
    config.connectivity_enabled = false
    await click('仅保存')
    expect(submit).toHaveBeenCalledWith('/api/config', 'PUT', { run_now: false, connectivity_enabled: false, exit_policy: 'any' })
    expect(dirty('detection')).toBe(false)
    await wrapper.get('[name=connectivity_enabled]').trigger('click')
    expect(wrapper.get<HTMLInputElement>('[name=connectivity_timeout_ms]').element.value).toBe('10000')
    expect(wrapper.get<HTMLInputElement>('[name=connectivity_batch_size]').element.value).toBe('50')
  })

  it('按当轮出口模式显示历史排除和后置尝试，不显示未执行的测速结果', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '08:00', included_countries: [], total_in: 20, protocol_kept: 15,
      connectivity_enabled: false, connectivity_rounds: 0, purity_delay_screen: false,
      exit_history_kept: 12, fixed_exit_kept: 9, exit_precheck_rejected: 3,
      backend_attempts: 5, backend_fronts_tried: 2, proxies_out: 8
    } }
    await visit('report')
    const counts = wrapper.get('.node-counts').text()
    expect(counts).toContain('历史动态出口预排除后12移除 3')
    expect(counts).toContain('出口验证后9移除 3')
    expect(counts).not.toContain('连通性筛选后')
    expect(wrapper.text()).toContain('仅验证出口可用性，未单独测速')
    expect(wrapper.text()).toContain('5 次 · 使用 2 个前置')
    expect(wrapper.text()).not.toContain('逐个检测')
    expect(wrapper.text()).not.toContain('此记录没有独立连通性结果')
  })

  it('每批节点数验证范围和整数，按并行数提示并单独保存', async () => {
    await visit('detection')
    const input = wrapper.get<HTMLInputElement>('[name=connectivity_batch_size]')
    expect(input.element.value).toBe('50')
    expect(wrapper.text()).toContain('每次合计最多检测 100 个节点')
    await input.setValue('225')
    expect(wrapper.text()).toContain('建议减小批量或并行数')
    for (const invalid of ['0', '501', '1.5', '']) {
      await input.setValue(invalid)
      await click('仅保存')
      expect(document.activeElement?.getAttribute('name')).toBe('connectivity_batch_size')
      expect(submit).not.toHaveBeenCalled()
    }
    await input.setValue('30')
    expect(wrapper.text()).toContain('每次合计最多检测 60 个节点')
    config.connectivity_batch_size = 30
    await click('仅保存')
    expect(submit).toHaveBeenCalledWith('/api/config', 'PUT', { run_now: false, connectivity_batch_size: 30 })
    await input.setValue('0')
    await wrapper.get('[name=purity_delay_screen]').trigger('click')
    expect(wrapper.find('[name=connectivity_batch_size]').exists()).toBe(false)
    config.purity_delay_screen = false
    await click('仅保存')
    expect(submit).toHaveBeenLastCalledWith('/api/config', 'PUT', { run_now: false, purity_delay_screen: false })
    expect(dirty('detection')).toBe(false)
  })

  it('执行报告使用该轮的批量上限和实测批次，兼容旧记录', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '08:00', purity_delay_screen: true, purity_workers: 4,
      connectivity_batch_size: 35, connectivity_batches: 11, connectivity_batch_max: 33, connectivity_batch_errors: 2,
      connectivity_retested: 12, connectivity_recovered: 3,
      exit_lookup_total: 21, exit_trace_success: 12, exit_ipsb_success: 4, exit_lookup_failed: 2,
      exit_ipinfo_requests: 5, exit_ipinfo_success: 3,
      exit_missing_ip: 1, exit_missing_country: 1,
      exit_error_groups: [{ reason: 'Trace Timeout / ip.sb HTTP 403', count: 2 }], exit_error_nodes: 2,
      connectivity_direct_sampled: 129, connectivity_direct_successes: [0, 3, 100]
    } }
    await visit('report')
    expect(wrapper.text()).toContain('每进程每批最多 35 个 · 4 个并行进程')
    expect(wrapper.text()).toContain('共 11 批（含链路重试） · 最大一批 33 个')
    expect(wrapper.text()).toContain('批量请求异常2 次')
    expect(wrapper.text()).toContain('淘汰前自动复测共 12 个 · 恢复连通 3 个')
    expect(wrapper.text()).toContain('ip.sb 补回4')
    expect(wrapper.text()).toContain('IPinfo 请求5')
    expect(wrapper.text()).toContain('IPinfo 补回地区3')
    expect(wrapper.text()).toContain('取得 IP 但缺少地区1')
    expect(wrapper.text()).toContain('Trace Timeout / ip.sb HTTP 403')
    expect(wrapper.text()).toContain('直连各次成功数0 / 3 / 100（每次 129 个')
    status.value = { ...idle(), last_run: { ok: true, started_at: '09:00' } }
    await nextTick()
    expect(wrapper.text()).not.toContain('实际批次')
    expect(wrapper.text()).not.toContain('淘汰前自动复测')
    expect(wrapper.text()).not.toContain('ip.sb 补回')
  })

  it('执行报告展示各阶段耗时（已移除 CF/IG 耗时项）', async () => {
    status.value = { ...idle(), last_run: {
      ok: true, started_at: '08:00', duration_seconds: 2883.7,
      step_timings: { fetch: 35.2, 'protocol-filter': 0.031, connectivity: 2710.4, convert: 8.1, write: 2.3 },
      check_timings: { direct: 2560, chain: 150, connectivity: 920, exit: 621.6, purity: 680 }
    } }
    await visit('report')
    expect(wrapper.text()).toContain('各步耗时')
    expect(wrapper.text()).toContain('拉取订阅35.2 秒')
    expect(wrapper.text()).toContain('协议过滤31 毫秒')
    expect(wrapper.text()).toContain('节点检测合计45 分 10 秒')
    expect(wrapper.text()).toContain('前置到后置链路（含重试）2 分 30 秒')
    expect(wrapper.text()).toContain('连通性采样15 分 20 秒')
    expect(wrapper.text()).toContain('查询出口 IP 和地区10 分 22 秒')
    expect(wrapper.text()).toContain('查询 IPPure 评分和出口属性11 分 20 秒')
    expect(wrapper.text()).not.toContain('CF（IPPure）实测')
    expect(wrapper.text()).not.toContain('IG Systems 实测')
    expect(wrapper.text()).toContain('耗时不能相加')
    expect(wrapper.text()).toContain('写入订阅文件2.3 秒')
    status.value = { ...idle(), last_run: { ok: true, started_at: '09:00', step_timings: { load: 0.1 } } }
    await nextTick()
    expect(wrapper.text()).toContain('读取已发布订阅100 毫秒')
    expect(wrapper.text()).not.toContain('节点检测耗时明细')
    status.value = { ...idle(), last_run: { ok: true, started_at: '10:00' } }
    await nextTick()
    expect(wrapper.text()).not.toContain('各步耗时')
  })


  it('保留地区可多选、展开和清空，保存时与排除协议相互独立', async () => {
    await visit('detection')
    const options = () => wrapper.findAll<HTMLInputElement>('[name=included_countries]')
    expect(options().map(item => item.element.value)).toEqual(['US', 'KR', 'JP', 'SG', 'HK', 'TW', 'CN'])
    expect(options().every(item => !item.element.checked)).toBe(true)
    await click('选中常用地区')
    expect(options().every(item => item.element.checked)).toBe(true)
    await click('清空选择')
    expect(dirty('detection')).toBe(false)
    await wrapper.get('[name=included_countries][value=JP]').setValue(true)
    await click('更多国家或地区')
    await wrapper.get('[name=included_countries][value=GB]').setValue(true)
    await click('收起')
    expect(wrapper.get<HTMLInputElement>('[name=included_countries][value=GB]').element.checked).toBe(true)
    await visit('system')
    await refresh()
    await visit('detection')
    expect(draft.included_countries).toEqual(['JP', 'GB'])
    config.included_countries = ['JP', 'GB']
    await click('仅保存')
    expect(submit).toHaveBeenCalledWith('/api/config', 'PUT', { run_now: false, included_countries: ['JP', 'GB'] })
    expect(dirty('detection')).toBe(false)
    await click('清空选择')
    await wrapper.get('[name=excluded_protocols][value=ss]').setValue(true)
    await click('保存并立即执行')
    expect(submit).toHaveBeenLastCalledWith('/api/config', 'PUT', { run_now: true, included_countries: [], excluded_protocols: ['ss'] })
  })

  it('定位隐藏标签中的无效数值，保存失败时保留草稿和标记', async () => {
    await visit('detection')
    await wrapper.get('[name=connectivity_timeout_ms]').setValue('100')
    await click('出口属性与模式')
    await click('仅保存')
    expect(document.activeElement?.getAttribute('name')).toBe('connectivity_timeout_ms')
    expect(submit).not.toHaveBeenCalled()
    await wrapper.get('[name=connectivity_timeout_ms]').setValue('2500')
    submit.mockReturnValueOnce(json({ errors: ['check_front is missing port'] }, 400))
    await click('仅保存')
    expect(document.activeElement?.getAttribute('name')).toBe('frontJson')
    await visit('system')
    await refresh()
    expect(draft.connectivity_timeout_ms).toBe(2500)
    expect(dirty('detection')).toBe(true)
    expect(wrapper.find('nav [href="#detection"] .dirty-dot').exists()).toBe(true)
  })

  it('检测策略四栏支持切换出口属性规则，规则页移除 LinuxDo 并支持策略变更差异预览', async () => {
    await visit('detection')
    expect(wrapper.findAll('.tab-strip button').map(btn => btn.text())).toEqual([
      '连通与出口验证', 'IPPure 评分', '出口属性与模式', '前置节点'
    ])
    await click('出口属性与模式')
    expect(wrapper.text()).not.toMatch(/轨道|双轨|dual_track/)
    expect(wrapper.text()).toContain('应用出口属性规则')
    await wrapper.get('input[name=purity_attr_mode][value=dual_track]').setValue(true)
    await wrapper.get('[name=attribute_filter_enabled]').trigger('click')
    await wrapper.get('[name=attribute_require_residential]').trigger('click')
    expect(dirty('detection')).toBe(true)

    // 切换至规则页：检测页草稿保持独立，规则页无 LinuxDo 字段，可开启属性优选组并预览差异
    await visit('rules')
    expect(wrapper.find('[name=linuxdo_purity_threshold]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('LinuxDo')
    expect(dirty('detection')).toBe(true)
    expect(dirty('rules')).toBe(false)
    await wrapper.get('[name=attribute_group_enabled]').trigger('click')
    expect(dirty('rules')).toBe(true)

    submit.mockReturnValueOnce(json({
      has_baseline: true,
      run_id: '20261220-210000-base',
      current_published_count: 60,
      projected_published_count: 42,
      added_nodes: ['JP 住宅 01'],
      removed_nodes: ['US 广播 09'],
      groups: [
        { name: '🎯 纯净优选', current_count: 20, projected_count: 18, emptied: false },
        { name: '🏠 住宅非广播优选', current_count: 0, projected_count: 0, emptied: false }
      ],
      guard_warning: null
    }))
    await click('预览对最近批次的影响')
    expect(submit).toHaveBeenCalledWith('/api/policy/preview', 'POST', expect.objectContaining({
      purity_enabled: true,
      purity_attr_mode: 'dual_track',
      attribute_filter_enabled: true,
      attribute_require_residential: true,
      attribute_group_enabled: true
    }))
    const resultBox = wrapper.get('[data-testid="policy-preview-result"]')
    expect(resultBox.text()).toContain('60')
    expect(resultBox.text()).toContain('42')
    expect(resultBox.text()).toContain('🏠 住宅非广播优选')
    expect(resultBox.text()).toContain('无匹配成员（REJECT）')
    expect(resultBox.text()).toContain('US 广播 09')
    // 修改属性组草稿后旧预览自动失效
    await wrapper.get('[name=attribute_group_enabled]').trigger('click')
    await nextTick()
    expect(wrapper.find('[data-testid="policy-preview-result"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="policy-preview-stale"]').exists()).toBe(true)
  })

  it('系统页已移除桌面开机启动，支持决策记录保留批次数配置', async () => {
    await visit('system')
    expect(wrapper.find('[name=autorun]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('开机启动')
    expect(wrapper.text()).not.toContain('Windows 本机版')
    expect(changed('system')).toBe(false)
    await wrapper.get('[name=decision_retention_runs]').setValue('60')
    expect(dirty('system')).toBe(true)
    expect(changed('system')).toBe(true)
    await click('仅保存')
    expect(submit).toHaveBeenCalledWith('/api/config', 'PUT', { run_now: false, decision_retention_runs: 60 })
  })

  it('哈希带查询参数正确解析，主题切换持久化至 localStorage', async () => {
    const parsed = parseHash('#nodes?role=rejected&reject_stage=fixed_exit&is_residential=unknown')
    expect(parsed.page.id).toBe('nodes')
    expect(parsed.query).toEqual({
      role: 'rejected',
      reject_stage: 'fixed_exit',
      is_residential: 'unknown'
    })
    expect(parseHash('#nonexistent').page.id).toBe('overview')
    syncHash('#report')
    expect(current.value.id).toBe('report')
    setTheme('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    toggleTheme()
    expect(theme.value).toBe('dark')
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')
    toggleTheme()
    expect(theme.value).toBe('light')
    expect(document.documentElement.classList.contains('dark')).toBe(false)
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light')
  })
})
