import { flushPromises, mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Nodes from '@/views/Nodes.vue'
import NodeProtocol from '@/components/NodeProtocol.vue'
import { routeQuery, toasts } from '@/state'
import type { NodeDetailResponse, NodesListResponse, RunsResponse } from '@/api'
import { fixture, json } from './fixtures'

const sampleRuns: RunsResponse = {
  items: [
    {
      run_id: '20261220-194500-a1b2c3',
      kind: 'full',
      mode: 'dual_track',
      started_at: '2026-12-20T19:45:00+08:00',
      finished_at: '2026-12-20T19:48:12+08:00',
      ok: true,
      early_finish: false,
      publish_version: '9f8e7d6c5b4a3210',
      metrics: {
        unique_exit_ips: 42,
        ippure_requests_total: 35,
        coalesced_count: 19,
        rate_limited_count: 1
      }
    }
  ]
}

const sampleNodes: NodesListResponse = {
  run_id: '20261220-194500-a1b2c3',
  mode: 'dual_track',
  total: 2,
  page: 1,
  size: 50,
  facets: {
    by_role: { all: 2, winner: 1, standby: 0, rejected: 1, ip_mismatch: 0, attr_incomplete: 1 },
    by_attr_status: { valid: 1, partial: 1 },
    countries: [{ code: 'JP', count: 1 }, { code: 'US', count: 1 }]
  },
  items: [
    {
      config_id: 'a'.repeat(64),
      display_name: 'JP 东京住宅 01',
      protocol: 'vless',
      server_masked: 'jp.example.net:443',
      exit_ip: '198.51.100.10',
      ip_family: 'ipv4',
      exit_status: 'fixed',
      country_code: 'JP',
      purity_score: 8,
      purity_source: 'current',
      attr_status: 'valid',
      is_residential: true,
      is_broadcast: false,
      asn: 2516,
      as_organization: 'KDDI CORPORATION',
      decision_role: 'winner',
      standby_rank: 0,
      reject_stage: null,
      reject_reason: null,
      tie_break_basis: 'delay:42ms<85ms',
      assigned_groups: ['🎯 纯净优选'],
      source_count: 2,
      has_mcii_source: true
    },
    {
      config_id: 'b'.repeat(64),
      display_name: 'US 双栈缺属性节点',
      protocol: 'ss',
      server_masked: 'us.example.net:8388',
      exit_ip: '2001:db8::2',
      ip_family: 'ipv6',
      exit_status: 'fixed',
      country_code: 'US',
      purity_score: null,
      purity_source: 'none',
      attr_status: 'partial',
      is_residential: null,
      is_broadcast: null,
      asn: 13335,
      as_organization: 'Cloudflare, Inc.',
      decision_role: 'rejected',
      standby_rank: null,
      reject_stage: 'purity_filter',
      reject_reason: '无纯净度评分且未豁免',
      tie_break_basis: null,
      assigned_groups: [],
      source_count: 1,
      has_mcii_source: false
    }
  ]
}

const sampleDetail: NodeDetailResponse = {
  run_id: '20261220-194500-a1b2c3',
  mode: 'dual_track',
  node: {
    ...sampleNodes.items[1],
    transport: 'tcp'
  },
  exit: {
    exit_ip: '2001:db8::2',
    ip_family: 'ipv6',
    exit_status: 'fixed',
    exit_group_key: 'ss|2001:db8::2',
    observations: [
      {
        site_url: 'https://api6.ipify.org',
        source_group: 'v6',
        round_no: 1,
        observed_ip: '2001:db8::2',
        ip_family: 'ipv6',
        status: 'ok'
      },
      {
        site_url: 'https://api6.ipify.org',
        source_group: 'v6',
        round_no: 2,
        observed_ip: '2001:db8::2',
        ip_family: 'ipv6',
        status: 'ok'
      }
    ]
  },
  purity: {
    fraud_score: null,
    source: 'none',
    in_low_purity_group: false,
    threshold: 15
  },
  attributes: {
    source: 'ippure',
    status: 'partial',
    is_residential: null,
    is_broadcast: null,
    asn: 13335,
    as_organization: 'Cloudflare, Inc.',
    country_code: 'US',
    checked_at: '2026-12-20T19:46:10+08:00',
    expires_at: '2026-12-21T19:46:10+08:00',
    error_reason: null
  },
  probe: {
    probe_id: 'probe-1',
    targets: [
      { host: 'cp.cloudflare.com', successes: 0, attempts: 3, required: 2, failures: { 'HTTP 成功状态未确认': 3 } },
      { host: 'www.gstatic.com', successes: 3, attempts: 3, required: 2, failures: {} }
    ],
    chain_id: 'c'.repeat(64),
    front_chain: [],
    core_version: 'mihomo 1.19.0',
    ip_family: 'ipv6',
    attempts: 3,
    successes: 3,
    delay_ms: 95,
    connected: true
  },
  group_peers: [
    {
      config_id: 'a'.repeat(64),
      display_name: 'JP 东京住宅 01',
      protocol: 'vless',
      decision_role: 'winner',
      standby_rank: 0,
      successes: 3,
      attempts: 3,
      delay_ms: 42,
      purity_score: 8,
      tie_break_basis: 'delay:42ms<95ms'
    },
    {
      config_id: 'b'.repeat(64),
      display_name: 'US 双栈缺属性节点',
      protocol: 'ss',
      decision_role: 'standby',
      standby_rank: 1,
      successes: 3,
      attempts: 3,
      delay_ms: 95,
      purity_score: null
    }
  ],
  sources: [
    {
      source_id: 'sub-0',
      source_type: 'subscription',
      source_origin: 'local_measured',
      alias_name: '主订阅 US-02'
    },
    {
      source_id: 'mcii-1',
      source_type: 'mcii',
      source_origin: 'upstream_mcii',
      alias_name: 'MCII 上游 US-02',
      upstream_exit_ip: '203.0.113.77'
    }
  ]
}

describe('#nodes 节点与出口工作区', () => {
  const request = vi.fn()

  beforeEach(() => {
    routeQuery.value = {}
    toasts.value = []
    request.mockReset()
    vi.stubGlobal('fetch', request)
    vi.stubGlobal('scrollTo', vi.fn())
    Object.defineProperty(window, 'innerWidth', { value: 1440, writable: true, configurable: true })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('点击延迟单独重测，在列表与证据抽屉同步结果并保留批次记录', async () => {
    const items = [
      { ...sampleNodes.items[0], connectivity_passed: true, delay_ms: 428 },
      { ...sampleNodes.items[1], connectivity_passed: false, delay_ms: null }
    ]
    const retestUrl = `/api/nodes/${items[1].config_id}/retest?run_id=${sampleNodes.run_id}`
    let finish!: (response: Response) => void
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      if (url.startsWith('/api/nodes?')) return json({ ...sampleNodes, items })
      if (url === retestUrl) return new Promise<Response>(resolve => { finish = resolve })
      const targets = [
        { host: 'cp.cloudflare.com', successes: 1, attempts: 3, required: 2, failures: {} },
        { host: 'www.gstatic.com', successes: 1, attempts: 3, required: 2, failures: {} }
      ]
      return json({ ...sampleDetail, probe: {
        ...sampleDetail.probe, connected: false, delay_ms: null, successes: 1,
        targets: [...targets, ...targets.map(target => ({ ...target, retest: true }))]
      } })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    const delays = wrapper.findAll('tbody .node-delay')
    expect(delays.map(button => button.text())).toEqual(['428 ms', '失败'])
    await delays[1].trigger('click')
    expect(request).toHaveBeenLastCalledWith(retestUrl, expect.objectContaining({ method: 'POST' }))
    expect(delays[1].text()).toBe('测速中…')
    expect(delays[1].attributes('disabled')).toBeDefined()
    expect(wrapper.find('[data-testid="track-a-purity"]').exists()).toBe(false)
    await wrapper.findAll('tbody tr.node-row')[1].trigger('click')
    await flushPromises()
    expect(wrapper.findAll('.node-delay:disabled')).toHaveLength(2)
    finish(json({ connected: true, delay_ms: 493, targets: sampleDetail.probe?.targets }))
    await flushPromises()
    const buttons = wrapper.findAll('.node-delay')
    expect(buttons.slice(1).map(button => button.text())).toEqual(['重测 493 ms', '重测 493 ms'])
    expect(buttons[1].attributes('title')).toContain('www.gstatic.com 3/3')
    expect(wrapper.text()).toContain('批次连通性检测')
    expect(wrapper.text()).toContain('自动复测 · cp.cloudflare.com')
    expect(wrapper.text()).toContain('自动复测 · www.gstatic.com')
    expect(wrapper.text()).toContain('未连通')
    request.mockResolvedValueOnce(json({ detail: '重测繁忙' }, 429))
    await buttons[2].trigger('click')
    await flushPromises()
    expect(toasts.value.at(-1)?.message).toContain('重测繁忙')
    expect(delays[1].text()).toBe('重测 493 ms')
    wrapper.unmount()
  })

  it('手机端未测速节点可独立重测，结果只属于点击时的批次', async () => {
    window.innerWidth = 390
    let runId = sampleNodes.run_id
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      if (url.includes('/retest?')) return json({ connected: false, delay_ms: null, targets: [] })
      return json({ ...sampleNodes, run_id: runId })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    const delay = wrapper.get('.mobile-card .node-delay')
    expect(delay.text()).toBe('未测速')
    await delay.trigger('click')
    await flushPromises()
    expect(delay.text()).toBe('重测 失败')
    expect(request.mock.calls.filter(([url]) => url.startsWith('/api/nodes/'))).toHaveLength(1)
    runId = '20261220-210000-newest'
    await wrapper.findAll('button').find(btn => btn.text().trim() === '刷新')!.trigger('click')
    await flushPromises()
    expect(wrapper.get('.mobile-card .node-delay').text()).toBe('未测速')
    wrapper.unmount()
  })

  it('收起时可直接复制完整 JSON 和协议链接', async () => {
    const node = { name: 'JP', type: 'vless', uuid: 'sample-id', port: 443, tls: true, 'ws-opts': { path: '/test' } }
    const link = 'vless://sample-id@example.org:443?type=ws&path=%2Ftest#JP'
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    request.mockImplementation((url: string) => json(url.endsWith('&format=link') ? { link } : node))
    const wrapper = mount(NodeProtocol, { props: { runId: 'run1', configId: 'node1' } })
    const buttons = wrapper.findAll('button')
    await buttons.find(button => button.text() === '复制 JSON')!.trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(JSON.stringify(node, null, 2))
    await buttons.find(button => button.text() === '复制协议链接')!.trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenLastCalledWith(link)
    expect(wrapper.text()).not.toContain(node.uuid)
  })

  it('按需查看协议参数，收起后移除认证信息', async () => {
    request.mockImplementation(() => json({ uuid: 'sample-id', tls: false, 'ws-opts': { path: '/test' } }))
    const wrapper = mount(NodeProtocol, { props: { runId: 'run1', configId: 'node1' } })
    expect(request).not.toHaveBeenCalled()
    await wrapper.get('button').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenCalledWith('/api/nodes/node1/protocol?run_id=run1', expect.objectContaining({ method: 'POST' }))
    expect(wrapper.text()).toContain('sample-id')
    expect(wrapper.text()).toContain('false')
    expect(wrapper.text()).toContain('/test')
    await wrapper.get('button').trigger('click')
    expect(wrapper.text()).not.toContain('sample-id')
  })

  it('按来源统计可直接切换列表来源与角色，空来源显示零', async () => {
    const counts = { all: 1, winner: 0, standby: 0, rejected: 1, ip_mismatch: 1, attr_incomplete: 0 }
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      const source = new URL(url, location.origin).searchParams.get('source_id')
      const by_role = source ? counts : sampleNodes.facets.by_role
      return json({ ...sampleNodes, facets: { ...sampleNodes.facets, by_role, by_source: [{ source_id: 'sub-1', ...counts }] } })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    expect(wrapper.get('[aria-label="线路 0 全部 0 个"]').text()).toBe('0')
    await wrapper.get('[aria-label="本地节点 已淘汰 1 个"]').trigger('click')
    await flushPromises()
    const params = new URL(request.mock.calls.at(-1)![0], location.origin).searchParams
    expect(params.get('source_id')).toBe('sub-1')
    expect(params.get('role')).toBe('rejected')
    expect(params.get('page')).toBe('1')
    expect(wrapper.findAll('.role-count').map(el => el.text())).toEqual(['1', '0', '0', '1', '1', '0'])
    wrapper.unmount()
  })

  it('无历史批次时显示友好空状态并提供执行入口', async () => {
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json({ items: [] })
      return json({
        run_id: null,
        mode: null,
        total: 0,
        page: 1,
        size: 50,
        facets: { by_role: {}, by_attr_status: {}, countries: [] },
        items: []
      })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    expect(wrapper.find('[data-testid="nodes-empty-no-runs"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('每个节点的风险评分、出口 IP 属性和去留原因')
    expect(wrapper.get('a[href="#overview"]').text()).toContain('前往运行概览')
    wrapper.unmount()
  })

  it('按实际来源显示 IPPure 和 IPQuery 评分，在窄屏继续区分备用评分', async () => {
    const items = [
      sampleNodes.items[0],
      { ...sampleNodes.items[1], purity_source: 'ipquery_fallback', purity_score: 0 },
      { ...sampleNodes.items[0], config_id: 'c'.repeat(64), purity_source: null, purity_score: 17 },
      { ...sampleNodes.items[0], config_id: 'd'.repeat(64), purity_source: 'expired_cache', purity_score: 95 }
    ]
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      if (url.startsWith('/api/nodes/')) return json({
        ...sampleDetail,
        purity: { ...sampleDetail.purity, source: 'ipquery_fallback', fraud_score: 0 }
      })
      return json({ ...sampleNodes, items, total: items.length })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    const rows = wrapper.findAll('tr.node-row')
    expect(rows[0].text()).toContain('IPPure 评分')
    expect(rows[1].text()).toContain('IPQuery 备用评分')
    expect(rows[2].text()).toContain('来源未记录')
    expect(rows[2].text()).not.toMatch(/IPPure|IPQuery|无评分/)
    expect(rows[3].text()).toContain('过期缓存兜底')
    await rows[1].trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="track-a-purity"] h3').text()).toBe('IPQuery 备用评分')
    expect(wrapper.text()).not.toMatch(/轨道|双轨/)
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    window.innerWidth = 390
    window.dispatchEvent(new Event('resize'))
    await nextTick()
    const cards = wrapper.findAll('.mobile-card')
    expect(cards[0].text()).toContain('IPPure 评分 8')
    expect(cards[1].text()).toContain('IPQuery 备用评分 0')
    expect(cards[3].text()).toContain('IPPure 评分 95')
    expect(cards[3].text()).toContain('过期缓存兜底')
    wrapper.unmount()
  })

  it('重应用规则时同时展示过期缓存评分和之前检测的出口不匹配证据', async () => {
    const row = { ...sampleNodes.items[0], purity_source: 'expired_cache', purity_score: 95, attr_status: 'ip_mismatch' }
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json({ items: [{ ...sampleRuns.items[0], kind: 'reapply' }] })
      if (url.startsWith('/api/nodes/')) return json({
        ...sampleDetail,
        evidence_started_at: '2026-12-20T13:36:35+08:00',
        attributes: { ...sampleDetail.attributes, status: 'ip_mismatch' },
        purity: { ...sampleDetail.purity, source: 'expired_cache', fraud_score: 95 }
      })
      return json({ ...sampleNodes, items: [row], total: 1 })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    expect(wrapper.get('.run-strip').text()).toContain('重新应用了规则')
    await wrapper.get('tr.node-row').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('2026-12-20 13:36:35 开始的检测')
    const card = wrapper.get('[data-testid="track-a-purity"]')
    expect(card.get('.track-score').text()).toBe('95')
    expect(card.text()).toContain('过期缓存兜底')
    expect(card.text()).toContain('与实测出口')
    wrapper.unmount()
  })

  it('出口不匹配时在列表和详情标明过期缓存，保留批次的无评分状态', async () => {
    const cached_score = { score: 95, checked_at: '2026-12-24T21:43:00+08:00', fresh: false }
    const row = { ...sampleNodes.items[1], attr_status: 'ip_mismatch', cached_score }
    const observed = { ...sampleDetail.exit.observations[0], source_group: 'ippure', observed_ip: '2001:db8::9' }
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      if (url.startsWith('/api/nodes/')) return json({
        ...sampleDetail,
        exit: { ...sampleDetail.exit, observations: [observed] },
        attributes: { ...sampleDetail.attributes, status: 'ip_mismatch' },
        purity: { ...sampleDetail.purity, cached_score }
      })
      return json({ ...sampleNodes, items: [row], total: 1 })
    })
    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()
    const item = wrapper.get('tr.node-row')
    expect(item.text()).toContain('出口不匹配')
    expect(item.text()).toContain('无评分')
    expect(item.text()).toContain('IPPure 缓存 95% · 已过期')
    await item.trigger('click')
    await flushPromises()
    const card = wrapper.get('[data-testid="track-a-purity"]')
    expect(card.get('.track-score').text()).toBe('—')
    expect(card.text()).toContain('2001:db8::9')
    expect(card.text()).toContain('2026-12-24 21:43:00 采集')
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    window.innerWidth = 390
    window.dispatchEvent(new Event('resize'))
    await nextTick()
    expect(wrapper.get('.mobile-card').text()).toContain('IPPure 缓存 95% · 已过期')
    expect(wrapper.get('.mobile-card').text()).toContain('出口不匹配')
    wrapper.unmount()
  })

  it('传递服务端筛选参数，严格将 null 布尔渲染为「未知」，评分与属性分栏显示', async () => {
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      if (url.startsWith(`/api/nodes/${'b'.repeat(64)}`)) return json(sampleDetail)
      return json(sampleNodes)
    })

    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()

    // 批次指标条
    expect(wrapper.text()).toContain('42')
    expect(wrapper.text()).toContain('35')
    expect(wrapper.text()).toContain('19')

    // 列表行：第二行 is_residential=null 与 is_broadcast=null 必须渲染为「未知」而非「非住宅」/「非广播」
    const rows = wrapper.findAll('tbody tr.node-row')
    expect(rows).toHaveLength(2)
    expect(rows[1].text()).toContain('未知')
    expect(rows[1].text()).not.toContain('非住宅')
    expect(rows[1].text()).not.toContain('非广播')

    // 首期字段收敛红线：严禁出现未设计字段
    const fullText = wrapper.text()
    expect(fullText).not.toMatch(/商宽|机房|双\s*ISP|dual_isp|datacenter|hosting/)

    // 筛选参数正确透传至 GET /api/nodes
    await wrapper.get('select[aria-label="住宅属性筛选"]').setValue('unknown')
    await wrapper.get('select[aria-label="广播属性筛选"]').setValue('false')
    await wrapper.get('select[aria-label="国家或地区筛选"]').setValue('US')
    await flushPromises()
    const lastNodesCall = request.mock.calls.map(call => String(call[0])).filter(url => url.startsWith('/api/nodes?')).at(-1)!
    const params = new URL(lastNodesCall, 'https://fixture.invalid').searchParams
    expect(params.get('is_residential')).toBe('unknown')
    expect(params.get('is_broadcast')).toBe('false')
    expect(params.get('country')).toBe('US')

    // 点击第二行展开五段式证据抽屉
    await rows[1].trigger('click')
    await flushPromises()

    // 评分和出口属性分别展示
    expect(wrapper.text()).toContain('备用 · www.gstatic.com')
    expect(wrapper.text()).toContain('HTTP 成功状态未确认 × 3')
    const trackA = wrapper.get('[data-testid="track-a-purity"]')
    const trackB = wrapper.get('[data-testid="track-b-attributes"]')
    expect(trackA.text()).toContain('IPPure 评分')
    expect(trackA.text()).toContain('无评分')
    expect(trackB.text()).toContain('出口 IP 属性')
    expect(trackB.get('[data-testid="attr-residential"]').text()).toBe('未知')
    expect(trackB.get('[data-testid="attr-broadcast"]').text()).toBe('未知')
    expect(trackB.text()).toContain('AS13335')
    expect(trackB.text()).toContain('Cloudflare, Inc.')

    // 验证站点×轮次观测、同出口竞品对比与来源隔离标注
    expect(wrapper.text()).toContain('api6.ipify.org')
    expect(wrapper.text()).toContain('同出口同协议主选与候补')
    expect(wrapper.text()).toContain('本地实测')
    expect(wrapper.text()).toContain('MCII 上游上报')

    // 按 Esc 关闭抽屉
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()
    expect(wrapper.find('[data-testid="track-a-purity"]').exists()).toBe(false)
    wrapper.unmount()
  })

  it('区分仅出口模式的「未启用」与「查询失败」，并支持带参哈希下钻', async () => {
    routeQuery.value = { role: 'rejected', reject_stage: 'fixed_exit' }
    const exitOnlyResponse: NodesListResponse = {
      ...sampleNodes,
      mode: 'exit_only',
      items: [
        {
          ...sampleNodes.items[1],
          attr_status: 'disabled',
          is_residential: null,
          is_broadcast: null
        },
        {
          ...sampleNodes.items[0],
          config_id: 'd'.repeat(64),
          attr_status: 'failed',
          is_residential: null,
          is_broadcast: null
        }
      ]
    }
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      return json(exitOnlyResponse)
    })

    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()

    const firstNodesCall = request.mock.calls.map(call => String(call[0])).find(url => url.startsWith('/api/nodes?'))!
    const params = new URL(firstNodesCall, 'https://fixture.invalid').searchParams
    expect(params.get('role')).toBe('rejected')
    expect(params.get('reject_stage')).toBe('fixed_exit')
    expect(wrapper.text()).toContain('淘汰阶段：固定出口验证')
    expect(wrapper.text()).toContain('未启用')

    // 应用出口属性规则时，failed 渲染为「查询失败」
    const failedResponse: NodesListResponse = {
      ...sampleNodes,
      mode: 'dual_track',
      items: [{ ...sampleNodes.items[1], attr_status: 'failed' }]
    }
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(sampleRuns)
      return json(failedResponse)
    })
    await wrapper.get('button[aria-label="清除淘汰阶段筛选"]').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('查询失败')
    // 从带参下钻切到更少参数 (#nodes?role=winner) 再切回无参 (#nodes) 均重置残留筛选项
    routeQuery.value = { role: 'winner' }
    await flushPromises()
    const fewerCall = request.mock.calls.map(call => String(call[0])).filter(url => url.startsWith('/api/nodes?')).at(-1)!
    const fewerParams = new URL(fewerCall, 'https://fixture.invalid').searchParams
    expect(fewerParams.get('role')).toBe('winner')
    expect(fewerParams.has('reject_stage')).toBe(false)

    routeQuery.value = {}
    await flushPromises()
    const resetCall = request.mock.calls.map(call => String(call[0])).filter(url => url.startsWith('/api/nodes?')).at(-1)!
    const resetParams = new URL(resetCall, 'https://fixture.invalid').searchParams
    expect(resetParams.get('run_id')).toBe('latest')
    expect(resetParams.has('role')).toBe(false)
    expect(resetParams.has('reject_stage')).toBe(false)
    wrapper.unmount()
  })

  it('桌面端切换批次与刷新时同步重载右侧证据抽屉，404 自动关闭；非法 ASN 不发送查询参数', async () => {
    const olderRunId = '20261220-180000-old111'
    const twoRuns: RunsResponse = {
      items: [
        sampleRuns.items[0],
        {
          ...sampleRuns.items[0],
          run_id: olderRunId,
          started_at: '2026-12-20T18:00:00+08:00',
          metrics: { unique_ips: 18, requests: 12, coalesced: 6, http_429: 2 }
        }
      ]
    }
    let currentLatestRunId = sampleRuns.items[0].run_id
    request.mockImplementation((url: string) => {
      if (url.startsWith('/api/runs')) return json(twoRuns)
      if (url.startsWith(`/api/nodes/${'b'.repeat(64)}`)) {
        if (url.includes(`run_id=${olderRunId}`)) return json({ detail: 'not found' }, 404)
        return json({ ...sampleDetail, run_id: currentLatestRunId })
      }
      if (url.includes(`run_id=${olderRunId}`)) {
        return json({ ...sampleNodes, run_id: olderRunId })
      }
      return json({ ...sampleNodes, run_id: currentLatestRunId })
    })

    const wrapper = mount(Nodes, { props: { config: fixture(), running: false } })
    await flushPromises()

    // 打开第二行详情抽屉
    await wrapper.findAll('tbody tr.node-row')[1].trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="track-a-purity"]').exists()).toBe(true)

    // latest 刷新：先拿到新 activeRunId 再请求详情
    currentLatestRunId = '20261220-210000-newest'
    await wrapper.findAll('button').find(btn => btn.text().trim() === '刷新')!.trigger('click')
    await flushPromises()
    const detailCalls = request.mock.calls.map(c => String(c[0])).filter(u => u.includes(`/api/nodes/${'b'.repeat(64)}`))
    expect(detailCalls.at(-1)).toContain('run_id=20261220-210000-newest')

    // 切换至旧批次：详情 404 自动关闭抽屉，且兼容旧 metrics 键名
    await wrapper.get('#nodes-run-select').setValue(olderRunId)
    await flushPromises()
    expect(wrapper.find('[data-testid="track-a-purity"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('18')
    expect(wrapper.text()).toContain('12')

    // 非法 ASN（如 "AS" 或 "0"）不附带 asn 参数并给出本地提示；合法 "AS13335" 正常发送
    vi.useFakeTimers()
    try {
      await wrapper.get('input[aria-label="ASN 筛选"]').setValue('AS')
      vi.advanceTimersByTime(300)
      await flushPromises()
      expect(wrapper.text()).toContain('ASN 需为正整数')
      const invalidCall = request.mock.calls.map(c => String(c[0])).filter(u => u.startsWith('/api/nodes?')).at(-1)!
      expect(new URL(invalidCall, 'https://fixture.invalid').searchParams.has('asn')).toBe(false)

      await wrapper.get('input[aria-label="ASN 筛选"]').setValue('AS13335')
      vi.advanceTimersByTime(300)
      await flushPromises()
      expect(wrapper.text()).not.toContain('ASN 需为正整数')
      const validCall = request.mock.calls.map(c => String(c[0])).filter(u => u.startsWith('/api/nodes?')).at(-1)!
      expect(new URL(validCall, 'https://fixture.invalid').searchParams.get('asn')).toBe('13335')
    } finally {
      vi.useRealTimers()
    }
    wrapper.unmount()
  })
})
