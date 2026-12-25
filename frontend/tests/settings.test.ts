import { beforeEach, describe, expect, it } from 'vitest'
import { dirty, draft, errorField, fieldTab, FieldError, prepareSave, updateSettings } from '@/settings'
import { fixture } from './fixtures'

describe('独立保存与草稿', () => {
  const config = fixture()

  beforeEach(() => {
    for (const page of ['detection', 'rules', 'system'] as const) updateSettings(config, page)
  })

  it('独立保存出口验证、动态策略和去重，不允许同时跳过两项检测', () => {
    draft.exit_verification = 'relaxed'
    draft.exit_policy = 'any'
    draft.exit_dedup_enabled = false
    expect(prepareSave('detection', false, config).body).toEqual({
      run_now: false, exit_verification: 'relaxed', exit_policy: 'any', exit_dedup_enabled: false
    })
    draft.exit_verification = 'optional'
    draft.connectivity_enabled = false
    expect(() => prepareSave('detection', false, config)).toThrow('独立连通性')
  })

  it('前置范围拒绝空选择并单独保存关键字或地区', () => {
    draft.front_scope = 'keyword'
    expect(() => prepareSave('detection', false, config)).toThrow('前置关键字')
    draft.front_keywords = ' RackNerd，racknerd, 自建 '
    const save = prepareSave('detection', false, config)
    expect(save.body).toEqual({ run_now: false, front_scope: 'keyword', front_keywords: ['racknerd', '自建'] })
    save.accept()
    draft.front_scope = 'country'
    expect(() => prepareSave('detection', false, config)).toThrow('前置国家')
    draft.front_countries = ['US', 'JP']
    expect(prepareSave('detection', false, config).body).toEqual({
      run_now: false, front_scope: 'country', front_countries: ['US', 'JP']
    })
  })

  it('保存系统设置或重新读取规则不会提交、覆盖检测草稿', () => {
    draft.purity_threshold = 25
    draft.attribute_group_enabled = true
    draft.interval_seconds = 7200
    draft.decision_retention_runs = 60
    const save = prepareSave('system', false, config)
    expect(save.body).toEqual({ run_now: false, interval_seconds: 7200, decision_retention_runs: 60 })
    save.accept()
    updateSettings({ ...config, interval_seconds: 7200, decision_retention_runs: 60 }, 'rules')
    expect(dirty('system')).toBe(false)
    expect(dirty('rules')).toBe(false)
    expect(draft.attribute_group_enabled).toBe(false)
    expect(draft.purity_threshold).toBe(25)
    expect(dirty('purity')).toBe(true)
    expect(dirty('detection')).toBe(true)
    draft.purity_threshold = 15
    expect(dirty('detection')).toBe(false)
  })

  it('一次提交四个检测分组内的变更（含双轨模式与属性开关），保留请求发出后的继续编辑', () => {
    draft.purity_workers = 4
    draft.excluded_protocols.push('ss')
    draft.connectivity_skip_keywords = ' test, 香港， ,新加坡 '
    draft.purity_attr_mode = 'dual_track'
    draft.attribute_ttl_hours = 48
    draft.attribute_filter_enabled = true
    draft.attribute_require_residential = true
    draft.frontJson = '{"name":"local","type":"socks5","server":"localhost","port":8888}'
    const save = prepareSave('detection', true, config)
    draft.purity_workers = 6
    draft.excluded_protocols.push('http')
    expect(save.body).toEqual({
      run_now: true,
      purity_workers: 4,
      excluded_protocols: ['ss'],
      purity_attr_mode: 'dual_track',
      attribute_ttl_hours: 48,
      attribute_filter_enabled: true,
      attribute_require_residential: true,
      connectivity_skip_keywords: ['test', '香港', '新加坡'],
      check_front: JSON.parse(draft.frontJson)
    })
    save.accept()
    updateSettings(config)
    expect(draft.purity_workers).toBe(6)
    expect(draft.frontJson).toBe('')
    expect(prepareSave('detection', false, config).body).toEqual({
      run_now: false, purity_workers: 6, excluded_protocols: ['ss', 'http']
    })
  })

  it('过滤关闭时不提交已隐藏的阈值，清除前置会同时关闭开关', () => {
    draft.purity_threshold = 120
    draft.purity_filter_enabled = false
    draft.clearFront = true
    draft.frontJson = 'invalid'
    const save = prepareSave('detection', false, config)
    expect(save.body).toEqual({ run_now: false, purity_filter_enabled: false, check_front: null, check_front_enabled: false })
    save.accept()
    expect(dirty('detection')).toBe(false)
    expect(draft.purity_threshold).toBe(15)
  })

  it('Webhook 在请求成功后清空，再次保存其他字段时不重发', () => {
    draft.wechat_webhook = 'https://example.org/secret'
    const save = prepareSave('system', false, config)
    expect(save.body.wechat_webhook).toBe(draft.wechat_webhook)
    save.accept()
    expect(draft.wechat_webhook).toBe('')
    draft.fetch_direct_fallback = false
    expect(prepareSave('system', false, config).body).toEqual({ run_now: false, fetch_direct_fallback: false })
  })

  it('校验只针对当前页，前置节点与属性有效期错误能定位到对应标签', () => {
    draft.frontJson = '[]'
    draft.execution_start = draft.execution_end
    draft.ini_url = 'https://example.org/changed.ini'
    expect(prepareSave('rules', true, config).body).toEqual({ run_now: true, ini_url: draft.ini_url })
    expect(() => prepareSave('system', false, config)).toThrow(/时间不能相同/)
    expect(() => prepareSave('detection', false, config)).toThrow(FieldError)
    draft.frontJson = '{}'
    expect(() => prepareSave('detection', false, config)).toThrow(/server/)
    expect(fieldTab(errorField('detection', 'check_front is missing name')!)).toBe('front')
    expect(fieldTab(errorField('detection', '排除协议须为协议名称列表')!)).toBe('connectivity')
    expect(fieldTab(errorField('detection', '属性缓存有效期超限')!)).toBe('attributes')
    expect(errorField('detection', '网络不可用')).toBeUndefined()
  })

  it('对互相依赖的开关、缺失凭据、超限 TTL 与保留批次数给出校验提示', () => {
    draft.purity_enabled = false
    expect(() => prepareSave('detection', false, config)).toThrow(/按风险评分筛选时，请先开启「查询 IPPure 评分」/)
    draft.purity_filter_enabled = false
    draft.purity_attr_mode = 'dual_track'
    draft.attribute_filter_enabled = true
    expect(() => prepareSave('detection', false, config)).toThrow(/请先开启「查询 IPPure 评分」/)
    expect(fieldTab(errorField('detection', '启用出口属性筛选时需要开启纯净度检测')!)).toBe('attributes')
    draft.attribute_filter_enabled = false
    draft.purity_attr_mode = 'shadow'
    draft.purity_filter_enabled = true
    draft.purity_enabled = true
    draft.attribute_ttl_hours = 0
    expect(() => prepareSave('detection', false, config)).toThrow(/1–720/)
    draft.attribute_ttl_hours = 24
    draft.notify_enabled = true
    expect(() => prepareSave('system', true, config)).toThrow(/Webhook/)
    draft.notify_enabled = false
    draft.decision_retention_runs = 2
    expect(() => prepareSave('system', false, config)).toThrow(/5–200/)
    draft.connectivity_skip_keywords = '长'.repeat(65)
    expect(() => prepareSave('detection', true, config)).toThrow(/64/)
  })
})
