import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import NodeReview from '@/components/NodeReview.vue'
import { json } from './fixtures'

afterEach(() => vi.unstubAllGlobals())

it('keeps selections across steps and pages and omits blocked nodes', async () => {
  const rows = Array.from({ length: 23 }, (_, id) => ({
    id, label: `节点 ${id}`, reason: id < 21 ? '连通性失败' : '地区初筛',
    protocol: 'ss', blocked: id === 22 ? '内网地址' : ''
  }))
  const request = vi.fn().mockResolvedValueOnce(json({ rows })).mockResolvedValueOnce(json({
    url: '/subscription/test/review.yaml', id: 'test', count: 2, expires: 2000000000
  }))
  vi.stubGlobal('fetch', request)
  const wrapper = mount(NodeReview, { props: { counts: { 连通性失败: 21, 地区初筛: 2 }, started: 'test', snapshot: 'abc' } })
  await flushPromises()
  const click = async (prefix: string) => {
    await wrapper.findAll('button').find(button => button.text().startsWith(prefix))!.trigger('click')
    await flushPromises()
  }
  await click('连通性失败')
  await click('下一页')
  await wrapper.get('input[type=checkbox]').setValue(true)
  await click('地区初筛')
  await click('全选筛选结果')
  await click('已选择')
  expect(wrapper.findAll('.node')).toHaveLength(2)
  await click('生成 Clash')
  expect(JSON.parse(request.mock.calls[1][1].body)).toEqual({ snapshot: 'abc', ids: [20, 21] })
  expect(wrapper.text()).toContain('复制订阅地址')
  wrapper.unmount()
})
