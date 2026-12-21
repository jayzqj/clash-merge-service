import { describe, expect, it } from 'vitest'
import indexHtml from '../index.html?raw'

const sources = import.meta.glob<string>('../src/**/*.{vue,ts}', {
  eager: true,
  query: '?raw',
  import: 'default'
})

describe('严格 CSP 静态自检（零内联 script / style）', () => {
  it('frontend/src 下所有组件与脚本不含内联 style 属性或 DOM .style 写入', () => {
    const entries = Object.entries(sources)
    expect(entries.length).toBeGreaterThan(20)
    const violations: string[] = []
    for (const [file, content] of entries) {
      if (/\b:?style\s*=/.test(content) || /\.style\./.test(content)) {
        violations.push(file)
      }
    }
    expect(violations).toEqual([])
  })

  it('frontend/index.html 不含任何内联脚本、内联样式或事件属性', () => {
    expect(indexHtml).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i)
    expect(indexHtml).not.toMatch(/<style\b/i)
    expect(indexHtml).not.toMatch(/\bonload\s*=/i)
  })
})
