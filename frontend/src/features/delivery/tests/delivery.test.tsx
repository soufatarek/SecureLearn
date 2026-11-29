import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ItemView } from '../ModulesPage'
import type { ContentItem } from '../types'
import { isHttpUrl } from '../util'

const base: ContentItem = { id: '1', module_id: 'm', type: 'PAGE', title: 'T', body_html_sanitised: '', url: null }

describe('isHttpUrl', () => {
  it('accepts only http and https', () => {
    expect(isHttpUrl('https://example.org/a')).toBe(true)
    expect(isHttpUrl('http://example.org')).toBe(true)
    for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd', '', null, 'not a url']) {
      expect(isHttpUrl(bad)).toBe(false)
    }
  })
})

describe('ItemView', () => {
  it('renders PAGE html through DOMPurify (no scripts, handlers or javascript: links)', () => {
    const html = '<p onclick="x()">hello</p><script>alert(1)</script><a href="javascript:alert(1)">l</a>'
    const { container } = render(<ItemView item={{ ...base, body_html_sanitised: html }} />)
    expect(container.textContent).toContain('hello')
    expect(container.querySelector('script, [onclick]')).toBeNull()
    expect(container.querySelector('a')?.getAttribute('href') ?? '').not.toMatch(/javascript:/i)
  })

  it('does not embed videos from other hosts', () => {
    const { container } = render(
      <ItemView item={{ ...base, type: 'VIDEO', url: 'https://evil.example/embed/abcdefghijk' }} />,
    )
    expect(container.querySelector('iframe')).toBeNull()
    expect(screen.getByText(/not from an approved provider/i)).toBeTruthy()
  })

  it('embeds an allow-listed video in a sandboxed frame', () => {
    const { container } = render(
      <ItemView item={{ ...base, type: 'VIDEO', url: 'https://www.youtube.com/watch?v=abcdefghijk' }} />,
    )
    const frame = container.querySelector('iframe')
    expect(frame?.getAttribute('src')).toBe('https://www.youtube-nocookie.com/embed/abcdefghijk')
    expect(frame?.getAttribute('sandbox')).toBeTruthy()
  })

  it('renders a safe link and refuses a javascript: link', () => {
    const ok = render(<ItemView item={{ ...base, type: 'LINK', url: 'https://example.org/x' }} />)
    const a = ok.container.querySelector('a')!
    expect(a.getAttribute('rel')).toContain('noopener')
    ok.unmount()
    const bad = render(<ItemView item={{ ...base, type: 'LINK', url: 'javascript:alert(1)' }} />)
    expect(bad.container.querySelector('a')).toBeNull()
  })
})
