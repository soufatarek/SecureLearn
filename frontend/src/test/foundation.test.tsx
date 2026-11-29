import { render } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { safeNextPath } from '@/app/access'
import { allRoutes } from '@/app/features'
import { SafeHtml } from '@/components/SafeHtml'
import { toEmbedUrl } from '@/components/VideoEmbed'
import { api, ApiError, resetCsrfToken } from '@/lib/api'

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('api client', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    resetCsrfToken()
  })

  it('sends the CSRF token from memory on writes, with same-origin credentials', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse(200, { csrfToken: 'tok123' }))
      .mockResolvedValueOnce(jsonResponse(201, { ok: true }))
    await api.post('/things/', { a: 1 })
    const [url, init] = fetchMock.mock.calls[1]!
    expect(url).toBe('/api/v1/things/')
    expect(init?.credentials).toBe('same-origin')
    expect((init?.headers as Record<string, string>)['X-CSRFToken']).toBe('tok123')
  })

  it('refuses absolute or protocol-relative paths', async () => {
    await expect(api.get('https://evil.example/x')).rejects.toThrow()
    await expect(api.get('//evil.example/x')).rejects.toThrow()
  })

  it('throws ApiError with server code and request id', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(404, { error: { code: 'not_found', message: 'Not found.', request_id: 'abc' } }),
    )
    const err = await api.get('/x/').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).code).toBe('not_found')
    expect((err as ApiError).requestId).toBe('abc')
  })

  it('announces 401 so the session is cleared', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(401, { error: { code: 'not_authenticated', message: 'x', request_id: null } }),
    )
    const listener = vi.fn()
    window.addEventListener('sl:unauthenticated', listener)
    await api.get('/auth/me/').catch(() => undefined)
    expect(listener).toHaveBeenCalled()
  })
})

describe('SafeHtml', () => {
  it('strips scripts, handlers and javascript: URLs without using innerHTML', () => {
    const { container } = render(
      <SafeHtml html={'<p onclick="x()">hi</p><script>alert(1)</script><a href="javascript:alert(1)">l</a><img src=x onerror=alert(1)>'} />,
    )
    expect(container.textContent).toContain('hi')
    expect(container.querySelector('script, img, [onclick], [onerror]')).toBeNull()
    expect(container.querySelector('a')?.getAttribute('href') ?? '').not.toMatch(/javascript:/i)
  })

  it('forces safe link attributes', () => {
    const { container } = render(<SafeHtml html={'<a href="https://example.org">x</a>'} />)
    const a = container.querySelector('a')!
    expect(a.getAttribute('rel')).toBe('noopener noreferrer nofollow')
  })
})

describe('routing safety', () => {
  it('only allows relative post-login redirects', () => {
    expect(safeNextPath('/my/grades')).toBe('/my/grades')
    for (const bad of ['//evil.example', 'https://evil.example', '/\\evil.example', null, '']) {
      expect(safeNextPath(bad)).toBe('/dashboard')
    }
  })

  it('has unique route paths across features', () => {
    const paths = allRoutes.map((r) => r.path)
    expect(new Set(paths).size).toBe(paths.length)
  })

  it('embeds only allow-listed video providers', () => {
    expect(toEmbedUrl('https://www.youtube.com/watch?v=dQw4w9WgXcQ')).toBe('https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ')
    expect(toEmbedUrl('https://vimeo.com/123456')).toBe('https://player.vimeo.com/video/123456')
    expect(toEmbedUrl('https://evil.example/watch?v=dQw4w9WgXcQ')).toBeNull()
    expect(toEmbedUrl('http://www.youtube.com/watch?v=dQw4w9WgXcQ')).toBeNull()
    expect(toEmbedUrl('javascript:alert(1)')).toBeNull()
  })
})
