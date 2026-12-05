import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, apiDownload, apiUpload, clearAccessToken, refreshAccessToken, resetCsrfToken } from '@/lib/api'

function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } })
}
const issued = (token: string) => ({ access_token: token, token_type: 'Bearer', expires_in: 600 })
const unauthenticated = () => json(401, { error: { code: 'token_expired', message: 'x', request_id: null } })

type Call = { url: string; init: RequestInit }
type Handler = (url: string, init: RequestInit, calls: Call[]) => Response

function mockFetch(handler: Handler) {
  const calls: Call[] = []
  const spy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = String(input)
    const request = init ?? {}
    calls.push({ url, init: request })
    if (url.endsWith('/csrf/')) return Promise.resolve(json(200, { csrfToken: 'csrf-1' }))
    return Promise.resolve(handler(url, request, calls))
  })
  return { calls, spy }
}
const authHeader = (call: Call) => (call.init.headers as Record<string, string>).Authorization
const to = (calls: Call[], path: string) => calls.filter((c) => c.url === `/api/v1${path}`)

async function signIn(token = 'tok-1') {
  await api.post('/auth/login/', { email: 'a@x.invalid', password: 'x' })
  return token
}

beforeEach(() => {
  clearAccessToken()
  resetCsrfToken()
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  clearAccessToken()
  resetCsrfToken()
})

describe('access token handling', () => {
  it('captures the login token, strips it from the result and sends it as the bearer', async () => {
    const { calls } = mockFetch((url) =>
      url === '/api/v1/auth/login/' ? json(200, { mfa_required: false, ...issued('tok-1') }) : json(200, { ok: true }),
    )
    const result = await api.post<Record<string, unknown>>('/auth/login/', { email: 'a@x.invalid', password: 'x' })
    expect(result).toEqual({ mfa_required: false })
    expect('access_token' in result || 'token_type' in result || 'expires_in' in result).toBe(false)
    await api.get('/auth/me/')
    expect(authHeader(to(calls, '/auth/me/')[0]!)).toBe('Bearer tok-1')
  })

  it('never attaches the bearer to login, refresh or csrf', async () => {
    const { calls } = mockFetch((url) =>
      url === '/api/v1/auth/login/' || url === '/api/v1/auth/refresh/'
        ? json(200, { mfa_required: false, ...issued('tok-1') })
        : json(200, { ok: true }),
    )
    await signIn()
    await api.post('/auth/login/', { email: 'a@x.invalid', password: 'x' })
    await refreshAccessToken().catch(() => undefined)
    await api.post('/auth/password/reset/', { email: 'a@x.invalid' })
    resetCsrfToken()
    await api.post('/auth/refresh/', {})
    for (const call of calls) {
      if (/\/(csrf|auth\/login|auth\/refresh|auth\/password\/reset)\//.test(call.url)) {
        expect(authHeader(call)).toBeUndefined()
      }
    }
  })

  it('does not put the token in web storage', async () => {
    mockFetch(() => json(200, { mfa_required: false, ...issued('tok-secret') }))
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    await signIn()
    await api.get('/auth/me/')
    expect(setItem).not.toHaveBeenCalled()
  })

  it('refreshes once and retries once on a 401', async () => {
    let served = 0
    const { calls } = mockFetch((url, init) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, ...issued('old') })
      if (url === '/api/v1/auth/refresh/') return json(200, issued('new'))
      served += 1
      return (init.headers as Record<string, string>).Authorization === 'Bearer new' ? json(200, { me: 1 }) : unauthenticated()
    })
    await signIn()
    expect(await api.get('/auth/me/')).toEqual({ me: 1 })
    expect(to(calls, '/auth/refresh/')).toHaveLength(1)
    expect(to(calls, '/auth/me/')).toHaveLength(2)
    expect(served).toBe(2)
  })

  it('two concurrent 401s cause exactly one refresh call', async () => {
    const { calls } = mockFetch((url, init) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, ...issued('old') })
      if (url === '/api/v1/auth/refresh/') return json(200, issued('new'))
      return (init.headers as Record<string, string>).Authorization === 'Bearer new' ? json(200, { ok: 1 }) : unauthenticated()
    })
    await signIn()
    const [a, b] = await Promise.all([api.get('/auth/me/'), api.get('/auth/sessions/')])
    expect(a).toEqual({ ok: 1 })
    expect(b).toEqual({ ok: 1 })
    expect(to(calls, '/auth/refresh/')).toHaveLength(1)
  })

  it('a failed refresh dispatches sl:unauthenticated with the server code and clears the token', async () => {
    const { calls } = mockFetch((url) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, ...issued('old') })
      if (url === '/api/v1/auth/refresh/') {
        return json(401, { error: { code: 'refresh_reuse', message: 'x', request_id: null } })
      }
      return unauthenticated()
    })
    await signIn()
    const listener = vi.fn()
    window.addEventListener('sl:unauthenticated', listener)
    await expect(api.get('/auth/me/')).rejects.toMatchObject({ status: 401 })
    window.removeEventListener('sl:unauthenticated', listener)
    expect(listener).toHaveBeenCalled()
    expect((listener.mock.calls[0]![0] as CustomEvent<{ code: string }>).detail.code).toBe('refresh_reuse')
    await api.get('/auth/me/').catch(() => undefined)
    // the cleared token is not sent again
    expect(authHeader(to(calls, '/auth/me/').at(-1)!)).toBeUndefined()
  })

  it('refreshes before a request when the token is about to expire', async () => {
    const { calls } = mockFetch((url) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, access_token: 'short', token_type: 'Bearer', expires_in: 10 })
      if (url === '/api/v1/auth/refresh/') return json(200, issued('fresh'))
      return json(200, { ok: 1 })
    })
    await signIn()
    await api.get('/auth/me/')
    expect(to(calls, '/auth/refresh/')).toHaveLength(1)
    expect(authHeader(to(calls, '/auth/me/')[0]!)).toBe('Bearer fresh')
  })

  it('copies only If-Match from request headers', async () => {
    const { calls } = mockFetch(() => json(200, { ok: 1 }))
    await api.patch('/assessment/grades/1/', { score: 1 }, { headers: { 'If-Match': '"3"', Evil: 'x' } as never })
    const headers = to(calls, '/assessment/grades/1/')[0]!.init.headers as Record<string, string>
    expect(headers['If-Match']).toBe('"3"')
    expect(headers.Evil).toBeUndefined()
  })
})

describe('upload and download', () => {
  it('uploads multipart without a Content-Type but with CSRF and the bearer', async () => {
    const { calls } = mockFetch((url) =>
      url === '/api/v1/auth/login/' ? json(200, { mfa_required: false, ...issued('tok-1') }) : json(201, { id: 'f1' }),
    )
    await signIn()
    const form = new FormData()
    form.append('file', new Blob(['x']), 'a.pdf')
    expect(await apiUpload('/assessment/files/', form)).toEqual({ id: 'f1' })
    const call = to(calls, '/assessment/files/')[0]!
    const headers = call.init.headers as Record<string, string>
    expect(headers['Content-Type']).toBeUndefined()
    expect(headers['X-CSRFToken']).toBe('csrf-1')
    expect(headers.Authorization).toBe('Bearer tok-1')
    expect(call.init.body).toBe(form)
  })

  it('downloads with the bearer and sanitises the file name', async () => {
    mockFetch((url) =>
      url === '/api/v1/auth/login/'
        ? json(200, { mfa_required: false, ...issued('tok-1') })
        : new Response('data', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="../..\\evil name.pdf"' } }),
    )
    vi.useFakeTimers({ toFake: ['setTimeout'] })
    await signIn()
    const create = vi.fn(() => 'blob:x')
    const revoke = vi.fn()
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke })
    const names: string[] = []
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download)
    })
    await apiDownload('/records/transcripts/1/')
    expect(click).toHaveBeenCalledTimes(1)
    expect(names).toEqual(['evilname.pdf'])
    expect(revoke).not.toHaveBeenCalled() // deferred so the browser can start the download
    await vi.advanceTimersByTimeAsync(10_000)
    expect(revoke).toHaveBeenCalledWith('blob:x')
  })
})

describe('refresh edge cases', () => {
  it('keeps the token and does not sign out when the refresh fails on the network', async () => {
    let refreshes = 0
    mockFetch((url) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, access_token: 'short', token_type: 'Bearer', expires_in: 10 })
      if (url === '/api/v1/auth/refresh/') {
        refreshes += 1
        throw new TypeError('network down')
      }
      return json(200, { ok: 1 })
    })
    await signIn()
    const listener = vi.fn()
    window.addEventListener('sl:unauthenticated', listener)
    expect(await refreshAccessToken()).toBe(false)
    window.removeEventListener('sl:unauthenticated', listener)
    expect(refreshes).toBe(1)
    expect(listener).not.toHaveBeenCalled()
    // the old token is still attached to the next request
    const { calls } = mockFetch(() => json(200, { ok: 1 }))
    await api.get('/auth/me/').catch(() => undefined)
    expect(authHeader(to(calls, '/auth/me/')[0]!)).toBe('Bearer short')
  })

  it('a 401 session_drift skips the refresh and signs out immediately', async () => {
    const { calls } = mockFetch((url) => {
      if (url === '/api/v1/auth/login/') return json(200, { mfa_required: false, ...issued('tok') })
      return json(401, { error: { code: 'session_drift', message: 'x', request_id: null } })
    })
    await signIn()
    const listener = vi.fn()
    window.addEventListener('sl:unauthenticated', listener)
    await expect(api.get('/auth/me/')).rejects.toMatchObject({ code: 'session_drift' })
    window.removeEventListener('sl:unauthenticated', listener)
    expect(to(calls, '/auth/refresh/')).toHaveLength(0)
    expect((listener.mock.calls[0]![0] as CustomEvent<{ code: string }>).detail.code).toBe('session_drift')
  })

  it('logout carries no bearer', async () => {
    const { calls } = mockFetch((url) =>
      url === '/api/v1/auth/login/' ? json(200, { mfa_required: false, ...issued('tok') }) : new Response(null, { status: 204 }),
    )
    await signIn()
    await api.post('/auth/logout/')
    expect(authHeader(to(calls, '/auth/logout/')[0]!)).toBeUndefined()
  })

  it('runs the refresh under the cross-tab Web Lock when available', async () => {
    const request = vi.fn((_name: string, cb: () => Promise<boolean>) => cb())
    Object.defineProperty(navigator, 'locks', { value: { request }, configurable: true })
    try {
      mockFetch(() => json(200, issued('locked')))
      expect(await refreshAccessToken()).toBe(true)
      expect(request).toHaveBeenCalledTimes(1)
      expect(request.mock.calls[0]![0]).toBe('securelearn-refresh')
    } finally {
      Reflect.deleteProperty(navigator, 'locks')
    }
  })
})
