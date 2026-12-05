/**
 * The only HTTP client the SPA uses. FROZEN (foundation); WP3 token handling approved.
 *
 * - Same-origin cookie session (HttpOnly, SameSite=Strict); credentials: 'same-origin'.
 * - Short-lived access JWT (D32): kept in module memory ONLY and sent as `Authorization: Bearer`
 *   on every call except the pre-auth ones (NO_BEARER). It is never written to web storage (ESLint
 *   enforces) and is stripped from the data returned to callers. The rotating refresh token lives
 *   in an HttpOnly cookie that script cannot read; `refreshAccessToken()` only asks the server to rotate it.
 * - The CSRF token is fetched from GET /api/v1/csrf/ and kept in memory only, then sent as
 *   X-CSRFToken on writes.
 * - Paths are relative to /api/v1 and must start with '/'; absolute URLs are rejected so
 *   user data can never redirect a request to another origin.
 * - On an unrecoverable 401 a 'sl:unauthenticated' event is dispatched (detail.code = the server's
 *   error code); AuthContext listens and logs out.
 * - Errors throw ApiError carrying the server's code, message, field errors and request_id.
 */
import type { ApiErrorBody } from './types'

const API_BASE = '/api/v1'
const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
export const UNAUTHENTICATED_EVENT = 'sl:unauthenticated'

/** Paths (relative to /api/v1) that never carry the bearer token. */
const NO_BEARER = [
  /^\/csrf\/$/,
  /^\/auth\/login\//,
  /^\/auth\/password\/reset\//,
  /^\/auth\/refresh\/$/,
  /^\/auth\/logout\/$/, // sign-out must work with an expired or lost token (the session cookie + CSRF suffice)
  /^\/records\/transcripts\/(verify|public-keys)\/$/,
]
/** Successful responses from these paths carry a new access token. */
const TOKEN_ISSUERS = [/^\/auth\/login\/$/, /^\/auth\/login\/mfa\/(totp|webauthn\/verify|recovery)\/$/, /^\/auth\/refresh\/$/]
const REFRESH_PATH = '/auth/refresh/'
/** Refresh when fewer than this many milliseconds are left. */
const REFRESH_MARGIN_MS = 30_000

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId: string | null
  readonly fields: Record<string, unknown> | undefined

  constructor(status: number, body: ApiErrorBody | null) {
    super(body?.error.message ?? `Request failed (${status})`)
    this.name = 'ApiError'
    this.status = status
    this.code = body?.error.code ?? 'network_error'
    this.requestId = body?.error.request_id ?? null
    this.fields = body?.error.fields
  }
}

// --------------------------------------------------------------------------- in-memory credentials
let csrfToken: string | null = null
let csrfPromise: Promise<string> | null = null
let accessToken: string | null = null
let accessTokenExpiresAt = 0

/** Call after login and logout: Django rotates the CSRF token when the session changes. */
export function resetCsrfToken(): void {
  csrfToken = null
  csrfPromise = null
}

/** Forget the access token (logout, failed refresh). The refresh cookie is cleared by the server. */
export function clearAccessToken(): void {
  accessToken = null
  accessTokenExpiresAt = 0
}

function storeAccessToken(token: string, expiresInSeconds: unknown): void {
  accessToken = token
  const seconds = typeof expiresInSeconds === 'number' && expiresInSeconds > 0 ? expiresInSeconds : 0
  accessTokenExpiresAt = Date.now() + seconds * 1000
}

function tokenIsFresh(): boolean {
  return accessToken !== null && accessTokenExpiresAt - Date.now() > REFRESH_MARGIN_MS
}

async function getCsrfToken(): Promise<string> {
  if (csrfToken) return csrfToken
  csrfPromise ??= fetch(`${API_BASE}/csrf/`, {
    credentials: 'same-origin',
    // D27: the site-wide policy is no-referrer; first-party /api/v1 calls send our own origin so Django's CSRF check passes.
    referrerPolicy: 'strict-origin',
    headers: { Accept: 'application/json' },
    cache: 'no-store',
  })
    .then(async (res) => {
      if (!res.ok) throw new ApiError(res.status, null)
      const data = (await res.json()) as { csrfToken: string }
      csrfToken = data.csrfToken
      return csrfToken
    })
    .finally(() => {
      csrfPromise = null
    })
  return csrfPromise
}

function buildUrl(path: string, query?: Record<string, string | number | boolean | undefined>): string {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('://')) {
    throw new Error('api paths must be relative to /api/v1 and start with a single "/"')
  }
  const url = new URL(API_BASE + path, window.location.origin)
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined) url.searchParams.set(key, String(value))
  }
  return url.pathname + url.search
}

function needsBearer(path: string): boolean {
  return !NO_BEARER.some((re) => re.test(path))
}

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>
  signal?: AbortSignal
  /** Only these request headers are ever copied (optimistic concurrency, WP4). */
  headers?: { 'If-Match'?: string }
}

function announceUnauthenticated(code: string): void {
  window.dispatchEvent(new CustomEvent(UNAUTHENTICATED_EVENT, { detail: { code } }))
}

// --------------------------------------------------------------------------- refresh
let refreshInFlight: Promise<boolean> | null = null

async function rotateRefreshToken(staleToken: string | null): Promise<boolean> {
  // Another tab, or an earlier call, already replaced the token we were refused with: use that one.
  if (tokenIsFresh() && accessToken !== staleToken) return true
  try {
    await apiRequest('POST', REFRESH_PATH, {})
    return accessToken !== null
  } catch (err) {
    // Only a definite refusal (4xx) ends the sign-in. A network error or 5xx may be transient: keep the
    // token and the session, and let the caller's own request decide.
    if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
      clearAccessToken()
      announceUnauthenticated(err.code)
    }
    return false
  }
}

/**
 * Ask the server to rotate the refresh cookie and mint a new access token. Single-flight within the
 * tab; across tabs it runs under a Web Lock so two tabs never present the same refresh token at once
 * (a replayed token would revoke the whole session family).
 */
export function refreshAccessToken(staleToken: string | null = null): Promise<boolean> {
  refreshInFlight ??= (async () => {
    const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined
    const run = () => rotateRefreshToken(staleToken)
    return locks ? locks.request('securelearn-refresh', run) : run()
  })().finally(() => {
    refreshInFlight = null
  })
  return refreshInFlight
}

// --------------------------------------------------------------------------- transport
interface Payload {
  json?: unknown
  form?: FormData
}
interface Attempts {
  csrfRetried: boolean
  authRetried: boolean
}

/** One authenticated fetch with the CSRF and 401 handling. Resolves with an ok Response, else throws ApiError. */
async function send(
  method: HttpMethod,
  path: string,
  payload: Payload,
  options: RequestOptions,
  attempts: Attempts = { csrfRetried: false, authRetried: false },
): Promise<Response> {
  const url = buildUrl(path, options.query)
  const bearer = needsBearer(path)
  if (bearer && accessToken !== null && !tokenIsFresh() && !attempts.authRetried) {
    // The token expires within 30 s: refresh first. A failed refresh is not retried again. With no token at
    // all (anonymous visitor, or boot before AuthContext's silent refresh) a 401 triggers the refresh instead.
    if (!(await refreshAccessToken())) attempts = { ...attempts, authRetried: true }
  }

  const headers: Record<string, string> = { Accept: 'application/json' }
  if (payload.json !== undefined) headers['Content-Type'] = 'application/json'
  // A FormData body gets its multipart boundary from the browser: never set Content-Type for it.
  if (UNSAFE.has(method)) headers['X-CSRFToken'] = await getCsrfToken()
  const sentToken = bearer ? accessToken : null
  if (sentToken) headers.Authorization = `Bearer ${sentToken}`
  const ifMatch = options.headers?.['If-Match']
  if (ifMatch !== undefined) headers['If-Match'] = ifMatch

  let res: Response
  try {
    res = await fetch(url, {
      method,
      headers,
      body: payload.form ?? (payload.json === undefined ? undefined : JSON.stringify(payload.json)),
      credentials: 'same-origin',
      // D27: see the CSRF bootstrap fetch above.
      referrerPolicy: 'strict-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: options.signal,
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err
    throw new ApiError(0, null)
  }
  if (res.ok) return res

  let data: unknown = null
  try {
    data = await res.json()
  } catch {
    data = null
  }
  const errorBody = (data && typeof data === 'object' && 'error' in data ? data : null) as ApiErrorBody | null
  if (res.status === 403 && errorBody?.error.code === 'csrf_failed' && !attempts.csrfRetried) {
    resetCsrfToken()
    return send(method, path, payload, options, { ...attempts, csrfRetried: true })
  }
  if (res.status === 401) {
    if (bearer && errorBody?.error.code === 'session_drift') {
      // The device binding changed: a refresh cannot help and would only be refused. Sign out now.
      clearAccessToken()
      announceUnauthenticated('session_drift')
      throw new ApiError(res.status, errorBody)
    }
    if (bearer && !attempts.authRetried) {
      if (await refreshAccessToken(sentToken)) return send(method, path, payload, options, { ...attempts, authRetried: true })
    }
    if (bearer) clearAccessToken()
    if (path !== REFRESH_PATH) announceUnauthenticated(errorBody?.error.code ?? 'not_authenticated')
  }
  throw new ApiError(res.status, errorBody)
}

export async function apiRequest<T>(
  method: HttpMethod,
  path: string,
  body?: unknown,
  options: RequestOptions = {},
): Promise<T> {
  const res = await send(method, path, { json: body }, options)
  return readJson<T>(res, path)
}

async function readJson<T>(res: Response, path: string): Promise<T> {
  if (res.status === 204) return undefined as T
  let data: unknown = null
  try {
    data = await res.json()
  } catch {
    data = null
  }
  if (TOKEN_ISSUERS.some((re) => re.test(path)) && data && typeof data === 'object') {
    const issued = data as Record<string, unknown>
    if (typeof issued.access_token === 'string') {
      storeAccessToken(issued.access_token, issued.expires_in)
      delete issued.access_token
      delete issued.token_type
      delete issued.expires_in
    }
  }
  return data as T
}

/** POST multipart form data (WP2). The browser sets the Content-Type boundary. */
export async function apiUpload<T>(path: string, form: FormData, options: RequestOptions = {}): Promise<T> {
  const res = await send('POST', path, { form }, options)
  return readJson<T>(res, path)
}

function safeFileName(header: string | null): string {
  const match = header ? /filename="([^"]*)"/i.exec(header) : null
  const cleaned = (match?.[1] ?? '').replace(/[^A-Za-z0-9._-]/g, '')
  return cleaned.replace(/^\.+/, '') || 'download'
}

/** GET a file with the bearer (a plain link cannot send it) and hand it to the browser as a download. */
export async function apiDownload(path: string, options: RequestOptions = {}): Promise<void> {
  const res = await send('GET', path, {}, options)
  const blob = await res.blob()
  const href = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = href
  link.download = safeFileName(res.headers.get('Content-Disposition'))
  link.rel = 'noopener'
  document.body.appendChild(link)
  link.click()
  link.remove()
  // Some browsers start the download asynchronously: revoking at once can cancel it.
  setTimeout(() => URL.revokeObjectURL(href), 10_000)
}

export const api = {
  get: <T>(path: string, options?: RequestOptions) => apiRequest<T>('GET', path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => apiRequest<T>('POST', path, body ?? {}, options),
  put: <T>(path: string, body: unknown, options?: RequestOptions) => apiRequest<T>('PUT', path, body, options),
  patch: <T>(path: string, body: unknown, options?: RequestOptions) => apiRequest<T>('PATCH', path, body, options),
  delete: <T = void>(path: string, options?: RequestOptions) => apiRequest<T>('DELETE', path, undefined, options),
  upload: <T>(path: string, form: FormData, options?: RequestOptions) => apiUpload<T>(path, form, options),
  download: (path: string, options?: RequestOptions) => apiDownload(path, options),
}
