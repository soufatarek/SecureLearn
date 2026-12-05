/**
 * The only HTTP client the SPA uses. FROZEN (foundation).
 *
 * - Same-origin cookie session (HttpOnly, SameSite=Strict); credentials: 'same-origin'.
 * - No tokens in localStorage/sessionStorage (ESLint enforces). The CSRF token is fetched
 *   from GET /api/v1/csrf/ and kept in memory only, then sent as X-CSRFToken on writes.
 * - Paths are relative to /api/v1 and must start with '/'; absolute URLs are rejected so
 *   user data can never redirect a request to another origin.
 * - On 401 a 'sl:unauthenticated' event is dispatched; AuthContext listens and logs out.
 * - Errors throw ApiError carrying the server's code, message, field errors and request_id.
 */
import type { ApiErrorBody } from './types'

const API_BASE = '/api/v1'
const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
export const UNAUTHENTICATED_EVENT = 'sl:unauthenticated'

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

let csrfToken: string | null = null
let csrfPromise: Promise<string> | null = null

/** Call after login and logout: Django rotates the CSRF token when the session changes. */
export function resetCsrfToken(): void {
  csrfToken = null
  csrfPromise = null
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

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>
  signal?: AbortSignal
}

export async function apiRequest<T>(
  method: HttpMethod,
  path: string,
  body?: unknown,
  options: RequestOptions = {},
  retried = false,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (UNSAFE.has(method)) headers['X-CSRFToken'] = await getCsrfToken()

  let res: Response
  try {
    res = await fetch(buildUrl(path, options.query), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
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

  if (res.status === 204) return undefined as T
  let data: unknown = null
  try {
    data = await res.json()
  } catch {
    data = null
  }
  if (res.ok) return data as T

  const errorBody = (data && typeof data === 'object' && 'error' in data ? data : null) as ApiErrorBody | null
  if (res.status === 403 && errorBody?.error.code === 'csrf_failed' && !retried) {
    resetCsrfToken()
    return apiRequest<T>(method, path, body, options, true)
  }
  if (res.status === 401) window.dispatchEvent(new Event(UNAUTHENTICATED_EVENT))
  throw new ApiError(res.status, errorBody)
}

export const api = {
  get: <T>(path: string, options?: RequestOptions) => apiRequest<T>('GET', path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => apiRequest<T>('POST', path, body ?? {}, options),
  put: <T>(path: string, body: unknown, options?: RequestOptions) => apiRequest<T>('PUT', path, body, options),
  patch: <T>(path: string, body: unknown, options?: RequestOptions) => apiRequest<T>('PATCH', path, body, options),
  delete: <T = void>(path: string, options?: RequestOptions) => apiRequest<T>('DELETE', path, undefined, options),
}
