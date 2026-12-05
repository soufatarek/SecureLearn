/**
 * Session state for the SPA. FROZEN (foundation); WP3 token handling approved.
 *
 * Script never sees the refresh token (HttpOnly cookie). The short-lived access token is held in memory
 * by lib/api.ts; on load the SPA silently refreshes it (so a page reload stays signed in) and then reads
 * identity from GET /api/v1/auth/me/. Role/permission checks here are for UX only; the API enforces
 * every rule server-side.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError, api, clearAccessToken, refreshAccessToken, resetCsrfToken, UNAUTHENTICATED_EVENT } from '@/lib/api'
import type { Me, RoleCode } from '@/lib/types'

type Status = 'loading' | 'authenticated' | 'anonymous'

export interface AuthState {
  status: Status
  me: Me | null
  /** Re-read /auth/me/ (call after login, MFA, role changes). */
  refresh: () => Promise<void>
  /** POST /auth/logout/ then clear local state. */
  logout: () => Promise<void>
  hasRole: (role: RoleCode) => boolean
  hasAnyRole: (roles: readonly RoleCode[]) => boolean
  hasPermission: (code: string) => boolean
  hasAnyPermission: (codes: readonly string[]) => boolean
}

const AuthContext = createContext<AuthState | null>(null)

let lastSignOutReason: 'drift' | null = null

/** Why the last sign-out happened, once: LoginPage shows a message for 'drift' (D33) and clears it. */
export function takeSignOutReason(): 'drift' | null {
  const reason = lastSignOutReason
  lastSignOutReason = null
  return reason
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>('loading')
  const [me, setMe] = useState<Me | null>(null)

  const clear = useCallback(() => {
    setMe(null)
    setStatus('anonymous')
  }, [])

  const refresh = useCallback(async () => {
    try {
      const data = await api.get<Me>('/auth/me/')
      setMe(data)
      setStatus('authenticated')
    } catch (err) {
      if (err instanceof ApiError && [401, 403, 404].includes(err.status)) clear()
      else {
        clear()
        throw err
      }
    }
  }, [clear])

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout/')
    } finally {
      clearAccessToken()
      resetCsrfToken()
      clear()
    }
  }, [clear])

  useEffect(() => {
    // Silent refresh on load: the HttpOnly refresh cookie yields a new in-memory access token.
    refreshAccessToken()
      .then((ok) => (ok ? refresh() : clear()))
      .catch(() => undefined)
    const onUnauthenticated = (event: Event) => {
      const code = (event as CustomEvent<{ code?: string }>).detail?.code
      if (code === 'session_drift') lastSignOutReason = 'drift'
      clear()
    }
    window.addEventListener(UNAUTHENTICATED_EVENT, onUnauthenticated)
    return () => window.removeEventListener(UNAUTHENTICATED_EVENT, onUnauthenticated)
  }, [refresh, clear])

  const value = useMemo<AuthState>(() => {
    const roles = new Set(me?.roles.map((g) => g.role) ?? [])
    const perms = new Set(me?.permissions ?? [])
    return {
      status,
      me,
      refresh,
      logout,
      hasRole: (role) => roles.has(role),
      hasAnyRole: (list) => list.some((r) => roles.has(r)),
      hasPermission: (code) => perms.has(code),
      hasAnyPermission: (codes) => codes.some((c) => perms.has(c)),
    }
  }, [status, me, refresh, logout])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>')
  return ctx
}
