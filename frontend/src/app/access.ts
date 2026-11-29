import type { AuthState } from '@/auth/AuthContext'
import type { RouteAccess } from './types'

export function canAccess(auth: AuthState, access: RouteAccess): boolean {
  if (access === 'public') return true
  if (auth.status !== 'authenticated') return false
  if (access === 'authenticated') return true
  const byRole = access.anyRole ? auth.hasAnyRole(access.anyRole) : false
  const byPerm = access.anyPermission ? auth.hasAnyPermission(access.anyPermission) : false
  return byRole || byPerm
}

/** Only same-origin relative paths are accepted as post-login redirect targets (no open redirect). */
export function safeNextPath(raw: string | null | undefined): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\') || raw.includes('://')) {
    return '/dashboard'
  }
  return raw
}
