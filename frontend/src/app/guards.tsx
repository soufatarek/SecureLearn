import type { ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '@/auth/AuthContext'
import { Spinner } from '@/components/ui'
import { ForbiddenPage } from '@/pages/ForbiddenPage'
import { canAccess } from './access'
import type { RouteAccess } from './types'

/** The only page an enrolment-only session (staff without MFA, SPEC 8.1) can use. */
export const MFA_ENROLMENT_PATH = '/account/security'

/**
 * Route guard: anonymous -> /login?next=..., enrolment-only session -> /account/security,
 * signed in without access -> 403 page. UX only: the API refuses everything else with mfa_required.
 */
export function RequireAccess({ access, children }: { access: RouteAccess; children: ReactNode }) {
  const auth = useAuth()
  const location = useLocation()
  if (access === 'public') return <>{children}</>
  if (auth.status === 'loading') return <Spinner label="Checking your session" />
  if (auth.status === 'anonymous') {
    const next = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?next=${next}`} replace />
  }
  if (auth.me?.mfa_enrolment_required && location.pathname !== MFA_ENROLMENT_PATH) {
    return <Navigate to={MFA_ENROLMENT_PATH} replace />
  }
  if (!canAccess(auth, access)) return <ForbiddenPage />
  return <>{children}</>
}
