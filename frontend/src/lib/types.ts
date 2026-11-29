/** Shared API types. Mirrors docs/SPEC.md "API conventions". FROZEN: add feature types in your feature folder. */

export type RoleCode = 'STUDENT' | 'INSTRUCTOR' | 'HOD' | 'REGISTRAR' | 'AUDITOR' | 'SYSADMIN'
export type ScopeType = 'UNIVERSITY' | 'FACULTY' | 'DEPARTMENT' | 'COURSE'

interface RoleGrant {
  role: RoleCode
  scope_type: ScopeType
  scope_id: string | null
  valid_to: string | null
}

/** GET /api/v1/auth/me/ */
export interface Me {
  id: string
  email: string
  full_name: string
  mfa_enabled: boolean
  /** Staff without a factor while MFA is required: the session is enrolment-only (SPEC 8.1). */
  mfa_enrolment_required?: boolean
  roles: RoleGrant[]
  permissions: string[]
}

/** DRF page-number pagination envelope. */
export interface Paginated<T> {
  count: number
  next: string | null
  previous: string | null
  results: T[]
}

/** Error body returned by every endpoint on failure. */
export interface ApiErrorBody {
  error: {
    code: string
    message: string
    request_id: string | null
    fields?: Record<string, string[] | Record<string, unknown>>
  }
}
