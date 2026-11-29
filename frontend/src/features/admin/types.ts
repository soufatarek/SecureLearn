import type { RoleCode, ScopeType } from '@/lib/types'

export type UserStatus = 'ACTIVE' | 'LOCKED' | 'SUSPENDED' | 'DELETED'
export const USER_STATUSES: UserStatus[] = ['ACTIVE', 'LOCKED', 'SUSPENDED', 'DELETED']

export interface AdminUser {
  id: string
  email: string
  full_name: string
  status: UserStatus
  mfa_enabled: boolean
  last_login_at: string | null
  created_at: string
}

export interface SensitiveProfile {
  national_id: string | null
  phone: string | null
  date_of_birth: string | null
  address: string | null
}

export interface Grant {
  id: string
  user_id: string
  user_email: string
  user_full_name: string
  role: RoleCode
  scope_type: ScopeType
  scope_id: string | null
  granted_by_id: string | null
  valid_from: string
  valid_to: string | null
  active: boolean
}

export interface ReviewItem {
  id: string
  user_id: string
  user_email: string
  user_full_name: string
  role: RoleCode
  scope_type: ScopeType
  scope_id: string | null
  valid_from: string
  valid_to: string | null
  last_reviewed_at: string | null
  expired: boolean
  unreviewed: boolean
  no_expiry: boolean
  is_own: boolean
}

export interface SystemSettings {
  version: string
  environment: string
  debug: boolean
  hibp_enabled: boolean
  mfa_required_for_staff: boolean
  session: { idle_timeout_seconds: number; absolute_timeout_seconds: number }
  lockout: { threshold: number; window_seconds: number; captcha_threshold: number }
  throttle_rates: Record<string, string>
  encryption_active_key_id: string | null
  database_vendor: string
  unapplied_migrations: number
}

export const ROLE_CODES: RoleCode[] = ['STUDENT', 'INSTRUCTOR', 'HOD', 'REGISTRAR', 'AUDITOR', 'SYSADMIN']
export const SCOPE_TYPES: ScopeType[] = ['UNIVERSITY', 'FACULTY', 'DEPARTMENT', 'COURSE']
