/** Response shapes of /api/v1/auth/ (docs/SPEC.md 8.1). */

export type MfaMethod = 'totp' | 'webauthn' | 'recovery'

export interface LoginResponse {
  mfa_required: boolean
  methods?: MfaMethod[]
  mfa_enrolment_required?: boolean
}

export interface MfaFactor {
  id: string
  type: 'TOTP' | 'WEBAUTHN'
  created_at: string
}

export interface SessionInfo {
  id: string
  ip: string | null
  ua_family: string
  created_at: string
  last_refreshed_at: string | null
  expires_at: string
  current: boolean
}

export interface ProfileData {
  full_name: string
  phone: string
  address: string
  national_id: string
  date_of_birth: string | null
}

export interface TotpSetup {
  otpauth_uri: string
  secret: string
}

export interface RecoveryCodesStatus {
  remaining: number
  generated_at: string | null
}
