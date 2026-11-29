/** API shapes for the privacy feature (docs/SPEC.md 8.7). */

export interface Consent {
  id: string
  purpose: string
  granted_at: string
  withdrawn_at: string | null
}

export interface ConsentList {
  purposes: string[]
  results: Consent[]
}

export const DSR_TYPES = ['ACCESS', 'RECTIFICATION', 'ERASURE', 'RESTRICTION'] as const
type DsrType = (typeof DSR_TYPES)[number]

export interface Dsr {
  id: string
  type: DsrType
  status: string
  details: string
  handler_note: string
  created_at: string
  completed_at: string | null
}

export interface DsrManaged extends Dsr {
  user_id: string
  user_name: string
  handled_by: string | null
}
