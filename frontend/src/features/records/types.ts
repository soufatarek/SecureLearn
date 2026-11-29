/** API shapes for the records feature (docs/SPEC.md 8.6). Scores are 2-dp strings. */

interface TranscriptRow {
  course_code: string
  course_title: string
  credits: number
  term: string
  section: string
  enrolment_status: string
  score: string
  passed: boolean
}

export interface Transcript {
  student: { id: string; full_name: string }
  pass_mark: number
  rows: TranscriptRow[]
  credits_passed: number
  read_only: boolean
}

export interface Certificate {
  course: { code: string; title: string }
  term: string
  issued_to: string
  verification_code: string
}

export interface ProgressItem {
  offering_id: string
  course_code: string
  course_title: string
  term: string
  status: string
  assignments_total: number
  assignments_submitted: number
  attendance_rate: number | null
  final_score: string | null
}

export interface OfferingStats {
  offering_id: string
  course_code: string
  course_title: string
  term: string
  section: string
  enrolled: number
  suppressed: boolean
  submission_rate: number | null
  mean_grade: string | null
  attendance_rate: number | null
}

export interface ExportResult {
  filename: string
  row_count: number
  csv: string
}

export interface UserLookup {
  id: string
  full_name: string
  email: string
}

export function percent(value: number | null): string {
  return value === null ? 'n/a' : `${Math.round(value * 100)}%`
}
