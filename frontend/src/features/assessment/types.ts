/** Response shapes of /api/v1/assessment/ (docs/SPEC.md section 8.5). Scores are decimal strings. */

export interface RubricCriterion {
  criterion: string
  max_points: string
}

export interface Assignment {
  id: string
  offering: string
  title: string
  instructions: string
  due_at: string
  max_score: string
  rubric?: RubricCriterion[] | null
}

/** "Criterion | points" per line -> rubric; returns an error message instead when malformed. */
export function parseRubric(text: string): RubricCriterion[] | string {
  const lines = text.split('\n').map((l) => l.trim()).filter(Boolean)
  if (lines.length > 20) return 'At most 20 criteria'
  const out: RubricCriterion[] = []
  for (const line of lines) {
    const idx = line.lastIndexOf('|')
    const criterion = idx > 0 ? line.slice(0, idx).trim() : ''
    const points = idx > 0 ? line.slice(idx + 1).trim() : ''
    if (!criterion || criterion.length > 200 || !isScore(points) || Number(points) <= 0) {
      return 'Write each criterion as "Name | points" with points above 0'
    }
    out.push({ criterion, max_points: points })
  }
  return out
}

/** "8.50 (5.50 + 3.00)" when a rubric breakdown exists. */
export function scoreWithBreakdown(score: string, parts?: string[] | null): string {
  return parts && parts.length ? `${score} (${parts.join(' + ')})` : score
}

export interface OwnSubmission {
  id: string
  assignment: string
  answer_html_sanitised: string
  submitted_at: string
  is_late: boolean
}

export interface StaffSubmission extends OwnSubmission {
  student: string
  student_name: string
  similarity_score: string | null
}

export interface Quiz {
  id: string
  offering: string
  title: string
  time_limit: number
}

type QuestionType = 'MCQ' | 'TRUE_FALSE' | 'SHORT' | 'ESSAY'

/** Staff view: the key is never returned, only whether one is set. */
export interface StaffQuestion {
  id: string
  type: QuestionType
  body: string
  options: string[] | null
  has_answer_key: boolean
}

export interface AttemptQuestion {
  id: string
  type: QuestionType
  body: string
  options: string[] | null
}

export type AnswerValue = string | boolean | number[]

export interface Attempt {
  id: string
  quiz: string
  started_at: string
  submitted_at: string | null
  score: string | null
  answers: Record<string, AnswerValue>
  time_limit: number
  deadline: string
  server_time: string
  questions: AttemptQuestion[]
}

export interface StaffAttempt {
  id: string
  student: string
  student_name: string
  started_at: string
  submitted_at: string | null
  score: string | null
  answers: Record<string, AnswerValue>
  marks: Record<string, number>
}

type GradeStatus = 'DRAFT' | 'SUBMITTED' | 'APPROVED' | 'PUBLISHED'
type AssessmentType = 'ASSIGNMENT' | 'QUIZ' | 'FINAL'

export interface Grade {
  id: string
  enrolment: string
  student_id: string
  student_name: string
  offering_id: string
  course_code: string
  assessment_type: AssessmentType
  assessment_id: string
  assessment_title: string
  score: string
  rubric_scores?: string[] | null
  status: GradeStatus
  graded_by: string
  approved_by: string | null
  /** Optimistic-concurrency version (D35): sent back as If-Match when the grade is edited. */
  version: number
  updated_at: string
}

export interface MyGrade {
  id: string
  offering_id: string
  course_code: string
  course_title: string
  assessment_type: AssessmentType
  assessment_title: string
  score: string
  rubric_scores?: string[] | null
  published_at: string
}

export interface GradeRequest {
  id: string
  grade_id: string
  kind: 'APPEAL' | 'CORRECTION'
  student_name: string
  course_code: string
  assessment_type: AssessmentType
  current_score: string
  requested_by: string
  requested_by_name: string
  reason: string
  proposed_score: string | null
  status: 'OPEN' | 'APPROVED' | 'REJECTED'
  decided_at: string | null
  decision_note: string
  created_at: string
}

export interface RosterEntry {
  id: string
  user_id: string
  user_full_name: string
  role_in_course: 'STUDENT' | 'INSTRUCTOR'
  status: string
}

const SCORE_RE = /^\d{1,3}(\.\d{1,2})?$/
export const isScore = (value: string): boolean => SCORE_RE.test(value.trim())

export const fmtDate = (iso: string): string => new Date(iso).toLocaleString()

/** Coursework file receipt (docs/SPEC.md section 8.5, WP2). `original_filename` is display text only. */
export type ScanStatus = 'PENDING' | 'CLEAN' | 'INFECTED'

export interface SubmissionFileReceipt {
  id: string
  assignment_id: string
  original_filename: string
  extension: 'pdf' | 'docx' | 'zip'
  size_bytes: number
  sha256: string
  received_at: string
  is_late: boolean
  scan_status: ScanStatus
  receipt: string
}

export interface StaffSubmissionFile extends SubmissionFileReceipt {
  student: { id: string; full_name: string }
}
