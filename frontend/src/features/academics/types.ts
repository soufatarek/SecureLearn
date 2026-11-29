/** Types mirroring the academics API (docs/SPEC.md section 8.3). */
export type OfferingStatus = 'DRAFT' | 'OPEN' | 'CLOSED' | 'ARCHIVED'

export interface Faculty {
  id: string
  name: string
}
export interface Department {
  id: string
  faculty: string
  faculty_name: string
  name: string
}
export interface Programme {
  id: string
  department: string
  department_name: string
  name: string
  level: 'UNDERGRADUATE' | 'POSTGRADUATE'
  credits: number
}
export interface Term {
  id: string
  name: string
  start_date: string
  end_date: string
  is_current: boolean
}
export interface Course {
  id: string
  department: string
  department_name: string
  code: string
  title: string
  credits: number
}
export interface Offering {
  id: string
  course: string
  course_code: string
  course_title: string
  course_credits: number
  department_name: string
  term: string
  term_name: string
  section: string
  status: OfferingStatus
}
export interface CatalogueEntry {
  id: string
  course_code: string
  course_title: string
  credits: number
  department: string
  term: string
  section: string
}
export interface RosterEntry {
  id: string
  user_id: string
  user_full_name: string
  role_in_course: 'STUDENT' | 'INSTRUCTOR'
  status: 'ACTIVE' | 'WITHDRAWN' | 'COMPLETED'
}
export interface MyEnrolment {
  id: string
  offering_id: string
  course_code: string
  course_title: string
  credits: number
  term_name: string
  section: string
  offering_status: OfferingStatus
  role_in_course: string
  status: string
}
export interface InstructorRow {
  grant_id: string
  user_id: string
  full_name: string
  valid_to: string | null
}
export interface UserHit {
  id: string
  full_name: string
  email: string
}

export const NEXT_STATUSES: Record<OfferingStatus, OfferingStatus[]> = {
  DRAFT: ['OPEN'],
  OPEN: ['CLOSED'],
  CLOSED: ['OPEN', 'ARCHIVED'],
  ARCHIVED: [],
}
