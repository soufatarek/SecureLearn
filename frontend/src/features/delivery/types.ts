/** Delivery API shapes (docs/SPEC.md 8.4). */
export type ContentType = 'PAGE' | 'VIDEO' | 'LINK'

export interface ContentItem {
  id: string
  module_id: string
  type: ContentType
  title: string
  body_html_sanitised: string
  url: string | null
}

export interface CourseModule {
  id: string
  offering_id: string
  title: string
  order_index: number
  published: boolean
  items: ContentItem[]
}

export interface Announcement {
  id: string
  author_name?: string
  body_sanitised: string
  created_at: string
}

export interface ForumPost {
  id: string
  author_id: string
  author_name: string
  body_sanitised: string
  created_at: string
}

export interface MessageRow {
  id: string
  author_id: string
  author_name: string
  recipient_id: string
  recipient_name: string
  body_sanitised: string
  created_at: string
}

export interface Contact {
  id: string
  full_name: string
}

export type AttendanceStatus = 'PRESENT' | 'ABSENT' | 'LATE' | 'EXCUSED'
export const ATTENDANCE_STATUSES: AttendanceStatus[] = ['PRESENT', 'ABSENT', 'LATE', 'EXCUSED']

export interface AttendanceRow {
  id: string
  user_id: string
  user_name: string
  session_date: string
  status: AttendanceStatus
}

/** Subset of the academics roster row (WP3) used by the attendance register. */
export interface RosterRow {
  user_id: string
  user_full_name: string
  role_in_course: string
  status: string
}
