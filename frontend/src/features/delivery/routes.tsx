/** WP4 registration point (modules/content, announcements, forums, messages, attendance). */
import type { FeatureModule } from '@/app/types'
import { AdminAnnouncementsPage, CourseAnnouncementsPage, PublicAnnouncementsPage } from './AnnouncementsPages'
import { AttendancePage } from './AttendancePage'
import { ForumPage } from './ForumPage'
import { MessagesPage } from './MessagesPage'
import { CourseHomePage, ModulesPage } from './ModulesPage'

const COURSE_VIEW = { anyPermission: ['content.view', 'content.view_enrolled'] }

export const feature: FeatureModule = {
  name: 'delivery',
  routes: [
    { path: '/announcements', element: <PublicAnnouncementsPage />, access: 'public' },
    { path: '/courses/:offeringId', element: <CourseHomePage />, access: COURSE_VIEW },
    { path: '/courses/:offeringId/modules', element: <ModulesPage />, access: COURSE_VIEW },
    { path: '/courses/:offeringId/announcements', element: <CourseAnnouncementsPage />, access: { anyPermission: ['announcement.view', 'announcement.view_enrolled'] } },
    { path: '/courses/:offeringId/forum', element: <ForumPage />, access: { anyPermission: ['forum.view', 'forum.view_enrolled'] } },
    { path: '/courses/:offeringId/attendance', element: <AttendancePage />, access: { anyPermission: ['attendance.manage', 'attendance.view', 'attendance.view_own'] } },
    { path: '/messages', element: <MessagesPage />, access: 'authenticated' },
    { path: '/admin/announcements', element: <AdminAnnouncementsPage />, access: { anyPermission: ['announcement.manage_public'] } },
  ],
  nav: [
    { label: 'Messages', to: '/messages', section: 'Learning', access: 'authenticated' },
    { label: 'Public announcements', to: '/admin/announcements', section: 'Administration', access: { anyPermission: ['announcement.manage_public'] } },
  ],
}
