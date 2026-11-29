/** WP3 registration point (academic structure, enrolment, instructor assignment, public catalogue). */
import type { FeatureModule } from '@/app/types'
import { CataloguePage } from './CataloguePage'
import { MyCoursesPage } from './MyCoursesPage'
import { OfferingsPage } from './OfferingsPage'
import { EnrolmentsPage, InstructorsPage } from './RosterPages'
import { CoursesPage, DepartmentsPage, FacultiesPage, ProgrammesPage, TermsPage } from './StructurePages'

const MANAGE = (perm: string) => ({ anyPermission: [perm] })
const OFFERINGS = { anyPermission: ['offering.view', 'offering.manage'] }
const MY_COURSES = { anyPermission: ['enrolment.view_own', 'offering.view'] }

export const feature: FeatureModule = {
  name: 'academics',
  routes: [
    { path: '/catalogue', element: <CataloguePage />, access: 'public' },
    { path: '/my/courses', element: <MyCoursesPage />, access: MY_COURSES },
    { path: '/academics/faculties', element: <FacultiesPage />, access: MANAGE('faculty.manage') },
    { path: '/academics/departments', element: <DepartmentsPage />, access: MANAGE('department.manage') },
    { path: '/academics/programmes', element: <ProgrammesPage />, access: MANAGE('programme.manage') },
    { path: '/academics/terms', element: <TermsPage />, access: MANAGE('term.manage') },
    { path: '/academics/courses', element: <CoursesPage />, access: MANAGE('course.manage') },
    { path: '/academics/offerings', element: <OfferingsPage />, access: OFFERINGS },
    {
      path: '/academics/offerings/:offeringId/enrolments',
      element: <EnrolmentsPage />,
      access: { anyPermission: ['enrolment.view', 'enrolment.manage'] },
    },
    {
      // HoD holds instructor.assign; the registrar assigns through offering.manage + role.grant.
      path: '/academics/offerings/:offeringId/instructors',
      element: <InstructorsPage />,
      access: { anyPermission: ['instructor.assign', 'offering.manage'] },
    },
  ],
  nav: [
    { label: 'My courses', to: '/my/courses', section: 'Learning', access: MY_COURSES },
    { label: 'Offerings', to: '/academics/offerings', section: 'Academic structure', access: OFFERINGS },
    { label: 'Courses', to: '/academics/courses', section: 'Academic structure', access: MANAGE('course.manage') },
    { label: 'Terms', to: '/academics/terms', section: 'Academic structure', access: MANAGE('term.manage') },
    { label: 'Programmes', to: '/academics/programmes', section: 'Academic structure', access: MANAGE('programme.manage') },
    { label: 'Departments', to: '/academics/departments', section: 'Academic structure', access: MANAGE('department.manage') },
    { label: 'Faculties', to: '/academics/faculties', section: 'Academic structure', access: MANAGE('faculty.manage') },
  ],
}
