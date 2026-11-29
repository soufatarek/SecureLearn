import { useState } from 'react'
import { useAuth } from '@/auth/AuthContext'
import { Button, ErrorBanner } from '@/components/ui'
import { api } from '@/lib/api'
import { ResourcePage, type FieldDef } from './ResourcePage'
import type { Course, Department, Faculty, Programme, Term } from './types'

const FACULTY_FIELDS: FieldDef[] = [{ name: 'name', label: 'Name', type: 'text', maxLength: 200 }]

const DEPARTMENT_FIELDS: FieldDef[] = [
  { name: 'faculty', label: 'Faculty', type: 'select', optionsPath: '/academics/faculties/', createOnly: true },
  { name: 'name', label: 'Name', type: 'text', maxLength: 200 },
]

const PROGRAMME_FIELDS: FieldDef[] = [
  { name: 'department', label: 'Department', type: 'select', optionsPath: '/academics/departments/', createOnly: true },
  { name: 'name', label: 'Name', type: 'text', maxLength: 200 },
  {
    name: 'level',
    label: 'Level',
    type: 'select',
    choices: [
      { value: 'UNDERGRADUATE', label: 'Undergraduate' },
      { value: 'POSTGRADUATE', label: 'Postgraduate' },
    ],
  },
  { name: 'credits', label: 'Credits', type: 'number' },
]

const COURSE_FIELDS: FieldDef[] = [
  { name: 'department', label: 'Department', type: 'select', optionsPath: '/academics/departments/', createOnly: true },
  { name: 'code', label: 'Code', type: 'text', maxLength: 32 },
  { name: 'title', label: 'Title', type: 'text', maxLength: 200 },
  { name: 'credits', label: 'Credits', type: 'number' },
]

const TERM_FIELDS: FieldDef[] = [
  { name: 'name', label: 'Name', type: 'text', maxLength: 100 },
  { name: 'start_date', label: 'Start date', type: 'date' },
  { name: 'end_date', label: 'End date', type: 'date' },
]

export function FacultiesPage() {
  const { hasPermission } = useAuth()
  return (
    <ResourcePage<Faculty>
      title="Faculties"
      endpoint="/academics/faculties/"
      canWrite={hasPermission('faculty.manage')}
      fields={FACULTY_FIELDS}
      columns={[{ header: 'Name', cell: (r) => r.name }]}
    />
  )
}

export function DepartmentsPage() {
  const { hasPermission } = useAuth()
  return (
    <ResourcePage<Department>
      title="Departments"
      endpoint="/academics/departments/"
      canWrite={hasPermission('department.manage')}
      fields={DEPARTMENT_FIELDS}
      columns={[
        { header: 'Name', cell: (r) => r.name },
        { header: 'Faculty', cell: (r) => r.faculty_name },
      ]}
    />
  )
}

export function ProgrammesPage() {
  const { hasPermission } = useAuth()
  return (
    <ResourcePage<Programme>
      title="Programmes"
      endpoint="/academics/programmes/"
      canWrite={hasPermission('programme.manage')}
      fields={PROGRAMME_FIELDS}
      columns={[
        { header: 'Name', cell: (r) => r.name },
        { header: 'Department', cell: (r) => r.department_name },
        { header: 'Level', cell: (r) => r.level },
        { header: 'Credits', cell: (r) => r.credits },
      ]}
    />
  )
}

export function CoursesPage() {
  const { hasPermission } = useAuth()
  return (
    <ResourcePage<Course>
      title="Courses"
      endpoint="/academics/courses/"
      canWrite={hasPermission('course.manage')}
      fields={COURSE_FIELDS}
      columns={[
        { header: 'Code', cell: (r) => r.code },
        { header: 'Title', cell: (r) => r.title },
        { header: 'Department', cell: (r) => r.department_name },
        { header: 'Credits', cell: (r) => r.credits },
      ]}
    />
  )
}

function MakeCurrent({ term, reload }: { term: Term; reload: () => void }) {
  const [error, setError] = useState<unknown>(null)
  if (term.is_current) return null
  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          setError(null)
          api.post(`/academics/terms/${term.id}/make-current/`).then(reload).catch(setError)
        }}
      >
        Make current
      </Button>
      <ErrorBanner error={error} />
    </>
  )
}

export function TermsPage() {
  const { hasPermission } = useAuth()
  return (
    <ResourcePage<Term>
      title="Terms"
      endpoint="/academics/terms/"
      canWrite={hasPermission('term.manage')}
      fields={TERM_FIELDS}
      rowActions={(row, reload) => <MakeCurrent term={row} reload={reload} />}
      columns={[
        { header: 'Name', cell: (r) => r.name },
        { header: 'Starts', cell: (r) => r.start_date },
        { header: 'Ends', cell: (r) => r.end_date },
        { header: 'Current', cell: (r) => (r.is_current ? 'Yes' : 'No') },
      ]}
    />
  )
}
