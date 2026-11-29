import { Link } from 'react-router-dom'
import { useAuth } from '@/auth/AuthContext'
import { DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { MyEnrolment, Offering } from './types'

function StudentCourses() {
  const { data, error, loading } = useApiGet<Paginated<MyEnrolment>>('/academics/my/enrolments/', {
    query: { page_size: 100 },
  })
  return (
    <>
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="You are not enrolled in any course." />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="My courses"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Code', cell: (r) => r.course_code },
            { header: 'Title', cell: (r) => r.course_title },
            { header: 'Term', cell: (r) => r.term_name },
            { header: 'Section', cell: (r) => r.section },
            { header: 'Status', cell: (r) => r.status },
            { header: 'Open', cell: (r) => <Link className="text-indigo-700 underline" to={`/courses/${r.offering_id}`}>Course page</Link> },
          ]}
        />
      )}
    </>
  )
}

function StaffCourses() {
  const { data, error, loading } = useApiGet<Paginated<Offering>>('/academics/offerings/', {
    query: { page_size: 100 },
  })
  return (
    <>
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No course offerings in your scope." />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="My courses"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Code', cell: (r) => r.course_code },
            { header: 'Title', cell: (r) => r.course_title },
            { header: 'Term', cell: (r) => r.term_name },
            { header: 'Section', cell: (r) => r.section },
            { header: 'Status', cell: (r) => r.status },
            { header: 'Open', cell: (r) => <Link className="text-indigo-700 underline" to={`/courses/${r.id}`}>Course page</Link> },
          ]}
        />
      )}
    </>
  )
}

/** Students see their enrolments; staff see the offerings in their scope. */
export function MyCoursesPage() {
  const { hasPermission } = useAuth()
  return (
    <div>
      <PageHeader title="My courses" />
      {hasPermission('enrolment.view_own') ? <StudentCourses /> : <StaffCourses />}
    </div>
  )
}
