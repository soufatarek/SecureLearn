import { useState } from 'react'
import { Button, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useApiGet } from '@/lib/useApi'
import type { Paginated } from '@/lib/types'
import { percent, type OfferingStats } from './types'

/** Progress dashboard for the signed-in instructor, HoD or registrar (scope enforced by the API). */
export function ReportsPage() {
  const [page, setPage] = useState(1)
  const { data, error, loading } = useApiGet<Paginated<OfferingStats>>('/records/reports/progress/', {
    query: { page },
  })
  return (
    <div>
      <PageHeader
        title="Progress reports"
        subtitle="Aggregates only. Cohorts under 5 students are hidden to protect privacy."
      />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data &&
        (data.results.length === 0 ? (
          <EmptyState title="No offerings in your scope" />
        ) : (
          <>
            <DataTable
              caption="Progress per course offering"
              rows={data.results}
              rowKey={(r) => r.offering_id}
              columns={[
                { header: 'Course', cell: (r) => `${r.course_code} ${r.course_title} (${r.section})` },
                { header: 'Term', cell: (r) => r.term },
                { header: 'Enrolled', cell: (r) => r.enrolled },
                { header: 'Submission rate', cell: (r) => (r.suppressed ? 'Hidden (small cohort)' : percent(r.submission_rate)) },
                { header: 'Mean grade', cell: (r) => (r.suppressed ? 'Hidden' : (r.mean_grade ?? 'n/a')) },
                { header: 'Attendance', cell: (r) => (r.suppressed ? 'Hidden' : percent(r.attendance_rate)) },
              ]}
            />
            <div className="mt-4 flex gap-2">
              <Button variant="secondary" disabled={!data.previous} onClick={() => setPage((p) => p - 1)}>Previous</Button>
              <Button variant="secondary" disabled={!data.next} onClick={() => setPage((p) => p + 1)}>Next</Button>
            </div>
          </>
        ))}
    </div>
  )
}
