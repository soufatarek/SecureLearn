import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import type { CatalogueEntry } from './types'

/** Public course catalogue: OPEN offerings, public fields only. All values render as text. */
export function CataloguePage() {
  const { data, error, loading } = useApiGet<Paginated<CatalogueEntry>>('/academics/public/catalogue/', {
    query: { page_size: 100 },
  })
  return (
    <div>
      <PageHeader title="Course catalogue" subtitle="Courses currently open for enrolment." />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No courses are open right now." />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Open courses"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Code', cell: (r) => r.course_code },
            { header: 'Title', cell: (r) => r.course_title },
            { header: 'Department', cell: (r) => r.department },
            { header: 'Term', cell: (r) => r.term },
            { header: 'Section', cell: (r) => r.section },
            { header: 'Credits', cell: (r) => r.credits },
          ]}
        />
      )}
    </div>
  )
}
