import { DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useApiGet } from '@/lib/useApi'
import type { Certificate } from './types'

export function MyCertificatesPage() {
  const { data, error, loading } = useApiGet<{ results: Certificate[] }>('/records/my/certificates/')
  return (
    <div>
      <PageHeader title="My certificates" subtitle="Issued for completed courses you passed." />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data &&
        (data.results.length === 0 ? (
          <EmptyState title="No certificates yet" />
        ) : (
          <DataTable
            caption="Certificates"
            rows={data.results}
            rowKey={(c) => c.verification_code}
            columns={[
              { header: 'Course', cell: (c) => `${c.course.code} ${c.course.title}` },
              { header: 'Term', cell: (c) => c.term },
              { header: 'Issued to', cell: (c) => c.issued_to },
              { header: 'Verification code', cell: (c) => <code>{c.verification_code}</code> },
            ]}
          />
        ))}
    </div>
  )
}
