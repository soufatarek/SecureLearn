import { DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, Button, Card } from '@/components/ui'
import { useApiGet } from '@/lib/useApi'
import { TranscriptView } from './TranscriptView'
import { percent, type ProgressItem, type Transcript } from './types'

export function MyTranscriptPage() {
  const transcript = useApiGet<Transcript>('/records/my/transcript/')
  const progress = useApiGet<{ results: ProgressItem[] }>('/records/my/progress/')

  return (
    <div className="space-y-6">
      <PageHeader
        title="My transcript"
        subtitle="Only published results appear here."
        actions={<Button variant="secondary" onClick={() => window.print()}>Print</Button>}
      />
      <ErrorBanner error={transcript.error ?? progress.error} />
      {transcript.loading ? <Spinner /> : transcript.data && <TranscriptView transcript={transcript.data} />}
      <Card title="My progress">
        {progress.loading ? (
          <Spinner />
        ) : progress.data && progress.data.results.length > 0 ? (
          <DataTable
            caption="Progress per course"
            rows={progress.data.results}
            rowKey={(r) => r.offering_id}
            columns={[
              { header: 'Course', cell: (r) => `${r.course_code} ${r.course_title}` },
              { header: 'Status', cell: (r) => r.status },
              { header: 'Assignments', cell: (r) => `${r.assignments_submitted}/${r.assignments_total}` },
              { header: 'Attendance', cell: (r) => percent(r.attendance_rate) },
              { header: 'Final score', cell: (r) => r.final_score ?? 'Not published' },
            ]}
          />
        ) : (
          <EmptyState title="No enrolments yet" />
        )}
      </Card>
    </div>
  )
}
