import { Card, DataTable, EmptyState } from '@/components/ui'
import type { Transcript } from './types'

/** Printable transcript (print stylesheet utilities hide nothing sensitive: no files are stored). */
export function TranscriptView({ transcript }: { transcript: Transcript }) {
  return (
    <Card title={`Transcript: ${transcript.student.full_name}`}>
      {transcript.rows.length === 0 ? (
        <EmptyState title="No published results yet" />
      ) : (
        <DataTable
          caption="Published course results"
          rows={transcript.rows}
          rowKey={(r) => `${r.course_code}-${r.term}-${r.section}`}
          columns={[
            { header: 'Course', cell: (r) => `${r.course_code} ${r.course_title}` },
            { header: 'Term', cell: (r) => r.term },
            { header: 'Credits', cell: (r) => r.credits },
            { header: 'Score', cell: (r) => r.score },
            { header: 'Result', cell: (r) => (r.passed ? 'Pass' : 'Fail') },
          ]}
        />
      )}
      <p className="mt-4 text-sm text-slate-700">
        Credits passed: <strong>{transcript.credits_passed}</strong> (pass mark {transcript.pass_mark}).
        {transcript.read_only && ' This record is read-only.'}
      </p>
    </Card>
  )
}
