import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { ATTENDANCE_STATUSES, type AttendanceRow, type AttendanceStatus, type RosterRow } from './types'

const today = () => new Date().toISOString().slice(0, 10)

function Register({ offeringId, onSaved }: { offeringId: string; onSaved: () => void }) {
  const roster = useApiGet<Paginated<RosterRow>>(`/academics/offerings/${offeringId}/enrolments/`, {
    query: { page_size: 100 },
  })
  const [date, setDate] = useState(today())
  const [marks, setMarks] = useState<Record<string, AttendanceStatus>>({})
  const [error, setError] = useState<unknown>(null)
  const [saved, setSaved] = useState(false)
  const students = (roster.data?.results ?? []).filter((r) => r.role_in_course === 'STUDENT' && r.status === 'ACTIVE')

  const save = () => {
    setError(null)
    setSaved(false)
    const records = students.map((s) => ({ user_id: s.user_id, status: marks[s.user_id] ?? 'PRESENT' }))
    api
      .post(`/delivery/offerings/${offeringId}/attendance/`, { session_date: date, records })
      .then(() => {
        setSaved(true)
        onSaved()
      })
      .catch(setError)
  }

  return (
    <Card title="Take attendance">
      {roster.loading && <Spinner />}
      <ErrorBanner error={roster.error ?? error} />
      <div className="mb-4 space-y-1">
        <label htmlFor="session-date" className="block text-sm font-medium text-slate-800">
          Session date
        </label>
        <input
          id="session-date"
          type="date"
          value={date}
          max={today()}
          onChange={(e) => setDate(e.target.value)}
          className="rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
      </div>
      {students.length === 0 && !roster.loading ? (
        <EmptyState title="No active students" />
      ) : (
        <DataTable
          caption="Attendance register"
          rows={students}
          rowKey={(s) => s.user_id}
          columns={[
            { header: 'Student', cell: (s) => s.user_full_name },
            {
              header: 'Status',
              cell: (s) => (
                <select
                  aria-label={`Status for ${s.user_full_name}`}
                  value={marks[s.user_id] ?? 'PRESENT'}
                  onChange={(e) => setMarks({ ...marks, [s.user_id]: e.target.value as AttendanceStatus })}
                  className="rounded-md border border-slate-300 px-2 py-1 text-sm"
                >
                  {ATTENDANCE_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              ),
            },
          ]}
        />
      )}
      <div className="mt-4 flex items-center gap-3">
        <Button onClick={save} disabled={students.length === 0}>
          Save register
        </Button>
        {saved && (
          <span role="status" className="text-sm text-green-800">
            Saved
          </span>
        )}
      </div>
    </Card>
  )
}

export function AttendancePage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const { data, error, loading, reload } = useApiGet<Paginated<AttendanceRow>>(
    `/delivery/offerings/${offeringId}/attendance/`,
    { query: { page_size: 100 } },
  )
  return (
    <div className="space-y-6">
      <PageHeader title="Attendance" />
      {hasPermission('attendance.manage') && <Register offeringId={offeringId} onSaved={reload} />}
      {loading && <Spinner />}
      <ErrorBanner error={error} />
      {data && data.results.length === 0 && <EmptyState title="No attendance recorded" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Recorded attendance"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Date', cell: (r) => r.session_date },
            { header: 'Student', cell: (r) => r.user_name },
            { header: 'Status', cell: (r) => r.status },
          ]}
        />
      )}
    </div>
  )
}
