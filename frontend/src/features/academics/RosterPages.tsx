import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, type Column } from '@/components/ui'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { InstructorRow, RosterEntry } from './types'
import { UserPicker } from './UserPicker'

export function EnrolmentsPage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const canManage = hasPermission('enrolment.manage')
  const base = `/academics/offerings/${encodeURIComponent(offeringId)}/enrolments/`
  const { data, error, loading, reload } = useApiGet<Paginated<RosterEntry>>(base, { query: { page_size: 100 } })
  const [actionError, setActionError] = useState<unknown>(null)

  const setStatus = (row: RosterEntry, status: 'WITHDRAWN' | 'COMPLETED') => {
    setActionError(null)
    api.patch(`/academics/enrolments/${row.id}/`, { status }).then(reload).catch(setActionError)
  }

  const columns: Column<RosterEntry>[] = [
    { header: 'Name', cell: (r) => r.user_full_name },
    { header: 'Role', cell: (r) => r.role_in_course },
    { header: 'Status', cell: (r) => r.status },
  ]
  if (canManage) {
    columns.push({
      header: 'Actions',
      cell: (r) =>
        r.role_in_course === 'STUDENT' && r.status === 'ACTIVE' ? (
          <span className="flex gap-2">
            <Button variant="secondary" onClick={() => setStatus(r, 'COMPLETED')}>
              Mark completed
            </Button>
            <Button variant="danger" onClick={() => setStatus(r, 'WITHDRAWN')}>
              Withdraw
            </Button>
          </span>
        ) : null,
    })
  }

  return (
    <div>
      <PageHeader title="Enrolments" subtitle="Course roster" />
      {canManage && (
        <Card title="Enrol a student">
          <UserPicker
            label="Find student by name or email"
            actionLabel="Enrol"
            onPick={async (u) => {
              await api.post(base, { user_id: u.id })
              reload()
            }}
          />
        </Card>
      )}
      <div className="mt-4 space-y-3">
        <ErrorBanner error={error ?? actionError} />
        {loading && <Spinner />}
        {data && data.results.length === 0 && <EmptyState title="Nobody is enrolled yet." />}
        {data && data.results.length > 0 && (
          <DataTable caption="Roster" rows={data.results} rowKey={(r) => r.id} columns={columns} />
        )}
      </div>
    </div>
  )
}

export function InstructorsPage() {
  const { offeringId = '' } = useParams()
  const base = `/academics/offerings/${encodeURIComponent(offeringId)}/instructors/`
  const { data, error, loading, reload } = useApiGet<Paginated<InstructorRow>>(base)
  const [actionError, setActionError] = useState<unknown>(null)

  const remove = (row: InstructorRow) => {
    setActionError(null)
    api.delete(`${base}${encodeURIComponent(row.user_id)}/`).then(reload).catch(setActionError)
  }

  return (
    <div>
      <PageHeader title="Instructors" subtitle="Assignments end automatically at the end of the term." />
      <Card title="Assign an instructor">
        <UserPicker
          label="Find person by name or email"
          actionLabel="Assign"
          onPick={async (u) => {
            await api.post(base, { user_id: u.id })
            reload()
          }}
        />
      </Card>
      <div className="mt-4 space-y-3">
        <ErrorBanner error={error ?? actionError} />
        {loading && <Spinner />}
        {data && data.results.length === 0 && <EmptyState title="No instructors assigned." />}
        {data && data.results.length > 0 && (
          <DataTable
            caption="Instructors"
            rows={data.results}
            rowKey={(r) => r.grant_id}
            columns={[
              { header: 'Name', cell: (r) => r.full_name },
              {
                header: 'Access ends',
                cell: (r) => (r.valid_to ? new Date(r.valid_to).toLocaleDateString() : 'No end date'),
              },
              {
                header: 'Actions',
                cell: (r) => (
                  <Button variant="danger" onClick={() => remove(r)}>
                    Remove
                  </Button>
                ),
              },
            ]}
          />
        )}
      </div>
    </div>
  )
}
