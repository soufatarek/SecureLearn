import { useState } from 'react'
import { Button, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { DsrManaged } from './types'

const NEXT_STATUS: Record<string, { label: string; status: string; variant: 'primary' | 'secondary' | 'danger' }[]> = {
  OPEN: [
    { label: 'Start', status: 'IN_PROGRESS', variant: 'secondary' },
    { label: 'Complete', status: 'COMPLETED', variant: 'primary' },
    { label: 'Reject', status: 'REJECTED', variant: 'danger' },
  ],
  IN_PROGRESS: [
    { label: 'Complete', status: 'COMPLETED', variant: 'primary' },
    { label: 'Reject', status: 'REJECTED', variant: 'danger' },
  ],
}

/** Registrar/DPO queue. Auditors and sysadmins can view but not process (no dsr.process). */
export function RequestsAdminPage() {
  const { hasPermission } = useAuth()
  const canProcess = hasPermission('dsr.process')
  const [page, setPage] = useState(1)
  const { data, error, loading, reload } = useApiGet<Paginated<DsrManaged>>('/privacy/dsr/manage/', {
    query: { page },
  })
  const [actionError, setActionError] = useState<unknown>(null)
  const [note, setNote] = useState('')

  async function process(row: DsrManaged, status: string) {
    if (status === 'COMPLETED' && row.type === 'ERASURE' &&
        !window.confirm('Completing an erasure request anonymises this account. This cannot be undone. Continue?')) {
      return
    }
    setActionError(null)
    try {
      await api.post(`/privacy/dsr/${row.id}/process/`, { status, note: note.trim() })
      setNote('')
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  return (
    <div>
      <PageHeader title="Data-subject requests" subtitle="Access, rectification, erasure and restriction requests." />
      <ErrorBanner error={error ?? actionError} />
      {canProcess && (
        <div className="mb-4 max-w-xl">
          <TextField
            label="Note for the next action (optional, shown to the requester)"
            value={note}
            maxLength={2000}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
      )}
      {loading && <Spinner />}
      {data &&
        (data.results.length === 0 ? (
          <EmptyState title="No requests" />
        ) : (
          <>
            <DataTable
              caption="Data-subject requests"
              rows={data.results}
              rowKey={(r) => r.id}
              columns={[
                { header: 'Requester', cell: (r) => r.user_name },
                { header: 'Type', cell: (r) => r.type },
                { header: 'Status', cell: (r) => r.status },
                { header: 'Details', cell: (r) => r.details },
                { header: 'Handler note', cell: (r) => r.handler_note },
                { header: 'Submitted', cell: (r) => new Date(r.created_at).toLocaleDateString() },
                {
                  header: 'Actions',
                  cell: (r) =>
                    canProcess ? (
                      <div className="flex gap-2">
                        {(NEXT_STATUS[r.status] ?? []).map((a) => (
                          <Button key={a.status} variant={a.variant} onClick={() => void process(r, a.status)}>
                            {a.label}
                          </Button>
                        ))}
                      </div>
                    ) : null,
                },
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
