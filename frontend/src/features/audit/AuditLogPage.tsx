import { useState } from 'react'
import { Button, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'

export interface AuditEntry {
  id: number
  ts: string
  actor_id: string | null
  actor_role: string
  action: string
  object_type: string
  object_id: string
  ip: string | null
  outcome: 'SUCCESS' | 'DENIED' | 'ERROR'
  hash: string
}

interface Filters {
  action: string
  outcome: string
  actor: string
  from: string
  to: string
}
const EMPTY: Filters = { action: '', outcome: '', actor: '', from: '', to: '' }

/** Read-only audit log viewer. Each search is itself audited server-side. */
export function AuditLogPage() {
  const [form, setForm] = useState<Filters>(EMPTY)
  const [applied, setApplied] = useState<Filters>(EMPTY)
  const [page, setPage] = useState(1)

  const query: Record<string, string | number> = { page }
  for (const [key, value] of Object.entries(applied)) {
    if (value) query[key] = key === 'from' || key === 'to' ? new Date(value).toISOString() : value
  }
  const { data, error, loading } = useApiGet<Paginated<AuditEntry>>('/audit/logs/', { query })
  const set = (key: keyof Filters) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value })

  return (
    <div className="space-y-4">
      <PageHeader title="Audit log" subtitle="Read-only. Your searches are recorded." />
      <form
        className="grid gap-3 sm:grid-cols-3"
        onSubmit={(e) => {
          e.preventDefault()
          setPage(1)
          setApplied(form)
        }}
      >
        <TextField label="Action prefix" value={form.action} onChange={set('action')} placeholder="auth." />
        <div className="space-y-1">
          <label htmlFor="audit-outcome" className="block text-sm font-medium text-slate-800">Outcome</label>
          <select id="audit-outcome" value={form.outcome} onChange={set('outcome')} className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
            <option value="">Any</option>
            <option value="SUCCESS">SUCCESS</option>
            <option value="DENIED">DENIED</option>
            <option value="ERROR">ERROR</option>
          </select>
        </div>
        <TextField label="Actor (user id)" value={form.actor} onChange={set('actor')} />
        <TextField label="From" type="datetime-local" value={form.from} onChange={set('from')} />
        <TextField label="To" type="datetime-local" value={form.to} onChange={set('to')} />
        <div className="flex items-end gap-2">
          <Button type="submit">Search</Button>
          <Button variant="secondary" onClick={() => { setForm(EMPTY); setApplied(EMPTY); setPage(1) }}>Reset</Button>
        </div>
      </form>
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data &&
        (data.results.length === 0 ? (
          <EmptyState title="No matching entries" />
        ) : (
          <>
            <DataTable
              caption="Audit entries, newest first"
              rows={data.results}
              rowKey={(r) => String(r.id)}
              columns={[
                { header: 'ID', cell: (r) => r.id },
                { header: 'Time (UTC)', cell: (r) => r.ts },
                { header: 'Actor', cell: (r) => `${r.actor_id ?? 'system'} ${r.actor_role}` },
                { header: 'Action', cell: (r) => r.action },
                { header: 'Object', cell: (r) => `${r.object_type} ${r.object_id}` },
                { header: 'IP', cell: (r) => r.ip ?? '' },
                { header: 'Outcome', cell: (r) => r.outcome },
              ]}
            />
            <p className="text-sm text-slate-600">{data.count} entries</p>
            <div className="flex gap-2">
              <Button variant="secondary" disabled={!data.previous} onClick={() => setPage((p) => p - 1)}>Previous</Button>
              <Button variant="secondary" disabled={!data.next} onClick={() => setPage((p) => p + 1)}>Next</Button>
            </div>
          </>
        ))}
    </div>
  )
}
