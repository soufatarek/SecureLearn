import { useState } from 'react'
import { Button, Card, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useApiGet } from '@/lib/useApi'

type BackupState = 'OK' | 'STALE' | 'FAILED' | 'UNKNOWN'

interface BackupStatus {
  last_ok_at: string | null
  status: BackupState
}

export interface SecurityDashboard {
  generated_at: string
  window_hours: number
  failed_logins: {
    total: number
    lockouts: number
    by_hour: { hour: string; count: number }[]
    spike: boolean
    spike_threshold: number
  }
  active_sessions: { count: number; users: number }
  rbac_denials: { total: number; top_actions: { action: string; count: number }[] }
  token_events: { refresh_reuse: number; device_drift: number; tokens_rejected: number }
  uploads: { pending: number; clean: number; infected: number }
  backups: { dump: BackupStatus; restore_test: BackupStatus; warm_copy: BackupStatus }
}

const WINDOWS = [
  { hours: 1, label: 'Last hour' },
  { hours: 24, label: 'Last 24 hours' },
  { hours: 168, label: 'Last 7 days' },
]

const BADGE: Record<BackupState, string> = {
  OK: 'bg-green-100 text-green-900',
  STALE: 'bg-amber-100 text-amber-900',
  FAILED: 'bg-red-100 text-red-900',
  UNKNOWN: 'bg-slate-200 text-slate-800',
}

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-slate-600">{label}</dt>
      <dd className="text-2xl font-semibold text-slate-900">{value}</dd>
    </div>
  )
}

function BackupLine({ label, status }: { label: string; status: BackupStatus }) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm text-slate-800">
      <span className="w-28 font-medium">{label}</span>
      <span className={`rounded px-2 py-0.5 text-xs font-semibold ${BADGE[status.status]}`}>{status.status}</span>
      <span className="text-slate-600">
        {status.last_ok_at ? `last OK ${new Date(status.last_ok_at).toLocaleString()}` : 'no successful run recorded'}
      </span>
    </div>
  )
}

/** CISO dashboard (D38, audit.view): aggregates only. Refresh is manual. */
export function SecurityDashboardPage() {
  const [hours, setHours] = useState(24)
  const dashboard = useApiGet<SecurityDashboard>('/audit/dashboard/', { query: { hours } })
  const d = dashboard.data
  const peak = d ? Math.max(1, ...d.failed_logins.by_hour.map((b) => b.count)) : 1

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security dashboard"
        subtitle="Sign-in failures, sessions, access denials, tokens, uploads and backups."
        actions={
          <>
            <label className="flex items-center gap-2 text-sm text-slate-800">
              Window
              <select
                value={hours}
                onChange={(e) => setHours(Number(e.target.value))}
                className="rounded-md border border-slate-300 bg-white px-2 py-2 text-sm"
              >
                {WINDOWS.map((w) => (
                  <option key={w.hours} value={w.hours}>
                    {w.label}
                  </option>
                ))}
              </select>
            </label>
            <Button variant="secondary" onClick={dashboard.reload} disabled={dashboard.loading}>
              Refresh
            </Button>
          </>
        }
      />
      <ErrorBanner error={dashboard.error} />
      {dashboard.loading && !d && <Spinner />}
      {d && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Failed sign-ins">
            <dl className="mb-3 flex gap-8">
              <Stat label="Failures" value={d.failed_logins.total} />
              <Stat label="Lockouts" value={d.failed_logins.lockouts} />
            </dl>
            {d.failed_logins.spike && (
              <p role="alert" className="mb-3 rounded-md border border-red-200 bg-red-50 p-2 text-sm text-red-900">
                Spike: more than {d.failed_logins.spike_threshold} failures in the last hour.
              </p>
            )}
            {d.failed_logins.total === 0 ? (
              <EmptyState title="No failed sign-ins in this window" />
            ) : (
              <ul aria-label="Failed sign-ins per hour" className="space-y-1">
                {d.failed_logins.by_hour.map((b) => (
                  <li key={b.hour} className="flex items-center gap-2 text-xs text-slate-700">
                    <span className="w-28 shrink-0">{new Date(b.hour).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' })}</span>
                    <progress className="h-2 w-40" value={b.count} max={peak} aria-label={`${b.count} failures`} />
                    <span>{b.count}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Sessions and access">
            <dl className="mb-3 flex gap-8">
              <Stat label="Active sessions" value={d.active_sessions.count} />
              <Stat label="Signed-in users" value={d.active_sessions.users} />
              <Stat label="Access denials" value={d.rbac_denials.total} />
            </dl>
            {d.rbac_denials.top_actions.length > 0 && (
              <ol aria-label="Most denied actions" className="list-decimal space-y-1 pl-5 text-sm text-slate-800">
                {d.rbac_denials.top_actions.map((a) => (
                  <li key={a.action}>
                    <span className="font-mono">{a.action}</span>: {a.count}
                  </li>
                ))}
              </ol>
            )}
          </Card>

          <Card title="Token events">
            <dl className="flex gap-8">
              <Stat label="Refresh reuse" value={d.token_events.refresh_reuse} />
              <Stat label="Device drift" value={d.token_events.device_drift} />
              <Stat label="Tokens rejected" value={d.token_events.tokens_rejected} />
            </dl>
          </Card>

          <Card title="Coursework uploads (all time)">
            <dl className="flex gap-8">
              <Stat label="Pending scan" value={d.uploads.pending} />
              <Stat label="Clean" value={d.uploads.clean} />
              <Stat label="Infected" value={d.uploads.infected} />
            </dl>
          </Card>

          <Card title="Backups">
            <div className="space-y-2">
              <BackupLine label="Nightly dump" status={d.backups.dump} />
              <BackupLine label="Restore test" status={d.backups.restore_test} />
              <BackupLine label="Immutable copy (MinIO, object lock)" status={d.backups.warm_copy} />
            </div>
          </Card>
        </div>
      )}
      {d && <p className="text-xs text-slate-600">Generated {new Date(d.generated_at).toLocaleString()}.</p>}
    </div>
  )
}
