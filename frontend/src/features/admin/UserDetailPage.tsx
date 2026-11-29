import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { AdminUser, Grant, SensitiveProfile, UserStatus } from './types'
import { fmtDate } from './util'

const ACTIONS: { label: string; status: UserStatus; variant: 'primary' | 'secondary' | 'danger' }[] = [
  { label: 'Unlock / reactivate', status: 'ACTIVE', variant: 'primary' },
  { label: 'Lock', status: 'LOCKED', variant: 'secondary' },
  { label: 'Suspend', status: 'SUSPENDED', variant: 'secondary' },
  { label: 'Close account', status: 'DELETED', variant: 'danger' },
]

function StatusActions({ user, onChanged }: { user: AdminUser; onChanged: () => void }) {
  const [pending, setPending] = useState<UserStatus | null>(null)
  const [error, setError] = useState<unknown>(null)

  const apply = async (status: UserStatus) => {
    setError(null)
    try {
      await api.patch(`/admin/users/${user.id}/`, { status })
      setPending(null)
      onChanged()
    } catch (err) {
      setError(err)
    }
  }

  if (user.status === 'DELETED') return <p className="text-sm text-slate-600">This account is closed.</p>
  return (
    <div className="space-y-3">
      <ErrorBanner error={error} />
      <div className="flex flex-wrap gap-2">
        {ACTIONS.filter((a) => a.status !== user.status).map((a) => (
          <Button key={a.status} variant={a.variant} onClick={() => setPending(a.status)}>
            {a.label}
          </Button>
        ))}
      </div>
      {pending && (
        <div role="alertdialog" aria-label="Confirm status change" className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm">
          <p>
            Change status to <strong>{pending}</strong>?{' '}
            {pending !== 'ACTIVE' && 'The user will be signed out of every session immediately.'}
          </p>
          <div className="mt-2 flex gap-2">
            <Button onClick={() => void apply(pending)}>Confirm</Button>
            <Button variant="secondary" onClick={() => setPending(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

function SensitiveProfileCard({ userId }: { userId: string }) {
  const [profile, setProfile] = useState<SensitiveProfile | null>(null)
  const [error, setError] = useState<unknown>(null)

  const show = async () => {
    setError(null)
    try {
      setProfile(await api.get<SensitiveProfile>(`/admin/users/${userId}/profile/`))
    } catch (err) {
      setError(err)
    }
  }

  return (
    <Card title="Sensitive profile">
      <p className="mb-3 text-sm text-slate-600">Viewing these details is recorded in the audit log.</p>
      <ErrorBanner error={error} />
      {profile ? (
        <div className="space-y-3">
          <dl className="text-sm">
            <div>National ID: {profile.national_id ?? '-'}</div>
            <div>Phone: {profile.phone ?? '-'}</div>
            <div>Date of birth: {profile.date_of_birth ?? '-'}</div>
            <div>Address: {profile.address ?? '-'}</div>
          </dl>
          <Button variant="secondary" onClick={() => setProfile(null)}>
            Hide details
          </Button>
        </div>
      ) : (
        <Button variant="secondary" onClick={() => void show()}>
          Show sensitive details
        </Button>
      )}
    </Card>
  )
}

export function UserDetailPage() {
  const { userId = '' } = useParams()
  const { hasPermission } = useAuth()
  const { data: user, error, loading, reload } = useApiGet<AdminUser>(`/admin/users/${encodeURIComponent(userId)}/`)
  const canSeeGrants = hasPermission('role.view')
  const grants = useApiGet<Paginated<Grant>>(canSeeGrants ? '/rbac/grants/' : null, {
    query: { user: userId, page_size: 100 },
  })

  if (loading && !user) return <Spinner />
  if (error || !user) return <ErrorBanner error={error} />
  return (
    <div className="space-y-6">
      <PageHeader title={user.full_name} subtitle={user.email} />
      <Card title="Account">
        <dl className="grid gap-1 text-sm sm:grid-cols-2">
          <div>Status: {user.status}</div>
          <div>MFA: {user.mfa_enabled ? 'Enabled' : 'Not enabled'}</div>
          <div>Last sign-in: {fmtDate(user.last_login_at)}</div>
          <div>Created: {fmtDate(user.created_at)}</div>
        </dl>
      </Card>
      {hasPermission('user.update') && (
        <Card title="Account status">
          <StatusActions user={user} onChanged={reload} />
        </Card>
      )}
      {canSeeGrants && (
        <Card title="Role grants">
          <ErrorBanner error={grants.error} />
          {grants.data && (
            <DataTable
              caption="Role grants of this user"
              rows={grants.data.results}
              rowKey={(g) => g.id}
              columns={[
                { header: 'Role', cell: (g) => g.role },
                { header: 'Scope', cell: (g) => (g.scope_id ? `${g.scope_type} ${g.scope_id}` : g.scope_type) },
                { header: 'Valid until', cell: (g) => (g.valid_to ? fmtDate(g.valid_to) : 'No expiry') },
                { header: 'State', cell: (g) => (g.active ? 'Active' : 'Ended') },
              ]}
            />
          )}
        </Card>
      )}
      {hasPermission('profile.view_sensitive') && <SensitiveProfileCard userId={user.id} />}
    </div>
  )
}
