import { useState } from 'react'
import { useAuth } from '@/auth/AuthContext'
import { Button, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { ReviewItem } from './types'
import { fmtDate, Pager } from './util'

function flags(r: ReviewItem): string {
  const out: string[] = []
  if (r.expired) out.push('Expired')
  if (r.unreviewed) out.push('Unreviewed this term')
  if (r.no_expiry) out.push('No expiry')
  return out.length ? out.join(', ') : 'OK'
}

export function AccessReviewPage() {
  const { hasAnyPermission } = useAuth()
  const [page, setPage] = useState(1)
  const [includeExpired, setIncludeExpired] = useState(false)
  const [actionError, setActionError] = useState<unknown>(null)
  const { data, error, loading, reload } = useApiGet<Paginated<ReviewItem>>('/rbac/access-review/', {
    query: { page, include_expired: includeExpired ? 'true' : undefined },
  })
  const canRevoke = hasAnyPermission(['role.revoke', 'instructor.assign'])

  const act = async (r: ReviewItem, verb: 'confirm' | 'revoke') => {
    setActionError(null)
    try {
      await api.post(`/rbac/access-review/${r.id}/${verb}/`)
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Access review"
        subtitle="Termly re-approval of role grants. Confirm each grant that is still needed; revoke the rest."
      />
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={includeExpired}
          onChange={(e) => {
            setIncludeExpired(e.target.checked)
            setPage(1)
          }}
        />
        Include grants that expired in the last 90 days
      </label>
      <ErrorBanner error={error ?? actionError} />
      {loading && !data ? (
        <Spinner />
      ) : data && data.results.length > 0 ? (
        <>
          <DataTable
            caption="Grants awaiting review"
            rows={data.results}
            rowKey={(r) => r.id}
            columns={[
              { header: 'User', cell: (r) => `${r.user_full_name} (${r.user_email})` },
              { header: 'Role', cell: (r) => r.role },
              { header: 'Scope', cell: (r) => (r.scope_id ? `${r.scope_type} ${r.scope_id}` : r.scope_type) },
              { header: 'Valid until', cell: (r) => (r.valid_to ? fmtDate(r.valid_to) : 'No expiry') },
              { header: 'Last reviewed', cell: (r) => fmtDate(r.last_reviewed_at) },
              { header: 'Flags', cell: flags },
              {
                header: 'Actions',
                cell: (r) =>
                  r.expired ? null : (
                    <span className="flex gap-2">
                      <Button
                        disabled={r.is_own}
                        title={r.is_own ? 'You cannot review your own access' : undefined}
                        onClick={() => void act(r, 'confirm')}
                        aria-label={`Confirm ${r.role} for ${r.user_full_name}`}
                      >
                        Confirm
                      </Button>
                      {canRevoke && (
                        <Button
                          variant="danger"
                          onClick={() => void act(r, 'revoke')}
                          aria-label={`Revoke ${r.role} for ${r.user_full_name}`}
                        >
                          Revoke
                        </Button>
                      )}
                    </span>
                  ),
              },
            ]}
          />
          <Pager page={page} data={data} onPage={setPage} />
        </>
      ) : (
        !loading && <EmptyState title="Nothing to review" />
      )}
    </div>
  )
}
