import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { SafeHtml } from '@/components/SafeHtml'
import { Button, Card, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { BodyForm } from './BodyForm'
import type { ForumPost } from './types'
import { formatDate } from './util'

export function ForumPage() {
  const { offeringId = '' } = useParams()
  const { me, hasPermission } = useAuth()
  const base = `/delivery/offerings/${offeringId}/forum/`
  const { data, error, loading, reload } = useApiGet<Paginated<ForumPost>>(base, { query: { page_size: 100 } })
  const [actionError, setActionError] = useState<unknown>(null)
  const canPost = hasPermission('forum.post') || hasPermission('forum.post_enrolled')
  const canModerate = hasPermission('forum.moderate')

  const remove = (id: string) => {
    setActionError(null)
    api.delete(`/delivery/forum/${id}/`).then(reload, setActionError)
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Forum" />
      {loading && <Spinner />}
      <ErrorBanner error={error ?? actionError} />
      {data && data.results.length === 0 && <EmptyState title="No posts yet" />}
      <ul className="space-y-4">
        {data?.results.map((p) => (
          <li key={p.id}>
            <Card>
              <p className="mb-2 text-xs text-slate-600">
                {p.author_name} · {formatDate(p.created_at)}
              </p>
              <SafeHtml html={p.body_sanitised} />
              {(canModerate || p.author_id === me?.id) && (
                <div className="mt-3">
                  <Button variant="danger" onClick={() => remove(p.id)}>
                    Delete
                  </Button>
                </div>
              )}
            </Card>
          </li>
        ))}
      </ul>
      {canPost && (
        <Card title="Write a post">
          <BodyForm
            label="Your post"
            submitLabel="Post"
            maxLength={10000}
            serverField="body_sanitised"
            onSubmit={async (body) => {
              await api.post(base, { body_sanitised: body })
              reload()
            }}
          />
        </Card>
      )}
    </div>
  )
}
