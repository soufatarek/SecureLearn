import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { SafeHtml } from '@/components/SafeHtml'
import { Button, Card, EmptyState, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { BodyForm } from './BodyForm'
import type { Announcement } from './types'
import { formatDate } from './util'

function AnnouncementList({ rows, onDelete }: { rows: Announcement[]; onDelete?: (id: string) => void }) {
  if (rows.length === 0) return <EmptyState title="No announcements yet" />
  return (
    <ul className="space-y-4">
      {rows.map((a) => (
        <li key={a.id}>
          <Card>
            <p className="mb-2 text-xs text-slate-600">
              {formatDate(a.created_at)}
              {a.author_name ? ` · ${a.author_name}` : ''}
            </p>
            <SafeHtml html={a.body_sanitised} />
            {onDelete && (
              <div className="mt-3">
                <Button variant="danger" onClick={() => onDelete(a.id)}>
                  Delete
                </Button>
              </div>
            )}
          </Card>
        </li>
      ))}
    </ul>
  )
}

/** Public, unauthenticated university announcements. */
export function PublicAnnouncementsPage() {
  const { data, error, loading } = useApiGet<Paginated<Announcement>>('/delivery/public/announcements/')
  return (
    <div>
      <PageHeader title="University announcements" />
      {loading && <Spinner />}
      <ErrorBanner error={error} />
      {data && <AnnouncementList rows={data.results} />}
    </div>
  )
}

/** Course announcements; instructors can post and delete. */
export function CourseAnnouncementsPage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const base = `/delivery/offerings/${offeringId}/announcements/`
  const { data, error, loading, reload } = useApiGet<Paginated<Announcement>>(base)
  const [actionError, setActionError] = useState<unknown>(null)
  const canManage = hasPermission('announcement.manage')

  const remove = (id: string) => {
    setActionError(null)
    api.delete(`/delivery/announcements/${id}/`).then(reload, setActionError)
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Course announcements" />
      {canManage && (
        <Card title="New announcement">
          <BodyForm
            label="Message"
            submitLabel="Post announcement"
            maxLength={10000}
            serverField="body_sanitised"
            onSubmit={async (body) => {
              await api.post(base, { body_sanitised: body })
              reload()
            }}
          />
        </Card>
      )}
      {loading && <Spinner />}
      <ErrorBanner error={error ?? actionError} />
      {data && <AnnouncementList rows={data.results} onDelete={canManage ? remove : undefined} />}
    </div>
  )
}

/** University-wide announcements management (announcement.manage_public). */
export function AdminAnnouncementsPage() {
  const { data, error, loading, reload } = useApiGet<Paginated<Announcement>>('/delivery/public/announcements/')
  const [actionError, setActionError] = useState<unknown>(null)
  const remove = (id: string) => {
    setActionError(null)
    api.delete(`/delivery/announcements/public/${id}/`).then(reload, setActionError)
  }
  return (
    <div className="space-y-6">
      <PageHeader title="Public announcements" subtitle="Visible to everyone, including visitors who are not signed in." />
      <Card title="New public announcement">
        <BodyForm
          label="Message"
          submitLabel="Publish"
          maxLength={10000}
          serverField="body_sanitised"
          onSubmit={async (body) => {
            await api.post('/delivery/announcements/public/', { body_sanitised: body })
            reload()
          }}
        />
      </Card>
      {loading && <Spinner />}
      <ErrorBanner error={error ?? actionError} />
      {data && <AnnouncementList rows={data.results} onDelete={remove} />}
    </div>
  )
}
