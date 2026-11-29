import { useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { SafeHtml } from '@/components/SafeHtml'
import { VideoEmbed } from '@/components/VideoEmbed'
import { Button, Card, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { ContentItem, ContentType, CourseModule } from './types'
import { isHttpUrl } from './util'

export function ItemView({ item }: { item: ContentItem }) {
  if (item.type === 'PAGE') return <SafeHtml html={item.body_html_sanitised} />
  if (item.type === 'VIDEO') return <VideoEmbed url={item.url ?? ''} title={item.title} />
  if (isHttpUrl(item.url)) {
    return (
      <a href={item.url} target="_blank" rel="noopener noreferrer nofollow" className="text-indigo-700 underline">
        {item.title}
      </a>
    )
  }
  return <p className="text-sm text-red-700">This link is not a valid web address.</p>
}

function NewItemForm({ moduleId, onDone }: { moduleId: string; onDone: () => void }) {
  const [type, setType] = useState<ContentType>('PAGE')
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [url, setUrl] = useState('')
  const [error, setError] = useState<unknown>(null)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const payload = type === 'PAGE' ? { type, title, body_html_sanitised: body } : { type, title, url }
    api
      .post(`/delivery/modules/${moduleId}/items/`, payload)
      .then(() => {
        setTitle('')
        setBody('')
        setUrl('')
        onDone()
      })
      .catch(setError)
  }

  return (
    <form onSubmit={submit} className="mt-4 space-y-3 border-t border-slate-200 pt-4">
      <div className="space-y-1">
        <label htmlFor={`type-${moduleId}`} className="block text-sm font-medium text-slate-800">
          Content type
        </label>
        <select
          id={`type-${moduleId}`}
          value={type}
          onChange={(e) => setType(e.target.value as ContentType)}
          className="block rounded-md border border-slate-300 px-3 py-2 text-sm"
        >
          <option value="PAGE">Page</option>
          <option value="VIDEO">Video (approved providers only)</option>
          <option value="LINK">Link (http or https)</option>
        </select>
      </div>
      <TextField label="Title" value={title} maxLength={255} required onChange={(e) => setTitle(e.target.value)} />
      {type === 'PAGE' ? (
        <TextArea label="Page content" rows={5} value={body} onChange={(e) => setBody(e.target.value)} />
      ) : (
        <TextField label="URL" type="url" value={url} maxLength={2048} required onChange={(e) => setUrl(e.target.value)} />
      )}
      <ErrorBanner error={error} />
      <Button type="submit">Add content</Button>
    </form>
  )
}

export function ModulesPage({ showHeader = true }: { showHeader?: boolean }) {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const canManage = hasPermission('content.manage')
  const { data, error, loading, reload } = useApiGet<Paginated<CourseModule>>(
    `/delivery/offerings/${offeringId}/modules/`,
    { query: { page_size: 100 } },
  )
  const [title, setTitle] = useState('')
  const [actionError, setActionError] = useState<unknown>(null)

  const run = (p: Promise<unknown>) => {
    setActionError(null)
    p.then(reload, setActionError)
  }

  return (
    <div className="space-y-6">
      {showHeader && <PageHeader title="Modules and content" />}
      {loading && <Spinner />}
      <ErrorBanner error={error ?? actionError} />
      {data && data.results.length === 0 && <EmptyState title="No modules yet" />}
      {data?.results.map((m) => (
        <Card key={m.id} title={m.title}>
          {!m.published && <p className="mb-2 text-xs font-medium text-amber-800">Draft: hidden from students</p>}
          <ul className="space-y-4">
            {m.items.map((item) => (
              <li key={item.id}>
                <h3 className="mb-1 text-sm font-semibold text-slate-800">{item.title}</h3>
                <ItemView item={item} />
                {canManage && (
                  <Button variant="secondary" className="mt-2" onClick={() => run(api.delete(`/delivery/items/${item.id}/`))}>
                    Remove {item.title}
                  </Button>
                )}
              </li>
            ))}
          </ul>
          {canManage && (
            <div className="mt-4 flex gap-2">
              <Button variant="secondary" onClick={() => run(api.patch(`/delivery/modules/${m.id}/`, { published: !m.published }))}>
                {m.published ? 'Unpublish' : 'Publish'}
              </Button>
              <Button variant="danger" onClick={() => run(api.delete(`/delivery/modules/${m.id}/`))}>
                Delete module
              </Button>
            </div>
          )}
          {canManage && <NewItemForm moduleId={m.id} onDone={reload} />}
        </Card>
      ))}
      {canManage && (
        <Card title="Add a module">
          <form
            className="flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              run(api.post(`/delivery/offerings/${offeringId}/modules/`, { title }).then(() => setTitle('')))
            }}
          >
            <TextField label="Module title" value={title} maxLength={255} required onChange={(e) => setTitle(e.target.value)} />
            <Button type="submit">Add module</Button>
          </form>
        </Card>
      )}
    </div>
  )
}

export function CourseHomePage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const base = `/courses/${offeringId}`
  const links: [string, string][] = [
    ['Announcements', `${base}/announcements`],
    ['Forum', `${base}/forum`],
    ['Attendance', `${base}/attendance`],
    ['Assignments', `${base}/assignments`],
    ['Quizzes', `${base}/quizzes`],
    ...(hasPermission('grade.enter') || hasPermission('grade.view')
      ? ([['Gradebook', `${base}/gradebook`]] as [string, string][])
      : []),
  ]
  return (
    <div className="space-y-6">
      <PageHeader title="Course" />
      <nav aria-label="Course sections" className="flex flex-wrap gap-4 text-sm">
        {links.map(([label, to]) => (
          <Link key={to} to={to} className="text-indigo-700 underline">
            {label}
          </Link>
        ))}
      </nav>
      <ModulesPage showHeader={false} />
    </div>
  )
}
