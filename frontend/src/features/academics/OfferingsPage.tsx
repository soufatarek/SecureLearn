import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link } from 'react-router-dom'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { NEXT_STATUSES, type Course, type Offering, type OfferingStatus, type Term } from './types'

const schema = z.object({
  course: z.string().min(1, 'Choose a course'),
  term: z.string().min(1, 'Choose a term'),
  section: z.string().trim().min(1, 'Required').max(16),
})
type FormValues = z.infer<typeof schema>

const SELECT_CLASS =
  'block w-full rounded-md border border-slate-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500'

function CreateOffering({ onCreated }: { onCreated: () => void }) {
  const courses = useApiGet<Paginated<Course>>('/academics/courses/', { query: { page_size: 100 } })
  const terms = useApiGet<Paginated<Term>>('/academics/terms/', { query: { page_size: 100 } })
  const [submitError, setSubmitError] = useState<unknown>(null)
  const {
    register, handleSubmit, reset, setError, formState: { errors, isSubmitting },
  } = useForm<FormValues>({ resolver: zodResolver(schema) })

  const onSubmit = handleSubmit(async (values) => {
    setSubmitError(null)
    try {
      await api.post('/academics/offerings/', values)
      reset()
      onCreated()
    } catch (err) {
      if (err instanceof ApiError && err.fields) {
        const first = Object.entries(err.fields).find(([k]) => k in values)
        if (first && Array.isArray(first[1])) {
          setError(first[0] as keyof FormValues, { message: String(first[1][0]) })
          return
        }
      }
      setSubmitError(err)
    }
  })

  return (
    <Card title="New offering (starts as DRAFT)">
      <form onSubmit={onSubmit} noValidate className="grid gap-4 sm:grid-cols-3">
        <div className="space-y-1">
          <label htmlFor="o-course" className="block text-sm font-medium text-slate-800">
            Course
          </label>
          <select id="o-course" className={SELECT_CLASS} {...register('course')}>
            <option value="">Select…</option>
            {(courses.data?.results ?? []).map((c) => (
              <option key={c.id} value={c.id}>
                {c.code} {c.title}
              </option>
            ))}
          </select>
          {errors.course && <p className="text-xs text-red-700">{errors.course.message}</p>}
        </div>
        <div className="space-y-1">
          <label htmlFor="o-term" className="block text-sm font-medium text-slate-800">
            Term
          </label>
          <select id="o-term" className={SELECT_CLASS} {...register('term')}>
            <option value="">Select…</option>
            {(terms.data?.results ?? []).map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
          {errors.term && <p className="text-xs text-red-700">{errors.term.message}</p>}
        </div>
        <TextField label="Section" maxLength={16} error={errors.section?.message} {...register('section')} />
        <div className="sm:col-span-3">
          <Button type="submit" disabled={isSubmitting}>
            Create offering
          </Button>
        </div>
      </form>
      <div className="mt-3">
        <ErrorBanner error={submitError} />
      </div>
    </Card>
  )
}

function StatusButtons({ offering, onChanged }: { offering: Offering; onChanged: () => void }) {
  const [error, setError] = useState<unknown>(null)
  const change = (status: OfferingStatus) => {
    setError(null)
    api.patch(`/academics/offerings/${offering.id}/`, { status }).then(onChanged).catch(setError)
  }
  return (
    <span className="flex flex-wrap gap-2">
      {NEXT_STATUSES[offering.status].map((s) => (
        <Button key={s} variant="secondary" onClick={() => change(s)}>
          Set {s}
        </Button>
      ))}
      <ErrorBanner error={error} />
    </span>
  )
}

export function OfferingsPage() {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('offering.manage')
  const [status, setStatus] = useState('')
  const { data, error, loading, reload } = useApiGet<Paginated<Offering>>('/academics/offerings/', {
    query: { page_size: 100, status: status || undefined },
  })
  return (
    <div>
      <PageHeader title="Course offerings" />
      {canManage && <CreateOffering onCreated={reload} />}
      <div className="my-4 max-w-xs space-y-1">
        <label htmlFor="o-status" className="block text-sm font-medium text-slate-800">
          Filter by status
        </label>
        <select id="o-status" value={status} onChange={(e) => setStatus(e.target.value)} className={SELECT_CLASS}>
          <option value="">All</option>
          {(['DRAFT', 'OPEN', 'CLOSED', 'ARCHIVED'] as const).map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No offerings in your scope." />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Course offerings"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Code', cell: (r) => r.course_code },
            { header: 'Title', cell: (r) => r.course_title },
            { header: 'Term', cell: (r) => r.term_name },
            { header: 'Section', cell: (r) => r.section },
            { header: 'Status', cell: (r) => r.status },
            {
              header: 'Manage',
              cell: (r) => (
                <span className="flex flex-wrap items-center gap-3">
                  <Link className="text-indigo-700 underline" to={`/academics/offerings/${r.id}/enrolments`}>
                    Enrolments
                  </Link>
                  <Link className="text-indigo-700 underline" to={`/academics/offerings/${r.id}/instructors`}>
                    Instructors
                  </Link>
                  {canManage && <StatusButtons offering={r} onChanged={reload} />}
                </span>
              ),
            },
          ]}
        />
      )}
    </div>
  )
}
