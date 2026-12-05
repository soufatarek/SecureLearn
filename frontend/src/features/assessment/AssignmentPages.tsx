import { zodResolver } from '@hookform/resolvers/zod'
import { useForm } from 'react-hook-form'
import { Link, useParams } from 'react-router-dom'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { SafeHtml } from '@/components/SafeHtml'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { FileUploadPanel, StaffFilesTable } from './FileUploadPanel'
import { useAction } from './hooks'
import { fmtDate, isScore, parseRubric, type Assignment, type OwnSubmission, type RubricCriterion, type StaffSubmission } from './types'

const createSchema = z.object({
  title: z.string().trim().min(1, 'Enter a title').max(300),
  instructions: z.string().trim().min(1, 'Enter instructions').max(20000),
  due_at: z.string().min(1, 'Choose a due date'),
  max_score: z.string().refine(isScore, 'Enter a score such as 100 or 50.5'),
  rubric: z.string().max(5000).refine((v) => typeof parseRubric(v) !== 'string', {
    message: 'Write each criterion as "Name | points" with points above 0 (max 20 lines)',
  }),
})
type CreateForm = z.infer<typeof createSchema>

function CreateAssignmentForm({ offeringId, onCreated }: { offeringId: string; onCreated: () => void }) {
  const { register, handleSubmit, reset, formState: { errors } } = useForm<CreateForm>({
    resolver: zodResolver(createSchema),
    defaultValues: { rubric: '' },
  })
  const { busy, error, run } = useAction()
  const fieldError = (name: string) => {
    const f = error instanceof ApiError ? (error.fields?.[name] as string[] | undefined) : undefined
    return f?.[0]
  }
  const submit = handleSubmit(async ({ rubric, ...values }) => {
    const criteria = parseRubric(rubric) as RubricCriterion[]
    const ok = await run(() =>
      api.post(`/assessment/offerings/${offeringId}/assignments/`, {
        ...values,
        due_at: new Date(values.due_at).toISOString(),
        ...(criteria.length ? { rubric: criteria } : {}),
      }),
    )
    if (ok) {
      reset()
      onCreated()
    }
  })
  return (
    <Card title="New assignment">
      <form onSubmit={submit} className="space-y-3" noValidate>
        <ErrorBanner error={error} />
        <TextField label="Title" {...register('title')} error={errors.title?.message ?? fieldError('title')} />
        <TextArea label="Instructions (plain text)" rows={4} {...register('instructions')} error={errors.instructions?.message ?? fieldError('instructions')} />
        <TextField label="Due" type="datetime-local" {...register('due_at')} error={errors.due_at?.message ?? fieldError('due_at')} />
        <TextField label="Maximum score" inputMode="decimal" {...register('max_score')} error={errors.max_score?.message ?? fieldError('max_score')} />
        <TextArea
          label="Rubric (optional)"
          rows={3}
          hint='One criterion per line as "Name | points"; the points must add up to the maximum score.'
          {...register('rubric')}
          error={errors.rubric?.message ?? fieldError('rubric')}
        />
        <Button type="submit" disabled={busy}>Create assignment</Button>
      </form>
    </Card>
  )
}

export function AssignmentsPage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const { data, error, loading, reload } = useApiGet<Paginated<Assignment>>(
    `/assessment/offerings/${offeringId}/assignments/`, { query: { page_size: 100 } })
  return (
    <div className="space-y-6">
      <PageHeader title="Assignments" />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No assignments yet" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Assignments"
          rows={data.results}
          rowKey={(a) => a.id}
          columns={[
            { header: 'Title', cell: (a) => <Link className="text-indigo-700 underline" to={`/assignments/${a.id}`}>{a.title}</Link> },
            { header: 'Due', cell: (a) => fmtDate(a.due_at) },
            { header: 'Max score', cell: (a) => a.max_score },
          ]}
        />
      )}
      {hasPermission('assignment.manage') && <CreateAssignmentForm offeringId={offeringId} onCreated={reload} />}
    </div>
  )
}

const answerSchema = z.object({ answer_html: z.string().trim().min(1, 'Write your answer').max(200000) })
type AnswerForm = z.infer<typeof answerSchema>

function SubmitForm({ assignment, existing, onSaved }: { assignment: Assignment; existing: OwnSubmission | null; onSaved: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<AnswerForm>({
    resolver: zodResolver(answerSchema),
    defaultValues: { answer_html: '' },
  })
  const { busy, error, run } = useAction()
  const closed = existing !== null && new Date() > new Date(assignment.due_at)
  const submit = handleSubmit(async (values) => {
    if (await run(() => api.put(`/assessment/assignments/${assignment.id}/submission/`, values))) onSaved()
  })
  if (closed) return <p className="text-sm text-slate-700">The deadline has passed; your submission is final.</p>
  return (
    <form onSubmit={submit} className="space-y-3" noValidate>
      <ErrorBanner error={error} />
      <TextArea
        label={existing ? 'Replace your answer (allowed until the deadline)' : 'Your answer'}
        rows={8}
        hint="Basic formatting tags are allowed; anything unsafe is removed by the server."
        {...register('answer_html')}
        error={errors.answer_html?.message}
      />
      <Button type="submit" disabled={busy}>{existing ? 'Replace submission' : 'Submit'}</Button>
    </form>
  )
}

export function AssignmentDetailPage() {
  const { assignmentId = '' } = useParams()
  const { hasPermission } = useAuth()
  const isStudent = hasPermission('submission.create_own')
  const a = useApiGet<Assignment>(`/assessment/assignments/${assignmentId}/`)
  const mine = useApiGet<OwnSubmission>(isStudent ? `/assessment/assignments/${assignmentId}/submission/` : null)
  const noneYet = mine.error instanceof ApiError && mine.error.status === 404
  const existing = mine.data && !noneYet ? mine.data : null
  return (
    <div className="space-y-6">
      <ErrorBanner error={a.error} />
      {a.loading && <Spinner />}
      {a.data && (
        <>
          <PageHeader
            title={a.data.title}
            subtitle={`Due ${fmtDate(a.data.due_at)} · Maximum score ${a.data.max_score}`}
            actions={hasPermission('submission.view') ? <Link className="text-indigo-700 underline" to={`/assignments/${assignmentId}/submissions`}>View submissions</Link> : undefined}
          />
          <Card title="Instructions"><p className="whitespace-pre-wrap text-sm text-slate-800">{a.data.instructions}</p></Card>
          {a.data.rubric && a.data.rubric.length > 0 && (
            <Card title="Marking rubric">
              <DataTable
                caption="Marking rubric"
                rows={a.data.rubric}
                rowKey={(c) => c.criterion}
                columns={[
                  { header: 'Criterion', cell: (c) => c.criterion },
                  { header: 'Points', cell: (c) => c.max_points },
                ]}
              />
            </Card>
          )}
          {isStudent && (
            <Card title="Your submission">
              {existing && (
                <div className="mb-4 space-y-2">
                  <p className="text-sm text-slate-700">
                    Submitted {fmtDate(existing.submitted_at)}{existing.is_late ? ' (late)' : ''}
                  </p>
                  <SafeHtml html={existing.answer_html_sanitised} />
                </div>
              )}
              {!mine.loading && <SubmitForm assignment={a.data} existing={existing} onSaved={mine.reload} />}
              {!noneYet && <ErrorBanner error={mine.error} />}
            </Card>
          )}
          {isStudent && <Card title="Coursework files"><FileUploadPanel assignmentId={assignmentId} /></Card>}
        </>
      )}
    </div>
  )
}

export function SubmissionsPage() {
  const { assignmentId = '' } = useParams()
  const { data, error, loading } = useApiGet<Paginated<StaffSubmission>>(
    `/assessment/assignments/${assignmentId}/submissions/`, { query: { page_size: 100 } })
  return (
    <div className="space-y-6">
      <PageHeader title="Submissions" />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No submissions yet" />}
      {data?.results.map((s) => (
        <Card key={s.id} title={s.student_name}>
          <p className="mb-2 text-xs text-slate-600">
            Submitted {fmtDate(s.submitted_at)}{s.is_late ? ' (LATE)' : ''}
            {s.similarity_score !== null ? ` · similarity ${s.similarity_score}%` : ''}
          </p>
          <SafeHtml html={s.answer_html_sanitised} />
        </Card>
      ))}
      <StaffFilesTable assignmentId={assignmentId} />
    </div>
  )
}
