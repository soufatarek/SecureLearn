import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useParams } from 'react-router-dom'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { ApiError, api } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { useAction } from './hooks'
import {
  fmtDate,
  isScore,
  scoreWithBreakdown,
  type Assignment,
  type Grade,
  type GradeRequest,
  type MyGrade,
  type Quiz,
  type RosterEntry,
} from './types'

const scoreField = z.string().refine(isScore, 'Enter a score such as 70 or 62.5')
const reasonField = z.string().trim().min(1, 'A reason is required').max(2000)

// ---------------------------------------------------------------- shared inline forms
const editSchema = z.object({ score: scoreField, reason: reasonField })
type EditForm = z.infer<typeof editSchema>

function EditScoreForm({ grade, onDone, onStale }: { grade: Grade; onDone: () => void; onStale: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<EditForm>({
    resolver: zodResolver(editSchema),
    defaultValues: { score: grade.score, reason: '' },
  })
  const { busy, error, run } = useAction()
  const submit = handleSubmit(async (v) => {
    // If-Match carries the version this form was opened with (D35). On 412 someone else changed the grade:
    // the server's message stays on screen and the gradebook is reloaded so the next try uses the new version.
    const ok = await run(async () => {
      try {
        await api.patch(`/assessment/grades/${grade.id}/`, v, { headers: { 'If-Match': `"${grade.version}"` } })
      } catch (err) {
        if (err instanceof ApiError && err.status === 412) onStale()
        throw err
      }
    })
    if (ok) onDone()
  })
  return (
    <form onSubmit={submit} className="mt-2 space-y-2" noValidate>
      <ErrorBanner error={error} />
      <TextField label="New score" inputMode="decimal" {...register('score')} error={errors.score?.message} />
      <TextField label="Reason for the change" {...register('reason')} error={errors.reason?.message} />
      <Button type="submit" disabled={busy}>Save score</Button>
    </form>
  )
}

const correctionSchema = z.object({ proposed_score: scoreField, reason: reasonField })
type CorrectionForm = z.infer<typeof correctionSchema>

function CorrectionForm({ grade, onDone }: { grade: Grade; onDone: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<CorrectionForm>({ resolver: zodResolver(correctionSchema) })
  const { busy, error, run } = useAction()
  const submit = handleSubmit(async (v) => {
    if (await run(() => api.post('/assessment/grade-requests/', { grade_id: grade.id, kind: 'CORRECTION', ...v }))) onDone()
  })
  return (
    <form onSubmit={submit} className="mt-2 space-y-2" noValidate>
      <p className="text-xs text-slate-600">Published grades change only through an approved, audited request.</p>
      <ErrorBanner error={error} />
      <TextField label="Proposed score" inputMode="decimal" {...register('proposed_score')} error={errors.proposed_score?.message} />
      <TextField label="Reason" {...register('reason')} error={errors.reason?.message} />
      <Button type="submit" disabled={busy}>Request correction</Button>
    </form>
  )
}

// ---------------------------------------------------------------- gradebook (instructor, HoD read-only)
export function GradeActions({ grade, reload }: { grade: Grade; reload: () => void }) {
  const { hasPermission } = useAuth()
  const [panel, setPanel] = useState<'edit' | 'correct' | null>(null)
  const { busy, error, run } = useAction()
  const post = async (path: string) => {
    if (await run(() => api.post(`/assessment/grades/${grade.id}/${path}/`))) reload()
  }
  const done = () => {
    setPanel(null)
    reload()
  }
  return (
    <div>
      <ErrorBanner error={error} />
      <div className="flex flex-wrap gap-2">
        {grade.status === 'DRAFT' && hasPermission('grade.enter') && (
          <>
            <Button variant="secondary" onClick={() => setPanel(panel === 'edit' ? null : 'edit')}>Edit score</Button>
            <Button onClick={() => void post('submit')} disabled={busy}>Submit for approval</Button>
          </>
        )}
        {grade.status === 'APPROVED' && hasPermission('grade.publish') && (
          <Button onClick={() => void post('publish')} disabled={busy}>Publish</Button>
        )}
        {grade.status === 'PUBLISHED' && hasPermission('grade_request.create') && (
          <Button variant="secondary" onClick={() => setPanel(panel === 'correct' ? null : 'correct')}>Request correction</Button>
        )}
      </div>
      {panel === 'edit' && <EditScoreForm grade={grade} onDone={done} onStale={reload} />}
      {panel === 'correct' && <CorrectionForm grade={grade} onDone={done} />}
    </div>
  )
}

const enterSchema = z.object({
  enrolment_id: z.string().min(1, 'Choose a student'),
  target: z.string().min(1, 'Choose an assessment'),
  score: z.string(), // required unless the assignment has a rubric (checked on submit)
})
type EnterForm = z.infer<typeof enterSchema>

function EnterGradeForm({ offeringId, onDone }: { offeringId: string; onDone: () => void }) {
  const roster = useApiGet<Paginated<RosterEntry>>(`/academics/offerings/${offeringId}/enrolments/`, { query: { page_size: 100 } })
  const assignments = useApiGet<Paginated<Assignment>>(`/assessment/offerings/${offeringId}/assignments/`, { query: { page_size: 100 } })
  const quizzes = useApiGet<Paginated<Quiz>>(`/assessment/offerings/${offeringId}/quizzes/`, { query: { page_size: 100 } })
  const { register, handleSubmit, reset, watch, setError, formState: { errors } } = useForm<EnterForm>({
    resolver: zodResolver(enterSchema),
    defaultValues: { score: '' },
  })
  const { busy, error, run } = useAction()
  const [parts, setParts] = useState<string[]>([])
  const students = (roster.data?.results ?? []).filter((r) => r.role_in_course === 'STUDENT' && r.status === 'ACTIVE')
  const target = watch('target') ?? ''
  const rubric = target.startsWith('ASSIGNMENT:')
    ? (assignments.data?.results ?? []).find((a) => `ASSIGNMENT:${a.id}` === target)?.rubric ?? null
    : null
  const submit = handleSubmit(async (v) => {
    const [assessment_type, assessment_id] = v.target.split(':') as [string, string]
    let body: Record<string, unknown>
    if (rubric && rubric.length) {
      const values = rubric.map((_, i) => (parts[i] ?? '').trim())
      if (values.some((p) => !isScore(p))) {
        setError('score', { message: 'Enter a score for every rubric criterion' })
        return
      }
      body = { rubric_scores: values } // the server derives the total
    } else {
      if (!isScore(v.score)) {
        setError('score', { message: 'Enter a score such as 70 or 62.5' })
        return
      }
      body = { score: v.score }
    }
    const ok = await run(() =>
      api.post(`/assessment/offerings/${offeringId}/grades/`, { enrolment_id: v.enrolment_id, assessment_type, assessment_id, ...body }))
    if (ok) {
      reset()
      setParts([])
      onDone()
    }
  })
  const select = 'block w-full rounded-md border border-slate-300 px-3 py-2 text-sm'
  return (
    <Card title="Enter a grade (saved as DRAFT)">
      <form onSubmit={submit} className="space-y-3" noValidate>
        <ErrorBanner error={error ?? roster.error} />
        <div className="space-y-1">
          <label htmlFor="g-student" className="block text-sm font-medium text-slate-800">Student</label>
          <select id="g-student" className={select} {...register('enrolment_id')}>
            <option value="">Choose…</option>
            {students.map((s) => <option key={s.id} value={s.id}>{s.user_full_name}</option>)}
          </select>
          {errors.enrolment_id && <p className="text-xs text-red-700">{errors.enrolment_id.message}</p>}
        </div>
        <div className="space-y-1">
          <label htmlFor="g-target" className="block text-sm font-medium text-slate-800">Assessment</label>
          <select id="g-target" className={select} {...register('target')}>
            <option value="">Choose…</option>
            {(assignments.data?.results ?? []).map((a) => <option key={a.id} value={`ASSIGNMENT:${a.id}`}>Assignment: {a.title} (max {a.max_score})</option>)}
            {(quizzes.data?.results ?? []).map((q) => <option key={q.id} value={`QUIZ:${q.id}`}>Quiz: {q.title} (max 100)</option>)}
            <option value={`FINAL:${offeringId}`}>Final course mark (max 100)</option>
          </select>
          {errors.target && <p className="text-xs text-red-700">{errors.target.message}</p>}
        </div>
        {rubric && rubric.length ? (
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium text-slate-800">Rubric scores</legend>
            {rubric.map((c, i) => (
              <TextField
                key={c.criterion}
                label={`${c.criterion} (max ${c.max_points})`}
                inputMode="decimal"
                value={parts[i] ?? ''}
                onChange={(e) =>
                  setParts((p) => {
                    const next = [...p]
                    next[i] = e.target.value
                    return next
                  })
                }
              />
            ))}
            {errors.score && <p className="text-xs text-red-700">{errors.score.message}</p>}
          </fieldset>
        ) : (
          <TextField label="Score" inputMode="decimal" {...register('score')} error={errors.score?.message} />
        )}
        <Button type="submit" disabled={busy}>Save draft grade</Button>
      </form>
    </Card>
  )
}

export function GradebookPage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const { data, error, loading, reload } = useApiGet<Paginated<Grade>>(
    `/assessment/offerings/${offeringId}/grades/`, { query: { page_size: 100 } })
  const bulk = useAction()
  const runBulk = async (action: 'submit' | 'publish', status: Grade['status']) => {
    const ids = (data?.results ?? []).filter((g) => g.status === status).map((g) => g.id)
    if (ids.length && (await bulk.run(() => api.post(`/assessment/offerings/${offeringId}/grades/bulk/${action}/`, { ids })))) reload()
  }
  return (
    <div className="space-y-6">
      <PageHeader
        title="Gradebook"
        subtitle="Workflow: draft, submitted, approved by the head of department (never the person who entered it), then published."
        actions={
          <>
            {hasPermission('grade.enter') && <Button variant="secondary" disabled={bulk.busy} onClick={() => void runBulk('submit', 'DRAFT')}>Submit all drafts</Button>}
            {hasPermission('grade.publish') && <Button variant="secondary" disabled={bulk.busy} onClick={() => void runBulk('publish', 'APPROVED')}>Publish all approved</Button>}
          </>
        }
      />
      <ErrorBanner error={error ?? bulk.error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No grades entered yet" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Gradebook"
          rows={data.results}
          rowKey={(g) => g.id}
          columns={[
            { header: 'Student', cell: (g) => g.student_name },
            { header: 'Assessment', cell: (g) => g.assessment_title || g.assessment_type },
            { header: 'Score', cell: (g) => scoreWithBreakdown(g.score, g.rubric_scores) },
            { header: 'Status', cell: (g) => g.status },
            { header: 'Actions', cell: (g) => <GradeActions grade={g} reload={reload} /> },
          ]}
        />
      )}
      {hasPermission('grade.enter') && <EnterGradeForm offeringId={offeringId} onDone={reload} />}
    </div>
  )
}

// ---------------------------------------------------------------- HoD approval queue
const returnSchema = z.object({ reason: reasonField })
type ReturnForm = z.infer<typeof returnSchema>

function ApprovalRow({ grade, reload }: { grade: Grade; reload: () => void }) {
  const [returning, setReturning] = useState(false)
  const { register, handleSubmit, formState: { errors } } = useForm<ReturnForm>({ resolver: zodResolver(returnSchema) })
  const { busy, error, run } = useAction()
  const approve = async () => {
    if (await run(() => api.post(`/assessment/grades/${grade.id}/approve/`))) reload()
  }
  const sendBack = handleSubmit(async (v) => {
    if (await run(() => api.post(`/assessment/grades/${grade.id}/return/`, v))) reload()
  })
  return (
    <div>
      <ErrorBanner error={error} />
      <div className="flex gap-2">
        <Button onClick={() => void approve()} disabled={busy}>Approve</Button>
        <Button variant="secondary" onClick={() => setReturning(!returning)}>Return to instructor</Button>
      </div>
      {returning && (
        <form onSubmit={sendBack} className="mt-2 space-y-2" noValidate>
          <TextField label="Reason" {...register('reason')} error={errors.reason?.message} />
          <Button type="submit" variant="danger" disabled={busy}>Return grade</Button>
        </form>
      )}
    </div>
  )
}

export function ApprovalsPage() {
  const { data, error, loading, reload } = useApiGet<Paginated<Grade>>('/assessment/grades/', {
    query: { status: 'SUBMITTED', page_size: 100 },
  })
  return (
    <div className="space-y-6">
      <PageHeader title="Grades awaiting approval" subtitle="You cannot approve a grade you entered yourself." />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="Nothing is waiting for approval" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Submitted grades"
          rows={data.results}
          rowKey={(g) => g.id}
          columns={[
            { header: 'Course', cell: (g) => g.course_code },
            { header: 'Student', cell: (g) => g.student_name },
            { header: 'Assessment', cell: (g) => g.assessment_title || g.assessment_type },
            { header: 'Score', cell: (g) => scoreWithBreakdown(g.score, g.rubric_scores) },
            { header: 'Decision', cell: (g) => <ApprovalRow grade={g} reload={reload} /> },
          ]}
        />
      )}
    </div>
  )
}

// ---------------------------------------------------------------- student grades and appeals
const appealSchema = z.object({ reason: reasonField })
type AppealForm = z.infer<typeof appealSchema>

function AppealForm({ grade, onDone }: { grade: MyGrade; onDone: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<AppealForm>({ resolver: zodResolver(appealSchema) })
  const { busy, error, run } = useAction()
  const submit = handleSubmit(async (v) => {
    if (await run(() => api.post('/assessment/grade-requests/', { grade_id: grade.id, kind: 'APPEAL', reason: v.reason }))) onDone()
  })
  return (
    <form onSubmit={submit} className="mt-2 space-y-2" noValidate>
      <ErrorBanner error={error} />
      <TextArea label="Why do you think this grade is wrong?" rows={3} {...register('reason')} error={errors.reason?.message} />
      <Button type="submit" disabled={busy}>Send appeal</Button>
    </form>
  )
}

export function MyGradesPage() {
  const { data, error, loading } = useApiGet<Paginated<MyGrade>>('/assessment/my/grades/', { query: { page_size: 100 } })
  const { hasPermission } = useAuth()
  const [open, setOpen] = useState<string | null>(null)
  const [sent, setSent] = useState<string | null>(null)
  return (
    <div className="space-y-6">
      <PageHeader title="My grades" subtitle="Only published grades are shown." />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No published grades yet" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="My published grades"
          rows={data.results}
          rowKey={(g) => g.id}
          columns={[
            { header: 'Course', cell: (g) => `${g.course_code} ${g.course_title}` },
            { header: 'Assessment', cell: (g) => g.assessment_title || g.assessment_type },
            { header: 'Score', cell: (g) => scoreWithBreakdown(g.score, g.rubric_scores) },
            { header: 'Published', cell: (g) => fmtDate(g.published_at) },
            {
              header: 'Appeal',
              cell: (g) =>
                !hasPermission('grade_request.create_own') ? null : sent === g.id ? (
                  <span role="status">Appeal sent</span>
                ) : (
                  <div>
                    <Button variant="secondary" onClick={() => setOpen(open === g.id ? null : g.id)}>Appeal</Button>
                    {open === g.id && <AppealForm grade={g} onDone={() => { setOpen(null); setSent(g.id) }} />}
                  </div>
                ),
            },
          ]}
        />
      )}
    </div>
  )
}

// ---------------------------------------------------------------- appeals and corrections list / decisions
const decisionSchema = z.object({
  decision: z.enum(['APPROVED', 'REJECTED']),
  note: reasonField,
  final_score: z.string().refine((v) => v === '' || isScore(v), 'Enter a score such as 70 or 62.5'),
})
type DecisionForm = z.infer<typeof decisionSchema>

function DecideForm({ request, onDone }: { request: GradeRequest; onDone: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<DecisionForm>({
    resolver: zodResolver(decisionSchema),
    defaultValues: { decision: 'APPROVED', note: '', final_score: request.proposed_score ?? '' },
  })
  const { busy, error, run } = useAction()
  const submit = handleSubmit(async (v) => {
    const body = { decision: v.decision, note: v.note, ...(v.final_score ? { final_score: v.final_score } : {}) }
    if (await run(() => api.post(`/assessment/grade-requests/${request.id}/decide/`, body))) onDone()
  })
  return (
    <form onSubmit={submit} className="space-y-2" noValidate>
      <ErrorBanner error={error} />
      <div className="space-y-1">
        <label htmlFor={`d-${request.id}`} className="block text-sm font-medium text-slate-800">Decision</label>
        <select id={`d-${request.id}`} className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm" {...register('decision')}>
          <option value="APPROVED">Approve and change the score</option>
          <option value="REJECTED">Reject</option>
        </select>
      </div>
      <TextField label="Final score" inputMode="decimal" hint="Required when approving an appeal" {...register('final_score')} error={errors.final_score?.message} />
      <TextField label="Note" {...register('note')} error={errors.note?.message} />
      <Button type="submit" disabled={busy}>Record decision</Button>
    </form>
  )
}

export function GradeRequestsPage() {
  const { hasPermission } = useAuth()
  const { data, error, loading, reload } = useApiGet<Paginated<GradeRequest>>('/assessment/grade-requests/', {
    query: { page_size: 100 },
  })
  const canDecide = hasPermission('grade_request.decide')
  return (
    <div className="space-y-6">
      <PageHeader title="Appeals and grade changes" subtitle="Published grades change only through a decided, audited request." />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No requests" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Grade change requests"
          rows={data.results}
          rowKey={(r) => r.id}
          columns={[
            { header: 'Type', cell: (r) => r.kind },
            { header: 'Student', cell: (r) => r.student_name },
            { header: 'Course', cell: (r) => r.course_code },
            { header: 'Current', cell: (r) => r.current_score },
            { header: 'Proposed', cell: (r) => r.proposed_score ?? '' },
            { header: 'Reason', cell: (r) => r.reason },
            { header: 'Status', cell: (r) => (r.decision_note ? `${r.status}: ${r.decision_note}` : r.status) },
            { header: 'Decision', cell: (r) => (canDecide && r.status === 'OPEN' ? <DecideForm request={r} onDone={reload} /> : null) },
          ]}
        />
      )}
    </div>
  )
}
