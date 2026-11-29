import { zodResolver } from '@hookform/resolvers/zod'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, useParams } from 'react-router-dom'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { useAction } from './hooks'
import type { AnswerValue, Attempt, AttemptQuestion, Quiz, StaffAttempt, StaffQuestion } from './types'

// ---------------------------------------------------------------- list / create
const quizSchema = z.object({
  title: z.string().trim().min(1, 'Enter a title').max(300),
  time_limit: z.string().regex(/^\d{1,3}$/, 'Whole minutes, 1 to 600'),
})
type QuizForm = z.infer<typeof quizSchema>

export function QuizzesPage() {
  const { offeringId = '' } = useParams()
  const { hasPermission } = useAuth()
  const { data, error, loading, reload } = useApiGet<Paginated<Quiz>>(
    `/assessment/offerings/${offeringId}/quizzes/`, { query: { page_size: 100 } })
  const { register, handleSubmit, reset, formState: { errors } } = useForm<QuizForm>({ resolver: zodResolver(quizSchema) })
  const action = useAction()
  const create = handleSubmit(async (v) => {
    const ok = await action.run(() =>
      api.post(`/assessment/offerings/${offeringId}/quizzes/`, { title: v.title, time_limit: Number(v.time_limit) }))
    if (ok) {
      reset()
      reload()
    }
  })
  return (
    <div className="space-y-6">
      <PageHeader title="Quizzes" />
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No quizzes yet" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Quizzes"
          rows={data.results}
          rowKey={(q) => q.id}
          columns={[
            { header: 'Title', cell: (q) => q.title },
            { header: 'Time limit', cell: (q) => `${q.time_limit} min` },
            {
              header: 'Actions',
              cell: (q) => (
                <span className="flex gap-3">
                  {hasPermission('quiz.attempt_own') && <Link className="text-indigo-700 underline" to={`/quizzes/${q.id}/attempt`}>Open</Link>}
                  {hasPermission('quiz.manage') && <Link className="text-indigo-700 underline" to={`/quizzes/${q.id}/edit`}>Edit</Link>}
                  {hasPermission('quiz_attempt.view') && <Link className="text-indigo-700 underline" to={`/quizzes/${q.id}/attempts`}>Attempts</Link>}
                </span>
              ),
            },
          ]}
        />
      )}
      {hasPermission('quiz.manage') && (
        <Card title="New quiz">
          <form onSubmit={create} className="space-y-3" noValidate>
            <ErrorBanner error={action.error} />
            <TextField label="Title" {...register('title')} error={errors.title?.message} />
            <TextField label="Time limit (minutes)" inputMode="numeric" {...register('time_limit')} error={errors.time_limit?.message} />
            <Button type="submit" disabled={action.busy}>Create quiz</Button>
          </form>
        </Card>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- edit questions (staff)
const questionSchema = z.object({
  type: z.enum(['MCQ', 'TRUE_FALSE', 'SHORT', 'ESSAY']),
  body: z.string().trim().min(1, 'Enter the question').max(5000),
  options: z.string().max(5000),
  key: z.string().max(1000),
})
type QuestionForm = z.infer<typeof questionSchema>

/** Build the write-only answer key from the simple text inputs. */
export function buildQuestionPayload(v: QuestionForm): Record<string, unknown> {
  const base = { type: v.type, body: v.body }
  if (v.type === 'MCQ') {
    const options = v.options.split('\n').map((o) => o.trim()).filter(Boolean)
    const correct = v.key.split(',').map((n) => Number(n.trim()) - 1).filter((n) => Number.isInteger(n))
    return { ...base, options, answer_key: { correct } }
  }
  if (v.type === 'TRUE_FALSE') return { ...base, answer_key: { correct: v.key.trim().toLowerCase() === 'true' } }
  if (v.type === 'SHORT') return { ...base, answer_key: { accepted: v.key.split('|').map((a) => a.trim()).filter(Boolean) } }
  return { ...base, answer_key: v.key.trim() ? { guidance: v.key.trim() } : null }
}

export function QuizEditPage() {
  const { quizId = '' } = useParams()
  const quiz = useApiGet<Quiz>(`/assessment/quizzes/${quizId}/`)
  const questions = useApiGet<Paginated<StaffQuestion>>(`/assessment/quizzes/${quizId}/questions/`, { query: { page_size: 100 } })
  const { register, handleSubmit, reset, watch, formState: { errors } } = useForm<QuestionForm>({
    resolver: zodResolver(questionSchema),
    defaultValues: { type: 'MCQ', body: '', options: '', key: '' },
  })
  const action = useAction()
  const type = watch('type')
  const add = handleSubmit(async (v) => {
    if (await action.run(() => api.post(`/assessment/quizzes/${quizId}/questions/`, buildQuestionPayload(v)))) {
      reset()
      questions.reload()
    }
  })
  const keyHint = { MCQ: 'Correct option numbers, comma separated (e.g. 2 or 1,3)', TRUE_FALSE: 'true or false', SHORT: 'Accepted answers separated by |', ESSAY: 'Optional marking guidance (marked by hand)' }[type]
  return (
    <div className="space-y-6">
      <PageHeader title={quiz.data ? `Edit quiz: ${quiz.data.title}` : 'Edit quiz'} subtitle="Answer keys are write-only and never shown again." />
      <ErrorBanner error={quiz.error ?? questions.error} />
      {questions.loading && <Spinner />}
      {questions.data && questions.data.results.length === 0 && <EmptyState title="No questions yet" />}
      {questions.data && questions.data.results.length > 0 && (
        <DataTable
          caption="Questions"
          rows={questions.data.results}
          rowKey={(q) => q.id}
          columns={[
            { header: 'Type', cell: (q) => q.type },
            { header: 'Question', cell: (q) => q.body },
            { header: 'Options', cell: (q) => q.options?.join(' / ') ?? '' },
            { header: 'Answer key', cell: (q) => (q.has_answer_key ? 'Set (hidden)' : 'None') },
          ]}
        />
      )}
      <Card title="Add question">
        <form onSubmit={add} className="space-y-3" noValidate>
          <ErrorBanner error={action.error} />
          <div className="space-y-1">
            <label htmlFor="q-type" className="block text-sm font-medium text-slate-800">Type</label>
            <select id="q-type" className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm" {...register('type')}>
              <option value="MCQ">Multiple choice</option>
              <option value="TRUE_FALSE">True / false</option>
              <option value="SHORT">Short answer</option>
              <option value="ESSAY">Essay</option>
            </select>
          </div>
          <TextArea label="Question" rows={2} {...register('body')} error={errors.body?.message} />
          {type === 'MCQ' && <TextArea label="Options (one per line)" rows={4} {...register('options')} />}
          <TextField label="Answer key" hint={keyHint} autoComplete="off" {...register('key')} />
          <Button type="submit" disabled={action.busy}>Add question</Button>
        </form>
      </Card>
    </div>
  )
}

// ---------------------------------------------------------------- taking a quiz (student)
export function formatRemaining(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000))
  const m = Math.floor(total / 60)
  const s = total % 60
  return `${m}:${String(s).padStart(2, '0')}`
}

function QuestionInput({ q, value, disabled, onChange }: {
  q: AttemptQuestion
  value: AnswerValue | undefined
  disabled: boolean
  onChange: (v: AnswerValue) => void
}) {
  if (q.type === 'MCQ') {
    const picked = Array.isArray(value) ? value : []
    return (
      <fieldset disabled={disabled} className="space-y-1">
        <legend className="text-sm font-medium text-slate-900">{q.body}</legend>
        {(q.options ?? []).map((opt, i) => (
          <label key={i} className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={picked.includes(i)}
              onChange={(e) => onChange(e.target.checked ? [...picked, i].sort() : picked.filter((p) => p !== i))}
            />
            {opt}
          </label>
        ))}
      </fieldset>
    )
  }
  if (q.type === 'TRUE_FALSE') {
    return (
      <fieldset disabled={disabled} className="space-y-1">
        <legend className="text-sm font-medium text-slate-900">{q.body}</legend>
        {[true, false].map((b) => (
          <label key={String(b)} className="flex items-center gap-2 text-sm">
            <input type="radio" name={q.id} checked={value === b} onChange={() => onChange(b)} />
            {b ? 'True' : 'False'}
          </label>
        ))}
      </fieldset>
    )
  }
  return (
    <TextArea
      label={q.body}
      rows={q.type === 'ESSAY' ? 8 : 2}
      disabled={disabled}
      value={typeof value === 'string' ? value : ''}
      onChange={(e) => onChange(e.target.value)}
    />
  )
}

export function QuizAttemptPage() {
  const { quizId = '' } = useParams()
  const [attempt, setAttempt] = useState<Attempt | null>(null)
  const [answers, setAnswers] = useState<Record<string, AnswerValue>>({})
  const [offset, setOffset] = useState(0) // server clock minus device clock (ms)
  const [now, setNow] = useState(() => Date.now())
  const [loadError, setLoadError] = useState<unknown>(null)
  const [notStarted, setNotStarted] = useState(false)
  const [loading, setLoading] = useState(true)
  const { busy, error: actionError, run } = useAction()
  const dirty = useRef(false)

  const adopt = useCallback((a: Attempt) => {
    setAttempt(a)
    setAnswers(a.answers)
    const device = Date.now()
    setNow(device)
    setOffset(Date.parse(a.server_time) - device)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    api
      .get<Attempt>(`/assessment/quizzes/${quizId}/attempt/`, { signal: controller.signal })
      .then(adopt)
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return
        if (err instanceof ApiError && err.status === 404) setNotStarted(true)
        else setLoadError(err)
      })
      .finally(() => setLoading(false))
    return () => controller.abort()
  }, [quizId, adopt])

  const deadline = attempt ? Date.parse(attempt.deadline) : 0
  const submitted = attempt?.submitted_at != null
  const remaining = deadline - (now + offset)
  const expired = attempt !== null && remaining <= 0

  useEffect(() => {
    if (!attempt || submitted) return
    const id = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [attempt, submitted])

  const save = useCallback(async () => {
    if (!attempt || submitted || !dirty.current) return
    dirty.current = false
    await run(() => api.patch(`/assessment/quizzes/${quizId}/attempt/`, { answers }))
  }, [attempt, submitted, answers, quizId, run])

  // Debounced autosave; the server is the authority on whether it is still accepted.
  useEffect(() => {
    if (!dirty.current || expired) return
    const id = window.setTimeout(() => void save(), 1500)
    return () => window.clearTimeout(id)
  }, [answers, expired, save])

  const submit = useCallback(async () => {
    await run(async () => {
      try {
        adopt(await api.post<Attempt>(`/assessment/quizzes/${quizId}/attempt/submit/`, { answers }))
      } catch (err) {
        if (err instanceof ApiError && err.code === 'quiz_time_expired') {
          adopt(await api.get<Attempt>(`/assessment/quizzes/${quizId}/attempt/`))
        }
        throw err
      }
    })
  }, [run, adopt, answers, quizId])

  // When the server clock says time is up, send what we have; the server decides what counts.
  const autoSent = useRef(false)
  useEffect(() => {
    if (expired && !submitted && !autoSent.current) {
      autoSent.current = true
      void submit()
    }
  }, [expired, submitted, submit])

  const start = async () => {
    await run(async () => {
      adopt(await api.post<Attempt>(`/assessment/quizzes/${quizId}/attempt/`))
      setNotStarted(false)
    })
  }

  const body = useMemo(() => {
    if (!attempt) return null
    if (submitted) {
      return (
        <Card title="Submitted">
          <p className="text-sm text-slate-800">
            {attempt.score === null ? 'Your score will appear once written answers have been marked.' : `Your score: ${attempt.score}%`}
          </p>
        </Card>
      )
    }
    return (
      <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); void submit() }}>
        {attempt.questions.map((q) => (
          <Card key={q.id}>
            <QuestionInput
              q={q}
              value={answers[q.id]}
              disabled={expired}
              onChange={(v) => {
                dirty.current = true
                setAnswers((prev) => ({ ...prev, [q.id]: v }))
              }}
            />
          </Card>
        ))}
        <Button type="submit" disabled={busy || expired}>Submit quiz</Button>
      </form>
    )
  }, [attempt, submitted, answers, expired, busy, submit])

  return (
    <div className="space-y-6">
      <PageHeader
        title="Quiz"
        actions={attempt && !submitted ? (
          <p role="timer" aria-live="off" className="rounded-md bg-slate-900 px-3 py-1 text-sm font-semibold text-white">
            Time left {formatRemaining(remaining)}
          </p>
        ) : undefined}
      />
      <ErrorBanner error={loadError ?? actionError} />
      {loading && <Spinner />}
      {notStarted && (
        <Card title="Ready to start?">
          <p className="mb-3 text-sm text-slate-700">
            You have one attempt. The timer runs on the server and starts as soon as you begin.
          </p>
          <Button onClick={() => void start()} disabled={busy}>Start quiz</Button>
        </Card>
      )}
      {expired && !submitted && <p role="alert" className="text-sm text-red-700">Time is up. Submitting your saved answers.</p>}
      {body}
    </div>
  )
}

// ---------------------------------------------------------------- marking (staff)
export function QuizAttemptsPage() {
  const { quizId = '' } = useParams()
  const { hasPermission } = useAuth()
  const attempts = useApiGet<Paginated<StaffAttempt>>(`/assessment/quizzes/${quizId}/attempts/`, { query: { page_size: 100 } })
  const questions = useApiGet<Paginated<StaffQuestion>>(
    hasPermission('quiz.view') ? `/assessment/quizzes/${quizId}/questions/` : null, { query: { page_size: 100 } })
  const action = useAction()
  const manual = (questions.data?.results ?? []).filter((q) => q.type === 'SHORT' || q.type === 'ESSAY')
  const mark = async (attemptId: string, questionId: string, value: 0 | 1) => {
    if (await action.run(() => api.post(`/assessment/attempts/${attemptId}/mark/`, { [questionId]: value }))) attempts.reload()
  }
  return (
    <div className="space-y-6">
      <PageHeader title="Quiz attempts" />
      <ErrorBanner error={attempts.error ?? questions.error ?? action.error} />
      {attempts.loading && <Spinner />}
      {attempts.data && attempts.data.results.length === 0 && <EmptyState title="No attempts yet" />}
      {attempts.data?.results.map((a) => (
        <Card key={a.id} title={a.student_name}>
          <p className="mb-3 text-xs text-slate-600">
            {a.submitted_at ? `Submitted · score ${a.score ?? 'pending marking'}` : 'In progress'}
          </p>
          {a.submitted_at && manual.map((q) => (
            <div key={q.id} className="mb-3 rounded border border-slate-200 p-3">
              <p className="text-sm font-medium">{q.body}</p>
              <p className="mt-1 whitespace-pre-wrap text-sm text-slate-800">{String(a.answers[q.id] ?? '(no answer)')}</p>
              <div className="mt-2 flex items-center gap-2">
                <Button variant="secondary" onClick={() => void mark(a.id, q.id, 1)} disabled={action.busy}>Mark correct</Button>
                <Button variant="secondary" onClick={() => void mark(a.id, q.id, 0)} disabled={action.busy}>Mark incorrect</Button>
                <span className="text-xs text-slate-600">
                  {q.id in a.marks ? `Marked ${a.marks[q.id] === 1 ? 'correct' : 'incorrect'}` : 'Not yet marked'}
                </span>
              </div>
            </div>
          ))}
        </Card>
      ))}
    </div>
  )
}
