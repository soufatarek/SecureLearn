import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { resetCsrfToken } from '@/lib/api'
import { MyGradesPage } from './GradePages'
import { buildQuestionPayload, formatRemaining, QuizAttemptPage } from './QuizPages'

vi.mock('@/auth/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (code: string) => ['grade_request.create_own', 'quiz.attempt_own'].includes(code) }),
}))

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

afterEach(() => {
  vi.restoreAllMocks()
  resetCsrfToken()
})

describe('quiz helpers', () => {
  it('formats the countdown and never goes negative', () => {
    expect(formatRemaining(125_000)).toBe('2:05')
    expect(formatRemaining(-5000)).toBe('0:00')
  })

  it('builds write-only answer keys from the simple inputs', () => {
    const base = { body: 'q', options: 'A\nB\nC', key: '2' }
    expect(buildQuestionPayload({ ...base, type: 'MCQ' })).toMatchObject({ options: ['A', 'B', 'C'], answer_key: { correct: [1] } })
    expect(buildQuestionPayload({ ...base, type: 'TRUE_FALSE', key: 'True' })).toMatchObject({ answer_key: { correct: true } })
    expect(buildQuestionPayload({ ...base, type: 'SHORT', key: 'a | b' })).toMatchObject({ answer_key: { accepted: ['a', 'b'] } })
    expect(buildQuestionPayload({ ...base, type: 'ESSAY', key: '' })).toMatchObject({ answer_key: null })
  })
})

describe('MyGradesPage', () => {
  it('lists what the API returns and offers an appeal', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      json(200, {
        count: 1, next: null, previous: null,
        results: [{ id: 'g1', offering_id: 'o', course_code: 'CS101', course_title: 'Secure Programming', assessment_type: 'FINAL', assessment_title: 'Final mark', score: '70.00', published_at: '2026-01-01T00:00:00Z' }],
      }),
    )
    render(<MemoryRouter><MyGradesPage /></MemoryRouter>)
    expect(await screen.findByText('70.00')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Appeal' })).toBeInTheDocument()
  })
})

describe('QuizAttemptPage', () => {
  it('shows a server-based countdown and no answer keys', async () => {
    const serverNow = Date.now()
    const attempt = {
      id: 'a1', quiz: 'q1', started_at: new Date(serverNow).toISOString(), submitted_at: null, score: null, answers: {},
      time_limit: 10, deadline: new Date(serverNow + 600_000).toISOString(), server_time: new Date(serverNow).toISOString(),
      questions: [{ id: 'x1', type: 'TRUE_FALSE', body: 'Sky is blue?', options: null }],
    }
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(200, attempt))
    render(
      <MemoryRouter initialEntries={['/quizzes/q1/attempt']}>
        <Routes><Route path="/quizzes/:quizId/attempt" element={<QuizAttemptPage />} /></Routes>
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByRole('timer')).toHaveTextContent(/Time left (9:5\d|10:00)/))
    expect(screen.getByText('Sky is blue?')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Submit quiz' })).toBeEnabled()
  })
})

describe('grade editing with If-Match (D35)', () => {
  const grade = {
    id: 'g9', enrolment: 'e', student_id: 's', student_name: 'Alice', offering_id: 'o', course_code: 'CS101',
    assessment_type: 'FINAL', assessment_id: 'o', assessment_title: 'Final mark', score: '40.00', status: 'DRAFT',
    graded_by: 'u', approved_by: null, version: 3, updated_at: '2026-01-01T00:00:00Z',
  }

  it('sends the version as If-Match, and on 412 shows the message and reloads', async () => {
    vi.resetModules()
    const patch = vi.fn()
    vi.doMock('@/lib/api', async (orig) => ({
      ...(await orig<typeof import('@/lib/api')>()),
      api: { patch, get: vi.fn(), post: vi.fn() },
    }))
    vi.doMock('@/auth/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }))
    const { ApiError } = await import('@/lib/api')
    const { GradeActions } = await import('./GradePages')
    const { fireEvent, render: renderIt, screen: scr } = await import('@testing-library/react')
    const reload = vi.fn()
    patch.mockRejectedValueOnce(
      new ApiError(412, { error: { code: 'precondition_failed', message: 'This grade was changed by someone else. Reload it and try again.', request_id: null } }),
    )
    renderIt(<GradeActions grade={grade as never} reload={reload} />)
    fireEvent.click(scr.getByRole('button', { name: 'Edit score' }))
    fireEvent.change(scr.getByLabelText('New score'), { target: { value: '55' } })
    fireEvent.change(scr.getByLabelText('Reason for the change'), { target: { value: 'recheck' } })
    fireEvent.click(scr.getByRole('button', { name: 'Save score' }))
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith('/assessment/grades/g9/', { score: '55', reason: 'recheck' }, { headers: { 'If-Match': '"3"' } }),
    )
    expect(await scr.findByText(/changed by someone else/)).toBeInTheDocument()
    expect(reload).toHaveBeenCalledTimes(1)
    vi.doUnmock('@/lib/api')
    vi.doUnmock('@/auth/AuthContext')
  })
})
