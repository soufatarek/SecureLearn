import '@testing-library/jest-dom/vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { feature } from './routes'
import { readVerifyParams, VerifyTranscriptPage } from './VerifyTranscriptPage'

const post = vi.fn()
vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  api: { post: (...a: unknown[]) => post(...a), get: vi.fn() },
}))

const ID = '0a1b2c3d-1111-4222-8333-444455556666'
const SHA = 'a'.repeat(64)

beforeEach(() => post.mockReset())
afterEach(() => {
  cleanup()
  window.location.hash = ''
})

describe('readVerifyParams', () => {
  it('accepts a well-formed fragment', () => {
    expect(readVerifyParams(`#id=${ID}&h=${SHA}`)).toEqual({ id: ID, h: SHA })
  })
  it.each([
    '',
    `#id=${ID}`,
    `#h=${SHA}`,
    `#id=nope&h=${SHA}`,
    `#id=${ID}&h=${'A'.repeat(64)}`,
    `#id=${ID}&h=${'a'.repeat(63)}`,
    `#id=${ID}&h=${SHA}0`,
  ])('rejects %s', (hash) => {
    expect(readVerifyParams(hash)).toBeNull()
  })
})

describe('VerifyTranscriptPage', () => {
  const show = () =>
    render(
      <MemoryRouter>
        <VerifyTranscriptPage />
      </MemoryRouter>,
    )

  it('is a public route', () => {
    expect(feature.routes.find((r) => r.path === '/verify-transcript')?.access).toBe('public')
  })

  it('shows the issued date and name for a valid transcript', async () => {
    window.location.hash = `#id=${ID}&h=${SHA}`
    post.mockResolvedValueOnce({
      valid: true, issued_at: '2026-12-05T12:00:00Z', student_name: 'Alice Example', credits_passed: 15,
      student_id: 'sid-1', transcript_id: ID, issuer: 'https://lms.example', pass_mark: '40',
      rows: [
        { term: '2026 Autumn', course_code: 'CS101', course_title: '<b>Secure</b> Programming', credits: 15, score: '72.00', passed: true },
        { term: '2026 Autumn', course_code: 'MA101', course_title: 'Maths', credits: 15, score: '30.00', passed: false },
      ],
    })
    show()
    expect(await screen.findByText('Valid transcript')).toBeInTheDocument()
    expect(screen.getByText(/Alice Example/)).toBeInTheDocument()
    expect(screen.getByText('CS101')).toBeInTheDocument()
    expect(screen.getByText('72.00')).toBeInTheDocument()
    expect(screen.getByText('Fail')).toBeInTheDocument()
    expect(screen.getByText('<b>Secure</b> Programming')).toBeInTheDocument() // text, never markup
    expect(screen.getByText(/https:\/\/lms.example/)).toBeInTheDocument()
    expect(screen.getByText('Compare every line with the document; any difference means it was altered.')).toBeInTheDocument()
    expect(post).toHaveBeenCalledWith('/records/transcripts/verify/', { transcript_id: ID, sha256: SHA })
  })

  it('says not valid for a failed check', async () => {
    window.location.hash = `#id=${ID}&h=${SHA}`
    post.mockResolvedValueOnce({ valid: false })
    show()
    expect(await screen.findByText('Not valid')).toBeInTheDocument()
  })

  it('does not call the server when the link is incomplete', async () => {
    window.location.hash = '#id=nope'
    show()
    expect(await screen.findByRole('alert')).toHaveTextContent('incomplete')
    await waitFor(() => expect(post).not.toHaveBeenCalled())
  })
})
