import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { clearAccessToken, resetCsrfToken } from '@/lib/api'
import { checkFile, FileUploadPanel, MAX_FILE_BYTES, StaffFilesTable } from './FileUploadPanel'
import type { StaffSubmissionFile, SubmissionFileReceipt } from './types'

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

const HASH = 'a'.repeat(64)
const receipt = (over: Partial<SubmissionFileReceipt> = {}): SubmissionFileReceipt => ({
  id: 'f1', assignment_id: 'a1', original_filename: '<b>essay</b>.pdf', extension: 'pdf', size_bytes: 2048, sha256: HASH,
  received_at: '2026-12-05T10:00:00Z', is_late: false, scan_status: 'PENDING',
  receipt: `SecureLearn receipt f1: SHA-256 ${HASH} received 2026-12-05T10:00:00 UTC`, ...over,
})

type Call = { url: string; init: RequestInit }
function mockApi(routes: (url: string, init: RequestInit) => Response | undefined) {
  const calls: Call[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = String(input)
    calls.push({ url, init: init ?? {} })
    if (url.endsWith('/csrf/')) return Promise.resolve(json(200, { csrfToken: 'csrf' }))
    return Promise.resolve(routes(url, init ?? {}) ?? json(404, { error: { code: 'not_found', message: 'x', request_id: null } }))
  })
  return calls
}

afterEach(() => {
  vi.restoreAllMocks()
  clearAccessToken()
  resetCsrfToken()
})

describe('checkFile', () => {
  it('accepts the allowlisted types and blocks the rest', () => {
    expect(checkFile(new File(['x'], 'a.PDF'))).toBeNull()
    expect(checkFile(new File(['x'], 'a.docx'))).toBeNull()
    expect(checkFile(new File(['x'], 'a.zip'))).toBeNull()
    expect(checkFile(new File(['x'], 'a.exe'))).toMatch(/PDF, DOCX and ZIP/)
    expect(checkFile(new File(['x'], 'noext'))).toMatch(/PDF, DOCX and ZIP/)
    expect(checkFile(new File([], 'a.pdf'))).toMatch(/empty/)
    expect(checkFile(new File([new Uint8Array(MAX_FILE_BYTES + 1)], 'big.pdf'))).toMatch(/10 MB/)
  })
})

describe('FileUploadPanel', () => {
  it('blocks an oversize file client-side without calling the API', async () => {
    const calls = mockApi((url) => (url.includes('/files/mine/') ? json(200, []) : undefined))
    render(<FileUploadPanel assignmentId="a1" />)
    const big = new File([new Uint8Array(MAX_FILE_BYTES + 1)], 'big.pdf', { type: 'application/pdf' })
    fireEvent.change(screen.getByLabelText(/Upload a coursework file/), { target: { files: [big] } })
    expect(await screen.findByRole('alert')).toHaveTextContent('larger than 10 MB')
    expect(screen.getByRole('button', { name: 'Upload file' })).toBeDisabled()
    expect(calls.some((c) => c.init.method === 'POST')).toBe(false)
  })

  it('uploads with a canonical type, renders the receipt as text and lists the file', async () => {
    const calls = mockApi((url, init) => {
      if (url.endsWith('/files/mine/')) return json(200, [receipt()])
      if (url.endsWith('/files/') && init.method === 'POST') return json(201, receipt())
      return undefined
    })
    render(<FileUploadPanel assignmentId="a1" />)
    const file = new File(['%PDF-'], 'essay.pdf', { type: '' }) // an OS that reports no MIME type
    fireEvent.change(screen.getByLabelText(/Upload a coursework file/), { target: { files: [file] } })
    fireEvent.click(screen.getByRole('button', { name: 'Upload file' }))
    expect(await screen.findByText('Upload received')).toBeInTheDocument()
    expect(screen.getByText(HASH)).toBeInTheDocument()
    expect(screen.getAllByText('<b>essay</b>.pdf').length).toBeGreaterThan(0) // shown as text, never as markup
    const post = calls.find((c) => c.init.method === 'POST' && c.url.endsWith('/files/'))!
    expect(post.init.body).toBeInstanceOf(FormData)
    const sent = (post.init.body as FormData).get('file') as File
    expect(sent.type).toBe('application/pdf')
    expect((post.init.headers as Record<string, string>)['Content-Type']).toBeUndefined() // the browser sets the boundary
    expect(screen.getAllByText('Scan pending')).toHaveLength(2) // receipt and list
  })

  it('enables Download only for CLEAN files and refreshes on demand without polling', async () => {
    let status: SubmissionFileReceipt['scan_status'] = 'PENDING'
    const calls = mockApi((url) => (url.endsWith('/files/mine/') ? json(200, [receipt({ scan_status: status })]) : undefined))
    render(<FileUploadPanel assignmentId="a1" />)
    const download = await screen.findByRole('button', { name: 'Download' })
    expect(download).toBeDisabled()
    status = 'CLEAN'
    fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled())
    expect(calls.filter((c) => c.url.endsWith('/files/mine/'))).toHaveLength(2)
  })

  it('shows the server refusal', async () => {
    mockApi((url, init) => {
      if (url.endsWith('/files/mine/')) return json(200, [])
      if (url.endsWith('/files/') && init.method === 'POST') {
        return json(400, { error: { code: 'validation_error', message: 'Invalid input.', request_id: 'req-1', fields: { file: ['File type not allowed'] } } })
      }
      return undefined
    })
    render(<FileUploadPanel assignmentId="a1" />)
    fireEvent.change(screen.getByLabelText(/Upload a coursework file/), {
      target: { files: [new File(['x'], 'a.zip', { type: 'application/zip' })] },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Upload file' }))
    expect(await screen.findByText('Invalid input.')).toBeInTheDocument()
  })
})

describe('StaffFilesTable', () => {
  it('disables Download for PENDING and INFECTED files and enables it for CLEAN', async () => {
    const staff = (id: string, scan_status: StaffSubmissionFile['scan_status'], name: string): StaffSubmissionFile => ({
      ...receipt({ id, scan_status }), student: { id: 's', full_name: name },
    })
    mockApi((url) => url.includes('/files/')
      ? json(200, { count: 3, next: null, previous: null, results: [staff('1', 'PENDING', 'Pat'), staff('2', 'INFECTED', 'Ina'), staff('3', 'CLEAN', 'Cleo')] })
      : undefined)
    render(<StaffFilesTable assignmentId="a1" />)
    await screen.findByText('Pat')
    const buttons = screen.getAllByRole('button', { name: 'Download' })
    expect(buttons.map((b) => (b as HTMLButtonElement).disabled)).toEqual([true, true, false])
    expect(screen.getByText('Quarantined')).toBeInTheDocument()
    expect(screen.getAllByText(HASH.slice(0, 12))).toHaveLength(3) // truncated, with a copy button each
    expect(screen.getAllByRole('button', { name: /Copy SHA-256/ })).toHaveLength(3)
  })
})
