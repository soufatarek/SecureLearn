import '@testing-library/jest-dom/vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/lib/api'
import { LoginMfaPage } from './LoginMfaPage'
import { RecoveryCodesCard, recoveryFileText } from './RecoveryCodesCard'

const post = vi.fn()
const get = vi.fn()
const refresh = vi.fn()

vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  api: {
    get: (...a: unknown[]) => get(...a),
    post: (...a: unknown[]) => post(...a),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  },
  resetCsrfToken: vi.fn(),
}))
vi.mock('@/auth/AuthContext', () => ({ useAuth: () => ({ refresh, me: null, status: 'anonymous' }) }))
vi.mock('./webauthn', () => ({ webauthnSupported: () => true, getAssertion: vi.fn() }))

const type = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } })
const CODES = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']

beforeEach(() => {
  post.mockReset()
  get.mockReset()
  refresh.mockReset()
  get.mockResolvedValue({ remaining: 7, generated_at: '2026-12-01T10:00:00Z' })
})
afterEach(cleanup)

describe('RecoveryCodesCard', () => {
  it('shows how many codes are left', async () => {
    render(<RecoveryCodesCard />)
    expect(await screen.findByText(/7 of 10 recovery codes left/)).toBeInTheDocument()
  })

  it('asks for the password, shows the new codes once and can copy and download them', async () => {
    post.mockResolvedValueOnce({ codes: CODES })
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    const createObjectURL = vi.fn(() => 'blob:x')
    const revoke = vi.fn()
    Object.assign(URL, { createObjectURL, revokeObjectURL: revoke })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(<RecoveryCodesCard />)
    fireEvent.click(await screen.findByRole('button', { name: 'Generate new codes' }))
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }))
    expect(await screen.findByText('Enter your password.')).toBeInTheDocument()
    expect(post).not.toHaveBeenCalled()
    type(screen.getByLabelText('Password'), 'pw-123456789')
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/mfa/recovery-codes/', { password: 'pw-123456789' }))
    const pre = await screen.findByLabelText('Recovery codes')
    expect(pre.textContent).toBe(CODES.join('\n'))
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(CODES.join('\n')))
    fireEvent.click(screen.getByRole('button', { name: 'Download .txt' }))
    expect(createObjectURL).toHaveBeenCalledTimes(1)
    const blob = (createObjectURL.mock.calls[0] as unknown as [Blob])[0]
    const text = await new Promise<string>((resolve) => {
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result))
      reader.readAsText(blob)
    })
    expect(text).toBe(recoveryFileText(CODES))
    expect(click).toHaveBeenCalledTimes(1)
    click.mockRestore()
    fireEvent.click(screen.getByRole('button', { name: 'I have saved them' }))
    expect(screen.queryByLabelText('Recovery codes')).toBeNull()
  })

  it('shows the server error for a wrong password next to the field', async () => {
    post.mockRejectedValueOnce(
      new ApiError(400, { error: { code: 'validation_error', message: 'Invalid input.', request_id: null, fields: { password: ['Incorrect password.'] } } }),
    )
    render(<RecoveryCodesCard />)
    fireEvent.click(await screen.findByRole('button', { name: 'Generate new codes' }))
    type(screen.getByLabelText('Password'), 'wrong-password-1')
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }))
    expect(await screen.findByText('Incorrect password.')).toBeInTheDocument()
    expect(screen.queryByLabelText('Recovery codes')).toBeNull()
  })
})

describe('LoginMfaPage recovery', () => {
  const renderMfa = (methods: string[]) =>
    render(
      <MemoryRouter initialEntries={[{ pathname: '/login/mfa', state: { methods, next: '/dashboard' } }]}>
        <Routes>
          <Route path="/login/mfa" element={<LoginMfaPage />} />
          <Route path="*" element={<p>elsewhere</p>} />
        </Routes>
      </MemoryRouter>,
    )

  it('offers the recovery form only when the server lists it', () => {
    renderMfa(['totp'])
    expect(screen.queryByLabelText('Recovery code')).toBeNull()
    cleanup()
    renderMfa(['totp', 'recovery'])
    expect(screen.getByLabelText('Recovery code')).toBeInTheDocument()
  })

  it('posts the code and continues', async () => {
    post.mockResolvedValueOnce({ mfa_required: false })
    renderMfa(['totp', 'recovery'])
    type(screen.getByLabelText('Recovery code'), 'aaaa bbbb cccc dddd')
    fireEvent.click(screen.getByRole('button', { name: 'Use a recovery code' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/login/mfa/recovery/', { code: 'aaaa bbbb cccc dddd' }))
    await waitFor(() => expect(refresh).toHaveBeenCalled())
  })

  it('does not call the server with an empty code', async () => {
    renderMfa(['recovery'])
    fireEvent.click(screen.getByRole('button', { name: 'Use a recovery code' }))
    expect(await screen.findByText('Enter a recovery code.')).toBeInTheDocument()
    expect(post).not.toHaveBeenCalled()
  })
})
