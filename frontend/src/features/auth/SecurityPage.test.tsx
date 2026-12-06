import '@testing-library/jest-dom/vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/lib/api'
import { SecurityPage } from './SecurityPage'

const post = vi.fn()
const get = vi.fn()

vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  api: {
    get: (...a: unknown[]) => get(...a),
    post: (...a: unknown[]) => post(...a),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  },
  apiRequest: vi.fn(),
  resetCsrfToken: vi.fn(),
}))
vi.mock('@/auth/AuthContext', () => ({ useAuth: () => ({ refresh: vi.fn(), me: null, status: 'authenticated' }) }))
vi.mock('./webauthn', () => ({
  webauthnSupported: () => true,
  createCredential: () => Promise.resolve({ id: 'cred' }),
}))

const type = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } })
const PASSKEY = { id: 'f1', type: 'WEBAUTHN', created_at: '2026-01-01T00:00:00Z' }
const CODE_LABEL = 'Enrolment code from your e-mail'
const SEND_CODE = 'E-mail me an enrolment code'

function factorsAre(rows: unknown[]) {
  get.mockImplementation((path: string) => Promise.resolve(path.includes('factors') ? rows : []))
}

function apiError(status: number, fields?: Record<string, string[]>) {
  return new ApiError(status, { error: { code: 'validation_error', message: 'Invalid input.', request_id: null, fields } })
}

describe('SecurityPage MFA enrolment re-authentication', () => {
  beforeEach(() => {
    post.mockReset()
    get.mockReset()
    factorsAre([PASSKEY]) // already has a factor: no enrolment code asked up front
  })
  afterEach(cleanup)

  it('sends the password with the TOTP confirmation', async () => {
    post.mockResolvedValueOnce({ otpauth_uri: 'otpauth://totp/x', secret: 'ABCD' }).mockResolvedValueOnce({})
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }))
    type(await screen.findByLabelText('Code from the app'), '123456')
    type(screen.getByLabelText('Your password'), 'pw-123456789')
    expect(screen.queryByLabelText(CODE_LABEL)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/mfa/totp/confirm/', { code: '123456', password: 'pw-123456789' }),
    )
    await waitFor(() => {
      expect(screen.queryByRole('img', { name: 'QR code for authenticator app setup' })).toBeNull()
      expect(screen.queryByLabelText('Setup key')).toBeNull()
    })
  })

  it('renders a client-side QR code and the manual key fallback', async () => {
    post.mockResolvedValueOnce({ otpauth_uri: 'otpauth://totp/SecureLearn:a?secret=ABCDEFGH', secret: 'ABCDEFGH' })
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }))
    const qr = await screen.findByRole('img', { name: 'QR code for authenticator app setup' })
    expect(qr.tagName.toLowerCase()).toBe('svg')
    expect(qr.hasAttribute('style')).toBe(false)
    expect(screen.getByText(/Can't scan\? Enter this key manually/)).toBeInTheDocument()
    expect(screen.getByLabelText('Setup key')).toHaveTextContent('ABCD EFGH')
  })

  it('does not call the server without a password', async () => {
    post.mockResolvedValueOnce({ otpauth_uri: 'otpauth://totp/x', secret: 'ABCD' })
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }))
    type(await screen.findByLabelText('Code from the app'), '123456')
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('Enter your password.')).toBeInTheDocument()
    expect(post).toHaveBeenCalledTimes(1) // only the setup call
  })

  it('sends the password with the passkey registration', async () => {
    post.mockResolvedValueOnce({ options: {} }).mockResolvedValueOnce({})
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }))
    type(await screen.findByLabelText('Password'), 'pw-123456789')
    fireEvent.click(screen.getByRole('button', { name: 'Add passkey' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/mfa/webauthn/register/verify/', {
        credential: { id: 'cred' },
        password: 'pw-123456789',
      }),
    )
  })
})

describe('SecurityPage enrolment code (SPEC D26)', () => {
  beforeEach(() => {
    post.mockReset()
    get.mockReset()
    factorsAre([])
  })
  afterEach(cleanup)

  it('without a factor, requests the code and sends it with the TOTP confirmation', async () => {
    post.mockImplementation((path: string) =>
      Promise.resolve(path.endsWith('totp/setup/') ? { otpauth_uri: 'otpauth://totp/x', secret: 'ABCD' } : {}),
    )
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: SEND_CODE }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/mfa/enrolment-code/'))
    fireEvent.click(screen.getByRole('button', { name: 'Set up authenticator app' }))
    type(await screen.findByLabelText('Code from the app'), '123456')
    type(screen.getByLabelText('Your password'), 'pw-123456789')
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('Enter the enrolment code from your e-mail.')).toBeInTheDocument()
    expect(post).not.toHaveBeenCalledWith('/auth/mfa/totp/confirm/', expect.anything())
    type(screen.getByLabelText(CODE_LABEL), ' code-from-mail ')
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/mfa/totp/confirm/', {
        code: '123456',
        password: 'pw-123456789',
        enrolment_code: 'code-from-mail',
      }),
    )
  })

  it('without a factor, sends the code with the first passkey', async () => {
    post.mockResolvedValueOnce({ options: {} }).mockResolvedValueOnce({})
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }))
    type(await screen.findByLabelText('Password'), 'pw-123456789')
    type(screen.getByLabelText(CODE_LABEL), 'abc')
    fireEvent.click(screen.getByRole('button', { name: 'Add passkey' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/mfa/webauthn/register/verify/', {
        credential: { id: 'cred' },
        password: 'pw-123456789',
        enrolment_code: 'abc',
      }),
    )
  })

  it('reveals the code field when the server asks for it (session without MFA)', async () => {
    factorsAre([PASSKEY])
    post
      .mockResolvedValueOnce({ options: {} })
      .mockRejectedValueOnce(apiError(400, { enrolment_code: ['Enter the current enrolment code from your e-mail.'] }))
    render(<SecurityPage />)
    expect(screen.queryByRole('button', { name: SEND_CODE })).toBeNull()
    fireEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }))
    type(await screen.findByLabelText('Password'), 'pw-123456789')
    fireEvent.click(screen.getByRole('button', { name: 'Add passkey' }))
    expect(await screen.findByLabelText(CODE_LABEL)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: SEND_CODE })).toBeInTheDocument()
  })

  it('hides the code UI when the server says none is needed', async () => {
    post.mockRejectedValueOnce(apiError(409))
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: SEND_CODE }))
    await waitFor(() => expect(screen.queryByRole('button', { name: SEND_CODE })).toBeNull())
    fireEvent.click(screen.getByRole('button', { name: 'Add a passkey' }))
    await screen.findByLabelText('Password')
    expect(screen.queryByLabelText(CODE_LABEL)).toBeNull()
  })
})
