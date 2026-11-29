import '@testing-library/jest-dom/vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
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

describe('SecurityPage MFA enrolment re-authentication', () => {
  beforeEach(() => {
    post.mockReset()
    get.mockReset()
    get.mockImplementation((path: string) => Promise.resolve(path.includes('factors') ? [] : []))
  })
  afterEach(cleanup)

  it('sends the password with the TOTP confirmation', async () => {
    post.mockResolvedValueOnce({ otpauth_uri: 'otpauth://totp/x', secret: 'ABCD' }).mockResolvedValueOnce({})
    render(<SecurityPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }))
    type(await screen.findByLabelText('Code from the app'), '123456')
    type(screen.getByLabelText('Your password'), 'pw-123456789')
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/mfa/totp/confirm/', { code: '123456', password: 'pw-123456789' }),
    )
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
