import '@testing-library/jest-dom/vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/lib/api'
import { ForgotPasswordPage } from './ForgotPasswordPage'
import { LoginMfaPage } from './LoginMfaPage'
import { LoginPage } from './LoginPage'
import type { TurnstileApi } from './turnstile'
import { readTokenFromHash, ResetPasswordPage } from './ResetPasswordPage'
import { changePasswordSchema, loginSchema, resetSchema, totpSchema } from './schemas'
import { b64urlToBuffer, bufferToB64url } from './webauthn'

/** Minimal stand-in for user-event (not installed): set the value, or click. */
const userEvent = {
  type: async (el: HTMLElement, value: string) => {
    fireEvent.change(el, { target: { value } })
  },
  click: async (el: HTMLElement) => {
    fireEvent.click(el)
  },
}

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
const turnstileApi = {
  render: vi.fn<(el: HTMLElement, o: TurnstileOptions) => string>(() => 'w1'),
  reset: vi.fn(),
  remove: vi.fn(),
}
type TurnstileOptions = Parameters<TurnstileApi['render']>[1]
const loadTurnstileMock = vi.fn()
vi.mock('./turnstile', () => ({
  fetchSiteKey: () => Promise.resolve('site-key'),
  loadTurnstile: () => loadTurnstileMock(),
}))
const signOutReason = vi.hoisted(() => ({ current: null as 'drift' | null }))
vi.mock('@/auth/AuthContext', () => ({
  useAuth: () => ({ refresh, me: null, status: 'anonymous' }),
  takeSignOutReason: () => signOutReason.current,
}))

function apiError(status: number, code: string, fields?: Record<string, unknown>) {
  return new ApiError(status, { error: { code, message: 'Invalid email or password.', request_id: 'req-1', fields } } as never)
}

function Where() {
  const loc = useLocation()
  return <p data-testid="where">{loc.pathname}</p>
}

function renderAt(path: string, element: React.ReactNode, state?: unknown) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: path.split('?')[0]!, search: path.includes('?') ? `?${path.split('?')[1]}` : '', state }]}>
      <Routes>
        <Route path={path.split('?')[0]} element={element} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  post.mockReset()
  get.mockReset()
  refresh.mockReset()
  turnstileApi.render.mockClear()
  turnstileApi.reset.mockClear()
  turnstileApi.remove.mockClear()
  loadTurnstileMock.mockReset()
  loadTurnstileMock.mockResolvedValue(turnstileApi)
})
afterEach(cleanup)

describe('schemas', () => {
  it('validates login input', () => {
    expect(loginSchema.safeParse({ email: 'a@b.org', password: 'x' }).success).toBe(true)
    expect(loginSchema.safeParse({ email: 'nope', password: 'x' }).success).toBe(false)
    expect(loginSchema.safeParse({ email: 'a@b.org', password: '' }).success).toBe(false)
    expect(loginSchema.safeParse({ email: 'a@b.org', password: 'x'.repeat(257) }).success).toBe(false)
  })

  it('enforces password length and confirmation like the server', () => {
    expect(resetSchema.safeParse({ new_password: 'short', confirm: 'short' }).success).toBe(false)
    expect(resetSchema.safeParse({ new_password: 'a-long-enough-pass', confirm: 'different-pass-12' }).success).toBe(false)
    expect(resetSchema.safeParse({ new_password: 'a-long-enough-pass', confirm: 'a-long-enough-pass' }).success).toBe(true)
    expect(
      changePasswordSchema.safeParse({ current_password: 'x', new_password: 'a-long-enough-pass', confirm: 'a-long-enough-pass' })
        .success,
    ).toBe(true)
  })

  it('accepts only 6-digit codes', () => {
    expect(totpSchema.safeParse({ code: '123456' }).success).toBe(true)
    for (const bad of ['12345', 'abcdef', '1234567', '']) expect(totpSchema.safeParse({ code: bad }).success).toBe(false)
  })
})

describe('webauthn helpers', () => {
  it('round-trips base64url', () => {
    const bytes = new Uint8Array([0, 250, 251, 252, 253, 254, 255, 1, 2])
    const encoded = bufferToB64url(bytes.buffer)
    expect(encoded).not.toMatch(/[+/=]/)
    expect(new Uint8Array(b64urlToBuffer(encoded))).toEqual(bytes)
  })
})

describe('LoginPage', () => {
  it('shows validation errors without calling the API', async () => {
    renderAt('/login', <LoginPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Enter your email.')).toBeInTheDocument()
    expect(post).not.toHaveBeenCalled()
  })

  it('signs in a user without MFA and refreshes the auth context', async () => {
    post.mockResolvedValueOnce({ mfa_required: false, mfa_enrolment_required: false })
    renderAt('/login?next=/my/grades', <LoginPage />)
    await userEvent.type(screen.getByLabelText('Email'), 'a@example.org')
    await userEvent.type(screen.getByLabelText('Password'), 'secret-password-1')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(refresh).toHaveBeenCalled())
    expect(post).toHaveBeenCalledWith('/auth/login/', { email: 'a@example.org', password: 'secret-password-1' })
    expect(await screen.findByTestId('where')).toHaveTextContent('/my/grades')
  })

  it('ignores an unsafe next parameter', async () => {
    post.mockResolvedValueOnce({ mfa_required: false })
    renderAt('/login?next=//evil.example', <LoginPage />)
    await userEvent.type(screen.getByLabelText('Email'), 'a@example.org')
    await userEvent.type(screen.getByLabelText('Password'), 'secret-password-1')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByTestId('where')).toHaveTextContent('/dashboard')
  })

  it('moves to the MFA step without refreshing the session', async () => {
    post.mockResolvedValueOnce({ mfa_required: true, methods: ['totp'] })
    renderAt('/login', <LoginPage />)
    await userEvent.type(screen.getByLabelText('Email'), 'a@example.org')
    await userEvent.type(screen.getByLabelText('Password'), 'secret-password-1')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByTestId('where')).toHaveTextContent('/login/mfa')
    expect(refresh).not.toHaveBeenCalled()
  })

  it('shows the generic error with its request id and reveals the CAPTCHA field when flagged', async () => {
    post.mockRejectedValueOnce(apiError(400, 'invalid_credentials', { captcha_required: true }))
    renderAt('/login', <LoginPage />)
    expect(screen.queryByRole('group', { name: 'Human check' })).toBeNull()
    await userEvent.type(screen.getByLabelText('Email'), 'a@example.org')
    await userEvent.type(screen.getByLabelText('Password'), 'wrong-password-1')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Invalid email or password.')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('req-1')
    expect(screen.getByRole('group', { name: 'Human check' })).toBeInTheDocument()
    expect(screen.queryByLabelText('CAPTCHA token')).toBeNull()
  })

  describe('Turnstile', () => {
    async function triggerCaptcha(expectRender = true) {
      post.mockRejectedValueOnce(apiError(400, 'invalid_credentials', { captcha_required: true }))
      renderAt('/login', <LoginPage />)
      await userEvent.type(screen.getByLabelText('Email'), 'a@example.org')
      await userEvent.type(screen.getByLabelText('Password'), 'wrong-password-1')
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
      if (expectRender) await waitFor(() => expect(turnstileApi.render).toHaveBeenCalled())
    }

    it('renders the widget, sends its token, and resets it after a failed login', async () => {
      await triggerCaptcha()
      const opts = turnstileApi.render.mock.calls[0]![1]
      expect(opts.sitekey).toBe('site-key')
      act(() => opts.callback('tok-1'))
      post.mockRejectedValueOnce(apiError(400, 'invalid_credentials', { captcha_required: true }))
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
      await waitFor(() =>
        expect(post).toHaveBeenLastCalledWith('/auth/login/', {
          email: 'a@example.org',
          password: 'wrong-password-1',
          turnstile_token: 'tok-1',
        }),
      )
      await waitFor(() => expect(turnstileApi.reset).toHaveBeenCalledWith('w1'))
      // The single-use token was cleared, so the next submit is blocked locally.
      post.mockClear()
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
      expect(await screen.findByText('Complete the human check before signing in.')).toBeInTheDocument()
      expect(post).not.toHaveBeenCalled()
    })

    it('clears the token on expiry', async () => {
      await triggerCaptcha()
      const opts = turnstileApi.render.mock.calls[0]![1]
      act(() => opts.callback('tok-1'))
      act(() => opts['expired-callback']())
      post.mockClear()
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
      expect(await screen.findByText('Complete the human check before signing in.')).toBeInTheDocument()
      expect(post).not.toHaveBeenCalled()
    })

    it('shows an error and never submits without a token when the script cannot load', async () => {
      loadTurnstileMock.mockRejectedValueOnce(new Error('blocked'))
      await triggerCaptcha(false)
      expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument()
      post.mockClear()
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
      await waitFor(() => expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled())
      expect(post).not.toHaveBeenCalled()
    })
  })
})

describe('LoginMfaPage', () => {
  it('sends users without pre-auth state back to login', async () => {
    renderAt('/login/mfa', <LoginMfaPage />)
    expect(await screen.findByTestId('where')).toHaveTextContent('/login')
  })

  it('verifies a TOTP code, then refreshes and continues', async () => {
    post.mockResolvedValueOnce({ mfa_required: false })
    renderAt('/login/mfa', <LoginMfaPage />, { methods: ['totp'], next: '/dashboard' })
    await userEvent.type(screen.getByLabelText('Authenticator code'), '123456')
    await userEvent.click(screen.getByRole('button', { name: 'Verify code' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith('/auth/login/mfa/totp/', { code: '123456' }))
    await waitFor(() => expect(refresh).toHaveBeenCalled())
  })

  it('rejects a malformed code locally', async () => {
    renderAt('/login/mfa', <LoginMfaPage />, { methods: ['totp'] })
    await userEvent.type(screen.getByLabelText('Authenticator code'), '12ab')
    await userEvent.click(screen.getByRole('button', { name: 'Verify code' }))
    expect(await screen.findByText('Enter the 6-digit code.')).toBeInTheDocument()
    expect(post).not.toHaveBeenCalled()
  })

  it('returns to login when the server drops the pre-auth state', async () => {
    post.mockRejectedValueOnce(apiError(400, 'invalid_credentials', { restart_login: true }))
    renderAt('/login/mfa', <LoginMfaPage />, { methods: ['totp'] })
    await userEvent.type(screen.getByLabelText('Authenticator code'), '123456')
    await userEvent.click(screen.getByRole('button', { name: 'Verify code' }))
    expect(await screen.findByTestId('where')).toHaveTextContent('/login')
  })
})

describe('password reset pages', () => {
  it('forgot page shows the same neutral message on success', async () => {
    post.mockResolvedValueOnce({})
    renderAt('/password/forgot', <ForgotPasswordPage />)
    await userEvent.type(screen.getByLabelText('Email'), 'ghost@example.org')
    await userEvent.click(screen.getByRole('button', { name: 'Send reset link' }))
    expect(await screen.findByRole('status')).toHaveTextContent('If an account exists')
  })

  it('reads the token from the fragment', () => {
    expect(readTokenFromHash('#token=abc_DEF-123')).toBe('abc_DEF-123')
    expect(readTokenFromHash('')).toBe('')
    expect(readTokenFromHash(`#token=${'a'.repeat(200)}`)).toBe('')
  })

  it('submits the fragment token, scrubs it from the URL and never puts it in a query', async () => {
    window.history.replaceState(null, '', '/password/reset#token=tok-123')
    post.mockResolvedValueOnce({})
    renderAt('/password/reset', <ResetPasswordPage />)
    await waitFor(() => expect(window.location.hash).toBe(''))
    await userEvent.type(screen.getByLabelText('New password'), 'a-long-enough-pass')
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'a-long-enough-pass')
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/auth/password/reset/confirm/', { token: 'tok-123', new_password: 'a-long-enough-pass' }),
    )
    expect(await screen.findByRole('status')).toHaveTextContent('Your password has been changed')
  })

  it('explains a missing token', () => {
    window.history.replaceState(null, '', '/password/reset')
    renderAt('/password/reset', <ResetPasswordPage />)
    expect(screen.getByRole('alert')).toHaveTextContent('incomplete or has expired')
  })
})
