import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider, useAuth } from '@/auth/AuthContext'
import { clearAccessToken, resetCsrfToken } from '@/lib/api'
import { LoginPage } from './LoginPage'

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

/** What the router does after a sign-out: show the login page once the auth state is anonymous. */
function Gate() {
  const { status } = useAuth()
  return status === 'anonymous' ? <LoginPage /> : <p>loading</p>
}

const MESSAGE = 'Your browser or network changed, so you were signed out for safety.'

function mount() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <Gate />
      </AuthProvider>
    </MemoryRouter>,
  )
}

afterEach(() => {
  vi.restoreAllMocks()
  clearAccessToken()
  resetCsrfToken()
})

describe('session_drift sign-out', () => {
  it('shows the safety message on the login page after a drift 401', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/csrf/')) return Promise.resolve(json(200, { csrfToken: 't' }))
      return Promise.resolve(json(401, { error: { code: 'session_drift', message: 'x', request_id: null } }))
    })
    mount()
    expect(await screen.findByText(MESSAGE)).toBeTruthy()
  })

  it('shows no message for an ordinary anonymous visit', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input)
      if (url.endsWith('/csrf/')) return Promise.resolve(json(200, { csrfToken: 't' }))
      return Promise.resolve(json(401, { error: { code: 'no_session', message: 'x', request_id: null } }))
    })
    mount()
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
    expect(screen.queryByText(MESSAGE)).toBeNull()
  })
})
