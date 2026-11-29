import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetCsrfToken } from '@/lib/api'
import { AccessReviewPage } from '../AccessReviewPage'
import { GrantsPage } from '../GrantsPage'
import { SystemPage } from '../SystemPage'
import { UserDetailPage } from '../UserDetailPage'

const perms = vi.hoisted(() => ({ current: new Set<string>() }))
vi.mock('@/auth/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (c: string) => perms.current.has(c),
    hasAnyPermission: (cs: string[]) => cs.some((c) => perms.current.has(c)),
  }),
}))

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

type Handler = (url: string, init?: RequestInit) => Response
function mockFetch(handler: Handler) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = String(input)
    if (url.endsWith('/csrf/')) return Promise.resolve(json(200, { csrfToken: 't' }))
    return Promise.resolve(handler(url, init))
  })
}

const page = <T,>(results: T[]) => ({ count: results.length, next: null, previous: null, results })

const review = (over: Record<string, unknown> = {}) => ({
  id: 'g1', user_id: 'u1', user_email: 'a@x.invalid', user_full_name: 'Alice Instructor', role: 'INSTRUCTOR',
  scope_type: 'COURSE', scope_id: 'c1', valid_from: '2026-01-01T00:00:00Z', valid_to: null,
  last_reviewed_at: null, expired: false, unreviewed: true, no_expiry: true, is_own: false, ...over,
})

beforeEach(() => {
  perms.current = new Set()
})
afterEach(() => {
  vi.restoreAllMocks()
  resetCsrfToken()
})

describe('AccessReviewPage', () => {
  it('flags unreviewed grants, blocks self-review and posts a confirmation', async () => {
    perms.current = new Set(['role.review', 'instructor.assign'])
    const fetchMock = mockFetch((_url, init) => {
      if (init?.method === 'POST') return json(200, { id: 'g1', confirmed: true })
      return json(200, page([review(), review({ id: 'g2', user_full_name: 'Own Person', is_own: true })]))
    })
    render(<AccessReviewPage />)
    expect((await screen.findAllByText(/Unreviewed this term/i, { selector: 'td' })).length).toBe(2)
    const own = screen.getByRole('button', { name: /Confirm INSTRUCTOR for Own Person/ }) as HTMLButtonElement
    expect(own.disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: /Confirm INSTRUCTOR for Alice Instructor/ }))
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u, i]) => String(u).endsWith('/rbac/access-review/g1/confirm/') && i?.method === 'POST')).toBe(true),
    )
  })

  it('does not offer revoke without a revoke permission', async () => {
    perms.current = new Set(['role.review'])
    mockFetch(() => json(200, page([review()])))
    render(<AccessReviewPage />)
    await screen.findByText('Alice Instructor (a@x.invalid)')
    expect(screen.queryByRole('button', { name: /Revoke/ })).toBeNull()
  })
})

describe('GrantsPage', () => {
  it('never offers SYSADMIN and requires a user before submitting', async () => {
    perms.current = new Set(['role.view', 'role.grant'])
    const fetchMock = mockFetch(() => json(200, page([])))
    render(<GrantsPage />)
    const select = (await screen.findByLabelText('Role', { selector: '#grant-role' })) as HTMLSelectElement
    expect(Array.from(select.options).map((o) => o.value)).not.toContain('SYSADMIN')
    fireEvent.click(screen.getByRole('button', { name: 'Grant role' }))
    expect(await screen.findByText('Choose a user')).toBeTruthy()
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(false)
  })

  it('revokes an active grant', async () => {
    perms.current = new Set(['role.view', 'role.revoke'])
    const grant = {
      id: 'g9', user_id: 'u', user_email: 'b@x.invalid', user_full_name: 'Bob', role: 'AUDITOR',
      scope_type: 'UNIVERSITY', scope_id: null, granted_by_id: 'x', valid_from: '2026-01-01T00:00:00Z',
      valid_to: null, active: true,
    }
    const fetchMock = mockFetch((_u, init) => (init?.method === 'POST' ? json(200, { ...grant, active: false }) : json(200, page([grant]))))
    render(<GrantsPage />)
    fireEvent.click(await screen.findByRole('button', { name: /Revoke AUDITOR for Bob/ }))
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/rbac/grants/g9/revoke/'))).toBe(true),
    )
  })
})

describe('SystemPage', () => {
  it('shows settings without any secret fields', async () => {
    mockFetch(() =>
      json(200, {
        version: '0.1.0', environment: 'prod', debug: false, hibp_enabled: true, mfa_required_for_staff: true,
        session: { idle_timeout_seconds: 1800, absolute_timeout_seconds: 43200 },
        lockout: { threshold: 5, window_seconds: 900, captcha_threshold: 3 },
        throttle_rates: { auth: '10/min' }, encryption_active_key_id: 'k1', database_vendor: 'postgresql',
        unapplied_migrations: 0,
      }),
    )
    render(<SystemPage />)
    expect(await screen.findByText('postgresql')).toBeTruthy()
    expect(screen.getByText('k1')).toBeTruthy()
    expect(screen.getByText('10/min')).toBeTruthy()
  })
})

describe('UserDetailPage', () => {
  const user = {
    id: 'u1', email: 'stu@x.invalid', full_name: 'Stu Dent', status: 'ACTIVE', mfa_enabled: false,
    last_login_at: null, created_at: '2026-01-01T00:00:00Z',
  }
  const renderPage = () =>
    render(
      <MemoryRouter initialEntries={['/admin/users/u1']}>
        <Routes>
          <Route path="/admin/users/:userId" element={<UserDetailPage />} />
        </Routes>
      </MemoryRouter>,
    )

  it('loads sensitive details only on explicit request', async () => {
    perms.current = new Set(['user.view', 'profile.view_sensitive'])
    const fetchMock = mockFetch((url) =>
      url.includes('/profile/')
        ? json(200, { national_id: 'AB123456C', phone: '1', date_of_birth: '2000-01-02', address: 'A' })
        : json(200, user),
    )
    renderPage()
    await screen.findByText('Stu Dent')
    expect(screen.queryByText(/AB123456C/)).toBeNull()
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/profile/'))).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Show sensitive details' }))
    expect(await screen.findByText(/AB123456C/)).toBeTruthy()
  })

  it('asks for confirmation before changing status', async () => {
    perms.current = new Set(['user.view', 'user.update'])
    const fetchMock = mockFetch((_u, init) => (init?.method === 'PATCH' ? json(200, { ...user, status: 'SUSPENDED' }) : json(200, user)))
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: 'Suspend' }))
    expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'PATCH')).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === 'PATCH')).toBe(true))
  })

  it('hides admin controls from users without the permissions', async () => {
    perms.current = new Set(['user.view'])
    mockFetch(() => json(200, user))
    renderPage()
    await screen.findByText('Stu Dent')
    expect(screen.queryByRole('button', { name: 'Suspend' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Show sensitive details' })).toBeNull()
  })
})
