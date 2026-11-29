import '@testing-library/jest-dom/vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { RequireAccess } from '@/app/guards'
import type { Me } from '@/lib/types'

let me: Me | null = null

vi.mock('@/auth/AuthContext', () => ({
  useAuth: () => ({
    status: me ? 'authenticated' : 'anonymous',
    me,
    refresh: vi.fn(),
    logout: vi.fn(),
    hasRole: () => false,
    hasAnyRole: () => false,
    hasPermission: () => false,
    hasAnyPermission: () => false,
  }),
}))

const staff = (enrol: boolean): Me => ({
  id: 'u1',
  email: 'reg@x.invalid',
  full_name: 'Reg Istrar',
  mfa_enabled: false,
  mfa_enrolment_required: enrol,
  roles: [{ role: 'REGISTRAR', scope_type: 'UNIVERSITY', scope_id: null, valid_to: null }],
  permissions: [],
})

function renderAt(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/dashboard" element={<RequireAccess access="authenticated"><p>dashboard page</p></RequireAccess>} />
        <Route path="/account/profile" element={<RequireAccess access="authenticated"><p>profile page</p></RequireAccess>} />
        <Route
          path="/account/security"
          element={<RequireAccess access="authenticated"><p>security page</p></RequireAccess>}
        />
      </Routes>
    </MemoryRouter>,
  )
}

describe('enrolment-only session routing (SPEC 8.1)', () => {
  afterEach(() => {
    cleanup()
    me = null
  })

  it('sends a staff account without MFA to /account/security from any private page', () => {
    me = staff(true)
    renderAt('/account/profile')
    expect(screen.getByText('security page')).toBeInTheDocument()
    expect(screen.queryByText('profile page')).not.toBeInTheDocument()
  })

  it('keeps the enrolment page itself reachable', () => {
    me = staff(true)
    renderAt('/account/security')
    expect(screen.getByText('security page')).toBeInTheDocument()
  })

  it('does not redirect once enrolment is done (or when not required)', () => {
    me = staff(false)
    renderAt('/dashboard')
    expect(screen.getByText('dashboard page')).toBeInTheDocument()
  })
})
