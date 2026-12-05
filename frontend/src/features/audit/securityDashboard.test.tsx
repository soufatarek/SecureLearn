import '@testing-library/jest-dom/vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { feature } from './routes'
import { SecurityDashboardPage, type SecurityDashboard } from './SecurityDashboardPage'

const get = vi.fn()
vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  api: { get: (...a: unknown[]) => get(...a) },
}))

const DATA: SecurityDashboard = {
  generated_at: '2026-12-05T12:00:00Z',
  window_hours: 24,
  failed_logins: {
    total: 12,
    lockouts: 2,
    by_hour: [
      { hour: '2026-12-05T10:00:00Z', count: 4 },
      { hour: '2026-12-05T11:00:00Z', count: 8 },
    ],
    spike: true,
    spike_threshold: 10,
  },
  active_sessions: { count: 3, users: 2 },
  rbac_denials: { total: 5, top_actions: [{ action: 'grade.edit', count: 3 }] },
  token_events: { refresh_reuse: 1, device_drift: 2, tokens_rejected: 4 },
  uploads: { pending: 1, clean: 9, infected: 0 },
  backups: {
    dump: { last_ok_at: '2026-12-05T01:00:00Z', status: 'OK' },
    restore_test: { last_ok_at: null, status: 'UNKNOWN' },
    warm_copy: { last_ok_at: '2026-12-03T01:05:00Z', status: 'STALE' },
  },
}

beforeEach(() => {
  get.mockReset()
  get.mockResolvedValue(DATA)
})
afterEach(cleanup)

describe('SecurityDashboardPage', () => {
  it('needs audit.view in the route and the nav', () => {
    expect(feature.routes.find((r) => r.path === '/audit/dashboard')?.access).toEqual({ anyPermission: ['audit.view'] })
    const item = feature.nav.find((n) => n.to === '/audit/dashboard')
    expect(item?.label).toBe('Security dashboard')
    expect(item?.access).toEqual({ anyPermission: ['audit.view'] })
  })

  it('renders every block, the spike warning and the backup badges', async () => {
    render(<SecurityDashboardPage />)
    expect(await screen.findByText('Failed sign-ins')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('Spike')
    expect(screen.getByText('grade.edit')).toBeInTheDocument()
    expect(screen.getByText('OK')).toBeInTheDocument()
    expect(screen.getByText('UNKNOWN')).toBeInTheDocument()
    expect(screen.getByText('Immutable copy (MinIO, object lock)')).toBeInTheDocument()
    expect(screen.getByText('STALE')).toBeInTheDocument()
    expect(screen.getByLabelText('Failed sign-ins per hour').querySelectorAll('progress')).toHaveLength(2)
    expect(get).toHaveBeenCalledWith('/audit/dashboard/', expect.objectContaining({ query: { hours: 24 } }))
  })

  it('changes the window and refreshes only on request', async () => {
    render(<SecurityDashboardPage />)
    await screen.findByText('Failed sign-ins')
    fireEvent.change(screen.getByLabelText('Window'), { target: { value: '168' } })
    await waitFor(() => expect(get).toHaveBeenLastCalledWith('/audit/dashboard/', expect.objectContaining({ query: { hours: 168 } })))
    const calls = get.mock.calls.length
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(get.mock.calls.length).toBe(calls + 1))
  })
})
