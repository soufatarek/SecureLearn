import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { feature as audit } from '@/features/audit/routes'
import { feature as privacy } from '@/features/privacy/routes'
import { TranscriptView } from './TranscriptView'
import { feature as records } from './routes'

describe('WP6 pages', () => {
  it('renders transcript rows as text, never as HTML', () => {
    render(
      <TranscriptView
        transcript={{
          student: { id: '1', full_name: '<img src=x onerror=alert(1)>' },
          pass_mark: 40,
          credits_passed: 15,
          read_only: true,
          rows: [{ course_code: 'CS101', course_title: 'Secure Programming', credits: 15, term: 'T1', section: 'A',
            enrolment_status: 'COMPLETED', score: '72.00', passed: true }],
        }}
      />,
    )
    expect(screen.getByText(/CS101 Secure Programming/)).toBeInTheDocument()
    expect(document.querySelector('img')).toBeNull()
    expect(screen.getByText(/read-only/)).toBeInTheDocument()
  })

  it('guards staff routes with the permissions the API requires', () => {
    const access = (f: typeof records, path: string) => f.routes.find((r) => r.path === path)?.access
    expect(access(records, '/reports/exports')).toEqual({ anyPermission: ['report.export'] })
    expect(access(audit, '/audit/logs')).toEqual({ anyPermission: ['audit.view'] })
    expect(access(audit, '/audit/verify')).toEqual({ anyPermission: ['audit.verify'] })
    expect(access(privacy, '/privacy')).toBe('authenticated')
  })
})
