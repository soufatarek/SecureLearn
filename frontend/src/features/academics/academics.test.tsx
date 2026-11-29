import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CataloguePage } from './CataloguePage'
import { feature } from './routes'

function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('academics feature', () => {
  afterEach(() => vi.restoreAllMocks())

  it('renders the public catalogue as plain text from the public endpoint', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(200, {
        count: 1,
        next: null,
        previous: null,
        results: [
          {
            id: '1',
            course_code: 'CS101',
            course_title: '<img src=x onerror=alert(1)>',
            credits: 15,
            department: 'Computer Science',
            term: 'Autumn',
            section: 'A',
          },
        ],
      }),
    )
    const { container } = render(
      <MemoryRouter>
        <CataloguePage />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByText('CS101')).toBeInTheDocument())
    expect(String(fetchMock.mock.calls[0]![0])).toContain('/api/v1/academics/public/catalogue/')
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
  })

  it('only the catalogue is public; management routes require permissions', () => {
    for (const route of feature.routes) {
      if (route.path === '/catalogue') expect(route.access).toBe('public')
      else expect(route.access).not.toBe('public')
    }
  })
})
