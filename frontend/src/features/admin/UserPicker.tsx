import { useEffect, useState } from 'react'
import { Button, ErrorBanner, TextField } from '@/components/ui'
import { api } from '@/lib/api'

export interface PickedUser {
  id: string
  full_name: string
  email: string
}

/** Search-and-select for ACTIVE users via GET /admin/users/lookup/ (>= 3 characters, <= 20 results). */
export function UserPicker({
  value,
  onChange,
  error,
}: {
  value: PickedUser | null
  onChange: (user: PickedUser | null) => void
  error?: string
}) {
  const [q, setQ] = useState('')
  const [results, setResults] = useState<PickedUser[]>([])
  const [failure, setFailure] = useState<unknown>(null)

  useEffect(() => {
    if (q.trim().length < 3) {
      setResults([])
      return
    }
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      api
        .get<PickedUser[]>('/admin/users/lookup/', { query: { q: q.trim() }, signal: controller.signal })
        .then((rows) => {
          setFailure(null)
          setResults(rows)
        })
        .catch((err: unknown) => {
          if (!(err instanceof DOMException && err.name === 'AbortError')) setFailure(err)
        })
    }, 250)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [q])

  if (value) {
    return (
      <div className="space-y-1">
        <p className="text-sm font-medium text-slate-800">User</p>
        <p className="flex items-center gap-3 text-sm">
          <span>
            {value.full_name} ({value.email})
          </span>
          <Button variant="secondary" onClick={() => onChange(null)}>
            Change
          </Button>
        </p>
      </div>
    )
  }
  return (
    <div className="space-y-2">
      <TextField
        label="Find user (at least 3 characters)"
        value={q}
        maxLength={100}
        autoComplete="off"
        error={error}
        onChange={(e) => setQ(e.target.value)}
      />
      <ErrorBanner error={failure} />
      {results.length > 0 && (
        <ul aria-label="Matching users" className="divide-y divide-slate-100 rounded-md border border-slate-200 bg-white">
          {results.map((u) => (
            <li key={u.id}>
              <button
                type="button"
                className="w-full px-3 py-2 text-left text-sm hover:bg-slate-50 focus-visible:ring-2 focus-visible:ring-indigo-500"
                onClick={() => {
                  onChange(u)
                  setQ('')
                  setResults([])
                }}
              >
                {u.full_name} ({u.email})
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
