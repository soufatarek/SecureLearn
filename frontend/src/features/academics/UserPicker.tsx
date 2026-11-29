import { useState } from 'react'
import { Button, ErrorBanner, TextField } from '@/components/ui'
import { api } from '@/lib/api'
import type { UserHit } from './types'

/** Search accounts by name/email (3+ characters) through the lookup endpoint; id + name only. */
export function UserPicker({ label, actionLabel, onPick }: {
  label: string
  actionLabel: string
  onPick: (user: UserHit) => Promise<void>
}) {
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<UserHit[]>([])
  const [error, setError] = useState<unknown>(null)

  const search = async () => {
    setError(null)
    if (q.trim().length < 3) {
      setHits([])
      return
    }
    try {
      setHits(await api.get<UserHit[]>('/admin/users/lookup/', { query: { q: q.trim() } }))
    } catch (err) {
      setError(err)
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-end gap-2">
        <TextField label={label} value={q} onChange={(e) => setQ(e.target.value)} hint="At least 3 characters" maxLength={100} />
        <Button variant="secondary" onClick={() => void search()}>
          Search
        </Button>
      </div>
      <ErrorBanner error={error} />
      <ul className="space-y-1">
        {hits.map((u) => (
          <li key={u.id} className="flex items-center justify-between rounded border border-slate-200 bg-white px-3 py-2 text-sm">
            <span>
              {u.full_name} ({u.email})
            </span>
            <Button
              onClick={() => {
                setError(null)
                onPick(u).then(() => setHits([])).catch(setError)
              }}
            >
              {actionLabel}
            </Button>
          </li>
        ))}
      </ul>
    </div>
  )
}
