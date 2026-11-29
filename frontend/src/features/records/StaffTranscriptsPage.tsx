import { useState } from 'react'
import { Button, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { useApiGet } from '@/lib/useApi'
import { TranscriptView } from './TranscriptView'
import type { Transcript, UserLookup } from './types'

/** Registrar/HoD transcript lookup. Every view is recorded in the disclosure (audit) log server-side. */
export function StaffTranscriptsPage() {
  const { hasPermission } = useAuth()
  const [term, setTerm] = useState('')
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<UserLookup | null>(null)
  const canLookup = hasPermission('user.lookup')

  const lookup = useApiGet<UserLookup[]>(query.length >= 3 && canLookup ? '/admin/users/lookup/' : null, {
    query: { q: query },
  })
  const matches = lookup.data
  const transcript = useApiGet<Transcript>(selected ? `/records/transcripts/${selected.id}/` : null)

  return (
    <div className="space-y-6">
      <PageHeader title="Transcripts" subtitle="Access is limited to your scope and is logged." />
      <form
        className="flex items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          setSelected(null)
          setQuery(term.trim())
        }}
      >
        <TextField label="Find a student (3+ characters)" value={term} onChange={(e) => setTerm(e.target.value)} />
        <Button type="submit" disabled={term.trim().length < 3}>Search</Button>
      </form>
      <ErrorBanner error={lookup.error ?? transcript.error} />
      {lookup.loading && <Spinner />}
      {matches && !selected && (
        <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
          {matches.length === 0 && <li className="p-3 text-sm text-slate-600">No matches.</li>}
          {matches.map((u) => (
            <li key={u.id} className="flex items-center justify-between p-3 text-sm">
              <span>{u.full_name} ({u.email})</span>
              <Button variant="secondary" onClick={() => setSelected(u)}>View transcript</Button>
            </li>
          ))}
        </ul>
      )}
      {transcript.loading && <Spinner />}
      {transcript.data && <TranscriptView transcript={transcript.data} />}
    </div>
  )
}
