import { useState } from 'react'
import { api } from '@/lib/api'
import { Button, Card, ErrorBanner, PageHeader } from '@/components/ui'
import type { ExportResult } from './types'

/** Triggers a QA export. Each export is audited and rate-limited server-side. */
export function ExportsPage() {
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [done, setDone] = useState<string | null>(null)

  async function run(report: 'progress' | 'grades') {
    setBusy(report)
    setError(null)
    setDone(null)
    try {
      const result = await api.post<ExportResult>('/records/reports/export/', { report, inline: true })
      const url = URL.createObjectURL(new Blob([result.csv], { type: 'text/csv;charset=utf-8' }))
      const link = document.createElement('a')
      link.href = url
      link.download = result.filename
      link.click()
      URL.revokeObjectURL(url)
      setDone(`${result.filename}: ${result.row_count} rows`)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Exports" subtitle="CSV exports for quality assurance. Every export is logged." />
      <ErrorBanner error={error} />
      <Card title="Available reports">
        <div className="flex flex-wrap gap-3">
          <Button disabled={busy !== null} onClick={() => void run('progress')}>
            {busy === 'progress' ? 'Preparing…' : 'Export progress report'}
          </Button>
          <Button disabled={busy !== null} onClick={() => void run('grades')}>
            {busy === 'grades' ? 'Preparing…' : 'Export published grades'}
          </Button>
        </div>
        {done && <p role="status" className="mt-3 text-sm text-slate-700">Downloaded {done}</p>}
      </Card>
    </div>
  )
}
