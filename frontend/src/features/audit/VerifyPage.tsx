import { useState } from 'react'
import { api } from '@/lib/api'
import { Button, Card, ErrorBanner, PageHeader } from '@/components/ui'

export interface VerifyResult {
  ok: boolean
  first_bad_id: number | null
  rows_checked: number
}

/** Runs the hash-chain verification (audited). */
export function VerifyPage() {
  const [result, setResult] = useState<VerifyResult | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  async function run() {
    setBusy(true)
    setError(null)
    try {
      setResult(await api.post<VerifyResult>('/audit/verify/'))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Verify audit chain" subtitle="Recomputes every SHA-256 link to detect tampering." />
      <ErrorBanner error={error} />
      <Card>
        <Button disabled={busy} onClick={() => void run()}>{busy ? 'Verifying…' : 'Run verification'}</Button>
        {result && (
          <p role="status" className={`mt-4 text-sm ${result.ok ? 'text-green-800' : 'text-red-800'}`}>
            {result.ok
              ? `Chain intact: ${result.rows_checked} entries checked.`
              : `Chain BROKEN at entry ${result.first_bad_id} after ${result.rows_checked} valid entries. Escalate as a security incident.`}
          </p>
        )}
      </Card>
    </div>
  )
}
