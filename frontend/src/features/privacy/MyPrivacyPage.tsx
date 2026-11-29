import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import { useApiGet } from '@/lib/useApi'
import { DSR_TYPES, type Consent, type ConsentList, type Dsr } from './types'

const dsrSchema = z.object({
  type: z.enum(DSR_TYPES),
  details: z.string().max(5000, 'At most 5000 characters'),
})
type DsrForm = z.infer<typeof dsrSchema>

function ConsentsCard() {
  const { data, error, loading, reload } = useApiGet<ConsentList>('/privacy/consents/')
  const [actionError, setActionError] = useState<unknown>(null)

  async function change(purpose: string, grant: boolean) {
    setActionError(null)
    try {
      if (grant) await api.post('/privacy/consents/', { purpose })
      else await api.post(`/privacy/consents/${encodeURIComponent(purpose)}/withdraw/`)
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  const active = new Map<string, Consent>()
  data?.results.filter((c) => c.withdrawn_at === null).forEach((c) => active.set(c.purpose, c))

  return (
    <Card title="Consents">
      <ErrorBanner error={error ?? actionError} />
      {loading && <Spinner />}
      {data && (
        <ul className="divide-y divide-slate-200">
          {data.purposes.map((purpose) => {
            const granted = active.has(purpose)
            return (
              <li key={purpose} className="flex items-center justify-between py-2 text-sm">
                <span>
                  {purpose.replace(/_/g, ' ').toLowerCase()}: <strong>{granted ? 'granted' : 'not granted'}</strong>
                </span>
                <Button variant={granted ? 'secondary' : 'primary'} onClick={() => void change(purpose, !granted)}>
                  {granted ? 'Withdraw' : 'Grant'}
                </Button>
              </li>
            )
          })}
        </ul>
      )}
    </Card>
  )
}

function RequestsCard() {
  const { data, error, loading, reload } = useApiGet<{ results: Dsr[] }>('/privacy/dsr/')
  const [submitError, setSubmitError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<DsrForm>({ resolver: zodResolver(dsrSchema), defaultValues: { type: 'ACCESS', details: '' } })

  const onSubmit = handleSubmit(async (values) => {
    setSubmitError(null)
    try {
      await api.post('/privacy/dsr/', values)
      reset()
      reload()
    } catch (err) {
      setSubmitError(err instanceof ApiError ? err : new Error('failed'))
    }
  })

  return (
    <Card title="My data requests">
      <p className="mb-3 text-sm text-slate-600">
        Erasure requests are reviewed by the registrar. Academic records are retained as required by law and
        anonymised after the retention period.
      </p>
      <form onSubmit={(e) => void onSubmit(e)} className="mb-4 space-y-3">
        <div className="space-y-1">
          <label htmlFor="dsr-type" className="block text-sm font-medium text-slate-800">Request type</label>
          <select id="dsr-type" {...register('type')} className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm">
            {DSR_TYPES.map((t) => (
              <option key={t} value={t}>{t.toLowerCase()}</option>
            ))}
          </select>
        </div>
        <TextArea label="Details (optional)" rows={3} {...register('details')} error={errors.details?.message} />
        <ErrorBanner error={submitError} />
        <Button type="submit" disabled={isSubmitting}>Submit request</Button>
      </form>
      <ErrorBanner error={error} />
      {loading && <Spinner />}
      {data &&
        (data.results.length === 0 ? (
          <EmptyState title="No requests yet" />
        ) : (
          <DataTable
            caption="My data-subject requests"
            rows={data.results}
            rowKey={(r) => r.id}
            columns={[
              { header: 'Type', cell: (r) => r.type },
              { header: 'Status', cell: (r) => r.status },
              { header: 'Submitted', cell: (r) => new Date(r.created_at).toLocaleDateString() },
              { header: 'Note from the privacy team', cell: (r) => r.handler_note || '-' },
            ]}
          />
        ))}
    </Card>
  )
}

function DownloadCard() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [password, setPassword] = useState('')

  async function download() {
    setBusy(true)
    setError(null)
    try {
      // POST with the current password (step-up): never a query string, never kept after the request
      const data = await api.post<unknown>('/privacy/export/', { password })
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
      const link = document.createElement('a')
      link.href = url
      link.download = 'my-data.json'
      link.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(err)
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  return (
    <Card title="Download my data">
      <p className="mb-3 text-sm text-slate-600">
        A JSON copy of your account, profile, consents, enrolments, published grades, submissions, messages and sessions.
        The file contains personal data: store it safely.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void download()
        }}
        className="space-y-3"
      >
        <TextField
          label="Confirm your password to download"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <ErrorBanner error={error} />
        <Button type="submit" disabled={busy || password.length === 0}>
          {busy ? 'Preparing…' : 'Download my data'}
        </Button>
      </form>
    </Card>
  )
}

export function MyPrivacyPage() {
  return (
    <div className="space-y-6">
      <PageHeader title="My privacy" subtitle="Manage consents, requests and your data (GDPR / Law 151 of 2020)." />
      <ConsentsCard />
      <DownloadCard />
      <RequestsCard />
    </div>
  )
}
