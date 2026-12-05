import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Button, Card, ErrorBanner, Spinner, TextField } from '@/components/ui'
import { api } from '@/lib/api'
import { useApiGet } from '@/lib/useApi'
import { applyFieldErrors } from './forms'
import { reauthSchema, type ReauthValues } from './schemas'
import type { RecoveryCodesStatus } from './types'

const FILE_NAME = 'securelearn-recovery-codes.txt'

/** Plain-text file content for the download. Built in the browser; never sent anywhere. */
export function recoveryFileText(codes: string[]): string {
  return [
    'SecureLearn recovery codes',
    'Each code works once. Keep this file somewhere safe and private.',
    '',
    ...codes,
    '',
  ].join('\n')
}

/** Recovery codes (SRS M01-06, D37): count left, and generate a new set after a password step-up.
 * The new codes are shown once, held in component state only, and never stored by the SPA. */
export function RecoveryCodesCard() {
  const status = useApiGet<RecoveryCodesStatus>('/auth/mfa/recovery-codes/')
  const [asking, setAsking] = useState(false)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    reset,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<ReauthValues>({ resolver: zodResolver(reauthSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      const res = await api.post<{ codes: string[] }>('/auth/mfa/recovery-codes/', { password: values.password })
      setCodes(res.codes)
      setCopied(false)
      setAsking(false)
      reset()
      status.reload()
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['password'])) setError(err)
    }
  })

  const copy = async () => {
    if (!codes) return
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
      setCopied(true)
    } catch {
      setError(new Error('copy failed')) // shown as the generic message; the user can still select the text
    }
  }

  const download = () => {
    if (!codes) return
    const href = URL.createObjectURL(new Blob([recoveryFileText(codes)], { type: 'text/plain;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = href
    link.download = FILE_NAME
    link.rel = 'noopener'
    document.body.appendChild(link)
    link.click()
    link.remove()
    setTimeout(() => URL.revokeObjectURL(href), 10_000)
  }

  const remaining = typeof status.data?.remaining === 'number' ? status.data.remaining : null

  return (
    <Card title="Recovery codes">
      <div className="space-y-4">
        <ErrorBanner error={error ?? status.error} />
        {status.loading && <Spinner />}
        {remaining !== null && (
          <p className="text-sm text-slate-800">
            {remaining === 0
              ? 'You have no recovery codes. Generate a set so you can sign in if you lose your authenticator.'
              : `${remaining} of 10 recovery codes left.`}
            {status.data?.generated_at && ` Generated ${new Date(status.data.generated_at).toLocaleString()}.`}
          </p>
        )}
        {codes && (
          <div className="space-y-3 rounded-md border border-amber-300 bg-amber-50 p-4">
            <p className="text-sm font-medium text-amber-900">
              Save these codes now. They are shown only once and the old codes no longer work.
            </p>
            <pre aria-label="Recovery codes" className="rounded bg-white p-3 font-mono text-sm">
              {codes.join('\n')}
            </pre>
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" onClick={() => void copy()}>
                Copy
              </Button>
              <Button variant="secondary" onClick={download}>
                Download .txt
              </Button>
              <Button onClick={() => setCodes(null)}>I have saved them</Button>
            </div>
            {copied && (
              <p role="status" className="text-sm text-green-800">
                Copied to the clipboard.
              </p>
            )}
          </div>
        )}
        {asking ? (
          <form onSubmit={onSubmit} noValidate className="space-y-3 rounded-md border border-slate-200 p-4">
            <p className="text-sm text-slate-800">Enter your password to generate a new set. This replaces your current codes.</p>
            <TextField
              label="Password"
              type="password"
              autoComplete="current-password"
              error={errors.password?.message}
              {...register('password')}
            />
            <div className="flex gap-2">
              <Button type="submit" disabled={isSubmitting}>
                Generate
              </Button>
              <Button variant="secondary" onClick={() => setAsking(false)}>
                Cancel
              </Button>
            </div>
          </form>
        ) : (
          <Button variant="secondary" onClick={() => setAsking(true)}>
            Generate new codes
          </Button>
        )}
      </div>
    </Card>
  )
}
