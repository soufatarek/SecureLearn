import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { safeNextPath } from '@/app/access'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, ErrorBanner, PageHeader, TextField } from '@/components/ui'
import { api, resetCsrfToken } from '@/lib/api'
import { errorFlag } from './forms'
import { totpSchema, type TotpValues } from './schemas'
import type { MfaMethod } from './types'
import { getAssertion, webauthnSupported } from './webauthn'

interface MfaState {
  methods?: MfaMethod[]
  next?: string
}

export function LoginMfaPage() {
  const auth = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const state = (location.state ?? null) as MfaState | null
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<TotpValues>({ resolver: zodResolver(totpSchema) })

  // The pre-auth state lives server-side; without our navigation state the user starts over.
  if (!state?.methods) return <Navigate to="/login" replace />
  const methods = state.methods
  const next = safeNextPath(state.next)

  const done = async () => {
    resetCsrfToken()
    await auth.refresh()
    navigate(next, { replace: true })
  }

  const fail = (err: unknown) => {
    if (errorFlag(err, 'restart_login')) {
      navigate('/login', { replace: true })
      return
    }
    setError(err)
  }

  const onTotp = handleSubmit(async (values) => {
    setError(null)
    try {
      await api.post('/auth/login/mfa/totp/', { code: values.code })
      await done()
    } catch (err) {
      fail(err)
    }
  })

  const onPasskey = async () => {
    setError(null)
    setBusy(true)
    try {
      const { options } = await api.post<{ options: Record<string, unknown> }>('/auth/login/mfa/webauthn/options/')
      const credential = await getAssertion(options)
      await api.post('/auth/login/mfa/webauthn/verify/', { credential })
      await done()
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto max-w-md space-y-4">
      <PageHeader title="Verify it is you" subtitle="Complete the second step to finish signing in." />
      <Card>
        <div className="space-y-6">
          <ErrorBanner error={error} />
          {methods.includes('totp') && (
            <form onSubmit={onTotp} noValidate className="space-y-4">
              <TextField
                label="Authenticator code"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                error={errors.code?.message}
                {...register('code')}
              />
              <Button type="submit" disabled={isSubmitting} className="w-full">
                Verify code
              </Button>
            </form>
          )}
          {methods.includes('webauthn') && (
            <div>
              <Button
                variant="secondary"
                onClick={onPasskey}
                disabled={busy || !webauthnSupported()}
                className="w-full"
              >
                Use a passkey or security key
              </Button>
              {!webauthnSupported() && <p className="mt-2 text-xs text-slate-600">This browser does not support passkeys.</p>}
            </div>
          )}
        </div>
      </Card>
    </div>
  )
}
