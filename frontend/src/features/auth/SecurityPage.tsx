import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { api, apiRequest, resetCsrfToken } from '@/lib/api'
import { useApiGet } from '@/lib/useApi'
import { applyFieldErrors } from './forms'
import {
  changePasswordSchema,
  reauthSchema,
  totpConfirmSchema,
  type ChangePasswordValues,
  type ReauthValues,
  type TotpConfirmValues,
} from './schemas'
import type { MfaFactor, SessionInfo, TotpSetup } from './types'
import { createCredential, webauthnSupported } from './webauthn'

export function SecurityPage() {
  const auth = useAuth()
  return (
    <div className="max-w-3xl space-y-6">
      <PageHeader title="Security" subtitle="Password, multi-factor sign-in and active sessions." />
      {auth.me?.mfa_enrolment_required && (
        <div role="alert" className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          Staff accounts must use multi-factor authentication. Add an authenticator app or a passkey below to
          unlock the rest of SecureLearn.
        </div>
      )}
      <ChangePasswordCard />
      <MfaCard />
      <SessionsCard />
    </div>
  )
}

// --------------------------------------------------------------------------- password
function ChangePasswordCard() {
  const [error, setError] = useState<unknown>(null)
  const [done, setDone] = useState(false)
  const {
    register,
    handleSubmit,
    reset,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<ChangePasswordValues>({ resolver: zodResolver(changePasswordSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    setDone(false)
    try {
      await api.post('/auth/password/change/', {
        current_password: values.current_password,
        new_password: values.new_password,
      })
      resetCsrfToken()
      reset()
      setDone(true)
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['current_password', 'new_password'])) setError(err)
    }
  })

  return (
    <Card title="Change password">
      <form onSubmit={onSubmit} noValidate className="space-y-4">
        <ErrorBanner error={error} />
        <TextField
          label="Current password"
          type="password"
          autoComplete="current-password"
          error={errors.current_password?.message}
          {...register('current_password')}
        />
        <TextField
          label="New password"
          type="password"
          autoComplete="new-password"
          hint="At least 12 characters. Other devices are signed out when you change it."
          error={errors.new_password?.message}
          {...register('new_password')}
        />
        <TextField
          label="Confirm new password"
          type="password"
          autoComplete="new-password"
          error={errors.confirm?.message}
          {...register('confirm')}
        />
        <Button type="submit" disabled={isSubmitting}>
          Change password
        </Button>
        {done && (
          <p role="status" className="text-sm text-green-800">
            Password changed.
          </p>
        )}
      </form>
    </Card>
  )
}

// --------------------------------------------------------------------------- MFA
function MfaCard() {
  const auth = useAuth()
  const factors = useApiGet<MfaFactor[]>('/auth/mfa/factors/')
  const [error, setError] = useState<unknown>(null)
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  const [addingPasskey, setAddingPasskey] = useState(false)
  const hasTotp = factors.data?.some((f) => f.type === 'TOTP') ?? false

  const changed = async () => {
    resetCsrfToken()
    factors.reload()
    await auth.refresh()
  }

  const startTotp = async () => {
    setError(null)
    try {
      setSetup(await api.post<TotpSetup>('/auth/mfa/totp/setup/'))
    } catch (err) {
      setError(err)
    }
  }

  return (
    <Card title="Multi-factor authentication">
      <div className="space-y-4">
        <ErrorBanner error={error ?? factors.error} />
        {factors.loading && <Spinner />}
        {factors.data && factors.data.length === 0 && (
          <EmptyState title="No second factor yet">Add an authenticator app or a passkey.</EmptyState>
        )}
        {factors.data && factors.data.length > 0 && (
          <DataTable<MfaFactor>
            caption="Registered sign-in methods"
            rows={factors.data}
            rowKey={(f) => f.id}
            columns={[
              { header: 'Method', cell: (f) => (f.type === 'TOTP' ? 'Authenticator app' : 'Passkey / security key') },
              { header: 'Added', cell: (f) => new Date(f.created_at).toLocaleString() },
              {
                header: 'Actions',
                cell: (f) => (
                  <Button variant="danger" onClick={() => setRemoving(f.id)}>
                    Remove
                  </Button>
                ),
              },
            ]}
          />
        )}
        {removing && (
          <RemoveFactorForm
            factorId={removing}
            onCancel={() => setRemoving(null)}
            onDone={async () => {
              setRemoving(null)
              await changed()
            }}
          />
        )}
        <div className="flex flex-wrap gap-2">
          {!hasTotp && !setup && <Button onClick={startTotp}>Set up authenticator app</Button>}
          <Button variant="secondary" onClick={() => setAddingPasskey(true)} disabled={!webauthnSupported()}>
            Add a passkey
          </Button>
        </div>
        {addingPasskey && (
          <AddPasskeyForm
            onCancel={() => setAddingPasskey(false)}
            onDone={async () => {
              setAddingPasskey(false)
              await changed()
            }}
          />
        )}
        {setup && (
          <TotpConfirm
            setup={setup}
            onDone={async () => {
              setSetup(null)
              await changed()
            }}
          />
        )}
      </div>
    </Card>
  )
}

function TotpConfirm({ setup, onDone }: { setup: TotpSetup; onDone: () => Promise<void> }) {
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<TotpConfirmValues>({ resolver: zodResolver(totpConfirmSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      await api.post('/auth/mfa/totp/confirm/', { code: values.code, password: values.password })
      await onDone()
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['code', 'password'])) setError(err)
    }
  })

  return (
    <form onSubmit={onSubmit} noValidate className="space-y-3 rounded-md border border-slate-200 p-4">
      <p className="text-sm text-slate-800">
        Add this key to your authenticator app (choose &quot;enter a setup key&quot;), then enter the 6-digit code it shows.
        The key is displayed only now.
      </p>
      <p className="break-all rounded bg-slate-100 p-2 font-mono text-sm" aria-label="Setup key">
        {setup.secret}
      </p>
      <ErrorBanner error={error} />
      <TextField
        label="Code from the app"
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={6}
        error={errors.code?.message}
        {...register('code')}
      />
      <TextField
        label="Your password"
        type="password"
        autoComplete="current-password"
        hint="Required to add a sign-in method."
        error={errors.password?.message}
        {...register('password')}
      />
      <Button type="submit" disabled={isSubmitting}>
        Confirm
      </Button>
    </form>
  )
}

function AddPasskeyForm({ onCancel, onDone }: { onCancel: () => void; onDone: () => Promise<void> }) {
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<ReauthValues>({ resolver: zodResolver(reauthSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      const { options } = await api.post<{ options: Record<string, unknown> }>('/auth/mfa/webauthn/register/options/')
      const credential = await createCredential(options)
      await api.post('/auth/mfa/webauthn/register/verify/', { credential, password: values.password })
      await onDone()
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['password'])) setError(err)
    }
  })

  return (
    <form onSubmit={onSubmit} noValidate className="space-y-3 rounded-md border border-slate-200 p-4">
      <p className="text-sm text-slate-800">Enter your password to add a passkey.</p>
      <ErrorBanner error={error} />
      <TextField
        label="Password"
        type="password"
        autoComplete="current-password"
        error={errors.password?.message}
        {...register('password')}
      />
      <div className="flex gap-2">
        <Button type="submit" disabled={isSubmitting}>
          Add passkey
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

function RemoveFactorForm({
  factorId,
  onCancel,
  onDone,
}: {
  factorId: string
  onCancel: () => void
  onDone: () => Promise<void>
}) {
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<ReauthValues>({ resolver: zodResolver(reauthSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      // DELETE with a body: re-authentication with the account password is required.
      await apiRequest('DELETE', `/auth/mfa/factors/${factorId}/`, { password: values.password })
      await onDone()
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['password'])) setError(err)
    }
  })

  return (
    <form onSubmit={onSubmit} noValidate className="space-y-3 rounded-md border border-red-200 p-4">
      <p className="text-sm text-slate-800">Enter your password to remove this method.</p>
      <ErrorBanner error={error} />
      <TextField
        label="Password"
        type="password"
        autoComplete="current-password"
        error={errors.password?.message}
        {...register('password')}
      />
      <div className="flex gap-2">
        <Button type="submit" variant="danger" disabled={isSubmitting}>
          Remove method
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  )
}

// --------------------------------------------------------------------------- sessions
function SessionsCard() {
  const sessions = useApiGet<SessionInfo[]>('/auth/sessions/')
  const auth = useAuth()
  const [error, setError] = useState<unknown>(null)

  const end = async (s: SessionInfo) => {
    setError(null)
    try {
      await api.delete(`/auth/sessions/${s.id}/`)
      if (s.current) {
        resetCsrfToken()
        await auth.refresh()
      } else sessions.reload()
    } catch (err) {
      setError(err)
    }
  }

  const revokeOthers = async () => {
    setError(null)
    try {
      await api.post('/auth/sessions/revoke-others/')
      sessions.reload()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <Card title="Active sessions">
      <div className="space-y-4">
        <ErrorBanner error={error ?? sessions.error} />
        {sessions.loading && <Spinner />}
        {sessions.data && (
          <DataTable<SessionInfo>
            caption="Your signed-in sessions"
            rows={sessions.data}
            rowKey={(s) => s.id}
            columns={[
              { header: 'Started', cell: (s) => new Date(s.created_at).toLocaleString() },
              { header: 'Network address', cell: (s) => s.ip ?? 'Unknown' },
              { header: 'Expires', cell: (s) => new Date(s.expires_at).toLocaleString() },
              { header: 'This device', cell: (s) => (s.current ? 'Yes' : '') },
              {
                header: 'Actions',
                cell: (s) => (
                  <Button variant="secondary" onClick={() => end(s)}>
                    {s.current ? 'Sign out here' : 'End session'}
                  </Button>
                ),
              },
            ]}
          />
        )}
        <Button variant="danger" onClick={revokeOthers}>
          Sign out all other sessions
        </Button>
      </div>
    </Card>
  )
}
