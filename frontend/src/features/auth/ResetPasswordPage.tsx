import { zodResolver } from '@hookform/resolvers/zod'
import { useEffect, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link } from 'react-router-dom'
import { Button, Card, ErrorBanner, PageHeader, TextField } from '@/components/ui'
import { api } from '@/lib/api'
import { applyFieldErrors } from './forms'
import { resetSchema, type ResetValues } from './schemas'

/** The token arrives in the URL fragment (never sent to servers); read it once, then scrub the URL. */
export function readTokenFromHash(hash: string): string {
  const value = new URLSearchParams(hash.replace(/^#/, '')).get('token')
  return value && value.length <= 128 ? value : ''
}

export function ResetPasswordPage() {
  const [token] = useState(() => readTokenFromHash(window.location.hash))
  const [done, setDone] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    setError: setFieldError,
    formState: { errors, isSubmitting },
  } = useForm<ResetValues>({ resolver: zodResolver(resetSchema) })

  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname)
  }, [])

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      await api.post('/auth/password/reset/confirm/', { token, new_password: values.new_password })
      setDone(true)
    } catch (err) {
      if (!applyFieldErrors(err, setFieldError, ['new_password'])) setError(err)
      else setError(null)
    }
  })

  if (!token && !done) {
    return (
      <div className="mx-auto max-w-md space-y-4">
        <PageHeader title="Choose a new password" />
        <Card>
          <p role="alert" className="text-sm text-red-800">
            This reset link is incomplete or has expired.{' '}
            <Link to="/password/forgot" className="text-indigo-700 hover:underline">
              Request a new one
            </Link>
            .
          </p>
        </Card>
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-md space-y-4">
      <PageHeader title="Choose a new password" />
      <Card>
        {done ? (
          <p role="status" className="text-sm text-slate-800">
            Your password has been changed. All devices were signed out.{' '}
            <Link to="/login" className="text-indigo-700 hover:underline">
              Sign in
            </Link>
          </p>
        ) : (
          <form onSubmit={onSubmit} noValidate className="space-y-4">
            <ErrorBanner error={error} />
            <TextField
              label="New password"
              type="password"
              autoComplete="new-password"
              hint="At least 12 characters. Long passphrases are best."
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
            <Button type="submit" disabled={isSubmitting} className="w-full">
              Change password
            </Button>
          </form>
        )}
      </Card>
    </div>
  )
}
