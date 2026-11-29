import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link } from 'react-router-dom'
import { Button, Card, ErrorBanner, PageHeader, TextField } from '@/components/ui'
import { api } from '@/lib/api'
import { forgotSchema, type ForgotValues } from './schemas'

export function ForgotPasswordPage() {
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<ForgotValues>({ resolver: zodResolver(forgotSchema) })

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    try {
      await api.post('/auth/password/reset/', { email: values.email })
      setSent(true) // same message whether or not the address has an account
    } catch (err) {
      setError(err)
    }
  })

  return (
    <div className="mx-auto max-w-md space-y-4">
      <PageHeader title="Forgot password" />
      <Card>
        {sent ? (
          <p role="status" className="text-sm text-slate-800">
            If an account exists for that address, we have sent a link to reset the password. It works once and expires
            in 15 minutes.
          </p>
        ) : (
          <form onSubmit={onSubmit} noValidate className="space-y-4">
            <ErrorBanner error={error} />
            <TextField label="Email" type="email" autoComplete="username" error={errors.email?.message} {...register('email')} />
            <Button type="submit" disabled={isSubmitting} className="w-full">
              Send reset link
            </Button>
          </form>
        )}
        <p className="mt-4 text-sm">
          <Link to="/login" className="text-indigo-700 hover:underline">
            Back to sign in
          </Link>
        </p>
      </Card>
    </div>
  )
}
