import { zodResolver } from '@hookform/resolvers/zod'
import { useEffect, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { safeNextPath } from '@/app/access'
import { takeSignOutReason, useAuth } from '@/auth/AuthContext'
import { Button, Card, ErrorBanner, PageHeader, TextField } from '@/components/ui'
import { api, resetCsrfToken } from '@/lib/api'
import { errorFlag } from './forms'
import { loginSchema, type LoginValues } from './schemas'
import { fetchSiteKey, loadTurnstile, type TurnstileApi } from './turnstile'
import type { LoginResponse } from './types'

export function LoginPage() {
  const auth = useAuth()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const next = safeNextPath(params.get('next'))
  const [error, setError] = useState<unknown>(null)
  // D33: shown once when the session was ended because the browser or network changed.
  const [drifted] = useState(() => takeSignOutReason() === 'drift')
  const [captcha, setCaptcha] = useState(false)
  const [captchaError, setCaptchaError] = useState<string | null>(null)
  const widgetBox = useRef<HTMLDivElement>(null)
  const widgetId = useRef<string | null>(null)
  const tsApi = useRef<TurnstileApi | null>(null)
  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<LoginValues>({ resolver: zodResolver(loginSchema) })

  useEffect(() => {
    if (!captcha) return
    let cancelled = false
    const clear = () => setValue('turnstile_token', '')
    ;(async () => {
      try {
        const [siteKey, turnstile] = await Promise.all([fetchSiteKey(), loadTurnstile()])
        if (cancelled || !widgetBox.current) return
        tsApi.current = turnstile
        widgetId.current = turnstile.render(widgetBox.current, {
          sitekey: siteKey,
          callback: (token) => {
            setValue('turnstile_token', token)
            setCaptchaError(null)
          },
          'expired-callback': clear,
          'error-callback': () => {
            clear()
            setCaptchaError('The human check failed. Reload the page and try again.')
          },
        })
      } catch {
        if (!cancelled) setCaptchaError('The human check could not be loaded. Reload the page and try again.')
      }
    })()
    return () => {
      cancelled = true
      if (widgetId.current) tsApi.current?.remove(widgetId.current)
      widgetId.current = null
    }
  }, [captcha, setValue])

  const onSubmit = handleSubmit(async (values) => {
    setError(null)
    if (captcha && !values.turnstile_token) {
      setCaptchaError((m) => m ?? 'Complete the human check before signing in.')
      return
    }
    try {
      const res = await api.post<LoginResponse>('/auth/login/', {
        email: values.email,
        password: values.password,
        ...(values.turnstile_token ? { turnstile_token: values.turnstile_token } : {}),
      })
      resetCsrfToken() // Django rotates the CSRF token when the session changes
      if (res.mfa_required) {
        navigate('/login/mfa', { state: { methods: res.methods ?? ['totp'], next } })
        return
      }
      await auth.refresh()
      navigate(res.mfa_enrolment_required ? '/account/security' : next, { replace: true })
    } catch (err) {
      setCaptcha((c) => c || errorFlag(err, 'captcha_required'))
      // Turnstile tokens are single-use: clear and re-issue after every failed attempt.
      setValue('turnstile_token', '')
      if (widgetId.current) tsApi.current?.reset(widgetId.current)
      setError(err)
    }
  })

  return (
    <div className="mx-auto max-w-md space-y-4">
      <PageHeader title="Sign in" />
      <Card>
        <form onSubmit={onSubmit} noValidate className="space-y-4">
          {drifted && (
            <p role="status" className="rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
              Your browser or network changed, so you were signed out for safety.
            </p>
          )}
          <ErrorBanner error={error} />
          <TextField
            label="Email"
            type="email"
            autoComplete="username"
            error={errors.email?.message}
            {...register('email')}
          />
          <TextField
            label="Password"
            type="password"
            autoComplete="current-password"
            error={errors.password?.message}
            {...register('password')}
          />
          {captcha && (
            <div role="group" aria-labelledby="captcha-label" className="space-y-1">
              <p id="captcha-label" className="text-sm font-medium">
                Human check
              </p>
              <div ref={widgetBox} />
              {captchaError && (
                <p role="alert" className="text-sm text-red-700">
                  {captchaError}
                </p>
              )}
            </div>
          )}
          <Button type="submit" disabled={isSubmitting} className="w-full">
            {isSubmitting ? 'Signing in…' : 'Sign in'}
          </Button>
        </form>
        <p className="mt-4 text-sm">
          <Link to="/password/forgot" className="text-indigo-700 hover:underline">
            Forgot your password?
          </Link>
        </p>
      </Card>
    </div>
  )
}
