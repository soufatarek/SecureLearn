import { zodResolver } from '@hookform/resolvers/zod'
import { useEffect, useState } from 'react'
import { useForm } from 'react-hook-form'
import { Button, Card, ErrorBanner, PageHeader, Spinner, TextArea, TextField } from '@/components/ui'
import { api } from '@/lib/api'
import { useApiGet } from '@/lib/useApi'
import { applyFieldErrors } from './forms'
import { profileSchema, type ProfileValues } from './schemas'
import type { ProfileData } from './types'

export function ProfilePage() {
  const { data, error, loading } = useApiGet<ProfileData>('/auth/me/profile/')
  const [saveError, setSaveError] = useState<unknown>(null)
  const [saved, setSaved] = useState(false)
  const {
    register,
    handleSubmit,
    reset,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<ProfileValues>({ resolver: zodResolver(profileSchema), defaultValues: { phone: '', address: '' } })

  useEffect(() => {
    if (data) reset({ phone: data.phone, address: data.address })
  }, [data, reset])

  if (loading) return <Spinner />
  if (error || !data) return <ErrorBanner error={error} />

  const onSubmit = handleSubmit(async (values) => {
    setSaveError(null)
    setSaved(false)
    try {
      await api.patch<ProfileData>('/auth/me/profile/', values)
      setSaved(true)
    } catch (err) {
      if (!applyFieldErrors(err, setError, ['phone', 'address'])) setSaveError(err)
    }
  })

  return (
    <div className="max-w-xl space-y-4">
      <PageHeader title="My profile" />
      <Card>
        <dl className="mb-4 grid grid-cols-[10rem_1fr] gap-2 text-sm">
          <dt className="font-medium text-slate-700">Name</dt>
          <dd>{data.full_name}</dd>
          <dt className="font-medium text-slate-700">National ID</dt>
          <dd>{data.national_id || 'Not recorded'}</dd>
          <dt className="font-medium text-slate-700">Date of birth</dt>
          <dd>{data.date_of_birth ?? 'Not recorded'}</dd>
        </dl>
        <p className="mb-4 text-xs text-slate-600">
          Name, national ID and date of birth are changed by the registry, not here.
        </p>
        <form onSubmit={onSubmit} noValidate className="space-y-4">
          <ErrorBanner error={saveError} />
          <TextField label="Phone" autoComplete="tel" error={errors.phone?.message} {...register('phone')} />
          <TextArea label="Address" autoComplete="street-address" rows={3} error={errors.address?.message} {...register('address')} />
          <Button type="submit" disabled={isSubmitting}>
            Save
          </Button>
          {saved && (
            <p role="status" className="text-sm text-green-800">
              Saved.
            </p>
          )}
        </form>
      </Card>
    </div>
  )
}
