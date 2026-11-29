/** Small shared form: one text body (server sanitises; rendered later through SafeHtml). */
import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { ApiError } from '@/lib/api'
import { Button, ErrorBanner, TextArea } from '@/components/ui'

interface Props {
  label: string
  submitLabel: string
  maxLength: number
  /** Name of the field in the server's validation error (e.g. 'body_sanitised' or 'body'). */
  serverField: string
  onSubmit: (body: string) => Promise<void>
}

export function BodyForm({ label, submitLabel, maxLength, serverField, onSubmit }: Props) {
  const schema = z.object({ body: z.string().trim().min(1, 'Required').max(maxLength, `At most ${maxLength} characters`) })
  const { register, handleSubmit, reset, setError, formState } = useForm<{ body: string }>({
    resolver: zodResolver(schema),
    defaultValues: { body: '' },
  })
  const [error, setFormError] = useState<unknown>(null)

  const submit = handleSubmit(async ({ body }) => {
    setFormError(null)
    try {
      await onSubmit(body)
      reset()
    } catch (err) {
      const fieldMsg = err instanceof ApiError ? err.fields?.[serverField] : undefined
      if (Array.isArray(fieldMsg)) setError('body', { message: String(fieldMsg[0]) })
      else setFormError(err)
    }
  })

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3" noValidate>
      <TextArea label={label} rows={4} error={formState.errors.body?.message} {...register('body')} />
      <ErrorBanner error={error} />
      <Button type="submit" disabled={formState.isSubmitting}>
        {submitLabel}
      </Button>
    </form>
  )
}
