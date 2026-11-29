import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { SafeHtml } from '@/components/SafeHtml'
import { Button, Card, EmptyState, ErrorBanner, PageHeader, Spinner, TextArea } from '@/components/ui'
import { useAuth } from '@/auth/AuthContext'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import type { Contact, MessageRow } from './types'
import { formatDate } from './util'

const schema = z.object({
  recipient_id: z.string().uuid('Choose a recipient'),
  body: z.string().trim().min(1, 'Required').max(5000, 'At most 5000 characters'),
})
type FormValues = z.infer<typeof schema>

function Compose({ contacts, onSent, replyTo }: { contacts: Contact[]; onSent: () => void; replyTo: string }) {
  const { register, handleSubmit, reset, setError, formState } = useForm<FormValues>({
    resolver: zodResolver(schema),
    values: { recipient_id: replyTo, body: '' },
  })
  const [error, setFormError] = useState<unknown>(null)
  const submit = handleSubmit(async (values) => {
    setFormError(null)
    try {
      await api.post('/delivery/messages/', values)
      reset({ recipient_id: values.recipient_id, body: '' })
      onSent()
    } catch (err) {
      const msg = err instanceof ApiError ? err.fields?.body : undefined
      if (Array.isArray(msg)) setError('body', { message: String(msg[0]) })
      else setFormError(err)
    }
  })
  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3" noValidate>
      <div className="space-y-1">
        <label htmlFor="recipient" className="block text-sm font-medium text-slate-800">
          To
        </label>
        <select
          id="recipient"
          className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          aria-invalid={formState.errors.recipient_id ? true : undefined}
          {...register('recipient_id')}
        >
          <option value="">Select a person</option>
          {contacts.map((c) => (
            <option key={c.id} value={c.id}>
              {c.full_name}
            </option>
          ))}
        </select>
        {formState.errors.recipient_id && <p className="text-xs text-red-700">{formState.errors.recipient_id.message}</p>}
      </div>
      <TextArea label="Message" rows={4} error={formState.errors.body?.message} {...register('body')} />
      <ErrorBanner error={error} />
      <Button type="submit" disabled={formState.isSubmitting}>
        Send
      </Button>
    </form>
  )
}

export function MessagesPage() {
  const { me } = useAuth()
  const [box, setBox] = useState<'inbox' | 'sent'>('inbox')
  const [replyTo, setReplyTo] = useState('')
  const { data, error, loading, reload } = useApiGet<Paginated<MessageRow>>('/delivery/messages/', {
    query: { box, page_size: 50 },
  })
  const contacts = useApiGet<{ results: Contact[] }>('/delivery/messages/contacts/')

  return (
    <div className="space-y-6">
      <PageHeader title="Messages" />
      <Card title="New message">
        <Compose contacts={contacts.data?.results ?? []} onSent={reload} replyTo={replyTo} />
      </Card>
      <div role="group" aria-label="Mailbox" className="flex gap-2">
        <Button variant={box === 'inbox' ? 'primary' : 'secondary'} aria-pressed={box === 'inbox'} onClick={() => setBox('inbox')}>
          Inbox
        </Button>
        <Button variant={box === 'sent' ? 'primary' : 'secondary'} aria-pressed={box === 'sent'} onClick={() => setBox('sent')}>
          Sent
        </Button>
      </div>
      {loading && <Spinner />}
      <ErrorBanner error={error} />
      {data && data.results.length === 0 && <EmptyState title="No messages" />}
      <ul className="space-y-4">
        {data?.results.map((m) => (
          <li key={m.id}>
            <Card>
              <p className="mb-2 text-xs text-slate-600">
                {box === 'inbox' ? `From ${m.author_name}` : `To ${m.recipient_name}`} · {formatDate(m.created_at)}
              </p>
              <SafeHtml html={m.body_sanitised} />
              {box === 'inbox' && m.author_id !== me?.id && (
                <div className="mt-3">
                  <Button variant="secondary" onClick={() => setReplyTo(m.author_id)}>
                    Reply to {m.author_name}
                  </Button>
                </div>
              )}
            </Card>
          </li>
        ))}
      </ul>
    </div>
  )
}
