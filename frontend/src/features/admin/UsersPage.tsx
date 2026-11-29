import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link } from 'react-router-dom'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { USER_STATUSES, type AdminUser } from './types'
import { fieldError, fmtDate, Pager } from './util'

const createSchema = z.object({
  email: z.string().trim().email('Enter a valid email address').max(254),
  full_name: z.string().trim().min(1, 'Name is required').max(200),
})
type CreateForm = z.infer<typeof createSchema>

function CreateUserForm({ onCreated }: { onCreated: () => void }) {
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<CreateForm>({ resolver: zodResolver(createSchema) })
  const [error, setError] = useState<unknown>(null)
  const [serverFields, setServerFields] = useState<Record<string, unknown> | undefined>()
  const [done, setDone] = useState(false)

  const submit = handleSubmit(async (values) => {
    setError(null)
    setServerFields(undefined)
    setDone(false)
    try {
      await api.post('/admin/users/', values)
      reset()
      setDone(true)
      onCreated()
    } catch (err) {
      setError(err)
      if (err instanceof ApiError) setServerFields(err.fields)
    }
  })

  return (
    <Card title="Create account">
      <form onSubmit={submit} noValidate className="grid gap-3 sm:grid-cols-2">
        <TextField
          label="Email"
          type="email"
          autoComplete="off"
          error={errors.email?.message ?? fieldError(serverFields, 'email')}
          {...register('email')}
        />
        <TextField
          label="Full name"
          autoComplete="off"
          error={errors.full_name?.message ?? fieldError(serverFields, 'full_name')}
          {...register('full_name')}
        />
        <div className="space-y-2 sm:col-span-2">
          <ErrorBanner error={error} />
          {done && (
            <p role="status" className="text-sm text-green-800">
              Account created with the STUDENT role. A password-setup email has been sent.
            </p>
          )}
          <Button type="submit" disabled={isSubmitting}>
            Create account
          </Button>
        </div>
      </form>
    </Card>
  )
}

export function UsersPage() {
  const { hasPermission } = useAuth()
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const { data, error, loading, reload } = useApiGet<Paginated<AdminUser>>('/admin/users/', {
    query: { q: q || undefined, status: status || undefined, page },
  })

  return (
    <div className="space-y-6">
      <PageHeader title="Users" subtitle="Accounts, status and access" />
      {hasPermission('user.create') && <CreateUserForm onCreated={reload} />}
      <form role="search" className="flex flex-wrap items-end gap-3" onSubmit={(e) => e.preventDefault()}>
        <TextField
          label="Search by name or email"
          value={q}
          maxLength={100}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
        />
        <div className="space-y-1">
          <label htmlFor="status-filter" className="block text-sm font-medium text-slate-800">
            Status
          </label>
          <select
            id="status-filter"
            className="block rounded-md border border-slate-300 px-3 py-2 text-sm"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value)
              setPage(1)
            }}
          >
            <option value="">Any</option>
            {USER_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
      </form>
      <ErrorBanner error={error} />
      {loading && !data ? (
        <Spinner />
      ) : data && data.results.length > 0 ? (
        <>
          <DataTable
            caption="User accounts"
            rows={data.results}
            rowKey={(u) => u.id}
            columns={[
              {
                header: 'Name',
                cell: (u) => (
                  <Link className="text-indigo-700 underline" to={`/admin/users/${u.id}`}>
                    {u.full_name}
                  </Link>
                ),
              },
              { header: 'Email', cell: (u) => u.email },
              { header: 'Status', cell: (u) => u.status },
              { header: 'MFA', cell: (u) => (u.mfa_enabled ? 'Yes' : 'No') },
              { header: 'Last sign-in', cell: (u) => fmtDate(u.last_login_at) },
            ]}
          />
          <Pager page={page} data={data} onPage={setPage} />
        </>
      ) : (
        !loading && <EmptyState title="No users match" />
      )}
    </div>
  )
}
