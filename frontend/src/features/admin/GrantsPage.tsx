import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { Controller, useForm } from 'react-hook-form'
import { z } from 'zod'
import { useAuth } from '@/auth/AuthContext'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { ROLE_CODES, SCOPE_TYPES, type Grant } from './types'
import { UserPicker, type PickedUser } from './UserPicker'
import { fieldError, fmtDate, Pager } from './util'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

// SYSADMIN is never granted through the API (two-person command on the server console).
const GRANTABLE = ROLE_CODES.filter((r) => r !== 'SYSADMIN')

const grantSchema = z
  .object({
    user_id: z.string().min(1, 'Choose a user'),
    role: z.enum(['STUDENT', 'INSTRUCTOR', 'HOD', 'REGISTRAR', 'AUDITOR']),
    scope_type: z.enum(['UNIVERSITY', 'FACULTY', 'DEPARTMENT', 'COURSE']),
    scope_id: z.string().trim().optional(),
    valid_to: z.string().optional(),
  })
  .superRefine((v, ctx) => {
    if (v.scope_type === 'UNIVERSITY') {
      if (v.scope_id) ctx.addIssue({ code: 'custom', path: ['scope_id'], message: 'Leave empty for UNIVERSITY scope' })
    } else if (!v.scope_id || !UUID.test(v.scope_id)) {
      ctx.addIssue({ code: 'custom', path: ['scope_id'], message: 'Enter the scope id (UUID)' })
    }
    if (v.valid_to && new Date(v.valid_to).getTime() <= Date.now()) {
      ctx.addIssue({ code: 'custom', path: ['valid_to'], message: 'Must be in the future' })
    }
  })
type GrantForm = z.infer<typeof grantSchema>

function GrantForm({ onCreated }: { onCreated: () => void }) {
  const {
    register,
    control,
    handleSubmit,
    reset,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<GrantForm>({
    resolver: zodResolver(grantSchema),
    defaultValues: { user_id: '', role: 'INSTRUCTOR', scope_type: 'COURSE', scope_id: '', valid_to: '' },
  })
  const [picked, setPicked] = useState<PickedUser | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [serverFields, setServerFields] = useState<Record<string, unknown> | undefined>()

  const submit = handleSubmit(async (v) => {
    setError(null)
    setServerFields(undefined)
    try {
      await api.post('/rbac/grants/', {
        user_id: v.user_id,
        role: v.role,
        scope_type: v.scope_type,
        scope_id: v.scope_type === 'UNIVERSITY' ? null : v.scope_id,
        valid_to: v.valid_to ? new Date(v.valid_to).toISOString() : null,
      })
      reset()
      setPicked(null)
      onCreated()
    } catch (err) {
      setError(err)
      if (err instanceof ApiError) setServerFields(err.fields)
    }
  })

  return (
    <Card title="Grant a role">
      <form onSubmit={submit} noValidate className="grid gap-3 sm:grid-cols-2">
        <div className="sm:col-span-2">
          <UserPicker
            value={picked}
            error={errors.user_id?.message ?? fieldError(serverFields, 'user_id')}
            onChange={(u) => {
              setPicked(u)
              setValue('user_id', u?.id ?? '', { shouldValidate: true })
            }}
          />
        </div>
        <Controller
          control={control}
          name="role"
          render={({ field }) => (
            <div className="space-y-1">
              <label htmlFor="grant-role" className="block text-sm font-medium text-slate-800">
                Role
              </label>
              <select id="grant-role" className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm" {...field}>
                {GRANTABLE.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </div>
          )}
        />
        <Controller
          control={control}
          name="scope_type"
          render={({ field }) => (
            <div className="space-y-1">
              <label htmlFor="grant-scope" className="block text-sm font-medium text-slate-800">
                Scope
              </label>
              <select id="grant-scope" className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm" {...field}>
                {SCOPE_TYPES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </div>
          )}
        />
        <TextField
          label="Scope id"
          hint="Faculty, department or course offering id. Empty for UNIVERSITY."
          autoComplete="off"
          error={errors.scope_id?.message ?? fieldError(serverFields, 'scope_id')}
          {...register('scope_id')}
        />
        <TextField
          label="Valid until (optional)"
          type="datetime-local"
          hint="Instructor course grants default to the end of the term."
          error={errors.valid_to?.message ?? fieldError(serverFields, 'valid_to')}
          {...register('valid_to')}
        />
        <div className="space-y-2 sm:col-span-2">
          <ErrorBanner error={error} />
          <Button type="submit" disabled={isSubmitting}>
            Grant role
          </Button>
        </div>
      </form>
    </Card>
  )
}

export function GrantsPage() {
  const { hasAnyPermission } = useAuth()
  const [role, setRole] = useState('')
  const [active, setActive] = useState('true')
  const [page, setPage] = useState(1)
  const [actionError, setActionError] = useState<unknown>(null)
  const { data, error, loading, reload } = useApiGet<Paginated<Grant>>('/rbac/grants/', {
    query: { role: role || undefined, active: active || undefined, page },
  })
  const canGrant = hasAnyPermission(['role.grant', 'instructor.assign'])
  const canRevoke = hasAnyPermission(['role.revoke', 'instructor.assign'])

  const revoke = async (g: Grant) => {
    setActionError(null)
    try {
      await api.post(`/rbac/grants/${g.id}/revoke/`)
      reload()
    } catch (err) {
      setActionError(err)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Role grants" subtitle="Scoped, time-limited roles. You cannot grant roles to yourself." />
      {canGrant && <GrantForm onCreated={reload} />}
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => e.preventDefault()}>
        <div className="space-y-1">
          <label htmlFor="role-filter" className="block text-sm font-medium text-slate-800">
            Role
          </label>
          <select
            id="role-filter"
            className="block rounded-md border border-slate-300 px-3 py-2 text-sm"
            value={role}
            onChange={(e) => {
              setRole(e.target.value)
              setPage(1)
            }}
          >
            <option value="">Any</option>
            {ROLE_CODES.map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
        </div>
        <div className="space-y-1">
          <label htmlFor="active-filter" className="block text-sm font-medium text-slate-800">
            State
          </label>
          <select
            id="active-filter"
            className="block rounded-md border border-slate-300 px-3 py-2 text-sm"
            value={active}
            onChange={(e) => {
              setActive(e.target.value)
              setPage(1)
            }}
          >
            <option value="true">Active</option>
            <option value="false">Ended or expired</option>
            <option value="">All</option>
          </select>
        </div>
      </form>
      <ErrorBanner error={error ?? actionError} />
      {loading && !data ? (
        <Spinner />
      ) : data && data.results.length > 0 ? (
        <>
          <DataTable
            caption="Role grants"
            rows={data.results}
            rowKey={(g) => g.id}
            columns={[
              { header: 'User', cell: (g) => `${g.user_full_name} (${g.user_email})` },
              { header: 'Role', cell: (g) => g.role },
              { header: 'Scope', cell: (g) => (g.scope_id ? `${g.scope_type} ${g.scope_id}` : g.scope_type) },
              { header: 'Valid until', cell: (g) => (g.valid_to ? fmtDate(g.valid_to) : 'No expiry') },
              { header: 'State', cell: (g) => (g.active ? 'Active' : 'Ended') },
              {
                header: 'Actions',
                cell: (g) =>
                  canRevoke && g.active ? (
                    <Button variant="danger" onClick={() => void revoke(g)} aria-label={`Revoke ${g.role} for ${g.user_full_name}`}>
                      Revoke
                    </Button>
                  ) : null,
              },
            ]}
          />
          <Pager page={page} data={data} onPage={setPage} />
        </>
      ) : (
        !loading && <EmptyState title="No grants match" />
      )}
    </div>
  )
}
