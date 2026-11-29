/**
 * Generic list + create/edit page for the simple structure resources (faculties, departments,
 * programmes, terms, courses). Inputs are validated with Zod (mirroring server limits) and
 * server field errors are shown next to the inputs. Authorisation is enforced by the API.
 */
import { zodResolver } from '@hookform/resolvers/zod'
import { useMemo, useState, type ReactNode } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { Button, Card, DataTable, EmptyState, ErrorBanner, PageHeader, Spinner, TextField, type Column } from '@/components/ui'
import { api, ApiError } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'

export interface FieldDef {
  name: string
  label: string
  type: 'text' | 'number' | 'date' | 'select'
  /** For 'select': API list path and which property is shown. */
  optionsPath?: string
  optionLabel?: string
  /** For 'select' with a fixed list. */
  choices?: { value: string; label: string }[]
  maxLength?: number
  /** Can be set on create but not changed afterwards (parent references). */
  createOnly?: boolean
}

interface Props<T extends { id: string }> {
  title: string
  subtitle?: string
  endpoint: string
  columns: Column<T>[]
  fields: FieldDef[]
  /** Hide the create/edit UI when the user holds no write permission (UX only). */
  canWrite: boolean
  rowActions?: (row: T, reload: () => void) => ReactNode
}

function buildSchema(fields: FieldDef[], editing: boolean) {
  const shape: Record<string, z.ZodTypeAny> = {}
  for (const f of fields) {
    let s: z.ZodTypeAny
    if (f.type === 'number') s = z.coerce.number().int().min(1).max(100000)
    else if (f.type === 'date') s = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use the format YYYY-MM-DD')
    else s = z.string().trim().min(1, 'Required').max(f.maxLength ?? 255)
    shape[f.name] = editing && f.createOnly ? s.optional() : s
  }
  return z.object(shape)
}

function SelectInput({ field, error, disabled, register }: {
  field: FieldDef
  error?: string
  disabled: boolean
  register: ReturnType<typeof useForm>['register']
}) {
  const { data } = useApiGet<Paginated<Record<string, string>>>(field.choices ? null : (field.optionsPath ?? null), {
    query: { page_size: 100 },
  })
  const options =
    field.choices ?? (data?.results ?? []).map((r) => ({ value: r.id ?? '', label: r[field.optionLabel ?? 'name'] ?? '' }))
  const id = `f-${field.name}`
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium text-slate-800">
        {field.label}
      </label>
      <select
        id={id}
        disabled={disabled}
        aria-invalid={error ? true : undefined}
        className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm shadow-sm focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500"
        {...register(field.name)}
      >
        <option value="">Select…</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      {error && <p className="text-xs text-red-700">{error}</p>}
    </div>
  )
}

export function ResourcePage<T extends { id: string }>({
  title, subtitle, endpoint, columns, fields, canWrite, rowActions,
}: Props<T>) {
  const { data, error, loading, reload } = useApiGet<Paginated<T>>(endpoint, { query: { page_size: 100 } })
  const [editing, setEditing] = useState<T | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [submitError, setSubmitError] = useState<unknown>(null)
  const schema = useMemo(() => buildSchema(fields, editing !== null), [fields, editing])
  const {
    register, handleSubmit, reset, setError, formState: { errors, isSubmitting },
  } = useForm<Record<string, unknown>>({ resolver: zodResolver(schema) })

  const open = (row: T | null) => {
    setEditing(row)
    setShowForm(true)
    setSubmitError(null)
    reset(row ? (row as unknown as Record<string, unknown>) : {})
  }
  const close = () => {
    setShowForm(false)
    setEditing(null)
    reset({})
  }

  const onSubmit = handleSubmit(async (values) => {
    setSubmitError(null)
    const payload: Record<string, unknown> = {}
    for (const f of fields) {
      if (editing && f.createOnly) continue
      payload[f.name] = values[f.name]
    }
    try {
      if (editing) await api.patch(`${endpoint}${editing.id}/`, payload)
      else await api.post(endpoint, payload)
      close()
      reload()
    } catch (err) {
      if (err instanceof ApiError && err.fields) {
        let mapped = false
        for (const [key, val] of Object.entries(err.fields)) {
          const msg = Array.isArray(val) ? String(val[0]) : null
          if (msg && fields.some((f) => f.name === key)) {
            setError(key, { message: msg })
            mapped = true
          }
        }
        if (mapped) return
      }
      setSubmitError(err)
    }
  })

  const allColumns: Column<T>[] = canWrite
    ? [
        ...columns,
        {
          header: 'Actions',
          cell: (row) => (
            <span className="flex gap-2">
              <Button variant="secondary" onClick={() => open(row)}>
                Edit
              </Button>
              {rowActions?.(row, reload)}
            </span>
          ),
        },
      ]
    : columns

  return (
    <div>
      <PageHeader
        title={title}
        subtitle={subtitle}
        actions={canWrite && !showForm ? <Button onClick={() => open(null)}>New</Button> : undefined}
      />
      {showForm && (
        <Card title={editing ? 'Edit' : 'Create'}>
          <form onSubmit={onSubmit} noValidate className="grid gap-4 sm:grid-cols-2">
            {fields.map((f) => {
              const message = errors[f.name]?.message as string | undefined
              const disabled = Boolean(editing && f.createOnly)
              return f.type === 'select' ? (
                <SelectInput key={f.name} field={f} error={message} disabled={disabled} register={register} />
              ) : (
                <TextField
                  key={f.name}
                  label={f.label}
                  type={f.type === 'number' ? 'number' : f.type === 'date' ? 'date' : 'text'}
                  maxLength={f.maxLength}
                  disabled={disabled}
                  error={message}
                  {...register(f.name)}
                />
              )
            })}
            <div className="flex items-end gap-2 sm:col-span-2">
              <Button type="submit" disabled={isSubmitting}>
                Save
              </Button>
              <Button variant="secondary" onClick={close}>
                Cancel
              </Button>
            </div>
          </form>
          <div className="mt-3">
            <ErrorBanner error={submitError} />
          </div>
        </Card>
      )}
      <div className="mt-4 space-y-3">
        <ErrorBanner error={error} />
        {loading && <Spinner />}
        {data && data.results.length === 0 && <EmptyState title={`No ${title.toLowerCase()} yet.`} />}
        {data && data.results.length > 0 && (
          <DataTable caption={title} rows={data.results} rowKey={(r) => r.id} columns={allColumns} />
        )}
      </div>
    </div>
  )
}
