import { Button } from '@/components/ui'
import type { Paginated } from '@/lib/types'

export function fmtDate(value: string | null): string {
  if (!value) return '-'
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString()
}

/** Maps server field errors ({field: ["msg"]}) to a single string for one input. */
export function fieldError(fields: Record<string, unknown> | undefined, name: string): string | undefined {
  const value = fields?.[name]
  if (Array.isArray(value)) return value.map(String).join(' ')
  return undefined
}

export function Pager({
  page,
  data,
  onPage,
}: {
  page: number
  data: Paginated<unknown> | null
  onPage: (page: number) => void
}) {
  if (!data || (data.next === null && data.previous === null)) return null
  return (
    <nav aria-label="Pagination" className="mt-3 flex items-center gap-3 text-sm">
      <Button variant="secondary" disabled={data.previous === null} onClick={() => onPage(page - 1)}>
        Previous
      </Button>
      <span>
        Page {page} ({data.count} total)
      </span>
      <Button variant="secondary" disabled={data.next === null} onClick={() => onPage(page + 1)}>
        Next
      </Button>
    </nav>
  )
}
