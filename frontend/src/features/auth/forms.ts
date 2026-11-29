import type { FieldValues, Path, UseFormSetError } from 'react-hook-form'
import { ApiError } from '@/lib/api'

/** Shows server-side field errors next to the matching inputs. Returns true if any were shown. */
export function applyFieldErrors<T extends FieldValues>(
  err: unknown,
  setError: UseFormSetError<T>,
  known: readonly string[],
): boolean {
  if (!(err instanceof ApiError) || !err.fields) return false
  let shown = false
  for (const [key, value] of Object.entries(err.fields)) {
    if (!known.includes(key) || !Array.isArray(value)) continue
    setError(key as Path<T>, { type: 'server', message: value.map(String).join(' ') })
    shown = true
  }
  return shown
}

/** Server signals that the pre-auth state is gone (or CAPTCHA is needed) via error.fields flags. */
export function errorFlag(err: unknown, flag: string): boolean {
  return err instanceof ApiError && err.fields?.[flag] === true
}
