import { useCallback, useEffect, useState } from 'react'
import { api, type RequestOptions } from './api'

/** Minimal GET hook with abort-on-unmount. Usage: const { data, error, loading, reload } = useApiGet<T>('/x/') */
export function useApiGet<T>(path: string | null, options?: Omit<RequestOptions, 'signal'>) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [loading, setLoading] = useState<boolean>(path !== null)
  const [tick, setTick] = useState(0)
  const query = JSON.stringify(options?.query ?? {})

  useEffect(() => {
    if (path === null) return
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    api
      .get<T>(path, { query: JSON.parse(query), signal: controller.signal })
      .then(setData)
      .catch((err: unknown) => {
        if (!(err instanceof DOMException && err.name === 'AbortError')) setError(err)
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [path, query, tick])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { data, error, loading, reload }
}
