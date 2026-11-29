/**
 * Cloudflare Turnstile loader. The site key is public and comes from same-origin GET /turnstile-site-key
 * (api.ts only covers /api/v1). The script is added once via a script element (CSP allows
 * https://challenges.cloudflare.com in script-src/frame-src only). Tokens are never stored here.
 */
const SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'

export interface TurnstileApi {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string
      callback: (token: string) => void
      'expired-callback': () => void
      'error-callback': () => void
    },
  ) => string
  reset: (widgetId: string) => void
  remove: (widgetId: string) => void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

export async function fetchSiteKey(): Promise<string> {
  const res = await fetch('/turnstile-site-key', { credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
  if (!res.ok) throw new Error('config unavailable')
  const data = (await res.json()) as { turnstile_site_key?: unknown }
  if (typeof data.turnstile_site_key !== 'string' || !data.turnstile_site_key) throw new Error('missing site key')
  return data.turnstile_site_key
}

let scriptPromise: Promise<TurnstileApi> | null = null

export function loadTurnstile(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile)
  scriptPromise ??= new Promise<TurnstileApi>((resolve, reject) => {
    const script = document.createElement('script')
    script.src = SCRIPT_SRC
    script.async = true
    script.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error('turnstile missing')))
    script.onerror = () => {
      scriptPromise = null
      script.remove()
      reject(new Error('turnstile script failed'))
    }
    document.head.appendChild(script)
  })
  return scriptPromise
}
