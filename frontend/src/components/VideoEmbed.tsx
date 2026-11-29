/**
 * Embeds a video only from the allow-listed providers (mirrors settings.VIDEO_EMBED_ALLOWED_HOSTS
 * and the nginx CSP frame-src). Anything else renders as plain text, never as a frame.
 * FROZEN (foundation, security-sensitive).
 */

const ID = /^[A-Za-z0-9_-]{6,20}$/

export function toEmbedUrl(raw: string): string | null {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  if (url.protocol !== 'https:') return null
  const host = url.hostname
  let id: string | null = null
  if (host === 'www.youtube.com' || host === 'youtube.com' || host === 'www.youtube-nocookie.com') {
    id = url.pathname.startsWith('/embed/') ? url.pathname.slice(7) : url.searchParams.get('v')
  } else if (host === 'youtu.be') {
    id = url.pathname.slice(1)
  } else if (host === 'player.vimeo.com' || host === 'vimeo.com') {
    id = url.pathname.split('/').filter(Boolean).pop() ?? null
    if (id && /^\d+$/.test(id)) return `https://player.vimeo.com/video/${id}`
    return null
  }
  if (id && ID.test(id)) return `https://www.youtube-nocookie.com/embed/${id}`
  return null
}

export function VideoEmbed({ url, title }: { url: string; title: string }) {
  const src = toEmbedUrl(url)
  if (!src) return <p className="text-sm text-red-700">This video link is not from an approved provider.</p>
  return (
    <div className="aspect-video w-full overflow-hidden rounded-lg bg-black">
      <iframe
        src={src}
        title={title}
        className="h-full w-full"
        sandbox="allow-scripts allow-same-origin allow-presentation"
        referrerPolicy="strict-origin-when-cross-origin"
        allow="fullscreen; picture-in-picture"
        loading="lazy"
      />
    </div>
  )
}
