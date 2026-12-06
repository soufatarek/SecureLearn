/**
 * The ONLY way to render server-provided rich text (content pages, answers, posts).
 * FROZEN (foundation, security-sensitive).
 *
 * Defence in depth: the server already sanitised the HTML with nh3; DOMPurify sanitises
 * again in the browser with the same allow-list, and the result is attached as a DOM
 * fragment (no innerHTML / dangerouslySetInnerHTML, which ESLint bans everywhere).
 */
import DOMPurify from 'dompurify'
import { useLayoutEffect, useRef } from 'react'

const ALLOWED_TAGS = [
  'p', 'br', 'strong', 'b', 'em', 'i', 'u', 's', 'code', 'pre', 'ul', 'ol', 'li', 'a', 'blockquote',
  'h2', 'h3', 'h4', 'hr', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'sub', 'sup', 'span',
]
const ALLOWED_ATTR = ['href', 'title', 'colspan', 'rowspan', 'scope']

let hooked = false
function ensureHooks() {
  if (hooked) return
  hooked = true
  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') {
      node.setAttribute('rel', 'noopener noreferrer nofollow')
      node.setAttribute('target', '_blank')
    }
  })
}

function sanitise(html: string): DocumentFragment {
  ensureHooks()
  const fragment = DOMPurify.sanitize(html, {
    ALLOWED_TAGS,
    ALLOWED_ATTR,
    ALLOWED_URI_REGEXP: /^(?:https?:|mailto:)/i,
    RETURN_DOM_FRAGMENT: true,
  })
  // Fail closed: DOMPurify >=3.5 types the result as nullable.
  return fragment ?? document.createDocumentFragment()
}

interface SafeHtmlProps {
  html: string
  className?: string
}

export function SafeHtml({ html, className }: SafeHtmlProps) {
  const ref = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    ref.current?.replaceChildren(sanitise(html))
  }, [html])
  return <div ref={ref} className={className ?? 'prose-sl'} />
}
