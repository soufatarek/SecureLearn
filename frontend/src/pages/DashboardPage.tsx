import { Link } from 'react-router-dom'
import { canAccess } from '@/app/access'
import { allNav } from '@/app/features'
import { useAuth } from '@/auth/AuthContext'
import { Card, PageHeader } from '@/components/ui'

/** Role-aware landing page: one card per sidebar section the user can reach. */
export function DashboardPage() {
  const auth = useAuth()
  const items = allNav.filter((i) => canAccess(auth, i.access))
  const sections = [...new Set(items.map((i) => i.section))]
  const roles = [...new Set(auth.me?.roles.map((r) => r.role) ?? [])]

  return (
    <div>
      <PageHeader title={`Welcome, ${auth.me?.full_name ?? ''}`} subtitle={`Roles: ${roles.join(', ') || 'none'}`} />
      {auth.me && !auth.me.mfa_enabled && roles.some((r) => r !== 'STUDENT') && (
        <div role="alert" className="mb-6 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          Staff accounts must use multi-factor authentication.{' '}
          <Link to="/account/security" className="font-medium underline">
            Set it up now
          </Link>
          .
        </div>
      )}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {sections.map((section) => (
          <Card key={section} title={section}>
            <ul className="space-y-1 text-sm">
              {items
                .filter((i) => i.section === section)
                .map((i) => (
                  <li key={i.to}>
                    <Link to={i.to} className="text-indigo-700 hover:underline">
                      {i.label}
                    </Link>
                  </li>
                ))}
            </ul>
          </Card>
        ))}
      </div>
    </div>
  )
}
