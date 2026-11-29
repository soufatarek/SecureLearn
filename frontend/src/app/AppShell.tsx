import { Link, NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '@/auth/AuthContext'
import { Button } from '@/components/ui'
import { canAccess } from './access'
import { allNav } from './features'

/** Authenticated layout: role-filtered sidebar built from every feature's nav items. */
export function AppShell() {
  const auth = useAuth()
  const items = allNav.filter((item) => canAccess(auth, item.access))
  const sections = [...new Set(items.map((i) => i.section))]

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:bg-white focus:p-2">
        Skip to content
      </a>
      <header className="flex items-center justify-between border-b border-slate-200 bg-white px-6 py-3">
        <Link to="/dashboard" className="text-lg font-semibold text-indigo-800">
          SecureLearn
        </Link>
        <div className="flex items-center gap-4 text-sm">
          <span className="text-slate-700">{auth.me?.full_name}</span>
          <Button variant="secondary" onClick={() => void auth.logout()}>
            Sign out
          </Button>
        </div>
      </header>
      <div className="flex">
        <nav aria-label="Main" className="hidden w-60 shrink-0 border-r border-slate-200 bg-white p-4 md:block">
          <NavLink to="/dashboard" className="mb-4 block rounded px-2 py-1 text-sm font-medium hover:bg-slate-100">
            Dashboard
          </NavLink>
          {sections.map((section) => (
            <div key={section} className="mb-4">
              <p className="px-2 text-xs font-semibold uppercase tracking-wide text-slate-500">{section}</p>
              <ul className="mt-1 space-y-1">
                {items
                  .filter((i) => i.section === section)
                  .map((i) => (
                    <li key={i.to}>
                      <NavLink
                        to={i.to}
                        className={({ isActive }) =>
                          `block rounded px-2 py-1 text-sm ${isActive ? 'bg-indigo-50 text-indigo-800' : 'text-slate-700 hover:bg-slate-100'}`
                        }
                      >
                        {i.label}
                      </NavLink>
                    </li>
                  ))}
              </ul>
            </div>
          ))}
        </nav>
        <main id="main" className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

export function PublicLayout() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="flex items-center justify-between border-b border-slate-200 bg-white px-6 py-3">
        <Link to="/" className="text-lg font-semibold text-indigo-800">
          SecureLearn
        </Link>
        <Link to="/login" className="text-sm font-medium text-indigo-700 hover:underline">
          Sign in
        </Link>
      </header>
      <main id="main" className="mx-auto max-w-5xl p-6">
        <Outlet />
      </main>
      <footer className="mx-auto max-w-5xl p-6 text-xs text-slate-500">
        <a href="/.well-known/security.txt" className="hover:underline">
          Report a security problem
        </a>
      </footer>
    </div>
  )
}
