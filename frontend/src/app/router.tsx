import { createBrowserRouter, Navigate } from 'react-router-dom'
import { DashboardPage } from '@/pages/DashboardPage'
import { HomePage } from '@/pages/HomePage'
import { NotFoundPage } from '@/pages/NotFoundPage'
import { AppShell, PublicLayout } from './AppShell'
import { allRoutes } from './features'
import { RequireAccess } from './guards'

const publicRoutes = allRoutes.filter((r) => r.access === 'public')
const privateRoutes = allRoutes.filter((r) => r.access !== 'public')

export const router = createBrowserRouter([
  {
    element: <PublicLayout />,
    children: [
      { path: '/', element: <HomePage /> },
      ...publicRoutes.map((r) => ({ path: r.path, element: r.element })),
    ],
  },
  {
    element: (
      <RequireAccess access="authenticated">
        <AppShell />
      </RequireAccess>
    ),
    children: [
      { path: '/dashboard', element: <DashboardPage /> },
      ...privateRoutes.map((r) => ({
        path: r.path,
        element: <RequireAccess access={r.access}>{r.element}</RequireAccess>,
      })),
    ],
  },
  { path: '/home', element: <Navigate to="/" replace /> },
  { path: '*', element: <NotFoundPage /> },
])
