import type { ReactNode } from 'react'
import type { RoleCode } from '@/lib/types'

/**
 * Who may open a route (UX gate only; the API enforces authorisation).
 * - 'public': anyone, rendered in the public layout (no login).
 * - 'authenticated': any signed-in user (SELF pages: profile, sessions, privacy).
 * - object: signed-in user holding ANY listed role OR ANY listed permission.
 */
export type RouteAccess = 'public' | 'authenticated' | { anyRole?: RoleCode[]; anyPermission?: string[] }

export interface AppRoute {
  /** Absolute path, e.g. '/courses/:offeringId/modules'. Must be unique across features. */
  path: string
  element: ReactNode
  access: RouteAccess
}

export interface NavItem {
  label: string
  to: string
  /** Sidebar group heading, e.g. 'Teaching', 'Administration'. */
  section: string
  access: Exclude<RouteAccess, 'public'>
}

/** Every feature folder exports one of these from routes.tsx (its registration point). */
export interface FeatureModule {
  name: string
  routes: AppRoute[]
  nav: NavItem[]
}
