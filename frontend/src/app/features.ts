/**
 * Feature registry. FROZEN: feature work edits only src/features/<their feature>/routes.tsx.
 * Adding a new feature folder is a design decision.
 */
import { feature as academics } from '@/features/academics/routes'
import { feature as admin } from '@/features/admin/routes'
import { feature as assessment } from '@/features/assessment/routes'
import { feature as audit } from '@/features/audit/routes'
import { feature as auth } from '@/features/auth/routes'
import { feature as delivery } from '@/features/delivery/routes'
import { feature as privacy } from '@/features/privacy/routes'
import { feature as records } from '@/features/records/routes'
import type { AppRoute, FeatureModule, NavItem } from './types'

const features: FeatureModule[] = [auth, admin, academics, delivery, assessment, records, privacy, audit]

export const allRoutes: AppRoute[] = features.flatMap((f) => f.routes)
export const allNav: NavItem[] = features.flatMap((f) => f.nav)

// Fail fast in dev if two features claim the same path.
const seen = new Set<string>()
for (const r of allRoutes) {
  if (seen.has(r.path)) throw new Error(`Duplicate route path: ${r.path}`)
  seen.add(r.path)
}
