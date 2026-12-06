/** WP6 registration point (audit log viewer, chain verification). */
import type { FeatureModule } from '@/app/types'
import { AuditLogPage } from './AuditLogPage'
import { SecurityDashboardPage } from './SecurityDashboardPage'
import { VerifyPage } from './VerifyPage'

export const feature: FeatureModule = {
  name: 'audit',
  routes: [
    { path: '/audit/dashboard', element: <SecurityDashboardPage />, access: { anyPermission: ['audit.view'] } },
    { path: '/audit/logs', element: <AuditLogPage />, access: { anyPermission: ['audit.view'] } },
    { path: '/audit/verify', element: <VerifyPage />, access: { anyPermission: ['audit.verify'] } },
  ],
  nav: [
    { label: 'Security dashboard', to: '/audit/dashboard', section: 'Security', access: { anyPermission: ['audit.view'] } },
    { label: 'Audit log', to: '/audit/logs', section: 'Security', access: { anyPermission: ['audit.view'] } },
    { label: 'Verify chain', to: '/audit/verify', section: 'Security', access: { anyPermission: ['audit.verify'] } },
  ],
}
