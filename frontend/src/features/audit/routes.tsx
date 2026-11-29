/** WP6 registration point (audit log viewer, chain verification). */
import type { FeatureModule } from '@/app/types'
import { AuditLogPage } from './AuditLogPage'
import { VerifyPage } from './VerifyPage'

export const feature: FeatureModule = {
  name: 'audit',
  routes: [
    { path: '/audit/logs', element: <AuditLogPage />, access: { anyPermission: ['audit.view'] } },
    { path: '/audit/verify', element: <VerifyPage />, access: { anyPermission: ['audit.verify'] } },
  ],
  nav: [
    { label: 'Audit log', to: '/audit/logs', section: 'Security', access: { anyPermission: ['audit.view'] } },
    { label: 'Verify chain', to: '/audit/verify', section: 'Security', access: { anyPermission: ['audit.verify'] } },
  ],
}
