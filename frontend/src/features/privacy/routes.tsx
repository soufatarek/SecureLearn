/** WP6 registration point (consents, data-subject requests, own-data export). */
import type { FeatureModule } from '@/app/types'
import { MyPrivacyPage } from './MyPrivacyPage'
import { RequestsAdminPage } from './RequestsAdminPage'

export const feature: FeatureModule = {
  name: 'privacy',
  routes: [
    { path: '/privacy', element: <MyPrivacyPage />, access: 'authenticated' },
    { path: '/privacy/requests', element: <RequestsAdminPage />, access: { anyPermission: ['dsr.view', 'dsr.process'] } },
  ],
  nav: [
    { label: 'My privacy', to: '/privacy', section: 'Account', access: 'authenticated' },
    { label: 'Data-subject requests', to: '/privacy/requests', section: 'Administration', access: { anyPermission: ['dsr.view', 'dsr.process'] } },
  ],
}
