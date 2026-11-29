/** WP2 registration point (user administration, role grants, access review, system settings). */
import type { FeatureModule } from '@/app/types'
import { AccessReviewPage } from './AccessReviewPage'
import { GrantsPage } from './GrantsPage'
import { SystemPage } from './SystemPage'
import { UserDetailPage } from './UserDetailPage'
import { UsersPage } from './UsersPage'

export const feature: FeatureModule = {
  name: 'admin',
  routes: [
    { path: '/admin/users', element: <UsersPage />, access: { anyPermission: ['user.view'] } },
    { path: '/admin/users/:userId', element: <UserDetailPage />, access: { anyPermission: ['user.view'] } },
    { path: '/admin/grants', element: <GrantsPage />, access: { anyPermission: ['role.view'] } },
    { path: '/admin/access-review', element: <AccessReviewPage />, access: { anyPermission: ['role.review'] } },
    { path: '/admin/system', element: <SystemPage />, access: { anyPermission: ['system.view_settings'] } },
  ],
  nav: [
    { label: 'Users', to: '/admin/users', section: 'Administration', access: { anyPermission: ['user.view'] } },
    { label: 'Role grants', to: '/admin/grants', section: 'Administration', access: { anyPermission: ['role.view'] } },
    { label: 'Access review', to: '/admin/access-review', section: 'Administration', access: { anyPermission: ['role.review'] } },
    { label: 'System', to: '/admin/system', section: 'Administration', access: { anyPermission: ['system.view_settings'] } },
  ],
}
