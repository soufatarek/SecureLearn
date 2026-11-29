/** WP1 registration point (identity): sign-in, second factor, password reset, profile, security. */
import type { FeatureModule } from '@/app/types'
import { ForgotPasswordPage } from './ForgotPasswordPage'
import { LoginMfaPage } from './LoginMfaPage'
import { LoginPage } from './LoginPage'
import { ProfilePage } from './ProfilePage'
import { ResetPasswordPage } from './ResetPasswordPage'
import { SecurityPage } from './SecurityPage'

export const feature: FeatureModule = {
  name: 'auth',
  routes: [
    { path: '/login', element: <LoginPage />, access: 'public' },
    { path: '/login/mfa', element: <LoginMfaPage />, access: 'public' },
    { path: '/password/forgot', element: <ForgotPasswordPage />, access: 'public' },
    { path: '/password/reset', element: <ResetPasswordPage />, access: 'public' },
    { path: '/account/profile', element: <ProfilePage />, access: 'authenticated' },
    { path: '/account/security', element: <SecurityPage />, access: 'authenticated' },
  ],
  nav: [
    { label: 'My profile', to: '/account/profile', section: 'Account', access: 'authenticated' },
    { label: 'Security', to: '/account/security', section: 'Account', access: 'authenticated' },
  ],
}
