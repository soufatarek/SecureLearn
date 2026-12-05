/** WP6 registration point (transcripts, certificates, dashboards, exports). */
import type { FeatureModule } from '@/app/types'
import { ExportsPage } from './ExportsPage'
import { MyCertificatesPage } from './MyCertificatesPage'
import { MyTranscriptPage } from './MyTranscriptPage'
import { ReportsPage } from './ReportsPage'
import { StaffTranscriptsPage } from './StaffTranscriptsPage'
import { VerifyTranscriptPage } from './VerifyTranscriptPage'

export const feature: FeatureModule = {
  name: 'records',
  routes: [
    { path: '/my/transcript', element: <MyTranscriptPage />, access: { anyPermission: ['transcript.view_own'] } },
    { path: '/verify-transcript', element: <VerifyTranscriptPage />, access: 'public' },
    { path: '/my/certificates', element: <MyCertificatesPage />, access: { anyPermission: ['certificate.view_own'] } },
    { path: '/records/transcripts', element: <StaffTranscriptsPage />, access: { anyPermission: ['transcript.view'] } },
    { path: '/reports', element: <ReportsPage />, access: { anyPermission: ['report.view'] } },
    { path: '/reports/exports', element: <ExportsPage />, access: { anyPermission: ['report.export'] } },
  ],
  nav: [
    { label: 'My transcript', to: '/my/transcript', section: 'Learning', access: { anyPermission: ['transcript.view_own'] } },
    { label: 'My certificates', to: '/my/certificates', section: 'Learning', access: { anyPermission: ['certificate.view_own'] } },
    { label: 'Transcripts', to: '/records/transcripts', section: 'Records', access: { anyPermission: ['transcript.view'] } },
    { label: 'Reports', to: '/reports', section: 'Records', access: { anyPermission: ['report.view'] } },
    { label: 'Exports', to: '/reports/exports', section: 'Records', access: { anyPermission: ['report.export'] } },
  ],
}
