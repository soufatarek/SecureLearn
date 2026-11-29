import { Card, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { useApiGet } from '@/lib/useApi'
import type { SystemSettings } from './types'

function Row({ label, value }: { label: string; value: string | number | boolean | null }) {
  const text = typeof value === 'boolean' ? (value ? 'On' : 'Off') : value === null ? '-' : String(value)
  return (
    <div className="flex justify-between gap-4 border-b border-slate-100 py-1 text-sm">
      <dt className="text-slate-600">{label}</dt>
      <dd className="font-medium text-slate-900">{text}</dd>
    </div>
  )
}

export function SystemPage() {
  const { data, error, loading } = useApiGet<SystemSettings>('/admin/system/')
  return (
    <div className="space-y-6">
      <PageHeader title="System settings" subtitle="Read-only, non-secret configuration and health" />
      <ErrorBanner error={error} />
      {loading && !data && <Spinner />}
      {data && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card title="Runtime">
            <dl>
              <Row label="Version" value={data.version} />
              <Row label="Environment" value={data.environment} />
              <Row label="Debug" value={data.debug} />
              <Row label="Database" value={data.database_vendor} />
              <Row label="Unapplied migrations" value={data.unapplied_migrations} />
              <Row label="Active encryption key id" value={data.encryption_active_key_id} />
            </dl>
          </Card>
          <Card title="Security policy">
            <dl>
              <Row label="Breached-password check" value={data.hibp_enabled} />
              <Row label="MFA required for staff" value={data.mfa_required_for_staff} />
              <Row label="Idle timeout (s)" value={data.session.idle_timeout_seconds} />
              <Row label="Absolute timeout (s)" value={data.session.absolute_timeout_seconds} />
              <Row label="Lockout after failures" value={data.lockout.threshold} />
              <Row label="Lockout window (s)" value={data.lockout.window_seconds} />
              <Row label="CAPTCHA after failures" value={data.lockout.captcha_threshold} />
            </dl>
          </Card>
          <Card title="Rate limits">
            <dl>
              {Object.entries(data.throttle_rates).map(([k, v]) => (
                <Row key={k} label={k} value={v} />
              ))}
            </dl>
          </Card>
        </div>
      )}
    </div>
  )
}
