import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Card, DataTable, ErrorBanner, PageHeader, Spinner } from '@/components/ui'
import { api } from '@/lib/api'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const SHA256_RE = /^[0-9a-f]{64}$/

export interface VerifiedRow {
  term: string
  course_code: string
  course_title: string
  credits: number
  score: string
  passed: boolean
}

export interface VerifyResult {
  valid: boolean
  transcript_id?: string
  issuer?: string
  issued_at?: string
  student_id?: string
  student_name?: string
  pass_mark?: string
  rows?: VerifiedRow[]
  credits_passed?: number
}

/** Reads `id` and `h` from the URL fragment of a transcript QR code (the fragment never reaches a server).
 * Returns null unless both are well formed. */
export function readVerifyParams(hash: string): { id: string; h: string } | null {
  const params = new URLSearchParams(hash.replace(/^#/, ''))
  const id = params.get('id') ?? ''
  const h = params.get('h') ?? ''
  return UUID_RE.test(id) && SHA256_RE.test(h) ? { id: id.toLowerCase(), h } : null
}

/** Public page (no sign-in): asks the server whether a signed transcript is genuine (D36). */
export function VerifyTranscriptPage() {
  const [params] = useState(() => readVerifyParams(window.location.hash))
  const [result, setResult] = useState<VerifyResult | null>(null)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    if (!params) return
    let cancelled = false
    api
      .post<VerifyResult>('/records/transcripts/verify/', { transcript_id: params.id, sha256: params.h })
      .then((r) => !cancelled && setResult(r))
      .catch((err: unknown) => !cancelled && setError(err))
    return () => {
      cancelled = true
    }
  }, [params])

  return (
    <div className="mx-auto max-w-lg space-y-4">
      <PageHeader title="Verify a transcript" subtitle="Check that a SecureLearn transcript is genuine and unaltered." />
      <Card>
        {!params ? (
          <p role="alert" className="text-sm text-red-800">
            This link is incomplete. Scan the QR code printed on the transcript again.
          </p>
        ) : error ? (
          <ErrorBanner error={error} />
        ) : !result ? (
          <Spinner label="Checking" />
        ) : result.valid ? (
          <div role="status" className="space-y-1 text-sm text-slate-800">
            <p className="text-lg font-semibold text-green-800">Valid transcript</p>
            <p>Student: {result.student_name}</p>
            <p>Issued: {result.issued_at ? new Date(result.issued_at).toLocaleString() : 'Unknown'}</p>
            <p>Student ID: {result.student_id}</p>
            <p>Transcript ID: {result.transcript_id}</p>
            <p>Issuer: {result.issuer}</p>
            <p>Pass mark: {result.pass_mark}</p>
            <p>Credits passed: {result.credits_passed}</p>
            <div className="pt-2">
              <DataTable<VerifiedRow & { index: number }>
                caption="Signed transcript lines"
                rows={(result.rows ?? []).map((r, index) => ({ ...r, index }))}
                rowKey={(r) => `${r.index}|${r.term}|${r.course_code}|${r.score}`}
                columns={[
                  { header: 'Term', cell: (r) => r.term },
                  { header: 'Code', cell: (r) => r.course_code },
                  { header: 'Title', cell: (r) => r.course_title },
                  { header: 'Credits', cell: (r) => r.credits },
                  { header: 'Score', cell: (r) => r.score },
                  { header: 'Result', cell: (r) => (r.passed ? 'Pass' : 'Fail') },
                ]}
              />
            </div>
            <p className="pt-2 font-medium text-slate-900">
              Compare every line with the document; any difference means it was altered.
            </p>
          </div>
        ) : (
          <div role="status" className="space-y-1 text-sm text-slate-800">
            <p className="text-lg font-semibold text-red-800">Not valid</p>
            <p>
              This transcript could not be verified. It may be altered, revoked or not issued by SecureLearn.
            </p>
          </div>
        )}
      </Card>
      <p className="text-center text-sm">
        <Link to="/login" className="text-indigo-700 hover:underline">
          Go to sign in
        </Link>
      </p>
    </div>
  )
}
