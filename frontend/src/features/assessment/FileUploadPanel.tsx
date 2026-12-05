import { useRef, useState } from 'react'
import { Button, DataTable, EmptyState, ErrorBanner, Spinner } from '@/components/ui'
import { apiDownload, apiUpload } from '@/lib/api'
import type { Paginated } from '@/lib/types'
import { useApiGet } from '@/lib/useApi'
import { useAction } from './hooks'
import { fmtDate, type ScanStatus, type StaffSubmissionFile, type SubmissionFileReceipt } from './types'

/** UX pre-checks only: the server validates the type, content, size and malware status again. */
export const MAX_FILE_BYTES = 10 * 1024 * 1024
export const CANONICAL_TYPE: Record<string, string> = {
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  zip: 'application/zip',
}

/** Returns an error message, or null when the file passes the client-side pre-checks. */
export function checkFile(file: File): string | null {
  const ext = file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : ''
  if (!(ext in CANONICAL_TYPE)) return 'Only PDF, DOCX and ZIP files are accepted.'
  if (file.size === 0) return 'The file is empty.'
  if (file.size > MAX_FILE_BYTES) return 'The file is larger than 10 MB.'
  return null
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

const STATUS_STYLE: Record<ScanStatus, string> = {
  PENDING: 'bg-amber-100 text-amber-900',
  CLEAN: 'bg-green-100 text-green-900',
  INFECTED: 'bg-red-100 text-red-900',
}
const STATUS_TEXT: Record<ScanStatus, string> = {
  PENDING: 'Scan pending',
  CLEAN: 'Clean',
  INFECTED: 'Quarantined',
}

export function StatusBadge({ status }: { status: ScanStatus }) {
  return <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[status]}`}>{STATUS_TEXT[status]}</span>
}

function downloadPath(id: string): string {
  return `/assessment/submission-files/${id}/download/`
}

function Receipt({ file }: { file: SubmissionFileReceipt }) {
  return (
    <div className="space-y-1 rounded-md border border-green-200 bg-green-50 p-3 text-sm" role="status">
      <p className="font-medium text-green-900">Upload received</p>
      <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-slate-800">
        <dt className="text-slate-600">File</dt>
        <dd>{file.original_filename}</dd>
        <dt className="text-slate-600">Size</dt>
        <dd>{formatBytes(file.size_bytes)}</dd>
        <dt className="text-slate-600">SHA-256</dt>
        <dd><code className="break-all font-mono text-xs">{file.sha256}</code></dd>
        <dt className="text-slate-600">Received (server time)</dt>
        <dd>{fmtDate(file.received_at)}{file.is_late ? ' (LATE)' : ''}</dd>
        <dt className="text-slate-600">Antivirus</dt>
        <dd><StatusBadge status={file.scan_status} /></dd>
      </dl>
    </div>
  )
}

/** Student: upload a coursework file, see the receipt and the list of own files. No polling (it would defeat the idle timeout). */
export function FileUploadPanel({ assignmentId }: { assignmentId: string }) {
  const input = useRef<HTMLInputElement>(null)
  const [chosen, setChosen] = useState<File | null>(null)
  const [clientError, setClientError] = useState<string | null>(null)
  const [receipt, setReceipt] = useState<SubmissionFileReceipt | null>(null)
  const mine = useApiGet<SubmissionFileReceipt[]>(`/assessment/assignments/${assignmentId}/files/mine/`)
  const upload = useAction()
  const download = useAction()

  const onPick = (file: File | null) => {
    setReceipt(null)
    const problem = file ? checkFile(file) : null
    setClientError(problem)
    setChosen(file && !problem ? file : null)
  }

  const send = async () => {
    if (!chosen) return
    const ext = chosen.name.split('.').pop()!.toLowerCase()
    const form = new FormData()
    // The declared type is set from the extension so OS MIME quirks do not matter; the server still checks everything.
    form.append('file', new File([chosen], chosen.name, { type: CANONICAL_TYPE[ext] }))
    let created: SubmissionFileReceipt | null = null
    const ok = await upload.run(async () => {
      created = await apiUpload<SubmissionFileReceipt>(`/assessment/assignments/${assignmentId}/files/`, form)
    })
    if (ok && created) {
      setReceipt(created)
      setChosen(null)
      if (input.current) input.current.value = ''
      mine.reload()
    }
  }

  const files = mine.data ?? []
  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <label className="block text-sm font-medium text-slate-800" htmlFor={`file-${assignmentId}`}>
          Upload a coursework file (PDF, DOCX or ZIP, up to 10 MB)
        </label>
        <input
          ref={input}
          id={`file-${assignmentId}`}
          type="file"
          accept=".pdf,.docx,.zip"
          className="block w-full text-sm text-slate-800"
          onChange={(e) => onPick(e.target.files?.[0] ?? null)}
        />
        {clientError && <p role="alert" className="text-sm text-red-700">{clientError}</p>}
        <ErrorBanner error={upload.error} />
        <Button onClick={send} disabled={!chosen || upload.busy}>{upload.busy ? 'Uploading' : 'Upload file'}</Button>
        <p className="text-xs text-slate-600">
          Your file is scanned for malware before it can be downloaded. Up to 5 files per assignment.
        </p>
      </div>
      {receipt && <Receipt file={receipt} />}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">Your uploaded files</h3>
          <Button variant="secondary" onClick={mine.reload} disabled={mine.loading}>Refresh status</Button>
        </div>
        <ErrorBanner error={mine.error} />
        <ErrorBanner error={download.error} />
        {mine.loading && !mine.data && <Spinner />}
        {mine.data && files.length === 0 && <EmptyState title="No files uploaded yet" />}
        {files.length > 0 && (
          <DataTable
            caption="Your uploaded files"
            rows={files}
            rowKey={(f) => f.id}
            columns={[
              { header: 'File', cell: (f) => f.original_filename },
              { header: 'Size', cell: (f) => formatBytes(f.size_bytes) },
              { header: 'Received', cell: (f) => `${fmtDate(f.received_at)}${f.is_late ? ' (late)' : ''}` },
              { header: 'Status', cell: (f) => <StatusBadge status={f.scan_status} /> },
              {
                header: 'Download',
                cell: (f) => (
                  <Button
                    variant="secondary"
                    disabled={f.scan_status !== 'CLEAN' || download.busy}
                    onClick={() => void download.run(() => apiDownload(downloadPath(f.id)))}
                  >
                    Download
                  </Button>
                ),
              },
            ]}
          />
        )}
      </div>
    </div>
  )
}

function CopyHash({ hash }: { hash: string }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(hash)
      setCopied(true)
    } catch {
      setCopied(false) // clipboard blocked: the full hash is still in the title attribute
    }
  }
  return (
    <span className="inline-flex items-center gap-2">
      <code className="font-mono text-xs" title={hash}>{hash.slice(0, 12)}</code>
      <Button variant="secondary" className="px-2 py-1 text-xs" onClick={() => void copy()} aria-label={`Copy SHA-256 ${hash.slice(0, 12)}`}>
        {copied ? 'Copied' : 'Copy'}
      </Button>
    </span>
  )
}

/** Staff: the files of every student in scope, with a download that is enabled only for CLEAN files. */
export function StaffFilesTable({ assignmentId }: { assignmentId: string }) {
  const { data, error, loading } = useApiGet<Paginated<StaffSubmissionFile>>(
    `/assessment/assignments/${assignmentId}/files/`, { query: { page_size: 100 } })
  const download = useAction()
  return (
    <div className="space-y-2">
      <h2 className="text-lg font-semibold text-slate-900">Files</h2>
      <ErrorBanner error={error} />
      <ErrorBanner error={download.error} />
      {loading && <Spinner />}
      {data && data.results.length === 0 && <EmptyState title="No files uploaded yet" />}
      {data && data.results.length > 0 && (
        <DataTable
          caption="Uploaded files"
          rows={data.results}
          rowKey={(f) => f.id}
          columns={[
            { header: 'Student', cell: (f) => f.student.full_name },
            { header: 'File', cell: (f) => f.original_filename },
            { header: 'Size', cell: (f) => formatBytes(f.size_bytes) },
            { header: 'Received', cell: (f) => fmtDate(f.received_at) },
            { header: 'Late', cell: (f) => (f.is_late ? 'Late' : 'On time') },
            { header: 'Status', cell: (f) => <StatusBadge status={f.scan_status} /> },
            { header: 'SHA-256', cell: (f) => <CopyHash hash={f.sha256} /> },
            {
              header: 'Download',
              cell: (f) => (
                <Button
                  variant="secondary"
                  disabled={f.scan_status !== 'CLEAN' || download.busy}
                  onClick={() => void download.run(() => apiDownload(downloadPath(f.id)))}
                >
                  Download
                </Button>
              ),
            },
          ]}
        />
      )}
    </div>
  )
}

