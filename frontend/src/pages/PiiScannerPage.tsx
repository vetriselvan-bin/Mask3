import { useState, type FormEvent } from 'react'
import { Play, RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import { EmptyState, ErrorNotice, Spinner, SuccessNotice } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import ScanHistory from '../components/scanner/ScanHistory'
import ScanSummary from '../components/scanner/ScanSummary'
import ResultsTable from '../components/scanner/ResultsTable'
import { useAsync } from '../hooks/useAsync'
import { useScanProgress } from '../hooks/useScanProgress'
import { ApiError } from '../lib/api'
import { listConnections } from '../lib/connections'
import { DEFAULT_SAMPLE_SIZE, MAX_SAMPLE_SIZE, listScans, startScan, type ScanRun } from '../lib/scans'

function parseSampleSize(text: string): number | null {
  if (!/^\d+$/.test(text.trim())) return null
  const n = Number(text.trim())
  return n >= 1 && n <= MAX_SAMPLE_SIZE ? n : null
}

export default function PiiScannerPage() {
  const [connections, reloadConnections] = useAsync((signal) => listConnections(signal), 'connections')
  const [chosen, setChosen] = useState<string | null>(null)
  const [sampleText, setSampleText] = useState(String(DEFAULT_SAMPLE_SIZE))
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const [signInRequired, setSignInRequired] = useState(false)
  const [activeScanId, setActiveScanId] = useState<string | null>(null)
  const [viewPick, setViewPick] = useState<{ connection: string; scanId: string } | null>(null)

  const connection =
    chosen ?? (connections.status === 'success' ? (connections.data.items[0]?.name ?? null) : null)
  const [history, reloadHistory] = useAsync(
    (signal) => listScans(connection ?? undefined, 1, 10, signal),
    connection ? `history:${connection}` : null,
  )

  const progress = useScanProgress(activeScanId, (scan: ScanRun) => {
    if (scan.status === 'completed') setViewPick({ connection: scan.connection_name, scanId: scan.scan_id })
    reloadHistory()
  })
  const liveScan = progress?.scan ?? null
  const running = starting || liveScan?.status === 'running'

  const listUnauthorized =
    (connections.status === 'error' && connections.error instanceof ApiError && connections.error.status === 401) ||
    (history.status === 'error' && history.error instanceof ApiError && history.error.status === 401)

  const items = history.status === 'success' ? history.data.items : []
  const latestCompleted = items.find((s) => s.status === 'completed') ?? null
  const viewedId = viewPick && viewPick.connection === connection ? viewPick.scanId : (latestCompleted?.scan_id ?? null)
  const viewedScan = items.find((s) => s.scan_id === viewedId) ?? (liveScan?.scan_id === viewedId ? liveScan : null)

  const sampleSize = parseSampleSize(sampleText)

  const onStart = async (e: FormEvent) => {
    e.preventDefault()
    if (!connection || sampleSize === null || running) return
    setStarting(true)
    setStartError(null)
    try {
      const scan = await startScan(connection, sampleSize)
      setActiveScanId(scan.scan_id)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setSignInRequired(true)
      setStartError(err instanceof Error ? err.message : 'The scan could not be started.')
    } finally {
      setStarting(false)
    }
  }

  const tokenSaved = () => {
    setSignInRequired(false)
    setStartError(null)
    reloadConnections()
    reloadHistory()
  }

  return (
    <div data-testid="page-pii-scanner" className="space-y-6">
      <PageHeader
        title="PII Scanner"
        description="Finds personal and financially confidential columns from column names, declared types, a small bounded sample of values and context. Sampled values are analysed in memory only: they are never stored, logged or shown."
        actions={
          <button
            type="button"
            onClick={() => {
              reloadConnections()
              reloadHistory()
            }}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {(listUnauthorized || signInRequired) && (
        <AccessTokenPanel
          reason={
            signInRequired
              ? 'Your session is missing or has expired. Sign in again to continue.'
              : 'The backend requires authentication to read scans.'
          }
          onSaved={tokenSaved}
        />
      )}

      {connections.status === 'loading' && <Spinner label="Loading connections…" />}
      {connections.status === 'error' && !listUnauthorized && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load connections">{connections.error.message}</ErrorNotice>
          <button type="button" onClick={reloadConnections} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {connections.status === 'success' && connections.data.items.length === 0 && (
        <EmptyState title="No connections registered">
          Initialise the metadata database (scripts/init_meta_db.py) to register the target databases.
        </EmptyState>
      )}

      {connections.status === 'success' && connections.data.items.length > 0 && (
        <form
          onSubmit={(e) => void onStart(e)}
          className="flex flex-wrap items-end gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
          data-testid="scan-controls"
        >
          <label className="text-sm font-medium text-slate-700">
            Connection
            <select
              aria-label="Connection"
              value={connection ?? ''}
              onChange={(e) => setChosen(e.target.value)}
              disabled={running}
              className="mt-1 block min-w-64 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500"
            >
              {connections.data.items.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.display_name}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm font-medium text-slate-700">
            Rows sampled per table
            <input
              aria-label="Rows sampled per table"
              inputMode="numeric"
              value={sampleText}
              onChange={(e) => setSampleText(e.target.value)}
              disabled={running}
              aria-invalid={sampleSize === null}
              className="mt-1 block w-32 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 aria-[invalid=true]:border-red-400"
            />
          </label>
          <button
            type="submit"
            disabled={running || sampleSize === null || !connection}
            className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {running ? 'Scanning…' : 'Start scan'}
          </button>
          {sampleSize === null && (
            <p role="alert" className="basis-full text-xs text-red-700">
              Enter a whole number between 1 and {MAX_SAMPLE_SIZE}.
            </p>
          )}
        </form>
      )}

      {startError && <ErrorNotice title="The scan could not be started">{startError}</ErrorNotice>}

      {progress?.error && <ErrorNotice title="Could not read the scan status">{progress.error.message}</ErrorNotice>}
      {liveScan?.status === 'running' && (
        <div data-testid="scan-progress" className="space-y-1 rounded-xl border border-slate-200 bg-white p-4">
          <p className="text-sm font-medium text-slate-800">
            Scanning… {liveScan.tables_scanned}
            {liveScan.tables_total !== null ? ` of ${liveScan.tables_total}` : ''} tables ({liveScan.columns_scanned} columns)
          </p>
          <div
            role="progressbar"
            aria-label="Scan progress"
            aria-valuemin={0}
            aria-valuemax={liveScan.tables_total ?? 0}
            aria-valuenow={liveScan.tables_scanned}
            className="h-2 overflow-hidden rounded-full bg-slate-100"
          >
            <div
              className="h-full bg-brand-600 transition-all"
              style={{
                width: `${liveScan.tables_total ? Math.round((100 * liveScan.tables_scanned) / liveScan.tables_total) : 5}%`,
              }}
            />
          </div>
        </div>
      )}
      {liveScan?.status === 'completed' && (
        <SuccessNotice>
          Scan completed: {liveScan.columns_scanned} columns in {liveScan.tables_scanned} tables, {liveScan.sensitive_columns_found}{' '}
          flagged.
        </SuccessNotice>
      )}
      {liveScan?.status === 'failed' && (
        <ErrorNotice title="The scan failed">{liveScan.error_summary ?? 'The scan did not complete.'}</ErrorNotice>
      )}

      {viewedScan && <ScanSummary scan={viewedScan} />}
      {viewedId && <ResultsTable key={viewedId} scanId={viewedId} />}
      {connection && history.status === 'success' && items.length > 0 && !viewedId && (
        <EmptyState title="No completed scan yet">Results appear here once a scan has completed.</EmptyState>
      )}

      {connection && (
        <ScanHistory
          history={history}
          viewedScanId={viewedId}
          onView={(scanId) => setViewPick({ connection, scanId })}
          onRetry={reloadHistory}
        />
      )}
    </div>
  )
}
