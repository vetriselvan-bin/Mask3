import { useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import { EmptyState, ErrorNotice, Spinner } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import ResultsTable from '../components/scanner/ResultsTable'
import ScanSummary from '../components/scanner/ScanSummary'
import { useAsync } from '../hooks/useAsync'
import { ApiError } from '../lib/api'
import { listConnections } from '../lib/connections'
import { listScans, type Classification } from '../lib/scans'

const selectClass =
  'rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500'

/**
 * Admin view of column tags from the latest completed scan. Reuses scanner APIs and ResultsTable — no second
 * detection engine. Column-level results require Admin on the backend.
 */
export default function SensitiveColumnsPage() {
  const [connections, reloadConnections] = useAsync((signal) => listConnections(signal), 'sensitive-connections')
  const [chosen, setChosen] = useState<string | null>(null)
  const [initialClassification, setInitialClassification] = useState<Classification | ''>('PII_HIGH')

  const connection =
    chosen ?? (connections.status === 'success' ? (connections.data.items[0]?.name ?? null) : null)
  const [history, reloadHistory] = useAsync(
    (signal) => listScans(connection ?? undefined, 1, 10, signal),
    connection ? `sensitive-history:${connection}` : null,
  )

  const unauthorized =
    (connections.status === 'error' && connections.error instanceof ApiError && connections.error.status === 401) ||
    (history.status === 'error' && history.error instanceof ApiError && history.error.status === 401)

  const items = history.status === 'success' ? history.data.items : []
  const latestCompleted = items.find((s) => s.status === 'completed') ?? null

  const refresh = () => {
    reloadConnections()
    reloadHistory()
  }

  const onSignedIn = () => {
    reloadConnections()
    reloadHistory()
  }

  return (
    <div data-testid="page-sensitive-columns" className="space-y-6">
      <PageHeader
        title="Sensitive Columns"
        description="Column tags from the PII Scanner (names, classifications, confidence and reasons only — never sampled values). Filter by sensitivity and table. Admin access is required to load results."
        actions={
          <button
            type="button"
            onClick={refresh}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {unauthorized && (
        <AccessTokenPanel reason="Sensitive Columns needs an Admin sign-in to load scan results." onSaved={onSignedIn} />
      )}

      {connections.status === 'loading' && <Spinner label="Loading connections…" />}
      {connections.status === 'error' && !unauthorized && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load connections">{connections.error.message}</ErrorNotice>
          <button type="button" onClick={reloadConnections} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}

      {connections.status === 'success' && connections.data.items.length === 0 && (
        <EmptyState title="No database connections">Register a target database under Database Connections first.</EmptyState>
      )}

      {connections.status === 'success' && connections.data.items.length > 0 && (
        <div className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <label className="text-xs font-medium text-slate-500">
            Connection
            <select
              aria-label="Connection"
              className={`${selectClass} mt-1 block min-w-56`}
              value={connection ?? ''}
              onChange={(e) => setChosen(e.target.value)}
            >
              {connections.data.items.map((c) => (
                <option key={c.name} value={c.name}>
                  {c.display_name}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs font-medium text-slate-500">
            Default classification filter
            <select
              aria-label="Default classification filter"
              className={`${selectClass} mt-1 block`}
              value={initialClassification}
              onChange={(e) => setInitialClassification(e.target.value as Classification | '')}
            >
              <option value="PII_HIGH">PII (high)</option>
              <option value="FINANCIAL_CONFIDENTIAL">Financial confidential</option>
              <option value="REVIEW_REQUIRED">Review required</option>
              <option value="">All (including non-sensitive)</option>
            </select>
          </label>
          <p className="text-xs text-slate-500">
            Need a new scan? Use the{' '}
            <Link to="/scanner" className="font-medium text-brand-700 hover:underline">
              PII Scanner
            </Link>
            .
          </p>
        </div>
      )}

      {connection && (history.status === 'loading' || history.status === 'idle') && (
        <Spinner label="Loading scan history…" />
      )}
      {history.status === 'error' && !unauthorized && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load scan history">{history.error.message}</ErrorNotice>
          <button type="button" onClick={reloadHistory} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {history.status === 'success' && !latestCompleted && (
        <EmptyState title="No completed scan for this connection">
          Start a scan on the{' '}
          <Link to="/scanner" className="font-medium text-brand-700 hover:underline">
            PII Scanner
          </Link>{' '}
          page, then return here.
        </EmptyState>
      )}

      {latestCompleted && (
        <>
          <ScanSummary scan={latestCompleted} />
          <ResultsTable
            key={`${latestCompleted.scan_id}:${initialClassification}`}
            scanId={latestCompleted.scan_id}
            initialClassification={initialClassification}
          />
        </>
      )}
    </div>
  )
}
