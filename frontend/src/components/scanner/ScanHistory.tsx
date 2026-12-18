import { EmptyState, ErrorNotice, Spinner } from '../ui/Feedback'
import { ScanStatusBadge } from './Badges'
import type { AsyncState } from '../../hooks/useAsync'
import { formatTimestamp, type ScanList } from '../../lib/scans'

interface ScanHistoryProps {
  history: AsyncState<ScanList>
  viewedScanId: string | null
  onView: (scanId: string) => void
  onRetry: () => void
}

export default function ScanHistory({ history, viewedScanId, onView, onRetry }: ScanHistoryProps) {
  return (
    <section aria-label="Scan history" className="space-y-3" data-testid="scan-history">
      <h3 className="text-base font-semibold text-slate-900">Scan history</h3>
      {history.status === 'loading' && <Spinner label="Loading scan history…" />}
      {history.status === 'error' && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load the scan history">{history.error.message}</ErrorNotice>
          <button type="button" onClick={onRetry} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {history.status === 'success' && history.data.items.length === 0 && (
        <EmptyState title="No scans yet">Start a scan to classify the columns of this database.</EmptyState>
      )}
      {history.status === 'success' && history.data.items.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                {['Started', 'Status', 'Schema', 'Tables', 'Columns', 'Sensitive', 'High', 'Medium', 'Low', 'Sample', ''].map((h, i) => (
                  <th key={i} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {history.data.items.map((s) => (
                <tr key={s.scan_id} data-testid={`scan-${s.scan_id}`} className={s.scan_id === viewedScanId ? 'bg-brand-50/40' : ''}>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-700">{formatTimestamp(s.started_at)}</td>
                  <td className="px-3 py-2">
                    <ScanStatusBadge value={s.status} />
                    {s.status === 'failed' && s.error_summary && <p className="mt-1 text-xs text-red-700">{s.error_summary}</p>}
                  </td>
                  <td className="px-3 py-2 text-slate-600">{s.schema_name}</td>
                  <td className="px-3 py-2 tabular-nums">{s.tables_scanned}</td>
                  <td className="px-3 py-2 tabular-nums">{s.columns_scanned}</td>
                  <td className="px-3 py-2 tabular-nums">{s.sensitive_columns_found}</td>
                  <td className="px-3 py-2 tabular-nums">{s.high_confidence_count}</td>
                  <td className="px-3 py-2 tabular-nums">{s.medium_confidence_count}</td>
                  <td className="px-3 py-2 tabular-nums">{s.low_confidence_count}</td>
                  <td className="px-3 py-2 tabular-nums">{s.sample_size}</td>
                  <td className="px-3 py-2">
                    {s.status === 'completed' && (
                      <button
                        type="button"
                        onClick={() => onView(s.scan_id)}
                        disabled={s.scan_id === viewedScanId}
                        className="text-sm font-medium text-brand-700 hover:underline disabled:cursor-default disabled:text-slate-400 disabled:no-underline"
                      >
                        {s.scan_id === viewedScanId ? 'Viewing' : 'View results'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
