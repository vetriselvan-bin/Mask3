import { Activity, CheckCircle2, EyeOff, Timer, XCircle, type LucideIcon } from 'lucide-react'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import type { AsyncState } from '../../hooks/useAsync'
import { describeAuditError, formatAverage, type AuditStats } from '../../lib/audit'

const CARDS: { key: string; label: string; icon: LucideIcon; value: (s: AuditStats) => string | number }[] = [
  { key: 'total', label: 'Total Executions', icon: Activity, value: (s) => s.total_executions },
  { key: 'successful', label: 'Successful', icon: CheckCircle2, value: (s) => s.successful_executions },
  { key: 'failed', label: 'Failed', icon: XCircle, value: (s) => s.failed_executions },
  { key: 'masked', label: 'Total Masked Columns', icon: EyeOff, value: (s) => s.total_masked_columns },
  { key: 'duration', label: 'Average Duration', icon: Timer, value: (s) => formatAverage(s.average_duration_ms) },
]

interface Props {
  stats: AsyncState<AuditStats>
  /** The totals follow the applied filters; say so, so a filtered number is never mistaken for the overall one. */
  filtered: boolean
  onRetry: () => void
}

/** Every number is calculated by the API from the stored audit records, never from the rows on screen. */
export default function AuditSummaryCards({ stats, filtered, onRetry }: Props) {
  if (stats.status === 'error') {
    return (
      <div className="space-y-2" data-testid="audit-summary-error">
        <ErrorNotice title="Could not load the audit totals">{describeAuditError(stats.error).message}</ErrorNotice>
        <button type="button" onClick={onRetry} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return (
    <section aria-label="Audit summary" data-testid="audit-summary-cards" className="space-y-2">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {CARDS.map(({ key, label, icon: Icon, value }) => (
          <div key={key} data-testid={`audit-card-${key}`} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <div className="flex items-center justify-between">
              <p className="text-xs font-medium text-slate-500">{label}</p>
              <Icon className="h-4 w-4 text-brand-500" aria-hidden="true" />
            </div>
            <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900">
              {stats.status === 'success' ? value(stats.data) : <Spinner label="…" />}
            </p>
          </div>
        ))}
      </div>
      {filtered && <p className="text-xs text-slate-500">Totals reflect the filters currently applied.</p>}
    </section>
  )
}
