import { Ban, CheckCircle2, EyeOff, Layers, PauseCircle, Unlock, type LucideIcon } from 'lucide-react'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import type { AsyncState } from '../../hooks/useAsync'
import { describeError } from '../../lib/policyErrors'
import type { PolicyCounts } from '../../lib/policies'

const CARDS: { key: keyof PolicyCounts; label: string; icon: LucideIcon }[] = [
  { key: 'total', label: 'Total Policies', icon: Layers },
  { key: 'active', label: 'Active Policies', icon: CheckCircle2 },
  { key: 'inactive', label: 'Inactive Policies', icon: PauseCircle },
  { key: 'deny', label: 'DENY Policies', icon: Ban },
  { key: 'mask', label: 'MASK Policies', icon: EyeOff },
  { key: 'allow', label: 'ALLOW Policies', icon: Unlock },
]

/** Counts are the `total` the API reports for each filter (see getPolicyCounts), never the size of a page. */
export default function PolicySummaryCards({ counts, onRetry }: { counts: AsyncState<PolicyCounts>; onRetry: () => void }) {
  if (counts.status === 'error') {
    return (
      <div className="space-y-2" data-testid="summary-error">
        <ErrorNotice title="Could not load the policy totals">{describeError(counts.error).message}</ErrorNotice>
        <button type="button" onClick={onRetry} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return (
    <section aria-label="Policy summary" data-testid="policy-summary-cards" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
      {CARDS.map(({ key, label, icon: Icon }) => (
        <div key={key} data-testid={`card-${key}`} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-slate-500">{label}</p>
            <Icon className="h-4 w-4 text-brand-500" aria-hidden="true" />
          </div>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900">
            {counts.status === 'success' ? counts.data[key] : <Spinner label="…" />}
          </p>
        </div>
      ))}
    </section>
  )
}
