import { useState } from 'react'
import { EmptyState, Spinner } from '../ui/Feedback'
import PolicyErrorNotice from '../policies/PolicyErrorNotice'
import { SemanticsBadge } from './Badges'
import { useAsync } from '../../hooks/useAsync'
import { describeRiskError, formatTime, listRiskPolicyHistory } from '../../lib/riskPolicies'

const PAGE_SIZE = 10

/** The append-only change history (who did what, when, why). Read-only; `policyId` narrows it to one version. */
export default function HistoryPanel({ policyId, reloadKey = 0 }: { policyId?: number; reloadKey?: number }) {
  const [page, setPage] = useState(1)
  const [state, reload] = useAsync((signal) => listRiskPolicyHistory(policyId, page, PAGE_SIZE, signal), `risk-history:${policyId ?? 'all'}:${page}:${reloadKey}`)

  if (state.status === 'loading' || state.status === 'idle') return <Spinner label="Loading change history…" />
  if (state.status === 'error') {
    return (
      <div className="space-y-2">
        <PolicyErrorNotice error={describeRiskError(state.error)} />
        <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  const { items, total } = state.data
  if (total === 0) return <EmptyState title="No changes recorded yet" />
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  return (
    <div data-testid="risk-history" className="space-y-2">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[40rem] text-left text-sm">
          <thead className="text-xs text-slate-500">
            <tr>
              <th className="py-1 pr-3 font-medium">When</th>
              <th className="py-1 pr-3 font-medium">Version</th>
              <th className="py-1 pr-3 font-medium">Semantics</th>
              <th className="py-1 pr-3 font-medium">Action</th>
              <th className="py-1 pr-3 font-medium">By</th>
              <th className="py-1 pr-3 font-medium">Summary and reason</th>
            </tr>
          </thead>
          <tbody>
            {items.map((h) => (
              <tr key={h.id} className="border-t border-slate-100 align-top">
                <td className="whitespace-nowrap py-1.5 pr-3 text-xs text-slate-600">{formatTime(h.occurred_at)}</td>
                <td className="py-1.5 pr-3 font-mono text-xs">{h.policy_version}</td>
                <td className="py-1.5 pr-3 text-xs" data-testid={`history-semantics-${h.id}`}>
                  {h.scoring_semantics === null ? '—' : <SemanticsBadge value={h.scoring_semantics} />}
                </td>
                <td className="py-1.5 pr-3 text-xs font-semibold">{h.action}</td>
                <td className="py-1.5 pr-3 text-xs">{h.actor}</td>
                <td className="py-1.5 pr-3 text-xs text-slate-700">
                  {h.summary}
                  <span className="block text-slate-500">Reason: {h.reason}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pages > 1 && (
        <div className="flex items-center justify-between text-xs text-slate-600">
          <span>
            Page {page} of {pages} · {total} entries
          </span>
          <span className="flex gap-2">
            <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)} className="rounded border border-slate-300 px-2 py-1 disabled:opacity-40">
              Previous
            </button>
            <button type="button" disabled={page >= pages} onClick={() => setPage(page + 1)} className="rounded border border-slate-300 px-2 py-1 disabled:opacity-40">
              Next
            </button>
          </span>
        </div>
      )}
    </div>
  )
}
