import { useState, type FormEvent } from 'react'
import { ActionBadge, AsyncBoundary, LevelBadge, NoData, Pager, Panel, control } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import {
  ACTIONS,
  ACTION_LABEL,
  DEFAULT_PAGE_SIZE,
  EMPTY_ENFORCEMENT_FILTERS,
  LEVELS,
  dash,
  getEnforcement,
  isFiltered,
  type EnforcementFilters,
  type PeriodSelection,
  type Scope,
} from '../../lib/riskMonitoring'

interface Props {
  scope: Scope
  period: PeriodSelection
  refreshKey: number
}

/** Adaptive-enforcement decisions (Phase 4C.3) as recorded in the audit log. `scope="me"` shows only the caller's own. */
export default function EnforcementHistory({ scope, period, refreshKey }: Props) {
  const [applied, setApplied] = useState<EnforcementFilters>(EMPTY_ENFORCEMENT_FILTERS)
  const [draft, setDraft] = useState<EnforcementFilters>(EMPTY_ENFORCEMENT_FILTERS)
  const [page, setPage] = useState(1)
  const [state, reload] = useAsync(
    (signal) => getEnforcement(scope, period, applied, page, DEFAULT_PAGE_SIZE, signal),
    `enforcement:${scope}:${JSON.stringify(period)}:${JSON.stringify(applied)}:${page}:${refreshKey}`,
  )
  const set = <K extends keyof EnforcementFilters>(k: K, v: EnforcementFilters[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const filtered = isFiltered(applied, EMPTY_ENFORCEMENT_FILTERS)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setApplied({ ...draft, username: draft.username.trim(), connection_name: draft.connection_name.trim() })
    setPage(1)
  }
  const reset = () => {
    setDraft(EMPTY_ENFORCEMENT_FILTERS)
    setApplied(EMPTY_ENFORCEMENT_FILTERS)
    setPage(1)
  }

  return (
    <Panel
      title="Enforcement history"
      description="Blocks, full-mask restrictions and fail-closed refusals. Decisions at LOW risk change nothing and are not recorded."
      testId="enforcement-history"
    >
      <form onSubmit={submit} aria-label="Enforcement filters" className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <label className="text-xs font-medium text-slate-500">
          Risk level
          <select aria-label="Enforcement risk level" className={control} value={draft.risk_level} onChange={(e) => set('risk_level', e.target.value as EnforcementFilters['risk_level'])}>
            <option value="">All</option>
            {LEVELS.map((l) => <option key={l} value={l}>{l}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Decision
          <select aria-label="Enforcement action" className={control} value={draft.action} onChange={(e) => set('action', e.target.value as EnforcementFilters['action'])}>
            <option value="">All</option>
            {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
          </select>
        </label>
        {scope === 'all' && (
          <label className="text-xs font-medium text-slate-500">
            Username
            <input aria-label="Enforcement username" className={control} maxLength={64} value={draft.username} onChange={(e) => set('username', e.target.value)} placeholder="Contains…" />
          </label>
        )}
        <label className="text-xs font-medium text-slate-500">
          Connection
          <input aria-label="Enforcement connection" className={control} maxLength={64} value={draft.connection_name} onChange={(e) => set('connection_name', e.target.value)} placeholder="Exact name" />
        </label>
        <div className="flex items-end gap-3">
          <button type="submit" className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700">Apply</button>
          <button type="button" onClick={reset} disabled={!filtered && !isFiltered(draft, EMPTY_ENFORCEMENT_FILTERS)} className="text-sm font-medium text-brand-700 hover:underline disabled:opacity-40 disabled:no-underline">
            Reset
          </button>
        </div>
      </form>

      <AsyncBoundary
        state={state}
        onRetry={reload}
        loadingLabel="Loading enforcement history…"
        testId="enforcement-history"
        isEmpty={(d) => d.items.length === 0}
        empty={<NoData title={filtered ? 'No decisions match these filters' : 'No enforcement decisions in this period'}>{filtered ? 'Change or reset the filters.' : undefined}</NoData>}
      >
        {(data) => (
          <>
            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="enforcement-table">
                <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Time</th>
                    <th className="px-3 py-2">User</th>
                    <th className="px-3 py-2">Risk level</th>
                    <th className="px-3 py-2 text-right">Score</th>
                    <th className="px-3 py-2">Decision</th>
                    <th className="px-3 py-2">Outcome</th>
                    <th className="px-3 py-2">Reason</th>
                    <th className="px-3 py-2">Execution ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((d) => (
                    <tr key={d.execution_id} data-testid={`enforcement-row-${d.execution_id}`} className="align-top hover:bg-slate-50/60">
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{formatTimestamp(d.occurred_at)}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-800">{d.username} <span className="text-xs text-slate-400">({d.role})</span></td>
                      <td className="px-3 py-2"><LevelBadge level={d.risk_level} /></td>
                      <td className="px-3 py-2 text-right tabular-nums text-slate-700">{dash(d.risk_score)}</td>
                      <td className="px-3 py-2"><ActionBadge action={d.action} /></td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-700">{d.outcome === 'ALLOWED' ? 'Allowed' : d.outcome === 'BLOCKED' ? 'Blocked' : 'Refused'}</td>
                      <td className="min-w-48 px-3 py-2 text-xs text-slate-600">{d.reason}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-600">{d.execution_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={data.page} totalPages={data.total_pages} total={data.total} noun="decision" onPage={setPage} testId="enforcement-count" />
          </>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
