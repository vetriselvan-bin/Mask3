import { useState, type FormEvent } from 'react'
import { AsyncBoundary, LevelBadge, NoData, Pager, Panel, control } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import {
  DEFAULT_PAGE_SIZE,
  EMPTY_LEADERBOARD,
  LEVELS,
  ROLES,
  dash,
  getLeaderboard,
  isFiltered,
  type LeaderboardFilters,
} from '../../lib/riskMonitoring'

const SORTS: { value: LeaderboardFilters['sort']; label: string }[] = [
  { value: 'score', label: 'Risk score' },
  { value: 'username', label: 'Username' },
  { value: 'last_activity', label: 'Last activity' },
  { value: 'events', label: 'Eligible events' },
]

/** Admin-only (the API answers 403 to anyone else; the parent does not render this for non-admins). */
export default function Leaderboard({ onOpenUser, refreshKey }: { onOpenUser: (userId: number) => void; refreshKey: number }) {
  const [applied, setApplied] = useState<LeaderboardFilters>(EMPTY_LEADERBOARD)
  const [draft, setDraft] = useState<LeaderboardFilters>(EMPTY_LEADERBOARD)
  const [page, setPage] = useState(1)
  const [state, reload] = useAsync(
    (signal) => getLeaderboard(applied, page, DEFAULT_PAGE_SIZE, signal),
    `leaderboard:${JSON.stringify(applied)}:${page}:${refreshKey}`,
  )
  const set = <K extends keyof LeaderboardFilters>(k: K, v: LeaderboardFilters[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const filtered = isFiltered(applied, EMPTY_LEADERBOARD)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setApplied({ ...draft, username: draft.username.trim() })
    setPage(1)
  }
  const reset = () => {
    setDraft(EMPTY_LEADERBOARD)
    setApplied(EMPTY_LEADERBOARD)
    setPage(1)
  }

  return (
    <Panel title="Risk leaderboard" description="Current score and level of every monitored user (from the backend scoring service)" testId="leaderboard">
      <form onSubmit={submit} aria-label="Leaderboard filters" className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
        <label className="text-xs font-medium text-slate-500 lg:col-span-2">
          Username
          <input aria-label="Leaderboard username" className={control} maxLength={64} value={draft.username} onChange={(e) => set('username', e.target.value)} placeholder="Contains…" />
        </label>
        <label className="text-xs font-medium text-slate-500">
          Risk level
          <select aria-label="Leaderboard risk level" className={control} value={draft.risk_level} onChange={(e) => set('risk_level', e.target.value as LeaderboardFilters['risk_level'])}>
            <option value="">All</option>
            {LEVELS.map((l) => <option key={l} value={l}>{l}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Role
          <select aria-label="Leaderboard role" className={control} value={draft.role} onChange={(e) => set('role', e.target.value as LeaderboardFilters['role'])}>
            <option value="">All</option>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Sort by
          <select aria-label="Leaderboard sort" className={control} value={draft.sort} onChange={(e) => set('sort', e.target.value as LeaderboardFilters['sort'])}>
            {SORTS.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Order
          <select aria-label="Leaderboard order" className={control} value={draft.order} onChange={(e) => set('order', e.target.value as LeaderboardFilters['order'])}>
            <option value="desc">Highest first</option>
            <option value="asc">Lowest first</option>
          </select>
        </label>
        <div className="flex items-center gap-3 sm:col-span-2 lg:col-span-6">
          <button type="submit" className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700">Apply</button>
          <button type="button" onClick={reset} disabled={!filtered && !isFiltered(draft, EMPTY_LEADERBOARD)} className="text-sm font-medium text-brand-700 hover:underline disabled:opacity-40 disabled:no-underline">
            Reset
          </button>
        </div>
      </form>

      <AsyncBoundary
        state={state}
        onRetry={reload}
        loadingLabel="Loading leaderboard…"
        testId="leaderboard"
        isEmpty={(d) => d.items.length === 0}
        empty={<NoData title={filtered ? 'No users match these filters' : 'No monitored users'}>{filtered ? 'Change or reset the filters.' : undefined}</NoData>}
      >
        {(data) => (
          <>
            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="leaderboard-table">
                <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">#</th>
                    <th className="px-3 py-2">Username</th>
                    <th className="px-3 py-2">Role</th>
                    <th className="px-3 py-2 text-right">Risk score</th>
                    <th className="px-3 py-2">Risk level</th>
                    <th className="px-3 py-2">Last activity</th>
                    <th className="px-3 py-2 text-right">Eligible events</th>
                    <th className="px-3 py-2"><span className="sr-only">Details</span></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((u, i) => (
                    <tr key={u.user_id} data-testid={`leaderboard-row-${u.username}`} className="align-middle hover:bg-slate-50/60">
                      <td className="px-3 py-2 text-slate-500">{(data.page - 1) * data.page_size + i + 1}</td>
                      <th scope="row" className="whitespace-nowrap px-3 py-2 text-left font-medium text-slate-900">{u.username}</th>
                      <td className="px-3 py-2 text-slate-700">{dash(u.role)}</td>
                      <td className="px-3 py-2 text-right font-semibold tabular-nums text-slate-900">{u.risk_score}</td>
                      <td className="px-3 py-2"><LevelBadge level={u.risk_level} /></td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{u.last_activity_at ? formatTimestamp(u.last_activity_at) : 'No recent activity'}</td>
                      <td className="px-3 py-2 text-right tabular-nums text-slate-700">{u.eligible_events}</td>
                      <td className="px-3 py-2 text-right">
                        <button type="button" onClick={() => onOpenUser(u.user_id)} aria-label={`View risk details for ${u.username}`} className="text-sm font-medium text-brand-700 hover:underline">
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={data.page} totalPages={data.total_pages} total={data.total} noun="user" onPage={setPage} testId="leaderboard-count" />
          </>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
