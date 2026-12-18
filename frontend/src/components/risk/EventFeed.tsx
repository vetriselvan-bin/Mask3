import { useState, type FormEvent } from 'react'
import { AsyncBoundary, NoData, Pager, Panel, SeverityBadge, control } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import {
  DEFAULT_PAGE_SIZE,
  EMPTY_EVENT_FILTERS,
  EVENT_TYPES,
  SEVERITIES,
  dash,
  getEvents,
  humanize,
  isFiltered,
  metadataPairs,
  type EventFilters,
  type PeriodSelection,
  type Scope,
} from '../../lib/riskMonitoring'

interface Props {
  scope: Scope
  period: PeriodSelection
  refreshKey: number
}

/** Recent risk events. `scope="me"` reads only the caller's own events (no username filter exists then). */
export default function EventFeed({ scope, period, refreshKey }: Props) {
  const [applied, setApplied] = useState<EventFilters>(EMPTY_EVENT_FILTERS)
  const [draft, setDraft] = useState<EventFilters>(EMPTY_EVENT_FILTERS)
  const [page, setPage] = useState(1)
  const [state, reload] = useAsync(
    (signal) => getEvents(scope, period, applied, page, DEFAULT_PAGE_SIZE, signal),
    `events:${scope}:${JSON.stringify(period)}:${JSON.stringify(applied)}:${page}:${refreshKey}`,
  )
  const set = <K extends keyof EventFilters>(k: K, v: EventFilters[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const filtered = isFiltered(applied, EMPTY_EVENT_FILTERS)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setApplied({ ...draft, username: draft.username.trim(), connection_name: draft.connection_name.trim() })
    setPage(1)
  }
  const reset = () => {
    setDraft(EMPTY_EVENT_FILTERS)
    setApplied(EMPTY_EVENT_FILTERS)
    setPage(1)
  }

  return (
    <Panel title="Recent activity" description="Risk events recorded for queries (counts and fixed codes only; never SQL or data)" testId="event-feed">
      <form onSubmit={submit} aria-label="Event filters" className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <label className="text-xs font-medium text-slate-500">
          Event type
          <select aria-label="Event type" className={control} value={draft.event_type} onChange={(e) => set('event_type', e.target.value as EventFilters['event_type'])}>
            <option value="">All</option>
            {EVENT_TYPES.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Severity
          <select aria-label="Severity" className={control} value={draft.severity} onChange={(e) => set('severity', e.target.value as EventFilters['severity'])}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        {scope === 'all' && (
          <label className="text-xs font-medium text-slate-500">
            Username
            <input aria-label="Event username" className={control} maxLength={64} value={draft.username} onChange={(e) => set('username', e.target.value)} placeholder="Contains…" />
          </label>
        )}
        <label className="text-xs font-medium text-slate-500">
          Connection
          <input aria-label="Event connection" className={control} maxLength={64} value={draft.connection_name} onChange={(e) => set('connection_name', e.target.value)} placeholder="Exact name" />
        </label>
        <div className="flex items-end gap-3">
          <button type="submit" className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700">Apply</button>
          <button type="button" onClick={reset} disabled={!filtered && !isFiltered(draft, EMPTY_EVENT_FILTERS)} className="text-sm font-medium text-brand-700 hover:underline disabled:opacity-40 disabled:no-underline">
            Reset
          </button>
        </div>
      </form>

      <AsyncBoundary
        state={state}
        onRetry={reload}
        loadingLabel="Loading events…"
        testId="event-feed"
        isEmpty={(d) => d.items.length === 0}
        empty={<NoData title={filtered ? 'No events match these filters' : 'No risk events in this period'}>{filtered ? 'Change or reset the filters.' : 'Events appear after queries are run in the SQL Playground.'}</NoData>}
      >
        {(data) => (
          <>
            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="event-table">
                <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Event</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Actor</th>
                    <th className="px-3 py-2">Time</th>
                    <th className="px-3 py-2">Connection</th>
                    <th className="px-3 py-2">Execution ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((e) => (
                    <tr key={e.event_id} data-testid={`event-row-${e.event_id}`} className="align-top hover:bg-slate-50/60">
                      <th scope="row" className="px-3 py-2 text-left font-medium text-slate-900">
                        {humanize(e.event_type)}
                        <p className="mt-0.5 text-xs font-normal text-slate-500">{e.description}</p>
                        {Object.keys(e.metadata).length > 0 && (
                          <p className="mt-0.5 text-xs font-normal text-slate-400" data-testid="event-metadata">{metadataPairs(e.metadata).join(' · ')}</p>
                        )}
                      </th>
                      <td className="px-3 py-2"><SeverityBadge severity={e.severity} /></td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-700">{e.username} <span className="text-xs text-slate-400">({e.role})</span></td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{formatTimestamp(e.occurred_at)}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{dash(e.connection_name)}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-600">{dash(e.execution_id)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={data.page} totalPages={data.total_pages} total={data.total} noun="event" onPage={setPage} testId="event-count" />
          </>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
