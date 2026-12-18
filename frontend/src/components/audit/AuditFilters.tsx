import { useState, type FormEvent } from 'react'
import { Search } from 'lucide-react'
import { EMPTY_FILTERS, OUTCOMES, ROLES, hasFilters, type AuditFacets, type AuditFilters as Filters } from '../../lib/audit'

const control =
  'mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500'

interface Props {
  applied: Required<Filters>
  /** Values that actually occur in the audit log (null while loading / unavailable: free-text entry still works). */
  facets: AuditFacets | null
  /** Called with the new filters; the page resets to page 1 and re-queries the API. */
  onApply: (filters: Required<Filters>) => void
}

/** Filters are sent to the API (never applied to the current page in the browser). */
export default function AuditFilters({ applied, facets, onApply }: Props) {
  const [draft, setDraft] = useState<Required<Filters>>(applied)
  const set = <K extends keyof Filters>(key: K, value: Required<Filters>[K]) => setDraft((d) => ({ ...d, [key]: value }))
  const badRange = !!draft.start_date && !!draft.end_date && draft.start_date > draft.end_date

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (badRange) return
    onApply({ ...draft, search: draft.search.trim() })
  }
  const reset = () => {
    setDraft(EMPTY_FILTERS)
    onApply(EMPTY_FILTERS)
  }

  return (
    <form onSubmit={submit} aria-label="Audit filters" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm" data-testid="audit-filters">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="text-xs font-medium text-slate-500 sm:col-span-2">
          Search
          <span className="relative mt-1 block">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-4 w-4 text-slate-400" aria-hidden="true" />
            <input
              aria-label="Search"
              type="search"
              maxLength={64}
              value={draft.search}
              onChange={(e) => set('search', e.target.value)}
              placeholder="Execution ID or username"
              className="block w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-2.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500"
            />
          </span>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Outcome
          <select aria-label="Outcome" className={control} value={draft.outcome} onChange={(e) => set('outcome', e.target.value as Required<Filters>['outcome'])}>
            <option value="">All</option>
            {OUTCOMES.map((o) => (
              <option key={o} value={o}>
                {o === 'success' ? 'Success' : 'Failure'}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Role
          <select aria-label="Role" className={control} value={draft.actor_role} onChange={(e) => set('actor_role', e.target.value as Required<Filters>['actor_role'])}>
            <option value="">All</option>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Connection
          <input aria-label="Connection" className={control} list="audit-filter-connections" maxLength={64} value={draft.connection_name} onChange={(e) => set('connection_name', e.target.value)} placeholder="Exact name" />
          {facets && (
            <datalist id="audit-filter-connections">
              {facets.connections.map((c) => (
                <option key={c} value={c} />
              ))}
            </datalist>
          )}
        </label>
        <label className="text-xs font-medium text-slate-500">
          Error code
          <input aria-label="Error code" className={control} list="audit-filter-error-codes" maxLength={40} value={draft.error_code} onChange={(e) => set('error_code', e.target.value.toUpperCase())} placeholder="e.g. SQL_POLICY_DENIED" />
          {facets && (
            <datalist id="audit-filter-error-codes">
              {facets.error_codes.map((c) => (
                <option key={c} value={c} />
              ))}
            </datalist>
          )}
        </label>
        <label className="text-xs font-medium text-slate-500">
          From (UTC date)
          <input aria-label="From date" type="date" className={control} value={draft.start_date} max={draft.end_date || undefined} onChange={(e) => set('start_date', e.target.value)} />
        </label>
        <label className="text-xs font-medium text-slate-500">
          To (UTC date)
          <input aria-label="To date" type="date" className={control} value={draft.end_date} min={draft.start_date || undefined} onChange={(e) => set('end_date', e.target.value)} />
        </label>
      </div>
      {badRange && (
        <p role="alert" className="mt-2 text-xs text-red-700">
          The start date must not be after the end date.
        </p>
      )}
      <div className="mt-3 flex items-center gap-3">
        <button type="submit" disabled={badRange} className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700 disabled:cursor-not-allowed disabled:opacity-50">
          Apply filters
        </button>
        <button type="button" onClick={reset} disabled={!hasFilters(applied) && !hasFilters(draft)} className="text-sm font-medium text-brand-700 hover:underline disabled:cursor-not-allowed disabled:opacity-40 disabled:no-underline">
          Reset filters
        </button>
      </div>
    </form>
  )
}
