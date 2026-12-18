import { useState, type FormEvent } from 'react'
import { DECISIONS, EMPTY_FILTERS, ROLES, STRATEGIES, hasFilters, roleLabel, type PolicyFilters as Filters } from '../../lib/policies'
import { CLASSIFICATION_LABEL, CLASSIFICATIONS, DETECTED_TYPES, typeLabel } from '../../lib/scans'

const control =
  'mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500'

interface PolicyFiltersProps {
  applied: Required<Filters>
  connections: string[] | null
  /** Called with the new filters; the page resets to page 1 and re-queries the API. */
  onApply: (filters: Required<Filters>) => void
}

/** Filters are sent to the API (never applied to the current page in the browser). */
export default function PolicyFilters({ applied, connections, onApply }: PolicyFiltersProps) {
  const [draft, setDraft] = useState<Required<Filters>>(applied)
  const set = <K extends keyof Filters>(key: K, value: Required<Filters>[K]) => setDraft((d) => ({ ...d, [key]: value }))

  const submit = (e: FormEvent) => {
    e.preventDefault()
    onApply({ ...draft, connection_name: draft.connection_name.trim(), schema_name: draft.schema_name.trim(), table_name: draft.table_name.trim(), column_name: draft.column_name.trim() })
  }
  const reset = () => {
    setDraft(EMPTY_FILTERS)
    onApply(EMPTY_FILTERS)
  }

  return (
    <form onSubmit={submit} aria-label="Policy filters" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm" data-testid="policy-filters">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-5">
        <label className="text-xs font-medium text-slate-500">
          Status
          <select aria-label="Status" className={control} value={draft.is_active} onChange={(e) => set('is_active', e.target.value as Required<Filters>['is_active'])}>
            <option value="">All</option>
            <option value="true">Active</option>
            <option value="false">Inactive</option>
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Connection
          <input aria-label="Connection" className={control} list="policy-filter-connections" maxLength={64} value={draft.connection_name} onChange={(e) => set('connection_name', e.target.value)} placeholder="Exact name" />
          {connections && (
            <datalist id="policy-filter-connections">
              {connections.map((c) => (
                <option key={c} value={c} />
              ))}
            </datalist>
          )}
        </label>
        <label className="text-xs font-medium text-slate-500">
          Schema
          <input aria-label="Schema" className={control} maxLength={128} value={draft.schema_name} onChange={(e) => set('schema_name', e.target.value)} placeholder="Exact name" />
        </label>
        <label className="text-xs font-medium text-slate-500">
          Table
          <input aria-label="Table" className={control} maxLength={128} value={draft.table_name} onChange={(e) => set('table_name', e.target.value)} placeholder="Exact name" />
        </label>
        <label className="text-xs font-medium text-slate-500">
          Column
          <input aria-label="Column" className={control} maxLength={128} value={draft.column_name} onChange={(e) => set('column_name', e.target.value)} placeholder="Exact name" />
        </label>
        <label className="text-xs font-medium text-slate-500">
          Role
          <select aria-label="Role" className={control} value={draft.role} onChange={(e) => set('role', e.target.value as Required<Filters>['role'])}>
            <option value="">All</option>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {roleLabel(r)}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Decision
          <select aria-label="Decision" className={control} value={draft.decision} onChange={(e) => set('decision', e.target.value as Required<Filters>['decision'])}>
            <option value="">All</option>
            {DECISIONS.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Detected type
          <select aria-label="Detected type" className={control} value={draft.detected_type} onChange={(e) => set('detected_type', e.target.value)}>
            <option value="">All</option>
            {DETECTED_TYPES.map((t) => (
              <option key={t} value={t}>
                {typeLabel(t)}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Classification
          <select aria-label="Classification" className={control} value={draft.classification} onChange={(e) => set('classification', e.target.value as Required<Filters>['classification'])}>
            <option value="">All</option>
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {CLASSIFICATION_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Strategy
          <select aria-label="Strategy" className={control} value={draft.strategy} onChange={(e) => set('strategy', e.target.value as Required<Filters>['strategy'])}>
            <option value="">All</option>
            {STRATEGIES.map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="mt-3 flex items-center gap-3">
        <button type="submit" className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700">
          Apply filters
        </button>
        <button type="button" onClick={reset} disabled={!hasFilters(applied) && !hasFilters(draft)} className="text-sm font-medium text-brand-700 hover:underline disabled:cursor-not-allowed disabled:opacity-40 disabled:no-underline">
          Reset filters
        </button>
      </div>
    </form>
  )
}
