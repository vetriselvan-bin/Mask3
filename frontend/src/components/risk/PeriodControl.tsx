import { useState } from 'react'
import { control } from './RiskUi'
import { RANGE_PRESETS, periodProblem, type PeriodSelection, type RangePreset } from '../../lib/riskMonitoring'

/** The time range shared by every panel. A preset applies at once; a custom UTC-day range is applied explicitly. */
export default function PeriodControl({ applied, onApply }: { applied: PeriodSelection; onApply: (p: PeriodSelection) => void }) {
  const [draft, setDraft] = useState<PeriodSelection>(applied)
  const problem = periodProblem(draft)
  const custom = draft.range === 'custom'

  const choose = (value: string) => {
    if (value === 'custom') {
      setDraft((d) => ({ ...d, range: 'custom' }))
      return
    }
    const next: PeriodSelection = { range: value as RangePreset, start_date: '', end_date: '' }
    setDraft(next)
    onApply(next)
  }

  return (
    <form
      aria-label="Time range"
      data-testid="period-control"
      onSubmit={(e) => {
        e.preventDefault()
        if (!problem) onApply(draft)
      }}
      className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-sm"
    >
      <label className="text-xs font-medium text-slate-500">
        Time range
        <select aria-label="Time range" className={`${control} w-44`} value={draft.range} onChange={(e) => choose(e.target.value)}>
          {RANGE_PRESETS.map((r) => (
            <option key={r.value} value={r.value}>
              {r.label}
            </option>
          ))}
          <option value="custom">Custom range…</option>
        </select>
      </label>
      {custom && (
        <>
          <label className="text-xs font-medium text-slate-500">
            From (UTC date)
            <input aria-label="From date" type="date" className={control} value={draft.start_date} max={draft.end_date || undefined}
              onChange={(e) => setDraft((d) => ({ ...d, start_date: e.target.value }))} />
          </label>
          <label className="text-xs font-medium text-slate-500">
            To (UTC date)
            <input aria-label="To date" type="date" className={control} value={draft.end_date} min={draft.start_date || undefined}
              onChange={(e) => setDraft((d) => ({ ...d, end_date: e.target.value }))} />
          </label>
          <button type="submit" disabled={!!problem}
            className="rounded-lg bg-brand-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-brand-700 disabled:cursor-not-allowed disabled:opacity-50">
            Apply range
          </button>
          {problem && draft.start_date && (
            <p role="alert" className="basis-full text-xs text-red-700">
              {problem}
            </p>
          )}
        </>
      )}
    </form>
  )
}
