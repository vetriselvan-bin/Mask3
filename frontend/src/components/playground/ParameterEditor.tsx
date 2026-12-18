import { Plus, Trash2 } from 'lucide-react'
import { MAX_PARAMETERS } from '../../lib/query'
import type { ParameterEntry, ParameterMode, ParameterType } from '../../lib/queryParams'

interface ParameterEditorProps {
  mode: ParameterMode
  entries: ParameterEntry[]
  disabled: boolean
  onModeChange: (mode: ParameterMode) => void
  onEntriesChange: (entries: ParameterEntry[]) => void
}

const TYPES: { value: ParameterType; label: string }[] = [
  { value: 'text', label: 'Text' },
  { value: 'number', label: 'Number' },
  { value: 'boolean', label: 'Boolean' },
  { value: 'null', label: 'Null' },
]

const INPUT = 'rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 disabled:bg-slate-50'

let nextId = 1

/**
 * Parameter values are typed one by one and sent as a separate JSON property: they are never added to the SQL text.
 * Use `:name` markers with named parameters or `?` markers with positional ones; the backend checks the match.
 */
export default function ParameterEditor({ mode, entries, disabled, onModeChange, onEntriesChange }: ParameterEditorProps) {
  const update = (id: number, patch: Partial<ParameterEntry>) =>
    onEntriesChange(entries.map((e) => (e.id === id ? { ...e, ...patch } : e)))

  const add = () =>
    onEntriesChange([...entries, { id: nextId++, name: '', type: 'text', value: '' }])

  return (
    <fieldset className="space-y-3 rounded-xl border border-slate-200 bg-white p-4" data-testid="parameter-editor">
      <legend className="px-1 text-sm font-semibold text-slate-800">Parameters (optional)</legend>
      <div className="flex flex-wrap items-center gap-4 text-sm text-slate-700">
        {(
          [
            ['none', 'None'],
            ['named', 'Named (:name)'],
            ['positional', 'Positional (?)'],
          ] as const
        ).map(([value, label]) => (
          <label key={value} className="inline-flex items-center gap-2">
            <input
              type="radio"
              name="parameter-mode"
              checked={mode === value}
              disabled={disabled}
              onChange={() => onModeChange(value)}
            />
            {label}
          </label>
        ))}
      </div>

      {mode !== 'none' && (
        <div className="space-y-2">
          {entries.length === 0 && <p className="text-xs text-slate-500">No parameters yet.</p>}
          {entries.map((entry, index) => (
            <div key={entry.id} className="flex flex-wrap items-center gap-2" data-testid={`parameter-row-${index}`}>
              {mode === 'named' ? (
                <input
                  aria-label={`Parameter ${index + 1} name`}
                  placeholder="name"
                  value={entry.name}
                  disabled={disabled}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => update(entry.id, { name: e.target.value })}
                  className={`${INPUT} w-36`}
                />
              ) : (
                <span className="w-8 text-xs text-slate-500">#{index + 1}</span>
              )}
              <select
                aria-label={`Parameter ${index + 1} type`}
                value={entry.type}
                disabled={disabled}
                onChange={(e) => update(entry.id, { type: e.target.value as ParameterType, value: '' })}
                className={INPUT}
              >
                {TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
              {entry.type === 'boolean' ? (
                <select
                  aria-label={`Parameter ${index + 1} value`}
                  value={entry.value}
                  disabled={disabled}
                  onChange={(e) => update(entry.id, { value: e.target.value })}
                  className={INPUT}
                >
                  <option value="">Choose…</option>
                  <option value="true">true</option>
                  <option value="false">false</option>
                </select>
              ) : entry.type === 'null' ? (
                <span className="text-sm text-slate-500">NULL</span>
              ) : (
                <input
                  aria-label={`Parameter ${index + 1} value`}
                  value={entry.value}
                  disabled={disabled}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => update(entry.id, { value: e.target.value })}
                  className={`${INPUT} min-w-48 flex-1`}
                />
              )}
              <button
                type="button"
                disabled={disabled}
                aria-label={`Remove parameter ${index + 1}`}
                onClick={() => onEntriesChange(entries.filter((e) => e.id !== entry.id))}
                className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-red-600 disabled:opacity-50"
              >
                <Trash2 className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          ))}
          <button
            type="button"
            onClick={add}
            disabled={disabled || entries.length >= MAX_PARAMETERS}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            Add parameter
          </button>
        </div>
      )}
    </fieldset>
  )
}
