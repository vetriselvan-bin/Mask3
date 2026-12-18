import { useState, type FormEvent } from 'react'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { EmptyState, ErrorNotice, Spinner } from '../ui/Feedback'
import { ClassificationBadge, LevelBadge } from './Badges'
import { useAsync } from '../../hooks/useAsync'
import {
  CLASSIFICATION_LABEL,
  CLASSIFICATIONS,
  CONFIDENCE_LEVELS,
  DETECTED_TYPES,
  getScanResults,
  typeLabel,
  type Classification,
  type ConfidenceLevel,
  type ResultFilters,
} from '../../lib/scans'

const PAGE_SIZE = 25
const selectClass =
  'rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-brand-500'

interface ResultsTableProps {
  scanId: string
  /** Optional starting classification filter (e.g. Sensitive Columns defaults to PII_HIGH). */
  initialClassification?: Classification | ''
}

/** Column-level results of one scan. Shows names, labels, scores and reasons; never any data value. */
export default function ResultsTable({ scanId, initialClassification = '' }: ResultsTableProps) {
  const [classification, setClassification] = useState<Classification | ''>(initialClassification)
  const [detectedType, setDetectedType] = useState('')
  const [level, setLevel] = useState<ConfidenceLevel | ''>('')
  const [tableInput, setTableInput] = useState('')
  const [table, setTable] = useState('')
  const [page, setPage] = useState(1)

  const filters: ResultFilters = {
    classification,
    detected_type: detectedType,
    confidence_level: level,
    table,
    page,
    page_size: PAGE_SIZE,
  }
  const key = `results:${scanId}:${classification}:${detectedType}:${level}:${table}:${page}`
  const [results, reload] = useAsync((signal) => getScanResults(scanId, filters, signal), key)

  const change = <T,>(set: (v: T) => void) => (v: T) => {
    set(v)
    setPage(1)
  }
  const applyTable = (e: FormEvent) => {
    e.preventDefault()
    setTable(tableInput.trim())
    setPage(1)
  }
  const filtered = classification !== '' || detectedType !== '' || level !== '' || table !== ''

  return (
    <section aria-label="Scan results" className="space-y-3" data-testid="results">
      <form onSubmit={applyTable} className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-200 bg-white p-3">
        <label className="text-xs font-medium text-slate-500">
          Classification
          <select
            aria-label="Classification"
            className={`${selectClass} mt-1 block`}
            value={classification}
            onChange={(e) => change(setClassification)(e.target.value as Classification | '')}
          >
            <option value="">All</option>
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {CLASSIFICATION_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Detected type
          <select
            aria-label="Detected type"
            className={`${selectClass} mt-1 block`}
            value={detectedType}
            onChange={(e) => change(setDetectedType)(e.target.value)}
          >
            <option value="">All</option>
            {DETECTED_TYPES.map((t) => (
              <option key={t} value={t}>
                {typeLabel(t)}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Confidence
          <select
            aria-label="Confidence"
            className={`${selectClass} mt-1 block`}
            value={level}
            onChange={(e) => change(setLevel)(e.target.value as ConfidenceLevel | '')}
          >
            <option value="">All</option>
            {CONFIDENCE_LEVELS.map((l) => (
              <option key={l} value={l}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-500">
          Table (exact name)
          <input
            aria-label="Table"
            className={`${selectClass} mt-1 block w-44`}
            value={tableInput}
            maxLength={128}
            onChange={(e) => setTableInput(e.target.value)}
            placeholder="e.g. customers"
          />
        </label>
        <button type="submit" className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50">
          Apply
        </button>
        {filtered && (
          <button
            type="button"
            className="text-sm font-medium text-brand-700 hover:underline"
            onClick={() => {
              setClassification('')
              setDetectedType('')
              setLevel('')
              setTable('')
              setTableInput('')
              setPage(1)
            }}
          >
            Clear filters
          </button>
        )}
      </form>

      {results.status === 'loading' && <Spinner label="Loading results…" />}
      {results.status === 'error' && (
        <div className="space-y-2">
          <ErrorNotice title="Could not load the scan results">{results.error.message}</ErrorNotice>
          <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}

      {results.status === 'success' && results.data.items.length === 0 && (
        <EmptyState title={filtered ? 'No columns match these filters' : 'This scan produced no results'}>
          {filtered ? 'Change or clear the filters.' : 'The scanned schema contains no columns.'}
        </EmptyState>
      )}

      {results.status === 'success' && results.data.items.length > 0 && (
        <>
          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm" data-testid="results-table">
              <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  {['Database', 'Schema', 'Table', 'Column', 'Detected type', 'Classification', 'Score', 'Confidence', 'Reasons'].map((h) => (
                    <th key={h} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {results.data.items.map((r) => (
                  <tr key={r.id} data-testid={`row-${r.table_name}.${r.column_name}`} className="align-top">
                    <td className="whitespace-nowrap px-3 py-2 text-slate-600">
                      {r.connection_name}
                      <span className="ml-1 text-xs text-slate-400">({r.database_type})</span>
                    </td>
                    <td className="px-3 py-2 text-slate-600">{r.schema_name}</td>
                    <td className="px-3 py-2 font-medium text-slate-800">{r.table_name}</td>
                    <td className="px-3 py-2 font-medium text-slate-800">{r.column_name}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-slate-700">{typeLabel(r.detected_type)}</td>
                    <td className="px-3 py-2">
                      <ClassificationBadge value={r.classification} />
                    </td>
                    <td className="px-3 py-2 tabular-nums text-slate-800">{r.confidence_score}</td>
                    <td className="px-3 py-2">
                      <LevelBadge value={r.confidence_level} />
                    </td>
                    <td className="min-w-64 px-3 py-2">
                      <details>
                        <summary className="cursor-pointer text-brand-700 hover:underline">
                          {r.detection_reasons.length} reason{r.detection_reasons.length === 1 ? '' : 's'}
                        </summary>
                        <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-600">
                          {r.detection_reasons.map((reason, i) => (
                            <li key={i}>{reason}</li>
                          ))}
                        </ul>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between text-sm text-slate-600">
            <span data-testid="results-count">
              {results.data.total} column{results.data.total === 1 ? '' : 's'} · page {results.data.page} of{' '}
              {Math.max(1, Math.ceil(results.data.total / results.data.page_size))}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40"
              >
                <ChevronLeft className="h-4 w-4" aria-hidden="true" /> Previous
              </button>
              <button
                type="button"
                disabled={page * results.data.page_size >= results.data.total}
                onClick={() => setPage((p) => p + 1)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40"
              >
                Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  )
}
