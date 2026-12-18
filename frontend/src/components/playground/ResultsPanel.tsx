import { ShieldAlert } from 'lucide-react'
import type { CellValue, QueryResult } from '../../lib/query'
import { floorCanTighten, humanizeRiskReason } from '../../lib/riskFloor'
import StatusBadge from '../ui/StatusBadge'

function renderCell(value: CellValue): string {
  if (value === null) return ''
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value)
}

/**
 * Shows exactly what the backend returned: the rows are already masked there. Nothing is derived, filled in or
 * "unmasked" in the browser, and the masked flags come from the response (never guessed from the values).
 * Risk-floor metadata mirrors the audit row for this execution (no SQL, parameters, tokens or secrets).
 */
export default function ResultsPanel({ result }: { result: QueryResult }) {
  const masked = new Set(result.masked_column_positions)
  const floor = result.risk_floor ?? null
  const reason = result.risk_reason_code ?? null
  const tightenedPossible = floorCanTighten(floor) && result.masked_column_count > 0

  return (
    <section aria-label="Query results" data-testid="results-panel" className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm text-slate-700" data-testid="results-summary">
        <StatusBadge tone="green">Success</StatusBadge>
        <span data-testid="result-row-count">{result.row_count} {result.row_count === 1 ? 'row' : 'rows'}</span>
        <span aria-hidden="true">·</span>
        <span data-testid="result-duration">{result.execution_time_ms} ms</span>
        <span aria-hidden="true">·</span>
        <span data-testid="result-masked-count">
          {result.masked_column_count} masked {result.masked_column_count === 1 ? 'column' : 'columns'}
        </span>
        <span className="ml-auto text-xs text-slate-500">
          Execution ID: <code>{result.execution_id}</code>
        </span>
      </div>

      {(floor || reason) && (
        <div
          className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-700"
          data-testid="results-enforcement"
        >
          <dl className="flex flex-wrap gap-x-6 gap-y-1">
            <div className="flex gap-2">
              <dt className="text-slate-500">Enforced risk floor</dt>
              <dd data-testid="result-risk-floor">
                {floor ? <StatusBadge tone={floor === 'ALLOW' ? 'green' : floor === 'MASK' ? 'indigo' : 'red'}>{floor}</StatusBadge> : '-'}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-slate-500">Floor reason</dt>
              <dd data-testid="result-risk-reason">
                {reason ? (
                  <span>
                    <code className="text-xs">{reason}</code>
                    <span className="ml-1 text-xs text-slate-500">({humanizeRiskReason(reason)})</span>
                  </span>
                ) : (
                  '-'
                )}
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-slate-500">Policy tightening</dt>
              <dd data-testid="result-tightened">
                {tightenedPossible
                  ? 'Yes — this floor can tighten ALLOW/MASK policies to the enforced decision above'
                  : floor === 'ALLOW'
                    ? 'No — floor did not tighten policy decisions'
                    : 'Not indicated'}
              </dd>
            </div>
          </dl>
          {result.masked_column_count > 0 && (
            <p className="mt-2 text-xs text-slate-600" data-testid="results-masking-note">
              Masked columns below have final decision <strong>MASK</strong>
              {reason ? (
                <>
                  {' '}
                  (reason code <code>{reason}</code>
                  {floor ? (
                    <>
                      , floor <code>{floor}</code>
                    </>
                  ) : null}
                  ).
                </>
              ) : (
                '.'
              )}{' '}
              Policy ALLOW still yields masked values when a MASK floor or MEDIUM adaptive risk applies.
            </p>
          )}
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm" data-testid="results-scroll">
        <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="results-table">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              {result.columns.map((c) => (
                <th key={c.position} scope="col" className="whitespace-nowrap px-3 py-2" data-masked={masked.has(c.position)}>
                  <span className="inline-flex items-center gap-1.5">
                    {c.name}
                    {masked.has(c.position) && (
                      <span
                        title={
                          reason
                            ? `Final decision MASK · floor ${floor ?? 'n/a'} · ${reason}`
                            : 'This column is masked (final decision MASK)'
                        }
                        className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium normal-case text-amber-700 ring-1 ring-inset ring-amber-600/20"
                        data-testid={`masked-indicator-${c.position}`}
                      >
                        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                        MASK
                        {reason ? ` · ${reason}` : ''}
                      </span>
                    )}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {result.rows.map((row, i) => (
              <tr key={i} data-testid={`result-row-${i}`}>
                {row.map((value, j) => (
                  <td
                    key={j}
                    className={`whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-800 ${masked.has(j) ? 'bg-amber-50/40' : ''}`}
                  >
                    {value === null ? <span className="italic text-slate-400">NULL</span> : renderCell(value)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {result.rows.length === 0 && (
          <p className="p-4 text-center text-sm text-slate-600" data-testid="results-empty">
            The query ran successfully and returned no rows.
          </p>
        )}
      </div>
    </section>
  )
}
