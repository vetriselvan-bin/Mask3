import { ChevronLeft, ChevronRight } from 'lucide-react'
import { OutcomeBadge, RiskFloorBadge } from './AuditBadges'
import { dash, formatDuration, type AuditList, type AuditRecord } from '../../lib/audit'
import { humanizeRiskReason } from '../../lib/riskFloor'
import { formatTimestamp } from '../../lib/scans'

interface Props {
  data: AuditList
  onSelect: (record: AuditRecord) => void
  onPage: (page: number) => void
  onPageSize: (size: number) => void
}

const PAGE_SIZES = [10, 25, 50, 100]
const HEADERS = [
  'Execution ID', 'Date / time', 'Username', 'Role', 'Connection', 'Outcome', 'Error code', 'Duration',
  'Rows returned', 'Columns processed', 'Masked columns', 'Enforced floor', 'Floor reason',
]
const num = 'whitespace-nowrap px-3 py-2 text-right tabular-nums text-slate-700'

/** Read-only: a row can be opened, nothing can be changed. Every value shown is a column of the audit record. */
export default function AuditTable({ data, onSelect, onPage, onPageSize }: Props) {
  const first = data.total === 0 ? 0 : (data.page - 1) * data.page_size + 1
  const last = Math.min(data.total, (data.page - 1) * data.page_size + data.items.length)

  return (
    <div className="space-y-3">
      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-left text-sm" data-testid="audit-table">
          <caption className="sr-only">Audit records, newest first. Select an execution ID to open its details.</caption>
          <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
            <tr>
              {HEADERS.map((h) => (
                <th key={h} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {data.items.map((r) => (
              <tr
                key={r.execution_id}
                data-testid={`audit-row-${r.execution_id}`}
                onClick={() => onSelect(r)}
                className={`cursor-pointer align-top hover:bg-slate-50/60 ${r.outcome === 'failure' ? 'bg-red-50/30' : ''}`}
              >
                <th scope="row" className="whitespace-nowrap px-3 py-2 text-left font-mono text-xs font-medium text-slate-900">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onSelect(r)
                    }}
                    aria-label={`View audit record ${r.execution_id}`}
                    className="rounded text-brand-700 underline-offset-2 hover:underline focus:outline-none focus:ring-2 focus:ring-brand-500"
                  >
                    {r.execution_id}
                  </button>
                </th>
                <td className="whitespace-nowrap px-3 py-2 text-slate-600">{formatTimestamp(r.occurred_at)}</td>
                <td className="whitespace-nowrap px-3 py-2 text-slate-900">{r.actor_username}</td>
                <td className="whitespace-nowrap px-3 py-2 text-slate-700">{r.actor_role}</td>
                <td className="whitespace-nowrap px-3 py-2 text-slate-600">{dash(r.connection_name)}</td>
                <td className="px-3 py-2">
                  <OutcomeBadge outcome={r.outcome} />
                </td>
                <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-600">{dash(r.error_code)}</td>
                <td className={num}>{formatDuration(r.duration_ms)}</td>
                <td className={num}>{dash(r.row_count)}</td>
                <td className={num}>{dash(r.column_count)}</td>
                <td className={num}>{dash(r.masked_count)}</td>
                <td className="px-3 py-2" data-testid={`audit-floor-${r.execution_id}`}>
                  <RiskFloorBadge value={r.risk_floor} />
                </td>
                <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-600" title={humanizeRiskReason(r.risk_reason_code)} data-testid={`audit-reason-${r.execution_id}`}>
                  {dash(r.risk_reason_code)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600">
        <span data-testid="audit-count">
          Showing {first}–{last} of {data.total} record{data.total === 1 ? '' : 's'} · page {data.page} of {data.total_pages}
        </span>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-1 text-xs text-slate-500">
            Rows per page
            <select aria-label="Rows per page" value={data.page_size} onChange={(e) => onPageSize(Number(e.target.value))} className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-sm text-slate-700">
              {[...new Set([...PAGE_SIZES, data.page_size])].sort((a, b) => a - b).map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <div className="flex gap-2">
            <button type="button" disabled={data.page <= 1} onClick={() => onPage(data.page - 1)} className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40">
              <ChevronLeft className="h-4 w-4" aria-hidden="true" /> Previous
            </button>
            <button type="button" disabled={data.page * data.page_size >= data.total} onClick={() => onPage(data.page + 1)} className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40">
              Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
