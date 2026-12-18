import { ChevronLeft, ChevronRight, Eye, History, Pencil, Power, PowerOff } from 'lucide-react'
import { ActiveBadge, DecisionBadge } from './PolicyBadges'
import { roleLabel, type Policy, type PolicyList } from '../../lib/policies'
import { typeLabel } from '../../lib/scans'

export type PolicyAction = 'view' | 'edit' | 'activate' | 'deactivate' | 'history'

interface PolicyTableProps {
  data: PolicyList
  onAction: (action: PolicyAction, policy: Policy) => void
  onPage: (page: number) => void
  onPageSize: (size: number) => void
}

const PAGE_SIZES = [10, 25, 50, 100]
const HEADERS = ['Policy Name', 'Connection', 'Schema', 'Table', 'Column', 'Role', 'Detected Type', 'Decision', 'Strategy', 'Priority', 'Status', 'Version', 'Actions']
const iconButton = 'inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40'

const dash = (v: string | null) => v ?? '-'

/** The buttons shown are a convenience only: the API re-checks the role and the policy state on every call. */
export default function PolicyTable({ data, onAction, onPage, onPageSize }: PolicyTableProps) {
  const pages = Math.max(1, Math.ceil(data.total / data.page_size))
  const first = data.total === 0 ? 0 : (data.page - 1) * data.page_size + 1
  const last = Math.min(data.total, (data.page - 1) * data.page_size + data.items.length)

  return (
    <div className="space-y-3">
      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-left text-sm" data-testid="policy-table">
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
            {data.items.map((p) => {
              const lockedAllow = p.is_active && p.decision === 'ALLOW'
              return (
                <tr key={p.id} data-testid={`policy-row-${p.id}`} className="align-top hover:bg-slate-50/60">
                  <th scope="row" className="min-w-48 px-3 py-2 text-left font-medium text-slate-900">
                    {p.name}
                  </th>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-600">{p.connection_name ?? 'All'}</td>
                  <td className="px-3 py-2 text-slate-600">{dash(p.schema_name)}</td>
                  <td className="px-3 py-2 text-slate-600">{dash(p.table_name)}</td>
                  <td className="px-3 py-2 text-slate-600">{dash(p.column_name)}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-700">{roleLabel(p.role)}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-600">{p.detected_type ? typeLabel(p.detected_type) : '-'}</td>
                  <td className="px-3 py-2">
                    <DecisionBadge value={p.decision} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-600">{dash(p.strategy)}</td>
                  <td className="px-3 py-2 tabular-nums text-slate-700">{p.priority}</td>
                  <td className="px-3 py-2">
                    <ActiveBadge active={p.is_active} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 tabular-nums text-slate-600">v{p.version}</td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <div className="flex flex-wrap gap-1">
                      <button type="button" className={iconButton} onClick={() => onAction('view', p)} aria-label={`View ${p.name}`}>
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" /> View
                      </button>
                      <button
                        type="button"
                        className={iconButton}
                        onClick={() => onAction('edit', p)}
                        disabled={lockedAllow}
                        title={lockedAllow ? 'Active ALLOW policies cannot be edited. Deactivate it first.' : undefined}
                        aria-label={`Edit ${p.name}`}
                      >
                        <Pencil className="h-3.5 w-3.5" aria-hidden="true" /> Edit
                      </button>
                      {p.is_active ? (
                        <button type="button" className={iconButton} onClick={() => onAction('deactivate', p)} aria-label={`Deactivate ${p.name}`}>
                          <PowerOff className="h-3.5 w-3.5" aria-hidden="true" /> Deactivate
                        </button>
                      ) : (
                        <button type="button" className={iconButton} onClick={() => onAction('activate', p)} aria-label={`Activate ${p.name}`}>
                          <Power className="h-3.5 w-3.5" aria-hidden="true" /> Activate
                        </button>
                      )}
                      <button type="button" className={iconButton} onClick={() => onAction('history', p)} aria-label={`Version history of ${p.name}`}>
                        <History className="h-3.5 w-3.5" aria-hidden="true" /> History
                      </button>
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600">
        <span data-testid="policy-count">
          Showing {first}–{last} of {data.total} polic{data.total === 1 ? 'y' : 'ies'} · page {data.page} of {pages}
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
