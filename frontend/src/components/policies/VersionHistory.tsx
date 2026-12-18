import { useState } from 'react'
import { ArrowLeft, ChevronLeft, ChevronRight } from 'lucide-react'
import { ActiveBadge, DecisionBadge } from './PolicyBadges'
import { ConfigRows, DetailRow } from './PolicyDetail'
import PolicyErrorNotice from './PolicyErrorNotice'
import { EmptyState, Spinner } from '../ui/Feedback'
import StatusBadge from '../ui/StatusBadge'
import { useAsync } from '../../hooks/useAsync'
import { describeError } from '../../lib/policyErrors'
import { getPolicyVersion, listPolicyVersions, scopeLabel, type ChangeType } from '../../lib/policies'
import { formatTimestamp } from '../../lib/scans'

const PAGE_SIZE = 10
const CHANGE_LABEL: Record<ChangeType, string> = { create: 'Created', update: 'Edited', activate: 'Activated', deactivate: 'Deactivated' }

/** Read-only: this component has no edit, restore or delete action. */
export default function VersionHistory({ policyId }: { policyId: number }) {
  const [newestFirst, setNewestFirst] = useState(true)
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<number | null>(null)

  const [versions, reload] = useAsync(
    (signal) => listPolicyVersions(policyId, newestFirst, page, PAGE_SIZE, signal),
    `versions:${policyId}:${newestFirst}:${page}`,
  )
  const [detail, reloadDetail] = useAsync(
    (signal) => getPolicyVersion(policyId, selected as number, signal),
    selected === null ? null : `version:${policyId}:${selected}`,
  )

  if (selected !== null) {
    return (
      <div className="space-y-4" data-testid="version-detail">
        <button type="button" onClick={() => setSelected(null)} className="inline-flex items-center gap-1 text-sm font-medium text-brand-700 hover:underline">
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to history
        </button>
        {detail.status === 'loading' && <Spinner label="Loading version…" />}
        {detail.status === 'error' && (
          <div className="space-y-2">
            <PolicyErrorNotice error={describeError(detail.error)} />
            <button type="button" onClick={reloadDetail} className="text-sm font-medium text-brand-700 hover:underline">
              Try again
            </button>
          </div>
        )}
        {detail.status === 'success' && (
          <>
            <p className="rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-600">
              Read-only snapshot of version {detail.data.version}. Historical versions cannot be edited or deleted.
            </p>
            <dl className="divide-y divide-slate-100">
              <DetailRow label="Version">v{detail.data.version}</DetailRow>
              <DetailRow label="Change">{CHANGE_LABEL[detail.data.change_type]}</DetailRow>
              <DetailRow label="Change reason">{detail.data.change_reason || '-'}</DetailRow>
              <DetailRow label="Changed by">{detail.data.changed_by}</DetailRow>
              <DetailRow label="Changed at">{formatTimestamp(detail.data.changed_at)}</DetailRow>
              <ConfigRows config={detail.data} />
            </dl>
          </>
        )}
      </div>
    )
  }

  return (
    <div className="space-y-4" data-testid="version-history">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="text-sm font-medium text-slate-700">
          Order{' '}
          <select
            aria-label="Order"
            value={newestFirst ? 'newest' : 'oldest'}
            onChange={(e) => {
              setNewestFirst(e.target.value === 'newest')
              setPage(1)
            }}
            className="ml-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </select>
        </label>
        {versions.status === 'success' && (
          <span className="text-xs text-slate-500" data-testid="versions-count">
            {versions.data.total} version{versions.data.total === 1 ? '' : 's'}
          </span>
        )}
      </div>

      {versions.status === 'loading' && <Spinner label="Loading history…" />}
      {versions.status === 'error' && (
        <div className="space-y-2">
          <PolicyErrorNotice error={describeError(versions.error)} />
          <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {versions.status === 'success' && versions.data.items.length === 0 && <EmptyState title="No versions to show" />}
      {versions.status === 'success' && versions.data.items.length > 0 && (
        <>
          <div className="overflow-x-auto rounded-xl border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm" data-testid="versions-table">
              <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  {['Version', 'Change', 'Reason', 'Changed by', 'Changed at', 'Decision', 'Strategy', 'Scope', 'Status', ''].map((h, i) => (
                    <th key={i} scope="col" className="whitespace-nowrap px-3 py-2 font-semibold">
                      {h || <span className="sr-only">Actions</span>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {versions.data.items.map((v) => (
                  <tr key={v.version} data-testid={`version-row-${v.version}`} className="align-top">
                    <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-800">v{v.version}</td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <StatusBadge tone="slate">{CHANGE_LABEL[v.change_type]}</StatusBadge>
                    </td>
                    <td className="min-w-40 px-3 py-2 text-slate-600">{v.change_reason || '-'}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-slate-700">{v.changed_by}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-slate-600">{formatTimestamp(v.changed_at)}</td>
                    <td className="px-3 py-2">
                      <DecisionBadge value={v.decision} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-slate-600">{v.strategy ?? '-'}</td>
                    <td className="min-w-40 px-3 py-2 text-slate-600">{scopeLabel(v)}</td>
                    <td className="px-3 py-2">
                      <ActiveBadge active={v.is_active} />
                    </td>
                    <td className="px-3 py-2">
                      <button type="button" onClick={() => setSelected(v.version)} aria-label={`View version ${v.version}`} className="text-brand-700 hover:underline">
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between text-sm text-slate-600">
            <span data-testid="versions-page">
              Page {versions.data.page} of {Math.max(1, Math.ceil(versions.data.total / versions.data.page_size))}
            </span>
            <div className="flex gap-2">
              <button type="button" disabled={versions.data.page <= 1} onClick={() => setPage((p) => p - 1)} className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40">
                <ChevronLeft className="h-4 w-4" aria-hidden="true" /> Previous
              </button>
              <button type="button" disabled={versions.data.page * versions.data.page_size >= versions.data.total} onClick={() => setPage((p) => p + 1)} className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium disabled:opacity-40">
                Next <ChevronRight className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
