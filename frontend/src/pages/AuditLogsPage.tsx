import { useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import Modal from '../components/ui/Modal'
import { EmptyState, ErrorNotice, Spinner } from '../components/ui/Feedback'
import AuditDetail from '../components/audit/AuditDetail'
import AuditFilters from '../components/audit/AuditFilters'
import AuditSummaryCards from '../components/audit/AuditSummaryCards'
import AuditTable from '../components/audit/AuditTable'
import { useAdminAccess } from '../hooks/adminAccess'
import { useAsync } from '../hooks/useAsync'
import {
  DEFAULT_PAGE_SIZE,
  EMPTY_FILTERS,
  describeAuditError,
  getAuditFacets,
  getAuditStats,
  hasFilters,
  listAuditLogs,
  type AuditFilters as Filters,
} from '../lib/audit'

/**
 * Read-only Audit Logs dashboard (Phase 4B.6). It only ever issues GET requests to /api/audit-logs, which the backend
 * restricts to Admins; this page is additionally wrapped in the AdminOnly route guard, but that is a convenience, not
 * the control. Nothing here can change an audit record, and the records contain no SQL text or result values.
 */
export default function AuditLogsPage() {
  const { recheck } = useAdminAccess()
  const [filters, setFilters] = useState<Required<Filters>>(EMPTY_FILTERS)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [selected, setSelected] = useState<string | null>(null)

  const filterKey = JSON.stringify(filters)
  const [list, reloadList] = useAsync((signal) => listAuditLogs(filters, page, pageSize, signal), `audit:${filterKey}:${page}:${pageSize}`)
  const [stats, reloadStats] = useAsync((signal) => getAuditStats(filters, signal), `audit-stats:${filterKey}`)
  const [facets, reloadFacets] = useAsync((signal) => getAuditFacets(signal), 'audit-facets')

  const refreshAll = () => {
    reloadList()
    reloadStats()
    reloadFacets()
  }

  // The backend is the authority: if it stops accepting the token or the role, re-check access (the route guard swaps the page).
  const listError = list.status === 'error' ? describeAuditError(list.error) : null
  useEffect(() => {
    if (listError && (listError.kind === 'unauthenticated' || listError.kind === 'forbidden')) recheck()
  }, [listError, recheck])

  const applyFilters = (next: Required<Filters>) => {
    setFilters(next)
    setPage(1)
  }
  const filtered = hasFilters(filters)

  return (
    <div data-testid="page-audit-logs" className="space-y-6">
      <PageHeader
        title="Audit Logs"
        description="A read-only record of every SQL Playground execution: who ran it, on which connection, whether it succeeded, how much was masked and why it was rejected. SQL text and result values are never stored."
        actions={
          <button
            type="button"
            onClick={refreshAll}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <AuditSummaryCards stats={stats} filtered={filtered} onRetry={reloadStats} />
      <AuditFilters applied={filters} facets={facets.status === 'success' ? facets.data : null} onApply={applyFilters} />

      {(list.status === 'loading' || list.status === 'idle') && <Spinner label="Loading audit records…" />}
      {listError && (
        <div className="space-y-2" data-testid="audit-list-error">
          <ErrorNotice title={listError.title}>
            <p>{listError.message}</p>
            {listError.requestId && <p className="mt-1 text-xs">Request ID: {listError.requestId}</p>}
          </ErrorNotice>
          <button type="button" onClick={reloadList} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {list.status === 'success' && list.data.total === 0 && (
        <EmptyState title={filtered ? 'No audit records match these filters' : 'No audit records yet'}>
          {filtered ? 'Change or reset the filters.' : 'Records appear here after queries are run in the SQL Playground.'}
        </EmptyState>
      )}
      {list.status === 'success' && list.data.total > 0 && list.data.items.length === 0 && (
        <EmptyState title="This page is empty">
          <button type="button" onClick={() => setPage(1)} className="font-medium text-brand-700 hover:underline">
            Go to the first page
          </button>
        </EmptyState>
      )}
      {list.status === 'success' && list.data.items.length > 0 && (
        <AuditTable
          data={list.data}
          onSelect={(record) => setSelected(record.execution_id)}
          onPage={setPage}
          onPageSize={(size) => {
            setPageSize(size)
            setPage(1)
          }}
        />
      )}

      {selected && (
        <Modal title="Audit record" onClose={() => setSelected(null)} variant="drawer" size="lg" testId="audit-detail-drawer">
          <AuditDetail executionId={selected} onAuthFailure={recheck} />
        </Modal>
      )}
    </div>
  )
}
