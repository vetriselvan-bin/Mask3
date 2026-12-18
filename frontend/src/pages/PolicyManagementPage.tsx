import { useEffect, useState } from 'react'
import { Plus, RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import Modal from '../components/ui/Modal'
import { EmptyState, SuccessNotice, Spinner } from '../components/ui/Feedback'
import PolicyDetail from '../components/policies/PolicyDetail'
import PolicyErrorNotice from '../components/policies/PolicyErrorNotice'
import PolicyFilters from '../components/policies/PolicyFilters'
import PolicyForm from '../components/policies/PolicyForm'
import PolicyStateDialog from '../components/policies/PolicyStateDialog'
import PolicySummaryCards from '../components/policies/PolicySummaryCards'
import PolicyTable, { type PolicyAction } from '../components/policies/PolicyTable'
import PolicyTabs from '../components/riskPolicies/PolicyTabs'
import VersionHistory from '../components/policies/VersionHistory'
import WithPolicy from '../components/policies/WithPolicy'
import { useAdminAccess } from '../hooks/adminAccess'
import { useAsync } from '../hooks/useAsync'
import { listConnections } from '../lib/connections'
import {
  EMPTY_FILTERS,
  getPolicyCounts,
  hasFilters,
  listPolicies,
  type Policy,
  type PolicyFilters as Filters,
} from '../lib/policies'
import { describeError } from '../lib/policyErrors'

type Dialog = { kind: 'create' } | { kind: PolicyAction; policy: Policy } | null

const DEFAULT_PAGE_SIZE = 25

export default function PolicyManagementPage() {
  const { recheck } = useAdminAccess()
  const [filters, setFilters] = useState<Required<Filters>>(EMPTY_FILTERS)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [dialog, setDialog] = useState<Dialog>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const [list, reloadList] = useAsync(
    (signal) => listPolicies(filters, page, pageSize, signal),
    `policies:${JSON.stringify(filters)}:${page}:${pageSize}`,
  )
  const [counts, reloadCounts] = useAsync((signal) => getPolicyCounts(signal), 'policy-counts')
  const [connections] = useAsync((signal) => listConnections(signal), 'policy-connections')
  const connectionNames = connections.status === 'success' ? connections.data.items.map((c) => c.name) : null

  const refreshAll = () => {
    reloadList()
    reloadCounts()
  }

  // The backend is the authority: if it stops accepting the token or the role, re-check access (the route guard swaps the page).
  const listError = list.status === 'error' ? describeError(list.error) : null
  useEffect(() => {
    if (listError && (listError.kind === 'unauthenticated' || listError.kind === 'forbidden')) recheck()
  }, [listError, recheck])

  const close = () => setDialog(null)
  const done = (message: string) => {
    close()
    setNotice(message)
    refreshAll()
  }

  const onAction = (action: PolicyAction, policy: Policy) => {
    setNotice(null)
    setDialog({ kind: action, policy })
  }
  const applyFilters = (next: Required<Filters>) => {
    setFilters(next)
    setPage(1)
  }

  const filtered = hasFilters(filters)
  const authFailure = () => recheck()

  return (
    <div data-testid="page-policy-management" className="space-y-6">
      <PageHeader
        title="Policy Management"
        description="Define who sees masked, denied or raw values for each column. Policies are created inactive, every change is versioned, and the backend enforces all rules."
        actions={
          <div className="flex gap-2">
            <button
              type="button"
              onClick={refreshAll}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => {
                setNotice(null)
                setDialog({ kind: 'create' })
              }}
              className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              Create Policy
            </button>
          </div>
        }
      />

      <PolicyTabs />

      {notice && <SuccessNotice>{notice}</SuccessNotice>}

      <PolicySummaryCards counts={counts} onRetry={reloadCounts} />
      <PolicyFilters applied={filters} connections={connectionNames} onApply={applyFilters} />

      {list.status === 'loading' && <Spinner label="Loading policies…" />}
      {listError && (
        <div className="space-y-2">
          <PolicyErrorNotice error={listError} />
          <button type="button" onClick={reloadList} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}
      {list.status === 'success' && list.data.total === 0 && (
        <EmptyState title={filtered ? 'No policies match these filters' : 'No masking policies yet'}>
          {filtered ? 'Change or reset the filters.' : 'Create the first policy. It starts inactive until you activate it.'}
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
        <PolicyTable
          data={list.data}
          onAction={onAction}
          onPage={setPage}
          onPageSize={(size) => {
            setPageSize(size)
            setPage(1)
          }}
        />
      )}

      {dialog?.kind === 'create' && (
        <Modal title="Create policy" onClose={close} size="lg" testId="create-dialog">
          <PolicyForm
            policy={null}
            connections={connectionNames}
            onCancel={close}
            onSaved={(p) => done(`Policy "${p.name}" was created (inactive, version ${p.version}). Activate it when it is ready.`)}
            onAuthFailure={authFailure}
          />
        </Modal>
      )}

      {dialog && dialog.kind === 'view' && (
        <Modal title={dialog.policy.name} onClose={close} variant="drawer" size="lg" testId="detail-drawer">
          <WithPolicy policyId={dialog.policy.id}>{(p) => <PolicyDetail policy={p} />}</WithPolicy>
        </Modal>
      )}

      {dialog && dialog.kind === 'edit' && (
        <Modal title="Edit policy" onClose={close} size="lg" testId="edit-dialog">
          <WithPolicy policyId={dialog.policy.id}>
            {(p, refresh) => (
              <PolicyForm
                key={`${p.id}:${p.version}`}
                policy={p}
                connections={connectionNames}
                onCancel={close}
                onRefresh={refresh}
                onSaved={(saved) => done(`Policy "${saved.name}" was updated to version ${saved.version}.`)}
                onAuthFailure={authFailure}
              />
            )}
          </WithPolicy>
        </Modal>
      )}

      {dialog && (dialog.kind === 'activate' || dialog.kind === 'deactivate') && (
        <Modal title={dialog.kind === 'activate' ? 'Activate policy' : 'Deactivate policy'} onClose={close} size="md" testId="state-dialog">
          <WithPolicy policyId={dialog.policy.id}>
            {(p, refresh) =>
              (dialog.kind === 'activate') === p.is_active ? (
                <StateAlreadyApplied policy={p} action={dialog.kind as 'activate' | 'deactivate'} onClose={() => {
                    close()
                    refreshAll()
                  }} />
              ) : (
                <PolicyStateDialog
                  key={`${p.id}:${p.version}`}
                  policy={p}
                  action={dialog.kind as 'activate' | 'deactivate'}
                  onCancel={close}
                  onRefresh={refresh}
                  onDone={(updated) =>
                    done(`Policy "${updated.name}" was ${updated.is_active ? 'activated' : 'deactivated'} (now version ${updated.version}).`)
                  }
                  onAuthFailure={authFailure}
                />
              )
            }
          </WithPolicy>
        </Modal>
      )}

      {dialog && dialog.kind === 'history' && (
        <Modal title={`Version history · ${dialog.policy.name}`} onClose={close} variant="drawer" size="xl" testId="history-drawer">
          <VersionHistory policyId={dialog.policy.id} />
        </Modal>
      )}
    </div>
  )
}

/** The latest copy shows the policy is already in the requested state (changed elsewhere): nothing to confirm. */
function StateAlreadyApplied({ policy, action, onClose }: { policy: Policy; action: 'activate' | 'deactivate'; onClose: () => void }) {
  return (
    <div className="space-y-3" data-testid="state-already-applied">
      <p className="text-sm text-slate-700">
        "{policy.name}" is already {action === 'activate' ? 'active' : 'inactive'} (version {policy.version}). It was changed after the list was loaded, so there is nothing to {action}.
      </p>
      <button type="button" onClick={onClose} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">
        Close and refresh the list
      </button>
    </div>
  )
}
