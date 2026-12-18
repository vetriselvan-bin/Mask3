import { useEffect, useState } from 'react'
import { Copy, Eye, Pencil, Plus, RefreshCw, Zap } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import Modal from '../components/ui/Modal'
import { EmptyState, Spinner, SuccessNotice } from '../components/ui/Feedback'
import PolicyErrorNotice from '../components/policies/PolicyErrorNotice'
import { ActivateDialog, CloneDialog } from '../components/riskPolicies/ActionDialogs'
import { SemanticsBadge, StatusBadge } from '../components/riskPolicies/Badges'
import HistoryPanel from '../components/riskPolicies/HistoryPanel'
import PolicyTabs from '../components/riskPolicies/PolicyTabs'
import PolicyVersionDetail from '../components/riskPolicies/PolicyVersionDetail'
import RiskPolicyEditor from '../components/riskPolicies/RiskPolicyEditor'
import ThresholdRanges from '../components/riskPolicies/ThresholdRanges'
import { useAdminAccess } from '../hooks/adminAccess'
import { useAsync } from '../hooks/useAsync'
import {
  describeRiskError,
  formatTime,
  getActiveRiskPolicy,
  getRiskPolicy,
  getSignalCatalogue,
  listRiskPolicies,
  type PolicyStatus,
  type RiskPolicy,
  type SignalCatalogue,
} from '../lib/riskPolicies'

type Dialog =
  | { kind: 'create' }
  | { kind: 'edit' | 'view' | 'activate' | 'clone'; policy: RiskPolicy }
  | null

const PAGE_SIZE = 25
const FILTERS: { value: PolicyStatus | ''; label: string }[] = [
  { value: '', label: 'All versions' },
  { value: 'ACTIVE', label: 'Active' },
  { value: 'DRAFT', label: 'Drafts' },
  { value: 'ARCHIVED', label: 'Archived' },
]

const actionButton = 'inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50'

export default function RiskPolicyManagerPage() {
  const { recheck } = useAdminAccess()
  const [status, setStatus] = useState<PolicyStatus | ''>('')
  const [page, setPage] = useState(1)
  const [dialog, setDialog] = useState<Dialog>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [historyKey, setHistoryKey] = useState(0)

  const [active, reloadActive] = useAsync((signal) => getActiveRiskPolicy(signal), 'risk-active')
  const [catalogue, reloadCatalogue] = useAsync((signal) => getSignalCatalogue(signal), 'risk-signals')
  const [list, reloadList] = useAsync((signal) => listRiskPolicies(status, page, PAGE_SIZE, signal), `risk-policies:${status}:${page}`)

  const refreshAll = () => {
    reloadActive()
    reloadCatalogue()
    reloadList()
    setHistoryKey((k) => k + 1)
  }

  // The backend is the authority on who may use this page.
  const failures = [active, catalogue, list].map((s) => (s.status === 'error' ? describeRiskError(s.error) : null))
  const authLost = failures.some((f) => f && (f.kind === 'unauthenticated' || f.kind === 'forbidden'))
  useEffect(() => {
    if (authLost) recheck()
  }, [authLost, recheck])

  const close = () => setDialog(null)
  const done = (message: string) => {
    close()
    setNotice(message)
    refreshAll()
  }
  const open = (d: Dialog) => {
    setNotice(null)
    setDialog(d)
  }

  const cat: SignalCatalogue | null = catalogue.status === 'success' ? catalogue.data : null
  const template = active.status === 'success' ? active.data : null

  return (
    <div data-testid="page-risk-policies" className="space-y-6">
      <PageHeader
        title="Policy Management"
        description="Risk policies decide how user risk scores are weighed and where the LOW, MEDIUM and HIGH levels begin. The ACTIVE policy is read by the backend for every risk assessment and for adaptive enforcement."
        actions={
          <div className="flex gap-2">
            <button type="button" onClick={refreshAll} className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => open({ kind: 'create' })}
              disabled={!cat}
              className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              New draft
            </button>
          </div>
        }
      />
      <PolicyTabs />

      {notice && <SuccessNotice>{notice}</SuccessNotice>}

      {/* A. Active policy overview */}
      <section aria-label="Active risk policy" data-testid="active-overview" className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-base font-semibold text-slate-900">Active policy</h3>
        {active.status === 'loading' && <Spinner label="Loading the active policy…" />}
        {failures[0] && (
          <div className="space-y-2">
            <PolicyErrorNotice error={failures[0]} />
            <button type="button" onClick={reloadActive} className="text-sm font-medium text-brand-700 hover:underline">
              Try again
            </button>
          </div>
        )}
        {active.status === 'success' && <ActiveOverview policy={active.data} catalogue={cat} />}
      </section>

      {catalogue.status === 'error' && failures[1] && (
        <div className="space-y-2">
          <PolicyErrorNotice error={failures[1]} />
          <button type="button" onClick={reloadCatalogue} className="text-sm font-medium text-brand-700 hover:underline">
            Try again
          </button>
        </div>
      )}

      {/* E. Versions */}
      <section aria-label="Policy versions" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-semibold text-slate-900">Versions</h3>
          <label className="flex items-center gap-2 text-sm text-slate-700">
            Show
            <select
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as PolicyStatus | '')
                setPage(1)
              }}
              className="rounded-lg border border-slate-300 bg-white px-2 py-1 text-sm"
            >
              {FILTERS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          </label>
        </div>
        {list.status === 'loading' && <Spinner label="Loading policy versions…" />}
        {failures[2] && (
          <div className="space-y-2">
            <PolicyErrorNotice error={failures[2]} />
            <button type="button" onClick={reloadList} className="text-sm font-medium text-brand-700 hover:underline">
              Try again
            </button>
          </div>
        )}
        {list.status === 'success' && list.data.total === 0 && <EmptyState title="No risk policy versions match" />}
        {list.status === 'success' && list.data.total > 0 && (
          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
            <table data-testid="risk-policy-table" className="w-full min-w-[48rem] text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500">
                <tr>
                  <th className="px-3 py-2 font-medium">Version</th>
                  <th className="px-3 py-2 font-medium">Name</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Scoring semantics</th>
                  <th className="px-3 py-2 font-medium">Created by</th>
                  <th className="px-3 py-2 font-medium">Activated</th>
                  <th className="px-3 py-2 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((p) => (
                  <tr key={p.id} className="border-t border-slate-100">
                    <td className="px-3 py-2 font-mono text-xs">{p.policy_version}</td>
                    <th scope="row" className="px-3 py-2 font-medium text-slate-900">
                      {p.policy_name}
                    </th>
                    <td className="px-3 py-2">
                      <StatusBadge status={p.status} />
                    </td>
                    <td className="px-3 py-2">
                      <SemanticsBadge value={p.scoring_semantics} catalogue={cat} testId={`row-semantics-${p.id}`} />
                    </td>
                    <td className="px-3 py-2 text-xs text-slate-600">{p.created_by}</td>
                    <td className="px-3 py-2 text-xs text-slate-600">{p.activated_at ? `${p.activated_by} · ${formatTime(p.activated_at)}` : '—'}</td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1.5">
                        <button type="button" className={actionButton} onClick={() => open({ kind: 'view', policy: p })} aria-label={`View ${p.policy_version}`}>
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" /> View
                        </button>
                        {p.status === 'DRAFT' && (
                          <>
                            <button type="button" className={actionButton} onClick={() => open({ kind: 'edit', policy: p })} aria-label={`Edit ${p.policy_version}`}>
                              <Pencil className="h-3.5 w-3.5" aria-hidden="true" /> Edit
                            </button>
                            <button type="button" className={actionButton} onClick={() => open({ kind: 'activate', policy: p })} aria-label={`Activate ${p.policy_version}`}>
                              <Zap className="h-3.5 w-3.5" aria-hidden="true" /> Activate
                            </button>
                          </>
                        )}
                        <button type="button" className={actionButton} onClick={() => open({ kind: 'clone', policy: p })} aria-label={`Clone ${p.policy_version}`}>
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" /> Clone
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {list.data.total > PAGE_SIZE && (
              <div className="flex items-center justify-between border-t border-slate-100 px-3 py-2 text-xs text-slate-600">
                <span>
                  Page {page} of {Math.ceil(list.data.total / PAGE_SIZE)} · {list.data.total} versions
                </span>
                <span className="flex gap-2">
                  <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)} className="rounded border border-slate-300 px-2 py-1 disabled:opacity-40">
                    Previous
                  </button>
                  <button type="button" disabled={page * PAGE_SIZE >= list.data.total} onClick={() => setPage(page + 1)} className="rounded border border-slate-300 px-2 py-1 disabled:opacity-40">
                    Next
                  </button>
                </span>
              </div>
            )}
          </div>
        )}
      </section>

      <section aria-label="Change history" className="space-y-3">
        <h3 className="text-base font-semibold text-slate-900">Change history</h3>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <HistoryPanel reloadKey={historyKey} />
        </div>
      </section>

      {dialog?.kind === 'create' && cat && (
        <Modal title="New risk policy draft" onClose={close} size="xl" testId="risk-create-dialog">
          <RiskPolicyEditor
            catalogue={cat}
            draft={null}
            template={template}
            onCancel={close}
            onSaved={(p) => done(`Draft ${p.policy_version} "${p.policy_name}" was created. It has no effect until it is activated.`)}
            onAuthFailure={recheck}
          />
        </Modal>
      )}
      {dialog?.kind === 'edit' && cat && (
        <Modal title={`Edit draft ${dialog.policy.policy_version}`} onClose={close} size="xl" testId="risk-edit-dialog">
          <EditLatest policyId={dialog.policy.id} catalogue={cat} onCancel={close} onSaved={(p) => done(`Draft ${p.policy_version} was updated.`)} onAuthFailure={recheck} />
        </Modal>
      )}
      {dialog?.kind === 'view' && cat && (
        <Modal title={dialog.policy.policy_name} onClose={close} variant="drawer" size="xl" testId="risk-detail-drawer">
          <PolicyVersionDetail policyId={dialog.policy.id} catalogue={cat} onAuthFailure={recheck} />
        </Modal>
      )}
      {dialog?.kind === 'activate' && (
        <Modal title="Activate risk policy" onClose={close} size="lg" testId="risk-activate-modal">
          <ActivateDialog
            policyId={dialog.policy.id}
            activeSemantics={template?.scoring_semantics ?? null}
            catalogue={cat}
            onCancel={close}
            onDone={(p) => done(`${p.policy_version} is now the ACTIVE policy. New risk assessments and enforcement decisions use it.`)}
            onAuthFailure={recheck}
          />
        </Modal>
      )}
      {dialog?.kind === 'clone' && (
        <Modal title="Clone as draft" onClose={close} size="md" testId="risk-clone-modal">
          <CloneDialog policy={dialog.policy} catalogue={cat} onCancel={close} onDone={(p) => done(`Draft ${p.policy_version} was cloned from ${dialog.policy.policy_version}.`)} onAuthFailure={recheck} />
        </Modal>
      )}
    </div>
  )
}

function ActiveOverview({ policy: p, catalogue }: { policy: RiskPolicy; catalogue: SignalCatalogue | null }) {
  return (
    <div className="space-y-4">
      <p className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
        <span data-testid="active-version" className="font-mono text-base font-semibold text-slate-900">{p.policy_version}</span>
        <StatusBadge status={p.status} />
        <SemanticsBadge value={p.scoring_semantics} catalogue={catalogue} testId="active-semantics" />
        <span>{p.policy_name}</span>
      </p>
      <p className="text-xs text-slate-500">
        Activated by {p.activated_by ?? 'unknown'} · {formatTime(p.activated_at)} · maximum score {p.maximum_score}
      </p>
      <div className="grid gap-5 lg:grid-cols-2">
        <div>
          <h4 className="mb-1 text-sm font-semibold text-slate-900">Signal weights</h4>
          <ul data-testid="active-weights" className="space-y-1.5">
            {Object.entries(p.weights).map(([signal, weight]) => (
              <li key={signal} className="text-sm">
                <div className="flex justify-between">
                  <span className="font-mono text-xs text-slate-700">{signal}</span>
                  <span className="font-semibold">{weight}</span>
                </div>
                <div className="h-1.5 rounded-full bg-slate-100">
                  <div className="h-1.5 rounded-full bg-brand-500" style={{ width: `${Math.min((weight / p.maximum_score) * 100, 100)}%` }} />
                </div>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h4 className="mb-1 text-sm font-semibold text-slate-900">Risk level thresholds</h4>
          <ThresholdRanges thresholds={p.thresholds} />
        </div>
      </div>
    </div>
  )
}

/** The editor always starts from the latest saved copy (its revision is the optimistic-lock token). */
function EditLatest({ policyId, catalogue, onCancel, onSaved, onAuthFailure }: {
  policyId: number
  catalogue: SignalCatalogue
  onCancel: () => void
  onSaved: (p: RiskPolicy) => void
  onAuthFailure: () => void
}) {
  const [latest, reload] = useAsync((signal) => getRiskPolicy(policyId, signal), `risk-edit:${policyId}`)
  if (latest.status === 'loading' || latest.status === 'idle') return <Spinner label="Loading the draft…" />
  if (latest.status === 'error') {
    return (
      <div className="space-y-2">
        <PolicyErrorNotice error={describeRiskError(latest.error)} />
        <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  if (latest.data.status !== 'DRAFT') {
    return (
      <p data-testid="edit-not-draft" className="text-sm text-slate-700">
        {latest.data.policy_version} is {latest.data.status} and can no longer be edited. Clone it to make a new draft.
      </p>
    )
  }
  return (
    <RiskPolicyEditor
      key={`${latest.data.id}:${latest.data.revision}`}
      catalogue={catalogue}
      draft={latest.data}
      template={null}
      onCancel={onCancel}
      onSaved={onSaved}
      onAuthFailure={onAuthFailure}
      onRefresh={reload}
    />
  )
}
