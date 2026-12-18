import { useState } from 'react'
import { CheckCircle2 } from 'lucide-react'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import PolicyErrorNotice from '../policies/PolicyErrorNotice'
import { SemanticsBadge, StatusBadge } from './Badges'
import HistoryPanel from './HistoryPanel'
import PreviewPanel from './PreviewPanel'
import ThresholdRanges from './ThresholdRanges'
import { useAsync } from '../../hooks/useAsync'
import {
  describeRiskError,
  formatTime,
  getRiskPolicy,
  validateRiskPolicy,
  type RiskPolicy,
  type SignalCatalogue,
} from '../../lib/riskPolicies'
import type { DescribedError } from '../../lib/policyErrors'

/** Read-only view of any version. ACTIVE and ARCHIVED versions can only be inspected, previewed or cloned. */
export default function PolicyVersionDetail({ policyId, catalogue, onAuthFailure }: { policyId: number; catalogue: SignalCatalogue; onAuthFailure: () => void }) {
  const [state, reload] = useAsync((signal) => getRiskPolicy(policyId, signal), `risk-detail:${policyId}`)
  if (state.status === 'loading' || state.status === 'idle') return <Spinner label="Loading policy…" />
  if (state.status === 'error') {
    return (
      <div className="space-y-2">
        <PolicyErrorNotice error={describeRiskError(state.error)} />
        <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return <Loaded policy={state.data} catalogue={catalogue} onAuthFailure={onAuthFailure} />
}

function Loaded({ policy: p, catalogue, onAuthFailure }: { policy: RiskPolicy; catalogue: SignalCatalogue; onAuthFailure: () => void }) {
  const [check, setCheck] = useState<'idle' | 'running' | { valid: boolean; problems: string[]; warnings: string[] } | DescribedError>('idle')
  const validate = async () => {
    setCheck('running')
    try {
      setCheck(await validateRiskPolicy(p.id))
    } catch (err) {
      const d = describeRiskError(err)
      setCheck(d)
      if (d.kind === 'unauthenticated' || d.kind === 'forbidden') onAuthFailure()
    }
  }
  const result = typeof check === 'object' && 'valid' in check ? check : null
  const failure = typeof check === 'object' && 'kind' in check ? check : null

  return (
    <div className="space-y-5" data-testid="risk-policy-detail">
      <div className="space-y-1">
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-mono font-semibold">{p.policy_version}</span>
          <StatusBadge status={p.status} />
          <SemanticsBadge value={p.scoring_semantics} catalogue={catalogue} testId="detail-semantics" />
          <span className="text-slate-500">revision {p.revision}</span>
        </p>
        {p.description && <p className="text-sm text-slate-700">{p.description}</p>}
        {p.status !== 'DRAFT' && <p className="text-xs text-slate-500">This version is {p.status} and read-only. Clone it to start a new draft.</p>}
      </div>

      <section aria-label="Scoring semantics" data-testid="detail-semantics-section">
        <h4 className="text-sm font-semibold text-slate-900">Scoring semantics</h4>
        <p className="text-sm text-slate-700">{catalogue.scoring_semantics.find((s) => s.value === p.scoring_semantics)?.description}</p>
        <p className="text-xs text-slate-500">Fixed for this version since it was created; a clone keeps it.</p>
      </section>

      <section aria-label="Weights">
        <h4 className="text-sm font-semibold text-slate-900">Signal weights</h4>
        <table className="mt-1 w-full text-left text-sm" data-testid="detail-weights">
          <tbody>
            {Object.entries(p.weights).map(([signal, weight]) => (
              <tr key={signal} className="border-t border-slate-100">
                <td className="py-1 font-mono text-xs text-slate-700">{signal}</td>
                <td className="py-1 text-right font-semibold">{weight}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section aria-label="Thresholds">
        <h4 className="mb-1 text-sm font-semibold text-slate-900">Risk level thresholds</h4>
        <ThresholdRanges thresholds={p.thresholds} />
      </section>

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs text-slate-600">
        <dt>Created</dt>
        <dd>{p.created_by} · {formatTime(p.created_at)}</dd>
        <dt>Last updated</dt>
        <dd>{p.updated_by} · {formatTime(p.updated_at)}</dd>
        <dt>Activated</dt>
        <dd>{p.activated_by ? `${p.activated_by} · ${formatTime(p.activated_at)}` : 'never'}</dd>
        {p.archived_at && (
          <>
            <dt>Archived</dt>
            <dd>{formatTime(p.archived_at)}</dd>
          </>
        )}
        <dt>Reason</dt>
        <dd>{p.change_reason}</dd>
      </dl>

      <section aria-label="Validation" className="space-y-2">
        <button type="button" onClick={validate} disabled={check === 'running'} className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60">
          Validate
        </button>
        {check === 'running' && <Spinner label="Validating…" />}
        {failure && <PolicyErrorNotice error={failure} />}
        {result?.valid && (
          <p role="status" className="flex items-center gap-2 text-sm text-emerald-800">
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> The backend accepts this policy.
          </p>
        )}
        {result && !result.valid && (
          <ErrorNotice title="Not valid">
            <ul className="list-disc pl-5">
              {result.problems.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          </ErrorNotice>
        )}
        {result && result.warnings.length > 0 && (
          <ul className="list-disc pl-5 text-sm text-amber-800">
            {result.warnings.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        )}
      </section>

      <PreviewPanel policy={p} catalogue={catalogue} onAuthFailure={onAuthFailure} />

      <section aria-label="Change history">
        <h4 className="mb-1 text-sm font-semibold text-slate-900">Change history of this version</h4>
        <HistoryPanel policyId={p.id} />
      </section>
    </div>
  )
}
