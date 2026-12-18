import { useState } from 'react'
import { Copy, Loader2, Zap } from 'lucide-react'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import PolicyErrorNotice from '../policies/PolicyErrorNotice'
import { SemanticsBadge } from './Badges'
import ThresholdRanges from './ThresholdRanges'
import { useAsync } from '../../hooks/useAsync'
import {
  MAX_REASON_LENGTH,
  MIN_REASON_LENGTH,
  activateRiskPolicy,
  cloneRiskPolicy,
  describeRiskError,
  getRiskPolicy,
  semanticsLabel,
  validateRiskPolicy,
  type RiskPolicy,
  type ScoringSemantics,
  type SignalCatalogue,
} from '../../lib/riskPolicies'
import type { DescribedError } from '../../lib/policyErrors'

const inputClass = 'mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500'

function useSubmit(onAuthFailure: () => void) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<DescribedError | null>(null)
  const run = async <T,>(work: () => Promise<T>, onDone: (r: T) => void) => {
    setBusy(true)
    setError(null)
    try {
      onDone(await work())
    } catch (err) {
      const d = describeRiskError(err)
      setError(d)
      if (d.kind === 'unauthenticated' || d.kind === 'forbidden') onAuthFailure()
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

interface ActivateProps {
  policyId: number
  /** The semantics of the policy that is ACTIVE now (as last loaded), to point out a change; null if unknown. */
  activeSemantics: ScoringSemantics | null
  catalogue: SignalCatalogue | null
  onCancel: () => void
  onDone: (policy: RiskPolicy) => void
  onAuthFailure: () => void
}

/**
 * Activation confirmation. It loads the LATEST copy of the draft and asks the backend to validate it first; the
 * explanation is shown before anything is changed, and activation uses the revision just loaded (optimistic lock).
 */
export function ActivateDialog({ policyId, activeSemantics, catalogue, onCancel, onDone, onAuthFailure }: ActivateProps) {
  const [policy] = useAsync((signal) => getRiskPolicy(policyId, signal), `risk-activate:${policyId}`)
  const [validation] = useAsync((signal) => validateRiskPolicy(policyId, signal), `risk-validate:${policyId}`)
  const [reason, setReason] = useState('')
  const { busy, error, run } = useSubmit(onAuthFailure)

  if (policy.status === 'loading' || policy.status === 'idle' || validation.status === 'loading' || validation.status === 'idle') {
    return <Spinner label="Checking the policy…" />
  }
  if (policy.status === 'error') return <PolicyErrorNotice error={describeRiskError(policy.error)} />
  if (validation.status === 'error') return <PolicyErrorNotice error={describeRiskError(validation.error)} />

  const p = policy.data
  const v = validation.data
  if (p.status !== 'DRAFT') {
    return (
      <p data-testid="activate-not-draft" className="text-sm text-slate-700">
        {p.policy_name} ({p.policy_version}) is {p.status}, so it cannot be activated. Only a DRAFT can be activated; clone this version to
        start a new draft.
      </p>
    )
  }
  const reasonOk = reason.trim().length >= MIN_REASON_LENGTH
  const submit = () => run(() => activateRiskPolicy(p.id, p.revision, reason.trim()), onDone)

  return (
    <div className="space-y-4" data-testid="activate-dialog">
      <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
        <p className="font-semibold">
          Activate {p.policy_name} ({p.policy_version})?
        </p>
        <ul className="mt-1 list-disc space-y-1 pl-5">
          <li>It replaces the current ACTIVE policy, which is archived and kept in the history.</li>
          <li>It applies to every risk assessment made from now on: user scores, risk levels and the monitoring dashboards.</li>
          <li>Adaptive enforcement uses it immediately: MEDIUM risk queries are fully masked and HIGH risk queries are blocked according to these thresholds.</li>
          <li>Events and audit records already stored are not rewritten.</li>
          {activeSemantics !== null && activeSemantics !== p.scoring_semantics && (
            <li data-testid="activate-semantics-change" className="font-semibold">
              Scoring semantics changes from {semanticsLabel(activeSemantics, catalogue)} to {semanticsLabel(p.scoring_semantics, catalogue)} for every new
              assessment.
            </li>
          )}
        </ul>
      </div>
      <p className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
        This version uses <SemanticsBadge value={p.scoring_semantics} catalogue={catalogue} testId="activate-semantics" />
      </p>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
        {Object.entries(p.weights).map(([signal, weight]) => (
          <div key={signal} className="contents">
            <dt className="font-mono text-xs text-slate-600">{signal}</dt>
            <dd className="font-medium">{weight}</dd>
          </div>
        ))}
      </dl>
      <ThresholdRanges thresholds={p.thresholds} />
      {!v.valid && (
        <ErrorNotice title="This policy cannot be activated">
          <ul className="list-disc pl-5">
            {v.problems.map((m) => (
              <li key={m}>{m}</li>
            ))}
          </ul>
        </ErrorNotice>
      )}
      {v.warnings.length > 0 && (
        <ul data-testid="activate-warnings" className="list-disc pl-5 text-sm text-amber-800">
          {v.warnings.map((m) => (
            <li key={m}>{m}</li>
          ))}
        </ul>
      )}
      <div>
        <label htmlFor="activate-reason" className="block text-sm font-medium text-slate-800">
          Reason for activating
        </label>
        <input id="activate-reason" value={reason} maxLength={MAX_REASON_LENGTH} onChange={(e) => setReason(e.target.value)} className={inputClass} />
      </div>
      {error && <PolicyErrorNotice error={error} />}
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} disabled={busy} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
          Cancel
        </button>
        <button type="button" onClick={submit} disabled={busy || !v.valid || !reasonOk} className="inline-flex items-center gap-2 rounded-lg bg-amber-600 px-4 py-2 text-sm font-semibold text-white hover:bg-amber-700 disabled:opacity-50">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Zap className="h-4 w-4" aria-hidden="true" />}
          Activate policy
        </button>
      </div>
    </div>
  )
}

interface CloneProps {
  policy: RiskPolicy
  catalogue: SignalCatalogue | null
  onCancel: () => void
  onDone: (policy: RiskPolicy) => void
  onAuthFailure: () => void
}

export function CloneDialog({ policy, catalogue, onCancel, onDone, onAuthFailure }: CloneProps) {
  const [name, setName] = useState('')
  const [reason, setReason] = useState('')
  const { busy, error, run } = useSubmit(onAuthFailure)
  const reasonOk = reason.trim().length >= MIN_REASON_LENGTH
  return (
    <div className="space-y-4" data-testid="clone-dialog">
      <p className="text-sm text-slate-700">
        Creates a new DRAFT with the weights, thresholds and scoring semantics of {policy.policy_name} ({policy.policy_version}). The original
        is not changed and the draft has no effect until it is activated.
      </p>
      <p className="flex flex-wrap items-center gap-2 text-sm text-slate-700" data-testid="clone-semantics">
        The copy keeps <SemanticsBadge value={policy.scoring_semantics} catalogue={catalogue} />
        <span className="text-xs text-slate-500">To use the other semantics, create a new draft instead.</span>
      </p>
      <div>
        <label htmlFor="clone-name" className="block text-sm font-medium text-slate-800">
          Name of the new draft (optional)
        </label>
        <input id="clone-name" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} className={inputClass} placeholder={`${policy.policy_name} (copy)`} />
      </div>
      <div>
        <label htmlFor="clone-reason" className="block text-sm font-medium text-slate-800">
          Reason for cloning
        </label>
        <input id="clone-reason" value={reason} maxLength={MAX_REASON_LENGTH} onChange={(e) => setReason(e.target.value)} className={inputClass} />
      </div>
      {error && <PolicyErrorNotice error={error} />}
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} disabled={busy} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
          Cancel
        </button>
        <button
          type="button"
          disabled={busy || !reasonOk}
          onClick={() => run(() => cloneRiskPolicy(policy.id, reason.trim(), name.trim() || undefined), onDone)}
          className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Copy className="h-4 w-4" aria-hidden="true" />}
          Clone as draft
        </button>
      </div>
    </div>
  )
}
