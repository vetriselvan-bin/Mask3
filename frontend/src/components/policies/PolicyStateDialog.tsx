import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { ActiveBadge, DecisionBadge } from './PolicyBadges'
import PolicyErrorNotice from './PolicyErrorNotice'
import { describeError, type DescribedError } from '../../lib/policyErrors'
import {
  MAX_REASON_LENGTH,
  MIN_REASON_LENGTH,
  paramsLabel,
  roleLabel,
  scopeLabel,
  setPolicyActive,
  type Policy,
} from '../../lib/policies'
import { ALLOW_ACTIVATION_HELP } from '../../lib/riskFloor'

interface PolicyStateDialogProps {
  policy: Policy
  action: 'activate' | 'deactivate'
  onCancel: () => void
  /** Called with the policy the API returned after a successful change. */
  onDone: (updated: Policy) => void
  onRefresh: () => void
  onAuthFailure: (error: DescribedError) => void
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 py-1.5 text-sm">
      <dt className="shrink-0 text-slate-500">{label}</dt>
      <dd className="text-right font-medium text-slate-800">{children}</dd>
    </div>
  )
}

/** Explicit confirmation for a state change. Nothing changes in the UI until the API has confirmed it. */
export default function PolicyStateDialog({ policy, action, onCancel, onDone, onRefresh, onAuthFailure }: PolicyStateDialogProps) {
  const uid = useId()
  const [reason, setReason] = useState('')
  const [attempted, setAttempted] = useState(false)
  const [failure, setFailure] = useState<DescribedError | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const inFlight = useRef(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const activating = action === 'activate'
  const trimmed = reason.trim()
  const reasonError =
    trimmed.length < MIN_REASON_LENGTH || trimmed.length > MAX_REASON_LENGTH
      ? `Enter a change reason of ${MIN_REASON_LENGTH} to ${MAX_REASON_LENGTH} characters.`
      : null
  const conflict = failure?.kind === 'version_conflict'

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (inFlight.current) return
    setAttempted(true)
    setFailure(null)
    if (reasonError) return
    inFlight.current = true
    setSubmitting(true)
    try {
      const updated = await setPolicyActive(policy.id, action, policy.version, trimmed)
      if (mounted.current) onDone(updated)
    } catch (err) {
      const described = describeError(err)
      if (!mounted.current) return
      setFailure(described)
      if (described.kind === 'unauthenticated' || described.kind === 'forbidden') onAuthFailure(described)
    } finally {
      inFlight.current = false
      if (mounted.current) setSubmitting(false)
    }
  }

  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="space-y-4" data-testid={`${action}-dialog`}>
      <p className="text-sm text-slate-700">
        {activating
          ? 'Activating makes this policy eligible for evaluation. Review it before you confirm.'
          : 'Deactivating stops this policy from being evaluated. Review it before you confirm.'}
      </p>

      <dl className="divide-y divide-slate-100 rounded-lg border border-slate-200 px-4" data-testid="policy-summary">
        <Row label="Policy">{policy.name}</Row>
        <Row label="Decision">
          <DecisionBadge value={policy.decision} />
        </Row>
        <Row label="Scope">{scopeLabel(policy)}</Row>
        <Row label="Role">{roleLabel(policy.role)}</Row>
        <Row label="Strategy">
          {policy.strategy ?? '-'}
          {policy.strategy && Object.keys(policy.strategy_params).length > 0 && (
            <span className="block text-xs font-normal text-slate-500">{paramsLabel(policy.strategy_params)}</span>
          )}
        </Row>
        <Row label="Current status">
          <ActiveBadge active={policy.is_active} />
        </Row>
        <Row label="Current version">v{policy.version}</Row>
      </dl>

      {activating && policy.decision === 'ALLOW' && (
        <div role="alert" data-testid="allow-activation-warning" className="flex gap-3 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div className="space-y-2">
            <p>
              Activating this ALLOW policy for <strong>{roleLabel(policy.role)}</strong>: {ALLOW_ACTIVATION_HELP}
            </p>
            <p data-testid="allow-activation-floor-note">
              Confirm only if you understand that MASK floors and MEDIUM adaptive risk can still fully mask matching columns.
            </p>
          </div>
        </div>
      )}
      {activating && policy.strategy === 'HASH_MASK' && (
        <p role="note" className="text-xs text-slate-600">
          HASH_MASK can only be activated when the backend has a valid HMAC secret configured; the backend will refuse otherwise.
        </p>
      )}

      <div>
        <label htmlFor={`${uid}-reason`} className="block text-sm font-medium text-slate-700">
          Change reason <span className="text-red-600" aria-hidden="true">*</span>
        </label>
        <input
          id={`${uid}-reason`}
          value={reason}
          maxLength={MAX_REASON_LENGTH}
          disabled={submitting}
          onChange={(e) => setReason(e.target.value)}
          aria-invalid={attempted && !!reasonError}
          aria-describedby={attempted && reasonError ? `${uid}-reason-error` : undefined}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 aria-[invalid=true]:border-red-400"
        />
        {attempted && reasonError && (
          <p id={`${uid}-reason-error`} role="alert" className="mt-1 text-xs text-red-700">
            {reasonError}
          </p>
        )}
      </div>

      {failure && (
        <PolicyErrorNotice error={failure}>
          {conflict && (
            <div data-testid="conflict-help" className="space-y-2">
              <p>The policy changed after you loaded it, so nothing was changed. Refresh to load the latest version, review it, and confirm again.</p>
              <button type="button" onClick={onRefresh} className="inline-flex items-center gap-2 rounded-lg border border-red-300 bg-white px-3 py-1.5 text-sm font-medium text-red-800 hover:bg-red-50">
                <RefreshCw className="h-4 w-4" aria-hidden="true" />
                Refresh policy
              </button>
            </div>
          )}
        </PolicyErrorNotice>
      )}

      <div className="flex justify-end gap-2 border-t border-slate-200 pt-4">
        <button type="button" onClick={onCancel} disabled={submitting} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
          Cancel
        </button>
        <button
          type="submit"
          disabled={submitting || conflict}
          className={`rounded-lg px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50 ${
            activating ? 'bg-brand-600 hover:bg-brand-700' : 'bg-slate-700 hover:bg-slate-800'
          }`}
        >
          {submitting ? 'Working…' : activating ? 'Confirm activation' : 'Confirm deactivation'}
        </button>
      </div>
    </form>
  )
}
