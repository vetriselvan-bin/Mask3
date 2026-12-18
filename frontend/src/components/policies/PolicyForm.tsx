import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import PolicyErrorNotice from './PolicyErrorNotice'
import { describeError, type DescribedError } from '../../lib/policyErrors'
import {
  buildChanges,
  buildCreateBody,
  emptyForm,
  formFromPolicy,
  hasChanges,
  validateForm,
  type PolicyFormState,
} from '../../lib/policyForm'
import {
  DECISIONS,
  ROLES,
  STRATEGIES,
  createPolicy,
  roleLabel,
  strategySpec,
  updatePolicy,
  type ParamSpec,
  type Policy,
} from '../../lib/policies'
import { ALLOW_POLICY_HELP } from '../../lib/riskFloor'
import { CLASSIFICATION_LABEL, CLASSIFICATIONS, DETECTED_TYPES, typeLabel, type Classification } from '../../lib/scans'

const inputClass =
  'mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 aria-[invalid=true]:border-red-400 disabled:bg-slate-50'

function Field({ id, label, error, hint, required, children }: { id: string; label: string; error?: string; hint?: string; required?: boolean; children: ReactNode }) {
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium text-slate-700">
        {label}
        {required && (
          <span className="text-red-600" aria-hidden="true">
            {' '}
            *
          </span>
        )}
      </label>
      {children}
      {hint && !error && (
        <p id={`${id}-hint`} className="mt-1 text-xs text-slate-500">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${id}-error`} role="alert" className="mt-1 text-xs text-red-700">
          {error}
        </p>
      )}
    </div>
  )
}

interface PolicyFormProps {
  /** `null` creates a policy; a loaded policy edits it. */
  policy: Policy | null
  /** Registered connection names, or null when they could not be loaded (then a text input is used). */
  connections: string[] | null
  onCancel: () => void
  onSaved: (saved: Policy) => void
  /** Re-load the latest policy after a version conflict (edit only). */
  onRefresh?: () => void
  /** The API answered 401/403: let the page re-check access. */
  onAuthFailure: (error: DescribedError) => void
}

export default function PolicyForm({ policy, connections, onCancel, onSaved, onRefresh, onAuthFailure }: PolicyFormProps) {
  const uid = useId()
  const id = (name: string) => `${uid}-${name}`
  const editing = policy !== null
  const [state, setState] = useState<PolicyFormState>(() => (policy ? formFromPolicy(policy) : emptyForm()))
  const [attempted, setAttempted] = useState(false)
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({})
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

  const wasActive = policy?.is_active ?? false
  const errors = validateForm(state, { mode: editing ? 'edit' : 'create', wasActive, wasAllow: policy?.decision === 'ALLOW' })
  const shown = (key: string) => (attempted ? errors[key] : undefined) ?? serverErrors[key]
  const locked = policy ? wasActive && policy.decision === 'ALLOW' : false

  const set = <K extends keyof PolicyFormState>(key: K, value: PolicyFormState[K]) => {
    setState((s) => ({ ...s, [key]: value }))
    setServerErrors((s) => {
      if (!(key in s)) return s
      const { [key]: _removed, ...rest } = s
      return rest
    })
  }
  const setParam = (name: string, value: string) => setState((s) => ({ ...s, params: { ...s.params, [name]: value } }))

  const spec = state.decision === 'MASK' ? strategySpec(state.strategy) : undefined
  const changes = policy ? buildChanges(policy, state) : null

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (inFlight.current || locked) return
    setAttempted(true)
    setFailure(null)
    if (Object.keys(errors).length > 0) return
    if (policy && changes && !hasChanges(changes)) return
    inFlight.current = true
    setSubmitting(true)
    try {
      const saved = policy
        ? await updatePolicy(policy.id, { ...changes, expected_version: policy.version, change_reason: state.change_reason.trim() })
        : await createPolicy(buildCreateBody(state))
      if (mounted.current) onSaved(saved)
    } catch (err) {
      const described = describeError(err)
      if (!mounted.current) return
      setFailure(described)
      setServerErrors(described.fieldErrors)
      if (described.kind === 'unauthenticated' || described.kind === 'forbidden') onAuthFailure(described)
    } finally {
      inFlight.current = false
      if (mounted.current) setSubmitting(false)
    }
  }

  const renderParam = (p: ParamSpec) => {
    const key = `param:${p.name}`
    const pid = id(`param-${p.name}`)
    const error = shown(key)
    const describedBy = error ? `${pid}-error` : `${pid}-hint`
    if (p.kind === 'bool') {
      return (
        <div key={p.name} className="flex items-center gap-2 pt-6">
          <input
            id={pid}
            type="checkbox"
            checked={state.params[p.name] === 'true'}
            onChange={(e) => setParam(p.name, e.target.checked ? 'true' : 'false')}
            className="h-4 w-4 rounded border-slate-300 text-brand-600 focus:ring-brand-500"
          />
          <label htmlFor={pid} className="text-sm font-medium text-slate-700">
            {p.label}
          </label>
        </div>
      )
    }
    return (
      <Field key={p.name} id={pid} label={p.label} error={error} hint={p.hint}>
        {p.kind === 'choice' ? (
          <select id={pid} value={state.params[p.name] ?? ''} onChange={(e) => setParam(p.name, e.target.value)} aria-describedby={describedBy} aria-invalid={!!error} className={inputClass}>
            <option value="">Default ({p.defaultValue})</option>
            {p.choices.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        ) : (
          <input
            id={pid}
            inputMode="numeric"
            value={state.params[p.name] ?? ''}
            onChange={(e) => setParam(p.name, e.target.value)}
            aria-describedby={describedBy}
            aria-invalid={!!error}
            className={inputClass}
          />
        )}
      </Field>
    )
  }

  const scopeField = (key: 'connection_name' | 'schema_name' | 'table_name' | 'column_name', label: string, hint?: string) => (
    <Field id={id(key)} label={label} error={shown(key)} hint={hint} required={key === 'connection_name' && state.decision === 'ALLOW'}>
      {key === 'connection_name' && connections ? (
        <select id={id(key)} value={state[key]} onChange={(e) => set(key, e.target.value)} aria-invalid={!!shown(key)} className={inputClass}>
          <option value="">All connections</option>
          {[...new Set([...connections, ...(state[key] ? [state[key]] : [])])].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      ) : (
        <input id={id(key)} value={state[key]} maxLength={key === 'connection_name' ? 64 : 128} onChange={(e) => set(key, e.target.value)} aria-invalid={!!shown(key)} className={inputClass} placeholder="Any" />
      )}
    </Field>
  )

  const conflict = failure?.kind === 'version_conflict'
  const unchanged = editing && changes !== null && !hasChanges(changes)

  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="space-y-6" data-testid="policy-form">
      {locked && (
        <div role="alert" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900" data-testid="locked-notice">
          This ALLOW policy is active. Active ALLOW policies cannot be edited: deactivate it first, then edit and re-activate it.
        </div>
      )}
      {editing && wasActive && !locked && (
        <div role="note" className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
          This policy is active. Saved changes take effect immediately and are recorded as a new version.
        </div>
      )}

      <fieldset disabled={locked || submitting} className="space-y-6">
        <section className="space-y-3">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Basic information</h3>
          <Field id={id('name')} label="Policy name" required error={shown('name')}>
            <input id={id('name')} value={state.name} maxLength={120} onChange={(e) => set('name', e.target.value)} aria-invalid={!!shown('name')} className={inputClass} />
          </Field>
          <Field id={id('description')} label="Description" error={shown('description')}>
            <textarea id={id('description')} value={state.description} maxLength={500} rows={2} onChange={(e) => set('description', e.target.value)} aria-invalid={!!shown('description')} className={inputClass} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field id={id('decision')} label="Decision" required error={shown('decision')}>
              <select id={id('decision')} value={state.decision} onChange={(e) => set('decision', e.target.value as PolicyFormState['decision'])} aria-invalid={!!shown('decision')} className={inputClass}>
                <option value="">Select a decision…</option>
                {DECISIONS.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </Field>
            <Field id={id('priority')} label="Priority" required error={shown('priority')} hint="0 to 1000. Higher wins only after severity and specificity.">
              <input id={id('priority')} inputMode="numeric" value={state.priority} onChange={(e) => set('priority', e.target.value)} aria-invalid={!!shown('priority')} className={inputClass} />
            </Field>
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Scope</h3>
          <div className="grid gap-3 sm:grid-cols-2">
            {scopeField('connection_name', 'Connection')}
            {scopeField('schema_name', 'Schema', 'Needs a connection.')}
            {scopeField('table_name', 'Table', 'Needs a schema.')}
            {scopeField('column_name', 'Column', 'Needs a table.')}
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Selectors</h3>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field id={id('role')} label="Role" required error={shown('role')}>
              <select id={id('role')} value={state.role} onChange={(e) => set('role', e.target.value as PolicyFormState['role'])} aria-invalid={!!shown('role')} className={inputClass}>
                <option value="">Select a role…</option>
                {ROLES.map((r) => (
                  <option key={r} value={r} disabled={r === '*' && state.decision === 'ALLOW'}>
                    {roleLabel(r)}
                  </option>
                ))}
              </select>
            </Field>
            <Field id={id('classification')} label="Classification" error={shown('classification')}>
              <select id={id('classification')} value={state.classification} onChange={(e) => set('classification', e.target.value as Classification | '')} className={inputClass}>
                <option value="">Any</option>
                {CLASSIFICATIONS.map((c) => (
                  <option key={c} value={c}>
                    {CLASSIFICATION_LABEL[c]}
                  </option>
                ))}
              </select>
            </Field>
            <Field id={id('detected_type')} label="Detected data type" error={shown('detected_type')}>
              <select id={id('detected_type')} value={state.detected_type} onChange={(e) => set('detected_type', e.target.value)} className={inputClass}>
                <option value="">Any</option>
                {[...new Set([...DETECTED_TYPES, ...(state.detected_type ? [state.detected_type] : [])])].map((t) => (
                  <option key={t} value={t}>
                    {typeLabel(t)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
        </section>

        {state.decision === 'MASK' && (
          <section className="space-y-3" data-testid="mask-config">
            <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Masking configuration</h3>
            <Field id={id('strategy')} label="Strategy" required error={shown('strategy')} hint={spec && !spec.unavailableReason ? spec.description : undefined}>
              <select
                id={id('strategy')}
                value={state.strategy}
                onChange={(e) => {
                  set('strategy', e.target.value as PolicyFormState['strategy'])
                  setState((s) => ({ ...s, params: {} }))
                }}
                aria-invalid={!!shown('strategy')}
                className={inputClass}
              >
                <option value="">Select a strategy…</option>
                {STRATEGIES.map((s) => (
                  <option key={s.name} value={s.name} disabled={!!s.unavailableReason}>
                    {s.label} ({s.name}){s.unavailableReason ? ' - unavailable' : ''}
                  </option>
                ))}
              </select>
            </Field>
            {serverErrors.strategy_params && (
              <p role="alert" className="text-xs text-red-700">
                {serverErrors.strategy_params}
              </p>
            )}
            {spec?.requiresHmac && (
              <p role="note" className="text-xs text-slate-600">
                HASH_MASK uses a server-side secret. It can be saved without one, but it cannot be activated until the backend has HMAC_SECRET configured.
              </p>
            )}
            {spec && spec.params.length > 0 && <div className="grid gap-3 sm:grid-cols-2">{spec.params.map(renderParam)}</div>}
          </section>
        )}

        {state.decision === 'ALLOW' && (
          <section className="space-y-3" data-testid="allow-config">
            <div role="alert" data-testid="allow-warning" className="flex gap-3 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="space-y-2">
                <p>{ALLOW_POLICY_HELP}</p>
                <p data-testid="allow-floor-note">
                  ALLOW never bypasses the configured or adaptive risk floors. When those floors are MASK, returned values stay masked even if this policy matches.
                </p>
              </div>
            </div>
          </section>
        )}

        <section className="space-y-3">
          <Field
            id={id('justification')}
            label="Justification"
            required={state.decision === 'ALLOW'}
            error={shown('justification')}
            hint={state.decision === 'ALLOW' ? 'At least 10 characters; recorded with the policy.' : 'Optional.'}
          >
            <textarea id={id('justification')} value={state.justification} maxLength={500} rows={2} onChange={(e) => set('justification', e.target.value)} aria-invalid={!!shown('justification')} className={inputClass} />
          </Field>
          <Field id={id('change_reason')} label="Change reason" required={editing} error={shown('change_reason')} hint={editing ? '5 to 300 characters; stored in the version history.' : 'Optional note stored with version 1.'}>
            <input id={id('change_reason')} value={state.change_reason} maxLength={300} onChange={(e) => set('change_reason', e.target.value)} aria-invalid={!!shown('change_reason')} className={inputClass} />
          </Field>
        </section>
      </fieldset>

      {!editing && (
        <p className="text-xs text-slate-500">New policies are created inactive. They have no effect until an administrator activates them.</p>
      )}
      {unchanged && attempted && <p role="alert" className="text-sm text-slate-700">Nothing has changed yet.</p>}

      {failure && (
        <PolicyErrorNotice error={failure}>
          {conflict && (
            <div data-testid="conflict-help" className="space-y-2">
              <p>
                The policy changed after you loaded it. Your unsaved edits were not applied and will be discarded when you refresh. Refresh to load the latest version, review it, and submit again.
              </p>
              {onRefresh && (
                <button type="button" onClick={onRefresh} className="inline-flex items-center gap-2 rounded-lg border border-red-300 bg-white px-3 py-1.5 text-sm font-medium text-red-800 hover:bg-red-50">
                  <RefreshCw className="h-4 w-4" aria-hidden="true" />
                  Refresh policy
                </button>
              )}
            </div>
          )}
        </PolicyErrorNotice>
      )}

      <div className="flex justify-end gap-2 border-t border-slate-200 pt-4">
        <button type="button" onClick={onCancel} disabled={submitting} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
          Cancel
        </button>
        <button type="submit" disabled={submitting || locked || conflict} className="rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:cursor-not-allowed disabled:opacity-50">
          {submitting ? 'Saving…' : editing ? 'Save changes' : 'Create policy'}
        </button>
      </div>
    </form>
  )
}
