import { useId, useState, type FormEvent } from 'react'
import { Loader2, Save } from 'lucide-react'
import PolicyErrorNotice from '../policies/PolicyErrorNotice'
import { SemanticsBadge } from './Badges'
import ThresholdRanges from './ThresholdRanges'
import {
  MAX_DESCRIPTION_LENGTH,
  MAX_NAME_LENGTH,
  MAX_REASON_LENGTH,
  MIN_REASON_LENGTH,
  createRiskPolicyDraft,
  describeRiskError,
  parseWhole,
  thresholdBody,
  semanticsLabel,
  updateRiskPolicyDraft,
  type RiskPolicy,
  type ScoringSemantics,
  type SignalCatalogue,
} from '../../lib/riskPolicies'
import type { DescribedError } from '../../lib/policyErrors'

interface Props {
  catalogue: SignalCatalogue
  /** The DRAFT being edited, or null to create one. */
  draft: RiskPolicy | null
  /** Where a new draft starts from (the ACTIVE policy the backend returned); null = blank fields. */
  template: RiskPolicy | null
  onCancel: () => void
  onSaved: (policy: RiskPolicy) => void
  onAuthFailure: () => void
  /** Reload the latest copy after a concurrent change. */
  onRefresh?: () => void
}

const inputClass =
  'mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500'

/** Create / edit a DRAFT. Only the SHAPE of the input is checked here; the backend validates every rule again. */
export default function RiskPolicyEditor({ catalogue, draft, template, onCancel, onSaved, onAuthFailure, onRefresh }: Props) {
  const source = draft ?? template
  const uid = useId()
  const [name, setName] = useState(draft?.policy_name ?? (template ? `${template.policy_name} (new draft)` : ''))
  const [description, setDescription] = useState(source?.description ?? '')
  const [weights, setWeights] = useState<Record<string, string>>(() =>
    Object.fromEntries(catalogue.signals.map((s) => [s.signal, source?.weights[s.signal] !== undefined ? String(source.weights[s.signal]) : ''])),
  )
  const [lowMax, setLowMax] = useState(source ? String(source.thresholds.low_max) : '')
  const [mediumMax, setMediumMax] = useState(source ? String(source.thresholds.medium_max) : '')
  const [reason, setReason] = useState('')
  // A new draft starts with NO semantics selected: the administrator must choose one (the template is not copied).
  const [semantics, setSemantics] = useState<ScoringSemantics | null>(draft?.scoring_semantics ?? null)
  const [submitted, setSubmitted] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<DescribedError | null>(null)

  const max = catalogue.maximum_score
  const low = parseWhole(lowMax)
  const medium = parseWhole(mediumMax)
  const problems: Record<string, string> = {}
  if (!name.trim()) problems.name = 'Enter a name.'
  for (const s of catalogue.signals) {
    if (parseWhole(weights[s.signal] ?? '') === null) problems[`weight:${s.signal}`] = 'Enter a whole number, zero or more.'
  }
  if (low === null) problems.low = 'Enter a whole number.'
  if (medium === null) problems.medium = 'Enter a whole number.'
  if (low !== null && medium !== null && !(low < medium && medium < max)) {
    problems.order = `The highest LOW score must be below the highest MEDIUM score, which must be below ${max}.`
  }
  if (!draft && semantics === null) problems.semantics = 'Choose the scoring semantics for this policy.'
  if (reason.trim().length < MIN_REASON_LENGTH) problems.reason = `Give a reason of at least ${MIN_REASON_LENGTH} characters.`
  const valid = Object.keys(problems).length === 0

  const livePreview =
    low !== null && medium !== null && low < medium && medium < max
      ? { low_min: 0, low_max: low, medium_min: low + 1, medium_max: medium, high_min: medium + 1, high_max: max }
      : null

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setSubmitted(true)
    if (!valid || saving || low === null || medium === null || (!draft && semantics === null)) return
    setSaving(true)
    setError(null)
    const body = {
      policy_name: name.trim(),
      description: description.trim() || null,
      weights: Object.fromEntries(catalogue.signals.map((s) => [s.signal, parseWhole(weights[s.signal]) as number])),
      thresholds: thresholdBody(low, medium),
    }
    try {
      const saved = draft
        ? await updateRiskPolicyDraft(draft.id, body, draft.revision, reason.trim())
        : await createRiskPolicyDraft(body, semantics as ScoringSemantics, reason.trim())
      onSaved(saved)
    } catch (err) {
      const described = describeRiskError(err)
      setError(described)
      if (described.kind === 'unauthenticated' || described.kind === 'forbidden') onAuthFailure()
    } finally {
      setSaving(false)
    }
  }

  const show = (key: string) => (submitted ? problems[key] : undefined)

  return (
    <form onSubmit={submit} noValidate className="space-y-5" data-testid="risk-policy-editor" aria-label={draft ? 'Edit draft' : 'Create draft'}>
      <p className="rounded-lg bg-sky-50 p-3 text-sm text-sky-900">
        {draft ? 'You are editing a DRAFT. ' : 'A new policy is saved as a DRAFT and has no effect until it is activated. '}
        Scoring weights and thresholds are stored by the backend; nothing entered here changes any score until activation.
      </p>

      <div>
        <label htmlFor={`${uid}-name`} className="block text-sm font-medium text-slate-800">
          Policy name
        </label>
        <input id={`${uid}-name`} value={name} maxLength={MAX_NAME_LENGTH} onChange={(e) => setName(e.target.value)} className={inputClass} aria-invalid={!!show('name')} />
        {show('name') && <p className="mt-1 text-xs text-red-700">{show('name')}</p>}
      </div>
      <div>
        <label htmlFor={`${uid}-desc`} className="block text-sm font-medium text-slate-800">
          Description (optional)
        </label>
        <textarea id={`${uid}-desc`} value={description} maxLength={MAX_DESCRIPTION_LENGTH} rows={2} onChange={(e) => setDescription(e.target.value)} className={inputClass} />
      </div>

      {draft ? (
        <div data-testid="editor-semantics-fixed" className="space-y-1 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm">
          <p className="flex flex-wrap items-center gap-2 font-medium text-slate-900">
            Scoring semantics <SemanticsBadge value={draft.scoring_semantics} catalogue={catalogue} />
          </p>
          <p className="text-xs text-slate-600">
            Fixed when this version was created and cannot be changed here. To use the other semantics, create a new draft and choose it explicitly.
          </p>
        </div>
      ) : (
        <fieldset className="space-y-2" data-testid="editor-semantics" aria-invalid={!!show('semantics')}>
          <legend className="text-sm font-semibold text-slate-900">Scoring semantics (required)</legend>
          <p className="text-xs text-slate-500">
            Decides how sensitive-data access is scored. It is fixed for the life of this version: drafts cannot change it later and clones keep it.
            {template && ` The active policy uses semantics ${semanticsLabel(template.scoring_semantics, catalogue)}; nothing is selected for you.`}
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            {catalogue.scoring_semantics.map((s) => (
              <label
                key={s.value}
                className={`flex cursor-pointer gap-2 rounded-lg border p-3 text-sm ${semantics === s.value ? 'border-brand-500 bg-brand-50' : 'border-slate-300 bg-white'}`}
              >
                <input
                  type="radio"
                  name={`${uid}-semantics`}
                  value={s.value}
                  checked={semantics === s.value}
                  onChange={() => setSemantics(s.value)}
                  className="mt-0.5"
                  aria-describedby={`${uid}-semantics-${s.value}`}
                />
                <span>
                  <span className="block font-medium text-slate-900">{s.label}</span>
                  <span id={`${uid}-semantics-${s.value}`} className="block text-xs text-slate-600">
                    {s.description}
                  </span>
                </span>
              </label>
            ))}
          </div>
          {show('semantics') && <p className="text-xs text-red-700">{show('semantics')}</p>}
        </fieldset>
      )}

      <fieldset className="space-y-3">
        <legend className="text-sm font-semibold text-slate-900">Signal weights</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          {catalogue.signals.map((s) => (
            <div key={s.signal}>
              <label htmlFor={`${uid}-w-${s.signal}`} className="block text-sm font-medium text-slate-800">
                {s.signal}
              </label>
              <p className="text-xs text-slate-500">
                {s.description}
                {!s.evaluated && <span className="ml-1 font-medium text-amber-700">(not evaluated yet — no effect on scores)</span>}
              </p>
              <input
                id={`${uid}-w-${s.signal}`}
                inputMode="numeric"
                value={weights[s.signal] ?? ''}
                onChange={(e) => setWeights((w) => ({ ...w, [s.signal]: e.target.value }))}
                className={inputClass}
                aria-invalid={!!show(`weight:${s.signal}`)}
              />
              {show(`weight:${s.signal}`) && <p className="mt-1 text-xs text-red-700">{show(`weight:${s.signal}`)}</p>}
            </div>
          ))}
        </div>
      </fieldset>

      <fieldset className="space-y-3">
        <legend className="text-sm font-semibold text-slate-900">Risk level thresholds (maximum score {max})</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor={`${uid}-low`} className="block text-sm font-medium text-slate-800">
              Highest LOW score
            </label>
            <input id={`${uid}-low`} inputMode="numeric" value={lowMax} onChange={(e) => setLowMax(e.target.value)} className={inputClass} aria-invalid={!!show('low')} />
            {show('low') && <p className="mt-1 text-xs text-red-700">{show('low')}</p>}
          </div>
          <div>
            <label htmlFor={`${uid}-medium`} className="block text-sm font-medium text-slate-800">
              Highest MEDIUM score
            </label>
            <input id={`${uid}-medium`} inputMode="numeric" value={mediumMax} onChange={(e) => setMediumMax(e.target.value)} className={inputClass} aria-invalid={!!show('medium')} />
            {show('medium') && <p className="mt-1 text-xs text-red-700">{show('medium')}</p>}
          </div>
        </div>
        <p className="text-xs text-slate-500">LOW starts at 0. MEDIUM starts right after LOW and HIGH right after MEDIUM, so the ranges never overlap or leave a gap.</p>
        {show('order') && <p className="text-xs text-red-700">{show('order')}</p>}
        {livePreview && <ThresholdRanges thresholds={livePreview} />}
      </fieldset>

      <div>
        <label htmlFor={`${uid}-reason`} className="block text-sm font-medium text-slate-800">
          Reason for this change
        </label>
        <input id={`${uid}-reason`} value={reason} maxLength={MAX_REASON_LENGTH} onChange={(e) => setReason(e.target.value)} className={inputClass} aria-invalid={!!show('reason')} />
        {show('reason') && <p className="mt-1 text-xs text-red-700">{show('reason')}</p>}
      </div>

      {error && (
        <PolicyErrorNotice error={error}>
          {onRefresh && (error.kind === 'version_conflict' || error.kind === 'conflict') && (
            <button type="button" onClick={onRefresh} className="font-medium underline">
              Reload the latest version
            </button>
          )}
        </PolicyErrorNotice>
      )}

      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} disabled={saving} className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
          Cancel
        </button>
        <button type="submit" disabled={saving} className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-60">
          {saving ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Save className="h-4 w-4" aria-hidden="true" />}
          {draft ? 'Save draft' : 'Create draft'}
        </button>
      </div>
    </form>
  )
}
