import type { Classification } from './scans'
import {
  DEFAULT_PRIORITY,
  MAX_PRIORITY,
  MAX_REASON_LENGTH,
  MIN_ALLOW_JUSTIFICATION_LENGTH,
  MIN_REASON_LENGTH,
  strategySpec,
  type Decision,
  type ParamSpec,
  type ParamValue,
  type Policy,
  type PolicyChanges,
  type PolicyCreateBody,
  type PolicyRole,
  type StrategyName,
  type StrategySpec,
} from './policies'

// Form state <-> API bodies. Everything here is a convenience pre-check: the backend validates again and stays the
// only authority, so a rule that is missing or stricter here can never weaken protection.

export interface PolicyFormState {
  name: string
  description: string
  decision: Decision | ''
  priority: string
  connection_name: string
  schema_name: string
  table_name: string
  column_name: string
  role: PolicyRole | ''
  classification: Classification | ''
  detected_type: string
  strategy: StrategyName | ''
  /** Strategy parameters as the user typed them (booleans as 'true' / 'false'). */
  params: Record<string, string>
  justification: string
  change_reason: string
}

/** Error keys are form field names, or `param:<name>` for a strategy parameter. */
export type FormErrors = Record<string, string>

export const emptyForm = (): PolicyFormState => ({
  name: '',
  description: '',
  decision: '', // nothing is preselected - in particular never ALLOW
  priority: String(DEFAULT_PRIORITY),
  connection_name: '',
  schema_name: '',
  table_name: '',
  column_name: '',
  role: '',
  classification: '',
  detected_type: '',
  strategy: '',
  params: {},
  justification: '',
  change_reason: '',
})

export function formFromPolicy(p: Policy): PolicyFormState {
  const params: Record<string, string> = {}
  for (const [k, v] of Object.entries(p.strategy_params ?? {})) params[k] = String(v)
  return {
    name: p.name,
    description: p.description ?? '',
    decision: p.decision,
    priority: String(p.priority),
    connection_name: p.connection_name ?? '',
    schema_name: p.schema_name ?? '',
    table_name: p.table_name ?? '',
    column_name: p.column_name ?? '',
    role: p.role,
    classification: p.classification ?? '',
    detected_type: p.detected_type ?? '',
    strategy: p.strategy ?? '',
    params,
    justification: p.justification ?? '',
    change_reason: '',
  }
}

const WHOLE = /^\d+$/

function checkParam(spec: ParamSpec, raw: string | undefined): string | null {
  const value = (raw ?? '').trim()
  if (spec.kind === 'int') {
    if (value === '') return null // optional: the backend default applies
    if (!WHOLE.test(value)) return `${spec.label}: enter a whole number.`
    const n = Number(value)
    if (n < spec.min || n > spec.max) return `${spec.label}: must be between ${spec.min} and ${spec.max}.`
  } else if (spec.kind === 'choice') {
    if (value !== '' && !spec.choices.includes(value)) return `${spec.label}: choose one of the listed characters.`
  }
  return null
}

export interface ValidateOptions {
  mode: 'create' | 'edit'
  /** Edit only: the loaded policy's current active state (the backend refuses to edit active ALLOW policies). */
  wasActive?: boolean
  wasAllow?: boolean
}

export function validateForm(s: PolicyFormState, opts: ValidateOptions): FormErrors {
  const e: FormErrors = {}
  const name = s.name.trim()
  if (!name) e.name = 'Enter a policy name.'
  else if (name.length > 120) e.name = 'The name can have at most 120 characters.'
  if (s.description.trim().length > 500) e.description = 'The description can have at most 500 characters.'

  if (!s.decision) e.decision = 'Choose a decision.'
  const priority = s.priority.trim()
  if (!WHOLE.test(priority) || Number(priority) > MAX_PRIORITY) e.priority = `Priority must be a whole number from 0 to ${MAX_PRIORITY}.`

  if (!s.role) e.role = 'Choose a role.'

  const limits: [keyof PolicyFormState, number][] = [['connection_name', 64], ['schema_name', 128], ['table_name', 128], ['column_name', 128]]
  for (const [key, max] of limits) {
    if ((s[key] as string).trim().length > max) e[key] = `At most ${max} characters.`
  }
  if (s.schema_name.trim() && !s.connection_name.trim()) e.schema_name = 'A schema needs a connection.'
  if (s.table_name.trim() && !s.schema_name.trim()) e.table_name = 'A table needs a schema.'
  if (s.column_name.trim() && !s.table_name.trim()) e.column_name = 'A column needs a table.'

  if (s.decision === 'MASK') {
    const spec = strategySpec(s.strategy)
    if (!s.strategy) e.strategy = 'Choose a masking strategy.'
    else if (!spec) e.strategy = 'Unknown masking strategy.'
    else if (spec.unavailableReason) e.strategy = spec.unavailableReason
    else {
      const type = s.detected_type.trim()
      if (spec.onlyForTypes && type && !spec.onlyForTypes.includes(type)) e.strategy = `${spec.label} only suits ${spec.onlyForTypes.join(', ')} columns.`
      if (type && spec.excludedTypes.includes(type)) e.strategy = `${spec.label} cannot be used for ${type} columns.`
      for (const p of spec.params) {
        const problem = checkParam(p, s.params[p.name])
        if (problem) e[`param:${p.name}`] = problem
      }
      if (spec.sumLimit) {
        const [a, b] = spec.sumLimit.params
        const total = (Number(s.params[a]) || 0) + (Number(s.params[b]) || 0)
        if (!e[`param:${a}`] && !e[`param:${b}`] && total > spec.sumLimit.max) {
          e[`param:${b}`] = `Characters kept at the start and end together cannot exceed ${spec.sumLimit.max}.`
        }
      }
    }
  }

  if (s.decision === 'ALLOW') {
    if (s.role === '*') e.role = 'An ALLOW policy must name one exact role, not "any role".'
    if (!s.connection_name.trim()) e.connection_name = 'An ALLOW policy must be scoped to a connection.'
    if (s.justification.trim().length < MIN_ALLOW_JUSTIFICATION_LENGTH) {
      e.justification = `An ALLOW policy needs a justification of at least ${MIN_ALLOW_JUSTIFICATION_LENGTH} characters.`
    }
  }
  if (s.justification.trim().length > 500) e.justification = 'The justification can have at most 500 characters.'

  const reason = s.change_reason.trim()
  if (opts.mode === 'edit' || reason) {
    if (reason.length < MIN_REASON_LENGTH || reason.length > MAX_REASON_LENGTH) {
      e.change_reason = `Enter a change reason of ${MIN_REASON_LENGTH} to ${MAX_REASON_LENGTH} characters.`
    }
  }

  if (opts.mode === 'edit' && opts.wasActive && (opts.wasAllow || s.decision === 'ALLOW')) {
    e.decision = 'Active ALLOW policies cannot be edited, and an active policy cannot become ALLOW. Deactivate the policy first.'
  }
  return e
}

// ---- building the request ---------------------------------------------------------------------------------------
function buildParams(spec: StrategySpec, params: Record<string, string>, preserved: Record<string, ParamValue>): Record<string, ParamValue> {
  const out: Record<string, ParamValue> = { ...preserved }
  for (const p of spec.params) {
    const value = (params[p.name] ?? '').trim()
    if (p.kind === 'bool') out[p.name] = value === 'true'
    else if (p.kind === 'int') {
      if (value !== '') out[p.name] = Number(value)
      else delete out[p.name]
    } else if (value !== '') out[p.name] = value
    else delete out[p.name]
  }
  return out
}

const orNull = (v: string): string | null => (v.trim() === '' ? null : v.trim())

/** The strategy and parameters for a state (`null`s when the decision is not MASK). */
function strategyPart(s: PolicyFormState, stored?: Policy): { strategy: StrategyName | null; params: Record<string, ParamValue> | null } {
  if (s.decision !== 'MASK' || !s.strategy) return { strategy: null, params: null }
  const spec = strategySpec(s.strategy)
  if (!spec) return { strategy: null, params: null }
  const sameStrategy = stored?.strategy === s.strategy
  const known = new Set(spec.params.map((p) => p.name))
  const preserved: Record<string, ParamValue> = {}
  if (sameStrategy && stored) {
    for (const [k, v] of Object.entries(stored.strategy_params)) if (!known.has(k)) preserved[k] = v // e.g. HASH key_label
  }
  return { strategy: s.strategy, params: buildParams(spec, s.params, preserved) }
}

/** Call only with a valid state. Only non-empty fields are sent; nothing server-controlled is representable. */
export function buildCreateBody(s: PolicyFormState): PolicyCreateBody {
  const body: PolicyCreateBody = {
    name: s.name.trim(),
    role: s.role as PolicyRole,
    decision: s.decision as Decision,
    priority: Number(s.priority.trim()),
  }
  if (orNull(s.description)) body.description = s.description.trim()
  if (orNull(s.connection_name)) body.connection_name = s.connection_name.trim()
  if (orNull(s.schema_name)) body.schema_name = s.schema_name.trim()
  if (orNull(s.table_name)) body.table_name = s.table_name.trim()
  if (orNull(s.column_name)) body.column_name = s.column_name.trim()
  if (orNull(s.detected_type)) body.detected_type = s.detected_type.trim()
  if (s.classification) body.classification = s.classification
  if (orNull(s.justification)) body.justification = s.justification.trim()
  if (orNull(s.change_reason)) body.change_reason = s.change_reason.trim()
  const { strategy, params } = strategyPart(s)
  if (strategy && params) {
    body.strategy = strategy
    body.strategy_params = params
  }
  return body
}

const stable = (v: Record<string, ParamValue> | null | undefined) =>
  JSON.stringify(Object.entries(v ?? {}).sort(([a], [b]) => a.localeCompare(b)))

/** Only the fields that differ from the loaded policy (an explicit null clears a nullable field). */
export function buildChanges(p: Policy, s: PolicyFormState): PolicyChanges {
  const changes: PolicyChanges = {}
  const name = s.name.trim()
  if (name !== p.name) changes.name = name
  const text = (key: 'description' | 'connection_name' | 'schema_name' | 'table_name' | 'column_name' | 'detected_type' | 'justification') => {
    const next = orNull(s[key])
    if (next !== (p[key] ?? null)) changes[key] = next
  }
  text('description')
  text('connection_name')
  text('schema_name')
  text('table_name')
  text('column_name')
  text('detected_type')
  text('justification')
  const classification = s.classification || null
  if (classification !== (p.classification ?? null)) changes.classification = classification
  if (s.role !== p.role) changes.role = s.role as PolicyRole
  if (s.decision !== p.decision) changes.decision = s.decision as Decision
  const priority = Number(s.priority.trim())
  if (priority !== p.priority) changes.priority = priority
  const { strategy, params } = strategyPart(s, p)
  if (strategy !== p.strategy) changes.strategy = strategy
  if (stable(params) !== stable(p.strategy_params) || (strategy !== p.strategy && params !== null)) changes.strategy_params = params
  return changes
}

export const hasChanges = (c: PolicyChanges) => Object.keys(c).length > 0
