import { apiGet, apiPatchJson, apiPostJson } from './api'
import type { Classification } from './scans'

// Mirrors backend/app/schemas/policy.py (Phase 4A.5). The API has no field for an actor, an id to assign, a version to
// assign or an active flag, and this client never sends one: those are decided by the server.

export type Decision = 'ALLOW' | 'MASK' | 'DENY'
export type PolicyRole = 'Admin' | 'Support' | 'Analyst' | '*'
export type StrategyName = 'FULL_MASK' | 'PARTIAL_MASK' | 'EMAIL_MASK' | 'HASH_MASK' | 'CUSTOM_MASK'
export type ChangeType = 'create' | 'update' | 'activate' | 'deactivate'
export type ParamValue = string | number | boolean

export const DECISIONS: Decision[] = ['MASK', 'DENY', 'ALLOW']
export const ROLES: PolicyRole[] = ['Admin', 'Support', 'Analyst', '*']
export const MASK_CHARS = ['*', '#', 'X', '\u2022'] as const

export const MIN_REASON_LENGTH = 5
export const MAX_REASON_LENGTH = 300
export const MIN_ALLOW_JUSTIFICATION_LENGTH = 10
export const MAX_PRIORITY = 1000
export const DEFAULT_PRIORITY = 100

export const roleLabel = (r: string) => (r === '*' ? 'Any role (*)' : r)

type Scoped = { connection_name: string | null; schema_name: string | null; table_name: string | null; column_name: string | null }

/** Where a policy applies, most general first; empty parts mean "any". */
export const scopeLabel = (p: Scoped) =>
  [p.connection_name, p.schema_name, p.table_name, p.column_name].filter((x): x is string => !!x).join(' › ') || 'All connections'

/** `key: value` pairs of strategy parameters for display. */
export const paramsLabel = (params: Record<string, ParamValue>) =>
  Object.entries(params)
    .map(([k, v]) => `${k}: ${String(v)}`)
    .join(', ')

// ---- strategy parameters --------------------------------------------------------------------------------------
// The backend has no "strategy options" endpoint, so this table mirrors backend/app/services/policy/strategies.py.
// It only drives which inputs are shown and the inline hints; the backend validates every request again and is the
// only authority (a mismatch simply surfaces as the backend's 422).
export interface IntParam {
  kind: 'int'
  name: string
  label: string
  min: number
  max: number
  hint: string
}
export interface ChoiceParam {
  kind: 'choice'
  name: string
  label: string
  choices: readonly string[]
  defaultValue: string
  hint: string
}
export interface BoolParam {
  kind: 'bool'
  name: string
  label: string
  hint: string
}
export type ParamSpec = IntParam | ChoiceParam | BoolParam

export interface StrategySpec {
  name: StrategyName
  label: string
  description: string
  params: ParamSpec[]
  /** Detected types the strategy suits (null = any). */
  onlyForTypes: readonly string[] | null
  excludedTypes: readonly string[]
  /** Combined visible-character limit, e.g. PARTIAL_MASK keep_first + keep_last <= 12. */
  sumLimit?: { params: [string, string]; max: number }
  requiresHmac: boolean
  /** CUSTOM_MASK: only ids from the backend's code-registered allow-list, which is empty in Phase 4A. */
  unavailableReason?: string
}

const maskChar: ChoiceParam = {
  kind: 'choice',
  name: 'mask_char',
  label: 'Mask character',
  choices: MASK_CHARS,
  defaultValue: '*',
  hint: 'Character used for masked positions.',
}

export const STRATEGIES: StrategySpec[] = [
  {
    name: 'FULL_MASK',
    label: 'Full mask',
    description: 'Replace the whole value with a fixed mask. Strongest masking.',
    params: [
      maskChar,
      { kind: 'int', name: 'fixed_length', label: 'Fixed length (optional)', min: 1, max: 32, hint: 'Leave empty to hide the original length.' },
    ],
    onlyForTypes: null,
    excludedTypes: [],
    requiresHmac: false,
  },
  {
    name: 'PARTIAL_MASK',
    label: 'Partial mask',
    description: 'Keep a few leading/trailing characters and mask the rest.',
    params: [
      { kind: 'int', name: 'keep_first', label: 'Characters kept at the start', min: 0, max: 8, hint: '0 to 8 (default 0).' },
      { kind: 'int', name: 'keep_last', label: 'Characters kept at the end', min: 0, max: 8, hint: '0 to 8 (default 4).' },
      maskChar,
    ],
    onlyForTypes: null,
    excludedTypes: ['FREE_TEXT'],
    sumLimit: { params: ['keep_first', 'keep_last'], max: 12 },
    requiresHmac: false,
  },
  {
    name: 'EMAIL_MASK',
    label: 'E-mail mask',
    description: 'Keep a short prefix of an e-mail address and mask the rest.',
    params: [
      { kind: 'int', name: 'keep_first', label: 'Characters kept in the local part', min: 0, max: 3, hint: '0 to 3 (default 1).' },
      { kind: 'bool', name: 'mask_domain', label: 'Also mask the domain', hint: 'Off by default.' },
      maskChar,
    ],
    onlyForTypes: ['EMAIL'],
    excludedTypes: [],
    requiresHmac: false,
  },
  {
    name: 'HASH_MASK',
    label: 'Hash mask',
    description: 'Replace the value with a keyed (HMAC-SHA256) digest; stable for joins. Needs the server HMAC secret to activate.',
    params: [{ kind: 'int', name: 'hex_length', label: 'Hex length', min: 8, max: 64, hint: '8 to 64 (default 16).' }],
    onlyForTypes: null,
    excludedTypes: [],
    requiresHmac: true,
  },
  {
    name: 'CUSTOM_MASK',
    label: 'Custom mask',
    description: 'A named, code-registered masking routine.',
    params: [],
    onlyForTypes: null,
    excludedTypes: [],
    requiresHmac: false,
    unavailableReason: 'No custom masks are registered on the server yet (empty allow-list), so this strategy cannot be used.',
  },
]

export const strategySpec = (name: string): StrategySpec | undefined => STRATEGIES.find((s) => s.name === name)

// ---- API shapes -----------------------------------------------------------------------------------------------
export interface Policy {
  id: number
  name: string
  description: string | null
  connection_name: string | null
  schema_name: string | null
  table_name: string | null
  column_name: string | null
  detected_type: string | null
  classification: Classification | null
  role: PolicyRole
  decision: Decision
  strategy: StrategyName | null
  strategy_params: Record<string, ParamValue>
  priority: number
  justification: string | null
  is_active: boolean
  version: number
  created_by: string
  updated_by: string
  created_at: string
  updated_at: string
  activated_by: string | null
  activated_at: string | null
  deactivated_by: string | null
  deactivated_at: string | null
}

export interface PolicyList {
  items: Policy[]
  total: number
  page: number
  page_size: number
}

export interface PolicyVersion {
  id: number
  policy_id: number
  version: number
  change_type: ChangeType
  change_reason: string | null
  name: string
  connection_name: string | null
  schema_name: string | null
  table_name: string | null
  column_name: string | null
  detected_type: string | null
  classification: Classification | null
  role: PolicyRole
  decision: Decision
  strategy: StrategyName | null
  strategy_params: Record<string, ParamValue>
  priority: number
  justification: string | null
  is_active: boolean
  changed_by: string
  changed_at: string
}

export interface PolicyVersionList {
  items: PolicyVersion[]
  total: number
  page: number
  page_size: number
}

/** The fields a client may send to create a policy. Nothing server-controlled is representable here. */
export interface PolicyCreateBody {
  name: string
  description?: string
  connection_name?: string
  schema_name?: string
  table_name?: string
  column_name?: string
  detected_type?: string
  classification?: Classification
  role: PolicyRole
  decision: Decision
  strategy?: StrategyName
  strategy_params?: Record<string, ParamValue>
  priority: number
  justification?: string
  change_reason?: string
}

/** PATCH: only changed definition fields (an explicit null clears a nullable one) + the optimistic-lock token. */
export type PolicyChanges = Partial<{
  name: string
  description: string | null
  connection_name: string | null
  schema_name: string | null
  table_name: string | null
  column_name: string | null
  detected_type: string | null
  classification: Classification | null
  role: PolicyRole
  decision: Decision
  strategy: StrategyName | null
  strategy_params: Record<string, ParamValue> | null
  priority: number
  justification: string | null
}>
export type PolicyUpdateBody = PolicyChanges & { expected_version: number; change_reason: string }

export interface PolicyFilters {
  is_active?: 'true' | 'false' | ''
  connection_name?: string
  schema_name?: string
  table_name?: string
  column_name?: string
  role?: PolicyRole | ''
  decision?: Decision | ''
  detected_type?: string
  classification?: Classification | ''
  strategy?: StrategyName | ''
}

export const EMPTY_FILTERS: Required<PolicyFilters> = {
  is_active: '',
  connection_name: '',
  schema_name: '',
  table_name: '',
  column_name: '',
  role: '',
  decision: '',
  detected_type: '',
  classification: '',
  strategy: '',
}

export const hasFilters = (f: PolicyFilters) => Object.values(f).some((v) => v !== undefined && v !== '')

const enc = encodeURIComponent

/** Only non-empty values are sent, URL-encoded; the backend validates every one of them again. */
function query(params: Record<string, string | number | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${enc(k)}=${enc(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

export const listPolicies = (filters: PolicyFilters = {}, page = 1, pageSize = 25, signal?: AbortSignal) =>
  apiGet<PolicyList>(
    `/api/policies${query({
      is_active: filters.is_active,
      connection_name: filters.connection_name?.trim(),
      schema_name: filters.schema_name?.trim(),
      table_name: filters.table_name?.trim(),
      column_name: filters.column_name?.trim(),
      role: filters.role,
      decision: filters.decision,
      detected_type: filters.detected_type?.trim(),
      classification: filters.classification,
      strategy: filters.strategy,
      page,
      page_size: pageSize,
    })}`,
    signal,
  )

export const getPolicy = (id: number, signal?: AbortSignal) => apiGet<Policy>(`/api/policies/${id}`, signal)

export const createPolicy = (body: PolicyCreateBody, signal?: AbortSignal) =>
  apiPostJson<Policy>('/api/policies', body, signal)

export const updatePolicy = (id: number, body: PolicyUpdateBody, signal?: AbortSignal) =>
  apiPatchJson<Policy>(`/api/policies/${id}`, body, signal)

export const setPolicyActive = (
  id: number,
  action: 'activate' | 'deactivate',
  expectedVersion: number,
  changeReason: string,
  signal?: AbortSignal,
) => apiPostJson<Policy>(`/api/policies/${id}/${action}`, { expected_version: expectedVersion, change_reason: changeReason }, signal)

export const listPolicyVersions = (id: number, newestFirst: boolean, page = 1, pageSize = 10, signal?: AbortSignal) =>
  apiGet<PolicyVersionList>(
    `/api/policies/${id}/versions${query({ newest_first: newestFirst ? 'true' : 'false', page, page_size: pageSize })}`,
    signal,
  )

export const getPolicyVersion = (id: number, version: number, signal?: AbortSignal) =>
  apiGet<PolicyVersion>(`/api/policies/${id}/versions/${version}`, signal)

// ---- summary counts: the API's own `total`, never the size of a page ------------------------------------------
export interface PolicyCounts {
  total: number
  active: number
  inactive: number
  deny: number
  mask: number
  allow: number
}

/** Six `page_size=1` list calls; each answer's `total` is the authoritative count for its filter. */
export async function getPolicyCounts(signal?: AbortSignal): Promise<PolicyCounts> {
  const total = (f: PolicyFilters) => listPolicies(f, 1, 1, signal).then((r) => r.total)
  const [all, active, inactive, deny, mask, allow] = await Promise.all([
    total({}),
    total({ is_active: 'true' }),
    total({ is_active: 'false' }),
    total({ decision: 'DENY' }),
    total({ decision: 'MASK' }),
    total({ decision: 'ALLOW' }),
  ])
  return { total: all, active, inactive, deny, mask, allow }
}
