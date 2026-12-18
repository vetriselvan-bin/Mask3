import { apiGet, apiPostJson, apiPutJson } from './api'
import { describeError, type DescribedError } from './policyErrors'

// Mirrors backend/app/schemas/risk_policy.py (Phase 4C.5). This module holds NO scoring knowledge: no signal list, no
// weight and no threshold is written here. Signal names and descriptions come from GET /api/risk/policies/signals, the
// numbers come from the policies the backend returns, and every score or level shown to an administrator (the
// preview) is computed by the backend with the same rule the real risk engine uses.

export type PolicyStatus = 'DRAFT' | 'ACTIVE' | 'ARCHIVED'
export type RiskLevelName = 'LOW' | 'MEDIUM' | 'HIGH'
export type HistoryAction = 'CREATED' | 'UPDATED' | 'CLONED' | 'ACTIVATED' | 'ARCHIVED'
/** 1 = legacy, 2 = raw exposure. Chosen when a version is created, copied by a clone, never edited. */
export type ScoringSemantics = 1 | 2

export const MIN_REASON_LENGTH = 5
export const MAX_REASON_LENGTH = 300
export const MAX_NAME_LENGTH = 120
export const MAX_DESCRIPTION_LENGTH = 500

export interface Thresholds {
  low_min: number
  low_max: number
  medium_min: number
  medium_max: number
  high_min: number
  high_max: number
}

export interface RiskPolicy {
  id: number
  policy_version: string
  policy_name: string
  description: string | null
  weights: Record<string, number>
  thresholds: Thresholds
  maximum_score: number
  scoring_semantics: ScoringSemantics
  status: PolicyStatus
  revision: number
  change_reason: string
  cloned_from_id: number | null
  created_by: string
  created_at: string
  updated_by: string
  updated_at: string
  activated_by: string | null
  activated_at: string | null
  archived_at: string | null
}

export interface Page<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

export interface HistoryItem {
  id: number
  policy_id: number
  policy_version: string
  action: HistoryAction
  actor: string
  occurred_at: string
  from_status: PolicyStatus | null
  to_status: PolicyStatus
  revision: number
  reason: string
  summary: string
  /** The version's semantics (fixed at creation, so it applied to every entry of the version). */
  scoring_semantics: ScoringSemantics | null
}

export interface ValidationResult {
  policy_id: number
  policy_version: string
  status: PolicyStatus
  valid: boolean
  problems: string[]
  warnings: string[]
}

export interface SignalInfo {
  signal: string
  description: string
  evaluated: boolean
}

export interface SemanticsInfo {
  value: ScoringSemantics
  label: string
  description: string
}

export interface SignalCatalogue {
  signals: SignalInfo[]
  maximum_score: number
  scoring_semantics: SemanticsInfo[]
}

export interface PreviewContribution {
  signal: string
  triggered: boolean
  weight: number
  contribution: number
  evaluated: boolean
}

export interface PreviewResult {
  simulation: true
  policy_id: number
  policy_version: string
  policy_status: PolicyStatus
  contributions: PreviewContribution[]
  score: number
  level: RiskLevelName
  thresholds: Thresholds
  warnings: string[]
  notice: string
}

/** What an administrator edits: the thresholds are given as the two free boundaries; the others follow from them. */
export interface ThresholdBody {
  low_max: number
  medium_min: number
  medium_max: number
  high_min: number
}

export interface PolicyBody {
  policy_name: string
  description: string | null
  weights: Record<string, number>
  thresholds: ThresholdBody
}

const base = '/api/risk/policies'
const enc = encodeURIComponent

function query(params: Record<string, string | number | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${enc(k)}=${enc(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

export const listRiskPolicies = (status: PolicyStatus | '' = '', page = 1, pageSize = 25, signal?: AbortSignal) =>
  apiGet<Page<RiskPolicy>>(`${base}${query({ status, page, page_size: pageSize })}`, signal)

export const getActiveRiskPolicy = (signal?: AbortSignal) => apiGet<RiskPolicy>(`${base}/active`, signal)
export const getRiskPolicy = (id: number, signal?: AbortSignal) => apiGet<RiskPolicy>(`${base}/${id}`, signal)
export const getSignalCatalogue = (signal?: AbortSignal) => apiGet<SignalCatalogue>(`${base}/signals`, signal)

export const listRiskPolicyHistory = (policyId: number | undefined, page = 1, pageSize = 10, signal?: AbortSignal) =>
  apiGet<Page<HistoryItem>>(`${base}/history${query({ policy_id: policyId, page, page_size: pageSize })}`, signal)

export const validateRiskPolicy = (id: number, signal?: AbortSignal) =>
  apiGet<ValidationResult>(`${base}/${id}/validate`, signal)

export const previewRiskPolicy = (id: number, triggeredSignals: string[], signal?: AbortSignal) =>
  apiPostJson<PreviewResult>(`${base}/${id}/preview`, { triggered_signals: triggeredSignals }, signal)

/** The semantics is sent only here: an edit cannot change it and a clone copies it from the source. */
export const createRiskPolicyDraft = (body: PolicyBody, scoringSemantics: ScoringSemantics, reason: string, signal?: AbortSignal) =>
  apiPostJson<RiskPolicy>(base, { ...body, scoring_semantics: scoringSemantics, reason }, signal)

export const updateRiskPolicyDraft = (
  id: number,
  body: PolicyBody,
  expectedRevision: number,
  reason: string,
  signal?: AbortSignal,
) => apiPutJson<RiskPolicy>(`${base}/${id}`, { ...body, expected_revision: expectedRevision, reason }, signal)

export const activateRiskPolicy = (id: number, expectedRevision: number, reason: string, signal?: AbortSignal) =>
  apiPostJson<RiskPolicy>(`${base}/${id}/activate`, { expected_revision: expectedRevision, reason }, signal)

export const cloneRiskPolicy = (id: number, reason: string, policyName?: string, signal?: AbortSignal) =>
  apiPostJson<RiskPolicy>(`${base}/${id}/clone`, { reason, ...(policyName ? { policy_name: policyName } : {}) }, signal)

/** Turns an API failure into text an administrator can act on (reuses the policy error mapping, with risk wording). */
export function describeRiskError(e: unknown): DescribedError {
  const d = describeError(e)
  switch (d.kind) {
    case 'forbidden':
      return { ...d, title: 'Admin access required' }
    case 'not_found':
      return { ...d, title: 'Risk policy not found' }
    case 'version_conflict':
    case 'conflict':
      return { ...d, title: 'The request conflicts with the current state of the policy' }
    case 'validation':
      return { ...d, title: 'The risk policy was not accepted' }
    case 'unavailable':
      return { ...d, title: 'The risk policy service is unavailable' }
    default:
      return d
  }
}

// ---- form helpers (shape only; every rule is enforced by the backend) -------------------------------------------
/** Boundaries are entered as the highest LOW and highest MEDIUM score; the next level starts one above, so the ranges can
 * never overlap or leave a gap (the backend still checks everything). */
export const thresholdBody = (lowMax: number, mediumMax: number): ThresholdBody => ({
  low_max: lowMax,
  medium_min: lowMax + 1,
  medium_max: mediumMax,
  high_min: mediumMax + 1,
})

/** A whole number from user input, or null when it is not one (empty, fractional, exponent, signed, too long). */
export function parseWhole(text: string): number | null {
  const t = text.trim()
  if (!/^\d{1,6}$/.test(t)) return null
  return Number(t)
}

export const levelClass: Record<RiskLevelName, string> = {
  LOW: 'bg-emerald-100 text-emerald-800 ring-emerald-200',
  MEDIUM: 'bg-amber-100 text-amber-800 ring-amber-200',
  HIGH: 'bg-red-100 text-red-800 ring-red-200',
}

export const statusClass: Record<PolicyStatus, string> = {
  DRAFT: 'bg-sky-100 text-sky-800 ring-sky-200',
  ACTIVE: 'bg-emerald-100 text-emerald-800 ring-emerald-200',
  ARCHIVED: 'bg-slate-100 text-slate-700 ring-slate-200',
}

const SEMANTICS_FALLBACK: Record<ScoringSemantics, string> = {
  1: '1 - legacy',
  2: '2 - raw exposure',
}

/** The backend catalogue label when loaded; otherwise the shared short fallback (same as Risk Monitoring). */
export const semanticsLabel = (value: ScoringSemantics, catalogue?: SignalCatalogue | null) =>
  catalogue?.scoring_semantics.find((s) => s.value === value)?.label ?? SEMANTICS_FALLBACK[value]

export const semanticsClass: Record<ScoringSemantics, string> = {
  1: 'bg-slate-100 text-slate-700 ring-slate-200',
  2: 'bg-violet-100 text-violet-800 ring-violet-200',
}

export const formatTime = (iso: string | null) => (iso ? iso.replace('T', ' ').replace(/\.\d+Z$/, 'Z') : '—')
