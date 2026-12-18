import { ApiError, apiGet } from './api'

// Mirrors backend/app/schemas/risk_monitoring.py and schemas/risk.py (Phases 4C.2 / 4C.4). The Risk Monitoring API is
// read-only: this module only ever issues GET requests. Every score, level and breakdown shown by the dashboard is
// computed by the backend scoring service - nothing here calculates, adjusts or invents a risk value, and the types
// have no field for SQL text, parameters, result values or credentials.

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH'
export type Role = 'Admin' | 'Support' | 'Analyst'
export type EventType =
  | 'QUERY_SUCCESS'
  | 'QUERY_DENIED'
  | 'SENSITIVE_DATA_ACCESS'
  | 'BULK_DATA_REQUEST'
  | 'UNUSUAL_ACCESS_TIME'
  | 'UNUSUAL_ACCESS_PATTERN'
  | 'AUTHORIZATION_FAILURE'
export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type EnforcementAction = 'ALLOW' | 'FULL_MASK_FLOOR' | 'BLOCK' | 'REFUSE'
export type EnforcementOutcome = 'ALLOWED' | 'BLOCKED' | 'REFUSED'

export const LEVELS: RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH']
export const ROLES: Role[] = ['Admin', 'Support', 'Analyst']
export const EVENT_TYPES: EventType[] = [
  'QUERY_SUCCESS',
  'QUERY_DENIED',
  'SENSITIVE_DATA_ACCESS',
  'BULK_DATA_REQUEST',
  'UNUSUAL_ACCESS_TIME',
  'UNUSUAL_ACCESS_PATTERN',
  'AUTHORIZATION_FAILURE',
]
export const SEVERITIES: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
export const ACTIONS: EnforcementAction[] = ['BLOCK', 'FULL_MASK_FLOOR', 'REFUSE', 'ALLOW']

export const ACTION_LABEL: Record<EnforcementAction, string> = {
  ALLOW: 'Allowed',
  FULL_MASK_FLOOR: 'Fully masked',
  BLOCK: 'Blocked',
  REFUSE: 'Refused (fail-closed)',
}

export interface PeriodInfo {
  start: string
  end: string
  range: string | null
  bucket: 'hour' | 'day'
}

/** 1 = legacy (any sensitive access scores), 2 = raw exposure (FULL_MASK-only access adds nothing). */
export type ScoringSemantics = 1 | 2

export interface ScoringInfo {
  policy_version: string | null
  window_start: string | null
  window_end: string | null
  scoring_semantics?: ScoringSemantics | null
}

export interface LeaderboardEntry {
  user_id: number
  username: string
  role: Role | null
  risk_score: number
  risk_level: RiskLevel
  last_activity_at: string | null
  eligible_events: number
}

export interface EnforcementEntry {
  execution_id: string
  occurred_at: string
  actor_id: number
  username: string
  role: Role
  connection_name: string | null
  action: EnforcementAction
  outcome: EnforcementOutcome
  risk_level: RiskLevel | null
  risk_score: number | null
  reason: string
  query_outcome: 'success' | 'failure'
  error_code: string | null
}

export interface RiskOverview {
  generated_at: string
  period: PeriodInfo
  scoring: ScoringInfo
  users: { total_monitored: number; low: number; medium: number; high: number; average_score: number | null }
  events: {
    total: number
    by_type: { name: string; count: number }[]
    by_severity: { name: string; count: number }[]
    activity: { bucket: string; total: number; counts: Record<string, number> }[]
  }
  high_risk_users: LeaderboardEntry[]
  enforcement: { blocked: number; refused: number; full_mask: number; recent_blocks: EnforcementEntry[] }
}

export interface Paged<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export type LeaderboardPage = Paged<LeaderboardEntry> & { scoring: ScoringInfo }

export interface RiskEventEntry {
  event_id: string
  event_type: EventType
  severity: Severity
  actor_id: number
  username: string
  role: Role
  connection_name: string | null
  occurred_at: string
  execution_id: string | null
  description: string
  metadata: Record<string, number | string | string[]>
}
export type EventPage = Paged<RiskEventEntry> & { period: PeriodInfo }
export type EnforcementPage = Paged<EnforcementEntry> & { period: PeriodInfo }

export type SignalStatus = 'TRIGGERED' | 'NOT_TRIGGERED' | 'NOT_EVALUATED'
export interface SignalDetail {
  signal: string
  status: SignalStatus
  weight: number
  contribution: number
  event_ids: string[]
  reason: string
}
export interface AssessmentBase {
  user_id: number
  username: string
  risk_score: number
  risk_level: RiskLevel
  window_start: string
  window_end: string
  total_eligible_events: number
  unique_event_count: number
  scoring_version: string
  calculated_at: string
}
export interface AdminAssessment extends AssessmentBase {
  scoring_semantics?: ScoringSemantics
  signals: SignalDetail[]
  contributing_event_ids: string[]
  reasons: string[]
}
export interface SelfAssessment extends AssessmentBase {
  triggered_signals: string[]
  not_evaluated_signals: string[]
  reasons: string[]
}
export interface UserRiskDetail {
  user: { user_id: number; username: string; role: Role | null; is_active: boolean | null }
  assessment: AdminAssessment
  last_activity_at: string | null
}

// ---- Phase 4C.6.1.2: shadow detectors, evidence health, audit reconciliation (Admin, read-only) ---------------------
export type ShadowDetectorName = 'UNUSUAL_ACCESS_TIME' | 'UNUSUAL_ACCESS_PATTERN' | 'AUTHORIZATION_FAILURE'
export interface ShadowDetectionEntry {
  detector: ShadowDetectorName
  detected: boolean
  occurrences: number
  event_ids: string[]
  first_at: string | null
  last_at: string | null
  reason: string
}
export interface ShadowDetections {
  generated_at: string
  mode: 'SHADOW'
  affects_score: false
  affects_enforcement: false
  timezone: 'Asia/Kolkata'
  window_start: string
  window_end: string
  rules: { detector: ShadowDetectorName; rule: string }[]
  users: { user_id: number; username: string; role: Role | null; detections: ShadowDetectionEntry[] }[]
  totals: { name: string; count: number }[]
  authorization_failures_recorded_since: string
  anonymous_login_failures: number
  throttled_logins: number
  notes: string[]
}
export interface DataQuality {
  generated_at: string
  period: PeriodInfo
  evidence: {
    active_scoring_semantics: ScoringSemantics | null
    sensitive_events: number
    raw_events: number
    masked_only_events: number
    unknown_events: number
    affected_users: number
    unknown_event_ids: string[]
    unknown_classification_reads: number
  }
  reconciliation: {
    audit_rows: number
    success_rows: number
    policy_denied_rows: number
    no_event_expected_rows: number
    expected_events: number
    matched_events: number
    missing_events: number
    missing_execution_ids: string[]
    orphan_events: number
    orphan_event_ids: string[]
    event_write_failures: number
    audit_write_failures: number
  }
  process_started_at: string
  read_only: true
  notes: string[]
}

/** Short labels aligned with Risk Policy Manager SemanticsBadge fallbacks (catalogue overrides when loaded). */
export const SEMANTICS_LABEL: Record<ScoringSemantics, string> = {
  1: '1 - legacy',
  2: '2 - raw exposure',
}

// ---- time range ---------------------------------------------------------------------------------------------------
export type RangePreset = '24h' | '7d' | '30d' | '90d'
export const RANGE_PRESETS: { value: RangePreset; label: string }[] = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: '90d', label: 'Last 90 days' },
]
export interface PeriodSelection {
  /** A preset, or 'custom' with explicit UTC days. */
  range: RangePreset | 'custom'
  start_date: string
  end_date: string
}
export const DEFAULT_PERIOD: PeriodSelection = { range: '7d', start_date: '', end_date: '' }
export const MAX_CUSTOM_DAYS = 90

/** Why a custom range cannot be sent (mirrors the backend rules; the backend validates again), or null. */
export function periodProblem(p: PeriodSelection): string | null {
  if (p.range !== 'custom') return null
  if (!p.start_date) return 'Choose a start date.'
  if (p.end_date && p.start_date > p.end_date) return 'The start date must not be after the end date.'
  if (p.end_date) {
    const days = (Date.parse(p.end_date) - Date.parse(p.start_date)) / 86_400_000 + 1
    if (days > MAX_CUSTOM_DAYS) return `The range may not exceed ${MAX_CUSTOM_DAYS} days.`
  }
  return null
}

export const DEFAULT_PAGE_SIZE = 10

const enc = encodeURIComponent
/** Only non-empty values are sent, URL-encoded; the backend validates every one of them again. */
export function query(params: Record<string, string | number | undefined | null>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${enc(k)}=${enc(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

export const periodParams = (p: PeriodSelection): Record<string, string | undefined> =>
  p.range === 'custom' ? { start_date: p.start_date, end_date: p.end_date || undefined } : { range: p.range }

// ---- filters ------------------------------------------------------------------------------------------------------
export interface LeaderboardFilters {
  risk_level: RiskLevel | ''
  role: Role | ''
  username: string
  sort: 'score' | 'username' | 'last_activity' | 'events'
  order: 'asc' | 'desc'
}
export const EMPTY_LEADERBOARD: LeaderboardFilters = { risk_level: '', role: '', username: '', sort: 'score', order: 'desc' }

export interface EventFilters {
  event_type: EventType | ''
  severity: Severity | ''
  username: string
  connection_name: string
}
export const EMPTY_EVENT_FILTERS: EventFilters = { event_type: '', severity: '', username: '', connection_name: '' }

export interface EnforcementFilters {
  risk_level: RiskLevel | ''
  action: EnforcementAction | ''
  username: string
  connection_name: string
}
export const EMPTY_ENFORCEMENT_FILTERS: EnforcementFilters = { risk_level: '', action: '', username: '', connection_name: '' }

export const isFiltered = (f: object, empty: object) => JSON.stringify(f) !== JSON.stringify(empty)

// ---- API ----------------------------------------------------------------------------------------------------------
const BASE = '/api/risk/monitoring'

export const getOverview = (period: PeriodSelection, signal?: AbortSignal) =>
  apiGet<RiskOverview>(`${BASE}/overview${query(periodParams(period))}`, signal)

export const getLeaderboard = (f: LeaderboardFilters, page: number, pageSize: number, signal?: AbortSignal) =>
  apiGet<LeaderboardPage>(
    `${BASE}/leaderboard${query({
      risk_level: f.risk_level, role: f.role, username: f.username.trim(), sort: f.sort, order: f.order, page, page_size: pageSize,
    })}`,
    signal,
  )

export const getUserRisk = (userId: number, signal?: AbortSignal) => apiGet<UserRiskDetail>(`${BASE}/users/${userId}`, signal)

/** `scope: 'me'` reads the caller's OWN history (no username filter exists there); `'all'` is Admin-only. */
export type Scope = 'all' | 'me'

export const getEvents = (scope: Scope, period: PeriodSelection, f: EventFilters, page: number, pageSize: number, signal?: AbortSignal) =>
  apiGet<EventPage>(
    `${BASE}${scope === 'me' ? '/me' : ''}/events${query({
      ...periodParams(period), event_type: f.event_type, severity: f.severity,
      username: scope === 'all' ? f.username.trim() : undefined, connection_name: f.connection_name.trim(),
      page, page_size: pageSize,
    })}`,
    signal,
  )

export const getEnforcement = (scope: Scope, period: PeriodSelection, f: EnforcementFilters, page: number, pageSize: number, signal?: AbortSignal) =>
  apiGet<EnforcementPage>(
    `${BASE}${scope === 'me' ? '/me' : ''}/enforcement${query({
      ...periodParams(period), risk_level: f.risk_level, action: f.action,
      username: scope === 'all' ? f.username.trim() : undefined, connection_name: f.connection_name.trim(),
      page, page_size: pageSize,
    })}`,
    signal,
  )

export const getMyAssessment = (signal?: AbortSignal) => apiGet<SelfAssessment>('/api/risk/me', signal)

export const getShadowDetections = (signal?: AbortSignal) => apiGet<ShadowDetections>(`${BASE}/shadow-detections`, signal)

export const getDataQuality = (period: PeriodSelection, signal?: AbortSignal) =>
  apiGet<DataQuality>(`${BASE}/data-quality${query(periodParams(period))}`, signal)

// ---- presentation helpers -----------------------------------------------------------------------------------------
export const dash = (v: string | number | null | undefined) => (v === null || v === undefined || v === '' ? '-' : String(v))

export const humanize = (code: string) => code.toLowerCase().replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())

/** Short axis label for a bucket start (UTC): "14 Dec" for daily buckets, "14 Dec 10:00" for hourly ones. */
export function bucketLabel(iso: string, bucket: 'hour' | 'day'): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const day = `${d.getUTCDate()} ${d.toLocaleString('en-GB', { month: 'short', timeZone: 'UTC' })}`
  return bucket === 'day' ? day : `${day} ${String(d.getUTCHours()).padStart(2, '0')}:00`
}

/** Safe, flat event metadata as "key: value" pairs (counts and fixed codes only; the backend allowlists them). */
export function metadataPairs(meta: RiskEventEntry['metadata']): string[] {
  return Object.entries(meta).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${Array.isArray(v) ? v.join(', ') : v}`)
}

export type RiskErrorKind = 'unauthenticated' | 'forbidden' | 'not_found' | 'validation' | 'unavailable' | 'network' | 'other'
export interface DescribedRiskError {
  kind: RiskErrorKind
  title: string
  message: string
  requestId: string | null
}

/** Turns anything a monitoring call can throw into text a user can act on (never a stack trace, SQL or data). */
export function describeRiskError(e: unknown): DescribedRiskError {
  if (!(e instanceof ApiError)) {
    return {
      kind: 'network',
      title: 'The API could not be reached',
      message: 'Check that the MASKX backend is running and try again.',
      requestId: null,
    }
  }
  const base = { message: e.message, requestId: e.requestId }
  switch (e.status) {
    case 401:
      return { ...base, kind: 'unauthenticated', title: 'Sign-in required' }
    case 403:
      return { ...base, kind: 'forbidden', title: 'Not permitted' }
    case 404:
      return { ...base, kind: 'not_found', title: 'Not found' }
    case 422:
      return { ...base, kind: 'validation', title: 'The filters were not accepted' }
    case 503:
      return { ...base, kind: 'unavailable', title: 'Risk data is unavailable' }
    default:
      return { ...base, kind: 'other', title: 'The request failed' }
  }
}
