import { ApiError, apiGet } from './api'

// Mirrors backend/app/schemas/audit.py (Phase 4B.6). The Audit Logs API is read-only: this module only ever issues GET
// requests, and the audit record has no field for SQL text, parameters, result values or exception details, so there is
// nothing of that kind to display.

export type AuditOutcome = 'success' | 'failure'
export type AuditRole = 'Admin' | 'Support' | 'Analyst'
export type RiskFloor = 'ALLOW' | 'MASK' | 'DENY'

export const OUTCOMES: AuditOutcome[] = ['success', 'failure']
export const ROLES: AuditRole[] = ['Admin', 'Support', 'Analyst']

export interface AuditRecord {
  execution_id: string
  request_id: string | null
  /** UTC, ISO-8601 with a trailing Z. */
  occurred_at: string
  actor_id: number
  actor_username: string
  actor_role: AuditRole
  connection_name: string | null
  outcome: AuditOutcome
  error_code: string | null
  duration_ms: number
  row_count: number | null
  column_count: number | null
  masked_count: number | null
  risk_floor: RiskFloor | null
  risk_reason_code: string | null
}

export interface AuditList {
  items: AuditRecord[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface AuditStats {
  total_executions: number
  successful_executions: number
  failed_executions: number
  total_masked_columns: number
  average_duration_ms: number | null
}

export interface AuditFacets {
  connections: string[]
  error_codes: string[]
}

export interface AuditFilters {
  search?: string
  outcome?: AuditOutcome | ''
  connection_name?: string
  actor_role?: AuditRole | ''
  error_code?: string
  /** YYYY-MM-DD, a UTC day, inclusive. */
  start_date?: string
  end_date?: string
}

export const EMPTY_FILTERS: Required<AuditFilters> = {
  search: '',
  outcome: '',
  connection_name: '',
  actor_role: '',
  error_code: '',
  start_date: '',
  end_date: '',
}

export const hasFilters = (f: AuditFilters) => Object.values(f).some((v) => v !== undefined && v !== '')

export const MAX_PAGE_SIZE = 100
export const DEFAULT_PAGE_SIZE = 25

const enc = encodeURIComponent

/** Only non-empty values are sent, URL-encoded; the backend validates every one of them again. */
function query(params: Record<string, string | number | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== '')
    .map(([k, v]) => `${enc(k)}=${enc(String(v))}`)
  return parts.length ? `?${parts.join('&')}` : ''
}

const filterParams = (f: AuditFilters) => ({
  search: f.search?.trim(),
  outcome: f.outcome,
  connection_name: f.connection_name?.trim(),
  actor_role: f.actor_role,
  error_code: f.error_code?.trim(),
  start_date: f.start_date,
  end_date: f.end_date,
})

export const listAuditLogs = (filters: AuditFilters = {}, page = 1, pageSize = DEFAULT_PAGE_SIZE, signal?: AbortSignal) =>
  apiGet<AuditList>(`/api/audit-logs${query({ ...filterParams(filters), page, page_size: pageSize })}`, signal)

export const getAuditStats = (filters: AuditFilters = {}, signal?: AbortSignal) =>
  apiGet<AuditStats>(`/api/audit-logs/stats${query(filterParams(filters))}`, signal)

export const getAuditFacets = (signal?: AbortSignal) => apiGet<AuditFacets>('/api/audit-logs/facets', signal)

export const getAuditRecord = (executionId: string, signal?: AbortSignal) =>
  apiGet<AuditRecord>(`/api/audit-logs/${enc(executionId)}`, signal)

// ---- presentation helpers --------------------------------------------------------------------------------------
export const dash = (v: string | number | null | undefined) => (v === null || v === undefined || v === '' ? '-' : String(v))

export const formatDuration = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms} ms`)

/** Mean duration for a summary card (rounded to a whole millisecond, or a dash when there are no records). */
export const formatAverage = (ms: number | null) => (ms === null ? '-' : formatDuration(Math.round(ms)))

export type AuditErrorKind = 'unauthenticated' | 'forbidden' | 'not_found' | 'validation' | 'unavailable' | 'network' | 'other'

export interface DescribedAuditError {
  kind: AuditErrorKind
  title: string
  /** The backend's fixed, sanitised message. */
  message: string
  requestId: string | null
}

/** Turns anything an audit call can throw into text an administrator can act on (never a stack trace or SQL). */
export function describeAuditError(e: unknown): DescribedAuditError {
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
      return { ...base, kind: 'forbidden', title: 'Admin access required' }
    case 404:
      return { ...base, kind: 'not_found', title: 'Audit record not found' }
    case 422:
      return { ...base, kind: 'validation', title: 'The filters were not accepted' }
    case 503:
      return { ...base, kind: 'unavailable', title: 'The audit log is unavailable' }
    default:
      return { ...base, kind: 'other', title: 'The request failed' }
  }
}
