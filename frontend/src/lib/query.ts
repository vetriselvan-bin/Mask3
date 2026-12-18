import { ApiError, apiPostJson } from './api'

// Mirrors backend/app/schemas/query.py. The browser sends ONLY the connection name, the SQL text and the bound
// parameter values: identity, role, policy, risk and limits are decided by the backend, and every field of the
// response is already processed (masked) there. Nothing here persists SQL, parameters or rows.

export const MAX_SQL_CHARS = 10_000
export const MAX_PARAMETERS = 50
export const MAX_PARAMETER_TEXT_CHARS = 1_000

export type ParameterScalar = string | number | boolean | null
export type QueryParameters = Record<string, ParameterScalar> | ParameterScalar[]

export type CellValue = string | number | boolean | null | CellValue[] | { [key: string]: CellValue }

/** Same floor values written to the audit log for this execution. */
export type QueryRiskFloor = 'ALLOW' | 'MASK' | 'DENY'

export interface ResultColumn {
  position: number
  name: string
  masked: boolean
}

export interface QueryResult {
  status: 'success'
  execution_id: string
  connection_name: string
  columns: ResultColumn[]
  rows: CellValue[][]
  row_count: number
  column_count: number
  execution_time_ms: number
  masked_column_count: number
  masked_column_positions: number[]
  /** Enforced floor after combining configured + adaptive risk (null when the API omitted it). */
  risk_floor?: QueryRiskFloor | null
  risk_reason_code?: string | null
}

export const EXAMPLE_SQL = 'SELECT customer_id, city\nFROM customers\nLIMIT 10'

export function executeQuery(
  connectionName: string,
  sql: string,
  parameters?: QueryParameters,
  signal?: AbortSignal,
): Promise<QueryResult> {
  return apiPostJson<QueryResult>(
    '/api/query/execute',
    { connection_name: connectionName, sql, ...(parameters !== undefined ? { parameters } : {}) },
    signal,
  )
}

export type QueryErrorKind =
  | 'auth'
  | 'forbidden'
  | 'not_found'
  | 'invalid_sql'
  | 'invalid_input'
  | 'timeout'
  | 'too_large'
  | 'busy'
  | 'unavailable'
  | 'server'
  | 'network'
  | 'risk_blocked'
  | 'risk_unavailable'

export interface QueryFailure {
  kind: QueryErrorKind
  title: string
  /** A fixed, sanitised sentence (from the backend envelope or from this table); never SQL or data. */
  message: string
  executionId: string | null
  requestId: string | null
  /** Field-level problems of a 422 (location + fixed message). */
  fields: string[]
}

const TITLES: Record<QueryErrorKind, string> = {
  auth: 'Sign-in required',
  forbidden: 'Not permitted',
  not_found: 'Connection not found',
  invalid_sql: 'The query cannot be run',
  invalid_input: 'The request is not valid',
  timeout: 'The query timed out',
  too_large: 'Too large',
  busy: 'Too many running queries',
  unavailable: 'Temporarily unavailable',
  server: 'The query could not be completed',
  network: 'Could not reach the server',
  risk_blocked: 'Queries are temporarily blocked',
  risk_unavailable: 'Queries are temporarily unavailable',
}

/** Fixed sentences for the adaptive-enforcement refusals (Phase 4C.3); they reveal no score, rule or threshold. */
const RISK_BLOCKED_MESSAGE =
  'Queries are temporarily blocked for your account because of recent activity. The query was not run. Try again later or contact an administrator.'
const RISK_UNAVAILABLE_MESSAGE =
  'The query could not be run because a safety check was unavailable. The query was not run. Try again shortly.'

function riskKindOf(code: string | null): QueryErrorKind | null {
  if (code === 'high_risk_blocked') return 'risk_blocked'
  if (code === 'risk_assessment_unavailable' || code === 'risk_assessment_invalid') return 'risk_unavailable'
  return null
}

function kindOf(status: number): QueryErrorKind {
  if (status === 401) return 'auth'
  if (status === 403) return 'forbidden'
  if (status === 404) return 'not_found'
  if (status === 400) return 'invalid_sql'
  if (status === 422) return 'invalid_input'
  if (status === 408 || status === 504) return 'timeout'
  if (status === 413) return 'too_large'
  if (status === 429) return 'busy'
  if (status === 503) return 'unavailable'
  return 'server'
}

/** Turns any thrown value into a displayable, sanitised failure. Never includes a stack trace or raw error text. */
export function describeQueryError(err: unknown): QueryFailure {
  if (err instanceof ApiError) {
    const riskKind = riskKindOf(err.code)
    const kind = riskKind ?? kindOf(err.status)
    return {
      kind,
      title: TITLES[kind],
      message:
        riskKind === 'risk_blocked'
          ? RISK_BLOCKED_MESSAGE
          : riskKind === 'risk_unavailable'
            ? RISK_UNAVAILABLE_MESSAGE
            : err.message,
      executionId: err.executionId,
      requestId: err.requestId,
      fields: err.details.map((d) => `${d.loc.filter((p) => p !== 'body').join('.') || 'request'}: ${d.msg}`),
    }
  }
  return {
    kind: 'network',
    title: TITLES.network,
    message: 'The request did not reach the backend. Check your connection and try again.',
    executionId: null,
    requestId: null,
    fields: [],
  }
}
