import type { AuditRecord, AuditStats } from '../lib/audit'
import { json, apiError, type FakeApi } from './fakePolicyApi'

// A test double of the read-only backend Audit Logs API (backend/app/api/audit_logs.py): filters, newest-first order,
// pagination, statistics and detail lookups, but only inside unit tests: no network, no database.

export const execId = (n: number) => n.toString(16).padStart(16, '0')

export const record = (n: number, over: Partial<AuditRecord> = {}): AuditRecord => ({
  execution_id: execId(n),
  request_id: `req${n}`,
  occurred_at: `2026-12-10T10:${String(Math.floor(n / 60)).padStart(2, '0')}:${String(n % 60).padStart(2, '0')}.000000Z`,
  actor_id: 1,
  actor_username: 'admin_anita',
  actor_role: 'Admin',
  connection_name: 'saffron_bank_sqlite',
  outcome: 'success',
  error_code: null,
  duration_ms: 12 * n,
  row_count: n,
  column_count: 4,
  masked_count: 2,
  risk_floor: 'MASK',
  risk_reason_code: 'SERVER_FLOOR',
  ...over,
})

export const failureRecord = (n: number, code = 'SQL_POLICY_DENIED', over: Partial<AuditRecord> = {}): AuditRecord =>
  record(n, { outcome: 'failure', error_code: code, row_count: null, column_count: null, masked_count: null, ...over })

const params = (url: string) => new URL(url, 'http://test').searchParams

function matching(all: AuditRecord[], url: string): AuditRecord[] {
  const q = params(url)
  let items = [...all].sort((a, b) => b.occurred_at.localeCompare(a.occurred_at))
  const search = q.get('search')?.toLowerCase()
  if (search) items = items.filter((r) => r.execution_id.startsWith(search) || r.actor_username.toLowerCase().includes(search))
  for (const key of ['outcome', 'connection_name', 'actor_role', 'error_code'] as const) {
    const v = q.get(key)
    if (v) items = items.filter((r) => r[key] === v)
  }
  const from = q.get('start_date')
  const to = q.get('end_date')
  if (from) items = items.filter((r) => r.occurred_at.slice(0, 10) >= from)
  if (to) items = items.filter((r) => r.occurred_at.slice(0, 10) <= to)
  return items
}

export function statsOf(items: AuditRecord[]): AuditStats {
  return {
    total_executions: items.length,
    successful_executions: items.filter((r) => r.outcome === 'success').length,
    failed_executions: items.filter((r) => r.outcome === 'failure').length,
    total_masked_columns: items.reduce((sum, r) => sum + (r.masked_count ?? 0), 0),
    average_duration_ms: items.length ? items.reduce((sum, r) => sum + r.duration_ms, 0) / items.length : null,
  }
}

/** Adds the audit routes to an installed fake API. `records` is read on every request, so tests may mutate it. */
export function installAuditRoutes(api: FakeApi, records: { current: AuditRecord[] }) {
  api.route('GET', /^\/api\/audit-logs\/facets$/, () =>
    json(200, {
      connections: [...new Set(records.current.map((r) => r.connection_name).filter((x): x is string => !!x))].sort(),
      error_codes: [...new Set(records.current.map((r) => r.error_code).filter((x): x is string => !!x))].sort(),
    }),
  )
  api.route('GET', /^\/api\/audit-logs\/stats(\?|$)/, (url) => json(200, statsOf(matching(records.current, url))))
  api.route('GET', /^\/api\/audit-logs\/[0-9a-f]{16}$/, (url) => {
    const found = records.current.find((r) => url.endsWith(`/${r.execution_id}`))
    return found ? json(200, found) : apiError(404, 'audit_record_not_found', 'Audit record not found.')
  })
  api.route('GET', /^\/api\/audit-logs(\?|$)/, (url) => {
    const q = params(url)
    const items = matching(records.current, url)
    const page = Number(q.get('page') ?? 1)
    const size = Number(q.get('page_size') ?? 25)
    return json(200, {
      items: items.slice((page - 1) * size, page * size), total: items.length, page, page_size: size,
      total_pages: Math.max(1, Math.ceil(items.length / size)),
    })
  })
}
