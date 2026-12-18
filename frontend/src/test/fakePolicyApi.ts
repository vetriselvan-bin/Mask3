import { vi } from 'vitest'
import type { ConnectionSummary } from '../lib/connections'
import type { ChangeType, Policy, PolicyVersion } from '../lib/policies'

// A test double of the backend policy API (backend/app/api/policies.py). It replays the contract the real API has -
// filters, pagination, optimistic locking by expected_version - but only inside unit tests: no network, no database.

export type Handler = (url: string, init: RequestInit | undefined) => Response | Promise<Response>
export interface Call {
  method: string
  url: string
  headers: Record<string, string>
  body: string | undefined
}

export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
export const apiError = (status: number, code: string, message: string, details?: { loc: (string | number)[]; msg: string }[]) =>
  json(status, { error: { code, message, request_id: 'r1', ...(details ? { details } : {}) } })

export const SQLITE: ConnectionSummary = {
  name: 'saffron_bank_sqlite', display_name: 'Saffron Bank (SQLite)', database_type: 'sqlite',
  host: null, port: null, database_name: 'saffron_bank', is_active: true, status: null,
}
export const POSTGRES: ConnectionSummary = {
  name: 'saffron_bank_postgresql', display_name: 'Saffron Bank (PostgreSQL)', database_type: 'postgresql',
  host: '127.0.0.1', port: 55432, database_name: 'saffron_bank', is_active: true, status: null,
}

export const policy = (id: number, over: Partial<Policy> = {}): Policy => ({
  id, name: `Policy ${id}`, description: null, connection_name: SQLITE.name, schema_name: null, table_name: null,
  column_name: null, detected_type: 'EMAIL', classification: null, role: 'Analyst', decision: 'MASK', strategy: 'EMAIL_MASK',
  strategy_params: { keep_first: 1, mask_char: '*', mask_domain: false }, priority: 100, justification: null,
  is_active: false, version: 1, created_by: 'admin_anita', updated_by: 'admin_anita',
  created_at: '2026-12-13T10:00:00.000000Z', updated_at: '2026-12-13T10:00:00.000000Z',
  activated_by: null, activated_at: null, deactivated_by: null, deactivated_at: null, ...over,
})

export const version = (policyId: number, v: number, type: ChangeType, over: Partial<PolicyVersion> = {}): PolicyVersion => ({
  id: policyId * 100 + v, policy_id: policyId, version: v, change_type: type, change_reason: `Reason for v${v}`,
  name: `Policy ${policyId}`, connection_name: SQLITE.name, schema_name: null, table_name: null, column_name: null,
  detected_type: 'EMAIL', classification: null, role: 'Analyst', decision: 'MASK', strategy: 'EMAIL_MASK',
  strategy_params: { keep_first: 1, mask_char: '*', mask_domain: false }, priority: 100, justification: null,
  is_active: type === 'activate', changed_by: 'admin_anita', changed_at: `2026-12-13T10:0${v}:00.000000Z`, ...over,
})

export interface FakeApi {
  routes: [string, RegExp, Handler][]
  calls: Call[]
  /** Highest priority: replaces whatever handled the same request before. */
  route: (method: string, pattern: RegExp, handler: Handler) => void
  callsTo: (method: string, pattern: RegExp) => Call[]
  policies: Policy[]
  history: Record<number, PolicyVersion[]>
}

/** Installs a stubbed `fetch` and the default routes. Call `vi.unstubAllGlobals()` afterwards. */
export function installFakeApi(initial: Policy[] = []): FakeApi {
  const api: FakeApi = {
    routes: [],
    calls: [],
    route: (method, pattern, handler) => api.routes.unshift([method, pattern, handler]),
    callsTo: (method, pattern) => api.calls.filter((c) => c.method === method && pattern.test(c.url)),
    policies: [...initial],
    history: {},
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      api.calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string>, body: init?.body as string | undefined })
      const hit = api.routes.find(([m, re]) => m === method && re.test(url))
      return hit ? hit[2](url, init) : apiError(404, 'not_found', 'No handler')
    }),
  )

  const params = (url: string) => new URL(url, 'http://test').searchParams
  const find = (url: string) => api.policies.find((p) => p.id === Number(/\/api\/policies\/(\d+)/.exec(url)?.[1]))

  api.route('GET', /^\/api\/connections$/, () => json(200, { items: [SQLITE, POSTGRES], total: 2 }))
  api.route('GET', /^\/api\/policies(\?|$)/, (url) => {
    const q = params(url)
    let items = api.policies
    const exact = ['connection_name', 'schema_name', 'table_name', 'column_name', 'role', 'decision', 'detected_type', 'classification', 'strategy'] as const
    for (const key of exact) {
      const v = q.get(key)
      if (v) items = items.filter((p) => p[key] === v)
    }
    const active = q.get('is_active')
    if (active) items = items.filter((p) => p.is_active === (active === 'true'))
    const page = Number(q.get('page') ?? 1)
    const size = Number(q.get('page_size') ?? 25)
    return json(200, { items: items.slice((page - 1) * size, page * size), total: items.length, page, page_size: size })
  })
  api.route('GET', /^\/api\/policies\/\d+$/, (url) => {
    const p = find(url)
    return p ? json(200, p) : apiError(404, 'policy_not_found', 'Masking policy not found.')
  })
  api.route('POST', /^\/api\/policies$/, (_u, init) => {
    const body = JSON.parse(init?.body as string)
    const created = policy(api.policies.length + 1000, {
      ...body, description: body.description ?? null, schema_name: body.schema_name ?? null, table_name: body.table_name ?? null,
      column_name: body.column_name ?? null, detected_type: body.detected_type ?? null, classification: body.classification ?? null,
      strategy: body.strategy ?? null, strategy_params: body.strategy_params ?? {}, justification: body.justification ?? null,
      connection_name: body.connection_name ?? null, is_active: false, version: 1,
    })
    api.policies.push(created)
    return json(201, created)
  })
  const mutate = (apply: (p: Policy, body: Record<string, unknown>) => Policy): Handler => (url, init) => {
    const p = find(url)
    if (!p) return apiError(404, 'policy_not_found', 'Masking policy not found.')
    const body = JSON.parse(init?.body as string)
    if (body.expected_version !== p.version) {
      return apiError(409, 'policy_version_conflict', 'The policy was changed by someone else. Reload it and try again.')
    }
    const next = { ...apply(p, body), version: p.version + 1 }
    api.policies = api.policies.map((x) => (x.id === p.id ? next : x))
    return json(200, next)
  }
  api.route('PATCH', /^\/api\/policies\/\d+$/, mutate((p, body) => {
    const { expected_version: _e, change_reason: _r, ...changes } = body
    return { ...p, ...changes } as Policy
  }))
  api.route('POST', /^\/api\/policies\/\d+\/activate$/, mutate((p) => ({ ...p, is_active: true, activated_by: 'admin_anita', activated_at: '2026-12-13T11:00:00.000000Z' })))
  api.route('POST', /^\/api\/policies\/\d+\/deactivate$/, mutate((p) => ({ ...p, is_active: false, deactivated_by: 'admin_anita', deactivated_at: '2026-12-13T11:00:00.000000Z' })))

  api.route('GET', /^\/api\/policies\/\d+\/versions\/\d+$/, (url) => {
    const [, id, v] = /\/policies\/(\d+)\/versions\/(\d+)/.exec(url) ?? []
    const found = (api.history[Number(id)] ?? []).find((x) => x.version === Number(v))
    return found ? json(200, found) : apiError(404, 'policy_not_found', 'Masking policy not found.')
  })
  api.route('GET', /^\/api\/policies\/\d+\/versions(\?|$)/, (url) => {
    const id = Number(/\/policies\/(\d+)\//.exec(url)?.[1])
    const q = params(url)
    const all = [...(api.history[id] ?? [])].sort((a, b) => a.version - b.version)
    if (q.get('newest_first') !== 'false') all.reverse()
    const page = Number(q.get('page') ?? 1)
    const size = Number(q.get('page_size') ?? 25)
    return json(200, { items: all.slice((page - 1) * size, page * size), total: all.length, page, page_size: size })
  })
  return api
}
