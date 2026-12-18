import { vi } from 'vitest'
import type { HistoryItem, PreviewResult, RiskPolicy, SignalCatalogue } from '../lib/riskPolicies'
import { apiError, json, type Call, type Handler } from './fakePolicyApi'

// A test double of backend/app/api/risk_policies.py: it replays the contract (statuses, revisions, one active policy)
// inside unit tests only. The numbers below are deliberately NOT the real defaults, so a test that sees them on screen
// knows they came from the API and not from the frontend.

export const SIGNALS = ['BULK_DATA_REQUEST', 'SENSITIVE_DATA_ACCESS', 'REPEATED_QUERY_DENIED', 'UNUSUAL_ACCESS_PATTERN', 'UNUSUAL_ACCESS_TIME']

export const catalogue: SignalCatalogue = {
  maximum_score: 100,
  signals: SIGNALS.map((signal, i) => ({ signal, description: `Description of ${signal}`, evaluated: i < 3 })),
  scoring_semantics: [
    { value: 1, label: 'One (from API)', description: 'Semantics one, as described by the backend.' },
    { value: 2, label: 'Two (from API)', description: 'Semantics two, as described by the backend.' },
  ],
}

export const WEIGHTS = { BULK_DATA_REQUEST: 41, SENSITIVE_DATA_ACCESS: 22, REPEATED_QUERY_DENIED: 17, UNUSUAL_ACCESS_PATTERN: 9, UNUSUAL_ACCESS_TIME: 5 }

export const thresholds = (lowMax: number, mediumMax: number) => ({
  low_min: 0, low_max: lowMax, medium_min: lowMax + 1, medium_max: mediumMax, high_min: mediumMax + 1, high_max: 100,
})

export const riskPolicy = (id: number, over: Partial<RiskPolicy> = {}): RiskPolicy => ({
  id, policy_version: `risk-policy-v${id}`, policy_name: `Policy ${id}`, description: null, weights: { ...WEIGHTS },
  thresholds: thresholds(24, 54), maximum_score: 100, scoring_semantics: 1, status: 'DRAFT', revision: 1, change_reason: `Reason ${id}`,
  cloned_from_id: null, created_by: 'admin_anita', created_at: '2026-12-14T09:00:00.000000Z', updated_by: 'admin_anita',
  updated_at: '2026-12-14T09:00:00.000000Z', activated_by: null, activated_at: null, archived_at: null, ...over,
})

export const historyItem = (id: number, over: Partial<HistoryItem> = {}): HistoryItem => ({
  id, policy_id: 1, policy_version: 'risk-policy-v1', action: 'ACTIVATED', actor: 'admin_anita', occurred_at: '2026-12-14T09:30:00.000000Z',
  from_status: 'DRAFT', to_status: 'ACTIVE', revision: 2, reason: 'Initial activation', summary: 'Activated risk-policy-v1.', scoring_semantics: 1, ...over,
})

export const SCRIPTED_PREVIEW: Omit<PreviewResult, 'policy_id' | 'policy_version' | 'policy_status' | 'thresholds'> = {
  simulation: true,
  contributions: SIGNALS.map((signal) => ({ signal, triggered: false, weight: 0, contribution: 0, evaluated: true })),
  score: 77, level: 'HIGH', warnings: [],
  notice: "SIMULATION ONLY: nothing was recorded, no real user's score changed and no query was executed.",
}

export interface FakeRiskApi {
  calls: Call[]
  policies: RiskPolicy[]
  history: HistoryItem[]
  route: (method: string, pattern: RegExp, handler: Handler) => void
  callsTo: (method: string, pattern: RegExp) => Call[]
}

export function installRiskApi(initial: RiskPolicy[]): FakeRiskApi {
  const routes: [string, RegExp, Handler][] = []
  const api: FakeRiskApi = {
    calls: [],
    policies: [...initial],
    history: [historyItem(1)],
    route: (method, pattern, handler) => routes.unshift([method, pattern, handler]),
    callsTo: (method, pattern) => api.calls.filter((c) => c.method === method && pattern.test(c.url)),
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      api.calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string>, body: init?.body as string | undefined })
      const hit = routes.find(([m, re]) => m === method && re.test(url))
      return hit ? hit[2](url, init) : apiError(404, 'not_found', 'No handler')
    }),
  )
  const find = (url: string) => api.policies.find((p) => p.id === Number(/\/api\/risk\/policies\/(\d+)/.exec(url)?.[1]))
  const body = (init?: RequestInit) => JSON.parse(init?.body as string) as Record<string, unknown>
  const now = '2026-12-14T10:00:00.000000Z'

  api.route('GET', /^\/api\/risk\/policies\/active$/, () => {
    const a = api.policies.find((p) => p.status === 'ACTIVE')
    return a ? json(200, a) : apiError(503, 'risk_assessment_unavailable', 'No active risk policy.')
  })
  api.route('GET', /^\/api\/risk\/policies\/signals$/, () => json(200, catalogue))
  api.route('GET', /^\/api\/risk\/policies\/history/, (url) => {
    const pid = new URL(url, 'http://t').searchParams.get('policy_id')
    const items = pid ? api.history.filter((h) => h.policy_id === Number(pid)) : api.history
    return json(200, { items, total: items.length, page: 1, page_size: 10 })
  })
  api.route('GET', /^\/api\/risk\/policies(\?|$)/, (url) => {
    const status = new URL(url, 'http://t').searchParams.get('status')
    const items = api.policies.filter((p) => !status || p.status === status)
    return json(200, { items, total: items.length, page: 1, page_size: 25 })
  })
  api.route('GET', /^\/api\/risk\/policies\/\d+\/validate$/, (url) => {
    const p = find(url)
    return p ? json(200, { policy_id: p.id, policy_version: p.policy_version, status: p.status, valid: true, problems: [], warnings: [] }) : apiError(404, 'risk_policy_not_found', 'Risk policy not found.')
  })
  api.route('GET', /^\/api\/risk\/policies\/\d+$/, (url) => {
    const p = find(url)
    return p ? json(200, p) : apiError(404, 'risk_policy_not_found', 'Risk policy not found.')
  })
  api.route('POST', /^\/api\/risk\/policies\/\d+\/preview$/, (url) => {
    const p = find(url) as RiskPolicy
    return json(200, { ...SCRIPTED_PREVIEW, policy_id: p.id, policy_version: p.policy_version, policy_status: p.status, thresholds: p.thresholds })
  })
  api.route('POST', /^\/api\/risk\/policies$/, (_u, init) => {
    const b = body(init) as { policy_name: string; description: string | null; weights: Record<string, number>; thresholds: { low_max: number; medium_max: number }; scoring_semantics: unknown; reason: string }
    if (b.scoring_semantics !== 1 && b.scoring_semantics !== 2) return apiError(422, 'validation_error', 'The request is not valid.')
    const created = riskPolicy(api.policies.length + 1, { policy_name: b.policy_name, description: b.description, weights: b.weights, thresholds: thresholds(b.thresholds.low_max, b.thresholds.medium_max), scoring_semantics: b.scoring_semantics, change_reason: b.reason, created_at: now })
    api.policies.push(created)
    return json(201, created)
  })
  api.route('PUT', /^\/api\/risk\/policies\/\d+$/, (url, init) => {
    const p = find(url)
    if (!p) return apiError(404, 'risk_policy_not_found', 'Risk policy not found.')
    const b = body(init) as { expected_revision: number; policy_name: string; weights: Record<string, number> }
    if ('scoring_semantics' in b) return apiError(422, 'validation_error', 'The request is not valid.')
    if (b.expected_revision !== p.revision) return apiError(409, 'risk_policy_conflict', 'The policy was changed by someone else.')
    Object.assign(p, { policy_name: b.policy_name, weights: b.weights, revision: p.revision + 1 })
    return json(200, p)
  })
  api.route('POST', /^\/api\/risk\/policies\/\d+\/activate$/, (url, init) => {
    const p = find(url)
    if (!p) return apiError(404, 'risk_policy_not_found', 'Risk policy not found.')
    if (body(init).expected_revision !== p.revision) return apiError(409, 'risk_policy_conflict', 'The policy was changed by someone else.')
    for (const other of api.policies) if (other.status === 'ACTIVE') Object.assign(other, { status: 'ARCHIVED', archived_at: now })
    Object.assign(p, { status: 'ACTIVE', activated_by: 'admin_anita', activated_at: now, revision: p.revision + 1 })
    return json(200, p)
  })
  api.route('POST', /^\/api\/risk\/policies\/\d+\/clone$/, (url) => {
    const p = find(url) as RiskPolicy
    const clone = riskPolicy(api.policies.length + 1, { policy_name: `${p.policy_name} (copy)`, weights: { ...p.weights }, thresholds: p.thresholds, scoring_semantics: p.scoring_semantics, cloned_from_id: p.id })
    api.policies.push(clone)
    return json(201, clone)
  })
  return api
}
