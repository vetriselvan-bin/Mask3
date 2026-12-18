import type {
  AdminAssessment,
  DataQuality,
  EnforcementEntry,
  LeaderboardEntry,
  RiskEventEntry,
  RiskOverview,
  SelfAssessment,
  ShadowDetections,
  UserRiskDetail,
} from '../lib/riskMonitoring'
import { apiError, json, type FakeApi } from './fakePolicyApi'

// A test double of the read-only backend Risk Monitoring API (backend/app/api/risk_monitoring.py): fixed fixtures plus the
// filtering / sorting / paging the real API performs, only inside unit tests (no network, no database). The scores in
// these fixtures are arbitrary test values - the production code never produces or adjusts one.

const params = (url: string) => new URL(url, 'http://test').searchParams
export const execId = (n: number) => n.toString(16).padStart(16, '0')

export const leader = (id: number, username: string, role: LeaderboardEntry['role'], score: number, level: LeaderboardEntry['risk_level'], over: Partial<LeaderboardEntry> = {}): LeaderboardEntry => ({
  user_id: id, username, role, risk_score: score, risk_level: level, last_activity_at: `2026-12-14T1${id}:30:00.000000Z`,
  eligible_events: id * 2, ...over,
})

export const USERS: LeaderboardEntry[] = [
  leader(1, 'analyst_ana', 'Analyst', 75, 'HIGH'),
  leader(2, 'support_sam', 'Support', 30, 'MEDIUM'),
  leader(3, 'admin_anita', 'Admin', 0, 'LOW', { last_activity_at: null, eligible_events: 0 }),
  leader(4, 'analyst_bob', 'Analyst', 10, 'LOW'),
]

export const event = (n: number, over: Partial<RiskEventEntry> = {}): RiskEventEntry => ({
  event_id: n.toString(16).padStart(32, '0'), event_type: 'QUERY_SUCCESS', severity: 'INFO', actor_id: 1, username: 'analyst_ana',
  role: 'Analyst', connection_name: 'saffron_bank_sqlite', occurred_at: `2026-12-14T10:${String(n).padStart(2, '0')}:00.000000Z`,
  execution_id: execId(n), description: 'A query completed successfully.', metadata: { row_count: n * 10, column_count: 3 }, ...over,
})

export const EVENTS: RiskEventEntry[] = [
  event(5, { event_type: 'BULK_DATA_REQUEST', severity: 'MEDIUM', description: 'A query returned an unusually large number of rows.', metadata: { row_count: 5000, threshold: 1000 } }),
  event(4, { event_type: 'QUERY_DENIED', severity: 'MEDIUM', username: 'support_sam', role: 'Support', actor_id: 2, description: 'A query was refused by the masking policy.', metadata: { error_code: 'SQL_POLICY_DENIED', denied_count: 1 }, connection_name: 'saffron_bank_postgresql' }),
  event(3, { event_type: 'SENSITIVE_DATA_ACCESS', severity: 'HIGH', description: 'A query returned columns classified as sensitive.', metadata: { sensitive_column_count: 2 } }),
  event(2),
  event(1, { username: 'support_sam', role: 'Support', actor_id: 2 }),
]

export const decision = (n: number, over: Partial<EnforcementEntry> = {}): EnforcementEntry => ({
  execution_id: execId(100 + n), occurred_at: `2026-12-14T11:${String(n).padStart(2, '0')}:00.000000Z`, actor_id: 1, username: 'analyst_ana',
  role: 'Analyst', connection_name: 'saffron_bank_sqlite', action: 'BLOCK', outcome: 'BLOCKED', risk_level: 'HIGH', risk_score: 87,
  reason: "Blocked before execution: the account's risk level was HIGH, so the query was not run.", query_outcome: 'failure',
  error_code: 'HIGH_RISK_BLOCKED', ...over,
})

export const DECISIONS: EnforcementEntry[] = [
  decision(3),
  decision(2, { username: 'support_sam', role: 'Support', actor_id: 2, action: 'FULL_MASK_FLOOR', outcome: 'ALLOWED', risk_level: 'MEDIUM', risk_score: 35, query_outcome: 'success', error_code: null, reason: "Allowed with every returned column fully masked: the account's risk level was MEDIUM." }),
  decision(1, { action: 'REFUSE', outcome: 'REFUSED', risk_level: null, risk_score: null, error_code: 'RISK_ASSESSMENT_UNAVAILABLE', reason: 'Not run: the risk assessment was unavailable or invalid, so the query was refused (fail-closed).' }),
]

export const OVERVIEW: RiskOverview = {
  generated_at: '2026-12-14T12:00:00.000000Z',
  period: { start: '2026-12-07T12:00:00.000000Z', end: '2026-12-14T12:00:00.000000Z', range: '7d', bucket: 'day' },
  scoring: { policy_version: 'risk-policy-v1', window_start: '2026-12-13T12:00:00.000000Z', window_end: '2026-12-14T12:00:00.000000Z' },
  users: { total_monitored: 4, low: 2, medium: 1, high: 1, average_score: 28.8 },
  events: {
    total: 9,
    by_type: [{ name: 'QUERY_SUCCESS', count: 5 }, { name: 'QUERY_DENIED', count: 3 }, { name: 'BULK_DATA_REQUEST', count: 1 }],
    by_severity: [{ name: 'INFO', count: 5 }, { name: 'MEDIUM', count: 4 }],
    activity: [
      { bucket: '2026-12-12T00:00:00.000000Z', total: 4, counts: { QUERY_SUCCESS: 3, QUERY_DENIED: 1 } },
      { bucket: '2026-12-13T00:00:00.000000Z', total: 5, counts: { QUERY_SUCCESS: 2, QUERY_DENIED: 2, BULK_DATA_REQUEST: 1 } },
      { bucket: '2026-12-14T00:00:00.000000Z', total: 0, counts: {} },
    ],
  },
  high_risk_users: [USERS[0]],
  enforcement: { blocked: 3, refused: 1, full_mask: 2, recent_blocks: [DECISIONS[0]] },
}

export const EMPTY_OVERVIEW: RiskOverview = {
  ...OVERVIEW,
  users: { total_monitored: 0, low: 0, medium: 0, high: 0, average_score: null },
  scoring: { policy_version: null, window_start: null, window_end: null },
  events: { total: 0, by_type: [], by_severity: [], activity: [{ bucket: '2026-12-14T00:00:00.000000Z', total: 0, counts: {} }] },
  high_risk_users: [],
  enforcement: { blocked: 0, refused: 0, full_mask: 0, recent_blocks: [] },
}

export const ADMIN_ASSESSMENT: AdminAssessment = {
  user_id: 1, username: 'analyst_ana', risk_score: 75, risk_level: 'HIGH', window_start: '2026-12-13T12:00:00.000000Z',
  window_end: '2026-12-14T12:00:00.000000Z', total_eligible_events: 6, unique_event_count: 6, scoring_version: 'risk-policy-v1',
  calculated_at: '2026-12-14T12:00:00.000000Z', scoring_semantics: 1,
  signals: [
    { signal: 'BULK_DATA_REQUEST', status: 'TRIGGERED', weight: 30, contribution: 30, event_ids: ['a'], reason: 'A bulk data request was recorded.' },
    { signal: 'SENSITIVE_DATA_ACCESS', status: 'TRIGGERED', weight: 25, contribution: 25, event_ids: ['b'], reason: 'Sensitive data was accessed.' },
    { signal: 'REPEATED_QUERY_DENIED', status: 'TRIGGERED', weight: 20, contribution: 20, event_ids: ['c'], reason: 'Several denials in a short period.' },
    { signal: 'UNUSUAL_ACCESS_PATTERN', status: 'NOT_EVALUATED', weight: 15, contribution: 0, event_ids: [], reason: 'No baseline exists yet.' },
    { signal: 'UNUSUAL_ACCESS_TIME', status: 'NOT_EVALUATED', weight: 10, contribution: 0, event_ids: [], reason: 'No baseline exists yet.' },
  ],
  contributing_event_ids: ['a', 'b', 'c'],
  reasons: ['Large data requests were recorded.'],
}

export const SELF_ASSESSMENT: SelfAssessment = {
  user_id: 1, username: 'analyst_ana', risk_score: 55, risk_level: 'MEDIUM', window_start: '2026-12-13T12:00:00.000000Z',
  window_end: '2026-12-14T12:00:00.000000Z', total_eligible_events: 2, unique_event_count: 2, scoring_version: 'risk-policy-v1',
  calculated_at: '2026-12-14T12:00:00.000000Z', triggered_signals: ['BULK_DATA_REQUEST', 'SENSITIVE_DATA_ACCESS'],
  not_evaluated_signals: ['UNUSUAL_ACCESS_PATTERN', 'UNUSUAL_ACCESS_TIME'], reasons: ['Large data requests were recorded recently.'],
}

export const SHADOW: ShadowDetections = {
  generated_at: '2026-12-14T12:00:00.000000Z', mode: 'SHADOW', affects_score: false, affects_enforcement: false,
  timezone: 'Asia/Kolkata', window_start: '2026-12-13T12:00:00.000000Z', window_end: '2026-12-14T12:00:00.000000Z',
  rules: [
    { detector: 'UNUSUAL_ACCESS_TIME', rule: 'An execution at or after 20:00 or before 08:00, or on a Sunday (Asia/Kolkata).' },
    { detector: 'UNUSUAL_ACCESS_PATTERN', rule: 'At least 30 executions within 10 minutes.' },
    { detector: 'AUTHORIZATION_FAILURE', rule: 'At least 5 authorization failures within 15 minutes.' },
  ],
  users: [
    {
      user_id: 1, username: 'analyst_ana', role: 'Analyst', detections: [
        { detector: 'UNUSUAL_ACCESS_TIME', detected: true, occurrences: 2, event_ids: ['e1', 'e2'], first_at: '2026-12-13T20:00:00.000000Z', last_at: '2026-12-13T20:05:00.000000Z', reason: '2 execution(s) outside 08:00-20:00 IST or on a Sunday (Asia/Kolkata).' },
      ],
    },
    {
      user_id: 2, username: 'support_sam', role: 'Support', detections: [
        { detector: 'AUTHORIZATION_FAILURE', detected: true, occurrences: 6, event_ids: [], first_at: '2026-12-14T09:00:00.000000Z', last_at: '2026-12-14T09:06:00.000000Z', reason: '6 authorization failure(s) recorded; at least 5 within 15 minutes.' },
      ],
    },
  ],
  totals: [{ name: 'UNUSUAL_ACCESS_TIME', count: 1 }, { name: 'UNUSUAL_ACCESS_PATTERN', count: 0 }, { name: 'AUTHORIZATION_FAILURE', count: 1 }],
  authorization_failures_recorded_since: '2026-12-14T08:00:00.000000Z', anonymous_login_failures: 3, throttled_logins: 1,
  notes: ['Shadow mode: detections are shown for monitoring only.'],
}

export const QUALITY: DataQuality = {
  generated_at: '2026-12-14T12:00:00.000000Z',
  period: OVERVIEW.period,
  evidence: {
    active_scoring_semantics: 1, sensitive_events: 9, raw_events: 4, masked_only_events: 3, unknown_events: 2,
    affected_users: 1, unknown_event_ids: ['abc123', 'def456'], unknown_classification_reads: 14,
  },
  reconciliation: {
    audit_rows: 12, success_rows: 7, policy_denied_rows: 3, no_event_expected_rows: 2, expected_events: 10,
    matched_events: 9, missing_events: 1, missing_execution_ids: [execId(77)], orphan_events: 0, orphan_event_ids: [],
    event_write_failures: 1, audit_write_failures: 0,
  },
  process_started_at: '2026-12-14T08:00:00.000000Z', read_only: true,
  notes: ['Read-only: no audit row or risk event is created, changed, repaired or deleted by this view.'],
}

export interface RiskFixtures {
  overview: RiskOverview
  users: LeaderboardEntry[]
  events: RiskEventEntry[]
  decisions: EnforcementEntry[]
  shadow: ShadowDetections
  quality: DataQuality
}
export const fixtures = (over: Partial<RiskFixtures> = {}): { current: RiskFixtures } => ({
  current: { overview: OVERVIEW, users: USERS, events: EVENTS, decisions: DECISIONS, shadow: SHADOW, quality: QUALITY, ...over },
})

function paginate<T>(items: T[], url: string) {
  const q = params(url)
  const page = Number(q.get('page') ?? 1)
  const size = Number(q.get('page_size') ?? 25)
  return { items: items.slice((page - 1) * size, page * size), total: items.length, page, page_size: size, total_pages: Math.max(1, Math.ceil(items.length / size)) }
}

/** Adds the monitoring routes to an installed fake API. `data` is read on every request, so tests may mutate it. */
export function installRiskRoutes(api: FakeApi, data: { current: RiskFixtures }) {
  const period = () => data.current.overview.period
  api.route('GET', /^\/api\/risk\/monitoring\/overview/, () => json(200, data.current.overview))
  api.route('GET', /^\/api\/risk\/monitoring\/leaderboard/, (url) => {
    const q = params(url)
    let items = [...data.current.users]
    const level = q.get('risk_level')
    if (level) items = items.filter((u) => u.risk_level === level)
    const role = q.get('role')
    if (role) items = items.filter((u) => u.role === role)
    const name = q.get('username')?.toLowerCase()
    if (name) items = items.filter((u) => u.username.includes(name))
    const sort = q.get('sort') ?? 'score'
    const dir = q.get('order') === 'asc' ? 1 : -1
    const key = (u: LeaderboardEntry) => (sort === 'username' ? u.username : sort === 'events' ? u.eligible_events : sort === 'last_activity' ? (u.last_activity_at ?? '') : u.risk_score)
    items.sort((a, b) => (key(a) < key(b) ? -dir : key(a) > key(b) ? dir : 0))
    return json(200, { ...paginate(items, url), scoring: data.current.overview.scoring })
  })
  api.route('GET', /^\/api\/risk\/monitoring\/users\/\d+/, (url) => {
    const id = Number(/users\/(\d+)/.exec(url)?.[1])
    const user = data.current.users.find((u) => u.user_id === id)
    if (!user) return apiError(404, 'user_not_found', 'User not found.')
    const detail: UserRiskDetail = {
      user: { user_id: id, username: user.username, role: user.role, is_active: true },
      assessment: { ...ADMIN_ASSESSMENT, user_id: id, username: user.username, risk_score: user.risk_score, risk_level: user.risk_level },
      last_activity_at: user.last_activity_at,
    }
    return json(200, detail)
  })
  const eventsRoute = (own: string | null) => (url: string) => {
    const q = params(url)
    let items = data.current.events.filter((e) => (own ? e.username === own : true))
    for (const key of ['event_type', 'severity', 'connection_name'] as const) {
      const v = q.get(key)
      if (v) items = items.filter((e) => e[key] === v)
    }
    const name = q.get('username')?.toLowerCase()
    if (name) items = items.filter((e) => e.username.includes(name))
    return json(200, { ...paginate(items, url), period: period() })
  }
  const decisionsRoute = (own: string | null) => (url: string) => {
    const q = params(url)
    let items = data.current.decisions.filter((d) => (own ? d.username === own : true))
    const level = q.get('risk_level')
    if (level) items = items.filter((d) => d.risk_level === level)
    const action = q.get('action')
    if (action) items = items.filter((d) => d.action === action)
    const conn = q.get('connection_name')
    if (conn) items = items.filter((d) => d.connection_name === conn)
    const name = q.get('username')?.toLowerCase()
    if (name) items = items.filter((d) => d.username.includes(name))
    return json(200, { ...paginate(items, url), period: period() })
  }
  api.route('GET', /^\/api\/risk\/monitoring\/events/, eventsRoute(null))
  api.route('GET', /^\/api\/risk\/monitoring\/enforcement/, decisionsRoute(null))
  api.route('GET', /^\/api\/risk\/monitoring\/me\/events/, eventsRoute('analyst_ana'))
  api.route('GET', /^\/api\/risk\/monitoring\/me\/enforcement/, decisionsRoute('analyst_ana'))
  api.route('GET', /^\/api\/risk\/me$/, () => json(200, SELF_ASSESSMENT))
  api.route('GET', /^\/api\/risk\/monitoring\/shadow-detections/, () => json(200, data.current.shadow))
  api.route('GET', /^\/api\/risk\/monitoring\/data-quality/, () => json(200, data.current.quality))
}
