import { cloneElement, type ReactElement } from 'react'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import RiskMonitoringPage from './RiskMonitoringPage'
import { SessionContext, type SessionState } from '../hooks/session'
import { apiError, installFakeApi, json, type FakeApi } from '../test/fakePolicyApi'
import {
  DECISIONS, EMPTY_OVERVIEW, EVENTS, OVERVIEW, USERS, event, fixtures, installRiskRoutes, type RiskFixtures,
} from '../test/fakeRiskApi'
import { RANGE_PRESETS, describeRiskError, metadataPairs, periodProblem, query } from '../lib/riskMonitoring'
import { ApiError } from '../lib/api'

// jsdom has no layout, so Recharts' ResponsiveContainer would render nothing: give the chart a fixed size instead.
vi.mock('recharts', async () => {
  const actual = await vi.importActual<typeof import('recharts')>('recharts')
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: ReactElement<{ width?: number; height?: number }> }) =>
      cloneElement(children, { width: 600, height: 300 }),
  }
})

let api: FakeApi
let data: { current: RiskFixtures }
afterEach(() => vi.unstubAllGlobals())

const ADMIN: SessionState = { status: 'authenticated', user: { username: 'admin_anita', role: 'Admin' } }
const ANALYST: SessionState = { status: 'authenticated', user: { username: 'analyst_ana', role: 'Analyst' } }

const renderPage = (session: SessionState = ADMIN) =>
  render(
    <MemoryRouter>
      <SessionContext.Provider value={{ session, signOut: () => undefined }}>
        <RiskMonitoringPage />
      </SessionContext.Provider>
    </MemoryRouter>,
  )

const calls = (re: RegExp) => api.callsTo('GET', re)
const lastUrl = (re: RegExp) => calls(re).at(-1)?.url ?? ''
const q = (url: string) => new URL(url, 'http://test').searchParams
const OVERVIEW_URL = /^\/api\/risk\/monitoring\/overview/
const BOARD = /^\/api\/risk\/monitoring\/leaderboard/
const EVENTS_URL = /^\/api\/risk\/monitoring\/events/
const ENFORCE = /^\/api\/risk\/monitoring\/enforcement/
const cardValue = (key: string) => screen.getByTestId(`risk-card-${key}-value`).textContent

beforeEach(() => {
  api = installFakeApi([])
  data = fixtures()
  installRiskRoutes(api, data)
})

describe('admin dashboard - real backend data', () => {
  it('shows loading states first, then every summary figure exactly as the API returned it', async () => {
    renderPage()
    expect(screen.getByText('Loading risk overview…')).toBeInTheDocument()
    expect(await screen.findByTestId('risk-summary-cards')).toBeInTheDocument()
    expect(cardValue('users')).toBe('4')
    expect(cardValue('low')).toBe('2')
    expect(cardValue('medium')).toBe('1')
    expect(cardValue('high')).toBe('1')
    expect(cardValue('average')).toBe('28.8')
    expect(cardValue('events')).toBe('9')
    expect(cardValue('blocks')).toBe('3')
    expect(screen.getByTestId('scoring-note')).toHaveTextContent('risk-policy-v1')
  })

  it('does not compute anything itself: it shows an average the API gave, even if it disagrees with the rows', async () => {
    data.current = { ...data.current, overview: { ...OVERVIEW, users: { ...OVERVIEW.users, average_score: 99.9, high: 3 } } }
    renderPage()
    await screen.findByTestId('risk-summary-cards')
    expect(cardValue('average')).toBe('99.9')
    expect(cardValue('high')).toBe('3')
  })

  it('renders the three charts from the API data (with a text list of the same numbers)', async () => {
    const { container } = renderPage()
    await screen.findByTestId('risk-charts')
    const legend = within(screen.getByTestId('chart-levels-legend'))
    expect(legend.getByText(/LOW:/).textContent).toContain('2')
    expect(legend.getByText(/MEDIUM:/).textContent).toContain('1')
    expect(legend.getByText(/HIGH:/).textContent).toContain('1')
    const types = within(screen.getByTestId('chart-types-list'))
    expect(types.getByText(/Query success:/).textContent).toContain('5')
    expect(types.getByText(/Query denied:/).textContent).toContain('3')
    expect(types.getByText(/Bulk data request:/).textContent).toContain('1')
    expect(screen.getByTestId('chart-activity-total')).toHaveTextContent('9 events in 3 daily buckets')
    await waitFor(() => expect(container.querySelectorAll('.recharts-pie-sector').length).toBe(3))
    expect(container.querySelectorAll('.recharts-bar-rectangle').length).toBeGreaterThan(3)
  })

  it('shows recent high-risk users and recent enforcement blocks from the overview', async () => {
    renderPage()
    const high = await screen.findByTestId('recent-high-risk')
    expect(within(high).getByText('analyst_ana')).toBeInTheDocument()
    expect(within(high).getByText('75')).toBeInTheDocument()
    const blocks = screen.getByTestId('recent-blocks')
    expect(within(blocks).getByText(/Execution 0000000000000067/)).toBeInTheDocument()
    expect(within(blocks).getByText('score 87')).toBeInTheDocument()
  })

  it('handles empty datasets everywhere with clear messages and no broken charts', async () => {
    data.current = { ...data.current, overview: EMPTY_OVERVIEW, users: [], events: [], decisions: [] }
    const { container } = renderPage()
    expect((await screen.findAllByText('No monitored users')).length).toBe(2) // the level chart and the leaderboard
    expect(screen.getByText('No events in this period')).toBeInTheDocument()
    expect(screen.getByText('No activity in this period')).toBeInTheDocument()
    expect(screen.getByText('No high-risk users')).toBeInTheDocument()
    expect(screen.getByText('No enforcement blocks in this period')).toBeInTheDocument()
    expect(await screen.findByText('No risk events in this period')).toBeInTheDocument()
    expect(await screen.findByText('No enforcement decisions in this period')).toBeInTheDocument()
    expect(cardValue('average')).toBe('-')
    expect(container.querySelector('.recharts-wrapper')).toBeNull()
  })

  it('shows an error with a retry when the overview fails, and recovers', async () => {
    let fail = true
    api.route('GET', OVERVIEW_URL, () => (fail ? apiError(503, 'risk_assessment_unavailable', 'Risk assessment is temporarily unavailable.') : json(200, OVERVIEW)))
    renderPage()
    const box = await screen.findByTestId('overview-error')
    expect(box).toHaveTextContent('Risk data is unavailable')
    expect(box).toHaveTextContent('Risk assessment is temporarily unavailable.')
    fail = false
    await userEvent.click(within(box).getByRole('button', { name: 'Try again' }))
    expect(await screen.findByTestId('risk-summary-cards')).toBeInTheDocument()
  })

  it('shows an error in a panel without hiding the others', async () => {
    api.route('GET', ENFORCE, () => apiError(503, 'risk_monitoring_unavailable', 'Risk monitoring data is temporarily unavailable.'))
    renderPage()
    expect(await screen.findByTestId('enforcement-history-error')).toBeInTheDocument()
    expect(await screen.findByTestId('leaderboard-table')).toBeInTheDocument()
    expect(await screen.findByTestId('event-table')).toBeInTheDocument()
  })
})

describe('leaderboard', () => {
  it('lists username, role, score, level, last activity and eligible events, highest score first', async () => {
    renderPage()
    const table = await screen.findByTestId('leaderboard-table')
    const headers = within(table).getAllByRole('columnheader').map((h) => h.textContent)
    expect(headers.slice(0, 7)).toEqual(['#', 'Username', 'Role', 'Risk score', 'Risk level', 'Last activity', 'Eligible events'])
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows.map((r) => within(r).getByRole('rowheader').textContent)).toEqual(['analyst_ana', 'support_sam', 'analyst_bob', 'admin_anita'])
    const top = within(screen.getByTestId('leaderboard-row-analyst_ana'))
    expect(top.getByText('Analyst')).toBeInTheDocument()
    expect(top.getByText('75')).toBeInTheDocument()
    expect(top.getByTestId('level-HIGH')).toHaveTextContent('HIGH')
    expect(top.getByText('2')).toBeInTheDocument()
    expect(within(screen.getByTestId('leaderboard-row-admin_anita')).getByText('No recent activity')).toBeInTheDocument()
  })

  it('sends the filters and sort to the API and shows only what it returns', async () => {
    renderPage()
    await screen.findByTestId('leaderboard-table')
    const form = within(screen.getByRole('form', { name: 'Leaderboard filters' }))
    await userEvent.selectOptions(form.getByLabelText('Leaderboard risk level'), 'HIGH')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(q(lastUrl(BOARD)).get('risk_level')).toBe('HIGH'))
    await waitFor(() => expect(within(screen.getByTestId('leaderboard-table')).getAllByRole('row')).toHaveLength(2))
    expect(screen.queryByTestId('leaderboard-row-support_sam')).not.toBeInTheDocument()

    await userEvent.type(form.getByLabelText('Leaderboard username'), 'ana')
    await userEvent.selectOptions(form.getByLabelText('Leaderboard role'), 'Analyst')
    await userEvent.selectOptions(form.getByLabelText('Leaderboard sort'), 'username')
    await userEvent.selectOptions(form.getByLabelText('Leaderboard order'), 'asc')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(q(lastUrl(BOARD)).get('username')).toBe('ana'))
    const p = q(lastUrl(BOARD))
    expect([p.get('role'), p.get('sort'), p.get('order'), p.get('page')]).toEqual(['Analyst', 'username', 'asc', '1'])

    await userEvent.click(form.getByRole('button', { name: 'Reset' }))
    await waitFor(() => expect(q(lastUrl(BOARD)).get('risk_level')).toBeNull())
    expect(await screen.findByTestId('leaderboard-row-support_sam')).toBeInTheDocument()
  })

  it('shows a no-match message and paginates through the API', async () => {
    data.current = { ...data.current, users: Array.from({ length: 23 }, (_, i) => ({ ...USERS[0], user_id: i + 1, username: `user_${String(i).padStart(2, '0')}`, risk_score: 100 - i })) }
    renderPage()
    await screen.findByTestId('leaderboard-table')
    expect(screen.getByTestId('leaderboard-count')).toHaveTextContent('23 users · page 1 of 3')
    await userEvent.click(screen.getByRole('button', { name: 'Next user page' }))
    await waitFor(() => expect(q(lastUrl(BOARD)).get('page')).toBe('2'))
    expect(await screen.findByText('user_10')).toBeInTheDocument()
    expect(screen.getByTestId('leaderboard-count')).toHaveTextContent('page 2 of 3')

    const form = within(screen.getByRole('form', { name: 'Leaderboard filters' }))
    await userEvent.type(form.getByLabelText('Leaderboard username'), 'nobody')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    expect(await screen.findByText('No users match these filters')).toBeInTheDocument()
  })

  it('opens the full explainable details of one user in a drawer', async () => {
    renderPage()
    await screen.findByTestId('leaderboard-table')
    await userEvent.click(screen.getAllByRole('button', { name: 'View risk details for analyst_ana' })[0])
    const drawer = await screen.findByTestId('user-risk-detail')
    expect(lastUrl(/\/users\/\d+/)).toBe('/api/risk/monitoring/users/1')
    expect(within(drawer).getByTestId('detail-username')).toHaveTextContent('analyst_ana')
    expect(within(drawer).getByTestId('detail-role')).toHaveTextContent('Analyst')
    expect(within(drawer).getByTestId('detail-score')).toHaveTextContent('75')
    expect(within(drawer).getByTestId('level-HIGH')).toBeInTheDocument()
    expect(within(drawer).getByTestId('detail-version')).toHaveTextContent('risk-policy-v1')
    expect(within(drawer).getByTestId('detail-window').textContent).toContain('–')
    expect(within(drawer).getByTestId('triggered-signals')).toHaveTextContent('Bulk data request, Sensitive data access, Repeated query denied')
    expect(within(drawer).getByTestId('not-evaluated-signals')).toHaveTextContent('Unusual access pattern, Unusual access time')
    const bulk = within(within(drawer).getByTestId('signal-BULK_DATA_REQUEST'))
    expect(bulk.getByText('Triggered')).toBeInTheDocument()
    expect(bulk.getAllByText('30')).toHaveLength(2)
    expect(within(drawer).getByTestId('breakdown-total')).toHaveTextContent('75')
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByTestId('user-risk-detail')).not.toBeInTheDocument())
  })

  it('shows an error inside the drawer if the details cannot be loaded', async () => {
    api.route('GET', /\/users\/\d+/, () => apiError(404, 'user_not_found', 'User not found.'))
    renderPage()
    await screen.findByTestId('leaderboard-table')
    await userEvent.click(screen.getAllByRole('button', { name: 'View risk details for analyst_ana' })[0])
    expect(await screen.findByTestId('user-risk-error')).toHaveTextContent('User not found.')
  })
})

describe('activity feed', () => {
  it('lists type, severity, actor, time, connection, execution id and safe metadata', async () => {
    renderPage()
    const table = await screen.findByTestId('event-table')
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Event', 'Severity', 'Actor', 'Time', 'Connection', 'Execution ID'])
    const bulk = within(screen.getByTestId(`event-row-${EVENTS[0].event_id}`))
    expect(bulk.getByText('Bulk data request')).toBeInTheDocument()
    expect(bulk.getByText('A query returned an unusually large number of rows.')).toBeInTheDocument()
    expect(bulk.getByTestId('severity-MEDIUM')).toBeInTheDocument()
    expect(bulk.getByText('analyst_ana')).toBeInTheDocument()
    expect(bulk.getByText('saffron_bank_sqlite')).toBeInTheDocument()
    expect(bulk.getByText('0000000000000005')).toBeInTheDocument()
    expect(bulk.getByTestId('event-metadata')).toHaveTextContent('row count: 5000 · threshold: 1000')
    expect(within(screen.getByTestId(`event-row-${EVENTS[2].event_id}`)).getByTestId('severity-HIGH')).toBeInTheDocument()
  })

  it('sends type, severity, username and connection filters to the API', async () => {
    renderPage()
    await screen.findByTestId('event-table')
    const form = within(screen.getByRole('form', { name: 'Event filters' }))
    await userEvent.selectOptions(form.getByLabelText('Event type'), 'QUERY_DENIED')
    await userEvent.selectOptions(form.getByLabelText('Severity'), 'MEDIUM')
    await userEvent.type(form.getByLabelText('Event username'), 'sam')
    await userEvent.type(form.getByLabelText('Event connection'), 'saffron_bank_postgresql')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(q(lastUrl(EVENTS_URL)).get('event_type')).toBe('QUERY_DENIED'))
    const p = q(lastUrl(EVENTS_URL))
    expect([p.get('severity'), p.get('username'), p.get('connection_name'), p.get('range'), p.get('page')]).toEqual(['MEDIUM', 'sam', 'saffron_bank_postgresql', '7d', '1'])
    await waitFor(() => expect(within(screen.getByTestId('event-table')).getAllByRole('row')).toHaveLength(2))
    expect(screen.getByTestId(`event-row-${EVENTS[1].event_id}`)).toBeInTheDocument()
    await userEvent.selectOptions(form.getByLabelText('Severity'), 'HIGH')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    expect(await screen.findByText('No events match these filters')).toBeInTheDocument()
  })

  it('paginates through the API', async () => {
    data.current = { ...data.current, events: Array.from({ length: 12 }, (_, i) => event(i + 1)) }
    renderPage()
    await screen.findByTestId('event-table')
    expect(screen.getByTestId('event-count')).toHaveTextContent('12 events · page 1 of 2')
    await userEvent.click(screen.getByRole('button', { name: 'Next event page' }))
    await waitFor(() => expect(q(lastUrl(EVENTS_URL)).get('page')).toBe('2'))
    await waitFor(() => expect(screen.getByTestId('event-count')).toHaveTextContent('page 2 of 2'))
  })
})

describe('enforcement history', () => {
  it('shows decision, level, score, outcome, reason, execution id and time', async () => {
    renderPage()
    const table = await screen.findByTestId('enforcement-table')
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Time', 'User', 'Risk level', 'Score', 'Decision', 'Outcome', 'Reason', 'Execution ID'])
    const block = within(screen.getByTestId(`enforcement-row-${DECISIONS[0].execution_id}`))
    expect(block.getByTestId('level-HIGH')).toBeInTheDocument()
    expect(block.getByText('87')).toBeInTheDocument()
    expect(block.getByTestId('action-BLOCK')).toHaveTextContent('Blocked')
    expect(block.getAllByText('Blocked').length).toBeGreaterThan(0)
    expect(block.getByText(/the query was not run/)).toBeInTheDocument()
    expect(block.getByText(DECISIONS[0].execution_id)).toBeInTheDocument()
    const masked = within(screen.getByTestId(`enforcement-row-${DECISIONS[1].execution_id}`))
    expect(masked.getByTestId('level-MEDIUM')).toBeInTheDocument()
    expect(masked.getByTestId('action-FULL_MASK_FLOOR')).toHaveTextContent('Fully masked')
    expect(masked.getByText('Allowed')).toBeInTheDocument()
    const refused = within(screen.getByTestId(`enforcement-row-${DECISIONS[2].execution_id}`))
    expect(refused.getByTestId('action-REFUSE')).toBeInTheDocument()
    expect(refused.getByText('Refused')).toBeInTheDocument()
  })

  it('sends the level, decision, username and connection filters to the API', async () => {
    renderPage()
    await screen.findByTestId('enforcement-table')
    const form = within(screen.getByRole('form', { name: 'Enforcement filters' }))
    await userEvent.selectOptions(form.getByLabelText('Enforcement risk level'), 'MEDIUM')
    await userEvent.selectOptions(form.getByLabelText('Enforcement action'), 'FULL_MASK_FLOOR')
    await userEvent.type(form.getByLabelText('Enforcement username'), 'sam')
    await userEvent.click(form.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(q(lastUrl(ENFORCE)).get('risk_level')).toBe('MEDIUM'))
    const p = q(lastUrl(ENFORCE))
    expect([p.get('action'), p.get('username'), p.get('page')]).toEqual(['FULL_MASK_FLOOR', 'sam', '1'])
    await waitFor(() => expect(within(screen.getByTestId('enforcement-table')).getAllByRole('row')).toHaveLength(2))
  })
})

describe('time range', () => {
  it('re-queries every panel when the range changes and sends only valid custom ranges', async () => {
    renderPage()
    await screen.findByTestId('event-table')
    await screen.findByTestId('enforcement-table')
    expect(q(lastUrl(OVERVIEW_URL)).get('range')).toBe('7d')
    const control = within(screen.getByTestId('period-control'))
    expect(RANGE_PRESETS.map((r) => r.value)).toEqual(['24h', '7d', '30d', '90d'])
    await userEvent.selectOptions(control.getByLabelText('Time range'), '30d')
    await waitFor(() => expect(q(lastUrl(OVERVIEW_URL)).get('range')).toBe('30d'))
    await waitFor(() => expect(q(lastUrl(EVENTS_URL)).get('range')).toBe('30d'))
    await waitFor(() => expect(q(lastUrl(ENFORCE)).get('range')).toBe('30d'))

    await userEvent.selectOptions(control.getByLabelText('Time range'), 'custom')
    const apply = control.getByRole('button', { name: 'Apply range' })
    expect(apply).toBeDisabled()
    await userEvent.type(control.getByLabelText('From date'), '2026-12-10')
    await userEvent.type(control.getByLabelText('To date'), '2026-12-01')
    expect(control.getByRole('alert')).toHaveTextContent('The start date must not be after the end date.')
    expect(apply).toBeDisabled()
    await userEvent.clear(control.getByLabelText('To date'))
    await userEvent.type(control.getByLabelText('To date'), '2026-12-12')
    expect(apply).toBeEnabled()
    await userEvent.click(apply)
    await waitFor(() => expect(q(lastUrl(OVERVIEW_URL)).get('start_date')).toBe('2026-12-10'))
    const p = q(lastUrl(EVENTS_URL))
    expect([p.get('start_date'), p.get('end_date'), p.get('range')]).toEqual(['2026-12-10', '2026-12-12', null])
  })

  it('validates custom ranges like the backend does', () => {
    expect(periodProblem({ range: '7d', start_date: '', end_date: '' })).toBeNull()
    expect(periodProblem({ range: 'custom', start_date: '', end_date: '' })).toMatch(/start date/)
    expect(periodProblem({ range: 'custom', start_date: '2026-01-01', end_date: '2026-12-01' })).toMatch(/90 days/)
    expect(periodProblem({ range: 'custom', start_date: '2026-12-01', end_date: '2026-12-30' })).toBeNull()
    expect(periodProblem({ range: 'custom', start_date: '2026-12-01', end_date: '' })).toBeNull()
  })
})

describe('authorization in the UI (the backend is the control)', () => {
  it('shows an Analyst only their own assessment and history, and never calls an organisation-wide endpoint', async () => {
    renderPage(ANALYST)
    expect(await screen.findByTestId('my-risk-score')).toHaveTextContent('55')
    expect(screen.getByTestId('page-risk-monitoring')).toHaveAttribute('data-view', 'member')
    expect(screen.getByTestId('my-risk-triggered')).toHaveTextContent('Bulk data request, Sensitive data access')
    expect(screen.getByTestId('my-risk-not-evaluated')).toHaveTextContent('Unusual access pattern, Unusual access time')
    expect(await screen.findByTestId('event-table')).toBeInTheDocument()
    expect(await screen.findByTestId('enforcement-table')).toBeInTheDocument()

    // Admin-only controls and sections are absent.
    expect(screen.queryByTestId('leaderboard')).not.toBeInTheDocument()
    expect(screen.queryByTestId('risk-summary-cards')).not.toBeInTheDocument()
    expect(screen.queryByTestId('risk-charts')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Event username')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Enforcement username')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /View risk details/ })).not.toBeInTheDocument()

    const urls = api.calls.map((c) => c.url)
    expect(urls.filter((u) => /\/api\/risk\/monitoring\/(overview|leaderboard|users|events|enforcement)/.test(u))).toEqual([])
    expect(urls.some((u) => u.startsWith('/api/risk/monitoring/me/events'))).toBe(true)
    expect(urls.some((u) => u.startsWith('/api/risk/monitoring/me/enforcement'))).toBe(true)
    expect(urls).toContain('/api/risk/me')
    for (const u of urls.filter((x) => x.includes('/me/'))) expect(q(u).get('username')).toBeNull()
  })

  it('shows a sign-in prompt, and requests nothing, when nobody is signed in', () => {
    renderPage({ status: 'anonymous' })
    expect(screen.getByTestId('access-token-panel')).toBeInTheDocument()
    expect(api.calls).toHaveLength(0)
    expect(screen.queryByTestId('page-risk-monitoring')).not.toBeInTheDocument()
  })

  it('does not render the dashboard while the session is unknown or unavailable', () => {
    const { unmount } = renderPage({ status: 'checking' })
    expect(screen.getByText('Checking sign-in…')).toBeInTheDocument()
    unmount()
    renderPage({ status: 'unavailable' })
    expect(screen.getByTestId('risk-unavailable')).toBeInTheDocument()
    expect(api.calls).toHaveLength(0)
  })

  it('shows the API refusal (not a faked dashboard) if the backend answers 403 to an Admin-looking session', async () => {
    api.route('GET', OVERVIEW_URL, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    renderPage()
    expect(await screen.findByTestId('overview-error')).toHaveTextContent('Not permitted')
    expect(screen.getByTestId('overview-error')).toHaveTextContent('You do not have permission')
  })
})

describe('safety and integrity', () => {
  it('only ever issues GET requests', async () => {
    renderPage()
    await screen.findByTestId('event-table')
    await userEvent.click(screen.getAllByRole('button', { name: 'View risk details for analyst_ana' })[0])
    await screen.findByTestId('user-risk-detail')
    expect(api.calls.length).toBeGreaterThan(4)
    expect(api.calls.every((c) => c.method === 'GET' && c.body === undefined)).toBe(true)
  })

  it('has no field, and shows no text, for SQL, parameters or credentials', async () => {
    const { container } = renderPage()
    await screen.findByTestId('event-table')
    await screen.findByTestId('enforcement-table')
    const text = (container.textContent ?? '').toLowerCase()
    for (const word of ['select ', 'password', 'bearer', 'traceback', 'parameters']) expect(text).not.toContain(word)
  })

  it('formats safe metadata and API errors without leaking internals', () => {
    expect(metadataPairs({ row_count: 3, sensitive_classes: ['PII_HIGH', 'AADHAAR'] })).toEqual(['row count: 3', 'sensitive classes: PII_HIGH, AADHAAR'])
    expect(query({ a: 'x y', b: '', c: undefined, d: 1 })).toBe('?a=x%20y&d=1')
    expect(describeRiskError(new ApiError('fixed text', 503, 'risk_monitoring_unavailable')).kind).toBe('unavailable')
    expect(describeRiskError(new ApiError('Nope', 403)).kind).toBe('forbidden')
    expect(describeRiskError(new TypeError('Failed to fetch at http://internal:8000/secret')).message).not.toContain('internal')
  })

  it('contains no hardcoded risk scores, thresholds or sample data in the production dashboard code', () => {
    const files = import.meta.glob(['../components/risk/*.tsx', './RiskMonitoringPage.tsx', '../lib/riskMonitoring.ts'], {
      query: '?raw', import: 'default', eager: true,
    }) as Record<string, string>
    expect(Object.keys(files).length).toBeGreaterThanOrEqual(11)
    for (const [file, source] of Object.entries(files)) {
      const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')
      expect(code, file).not.toMatch(/risk_score\s*[:=]\s*\d/)
      expect(code, file).not.toMatch(/\b(score|risk_score)\s*(>=|<=|>|<|===)\s*\d/)
      expect(code, file).not.toMatch(/Math\.random|faker|MOCK|mock|sample data|lorem/i)
      expect(code, file).not.toMatch(/\b(medium_min|high_min|HIGH_MIN|MEDIUM_MIN)\b/)
      expect(code, file).not.toMatch(/from ['"].*test\/fake/)
    }
  })

  it('uses responsive grids and horizontally scrollable tables', async () => {
    renderPage()
    await screen.findByTestId('event-table')
    expect(screen.getByTestId('risk-summary-cards').className).toMatch(/sm:grid-cols-2.*lg:grid-cols-4.*xl:grid-cols-7/)
    expect(screen.getByTestId('risk-charts').className).toMatch(/lg:grid-cols-3/)
    for (const id of ['leaderboard-table', 'event-table', 'enforcement-table']) {
      expect(screen.getByTestId(id).parentElement?.className).toContain('overflow-x-auto')
    }
  })
})
