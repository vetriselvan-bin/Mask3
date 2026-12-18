import { cloneElement, type ReactElement } from 'react'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import RiskMonitoringPage from './RiskMonitoringPage'
import { SessionContext, type SessionState } from '../hooks/session'
import { apiError, installFakeApi, type FakeApi } from '../test/fakePolicyApi'
import { OVERVIEW, QUALITY, SHADOW, fixtures, installRiskRoutes, type RiskFixtures } from '../test/fakeRiskApi'

// Phase 4C.6.1.2: the shadow-mode detector panel and the evidence-health / audit-reconciliation panel. Both only display
// what the backend returns; the backend decides what is detected and states that nothing is scored or enforced.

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
const SUPPORT: SessionState = { status: 'authenticated', user: { username: 'support_sam', role: 'Support' } }
const ANALYST: SessionState = { status: 'authenticated', user: { username: 'analyst_ana', role: 'Analyst' } }

const renderPage = (session: SessionState = ADMIN) =>
  render(
    <MemoryRouter>
      <SessionContext.Provider value={{ session, signOut: () => undefined }}>
        <RiskMonitoringPage />
      </SessionContext.Provider>
    </MemoryRouter>,
  )

const SHADOW_URL = /^\/api\/risk\/monitoring\/shadow-detections/
const QUALITY_URL = /^\/api\/risk\/monitoring\/data-quality/

beforeEach(() => {
  api = installFakeApi([])
  data = fixtures()
  installRiskRoutes(api, data)
})

describe('shadow-mode detectors (Admin)', () => {
  it('states shadow mode, the Asia/Kolkata timezone and that nothing is scored or enforced', async () => {
    renderPage()
    const panel = await screen.findByTestId('shadow-detections')
    expect(within(panel).getByTestId('shadow-mode-badge')).toHaveTextContent('Shadow mode: not scored, not enforced')
    const window = await within(panel).findByTestId('shadow-window')
    expect(window).toHaveTextContent('Asia/Kolkata (IST)')
    expect(window).toHaveTextContent('Affects risk score: no · affects enforcement: no')
  })

  it('lists every detection exactly as the backend returned it, with rules and totals', async () => {
    renderPage()
    const table = await screen.findByTestId('shadow-table')
    const time = within(table).getByTestId('shadow-row-1-UNUSUAL_ACCESS_TIME')
    expect(time).toHaveTextContent('analyst_ana')
    expect(time).toHaveTextContent('2')
    expect(time).toHaveTextContent('outside 08:00-20:00 IST')
    expect(within(table).getByTestId('shadow-row-2-AUTHORIZATION_FAILURE')).toHaveTextContent('6')
    expect(screen.getByTestId('shadow-rule-AUTHORIZATION_FAILURE')).toHaveTextContent('Users detected: 1')
    expect(screen.getByTestId('shadow-rule-UNUSUAL_ACCESS_PATTERN')).toHaveTextContent('Users detected: 0')
  })

  it('documents that authorization failures are process memory and reset on restart', async () => {
    renderPage()
    const note = await screen.findByTestId('shadow-process-note')
    expect(note).toHaveTextContent('reset when the backend restarts')
    expect(note).toHaveTextContent('Failed sign-ins for unknown names: 3 · throttled sign-ins: 1')
  })

  it('shows an empty state when nothing was detected', async () => {
    data.current = { ...data.current, shadow: { ...SHADOW, users: [] } }
    renderPage()
    expect(await screen.findByText('No shadow detections in the last 24 hours')).toBeInTheDocument()
  })

  it('opens the user drawer from a detection, which shows the backend scoring semantics', async () => {
    renderPage()
    const table = await screen.findByTestId('shadow-table')
    await userEvent.click(within(table).getByRole('button', { name: 'View risk details for analyst_ana' }))
    expect(await screen.findByTestId('detail-semantics')).toHaveTextContent('1 - legacy')
  })

  it('shows the backend refusal for this panel only', async () => {
    api.route('GET', SHADOW_URL, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    renderPage()
    expect(await screen.findByTestId('shadow-error')).toHaveTextContent('Not permitted')
    expect(await screen.findByTestId('evidence-health')).toBeInTheDocument()
  })
})

describe('evidence health and audit reconciliation (Admin)', () => {
  it('distinguishes unique unknown-evidence events from classification reads', async () => {
    renderPage()
    await screen.findByTestId('evidence-health')
    expect(screen.getByTestId('ev-unknown')).toHaveTextContent('2')
    expect(screen.getByTestId('ev-reads')).toHaveTextContent('14')
    expect(screen.getByTestId('ev-users')).toHaveTextContent('1')
    expect(screen.getByTestId('ev-unknown-ids')).toHaveTextContent('abc123')
    expect(screen.getByTestId('active-semantics')).toHaveTextContent('1 - legacy')
  })

  it('shows reconciliation counts and missing execution ids, read-only', async () => {
    renderPage()
    const rc = await screen.findByTestId('audit-reconciliation')
    expect(within(rc).getByTestId('rc-expected')).toHaveTextContent('10')
    expect(within(rc).getByTestId('rc-matched')).toHaveTextContent('9')
    expect(within(rc).getByTestId('rc-missing')).toHaveTextContent('1')
    expect(within(rc).getByTestId('rc-missing-ids')).toHaveTextContent(QUALITY.reconciliation.missing_execution_ids[0])
    expect(within(rc).getByTestId('rc-write-failures')).toHaveTextContent('risk events 1 · audit 0')
    expect(screen.getByTestId('quality-process-note')).toHaveTextContent('reset whenever the backend restarts')
  })

  it('follows the selected time range', async () => {
    renderPage()
    await screen.findByTestId('evidence-health')
    expect(api.callsTo('GET', QUALITY_URL).at(-1)?.url).toContain('range=7d')
  })

  it('shows "unavailable" when the backend could not read the active semantics', async () => {
    data.current = { ...data.current, quality: { ...QUALITY, evidence: { ...QUALITY.evidence, active_scoring_semantics: null } } }
    renderPage()
    expect(await screen.findByTestId('active-semantics')).toHaveTextContent('unavailable')
  })

  it('shows the scoring semantics in the scoring note when the backend reports it', async () => {
    data.current = { ...data.current, overview: { ...OVERVIEW, scoring: { ...OVERVIEW.scoring, scoring_semantics: 2 } } }
    renderPage()
    expect(await screen.findByTestId('scoring-note')).toHaveTextContent('scoring semantics 2 - raw exposure')
  })
})

describe('access and safety', () => {
  it.each([['Support', SUPPORT], ['Analyst', ANALYST]])('%s never requests or renders the Admin-only panels', async (_role, session) => {
    renderPage(session)
    await screen.findByTestId('page-risk-monitoring')
    await screen.findByTestId('my-risk')
    expect(screen.queryByTestId('shadow-detections')).toBeNull()
    expect(screen.queryByTestId('data-quality')).toBeNull()
    expect(api.callsTo('GET', SHADOW_URL)).toHaveLength(0)
    expect(api.callsTo('GET', QUALITY_URL)).toHaveLength(0)
  })

  it('issues GET requests only and shows no credentials, SQL or parameters', async () => {
    const { container } = renderPage()
    await screen.findByTestId('shadow-table')
    await screen.findByTestId('audit-reconciliation')
    expect(api.calls.every((c) => c.method === 'GET' && c.body === undefined)).toBe(true)
    const text = (container.textContent ?? '').toLowerCase()
    for (const word of ['select ', 'password', 'bearer', 'token', 'parameters']) expect(text).not.toContain(word)
  })
})
