import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../App'
import AuditLogsPage from './AuditLogsPage'
import { getAccessToken, setAccessToken } from '../lib/auth'
import { apiError, installFakeApi, json, type FakeApi } from '../test/fakePolicyApi'
import { execId, failureRecord, installAuditRoutes, record } from '../test/fakeAuditApi'
import type { AuditRecord } from '../lib/audit'

let api: FakeApi
let records: { current: AuditRecord[] }
afterEach(() => vi.unstubAllGlobals())

const LIST = /^\/api\/audit-logs\?/
const STATS = /^\/api\/audit-logs\/stats/
const lastUrl = (re: RegExp) => api.callsTo('GET', re).at(-1)?.url ?? ''
const query = (url: string) => new URL(url, 'http://test').searchParams

const renderPage = () =>
  render(
    <MemoryRouter>
      <AuditLogsPage />
    </MemoryRouter>,
  )
const rows = () => within(screen.getByTestId('audit-table')).getAllByRole('row').slice(1)
const card = (key: string) => within(screen.getByTestId(`audit-card-${key}`)).getByText(/^[\d.,]+( ms| s)?$|^-$/).textContent

function seed(): AuditRecord[] {
  return [
    record(1),
    record(2, { actor_username: 'support_sam', actor_role: 'Support', connection_name: 'saffron_bank_postgresql', masked_count: 3 }),
    failureRecord(3, 'SQL_POLICY_DENIED', { actor_username: 'analyst_ana', actor_role: 'Analyst' }),
    failureRecord(4, 'EXECUTION_TIMEOUT', { connection_name: null }),
    record(5, { masked_count: 0 }),
  ]
}

beforeEach(() => {
  api = installFakeApi([])
  records = { current: seed() }
  installAuditRoutes(api, records)
})

describe('dashboard', () => {
  it('shows a loading state, then the records with every required column, newest first', async () => {
    renderPage()
    expect(screen.getByText('Loading audit records…')).toBeInTheDocument()
    expect(await screen.findByTestId('audit-table')).toBeInTheDocument()
    const headers = within(screen.getByTestId('audit-table')).getAllByRole('columnheader').map((h) => h.textContent)
    expect(headers).toEqual([
      'Execution ID', 'Date / time', 'Username', 'Role', 'Connection', 'Outcome', 'Error code', 'Duration',
      'Rows returned', 'Columns processed', 'Masked columns', 'Enforced floor', 'Floor reason',
    ])
    expect(rows().map((r) => within(r).getByRole('rowheader').textContent)).toEqual([5, 4, 3, 2, 1].map(execId))
    const failed = within(screen.getByTestId(`audit-row-${execId(3)}`))
    expect(failed.getByTestId('outcome-failure')).toHaveTextContent('Failure')
    expect(failed.getByText('SQL_POLICY_DENIED')).toBeInTheDocument()
    expect(failed.getByText('analyst_ana')).toBeInTheDocument()
    expect(failed.getByText('Analyst')).toBeInTheDocument()
    const ok = within(screen.getByTestId(`audit-row-${execId(2)}`))
    expect(ok.getByTestId('outcome-success')).toHaveTextContent('Success')
    expect(ok.getByText('saffron_bank_postgresql')).toBeInTheDocument()
    expect(ok.getByText('24 ms')).toBeInTheDocument()
    expect(api.callsTo('GET', LIST)[0].url).toContain('page=1&page_size=25')
  })

  it('shows the summary cards from the API statistics', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await waitFor(() => expect(card('total')).toBe('5'))
    expect(card('successful')).toBe('3')
    expect(card('failed')).toBe('2')
    expect(card('masked')).toBe('5')
    expect(card('duration')).toBe('36 ms')
    expect(screen.queryByText(/Totals reflect the filters/)).not.toBeInTheDocument()
  })

  it('computes the cards from API totals, not from the rows on screen', async () => {
    records.current = Array.from({ length: 30 }, (_, i) => record(i + 1))
    renderPage()
    await screen.findByTestId('audit-table')
    await waitFor(() => expect(card('total')).toBe('30'))
    expect(rows()).toHaveLength(25)
    expect(card('masked')).toBe('60')
  })

  it('never shows SQL text or result values: the page has no such fields to render', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    const text = document.body.textContent ?? ''
    expect(text).not.toMatch(/\bSELECT\s+.+\s+FROM\b/i)
    expect(screen.queryByRole('textbox', { name: /sql/i })).not.toBeInTheDocument()
  })

  it('refreshes all data', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    records.current = [...records.current, record(6)]
    await userEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(rows()).toHaveLength(6))
    await waitFor(() => expect(card('total')).toBe('6'))
  })
})

describe('search and filters', () => {
  it('sends every filter to the API and resets to page 1', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await userEvent.type(screen.getByLabelText('Search'), '  sam ')
    await userEvent.selectOptions(screen.getByLabelText('Outcome'), 'success')
    await userEvent.selectOptions(screen.getByLabelText('Role'), 'Support')
    await userEvent.type(screen.getByLabelText('Connection'), 'saffron_bank_postgresql')
    await userEvent.type(screen.getByLabelText('Error code'), 'sql_policy_denied')
    await userEvent.type(screen.getByLabelText('From date'), '2026-12-01')
    await userEvent.type(screen.getByLabelText('To date'), '2026-12-31')
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(query(lastUrl(LIST)).get('search')).toBe('sam'))
    const q = query(lastUrl(LIST))
    expect(Object.fromEntries(q)).toEqual({
      search: 'sam', outcome: 'success', actor_role: 'Support', connection_name: 'saffron_bank_postgresql',
      error_code: 'SQL_POLICY_DENIED', start_date: '2026-12-01', end_date: '2026-12-31', page: '1', page_size: '25',
    })
    expect(query(lastUrl(STATS)).get('outcome')).toBe('success') // the cards follow the same filters
    expect(await screen.findByText('Totals reflect the filters currently applied.')).toBeInTheDocument()
  })

  it('filters by search (username and execution id) and outcome through the API', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await userEvent.type(screen.getByLabelText('Search'), 'support_sam')
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(rows()).toHaveLength(1))
    expect(within(rows()[0]).getByText('support_sam')).toBeInTheDocument()
    await userEvent.clear(screen.getByLabelText('Search'))
    await userEvent.type(screen.getByLabelText('Search'), execId(4))
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(rows().map((r) => within(r).getByRole('rowheader').textContent)).toEqual([execId(4)]))
    await userEvent.clear(screen.getByLabelText('Search'))
    await userEvent.selectOptions(screen.getByLabelText('Outcome'), 'failure')
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(rows()).toHaveLength(2))
    await waitFor(() => expect(card('failed')).toBe('2'))
  })

  it('does not send the filters until they are applied, and Reset clears them', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    const before = api.callsTo('GET', LIST).length
    await userEvent.selectOptions(screen.getByLabelText('Outcome'), 'failure')
    expect(api.callsTo('GET', LIST)).toHaveLength(before)
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(rows()).toHaveLength(2))
    await userEvent.click(screen.getByRole('button', { name: 'Reset filters' }))
    await waitFor(() => expect(rows()).toHaveLength(5))
    expect(screen.getByLabelText('Outcome')).toHaveValue('')
    expect(query(lastUrl(LIST)).has('outcome')).toBe(false)
  })

  it('offers the connections and error codes found in the audit log', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await waitFor(() => expect(document.querySelectorAll('#audit-filter-connections option')).toHaveLength(2))
    expect([...document.querySelectorAll('#audit-filter-error-codes option')].map((o) => o.getAttribute('value'))).toEqual([
      'EXECUTION_TIMEOUT', 'SQL_POLICY_DENIED',
    ])
  })

  it('refuses a start date after the end date without calling the API', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    const before = api.callsTo('GET', LIST).length
    await userEvent.type(screen.getByLabelText('From date'), '2026-12-10')
    await userEvent.type(screen.getByLabelText('To date'), '2026-12-01')
    expect(screen.getByRole('alert')).toHaveTextContent('start date must not be after the end date')
    expect(screen.getByRole('button', { name: 'Apply filters' })).toBeDisabled()
    expect(api.callsTo('GET', LIST)).toHaveLength(before)
  })
})

describe('pagination', () => {
  beforeEach(() => {
    records.current = Array.from({ length: 30 }, (_, i) => record(i + 1))
  })

  it('moves between pages through the API and shows the totals', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    expect(screen.getByTestId('audit-count')).toHaveTextContent('Showing 1–25 of 30 records · page 1 of 2')
    expect(screen.getByRole('button', { name: /Previous/ })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /Next/ }))
    await waitFor(() => expect(screen.getByTestId('audit-count')).toHaveTextContent('Showing 26–30 of 30 records · page 2 of 2'))
    expect(rows()).toHaveLength(5)
    expect(query(lastUrl(LIST)).get('page')).toBe('2')
    expect(screen.getByRole('button', { name: /Next/ })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /Previous/ }))
    await waitFor(() => expect(rows()).toHaveLength(25))
  })

  it('changes the page size and returns to page 1', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await userEvent.click(screen.getByRole('button', { name: /Next/ }))
    await waitFor(() => expect(rows()).toHaveLength(5))
    await userEvent.selectOptions(screen.getByLabelText('Rows per page'), '10')
    await waitFor(() => expect(rows()).toHaveLength(10))
    expect(query(lastUrl(LIST)).get('page')).toBe('1')
    expect(query(lastUrl(LIST)).get('page_size')).toBe('10')
    expect(screen.getByTestId('audit-count')).toHaveTextContent('page 1 of 3')
  })
})

describe('empty, error and failure states', () => {
  it('shows an empty state when there are no audit records at all', async () => {
    records.current = []
    renderPage()
    expect(await screen.findByText('No audit records yet')).toBeInTheDocument()
    expect(screen.queryByTestId('audit-table')).not.toBeInTheDocument()
    await waitFor(() => expect(card('total')).toBe('0'))
    expect(card('duration')).toBe('-')
  })

  it('shows a different empty state when the filters match nothing', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    await userEvent.type(screen.getByLabelText('Search'), 'nobody')
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    expect(await screen.findByText('No audit records match these filters')).toBeInTheDocument()
  })

  it('shows the backend message and a retry when the list fails, without leaking details', async () => {
    api.route('GET', LIST, () => apiError(503, 'audit_store_unavailable', 'The audit log is temporarily unavailable.'))
    renderPage()
    const notice = await screen.findByTestId('audit-list-error')
    expect(notice).toHaveTextContent('The audit log is unavailable')
    expect(notice).toHaveTextContent('The audit log is temporarily unavailable.')
    expect(notice).toHaveTextContent('Request ID: r1')
    expect(screen.queryByTestId('audit-table')).not.toBeInTheDocument()
    api.route('GET', LIST, (url) => json(200, { items: [record(1)], total: 1, page: 1, page_size: 25, total_pages: 1, url }))
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByTestId('audit-table')).toBeInTheDocument()
  })

  it('explains an unreachable API', async () => {
    api.route('GET', LIST, () => {
      throw new TypeError('Failed to fetch')
    })
    renderPage()
    expect(await screen.findByTestId('audit-list-error')).toHaveTextContent('The API could not be reached')
  })

  it('keeps the table usable when only the statistics fail', async () => {
    api.route('GET', STATS, () => apiError(503, 'audit_store_unavailable', 'The audit log is temporarily unavailable.'))
    renderPage()
    expect(await screen.findByTestId('audit-table')).toBeInTheDocument()
    expect(await screen.findByTestId('audit-summary-error')).toBeInTheDocument()
    api.route('GET', STATS, () => json(200, { total_executions: 9, successful_executions: 9, failed_executions: 0, total_masked_columns: 1, average_duration_ms: 5 }))
    await userEvent.click(within(screen.getByTestId('audit-summary-error')).getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(card('total')).toBe('9'))
  })

  it('shows a validation failure from the API as such', async () => {
    api.route('GET', LIST, () => apiError(422, 'validation_error', 'Invalid request.'))
    renderPage()
    expect(await screen.findByTestId('audit-list-error')).toHaveTextContent('The filters were not accepted')
  })
})

describe('detail drawer', () => {
  it('opens the safe metadata of a record fetched from the API, and closes again', async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: `View audit record ${execId(3)}` }))
    const drawer = await screen.findByTestId('audit-detail-drawer')
    expect(drawer).toHaveAttribute('role', 'dialog')
    const detail = await within(drawer).findByTestId('audit-detail')
    expect(api.callsTo('GET', new RegExp(`^/api/audit-logs/${execId(3)}$`))).toHaveLength(1)
    for (const text of [execId(3), 'req3', 'SQL_POLICY_DENIED', 'analyst_ana', 'Analyst', 'saffron_bank_sqlite', 'SERVER_FLOOR', '2026-12-10T10:00:03.000000Z']) {
      expect(within(detail).getByText(text)).toBeInTheDocument()
    }
    expect(within(detail).getByTestId('outcome-failure')).toBeInTheDocument()
    expect(within(detail).getByTestId('audit-risk-floor')).toHaveTextContent('MASK')
    expect(within(detail).getByTestId('audit-risk-reason')).toHaveTextContent('SERVER_FLOOR')
    expect(within(detail).getByTestId('audit-risk-reason-label')).toHaveTextContent('Configured server risk floor')
    expect(within(detail).getByTestId('audit-policy-vs-enforced')).toHaveTextContent(/tighten policy decisions/i)
    expect(detail).toHaveTextContent('never stores SQL text, query parameters, result values or credentials')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Close' }))
    expect(screen.queryByTestId('audit-detail-drawer')).not.toBeInTheDocument()
  })

  it('shows adaptive MEDIUM floor reasons in the table and detail', async () => {
    records.current = [
      record(10, { risk_floor: 'MASK', risk_reason_code: 'RISK_MEDIUM_S40', masked_count: 1 }),
      record(11, { risk_floor: 'ALLOW', risk_reason_code: 'SERVER_FLOOR', masked_count: 0 }),
    ]
    renderPage()
    await screen.findByTestId('audit-table')
    expect(screen.getByTestId(`audit-reason-${execId(10)}`)).toHaveTextContent('RISK_MEDIUM_S40')
    expect(screen.getByTestId(`audit-reason-${execId(10)}`)).toHaveAttribute('title', 'Adaptive risk floor (MEDIUM)')
    await userEvent.click(screen.getByRole('button', { name: `View audit record ${execId(10)}` }))
    const detail = await screen.findByTestId('audit-detail')
    expect(within(detail).getByTestId('audit-risk-reason')).toHaveTextContent('RISK_MEDIUM_S40')
    expect(within(detail).getByTestId('audit-risk-reason-label')).toHaveTextContent('Adaptive risk floor (MEDIUM)')
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    await userEvent.click(screen.getByRole('button', { name: `View audit record ${execId(11)}` }))
    const allowDetail = await screen.findByTestId('audit-detail')
    expect(within(allowDetail).getByTestId('audit-policy-vs-enforced')).toHaveTextContent(/not tightened/i)
  })

  it('opens when a row is clicked and closes with Escape', async () => {
    renderPage()
    await userEvent.click(await screen.findByTestId(`audit-row-${execId(1)}`))
    expect(await screen.findByTestId('audit-detail')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByTestId('audit-detail-drawer')).not.toBeInTheDocument()
  })

  it('shows a sanitised message when the record cannot be loaded', async () => {
    renderPage()
    await screen.findByTestId('audit-table')
    api.route('GET', new RegExp(`^/api/audit-logs/${execId(2)}$`), () => apiError(404, 'audit_record_not_found', 'Audit record not found.'))
    await userEvent.click(screen.getByRole('button', { name: `View audit record ${execId(2)}` }))
    const notice = await screen.findByTestId('audit-detail-error')
    expect(notice).toHaveTextContent('Audit record not found')
    expect(screen.getByTestId('audit-detail-drawer')).toBeInTheDocument()
  })
})

describe('read-only', () => {
  it('only ever issues GET requests', async () => {
    renderPage()
    await userEvent.click(await screen.findByTestId(`audit-row-${execId(1)}`))
    await screen.findByTestId('audit-detail')
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    await userEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(api.calls.length).toBeGreaterThan(3)
    expect(api.calls.every((c) => c.method === 'GET' && c.body === undefined)).toBe(true)
    expect(api.calls.every((c) => c.url.startsWith('/api/audit-logs'))).toBe(true)
    expect(screen.queryByRole('button', { name: /delete|edit|clear|export/i })).not.toBeInTheDocument()
  })
})

describe('Admin-only access', () => {
  const renderApp = () =>
    render(
      <MemoryRouter initialEntries={['/audit-logs']}>
        <App />
      </MemoryRouter>,
    )
  const AUDIT_ANY = /^\/api\/audit-logs/

  it('shows the dashboard to an Admin (confirmed by the backend) with the Bearer token and a navigation entry', async () => {
    setAccessToken('admin-token')
    renderApp()
    expect(await screen.findByTestId('page-audit-logs')).toBeInTheDocument()
    expect(await screen.findByTestId('audit-table')).toBeInTheDocument()
    expect(api.callsTo('GET', LIST)[0].headers.Authorization).toBe('Bearer admin-token')
    expect(api.callsTo('GET', LIST)[0].url).not.toContain('admin-token')
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).toHaveTextContent('Audit Logs')
  })

  it('shows access denied to a non-Admin: no audit data is requested and the navigation entry is hidden', async () => {
    setAccessToken('support-token')
    api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    renderApp()
    expect(await screen.findByTestId('access-denied')).toHaveTextContent('Audit Logs is limited to administrators')
    expect(screen.queryByTestId('page-audit-logs')).not.toBeInTheDocument()
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).not.toHaveTextContent('Audit Logs')
    expect(api.callsTo('GET', AUDIT_ANY)).toHaveLength(0)
  })

  it('asks for sign-in when there is no token and requests nothing', async () => {
    renderApp()
    expect(await screen.findByTestId('access-token-panel')).toHaveTextContent('Audit Logs needs an Admin sign-in')
    expect(screen.queryByTestId('page-audit-logs')).not.toBeInTheDocument()
    expect(api.callsTo('GET', AUDIT_ANY)).toHaveLength(0)
  })

  it('forgets the token and asks for sign-in again when the API stops accepting it (401 from the audit API)', async () => {
    setAccessToken('admin-token')
    api.route('GET', LIST, () => apiError(401, 'not_authenticated', 'Invalid or expired credentials.'))
    renderApp()
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
    expect(getAccessToken()).toBeNull()
    expect(screen.queryByTestId('page-audit-logs')).not.toBeInTheDocument()
  })
})
