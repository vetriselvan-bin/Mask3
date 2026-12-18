import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import PiiScannerPage from './PiiScannerPage'
import type { ConnectionSummary } from '../lib/connections'
import type { ColumnTag, ScanRun } from '../lib/scans'

// ---- test data shaped like the backend responses: coordinates, labels, scores and value-free reasons only ----
const SQLITE: ConnectionSummary = {
  name: 'saffron_bank_sqlite', display_name: 'Saffron Bank (SQLite)', database_type: 'sqlite',
  host: null, port: null, database_name: 'saffron_bank', is_active: true, status: null,
}
const POSTGRES: ConnectionSummary = {
  name: 'saffron_bank_postgresql', display_name: 'Saffron Bank (PostgreSQL)', database_type: 'postgresql',
  host: '127.0.0.1', port: 55432, database_name: 'saffron_bank', is_active: true, status: null,
}

const SCAN_ID = '11111111-1111-4111-8111-111111111111'
const OLD_ID = '22222222-2222-4222-8222-222222222222'

const scan = (over: Partial<ScanRun> = {}): ScanRun => ({
  scan_id: SCAN_ID, connection_name: SQLITE.name, database_type: 'sqlite', schema_name: 'main', status: 'completed',
  started_by: 'admin_anita', sample_size: 100, started_at: '2026-12-13T10:00:00', completed_at: '2026-12-13T10:00:05',
  tables_total: 9, tables_scanned: 9, columns_scanned: 120, sensitive_columns_found: 48, high_confidence_count: 21,
  medium_confidence_count: 25, low_confidence_count: 2, review_required_count: 14, error_summary: null, ...over,
})

const tag = (id: number, table: string, column: string, over: Partial<ColumnTag> = {}): ColumnTag => ({
  id, connection_name: SQLITE.name, database_type: 'sqlite', schema_name: 'main', table_name: table, column_name: column,
  detected_type: 'EMAIL', classification: 'PII_HIGH', confidence_score: 99, confidence_level: 'HIGH',
  detection_reasons: [`Column name '${column}' matches the e-mail address naming pattern (strong name match).`,
    '100% of 97 sampled non-empty values pass e-mail address format validation.'],
  scan_id: SCAN_ID, is_active: true, created_at: '2026-12-13T10:00:05', updated_at: '2026-12-13T10:00:05', ...over,
})

const RESULTS = [
  tag(1, 'customers', 'emailid'),
  tag(2, 'kyc_records', 'aadhaar_no', { detected_type: 'AADHAAR', confidence_score: 97 }),
  tag(3, 'transactions', 'rrn', { detected_type: 'TRANSACTION_REFERENCE', classification: 'FINANCIAL_CONFIDENTIAL', confidence_score: 82, confidence_level: 'MEDIUM' }),
  tag(4, 'support_tickets', 'notes', { detected_type: 'FREE_TEXT', classification: 'REVIEW_REQUIRED', confidence_score: 89, confidence_level: 'MEDIUM' }),
  tag(5, 'customers', 'city', { detected_type: 'NONE', classification: 'NON_SENSITIVE', confidence_score: 0, confidence_level: 'LOW', detection_reasons: ['No naming rule, value pattern or key relationship provided sufficient evidence of sensitive data.'] }),
]

// ---- fetch mock with pattern routes ----
type Handler = (url: string, init: RequestInit | undefined) => Response | Promise<Response>
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const apiError = (status: number, code: string, message: string) => json(status, { error: { code, message, request_id: 'r1' } })
const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 25 })

let routes: [string, RegExp, Handler][]
let calls: { method: string; url: string; headers: Record<string, string>; body: string | undefined }[]
const route = (method: string, pattern: RegExp, handler: Handler) => routes.unshift([method, pattern, handler])

beforeEach(() => {
  routes = []
  calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string>, body: init?.body as string | undefined })
      const hit = routes.find(([m, re]) => m === method && re.test(url))
      return hit ? hit[2](url, init) : apiError(404, 'not_found', 'No handler')
    }),
  )
  route('GET', /^\/api\/connections$/, () => json(200, { items: [SQLITE, POSTGRES], total: 2 }))
})
afterEach(() => vi.unstubAllGlobals())

const history = (...items: ScanRun[]) => route('GET', /^\/api\/scans\?/, () => json(200, page(items)))
const results = (items: ColumnTag[] = RESULTS) =>
  route('GET', /^\/api\/scans\/[0-9a-f-]{36}\/results/, () => json(200, { items, total: items.length, page: 1, page_size: 25 }))

describe('PiiScannerPage', () => {
  it('loads connections and shows the empty state when nothing has been scanned', async () => {
    history()
    render(<PiiScannerPage />)
    expect(screen.getByText('Loading connections…')).toBeInTheDocument()
    expect(await screen.findByRole('combobox', { name: 'Connection' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Saffron Bank (SQLite)' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Saffron Bank (PostgreSQL)' })).toBeInTheDocument()
    expect(await screen.findByText('No scans yet')).toBeInTheDocument()
    expect(screen.queryByTestId('results-table')).not.toBeInTheDocument() // nothing is fabricated
    expect(screen.queryByTestId('scan-summary')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /start scan/i })).toBeEnabled()
  })

  it('shows a sanitised error when connections cannot be loaded, and can retry', async () => {
    routes = []
    route('GET', /^\/api\/connections$/, () => apiError(503, 'auth_unavailable', 'The metadata database is not initialised.'))
    history()
    render(<PiiScannerPage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('The metadata database is not initialised.')
    route('GET', /^\/api\/connections$/, () => json(200, { items: [SQLITE], total: 1 }))
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('combobox', { name: 'Connection' })).toBeInTheDocument()
  })

  it('asks for sign-in on 401', async () => {
    routes = []
    route('GET', /^\/api\/connections$/, () => apiError(401, 'not_authenticated', 'Authentication required.'))
    render(<PiiScannerPage />)
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
  })

  it('shows the latest completed scan with summary cards, the results table and the scan history', async () => {
    history(scan(), scan({ scan_id: OLD_ID, status: 'failed', error_summary: 'Scan failed: database error.', columns_scanned: 0, tables_scanned: 0, sensitive_columns_found: 0, high_confidence_count: 0, medium_confidence_count: 0, low_confidence_count: 0, review_required_count: 0 }))
    results()
    render(<PiiScannerPage />)

    const summary = await screen.findByTestId('scan-summary')
    expect(within(summary).getByTestId('card-tables')).toHaveTextContent('9')
    expect(within(summary).getByTestId('card-columns')).toHaveTextContent('120')
    expect(within(summary).getByTestId('card-sensitive')).toHaveTextContent('48')
    expect(within(summary).getByTestId('card-high')).toHaveTextContent('21')
    expect(within(summary).getByTestId('scan-breakdown')).toHaveTextContent('Medium confidence: 25 · Low confidence: 2 · Needs review: 14')

    const row = await screen.findByTestId('row-customers.emailid')
    expect(within(row).getByText('saffron_bank_sqlite')).toBeInTheDocument()
    expect(within(row).getByText('main')).toBeInTheDocument()
    expect(within(row).getByText('Email')).toBeInTheDocument()
    expect(within(row).getByText('PII (high)')).toBeInTheDocument()
    expect(within(row).getByText('99')).toBeInTheDocument()
    expect(within(row).getByText('HIGH')).toBeInTheDocument()
    expect(within(row).getByText('2 reasons')).toBeInTheDocument()
    expect(within(row).getByText(/100% of 97 sampled non-empty values/)).toBeInTheDocument()

    expect(within(screen.getByTestId('row-transactions.rrn')).getByText('Transaction reference')).toBeInTheDocument()
    expect(within(screen.getByTestId('row-support_tickets.notes')).getByText('Review required')).toBeInTheDocument()
    expect(within(screen.getByTestId('row-customers.city')).getByText('Non-sensitive')).toBeInTheDocument()
    expect(screen.getByTestId('results-count')).toHaveTextContent('5 columns · page 1 of 1')

    const hist = screen.getByTestId('scan-history')
    expect(within(hist).getByText('Failed')).toBeInTheDocument()
    expect(within(hist).getByText('Scan failed: database error.')).toBeInTheDocument()
    expect(within(hist).getByRole('button', { name: 'Viewing' })).toBeDisabled()
  })

  it('starts a scan with the chosen sample size, shows progress, then the completed results', async () => {
    let polls = 0
    history()
    results()
    route('POST', /^\/api\/scans\/saffron_bank_sqlite$/, () =>
      json(202, scan({ status: 'running', completed_at: null, tables_scanned: 0, columns_scanned: 0, tables_total: null, sample_size: 50 })),
    )
    route('GET', new RegExp(`^/api/scans/${SCAN_ID}$`), () => {
      polls += 1
      return json(200, polls === 1
        ? scan({ status: 'running', completed_at: null, tables_scanned: 3, columns_scanned: 40, tables_total: 9, sample_size: 50 })
        : scan({ sample_size: 50 }))
    })
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    window.sessionStorage.setItem('maskx.access_token', 'tok.en.value')

    const size = screen.getByRole('textbox', { name: 'Rows sampled per table' })
    await userEvent.clear(size)
    await userEvent.type(size, '50')
    // the next history fetch (after completion) returns the new scan
    route('GET', /^\/api\/scans\?/, () => json(200, page([scan({ sample_size: 50 })])))
    await userEvent.click(screen.getByRole('button', { name: /start scan/i }))

    const post = calls.find((c) => c.method === 'POST')!
    expect(post.url).toBe('/api/scans/saffron_bank_sqlite')
    expect(JSON.parse(post.body ?? '{}')).toEqual({ sample_size: 50 })
    expect(post.headers.Authorization).toBe('Bearer tok.en.value')
    expect(post.headers['Content-Type']).toBe('application/json')

    const progress = await screen.findByTestId('scan-progress')
    expect(progress).toHaveTextContent('Scanning… 3 of 9 tables (40 columns)')
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).toHaveAttribute('aria-valuenow', '3')
    expect(screen.getByRole('button', { name: /scanning/i })).toBeDisabled()

    expect(await screen.findByText(/Scan completed: 120 columns in 9 tables, 48 flagged\./, {}, { timeout: 4000 })).toBeInTheDocument()
    expect(await screen.findByTestId('row-customers.emailid')).toBeInTheDocument()
    expect(screen.getByTestId('card-sensitive')).toHaveTextContent('48')
    expect(screen.getByRole('button', { name: /start scan/i })).toBeEnabled()
  })

  it('shows a failed scan with its sanitised summary and does not invent results', async () => {
    history()
    route('POST', /^\/api\/scans\/saffron_bank_sqlite$/, () => json(202, scan({ status: 'running', completed_at: null })))
    route('GET', new RegExp(`^/api/scans/${SCAN_ID}$`), () =>
      json(200, scan({ status: 'failed', error_summary: 'Scan failed: could not connect to or query the database (operational error).', tables_scanned: 0, columns_scanned: 0, sensitive_columns_found: 0 })),
    )
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    await userEvent.click(screen.getByRole('button', { name: /start scan/i }))
    expect(await screen.findByText('The scan failed')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('could not connect to or query the database')
    expect(screen.queryByTestId('results-table')).not.toBeInTheDocument()
    expect(screen.queryByTestId('scan-summary')).not.toBeInTheDocument()
  })

  it('shows the permission error when a non-admin starts a scan', async () => {
    history()
    route('POST', /^\/api\/scans\//, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    await userEvent.click(screen.getByRole('button', { name: /start scan/i }))
    expect(await screen.findByText('The scan could not be started')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('You do not have permission to perform this action.')
    expect(screen.getByRole('button', { name: /start scan/i })).toBeEnabled()
  })

  it('reports a conflict when a scan is already running', async () => {
    history()
    route('POST', /^\/api\/scans\//, () => apiError(409, 'scan_in_progress', 'A scan of this connection is already in progress.'))
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    await userEvent.click(screen.getByRole('button', { name: /start scan/i }))
    expect(await screen.findByText('A scan of this connection is already in progress.')).toBeInTheDocument()
  })

  it('asks for sign-in when starting a scan returns 401', async () => {
    history()
    route('POST', /^\/api\/scans\//, () => apiError(401, 'not_authenticated', 'Authentication required.'))
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    await userEvent.click(screen.getByRole('button', { name: /start scan/i }))
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
  })

  it('validates the sample size before anything is sent', async () => {
    history()
    render(<PiiScannerPage />)
    await screen.findByText('No scans yet')
    const size = screen.getByRole('textbox', { name: 'Rows sampled per table' })
    for (const bad of ['0', '501', 'abc', '-3', '1.5', '']) {
      await userEvent.clear(size)
      if (bad) await userEvent.type(size, bad)
      expect(screen.getByRole('button', { name: /start scan/i })).toBeDisabled()
    }
    expect(screen.getByRole('alert')).toHaveTextContent('between 1 and 500')
    await userEvent.clear(size)
    await userEvent.type(size, '500')
    expect(screen.getByRole('button', { name: /start scan/i })).toBeEnabled()
    expect(calls.some((c) => c.method === 'POST')).toBe(false)
  })

  it('sends the selected filters to the backend and shows the empty-filter state', async () => {
    history(scan())
    results()
    render(<PiiScannerPage />)
    await screen.findByTestId('row-customers.emailid')

    route('GET', /\/results\?.*classification=PII_HIGH/, () => json(200, { items: [RESULTS[0]], total: 1, page: 1, page_size: 25 }))
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Classification' }), 'PII_HIGH')
    await waitFor(() => expect(screen.queryByTestId('row-transactions.rrn')).not.toBeInTheDocument())
    expect(screen.getByTestId('row-customers.emailid')).toBeInTheDocument()
    expect(calls.at(-1)!.url).toContain('classification=PII_HIGH')

    route('GET', /\/results\?.*detected_type=PAN/, () => json(200, { items: [], total: 0, page: 1, page_size: 25 }))
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Detected type' }), 'PAN')
    expect(await screen.findByText('No columns match these filters')).toBeInTheDocument()
    expect(calls.at(-1)!.url).toMatch(/classification=PII_HIGH.*detected_type=PAN/)

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Confidence' }), 'HIGH')
    await userEvent.type(screen.getByRole('textbox', { name: 'Table' }), 'customers{Enter}')
    await waitFor(() => expect(calls.at(-1)!.url).toMatch(/confidence_level=HIGH.*table=customers/))

    route('GET', /\/results\?page=1&page_size=25$/, () => json(200, page(RESULTS)))
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(await screen.findByTestId('row-transactions.rrn')).toBeInTheDocument()
  })

  it('paginates results', async () => {
    history(scan())
    route('GET', /\/results\?.*page=2/, () => json(200, { items: [tag(30, 'accounts', 'ifsc', { detected_type: 'IFSC', classification: 'FINANCIAL_CONFIDENTIAL' })], total: 26, page: 2, page_size: 25 }))
    route('GET', /\/results\?(?!.*page=2)/, () => json(200, { items: RESULTS, total: 26, page: 1, page_size: 25 }))
    render(<PiiScannerPage />)
    await screen.findByTestId('row-customers.emailid')
    expect(screen.getByTestId('results-count')).toHaveTextContent('26 columns · page 1 of 2')
    expect(screen.getByRole('button', { name: /previous/i })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /next/i }))
    expect(await screen.findByTestId('row-accounts.ifsc')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /next/i })).toBeDisabled()
  })

  it('switches connection, loads that connection\'s history, and can view an older scan', async () => {
    const pgScan = scan({ scan_id: OLD_ID, connection_name: POSTGRES.name, database_type: 'postgresql', schema_name: 'public', columns_scanned: 120 })
    route('GET', /^\/api\/scans\?connection=saffron_bank_sqlite/, () => json(200, page([scan()])))
    route('GET', /^\/api\/scans\?connection=saffron_bank_postgresql/, () => json(200, page([pgScan, scan({ scan_id: '33333333-3333-4333-8333-333333333333', connection_name: POSTGRES.name, database_type: 'postgresql', schema_name: 'public' })])))
    results()
    render(<PiiScannerPage />)
    await screen.findByTestId('row-customers.emailid')

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), POSTGRES.name)
    await waitFor(() => expect(within(screen.getByTestId('scan-history')).getAllByRole('row')).toHaveLength(3))
    expect(calls.some((c) => c.url.startsWith('/api/scans?connection=saffron_bank_postgresql'))).toBe(true)
    expect(within(screen.getByTestId(`scan-${OLD_ID}`)).getByRole('button', { name: 'Viewing' })).toBeDisabled()

    const other = '33333333-3333-4333-8333-333333333333'
    await userEvent.click(within(screen.getByTestId(`scan-${other}`)).getByRole('button', { name: 'View results' }))
    await waitFor(() => expect(calls.some((c) => c.url.startsWith(`/api/scans/${other}/results`))).toBe(true))
  })

  it('shows an error for the history and results independently', async () => {
    route('GET', /^\/api\/scans\?/, () => apiError(500, 'internal_error', 'Internal server error.'))
    render(<PiiScannerPage />)
    expect(await screen.findByText('Could not load the scan history')).toBeInTheDocument()
    expect(screen.queryByTestId('results-table')).not.toBeInTheDocument()
  })

  it('renders only what the API returned: reasons are plain text and no value-like fields exist', async () => {
    history(scan())
    results([tag(1, 'customers', 'emailid', { detection_reasons: ['<img src=x onerror=alert(1)> is shown as text'] })])
    render(<PiiScannerPage />)
    const row = await screen.findByTestId('row-customers.emailid')
    expect(within(row).getByText('<img src=x onerror=alert(1)> is shown as text')).toBeInTheDocument()
    expect(row.querySelector('img')).toBeNull()
    expect(screen.getByTestId('page-pii-scanner').textContent).not.toMatch(/sample value|SELECT /i)
  })
})
