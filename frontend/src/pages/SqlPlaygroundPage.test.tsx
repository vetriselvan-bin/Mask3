import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import SqlPlaygroundPage from './SqlPlaygroundPage'
import type { ConnectionSummary } from '../lib/connections'
import type { QueryResult } from '../lib/query'
import { setAccessToken } from '../lib/auth'

const SQLITE: ConnectionSummary = {
  name: 'saffron_bank_sqlite', display_name: 'Saffron Bank (SQLite)', database_type: 'sqlite',
  host: null, port: null, database_name: 'saffron_bank', is_active: true,
  status: { ok: true, tested_at: '2026-12-14T10:00:00', response_time_ms: 3, error_category: null },
}
const POSTGRES: ConnectionSummary = {
  name: 'saffron_bank_postgresql', display_name: 'Saffron Bank (PostgreSQL)', database_type: 'postgresql',
  host: '127.0.0.1', port: 55432, database_name: 'saffron_bank', is_active: true, status: null,
}

const EXEC_ID = '0123456789abcdef'
const result = (over: Partial<QueryResult> = {}): QueryResult => ({
  status: 'success', execution_id: EXEC_ID, connection_name: SQLITE.name,
  columns: [
    { position: 0, name: 'customer_id', masked: false },
    { position: 1, name: 'email', masked: true },
  ],
  rows: [[1, 'p***@example.test'], [2, null]],
  row_count: 2, column_count: 2, execution_time_ms: 7, masked_column_count: 1, masked_column_positions: [1],
  risk_floor: 'MASK', risk_reason_code: 'SERVER_FLOOR', ...over,
})

type Handler = (url: string, init: RequestInit | undefined) => Response | Promise<Response>
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const apiError = (status: number, code: string, message: string, details?: unknown) =>
  json(status, { error: { code, message, request_id: 'req00000000000a1', ...(details ? { details } : {}) } })

let routes: [string, RegExp, Handler][]
let calls: { method: string; url: string; headers: Record<string, string>; body: string | undefined; signal?: AbortSignal | null }[]
const route = (method: string, pattern: RegExp, handler: Handler) => routes.unshift([method, pattern, handler])
const executes = () => calls.filter((c) => c.url === '/api/query/execute')

beforeEach(() => {
  routes = []
  calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string>, body: init?.body as string | undefined, signal: init?.signal })
      const hit = routes.find(([m, re]) => m === method && re.test(url))
      return hit ? hit[2](url, init) : apiError(404, 'not_found', 'No handler')
    }),
  )
  route('GET', /^\/api\/connections$/, () => json(200, { items: [SQLITE, POSTGRES], total: 2 }))
})
afterEach(() => vi.unstubAllGlobals())

const ok = (r: QueryResult = result()) => route('POST', /^\/api\/query\/execute$/, () => json(200, r))
const failWith = (status: number, code: string, message: string, details?: unknown) =>
  route('POST', /^\/api\/query\/execute$/, () => apiError(status, code, message, details))

async function ready() {
  render(<SqlPlaygroundPage />)
  await screen.findByRole('combobox', { name: 'Connection' })
}
async function fill(sql = 'SELECT customer_id, email FROM customers', connection: string | null = SQLITE.name) {
  if (connection) await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), connection)
  const editor = screen.getByRole('textbox', { name: 'SQL editor' })
  await userEvent.clear(editor)
  await userEvent.click(editor)
  await userEvent.paste(sql)
}
const execute = () => userEvent.click(screen.getByRole('button', { name: /execute/i }))

describe('SqlPlaygroundPage', () => {
  it('renders the header, the safety information and the empty state before any execution', async () => {
    await ready()
    expect(screen.getByRole('heading', { name: 'SQL Playground' })).toBeInTheDocument()
    expect(screen.getByText('Execute SQL securely with policy-based dynamic masking.')).toBeInTheDocument()
    const safety = screen.getByTestId('safety-info')
    expect(safety).toHaveTextContent(/single read-only SELECT/i)
    expect(safety).toHaveTextContent(/masked automatically/i)
    expect(safety).toHaveTextContent(/active masking policies and the risk floor/i)
    expect(safety).toHaveTextContent(/ALLOW policies never bypass a MASK floor/i)
    expect(safety).toHaveTextContent(/rejected rather than guessed/i)
    expect(screen.getByText('No results yet')).toBeInTheDocument()
    expect(screen.queryByTestId('results-table')).not.toBeInTheDocument() // nothing is fabricated
    expect(screen.getByRole('button', { name: 'Clear' })).toBeInTheDocument()
    expect(executes()).toHaveLength(0)
  })

  it('loads the safe connection list and shows no credentials or URLs', async () => {
    await ready()
    expect(screen.getByRole('option', { name: 'Saffron Bank (SQLite)' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Saffron Bank (PostgreSQL)' })).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/127\.0\.0\.1|55432|password|sqlite:\/\//i)
    expect(screen.getByTestId('connection-status')).toHaveTextContent('No connection selected')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), SQLITE.name)
    expect(screen.getByTestId('connection-status')).toHaveTextContent('connected')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), POSTGRES.name)
    expect(screen.getByTestId('connection-status')).toHaveTextContent('Not tested yet')
  })

  it('does not execute without a connection or with empty SQL, and says why', async () => {
    await ready()
    await fill('SELECT 1', null)
    await execute()
    expect(screen.getByTestId('input-error')).toHaveTextContent('Select a connection first.')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), SQLITE.name)
    await userEvent.clear(screen.getByRole('textbox', { name: 'SQL editor' }))
    await execute()
    expect(screen.getByTestId('input-error')).toHaveTextContent('Enter a SELECT statement');
    expect(executes()).toHaveLength(0)
  })

  it('accepts editor input, counts characters and can insert the example and clear', async () => {
    await ready()
    await fill('SELECT 1')
    expect(screen.getByTestId('sql-length')).toHaveTextContent('8 / 10000')
    await userEvent.click(screen.getByRole('button', { name: /insert example/i }))
    expect(screen.getByRole('textbox', { name: 'SQL editor' })).toHaveValue('SELECT customer_id, city\nFROM customers\nLIMIT 10')
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByRole('textbox', { name: 'SQL editor' })).toHaveValue('')
  })

  it('executes and shows the masked result, the counts and masked indicators exactly as returned', async () => {
    ok()
    await ready()
    await fill()
    await execute()

    const panel = await screen.findByTestId('results-panel')
    expect(within(panel).getByTestId('result-row-count')).toHaveTextContent('2 rows')
    expect(within(panel).getByTestId('result-duration')).toHaveTextContent('7 ms')
    expect(within(panel).getByTestId('result-masked-count')).toHaveTextContent('1 masked column')
    expect(within(panel).getByText(EXEC_ID)).toBeInTheDocument()
    expect(within(panel).getByRole('columnheader', { name: /customer_id/ })).toBeInTheDocument()
    expect(within(panel).queryByTestId('masked-indicator-0')).not.toBeInTheDocument()
    expect(within(panel).getByTestId('masked-indicator-1')).toHaveTextContent(/MASK/)
    expect(within(panel).getByText('p***@example.test')).toBeInTheDocument()
    expect(within(panel).getByText('NULL')).toBeInTheDocument()
    expect(screen.queryByText('No results yet')).not.toBeInTheDocument()

    // the request carries exactly the three client-decided properties, as JSON, with the Bearer-less default here
    const [call] = executes()
    expect(Object.keys(JSON.parse(call.body ?? '{}')).sort()).toEqual(['connection_name', 'sql'])
    expect(JSON.parse(call.body ?? '{}')).toEqual({ connection_name: SQLITE.name, sql: 'SELECT customer_id, email FROM customers' })
  })

  it('surfaces SERVER_FLOOR risk metadata and that the floor can tighten ALLOW', async () => {
    ok()
    await ready()
    await fill()
    await execute()
    const panel = await screen.findByTestId('results-panel')
    expect(within(panel).getByTestId('results-enforcement')).toBeInTheDocument()
    expect(within(panel).getByTestId('result-risk-floor')).toHaveTextContent('MASK')
    expect(within(panel).getByTestId('result-risk-reason')).toHaveTextContent('SERVER_FLOOR')
    expect(within(panel).getByTestId('result-risk-reason')).toHaveTextContent('Configured server risk floor')
    expect(within(panel).getByTestId('result-tightened')).toHaveTextContent(/tighten ALLOW/i)
    expect(within(panel).getByTestId('results-masking-note')).toHaveTextContent(/final decision/)
    expect(within(panel).getByTestId('masked-indicator-1')).toHaveTextContent('SERVER_FLOOR')
  })

  it('surfaces adaptive MEDIUM risk reason codes on masked results', async () => {
    ok(result({ risk_floor: 'MASK', risk_reason_code: 'RISK_MEDIUM_S40' }))
    await ready()
    await fill()
    await execute()
    const panel = await screen.findByTestId('results-panel')
    expect(within(panel).getByTestId('result-risk-reason')).toHaveTextContent('RISK_MEDIUM_S40')
    expect(within(panel).getByTestId('result-risk-reason')).toHaveTextContent('Adaptive risk floor (MEDIUM)')
    expect(within(panel).getByTestId('masked-indicator-1')).toHaveTextContent('RISK_MEDIUM_S40')
  })

  it('does not invent risk metadata when the API omits floor fields', async () => {
    ok(result({ risk_floor: null, risk_reason_code: null }))
    await ready()
    await fill()
    await execute()
    const panel = await screen.findByTestId('results-panel')
    expect(within(panel).queryByTestId('results-enforcement')).not.toBeInTheDocument()
  })

  it('sends the bearer token only as a header, never in the URL, and never stores SQL or rows', async () => {
    setAccessToken('TOKEN-SENTINEL-123')
    ok()
    await ready()
    await fill('SELECT customer_id FROM customers')
    await execute()
    await screen.findByTestId('results-panel')
    const [call] = executes()
    expect(call.headers.Authorization).toBe('Bearer TOKEN-SENTINEL-123')
    expect(call.url).not.toContain('TOKEN-SENTINEL')
    const stored = JSON.stringify([...Object.entries(window.sessionStorage), ...Object.entries(window.localStorage)])
    expect(stored).not.toMatch(/SELECT|customers|p\*\*\*|example\.test/)
    expect(document.body.textContent).not.toContain('TOKEN-SENTINEL')
  })

  it('shows an empty result without fabricating rows', async () => {
    ok(result({ rows: [], row_count: 0, masked_column_count: 0, masked_column_positions: [] }))
    await ready()
    await fill()
    await execute()
    expect(await screen.findByTestId('results-empty')).toHaveTextContent('returned no rows')
    expect(screen.queryByTestId('result-row-0')).not.toBeInTheDocument()
    expect(screen.getByTestId('result-row-count')).toHaveTextContent('0 rows')
  })

  it('shows a loading state, disables the controls and prevents duplicate submissions', async () => {
    let release: (r: Response) => void = () => {}
    route('POST', /^\/api\/query\/execute$/, () => new Promise<Response>((resolve) => (release = resolve)))
    await ready()
    await fill()
    const button = screen.getByRole('button', { name: /execute/i })
    await userEvent.click(button)
    expect(await screen.findByText('Running the query…')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /executing/i })).toBeDisabled()
    expect(screen.getByRole('textbox', { name: 'SQL editor' })).toBeDisabled()
    expect(screen.getByRole('combobox', { name: 'Connection' })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /executing/i })) // a click on a disabled button does nothing
    await userEvent.type(screen.getByRole('textbox', { name: 'SQL editor' }), '{Control>}{Enter}{/Control}')
    expect(executes()).toHaveLength(1)
    release(json(200, result()))
    expect(await screen.findByTestId('results-panel')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Execute' })).toBeEnabled()
    expect(executes()).toHaveLength(1)
  })

  it('clears the previous result when a new execution starts and when it fails', async () => {
    ok()
    await ready()
    await fill()
    await execute()
    await screen.findByTestId('results-panel')

    failWith(403, 'sql_policy_denied', 'The query is not permitted by the masking policies.', { execution_id: EXEC_ID })
    await execute()
    expect(await screen.findByTestId('query-error')).toBeInTheDocument()
    expect(screen.queryByTestId('results-panel')).not.toBeInTheDocument()
    expect(screen.queryByText('p***@example.test')).not.toBeInTheDocument()

    let release: (r: Response) => void = () => {}
    route('POST', /^\/api\/query\/execute$/, () => new Promise<Response>((resolve) => (release = resolve)))
    await execute()
    expect(screen.queryByTestId('query-error')).not.toBeInTheDocument() // cleared while the new one is in flight
    release(json(200, result({ rows: [[9, 'x***']] })))
    expect(await screen.findByText('x***')).toBeInTheDocument()
  })

  it('clears the result when the connection changes', async () => {
    ok()
    await ready()
    await fill()
    await execute()
    await screen.findByTestId('results-panel')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Connection' }), POSTGRES.name)
    expect(screen.queryByTestId('results-panel')).not.toBeInTheDocument()
    expect(screen.getByText('No results yet')).toBeInTheDocument()
  })

  it.each([
    [400, 'sql_statement_not_allowed', 'Only a single read-only SELECT statement is allowed.', 'invalid_sql', 'The query cannot be run'],
    [403, 'sql_policy_denied', 'The query is not permitted by the masking policies.', 'forbidden', 'Not permitted'],
    [404, 'connection_not_found', 'The connection was not found.', 'not_found', 'Connection not found'],
    [408, 'query_timeout', 'The query exceeded the time limit.', 'timeout', 'The query timed out'],
    [504, 'query_timeout', 'The query exceeded the time limit.', 'timeout', 'The query timed out'],
    [413, 'query_result_limit_exceeded', 'The query result exceeds the allowed size.', 'too_large', 'Too large'],
    [429, 'query_busy', 'Too many queries are running. Please try again shortly.', 'busy', 'Too many running queries'],
    [500, 'query_execution_failed', 'The query could not be executed.', 'server', 'The query could not be completed'],
    [503, 'query_connection_unavailable', 'The database connection is not available.', 'unavailable', 'Temporarily unavailable'],
  ])('shows a sanitised message for %i (%s)', async (status, code, message, kind, title) => {
    failWith(status as number, code as string, message as string, { execution_id: EXEC_ID })
    await ready()
    await fill()
    await execute()
    const notice = await screen.findByTestId('query-error')
    expect(notice).toHaveAttribute('data-kind', kind)
    expect(notice).toHaveTextContent(title as string)
    expect(notice).toHaveTextContent(message as string)
    expect(notice).toHaveTextContent(EXEC_ID)
    expect(notice).toHaveTextContent('req00000000000a1')
    expect(notice.textContent).not.toMatch(/Traceback|at \w+\.|sqlalchemy|psycopg/i)
    expect(screen.queryByTestId('results-panel')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Execute' })).toBeEnabled() // can be retried
  })

  it('shows field-level problems of a 422 without any submitted value', async () => {
    failWith(422, 'validation_error', 'Invalid request.', [{ loc: ['body', 'sql'], msg: 'String should have at most 10000 characters' }])
    await ready()
    await fill()
    await execute()
    expect(await screen.findByTestId('query-error')).toHaveTextContent('sql: String should have at most 10000 characters')
  })

  it('asks for a sign-in on 401 and recovers after the user signs in', async () => {
    route('POST', /^\/api\/auth\/login$/, () => json(200, { access_token: 'NEW-TOKEN', token_type: 'bearer', expires_in: 3600 }))
    failWith(401, 'not_authenticated', 'Invalid or expired credentials.')
    await ready()
    await fill()
    await execute()
    const panel = await screen.findByTestId('access-token-panel')
    expect(panel).toHaveTextContent(/missing or has expired/i)
    expect(screen.queryByTestId('results-panel')).not.toBeInTheDocument()
    ok()
    await userEvent.type(within(panel).getByLabelText('Username'), 'analyst_kavya')
    await userEvent.type(within(panel).getByLabelText('Password'), 'correct-horse-battery')
    await userEvent.click(within(panel).getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(screen.queryByTestId('access-token-panel')).not.toBeInTheDocument())
    await ready_after_reload()
    await execute()
    expect(await screen.findByTestId('results-panel')).toBeInTheDocument()
    expect(executes().at(-1)?.headers.Authorization).toBe('Bearer NEW-TOKEN')
  })

  it('reports a network failure without technical detail', async () => {
    route('POST', /^\/api\/query\/execute$/, () => {
      throw new TypeError('Failed to fetch https://internal.example/secret')
    })
    await ready()
    await fill()
    await execute()
    const notice = await screen.findByTestId('query-error')
    expect(notice).toHaveAttribute('data-kind', 'network')
    expect(notice.textContent).not.toMatch(/internal\.example|secret|Failed to fetch/)
  })

  it('shows a sanitised error and a retry when the connections cannot be loaded', async () => {
    routes = []
    route('GET', /^\/api\/connections$/, () => apiError(503, 'auth_unavailable', 'The metadata database is not initialised.'))
    render(<SqlPlaygroundPage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('The metadata database is not initialised.')
    route('GET', /^\/api\/connections$/, () => json(200, { items: [SQLITE], total: 1 }))
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('combobox', { name: 'Connection' })).toBeInTheDocument()
  })

  it('cancels an in-flight request when the page is left', async () => {
    route('POST', /^\/api\/query\/execute$/, () => new Promise<Response>(() => {}))
    const view = render(<SqlPlaygroundPage />)
    await screen.findByRole('combobox', { name: 'Connection' })
    await fill()
    await execute()
    await screen.findByText('Running the query…')
    const signal = executes()[0].signal
    expect(signal?.aborted).toBe(false)
    view.unmount()
    expect(signal?.aborted).toBe(true)
  })

  it('sends parameters as a separate property: named, positional and typed', async () => {
    ok()
    await ready()
    await fill('SELECT customer_id FROM customers WHERE branch_code = :b AND age > :a AND active = :f AND x IS :n')
    await userEvent.click(screen.getByRole('radio', { name: /named/i }))
    for (let i = 0; i < 4; i++) await userEvent.click(screen.getByRole('button', { name: /add parameter/i }))
    const names = ['b', 'a', 'f', 'n']
    for (const [i, n] of names.entries()) await userEvent.type(screen.getByRole('textbox', { name: `Parameter ${i + 1} name` }), n)
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 1 value' }), "B01'; DROP TABLE x; --")
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Parameter 2 type' }), 'number')
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 2 value' }), '42')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Parameter 3 type' }), 'boolean')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Parameter 3 value' }), 'true')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Parameter 4 type' }), 'null')
    await execute()
    await screen.findByTestId('results-panel')
    const body = JSON.parse(executes()[0].body ?? '{}')
    expect(body.sql).toBe('SELECT customer_id FROM customers WHERE branch_code = :b AND age > :a AND active = :f AND x IS :n')
    expect(body.sql).not.toContain('DROP TABLE') // values are never spliced into the SQL text
    expect(body.parameters).toEqual({ b: "B01'; DROP TABLE x; --", a: 42, f: true, n: null })
    expect(Object.keys(body).sort()).toEqual(['connection_name', 'parameters', 'sql'])
  })

  it('sends positional parameters in order and refuses invalid ones before any request', async () => {
    ok()
    await ready()
    await fill('SELECT customer_id FROM customers WHERE branch_code = ? AND age > ?')
    await userEvent.click(screen.getByRole('radio', { name: /positional/i }))
    await userEvent.click(screen.getByRole('button', { name: /add parameter/i }))
    await userEvent.click(screen.getByRole('button', { name: /add parameter/i }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 1 value' }), 'B01')
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Parameter 2 type' }), 'number')
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 2 value' }), 'abc')
    await execute()
    expect(screen.getByTestId('input-error')).toHaveTextContent('Parameter 2: enter a number.')
    expect(executes()).toHaveLength(0)
    await userEvent.clear(screen.getByRole('textbox', { name: 'Parameter 2 value' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 2 value' }), '1.5')
    await execute()
    await screen.findByTestId('results-panel')
    expect(JSON.parse(executes()[0].body ?? '{}').parameters).toEqual(['B01', 1.5])
  })

  it('renders a horizontally scrollable table and never invents masked flags', async () => {
    ok(result({
      columns: Array.from({ length: 30 }, (_, i) => ({ position: i, name: `column_number_${i}`, masked: i === 3 })),
      rows: [Array.from({ length: 30 }, (_, i) => i)],
      row_count: 1, column_count: 30, masked_column_count: 1, masked_column_positions: [3],
    }))
    await ready()
    await fill()
    await execute()
    const scroll = await screen.findByTestId('results-scroll')
    expect(scroll.className).toMatch(/overflow-x-auto/)
    expect(screen.getAllByRole('columnheader')).toHaveLength(30)
    expect(screen.getByTestId('masked-indicator-3')).toHaveTextContent(/MASK/)
    expect(screen.queryByTestId('masked-indicator-0')).not.toBeInTheDocument()
  })

  it('does not log request parameters or rows to the console', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}))
    ok()
    await ready()
    await fill('SELECT customer_id FROM customers WHERE branch_code = :b')
    await userEvent.click(screen.getByRole('radio', { name: /named/i }))
    await userEvent.click(screen.getByRole('button', { name: /add parameter/i }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 1 name' }), 'b')
    await userEvent.type(screen.getByRole('textbox', { name: 'Parameter 1 value' }), 'PARAM-SENTINEL')
    await execute()
    await screen.findByTestId('results-panel')
    for (const spy of spies) expect(JSON.stringify(spy.mock.calls)).not.toMatch(/PARAM-SENTINEL|SELECT|example\.test/)
    spies.forEach((s) => s.mockRestore())
  })
})

// After a token is saved the connections reload; wait for the form to be back and re-select the connection.
async function ready_after_reload() {
  const select = await screen.findByRole('combobox', { name: 'Connection' })
  await userEvent.selectOptions(select, SQLITE.name)
}
