import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import DatabaseConnectionsPage from './DatabaseConnectionsPage'
import type { ConnectionSchema, ConnectionSummary } from '../lib/connections'

// ---- test data: shaped like the backend responses (structure only; there is no row data in these APIs) ----
const SQLITE: ConnectionSummary = {
  name: 'saffron_bank_sqlite',
  display_name: 'Saffron Bank (SQLite)',
  database_type: 'sqlite',
  host: null,
  port: null,
  database_name: 'saffron_bank',
  is_active: true,
  status: null,
}
const POSTGRES: ConnectionSummary = {
  name: 'saffron_bank_postgresql',
  display_name: 'Saffron Bank (PostgreSQL)',
  database_type: 'postgresql',
  host: '127.0.0.1',
  port: 55432,
  database_name: 'saffron_bank',
  is_active: true,
  status: null,
}

const SCHEMA: ConnectionSchema = {
  connection: SQLITE.name,
  database_name: 'saffron_bank',
  database_type: 'sqlite',
  schema_name: 'main',
  available_schemas: ['main'],
  table_count: 2,
  truncated: false,
  tables: [
    {
      database_name: 'saffron_bank',
      database_type: 'sqlite',
      schema_name: 'main',
      table_name: 'accounts',
      primary_keys: ['account_no'],
      foreign_keys: [
        { name: null, constrained_columns: ['customer_id'], referred_schema: null, referred_table: 'customers', referred_columns: ['customer_id'] },
      ],
      indexes: [{ name: 'ix_accounts_customer', columns: ['customer_id'], unique: false, includes_expression: false, source: 'index' }],
      columns: [
        { name: 'account_no', original_type: 'VARCHAR(16)', normalized_type: 'TEXT', nullable: false, primary_key: true, primary_key_position: 1, default: null, length: 16, precision: null, scale: null, foreign_keys: [], indexes: [] },
        {
          name: 'customer_id', original_type: 'VARCHAR(16)', normalized_type: 'TEXT', nullable: false, primary_key: false, primary_key_position: null, default: null, length: 16, precision: null, scale: null,
          foreign_keys: [{ name: null, constrained_columns: ['customer_id'], referred_schema: null, referred_table: 'customers', referred_columns: ['customer_id'] }],
          indexes: ['ix_accounts_customer'],
        },
        { name: 'curr_bal', original_type: 'DECIMAL(15,2)', normalized_type: 'DECIMAL', nullable: true, primary_key: false, primary_key_position: null, default: null, length: null, precision: 15, scale: 2, foreign_keys: [], indexes: [] },
      ],
    },
    {
      database_name: 'saffron_bank',
      database_type: 'sqlite',
      schema_name: 'main',
      table_name: 'cards',
      primary_keys: ['CARD_REF'],
      foreign_keys: [],
      indexes: [],
      columns: [
        { name: 'CARD_REF', original_type: 'VARCHAR(16)', normalized_type: 'TEXT', nullable: false, primary_key: true, primary_key_position: 1, default: null, length: 16, precision: null, scale: null, foreign_keys: [], indexes: [] },
      ],
    },
  ],
}

// ---- fetch mock ----
type Handler = (init: RequestInit | undefined) => Response | Promise<Response>
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const apiError = (status: number, code: string, message: string) => json(status, { error: { code, message, request_id: 'r1' } })

let handlers: Record<string, Handler>
let calls: { method: string; url: string; headers: Record<string, string> }[]

beforeEach(() => {
  handlers = {}
  calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url, headers: (init?.headers ?? {}) as Record<string, string> })
      const h = handlers[`${method} ${url}`]
      if (!h) return apiError(404, 'not_found', 'No handler')
      return h(init)
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

const listOk = (items: ConnectionSummary[] = [SQLITE, POSTGRES]) => {
  handlers['GET /api/connections'] = () => json(200, { items, total: items.length })
}

describe('DatabaseConnectionsPage', () => {
  it('shows a loading state, then SQLite and PostgreSQL connections', async () => {
    let release!: () => void
    handlers['GET /api/connections'] = () =>
      new Promise((resolve) => {
        release = () => resolve(json(200, { items: [SQLITE, POSTGRES], total: 2 }))
      })
    render(<DatabaseConnectionsPage />)
    expect(screen.getByText('Loading connections…')).toBeInTheDocument()
    release()

    const sqlite = await screen.findByTestId('connection-saffron_bank_sqlite')
    expect(within(sqlite).getByText('Saffron Bank (SQLite)')).toBeInTheDocument()
    expect(within(sqlite).getByText('SQLite (read-only file)')).toBeInTheDocument()
    expect(within(sqlite).getByText('saffron_bank')).toBeInTheDocument()
    expect(within(sqlite).getByTestId('status-badge')).toHaveTextContent('Not tested')

    const pg = screen.getByTestId('connection-saffron_bank_postgresql')
    expect(within(pg).getByText('PostgreSQL')).toBeInTheDocument()
    expect(within(pg).getByText('127.0.0.1:55432')).toBeInTheDocument()
    expect(screen.queryByText('Loading connections…')).not.toBeInTheDocument()
  })

  it('shows an empty state when nothing is registered', async () => {
    listOk([])
    render(<DatabaseConnectionsPage />)
    expect(await screen.findByText('No connections registered')).toBeInTheDocument()
  })

  it('shows a sanitised error and can retry', async () => {
    handlers['GET /api/connections'] = () => apiError(503, 'auth_unavailable', 'The metadata database is not initialised.')
    render(<DatabaseConnectionsPage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('The metadata database is not initialised.')

    listOk()
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByTestId('connection-saffron_bank_sqlite')).toBeInTheDocument()
  })

  it('asks for sign-in on 401, signs in with username and password, stores the token for this tab only and retries with it', async () => {
    handlers['POST /api/auth/login'] = () => json(200, { access_token: 'abc.def.ghi', token_type: 'bearer', expires_in: 3600 })
    handlers['GET /api/connections'] = (init) => {
      const headers = (init?.headers ?? {}) as Record<string, string>
      return headers.Authorization === 'Bearer abc.def.ghi' ? json(200, { items: [SQLITE], total: 1 }) : apiError(401, 'not_authenticated', 'Authentication required.')
    }
    render(<DatabaseConnectionsPage />)
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
    expect(calls[0].headers.Authorization).toBeUndefined()

    await userEvent.type(screen.getByLabelText('Username'), 'analyst_kavya')
    await userEvent.type(screen.getByLabelText('Password'), 'correct-horse-battery')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByTestId('connection-saffron_bank_sqlite')).toBeInTheDocument()
    expect(window.sessionStorage.getItem('maskx.access_token')).toBe('abc.def.ghi')
    expect(window.localStorage.getItem('maskx.access_token')).toBeNull()
    expect(screen.queryByTestId('access-token-panel')).not.toBeInTheDocument()
  })

  describe('test connection', () => {
    it('shows loading, then sanitised success feedback and a Connected badge', async () => {
      listOk()
      let release!: () => void
      handlers['POST /api/connections/saffron_bank_sqlite/test'] = () =>
        new Promise((resolve) => {
          release = () =>
            resolve(json(200, {
              name: SQLITE.name, ok: true, database_type: 'sqlite', database_name: 'saffron_bank', server_version: '3.50.4',
              read_only: true, error_category: null, message: 'Connection successful (read-only verified).',
              response_time_ms: 4.2, tested_at: '2026-12-13T10:00:00Z',
            }))
        })
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_sqlite')
      await userEvent.click(within(card).getByRole('button', { name: 'Test connection' }))

      expect(within(card).getByRole('button', { name: 'Testing…' })).toBeDisabled()
      release()
      expect(await within(card).findByText('Connection successful (read-only verified).')).toBeInTheDocument()
      expect(within(card).getByText(/SQLite 3\.50\.4 · read-only · 4 ms/)).toBeInTheDocument()
      expect(within(card).getByTestId('status-badge')).toHaveTextContent('Connected')
      expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/saffron_bank_sqlite/test'))).toBe(true)
    })

    it('shows a failed test result with its category', async () => {
      listOk()
      handlers['POST /api/connections/saffron_bank_postgresql/test'] = () =>
        json(200, {
          name: POSTGRES.name, ok: false, database_type: 'postgresql', database_name: 'saffron_bank', server_version: null,
          read_only: null, error_category: 'connection_failed',
          message: 'could not connect to or query the database (operational error)', response_time_ms: 5003.4,
          tested_at: '2026-12-13T10:00:00Z',
        })
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_postgresql')
      await userEvent.click(within(card).getByRole('button', { name: 'Test connection' }))
      expect(await within(card).findByText('Connection test failed')).toBeInTheDocument()
      expect(within(card).getByText(/operational error/)).toBeInTheDocument()
      expect(within(card).getByText(/connection failed · 5003 ms/)).toBeInTheDocument()
      expect(within(card).getByTestId('status-badge')).toHaveTextContent('Failed')
    })

    it('shows the backend message when the request is refused (403)', async () => {
      listOk()
      handlers['POST /api/connections/saffron_bank_sqlite/test'] = () =>
        apiError(403, 'forbidden', 'You do not have permission to perform this action.')
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_sqlite')
      await userEvent.click(within(card).getByRole('button', { name: 'Test connection' }))
      expect(await within(card).findByText('You do not have permission to perform this action.')).toBeInTheDocument()
      expect(within(card).getByRole('button', { name: 'Test connection' })).toBeEnabled()
    })

    it('asks for sign-in when the test is rejected with 401', async () => {
      listOk()
      handlers['POST /api/connections/saffron_bank_sqlite/test'] = () => apiError(401, 'not_authenticated', 'Invalid or expired credentials.')
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_sqlite')
      await userEvent.click(within(card).getByRole('button', { name: 'Test connection' }))
      expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
    })
  })

  describe('schema explorer', () => {
    beforeEach(() => {
      listOk()
      handlers['GET /api/connections/saffron_bank_sqlite/schema'] = () => json(200, SCHEMA)
    })

    it('lists tables, then shows column metadata for the selected table', async () => {
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_sqlite')
      expect(screen.queryByTestId('schema-explorer')).not.toBeInTheDocument()
      await userEvent.click(within(card).getByRole('button', { name: 'Explore schema' }))

      const explorer = await screen.findByTestId('schema-explorer')
      expect(await within(explorer).findByRole('button', { name: /accounts/ })).toBeInTheDocument()
      expect(within(explorer).getByRole('button', { name: /cards/ })).toBeInTheDocument()
      expect(within(explorer).getByText('Select a table')).toBeInTheDocument()

      await userEvent.click(within(explorer).getByRole('button', { name: /accounts/ }))
      const detail = within(explorer).getByTestId('table-detail')
      expect(within(detail).getByText('main.accounts')).toBeInTheDocument()

      const pk = within(detail).getByTestId('column-account_no')
      expect(within(pk).getByText('VARCHAR(16)')).toBeInTheDocument()
      expect(within(pk).getByText('TEXT')).toBeInTheDocument()
      expect(within(pk).getByText('No')).toBeInTheDocument() // nullable
      expect(within(pk).getByText('PK')).toBeInTheDocument()

      const fk = within(detail).getByTestId('column-customer_id')
      expect(within(fk).getByText('FK → customers(customer_id)')).toBeInTheDocument()

      const bal = within(detail).getByTestId('column-curr_bal')
      expect(within(bal).getByText('DECIMAL(15,2)')).toBeInTheDocument()
      expect(within(bal).getByText('DECIMAL')).toBeInTheDocument()
      expect(within(bal).getByText('Yes')).toBeInTheDocument()

      expect(within(detail).getByText(/ix_accounts_customer/)).toBeInTheDocument()
      expect(within(detail).getByText(/customer_id → customers\(customer_id\)/)).toBeInTheDocument()

      await userEvent.click(within(explorer).getByRole('button', { name: /cards/ }))
      expect(within(explorer).getByTestId('column-CARD_REF')).toBeInTheDocument() // uppercase names preserved
    })

    it('filters tables', async () => {
      render(<DatabaseConnectionsPage />)
      await userEvent.click(within(await screen.findByTestId('connection-saffron_bank_sqlite')).getByRole('button', { name: 'Explore schema' }))
      const explorer = await screen.findByTestId('schema-explorer')
      await within(explorer).findByRole('button', { name: /accounts/ })
      await userEvent.type(within(explorer).getByPlaceholderText('Filter tables'), 'zzz')
      expect(within(explorer).getByText('No matching tables.')).toBeInTheDocument()
    })

    it('shows a loading state and an error state with retry', async () => {
      let attempt = 0
      handlers['GET /api/connections/saffron_bank_sqlite/schema'] = () =>
        ++attempt === 1 ? apiError(503, 'database_unavailable', 'Database unavailable: could not connect or query.') : json(200, SCHEMA)
      render(<DatabaseConnectionsPage />)
      await userEvent.click(within(await screen.findByTestId('connection-saffron_bank_sqlite')).getByRole('button', { name: 'Explore schema' }))
      const explorer = await screen.findByTestId('schema-explorer')
      expect(await within(explorer).findByRole('alert')).toHaveTextContent('Database unavailable')
      await userEvent.click(within(explorer).getByRole('button', { name: 'Try again' }))
      expect(await within(explorer).findByRole('button', { name: /accounts/ })).toBeInTheDocument()
    })

    it('shows an empty state for a schema without tables', async () => {
      handlers['GET /api/connections/saffron_bank_sqlite/schema'] = () => json(200, { ...SCHEMA, table_count: 0, tables: [] })
      render(<DatabaseConnectionsPage />)
      await userEvent.click(within(await screen.findByTestId('connection-saffron_bank_sqlite')).getByRole('button', { name: 'Explore schema' }))
      expect(await screen.findByText('No tables found')).toBeInTheDocument()
    })

    it('offers a schema selector when several schemas exist and requests the chosen one', async () => {
      handlers['GET /api/connections/saffron_bank_postgresql/schema'] = () => json(200, { ...SCHEMA, available_schemas: ['audit', 'public'], schema_name: 'public' })
      handlers['GET /api/connections/saffron_bank_postgresql/schema?schema=audit'] = () =>
        json(200, { ...SCHEMA, available_schemas: ['audit', 'public'], schema_name: 'audit', table_count: 0, tables: [] })
      render(<DatabaseConnectionsPage />)
      await userEvent.click(within(await screen.findByTestId('connection-saffron_bank_postgresql')).getByRole('button', { name: 'Explore schema' }))
      const select = await screen.findByLabelText('Schema')
      await userEvent.selectOptions(select, 'audit')
      await waitFor(() => expect(calls.some((c) => c.url.endsWith('schema?schema=audit'))).toBe(true))
      expect(await screen.findByText('No tables found')).toBeInTheDocument()
    })

    it('only ever calls the three metadata endpoints (no sample, query or SQL URLs)', async () => {
      handlers['POST /api/connections/saffron_bank_sqlite/test'] = () => json(200, { name: SQLITE.name, ok: true, database_type: 'sqlite', database_name: 'x', server_version: '3', read_only: true, error_category: null, message: 'ok', response_time_ms: 1, tested_at: '2026-12-13T10:00:00Z' })
      render(<DatabaseConnectionsPage />)
      const card = await screen.findByTestId('connection-saffron_bank_sqlite')
      await userEvent.click(within(card).getByRole('button', { name: 'Test connection' }))
      await userEvent.click(within(card).getByRole('button', { name: 'Explore schema' }))
      await screen.findByRole('button', { name: /accounts/ })
      for (const c of calls) {
        expect(c.url).toMatch(/^\/api\/connections(\/[A-Za-z0-9_.-]+\/(test|schema)(\?schema=[^&]+)?)?$/)
      }
      expect(document.body.textContent).not.toMatch(/sample|SELECT \* FROM/i)
    })
  })

  it('uses a responsive layout', async () => {
    listOk()
    handlers['GET /api/connections/saffron_bank_sqlite/schema'] = () => json(200, SCHEMA)
    render(<DatabaseConnectionsPage />)
    const list = await screen.findByTestId('connection-list')
    expect(list.className).toContain('md:grid-cols-2')
    expect(list.className).toContain('grid-cols') // single column on small screens by default
    await userEvent.click(within(await screen.findByTestId('connection-saffron_bank_sqlite')).getByRole('button', { name: 'Explore schema' }))
    const explorer = await screen.findByTestId('schema-explorer')
    await userEvent.click(await within(explorer).findByRole('button', { name: /accounts/ }))
    expect(explorer.querySelector('.lg\\:grid-cols-\\[16rem_1fr\\]')).not.toBeNull()
    expect(explorer.querySelector('.overflow-x-auto table')).not.toBeNull() // wide column tables scroll, not overflow
  })
})
