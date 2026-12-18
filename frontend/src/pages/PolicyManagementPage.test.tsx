import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import PolicyManagementPage from './PolicyManagementPage'
import { apiError, installFakeApi, json, policy, version, type FakeApi } from '../test/fakePolicyApi'

let api: FakeApi
afterEach(() => vi.unstubAllGlobals())

const renderPage = () =>
  render(
    <MemoryRouter>
      <PolicyManagementPage />
    </MemoryRouter>,
  )
const LIST = /^\/api\/policies\?/
const bodyOf = (call: { body?: string }) => JSON.parse(call.body as string) as Record<string, unknown>
const lastBody = (method: string, re: RegExp) => bodyOf(api.callsTo(method, re).at(-1) as { body?: string })
const field = (scope: HTMLElement, name: string) => within(scope).getByLabelText(new RegExp(`^${name}`))
const rows = () => within(screen.getByTestId('policy-table')).getAllByRole('row').slice(1)
const rowOf = (name: string) => within(screen.getByTestId('policy-table')).getByRole('rowheader', { name }).closest('tr') as HTMLElement
const card = (key: string) => within(screen.getByTestId(`card-${key}`)).getByText(/^\d+$/).textContent

function seed(): ReturnType<typeof policy>[] {
  return [
    policy(1, { name: 'Mask customer e-mail', priority: 300 }),
    policy(2, { name: 'Deny Aadhaar', decision: 'DENY', strategy: null, strategy_params: {}, detected_type: 'AADHAAR', is_active: true, version: 3, priority: 200 }),
    policy(3, { name: 'Analysts see raw PAN', decision: 'ALLOW', strategy: null, strategy_params: {}, detected_type: 'PAN', is_active: true, version: 2, justification: 'Fraud desk approved', priority: 150 }),
    policy(4, { name: 'Hash account numbers', strategy: 'HASH_MASK', strategy_params: { hex_length: 16, key_label: 'default' }, detected_type: 'ACCOUNT_NUMBER', role: '*', priority: 100 }),
  ]
}

describe('listing', () => {
  beforeEach(() => {
    api = installFakeApi(seed())
  })

  it('shows a loading state, then the policies returned by the API with all columns', async () => {
    renderPage()
    expect(screen.getByText('Loading policies…')).toBeInTheDocument()
    expect(await screen.findByTestId('policy-table')).toBeInTheDocument()
    const headers = within(screen.getByTestId('policy-table')).getAllByRole('columnheader').map((h) => h.textContent)
    expect(headers).toEqual(['Policy Name', 'Connection', 'Schema', 'Table', 'Column', 'Role', 'Detected Type', 'Decision', 'Strategy', 'Priority', 'Status', 'Version', 'Actions'])
    expect(rows()).toHaveLength(4)
    const row = rowOf('Deny Aadhaar')
    expect(within(row).getByText('DENY')).toBeInTheDocument()
    expect(within(row).getByText('ACTIVE')).toBeInTheDocument()
    expect(within(row).getByText('v3')).toBeInTheDocument()
    expect(within(row).getByText('200')).toBeInTheDocument()
    expect(api.callsTo('GET', LIST)[0].url).toContain('page=1&page_size=25')
  })

  it('computes the summary cards from API totals, not from the rows on screen', async () => {
    const many = Array.from({ length: 30 }, (_, i) => policy(100 + i, { name: `Bulk ${i}`, is_active: i < 12, decision: i < 5 ? 'DENY' : 'MASK', strategy: i < 5 ? null : 'FULL_MASK', strategy_params: {} }))
    api = installFakeApi(many)
    renderPage()
    await screen.findByTestId('policy-table')
    await waitFor(() => expect(card('total')).toBe('30'))
    expect(rows()).toHaveLength(25) // the page shows 25 rows, the cards show the real totals
    expect(card('active')).toBe('12')
    expect(card('inactive')).toBe('18')
    expect(card('deny')).toBe('5')
    expect(card('mask')).toBe('25')
    expect(card('allow')).toBe('0')
    const urls = api.callsTo('GET', LIST).map((c) => c.url)
    expect(urls.some((u) => u.includes('decision=DENY') && u.includes('page_size=1'))).toBe(true)
    expect(urls.some((u) => u.includes('is_active=true') && u.includes('page_size=1'))).toBe(true)
  })

  it('shows an empty state when there are no policies', async () => {
    api = installFakeApi([])
    renderPage()
    expect(await screen.findByText('No masking policies yet')).toBeInTheDocument()
    expect(screen.queryByTestId('policy-table')).not.toBeInTheDocument()
    await waitFor(() => expect(card('total')).toBe('0'))
  })

  it('shows an error and retries on request when the policy service is unavailable', async () => {
    api.route('GET', LIST, () => apiError(503, 'policy_store_unavailable', 'The policy store is temporarily unavailable.'))
    renderPage()
    const error = await screen.findByTestId('policy-error')
    expect(error).toHaveAttribute('data-kind', 'unavailable')
    expect(error).toHaveTextContent('The policy store is temporarily unavailable.')
    expect(screen.queryByTestId('policy-table')).not.toBeInTheDocument()
    api.route('GET', LIST, () => json(200, { items: [policy(9, { name: 'Recovered' })], total: 1, page: 1, page_size: 25 }))
    await userEvent.click(within(error.parentElement as HTMLElement).getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('Recovered')).toBeInTheDocument()
  })

  it('reports a network failure plainly', async () => {
    api.route('GET', LIST, () => Promise.reject(new TypeError('Failed to fetch')))
    renderPage()
    expect(await screen.findByText('The API could not be reached')).toBeInTheDocument()
  })

  it('sends combined filters to the API, resets to page 1 and supports reset', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    const filters = screen.getByTestId('policy-filters')
    await userEvent.selectOptions(within(filters).getByLabelText('Status'), 'true')
    await userEvent.selectOptions(within(filters).getByLabelText('Decision'), 'DENY')
    await userEvent.type(within(filters).getByLabelText('Connection'), 'saffron_bank_sqlite')
    await userEvent.selectOptions(within(filters).getByLabelText('Detected type'), 'AADHAAR')
    await userEvent.selectOptions(within(filters).getByLabelText('Role'), 'Analyst')
    await userEvent.selectOptions(within(filters).getByLabelText('Classification'), 'PII_HIGH')
    await userEvent.selectOptions(within(filters).getByLabelText('Strategy'), 'FULL_MASK')
    await userEvent.type(within(filters).getByLabelText('Schema'), 'main')
    await userEvent.type(within(filters).getByLabelText('Table'), 'customers')
    await userEvent.type(within(filters).getByLabelText('Column'), 'aadhaar')
    const before = api.callsTo('GET', LIST).length
    expect(before).toBeGreaterThan(0)
    await userEvent.click(within(filters).getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(screen.getByText('No policies match these filters')).toBeInTheDocument())
    const filtered = api.callsTo('GET', LIST).find((c) => c.url.includes('column_name=aadhaar') && c.url.includes('page_size=25'))
    expect(filtered).toBeDefined()
    const q = new URL(filtered!.url, 'http://x').searchParams
    expect(Object.fromEntries(q)).toEqual({
      is_active: 'true', decision: 'DENY', connection_name: 'saffron_bank_sqlite', detected_type: 'AADHAAR', role: 'Analyst',
      classification: 'PII_HIGH', strategy: 'FULL_MASK', schema_name: 'main', table_name: 'customers', column_name: 'aadhaar', page: '1', page_size: '25',
    })
    await userEvent.click(within(filters).getByRole('button', { name: 'Reset filters' }))
    expect(await screen.findByTestId('policy-table')).toBeInTheDocument()
    expect(rows()).toHaveLength(4)
    expect(within(filters).getByLabelText('Status')).toHaveValue('')
    expect(within(filters).getByLabelText('Column')).toHaveValue('')
    const last = api.callsTo('GET', LIST).filter((c) => c.url.includes('page_size=25')).at(-1)!
    expect(last.url).toBe('/api/policies?page=1&page_size=25')
  })

  it('filters really come from the API: a single filter narrows the rows via the response', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.selectOptions(screen.getByLabelText('Decision'), 'DENY')
    await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
    await waitFor(() => expect(rows()).toHaveLength(1))
    expect(screen.getByText('Deny Aadhaar')).toBeInTheDocument()
    expect(screen.getByTestId('policy-count')).toHaveTextContent('Showing 1–1 of 1 policy · page 1 of 1')
  })

  describe('pagination', () => {
    beforeEach(() => {
      api = installFakeApi(Array.from({ length: 60 }, (_, i) => policy(100 + i, { name: `Bulk ${String(i).padStart(2, '0')}` })))
    })

    it('uses the page, page size and total reported by the API with disabled boundaries', async () => {
      renderPage()
      await screen.findByTestId('policy-table')
      const count = () => screen.getByTestId('policy-count')
      expect(count()).toHaveTextContent('Showing 1–25 of 60 policies · page 1 of 3')
      const prev = () => screen.getByRole('button', { name: /Previous/ })
      const next = () => screen.getByRole('button', { name: /Next/ })
      expect(prev()).toBeDisabled()
      expect(next()).toBeEnabled()
      await userEvent.click(next())
      await waitFor(() => expect(count()).toHaveTextContent('Showing 26–50 of 60 policies · page 2 of 3'))
      expect(api.callsTo('GET', LIST).some((c) => c.url === '/api/policies?page=2&page_size=25')).toBe(true)
      await userEvent.click(next())
      await waitFor(() => expect(count()).toHaveTextContent('Showing 51–60 of 60 policies · page 3 of 3'))
      expect(next()).toBeDisabled()
      await userEvent.click(prev())
      await waitFor(() => expect(count()).toHaveTextContent('page 2 of 3'))
    })

    it('changing the page size returns to page 1', async () => {
      renderPage()
      await screen.findByTestId('policy-table')
      await userEvent.click(screen.getByRole('button', { name: /Next/ }))
      await waitFor(() => expect(screen.getByTestId('policy-count')).toHaveTextContent('page 2'))
      await userEvent.selectOptions(screen.getByLabelText('Rows per page'), '50')
      await waitFor(() => expect(screen.getByTestId('policy-count')).toHaveTextContent('Showing 1–50 of 60 policies · page 1 of 2'))
      expect(api.callsTo('GET', LIST).some((c) => c.url === '/api/policies?page=1&page_size=50')).toBe(true)
    })

    it('changing a filter returns to page 1', async () => {
      renderPage()
      await screen.findByTestId('policy-table')
      await userEvent.click(screen.getByRole('button', { name: /Next/ }))
      await waitFor(() => expect(screen.getByTestId('policy-count')).toHaveTextContent('page 2'))
      await userEvent.selectOptions(screen.getByLabelText('Status'), 'false')
      await userEvent.click(screen.getByRole('button', { name: 'Apply filters' }))
      await waitFor(() => expect(api.callsTo('GET', LIST).some((c) => c.url === '/api/policies?is_active=false&page=1&page_size=25')).toBe(true))
    })
  })

  it('shows only the actions that make sense for each policy', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    const inactive = rowOf('Mask customer e-mail')
    expect(within(inactive).getByRole('button', { name: 'Activate Mask customer e-mail' })).toBeInTheDocument()
    expect(within(inactive).queryByRole('button', { name: /^Deactivate/ })).not.toBeInTheDocument()
    const active = rowOf('Deny Aadhaar')
    expect(within(active).getByRole('button', { name: 'Deactivate Deny Aadhaar' })).toBeInTheDocument()
    expect(within(active).queryByRole('button', { name: /^Activate/ })).not.toBeInTheDocument()
    for (const label of ['View', 'Edit', 'Version history of']) {
      expect(within(active).getByRole('button', { name: `${label} Deny Aadhaar` })).toBeInTheDocument()
    }
    expect(within(rowOf('Analysts see raw PAN')).getByRole('button', { name: 'Edit Analysts see raw PAN' })).toBeDisabled()
  })
})

describe('detail view', () => {
  it('loads the latest policy and shows its configuration without internal ids or secrets', async () => {
    api = installFakeApi(seed())
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.click(screen.getByRole('button', { name: 'View Hash account numbers' }))
    const detail = await screen.findByTestId('policy-detail')
    expect(api.callsTo('GET', /^\/api\/policies\/4$/)).toHaveLength(1)
    for (const text of ['Hash account numbers', 'HASH_MASK', 'Any role (*)', 'v1', 'admin_anita']) {
      expect(detail).toHaveTextContent(text)
    }
    expect(detail).not.toHaveTextContent(/\bid\b/i)
    expect(detail).not.toHaveTextContent(/secret|password|token/i)
  })

  it('reports a policy that no longer exists (404)', async () => {
    api = installFakeApi(seed())
    renderPage()
    await screen.findByTestId('policy-table')
    api.policies = []
    await userEvent.click(screen.getByRole('button', { name: 'View Deny Aadhaar' }))
    expect(await screen.findByText('Policy not found')).toBeInTheDocument()
  })
})

describe('creating a policy', () => {
  beforeEach(() => {
    api = installFakeApi(seed())
  })

  const openCreate = async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.click(screen.getByRole('button', { name: 'Create Policy' }))
    return screen.findByTestId('create-dialog')
  }

  it('starts empty with nothing preselected, and no ALLOW option chosen', async () => {
    const dlg = await openCreate()
    expect(field(dlg, 'Decision')).toHaveValue('')
    expect(field(dlg, 'Role')).toHaveValue('')
    expect(within(dlg).queryByTestId('mask-config')).not.toBeInTheDocument()
    expect(within(dlg).queryByTestId('allow-warning')).not.toBeInTheDocument()
    expect(within(dlg).getByText(/created inactive/)).toBeInTheDocument()
    expect(within(dlg).queryByLabelText(/active/i)).not.toBeInTheDocument() // there is no is_active control
    expect(within(dlg).queryByLabelText(/^version/i)).not.toBeInTheDocument()
  })

  it('shows inline errors for the required fields and sends nothing', async () => {
    const dlg = await openCreate()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    const alerts = within(dlg).getAllByRole('alert').map((a) => a.textContent)
    expect(alerts.length).toBeGreaterThanOrEqual(3)
    expect(field(dlg, 'Policy name')).toBeInvalid()
    expect(field(dlg, 'Decision')).toBeInvalid()
    expect(field(dlg, 'Role')).toBeInvalid()
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(0)
  })

  it('validates ranges and the scope hierarchy', async () => {
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Range check')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '1001')
    await userEvent.type(field(dlg, 'Schema'), 'main')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Priority')).toBeInvalid()
    expect(field(dlg, 'Schema')).toBeInvalid()
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(0)
  })

  it('MASK: shows the strategy section only for MASK, with only the relevant parameters', async () => {
    const dlg = await openCreate()
    await userEvent.selectOptions(field(dlg, 'Decision'), 'MASK')
    const cfg = within(await within(dlg).findByTestId('mask-config'))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Strategy')).toBeInvalid() // MASK needs a strategy
    const options = within(field(dlg, 'Strategy')).getAllByRole('option').map((o) => o.textContent)
    expect(options).toEqual([
      'Select a strategy…', 'Full mask (FULL_MASK)', 'Partial mask (PARTIAL_MASK)', 'E-mail mask (EMAIL_MASK)', 'Hash mask (HASH_MASK)', 'Custom mask (CUSTOM_MASK) - unavailable',
    ])
    expect(within(field(dlg, 'Strategy')).getByRole('option', { name: /CUSTOM_MASK/ })).toBeDisabled() // empty allow-list: nothing to invent

    await userEvent.selectOptions(field(dlg, 'Strategy'), 'FULL_MASK')
    expect(cfg.getByLabelText(/^Mask character/)).toBeInTheDocument()
    expect(cfg.getByLabelText(/^Fixed length/)).toBeInTheDocument()
    expect(cfg.queryByLabelText(/^Characters kept/)).not.toBeInTheDocument()

    await userEvent.selectOptions(field(dlg, 'Strategy'), 'PARTIAL_MASK')
    expect(cfg.getByLabelText(/^Characters kept at the start/)).toBeInTheDocument()
    expect(cfg.getByLabelText(/^Characters kept at the end/)).toBeInTheDocument()
    expect(cfg.queryByLabelText(/^Fixed length/)).not.toBeInTheDocument()

    await userEvent.selectOptions(field(dlg, 'Strategy'), 'EMAIL_MASK')
    expect(cfg.getByLabelText(/^Characters kept in the local part/)).toBeInTheDocument()
    expect(cfg.getByLabelText('Also mask the domain')).toBeInTheDocument()

    await userEvent.selectOptions(field(dlg, 'Strategy'), 'HASH_MASK')
    expect(cfg.getByLabelText(/^Hex length/)).toBeInTheDocument()
    expect(cfg.queryByLabelText(/Mask character/)).not.toBeInTheDocument()
    expect(cfg.queryByLabelText(/key/i)).not.toBeInTheDocument()

    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    expect(within(dlg).queryByTestId('mask-config')).not.toBeInTheDocument()
  })

  it('MASK: validates strategy parameter ranges with inline errors', async () => {
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Hash it')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'MASK')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.selectOptions(field(dlg, 'Strategy'), 'HASH_MASK')
    await userEvent.type(field(dlg, 'Hex length'), '4')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Hex length')).toBeInvalid()
    expect(within(dlg).getByText(/between 8 and 64/i)).toBeInTheDocument()
    await userEvent.selectOptions(field(dlg, 'Strategy'), 'PARTIAL_MASK')
    await userEvent.type(field(dlg, 'Characters kept at the start'), '8')
    await userEvent.type(field(dlg, 'Characters kept at the end'), '8')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Characters kept at the end')).toBeInvalid()
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(0)
  })

  it('ALLOW: warns about risk floors, forbids the wildcard role, and requires a connection and a justification', async () => {
    const dlg = await openCreate()
    await userEvent.selectOptions(field(dlg, 'Decision'), 'ALLOW')
    const warning = await within(dlg).findByTestId('allow-warning')
    expect(warning).toHaveTextContent(/raw, unmasked/i)
    expect(warning).toHaveTextContent(/configured server risk floor/i)
    expect(warning).toHaveTextContent(/adaptive risk/i)
    expect(warning).toHaveTextContent(/MASK floor/i)
    expect(warning).toHaveTextContent(/MEDIUM/i)
    expect(within(dlg).getByTestId('allow-floor-note')).toHaveTextContent(/never bypasses/i)
    expect(within(field(dlg, 'Role')).getByRole('option', { name: 'Any role (*)' })).toBeDisabled()
    expect(within(dlg).queryByTestId('mask-config')).not.toBeInTheDocument()
    await userEvent.type(field(dlg, 'Policy name'), 'Raw PAN for fraud')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Connection')).toBeInvalid()
    expect(field(dlg, 'Justification')).toBeInvalid()
    await userEvent.selectOptions(field(dlg, 'Connection'), 'saffron_bank_sqlite')
    await userEvent.type(field(dlg, 'Justification'), 'short')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect(field(dlg, 'Justification')).toBeInvalid()
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(0)
  })

  it('submits exactly the API structure, never server-controlled fields, then refreshes the list', async () => {
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), '  Mask phone numbers  ')
    await userEvent.type(field(dlg, 'Description'), 'Phone numbers for analysts')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'MASK')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.selectOptions(field(dlg, 'Connection'), 'saffron_bank_sqlite')
    await userEvent.type(field(dlg, 'Schema'), 'main')
    await userEvent.type(field(dlg, 'Table'), 'customers')
    await userEvent.type(field(dlg, 'Column'), 'phone')
    await userEvent.selectOptions(field(dlg, 'Detected data type'), 'MOBILE_NUMBER')
    await userEvent.selectOptions(field(dlg, 'Classification'), 'FINANCIAL_CONFIDENTIAL')
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '450')
    await userEvent.selectOptions(field(dlg, 'Strategy'), 'PARTIAL_MASK')
    await userEvent.type(field(dlg, 'Characters kept at the start'), '2')
    await userEvent.type(field(dlg, 'Characters kept at the end'), '3')
    await userEvent.selectOptions(field(dlg, 'Mask character'), '#')
    await userEvent.type(field(dlg, 'Change reason'), 'Initial rollout')
    const listCalls = api.callsTo('GET', LIST).length
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))

    await waitFor(() => expect(screen.queryByTestId('create-dialog')).not.toBeInTheDocument())
    const post = api.callsTo('POST', /^\/api\/policies$/)
    expect(post).toHaveLength(1)
    expect(post[0].headers['Content-Type']).toBe('application/json')
    expect(bodyOf(post[0])).toEqual({
      name: 'Mask phone numbers', description: 'Phone numbers for analysts', connection_name: 'saffron_bank_sqlite', schema_name: 'main', table_name: 'customers',
      column_name: 'phone', detected_type: 'MOBILE_NUMBER', classification: 'FINANCIAL_CONFIDENTIAL', role: 'Analyst', decision: 'MASK', strategy: 'PARTIAL_MASK',
      strategy_params: { keep_first: 2, keep_last: 3, mask_char: '#' }, priority: 450, change_reason: 'Initial rollout',
    })
    for (const forbidden of ['id', 'is_active', 'version', 'expected_version', 'created_by', 'updated_by', 'actor', 'created_at']) {
      expect(bodyOf(post[0])).not.toHaveProperty(forbidden)
    }
    expect(await screen.findByText(/was created \(inactive, version 1\)/)).toBeInTheDocument()
    await waitFor(() => expect(api.callsTo('GET', LIST).length).toBeGreaterThan(listCalls)) // the list was refreshed from the API
    expect(await screen.findByText('Mask phone numbers')).toBeInTheDocument()
    expect(within(rowOf('Mask phone numbers')).getByText('INACTIVE')).toBeInTheDocument()
  })

  it('creates a DENY policy without a strategy', async () => {
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Deny PAN')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    await userEvent.selectOptions(field(dlg, 'Role'), '*')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    await waitFor(() => expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(1))
    expect(lastBody('POST', /^\/api\/policies$/)).toEqual({ name: 'Deny PAN', role: '*', decision: 'DENY', priority: 100 })
  })

  it('prevents duplicate submissions while a request is in flight', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => (release = resolve))
    api.route('POST', /^\/api\/policies$/, async () => {
      await gate
      return json(201, policy(500, { name: 'Once only', decision: 'DENY', strategy: null, strategy_params: {} }))
    })
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Once only')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    const submit = within(dlg).getByRole('button', { name: 'Create policy' })
    await userEvent.click(submit)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Saving…' }))
    await userEvent.type(field(dlg, 'Policy name'), 'x') // fieldset is disabled while saving
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(1)
    release()
    await waitFor(() => expect(screen.queryByTestId('create-dialog')).not.toBeInTheDocument())
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(1)
  })

  it('shows 422 field errors from the API inline and keeps the form open', async () => {
    api.route('POST', /^\/api\/policies$/, () =>
      apiError(422, 'validation_error', 'The request is invalid.', [{ loc: ['body', 'name'], msg: 'String should have at most 120 characters' }]),
    )
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Mask it')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    expect((await within(dlg).findAllByText('String should have at most 120 characters')).length).toBeGreaterThan(0)
    expect(field(dlg, 'Policy name')).toBeInvalid()
    expect(screen.getByTestId('create-dialog')).toBeInTheDocument()
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(1) // no automatic retry
  })

  it.each([
    [409, 'policy_name_exists', 'A masking policy with this name already exists.', 'The request conflicts with the current state'],
    [503, 'policy_store_unavailable', 'The policy store is temporarily unavailable.', 'The policy service is unavailable'],
    [403, 'forbidden', 'You do not have permission to perform this action.', 'Admin access required'],
    [401, 'not_authenticated', 'Invalid or expired credentials.', 'Sign-in required'],
  ])('shows the API error for a %i on create (%s) and does not retry', async (status, code, message, title) => {
    api.route('POST', /^\/api\/policies$/, () => apiError(status as number, code as string, message as string))
    const dlg = await openCreate()
    await userEvent.type(field(dlg, 'Policy name'), 'Anything')
    await userEvent.selectOptions(field(dlg, 'Decision'), 'DENY')
    await userEvent.selectOptions(field(dlg, 'Role'), 'Analyst')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Create policy' }))
    const notice = await within(dlg).findByTestId('policy-error')
    expect(notice).toHaveTextContent(title as string)
    expect(notice).toHaveTextContent(message as string)
    expect(api.callsTo('POST', /^\/api\/policies$/)).toHaveLength(1)
  })
})

describe('editing a policy', () => {
  beforeEach(() => {
    api = installFakeApi(seed())
  })

  const openEdit = async (name: string) => {
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.click(screen.getByRole('button', { name: `Edit ${name}` }))
    const dlg = await screen.findByTestId('edit-dialog')
    await within(dlg).findByTestId('policy-form')
    return dlg
  }

  it('loads the latest policy from the API and populates the form', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    expect(api.callsTo('GET', /^\/api\/policies\/1$/)).toHaveLength(1)
    expect(field(dlg, 'Policy name')).toHaveValue('Mask customer e-mail')
    expect(field(dlg, 'Decision')).toHaveValue('MASK')
    expect(field(dlg, 'Role')).toHaveValue('Analyst')
    expect(field(dlg, 'Priority')).toHaveValue('300')
    expect(field(dlg, 'Strategy')).toHaveValue('EMAIL_MASK')
    expect(field(dlg, 'Characters kept in the local part')).toHaveValue('1')
    expect(within(dlg).queryByLabelText(/active/i)).not.toBeInTheDocument() // is_active is not editable
    expect(within(dlg).queryByLabelText(/^version/i)).not.toBeInTheDocument() // nor is the version
  })

  it('requires a change reason and at least one change', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '310')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    expect(field(dlg, 'Change reason')).toBeInvalid()
    await userEvent.type(field(dlg, 'Change reason'), 'abc')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    expect(field(dlg, 'Change reason')).toBeInvalid() // shorter than 5 characters
    expect(api.callsTo('PATCH', /./)).toHaveLength(0)
  })

  it('does not send anything when nothing changed', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    await userEvent.type(field(dlg, 'Change reason'), 'No actual change')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    expect(await within(dlg).findByText('Nothing has changed yet.')).toBeInTheDocument()
    expect(api.callsTo('PATCH', /./)).toHaveLength(0)
  })

  it('PATCHes only the changed fields with expected_version and the reason, then refreshes the list', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '310')
    await userEvent.type(field(dlg, 'Change reason'), '  Tune priority  ')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(screen.queryByTestId('edit-dialog')).not.toBeInTheDocument())
    const patch = api.callsTo('PATCH', /^\/api\/policies\/1$/)
    expect(patch).toHaveLength(1)
    expect(bodyOf(patch[0])).toEqual({ priority: 310, expected_version: 1, change_reason: 'Tune priority' })
    for (const forbidden of ['is_active', 'version', 'id', 'created_by', 'updated_by', 'actor']) expect(bodyOf(patch[0])).not.toHaveProperty(forbidden)
    expect(await screen.findByText(/was updated to version 2/)).toBeInTheDocument()
    await waitFor(() => expect(within(rowOf('Mask customer e-mail')).getByText('v2')).toBeInTheDocument())
  })

  it('submits strategy changes with their parameters', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    await userEvent.click(within(dlg).getByLabelText('Also mask the domain'))
    await userEvent.type(field(dlg, 'Change reason'), 'Hide the domain too')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(api.callsTo('PATCH', /./)).toHaveLength(1))
    expect(lastBody('PATCH', /./)).toEqual({
      strategy_params: { keep_first: 1, mask_char: '*', mask_domain: true }, expected_version: 1, change_reason: 'Hide the domain too',
    })
  })

  it('cannot edit an active ALLOW policy (the button is disabled and the backend would refuse)', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    expect(screen.getByRole('button', { name: 'Edit Analysts see raw PAN' })).toBeDisabled()
  })

  it('on a stale version shows a conflict, never overwrites or retries, and Refresh reloads the latest policy', async () => {
    const dlg = await openEdit('Mask customer e-mail')
    // someone else edits the policy after it was loaded
    api.policies = api.policies.map((p) => (p.id === 1 ? { ...p, name: 'Renamed elsewhere', version: 2, priority: 777 } : p))
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '310')
    await userEvent.type(field(dlg, 'Change reason'), 'My edit')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))

    const conflict = await within(dlg).findByTestId('conflict-help')
    expect(within(dlg).getByTestId('policy-error')).toHaveAttribute('data-kind', 'version_conflict')
    expect(within(dlg).getByTestId('policy-error')).toHaveTextContent('This policy was changed by someone else')
    expect(conflict).toHaveTextContent(/changed after you loaded it/)
    expect(api.callsTo('PATCH', /./)).toHaveLength(1) // not retried
    expect(within(dlg).getByRole('button', { name: 'Save changes' })).toBeDisabled() // must refresh and review first
    expect(api.policies.find((p) => p.id === 1)?.priority).toBe(777) // nothing overwritten

    await userEvent.click(within(conflict).getByRole('button', { name: 'Refresh policy' }))
    await waitFor(() => expect(field(screen.getByTestId('edit-dialog'), 'Policy name')).toHaveValue('Renamed elsewhere'))
    expect(api.callsTo('GET', /^\/api\/policies\/1$/)).toHaveLength(2)
    expect(field(screen.getByTestId('edit-dialog'), 'Priority')).toHaveValue('777')
    expect(within(screen.getByTestId('edit-dialog')).queryByTestId('conflict-help')).not.toBeInTheDocument()
    expect(api.callsTo('PATCH', /./)).toHaveLength(1) // the admin must resubmit explicitly
  })

  it('shows 422 errors from the API inline', async () => {
    api.route('PATCH', /^\/api\/policies\/1$/, () =>
      apiError(422, 'invalid_policy', 'Invalid masking policy.', [{ loc: ['body'], msg: 'Only MASK policies may carry a strategy.' }]),
    )
    const dlg = await openEdit('Mask customer e-mail')
    await userEvent.clear(field(dlg, 'Priority'))
    await userEvent.type(field(dlg, 'Priority'), '311')
    await userEvent.type(field(dlg, 'Change reason'), 'Try it')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Save changes' }))
    expect(await within(dlg).findByTestId('policy-error')).toHaveTextContent('Only MASK policies may carry a strategy.')
    expect(api.callsTo('PATCH', /./)).toHaveLength(1)
  })

  it('reports a 404 when loading a policy that was removed', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    api.policies = api.policies.filter((p) => p.id !== 1)
    await userEvent.click(screen.getByRole('button', { name: 'Edit Mask customer e-mail' }))
    expect(await within(await screen.findByTestId('edit-dialog')).findByText('Policy not found')).toBeInTheDocument()
  })
})

describe('activation and deactivation', () => {
  beforeEach(() => {
    api = installFakeApi(seed())
  })

  const openState = async (action: 'Activate' | 'Deactivate', name: string) => {
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.click(screen.getByRole('button', { name: `${action} ${name}` }))
    const dlg = await screen.findByTestId('state-dialog')
    await within(dlg).findByTestId(`${action.toLowerCase()}-dialog`)
    return dlg
  }

  it('asks for confirmation with the policy summary and does nothing until confirmed', async () => {
    const dlg = await openState('Activate', 'Mask customer e-mail')
    const summary = within(within(dlg).getByTestId('policy-summary'))
    expect(summary.getByText('Mask customer e-mail')).toBeInTheDocument()
    expect(summary.getByText('MASK')).toBeInTheDocument()
    expect(summary.getByText('EMAIL_MASK')).toBeInTheDocument()
    expect(summary.getByText('v1')).toBeInTheDocument()
    expect(summary.getByText('INACTIVE')).toBeInTheDocument()
    expect(within(dlg).getByRole('button', { name: 'Confirm activation' })).toBeInTheDocument()
    expect(api.callsTo('POST', /activate/)).toHaveLength(0)
    await userEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByTestId('state-dialog')).not.toBeInTheDocument()
    expect(api.callsTo('POST', /activate/)).toHaveLength(0)
  })

  it('requires a change reason', async () => {
    const dlg = await openState('Activate', 'Mask customer e-mail')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm activation' }))
    expect(within(dlg).getByText(/Enter a change reason of 5 to 300 characters/)).toBeInTheDocument()
    expect(api.callsTo('POST', /activate/)).toHaveLength(0)
  })

  it('activates with the LATEST expected_version, and the list only changes after the API confirms', async () => {
    let release: () => void = () => undefined
    const gate = new Promise<void>((resolve) => (release = resolve))
    // the policy was edited elsewhere (now version 2) after the list loaded it as version 1
    renderPage()
    await screen.findByTestId('policy-table')
    api.policies = api.policies.map((p) => (p.id === 1 ? { ...p, version: 2 } : p))
    const activate = api.routes.find(([m, re]) => m === 'POST' && re.source.includes('activate$') && !re.source.includes('deactivate'))![2]
    api.route('POST', /^\/api\/policies\/\d+\/activate$/, async (u, i) => {
      await gate
      return activate(u, i)
    })
    await userEvent.click(screen.getByRole('button', { name: 'Activate Mask customer e-mail' }))
    const dlg = await screen.findByTestId('state-dialog')
    await within(dlg).findByTestId('activate-dialog')
    expect(within(dlg).getByText('v2')).toBeInTheDocument()
    await userEvent.type(within(dlg).getByLabelText(/^Change reason/), 'Go live for analysts')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm activation' }))
    await waitFor(() => expect(api.callsTo('POST', /activate/)).toHaveLength(1))
    expect(within(rowOf('Mask customer e-mail')).getByText('INACTIVE')).toBeInTheDocument() // no optimistic update
    expect(card('active')).toBe('2')
    release()
    await waitFor(() => expect(screen.queryByTestId('state-dialog')).not.toBeInTheDocument())
    expect(bodyOf(api.callsTo('POST', /activate/)[0])).toEqual({ expected_version: 2, change_reason: 'Go live for analysts' })
    await waitFor(() => expect(within(rowOf('Mask customer e-mail')).getByText('ACTIVE')).toBeInTheDocument())
    expect(await screen.findByText(/was activated \(now version 3\)/)).toBeInTheDocument()
    await waitFor(() => expect(card('active')).toBe('3'))
  })

  it('deactivates through the same confirmation flow', async () => {
    const dlg = await openState('Deactivate', 'Deny Aadhaar')
    expect(within(dlg).getByText('v3')).toBeInTheDocument()
    await userEvent.type(within(dlg).getByLabelText(/^Change reason/), 'Retire this rule')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm deactivation' }))
    await waitFor(() => expect(screen.queryByTestId('state-dialog')).not.toBeInTheDocument())
    const post = api.callsTo('POST', /\/deactivate$/)
    expect(post).toHaveLength(1)
    expect(post[0].url).toBe('/api/policies/2/deactivate')
    expect(bodyOf(post[0])).toEqual({ expected_version: 3, change_reason: 'Retire this rule' })
    await waitFor(() => expect(within(rowOf('Deny Aadhaar')).getByText('INACTIVE')).toBeInTheDocument())
  })

  it('warns clearly before activating an ALLOW policy, including risk-floor limits', async () => {
    api = installFakeApi([policy(8, { name: 'Raw PAN pending', decision: 'ALLOW', strategy: null, strategy_params: {}, justification: 'Approved by the DPO' })])
    const dlg = await openState('Activate', 'Raw PAN pending')
    const warning = within(dlg).getByTestId('allow-activation-warning')
    expect(warning).toHaveTextContent(/unmasked/i)
    expect(warning).toHaveTextContent(/configured and adaptive risk floors/i)
    expect(warning).toHaveTextContent(/MASK floor or MEDIUM risk/i)
    expect(within(dlg).getByTestId('allow-activation-floor-note')).toHaveTextContent(/still fully mask/i)
  })

  it('on a stale version shows a conflict, offers Refresh and does not retry', async () => {
    const dlg = await openState('Activate', 'Mask customer e-mail')
    api.policies = api.policies.map((p) => (p.id === 1 ? { ...p, version: 4 } : p)) // changed after the dialog loaded it
    await userEvent.type(within(dlg).getByLabelText(/^Change reason/), 'Go live')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm activation' }))
    const help = await within(dlg).findByTestId('conflict-help')
    expect(within(dlg).getByTestId('policy-error')).toHaveAttribute('data-kind', 'version_conflict')
    expect(api.callsTo('POST', /activate/)).toHaveLength(1)
    expect(within(dlg).getByRole('button', { name: 'Confirm activation' })).toBeDisabled()
    expect(within(rowOf('Mask customer e-mail')).getByText('INACTIVE')).toBeInTheDocument()
    await userEvent.click(within(help).getByRole('button', { name: 'Refresh policy' }))
    await waitFor(() => expect(within(screen.getByTestId('state-dialog')).getByText('v4')).toBeInTheDocument())
    expect(api.callsTo('POST', /activate/)).toHaveLength(1) // nothing re-sent without the admin confirming again
    expect(within(screen.getByTestId('state-dialog')).queryByTestId('conflict-help')).not.toBeInTheDocument()
  })

  it('shows the hash-secret problem for HASH_MASK exactly as the API reports it (503)', async () => {
    api.route('POST', /\/activate$/, () => apiError(503, 'hmac_not_configured', 'HASH_MASK policies cannot be used until HMAC_SECRET is configured.'))
    const dlg = await openState('Activate', 'Hash account numbers')
    expect(within(dlg).getByRole('note')).toHaveTextContent(/HMAC secret/)
    await userEvent.type(within(dlg).getByLabelText(/^Change reason/), 'Enable hashing')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm activation' }))
    const err = await within(dlg).findByTestId('policy-error')
    expect(err).toHaveTextContent('HASH_MASK is not available yet')
    expect(err).toHaveTextContent('HMAC_SECRET')
    expect(within(rowOf('Hash account numbers')).getByText('INACTIVE')).toBeInTheDocument()
    expect(api.callsTo('POST', /activate/)).toHaveLength(1)
  })

  it('a policy already in the requested state (changed elsewhere) needs no confirmation', async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    api.policies = api.policies.map((p) => (p.id === 1 ? { ...p, is_active: true, version: 2 } : p))
    await userEvent.click(screen.getByRole('button', { name: 'Activate Mask customer e-mail' }))
    expect(await screen.findByTestId('state-already-applied')).toHaveTextContent(/already active/)
    expect(api.callsTo('POST', /activate/)).toHaveLength(0)
  })

  it.each([
    [404, 'policy_not_found', 'Masking policy not found.', 'Policy not found'],
    [409, 'policy_state_unchanged', 'The policy is already in that state.', 'The request conflicts with the current state'],
    [403, 'forbidden', 'You do not have permission to perform this action.', 'Admin access required'],
  ])('shows the API error for a %i on activation (%s)', async (status, code, message, title) => {
    api.route('POST', /\/activate$/, () => apiError(status as number, code as string, message as string))
    const dlg = await openState('Activate', 'Mask customer e-mail')
    await userEvent.type(within(dlg).getByLabelText(/^Change reason/), 'Go live')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Confirm activation' }))
    const err = await within(dlg).findByTestId('policy-error')
    expect(err).toHaveTextContent(title as string)
    expect(err).toHaveTextContent(message as string)
    expect(api.callsTo('POST', /activate/)).toHaveLength(1)
  })
})

describe('version history', () => {
  beforeEach(() => {
    api = installFakeApi(seed())
    api.history[1] = [
      version(1, 1, 'create'),
      version(1, 2, 'update', { priority: 300 }),
      version(1, 3, 'activate', { priority: 300, is_active: true }),
      ...Array.from({ length: 9 }, (_, i) => version(1, 4 + i, 'update', { priority: 300 + i })),
    ]
  })

  const openHistory = async () => {
    renderPage()
    await screen.findByTestId('policy-table')
    await userEvent.click(screen.getByRole('button', { name: 'Version history of Mask customer e-mail' }))
    return screen.findByTestId('history-drawer')
  }
  const versionsShown = () => within(screen.getByTestId('versions-table')).getAllByRole('row').slice(1).map((r) => r.getAttribute('data-testid'))

  it('lists the newest version first by default with every history column', async () => {
    const drawer = await openHistory()
    await within(drawer).findByTestId('versions-table')
    expect(api.callsTo('GET', /versions\?/)[0].url).toBe('/api/policies/1/versions?newest_first=true&page=1&page_size=10')
    expect(versionsShown()).toEqual(['version-row-12', 'version-row-11', 'version-row-10', 'version-row-9', 'version-row-8', 'version-row-7', 'version-row-6', 'version-row-5', 'version-row-4', 'version-row-3'])
    const headers = within(screen.getByTestId('versions-table')).getAllByRole('columnheader').map((h) => h.textContent)
    expect(headers.slice(0, 9)).toEqual(['Version', 'Change', 'Reason', 'Changed by', 'Changed at', 'Decision', 'Strategy', 'Scope', 'Status'])
    const row = within(screen.getByTestId('version-row-3'))
    expect(row.getByText('Activated')).toBeInTheDocument()
    expect(row.getByText('Reason for v3')).toBeInTheDocument()
    expect(row.getByText('admin_anita')).toBeInTheDocument()
    expect(row.getByText('ACTIVE')).toBeInTheDocument()
    expect(within(drawer).getByTestId('versions-count')).toHaveTextContent('12 versions')
  })

  it('switches to oldest first and paginates', async () => {
    const drawer = await openHistory()
    await within(drawer).findByTestId('versions-table')
    await userEvent.selectOptions(within(drawer).getByLabelText('Order'), 'oldest')
    await waitFor(() => expect(versionsShown()[0]).toBe('version-row-1'))
    expect(api.callsTo('GET', /versions\?/).some((c) => c.url === '/api/policies/1/versions?newest_first=false&page=1&page_size=10')).toBe(true)
    expect(within(drawer).getByTestId('versions-page')).toHaveTextContent('Page 1 of 2')
    expect(within(drawer).getByRole('button', { name: /Previous/ })).toBeDisabled()
    await userEvent.click(within(drawer).getByRole('button', { name: /Next/ }))
    await waitFor(() => expect(versionsShown()).toEqual(['version-row-11', 'version-row-12']))
    expect(within(drawer).getByTestId('versions-page')).toHaveTextContent('Page 2 of 2')
    expect(within(drawer).getByRole('button', { name: /Next/ })).toBeDisabled()
    expect(api.callsTo('GET', /versions\?/).some((c) => c.url === '/api/policies/1/versions?newest_first=false&page=2&page_size=10')).toBe(true)
  })

  it('shows a read-only version snapshot fetched from the version endpoint', async () => {
    const drawer = await openHistory()
    await within(drawer).findByTestId('versions-table')
    await userEvent.click(within(drawer).getByRole('button', { name: 'View version 5' }))
    const detail = await within(drawer).findByTestId('version-detail')
    expect(api.callsTo('GET', /^\/api\/policies\/1\/versions\/5$/)).toHaveLength(1)
    expect(detail).toHaveTextContent('Read-only snapshot of version 5')
    expect(detail).toHaveTextContent('Reason for v5')
    expect(detail).toHaveTextContent('EMAIL_MASK')
    expect(within(detail).queryByRole('button', { name: /edit|delete|restore|rollback|save/i })).not.toBeInTheDocument()
    await userEvent.click(within(detail).getByRole('button', { name: /Back to history/ }))
    expect(await within(drawer).findByTestId('versions-table')).toBeInTheDocument()
  })

  it('the history has no edit, restore or delete actions at all', async () => {
    const drawer = await openHistory()
    await within(drawer).findByTestId('versions-table')
    const labels = within(drawer).getAllByRole('button').map((b) => b.textContent?.trim().toLowerCase() ?? '')
    expect(labels.filter((l) => /edit|delete|restore|rollback|remove|save/.test(l))).toEqual([])
    expect(api.calls.filter((c) => c.method !== 'GET' && /versions/.test(c.url))).toHaveLength(0)
  })

  it('shows API errors for the history (404 and 503)', async () => {
    api.route('GET', /versions\?/, () => apiError(404, 'policy_not_found', 'Masking policy not found.'))
    const drawer = await openHistory()
    expect(await within(drawer).findByText('Policy not found')).toBeInTheDocument()
  })

  it('shows 503 for the history as service unavailable with a retry', async () => {
    api.route('GET', /versions\?/, () => apiError(503, 'policy_store_unavailable', 'The policy store is temporarily unavailable.'))
    const drawer = await openHistory()
    expect(await within(drawer).findByText('The policy service is unavailable')).toBeInTheDocument()
    expect(within(drawer).getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('authentication and authorisation failures', () => {
  it.each([
    [401, 'not_authenticated', 'Invalid or expired credentials.', 'Sign-in required', 'unauthenticated'],
    [403, 'forbidden', 'You do not have permission to perform this action.', 'Admin access required', 'forbidden'],
  ])('shows %i from the list and never renders policies', async (status, code, message, title, kind) => {
    api = installFakeApi(seed())
    api.route('GET', LIST, () => apiError(status as number, code as string, message as string))
    renderPage()
    const err = await screen.findByTestId('policy-error')
    expect(err).toHaveAttribute('data-kind', kind)
    expect(err).toHaveTextContent(title as string)
    expect(screen.queryByTestId('policy-table')).not.toBeInTheDocument()
  })

  it('uses the existing Bearer token mechanism and never puts a token in a URL', async () => {
    const { setAccessToken } = await import('../lib/auth')
    setAccessToken('tok-123')
    api = installFakeApi(seed())
    renderPage()
    await screen.findByTestId('policy-table')
    expect(api.calls.length).toBeGreaterThan(0)
    for (const c of api.calls) {
      expect(c.headers.Authorization).toBe('Bearer tok-123')
      expect(c.url).not.toContain('tok-123')
    }
  })
})
