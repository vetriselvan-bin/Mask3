import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AdminOnly from '../components/policies/AdminOnly'
import { AdminAccessContext, type AdminAccessState } from '../hooks/adminAccess'
import RiskPolicyManagerPage from './RiskPolicyManagerPage'
import { apiError } from '../test/fakePolicyApi'
import { installRiskApi, riskPolicy, historyItem, thresholds, SIGNALS, WEIGHTS, type FakeRiskApi } from '../test/fakeRiskPolicyApi'

let api: FakeRiskApi
afterEach(() => vi.unstubAllGlobals())

const renderPage = (state: AdminAccessState = 'admin') =>
  render(
    <AdminAccessContext.Provider value={{ state, recheck: () => undefined }}>
      <MemoryRouter>
        <AdminOnly feature="Risk Policy Manager">
          <RiskPolicyManagerPage />
        </AdminOnly>
      </MemoryRouter>
    </AdminAccessContext.Provider>,
  )

const seed = () => [
  riskPolicy(1, { status: 'ARCHIVED', archived_at: '2026-12-14T09:45:00.000000Z', activated_by: 'system', activated_at: '2026-12-13T09:00:00.000000Z' }),
  riskPolicy(2, { status: 'ACTIVE', policy_name: 'Tuned policy', activated_by: 'admin_anita', activated_at: '2026-12-14T09:45:00.000000Z', revision: 2 }),
  riskPolicy(3, { status: 'DRAFT', policy_name: 'Next draft', weights: { ...WEIGHTS, BULK_DATA_REQUEST: 33 } }),
]
const bodyOf = (call: { body?: string }) => JSON.parse(call.body as string) as Record<string, unknown>
const row = (version: string) => within(screen.getByTestId('risk-policy-table')).getByText(version).closest('tr') as HTMLElement
const loaded = async () => {
  renderPage()
  await screen.findByTestId('risk-policy-table')
}

describe('risk policy manager', () => {
  it('shows the active policy, its weights and thresholds from the real API', async () => {
    api = installRiskApi(seed())
    await loaded()
    expect(api.callsTo('GET', /\/api\/risk\/policies\/active$/)).toHaveLength(1)
    const overview = screen.getByTestId('active-overview')
    expect(await within(overview).findByTestId('active-version')).toHaveTextContent('risk-policy-v2')
    expect(within(screen.getByTestId('active-weights')).getByText('BULK_DATA_REQUEST').parentElement).toHaveTextContent('41')
    expect(within(overview).getByTestId('range-text-LOW')).toHaveTextContent('0–24')
    expect(within(overview).getByTestId('range-text-MEDIUM')).toHaveTextContent('25–54')
    expect(within(overview).getByTestId('range-text-HIGH')).toHaveTextContent('55–100')
    expect(api.calls.every((c) => c.url.startsWith('/api/risk/policies'))).toBe(true)
  })

  it('creates a draft prefilled from the active policy and sends the form to the backend', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(screen.getByRole('button', { name: /new draft/i }))
    const dialog = await screen.findByTestId('risk-create-dialog')
    expect(within(dialog).getByLabelText('BULK_DATA_REQUEST')).toHaveValue('41') // the ACTIVE policy's value, from the API
    await user.clear(within(dialog).getByLabelText('BULK_DATA_REQUEST'))
    await user.type(within(dialog).getByLabelText('BULK_DATA_REQUEST'), '28')
    await user.clear(within(dialog).getByLabelText('Policy name'))
    await user.type(within(dialog).getByLabelText('Policy name'), 'Stricter bulk')
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Tighten bulk requests')
    await user.click(within(dialog).getByRole('radio', { name: /^One \(from API\)/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    await waitFor(() => expect(api.callsTo('POST', /\/api\/risk\/policies$/)).toHaveLength(1))
    expect(bodyOf(api.callsTo('POST', /\/api\/risk\/policies$/)[0])).toEqual({
      policy_name: 'Stricter bulk',
      description: null,
      weights: { ...WEIGHTS, BULK_DATA_REQUEST: 28 },
      thresholds: { low_max: 24, medium_min: 25, medium_max: 54, high_min: 55 },
      scoring_semantics: 1,
      reason: 'Tighten bulk requests',
    })
    expect(await screen.findByText(/was created\. It has no effect until it is activated/)).toBeInTheDocument()
    expect(screen.queryByTestId('risk-create-dialog')).not.toBeInTheDocument()
  })

  it('edits a draft with the revision that was loaded (optimistic lock)', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Edit risk-policy-v3' }))
    const dialog = await screen.findByTestId('risk-edit-dialog')
    expect(await within(dialog).findByLabelText('BULK_DATA_REQUEST')).toHaveValue('33')
    await user.clear(within(dialog).getByLabelText('SENSITIVE_DATA_ACCESS'))
    await user.type(within(dialog).getByLabelText('SENSITIVE_DATA_ACCESS'), '20')
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Lower sensitive weight')
    await user.click(within(dialog).getByRole('button', { name: 'Save draft' }))
    await waitFor(() => expect(api.callsTo('PUT', /\/api\/risk\/policies\/3$/)).toHaveLength(1))
    const sent = bodyOf(api.callsTo('PUT', /\/api\/risk\/policies\/3$/)[0])
    expect(sent.expected_revision).toBe(1)
    expect((sent.weights as Record<string, number>).SENSITIVE_DATA_ACCESS).toBe(20)
    expect(await screen.findByText(/was updated/)).toBeInTheDocument()
  })

  it('refuses invalid input in the form without calling the API, and shows the backend problems it reports', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(screen.getByRole('button', { name: /new draft/i }))
    const dialog = await screen.findByTestId('risk-create-dialog')
    await user.clear(within(dialog).getByLabelText('BULK_DATA_REQUEST'))
    await user.type(within(dialog).getByLabelText('BULK_DATA_REQUEST'), '-3')
    await user.clear(within(dialog).getByLabelText('Highest LOW score'))
    await user.type(within(dialog).getByLabelText('Highest LOW score'), '70')
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    expect(await within(dialog).findAllByText('Enter a whole number, zero or more.')).not.toHaveLength(0)
    expect(within(dialog).getByText(/must be below the highest MEDIUM score/)).toBeInTheDocument()
    expect(within(dialog).getByText(/reason of at least 5 characters/)).toBeInTheDocument()
    expect(api.callsTo('POST', /\/api\/risk\/policies$/)).toHaveLength(0)

    // Valid in shape, refused by the backend: its fixed messages are shown.
    await user.clear(within(dialog).getByLabelText('BULK_DATA_REQUEST'))
    await user.type(within(dialog).getByLabelText('BULK_DATA_REQUEST'), '30')
    await user.clear(within(dialog).getByLabelText('Highest LOW score'))
    await user.type(within(dialog).getByLabelText('Highest LOW score'), '29')
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Try something odd')
    await user.click(within(dialog).getByRole('radio', { name: /^Two \(from API\)/ }))
    api.route('POST', /\/api\/risk\/policies$/, () => apiError(422, 'invalid_risk_policy', 'The risk policy is not valid.', [{ loc: ['body'], msg: 'The weights add up to more than the maximum.' }]))
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    expect(await within(dialog).findByText('The weights add up to more than the maximum.')).toBeInTheDocument()
    expect(within(dialog).getByTestId('policy-error')).toHaveAttribute('data-kind', 'validation')
  })

  it('previews through the backend and marks the result as a simulation', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'View risk-policy-v3' }))
    const panel = await screen.findByTestId('preview-panel')
    expect(within(panel).getByText('SIMULATION ONLY')).toBeInTheDocument()
    await user.click(within(panel).getByLabelText('BULK_DATA_REQUEST'))
    await user.click(within(panel).getByLabelText('SENSITIVE_DATA_ACCESS'))
    await user.click(within(panel).getByRole('button', { name: 'Run simulation' }))
    const result = await within(panel).findByTestId('preview-result')
    expect(api.callsTo('POST', /\/api\/risk\/policies\/3\/preview$/)).toHaveLength(1)
    expect(bodyOf(api.callsTo('POST', /preview$/)[0])).toEqual({ triggered_signals: ['BULK_DATA_REQUEST', 'SENSITIVE_DATA_ACCESS'] })
    // 77 / HIGH is what the (fake) backend answered; it is not the sum of anything the browser knows.
    expect(within(result).getByTestId('preview-score')).toHaveTextContent('77')
    expect(within(within(result).getByTestId('preview-score').parentElement as HTMLElement).getByText('HIGH')).toBeInTheDocument()
    expect(within(result).getByText(/SIMULATION ONLY: nothing was recorded/)).toBeInTheDocument()
  })

  it('asks for confirmation that explains the effect before activating, then activates the revision it loaded', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Activate risk-policy-v3' }))
    const dialog = await screen.findByTestId('activate-dialog')
    expect(within(dialog).getByText(/risk assessment made from now on/)).toBeInTheDocument()
    expect(within(dialog).getByText(/Adaptive enforcement uses it immediately/)).toBeInTheDocument()
    expect(api.callsTo('POST', /activate$/)).toHaveLength(0) // nothing happens until it is confirmed
    const confirm = within(dialog).getByRole('button', { name: 'Activate policy' })
    expect(confirm).toBeDisabled() // a reason is required
    await user.type(within(dialog).getByLabelText('Reason for activating'), 'Approved by the risk committee')
    await user.click(confirm)
    await waitFor(() => expect(api.callsTo('POST', /\/api\/risk\/policies\/3\/activate$/)).toHaveLength(1))
    expect(bodyOf(api.callsTo('POST', /activate$/)[0])).toEqual({ expected_revision: 1, reason: 'Approved by the risk committee' })
    expect(await screen.findByText(/risk-policy-v3 is now the ACTIVE policy/)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('active-version')).toHaveTextContent('risk-policy-v3'))
  })

  it('shows the backend validation problems in the activation dialog and keeps activation disabled', async () => {
    api = installRiskApi(seed())
    api.route('GET', /\/api\/risk\/policies\/3\/validate$/, () =>
      new Response(JSON.stringify({ policy_id: 3, policy_version: 'risk-policy-v3', status: 'DRAFT', valid: false, problems: ['The weight of BULK_DATA_REQUEST is required.'], warnings: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Activate risk-policy-v3' }))
    const dialog = await screen.findByTestId('activate-dialog')
    expect(within(dialog).getByText('The weight of BULK_DATA_REQUEST is required.')).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Reason for activating'), 'Approved by the risk committee')
    expect(within(dialog).getByRole('button', { name: 'Activate policy' })).toBeDisabled()
  })

  it('loads the change history from the API', async () => {
    api = installRiskApi(seed())
    api.history = [historyItem(2, { action: 'ACTIVATED', policy_version: 'risk-policy-v2', actor: 'admin_anita', summary: 'Activated risk-policy-v2.', reason: 'Quarterly review' }), historyItem(1)]
    await loaded()
    const history = await screen.findByTestId('risk-history')
    expect(within(history).getByText('Quarterly review', { exact: false })).toBeInTheDocument()
    expect(within(history).getByText('Activated risk-policy-v2.')).toBeInTheDocument()
    expect(api.callsTo('GET', /\/api\/risk\/policies\/history/).length).toBeGreaterThan(0)
  })

  it('keeps ACTIVE and ARCHIVED versions read-only', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    for (const version of ['risk-policy-v1', 'risk-policy-v2']) {
      expect(within(row(version)).queryByRole('button', { name: `Edit ${version}` })).not.toBeInTheDocument()
      expect(within(row(version)).queryByRole('button', { name: `Activate ${version}` })).not.toBeInTheDocument()
      expect(within(row(version)).getByRole('button', { name: `Clone ${version}` })).toBeInTheDocument()
    }
    await user.click(within(row('risk-policy-v1')).getByRole('button', { name: 'View risk-policy-v1' }))
    const detail = await screen.findByTestId('risk-policy-detail')
    expect(within(detail).getByText(/read-only/)).toBeInTheDocument()
    expect(within(detail).queryByRole('textbox')).not.toBeInTheDocument()
  })

  it('refuses to edit a version that stopped being a draft meanwhile', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    // Someone activated the draft after this list was loaded.
    api.policies[2].status = 'ARCHIVED'
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Edit risk-policy-v3' }))
    expect(await screen.findByTestId('edit-not-draft')).toHaveTextContent('can no longer be edited')
  })

  it('shows a conflict message when someone else changed the draft', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Edit risk-policy-v3' }))
    const dialog = await screen.findByTestId('risk-edit-dialog')
    await within(dialog).findByLabelText('BULK_DATA_REQUEST')
    api.policies[2].revision = 5 // changed elsewhere
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Concurrent edit')
    await user.click(within(dialog).getByRole('button', { name: 'Save draft' }))
    expect(await within(dialog).findByText('The policy was changed by someone else.')).toBeInTheDocument()
    expect(within(dialog).getByTestId('policy-error')).toHaveAttribute('data-kind', 'conflict')
    expect(within(dialog).getByRole('button', { name: 'Reload the latest version' })).toBeInTheDocument()
  })

  it('shows loading, error and retry states instead of invented values', async () => {
    api = installRiskApi(seed())
    let fail = true
    api.route('GET', /\/api\/risk\/policies\/active$/, () =>
      fail ? apiError(503, 'risk_assessment_unavailable', 'Risk assessment is temporarily unavailable.') : new Response(JSON.stringify(seed()[1]), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    )
    const user = userEvent.setup()
    renderPage()
    expect(screen.getByText('Loading the active policy…')).toBeInTheDocument()
    const overview = screen.getByTestId('active-overview')
    expect(await within(overview).findByText('Risk assessment is temporarily unavailable.')).toBeInTheDocument()
    // No weight or threshold is displayed while the API has not answered.
    expect(within(overview).queryByTestId('active-weights')).not.toBeInTheDocument()
    expect(within(overview).queryByTestId('threshold-ranges')).not.toBeInTheDocument()
    fail = false
    await user.click(within(overview).getByRole('button', { name: 'Try again' }))
    expect(await within(overview).findByTestId('active-version')).toHaveTextContent('risk-policy-v2')
  })

  it('shows an empty state when no version matches the filter', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    api.policies = api.policies.filter((p) => p.status !== 'DRAFT')
    await user.selectOptions(screen.getByLabelText('Show'), 'DRAFT')
    expect(await screen.findByText('No risk policy versions match')).toBeInTheDocument()
  })

  it('does not render or call anything for Analysts and Support users (access denied by the backend role)', async () => {
    api = installRiskApi(seed())
    renderPage('forbidden')
    expect(await screen.findByTestId('access-denied')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /new draft/i })).not.toBeInTheDocument()
    expect(screen.queryByTestId('active-overview')).not.toBeInTheDocument()
    expect(api.calls).toHaveLength(0)
  })

  it('is laid out for small screens: wide tables scroll, grids collapse', async () => {
    api = installRiskApi(seed())
    await loaded()
    const table = screen.getByTestId('risk-policy-table')
    expect(table.parentElement?.className).toContain('overflow-x-auto')
    expect(screen.getByTestId('active-overview').innerHTML).toContain('lg:grid-cols-2')
  })

  it('keeps the thresholds drawn to the API numbers', async () => {
    api = installRiskApi([riskPolicy(1, { status: 'ACTIVE', thresholds: thresholds(9, 19), activated_by: 'admin_anita', activated_at: '2026-12-14T09:45:00.000000Z' })])
    renderPage()
    const overview = await screen.findByTestId('active-overview')
    expect(await within(overview).findByTestId('range-text-MEDIUM')).toHaveTextContent('10–19')
    expect(within(overview).getByTestId('range-text-HIGH')).toHaveTextContent('20–100')
  })
})

describe('no scoring knowledge in the frontend', () => {
  const sources = import.meta.glob(['../components/riskPolicies/*.tsx', '../lib/riskPolicies.ts', './RiskPolicyManagerPage.tsx'], {
    query: '?raw',
    import: 'default',
    eager: true,
  }) as Record<string, string>

  it('contains no signal names, default weights, thresholds or policy versions', () => {
    expect(Object.keys(sources).length).toBeGreaterThanOrEqual(10)
    for (const [file, text] of Object.entries(sources)) {
      for (const signal of SIGNALS) expect(text, `${file} mentions ${signal}`).not.toContain(signal)
      expect(text, `${file} hardcodes a policy version`).not.toMatch(/risk-policy-v\d/)
      expect(text, `${file} computes a score`).not.toMatch(/\.reduce\(|score\s*[+*]=|weight\s*\*/)
    }
  })
})
