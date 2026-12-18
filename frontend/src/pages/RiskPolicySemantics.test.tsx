import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AdminOnly from '../components/policies/AdminOnly'
import { AdminAccessContext, type AdminAccessState } from '../hooks/adminAccess'
import RiskPolicyManagerPage from './RiskPolicyManagerPage'
import { historyItem, installRiskApi, riskPolicy, type FakeRiskApi } from '../test/fakeRiskPolicyApi'

// Phase 4C.6.1.3: the administrator chooses the scoring semantics explicitly when creating a draft; clones keep it,
// edits cannot change it, and every view shows the value the backend returned. Labels and descriptions come from the
// backend catalogue (the fake API uses distinctive text so a test can tell).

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
  riskPolicy(1, { status: 'ARCHIVED', scoring_semantics: 1, archived_at: '2026-12-14T09:45:00.000000Z', activated_by: 'system', activated_at: '2026-12-13T09:00:00.000000Z' }),
  riskPolicy(2, { status: 'ACTIVE', scoring_semantics: 1, policy_name: 'Tuned policy', activated_by: 'admin_anita', activated_at: '2026-12-14T09:45:00.000000Z', revision: 2 }),
  riskPolicy(3, { status: 'DRAFT', scoring_semantics: 2, policy_name: 'Raw exposure draft' }),
  riskPolicy(4, { status: 'DRAFT', scoring_semantics: 1, policy_name: 'Legacy draft' }),
]
const bodyOf = (call: { body?: string }) => JSON.parse(call.body as string) as Record<string, unknown>
const row = (version: string) => within(screen.getByTestId('risk-policy-table')).getByText(version).closest('tr') as HTMLElement
const loaded = async () => {
  renderPage()
  await screen.findByTestId('risk-policy-table')
}
const CREATE = /\/api\/risk\/policies$/

describe('explicit selection when creating', () => {
  it('preselects nothing, explains both options from the API and refuses to submit without a choice', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(screen.getByRole('button', { name: /new draft/i }))
    const dialog = await screen.findByTestId('risk-create-dialog')
    const fieldset = within(dialog).getByTestId('editor-semantics')
    const one = within(fieldset).getByRole('radio', { name: /^One \(from API\)/ })
    const two = within(fieldset).getByRole('radio', { name: /^Two \(from API\)/ })
    expect(one).not.toBeChecked()
    expect(two).not.toBeChecked()
    expect(fieldset).toHaveTextContent('Semantics two, as described by the backend.')
    expect(fieldset).toHaveTextContent('The active policy uses semantics One (from API); nothing is selected for you.')

    await user.type(within(dialog).getByLabelText('Reason for this change'), 'New raw exposure policy')
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    expect(await within(dialog).findByText('Choose the scoring semantics for this policy.')).toBeInTheDocument()
    expect(api.callsTo('POST', CREATE)).toHaveLength(0)

    await user.click(two)
    expect(two).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    await waitFor(() => expect(api.callsTo('POST', CREATE)).toHaveLength(1))
    expect(bodyOf(api.callsTo('POST', CREATE)[0]).scoring_semantics).toBe(2)
    expect(await screen.findByTestId('row-semantics-5')).toHaveAttribute('data-semantics', '2')
  })

  it('sends semantics 1 only when 1 is chosen', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(screen.getByRole('button', { name: /new draft/i }))
    const dialog = await screen.findByTestId('risk-create-dialog')
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Legacy policy refresh')
    await user.click(within(dialog).getByRole('radio', { name: /^Two \(from API\)/ }))
    await user.click(within(dialog).getByRole('radio', { name: /^One \(from API\)/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Create draft' }))
    await waitFor(() => expect(api.callsTo('POST', CREATE)).toHaveLength(1))
    expect(bodyOf(api.callsTo('POST', CREATE)[0]).scoring_semantics).toBe(1)
  })
})

describe('no conversion of existing versions', () => {
  it('shows the semantics of a draft as fixed while editing and never sends it', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Edit risk-policy-v3' }))
    const dialog = await screen.findByTestId('risk-edit-dialog')
    const fixed = await within(dialog).findByTestId('editor-semantics-fixed')
    expect(fixed).toHaveTextContent('Semantics Two (from API)')
    expect(fixed).toHaveTextContent('cannot be changed here')
    expect(within(dialog).queryByRole('radio')).not.toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Reason for this change'), 'Rename only')
    await user.click(within(dialog).getByRole('button', { name: 'Save draft' }))
    await waitFor(() => expect(api.callsTo('PUT', /\/api\/risk\/policies\/3$/)).toHaveLength(1))
    expect(bodyOf(api.callsTo('PUT', /\/api\/risk\/policies\/3$/)[0])).not.toHaveProperty('scoring_semantics')
    expect(api.policies[2].scoring_semantics).toBe(2)
  })

  it('clones keep the source semantics and the request cannot choose another', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Clone risk-policy-v3' }))
    const dialog = await screen.findByTestId('clone-dialog')
    expect(within(dialog).getByTestId('clone-semantics')).toHaveTextContent('The copy keeps Semantics Two (from API)')
    await user.type(within(dialog).getByLabelText('Reason for cloning'), 'Copy for the review')
    await user.click(within(dialog).getByRole('button', { name: 'Clone as draft' }))
    await waitFor(() => expect(api.callsTo('POST', /\/clone$/)).toHaveLength(1))
    expect(bodyOf(api.callsTo('POST', /\/clone$/)[0])).toEqual({ reason: 'Copy for the review' })
    expect(await screen.findByTestId('row-semantics-5')).toHaveAttribute('data-semantics', '2')
  })
})

describe('accurate display', () => {
  it('shows every version and the active policy with the semantics the API returned', async () => {
    api = installRiskApi(seed())
    await loaded()
    for (const [id, value] of [[1, '1'], [2, '1'], [3, '2'], [4, '1']] as const) {
      expect(screen.getByTestId(`row-semantics-${id}`)).toHaveAttribute('data-semantics', value)
    }
    expect(await screen.findByTestId('active-semantics')).toHaveTextContent('Semantics One (from API)')
  })

  it('shows the semantics and its backend description in the version detail', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'View risk-policy-v3' }))
    const detail = await screen.findByTestId('risk-policy-detail')
    expect(within(detail).getByTestId('detail-semantics')).toHaveTextContent('Semantics Two (from API)')
    expect(within(detail).getByTestId('detail-semantics-section')).toHaveTextContent('Semantics two, as described by the backend.')
  })

  it('shows the semantics of each history entry and a dash when the API has none', async () => {
    api = installRiskApi(seed())
    api.history = [
      historyItem(3, { policy_id: 3, policy_version: 'risk-policy-v3', action: 'CREATED', scoring_semantics: 2, summary: 'Created draft' }),
      historyItem(2, { scoring_semantics: 1 }),
      historyItem(1, { scoring_semantics: null }),
    ]
    await loaded()
    await screen.findByTestId('risk-history')
    expect(screen.getByTestId('history-semantics-3')).toHaveTextContent('Semantics 2')
    expect(screen.getByTestId('history-semantics-2')).toHaveTextContent('Semantics 1')
    expect(screen.getByTestId('history-semantics-1')).toHaveTextContent('—')
  })
})

describe('activation safety', () => {
  it('points out a semantics change before activating and never activates on its own', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v3')).getByRole('button', { name: 'Activate risk-policy-v3' }))
    const dialog = await screen.findByTestId('activate-dialog')
    expect(within(dialog).getByTestId('activate-semantics-change')).toHaveTextContent(
      'Scoring semantics changes from One (from API) to Two (from API) for every new assessment.',
    )
    expect(within(dialog).getByTestId('activate-semantics')).toHaveTextContent('Semantics Two (from API)')
    expect(api.callsTo('POST', /activate$/)).toHaveLength(0)
    expect(within(dialog).getByRole('button', { name: 'Activate policy' })).toBeDisabled()
  })

  it('does not warn when the semantics stays the same', async () => {
    api = installRiskApi(seed())
    const user = userEvent.setup()
    await loaded()
    await user.click(within(row('risk-policy-v4')).getByRole('button', { name: 'Activate risk-policy-v4' }))
    const dialog = await screen.findByTestId('activate-dialog')
    expect(within(dialog).queryByTestId('activate-semantics-change')).not.toBeInTheDocument()
  })
})

describe('access', () => {
  it('shows no semantics control and makes no request for non-admins', async () => {
    api = installRiskApi(seed())
    renderPage('forbidden')
    expect(await screen.findByTestId('access-denied')).toBeInTheDocument()
    expect(screen.queryByRole('radio')).not.toBeInTheDocument()
    expect(api.calls).toHaveLength(0)
  })
})
