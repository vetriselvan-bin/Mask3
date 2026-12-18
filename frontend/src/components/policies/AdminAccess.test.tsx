import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import AdminAccessProvider from '../layout/AdminAccessProvider'
import Sidebar from '../layout/Sidebar'
import AdminOnly from './AdminOnly'
import { getAccessToken, setAccessToken } from '../../lib/auth'
import { apiError, installFakeApi, json, policy, type FakeApi } from '../../test/fakePolicyApi'

let api: FakeApi
beforeEach(() => {
  api = installFakeApi([policy(1)])
  api.route('GET', /^\/api\/health$/, () => json(200, { status: 'ok', service: 'MASKX', version: '0.1.0', environment: 'test', timestamp: 'x', databases: {} }))
})
afterEach(() => vi.unstubAllGlobals())

const sidebar = () =>
  render(
    <MemoryRouter>
      <AdminAccessProvider>
        <Sidebar open={false} onClose={() => undefined} />
      </AdminAccessProvider>
    </MemoryRouter>,
  )

const guarded = () =>
  render(
    <MemoryRouter initialEntries={['/policies']}>
      <AdminAccessProvider>
        <Routes>
          <Route
            path="/policies"
            element={
              <AdminOnly>
                <p>policy page content</p>
              </AdminOnly>
            }
          />
        </Routes>
      </AdminAccessProvider>
    </MemoryRouter>,
  )

describe('Policy Management navigation', () => {
  it('is shown to an Admin, as confirmed by the backend', async () => {
    setAccessToken('admin-token')
    sidebar()
    expect(await screen.findByRole('link', { name: 'Policy Management' })).toHaveAttribute('href', '/policies')
    const probe = api.callsTo('GET', /^\/api\/policies\?/)[0]
    expect(probe.headers.Authorization).toBe('Bearer admin-token') // the existing Bearer mechanism, nothing new
    expect(probe.url).not.toContain('admin-token') // never in the URL
    expect(screen.getByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
  })

  it('is hidden from Support and Analyst (the API answers 403)', async () => {
    setAccessToken('support-token')
    api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    sidebar()
    expect(await screen.findByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    await vi.waitFor(() => expect(api.callsTo('GET', /^\/api\/policies\?/)).toHaveLength(1))
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
  })

  it('is hidden without a token and no request is made', async () => {
    sidebar()
    expect(await screen.findByRole('link', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    expect(api.callsTo('GET', /^\/api\/policies/)).toHaveLength(0)
  })

  it('fails closed when the backend cannot confirm access (401 or 503)', async () => {
    setAccessToken('expired')
    api.route('GET', /^\/api\/policies\?/, () => apiError(401, 'not_authenticated', 'Invalid or expired credentials.'))
    const { unmount } = sidebar()
    await vi.waitFor(() => expect(api.callsTo('GET', /^\/api\/policies\?/)).toHaveLength(1))
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    expect(getAccessToken()).toBeNull() // the rejected token was forgotten
    unmount()
    setAccessToken('valid-but-backend-down')
    api.route('GET', /^\/api\/policies\?/, () => apiError(503, 'auth_unavailable', 'Authentication is temporarily unavailable.'))
    sidebar()
    await vi.waitFor(() => expect(api.callsTo('GET', /^\/api\/policies\?/)).toHaveLength(2))
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
  })

  it('does not trust a role stored in the browser', async () => {
    setAccessToken('support-token')
    window.sessionStorage.setItem('role', 'Admin')
    window.localStorage.setItem('role', 'Admin')
    api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    sidebar()
    await vi.waitFor(() => expect(api.callsTo('GET', /^\/api\/policies\?/)).toHaveLength(1))
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    window.localStorage.clear()
  })
})

describe('AdminOnly route guard', () => {
  it('renders the page for an Admin', async () => {
    setAccessToken('admin-token')
    guarded()
    expect(await screen.findByText('policy page content')).toBeInTheDocument()
  })

  it('shows access denied (and not the page) for a non-Admin', async () => {
    setAccessToken('support-token')
    api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    guarded()
    expect(await screen.findByTestId('access-denied')).toHaveTextContent('Access denied')
    expect(screen.queryByText('policy page content')).not.toBeInTheDocument()
  })

  it('asks for sign-in when there is no token, then re-checks after the user signs in', async () => {
    api.route('POST', /^\/api\/auth\/login$/, () => json(200, { access_token: 'admin-token', token_type: 'bearer', expires_in: 3600 }))
    guarded()
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
    expect(screen.queryByText('policy page content')).not.toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('Username'), 'admin_anita')
    await userEvent.type(screen.getByLabelText('Password'), 'correct-horse-battery')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('policy page content')).toBeInTheDocument()
  })

  it('does not show the page while access is unknown (backend unavailable) and can retry', async () => {
    setAccessToken('admin-token')
    api.route('GET', /^\/api\/policies\?/, () => apiError(503, 'auth_unavailable', 'Authentication is temporarily unavailable.'))
    guarded()
    expect(await screen.findByTestId('access-unavailable')).toBeInTheDocument()
    expect(screen.queryByText('policy page content')).not.toBeInTheDocument()
    api.route('GET', /^\/api\/policies\?/, () => json(200, { items: [], total: 0, page: 1, page_size: 1 }))
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('policy page content')).toBeInTheDocument()
  })
})

describe('application wiring', () => {
  it('serves /policies inside the existing layout for an Admin', async () => {
    setAccessToken('admin-token')
    render(
      <MemoryRouter initialEntries={['/policies']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByTestId('page-policy-management')).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 1, name: 'Policy Management' })).toBeInTheDocument()
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).toHaveTextContent('Policy Management')
  })

  it('shows access denied on /policies for a non-Admin and no policy list is requested beyond the probe', async () => {
    setAccessToken('analyst-token')
    api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))
    render(
      <MemoryRouter initialEntries={['/policies']}>
        <App />
      </MemoryRouter>,
    )
    expect(await screen.findByTestId('access-denied')).toBeInTheDocument()
    expect(screen.queryByTestId('page-policy-management')).not.toBeInTheDocument()
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).not.toHaveTextContent('Policy Management')
    expect(api.callsTo('GET', /^\/api\/policies\?/)).toHaveLength(1)
  })
})
