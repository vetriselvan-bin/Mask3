import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { apiGet } from '../../lib/api'
import { getAccessToken, setAccessToken } from '../../lib/auth'
import { apiError, installFakeApi, json, type FakeApi } from '../../test/fakePolicyApi'

const PASSWORD = 'Correct-Horse-Battery-7!'
const TOKEN = 'header.payload.signature-TOKEN-SENTINEL'

let api: FakeApi
const LOGIN = /^\/api\/auth\/login$/
const ME = /^\/api\/auth\/me$/

const loginOk = (token = TOKEN) =>
  api.route('POST', LOGIN, () => json(200, { access_token: token, token_type: 'bearer', expires_in: 3600 }))
const meIs = (username: string, role: string) => api.route('GET', ME, () => json(200, { username, role }))
const forbidPolicies = () =>
  api.route('GET', /^\/api\/policies\?/, () => apiError(403, 'forbidden', 'You do not have permission to perform this action.'))

function renderApp(path = '/') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  )
}

async function signIn(username = 'analyst_kavya', password = PASSWORD) {
  await userEvent.type(screen.getByLabelText('Username'), username)
  await userEvent.type(screen.getByLabelText('Password'), password)
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

const sessionBadge = () => screen.getByTestId('session-user')

beforeEach(() => {
  api = installFakeApi([])
  api.route('GET', /^\/api\/health$/, () => json(200, { status: 'ok', service: 'MASKX', version: '0.1.0', environment: 'test', timestamp: 'x', databases: {} }))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('session display', () => {
  it('shows "Not signed in" and a Sign in link when there is no token, and asks the backend nothing', async () => {
    renderApp()
    expect(await screen.findByText('Not signed in')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login')
    expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument()
    expect(api.callsTo('GET', ME)).toHaveLength(0)
  })

  it('shows the username and the role the BACKEND reports for an existing token (with a Bearer header, never in the URL)', async () => {
    setAccessToken(TOKEN)
    meIs('admin_anita', 'Admin')
    renderApp()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('admin_anita · Admin'))
    const call = api.callsTo('GET', ME)[0]
    expect(call.headers.Authorization).toBe(`Bearer ${TOKEN}`)
    expect(call.url).not.toContain('TOKEN-SENTINEL')
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
  })

  it('takes the role from the backend, not from anything stored in the browser', async () => {
    setAccessToken(TOKEN)
    window.sessionStorage.setItem('role', 'Admin')
    window.localStorage.setItem('role', 'Admin')
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('analyst_kavya · Analyst'))
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    window.localStorage.clear()
  })

  it('forgets a token the backend rejects (401 from /me) and shows "Not signed in"', async () => {
    setAccessToken('expired-token')
    api.route('GET', ME, () => apiError(401, 'not_authenticated', 'Invalid or expired credentials.'))
    renderApp()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('Not signed in'))
    expect(getAccessToken()).toBeNull()
  })

  it('keeps the token but says the session is unverified when the backend is unavailable (503)', async () => {
    setAccessToken(TOKEN)
    api.route('GET', ME, () => apiError(503, 'auth_unavailable', 'Authentication is temporarily unavailable.'))
    renderApp()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('Session unverified'))
    expect(getAccessToken()).toBe(TOKEN)
    expect(screen.queryByText(/analyst_kavya|admin_anita/)).not.toBeInTheDocument()
  })

  it('goes back to the sign-in form when another API call answers 401 (token invalidated mid-session)', async () => {
    setAccessToken(TOKEN)
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    api.route('GET', /^\/api\/connections$/, () => apiError(401, 'not_authenticated', 'Invalid or expired credentials.'))
    renderApp('/connections')
    expect(await screen.findByTestId('access-token-panel')).toBeInTheDocument()
    expect(getAccessToken()).toBeNull()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('Not signed in'))
  })
})

describe('signing in', () => {
  it('posts exactly the username and password as JSON, stores the token for this tab only, and shows who is signed in', async () => {
    loginOk()
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp('/login')
    await signIn()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('analyst_kavya · Analyst'))

    const post = api.callsTo('POST', LOGIN)[0]
    expect(JSON.parse(post.body ?? '{}')).toEqual({ username: 'analyst_kavya', password: PASSWORD })
    expect(post.headers.Authorization).toBeUndefined()
    expect(post.url).toBe('/api/auth/login') // nothing in the query string
    expect(window.sessionStorage.getItem('maskx.access_token')).toBe(TOKEN)
    expect(window.localStorage.getItem('maskx.access_token')).toBeNull()
    expect(api.callsTo('GET', ME)[0].headers.Authorization).toBe(`Bearer ${TOKEN}`)
    // storage holds the token only: never the password or the username
    const stored = JSON.stringify([...Object.entries(window.sessionStorage), ...Object.entries(window.localStorage)])
    expect(stored).not.toContain(PASSWORD)
    expect(stored).not.toContain('analyst_kavya')
    // and the page never renders either secret
    expect(document.body.textContent).not.toContain(PASSWORD)
    expect(document.body.textContent).not.toContain('TOKEN-SENTINEL')
  })

  it('moves on to the dashboard after signing in', async () => {
    loginOk()
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp('/login')
    await signIn()
    await waitFor(() => expect(screen.queryByTestId('page-login')).not.toBeInTheDocument())
  })

  it('shows one generic message for a failed sign-in, stores nothing and clears the password field', async () => {
    api.route('POST', LOGIN, () => apiError(401, 'invalid_credentials', 'Invalid username or password.'))
    renderApp('/login')
    await signIn('analyst_kavya', 'wrong-password-1')
    expect(await screen.findByTestId('login-error')).toHaveTextContent('Invalid username or password.')
    expect(getAccessToken()).toBeNull()
    expect(screen.getByLabelText('Password')).toHaveValue('')
    expect(document.body.textContent).not.toContain('wrong-password-1')
    expect(api.callsTo('GET', ME)).toHaveLength(0)
  })

  it('does not tell users apart: the message is the same whatever the backend says about the reason', async () => {
    api.route('POST', LOGIN, () => apiError(401, 'invalid_credentials', 'Some other wording from a hostile or buggy server'))
    renderApp('/login')
    await signIn('ghost', 'wrong-password-1')
    expect(await screen.findByTestId('login-error')).toHaveTextContent('Invalid username or password.')
    expect(screen.getByTestId('login-error')).not.toHaveTextContent('hostile')
  })

  it('explains a throttled sign-in (429) using Retry-After, without revealing anything else', async () => {
    api.route('POST', LOGIN, () => {
      const res = apiError(429, 'too_many_attempts', 'Too many sign-in attempts. Please try again later.')
      return new Response(res.body, { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '600' } })
    })
    renderApp('/login')
    await signIn()
    expect(await screen.findByTestId('login-error')).toHaveTextContent('Too many sign-in attempts. Try again in about 10 minute(s).')
    expect(getAccessToken()).toBeNull()
  })

  it('reports an unavailable backend without technical detail', async () => {
    api.route('POST', LOGIN, () => apiError(503, 'auth_unavailable', 'Authentication is temporarily unavailable.'))
    renderApp('/login')
    await signIn()
    expect(await screen.findByTestId('login-error')).toHaveTextContent('Sign-in is temporarily unavailable')
  })

  it('handles a network failure without leaking the exception text', async () => {
    api.route('POST', LOGIN, () => {
      throw new TypeError('Failed to fetch http://internal.example/secret')
    })
    renderApp('/login')
    await signIn()
    const error = await screen.findByTestId('login-error')
    expect(error).toHaveTextContent('Sign-in failed')
    expect(error).not.toHaveTextContent('internal.example')
  })

  it('cannot be submitted empty, and a password-only or username-only form sends nothing', async () => {
    renderApp('/login')
    const button = screen.getByRole('button', { name: 'Sign in' })
    expect(button).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Username'), 'someone')
    expect(button).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Password'), '{Enter}')
    expect(api.callsTo('POST', LOGIN)).toHaveLength(0)
  })

  it('submits with the Enter key and uses a masked password field with the right autocomplete hints', async () => {
    loginOk()
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp('/login')
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password')
    expect(screen.getByLabelText('Password')).toHaveAttribute('autocomplete', 'current-password')
    expect(screen.getByLabelText('Username')).toHaveAttribute('autocomplete', 'username')
    await userEvent.type(screen.getByLabelText('Username'), 'analyst_kavya')
    await userEvent.type(screen.getByLabelText('Password'), `${PASSWORD}{Enter}`)
    await waitFor(() => expect(api.callsTo('POST', LOGIN)).toHaveLength(1))
  })

  it('never writes the password or the token to the console', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined))
    loginOk()
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp('/login')
    await signIn()
    await waitFor(() => expect(sessionBadge()).toHaveTextContent('analyst_kavya'))
    const written = JSON.stringify(spies.flatMap((s) => s.mock.calls))
    expect(written).not.toContain(PASSWORD)
    expect(written).not.toContain('TOKEN-SENTINEL')
  })

  it('shows the Admin-only navigation only after the backend confirms the Admin role', async () => {
    loginOk()
    meIs('admin_anita', 'Admin')
    renderApp('/login')
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    await signIn('admin_anita')
    expect(await screen.findByRole('link', { name: 'Policy Management' })).toBeInTheDocument()
  })

  it('redirects away from the sign-in page when already signed in', async () => {
    setAccessToken(TOKEN)
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp('/login')
    await waitFor(() => expect(screen.queryByTestId('page-login')).not.toBeInTheDocument())
  })
})

describe('signing out', () => {
  it('clears the token, updates the header, hides admin navigation and lands on the sign-in page', async () => {
    setAccessToken(TOKEN)
    meIs('admin_anita', 'Admin')
    renderApp('/audit-logs')
    expect(await screen.findByRole('link', { name: 'Policy Management' })).toBeInTheDocument()
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))

    expect(getAccessToken()).toBeNull()
    expect(window.sessionStorage.length).toBe(0)
    expect(await screen.findByTestId('page-login')).toBeInTheDocument()
    expect(sessionBadge()).toHaveTextContent('Not signed in')
    expect(screen.queryByRole('link', { name: 'Policy Management' })).not.toBeInTheDocument()
    expect(screen.queryByTestId('page-audit-logs')).not.toBeInTheDocument()
  })

  it('sends no Authorization header after signing out', async () => {
    setAccessToken(TOKEN)
    meIs('analyst_kavya', 'Analyst')
    forbidPolicies()
    renderApp()
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))
    await screen.findByTestId('page-login')
    const before = api.calls.length
    await userEvent.click(screen.getByRole('link', { name: 'Database Connections' }))
    await waitFor(() => expect(api.calls.length).toBeGreaterThan(before))
    const after = api.calls.slice(before).filter((c) => /^\/api\/(connections|auth\/me)/.test(c.url))
    expect(after.length).toBeGreaterThan(0)
    expect(after.every((c) => c.headers.Authorization === undefined)).toBe(true)
  })
})

describe('the sign-in prompt shown by pages', () => {
  it('is the username/password form, with no field for pasting a token', async () => {
    api.route('GET', /^\/api\/connections$/, () => apiError(401, 'not_authenticated', 'Authentication required.'))
    renderApp('/connections')
    const panel = await screen.findByTestId('access-token-panel')
    expect(within(panel).getByLabelText('Username')).toBeInTheDocument()
    expect(within(panel).getByLabelText('Password')).toHaveAttribute('type', 'password')
    expect(within(panel).queryByLabelText('Access token')).not.toBeInTheDocument()
    expect(panel).not.toHaveTextContent(/issue_access_token|paste/i)
  })
})

describe('api client token handling', () => {
  const stubFetch = (status: number, onCall?: () => void) =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        onCall?.()
        return new Response(JSON.stringify({ error: { code: 'not_authenticated', message: 'x' } }), { status })
      }),
    )

  it('clears the token on a 401', async () => {
    setAccessToken('old')
    stubFetch(401)
    await expect(apiGet('/api/connections')).rejects.toMatchObject({ status: 401 })
    expect(getAccessToken()).toBeNull()
  })

  it('does not clear a NEWER token when a late 401 arrives for an older request', async () => {
    setAccessToken('old')
    stubFetch(401, () => setAccessToken('new')) // the user signs in again while the request is in flight
    await expect(apiGet('/api/connections')).rejects.toMatchObject({ status: 401 })
    expect(getAccessToken()).toBe('new')
  })

  it('keeps the token on 403 and on server errors', async () => {
    for (const status of [403, 500, 503]) {
      setAccessToken('keep')
      stubFetch(status)
      await expect(apiGet('/api/connections')).rejects.toMatchObject({ status })
      expect(getAccessToken()).toBe('keep')
    }
  })

  it('a failed sign-in (401 from the login call) is not a session problem and clears nothing', async () => {
    setAccessToken('existing')
    stubFetch(401)
    const { login } = await import('../../lib/authApi')
    await expect(login('someone', 'whatever-password')).rejects.toMatchObject({ status: 401 })
    expect(getAccessToken()).toBe('existing')
  })
})
