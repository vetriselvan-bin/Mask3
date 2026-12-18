import { useState, type FormEvent } from 'react'
import { LogIn } from 'lucide-react'
import { ApiError } from '../../lib/api'
import { setAccessToken } from '../../lib/auth'
import { login } from '../../lib/authApi'

interface LoginFormProps {
  /** Called after the token has been stored (the backend has accepted the username and password). */
  onSignedIn: () => void
  tone?: 'plain' | 'amber'
}

function failureMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return 'Invalid username or password.'
    if (e.status === 429) {
      const wait = e.retryAfterSeconds ? ` Try again in about ${Math.max(1, Math.ceil(e.retryAfterSeconds / 60))} minute(s).` : ''
      return `Too many sign-in attempts.${wait}`
    }
    if (e.status === 503) return 'Sign-in is temporarily unavailable. Please try again later.'
  }
  return 'Sign-in failed. Check that the backend is running and try again.'
}

/**
 * Username + password sign-in against POST /api/auth/login. The password lives only in this input's state until the
 * request is sent and is cleared after EVERY attempt; the token goes straight to sessionStorage (lib/auth.ts). Nothing
 * is decided here: the backend verifies the password and the role.
 */
export default function LoginForm({ onSignedIn, tone = 'plain' }: LoginFormProps) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy || !username.trim() || !password) return
    const attempt = { username: username.trim(), password }
    setPassword('')
    setBusy(true)
    setError(null)
    try {
      const result = await login(attempt.username, attempt.password)
      setAccessToken(result.access_token)
      setUsername('')
      onSignedIn()
    } catch (err) {
      setError(failureMessage(err))
    } finally {
      attempt.password = ''
      setBusy(false)
    }
  }

  const input = `min-w-0 rounded-lg border bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 ${
    tone === 'amber' ? 'border-amber-300' : 'border-slate-300'
  }`

  return (
    <form onSubmit={submit} className="space-y-3" data-testid="login-form" noValidate>
      <div>
        <label htmlFor="login-username" className="block text-xs font-medium text-slate-700">
          Username
        </label>
        <input
          id="login-username"
          name="username"
          type="text"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={128}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className={`${input} mt-1 w-full`}
        />
      </div>
      <div>
        <label htmlFor="login-password" className="block text-xs font-medium text-slate-700">
          Password
        </label>
        <input
          id="login-password"
          name="password"
          type="password"
          autoComplete="current-password"
          maxLength={256}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className={`${input} mt-1 w-full`}
        />
      </div>
      {error && (
        <p role="alert" data-testid="login-error" className="text-sm text-red-700">
          {error}
        </p>
      )}
      <button
        type="submit"
        disabled={busy || !username.trim() || !password}
        className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-medium text-white hover:bg-brand-700 disabled:opacity-50"
      >
        <LogIn className="h-4 w-4" aria-hidden="true" />
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  )
}
