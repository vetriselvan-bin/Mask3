import { useCallback, useSyncExternalStore, type ReactNode } from 'react'
import { SessionContext, type SessionState } from '../../hooks/session'
import { useAsync } from '../../hooks/useAsync'
import { ApiError } from '../../lib/api'
import { clearAccessToken, getAccessToken, getAccessTokenVersion, subscribeToAccessToken } from '../../lib/auth'
import { getMe } from '../../lib/authApi'

/** Resolves the signed-in identity from the backend whenever the token changes. A 401 clears the token (see lib/api). */
export default function SessionProvider({ children }: { children: ReactNode }) {
  const version = useSyncExternalStore(subscribeToAccessToken, getAccessTokenVersion)
  const hasToken = useSyncExternalStore(subscribeToAccessToken, () => getAccessToken() !== null)
  const [result] = useAsync((signal) => getMe(signal), hasToken ? `session:${version}` : null)

  let session: SessionState
  if (!hasToken) session = { status: 'anonymous' }
  else if (result.status === 'success') session = { status: 'authenticated', user: result.data }
  else if (result.status === 'error') {
    session = result.error instanceof ApiError && result.error.status === 401 ? { status: 'anonymous' } : { status: 'unavailable' }
  } else session = { status: 'checking' }

  const signOut = useCallback(() => clearAccessToken(), [])
  const value = { session, signOut }
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}
