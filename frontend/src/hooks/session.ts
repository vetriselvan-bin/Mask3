import { createContext, useContext } from 'react'
import type { CurrentUserInfo } from '../lib/authApi'

/**
 * What the BACKEND says about the current token (GET /api/auth/me), never what the browser believes. The token carries
 * no role; the role shown here is re-read from the metadata database by the backend. Every permission is still enforced
 * server-side on each request.
 */
export type SessionState =
  | { status: 'checking' }
  | { status: 'anonymous' }
  | { status: 'authenticated'; user: CurrentUserInfo }
  | { status: 'unavailable' }

export interface Session {
  session: SessionState
  /** Forget the token (the backend keeps no session; the token simply stops being used). */
  signOut: () => void
}

export const SessionContext = createContext<Session>({ session: { status: 'anonymous' }, signOut: () => undefined })

export const useSession = () => useContext(SessionContext)
