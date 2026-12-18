import { createContext, useContext } from 'react'

/**
 * What the BACKEND says about the current token, not what the browser believes. The access token carries no role and
 * the API has no "who am I" endpoint, so the provider probes an Admin-only endpoint: 200 = admin, 403 = signed in but
 * not an Admin, 401 = not signed in, anything else = unknown. Everything except 'admin' hides admin-only UI (fail
 * closed); the API still enforces the role on every call.
 */
export type AdminAccessState = 'checking' | 'admin' | 'forbidden' | 'unauthenticated' | 'unavailable'

export interface AdminAccess {
  state: AdminAccessState
  /** Probe again (after signing in with another token, or after the API answered 401/403 mid-session). */
  recheck: () => void
}

export const AdminAccessContext = createContext<AdminAccess>({ state: 'unauthenticated', recheck: () => undefined })

export const useAdminAccess = () => useContext(AdminAccessContext)
