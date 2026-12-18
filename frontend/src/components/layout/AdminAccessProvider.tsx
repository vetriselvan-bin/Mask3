import { useMemo, useSyncExternalStore, type ReactNode } from 'react'
import { AdminAccessContext, type AdminAccessState } from '../../hooks/adminAccess'
import { useAsync } from '../../hooks/useAsync'
import { ApiError } from '../../lib/api'
import { getAccessToken, getAccessTokenVersion, subscribeToAccessToken } from '../../lib/auth'
import { listPolicies } from '../../lib/policies'

async function probe(signal: AbortSignal): Promise<Exclude<AdminAccessState, 'checking'>> {
  if (!getAccessToken()) return 'unauthenticated' // nothing to ask the backend about
  try {
    await listPolicies({}, 1, 1, signal)
    return 'admin'
  } catch (e) {
    if (e instanceof ApiError) {
      if (e.status === 401) return 'unauthenticated'
      if (e.status === 403) return 'forbidden'
    }
    return 'unavailable'
  }
}

/** Decides (from the backend's answer) whether admin-only navigation and pages are shown. */
export default function AdminAccessProvider({ children }: { children: ReactNode }) {
  // re-probe whenever the token changes (sign-in, sign-out, a token the backend rejected)
  const version = useSyncExternalStore(subscribeToAccessToken, getAccessTokenVersion)
  const [result, recheck] = useAsync(probe, `admin-access:${version}`)
  const state: AdminAccessState =
    result.status === 'success' ? result.data : result.status === 'error' ? 'unavailable' : 'checking'
  const value = useMemo(() => ({ state, recheck }), [state, recheck])
  return <AdminAccessContext.Provider value={value}>{children}</AdminAccessContext.Provider>
}
