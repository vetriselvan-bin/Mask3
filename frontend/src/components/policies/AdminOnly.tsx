import type { ReactNode } from 'react'
import { ShieldOff } from 'lucide-react'
import AccessTokenPanel from '../connections/AccessTokenPanel'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import { useAdminAccess } from '../../hooks/adminAccess'

/**
 * Route guard for admin-only pages. The decision comes from the backend (see hooks/adminAccess.ts); until it is known,
 * or when it is anything but "admin", the page content is not rendered. The API enforces the role regardless.
 */
export default function AdminOnly({ children, feature = 'Policy Management' }: { children: ReactNode; feature?: string }) {
  const { state, recheck } = useAdminAccess()

  if (state === 'checking') return <Spinner label="Checking access…" />
  if (state === 'unauthenticated') {
    return (
      <div data-testid="policy-signin" className="space-y-4">
        <AccessTokenPanel reason={`${feature} needs an Admin sign-in.`} onSaved={recheck} />
      </div>
    )
  }
  if (state === 'forbidden') {
    return (
      <div data-testid="access-denied" role="alert" className="mx-auto max-w-lg rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <ShieldOff className="mx-auto h-8 w-8 text-slate-400" aria-hidden="true" />
        <h2 className="mt-3 text-lg font-semibold text-slate-900">Access denied</h2>
        <p className="mt-1 text-sm text-slate-600">
          {feature} is limited to administrators. Your account does not have the Admin role.
        </p>
        <button type="button" onClick={recheck} className="mt-4 text-sm font-medium text-brand-700 hover:underline">
          Check again
        </button>
      </div>
    )
  }
  if (state === 'unavailable') {
    return (
      <div className="space-y-2" data-testid="access-unavailable">
        <ErrorNotice title="Access could not be verified">
          The backend did not confirm administrator access (it may be offline or its metadata database not initialised).
        </ErrorNotice>
        <button type="button" onClick={recheck} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return <>{children}</>
}
