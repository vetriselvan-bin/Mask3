import type { ReactNode } from 'react'
import PolicyErrorNotice from './PolicyErrorNotice'
import { Spinner } from '../ui/Feedback'
import { useAsync } from '../../hooks/useAsync'
import { describeError } from '../../lib/policyErrors'
import { getPolicy, type Policy } from '../../lib/policies'

/** Loads the LATEST copy of a policy from the API (its version is what edits and state changes are checked against). */
export default function WithPolicy({ policyId, children }: { policyId: number; children: (policy: Policy, refresh: () => void) => ReactNode }) {
  const [policy, reload] = useAsync((signal) => getPolicy(policyId, signal), `policy:${policyId}`)
  if (policy.status === 'loading' || policy.status === 'idle') return <Spinner label="Loading policy…" />
  if (policy.status === 'error') {
    return (
      <div className="space-y-2">
        <PolicyErrorNotice error={describeError(policy.error)} />
        <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return <>{children(policy.data, reload)}</>
}
