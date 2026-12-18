import { CheckCircle2, XCircle } from 'lucide-react'
import StatusBadge from '../ui/StatusBadge'
import type { AuditOutcome, RiskFloor } from '../../lib/audit'

/** Colour is never the only signal: the icon and the word carry the same information. */
export function OutcomeBadge({ outcome }: { outcome: AuditOutcome }) {
  return outcome === 'success' ? (
    <StatusBadge tone="green" testId="outcome-success">
      <CheckCircle2 className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
      Success
    </StatusBadge>
  ) : (
    <StatusBadge tone="red" testId="outcome-failure">
      <XCircle className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
      Failure
    </StatusBadge>
  )
}

const FLOOR_TONE = { ALLOW: 'amber', MASK: 'indigo', DENY: 'red' } as const

export function RiskFloorBadge({ value }: { value: RiskFloor | null }) {
  if (!value) return <span className="text-slate-400">-</span>
  return <StatusBadge tone={FLOOR_TONE[value]}>{value}</StatusBadge>
}
