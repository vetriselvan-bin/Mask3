import StatusBadge from '../ui/StatusBadge'
import type { Decision } from '../../lib/policies'

/** Colour is reserved for the two states that matter: DENY (red) and ALLOW (amber, raw access); MASK is neutral. */
export function DecisionBadge({ value }: { value: Decision }) {
  const tone = value === 'DENY' ? 'red' : value === 'ALLOW' ? 'amber' : 'indigo'
  return <StatusBadge tone={tone}>{value}</StatusBadge>
}

export function ActiveBadge({ active }: { active: boolean }) {
  return <StatusBadge tone={active ? 'green' : 'slate'}>{active ? 'ACTIVE' : 'INACTIVE'}</StatusBadge>
}
