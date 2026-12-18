import {
  levelClass,
  semanticsClass,
  semanticsLabel,
  statusClass,
  type PolicyStatus,
  type RiskLevelName,
  type ScoringSemantics,
  type SignalCatalogue,
} from '../../lib/riskPolicies'

const base = 'inline-flex items-center rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset'

export function StatusBadge({ status }: { status: PolicyStatus }) {
  return <span className={`${base} ${statusClass[status]}`}>{status}</span>
}

export function LevelBadge({ level }: { level: RiskLevelName }) {
  return <span className={`${base} ${levelClass[level]}`}>{level}</span>
}

export function SemanticsBadge({ value, catalogue, testId }: { value: ScoringSemantics; catalogue?: SignalCatalogue | null; testId?: string }) {
  return (
    <span className={`${base} ${semanticsClass[value]}`} data-testid={testId} data-semantics={value}>
      Semantics {semanticsLabel(value, catalogue)}
    </span>
  )
}
