import StatusBadge from '../ui/StatusBadge'
import { CLASSIFICATION_LABEL, type Classification, type ConfidenceLevel, type ScanStatus } from '../../lib/scans'

export function ClassificationBadge({ value }: { value: Classification }) {
  const tone =
    value === 'PII_HIGH' ? 'red' : value === 'FINANCIAL_CONFIDENTIAL' ? 'indigo' : value === 'REVIEW_REQUIRED' ? 'amber' : 'slate'
  return <StatusBadge tone={tone}>{CLASSIFICATION_LABEL[value]}</StatusBadge>
}

export function LevelBadge({ value }: { value: ConfidenceLevel }) {
  const tone = value === 'HIGH' ? 'green' : value === 'MEDIUM' ? 'indigo' : 'slate'
  return <StatusBadge tone={tone}>{value}</StatusBadge>
}

export function ScanStatusBadge({ value }: { value: ScanStatus }) {
  const tone = value === 'completed' ? 'green' : value === 'failed' ? 'red' : 'amber'
  return <StatusBadge tone={tone}>{value === 'running' ? 'Running' : value === 'completed' ? 'Completed' : 'Failed'}</StatusBadge>
}
