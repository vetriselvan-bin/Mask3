import type { ReactNode } from 'react'
import { ActiveBadge, DecisionBadge } from './PolicyBadges'
import {
  paramsLabel,
  roleLabel,
  scopeLabel,
  type Decision,
  type ParamValue,
  type Policy,
  type PolicyRole,
  type StrategyName,
} from '../../lib/policies'
import { CLASSIFICATION_LABEL, formatTimestamp, typeLabel, type Classification } from '../../lib/scans'

export function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-3 py-2 text-sm">
      <dt className="text-slate-500">{label}</dt>
      <dd className="col-span-2 break-words text-slate-900">{children}</dd>
    </div>
  )
}

/** The configuration shared by a live policy and a historical snapshot. */
export interface PolicyConfig {
  name: string
  connection_name: string | null
  schema_name: string | null
  table_name: string | null
  column_name: string | null
  detected_type: string | null
  classification: Classification | null
  role: PolicyRole
  decision: Decision
  strategy: StrategyName | null
  strategy_params: Record<string, ParamValue>
  priority: number
  justification: string | null
  is_active: boolean
}

export function ConfigRows({ config, description }: { config: PolicyConfig; description?: string | null }) {
  const params = Object.keys(config.strategy_params).length > 0 ? paramsLabel(config.strategy_params) : null
  return (
    <>
      <DetailRow label="Name">{config.name}</DetailRow>
      {description !== undefined && <DetailRow label="Description">{description || '-'}</DetailRow>}
      <DetailRow label="Decision">
        <DecisionBadge value={config.decision} />
      </DetailRow>
      <DetailRow label="Status">
        <ActiveBadge active={config.is_active} />
      </DetailRow>
      <DetailRow label="Scope">{scopeLabel(config)}</DetailRow>
      <DetailRow label="Role">{roleLabel(config.role)}</DetailRow>
      <DetailRow label="Classification">{config.classification ? CLASSIFICATION_LABEL[config.classification] : 'Any'}</DetailRow>
      <DetailRow label="Detected type">{config.detected_type ? typeLabel(config.detected_type) : 'Any'}</DetailRow>
      <DetailRow label="Strategy">{config.strategy ?? '-'}</DetailRow>
      <DetailRow label="Strategy parameters">{params ? <code className="text-xs">{params}</code> : '-'}</DetailRow>
      <DetailRow label="Priority">{config.priority}</DetailRow>
      <DetailRow label="Justification">{config.justification || '-'}</DetailRow>
    </>
  )
}

export default function PolicyDetail({ policy }: { policy: Policy }) {
  return (
    <dl className="divide-y divide-slate-100" data-testid="policy-detail">
      <ConfigRows config={policy} description={policy.description} />
      <DetailRow label="Version">v{policy.version}</DetailRow>
      <DetailRow label="Created">
        {formatTimestamp(policy.created_at)} by {policy.created_by}
      </DetailRow>
      <DetailRow label="Last updated">
        {formatTimestamp(policy.updated_at)} by {policy.updated_by}
      </DetailRow>
      {policy.activated_at && (
        <DetailRow label="Last activated">
          {formatTimestamp(policy.activated_at)} by {policy.activated_by ?? '-'}
        </DetailRow>
      )}
      {policy.deactivated_at && (
        <DetailRow label="Last deactivated">
          {formatTimestamp(policy.deactivated_at)} by {policy.deactivated_by ?? '-'}
        </DetailRow>
      )}
    </dl>
  )
}
