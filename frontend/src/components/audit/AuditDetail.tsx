import { useEffect, type ReactNode } from 'react'
import { ShieldCheck } from 'lucide-react'
import { OutcomeBadge, RiskFloorBadge } from './AuditBadges'
import { ErrorNotice, Spinner } from '../ui/Feedback'
import { useAsync } from '../../hooks/useAsync'
import { dash, describeAuditError, formatDuration, getAuditRecord, type AuditRecord } from '../../lib/audit'
import { floorCanTighten, humanizeRiskReason } from '../../lib/riskFloor'
import { formatTimestamp } from '../../lib/scans'

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-3 py-2 text-sm">
      <dt className="text-slate-500">{label}</dt>
      <dd className="col-span-2 break-words text-slate-900">{children}</dd>
    </div>
  )
}

export function AuditRecordView({ record }: { record: AuditRecord }) {
  const floor = record.risk_floor
  const reason = record.risk_reason_code

  return (
    <div className="space-y-4" data-testid="audit-detail">
      <dl className="divide-y divide-slate-100">
        <Row label="Execution ID">
          <code className="text-xs">{record.execution_id}</code>
        </Row>
        <Row label="Request ID">{record.request_id ? <code className="text-xs">{record.request_id}</code> : '-'}</Row>
        <Row label="Outcome">
          <OutcomeBadge outcome={record.outcome} />
        </Row>
        <Row label="Error code">{record.error_code ? <code className="text-xs">{record.error_code}</code> : '-'}</Row>
        <Row label="Date / time">{formatTimestamp(record.occurred_at)}</Row>
        <Row label="Date / time (UTC)">
          <code className="text-xs">{record.occurred_at}</code>
        </Row>
        <Row label="Username">{record.actor_username}</Row>
        <Row label="Role">{record.actor_role}</Row>
        <Row label="User ID">{record.actor_id}</Row>
        <Row label="Connection">{dash(record.connection_name)}</Row>
        <Row label="Duration">{formatDuration(record.duration_ms)}</Row>
        <Row label="Rows returned">{dash(record.row_count)}</Row>
        <Row label="Columns processed">{dash(record.column_count)}</Row>
        <Row label="Masked columns">{dash(record.masked_count)}</Row>
        <Row label="Enforced risk floor">
          <span data-testid="audit-risk-floor">
            <RiskFloorBadge value={floor} />
          </span>
        </Row>
        <Row label="Floor reason code">
          <span data-testid="audit-risk-reason">
            {reason ? <code className="text-xs">{reason}</code> : '-'}
          </span>
        </Row>
        <Row label="Floor reason">
          <span data-testid="audit-risk-reason-label">{humanizeRiskReason(reason)}</span>
        </Row>
        <Row label="Policy vs enforced">
          <span data-testid="audit-policy-vs-enforced">
            {floorCanTighten(floor)
              ? 'Enforced floor can tighten policy decisions (including ALLOW) to MASK or DENY. The audit stores the enforced floor, not the pre-floor policy decision.'
              : floor === 'ALLOW'
                ? 'Enforced floor is ALLOW: policy decisions were not tightened by a risk floor for this execution.'
                : 'No risk-floor metadata was recorded for this execution.'}
          </span>
        </Row>
      </dl>
      <p className="flex gap-2 rounded-lg bg-slate-50 p-3 text-xs text-slate-600">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-brand-500" aria-hidden="true" />
        The audit log never stores SQL text, query parameters, result values or credentials, so none can be shown here.
      </p>
    </div>
  )
}

/** Loads the record again from the API (the Admin check is repeated there) so the drawer never shows a stale copy. */
export default function AuditDetail({ executionId, onAuthFailure }: { executionId: string; onAuthFailure: () => void }) {
  const [state, reload] = useAsync((signal) => getAuditRecord(executionId, signal), `audit-record:${executionId}`)
  const error = state.status === 'error' ? describeAuditError(state.error) : null
  const authLost = error?.kind === 'unauthenticated' || error?.kind === 'forbidden'
  useEffect(() => {
    if (authLost) onAuthFailure() // the backend stopped accepting the token or the role: re-check access
  }, [authLost, onAuthFailure])

  if (state.status === 'loading' || state.status === 'idle') return <Spinner label="Loading audit record…" />
  if (error) {
    return (
      <div className="space-y-2" data-testid="audit-detail-error">
        <ErrorNotice title={error.title}>
          <p>{error.message}</p>
          {error.requestId && <p className="mt-1 text-xs">Request ID: {error.requestId}</p>}
        </ErrorNotice>
        <button type="button" onClick={reload} className="text-sm font-medium text-brand-700 hover:underline">
          Try again
        </button>
      </div>
    )
  }
  return state.status === 'success' ? <AuditRecordView record={state.data} /> : null
}
