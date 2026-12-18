import { AsyncBoundary, Panel } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import { SEMANTICS_LABEL, getDataQuality, type DataQuality as Quality, type PeriodSelection } from '../../lib/riskMonitoring'

function Figure({ label, value, testId, hint }: { label: string; value: number | string; testId: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-slate-200 p-3">
      <p className="text-xs text-slate-500">{label}</p>
      <p className="mt-1 text-lg font-semibold tabular-nums text-slate-900" data-testid={testId}>{value}</p>
      {hint && <p className="text-xs text-slate-400">{hint}</p>}
    </div>
  )
}

function IdList({ ids, testId, empty }: { ids: string[]; testId: string; empty: string }) {
  if (ids.length === 0) return <p className="text-xs text-slate-500" data-testid={testId}>{empty}</p>
  return (
    <ul className="flex flex-wrap gap-1 font-mono text-xs text-slate-600" data-testid={testId}>
      {ids.map((id) => <li key={id} className="rounded bg-slate-100 px-1.5 py-0.5">{id}</li>)}
    </ul>
  )
}

function Evidence({ q }: { q: Quality }) {
  const e = q.evidence
  return (
    <div className="space-y-2" data-testid="evidence-health">
      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Sensitive-exposure evidence (NOT_EVALUATED)</h4>
      <p className="text-xs text-slate-600" data-testid="active-semantics">
        Active scoring semantics: {e.active_scoring_semantics ? SEMANTICS_LABEL[e.active_scoring_semantics] : 'unavailable'}
      </p>
      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <Figure label="Sensitive events" value={e.sensitive_events} testId="ev-sensitive" />
        <Figure label="Raw exposure" value={e.raw_events} testId="ev-raw" />
        <Figure label="Fully masked only" value={e.masked_only_events} testId="ev-masked" />
        <Figure label="Unknown evidence (unique events)" value={e.unknown_events} testId="ev-unknown" />
        <Figure label="Users affected" value={e.affected_users} testId="ev-users" />
        <Figure label="Unknown classification reads" value={e.unknown_classification_reads} testId="ev-reads"
          hint="Since process start; one event is counted on every read" />
      </div>
      <IdList ids={e.unknown_event_ids} testId="ev-unknown-ids" empty="No event with unknown evidence in this period." />
    </div>
  )
}

function Reconciliation({ q }: { q: Quality }) {
  const r = q.reconciliation
  return (
    <div className="space-y-2" data-testid="audit-reconciliation">
      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Audit reconciliation (read-only)</h4>
      <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <Figure label="Audit rows" value={r.audit_rows} testId="rc-audit" />
        <Figure label="Expected lifecycle events" value={r.expected_events} testId="rc-expected" />
        <Figure label="Matched" value={r.matched_events} testId="rc-matched" />
        <Figure label="Missing events" value={r.missing_events} testId="rc-missing" />
        <Figure label="Events without audit row" value={r.orphan_events} testId="rc-orphans" />
        <Figure label="No event expected" value={r.no_event_expected_rows} testId="rc-none" hint="Blocks, refusals, errors" />
      </div>
      <IdList ids={r.missing_execution_ids} testId="rc-missing-ids" empty="Every audited execution has its event." />
      <p className="text-xs text-slate-500" data-testid="rc-write-failures">
        Write failures since process start: risk events {r.event_write_failures} · audit {r.audit_write_failures}.
      </p>
    </div>
  )
}

/** Admin-only, read-only data-quality view (GET /api/risk/monitoring/data-quality). Nothing here is repaired or changed. */
export default function DataQuality({ period, refreshKey }: { period: PeriodSelection; refreshKey: number }) {
  const [state, reload] = useAsync((signal) => getDataQuality(period, signal), `quality:${JSON.stringify(period)}:${refreshKey}`)
  return (
    <Panel
      title="Evidence health and audit reconciliation"
      description="Unique events from the database versus process-local counters, for the selected time range. Visibility only: audit rows and events are never modified."
      testId="data-quality"
    >
      <AsyncBoundary state={state} onRetry={reload} loadingLabel="Loading data quality…" testId="quality">
        {(q) => (
          <div className="space-y-5">
            <Evidence q={q} />
            <Reconciliation q={q} />
            <p className="text-xs text-slate-500" data-testid="quality-process-note">
              Process-local counters started at {formatTimestamp(q.process_started_at)} and reset whenever the backend restarts.
            </p>
            <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-500">
              {q.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          </div>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
