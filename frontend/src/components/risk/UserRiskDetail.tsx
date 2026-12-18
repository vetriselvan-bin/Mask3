import { AsyncBoundary, LevelBadge } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import { SEMANTICS_LABEL, dash, getUserRisk, humanize, type AdminAssessment, type SignalStatus } from '../../lib/riskMonitoring'

const STATUS_TEXT: Record<SignalStatus, string> = {
  TRIGGERED: 'Triggered',
  NOT_TRIGGERED: 'Not triggered',
  NOT_EVALUATED: 'Not evaluated',
}

/** Signals and their points exactly as the backend scoring service reports them. */
export function Breakdown({ assessment }: { assessment: AdminAssessment }) {
  const triggered = assessment.signals.filter((s) => s.status === 'TRIGGERED')
  const notEvaluated = assessment.signals.filter((s) => s.status === 'NOT_EVALUATED')
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Triggered signals</h4>
          <p data-testid="triggered-signals" className="mt-1 text-sm text-slate-800">
            {triggered.length ? triggered.map((s) => humanize(s.signal)).join(', ') : 'None'}
          </p>
        </div>
        <div>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Not evaluated (no points: no baseline or no usable evidence)</h4>
          <p data-testid="not-evaluated-signals" className="mt-1 text-sm text-slate-800">
            {notEvaluated.length ? notEvaluated.map((s) => humanize(s.signal)).join(', ') : 'None'}
          </p>
        </div>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="score-breakdown">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
            <tr>
              <th className="px-3 py-2">Signal</th>
              <th className="px-3 py-2">Status</th>
              <th className="px-3 py-2 text-right">Weight</th>
              <th className="px-3 py-2 text-right">Points</th>
              <th className="px-3 py-2">Explanation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {assessment.signals.map((s) => (
              <tr key={s.signal} data-testid={`signal-${s.signal}`} className="align-top">
                <th scope="row" className="px-3 py-2 text-left font-medium text-slate-900">{humanize(s.signal)}</th>
                <td className="whitespace-nowrap px-3 py-2 text-slate-700">{STATUS_TEXT[s.status]}</td>
                <td className="px-3 py-2 text-right tabular-nums text-slate-600">{s.weight}</td>
                <td className="px-3 py-2 text-right font-semibold tabular-nums text-slate-900">{s.contribution}</td>
                <td className="px-3 py-2 text-xs text-slate-600">{s.reason}</td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="bg-slate-50">
              <th scope="row" colSpan={3} className="px-3 py-2 text-left text-xs font-semibold text-slate-700">Total score (maximum 100)</th>
              <td className="px-3 py-2 text-right font-semibold tabular-nums text-slate-900" data-testid="breakdown-total">{assessment.risk_score}</td>
              <td />
            </tr>
          </tfoot>
        </table>
      </div>
    </div>
  )
}

/** Admin drawer: identity + the full explainable assessment of one user (GET /api/risk/monitoring/users/{id}). */
export default function UserRiskDetail({ userId }: { userId: number }) {
  const [state, reload] = useAsync((signal) => getUserRisk(userId, signal), `user-risk:${userId}`)
  return (
    <AsyncBoundary state={state} onRetry={reload} loadingLabel="Loading risk details…" testId="user-risk">
      {(d) => (
        <div className="space-y-5" data-testid="user-risk-detail">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
            <div><dt className="text-xs text-slate-500">Username</dt><dd className="font-medium text-slate-900" data-testid="detail-username">{d.user.username}</dd></div>
            <div><dt className="text-xs text-slate-500">Role</dt><dd className="font-medium text-slate-900" data-testid="detail-role">{dash(d.user.role)}</dd></div>
            <div>
              <dt className="text-xs text-slate-500">Risk score</dt>
              <dd className="flex items-center gap-2 font-semibold text-slate-900"><span data-testid="detail-score">{d.assessment.risk_score}</span> <LevelBadge level={d.assessment.risk_level} /></dd>
            </div>
            <div><dt className="text-xs text-slate-500">Scoring policy version</dt><dd className="font-mono text-xs text-slate-800" data-testid="detail-version">{d.assessment.scoring_version}</dd></div>
            {d.assessment.scoring_semantics && (
              <div className="col-span-2"><dt className="text-xs text-slate-500">Scoring semantics</dt><dd className="text-slate-800" data-testid="detail-semantics">{SEMANTICS_LABEL[d.assessment.scoring_semantics]}</dd></div>
            )}
            <div className="col-span-2">
              <dt className="text-xs text-slate-500">Assessment window</dt>
              <dd className="text-slate-800" data-testid="detail-window">{formatTimestamp(d.assessment.window_start)} – {formatTimestamp(d.assessment.window_end)}</dd>
            </div>
            <div><dt className="text-xs text-slate-500">Eligible events</dt><dd className="tabular-nums text-slate-800">{d.assessment.total_eligible_events} ({d.assessment.unique_event_count} unique)</dd></div>
            <div><dt className="text-xs text-slate-500">Last activity</dt><dd className="text-slate-800">{d.last_activity_at ? formatTimestamp(d.last_activity_at) : 'No recent activity'}</dd></div>
          </dl>
          <Breakdown assessment={d.assessment} />
          {d.assessment.reasons.length > 0 && (
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Why this score</h4>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-slate-700">
                {d.assessment.reasons.map((r) => <li key={r}>{r}</li>)}
              </ul>
            </div>
          )}
        </div>
      )}
    </AsyncBoundary>
  )
}
