import { AsyncBoundary, LevelBadge, Panel } from './RiskUi'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import { getMyAssessment, humanize } from '../../lib/riskMonitoring'

/** The signed-in user's OWN assessment (GET /api/risk/me; no way to name another user). Limited detail by design. */
export default function MyRisk({ refreshKey }: { refreshKey: number }) {
  const [state, reload] = useAsync((signal) => getMyAssessment(signal), `my-risk:${refreshKey}`)
  return (
    <Panel title="Your risk assessment" description="Calculated by the backend from your recent activity" testId="my-risk">
      <AsyncBoundary state={state} onRetry={reload} loadingLabel="Loading your assessment…" testId="my-risk">
        {(a) => (
          <div className="space-y-3 text-sm">
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-3xl font-semibold tabular-nums text-slate-900" data-testid="my-risk-score">{a.risk_score}</span>
              <LevelBadge level={a.risk_level} />
              <span className="text-xs text-slate-500">Policy {a.scoring_version} · window {formatTimestamp(a.window_start)} – {formatTimestamp(a.window_end)}</span>
            </div>
            <p data-testid="my-risk-triggered">
              <span className="text-slate-500">Triggered signals: </span>
              {a.triggered_signals.length ? a.triggered_signals.map(humanize).join(', ') : 'None'}
            </p>
            <p data-testid="my-risk-not-evaluated">
              <span className="text-slate-500">Not evaluated yet: </span>
              {a.not_evaluated_signals.length ? a.not_evaluated_signals.map(humanize).join(', ') : 'None'}
            </p>
            {a.reasons.length > 0 && (
              <ul className="list-disc space-y-0.5 pl-5 text-slate-700">
                {a.reasons.map((r) => <li key={r}>{r}</li>)}
              </ul>
            )}
          </div>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
