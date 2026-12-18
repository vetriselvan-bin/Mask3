import { EyeOff } from 'lucide-react'
import { AsyncBoundary, NoData, Panel } from './RiskUi'
import StatusBadge from '../ui/StatusBadge'
import { useAsync } from '../../hooks/useAsync'
import { formatTimestamp } from '../../lib/scans'
import { dash, getShadowDetections, humanize } from '../../lib/riskMonitoring'

/**
 * Admin-only, read-only: the shadow-mode detectors (GET /api/risk/monitoring/shadow-detections). The backend evaluates
 * them and states that they affect neither the score nor enforcement; this component only displays that answer.
 */
export default function ShadowDetections({ onOpenUser, refreshKey }: { onOpenUser: (userId: number) => void; refreshKey: number }) {
  const [state, reload] = useAsync((signal) => getShadowDetections(signal), `shadow:${refreshKey}`)
  return (
    <Panel
      title="Shadow-mode detectors"
      description="Unusual access time, unusual access patterns and authorization failures over the last 24 hours. Recorded for monitoring only."
      testId="shadow-detections"
      actions={
        <StatusBadge tone="slate" testId="shadow-mode-badge">
          <EyeOff className="mr-1 h-3.5 w-3.5" aria-hidden="true" />
          Shadow mode: not scored, not enforced
        </StatusBadge>
      }
    >
      <AsyncBoundary state={state} onRetry={reload} loadingLabel="Loading shadow detections…" testId="shadow">
        {(d) => (
          <div className="space-y-4">
            <p className="text-xs text-slate-500" data-testid="shadow-window">
              Times are evaluated in {d.timezone} (IST). Window {formatTimestamp(d.window_start)} – {formatTimestamp(d.window_end)}.
              {' '}Affects risk score: {d.affects_score ? 'yes' : 'no'} · affects enforcement: {d.affects_enforcement ? 'yes' : 'no'}.
            </p>
            <ul className="grid gap-2 text-xs text-slate-600 sm:grid-cols-3" data-testid="shadow-rules">
              {d.rules.map((r) => {
                const total = d.totals.find((t) => t.name === r.detector)?.count ?? 0
                return (
                  <li key={r.detector} className="rounded-lg border border-slate-200 p-2" data-testid={`shadow-rule-${r.detector}`}>
                    <p className="font-semibold text-slate-800">{humanize(r.detector)}</p>
                    <p>{r.rule}</p>
                    <p className="mt-1 tabular-nums text-slate-700">Users detected: {total}</p>
                  </li>
                )
              })}
            </ul>
            {d.users.length === 0 ? (
              <NoData title="No shadow detections in the last 24 hours" />
            ) : (
              <div className="overflow-x-auto rounded-lg border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-sm" data-testid="shadow-table">
                  <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                    <tr>
                      <th className="px-3 py-2">User</th>
                      <th className="px-3 py-2">Detector</th>
                      <th className="px-3 py-2 text-right">Occurrences</th>
                      <th className="px-3 py-2">First / last</th>
                      <th className="px-3 py-2">Explanation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {d.users.flatMap((u) =>
                      u.detections.map((x) => (
                        <tr key={`${u.user_id}:${x.detector}`} data-testid={`shadow-row-${u.user_id}-${x.detector}`} className="align-top">
                          <td className="px-3 py-2">
                            <button type="button" onClick={() => onOpenUser(u.user_id)} aria-label={`View risk details for ${u.username}`}
                              className="font-medium text-brand-700 hover:underline">
                              {u.username}
                            </button>
                            <span className="ml-1 text-xs text-slate-500">{dash(u.role)}</span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 text-slate-700">{humanize(x.detector)}</td>
                          <td className="px-3 py-2 text-right tabular-nums text-slate-900">{x.occurrences}</td>
                          <td className="whitespace-nowrap px-3 py-2 text-xs text-slate-600">
                            {formatTimestamp(x.first_at)}<br />{formatTimestamp(x.last_at)}
                          </td>
                          <td className="px-3 py-2 text-xs text-slate-600">{x.reason}</td>
                        </tr>
                      )),
                    )}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-xs text-slate-500" data-testid="shadow-process-note">
              Authorization failures are kept in backend process memory since {formatTimestamp(d.authorization_failures_recorded_since)} and reset when the backend restarts.
              {' '}Failed sign-ins for unknown names: {d.anonymous_login_failures} · throttled sign-ins: {d.throttled_logins}.
            </p>
            <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-500">
              {d.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          </div>
        )}
      </AsyncBoundary>
    </Panel>
  )
}
