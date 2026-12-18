import { Activity, Ban, Gauge, ShieldAlert, ShieldCheck, ShieldX, Users, type LucideIcon } from 'lucide-react'
import { LevelBadge, NoData, Panel } from './RiskUi'
import { formatTimestamp } from '../../lib/scans'
import { dash, type RiskOverview } from '../../lib/riskMonitoring'

interface Card {
  key: string
  label: string
  icon: LucideIcon
  value: string | number
  hint?: string
}

/** Every number comes from the overview API (which reads the scoring service); nothing is derived or invented here. */
export function SummaryCards({ overview }: { overview: RiskOverview }) {
  const { users, events, enforcement, scoring } = overview
  const cards: Card[] = [
    { key: 'users', label: 'Monitored users', icon: Users, value: users.total_monitored },
    { key: 'low', label: 'LOW risk', icon: ShieldCheck, value: users.low },
    { key: 'medium', label: 'MEDIUM risk', icon: ShieldAlert, value: users.medium },
    { key: 'high', label: 'HIGH risk', icon: ShieldX, value: users.high },
    { key: 'average', label: 'Average risk score', icon: Gauge, value: users.average_score === null ? '-' : users.average_score.toFixed(1), hint: scoring.policy_version ? `Policy ${scoring.policy_version}` : undefined },
    { key: 'events', label: 'Events in period', icon: Activity, value: events.total },
    { key: 'blocks', label: 'Enforcement blocks', icon: Ban, value: enforcement.blocked, hint: 'Queries stopped before execution' },
  ]
  return (
    <section aria-label="Risk summary" data-testid="risk-summary-cards" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
      {cards.map(({ key, label, icon: Icon, value, hint }) => (
        <div key={key} data-testid={`risk-card-${key}`} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-500">{label}</p>
            <Icon className="h-4 w-4 shrink-0 text-brand-500" aria-hidden="true" />
          </div>
          <p className="mt-2 text-2xl font-semibold tabular-nums text-slate-900" data-testid={`risk-card-${key}-value`}>
            {value}
          </p>
          {hint && <p className="mt-0.5 text-xs text-slate-400">{hint}</p>}
        </div>
      ))}
    </section>
  )
}

export function RecentPanels({ overview, onOpenUser }: { overview: RiskOverview; onOpenUser: (userId: number) => void }) {
  const { high_risk_users: users, enforcement } = overview
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Panel title="Recent high-risk users" description="Users currently at HIGH risk, highest score first" testId="recent-high-risk">
        {users.length === 0 ? (
          <NoData title="No high-risk users" />
        ) : (
          <ul className="divide-y divide-slate-100 text-sm">
            {users.map((u) => (
              <li key={u.user_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div>
                  <button type="button" onClick={() => onOpenUser(u.user_id)} aria-label={`View risk details for ${u.username}`}
                    className="font-medium text-brand-700 hover:underline">
                    {u.username}
                  </button>
                  <span className="ml-2 text-xs text-slate-500">{dash(u.role)} · last activity {formatTimestamp(u.last_activity_at)}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="tabular-nums font-semibold text-slate-900">{u.risk_score}</span>
                  <LevelBadge level={u.risk_level} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel title="Recent enforcement blocks" description="Queries refused before reaching the database" testId="recent-blocks">
        {enforcement.recent_blocks.length === 0 ? (
          <NoData title="No enforcement blocks in this period" />
        ) : (
          <ul className="divide-y divide-slate-100 text-sm">
            {enforcement.recent_blocks.map((b) => (
              <li key={b.execution_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div>
                  <span className="font-medium text-slate-900">{b.username}</span>
                  <span className="ml-2 text-xs text-slate-500">{formatTimestamp(b.occurred_at)} · {dash(b.connection_name)}</span>
                  <p className="font-mono text-xs text-slate-500">Execution {b.execution_id}</p>
                </div>
                <div className="flex items-center gap-2">
                  {b.risk_score !== null && <span className="tabular-nums text-xs text-slate-600">score {b.risk_score}</span>}
                  <LevelBadge level={b.risk_level} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  )
}
