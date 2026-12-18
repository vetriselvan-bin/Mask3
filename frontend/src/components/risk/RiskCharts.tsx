import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { NoData, Panel } from './RiskUi'
import { bucketLabel, humanize, type RiskOverview } from '../../lib/riskMonitoring'

const LEVEL_COLOR = { LOW: '#10b981', MEDIUM: '#f59e0b', HIGH: '#ef4444' } as const
const TYPE_COLOR: Record<string, string> = {
  QUERY_SUCCESS: '#10b981',
  QUERY_DENIED: '#ef4444',
  SENSITIVE_DATA_ACCESS: '#f59e0b',
  BULK_DATA_REQUEST: '#6366f1',
  UNUSUAL_ACCESS_TIME: '#0ea5e9',
  UNUSUAL_ACCESS_PATTERN: '#8b5cf6',
  AUTHORIZATION_FAILURE: '#be123c',
}
const colorOf = (type: string) => TYPE_COLOR[type] ?? '#64748b'

/**
 * Three charts drawn from the overview API response only. Each chart is accompanied by a plain list of the same numbers
 * (so the information never depends on colour or on the SVG), and an empty dataset shows a message, not an empty plot.
 */
export default function RiskCharts({ overview }: { overview: RiskOverview }) {
  const { users, events, period } = overview

  const levels = [
    { name: 'LOW', value: users.low },
    { name: 'MEDIUM', value: users.medium },
    { name: 'HIGH', value: users.high },
  ]
  const typeRows = events.by_type.map((t) => ({ name: humanize(t.name), type: t.name, count: t.count }))
  const present = events.by_type.map((t) => t.name)
  const activity = events.activity.map((p) => ({ label: bucketLabel(p.bucket, period.bucket), ...p.counts }))

  return (
    <div className="grid gap-4 lg:grid-cols-3" data-testid="risk-charts">
      <Panel title="Risk level distribution" description="Monitored users by current level" testId="chart-levels">
        {users.total_monitored === 0 ? (
          <NoData title="No monitored users" />
        ) : (
          <>
            <div className="h-52" data-testid="chart-levels-plot">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={levels.filter((l) => l.value > 0)} dataKey="value" nameKey="name" innerRadius={45} outerRadius={75} isAnimationActive={false}>
                    {levels.filter((l) => l.value > 0).map((l) => (
                      <Cell key={l.name} fill={LEVEL_COLOR[l.name as keyof typeof LEVEL_COLOR]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-600" data-testid="chart-levels-legend">
              {levels.map((l) => (
                <li key={l.name} className="flex items-center gap-1.5">
                  <span className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: LEVEL_COLOR[l.name as keyof typeof LEVEL_COLOR] }} aria-hidden="true" />
                  {l.name}: <strong className="tabular-nums text-slate-800">{l.value}</strong>
                </li>
              ))}
            </ul>
          </>
        )}
      </Panel>

      <Panel title="Events by type" description="In the selected period" testId="chart-types">
        {typeRows.length === 0 ? (
          <NoData title="No events in this period" />
        ) : (
          <>
            <div className="h-52" data-testid="chart-types-plot">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={typeRows} layout="vertical" margin={{ left: 8, right: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                  <YAxis type="category" dataKey="name" width={120} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" radius={[0, 4, 4, 0]} isAnimationActive={false}>
                    {typeRows.map((r) => (
                      <Cell key={r.type} fill={colorOf(r.type)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <ul className="mt-2 space-y-0.5 text-xs text-slate-600" data-testid="chart-types-list">
              {typeRows.map((r) => (
                <li key={r.type}>
                  {r.name}: <strong className="tabular-nums text-slate-800">{r.count}</strong>
                </li>
              ))}
            </ul>
          </>
        )}
      </Panel>

      <Panel title="Risk activity over time" description={`Events per ${period.bucket} (UTC)`} testId="chart-activity">
        {events.total === 0 ? (
          <NoData title="No activity in this period" />
        ) : (
          <>
            <div className="h-52" data-testid="chart-activity-plot">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={activity} margin={{ left: 0, right: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="label" tick={{ fontSize: 10 }} interval="preserveStartEnd" />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} width={28} />
                  <Tooltip />
                  <Legend formatter={(v: string) => humanize(v)} wrapperStyle={{ fontSize: 11 }} />
                  {present.map((type) => (
                    <Bar key={type} dataKey={type} stackId="events" fill={colorOf(type)} isAnimationActive={false} />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
            <p className="mt-2 text-xs text-slate-600" data-testid="chart-activity-total">
              {events.total} event{events.total === 1 ? '' : 's'} in {events.activity.length} {period.bucket === 'hour' ? 'hourly' : 'daily'} buckets
            </p>
          </>
        )}
      </Panel>
    </div>
  )
}
