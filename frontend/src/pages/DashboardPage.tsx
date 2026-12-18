import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, XAxis, YAxis } from 'recharts'
import { Activity, Database, Lock, ShieldAlert, ShieldCheck, type LucideIcon } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import StatusBadge from '../components/ui/StatusBadge'
import { EmptyState, ErrorNotice, Spinner } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import { useAdminAccess } from '../hooks/adminAccess'
import { useSession } from '../hooks/session'
import { useAsync } from '../hooks/useAsync'
import { useBackendHealth } from '../hooks/useBackendHealth'
import { ApiError } from '../lib/api'
import { listConnections } from '../lib/connections'
import {
  describeAuditError,
  formatAverage,
  getAuditStats,
  listAuditLogs,
  type AuditFilters,
} from '../lib/audit'
import { formatTimestamp, listScans, type ScanRun } from '../lib/scans'
import {
  DEFAULT_PERIOD,
  SEMANTICS_LABEL,
  describeRiskError,
  getMyAssessment,
  getOverview,
  type PeriodSelection,
} from '../lib/riskMonitoring'

/** UTC calendar day covering “now − 24h” through today (audit filters are day-granular). */
function recentAuditFilters(): AuditFilters {
  const end = new Date()
  const start = new Date(end.getTime() - 24 * 60 * 60 * 1000)
  return {
    start_date: start.toISOString().slice(0, 10),
    end_date: end.toISOString().slice(0, 10),
  }
}

const RISK_PERIOD: PeriodSelection = { ...DEFAULT_PERIOD, range: '24h' }

type MetricValue = { kind: 'value'; text: string; hint?: string } | { kind: 'unavailable'; hint: string } | { kind: 'loading' }

function MetricCard({
  label,
  icon: Icon,
  metric,
  testId,
}: {
  label: string
  icon: LucideIcon
  metric: MetricValue
  testId: string
}) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm" data-testid={testId}>
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-500">{label}</p>
        <Icon className="h-5 w-5 text-brand-500" aria-hidden="true" />
      </div>
      {metric.kind === 'loading' && <p className="mt-2 text-sm text-slate-400">Loading…</p>}
      {metric.kind === 'unavailable' && (
        <>
          <p className="mt-2 text-2xl font-semibold text-slate-400">Unavailable</p>
          <p className="mt-1 text-xs text-slate-400">{metric.hint}</p>
        </>
      )}
      {metric.kind === 'value' && (
        <>
          <p className="mt-2 text-3xl font-semibold tabular-nums text-slate-900" data-testid={`${testId}-value`}>
            {metric.text}
          </p>
          {metric.hint && <p className="mt-1 text-xs text-slate-400">{metric.hint}</p>}
        </>
      )}
    </div>
  )
}

function latestCompleted(scans: ScanRun[]): ScanRun | null {
  return scans.find((s) => s.status === 'completed') ?? null
}

function chartFromScan(scan: ScanRun | null): { level: string; columns: number }[] {
  if (!scan) return []
  return [
    { level: 'Sensitive', columns: scan.sensitive_columns_found },
    { level: 'High conf.', columns: scan.high_confidence_count },
    { level: 'Medium conf.', columns: scan.medium_confidence_count },
    { level: 'Low conf.', columns: scan.low_confidence_count },
  ]
}

export default function DashboardPage() {
  const health = useBackendHealth()
  const { session } = useSession()
  const { state: adminState, recheck } = useAdminAccess()
  const signedIn = session.status === 'authenticated'
  const isAdmin = adminState === 'admin'
  const auditFilters = recentAuditFilters()

  const [connections, reloadConnections] = useAsync(
    (signal) => listConnections(signal),
    signedIn ? 'dash-connections' : null,
  )
  const [scans, reloadScans] = useAsync(
    (signal) => listScans(undefined, 1, 20, signal),
    signedIn ? 'dash-scans' : null,
  )
  const [auditStats, reloadAuditStats] = useAsync(
    (signal) => getAuditStats(auditFilters, signal),
    isAdmin ? `dash-audit-stats:${auditFilters.start_date}:${auditFilters.end_date}` : null,
  )
  const [recentAudit, reloadRecentAudit] = useAsync(
    (signal) => listAuditLogs(auditFilters, 1, 5, signal),
    isAdmin ? `dash-audit-recent:${auditFilters.start_date}:${auditFilters.end_date}` : null,
  )
  const [riskOverview, reloadRisk] = useAsync(
    (signal) => getOverview(RISK_PERIOD, signal),
    isAdmin ? 'dash-risk-overview-24h' : null,
  )
  const [myRisk, reloadMyRisk] = useAsync(
    (signal) => getMyAssessment(signal),
    signedIn && !isAdmin && adminState !== 'checking' ? 'dash-my-risk' : null,
  )

  const refresh = () => {
    recheck()
    if (signedIn) {
      reloadConnections()
      reloadScans()
    }
    if (isAdmin) {
      reloadAuditStats()
      reloadRecentAudit()
      reloadRisk()
    } else if (signedIn) {
      reloadMyRisk()
    }
  }

  const scan = scans.status === 'success' ? latestCompleted(scans.data.items) : null
  const chartData = chartFromScan(scan)

  const connectionsMetric = ((): MetricValue => {
    if (!signedIn) return { kind: 'unavailable', hint: 'Sign in to load connections' }
    if (connections.status === 'loading' || connections.status === 'idle') return { kind: 'loading' }
    if (connections.status === 'error') return { kind: 'unavailable', hint: connections.error.message }
    return {
      kind: 'value',
      text: String(connections.data.total),
      hint: `${connections.data.items.filter((c) => c.is_active).length} active`,
    }
  })()

  const sensitiveMetric = ((): MetricValue => {
    if (!signedIn) return { kind: 'unavailable', hint: 'Sign in to load scan data' }
    if (scans.status === 'loading' || scans.status === 'idle') return { kind: 'loading' }
    if (scans.status === 'error') return { kind: 'unavailable', hint: scans.error.message }
    if (!scan) return { kind: 'unavailable', hint: 'No completed scan yet' }
    return {
      kind: 'value',
      text: String(scan.sensitive_columns_found),
      hint: `${scan.tables_scanned} tables · ${scan.columns_scanned} columns · ${scan.connection_name}`,
    }
  })()

  const auditSuccessMetric = ((): MetricValue => {
    if (!isAdmin) {
      return {
        kind: 'unavailable',
        hint: adminState === 'checking' ? 'Checking access…' : 'Admin only',
      }
    }
    if (auditStats.status === 'loading' || auditStats.status === 'idle') return { kind: 'loading' }
    if (auditStats.status === 'error') {
      const d = describeAuditError(auditStats.error)
      return { kind: 'unavailable', hint: d.message }
    }
    return {
      kind: 'value',
      text: String(auditStats.data.successful_executions),
      hint: `${auditStats.data.failed_executions} failed · ${auditStats.data.total_executions} total (UTC day window)`,
    }
  })()

  const alertsMetric = ((): MetricValue => {
    if (!isAdmin) {
      if (myRisk.status === 'success') {
        return {
          kind: 'value',
          text: myRisk.data.risk_level,
          hint: `Your score ${myRisk.data.risk_score}`,
        }
      }
      if (myRisk.status === 'loading' || myRisk.status === 'idle') {
        return signedIn && adminState !== 'checking' ? { kind: 'loading' } : { kind: 'unavailable', hint: 'Admin only' }
      }
      if (myRisk.status === 'error') return { kind: 'unavailable', hint: myRisk.error.message }
      return { kind: 'unavailable', hint: 'Admin only' }
    }
    if (riskOverview.status === 'loading' || riskOverview.status === 'idle') return { kind: 'loading' }
    if (riskOverview.status === 'error') {
      const d = describeRiskError(riskOverview.error)
      return { kind: 'unavailable', hint: d.message }
    }
    return {
      kind: 'value',
      text: String(riskOverview.data.users.high),
      hint: `HIGH risk users · semantics ${
        riskOverview.data.scoring.scoring_semantics
          ? SEMANTICS_LABEL[riskOverview.data.scoring.scoring_semantics]
          : 'unavailable'
      }`,
    }
  })()

  const listUnauthorized =
    (connections.status === 'error' && connections.error instanceof ApiError && connections.error.status === 401) ||
    (scans.status === 'error' && scans.error instanceof ApiError && scans.error.status === 401)

  return (
    <div data-testid="page-dashboard" className="space-y-6">
      <PageHeader
        title="Dashboard"
        description="Live protection status from connections, the latest PII scan, audit activity and risk monitoring. Metrics that the API cannot return for your role show as Unavailable."
        actions={
          <button
            type="button"
            onClick={refresh}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Refresh
          </button>
        }
      />

      {session.status === 'anonymous' && (
        <AccessTokenPanel reason="Sign in to load dashboard metrics from the API." onSaved={recheck} />
      )}
      {listUnauthorized && (
        <AccessTokenPanel reason="Your session expired. Sign in again to refresh dashboard data." onSaved={recheck} />
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Databases connected" icon={Database} metric={connectionsMetric} testId="metric-connections" />
        <MetricCard label="Sensitive columns (latest scan)" icon={Lock} metric={sensitiveMetric} testId="metric-sensitive" />
        <MetricCard label="Successful queries (recent)" icon={ShieldCheck} metric={auditSuccessMetric} testId="metric-audit-ok" />
        <MetricCard
          label={isAdmin ? 'HIGH risk users (24h window)' : 'Your risk level'}
          icon={ShieldAlert}
          metric={alertsMetric}
          testId="metric-risk"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2" data-testid="scan-chart">
          <h3 className="text-sm font-semibold text-slate-900">Latest scan confidence breakdown</h3>
          <p className="text-xs text-slate-500">
            Counts from the newest completed scan{scan ? ` (${scan.connection_name}, ${formatTimestamp(scan.completed_at)})` : ''}.
            No fabricated values.
          </p>
          {!signedIn && <p className="mt-6 text-sm text-slate-500">Sign in to load scan charts.</p>}
          {signedIn && (scans.status === 'loading' || scans.status === 'idle') && <Spinner label="Loading scans…" />}
          {signedIn && scans.status === 'error' && (
            <ErrorNotice title="Could not load scans">{scans.error.message}</ErrorNotice>
          )}
          {signedIn && scans.status === 'success' && chartData.length === 0 && (
            <EmptyState title="No completed scan yet">
              Run a scan from the <Link className="font-medium text-brand-700 hover:underline" to="/scanner">PII Scanner</Link>.
            </EmptyState>
          )}
          {chartData.length > 0 && (
            <div className="mt-4 h-56" data-testid="scan-chart-plot">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="level" tick={{ fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                  <Bar dataKey="columns" fill="#6366f1" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
          {scan && (
            <dl className="mt-4 grid gap-2 text-sm sm:grid-cols-3">
              <div>
                <dt className="text-slate-500">Tables scanned</dt>
                <dd className="font-semibold tabular-nums text-slate-900">{scan.tables_scanned}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Columns scanned</dt>
                <dd className="font-semibold tabular-nums text-slate-900">{scan.columns_scanned}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Needs review</dt>
                <dd className="font-semibold tabular-nums text-slate-900">{scan.review_required_count}</dd>
              </div>
            </dl>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm" data-testid="system-status">
          <h3 className="text-sm font-semibold text-slate-900">System status</h3>
          <dl className="mt-4 space-y-3 text-sm">
            <div className="flex items-center justify-between">
              <dt className="text-slate-500">Backend API</dt>
              <dd>
                {health.state === 'online' && <StatusBadge tone="green">Online</StatusBadge>}
                {health.state === 'offline' && <StatusBadge tone="red">Offline</StatusBadge>}
                {health.state === 'loading' && <StatusBadge>Checking…</StatusBadge>}
              </dd>
            </div>
            {health.state === 'online' && (
              <>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Environment</dt>
                  <dd className="font-medium text-slate-800">{health.data.environment}</dd>
                </div>
                {Object.entries(health.data.databases).map(([name, db]) => (
                  <div key={name} className="flex items-center justify-between gap-2">
                    <dt className="text-slate-500">{name.replace(/_/g, ' ')}</dt>
                    <dd>
                      <StatusBadge tone={db.configured ? 'indigo' : 'amber'}>
                        {db.configured ? 'configured' : 'not configured'} · not tested
                      </StatusBadge>
                    </dd>
                  </div>
                ))}
              </>
            )}
          </dl>
          {health.state === 'offline' && (
            <p className="mt-3 text-xs text-red-600">Cannot reach the backend. Start it with the command in the README.</p>
          )}
          {isAdmin && auditStats.status === 'success' && (
            <p className="mt-4 text-xs text-slate-500">
              Recent audit: {auditStats.data.total_masked_columns} masked columns · avg{' '}
              {formatAverage(auditStats.data.average_duration_ms)}
            </p>
          )}
        </section>
      </div>

      {isAdmin && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm" data-testid="recent-activity">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Recent query activity</h3>
              <p className="text-xs text-slate-500">Latest audit rows in the UTC day window (no SQL or values).</p>
            </div>
            <Activity className="h-4 w-4 text-brand-500" aria-hidden="true" />
          </div>
          {(recentAudit.status === 'loading' || recentAudit.status === 'idle') && <Spinner label="Loading activity…" />}
          {recentAudit.status === 'error' && (
            <ErrorNotice title={describeAuditError(recentAudit.error).title}>
              {describeAuditError(recentAudit.error).message}
            </ErrorNotice>
          )}
          {recentAudit.status === 'success' && recentAudit.data.items.length === 0 && (
            <EmptyState title="No audit activity in this window">Run a query in the SQL Playground to create an audit row.</EmptyState>
          )}
          {recentAudit.status === 'success' && recentAudit.data.items.length > 0 && (
            <ul className="divide-y divide-slate-100 text-sm">
              {recentAudit.data.items.map((row) => (
                <li key={row.execution_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div>
                    <span className="font-medium text-slate-900">{row.actor_username}</span>
                    <span className="ml-2 text-xs text-slate-500">
                      {row.actor_role} · {formatTimestamp(row.occurred_at)} · {row.connection_name ?? '—'}
                    </span>
                  </div>
                  <StatusBadge tone={row.outcome === 'success' ? 'green' : 'red'}>
                    {row.outcome === 'success' ? 'Success' : row.error_code ?? 'Failure'}
                  </StatusBadge>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-xs">
            <Link to="/audit-logs" className="font-medium text-brand-700 hover:underline">
              Open Audit Logs
            </Link>
          </p>
        </section>
      )}

      {isAdmin && riskOverview.status === 'success' && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm" data-testid="risk-snapshot">
          <h3 className="text-sm font-semibold text-slate-900">Risk overview (last 24 hours)</h3>
          <p className="text-xs text-slate-500">
            From Risk Monitoring · policy {riskOverview.data.scoring.policy_version ?? '—'} · semantics{' '}
            {riskOverview.data.scoring.scoring_semantics
              ? SEMANTICS_LABEL[riskOverview.data.scoring.scoring_semantics]
              : 'Unavailable'}
          </p>
          <dl className="mt-3 grid gap-3 sm:grid-cols-4 text-sm">
            <div>
              <dt className="text-slate-500">Monitored users</dt>
              <dd className="text-xl font-semibold tabular-nums">{riskOverview.data.users.total_monitored}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Events</dt>
              <dd className="text-xl font-semibold tabular-nums">{riskOverview.data.events.total}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Blocks</dt>
              <dd className="text-xl font-semibold tabular-nums">{riskOverview.data.enforcement.blocked}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Average score</dt>
              <dd className="text-xl font-semibold tabular-nums">
                {riskOverview.data.users.average_score === null ? '—' : riskOverview.data.users.average_score.toFixed(1)}
              </dd>
            </div>
          </dl>
          <p className="mt-3 text-xs">
            <Link to="/risk-monitoring" className="font-medium text-brand-700 hover:underline">
              Open Risk Monitoring
            </Link>
          </p>
        </section>
      )}
    </div>
  )
}
