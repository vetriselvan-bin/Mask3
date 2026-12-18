import { useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import Modal from '../components/ui/Modal'
import { ErrorNotice, Spinner } from '../components/ui/Feedback'
import AccessTokenPanel from '../components/connections/AccessTokenPanel'
import DataQuality from '../components/risk/DataQuality'
import EnforcementHistory from '../components/risk/EnforcementHistory'
import EventFeed from '../components/risk/EventFeed'
import Leaderboard from '../components/risk/Leaderboard'
import MyRisk from '../components/risk/MyRisk'
import { RecentPanels, SummaryCards } from '../components/risk/OverviewPanels'
import PeriodControl from '../components/risk/PeriodControl'
import RiskCharts from '../components/risk/RiskCharts'
import { AsyncBoundary } from '../components/risk/RiskUi'
import ShadowDetections from '../components/risk/ShadowDetections'
import UserRiskDetail from '../components/risk/UserRiskDetail'
import { useAdminAccess } from '../hooks/adminAccess'
import { useSession } from '../hooks/session'
import { useAsync } from '../hooks/useAsync'
import { DEFAULT_PERIOD, SEMANTICS_LABEL, describeRiskError, getOverview, type PeriodSelection } from '../lib/riskMonitoring'
import { formatTimestamp } from '../lib/scans'

const RefreshButton = ({ onClick }: { onClick: () => void }) => (
  <button type="button" onClick={onClick} className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">
    <RefreshCw className="h-4 w-4" aria-hidden="true" />
    Refresh
  </button>
)

/**
 * Admin view: organisation-wide, read-only. Every figure is fetched from /api/risk/monitoring (which reads the backend
 * scoring service and the stored events / audit rows). This component never calculates a score or a level.
 */
function AdminView() {
  const { recheck } = useAdminAccess()
  const [period, setPeriod] = useState<PeriodSelection>(DEFAULT_PERIOD)
  const [refresh, setRefresh] = useState(0)
  const [openUser, setOpenUser] = useState<number | null>(null)
  const [overview, reloadOverview] = useAsync((signal) => getOverview(period, signal), `overview:${JSON.stringify(period)}:${refresh}`)

  // The backend is the authority: if it stops accepting the token or the role, re-check access.
  const failure = overview.status === 'error' ? describeRiskError(overview.error) : null
  useEffect(() => {
    if (failure && (failure.kind === 'unauthenticated' || failure.kind === 'forbidden')) recheck()
  }, [failure, recheck])

  return (
    <div data-testid="page-risk-monitoring" data-view="admin" className="space-y-6">
      <PageHeader
        title="Risk Monitoring"
        description="Read-only view of user risk: current scores and levels from the scoring service, risk events, and the decisions adaptive enforcement made. Nothing on this page changes a score or a permission."
        actions={<RefreshButton onClick={() => setRefresh((n) => n + 1)} />}
      />
      <PeriodControl applied={period} onApply={setPeriod} />

      <AsyncBoundary state={overview} onRetry={reloadOverview} loadingLabel="Loading risk overview…" testId="overview">
        {(o) => (
          <div className="space-y-6">
            <p className="text-xs text-slate-500" data-testid="scoring-note">
              Scores and levels are current (trailing scoring window{o.scoring.window_start ? `: ${formatTimestamp(o.scoring.window_start)} – ${formatTimestamp(o.scoring.window_end)}` : ''}
              {o.scoring.policy_version ? `, policy ${o.scoring.policy_version}` : ''}
              {o.scoring.scoring_semantics ? `, scoring semantics ${SEMANTICS_LABEL[o.scoring.scoring_semantics]}` : ''}); event and enforcement figures follow the selected time range.
            </p>
            <SummaryCards overview={o} />
            <RiskCharts overview={o} />
            <RecentPanels overview={o} onOpenUser={setOpenUser} />
          </div>
        )}
      </AsyncBoundary>

      <Leaderboard onOpenUser={setOpenUser} refreshKey={refresh} />
      <EventFeed scope="all" period={period} refreshKey={refresh} />
      <EnforcementHistory scope="all" period={period} refreshKey={refresh} />
      <ShadowDetections onOpenUser={setOpenUser} refreshKey={refresh} />
      <DataQuality period={period} refreshKey={refresh} />

      {openUser !== null && (
        <Modal title="User risk details" onClose={() => setOpenUser(null)} variant="drawer" size="lg" testId="user-risk-drawer">
          <UserRiskDetail userId={openUser} />
        </Modal>
      )}
    </div>
  )
}

/** Analyst / Support view: only the signed-in user's own assessment and history (the API has no way to ask for more). */
function MemberView({ username }: { username: string }) {
  const [period, setPeriod] = useState<PeriodSelection>(DEFAULT_PERIOD)
  const [refresh, setRefresh] = useState(0)
  return (
    <div data-testid="page-risk-monitoring" data-view="member" className="space-y-6">
      <PageHeader
        title="Risk Monitoring"
        description={`Your own risk assessment and history, ${username}. Organisation-wide monitoring is available to administrators only.`}
        actions={<RefreshButton onClick={() => setRefresh((n) => n + 1)} />}
      />
      <PeriodControl applied={period} onApply={setPeriod} />
      <MyRisk refreshKey={refresh} />
      <EventFeed scope="me" period={period} refreshKey={refresh} />
      <EnforcementHistory scope="me" period={period} refreshKey={refresh} />
    </div>
  )
}

export default function RiskMonitoringPage() {
  const { session } = useSession()
  const { recheck } = useAdminAccess()

  if (session.status === 'checking') return <Spinner label="Checking sign-in…" />
  if (session.status === 'anonymous') {
    return (
      <div data-testid="risk-signin">
        <PageHeader title="Risk Monitoring" description="Sign in to see your risk assessment and, for administrators, the organisation-wide dashboard." />
        <AccessTokenPanel reason="Risk Monitoring needs a sign-in." onSaved={recheck} />
      </div>
    )
  }
  if (session.status === 'unavailable') {
    return (
      <div data-testid="risk-unavailable">
        <ErrorNotice title="Sign-in could not be verified">The backend did not confirm who you are (it may be offline). Try again shortly.</ErrorNotice>
      </div>
    )
  }
  // The role shown here was re-read from the metadata database by the backend (GET /api/auth/me); it only selects which
  // view to render - the monitoring API enforces the permission on every request.
  return session.user.role === 'Admin' ? <AdminView /> : <MemberView username={session.user.username} />
}
