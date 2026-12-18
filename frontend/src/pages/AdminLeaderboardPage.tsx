import { useState } from 'react'
import { Link } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'
import PageHeader from '../components/ui/PageHeader'
import Modal from '../components/ui/Modal'
import Leaderboard from '../components/risk/Leaderboard'
import UserRiskDetail from '../components/risk/UserRiskDetail'

/**
 * Admin risk leaderboard — same component and API as Risk Monitoring (no second scoring implementation).
 * Route is wrapped in AdminOnly; the leaderboard API also returns 403 for non-admins.
 */
export default function AdminLeaderboardPage() {
  const [refresh, setRefresh] = useState(0)
  const [openUser, setOpenUser] = useState<number | null>(null)

  return (
    <div data-testid="page-admin-leaderboard" className="space-y-6">
      <PageHeader
        title="Admin Leaderboard"
        description="Current risk score and level for every monitored user, from the backend scoring service. The same ranking appears under Risk Monitoring."
        actions={
          <button
            type="button"
            onClick={() => setRefresh((n) => n + 1)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <p className="text-sm text-slate-600">
        For organisation-wide charts, events and enforcement history, open{' '}
        <Link to="/risk-monitoring" className="font-medium text-brand-700 hover:underline">
          Risk Monitoring
        </Link>
        .
      </p>

      <Leaderboard onOpenUser={setOpenUser} refreshKey={refresh} />

      {openUser !== null && (
        <Modal title="User risk details" onClose={() => setOpenUser(null)} variant="drawer" size="lg" testId="user-risk-drawer">
          <UserRiskDetail userId={openUser} />
        </Modal>
      )}
    </div>
  )
}
