import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import AppLayout from './components/layout/AppLayout'
import AdminLeaderboardPage from './pages/AdminLeaderboardPage'
import AuditLogsPage from './pages/AuditLogsPage'
import LoginPage from './pages/LoginPage'
import DatabaseConnectionsPage from './pages/DatabaseConnectionsPage'
import MaskingComparisonPage from './pages/MaskingComparisonPage'
import NotFoundPage from './pages/NotFoundPage'
import PiiScannerPage from './pages/PiiScannerPage'
import AdminOnly from './components/policies/AdminOnly'
import PolicyManagementPage from './pages/PolicyManagementPage'
import RiskPolicyManagerPage from './pages/RiskPolicyManagerPage'
import SensitiveColumnsPage from './pages/SensitiveColumnsPage'
import SqlPlaygroundPage from './pages/SqlPlaygroundPage'

// The dashboards pull in Recharts (large), so they are code-split.
const DashboardPage = lazy(() => import('./pages/DashboardPage'))
const RiskMonitoringPage = lazy(() => import('./pages/RiskMonitoringPage'))

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route
          index
          element={
            <Suspense fallback={<p className="text-sm text-slate-500">Loading…</p>}>
              <DashboardPage />
            </Suspense>
          }
        />
        <Route path="login" element={<LoginPage />} />
        <Route path="connections" element={<DatabaseConnectionsPage />} />
        <Route path="scanner" element={<PiiScannerPage />} />
        <Route
          path="sensitive-columns"
          element={
            <AdminOnly feature="Sensitive Columns">
              <SensitiveColumnsPage />
            </AdminOnly>
          }
        />
        <Route path="sql-playground" element={<SqlPlaygroundPage />} />
        <Route path="masking-comparison" element={<MaskingComparisonPage />} />
        <Route
          path="risk-monitoring"
          element={
            <Suspense fallback={<p className="text-sm text-slate-500">Loading…</p>}>
              <RiskMonitoringPage />
            </Suspense>
          }
        />
        <Route
          path="leaderboard"
          element={
            <AdminOnly feature="Admin Leaderboard">
              <AdminLeaderboardPage />
            </AdminOnly>
          }
        />
        <Route
          path="policies"
          element={
            <AdminOnly>
              <PolicyManagementPage />
            </AdminOnly>
          }
        />
        <Route
          path="policies/risk"
          element={
            <AdminOnly feature="Risk Policy Manager">
              <RiskPolicyManagerPage />
            </AdminOnly>
          }
        />
        <Route
          path="audit-logs"
          element={
            <AdminOnly feature="Audit Logs">
              <AuditLogsPage />
            </AdminOnly>
          }
        />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
