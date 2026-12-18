import { Link, useLocation, useNavigate } from 'react-router-dom'
import { LogOut, Menu } from 'lucide-react'
import { NAV_ITEMS } from '../../config/navigation'
import { useSession } from '../../hooks/session'
import { useBackendHealth } from '../../hooks/useBackendHealth'
import StatusBadge from '../ui/StatusBadge'

interface HeaderProps {
  onMenuClick: () => void
}

export default function Header({ onMenuClick }: HeaderProps) {
  const { pathname } = useLocation()
  const current = NAV_ITEMS.find((n) => n.path === pathname)
  const health = useBackendHealth()
  const { session, signOut } = useSession()
  const navigate = useNavigate()
  const handleSignOut = () => {
    signOut()
    navigate('/login', { replace: true }) // leave any page that still shows data loaded under the old session
  }

  return (
    <header className="flex h-16 shrink-0 items-center justify-between border-b border-slate-200 bg-white px-4 sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onMenuClick}
          className="rounded p-2 text-slate-600 hover:bg-slate-100 lg:hidden"
          aria-label="Open navigation"
          aria-controls="sidebar"
        >
          <Menu className="h-5 w-5" />
        </button>
        <h1 className="text-lg font-semibold text-slate-900">{current?.label ?? 'MASKX'}</h1>
      </div>

      <div className="flex items-center gap-3">
        {health.state === 'online' && (
          <StatusBadge tone="green" testId="api-status">
            API online · v{health.data.version}
          </StatusBadge>
        )}
        {health.state === 'offline' && (
          <StatusBadge tone="red" testId="api-status">
            API offline
          </StatusBadge>
        )}
        {health.state === 'loading' && (
          <StatusBadge tone="slate" testId="api-status">
            Checking API…
          </StatusBadge>
        )}
        {session.status === 'authenticated' && (
          <>
            <span
              data-testid="session-user"
              className="hidden rounded-full bg-brand-50 px-3 py-1 text-xs font-medium text-brand-800 sm:inline"
            >
              {session.user.username} · {session.user.role}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              Sign out
            </button>
          </>
        )}
        {session.status === 'anonymous' && (
          <>
            <span data-testid="session-user" className="hidden rounded-full bg-slate-100 px-3 py-1 text-xs font-medium text-slate-600 sm:inline">
              Not signed in
            </span>
            <Link to="/login" className="text-xs font-medium text-brand-700 hover:underline">
              Sign in
            </Link>
          </>
        )}
        {session.status === 'checking' && (
          <span data-testid="session-user" className="hidden rounded-full bg-slate-100 px-3 py-1 text-xs font-medium text-slate-500 sm:inline">
            Checking session…
          </span>
        )}
        {session.status === 'unavailable' && (
          <>
            <span data-testid="session-user" className="hidden rounded-full bg-amber-100 px-3 py-1 text-xs font-medium text-amber-800 sm:inline">
              Session unverified
            </span>
            <button type="button" onClick={handleSignOut} className="text-xs font-medium text-slate-600 hover:underline">
              Sign out
            </button>
          </>
        )}
      </div>
    </header>
  )
}
